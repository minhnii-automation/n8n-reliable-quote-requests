-- ============================================================================
-- Flagship #1 Migration 003 (v2-draft): Owner Alert Deduplication & Send-Start Clear Fixes
-- Idempotent, re-runnable migration. Does NOT modify 001 or 002.
--
-- Changes:
--   1. public.outbox_owner_alerts table with UNIQUE(outbox_id) + RLS + service_role-only grants
--      Enforces strictly 1 sent owner alert per order; failed alert sends are deleted/released
--      and NEVER marked as alerted.
--   2. handle_outbox_failure(): clears send_started_at ONLY on claim_action='send' when Gmail/OAuth
--      explicitly rejected the request pre-accept (rate_limit_429, transient_pre_send, auth_error,
--      permanent). NEVER clears send_started_at on ambiguous_timeout, reconcile_*, unknown kinds,
--      or ANY claim_action='reconcile' path.
--   3. claim_due_owner_alerts(), mark_owner_alert_sent(), release_owner_alert_failure():
--      PII-free atomic alert claiming, confirmation, and failure release.
--   4. operator_requeue_outbox_job(): safe single-row re-queue strictly requiring
--      status IN ('manual_review', 'dead_letter') AND send_started_at IS NULL, AND
--      atomically clearing any prior public.outbox_owner_alerts row so a subsequent
--      failure alerts the owner again instead of staying silent.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. OWNER ALERT DEDUP TABLE (strictly 1 confirmed alert per outbox_id)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.outbox_owner_alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  outbox_id uuid NOT NULL UNIQUE
    REFERENCES public.notification_outbox(id) ON DELETE CASCADE,
  alert_reason text NOT NULL
    CHECK (alert_reason IN ('manual_review', 'dead_letter', 'stale_over_60m')),
  status text NOT NULL DEFAULT 'sending'
    CHECK (status IN ('sending', 'sent')),
  alert_claim_token uuid,
  locked_until timestamptz,
  alert_execution_id text,
  alert_attempts integer NOT NULL DEFAULT 1 CHECK (alert_attempts >= 1),
  last_error_code text,
  sent_at timestamptz,
  provider_alert_id text,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT chk_owner_alert_state CHECK (
    (status = 'sending' AND alert_claim_token IS NOT NULL AND locked_until IS NOT NULL AND sent_at IS NULL)
    OR
    (status = 'sent' AND alert_claim_token IS NULL AND locked_until IS NULL AND sent_at IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS idx_owner_alerts_sending_lease
  ON public.outbox_owner_alerts (locked_until)
  WHERE status = 'sending';

CREATE INDEX IF NOT EXISTS idx_outbox_alert_candidates
  ON public.notification_outbox (status, created_at)
  WHERE status IN ('pending', 'processing', 'retry_scheduled', 'reconcile_required', 'manual_review', 'dead_letter');

ALTER TABLE public.outbox_owner_alerts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.outbox_owner_alerts FROM PUBLIC, anon, authenticated;
GRANT ALL ON TABLE public.outbox_owner_alerts TO service_role;

-- ----------------------------------------------------------------------------
-- 2. UPDATED handle_outbox_failure (fixes send_started_at on explicit pre-send rejection)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.handle_outbox_failure(
  p_outbox_id uuid,
  p_claim_token uuid,
  p_failure_kind text,
  p_error_code text,
  p_retry_after_seconds integer DEFAULT NULL,
  p_execution_id text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_row public.notification_outbox%ROWTYPE;
  v_now timestamptz;
  v_kind text := lower(btrim(COALESCE(p_failure_kind, 'ambiguous_timeout')));
  v_err_code text := left(COALESCE(NULLIF(btrim(COALESCE(p_error_code, '')), ''), v_kind), 120);
  v_new_status text;
  v_delay_sec integer := 30;
  v_rec_attempts integer;
  v_is_send_claim boolean;
  v_clear_send_started boolean := false;
  v_exec text := NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), '');
BEGIN
  SELECT * INTO v_row FROM public.notification_outbox WHERE id = p_outbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'OUTBOX_NOT_FOUND');
  END IF;

  v_now := clock_timestamp();

  IF v_row.status <> 'processing'
     OR v_row.claim_token IS DISTINCT FROM p_claim_token
     OR v_row.locked_until IS NULL
     OR v_row.locked_until <= v_now THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'failure_update_rejected_stale_token', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH', v_exec);

    RETURN jsonb_build_object('ok', false, 'reason', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH');
  END IF;

  v_is_send_claim := (v_row.claim_action = 'send');

  -- CRITICAL INVARIANT: A reconcile claim can NEVER clear send_started_at or revert to send!
  IF NOT v_is_send_claim AND v_kind IN ('rate_limit_429', 'transient_pre_send') THEN
    v_kind := 'reconcile_search_error';
    v_err_code := 'RECONCILE_GUARD_BLOCKED_RESEND';
  END IF;

  v_rec_attempts := v_row.reconcile_attempts;

  IF v_kind IN ('rate_limit_429', 'transient_pre_send') THEN
    -- Explicit pre-accept Gmail rejection on a 'send' claim -> message was NOT accepted; safe to clear send_started_at
    v_clear_send_started := v_is_send_claim;
    IF p_retry_after_seconds IS NOT NULL AND p_retry_after_seconds > 3600 THEN
      v_new_status := 'manual_review';
      v_delay_sec := 0;
      v_err_code := 'RETRY_AFTER_EXCEEDS_CAP';
    ELSIF v_row.send_attempts >= v_row.max_send_attempts THEN
      v_new_status := 'dead_letter';
      v_delay_sec := 0;
    ELSE
      v_new_status := 'retry_scheduled';
      v_delay_sec := LEAST(
        GREATEST(
          COALESCE(p_retry_after_seconds, (15 * (2 ^ LEAST(v_row.send_attempts, 5)))::integer),
          5
        ),
        3600
      );
    END IF;

  ELSIF v_kind = 'auth_error' THEN
    -- Explicit 401/403/OAuth invalid_grant rejection:
    --   - On 'send' claim: Gmail/OAuth rejected before accepting email -> clear send_started_at so operator can re-queue after fixing auth.
    --   - On 'reconcile' claim: earlier send may already have been accepted -> NEVER clear send_started_at!
    v_new_status := 'manual_review';
    v_delay_sec := 0;
    v_clear_send_started := v_is_send_claim;

  ELSIF v_kind = 'permanent' THEN
    -- Explicit 400/404 Gmail rejection on 'send' claim -> message was NOT accepted; safe to clear send_started_at.
    -- On 'reconcile' claim -> keep send_started_at intact and escalate to manual_review.
    IF v_is_send_claim THEN
      v_new_status := 'dead_letter';
      v_clear_send_started := true;
    ELSE
      v_new_status := 'manual_review';
      v_clear_send_started := false;
    END IF;
    v_delay_sec := 0;

  ELSIF v_kind = 'ambiguous_timeout' THEN
    -- Uncertain whether Gmail accepted -> MUST reconcile, NEVER clear send_started_at, NEVER blind resend.
    v_new_status := 'reconcile_required';
    v_delay_sec := 20;
    v_clear_send_started := false;

  ELSIF v_kind IN ('reconcile_not_found', 'reconcile_search_error') THEN
    v_rec_attempts := v_row.reconcile_attempts + 1;
    v_clear_send_started := false;
    IF v_rec_attempts >= v_row.max_reconcile_attempts THEN
      v_new_status := 'manual_review';
      v_delay_sec := 0;
    ELSE
      v_new_status := 'reconcile_required';
      v_delay_sec := LEAST(GREATEST(COALESCE(p_retry_after_seconds, 30 * v_rec_attempts), 15), 3600);
    END IF;

  ELSIF v_kind = 'reconcile_multiple' THEN
    v_rec_attempts := v_row.reconcile_attempts + 1;
    v_new_status := 'manual_review';
    v_delay_sec := 0;
    v_clear_send_started := false;

  ELSE
    -- Fail-safe default for ANY unrecognized failure kind: treat as ambiguous_timeout (never clear send_started_at).
    v_kind := 'ambiguous_timeout';
    v_new_status := 'reconcile_required';
    v_delay_sec := 20;
    v_clear_send_started := false;
  END IF;

  UPDATE public.notification_outbox
  SET
    status = v_new_status,
    reclaim_count = 0,
    reconcile_attempts = v_rec_attempts,
    send_started_at = CASE WHEN v_clear_send_started THEN NULL ELSE send_started_at END,
    next_attempt_at = CASE
      WHEN v_new_status IN ('retry_scheduled', 'reconcile_required')
        THEN v_now + make_interval(secs => v_delay_sec)
      ELSE next_attempt_at
    END,
    locked_until = NULL,
    claim_token = NULL,
    claim_action = NULL,
    last_error_code = v_err_code,
    updated_at = v_now
  WHERE id = p_outbox_id;

  INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id, metadata)
  VALUES (
    p_outbox_id,
    'failed_' || v_kind,
    v_err_code,
    v_exec,
    jsonb_build_object(
      'new_status', v_new_status,
      'delay_seconds', v_delay_sec,
      'send_attempts', v_row.send_attempts,
      'reconcile_attempts', v_rec_attempts,
      'send_started_cleared', v_clear_send_started
    )
  );

  RETURN jsonb_build_object(
    'ok', true,
    'status', v_new_status,
    'delay_seconds', v_delay_sec,
    'send_attempts', v_row.send_attempts,
    'reconcile_attempts', v_rec_attempts,
    'error_code', v_err_code,
    'send_started_cleared', v_clear_send_started
  );
END;
$$;

-- ----------------------------------------------------------------------------
-- 3. OWNER ALERT CLAIM / CONFIRM / RELEASE RPCs (ZERO PII, DB-enforced dedup)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.claim_due_owner_alerts(
  p_execution_id text DEFAULT NULL,
  p_stale_minutes integer DEFAULT 60,
  p_limit integer DEFAULT 20,
  p_lease_seconds integer DEFAULT 120
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_now timestamptz := clock_timestamp();
  v_stale_min integer := GREATEST(COALESCE(p_stale_minutes, 60), 1);
  v_limit integer := LEAST(GREATEST(COALESCE(p_limit, 20), 1), 100);
  v_lease_sec integer := LEAST(GREATEST(COALESCE(p_lease_seconds, 120), 15), 600);
  v_lease interval := make_interval(secs => v_lease_sec);
  v_exec text := NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), '');
  v_rec record;
  v_token uuid;
  v_reason text;
  v_alert_row public.outbox_owner_alerts%ROWTYPE;
  v_alerts jsonb := '[]'::jsonb;
  v_claimed_count integer := 0;
BEGIN
  FOR v_rec IN
    SELECT
      o.id,
      o.status,
      o.last_error_code,
      o.send_attempts,
      o.reconcile_attempts,
      o.reclaim_count,
      o.created_at,
      GREATEST(0, floor(extract(epoch FROM (v_now - o.created_at)) / 60))::integer AS age_minutes
    FROM public.notification_outbox o
    WHERE (
      o.status IN ('manual_review', 'dead_letter')
      OR (
        o.status IN ('pending', 'processing', 'retry_scheduled', 'reconcile_required')
        AND o.created_at <= (v_now - make_interval(mins => v_stale_min))
      )
    )
    AND NOT EXISTS (
      SELECT 1
      FROM public.outbox_owner_alerts a
      WHERE a.outbox_id = o.id
        AND (a.status = 'sent' OR (a.status = 'sending' AND a.locked_until > v_now))
    )
    ORDER BY
      CASE WHEN o.status IN ('manual_review', 'dead_letter') THEN 0 ELSE 1 END,
      o.created_at ASC
    FOR UPDATE OF o SKIP LOCKED
    LIMIT v_limit
  LOOP
    v_token := gen_random_uuid();
    v_reason := CASE
      WHEN v_rec.status = 'manual_review' THEN 'manual_review'
      WHEN v_rec.status = 'dead_letter' THEN 'dead_letter'
      ELSE 'stale_over_60m'
    END;

    -- Atomic UNIQUE(outbox_id) upsert: only inserts fresh or reclaims an expired 'sending' lease;
    -- NEVER overwrites an already 'sent' or active 'sending' alert.
    INSERT INTO public.outbox_owner_alerts (
      outbox_id, alert_reason, status, alert_claim_token, locked_until, alert_execution_id, alert_attempts, updated_at
    )
    VALUES (
      v_rec.id, v_reason, 'sending', v_token, v_now + v_lease, v_exec, 1, v_now
    )
    ON CONFLICT (outbox_id) DO UPDATE
      SET
        alert_reason = EXCLUDED.alert_reason,
        alert_claim_token = EXCLUDED.alert_claim_token,
        locked_until = EXCLUDED.locked_until,
        alert_execution_id = EXCLUDED.alert_execution_id,
        alert_attempts = public.outbox_owner_alerts.alert_attempts + 1,
        updated_at = v_now
      WHERE public.outbox_owner_alerts.status = 'sending'
        AND public.outbox_owner_alerts.locked_until <= v_now
    RETURNING * INTO v_alert_row;

    IF FOUND THEN
      v_claimed_count := v_claimed_count + 1;
      -- Strictly PII-free payload: NO customer_name, customer_email, service_address, issue_summary, or recipient_email
      v_alerts := v_alerts || jsonb_build_object(
        'outbox_id', v_rec.id,
        'alert_claim_token', v_alert_row.alert_claim_token,
        'alert_reason', v_alert_row.alert_reason,
        'outbox_status', v_rec.status,
        'last_error_code', v_rec.last_error_code,
        'send_attempts', v_rec.send_attempts,
        'reconcile_attempts', v_rec.reconcile_attempts,
        'reclaim_count', v_rec.reclaim_count,
        'age_minutes', v_rec.age_minutes,
        'alert_attempts', v_alert_row.alert_attempts,
        'created_at', v_rec.created_at
      );
    END IF;
  END LOOP;

  RETURN jsonb_build_object(
    'claimed_count', v_claimed_count,
    'stale_minutes', v_stale_min,
    'alerts', v_alerts
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.mark_owner_alert_sent(
  p_outbox_id uuid,
  p_alert_claim_token uuid,
  p_provider_alert_id text DEFAULT NULL,
  p_execution_id text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_row public.outbox_owner_alerts%ROWTYPE;
  v_now timestamptz := clock_timestamp();
  v_exec text := NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), '');
  v_pid text := NULLIF(left(btrim(COALESCE(p_provider_alert_id, '')), 256), '');
BEGIN
  SELECT * INTO v_row FROM public.outbox_owner_alerts WHERE outbox_id = p_outbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'ALERT_CLAIM_NOT_FOUND');
  END IF;

  IF v_row.status = 'sent' THEN
    RETURN jsonb_build_object(
      'ok', true,
      'idempotent_replay', true,
      'status', 'sent',
      'sent_at', v_row.sent_at
    );
  END IF;

  IF v_row.alert_claim_token IS DISTINCT FROM p_alert_claim_token
     OR v_row.locked_until IS NULL
     OR v_row.locked_until <= v_now THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'ALERT_LEASE_EXPIRED_OR_TOKEN_MISMATCH');
  END IF;

  UPDATE public.outbox_owner_alerts
  SET
    status = 'sent',
    sent_at = v_now,
    alert_claim_token = NULL,
    locked_until = NULL,
    provider_alert_id = v_pid,
    last_error_code = NULL,
    updated_at = v_now
  WHERE id = v_row.id;

  INSERT INTO public.outbox_audit_events (outbox_id, event_type, execution_id, metadata)
  VALUES (
    p_outbox_id,
    'owner_alert_sent',
    v_exec,
    jsonb_build_object(
      'alert_reason', v_row.alert_reason,
      'alert_attempts', v_row.alert_attempts,
      'provider_alert_id', v_pid
    )
  );

  RETURN jsonb_build_object(
    'ok', true,
    'idempotent_replay', false,
    'status', 'sent',
    'sent_at', v_now
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.release_owner_alert_failure(
  p_outbox_id uuid,
  p_alert_claim_token uuid,
  p_error_code text DEFAULT 'ALERT_SEND_FAILED',
  p_execution_id text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_row public.outbox_owner_alerts%ROWTYPE;
  v_err text := left(COALESCE(NULLIF(btrim(COALESCE(p_error_code, '')), ''), 'ALERT_SEND_FAILED'), 120);
  v_exec text := NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), '');
BEGIN
  SELECT * INTO v_row FROM public.outbox_owner_alerts WHERE outbox_id = p_outbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'ALERT_CLAIM_NOT_FOUND');
  END IF;

  IF v_row.status = 'sent' THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'ALERT_ALREADY_SENT');
  END IF;

  IF v_row.alert_claim_token IS DISTINCT FROM p_alert_claim_token THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'ALERT_TOKEN_MISMATCH');
  END IF;

  -- Delete uncommitted 'sending' lock row so failed alert is NEVER recorded as alerted
  DELETE FROM public.outbox_owner_alerts WHERE id = v_row.id;

  INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id, metadata)
  VALUES (
    p_outbox_id,
    'owner_alert_failed',
    v_err,
    v_exec,
    jsonb_build_object('alert_reason', v_row.alert_reason, 'alert_attempts', v_row.alert_attempts)
  );

  RETURN jsonb_build_object(
    'ok', true,
    'released', true,
    'marked_alerted', false,
    'error_code', v_err
  );
END;
$$;

-- ----------------------------------------------------------------------------
-- 4. SAFE SINGLE-ROW OPERATOR RE-QUEUE HELPER (strictly requires send_started_at IS NULL)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.operator_requeue_outbox_job(
  p_outbox_id uuid,
  p_reason text DEFAULT 'root_cause_fixed',
  p_execution_id text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_row public.notification_outbox%ROWTYPE;
  v_now timestamptz := clock_timestamp();
  v_reason text := left(COALESCE(NULLIF(btrim(COALESCE(p_reason, '')), ''), 'root_cause_fixed'), 200);
  v_exec text := NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), '');
  v_cleared_alerts integer := 0;
BEGIN
  SELECT * INTO v_row FROM public.notification_outbox WHERE id = p_outbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'OUTBOX_NOT_FOUND');
  END IF;

  IF v_row.status NOT IN ('manual_review', 'dead_letter') THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'STATUS_NOT_REQUEUEABLE', 'current_status', v_row.status);
  END IF;

  IF v_row.send_started_at IS NOT NULL THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'SEND_STARTED_NOT_NULL_VERIFY_SENT_FIRST');
  END IF;

  UPDATE public.notification_outbox
  SET
    status = 'pending',
    next_attempt_at = v_now,
    send_attempts = 0,
    reconcile_attempts = 0,
    reclaim_count = 0,
    last_error_code = 'OPERATOR_VERIFIED_REQUEUE',
    updated_at = v_now
  WHERE id = p_outbox_id;

  -- Clear any prior owner-alert record in the same transaction so a future failure alerts again
  DELETE FROM public.outbox_owner_alerts
  WHERE outbox_id = p_outbox_id;
  GET DIAGNOSTICS v_cleared_alerts = ROW_COUNT;

  INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id, metadata)
  VALUES (
    p_outbox_id,
    'operator_requeued',
    'OPERATOR_VERIFIED_REQUEUE',
    v_exec,
    jsonb_build_object(
      'verified_by', 'operator',
      'reason', v_reason,
      'prior_status', v_row.status,
      'cleared_prior_alerts', v_cleared_alerts
    )
  );

  RETURN jsonb_build_object(
    'ok', true,
    'outbox_id', p_outbox_id,
    'status', 'pending',
    'prior_status', v_row.status,
    'cleared_prior_alerts', v_cleared_alerts
  );
END;
$$;

-- ----------------------------------------------------------------------------
-- 5. STRICT SERVICE-ROLE-ONLY PERMISSIONS (idempotent)
-- ----------------------------------------------------------------------------
REVOKE ALL ON FUNCTION public.handle_outbox_failure(uuid,uuid,text,text,integer,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.claim_due_owner_alerts(text,integer,integer,integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.mark_owner_alert_sent(uuid,uuid,text,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.release_owner_alert_failure(uuid,uuid,text,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.operator_requeue_outbox_job(uuid,text,text) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.handle_outbox_failure(uuid,uuid,text,text,integer,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.claim_due_owner_alerts(text,integer,integer,integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.mark_owner_alert_sent(uuid,uuid,text,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.release_owner_alert_failure(uuid,uuid,text,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.operator_requeue_outbox_job(uuid,text,text) TO service_role;
