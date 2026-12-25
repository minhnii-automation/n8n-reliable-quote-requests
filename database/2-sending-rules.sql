-- 2. Sending rules: who may work on an email job, and when it may be sent.
--   * One worker at a time holds a job, for a limited time.
--   * A send is marked before Gmail is called. After that mark the job is only looked up in Gmail Sent,
--     never sent blindly, unless Gmail clearly refused it.
--   * A job that keeps failing goes to a person (manual_review).

-- Email jobs: extra columns and checks
ALTER TABLE public.notification_outbox
  ADD COLUMN IF NOT EXISTS claim_action text
    CHECK (claim_action IN ('send', 'reconcile')),
  ADD COLUMN IF NOT EXISTS reclaim_count integer NOT NULL DEFAULT 0
    CHECK (reclaim_count >= 0),
  ADD COLUMN IF NOT EXISTS max_reclaims integer NOT NULL DEFAULT 5
    CHECK (max_reclaims > 0);

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_outbox_processing_lock') THEN
    ALTER TABLE public.notification_outbox
      ADD CONSTRAINT chk_outbox_processing_lock CHECK (
        (status <> 'processing' AND claim_token IS NULL AND locked_until IS NULL AND claim_action IS NULL)
        OR
        (status = 'processing' AND claim_token IS NOT NULL AND locked_until IS NOT NULL AND claim_action IS NOT NULL)
      );
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_outbox_sent_fields') THEN
    ALTER TABLE public.notification_outbox
      ADD CONSTRAINT chk_outbox_sent_fields CHECK (
        (status NOT IN ('sent', 'sent_reconciled'))
        OR
        (provider_message_id IS NOT NULL AND length(btrim(provider_message_id)) > 0 AND sent_at IS NOT NULL)
      );
  END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_outbox_recipient_provider_msg
  ON public.notification_outbox (lower(recipient_email), provider_message_id)
  WHERE provider_message_id IS NOT NULL;

-- Quote requests: length and format checks
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_qr_source_fmt') THEN
    ALTER TABLE public.quote_requests
      ADD CONSTRAINT chk_qr_source_fmt
      CHECK (length(source) BETWEEN 1 AND 64 AND source ~ '^[a-z0-9._-]+$');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_qr_sub_id_fmt') THEN
    ALTER TABLE public.quote_requests
      ADD CONSTRAINT chk_qr_sub_id_fmt
      CHECK (length(submission_id) BETWEEN 1 AND 128 AND submission_id ~ '^[!-~]+$');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_qr_name_fmt') THEN
    ALTER TABLE public.quote_requests
      ADD CONSTRAINT chk_qr_name_fmt
      CHECK (length(customer_name) BETWEEN 1 AND 200 AND customer_name !~ E'[\\x01-\\x1f\\x7f]');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_qr_email_fmt') THEN
    ALTER TABLE public.quote_requests
      ADD CONSTRAINT chk_qr_email_fmt
      CHECK (
        length(customer_email) BETWEEN 5 AND 254
        AND customer_email !~ E'[\\x01-\\x1f\\x7f\\s,;<>()\\[\\]\\\\"]'
        AND position('..' in customer_email) = 0
        AND customer_email ~ '^[^@]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$'
      );
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_qr_addr_fmt') THEN
    ALTER TABLE public.quote_requests
      ADD CONSTRAINT chk_qr_addr_fmt
      CHECK (length(service_address) BETWEEN 1 AND 400 AND service_address !~ E'[\\x01-\\x1f\\x7f]');
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_qr_issue_fmt') THEN
    ALTER TABLE public.quote_requests
      ADD CONSTRAINT chk_qr_issue_fmt
      CHECK (length(issue_summary) BETWEEN 1 AND 2000 AND issue_summary !~ E'[\\x01-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f]');
  END IF;
END $$;

-- One record per refused n8n run
CREATE UNIQUE INDEX IF NOT EXISTS uq_quarantine_n8n_execution_id
  ON public.quarantine_requests (n8n_execution_id)
  WHERE n8n_execution_id IS NOT NULL;

-- Note a refused request without storing customer details
CREATE OR REPLACE FUNCTION public.quarantine_invalid_request(
  p_reason_code text,
  p_source text DEFAULT NULL,
  p_has_submission_id boolean DEFAULT false,
  p_field_errors jsonb DEFAULT '{}'::jsonb,
  p_payload_sha256 text DEFAULT NULL,
  p_execution_id text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_id uuid;
  v_exec_id text := NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), '');
  v_reason text := left(COALESCE(NULLIF(btrim(COALESCE(p_reason_code, '')), ''), 'validation_error'), 80);
  v_source text := NULLIF(left(lower(btrim(COALESCE(p_source, ''))), 64), '');
  v_fp text := NULLIF(left(btrim(COALESCE(p_payload_sha256, '')), 120), '');
  v_replay boolean := false;
BEGIN
  INSERT INTO public.quarantine_requests (
    reason_code, source, has_submission_id, field_errors, payload_fingerprint, n8n_execution_id
  )
  VALUES (
    v_reason,
    v_source,
    COALESCE(p_has_submission_id, false),
    COALESCE(p_field_errors, '{}'::jsonb),
    v_fp,
    v_exec_id
  )
  ON CONFLICT (n8n_execution_id) WHERE n8n_execution_id IS NOT NULL DO NOTHING
  RETURNING id INTO v_id;

  IF v_id IS NULL AND v_exec_id IS NOT NULL THEN
    SELECT id INTO v_id FROM public.quarantine_requests WHERE n8n_execution_id = v_exec_id;
    v_replay := true;
  END IF;

  RETURN jsonb_build_object(
    'quarantine_id', v_id,
    'status', 'quarantined',
    'reason_code', v_reason,
    'idempotent_replay', v_replay
  );
END;
$$;

-- Take the next job, to send it or to look it up
CREATE OR REPLACE FUNCTION public.claim_outbox_job(
  p_worker_execution_id text,
  p_lease_seconds integer DEFAULT 90
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_row public.notification_outbox%ROWTYPE;
  v_quote public.quote_requests%ROWTYPE;
  v_new_token uuid := gen_random_uuid();
  v_action text;
  v_prior_status text;
  v_reclaims integer;
  v_now timestamptz;
  v_lease_sec integer := LEAST(GREATEST(COALESCE(p_lease_seconds, 90), 10), 600);
  v_lease interval := make_interval(secs => v_lease_sec);
  v_exec text := NULLIF(left(btrim(COALESCE(p_worker_execution_id, '')), 120), '');
BEGIN
  LOOP
    v_now := clock_timestamp();

    SELECT *
      INTO v_row
    FROM public.notification_outbox
    WHERE (
      status IN ('pending', 'retry_scheduled', 'reconcile_required')
      AND next_attempt_at <= v_now
    ) OR (
      status = 'processing'
      AND locked_until IS NOT NULL
      AND locked_until <= v_now
    )
    ORDER BY
      CASE WHEN status = 'reconcile_required' THEN 0 ELSE 1 END,
      next_attempt_at ASC,
      created_at ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1;

    IF NOT FOUND THEN
      RETURN jsonb_build_object('claimed', false);
    END IF;

    v_prior_status := v_row.status;
    v_reclaims := v_row.reclaim_count;

    -- Break infinite crash loops if workers die repeatedly before recording an outcome
    IF v_prior_status = 'processing' THEN
      v_reclaims := v_row.reclaim_count + 1;
      IF v_reclaims > v_row.max_reclaims THEN
        UPDATE public.notification_outbox
        SET
          status = 'manual_review',
          reclaim_count = v_reclaims,
          claim_token = NULL,
          claim_action = NULL,
          locked_until = NULL,
          last_error_code = 'RECLAIM_BUDGET_EXHAUSTED',
          updated_at = clock_timestamp()
        WHERE id = v_row.id;

        INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id, metadata)
        VALUES (
          v_row.id,
          'reclaim_budget_exhausted',
          'RECLAIM_BUDGET_EXHAUSTED',
          v_exec,
          jsonb_build_object(
            'reclaim_count', v_reclaims,
            'max_reclaims', v_row.max_reclaims,
            'send_started_before', (v_row.send_started_at IS NOT NULL)
          )
        );
        CONTINUE;
      END IF;
    END IF;

    IF v_prior_status = 'reconcile_required'
       OR (v_prior_status = 'processing' AND v_row.send_started_at IS NOT NULL) THEN
      v_action := 'reconcile';
    ELSE
      v_action := 'send';
    END IF;

    v_now := clock_timestamp();

    UPDATE public.notification_outbox
    SET
      status = 'processing',
      claim_token = v_new_token,
      claim_action = v_action,
      reclaim_count = v_reclaims,
      locked_until = v_now + v_lease,
      worker_execution_id = v_exec,
      updated_at = v_now
    WHERE id = v_row.id
    RETURNING * INTO v_row;

    SELECT * INTO v_quote FROM public.quote_requests WHERE id = v_row.quote_request_id;

    INSERT INTO public.outbox_audit_events (outbox_id, event_type, execution_id, metadata)
    VALUES (
      v_row.id,
      'claimed',
      v_exec,
      jsonb_build_object(
        'prior_status', v_prior_status,
        'action', v_action,
        'reclaim_count', v_reclaims,
        'lease_seconds', v_lease_sec,
        'send_started_before', (v_row.send_started_at IS NOT NULL)
      )
    );

    RETURN jsonb_build_object(
      'claimed', true,
      'action', v_action,
      'prior_status', v_prior_status,
      'outbox_id', v_row.id,
      'claim_token', v_new_token,
      'locked_until', v_row.locked_until,
      'lease_seconds', v_lease_sec,
      'reclaim_count', v_reclaims,
      'marker', '[OUTBOX:' || v_row.id::text || ']',
      'recipient_email', v_row.recipient_email,
      'send_attempts', v_row.send_attempts,
      'reconcile_attempts', v_row.reconcile_attempts,
      'quote_request_id', v_quote.id,
      'source', v_quote.source,
      'submission_id', v_quote.submission_id,
      'customer_name', v_quote.customer_name,
      'customer_email', v_quote.customer_email,
      'service_address', v_quote.service_address,
      'issue_summary', v_quote.issue_summary,
      'urgency', v_quote.urgency
    );
  END LOOP;
END;
$$;

-- Mark the job just before Gmail is called
CREATE OR REPLACE FUNCTION public.mark_send_started(
  p_outbox_id uuid,
  p_claim_token uuid,
  p_execution_id text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_row public.notification_outbox%ROWTYPE;
  v_now timestamptz;
  v_attempts integer;
  v_exec text := NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), '');
BEGIN
  SELECT * INTO v_row FROM public.notification_outbox WHERE id = p_outbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('allowed', false, 'reason', 'OUTBOX_NOT_FOUND');
  END IF;

  v_now := clock_timestamp();

  IF v_row.status <> 'processing'
     OR v_row.claim_token IS DISTINCT FROM p_claim_token
     OR v_row.locked_until IS NULL
     OR v_row.locked_until <= v_now THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'stale_token_rejected', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH', v_exec);
    RETURN jsonb_build_object('allowed', false, 'reason', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH');
  END IF;

  IF v_row.claim_action IS DISTINCT FROM 'send' THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'mark_rejected_wrong_action', 'CLAIM_ACTION_NOT_SEND', v_exec);
    RETURN jsonb_build_object('allowed', false, 'reason', 'CLAIM_ACTION_NOT_SEND');
  END IF;

  IF v_row.send_started_at IS NOT NULL THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'mark_rejected_already_started', 'ALREADY_SEND_STARTED', v_exec);
    RETURN jsonb_build_object('allowed', false, 'reason', 'ALREADY_SEND_STARTED');
  END IF;

  IF v_row.send_attempts >= v_row.max_send_attempts THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'mark_rejected_max_attempts', 'MAX_SEND_ATTEMPTS_REACHED', v_exec);
    RETURN jsonb_build_object('allowed', false, 'reason', 'MAX_SEND_ATTEMPTS_REACHED');
  END IF;

  UPDATE public.notification_outbox
  SET
    send_started_at = v_now,
    send_attempts = send_attempts + 1,
    updated_at = v_now
  WHERE id = p_outbox_id
  RETURNING send_attempts INTO v_attempts;

  INSERT INTO public.outbox_audit_events (outbox_id, event_type, execution_id, metadata)
  VALUES (p_outbox_id, 'send_started', v_exec, jsonb_build_object('send_attempts', v_attempts));

  RETURN jsonb_build_object(
    'allowed', true,
    'outbox_id', p_outbox_id,
    'send_attempts', v_attempts
  );
END;
$$;

-- Mark the job as sent. Safe to call again.
CREATE OR REPLACE FUNCTION public.complete_outbox_job(
  p_outbox_id uuid,
  p_claim_token uuid,
  p_provider_message_id text,
  p_reconciled boolean DEFAULT false,
  p_execution_id text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_row public.notification_outbox%ROWTYPE;
  v_now timestamptz;
  v_reconciled boolean := COALESCE(p_reconciled, false);
  v_expected_action text := CASE WHEN v_reconciled THEN 'reconcile' ELSE 'send' END;
  v_target_status text := CASE WHEN v_reconciled THEN 'sent_reconciled' ELSE 'sent' END;
  v_msg_id text := NULLIF(btrim(COALESCE(p_provider_message_id, '')), '');
  v_exec text := NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), '');
BEGIN
  IF v_msg_id IS NULL OR length(v_msg_id) > 256 THEN
    RAISE EXCEPTION 'INVALID_MESSAGE_ID: provider_message_id must be 1..256 chars';
  END IF;

  SELECT * INTO v_row FROM public.notification_outbox WHERE id = p_outbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'OUTBOX_NOT_FOUND');
  END IF;

  -- Idempotent retry case: already completed with the exact same provider_message_id
  IF v_row.status IN ('sent', 'sent_reconciled') AND v_row.provider_message_id = v_msg_id THEN
    RETURN jsonb_build_object(
      'ok', true,
      'idempotent_replay', true,
      'status', v_row.status,
      'provider_message_id', v_row.provider_message_id
    );
  END IF;

  v_now := clock_timestamp();

  IF v_row.status <> 'processing'
     OR v_row.claim_token IS DISTINCT FROM p_claim_token
     OR v_row.locked_until IS NULL
     OR v_row.locked_until <= v_now THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'complete_rejected_stale_token', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH', v_exec);

    RETURN jsonb_build_object(
      'ok', false,
      'reason', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH',
      'current_status', v_row.status
    );
  END IF;

  IF v_row.claim_action IS DISTINCT FROM v_expected_action THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'complete_rejected_wrong_action', 'CLAIM_ACTION_MISMATCH', v_exec);

    RETURN jsonb_build_object(
      'ok', false,
      'reason', 'CLAIM_ACTION_MISMATCH',
      'expected_action', v_expected_action,
      'actual_action', v_row.claim_action
    );
  END IF;

  IF v_row.send_started_at IS NULL THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'complete_rejected_not_started', 'SEND_NOT_STARTED', v_exec);

    RETURN jsonb_build_object(
      'ok', false,
      'reason', 'SEND_NOT_STARTED'
    );
  END IF;

  BEGIN
    UPDATE public.notification_outbox
    SET
      status = v_target_status,
      provider_message_id = v_msg_id,
      sent_at = COALESCE(sent_at, v_now),
      locked_until = NULL,
      claim_token = NULL,
      claim_action = NULL,
      last_error_code = NULL,
      updated_at = v_now
    WHERE id = p_outbox_id;
  EXCEPTION WHEN unique_violation THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id, metadata)
    VALUES (p_outbox_id, 'complete_rejected_dup_msg_id', 'DUPLICATE_PROVIDER_MESSAGE_ID', v_exec, jsonb_build_object('provider_message_id', v_msg_id));

    RETURN jsonb_build_object(
      'ok', false,
      'reason', 'DUPLICATE_PROVIDER_MESSAGE_ID'
    );
  END;

  INSERT INTO public.outbox_audit_events (outbox_id, event_type, execution_id, metadata)
  VALUES (
    p_outbox_id,
    v_target_status,
    v_exec,
    jsonb_build_object('provider_message_id', v_msg_id)
  );

  RETURN jsonb_build_object(
    'ok', true,
    'idempotent_replay', false,
    'status', v_target_status,
    'provider_message_id', v_msg_id
  );
END;
$$;

-- Only the service role may call these
REVOKE ALL ON FUNCTION public.quarantine_invalid_request(text,text,boolean,jsonb,text,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.claim_outbox_job(text,integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.mark_send_started(uuid,uuid,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.complete_outbox_job(uuid,uuid,text,boolean,text) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.quarantine_invalid_request(text,text,boolean,jsonb,text,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.claim_outbox_job(text,integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.mark_send_started(uuid,uuid,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.complete_outbox_job(uuid,uuid,text,boolean,text) TO service_role;
