-- ============================================================================
-- Flagship #1: n8n Webhook Fix — Duplicate Alerts & Missed Quote Requests
-- Database: Supabase PostgreSQL (Atomic Outbox + Fencing Token + Reconciliation)
-- Security: RLS enabled on all tables, ZERO public/anon/authenticated access;
--           all RPC functions REVOKE PUBLIC/anon/authenticated, GRANT service_role.
-- ============================================================================

-- Built-in PG 13+/17 functions (`gen_random_uuid()`, `pg_catalog.sha256`) are used directly;
-- no external `pgcrypto` extension is required.

-- ----------------------------------------------------------------------------
-- 1. TABLES
-- ----------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS public.quote_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  source text NOT NULL
    CHECK (source = lower(btrim(source)) AND length(source) > 0),
  submission_id text NOT NULL
    CHECK (submission_id = btrim(submission_id) AND length(submission_id) > 0),
  payload_hash text NOT NULL
    CHECK (length(payload_hash) = 64),
  customer_name text NOT NULL CHECK (length(btrim(customer_name)) > 0),
  customer_email text NOT NULL CHECK (length(btrim(customer_email)) > 0),
  service_address text NOT NULL CHECK (length(btrim(service_address)) > 0),
  issue_summary text NOT NULL CHECK (length(btrim(issue_summary)) > 0),
  urgency text NOT NULL DEFAULT 'normal'
    CHECK (urgency IN ('low', 'normal', 'urgent')),
  ingest_execution_id text,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_quote_source_submission UNIQUE (source, submission_id)
);

CREATE INDEX IF NOT EXISTS idx_quote_requests_email_created
  ON public.quote_requests (lower(customer_email), created_at DESC);

CREATE TABLE IF NOT EXISTS public.notification_outbox (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  quote_request_id uuid NOT NULL UNIQUE
    REFERENCES public.quote_requests(id) ON DELETE CASCADE,
  recipient_email text NOT NULL CHECK (length(btrim(recipient_email)) > 0),
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN (
      'pending',
      'processing',
      'retry_scheduled',
      'reconcile_required',
      'sent',
      'sent_reconciled',
      'manual_review',
      'dead_letter'
    )),
  claim_token uuid,
  locked_until timestamptz,
  worker_execution_id text,
  send_started_at timestamptz,
  send_attempts integer NOT NULL DEFAULT 0 CHECK (send_attempts >= 0),
  max_send_attempts integer NOT NULL DEFAULT 5 CHECK (max_send_attempts > 0),
  reconcile_attempts integer NOT NULL DEFAULT 0 CHECK (reconcile_attempts >= 0),
  max_reconcile_attempts integer NOT NULL DEFAULT 3 CHECK (max_reconcile_attempts > 0),
  next_attempt_at timestamptz NOT NULL DEFAULT now(),
  provider_message_id text,
  last_error_code text,
  sent_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_outbox_claimable
  ON public.notification_outbox (status, next_attempt_at, locked_until)
  WHERE status IN ('pending', 'retry_scheduled', 'reconcile_required', 'processing');

CREATE TABLE IF NOT EXISTS public.quarantine_requests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  reason_code text NOT NULL CHECK (length(btrim(reason_code)) > 0),
  source text,
  has_submission_id boolean NOT NULL DEFAULT false,
  field_errors jsonb NOT NULL DEFAULT '{}'::jsonb,
  payload_sha256 text,
  n8n_execution_id text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.outbox_audit_events (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  outbox_id uuid REFERENCES public.notification_outbox(id) ON DELETE CASCADE,
  event_type text NOT NULL,
  error_code text,
  execution_id text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

-- Enable RLS on all tables (no public/anon/authenticated policies -> deny by default; service_role bypasses RLS)
ALTER TABLE public.quote_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.notification_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.quarantine_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.outbox_audit_events ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.quote_requests FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.notification_outbox FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.quarantine_requests FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.outbox_audit_events FROM PUBLIC, anon, authenticated;

GRANT ALL ON TABLE public.quote_requests TO service_role;
GRANT ALL ON TABLE public.notification_outbox TO service_role;
GRANT ALL ON TABLE public.quarantine_requests TO service_role;
GRANT ALL ON TABLE public.outbox_audit_events TO service_role;
GRANT USAGE, SELECT ON SEQUENCE public.outbox_audit_events_id_seq TO service_role;

-- ----------------------------------------------------------------------------
-- 2. ATOMIC RPC FUNCTIONS (VOLATILE SECURITY DEFINER, explicit search_path)
-- ----------------------------------------------------------------------------

-- 2.1 Ingest quote request + outbox job in ONE atomic ACID transaction.
-- Distinguishes:
--   - created (201): brand new (source, submission_id)
--   - duplicate_ignored (200): same key + identical business payload_hash
--   - payload_conflict (409): same key + DIFFERENT business payload_hash
CREATE OR REPLACE FUNCTION public.ingest_quote_request(
  p_source text,
  p_submission_id text,
  p_customer_name text,
  p_customer_email text,
  p_service_address text,
  p_issue_summary text,
  p_urgency text DEFAULT 'normal',
  p_recipient_email text DEFAULT NULL,
  p_execution_id text DEFAULT NULL
)
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = public, pg_catalog
AS $$
DECLARE
  v_source text := lower(btrim(COALESCE(p_source, '')));
  v_submission_id text := btrim(COALESCE(p_submission_id, ''));
  v_name text := btrim(COALESCE(p_customer_name, ''));
  v_email text := lower(btrim(COALESCE(p_customer_email, '')));
  v_address text := btrim(COALESCE(p_service_address, ''));
  v_issue text := btrim(COALESCE(p_issue_summary, ''));
  v_urgency text := lower(btrim(COALESCE(p_urgency, 'normal')));
  v_recipient text := lower(btrim(COALESCE(p_recipient_email, '')));
  v_payload_hash text;
  v_quote_id uuid;
  v_outbox_id uuid;
  v_existing_hash text;
  v_existing_outbox_status text;
  v_attempt integer := 0;
BEGIN
  IF v_source = '' OR v_submission_id = '' THEN
    RAISE EXCEPTION 'INVALID_ID: source and submission_id must be non-empty';
  END IF;
  IF v_name = '' OR v_email = '' OR v_address = '' OR v_issue = '' OR v_recipient = '' THEN
    RAISE EXCEPTION 'INVALID_PAYLOAD: required fields must be non-empty';
  END IF;
  IF v_urgency NOT IN ('low', 'normal', 'urgent') THEN
    v_urgency := 'normal';
  END IF;

  -- Deterministic hash over normalized business fields (uses built-in pg_catalog.sha256 for stock PG 17 + Supabase portability)
  v_payload_hash := encode(
    pg_catalog.sha256(
      convert_to(
        jsonb_build_object(
          'customer_name', v_name,
          'customer_email', v_email,
          'service_address', v_address,
          'issue_summary', v_issue,
          'urgency', v_urgency
        )::text,
        'UTF8'
      )
    ),
    'hex'
  );

  -- Loop handles the rare READ COMMITTED race where a concurrent uncommitted tx
  -- holds the UNIQUE key and rolls back or commits between INSERT and SELECT.
  LOOP
    v_attempt := v_attempt + 1;

    INSERT INTO public.quote_requests (
      source, submission_id, payload_hash,
      customer_name, customer_email, service_address, issue_summary, urgency,
      ingest_execution_id
    )
    VALUES (
      v_source, v_submission_id, v_payload_hash,
      v_name, v_email, v_address, v_issue, v_urgency,
      p_execution_id
    )
    ON CONFLICT (source, submission_id) DO NOTHING
    RETURNING id INTO v_quote_id;

    IF v_quote_id IS NOT NULL THEN
      -- Same ACID transaction: if outbox insert fails, quote_requests rolls back cleanly
      INSERT INTO public.notification_outbox (
        quote_request_id, recipient_email, status
      )
      VALUES (
        v_quote_id, v_recipient, 'pending'
      )
      RETURNING id INTO v_outbox_id;

      INSERT INTO public.outbox_audit_events (outbox_id, event_type, execution_id, metadata)
      VALUES (
        v_outbox_id,
        'ingested',
        p_execution_id,
        jsonb_build_object('source', v_source, 'urgency', v_urgency)
      );

      RETURN jsonb_build_object(
        'http_status', 201,
        'outcome', 'created',
        'deduplicated', false,
        'quote_request_id', v_quote_id,
        'outbox_id', v_outbox_id,
        'outbox_status', 'pending'
      );
    END IF;

    -- Sequential SELECT (NOT in same CTE) so READ COMMITTED sees the winning committed row
    SELECT qr.id, qr.payload_hash, ob.id, ob.status
      INTO v_quote_id, v_existing_hash, v_outbox_id, v_existing_outbox_status
    FROM public.quote_requests qr
    LEFT JOIN public.notification_outbox ob ON ob.quote_request_id = qr.id
    WHERE qr.source = v_source
      AND qr.submission_id = v_submission_id;

    IF v_quote_id IS NOT NULL THEN
      IF v_existing_hash <> v_payload_hash THEN
        INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
        VALUES (v_outbox_id, 'payload_conflict', 'PAYLOAD_CONFLICT_409', p_execution_id);

        RETURN jsonb_build_object(
          'http_status', 409,
          'outcome', 'payload_conflict',
          'deduplicated', false,
          'quote_request_id', v_quote_id,
          'outbox_id', v_outbox_id,
          'outbox_status', v_existing_outbox_status,
          'message', 'Same (source, submission_id) was already ingested with a different business payload'
        );
      END IF;

      RETURN jsonb_build_object(
        'http_status', 200,
        'outcome', 'duplicate_ignored',
        'deduplicated', true,
        'quote_request_id', v_quote_id,
        'outbox_id', v_outbox_id,
        'outbox_status', v_existing_outbox_status
      );
    END IF;

    EXIT WHEN v_attempt >= 3;
  END LOOP;

  RAISE EXCEPTION 'INGEST_RACE_UNRESOLVED: could not insert or locate row after retries';
END;
$$;

-- 2.2 Quarantine invalid / missing-ID requests without storing cleartext PII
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
BEGIN
  INSERT INTO public.quarantine_requests (
    reason_code, source, has_submission_id, field_errors, payload_sha256, n8n_execution_id
  )
  VALUES (
    COALESCE(NULLIF(btrim(p_reason_code), ''), 'validation_error'),
    NULLIF(lower(btrim(COALESCE(p_source, ''))), ''),
    COALESCE(p_has_submission_id, false),
    COALESCE(p_field_errors, '{}'::jsonb),
    p_payload_sha256,
    p_execution_id
  )
  RETURNING id INTO v_id;

  RETURN jsonb_build_object(
    'quarantine_id', v_id,
    'status', 'quarantined',
    'reason_code', COALESCE(NULLIF(btrim(p_reason_code), ''), 'validation_error')
  );
END;
$$;

-- 2.3 Atomically claim 1 outbox job with fencing claim_token + lease.
-- Decides safe action:
--   - 'send' ONLY if status is pending/retry_scheduled OR expired lease BEFORE send_started_at
--   - 'reconcile' if status is reconcile_required OR expired lease AFTER send_started_at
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
  v_lease interval := make_interval(secs => GREATEST(COALESCE(p_lease_seconds, 90), 10));
BEGIN
  SELECT *
    INTO v_row
  FROM public.notification_outbox
  WHERE (
    status IN ('pending', 'retry_scheduled', 'reconcile_required')
    AND next_attempt_at <= now()
  ) OR (
    status = 'processing'
    AND locked_until IS NOT NULL
    AND locked_until <= now()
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

  IF v_prior_status = 'reconcile_required'
     OR (v_prior_status = 'processing' AND v_row.send_started_at IS NOT NULL) THEN
    v_action := 'reconcile';
  ELSE
    v_action := 'send';
  END IF;

  UPDATE public.notification_outbox
  SET
    status = 'processing',
    claim_token = v_new_token,
    locked_until = now() + v_lease,
    worker_execution_id = p_worker_execution_id,
    updated_at = now()
  WHERE id = v_row.id
  RETURNING * INTO v_row;

  SELECT * INTO v_quote FROM public.quote_requests WHERE id = v_row.quote_request_id;

  INSERT INTO public.outbox_audit_events (outbox_id, event_type, execution_id, metadata)
  VALUES (
    v_row.id,
    'claimed',
    p_worker_execution_id,
    jsonb_build_object(
      'prior_status', v_prior_status,
      'action', v_action,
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
END;
$$;

-- 2.4 Fencing barrier called IMMEDIATELY before Gmail send.
-- Succeeds ONLY if id + claim_token + status='processing' + lease unexpired.
-- Once send_started_at is stamped, any subsequent crash forces reconciliation, never blind send.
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
  v_updated integer;
  v_attempts integer;
BEGIN
  UPDATE public.notification_outbox
  SET
    send_started_at = now(),
    send_attempts = send_attempts + 1,
    updated_at = now()
  WHERE id = p_outbox_id
    AND claim_token = p_claim_token
    AND status = 'processing'
    AND locked_until IS NOT NULL
    AND locked_until > now()
  RETURNING send_attempts INTO v_attempts;

  GET DIAGNOSTICS v_updated = ROW_COUNT;

  IF v_updated = 0 THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'stale_token_rejected', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH', p_execution_id);

    RETURN jsonb_build_object(
      'allowed', false,
      'reason', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH'
    );
  END IF;

  INSERT INTO public.outbox_audit_events (outbox_id, event_type, execution_id, metadata)
  VALUES (p_outbox_id, 'send_started', p_execution_id, jsonb_build_object('send_attempts', v_attempts));

  RETURN jsonb_build_object(
    'allowed', true,
    'outbox_id', p_outbox_id,
    'send_attempts', v_attempts
  );
END;
$$;

-- 2.5 Idempotent completion RPC (safe to retry if complete RPC blips after Gmail returns message_id).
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
  v_target_status text := CASE WHEN COALESCE(p_reconciled, false) THEN 'sent_reconciled' ELSE 'sent' END;
  v_msg_id text := NULLIF(btrim(COALESCE(p_provider_message_id, '')), '');
BEGIN
  IF v_msg_id IS NULL THEN
    RAISE EXCEPTION 'INVALID_MESSAGE_ID: provider_message_id is required to complete outbox job';
  END IF;

  SELECT * INTO v_row FROM public.notification_outbox WHERE id = p_outbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'OUTBOX_NOT_FOUND');
  END IF;

  -- Idempotent retry case: already completed with the same provider_message_id
  IF v_row.status IN ('sent', 'sent_reconciled') AND v_row.provider_message_id = v_msg_id THEN
    RETURN jsonb_build_object(
      'ok', true,
      'idempotent_replay', true,
      'status', v_row.status,
      'provider_message_id', v_row.provider_message_id
    );
  END IF;

  -- Must hold valid active token & unexpired lease (OR reconcile path with valid token)
  IF v_row.status <> 'processing'
     OR v_row.claim_token IS DISTINCT FROM p_claim_token
     OR v_row.locked_until IS NULL
     OR v_row.locked_until <= now() THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'complete_rejected_stale_token', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH', p_execution_id);

    RETURN jsonb_build_object(
      'ok', false,
      'reason', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH',
      'current_status', v_row.status
    );
  END IF;

  UPDATE public.notification_outbox
  SET
    status = v_target_status,
    provider_message_id = v_msg_id,
    sent_at = COALESCE(sent_at, now()),
    locked_until = NULL,
    claim_token = NULL,
    last_error_code = NULL,
    updated_at = now()
  WHERE id = p_outbox_id;

  INSERT INTO public.outbox_audit_events (outbox_id, event_type, execution_id, metadata)
  VALUES (
    p_outbox_id,
    v_target_status,
    p_execution_id,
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

-- 2.6 Failure & Reconciliation handler (NEVER auto-resends on ambiguous timeout or 0-match search).
-- p_failure_kind:
--   'rate_limit_429'        -> retry_scheduled respecting p_retry_after_seconds (only if send was NOT accepted)
--   'transient_pre_send'    -> retry_scheduled with exponential backoff (clears send_started_at ONLY for explicit pre-accept 429/503)
--   'ambiguous_timeout'     -> reconcile_required (NEVER blind-resends!)
--   'reconcile_not_found'   -> increments reconcile_attempts; bounded retry or escalates to manual_review (NEVER auto-resends!)
--   'reconcile_multiple'    -> immediate manual_review (duplicate alert detected!)
--   'reconcile_search_error'-> increments reconcile_attempts; bounded retry or escalates to manual_review
--   'permanent'             -> dead_letter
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
SET search_path = public
AS $$
DECLARE
  v_row public.notification_outbox%ROWTYPE;
  v_new_status text;
  v_delay_sec integer := 30;
  v_rec_attempts integer;
  v_clear_send_started boolean := false;
BEGIN
  SELECT * INTO v_row FROM public.notification_outbox WHERE id = p_outbox_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('ok', false, 'reason', 'OUTBOX_NOT_FOUND');
  END IF;

  IF v_row.status <> 'processing'
     OR v_row.claim_token IS DISTINCT FROM p_claim_token
     OR v_row.locked_until IS NULL
     OR v_row.locked_until <= now() THEN
    INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
    VALUES (p_outbox_id, 'failure_update_rejected_stale_token', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH', p_execution_id);

    RETURN jsonb_build_object('ok', false, 'reason', 'LEASE_EXPIRED_OR_TOKEN_MISMATCH');
  END IF;

  v_rec_attempts := v_row.reconcile_attempts;

  IF p_failure_kind IN ('rate_limit_429', 'transient_pre_send') THEN
    IF v_row.send_attempts >= v_row.max_send_attempts THEN
      v_new_status := 'dead_letter';
    ELSE
      v_new_status := 'retry_scheduled';
      v_delay_sec := GREATEST(
        COALESCE(p_retry_after_seconds, (15 * (2 ^ LEAST(v_row.send_attempts, 5)))::integer),
        5
      );
      -- Explicit Gmail 429/503 rejection means message was NOT accepted; safe to allow future send
      v_clear_send_started := true;
    END IF;

  ELSIF p_failure_kind = 'ambiguous_timeout' THEN
    -- Gmail may have accepted the message -> MUST reconcile, NEVER blind resend
    v_new_status := 'reconcile_required';
    v_delay_sec := 20;

  ELSIF p_failure_kind IN ('reconcile_not_found', 'reconcile_search_error') THEN
    v_rec_attempts := v_row.reconcile_attempts + 1;
    IF v_rec_attempts >= v_row.max_reconcile_attempts THEN
      v_new_status := 'manual_review';
    ELSE
      v_new_status := 'reconcile_required';
      v_delay_sec := GREATEST(COALESCE(p_retry_after_seconds, 30 * v_rec_attempts), 15);
    END IF;

  ELSIF p_failure_kind = 'reconcile_multiple' THEN
    v_rec_attempts := v_row.reconcile_attempts + 1;
    v_new_status := 'manual_review';

  ELSE
    v_new_status := 'dead_letter';
  END IF;

  UPDATE public.notification_outbox
  SET
    status = v_new_status,
    reconcile_attempts = v_rec_attempts,
    send_started_at = CASE WHEN v_clear_send_started THEN NULL ELSE send_started_at END,
    next_attempt_at = CASE
      WHEN v_new_status IN ('retry_scheduled', 'reconcile_required')
        THEN now() + make_interval(secs => v_delay_sec)
      ELSE next_attempt_at
    END,
    locked_until = NULL,
    claim_token = NULL,
    last_error_code = left(COALESCE(NULLIF(btrim(p_error_code), ''), p_failure_kind), 120),
    updated_at = now()
  WHERE id = p_outbox_id;

  INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id, metadata)
  VALUES (
    p_outbox_id,
    'failed_' || p_failure_kind,
    left(COALESCE(p_error_code, p_failure_kind), 120),
    p_execution_id,
    jsonb_build_object(
      'new_status', v_new_status,
      'delay_seconds', v_delay_sec,
      'send_attempts', v_row.send_attempts,
      'reconcile_attempts', v_rec_attempts
    )
  );

  RETURN jsonb_build_object(
    'ok', true,
    'status', v_new_status,
    'delay_seconds', v_delay_sec,
    'send_attempts', v_row.send_attempts,
    'reconcile_attempts', v_rec_attempts
  );
END;
$$;

-- Strict RPC permissions: REVOKE from PUBLIC, anon, authenticated; GRANT ONLY to service_role
REVOKE ALL ON FUNCTION public.ingest_quote_request(text,text,text,text,text,text,text,text,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.quarantine_invalid_request(text,text,boolean,jsonb,text,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.claim_outbox_job(text,integer) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.mark_send_started(uuid,uuid,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.complete_outbox_job(uuid,uuid,text,boolean,text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.handle_outbox_failure(uuid,uuid,text,text,integer,text) FROM PUBLIC, anon, authenticated;

GRANT EXECUTE ON FUNCTION public.ingest_quote_request(text,text,text,text,text,text,text,text,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.quarantine_invalid_request(text,text,boolean,jsonb,text,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.claim_outbox_job(text,integer) TO service_role;
GRANT EXECUTE ON FUNCTION public.mark_send_started(uuid,uuid,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.complete_outbox_job(uuid,uuid,text,boolean,text) TO service_role;
GRANT EXECUTE ON FUNCTION public.handle_outbox_failure(uuid,uuid,text,text,integer,text) TO service_role;
