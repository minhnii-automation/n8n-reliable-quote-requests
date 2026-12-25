-- ============================================================================
-- Flagship #1 Migration 002: Adversarial Red-Team Hardening
-- Closes EVERY finding discovered by the 77-case fuzz suite + PG 17.12 audit:
--   1. State-machine invariants via claim_action + CHECK constraints
--   2. Reclaim crash-loop breaker (reclaim_count / max_reclaims -> manual_review)
--   3. clock_timestamp() for ALL lease comparisons (fixes lock-wait lease bypass)
--   4. Double mark_send_started prevention (send_started_at IS NULL + claim_action='send')
--   5. Non-existent outbox_id returns clean OUTBOX_NOT_FOUND (zero FK 23503 crash)
--   6. Strict lease (10..600s) & Retry-After cap (>3600s -> manual_review)
--   7. Reconcile path can NEVER clear send_started_at or flip back to send
--   8. auth_error (401/403) -> manual_review (never dead_letter)
--   9. Unique (lower(recipient_email), provider_message_id) per mailbox
--  10. DB-level CHECK length/control-char/email/ASCII submission_id + NFC normalization
--  11. Idempotent quarantine_invalid_request by n8n_execution_id + renamed payload_fingerprint
--  12. Built-in pg_catalog.sha256(convert_to(..., 'UTF8')) for stock PG 17 + Supabase portability
--
-- UPGRADE PREFLIGHT (when upgrading an existing DB with live rows):
--   1. Pause WF2/WF3 callers and wait for all status='processing' rows to finish or reconcile
--      (existing processing rows with claim_action IS NULL will violate chk_outbox_processing_lock).
--   2. Check & clean any duplicate non-null n8n_execution_id in public.quarantine_requests
--      before creating uq_quarantine_n8n_execution_id.
--   3. Verify existing quote_requests/notification_outbox rows pass length/email CHECK constraints.
-- ============================================================================

-- 1. Table hardening: notification_outbox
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

-- 2. Table hardening: quote_requests (defense-in-depth format, length, control-char guards)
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

-- 3. Table hardening: quarantine_requests (rename misleading payload_sha256 + idempotent execution_id)
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = 'public' AND table_name = 'quarantine_requests' AND column_name = 'payload_sha256'
  ) THEN
    ALTER TABLE public.quarantine_requests RENAME COLUMN payload_sha256 TO payload_fingerprint;
  END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_quarantine_n8n_execution_id
  ON public.quarantine_requests (n8n_execution_id)
  WHERE n8n_execution_id IS NOT NULL;

-- 4. Hardened RPC 2.1: ingest_quote_request (NFC normalization, strict validation, no urgency coercion)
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
  v_name text := normalize(btrim(COALESCE(p_customer_name, '')), NFC);
  v_email text := lower(btrim(COALESCE(p_customer_email, '')));
  v_address text := normalize(btrim(COALESCE(p_service_address, '')), NFC);
  v_issue text := normalize(btrim(COALESCE(p_issue_summary, '')), NFC);
  v_raw_urgency text := btrim(COALESCE(p_urgency, ''));
  v_urgency text;
  v_recipient text := lower(btrim(COALESCE(p_recipient_email, '')));
  v_payload_hash text;
  v_quote_id uuid;
  v_outbox_id uuid;
  v_existing_hash text;
  v_existing_outbox_status text;
  v_attempt integer := 0;
BEGIN
  IF v_source = '' OR length(v_source) > 64 OR v_source !~ '^[a-z0-9._-]+$' THEN
    RAISE EXCEPTION 'INVALID_SOURCE: source must be 1..64 lowercase ASCII slug chars';
  END IF;
  IF v_submission_id = '' OR length(v_submission_id) > 128 OR v_submission_id !~ '^[!-~]+$' THEN
    RAISE EXCEPTION 'INVALID_ID: submission_id must be 1..128 printable ASCII chars without spaces or control chars';
  END IF;
  IF v_name = '' OR length(v_name) > 200 OR v_name ~ E'[\\x01-\\x1f\\x7f]' THEN
    RAISE EXCEPTION 'INVALID_PAYLOAD: customer_name must be 1..200 chars with no control chars';
  END IF;
  IF length(v_email) < 5 OR length(v_email) > 254
     OR v_email ~ E'[\\x01-\\x1f\\x7f\\s,;<>()\\[\\]\\\\"]'
     OR position('..' in v_email) > 0
     OR v_email !~ '^[^@]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$' THEN
    RAISE EXCEPTION 'INVALID_EMAIL: customer_email must be a valid single email address';
  END IF;
  IF length(v_recipient) < 5 OR length(v_recipient) > 254
     OR v_recipient ~ E'[\\x01-\\x1f\\x7f\\s,;<>()\\[\\]\\\\"]'
     OR position('..' in v_recipient) > 0
     OR v_recipient !~ '^[^@]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$' THEN
    RAISE EXCEPTION 'INVALID_RECIPIENT: recipient_email must be a valid single email address';
  END IF;
  IF v_address = '' OR length(v_address) > 400 OR v_address ~ E'[\\x01-\\x1f\\x7f]' THEN
    RAISE EXCEPTION 'INVALID_PAYLOAD: service_address must be 1..400 chars with no control chars';
  END IF;
  IF v_issue = '' OR length(v_issue) > 2000 OR v_issue ~ E'[\\x01-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f]' THEN
    RAISE EXCEPTION 'INVALID_PAYLOAD: issue_summary must be 1..2000 chars with no disallowed control chars';
  END IF;

  IF v_raw_urgency = '' THEN
    v_urgency := 'normal';
  ELSE
    v_urgency := lower(v_raw_urgency);
    IF v_urgency NOT IN ('low', 'normal', 'urgent') THEN
      RAISE EXCEPTION 'INVALID_URGENCY: urgency must be one of low, normal, urgent';
    END IF;
  END IF;

  -- Deterministic hash over NFC-normalized business fields (portable built-in pg_catalog.sha256)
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
      NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), '')
    )
    ON CONFLICT (source, submission_id) DO NOTHING
    RETURNING id INTO v_quote_id;

    IF v_quote_id IS NOT NULL THEN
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
        NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), ''),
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

    SELECT qr.id, qr.payload_hash, ob.id, ob.status
      INTO v_quote_id, v_existing_hash, v_outbox_id, v_existing_outbox_status
    FROM public.quote_requests qr
    LEFT JOIN public.notification_outbox ob ON ob.quote_request_id = qr.id
    WHERE qr.source = v_source
      AND qr.submission_id = v_submission_id;

    IF v_quote_id IS NOT NULL THEN
      IF v_existing_hash <> v_payload_hash THEN
        INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
        VALUES (v_outbox_id, 'payload_conflict', 'PAYLOAD_CONFLICT_409', NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), ''));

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

-- 5. Hardened RPC 2.2: quarantine_invalid_request (idempotent on n8n_execution_id, stores in payload_fingerprint)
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

-- 6. Hardened RPC 2.3: claim_outbox_job (clock_timestamp(), lease cap 10..600s, claim_action, crash-loop breaker)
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

-- 7. Hardened RPC 2.4: mark_send_started (lock first, clock_timestamp(), no FK crash, single-start per attempt, action='send' only)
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

-- 8. Hardened RPC 2.5: complete_outbox_job (clock_timestamp(), requires send_started_at + matching claim_action, clears claim_action)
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

-- 9. Hardened RPC 2.6: handle_outbox_failure (clock_timestamp(), reconcile NEVER clears send_started_at, auth_error -> manual_review, retry_after cap)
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
  v_now timestamptz;
  v_kind text := lower(btrim(COALESCE(p_failure_kind, 'permanent')));
  v_err_code text := left(COALESCE(NULLIF(btrim(COALESCE(p_error_code, '')), ''), v_kind), 120);
  v_new_status text;
  v_delay_sec integer := 30;
  v_rec_attempts integer;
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

  -- CRITICAL INVARIANT: A reconcile claim can NEVER clear send_started_at or revert to send!
  IF v_row.claim_action = 'reconcile' AND v_kind IN ('rate_limit_429', 'transient_pre_send') THEN
    v_kind := 'reconcile_search_error';
    v_err_code := 'RECONCILE_GUARD_BLOCKED_RESEND';
  END IF;

  v_rec_attempts := v_row.reconcile_attempts;

  IF v_kind IN ('rate_limit_429', 'transient_pre_send') THEN
    IF p_retry_after_seconds IS NOT NULL AND p_retry_after_seconds > 3600 THEN
      -- Wait window exceeds 1-hour policy cap -> escalate to manual_review (never retry early, never sleep for months)
      v_new_status := 'manual_review';
      v_delay_sec := 0;
      v_clear_send_started := false;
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
      -- Explicit pre-accept 429/rejection on a 'send' claim -> safe to allow future send
      v_clear_send_started := true;
    END IF;

  ELSIF v_kind = 'auth_error' THEN
    -- Operational credential/permission issue (401 / 403 domainPolicy) -> operator review, NEVER dead-letter
    v_new_status := 'manual_review';
    v_delay_sec := 0;

  ELSIF v_kind = 'ambiguous_timeout' THEN
    v_new_status := 'reconcile_required';
    v_delay_sec := 20;

  ELSIF v_kind IN ('reconcile_not_found', 'reconcile_search_error') THEN
    v_rec_attempts := v_row.reconcile_attempts + 1;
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

  ELSE
    v_new_status := 'dead_letter';
    v_delay_sec := 0;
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
      'reconcile_attempts', v_rec_attempts
    )
  );

  RETURN jsonb_build_object(
    'ok', true,
    'status', v_new_status,
    'delay_seconds', v_delay_sec,
    'send_attempts', v_row.send_attempts,
    'reconcile_attempts', v_rec_attempts,
    'error_code', v_err_code
  );
END;
$$;

-- Re-assert strict service_role-only permissions on ALL 6 RPCs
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
