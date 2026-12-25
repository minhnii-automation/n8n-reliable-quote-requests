-- 5. Protection.
--  1. New requests are saved together with their email job. Same content under a new id, and floods, are handled here.
--  2. Orders stopped by a refused Gmail login continue by themselves once the login works.
--  3. Supabase checks that n8n answers and tells Discord directly when it does not.
--  4. Customer details are deleted 90 days after the email was sent.
--  5. switch_on_checks() starts all the checks. Call it last, once the n8n workflows are published.

CREATE INDEX IF NOT EXISTS idx_quote_requests_created_at ON public.quote_requests (created_at);
CREATE INDEX IF NOT EXISTS idx_quote_requests_content ON public.quote_requests (source, payload_hash, created_at);
CREATE INDEX IF NOT EXISTS idx_outbox_audit_type_time ON public.outbox_audit_events (event_type, created_at);

-- 1. Intake -----------------------------------------------------------------------------------------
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
    RAISE EXCEPTION 'INVALID_ID: submission_id must be 1..128 printable ASCII chars';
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
    RAISE EXCEPTION 'INVALID_PAYLOAD: issue_summary must be 1..2000 chars';
  END IF;

  IF v_raw_urgency = '' THEN
    v_urgency := 'normal';
  ELSE
    v_urgency := lower(v_raw_urgency);
    IF v_urgency NOT IN ('low', 'normal', 'urgent') THEN
      RAISE EXCEPTION 'INVALID_URGENCY: urgency must be low, normal, or urgent';
    END IF;
  END IF;

  v_payload_hash := encode(sha256(convert_to(jsonb_build_object(
        'customer_name', v_name,
        'customer_email', v_email,
        'service_address', v_address,
        'issue_summary', v_issue,
        'urgency', v_urgency
      )::text, 'UTF8')), 'hex');

  -- A form should reuse its submission_id when it retries. If the same content arrives under a new id
  -- within 10 minutes, keep one request and one email.
  IF NOT EXISTS (SELECT 1 FROM public.quote_requests qr WHERE qr.source = v_source AND qr.submission_id = v_submission_id) THEN
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('quote:' || v_source || ':' || v_payload_hash, 0));
    SELECT qr.id, ob.id, ob.status
      INTO v_quote_id, v_outbox_id, v_existing_outbox_status
    FROM public.quote_requests qr
    LEFT JOIN public.notification_outbox ob ON ob.quote_request_id = qr.id
    WHERE qr.source = v_source AND qr.payload_hash = v_payload_hash AND qr.submission_id <> v_submission_id
      AND qr.created_at > clock_timestamp() - interval '10 minutes'
    ORDER BY qr.created_at
    LIMIT 1;
    IF v_quote_id IS NOT NULL THEN
      INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
      VALUES (v_outbox_id, 'same_content_new_id', 'DUPLICATE_CONTENT', NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), ''));
      RETURN jsonb_build_object('http_status', 200, 'outcome', 'duplicate_ignored', 'deduplicated', true, 'quote_request_id', v_quote_id, 'outbox_id', v_outbox_id, 'outbox_status', v_existing_outbox_status);
    END IF;

    -- Flood guard: at most 100 new requests in 10 minutes. The sender gets 429 and can retry later.
    IF (SELECT count(*) FROM public.quote_requests qr WHERE qr.created_at > clock_timestamp() - interval '10 minutes') >= 100 THEN
      INSERT INTO public.outbox_audit_events (event_type, error_code)
      SELECT 'flood_refused', 'FLOOD_429'
      WHERE NOT EXISTS (
        SELECT 1 FROM public.outbox_audit_events e
        WHERE e.event_type = 'flood_refused' AND e.created_at > clock_timestamp() - interval '10 minutes'
      );
      RETURN jsonb_build_object('http_status', 429, 'outcome', 'rate_limited', 'deduplicated', false);
    END IF;
  END IF;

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
      INSERT INTO public.notification_outbox (quote_request_id, recipient_email, status)
      VALUES (v_quote_id, v_recipient, 'pending')
      RETURNING id INTO v_outbox_id;

      INSERT INTO public.outbox_audit_events (outbox_id, event_type, execution_id, metadata)
      VALUES (v_outbox_id, 'ingested', NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), ''), jsonb_build_object('source', v_source, 'urgency', v_urgency));

      RETURN jsonb_build_object('http_status', 201, 'outcome', 'created', 'deduplicated', false, 'quote_request_id', v_quote_id, 'outbox_id', v_outbox_id, 'outbox_status', 'pending');
    END IF;

    SELECT qr.id, qr.payload_hash, ob.id, ob.status
      INTO v_quote_id, v_existing_hash, v_outbox_id, v_existing_outbox_status
    FROM public.quote_requests qr
    LEFT JOIN public.notification_outbox ob ON ob.quote_request_id = qr.id
    WHERE qr.source = v_source AND qr.submission_id = v_submission_id;

    IF v_quote_id IS NOT NULL THEN
      IF v_existing_hash <> v_payload_hash THEN
        INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code, execution_id)
        VALUES (v_outbox_id, 'payload_conflict', 'PAYLOAD_CONFLICT_409', NULLIF(left(btrim(COALESCE(p_execution_id, '')), 120), ''));
        RETURN jsonb_build_object('http_status', 409, 'outcome', 'payload_conflict', 'deduplicated', false, 'quote_request_id', v_quote_id, 'outbox_id', v_outbox_id, 'outbox_status', v_existing_outbox_status, 'message', 'Same (source, submission_id) was already ingested with a different business payload');
      END IF;
      RETURN jsonb_build_object('http_status', 200, 'outcome', 'duplicate_ignored', 'deduplicated', true, 'quote_request_id', v_quote_id, 'outbox_id', v_outbox_id, 'outbox_status', v_existing_outbox_status);
    END IF;

    EXIT WHEN v_attempt >= 3;
  END LOOP;
  RAISE EXCEPTION 'INGEST_RACE_UNRESOLVED';
END;
$$;

-- 2. Continue after a Gmail login problem -------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.resume_after_login_error()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_now timestamptz := clock_timestamp();
  v_resumed integer;
  v_realert integer;
BEGIN
  -- Google refused the login, so nothing was sent: try again, hourly, for 7 days.
  -- If an earlier send was unclear (send_started_at is set), only look in Gmail Sent. Never send blindly.
  WITH moved AS (
    UPDATE public.notification_outbox o
    SET status = CASE WHEN o.send_started_at IS NULL THEN 'pending' ELSE 'reconcile_required' END,
        next_attempt_at = v_now - interval '2 minutes',
        send_attempts = CASE WHEN o.send_started_at IS NULL THEN 0 ELSE o.send_attempts END,
        reconcile_attempts = 0,
        reclaim_count = 0,
        updated_at = v_now
    WHERE o.status = 'manual_review'
      AND o.last_error_code LIKE '%AUTH\_ERROR'
      AND o.updated_at <= v_now - interval '50 minutes'
      AND o.created_at > v_now - interval '7 days'
    RETURNING o.id
  )
  INSERT INTO public.outbox_audit_events (outbox_id, event_type, error_code)
  SELECT id, 'auto_resumed', 'LOGIN_ERROR_RETRY' FROM moved;
  GET DIAGNOSTICS v_resumed = ROW_COUNT;

  -- The owner was told once. Tell them again if the order now needs a person.
  DELETE FROM public.outbox_owner_alerts a
  USING public.notification_outbox o
  WHERE a.outbox_id = o.id
    AND a.status = 'sent'
    AND o.status IN ('manual_review', 'dead_letter')
    AND (o.last_error_code IS NULL OR o.last_error_code NOT LIKE '%AUTH\_ERROR' OR o.created_at <= v_now - interval '7 days')
    AND EXISTS (
      SELECT 1 FROM public.outbox_audit_events e
      WHERE e.outbox_id = o.id AND e.event_type = 'auto_resumed' AND e.created_at > a.sent_at
    );
  GET DIAGNOSTICS v_realert = ROW_COUNT;
  RETURN jsonb_build_object('resumed', v_resumed, 'alert_again', v_realert);
END;
$$;

-- 3. Watch n8n from outside n8n -----------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.n8n_watch (
  only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
  probed_at timestamptz,
  intake_request_id bigint,
  dispatch_request_id bigint,
  last_intake_http integer,
  last_dispatch_http integer,
  fails integer NOT NULL DEFAULT 0,
  down_since timestamptz,
  down_alerted_at timestamptz,
  flood_alerted_at timestamptz,
  alert_kind text CHECK (alert_kind IN ('down', 'up', 'flood')),
  alert_request_id bigint,
  alert_last_http integer
);
INSERT INTO public.n8n_watch DEFAULT VALUES ON CONFLICT DO NOTHING;
ALTER TABLE public.n8n_watch ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.n8n_watch FROM PUBLIC, anon, authenticated;
GRANT SELECT ON TABLE public.n8n_watch TO service_role;

CREATE OR REPLACE FUNCTION public.watch_n8n()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  c_base constant text := 'https://YOUR_N8N_ADDRESS/webhook/';
  v_now timestamptz := clock_timestamp();
  w public.n8n_watch%ROWTYPE;
  v_url text;
  v_kind text;
  v_text text;
BEGIN
  SELECT * INTO w FROM public.n8n_watch FOR UPDATE SKIP LOCKED;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('checked', false, 'reason', 'ALREADY_RUNNING');
  END IF;

  -- Did Discord accept the last message? Only then is it counted as delivered.
  IF w.alert_request_id IS NOT NULL THEN
    w.alert_last_http := (SELECT r.status_code FROM net._http_response r WHERE r.id = w.alert_request_id);
    IF w.alert_last_http BETWEEN 200 AND 299 THEN
      IF w.alert_kind = 'down' THEN w.down_alerted_at := v_now;
      ELSIF w.alert_kind = 'up' THEN w.down_alerted_at := NULL;
      ELSE w.flood_alerted_at := v_now;
      END IF;
    END IF;
    w.alert_request_id := NULL;
    w.alert_kind := NULL;
  END IF;

  -- Both doors are called without a key. A live workflow refuses with 403 and uses no n8n run.
  -- Answers older than an hour are ignored: they say nothing about now.
  IF w.probed_at > v_now - interval '1 hour' THEN
    w.last_intake_http := (SELECT r.status_code FROM net._http_response r WHERE r.id = w.intake_request_id);
    w.last_dispatch_http := (SELECT r.status_code FROM net._http_response r WHERE r.id = w.dispatch_request_id);
    IF w.last_intake_http = 403 AND w.last_dispatch_http = 403 THEN
      w.fails := 0;
      w.down_since := NULL;
    ELSE
      w.fails := w.fails + 1;
      w.down_since := COALESCE(w.down_since, w.probed_at);
    END IF;
  END IF;

  IF w.fails >= 2 AND w.down_alerted_at IS NULL THEN
    v_kind := 'down';
    v_text := '[Quote requests] n8n is not answering, so new quote requests are not getting in. Requests already saved are safe and will be emailed when n8n is back. Open n8n and check that it is running and the workflows are published.';
  ELSIF w.fails = 0 AND w.down_alerted_at IS NOT NULL THEN
    v_kind := 'up';
    v_text := '[Quote requests] n8n is answering again. Requests refused while it was down must be sent again.';
  ELSIF (w.flood_alerted_at IS NULL OR w.flood_alerted_at < v_now - interval '1 hour')
    AND EXISTS (SELECT 1 FROM public.outbox_audit_events e WHERE e.event_type = 'flood_refused' AND e.created_at > v_now - interval '15 minutes') THEN
    v_kind := 'flood';
    v_text := '[Quote requests] More than 100 new requests in 10 minutes. Extra ones are told to try again later. If this is not real demand, change the intake key.';
  END IF;

  IF v_kind IS NOT NULL THEN
    SELECT s.decrypted_secret INTO v_url FROM vault.decrypted_secrets s WHERE s.name = 'discord_alert_url';
    IF v_url ~ '^https://(canary\.|ptb\.)?discord(app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+$' THEN
      w.alert_kind := v_kind;
      SELECT net.http_post(
        url := v_url,
        body := jsonb_build_object('content', v_text, 'allowed_mentions', jsonb_build_object('parse', '[]'::jsonb)),
        params := '{}'::jsonb,
        headers := '{"Content-Type": "application/json"}'::jsonb,
        timeout_milliseconds := 15000
      ) INTO w.alert_request_id;
    ELSE
      RAISE WARNING 'discord_alert_url is missing from Vault or is not a Discord webhook link. Message not sent: %', v_kind;
    END IF;
  END IF;

  SELECT net.http_post(url := c_base || 'quote-intake', body := '{}'::jsonb, params := '{}'::jsonb,
    headers := '{"Content-Type": "application/json"}'::jsonb, timeout_milliseconds := 20000) INTO w.intake_request_id;
  SELECT net.http_post(url := c_base || 'quote-dispatch', body := '{}'::jsonb, params := '{}'::jsonb,
    headers := '{"Content-Type": "application/json"}'::jsonb, timeout_milliseconds := 20000) INTO w.dispatch_request_id;
  w.probed_at := v_now;

  UPDATE public.n8n_watch SET
    probed_at = w.probed_at, intake_request_id = w.intake_request_id, dispatch_request_id = w.dispatch_request_id,
    last_intake_http = w.last_intake_http, last_dispatch_http = w.last_dispatch_http,
    fails = w.fails, down_since = w.down_since, down_alerted_at = w.down_alerted_at, flood_alerted_at = w.flood_alerted_at,
    alert_kind = w.alert_kind, alert_request_id = w.alert_request_id, alert_last_http = w.alert_last_http;

  RETURN jsonb_build_object('checked', true, 'fails', w.fails, 'message', v_kind, 'message_sent', w.alert_request_id IS NOT NULL);
END;
$$;

-- 4. Delete old customer details ------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.delete_old_customer_data()
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  c_keep constant interval := interval '90 days';
  v_quotes integer;
  v_bad integer;
  v_events integer;
BEGIN
  -- Only requests whose email went out. Anything unsent stays until a person has dealt with it.
  DELETE FROM public.quote_requests q
  USING public.notification_outbox o
  WHERE o.quote_request_id = q.id
    AND o.status IN ('sent', 'sent_reconciled')
    AND o.sent_at < now() - c_keep;
  GET DIAGNOSTICS v_quotes = ROW_COUNT;
  DELETE FROM public.quarantine_requests WHERE created_at < now() - c_keep;
  GET DIAGNOSTICS v_bad = ROW_COUNT;
  DELETE FROM public.outbox_audit_events WHERE outbox_id IS NULL AND created_at < now() - c_keep;
  GET DIAGNOSTICS v_events = ROW_COUNT;
  RETURN jsonb_build_object('quotes', v_quotes, 'quarantined', v_bad, 'events', v_events);
END;
$$;

-- 5. Switch on the checks -------------------------------------------------------------------------------
-- Not started here: before n8n is ready, Supabase would report that n8n is not answering. Times are UTC.
CREATE OR REPLACE FUNCTION public.switch_on_checks()
RETURNS text
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
  PERFORM cron.schedule('quote-wake-sender', '*/5 * * * *', 'SELECT public.wake_dispatcher_if_due();');
  PERFORM cron.schedule('quote-watch-n8n', '2-57/5 * * * *', 'SELECT public.watch_n8n();');
  PERFORM cron.schedule('quote-resume-after-login', '8 * * * *', 'SELECT public.resume_after_login_error();');
  PERFORM cron.schedule('quote-delete-old-data', '27 20 * * *', 'SELECT public.delete_old_customer_data();');
  PERFORM cron.schedule('quote-trim-history', '17 20 * * *', $job$DELETE FROM cron.job_run_details WHERE end_time < now() - interval '7 days'; DELETE FROM public.dispatch_wakeups WHERE woken_at < now() - interval '90 days';$job$);
  RETURN 'Checks are on';
END;
$$;

REVOKE ALL ON FUNCTION public.switch_on_checks() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.resume_after_login_error() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.watch_n8n() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.delete_old_customer_data() FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON FUNCTION public.ingest_quote_request(text,text,text,text,text,text,text,text,text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.ingest_quote_request(text,text,text,text,text,text,text,text,text) TO service_role;
