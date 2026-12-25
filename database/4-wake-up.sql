-- Supabase watches for leftover work and wakes the n8n dispatcher only when there is some.
-- New orders do not depend on this: the intake workflow starts the dispatcher directly.
CREATE EXTENSION IF NOT EXISTS pg_net WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS pg_cron;

CREATE TABLE IF NOT EXISTS public.dispatch_wakeups (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  woken_at timestamptz NOT NULL DEFAULT now(),
  due_orders integer NOT NULL,
  due_alerts integer NOT NULL,
  request_id bigint,
  http_status integer,
  http_error text
);
CREATE INDEX IF NOT EXISTS idx_dispatch_wakeups_woken_at ON public.dispatch_wakeups (woken_at DESC);
ALTER TABLE public.dispatch_wakeups ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.dispatch_wakeups FROM PUBLIC, anon, authenticated;
GRANT SELECT ON TABLE public.dispatch_wakeups TO service_role;

CREATE OR REPLACE FUNCTION public.wake_dispatcher_if_due()
RETURNS jsonb
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  v_now timestamptz := clock_timestamp();
  v_orders integer;
  v_alerts integer;
  v_last timestamptz;
  v_recent integer;
  v_wait interval;
  v_key text;
  v_request_id bigint;
BEGIN
  -- One checker at a time.
  IF NOT pg_catalog.pg_try_advisory_xact_lock(pg_catalog.hashtext('flagship1_wake_dispatcher')) THEN
    RETURN jsonb_build_object('woken', false, 'reason', 'ALREADY_RUNNING');
  END IF;

  -- Keep the answer of earlier calls, because pg_net forgets it after a few hours.
  UPDATE public.dispatch_wakeups w
  SET http_status = r.status_code,
      http_error = CASE WHEN r.timed_out THEN 'TIMEOUT' WHEN r.error_msg IS NOT NULL THEN 'NETWORK_ERROR' END
  FROM net._http_response r
  WHERE r.id = w.request_id AND w.http_status IS NULL AND w.http_error IS NULL;

  -- Same rule as claim_outbox_job, with one minute of grace so fresh orders are left to the intake workflow.
  SELECT count(*) INTO v_orders
  FROM public.notification_outbox o
  WHERE (o.status IN ('pending', 'retry_scheduled', 'reconcile_required') AND o.next_attempt_at <= v_now - interval '1 minute')
     OR (o.status = 'processing' AND o.locked_until <= v_now - interval '1 minute');

  -- Same rule as claim_due_owner_alerts.
  SELECT count(*) INTO v_alerts
  FROM public.notification_outbox o
  WHERE (
      (o.status IN ('manual_review', 'dead_letter') AND o.updated_at <= v_now - interval '1 minute')
      OR (o.status IN ('pending', 'processing', 'retry_scheduled', 'reconcile_required') AND o.created_at <= v_now - interval '60 minutes')
    )
    AND NOT EXISTS (
      SELECT 1 FROM public.outbox_owner_alerts a
      WHERE a.outbox_id = o.id
        AND (a.status = 'sent' OR (a.status = 'sending' AND a.locked_until > v_now))
    );

  IF v_orders = 0 AND v_alerts = 0 THEN
    RETURN jsonb_build_object('woken', false, 'reason', 'NOTHING_DUE');
  END IF;

  -- If waking does not clear the work, slow down to every 30 minutes (at most about 48 a day).
  SELECT max(w.woken_at), count(*) INTO v_last, v_recent
  FROM public.dispatch_wakeups w
  WHERE w.woken_at > v_now - interval '6 hours';
  v_wait := CASE WHEN v_recent >= 6 THEN interval '29 minutes' ELSE interval '4 minutes' END;
  IF v_last IS NOT NULL AND v_last > v_now - v_wait THEN
    RETURN jsonb_build_object('woken', false, 'reason', 'WAITING', 'due_orders', v_orders, 'due_alerts', v_alerts);
  END IF;

  SELECT s.decrypted_secret INTO v_key FROM vault.decrypted_secrets s WHERE s.name = 'n8n_dispatch_key';
  IF v_key IS NULL OR v_key = '' THEN
    RAISE EXCEPTION 'n8n_dispatch_key is missing from Vault';
  END IF;

  SELECT net.http_post(
    url := 'https://YOUR_N8N_ADDRESS/webhook/flagship1-dispatch-worker',
    body := '{}'::jsonb,
    params := '{}'::jsonb,
    headers := jsonb_build_object('Content-Type', 'application/json', 'X-Dispatch-Key', v_key),
    timeout_milliseconds := 60000
  ) INTO v_request_id;

  INSERT INTO public.dispatch_wakeups (woken_at, due_orders, due_alerts, request_id)
  VALUES (v_now, v_orders, v_alerts, v_request_id);

  RETURN jsonb_build_object('woken', true, 'due_orders', v_orders, 'due_alerts', v_alerts);
END;
$$;
REVOKE ALL ON FUNCTION public.wake_dispatcher_if_due() FROM PUBLIC, anon, authenticated, service_role;

-- Switch on only after the key is in both places: Vault secret "n8n_dispatch_key" and the
-- n8n Header Auth credential "Dispatch key" (header X-Dispatch-Key).
SELECT cron.schedule('flagship1-wake-dispatcher', '*/5 * * * *', 'SELECT public.wake_dispatcher_if_due();');
-- Keep the watcher's own history small.
SELECT cron.schedule('flagship1-trim-watch-history', '17 20 * * *', $$DELETE FROM cron.job_run_details WHERE end_time < now() - interval '7 days'; DELETE FROM public.dispatch_wakeups WHERE woken_at < now() - interval '90 days';$$);
