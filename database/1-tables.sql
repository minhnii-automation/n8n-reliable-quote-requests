-- 1. Tables: quote requests, email jobs, refused requests and a history of events.
-- Row level security is on with no policies, so only the service role can read or write.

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
  payload_fingerprint text,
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
