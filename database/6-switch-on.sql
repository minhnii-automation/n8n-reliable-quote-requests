-- 6. Switch on the checks. Run this last, after the three n8n workflows are published.
-- Before that, Supabase would report on Discord that n8n is not answering. Safe to run again. Times are UTC.
SELECT cron.schedule('quote-wake-sender', '*/5 * * * *', 'SELECT public.wake_dispatcher_if_due();');
SELECT cron.schedule('quote-watch-n8n', '2-57/5 * * * *', 'SELECT public.watch_n8n();');
SELECT cron.schedule('quote-resume-after-login', '8 * * * *', 'SELECT public.resume_after_login_error();');
SELECT cron.schedule('quote-delete-old-data', '27 20 * * *', 'SELECT public.delete_old_customer_data();');
SELECT cron.schedule('quote-trim-history', '17 20 * * *', $$DELETE FROM cron.job_run_details WHERE end_time < now() - interval '7 days'; DELETE FROM public.dispatch_wakeups WHERE woken_at < now() - interval '90 days';$$);
