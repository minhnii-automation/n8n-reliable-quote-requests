# Guide: set up, test, fix, undo

A form sends a request to n8n. The request and its email job are saved together in Supabase (PostgreSQL), then Gmail sends the email. If something goes wrong, the request stays saved and Discord gets a message.

## What is in the folder

| Folder | Files |
| --- | --- |
| `workflows` | Three n8n workflows: `1-error-log`, `2-send-emails`, `3-receive-requests` |
| `database` | Five SQL files, run in order |

## Set up (first time)

**Accounts:** n8n, Supabase, Gmail, and a Discord channel with a webhook link. Make two long random keys: an *intake key* and a *dispatch key*. Keep them in a password manager.

**1. Database.** In `4-wake-up.sql` and `5-protection.sql`, replace `YOUR_N8N_ADDRESS` with your n8n address, such as `name.app.n8n.cloud`. In Supabase, open **SQL Editor** and run files 1 to 5 in order. Then open **Vault** and add two secrets:

| Secret name | Value |
| --- | --- |
| `n8n_dispatch_key` | the dispatch key |
| `discord_alert_url` | the Discord webhook link |

**2. n8n credentials.**

| Name | Type | Value |
| --- | --- | --- |
| Intake key | Header Auth | header `X-Webhook-Secret`, the intake key |
| Dispatch key | Header Auth | header `X-Dispatch-Key`, the dispatch key |
| Supabase account | Supabase API | project URL and service role key |
| Gmail account | Gmail OAuth2 | sign in with Google |
| Discord alerts | Discord Webhook | the Discord webhook link |

**3. n8n table.** Create a data table with four text columns: `workflowName`, `nodeName`, `errorCode`, `executionId`.

**4. Workflows.** Import the three files in order. In each one:
- Select your credential in every node that asks for one.
- Replace `YOUR_PROJECT_REF` in the Supabase addresses with your project's reference.
- In `1-error-log`, select your data table.
- In `2-send-emails` and `3-receive-requests`, open **Settings** and select `1-error-log` as the error workflow.
- In `3-receive-requests`, replace `YOUR_ALERT_EMAIL` in *Ingest Quote Atomic Outbox*, and select `2-send-emails` in *Trigger Outbox Dispatch Async*.

Publish them in the same order.

**5. Check.** Send one test request. You should get `201` and one email. Send it again: `200`, and no second email.

**6. Switch on the checks.** In Supabase's SQL Editor, run `SELECT public.switch_on_checks();`. Do this last: if the checks start before the workflows are published, Discord will say that n8n is not answering.

**Running a file again** is safe. Files 4 and 5 must have your n8n address in them each time.

## Sending a request

`POST https://YOUR_N8N_ADDRESS/webhook/quote-intake` with the header `X-Webhook-Secret`:

```json
{
  "submission_id": "form-2026-0001",
  "customer_name": "Ann Lee",
  "customer_email": "ann@example.com",
  "service_address": "12 Main Street",
  "issue_summary": "Leaking tap",
  "urgency": "normal"
}
```

`urgency` is `low`, `normal` or `urgent`. Give each new form its own `submission_id`, up to 128 characters and without spaces. Use the same one when you retry. **Send from your server, never from code in the browser:** anyone can read a key in a web page.

| Answer | Meaning | What the sender should do |
| --- | --- | --- |
| 201 | Saved | Nothing |
| 200 | Already saved, no second email | Nothing |
| 400 | A field is missing or wrong | Fix the field |
| 403 | Wrong key | Check the key |
| 409 | This id was used with different content | Use a new id |
| 429 | More than 100 new requests in 10 minutes | Retry later |
| 503 | Could not be saved now | Retry later with the same id |
| 404 or no answer | n8n is off | Retry later with the same id |

## What it does by itself

- **Same content under a new id within 10 minutes:** one request, one email.
- **Unclear send:** looks in Gmail Sent first and does not send blindly. If the email is not there either, it stops and tells you on Discord.
- **Gmail login refused:** one Discord message, then an hourly retry for 7 days. Sign in to Gmail again and the waiting emails go out.
- **n8n off or a workflow unpublished:** Supabase checks every 5 minutes and tells Discord after two failed checks, then again when it is back.
- **Leftover work:** Supabase wakes the sender when an email is still waiting. As a backup, `2-send-emails` also runs at 7:00 and 19:00 in your n8n time zone.
- **Old data:** a request is deleted 90 days after its email was sent. Unsent requests are kept. Copies in Gmail are not deleted.

## When Discord sends a message

| Message says | Do this |
| --- | --- |
| `AUTH_ERROR` | Open the Gmail credential in n8n and sign in again |
| `n8n is not answering` | Open n8n, check the plan is active and the workflows are published |
| `More than 100 new requests` | If it is not real demand, change the intake key |
| `RECONCILE_NOT_FOUND` or another `manual_review` | Look for the customer's request in Gmail Sent. If it is missing, contact the customer directly: the request is in the `quote_requests` table |
| `dead_letter` | Gmail refused this email. Fix the cause, then use *Send one again* |
| `stale_over_60m` | An email has been waiting for more than an hour. Check the Gmail credential and Gmail's daily limit. It is still in line and goes out when the cause is fixed |
| `Workflow error` | A workflow stopped at the step named in `node=`. Check that step's credential and that Supabase is running. Saved requests are safe and are tried again. If it repeats, look at your n8n error table |

**Send one again.** Only works when nothing was sent. Copy the `outbox_id` from the Discord message into Supabase's SQL Editor:

```sql
SELECT public.operator_requeue_outbox_job('OUTBOX_ID', 'cause fixed');
```

`"ok": true` means it will go out within about 5 minutes.

## Change a key

- **Intake key:** change the n8n credential, then the form's server. Requests with the old key get 403.
- **Dispatch key:** change the Vault secret and the n8n credential one after the other.

## Pause and go back

- **Stop new requests:** unpublish `3-receive-requests`. Discord will report it after about 10 minutes.
- **Stop emails:** unpublish `2-send-emails`. Requests are still saved and go out when you publish it again.
- **Undo a workflow change:** in n8n, open the workflow's version history, restore the earlier version and publish it.
- **Stop the "n8n is not answering" check:** run `SELECT cron.unschedule('quote-watch-n8n');`. To start it again, run `SELECT public.switch_on_checks();`.

## Limits

- If n8n and Supabase are both down at the same time, no message is sent.
- While n8n is off, the form cannot deliver. The sender must retry.
- Gmail has a daily sending limit set by Google.
- If a send is unclear and the email is not in Gmail Sent, it is not sent again by itself. A person has to check, because a second send could be a duplicate.
