# n8n quote requests: no duplicate emails, no lost requests

![The form was sent 10 times. The team got one email.](images/cover.png)

When a website form retries, a basic n8n workflow can email the team twice. If a step fails halfway, a request can vanish.

In this build, every request is saved in PostgreSQL before the form gets its reply. A separate workflow then sends the email, and checks before it ever sends again.

**Built with:** n8n, PostgreSQL (Supabase), Gmail, Discord

## How it works

```mermaid
flowchart TB
  A[Website form] --> B[Check the request]
  B --> C[(Save request<br>and email job together)]
  C --> D[Reply to the form]
  C --> E[Send workflow]
  E --> F[Gmail sends one email]
  E -. something is wrong .-> G[Discord tells the owner]
```

- **Saved together.** The request and its email job go into the database in one step, so one can never exist without the other.
- **One ID per form submission.** Sending the same form again returns "already saved" and no second email.
- **No blind resend.** If Gmail never confirms, the workflow looks in the Sent folder first.
- **Someone is told.** If Gmail refuses the login or n8n stops answering, the owner gets a Discord message.

## What I broke on purpose, and what happened

Tested on live n8n Cloud, Supabase and Gmail, using made-up customer data.

| What I did | Result |
| --- | --- |
| Sent the same form 10 times at once | 1 quote, 1 email |
| Sent the same request under 3 different IDs | 1 quote, 1 email |
| Sent 20 different requests at once | 20 emails, each within 3 seconds of being saved |
| Lost Gmail's reply after the email went out | Found in Sent, not sent again |
| Made Gmail refuse the login | Quote kept, owner told on Discord |
| Made a database call fail before sending | Quote kept, sent at the next check |
| Switched off the n8n intake | Owner told on Discord |

## The workflows

**Receive requests**

![n8n workflow that checks and saves a request](images/receive-requests.png)

**Send emails**

![n8n workflow that sends each email once](images/send-emails.png)

**When n8n stops answering**

<img src="images/discord.png" alt="Discord message saying n8n is not answering, then that it is back" width="520">

<sub>Screenshot from the test system, which was named Flagship1.</sub>

## What is in here

| Folder | What it is |
| --- | --- |
| [`workflows`](workflows) | 3 n8n workflows: log errors, send emails, receive requests |
| [`database`](database) | 5 SQL files for Supabase, run in order |
| [`GUIDE.md`](GUIDE.md) | Set up, test, what each Discord message means, how to pause and undo |

There are no keys or passwords in these files. You add your own in n8n and Supabase, and the guide shows where.

## Limits

- If n8n and Supabase are both down at the same time, no message is sent.
- While n8n is off, the form cannot deliver. It must send again later.
- Gmail has a daily sending limit set by Google.
- If Gmail never confirms and the email is not in Sent either, the workflow stops and asks a person to check. It does not risk a duplicate.
