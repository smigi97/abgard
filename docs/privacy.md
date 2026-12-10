# Privacy and GDPR notes

abgard processes identifiers (IP addresses, account ids, wallet addresses, emails) to
protect a service from abuse. Under the GDPR most of these are personal data. This page
says what abgard stores, for how long, and what the operator has to decide. It is not
legal advice.

## What is stored

| Data | Where | Form | Kept |
|---|---|---|---|
| Subject identifiers in events | Postgres `event_subjects` | HMAC-SHA256 with a secret pepper (pseudonymised) | `retention.events` (example 30 days) |
| Event fields (evidence such as a tx hash or amount) | Postgres `events.fields` | as sent, size-limited | `retention.events` |
| Decisions | Postgres `decisions` | hashed subject; **raw IP only while the decision is active** and only for kinds in `raw_subject_kinds` (default `ip`), cleared on expiry or revoke | `retention.decisions` (example 180 days) |
| Incidents | Postgres | hashed subjects, counts | with decision retention |
| Audit log | Postgres `audit_log` | actor, action, subject hash, reason | until deliberately purged (append-only) |
| Hot cache | Redis | hashed keys, every key expires | minutes to the decision's TTL |
| Logs | stdout | hash prefixes only, no raw identifiers, no secrets | your log system's retention |
| Alerts | webhook | counts and names only, no identifiers | the receiving system's retention |

Raw IPs leave abgard only towards enforcers that need them (nginx deny file,
Cloudflare list), and only for active blocks.

## Operator decisions

- **Legal basis.** Abuse and fraud prevention is usually based on legitimate interest
  (GDPR Art. 6(1)(f); Recital 49 names network and information security). Record your
  balancing test and mention abuse prevention in your privacy notice.
- **Retention.** Set `retention.events` and `retention.decisions` to the shortest
  periods that still let you investigate incidents.
- **Fields.** Do not send personal data as `fields`; send identifiers as `subjects`,
  which are pseudonymised. Fields are stored as sent.
- **Pepper.** The pepper is the pseudonymisation key. Keep it out of database backups.
  Rotating it unlinks all history, which is also a way to anonymise old data.
- **Processors.** Cloudflare (if the Cloudflare enforcer is enabled) and your webhook
  receiver are recipients; Cloudflare receives raw IPs of active blocks.

## Data subject requests

- **Access:** `abgard explain <kind> <value>` lists decisions and events for one
  identifier (the value is hashed with the pepper for the lookup).
- **Erasure:** revoke active decisions (`abgard unblock -subject …`); events and
  decisions are removed by retention. A targeted delete-by-subject command is not
  built yet; until then, delete rows for the subject hash in `event_subjects`,
  `events` and `decisions` by hand.
- **Objection / restriction:** allowlisting stops automatic enforcement for a subject.

## What abgard never does

- It never stores raw identifiers from events.
- It never blocks on a value taken from a request body (claimed subjects are capped at
  `watch`).
- It never puts identifiers in alerts, logs, URLs or cache key names.
