# LAW-ENFORCEMENT.md — Stored-data readiness

**Audience:** the operator of a `mailserv` deployment that expects
law-enforcement (LE) requests. Covers **stored data only** (subscriber
information, message content, logs); the server has no real-time
interception capability (see §3.G).

> **Not legal advice.** What process compels what, which disclosures are
> permitted, emergency-disclosure standards, CSAM reporting duties and
> retention periods depend on the operator's jurisdiction and the users'
> location. Counsel must review the policy, the runbooks and the data map
> below before they are relied on.

The engineering counterpart for scale is
[ROLLOUT.md](ROLLOUT.md); the pilot checklist is
[DEPLOYMENT.md](../DEPLOYMENT.md), and the security posture is in
[docs/reviews/AUDIT.md](reviews/AUDIT.md).

---

## 1. What "LE process" means here

A workable process has four moving parts, and this deployment has none of
them yet in a form an operator can rely on:

1. **Intake** — where requests arrive, how they are verified, how cases
   are tracked.
2. **Preservation** — stop deletion while a request is evaluated.
3. **Production** — export exactly the requested scope, with integrity
   evidence, without touching other tenants.
4. **Records** — an audit trail of what was disclosed, to whom, under what
   process (and what was refused), plus a transparency report.

---

## 2. Data map: what exists today

This is the honest starting point; "we can produce X" must match reality
before a policy is published.

| Category | Location / format | Retention today |
|---|---|---|
| Message content | `/var/lib/mailserv/maildir/{domain}/{local}/new/{queue_id}.{tag}.eml` — plaintext; `{tag}` identifies the envelope address | **forever**: nothing deletes delivered mail |
| Queued content | `spool/new/{queue_id}.eml` + `{queue_id}.json` | retried up to 5 days, then moved to `dead-letter/` (kept) |
| Envelope + verdict metadata | `SpoolMeta` JSON: `queue_id`, `session_id`, `server_domain`, `received_at`, `peer`, `helo`, `mail_from`, `rcpt_to`, `spf_result`, `spf_helo`, `dkim`, `dmarc`, `authenticated`, `tls_active`, `message_size`, `encryption`, display-name claims | as the content |
| Session / refusal logs | bunyan JSON on stdout → journald: per-connection record, per-refusal events, queue IDs | journald default (commonly volatile or size-capped); **not pinned** |
| Subscriber information | `authority.json`: `mailbox → user` (an opaque string), `expires`, `public-key`, `key-generation`, `quota-bytes` | forever |
| Credentials / config / keys | `/etc/mailserv/*` (argon2 hashes, TLS key, resolver CA) | until rotated |
| Backups | DEPLOYMENT H1 (`restic`/`rsync` of maildir, authority, config, dead-letter) | backup policy; usually **not delete-aware** |

Two structural facts:

- **There is no user record.** `user` is a string in the authority file;
  there is no signup time, signup IP, contact or payment link on the MX.
  Any subscriber information beyond the mailbox mapping lives in the
  external console (PLAN §5) — or nowhere, if the console stores nothing.
  This is a policy decision as much as a technical one.
- **There is no per-message content hash.** Investigators correlate by
  `queue_id` and `session_id`, which appear in the delivered `Received:`
  header and in the logs, and by recipient/sender/date on the filesystem.
  Evidence integrity must be established at export time (§3.B).

---

## 3. Engineering gaps and roadmap

Ordered by urgency. Effort is order of magnitude.

### A. Retention/expunge + legal hold — priority 1 (2–4 weeks)

Today nothing deletes delivered mail: good for LE, bad for privacy and
disk. Retention can only exist if preservation can suspend it.

- Add a **TTL/expunge job** (per mailbox/domain, honoring address
  `expires`) for the maildir and the dead-letter directory, with backup
  retention documented.
- Add a **preservation flag** to the authority schema. The schema is
  strict and versioned (`mx/src/authority/file.rs`, `version: 1`), so this
  is a version bump plus a `preserve-until` (or equivalent) field.
- Every deletion path (retention job, debris sweeps as applicable) must
  consult the hold. A preserved mailbox survives expiry and sweeps.
- **Tests:** preserved mailbox survives expiry and retention passes;
  unpreserved mail is expunged; authority reload picks up and clears
  holds; a hold applied between passes is honored.

### B. Export tool — priority 1 (1–2 weeks)

The binary currently has exactly one utility (`hash-password`;
`Command` in `mailserv/src/config.rs`). Add a read-only:

```sh
mailserv export --user alice --case 2026-000123 --since 2026-01-01 \
  --out /secure/cases/2026-000123
```

- Resolve **all** mailboxes for a `user` from the authority and export
  the matching maildir files, the `SpoolMeta`/spool JSON, and the
  matching log slice.
- Produce a **manifest** (`sha256` per file + total count/bytes/date
  range) and a scope report before release. Never hand-edit maildirs for
  evidence.
- Enforce scope strictly: user A must never export user B's mail; record
  the operator, case, scope and manifest hash in the audit trail (§D).
- **Tests:** per-user scoping, empty results, unusual local-parts/Unicode,
  preserved vs. expunged mail, manifest completeness and dedup.

### C. Log retention — priority 1 (days)

Connection/refusal logs are the only record of non-delivered traffic
(probing, SPF/DMARC failures, source IPs) and are investigation-relevant.

- Pin journald (`Storage=persistent`, `SystemMaxUse=`, retention) and
  preferably ship to append-only/off-host storage; the current unit only
  alerts on suppression (DEPLOYMENT G1).
- Review every field for PII/credentials before retaining (Round 10,
  R10-H1, fixed AUTH credentials in logs).

### D. Audit trail and access control — priority 2 (1–2 weeks, more with
a console)

There is no admin API and no audit log; today administration is shell
access. All LE queries/exports need tamper-evident records: who, when,
case number, scope, manifest hash, approver. For a file-based deployment,
`sudo` logging plus a signed case folder is the minimum; for the console,
RBAC and dual control on content disclosure.

### E. Emergency disclosure and notification — priority 2 (process)

- 24/7 contact, requester verification, escalation matrix, and a way to
  perform and log an emergency disclosure quickly.
- Decide the user-notification policy and how delayed-notice orders are
  handled.

### F. Encryption decision — decide before enabling (see PLAN §5)

Per-user encryption at rest is designed, not built. "Operator holds keys"
and "user-key only, operator cannot decrypt" are very different LE
commitments. Choose deliberately and state it in the LE guide; do not
discover it mid-investigation.

### G. Real-time interception — position, not code

The server cannot do live content interception (no tap point; SMTP DATA is
buffered and spooled). If CALEA-like obligations ever apply, that is a
significant architecture addition plus legal review. The defensible
position for this service is **stored data only**, stated publicly.

---

## 4. Runbooks and artifacts

| Artifact | Contents |
|---|---|
| **LE guide** (public) | Where to send requests (dedicated `legal@`/`abuse@`), the PGP key, verification requirements, list of data categories available, emergency contact, response expectations |
| **Intake/triage runbook** | Validate legal process and jurisdiction; check scope and overbreadth; reject or negotiate; classify (subscriber info / content / logs); track the case |
| **Preservation runbook** | Apply the hold (§3.A), confirm in the log and in the authority file, renew per the applicable window, and record the case |
| **Disclosure runbook** | Export (§3.B), redact third-party data, hash, deliver over a secure channel, record the disclosure |
| **Emergency runbook** | After-hours contact and escalation, per the applicable emergency standard; log everything |
| **Notification runbook** | When users are told (and when not, with a delayed-notice order), templates, appeal handling |
| **CSAM procedure** | Detect/report/preserve-don't-distribute steps, the named reporting officer, mandatory-reporting deadlines, record-keeping |
| **Transparency report** | Counts by request type (subscriber info / content / preservation / emergency), disclosures vs. refusals, published on a schedule |
| **Tabletop** | Annually exercise preservation → export → delivery under a deadline, including an authority-publish race |

The hold, export and audit features above are what make these runbooks
executable rather than aspirational.

---

## 5. Legal/compliance checklist (for counsel)

Questions to have answered in writing for the operator's jurisdiction:

- What legal process compels: (a) basic subscriber/mailbox records,
  (b) stored content, (c) logs/metadata — and what can be disclosed
  voluntarily.
- Emergency-disclosure standard (e.g. imminent risk of death/serious
  injury) and who may authorize it.
- Preservation requests: duration, renewal, and how they interact with
  the operator's own retention job (this is §3.A).
- User notification: required, permitted, or prohibited; delayed-notice
  handling.
- Cost recovery and reimbursement.
- GDPR/data-protection: lawful basis for LE disclosures, data
  minimisation, records of processing, cross-border transfers and MLAT
  handling; whether the operator is a controller/processor for hosted
  domains.
- CSAM: mandatory reporting jurisdiction and mechanism, retention of
  reports, protection from liability for good-faith reports.
- Real-time interception duties, if any, and their scope.
- Records retention for the request itself (what to keep and for how
  long).
- Whether public statements ("subscriber information we hold", "stored
  data only") are accurate for the deployment as configured.

---

## 6. Minimum viable LE readiness

Before opening to self-serve traffic:

- [ ] Retention/expunge job + preservation hold in the authority schema,
      with tests (§3.A).
- [ ] `mailserv export` with scoping, manifest and audit record, with
      tests (§3.B).
- [ ] Pinned log retention + documented backup retention (§3.C).
- [ ] Published LE guide, contacts and PGP key.
- [ ] Preservation, disclosure, emergency and notification runbooks;
      CSAM procedure.
- [ ] Written decision on encryption and on "stored data only" (§3.F/G).
- [ ] Subscriber-record decision: what the console stores about a user
      and for how long.
- [ ] One rehearsed tabletop.

Estimated engineering: **1–2 person-months**, plus counsel and
documentation time. Items A–C double as the service's privacy/deletion
story, so they are not LE-specific cost. A preservation request arriving
before A exists is a compliance incident that cannot be fixed
retroactively.

## 7. References

- [ROLLOUT.md](ROLLOUT.md) — large-rollout plan; §3.3 covers privacy and
  data lifecycle.
- [PLAN.md](../PLAN.md) — §5 (console, S3, encryption), §6 (operations).
- [DEPLOYMENT.md](../DEPLOYMENT.md) — H1 backups, G1 alerts, E1 systemd
  (journald) configuration.
- [docs/reviews/AUDIT.md](reviews/AUDIT.md) — security findings
  (Round 10 fixed credential logging; keep new retained fields clean).
