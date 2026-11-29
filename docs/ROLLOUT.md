# ROLLOUT.md — Large-rollout readiness (post-pilot)

**Audience:** the operator/planner taking `mailserv` from the limited pilot
described in [DEPLOYMENT.md](../DEPLOYMENT.md) to a large, multi-tenant
rollout. **Not legal advice.**

This document is deliberately not a feature list: feature work lives in
[PLAN.md](../PLAN.md) §2.4 (before GA), §5 (hosted address service) and §6
(later work), and the security posture of the current tree is in
[docs/reviews/AUDIT.md](reviews/AUDIT.md) (Round 10 is the latest). What
this document collects is the gap between "safe for a few friendly domains
with an operator watching" and "safe at scale" — assurance, HA, tenant
isolation, data lifecycle, abuse/compliance, and the staged gates between
them.

---

## 1. Verdict

The protocol core is not the problem. For its narrow V1 scope (receive-only
MX, no outbound, submission optional) the SMTP/SPF/DKIM/DMARC/spool code is
in good shape and is covered by attack-reproducing tests and fuzz targets.
A large rollout is blocked on operations and business risk:

| Area | Pilot | Large rollout |
|---|---|---|
| Protocol safety, smuggling, framing, path traversal | ✅ | ✅ |
| Spoofing policy (SPF/DKIM/DMARC), fail-closed | ✅ | ✅ |
| DNS robustness (pipelined DoT, deadlines, per-IP limits) | ✅ | ⚠️ single resolver, no back-off (§6) |
| Durability (spool-before-`250`, retries, dead-letter) | ✅ | ✅ |
| Availability | ❌ one host | ❌ multi-MX + shared storage not built (PLAN §5) |
| Tenant isolation / disk fairness | ⚠️ per-mailbox soft quota only | ❌ no per-domain total, queued mail uncounted |
| Content abuse (spam/malware/phishing in hosted inboxes) | ⚠️ none, daily review | ❌ no filtering, no quarantine policy |
| Privacy / data lifecycle | ⚠️ nothing deletes delivered mail | ❌ no retention/expunge, no legal hold, no encryption at rest |
| Observability | ⚠️ log lines only | ❌ metrics endpoint, dashboards, per-tenant accounting |
| Assurance | ⚠️ internal audits + fuzzing | ⚠️ no independent review; see §2 for substitutes |
| Compliance / operations | ❌ none | ❌ ToS/AUP, abuse desk, on-call, IR, LE process |

**Verdict:** ready for the pilot once DEPLOYMENT.md Phases A–H are executed;
**not ready for a large rollout** until §3 is delivered and §4's gates are
passed. The code-level blockers are small; the operational and
abuse/compliance layers are the bulk.

---

## 2. Assurance without an independent audit

An independent audit buys *independent* scrutiny of unknown unknowns. With
no budget for one, replace "one expert review" with **variety, continuity
and blast-radius caps**. Be explicit with whoever accepts the risk that
this reduces, but does not eliminate, the chance of a subtle
high-severity bug.

| Measure | Cost | What it catches | How |
|---|---|---|---|
| **Continuous fuzzing (OSS-Fuzz if open-sourced)** | free (CPU) | Deep memory-safety/panic/hang bugs in every attacker-facing parser | The `fuzz/` workspace already has targets for SMTP framing, headers, DKIM, SPF, DMARC and DNS. Open-sourcing enables OSS-Fuzz's continuous ASan/UBSan runs and external corpus growth; otherwise run nightly campaigns on a dedicated host |
| Long fuzz campaigns + corpus retention | free (CPU) | Inputs the 30 s CI run never reaches | `cargo +nightly fuzz run <target> corpus/<target> seeds/<target> -- -max_total_time=3600`; keep every crash as a seed |
| **Internal red team, reviewer ≠ author** | time | Catalogue the known SMTP/MTA CVE classes against this code | Written methodology, scope, and a findings log; replay public PoCs: SMTP smuggling (CVE-2023-51764/5/6), path traversal, header injection, parser differentials, DoS |
| Replay other MTAs' advisory test cases | free | Bug classes attackers reuse | Postfix/Exim/Haraka/Sendmail CVE PoCs and their regression corpora, adapted to this wire format |
| Interop / conformance testing | free | Differential parsing before attackers exploit it | Send from real MTAs (Postfix, Exim, Gmail, Outlook) and clients; run `swaks`, `smtp-source`/`smtp-sink`; `testssl.sh`/`sslyze` for TLS |
| Dependency + SBOM policy | free | Supply chain | `cargo audit --deny warnings` in CI and weekly (already configured), pinned `Cargo.lock`, documented accepted advisories, an SBOM per release |
| Structural review | time | Design-level gaps | Threat model per component (STRIDE), OWASP-ASVS-style checklist adapted to SMTP; rotate the reviewer each release |

**Residual risk.** None of this is independent, and all of it is done by
people with a stake in the result. The honest position for a risk owner is:
"we run continuous fuzzing, quarterly internal red teams, interop testing
and dependency gates; we cap blast radius per tenant and stage the
rollout; we accept that a class of subtle bugs may remain." If a review
budget appears later, spend it on a targeted review of the highest-risk
deltas rather than a full audit, or on a scoped bug bounty.

---

## 3. Workstreams

### 3.1 Reliability and HA

The service is a single VPS today. At scale, a host outage means every
hosted domain defers mail until it returns (safe: senders retry for days,
but nothing is received).

- **Multi-MX** (PLAN §5): shared final storage (S3 `DeliverySink`) and
  shared spool, `Message-ID`/recipient dedup for sender retries, authority
  distribution (console resolver or atomic publish to every host).
- **TLS hot reload** (PLAN §6): today a certificate renewal requires a
  restart. At scale, automate the reload and verify it.
- **Resolver resilience** (PLAN §6): a second upstream, back-off, shared
  concurrent misses. A resolver outage defers everything.
- **Metrics** (PLAN §6): a real endpoint (Prometheus/OTel) to replace
  log parsing, with per-tenant labels.
- **Backups and restore**: nightly maildir + authority + config (DEPLOYMENT
  H1); test the restore on a schedule and record RPO/RTO. Decide whether
  backups are delete-aware (they usually are not).
- **Load, soak and chaos testing**: connection floods, slowloris,
  maximum-size messages, disk full, resolver down, `kill -9`, OOM. Verify
  the free-disk floor and dead-letter behaviour under each.

### 3.2 Tenant isolation and abuse resistance

This is the largest product risk for a temp-mail service: the system
stores and delivers hostile mail, and disposable addresses attract
account-fraud abuse.

- **Per-domain totals and hard caps**: quotas are per mailbox and soft
  (one message over); queued mail is uncounted. Add per-tenant accounting
  and a hard limit, or separate volumes, so one tenant cannot fill the
  shared disk to the free-disk floor (PLAN §2.4.1).
- **Content policy**: there is no spam, phishing or malware filtering. A
  large rollout needs a decision: integrate `rspamd`/ClamAV (requires a
  hook that does not exist yet), quarantine/reject policy, or an explicit
  accept-and-disclose position. DMARC rejects only spoofing of the
  sender's own domain; it does not score content.
- **Disposable-address abuse**: verification-mail interception and
  throwaway signups. Mitigations are mostly outside the MX (per-IP/tenant
  limits at the console, proof-of-work/captcha, domain reputation,
  reporting pipeline), but the MX must expose the signals (`recipient
  refused`, per-tenant volume) and allow a fast block.
- **IPv6 readiness** (PLAN §6): SPF `a`/`mx` do not query AAAA and per-IP
  limits are per address, so the MX is IPv4-only until `/64` aggregation
  lands.
- **Abuse escalation**: an abuse contact per hosted domain, blocklist
  monitoring, a documented takedown path, and a kill switch that stops
  accepting mail for one domain without touching the rest.

### 3.3 Privacy and data lifecycle

Critical for a "temp" product, and the item most often discovered late.

- **Retention/expunge**: nothing deletes delivered mail today; the
  authority `expires` only stops acceptance. Add a TTL/expunge job, per
  mailbox/domain, and make backups' retention consistent with it.
- **Legal hold**: a preservation flag that suspends deletion; see
  [LAW-ENFORCEMENT.md](LAW-ENFORCEMENT.md) §3.
- **Encryption at rest**: designed (PLAN §5), not built. Decide the model
  before launch, because it changes what can be produced to law
  enforcement and to users.
- **Operator access and audit**: file permissions are good (0600/0700),
  but there is no admin interface or audit trail. Any console must have
  RBAC and tamper-evident action logging.
- **Log retention and redaction**: pin journald retention and ship logs
  off-host; review every field for PII/credentials before retaining
  (Round 10 fixed AUTH credentials in logs).

### 3.4 Compliance and legal

- ToS and AUP with the hosted-domain and abuse rules; privacy notice;
  DPA/GDPR/CCPA posture; data-residency decision.
- CSAM mandatory-reporting procedure and a named reporting officer
  (required if you store user content in most jurisdictions).
- Law-enforcement process: [LAW-ENFORCEMENT.md](LAW-ENFORCEMENT.md).
- Breach notification runbook; cyber-liability insurance; a counsel
  relationship (even part-time).

### 3.5 Operations and process

- On-call rotation and escalation; incident response runbooks and a
  yearly tabletop; post-incident reviews.
- Change management: release from a recorded commit with green CI
  (DEPLOYMENT A1–A3), signed artifacts, rollback, staged percentages.
- Dashboards and alerts beyond DEPLOYMENT G1; error budgets and rollback
  triggers per stage.
- Capacity planning: track peak connections, message rate, queue depth,
  disk growth, DNS query rate; size the next host before it is needed.

### 3.6 Console / admin

The MX is the edge; the console (PLAN §5) is the system of record. A large
rollout needs the console-backed `RecipientResolver`, admin authz, an
audit trail, per-user quotas and the refusal/delivery event stream. The
trait seam already exists; the work is additive.

---

## 4. Staged rollout and gates

Do not flip a switch. Each stage is reversible: a domain can be moved back
to its own MX, and per-tenant caps bound the blast radius of a bug or an
abuse wave.

| Stage | Scale | Prerequisites | Exit gate | Rollback |
|---|---|---|---|---|
| **0. Pilot** | few friendly domains, submission off | DEPLOYMENT.md Phases A–H, §4 sign-off | 30 days with daily log review; no unexplained dead letters; F11 real-sender test passes | per-domain MX change |
| **1. Invite-only** | 10–50 domains | Load + restore + outage drills (F12/F13, H1); retention/expunge live; abuse contact live; internal red-team pass; alerts firing | 30-day soak; reject-rate and dead-letter thresholds met; no unresolved High finding | per-domain MX change, disable invites |
| **2. Multi-tenant** | hundreds of domains, self-serve | Console authority + RBAC/audit; per-domain caps; HA host #2; TLS hot reload; metrics/on-call; content policy shipped | 30-day soak across tenants; per-tenant limits proven under load; LE process rehearsed | revoke console access; per-tenant suspend |
| **3. GA / open** | large | 24/7 IR; legal/compliance sign-off; capacity plan; staged percentage rollout + kill switches; annual tabletop | error budget held for a quarter; no High finding open; restore drill within RPO | drain/failover, feature flags, per-domain suspend |

---

## 5. Effort (order of magnitude)

Excludes legal counsel time and the external review (off the table).
"Person-months" of focused engineering; split across a small team.

| Workstream | Effort |
|---|---|
| Assurance substitutes (§2) | 1–2 pm, then recurring |
| HA / multi-MX / TLS reload / metrics | 2–4 pm |
| Tenant accounting + console authority | 2–4 pm |
| Retention/expunge + legal hold + encryption decision | 1–3 pm |
| Content filtering decision + integration | 1–3 pm if in scope |
| Abuse/compliance/ops (runbooks, on-call, IR) | ≈0.5–1 FTE ongoing |
| **Total before GA** | **≈6–12 pm engineering + ongoing ops** |

Scale changes the numbers more than the list: 10× tenants is mostly
storage, console and ops load, not protocol.

---

## 6. Decisions to make early

1. **Anonymity vs. identity** for hosted users — this determines what
   "subscriber information" even exists (see LAW-ENFORCEMENT.md §2).
2. **Content policy** — filter, quarantine, or accept-and-disclose.
3. **Encryption model** — operator-readable at rest vs. user-key only.
4. **Tenant model** — per-domain caps, separate volumes or shared
   filesystem; soft vs. hard quotas.
5. **Data residency / jurisdiction** — where the host, backups and
   operator are, and what that implies for LE and GDPR.
6. **IPv6 timing** — publish no AAAA until PLAN §6 lands.

## 7. References

- [DEPLOYMENT.md](../DEPLOYMENT.md) — pilot go/no-go checklist.
- [PLAN.md](../PLAN.md) — §2.4 before GA, §5 hosted address service, §6 later.
- [DESIGN.md](../DESIGN.md) §13 — current design gaps.
- [docs/reviews/AUDIT.md](reviews/AUDIT.md) — Round 10 is the latest
  security audit; [docs/reviews/REFACTOR.md](reviews/REFACTOR.md) — code
  quality.
