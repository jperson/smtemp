# REFACTOR.md — Cleanup and Refactoring Review

**Date:** 2026-11-26 · **Commit reviewed:** `53be105` (main, clean tree)
**Scope:** code structure, duplication, API shape, workspace/build hygiene,
CI, docs and repository hygiene. This is **not** a security review: it
doesn't re-open AUDIT.md findings, except where a cleanup item touches one.

**Baseline:** `cargo clippy --workspace --all-targets -D warnings` is clean.
`cargo test --workspace` passes 382 tests with 1 ignored.

**Context:** V1 is a receive-only MX. A later version may add outbound
(TX) delivery. Items marked **[TX]** are the ones that make that later work
additive instead of a rewrite.

---

## 0. Summary

The codebase is in better shape than a week of security fixes usually
leaves code. The crate boundaries (protocol in `smtp`, policy in
`mailserv`, verifiers in their own crates) are sound. Errors from DNS are
typed and matched exhaustively. Blocking work is consistently sent to the
blocking pool. Every production `expect` guards a real invariant. The main
costs of fast growth are:

1. **Duplication** in test infrastructure and small utilities: five mock
   DNS-over-TLS servers, two identical `write_durable`, five copies of the
   lock-poison helper, and 23 hand-written `SessionConfig` literals.
2. **A few oversized units:** `server::run` is about 490 lines,
   `dns/src/lib.rs` holds five subsystems, and `dkim/src/lib.rs` puts
   production code after its test module.
3. **Types that allow states production never uses.** A session without a
   spool answers `250` and drops the message. `Control::Reject` and
   `Control::Tempfail` are never told apart.
4. **Abstractions that will block TX:** the resolver trait lives in `spf`,
   DKIM takes a concrete `DnsClient`, the SMTP state machine is written as
   default methods on the policy trait, and the authority trait is
   synchronous.
5. **Repo hygiene drift:** links to deleted docs, stale test counts, a
   stray `claude --resume` line that four audit rounds have flagged, and
   commit messages that don't describe their changes.

### Top 10 by value for effort

| # | Item | Effort | Why now |
|---|---|---|---|
| 1 | H1–H3: fix broken doc links, the stray README line, and stale test counts | XS | Visible to anyone opening the repo; flagged 4× already |
| 2 | A1: make `spool` (and `sink`) non-optional in `SessionConfig` | S | Removes a type-permitted fail-open path (accept + drop) |
| 3 | D1: one shared mock DoT resolver (`dns` `test-util` feature) | S | Five copies across three crates |
| 4 | D7: a `SessionConfig` test builder | S | Every new session field currently means editing 25 places |
| 5 | B1: move the resolver trait into `dns`; make DKIM generic over it | M | Decouples `dmarc` from `spf`, makes DKIM mockable **[TX]** |
| 6 | S1: split `server::run` into phases | M | The highest-churn function in the repo |
| 7 | D2–D4: put `write_durable`, `lock`/poison and "now" helpers in one place | XS | Mechanical, zero-risk |
| 8 | W1: centralise dependency versions and lints in the workspace | S | Prevents version skew as crates are added |
| 9 | A2: a typed `Reply`, so the `Control` kind derives from the code | M | Fixes the mismatch class and deduplicates reply text |
| 10 | S5: feature-gate (or decide on) `mailparse`'s typed pest parser | S | About 1,250 lines and 3 dependencies unused in production |

Effort: XS < 1 h, S ≈ half a day, M ≈ 1–2 days, L > 2 days.

---

## 1. Correctness-adjacent refactors (types that allow wrong states)

### A1. `SessionConfig::spool: Option<…>` lets a session accept mail and drop it — S

`mailserv/src/session/message.rs:326`: `if let Some(spool) = self.spool.clone() { … }`
is followed at `:406` by an unconditional `Control::accept(UserSession::OK)`.
When `spool` is `None`, end of data answers **250 and discards the message**.
Production always passes `Some` (`server.rs:518-519`). The `Option` exists
so tests can skip spooling: 23 test configs set `spool: None, sink: None`.

**Recommendation:** make `spool: Arc<dyn SpoolWriter>` and
`sink: Arc<dyn DeliverySink>` required. Add an in-memory `MemorySpool` and a
`NullSink` under `#[cfg(test)]` (or in `testutil`). Tests that check
"accepted" then also check "spooled", which is the property that matters.

### A2. `Control::Reject` and `Control::Tempfail` are never told apart; one is mislabelled — M

- No production code branches on `Reject` vs `Tempfail`. `smtp/src/lib.rs:86-99`
  only extracts the reply, and both variants leave the state unchanged.
- `mailserv/src/session.rs:803` sends `454 4.7.0 TLS not available…` through
  `Control::reject`, and so does the test session at `smtp/src/lib.rs:1032`.
  The mismatch is harmless today only because nothing reads the variant.
- Reply text lives in 4 modules (`session.rs:55-139`, `quota.rs`,
  `limit.rs`, the `SmtpSession` associated consts) plus about 15 inline
  literals. Some repeat verbatim: `"451 4.3.0 Mailbox check failed, try
  again later\r\n"` appears 4 times (`session.rs:574,580,641,647`).

**Recommendation:** add a small `smtp::Reply { code: u16, enhanced:
&'static str, text: Cow<'static, str> }` with `const` constructors that
write the CRLF. `Control::refuse(reply)` then picks `Reject` or `Tempfail`
from `code / 100`. Alternatively, drop the distinction and keep a single
`Refuse`. Move mailserv's reply constants into one `mailserv/src/replies.rs`.
This also helps TX: an SMTP client must *parse* replies, and can share
the same type.

### A3. Inconsistent lock-poison policy — XS

`authority.rs:634,639` panics on a poisoned lock
(`.expect("authority lock poisoned")`). `auth.rs:352,396`, `delivery.rs:221,273,283`,
`limit.rs:180,375,533` and `dns/src/lib.rs:507` all recover with
`PoisonError::into_inner`. The writer in `authority.rs` only swaps an `Arc`,
exactly like `auth.rs`, so recovering is safe there too. This was also
raised as AUDIT R4.2 and is still open. Fix it as part of D3.

---

## 2. Architecture: seams to fix before they harden

### B1. The DNS resolver abstraction lives in the wrong crate **[TX]** — M

- `spf::SpfResolver` (`spf/src/lib.rs:185`) is the only resolver trait.
  `dmarc` depends on `spf` just to use it (`dmarc/src/lib.rs:18`), so the
  DESIGN.md §2 arrow `dmarc → spf` exists only because of this trait.
- `dkim` takes a concrete `&DnsClient` (`dkim/src/lib.rs:1508,1803,1821`).
  That is why its tests need a real resolver (the one `#[ignore]`d live
  test) instead of a mock like SPF and DMARC use.
- Record types are passed as raw `u16` values: `0x10`, `0x01`, `0x0F`, `0x0C`
  (`spf/src/lib.rs:281-311`, `dkim/src/lib.rs:1513`).

**Recommendation:** move the trait to `dns` as `dns::Resolver` with
`txt`/`a`/`aaaa`/`mx`/`ptr`, and implement it for `DnsClient` in `dns`.
This deletes spf's `DotResolver` newtype (`spf/src/lib.rs:275`). Make
`spf`, `dmarc` and `dkim` generic over it, and add a
`dns::RecordType` enum (or consts) for the qtypes. TX needs MX and AAAA
lookups for next-hop selection, so the trait gets its second consumer
straight away. The AAAA gap in DESIGN §13 also lands here.

### B2. The SMTP state machine is written as default methods on the policy trait **[TX]** — M

`SmtpSession::run` (`smtp/src/lib.rs:549`) and `SmtpSession::handler`
(`:720`, about 220 lines) are *provided* trait methods. Problems:

- Any implementor can override `run`/`handler`, which defeats the
  "protocol binds policy" guarantee the crate docs promise.
- `run` takes `_peer: &SocketAddr` and `_domain: &str`, which it never
  reads, and `max_read_duration_ms: &u64`, which should be a `Duration`
  passed by value.
- Test sessions must re-delegate every method. `SmallSession`
  (`smtp/src/lib.rs:1237-1293`) is 50 lines of forwarding just to change
  three consts.

**Recommendation:** add `pub struct Server<S> { session: S, limits: Limits }`
(or a free `pub async fn serve<S: SmtpSession, R>(…)`) that owns the loop.
Make the line caps a `Limits` value instead of associated consts, so tests
only change data. Rename the crate's server side to `smtp::server` now, so
`smtp::client` (TX) and shared `smtp::reply` / `smtp::codec` modules can
sit beside it. Today `smtp-client` is a 140-line demo binary with no shared
code.

### B3. `RecipientResolver` (and friends) are synchronous **[TX]** — M

`RecipientResolver`, `SpoolWriter`, `SpoolQueue` and `DeliverySink` are sync
traits wrapped in `spawn_blocking` at every call site (`session.rs:551,623,1102`,
`message.rs:362,439,458`). That suits files, but PLAN §5's next step is a
**console-backed authority** (network I/O), and TX adds an SMTP-client
`DeliverySink`. Both are naturally async.

**Recommendation:** make `RecipientResolver` async now, while it has only
two implementations (`FileAuthority`, `StaticAuthority`), and move the
`spawn_blocking` inside `FileAuthority`. Do the same for `DeliverySink`
before an outbound sink exists. Leave the spool traits sync: they really
are local disk.

### B4. Three different reload models — S (design decision first)

- The authority stats its file on **every lookup** and reloads when the
  mtime or length changes (`authority.rs:631`). A same-size edit within
  the mtime granularity is missed.
- Credentials reload on **SIGHUP** (`auth.rs:374`, `server.rs:650`).
- Sender grants are read **only at startup** (PLAN §3).

`auth.rs` and `authority.rs` each implement their own `RwLock<Arc<T>>`
snapshot swap. **Recommendation:** add one `Reloadable<T>` helper
(`current()`, `replace()`; or the `arc-swap` crate) used by both. Pick one
trigger policy (SIGHUP for all, with optional polling) and write it down
in DESIGN §12.

### B5. Binary/library split is inverted — S

`mailserv/src/lib.rs` exports only `address` and `headers` (for fuzzing).
The other 15 modules are declared `mod` in `main.rs:21-35`. Effects:

- No integration tests (`mailserv/tests/`) are possible. All 1,400 lines
  of `server/tests.rs` must live inside the binary crate.
- The fuzz crate can't reach `session` or `spool` without more carve-outs.
- `main.rs:39` has to re-import `use mailserv::{address, headers}` to make
  `crate::address` resolve. That's a confusing path alias.

**Recommendation:** move every module into the library and expose
`mailserv::run(Config)`. `main.rs` keeps only argument parsing and
logging setup. Use `pub(crate)` to keep the API surface small.

### B6. Configuration is defined three times (four with the README) — M

There are 32 `Args` fields (`config.rs:16`), 31 `FileConfig` fields
(`:216`) and 30 `Config` fields (`:267`). They are merged by about 130
lines of `cli.x.or(file.x).unwrap_or(DEFAULT)` (`:434-567`), and the
README options table is a fourth copy. Adding one option touches four
places.

**Recommendation:** derive both layers from one struct of `Option` fields
(`#[derive(clap::Args, serde::Deserialize)]`) and merge with a single
`fn or(self, other)` (a small macro or `merge` crate). Before TX
adds outbound settings, also consider sections (`[listen]`, `[submission]`,
`[dns]`, `[storage]`, `[limits]`) with `#[serde(alias)]` for today's flat
keys, so existing pilot configs keep loading. `deny_unknown_fields`
(AUDIT F3) must stay.

---

## 3. Duplication

| ID | What | Where | Fix | Effort |
|---|---|---|---|---|
| D1 | Mock DNS-over-TLS server (self-signed cert, `TlsAcceptor`, frame loop), 5 copies | `dns/src/lib.rs:1452,1842,1987`; `spf/src/lib.rs:1493`; `mailserv/src/testutil.rs:54` | `dns::testing::MockDot` behind a `test-util` feature; spf/mailserv enable it in `[dev-dependencies]`. This also drops `tokio-rustls`/`rcgen`/`rustls-pki-types` from spf's dev-deps | S |
| D2 | `write_durable`, byte-identical | `delivery.rs:394`, `spool.rs:664` | Move it to `fsutil` | XS |
| D3 | Recover-from-poison `lock()` helper, 5 copies | `dns/src/lib.rs:507`; `limit.rs:180,375,533`; inline in `auth.rs`, `delivery.rs` | One `fn lock<T>(&Mutex<T>)` / `read`/`write` in a small `sync` module per crate (or `parking_lot`, which doesn't poison) | XS |
| D4 | "Now as Unix seconds", 3 styles | `delivery.rs:636` (`SystemTime`), `spool.rs:43,945` and `message.rs:87` (`jiff`, with differing `max(0)`/casts), `fsutil.rs:170` | One `fn unix_now() -> u64`; inject a clock where tests need one | XS |
| D5 | Hot-reload snapshot | `auth.rs:349-396`, `authority.rs:631-668` | See B4 | S |
| D6 | Reply strings | see A2 | `replies.rs` | S |
| D7 | 23 hand-written ~20-line `SessionConfig` literals | `session/tests.rs` (and `testutil.rs:172`, `session/tests.rs:409`) | `SessionConfig::test_default(dir)` plus `with_*` setters, or struct-update syntax from one base | S |
| D8 | std reimplementations | `smtp/src/lib.rs:310` (`eq_ignore_ascii_case`), `:366` (`trim_ascii_end`) | `<[u8]>::eq_ignore_ascii_case` and `<[u8]>::trim_ascii_end` (stable since 1.80) | XS |
| D9 | Two `From:` address parsers | `mailserv/src/headers.rs:191-368` (raw, used) and `mailparse` pest grammar (typed, unused in production) | See S5. Keep one, or have the fuzzer assert the two agree | — |

---

## 4. Structure and module size

### S1. `server::run` is about 490 lines — M

`mailserv/src/server.rs:102-593` does TLS setup, the DNS client,
credentials, privilege planning, binding, the privilege drop, the
authority, spool, sink, path warnings, the drain task, limiters, the PSL,
storage checks, the signal loop, the accept loop, and graceful shutdown,
all in one function. Comments already split it into phases.

**Recommendation:** turn each phase into a function. Group the shared
`Arc`s into one `Services` struct (it replaces the 14-field
`SessionConfig` clone per connection too):

```rust
let pre   = prepare_privileged(&config).await?;  // TLS, DNS, creds, bind
privdrop::apply(pre.drop_to)?;
let svc   = Services::build(&config, pre)?;     // authority, spool, sink, limits
spawn_drain(&svc);
let sig   = accept_loop(&config, &svc, pre.listeners).await;
graceful_shutdown(&config, &svc, sig).await
```

### S2. `UserSession` clones every `Arc` from a config it already borrows — S

`UserSession<'session>` holds `domain: &'session str` from `cfg`, but
`new()` (`session.rs:407-450`) also clones 10 `Arc`s out of the same
`&'session SessionConfig`. Holding `cfg: &'session SessionConfig` (or an
`Arc<Services>`) removes about 25 lines and the field-for-field mirror.
Group the four loose auth fields (`authenticated`, `auth_failures`,
`auth_login_user`, `auth_pending`) into an `AuthState` struct. Pass `mode`
to `new()` instead of setting it afterwards (`server.rs:812`). The
`#[derive(Serialize)]` with 15 `skip_serializing` attributes mixes the
log snapshot with the runtime state; a separate `SessionLog` view would
be cleaner.

`mail_from` (about 136 lines, `session.rs:908`) and `rcpt_to` (about 186
lines, `:1044`) are long but read linearly. Extract the quota/authority
sub-steps only when they are next touched.

### S3. `dns/src/lib.rs` (2,315 lines) mixes five subsystems — M

It holds the one-shot queries (`:163-310`), the cache (`:317-425`), stats
(`:427-505`), the pipeline (`:526-818`), the pooled client (`:820-1256`)
and 1,050 lines of tests. **Split into** `oneshot.rs`, `cache.rs`,
`stats.rs`, `pipeline.rs`, `client.rs`, plus `tests/`, with
`lib.rs` re-exporting. Also in this crate:

- **`deku` is used only for the 12-byte header** (`proto/mod.rs:306`).
  Everything else is hand-written `from_bytes`/`to_bytes`. Replacing it
  with about 30 lines of shifts removes a proc-macro dependency (and
  `bitvec`) from the most security-critical parser.
- **`QType` is record *data*, not a query type** (`proto/mod.rs:676`).
  Meanwhile `record_type`/`qtype` are bare `u16`. Rename it to `RData` and
  add a `RecordType` (see B1).
- `#[allow(dead_code)]` on `pub` structs (`proto/mod.rs:56,352,404`)
  has no effect. Delete it.
- `let _ = data.write_all(…)` on a `Vec` (about 20 sites) hides an
  infallible call behind an ignored `Result`. Use `extend_from_slice`.
- `as u16` on section counts and rdata length (`proto/mod.rs:148,277-280,471`)
  should be `u16::try_from(..)?`, so an oversized message fails to encode
  instead of producing a corrupt one. They can't overflow today, because
  the client builds the messages, but the encoder is `pub`.

### S4. `dkim/src/lib.rs` puts production code after tests — S

The `mod tests` block spans `:723-1385`. Then `DkimKeyRecord`, key fetch,
`verify_signature`, `verify_with_key`, `verify_dkim`, `fetch_keys`, and
`verify_with_keys` follow (`:1396-1870`, 20 items), then two more test
modules (`:1876`, `:2009`). **Split into** `signature.rs` (tag parsing),
`canon.rs`, `key.rs`, `verify.rs`, plus `tests/` modules.

### S5. `mailparse`'s typed (pest) layer is unused in production — S (decision)

Production calls only `find_separator`, `extract_raw_headers` and
`parse_raw_message`, which are pure byte scanning. `parse_message`,
`parse_headers`, `MailHeaders`, and the `mail.pest` grammar (lines
`33-1778` of `lib.rs`, plus 350 grammar lines) are reached only from tests,
fuzz, and one `dkim` test assertion (`dkim/src/lib.rs:1303`). They pull in
`pest`, `pest_derive` and `jiff`.

**Recommendation:** decide. Either put it behind a `typed` cargo feature
(default off), moved to `mailparse/src/typed/`, or delete it until a
feature needs it (for example a console that shows parsed headers). Keeping
a second, unused RFC 5322 parser around invites someone to wire it in
later and create a parser differential with the raw scanner that DESIGN
§11 deliberately standardised on. `mailparse` is also the only edition-2024
crate (see W2).

### S6. `spf::parser::parser` — XS

`spf/src/parser/mod.rs:3-7` allows `module_inception` "rather than
restructured". Fix it now, while there is only one external path
(`fuzz/fuzz_targets/spf_record.rs:5`): move `parser/parser.rs` into
`parser/mod.rs` (or `spf/src/record.rs`) and re-export `parse` and
`SpfMacroSubs` at `spf::`.

### S7. Test layout — withdrawn

This originally recommended moving test modules over ~300 lines into
`<module>/tests.rs`. Withdrawn at the owner's direction: unit tests stay
inline, at the bottom of the module they test, so they are found next to
the code. When a module is split, its tests stay inline too.

---

## 5. Small code-level cleanups

Each is XS. Batch them into one "tidy" PR.

- **Tests that assert nothing:** `spf/src/parser/parser.rs:781-787`
  (`test_ipv4net` only `println!`s) and `dns/src/proto/mod.rs:1074-1078`
  (`test_txt_response` only prints). Add assertions or delete them.
- **Truncating casts in production:** `dmarc/src/psl.rs:239`,
  `mailserv/src/auth.rs:417,847` (`usize as u32`), `spool.rs:945` and
  `message.rs:87` (`i64 as u64`). Use `try_from` or `cast_unsigned()`
  with intent comments.
- **`use super::*`** in `session/message.rs:9` pulls in about 30 names.
  List them, so it's clear what end of data depends on.
- **Unused `async`** on `server.rs:691` (`refuse_async`, which never
  awaits; it only spawns), and on the test `delivery.rs:1232`.
- **TODOs** without owners: `spf/src/lib.rs:466`, `mailparse/src/lib.rs:1236`.
  Link them to PLAN items or remove them.
- **`clippy::pedantic` surfaces about 300 warnings.** Most are style
  noise. Worth enabling selectively in `[workspace.lints]`:
  `cast_possible_truncation`, `cast_sign_loss`, `match_same_arms`,
  `unused_async`, `wildcard_imports`, `redundant_closure_for_method_calls`.

---

## 6. Workspace and build hygiene

### W1. Centralise dependency versions — S

`[workspace.dependencies]` covers 4 crates. Meanwhile `tokio` is declared
in 6 manifests, `anyhow` in 6, `serde` in 4 with three different minimum
versions (`1.0.207`, `1.0.210`, `1.0.218`), and `clap`, `base64`, `sha2`,
`ipnet`, `rcgen`, `tokio-rustls`, `serde_json` in 2–3 each. Move all
shared dependencies to the workspace and use `x = { workspace = true }`.

### W2. Add `[workspace.package]` and `[workspace.lints]` — S

- Edition: 8 crates use `2021`, `mailparse` uses `2024`. Pick one
  (2024, with the 1.100 toolchain) and inherit it.
- Add `rust-version = "1.100"`, `publish = false` (only `fuzz` has it),
  and a `license` once one is chosen. **There is no LICENSE file.**
- Lints: `#![warn(missing_docs)]` is repeated in 7 crate roots, and
  `dnsq` has its own `[lints.clippy]`. Move them to `[workspace.lints]`
  and use `lints.workspace = true`.

### W3. Unused and misplaced dependencies — XS

- `dmarc` declares `anyhow` and never uses it (`dmarc/Cargo.toml`).
- `dns` enables `tokio = { features = ["full"] }`. As a library, it needs
  only `net`, `io-util`, `time`, `sync`, `rt`. Leave `full` to the binaries.
  The same applies to `smtp`.
- After D1, spf's TLS dev-dependencies go away.

### W4. Redundant per-crate `.gitignore` files — XS

`dkim/`, `dns/`, `dnsq/`, `mailparse/`, `mailserv/`, `smtp/`, `smtp-client/`,
`spf/` each contain `/target`. The root `.gitignore` already ignores
`target/`, and workspace members build into the root `target/`. Delete
them (keep `fuzz/.gitignore`, a separate workspace).

### W5. `mailparse/test/` vs `tests/` — XS

The fixture `mailparse/test/trace` sits in a directory named like Cargo's
`tests/` but isn't one. Move it to `mailparse/tests/fixtures/trace` to
match `dkim/tests/fixtures/`.

---

## 7. CI and tooling

- **Action versions disagree:** `fmt` uses `actions/checkout@v6`; the other
  jobs use `@v4` (`.github/workflows/ci.yml`). Use one, and pin by SHA
  for a security-sensitive project.
- **The toolchain is stated twice:** each job passes `toolchain: "1.100.0"`
  even though `rust-toolchain.toml` already pins it. Use
  `dtolnay/rust-toolchain@master` with no input (or plain `rustup show`),
  so bumping means editing one file.
- **No rustdoc job**, although PLAN.md claims "rustdoc … clean". Add
  `RUSTDOCFLAGS=-Dwarnings cargo doc --workspace --no-deps`.
- **No dependency policy check:** consider `cargo deny` (licenses,
  duplicate versions, banned crates) next to `cargo audit`.
- **`flake.nix`:** the description says "Rust v1.100.0", but it installs
  `rust-bin.stable.latest.default`. Use
  `rust-bin.fromRustupToolchainFile ./rust-toolchain.toml`. `devShell`
  is deprecated (use `devShells.default`). The shell also ships personal
  tools (`claude-code`, `pi-coding-agent`, `allowUnfree`, an env var).
  Move those to a personal overlay or `.envrc`, so the project flake
  holds only what building and fuzzing need.

---

## 8. Documentation and repository hygiene

### H1. Broken links to deleted review docs — XS

Commit `5ff3812` ("security fixes, regression tests") deleted
`docs/reviews/README.md`, `FINDINGS.md`, `REPORT.md`, `SECURITY-AUDIT.md`
and `SECURITY.md`. Several files still link to them:

- `README.md:21`, `PLAN.md:9` and `DEPLOYMENT.md:16` link `docs/reviews/README.md`.
- `PLAN.md:129` links `docs/reviews/FINDINGS.md`.

Either restore the index (it promised "maps their finding IDs to where
each item stands now") or update the links.

### H2. Stray `claude --resume <uuid>` at `README.md:400` — XS

Reported in AUDIT R3.2, R4.2, A4 and R9.3, and still present. It also
publishes a local session ID. Delete it. The fact that an XS item
survived four rounds is itself a finding: informational audit items have
no tracked owner (see H5).

### H3. Hard-coded test counts are stale — XS

`README.md:313`, `DESIGN.md:746` and `PLAN.md:3` say 347 tests, but the
suite runs 382. Drop the numbers ("the full suite, hermetic, one
`#[ignore]`d live test") or have CI print them.

### H4. Architecture docs drift — XS

- DESIGN §2's dependency graph leaves out `mailserv → dns, mailparse` and
  `dkim → dns`. The README's "Workspace layout" is a second copy of the
  same table. Keep one (DESIGN) and link to it.
- `PLAN.md` §4 says "Nothing is open in this section". Link this
  REFACTOR.md from there, so the code-quality backlog has a home.

### H5. `AUDIT.md` is a 1,628-line append log — S

`AUDIT.md` holds nine rounds and two fix-status addenda, each with its own
H1. Round labels mix dates and letters ("2026-11-26B" … "F"). Finding
status sits in each round's prose, so the current state of any one ID
means reading the whole file. **Recommendation:**

- Split it into `docs/reviews/2026-11-26-round-NN.md`, each immutable once
  written.
- Restore `docs/reviews/README.md` as the **single status table**: ID,
  severity, round, status, fix commit or PR, owner. Informational items
  get rows too.
- Store this file there as the code-quality counterpart.

### H6. Commit hygiene — ongoing

There are 38 commits. Recent messages include `AUDIT`, `audit round 9.`,
`security round 8`, and "security fixes" five times. Some commits mix
unrelated changes (`ee7c91c`: credential reload, grants, file permissions,
a duplicate-delivery fix, tests, and the `main.rs` split). One labelled
as code fixes deleted five docs (`5ff3812`). For a security-sensitive
codebase heading to production, `git log` and `git bisect` are part of
the audit trail. Going forward:

- Make one logical change per commit. Keep doc-only and refactor-only
  commits separate from behaviour changes.
- Write an imperative subject naming the area: `session: make spool
  non-optional`, `dns: replace deku header codec`.
- Reference the finding ID in the body: `Fixes AUDIT H1`.
- Work on short-lived branches with PRs into `main` (CI runs on
  `pull_request` already). Even solo, this gives each fix a reviewable
  unit and a CI record.
- Optionally use a commit-msg convention (Conventional Commits) and a
  `CHANGELOG.md` from the first tagged release.

---

## 9. Already in good shape (keep doing this)

- The protocol/policy split, and verdicts that bind state (`smtp::Control`).
- `dns::Lookup` (found / absent / temporary) matched exhaustively
  everywhere. This is the pattern to copy for B1.
- Every production `expect` guards a real invariant
  (`dns/src/lib.rs:1065,1134,1200`, `config.rs:510`, `authority.rs:370`),
  apart from A3.
- Blocking I/O and argon2 consistently run on the blocking pool.
- The spool/drain separation (`SpoolWriter` / `SpoolQueue`) and the
  `PayloadEncryptor` seam already fit an outbound queue **[TX]**.
- Hermetic tests, CI fuzz smoke runs with committed regression seeds, and
  a `cargo audit` ignore list with written reasons.
- Doc comments are thorough and explain *why*, not just *what*.

---

## 10. Suggested order

**Phase 0 — before pilot go-live (about 1 hour, docs/config only):**
H1, H2, H3, W3 (`dmarc` anyhow), W4, CI action versions.

**Phase 1 — mechanical, no behaviour change (1–2 days):**
D2, D3+A3, D4, D8, the §5 batch, S6, W1, W2, D1, D7. Each is a separate
commit. The suite should stay at 382 passing throughout.

**Phase 2 — type tightening (1–2 days):**
A1 (with `MemorySpool`), A2 (`Reply`), S2.

**Phase 3 — structure (3–5 days):**
B5 (lib/bin), S1 (`server::run`), S3 (dns split + deku), S4 (dkim split),
S5 (decide on mailparse typed).

**Phase 4 — TX readiness (when outbound work is scheduled):**
B1 (`dns::Resolver`, AAAA), B2 (`smtp::server`, then `smtp::client`), B3
(async authority/sink), B4 (reload model), B6 (config sections).

Phases 1–3 don't change wire behaviour. Rerun the fuzz smoke targets after
S3 (DNS codec) and B2 (state machine), and diff the session transcripts in
`server/tests.rs` before and after.

---

## 11. Progress (updated 2026-12-03)

Phases 0–3 are done, and so is the composition work below them. The suite
passes (1 ignored); clippy, rustfmt and rustdoc (`-D warnings`) are clean,
and the fuzz workspace builds. Paths in the rows below are where the code
was when the row was written; later rows (the `mx` crate, `mx` by
responsibility) moved much of it, and DESIGN.md §2 has the current
layout.

| Item | Status |
|---|---|
| H1 broken links | Done: `docs/reviews/README.md` restored as an index pointing at history; PLAN §4 links fixed |
| H2 stray `claude --resume` line | Done |
| H3 stale test counts | Done (numbers removed) |
| H4 PLAN §4 | Done: links this file |
| CI | Done: one `checkout@v6`; new `doc` job (rustdoc was **not** clean as PLAN claimed: 4 private intra-doc links, fixed) |
| W1 workspace dependencies | Done: shared versions and members in `[workspace.dependencies]` |
| W2 workspace package/lints | Done: edition **2024** everywhere, fuzz included (`cargo fix --edition`; the 27 tail-expression drop-order sites reviewed, none releases a guard earlier; `rng.gen()` → `rand::random()`; nested `if let` collapsed into let-chains), `rust-version`, `publish = false`, `missing_docs` via `[workspace.lints]`; crate docs added to `dnsq`, `smtp-client` |
| W3 unused/over-broad deps | Done: `dmarc` anyhow removed; `dns`/`smtp` no longer enable tokio `full`; spf's TLS dev-deps gone |
| W4 per-crate `.gitignore` | Done (removed) |
| D1 mock DoT resolver | Done: `dns::testing::MockDot` (feature `test-util`), used by dns, spf, mailserv |
| D2 `write_durable` | Done: `fsutil::write_durable` |
| D3 + A3 lock poisoning | Done: `locks.rs` (now `mx/src/locks.rs`); authority no longer panics on poison |
| D4 Unix time | Done: `clock.rs` (now `mx/src/clock.rs`) |
| D7 `SessionConfig` literals | Done: `testutil::test_session(dns)` baseline |
| D8 std reimplementations | Done |
| §5 batch | Done: print-only tests now assert; checked casts in the DNS encoder and punycode; `use super::*` replaced; `refuse_async` → sync `spawn_refusal`; no-op `#[allow(dead_code)]` and `let _ = vec.write_all` removed |
| S6 `spf::parser::parser` | Done: `spf::parser` |
| A1 optional spool/sink | Done: required. Tests use `testutil::MemorySpool` and `HoldingSink` (fails every delivery, so mail stays queued, as `None` used to). New test: an accepted message is in the spool |
| A2 reply kinds | **Partly**: the two mislabelled `454` replies fixed; `Control::reject`/`tempfail` debug-assert the reply class (5xx/4xx), so tests and CI fuzzing catch mismatches; repeated literals made consts. The typed `Reply` was done later (see "A2: typed `Reply`" below) |
| S2 `UserSession` | **Partly**: 13 cloned config fields replaced by one `cfg` borrow; `mode` comes with the `smtp::Connection` passed to `new()`; the AUTH exchange is one `AuthExchange` enum (see "Session split" below). The separate log view was done later (see "Session record view" below) |
| flake.nix | Not done (left alone for now, your call) |
| D5 hot-reload snapshot | Done by B4: `mx::reload::Reloadable<T>` (see below) |
| D6 reply strings | Done by A2: every reply is an `smtp::Reply` const (see below) |
| W5 `mailparse/test/` | Done: fixture moved to `mailparse/tests/fixtures/` |
| S4 `dkim` layout | Done: `signature`, `canon`, `key`, `verify` modules; public API unchanged (29 items). Tests inline (see S7) |
| S3 `dns` split | Done: `single` (one-shot queries), `cache`, `stats`, `pipeline`, `client`; public API unchanged. Tests inline (see S7) |
| S3 `deku` | Done: hand-written 12-byte header codec (`DnsHeader::from_wire`/`to_wire`), checked equal to deku on all 65,536 flag combinations before deku was removed; `deku` and `bitvec` gone from the lockfile; 60 s fuzz run of `dns_message` clean (8.2M inputs) |
| B5 lib/bin | Done: every module in the library. (`mailserv::serve` was later removed: `main` composes the server, see Composition step 2) |
| S1 `server::run` | Done (since superseded by `Startup`/`Server`, Composition steps 1–2): 40 lines over `prepare_privileged`, `drop_privileges`, `open_authority`, `open_storage`, `spawn_drain`, `Services::build`, `accept_loop`, `graceful_shutdown`. Blocks moved verbatim (all 52 string literals unchanged), startup order unchanged; checked by running the binary (SMTP exchange, SIGHUP, SIGTERM) |
| S5 `mailparse` typed view | Done: behind the `typed` feature (off by default); `pest`/`pest_derive` no longer in the server's build. CI's doc job uses `--all-features`. Decided (2026-11-29): keep the gate and `typed.rs`; the raw view is core. The typed view parses MIME headers only (no multipart bodies or transfer decoding), so MIME body parsing would be new work if content inspection is ever added. CI now lints and tests it explicitly (`-p mailparse --all-features`), instead of through `dkim`'s dev-dependency |
| S7 test layout | Withdrawn and reverted: every test module moved out (the 8 over 300 lines, and the `dkim`/`dns` tests moved during their splits) is back inline, restored verbatim from `03000ae` |
| Phase 4 (B1, B3, B4, A2's `Reply`) | Done: B1, B2, B3, B4, B6 and A2's `Reply` (see below) |
| Composition, step 1: pluggable sessions | Done: `smtp::Connection`, `smtp::ListenerMode`, `SmtpSession::closed`. `Server::run` takes a closure `Fn(Connection) -> S` for any `S: SmtpSession` (called in the connection's task); the accept loop and connection driver are generic over it. `UserSession` holds an `Arc<SessionConfig>`. No factory trait or type (a `SessionFactory` trait and `MxPolicy` were tried and removed) |
| Composition, step 2: `main` composes | Done: `serve()` removed. `main` runs `Startup::prepare` (privileged), `drop_privileges`, opens the spool, sink and authority, starts the drain, builds the `SessionConfig`, and calls `Server::run` with a closure returning `UserSession::new(connection, cfg)`. The server builds no session or store; the stock glue is in `compose.rs` (`Stores`, `mx_session_config`, `authority_from_config`). `authority`, `config`, `delivery`, `spool` and `verdict` are public modules, so a custom store can name the types its trait uses. Checked by running the binary (delivery to maildir, SIGINT shutdown) |
| Composition, step 3: `mx` crate | Done: `address`, `auth`, `authority`, `clock`, `delivery`, `fsutil`, `headers`, `limit`, `locks`, `quota`, `session` (with `message`), `spool`, `verdict` and `testutil` moved with `git mv`, tests inline. `mailserv` keeps `config`, `server`, `compose`, `tls`, `privdrop`, `hashpw`, `main`. `SessionConfig`'s fields are public. `mx::testutil` (and `auth::test_credentials`, `AuthConfig::from_credentials`, `StorageLimits::unlimited`) are behind the `test-util` feature for `mailserv`'s tests. The `Received:` header's software name is now a constant (`mailserv`); it came from `CARGO_PKG_NAME`, which would have become `mx`. Fuzz targets use `mx::headers`. DESIGN §2–§3 updated |
| Composition, step 4: async sinks | Done: `DeliverySink::deliver`/`usage` return `SinkFuture` (a boxed `Send` future; no new crates); `deliver` takes `Arc<[u8]>`. `MaildirSink` keeps its file code as `deliver_blocking`/`usage_blocking` and runs it on the blocking pool. `sweep_debris` left the trait: `MaildirSink::sweep_debris`, run hourly by `delivery::spawn_debris_sweep`, which `main` starts. The drain is async (spool calls on the blocking pool), each pass its own task so a sink panic ends only that pass. New `RoutingSink`: per mailbox domain, with a default; `deliver` and `usage` route alike. DESIGN §8 updated. Checked by running the binary (two recipients delivered, quota on) |
| `mx` by responsibility | Done: each responsibility is a module holding its trait and types, with one file per implementation. `sink` (`DeliverySink`, `SinkFuture`) with `sink/maildir.rs` and `sink/routing.rs`; `spool` (traits and records) with `spool/disk.rs`; `authority` (`RecipientResolver` and its types) with `authority/file.rs` and `authority/fixed.rs`; `drain.rs` and `trace.rs` split out of the old `delivery.rs`. `git mv` kept history on the larger piece of each (`delivery.rs` → `sink/maildir.rs`, `spool.rs` → `spool/disk.rs`, `authority.rs` → `authority/file.rs`). Tests inline with the code they test; `sample_meta` moved to `testutil` (used by the trace and drain tests). `DEBRIS_MIN_AGE` moved to `fsutil` (spool and maildir sweeps). `spawn_drain` takes any `SpoolQueue`. Top-level re-exports unchanged |
| Whitespace helpers | Done: `is_wsp`, `is_fws`, `trim_fws` defined once in `mailparse`; `dkim`'s `is_wsp`/`trim_fws_bytes` and `mx`'s `trim_header_fws` removed (byte-for-byte the same function; canonicalization unchanged). `dkim` keeps a `&str` wrapper, `trim_fws_str`, for tag parsing |
| `mailparse` by concern | Done: the address and RFC 2047 parsing moved from `mx::headers` to `mailparse` (`mailbox_list`, was `from_authors`; `MAX_MAILBOXES`, was `MAX_AUTHORS`; `decode_encoded_words`; `unfold`; `header_block`, replacing `header_block_end`), code unchanged. `mailparse` split into `error`, `whitespace`, `raw`, `address`, `encoded_word`, and `typed` with `typed/types.rs` and `typed/fields.rs`; everything re-exported at the root. `mx::headers` keeps the end-of-data policy only. `mailparse` now depends on `base64` (already a workspace dependency); `mx` uses it only in tests. D9 (two address parsers) stands: `mailbox_list` (raw, used) and the typed grammar (unused in production) |
| One domain rule (new `domain` crate) | Done (2026-12-03): five normalizers with differing rules replaced by `domain::normalize_domain` (no dependencies), used by `mailparse::mailbox_list`, `dmarc` (discovery, `policy_for`, both alignments), `dmarc::psl`, `mx::auth` grants and `mx::address::valid_helo`. `check_name`, `InvalidName` and the 63/253 limits moved there from `dns::proto` (re-exported, API unchanged); `dkim`, `spf` and `mx::headers` use the shared 253 instead of their own. Behaviour changes, all stricter: one trailing dot only (`example.org..` no longer equals `example.org` in the PSL, DMARC discovery or `policy_for`); `aligned_strict` now ignores case and one trailing dot (`example.org.` aligned relaxed but not strict before); grants gain the 253-octet limit; HELO's limit is 253 octets (was 255); only space, tab, CR and LF are trimmed (form feed and Unicode spaces were trimmed by `str::trim`). `dmarc::fetch_policy` fails with the new `DmarcError::InvalidDomain` for a From domain that isn't a hostname instead of finding no policy (unreachable from `mx`, whose `From:` parser applies the same rule first) |
| Server independent of `mx` | Done (2026-12-03): `mailserv::server` uses no `mx` item. AUTH left the server: `compose::load_auth` reads the credentials in `main` between `Startup::prepare` and `drop_privileges`; SIGHUP runs hooks registered with `Server::on_reload` (the stock one, `compose::credentials_reloader`, also warns at startup when the service user can't read the file). Storage left it too: `Startup::create_owned_dirs` is generic, and `compose::prepare_storage` calls it for the spool and maildir and warns about their paths. `ConnectionLimiter` (with its slot, reasons and tests) moved from `mx::limit` to `mailserv::admission` with `Admission`; `create_owned_dir_all` moved from `mx::fsutil` to `mailserv::privdrop`. `mx_session_config` takes `auth` as a parameter. Checked by running the binary: credentials loaded, a message delivered to maildir, SIGHUP reloaded the credentials, SIGTERM shut down cleanly |
| Session split | Done (2026-12-09), review items 3–7. **`end_of_data`** (380 lines) is a short driver over `check_and_spool`, whose steps return `Result<_, smtp::Control>`: `check_header_block`, the quota recheck, `verify_dkim`, `check_from` with `check_sender_grants` (the `From:` and `Sender:`/`Resent-*` grant checks share `all_granted`), `check_dmarc`, `spool_message`, `start_fast_path`; its two inline `550` replies are consts. **`rcpt_to`** keeps the preconditions and the refusal arms; `resolve_recipient` holds the cache and timeout, `accept_recipient` the size and quota checks, `Transaction::add_recipient` the update; the `503` is `NEED_MAIL`. **SPF**: `helo` and `mail_from` share `evaluate_spf(stage, sender, domain)`, which returns `Err(DnsBusy)` for each stage to map. **AUTH**: `auth_pending: Option<&str>` and `auth_login_user` became `auth_exchange: Option<AuthExchange>` (`Plain`, `LoginUser`, `LoginPassword(user)`), cleared on every final reply; the exchange and `verify_credentials` moved to `session/sasl.rs` (named `sasl`, since `auth` is the credentials module), with the repeated replies as consts. The in-progress exchange is no longer in the session record. **Delivery**: the fast path and the drain share `sink::deliver_all`; log changes: the drain now logs each delivered copy, and a fast-path failure logs "delivery failed; message stays queued" (was "fast-path delivery failed; queued for retry"). Replies and their order unchanged; covered by the existing tests |
| Local cleanup batch | Done (2026-12-09), review items 11–15, 17, 18 and the small fixes. **11**: `ListenerMode::implicit_tls()` replaces the three `mode == Submissions` checks. **12**: every session reply is a named const in `mx/src/session/replies.rs`, grouped by stage (the repeated ones were already consts after the session split). **13**: `mx::limit` split into `limit/dns.rs`, `limit/probe.rs`, `limit/failure.rs`, tests with each; `limit::X` paths unchanged. **14**: `mx::auth` keeps `AuthConfig` (file, reload, check); `auth/password.rs` (hashing, parsing, `is_weak`, `dummy_like`) and `auth/grants.rs` (`SenderGrants`); public paths unchanged. **15**: `mx::address::split_address` (last `@`, parts may be empty) is the one split; `path_domain`, the MAIL FROM grant check, `unsafe_local_part`, `valid_reverse_path`, the authorities, the maildir and routing sinks, the grants parser and `Authentication-Results` use it; `auth::split_address` (which refused empty parts; every caller already refuses them) is gone. **17**: the 31 `dkim` tests moved from `lib.rs` into `canon`, `signature`, `key` and `verify`, and the `dns` tests into `cache`, `single`, `client`, `pipeline` and `proto` (one, `lookup_classifies_every_outcome`, tests `lib.rs` and stays); each crate's shared fixture (`dkim`: the signed test message; `dns`: `mock_a`) is a `#[cfg(test)] mod fixtures` in its `lib.rs`. Test bodies unchanged. `dkim/tests/dkim_fixtures.rs` (an integration test) is untouched. **18**: `dns/src/proto/mod.rs` became `proto.rs` (message codec, read helpers, hostile-input tests) with `proto/edns.rs`, `header.rs`, `question.rs`, `record.rs` (records and `QType`), `name.rs` (`Label`, the name checks); `dns::proto::*` paths unchanged. **Small fixes**: a panicked DKIM task answers its own `451 4.3.0 Message checks failed` (was the DNS-timeout text); `handle_connection`'s doc matches its signature and `closed`'s contract; "recipient authority ready" is logged once (the file branch logs "authority file opened"); a non-UTF-8 AUTH initial response reaches the policy as sent and is refused as bad base64 (it became an empty response, which LOGIN took as an empty user; new test); `new_queue_id` uses `clock::unix_now`; `UserSession.domain` (a copy of `cfg.domain`) is gone, so the session record no longer has a `domain` key; `sweep_sink_debris` is private; `--document-private-items` rustdoc is clean. Not done: `SmtpSession::INVALID_SEQ` (documented "kept for policy use") and `mailparse`'s `DateZoned` ("kept for API compatibility") are deliberate public API |
| B6 + item 8: one config definition, split | Done (2026-12-09). **One definition**: `Settings` is generated by a `macro_rules!` from one field list; each field is an optional flag (clap `Args`, flattened into `Args`) and an optional file key (serde, kebab-case, `deny_unknown_fields` kept), and the macro writes the field-by-field merge (`Settings::or`). `FileConfig` and the ~110-line `cli.x.or(file.x)` merge are gone; no new crates. Flat keys kept (your decision; sections would break existing files, since serde can't alias a flat key into a section while refusing unknown keys). `--help` is identical except the `--config` text, which no longer lists every key by hand. New tests: every flag is a file key (and `config` isn't); the README options table has a row for every flag. **Split**: `Config = { server: ServerConfig, mx: MxConfig }`. `Startup`/`Server`/`Admission` take `ServerConfig`; `Server::local_domains` is gone (the hosted-domain set is built by `compose::authority_from_config` from `--local-domains` and the domain); the server's startup log no longer prints policy values (the new "policy settings" line from `mx_session_config` does). `domain` is in `ServerConfig` (banner, `Received:`); `compose` reads both halves. **Item 8**: `Stores` fields are private and `Stores::start(authority, spool, sink)` starts the drain over that spool into that sink, so the drain can't use another sink. Background tasks now start with what they serve: the drain with the stores, the maildir debris sweep with the `MaildirSink` in `main` (a property of that sink), the DNS metrics task with the session config (it reports the policy's DNS limiter). Checked by running the binary from a TOML file: delivery to maildir, unknown-key and privileged-port errors, CLI over file, SIGTERM |
| Item 9: `server.rs` by concern | Done (2026-12-09). `server.rs` (2,179 lines) keeps `Startup`, `Server` (`run`, `on_reload`), the privileged phase, `bind` and the listening log (378 lines). `server/accept.rs`: the accept loop, `accept_on`, `canonical_peer`, the backstop grace. `server/shutdown.rs`: `ShutdownSignals`, `graceful_shutdown`. `server/connection.rs`: `handle_connection` and the end-to-end connection tests. The refusals (`spawn_refusal`, `refuse`) and their flood test moved to `admission.rs`, with the limits that decide them. Code and tests moved unchanged; checked by running the binary (delivery, SIGHUP, SIGTERM) |
| B2 + item 10: protocol off the policy trait | Done (2026-12-09). `SmtpSession` has only policy hooks; `run`, `handler` and `envelope_arg` were provided trait methods an implementor could override. **`smtp::Conversation<S>`** owns the session, the state machine's state, whether the banner was sent, and the `Limits`: `run(&mut stream) -> EndReason` (no unused `peer`/`domain`, the read limit a `Duration`, no `Result` that was never `Err`), and **`tls_established()`**, the RFC 3207 restart mailserv's driver did by hand (`state = Idle; greeted = true`, item 10). `smtp::SessionState` is gone. **`smtp::server::step`** (was `handler`) applies one line without I/O, for policy tests. **`Limits`** (`max_cmd_line`, `max_auth_line`, `max_data_line`, `max_read`) replaces the associated consts, so the 50-line `SmallSession` forwarding wrapper became `small_limits()`; `data_line_too_long` gets the limit it logs. The reply consts moved to **`smtp::reply`** (`smtp::reply::OK`, …; plus `AUTH_ABORTED`, which was inline). The crate is split into `control`, `reply`, `sasl`, `server` (the machine, the framing, and its 47 tests) and `session` (the trait, `Connection`, `ListenerMode`); the old root paths are re-exported. `anyhow` is no longer a dependency of `smtp`. Checked: all tests, a 60 s fuzz run of `smtp_session` (117,590 runs), and the binary (delivery with dot-unstuffing, SIGTERM); STARTTLS and implicit TLS are covered end to end by mailserv's connection tests. A2's typed `Reply` is not done |
| B3 (item 16): async authority | Done (2026-12-09). `DeliverySink` was already async (composition step 4), so this is `RecipientResolver`: `resolve` returns `ResolveFuture` (a boxed `Send` future, as `SinkFuture`; no new crates), and the session awaits it under `AUTHORITY_TIMEOUT` instead of wrapping it in `spawn_blocking`. `FileAuthority` moved its path and snapshot into a shared `Watched`, whose blocking change check and reload (`current`) run on the blocking pool; the lookup runs in memory after it. `StaticAuthority` answers with a ready future. The spool traits stay sync (local disk), as recommended. Behaviour unchanged except one log text: a panicked reload task reads `authority reload failed: …` (was `authority task failed: …`); still a `451`. Tests converted to `#[tokio::test]` |
| B1: `dns::Resolver` | Done (2026-12-09). The resolver trait moved from `spf` to `dns` as `dns::Resolver` (`txt`, `a`, `aaaa`, `mx`, `ptr`; `Sync` supertrait, so the `+ Sync` bounds are gone), implemented for `DnsClient` in `dns/src/resolver.rs`. `spf::SpfResolver` and `spf::DotResolver` are gone: callers pass the shared `DnsClient` (`&*cfg.dns`). `spf` (`check_host` and friends), `dmarc::fetch_policy` and `dkim` (`fetch_public_key`, `fetch_keys`, `verify_dkim`) are generic over it; `dmarc` depends on `dns` instead of `spf`. New `dns::RecordType` (A, PTR, MX, TXT, AAAA, with `code()`); `DnsClient::lookup` takes it instead of a raw `u16` (`query` keeps the `u16`, its tests and the mock server speak wire codes). The codec parses and writes **AAAA** (`QType::AAAA`), and `Lookup::map` is new. **Behaviour change (SPF, RFC 7208 §5.3/§5.4)**: `a` and `mx` now look up AAAA for an IPv6 peer and widen with the `//` prefix (they queried A, so an IPv6 peer never matched and absent A records counted as void lookups); IPv4 peers are unchanged. `ptr` still matches IPv4 peers only (gap rows updated in DESIGN §13, PLAN, DEPLOYMENT, ROLLOUT). Tests: `DotResolver`'s timeout, invalid-name and wire-qtype tests moved to `dns` as `DnsClient` tests (every lookup's wire type and answers, AAAA included); the `#[ignore]`d live DKIM key test is replaced by a fixture test of `fetch_public_key`'s outcomes (`dkim::fixtures::TxtFixture`), so the suite has no ignored test; `signature_count_is_capped` uses the fixture instead of a closed port; new SPF test for IPv6 peers. Checked: all tests, a 60 s fuzz run of `dns_message` (1.42M runs), and the binary |
| B4: one reload model | Done (2026-12-09). Decision (yours): **SIGHUP for everything, no polling**, written down in DESIGN §12 ("Reloading"). **`mx::reload::Reloadable<T>`** (`new`, `current`, `replace`; no new crates) replaces the two hand-written `RwLock<Arc<T>>` swaps in `AuthConfig` and `FileAuthority`. **Authority**: no more stat per lookup (and no missed same-size edit within one mtime tick): `FileAuthority::reload()` re-reads the file, a failure keeps the current policy; lookups are in memory, so B3's blocking-pool hop is gone (`resolve` returns a ready future). `compose::authority_from_config` now returns `(authority, SIGHUP hook)`, which `main` registers with `on_reload`. Behaviour change: publishing the authority file now needs `systemctl reload` (DEPLOYMENT C2 updated). **Grants** (your decision: a file): `--auth-senders` became `--auth-senders-file`, one `user=grant\|grant` line per login (`#` comments; a comma is refused, so a pasted old spec fails loudly; errors name the line). It is read with the credentials into one `Logins` swap, at startup and on SIGHUP; a broken grants file fails the reload like a broken credentials file. The old `auth-senders` key is a startup error pointing at the new one, as `auth-users` was. `credentials_reloader` warns when either file is unreadable after the privilege drop. One reload runner in `compose` (`spawn_reload`: blocking pool, spawned task, panics become errors) serves both hooks. DESIGN, README, PLAN and DEPLOYMENT updated; the "grants read only at startup" gap row is gone. Checked: all tests, and the binary: an authority edit doesn't apply until SIGHUP and does after; a broken authority file and a broken grants file are refused on SIGHUP with the old values kept; the old key is refused |
| A2: typed `Reply` | Done (2026-12-09). **`smtp::Reply { code, text }`**: the text holds everything after the code (the enhanced status code included, `"4.3.0 Mailbox check failed"`), a multi-line reply's lines joined with `\n`. `const fn new` for fixed replies (a code outside 200–599 is a compile error), `owned` for built ones; `code()`, `class()` (`ReplyClass`: `Completed`, `Intermediate`, `Transient`, `Permanent`, from the first digit), `text()`, `enhanced()` (the RFC 3463 code, when well formed and of the reply's class) and `to_bytes()` (the wire form: `code-` on every line but the last, CRLFs; a `\r` in the text is dropped, so text built from client data can't end a line early). The EHLO reply is now built as lines, without hand-written `250-` prefixes. **`Control`**: `Reject` and `Tempfail` became one `Refuse(Reply)` (the REFACTOR's alternative): the kind is the code's, so a mislabelled `454` can't happen; `Control::refuse` debug-asserts a 4xx/5xx and `accept` a 2xx/3xx. `DataControl::Abort`, `server_greet` and `data_line_too_long` carry a `Reply`; `step` returns `Option<Reply>` (none for data lines). Every reply const (`smtp::reply`, `mx/src/session/replies.rs`, `quota`) is a `Reply`, and so are mailserv's admission refusals (`LimitReason::reply`, `SERVER_BUSY`). No `Reply::parse` yet: it lands with the first reply-reading client (TX). Wire output unchanged: the 47 protocol tests compare bytes, and a binary session (EHLO, refusal, delivery with dot-stuffing, unknown verb, QUIT) is byte-identical. Checked: all tests, clippy, rustdoc, a 60 s fuzz run of `smtp_session` |
| Session record after a failed TLS handshake | Done (2026-12-09), your decision. `handle_connection` no longer returns early when a handshake fails or times out (STARTTLS or implicit TLS): `SmtpSession::closed` runs once at the end of every connection, so `UserSession` logs a session record for each admitted connection (after a failed STARTTLS it has the EHLO name and HELO SPF; on port 465 little beyond the peer). The `closed` contract (smtp), `handle_connection`'s doc and DESIGN §3 say so. New test `failed_tls_handshakes_still_close_the_session` (both listener kinds; it fails with the old early return). Checked with the binary: EHLO, STARTTLS, then non-TLS bytes log `TLS handshake failed` and the record with `helo` and `tls_active: false` |
| Session record view (S2's `SessionLog`) | Done (2026-12-10). `UserSession` and `Transaction` no longer derive `Serialize`, so their 15 `#[serde(skip)]`/`skip_serializing` attributes and `serialize_mode` are gone. `closed()` logs `UserSession::record()`, a borrowed `SessionRecord<'_>` (with a flattened `TransactionRecord<'_>` for an unfinished transaction), so the logged fields are listed in one place. The record is byte-identical: new test `the_session_record_has_a_fixed_shape` pins its exact JSON (keys, order, formats; with and without a transaction) and passed against the old derive before the change. Checked with the binary (a record with an unfinished transaction) |
| TODOs without owners (§349) | Done (2026-12-10). Both were already tracked; the comments now point there instead of saying TODO. `spf`: `exp=` explanations are a later feature (PLAN.md §6). `mailparse::typed`: `Content-Disposition` isn't parsed (documented on `ContentDisposition`; the server doesn't use the typed view). No other TODO/FIXME is left in the Rust sources |
