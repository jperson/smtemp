# Security and design reviews

Review reports are kept **as written**: each is a snapshot of the tree it
names, so its line numbers and "open" lists describe that tree, not the
current code. Open work lives in [PLAN.md](../../PLAN.md); the current
design and its gaps are in [DESIGN.md](../../DESIGN.md).

| Report | What it covers |
|---|---|
| [AUDIT.md](AUDIT.md) | Security audit rounds 2–9 (2026-11-22 to 2026-11-26) and their fix-status addenda |
| [REFACTOR.md](REFACTOR.md) | Code-quality, refactoring and repository-hygiene review (2026-11-26, `53be105`) |

## Earlier reports

The first-round reports (REPORT.md, SECURITY.md, SECURITY-AUDIT.md,
FINDINGS.md, and the dated AUDIT_2026112x files) and the finding-status
index that went with them were removed in `5ff3812`. Read them from history,
for example:

```sh
git show 5ff3812^:docs/reviews/README.md     # the old index and status tables
git show 5ff3812^:docs/reviews/FINDINGS.md   # design and code-quality findings
```
