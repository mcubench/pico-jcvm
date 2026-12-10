# Handoff

Updated 2026-12-10. See [TODO](../TODO.md) and [external requests](EXT_REQUESTS.md).

## Active PC/SC runs
- none

PC/SC runners (`tools/test-security-unit`, `tools/test-gp-get-data-vpcd`,
`pcsc_refresh_if_reader_missing`) refuse or skip unless this section is exactly
`- none`. List a live run here as `- <chip ID>: <what, until when>`.

## Last observed physical state
- 22A9DEAAA3D09795 (reader suffix `03 00`) runs normal max_crypto UF2
  `2a962b32…9310` (commit `14c7765d` source), restored after a diagnostic
  profiling image `6f61c872…7e`. Full `CYCLE:PASS` 18/18 and the physical
  transaction suite 42/42 with cleanup. Storage was preserved (development
  cycle), not an empty-card image.
- EE11, F42D and 07E7 were seen on USB on 2026-12-10 and not flashed. Their
  last images are in archived progress records; EE11's final rollback-failure
  cycle recorded UF2 `e15812c6…35c7`. Check current identities before use.

## Work in progress and next actions
- Committed: cold-GC foreign array registration, install nested-commit
  rollback and install exception status (`14c7765d`); shared PC/SC preflight
  (this step). Both need independent review; security YAML got evidence only.
- Still open from the 2026-12-10 daily review: finding 4 (security testing
  plan states fixed defects as active). Open install gaps: tear with an open
  nested level, capacity inside a nested level, failed-install hardware metrics.
- Nested SIO matrix is VPCD-only; persistent-root/native-factory and
  persistent-root/indirect-graph physical cross-products remain unexercised.
- Other tracked work: FW-25/SEC_INV_018 and CAP-06 review, B11/B12/B13
  acceptance, GP-01 release inventory, CCID-02 raw-USB window, BCV-04/RES-03
  physical checks, API-03 physical factory coverage, MEM-01/PQC campaign gates,
  power-failure injection, on-card verification, PRV-01, CCID abort agreement.
- `docs/reviews/daily/2026-12-10.md` is untracked review input; preserve it.
