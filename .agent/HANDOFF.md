# Handoff

Updated 2026-12-11. See [TODO](../TODO.md) and [external requests](EXT_REQUESTS.md).

## Active PC/SC runs
- none

PC/SC runners (`tools/test-security-unit`, `tools/test-gp-get-data-vpcd`,
`pcsc_refresh_if_reader_missing`) refuse or skip unless this section is exactly
`- none`. List a live run here as `- <chip ID>: run=<Step-Id> <what, until when>`;
a runner started with `PICO_JCVM_PCSC_OWN_RUN=<Step-Id>` ignores only that entry.

## Last observed physical state
- 22A9DEAAA3D09795 (reader suffix `03 00`) runs a normal max_crypto
  development UF2 `17d321e6…9d3d` from `20261211-0801-rv19-cleanup-gap`
  (restored after the baseline boot check, serial runtime 8/8,
  `20261211-0803-kat-baseline-boot`). Development storage was preserved.
- F42D runs normal max_crypto UF2 `4abe8bb7…fb38` from `20261211-0815-dr09-install-capacity-restart`, built at 08:10:42 while another
  agent's uncommitted self-test edits landed (08:10:54), so it may include them; reflash before
  using it as evidence. Storage kept: packages A000000155000001/2/3 with two instances predate it.
- EE11 and 07E7 were seen on USB on 2026-12-10 and not flashed. Their
  last images are in archived progress records; EE11's final rollback-failure
  cycle recorded UF2 `e15812c6…35c7`. Check current identities before use.

## Work in progress and next actions
- Committed: cold-GC foreign array registration, install nested-commit
  rollback and install exception status (`14c7765d`); shared PC/SC preflight
  (`509a225c`). Both need independent review; security YAML got evidence only.
- [Assessed task list](../docs/task-backlog/README.md) maps TODO and the docs
  plans to current evidence, assignments and dependencies. Firmware priorities
  include boot KAT failure, legacy array provenance, RSA-CRT verification and
  allocation recovery. Install failure metrics and interruption remain open.
- Nested SIO matrix is VPCD-only; persistent-root/native-factory and
  persistent-root/indirect-graph physical cross-products remain unexercised.
- Other tracked work: FW-25/SEC_INV_018 and CAP-06 review, B11/B12/B13
  acceptance, GP-01 release inventory, CCID-02 raw-USB window, BCV-04/RES-03
  physical checks, API-03 physical factory coverage, MEM-01/PQC campaign gates,
  power-failure injection, on-card verification, PRV-01, CCID abort agreement.
- `docs/reviews/daily/2026-12-10.md` is untracked review input; preserve it.
