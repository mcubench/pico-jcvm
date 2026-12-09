# Handoff

Updated 2026-12-09. See [TODO](../TODO.md) and [external requests](EXT_REQUESTS.md).

## Last observed physical state
- 22A9DEAAA3D09795 (reader suffix `03 00`) runs normal max_crypto UF2
  `c25b183c…26194`, restored after separate profiling measurements. Starting
  from empty-card UF2 `a7ad2f99…9ae7d5`, full `CYCLE:PASS` ran 18/18 runtime
  tests. The unchanged physical SIO suite passed and cleaned up. The physical
  transaction suite passed 42/42 with cleanup. See the nested-abort logs below.
- The nested abort/export regression matrix is VPCD-only and passes with zero
  failures. It covers cached/fresh ISO and native exception translation,
  ordinary locals, persistent fields/arrays, native factories, indirect graphs,
  GC/handle replacement, deselect/restart and persistent sole-server roots.
  Persistent-root/native-factory and persistent-root/indirect-graph
  cross-products remain unexercised; no physical nested runner exists.
- Profiling image `be34f272…be39` on 22A9 measured the physical transaction
  workload: 84 FS_APDU entries, sync_bytes=294912 (max 45056),
  journal_bytes=12032 (max 2304), no FAULT/PANIC. Normal firmware was then
  rebuilt and flashed. Do not use the profiling image as acceptance evidence.
- EE11 last ran normal max_crypto SIO return-kind firmware `69e389b1…3243`;
  F42D last ran CAP/allocation review firmware `d97b4700…7f38f84`; 07E7 holds
  JCMathLib on a LOAD progress development image. Their prior evidence is in
  archived progress records. Check live campaigns and current USB identities
  before PC/SC or hardware work.

## Work in progress and next actions
- Nested SIO changes remain uncommitted and need independent review. Security
  YAML received implementation evidence only: requirement status, owner and
  applicability are unchanged. Full native unit tier is 44/44; host SIO 35/35;
  fixture verification and security-requirements check pass.
- Other independent and previously tracked work remains: FW-25/SEC_INV_018 and
  CAP-06 review, B11/B12/B13 acceptance and formal disposition, GP-01 release
  inventory, CCID-02 raw-USB window, BCV-04/RES-03 physical checks, API-03
  physical factory coverage, and the long MEM-01/PQC campaign gates.
- Existing outstanding review items are not closed by this work: physical
  nested fetch and caller-state coverage, power-failure injection, on-card
  verification, PRV-01 randomness, CCID abort hardware agreement, remaining
  resource/endurance runs, and the full mixed Windows workload.
- Preserve concurrent edits in `docs/review_rt_kimi_20261206.md`, the untracked
  review files, `tools/test-cap-classref-bound`, and `tools/test-security-unit`.
  They are not part of the nested SIO change and must not be scoped into its
  commit.
