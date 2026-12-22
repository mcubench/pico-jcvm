# Handoff

Updated 2026-12-22 (v0.4.1 candidate: new build from `main` at or after
`2dbba4d7`, user decision for review M-3; `fd15bd31` was v0.4). See [v0.4 plan](../RELEASE_PLAN.md), [TODO](../TODO.md), and
[external requests](EXT_REQUESTS.md).

See [session continuity](SESSION_CONTINUITY.md) for runner locking and entry format.

## Active PC/SC runs
- none

## Last recorded physical evidence

- F42DD9D07D6D2B07 (`01 00`) — source ID now `1F5FFB4309DCB021` (external session).
  DR-15 fills passed with cleanup. Existing package A000000151000201 retained.

- EE116F37C7E4A04E (`00 00`) — FN-DSA development image: normal `max_crypto`
  empty-card UF2 `3bdfdb55…802e` (firmware `507da5dd…efee`), ISD only after the
  PQC probe run, one jc305/jc32 support pass and RESOURCE-02 probes
  (`20261219-1545-fndsa`). Not a release candidate; `fd15bd31` is unchanged.

- 07E74C5D7A038DEC (`00 00`) — normal max_crypto `2dbba4d7` (build-time submodule
  patches only), UF2 `0613154f…69f3`, CYCLE:PASS; `tools/test-sd-reconnect-physical`
  passed twice, ISD only (`20261221-1258-sd-reconnect-clean`). Earlier `450bd159`
  results (descriptor, native, FN-DSA 333/333) are on the previous image.
  Windows rerun WIN-FNDSA-20261221 open.
- 22A9DEAAA3D09795 (`03 00`) — 24 physical runners passed on `cde25710`.
  Last runner reflashed normal `max_crypto` (`20261215-4100-physical-tier-final`).
- Windows 4CDA5BC1B136E46A (`Pico2 JCVM CCID 0`) — `fd15bd31` focused pass
  JCMathLib, PQC performance 33/33, DELETE 3.643 s, ISD only
  (`20261219-0909-windows-fd15bd31`). No pqc, symmetric, all or reconnect.

## Open work
- v0.4.1 review fixes committed (`20261220-2250-v041-*`); fix status for reviewer/user (TODO SEC-V041-REVIEW).
- GP DAP with SSDs (`docs/plan_dap_20261219.md`, steps `20261219-2253`/`-2307`): RSA-1024
  DAP passed on F42D and the emulator (`tools/test-gppro-dap-vpcd`). RSA-2048, ECC,
  Delegated Management open (TODO GP-05-DAP). GP-05 is an agent draft, needs user review.
- FN-DSA-512/1024 (CHOUPI extension, `20261219-1545-fndsa`) is implemented and
  accepted on EE11 per SPEC INV-26/27. SPEC amendment committed as `ad7340d5`.
  Open: TODO FNDSA-01..03, independent review.
- [Mythos52 assessment](../docs/architecture_review_mythos52_20261216_astrareview.md)
  recounts 21 SA index differences. SEC-NATIVE-INDEX still fails on the PC header.
  No hardware, release or ledger change.
- H1–H3 had their scoped review in the
  [2026-12-17 daily review](../docs/reviews/daily/2026-12-17.md). Its two
  findings are fixed: H1 requests now survive INSTALL (`374264ef`, bound to the applet in `fd15bd31`), H2 wrapper
  requires an ISD-only card (`1f187636`). Both await independent review.
  22A9's current image is unverified (later evidence on `d8c20d36`); check it before use.
- `fd15bd31` supersedes `374264ef`. Focused Windows results are recorded.
  Confirm Windows scope at sign-off. Independent review remains open for
  F-01/RMI, C12-09, H1/H2 and the December 19 fixes. See the draft release
  notes for candidate-specific power-removal decisions.
- [Release gate](../RELEASE_PLAN.md#release-gate--one-exact-candidate) awaits
  independent sign-off. The user set SEC_INV_001/002 to pass for `36aa6d5a`.
  Apply [release decisions](../AGENTS.md#release-decisions).
- [SEC-NATIVE-INDEX](../TODO.md#sec-val) failed on both headers. Retain the
  INV-03 gap. See [functional](../docs/FUNCTIONAL_ARCHITECTURE_PROGRESS.md)
  and [security](../docs/SECURITY_ARCHITECTURE_PROGRESS.md) evidence.
- C12R2-D1 awaits owner decision. Raw CCID ABORT needs coordinated USB and
  PC/SC access. Direct migration replay needs a pre-migration store.
- Fresh recursive checkout was blocked on remote submodule availability.
  Local pins lacked the nested STM32CubeF4 gitlink. Remote status unverified.
