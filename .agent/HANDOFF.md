# Handoff

Updated 2026-12-19 (v0.4 candidate `374264ef`). See [v0.4 plan](../RELEASE_PLAN.md), [TODO](../TODO.md), and
[external requests](EXT_REQUESTS.md).

See [session continuity](SESSION_CONTINUITY.md) for runner locking and entry format.

## Active PC/SC runs
- none

## Last recorded physical evidence

Reconfirm identity and reader suffix before use. No hardware queried during cleanup.

- 07E74C5D7A038DEC (`01 00`) — v0.4 candidate `374264ef` empty-card `max_crypto`,
  UF2 `54f1b4aa…19ce` (firmware `fd73e373…44d4`), ISD only after three support
  passes (`20261218-2300-candidate-374264ef`). Earlier: `29377f05`, `36aa6d5a`.
- 22A9DEAAA3D09795 (`03 00`) — 24 physical runners passed on `cde25710`.
  Last runner reflashed normal `max_crypto` (`20261215-4100-physical-tier-final`).
- F42DD9D07D6D2B07 — last recorded normal `max_crypto` cycle on `fe0576c5`,
  UF2 `16034e06…f0ac` (`20261215-2200-capin12-physical`).
- Windows 4CDA5BC1B136E46A — `36aa6d5a`, 1,933 cases across two sessions,
  DELETE 4.934 s, ISD only (`20261216-1246-windows-resume`).
  Earlier observations including EE116F37C7E4A04E are in
  `git show c4f12bcf:.agent/HANDOFF.md` and [progress](../progress.md).

## Open work

- [Mythos52 assessment](../docs/architecture_review_mythos52_20261216_astrareview.md)
  recounts 21 SA index differences. SEC-NATIVE-INDEX still fails on the PC header.
  No hardware, release or ledger change.

- H1–H3 had their scoped review in the
  [2026-12-17 daily review](../docs/reviews/daily/2026-12-17.md). Its two
  findings are fixed: H1 requests now survive INSTALL (`374264ef`), H2 wrapper
  requires an ISD-only card (`1f187636`). Both await independent review.
  22A9's current image is unverified (later evidence on `d8c20d36`); check it before use.
- v0.4 candidate `374264ef` designated (RELEASE_PLAN item 4); Linux evidence
  complete on 07E7 and `build/arm` holds that image. Next, for the user: run
  the Windows bundle `build/external-test/pico-jcvm-max_crypto-arm-pico2-374264ef_20261218.zip`
  (`7bb7743b…b1bc`), decide whether to run power removal (firmware changed),
  arrange independent review of F-01 return-kind, C12-09, H1/H2 and the
  2026-12-18 commits, then sign-off. Release notes have two TBDs (Windows,
  power removal). All 26 physical runners check image identity.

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
