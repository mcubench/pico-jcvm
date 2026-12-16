# Handoff

Updated 2026-12-16. See [v0.4 plan](../RELEASE_PLAN.md), [TODO](../TODO.md), and
[external requests](EXT_REQUESTS.md).

See [session continuity](SESSION_CONTINUITY.md) for runner locking and entry format.

## Active PC/SC runs
- none

## Last recorded physical evidence

Reconfirm identity and reader suffix before use. No hardware queried during cleanup.

- 07E74C5D7A038DEC (`01 00`) — `36aa6d5a` normal empty-card `max_crypto`,
  UF2 `611a5e2a…6d88`, ISD only. Linux campaign passed
  (`20261215-5400-campaign-36aa6d5a`).
- 22A9DEAAA3D09795 (`03 00`) — 24 physical runners passed on `cde25710`.
  Last runner reflashed normal `max_crypto` (`20261215-4100-physical-tier-final`).
- F42DD9D07D6D2B07 — last recorded normal `max_crypto` cycle on `fe0576c5`,
  UF2 `16034e06…f0ac` (`20261215-2200-capin12-physical`).
- Windows 4CDA5BC1B136E46A — `36aa6d5a`, 1,933 cases across two sessions,
  DELETE 4.934 s, ISD only (`20261216-1246-windows-resume`).
  Earlier observations including EE116F37C7E4A04E are in
  `git show c4f12bcf:.agent/HANDOFF.md` and [progress](../progress.md).

## Open work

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
