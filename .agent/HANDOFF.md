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
  development UF2 `670054e7…09bf1` from `20261211-1637-rv17-reclaim-dangling-alias` (restore
  `CYCLE:PASS`). The heap-graph probe was deleted (`MEASURE:CLEANUP_PASS`).
  Installed storage was preserved.
- F42D runs clean normal max_crypto UF2 `f716fe30…0e54` built from `f8549651` in worktree
  build/clean-head (`20261211-0832-rsa-crt-fixed-key-timing`). Storage kept: packages A000000155000001/2/3 with
  two instances predate it.
- EE11 and 07E7 were seen on USB on 2026-12-10 and not flashed. Their
  last images are in archived progress records; EE11's final rollback-failure
  cycle recorded UF2 `e15812c6…35c7`. Check current identities before use.

## Work in progress

- See [TODO priorities](../TODO.md#priorities) for assignments and
  [external requests](EXT_REQUESTS.md) for owner dependencies.
- Cold-GC, nested INSTALL and shared PC/SC preflight changes await independent
  review. The nested SIO matrix has VPCD evidence. Physical cross-products
  remain under DR-10-COLD-GC.
- December 11 daily review output exists as separate local review input.
