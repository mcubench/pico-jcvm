# Handoff

Updated 2026-12-11. See [TODO](../TODO.md) and [external requests](EXT_REQUESTS.md).

## Active PC/SC runs
- none

PC/SC runners (`tools/test-security-unit`, `tools/test-gp-get-data-vpcd`,
`pcsc_refresh_if_reader_missing`) refuse or skip unless this section is exactly
`- none`. List a live run here as `- <chip ID>: run=<Step-Id> <what, until when>`;
a runner started with `PICO_JCVM_PCSC_OWN_RUN=<Step-Id>` ignores only that entry.

## Last observed physical state
- EE116F37C7E4A04E runs normal max_crypto development UF2
  `b13abb43…49e7` from `20261213-0700-basic-service-receive-results`
  (`CYCLE:PASS`, 18 runtime checks). The focused BasicService incoming-state
  probe and all 124 pinned Service API calls passed with registry cleanup.
- 22A9DEAAA3D09795 runs normal max_crypto development UF2
  `b288b452…e56e` from `20261212-1545-native-basic-service-state` (`CYCLE:PASS`).
  The cycle preserved installed storage. The same UF2 recovered during a bounded workload and passed an idle cycle in `20261212-1553-bootsel-recovery`. The test CAP was removed.
- F42DD9D07D6D2B07 runs normal max_crypto UF2 `6d99286e…23d3` from
  `20261213-0731-dr12-oracle-review` (`CYCLE:PASS`, 18 runtime checks).
  The malformed-CAP controls passed 36 LOAD refusals, eight controlled runtime
  failures and one exact `6F00` INSTALL refusal, with cleanup. Direct
  legacy-storage replay remains unavailable.
- 07E74C5D7A038DEC (reader suffix `01 00`) runs normal max_crypto UF2
  `9ad3c98d…9537` from `20261212-1955-ccid-abort` (`CYCLE:PASS`). The isolated
  source was `6f9c103c`; installed storage was preserved. Raw ABORT execution
  is blocked by libusb device access and pcscd interface ownership.

## Work in progress

- See [TODO priorities](../TODO.md#priorities) for assignments and
  [external requests](EXT_REQUESTS.md) for owner dependencies.
- Cold-GC, nested INSTALL and shared PC/SC preflight changes await independent
  review. The nested SIO matrix has VPCD evidence. Physical cross-products
  remain under DR-10-COLD-GC.
- December 11 daily review output exists as separate local review input.
- Windows 4CDA returned a passing focused DELETE after the symmetric
  workload on normal `683cb68b`. Three cold reconnects, jc32 PQC support and
  performance, and JCMathLib replay also passed. The full mixed campaign
  and its DELETE are pending (WIN-MAXCRYPTO-20261212).
