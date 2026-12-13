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
  `b0465822…b2cf` from `20261212-2037-basic-service-processed-results`
  (`CYCLE:PASS`, 18 runtime checks). The focused BasicService probe and all
  124 pinned Service API calls passed. Cleanup restored the ISD-only registry.
- 22A9DEAAA3D09795 runs normal max_crypto UF2 `1e4fa5e2…f9` from
  `20261213-0714-dr13-exception-header` (`CYCLE:PASS`, 18 checks). The
  diagnostic 1,024-leaf heap probe recovered two injected allocation failures
  without panic and cleaned up; the normal image was then reflashed and passed
  again. The development cycle preserved installed storage.
- F42DD9D07D6D2B07 runs normal max_crypto development UF2
  `bb16dc1f…b388` from `20261211-2215-dr09-native-workspace-fault`
  (`CYCLE:PASS`). The cycle preserved installed storage.
- 07E74C5D7A038DEC (reader suffix `01 00`) runs normal max_crypto UF2
  `05d9637c…76a9` from `20261212-2132-rv47-main-merge` (`CYCLE:PASS`, 18
  runtime checks). RV-55 indirect absent/present dependencies, B↔C cycle
  rejection and corrected recovery passed with package cleanup. The merged
  same-CAP nested SIO abort/commit and reader/package reinstall probe passed
  with cleanup. The original abort-alias
  suite passed on the pre-merge task image. Installed storage was preserved.
  Raw ABORT execution remains blocked by libusb device access and pcscd
  interface ownership.

## Work in progress

- See [TODO priorities](../TODO.md#priorities) for assignments and
  [external requests](EXT_REQUESTS.md) for owner dependencies.
- Cold-GC, nested INSTALL and shared PC/SC preflight changes await independent
  review. The nested SIO matrix has VPCD evidence. Physical cross-products
  remain under DR-10-COLD-GC.
- December 11 daily review output exists as separate local review input.
- Windows 4CDA returned a passing focused DELETE after the symmetric
  workload on normal `683cb68b`. Three cold reconnects, jc32 PQC support and
  performance, and JCMathLib replay also passed. The full mixed workload,
  post-campaign DELETE and focused reconnect repeat passed (`20261213-0708-windows-campaign-close`).
  The intermittent Windows arrival timeout remains open under HOST-01.
