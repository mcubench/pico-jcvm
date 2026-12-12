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
  `d419a317…a2bd` from `20261212-1918-native-basic-service-response-finish`
  (`CYCLE:PASS`, 18 runtime checks). The focused response-accessor physical
  probe passed and package cleanup restored the ISD-only registry. The same firmware passed the RESOURCE-02 probes from empty-card UF2 `b78e6095…e47b`, and the test package was removed.
- 22A9DEAAA3D09795 runs normal max_crypto development UF2
  `b288b452…e56e` from `20261212-1545-native-basic-service-state` (`CYCLE:PASS`).
  The cycle preserved installed storage. The same UF2 recovered during a bounded workload and passed an idle cycle in `20261212-1553-bootsel-recovery`. The test CAP was removed.
- F42DD9D07D6D2B07 runs normal max_crypto UF2 `0f3d5f6a…9094` from
  `20261212-1947-rev6-a1-physical` (`CYCLE:PASS`). The strengthened REV6-A1
  and cross-AID SIO controls passed and cleaned up their packages; the cycle
  preserved installed storage.
- 07E74C5D7A038DEC (reader suffix `01 00`) runs normal max_crypto UF2
  `659d5c78…7093` from `20261212-1715-rv08-cipher-lifetime` (`CYCLE:PASS`).
  Installed storage was preserved and the focused probe cleaned up its package.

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
