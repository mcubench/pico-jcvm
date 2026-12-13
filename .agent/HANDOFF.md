# Handoff

Updated 2026-12-13. See [TODO](../TODO.md) and [external requests](EXT_REQUESTS.md).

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
- F42DD9D07D6D2B07 runs normal max_crypto UF2 `b94d287e…18ba`, image ID
  `8510829FD650BB6C552182FB7B544214`, from `20261213-1105-dr12-wrapper-fix`
  (`CYCLE:PASS`, 18 runtime checks) on the merged wrapper-review source.
  `NO_DEBUG_TRACES:PASS` matches that exact UF2. The wrapper regression also
  passed physical SIO and cleanup on the preceding accepted image `3223a8da…3828`.
  Legacy migration review is closed; direct pre-migration storage replay remains
  unavailable under PERSIST-02.
- 22A9DEAAA3D09795 runs normal max_crypto UF2 `1e4fa5e2…f9` from
  `20261213-0714-dr13-exception-header` (`CYCLE:PASS`, 18 checks). The
  diagnostic 1,024-leaf heap probe recovered two injected allocation failures
  without panic and cleaned up; the normal image was then reflashed and passed
  again. The development cycle preserved installed storage.
- 07E74C5D7A038DEC (reader suffix `01 00`) runs normal max_crypto UF2
  `a99f6fa3…aef7`, image ID `D893A24C2E6165B7BF7BA25953B8DACB`, from
  `20261213-1500-rv17-oom-close` (`CYCLE:PASS`, 18 runtime checks and exact-hash
  `NO_DEBUG_TRACES:PASS`). The preceding normal image `6821c0ff…a972` passed
  exact-reader identity and the 76-check physical transaction suite with cleanup.
  Profiling UF2 `bf18db59…66e5` passed the bounded graph run; 60 graph APDUs
  totaled `sync_bytes=0` and `journal_bytes=12032`. RV17-OOM review is closed;
  actual ARM promotion-OOM injection and pre-migration physical replay remain
  unclaimed under PERSIST-01/02. The session paused without claiming more work.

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
