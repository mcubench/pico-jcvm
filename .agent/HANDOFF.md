# Handoff

Updated 2026-12-11. See [TODO](../TODO.md) and [external requests](EXT_REQUESTS.md).

## Active PC/SC runs
- F42DD9D07D6D2B07: run=20261213-0900-dr13-cipher-normal diagnose normal/profile clearKey failure

PC/SC runners (`tools/test-security-unit`, `tools/test-gp-get-data-vpcd`,
`pcsc_refresh_if_reader_missing`) refuse or skip unless this section is exactly
`- none`. List a live run here as `- <chip ID>: run=<Step-Id> <what, until when>`;
a runner started with `PICO_JCVM_PCSC_OWN_RUN=<Step-Id>` ignores only that entry.

## Last observed physical state
- EE116F37C7E4A04E runs normal max_crypto development UF2
  `b13abb43…49e7` from `20261213-0700-basic-service-receive-results`
  (`CYCLE:PASS`, 18 runtime checks). The focused BasicService incoming-state
  probe and all 124 pinned Service API calls passed with registry cleanup.
- F42DD9D07D6D2B07 runs normal max_crypto UF2 `b77012f7…f49f0` from
  `20261213-0859-dr12-ownerpin-accept` (`CYCLE:PASS`, 18 runtime checks) on merged
  product source `f151b51f`. Persistent-field OwnerPIN case 205 returned
  `00010301019000` and cleaned up. Parent main independently reproduces the
  unrelated normal-image cipher-clearKey `6F00` tracked in TODO.
- 22A9DEAAA3D09795 runs normal max_crypto UF2 `1e4fa5e2…f9` from
  `20261213-0714-dr13-exception-header` (`CYCLE:PASS`, 18 checks). The
  diagnostic 1,024-leaf heap probe recovered two injected allocation failures
  without panic and cleaned up; the normal image was then reflashed and passed
  again. The development cycle preserved installed storage.
- 07E74C5D7A038DEC (reader suffix `01 00`) runs normal max_crypto UF2
  `c39fbb51…f6e4`, build ID `9BFD6AA558CC89AD6D0BA1BB9E8C2CE2`, from
  `20261213-0808-dr13-root-return-abort` (`CYCLE:PASS`, 18 runtime checks).
  On-card identity matched the UF2 provenance. The same-CAP physical probe
  passed nested SIO abort/null-dereference and commit controls with cleanup.
  Cross-AID exception unwind and caller-context restoration also passed with
  cleanup (`20261213-0829-capin03-package-state`). Same-CAP transient lifetime
  and separate-CAP transient refusal checks passed with cleanup
  (`20261213-0833-ctx03-same-cap-acceptance`). The development cycle preserved
  installed storage. Earlier RV-55 indirect
  dependency/cycle checks also passed. Raw ABORT execution remains blocked by
  libusb device access and pcscd interface ownership.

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
