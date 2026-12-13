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
- 22A9DEAAA3D09795 runs normal max_crypto development UF2
  `7582018b…d55b` (18 runtime checks, `20261213-0819-cardexception-constructor`).
  The development cycle preserved installed storage.
- Previously 22A9DEAAA3D09795 ran normal max_crypto UF2 `1e4fa5e2…f9` from
  `20261213-0714-dr13-exception-header` (`CYCLE:PASS`, 18 checks). The
  diagnostic 1,024-leaf heap probe recovered two injected allocation failures
  without panic and cleaned up; the normal image was then reflashed and passed
  again. The development cycle preserved installed storage.
- F42DD9D07D6D2B07 runs normal max_crypto UF2 `711a3f57…aa71` from
  `20261212-1606-rv03-boundary-acceptance` (`CYCLE:PASS`). Empty-card UF2
  `009f738e…d2bf` was accepted with the focused operand fixture and unchanged
  JCAlgTest BASIC client; both packages were deleted and the final registry is ISD-only.
- 07E74C5D7A038DEC (reader suffix `01 00`) runs normal max_crypto UF2
  `ef7c8599…2497`, build ID `11D8345F2540208766E1388D33A85A9F`, from
  `20261213-1643-rv05-snapshot-allocation` (`CYCLE:PASS`, 18 runtime checks).
  The preceding `a524a068…003a2` image passed the CTX correction cycle.
  Foreign private/shared, caller deselect-array, rejected object-argument,
  caller exception-reason, equality and SIO-assisted reset responses passed as
  6B71/6B70/6B73/6B74/6B75/6B76/6B72 with package cleanup. Exact on-card
  identity/mode matched; empty-card `f5317322…9511` passed diagnostics exclusion.
  On the current image, the cold foreign-root GC probe and no-GC control both
  return `6F00` after successful storage, cold restart and PIN validation; this
  is an open restored-root/native-session failure, not a passing GC result
  (`20261213-1655-dr10-cold-root-probe`).
  The earlier a198c2ed image had reviewer-identified argument/identity defects
  and is not acceptance evidence for the correction. Saved direct references
  still require owner-context restoration; the reset check restores it via SIO.
  Earlier profiling measured the retained shared direct APDU at
  `sync_bytes=0 journal_bytes=256 writes=6 write_bytes=62`; no persistence
  behavior changed in this correction. Earlier KEM and legacy-tag evidence
  remains in progress.md; no physical legacy-store image was available.
  Descriptor `this_class_ref` validation now uses final Class record starts for
  CAP 2.1–2.3 in either component order; 4,231 parser checks and all structural
  controls passed. Host cuts passed 517 paired journal, 257 applet commit,
  257 non-atomic range, 257 real SCP03 charge and 771 composed OwnerPIN
  durable-write/native-comparison cases with recovery/retry. Replay wrote no
  flash; interrupted SCP03 attempts never activated a session, and the OwnerPIN
  model validated only after comparison and restoration. All ordinary native crypto
  factories accepted `externalAccess=true` through cross-AID SIO; the retained
  digest passed owner-deselect and firmware-reset checks with cleanup. The
  INSTALL-budget oracle refused a spinning install with 6A80 after 5,458 ms,
  then passed normal INSTALL, applet APDUs and cleanup (`20261213-0905-rv14-install-budget-physical`).
  The focused 64/65-frame and nested caller-state probe passed 6/6 with exact
  image identity and cleanup (`20261213-0909-capin04-frame-caller-physical`).
  RV-60 invalid/typed and cross-AID dup_x controls also passed with cleanup
  (`20261213-0913-rv60-dupx-candidate`). Unchanged upstream Multi physical
  duplicate/fresh INSTALL, registry and module/instance SELECT controls passed
  with cleanup (`20261213-0921-ctx01-upstream-multi`). Earlier
  root-return abort, CAPIN-03 context, same-CAP ownership/transient and RV-55
  controls also passed on their recorded images. Raw ABORT execution remains
  blocked by libusb device access and pcscd interface ownership.

## Work in progress

- See [TODO priorities](../TODO.md#priorities) for assignments and
  [external requests](EXT_REQUESTS.md) for owner dependencies.
- DR-10-COLD-GC remains open: diagnose the red restored foreign-root/PIN-state
  control before attributing any failure to collection. Nested INSTALL and
  shared PC/SC preflight changes await independent review; the nested SIO
  matrix has VPCD evidence.
- December 11 daily review output exists as separate local review input.
- Windows 4CDA returned a passing focused DELETE after the symmetric
  workload on normal `683cb68b`. Three cold reconnects, jc32 PQC support and
  performance, and JCMathLib replay also passed. The full mixed workload,
  post-campaign DELETE and focused reconnect repeat passed (`20261213-0708-windows-campaign-close`).
  The intermittent Windows arrival timeout remains open under HOST-01.
