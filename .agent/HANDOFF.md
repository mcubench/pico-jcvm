# Handoff

Updated 2026-12-03. Use [TODO.md](../TODO.md) for priorities and
[EXT_REQUESTS.md](EXT_REQUESTS.md) for pending external replies.

## Last observed physical state

- EE11 is the working token for P0. Last recorded normal max_crypto source
  is `a29b54b9`-era (UF2 `77dcb05a…bff9`), ISD-only after RMI.
- 22A9 (reader suffix `03 00`) last ran normal max_crypto `c258cd3e`
  (UF2 `fb8971b2…cb9fd`) with three applets preserved. ECTester SELECT
  returned `6A82` on both compared images. Prior results:
  `artifacts/results/ectester-full-05fb3d0b-9795/`.
- F42D (reader suffix `02 00`) runs normal max_crypto `ba6683aa`
  (UF2 `ae70bd1a…`) and is ISD-only after the SIO, transaction, malformed-CAP
  and cipher physical suites (2026-12-01 21:3x CET).
- 07E7 runs the ARM LOAD progress development image (`afb6e014…9a19`)
  and holds JCMathLib. It previously exhausted storage during an API probe.
  Start acceptance from a fresh empty card.
- Use the [QKB roster](QKB.md#physical-token-roster) for chip IDs. Check live
  processes and current USB identities before PC/SC or hardware work.

## Work in progress and next actions

- FW-25 is `pass` (independent review `30a46878`). CAP-06 stays partial
  after the 0xFFFF install-offset fix (review `78b00802`). The
  library-statics finding affecting SEC_INV_001/002 is deferred by user
  decision.
- Fixed 2026-12-01: interface-only library LOAD (`b550825a`), emulator exit
  use-after-free in the global heap (`dd7d0632`), SIO VPCD wrapper profile
  and same-CAP transients restore (test fixes). VPCD wrappers that need
  max_crypto must build it: `test-vpcd-persistence` leaves a baseline build.
- CCID-02 needs the owner-run raw-USB window (EXT CCID02-RAW-USB-20261201).
  Accepted 2026-12-01: RV-43, RV-44 (hardware via diagnostic image,
  `tools/test-rollback-failure-physical`), CAPIN-07 resolveClassref bound.
  The 2026-12-02 user decision accepts the residual risk of emulator-only
  RV-43 injection.
- RES-03 / CAPIN-04 review in `20261203-1334-res03-stack-review`.
  Offline frame-bound and allocation recovery checks passed. Both
  existing stack-guard regressions still fail. See progress for scope.
- The new JCAlgTest extended reference and declared applet-version pair
  are in place. A fresh jCardSim run reproduced all 8,626 statuses. The saved
  plain VPCD run exhausted storage. Its replay now has zero unexpected
  positives, 33 missing declared identities and 110 error statuses.
  The overlay replay recovered the first resource failure and reproduced
  the 15 jc305 PQCKeyFactory/KEM `6A86` replies with 15.313% peak storage.
  The comparator preserves declared Cipher factory rows, and scoped overlay
  CFB/XTS and AEADCipher CCM/GCM probes passed. [API-03](../TODO.md#api-03)
  tracks the full support rerun and physical factory coverage.
- Continue the batched P0 physical cases in TODO. The exact EE11 RSA-CRT
  replay passed at APDU 7110. The external request asks for Windows starting
  state from memory. The EE11 transaction and RAM-pressure checks are
  indexed in the [disposition record](archive/2026-12-01-task-dispositions.md).
  The 2026-12-03 session lacked the required host USB and PC/SC access.
- Diagnostics isolation passed offline. Physical normal-image and profiling
  evidence is pending under DIAGNOSTICS-ARM-20261128. The
  [Hazard3 investigation](../docs/archive/riscv_support_20261129.md) is historical.
- PROFILE-01 needs the same-image jc305 support rerun with the
  1.8.6-20261201-1155 client. The ARM Windows bundle for `d5cf278c` is ready,
  with results pending under [WIN-PQC-CLIENT-20261201](EXT_REQUESTS.md#win-pqc-client-20261201--verify-the-shared-jcalgtest-client-on-windows).
  The owner-side GitHub and workspace cutover is also pending.
