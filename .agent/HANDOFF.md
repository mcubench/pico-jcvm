# Handoff

Updated 2026-12-09. See [TODO](../TODO.md) and [external requests](EXT_REQUESTS.md).

## Last observed physical state
- EE11 ran reviewed normal max_crypto SIO return-kind firmware
  `69e389b1…3243` (empty-card UF2 `ebfcfe97…089d`). The full cycle and
  final exact five-case H05 matrices passed in both Descriptor modes;
  90/90 host/ARM responses matched. Cleanup returned the token to ISD-only
  with healthy GP and ISD SELECT checks. See the 2026-12-08 SIO review.
- 22A9 (reader suffix `03 00`) last ran normal max_crypto `c258cd3e`
  (UF2 `fb8971b2…cb9fd`) with three applets preserved. ECTester SELECT
  returned `6A82` on both compared images. Prior results:
  `artifacts/results/ectester-full-05fb3d0b-9795/`.
- F42D (reader suffix `02 00`) passed normal max_crypto CAP/allocation review
  firmware `d97b4700…7f38f84`: full cycle, controlled RTK-06 LOAD rejection
  and valid retry, and all 15 RTK-04 physical pressure cases. Generated
  fixtures were deleted; unrelated packages `A000000155000001/2/3` remain.
  This was targeted evidence, not empty-card acceptance. See
  `docs/security_review_kimi_capvalidation_20261208.md`.
- 07E7 runs the ARM LOAD progress development image (`afb6e014…9a19`)
  and holds JCMathLib. It previously exhausted storage during an API probe.
  Start acceptance from a fresh empty card.
- Use the [QKB roster](QKB.md#physical-token-roster) for chip IDs. Check live
  processes and current USB identities before PC/SC or hardware work.

## Work in progress and next actions

- FW-25 is `pass` (independent review `30a46878`). CAP-06 stays partial
  after the 0xFFFF install-offset fix (review `78b00802`). A1 landed
  in `78373966` after the user lifted deferral. Campaign B verified targeted
  ARM A1/B9/H07/cycle cases. The SIO return-kind differential is diagnosed:
  all three Descriptor identities must match; native method-offset/base lookup
  is fixed with host and EE11 matrix evidence. Independent re-review accepts
  the scoped implementation, including agreed ambiguous Descriptors.
  SEC_INV_018/SHR-11 status and broader admission review remain open.
- B11 and B12 landed on December 8 with host checks and ARM bring-up. B12 now
  also has global-allocation red/green host evidence, the 15-case physical ARM
  pressure matrix, and full destination/retry checks; security units are 44/44.
  B13 uses per-instance native-session PIN validation and has targeted ARM
  evidence. Formal requirement status and empty-card acceptance remain open.
- Fixed 2026-12-01: interface-only library LOAD (`b550825a`), emulator exit
  use-after-free in the global heap (`dd7d0632`), SIO VPCD wrapper profile
  and same-CAP transients restore (test fixes). VPCD wrappers that need
  max_crypto must build it: `test-vpcd-persistence` leaves a baseline build.
- CCID-02 needs the owner-run raw-USB window (EXT CCID02-RAW-USB-20261201).
  Accepted 2026-12-01: RV-43, RV-44 (hardware via diagnostic image,
  `tools/test-rollback-failure-physical`), CAPIN-07 resolveClassref bound.
  The 2026-12-02 user decision accepts the residual risk of emulator-only
  RV-43 injection.
- RES-03/BCV-32, R41/R42, RV-05 alias recovery and SCP03 framing pass offline.
  TX-27 capacity recovery, TX-28 journal mismatch and FW-18 history pass offline.
  CAPIN-09 decoding and runtime offset selection pass in host tests. Full-VM
  switch execution, BCV-04 nested fetch and current physical checks remain open.
  CAPIN-10 pinned JC305 opcode scan passed. CAPIN-11 install-frame delivery
  passed at 127, 128 and 255 bytes. Full VPCD INSTALL passed at 127 and 128.
- API-03 tracks the JCAlgTest rerun and physical factory coverage. The plain
  VPCD run exhausted storage. Overlay replay reproduced 15 PQC 6A86 replies
  at 15.313% peak storage. Scoped CFB/XTS and CCM/GCM probes passed.
- Batch the remaining P0 physical checks for CAPIN-04, RV-01 caller-state
  recovery and RV-60 invalid-operand recovery and cross-AID SIO. The EE11
  RSA-CRT replay passed at APDU 7110. The external request asks for Windows
  starting state from memory. The EE11 transaction and RAM-pressure checks are
  indexed in the [disposition record](archive/2026-12-01-task-dispositions.md).
- BCV-04, RES-03 and BCV-32 host checks passed. Integrated nested fetch and
  current-image acceptance remain open. APDU-12 authorization traced on
  both transports. GP-01 physical provisioning and release inventory remain open.
- APDU-17 DF7E suppression verified on archived normal ARM 97b0077d.
  LIFE-15/AT-40 Windows UF2 gate passed. Interface receiver depth coverage remains open. PRV-01 randomness gate still fails. PRV-06/07 gaps recorded. AT-49 structural key generation evidence reviewed.
- APDU-16/18, INST-04 and LOAD-04/05 reviewed. Physical interruption, LOAD
  rollover and hardware staging isolation remain open. GP-04/06 found only the ISD path.
- Resource host checks passed. ARM reserve, availability and endurance remain open. SRX-06 cleanup is retried at authentication. LIFE-02 restore traced. LIFE-06/07 replacement passed in VPCD. LIFE-10/14 owner reuse and LIFE-12/13 DELETE invalidation reviewed.
- APDU, JCSystem, AID and the two read-only Util short methods bind natively. AT-11 native array checks reviewed. AT-20 VPCD key lifetime checks passed. AT-22 isolation, AT-41 control, AT-43 ATR, AT-45 composite USB and AT-47 management evidence reviewed. Physical checks and the jc305 rerun remain due.
- StaticField and CAP decoding/linkage host checks pass. AT-02 through AT-06 and AT-50 host evidence recorded. AT-13/14 and AT-17 VPCD checks passed. AT-21 PIN restart passed. AT-46/60/61 physical gaps remain. AT-56 CRC recovery evidence reviewed. AC-01 empty-card UF2s passed offline. Cutover and WIN-PROFILES-EMPTY-CARD-20261203 remain open.
- WIN-MAXCRYPTO-20261205 focused DELETE passed on 4CDA with `97b0077d`. Two cold reconnects passed, and the third timed out waiting for Windows PnP. The reconnect retry passed all three and PQC support passed 19/19. PQC performance passed 33/33 and the JCMathLib replay passed. The full mixed workload and the earlier timeout cause remain open.
