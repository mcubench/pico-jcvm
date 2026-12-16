# Task dispositions — 2026-12-01

[TODO.md](../../TODO.md) owns remaining work. Search the
[progress log](../../progress.md) by the IDs below. For exact pre-cleanup
wording use `git show b800e760:<path>`. The original [FIXES checklist](../../artifacts/reviews/fixes-20261014.md)
was archived in `1e38a43e` and its follow-ups map to CAPIN, GP, API and HOST.

## Completed checks and implementation substeps

- [x] Windows ECTester comparison closed on Linux evidence (user decision
  2026-11-27: EC results are card-side; transport is covered by the `all`
  campaign). ExtendedLength landed in `aa65ea94` and `39fd4199`. INV-09 retains
  the T=1 WTX and logical-channel exclusions. PROFILE-02 stays deferred.

- [x] Windows jc32 support on `3be60283`: 12/12 PQC key-factory, 3/3 ML-KEM
  and 4/4 ML-DSA rows reported `yes`. This records the support probe. The
  physical KAT and Windows performance acceptance criteria remain open.

- [x] **RENAME-01, local implementation.** Apply the [local project rename](../../docs/rename-pico-jcvm-plan.md), including `PICO_JCVM_*` switches and the [CHOUPI naming migration](../../docs/archive/choupi-naming-migration-plan.md).

- [x] Close the recurring pre-client Windows discovery investigation as
  expected host behavior. The 4CDA trace confirms seven rounds of three
  documented AID probes and SELECT MF. See
  `20261129-0907-close-windows-discovery` for the identifications and limits.

- [x] **HOST-02.** Normal ARM `6ca9856b`: three cold Windows reconnects passed without a
  serial console. PnP arrival to ISD SELECT took 290.0, 254.4 and 274.1 ms.
  See `20261129-1020-windows-reconnect-return`.

- [x] **RV-20261106-34 — Keep explicit flash device identity mandatory through discovery and re-enumeration.** Nine synthetic sysfs cases passed. The v0.3-rc1 flash targeted `EE116F37C7E4A04E`, logged the serial and chip ID, completed CDC BOOTSEL recovery and verified flash. The same chip ID's PC/SC reader returned the expected CPLC source ID. See `20261127-0630-ee11-flash-identity`.

- [x] **RV-20261106-51 — Dispatch native utility errors as catchable Java UtilException with reasons.** The standard JC305 applet on EE11 caught ILLEGAL_VALUE as UtilException and TYPE_MISMATCHED through CardRuntimeException, then completed a valid repack and a subsequent APDU. See `20261127-0840-arraylogic-jc305-linkage`.

- P0 housekeeping closed the v0.2-rc1 request. The off-card converter
  issue and JCMathLib F103 fix are recorded under
  `20261126-1440-jcmathlib-ec-keypair`.
- The recording of the P1 status audit was completed. Its RV-48–51
  source snapshot predates the subsequent ArrayLogic implementation,
  scoped instrumented runs, and normal ARM checks. See
  `20261127-0840-arraylogic-jc305-linkage` and
  `20261127-0851-arraylogic-int-rollback`. Scoped capacity and non-atomic
  checks included 0 sync bytes and 256 journal bytes per measured case.
- EE11 RAM-pressure KAT passed 208 checks on normal ARM and cleaned up to
  the ISD (`20261127-0754-ee11-ram-pressure-kat`). The 25-check transaction
  probe and oversized non-atomic readback exercise scoped rollback and
  firmware reboot, with actual USB power-loss acceptance separate.
- The user accepted the mixed-workload release criterion on 2026-11-29.
  Linux option 1 completed 1,901 methods on `9228c583`
  (`20261121-1226-t8-option1-pass`). Windows `6ca9856b` was stopped
  manually at 1,628 cases and 772 timings, then DELETE passed in 4.732 s
  (`20261129-1517-windows-mixed-manual-delete-return`). Its symmetric
  DELETE check also passed (`20261129-1006-windows-delete-return`).
- CAPIN-04 passed the physical frame-limit boundary and RV-60 passed the
  legal and typed cases on EE11. Keep their remaining work in TODO.
- Windows 4CDA completed jc32 PQC, jc305 symmetric and Java 8 JCMathLib
  on `91af9a85` (`20261129-0817-windows-91af9a85-results`). The distinct
  ARM final LOAD serial and health comparison remains requested.
- The review-fix batch passed scoped VPCD and EE11 checks, with cleanup
  to ISD (`20261128-1139-review-findings-fixes`). Read that record and the
  requirements tracker for remaining findings.

## Security work history

- SEC-VAL Phase 0 established the tracking tool and YAML. The user reviewed
  applicability on 2026-11-28 (571 applicable, 32 not applicable, 7 residual
  risk). Architecture and check inventories are maintained in
  [docs/security](../../docs/security/).
- SEC-INTEGRATION-GP03 passed for SCP03 after durable attempt charging
  (`20261129-2215-gp03-charge-every-attempt`,
  `20261129-2250-gp03-review-outcome`). GP03-LIMIT-WEAR-20261129 was answered
  with permanent lock at the limit (`20261130-0630-gp03-permanent-lock`).
  GP-LOCKED-CLEANUP erases the stored SCP03 keyset while preserving applet
  data (`20261130-1350-gp-locked-cleanup`). The OwnerPIN reassessment remains.
  The physical retry-limit probe deliberately locks management and requires
  `PICO_JCVM_ALLOW_GP_LOCK=1`. Its recorded recovery used an empty-card wipe.
- GP02-PUTKEY-LEVEL implemented the C-DECRYPTION decision and the tracking
  entry records the independent pass. Use `gp --mode enc --lock`
  (`20261130-2155-gp02-putkey-fix`).
- JCMATHLIB-CASE3-OUTGOING implemented case-3 outgoing data with the default
  length of 256. The exercised command returned 32 zero bytes and `9000`
  (`20261130-2250-case3-outgoing-fix`).
- G31 (VPCD-CAP16K-CRASH) method-flag bounds fix passed re-review
  (`20261201-0802-g31-review`). BCV/CAP verdicts and the end-to-end follow-up
  remain traceable from the tracker and TODO.
- CIPHER-CLEARKEY and CRY-07/09-COVERAGE established RAM key session
  references, stale-key rejection and scoped AES/RSA coverage. Independent
  verdicts and rerunnable case numbers are in CRY-07/09. Probe 168 covers
  the transaction-abort case. Retain the current open coverage in TODO.
- REVIEW2-EXCEPTIONS earned independent FW-28 and SHR-07/08 passes
  (`36d6863a`). The shared TLV/String/Bio/Bio1toN/External factory paths
  and storing the bArray in a field or array have residual test gaps.
  An explicit internal-store flag remains optional hardening.
- SEC-INV-G25 closed the inherited remote LOAD case
  (`20261130-0130-rmi-inherited-remote-fix`). SEC-INV-G28 added tracking for
  bytecode and native factories, including PQC and NamedParameterSpec
  (`20261130-0410-g28-factories-fix`, `20261130-0815-g28-pqc-params-fix`).
- RMI-PHYSICAL-6A88 cleared after the approved empty-card wipe of F42D
  (`20261130-0630-gp03-permanent-lock`, subsequent physical progress).
  SIO-PHYSICAL-CLEANUP fixed tracing after service package deletion
  (`20261130-1110-sio-cleanup-fix`). DELETE returns `6985` with a reachable
  client proxy by user decision (`20261130-1305-delete-live-proxy`).
- RMI-PHYSICAL-PRESSURE added collection under handle pressure and
  after 128 Java allocations (`20261130-1135-heap-reclaim-handles`).
  80 ms with the trigger versus 94 ms baseline median was the scoped
  comparison. A byte threshold remains optional. See the support comparison
  in `20261130-0900-heap-reclaim-jcalgtest`.
- ASYMM-PCSC-RSA4096 resolved a host test-profile mismatch by setting
  `PICO_JCVM_SUPPORT_PROFILE` to the flashed profile
  (`20261130-0450-asymm-pcsc-profile`).

## Superseded bring-up notes

- The first ARM smoke cycle used a two-architecture bring-up gate. The
  current full-JCVM gate is ARM only. The smoke check sampled `get_rand_32()`
  variation and did not measure entropy quality or exercise the VM.
  Evidence: `artifacts/logs/cycle-arm-20261010T053019Z.log`.
- The read-only initial board report showed RP2350 A4, QFN60 and 2048 KiB
  (`FLASH_DEVINFO=0x0c00`), without independent flash sizing. The 2 MiB prior
  image backup was recorded at `artifacts/backups/flash-before-smoke-20261010.bin`
  (SHA-256 `49a650c2093df2e2d528ec4ef9adce788db95133c7303b5f96d852d8b5ecc078`).
  The maintained hardware reference is [board.md](../../reference/board.md).
- Initial tooling hit inaccessible Bitbucket `capmap-free` and Maven
  Central DNS. The current build and fresh-clone constraints are in the
  [toolchain notes](../TOOLCHAIN.md) and [QKB](../QKB.md). Rustup used
  repository-local `RUSTUP_HOME` and `CARGO_HOME`.
- Historical benchmark output used `BENCHMARK:PASS` for Bitcoin double
  SHA-256 and `MINING:START`, `MINING:PROGRESS`, and `SHARE:FOUND` for
  mining work. Those markers are not part of the current JCVM gate.
- The original diagnostics and renaming migration checklists are available
  with `git show b800e760:docs/<filename>` for
  `diagnostics-migration-plan.md`, `rename-pico-jcvm-plan.md`, and
  `choupi-naming-migration-plan.md`. The current files retain open work
  and standing requirements.

## Documentation paths

| Previous path | Current path |
| --- | --- |
| `docs/debugging_code_20261128.md` | [Diagnostics source audit](../../docs/archive/debugging_code_20261128.md) |
| `docs/diagnostics-recheck-20261128.md` | [Diagnostics recheck](../../docs/archive/diagnostics-recheck-20261128.md) |
| `docs/riscv_support_20261129.md` | [Hazard3 investigation](../../docs/archive/riscv_support_20261129.md) |
| `docs/Java_Card_VM_Security_Requirements_v3.md` | [Security requirements](../../docs/security/Java_Card_VM_Security_Requirements_v3.md) |
| `docs/pico-jcvm_Security_Validation_Plan.md` | [Security validation plan](../../docs/security/pico-jcvm_Security_Validation_Plan.md) |
