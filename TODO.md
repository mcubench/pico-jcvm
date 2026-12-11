# Project TODO

Updated 2026-12-10. Follow [AGENTS.md](AGENTS.md) and [SPEC.md](SPEC.md).
Use [HANDOFF](.agent/HANDOFF.md) for current session state,
[external requests](.agent/EXT_REQUESTS.md) for outside dependencies, and
[progress.md](progress.md) for evidence. See [November dispositions](.agent/archive/2026-11-26-task-dispositions.md),
[December dispositions](.agent/archive/2026-12-01-task-dispositions.md), and the
[previous backlog index](.agent/archive/2026-11-21-backlog-compaction/README.md)
for historical scope and detailed cases. Unresolved archived cases remain
in scope under their current task owners.

Use the [assessed task list](docs/task-backlog/README.md) to choose work. It
links each assignment to its existing task ID, evidence, and prerequisites.

## Priorities

Check the handoff before picking work. Prioritize invariant defects, then
release blockers and acceptance follow-ups. Batch physical checks on one
normal image where practical. Measure before optimizing.

- **P0.** [HOST-01](#host-01) Windows RSA-CRT reply and batched physical checks
  for [CAPIN-04](#capin-04), RV-01 caller-state recovery and RV-60
  invalid-operand recovery and cross-AID SIO.
  See [review acceptance](#open-review-acceptance) for the open cases.
- **P0.** [REV6-A1](#rev6-a1) library-static owner laundering (SEC_INV_001/002).
  Deferral lifted 2026-12-06.
- **P1.** Fix the open firmware findings from the [daily reviews](#daily-review-follow-ups).
- **P1.** [Review 2026-12-06 fixes](#review-2026-12-06-fixes) B1-B13 (small
  firmware fixes, each with a failing regression first).
- **P1.** Persistence semantics (RV-05, RV-45, RV-47, RV-49/50), interpreter
  memory safety (RV-02/03/30, CAPIN-09/10), CAP linkage (CAPIN-01/05/06/11,
  RV-27/55) and API contracts (RV-08/12/37/39–42/48/57). See the task entries
  and [review acceptance](#open-review-acceptance). Continue the ECTester
  classification under [PROFILE-01](#profile-01).
- **P2.** Native Java API conversion and support parity, physical power-loss
  tests, firewall and resource acceptance, parser fuzzing, and
  [security validation](#sec-val). Run [AC-01](#ac-01) and [AC-02](#ac-02)
  after the relevant work on the candidate.
- **P3.** Measure RV-16 before CAPIN-08, then assess RV-17/19/46/56 and
  [performance](#performance). Document the Signature limit (RV-18) before
  implementation. Emulator-only work is RV-13/14/15. Review documentation for
  cycle target ambiguity and profile claims (RV-20/21) per candidate.
- **Waiting or conditional.** CRYPTO-XDH-ABI-20261121 needs a reference CAP
  and expected outputs. Use 07E7 or F42D for ML-DSA when idle. Track
  LONGOP-01 and JC-RESET-01 under HOST-01. Extend HMAC-01 on a new failure or
  when a planned coverage sweep reaches it. RSA/RSA-CRT 4096-bit validation
  is outside the ARM max_crypto release scope.

## CAP and interpreter safety

### CAPIN-01

- **In progress (Codex, 2026-12-11).** Review package publication and work through remaining linkage and restore checks.
- Stored applet lookup validates framing through the end of the CAP
  (`20261211-1355-capin01-lookup-framing`). Normal JCAlgTest selection
  survives a storage-preserving ARM cycle.
- Stored applet lookup also checks the install method header fits after the
  Method handler table (`20261211-1402-capin01-stored-method-header`).
  Host regression and normal max_crypto ARM runtime cycle pass
  (`20261211-1419-capin01-runtime`). Release restore acceptance remains open.
- [ ] Finish validation before LOAD publishes a package. A scoped physical pass exists (`8d73cb7c`). Carry forward unresolved loader/linkage cases, dependency chains (RV-20261106-55), fail-closed lookup on malformed legacy stored CAPs, exact method-start validation for Descriptor-free CAPs where feasible, and physical malformed LOAD recovery. See the [detailed checklist](.agent/archive/2026-11-21-backlog-compaction/TODO.md#capin-01).

### CAPIN-03

- [ ] Validate frame-owned running-package state across nested calls, exceptions, SIO and returning to the caller. Frame storage is implemented.

### CAPIN-04

- [ ] EE11 verified the 64/65-frame boundary and same-session recovery. The current normal image on 22A9 repeats it in `tools/test-jcsystem-transaction-physical` (`20261211-0422-capin04-frame-limit-physical`). Injected method-entry allocation failure through the full APDU path passed on the PC emulator (RV-20261106-43, `tools/test-frame-alloc-injection-vpcd`); the hook exists only in diagnostic PC builds.
- [ ] RES-03 stack guards now cap saved return-address storage across each
  VM stack and reject empty-frame access. The host regression passes five
  checks, including reuse and unwind. The offline recheck is recorded in
  progress.md. Current hardware evidence remains pending.

### CAPIN-05

- [x] Add the crafted external ROM InstanceFieldref rejection fixture. Runtime guards and INSTALL rejection are implemented. VPCD fixture `external-rom-instance-fieldref` landed in `20261210-1947-capin05-rom-fieldref` (red with the guard disabled). Physical (`20261211-0833-capin05-install-reject-physical`, F42D normal `f716fe30…0e54`): `tools/test-cap-malformed-physical` loads the image, INSTALL is refused (6F00), the applet is not selectable (6A82) and the package deletes; the suite PASSes with 35 LOAD rejections and 1 runtime case. The crafted constructor test and deferred VPCD regression suites passed (`20261120-2135-capin05-06-receiver-fixtures`, `20261121-1230-vpcd-suites-after-pcscd`).

### CAPIN-06

- [x] Mirror static dispatch checks in the loader and add package-token and interface `nargs` mismatch fixtures. Receiver checks and mismatch/array fixtures exist. Package-token fixture `cp-package-token-out-of-range` landed in `20261210-1955-capin06-package-token` (refused at LOAD, red without the bound). Interface `nargs` fixture `invokeinterface-nargs-mismatch` with a valid control landed in `20261210-2002-capin06-nargs-fixture`. `20261210-2050-capin06-receiver-fixtures` realigned the receiver fixtures (they had been refused at LOAD for breaking instruction alignment) and fixed a telemetry-only VM abort on a failed `invokevirtual` dispatch; all 8 receiver/`nargs` fixtures pass. Opcode-specific StaticMethodref admission landed in `20261210-2102-capin06-static-dispatch-admission` (INSTALL requires the static remap for `invokestatic` uses and the constructor remap for `invokespecial` uses). Physical (`20261211-0842-capin06-ectester-physical`, F42D normal `f716fe30…0e54`, `tools/run-ectester-physical`): the unchanged ECTester CAP loads with its Descriptor (15,557 bytes) and installs; signature 23/23 and default 7/13, group-for-group equal to the 2026-11-26 campaign (failures are unimplemented curves); package deleted, no FAULT.
- [x] Descriptor LOAD validation and runtime resolution now distinguish classes
  from interfaces using the Java Card Descriptor flag. The unchanged ECTester
  CAP installs and runs scoped EC cases in the emulator. Physical (`20261211-0842-capin06-ectester-physical`, F42D normal `f716fe30…0e54`, `tools/run-ectester-physical`): the unchanged ECTester CAP loads with its Descriptor (15,557 bytes) and installs; signature 23/23 and default 7/13, group-for-group equal to the 2026-11-26 campaign (failures are unimplemented curves); package deleted, no FAULT.

### CAPIN-07

- [x] Physical LOAD rejection and recovery passed on F42D 2026-12-01 (`tools/test-cap-malformed-physical`, 31 images incl. superclass cycle/mid-record and vtable bounds). The `resolveClassref` full-record bound landed 2026-12-01 (`tools/test-cap-classref-bound`); independent review 2026-12-01 accepted it (red/green reproduced; remote-info read-before-check shortcut accepted behind LOAD framing). The harness now covers CAP 2.1/2.2/2.3 images (JCAlgTest, SIO contract, RMI array, PQC probe): every real record resolves (5 interfaces, 1 remote class) and 20 truncated class/interface offsets are refused. All CAPIN-07 sub-items are done.

### CAPIN-08

- [ ] Validate branches and handlers at LOAD. Measure branch-boundary rescans (RV-20261106-16) before adding a cache. Rescans measured (`20261211-0058-branch-rescan-measure`). Handler targets in another method body are now a LOAD-rejection regression (`20261211-0101-handler-target-other-method`); handlers of unreferenced bodies are still skipped, and catch_type CP indexes are checked at LOAD since `20261211-0124-catch-type-load-check`.

### CAPIN-09

- [x] Complete end-to-end `itableswitch` execution checks for case and default selection with bounds outside the signed-short range. Done (`20261211-0551-capin09-itableswitch`): JCTransactionProbe cases 201/202 compile to `itableswitch` (opcode 0x74, tables 32766..32769 and -32770..-32767). All four cases and both defaults select correctly on VPCD and on ARM (22A9, 12/12). Host tests cover decoder width and truncation, plus runtime case-offset selection at both signed-int limits and default selection without reading the table.

### CAPIN-10

- [ ] Verify compatibility and policy behavior for pre-policy installed applets on restore. LOAD and INSTALL reject uploaded `jsr`/`ret`. The pinned JC305 deployment check verifies that none of its 978 Descriptor-bounded method bodies uses either opcode.

### CAPIN-11

- [x] Verify malformed BER and trailing fields through card-manager INSTALL, and finish external static-field offset coverage. Malformed INSTALL data done (`20261211-0553-capin11-install-rejections`): eight forms (parameter length beyond the data, three-byte and 0x80 BER lengths, a nonzero token LV, a byte after the token, an overlong token LV, a missing parameter field, truncated privileges) return 6A80 with no instance, and a valid INSTALL follows, on VPCD (`tools/test-vpcd-multipackage`) and on 22A9 (`tools/test-capin11-install-physical` 9/9). External static-field bounds done (`20261211-0556-capin11-static-token-bounds`): a client whose external StaticFieldrefs name field token 0x7F loads, but INSTALL import validation refuses it (stage 9, 6F00) with no instance, and the unmodified client then works (VPCD `tools/test-static-offset-vpcd` 4/0, 22A9 `tools/test-static-offset-physical`). Diagnostic PC VPCD verified direct install-frame delivery at lengths 127, 128 and 255 with the unchanged JC305 Core CAP. The full authenticated VPCD suite passed card-manager INSTALL at both sides of the BER length boundary: 127 bytes for Multi and 128 bytes for Core.

### CAPIN-12

- [ ] Verify Descriptor↔Class and StaticField consistency, frame/throw/entry
  validation, AID namespaces and invalid LOAD recovery (B5, C6, D1, D2). The host CAP parser covers
  unequal-length StaticField array initializers and truncated primitive data.
  The legacy test command now runs that parser suite after removal of unused
  StaticField accessors. LOAD now checks that the image size accounts for all
  reference slots and primitive bytes, and that each array initializer has a
  reference slot. When both components are present, LOAD also checks the
  Directory summary against the StaticField layout and initializer bytes. LOAD
  also rejects unsupported initializer types and partial primitive entries.
  Audit remaining packed CAP reads after the byte-wise offset changes. Measure
  repeated validation before caching validated CAP views by slot and
  CRC/generation. See [the detailed cases](.agent/archive/2026-11-21-backlog-compaction/TODO.md#capin-12).

### RV-20261103-28

- [ ] Finish malformed-bytecode and field-kind acceptance. Keep direct native opcode execution forbidden for uploaded CAPs.

### HARD-01

- [ ] Finish WP9 parser/linkage fuzzing, malformed-input recovery on ARM, interruption checks and private-operation hardening. See the review follow-ups below.

## Storage and resource acceptance

### RESOURCE-01

- [ ] Carry forward interrupted-reclamation recovery under PERSIST-03 and remaining mixed-owner/root safety under PERSIST-01. MEM-01 T8 supplies the completed Linux physical option 1/2 long-run gate.

### RESOURCE-02

- [ ] Reconcile the C1–C5 scoped reuse/replacement and inventory acceptance with T8. Reuse T8 for the long campaign; capture any missing per-case physical evidence, including retained handles and flash deltas. The focused 64-init inventory already plateaus offline.

### STORE-01

- [ ] Verify physical package DELETE compaction over repeated API sweeps, with inventory before and after and live records preserved.

### PERSIST-01

- [ ] Finish reclamation safety acceptance across applet/package-static roots, SIO/foreign roots, aliases, reset and transaction boundaries. Normal builds already enable request-gated deletion.

### PERSIST-02

- [ ] Verify applet, alias, transaction and transient-state recovery after actual USB power removal on Pico 2. Preserve the pending physical checks for RV-20261106-09/10/22/23/24/26/52/53/54 with API-03.

### PERSIST-03

- [ ] Finish physical cross-store INSTALL/DELETE/rollback and interruption recovery on a fresh normal image. Inject cuts around journal and CAP metadata publication, verify fail-closed behavior and post-reboot state, and record flash traffic.
- [ ] TX-27 host RP2350 overlay checks cover refusal after an earlier staged
  write, explicit abort, simulated cold restore, and a subsequent exact-capacity
  commit. Applet-level rollback across the same sequence and physical power
  interruption remain open.
- [ ] TX-28 host coverage now injects a flash programming read-back mismatch.
  Ordinary sync recovers through a verified snapshot. An in-transaction
  single-record commit refuses publication and restores the old records on
  reopen. Physical fault and other write-path evidence remain open.

## API, firewall and card management

### API-01

- [ ] Finish current-image physical Security/Crypto sweeps with the supplied API client/CAPs. Classify cumulative memory pressure separately from unsupported setup dependencies.

### API-03

- [ ] Finish physical deploy coverage, Service/JavacardxSec retests and `ALG_SUPPORT_EXTENDED` including the three Cipher aliases. Maintain area/profile results and use the pinned current JCAlgTest CAP/client. Reuse T8 for completed static performance campaign evidence and investigate only outstanding unexpected results.
- [ ] Rerun jc305 `ALG_SUPPORT_EXTENDED` with the new reference and current
  image/manifest. The saved 2026-12-01 VPCD report matches all 8,626 row
  identities. After resolving the report naming discrepancies, it still has
  110 error statuses and 33 missing declared identities. Its plain VPCD log
  records 110 out-of-flash events. Use the RP2350 overlay with object deletion
  for the rerun. A replay through APDU 538 recovered the first resource failure
  and confirmed that the 15 PQCKeyFactory/KEM `6A86` responses persist with
  storage headroom. Resolve the baseline/preview evidence boundary for the
  full support comparison. See `20261203-1330-jcalgtest-overlay-prefix` in
  [progress.md](progress.md).
- [ ] Complete physical evidence for the parameterized Cipher factories.
  The comparator now preserves their declared identities. Fresh overlay
  probes passed for the CFB/XTS parameterized factories and the CCM/GCM
  AEADCipher factories. The pinned extended client omits the CCM/GCM
  parameterized Cipher rows. See `20261203-1333-jcalgtest-cipher-factory-rows`
  in [progress.md](progress.md).

### HMAC-01

- [ ] Finish any outstanding HMAC lifecycle, vector and extended support coverage. The 18 previously failing HMAC key/AES MAC measurements passed on F42D (`4d0681aa`).

### PROFILE-01

- [ ] Remove the remaining built-in Java method bodies under INV-03 while preserving CAP linkage and installed object layouts. The 2026-12-04 normal ARM max_crypto inventory found 388 concrete Java signatures outside native dispatch after converting `Util.makeShort` and `Util.getShort`. See `20261204-1734-native-util-short` in [progress.md](progress.md). Convert API behavior to C++ and verify the linked firmware ROM has no executable Java API bodies.
- [ ] Confirm the native APDU API with unchanged applets on physical ARM.
  The generated ROM binds all 24 public APDU methods to C++. Host checks
  cover illegal transitions, short and extended metadata, Le, chaining,
  retry after a rejected send, and APDU object and buffer identity. The
  context test preserves the receiver's buffer across a context switch.
  Exercise APDU access across a full SIO call on the physical candidate.
- [ ] Confirm the native `JCSystem` API on physical ARM. The generated ROM
  binds all 23 public method signatures to C++. VPCD covers memory queries,
  transient clearing, global-array storage restrictions, applet identity,
  deletion requests and cross-applet SIO lookup with `SensitiveResult`.
- [ ] Confirm the native `AID` API on physical ARM. The generated ROM binds
  the constructor and all six methods to C++. The unchanged jc305 Core CAP
  covers 5- and 16-byte creation, full copies and both partial-copy forms.
  VPCD also covers null arrays, full and prefix matches, RID equality and
  boolean `SensitiveResult` across SIO.

- [ ] Audit advertised API capabilities against actual behavior and tests. Finish physical KATs for newly enabled crypto. See progress for committed implementations and [external requests](.agent/EXT_REQUESTS.md) for XDH ABI inputs.
- [ ] Complete jc305 acceptance evidence for RSA and RSA-CRT 3072 key-pair generation (INV-08). Rerun basic support with the pinned 1.8.6-20261201-1155 client on the same normal release image and identified token. Keep the old client's raw 248/250 result with its original identity. See `20261201-0808-jc305-rsa-support-query` in [progress.md](progress.md).
- [ ] Keep PROFILE-02 deferred. Review remaining ECTester cases (309/413 on `05fb3d0b`), including
  compressed P-224. See `20261126-1843-ectester-full-05fb3d0b`.
- [x] Fix ECTester cold restart in the plain PC emulator. Extended-tag
  replacements now invalidate the old record header. Fresh images pass the
  two-process check. Recreate affected older images from fresh state. See
  `20261204-0751-vpcd-extended-tag-erase` in [progress.md](progress.md).
- [ ] Finish ML-DSA physical validation on 07E7/F42D. DHKEM and named-parameter
  XDH remain unavailable. For XDH, SDK exports supply the ABI and the reference
  CAP and expected outputs remain outstanding (CRYPTO-XDH-ABI-20261121).
### CTX-01

- [ ] Support crypto factory `externalAccess=true` for calls from a foreign applet context through authorized Shareable interfaces. Verify access, ownership, deselect/reset lifetime and isolation before advertising support (INV-19).
- [ ] Finish firewall/SIO/proxy acceptance across foreign-value consumers, GC/reset/DELETE roots, stale owners and physical same-CAP/multipackage lifecycle. Include unchanged upstream Multi CAP coverage where available.

### CTX-02

- [ ] Broaden physical SensitiveResult/SIO validation beyond JCSystem to AID, atomic Util and reset. Cover JNI conversion invalidation (RV-20261106-25).

### CTX-03

- [ ] Finish same-CAP firewall-context and per-instance ownership acceptance across GC, reset, full-registry restore and persistence. Verify sibling CLEAR_ON_DESELECT allocation through SIO and separate-CAP rejection.

### GP-01

- [ ] CAP-REINSTALL-01/02/03: finish physical stale-route, late DELETE failure and changed-version replacement checks. Verify fresh lookup and failed/successful APDUs around reinstall and cold boot.
- [ ] Verify remaining exact-image Windows GP DELETE and recovery cases under HOST-01/AC-01. Normal ARM `6ca9856b` passed the symmetric and manual mixed-workload DELETE checks. Preserve the earlier `6d3bb526` comparison evidence.
- [ ] Finish physical GET DATA BER-TLV/value response coverage and cold-power registry checks. Preserve pagination and exact AID/continuation assertions.

## Security validation

### SEC-VAL

- [ ] Follow the [security validation plan](docs/security/pico-jcvm_Security_Validation_Plan.md).
  Use the [requirements tracker](security/requirements.yaml), [dashboard](security/DASHBOARD.md),
  and [check inventory](docs/security/check-inventory.md#6-status-and-next-steps-updated-2026-11-29) for
  verdicts, applicability, evidence and gaps. Check outstanding SensitiveResult
  coverage and the G12/C7 items needing decisions. Security requirement GP-01
  and the backlog's GP-01 have distinct scopes.
- [ ] **SEC-INTEGRATION-GP03.** Reassess the OwnerPIN portion of SEC_INV_022.
  The SCP03 portion passed independent review. The GP03-LIMIT-WEAR-20261129
  decision and GP-LOCKED-CLEANUP are recorded in the archive.
- [ ] **ONCARD-BCV (future project, user decision 2026-11-30).** Plan the
  on-card verifier for uploaded CAPs (INV-18 and inventory G8). Assess LOAD
  type/stack verification versus targeted structural checks, device RAM/time,
  and compatibility with the 52 CAP fixtures. Descriptor validation alone
  leaves the untrusted-Descriptor gap open.
- [ ] **CIPHER-PERSISTED-REINSTALL (note).** Cipher objects persisted
  before the CIPHER-CLEARKEY ROM field-index change need an applet
  reinstall. Optional coverage gaps (RSA private/CRT, AES-CMAC, DES MAC,
  CCM, XTS) are tracked under CRY-07/09.
- [ ] **REVIEW1-LIBRARY-STATICS (deferred by user 2026-12-01).** Keep the
  reviewed failures for SEC_INV_001/002, FW-01/04 and SHR-01 and red cases
  8070/8071. The pending design is to refuse foreign stores or persist owner
  identity and enforce it on access. See the tracker and review findings #1/#19.

- [x] **JCALGTEST-EXTENDED-REFERENCE-VERSION.** The active reference comes from
  the pinned 1.8.6-20261201-1155 client. Extended baseline comparisons declare
  the exact simulator/card pair `1.8.6_jc305` and `1.8.5_jc305`.
  The remaining status and support discrepancies are tracked under [API-03](#api-03).

## Host and integration

### RENAME-01

- [ ] Complete the [owner-side cutover](.agent/EXT_REQUESTS.md#pico-jcvm-cutover-20261130--github-and-workspace-rename).

### BOOTSEL-01

- [ ] Finish reliable software entry into BOOTSEL and recovery on a chip-ID-pinned Pico 2, including recovery under load. Follow the physical-token procedure and retain bounded logs.

### HOST-01

- [ ] Investigate the Windows RSA-CRT-2048 `6F00`. Scoped simulator and EE11
  replays did not reproduce it (`35f3459b`). Windows jc32 support on
  `3be60283` reported on-card RSA and RSA-CRT key generation through 3072 bits,
  including RSA-CRT-2048, and both 4096-bit rows reported `no`. The older
  `b4adbe13` starting state is still outstanding. Fuller-store resource
  exhaustion remains a hypothesis. The 4096-bit support question is closed.
  ARM `max_crypto` caps RSA and RSA-CRT at 3072 bits. The [external reply](.agent/EXT_REQUESTS.md#win-rsacrt2048-b4adbe13-20261127--answer-from-memory-only) is the remaining step for this incident.
- [ ] Diagnose the intermittent `6999` on package `15fdcc5d` (07E7, jc32
  `ALG_SUPPORT_BASIC`). The first `ALG_RSA_CRT` KeyPair `B0E2` took 1,306 ms
  and returned `6999`, every later APDU also returned `6999`, and there was no
  reset. It was not reproduced in a fresh run. `6999` means the VM had no selected
  applet context; a failed SELECT reproduces it. See
  `20261127-1015-health-6999-pkg-validation`. Health record v2 counts it.
- [ ] Own remaining CCID stalls and reader loss. Correlate exact-reader PC/SC state, USB visibility, VM return, filesystem sync and CCID submission/completion before assigning a cause.

### LONGOP-01

- [ ] Track residual Windows long-operation behavior under HOST-01 and the RC request. The historical RSA ×50 failure is no longer a demonstrated Linux T8 blocker. Focused physical ×50 replay passed and T8 completed. Preserve the distinct historical DELETE transport failure and direct-replay limits in the archive.

### JC-RESET-01

- [ ] Keep the focused Signature factory/reader-loss diagnosis under HOST-01. Reproduce only with an identified current image and pinned fixtures before attributing the historical boundary failure to a tuple.

### AC-01

- [ ] Verify Windows PC/SC, GlobalPlatformPro and both packaged profile workflows. Track the current Windows request separately.
  Windows 11 PC/SC listing and GPPro jc32 installation worked on
  `4CDA5BC1B136E46A` with `3be60283`. The full pinned baseline and remaining
  Windows campaign modes are outstanding.
  The symmetric and asymmetric profile bundles now pass offline checks on
  their packaged empty-card UF2s. Windows runtime evidence is pending under
  [WIN-PROFILES-EMPTY-CARD-20261203](.agent/EXT_REQUESTS.md#win-profiles-empty-card-20261203--verify-the-symmetric-and-asymmetric-windows-profiles).

### AC-02

- [ ] Finish three consecutive clean-flash ARM integration passes, with the
  warning gate and exact image and token evidence. Verify Linux and Windows
  PC/SC ISD listing, baseline CAP installation and selection, a complete support
  run without transport errors, CSV agreement with the manifest and jCardSim,
  and survival and repeatability after physical power removal. See the
  [original AC1–AC5 criteria](docs/archive/plan.md).

## Review 2026-12-06 fixes

From the [aggregated review](docs/review_claude_kimi_glm53_aggregated_20261206.md).
Steps, files, tests and decisions are in the [fix plan](docs/fix_plan_review_20261206.md). Write the
failing regression first. Batch hardware under REVIEW-FIX-HW-BATCH-20261206 in
[external requests](.agent/EXT_REQUESTS.md).

### REV6-A1

- [x] Fix library-static owner laundering (`bc_static.cpp:345-353`, `jc_static.cpp:292-325`). Creator context is the owner, a foreign read throws SecurityException, DELETE and rolled-back install null library statics owned by the removed package, applet-owned arrays stay rejected. Resolve the "current" owner to the active applet context, not the library package (RTK-01). Also the global `Object[]` form: `JC_Array::setReferenceEntry` stamps a global entry with `context.getCurrentPackageID()` (the library) when the value owner is still current (`jc_array.cpp:1075-1092`), and `bc_aaload` maps that owner back to current (`bc_array_access.cpp:329-339`); stamp the active applet package instead. Variants: write, arrays, instances, global `Object[]` store and load, repeated calls, reset/reload, deletion, two packages sharing one library, and a handle collision where the victim has a live array at the same raw handle. Cases in `build/review-regressions/sio-review.log`. See [plan A1](docs/fix_plan_review_20261206.md#a1-static-field-owner-laundering-sec_inv_001002-fw-0104-shr-01).
  - Done 2026-12-07 (Step-Id `20261207-0811-rev6-a1-static-owner`). Deviation from the DELETE decision: package DELETE nulls the creator's library statics inside the delete transaction; applet DELETE stays blocked (6985) while a creator-owned static exists, as for other foreign aliases. Rolled-back install restores the library static on VPCD and 22A9 (`20261211-0420-a1-failed-install-rollback`). Sibling applets of one package sharing a library static pass on VPCD (`20261211-0414-a1-sibling-library-static`) and on 22A9 (`20261211-0418-a1-sibling-physical`). Stored-owner-equals-reader mapping relies on sibling heaps sharing storage. Case `#10/B` (75FF vs 7500) in the review set still fails and is not A1.

### REV6-B1

- [x] RSA-CRT result verification (`native_rsa_math.hpp`): check with `e` when set, else an independent second computation, fail closed. Inject faults per exponentiation and recombination. Measure RSA timing before and after on hardware (HOST-01 reply path).
  - Done 2026-12-08 (Step-Id `20261208-1545-rev6-b1-rsa-crt-verify`): `rsaCrtModExp` recomputes both halves with the unblinded exponents and requires `result mod p/q` to match `m1`/`m2`; mismatch throws CryptoException (fail closed). Callers have no public exponent (Java Card CRT keys), so the `e` check was not added. Fault hook (`CHOUPI_RSA_CRT_FAULT_INJECTION`) exists only in `tools/test-rsa-crt-fault`. Not done: RSA timing before/after on hardware (the added cost is two more half-size exponentiations per CRT operation, unmeasured); fault injection per exponentiation inside the blinded-exponent path on ARM.

### REV6-B2

- [x] `select()` now needs a Short result (red-then-green, `tools/test-return-type-vpcd`). Declared return check added in `bc_return.cpp` (Descriptor-bearing uploads only; Descriptor-less rely on typed pops) but not independently demonstrated: the mismatch fixture was already rejected by a typed pop. SIO return path uses the same opcodes.

### REV6-B3

- [x] Initialise static arrays at LOAD commit for library-only packages (`cap_load.cpp` `finishLoad()`), inside a transaction, without double initialisation at INSTALL. Run `tools/test-load-only-static-vpcd` and extend it with failed-init, reset, replacement and deletion cases.
  - Done 2026-12-07 (Step-Id `20261207-0728-rev6-b3-load-only-static-init`): `finishLoad` initialises in the publish transaction when the package has no applet; reset, DELETE-and-reload and rejected-initializer cases added. Not covered: replacement of an installed library by a new version (cap-upgrade suite passes but has no static-array case), tear during LOAD on hardware.

### REV6-B4

- [x] (host only, no hardware cycle; error and tear cases not covered, see progress.md) Hide the runtime install transaction from `install()`: depth 0, applet may nest its own (`flashmemory.cpp`, `cap_load.cpp`). Extend persistent-transaction tests with install-time depth, begin, commit, abort, exception and tear cases. Record `sync_bytes` and `journal_bytes`.
  - 2026-12-10 (Step-Id `20261210-0640-coldgc-install-tx`): nested commit no longer keeps a second before-image of a tag the install level already captured, so a failed INSTALL erases records it created (unit red/green); an exception thrown with the level open keeps its VM status (`tools/test-install-exception-status-vpcd`, red/green). Profiling: physical transaction workload unchanged, LOAD+INSTALL sync_bytes=45056 journal_bytes=1280. Still open: tear during install with an open level, capacity limit inside a nested level, failed-install metrics on hardware.

### REV6-B5

- [x] Removed the unconditional `OBJECT_DELETION:REQUEST` `fprintf` (`1e6bcd72`); `tools/test-no-debug-traces` now rejects the marker and passes on the max_crypto image from F42D. Re-run on the exact release UF2.

### REV6-B6

- [x] Non-basic CLA rejected in `ccid_apdu_route.hpp`: `6881` channel bits, `6884` chaining bit, `6E00` invalid CLA; GP paths kept. Host test only; VPCD does not use this path. Physical bad-CLA run stays in REVIEW-FIX-HW-BATCH-20261206.
- [x] Physical bad-CLA observation on 22A9 (`20261210-2202-cla-routing-physical`): `tools/test-cla-routing-physical` 15/0, in the physical security tier. Channels 1 and 5 give `6881`, chaining `6884`, `FF`/`20` give `6E00`, and ISD SELECT, CPLC GET DATA and SCP03 work after each.

### REV6-B7

- [x] PUT KEY now returns 6F00 when the restore fails (`f6b304c2`). A guaranteed fail-closed restore needs a filesystem discard call; not done. `sync_bytes`/`journal_bytes` not measured (error path only).

### REV6-B8

- [x] `ShortApduResponseChain::take()` bounded by `output_capacity` (`8e061b7d`), with the undersized-output unit case.

### REV6-B9

- [x] Extend the abort sweep to foreign entries. RTK-02 shows it is reachable: an SIO server keeps the client's transaction-created object in a `CLEAR_ON_RESET` `Object[]` (`context.cpp:528-561`, `jc_array.cpp:1379-1399` skips foreign owners). Add the SIO abort scenario with commit, persistent and native-factory variants. Also a global `Object[]` holding the client's aborted object: `on_applet_transaction_end` scans only the creating context's heap, never the global heap.
  - Done 2026-12-07 for volatile/transient reference arrays, global `Object[]` and volatile instance fields (Step-Id `20261207-0745-rev6-b9-abort-foreign-refs`). Extended 2026-12-09: the nested matrix covers persistent fields/arrays, native factories, indirect graphs, ordinary locals, deselect, restart, collection, handle replacement and persistent sole-server roots, with zero failures. Physical ARM ran the unchanged transaction and non-nested SIO suites; the nested matrix remains VPCD-only. The persistent-root/native-factory and persistent-root/indirect-graph cross-products remain unexercised.

### REV6-B10

- [x] Boot-time known-answer tests for a small core set (AES, SHA-256, RNG health, one RSA, one EC), reusing existing vectors; disable the algorithm and report `FAULT` on failure (CLIB-01).
  - Done 2026-12-08 (Step-Id `20261208-1610-rev6-b10-boot-kat`): `choupi/src/native_selftest.hpp/.cpp`. KATs: AES-128 ECB (FIPS-197), SHA-256 "abc", RSA-CRT 512-bit (new vector, runs the real `rsaCrtModExp`), P-256 x*G (RFC 6979 key), RNG continuous check (8 blocks of 4 words from the entropy source). A failure disables that algorithm (`require()` throws CryptoException.NO_SUCH_ALGORITHM) until reset and prints `FAULT selftest alg=<name> disabled`. Hooks are weak-linked in the owning native files, so profiles without an algorithm skip it (minimal and no_aes ARM builds link). Not done: boot cost not measured; the `FAULT` and `CHOUPI:SELFTEST` boot lines were not seen on hardware (the cycle log starts after boot); SHA-256/RSA/EC gates not exercised on hardware; not gated: SCP03, HMAC, DES, CFB/XTS/GCM/CCM, PQC, ECDSA key generation, RSA/EC key generation, other entropy copies (the TRNG path keeps its own per-call check).

### REV6-B11

- [x] Keep the defining package with reference arrays and resolve `aastore`/`checkcast`/`instanceof` component types in their own namespace (`jc_array.hpp:68-71`, `jc_array.cpp:989-1063`, `bc_object.cpp:791-815`). Same work as RV-20261106-27 (see the RV list); also make `bc_anewarray` (`bc_array_access.cpp:172-200`) require the operand to resolve to a Classref at allocation (RTK-H06); test two packages with colliding cp indexes and a restore.
  - Done 2026-12-08 (Step-Id `20261208-1640-rev6-b11-array-component-package`): `JC_Array` records the package whose constant pool its component index belongs to (set by `anewarray`, stored as one extra byte in the flash record, older 5/6-byte records load with the executing package as before). `aastore`, `checkcast`, `instanceof` and nested-array stores resolve each side in its own package; `anewarray` requires a Classref operand. Also closes the RV-20261106-27 behaviour. Not covered: native-created `Object[]` (0xFFFF wildcard, unchanged), arrays created by `JCSystem` factories, a tear while writing the record, interface-typed components across packages, and `sync_bytes`/`journal_bytes` for the one extra record byte (not measured). Existing cards keep old records readable but their package stays unknown.

### REV6-B12

- [x] Stop input-sized scratch allocations in `Util`/ArrayLogic copy and fill from panicking on heap exhaustion (`jni.cpp:530,567,2376,2406`): chunk the copy or use `RecoverableAllocationScope` and throw `NO_RESOURCE`. Known from `docs/review_20261127.md` item 3. RTK-04 adds the other forms: direct `Heap::addArray`/`JC_Array` construction with reference-owner sidecars (`heap.cpp:1013-1071`, `jc_array.cpp:77-140`), and `makeTransientArray` building a `shared_ptr<JC_Array>` before the reserve check and then copying it (`jni.cpp:1728-1769`, `heap.cpp:1132-1165`). Test a large valid request near exhaustion followed by a normal APDU; the ARM panic needs a physical or low-RAM run.
  - Done 2026-12-08 (Step-Id `20261208-1700-rev6-b12-scratch-alloc`): the four scratch buffers in `jni.cpp` (ArrayLogic copy and fill, non-atomic persistent `Util.arrayCopy`/`arrayFill`) come from `allocateScratch`, which enters `RecoverableAllocationScope` and maps a failed allocation to SystemException.NO_RESOURCE before the destination is touched. `Heap::addArray` (all overloads), `addTransientArrayResult` and `makeTransientArray` construct arrays through a recoverable scope; failure is FullMemoryException (NO_RESOURCE for `newarray`/`anewarray`) or NO_TRANSIENT_SPACE for the JCSystem factories. Not shown: the real ARM panic (the PC scope is a no-op, so only the injected failure was exercised; ARM and low-RAM runs still open), `Object[]` global-heap array construction, the chunked-copy alternative, the array-allocation mapping without the fix (mutation check done for scratch only), and `sync_bytes`/`journal_bytes` (no persistence change).

  - Verified 2026-12-09 (Step-Id `20261209-0050-capvalidation-rtk04`): global and global-retained construction now also use recoverable allocation. The new host regression failed for global byte arrays before that fix; all 11 injected allocation cases and the 181-case normal transaction suite pass afterward. Normal max_crypto ARM on F42D passed all 15 natural-pressure cases (direct/global/transient arrays and six scratch operations), full destination preservation, valid follow-up APDUs and successful post-restart retries. This is targeted evidence on a non-empty development token, not empty-card acceptance. Report: `docs/security_review_kimi_capvalidation_20261208.md`.

### REV6-B13

- [x] Keep OwnerPIN validated state per PIN instead of an 8-entry evicting table (`native_owner_pin.cpp:36,107`). Test 9 validated PINs. Known from `docs/review_20261127.md` item 1.
  - Completed implementation 2026-12-08 (Step-Id `20261208-2131-ownerpin-native-session`): validated state is now a per-`JC_Instance` native-session byte for both persistent and not-yet-promoted PINs. Case 186 first reproduced failed-check and reset state being restored by abort on a local PIN; host and ARM controls now pass commit/abort, blocking, nine-PIN, reset/restart, deletion/replacement and allocation-failure injection. The durable decrement path is unchanged. Independent source review found no new correctness defect. Formal requirement status remains with the independent reviewer/user. Remaining evidence limits: no forced tag/handle reuse telemetry, no live rehydration or OwnerPINx allocation injection, no real ARM allocation exhaustion, and no controlled physical power cut. No persistence-path change, so `sync_bytes`/`journal_bytes` not measured. Full report: `docs/security_review_kimi_ownerpin_semantics_20261208.md`.

### REV6-D

- [x] Small hardening from the rt reviews, D9, D10, D11 and D13 (see progress.md 2026-12-06): `Frame::pop_Value` and the deep-stack helpers check before moving the pointer; `validate_header` range-checks applet and instance AID lengths; SIO numeric parameters require primitive words; the `invokeinterface` nargs check is unconditional (no red test possible; covered by the 35-case SIO VPCD suite and the physical cycle).
- [x] D12: Descriptor table built once in validation (host 22.2 ms to 0.28 ms for 5400 methods; ARM time not measured, no hardware cycle).
  - Additional verification 2026-12-09 (Step-Id `20261209-0050-capvalidation-rtk04`): the original static-method-reference Descriptor re-walk was a separate quadratic path. Its independently measured host mean fell from 17.147 ms to 0.020 ms for 5460 methods and 16383 references by using a bounded 16-KiB two-bit offset table. No ARM timing was measured.
- [ ] D14 partly confirmed 2026-12-09: SEC-06 refuted (a dynamic CAP importing `pico.jcvm.runtime` is rejected at INSTALL, `pc_vpcd_multipackage_test.py --cap-import-policy` pass=1); RTK-H02 is a documented association limit with wrong-object private-method and same-package native fill shown but no cross-owner effect (`docs/review_rt_kimi_20261207.md`, `_2.md`), fix needs a user decision; RTK-H04 still not run (no valid archived legacy state). Original item: RMI natives exported to dynamic packages, Descriptor-free `invokespecial` (RTK-H02), restore re-validation (RTK-H04). The exception-range PC lead was rejected by the 2026-12-06 expanded rt-Kimi pass.

### REV6-N (expanded rt-Kimi pass, validated 2026-12-06)

Source-checked against HEAD `84c610a3`; no code run. Each item needs a failing regression first.

- [x] **N1 (RTK-05).** Done (INS 0x77 review case, red then green); commit-path and static-retention variants not added. `copySioExceptionToCaller` (`bc_invoke.cpp:160-196`) creates a non-JCRE exception copy with `addInstance` and never calls `caller.noteTransactionAllocation`; every other allocation site does. Register it right after creation (not the `jcre_owned` runtime-exception case). Test: caller opens a transaction, SIO server throws, caller catches, stores the exception, aborts; the reference must read as null. Confirmed by reading the code.
  - Extended 2026-12-09: commit, caught-static retention, cold cached-ISO abort and post-abort health now pass in the nested matrix. Cached JCRE objects are separate from fresh copies. First cold execution exposed global AID initialization being undone by the applet transaction; JCRE global instances now follow the existing global-array non-transactional rule. No physical nested runner exists.
- [x] **N2 (RTK-07).** Done: `finishLoad` rejects an import cycle (`tools/test-cap-import-cycle`, `tools/test-import-cycle-vpcd`); physical LOAD of a cycle not run. Mutually importing packages: LOAD does not require the import to be resident and `findImporter` (`cap_package_dependencies.hpp:21-65`) blocks DELETE of either member, so four pairs fill slots 56-63 for good. Decision (user, 2026-12-06): reject at final LOAD any package whose imports lead back to itself through packages already stored (check in `finishLoad`, reuse the Import walk in `cap_package_dependencies.hpp`, status `6985`); no graph-aware deletion. Already-stored cycles are not cleaned up by this. Test cycle lengths 2 to 8, reset, and a later fresh LOAD. Delete logic confirmed by reading; the LOAD acceptance was not run.
- [x] **N3 (RTK-06).** (scope added in `validate_cap_control_flow`; not measured on ARM, no hardware cycle, no red test: scope is a no-op on PC.) `validate_cap_control_flow` (`jc_method.cpp:209-327`) keeps a `std::vector<Body>` with one bitmap per method outside any `RecoverableAllocationScope`; failure panics instead of rejecting the CAP. Wrap LOAD/INSTALL validation in the scope and map `bad_alloc` to a LOAD failure, or bound the scratch. Plausible, not measured: size a Descriptor-free CAP with thousands of methods in the PC emulator and then on ARM.
  - Physical regression recovered 2026-12-09 (Step-Id `20261209-0050-capvalidation-rtk04`): normal max_crypto ARM on F42D rejected the 8192-method CAP with `6A80`; ISD SELECT and GP GET DATA remained valid, the package was absent from the registry, and a small valid sibling CAP then LOADed/INSTALled and selected successfully. The pre-fix watchdog was not rerun, and the normal-build test does not identify the exact internal rejection branch.
- [x] **N4 (RTK-H05).** Done as defence in depth (unit test only; the B2 opcode check already catches it in Descriptor-bearing servers). SIO return marshalling in `bc_invoke.cpp:1486-1528` switches on the actual root return kind. The B2 declared-type check now covers it only when the server package has a Descriptor. Compare with the declared signature from `getShareableMethodSignature` (it already finds the return nibble) before building the caller value. Correction to the B2 record: "SIO return path uses the same opcodes" is true, but Descriptor-less servers still marshal by actual kind.
- [x] **N5 (RTK-H07).** `Stack::dup`/`swap` (`stack.cpp:828-985`) do not keep int halves together. Hardening, no sink found. Note `tools/test-dup-x-vpcd` fails at HEAD ("invalid dup_x operand did not reach interpreter dispatch"); find out whether the failure is the test or the missing restriction before adding the check.
  - Done 2026-12-07 (Step-Id `20261207-0725-rev6-n5-dup-swap-int-halves`). The `test-dup-x-vpcd` failure was a telemetry-only crash in `Interpretor::run` (exception telemetry read the frame list after it was unwound; terminate), not the missing restriction. Both fixed.
- Not new work: RTK-01 and RTK-03 are A1 and B11; RTK-02 is B9; RTK-04 is B12; RTK-H02/H04 are in D14.

### REV6-TRACKER

- [ ] Re-run `tools/test-stack-frame-guards` and refresh stale `security/requirements.yaml` rows (CAP-32, RT, FW-22, INST-02/04, BCV-32, FW-29, TRM family, CLIB-02 evidence text) through `tools/security-requirements`. CAPIN-04 above already records the five-check pass.
- [ ] Settle the CCID ABORT disagreement on hardware (REVIEW-CCID-ABORT-20261206).

## Daily review follow-ups

Triaged against `4185c8c4`. References **9a**, **9b**, and **10** identify
the [December 9 date-only review](docs/reviews/daily/2026-12-09.md),
[December 9 timestamped review](docs/reviews/daily/2026-12-09-111745.md),
and [December 10 review](docs/reviews/daily/2026-12-10.md). The task IDs
below identify independent work packages. Security dispositions below describe
source and evidence only. Formal status remains with the independent reviewer or user.

| Findings | Disposition and evidence |
| --- | --- |
| 9a #1, 9b #1 | Rollback repair landed in `14c7765d`. The focused red/green test verifies new records are erased. Physical interruption and failed-install flash costs remain under DR-09-INSTALL. |
| 9a #2, 9b #2–3 | Gates landed in `20261210-1840-boot-kat-gates` (`c1149380`). Hardware forced-mask and baseline boot checks remain. See DR-09-KAT. |
| 9a #3, 9b #4 | Legacy records with unknown provenance fail closed since `20261210-1855` (`bfe90c97`, `04132197`). Physical legacy upgrade remains. See DR-09-ARRAY-LEGACY. |
| 9a #4, 9b #6 | CRT checks use blinded exponents since `20261210-1908` (`59199022`). Timing comparison remains under HOST-01. See DR-09-RSA-CRT. |
| 9a #5, 9b #5/#7/#9, 10 #3 | Shared preflight, exact attached reader checking, removal of the prohibited scanner, and all-skipped exit 3 landed in `509a225c`. Host VPCD 36/36 and physical 12/12 passed. The mixed-selection test landed in `20261210-2003` (`4d52ca9c`). |
| 9a #6, 9b #8 | Handle-vector growth and native transient workspaces covered in `20261210-1926` (`cc800186`). Physical natural-pressure rerun remains. See DR-09-ALLOC. |
| 9a #7, 9b #14 | The ranking was replaced with the dated 2026-11-30 measurement in `20261210-2103-readme-measured-support`. |
| 9b #10 | Builders recreate their pinned sources since `20261210-2020` (`c94f05ee`). |
| 9b #11 | Positive SELECT oracle landed in `20261210-2004` (`96d530f3`). |
| 9b #12, 10 #4 | Done under DR-10-PLAN. The plan records scoped results and current run guidance. Remaining physical acceptance and controlled tears stay with their respective tasks. |
| 9b #13 | Historical process defect. `3dbfe6b8`, `6fd76d17`, `0ac53c5f`, and `719dc12b` lack both trailers. See DR-09-METADATA for future checks. |
| 10 #1 | Cold array registration landed in `14c7765d` with a red/green cold-GC unit check. The physical native-session cross-product remains under DR-10-COLD-GC. |
| 10 #2 | VM exception preservation landed in `14c7765d`. The VPCD regression observes `vm=6A88` after abort. The card manager still maps failed stage-5 INSTALL to `6A80`. |
| 10 #5 | Handoff and EE11's last recorded UF2 updated in `509a225c`. |
| 11 #1 | A failed durable commit now restages the record's previous bytes (or fails closed), and rollback snapshots change only after a successful commit (`20261211-0452-ownerpin-restore-commit-staging`). Red/green: with the commit failed at the real boundary, an emulator restart read 3 tries (refunded) before the fix and 2 after. The transaction-rollback variant (a snapshot of the tries record in the same transaction) is covered by the ordering change but has no dedicated test. Success-path FS traffic is unchanged on hardware. |
| 11 #3 | Not reproduced (`20261211-0455-iso-subclass-field-check`): uncaught ISOException subclasses with a short field set to 0x9000 or a reference field return 6A88 and the card stays usable, on VPCD and on 22A9. Superclass fields come first in the flat layout (`resolveInstanceFieldToken` adds each superclass's `declared_instance_size` to the subclass token), so `reason` is field 0. The regression is kept in case 156 P2=1/2 and the physical probe. No code change. |
| 11 #4 | A crypto family whose boot KAT hook is not compiled in is now disabled (`untestedMask`), so its gated operations fail closed with NoSuchAlgorithm. It is not reported as a boot FAULT (`20261211-0515-kat-missing-hook-fails-closed`). Unit regression red/green. The predefined profiles' hookless families match features they do not enable (per-profile `nm` audit), so their behavior is unchanged. Not done: a dedicated GCM-only profile build. |
| 11 #5 | `tools/test-b9-abort-nulling-vpcd` now requires `GC_ROUTE_NOT_APPLICABLE` and rejects `GC_REUSE_REFERENCE_COLLISION`/`GC_IDENTITY_OR_PAYLOAD_CHANGE`; `--check-log` judges an existing log, and mutations of a real log fail (`20261211-0516-b9-gate-abort-gc`). |
| 11 #6 | `tools/test-pc-sanitize-vpcd` restore forces sanitize and diagnostics OFF and checks the result (no libasan, no diagnostic option ON in the cache). A failed restore prints `TEST:FAIL` and exits 1; otherwise the runners' status is kept (`20261211-0521-sanitize-restore-fails`). |
| 11 #7, #8 | `tools/measure-branch-rescan-physical`: cleanup is armed before the install attempt and deletes the package unless a successful listing shows it absent. The result log records `PHYSICAL:IDENTITY chip_id reader` and `FIRMWARE_SHA256` (`20261211-0521-branch-rescan-identity-cleanup`). The partial-install path was not exercised. |
| 11 #9 | `docs/security/crypto-vectors.md`: the CBC row now cites the pinned Wycheproof bad-padding coverage, and the run-time-oracle statement is limited to the original runners (`20261211-0522-crypto-vectors-doc-scope`). |
| 11 #2 follow-up | A native `FullMemoryException` that reaches Java (an allocation failing after the reserve check) is now `SystemException.NO_RESOURCE` instead of an uncaught 6F00 (`20261211-0548-fullmemory-no-resource`). Case 199 with `--inject-array-copy` now expects the applet to catch E5. |
| 11 #2 | `Heap::addArray` takes `const JC_Array &`, so the transient workspace copy runs inside the recovery scope (`20261211-0438-addarray-copy-in-scope`). Red/green: the PC copy-failure hook panicked outside the scope before the fix; now the failure is contained (6F00) and the retry succeeds. Natively, FullMemoryException from KeyBuilder is not yet mapped to SystemException.NO_RESOURCE. The review file `docs/reviews/daily/2026-12-11.md` was still being written when this landed. |
| 10 #6 | Partial. `20261210-0640-coldgc-install-tx` records LOAD + successful INSTALL with nested abort and commit (`sync_bytes=45056`, `journal_bytes=1280`). See DR-09-INSTALL for failed INSTALL. |

### Firmware and persistence

- [x] **DR-09-KAT · REV6-B10 · CLIB-01 / SEC_INV_015 / INV-08 / INV-23.**
  Enforce the B10 decision to disable each affected algorithm and report
  FAULT before its services become available. Verify forced failures for all
  five families across affected operations and support probes. Verify healthy
  and reduced-profile startup. Seek a user decision if support reporting
  requires changing the approved failure policy or an invariant.
  2026-12-10 (`20261210-1840-boot-kat-gates`): factory and operation gates,
  one checked entropy entry point, VPCD forced-failure matrix and healthy
  max_crypto hardware boot done.
  2026-12-11 (`20261211-0749-kat-jcalgtest-support`): forced-mask JCAlgTest
  support replay passes for SHA-256, RSA and EC. The unchanged jc305 applet
  returns F103 before dispatch under AES or RNG failure because initialization
  requires both engines. The separate factory probe verifies those gates.
  Restored SHA-256 is covered in diagnostic VPCD
  (`20261211-0800-kat-restored-digest`). Normal baseline hardware boot passed
  on 22A9 (`20261211-0803-kat-baseline-boot`). Both the baseline and max_crypto
  ARM link maps discard the legacy Pico SHA-256 bridge and retain the Mbed TLS
  KAT. A hardware-backend KAT decision applies if the bridge is enabled.
  Five single-family faults on 22A9 each produced the named boot FAULT and
  passed 11 factory checks, including controls
  (`20261211-0815-kat-arm-faults`). The pinned jc305 CAP also verifies AES,
  RNG, RSA and EC operations on objects restored after a diagnostic PC
  restart (`20261211-0821-kat-restored-families`). Healthy and masked
  controls pass for all five families. Full CLIB-01 coverage and independent
  assessment remain in the security requirements.
- [x] **DR-09-ARRAY-LEGACY · REV6-B11 · BCV-15 / INV-13 / INV-18.**
  Resolve restored typed-array components from trusted defining-package
  provenance where available. Fail closed when provenance is unavailable.
  Check old-format restore, valid typed and wildcard controls, and record
  flash-write metrics for any persistence change.
  2026-12-10 (`20261210-1855-legacy-array-fail-closed`): fail-closed accessor
  and host regression done. No storage change. The unchanged jc305 CAP
  now creates and exercises a legitimate historical array in VPCD
  (`20261211-0826-legacy-array-upgrade`). The normal ARM upgrade on 22A9
  also passes (`20261211-1308-legacy-array-arm`), including retained access,
  refusal of a new typed store, a fresh-array control and GP cleanup.
  Any migration based on additional trusted provenance is a separate
  decision under ARRAY-LEGACY-MIGRATION-20261211.
- [ ] **DR-09-RSA-CRT · REV6-B1 · CLIB-06 / INV-20.**
  Apply independent blinding and public-width padding to CRT verification.
  Retain all three fault checks and verify healthy RSA known answers. Measure
  ARM timing before making side-channel claims.
  2026-12-10 (`20261210-1908-rsa-crt-check-blinding`): check exponents blinded
  and padded; host and physical functional checks pass. Fixed-key ARM timing
  (`20261211-0832-rsa-crt-fixed-key-timing`, F42D, `tools/measure-rsa-crt-timing-physical`, one RSA-2048 CRT
  private operation, 30 rounds, results verified): `59199022^` median 993 ms,
  `59199022` 1,348 ms (+36%), HEAD 1,343 ms; spread within each run at most
  5 ms. One key and one input, so no side-channel claim (INV-20).
- [ ] **DR-09-ALLOC · REV6-B12 · INV-22 / SEC_INV_017.**
  Cover handle-vector growth and direct transient-workspace construction with
  recoverable allocation. Verify injected failures at both boundaries return
  the correct Java resource exception, leave state consistent, and allow a
  normal follow-up APDU.
  2026-12-10 (`20261210-1926-array-handle-alloc`): both boundaries are
  recoverable. The host handle-injection cases fail before the fix and pass
  after it. Physical natural-pressure rerun (`20261211-0807-dr09-alloc-natural-pressure`, 22A9 normal UF2): 4096
  and 8192 RAM objects raise a caught `SystemException.NO_RESOURCE` (`5E05`)
  without a reset, and follow-up APDUs pass. Exhaustion during persistent
  publication now rolls back (RV17-OOM, awaiting review).
- [ ] **DR-09-INSTALL · REV6-B4 / PERSIST-03 · INST-02 / INV-14.**
  Verify failed nested INSTALL leaves the applet registry and persistent
  inventory consistent after restart. Cover nested capacity failure and a
  controlled interruption with the nested level open when the power-cut
  mechanism is available. Record per-case `CHOUPI:FS_APDU` `sync_bytes` and
  `journal_bytes` for install commit, abort and failure, separated from LOAD
  where observable. Record image hashes and collect acceptance on a normal image.
  20261211-0815 (`20261211-0815-dr09-install-capacity-restart`): nested capacity failure covered. Install
  parameter 6C makes install()'s own transaction exceed the commit capacity.
  On the overlay emulator, `tools/test-install-failure-inventory-vpcd` (6B and
  6C) leaves only the LOAD markers and the identity reservation. On F42D
  (normal UF2 `2e5d53b0…995a`) INSTALL fails with 6A80. After a
  storage-preserving reboot, the package is listed without an instance,
  other packages are intact, a plain INSTALL works and DELETE cleans up.
  Capacity-case metrics (`20261211-0823-dr09-install-capacity-metrics`, clean-HEAD profiling UF2 on F42D): the
  LOAD + failed 6C INSTALL session syncs 0 bytes (journal 1,280 B, 104,002
  staged write bytes); a plain INSTALL syncs 45,056 (journal 1,024); DELETE
  syncs 12,288 (journal 768). Open: tear with the nested level open (power-cut
  rig).
- [ ] **DR-10-COLD-GC · REV6-B9 / CTX-01 · INV-15 / SEC_INV_005.**
  Extend physical coverage to a durable foreign array as the sole root for a
  native-session target. After cold restart and session initialization, verify
  coordinated collection before any read of the durable array element retains
  the target and its live state. Link the existing cold-GC unit and record the
  remaining persistent-root/indirect-graph physical coverage.

### Harnesses and evidence

- [ ] **DR-09-PCSC · HOST-01.** Add a mixed pass/skip check for
  `tools/test-security-unit`. Reuse the host VPCD 36/36 and the physical 12/12
  results under `20261210-0811-vpcd-tier-host` and
  `20261210-0855-physical-tier-22A9`, including rollback cleanup, normal
  restoration, and ISD-only inventory.
- [x] **DR-09-BUILDERS · SEC-VAL.** Done in `20261210-2020-redteam-builders-fresh`. Make the bytecode `build-current-host`,
  capdiff `build-host`, and native-SIO `build-current-sanitized` entry points
  populate their intended pinned source trees and dependencies. Reuse the
  semantics builder's archive pattern and verify each starts in a fresh
  output directory through repository wrappers.
- [ ] **DR-09-SELECT · CAPIN-04 · BCV-18 / SEC_INV_018.**
  Require positive evidence that SELECT ran and returned the expected rejection
  in `tools/test-return-type-vpcd`. Verify known-good controls and show a
  setup or transport failure fails the oracle.
- [x] **DR-09-METADATA · change discipline.** Done in
  `20261211-0758-check-step-metadata`. Run `tools/check-step-metadata` before
  pushing new review harness and evidence commits. Historical commits and
  records are unchanged.
- [x] **DR-09-README · INV-08 / INV-23.** Done in `20261210-2103-readme-measured-support`. Replace the ranking with measured
  support, or substantiate it with a dated comparison, exact normal image,
  profile, and pinned JCAlgTest pair.
- [x] **DR-10-PLAN · REV6-TRACKER.** Done in `20261210-2021-plan-rtk-rows`
  and `20261211-0755-security-plan-run-guidance`. The
  [testing plan](docs/security_testing_plan_opus_20261207.md) records scoped
  RTK-03/04/06 and SIO return-kind evidence, the current runner inventory,
  archived tier results, and rollback cleanup. Controlled physical tear
  evidence stays open under PERSIST-03.

## Open review acceptance

See the [review](docs/archive/review_20261106.md) and [detailed cases](.agent/archive/2026-11-21-backlog-compaction/TODO.md#open-review-acceptance--2026-11-06).

- [ ] **RV-20261106-01 — Contain opcode-fetch exceptions inside interpreter recovery.** Owner: HARD-01 / RV-20261103-28. Source fix and PC VPCD recovery pass: fall-through, truncated operand, and zero-length Descriptor method-body mutations each return a controlled status; manager reselection and subsequent GP GET DATA succeed (`9000`). Physical acceptance passed on F42D 2026-12-01 (`tools/test-cap-malformed-physical`): truncated-operand and zero-length-body images are rejected at LOAD; fall-through and the two runtime exception-handler images install, fail `process` with 6F00, and the ISD and applet stay selectable (GP GET DATA 9000). Keep open for the remaining caller-state coverage. [R01](docs/archive/review_20261106.md#r01--p1-opcode-fetch-failure-escapes-the-interpreters-exception-boundary)

- [ ] **RV-20261106-02 — Correct nested frame unwinding direction.** Owner: CTX-01 / HARD-01. Preserve caller PCs/locals/roots when trimming nonzero-depth stacks; cover Java/ISO errors, allocation failure and timeout through multiple nested callbacks. Historical `pop_back()` versus `emplace_front()` defect; current source now uses front removal. [R02](docs/archive/review_20261106.md#r02--p1-nested-failure-cleanup-removes-callers-instead-of-callees)
  The interpreter scope now preserves nested caller AIDs (FW-18). Host
  coverage includes normal returns, reentrant callbacks and C++ exception
  unwinding. Java exception dispatch and physical SIO history remain open.

- [ ] **RV-20261106-03 — Check local/stack bounds before metadata and pointer access.** Owner: HARD-01. Check complete two-word ranges before mutation; sanitize high local indices at nonzero frame bases and stack-capacity boundaries. Source ordering fixed in `b36e9cf1`; full boundary acceptance remains. [R03](docs/archive/review_20261106.md#r03--p1-local-metadata-is-indexed-before-the-local-variable-bounds-check)

- [ ] **RV-20261106-05 — Keep persistent field caches unchanged when a write fails.** Owner: PERSIST-03. The host transaction suite now catches a failed reference alias write after staging the replacement array body. It verifies the old reference in cache and durable storage, commit of an earlier scalar write, reclamation of the unlinked array, and restore of both fields from durable records. Continue the scalar/int/reference capacity, allocation and serialization matrix and verify applet-level and physical recovery. [R05](docs/archive/review_20261106.md#r05--p1-failed-persistent-setters-publish-cache-changes-before-storage-succeeds)

- [ ] **RV-20261106-07 — Bound every superclass traversal and reject cycles.** Owner: HARD-01. Check allocation sizing, class casts, Object lookup and field
  flattening, including checked size accumulation. Measure self/two-class
  cycles and deep chains with bounded recovery on PC and hardware. The VPCD
  self-cycle fails INSTALL with `6A80` (`20261120-2125-rv07-hierarchy-cycle-fixture`).
  CAPIN-07 adds the lower-offset check for two-class cycles. Hardware timing
  and hostile-CAP reachability remain open. [R07](docs/archive/review_20261106.md#r07--p1-several-superclass-walks-can-loop-inside-one-native-operation)

- [ ] **RV-20261106-08 — Make all Cipher operational bytes consistent with native session lifetime.** Owner: PROFILE-01 / PERSIST-02. Audit IV, saved IV, buffered input, CTR stream and grown buffers; test update/abort/final, reset and fresh restore and inspect persistent records for retained operational data. Preserve existing transient key-workspace safeguards. [R08](docs/archive/review_20261106.md#r08--p1-cipher-operational-byte-arrays-still-have-persistenttransactional-lifetime)

- [x] **RV-20261106-20 — Remove ARM cycle/smoke-image ambiguity.** Owner:
  HOST-01 / AC-02. The wrapper and instructions now distinguish `choupi`
  from `arm-smoke` and `riscv-smoke`, with legacy aliases preserved.
  The offline wrapper test checks target selection, image hashes and marker
  rejection. The 22A9 normal ARM cycle recorded the full-runtime target,
  exact UF2 and 18 passing runtime checks (`20261210-0855-physical-tier-22A9`).
  [R20](docs/archive/review_20261106.md#r20--p1-the-documented-arm-cycle-flashes-the-smoke-firmware)

- [x] **RV-20261106-16 — Measure repeated branch-boundary rescans.** Measured in `20261211-0058-branch-rescan-measure`: 31/57/137/456 µs per iteration at branch-target offsets ~0/256/1024/4096 B on 22A9 (about 0.10 µs per scanned byte). Prerequisite of CAPIN-08 (its branch-result cache must wait for this measurement). Owner: HARD-01 / API-03. Compare equivalent loops at increasing method offsets; record device latency and RAM cost before introducing a validated instruction-start cache. Keep boundary checks and package invalidation intact. [R16](docs/archive/review_20261106.md#r16--p2-branch-validation-rescans-from-method-start-on-every-taken-branch)

- [ ] **RV-20261106-17 — Measure handle lookup and worst-case GC scaling.** **Measured (`20261211-0645-rv17-heap-graph-measure`, `tools/measure-heap-graph-physical`, 22A9 normal UF2):** median APDU latency for a wide persistent `Object[N]` of `byte[1]` leaves: N=64/128/256/512 collect 138/242/523/2754 ms, walk 59/116/305/3702 ms (p95 = median; 9 rounds). 8-node chains (forward and reverse): collect 68 ms, walk 36 ms. Replacing the heap's slot `List` with an indexed `std::vector` cut emulator build time 4.5x but changed hardware latency by under 2% at every N, so it was reverted: list lookup is not the hardware bottleneck. The superlinear jump between N=256 and 512 is in persistent graph materialization and is not yet attributed; a rerun on the same firmware after package delete/reinstall (`20261211-0727-rv17-oom-root-cause`) gave N=512 collect 1.40 s and walk 0.97 s (p95 2.33 s), 2-4x below the first run, so the cost depends on storage state. A RAM-only 1024-leaf build (probe kind 3) takes 610 ms. Persistent array chains fail past about 14 levels (tag path exceeds `TAG_MAX_LENGTH`, IOException). N=1024 in one APDU panicked; after RV17-OOM it builds (collect 8.6 s, walk 12.1 s, `20261211-1558-rv17-promotion-rollback`).
- [ ] **RV17-OOM — Heap exhaustion in a legal applet APDU panics and resets the token.** Found `20261211-0645-rv17-heap-graph-measure`: building 1024 persistent `byte[1]` leaves under `Object[1024]` (probe case 204, P2=0xA8) prints `*** PANIC *** Out of memory` on the telemetry UF2 and the watchdog resets the card (host sees SCARD_E_NOT_TRANSACTED after 15.6 s). Expected: a catchable `SystemException.NO_RESOURCE`. **Root cause (`20261211-0727-rv17-oom-root-cause`, panic-handler stack dump on 22A9):** `putstatic_a` → `Static_Handler::setPersistentRef` → `setPersistentField_Reference` → `writeArray` → per-leaf `JC_Array::setPersistentTag` (`SmallBytes`, about 20 B per object, outside any recoverable scope, after the Java 16 KB reserve check already passed). Two attempted fixes were reverted:
  1. A `RecoverableAllocationScope` around `setPersistentField_Reference`, with `bad_alloc` mapped to `FullMemoryException`. This needs a 1 KB throw reserve in `src/recoverable_allocation.cpp`: `__cxa_allocate_exception` uses the wrapped, panicking malloc, and newlib's page-sized `sbrk` makes up to about 4 KB of the counted gap unusable, so a headroom threshold does not help. With both, 1024 leaves returned 6F00 without a reset.
  2. That combination left the card degraded across reboots: 512-leaf and then 256-leaf builds failed until the package was deleted. The exception path lets the end-of-APDU sync commit the partly written graph, while the panic had discarded it like a tear. The existing IOException path (chains deeper than about 14 levels) may have the same orphan-commit problem; not checked.
  **Needed:** a promotion that fails must not leave its records committed. Either roll back the records written during the failed `putstatic`/`putfield`/`aastore`, or sweep them, before turning OOM into NO_RESOURCE. This is a persistence atomicity design choice (INV-14); also add the PC hook regression (`setPersistentTag` failure outside a scope → emulator abort) together with that fix. Owner: PERSIST-01 / API-01 / EMU-01. Include forward/reverse chains, wide graphs and sparse slot tables; record heap size, GC duration, watchdog margin and p95/p99 APDU latency. Current list lookup and repeated mark passes have linear/quadratic scaling risks. [R17](docs/archive/review_20261106.md#r17--p2-stable-handle-lookup-and-gc-have-adverse-scaling)
  **Partial (`20261211-1358-rv17-drop-array-copy`):** `JC_Array::releaseCommittedLiveData` no longer allocates a second tag copy after each published body; host regression `committed_array_releases_ram_without_allocation`. The N=1024 panic was not rerun. Per-leaf `setPersistentTag` still allocates outside a scope. **Open design point:** the leaf now drops its RAM copy as soon as its body is written outside a transaction. Erasing the failed promotion's records (everything lies under the fresh root body tag, and the field alias is written last) would therefore lose those leaves' data unless the release is deferred until the top-level store succeeds.

  **Implemented, awaiting independent review (`20261211-1558-rv17-promotion-rollback`):** a store that publishes a fresh body (`publish_fresh_body` in `flashmemory.cpp`) runs in a `RecoverableAllocationScope` with a 1 KB throw reserve (`src/recoverable_allocation.cpp`). If anything fails before the publishing alias, it erases the fresh body's tag subtree (nothing older lives there) and `Heap::settlePersistentPromotion` returns every object tagged under it to RAM. Arrays now keep their RAM copy until the whole graph is published. RAM exhaustion becomes `SystemException.NO_RESOURCE`. Successful stores write the same as before: profiling `FS_APDU` totals for chains plus 64 leaves are 183 writes and 24,576 sync bytes before and after; journal bytes go from 14,592 to 14,336. Host regressions `out_of_memory_graph_store_rolls_back_every_failure_point` and `failed_promotion_leaves_no_durable_body_and_keeps_live_data` fail before the change. 22A9 normal UF2 `3ba8cfaf…bb82`: N=1024 builds (9000, build 10.0 s, collect 8.6 s, walk 12.1 s). A following N=512 build ran out of flash: 6F00 without a reset, field unchanged, and N=256 then passed. N=2048 is refused at Java allocation (6F00 in 0.8 s). RAM exhaustion inside a promotion was not reached on hardware. Not covered: a legacy array migrated to a body by a failing top-level store keeps its new tag.
  - [ ] **RV17-RECLAIM — Object deletion stalls on a large dropped graph.** After the N=1024 drop, deletion erased 512 records (`pending=1`), and every later pass stopped at `OBJECT_DELETION:READ_FAILURE stage=alias_chain` (`applet_result=6`). The store stayed near full (87,975/98,304 B) until the package was deleted. The same failure appears with a live N=512 graph on the pre-change firmware (`artifacts/logs/rv19-cleanup-serial-22A9-20261211.log`), so it predates the rollback. Logs: `artifacts/logs/rv17-promotion-rollback-serial.log`. **Root cause:** a pass capped at 512 erases removes longer tags first, so it erases leaf bodies and leaves their element aliases dangling. Both foreign alias scans (`collect_foreign_alias_target`, `collect_package_static_alias_target`) then treat the missing target as `ReadFailure`, so every later pass aborts. **Implemented, awaiting independent review (`20261211-1637-rv17-reclaim-dangling-alias`):** a missing alias target now ends that chain (it reaches nothing and protects nothing); an existing record that cannot be read still fails the scan. Host regression `dangling_alias_left_by_partial_reclaim_does_not_stall_alias_scan` fails before the fix (both scans return 6). On 22A9 normal UF2 `670054e7…09bf1`, the same 1024/512/256 sequence logs no `READ_FAILURE`. Deletion continues 512 erases per pass to `pending=0`, and the store returns to about 49 KB without deleting the package. A 512 build issued after only the first pass still runs out of flash (6F00, rolled back) while about 24 KB of the dropped graph awaits the next pass. That follows from the per-pass erase cap: reclaiming on demand when a write runs out of flash would be a separate change.

- [ ] **RV-20261106-18 — Disclose Signature cumulative limits and peak memory.** Owner: PROFILE-01 / API-01. Document the current 32,767-byte buffering ceiling; test multipart boundaries and failed growth. Evaluate incremental native hash/MAC state with correct reset/abort semantics as separate implementation work. [R18](docs/archive/review_20261106.md#r18--p2-signature-update-is-whole-message-buffering-with-a-32767-byte-ceiling)

- [x] **RV-20261106-19 — Bound service gaps inside long native loops.** **Measured (`20261211-0608-rv19-service-gap-measure`, `tools/measure-service-gap-physical`, 22A9, profiling UF2 `a35a4189…a46a`):** the longest legal call found is an atomic persistent `Util.arrayCopy` of 31 KB at 9.50 s VM time, about 0.3 ms per byte. During it there were 118 cooperative progress calls (each feeds the watchdog) and 9 completed CCID time extensions, with no fault or reset. Fill and non-atomic copy take under 31 ms of VM time plus a 1.05 s end-of-APDU sync. The 15 s watchdog margin is about 5.5 s at the largest array. No cadence change is proposed. Crypto workspace copies are covered by the gap figures below. **Watchdog gap (`20261211-0756-rv19-watchdog-gap`, profiling-only `CHOUPI:WATCHDOG_GAP`, 22A9):** longest interval between watchdog feeds 0.72 s over the whole physical asymmetric crypto suite (RSA up to 3072 with generation, EC, Wycheproof vectors) and 1.06 s for the 31 KB atomic copy APDU, whose end-of-APDU storage sync (1.05 s) runs without a feed. That leaves at least 13.9 s of the 15 s watchdog. Cleanup under capacity pressure (`20261211-0801-rv19-cleanup-gap`): 512-object graphs, near the RAM ceiling where 1024 runs out of memory (RV17-OOM). Collect, walk and object-deletion APDUs peak at a 1.35 s watchdog gap (longest APDU 3.70 s VM). Every measured path stays at least 13.6 s inside the 15 s watchdog. Done; no cadence change. Owner: HOST-01 / HARD-01 / API-03. Measure maximum-size persistent Util copy/fill, crypto workspace copies and cleanup under capacity pressure; verify CCID progress, immutable deadline and watchdog margin before choosing callback cadence. [R19](docs/archive/review_20261106.md#r19--p2-lengthy-native-copyfill-loops-lack-cooperative-progressdeadline-checks)

- [ ] **RV-20261106-21 — Synchronize profile/trust statements with current code and limits.** Owner: PROFILE-01 / ARCH-08. Replace blanket multi-applet exclusions with a capability/remaining-gap/evidence matrix; disclose Signature limits and SCP03 subset, state RISC-V as out of scope and separate helper/emulator/hardware evidence. Review R01–R20 remain open until validated. [R21](docs/archive/review_20261106.md#r21--p3-profiletrust-documentation-has-fallen-behind-implemented-behavior)

- [ ] **RV-20261106-35 — Pin one reader through every power-up acceptance phase.**
  P2; owner: HOST-01 / PERSIST-03 / AC-02. The wrapper checks GPPro's connection
  trace and SmartcardIO's selected reader against the same exact name.
  The offline regression rejects opposing results from two readers and
  ambiguous automatic selection. Confirm the result on physical PC/SC.
  The probe still reports `power_cycle=not_verified_by_script`.
  [R35](docs/archive/review_20261106.md#r35--p2-the-power-up-acceptance-script-can-combine-evidence-from-different-readers)

- [ ] **RV-20261106-36 — Align physical CCID and VPCD reset/power callback semantics.** P2; owner: CTX-03 / HOST-01 / PERSIST-03. Prevent reset/power-off from invoking applet deselect code. Verify persistent callback counter, reset/deselect transients, transactions and native session cleanup through logical off/on and reader reset on each backend; test supply loss separately. [R36](docs/archive/review_20261106.md#r36--p2-physical-ccid-power-off-executes-an-applet-callback-unlike-vpcd-power-off)

- [ ] **RV-20261106-37 — Make EC cofactor requirements algorithm-specific.** P2; owner: API-03 / PROFILE-01. Native readiness and ECDSA allow omitted K. DHC requires K, and operations reject inconsistent supplied K (R28). The 24 host applet vectors cover both key readiness checks, ECDSA sign and verify, DH and DHC in both output forms, mutation after agreement init, and invalid setter values. The unchanged ECTester CAP confirms scoped P-256 cases. The physical wrapper can select the repository matrix with the `cofactor` label filter. Physical evidence remains open. [R37](docs/archive/review_20261106.md#r37--p2-ec-initialization-and-ecdsa-require-an-optional-cofactor)

- [ ] **RV-20261106-38 — Honor or reject preinitialized key-pair parameters explicitly.** P2; owner: API-03 / PROFILE-01. Existing-key constructors and preloaded parameter handling landed in `e0614fc3` and `107d7663`. Confirm externally and finish the parameter matrix. Test default/nondefault/invalid exponents and supported/invalid/unsupported EC domains, parameter readback, pair consistency and repeated generation. A named-curve restriction may reject unsupported domains explicitly. [R38](docs/archive/review_20261106.md#r38--p2-key-pair-generation-silently-replaces-preinitialized-parameters)

- [ ] **RV-20261106-39 — Reset CBC MAC IV to zero after finalization.** P2; owner: API-03 / PROFILE-01. Native finalization resets the IV after sign and both verify outcomes. The host applet matrix covers multipart signing, reuse, and explicit reinit with independent nonzero- and zero-IV references for DES and AES. Physical acceptance remains open. [R39](docs/archive/review_20261106.md#r39--p2-cbc-mac-finalization-preserves-the-nonzero-iv-for-the-next-message)

- [ ] **RV-20261106-40 — Restore persistent-key crypto initialization across reset.** P2; owner: CTX-03 / PROFILE-01 / PERSIST-02. Separate retained key/mode/configuration from discarded intermediates. Test retained Cipher and Signature objects without reinit after logical reset and cold restore, partial input, zero-IV reset, inactive applets and output-length metadata. Keep cleared transient keys unusable. [R40](docs/archive/review_20261106.md#r40--p2-card-reset-discards-persistent-key-crypto-initialization-instead-of-restoring-it)

- [ ] **RV-20261106-41 — Validate receiveBytes state and offsets despite fully
  buffered input.** P2; owner: PROFILE-01 / HOST-01 / HARD-01. The ROM now
  dispatches this method natively. Host tests check both buffer sizes, exact
  APDUException reasons and zero after valid reception. The VPCD applet
  catches `ILLEGAL_USE` before reception. Physical evidence remains open.
  [R41](docs/archive/review_20261106.md#r41--p2-receivebytes-ignores-its-state-and-offset-contract)

- [ ] **RV-20261106-42 — Enforce outgoing API length limits and preserve
  BAD_LENGTH reasons.** P2; owner: PROFILE-01 / HOST-01. The ROM now calls the
  native setter with the signed length and uses the actual APDU buffer to
  distinguish short and extended capacity. The host matrix covers both
  chaining modes, exact reasons, retry after rejection and a 1,022-byte
  response without `getBuffer()`. The VPCD applet catches `BAD_LENGTH` for
  both short mode limits. Physical extended response evidence remains open.
  [R42](docs/archive/review_20261106.md#r42--p2-outgoing-length-validation-follows-buffer-capacity-rather-than-the-declared-apdu-contract)

- [x] **RV-20261106-43 — Contain allocation failure during package-stack insertion at method entry.** P1. Owners: HARD-01 / CTX-01 / EMU-01. Host injection preserves the
  caller frame, package, locals and arguments. The target path maps allocation
  failure to the stack-overflow path. APDU-level injection passed on the PC
  emulator 2026-12-01 (`tools/test-frame-alloc-injection-vpcd`: 6F00, then the
  same session recurses to 64 frames). A 2026-12-01 source scan of
  choupi/src and src found no noexcept function or destructor with a direct
  allocating call outside try/catch (indirect callees not traced). Measured
  2026-12-01: one heap allocation per interpreted call, none per return
  (`tools/test-rmi-registry` MEASURE line); 62–70 µs per call/return on F42D
  (`BENCHMARK:METHOD_CALLS` in `tools/test-jcsystem-transaction-physical`).
  All listed sub-items done; awaiting independent acceptance. A preallocated
  frame representation is optional, to be weighed against that cost. [R43](docs/archive/review_20261106.md#r43--p1-method-entry-package-bookkeeping-can-terminate-on-allocation-failure)
  Accepted 2026-12-01 by independent review (`20261201-2031-rv43-acceptance`): injection, recovery APDUs, negative control and host tests reran green. Residual risk: on ARM, frame-path allocation failure is injected only on PC; the ARM recoverable allocator throw is covered by the reclaim injection on F42D.

- [x] **RV-20261106-44 — Preserve recovery state when rollback itself fails.** P1. Owners: PERSIST-03 / STORE-01 / HARD-01. Host failure injection
  verifies journal retention, `6581` while recovery is blocked, no partial
  publication, retry and simulated cold restore. Hardware (2026-12-01, F42D,
  diagnostic image, `tools/test-rollback-failure-physical`): failed commit
  followed by failed rollbacks is refused (6F00), the next APDU's retry
  restores the old value, a blocked retry answers 6581 and the following APDU
  recovers, and a reboot with recovery pending restores the old value. Sync
  and tag-commit failures only; erase/write failures on hardware remain
  host-only. [R44](docs/archive/review_20261106.md#r44--p1-failed-rollback-discards-the-recovery-journal-and-reopens-ordinary-writes)
  Accepted 2026-12-01 by independent review (`20261201-2045-rv44-review`): hook and 80 FD absent from the normal ARM image, injection scoped to one applet APDU, the 6581 check discriminates, overlay test green. Residual risk: on hardware the cold-restore check passes even without the fix (all syncs fail, so nothing durable changes); partial publication and erase/write failure are host-only.

- [ ] **RV-20261106-45 — Make snapshot publication and capacity charging exception-safe.** P2; owner: PERSIST-02/03 / HARD-01. The source publishes the charge only after vector insertion. Host injection verified unchanged capacity and storage for both a new record followed by retry/abort and an existing record after a prior successful snapshot followed by retry/commit. Physical injection and flash traffic remain open. [R45](docs/archive/review_20261106.md#r45--p2-snapshot-insertion-failure-leaves-commit-capacity-charged-without-a-snapshot)

- [ ] **RV-20261106-46 — Avoid owning-array reconstruction for each persistent element check.** P2; owner: API-01 / PERSIST-01 / HARD-01. Preserve header/type/size/provenance validation with bounded metadata access. Measure increasing primitive/reference scans, allocator calls, temporary bytes and latency; reference validation currently initializes an entire owner vector per element. Cover low-memory reads and malformed records with secure checks enabled. [R46](docs/archive/review_20261106.md#r46--p2-persistent-array-element-validation-allocates-a-temporary-array-on-every-access)

- [ ] **RV-20261106-47 — Invalidate transaction-created object references on abort or force safe session recovery.** P2; owner: PERSIST-02/03 / CTX-01 / HARD-01. Track allocation lifetime through native runtime state. Test aliases in locals/transient arrays, abort, null comparison and dereference, preexisting objects, commit and nested/SIO returns; prove stale handles cannot alias later allocations. Ordinary record rollback alone does not close this. [R47](docs/archive/review_20261106.md#r47--p2-transaction-abort-leaves-references-to-newly-allocated-objects-usable)

- [ ] **RV-20261106-48 — Implement native primitive array packing and unpacking contracts.** P2; owner: PROFILE-01 / API-03. Native repack now uses the canonical big-endian encoding for all byte/short/int directions and rejects unsupported types and incomplete destination elements. Host coverage passed for conversions, bounds, zero length and overlap. A standard JC305 applet passed scoped EE11 linkage and exception checks (RV-51). Keep the remaining physical conversion/bounds matrix open. [R48](docs/archive/review_20261106.md#r48--p2-arraycopyrepack-rejects-the-cross-type-conversions-it-is-intended-to-perform)

- [ ] **RV-20261106-49 — Give atomic ArrayLogic copy/fill a native transaction boundary.** P2; owner: PERSIST-02/03 / PROFILE-01 / HARD-01. EE11 verified catchable BUFFER_FULL and unchanged destinations for standalone fill and in-transaction repack. Verify remaining copy/fill failure injections, caller transaction preservation and fresh restore after physical interruption. Record profiling flash traffic. [R49](docs/archive/review_20261106.md#r49--p2-atomic-generic-copy-and-fill-have-no-standalone-atomic-transaction-boundary)

- [ ] **RV-20261106-50 — Keep generic NonAtomic writes outside applet rollback.** P2; owner: PERSIST-02/03 / PROFILE-01. EE11 verified byte/short/int rollback, overlap and oversized writes in scoped cases. Oversized byte readback passed across firmware reboot. Complete remaining orderings, restore and actual USB power-removal checks with profiling flash traffic. [R50](docs/archive/review_20261106.md#r50--p2-generic-nonatomic-copy-and-fill-participate-in-applet-rollback)

- [ ] **RV-20261106-55 — Validate loaded-library dependency readiness before applet execution.** Implemented via CAPIN-01 (bounded eight-slot dependency-closure worklist); **acceptance only** (remaining A→B→C cases). P2; owner: GP-01 / PROFILE-01 / HARD-01. Cover A→B→C with missing/wrong-version/present C and C used only inside B's method body. Validate reachable dependencies with bounded traversal or an earlier library linking boundary, preserve supported load order, define cycle handling and demonstrate correction permits INSTALL. Direct-import and deletion guards are insufficient evidence. [R55](docs/archive/review_20261106.md#r55--p2-install-preflight-does-not-validate-the-dependency-closure-of-loaded-libraries)

- [ ] **RV-20261106-56 — Avoid repeated full-store orphan sweeps for already clean free IDs.** **Measured (`20261211-0602-rv56-orphan-sweep-measure`, `tools/measure-orphan-sweep-physical`, 22A9, profiling UF2 `6178d7c6…b7b2`):** a sweep on a clean store costs about 3.7 ms per free package ID (8 free 30.0 ms, 7 free 25–27 ms, 4 free 14.6–16.0 ms, 1 free 5.2 ms, 0 free 38 µs). Sweeps that follow a DELETE and erase its real records take 139–161 ms. A probe LOAD+INSTALL+DELETE cycle takes 1.7–2.2 s at the host, so clean-store sweeps are at most about 3% of it. No optimization is proposed at this cost; a cached cleanliness flag would save at most about 30 ms per manager command. P2; owner: STORE-01 / HOST-01 / PERSIST-03. Measure scan counts/manager latency for 0/1/7 free slots and sparse/dense clean/orphaned stores. Batch or cache only with validated recovery invariants; cover interrupted publication and package-ID reuse. Traversal counts are source-inferred; no flash erase count or speedup is claimed. [R56](docs/archive/review_20261106.md#r56--p2-orphan-cleanup-repeats-full-storage-walks-for-ordinary-free-package-slots)

- [ ] **RV-20261106-57 — Define and validate ECDSA with enabled transient EC private keys.** P2; owner: API-03 / PROFILE-01 / CTX-03. Native signing accepts persistent, clear-on-reset and clear-on-deselect private keys. The host applet suite independently verifies SHA-256 and SHA-384 signatures across the three lifetimes, checks the clearing and survival events, and verifies fresh signatures after reloading the same key. Archived F42D case 178 confirms selected-context clear-on-deselect signing. Physical execution of the full matrix remains open. [R57](docs/archive/review_20261106.md#r57--p2-ecdsa-initialization-rejects-enabled-transient-ec-private-key-types)

- [ ] **RV-20261106-58 — Complete validation of the existing-key KeyPair constructor.** P2; owner: API-03 / PROFILE-01. The native overload supports EC FP, RSA, RSA-CRT and PQC. Pico 2 replay covers JCMathLib EC initialization and RSA/RSA-CRT generation with getter identity and exponent retention. Add focused coverage for mismatched sizes and algorithms, transient private-key lifetimes and construction from already initialized keys. [R58](docs/archive/review_20261106.md#r58--p2-the-keypair-constructor-taking-existing-keys-remains-an-unbound-stub)

- [ ] **RV-20261106-59 — Prevent unreachable foreign-array cycles from becoming permanent GC roots.** P2; owner: PERSIST-01 / CTX-01 / HARD-01. Separate registry edges from reachable roots using a validated cross-heap lifetime strategy. Exercise two/three-heap cycles and diamonds with/without real roots, different collection orders, edge breaking, package deletion and handle reuse. Use production Context enumeration and measure reclaimed/live counts plus bounded repeated-work RAM growth while preserving live foreign references and owner collision isolation. [R59](docs/archive/review_20261106.md#r59--p2-foreign-array-root-routing-can-keep-an-unreachable-cross-heap-cycle-alive)

- [ ] **RV-20261106-60 — Audit acceptance of the corrected positive-depth dup_x implementation.** P1. Owners: HARD-01 / PROFILE-01 / CTX-01. Host unit and VPCD passed
  legal and invalid operands, follow-on APDU recovery, typed reference/int
  cases and cross-AID SIO identity. EE11 passed the 24 legal operands and
  typed cases. Verify physical invalid-operand recovery and cross-AID SIO.
  The related BCV-32 `swap_x` check now validates operand depth before pointer
  arithmetic and passes the host underflow regression. Current-image physical
  evidence remains open. [R60](docs/archive/review_20261106.md#r60--p1-positive-depth-dup_x-duplicates-the-wrong-stack-segment)

- [ ] **RV-20261106-12 — Accept 13-byte no-data case-3 SCP03 commands.** Owner:
  GP-01. The verifier derives its minimum from the short header and C-MAC.
  Host tests cover both Le forms, malformed lengths and bad-MAC termination.
  Independent cryptographic vectors, review and physical evidence remain open.
  [R12](docs/archive/review_20261106.md#r12--p2-scp03-rejects-a-valid-no-data-case-3-protected-command)

- [ ] **RV-20261106-13 — Define and enforce a total VPCD frame deadline.** Owner: EMU-01. Cover slow-drip header/payload and EINTR, not just idle/stopped input; record elapsed upper bounds and successful reconnect. Distinguish intentional inactivity timeout if retained. [R13](docs/archive/review_20261106.md#r13--p2-vpcd-read-timeout-is-an-inactivity-timeout-not-a-frame-deadline)

- [ ] **RV-20261106-14 — Apply execution budgets to the PC interpreter.** Owner: EMU-01 / HARD-01. Use monotonic time and preserve nested deadlines; recover an infinite interpreted call in the same process, restore transactions/callers and accept a subsequent command. Killing a timed-out emulator does not close this. [R14](docs/archive/review_20261106.md#r14--p2-the-pc-interpreter-has-no-equivalent-execution-deadline)

- [ ] **RV-20261106-15 — Finish review-harness validation after the allocation-link fix.** Owner: HARD-01 / PERSIST-01. Standalone allocation linkage is resolved by MIG-20261107-01 (nine assertions pass). Remaining: validate/repair the separate review persistence fixture’s CAP dependencies and reference-slot assumptions, then include applicable targets in routine offline checks. **Retired (`20261210-2020-redteam-builders-fresh`):** that fixture is the archived `artifacts/reviews/review_20261103/run-probes.py --iteration2` runner. Its four cases (object-retarget, object-self-assignment, instance-write-failure, failed-first-persist) are the R22–R24 scenarios, which maintained production-handler regressions in `tools/test-persistent-transaction` now cover (`replacing_first_reference_…`, `clearing_first_reference_…`, `same_value_…_preserve_identity_after_restore`, `first_object_publication_{header,child,root}_failure_…`, `first_object_promotion_abort_…`); that runner is in the security unit tier. The archived runner stays unchanged as historical evidence. [R15](docs/archive/review_20261106.md#r15--p2-allocation-regression-cannot-currently-link)

- [x] **RV-20261106-27 — Preserve reference-array component type namespaces.** P2; owner: CTX-01 / PROFILE-01 / PERSIST-02. Retain the defining CAP or stable resolved component identity through allocation/persistence; exercise imported-library allocation followed by applet stores/casts using deliberately colliding CP indexes, then restore. [R27](docs/archive/review_20261106.md#r27--p2-reference-array-component-types-lose-their-defining-cap-namespace) Fixed by REV6-B11 (Step-Id `20261208-1640-rev6-b11-array-component-package`); the status stays with the reviewer.

- [ ] **RV-20261106-30 — Prevent exception diagnostics from reading arbitrary field kinds as short.** Source fix and static check landed in `20261211-0127-telemetry-field-reads`; the hardware runtime regression below is still open. P2; owner: HARD-01 / PROFILE-01 / CTX-01. Exercise fresh-boot hardware throws of custom exceptions with byte/int/reference/short first fields, exact/superclass catches and a following successful APDU; trace-budget state must not alter behavior. [R30](docs/archive/review_20261106.md#r30--p2-hardware-exception-diagnostics-assume-every-exceptions-first-field-is-a-short)

## Performance

- [x] Windows shared-client `pqcperf` gate (WIN-PQC-CLIENT-20261201) passed
  on `97b0077d`. Progress step `20261205-1104-windows-pqc-performance`
  records 33 measured cases, all 668 APDU replies at `9000`, unchanged DF7E
  counters and matching hashes. The full Windows mixed workload and current
  release acceptance stay under AC-01/02.

- [ ] Before changing dispatch or branch checks, reprofile the XOR control
  and interpreter fetch/decode phases. See the
  [November measurements](docs/archive/jcvm-bytecode-performance-20261122.md)
  and [follow-up](docs/archive/review_VMperf_second_pass_20261122.md).

- [ ] **PERF-20261110-05 — Constant-time heap handle lookup.** P2. Owner: HARD-01.
  An indexed container could save about 16 B per slot relative to the 24 B
  list node per allocated handle. Revisit priority if RAM margin is tight. `Heap::SharedStorage` uses `List` (`std::list`) whose `at()` walks
  from the head on every `getArray`/`getInstance`; `addArray`/`addInstance`
  scan for a free slot. Replace with an indexed container (e.g. `std::vector`
  plus a free-slot list) while preserving handle stability, the 0x3fff limit,
  the shared-storage facade semantics, the GC mark bitmaps, and foreign-reference
  registration. Avoid needless `shared_ptr` copies on hot bytecode paths where
  lifetime allows. Acceptance: heap/GC/RMI unit tests, VPCD suites, and a measured
  array-access microbenchmark at 16, 256, and 4,096 live handles on PC and Pico.

- [ ] **PERF-20261110-06 — Reduce transaction snapshot lookup cost.** P3;
  owner: PERSIST-01. `snapshot_persistent_tag` and
  `preserve_non_atomic_array_byte_in_snapshot` scan all snapshots linearly
  on every persistent write, which is O(n²) per large transaction. Index snapshots by
  tag (hash or sorted) without changing rollback order or capacity
  accounting. Acceptance: transaction probe and commit-capacity tests pass;
  report timing for a transaction touching 256 records.

- [ ] **PERF-20261110-08 — Reduce PC FS write amplification.** P3; owner:
  EMU-01. `FileSystem::edit_at` (`choupi/os/src/fs/mod.rs`) appends a full copy
  of the record for every edit, and `Sector::lock` scans every outstanding
  lock linearly (16-bucket set; FS file set uses 32 buckets). After 02–03
  land, re-measure; only optimize if compaction or lookups still dominate VPCD
  APDU time. Acceptance: native FS bench (patch in the artifact folder above)
  and `fs::` tests pass with before/after numbers.
