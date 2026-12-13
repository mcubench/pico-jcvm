# Project TODO

Updated 2026-12-11. Follow [AGENTS.md](AGENTS.md) and [SPEC.md](SPEC.md).
Use [HANDOFF](.agent/HANDOFF.md) for current session state,
[external requests](.agent/EXT_REQUESTS.md) for outside dependencies, and
[progress.md](progress.md) for evidence. See [November dispositions](.agent/archive/2026-11-26-task-dispositions.md),
[December dispositions](.agent/archive/2026-12-01-task-dispositions.md), and the
[previous backlog index](.agent/archive/2026-11-21-backlog-compaction/README.md)
for historical scope and detailed cases. Unresolved archived cases remain
in scope under their current task owners.

Claim work by its existing task ID. Keep the next action and acceptance gaps
here. Record results in progress, decisions needing an owner in external
requests, and completed scopes in the [December 11 dispositions](.agent/archive/2026-12-11-task-dispositions.md).

## Priorities

Check the [handoff](.agent/HANDOFF.md) before picking work. Prioritize invariant defects, then
release blockers and acceptance follow-ups. Batch physical checks on one
normal image where practical. Measure before optimizing.

- **P0.** [HOST-01](#host-01) Windows RSA-CRT reply and batched release-candidate checks
  for [CAPIN-04](#capin-04), RV-01 caller-state recovery and RV-60
  invalid-operand recovery and cross-AID SIO.
  See [review acceptance](#open-review-acceptance) for the open cases.
  **In progress (Codex, 2026-12-11) for the release-candidate batch.** Prepare
  the normal empty-card candidate and verify the frame limit and authorized
  cross-AID SIO controls. The Windows reply remains an external dependency.
- **P1.** Fix the open firmware findings from the [daily reviews](#daily-review-follow-ups).
- **P1.** Close the remaining [December 6 review](#review-2026-12-06-fixes) evidence and implementation gaps.
- **P1.** Persistence semantics (RV-05, RV-45, RV-47, RV-49/50), interpreter
  memory safety (RV-02/03/30, CAPIN-09/10), CAP linkage (CAPIN-01/05/06/11,
  RV-27/55) and API contracts (RV-08/12/37/39–42/48/57). See the task entries
  and [review acceptance](#open-review-acceptance). Continue the ECTester
  classification under [PROFILE-01](#profile-01).
- **P2.** Native Java API conversion and support parity, physical power-loss
  tests, firewall and resource acceptance, parser fuzzing, and
  [security validation](#sec-val). Run [AC-01](#ac-01) and [AC-02](#ac-02)
  after the relevant work on the candidate.
- **P3.** Use the RV-16 measurements before CAPIN-08 caching, then assess the remaining RV-17/46 cases and
  [performance](#performance). Document the Signature limit (RV-18) before
  implementation. Emulator-only work is RV-13/14/15. Review documentation for
  profile claims (RV-21) per candidate.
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

- [x] Validate frame-owned running-package state across nested calls, exceptions, SIO and returning to the caller. Frame storage is implemented.
  Independent review completed (`20261213-1134-capin03-close`). No production
  defect found; the lightweight test filesystem stub now supplies the read API
  needed by current JC array recovery. Native, same-CAP and cross-AID controls
  pass on merged source, and the existing exact-image physical evidence stands.
  Validated (`20261213-0829-capin03-package-state`): native pop/unwind restores
  caller package IDs, failed method entry preserves the caller, and 32 stack
  checks pass. Same-CAP returns and cross-AID exception/context restoration
  pass on VPCD and normal 07E7 with cleanup. Awaiting independent review.

### CAPIN-04

- [ ] EE11 verified the 64/65-frame boundary and same-session recovery. The current normal image on 22A9 repeats it in `tools/test-jcsystem-transaction-physical` (`20261211-0422-capin04-frame-limit-physical`). Injected method-entry allocation failure through the full APDU path passed on the PC emulator (RV-20261106-43, `tools/test-frame-alloc-injection-vpcd`); the hook exists only in diagnostic PC builds.
  Validated (`20261213-0909-capin04-frame-caller-physical`): normal 07E7 UF2
  c08437f5 passes 64/65-frame rejection and retry plus nested caller locals/root
  checks before and after overflow, with exact-image identity and cleanup.
- [ ] RES-03 stack guards now cap saved return-address storage across each
  VM stack and reject empty-frame access. The host regression passes five
  checks, including reuse and unwind. The offline recheck is recorded in
  progress.md. Hardware scope (`20261212-0952-res03-hardware-scope`): the saved-return-address
  cap serves only `jsr`, which LOAD and INSTALL reject (CAPIN-10), so uploaded
  code cannot reach it on hardware and it stays host-only. The reachable
  64/65-frame boundary passed on 07E7 normal `9fa53056`
  (`artifacts/logs/jcsystem-transaction-physical-20261212T084223Z.log`).

### CAPIN-05

- [x] Reconcile the older unrelated-receiver regression with current LOAD rejection. Establish whether separate runtime receiver coverage is still required. Reconciled (`20261212-0945-capin05-receiver-reconcile`): LOAD does not reject receiver mismatches, so runtime coverage is required. The receiver fixtures pass on a telemetry PC build, and their oracle now names that prerequisite. The seven receiver CAPs also fail SELECT with 6F00 and recover on 07E7 (`20261212-0949-capin05-receiver-physical`). Independent review closed (`20261213-1308-capin05-close`): runtime guards and fixture oracles have no scoped must-fix defect; the physical wrapper now propagates generator failure, requires exact case counts, treats registry matcher errors as failure and proves final package absence. The harness-only changes have host red/green evidence; no new physical run is claimed.

### CAPIN-06

- [x] Independently review admission and runtime dispatch coverage. Retain the identity and scope of the ECTester evidence and resolve its fixture pin before treating it as release evidence. Closed (`20261213-1321-capin06-close`): receiver/nargs, opcode-specific StaticMethodref admission and bounded telemetry checks pass independent review. The unchanged ECTester 0.3.2 CAP and Reader 0.3.3 JAR are hash-pinned, and the runner builds its exact-reader launcher from repository source. Existing normal ARM evidence retains its original scope; the archived 12-suite development-store campaign is not standalone empty-card release acceptance.

### CAPIN-07

[Scoped completion evidence](.agent/archive/2026-12-11-task-dispositions.md#capin-07).

### CAPIN-08

- [ ] Validate branches and handlers at LOAD. Measure branch-boundary rescans (RV-20261106-16) before adding a cache. Rescans measured (`20261211-0058-branch-rescan-measure`). Handler targets in another method body are now a LOAD-rejection regression (`20261211-0101-handler-target-other-method`); handlers of unreferenced bodies are still skipped, and catch_type CP indexes are checked at LOAD since `20261211-0124-catch-type-load-check`.

### CAPIN-09

[Scoped completion evidence](.agent/archive/2026-12-11-task-dispositions.md#capin-09).

### CAPIN-10

- [ ] Verify compatibility and policy behavior for pre-policy installed applets on restore. LOAD and INSTALL reject uploaded `jsr`/`ret`. The pinned JC305 deployment check verifies that none of its 978 Descriptor-bounded method bodies uses either opcode.

### CAPIN-11

[Scoped completion evidence](.agent/archive/2026-12-11-task-dispositions.md#capin-11).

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
  Validated (`20261213-0915-capin12-offline-parser`): 4,225 parser checks over
  100,000 fuzz inputs and 48 corpus files, plus 75 Export/CP, 27 PC, 12 method-body
  and 20 truncated class/interface checks pass under the configured sanitizers.
  The packed-read audit found order/version-dependent Descriptor `this_class_ref`
  admission; final Class record-start validation now rejects it for CAP 2.1–2.3.
  Reordered/versioned red/green regressions and 4,231 parser checks pass
  (`20261213-1018-capin12-descriptor-classrefs`). CAPIN-01-owned physical
  malformed LOAD and independent review stay open.

### RV-20261103-28

- [x] Finish malformed-bytecode and field-kind acceptance. Keep direct native opcode execution forbidden for uploaded CAPs. Umbrella review closed (`20261213-1330-rv28-close`): current native-opcode, parser/fuzz, method/branch bounds and runtime field-kind suites pass, with controlled physical malformed-CAP and exception-field evidence retained. The trust model now distinguishes Descriptor-present declared-type checks from Descriptor-free limits. Residual exact method-start/legacy-restore work belongs to CAPIN-01, untaken branch/handler admission to CAPIN-08, and remaining fuzz/caller-state/private-operation work to HARD-01; no unowned RV-28-only case remains.

### HARD-01

- [ ] Finish WP9 parser/linkage fuzzing, malformed-input recovery on ARM, interruption checks and private-operation hardening. See the review follow-ups below.

## Storage and resource acceptance

### RESOURCE-01

- [ ] Carry forward interrupted-reclamation recovery under PERSIST-03 and remaining mixed-owner/root safety under PERSIST-01. MEM-01 T8 supplies the completed Linux physical option 1/2 long-run gate.

### RESOURCE-02

- [ ] **In progress (Codex, 2026-12-12).** Reconcile the C1–C5 scoped reuse/replacement and inventory acceptance with T8. Reuse T8 for the long campaign; capture any missing per-case physical evidence, including retained handles and flash deltas. T8 supplies long-run headroom and reclamation evidence. On EE11, the four 64-iteration probes preserved the exact tag-and-length inventory across cold restore (`20261212-2001-resource02`). VPCD retained-handle counts were flat. Diagnostic EE11 profiles recorded zero sync and journal bytes in each 64-iteration repeat, and stable alias counts of five arrays and one instance (`20261212-2007-resource02-metrics`). AES and RSA handle counts remain unverified because the diagnostic heap walk did not complete. Normal EE11 passed the C5 abort/restore and distinct index 0/256 restart checks (`20261212-2023-resource02-c5-results`).

### STORE-01

- [x] Verify physical package DELETE compaction over repeated API sweeps. On 22A9, two pinned JCAlgTest BASIC sweeps returned 97,378 B after each DELETE against a 97,329 B baseline. Each inventory retained all 58 baseline records and reclaimed 366 records from the loaded snapshot. The registry and retained control field passed each check, and final cleanup restored the starting registry. See `20261212-2027-store01-full-inventory` and `tools/test-delete-compaction-physical --full --inventory`.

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

### Carried-forward physical cases

| Task IDs | Remaining work |
| --- | --- |
| RV-20261106-09 / RV-20261106-10 | Done on ARM (`20261212-1229-rv09-rv10-cipher-physical`): `tools/test-cipher-lifecycle-pcsc` now sends the cipher-workspace vectors, including INS 15 (aligned update then empty final) and INS 16 (method-2 marker bounds, `ILLEGAL_USE`, valid reinit control). 43/0 on 07E7. |
| RV-20261106-22 / RV-20261106-23 / RV-20261106-24 | PERSIST-02/03. Verify durable ordinary-object identity across first-reference replacement, same-object reassignment without a self-alias, and a consistent retry after initial publication fails. Check post-restart identity and inventory with the normal candidate, and record any injected diagnostic evidence separately. |
| RV-20261106-26 | PERSIST-02 / API-03. Verify persistent boolean element reads before and after a cold restart. Firmware-restart part done (`20261212-1228-rv26-persistent-boolean-physical`, `tools/test-persistent-boolean-physical`, 07E7); actual power removal remains. |
| RV-20261106-52 / RV-20261106-53 / RV-20261106-54 | API-03 / CTX-03. Verify deselect-transient creation in selected and non-selected contexts, cross-AID activity queries, and exact transient allocation-limit reasons. On 07E7 (`20261212-1252-rv52-54-physical`): selected-context and select-callback creation (JCSystem cases 28/94) and transient exhaustion with `NO_TRANSIENT_SPACE`, reclaimed by `requestObjectDeletion` (execution-budget INS 0A/0B). Non-selected (SIO service) refusal and cross-AID `isAppletActive` from a client and its same-package sibling (`20261212-1254-rv52-53-sio-physical`, `tools/test-sio-activity-physical`) also pass on 07E7. All three now have physical evidence; awaiting review. |
| RV-20261106-25 | CTX-02 / FLT-02. Fixed (`20261212-1241-rv25-sensitive-result-fix`): IMPDEP1 resets SensitiveResult before dispatching a producer native, so a failed argument conversion leaves it unassigned. Regression is execution-budget fixture INS 06, passing on VPCD and on 07E7. December 13 finding 4 implementation validated (`20261213-1235-kem-sensitive-result`): both KEM native names are producers, covering all four encapsulate and two decapsulate overloads. The first null-conversion check was red before; all six pass after the change on VPCD and normal 07E7 UF2 `140facf4…1150`; all 1,017 physical PQC vectors and cleanup passed. Status is for the reviewer. |

[Original review and case definitions](docs/archive/review_20261106.md) ·
[Implementation evidence](progress.md)

## API, firewall and card management

### API-01

- [ ] Finish current-image physical Security/Crypto sweeps with the supplied API client/CAPs. Classify cumulative memory pressure separately from unsupported setup dependencies.

### API-03

- [ ] JavacardxSec current-image evidence. The pinned 3.0.5 runner resolves all
  inputs. Check the physical CSV with `python3 tools/check-javacardxsec-results.py
  --physical CSV` after shared PC/SC is released (`20261213-0803-javacardxsec-oracle`).
- [ ] Finish the remaining physical deploy coverage and JavacardxSec retest. Maintain area/profile results and use the pinned current JCAlgTest CAP/client. Reuse T8 for completed static performance campaign evidence and investigate only outstanding unexpected results.
- [x] Retest the unchanged API 3.0.5 Service CAP on the normal native BasicService image. All 124 calls passed on EE11, and cleanup restored the exact starting registry (`20261212-2025-api03-service-results`).
- [x] Repair exact-reader selection in the API deploy wrapper. An absent reader is refused before deployment, and the normal EE11 exact-reader Service check passed 124 calls with cleanup (`20261212-2032-api03-reader-results`).
- [x] Run the pinned API 3.0.5 Core, Multi and Ext deploy scenarios on the normal ARM image. EE11 passed 277 calls and reported 14 documented unsupported cases. All three packages deployed and were removed, restoring the starting registry (`20261213-0702-api03-core-results`).
- [x] Check the pinned optional Javacardx, JavacardxExt and JavacardxInt deploy outcomes. On normal EE11, each CAP loaded, INSTALL returned the expected `6A88`, and rollback restored the starting registry (`20261213-0710-api03-optional-results`).
- [x] Run physical `ALG_SUPPORT_EXTENDED` with the pinned jc305 CAP/client. On normal EE11, all 8,626 row identities matched the reference and all 259 declared capabilities matched. The three `Cipher.getInstance` AES-CTR, AES-CBC and DES-CBC `PAD_NOPAD` rows returned yes. Cleanup restored the starting registry (`20261213-0733-api03-extended-results`).
- [x] Rerun jc305 `ALG_SUPPORT_EXTENDED` with the new reference and current
  image/manifest. The saved 2026-12-01 VPCD report matches all 8,626 row
  identities. After resolving the report naming discrepancies, it still has
  110 error statuses and 33 missing declared identities. Its plain VPCD log
  records 110 out-of-flash events. Use the RP2350 overlay with object deletion
  for the rerun. A replay through APDU 538 recovered the first resource failure
  and confirmed that the 15 PQCKeyFactory/KEM `6A86` responses persist with
  storage headroom. Resolve the baseline/preview evidence boundary for the
  full support comparison. See `20261203-1330-jcalgtest-overlay-prefix` in
  [progress.md](progress.md).
  **Rerun 2026-12-12 (`20261212-1306-jcalgtest-extended-overlay`), overlay with object deletion, current source:**
  8,626 rows match; 15 error statuses (12 PQCKeyFactory and 3 KEM `6A86`,
  down from 110) and no out-of-flash events (storage peak 15%). Declared
  support: 11 missing, 10 unexpected. Reconciled in `20261212-1326-jcalgtest-declared-support`: the
  manifest now uses the pinned client's PQC row names and drops rows the
  client never prints (AES-512, CCM/GCM through the 3-argument factory); the
  comparator maps the 4-argument HMAC rows. The emulator's ALG_TRNG row is
  hardware-only. The jc305 comparison skips PQCKeyFactory and KEM, which the
  1.8.5 CAP does not test (`6A86`); the jc32 variant checks them. The same
  report now passes: 257/257 declared rows, no errors.
- [x] Complete physical evidence for the parameterized Cipher factories.
  The comparator now preserves their declared identities. Fresh overlay
  probes passed for the CFB/XTS parameterized factories and the CCM/GCM
  AEADCipher factories. The pinned extended client omits the CCM/GCM
  parameterized Cipher rows. See `20261203-1333-jcalgtest-cipher-factory-rows`
  in [progress.md](progress.md).
  Physical (`20261212-1305-cipher-factories-physical`): `tools/test-cipher-factories-physical` sends the same
  four probes with the pinned 1.8.5 CAP; CFB, XTS, CCM and GCM report support
  with 9000 on 07E7. The client's missing CCM/GCM extended rows stay a client
  limitation.

### HMAC-01

- [x] Finish any outstanding HMAC lifecycle, vector and extended support coverage. The 18 previously failing HMAC key/AES MAC measurements passed on F42D (`4d0681aa`). The 18 HMAC KAT vectors (six digests; one-shot, split update and 64-byte block key with getKey/clearKey) now pass on 07E7 too (`20261212-1305-hmac-kat-physical`, `tools/test-hmac-physical`). The six HMAC rows of both Signature sections report support in the 2026-12-12 extended rerun (`20261212-1326-jcalgtest-declared-support`).

### PROFILE-01

- [x] APDUException, ISOException and SystemException constructors use native
  dispatch (`20261213-0828-framework-exception-constructors`).
  CardRuntimeException construction and getReason use native dispatch.
  The RMI fixture also checks the inherited APDUException reason
  (`20261213-0825-cardruntimeexception-native`).
  Both UserException constructors use native dispatch with the existing
  zero and supplied reasons (`20261213-0823-userexception-constructors`).
- [ ] Preserve CardException reason writes across transaction abort. The
  existing setter rolls back 1234 to FEDC in the RMI abort probe. Correct
  the write semantics during migration and verify normal hardware and
  profiling flash traffic (`20261213-0822-cardexception-abort-oracle`).
  CardException construction also uses native dispatch. The RMI fixture
  checks its inherited reason in UserException (`20261213-0819-cardexception-constructor`).
  CardException.getReason uses native dispatch with the existing checked
  framework receiver lookup (`20261213-0817-cardexception-getter`).
  The CardException baseline checks a negative constructor reason, a positive
  replacement reason and the encoded remote response before native migration
  (`20261213-0815-cardexception-reason-baseline`).
- [ ] Finish native API migration. The inventory now checks that the generated
  ROM filesystem matches its linked ARM payload. There are 338 remaining
  concrete Java signatures in the checked image (`20261213-0813-linked-rom-inventory`).
- [ ] Remove the remaining built-in Java method bodies under INV-03 while preserving CAP linkage and installed object layouts. The 2026-12-04 normal ARM max_crypto inventory found 388 concrete Java signatures outside native dispatch after converting `Util.makeShort` and `Util.getShort`. See `20261204-1734-native-util-short` in [progress.md](progress.md). Convert API behavior to C++ and verify the linked firmware ROM has no executable Java API bodies. The two `java.lang.Object` methods are native (`20261212-1450-native-object`). The four Applet selection methods are also native (`20261212-1503-native-applet-selection`). The five framework no-op constructors are native (`20261212-1514-native-framework-constructors`). Twelve standard exception constructors are native (`20261212-1524-native-standard-exceptions`). BasicService default hooks are native (`20261212-1529-native-basic-service`). Its CLA and INS accessors are native (`20261212-1540-native-basic-service-headers`). The processing-state query is native (`20261212-1545-native-basic-service-state`). The P1 and P2 accessors are native (`20261212-1603-native-basic-service-parameters`). The output-length accessors and status-word getter are native (`20261212-1918-native-basic-service-response-finish`); `setStatusWord` remains with the shared `Util.setShort` migration.
  `BasicService.setProcessed` is native and passed the normal-image Service checks (`20261212-2037-basic-service-processed-results`).
  `BasicService.receiveInData` is native and passed the normal-image Service checks (`20261213-0700-basic-service-receive-results`).
  The empty BCDUtil and ParityBit constructors use native dispatch (`20261213-0753-native-math-constructors`).
  The empty Memory, StringUtil, ArrayLogic, BERTag and BERTLV constructors
  also use native dispatch (`20261213-0756-native-utility-constructors`).
  The four empty concrete BER constructors use native dispatch
  (`20261213-0757-native-ber-constructors`).
  BCDUtil and BigNumber maximum-byte queries use native dispatch and share
  the existing eight-byte limit (`20261213-0759-native-math-limits`).
  The refreshed normal max_crypto generator inventory counts 350 concrete
  Java signatures and 316 native dispatch signatures, including internal
  packages. Rerun with `python3 tools/rom-api-inventory.py` after the ARM build.
  December 13 finding 7 resolved by verifying the Java Card 3.0.5 contract.
  The setter may run before outgoing processing. The RMI fixture checks
  that its incoming call writes the length (`20261213-0750-basic-service-contract`).
- [ ] **INSTALL-6A80-20261212 — Explain intermittent INSTALL 6A80 cured only by restart.** P2.
  **Fixed, awaiting independent review (`20261212-1218-install-6a80-fix`):** the persistent-write
  snapshot vector kept its ~37 KB capacity after the install transaction;
  clearing now releases it, and `tools/test-install-after-large-package-physical` passes.
  Twice on 07E7 (normal `9fa53056`), INSTALL of the JCSystem probe CAP
  returned 6A80 (about 255 ms) after JCAlgTest-sized install/DELETE cycles in
  the same boot. Card reset did not clear it; a firmware restart did. It is
  not RAM exhaustion: free transient RAM stayed at about 118 KB. Replays of
  the suspected sequences did not reproduce it (`20261212-1157-correct-failed-select-memory`). The earlier "28 KB
  leak" (`20261212-1008-failed-select-memory-leak`) was a one-time retention by
  the first large package per boot, and repeated cycles are flat
  (`tools/test-failed-select-memory-physical` passes).
  Reproduced (`20261212-1204-install-6a80-repro`): `tools/test-install-after-large-package-physical`
  restarts the firmware, runs the JCSystem suite, installs and deletes
  JCAlgTest (the first large package of the boot), and then the probe INSTALL
  fails with 6A80. LOAD alone retains nothing; the 28 KB comes from INSTALL
  (the JCAlgTest constructor). Diagnosed (`20261212-1210-install-6a80-diagnosis`): in that state, the probe
  INSTALL without its `new byte[32767]` (install parameter `7F`) succeeds and
  the default INSTALL fails. `Heap::addArray` builds the whole array body in
  RAM, so a ~32 KB contiguous block is needed, and the heap is fragmented
  although ~118 KB is free. Next: identify the 28 KB block that JCAlgTest's
  INSTALL leaves for the boot (needs ARM instrumentation: valgrind cannot run
  the ptrace-based PC emulator), or avoid one contiguous RAM body for large
  persistent arrays.
- [ ] Confirm the native APDU API with unchanged applets on physical ARM.
  The generated ROM binds all 24 public APDU methods to C++. Host checks
  cover illegal transitions, short and extended metadata, Le, chaining,
  retry after a rejected send, and APDU object and buffer identity. The
  context test preserves the receiver's buffer across a context switch.
  Exercise APDU access across a full SIO call on the physical candidate.
  Physical (`20261212-1008-failed-select-memory-leak`): the APDU cases for getCurrentAPDU, getCurrentAPDUBuffer,
  waitExtension and receiveBytes pass on 07E7 in `tools/test-jcsystem-transaction-physical`.
- [x] Confirm the native `JCSystem` API on physical ARM. The generated ROM
  binds all 23 public method signatures to C++. VPCD covers memory queries,
  transient clearing, global-array storage restrictions, applet identity,
  deletion requests and cross-applet SIO lookup with `SensitiveResult`.
  Physical (`20261212-1008-failed-select-memory-leak`): 21 single-APDU JCSystem cases (memory type, transient
  events, global arrays, integrity-sensitive arrays, lookupAID, isAppletActive,
  isTransient, register, shareable lookup) pass on 07E7; ARM enables object
  deletion, so case 34 expects success. SIO lookup and `SensitiveResult` across
  SIO now pass on 07E7 too (`20261212-1256-jcsystem-aid-physical-close`: `tools/test-sio-cross-aid-physical`
  `cross_aid_shareable` and `JCSystemSensitiveResults`; cases 28/94 and
  `tools/test-sio-activity-physical`).
- [x] Confirm the native `AID` API on physical ARM. The generated ROM binds
  the constructor and all six methods to C++. The unchanged jc305 Core CAP
  covers 5- and 16-byte creation, full copies and both partial-copy forms.
  VPCD also covers null arrays, full and prefix matches, RID equality and
  boolean `SensitiveResult` across SIO.
  Physical (`20261212-1008-failed-select-memory-leak`): case 75 (equals with null, full and partial matches)
  passes on 07E7. RID equality (including `null`), partial and full equality
  with boolean `SensitiveResult` across SIO also pass on 07E7 (`20261212-1256-jcsystem-aid-physical-close`:
  `AIDSensitiveResults` in `tools/test-sio-cross-aid-physical`).

- [ ] Audit advertised API capabilities against actual behavior and tests. Finish physical KATs for newly enabled crypto. See progress for committed implementations and [external requests](.agent/EXT_REQUESTS.md) for XDH ABI inputs.
- [x] Complete jc305 acceptance evidence for RSA and RSA-CRT 3072 key-pair generation (INV-08). Rerun basic support with the pinned 1.8.6-20261201-1155 client on the same normal release image and identified token. Keep the old client's raw 248/250 result with its original identity. See `20261201-0808-jc305-rsa-support-query` in [progress.md](progress.md). Done (`20261212-1331-jc305-rsa3072-basic`): on 07E7 (normal `fd46fb3b…`) with the unchanged 1.8.5 jc305 CAP and the pinned 1.8.6 client, the client sends `0C 00` and `ALG_RSA`/`ALG_RSA_CRT LENGTH_RSA_3072` report yes (26.9 s and 64.6 s). Every declared row the run covers is supported (including ALG_TRNG) and none is unexpected, except the KEM rows the 1.8.5 CAP does not test (`6A86`).
- [x] Classify the archived ECTester campaign under PROFILE-01. The 413
  groups include 309 successes, 78 client-reported unsupported cases,
  25 failures on other unsupported domains, and one P-224 compression
  group. See `20261212-1440-ectester-classification`. PROFILE-02 remains
  deferred. CAPIN-06 retains the fixture pin and release-candidate evidence.

- [x] Finish ML-DSA physical validation on 07E7/F42D (`20261212-1345-pqc-physical-07e7`: `tools/test-pqc-pcsc`
  999/0 on 07E7 `fd46fb3b…` and on F42D `bb16dc1f…`). DHKEM and named-parameter
  XDH remain unavailable. For XDH, SDK exports supply the ABI and the reference
  CAP and expected outputs remain outstanding (CRYPTO-XDH-ABI-20261121).

### CTX-01

- [ ] Support crypto factory `externalAccess=true` for calls from a foreign applet context through authorized Shareable interfaces. Verify access, ownership, deselect/reset lifetime and isolation before advertising support (INV-19).
  Validated (`20261213-0900-ctx01-external-access`): ordinary digest,
  initialized digest, checksum, both Cipher overloads, ordinary/legacy/ML-DSA
  Signature and KeyAgreement factories accept true mode through authorized SIO.
  Retained owner state passes deselect and reset lifetime checks on VPCD and
  normal 07E7; full cross-AID isolation controls pass. Awaiting independent review.
- [ ] Finish firewall/SIO/proxy acceptance across foreign-value consumers, GC/reset/DELETE roots, stale owners and physical same-CAP/multipackage lifecycle. Include unchanged upstream Multi CAP coverage where available.
  Validated (`20261213-0921-ctx01-upstream-multi`): unchanged upstream Multi
  VPCD passes 48/48. Normal 07E7 c08437f5 passes duplicate/fresh INSTALL,
  registry and all three module/instance SELECT controls with cleanup.
  Cold-GC and remaining stale-root/physical-reset acceptance stay with their owners.

### CTX-02

- [x] Broaden physical SensitiveResult/SIO validation beyond JCSystem to AID, atomic Util and reset. Cover JNI conversion invalidation (RV-20261106-25). Done on 07E7, normal `fd46fb3b` (`20261212-1242-sensitive-result-physical`): committed `tools/test-sio-cross-aid-physical` asserts JCSystem, AID, atomic Util and reset results (`SIO_PHYSICAL:PASS`); RV-25 runs in `tools/test-persistent-boolean-physical` (`47417356`).

### CTX-03

- [ ] Finish same-CAP firewall-context and per-instance ownership acceptance across GC, reset, full-registry restore and persistence. Verify sibling CLEAR_ON_DESELECT allocation through SIO and separate-CAP rejection.
  Validated (`20261213-0833-ctx03-same-cap-acceptance`): same-CAP SIO identity,
  owner reuse, static/full-registry restore, transient deselect/reset and
  delete/reinstall controls pass on VPCD and normal 07E7. Separate-CAP
  CLEAR_ON_DESELECT refusal passes for both client siblings. Awaiting
  independent review.

### GP-01

- [ ] CAP-REINSTALL-01/02/03: finish physical stale-route, late DELETE failure and changed-version replacement checks. Verify fresh lookup and failed/successful APDUs around reinstall and cold boot. Physical (`20261212-1224-cap-upgrade-physical`): `tools/test-cap-upgrade-physical` passes 8/8 on 07E7, covering stale routes (6A82) after instance and package DELETE, the duplicate-LOAD refusal, longer V2 and shorter V1 replacement with fresh state, and state after firmware restarts. Open: late DELETE failure (needs fault injection, absent from normal images) and actual power removal.
- [x] Verify Windows GP DELETE after the symmetric workload on the exact normal empty-card ARM `683cb68b` image. On 4CDA, GPPro uninstall took 4.061 s against the 10 s limit, the DELETE APDU returned `9000` in 1.186 s, the registry returned to ISD-only, and DF7E counters were unchanged (`20261212-1827-windows-focused-delete`).
- [x] Verify three Windows cold reconnects on normal ARM `683cb68b`. Device arrival to successful ISD SELECT took 311.6, 254.9 and 245.9 ms (`20261212-1902-windows-additional-results`).
- [x] Verify Windows DELETE after the full mixed campaign on normal ARM `683cb68b`. GPPro uninstall took 4.561 s against the 10 s limit, the DELETE APDU returned `9000` in 1.717 s, and the registry returned to ISD-only with unchanged DF7E counters (`20261213-0708-windows-campaign-close`).
- [ ] Finish physical GET DATA BER-TLV/value response coverage and cold-power registry checks. Preserve pagination and exact AID/continuation assertions. Progress (`20261212-1220-get-data-registry-physical`): `tools/probe-gp-get-data READER [AID...]` now parses the 2F00 list as 61{4F} BER-TLV and compares it with the installed instances, so it runs on non-empty tokens; 07E7 passes before and after a firmware restart (not USB power removal). Continuation (`20261212-1223-get-data-pagination-physical`): `tools/test-gp-get-data-pagination-physical` builds a 307-byte 2F00 list; open, ISO and SCP03 forms return it exactly over 61xx with `00C0` (MACed `84C0` inside the session). Observation: the JDK's automatic GET RESPONSE reuses CLA 80 (`80C0`), which the card answers with 6999 and drops the pending data, so javax.smartcardio clients must continue with `00C0`. Open: actual USB power removal.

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
  Offline evidence (`20261213-1112-nvm-scp03-charge-cuts`): 257 cuts through
  real `externalAuthenticate` preserve an old/new durable charge, refuse the
  attempt without an active session, and retry after recovery. The composed
  OwnerPIN durable-write/native-comparison model passed 771 cuts
  (`20261213-1152-nvm-ownerpin-charge-cuts`). Full Java-caller cuts and physical
  power removal remain open.
- [ ] **ONCARD-BCV (future project, user decision 2026-11-30).** Plan the
  on-card verifier for uploaded CAPs (INV-18 and inventory G8). Assess LOAD
  type/stack verification versus targeted structural checks, device RAM/time,
  and compatibility with the 52 CAP fixtures. Descriptor validation alone
  leaves the untrusted-Descriptor gap open.
- [ ] **CIPHER-PERSISTED-REINSTALL (note).** Cipher objects persisted
  before the CIPHER-CLEARKEY ROM field-index change need an applet
  reinstall. Optional coverage gaps (RSA private/CRT, AES-CMAC, DES MAC,
  CCM, XTS) are tracked under CRY-07/09.

### Security work packages

These entries describe work and evidence scope. Use the requirements tracker
for formal applicability and judgments.

- [ ] **SP-ADMISSION-MAP · BCV / CAP-32 / FW-25 / MECH-02.** Complete Tier T
  evidence for the [admission map](docs/security/admission-map.md)
  (`20261210-2209-admission-map`). Route verifier design through ONCARD-BCV.
- [ ] **SP-REGRESSION-PROMOTION · TOOL-01/02.** The named A1, B9, H07,
  import-cycle and CAP/Descriptor/GP matrices are in the VPCD tier.
  Verify remaining current normal ARM comparisons and maintain positive
  controls, case scope and legacy-state prerequisites.
- [ ] **SP-RUNNER-AUTOMATION · blocked.** Fresh checkout cannot fetch three
  pinned submodules. Offline preflight passed (`20261211-1410-unit-bootstrap-evidence`).
  Once pins are reachable under RENAME-01, verify a clean checkout and
  automate the offline unit tier. Document manual cases and preserve shared
  PC/SC and build isolation.
- [ ] **SP-SANITIZER-COVERAGE · INV-22.** Bounded offline parser coverage
  landed in `3299055b`. Extend remaining SCP03, interpreter and native
  coverage using the existing inventory and maintained runners. Record
  corpus identity, controlled returns, follow-up service and sanitizer
  scope. Track release fuzz budgets under SP-RELEASE-EVIDENCE.
- [ ] **SP-NVM-RECOVERY-MODEL · TX-11 / SEC_INV_010/022.** Host snapshot
  repair interruption is covered (`804ff26a`); 517 paired journal
  append/replay cuts passed with read-only recovery and usable retry
  (`20261213-0941-nvm-paired-journal-cuts`). The native applet scalar/array
  begin/commit path also passed 257 commit cuts with old-state retry
  (`20261213-1042-nvm-applet-transaction-cuts`). Non-atomic array ranges passed
  257 cuts with valid old/new/mixed-element acceptance and full retry; no mixed
  array occurred (`20261213-1052-nvm-nonatomic-array-cuts`). Real SCP03 charge
  cuts passed 257 cases (`20261213-1112-nvm-scp03-charge-cuts`), and the composed
  OwnerPIN durable-write/native-comparison sequence passed 771 cases with an
  explicit charge-before-comparison reset (`20261213-1152-nvm-ownerpin-charge-cuts`).
  Extend the
  [recovery matrix](docs/security/nvm-recovery-model.md) for paired journal
  cuts, applet commit and allocation, non-atomic operations, PIN charging
  and secure-channel ordering. Coordinate INSTALL with DR-09-INSTALL and
  PUT KEY with REV6-B7.
- [ ] **SP-PIN-RESTORE-FAILURE · SEC-INTEGRATION-GP03 / SEC_INV_015/022.**
  Scoped native restore-failure handling has host red/green evidence
  (`20261210-2237-ownerpin-restore-failure`). Verify residual retry
  durability and classic-versus-native scope. The fault hook is PC-only.
  Offline evidence (`20261213-1152-nvm-ownerpin-charge-cuts`): 771 composed
  durable-write/native-comparison cuts preserve charging and validation order,
  including reset after charge and before comparison, with complete retries.
  The composed test does not link the Java `check()` caller; that full-caller
  cut run and physical power removal remain open.
- [ ] **SP-LEGACY-RECOVERY · CAPIN-01 / REV6-N2 / REV6-D14.** Archived
  registry pairs and three-package cleanup passed
  (`20261211-1415-legacy-recovery-inventory`). H04 needs a
  provenance-verified installed state reproducing its admission path.
  Keep typed-array provenance under DR-09-ARRAY-LEGACY.
- [ ] **SP-ENTROPY-INVENTORY · CLIB-02 / CRY-05 / PRV-01.** The
  [inventory and routing proposal](docs/security/entropy-inventory.md)
  awaits the owner decision in external requests. Verify scoped source
  and failure-path evidence against the current profile.
- [ ] **SP-GP-PROVISION · GP-01/02 / PRV-01.** **In progress (Codex,
  2026-12-11).** Identify the exact release image and audit linked
  provisioning inputs. On a coordinated empty card, verify factory
  authentication, key replacement across restart and refusal of the old
  credential. Interrupted replacement follows REV6-B7.
- [ ] **SP-RELEASE-EVIDENCE · SEC-VAL / v3 §25.** The
  [checklist](docs/security/release-evidence.md) was refreshed in
  `20261211-1424-release-evidence-refresh`. Fill exact-image evidence
  under AC-02, including independent static/scanner coverage, fuzz budgets,
  tear totals, permitted faults, timing and leakage. User policy values
  remain in external requests.
- [ ] **SP-REVIEWER-REGRESSIONS · validation Step 17.** **In progress
  (Codex, 2026-12-11).** Confirm owner-designated storage and independent
  execution for [held-out cases](docs/security/held-out-regressions.md).
  Preserve separate implementation, execution and verdict ownership.
- [ ] **SP-PHYSICAL-TEAR · PERSIST-01/02/03 / DR-09-INSTALL.** Await a
  controlled power-cut rig, identified token, host access and agreed
  restoration state. Use SP-NVM-RECOVERY-MODEL for bounded offline evidence.
- [ ] **SP-CONTAINMENT · HW-04/06 / SEC_INV_014.** Document independent
  stack/heap protection and shared dependencies before an implementation
  decision. Preserve the [containment assessment](docs/security/containment.md)
  and seek user approval for a scope or platform-security change.
- [ ] **SP-SECURITY-POLICY.** Keep open owner decisions with the
  [policy notes](docs/security/security-policy-notes.md) and external
  requests. Keep existing provisioning lock policy and the approved
  algorithm-disable plus FAULT boot policy. Product or assurance scope
  changes require the user.

## Host and integration

- [x] **RV-20261106-20.** The README now identifies the full ARM VM cycle, required runtime markers, and smoke aliases. Confirmed against wrapper help and EE11 normal max_crypto cycle evidence (`20261213-0703-rv20-cycle-results`).

### RENAME-01

- [ ] Complete the [owner-side cutover](.agent/EXT_REQUESTS.md#pico-jcvm-cutover-20261130--github-and-workspace-rename).

### BOOTSEL-01

- [x] Verify chip-pinned software BOOTSEL entry at idle and under load. On 22A9, the flash wrapper resolved the selected USB path to CDC interface 0, recovered during a JCAlgTest RSA-2048 operation, and returned to a healthy VM with the CAP still selected successfully after reboot. See `20261212-1553-bootsel-recovery`.

### HOST-01

- [ ] Capture Pico USB and PC/SC state at the next Windows arrival timeout.
  The reconnect helper logs both before rethrowing the watcher failure
  (`20261213-0805-windows-arrival-diagnostics`).
- [ ] Investigate the Windows RSA-CRT-2048 `6F00`. Scoped simulator and EE11
  replays did not reproduce it (`35f3459b`). Windows jc32 support on
  `3be60283` reported on-card RSA and RSA-CRT key generation through 3072 bits,
  including RSA-CRT-2048, and both 4096-bit rows reported `no`. The older
  `b4adbe13` starting state is still outstanding. Fuller-store resource
  exhaustion remains a hypothesis. The 4096-bit support question is closed.
  Candidate cause (`20261212-1218-fragmentation-lead`): until `20261212-1218-install-6a80-fix`, a large
  INSTALL left ~37 KB of snapshot capacity that fragmented the ARM heap for the
  boot, so later large allocations failed while total free RAM looked ample.
  ARM `max_crypto` caps RSA and RSA-CRT at 3072 bits. The [external reply](.agent/EXT_REQUESTS.md#win-rsacrt2048-b4adbe13-20261127--answer-from-memory-only) is the remaining step for this incident.
- [ ] Diagnose the intermittent `6999` on package `15fdcc5d` (07E7, jc32
  `ALG_SUPPORT_BASIC`). The first `ALG_RSA_CRT` KeyPair `B0E2` took 1,306 ms
  and returned `6999`, every later APDU also returned `6999`, and there was no
  reset. It was not reproduced in a fresh run. `6999` means the VM had no selected
  applet context; a failed SELECT reproduces it. See
  `20261127-1015-health-6999-pkg-validation`. Health record v2 counts it.
  Current-image replay (`20261213-0708-host01-6999-results`): EE11 accepted all 419 original commands after the same JCMathLib setup, including the failing boundary command in 367 ms. A same-session follow-up passed. The historical trigger remains unconfirmed.
  Candidate cause (`20261212-1218-fragmentation-lead`): until `20261212-1218-install-6a80-fix`, a large
  INSTALL left ~37 KB of snapshot capacity that fragmented the ARM heap for the
  boot, so later large allocations failed while total free RAM looked ample.
- [ ] Diagnose the intermittent Windows device-arrival timeout. One combined campaign timed out before PC/SC polling and produced no timing CSV. The focused repeat on the same image passed all three trials (294.3, 250.3 and 223.0 ms to ISD SELECT, `20261213-0708-windows-campaign-close`).
- [ ] Own remaining CCID stalls and reader loss. Correlate exact-reader PC/SC state, USB visibility, VM return, filesystem sync and CCID submission/completion before assigning a cause.

### LONGOP-01

- [ ] Track residual Windows long-operation behavior under HOST-01 and the RC request. The historical RSA ×50 failure is no longer a demonstrated Linux T8 blocker. Focused physical ×50 replay passed and T8 completed. Preserve the distinct historical DELETE transport failure and direct-replay limits in the archive.

### JC-RESET-01

- [ ] Keep the focused Signature factory/reader-loss diagnosis under HOST-01. Reproduce only with an identified current image and pinned fixtures before attributing the historical boundary failure to a tuple.

### Project and release follow-ups

- [x] **PLAN-DIAG-RELEASE · AC-02.** Check effective ARM and PC flags
  after a diagnostic-to-normal reconfigure and run the no-debug checker on
  the exact packaged normal empty-card UF2. Verify non-printable hooks,
  health output, zeroed DF7E debug fields and a normal failed INSTALL
  response. Resolve the unconditional self-test output classification
  while preserving required failure reporting. Use a separate bounded
  profiling run where needed. Reconfigure flags (ARM and PC), the packaged empty-card no-debug check, DF7E and the failed INSTALL response were checked (`20261212-0916-plan-diag-release`); The normal ELF symbol review found no development hook (`diag-hook-symbol-review`). The self-test output is classified as startup pass/fail in the contract (`20261212-0928-plan-diag-selftest-classification`). Done; awaiting independent review. [Diagnostics contract](docs/diagnostics-migration-plan.md)
- [ ] **PLAN-PC-CHECKPOINT · conditional.** Reconcile plain PC and RP2350
  overlay checkpoint behavior in the filesystem ABI and architecture
  descriptions. If emulator recovery work needs a crash-safe checkpoint,
  verify preservation of the prior complete generation or refusal of a
  mismatched pair. PERSIST-03 owns physical tear acceptance.
- [ ] **PLAN-RENAME-VERIFY · blocked under RENAME-01.** Verify reachable
  pins in a clean recursive checkout after owner cutover, run the ARM
  wrapper there, and record accepted release asset identity and checksum.
- [ ] **PLAN-SDK-NAMES · deferred.** If scheduled, inventory public
  GlobalPlatform linkage and stored identity before renaming exported
  symbols. Handle internal C++ spelling separately and preserve ROM tokens
  and private-package admission. [Naming plan](docs/choupi-naming-migration-plan.md)

### AC-01

- [ ] Verify Windows PC/SC, GlobalPlatformPro and both packaged profile workflows. Track the current Windows request separately.
  Windows 11 PC/SC listing and GPPro jc32 installation worked on
  `4CDA5BC1B136E46A` with `3be60283`. The pinned jc305 CAP also installed
  and completed the symmetric workload in focused DELETE mode on normal
  `683cb68b` (`20261212-1827-windows-focused-delete`). Full baseline support
  remains outstanding. The current max_crypto image passed the Windows jc32
  PQC support and performance checks and focused JCMathLib replay
  (`20261212-1902-windows-additional-results`). The standalone symmetric
  and full mixed workloads, post-campaign DELETE and cold reconnect repeat
  passed (`20261213-0708-windows-campaign-close`).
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

Current-candidate controls passed in `20261212-1929-rev6-a1-active-install`
and `20261212-1947-rev6-a1-physical`. The install-time active-context fix has
an exact post-`Registry.put()` oracle, failed-instance absence check, rollback
and foreign-package denial controls on normal max_crypto F42D hardware. An
independent static re-review found no remaining defect in these paths; formal
security verdicts remain with the designated reviewer.
Collect the creator-owned static-write flash metrics separately on a
profiling image. Pre-fix persisted static references need their own
provenance and restore assessment if an upgrade path is claimed.
Revisit the historical 75FF/7500 observation only if independently confirmed.

### REV6-B1

Result verification landed. Follow DR-09-RSA-CRT for scoped timing and remaining ARM fault-path evidence.

### REV6-B2

Declared return and SELECT routing landed. Preserve Descriptor-free coverage limits and run the requested candidate batch under SP-REGRESSION-PROMOTION.

### REV6-B3

Library-only initialization landed. CAPIN-01 owns dependency cases and replacement with static-array state. PERSIST-03 owns LOAD interruption.

### REV6-B4

Nested-install fixes landed. DR-09-INSTALL owns interruption, inventory and error-path acceptance.

### REV6-B5

- [ ] Run the diagnostic exclusion verifier against the designated candidate.
  It reports both the normal firmware and empty-card UF2 SHA-256 values
  when supplied a package (`20261213-0810-empty-card-verifier-hash`).
Run the diagnostics checker against the exact release UF2 under PLAN-DIAG-RELEASE.

### REV6-B6

Scoped physical CLA routing passed. Repeat with supported GP controls in the requested normal-image batch.

### REV6-B7

PUT KEY restores the prior overlay record or its absence after a failed
commit without allocating another record. An inconsistent overlay blocks later
publication and key lookup. The focused host checks verify that a later sync
and reopen preserve the original key record and an unrelated pending update
(`20261211-2210-rev6-b7-put-key-rollback`). The normal ARM runtime cycle
passed. Repeat the functional key replacement on the empty-card candidate,
and run the failed-write case with physical fault injection and ARM
`CHOUPI:FS_APDU` metrics when available. Coordinate with GP-01 and PERSIST-03.

### REV6-B8

Scoped output-capacity fix and unit check are recorded in the dispositions.

### REV6-B9

Scoped host matrix passed. DR-10-COLD-GC owns physical nested and durable-root cross-products.

### REV6-B10

The five selected families have scoped gate evidence. CLIB-01 retains wider algorithm coverage and review. Boot cost and the dedicated single-family case remain unverified.

### REV6-B11

Scoped legacy upgrade passed. Preserve interface-typed cross-package and factory-array coverage, tear evidence and the unresolved profiling metrics for the extra record byte. Any optional provenance migration stays with the owner.

### REV6-B12

Recovery and scoped natural-pressure controls passed. DR-09-ALLOC and RV17-OOM own residual coverage.

### REV6-B13

Per-PIN state landed. SEC-VAL and SP-PIN-RESTORE-FAILURE own OwnerPINx allocation refusal, tag/handle reuse, live rehydration and durable retry evidence. Controlled tear testing follows PERSIST-03.

### REV6-D

- [ ] D12 host optimization is measured. Measure ARM in the CAP performance batch when it will inform a decision.
- [ ] D14 partly confirmed 2026-12-09: SEC-06 refuted (a dynamic CAP importing `pico.jcvm.runtime` is rejected at INSTALL, `pc_vpcd_multipackage_test.py --cap-import-policy` pass=1); RTK-H02 is a documented association limit with wrong-object private-method and same-package native fill shown but no cross-owner effect (`docs/review_rt_kimi_20261207.md`, `_2.md`), fix needs a user decision; RTK-H04 still not run (no valid archived legacy state). Original item: RMI natives exported to dynamic packages, Descriptor-free `invokespecial` (RTK-H02), restore re-validation (RTK-H04). The exception-range PC lead was rejected by the 2026-12-06 expanded rt-Kimi pass.

### REV6-N (expanded rt-Kimi pass, validated 2026-12-06)

N1 and N5 follow DR-10-COLD-GC and RV-20261106-60. N2 and N3 retain
admission and legacy restore limits under CAPIN-01 and SP-LEGACY-RECOVERY.
N4 follows B2 and the current-image regression comparisons.

### REV6-TRACKER

- [x] Recheck the stack guards and refresh evidence for CAP-32, RT,
  FW-22/29, INST-02/04, BCV-32, TRM and CLIB-02
  (`20261211-2218-rev6-tracker-evidence`). The stack checks passed 19/19.
  Formal statuses remain with the designated reviewers.
- [ ] Settle the CCID ABORT disagreement on hardware (REVIEW-CCID-ABORT-20261206). **Offline cases implemented; blocked on owner USB/pcscd access (Kimi, `20261212-1955-ccid-abort`).** Normal 07E7 UF2 `9ad3c98d…9537` passed the cycle, but libusb could not open the token and no ABORT request was sent. Long-command control and idle/stalled raw cases are ready; bulk ABORT during a long command remains.

  The in-flight control verdict requires a STALL within the measured APDU interval (20261213-1105-ccid-abort-timing). Bulk behavior still needs separate wire evidence.

## Daily review follow-ups

See the [dated dispositions](.agent/archive/2026-12-11-task-dispositions.md#daily-review-evidence-and-routing)
for the December 9–11 finding-to-evidence map. The December 11 report remains
existing untracked review input. The disposition map records scoped follow-up
without changing independent or formal verdicts.

### Firmware and persistence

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
- [x] **DR-09-ALLOC · REV6-B12 · INV-22 / SEC_INV_017.**
  `20261211-2215-dr09-native-workspace-fault` verifies separate injected
  construction and copy failures for the same native HMAC workspace. Both
  report `SystemException.NO_RESOURCE` and succeed on the next attempt.
  Persistent publication and reclamation remain under RV17-OOM and RV17-RECLAIM.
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
  **In progress (Codex, 2026-12-11).** Trace the maintained cold-restart probe
  and extend its physical coverage for the sole durable foreign-array root.
  Extend physical coverage to a durable foreign array as the sole root for a
  native-session target. After cold restart and session initialization, verify
  coordinated collection before any read of the durable array element retains
  the target and its live state. Link the existing cold-GC unit and record the
  remaining persistent-root/indirect-graph physical coverage.
- [x] **DR-12-THROW-RESERVE · RV17-OOM · SEC_INV_015 / SEC_INV_017.**
  Independent review and correction completed (`20261213-0755-dr12-throw-review`,
  `20261213-0755-dr12-throw-accept`). The ABI probe header now stays inside its
  own slot. The diagnostic regression keeps six primary and six dependent
  exceptions active together, requires exhausted exception-sized heap and
  twelve occupied static slots, checks the probe canary and resets per run.
  Red images fail twice with `slots=12 selftests=0`; the corrected image passes
  with `slots=12 selftests=1` and cleanup. Independent re-review found no
  remaining scoped defect. Normal committed-source F42D UF2 `83111517…937c`
  passed no-debug and all 18 runtime checks. The bounded fallback still leaves
  oversized objects and exhaustion beyond sixteen slots to the original
  allocator; no formal security verdict changed.
- [x] **DR-12-OWNERPIN-RAM · REV6-B13 · SEC_INV_015 / SEC_INV_017.**
  Independent review and correction completed (`20261213-0839-dr12-ownerpin-fix`,
  `20261213-0859-dr12-ownerpin-accept`, `20261213-0927-dr13-cipher-profile-close`).
  Only pre-existing records reserve and refresh the fixed two-byte before-image;
  transaction-created records disappear on abort. Real host allocator tests cover
  unused new snapshots, reserve failure and nonallocating assignment.
  Persistent-field case 205 returns `00010301019000` on VPCD, profiling ARM and
  normal ARM, with post-abort null. Profiling case 205 measured
  `sync_bytes=0 journal_bytes=768`; normal max_crypto F42D UF2 `345f2b46…c1ee`
  passed no-debug, all 18 runtime checks and the full 129-check physical suite
  with cleanup. ARM low-RAM injection and power-tear evidence remain open.
- [x] **DR-13-CIPHER-CLEARKEY-NORMAL · profile mismatch, no firmware defect.**
  Diagnosis completed (`20261213-0927-dr13-cipher-profile-close`). The failing
  controls used `profile=baseline`, whose generated support header correctly sets
  `JC_SUPPORT_CIPHER_AES_ECB_NOPAD=0`; case 160 therefore throws
  `CryptoException.NO_SUCH_ALGORITHM` in `Cipher.getInstance`, before clearKey.
  Normal max_crypto UF2 `345f2b46…c1ee` passed the unchanged full 129-check
  physical suite, including case 160 `019000` and case 205 `00010301019000`.
  The temporary stage/reason probe was reverted; no product source changed.
- [x] **DR-12-LEGACY-MIGRATION · RV17-OOM · INV-13/14 / SEC_INV_005/017.**
  Scoped implementation and independent review completed
  (`20261213-1124-dr12-legacy-accept`). Legacy migrations use a distinct body
  marker; allocation failure is recoverable, abort reattaches the retained
  handle, immediate store retries recover without a prior read, and ordinary
  primitive/reference arrays rebuild their own RAM contents. Red/green host
  regressions and merged persistent/overlay suites pass. Normal max_crypto
  F42D UF2 `3223a8da…3828` passed 18 runtime checks and the current 76-check
  physical suite with cleanup. Direct physical legacy-storage replay and its
  exact FS_APDU metrics remain under PERSIST-02 and still need pre-migration
  storage; no archived input currently provides it.
- [x] **DR-12-TEST-ORACLES · CAPIN-05/06 · INV-27 / SEC_INV_009.**
  Scoped review and oracle closure completed (`20261213-0731-dr12-oracle-review`).
  ECTester suites require nonempty results within
  `tests/hardware/ectester_baseline.tsv`; cleanup is armed only after confirmed
  package absence and cleanup failure fails the run. The library-static oracle
  proves entry, post-`Registry.put()` execution, exact `6A80`, no failed
  instance and rollback. Independent review found that the VPCD CAPIN-05 case
  still accepted any INSTALL refusal; it now requires the emitted `sw=6F00`.
  The focused VPCD case and normal F42D malformed-CAP controls pass: 36 LOAD
  refusals, eight controlled runtime failures and one exact INSTALL refusal.
  ECTester report completeness and diagnostic-wrapper acceptance gating remain
  separate evidence limits; no formal security verdict changed.
- [x] **DR-12-WRAPPER-CLEANUP · INV-27.**
  Scoped implementation and independent review completed
  (`20261213-1105-dr12-wrapper-fix`). Five custom wrappers preserve and handle
  registry matcher status 0/1/>1; the SIO post-DELETE error injection is a
  discriminating red/green regression. The maintained VPCD caller bypasses only
  physical identity/refresh and passes DELETE cleanup; physical SIO passes with
  exact identity and cleanup. Final wrapper checks pass 30/30 and independent
  re-review reports no remaining scoped defect (`20261213-1105-dr12-wrapper-fix`).
  Findings 11–13 implemented,
  awaiting independent review (`20261212-0821-dr12-wrapper-cleanup`).
  Finding 15 (branch-rescan sample and payload checks) also implemented
  (`20261212-0826-dr12-branch-rescan`), and finding 16 for ten wrappers
  (`20261212-0827-dr12-wrapper-identity`): `physical_identity` in
  `tools/common.sh` checks the token's CPLC source ID and unique on-card build
  ID/mode against `build/arm`, and logs chip, reader, UF2 SHA-256 and profile.
  Findings 14 and 16 for `tools/test-sio-cross-aid-physical` now use
  fresh GP registry entries for cleanup and log identity before fixture
  deployment (`20261212-1419-sio-wrapper-cleanup`). Offline checks pass.
  Confirm on the next identified normal-image physical run.
  Registry matcher errors fail preflight and final cleanup (20261213-1032-gp-registry-matcher); invalid regex regressions pass.
  December 13 finding 2 implemented (`20261213-0736-dr13-wrapper-listings`):
  nine wrappers require successful initial/final GP listings, failed final
  reads now produce `CLEANUP_FAIL`, and `RawLoadCodeProbe` deletes only packages
  whose initial absence it proved. The mocked regression passes 16 checks;
  shell syntax and Java compilation pass. Awaiting independent review; no
  physical run was performed for this shell/test-oracle-only change.
  Direct flash logs identify the staged bytes sent to picotool by SHA-256
  (`20261213-0811-direct-flash-uf2-hash`).
  The wrapper verifies the local firmware UF2 checksum before reading the card
  and labels it separately from an empty-card package checksum
  (`20261213-0809-physical-uf2-provenance`).
  December 13 finding 3 implemented (`20261213-0745-dr13-image-identity`):
  GET DATA `DF7F` returns a unique per-build ID and normal/diagnostic mode;
  `physical_identity` requires both to match the selected UF2 provenance.
  The CPLC-only regression now fails closed (6 host checks); GET DATA passes
  32 checks. Normal UF2 `d461c098…7677` passed 18 runtime checks on 07E7,
  diagnostic exclusions and the physical identity read. Awaiting independent
  review.

- [ ] **RV-20261106-14 · December 13 finding 8 · INV-27.** The physical
  INSTALL wrapper requires 6A80 after 5–10 seconds, then checks ordinary
  INSTALL and applet recovery. Mocked cases pass. Confirm on the next
  candidate run (`20261213-0749-install-budget-oracle`).
  Validated (`20261213-0905-rv14-install-budget-physical`): normal 07E7 UF2
  c08437f5 returned INSTALL 6A80 after 5,458 ms, then passed ordinary INSTALL,
  applet APDUs and cleanup. All 20 mocked oracle controls pass. Awaiting review.

## Open review acceptance

See the [review](docs/archive/review_20261106.md) and [detailed cases](.agent/archive/2026-11-21-backlog-compaction/TODO.md#open-review-acceptance--2026-11-06).

- [x] **RV-20261106-01 — Contain opcode-fetch exceptions inside interpreter recovery.** Owner: HARD-01 / RV-20261103-28. Independent review closed (`20261213-1337-rv01-close`): frame lookup, opcode fetch, decode, execution and exception dispatch stay inside the recovery boundary, and bounded unwind preserves the caller. Malformed PC/physical cases return controlled statuses with manager recovery. Normal 07E7 UF2 c08437f5 passed 6/6 depth/retry and nested caller-local/root controls before and after overflow (`20261213-0909-capin04-frame-caller-physical`); current host stack guards pass 32/32 and RMI caller/root checks pass. No new hardware run was required for this review. [R01](docs/archive/review_20261106.md#r01--p1-opcode-fetch-failure-escapes-the-interpreters-exception-boundary)

- [ ] **RV-20261106-02 — Correct nested frame unwinding direction.** **In progress (Codex, 2026-12-12).** Review nested Java exception dispatch and caller-state coverage. Owner: CTX-01 / HARD-01. Preserve caller PCs/locals/roots when trimming nonzero-depth stacks; cover Java/ISO errors, allocation failure and timeout through multiple nested callbacks. Historical `pop_back()` versus `emplace_front()` defect; current source now uses front removal. [R02](docs/archive/review_20261106.md#r02--p1-nested-failure-cleanup-removes-callers-instead-of-callees)
  The interpreter scope now preserves nested caller AIDs (FW-18). Host
  coverage includes normal returns, reentrant callbacks and C++ exception
  unwinding. Java exception dispatch and physical SIO history remain open.

- [x] **RV-20261106-03 — Check local/stack bounds before metadata and pointer access.** **Resolved (Kimi, 2026-12-12).** A two-word operand push reserves capacity before writing either word (`20261212-0702-rv03-wide-push`), and zero-depth deep-operand access fails at runtime instead of relying on release-disabled assertions. The release-semantics sanitizer suite passes 32/32, including exact high-local/wide-local and operand edges. On empty-card normal F42D, the full VM cycle passed 18 runtime checks, the focused invalid/legal operand fixture passed 10/10 with cleanup, and the unchanged pinned JCAlgTest BASIC campaign completed before ISD-only cleanup (`20261212-1606-rv03-boundary-acceptance`). The stack and sanitizer patch tested on isolated base `5e7577ea` is published under Step-Id `20261212-2043-kimi-rv03-source` (stable patch ID `de7221fb8e66`). Owner: HARD-01. Source ordering was fixed in `b36e9cf1`. [R03](docs/archive/review_20261106.md#r03--p1-local-metadata-is-indexed-before-the-local-variable-bounds-check)

- [ ] **RV-20261106-05 — Keep persistent field caches unchanged when a write fails.** **In progress (Codex, 2026-12-11).** Owner: PERSIST-03. The host transaction suite now catches a failed reference alias write after staging the replacement array body. It verifies the old reference in cache and durable storage, commit of an earlier scalar write, reclamation of the unlinked array, and restore of both fields from durable records. Continue the scalar/int/reference capacity, allocation and serialization matrix and verify applet-level and physical recovery. [R05](docs/archive/review_20261106.md#r05--p1-failed-persistent-setters-publish-cache-changes-before-storage-succeeds)

- [x] **RV-20261106-07 — Bounded superclass traversal accepted.** Owner: HARD-01. Independent review closed (`20261213-1342-rv07-close`): class casts, interface walks, allocation/field layout, method resolution and field-token flattening all cap traversal at 256; self/two-class cycles are refused at LOAD on VPCD and 07E7. The valid 16-level fixture passed 8/8 VPCD and 12/12 normal physical checks, covering allocation, casts, inherited dispatch, fields, superclass calls and recovery; eight deep sums had 20.978 ms median latency (`20261212-1915-rv07-deep-chain`). The exploratory 64-level controlled rejection remains diagnostic-VPCD-only, not a physical claim. [R07](docs/archive/review_20261106.md#r07--p1-several-superclass-walks-can-loop-inside-one-native-operation)

- [x] **RV-20261106-08 — Cipher workspace lifetime independently reviewed.** Closed (`20261213-1405-rv08-close`): operational arrays remain CLEAR_ON_RESET transient identities paired with live native-session references, so abort cannot restore an old array beside nontransactional counters or resized key state. The 42-scenario update/abort/final matrix, focused lifecycle 37/37 and workspace inventory 13/13, symmetric 2,197/2,197, asymmetric 4,725/4,725, AES-CTR 10/10 and selftest 3/3 checks pass. Four crypto VPCD callers now use the runner's fresh blank-memory default instead of requiring an unrelated JCAlgTest artifact. Existing normal 07E7 cycle and focused physical 45/45 evidence on UF2 `659d5c78…7093` stands (`20261212-1715-rv08-cipher-lifetime`). Actual USB power-removal restore remains under PERSIST-02; host allocation-failure coverage is under RV17-OOM. [R08](docs/archive/review_20261106.md#r08--p1-cipher-operational-byte-arrays-still-have-persistenttransactional-lifetime)

- [ ] **RV-20261106-17 — Measure handle lookup and worst-case GC scaling.** **Measured (`20261211-0645-rv17-heap-graph-measure`, `tools/measure-heap-graph-physical`, 22A9 normal UF2):** median APDU latency for a wide persistent `Object[N]` of `byte[1]` leaves: N=64/128/256/512 collect 138/242/523/2754 ms, walk 59/116/305/3702 ms (p95 = median; 9 rounds). 8-node chains (forward and reverse): collect 68 ms, walk 36 ms. Replacing the heap's slot `List` with an indexed `std::vector` cut emulator build time 4.5x but changed hardware latency by under 2% at every N, so it was reverted: list lookup is not the hardware bottleneck. The superlinear jump between N=256 and 512 is in persistent graph materialization and is not yet attributed; a rerun on the same firmware after package delete/reinstall (`20261211-0727-rv17-oom-root-cause`) gave N=512 collect 1.40 s and walk 0.97 s (p95 2.33 s), 2-4x below the first run, so the cost depends on storage state. A RAM-only 1024-leaf build (probe kind 3) takes 610 ms. Persistent array chains fail past about 14 levels (tag path exceeds `TAG_MAX_LENGTH`, IOException). N=1024 in one APDU panicked; after RV17-OOM it builds (collect 8.6 s, walk 12.1 s, `20261211-1558-rv17-promotion-rollback`).
- [x] **RV17-OOM — Persistent publication rollback independently reviewed.** Closed (`20261213-1500-rv17-oom-close`): legacy object migration now uses fresh-body rollback, restores the original header if the second alias fails, translates every injected allocation failure to NO_RESOURCE, and cleans up nested legacy bodies outside the outer promotion prefix. Discriminating red regressions preceded each fix; the final persistent suite and RP2350 overlay pass, including long noncompressible legacy tags and immediate retry. Normal 07E7 cycles pass with 18 runtime checks, the focused physical suite passes 76/76 with cleanup, and no-debug checks pass. Profiling graph traffic is 60 APDUs with `sync_bytes=0` and `journal_bytes=12032`. Actual ARM RAM exhaustion inside promotion and direct pre-migration legacy-store replay remain unclaimed physical evidence gaps under PERSIST-01/02; the host injection and normal graph run do not claim those cases. Owners: PERSIST-01 / API-01 / EMU-01.
- [ ] **RV17-RECLAIM — Implemented, awaiting independent review.** Capped
  passes handle dangling aliases after reclaiming their targets
  (`51276596`, `20261211-1637-rv17-reclaim-dangling-alias`). Host regression
  and normal ARM 1,024/512/256 sequence passed within the recorded scope.
  Flash pressure can still refuse a write before the next capped pass.
  On-demand reclamation under pressure remains a separate design question.

- [ ] **RV-20261106-18 — Disclose Signature cumulative limits and peak memory.** Owner: PROFILE-01 / API-01. The 32,767-byte ceiling, the oversized-message exception and the RP2350 RAM bound (growth past 16 KiB fails with NO_RESOURCE) are tested on VPCD and 07E7 and documented in `docs/supported-profile.md` (`20261212-0845-rv18-signature-limit`). Evaluate incremental native hash/MAC state with correct reset/abort semantics as separate implementation work. [R18](docs/archive/review_20261106.md#r18--p2-signature-update-is-whole-message-buffering-with-a-32767-byte-ceiling)

- [ ] **RV-20261106-21 — Synchronize profile/trust statements with current code and limits.** Owner: PROFILE-01 / ARCH-08. Replace blanket multi-applet exclusions with a capability/remaining-gap/evidence matrix; disclose Signature limits and SCP03 subset, state RISC-V as out of scope and separate helper/emulator/hardware evidence. Review R01–R20 remain open until validated. Implemented in `docs/supported-profile.md` (RISC-V scope, Evidence column, evidence-level note; `20261212-0912-rv21-profile-evidence`); awaiting review. [R21](docs/archive/review_20261106.md#r21--p3-profiletrust-documentation-has-fallen-behind-implemented-behavior)

- [ ] **RV-20261106-35 — Pin one reader through every power-up acceptance phase.**
  P2; owner: HOST-01 / PERSIST-03 / AC-02. The wrapper checks GPPro's connection
  trace and SmartcardIO's selected reader against the same exact name.
  The offline regression rejects opposing results from two readers and
  ambiguous automatic selection. Confirmed on physical PC/SC with five readers
  present (07E7, `20261212-0832-rv35-41-42-physical`).
  The probe still reports `power_cycle=not_verified_by_script`.
  [R35](docs/archive/review_20261106.md#r35--p2-the-power-up-acceptance-script-can-combine-evidence-from-different-readers)

- [ ] **RV-20261106-36 — Align physical CCID and VPCD reset/power callback semantics.** P2; owner: CTX-03 / HOST-01 / PERSIST-03. Prevent reset/power-off from invoking applet deselect code. A PC/SC card reset on 07E7 skips deselect and clears both transient classes (`20261212-0851-rv36-reset-callbacks-physical`). Verify persistent callback counter, reset/deselect transients, transactions and native session cleanup through logical off/on and reader reset on each backend; test supply loss separately. [R36](docs/archive/review_20261106.md#r36--p2-physical-ccid-power-off-executes-an-applet-callback-unlike-vpcd-power-off)

- [ ] **RV-20261106-37 — Make EC cofactor requirements algorithm-specific.** P2; owner: API-03 / PROFILE-01. Native readiness and ECDSA allow omitted K. DHC requires K, and operations reject inconsistent supplied K (R28). The 24 host applet vectors cover both key readiness checks, ECDSA sign and verify, DH and DHC in both output forms, mutation after agreement init, and invalid setter values. The unchanged ECTester CAP confirms scoped P-256 cases. The physical wrapper can select the repository matrix with the `cofactor` label filter; all 26 vectors passed on 07E7 (`20261212-0836-rv37-39-physical`). [R37](docs/archive/review_20261106.md#r37--p2-ec-initialization-and-ecdsa-require-an-optional-cofactor)

- [ ] **RV-20261106-38 — Honor or reject preinitialized key-pair parameters explicitly.** P2; owner: API-03 / PROFILE-01. Existing-key constructors and preloaded parameter handling landed in `e0614fc3` and `107d7663`. Confirm externally. The parameter matrix (default/nondefault/invalid exponents, supported/off-curve EC domain values, readback, pair consistency, repeated generation) passed on VPCD and 07E7 (`20261212-0842-rv38-keypair-params`). A named-curve restriction may reject unsupported domains explicitly. [R38](docs/archive/review_20261106.md#r38--p2-key-pair-generation-silently-replaces-preinitialized-parameters)

- [ ] **RV-20261106-39 — Reset CBC MAC IV to zero after finalization.** P2; owner: API-03 / PROFILE-01. Native finalization resets the IV after sign and both verify outcomes. The host applet matrix covers multipart signing, reuse, and explicit reinit with independent nonzero- and zero-IV references for DES and AES. The same matrix passed on 07E7 within the full 2196-case symmetric run (`20261212-0836-rv37-39-physical`). [R39](docs/archive/review_20261106.md#r39--p2-cbc-mac-finalization-preserves-the-nonzero-iv-for-the-next-message)

- [ ] **RV-20261106-40 — Restore persistent-key crypto initialization across reset.** P2; owner: CTX-03 / PROFILE-01 / PERSIST-02. Persistent key/mode/initialization configuration is now separated from discarded native workspaces. Lazy restoration covers RSA/CBC/ECB Cipher and MAC/RSA/ECDSA Signature, discards partial input and resets CBC IV to zero; cleared transient keys remain unusable. Six VPCD cold-restore cases and the 07E7 logical-reset probe passed (`20261212-1647-rv40-crypto-reset`), with normal-image cycle evidence and profiling flash metrics. Non-CBC parameterized Cipher modes and ML-DSA remain fail-closed after reset; inactive-applet and physical power-removal coverage remain open. Awaiting independent review. [R40](docs/archive/review_20261106.md#r40--p2-card-reset-discards-persistent-key-crypto-initialization-instead-of-restoring-it)

- [ ] **RV-20261106-41 — Validate receiveBytes state and offsets despite fully
  buffered input.** P2; owner: PROFILE-01 / HOST-01 / HARD-01. The ROM now
  dispatches this method natively. Host tests check both buffer sizes, exact
  APDUException reasons and zero after valid reception. The VPCD applet
  catches `ILLEGAL_USE` before reception. 07E7 matches that scope physically
  (`20261212-0832-rv35-41-42-physical`). The offset matrix also runs on card (`20261212-1246-rv41-receive-offsets-physical`, execution-budget fixture INS 08): before reception and after `setOutgoing` give `ILLEGAL_USE`, -1 and buffer length + 1 give `BUFFER_BOUNDS`, buffer length and 5 return 0. Passes on VPCD and 07E7.
  [R41](docs/archive/review_20261106.md#r41--p2-receivebytes-ignores-its-state-and-offset-contract)

- [ ] **RV-20261106-42 — Enforce outgoing API length limits and preserve
  BAD_LENGTH reasons.** P2; owner: PROFILE-01 / HOST-01. The ROM now calls the
  native setter with the signed length and uses the actual APDU buffer to
  distinguish short and extended capacity. The host matrix covers both
  chaining modes, exact reasons, retry after rejection and a 1,022-byte
  response without `getBuffer()`. The VPCD applet catches `BAD_LENGTH` for
  both short mode limits, and 07E7 matches both physically (`20261212-0832-rv35-41-42-physical`).
  Extended response on 07E7 (`20261212-1248-rv42-extended-physical`): an `ExtendedLength` applet (execution-budget fixture INS 09) returns 1000 bytes to an extended case-2 command, and `setOutgoingLength(1023)` gives `BAD_LENGTH` before a valid retry. Passes on VPCD and 07E7; awaiting review.
  [R42](docs/archive/review_20261106.md#r42--p2-outgoing-length-validation-follows-buffer-capacity-rather-than-the-declared-apdu-contract)

- [ ] **RV-20261106-45 — Make snapshot publication and capacity charging exception-safe.** P2; owner: PERSIST-02/03 / HARD-01. The source publishes the charge only after vector insertion. Host injection verified unchanged capacity and storage for both a new record followed by retry/abort and an existing record after a prior successful snapshot followed by retry/commit. Physical injection and flash traffic remain open. [R45](docs/archive/review_20261106.md#r45--p2-snapshot-insertion-failure-leaves-commit-capacity-charged-without-a-snapshot)

- [ ] **RV-20261106-46 — Avoid owning-array reconstruction for each persistent element check.** P2; owner: API-01 / PERSIST-01 / HARD-01. Preserve header/type/size/provenance validation with bounded metadata access. Measure increasing primitive/reference scans, allocator calls, temporary bytes and latency; reference validation currently initializes an entire owner vector per element. Cover low-memory reads and malformed records with secure checks enabled. Implemented: element checks decode the record header in place, with zero allocations per access, a low-memory write, and malformed and transient records refused; host, VPCD and 07E7 pass (`20261212-0908-rv46-array-header-decode`); awaiting independent review. [R46](docs/archive/review_20261106.md#r46--p2-persistent-array-element-validation-allocates-a-temporary-array-on-every-access)

- [ ] **RV-20261106-47 — Invalidate transaction-created object references on abort or force safe session recovery.** P2; owner: PERSIST-02/03 / CTX-01 / HARD-01. Track allocation lifetime through native runtime state. Test aliases in locals/transient arrays, abort, null comparison and dereference, preexisting objects, commit and nested/SIO returns; prove stale handles cannot alias later allocations. Ordinary record rollback alone does not close this. Applet-level evidence (`20261212-1303-rv47-abort-references-physical`, execution-budget fixture INS 0C): after abort, a transaction-created transient array, a persistent array returned by a callee, a local alias, a pre-existing transient `Object[]` entry are null, and a persistent field is restored; a preexisting object stays usable. On 07E7, after `requestObjectDeletion`, new arrays hold no residual contents and the abort repeats. Implemented (`20261212-2034-rv47-abort-alias-reuse`): abort cleanup now scans foreign-context stacks without clearing their current-owner references. The native regression fails before the fix and proves the client alias is null before coordinated GC reclaims and exactly reuses the numeric handle. Same-CAP nested SIO returns pass abort/null-dereference and commit checks on VPCD and normal 07E7; the original physical abort suite, full cycle and fixture pins pass. Awaiting independent review. [R47](docs/archive/review_20261106.md#r47--p2-transaction-abort-leaves-references-to-newly-allocated-objects-usable)
  Host controls cover matching explicit foreign owner, unrelated owner with the same handle, and committed results (20261213-1043-rv47-saved-root-controls).
  December 13 finding 6 implemented (`20261213-0808-dr13-root-return-abort`):
  abort cleanup also invalidates a matching root SIO return under the existing
  owner rules. The native regression failed before the fix and now proves both
  aliases are null, the object is reclaimed and its handle is reused. Same-CAP
  abort/commit checks pass on VPCD and normal 07E7 with cleanup; cross-AID and
  dedicated abort controls, full cycle and fixture pins pass. Awaiting
  independent review.

- [ ] **RV-20261106-48 — Implement native primitive array packing and unpacking contracts.** P2; owner: PROFILE-01 / API-03. Native repack now uses the canonical big-endian encoding for all byte/short/int directions and rejects unsupported types and incomplete destination elements. Host coverage passed for conversions, bounds, zero length and overlap. A standard JC305 applet passed scoped EE11 linkage and exception checks (RV-51). Physical matrix (`20261212-1245-rv48-repack-physical`): execution-budget fixture INS 07 runs 13 `arrayCopyRepack` cases (six width directions, partial-element/no-room/negative-offset/unsupported-type rejections with the destination unchanged, overlap, zero length, atomic persistent copy) and a follow-up APDU. Passes on VPCD and 07E7 (`tools/test-persistent-boolean-physical`); awaiting review. [R48](docs/archive/review_20261106.md#r48--p2-arraycopyrepack-rejects-the-cross-type-conversions-it-is-intended-to-perform)

- [ ] **RV-20261106-49 — Give atomic ArrayLogic copy/fill a native transaction boundary.** P2; owner: PERSIST-02/03 / PROFILE-01 / HARD-01. EE11 verified catchable BUFFER_FULL and unchanged destinations for standalone fill and in-transaction repack. Verify remaining copy/fill failure injections, caller transaction preservation and fresh restore after physical interruption. Record profiling flash traffic. [R49](docs/archive/review_20261106.md#r49--p2-atomic-generic-copy-and-fill-have-no-standalone-atomic-transaction-boundary)

- [ ] **RV-20261106-50 — Keep generic NonAtomic writes outside applet rollback.** P2; owner: PERSIST-02/03 / PROFILE-01. EE11 verified byte/short/int rollback, overlap and oversized writes in scoped cases. Oversized byte readback passed across firmware reboot. Complete remaining orderings, restore and actual USB power-removal checks with profiling flash traffic. [R50](docs/archive/review_20261106.md#r50--p2-generic-nonatomic-copy-and-fill-participate-in-applet-rollback)

- [ ] **RV-20261106-55 — Validate loaded-library dependency readiness before applet execution.** Implemented via CAPIN-01 (bounded eight-slot dependency-closure worklist). P2; owner: GP-01 / PROFILE-01 / HARD-01. A→B→C missing, version-mismatch and present-C cases passed on VPCD and 07E7 (`20261212-0848-rv55-dependency-versions`). The remaining acceptance passed (`20261213-0658-rv55-indirect-closure`): C is referenced only by B's method bytecode, absent C refuses INSTALL with 6A88, resident C permits it, a B↔C cycle is refused at LOAD with 6A80, and loading corrected C then permits INSTALL in the same session. All 10 VPCD cases and all three normal-image 07E7 scenarios passed with cleanup; fixture pins passed 102/102. Awaiting independent review. [R55](docs/archive/review_20261106.md#r55--p2-install-preflight-does-not-validate-the-dependency-closure-of-loaded-libraries)

  VPCD compares the package registry before and after the rejected cycle, then verifies corrected LOAD and INSTALL (20261213-1102-rv55-cycle-registry).

- [ ] **RV-20261106-57 — Define and validate ECDSA with enabled transient EC private keys.** P2; owner: API-03 / PROFILE-01 / CTX-03. Native signing accepts persistent, clear-on-reset and clear-on-deselect private keys. The host applet suite independently verifies SHA-256 and SHA-384 signatures across the three lifetimes, checks the clearing and survival events, and verifies fresh signatures after reloading the same key. Archived F42D case 178 confirms selected-context clear-on-deselect signing. The full matrix passed 22/22 on 07E7 with real card resets (`20261212-0910-rv57-ecdsa-lifetimes-physical`, `tools/test-asymm-crypto-pcsc <reader> 'ECDSA key lifetime'`); awaiting independent review. [R57](docs/archive/review_20261106.md#r57--p2-ecdsa-initialization-rejects-enabled-transient-ec-private-key-types)

- [ ] **RV-20261106-58 — Complete validation of the existing-key KeyPair constructor.** P2; owner: API-03 / PROFILE-01. Mismatched size/algorithm, already-initialized EC keys and a CLEAR_ON_RESET private key passed on VPCD and 07E7 (`20261212-0840-rv58-existing-keypair`); awaiting review. The native overload supports EC FP, RSA, RSA-CRT and PQC. Pico 2 replay covers JCMathLib EC initialization and RSA/RSA-CRT generation with getter identity and exponent retention. Add focused coverage for mismatched sizes and algorithms, transient private-key lifetimes and construction from already initialized keys. [R58](docs/archive/review_20261106.md#r58--p2-the-keypair-constructor-taking-existing-keys-remains-an-unbound-stub)

- [ ] **RV-20261106-59 — Prevent unreachable foreign-array cycles from becoming permanent GC roots.** P2; owner: PERSIST-01 / CTX-01 / HARD-01. Separate registry edges from reachable roots using a validated cross-heap lifetime strategy. Exercise two/three-heap cycles and diamonds with/without real roots, different collection orders, edge breaking, package deletion and handle reuse. Use production Context enumeration and measure reclaimed/live counts plus bounded repeated-work RAM growth while preserving live foreign references and owner collision isolation. [R59](docs/archive/review_20261106.md#r59--p2-foreign-array-root-routing-can-keep-an-unreachable-cross-heap-cycle-alive)

- [ ] **RV-20261106-60 — Audit acceptance of the corrected positive-depth dup_x implementation.** P1. Owners: HARD-01 / PROFILE-01 / CTX-01. Host unit and VPCD passed
  legal and invalid operands, follow-on APDU recovery, typed reference/int
  cases and cross-AID SIO identity. EE11 passed the 24 legal operands and
  typed cases. Scoped 22A9 invalid-operand and cross-AID checks passed in
  `20261211-0423-rv60-dup-x-physical` and `20261211-0427-rv60-cross-aid-dupx`.
  Carry applicable controls into the release-candidate batch.
  The related BCV-32 `swap_x` check now validates operand depth before pointer
  arithmetic and passes the host underflow regression. The exact release image remains open. [R60](docs/archive/review_20261106.md#r60--p1-positive-depth-dup_x-duplicates-the-wrong-stack-segment)
  Validated (`20261213-0913-rv60-dupx-candidate`): normal 07E7 c08437f5 passes
  10 invalid/typed/follow-up APDUs including the 232-operand matrix, plus the
  cross-AID foreign-reference identity control, with cleanup. Awaiting review.

- [ ] **RV-20261106-12 — Accept 13-byte no-data case-3 SCP03 commands.** Owner:
  GP-01. The verifier derives its minimum from the short header and C-MAC.
  Host tests cover both Le forms, malformed lengths and bad-MAC termination.
  GPPro-computed C-MAC on the 14-byte form (with Le) passed on 07E7 and kept
  the channel open (`20261212-0831-rv12-scp03-nodata-physical`). The 13-byte
  form without Le passed too, with a flipped-MAC control refused `6982`
  (`20261212-0833-rv12-scp03-13byte`, `tests/hardware/Scp03NoDataProbe.java`). Review
  remains open.
  [R12](docs/archive/review_20261106.md#r12--p2-scp03-rejects-a-valid-no-data-case-3-protected-command)

- [ ] **RV-20261106-13 — Define and enforce a total VPCD frame deadline.** Owner: EMU-01. Cover slow-drip header/payload and EINTR, not just idle/stopped input; record elapsed upper bounds and successful reconnect. Distinguish intentional inactivity timeout if retained. Implemented: a 2 s total frame deadline after the first byte, with the idle timeout kept for the first byte; unit cases cover slow drip, stalls and EINTR (`20261212-0856-rv13-vpcd-frame-deadline`). [R13](docs/archive/review_20261106.md#r13--p2-vpcd-read-timeout-is-an-inactivity-timeout-not-a-frame-deadline)

- [ ] **RV-20261106-14 — Apply execution budgets to the PC interpreter.** Owner: EMU-01 / HARD-01. Use monotonic time and preserve nested deadlines; recover an infinite interpreted call in the same process, restore transactions/callers and accept a subsequent command. Killing a timed-out emulator does not close this. Implemented: the PC interpreter applies the shared budget on a monotonic clock; `tools/test-execution-budget-vpcd` recovers both loops with 6400, rolls back the transaction and accepts the next command in-process (`20261212-0943-rv14-pc-execution-budget`); awaiting independent review. Hardware: the ARM 5 s install budget stops a looping `install()` with 6A80, and the card recovers (`tools/test-install-budget-physical`, `20261212-0952-install-budget-physical`). [R14](docs/archive/review_20261106.md#r14--p2-the-pc-interpreter-has-no-equivalent-execution-deadline)

- [ ] **RV-20261106-30 — Prevent exception diagnostics from reading arbitrary field kinds as short.** Source fix and static check landed in `20261211-0127-telemetry-field-reads`; the hardware runtime regression below is still open. P2; owner: HARD-01 / PROFILE-01 / CTX-01. Exercise fresh-boot hardware throws of custom exceptions with byte/int/reference/short first fields, exact/superclass catches and a following successful APDU; trace-budget state must not alter behavior. Hardware regression done: `tools/test-exception-field-physical` passed on fresh-boot telemetry and normal images on 07E7, with all four field kinds traced (`20261212-0937-rv30-exception-field-physical`); awaiting independent review. [R30](docs/archive/review_20261106.md#r30--p2-hardware-exception-diagnostics-assume-every-exceptions-first-field-is-a-short)

## Performance

- [x] Reprofile the XOR control and interpreter fetch/decode phases. On EE11,
  normal max_crypto measured 1.48 ms per XOR operation against the archived
  1.46 ms. Diagnostic fetch plus decode accounted for 12.3% of sampled time
  at 50 repeats and 15.5% at 500 repeats (`20261212-2030-xor-profile-results`).
  See the [November measurements](docs/archive/jcvm-bytecode-performance-20261122.md)
  and [follow-up](docs/archive/review_VMperf_second_pass_20261122.md).

- [ ] **PERF-20261110-05 — Constant-time heap handle lookup.** P2. Owner: HARD-01.
  Tried under RV-17 (`20261211-0645-rv17-heap-graph-measure`): an indexed
  `std::vector` gave a 4.5x emulator speedup but under 2% hardware latency
  change at N=64..512, so it was reverted. Reopen only with a hardware
  workload where lookup dominates, or for the RAM saving.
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

- [x] **PC-FS-DEFRAG-20261212 — Emulator flash store thrashes after transactional churn.** P3; owner: EMU-01.
  In `tools/test-execution-budget-vpcd`, after INS 01 increments a persistent counter inside a transaction for 2 s, every later write of one 19-byte record logs `CHOUPI:FS_OUT_OF_FLASH` (about 40 times per run) and the defragmenter alternates between sectors 2 and 3, while sectors 0 and 1 stay full of invalid records (`next_block` 16376/16378, valid 107/0) and are never chosen (`choupi/os/src/fs/mod.rs` `write`). Intermittently a later applet command then fails with `6F00`: twice for INS 0C after the INS 09 cases (`artifacts/logs/execution-budget-vpcd-20261212T120011Z.log`), not in two later reruns. The RV-47 APDUs run before INS 01 to stay deterministic (`20261212-1303-rv47-abort-references-physical`). ARM uses a different store.
  Closed (`20261212-1330-pc-fs-defrag-close`): not a defect. Each `edit_at` appends a 19-byte copy, so
  INS 01's 2 s loop refills a 16 KiB sector about every 860 edits.
  `FS_OUT_OF_FLASH` is the trace `available_sector` prints before `write`
  defragments; the defragmenter clears the sector with no valid data, and the
  reverse stable sort reaches 3 or 2 before 1. Sectors 4/5 are the applet and
  defrag sectors. The `6F00` did not recur: five runs from clean `ec125790`
  with the old order (INS 0C after INS 09) all pass. The failing run came from
  the marker-bisection session on modified fixture source.
- [ ] **PERF-20261110-08 — Reduce PC FS write amplification.** P3; owner:
  EMU-01. `FileSystem::edit_at` (`choupi/os/src/fs/mod.rs`) appends a full copy
  of the record for every edit, and `Sector::lock` scans every outstanding
  lock linearly (16-bucket set; FS file set uses 32 buckets). After 02–03
  land, re-measure; only optimize if compaction or lookups still dominate VPCD
  APDU time. Acceptance: native FS bench (patch in the artifact folder above)
  and `fs::` tests pass with before/after numbers.
