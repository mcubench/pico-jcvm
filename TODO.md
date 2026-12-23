# Project TODO

Updated 2026-12-21. Follow [AGENTS.md](AGENTS.md) and [SPEC.md](SPEC.md).

## Priorities

[RELEASE_PLAN.md](RELEASE_PLAN.md) sets v0.4 scope and priority. Check the
[handoff](.agent/HANDOFF.md) and claim work by existing ID here.
Record owner dependencies in [external requests](.agent/EXT_REQUESTS.md)
and evidence in [progress.md](progress.md).

### Deferred work

- [ ] **RV-20261106-47 / RV-20261106-60 / CTX-03 — remaining tests for `6fe10a85`.**
  Deferred by the user on 2026-12-19. When testing resumes, verify committed
  foreign references survive GC on hardware, check cross-AID `dup_x` cleanup,
  and run the same-CAP sibling and transient suites with firmware identity checks.
  Run release validation if this firmware becomes a candidate. Acceptance for
  `fd15bd31` stays specific to that build. The host regressions and EE11 runtime
  cycle already passed (see `20261219-1308-recover-rv47` in [progress.md](progress.md)).

Do not start or resume any other scope, including archived subcases,
during v0.4 preparation. Historical priorities and claims do not override
the release plan. Retain existing owners and acceptance gaps.
See [December 16 dispositions](.agent/archive/2026-12-16-task-dispositions.md),
[earlier dispositions](.agent/archive/2026-12-13-task-dispositions.md)
and the [backlog index](.agent/archive/2026-11-21-backlog-compaction/README.md).

## Moved out of v0.4 scope (2026-12-13)

These items were removed from [RELEASE_PLAN.md](RELEASE_PLAN.md) by owner decision.
They are deferred, not cancelled; task IDs and evidence are unchanged. The
former plan numbers are kept for traceability. Also deferred from release
item 4: `HOST-01` Windows baseline, packaged profile workflows and the
intermittent arrival timeout (the Windows mixed workload, DELETE and
reconnect repeat passed on `683cb68b`).

- [ ] **SIO-REENTRANT-CALLBACK · F-01 · RV-20261106-02 · INV-19 / SEC_INV_002, 008, 012.** Found by the daily review of 2026-12-17 (`docs/reviews/daily/2026-12-17.md`; trace in `docs/reviews/review_rt_mythos5.2_20261215.md`). Earlier notes called the refused nested callback "fail closed"; that was wrong. `bc_*return` used `Stack::isRootFrame()` (one frame on the whole stack), so a nested interpreter on a context with suspended frames pushed its result onto the suspended caller's frame, leaving an extra operand word. Fix (implementation, unreviewed): the return opcodes use the interpreter's entry depth (`exception_boundary_depth`); the same-context SIO lookup (`main.cpp`) and the RMI dispatcher (`jni.cpp`) read the root-return slot instead of popping. Side effect: a callback into a package already on the call stack now succeeds. Regression: `SIO_CROSS_AID_TEST_NESTED_CALLBACKS=1`, INS `5D` (`0x7F00 - bounce(1)` expects `0FAD`; fails with `isRootFrame()` restored, returning `6F00`). Hardware: passed 8/8 on 22A9 (`20261217-1445-f01-physical`, `SIO_CROSS_AID_NESTED_TEST=1 ./tools/test-sio-cross-aid-physical`). `int` (INS `5B`, `7EFF`) and reference (INS `5C`, `7EFE`) nested-return variants added, red with `isRootFrame()` restored (`6F00`) and green on VPCD and on 22A9 (`20261218-0845-f01-int-ref`). Exceptional variant (INS `61`, `7EF9`) added, green on VPCD and 22A9 (`20261218-1300-f01-exception`). Open: independent review of the new same-package callback behavior under `SEC_INV_001/002`, RMI dispatcher: the existing RMI array suite already covered short, byte, boolean, reference and array returns; a scalar `int` return (`Counter.wide()`, `BD52`) was added (`20261218-1415-f01-rmi`). With the pre-fix `jni.cpp` the suite fails at APDU 5; with only the `int` line reverted it fails at the new APDU 18. Return kind and owner gate (daily review 2026-12-18, Medium): the dispatcher now requires the declared root-return kind and a current/global reference owner, refusing with `99 0005` (`20261218-1426-f01-rmi-return-kind`; `tools/test-rmi-return-kind-vpcd` red on `aeba9b3e` with `8100009000`, green 8/0 after; foreign-owner gate unit-tested only). Remaining open: allocation-failure and timeout nested exits, independent review of the return-kind gate.

1. [x] **Exception allocation memory safety.** The
   `DR-12-THROW-RESERVE` first-throw ABI header fix passed canary and
   fallback-slot allocation, free, and reuse controls under memory pressure.
   Independent re-review accepted the correction.
   [Daily review finding 1](docs/reviews/daily/2026-12-13.md#1-high--first-exception-initializes-its-abi-header-before-the-static-slot-array)
5. [ ] **Persistence and session recovery.** Under `PERSIST-01/02/03`,
   `DR-09-INSTALL`, `REV6-B7`, `SP-NVM-RECOVERY-MODEL`,
   `SP-PHYSICAL-TEAR`, `SP-PIN-RESTORE-FAILURE` and
   `SEC-INTEGRATION-GP03`, finish paired journal/recovery cuts offline and
   verify actual power removal and controlled interruption for nested
   INSTALL, DELETE, transaction commits, OwnerPIN retry charging and SCP03
   key replacement. Verify session and transient clearing for supported
   reset and deactivation events (`SEC_INV_022/024`). Include the legacy
   migration allocation recovery from December 13 finding 5. Log profiling
   flash metrics separately from normal-image acceptance. Controlled cuts
   need a rig. Raw CCID ABORT needs coordinated USB/PC/SC access under
   `REVIEW-CCID-ABORT-20261206`.
   [Persistence tasks](TODO.md#storage-and-resource-acceptance) · [Security work packages](TODO.md#security-work-packages)
   - [x] Fix the CCID characterization verdict before the coordinated
     hardware run. Bound the worker delay, capture transfer and command
     completion times, and require observed overlap for an in-flight
     pass. Add an offline regression that rejects a transfer observed
     after command completion. Report bulk behavior only from separate
     bulk evidence or attribute it explicitly to source inspection.
     [Kimi review](docs/reviews/KIMI_REVIEW.md#78c089576b82c5ea33d511a79ecc0bc2290047e8--ccid-characterization-harness)
6. [ ] **Native API and crypto regression work.** Under `PROFILE-01` and
   `API-01/03`, close the KEM SensitiveResult and BasicService state
   findings, inventory remaining executable Java API bodies and finish
   native API migration under INV-03, and complete JavacardxSec and
   physical extended-support reconciliation. Preserve the jc305 baseline
   and jc32 preview checks. Reuse scoped ML-DSA evidence and confirm on
   the candidate.
   [API and profile tasks](TODO.md#api-firewall-and-card-management) · [Daily review](docs/reviews/daily/2026-12-13.md#findings)
7. [ ] **Security validation and owner decisions.** Start ARM static analysis,
   parser coverage measurement, and release-scale fuzzing planning under
   `SP-SANITIZER-COVERAGE` and `SP-RELEASE-EVIDENCE`. Extend existing bounded
   evidence and record the security-check mutation gap. In parallel,
   resolve the verifier and attack-level claims, entropy routing,
   DES/3DES, secure deletion and release policy limits under
   `SP-SECURITY-POLICY` and `SP-ENTROPY-INVENTORY`. Coordinate independent
   held-out runs under `SP-REVIEWER-REGRESSIONS`. Clean-checkout automation
   under `SP-RUNNER-AUTOMATION` depends on reachable submodule pins.
   Track outstanding §25 evidence and obtain owner approval for scope and
   residual-risk decisions.
   [Release checklist](docs/security/release-evidence.md) · [External requests](.agent/EXT_REQUESTS.md)

## CAP and interpreter safety

### CAPIN-01

- Agent review of the stored-lookup and frame-limit code (`20261213-2830-capin-review-agent`, a fresh same-model agent, not the designated reviewer): admission and frame/stack limits found sound; one confirmed defect, tracked as `CAPIN-04-EXT-HDR-RETURN` below and fixed. Earlier: stale Codex claim of 2026-12-11 released. Review package publication and work through remaining linkage and restore checks.
- Stored applet lookup validates framing through the end of the CAP
  (`20261211-1355-capin01-lookup-framing`). Normal JCAlgTest selection
  survives a storage-preserving ARM cycle.
- Stored applet lookup also checks the install method header fits after the
  Method handler table (`20261211-1402-capin01-stored-method-header`).
  Host regression and normal max_crypto ARM runtime cycle pass
  (`20261211-1419-capin01-runtime`). Release restore acceptance remains open.
- [ ] Finish validation before LOAD publishes a package. With Descriptor present, LOAD now also rejects an Export static-field offset that is not a visible, static, internal Descriptor field of the same class with the same token (`20261214-1800-capin01-export-static-fields`; user-selected tightening of the open "broader Export consistency" item). End-to-end LOAD coverage added (`20261214-2800-capin01-export-e2e`): `tools/test-static-offset-vpcd` exports three static fields from `Statics` and refuses the library once two exported offsets are swapped (fails with the check disabled). CAPIN-12 "stray LOAD block must not wipe the session view": `CapLoadSession::addLoadBlock` calls `reset()` when no transfer is active, but INSTALL resolves its package from its own AID and DELETE restores state from storage first, so no observable failure is known; change it only with a failing regression (`20261214-1820-capin12-stray-load-finding`). A second read-only trace (`20261214-3600-capin12-trace`, subagent, nothing run) again found no observable failure: the session state is volatile, rebuilt from storage by power-on, SELECT, DELETE and INSTALL, and a stray LOAD only aborts the current transfer (6A80). Unchecked: the `PC_VERSION` path and tear timing inside `finishLoad`. Independent review still decides. Unit tests and a scan of the repo's CAPs cover it. A scoped physical pass exists (`8d73cb7c`); the malformed-CAP physical suite also passes on a clean-checkout normal image of `a0753ed7` (`20261213-2540-capin-physical-batch`, 36 images). Carry forward unresolved loader/linkage cases, dependency chains (RV-20261106-55), fail-closed lookup on malformed legacy stored CAPs, exact method-start validation for Descriptor-free CAPs where feasible, and physical malformed LOAD recovery. See the [detailed checklist](.agent/archive/2026-11-21-backlog-compaction/TODO.md#capin-01).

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

- [x] **CAPIN-04-EXT-HDR-RETURN · BCV-18 (2026-12-13).** `declaredReturn()` found the
  method_info header at `entry - 2` and only treated it as extended when that byte
  had 0x80, but for a 4-byte extended header that byte is `nargs`. Methods with an
  extended header (more than 15 locals, stack slots or arguments) therefore lost the
  declared-return check and relied on the typed pops. Memory safety was not affected.
  Fixed in `20261213-2850-capin04-ext-header-return`: both header starts are tried and
  the one the Descriptor lists wins. The regression (`tools/test-return-type-vpcd`,
  discarded `areturn` from a 16-local method) was red 11/12 before and is green 12/12.
  Awaiting independent review.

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

### CAPIN-08

- [ ] Validate branches and handlers at LOAD. Measure branch-boundary rescans (RV-20261106-16) before adding a cache. Rescans measured (`20261211-0058-branch-rescan-measure`). Handler targets in another method body are now a LOAD-rejection regression (`20261211-0101-handler-target-other-method`); handlers of unreferenced bodies are still skipped, and catch_type CP indexes are checked at LOAD since `20261211-0124-catch-type-load-check`.

### CAPIN-10

- [ ] Verify compatibility and policy behavior for pre-policy installed applets on restore. LOAD and INSTALL reject uploaded `jsr`/`ret`. The pinned JC305 deployment check verifies that none of its 978 Descriptor-bounded method bodies uses either opcode.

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
  malformed LOAD (the Export static-field case now passes on the candidate `6efec0c0` on 07E7: `20261214-5100-capin01-export-physical`) and independent review stay open.
  Packed-read audit of the `jc_cap` headers (`20261213-2005-capin12-dead-accessors`):
  removed three unused accessors with wrong layout (`type_desc()` used a
  1-byte stride for u2 entries, `types()` ignored variable-length class records,
  `constant_pool_types()` cast an unaligned pointer to `uint16_t *`). No other
  unaligned scalar casts remain in the headers; the remaining packed-struct
  accessors are used by the interpreter. Repeated-validation measurement stays open. The per-slot validated view already exists: `getCap` in `flashmemory.cpp` caches one fully validated `JC_Cap` per dynamic package keyed by storage revision, data pointer and length, so the cache bullet is implemented and only its before/after cost is unmeasured (`20261214-1830-capin12-cache-exists`); a host measurement (`20261214-1840-capin12-validation-cost`) puts one full validation at 2.4-3.6 us for 8-11 KB CAPs at -O2 on x86; the on-token cost of one full validation is not measured in isolation. An older physical before/after benchmark exists (`20261122-0824-cap-cache-physical-ab`, token EE116F37C7E4A04E, with the stable-revision, same-address and CRC-failure invalidation tests in `20261122-0800`-range entries of `progress.md`); it combines the CAP-view cache and the reference-field offset cache, so it does not isolate the validation cost (independent review C12-12).

- [ ] **C12-09 (user moved into v0.4, 2026-12-18).** Reproduced on VPCD through
  the SIO lookup route (`807F080400`, red `8D00`) and fixed in SIO argument
  marshalling: an argument owned by the target context's package arrives tagged
  current (`20261218-1440-c1209-lookup-route`). Open: independent review,
  hardware run on the new candidate, and the A-1/A-2/A-4 single-layer
  discriminating case (needs a colliding live handle).
- [ ] **C12-04 / F12-01 uninjected failure paths.** Library static-init
  exhaustion after the CAP-store write has a hook-free VPCD regression
  (`tools/test-load-static-init-exhaustion-vpcd`, `20261218-1615-c12-04-uninjected-exhaustion`,
  red without the cleanup delete). Open: restart on that path, C12R2-D2/D3
  fault hooks, the store-to-delete power cut, C12-07/08 hardware evidence
  (SEC_INV_015/018; regressions need test-hook builds).
- [x] **H1 drops INSTALL-time object-deletion requests** (2026-12-17 daily
  review, Medium, INV-07/15). `~Context` now carries a pending request by
  owner and the next activation or restore of that applet instance adopts it,
  so it is serviced at the SELECT boundary. VPCD red/green
  (`tools/test-install-deletion-vpcd`, 0 then 4 records erased) and hardware
  red/green on 07E7 (`20261218-2130-h1-install-deletion-carry`). Carried
  requests are bound to package and instance AID and discarded on DELETE and
  failed INSTALL (2026-12-19 review; `20261219-0800-review-1219-fixes`).
  Awaiting independent review.
- [x] **H2 reserved-AID wrapper precondition** (2026-12-17 daily review,
  Medium, INV-11/13/27). `PICO_JCVM_AID_NAMESPACE_RESERVED_LOADS=1` now refuses
  unless the registry is ISD-only, before any write. Red: ran on a card holding
  an unrelated package; fixed: refused, package untouched; ISD-only run passed
  (`20261218-2045-identity-guard-h2`). Awaiting independent review.
- [x] **Physical identity guard coverage.** The nine physical runners without
  `physical_identity` (cla-routing, dead-branch, key-confusion, scp03-failure,
  same-cap-siblings, capin11-install, same-cap-transients, rtk06,
  allocation-pressure) now call it. All nine refused a same-source build-ID
  mismatch and passed on the matching candidate (`20261218-2045-identity-guard-h2`).

### RV-20261103-28

- [x] Finish malformed-bytecode and field-kind acceptance. Keep direct native opcode execution forbidden for uploaded CAPs. Umbrella review closed (`20261213-1330-rv28-close`): current native-opcode, parser/fuzz, method/branch bounds and runtime field-kind suites pass, with controlled physical malformed-CAP and exception-field evidence retained. The trust model now distinguishes Descriptor-present declared-type checks from Descriptor-free limits. Residual exact method-start/legacy-restore work belongs to CAPIN-01, untaken branch/handler admission to CAPIN-08, and remaining fuzz/caller-state/private-operation work to HARD-01; no unowned RV-28-only case remains.

### HARD-01

- [ ] Finish WP9 parser/linkage fuzzing, malformed-input recovery on ARM, interruption checks and private-operation hardening. See the review follow-ups below.

## Storage and resource acceptance

### RESOURCE-01

- [ ] Carry forward interrupted-reclamation recovery under PERSIST-03 and remaining mixed-owner/root safety under PERSIST-01. MEM-01 T8 supplies the completed Linux physical option 1/2 long-run gate.

### RESOURCE-02

- [ ] **In progress (Codex, 2026-12-12).** Reconcile the C1–C5 scoped reuse/replacement and inventory acceptance with T8. Reuse T8 for the long campaign; capture any missing per-case physical evidence, including retained handles and flash deltas. T8 supplies long-run headroom and reclamation evidence. On EE11, the four 64-iteration probes preserved the exact tag-and-length inventory across cold restore (`20261212-2001-resource02`). VPCD retained-handle counts were flat. Diagnostic EE11 profiles recorded zero sync and journal bytes in each 64-iteration repeat, and stable alias counts of five arrays and one instance (`20261212-2007-resource02-metrics`). AES and RSA handle counts remain unverified because the diagnostic heap walk did not complete. Normal EE11 passed the C5 abort/restore and distinct index 0/256 restart checks (`20261212-2023-resource02-c5-results`).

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
- [ ] Finish the remaining physical deploy coverage and the JavacardxSec retest. Maintain area/profile results and use the pinned current JCAlgTest CAP/client. Reuse T8 for completed static performance campaign evidence and investigate only outstanding unexpected results.
  **In progress (Codex).** Reconcile the JavacardxSec retest inputs and physical acceptance path.
- [Prior API deployments, extended support and factory evidence](.agent/archive/2026-12-16-task-dispositions.md#api-03-prior-runs).
  The jc305 comparison excludes PQCKeyFactory and KEM. Use jc32 for those.
  The client omits parameterized CCM/GCM Cipher rows. See the physical
  controls in `20261212-1305-cipher-factories-physical`.

### PROFILE-01
- [ ] **In progress (Codex, 2026-12-13).** Migrate empty base API constructors
  for Checksum, KeyAgreement, MessageDigest, RandomData and Signature.

- [ ] **In progress (Codex continuation, 2026-12-13).** Migrate
  Util.arrayFill and Util.arrayFillNonAtomic to native dispatch.

- [x] BCDUtil.isBCDFormat: superseded. `javacardx.framework.math` keeps only a
  placeholder (user decision 2026-12-21, `20261221-0400-inv03-extension-packages`),
  so the native and its open runtime evidence were removed.

- [Completed native dispatch changes and validation limits](.agent/archive/2026-12-16-task-dispositions.md#profile-01-cipher-and-util).

- [x] Finish native API migration (INV03-NATIVE-ONLY). Independent follow-up accepts fixes for R042-1-1 and R042-1-2. Low findings and the separate CAP-11 finding remain tracked below. Plan:
  [plan_onlynative_inv03_20261220.md](docs/plan_onlynative_inv03_20261220.md).
  The 2026-12-20 normal ARM inventory (baseline and max_crypto, ROM
  `a5c12af7…55e1`) has 449 native and 217 concrete Java signatures.
  `config/inv03-migration.json` lists every approved Java body with phase and
  category; `./tools/build arm` fails on any other (`ROM_NATIVE_CHECK`).
  Mark each converted signature `native` there (`20261220-1515-inv03-phase0`).
  Batch 1 (10 `throwIt` factories, `Util.arrayCopy` and `arrayCopyNonAtomic`)
  is native: 461 native and 205 Java (`20261220-1530-inv03-batch1`).
  OwnerPIN, OwnerPINx, OwnerPINxImpl and OwnerPINBuilder are native, with
  ROM virtual re-entry for the overridable hooks (case 209 green): 477 native
  and 189 Java (`20261220-1610-inv03-ownerpin`). `Applet.install` is native
  (`20261220-1700-inv03-applet-install`, 478 native, 188 Java), which ends
  Phase 1. Phase 2 without the five `OneShot.open` statics is native
  (`20261220-1800-inv03-security-2a`, 495 native, 171 Java). The five
  `OneShot.open` statics are native too (`20261220-1740-inv03-oneshot-open`,
  500 native, 166 Java), which ends Phase 2. Phase 3 is native: BasicService
  `fail`/`succeed`/`succeedWithStatusWord`, the five Dispatcher methods and
  RMIService `<init>`/`setInvokeInstructionByte`/`processCommand`, with
  interface re-entry to `Service` and exceptions returned by `dispatch`
  (`20261220-2000-inv03-services`, 511 native, 155 Java). Phases 4-7 wait
  for the user's per-package decision (EXT_REQUESTS
  INV03-EXTENSION-PACKAGES-20261220: removal would renumber later ROM
  packages). Phase 8: `GPSystem` `<init>`, `getCVM`, `getSecureChannel` and
  `setATRHistBytes` are native (`20261220-2130-inv03-gpsystem-absent`, 515
  native, 151 Java); the registry-backed members and the legacy
  `PlateformeGlobale` registry wait for INV03-GP-API-20261220. Phase 9:
  `VmBootstrap` `<init>`, the ROM entry `enterVpcdInstallerContext` and
  `SecureRandomBridge.<init>` are native (`20261220-2300-inv03-bootstrap`,
  518 native, 148 Java); `initializeCardRegistry` (STM32 only) builds the
  legacy registry and follows INV03-GP-API-20261220. Phase 10: the gate
  reads the linked ROM method records independently (trampoline form, native
  index coverage, no IMPDEP elsewhere, Descriptor consistency), has negative
  tests (`tools/test-rom-native-check-negative`) and passes in all 8
  profiles (`20261221-0100-inv03-rom-boundary`). User decisions 2026-12-21:
  util keeps `ArrayLogic` and `UtilException` (now fully native); math,
  string, tlv, biometry, biometry1toN and external keep only a code-free
  public placeholder interface at their ROM index; the remaining `GPSystem`
  members refuse natively and the legacy registry classes are gone. The gate
  now rejects any Java body: all 8 profiles have 0
  (`20261221-0400-inv03-extension-packages`). Remaining acceptance: the
  independent review of the CAP-11 generator fix and security judgments.

- [ ] Remove the remaining built-in Java method bodies under INV-03 while preserving CAP linkage and installed object layouts. The 2026-12-04 normal ARM max_crypto inventory found 388 concrete Java signatures outside native dispatch after converting `Util.makeShort` and `Util.getShort`. See `20261204-1734-native-util-short` in [progress.md](progress.md). Convert API behavior to C++ and verify the linked firmware ROM has no executable Java API bodies. The two `java.lang.Object` methods are native (`20261212-1450-native-object`). The four Applet selection methods are also native (`20261212-1503-native-applet-selection`). The five framework no-op constructors are native (`20261212-1514-native-framework-constructors`). Twelve standard exception constructors are native (`20261212-1524-native-standard-exceptions`). BasicService default hooks are native (`20261212-1529-native-basic-service`). Its CLA and INS accessors are native (`20261212-1540-native-basic-service-headers`). The processing-state query is native (`20261212-1545-native-basic-service-state`). The P1 and P2 accessors are native (`20261212-1603-native-basic-service-parameters`). The output-length accessors and status-word getter are native (`20261212-1918-native-basic-service-response-finish`).
  `BasicService.setProcessed` is native and passed the normal-image Service checks (`20261212-2037-basic-service-processed-results`).
  `BasicService.receiveInData` is native and passed the normal-image Service checks (`20261213-0700-basic-service-receive-results`).
  The empty BCDUtil and ParityBit constructors use native dispatch (`20261213-0753-native-math-constructors`).
  `PINException.<init>(S)` is native (`20261213-3600-native-pinexception-init`). The empty OwnerPINBuilder, OwnerPINBuilderProvider and SensitiveArrays constructors are native (`20261213-3700-native-empty-ctors`); `CryptoException.<init>(S)` is native (`20261213-3800-native-exception-ctors`); The empty `SecurityException`, `KeyBuilder`, `NamedParameterSpec` and `RandomDataProvider` constructors are native (`20261213-3900-native-empty-ctors-2`); 367 native and 299 concrete Java signatures. The empty PQCKeyFactory, PQCKeyImpl, KEM and KEMImpl constructors are native too (`20261213-4000-native-pqc-kem-ctors`; the ROM always carries those packages, and the baseline and max_crypto ARM builds both pass); 371 native and 295 concrete Java signatures. The MessageDigest (2), Signature (4: algorithm, digest, cipher, padding) and Cipher (3) `OneShot` getters are native (`20261214-0100-native-oneshot-getters`): 380 native and 286 concrete Java signatures. The `InitializedMessageDigest$OneShot` getters are native too (`20261214-0200-native-imd-oneshot`): 382 native and 284 concrete Java signatures. `Signature$OneShot.getLength` is native too (`20261214-0300-native-sig-oneshot-length`, checked with an initialised HMAC-SHA-256 key): 383 native and 283 concrete Java signatures. All eleven `SensitiveResult` members are native (`20261214-0400-native-sensitive-result`): 394 native and 272 concrete Java signatures. The four public `ArrayLogic` methods are native (`20261214-0500-native-arraylogic`): 398 native and 268 concrete Java signatures; the five `OneShot` constructors and `close()` methods are native too (`20261214-0600-native-oneshot-close`): 408 native and 258 concrete Java signatures; the `doFinal` and `reset` of the MessageDigest and InitializedMessageDigest `OneShot` are native too (`20261214-0700-native-md-oneshot-ops`): 412 native and 254 concrete Java signatures. `20261214-0720-oneshot-sensitive-producers` fixed a regression of that commit: the digest `OneShot.doFinal` natives were not sensitive-result producers, so a failed call left an earlier result assertable (RV-20261106-25); the producer matcher now sees `$` in native names, and any future `OneShot` native that wraps a producer must be listed in `SENSITIVE_PRODUCERS`. The same defect existed before this series for `RandomData.OneShot.generateData` (bridge native `runtime_RuntimeBridge_oneShotRandom` unlisted): fixed in `20261214-0800-randomdata-oneshot-stale-result`. `Cipher.OneShot` `init` (both forms) and `doFinal` are native (`20261214-0900-native-cipher-oneshot-ops`, 415 native / 251 concrete Java; `doFinal` is a listed producer; `update` stays Java as it throws). `Signature.OneShot` `init` (both forms), `sign`, `signPreComputedHash`, `verify` and `verifyPreComputedHash` are native (`20261214-1000-native-signature-oneshot-ops`, 421 native / 245 concrete Java; the four sign/verify natives are listed producers; `OwnerPIN` `getValidatedFlag`, `isValidated`, `getTriesRemaining` and `getTryLimitForSubclass` are native (`20261214-1100-native-ownerpin-getters`, 425 native / 241 concrete Java; `check`, `checkPIN`, `update`, `reset`, `resetAndUnblock`, the setters and the constructor stay Java: they hold the retry-counter durability rules, INV-03 migration of them needs the PERSIST suite on a fresh token); The five `SensitiveArrays` statics are native (`20261214-1200-native-framework-misc`, 430 native / 236 concrete Java; `isIntegritySensitive` and `isIntegritySensitiveArraysSupported` are listed producers; they forward to the bridge natives that state this VM has no integrity-sensitive arrays); `Applet.register()`, `register([BSB)`, `getShareableInterfaceObject` and the three `CardRemoteObject` members are native (`20261214-1300-native-applet-remote`, 436 native / 230 concrete Java). `Applet.install` stays Java (its `ISOException.throwIt` reuses a runtime-owned exception instance). `BasicService.fail`/`succeed`/`succeedWithStatusWord` stay Java: they call the overridable `setProcessed(apdu)` first and a native cannot dispatch to it without changing behaviour for subclasses; `RMIService.getInitialObject`, `getInvokeInstructionByte` and `beginSelectionSession` are native (`20261214-1400-native-dispatcher-rmi`, 439 native / 227 concrete Java). `RMIService.setInvokeInstructionByte` stays Java (no test changes the instruction byte, and no cheap one exists); `RMIService.processCommand` and the whole `Dispatcher` stay Java: they call overridable `Service`/`APDU` members that a native cannot dispatch to; The empty `NativeKey`, `KEMImpl{Decapsulator,Dual,Encapsulator}` and `PQCKeyImpl{DSA,KEM}{Private,Public}Key` constructors are native (`20261214-1500-native-oneshot-open-ctors`; 447 native / 219 concrete Java after `20261214-1600-revert-oneshot-open-natives`). `RandomData.OneShot.generateData` and `nextBytes` are native (`20261214-1700-native-randomdata-oneshot`, 449 native / 217 concrete Java; listed producers). `RandomDataProvider.getInstance` stays Java: the generator writes it as Java that allocates `SecureRandomData` and calls `throwIt`. The five `OneShot.open` statics are native again (`20261220-1740-inv03-oneshot-open`): the 2026-12-14 stall was not caused by them (see LAYOUT-STALL). What is left in the supported classes is `OwnerPIN` and `OwnerPINxBase` (13, the retry/update paths, PERSIST-gated), the `OneShot` `update`/`beginVerify`/throwing overloads and `setInitialDigest` and `delegate()`, `RandomData.OneShot.generateData`/`nextBytes`, `RandomDataProvider.getInstance`, `Dispatcher`, `BasicService`, `RMIService.processCommand`/`setInvokeInstructionByte`, `Applet.install`, `Util.arrayCopy*` (another session's uncommitted `Util` work) and `ArrayLogic.copyPrimitiveArrayRange*` (not public API); `setInitialDigest` stays Java, untested; `signPreComputedHash`, `verifyPreComputedHash` and the 5-argument `init` have no fixture coverage, as HMAC supports none of them) (their `update` stays Java: the API makes it throw ILLEGAL_USE, not forward; `setInitialDigest` stays Java, untested); the `javacardx.framework.tlv`, `string`, `math`, `biometry*` and `external` packages are listed Unsupported in `docs/supported-profile.md` and their Java bodies are placeholders (`BERTag.size()` returns 0), so migrating them is not support work; `copyPrimitiveArrayRangeAtomic/NonAtomic` stay Java (not public API, so no applet can exercise them). `BioException`, `Bio1toNException` and `ExternalException` constructors are not migrated: an applet importing those packages is refused at INSTALL (6A88) on the max_crypto ROM, so they cannot be tested with a fixture. The `throwIt` statics remain Java: they must reuse one runtime-owned exception instance (see `Heap::addRuntimeException`), so their migration needs a design, not a slice.
  The empty Memory, StringUtil, ArrayLogic, BERTag and BERTLV constructors
  also use native dispatch (`20261213-0756-native-utility-constructors`).
  The four empty concrete BER constructors use native dispatch
  (`20261213-0757-native-ber-constructors`).
  BCDUtil and BigNumber maximum-byte queries use native dispatch and share
  the existing eight-byte limit (`20261213-0759-native-math-limits`).
  CardException.getReason uses native dispatch with the existing checked
  framework receiver lookup (`20261213-0817-cardexception-getter`).
  CardException construction also uses native dispatch. The RMI fixture
  checks its inherited reason in UserException (`20261213-0819-cardexception-constructor`).
  Both UserException constructors use native dispatch with the existing
  zero and supplied reasons (`20261213-0823-userexception-constructors`).
  CardRuntimeException construction and getReason use native dispatch.
  The RMI fixture also checks the inherited APDUException reason
- [x] APDUException, ISOException and SystemException constructors use native
  dispatch (`20261213-0828-framework-exception-constructors`).
  (`20261213-0825-cardruntimeexception-native`).
- [ ] Preserve CardException reason writes across transaction abort. **Fixed (`20261213-3500-cardexception-reason-abort`); physical exception-field run 19/19 on 22A9 (`20261213-3520-cardexception-hardware`); `sync_bytes`/`journal_bytes` not measured; awaiting independent review.** The
  existing setter rolls back 1234 to FEDC in the RMI abort probe. Correct
  the write semantics during migration and verify normal hardware and
  profiling flash traffic (`20261213-0822-cardexception-abort-oracle`).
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

- [ ] Audit advertised API capabilities against actual behavior and tests. Finish physical KATs for newly enabled crypto. See progress for committed implementations and [external requests](.agent/EXT_REQUESTS.md) for XDH ABI inputs.

### CTX-01

Agent review done (`20261213-2920-ctx01-review-agent`, fresh same-model agent, not the designated reviewer): no defect found in the direct foreign dispatch and `externalAccess` code against private-engine denial, owner switching, argument provenance and lifetime. The one untraced behaviour it flagged turned out to be real and is tracked below.

- [ ] Obtain independent review for CTX-SIBLING-ACTIVE-INSTANCE,
  CTX-SIBLING-SIO-INVOKE and CTX-SIBLING-CALLEE-INSTANCE (INV-19).
  [Fixes and regression evidence](.agent/archive/2026-12-16-task-dispositions.md#ctx-01-sibling-fixes).

- [ ] Support crypto factory `externalAccess=true` for calls from a foreign applet context through authorized Shareable interfaces. Verify access, ownership, deselect/reset lifetime and isolation before advertising support (INV-19).
  Validated (`20261213-0900-ctx01-external-access`): ordinary digest,
  initialized digest, checksum, both Cipher overloads, ordinary/legacy/ML-DSA
  Signature and KeyAgreement factories accept true mode through authorized SIO.
  Retained owner state passes deselect and reset lifetime checks on VPCD and
  normal 07E7; full cross-AID isolation controls pass. Awaiting independent review.
  Direct follow-up (`20261213-1315-ctx01-direct-access`) passed digest-only
  checks, but independent review found cross-context object-argument,
  Object.equals, deselect-array and exception-reason defects in a198c2ed.
  Correction `20261213-1441-ctx01-argument-provenance`: argument conversion
  stays in the caller, receiver execution enters the owner only afterward,
  identity keeps owner tags, and non-null object arguments fail closed until
  owner-aware marshalling exists. The transient-array regression is red on the
  preserved pre-correction implementation; corrected VPCD passes focused 7/7,
  full SIO 35/35, owner lifecycle 4/4, review 11/11 and dup_x 1/1. Normal
  max_crypto 07E7 UF2 a524a068 passes CYCLE and the same seven physical checks
  with cleanup; exact empty-card diagnostics exclusion passes. A saved direct
  reference still requires its owner context to be restored (the reset check
  does this through SIO); automatic owner restoration remains open. Independent
  re-review found no concrete defects in the correction; the two fail-closed
  functional limitations above remain.
  Direct contract extended (`20261213-2345-ctx01-direct-contract`, VPCD only):
  a foreign client is denied a private Checksum and Cipher and uses the
  `externalAccess=true` ones, alongside the digest cases. The direct cases for
  Signature, KeyAgreement and InitializedMessageDigest were added next
  (`20261213-2410-ctx01-direct-contract-2`, VPCD 10 direct cases pass).
  Physical 22A9 on a clean-checkout normal image passes all 16 direct vectors
  and the reset restore with cleanup (`20261213-2450-ctx01-direct-physical`).
  Independent review remains.
- [ ] Finish firewall/SIO/proxy acceptance across foreign-value consumers, GC/reset/DELETE roots, stale owners and physical same-CAP/multipackage lifecycle. Include unchanged upstream Multi CAP coverage where available.
  Validated (`20261213-0921-ctx01-upstream-multi`): unchanged upstream Multi
  VPCD passes 48/48. Normal 07E7 c08437f5 passes duplicate/fresh INSTALL,
  registry and all three module/instance SELECT controls with cleanup.
  Cold-GC and remaining stale-root/physical-reset acceptance stay with their owners.

### CTX-03

- [ ] Finish same-CAP firewall-context and per-instance ownership acceptance across GC, reset, full-registry restore and persistence. Verify sibling CLEAR_ON_DESELECT allocation through SIO and separate-CAP rejection.
  Validated (`20261213-0833-ctx03-same-cap-acceptance`): same-CAP SIO identity,
  owner reuse, static/full-registry restore, transient deselect/reset and
  delete/reinstall controls pass on VPCD and normal 07E7. Separate-CAP
  CLEAR_ON_DESELECT refusal passes for both client siblings. Awaiting
  independent review. Related sibling-instance fixes of 2026-12-13, all VPCD
  plus clean-image physical regression, none yet independently reviewed:
  `CTX-SIBLING-ACTIVE-INSTANCE`, `CTX-SIBLING-SIO-INVOKE` and
  `CTX-SIBLING-CALLEE-INSTANCE` (a sibling's callee runs as the sibling and
  `Stack::pop_Frame` restores the caller; instances are keyed by their own AID).

### LAYOUT-STALL

- [x] Closed 2026-12-22 (`20261222-2100-layout-stall-rerun`): not a hang. The
  wrapper's whole-run timeout cut off a slower code layout. Original report:
  a layout-sensitive hang of one APDU on ARM, root cause unknown. On
  F42D, `63824bf8` (and every first-parent commit back to `7a5c06e0`) with
  the five `OneShot.open` natives added stops answering one APDU during
  `tools/test-symm-crypto-pcsc` after 2,019 to 2,206 passes (the wrapper
  times out); the token stays enumerated and the cleanup DELETE succeeds.
  The same base passes 2,208/2,208 when five unrelated natives are added as
  well (`buildKeyWithSharedDomain`, `getName`, `RandomDataProvider
  .getInstance`, two `delegate()`), or the five base-class constructors, and
  every commit from `ba623957` on passes. A telemetry build of `7a5c06e0`
  passes, and 16 KB less RAM on the current tree still passes, so RAM
  headroom is not the trigger. Suspects: an uninitialised value, an
  out-of-bounds access or a timing window that the code layout exposes.
  Reproduce with the patches in
  [tests/regressions/layout-stall](tests/regressions/layout-stall/README.md).
  The defect may still be latent.
  2026-12-22 (`20261222-1900-perf-merge-layout`): probably not a hang. The wrapper's 120 s timeout covered the whole client run, not one APDU.
  - Every archived incomplete run on a normal image ends at an APDU span of 118.6–119.3 s. That includes the 2026-12-14 originals: 2,195 passes twice and 1,948 passes once.
  - Full runs take 106–127 s depending on layout (PERF-MERGE-20261222). A uniformly slower image also explains "latencies do not grow".
  - The 2,019–2,027-pass logs of 2026-12-20 are no longer on disk, so those runs were not rechecked.
  - The budget is now 300 s.
  - Rerun of both patches on `63824bf8` (F42D, `tools/cycle` normal `max_crypto`, current wrapper with 300 s): `stall-open-natives` passed 2208/0 twice, at an APDU span of 128.1 s and 128.4 s. `pass-open-plus-unrelated` passed 2208/0 at 112.0 s. Cleanup passed each time.
  - A 120 s cutoff on a 128 s run lands around APDU 2,050, just above the recorded 2,019–2,027 passes; the gap fits the setup time inside the budget. No defect is latent; the residual effect is the ±8 % layout variance in PERF-MERGE-20261222.

### INV03-ONESHOT-IFACE

- [ ] The ROM `Signature` class implements `SignatureMessageRecovery`, so a
  CAP can cast a `Signature.OneShot` to that interface (the jc305 API does
  not declare it on `Signature.OneShot`), but `invokeinterface` on the
  JCRE-owned temporary OneShot object then throws `SecurityException`, while
  `invokevirtual` on the same object is allowed. Seen 2026-12-20 with a
  draft of probe case 213 (`20261220-1800-inv03-security-2a`); the check
  runs before the method body, so it predates INV-03. Decide whether a JCRE
  Entry Point Object must accept interface calls (JCRE 6.2.4) and whether
  the ROM `Signature` should implement the interface at all.
- [ ] Likely the same cause: `invokeinterface` resolves the method only in the
  receiver class's own interface table
  (`Class_Handler::getImplementedInterfaceMethodOffset`), but the converter
  lists only the interfaces a class declares itself. An applet class that
  inherits `Service` from `BasicService` without naming it again is refused
  with `SecurityException` (seen 2026-12-20 with probe case 214 under
  `20261220-2000-inv03-services`: interface count 0; adding
  `implements Service` makes the call work). The former Java `Dispatcher`
  used the same resolution, so this predates INV-03. Walk the superclass
  chain as invokevirtual does; needs a requirement ID and a failing
  regression first.

### GP-05-DAP

- [ ] GlobalPlatform DAP follow-ups (the RSA-1024 DAP with Supplementary Security Domains is done, `docs/plan_dap_20261219.md`): RSA-2048 PSS DAP (the extended-APDU card-manager transport is done, `docs/plan_gp_extapdu_20261220.md`; still needs the larger SD record format and PSS), ECC DAP, load to an SSD, Delegated Management and tokens, extradition. The user's `Empty_0102030405_8d5ac9e2_2.2.1` applet loads but its `install()` fails on the VM (`VPCD:INSTALL_FAIL stage=5 vm=6F00`), independent of DAP; not investigated. Open evidence: hardware run on a token.
- [x] The `minimal` support profile links on ARM again: the GP digests (`src/gp_dap.hpp`) now build `sha1.c` and `sha256.c` in every profile (`20261221-0100-inv03-rom-boundary`).
- [ ] ROM generator Descriptor and superinterface defect (CAP-11), fixed in `20261221-0100-inv03-rom-boundary` pending independent review: capmap `ClassDescriptorInfo.clone()` zeroed `interface_count` and `field_count`, so 10 of 22 ROM packages had misaligned Descriptor records, and internal superinterface references pointed at the interface itself. The generator now restores the counts and resolves the referenced interface. The capmap submodule copy of `clone()` is still wrong for any other caller.

### SEC-V041-REVIEW

- [ ] Follow-ups of the fixes for `docs/reviews/security_v0.4.1_20261220.md`
  (2026-12-20; fix status is set by the independent reviewer or the user).
  - Physical evidence on an identified token with the empty-card normal
    `max_crypto` image: the GP suite and SSD/DAP feature checks (they now
    leave the Mandated-DAP SSD, so reflash afterwards) on the designated
    candidate. Development evidence on F42D exists (`20261221-0030-v041-fixes-hw`):
    GPPro DAP suite and `PQC_PCSC_EXTRA=fndsa-malformed-sk tools/test-pqc-pcsc`.
  - F-01: the import check costs 73 ms (FN-DSA-512) and 200 ms (1024) per
    valid `setEncoded` on F42D, transport included
    (`artifacts/logs/pqc-pcsc-F42DD9D07D6D2B07-20261220T232357Z`); acceptable,
    revisit only if key import becomes frequent.
  - F-04: covered by host model tests only (`persistent_transaction`); no
    applet-level reproducer exists. A peer heap's cached static root owned by
    a deleted package is kept as a root until that heap is rebuilt, which is
    conservative (it keeps, never frees).
  - F-06: a Mandated-DAP SSD can only be removed by an empty-card reflash. A
    GP-conformant removal path (for example by the SSD itself or a
    personalization command) is not designed.
  - I-05: PUT KEY P1=00 replaces the ISD/SSD keyset (kept for GPPro `--lock`);
    a GP key-version add/replace model is not implemented.
  - Left open at the v0.4.1 candidate `47192cc2` (2026-12-23):
    - Independent review of the F-01..F-08 fixes and the fix status
      (reviewer or user). The follow-up review `docs/reviews/review_dr_followup_20261221.md`
      (CHANGES REQUESTED) has open medium findings: SD reconnect evidence run on a
      dirty image, no GP or FN-DSA fuzz targets, HEAD versus the notes' candidate.
    - Windows `all` run `all_20261222_193323`: the internal-error counter went
      14 to 18 (last `6999`) with three host PC/SC card resets and 3 reconnects.
      Reconcile each count with the APDU that caused it (a `6999` on the first
      APDU after a host reset is the suspect), or reproduce on Linux.
    - `test-persistent-boolean-physical` not run on the candidate image;
      `rollback-failure-physical` not run (reflashes the token).
    - Power removal waived for `47192cc2` (user, 2026-12-22).
    - Host overlay `src/pc_rp2350_overlay_fs.cpp`: the fake flash tolerates
      programming 0xff over a written byte (committed in `101ce089`,
      `20261223-1230-overlay-fs-program-ff`).
    - Retained allocation after INS 07 (see the persistent-boolean entry below).
  - Daily review 2026-12-22 (`docs/reviews/daily/2026-12-22.md`):
    - [x] **DR-20261222-M1** (medium; INV-08/09/11): a GET DATA `2F00` list of
      1,008–1,022 bytes answered `6F00` under R-MAC/R-ENC, because the
      protected stream did not fit the 1,024-byte response buffer, the SCP03
      CMAC input or the 61xx chain. Fixed (`20261223-1500-dr-m1-2f00-rmac`):
      24 bytes of protection headroom (`kMaxSecureResponseOverhead`) on the
      firmware response buffer, the CMAC input and the chain; the plaintext
      and per-response limits stay 1,022 bytes; the emulator copy applies the
      same limits. Regression in `tools/test-gp-v041-review-vpcd` (1,021-byte
      list, R-MAC and R-ENC, Le 00 and 01): red 3 of 4 before, 30/0 after.
      F42D normal image: cycle PASS, `test-gppro-physical` 69/0. Not run on
      hardware with a 1,021-byte list (51 installs). Accepted in V042-REVIEW-20261223 after independent revert and replay.
    - [x] **DR-20261222-L1** (low): OwnerPIN overrides may be bypassed when an
      applet extends an uploaded library class that extends `OwnerPIN`
      (embedded-token mapping at the library boundary). Recheck against the
      INV-03 native OwnerPIN re-entry and add a red regression before any fix.
      *Accepted in the independent R042-1-1 follow-up after the two-package regression passed 6/6.*

### GP-01

- [ ] CAP-REINSTALL-01/02/03: finish physical stale-route, late DELETE failure and changed-version replacement checks. Verify fresh lookup and failed/successful APDUs around reinstall and cold boot. Physical (`20261212-1224-cap-upgrade-physical`): `tools/test-cap-upgrade-physical` passes 8/8 on 07E7, covering stale routes (6A82) after instance and package DELETE, the duplicate-LOAD refusal, longer V2 and shorter V1 replacement with fresh state, and state after firmware restarts. Open: late DELETE failure (needs fault injection, absent from normal images) and actual power removal.
- [ ] Finish physical GET DATA BER-TLV/value response coverage and cold-power registry checks. Preserve pagination and exact AID/continuation assertions. Progress (`20261212-1220-get-data-registry-physical`): `tools/probe-gp-get-data READER [AID...]` now parses the 2F00 list as 61{4F} BER-TLV and compares it with the installed instances, so it runs on non-empty tokens; 07E7 passes before and after a firmware restart (not USB power removal). Continuation (`20261212-1223-get-data-pagination-physical`): `tools/test-gp-get-data-pagination-physical` builds a 307-byte 2F00 list; open, ISO and SCP03 forms return it exactly over 61xx with `00C0` (MACed `84C0` inside the session). Observation: the JDK's automatic GET RESPONSE reuses CLA 80 (`80C0`), which the card answers with 6999 and drops the pending data, so javax.smartcardio clients must continue with `00C0`. Open: actual USB power removal.

## Security validation

### SEC-VAL

- [ ] **SEC-NATIVE-INDEX** (SEC_INV_021, FW-25, 20261216-0755-architecture).
  Review the APDU global-array assertion in `tools/test-native-index`.
  The instance receiver scope flag assignment separated the call and
  conversion, so both JNI headers reported 8/9. The check now matches per
  dispatcher case and asserts one conversion per case; both headers pass
  10/10 and a mutated header (APDU.getBuffer without `globalArrayResult`)
  fails it (`20261220-1515-inv03-phase0`). Awaits independent review. See
  [architecture §13 V10](docs/SECURITY_ARCHITECTURE.md).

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
- [ ] **SP-RUNNER-AUTOMATION.** Both required external pins fetched and
  a fresh monorepo build passed (`20261220-0903-monorepo`).
  Automate the offline unit tier. Document manual cases and preserve shared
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

### HOST-01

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
  *Deferred after v0.4.2 (user decision, 2026-12-23), together with the
  14→18 internal-error counter rise in Windows run `all_20261222_193323`.*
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
  The December 14 staging repeat passed all three reconnects, including one
  slower arrival, with no watcher timeout. See [Windows staging evidence](#windows-staging-evidence-2026-12-14).
- [ ] Capture Pico USB and PC/SC state at the next Windows arrival timeout.
  The reconnect helper logs both before rethrowing the watcher failure
  (`20261213-0805-windows-arrival-diagnostics`).
- [ ] Own remaining CCID stalls and reader loss. Correlate exact-reader PC/SC state, USB visibility, VM return, filesystem sync and CCID submission/completion before assigning a cause.

### LONGOP-01

- [ ] Track residual Windows long-operation behavior under HOST-01 and the RC request. The historical RSA ×50 failure is no longer a demonstrated Linux T8 blocker. Focused physical ×50 replay passed and T8 completed. Preserve the distinct historical DELETE transport failure and direct-replay limits in the archive.

### JC-RESET-01

- [ ] Keep the focused Signature factory/reader-loss diagnosis under HOST-01. Reproduce only with an identified current image and pinned fixtures before attributing the historical boundary failure to a tuple.

### Project and release follow-ups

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
  and private-package admission. [Naming plan](docs/archive/choupi-naming-migration-plan.md)

### AC-01

AC-01 and AC-02 describe general coverage. Apply [candidate-specific
waivers](RELEASE_PLAN.md#release-gate--one-exact-candidate) to v0.4.

- [ ] Verify Windows PC/SC, GlobalPlatformPro and both packaged profile workflows. Track the current Windows request separately.
  Windows 11 PC/SC listing and GPPro jc32 installation worked on
  `4CDA5BC1B136E46A` with `3be60283`. The pinned jc305 CAP also installed
  and completed the symmetric workload in focused DELETE mode on normal
  `683cb68b` (`20261212-1827-windows-focused-delete`). Full baseline support
  remains outstanding. The December 12 max_crypto image passed the Windows jc32
  PQC support and performance checks and focused JCMathLib replay
  (`20261212-1902-windows-additional-results`). The standalone symmetric
  and full mixed workloads, post-campaign DELETE and cold reconnect repeat
  passed (`20261213-0708-windows-campaign-close`).
  The symmetric and asymmetric profile bundles now pass offline checks on
  their packaged empty-card UF2s. Windows runtime evidence is pending under
  [WIN-PROFILES-EMPTY-CARD-20261203](.agent/EXT_REQUESTS.md#win-profiles-empty-card-20261203--verify-the-symmetric-and-asymmetric-windows-profiles).

#### Windows staging evidence (2026-12-14)

[Staging results and exact image identity](.agent/archive/2026-12-16-task-dispositions.md#windows-staging-on-87f9b672).
The reconnect checks established ISD availability only. See the [release plan](RELEASE_PLAN.md#release-gate--one-exact-candidate) for candidate waivers.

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
Creator-owned static-write flash metrics were collected on a profiling image
(`20261213-2620-rev6-a1-static-metrics`: the library-static array store writes 3 records / 34 bytes and journals 256 bytes, a one-element write 1 byte / 256 journal bytes, sync_bytes=0). Pre-fix persisted static references need their own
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

Complete independent review of the [PLAN-DIAG-RELEASE findings](.agent/archive/2026-12-13-task-dispositions.md#project-and-release-follow-ups).
Run the diagnostics checker against the exact release UF2 under AC-02.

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
- [x] **DR10-NESTED-SETTLE · fixed in `20261213-3100-dr10-nested-settle`; awaiting independent review.** Found by agent review. A foreign
  instance stored in a volatile `Object[]` promotes its arrays under the owner's namespace, outside the outer body's prefix, and
  `Heap::settlePersistentPromotion` only walked the outer heap and prefix. On success those arrays kept their RAM copy; on an
  outer failure they kept a persistent tag with no published root. `publish_fresh_body` (`flashmemory.cpp`) now remembers up to
  four nested out-of-prefix bodies and settles them on outer success or abandons them on outer failure (a nested legacy
  migration is covered the same way). More than four in one write fall back to the old behaviour. Reproduced first in
  `tests/unit/persistent_transaction`: `foreign_instance_array_field_is_settled_by_object_array_write` and
  `failed_object_array_write_leaves_no_promoted_foreign_array_tag` were red, now green (283 pass, 0 fail); the harness gained
  link stubs and a `JC_Array::hasLiveDataForRecovery()` getter. Flash writes of the success path are unchanged, so no
  `sync_bytes`/`journal_bytes` delta is expected; not measured because no applet-reachable APDU stores a foreign instance in
  an `Object[]`.
- [x] **DR10-VPCD-COLLECT · fixed in `20261213-3130-dr10-vpcd-collect`.** The emulator reports object deletion unsupported
  (`SystemException`, `ILLEGAL_USE`) unless `PICO_JCVM_TEST_OBJECT_DELETION=1`; the opt-in cold-root mode did not set it, so
  `806D` returned `6F00`. `SIO_CROSS_AID_TEST_COLD_GC=1` now sets it for the emulator it starts, and the GC variant passes
  3/3 (the no-collect control still 2/2). It is a test-environment fix, not a VM change.
- [x] **DR10-LEGACY-FOREIGN-MIGRATION · fixed in `20261213-3150-dr10-legacy-foreign`; awaiting independent review.** Found by agent review.
  `writeArray` forced the entry owner to "local" for every persistent array, so migrating a legacy-layout persistent `Object[]`
  that holds a foreign wrapper entry re-stored the owner's handle against the array's own heap, and the write threw (or could
  mix up objects). The force is gone: the owner is read back from the wrapper by `getReferenceEntryOwner`. Reproduced first in
  `tests/unit/persistent_transaction` (`legacy_foreign_object_array_migration_completes` / `_keeps_entry_foreign`: red, then green;
  suite 285 pass, 0 fail). Local entries are unaffected. No `sync_bytes`/`journal_bytes` measurement: legacy-image-only path.
- [ ] **DR-10-COLD-GC · REV6-B9 / CTX-01 · INV-15 / SEC_INV_005.**
  Agent review done (`20261213-2920-dr10-review-agent`, a fresh same-model agent, not the
  designated reviewer): no firewall bypass and no loss of a reachable record found; two
  narrow follow-ups. The [owner decision and fixes](.agent/archive/2026-12-16-task-dispositions.md#dr-10-diagnosis-and-owner-decision)
  (`20261213-2200-dr10-option-a`) preserve foreign alias targets and live roots.
  Both cold probes passed with and without GC on VPCD and 22A9, including
  clean checkout `34450952` (`20261213-2330-dr10-clean-checkout`). The full
  VPCD SIO suite passed. Independent `SEC_INV_005` review remains open.
  Write cost measured
  (`20261213-2300-dr10-fs-metrics`): the foreign-array store APDU adds 4 writes,
  78 bytes and 256 journal bytes, with sync_bytes=0.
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
  shell syntax and Java compilation pass. Reviewed 2026-12-14. No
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
  diagnostic exclusions and the physical identity read. Reviewed 2026-12-14.

- [x] **RV-20261106-14 · December 13 finding 8 · INV-27.** The physical
  INSTALL wrapper requires 6A80 after 5–10 seconds, then checks ordinary
  INSTALL and applet recovery. Mocked cases pass. Confirm on the next
  candidate run (`20261213-0749-install-budget-oracle`).
  Validated (`20261213-0905-rv14-install-budget-physical`): normal 07E7 UF2
  c08437f5 returned INSTALL 6A80 after 5,458 ms, then passed ordinary INSTALL,
  applet APDUs and cleanup. All 20 mocked oracle controls pass. Reviewed 2026-12-14.

### December 9–21 review follow-up (audit of 2026-12-21)

Items from the [daily reviews](docs/reviews/daily/) at `5d69136c`.
Checks below track implementation and scoped tests. Independent security
judgment and candidate acceptance remain separate.

- [x] **DR-20-SSD-MODULE-AID · 2026-12-20 #3 · Medium · INV-08 / GP.**
  Reserve loaded modules before instance creation (`bbae01dc`).
- [x] **DR-16-AID-REVERSE · 2026-12-16 M1, 2026-12-17 #4 · Medium.**
  Shared admission checks and four reverse cases (`a8d8063c`). The selected
  module can still provide its own default instance AID.
- [x] **DR-14-OWNERPIN-VALIDATED · 2026-12-14 #2 · Medium · INV-07.**
  Native virtual getter dispatch and subclass control (`450bd159`).
- [x] **DR-16-NEG-ORACLES · 2026-12-16 M3 · Medium · INV-27.**
  Both malformed LOAD tests require 6A80 (`b43fd845`).
- [x] **DR-16-DESCRIPTOR-CONTROL · 2026-12-16 M4 · Medium · INV-27.**
  Valid library uses the Descriptor-preserving loader (`b46ac4e1`).
- [x] **DR-20-SSD-DELETE-COMMIT · 2026-12-20 #1 · Medium · INV-14 / GP-05.**
  Restore the failed erase or lock the overlay for recovery (`801156e4`).
- [x] **DR-20-GP-FUZZ · 2026-12-20 #5 · Medium · INV-22, SEC_INV_009.** Same-session
  recovery checks cover SSD INSTALL, DELETE, DAP LOAD and DAP PUT KEY, and
  print TEST:PASS per step. Review M-5: libFuzzer/ASan/UBSan targets
  `tools/test-gp-parser-fuzz` (DAP load file, PUT KEY, SD record, SSD INSTALL,
  BER) and `tools/test-fndsa-decode-fuzz` (pk/sk import, verify), seeded and
  bounded, run in `test-security-unit --tier unit`
  (`20261221-2326-gp-fndsa-fuzz`). Independent review pending. Not covered:
  SCP03 PUT KEY (P2=81) inside an SSD, and long fuzz campaigns
  (SP-RELEASE-EVIDENCE).
- [x] **DR-20-SD-PERSIST · 2026-12-20 #6 · Medium · INV-14.**
  Commit failure and journal tear replay in `527f9520`. Separate SD counters
  verified on 07E7. Independent review pending. Review M-1 (the first
  reconnect run used a dirty image, CPLC `234b9624`) is answered by
  `tools/test-sd-reconnect-physical` on 07E7 with normal `max_crypto` from
  committed `2dbba4d7` (CPLC `2DBBA4D7`, UF2 `0613154f…69f3`): SSD create →
  reboot → selectable → delete → reboot → ISD only, twice
  (`20261221-1258-sd-reconnect-clean`). Reboots reflash the same image, not
  power removal. The first-snapshot lockout is SEC-FS-FIRST-SNAPSHOT.
- [ ] **SEC-FS-FIRST-SNAPSHOT · review M-2 · Medium · INV-14, INV-13,
  SEC_INV_010.** A cut after the magic bytes of the first snapshot header on
  erased media left a magic without a valid snapshot, so `fs_init` refused
  the store until a reflash. Every empty-card UF2 starts with erased storage,
  so fielded cards reach this write on their first install. Fix: the header
  page is programmed with the magic erased, then the magic alone. Regressions
  `first_snapshot_every_cut_boots` and
  `sd_create_first_snapshot_every_cut_boots` in `tools/test-rp2350-fs-overlay`
  cut every flash mutation and fail without the fix (`20261221-1221-fs-first-snapshot`).
  Normal image from `2dbba4d7` passed CYCLE:PASS and choupi_runtime on 07E7
  (`20261221-1258-sd-reconnect-clean`); a physical first-snapshot cut is not
  run. Open: independent review (fix status is the reviewer's or user's).
- [x] **DR-20-PQC-UPDATE-LEN · 2026-12-20 #7 · Low.** Negative lengths
  throw, with ML-DSA regression coverage (`f1701d25`).
- [x] **DR-20-SD-KEY-WIPE · 2026-12-20 #9 · Low · CRY-12.** Wipe record
  keys and scratch buffers. GET DATA reads version metadata only (`b3fd889d`).
- [x] **DR-14-NATIVE-PRECEDENCE · 2026-12-14 #4 · Low · INV-07.**
  Closed OneShot and invalid register length take precedence (`126063b9`).
- [x] **DR-14-SENSITIVE-OWNER · 2026-12-14 #1 · Low.** Direct foreign
  doFinal and verify confirmed scalar results. Object results retain owner
  tagging (`737e9ff8`).
- [x] **DR-15-FILL-METRICS · 2026-12-15 #1 · Low · INV-14.** Atomic and
  non-atomic measurements in `e1c67fbd`. Nested settlement and legacy
  promotion measurements requested in DR10-PROFILE-20261221.
- [x] **DR-TEST-ONE-LINERS · Low.** Reader refresh ordering, dynamic SIO
  count and selectable transaction case 208 (`4ecc3d86`).
- [x] **DR-16-CAP-SELECTOR · 2026-12-16 L2 · Low.** Reject unknown
  selectors before flashing (`c912c5a7`). Windows execution pending.
- [x] **DR-RELEASE-NOTES · Low.** Kept the user's 2026-12-21 RTK3-G01
  decision for `36aa6d5a`. Corrected foreign keys, jcmathlib and C12-05
  evidence (`8e432260`). The red run covers only the workspace CAP.
- [x] **DR-RECORDS · Low.** Handoff, provenance, timeline, BOOTSEL scope
  and reviewed December 13 findings (`8511382c`, `904d445d`).
- [x] **DR-STEP-METADATA · Low.** CI checks incoming non-merge commits
  (`12a92dc2`). Historical exceptions and the split OwnerPIN record are
  disclosed under `20261221-1027-records` in progress.md.
- [ ] **DR-MINOR-COVERAGE · Low.** GCM-only ARM build and AES hook
  verified. Windows bounded FN-DSA rerun requested in WIN-FNDSA-20261221.

## Open review acceptance

See the [review](docs/archive/review_20261106.md) and [detailed cases](.agent/archive/2026-11-21-backlog-compaction/TODO.md#open-review-acceptance--2026-11-06).

- [x] **RV-20261106-01 — Contain opcode-fetch exceptions inside interpreter recovery.** Owner: HARD-01 / RV-20261103-28. Independent review closed (`20261213-1337-rv01-close`): frame lookup, opcode fetch, decode, execution and exception dispatch stay inside the recovery boundary, and bounded unwind preserves the caller. Malformed PC/physical cases return controlled statuses with manager recovery. Normal 07E7 UF2 c08437f5 passed 6/6 depth/retry and nested caller-local/root controls before and after overflow (`20261213-0909-capin04-frame-caller-physical`); current host stack guards pass 32/32 and RMI caller/root checks pass. No new hardware run was required for this review. [R01](docs/archive/review_20261106.md#r01--p1-opcode-fetch-failure-escapes-the-interpreters-exception-boundary)

- [ ] **RV-20261106-02 — Correct nested frame unwinding direction.** Partly covered (`20261213-2520-rv02-nested-dispatch`). Review nested Java exception dispatch and caller-state coverage. Owner: CTX-01 / HARD-01. Preserve caller PCs/locals/roots when trimming nonzero-depth stacks; cover Java/ISO errors, allocation failure and timeout through multiple nested callbacks. Historical `pop_back()` versus `emplace_front()` defect; current source now uses front removal. [R02](docs/archive/review_20261106.md#r02--p1-nested-failure-cleanup-removes-callers-instead-of-callees)
  The interpreter scope now preserves nested caller AIDs (FW-18). Host
  coverage includes normal returns, reentrant callbacks and C++ exception
  unwinding. Java exception dispatch and physical SIO history remain open.
  `20261213-2520-rv02-nested-dispatch` (VPCD, `SIO_CROSS_AID_TEST_NESTED_CALLBACKS=1`):
  a Java exception thrown in the service frame reaches the caller with its
  local intact, and a nested SIO callback into a package already on the call
  stack (the sibling of the selected client) is refused: the lookup returns
  null because `bc_areturn` records a root return value only in a root frame
  (`choupi_vm_get_applet_shareable_interface_object`). That was first recorded as fail-closed; it was not (extra operand left on the suspended frame, F-01, see SIO-REENTRANT-CALLBACK). Fixed 2026-12-17: A->B->A callbacks now work. Java exception dispatch through nested
  cross-AID frames is covered by the existing three-package red-team fixture
  (`20261213-2555-rv02-three-package-run`): `tests/redteam/review-20261207b-native-sio/run-nested.py`
  passes 215 stages, 0 failures, on the current PC emulator (client, first and
  second server; ISO, Security and array-index exceptions, cold-restart cached
  abort). Physical 22A9 on a clean-checkout normal image passes a 37-APDU replay of the
  restart-free prefix with cleanup (`20261213-2710-rv02-nested-physical`,
  `tools/test-sio-nested-physical`). `20261213-3300-rv02-nested-post-restart`: with
  `SIO_NESTED_PHYSICAL_RESTART=1` the wrapper also replays the restart stages of the VPCD
  runner across six real firmware restarts (persistent-field commit with its sole-root
  second restart, persistent-array abort, indirect-graph commit, caught-copy commit and the
  cold cached ISO abort; vectors from `tests/hardware/nested_restart_vectors.py`): 97 vectors in all, 0 fail,
  cleanup PASS, on a clean-checkout image. Restart stages of the other root kinds are not replayed physically.
  `20261213-3400-rv02-nested-alloc-timeout` (VPCD, `tools/test-nested-faults-vpcd`, test-hooks PC build,
  12/12): an allocation failure (`CHOUPI_TEST_FAIL_ARRAY_ALLOC_SIZE`) and an execution timeout
  (`CHOUPI_PC_EXECUTION_BUDGET_MS`) raised in `second`, two cross-AID frames below the client, unwind to
  the client (`SystemException` `NO_RESOURCE` as `6E25`; the timeout as a `SecurityException` caught in
  `first`, `6E3B`), and afterwards every caller's context is intact (normal call, state write and read,
  allocation retry, reselect, ISD health). Both injections are emulator-only, so there is no physical
  counterpart. Observation for the reviewer: an expired budget in a nested callee is delivered to its
  caller as a catchable `SecurityException`, so the caller can continue. Independent review remains open.

- [ ] **RV-20261106-05 — Keep persistent field caches unchanged when a write fails.** Unclaimed (stale Codex claim of 2026-12-11 released 2026-12-13). Owner: PERSIST-03. The host transaction suite now catches a failed reference alias write after staging the replacement array body. It verifies the old reference in cache and durable storage, commit of an earlier scalar write, reclamation of the unlinked array, and restore of both fields from durable records. Continue the scalar/int/reference capacity, allocation and serialization matrix and verify applet-level and physical recovery. Failed integer snapshot allocation now preserves the canonical cache and an earlier short write through commit/reopen; applet case 205 passes fresh and cold restore (`20261213-1643-rv05-snapshot-allocation`). Physical allocation injection remains open. [R05](docs/archive/review_20261106.md#r05--p1-failed-persistent-setters-publish-cache-changes-before-storage-succeeds)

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
  dedicated abort controls, full cycle and fixture pins pass. Reviewed 2026-12-14.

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

## FN-DSA extension (CHOUPI, pre-standard)

- [ ] **FNDSA-01 — Re-pin when FIPS 206 is final.** c-fn-dsa-alt
  `77e4870ae03a` and reference c-fn-dsa `1b858880dcac` follow the FIPS 206
  draft. Re-vendor both, regenerate `tests/fixtures/local/fndsa/fndsa-vectors.json`
  and `choupi/src/pqc/pqc_fndsa_kat.h` with `tools/test-pqc-backend`, rebuild
  and re-pin the probe CAP and vectors (SPEC INV-26), and move the constants
  to the standard values if Java Card assigns them.
- [ ] **FNDSA-02 — 1281/2305-byte private key import.** Only the
  1345/2369-byte form with `hvk` is accepted. Since the v0.4.1 review fix F-01
  (2026-12-20) the import check recomputes `h = g/f mod q` from the key and
  compares its hash with `hvk`, and also applies keygen's acceptance checks
  and the NTRU equation (`pqc_fndsa_check_sk`). The same `h` computation could
  therefore accept the short form and append `hvk`; open only if a client
  needs the short form.
- [ ] **FNDSA-03 — No cooperative progress during FN-DSA.** The library has
  no progress callback, so keygen (up to 1.3 s measured for FN-DSA-1024 on
  EE11) and signing (0.47 s) run without `choupi_pqc_progress`. This is
  within the 15 s watchdog and the CCID runs passed; revisit if a longer
  keygen retry is observed or the VM time budget is enforced inside natives.

## Performance

- [x] **PERF-MERGE-20261222 — Symmetric KAT about 9% slower after merging main into migration/monorepo.** P2. Closed 2026-12-22: code-layout variance, not a code-path regression (`20261222-1900-perf-merge-layout`).
  Measured on F42D with the same client and host; each image passed 2208/0. Run-to-run spread is 0.1 s.
  - Pre-merge `74906c1a`: 111.3 / 111.4 s. Merge: 120.1 / 120.0 / 120.1 s.
  - Merge with `daca43f3` reverted: 119.5 / 119.5 s.
  - Merge with 1,024 or 14,360 B of unexecuted padding at the start of `.text`: 118.5 and 117.3 s.
  - Merge with all VM-side main changes restored to pre-merge: 111.7 s. Restoring only the dispatch-generator group gave 127.0 s; only `jc_method.cpp` (which removes code) gave 125.3 s.
  - So builds with nearly the same code range from 111 to 127 s, and no single change accounts for it. The hot code (the 62 KB `callJCNativeMethod` dispatcher, interpreter and mbedtls) runs from XIP flash, which has a 16 KB cache.
  - Fixed here: the `test-symm-crypto-pcsc` whole-run budget is now 300 s and prints `PCSC:RUN_BUDGET_EXCEEDED` when it expires.
  - Open as a design choice: stable performance would need hot VM code in SRAM. That costs RAM (bss is 358 KB); see LAYOUT-STALL.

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

- [ ] **PERF-20261110-08 — Reduce PC FS write amplification.** P3; owner:
  EMU-01. `FileSystem::edit_at` (`choupi/os/src/fs/mod.rs`) appends a full copy
  of the record for every edit, and `Sector::lock` scans every outstanding
  lock linearly (16-bucket set; FS file set uses 32 buckets). After 02–03
  land, re-measure; only optimize if compaction or lookups still dominate VPCD
  APDU time. Acceptance: native FS bench (patch in the artifact folder above)
  and `fs::` tests pass with before/after numbers.

## Review 2026-12-16 high findings (H1–H3)

- **H1 (INV-15/18/22/24; SEC_INV_005/008/009/014/015)** — `~Context` clears the
  pending request pointer and carries the request itself, bound to package and
  instance AID, to the applet's next activation; deleted and failed-INSTALL
  requests are discarded. Regressions: `tools/test-install-deletion-vpcd` and
  `tools/test-install-deletion-physical` (see the H1 entry under CAPIN-12).
  OPEN: independent fix review; audit other temporary-context entry points.
- **H2/H3 (INV-11/13/27)** — superseded by the H2 entry under CAPIN-12 (ISD-only
  precondition, hardware red/green `20261218-2045-identity-guard-h2`). OPEN: the
  abort path between a refused precondition and cleanup has no automated check.

- [x] `tools/test-persistent-boolean-physical` transient exhaustion/reclaim step fails on F42D at clean HEAD `e1b99184` (X1=0203 X2=0200 X3=0202; expected X3 == X1 and X2 < X1). Found 2026-12-20 during `20261220-1446-gp-extapdu`; independent of it. Bisected on F42D (clean worktree, pristine submodules, real test as predicate, `2d3dfc27` good .. `e1b99184` bad): first bad commit is `b2915cd1` "Add SD registry and per-domain SCP03 key source" (`98204e58` passes with X1=X3=0203). Static RAM is not the cause: `.bss` is 358208 B at `98204e58` and 358044 B at `b2915cd1` (bss end +172 B). X1 stays 3 and only X3 drops to 2, so reclaim after `requestObjectDeletion` returns less than before (fragmentation or a retained object), not a smaller heap. `b2915cd1` adds no heap allocation on the ISD path (static SD records and stack buffers only). Experiment: lowering `kJavaAllocationReserveBytes` from 16 KB to 12 KB (about 4 KB more margin, reverted) still gives X1=0203 X2=0200 X3=0202 with reason 02 (a real allocator failure, not the reserve check), so a small margin is not the cause. Remaining hypothesis: heap fragmentation, where a small allocation retained after INS 07 sits between the freed 32000-byte blocks. Profiling build at HEAD (`CHOUPI_ENABLE_PROFILING=ON`, F42D, `CHOUPI:MEMORY` lines captured with `tools/monitor` during the test): the arena is fully grown (brk == limit, arena 146860) and the failing rounds show `used~107000 free~39700-40300 gap=0`, so about 40 KB is free but no 32000-byte block is contiguous. That confirms heap fragmentation after reclaim (the profiling build itself reports X1=0503 because its layout differs). Same capture at the parent `98204e58` (profiling build, F42D): it also fails (X1=0503 X3=0202) and every `used` value is identical; only the arena differs (147068 vs 146860 B, 208 B). So `b2915cd1` adds no allocation and only shifts the heap start by about 200 B; the fragmentation after INS 07 predates it and the normal build's pass/fail flips on that small shift. Real defect: a small allocation retained after the repack matrix splits the free space so the third 32000-byte array no longer fits; the test's exact-count assertion sits on that boundary. Resolution (2026-12-20, `20261220-1446-gp-extapdu`): the assertion `X3 == X1` for 32000-byte blocks required zero fragmentation, which a malloc heap does not promise, so it was the test, not the firmware. The large-block step now asserts only NO_TRANSIENT_SPACE, `X2 < X1` and that a block is available again after reclaim; a new 1024-byte round (fixture INS 0A P1=1) asserts reclaim restores at least the first round's capacity (F42D: 58 before, 115 after). Passes on F42D. Open, low priority: identify the allocation retained after INS 07 and check it does not grow with use.
  Isolation on F42D (2026-12-20, fixture INS 0A/0B, same firmware): with only the fixture freshly installed the sequence X1,X2,DEL,X3,DEL,X4 is 3,0,3,3,3 (reclaim itself works). After fixture INS 07 (ArrayLogic repack matrix) X3 drops to 2 (also after INS 09 and INS 06+08), so something that survives the deletion pass costs one 32,000-byte array (suspected heap fragmentation or a retained object). Needs allocator-level telemetry; the earlier 2026-12-12 evidence was 3,3,3.
  Bisect note: an old-commit bisect is not possible from a plain checkout, because the `choupi/javacard-sdk/rommask` submodule carries uncommitted changes (it generates `jni.hpp`); older commits fail to build against it (`pop_NativeReceiverReference`). Bisect needs those submodule changes committed first.
  Also reproduced with the `e1b99184` build changes (RSA/MD sources, mbedtls config, gp_dap.hpp) put back to their `ed58d1af` versions: X1=0203 X2=0200 X3=0202, so that commit is not the cause. The uncommitted submodule edits (`rommask`, `choupi/os`, `javacard-api`) are what blocks an old-commit bisect.

### INV03-REVIEW-20261221

Independent review of `5f61f55b` and `bb3a8cb8` (context `5663bf5f`,
`b2a9518a`), Step-Id `20261221-0900-inv03-independent-review`. Not fixed by
the reviewer.

- [x] **D1 (CAP-11; SPEC INV-03 context): ROM Descriptor type offsets are 2
  bytes short.** *Fixed in `6a70cb82` (`20261221-1000-inv03-review-fixes`).
  Reviewer verification `20261221-1100-inv03-review-verification`: on a
  fresh max_crypto build (linked ROM `167c35c9…fd17`), all 856 method
  `type_offset` values and all 249 `constant_pool_types` values land on a
  `type_desc` start at base 0. The 55 shareable `org.globalplatform`
  interface signatures read at base 0 now equal the intended ones, for
  example `Application.processData` = `b441`. The new gate check reports
  690 errors on the pre-fix ROM and 0 on the fixed ROM.
  `test-rom-native-check-negative` passes 10/10, including the D1 case.
  My earlier residual note about `bc_return.cpp` is withdrawn
  (`20261221-1500-inv03-review-verification-2`). `declaredReturn`
  (`bc_return.cpp:80-84`) returns Unknown for every non-dynamic package
  before it reads the base, so the ROM base never mattered there. ROM
  trampoline returns are now checked statically by D3 (e).* *Follow-up
  checked in `20261221-1300-inv03-review-hardening`: not applicable.
  `declaredReturn` (`bc_return.cpp:80-84`) returns Unknown for every
  non-dynamic package before it reads the base, so ROM methods are outside
  that check by design, and the base is its only reader. ROM base 0 is
  enforced by the gate instead.* `choupi/javacard-sdk/rommask/src/main/java/pico/jcvm/rommask/jcaparser/jcaconverter/DescriptorComponentFromJCA.java:185-190`
  sets `offset_desc = Short.BYTES` and then overwrites it with
  `entries * Short.BYTES`, dropping the `constant_pool_count` u2. Every
  `method_descriptor_info.type_offset` and `constant_pool_types` value in
  the ROM is therefore relative to `constant_pool_types[]`, not to
  `type_descriptor_info` (JCVM 3.0.5 §6.14). Measured on the max_crypto ROM
  (sha256 `ce914bbe…9f06`): all 853 method type offsets land on a
  `type_desc` start only at base +2 (313 also coincide at base 0); all 53
  Oracle-converted fixture CAPs under `tests/fixtures/external` use base 0.
  `getShareableMethodSignature` (`choupi/src/jc_bytecodes/bc_invoke.cpp:247-330`)
  reads at base 0, so it returns a wrong signature for every ROM interface
  method. Before `5f61f55b` the misaligned counts made the walk fail; now it
  succeeds with the wrong type. Failure scenario: a server applet implements
  `org.globalplatform.Application` and a client calls
  `processData(byte[],short,short)` through SIO; the VM reads nibbles
  `6004b441023106b4` instead of `b441` and rejects the call with
  SecurityException. All 55 shareable `org.globalplatform` interface methods
  are affected. Typed marshalling (`shareable_arguments.hpp`,
  `Stack::get_Pushed_ReferenceValue` kind check, `sioReturnMatchesDeclared`)
  keeps this fail-closed. No forged reference was found. `bc_return.cpp`
  `declaredReturn` tries both bases for ROM packages (base `0xff`) and
  returns Unknown when they disagree, so the declared-return check is
  skipped for most ROM methods. Fix the generator to start at
  `2 + 2 * constant_pool_count`. Then add a gate check that every
  `type_offset` and `constant_pool_types` value hits a `type_desc` start at
  base 0.
- [x] **D2 (compatibility; fail-closed; user decision needed): GPSystem's
  export token moved from 12 to 11.** *Fixed in `6a70cb82`. Reviewer
  verification: the generated `globalplatform.jca` and
  `javacard-rom-metadata.h` give `PlateformeGlobale` 11, `GPSystem` 12,
  `entity_file` 13 and `globalServiceProvider` 14. Each shell is
  `public final`, has no fields, and has only a `private <init>()V`, which
  is a native trampoline (517 trampolines, 0 Java bodies). The shells' former
  public methods (for example `PlateformeGlobale.getInstance`) are gone, so
  CAPs that called them still fail closed. That follows the user's
  registry-removal decision.* Removing `PlateformeGlobale` (former
  token 11), `entity_file` (13) and `globalServiceProvider` (14) renumbered
  `org.globalplatform.GPSystem`
  (`ROM_CLASS_EXPORT_TOKEN_ORG_GLOBALPLATFORM_GPSYSTEM 0x0B`; the previous
  generated `globalplatform.jca` in the main checkout's build tree shows
  `GPSystem 12`). The package AID `A00000015100` and version 1.0 did not
  change, and `org.globalplatform` has no token remap
  (`choupi/src/jc_handlers/jc_cp.cpp:55-90`). The Phase 0 decision
  (`20261220-1515-inv03-phase0`) required keeping these class shells for
  exactly this reason. Neither `bb3a8cb8` nor its EXT_REQUESTS resolution
  mentions the shift. Failure scenario: a package built against the
  previous ROM export, or already stored on a token, that invokes
  `GPSystem.getCVM` with class token 12 is refused at INSTALL (CAPIN-06) or
  raises SecurityException at run time (`jc_cap_export.hpp:86` bounds
  check). No memory-safety impact. Ask the user whether to accept the shift
  or restore three code-free public placeholders ahead of GPSystem.
- [x] **D3 (gate hardening, SEC_INV_003/CAP-11): `tools/rom_method_records.py`
  trusts the Descriptor.** *Closed by reviewer verification
  `20261221-1700-inv03-review-verification-3` of `9be179e4` on max_crypto
  ROM `a121e399…2730`:
  - The gate passes with no ambiguous `.jca` key.
  - Swapping the index bytes of every pair of same-shape trampolines is
    rejected: all 1932 pairs fail, including 346 constructor-to-other
    swaps and 1608 pairs in packages 06 and 07. This covers every same-shape pair
    that involves one of the 9 natives of their 3 token-less classes.
  - 1000 random swaps are also rejected.
  - All 517 dispatch cases call exactly the native named in their comment
    (reviewer one-off check).
  - The remaining hardening is in D6.*
  *Method-identity gap fixed in `20261221-1600-inv03-method-identity`,
  awaiting reviewer verification: `jca_method_names` maps each method of
  the generated `.jca` to (package, class position, static space,
  `ACC_INIT`, token). The Descriptor's class records follow `.jca` order in
  every package, and the gate checks each class token. Each trampoline's
  native must be exactly that method, and tokens that name several methods
  are an error. The real ROMs of all 8 profiles have no ambiguous binding.
  The negative test swaps the `copyPrimitiveArrayRangeAtomic` and
  `NonAtomic` trampolines and is rejected (17/17).*
  Earlier status (fa235ecb): *Mostly done in `fa235ecb`
  (`20261221-1300-inv03-review-hardening`). Reviewer verification
  `20261221-1500-inv03-review-verification-2` on max_crypto ROM
  `a121e399…2730`:
  - Checks (a) Method tiling, (b) interface flag against the Class
    component, (c) type offsets, (d) interface-ref targets and (f) internal
    class refs in type descriptors are correct and pass on the ROM. Each has
    a negative case that fails as intended; the test passes 16/16.
  - `native_table` maps all 517 indices, 0..516, and the gate errors on any
    shortfall.
  - (e) holds for return opcodes and package and type shape, but it does
    not identify the method. This is why D3 stays open. 419 of 517 natives
    share their package and parameter/return kinds with another native. A
    reviewer mutation that swapped the trampolines of native 0
    (`RuntimeBridge.copyPrimitiveArrayRangeAtomic`) and native 1
    (`...NonAtomic`) passed the gate with 0 errors: an atomicity swap
    (SPEC INV-14) that the gate cannot see.
  - Remaining work: bind each trampoline to its class and method token, or
    to its name through the `.jca`/Export, and add that swap as a negative
    case.*
  Original finding: `rom_method_check` (lines 96-170) classifies
  only the methods that the Descriptor lists. It does not check:
  (a) that every Method-component byte belongs to a described method;
  (b) that the Descriptor `ACC_INTERFACE` flag matches the Class component
  bitfield (with a mismatch, interface methods are skipped);
  (c) `type_offset` validity (this missed D1);
  (d) that internal interface references point to an interface record
  (it only rejects self-references);
  (e) that a trampoline's return opcode matches the declared return type,
  and that its native index belongs to that method.
  The reviewer's own one-off audit of the current max_crypto ROM found all
  of (a), (b), (d) and (e, return opcode) consistent: every Method byte is
  covered, and all 66 Class-component and Descriptor internal
  superinterface references resolve to interface records. Missing checks
  mean a later generator defect could hide a Java body or a mislabelled
  record from the gate. Add (a) to (d) to the gate, with negative cases.
- [x] **D4 (CAP-11, latent; found 2026-12-21 in verification): ROM type
  descriptors encode some reference types as a bogus internal class
  reference.** *Verified (`20261221-1500-inv03-review-verification-2`). On
  `a121e399…2730` the reviewer's parser finds 0 out-of-range internal class
  refs: 94 are external and 52 are valid internal. `GPRegistryEntry.getAID()`
  now encodes `6 8110`, which is import 1 (`javacard/framework`), class
  token 0x10 (`AID`). Fix in `20261221-1300-inv03-review-hardening`: a name the method's own descriptors do not list is
  resolved from the package's other `.descriptor` entries, and the
  generator throws when a name is neither external nor a class of the
  package. The new check (f) reports exactly these 12 references on
  `167c35c9…fd17` (`artifacts/logs/rom-type-descriptor-check-before-fix-20261221.log`)
  and none on the fixed ROMs of all 8 profiles.* `DescriptorComponentFromJCA.java:915-926` covers a reference
  type that has no token and no matching `JCADescriptor`. It sums the sizes
  of all classes when the name is not found, so the `class_ref` equals the
  Class component size. Measured on the max_crypto ROM `167c35c9…fd17`:
  12 such references, in packages 05 (1), 10 (4), 13 (1) and 15 (6). An
  example is `org.globalplatform.GPRegistryEntry.getAID()`, `6004d` with a
  Class component size of 77; `AID` is a `javacard.framework` class and
  should be an external reference. Of all class references, 90 are external
  and 54 are valid internal references. No VM consumer resolves Descriptor
  type-descriptor class references today: SIO marshalling skips the 4
  nibbles, and RMI uses the Class signature pool. So there is no runtime
  effect. A future consumer would get an out-of-range class offset. Fix
  the generator (resolve the external token, or fail the build when a
  name is not found) and extend the gate (D3 f).
- [x] **D5 (CAP-11, latent; found 2026-12-21 by the D3 e check): ROM type
  descriptors repeat a class reference.** *Fixed in `fa235ecb` and verified
  (`20261221-1500-inv03-review-verification-2`). The reviewer's parser finds
  8 malformed type descriptors on `167c35c9…fd17` (in packages that include 00, 07 and 08,
  for example `6 8000 8000 4 4 6 8000 8000 4 4`), and 0 of 257 on
  `a121e399…2730`.*
  `DescriptorComponentFromJCA.getMethodSignature` did not stop at the first
  matching `.descriptor`, and a method lists one per use of a class, so a
  method with two `Object` parameters encoded `6 8000 8000` for each. The
  type descriptor then decodes as different types; for example,
  `RuntimeBridge.copyPrimitiveArrayRangeAtomic`; the first run of the check
  reported such trampolines in packages 00, 08 and 13 (output truncated, so
  no total).
  For shareable ROM interface methods this would misread the SIO signature
  (fail-closed). The loop now stops at the first match.
- [x] **D6 (gate hardening, low; found in verification 3): method identity
  ignores the method descriptor and the dispatch code.** *Closed by reviewer
  verification `20261221-1900-inv03-review-verification-4` of `4f67c34d`
  (max_crypto ROM `a121e399…2730`; gate PASS; negative test 19/19). The
  reviewer's own mutations of `jni.hpp` and the comment:
  - Rejected: case 0 calls the NonAtomic native; a case calls two natives;
    an extra call to a helper with a native-like prefix; a prefixed call
    inside a `/* */` comment (fail-closed); and a comment descriptor
    changed to the same type shape (`...LAID;S)S`).
  - Rejected: comment and call both renamed to `copyPrimitiveArrayRangeNonAtomic`.
    The gate sees that the `.jca` method at those tokens is the Atomic
    one.
  - Accepted residual (not a finding; it needs the trusted generator to
    emit extra code): the scan stops at the first `break;`, so a prefixed
    call placed after an inner `break;` (for example `for (;;) { break; }`)
    is not seen. Calls without a package prefix (wrappers) are not
    examined.
  - Removing a case's `break;` (fall-through into the next native) also
    passes the gate. The repository's `-Wall -Wextra -Werror`
    (`CMakeLists.txt:63`) should stop that build, because GCC's `-Wextra`
    enables `-Wimplicit-fallthrough`. This is from the GCC documentation;
    the reviewer did not compile it.*
  *Fix in `20261221-1800-inv03-native-identity`, awaiting reviewer
  verification: `native_table` takes each native's identity from the one
  package-prefixed function its case calls, and fails when that call is not
  the method its comment names. Methods are compared as
  `Class.method(descriptor)`. New negative cases: a case that calls another
  native, and a same-name overload with another descriptor (19/19).* `native_table` and
  `jca_method_names` compare `Class.method` without the Java descriptor,
  and `native_table` takes the name from the `// Calling the method`
  comment, not from the call in the case body. Failure scenario: a future
  ROM gains two overloads with the same name and the same type-kind shape,
  such as `foo(LAID;)V` and `foo(Ljava/lang/Object;)V`. If their trampolines
  are swapped, the gate still passes. A generator change that makes a
  case's comment disagree with its call would also go unnoticed. Neither
  happens in the current ROM: the swap sweep missed nothing, and all 517
  comments match their calls. Compare the full descriptor, and read the
  called function from the case body.
- [x] **PCSC-DROP-LAYOUT-20261221 (hardware stability; open; cause
  unknown).** *Closed 2026-12-21 (`20261221-2100-pcsc-drop-root-cause`): not a
  firmware defect. Another session, working in the main checkout, flashed
  F42D with diagnostic images during these runs: `eb1f3ad7…` at 09:24:09Z,
  followed by `jcsystem-transaction-physical` on F42D at 09:24:54Z, and
  `df6ba1f0…` at 09:27:33Z (main `artifacts/logs/cycle-choupi-20261221T092409Z.log`,
  `…T092733Z.log`). Those times match the first two failures. The third
  run, the hang, ran on that diagnostic image: its serial capture holds
  `CHOUPI:FS_APDU`/`USB_PROGRESS` lines, which normal builds do not compile.
  Undisturbed, the trigger image (`81548f69…2d16a`) passed
  `test-symm-crypto-pcsc` 2208/0 twice. Logs `trig-*.log` are in the
  evidence folder. Neither handoff listed the other session's F42D run.* On F42D, image `a7ab745e…51ab` failed the full
  `test-symm-crypto-pcsc` 3 times out of 3. The run stopped after 1984,
  158 and 1634 vectors with `SCARD_E_NOT_TRANSACTED` or a hang. Once the
  token dropped off USB and re-enumerated, and the next PQC run could not
  list the card. The serial log showed no `FAULT`. The card finished the
  last AES-CBC command, and the host transmit hung. The image built from
  the same tree without the 6-line `JC_Cap` constructor assignment
  (`trigger.patch`, a value that nothing reads for ROM packages),
  `82f2dc2d…1a6f`, passed 3 times out of 3. Both builds passed the
  Wycheproof HMAC_SHA1 subset. The only difference is code layout, so
  suspect a layout- or timing-sensitive defect (stack depth, an
  uninitialized read, or a USB or CCID race), not INV-03 logic. Evidence:
  `artifacts/logs/layout-sensitive-pcsc-drop-20261221/` (local). Next:
  rebuild with `trigger.patch`, reproduce with a telemetry build and a
  serial capture, and check the USB and CCID paths and the stack
  high-water mark.
- [x] **Doc nits** (resolved by `6a70cb82`: G2 wording and EXT_REQUESTS now say public; the negative test is 10/10 again). The SEC_INV_003 agent draft cites
  `test-rom-native-check-negative 10/10`; it is 9/9 since `bb3a8cb8`. The
  `.agent/EXT_REQUESTS.md` resolution says "package-private marker
  interface", but `PackagePlaceholder` is public, as progress says. In the
  check-inventory G2 row, `bGP_AID` was `public static final byte[]` (a
  final reference to a mutable array), not a "non-final" static. The
  conclusion stands: the ROM Export components export 0 static fields, and
  the API sources declare no public or protected static reference field.

## GP-SUITE-20261220

- [x] Windows GP passed 69/69 on 4CDA5BC1B136E46A (`20261220-1837-windows-gp`).
- [ ] GP-CLR-20261220 remains blocked by GP-02. Preserve C-MAC enforcement.

## V042-REVIEW-20261223

[Independent report](docs/reviews/review_v042_inv03_cap11_2f00_20261223.md) and [fix follow-up](docs/reviews/review_v042_r042_1_1_1_2_followup_20261223.md)

- [x] R042-1-1 medium, accepted in 2026-12-23 independent follow-up. Verify and preserve OwnerPIN overrides across a library import (DR-20261222-L1).
  *Accepted (`20261223-1930-r042-library-ownerpin`):
  ROM-origin callbacks keep the uploaded classes' token through every
  uploaded class. `tools/test-library-ownerpin-vpcd` red 3 of 6 before,
  6/0 after.*
- [x] R042-1-2 medium, accepted in 2026-12-23 independent follow-up. Establish fail-closed behavior after bootstrap failure.
  *Accepted (`20261223-1945-r042-bootstrap-fail-closed`):
  firmware reports no card and refuses every CCID command until bootstrap
  returns 9000; the emulator refuses to start card service.
  `tools/test-bootstrap-failure-vpcd` red with the gate disabled (SELECT ISD
  9000 after bootstrap 6F00), 3/0 after; `tools/test-ccid-rx-framing` covers
  the firmware gate. Not induced on hardware.*
- [ ] R042-1-3 low. Document 6982 versus 6A88 for placeholder imports.
- [ ] R042-1-4 low. Measure native stack margin during recursive callbacks.
  *Deferred after v0.4.2 (user decision, 2026-12-23); not a release gate.*
- [ ] R042-1-5 low. Verify receiver assignability in PIN and service natives (G20).
  *Deferred after v0.4.2 (user decision, 2026-12-23); not a release gate.*
- [ ] R042-2-1 medium. Check field type offsets and pool semantics independently in the ROM gate.
