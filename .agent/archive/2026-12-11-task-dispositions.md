# Task dispositions — 2026-12-11

Baseline `51276596`. [TODO](../../TODO.md) owns current work. The
[assessed backlog snapshot](2026-12-11-backlog-compaction/README.md)
preserves review mappings, superseded assignments and supporting detail.
Evidence IDs resolve in [progress.md](../../progress.md). Formal security
status remains in the requirements workflow.

| ID | Disposition and evidence |
| --- | --- |
| CAPIN-05 | Scoped external ROM field rejection passed on ARM (`20261211-0833-capin05-install-reject-physical`). The unrelated-receiver runtime oracle remains in TODO. |
| CAPIN-06 | Scoped admission, receiver and ECTester controls passed (`20261211-0842-capin06-ectester-physical`). Independent review remains in TODO. |
| CAPIN-07 | Scoped malformed LOAD rejection and recovery passed on F42D on 2026-12-01, with independent review and additional host record-bound checks. Restore and linkage work follows CAPIN-01. |
| CAPIN-09 | Signed-short boundary and default execution passed on VPCD and ARM (`20261211-0551-capin09-itableswitch`). |
| CAPIN-11 | Scoped INSTALL framing and static token bounds passed with recovery controls (`20261211-0553-capin11-install-rejections`, `20261211-0556-capin11-static-token-bounds`). |
| REVIEW1-LIBRARY-STATICS / REVIEW-FIX-A1-20261206 | December 1 deferral superseded by the December 6 user decision. Scoped fix `78373966`; residual validation under REV6-A1. |
| PLAN-DIAG-DOC / PLAN-FIXTURE-DOC / PLAN-STARTUP-DOC | Documentation updates completed in `20261210-2309-plan-docs`. Exact-image diagnostics and host results remain under PLAN-DIAG-RELEASE and HOST-01. |
| SP-SECURITY-DOCS | Scoped documentation reconciliation in `20261211-1408-security-docs-evidence`. Runtime gaps stay under their individual owners. |
| SP-CRYPTO-VECTORS / SP-NATIVE-GUARDS | Scoped vector and guard work recorded in `20261211-1416-rsa-vector-evidence` and `20261211-1422-native-guard-scope`. Release assurance remains open. |
| SP-BOUNDED-STATIC-REVIEW | Review list refreshed in `20261211-1423-static-review-refresh`. Follow-up review and scanner evidence remain under SP-RELEASE-EVIDENCE. |
| GP-01 / WIN-MAXCRYPTO-20261212 | Focused Windows DELETE after the symmetric workload passed on normal empty-card ARM `683cb68b` (`20261212-1827-windows-focused-delete`). Cold reconnect and the mixed-campaign DELETE remain open. |
| RV17-OOM / RV17-RECLAIM | Implemented in `487e7c0b` and `51276596` with bounded host and ARM evidence. Independent review and remaining cases stay in TODO. |

## RV17 investigation and superseded proposals

- [ ] **RV17-OOM — Heap exhaustion in a legal applet APDU panics and resets the token.** Found `20261211-0645-rv17-heap-graph-measure`: building 1024 persistent `byte[1]` leaves under `Object[1024]` (probe case 204, P2=0xA8) prints `*** PANIC *** Out of memory` on the telemetry UF2 and the watchdog resets the card (host sees SCARD_E_NOT_TRANSACTED after 15.6 s). Expected: a catchable `SystemException.NO_RESOURCE`. **Root cause (`20261211-0727-rv17-oom-root-cause`, panic-handler stack dump on 22A9):** `putstatic_a` → `Static_Handler::setPersistentRef` → `setPersistentField_Reference` → `writeArray` → per-leaf `JC_Array::setPersistentTag` (`SmallBytes`, about 20 B per object, outside any recoverable scope, after the Java 16 KB reserve check already passed). Two attempted fixes were reverted:
  1. A `RecoverableAllocationScope` around `setPersistentField_Reference`, with `bad_alloc` mapped to `FullMemoryException`. This needs a 1 KB throw reserve in `src/recoverable_allocation.cpp`: `__cxa_allocate_exception` uses the wrapped, panicking malloc, and newlib's page-sized `sbrk` makes up to about 4 KB of the counted gap unusable, so a headroom threshold does not help. With both, 1024 leaves returned 6F00 without a reset.
  2. That combination left the card degraded across reboots: 512-leaf and then 256-leaf builds failed until the package was deleted. The exception path lets the end-of-APDU sync commit the partly written graph, while the panic had discarded it like a tear. The existing IOException path (chains deeper than about 14 levels) may have the same orphan-commit problem; not checked.
  **Needed:** a promotion that fails must not leave its records committed. Either roll back the records written during the failed `putstatic`/`putfield`/`aastore`, or sweep them, before turning OOM into NO_RESOURCE. This is a persistence atomicity design choice (INV-14); also add the PC hook regression (`setPersistentTag` failure outside a scope → emulator abort) together with that fix. Owner: PERSIST-01 / API-01 / EMU-01. Include forward/reverse chains, wide graphs and sparse slot tables; record heap size, GC duration, watchdog margin and p95/p99 APDU latency. Current list lookup and repeated mark passes have linear/quadratic scaling risks. [R17](../../docs/archive/review_20261106.md#r17--p2-stable-handle-lookup-and-gc-have-adverse-scaling)
  **Partial (`20261211-1358-rv17-drop-array-copy`):** `JC_Array::releaseCommittedLiveData` no longer allocates a second tag copy after each published body; host regression `committed_array_releases_ram_without_allocation`. The N=1024 panic was not rerun. Per-leaf `setPersistentTag` still allocates outside a scope. **Open design point:** the leaf now drops its RAM copy as soon as its body is written outside a transaction. Erasing the failed promotion's records (everything lies under the fresh root body tag, and the field alias is written last) would therefore lose those leaves' data unless the release is deferred until the top-level store succeeds.

  **Implemented, awaiting independent review (`20261211-1558-rv17-promotion-rollback`):** a store that publishes a fresh body (`publish_fresh_body` in `flashmemory.cpp`) runs in a `RecoverableAllocationScope` with a 1 KB throw reserve (`src/recoverable_allocation.cpp`). If anything fails before the publishing alias, it erases the fresh body's tag subtree (nothing older lives there) and `Heap::settlePersistentPromotion` returns every object tagged under it to RAM. Arrays now keep their RAM copy until the whole graph is published. RAM exhaustion becomes `SystemException.NO_RESOURCE`. Successful stores write the same as before: profiling `FS_APDU` totals for chains plus 64 leaves are 183 writes and 24,576 sync bytes before and after; journal bytes go from 14,592 to 14,336. Host regressions `out_of_memory_graph_store_rolls_back_every_failure_point` and `failed_promotion_leaves_no_durable_body_and_keeps_live_data` fail before the change. 22A9 normal UF2 `3ba8cfaf…bb82`: N=1024 builds (9000, build 10.0 s, collect 8.6 s, walk 12.1 s). A following N=512 build ran out of flash: 6F00 without a reset, field unchanged, and N=256 then passed. N=2048 is refused at Java allocation (6F00 in 0.8 s). RAM exhaustion inside a promotion was not reached on hardware. Not covered: a legacy array migrated to a body by a failing top-level store keeps its new tag.
  - [ ] **RV17-RECLAIM — Object deletion stalls on a large dropped graph.** After the N=1024 drop, deletion erased 512 records (`pending=1`), and every later pass stopped at `OBJECT_DELETION:READ_FAILURE stage=alias_chain` (`applet_result=6`). The store stayed near full (87,975/98,304 B) until the package was deleted. The same failure appears with a live N=512 graph on the pre-change firmware (`artifacts/logs/rv19-cleanup-serial-22A9-20261211.log`), so it predates the rollback. Logs: `artifacts/logs/rv17-promotion-rollback-serial.log`. **Root cause:** a pass capped at 512 erases removes longer tags first, so it erases leaf bodies and leaves their element aliases dangling. Both foreign alias scans (`collect_foreign_alias_target`, `collect_package_static_alias_target`) then treat the missing target as `ReadFailure`, so every later pass aborts. **Implemented, awaiting independent review (`20261211-1637-rv17-reclaim-dangling-alias`):** a missing alias target now ends that chain (it reaches nothing and protects nothing); an existing record that cannot be read still fails the scan. Host regression `dangling_alias_left_by_partial_reclaim_does_not_stall_alias_scan` fails before the fix (both scans return 6). On 22A9 normal UF2 `670054e7…09bf1`, the same 1024/512/256 sequence logs no `READ_FAILURE`. Deletion continues 512 erases per pass to `pending=0`, and the store returns to about 49 KB without deleting the package. A 512 build issued after only the first pass still runs out of flash (6F00, rolled back) while about 24 KB of the dropped graph awaits the next pass. That follows from the per-pass erase cap: reclaiming on demand when a write runs out of flash would be a separate change.


## Prior checked items

These entries preserve the previous checkmarks and their stated test scope.

### CAPIN-05

- [x] Add the crafted external ROM InstanceFieldref rejection fixture. Runtime guards and INSTALL rejection are implemented. VPCD fixture `external-rom-instance-fieldref` landed in `20261210-1947-capin05-rom-fieldref` (red with the guard disabled). Physical (`20261211-0833-capin05-install-reject-physical`, F42D normal `f716fe30…0e54`): `tools/test-cap-malformed-physical` loads the image, INSTALL is refused (6F00), the applet is not selectable (6A82) and the package deletes; the suite PASSes with 35 LOAD rejections and 1 runtime case. The crafted constructor test and deferred VPCD regression suites passed (`20261120-2135-capin05-06-receiver-fixtures`, `20261121-1230-vpcd-suites-after-pcscd`).

### CAPIN-06

- [x] Mirror static dispatch checks in the loader and add package-token and interface `nargs` mismatch fixtures. Receiver checks and mismatch/array fixtures exist. Package-token fixture `cp-package-token-out-of-range` landed in `20261210-1955-capin06-package-token` (refused at LOAD, red without the bound). Interface `nargs` fixture `invokeinterface-nargs-mismatch` with a valid control landed in `20261210-2002-capin06-nargs-fixture`. `20261210-2050-capin06-receiver-fixtures` realigned the receiver fixtures (they had been refused at LOAD for breaking instruction alignment) and fixed a telemetry-only VM abort on a failed `invokevirtual` dispatch; all 8 receiver/`nargs` fixtures pass. Opcode-specific StaticMethodref admission landed in `20261210-2102-capin06-static-dispatch-admission` (INSTALL requires the static remap for `invokestatic` uses and the constructor remap for `invokespecial` uses). Physical (`20261211-0842-capin06-ectester-physical`, F42D normal `f716fe30…0e54`, `tools/run-ectester-physical`): the unchanged ECTester CAP loads with its Descriptor (15,557 bytes) and installs; signature 23/23 and default 7/13, group-for-group equal to the 2026-11-26 campaign (failures are unimplemented curves); package deleted, no FAULT.

- [x] Descriptor LOAD validation and runtime resolution now distinguish classes
  from interfaces using the Java Card Descriptor flag. The unchanged ECTester
  CAP installs and runs scoped EC cases in the emulator. Physical (`20261211-0842-capin06-ectester-physical`, F42D normal `f716fe30…0e54`, `tools/run-ectester-physical`): the unchanged ECTester CAP loads with its Descriptor (15,557 bytes) and installs; signature 23/23 and default 7/13, group-for-group equal to the 2026-11-26 campaign (failures are unimplemented curves); package deleted, no FAULT.

### CAPIN-07

- [x] Physical LOAD rejection and recovery passed on F42D 2026-12-01 (`tools/test-cap-malformed-physical`, 31 images incl. superclass cycle/mid-record and vtable bounds). The `resolveClassref` full-record bound landed 2026-12-01 (`tools/test-cap-classref-bound`); independent review 2026-12-01 accepted it (red/green reproduced; remote-info read-before-check shortcut accepted behind LOAD framing). The harness now covers CAP 2.1/2.2/2.3 images (JCAlgTest, SIO contract, RMI array, PQC probe): every real record resolves (5 interfaces, 1 remote class) and 20 truncated class/interface offsets are refused. All CAPIN-07 sub-items are done.

### CAPIN-09

- [x] Complete end-to-end `itableswitch` execution checks for case and default selection with bounds outside the signed-short range. Done (`20261211-0551-capin09-itableswitch`): JCTransactionProbe cases 201/202 compile to `itableswitch` (opcode 0x74, tables 32766..32769 and -32770..-32767). All four cases and both defaults select correctly on VPCD and on ARM (22A9, 12/12). Host tests cover decoder width and truncation, plus runtime case-offset selection at both signed-int limits and default selection without reading the table.

### CAPIN-11

- [x] Verify malformed BER and trailing fields through card-manager INSTALL, and finish external static-field offset coverage. Malformed INSTALL data done (`20261211-0553-capin11-install-rejections`): eight forms (parameter length beyond the data, three-byte and 0x80 BER lengths, a nonzero token LV, a byte after the token, an overlong token LV, a missing parameter field, truncated privileges) return 6A80 with no instance, and a valid INSTALL follows, on VPCD (`tools/test-vpcd-multipackage`) and on 22A9 (`tools/test-capin11-install-physical` 9/9). External static-field bounds done (`20261211-0556-capin11-static-token-bounds`): a client whose external StaticFieldrefs name field token 0x7F loads, but INSTALL import validation refuses it (stage 9, 6F00) with no instance, and the unmodified client then works (VPCD `tools/test-static-offset-vpcd` 4/0, 22A9 `tools/test-static-offset-physical`). Diagnostic PC VPCD verified direct install-frame delivery at lengths 127, 128 and 255 with the unchanged JC305 Core CAP. The full authenticated VPCD suite passed card-manager INSTALL at both sides of the BER length boundary: 127 bytes for Multi and 128 bytes for Core.

### PROFILE-01

- [x] Fix ECTester cold restart in the plain PC emulator. Extended-tag
  replacements now invalidate the old record header. Fresh images pass the
  two-process check. Recreate affected older images from fresh state. See
  `20261204-0751-vpcd-extended-tag-erase` in [progress.md](../../progress.md).

### SEC-VAL

- [x] **JCALGTEST-EXTENDED-REFERENCE-VERSION.** The active reference comes from
  the pinned 1.8.6-20261201-1155 client. Extended baseline comparisons declare
  the exact simulator/card pair `1.8.6_jc305` and `1.8.5_jc305`.
  The remaining status and support discrepancies are tracked under [API-03](../../TODO.md#api-03).

### REV6-A1

- [x] Fix library-static owner laundering (`bc_static.cpp:345-353`, `jc_static.cpp:292-325`). Creator context is the owner, a foreign read throws SecurityException, DELETE and rolled-back install null library statics owned by the removed package, applet-owned arrays stay rejected. Resolve the "current" owner to the active applet context, not the library package (RTK-01). Also the global `Object[]` form: `JC_Array::setReferenceEntry` stamps a global entry with `context.getCurrentPackageID()` (the library) when the value owner is still current (`jc_array.cpp:1075-1092`), and `bc_aaload` maps that owner back to current (`bc_array_access.cpp:329-339`); stamp the active applet package instead. Variants: write, arrays, instances, global `Object[]` store and load, repeated calls, reset/reload, deletion, two packages sharing one library, and a handle collision where the victim has a live array at the same raw handle. Cases in `build/review-regressions/sio-review.log`. See [plan A1](../../docs/fix_plan_review_20261206.md#a1-static-field-owner-laundering-sec_inv_001002-fw-0104-shr-01).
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

### REV6-B13

- [x] Keep OwnerPIN validated state per PIN instead of an 8-entry evicting table (`native_owner_pin.cpp:36,107`). Test 9 validated PINs. Known from `docs/review_20261127.md` item 1.
  - Completed implementation 2026-12-08 (Step-Id `20261208-2131-ownerpin-native-session`): validated state is now a per-`JC_Instance` native-session byte for both persistent and not-yet-promoted PINs. Case 186 first reproduced failed-check and reset state being restored by abort on a local PIN; host and ARM controls now pass commit/abort, blocking, nine-PIN, reset/restart, deletion/replacement and allocation-failure injection. The durable decrement path is unchanged. Independent source review found no new correctness defect. Formal requirement status remains with the independent reviewer/user. Remaining evidence limits: no forced tag/handle reuse telemetry, no live rehydration or OwnerPINx allocation injection, no real ARM allocation exhaustion, and no controlled physical power cut. No persistence-path change, so `sync_bytes`/`journal_bytes` not measured. Full report: `docs/security_review_kimi_ownerpin_semantics_20261208.md`.

### REV6-D

- [x] Small hardening from the rt reviews, D9, D10, D11 and D13 (see progress.md 2026-12-06): `Frame::pop_Value` and the deep-stack helpers check before moving the pointer; `validate_header` range-checks applet and instance AID lengths; SIO numeric parameters require primitive words; the `invokeinterface` nargs check is unconditional (no red test possible; covered by the 35-case SIO VPCD suite and the physical cycle).

- [x] D12: Descriptor table built once in validation (host 22.2 ms to 0.28 ms for 5400 methods; ARM time not measured, no hardware cycle).
  - Additional verification 2026-12-09 (Step-Id `20261209-0050-capvalidation-rtk04`): the original static-method-reference Descriptor re-walk was a separate quadratic path. Its independently measured host mean fell from 17.147 ms to 0.020 ms for 5460 methods and 16383 references by using a bounded 16-KiB two-bit offset table. No ARM timing was measured.

### REV6-N (expanded rt-Kimi pass, validated 2026-12-06)

- [x] **N1 (RTK-05).** Done (INS 0x77 review case, red then green); commit-path and static-retention variants not added. `copySioExceptionToCaller` (`bc_invoke.cpp:160-196`) creates a non-JCRE exception copy with `addInstance` and never calls `caller.noteTransactionAllocation`; every other allocation site does. Register it right after creation (not the `jcre_owned` runtime-exception case). Test: caller opens a transaction, SIO server throws, caller catches, stores the exception, aborts; the reference must read as null. Confirmed by reading the code.
  - Extended 2026-12-09: commit, caught-static retention, cold cached-ISO abort and post-abort health now pass in the nested matrix. Cached JCRE objects are separate from fresh copies. First cold execution exposed global AID initialization being undone by the applet transaction; JCRE global instances now follow the existing global-array non-transactional rule. No physical nested runner exists.

- [x] **N2 (RTK-07).** Done: `finishLoad` rejects an import cycle (`tools/test-cap-import-cycle`, `tools/test-import-cycle-vpcd`); physical LOAD of a cycle not run. Mutually importing packages: LOAD does not require the import to be resident and `findImporter` (`cap_package_dependencies.hpp:21-65`) blocks DELETE of either member, so four pairs fill slots 56-63 for good. Decision (user, 2026-12-06): reject at final LOAD any package whose imports lead back to itself through packages already stored (check in `finishLoad`, reuse the Import walk in `cap_package_dependencies.hpp`, status `6985`); no graph-aware deletion. Already-stored cycles are not cleaned up by this. Test cycle lengths 2 to 8, reset, and a later fresh LOAD. Delete logic confirmed by reading; the LOAD acceptance was not run.

- [x] **N3 (RTK-06).** (scope added in `validate_cap_control_flow`; not measured on ARM, no hardware cycle, no red test: scope is a no-op on PC.) `validate_cap_control_flow` (`jc_method.cpp:209-327`) keeps a `std::vector<Body>` with one bitmap per method outside any `RecoverableAllocationScope`; failure panics instead of rejecting the CAP. Wrap LOAD/INSTALL validation in the scope and map `bad_alloc` to a LOAD failure, or bound the scratch. Plausible, not measured: size a Descriptor-free CAP with thousands of methods in the PC emulator and then on ARM.
  - Physical regression recovered 2026-12-09 (Step-Id `20261209-0050-capvalidation-rtk04`): normal max_crypto ARM on F42D rejected the 8192-method CAP with `6A80`; ISD SELECT and GP GET DATA remained valid, the package was absent from the registry, and a small valid sibling CAP then LOADed/INSTALled and selected successfully. The pre-fix watchdog was not rerun, and the normal-build test does not identify the exact internal rejection branch.

- [x] **N4 (RTK-H05).** Done as defence in depth (unit test only; the B2 opcode check already catches it in Descriptor-bearing servers). SIO return marshalling in `bc_invoke.cpp:1486-1528` switches on the actual root return kind. The B2 declared-type check now covers it only when the server package has a Descriptor. Compare with the declared signature from `getShareableMethodSignature` (it already finds the return nibble) before building the caller value. Correction to the B2 record: "SIO return path uses the same opcodes" is true, but Descriptor-less servers still marshal by actual kind.

- [x] **N5 (RTK-H07).** `Stack::dup`/`swap` (`stack.cpp:828-985`) do not keep int halves together. Hardening, no sink found. Note `tools/test-dup-x-vpcd` fails at HEAD ("invalid dup_x operand did not reach interpreter dispatch"); find out whether the failure is the test or the missing restriction before adding the check.
  - Done 2026-12-07 (Step-Id `20261207-0725-rev6-n5-dup-swap-int-halves`). The `test-dup-x-vpcd` failure was a telemetry-only crash in `Interpretor::run` (exception telemetry read the frame list after it was unwound; terminate), not the missing restriction. Both fixed.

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

### Harnesses and evidence

- [x] **DR-09-BUILDERS · SEC-VAL.** Done in `20261210-2020-redteam-builders-fresh`. Make the bytecode `build-current-host`,
  capdiff `build-host`, and native-SIO `build-current-sanitized` entry points
  populate their intended pinned source trees and dependencies. Reuse the
  semantics builder's archive pattern and verify each starts in a fresh
  output directory through repository wrappers.

- [x] **DR-09-METADATA · change discipline.** Done in
  `20261211-0758-check-step-metadata`. Run `tools/check-step-metadata` before
  pushing new review harness and evidence commits. Historical commits and
  records are unchanged.

- [x] **DR-09-README · INV-08 / INV-23.** Done in `20261210-2103-readme-measured-support`. Replace the ranking with measured
  support, or substantiate it with a dated comparison, exact normal image,
  profile, and pinned JCAlgTest pair.

- [x] **DR-10-PLAN · REV6-TRACKER.** Done in `20261210-2021-plan-rtk-rows`
  and `20261211-0755-security-plan-run-guidance`. The
  [testing plan](../../docs/security_testing_plan_opus_20261207.md) records scoped
  RTK-03/04/06 and SIO return-kind evidence, the current runner inventory,
  archived tier results, and rollback cleanup. Controlled physical tear
  evidence stays open under PERSIST-03.

### Open review acceptance

- [x] **RV-20261106-20 — Remove ARM cycle/smoke-image ambiguity.** Owner:
  HOST-01 / AC-02. The wrapper and instructions now distinguish `choupi`
  from `arm-smoke` and `riscv-smoke`, with legacy aliases preserved.
  The offline wrapper test checks target selection, image hashes and marker
  rejection. The 22A9 normal ARM cycle recorded the full-runtime target,
  exact UF2 and 18 passing runtime checks (`20261210-0855-physical-tier-22A9`).
  [R20](../../docs/archive/review_20261106.md#r20--p1-the-documented-arm-cycle-flashes-the-smoke-firmware)

- [x] **RV-20261106-16 — Measure repeated branch-boundary rescans.** Measured in `20261211-0058-branch-rescan-measure`: 31/57/137/456 µs per iteration at branch-target offsets ~0/256/1024/4096 B on 22A9 (about 0.10 µs per scanned byte). Prerequisite of CAPIN-08 (its branch-result cache must wait for this measurement). Owner: HARD-01 / API-03. Compare equivalent loops at increasing method offsets; record device latency and RAM cost before introducing a validated instruction-start cache. Keep boundary checks and package invalidation intact. [R16](../../docs/archive/review_20261106.md#r16--p2-branch-validation-rescans-from-method-start-on-every-taken-branch)

- [x] **RV-20261106-19 — Bound service gaps inside long native loops.** **Measured (`20261211-0608-rv19-service-gap-measure`, `tools/measure-service-gap-physical`, 22A9, profiling UF2 `a35a4189…a46a`):** the longest legal call found is an atomic persistent `Util.arrayCopy` of 31 KB at 9.50 s VM time, about 0.3 ms per byte. During it there were 118 cooperative progress calls (each feeds the watchdog) and 9 completed CCID time extensions, with no fault or reset. Fill and non-atomic copy take under 31 ms of VM time plus a 1.05 s end-of-APDU sync. The 15 s watchdog margin is about 5.5 s at the largest array. No cadence change is proposed. Crypto workspace copies are covered by the gap figures below. **Watchdog gap (`20261211-0756-rv19-watchdog-gap`, profiling-only `CHOUPI:WATCHDOG_GAP`, 22A9):** longest interval between watchdog feeds 0.72 s over the whole physical asymmetric crypto suite (RSA up to 3072 with generation, EC, Wycheproof vectors) and 1.06 s for the 31 KB atomic copy APDU, whose end-of-APDU storage sync (1.05 s) runs without a feed. That leaves at least 13.9 s of the 15 s watchdog. Cleanup under capacity pressure (`20261211-0801-rv19-cleanup-gap`): 512-object graphs, near the RAM ceiling where 1024 runs out of memory (RV17-OOM). Collect, walk and object-deletion APDUs peak at a 1.35 s watchdog gap (longest APDU 3.70 s VM). Every measured path stays at least 13.6 s inside the 15 s watchdog. Done; no cadence change. Owner: HOST-01 / HARD-01 / API-03. Measure maximum-size persistent Util copy/fill, crypto workspace copies and cleanup under capacity pressure; verify CCID progress, immutable deadline and watchdog margin before choosing callback cadence. [R19](../../docs/archive/review_20261106.md#r19--p2-lengthy-native-copyfill-loops-lack-cooperative-progressdeadline-checks)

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
  frame representation is optional, to be weighed against that cost. [R43](../../docs/archive/review_20261106.md#r43--p1-method-entry-package-bookkeeping-can-terminate-on-allocation-failure)
  Accepted 2026-12-01 by independent review (`20261201-2031-rv43-acceptance`): injection, recovery APDUs, negative control and host tests reran green. Residual risk: on ARM, frame-path allocation failure is injected only on PC; the ARM recoverable allocator throw is covered by the reclaim injection on F42D.

- [x] **RV-20261106-44 — Preserve recovery state when rollback itself fails.** P1. Owners: PERSIST-03 / STORE-01 / HARD-01. Host failure injection
  verifies journal retention, `6581` while recovery is blocked, no partial
  publication, retry and simulated cold restore. Hardware (2026-12-01, F42D,
  diagnostic image, `tools/test-rollback-failure-physical`): failed commit
  followed by failed rollbacks is refused (6F00), the next APDU's retry
  restores the old value, a blocked retry answers 6581 and the following APDU
  recovers, and a reboot with recovery pending restores the old value. Sync
  and tag-commit failures only; erase/write failures on hardware remain
  host-only. [R44](../../docs/archive/review_20261106.md#r44--p1-failed-rollback-discards-the-recovery-journal-and-reopens-ordinary-writes)
  Accepted 2026-12-01 by independent review (`20261201-2045-rv44-review`): hook and 80 FD absent from the normal ARM image, injection scoped to one applet APDU, the 6581 check discriminates, overlay test green. Residual risk: on hardware the cold-restore check passes even without the fix (all syncs fail, so nothing durable changes); partial publication and erase/write failure are host-only.

- [x] **RV-20261106-27 — Preserve reference-array component type namespaces.** P2; owner: CTX-01 / PROFILE-01 / PERSIST-02. Retain the defining CAP or stable resolved component identity through allocation/persistence; exercise imported-library allocation followed by applet stores/casts using deliberately colliding CP indexes, then restore. [R27](../../docs/archive/review_20261106.md#r27--p2-reference-array-component-types-lose-their-defining-cap-namespace) Fixed by REV6-B11 (Step-Id `20261208-1640-rev6-b11-array-component-package`); the status stays with the reviewer.

### Performance

- [x] Windows shared-client `pqcperf` gate (WIN-PQC-CLIENT-20261201) passed
  on `97b0077d`. Progress step `20261205-1104-windows-pqc-performance`
  records 33 measured cases, all 668 APDU replies at `9000`, unchanged DF7E
  counters and matching hashes. The full Windows mixed workload and current
  release acceptance stay under AC-01/02.

## Retired external request

### REVIEW-FIX-A1-20261206 — deferral lifted for library-static owner laundering

Created 2026-12-06 15:24 CET. Record only, no external work. The user
withdrew the 2026-12-01 deferral (commit `35e57edf`) of the
shared-library static owner laundering that violates SEC_INV_001/002
(FW-01/04, SHR-01). Decisions: creator context is the stored owner, a
foreign read throws SecurityException, ownership stays per package context,
DELETE and a rolled-back install null library statics owned by the removed
package, and applet-owned arrays stay rejected. Details and steps are in
[fix plan](../../docs/fix_plan_review_20261206.md) (sections 1 and 4a).
Expected return: a failing, then passing, regression for the cases in
`build/review-regressions/sio-review.log` and the added variants. Remove this
entry when the fix commit lands.


## Daily review evidence and routing

Initial triage against `4185c8c4`; the table preserves subsequent evidence and earlier superseded wording. References **9a**, **9b**, and **10** identify
the [December 9 date-only review](../../docs/reviews/daily/2026-12-09.md),
[December 9 timestamped review](../../docs/reviews/daily/2026-12-09-111745.md),
and [December 10 review](../../docs/reviews/daily/2026-12-10.md). The task IDs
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


### REV6-B12 natural-pressure follow-up

  - Verified 2026-12-09 (Step-Id `20261209-0050-capvalidation-rtk04`): global and global-retained construction now also use recoverable allocation. The new host regression failed for global byte arrays before that fix; all 11 injected allocation cases and the 181-case normal transaction suite pass afterward. Normal max_crypto ARM on F42D passed all 15 natural-pressure cases (direct/global/transient arrays and six scratch operations), full destination preservation, valid follow-up APDUs and successful post-restart retries. This is targeted evidence on a non-empty development token, not empty-card acceptance. Report: `docs/security_review_kimi_capvalidation_20261208.md`.


## Harness dispositions

- DR-09-PCSC mixed-selection accounting landed in `4d52ca9c`. Recorded
  full development tiers passed 36/36 VPCD and 12/12 physical.
- DR-09-SELECT positive SELECT oracle landed in `96d530f3`. Remaining
  return-kind acceptance follows REV6-B2.
- RV-20261106-15 legacy probe retired in `20261210-2020-redteam-builders-fresh`.
  The maintained persistent-transaction R22–R24 regressions cover its cases.
- RV-20261106-56 measured in `20261211-0602-rv56-orphan-sweep-measure`.
  Clean-store sweeps account for at most about 3% of the measured manager
  cycle. Preserve recovery constraints if measurements later justify work.

- **RV-20261106-15 — Finish review-harness validation after the allocation-link fix.** Owner: HARD-01 / PERSIST-01. Standalone allocation linkage is resolved by MIG-20261107-01 (nine assertions pass). Remaining: validate/repair the separate review persistence fixture’s CAP dependencies and reference-slot assumptions, then include applicable targets in routine offline checks. **Retired (`20261210-2020-redteam-builders-fresh`):** that fixture is the archived `artifacts/reviews/review_20261103/run-probes.py --iteration2` runner. Its four cases (object-retarget, object-self-assignment, instance-write-failure, failed-first-persist) are the R22–R24 scenarios, which maintained production-handler regressions in `tools/test-persistent-transaction` now cover (`replacing_first_reference_…`, `clearing_first_reference_…`, `same_value_…_preserve_identity_after_restore`, `first_object_publication_{header,child,root}_failure_…`, `first_object_promotion_abort_…`); that runner is in the security unit tier. The archived runner stays unchanged as historical evidence. [R15](../../docs/archive/review_20261106.md#r15--p2-allocation-regression-cannot-currently-link)


- **RV-20261106-56 — Avoid repeated full-store orphan sweeps for already clean free IDs.** **Measured (`20261211-0602-rv56-orphan-sweep-measure`, `tools/measure-orphan-sweep-physical`, 22A9, profiling UF2 `6178d7c6…b7b2`):** a sweep on a clean store costs about 3.7 ms per free package ID (8 free 30.0 ms, 7 free 25–27 ms, 4 free 14.6–16.0 ms, 1 free 5.2 ms, 0 free 38 µs). Sweeps that follow a DELETE and erase its real records take 139–161 ms. A probe LOAD+INSTALL+DELETE cycle takes 1.7–2.2 s at the host, so clean-store sweeps are at most about 3% of it. No optimization is proposed at this cost; a cached cleanliness flag would save at most about 30 ms per manager command. P2; owner: STORE-01 / HOST-01 / PERSIST-03. Measure scan counts/manager latency for 0/1/7 free slots and sparse/dense clean/orphaned stores. Batch or cache only with validated recovery invariants; cover interrupted publication and package-ID reuse. Traversal counts are source-inferred; no flash erase count or speedup is claimed. [R56](../../docs/archive/review_20261106.md#r56--p2-orphan-cleanup-repeats-full-storage-walks-for-ordinary-free-package-slots)
