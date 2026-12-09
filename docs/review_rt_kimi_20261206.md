# Adversarial CAP/JCVM security review

**Review date:** 2026-12-06  
**Reviewed source baseline:** `2d3b8e1a07a8c72720568298ae0d9ed547708739` (final expanded-pass source check; the first pass began at `797a599801551124141f02a68edd11585ff2cff8`)  
**Workspace continuity:** commits landed during the expanded pass. The active findings were re-read after those changes; response-chain, deep-stack and SIO numeric-parameter hardening are identified separately rather than reported as still active. Concurrent source and tracker edits were left untouched.  
**Review type:** static, read-only source review  
**Threat model:** every uploaded CAP component, metadata value, bytecode and invocation sequence is untrusted, including content delivered through authenticated GlobalPlatform sessions.

## 1. Executive summary

Seven security findings survived end-to-end source verification: **one Critical** and **six Medium**. The Critical defect is a previously documented, still-active library-transition owner laundering path that can turn an attacker-supplied array handle into a current reference in a victim applet's heap through both package statics and global `Object[]` entries. The Medium defects cover two distinct aborted-object revival paths, cross-package reference-array type confusion, panic-on-allocation-failure in CAP-driven array/scratch allocations and control-flow validation, and persistent denial of all eight dynamic package slots through mutually importing packages.

No parser-originating native out-of-bounds access, arbitrary native dispatch, use-after-free, infinite-loop recovery failure or native-memory overwrite was confirmed in the reviewed paths. The allocator-panic availability findings are deliberately not described as memory corruption. These are bounded negative results, not a claim that hostile CAP execution is safe. The project intentionally relies on incomplete runtime verification rather than full load-time type/data-flow verification; that context is not counted again as a standalone vulnerability.

Five additional mechanisms remain hypotheses because their security impact or current hostile-input path is unresolved. `select()` accepting a reference as true was not called a privilege escalation because an applet may legally return true. The earlier caller exception-PC concern was rejected after checking validated instruction boundaries. Concurrent fixes removed the earlier deep-stack and SIO numeric-parameter hypotheses from the current baseline. No code or CAP was executed for this review.

## 2. Method and evidence boundaries

The review follows hostile values through this chain:

`CAP bytes → LOAD/INSTALL/restore admission → stored metadata → method/frame resolution → opcode or native handler → security effect → exception and next-APDU recovery`.

A **confirmed finding** requires current-source evidence for that whole chain and a concrete security consequence. A **confirmed mechanism with unresolved impact** appears only under hypotheses. Controlled rejection, generic incompleteness of bytecode verification, style issues, dormant code and unexecuted assurance wishes are not findings.

Severity reflects impact and preconditions: **Critical** denotes cross-context compromise or a credible native-control primitive; **High** denotes a significant isolation, execution-integrity, native-memory or uncontrolled-recovery violation; **Medium** denotes a meaningful but confined type/lifecycle integrity defect or bounded security-relevant availability failure; **Low** denotes a narrow concrete residual security effect. Confidence concerns source certainty, not a claim of runtime reproduction.

No builds, tests, crafted CAPs, reproducers, emulator runs or hardware/PC/SC operations are performed. Earlier reviews and checked-in tests are used only as leads, not as runtime evidence. Runtime exploit reliability, compiler-generated behavior and physical recovery are not claimed.

## 3. Review coverage

The source review covers:

- GlobalPlatform CAP block assembly, final LOAD, INSTALL, DELETE and restore in `src/cap_load.cpp`, import dependency closure and cycle behavior in `src/cap_package_dependencies.hpp`, CAP-slot publication/revision handling in `src/cap_store.cpp`, and cached CAP views in `choupi/src/jc_handlers/flashmemory.cpp`.
- Component framing and variable-length records in `choupi/src/jc_handlers/jc_cap.cpp` and `choupi/src/jc_cap/`; constant-pool, import/export, class and token resolution in `src/cap_constant_pool_validation.hpp`, `src/cap_load.cpp`, and the `jc_cp.cpp`, `jc_class.cpp`, `jc_export.cpp` handlers.
- Descriptor and Descriptor-free method ranges, instruction-width decoding, branch/switch/handler targets and runtime PC checks in `src/cap_method_body_bounds.hpp`, `src/cap_instruction_boundaries.hpp`, `jc_method.cpp`, `pc_t.hpp`, `bc_branching.cpp` and `bc_exceptions.cpp`.
- Typed values, frames, locals, deep operand access, invocation and returns in `stack.cpp`, `frame.cpp`, `bc_invoke.cpp`, `bc_return.cpp`, the stack/local handlers and `shareable_arguments.hpp`.
- Reference representation and lookup, arrays and instance fields, library statics, contexts/SIO, transaction abort, garbage collection, deletion and persistence in `jref_t.*`, `heap.cpp`, `jc_array.cpp`, `jc_instance.cpp`, `context.cpp`, `jc_static.cpp`, `flashmemory.cpp` and `persistent_inventory.cpp`.
- ROM-only native opcode gating and the generated native-marshalling contract, including selector validation, raw-array exceptions and primitive RMI request/response marshalling. Internal `RuntimeBridge` import reachability, native array/resource consumers, scratch allocation, and APDU root-entry/output handling were traced separately. Resource checks include `execution_budget.*`, `recoverable_allocation.*`, the Java allocation reserve and the ArrayLogic/Util call paths into native code.

Normal-build security switches in `choupi/src/jc_config.h` are considered when assessing reachability. PC-only diagnostics, trusted-ROM behavior, physical flash attacks, unrelated cryptography/transport and generic release-compliance questions are outside the findings scope.

## 4. Confirmed findings

| ID | Severity | Confidence | Finding | Root cause |
|---|---|---|---|---|
| RTK-01 | Critical | High | Library statics and global `Object[]` entries can redirect references into a victim heap | Executing-package identity replaces active caller ownership |
| RTK-02 | Medium | High | Aborted-transaction references survive in foreign transient and global arrays | Abort scans only the allocating context and skips foreign/global entries |
| RTK-03 | Medium | High for the type-check bypass | Reference-array component types lose their defining CAP namespace | Array metadata retains a CP offset without its package |
| RTK-04 | Medium | High for the failure mechanism | Valid CAP-driven arrays and native scratch copies can panic on allocation | Request-sized native allocations are neither reserved by size nor recoverable |
| RTK-05 | Medium | High | SIO exception-copy allocations survive caller transaction abort | The fresh caller exception is omitted from transaction-allocation tracking |
| RTK-06 | Medium | High for the panic mechanism | Hostile method-count amplification can panic during control-flow validation | Unbounded retained validation allocations run outside recovery scope |
| RTK-07 | Medium | High | Import cycles make loaded packages permanently mutually undeletable | Pairwise importer rejection has no cycle-breaking deletion operation |

RTK-01 and RTK-03 were already documented in the project backlog (`TODO.md:249-252` and `TODO.md:455`). They remain active in the reviewed source and are included for completeness, not presented as newly discovered issues. The expanded pass adds a global-`Object[]` form of RTK-01 and a global-container form of RTK-02. RTK-02 and RTK-05 are separate residual forms of transaction-allocation cleanup failure; substantial same-context cleanup already exists. The scratch-allocation part of RTK-04 was previously documented in `docs/review_20261127.md:21-25` and `TODO.md:374`; its direct array-construction variants broaden that known issue.

### RTK-01 — Critical: library statics and global reference arrays can redirect a reference into another applet's private object

**Confidence:** High, based on complete current-source provenance and heap-resolution chains for both containers.  
**Affected code:** `choupi/src/jc_bytecodes/bc_static.cpp:328-353` (`Bytecodes::bc_putstatic_a`), `choupi/src/jc_handlers/jc_static.cpp:292-324` (`getPersistentRefWithOwner`) and `:334-377` (`setPersistentRef`); global-array creation and ownership in `choupi/src/jni.cpp:1773-1812,2094-2095`, `choupi/src/heap.cpp:168-204`, and `choupi/src/jc_types/jc_array.cpp:925-1092,654-662`; loads and consumers in `choupi/src/jc_bytecodes/bc_array_access.cpp:309-340,434-456`, `choupi/src/stack.cpp:440-455`, and `choupi/src/heap.cpp:2694-2765`.  
**Status:** source-confirmed. The static-field form was previously documented and deferred in `TODO.md:249-252`; the global-array form was re-traced in the expanded pass. No new runtime reproduction was performed.

#### Root cause and trigger

An ordinary call into library code moves argument words into the new frame without rebasing their reference-owner sidecars, then changes the executing package (`choupi/src/jc_handlers/jc_method.cpp:398-400,513-526`; `choupi/src/stack.cpp:126-180`). This creates two different identities: the applet/security context whose heap contains the object, and the library package whose bytecode currently executes.

`bc_putstatic_a` collapses those identities. A reference still tagged `0xff` (“current”) is persisted with `context.getCurrentPackageID()` as owner (`bc_static.cpp:342-353`). While executing library **L**, that package is L even when the reference originated in calling applet **A**'s heap. `setPersistentRef` then takes its same-owner fast path (`jc_static.cpp:357-365`), skipping the foreign-reference path that would validate the actual owner heap.

A later library caller reads the raw handle through its own heap. `getPersistentRefWithOwner` converts a stored owner equal to the currently executing package back to `0xff` (`jc_static.cpp:300-308,317-324`). `Stack::pop_Reference` accepts that marker (`stack.cpp:440-455`), and `Heap::getArray`/`getInstance` interpret the handle in the current heap (`heap.cpp:2694-2765`).

A global `Object[]` provides a second storage path to the same sink. Public `JCSystem.makeGlobalArray` reaches `Heap::addGlobalArray`, which creates a reset-lifetime wildcard reference array in the global heap. `bc_aastore` supplies the original value owner. When that owner is still `0xff` during a library call, `JC_Array::setReferenceEntry` validates the handle in the active applet heap but stamps the global entry with `context.getCurrentPackageID()`—library L rather than caller A (`jc_array.cpp:1075-1092`). `bc_aaload` converts an entry owner equal to the executing package back to `0xff` (`bc_array_access.cpp:329-339`). Global array identity survives SIO argument and return marshalling, so two applets can legitimately share the container without sharing their private heaps. The unused `isReferenceEntryAccessible` predicate does not guard `aaload`.

The statically derived trigger is:

1. A hostile or compromised shared library exposes methods that store a caller-supplied object/array in either a package static or a global `Object[]`, and subsequently read or mutate it. For the global form, A and V legitimately receive the same global container.
2. Applet A supplies a private array with handle `h`.
3. Victim applet V, which has its own non-exported array at handle `h`, invokes the library's reader or writer.
4. The static or global-array load marks `h` current, and the array instruction resolves V's live array. V never supplied or authorized access to that array.

This is not speculative handle fabrication from an integer: every stack word remains reference-tagged, and the final heap slot is live and type-valid. The failure is that a valid raw handle in one security context is treated as the same object identity in another.

#### Impact

The library can read or modify a different applet's private persistent objects, defeating confidentiality, integrity and reference ownership. A byte-array collision is sufficient; no downstream class-verifier weakness is needed. The same owner confusion can also misroute reachability and create stale identity after reuse, but the finding does not depend on proving a use-after-free.

**Violated requirements:** SPEC `INV-19`; `SEC_INV_001`, `SEC_INV_002`, `SEC_INV_004`, `SEC_INV_005`; firewall requirements `FW-01`, `FW-04`, `SHR-01`, `SHR-10`.

#### Limiting conditions

The hostile package needs a shared-library path through which another applet supplies a reference and a victim later executes code that consumes that static or global container. Bounds, null and ordinary object-liveness checks still run; they do not establish cross-context object identity. A correct applet executing the library can be the victim; the library need not itself access V directly. The user-deferred status in project tracking does not remove the defect or make the affected invariants pass.

#### Recommended mitigation

Separate executing bytecode package identity from active security-context/heap identity throughout ordinary package transitions. Preserve the originating owner in stack argument sidecars, or resolve ownership from the actual owning heap before persisting a static or global-array reference. Reads must resolve foreign references through their recorded owner heap rather than converting to current solely because executing package IDs match. Apply the same owner model to global root enumeration, persistent restore, deletion and caches; the global-entry stamp must use the active applet package, not the executing library package. Regressions should cover two clients, both containers, arrays and instances, reads and writes, handle collisions, reset/restore and library/package deletion.

### RTK-02 — Medium: transaction-abort cleanup leaves usable references in foreign transient and global arrays

**Confidence:** High for survival and return of the reference; no use-after-free is claimed.  
**Affected code:** `choupi/src/context.cpp:528-561` (`on_applet_transaction_end`), `choupi/src/jc_types/jc_array.cpp:925-1000,1075-1133` (`setReferenceEntry`), `:1379-1399` (`nullTransientReferenceEntries`), global rooting at `:654-695`, persistent-body recovery at `:415-444`, `choupi/src/jc_bytecodes/shareable_arguments.hpp:236-266`, and `choupi/src/jc_bytecodes/bc_invoke.cpp:1500-1522`.  
**Status:** source-confirmed residual cross-context lifecycle defect; expanded from foreign local arrays to the global-array container.

#### Root cause and trigger

Allocations made during an applet transaction are recorded with their creating `Context` (`context.cpp:528-533,558-561`; for example `choupi/src/jc_bytecodes/bc_array_access.cpp:125-133`). Abort processing subsequently nulls only the creating context's stack and transient heap entries:

- `context.cpp:541-547` calls `nullReference` and `nullTransientReferences` only on `allocation.context`.
- `finish_applet_transaction` restores volatile undo records before invoking that hook (`choupi/src/jc_handlers/flashmemory.cpp:143-154`).
- `nullTransientReferenceEntries` explicitly skips entries with a foreign owner (`jc_array.cpp:1379-1399`).

The missing foreign entry is reachable through supported SIO behavior. `buildShareableInitialLocals` preserves the caller package as the source owner of a passed reference (`shareable_arguments.hpp:236-266`), and server locals retain that owner (`choupi/src/interpretor.cpp:326-334`). `bc_aastore` forwards the value owner (`bc_array_access.cpp:434-456`). `JC_Array::setReferenceEntry` deliberately permits a foreign reference in an active server's volatile reference array and records its source owner (`jc_array.cpp:945-983,998-1000`); transient contents do not receive volatile rollback snapshots (`jc_array.cpp:185-189`).

A wildcard global `Object[]` also accepts that foreign value and records A as its owner (`jc_array.cpp:968-987,1075-1092`). Its global heap is not the allocating context's heap, so `on_applet_transaction_end` never scans its entries. `visitGlobalReferences` and `clearGlobalReferences` operate by package owner for rooting and deletion, not abort rollback, and do not repair the missed invalidation.

A triggering sequence is therefore: client A starts a transaction and creates an object/array; A passes it to server B through Shareable invocation; B stores it either in its own `CLEAR_ON_RESET` `Object[]` or in a shared global `Object[]`; A aborts; and a subsequent B method returns the retained entry. `aaload` preserves the source owner (`bc_array_access.cpp:309-340`), and SIO return restores `0xff` when the returned owner is A (`bc_invoke.cpp:1500-1522`). A receives a live reference where Java Card requires null-equivalent behavior.

#### Impact

Abort no longer reliably revokes references to objects created in the aborted transaction. State that an applet expects to discard—including a newly initialized native, key or session object—can remain accessible and be revived across an SIO boundary. For a persistent array whose tag was established before abort and whose full live backing data remains available, a later access also reaches `recoverMissingPersistentBody`; after rollback removes the record and advances the rollback generation, that routine can write a replacement body from the retained RAM image (`jc_array.cpp:245-257,259-279,415-444`). This defeats transaction/reference lifecycle integrity across contexts and can undo the persistent-body removal for that case.

**Violated requirements:** SPEC `INV-14`; `TX-14` through `TX-17` and `TX-26`; `SEC_INV_005`. The persistence directive requiring references to objects created in aborted transactions to become null is directly implicated.

#### Limiting conditions and recovery analysis

The path requires a reference intentionally passed to another context before abort and stored in a volatile foreign-reference container. Persistent foreign array elements and foreign persistent fields fail closed and do not provide this path. Coordinated foreign/global-root traversal (`context.cpp:274-335`; `heap.cpp:500-527`; `jc_array.cpp:665-679`) ordinarily keeps the object reachable, so this review establishes **revival of an aborted object**, not reclaimed-memory reuse or UAF. Persistent-body recreation additionally requires an established persistent tag and `has_live_data_for_recovery`; post-commit compaction explicitly clears that flag. No native-memory corruption is asserted.

#### Recommended mitigation

For each tracked aborted `(owner package, handle)`, invalidate references across all registered foreign-reference arrays/instances and every applicable global, native and session root, in addition to the creating stack/heap. Do not skip a foreign entry when its recorded source owner matches the aborted allocation. Preserve persistent-record rollback as the other half of the operation, suppress RAM-backed persistent-body recovery for an allocation whose creation was rolled back, and only reclaim after coordinated invalidation has completed. Cover both local and global server containers, returned references, persistent and transient allocations, native factories, commit, and subsequent collection/reuse.

### RTK-03 — Medium: reference-array component checks resolve CAP types in the caller's package

**Confidence:** High that an incompatible element can pass the component check; broader exploit impact remains bounded as described.  
**Affected code:** `choupi/src/jc_types/jc_array.hpp:68-71`, allocation in `choupi/src/jc_bytecodes/bc_array_access.cpp:172-200`, checking in `choupi/src/jc_types/jc_array.cpp:989-1063`, and casts in `choupi/src/jc_bytecodes/bc_object.cpp:791-815` (`Bytecodes::docheck`).  
**Status:** source-confirmed type-system defect, previously tracked as `RV-20261106-27` (`TODO.md:455`). No native-memory or cross-context disclosure claim is made.

#### Root cause and trigger

For a reference array, `JC_Array` stores only `reference_type`, documented as a two-byte Constant Pool component offset (`jc_array.hpp:68-71`). It stores neither the defining package nor a resolved package-plus-class identity. `bc_anewarray` records the index from whatever package executes the allocation (`bc_array_access.cpp:172-200`).

The type is subsequently interpreted using `context.getCurrentPackage()`:

- `setReferenceEntry` creates its `ConstantPool_Handler` and `Class_Handler` from the current package and resolves both the destination component and nested reference-array types there (`jc_array.cpp:989-1063`).
- `docheck` resolves `type_in` and `type_out` through that same current package (`bc_object.cpp:791-815`).

A library B can allocate an array while executing for applet A in the same active applet context, then return it through an ordinary call. The array is not subject to the foreign-SIO-array rejection that applies to genuinely cross-context access. If B's stored index names component class T, while the same index in A's pool names unrelated class U, a U instance passes A's `aastore` compatibility check: both source and purported destination resolve as U, even though B created a T-typed array. With the reverse mapping, valid stores or casts fail.

#### Impact

The runtime's `aastore`, `checkcast` and `instanceof` component decisions can be inverted by colliding CP indexes. An object incompatible with the array's actual declared component can consequently be retained in a statically typed array and propagated across package/library boundaries. This directly defeats `BCV-15` and the defensive runtime type checks on which the Option-B interpreter depends.

**Violated requirements:** SPEC `INV-18`; `BCV-15`; `SEC_INV_018` as a missing effective runtime counterpart for array component typing.

#### Limiting conditions

The array must be created under one CAP namespace and consumed under another within a permitted same-context/library path, with a useful CP-index collision. Foreign-owner metadata remains separate. Later instance-field access and virtual invocation independently check concrete receiver classes, and this review did not establish native pointer confusion, arbitrary memory access or cross-context disclosure from the mistyped element. Those controls limit severity but do not make the array type decision correct.

#### Recommended mitigation

Persist and retain either a fully resolved component identity or the defining package ID plus CP reference. Resolve source and target types in their own defining namespaces on every store/cast, including nested reference arrays and restoration from persistent metadata. Preserve the `0xffff` native `Object[]` wildcard explicitly. Regressions should use two packages with colliding indexes, allocation in a library followed by applet stores/casts, incompatible and compatible elements, and fresh restore.

### RTK-04 — Medium: valid CAP-controlled array and scratch allocations can reach firmware panic-on-allocation-failure

**Confidence:** High for the allocation-failure mechanism and impact if allocation fails; practical timing depends on native-heap pressure.  
**Affected code:** direct array construction in `choupi/src/heap.cpp:60-80,1013-1071` and `choupi/src/jc_types/jc_array.cpp:77-140`; transient factories in `choupi/src/jni.cpp:386-413,1728-1769,2328-2333` and registration in `choupi/src/heap.cpp:1132-1165`; native scratch in `choupi/src/jni.cpp:501-576,2364-2413`; backing allocation in `choupi/src/jcvm_types/jcvmarray.hpp:73-110`; allocator policy in `src/recoverable_allocation.cpp:1-16,66-90`; reserve in `src/object_deletion_policy.hpp:1-11`.  
**Status:** source-confirmed availability defect. The scratch form was previously documented in `docs/review_20261127.md:21-25` and remains open in `TODO.md:374`; direct bytecode and transient-factory construction are additional forms. No allocation-exhaustion reproduction was run.

#### Root cause and trigger

`Heap::addArray` checks only whether the fixed 16 KiB Java-allocation reserve remains free, then constructs the entire requested array. `JC_Array::checkedBackingLength` permits backing data approaching 64 KiB and reference arrays additionally allocate per-element owner sidecars (`jc_array.cpp:77-87,93-140`). A valid large `newarray` or `anewarray` can therefore need substantially more than the amount the admission check required (`bc_array_access.cpp:85-133,172-200`).

`JCSystem.makeTransient*Array` has the same mismatch at an earlier point: `makeTransientArray` constructs a `std::shared_ptr<JC_Array>` before `addTransientArrayResult` applies its reserve check or transaction registration. The generated adapter then copies that array into heap storage, introducing another allocation (`choupi/javacard-sdk/rommask/src/main/java/pico/jcvm/rommask/jcaparser/mask/JCNativeFunctions.java:468`, generated `addTransientArrayResult` call). The `std::bad_alloc` handlers do not make an unscoped firmware allocation recoverable.

The native ArrayLogic primitive-copy and generic-fill implementations also allocate a `std::vector<uint8_t>` covering the entire requested byte range (`jni.cpp:530,567`). The non-atomic persistent `Util` byte-copy/fill paths do the same (`:2372,2402`). An installed applet can retain large arrays and live objects, reduce native headroom, and then request a valid large allocation or copy/fill whose true requirement exceeds remaining memory.

Outside an explicit `RecoverableAllocationScope`, firmware `operator new` uses the wrapped `std::malloc`; the Pico SDK's retained `PICO_MALLOC_PANIC` policy turns failure into `panic("Out of memory")` (`recoverable_allocation.cpp:1-16,66-89`). The limited scopes for frame creation, selected deletion work and PQC do not cover these paths, and C++ `catch` blocks cannot catch the SDK panic.

#### Impact

A hostile installed applet can turn resource pressure into a native device reset and loss of the current operation rather than the specified Java Card resource exception. Repeated APDUs can repeat the availability failure for every applet using the card. This is security-relevant denial of service at the CAP-to-native boundary, not merely exhaustion of that applet's own Java heap.

**Violated requirements:** SPEC `INV-07` (controlled Java Card API behavior) and `INV-22` (no `FAULT` on the untrusted-input path); `SEC_INV_017` (resource exhaustion must not violate security boundaries). The finding does not assert persistent rollback corruption or native-memory corruption.

#### Limiting conditions

Allocation failure is necessary; a large requested length alone is not proof of a panic. Lengths, array types, offsets and ranges are checked with widened arithmetic before these accesses. Current backing limits bound each individual request, although reference metadata and transient-copy construction add demand beyond backing bytes. Host builds normally throw `std::bad_alloc`; the panic mechanism described here is the ARM firmware allocator policy. Exact free-memory thresholds and availability after reboot were not tested.

#### Recommended mitigation

Make Java allocation admission account for the complete request, metadata and required temporary copies before construction, and perform allocation inside a genuinely recoverable scope that maps `std::bad_alloc` to the correct API exception. Avoid the transient-array copy by constructing directly in its final heap slot. Do not allocate native scratch proportional to an entire attacker-selected range on a panic path: chunk non-atomic operations while preserving overlap direction, and reserve atomic-operation storage recoverably before mutation. Exercise direct/transient arrays, byte/short/int copy and fill, reference owner sidecars, low-RAM conditions and a subsequent valid APDU on ARM.

### RTK-05 — Medium: SIO exception-copy allocations survive the caller's transaction abort

**Confidence:** High for the missed registration and surviving reference; no reclaimed-memory access is claimed.  
**Affected code:** `choupi/src/jc_bytecodes/bc_invoke.cpp:160-196` (`copySioExceptionToCaller`) and `:1464-1480` (SIO exception propagation); caller cleanup in `choupi/src/context.cpp:528-561`; ordinary registration examples in `choupi/src/jc_bytecodes/bc_object.cpp:552-573` and `choupi/src/jc_bytecodes/bc_array_access.cpp:125-133`.  
**Status:** source-confirmed caller-local lifecycle defect, distinct from RTK-02's foreign-container gap.

#### Root cause and trigger

When a Shareable server propagates an uncaught non-JCRE exception, `copySioExceptionToCaller` creates a fresh instance in the caller heap with `Heap::addInstance`, copies scalar fields, and returns the new local reference. The propagation path then invokes `doThrow(caller_exception)`. Unlike bytecode `new`, arrays and native factories, this fresh allocation has no `caller.noteTransactionAllocation(local_reference)` call. `Heap::addInstance` itself does not register it.

`on_applet_transaction_end` iterates only `transaction_allocations`; records restored by `FlashMemory_Handler` do not independently enumerate newly allocated RAM instances. The complete statically derived sequence is:

1. Applet A begins an applet transaction and calls Shareable server B.
2. B propagates a non-JCRE exception. The nested SIO path creates a new exception instance in A's heap and throws it into A.
3. A catches that exception, retains its local/stack reference, and aborts the transaction.
4. Abort rollback and the allocation-end hook run without a record for the copied instance. A's reference therefore remains live and usable instead of behaving as null.

The JCRE-owned case is different: it maps to a cached per-caller runtime exception root and must not be treated as a fresh transaction allocation. This finding concerns only the non-JCRE copy.

#### Impact

The caller can continue using an object created inside an aborted transaction, contrary to the same null-equivalence rule as RTK-02 but without any foreign retaining container. Scalar exception state copied from the server can consequently remain reachable after A explicitly aborts, and subsequent retention can extend that lifetime.

**Violated requirements:** SPEC `INV-14`; `TX-14` through `TX-17` and `TX-26`; `SEC_INV_005`.

#### Limiting conditions

The caller must have an active transaction, invoke a server that propagates a non-JCRE exception, catch the copied exception, and retain it across abort. Ordinary uncaught termination or a JCRE cached exception does not supply the trigger. The source instance's private non-global reference fields are rejected during copying, so this path does not itself expose B's private object graph. No UAF or native-memory corruption is asserted.

#### Recommended mitigation

Immediately after the fresh caller instance is created, register it with `caller.noteTransactionAllocation(local_reference)` before any later copy or throw can exit the routine. Do not register the cached JCRE-runtime case as fresh. Add statically targeted regressions for caught versus uncaught SIO exceptions, commit versus abort, stack/local/static retention and subsequent allocation reuse.

### RTK-06 — Medium: control-flow validation retains hostile-count scratch allocations on the firmware panic path

**Confidence:** High for the unscoped panic mechanism; the precise single-CAP exhaustion threshold is statically estimated, not measured.  
**Affected code:** `choupi/src/jc_handlers/jc_method.cpp:209-327` (`validate_cap_control_flow`), called by `src/cap_load.cpp:1311-1315` (`finishLoad`) and `:1405-1413` (`installAndMakeSelectable`); allocation policy in `src/recoverable_allocation.cpp:1-16,66-90`.  
**Status:** source-confirmed availability defect at LOAD/INSTALL admission; no sizing experiment or firmware run was performed.

#### Root cause and trigger

Control-flow validation collects all referenced method starts, then retains a `Body` for every distinct nonabstract body. Each `Body` owns a separately allocated instruction-start bitmap, and the enclosing `std::vector<Body>` retains all bodies until handler validation completes (`jc_method.cpp:223-279`). Vector growth also temporarily requires old and new allocations. Although starts are deduplicated and each body is checked, no aggregate method-count or validation-memory bound replaces that retained storage.

A Descriptor-free CAP can supply thousands of distinct valid method starts through class/export/static-method references within the 65,535-byte CAP limit. On the 32-bit ARM layout, the `Body` vector, start vector and bitmap payloads can grow to hundreds of KiB, with vector-growth overlap and allocator overhead on top. When any allocation fails, `operator new` uses panic-on-failure firmware allocation because neither LOAD nor INSTALL establishes a `RecoverableAllocationScope` around validation. The apparent `catch (...)` at `jc_method.cpp:325-327` therefore cannot turn that failure into a controlled rejection.

#### Impact

A hostile CAP can cause card-manager LOAD or INSTALL to reset the device rather than reject the CAP and continue servicing APDUs. The validator runs before package publication, limiting this path's persistent-storage effect but not the immediate denial of service.

**Violated requirements:** SPEC `INV-22`; `SEC_INV_017` and `SEC_INV_018`; resource requirements `RES-07` and `RES-08`.

#### Limiting conditions

The CAP must be structurally coherent enough to reach this stage and expose many valid distinct starts. Deduplication, the 16-bit CAP-length bound and all instruction checks remain effective. Exact ARM thresholds depend on toolchain vector layout/growth, current native heap usage and firmware profile; those details and reboot recovery were not measured. This is allocation-driven panic, not a bitmap OOB or claimed parser memory corruption.

#### Recommended mitigation

Bound validation scratch explicitly or stream handler checks without retaining every bitmap. Put the validation call in a correctly scoped recoverable-allocation region and translate `std::bad_alloc` to a normal LOAD/INSTALL failure, checking that all surrounding parser allocations have the same policy. Reserve capacity with an enforceable cap rather than allowing geometric growth to determine worst-case residency.

### RTK-07 — Medium: mutually importing packages cannot be deleted and can consume every dynamic package slot permanently

**Confidence:** High for the supported-operation deadlock and persistent slot exhaustion.  
**Affected code:** `src/cap_load.cpp:1273-1367` (`finishLoad`), `:1370-1471` (INSTALL dependency validation), and `:1590-1633,1730-1755` (`deleteObject`); `src/cap_package_dependencies.hpp:21-65` (`findImporter`); slot allocation in `src/cap_load.cpp:1090-1102` and `src/cap_execution_policy.hpp:8-16`.  
**Status:** source-confirmed persistent lifecycle/resource defect. No physical deletion sequence was executed.

#### Root cause and trigger

Final LOAD validates package structure without requiring imported packages to be resident; dependency-closure resolution is deferred to INSTALL (`cap_load.cpp:1294-1315,1458-1471`). Two load-only packages can therefore be admitted in either order with mutual imports. INSTALL's bounded worklist explicitly tolerates package cycles (`cap_load.cpp:1037-1087`).

Package DELETE independently asks whether any other stored package imports the target. `findImporter` treats an Import-component AID match as a blocking dependent, even if that dependent is another member of the same cycle. `deleteObject` unconditionally returns `0x6985`; `delete_related_objects=true` does not bypass this branch (`cap_load.cpp:1622-1632`). There is no supported dependency-group or cycle-breaking package deletion.

The trigger is consequently:

1. LOAD package A importing not-yet-resident B, then LOAD package B importing A. Neither needs an installed applet.
2. DELETE A is blocked by B and DELETE B by A; reset does not change the stored imports.
3. Repeat with four disjoint pairs. All eight dynamic IDs 56–63 then remain occupied and cannot be reclaimed through supported GlobalPlatform DELETE operations.

#### Impact

Hostile CAP content can persistently deny package installation and lifecycle recovery across resets. Blocking deletion of a package with an ordinary external dependent is intentional; the defect is that members of an admitted closed dependency cycle each prevent the only operation that could break that cycle.

**Violated requirements:** SPEC `INV-11`; `SEC_INV_017` and `SEC_INV_019`; resource requirements `RES-09`, `RES-11` and `RES-17`.

#### Limiting conditions

The attacker needs GlobalPlatform LOAD capability and sufficient transfer/storage capacity; authentication does not make CAP dependency metadata trustworthy under this review's threat model. The mechanism consumes package slots, not an unbounded number of unique packages, and no applet execution is required. It does not grant code execution, expose data or bypass deletion of genuinely external live dependents.

#### Recommended mitigation

Either reject a new LOAD that completes a dynamic-package cycle, or provide graph-aware atomic deletion for a strongly connected component after proving there are no external dependents, installed instances, live proxies or foreign roots that must be preserved. `delete_related_objects` must not blindly erase outside dependents. Add cycle lengths two through eight, cycles with an external incoming dependency, reset/retry, and eventual successful fresh LOAD to the lifecycle test matrix.

## 5. Unresolved hypotheses — not confirmed findings

The following code mechanisms are real, but a decisive hostile-input or security-impact edge remains open. They are not counted in the executive-summary finding totals and have no headline severity.

### RTK-H02 — Descriptor-free `invokespecial` can execute private code with an unrelated receiver

Receiver compatibility for an internal `StaticMethodref` is checked only if `descriptorDeclaringClass()` succeeds (`choupi/src/jc_bytecodes/bc_invoke.cpp:850-879`). Descriptor omission or a falsely mapped Descriptor can therefore run code associated with class A using class B as `this` (`bc_invoke.cpp:685-894`). This is already part of the documented incomplete Descriptor-free verification model.

Subsequent instance-field resolution independently requires receiver-class compatibility (`choupi/src/jc_bytecodes/bc_object_field.cpp:145-201`), and ordinary receiver/owner/native guards remain. No wrong-object field access, unauthorized native operation or data disclosure was established. A security finding would require a concrete A-private operation whose effect depends on B's identity without encountering those later guards. Derive declaring-class association from validated Class/Method structure and fail closed when unavailable.

### RTK-H04 — Restore trusts earlier control-flow admission

Final LOAD validates structural data and full control flow before publication (`src/cap_load.cpp:1273-1315`), and INSTALL repeats both (`:1405-1412`). `restorePackageForAid` and `restoreInstalledForAid` repeat only `validate_cap_code` (`:1807-1831,1834-1861`), as explicitly documented by the comment at `:1307-1310`.

A current hostile upload cannot use this omission to publish invalid control flow. Exploitation requires legacy bytes installed by an older policy, or independently modified flash that nevertheless has accepted metadata/CRC. INSTALL closes the identified legacy package case before new installation, while already-installed legacy applets remain the relevant uncertainty. No present CAP-ingestion bypass was established. A shared structural-plus-CFG admission routine at every publication/restore boundary, or a verified admission-generation marker, would make this assumption explicit and enforceable.

### RTK-H05 — SIO return marshalling follows the actual result kind, not the declared signature

`buildShareableInitialLocals` records whether a Descriptor return type was found but does not return that declared kind (`choupi/src/jc_bytecodes/shareable_arguments.hpp:137-143,164-277`). After a successful nested SIO call, `bc_invoke` switches solely on `server_stack.getRootReturnKind()` and marshals that actual kind (`choupi/src/jc_bytecodes/bc_invoke.cpp:1486-1528`). It never compares the actual kind with the server Descriptor's declaration. A short-declared server can consequently return a reference word, or vice versa, into a malicious or mismatched client call.

Typed downstream loads, field access, array access and native argument conversion often reject the mismatch, and no unauthorized operation, reference forgery or native-pointer conversion was established from this contract violation alone. Compare actual return kind with the validated declared signature before creating caller stack values. This supersedes the earlier draft's incorrect statement that SIO return marshalling rejects such mismatches.

### RTK-H06 — `anewarray` stores its CP operand without first resolving it as a Classref

`bc_anewarray` reads the 16-bit operand and passes it directly to `Heap::addArray` as `reference_type` (`choupi/src/jc_bytecodes/bc_array_access.cpp:172-200`). It does not first require the current CP entry to resolve to a Classref, as the bytecode contract requires. Some later stores/casts resolve it in a consuming package and fail, while a wildcard or colliding entry can alter the component decision.

The missing immediate resolution is a confirmed validation omission, but its namespace-confusion consequence is already covered by RTK-03 and no distinct privilege, OOB or native-memory sink was established. Validate the entry and its resolved class at allocation while preserving the defining package identity; do not treat this separate omission as another confirmed vulnerability without a separate security effect.

### RTK-H07 — `dup_x`/`swap_x` do not enforce all 32-bit word-integrity restrictions

`Stack::dup` and `Stack::swap` validate widths, available operands and capacity but copy arbitrary tagged words without checking that each selected range preserves complete int values (`choupi/src/stack.cpp:828-889,920-985`). Hostile bytecode can therefore split or duplicate int halves contrary to the specified operand-shape restrictions.

The copied words retain `IntLowWord`/`IntHighWord` tags, and examined typed loads/arithmetic do not turn an orphaned half into a reference or native pointer. Only a runtime type/conformance defect was established. Enforce legal 16-/32-bit source and insertion ranges while continuing to copy owner and kind sidecars; promotion requires a concrete security-relevant consumer of the malformed words.

## 6. Important rejected or duplicate leads and controls observed

| Lead | Disposition |
|---|---|
| **`select()` consumes a reference as true.** `bc_areturn` preserves `ReturnKind::Reference`, but `invoke_selected_applet_method` checks only value availability and `choupi_vm_select_applet` tests the raw compact value for nonzero (`choupi/src/main.cpp:2522-2602`; `choupi/src/jc_bytecodes/bc_return.cpp:58-75`; `choupi/src/stack.cpp:242-268`). This is a confirmed return-contract defect and should be fixed by requiring a `Short` result at the native boundary. It is not counted as a security finding because the applet could legally return true and no route to another applet or additional privilege was established. |
| **Cross-method exception target.** Runtime scanning may decode into package Method data, but range ownership, final `pc_t` body checks, and LOAD/INSTALL CFG validation constrain the destination. No current cross-method transfer was established. |
| **Caller exception matching uses `invoke_offset + 1`.** `bc_exceptions.cpp:338-345` adds one for an unwound caller, but protected ranges use validated instruction boundaries and an exclusive `start + length` end. Invocation instructions are at least three bytes. At every legal start/end decision, an invoke at `p` and pseudo-PC `p + 1` have identical inclusion: both include a range starting at `p`, both exclude a range ending at `p`, and both lie before a later boundary. The earlier wrong-handler hypothesis is therefore rejected rather than retained as a finding. |
| **General return-type omission.** Ordinary typed consumers often reject kind mismatches. SIO itself does **not** compare actual and Descriptor-declared return kinds; that narrower contract defect is retained as H05 because no security sink was established. The concrete untyped root `select()` consumer above is reported separately rather than treating every mismatch as an exploit. |
| **Out-of-bounds `std::vector::at()` handle lookup.** Heap lookup throws for an invalid handle; the interpreter catch-all records a SecurityException, unwinds and returns a controlled status (`choupi/src/interpretor.cpp:669-705`). No bytecode path that makes this an uncontrolled native termination or surviving-state bypass was found. |
| **Native raw-array dispatcher exceptions.** AID and OwnerPIN raw-array implementations perform their own deselect, array-kind and bounds checks (`choupi/src/jni.cpp:2462-2520`; `choupi/src/native_owner_pin.cpp:190-244`). Bypassing generic dispatcher array conversion does not itself expose unchecked native memory access. |
| **Unsorted/duplicate `lookupswitch` keys and repeated boundary scans.** These can change or cost applet execution, but all selectable targets remain validated and finite execution is governed by the firmware budget. No INV-22 fault, hang or recovery failure follows from those facts alone. Unsorted keys are at most a conformance issue here. |
| **Stable handles lack a generation counter.** That design increases reliance on complete invalidation, but no additional independent missed-root chain survived inspection. RTK-01 and RTK-02 identify specific provenance/abort defects instead of claiming a generic stale-handle exploit. Coordinated foreign-root traversal, revisioned CAP views and owner/type/liveness checks remain meaningful controls. |
| **No per-owner resource quota.** Shared memory policy remains a design limitation, but absence of a per-owner quota by itself was not treated as a separate vulnerability. RTK-04 and RTK-06 identify specific panic-on-allocation-failure paths, while RTK-07 identifies a concrete unreclaimable-slot lifecycle state. |
| **Direct hostile import of `pico.jcvm.runtime` / RMI bridge.** `Import_Handler::getPackageIndex` rejects a dynamic package importing a non-public ROM package (`choupi/src/jc_handlers/jc_import.cpp:229-277`), using the public-AID allowlist at `:91-123`. The suspected direct `processRemoteInvoke`, sensitive-result and OwnerPIN-bridge reachability therefore fails before execution. |
| **Quadratic Descriptor method-offset walks.** `valid_descriptor_static_method_offsets` can re-walk descriptor methods for each internal static-method CP entry (`src/cap_constant_pool_validation.hpp:240-292`). The aggregate CAP-size limit bounds the nested product, and no measured watchdog, response-time or recovery violation was established. Memoizing offsets would be useful hardening, but converting the operation count to seconds would be speculative here. |
| **Stored per-instance package-AID length before fixed-buffer copies.** Corrupt metadata could make `cap_store` consumers copy more than 16 bytes, but the firmware write path derives bounded lengths from validated CAP content. Reaching this condition requires independently corrupted stored metadata with accepted integrity fields, not hostile CAP upload; it is therefore outside this finding set rather than a claimed CAP-triggered overwrite. |
| **Eight-slot persistent-PIN validation cache.** New validations evict older entries (`choupi/src/native_owner_pin.cpp:85-113`), causing a later `isValidated()` to report false. The result is fail-closed and does not supply authentication or retry-counter bypass. It remains a tracked API-conformance defect, not promoted here without a cross-principal security effect. |

**Fixed during the expanded pass — deep-stack pointer formation.** The earlier snapshot formed `TOS - n` or decremented `TOS` before checking bounds. Commit `e3510951` now compares `n` with available depth before pointer formation in the deep-stack helpers and checks `TOS <= OP` before decrementing in `Frame::pop_Value` (`choupi/src/stack.cpp:542-643`; `choupi/src/frame.cpp:59-76`). Even before that fix, no OOB dereference or surviving applet state had been established; the mechanism was a hardening hypothesis, not a confirmed memory-corruption finding. The current source was read, but this review did not run its regressions.

**Fixed during the expanded pass — SIO numeric parameter kinds.** The earlier marshalling code read raw words for numeric arguments. Commit `16c8a55c` now requires `Primitive` for boolean/byte/short and adjacent `IntLowWord`/`IntHighWord` kinds for int before creating the receiving locals (`choupi/src/jc_bytecodes/shareable_arguments.hpp:164-224`). The previous absence of those checks had no established reference-forging or privilege sink and was only a hypothesis. The fixed source was read without executing its tests.

**Fixed during the expanded pass — response-chain output bounds.** The earlier review snapshot's `ShortApduResponseChain::take` selected `remaining` without subsequently clamping it to `output_capacity` whenever `remaining < expected_length`. That made an oversized remaining chain a potential output-buffer overwrite precondition, although the aggregated source record identifies existing callers as sizing their buffers safely. Commit `8e061b7d` changed the selection to the minimum of remaining data, expected length and output capacity before `memcpy` (`src/short_apdu.hpp:110-134` at the stated baseline). The fixed current code was read and this historical defect is **not counted as an active finding**; no runtime regression was run by this review.

Several important controls survived adversarial tracing:

- Final LOAD and INSTALL run structural/import validation plus whole-body instruction decoding, including untaken branches/switches and handler ownership (`src/cap_load.cpp:1273-1315,1405-1412`; `choupi/src/jc_handlers/jc_method.cpp:209-328`). Uploaded `jsr`/`ret` is rejected.
- Method-body derivation uses consistent one-based Method offsets and next-start limits; runtime `pc_t` checks operand fetches and taken destinations. Descriptor-free private method-start provenance remains a documented residual assurance gap, not a newly claimed OOB.
- Dynamic CAP views require a matching storage revision, address and length, and deleted dynamic packages fail closed (`choupi/src/jc_handlers/flashmemory.cpp:3113-3155`).
- Stack values carry kinds and owner metadata; normal local, array, field and arithmetic operations prevalidate ranges. Arithmetic helpers use unsigned wrapping conversions (`choupi/src/jc_utils.hpp:88-149`), and signed division handles zero and minimum/-1 (`bc_arithmetic.cpp:264-283,564-583`).
- Uploaded `impdep1`/`impdep2` cannot directly select native dispatch. Legitimate ROM native calls still require argument and ownership validation at their respective boundaries.

## 7. Invariant cross-check and limitations

### Product and security invariants

| SPEC area | Review result |
|---|---|
| `INV-01`–`INV-03` | ARM native-interpreter/CAP trust boundary guided the review. No source or bytecode was changed. RISC-V and Java firmware implementations were not considered. |
| `INV-04`–`INV-06` | Cryptographic primitive correctness, second-core behavior and host USB enumeration were not part of this CAP-focused review. |
| `INV-07` | CAP 2.x component handling, Descriptor-present/free behavior and API linkage were reviewed. RTK-04 is an uncontrolled native failure on API and allocation paths; RTK-03, H02, H04 and H06/H07 identify bounded residual concerns. No general compatibility claim is made. |
| `INV-08`–`INV-12` | Capability reporting, extended APDU transport, shipping state and key replacement were not finding targets. LOAD/INSTALL/DELETE dependency and slot lifecycle behavior was reviewed despite SCP03 authentication: RTK-07 makes cyclic imports unreclaimable and violates `INV-11`. SCP03/key-replacement authorization itself was not reassessed. |
| `INV-13`–`INV-17` | Persistence, transaction rollback, object reachability and allocation behavior were reviewed across SIO, GC and deletion paths. RTK-02 and RTK-05 violate `INV-14` through distinct missed invalidation/registration paths. RTK-07 gives a persistent resource-lifecycle effect. No UAF was established. `INV-17` is unused by the specification. |
| `INV-18` | All uploaded CAP content was treated as hostile. RTK-03 is a concrete runtime type-check defect and RTK-06 is an admission-time availability failure; H02 and H04–H07 document unresolved verification/runtime-contract mechanisms. The declared incomplete full-verifier goal is not itself repeated as a finding. |
| `INV-19` | RTK-01 is a confirmed cross-context confidentiality/integrity violation. RTK-02 concerns lifecycle revocation across an explicitly established SIO path. |
| `INV-20`–`INV-21` | Side channels and protected key storage were outside the requested CAP memory-safety/isolation focus; no assurance claim is made. |
| `INV-22` | RTK-04 and RTK-06 are source-confirmed native allocator-panic availability paths under resource pressure. RTK-07 causes persistent slot unavailability but not a VM fault. No unbounded hang was established. H04 retains static legacy-state uncertainty; reboot/subsequent-APDU recovery was not tested. |
| `INV-23`–`INV-27` | Effective security-switch defaults were considered. No build profile, immutable fixture, UF2, physical acceptance or diagnostic-output assessment was performed. Existing tests were not treated as executed evidence. |
| `INV-28` | Declared package/persistent-store capacities and allocation limits informed DoS triage. RTK-07 makes normal exhaustion of the eight slots irreversible through supported DELETE; ordinary capacity exhaustion alone was not mislabeled an `INV-22` failure or used to change any invariant. |

The security conclusions map to `SEC_INV_001/002/004/005/017/018/019` as identified in the individual findings. Other `SEC_INV_xxx` requirements were not thereby marked passing: transport/fault injection, persistent tear recovery, cryptographic secret side channels and independent hardware containment are not established by this static CAP review.

### Static-review limitations

- Source inspection cannot establish generated-code exploitation of C++ UB, concrete timing/resource starvation, runtime exploit reliability or hardware behavior after a malformed operation.
- No sanitizer, fuzzing, unit/integration test, emulator, firmware or physical-token run was performed. Checked-in regressions and historical results are not new evidence.
- CAP parsers, execution and lifecycle paths received differential tracing; unrelated cryptographic internals, transport protocol completeness and release criteria were outside scope. Native API coverage was focused on CAP-driven reference/array/resource boundaries rather than every algorithm implementation.
- “Not confirmed” means the reviewed source did not close the required chain. It does not prove that no further hostile-CAP vulnerability exists elsewhere in the codebase.
