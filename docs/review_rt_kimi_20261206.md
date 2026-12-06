# Adversarial CAP/JCVM security review

**Review date:** 2026-12-06  
**Reviewed source baseline:** `797a599801551124141f02a68edd11585ff2cff8`  
**Review type:** static, read-only source review  
**Threat model:** every uploaded CAP component, metadata value, bytecode and invocation sequence is untrusted, including content delivered through authenticated GlobalPlatform sessions.

## 1. Executive summary

Three security findings survived end-to-end source verification: **one Critical** and **two Medium**. The Critical defect is a previously documented, still-active shared-library static-reference owner laundering path that can turn an attacker-supplied array handle into a current reference in a victim applet's heap. The Medium defects permit references to transaction-created objects to survive an abort across SIO, and allow reference-array component checks to use the wrong package's constant pool.

No parser-originating native out-of-bounds access, arbitrary native dispatch, use-after-free, uncontrolled device fault or infinite-loop recovery failure was confirmed in the reviewed paths. These are bounded negative results, not a claim that hostile CAP execution is safe. The project intentionally relies on incomplete runtime verification rather than full load-time type/data-flow verification; that context is not counted again as a standalone vulnerability.

Five additional mechanisms are documented as hypotheses because their security impact or current hostile-input path is unresolved. In particular, out-of-range pointer formation in deep-stack helpers was not equated with memory corruption, and `select()` accepting a reference as true was not called a privilege escalation because an applet may legally return true. No code or CAP was executed for this review.

## 2. Method and evidence boundaries

The review follows hostile values through this chain:

`CAP bytes → LOAD/INSTALL/restore admission → stored metadata → method/frame resolution → opcode or native handler → security effect → exception and next-APDU recovery`.

A **confirmed finding** requires current-source evidence for that whole chain and a concrete security consequence. A **confirmed mechanism with unresolved impact** appears only under hypotheses. Controlled rejection, generic incompleteness of bytecode verification, style issues, dormant code and unexecuted assurance wishes are not findings.

Severity reflects impact and preconditions: **Critical** denotes cross-context compromise or a credible native-control primitive; **High** denotes a significant isolation, execution-integrity, native-memory or uncontrolled-recovery violation; **Medium** denotes a meaningful but confined type/lifecycle integrity defect or bounded security-relevant availability failure; **Low** denotes a narrow concrete residual security effect. Confidence concerns source certainty, not a claim of runtime reproduction.

No builds, tests, crafted CAPs, reproducers, emulator runs or hardware/PC/SC operations are performed. Earlier reviews and checked-in tests are used only as leads, not as runtime evidence. Runtime exploit reliability, compiler-generated behavior and physical recovery are not claimed.

## 3. Review coverage

The source review covers:

- GlobalPlatform CAP block assembly, final LOAD, INSTALL and restore in `src/cap_load.cpp`, CAP-slot publication and revision handling in `src/cap_store.cpp`, and cached CAP views in `choupi/src/jc_handlers/flashmemory.cpp`.
- Component framing and variable-length records in `choupi/src/jc_handlers/jc_cap.cpp` and `choupi/src/jc_cap/`; constant-pool, import/export, class and token resolution in `src/cap_constant_pool_validation.hpp`, `src/cap_load.cpp`, and the `jc_cp.cpp`, `jc_class.cpp`, `jc_export.cpp` handlers.
- Descriptor and Descriptor-free method ranges, instruction-width decoding, branch/switch/handler targets and runtime PC checks in `src/cap_method_body_bounds.hpp`, `src/cap_instruction_boundaries.hpp`, `jc_method.cpp`, `pc_t.hpp`, `bc_branching.cpp` and `bc_exceptions.cpp`.
- Typed values, frames, locals, deep operand access, invocation and returns in `stack.cpp`, `frame.cpp`, `bc_invoke.cpp`, `bc_return.cpp`, the stack/local handlers and `shareable_arguments.hpp`.
- Reference representation and lookup, arrays and instance fields, library statics, contexts/SIO, transaction abort, garbage collection, deletion and persistence in `jref_t.*`, `heap.cpp`, `jc_array.cpp`, `jc_instance.cpp`, `context.cpp`, `jc_static.cpp`, `flashmemory.cpp` and `persistent_inventory.cpp`.
- ROM-only native opcode gating and the generated native-marshalling contract, including raw-array exceptions, with focused checks of native array/resource consumers reachable using hostile arguments.

Normal-build security switches in `choupi/src/jc_config.h` are considered when assessing reachability. PC-only diagnostics, trusted-ROM behavior, physical flash attacks, unrelated cryptography/transport and generic release-compliance questions are outside the findings scope.

## 4. Confirmed findings

| ID | Severity | Confidence | Finding | Root cause |
|---|---|---|---|---|
| RTK-01 | Critical | High | Shared-library statics can redirect references into a victim heap | `bc_putstatic_a` / `Static_Handler` owner translation |
| RTK-02 | Medium | High | Aborted-transaction references survive in foreign transient arrays | Abort scans only the allocating context and skips foreign entries |
| RTK-03 | Medium | High for the type-check bypass | Reference-array component types lose their defining CAP namespace | Array metadata retains a CP offset without its package |

RTK-01 and RTK-03 were already documented in the project backlog (`TODO.md:249-252` and `TODO.md:455`). They remain active in the reviewed source and are included for completeness, not presented as newly discovered issues. RTK-02 is the residual cross-context form of the transaction-allocation cleanup problem; substantial same-context cleanup already exists.

### RTK-01 — Critical: shared-library statics can redirect a reference into another applet's private object

**Confidence:** High, based on a complete current-source provenance and heap-resolution chain.  
**Affected code:** `choupi/src/jc_bytecodes/bc_static.cpp:328-353` (`Bytecodes::bc_putstatic_a`), `choupi/src/jc_handlers/jc_static.cpp:292-324` (`getPersistentRefWithOwner`) and `:334-377` (`setPersistentRef`), with consumers in `choupi/src/stack.cpp:440-455` and `choupi/src/heap.cpp:2694-2720`.  
**Status:** source-confirmed; previously documented and deferred in `TODO.md:249-252`. No new runtime reproduction was performed.

#### Root cause and trigger

An ordinary call into library code moves argument words into the new frame without rebasing their reference-owner sidecars, then changes the executing package (`choupi/src/jc_handlers/jc_method.cpp:398-400,513-526`; `choupi/src/stack.cpp:126-180`). This creates two different identities: the applet/security context whose heap contains the object, and the library package whose bytecode currently executes.

`bc_putstatic_a` collapses those identities. A reference still tagged `0xff` (“current”) is persisted with `context.getCurrentPackageID()` as owner (`bc_static.cpp:342-353`). While executing library **L**, that package is L even when the reference originated in calling applet **A**'s heap. `setPersistentRef` then takes its same-owner fast path (`jc_static.cpp:357-365`), skipping the foreign-reference path that would validate the actual owner heap.

A later library caller reads the raw handle through its own heap. `getPersistentRefWithOwner` converts a stored owner equal to the currently executing package back to `0xff` (`jc_static.cpp:300-308,317-324`). `Stack::pop_Reference` accepts that marker (`stack.cpp:440-455`), and `Heap::getArray`/`getInstance` interpret the handle in the current heap (`heap.cpp:2694-2765`).

The statically derived trigger is:

1. A hostile or compromised shared library exposes methods that store a caller-supplied object/array in a static and subsequently read or mutate it.
2. Applet A supplies a private array with handle `h`.
3. Victim applet V, which has its own non-exported array at handle `h`, invokes the library's reader or writer.
4. The static load marks `h` current, and the array instruction resolves V's live array. V never supplied or authorized access to that array.

This is not speculative handle fabrication from an integer: every stack word remains reference-tagged, and the final heap slot is live and type-valid. The failure is that a valid raw handle in one security context is treated as the same object identity in another.

#### Impact

The library can read or modify a different applet's private persistent objects, defeating confidentiality, integrity and reference ownership. A byte-array collision is sufficient; no downstream class-verifier weakness is needed. The same owner confusion can also misroute reachability and create stale identity after reuse, but the finding does not depend on proving a use-after-free.

**Violated requirements:** SPEC `INV-19`; `SEC_INV_001`, `SEC_INV_002`, `SEC_INV_004`, `SEC_INV_005`; firewall requirements `FW-01`, `FW-04`, `SHR-01`, `SHR-10`.

#### Limiting conditions

The hostile package needs a shared-library path through which another applet supplies a reference and a victim later executes code that consumes the static. Bounds, null and ordinary object-liveness checks still run; they do not establish cross-context object identity. The user-deferred status in project tracking does not remove the defect or make the affected invariants pass.

#### Recommended mitigation

Separate executing bytecode package identity from active security-context/heap identity throughout ordinary package transitions. Preserve the originating owner in stack argument sidecars, or resolve ownership from the actual owning heap before persisting a static reference. Static reads must resolve foreign references through their recorded owner heap rather than converting to current solely because executing package IDs match. Apply the same owner model to root enumeration, persistent restore, deletion and caches. Regressions should cover two clients, arrays and instances, reads and writes, handle collisions, reset/restore and library/package deletion.

### RTK-02 — Medium: transaction-abort cleanup leaves usable references in another context's transient arrays

**Confidence:** High for survival and return of the reference; no use-after-free is claimed.  
**Affected code:** `choupi/src/context.cpp:528-561` (`on_applet_transaction_end`), `choupi/src/jc_types/jc_array.cpp:925-1000` (`setReferenceEntry`), `:1379-1399` (`nullTransientReferenceEntries`), `choupi/src/jc_bytecodes/shareable_arguments.hpp:217-247`, and `choupi/src/jc_bytecodes/bc_invoke.cpp:1500-1522`.  
**Status:** source-confirmed residual cross-context lifecycle defect.

#### Root cause and trigger

Allocations made during an applet transaction are recorded with their creating `Context` (`context.cpp:528-533,558-561`; for example `choupi/src/jc_bytecodes/bc_array_access.cpp:125-133`). Abort processing subsequently nulls only the creating context's stack and transient heap entries:

- `context.cpp:541-547` calls `nullReference` and `nullTransientReferences` only on `allocation.context`.
- `finish_applet_transaction` restores volatile undo records before invoking that hook (`choupi/src/jc_handlers/flashmemory.cpp:143-154`).
- `nullTransientReferenceEntries` explicitly skips entries with a foreign owner (`jc_array.cpp:1379-1399`).

The missing foreign entry is reachable through supported SIO behavior. `buildShareableInitialLocals` preserves the caller package as the source owner of a passed reference (`shareable_arguments.hpp:217-247`), and server locals retain that owner (`choupi/src/interpretor.cpp:326-334`). `bc_aastore` forwards the value owner (`bc_array_access.cpp:434-456`). `JC_Array::setReferenceEntry` deliberately permits a foreign reference in an active server's volatile reference array and records its source owner (`jc_array.cpp:945-983,998-1000`); transient contents do not receive volatile rollback snapshots (`jc_array.cpp:185-189`).

A triggering sequence is therefore: server B retains a `CLEAR_ON_RESET` `Object[]`; client A starts a transaction and creates an object/array; A passes it to B through Shareable invocation; B stores it in that array; A aborts; and a subsequent B method returns the retained entry. `aaload` preserves the source owner (`bc_array_access.cpp:309-340`), and SIO return restores `0xff` when the returned owner is A (`bc_invoke.cpp:1500-1522`). A receives a live reference where Java Card requires null-equivalent behavior.

#### Impact

Abort no longer reliably revokes references to objects created in the aborted transaction. State that an applet expects to discard—including a newly initialized native, key or session object—can remain accessible and be revived across an SIO boundary. This defeats transaction/reference lifecycle integrity across contexts.

**Violated requirements:** SPEC `INV-14`; `TX-14` through `TX-17` and `TX-26`; `SEC_INV_005`. The persistence directive requiring references to objects created in aborted transactions to become null is directly implicated.

#### Limiting conditions and recovery analysis

The path requires a reference intentionally passed to another context before abort and stored in a volatile foreign-reference container. Persistent foreign array elements and foreign persistent fields fail closed and do not provide this path. Coordinated foreign-root traversal (`context.cpp:274-335`; `heap.cpp:500-527`) ordinarily keeps the object reachable, so this review establishes **revival of an aborted object**, not reclaimed-memory reuse or UAF. No native-memory corruption is asserted.

#### Recommended mitigation

For each tracked aborted `(owner package, handle)`, invalidate references across all registered foreign-reference arrays/instances and every applicable global, native and session root, in addition to the creating stack/heap. Do not skip a foreign entry when its recorded source owner matches the aborted allocation. Preserve persistent-record rollback as the other half of the operation, and only reclaim after the coordinated invalidation has completed. Cover client-created objects stored by an SIO server, returned references, persistent and transient allocations, native factories, commit, and subsequent collection/reuse.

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

## 5. Unresolved hypotheses — not confirmed findings

The following code mechanisms are real, but a decisive hostile-input or security-impact edge remains open. They are not counted in the executive-summary finding totals and have no headline severity.

### RTK-H01 — Deep-stack and pop helpers form out-of-range pointers before validation

`Stack::get_Pushed_Element`, `set_Pushed_Element`, `get_Pushed_ReferenceOwner`, `get_Pushed_ReferenceValue` and `get_Pushed_ValueKind` form `TOS - n` before comparing against `OP` (`choupi/src/stack.cpp:542-643`). Hostile `invokeinterface.nargs` reaches this path at `choupi/src/jc_bytecodes/bc_invoke.cpp:1246-1269`. `Frame::pop_Value` similarly decrements before rejecting underflow (`choupi/src/frame.cpp:59-75`).

This is C++ out-of-range pointer-formation undefined behavior. However, kind/owner accesses and dereferences occur only after the deep-access guard, and `StackUnderflowException` causes interpreter unwinding rather than applet continuation (`choupi/src/interpretor.cpp:573-705`). No actual OOB read/write, applet-observable poisoned TOS or failed next APDU was established. Check integer depth before forming pointers and check `TOS <= OP` before decrementing; future sanitizers should test these exact boundaries rather than infer corruption from the source pattern.

### RTK-H02 — Descriptor-free `invokespecial` can execute private code with an unrelated receiver

Receiver compatibility for an internal `StaticMethodref` is checked only if `descriptorDeclaringClass()` succeeds (`choupi/src/jc_bytecodes/bc_invoke.cpp:850-879`). Descriptor omission or a falsely mapped Descriptor can therefore run code associated with class A using class B as `this` (`bc_invoke.cpp:685-894`). This is already part of the documented incomplete Descriptor-free verification model.

Subsequent instance-field resolution independently requires receiver-class compatibility (`choupi/src/jc_bytecodes/bc_object_field.cpp:145-201`), and ordinary receiver/owner/native guards remain. No wrong-object field access, unauthorized native operation or data disclosure was established. A security finding would require a concrete A-private operation whose effect depends on B's identity without encountering those later guards. Derive declaring-class association from validated Class/Method structure and fail closed when unavailable.

### RTK-H03 — SIO primitive marshalling accepts reference words as numeric arguments

`buildShareableInitialLocals` uses untyped `get_Pushed_Element` for boolean/byte/short/int parameters (`choupi/src/jc_bytecodes/shareable_arguments.hpp:137-215`), although reference parameters use the typed accessor (`:217-250`). A hostile client can therefore put a reference handle in a short local or arbitrary tagged words in an int local on an SIO server.

The receiving local is tagged numeric, so loading it back as a reference fails; native, array, field and owner checks remain. No conversion into a forged reference, native pointer, privileged integer or secret of another context was found. Require `Primitive` for one-word numeric parameters and a validated adjacent `IntLowWord`/`IntHighWord` pair for int before creating any local.

### RTK-H04 — Restore trusts earlier control-flow admission

Final LOAD validates structural data and full control flow before publication (`src/cap_load.cpp:1273-1315`), and INSTALL repeats both (`:1405-1412`). `restorePackageForAid` and `restoreInstalledForAid` repeat only `validate_cap_code` (`:1807-1831,1834-1861`), as explicitly documented by the comment at `:1307-1310`.

A current hostile upload cannot use this omission to publish invalid control flow. Exploitation requires legacy bytes installed by an older policy, or independently modified flash that nevertheless has accepted metadata/CRC. INSTALL closes the identified legacy package case before new installation, while already-installed legacy applets remain the relevant uncertainty. No present CAP-ingestion bypass was established. A shared structural-plus-CFG admission routine at every publication/restore boundary, or a verified admission-generation marker, would make this assumption explicit and enforceable.

### RTK-H05 — Caller exception matching advances the PC by one byte for every invocation width

During exception unwinding, `exception_range_pc` is computed as `opcode_offset + 1` for a caller frame (`choupi/src/jc_bytecodes/bc_exceptions.cpp:338-345`). Invocation instructions have multi-byte operands, so this pseudo-PC does not necessarily represent the true next-instruction boundary. Deliberately chosen ranges could select a different handler or reject valid exception handling.

Range arithmetic and start/end/handler boundaries are separately checked (`bc_exceptions.cpp:323-375,454-472`), and the final `pc_t` transfer remains body-bounded. The observed concern is wrong handler selection, not demonstrated execution outside a method or native corruption. Preserve a trusted continuation PC or derive it with the checked instruction decoder instead of adding one.

## 6. Important rejected or duplicate leads and controls observed

| Lead | Disposition |
|---|---|
| **`select()` consumes a reference as true.** `bc_areturn` preserves `ReturnKind::Reference`, but `invoke_selected_applet_method` checks only value availability and `choupi_vm_select_applet` tests the raw compact value for nonzero (`choupi/src/main.cpp:2522-2602`; `choupi/src/jc_bytecodes/bc_return.cpp:58-75`; `choupi/src/stack.cpp:242-268`). This is a confirmed return-contract defect and should be fixed by requiring a `Short` result at the native boundary. It is not counted as a security finding because the applet could legally return true and no route to another applet or additional privilege was established. |
| **Cross-method exception target.** Runtime scanning may decode into package Method data, but range ownership, final `pc_t` body checks, and LOAD/INSTALL CFG validation constrain the destination. No current cross-method transfer was established. |
| **General return-type omission.** Ordinary typed callers and SIO return marshalling reject kind mismatches. The concrete untyped root consumer above is reported separately rather than treating every mismatch as an exploit. |
| **Out-of-bounds `std::vector::at()` handle lookup.** Heap lookup throws for an invalid handle; the interpreter catch-all records a SecurityException, unwinds and returns a controlled status (`choupi/src/interpretor.cpp:669-705`). No bytecode path that makes this an uncontrolled native termination or surviving-state bypass was found. |
| **Native raw-array dispatcher exceptions.** AID and OwnerPIN raw-array implementations perform their own deselect, array-kind and bounds checks (`choupi/src/jni.cpp:2466-2524`; `choupi/src/native_owner_pin.cpp:190-244`). Bypassing generic dispatcher array conversion does not itself expose unchecked native memory access. |
| **Unsorted/duplicate `lookupswitch` keys and repeated boundary scans.** These can change or cost applet execution, but all selectable targets remain validated and finite execution is governed by the firmware budget. No INV-22 fault, hang or recovery failure follows from those facts alone. Unsorted keys are at most a conformance issue here. |
| **Stable handles lack a generation counter.** That design increases reliance on complete invalidation, but no additional independent missed-root chain survived inspection. RTK-01 and RTK-02 identify specific provenance/abort defects instead of claiming a generic stale-handle exploit. Coordinated foreign-root traversal, revisioned CAP views and owner/type/liveness checks remain meaningful controls. |
| **No per-owner resource quota or native allocation outside every recoverable scope.** Shared-resource exhaustion is a known design limitation. The review did not establish an additional persistent recovery failure, disabled security check or other-context corruption chain, so it was not promoted to a vulnerability. |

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
| `INV-07` | CAP 2.x component handling, Descriptor-present/free behavior and API linkage were reviewed. RTK-03, H02 and H04 identify bounded residual concerns; no general compatibility claim is made. |
| `INV-08`–`INV-12` | Capability reporting, extended APDU transport, shipping state, card-manager SCP03 authorization and key replacement were not findings targets in this pass. Loading was still treated as hostile even when authenticated. |
| `INV-13`–`INV-17` | Persistence, transaction rollback, object reachability and allocation behavior were reviewed across SIO, GC and deletion paths. RTK-02 violates `INV-14`. No additional UAF or reclamation finding was established. `INV-17` is unused by the specification. |
| `INV-18` | All uploaded CAP content was treated as hostile. RTK-03 is a concrete runtime type-check defect; H01–H04 document unresolved robustness/verification mechanisms. The declared incomplete full-verifier goal is not itself repeated as a finding. |
| `INV-19` | RTK-01 is a confirmed cross-context confidentiality/integrity violation. RTK-02 concerns lifecycle revocation across an explicitly established SIO path. |
| `INV-20`–`INV-21` | Side channels and protected key storage were outside the requested CAP memory-safety/isolation focus; no assurance claim is made. |
| `INV-22` | No confirmed native FAULT, unbounded hang or persistent next-APDU failure was established. H01, H04 and H05 retain static uncertainty; no runtime recovery result is claimed. |
| `INV-23`–`INV-27` | Effective security-switch defaults were considered. No build profile, immutable fixture, UF2, physical acceptance or diagnostic-output assessment was performed. Existing tests were not treated as executed evidence. |
| `INV-28` | Declared package/persistent-store capacities and allocation limits informed DoS triage. Global capacity exhaustion alone was not mislabeled an `INV-22` failure or used to change any invariant. |

The security conclusions map to `SEC_INV_001/002/004/005/018` as identified in the individual findings. Other `SEC_INV_xxx` requirements were not thereby marked passing: transport/fault injection, persistent tear recovery, cryptographic secret side channels and independent hardware containment are not established by this static CAP review.

### Static-review limitations

- Source inspection cannot establish generated-code exploitation of C++ UB, concrete timing/resource starvation, runtime exploit reliability or hardware behavior after a malformed operation.
- No sanitizer, fuzzing, unit/integration test, emulator, firmware or physical-token run was performed. Checked-in regressions and historical results are not new evidence.
- CAP parsers, execution and lifecycle paths received differential tracing; unrelated cryptographic internals, transport protocol completeness and release criteria were outside scope. Native API coverage was focused on CAP-driven reference/array/resource boundaries rather than every algorithm implementation.
- “Not confirmed” means the reviewed source did not close the required chain. It does not prove that no further hostile-CAP vulnerability exists elsewhere in the codebase.
