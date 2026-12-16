# Adversarial security review: JCVM handling and execution of CAP content

- Reviewer: Claude Mythos 5.2 (red-team role, read-only)
- Date: 2026-12-15 (continued 2026-12-16)
- Source state: `main` at `fe300c17`
- Scope: handling and execution of untrusted CAP content by the JCVM (SPEC INV-18, INV-19, INV-22;
  SEC_INV_001–009, 012, 015)
- Status: final. Method: static code trace only; no build, test or hardware run.
- Known and documented gaps (no static verifier, Descriptor-free method starts, CAPIN-01/08/12,
  HARD-01 in `TODO.md`) are not reported again.

## 1. Executive summary

The interpreter is defensively built. Operand words and locals carry a runtime kind tag and a
reference-owner tag, instance fields are typed slots, arrays are typed, the program counter is
confined to one method body, CAP components are validated at LOAD and re-bounded at run time,
and every handler runs inside a recovery boundary. No native memory corruption (out-of-bounds
access, use-after-free, integer overflow leading to a wild access) reachable from CAP content
was found. Classic unverified-bytecode attacks such as forging a reference from a short,
operand-stack under/overflow, wild branches and `impdep1` native entry are stopped.

The findings are logic flaws in isolation between contexts, at places where the runtime checks
of one path are missing on a sibling path:

- **F-01:** a server applet can inject an operand word into the suspended frame of the applet
  that called it, by calling back into that applet's context.
- **F-02:** an object stored in an exported static reference field of an applet package is
  given to every importing package as its own, with read and write access to its persistent
  contents.
- **F-03, F-04:** `invokestatic` can target ROM constructors without the receiver rules of
  `invokespecial`. This allows re-initialising JCRE-owned AID objects (denial of service and a
  credible bypass of AID-based Shareable client checks) and overwriting ROM-private fields of
  API objects.

All results come from static code tracing. Nothing was built, executed or run on hardware, so
no finding is demonstrated by a test. Three areas were reviewed by sub-reviewers; their High and
Medium findings and the loader's root-class finding were re-checked against the code by the
lead reviewer, the others are marked as sub-review results.

| ID | Severity | Confidence | Title |
|---|---|---|---|
| F-01 | High | Confirmed by code trace | A nested Shareable callback into a context that already has frames pushes its return value onto the suspended victim frame |
| F-02 | High (conditional) | Confirmed by code trace | Objects referenced from an applet package's exported static reference field are handed to any importing package as its own |
| F-03 | High | Confirmed by code trace | `invokestatic` reaches ROM constructors; JCRE-owned AID objects can be re-initialised by uploaded code |
| F-04 | Medium | Confirmed (entry via F-03) | OwnerPIN natives do not check the receiver's class; the implementation constructor overwrites ROM fields of arbitrary objects |
| F-05 | Low–Medium | Hypothesis | A failed foreign-alias scan is ignored as a GC root source in single-heap collection |
| F-06 | Low | Confirmed; impact limited | Uploaded code can invoke package-visible virtual methods of ROM classes |
| F-07 | Low | Sub-review trace; precondition not traced | Promoting a volatile instance to flash drops the foreign-owner tag of its reference fields |
| F-08 | Low | Confirmed by code trace | An uploaded class may declare itself the root class and is then treated as `java.lang.Object` |
| F-09 | Low | Confirmed; impact bounded | `invokespecial` through a SuperMethodref does not tie the receiver to the referencing class |
| F-10 | Low | Sub-review trace | `NativeKey.setK` has no key-type check; HMAC size is used as bits and as bytes |
| F-11 | Low | Hypothesis | Quadratic static-initializer type check runs on every validation, including applet restore |
| F-12 | Low | Hypothesis | No cap on the number of static array initializers written to flash at LOAD/INSTALL |
| F-13 | Low | Hypothesis | Remote export accepts any object |
| F-14 | Low | Confirmed by code trace | Install parameter length above 127 is passed to `install()` as a negative `bLength` |

## 2. Findings

### F-01 — Nested Shareable callback pushes its return value onto the suspended frame of the target context

- **Severity:** High (cross-context integrity; SEC_INV_002, SEC_INV_008, SEC_INV_012; SPEC INV-19)
- **Confidence:** Confirmed by code trace. Not executed. The project's own test
  (`SIO_CROSS_AID_TEST_NESTED_CALLBACKS=1`, TODO `SIO-REENTRANT-CALLBACK`) already shows that the
  nested entry is reachable and that `bc_areturn` takes the non-root path; the side effect
  described here is not recorded there.
- **Affected code:**
  - `choupi/src/stack.cpp:232` `Stack::isRootFrame()` returns `frames.size() == 1`.
  - `choupi/src/jc_bytecodes/bc_return.cpp:202-209` (`bc_areturn`), `:254-262` (`bc_sreturn`),
    `:307-315` (`bc_ireturn`), `:347-351` (`bc_return`).
  - Callers that expect a root return: `choupi/src/jc_bytecodes/bc_invoke.cpp:1440-1543`
    (cross-context `invokeinterface` on a Shareable proxy) and `choupi/src/main.cpp:2473-2497`
    (`choupi_vm_get_applet_shareable_interface_object`).
  - Nested entry point: `Interpretor(Context&, ...)` records
    `entryFrameDepth = context.getStack().frameDepth()` (`choupi/src/interpretor.cpp:124-148`).

**Root cause.** A nested interpreter may start on a context whose stack already holds suspended
frames (`entryFrameDepth > 0`). The return handlers decide between "store the result in the root
slot" and "push the result onto the caller frame" with `isRootFrame()`, which only tests whether
one frame is left on the whole stack. It does not compare against the entry depth of the running
interpreter. When the entry frame of a nested interpreter returns and older frames exist below
it, the result is pushed onto the frame below, which belongs to an unrelated, suspended
invocation.

Both cross-context callers then read the root slot. It was not set, so they fail
(`getAppletShareableInterfaceObject` returns null; the SIO `invokeinterface` throws
`SecurityException` because `getRootReturnKind()` is `None`). The project recorded this as
"fails closed" (TODO.md `SIO-REENTRANT-CALLBACK`). The pushed word is never removed, so the
failure is not closed: the suspended frame keeps one extra operand word (two for an `int`).

Only the same-context case (`server_context == &client_context`, `main.cpp:2482`) and the RMI
dispatcher (`jni.cpp:1415-1466`) pop the pushed word again.

**Trigger.** Victim applet V (package P_V) calls a Shareable method of attacker applet X
(package P_X). V's frame is suspended inside `invokeinterface`; its `nargs` words are already
popped (`bc_invoke.cpp:1437`).

1. Inside its method X calls `JCSystem.getAppletShareableInterfaceObject(aidOfV, 0)`.
   `choupi_vm_get_applet_shareable_interface_object` starts a nested interpreter on V's context
   (`server_context != &client_context`, V's stack is not empty) and runs V's
   `getShareableInterfaceObject`. The inherited ROM default returns null, so no cooperation from
   V is needed. `bc_areturn` sees `isRootFrame() == false` and executes
   `stack.push_Reference(...)` on V's suspended frame.
2. X receives null and returns normally. V's `invokeinterface` pushes X's real result above the
   injected word.

Variant: if V has given X a Shareable object, X can invoke any of its methods the same way. The
value V's own method returns (short, int or reference, chosen by X through the method and its
arguments) is injected, and X catches the resulting `SecurityException` in its own frame.

If V's frame has no free operand slot the push throws inside the nested interpreter and nothing
is injected.

**Impact.** A server applet can insert an operand word into the frame of the applet that called
it. The kind tags still prevent reference/primitive confusion, but values are substituted:

- `total = (short)(base - sio.getPrice())` evaluates on `[base, injected, result]`, so the
  subtraction uses `injected - result`; `base` is silently replaced by a value X selected from
  what V's own Shareable methods return.
- `obj.field = sio.get()` evaluates on `[obj, injected, result]`; with an injected reference the
  store goes to another object of V (subject to the receiver class check), with injected null it
  raises `NullPointerException` in V.
- In all other shapes the extra word stays in the frame and later exhausts `max_stack`, which
  aborts V's command at a point X chooses (after V has already changed persistent state outside
  a transaction).

This is a modification of another context's VM state without any authorization check.

**Mitigation.**
1. Make the return handlers compare the frame depth against the entry depth of the running
   interpreter (pass `exception_boundary_depth`/`entryFrameDepth` to `Bytecodes`, which already
   holds it) and store into the root slot whenever the returning frame is the entry frame of a
   nested interpreter. Let the same-context caller and the RMI dispatcher read the root slot
   too, so no path depends on a push into a frame that did not make the call.
2. Until then, refuse a nested entry into a context whose stack is not empty before any frame is
   pushed (`choupi_vm_get_applet_shareable_interface_object` and the proxy branch of
   `bc_invokeinterface`).
3. Add a regression that checks the operand depth of the suspended client frame after a refused
   nested callback, on VPCD and hardware.

### F-02 — Objects referenced from an applet package's exported static reference field are handed to any importing package as its own

- **Severity:** High, conditional on the victim package exporting a public static reference field
  (SEC_INV_001, SEC_INV_002, SEC_INV_004; SPEC INV-19; JCRE §6.1.6)
- **Confidence:** Confirmed by code trace of the owner mapping and of the materialisation path.
  Not executed. `docs/review_rt_opus55_20261215.md` (AG-13) notes that uploaded packages may
  import each other's exported statics but discusses primitive statics only.
- **Affected code:** `choupi/src/jc_handlers/jc_static.cpp:296-335`
  (`ownerSeenByReader`, `getPersistentRefWithOwner`), `choupi/src/jc_bytecodes/bc_static.cpp:48-75`,
  `:108-132` (`bc_getstatic_a`), `choupi/src/jc_handlers/flashmemory.cpp:1674-1688`,
  `:1690-1921` (`getPersistentField_ReferenceImpl`).

**Root cause.** `ownerSeenByReader(stored_owner, library_package, reader_package)` returns
"current context" (0xff) when the stored owner equals the package that declares the static. The
rule was written for library packages (fix A1: data a library created at static initialization
is shared). `library_package` is just the declaring package; nothing tests that it has no
applets. For an applet package V the stored owner of an object V's applet put in its own static
is V (`setPersistentRef`, `jc_static.cpp:377-380`), so every reader gets it as its own.

In addition the reference is resolved in the reader's heap:
`getPersistentField_Reference(tag, heap)` is called with the reader's heap
(`jc_static.cpp:325`), and `getPersistentField_ReferenceImpl` builds a new `JC_Array` or
`JC_Instance` wrapper there over V's flash record (`flashmemory.cpp:1881-1921`). Only
`FIELD_TYPE_FOREIGN_REFERENCE` records are resolved in the owner's heap (`:1746-1766`). No check
ties a plain record to the heap that asks for it.

**Trigger.** V has a public class with a `public static` reference field (a lookup table, a
shared buffer, a singleton) and an Export component. Attacker package A imports V's AID and
executes `getstatic_a` with the external static-field reference, then array or field bytecodes
on the result.

**Impact.** The reference is pushed with owner 0xff and resolves to an A-owned wrapper, so the
owner gates of `baload`/`bastore`/`getfield`/`putfield` pass. Non-transient persistent arrays
read and write flash by tag (`jc_array.cpp:559-563`, `:873-887`), and instance fields load from
the record, with child references resolved in the wrapper's heap. A reads and modifies the
persistent object graph under the static, including private fields, since an unverified CAP
chooses field tokens (the receiver class check passes because the wrapper has V's class).
Transient array contents are not exposed (A's wrapper has its own RAM). V's cached RAM view of
the same objects goes stale against flash.

**Mitigation.** Apply the shared-owner rule only when the declaring package has no applets, or
stamp every static-referenced object with the creating applet context and return that owner
unchanged to other readers. Refuse in `getPersistentField_ReferenceImpl` to materialise a record
in a heap whose owner does not match the record. Add a regression with an applet package that
exports a `public static byte[]`.

### F-03 — `invokestatic` reaches ROM constructors; JCRE-owned AID objects can be re-initialised

- **Severity:** High (SEC_INV_002, SEC_INV_004, SEC_INV_005; SPEC INV-19; defeats CAPIN-05 (3))
- **Confidence:** Confirmed by code trace of admission, dispatch, the native constructor and the
  field store. Not executed. The static-method token of the constructor in the ROM export table
  was not read out of the built image.
- **Affected code:** `choupi/src/jc_bytecodes/bc_invoke.cpp:948-1149` (`bc_invokestatic`),
  `choupi/src/jc_handlers/jc_cp.cpp:159-286` (token remaps), `src/cap_load.cpp:1046-1105`
  (INSTALL admission), `choupi/src/jni.cpp:2903-2929` (`frameworkInstance`), `:3207-3233`
  (`javacard_framework_AID_init`), `:2954-2970` (`aidBytes`),
  `choupi/src/jc_types/jc_instance.cpp:821-960` (`setField_Reference`).

**Root cause.** ROM export tables keep static methods and constructors in one token space.
`bc_invokespecial` applies the CAPIN-05 (3) rules to constructors: the receiver must be an
object the applet just created with `new`, never a JCRE-owned object or an already constructed
ROM-class object (`bc_invoke.cpp:838-858`). `bc_invokestatic` resolves an external
`StaticMethodref` through `remap_imported_static_method_token`, which is the identity for every
class without a mapping table, and calls the target with no receiver check. INSTALL admission
only requires the remapped token to be inside the exported static-method count; a constructor
token is.

`AID.<init>([BSB)` is native. `frameworkInstance` checks null, array, Shareable proxy and class,
but not whether the receiver is a global (JCRE-owned) instance or already constructed. The
constructor allocates a `byte[]` in the caller's heap and stores its context-local handle in the
AID object's only field. For an instance in the global heap `setField_Reference` validates the
handle with the global heap's `getArray` (same slot number there) and stores it untagged.

**Trigger.**
1. `AID v = JCSystem.getAID()` or `JCSystem.lookupAID(...)` (both return the cached global AID
   object, `jni.cpp:2133-2167`, `:2248-2258`).
2. `invokestatic` on an external `StaticMethodref` naming the `javacard.framework.AID`
   constructor (class token 6 in the JC 3.0.5 export, mapped to ROM token 0x10) with operands
   `(v, byte[] src, short off, byte len)`, `len` in 5..16.

The store succeeds when the global heap has an array in the slot of the same number; the
attacker controls that number through its own allocations and through
`JCSystem.makeGlobalArray`.

**Impact.** The JCRE AID object now holds a context-local handle N. `aidBytes` resolves it in
whichever context is active:

- In the attacker's context the AID reads as bytes the attacker chose.
- In any other context it names that context's own array N. If that is not a `byte[]` of 5..16
  bytes, `AID.equals`, `partialEquals`, `getBytes` and `RIDEquals` throw `SecurityException`
  until reset: denial of service for every applet that uses `JCSystem.getAID()`, `lookupAID` or
  the `clientAID` argument of `getShareableInterfaceObject`.
- A server that authenticates clients with `clientAID.equals(ALLOWED, 0, len)` compares its own
  array N with `ALLOWED`. If N is the server's handle of `ALLOWED` the array is compared with
  itself and the check passes. The attacker can iterate N. This is a credible bypass of
  Shareable client authentication; it was not demonstrated.

Other ROM constructors reached the same way: exception constructors only set the reason (already
settable); `KeyPair` constructors are class-checked and affect the applet's own object; most
others are no-ops. The OwnerPIN implementation constructor is covered in F-04.

**Mitigation.** In `bc_invokestatic`, for dynamic callers, reject external targets that the ROM
metadata marks as constructors (or apply the `invokespecial` receiver rules), and mirror the
rule in INSTALL admission. As defence in depth reject a global or already initialised receiver
in `AID_init`, and refuse to store a non-global handle into a global-heap instance in
`setField_Reference`. Add a regression CAP that calls `AID.<init>` through `invokestatic`.

### F-04 — OwnerPIN natives do not check the receiver's class

- **Severity:** Medium (SEC_INV_004; defeats CAPIN-05 (1))
- **Confidence:** The missing check and the writes are confirmed by code trace. Reaching the
  constructor from an uploaded CAP relies on the `invokestatic` path of F-03 (the class is
  exported with ROM token 0x11, reachable from JC 3.0.5 framework token 17). Not executed.
- **Affected code:** `choupi/src/native_owner_pin.cpp:36-45` (`owner_pin_instance`),
  `:193-206` (`OwnerPINxWithPredecrementImpl_init`), and the other natives using the helper.
- **Root cause.** `owner_pin_instance` accepts any non-array instance that resolves in the
  active heap. Every other native family checks the exact class. The constructor then writes
  ROM field indexes 0, 1, 2, 3, 5 and 6 of that object; writes already done are not undone when
  a later one throws.
- **Trigger.** `invokestatic` on the implementation constructor with any object the caller can
  pop: a `Key`, `Signature`, `Cipher` or `MessageDigest` of its own, or a global AID object.
- **Impact.** Field 0 of the target is replaced by a new zeroed `byte[maxPinSize]` (key data of
  a `NativeKey`, key reference of a `Signature`, input buffer of a `MessageDigest`, the bytes of
  an AID). The natives read so far re-validate array type and size before use, so the result is
  object corruption and denial of service, with the F-03 consequences for a global AID.
  Signature, RSA and PQC natives were not checked for reliance on these fields.
- **Mitigation.** Check the receiver against the OwnerPIN class with `docheckcast` in
  `owner_pin_instance` and reject global instances.

### F-05 — A failed foreign-alias scan is ignored as a GC root source (hypothesis)

- **Severity:** Low–Medium if reachable
- **Confidence:** Hypothesis from a sub-review. The failure conditions of
  `PersistentInventory::visitForeignAliasTargetsToAppletOwner` were not read.
- **Affected code:** `choupi/src/context.cpp:1497-1520`; single-heap collectors at
  `choupi/src/main.cpp:1621`, `:1723`, `:1747`.
- **Root cause.** The scan result is discarded. For an object of package B that package A holds
  through a persistent foreign reference, this scan is the only root in a single-heap
  collection. Handles carry no generation and freed slots are reused
  (`heap.cpp:1188-1195`, `:1329-1343`), so a partial scan could free B's object while A keeps a
  handle that later names a different object of B.
- **Mitigation.** Treat a scan that did not complete as incomplete root enumeration, which
  already blocks the sweep.

### F-06 — Uploaded code can invoke package-visible virtual methods of ROM classes

- **Severity:** Low
- **Confidence:** Admission and dispatch confirmed by code trace; no harmful target found.
- **Affected code:** `choupi/src/jc_handlers/jc_class.cpp:574-611`
  (`getPackageMethodOffset`), `:620-665`; `src/cap_load.cpp:1018-1030` (INSTALL admission).
- **Root cause.** A `VirtualMethodref` token with the high bit set names a package-visible
  method. Neither INSTALL admission nor `getPackageMethodOffset` requires that the referenced
  class is in the caller's package: an external class reference is admitted if the token
  resolves in the ROM class's package method table.
- **Trigger and impact.** An uploaded CAP invokes, on an object of its own that extends or is an
  exported ROM class, a method the API keeps package-private. In the exported API the candidates
  found are `RMIService.getInitialObject/getInvokeInstructionByte/beginSelectionSession` and the
  package methods of `org.globalplatform.PlateformeGlobale` (reachable only with an instance of
  that class). The receiver must still pass the CAPIN-06 assignability check, so the effect is a
  Java access-control bypass on objects the applet already holds.
- **Mitigation.** Reject external `VirtualMethodref`/`SuperMethodref` entries with the package
  bit at INSTALL, and reject them in `getPackageMethodOffset` when the declaring package differs
  from the calling package.

### F-07 — Promoting a volatile instance to flash drops the foreign-owner tag of its reference fields

- **Severity:** Low
- **Confidence:** Reported by a sub-review from the promotion loop; not independently re-traced.
- **Affected code:** `choupi/src/jc_handlers/flashmemory.cpp:2514-2528`, `:2550-2563`.
- **Root cause.** The loop that writes an instance's reference fields at promotion never reads
  `field.reference_owner`. A field that holds a reference into another package's heap (a
  Shareable object) is resolved in the promoting applet's own heap. The array path
  (`writeArray`, `:1292-1305`) handles the owner correctly.
- **Impact.** The store throws, or durably records whichever own object has the same slot
  number. No cross-context gain was found: the substitute is the applet's own object. The
  persistent foreign-edge record for the other package's object is not written.
- **Mitigation.** When `reference_owner` is neither 0xff nor 0xfe, write the field with
  `setPersistentForeignReference` and the owner's heap, as `writeArray` does.

### F-08 — An uploaded class may declare itself the root class

- **Severity:** Low
- **Confidence:** Confirmed by code trace (sub-review; loader skip and `docheckcast` shortcut
  re-checked). No path to memory corruption or firewall bypass found.
- **Affected code:** `choupi/src/jc_cap/jc_cap_class.hpp:317-319` (`isObjectClass()` is
  `super_class_ref == 0xFFFF`); loader skips at `src/cap_load.cpp:688-689` and
  `src/cap_import_reference_validation.hpp:70`; consumers at
  `choupi/src/jc_handlers/jc_class.cpp:150-152`, `:304-308`,
  `choupi/src/jc_bytecodes/bc_object.cpp:693-696`, `:839`,
  `choupi/src/jc_bytecodes/bc_invoke.cpp:553-556`, `choupi/src/jc_types/jc_array.cpp:1069-1070`,
  `:1152`.
- **Root cause.** No LOAD check restricts the root-class marker to ROM `java.lang.Object`. Every
  place that asks "is the target type Object?" accepts the attacker's class.
- **Trigger and impact.** A class record with `super_class_ref = FF FF` in an uploaded CAP.
  `checkcast`, `instanceof`, catch matching and `aastore` succeed for any class instance or
  array against that class, and `invokevirtual` accepts an array as receiver for its methods.
  Field access and instance `invokevirtual` compare class records by identity
  (`bc_object_field.cpp:174-186`, `bc_invoke.cpp:565-577`) and are not affected.
- **Mitigation.** Reject `super_class_ref == 0xFFFF` in dynamic packages at LOAD, or compare
  against the ROM `java.lang.Object` record instead of `isObjectClass()`.

### F-09 — `invokespecial` through a SuperMethodref does not tie the receiver to the referencing class

- **Severity:** Low
- **Confidence:** Absence of the check confirmed by code trace; impact bounded.
- **Affected code:** `choupi/src/jc_bytecodes/bc_invoke.cpp:767-802`, `:838-858`; the
  assignability check at `:864-890` covers internal `StaticMethodref` targets only.
- **Root cause and impact.** For a ROM target the only receiver rule is "instance of some
  uploaded class". A class that extends OwnerPIN can run a ROM superclass method on an unrelated
  object of the same applet. ROM bytecode is still protected by the receiver class check in
  `resolveInstanceFieldToken` (`bc_object_field.cpp:168-186`); ROM natives without a class check
  (F-04, `rmiServiceInstance` at `jni.cpp:3089-3096`) read or write that object's fields at ROM
  indexes, type- and bounds-checked. No gain beyond F-04 was found.
- **Mitigation.** Require the receiver to be assignable to the class of the SuperMethodref.

### F-10 — `NativeKey.setK` has no key-type check; HMAC size is used as bits and as bytes

- **Severity:** Low (no memory-safety effect)
- **Confidence:** Reported by the native sub-review from a code trace; not re-traced.
- **Affected code:** `choupi/src/native_key.cpp:846-850`, `:234-246`, `:376-398`, `:762-765`.
- **Root cause and impact.** `setK` writes the EC cofactor field of any `NativeKey`; HMAC keys
  reuse that field as their logical length, clamped to the buffer. HMAC sizes up to 32760 are
  accepted as bits at creation and treated as bytes on `setKey`, so one key can take up to
  32760 persistent bytes. Effects stay inside the applet's own key.
- **Mitigation.** Gate `setK`/`getK` on the EC key types and use one unit for the HMAC size.

### F-11 — Quadratic static-initializer type check on every validation (hypothesis)

- **Severity:** Low (latency; INV-22)
- **Confidence:** Hypothesis. The loop is confirmed; the time is estimated, not measured.
- **Affected code:** `src/cap_constant_pool_validation.hpp:481-495` (`initializer_tag` rewalks
  the `array_init` list for each Descriptor static field); reached from
  `validate_cap_import_independent` (`src/cap_load.cpp:868-876`) at LOAD, INSTALL and restore
  (`:1443`, `:1606`, `:2030`, `:2066`).
- **Trigger and impact.** A CAP with a Descriptor, thousands of zero-length `array_init` entries
  and thousands of static reference fields naming the last one gives about 5×10^7 inner
  iterations per validation, repeated at each restore of that package. Whether this reaches the
  watchdog or a host timeout was not established.
- **Mitigation.** Build the initializer-tag table in one pass, or cap `array_init_count`.

### F-12 — No cap on static array initializers written at LOAD/INSTALL (hypothesis)

- **Severity:** Low
- **Confidence:** Hypothesis. Store exhaustion and timing were not traced.
- **Affected code:** `choupi/src/vm_cap_initialization.cpp:39-112`; bound only by
  `array_count <= reference_count` and component framing (`jc_cap.cpp:629-649`).
- **Trigger and impact.** Up to about 21,800 zero-length arrays in one 64 KiB CAP, each creating
  a heap array and a persistent record inside one transaction. A failure rolls back and removes
  the package (`cap_load.cpp:1543-1564`), so the expected effect is a long flash-write burst.
- **Mitigation.** Cap `array_init_count` and total initializer bytes at validation.

### F-13 — Remote export accepts any object (hypothesis)

- **Severity:** Low (hypothesis)
- **Confidence:** Hypothesis. `processRemoteInvoke` was not reviewed.
- **Affected code:** `choupi/src/jni.cpp:922-938` (`runtime_RuntimeBridge_exportRemoteObject`).
- **Root cause.** The export native, reached from `CardRemoteObject.<init>`/`export` (and
  through F-03 with any receiver), accepts any non-array instance of the caller's heap,
  including ROM-class and global instances, with no `Remote` check. Whether the RMI dispatcher
  later refuses such objects is open.
- **Mitigation.** Require the exported object to implement `java.rmi.Remote` and reject global
  instances.

### F-14 — Install parameter length above 127 becomes a negative `bLength`

- **Severity:** Low (robustness; no memory-safety effect found)
- **Confidence:** Confirmed by code trace.
- **Affected code:** `choupi/src/interpretor.cpp` install entry,
  `stack.writeLocal_Short(2, static_cast<int8_t>(this->installLength));`
- **Root cause and impact.** `installLength` is a `uint8_t`. The cast to `int8_t` turns 128–255
  into a negative short, while the global array is allocated with the real length. A correct
  applet sees `bLength < 0` and fails or skips its parameters. Array accesses stay bounds
  checked.
- **Mitigation.** Pass `static_cast<jshort_t>(this->installLength)`.

## 3. Areas examined and found sound

| Area | Central guard |
|---|---|
| Operand stack and locals: under/overflow, kind confusion, `dup_x`/`swap_x`, int halves | `choupi/src/stack.cpp` typed pops, `validatedLocalIndex`, `boundarySplitsInt`; `frame.cpp` push/pop bounds |
| Frame creation with CAP-controlled `nargs`/`max_locals`/`max_stack` | `Stack::push_Frame` (`stack.cpp:55-154`), 64-frame cap |
| PC confinement, operand fetch, branch targets | `jcvm_types/pc_t.hpp`; method body from Descriptor or inferred starts (`jc_method.cpp:440-570`) |
| Exception handler dispatch with CAP-controlled handler table | `bc_exceptions.cpp:296-507` (range, boundary and target checks in the current frame) |
| Instance field access: token bounds, type confusion, wrong receiver, ROM fields | `bc_object_field.cpp:145-202`; first-store type lock in `jc_instance.cpp` (`require_field_type`) |
| Static field access: reference/primitive region, widths, declared types | `jc_static.cpp:40-69` |
| Array element access and array-store checks | `jc_array.cpp` typed accessors with `checkArrayEntryIndex` and `JCVMArray::at` |
| `impdep1`/`impdep2` from uploaded code | `bc_others.cpp:98-100`, `:153-156` |
| `jsr`/`ret` | rejected at LOAD/INSTALL (`jc_method.cpp:292-297`) |
| Switch tables with CAP-controlled `low`/`high`/`npairs` | table reads go through `pc_t` (method-body bound); target through `set_branch` (`bc_branching.cpp:1019-1425`) |
| Integer arithmetic: divide by zero, `MIN / -1`, shift counts | `bc_arithmetic.cpp` explicit cases; shifts masked to 0x1f and done unsigned |
| CAP component framing, Class/Method/ConstantPool/Export/Descriptor/StaticField validation | `jc_cap.cpp:811-969` and validators in `src/cap_load.cpp`, `src/cap_constant_pool_validation.hpp`; runtime resolvers re-bound every record (sub-review, no validator/consumer divergence found) |
| Class hierarchy and interface walks on malformed graphs | internal superclass must be an earlier record (`cap_load.cpp:692`); all walks capped at 256, interface queue at 64 |
| Instruction-width decoder used for instruction-start maps | `src/cap_instruction_boundaries.hpp:45-133` |
| Imports of ROM-internal packages and AID shadowing | `jc_import.cpp:286-294`, `cap_load.cpp:189-193`, `:1482-1487` |
| Heap handle resolution, mark and sweep, transaction abort | `Heap::getArray`/`getInstance` (`heap.cpp:2853-2924`); collectors require empty Java stacks (sub-review) |

## 4. Review coverage

Reviewed by the lead reviewer: `stack.{hpp,cpp}`, `frame.{hpp,cpp}`, `interpretor.cpp`,
`jcvm_types/*`, `jc_types/jref_t.*`, `jc_types/jc_instance.cpp` (accessors),
`jc_types/jc_array.cpp`, `jc_handlers/jc_method.cpp`, `jc_handlers/jc_static.cpp`,
`jc_handlers/jc_class.cpp` (method resolution), `jc_bytecodes/bc_invoke.cpp`,
`bc_object_field.cpp` (token resolution), `bc_static.cpp`, `bc_exceptions.cpp`, `bc_return.cpp`,
`bc_object.cpp`, `bc_array_access.cpp`, `bc_others.cpp`, `bc_stack.cpp`, switch/goto/jsr in
`bc_branching.cpp`, division and shifts in `bc_arithmetic.cpp`, the Shareable entry paths in
`main.cpp` and the INSTALL preflight of external references in `src/cap_load.cpp`.

Reviewed by sub-reviewers:

- CAP loader and store: component framing and all component validators, constant-pool, export,
  descriptor and import validation, instruction-boundary decoder, method body bounds, runtime
  resolvers, JC305 remap tables.
- Heap and object model: handle resolution, array and instance storage, reference stores, mark
  and sweep, coordinated collection, transaction abort, persistent record decoding.
- Native API: dispatcher and argument marshalling, Util/ArrayLogic, transient and global array
  creation, AID, OwnerPIN, NativeKey, symmetric and AEAD Cipher, MessageDigest, RandomData,
  Checksum, EC domain parameter loading.

Not reviewed (no statement is made about these):

- Native Signature, RSA, PQC, key agreement, OneShot, MAC/HMAC and the low-level AES/DES/SHA
  code.
- RMI `processRemoteInvoke` and remote reference encoding; the Context-side APDU send/receive
  implementation; `registerApplet` and `isAppletActive`.
- `persistent_inventory*`, applet and package deletion, owner-ID reuse after delete, the
  transaction and volatile-undo machinery in `flashmemory.cpp` (lines 1-520, 837-1185) and its
  primitive range read/write code (2585-3515).
- Lifetime of raw array data pointers borrowed by natives across flash writes.
- Conditional and wide branch handlers and the remaining arithmetic handlers were read only for
  their use of the common branch and typed-stack helpers.
- GlobalPlatform command handling, CCID/USB transport, boot and OTP (outside the request).

Limits: static review of `main` at `fe300c17`; generated headers were read from an existing
`build/` tree and may not match that commit exactly. Severity reflects the reviewer's judgment;
fix status is for the independent reviewer or the user to set.
