# Applet isolation assurance review: JCVM firewall between mutually untrusted applets

| Field | Value |
|---|---|
| Date | 2026-12-15 |
| Reviewer | Claude Opus 5.5 (`claude-opus-5-5`), with eight read-only reviewer subagents of the same model |
| Review type | Static, documentation-oriented security architecture and assurance review. No builds, test runs, hardware or PC/SC access, and no source changes |
| Repository head | `2887627a` (branch `main`, clean worktree) |
| Firmware source identity | `src/` and `choupi/src/` are byte-identical to release candidate `36aa6d5a` (`git diff 36aa6d5a HEAD -- src choupi/src` is empty) |
| Submodules | `javacard-api` `ea7259be`, `rommask` `6736a0cd`, `os` `f12c5979` |
| Normative references | SPEC.md (INV-xx), SEC_SPEC.md (SEC_INV_0NN), `docs/security/Java_Card_VM_Security_Requirements_v3.md` (FW-, SHR-, …), Java Card 3.0.5 Runtime Environment Specification (JCRE) ch. 6, Java Card 3.0.5 VM Specification (JCVMS) |
| Output location | The request named `/docs/review_rt_opus55_20261215.md`. Writing at the filesystem root is outside the repository, and AGENTS.md prohibits that, so the report is at `docs/review_rt_opus55_20261215.md` in the repository |

> **Post-baseline note (added at commit time).** After the review baseline `2887627a`, commits `50d85c3d` and `3117af03` set SEC_INV_001 and SEC_INV_002 to `pass` for candidate `36aa6d5a` by user decision (2026-12-15). They changed no source in `src/` or `choupi/src/`. AG-01 is therefore partly superseded. The ledger still shows FW-01, FW-04 and SHR-01 as `fail`, citing the same 2026-11-30 evidence (review case 8070). That leaves a new inconsistency: the invariants pass while the requirements that refine them fail. The rest of this report is unchanged and describes the ledger as it stood at `2887627a`.

This report changes no requirement status. Status in `security/requirements.yaml` stays with the independent reviewer or the user (AGENTS.md "Security validation"). Every observation below is an **assurance gap** or a **documentation inconsistency**. Missing evidence is not treated as proof of a vulnerability. No attack path, reproducer or malicious CAP design is given.

---

## 1. Executive summary

**Question.** Can an untrusted applet, uploaded and installed by a malicious user into a different package from a genuine applet, read or write the genuine applet's protected data without explicit authorization?

**Answer at the level of architecture and code reading.** The VM has a coherent, deny-by-default firewall design. Three things make up its core:

- every operand-stack slot and stored reference carries a provenance owner tag;
- one owner gate (`Stack::pop_Reference` and its variants) authorizes every dereference;
- Shareable Interface Object (SIO) proxies are the only path by which control switches into another applet's context.

None of the eight source readers found a code path that plainly lets one package's code dereference another package's array, instance, static or key. The relevant layers are bytecode handlers, the context and heap, persistence, natives, crypto, the card manager and the CCID transport. Persistent ownership is held in the record-tag namespace. It survives power loss, transaction abort, object reclamation and DELETE, and lookup failures fail closed.

**Assurance is not yet established.** The architecture is plausible, but four problems stand in the way of an independent assurance claim:

1. **The formal ledger and the code disagree.** SEC_INV_001/002, FW-01, FW-04 and SHR-01 are still `fail`. Their only reviewer evidence is from 2026-11-30 and cites review case 8070 (library statics). That defect was fixed in `78373966` (2026-12-07), and later RTK3-G01 fixes landed (A-1 to A-5, 2026-12-14). The user holds the status decision (`TODO_v04.md`, 2026-12-14). The project's own SPEC INV-19 still records "general firewall and multi-applet context semantics are incomplete" as a known gap. No document maps the full JCRE ch. 6 rule set to controls.
2. **The hostile multi-applet acceptance matrix has not been run.** Requirements §4.4 defines it, and SPEC INV-19 makes it acceptance, but it has not been run on a designated image. 13 of 29 FW and 6 of 12 SHR requirements are `not-assessed`.
3. **Isolation rests on a single software layer.** There is no on-card type verifier (SPEC INV-18). Handles have no generation tag. The heap layer does no owner check. There is no MPU, execute-never or privilege separation. The fault-redundancy requirements SEC_INV_023 and RT-16 fail. One wrong provenance tag or one memory-safety defect in trusted code would therefore produce silent object confusion rather than an error.
4. **This review found one new lifetime concern in trusted VM state (AG-03).** A raw `Context*` recorded by `requestObjectDeletion` can outlive the temporary install context. Confidence is medium, and no test covers the path.

**Overall rating against the requested invariants.** Of nine invariants: seven are *Partially supported*, one is *Insufficient evidence* (key material protection) and one is *Supported* (reference possession does not imply authorization). Section 5 has the matrix.

**Top recommendations.**
- Have the user or designated reviewer re-judge SEC_INV_001/002, FW-01/04 and SHR-01 against current evidence (R1).
- Execute and record the §4.4 hostile multi-applet matrix on one designated normal empty-card image (R2).
- Clear or own the object-deletion request context on every entry-point exit, with a failing regression first (R3).
- Write a firewall conformance map covering JCRE §6.1–6.2, and an inventory of every consumer of unchecked reference accessors (R4).
- Decide on independent containment (MPU guard and execute-never) and on the verifier option (R5).

---

## 2. Scope and threat model

### 2.1 Threat model (as given)

- **Applet G** is a genuine applet, uploaded and installed by a legitimate user.
- **Applet U** is an untrusted applet, uploaded, installed and executed by a malicious user. It has satisfied every admission requirement, including an authenticated GlobalPlatform LOAD and INSTALL.
- **Primary requirement:** U never obtains unauthorized read or write access to any data object of G.

For this review, G and U are in **different packages**, and therefore in different firewall contexts. Applets of one package share a context (JCRE §6.1.2), so the firewall does not separate them. SPEC calls this "group context" and records it as candidate finding C9 ("by design"). A tenant that wants isolation must therefore use its own package. Requirements FW-13 says the same.

### 2.2 In scope

- JCVM interpreter, operand stack, frames and context model.
- Heap and object model, transient memory, and persistent object store and ownership tags.
- Native Java Card API dispatch and natives (Util, JCSystem, APDU, keys, crypto engines, OwnerPIN, RandomData, PQC).
- CAP admission as it constrains linkage.
- Applet lifecycle: install, select, deselect, reset, power loss, DELETE and object deletion.
- Existing assurance evidence (tests, ledgers, reviews).

### 2.3 Out of scope (consistent with AGENTS.md and the user decisions of 2026-11-28)

- Physical attacks, BOOTSEL/SWD flash readout, secure boot and OTP lockdown.
- Side channels beyond noting existing claims (SPEC INV-20: best effort, not claimed).
- Hazard3 RISC-V (INV-01).
- Card-manager key strength. The default SCP03 key is intended (INV-12, user decision 2026-12-14).

---

## 3. Protected assets and trust boundaries

### 3.1 Protected assets of applet G

| Asset | Where it lives | Owner representation |
|---|---|---|
| Primitive and reference arrays (persistent) | RAM object in G's package heap; persistent record `{03, applet_owner, pkg, class, field…}` plus body tags (`src/pico_filesystem.cpp:3696-3730`) | Record-tag namespace (owner byte and package byte); `JC_Object` holds `Heap &owner` (`choupi/src/jc_types/jc_object.hpp:43`) |
| Transient arrays (CLEAR_ON_RESET / CLEAR_ON_DESELECT) | Malloc'd `JCVMArray` in the package's shared storage; never written to flash (INV-13) | Heap membership; CoD access further gated by `checkDeselectTransientAccess` (`choupi/src/deselect_transient_access.hpp`) |
| Instance fields | `JC_Instance` field vector; persistent field records | Per-field `reference_owner` tag (`jc_field.hpp:76-83`) |
| Static fields | `{02, pkg, off}` records, package-scoped (`choupi/src/jc_handlers/jc_static.cpp`) | Package ID; reference statics also carry creator provenance since REV6-A1 (`78373966`) |
| Keys and key material | Plaintext byte arrays in the persistent store (INV-21); per-engine RAM workspaces | Key instance owned by G's heap; CoD key types use the CoD access rule |
| Crypto engine state (Cipher, Signature, KeyAgreement, KEM, MessageDigest) | RAM session state, CLEAR_ON_RESET buffers, persistent init records | Engine instance owner; `externalAccess` flag (hidden field, `jc_instance.cpp:270-306`) |
| OwnerPIN value, tries and validated state | PIN record; durable tries field; RAM validated flag | PIN instance owner |
| Configuration and personalization data | Applet-defined objects and statics | As above |

### 3.2 Trust boundaries relevant to G versus U

| # | Boundary | Primary enforcement (code) | Documentation |
|---|---|---|---|
| B1 | U's CAP bytes → executable package | LOAD/INSTALL structural, linkage and control-flow validation (`src/cap_load.cpp` `finishLoad`/INSTALL path; `src/cap_constant_pool_validation.hpp`; `validate_cap_control_flow`); import allow-list for ROM packages (`choupi/src/jc_handlers/jc_import.cpp:283-294`) | `docs/CAP_EXECUTION_TRUST_MODEL.md`, `docs/security/admission-map.md` |
| B2 | U's bytecode → VM internals and native code | `impdep1/2` refused for dynamic packages 56–63 (`choupi/src/jc_bytecodes/bc_others.cpp:98-106,153-158`); native index bitmap (G21); 256-entry opcode table with fail-closed default | SPEC INV-18; architecture-security §4 |
| B3 | U's context → G's objects (the firewall) | Owner tags plus `pop_Reference` gate (`choupi/src/stack.cpp:469-484`); field and receiver checks (`bc_object_field.cpp:145-202`); persistent `FOREIGN_REFERENCE` (`flashmemory.cpp:1746-1766,2206-2266`); store bans on JCRE objects (`heap.cpp:845-873`) | SPEC INV-19; architecture-security §4; check-inventory §1 |
| B4 | U → G through explicit sharing | SIO proxy acquisition (`choupi/src/main.cpp:2366-2540`), invocation (`bc_invoke.cpp:1295-1545`), argument marshalling (`shareable_arguments.hpp`) | CAP_EXECUTION_TRUST_MODEL "Applet ownership and lifecycle" |
| B5 | U → natives with G's objects as arguments | Generated dispatcher pops every argument through `pop_Reference` (rommask `JCNativeFunctions.java:387-441`); foreign `externalAccess` receivers refuse non-null object arguments (`:437-441`) | check-inventory §2 |
| B6 | Lifecycle events (select, deselect, reset, DELETE, GC) | `main.cpp:2163-2266,2628-2656`; `context.cpp:194-373` (coordinated collection); `gp_delete.hpp`; `persistent_inventory.cpp` | CAP_EXECUTION_TRUST_MODEL lifecycle table; nvm-recovery-model |
| B7 | U → card-manager privileges | Card-manager commands only on the authenticated ISD route; applet APDUs never reach card-manager handlers (`src/ccid_apdu_route.hpp:99-133`; `src/ccid_device.cpp:945-1006`) | architecture-security §5 |

---

## 4. Applet isolation architecture

This section separates **documented guarantees** (D), **implementation assumptions** (A) and **independently established evidence** (E).

### 4.1 Intended firewall security model

- **D.** SPEC INV-19: "No applet can read or write another applet's objects except through Shareable Interface Objects, as defined by the Java Card firewall. Hostile multi-applet scenarios are acceptance tests." It also carries the known gap "general firewall and multi-applet context semantics are incomplete today."
- **D.** SEC_SPEC SEC_INV_001/002/004/005/012/013/016/019 state the security invariants. Requirements §4 (FW-01 to FW-29, SHR-01 to SHR-12) refines them against JCRE §6.
- **D.** Contexts are per package (group context). Same-package applets share one context and heap storage. This is accepted by design (architecture-security C9).
- **A.** No document states the full JCRE §6.1–6.2 rule set as implemented. The rules include object ownership at creation, context switching only on SIO invocation and JCRE entry points, JCRE privileges, global arrays, temporary and permanent JCRE entry-point objects (EPOs), static-field scoping, and CLEAR_ON_DESELECT access. Section 6 gives the mapping this review reconstructed.

### 4.2 Security contexts and privileges

- **Active versus selected context.** There is one `active_context` pointer plus up to 40 retained contexts (`choupi/src/context.cpp:43-44`). The RAII `Context::ActiveScope` saves and restores the previous active context and the caller AID (`context.cpp:68-78`). Nesting follows the C++ call stack; there is no explicit context stack data structure.
- **Previous-context AID** is recorded only when switching to a *different* `Context` object (`context.cpp:53-66`). It is never derived from applet-supplied data, which meets FW-29.
- **The JCRE context** has no separate `Context` object. JCRE ownership is the global heap `Heap(0, true)` (`heap.cpp:88-94`) plus owner byte `0xFE`. Natives run under the caller's active context. They switch to an owner context only for an `externalAccess` receiver, and only around the receiver call.
- **Privilege.** Everything runs privileged in one address space; there is no MPU or TrustZone partition (`docs/security/containment.md`). JCRE "privileges" are therefore purely a property of which code path runs. Uploaded code cannot reach native dispatch directly (B2).

### 4.3 Object ownership representation

- **References.** A reference (`jref_t`) is 16 bits: an array/instance bit and a 15-bit slot. Bit `0x4000` routes to the JCRE global table (`jref_t.hpp:39-44`, `jref_t.cpp:172-196`). There is no generation counter, and freed slots are reused first-fit (`heap.cpp:1088-1096,1329-1343`).
- **Provenance tags.** Provenance travels with the value:
  - every operand-stack word has a 3-bit kind and an owner byte (`stack.hpp:67-93`): `0xFF` means current, `0xFE` means global, and any other value is a foreign package ID below 64;
  - instance fields carry `reference_owner`; volatile and global `Object[]` entries carry per-entry owners;
  - persistent cross-owner references are `FOREIGN_REFERENCE` wrappers plus an alias record in the owner's namespace.
- **Authorization gate.**
  - `pop_Reference`, `get_Pushed_Reference` and `readLocal_Reference` accept only current or global owners.
  - `pop_ReferenceFromPackage(pkg)` also accepts the active applet's own package ID; array bytecodes use it.
  - `pop_ReferenceValue` and its siblings return the owner unchecked. In the files reviewed they feed only null tests, identity comparison, `checkcast`/`instanceof` (with their own receiver resolution) and stores (`stack.cpp:469-759`).
- **Heap layer.** `Heap::getArray`/`getInstance` index whichever heap is called and perform **no** owner check (`heap.cpp:2853-2924`). Isolation therefore depends on every caller selecting the correct heap and passing the owner gate.

### 4.4 Explicitly authorized sharing (SIO)

**Acquisition** (`JCSystem.getAppletShareableInterfaceObject`, `main.cpp:2366-2540`):
- The client AID comes from the client context.
- The server's `getShareableInterfaceObject` runs in the server context and decides; a null result denies.
- Arrays, global instances and third-context references are refused.
- A client-side proxy roots the server object.

**Invocation** (`bc_invoke.cpp:1295-1545`) is the only cross-context control transfer:
- The interface named by the caller must carry the Shareable flag, and the proxy must be registered.
- The argument count must match.
- Primitive arguments must be primitive words. Reference arguments cross tagged with the caller package, so the server cannot dereference them (`shareable_arguments.hpp:84-95,165-211`).
- The return kind must match the Descriptor when one is present.
- Returned server objects are wrapped only if their class implements a Shareable interface; arrays never cross.
- Uncaught server exceptions are copied to the caller only if all their reference fields are global.
- The client context is restored on every exit (FW-16/17 `pass`).

**Proxies cannot be dereferenced.** Field access, `checkcast` to an implementation class and `Object.equals` on proxies are refused (`bc_object_field.cpp:43-48`, `bc_object.cpp:28-92`).

**`externalAccess=true` crypto engines.** A foreign context may use these through `invokevirtual` only, never by field access. The dispatcher refuses non-null object arguments, so a foreign key cannot be passed in (`external_native_receiver.hpp:18-36`).

### 4.5 Lifecycle

| Event | Isolation-relevant behaviour (code) |
|---|---|
| INSTALL | Runs in a temporary install `Context` owned by an `Interpretor` (`interpretor.cpp:136-141`; `main.cpp:3145-3238`). The registered applet must be defined by the installing package (C12-03). A failed install rolls back statics (REV6-A1 evidence) |
| SELECT | ISD or known instance; the SCP03 session resets and the previous applet is deselected (`ccid_device.cpp:858-876`). SensitiveResult resets |
| Deselect | CoD arrays of the selected context are always cleared, even if `deselect()` throws; an open transaction is aborted (`main.cpp:2628-2656`) |
| Reset / power off | OneShots are released, the transaction aborts, CoR and CoD are cleared in every retained context and SIO session state is cleared (`main.cpp:2163-2198`) |
| USB power loss | RAM is lost; boot restores only validated durable state; restore fails closed (`pico_filesystem.cpp` recovery) |
| Object deletion | Coordinated across contexts, only at APDU boundaries with empty stacks. It aborts on any uncovered foreign edge or package-ID collision (`context.cpp:194-373`). Persistent reclaim needs a complete trace and a complete foreign-alias scan (`persistent_inventory.cpp:405-501`) |
| DELETE | Refused (6985) while live proxies, importers or foreign aliases exist. Inside one transaction it erases the owner's records, then frees the registry slot (`gp_delete.hpp`; `cap_load.cpp:1793-1984`). It nulls library statics created by the deleted package and invalidates stale proxies (SHR-09 `pass`) |
| Owner and package ID reuse | Package IDs 56–63 and owner IDs 1–255 are both lowest-free. Reuse is safe because records are erased before the ID is freed and volatile edges are cleared before a package ID is reused (`heap.cpp:356-361,576-673`) |

---

## 5. Security invariant assessment matrix

**Status key:**
- **S**: Supported. Documented guarantee, implemented control, and evidence that covers the guarantee's scope.
- **P**: Partially supported. Controls exist and some evidence exists, but scope, independence or acceptance is incomplete.
- **IE**: Insufficient evidence.
- **NA**: Not applicable.

| # | Invariant (from the request) | Expected guarantee | Applicable requirement | Documented controls | Supporting documentation and evidence | Status | Recommended improvement |
|---|---|---|---|---|---|---|---|
| I-1 | An applet cannot read another applet's protected data without explicit authorization | No read of any array, field, static or key of another context except through an SIO method G chose to expose | JCRE §6.1.3–6.1.4, §6.2.8; SPEC INV-19; SEC_INV_001; FW-02, FW-04, FW-09; SHR-01 | Owner-tag gate (§4.3); receiver class-chain checks; proxy field ban; persistent `FOREIGN_REFERENCE` decode resolves only in the owner's heap; REV6-A1 creator-owned library statics; RTK3-G01 A-1 to A-4 owner/heap alignment | `tools/test-sio-cross-aid-vpcd` (incl. review cases 8070–807F) and `-physical` (18/18 review vectors on `36aa6d5a`, per TODO_v04 and HANDOFF); `test-same-cap-library-static-{vpcd,physical}` (foreign package 7101); `test-key-confusion-*`. Ledger: SEC_INV_001 `fail` (stale, AG-01); FW-02 `partial`; FW-04 `fail` (stale); FW-09 `not-assessed` | **P** | R1, R2, R4 |
| I-2 | An applet cannot modify another applet's protected data without explicit authorization | As I-1 for writes, including through natives (Util copy/fill, key setters) and transaction side effects | SEC_INV_002; FW-03, FW-04, FW-10; SHR-06/11 | As I-1; natives pop every argument through `pop_Reference`; static writes gated (A-4, `bc_static.cpp:347-363`); abort nulls references created in the aborted transaction (G28) | SIO suite (native `Util.arrayCopy` refusing a foreign array); G28/B9 abort tests; RTK3 A-5 unit regressions. FW-03 `partial` ("no direct cross-context putfield negative test identified"); SHR-06/11 `not-assessed` | **P** | R2, R4 (confused-deputy cases from §4.4 of the requirements) |
| I-3 | Possession of an object reference does not independently establish authorization | A reference value alone, including one obtained by aliasing, persistence or SIO return, cannot be dereferenced unless its owner tag authorizes it | FW-08, FW-11; SHR-03, SHR-05; SEC_INV_004 | Owner byte travels with every reference; foreign tags survive moves (`dup`, `swap_x`, `astore`, `aastore`, `areturn`); proxies are opaque; global arrays and temporary EPOs cannot be stored (FW-28/SHR-08 `pass`) | `stack_frame_guards` unit tests; SIO suite "instance-field owner provenance rejects service"; FW-28, SHR-07, SHR-08 `pass` (independent review 2026-12-01). The interpreter reviewer found no primitive-to-reference path (high confidence) | **S** at the design and code-reading level, with the caveats in AG-04 (single layer, no handle generation) | R4 (consumer inventory of unchecked accessors) |
| I-4 | Object ownership and access permissions remain consistent throughout the object's lifecycle | Owner never changes; it survives persistence, restore, transactions, GC and DELETE; IDs are not reused unsafely | FW-01, FW-05, FW-12, FW-14; SHR-09, SHR-12; SEC_INV_019 | Owner is the tag namespace (immutable after creation); restore decodes the same tags; GC is coordinated and fail-closed; DELETE refused while aliases exist; erase-before-reuse for IDs | SHR-09 `pass`; `test-same-cap-delete-reinstall` (VPCD only); RV-47 abort/handle-reuse regression; G29 "smoke check, not proof". FW-01 `fail` (stale), FW-05/12 `not-assessed`, FW-14 `partial` | **P** | R2; R6 (pre-A1 records, AG-06); R8 (sentinel owner IDs, AG-10) |
| I-5 | Cryptographic key material remains protected according to its declared security policy | A key is usable only by its owner (or through an `externalAccess` engine invoked via authorized SIO); CoD keys only while the owner is selected; no key bytes leak through engines or freed memory | JCRE §6.2.8 (natives); JC API `KeyBuilder`/`Key`; SEC_INV_013; CRY-01/02/04/12; AT-20; FW-25 | Key resolved in the active heap with package and class check; CoD key access check in every native family; foreign-receiver path refuses object arguments; symmetric and RSA workspaces revalidated against the current key bytes in constant time; `SensitiveBufferGuard` wiping | FW-25 `pass` (incl. PQC); CRY-12 `pass`; G1 key-class confusion fixed. SEC_INV_013, CRY-01/02/04 and AT-20 `not-assessed`; no dedicated negative test that a foreign Key object is refused by native init | **IE** | R7 |
| I-6 | Authorized sharing is limited to explicitly permitted operations | SIO exposes only the Shareable interface methods; no field access, cast to the implementation or array crossing; server decides acquisition | JCRE §6.2.4–6.2.8; SHR-02, SHR-03, SHR-04, SHR-10 | Shareable-flag check on the invoked interface; proxy opacity; return wrapping only for Shareable classes; acquisition decided by the server; typed `Shareable[]` checks | SHR-02 `pass`; SHR-03 `partial`; SHR-04 and SHR-10 `not-assessed`. Defence in depth missing at lookup (AG-14) | **P** | R2, R10 |
| I-7 | Security-sensitive operations follow least privilege | Uploaded code cannot reach native dispatch, ROM internals, ROM instance or static fields, package-private members or card-manager functions | SPEC INV-18; SEC_INV_003, SEC_INV_008; FW-20; HW-03 | `impdep` guard; import allow-list for ROM AIDs; CAPIN-05 ROM instance-field ban; ROM statics unreachable (G2); external package-private tokens rejected (G10); external SuperMethodref rejected; card manager only on the authenticated ISD route | SEC_INV_003 `partial` (impdep LOAD rejection, native index tests); `test-cap-native-opcode-policy`; malformed-CAP suites. HW-03 `fail` (no privilege levels); SEC_INV_008, FW-20 `not-assessed` | **P** | R5 |
| I-8 | Access-control decisions follow deny-by-default | Unknown owner, missing context, unresolvable proxy, failed lookup and incomplete trace all deny | SEC_INV_015; FW-11 | Owner gate is an allow-list; `findRetainedPackageContext` returns null on ambiguity and callers throw; SIO paths throw on every missing element; GC frees nothing on incomplete reachability (with the documented partial-sweep exception, AG-11); C++ exceptions are caught and mapped to SecurityException (G9) | SEC_INV_015 `partial`. Two deliberate fail-open spots exist: `isUnstorableJcreReference` with no active context (`heap.cpp:867-871`) and `registerShareableProxy` tolerating an unresolved handle "for isolated tests" (`context.cpp:983-990`) | **P** | R9 (document or remove the two fail-open spots) |
| I-9 | Guarantees remain applicable to successfully installed and executable untrusted applets | Admission success (including SCP03-authenticated LOAD) grants no extra trust; runtime checks hold for any admitted CAP, with or without Descriptor | SPEC INV-18; SEC_INV_018; BCV-*; MECH-02 | Runtime checks apply to all uploaded code; load-time structural and control-flow checks; Descriptor-dependent checks (G8 invokespecial class, declared field types, SIO return kind) skipped when the Descriptor is absent, which is GPPro's default | admission-map.md; SEC_INV_018 `partial`; MECH-02 `fail` (no Tier T verifier); restore does not rerun control-flow validation (C8 residual) | **P** | R5 |

---

## 6. Java Card specification compliance assessment

Mapping of JCRE 3.0.5 ch. 6 rules to the implementation. "Conforms" means the reviewed code implements the rule for the paths read. It is not a test-backed conformance claim.

| JCRE rule | Implementation | Assessment |
|---|---|---|
| §6.1.1–6.1.2 Contexts are per package (group context); applets of one package share a context | One `Context` per package; same-package siblings share heap storage and keep per-instance identity (`context.hpp:63-88`) | Conforms. Tenants must use distinct packages (FW-13 `not-assessed`) |
| §6.1.2.2 Context switch only on SIO invocation, return, exception or JCRE entry; restore on return and exception | Cross-context switch only in `bc_invoke` SIO path; `ActiveScope` RAII; `unwindToDepth` on every interpreter exit, including the execution-budget timeout (`interpretor.cpp:334-766`) | Conforms (FW-16/17 `pass`). FW-15, FW-18, FW-19, FW-23 and FW-24 are `not-assessed`. Sibling-instance fixes of 2026-12-13 await independent review |
| §6.1.3 An object is owned by the context active at creation | Allocation in the active heap; REV6-A1 corrected library statics to record the creating applet rather than the executing package | Conforms after `78373966` for new records. Pre-fix records: AG-06 |
| §6.1.4 Access to an object of another context is denied (SecurityException) except as allowed | Owner gate on every dereference path read; foreign persistent references resolved only in their owner's heap | Conforms in reviewed paths. Assurance incomplete (AG-01, AG-02) |
| §6.1.5 Transient objects: CLEAR_ON_DESELECT accessible only when the active context is the selected applet's context | `checkDeselectTransientAccess` on array bytecodes, Util intercepts and natives; CoD keys likewise | Conforms; FW-25 `pass`. The check tests "a context instance is selected or installing", not array ownership; ownership is left to the owner gate (documented in the helper) |
| §6.1.6 Static fields: accessible to code of the package that defines them (and to importers of exported statics); objects referenced from statics stay subject to the firewall | Statics resolved through Import and Export; objects read from statics keep creator provenance (`jc_static.cpp:296-302`); ROM statics are unreachable from uploaded code (G2) | Conforms for post-fix records. Note: an uploaded package may import another uploaded package and read its exported primitive statics. This is JCRE behaviour, but it has no documented policy statement (AG-13) |
| §6.2.1 JCRE entry-point objects: permanent EPOs usable from any context; temporary EPOs (APDU object) cannot be stored | Temporary EPOs, global arrays and JCRE exception instances cannot be stored in fields, statics or array elements (`heap.cpp:845-873`) | Conforms; FW-28, SHR-07, SHR-08 `pass` |
| §6.2.2 Global arrays (APDU buffer, bArray) accessible from any context; cannot be stored | One pinned APDU buffer per context, zero-filled per APDU; store bans as above | Conforms (stricter: per-context buffer) |
| §6.2.3 JCRE privileges (JCRE context may access any object) | No separate JCRE context object; natives run under the caller's context and cannot reach foreign objects except through `externalAccess` receivers | Narrower than JCRE: no general JCRE override, which is fail-safe. Undocumented as a design choice (AG-18) |
| §6.2.4–6.2.7 SIO mechanism, `getShareableInterfaceObject`, `getPreviousContextAID` | Implemented as in §4.4; caller AID from the trusted context (FW-29 `partial`) | Conforms in reviewed paths |
| §6.2.8 Class and object access behaviour (arrays, fields, methods, interfaces, `checkcast`/`instanceof`, `throw`, `Object` methods) | Owner gate on `getfield`/`putfield`, array bytecodes, `arraylength`, `invoke*`, `athrow`. `checkcast`/`instanceof` on foreign references throw (stricter than JCRE) | Mostly conforms; some behaviour is stricter (compatibility, not security). A full per-bytecode conformance table is absent (AG-02, R4) |
| §6.2.8 Native methods must enforce the firewall | Central `pop_Reference` in the generated dispatcher; raw-array and intercept paths re-check | Conforms in reviewed paths; FW-10 `partial` (native audit previously sampled; this review read all natives) |
| JCAPI `externalAccess` factories | Supported for digest, checksum, Cipher, Signature and KeyAgreement through authorized SIO; object arguments refused on the foreign path; KEM factory has no `externalAccess` | Partially supported, fail-closed; independent review pending (TODO CTX-01) |
| JCVMS verification (§6 load-time) | Structural, linkage and control-flow only; no type verifier | Known gap SPEC INV-18; MECH-02 `fail` |

**Other SPEC invariants touched by this review** (reported as required by AGENTS.md):

| Invariant | Observation |
|---|---|
| INV-15 | "If reachability is incomplete, nothing is deleted." `collectUnreachableFrom` has a documented partial sweep (`heap.cpp:2687-2756`, `6cd370b0`) that frees untagged volatile objects when only persistent-edge loads failed, after a retry that roots all persistent-tagged objects. This is a wording inconsistency with the invariant, not a demonstrated violation (AG-11) |
| INV-24 | `CHOUPI:HEAP_GC_SKIP` and `OBJECT_DELETION:*` `printf` calls are not gated by `CHOUPI_ENABLE_TELEMETRY` (e.g. `choupi/src/main.cpp:1490-1497`). Whether these count as "debug strings" under the diagnostics contract is not established here; it is noted for the release review (low) |
| INV-03 | `OwnerPIN.check` control flow is still ROM Java (C11, G23, PROFILE-01). The order (durable decrement before compare) is correct; this is outside the isolation question |

---

## 7. Assurance gaps and documentation inconsistencies

Ordered by assurance priority. Priority reflects the effect on the stated primary requirement and on the ability to claim it. Confidence reflects how certain the reviewer is that the gap, as stated, is real.

### AG-01 — Core firewall requirements show `fail` on stale evidence; no current formal verdict

| Field | Content |
|---|---|
| Priority | High |
| Confidence | High |
| Affected requirement | SEC_INV_001, SEC_INV_002, FW-01, FW-04, SHR-01; SPEC INV-19 |
| Reference | `security/requirements.yaml` (SEC_INV_001 evidence item 1); `security/DASHBOARD.md` "Failing"; `docs/review_claude_20261127.md` finding #1; `TODO_v04.md` RTK3-G01 "Acceptance" and user decisions 2026-12-14 |
| Expected guarantee | The ledger reflects the current firewall state with a current independent judgment |
| Available evidence | Fix `78373966` (2026-12-07, creator-owned library statics); independent scoped review `20261211-2203-rev6-a1-review` (no remaining defect found); RTK3-G01 A-1 to A-5 fixes (`3c173946` to `8540692a`); 14 review vectors and the physical security tier recorded on candidates `6efec0c0` and `36aa6d5a` |
| Missing evidence | The ledger's only reviewer entry still cites the 2026-11-28 red run of case 8070 and the wrapper `tools/test-review-regressions`. That wrapper's check list has been empty since `df75d088` ("every finding of the review is fixed"). No formal re-judgment exists, and the user holds the status (`TODO_v04.md`) |
| Consequence if unmet | Consumers of the dashboard cannot tell whether the firewall is believed broken or merely unjudged. Release notes and supported-profile statements rest on an inconsistent record |
| Recommendation | R1 |

### AG-02 — Hostile multi-applet acceptance matrix not executed; most FW/SHR requirements not assessed

| Field | Content |
|---|---|
| Priority | High |
| Confidence | High |
| Affected requirement | SPEC INV-19 ("hostile multi-applet scenarios are acceptance tests"), INV-27; requirements §4.4; FW-05/06/07/09/11/12/13/15/18/19/20/23/24/26/27; SHR-04/05/06/10/11/12 |
| Reference | `docs/security/Java_Card_VM_Security_Requirements_v3.md` §4.4; `TODO_v04.md` RTK3-G01 Acceptance ("hostile multi-applet matrix not run"); `TODO.md` CTX-01/CTX-03 |
| Expected guarantee | Each §4.4 scenario is run in a verified and a malformed variant, with victim-state-unchanged assertions, on one designated normal empty-card image |
| Available evidence | Many targeted suites (SIO cross-AID, same-CAP, library static, key confusion, JCSystem transaction, abort nulling). Victim-state assertions exist for A1 and RTK3 A-3 |
| Missing evidence | A matrix that maps §4.4 rows to tests. The array-view (FW-26) and static-resource (FW-27) rows: no implementation or test was found, and applicability should be decided. The RAM/NVM-exhaustion-before-call row. Systematic unchanged-victim assertions. Malformed variants per row |
| Consequence if unmet | INV-19 acceptance cannot be declared; untested rows may hide defects in paths not covered by the targeted suites |
| Recommendation | R2 |

### AG-03 — Object-deletion request context pointer can outlive the install context

| Field | Content |
|---|---|
| Priority | High (trusted-VM memory safety; potential use of a destroyed object) |
| Confidence | Medium. The lifetime mismatch is visible in the code. Reachability (ROM `JCSystem.requestObjectDeletion` invoked inside `install()`) was not confirmed by execution. No fixture calls it from `install()` |
| Affected requirement | SEC_INV_005, SEC_INV_008, SEC_INV_009, SEC_INV_014; SPEC INV-15, INV-22 |
| Reference | `choupi/src/jni.cpp:69-75,2460-2465` (`last_object_deletion_request_context = &context`); `choupi/src/interpretor.cpp:136-141` (install `Context` owned by the `Interpretor`); `choupi/src/main.cpp:3145-3238` (`Interpretor` destroyed on return; pointer not cleared); consumers `main.cpp:1309,1505-1523` |
| Expected guarantee | VM-internal pointers to contexts never outlive the context; object deletion runs only on a live, retained context |
| Available evidence | None specific. Object deletion is on in normal builds (`CMakeLists.txt:18-19`) |
| Missing evidence | A regression that requests object deletion from `install()` (and from any other temporary-context entry point) followed by an applet APDU, on VPCD under a sanitizer and on hardware |
| Consequence if unmet | Undefined behaviour in trusted VM code at the next collection. The worst-case consequences cannot be bounded by the firewall, because the firewall itself is software in the same address space (AG-04) |
| Recommendation | R3 |

### AG-04 — Isolation is a single software layer with no independent or redundant mechanism

| Field | Content |
|---|---|
| Priority | High |
| Confidence | High (documented by the project) |
| Affected requirement | SEC_INV_014, SEC_INV_023, RT-16; HW-02, HW-03, HW-04, HW-06; MEM-12; FW-08, FW-14 |
| Reference | `docs/security/containment.md`; architecture-security §2; check-inventory §5 "heap handle reuse"; `choupi/src/heap.cpp:2853-2924` (no owner check in `getArray`/`getInstance`) |
| Expected guarantee | A single failed check (software defect or fault) does not automatically expose another context's data |
| Available evidence | Typed stack and owner tags; G18 `#error` ensures security switches are compiled in; GC frees only after a complete root walk at APDU boundaries |
| Missing evidence | Independent containment (MPU, execute-never, stack guard); redundant evaluation of owner checks; handle generation tags; single-check-off mutation testing (validation-plan Step 14) |
| Consequence if unmet | A provenance-tag error or memory-safety bug in the interpreter, natives, mbedTLS or the PQC libraries silently aliases objects across contexts, because handles are package-relative |
| Recommendation | R5 |

### AG-05 — No load-time type verification; several checks depend on optional Descriptor data

| Field | Content |
|---|---|
| Priority | Medium-High |
| Confidence | High |
| Affected requirement | SPEC INV-18; SEC_INV_006, SEC_INV_007, SEC_INV_018; MECH-02; BCV-10 to BCV-24 |
| Reference | `docs/security/admission-map.md`; `docs/CAP_EXECUTION_TRUST_MODEL.md` (Descriptor-free gap); check-inventory G6, G8, G16 |
| Expected guarantee | Admitted code cannot violate type or linkage assumptions that the firewall relies on |
| Available evidence | Structural, control-flow and linkage checks at LOAD/INSTALL; runtime kind tags prevent primitive/reference confusion (interpreter reviewer: high confidence) |
| Missing evidence | Tier T verification; restore-time rerun of control-flow validation (C8); Descriptor-free equivalents of the G8 declaring-class check, declared field type and SIO return kind |
| Consequence if unmet | Within-context type confusion among reference values of equal kind is possible for hostile CAPs. The cross-context impact is currently bounded by the owner gate, which compounds AG-04 |
| Recommendation | R5 |

### AG-06 — Library-static records written before REV6-A1 carry no creator provenance

| Field | Content |
|---|---|
| Priority | Medium |
| Confidence | High for the code behaviour. Applicability is limited to cards whose storage predates `78373966`; release images ship empty (INV-10) |
| Affected requirement | SEC_INV_001/002, FW-01, FW-04; SEC_INV_019 |
| Reference | `choupi/src/jc_handlers/jc_static.cpp:296-302,326-327`; `flashmemory.cpp:1681-1683`; progress `20261211-2203-rev6-a1-review` ("cannot prove the provenance of a static written before the fix"); `TODO.md` REV6-A1 ("needs its own provenance and restore assessment if an upgrade path is claimed") |
| Expected guarantee | Objects stored in a library static stay owned by their creating context on every card state the firmware accepts |
| Available evidence | Fresh-state tests pass; the empty-card policy |
| Missing evidence | A documented upgrade policy (refuse, migrate or quarantine unmarked reference statics) and a storage-preserving upgrade test |
| Consequence if unmet | On an upgraded card, an object created by G and stored in a shared library static before the fix is readable by other importers of that library |
| Recommendation | R6 |

### AG-07 — Cross-context key protection lacks dedicated negative evidence

| Field | Content |
|---|---|
| Priority | Medium |
| Confidence | High that the evidence is missing; the controls look sound in code reading |
| Affected requirement | SEC_INV_013; CRY-01, CRY-02, CRY-04; AT-20; FW-10 |
| Reference | `security/requirements.yaml` statuses; `choupi/src/native_key.cpp:77-87`; rommask `JCNativeFunctions.java:437-441`; crypto reviewer report |
| Expected guarantee | A key owned by G cannot be read, set, cleared or used by U, including through a shared engine, KeyPair, KeyAgreement, KEM or `getEncoded` |
| Available evidence | The owner gate on every native argument; FW-25 CoD key tests (incl. PQC, VPCD only); key-class confusion tests (type, not ownership) |
| Missing evidence | Negative tests that pass a foreign key reference into each key consumer, and a foreign engine bound to G's key into U's calls. Also missing: KEM `externalAccess` behaviour, and a policy note on PQC private-key `getEncoded` (JC 3.2 EncodableKey) |
| Consequence if unmet | The key-isolation claim rests on the generic owner gate alone |
| Recommendation | R7 |

### AG-08 — Evidence freshness, reproducibility and tier coverage

| Field | Content |
|---|---|
| Priority | Medium |
| Confidence | High |
| Affected requirement | INV-25, INV-27; TOOL-*; FW-02/04/08/14/22; SHR-03/09 |
| Reference | `security/requirements.yaml` (evidence cites `delpol2-sio.log` and `sio-cross-aid-physical-20261130T121448Z.log`); `tools/test-security-unit` runner classification; `tools/test-review-regressions` (empty list); `tests/redteam/README.md` |
| Expected guarantee | Each recorded pass is rerunnable, current against the last relevant change, and archived |
| Available evidence | Rich progress records with step IDs; physical tier passes on `36aa6d5a` (one token) |
| Missing evidence | The items below |
| Consequence if unmet | Evidence may not reflect the shipped firewall; regressions in isolation suites outside the tiers can go unnoticed |
| Recommendation | R8 |

Missing evidence for AG-08:
- **Stale evidence.** The FW and SHR evidence predates CTX-01 `externalAccess`, RTK3-G01 and the 2026-12-13 sibling-instance fixes; the sibling fixes are "awaiting independent review".
- **Untracked logs.** The cited logs are under git-ignored `artifacts/logs` and `build/`.
- **Suites outside the tier classifier** (run by hand only): `test-jcsystem-transaction-applet` (VPCD), `test-same-cap-siblings`, `test-same-cap-transients`, `test-same-cap-delete-reinstall`, `test-same-cap-restart`.
- **VPCD-only evidence:** RTK-03/G13 cross-package array typing, PQC FW-25, same-CAP delete/reinstall and restart, G8.
- **Single token.** The physical tier ran on one token only.
- **Stale wrapper and README.** `test-review-regressions` runs zero checks but is still cited as evidence; `tests/redteam/README.md` says suites are unwired when several are wired.

### AG-09 — Owner-identity semantics differ between checks

| Field | Content |
|---|---|
| Priority | Medium |
| Confidence | Medium (inconsistency is visible; all observed mismatches fail closed) |
| Affected requirement | SEC_INV_004; FW-01, FW-24; SHR-05 |
| Reference | Interpreter and bytecode reviewer reports: `stack.cpp:111-116,518-545`; `jc_method.cpp:558-566`; `bc_exceptions.cpp:215-219` (`getCurrentPackageID`) versus `bc_array_access.cpp` (`getAppletPackageID`) versus `bc_invoke.cpp:1481-1483` (`getAppletID`); `jc_instance.cpp:615-617,840-844` ("self" = class package); open RTK3 subagent candidate (1) on `if_acmpeq/ne` |
| Expected guarantee | One written definition of what owner `0xFF` means in a library frame, and which identity each check compares against |
| Available evidence | RTK3 controls `807F05`/`807F06`/`807F07` pass on VPCD and 22A9 |
| Missing evidence | A written invariant and a test per consumer for library frames and same-stack calls into another package |
| Consequence if unmet | Future changes can introduce mismatches between the gate's identity and the heap selected, which was the RTK3-G01 A-2 pattern |
| Recommendation | R4 |

### AG-10 — Applet owner IDs 0xFE/0xFF can be allocated but are rejected by the inventory decoder

| Field | Content |
|---|---|
| Priority | Low-Medium (availability; fails closed) |
| Confidence | Medium-high (code confirmed; reaching it requires about 254 live or retained owners) |
| Affected requirement | SEC_INV_017; SPEC INV-15; FW-14 |
| Reference | `choupi/src/applet_owner_allocator.hpp:13` (1..255); `src/cap_store.cpp:569-588`; `choupi/src/persistent_inventory.cpp:88,95` (rejects owner `0xfe`/`0xff`); `flashmemory.cpp:2246` (writer does not reject) |
| Expected guarantee | Every allocatable owner ID is valid in every encoding that names it |
| Available evidence | None |
| Missing evidence | Allocator exclusion or decoder acceptance, and a unit test at the boundary |
| Consequence if unmet | A foreign alias written by such an owner would make every alias scan fail, blocking reclamation and the DELETE alias preflight card-wide |
| Recommendation | R8 |

### AG-11 — Partial sweep versus the INV-15 wording

| Field | Content |
|---|---|
| Priority | Low-Medium |
| Confidence | High (deliberate design, `6cd370b0`, progress 2026-11-13 "MEM-01 T3 conservative RAM partial sweep") |
| Affected requirement | SPEC INV-15; SEC_INV_005 |
| Reference | `choupi/src/heap.cpp:2687-2756`; context/heap reviewer report gap 1 |
| Expected guarantee | Either INV-15 is literally satisfied, or the exception is recorded and justified against it |
| Available evidence | 50-cycle stress test; `choupi/test/jcarray_transient_test.cpp` expects untagged reclaim and tagged retention |
| Missing evidence | An argument that a volatile child reachable only through a persistent instance's loaded field cache is retained when that instance's flash walk throws (`heap.cpp:1795-1811`), and a test for it |
| Consequence if unmet | A reclaimed slot could be reused while a cached reference remains. Handles have no generation tag (AG-04) |
| Recommendation | R9 |

### AG-12 — Library-only packages: import allow-list deferred to an importer's INSTALL

| Field | Content |
|---|---|
| Priority | Low-Medium |
| Confidence | Medium |
| Affected requirement | SEC_INV_018; LOAD-*; CAP-* |
| Reference | Firmware reviewer: `src/cap_load.cpp` (`validate_cap_imports` runs at INSTALL; a library-only package is statically initialised at LOAD, around line 1543) |
| Expected guarantee | Every stored package's linkage is validated before any part of it executes, including static initialisation |
| Available evidence | LOAD structural checks; INSTALL closure validation |
| Missing evidence | A statement of what static initialisation can execute at LOAD, and whether import validation should move to LOAD for library packages |
| Consequence if unmet | A library package may sit on the card unvalidated against the allow-list until an importer installs |
| Recommendation | R10 |

### AG-13 — No documented policy for uploaded-to-uploaded package exports

| Field | Content |
|---|---|
| Priority | Low |
| Confidence | Medium |
| Affected requirement | SHR-10; FW-27; JCRE §6.1.6 |
| Reference | Bytecode reviewer gap 2; `jc_import.cpp:283-294` (allow-list covers ROM targets only) |
| Expected guarantee | It is stated explicitly that exported statics and static methods of an applet package are callable by any importing package, and that applet authors must not expose sensitive data through public statics |
| Available evidence | JCRE-conformant behaviour |
| Missing evidence | User guidance and an SHR-10 assessment |
| Consequence if unmet | Applet developers may assume package isolation covers public exported statics |
| Recommendation | R10 |

### AG-14 — No Shareable check on the server object at SIO acquisition

| Field | Content |
|---|---|
| Priority | Low (defence in depth) |
| Confidence | Medium |
| Affected requirement | SHR-02, SHR-04 |
| Reference | `choupi/src/main.cpp:2502-2534` (no `classImplementsShareableInterface`); invocation requires a Shareable interface (`bc_invoke.cpp:1304-1315`) |
| Expected guarantee | A proxy is never created for a non-Shareable server object |
| Available evidence | Invocation-time check; proxy opacity |
| Missing evidence | Acquisition-time check, and a test that a non-Shareable return yields null or a SecurityException |
| Consequence if unmet | Relies on one later check (see AG-04) |
| Recommendation | R10 |

### AG-15 — Engine-derived state lifetime and residual buffers

| Field | Content |
|---|---|
| Priority | Low |
| Confidence | Medium |
| Affected requirement | SEC_INV_011, SEC_INV_024; CRY-12; TRM-* |
| Reference | `native_cipher.cpp:1087-1131,1194-1223` (AEAD state in CLEAR_ON_RESET even for CoD keys); `native_signature.cpp:1100-1113`; unwiped message or nonce vectors (`native_signature.cpp:1053`, `native_ecdsa_signature.cpp:190-228`, `native_message_digest.cpp:374`, `native_mac.cpp:57,93`, `native_hmac.cpp:175`); PQC `mu`/`rnd` on exception paths |
| Expected guarantee | Derived state of a CLEAR_ON_DESELECT key does not outlive deselect; secret temporaries are wiped on all paths |
| Available evidence | Key bytes are re-validated before engine continuation; CRY-12 `pass` for key temporaries |
| Missing evidence | Deselect-lifetime tests for AEAD/MAC derived state; exception-path wipe tests |
| Consequence if unmet | Derived per-message material remains in RAM longer than the key's policy. It is not directly readable cross-context |
| Recommendation | R7 |

### AG-16 — Orphan non-root records before owner-ID reuse

| Field | Content |
|---|---|
| Priority | Low |
| Confidence | Medium-low |
| Affected requirement | SEC_INV_016, SEC_INV_019; FW-12, FW-14 |
| Reference | Firmware reviewer: recovery removes an instance whose root record is missing but does not sweep its other `{03,owner,…}` records (`gp_lifecycle_recovery.cpp`); INS2 journal replay narrows the window |
| Expected guarantee | A newly allocated owner ID starts with an empty namespace |
| Available evidence | Erase-before-free on ordinary DELETE; install journal 1000-cut tests |
| Missing evidence | An assertion at owner allocation that the `{03,owner}` prefix is empty, or a sweep in recovery |
| Consequence if unmet | A later applet could inherit records left by an interrupted install that held the same owner ID |
| Recommendation | R8 |

### AG-17 — Host (VPCD) evidence does not transfer for card-manager and lifecycle behaviour

| Field | Content |
|---|---|
| Priority | Low |
| Confidence | High |
| Affected requirement | INV-27 |
| Reference | `choupi/src/main_pc.cpp` (reimplements SCP03, LOAD/INSTALL/DELETE, registry sidecar and owner restore); `vpcd_session.cpp:172-200`; PQC stack switching only on ARM (`pqc_arena.c`); allocation reserve only on ARM |
| Expected guarantee | Each isolation claim states which backend proves it |
| Available evidence | VM core (bytecodes, stack, context, natives) is shared; PC_VERSION ifdefs there are telemetry or timing only |
| Missing evidence | Physical evidence for the VPCD-only rows listed in AG-08 |
| Consequence if unmet | Lifecycle-dependent isolation claims (DELETE/reinstall, restart) may hold only on the emulator |
| Recommendation | R8 |

### AG-18 — Documentation drift in the security architecture documents

| Field | Content |
|---|---|
| Priority | Low (but it misleads assessors) |
| Confidence | High |
| Affected requirement | Process (validation-plan Step 4/5 records); INV-19 known-gap wording |
| Reference | `docs/security/architecture-security.md`; `docs/security/check-inventory.md`; `choupi/src/jc_config.h:50-52`; `choupi/src/jc_bytecodes/bc_invoke.cpp:1402-1405`; `docs/CAP_EXECUTION_TRUST_MODEL.md` |
| Expected guarantee | Architecture documents describe the current implementation |
| Available evidence | The items below were checked by the source readers |
| Missing evidence | A refresh pass, plus a statement of the JCRE-privilege design choice (§6 table) |
| Consequence if unmet | Readers draw wrong conclusions about what is protected |
| Recommendation | R11 |

Documentation drift found in AG-18:

`docs/security/architecture-security.md`:
- §1 says `validate_control_flow` is not called; LOAD and INSTALL now run `validate_cap_control_flow`.
- §3.1 says the operand stack is never scrubbed and that `JCRE_CLEAN_STACK` is unused. `stack.cpp:206-225` and the `#error` at `interpretor.cpp:100-106` contradict this.
- §3.1 says transient release uses `delete[]` without zeroizing; `JCVMArray::release` zeroizes.
- §3.1 says `chunk[64]` and key copies are unwiped; both are now wiped.
- §3.1 describes the APDU buffer as a single global array; there is one per context.
- §4 says "object headers have no owner field"; `JC_Object` holds `Heap &owner`.
- §4 omits the unchecked `*ReferenceValue` accessors and `pop_ReferenceFromPackage`.
- §6 C4 names `mbedtls_ct_memcmp`; the code uses a local `constant_time_differs`.
- §3.2 still says a missing `GPKEYS` means the default key; C7 GPPERS changed that.
- §2 cites `CMakeLists.txt:90`; the line is now 110.
- Many line citations are stale.

`docs/security/check-inventory.md`:
- §3 refers to a "token-53 intercept" for SIO; SIO now goes native → `main.cpp:2366`.
- Line citations in §1 and §2 are stale.

Source comments:
- `jc_config.h:52` says `JCVM_TYPED_STACK // TODO: not yet implemented`, although the typed stack is implemented and always on.
- `bc_invoke.cpp:1402-1405` says SIO reference arguments are accepted only when null; owner-tagged references are now marshalled.

`docs/CAP_EXECUTION_TRUST_MODEL.md` and SPEC INV-19:
- Both say "general firewall enforcement remains incomplete" without listing what is complete and what is not.

---

## 8. Prioritized defensive recommendations

| ID | Priority | Recommendation | Closes |
|---|---|---|---|
| R1 | P0 | Have the user (the recorded status owner) or a designated independent reviewer re-judge SEC_INV_001/002, FW-01/04 and SHR-01 against current evidence. Replace the stale 2026-11-30 evidence line with the current cases (8070–807F, library-static suites, candidate `36aa6d5a` runs). Until then, annotate the dashboard entry as "stale: fix landed, awaiting judgment" through the tool, not by hand. | AG-01 |
| R2 | P0 | Build the requirements §4.4 matrix as one maintained suite with these properties: one fixture triple (victim, adversary, cooperating server); every row with an unchanged-victim-state assertion and a follow-up legitimate use; a verified and a malformed variant where meaningful. Map each row to an FW or SHR ID. Run it on one designated normal empty-card `max_crypto` image on at least two tokens. Decide FW-26/FW-27 applicability with the user. | AG-02, part of AG-07/08 |
| R3 | P0 | Add a failing regression that requests object deletion inside `install()` (and any other temporary-context entry point) and then sends an applet APDU, under a sanitizer on VPCD and on hardware. Then either clear `last_object_deletion_request_context` on every entry-point exit, or record a retained-context identity (package and owner) instead of a raw pointer. Measure `sync_bytes`/`journal_bytes` if persistence behaviour changes (AGENTS.md). | AG-03 |
| R4 | P1 | Write a firewall conformance map (JCRE §6.1–6.2 rule → code → test). Include an inventory of every consumer of `pop_ReferenceValue`, `get_Pushed_ReferenceValue`, `readLocal_ReferenceValue` and `pop_ReferenceFromPackage`, with the identity each compares against (current package, applet package, applet ID). State the owner-`0xFF` invariant for library frames and same-stack cross-package calls, and add a negative test per consumer. | AG-09, I-1/I-2/I-3 |
| R5 | P1 | Ask the user to decide the containment and verifier items already filed: an MPU guard region and execute-never for RAM (containment.md items 1–2), and the verifier option (admission-map, ONCARD-BCV). Independently of that, consider a cheap redundant owner check on heap resolution, for example an owner/package assertion in `Heap::getArray`/`getInstance` for applet heaps, and a handle generation tag. Each must be justified against flash and RAM budgets. | AG-04, AG-05 |
| R6 | P1 | Decide and document the upgrade policy for pre-REV6-A1 reference statics: refuse to restore, migrate, or quarantine unmarked records in non-applet packages. Add a storage-preserving upgrade test, or state that only empty-card installs are supported. | AG-06 |
| R7 | P1 | Add key-isolation negative tests per key consumer (Cipher, Signature, KeyAgreement, KeyPair, KEM, key setters and getters) using foreign key references and foreign-bound engines. Add deselect-lifetime tests for AEAD/MAC derived state and exception-path wipe checks. Add a policy note for PQC private-key `getEncoded`. Then request assessment of SEC_INV_013 and CRY-01/02/04. | AG-07, AG-15 |
| R8 | P2 | Evidence hygiene: bring `test-jcsystem-transaction-applet` (VPCD) and the four `test-same-cap-*` VPCD suites into `tools/test-security-unit` tiers. Retire or repopulate `tools/test-review-regressions` and correct the ledger lines that cite it. Refresh `tests/redteam/README.md`. Add physical wrappers for VPCD-only isolation rows. Archive hashes of the logs cited as evidence. Exclude owner IDs `0xFE`/`0xFF` from allocation, or accept them in the decoder, with a boundary unit test. Assert an empty `{03,owner}` prefix at owner allocation. | AG-08, AG-10, AG-16, AG-17 |
| R9 | P2 | Record the partial-sweep exception against INV-15 and ask the user whether the wording or the code changes. Add a test for a persistent instance whose flash walk fails while its loaded cache holds a volatile child. Document or remove the two fail-open spots (`isUnstorableJcreReference` with no active context; `registerShareableProxy` with an unresolved handle). | AG-11, I-8 |
| R10 | P3 | Defence in depth and policy: add a Shareable check at SIO acquisition. Decide whether library-only packages get allow-list validation at LOAD. Publish developer guidance that exported public statics of an applet package are visible to importers (JCRE §6.1.6). | AG-12, AG-13, AG-14 |
| R11 | P3 | Refresh `architecture-security.md` and `check-inventory.md` against the current source; fix the two misleading source comments; replace the INV-19 known-gap sentence in CAP_EXECUTION_TRUST_MODEL with a pointer to the R4 conformance map. The SPEC text itself is the user's. | AG-18 |

---

## 9. Review coverage and limitations

### 9.1 Coverage

Every tracked source file of the VM and firmware was read in full by one reader, either this reviewer or one of the eight read-only reviewer subagents. Readers confirmed their file lists with `git ls-files`. Readers of the largest files stripped comment-only lines before reading; all code lines were read.

| Area | Files | Lines | Reader focus |
|---|---|---|---|
| `choupi/src/jc_bytecodes/` (object, field, invoke, static, array, SIO marshalling, return, exceptions, external receivers) | 9 | 7,704 | Firewall handlers |
| `choupi/src/jc_bytecodes/` (branching, arithmetic, const, stack, load/store, others, decode tables), `stack.*`, `frame.*`, `interpretor*`, `execution_budget.*`, `jcvm_types/pc_t.hpp` | 20 | 11,486 | Typed stack, owner tags, impdep, unwind |
| `context.*`, `context_registry.hpp`, `heap.*`, `deselect_transient_access.hpp`, `sensitive_buffer.hpp`, `recoverable_allocation.hpp`, `types.hpp`, `jc_config.h`, `jc_utils.hpp`, `exceptions.hpp`, `debug.hpp`, `jc_types/*`, `jcvm_types/*` (except `pc_t.hpp`) | 26 | 10,331 | Ownership model, contexts, GC, transients |
| `jc_handlers/*`, `jc_cap/*`, `persistent_inventory*`, `vm_cap_initialization.cpp` | 35 | 13,172 | Persistent ownership, statics, linkage, DELETE |
| `jni.cpp`, `main.cpp`, `native_key/owner_pin/random/message_digest/oneshot/checksum/selftest*/mac/hmac/sha256/mbedtls_digest/aes_cbc/des_cbc` (+ `.hpp`) | 20 | 10,055 | Native marshalling, JCSystem/SIO natives, lifecycle |
| `native_cipher/signature/rsa_*/ec_*/ecdsa/pqc*`, `pqc/*`, `main_pc.cpp`, `main_arm.cpp`, `vpcd_*`, `pc_rommask.*`, `vm_perf_profile.hpp` | 31 | 11,600 (approx.) | Key and engine confinement; host/ARM divergence |
| `applet_owner_allocator.hpp`, `util_array_compare.hpp`, `util_array_ops.hpp`, `native_secret_key.hpp`, `native_signature_digest.hpp`, `native_aes_ctr.cpp`, `native_crypto_exception.hpp`, `long_operation_progress.hpp`, `mbedtls_config_pc.h` | 9 | 213 | Read by this reviewer |
| `src/` (card manager, loader, CAP store, filesystem, CCID, SCP03, boot) | 48 | 15,041 | Admission, IDs, record tags, DELETE, routing |
| `choupi/test/` | 2 | 1,023 | Evidence |
| `tests/` (redteam 212, integration 53, unit 104, hardware 33 tracked files), `tools/` (isolation wrappers, `tools/java-support/*.java`, `javacard-support.py` emit path), `security/requirements.yaml`, progress and TODO records | — | — | Evidence map: classified every redteam file; read headers and isolation-relevant cases elsewhere |
| Documents: SPEC.md, SEC_SPEC.md, requirements v3 §3–4 and §4.4, CAP_EXECUTION_TRUST_MODEL, architecture-security, containment, admission-map, security-policy-notes, check-inventory, DASHBOARD, prior reviews (2026-11-27 #1, RTK3-G01 aggregate, daily 2026-12-15) | — | — | Read by this reviewer |

### 9.2 Not reviewed, or reviewed only partly

- `third_party/mlkem-native` and `third_party/mldsa-native` (237 files): provenance only. They are vendored unchanged at `438f0da19dc3` and `d2149e63337e` (`46e8316a`) and reachable only through `choupi/src/pqc/*` and `native_pqc.cpp`. The "unchanged" claim was not checked against upstream.
- `choupi/javacard-sdk/javacard-api` (152 Java files, ROM API sources): not read, except where existing documents cite them (OwnerPIN, Util).
- `choupi/javacard-sdk/rommask` (764 Java files): only the native dispatcher generator `JCNativeFunctions.java` (about lines 173–540) was read.
- `choupi/os` (Rust/STM32 OS): only its headers are on the Pico include path (`CMakeLists.txt:202`). It was not reviewed and is not compiled into the Pico image as far as the build files show.
- The generated `jni.hpp` was not reproduced. No build was run, so it was assessed through the generator and through check-inventory's record of the built output.
- `tools/` scripts other than the isolation-related wrappers and helpers named above were not reviewed.

### 9.3 Limitations

- **Static only.** No build, emulator, sanitizer or hardware run was made. Every pass or fail figure quoted comes from the repository's own records (`progress.md`, `TODO*.md`, `security/requirements.yaml`, `.agent/HANDOFF.md`). This review did not re-establish any of them.
- **Subagent findings were checked selectively.** The following were re-checked by hand by this reviewer:
  - the AG-03 pointer lifetime (`jni.cpp`, `interpretor.cpp`, `main.cpp`);
  - the AG-10 decoder sentinel check (`persistent_inventory.cpp:88,95`);
  - the AG-11 partial sweep (`heap.cpp:2680-2756`);
  - the `tools/test-review-regressions` empty list;
  - the Util intercept owner gate (`bc_invoke.cpp:1086-1140`);
  - the REV6-A1 fix and review history (`git show 78373966`, progress `20261211-2203`);
  - the source identity with `36aa6d5a`.

  The other subagent statements are reported with the confidence the reader gave, and were not independently re-verified.
- **Line numbers** refer to `2887627a`.
- **No dynamic validation.** None of the assurance gaps was reproduced. Following the request's constraints, no attack path was developed, so a gap's practical reachability is stated only where the code makes it evident.
- **Same model family.** This reviewer and the subagents share a model family. The review does not satisfy the project's requirement for an independent reviewer of fix status, and it does not set any status.
