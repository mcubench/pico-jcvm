# RTK3-G01 Source-Code Review — Cross-Context Confidentiality and Integrity

**Review ID:** RT-KIMIK3-20261213-CODE
**Review date:** 2026-12-14
**Parent review:** `docs/review_rt_kimik3_20261213.md`, gap **RTK3-G01**
**Review type:** Read-only, source-based defensive security review
**Primary question:** Whether current source prevents a successfully installed, executable, mutually untrusted applet from reading or modifying a genuine co-resident applet's private objects except through authorized Java Card sharing.

## 1. Executive summary

The original library-static creator-ownership defect is corrected on the ordinary current-reference path, and the current tree contains substantial field, array, proxy, native-receiver, persistence, and lifecycle controls. Archived VPCD and physical records provide useful scoped evidence for those controls. They do not close the general cross-context guarantee.

This review **keeps RTK3-G01 open and identifies concrete source defects**, rather than only an evidence-status conflict:

| ID | Finding | Source assessment | Impact qualification |
|---|---|---|---|
| **RTK3-G01-C01** | Library-mediated SIO argument conversion stamps the executing library package instead of the active applet owner | Confirmed owner-attribution defect in both Descriptor modes | Combined with C02, provides a complete source-derived unauthorized array read/write mechanism; not dynamically reproduced |
| **RTK3-G01-C02** | Array bytecodes authorize an explicit executing-package owner but resolve the compact handle in the active applet heap | Confirmed owner/heap binding defect | A live type-compatible handle collision can substitute another object; C01 supplies a reachable mislabeled-owner path |
| **RTK3-G01-C03** | Cross-context SIO acquisition discards returned-reference ownership before server-heap resolution and proxy registration | Confirmed owner/heap binding defect | Wrong-object Shareable dispatch requires a suitable live interface-compatible handle; arbitrary field access was not established |
| **RTK3-G01-C04** | One static-reference persistence branch treats an explicit static-package owner as local to the active heap | Confirmed incomplete owner/persistence routing branch | Wrong-object serialization requires reachable reverse-owner provenance and a compatible handle; the ordinary historical A1 path remains fixed |
| **RTK3-G01-C05** | Promotion during a transaction suppresses RAM before-image restoration for a modified pre-existing array | Confirmed adjacent atomicity defect | Direct `SPEC INV-14` concern, not by itself a cross-context confidentiality/integrity breach |

The most important result is the composition of **C01 and C02**. When client applet **A** invokes SIO through shared library **L**, and server applet **B**'s target method also executes in **L**, an A-owned argument can be tagged as L-owned. The server-side array gate accepts that tag, while heap lookup selects B's active heap. A live colliding handle can therefore make an array load return B-private data or an array store modify it. This is a source-confirmed violation mechanism for `SPEC INV-19` and `SEC_INV_001/002/005`; exact on-card handle allocation and non-vacuity still require a defensive regression.

No issue was dynamically reproduced. No formal requirement status was changed. The recorded `SEC_INV_001/002` **fail** statuses must remain until the independent reviewer or user accepts corrections and evidence.

## 2. Scope, method, and evidence boundaries

### 2.1 Reviewed paths

The review followed the first open P0 item in the parent report (`docs/review_rt_kimik3_20261213.md:227-237`) and inspected:

- package/applet identity, method-frame package changes, and active-heap selection;
- owner-qualified stack references, equality, locals, returns, and compact-handle heap lookup;
- ordinary, wide, and `_this` instance-field access;
- primitive/reference static access, static initialization, persistence, cache handling, and restoration;
- primitive/reference array loads, stores, length, owner-qualified entries, and transient checks;
- SIO acquisition, invocation, Descriptor-present and Descriptor-free argument conversion, returns, proxies, and context restoration;
- generated native argument/return conversion, external native receivers, native `Util`, and representative key/cipher receiver controls;
- transaction allocation cleanup and one adjacent array-promotion/abort path;
- focused unit/integration fixture source and archived VPCD/normal-image physical evidence.

Three read-only workstreams separately covered bytecode/heap consumers, native API consumers, and SIO/context/provenance transitions. Candidate findings were cross-checked against the complete consumer path rather than inferred from a single helper.

### 2.2 Constraints and non-actions

This was a static review. No build, unit test, integration test, emulator, simulator, hardware, USB, or PC/SC operation was run. No CAP or applet was created or modified. No malicious package, proof of concept, bypass procedure, or exploit code was produced. No product source, fixture, requirement YAML, dashboard, TODO, progress record, or prior report was modified. This report is the only file created by this review.

A check observed in source establishes that check on the inspected path, not whole-system dynamic correctness. Test-source presence is not a passing result. An archived pass applies only to its identified image and scenarios.

### 2.3 Source baseline and concurrent changes

- The reviewed source baseline was `5d9e5a93118d799a3ee3e5797b457caec75ea30c`. The final repository check observed `87f9b672b9b4535711e65a9d72ec94f68ac56af8`, whose only change from that baseline is a `progress.md` record; it does not alter the reviewed source.
- The reviewed native `Util` changes were incorporated by `ba623957faebea562c81dd19e9de4b9d2475971b`; the following `5d9e5a93` commit records their hardware run. No reviewed firewall, SIO, array, field, context, heap, static, transaction, or native source path remained uncommitted at the final baseline check.
- Citations below refer to that final observed baseline. This review did not compile or execute that commit and does not claim an exact-image result for it.
- The archived A1 VPCD log identifies an older dirty-worktree host run, not the current tree or physical acceptance (`artifacts/logs/a1-library-static-vpcd-20261213T220044Z.log:1-24`).

## 3. Normative boundary and identity model

`SPEC INV-18` treats uploaded CAPs as untrusted even after authenticated installation and records incomplete type/linkage verification (`SPEC.md:127-137`). `SPEC INV-19` requires applet isolation and explicitly records incomplete general firewall/multi-applet semantics (`SPEC.md:139-144`). Runtime authorization is therefore necessary after admission.

The principal security mappings are:

- `SEC_INV_001`: no unauthorized cross-context private read; formal status **fail** (`security/requirements.yaml:5-30`).
- `SEC_INV_002`: no unauthorized cross-context private modification; formal status **fail** (`security/requirements.yaml:32-59`).
- `SEC_INV_004`: no forged object reference or ownership identity; **partial** (`security/requirements.yaml:74-92`).
- `SEC_INV_005`: every access targets a valid, live, authorized object; **partial** (`security/requirements.yaml:93-116`).
- `FW-01/FW-04` and `SHR-01`: recorded fail; `FW-02/03`: recorded partial (`security/requirements.yaml:465-529,954-971`).

Package context, not applet-instance AID alone, is the firewall granularity. Same-package siblings intentionally share a context. Library methods execute in the caller's active context, while `Context::getCurrentPackageID()` follows the executing method frame and `Context::getAppletPackageID()` identifies the active applet/security context (`choupi/src/context.cpp:624-640`). Those identities are not interchangeable.

The [Oracle Java Card Runtime Environment Specification 3.0.5](https://docs.oracle.com/javacard/3.0.5/JCRE.pdf), §6.1.2, distinguishes static-field accessibility from object firewall checks and provides a specific library-package rule: objects referenced from library-package static fields may be accessed from any context. Consequently, the `ownerSeenByReader()` mapping for a genuinely library-package-owned static object is **not reported as a defect merely because it permits sharing** (`choupi/src/jc_handlers/jc_static.cpp:292-334`). C04 concerns a different edge: an explicit owner tag and the heap used to resolve/serialize that tag can disagree.

A compact `jref_t` is meaningful only with its owner and the corresponding heap. Type, liveness, bounds, and interface checks cannot repair resolution in the wrong heap.

## 4. Historical A1 defect and current correction

### 4.1 Original mechanism

The original independent review found that a library static read replaced a stored foreign owner with the executing package. A service calling the same library could then receive a client-created object as current (`docs/review_claude_20261127.md:62-80`). The write direction was traced but not independently exercised (`security/requirements.yaml:41-45`).

The approved correction required active-applet creator ownership, foreign-use denial, package-context granularity, deletion cleanup, and static-cache coherence (`docs/fix_plan_review_20261206.md:20-56,185-211`).

### 4.2 Current ordinary path

The current source implements that correction for an ordinary current reference stored through library code:

- `bc_putstatic_a` converts `0xff` using `getAppletPackageID()` and preserves another explicit owner (`choupi/src/jc_bytecodes/bc_static.cpp:328-355`);
- creator-owned references use owner-qualified foreign persistence (`choupi/src/jc_handlers/jc_static.cpp:382-404`);
- static reads preserve a foreign owner other than the reader or the intentionally shared library package (`jc_static.cpp:292-334`);
- writes invalidate other contexts' static caches (`jc_static.cpp:353-364`);
- global reference-array entries likewise use active-applet ownership (`choupi/src/jc_types/jc_array.cpp:1180-1199`).

The archived A1 host oracle records `DISCLOSURE confirmed=0`, `PRIVATE_WRITE confirmed=0`, `DISTINCT_VICTIM_WRITE confirmed=0`, a working direct negative control, and a next-valid SIO control (`artifacts/logs/a1-library-static-vpcd-20261213T220044Z.log:44-56`). This is scoped evidence for the original scenario, not coverage of C01-C04 or current physical acceptance.

**Assessment:** the original direct creator-laundering assignment is corrected. C04 is a residual explicit-owner branch, not a claim that the whole A1 fix regressed.

## 5. Current control matrix

| Area | Controls established by inspection | Residual result |
|---|---|---|
| Stack and locals | Strict pops accept current/global owners; package-aware pops compare an explicit package; value pops preserve provenance; equality compares normalized owner and handle (`stack.cpp:469-545`) | Package-aware acceptance does not select the owner heap; C01/C02 show the consequence |
| Instance fields | Ordinary/wide/`_this` receivers use strict owner checks; field token, receiver-class, ROM/private-field, declared-type, and proxy restrictions are present (`bc_object_field.cpp:43-202`) | No additional direct field-receiver defect established; direct write-denial evidence remains incomplete |
| Primitive statics | Slot, declared-type, and primitive runtime checks (`bc_static.cpp:163-285,389-515`; `jc_static.cpp:40-156`) | No reference owner to launder; no new defect established |
| Reference statics | Active-applet creator attribution, owner-preserving reads, foreign persistence, cache invalidation | Historical path improved; C04 remains a narrow owner/heap routing defect |
| Arrays | Owner-qualified receivers, reference-entry provenance, type/bounds/deselect checks, foreign retained-owner persistence | C02 separates receiver authorization from heap selection; C01 reaches it through SIO |
| SIO acquisition | Provider callback, server activation, proxy registration | C03 discards owner before server-heap resolution |
| SIO invocation | Proxy/interface checks, argument-count validation, Descriptor and tagged fallback conversion, server execution, normal/exception restoration (`bc_invoke.cpp:1295-1539`) | C01 misattributes library-mediated caller references and related return/equality identity |
| External native receivers | Retained owner context, ROM/native instance requirement, `externalAccess=true`; arrays rejected (`external_native_receiver.hpp:18-35`) | No new current receiver bypass established |
| Native `Util` | Strict reference pops, caller-heap resolution, transient/type/range checks; fill validates before mutation (`JCNativeFunctions.java:357-443`; `jni.cpp:2753-2812`) | No new concrete read/write defect found; return-contract and coverage gaps remain |
| Persistence/lifecycle | Foreign-reference wrappers validate retained owner heaps; aborted-allocation cleanup and persistent rollback exist | Wrong provenance can bypass intended routing/cleanup; C05 independently affects one abort ordering |

The suspected general native foreign-object argument bypass was **not supported**: generated raw object arguments fail closed for foreign native receivers (`JCNativeFunctions.java:432-442`). An older SensitiveResult wrong-context theory was also not supported by the current VM-wide storage/accessor implementation and is not repeated as a current finding.

## 6. Detailed findings

### RTK3-G01-C01 — Library-mediated SIO calls stamp the executing library instead of the active applet

**Priority:** P0.
**Confidence:** High for the source defect and the composed read/write path; no dynamic exploitability claim.
**Primary mappings:** `SPEC INV-19`; `SEC_INV_001/002/004/005`; `FW-01/FW-04`; `SHR-01/03`.

#### Root cause

Both production SIO argument marshallers receive `context.getCurrentPackageID()` as `caller_package_id`:

- Descriptor-present conversion: `choupi/src/jc_bytecodes/bc_invoke.cpp:1411-1422`;
- Descriptor-free tagged conversion: `bc_invoke.cpp:1423-1431`.

Both helpers replace `Stack::kCurrentReferenceOwner` on a non-null, non-global argument with that supplied package (`choupi/src/jc_bytecodes/shareable_arguments.hpp:77-95,238-268`). When applet code calls imported library code, current package is the library frame, not the active applet (`choupi/src/context.cpp:624-640`; `choupi/src/jc_handlers/jc_method.cpp:555-568`). The correct active-applet conversion is already demonstrated by `putstatic_a` (`bc_static.cpp:342-355`).

The nested server interpreter is started with the target method's package and preserves the supplied owner in its initial locals (`bc_invoke.cpp:1440-1444`; `choupi/src/interpretor.cpp:394-403`). Descriptor omission neither causes nor mitigates the defect.

#### Complete source-derived read/write path with C02

Consider client applet **A**, server applet **B**, and shared library **L**:

1. A executes L and makes a cross-context Shareable call passing an A-owned array whose stack owner is `0xff`.
2. The marshaller changes the owner to **L**, losing A's identity.
3. B's target implementation also executes in L. The array receiver gate supplies current package L to `pop_ReferenceFromPackage()`, which explicitly accepts owner L (`choupi/src/stack.cpp:486-501`).
4. The array handler obtains B's active heap (`choupi/src/context.cpp:1603-1608`) and resolves the compact handle there (`choupi/src/heap.cpp:2853-2879`).
5. If that handle identifies a live type-compatible B-private array and the index is valid, `baload` reads B's element and `bastore` reaches B's element write (`choupi/src/jc_bytecodes/bc_array_access.cpp:504-523,575-600`).

Missing/incompatible handles can fail closed. The unauthorized result requires the live collision; it is not a claim that every handle succeeds. This is wrong-object resolution in B's heap, not a direct alias into A's heap.

The same receiver pattern affects `arraylength`, `aaload`, `aastore`, `baload`, `bastore`, `saload`, `iaload`, `sastore`, and `iastore` (`bc_array_access.cpp:251,324,452,514,587,652,717,791,868`). Element type, bounds, and deselect checks still run but do not establish intended package identity.

#### Secondary provenance consequences

- Reference-array foreignness excludes both executing and active applet package (`choupi/src/jc_types/jc_array.cpp:1050-1053`). In an L frame, the mislabeled value is treated as nonforeign, resolved in the active heap, and persisted without an explicit foreign-owner entry (`jc_array.cpp:1088-1133,1202-1248`).
- `JC_Instance::setField_Reference` derives locality from the receiver class package. An L-class receiver can likewise treat an L-tagged value as local, resolve it in the receiver heap, and store owner `0xff` (`choupi/src/jc_types/jc_instance.cpp:840-844,887-950,994-998`). The simplest direct read/write remains the array path; this is an additional provenance-laundering variant when the receiver itself is valid.
- Owner-aware equality normalizes current ownership using the executing package (`choupi/src/stack.cpp:518-545`). In an L frame, a B-local reference and a mislabeled A argument with equal handles can compare equal even though their originating heaps differ.
- SIO return normalization also compares against `getCurrentPackageID()` rather than the active applet (`bc_invoke.cpp:1515-1537`). Returning the original mislabeled argument can restore A's local marker, but this does not repair server-side access and is not a safe general ownership rule.
- Aborted-allocation cleanup searches using the allocating applet package A (`choupi/src/context.cpp:554-597`; `choupi/src/heap.cpp:1290-1306`). A retained reference incorrectly labeled L can evade that owner-qualified nulling pass. This is a conditional lifecycle consequence of the same wrong provenance, not an independently demonstrated persistent-object survival exploit.

#### Coverage and defensive correction

The directly inspected SIO fixture calls `echoArray`/`sameReferences` from applet code, with methods implemented by `ServiceApplet`, not by the same shared library on both ends (`tests/fixtures/local/sio_cross_aid_fixture/client/ClientApplet.java:787-799`; `tests/fixtures/local/sio_cross_aid_fixture/service/ServiceApplet.java:1122-1135`). Existing denial and return tests therefore do not exercise this arrangement (`tests/integration/sio_cross_aid_vpcd_test.py:3030-3075`).

Use active-applet identity when converting current arguments and recognizing caller-owned returns. Review equality and every other current-package normalization for the same heap-owner rule. Add failing regressions before correction under the existing requirement IDs, covering both Descriptor modes, same-library caller/callee SIO, deliberate handle non-vacuity, read and write directions, equality, return, retention, persistence, abort, unchanged victim state, and follow-up legitimate use.

### RTK3-G01-C02 — Array receiver authorization and heap selection use different package identities

**Priority:** P0.
**Confidence:** High for the owner/heap disagreement; cross-context impact depends on reachable provenance and a compatible target.
**Primary mappings:** `SEC_INV_004/005`; `SPEC INV-19` and `SEC_INV_001/002` when composed with C01 or another confused-deputy path.

`pop_ReferenceFromPackage()` accepts an explicit owner equal to its package argument (`choupi/src/stack.cpp:486-501`). Array handlers pass the executing package and then resolve through `context.getHeap()`, which is the active applet instance's owner heap (`bc_array_access.cpp:504-523`; `context.cpp:1603-1608`). Heap lookup indexes the selected array table and checks reference category/liveness, not caller-versus-owner authorization (`choupi/src/heap.cpp:2853-2879`).

The mismatch is independently reachable in the reference model: volatile reference arrays can retain explicit foreign owners, and `aaload` preserves them (`jc_array.cpp:1050-1081`; `bc_array_access.cpp:314-344`). The existing unit test deliberately constructs equal compact handles in two contexts and verifies package-qualified stack acceptance, but stops before array-bytecode heap access (`tests/unit/rmi_registry/rmi_registry_test.cpp:923-943`). It therefore does not test this consumer mismatch.

**Defensive correction:** make authorized owner and resolution heap one decision. Either resolve an explicit package-owned reference in that owner's retained heap or require active-applet-current ownership before using the active heap. Do not remove the package-qualified check in isolation: legitimate library-static sharing needs a correctly routed implementation. Add positive legitimate package-owned access and negative wrong-heap collision tests for every array family, including unchanged-target assertions.

### RTK3-G01-C03 — SIO acquisition loses returned-reference ownership

**Priority:** P0.
**Confidence:** High for discarded provenance and wrong-heap registration; conditional for unauthorized method effects.
**Primary mappings:** `SPEC INV-19`; `SEC_INV_004/005`; `FW-08/FW-11`; `SHR-02/04/05/11`; `SEC_INV_001/002` if substituted Shareable methods expose private state.

The cross-context acquisition path reads `getShareableInterfaceObject()`'s root result through the raw `jref_t` overload (`choupi/src/main.cpp:2481-2487`). That overload returns only the compact handle, although the adjacent `Stack::ReferenceValue` overload preserves `root_reference_return_owner` (`choupi/src/stack.cpp:304-320`). Acquisition then resolves the handle in the server heap and creates/registers the proxy without checking the original owner (`main.cpp:2492-2522`).

A provider can retain and return a foreign-owned Shareable reference through intended reference mechanics. Existing fixture source accepts and stores a foreign Shareable argument (`tests/fixtures/local/sio_cross_aid_fixture/service/ServiceApplet.java:1154-1161`), although it does not return it through acquisition. If the compact handle also identifies a live server-heap instance implementing the requested interface, later invocation can dispatch to that substituted object. Interface and method checks constrain the target but do not restore the discarded identity.

This is not an arbitrary private-field read/write primitive. Missing or incompatible handles should fail closed, and actual disclosure/modification depends on the substituted Shareable method's behavior. No such runtime result was produced.

**Defensive correction:** consume the owner-qualified return and reject a non-current owner before server-heap resolution or proxy registration as the smallest fail-closed behavior. Full delegated-SIO support would instead require owner-context resolution and preserved target identity. Add a retained-foreign-Shareable-return regression with a live interface-compatible collision, no-registration/no-invocation/unchanged-state assertions, and a normal server-local acquisition control.

### RTK3-G01-C04 — Static package-owner persistence can use the active heap and discard foreign provenance

**Priority:** P0 for review with C01/C02; narrower reachability than the historical ordinary-current-reference defect.
**Confidence:** High for the branch and missing owner/heap agreement; dynamic disclosure/modification unproven.
**Primary mappings:** `SEC_INV_004/005/019`; `SPEC INV-19` and `SEC_INV_001/002` if the persisted result is consumed across contexts.

`bc_putstatic_a` supplies the active applet heap and preserves an explicit non-`0xff` owner (`choupi/src/jc_bytecodes/bc_static.cpp:328-355`). `Static_Handler::setPersistentRef()` then treats both `0xff` and `reference_owner == package_id` as package-local (`choupi/src/jc_handlers/jc_static.cpp:344-380`). That branch serializes using the supplied active heap and stamps the cache with the static package ID without requiring active applet package to equal `reference_owner`. Later branches contain retained-owner routing, but this branch does not use it (`jc_static.cpp:382-404`).

Ordinary serialization resolves arrays and instances in the supplied heap (`choupi/src/jc_handlers/flashmemory.cpp:2106-2108,2173-2174`). Non-foreign persistent records default to static-package ownership on restoration (`flashmemory.cpp:1662-1687`), and static reads can present genuinely library-package-owned objects as current under the JCRE library-static sharing rule (`jc_static.cpp:292-334`).

The historical fix handles a creator owner different from the static package. This residual edge is the reverse condition: explicit owner equal to the static/executing package while the active heap belongs to another package. C01 can supply exactly that provenance. A colliding handle can select active-heap state rather than the explicitly owned target, after which the ordinary record no longer retains the original foreign-reference distinction.

The JCRE-permitted sharing of genuine library-static objects is not itself a violation. The defect is resolving/serializing an owner-qualified value in a heap that has not been established as its owner heap.

**Defensive correction:** distinguish static initialization from runtime owner-qualified stores and require owner/heap agreement before using active-heap-local serialization. Otherwise resolve through the explicit owner's retained heap or fail closed if that form is unsupported. Add reverse-owner store/read-back/reset coverage with collision non-vacuity, unrelated-object unchanged-state, creator-deletion, and existing same-package/library-static positive controls.

### RTK3-G01-C05 — Promotion during a transaction suppresses restoration of a modified pre-existing array

**Priority:** P1; adjacent correctness/security-state atomicity issue.
**Confidence:** High from the source ordering; not dynamically reproduced.
**Primary mappings:** `SPEC INV-14`; `TX-01/TX-03`, with `TX-04` for interruption. `SEC_INV_010` applies only when interrupted security-critical persistent data is established. No direct `SEC_INV_001/002` claim.

The first atomic mutation of an ordinary non-transient RAM-backed array saves its prior contents and owner metadata (`choupi/src/jc_types/jc_array.cpp:188-209`). If that pre-existing array is promoted later in the transaction, `setPersistentTag()` marks it persistent (`jc_array.cpp:248-259`), and transaction-time promotion deliberately retains the RAM copy (`choupi/src/jc_handlers/flashmemory.cpp:1360-1373`). On abort, volatile undo callbacks run (`flashmemory.cpp:159-170`), but the array callback returns without restoring when `array.isPersistent()` is now true (`jc_array.cpp:210-219`). The saved before-image is then discarded.

Aborted-allocation reference cleanup does not restore this object because it predates the transaction (`choupi/src/context.cpp:561-596`). A later access can find the promoted persistent body missing while modified live RAM remains and serialize that state (`jc_array.cpp:428-440,492-506`). Thus a modify → promote → abort ordering can retain/republish an aborted update, contrary to previous-or-new atomicity.

Existing case 133 covers modify/abort without promotion (`tests/fixtures/local/jcsystem_transaction_applet/JCTransactionProbe.java:2269-2275`). Reviewed ordinary-body recovery tests establish contents before the transaction and leave them unchanged inside it, missing this ordering (`tests/unit/persistent_transaction/persistent_transaction_test.cpp:2740-2783,2818-2867`).

**Defensive correction:** coordinate RAM before-image restoration with persistent-record rollback instead of skipping solely because promotion changed the current flag. Preserve specified nulling for newly created aborted objects. Add primitive/reference-array coverage for modify → promote → abort, reset/restart, subsequent legitimate update, and interrupted-transaction variants. Measure required `CHOUPI:FS_APDU` persistence telemetry during the eventual implementation.

## 7. Native API and generated-dispatch assessment

### 7.1 Confirmed controls

The generated conversion uses owner-enforcing `stack.pop_Reference()` for ordinary array arguments, resolves them in the caller heap, checks deselect lifetime and array type, and fails closed for non-null raw object arguments to foreign native receivers (`choupi/javacard-sdk/rommask/src/main/java/pico/jcvm/rommask/jcaparser/mask/JCNativeFunctions.java:357-443`). Foreign native receivers require retained owner context, a ROM/native instance, and `hasExternalAccess()`; arrays are rejected (`choupi/src/jc_bytecodes/external_native_receiver.hpp:18-35`).

The current common native fill implementation validates the full range and allocates scratch before mutation (`choupi/src/jni.cpp:2753-2787`). `getShort`/`setShort` also range-check before payload access (`jni.cpp:2794-2812`). No new concrete unauthorized native read/write was confirmed in the scoped `Util`, receiver, key, or cipher paths. Fail-closed refusal of caller-owned keys supplied to foreign engines is an API limitation, not an isolation bypass.

### 7.2 Latent generated-return contract gap — not a current reachable defect

For non-static native methods, the generator can activate the receiver-owner context, but reference returns are emitted as plain `stack.push_Reference(ret)` and non-global array returns use the `heap` selected before that activation (`JCNativeFunctions.java:448-520`). If a future external-access native method returns a receiver-owned object or array, the handle could be tagged caller-current or materialized in the wrong heap.

No current external-access non-static method returning an object/array was identified in the reviewed native inventory; current reviewed methods return scalar/void. This is therefore a **latent dispatcher contract gap**, not a current applet-reachable vulnerability. Make receiver-owned return provenance and heap selection explicit before adding such a method, and add a generator-level regression.

### 7.3 Native evidence gap

The reviewed foreign-array negative coverage does not provide one direct unchanged-source/destination case for every native variant. The operation matrix should include atomic `arrayCopy`, both fill variants, compare, `getShort`/`setShort`, and ArrayLogic variants, with foreign source and destination positions, persistent/transient objects, full-range failure, unchanged victim state, and positive same-owner controls. Representative denial evidence must not be generalized to every native entry point.

## 8. Denial behavior, existing evidence, and coverage gaps

### 8.1 Unchanged state on denial

For ordinary foreign field/array receiver denial, the strict owner check runs before payload access, supporting unchanged victim field/element contents. Later value/type/persistence failures can occur after transaction snapshots or reachability bookkeeping (`jc_array.cpp:1030-1037`; `jc_instance.cpp:821-829,959-985`), although payload writes occur later. Source review therefore does not support a blanket claim that every internal GC/transaction structure is unchanged after every possible failure.

For the C01/C02 composition there is no denial: the unauthorized store reaches the victim payload. C03 requires explicit no-proxy/no-target-invocation assertions, and C04 requires unrelated-object and persistent-state assertions.

### 8.2 Existing test source is meaningful but does not cover the findings

- The A1 oracle covers applet-created objects held through library statics, both read and write directions, a distinct victim, and controls (`artifacts/logs/a1-library-static-vpcd-20261213T220044Z.log:44-56`). It does not exercise library-mediated SIO or C04's reverse-owner branch.
- Direct private-array SIO denial and caller-owned return tests use applet-implemented service methods, not a shared-library caller/callee frame (`sio_cross_aid_vpcd_test.py:3030-3075`; `ServiceApplet.java:1122-1135`).
- The package-qualified pop unit test verifies owner acceptance but not subsequent heap resolution (`rmi_registry_test.cpp:923-943`).
- Foreign Shareable retention exists, but the reviewed acquisition fixture does not return that retained foreign object (`ServiceApplet.java:1154-1161`).
- Existing ordinary field, cast, native `Util`, global-array, stale-proxy, rollback, and context-restoration controls remain valuable and must be preserved.

### 8.3 Evidence tier

The archived A1 result is host/VPCD evidence from a dirty worktree. It cannot satisfy `SPEC INV-27` physical acceptance and does not describe the final observed HEAD. No new runtime evidence was produced by this review. After correction, focused tests and the complete hostile multi-applet matrix must run on one identified empty-card normal `max_crypto` UF2, with commit, UF2/fixture/client hashes, chip/reader, effective mode, results, and cleanup recorded under `SPEC INV-24/27`.

## 9. Prioritized defensive recommendations

1. **Add focused failing regressions before fixes (P0).** Use existing `SEC_INV_001/002/004/005`, applicable `FW/SHR`, and `SPEC INV-14`/`TX` IDs. Include positive sharing controls, collision/non-vacuity controls, no-disclosure and unchanged-state assertions, and follow-up legitimate use. Preserve all existing regressions.
2. **Unify reference identity and target resolution (P0).** Carry owner-qualified values through SIO acquisition/invocation, static persistence, and array access. Derive authorization and heap selection from the same identity; never resolve a foreign compact handle in an unrelated active/server heap.
3. **Correct C01 and C02 together (P0).** Use active-applet ownership for current SIO arguments and caller-owned return normalization. Review equality and reference retention for the same rule. Route explicit package-owned references to the correct owner heap or reject them; do not merely change one marshaller or one stack gate.
4. **Fail closed on unsupported foreign SIO acquisition returns (P0).** Consume `Stack::ReferenceValue` before proxy registration. Add delegated-return support only with explicit owner-context resolution and identity preservation.
5. **Close the C04 reverse-owner persistence edge (P0).** Preserve intended library-static sharing while validating the actual object heap. Retain ordinary creator-owned, same-package, reset, deletion, and cache-coherence controls.
6. **Correct C05 without changing new-object abort semantics (P1).** Restore pre-existing RAM state after promotion/abort and retain specified nulling for aborted allocations. Record persistence telemetry during implementation.
7. **Make native reference returns explicit before the contract expands (P1 hardening).** Define receiver-owner provenance and return-heap selection in generated dispatch; do not classify the latent gap as a current exploit.
8. **Reconcile one exact normal candidate and obtain independent judgment (P0 acceptance).** Source correction and host/VPCD passes are not enough for `INV-27`. The designated independent reviewer or user controls requirement status; preserve historical failures and newer passes as separate evidence.

## 10. Product and security invariant cross-check

| Requirement | Review result |
|---|---|
| `SPEC INV-02/03` | Reviewed native dispatch/receiver boundaries retain trusted-native restrictions; no arbitrary-native-execution issue established |
| `SPEC INV-07/08/09` | Not reassessed; no compatibility/support-reporting/transport conclusion drawn |
| `SPEC INV-10/11/12` | Card provisioning and GlobalPlatform key policy were outside this focused source review |
| `SPEC INV-13` | C05 concerns a RAM-backed/promoted array, not proof that specified transient contents became persistent |
| `SPEC INV-14` | **Directly affected by C05**; the modify/promote/abort ordering can retain post-transaction RAM contents |
| `SPEC INV-15/16` | No new reclamation-safety or allocation-discipline violation established; wrong-owner roots remain relevant to lifecycle review |
| `SPEC INV-18` | Incomplete verification remains declared; C01-C04 are runtime identity/heap defects not cured by admission alone |
| `SPEC INV-19` | **Not satisfied as a general claim.** C01+C02 provide a source-derived unauthorized read/write mechanism; C03/C04 also prevent closure |
| `SPEC INV-20` | Side-channel hardening was not assessed |
| `SPEC INV-21` | Keys remain ordinary persistent objects; exact receiver checks are supporting evidence only, not complete key-isolation closure |
| `SPEC INV-22/23` | Malformed-input robustness and host tooling were not reassessed |
| `SPEC INV-24/26/27` | No new build-mode or acceptance evidence produced; archived host/physical records remain scoped to their own images |
| `SEC_INV_001/002` | Formal **fail** remains; C01+C02 are directly relevant source mechanisms, with dynamic impact not reproduced |
| `SEC_INV_003/006/007/008/009` | No new native-execution, executable-region, control-flow, trusted-metadata, or memory-corruption finding established |
| `SEC_INV_004` | Directly affected by discarded or incorrect ownership in C01/C03 and provenance handling in C04 |
| `SEC_INV_005` | Directly affected by wrong-object resolution in C01-C04; live/type checks do not establish intended identity |
| `SEC_INV_010` | C05 requires an interrupted security-critical-data variant before counting as direct evidence |
| `SEC_INV_011/013` | No invariant-level transient-secret or key-isolation closure; this review did not establish a new leak in those categories |
| `SEC_INV_012` | Reviewed normal/exception restoration controls remain; no separate privilege-increase-on-return defect established |
| `SEC_INV_014/023` | Independent containment and redundant-decision properties were not established by this source review |
| `SEC_INV_015` | Many paths fail closed, but C01-C04 show that denial must include correct owner/heap binding |
| `SEC_INV_016/019/020` | Wrong provenance, retained roots, abort cleanup, and recovery remain relevant; no general lifecycle/recovery closure is supported |
| `SEC_INV_017` | No resource-exhaustion boundary test was performed |
| `SEC_INV_018` | Admission validation remains a separate declared gap and cannot substitute for runtime authorization |
| `SEC_INV_021/022/024` | Transport routing, PIN retry durability, and reset/deactivation event effects were outside this focused review |
| `GP-01` | Factory/provisioning key policy was not changed or reassessed |

No table entry changes `security/requirements.yaml` or independently promotes a requirement status.

## 11. Java Card compliance interpretation

- **Ownership:** a current reference denotes the active applet's object even while imported library bytecode executes. C01's use of executing-package identity violates that distinction.
- **Reference validity:** type, liveness, bounds, and Shareable interface checks are necessary but insufficient when the compact handle is resolved in the wrong heap. C01-C04 concern intended object identity.
- **Authorized sharing:** SIO authorization applies to the object actually returned by the provider. C03 must not silently substitute another server object.
- **Library static state:** Oracle JCRE 3.0.5 §6.1.2 permits access from any context to objects referenced by library-package static fields. That rule does not authorize arbitrary active-heap substitution or loss of explicit owner identity in C04.
- **Transactions:** promotion is an implementation detail and must not change Java Card abort semantics. C05 is a direct atomicity nonconformance candidate even without a hostile second applet.
- **Descriptor modes:** Descriptor-present conversion provides declared signatures; Descriptor-free conversion uses runtime tags and fails closed on malformed tags. Both share C01's wrong caller identity, so neither closes the finding.

These are focused source conclusions, not a complete Java Card 3.0.5 conformance assessment. The [Java Card Virtual Machine Specification 3.0.5](https://docs.oracle.com/javacard/3.0.5/JCVM.pdf) remains the complementary bytecode reference.

## 12. Coverage and limitations

- No dynamic result confirms or refutes the exact collision-dependent outcomes; all such impacts are source-derived.
- No exhaustive audit of every native API implementation, cryptographic backend, logical transport path, or malformed-CAP admission case was performed.
- No additional direct instance-field receiver defect was established, but direct physical `getfield`/`putfield` denial and unchanged-state coverage remain incomplete.
- Current external-access positive cases and key lifecycle evidence were not expanded into a complete key-isolation assessment.
- Descriptor-free declared-type assurance and full bytecode verification remain separate declared gaps.
- Broad owner-ID/handle reuse, interrupted/mixed-owner reclamation, pre-fix persisted-state migration, and physical power-removal acceptance were not dynamically assessed.
- The final observed HEAD was not built or tested by this review, and no claim is made that its source findings reproduce identically on older archived UF2s.

**Final judgment:** RTK3-G01 is not closed. The original static-owner correction and archived scoped passes materially improve assurance, but the current SIO owner-attribution and owner/heap binding paths provide concrete reasons to preserve `SEC_INV_001/002` failure and `SEC_INV_005` partial status. C03/C04 require the same coherent identity correction, C05 independently requires atomicity correction, and all fixes require focused regression, exact-image validation, and independent review before the hostile co-resident-applet claim can be promoted.
