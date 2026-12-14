# RTK3-G01 Source-Code Review — Cross-Context Confidentiality and Integrity

**Review ID:** RT-KIMIK3-20261213-2-CODE  
**Review date:** 2026-12-14  
**Parent review:** `docs/review_rt_kimik3_20261213_2.md`, gap **RTK3-G01**  
**Review type:** Read-only, source-based defensive security review  
**Primary question:** Whether current source enforces the requirement that a successfully installed, executable, mutually untrusted applet cannot read or modify a genuine co-resident applet's private objects except through authorized Java Card sharing.

## 1. Executive summary

The historical library-static creator-ownership defect is corrected on the ordinary current-reference path, and the repository contains substantial field, array, proxy, native-receiver, transaction, and lifecycle controls. The archived normal-image physical runs also provide useful scoped evidence for the original static-owner failure, unchanged-state denial, failed-install rollback, SIO context restoration, and stale proxies.

The source review nevertheless **keeps RTK3-G01 open**. It identified five source-level issues:

| ID | Issue | Source assessment | Security-impact qualification |
|---|---|---|---|
| **RTK3-C01** | SIO acquisition discards returned-reference ownership before resolving the server object | Independently confirmed owner/heap binding defect; retained foreign Shareable returns are reachable | Wrong-object invocation requires a suitable live handle/interface match; dynamic cross-context read/write was not demonstrated |
| **RTK3-C02** | Array bytecodes authorize against the executing package but resolve in the active applet heap | Concrete disagreement between the authorized owner and the heap used for compact-handle resolution | Cross-context consequences depend on reachable provenance and a compatible handle collision; otherwise checks may fail closed |
| **RTK3-C03** | One static-reference persistence branch treats an explicit static-package owner as local to the active heap | Incomplete owner/persistence routing branch | Disclosure/modification requires the reverse-owner condition and a compatible collision; not a claim that the entire historical fix regressed |
| **RTK3-C04** | Library-mediated SIO conversion stamps the executing library package instead of the active applet owner | Independently confirmed owner-attribution defect; the analogous return normalization uses the same identity source | Alone it commonly causes denial or incorrect opaque propagation; combined with C02 it can select an unintended receiver-heap object under the stated conditions |
| **RTK3-C05** | Rollback skips the saved RAM before-image when a pre-existing volatile array was promoted during the aborted transaction | Independently confirmed atomicity defect | Direct `SPEC INV-14`/transaction concern; not by itself proof of a cross-context breach |

No issue was dynamically reproduced. In particular, **handle-collision-dependent object substitution is a source-derived consequence, not a demonstrated runtime exploit**. All five findings received separate independent source verification. The report does not change `security/requirements.yaml`, assign a formal fix status, or close `SEC_INV_001/002`.

The immediate defensive priority is to make owner identity, heap selection, and persisted provenance one coherent decision at each reference consumer, then add focused negative and non-vacuity regressions before correction. The existing exact-image evidence remains valuable but does not exercise these paths and does not describe the current working tree.

## 2. Scope, method, and evidence boundaries

### 2.1 Scope

The review followed the first open assurance gap in the parent report, **RTK3-G01 — cross-context confidentiality and integrity judgments remain unresolved** (`docs/review_rt_kimik3_20261213_2.md:190-202`). It inspected:

- package/applet identity and method-frame transitions;
- owner-qualified stack references and compact-handle heap resolution;
- ordinary, wide, and `_this` instance-field access;
- primitive and reference static fields, including install, rollback, cache, and deletion behavior;
- primitive/reference array loads, stores, length, persistent bodies, and transient metadata;
- SIO acquisition, invocation, argument/return conversion, proxy registration, and context restoration;
- generated native argument conversion, native `Util`, key, cipher, and external-native receiver controls;
- transaction undo, promotion, abort, and missing-body recovery;
- focused test source, recorded VPCD results, and archived exact-UF2 physical logs.

Parallel specialized reviews covered fields/statics, arrays/persistence, and SIO/native paths. Separate verification passes challenged the candidate findings rather than accepting the originating reviewer's interpretation.

### 2.2 Constraints and non-actions

This was a static review. No build, test, emulator, simulator, hardware, USB, or PC/SC operation was run. No CAP or applet was created or changed. No proof of concept, malicious package, bypass procedure, or exploit code was produced. No product source, fixture, requirement YAML, TODO, or prior report was modified. This report is the only file created by the review.

A check observed in source establishes that check's presence on the inspected path, not whole-system dynamic correctness. A test's existence is not a passing result. An archived pass applies to its identified image and scenarios, not automatically to the current tree or uncovered operations.

### 2.3 Source baseline and concurrent changes

- Source review began at `147cd912f21e03e100854efa339a2ceefef5c5a5`.
- The tree advanced to `ba623957faebea562c81dd19e9de4b9d2475971b` while the review was in progress. Commit `ba623957` incorporated the pre-existing native `Util` changes reviewed in the working tree; the other intervening commits did not change the reviewed firewall, SIO, array, field, context, heap, or transaction source paths.
- Before that commit, the reviewed uncommitted native-path changes comprised `bc_invoke.cpp` (19 additions/42 deletions), `jni.cpp` (34 additions/5 deletions), and `util_array_ops.hpp` (2 deletions), with combined diff fingerprint `1c21dc3c07e5346d9fba699f6e32d6e890a3b729`. No relevant source path remained uncommitted at the final repository check.
- Citations below refer to the inspected source now contained in `ba623957`. The archived physical image was built from clean `43256b9720b6f615e68409131bf3f2ef2441dac3`, not from this source baseline.

The native change moves fill handling and adjusts native entry points, but does not touch the cited acquisition, owner-attribution, array-receiver, static-routing, or rollback decisions. Its checked native `Util` copy/compare/fill paths retain foreign-reference and range gates. The review deliberately does not claim that `ba623957` was compiled or tested by this review.

## 3. Normative boundary and assessment rules

`SPEC INV-18` treats uploaded CAPs as untrusted even after authenticated installation and records incomplete type/linkage verification (`SPEC.md:127-137`). `SPEC INV-19` requires that no applet read or write another applet's objects except through Java Card sharing and explicitly records incomplete general firewall/multi-applet semantics (`SPEC.md:139-144`). Runtime authorization therefore remains necessary after admission.

Package context, not applet-instance AID alone, is the firewall granularity. Same-package sibling behavior can establish ownership bookkeeping and allowed sharing, but it is not a mutually-untrusted-package boundary.

The principal security mappings are:

- `SEC_INV_001`: no unauthorized cross-context private data read; formal status remains **fail** (`security/requirements.yaml:5-30`).
- `SEC_INV_002`: no unauthorized cross-context private data modification; formal status remains **fail** (`security/requirements.yaml:32-59`).
- `SEC_INV_004`: no forged object reference or ownership identity; **partial** (`security/requirements.yaml:74-92`).
- `SEC_INV_005`: every access targets a valid, live, authorized object; **partial** (`security/requirements.yaml:93-116`).
- `SEC_INV_010`: power interruption cannot leave security-critical persistent data in an unauthorized intermediate state; **partial** (`security/requirements.yaml:170-185`).
- `SEC_INV_019/020`: security decisions remain valid across lifecycle and recovery cannot grant privileges; both **partial** (`security/requirements.yaml:353-380`).

C05 directly concerns `SPEC INV-14`, which requires previous-or-new committed state and never a mix (`SPEC.md:107-111`). An ordinary abort is not automatically a `SEC_INV_010` power-interruption result; that mapping requires the interrupted/security-critical-data variant.

## 4. Historical A1 defect and current correction

### 4.1 Original mechanism

The original independent review found that a library static read replaced a stored foreign owner with the **executing package**. A service calling the same library could consequently receive a client-created object as though it were current, permitting the documented library-static read (`docs/review_claude_20261127.md:62-80`). The write direction was traced but not independently exercised (`security/requirements.yaml:41-45`).

The approved design required creator-context ownership, foreign-use denial, package-context granularity, deletion cleanup, and cross-context static-cache coherence (`docs/fix_plan_review_20261206.md:20-56,185-211`).

### 4.2 Current ordinary path

The current source uses the correct active-applet attribution for an ordinary current reference stored through library code:

- executing package and active applet package are distinct queries (`choupi/src/context.cpp:624-640`);
- `bc_putstatic_a` converts `0xff` using `getAppletPackageID()` and preserves another explicit owner (`choupi/src/jc_bytecodes/bc_static.cpp:328-355`);
- creator-owned references use owner-qualified foreign persistence, rather than being restamped as the executing library (`choupi/src/jc_handlers/jc_static.cpp:382-404`);
- static reads map only reader-owned or intentionally package-owned data to current ownership and preserve other explicit owners (`choupi/src/jc_handlers/jc_static.cpp:292-334`);
- writes invalidate other contexts' static caches (`choupi/src/jc_handlers/jc_static.cpp:353-364`; `choupi/src/context.cpp:104-116`).

Relevant implementation commits are `783739662437212b9122fddc50b585f4fa341d22` (creator ownership and cache/deletion handling), `c0077c54801781583473dc5a74a3e1e88300b3e6` (install-time writes/rollback), and `43256b9720b6f615e68409131bf3f2ef2441dac3` (legacy foreign-array-entry preservation).

**Assessment:** the original direct creator-laundering assignment is corrected. C03 is a residual explicit-owner branch, not evidence that the whole A1 correction was reverted. Pre-fix persisted provenance and upgrade/restore assessment remain open (`TODO.md:689-700`).

## 5. Current control matrix

| Area | Controls established by inspection | Residual result |
|---|---|---|
| Stack references | Strict pops accept current/global references; package-aware pops compare explicit owner; value pops preserve provenance; equality normalizes owner and handle (`stack.cpp:469-545`). Local/dup/swap paths preserve metadata (`stack.cpp:739-759,885-952,983-1052`). | Stack acceptance is not heap selection; C02/C04 show why the complete consumer path matters |
| Instance fields | Proxy rejection, receiver/field relationships, declared/ROM type checks, inheritance tokens, and shared ordinary/wide/`_this` validation (`bc_object_field.cpp:43-202`). Persistent stores enforce owner, global/JCRE, and foreign-heap rules (`jc_instance.cpp:527-640,676-1006`). | No additional concrete field defect established; direct cross-context `putfield` regression evidence remains incomplete |
| Primitive statics | Slot/type validation and primitive runtime checks (`bc_static.cpp:163-285,389-515`; `jc_static.cpp:40-156,220-277`). | No owner reference to launder; no new defect established |
| Reference statics | Active-applet creator attribution, owner-preserving reads, foreign persistence, cache invalidation, install rollback, deletion cleanup | Historical path improved; C03 remains |
| Arrays | Type/bounds/deselect checks, owner-qualified reference entries, foreign retained-owner persistence, and transient metadata clearing | C02 affects receiver authorization/heap binding; C05 affects one promotion/abort sequence |
| SIO acquisition | Provider callback and proxy registration exist | C01 discards owner before server-heap resolution |
| SIO invocation | Proxy/interface validation, checked argument count, server activation, normal/exception restoration (`bc_invoke.cpp:1295-1467`) | C04 misattributes library-mediated caller-owned arguments and related returns |
| External native receivers | Retained owner context, ROM-instance requirement, `externalAccess=true`; arrays/uploaded instances rejected (`external_native_receiver.hpp:18-35`) | No additional receiver bypass established; unsupported non-null raw object arguments fail closed |
| Native `Util` | Checked reference pops, byte-array type checks, and full-range checks before copy/compare/fill/setShort (`bc_invoke.cpp:1093-1137`; `jni.cpp:2702-2812`) | Representative controls exist; this was not an exhaustive audit of every native variant |
| Keys/ciphers | Exact ROM class/active-heap receiver checks; key construction does not enable external access (`native_key.cpp:77-86,284-322`; `native_cipher.cpp:116-131`) | Foreign key/cipher operations remain blocked at reviewed receivers; direct cross-context key lifecycle evidence is still incomplete |
| Persistence/lifecycle | Rollback generations, persistent owner records, foreign-root coordination, deletion refusal/cleanup, stale-proxy markers | C05 is a concrete rollback gap; broad power-loss and identifier-reuse assurance remain outside this focused review |

The suspected persisted-proxy direct-field bypass was **not supported**: proxy placeholder state is serialized/restored, and direct field access rejects registered and stale proxies (`context.cpp:973-1008`; `flashmemory.cpp:1923-1936,2453-2455`; `bc_object_field.cpp:43-47`).

## 6. Detailed findings

### RTK3-C01 — SIO acquisition loses returned-reference ownership

**Priority:** P0 for defensive correction and regression.  
**Source verdict:** Independently confirmed owner/heap binding defect in the cross-context acquisition path; reachable foreign-owner returns established by source and test-prefix inspection.  
**Primary mappings:** `SPEC INV-19` and `SEC_INV_004` directly; `SEC_INV_005` conditionally when dispatch selects an unauthorized object; `SEC_INV_001/002` are impact mappings if that object's Shareable methods expose private reads/writes. Related FW-08/FW-11 and SHR-02/04/05/11.

#### Source path

1. The cross-context acquisition path reads the root result of `getShareableInterfaceObject()` through the raw `jref_t` overload, discarding its owner (`choupi/src/main.cpp:2481-2487`). The same-context branch instead uses strict `pop_Reference()` and rejects foreign owners; the owner-preserving `Stack::ReferenceValue` overload exists immediately beside the selected raw overload (`choupi/src/stack.cpp:304-320,469-483`).
2. The unqualified compact handle is resolved in the server heap and used to create/register the proxy, without a returned-owner check (`choupi/src/main.cpp:2492-2522`). Proxy metadata retains server AID/package and compact handle, but not the returned reference's original owner (`choupi/src/context.cpp:973-1008`).
3. `Heap::getInstance()` indexes that heap's local instance table by compact handle (`choupi/src/heap.cpp:2897-2923`); heap lookup does not reconstruct the discarded owner.
4. Invocation later trusts the registered server handle, resolves it in the server heap, and dispatches using that object's class (`choupi/src/jc_bytecodes/bc_invoke.cpp:1295-1324,1350-1380`). Interface and method-resolution checks reject an incompatible alias, but validate the substituted class when it implements the requested Shareable interface (`choupi/src/jc_handlers/jc_class.cpp:678-717`).

If the provider returns a retained foreign Shareable reference, the owner needed to identify its actual heap is no longer available. A compact handle valid in the caller/owner heap can identify another live instance in the server heap. If that instance satisfies the invoked Shareable interface checks, subsequent calls can target an object the provider did not return.

This return shape is reachable through intended reference mechanics: cross-context arguments preserve explicit owners, reference-array load/store retains them, and `areturn` propagates the complete value into the root return (`choupi/src/jc_bytecodes/shareable_arguments.hpp:238-268`; `choupi/src/jc_bytecodes/bc_array_access.cpp:314-344,439-462`; `choupi/src/jc_bytecodes/bc_return.cpp:191-209`). Existing fixture code deliberately accepts and stores a foreign Shareable argument (`tests/fixtures/local/sio_cross_aid_fixture/service/ServiceApplet.java:1154-1161`; `tests/integration/sio_cross_aid_vpcd_test.py:2680-2698,3131-3149`), but stops short of returning it through acquisition.

#### Impact boundary

This is conditional wrong-object proxy registration and Shareable method dispatch, not an arbitrary field read/write primitive. Missing/incompatible handles should fail closed. Actual private-data disclosure/modification depends on the substituted method's behavior and was not dynamically demonstrated.

#### Defensive correction and regression

Consume the returned `Stack::ReferenceValue` and reject a non-current owner before server-heap resolution or proxy registration as the smallest fail-closed correction. Merely changing overloads is insufficient. Full delegated-SIO support would instead require resolving in the recorded owner context and preserving real target identity, including the special handling needed for server-local proxies.

Add a regression covering a retained foreign-owned Shareable return with a live interface-compatible colliding server handle. Assert rejection before registration/invocation, no target method or state change, and unchanged unrelated server state; retain a normal server-local acquisition/invocation control and a follow-up legitimate-sharing check. Existing reviewed tests do not cover this sequence.

### RTK3-C02 — Array receiver authorization and heap selection use different package identities

**Priority:** P0.  
**Source verdict:** Independently confirmed owner/heap disagreement; collision-dependent target substitution.  
**Primary mappings:** `SEC_INV_004/005`; `SPEC INV-19` and `SEC_INV_001/002` when composition exposes another context's data.

#### Source path

1. The executing package comes from the top method frame, while active applet identity is separately available (`choupi/src/context.cpp:624-640`). External/library method entry changes the frame package without rebasing applet ownership (`choupi/src/jc_handlers/jc_method.cpp:555-568`; `choupi/src/context.cpp:1621-1627`).
2. `pop_ReferenceFromPackage()` accepts an explicit owner equal to the supplied package (`choupi/src/stack.cpp:486-501`).
3. Array handlers supply the executing package to that authorization check but obtain the heap from the active applet context. Representative byte read/write paths are `choupi/src/jc_bytecodes/bc_array_access.cpp:504-523` and `:575-600`.
4. The same receiver pattern occurs in `arraylength`, `aaload`, `aastore`, `saload`, `iaload`, `sastore`, and `iastore` (`bc_array_access.cpp:251,324,452,652,717,791,868`).
5. Heap array/instance lookup resolves the compact handle in the supplied heap and does not repeat the owner authorization decision (`choupi/src/heap.cpp:2853-2923`).
6. Other persistence code correctly recognizes that a foreign reference must resolve through its retained owner heap (`choupi/src/jc_handlers/flashmemory.cpp:1746-1765`), confirming that owner and heap cannot be chosen independently.

When explicit owner equals the executing package but differs from the active applet package, the reference can pass the stack gate and then resolve in a different heap from the one that owns it. A type-compatible object at the same compact handle can become the actual target. Without that match, type/live/range checks may reject the operation.

The required explicit-owner state is reachable without first relying on C04: volatile reference arrays retain foreign owners (`choupi/src/jc_types/jc_array.cpp:1050-1081`), and `aaload` preserves an owner that is neither global nor the active applet package (`choupi/src/jc_bytecodes/bc_array_access.cpp:333-344`). Foreign-root unit source confirms that such explicit-owner entries are valid (`tests/unit/rmi_registry/rmi_registry_test.cpp:989-1012`), but does not execute the defective receiver combination.

#### Impact boundary

The directly established defect is incorrect target binding. A same-active-heap substitution is not automatically a cross-context disclosure. Cross-context impact requires a data flow such as the library-mediated SIO composition in C04 or another confused-deputy path. No compatible collision or subsequent disclosure was executed.

#### Coverage and correction

The existing unit source deliberately constructs equal compact handles in two contexts and checks package-qualified stack acceptance, but stops before an array-bytecode heap access (`tests/unit/rmi_registry/rmi_registry_test.cpp:923-943`). It therefore does not cover this consumer mismatch.

Make the reference's authorized owner and resolution heap a single decision. Either resolve an explicit executing-package owner in that owner's retained heap or prove that the reference is active-applet-current before using the active heap. Do not weaken the stack's package-qualified check in isolation. Add positive legitimate package-owned access and negative wrong-heap collision tests for every array receiver family, including unchanged-target assertions.

### RTK3-C03 — Static package-owner persistence can use the active heap and discard foreign provenance

**Priority:** P0 for review with C02/C04; narrower reachability than the historical ordinary-current-reference defect.  
**Source verdict:** Independently confirmed incomplete branch in owner/persistence routing; dynamic disclosure/modification unproven.  
**Primary mappings:** `SEC_INV_004/005/019`; `SPEC INV-19` and `SEC_INV_001/002` if the persisted result is consumed across contexts.

#### Source path

1. `bc_putstatic_a` supplies the active applet heap and preserves an explicit non-`0xff` value owner (`choupi/src/jc_bytecodes/bc_static.cpp:328-355`).
2. `Static_Handler::setPersistentRef()` treats both `0xff` and `reference_owner == package_id` as package-local (`choupi/src/jc_handlers/jc_static.cpp:377-380`).
3. That branch serializes with the supplied active heap and stamps the static cache with the static package ID. It does not first establish that active applet package equals `reference_owner`, and does not use the retained-owner routing present in the following branches (`jc_static.cpp:382-404`).
4. Ordinary serialization resolves arrays and instances in the supplied heap (`choupi/src/jc_handlers/flashmemory.cpp:2106-2108,2173-2174`).
5. Non-foreign persistent records default to static-package ownership on restoration (`choupi/src/jc_handlers/flashmemory.cpp:1662-1687`), and cached/persistent reads pass through `ownerSeenByReader()` (`choupi/src/jc_handlers/jc_static.cpp:292-334`). That mapping can present the result as current to whichever active context reads it; no later foreign-owner check restores the lost distinction.

The historical fix handles a creator owner different from the static package. This residual branch concerns the reverse edge: an explicit owner equal to the static/executing package while the active applet heap belongs to another package. A colliding handle can therefore select active-heap state rather than the explicitly owned target, after which the ordinary record/cache no longer retains the original foreign-reference distinction.

#### Impact boundary and correction

The branch and missing heap/owner agreement are source-visible. Actual cross-context disclosure or modification still requires reachable provenance, a compatible target, and a consuming data flow. It was not dynamically demonstrated.

Require active-package equality before treating the value as active-heap-local; otherwise resolve through the explicit owner's retained heap and persist owner-qualified identity. Add a reverse-owner static-store/read-back/reset test with collision, unrelated-object unchanged-state, and creator-deletion oracles. Preserve the existing creator-owned and same-package sibling regressions.

### RTK3-C04 — Library-mediated SIO calls stamp the executing package instead of the active applet

**Priority:** P0, including its composition with C02.  
**Source verdict:** Independently confirmed owner-attribution defect.  
**Primary mappings:** `SEC_INV_004`, FW-01/FW-04, SHR-03; `SPEC INV-19` and `SEC_INV_001/002/005` for the conditional wrong-object composition.

#### Source path

1. Both cross-context SIO argument-marshalling calls pass `context.getCurrentPackageID()` as the caller owner (`choupi/src/jc_bytecodes/bc_invoke.cpp:1415-1418,1423-1427`).
2. The descriptor and descriptor-free conversion helpers replace `kCurrentReferenceOwner` with that supplied package for a non-null, non-global reference (`choupi/src/jc_bytecodes/shareable_arguments.hpp:77-95,244-268`).
3. Current package is frame-based (`choupi/src/context.cpp:624-627`; `choupi/src/stack.cpp:1102-1105`), while the correct active-applet conversion for current references is already demonstrated by static stores (`choupi/src/jc_bytecodes/bc_static.cpp:342-355`).
4. The nested server interpreter preserves the stamped owner (`choupi/src/interpretor.cpp:394-403`), and object access uses the server active applet's heap (`choupi/src/context.cpp:1603-1608`).
5. Caller-owned return normalization also compares against current rather than active applet package (`choupi/src/jc_bytecodes/bc_invoke.cpp:1520-1537`), so it does not repair argument attribution.

An applet calling SIO through imported library code can therefore have its private argument stamped with the library package. The direct effect is commonly erroneous denial or incorrect opaque-reference propagation. If the receiving library frame accepts that owner and C02 resolves the compact handle in the server heap, a live type-compatible handle match can select an unintended server object. That is a confused-deputy condition, not a direct alias into the caller's heap.

#### Coverage and correction

Direct-client argument tests and helper unit tests do not exercise imported-library mediation where executing and active packages differ (`tests/fixtures/local/sio_cross_aid_fixture/client/ClientApplet.java:755-758`; `tests/integration/sio_cross_aid_vpcd_test.py:3030-3040`).

Use active applet package consistently for current argument ownership and caller-owned return normalization. Retain explicit non-current owners rather than rewriting them. Add library-mediated SIO argument/return tests with owner, target-identity, unchanged-state, normal-return, and exceptional-return oracles; include the C02 consumer path rather than testing marshalling helpers alone.

### RTK3-C05 — Promotion during a transaction suppresses restoration of a modified pre-existing array

**Priority:** P1; direct correctness/security-state atomicity issue.  
**Source verdict:** Independently confirmed source atomicity defect.  
**Primary mappings:** `SPEC INV-14`; TX-01/TX-03, with TX-04 for interruption. `SEC_INV_010` applies only when the power-interruption/security-critical-data scope is established. No direct `SEC_INV_001/002` claim.

#### Source path

1. The first atomic mutation of an ordinary non-transient RAM-backed array saves its prior contents and reference-owner metadata (`choupi/src/jc_types/jc_array.cpp:188-209`).
2. If that pre-existing array is promoted later in the transaction, `setPersistentTag()` marks it persistent (`jc_array.cpp:248-259`), and transaction-time promotion deliberately retains the RAM copy (`choupi/src/jc_handlers/flashmemory.cpp:1360-1373`).
3. Abort erases newly created persistent records and advances rollback generation (`flashmemory.cpp:412-437,954-965`).
4. `finish_applet_transaction()` invokes volatile undo callbacks (`flashmemory.cpp:159-170`), but the array callback returns without restoring when `array.isPersistent()` is now true (`jc_array.cpp:210-219`). The saved before-image is then discarded.
5. Aborted-allocation reference cleanup does not restore this object because it predates the transaction (`choupi/src/context.cpp:561-596`).
6. A later access finds the promoted persistent body missing while live RAM data remains, then serializes that still-modified RAM state (`jc_array.cpp:428-440,492-506`).

Recovery of an unchanged promoted array is intentional. The defect is that a modified pre-existing array can retain and later republish an aborted update, contrary to previous-or-new atomicity.

#### Coverage and correction

Existing case 133 covers modify/abort without promotion (`tests/fixtures/local/jcsystem_transaction_applet/JCTransactionProbe.java:2269-2275`). Ordinary-body recovery tests set contents before the transaction and leave them unchanged inside it (`tests/unit/persistent_transaction/persistent_transaction_test.cpp:2740-2783,2818-2867`), so they validate recovery but miss this ordering.

Do not skip RAM before-image restoration solely because promotion changed the current persistence flag. Coordinate RAM undo with persistent-record rollback while preserving Java Card nulling rules for objects newly created in the aborted transaction. Add focused modify → promote → abort coverage for primitive/reference arrays, including reset/restart and subsequent legitimate update controls, plus an interrupted-transaction variant before claiming `SEC_INV_010` closure.

## 7. Existing test and physical evidence

### 7.1 Regression-source coverage

The opt-in SIO review suite currently contains library-static foreign-read denial, handle-collision denial, reverse/write-direction denial, global `Object[]` ownership, cache coherence, reset persistence, and transaction/exception controls (`tests/integration/sio_cross_aid_vpcd_test.py:1295-1352`). The fixture oracles are implemented in `ClientApplet.java:379-464` and `ServiceApplet.java:736-818`.

The same-CAP suite covers sibling reads/writes in both directions, reset, foreign-package denial with unchanged state, and failed-install rollback (`tests/integration/same_cap_library_static_vpcd_test.py:39-52`). Nontransactional markers establish that the failed install reached the intended static write before rollback.

These are meaningful controls. They do not cover C01's foreign Shareable return, C02's post-stack array heap resolution, C03's reverse-owner branch, C04's imported-library SIO mediation, or C05's modified-pre-existing-array promotion sequence.

### 7.2 Recorded VPCD results

Progress records repeatedly report `test-sio-cross-aid-vpcd` 35/35, 11/11, and 1/1, `test-same-cap-library-static-vpcd` 10/10, and related focused regressions after nested persistence and legacy foreign-owner changes (`progress.md:49022-49030,49052-49060`). Earlier sibling-frame work also records the SIO suites and physical no-regression runs (`progress.md:49012-49020`). These results were not rerun here and are supporting evidence, not current-candidate acceptance.

### 7.3 Exact normal-image physical evidence

The strongest inspected archived set shares one exact image:

- `artifacts/logs/cycle-choupi-20261213T220236Z.log:1-4,23-26,79`: clean `43256b97`, normal `max_crypto`, UF2 SHA-256 `f3b7066a9ecd96d2857e09bd5538a19d074d5a695b8e57b0b84ef73e1f356291`, chip `22A9DEAAA3D09795`, `CYCLE:PASS` and runtime passes.
- `artifacts/logs/same-cap-library-static-physical-20261213T220337Z.log:15,22-50`: the same UF2/chip; sibling sharing, foreign-package `7101` denial, unchanged state, reset persistence, failed-install absence and prior-value restoration; overall and cleanup PASS.
- `artifacts/logs/sio-cross-aid-physical-20261213T220309Z.log:3,17-45`: the same UF2/chip; private-array/native-`Util` denial, exception/context restoration, stale proxy after reset/delete/reinstall, fresh lookup, and cleanup PASS.

This is good scoped physical evidence for the historical A1 correction and adjacent SIO behavior. It predates the reviewed HEAD and its native `Util` changes. The physical SIO wrapper does not execute every hostile VPCD static review case, and none of the five new source findings is closed by these logs.

## 8. Prioritized defensive recommendations

1. **Unify reference identity and target resolution (P0).** For SIO acquisition, array access, static persistence, and argument/return conversion, carry owner-qualified reference values through the entire operation. Derive authorization and heap selection from the same explicit identity; never resolve a foreign compact handle in an unrelated active/server heap.
2. **Add focused failing regressions before fixes (P0).** Use existing `SEC_INV_001/002/004/005` and applicable FW/SHR IDs for owner/target issues, and `SPEC INV-14` plus TX-01/TX-03 for rollback. Include positive controls, wrong-object/non-vacuity controls, unchanged-state assertions, and follow-up legitimate use. Preserve all current regressions.
3. **Correct C05 without changing new-object abort semantics (P1).** Restore pre-existing RAM contents even after promotion, while references to objects created in an aborted transaction retain their specified nulling behavior. Measure required persistence telemetry during the eventual implementation under the project persistence directive.
4. **Reconcile evidence on one exact normal candidate (P0 acceptance).** After source corrections and host/unit/VPCD verification, run the focused cases and complete hostile multi-applet matrix on an identified empty-card normal `max_crypto` UF2. Record commit, UF2/fixture/client hashes, chip/reader, mode, results, and cleanup under `SPEC INV-24/27`.
5. **Obtain independent judgment without rewriting history (P0 governance).** Preserve the original failure and newer implementation evidence as separate records. The designated independent reviewer or user decides any status change. Do not infer either a present runtime breach solely from stale `fail` entries or formal closure solely from newer scoped passes.

## 9. Product and security invariant cross-check

| Requirement | Review result |
|---|---|
| `SPEC INV-02/03` | Reviewed native dispatch/receiver boundaries retain trusted-native restrictions; no new arbitrary-native-execution issue established |
| `SPEC INV-13` | C05 concerns an ordinary RAM-backed/promoted array, not proof that Java Card transient contents became persistent |
| `SPEC INV-14` | **Directly affected by C05**; modified pre-existing promoted array can survive abort with post-transaction RAM contents |
| `SPEC INV-15` | Reachability-safe deletion controls remain relevant; no new reclamation violation established in this focused review |
| `SPEC INV-18` | Incomplete full verification remains a declared gap; these findings arise in runtime identity/heap handling and are not cured by admission alone |
| `SPEC INV-19` | **C01-C04 prevent general closure**; actual unauthorized read/write impact remains conditional and dynamically unproven |
| `SPEC INV-21` | Keys remain ordinary persistent objects; exact receiver checks were observed, but complete key-isolation evidence was not reassessed |
| `SPEC INV-24/27` | No new acceptance evidence produced; archived exact-image results remain scoped to `43256b97` |
| `SEC_INV_001/002` | Formal **fail** remains; C01-C04 are relevant source risks, with conditional rather than demonstrated disclosure/modification |
| `SEC_INV_004` | Directly affected by discarded or incorrect owner attribution in C01/C04 and by provenance handling in C03 |
| `SEC_INV_005` | Directly relevant to wrong-object resolution in C01-C04; live/type checks do not establish intended identity |
| `SEC_INV_010` | C05 requires the interrupted security-critical-data variant before this mapping can be counted as direct evidence |
| `SEC_INV_012` | Reviewed normal/exception context-restoration controls remain; no new privilege-increase-on-return defect established |
| `SEC_INV_013` | No invariant-level key-isolation closure; reviewed native receiver checks are only supporting evidence |
| `SEC_INV_015` | Fail-closed behavior exists on many paths, but C01-C04 show why deny-by-default must include correct owner/heap binding |
| `SEC_INV_019/020` | Static/proxy lifecycle and recovery remain relevant; no independent status change or general recovery-privilege claim made |

## 10. Java Card compliance interpretation

- **Ownership:** current references must denote the active applet's object even when imported library bytecode executes. Using the executing package as owner in C04 is inconsistent with that distinction.
- **Reference validity:** type, liveness, bounds, and Shareable interface checks are necessary but insufficient if the compact handle is resolved in the wrong heap. C01-C03 concern intended object identity.
- **Authorized sharing:** SIO authorization applies to the object actually returned by the provider. Proxy registration must not silently substitute another server object. Unsupported foreign returns may fail closed, but must not be reinterpreted.
- **Static library state:** same-package sharing is allowed, while foreign-package access must preserve creator/owner provenance. The historical ordinary path now does so; C03 requires separate closure.
- **Transactions:** promotion is an implementation detail and must not change Java Card abort semantics. C05 is therefore a direct atomicity nonconformance candidate even without a hostile second applet.

These are focused source findings, not a complete Java Card 3.0.5 conformance assessment.

## 11. Coverage and limitations

- No dynamic result confirms or refutes the exact collision-dependent outcomes; all such impacts remain source-derived.
- The review did not exhaustively enumerate every native API implementation, cryptographic backend, logical transport path, or malformed-CAP admission case.
- No direct instance-field firewall defect was established, but direct physical `getfield`/`putfield` denial and unchanged-state coverage remain incomplete.
- The reviewed external-access positive cases for Cipher/Signature/KeyAgreement/checksum call algorithm getters rather than full processing paths (`ClientApplet.java:953-974`); caller-owned keys supplied to foreign engines fail closed (`ClientApplet.java:983-1003`). These limitations are not bypass evidence.
- Descriptor-free declared-type assurance and full bytecode verification remain separate declared gaps.
- Broad owner-ID/handle reuse, interrupted/mixed-owner reclamation, pre-fix image migration, and physical power-removal acceptance remain open and were not dynamically assessed.
- Concurrent commits incorporated the reviewed native `Util` changes; no exact `ba623957` UF2 was built or tested by this review.

**Final judgment:** RTK3-G01 is not closed. The original static-owner correction and archived physical passes materially improve assurance, but the newly identified owner/heap binding paths and the independent rollback defect require focused correction, regression, exact-image validation, and independent review before `SEC_INV_001/002` or the broader hostile co-resident-applet claim can be promoted.
