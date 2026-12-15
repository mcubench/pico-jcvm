# Defensive JCVM Applet-Isolation Architecture and Assurance Review

**Review ID:** RT-KIMIK3-20261213  
**Review date:** 2026-12-13 to 2026-12-14  
**Review type:** Static, documentation-oriented defensive architecture and assurance review  
**Final observed repository baseline:** `147cd912f21e03e100854efa339a2ceefef5c5a5` (`main`), with pre-existing and concurrent working-tree changes  
**Primary question:** Does the documented JCVM architecture consistently protect a genuine applet's data from a successfully installed and executable, mutually untrusted co-resident applet?

## 1. Executive summary

The repository documents a coherent intended isolation model. Uploaded CAPs remain untrusted after authenticated installation; Java Card package contexts are the principal firewall boundary; references carry owner provenance separately from object handles; native dispatch is restricted to trusted ROM-mask code; and cross-context sharing is intended to use only specification-defined mechanisms, principally Shareable Interface Objects (SIOs), together with narrowly scoped JCRE/global-object and native `externalAccess` rules (`SPEC.md:127-144`; `docs/CAP_EXECUTION_TRUST_MODEL.md:3-13`; `docs/security/Java_Card_VM_Security_Requirements_v3.md:199-257`).

The reviewed documentation and existing evidence **do not establish end-to-end confidentiality and integrity for the complete stated threat model**:

- `SPEC INV-19` expressly records that general firewall and multi-applet context semantics are incomplete and requires hostile multi-applet acceptance tests (`SPEC.md:139-144`).
- The assurance ledger records `SEC_INV_001` and `SEC_INV_002` as **fail**, `SEC_INV_013` as **not assessed**, and `SEC_INV_024` as **fail**. These are recorded evidence judgments, not new dynamic findings from this review (`security/requirements.yaml:5-59,222-240,449-464`; `security/DASHBOARD.md:46-54`).
- Current source contains substantial path-specific controls, and scoped VPCD and physical records include foreign-access denial, context restoration, stale-proxy rejection, and owner-preserving references. Newer implementation evidence and older unresolved judgments must not be silently conflated; independent review remains separate under the project evidence rules (`RELEASE_NOTES_v0.4.md:13-24`).
- No maintained campaign was identified that executes the complete genuine-applet/untrusted-applet/cooperating-provider matrix, with complete non-disclosure and unchanged-victim-state oracles, on one identified empty-card normal physical image. The intended model is documented at `docs/security/Java_Card_VM_Security_Requirements_v3.md:259-275` and `docs/security/pico-jcvm_Security_Validation_Plan.md:100-116`.
- The draft v0.4 notes explicitly say **“Do not load untrusted code”** and leave independent `SEC_INV_001/002/005` judgment TBD. The current draft therefore does not claim the deployment assurance requested by this review (`RELEASE_NOTES_v0.4.md:18-24`).

This review confirms the already documented `INV-18` and `INV-19` assurance gaps. It does not treat missing evidence as proof of a vulnerability, and it does not add an exploitability or attack-path finding. Conversely, scoped source checks and recorded test passes are not treated as proof of complete isolation.

### Overall assurance result

| Result | Count | Interpretation |
|---|---:|---|
| Supported | 0 | No requested invariant has complete, current, independently judged evidence for the full stated scope. |
| Partially supported | 7 | Documented controls and scoped evidence exist, but material semantic, lifecycle, native-path, or acceptance gaps remain. |
| Insufficient evidence | 2 | Key-material-specific assurance and the complete successfully-installed-untrusted-applet claim lack an adequate direct evidence chain. |
| Not applicable | 0 | All nine requested invariants are relevant to this threat model. |

The highest-priority defensive actions are to reconcile the formal cross-context read/write judgments on one exact normal image, complete the full hostile multi-applet physical acceptance campaign, and publish an operation-by-entry-point deny-by-default policy and evidence matrix.

## 2. Scope and threat model

### 2.1 Review scope

This review covers logical applet isolation after successful installation and admission, including:

- instance and static fields;
- primitive and reference arrays;
- persistent and transient objects;
- cryptographic key objects and key material;
- configuration, personalization, PINs, and security-sensitive application state;
- object references, owner provenance, liveness, and native API argument conversion;
- SIO and explicitly authorized native sharing;
- installation, selection, deselection, reset, recovery, deletion, and reinstall;
- documented requirements, source-level controls, test-source coverage, recorded evidence, and independent-review status.

The assessment is static. No builds, tests, fuzzers, simulators, hardware commands, or PC/SC operations were run. No CAP or applet was created or modified. No exploitability, bypass, reproducer, or attack-path analysis was performed.

### 2.2 Threat-model assumptions

The genuine and untrusted applets are both installed and executable. Installation authentication authorizes card management; it does not make uploaded bytecode trustworthy and does not replace runtime authorization. This matches `SPEC INV-18` and the documented authorized-malicious-installer and co-resident-applet attackers (`docs/CAP_EXECUTION_TRUST_MODEL.md:3-6`; `docs/security/Java_Card_VM_Security_Requirements_v3.md:111-134`).

**Distinct package contexts are a necessary deployment precondition.** Java Card firewall ownership is context-granular, and the requirements state that mutually untrusted tenants must use distinct contexts (`docs/security/Java_Card_VM_Security_Requirements_v3.md:199-220`). Applets in one package share a Java Card context; same-package sibling tests are useful for identity, bookkeeping, and lifecycle behavior but do not establish a firewall boundary between mutually untrusted packages. Per-applet instance identity or state must not be confused with a per-instance Java Card firewall.

The JCRE, ROM-mask packages, native Java Card API implementations, object manager, context manager, and cryptographic backends are trusted platform components. Their checks are assessed as part of the trusted computing base; they are not assumed infallible. Physical flash modification, BOOTSEL/SWD/secure-boot/OTP lockdown, invasive fault attacks, and side channels are outside this review. Logical transport behavior is considered only where it affects applet selection or context authorization. The project's educational, non-production warning remains applicable (`README.md:3-15`).

### 2.3 Evidence terminology

| Evidence class | Meaning in this report |
|---|---|
| Documented guarantee | A normative requirement in `SPEC.md`, `SEC_SPEC.md`, or the security requirements document. It states intended behavior, not achieved behavior. |
| Documented design / implementation assumption | An architecture or trust-model statement describing how the implementation is intended to work. |
| Source-inspection evidence | A check observed in current source. It establishes presence on that path, not dynamic correctness on every path. |
| Test-source evidence | A test or assertion exists. It is not, by itself, evidence that the test passed. |
| Recorded result | A YAML, progress, review, or log claim attributed to a particular run and revision. It was not rerun here. |
| Independent judgment | A verdict explicitly attributed to a designated independent reviewer. Implementation evidence and reviewer judgment remain separate. |
| Acceptance evidence | Normal-build, exact-image physical evidence satisfying `SPEC INV-24/27`; host and emulator results are supporting evidence only. |

The validation plan is a proposed workflow based on the README rather than an inspected-source assessment (`docs/security/pico-jcvm_Security_Validation_Plan.md:1-14`). The generic acceptance catalogue in the requirements baseline is likewise not a current execution dashboard; later YAML entries must be evaluated in their own recorded scope.

The assurance statuses below evaluate the **complete requested guarantee**, not the amount of useful implementation work completed. Existing review reports were used as secondary indexes, not as independent dynamic evidence.

## 3. Protected assets and trust boundaries

### 3.1 Asset and expected-policy matrix

| Asset | Expected ownership/lifetime rule | Required confidentiality and integrity guarantee |
|---|---|---|
| Instance fields and applet objects | Owned by the creating package context; persistent unless transient by API contract. Per-instance state may exist within that package context. | Another context must not read or modify fields except through an explicitly permitted sharing mechanism. |
| Static fields and static reference arrays | Package-associated state, not a separate per-applet-instance firewall domain. | Foreign-package code must not use library/static linkage to launder ownership or obtain unauthorized object access. |
| Primitive arrays | Owner-qualified persistent or transient arrays with checked type, bounds, and lifetime. | Every bytecode and native bulk operation must authorize the actual source and destination arrays. |
| Reference arrays | The array has an owner; each contained reference also needs valid target identity, type, owner, and liveness. | Access to the array must not implicitly authorize access to referenced objects; persistence and GC must preserve foreign roots safely. |
| Persistent objects and configuration | Survive restart with owner and type metadata intact; updates follow transaction/atomicity rules. | Recovery must not change ownership, revive stale authority, or expose an unauthorized intermediate state. |
| `CLEAR_ON_RESET` transient objects | RAM-only contents; cleared on reset, not made persistent. | Foreign contexts must not read/write contents; reuse after clearing must not expose prior secrets. |
| `CLEAR_ON_DESELECT` transient objects | RAM-only contents with selection-sensitive accessibility and clearing. | Access is limited to the specification-permitted selected/installing context and is denied after the relevant lifecycle event. |
| Cryptographic keys and material | Key objects follow object ownership and their declared API/external-access policy; current product storage is the normal persistent object store (`SPEC INV-21`). | Raw material and private operations must be available only through authorized interfaces; generic algorithm tests do not establish cross-context key isolation. |
| PINs, validated state, and application security state | Object-associated persistent counters and defined RAM/session state. | Another applet must not read/alter state or retain privileges across an event meant to clear them. |
| SIO proxies and foreign references | Explicitly acquired, owner-qualified capabilities with constrained operations and lifecycle. | Possession must not permit implementation-field access, arbitrary method invocation, stale-owner redirection, or privilege escalation. |
| APDU/JCRE entry-point/global objects | Specification-defined exceptions with restricted storability and lifetime, not general private-object sharing. | Their special rules must not become a generic cross-context copy or persistence channel. |
| Owner/context/registry/GC metadata | Trusted VM metadata, outside applet-writable object state. | Applet execution must not forge, delete, or repurpose this metadata; recovery must preserve its consistency. |

The broader asset inventory is in `docs/security/Java_Card_VM_Security_Requirements_v3.md:75-109`. Atomicity and authorization are separate properties: a transactionally correct unauthorized write remains unauthorized. Likewise, plaintext persistent storage and physical flash remanence are documented residual-risk topics; they are not silently reclassified as logical cross-applet access in this review (`docs/security/security-policy-notes.md:21-30`).

### 3.2 Trust boundaries

1. **Host/GlobalPlatform to installed package:** authenticated LOAD/INSTALL authorizes management, not safety or cross-context privilege.
2. **Uploaded bytecode to trusted VM/native code:** uploaded packages cannot directly enter native dispatch; public API linkage and runtime checks mediate this boundary (`docs/CAP_EXECUTION_TRUST_MODEL.md:8-13,158-165`).
3. **One package context to another:** owner-qualified references and per-operation checks mediate private access; SIO and specification-defined exceptions mediate sharing.
4. **Applet-visible objects to VM metadata:** handles, owner tags, registry entries, persistent tags, and GC roots must remain trusted and internally consistent.
5. **RAM to persistent storage/recovery:** persistent objects survive with provenance; transient contents do not become persistent; recovery cannot add privilege.
6. **Trusted native APIs to applet arguments:** every receiver and object argument needs owner-, type-, bounds-, lifetime-, and external-access-aware handling. Native implementation does not itself confer authority.

## 4. Applet isolation architecture

### 4.1 Intended firewall and context model

The normative model is a deny-by-default, context-based Java Card firewall. `FW-01…14` require unambiguous ownership, private field/array protection, persistent and transient coverage, trusted provenance, live references, safe allocation/reuse, and independent native API enforcement. `FW-15…25` cover authorized context switches and restoration, while `FW-29` requires trusted caller identity. `SHR-01…12` constrain explicit sharing and lifecycle revocation (`docs/security/Java_Card_VM_Security_Requirements_v3.md:199-257`).

A private object reference is therefore not an authorization capability by itself. An access needs the correct reference kind, live object, compatible type, valid bounds, permitted lifetime, and context authorization. A Shareable reference permits only its specified sharing behavior; it does not permit implementation-field access.

Package `Context` and per-applet `AppletInstanceState` are distinct implementation concepts. Activating an applet selects its instance state and an owner-specific heap facade over package storage; the executing package and active applet identity are separately tracked (`choupi/src/context.hpp:47-91`; `choupi/src/context.cpp:420-444,618-635`). This bookkeeping does not change the Java Card rule that mutually untrusted tenants require distinct package contexts.

### 4.2 Current source-level control coverage

The following are **source-inspection observations**, not new dynamic assurance:

- A `jref_t` is a compact handle rather than a self-authorizing owner capability (`choupi/src/jc_types/jref_t.hpp:36-103`). Stack/local reference metadata carries provenance separately (`choupi/src/stack.hpp:58-99`). Ordinary reference pops reject wrong kinds and owners; package-aware access is a separate explicit operation, and provenance-preserving stores use distinct paths (`choupi/src/stack.cpp:460-507`). Reference equality includes normalized owner and handle (`choupi/src/stack.cpp:509-535`).
- Heap lookup validates null/kind/live handles but is not itself a universal caller-versus-owner authorization decision (`choupi/src/heap.cpp:2853-2923`). Authorization must therefore be established across each complete caller path.
- Instance-field handlers reject proxy field access, validate receiver/field relationships, restrict ROM-declared fields, and propagate reference ownership (`choupi/src/jc_bytecodes/bc_object_field.cpp:43-201,305-352,635-654`). Reference-field stores validate foreign owners and persist owner-qualified identity (`choupi/src/jc_types/jc_instance.cpp:800-985`).
- Static reference reads propagate stored owner provenance, while writes preserve creator ownership rather than assigning the executing library as owner (`choupi/src/jc_bytecodes/bc_static.cpp:108-129,328-355`). Static storage validates slot layout and performs declared-type checks when Descriptor information is available (`choupi/src/jc_handlers/jc_static.cpp:40-68,292-405`).
- Array bytecodes use package-aware reference access, active-heap resolution, bounds/type checks, and deselect-lifetime checks (`choupi/src/jc_bytecodes/bc_array_access.cpp:243-345,439-463,504-525`). Reference-array reads/writes preserve owner information and constrain foreign references (`choupi/src/jc_types/jc_array.cpp:711-743,1030-1249`).
- Foreign native receivers must resolve in their retained owner context, be native ROM instances, and pass `hasExternalAccess()` (`choupi/src/jc_bytecodes/external_native_receiver.hpp:18-35`). Uploaded direct native dispatch and unknown native indices are rejected (`choupi/src/jc_bytecodes/bc_others.cpp:89-158`).
- SIO dispatch validates proxy metadata, Shareable interface resolution, server context/object, argument count, argument provenance, and return kinds; server objects are retained and represented by client-side proxies rather than exposed as ordinary server handles (`choupi/src/jc_bytecodes/bc_invoke.cpp:335-405,1228-1603`; `choupi/src/main.cpp:2380-2528`). Exception paths copy permitted scalar/class information while rejecting private server object-graph references (`choupi/src/jc_bytecodes/bc_invoke.cpp:161-199,1462-1491`).

These are substantial controls, but the trust model expressly says that complete heap-path coverage and complete bytecode type verification are not claimed (`docs/CAP_EXECUTION_TRUST_MODEL.md:69-86,158-165`). Descriptor-free declared-type assurance remains limited (`docs/CAP_EXECUTION_TRUST_MODEL.md:110-122`). The correct conclusion is **scoped enforcement with incomplete whole-system assurance**, not absence of a firewall and not proven complete enforcement.

### 4.3 Object ownership, explicit sharing, and privilege boundaries

Ordinary reference consumption accepts current/global owners and rejects other owners; explicitly package-aware operations accept only the matching package (`choupi/src/stack.cpp:460-507`). Reference-array and instance-field stores retain target provenance and register foreign edges where persistence requires it. These controls support the policy that access to a containing object does not automatically authorize every referenced object.

SIO acquisition is provider-authorized; the server must receive trustworthy caller identity, and invocation must be limited to the Shareable interface. Normal and exceptional returns must restore the previous context. Native objects created with `externalAccess=false` must not become foreign-accessible merely because a native implementation can resolve their handles. `externalAccess=true` is an explicit exception that still requires an authorized acquisition path and operation-specific checks.

Recorded scoped evidence includes normal/exception context restoration (`FW-16/17`) and Shareable authorization (`AT-10`) with VPCD and physical references (`security/requirements.yaml:666-699,7786-7798`). Current physical probe source includes positive SIO, denied lookup, private-array/native-`Util` denial, opaque references, exception unwind, stale proxies, deletion, and same-AID reinstall (`tests/hardware/sio_cross_aid_physical_probe/SioCrossAidPhysicalProbe.java:56-103,141-247`).

Known limitations remain. Re-entrant callbacks are refused, and some non-null object arguments to direct `externalAccess` natives fail closed pending owner-aware marshalling (`RELEASE_NOTES_v0.4.md:20-24`). Fail-closed functional restrictions are preferable to unauthorized behavior, but they are not evidence of complete Java Card sharing semantics.

`SPEC INV-19` uses an SIO-only shorthand for the product boundary. The detailed `SHR` requirements and Java Card model also require explicit treatment of JCRE entry-point objects, global arrays, and authorized native external access. Those exceptions must remain narrow and documented; they must not become implicit general sharing.

### 4.4 Execution privilege and native responsibilities

Uploaded packages are interpreted untrusted input, while ROM-mask packages and native API implementations are trusted (`SPEC INV-02/03/18`). Dynamic package IDs cannot execute `impdep1`/`impdep2`, and unknown native indexes are rejected. This prevents direct use of the reserved native-entry mechanism by uploaded bytecode; it does not eliminate the need to validate every applet-controlled argument that reaches a public native API.

All software controls execute in one privileged native address space. The containment documentation records no independent MPU, XN, or privilege separation between the VM, card manager, and native implementations (`docs/security/containment.md:18-40`). This is a defense-in-depth limitation, not by itself a logical firewall bypass. It means claims under `SEC_INV_014/023` must remain scoped.

### 4.5 Lifecycle, persistence, transient data, and keys

The documented lifecycle model retains contexts across deselection, clears selection/shareable session state on reset, clears both transient classes on reset, handles `CLEAR_ON_DESELECT` on deselection, and invalidates package-associated foreign references/proxies on deletion (`docs/CAP_EXECUTION_TRUST_MODEL.md:175-190`). Persistent foreign references require coordinated root enumeration across owners. The normative requirements are more precise: `CLEAR_ON_DESELECT` clearing depends on whether another instance of the same context remains active, and applet deselection does not automatically clear PIN validated flags (`docs/security/Java_Card_VM_Security_Requirements_v3.md:623-637`). Tests and documentation must use those context/event rules rather than a simplistic “every deselect clears every session secret” rule.

Current source shows reset aborting an open applet transaction and clearing selection, SIO state, both transient classes, and native-session fields (`choupi/src/main.cpp:2163-2198`); deselect clearing `CLEAR_ON_DESELECT` state (`choupi/src/main.cpp:2617-2644`); and transient-deselect access limited to selected/installing contexts (`choupi/src/deselect_transient_access.hpp:9-46`). Coordinated reclamation refuses operation when contexts or tracing are ambiguous, and deletion refuses live reachable proxies/dependencies (`choupi/src/context.cpp:170-245,1485-1583`; `choupi/src/heap.cpp:2800-2845`; `src/cap_load.cpp:1664-1854`).

The persistence contract distinguishes atomic single-element updates, atomic `Util` blocks, transactions, explicitly non-atomic operations, transient writes, and independently durable OwnerPIN retry updates (`docs/FILESYSTEM_ABI.md:128-159`). These rules protect authorized old/new state; they do not establish that a cross-context operation was authorized.

Keys currently reside in the normal persistent object store; dedicated protected key memory is a future goal, not a current guarantee (`SPEC INV-21`). Current native key objects use ordinary persistent or transient arrays according to their clear-event policy (`choupi/src/native_key.cpp:77-102,284-370`). This storage choice is not itself an `INV-19` violation. Generic known-answer tests and key-clearing tests do not replace a key-specific cross-context authorization and lifecycle evidence chain; `SEC_INV_013` remains not assessed (`security/requirements.yaml:222-231`).

Physical probe source covers portions of stale-proxy, deletion/reinstall, transaction, transient, and foreign-root behavior. Host tests add coordinated-GC and persistent foreign-reference cases. However, mixed-owner reclamation, interrupted recovery, broader owner-ID/handle reuse, actual power-removal acceptance, and complete transient-reuse assurance remain open (`docs/supported-profile.md:139-146,182-184`; `TODO.md:213-239,452-465`).

### 4.6 Existing recorded assurance evidence

The following recorded results were inspected statically, not rerun. They are meaningful development evidence but do not form one release-acceptance package.

| Area | Recorded result | Evidence boundary |
|---|---|---|
| Cross-AID SIO and firewall | `artifacts/logs/sio-cross-aid-physical-20261214T013628Z.log:2,10-44` identifies a normal `max_crypto` image and records passes for private-array/native-`Util` denial, global-object restrictions, foreign retention/GC, stale proxies, exception unwind, context restoration, DELETE/reinstall, and cleanup. | Exact-image physical development evidence for the enumerated checks, not the complete hostile matrix. |
| Nested three-package SIO | `artifacts/logs/sio-nested-physical-20261213T220823Z.log:2,7-44,45-133` records 37 initial vectors plus 60 restart-stage vectors, persistent root/commit/abort cases, six firmware restarts, and cleanup. | Different source/UF2 from the default SIO run; five restart scenarios and selected root kinds, not exhaustive graph or actual power-loss coverage (`progress.md:49082-49090`). |
| Same-CAP package behavior | `artifacts/logs/same-cap-library-static-physical-20261213T220337Z.log:15,25-51` records normal-image library-static, foreign-package denial/no-state-change, failed-INSTALL rollback, and cleanup passes. | Same-package sibling sharing is not itself a mutually-untrusted package boundary; sibling-specific active-instance vectors remain VPCD-only (`progress.md:49012-49020`). |
| Transient lifecycle | `artifacts/logs/same-cap-transient-physical-20261210T122841Z.log:10-15` records deselect/reset clearing and cleanup; physical test source also defines selected-context key/engine checks (`tests/hardware/JCSystemTransactionPhysicalProbe.java:212-219`). | Test-source definitions are not outcomes. Supported deactivation events and actual supply loss remain open (`TODO.md:64-75,1038`). |
| Cold foreign roots and GC | `artifacts/logs/sio-cross-aid-physical-20261213T220323Z.log:3-20` records a normal-image firmware restart, cold foreign-root access with/without GC, and cleanup. | Firmware restart is not actual power removal; complete root kinds/graphs and independent `SEC_INV_005` review remain open. |
| External native access and key type confusion | `artifacts/logs/sio-cross-aid-physical-20261213T203153Z.log:2,8-30` records 16 direct private-denial/`externalAccess=true` vectors and owner restoration. `artifacts/logs/key-confusion-physical-20261210T122812Z.log:1-2` records 12 wrong-object cases and three genuine-key controls. | The external-access vectors include algorithm-query scope and do not close all key-component/object-argument operations. The short key-confusion log lacks UF2/mode identity, so it is not exact-image release evidence (`TODO.md:406-460`; `progress.md:41587-41599`). |
| Focused library-static oracles | `artifacts/logs/a1-library-static-vpcd-20261213T220044Z.log:1-18,44-56` records disclosure/private-write/distinct-victim-write oracles and controls. | VPCD evidence from a dirty worktree, not physical acceptance. The separate RTK-03 array-component scenario still lacks hardware evidence (`docs/security/check-inventory.md:217`). |

`docs/security/release-evidence.md:3-31` explicitly distinguishes development-image regressions from release evidence and records that no current release candidate is designated. Physical results above span commits, UF2s, and tokens; they cannot be merged into acceptance of one image. VPCD remains emulator evidence even with a normal profile, and diagnostic/test-hooks results are supporting evidence only (`tests/README.md:51-80,112-129`).

## 5. Security invariant assessment matrix

**Status definitions:** **Supported** means direct controls and adequate current evidence cover the full stated scope; **Partially supported** means meaningful controls/evidence exist but material gaps remain; **Insufficient evidence** means the available evidence does not directly establish the requested guarantee; **Not applicable** requires an explicit scope justification.

| ID | Expected security guarantee and applicable requirement | Documented controls and available evidence | Assurance status | Defensive improvement |
|---|---|---|---|---|
| UI-01 — no unauthorized read | Another context cannot read private fields, arrays, objects, keys, or state without specification-defined authorization. `SPEC INV-19`; `SEC_INV_001`; `FW-02/04`; `SHR-01`; `AT-07`; JCRE firewall/object-sharing rules. | Owner-qualified stack/field/array paths and physical private-array/native-`Util` denial exist. The ledger retains a historical library-static ownership failure for `SEC_INV_001`, while newer controls await formal reconciliation; `AT-07` is not assessed (`security/requirements.yaml:5-30,7753-7768`). | **Partially supported** | Rerun the original oracle and all asset/read paths on one normal candidate with non-disclosure and unchanged-victim-data oracles; obtain independent judgment. |
| UI-02 — no unauthorized modification | Another context cannot modify private data without authorization; denied attempts leave victim state unchanged. `SPEC INV-19`; `SEC_INV_002`; `FW-03/04`; `SHR-01`; `AT-08`. | Field/array store checks, transaction oracles, and scoped VPCD/physical denials exist. `SEC_INV_002` remains fail; the historical write direction was not independently exercised, and `FW-03` records no identified direct cross-context `putfield` negative test (`security/requirements.yaml:32-59,499-512`). | **Partially supported** | Require direct and indirect write-denial coverage for every object category, with pre/post state equality and follow-up legitimate-use checks. |
| UI-03 — reference possession is not authorization | A reference must also be genuine, typed, live, in bounds, lifetime-valid, and context-authorized. `SEC_INV_004/005/008`; `FW-05…08/11/12/14`; `SHR-03/05`. | Typed reference pops, owner/handle equality, live-heap checks, proxy restrictions, and stale-proxy tests exist. `SEC_INV_004/005` are partial; reference-generation and broad owner-reuse assurance remain open (`security/requirements.yaml:74-116,563-578,640-653`). | **Partially supported** | Complete generation/reuse/lifecycle analysis and establish that every consumer applies authorization rather than relying on heap lookup or reference possession alone. |
| UI-04 — ownership and permissions remain consistent over lifecycle | Install, calls, rollback, reset, recovery, deletion, GC, and reinstall preserve owner identity and permissions. `SPEC INV-13/14/15`; `SEC_INV_010/012/016/019/020/024`; `FW-01/09/12/14/22`; `SHR-09/12`. | Persistent owner tags, foreign roots, retained contexts, stale-proxy rejection, and scoped physical lifecycle tests exist. Owner-reuse, mixed-owner/interrupted GC, physical tears, and current independent review remain incomplete. | **Partially supported** | Build a lifecycle/state matrix covering cold restore, rollback, package/AID/handle reuse, foreign roots, deletion/reinstall, and actual power removal. |
| UI-05 — key material follows its declared security policy | Private/secret key bytes and sensitive key operations are available only to authorized owners/interfaces across use, persistence, reset, and deletion. `SEC_INV_013`; `SPEC INV-21`; `FW-09/10`; applicable JCAPI key/external-access contracts. | Keys use the normal object store; native exact-class/deselect checks, scoped `externalAccess` controls, 16 recorded physical external-access vectors, key-confusion cases, and `CRY-07/09` records exist. `SEC_INV_013` itself has no recorded assessment or evidence (`security/requirements.yaml:222-231,4590-4747`). Key-component, object-argument, lifecycle, and exact-image coverage remains incomplete. | **Insufficient evidence** | Publish and assess a key-type/operation/lifecycle matrix covering import/export, private operations, external access, reset/deselect, deletion, recovery, and memory reuse. |
| UI-06 — authorized sharing is limited to permitted operations | Provider-authorized SIO/native sharing exposes only permitted methods and arguments, with trusted caller identity, restoration, and revocation. `SHR-01…12`; `FW-15…20/23/24/29`; `AT-10`; `SPEC INV-19`. | SIO proxy validation, argument conversion, return wrapping, and scoped physical tests exist; `FW-16/17` and `AT-10` record passes. `SHR-01` remains fail, `SHR-11` and `FW-18/24` are not assessed, and documented functional limitations remain. | **Partially supported** | Define an operation allowlist and argument-provenance policy; close nested/reentrant, confused-deputy, caller-identity, exception, and revocation evidence. |
| UI-07 — least privilege for security-sensitive operations | Uploaded code receives only public API and explicitly shared capabilities; native/JCRE privilege is never inherited accidentally. `SPEC INV-02/03/18`; `SEC_INV_003/006/012/014/018`; `FW-15/20/23`. | ROM/native trust separation, import restrictions, uploaded-native-opcode denial, and external-native receiver checks exist. Full on-card type verification is absent, native audit is sampled, and all software controls share one privileged native address space. | **Partially supported** | Minimize and inventory native capabilities, audit generated conversions and context transitions, and keep containment claims scoped until independent enforcement exists. |
| UI-08 — deny by default | Every access is denied unless all required conditions affirmatively hold; malformed/unknown state and failures cannot become permission. `SEC_INV_015/023`; `FW/SHR/API` deny rules. | Path-specific denial exists for wrong owners, stale proxies, unknown native indices, invalid provenance, unstorable globals, and unsupported external access. No complete operation-by-entry-point matrix establishes universal default deny. | **Partially supported** | Make the access equation explicit for every bytecode/native operation and context state; require a negative test and failure result for every non-allowed row. |
| UI-09 — guarantees hold for successfully installed, executable untrusted applets | Admission does not make code trusted; runtime isolation remains effective for hostile but executable code. `SPEC INV-18/19`; `SEC_INV_018/019`; attackers T-04/T-05; `AT-07…10`. | Structural/linkage/runtime checks and scoped multi-applet tests exist. Full type/linkage verification and general firewall semantics remain open; no complete hostile physical acceptance campaign was found. Draft release guidance says not to load untrusted code. | **Insufficient evidence** | Treat this as an open product goal: complete the admission/runtime-check mapping and full physical hostile campaign before claiming the threat model is supported. |

No status above is a vulnerability verdict. In particular, **Insufficient evidence** identifies the absence of an adequate assurance chain, not a demonstrated key leak or runtime bypass.

## 6. Java Card specification compliance assessment

### 6.1 Baseline and normative mapping

The product baseline is Java Card Classic 3.0.5 with a declared 3.2 preview subset; full conformance is explicitly not claimed (`SPEC.md:50-66`; `docs/supported-profile.md:3-19`). The security requirements v3 instead declares Java Card Classic 3.2/Open Configuration as its reference baseline, uses JCRE 3.1 section numbering pending confirmation against 3.2, and leaves some JCVM/GP mappings TBC (`docs/security/Java_Card_VM_Security_Requirements_v3.md:1-5,54-71`). Those requirements are a hostile-multi-tenant security target, not an audit result.

Consequently, the v3 `FW` and `SHR` mappings are useful security guidance but are **not yet a verified clause-by-clause Java Card 3.0.5 compliance crosswalk**.

| Area | Intended Java Card alignment | Current assessment |
|---|---|---|
| Package contexts and ownership | One context per package/CAP; mutually untrusted tenants in distinct contexts; JCRE context privileged only for trusted platform duties. | Architecturally aligned in the requirements. “Per-instance ownership” wording in `docs/CAP_EXECUTION_TRUST_MODEL.md:183-186` is ambiguous and should become per-instance identity/state where package ownership is meant. |
| Private instance/static fields and arrays | Firewall checks at each object access, including native bulk operations and reference-containing objects. | Scoped implementation and tests exist; general `INV-19` semantics and direct/physical coverage remain incomplete. |
| SIO and other specification-defined sharing | Provider authorization, Shareable-only operations, trustworthy caller identity, context restoration, and restricted JCRE/global objects. | Partial. Targeted physical controls exist; nested/reentrant, confused-deputy, same-package identity, and full revocation semantics are not closed. |
| Persistent and transient objects | Persistent ownership survives restart; transient contents never persist; `CLEAR_ON_DESELECT` has selection-sensitive access and clearing. | Partial. `FW-25` records a pass with some final VPCD-only scope; broader event and power-loss evidence remains open (`security/requirements.yaml:856-879`). |
| Transactions and recovery | Atomicity preserves authorized old/new state, not mixed or privilege-changing recovery. | Supporting host/fault-injection evidence exists; actual power removal and mixed-owner recovery acceptance remain open. Atomicity evidence does not prove authorization. |
| Deletion and object reclamation | Deleted/unreachable objects cannot leave usable stale authority or former private data; foreign roots remain safe. | Partial. Scoped stale-proxy and foreign-root evidence exists; general owner reuse, interrupted reclamation, and residual-data policy remain open. |
| CAP/bytecode admission | Installed code obeys type, linkage, access-kind, control-flow, and runtime reference rules. | Full on-card verification is an explicit `INV-18` goal, not present fact. Runtime checks remain necessary even after admission. |
| Logical channels and later-version features | Logical channels excluded by `SPEC INV-09`; array views/static resources have recorded conditional applicability decisions. | Not evidence of a firewall failure. Their exclusions must remain explicit in the supported profile and acceptance scope. |
| GlobalPlatform provisioning | SCP03 authenticates management operations; factory key policy is separately governed by `SPEC INV-12` and `SEC_SPEC GP-01`. | The default educational provisioning credential is not a runtime firewall control and is not evidence for or against post-admission applet isolation. |
| Full Java Card conformance | Complete API/runtime/specification behavior. | Not claimed and not assessed by this review. |

### 6.2 Specification-oriented conclusions

1. The intended package-context model is consistent with Java Card's firewall approach; mutually untrusted applets must not be placed in one package context.
2. `SPEC INV-19`'s SIO shorthand should be read with the detailed `SHR` rules so that JCRE entry points, global arrays, and authorized native external access have explicit, narrowly scoped treatment rather than implicit exceptions.
3. The project must not equate Java Card bytecode format compliance with defense against malicious bytecode. The requirements correctly classify stronger hostile-bytecode validation as product hardening (`docs/security/Java_Card_VM_Security_Requirements_v3.md:65-71`). Conversely, absence of a full on-card type verifier is not automatically non-conformance with the repository's security baseline: Option B permits Tier-S admission plus per-instruction Tier-T enforcement when a complete verification mapping is published and tested (`docs/security/Java_Card_VM_Security_Requirements_v3.md:397-415`). The open assurance question is completeness of that selected mapping and its runtime checks.
4. A Java Card 3.0.5 clause-level crosswalk is required before using the v3 document's clause citations as formal 3.0.5 compliance evidence.
5. Excluded logical channels and unclaimed side-channel/hardware containment reduce scope; they must not be reported as passed isolation properties.

## 7. Assurance gaps and documentation inconsistencies

Priorities indicate assurance urgency, not exploit severity. **P0** blocks a claim under this review's threat model; **P1** is required for broad architecture/lifecycle assurance; **P2** strengthens defense in depth and evidence quality. Confidence refers to the existence of the documented assurance gap, not to exploitability.

### RTK3-G01 — Cross-context confidentiality and integrity judgments remain unresolved

- **Assurance priority:** P0.
- **Confidence:** High that the evidence/status conflict and declared `INV-19` gap exist; no confidence claim about current exploitability.
- **Affected security requirements:** UI-01/02/03/09; `SPEC INV-19`; `SEC_INV_001/002/005`; `FW-01…04`; `SHR-01`; `AT-07/08`.
- **Relevant documentation or specification reference:** `SPEC.md:139-144`; `security/requirements.yaml:5-59,93-116,465-529,954-971`; `security/DASHBOARD.md:46-54`.
- **Expected security guarantee:** Every unauthorized private cross-context read or write is denied, with no disclosure or victim-state change.
- **Available supporting evidence:** Current source has owner-provenance and field/array/static checks; newer VPCD and normal-image physical records include foreign-package denial, rollback, cleanup, and scoped SIO behavior.
- **Missing or insufficient evidence:** `SEC_INV_001/002`, `FW-01/04`, and `SHR-01` still record fail. The historical write direction was not independently exercised, and newer passing controls have not been converted into designated-reviewer closure on one exact candidate.
- **Potential consequences if the guarantee is not satisfied:** Unauthorized disclosure or modification of genuine-applet objects and incorrect formal closure of the primary product security requirement.
- **Recommended defensive improvement:** Rerun the original independent oracle and current read/write/rollback controls, including both directions and unchanged-state assertions, on the same exact normal image. Preserve fail status until the independent reviewer accepts the complete evidence; do not infer either current vulnerability or current repair from the stale/newer mixture alone.

### RTK3-G02 — Complete hostile multi-applet physical acceptance is missing

- **Assurance priority:** P0.
- **Confidence:** High.
- **Affected security requirements:** UI-01/02/03/04/06/08/09; `SPEC INV-19/24/27`; `AT-07/08/09`; `FW-18/24`; `SHR-11`; `SEC_INV_017` for the resource-pressure portion.
- **Relevant documentation or specification reference:** `docs/security/Java_Card_VM_Security_Requirements_v3.md:259-275`; `docs/security/pico-jcvm_Security_Validation_Plan.md:100-116`; `security/requirements.yaml:700-711,780-789,1106-1117,7753-7785`; `tests/README.md:51-54,68-80,112-129`.
- **Expected security guarantee:** A genuine victim, an untrusted applet, and a cooperating restricted-sharing applet demonstrate confidentiality, integrity, and context restoration across all required scenarios, with unchanged victim state, including bounded resource-pressure cases.
- **Available supporting evidence:** Existing physical probes cover direct private-array/native-`Util` denial, global-object restrictions, stale proxies, deletion/reinstall, exceptions, and context restoration (`artifacts/logs/sio-cross-aid-physical-20261214T013628Z.log:2,10-44`). A separate normal-image nested three-package run records 97 vectors across initial and firmware-restart stages (`artifacts/logs/sio-nested-physical-20261213T220823Z.log:2,7-133`). VPCD adds broader hostile and nested cases. `SEC_INV_017` also contains substantial agent-reported host/physical allocation-exhaustion and recovery evidence, although it remains not assessed overall (`security/requirements.yaml:295-332`).
- **Missing or insufficient evidence:** No single exact-image campaign covers the complete §4.4 matrix with persistent/transient secrets, complete confidentiality/integrity oracles, verified/malformed variants, confused-deputy arguments, nested/reentrant cases, resource pressure, and negative/non-vacuity controls. `AT-07/08/09` are not assessed.
- **Potential consequences if the guarantee is not satisfied:** Uncovered operation or lifecycle combinations could violate isolation without detection; status-word-only tests could miss side effects.
- **Recommended defensive improvement:** Implement the documented victim/untrusted/cooperator campaign with pre/post victim-state and secret-non-disclosure assertions, positive sharing controls, negative controls, and follow-up legitimate use. Run on an identified empty-card normal `max_crypto` image and record UF2 hash, chip/reader, fixture and client hashes, mode, and complete cleanup. Preserve existing focused regressions. Resource pressure must not weaken authorization; this does not imply a new per-applet quota requirement, which is separately recorded as a product decision (`docs/security/security-policy-notes.md:28-30`).

### RTK3-G03 — Deny-by-default coverage is not established for every bytecode and native entry point

- **Assurance priority:** P1.
- **Confidence:** High for incomplete coverage; no claim that an uncovered path is unsafe.
- **Affected security requirements:** UI-01/02/03/05/07/08/09; `SEC_INV_001/002/004/005/008/015`; `FW-02…12`; `FW-10`; `API` reference-conversion requirements.
- **Relevant documentation or specification reference:** `choupi/src/stack.cpp:460-507`; `choupi/src/heap.cpp:2853-2923`; `choupi/src/util_array_ops.hpp:8-17`; `choupi/src/jni.cpp:477-666`; `docs/CAP_EXECUTION_TRUST_MODEL.md:69-86,110-122`; `security/requirements.yaml:591-605`.
- **Expected security guarantee:** Every ordinary/wide/`_this` field form, array form, static access, native `Util`/ArrayLogic variant, key API, and generated native conversion applies the same explicit authorization policy.
- **Available supporting evidence:** Reviewed handlers contain type, owner, bounds, proxy, lifetime, and provenance checks; helpers document their narrower contracts; physical probes cover representative private-array and native-`Util` denials.
- **Missing or insufficient evidence:** There is no exhaustive operation matrix and execution evidence for every opcode/lifetime/owner/Descriptor combination. Native firewall auditing is recorded as sampled, native API migration is active, and heap/range helpers are not standalone authorization gates.
- **Potential consequences if the guarantee is not satisfied:** Inconsistent authorization between equivalent operations or between Java and native paths could expose or alter protected data.
- **Recommended defensive improvement:** Publish a generated operation-by-entry-point matrix naming the provenance pop, context/heap selection, operation gate, persistence behavior, denial result, test, and evidence tier. Audit regenerated native dispatch as a release artifact and include Descriptor-present/absent modes.

### RTK3-G04 — Authorized-sharing operation scope and caller/context identity are incomplete

- **Assurance priority:** P1.
- **Confidence:** High.
- **Affected security requirements:** UI-03/04/06/07/08; `SEC_INV_001/002/005/012/019`; `FW-15…20/23/24/29`; `SHR-01…12`; `AT-09/10`.
- **Relevant documentation or specification reference:** `choupi/src/jc_bytecodes/bc_invoke.cpp:1228-1603`; `choupi/src/jc_bytecodes/external_native_receiver.hpp:18-35`; `RELEASE_NOTES_v0.4.md:20-24`; `security/requirements.yaml:666-711,780-789,954-1117`.
- **Expected security guarantee:** Only provider-authorized Shareable operations and explicitly external native objects are available; caller identity, argument provenance, context, and owner are correct on every return path.
- **Available supporting evidence:** Proxy validation, owner-aware conversion, return wrapping, `externalAccess` receiver checks, and scoped physical context-restoration/authorization tests exist; `FW-16/17` and `AT-10` record passes.
- **Missing or insufficient evidence:** `FW-18/24` and `SHR-11` remain unassessed. Re-entrant callbacks are unsupported, and some non-null object arguments are refused pending owner-aware marshalling. Static review also identified restoration/registration failure paths whose fail-closed behavior needs explicit injected-failure evidence; no privilege-escalation path was established.
- **Potential consequences if the guarantee is not satisfied:** A sharing mechanism could expose unintended operations, misattribute caller identity, create incorrectly owned state, or become a confused deputy.
- **Recommended defensive improvement:** Define the complete sharing allowlist and caller-identity provenance rules. Add nested/reentrant/exception/abort/revocation and restoration/registration-failure oracles, and distinguish same-package per-instance bookkeeping from cross-context firewall guarantees. Retain fail-closed restrictions until owner-aware behavior is reviewed.

### RTK3-G05 — Ownership, reference validity, deletion, and recovery are not closed across the full lifecycle

- **Assurance priority:** P1.
- **Confidence:** High.
- **Affected security requirements:** UI-03/04/05/06/09; `SPEC INV-13/14/15`; `SEC_INV_004/005/010/012/016/019/020`; `FW-08/12/14/22`; `SHR-09/12`.
- **Relevant documentation or specification reference:** `docs/CAP_EXECUTION_TRUST_MODEL.md:175-190`; `security/requirements.yaml:74-116,563-578,640-653`; `TODO.md:213-239,452-465`; `docs/supported-profile.md:139-146,182-184`.
- **Expected security guarantee:** Owner identity and access permissions remain valid through allocation, persistence, rollback, cold restore, GC, reset, deletion, and identifier reuse; stale references cannot acquire new authority.
- **Available supporting evidence:** Persistent owner-qualified references, foreign-root coordination, stale-proxy rejection after reset/delete/reinstall, and host/physical scoped lifecycle tests exist. Reclamation and deletion refuse operation when reachability or dependencies are uncertain.
- **Missing or insufficient evidence:** Reference-generation tags are absent in the recorded design assessment, safety partly relies on GC timing, broad package-ID/heap-handle reuse is not covered, and mixed-owner/interrupted reclamation and real power-removal acceptance remain open. Runtime reference invalidation does not erase obsolete journal/COW copies; physical flash remanence must be scoped separately from ordinary applet-readable access (`security/requirements.yaml:276-290`; `docs/security/security-policy-notes.md:28-29`).
- **Potential consequences if the guarantee is not satisfied:** Stale or misattributed references could expose recycled objects, deleted data, or another instance's state; incomplete roots could reclaim live shared objects.
- **Recommended defensive improvement:** Complete a lifecycle provenance analysis and test matrix for creator deletion, rolled-back installation, same-AID/package-slot/handle reuse, legacy persisted references, cold GC/restore, transaction abort, and interrupted reclamation. Keep deletion fail-closed when reachability is uncertain. Do not claim secure physical erasure unless that separate product decision is made and validated.

### RTK3-G06 — Reset, deselection, deactivation, and transient-state effects lack a complete current evidence matrix

- **Assurance priority:** P1.
- **Confidence:** High that the ledger/event-matrix gap exists; current dynamic behavior was not tested.
- **Affected security requirements:** UI-04/05/06/07/09; `SPEC INV-13`; `SEC_INV_011/012/019/020/024`; `FW-22/25`; transient-memory requirements.
- **Relevant documentation or specification reference:** `SEC_SPEC.md:33-46`; `security/requirements.yaml:186-240,449-464,856-879`; `docs/CAP_EXECUTION_TRUST_MODEL.md:183-190`; `docs/security/release-evidence.md:25-35`.
- **Expected security guarantee:** Every reset, deselect, power-loss, selection failure, and interface-deactivation event clears exactly the specified transient/session state and never increases or preserves privilege incorrectly.
- **Available supporting evidence:** Source and scoped tests cover transient clearing, OwnerPIN reset, context restoration, and `CLEAR_ON_DESELECT` denial; `FW-25` records a pass with a disclosed VPCD-only residual case.
- **Missing or insufficient evidence:** `SEC_INV_024` remains fail and its evidence says no Section 8.6 event-effect table was found, although the current requirements baseline now contains the generic table at `docs/security/Java_Card_VM_Security_Requirements_v3.md:623-637`. The ledger should clarify that the missing artifact is a target-specific implementation/event-policy and verification matrix, if that is the intended judgment. Later `CRY/FW` fixes and current native/key paths lack one exact-candidate independent reconciliation and must not be described as current defects solely from the older entry. `SEC_INV_011` records no end-to-end freed-transient-secret reuse test and identifies non-rerunnable evidence (`security/requirements.yaml:186-198`). Explicit clearing was not established for every failed-selection or driver-deinitialization path, and physical power removal remains incomplete.
- **Potential consequences if the guarantee is not satisfied:** Sensitive transient contents, validated state, key workspaces, or shareable/native authority could remain usable by a session the event was intended to terminate.
- **Recommended defensive improvement:** Publish an event-versus-state matrix covering power off/on, reset, deselect/reselect, SELECT/ISD reselection, failed selection, USB reset/deinitialization/suspend, and DELETE against both transient classes, native workspaces, selected/active/previous contexts, SIO proxies, external native references, PIN validation, SensitiveResult, and secure-channel state. Verify clearing, non-persistence, memory reuse, and subsequent legitimate use on the normal candidate and with actual power removal.

### RTK3-G07 — Cryptographic-key isolation has no direct requirement-to-evidence chain

- **Assurance priority:** P1.
- **Confidence:** High for the missing direct assessment; Medium about how much generic object evidence could be reused after review.
- **Affected security requirements:** UI-01/02/03/04/05/06/07/09; `SEC_INV_011/013/016`; `SPEC INV-19/21`; `FW-09/10`; relevant `CRY/API` requirements.
- **Relevant documentation or specification reference:** `SPEC.md:151-153`; `security/requirements.yaml:222-231`; `choupi/src/jc_bytecodes/external_native_receiver.hpp:18-35`; `docs/security/Java_Card_VM_Security_Requirements_v3.md:75-86`.
- **Expected security guarantee:** Secret/private key bytes and sensitive key operations are accessible only through authorized interfaces and declared external-access policy for their entire lifecycle.
- **Available supporting evidence:** Keys are objects in the persistent store; native exact-class/deselect checks, clear-event allocation, and external-access receiver checks exist. A normal-image physical log records 16 direct private-denial/`externalAccess=true` vectors and owner restoration (`artifacts/logs/sio-cross-aid-physical-20261213T203153Z.log:2,8-30`). A separate physical key-confusion log records 12 wrong-object cases and three genuine-key controls, but lacks UF2/mode identity (`artifacts/logs/key-confusion-physical-20261210T122812Z.log:1-2`). `CRY-07/09` record initialized/cleared-key and transient-clearing coverage across several algorithm families (`security/requirements.yaml:4590-4747`).
- **Missing or insufficient evidence:** `SEC_INV_013` is not assessed with empty invariant-level evidence, and the distributed CRY/FW/physical records are not reconciled into it. No reviewed key-type-by-operation matrix establishes foreign read/export/write/private-operation denial, transient-key lifecycle, deletion/recovery behavior, and memory-reuse protection on one candidate. Existing records explicitly leave cross-context private-key component reads and several object-argument operations open; some direct engine vectors exercise algorithm queries rather than full operations (`progress.md:41587-41599`; `TODO.md:406-460`).
- **Potential consequences if the guarantee is not satisfied:** Unauthorized key disclosure, substitution, or use could compromise all data protected by the genuine applet even if ordinary array checks work.
- **Recommended defensive improvement:** Define key ownership and permitted operations by key type and API, including import/export, private operations, `externalAccess`, reset/deselect, deletion, recovery, and erasure. Add cross-context physical confidentiality/integrity oracles. Dedicated protected key memory remains a future defense-in-depth goal, not a substitute for closing current object-level authorization. Plaintext storage and physical residue are separate disclosed residual risks, not silently treated as a logical cross-context leak.

### RTK3-G08 — Baselines, context terminology, sharing exceptions, and current-document scope need reconciliation

- **Assurance priority:** P1.
- **Confidence:** High.
- **Affected security requirements:** UI-01…09; `SPEC INV-07/08/12/18/19`; `FW-13`; `SHR-01/10`; `GP-01`; specification-traceability requirements.
- **Relevant documentation or specification reference:** `SPEC.md:50-66,127-144`; `docs/security/Java_Card_VM_Security_Requirements_v3.md:1-5,54-71,199-257`; `docs/CAP_EXECUTION_TRUST_MODEL.md:183-186`; `RELEASE_NOTES_v0.4.md:13-24`; `docs/security/architecture-security.md:19-38`; `docs/security/admission-map.md:11-23,25-41`.
- **Expected security guarantee:** One unambiguous normative baseline defines package contexts, ownership, sharing exceptions, lifecycle, supported behavior, and the claim made for untrusted installed code.
- **Available supporting evidence:** The product clearly targets Classic 3.0.5 and disclaims full conformance; the security document provides detailed later-version hostile-multi-tenant requirements; release notes disclose major limitations; the admission map provides a newer per-bytecode control summary.
- **Missing or insufficient evidence:** No verified 3.0.5 clause crosswalk exists. “Per-instance ownership” can be misread as a per-instance firewall, and the SIO-only shorthand needs explicit specification-defined exceptions. The release warning excludes untrusted code from current deployment guidance while `INV-18/19` retain it as a product goal; those scopes should be linked explicitly. In addition, `architecture-security.md:32-38` says the loader does not call the control-flow validator, whereas the newer `admission-map.md:13-18,29-41` describes LOAD/INSTALL control-flow checks. Historical fixed findings and current architecture statements are mixed in the former document, making its effective baseline difficult to determine. Finally, GP-01 permits the factory-default provisioning key, while the release checklist requires no default/test keys in production configuration (`docs/security/Java_Card_VM_Security_Requirements_v3.md:1066-1073,1793-1818`). These can coexist only if initial provisioning/KTV and production/SECURED states are explicitly distinguished.
- **Potential consequences if the guarantee is not satisfied:** Tests may assert the wrong boundary, same-package behavior may be mistaken for cross-context isolation, supported behavior may be overstated, and reviewers may rely on superseded admission claims.
- **Recommended defensive improvement:** Produce a Java Card 3.0.5 normative crosswalk, label later-version conditionals, replace ambiguous ownership terminology, publish the complete sharing-exception matrix, and state plainly that the untrusted-co-resident threat model remains an open `INV-18/19` goal until acceptance closes. Date or supersede historical architecture sections and identify the current effective admission behavior. Distinguish factory provisioning/KTV from production/SECURED key policy without changing the user's `SPEC INV-12` decision. Do not weaken an invariant to match current implementation.

### RTK3-G09 — Admission verification remains an incomplete defense-in-depth layer

- **Assurance priority:** P2 for this post-admission review; it remains a declared critical product goal.
- **Confidence:** High.
- **Affected security requirements:** UI-03/07/08/09; `SPEC INV-18/22`; `SEC_INV_003/006/007/009/018`; `BCV/LOAD/RT` families.
- **Relevant documentation or specification reference:** `SPEC.md:127-137`; `docs/CAP_EXECUTION_TRUST_MODEL.md:69-122,158-165`; `docs/security/admission-map.md:43-97`; `docs/security/Java_Card_VM_Security_Requirements_v3.md:399-415`.
- **Expected security guarantee:** Executable content passes the selected admission architecture, and every runtime check relied upon in place of full verification is explicitly identified and assessed.
- **Available supporting evidence:** Structural, linkage, receiver, method/branch bounds, malformed-input, and reserved-native-opcode checks have host and scoped physical evidence. The admission map distinguishes Tier-S structural admission checks from Tier-T properties enforced by runtime tags, bounds, and per-instruction checks.
- **Missing or insufficient evidence:** Full on-card type/data-flow verification is absent and linkage verification remains incomplete under `INV-18`; Descriptor-free assurance is limited, the Option B runtime-check mapping records absent type/signature/uninitialized-object properties, and broader physical/fuzz coverage remains open. No admission result is treated as a substitute for runtime authorization.
- **Potential consequences if the guarantee is not satisfied:** More hostile states reach runtime instruction-specific checks, increasing reliance on complete firewall and native-path enforcement.
- **Recommended defensive improvement:** Complete the selected admission architecture and its per-bytecode runtime-check map under the existing owner-decision process. Reconcile the current-document discrepancy in G08. Do not use admission as a substitute for runtime applet firewall checks, and do not claim malformed-CAP robustness from structural parsing alone.

### RTK3-G10 — Independent containment for a failed defensive check is not established

- **Assurance priority:** P2.
- **Confidence:** High.
- **Affected security requirements:** UI-07/08/09; `SEC_INV_003/008/014/015/023`; `HW-04/06`; `MECH` independence requirements.
- **Relevant documentation or specification reference:** `docs/security/containment.md:18-55`; `docs/security/architecture-security.md:40-65,155-165`; `security/requirements.yaml:232-241,434-448`.
- **Expected security guarantee:** Failure of one logical check does not automatically collapse all applet-isolation controls; security decisions fail closed under the declared fault model.
- **Available supporting evidence:** Multiple software checks and bounded runtime guards exist, and the containment document records the architecture honestly.
- **Missing or insufficient evidence:** Controls execute in one privileged native address space without an independent MPU fallback; `SEC_INV_014` is not assessed and `SEC_INV_023` records fail for redundant/complementary security decisions. The validation plan classifies fault injection as residual risk only, while `SEC_INV_023` is reviewed applicable and failing (`docs/security/pico-jcvm_Security_Validation_Plan.md:43-51`; `security/requirements.yaml:439-446`). The claimed fault/combined-attack scope therefore needs explicit reconciliation.
- **Potential consequences if the guarantee is not satisfied:** A single native memory-safety or check-skipping failure could affect several isolation mechanisms simultaneously.
- **Recommended defensive improvement:** Keep claims explicitly software-only, reconcile the applicable fault/combined-attack scope, complete the mechanism-independence inventory and mutation evidence, and evaluate independent native memory/privilege containment under the approved platform-scope decision process. Do not represent this as a prerequisite for ordinary Java Card logical conformance unless the product requirement makes it one.

### RTK3-G11 — Evidence traceability is fragmented across revisions and review roles

- **Assurance priority:** P2.
- **Confidence:** High.
- **Affected security requirements:** All UI invariants; `SPEC INV-24/25/26/27`; `SEC_INV_008` and all evidence-backed requirements; validation-plan process controls.
- **Relevant documentation or specification reference:** `security/DASHBOARD.md:3-44`; `security/requirements.yaml:144-153`; `docs/security/release-evidence.md:3-65`; `tests/README.md:112-129`; `RELEASE_NOTES_v0.4.md:7-29`.
- **Expected security guarantee:** Each security verdict links to a current mechanism, rerunnable test, exact evidence tier/image, and independent judgment without mixing implementation and reviewer roles.
- **Available supporting evidence:** The YAML contains dated independent and agent entries, the dashboard is tool-generated, and test documentation requires fixture and physical identity.
- **Missing or insufficient evidence:** Older failures and newer agent results coexist without current verdicts; `SEC_INV_008` remains not assessed despite later source-review material; physical results span images/storage states; release rows remain open; and prior wrapper identity/oracle/cleanup weaknesses required correction. The release-evidence snapshot records no designated candidate and a ledger with zero passes pending exact-image reruns (`docs/security/release-evidence.md:3-31`). An external-access VPCD summary is recorded as stale relative to its executed checks (`tests/integration/sio_cross_aid_vpcd_test.py:2088-2193`; `progress.md:48772-48810`). Held-out private regressions are proposed rather than existing independent evidence (`docs/security/held-out-regressions.md:3-39`). The repository changed concurrently during this review, so no immutable release candidate is implied.
- **Potential consequences if the guarantee is not satisfied:** A repaired path could remain formally failing, or a historical pass could be misused to close a different current image or scope.
- **Recommended defensive improvement:** Reconcile one exact candidate through the security-requirements tooling. For each requirement record mechanism, test, hash/mode/profile/chip/reader, evidence tier, limitations, independent reviewer, and residual risk. Preserve old evidence as historical rather than overwriting its scope.

## 8. Prioritized defensive recommendations

### P0 — Required before claiming the stated threat model is supported

1. **Reconcile the primary read/write findings on one exact normal candidate (G01).** Rerun the original independent read and write oracles plus current library-static, field, array, SIO, and native controls. Require unchanged victim state and no secret disclosure, then obtain designated independent judgment before changing `SEC_INV_001/002`, `FW-01/04`, or `SHR-01`.
2. **Complete the hostile multi-applet physical acceptance campaign (G02).** Use distinct package contexts for the genuine and untrusted applets, a separate cooperating provider, synthetic persistent/transient secrets, and complete §4.4/AT-07/08/09 oracles. Include positive authorized-sharing controls so denial tests cannot pass vacuously.
3. **Bind acceptance to the exact image and inputs (G02/G11).** Use an empty-card normal `max_crypto` image, unchanged pinned fixtures/clients where applicable, and record UF2 SHA-256, effective mode/profile, chip ID, reader, CAP/client hashes, results, and registry cleanup. Host/VPCD results remain supporting evidence only.

### P1 — Close semantic and lifecycle assurance

4. **Publish the deny-by-default access and native-entry matrix (G03).** Cover every field/array/static/Util/ArrayLogic/key/native operation, owner and context state, persistent/transient lifetime, Descriptor mode, permitted exception, denial behavior, and evidence link. Review complete paths rather than isolated helpers.
5. **Constrain and verify explicit sharing (G04).** Specify provider authorization, trusted caller identity, permitted methods/arguments/returns, external-native access, nested/reentrant behavior, exception/abort restoration, and revocation. Keep unsupported cases fail closed.
6. **Close ownership and reference lifecycle assurance (G05).** Cover cold restore, rollback, GC roots, interrupted reclamation, stale handles, owner/package/AID reuse, deletion/reinstall, and recovery. Preserve the rule that uncertain reachability prevents deletion.
7. **Publish and validate the event-state security matrix (G06).** Cover install/select/deselect/reselect/reset/power-loss/interface deactivation against transient contents, key workspaces, selected/active contexts, SIO/native references, PIN state, and session state.
8. **Create key-specific assurance evidence (G07).** Map each key type and sensitive operation to ownership, export/use policy, external access, lifecycle, and erasure requirements; assess unauthorized read, modification, and use with victim-state oracles.
9. **Resolve the normative documentation crosswalk (G08).** Align the product's Classic 3.0.5 baseline with v3's later-version requirements, clarify package versus instance terminology and specification-defined sharing exceptions, reconcile historical/current admission documents, and retain the untrusted-code warning until the product goal is actually met.

### P2 — Strengthen defense in depth and assurance quality

10. **Finish the admission/runtime-check mapping (G09).** Close Descriptor-free and type/linkage gaps under the selected verification architecture without treating admission as a replacement for runtime authorization.
11. **Scope and improve containment claims (G10).** Inventory single points of failure, add mutation evidence for critical decisions, and evaluate independent native containment under the existing platform-scope decision process.
12. **Refresh the requirements ledger through independent review (G11).** Separate implementation evidence, attack/review evidence, and judgment; preserve historical scope; run `tools/security-requirements check/dashboard` when YAML is updated by the authorized implementation/review workflow. No YAML was changed by this static review.

## 9. Review coverage and limitations

### 9.1 Coverage

Three read-only workstreams examined architecture/requirements, current access-enforcement paths, and assurance/test evidence. Principal inputs included:

- `SPEC.md`, `SEC_SPEC.md`, `README.md`, `RELEASE_NOTES_v0.4.md`, `TODO.md`, and `docs/supported-profile.md`;
- `docs/CAP_EXECUTION_TRUST_MODEL.md`, `docs/FIRMWARE_JCVM_ARCHITECTURE.md`, `docs/FILESYSTEM_ABI.md`, `docs/security/architecture-security.md`, `docs/security/containment.md`, `docs/security/admission-map.md`, and `docs/security/security-policy-notes.md`;
- `docs/security/Java_Card_VM_Security_Requirements_v3.md`, `docs/security/pico-jcvm_Security_Validation_Plan.md`, `docs/security/release-evidence.md`, `security/requirements.yaml`, and `security/DASHBOARD.md`;
- current stack, heap, context, field, static, array, SIO, native receiver, key, deletion, JNI, and array-operation source paths cited above;
- relevant host, VPCD, and physical test sources and recorded results for SIO, same-package siblings, persistent transactions, arrays, deletion, lifecycle, and nested calls.

All product invariants and all fundamental security invariants are cross-checked in Appendices A and B.

### 9.2 Limitations

- This was not a dynamic test, formal verification, certification, or exhaustive native-code audit.
- No independent runtime result was created. “Pass,” “fail,” and “not assessed” references to the ledger are recorded claims, not results reproduced here.
- Test-source presence was not treated as a passing result; recorded physical results were not assumed to apply to a different UF2 or working tree.
- The external Java Card specification documents were not independently re-read end to end. Clause mappings are taken from repository documentation and require the recommended 3.0.5 crosswalk.
- The repository changed concurrently during review. The final observed baseline is recorded above, but pre-existing uncommitted changes and concurrent commits prevent this report from certifying one immutable release candidate. Source observations refer to the inspected working tree; ledger statuses refer to their own recorded scope.
- Later fixes described in TODO/progress/release notes were not dynamically revalidated. Their recorded limits and independent-review status are retained rather than rewritten by this review.
- Physical/fault/side-channel containment, transport parser robustness, general availability, and malformed-CAP techniques were not investigated except where their documented assurance affects logical isolation. Resource exhaustion was considered only for preservation of security boundaries.
- Absence of evidence in the reviewed material is not proof that no other evidence exists or that a vulnerability is present.

## Appendix A — Product-invariant cross-check

This appendix satisfies the project requirement that reviews consider every product invariant. “Not independently assessed” is not a pass. The declared `INV-18` and `INV-19` known gaps remain open; no new product-invariant violation is asserted by this static review. `INV-17` and `INV-29` are intentionally unused.

| Product invariant | Isolation-review disposition |
|---|---|
| `INV-01` ARM target | Scope noted; no build or hardware assessment. |
| `INV-02` Native C++ JCVM | Trusted native interpreter is part of the assessed boundary; no new inconsistency identified. |
| `INV-03` Native API behavior/crypto | Native dispatch is a privilege boundary; migration completeness was not exhaustively audited. |
| `INV-04` Crypto backend/KATs | Vetted-backend and known-answer execution were not assessed; generic KATs are not isolation evidence. |
| `INV-05` Second core | Not relevant to the reviewed single-core logical model; not assessed. |
| `INV-06` Host visibility | Outside logical applet isolation; not assessed. |
| `INV-07` Compatibility target | Classic 3.0.5 baseline and no-full-conformance statement directly affect the compliance crosswalk. |
| `INV-08` Honest support reporting | Security support must remain scoped; documentation consistency is covered by G08, but no algorithm-support audit was performed. |
| `INV-09` APDU/logical-channel scope | Logical-channel exclusion is recorded and prevents assuming multi-channel firewall coverage. |
| `INV-10` Empty shipped card | Required for clean acceptance; no empty-card campaign run here. |
| `INV-11` Card management | Installation/deletion are trust/lifecycle boundaries; GP functional behavior not retested. |
| `INV-12` Card-manager keys | Default provisioning credential is an accepted educational scope decision, not a runtime firewall control or substitute for one. |
| `INV-13` Persistence/transient lifetime | Directly relevant; scoped controls exist, actual power-removal and complete transient evidence remain open. |
| `INV-14` Atomicity/recovery | Directly relevant to lifecycle ownership; atomicity does not replace authorization. |
| `INV-15` Safe reclamation | Directly relevant; mixed-owner/interrupted reclamation assurance remains open. |
| `INV-16` Allocation discipline | Resource behavior not assessed except for ownership/reuse implications. |
| `INV-18` Untrusted CAPs | **Declared known gap:** full type/linkage verification is incomplete; runtime firewall remains required after admission. |
| `INV-19` Applet isolation | **Declared known gap:** general firewall/multi-applet semantics and hostile acceptance are incomplete. This is the primary open product finding. |
| `INV-20` Side channels | Not claimed and outside this review. |
| `INV-21` Key storage | Normal persistent object store is documented; dedicated protected key memory remains future work. Key-specific authorization evidence is insufficient. |
| `INV-22` Malformed-input robustness | Supporting runtime/admission controls noted; fuzzing and recovery not rerun or exhaustively assessed. |
| `INV-23` Build profiles | `max_crypto` is the recommended acceptance profile; no profile build was produced. |
| `INV-24` Build modes | Only normal-mode evidence may close acceptance; diagnostic/profiling results must remain supporting evidence. |
| `INV-25` Firmware identity | Exact UF2/chip/reader identity is required; this review did not verify an image. |
| `INV-26` Reference inputs | Immutable fixture/client identity is required for acceptance; no fixture was changed or executed. |
| `INV-27` Acceptance definition | Host/VPCD/partial campaigns are not acceptance; no qualifying complete physical campaign was identified. |
| `INV-28` Capacity limits | Declared limits bound the test envelope; resource capacity was not independently assessed. |

## Appendix B — Fundamental security-invariant cross-check

The “recorded” column reproduces the ledger/dashboard status at the reviewed snapshot; it is not this review's dynamic verdict. The disposition identifies relevance to the nine requested invariants.

| Security invariant | Recorded | Review disposition |
|---|---|---|
| `SEC_INV_001` private read | fail | Primary UI-01; unresolved current-candidate reconciliation. |
| `SEC_INV_002` private modification | fail | Primary UI-02; unresolved current-candidate reconciliation. |
| `SEC_INV_003` no arbitrary native execution | partial | Supports UI-07/09; no new native-execution assessment. |
| `SEC_INV_004` no forged reference/ownership | partial | Primary UI-03/04. |
| `SEC_INV_005` valid, live, authorized target | partial | Primary UI-03/04/06. |
| `SEC_INV_006` authorized executable region | partial | Supports UI-07/09; admission/control-flow scope only. |
| `SEC_INV_007` valid control flow | partial | Supports UI-07/09; not independently assessed. |
| `SEC_INV_008` trusted VM metadata | not-assessed | Primary supporting invariant for UI-03/04; ledger needs reconciliation with later source review. |
| `SEC_INV_009` malformed input/memory safety | partial | Supporting TCB property; no fuzzing or memory-safety campaign performed. |
| `SEC_INV_010` power interruption | partial | Primary UI-04; physical power-loss evidence open. |
| `SEC_INV_011` transient reuse | partial | Primary UI-04/05/06; end-to-end reuse evidence open. |
| `SEC_INV_012` privilege transitions | partial | Primary UI-04/06/07; scoped restoration evidence exists. |
| `SEC_INV_013` cryptographic secrets | not-assessed | Primary UI-05; direct key-specific evidence insufficient. |
| `SEC_INV_014` independent check failure | not-assessed | UI-07/08 defense in depth; containment not established. |
| `SEC_INV_015` fail closed | partial | UI-08; path-specific support, not universal proof. The ledger separately records a default-key-restoration residual outside the primary applet-data boundary. |
| `SEC_INV_016` deletion confidentiality | partial | UI-04/05; stale-reference and residual-data scope remains. |
| `SEC_INV_017` resource exhaustion | not-assessed | Substantial agent-reported allocation/recovery evidence exists but lacks overall independent assessment. Authorization must survive pressure; no new quota requirement is inferred. |
| `SEC_INV_018` admission validation | partial | UI-09; selected architecture/runtime-check map incomplete. |
| `SEC_INV_019` decisions across lifecycle | partial | Primary UI-04/06/09. |
| `SEC_INV_020` recovery privilege | partial | Primary UI-04; exact recovery evidence not rerun. The ledger records a GP default-key recovery residual awaiting user decision. |
| `SEC_INV_021` transport/routing authorization | partial | Supporting selection boundary; transport robustness outside detailed scope. |
| `SEC_INV_022` durable authentication charge | partial | Security-state integrity related; no PIN/SCP03 assessment performed. |
| `SEC_INV_023` single-fault decision reversal | fail | UI-08 defense in depth; no redundant-decision claim made. |
| `SEC_INV_024` reset/deactivation effects | fail | Primary UI-04/05/06; complete event-effect evidence open. |

`GP-01` is **not assessed** in the ledger and is relevant only to the management trust boundary. The factory-default SCP03 credential is an explicit `SPEC INV-12` educational provisioning decision and is not a substitute for applet firewall authorization. G08 records the need to distinguish that initial state from the requirements document's production/SECURED checklist. No change to the user-controlled provisioning decision is recommended by this review.

## Appendix C — Final conclusion

The repository documents a meaningful Java Card isolation architecture and contains substantial owner-aware enforcement and focused test evidence. It does **not** yet document or demonstrate a complete, consistently assured firewall for mutually untrusted, successfully installed co-resident applets across all protected assets and lifecycle events.

The correct defensive posture is to preserve `SPEC INV-18/19`, retain the explicit untrusted-code and educational-use warnings, reconcile the formal evidence on one exact normal candidate, and complete the comprehensive hostile physical acceptance and lifecycle/key assurance work before making a broader isolation claim.
