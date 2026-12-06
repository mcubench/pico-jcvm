# Independent security review — Java Card VM security requirements v3

**Review date:** 2026-12-06  
**Reviewed source baseline:** `797a599801551124141f02a68edd11585ff2cff8`  
**Requirements baseline:** `docs/security/Java_Card_VM_Security_Requirements_v3.md`  
**Invariant definitions:** `SEC_SPEC.md`  
**Review type:** read-only source, design, and evidence review

## 0. Executive conclusion

**The reviewed tree must not be released as satisfying the v3 security baseline, the combined attack levels, or the Section 25 release gates.** This is not a marginal documentation-only failure. The source still contains a cross-context ownership violation, there is no independent hardware containment around the software firewall, RSA-CRT output is not verified against faults, update and provisioning requirements are unresolved, and several applicable session-termination behaviors are incomplete. In addition, most required assurance evidence is absent or partial.

The most important concrete defect is the owner laundering of a reference held in a shared-library static field. A reference created by an applet can be persisted as library-owned and later translated to the special `0xff` “current package” owner while a different applet executes the same library. Ordinary reference-access checks then treat the reference as belonging to the caller. This violates `SEC_INV_001` and `SEC_INV_002`; the associated identity and valid-access properties are also implicated. A previous reproduction is recorded in the repository, and the user explicitly deferred the finding on 2026-12-01. That deferral is an accepted project risk, not a repair and not a pass against the unchanged requirements.

There is substantial defensive engineering to credit: typed operand words, owner-aware references, shareable-interface proxies, native dispatch restrictions, extensive CAP structural/linkage checks, bounds checks, transaction rollback and aborted-allocation handling, durable-before-compare PIN charging, GlobalPlatform authorization, response-buffer clearing, and reset-time clearing of several kinds of session state. These controls are not dismissed. They do not, however, compensate for the confirmed firewall failure or establish the quantitative evidence demanded by Section 25.

### Review confidence and limits

- I independently inspected the cited current source and the requirements data. Tracker status was used as an evidence index, not accepted as proof.
- **No build, unit test, integration test, fuzzing run, emulator run, hardware run, PC/SC operation, fault injection, side-channel measurement, or power-tear experiment was performed for this review.** Statements about tests are statements about checked-in tests or recorded historical evidence, not new results.
- Existing logs were not treated as proof that the exact current normal-build UF2 passes. A valid release decision still needs rerunnable evidence tied to the release image and profile.
- Source absence means “not established by this review” unless a definite call-path or implementation omission is identified. Unexercised native code and hostile-CAP combinations can contain additional defects.
- A user-accepted residual risk remains explicitly identified. It does not silently become compliant with an invariant or release gate.
- Pre-existing untracked material was not used as independent verification and was not modified.

### Overall risk assessment

| Area | Assessment |
|---|---|
| Cross-applet confidentiality and integrity | **Failed:** source-confirmed shared-library static-reference owner laundering. |
| Hostile bytecode containment | **Partial:** many runtime checks exist, but Option B coverage is not mapped completely and return-type enforcement is missing. |
| Independent containment | **Failed/not established:** no RP2350 MPU or native privilege separation; the principal controls share one native trust domain. |
| Persistent atomicity | **Promising but incomplete:** strong transaction design and controls, without the required exhaustive and physical tear evidence. |
| Authentication anti-tearing | **Implemented design, incomplete proof:** durable charging is present; required lifecycle and tear acceptance remains incomplete. |
| Cryptography | **Mixed:** mbedTLS-backed operations and several hardening controls; RSA fault verification, uniform RNG assurance, nonce policy, and full vector evidence are missing. |
| Transport/session security | **Partial:** robust framing and APDU controls; ABORT, suspend/resume policy, and total authenticated-session deadlines are not established. |
| Provisioning/update | **Failed against v3:** factory key replacement exists, but an irreversible production transition and authenticated, anti-rollback update system do not. |
| Availability | **Weak/unproven:** execution budgets help, but per-owner quotas, reaction policy, side channels, and unauthenticated permanent SCP03 lockout remain. |
| Release assurance | **Failed:** the quantitative gates and required independent acceptance evidence are not satisfied. |

---

## 1. Method and evidence classification

The review followed the requirements document Sections 1–30 and Appendix A, checked all 24 security invariants, examined the requirement tracker and validation artifacts, and traced security-relevant source call paths. The following labels are used deliberately:

- **Source-confirmed defect:** the current source establishes the defect or omitted control. A runtime exploit is not claimed unless separately identified.
- **Previously reproduced:** repository evidence records a reproduction, but it was not rerun here.
- **Plausible risk:** the mechanism creates a credible hazard, but this review did not establish an end-to-end security breach.
- **Missing evidence:** the implementation may contain controls, but the required test, measurement, mapping, or release evidence is not present.
- **Implemented control:** current source contains the stated defensive behavior; this is not automatically a complete requirement pass.
- **Conditionally non-applicable:** the product does not implement the triggering feature. This is not counted as a defect. Security requirements for features that are implemented remain applicable.
- **Accepted residual risk:** a user decision accepts the exposure. It remains a limitation and cannot satisfy contradictory acceptance criteria.

The requirement YAML was parsed independently. Its **610 unique records** consist of **24 `SEC_INV` records** and **586 requirement/tool/mechanism/acceptance records**, including 10 `T1` records. The 586 non-invariant records have these statuses:

| Status | Count |
|---|---:|
| pass | 64 |
| partial | 169 |
| fail | 31 |
| not-assessed | 346 |

Applicability across all 610 records is **571 applicable, 32 not-applicable, and 7 residual-risk**. All 610 are marked `applicability_reviewed: true`. Human applicability review is therefore well developed, but it does not compensate for the small number of passes and the large unassessed body.

The 31 failed IDs are:

`SEC_INV_001`, `SEC_INV_002`, `SEC_INV_023`, `SEC_INV_024`, `FW-01`, `FW-04`, `SHR-01`, `RT-16`, `MEM-19`, `MEM-20`, `MIE-03`, `HW-02`, `HW-03`, `HW-04`, `HW-06`, `CLIB-02`, `CLIB-04`, `CLIB-12`, `NVM-03`, `SRX-03`, `PRV-01`, `PRV-03`, `UPD-01`, `UPD-02`, `UPD-03`, `UPD-04`, `UPD-05`, `UPD-07`, `UPD-08`, `MECH-02`, and `DEV-15`.

---

## 2. Prioritized findings

### K-01 — Critical: shared-library statics can launder private reference ownership

**Classification:** source-confirmed mechanism; previously reproduced read violation; user-deferred.  
**Requirements:** `SEC_INV_001`, `SEC_INV_002`, `SEC_INV_004`, `SEC_INV_005`, `FW-01`, `FW-04`, `SHR-01`; Section 25 cross-context release gate.  
**Impact:** unauthorized cross-context object access, defeating confidentiality and potentially integrity. The recorded reproduction demonstrates a private read. The source mechanism also removes the provenance distinction used by mutation paths, but this review did not execute a separate write exploit.

In `choupi/src/jc_bytecodes/bc_static.cpp:328-353`, `putstatic_a` preserves a special current-reference owner by replacing it with `context.getCurrentPackageID()` before persisting it. During execution of shared library package **L**, this identifies the currently executing code package, not the applet context that created the object. A reference created in client applet **A** can consequently be recorded as owned by **L**.

The read-back logic in `choupi/src/jc_handlers/jc_static.cpp:292-325` maps a stored owner equal to the current executing package to `0xff`. When a different applet **B** invokes **L**, the L-owned reference therefore becomes “current.” Ordinary consumers such as `Stack::pop_Reference()` and related reference accessors accept current/global references and reject foreign ones (`choupi/src/stack.cpp:440-486`, `569-576`). Laundering to `0xff` is consequently security-significant, not merely incorrect metadata.

`Static_Handler::setPersistentRef()` further stores the package ID for `0xff` or package-local references at `choupi/src/jc_handlers/jc_static.cpp:334-360`. The issue is not fixed simply because an owner parameter is present: the wrong package is selected at the library call boundary.

Repository records in `TODO.md` and `progress.md`, including commit `35e57edf`, describe a prior SIO reproduction where review case 8070 returned `71DC` instead of `7101`, meaning the service could read the client byte. The checked-in regression at `tests/integration/sio_cross_aid_vpcd_test.py:1292-1316` expects the protective result, and the service fixture attempts the private byte-array read at `tests/fixtures/local/sio_cross_aid_fixture/service/ServiceApplet.java:637-649`. That regression was **not run** in this review.

**Required remediation direction:** preserve the originating applet/context identity across library static stores and reads, rather than using the executing code package as object owner. Review all static-reference roots, caches, persistent owner records, SIO calls, and null/global special cases as one design. Add adversarial two-client tests covering reads, writes, arrays, instances, repeated calls, reset/reload, deletion, and distinct packages sharing a library. The user may accept the residual risk, but only an implementation correction and regression evidence can close the requirements.

### K-02 — High: RSA-CRT output has no independent result verification

**Classification:** source-confirmed missing fault countermeasure.  
**Requirements:** `CLIB-04`, `CRY-19`, `SEC_INV_023`, applicable CMB-2 obligations.  
**Impact:** if a computation fault corrupts a CRT branch or recombination, an invalid private-key result can leave the device. In signature contexts, classic Bellcore/Lenstra-style attacks make this a private-key confidentiality concern. No physical fault exploit was performed.

`choupi/src/native_rsa_math.hpp:73-194` does useful work: checks `p*q == n`, blinds CRT exponents, performs both exponentiations, recombines, and returns the result. It does **not** verify `result^e mod n == input`, or use an equivalent independently checked/infective construction, before output. Exponent blinding addresses side-channel exposure; it does not establish correctness after a computational fault.

**Required remediation direction:** verify the result with the public exponent where the key provides it, or adopt an independently reviewed fault-resistant CRT construction that handles keys without `e`. Add injected-fault tests for each exponentiation and recombination step, not merely correct-input vectors.

### K-03 — High: there is no independent hardware isolation around the applet/runtime domain

**Classification:** source- and architecture-confirmed missing mechanism.  
**Requirements:** `HW-02`, `HW-03`, `HW-04`, `HW-06`, `MECH-06`, `SEC_INV_014`, Section 9 and CMB-1 claims.  
**Impact:** a native memory-safety failure or a missed software ownership check is not independently contained by per-context MPU regions or privilege separation. All applet interpretation, sensitive services, keys, and transport parsing execute within the same native security domain.

The Pico ARM image does not configure the MPU before untrusted execution, does not establish native privilege-separated sensitive services, and does not configure the required data-memory execution and stack protections. The older `choupi/src/main_arm.cpp` MPU code is not the RP2350 product path. The architecture record describes the default memory layout and absence of TrustZone-M/privilege separation. A software heap check and an MPU backed by the same unchecked metadata are not equivalent to independent isolation.

This does not mean an MPU alone is sufficient, nor that every software attack becomes native code execution. It means the defense-in-depth and single-failure-containment requirements are not met.

**Required remediation direction:** either implement and test an independent containment architecture or explicitly reduce the claimed attack level through a user-approved requirements decision. Demonstrate containment by disabling individual software checks and by fault injection; a design assertion is insufficient.

### K-04 — High: secure update, authenticated firmware, and production transition requirements are unmet

**Classification:** source-confirmed missing security architecture; substantial portions are explicitly accepted platform residual risk.  
**Requirements:** `UPD-01` through `UPD-08` as applicable, `PRV-01`, `PRV-03`, `HW-09`/`HW-10`/`HW-11`, lifecycle and recovery requirements.  
**Impact:** no authenticated update chain, anti-rollback/revocation system, or irreversible issuance transition is established. The USB reset interface and CDC line-coding path can enter BOOTSEL; with platform lockdown out of scope, host USB access can lead to firmware replacement or flash access.

The project does intentionally ship the factory SCP03 key `40 41 … 4F` under product `INV-12` and `GP-01`. That is a provisioning credential, not by itself a hardcoded-test-key vulnerability. Authenticated `PUT KEY` replacement is an implemented control. The problem is the absence of an irreversible production/personalization state that establishes the rest of the update and debug boundary.

Residual-risk acceptance of BOOTSEL, SWD, OTP lockdown, and secure boot must be stated prominently to users. It cannot make the applicable `UPD`/`PRV` requirements pass or support a CMB-2/release claim.

### K-05 — High: entropy/DRBG assurance is inconsistent across security-sensitive consumers

**Classification:** source-confirmed heterogeneous design; missing unified assurance.  
**Requirements:** `CLIB-02`, `CRY-01`/`CRY-02` family, `SEC_INV_013` assurance, Section 25 random/vector evidence.  
**Impact:** predictability is **not** demonstrated. The defect is the lack of a single assessed health-test, DRBG, reseed, and failure policy for all key generation, challenges, signature nonces, and blinding consumers.

`choupi/src/native_random.cpp` contains an explicit TRNG path with repeated/all-equal sample checks, SHA-256 conditioning, and deadlines, plus CTR_DRBG handling that advances state before output and reseeds from platform entropy. These are positive controls. Other paths use `get_rand_32()`/`pico_rand` directly, including SCP03 challenges, RSA blinding, EC, and PQC-related operations. The reviewed evidence does not establish that every path shares equivalent SP 800-90A/B health, reseeding, state-destruction, and failure semantics.

**Required remediation direction:** document one entropy architecture, route sensitive consumers through assessed interfaces, define reseed and catastrophic-failure behavior, and test reset, tear, low-entropy, and error-injection cases. Statistical output tests alone cannot establish unpredictability.

### K-06 — Medium: load-only libraries do not run static-array initialization

**Classification:** source-confirmed call-path omission; primarily conformance/availability unless a stronger exploit is shown.  
**Requirements:** CAP static initialization and installation family, notably `CAP-14`, and lifecycle validity across installation/execution.  
**Impact:** a package loaded as a pure library, without an applet installation, can retain uninitialized static arrays. Library clients may observe incorrect state or fail.

`src/cap_load.cpp:1273-1367` validates and commits a loaded CAP in `finishLoad()` but does not call `initializeCapStaticArrays()`. The identified caller is `installAndMakeSelectable()` at `src/cap_load.cpp:1370-1587`, where static arrays are initialized after package/owner resolution and within the runtime-owned persistent transaction. Thus loading a library alone does not follow the required initialization path. The dedicated test `tests/integration/load_only_static_vpcd_test.py` exists but was not run here.

**Required remediation direction:** define exactly when static initialization becomes durable for library-only packages, invoke it on that path with rollback-safe failure semantics, and test load-only use by another package, failed initialization, reset recovery, replacement, and deletion.

### K-07 — Medium: runtime-owned install transaction changes applet-visible transaction semantics

**Classification:** source-confirmed semantic mismatch; failed-install rollback is a mitigating control.  
**Requirements:** `INST-02`, `TX-06`, `TX-23`, Java Card API transaction expectations.  
**Impact:** applet `install()` cannot behave as though it starts outside a transaction. It sees nonzero depth, cannot begin its own transaction, and cannot commit or abort the runtime-owned outer transaction. This can break otherwise valid applets and alter recovery behavior.

`installAndMakeSelectable()` begins a persistent transaction before static initialization and `install()`. Runtime begin sets a global active flag and marks it non-applet-owned (`choupi/src/jc_handlers/flashmemory.cpp:718-827`). Applet begin fails whenever a persistent transaction is active. `getTransactionDepth()` observes the global active state, while applet abort/commit require applet ownership and therefore reject operations on the outer transaction.

The outer runtime transaction is valuable: failed installation can roll back partial persistent allocations. Ordinary process/select/deselect paths also explicitly detect and abort applet-owned abandoned transactions (`choupi/src/main.cpp:2563-2632`, `2671-3009`). The finding is specifically the install-visible semantics, not a claim that abandoned transactions are universally ignored.

**Required remediation direction:** separate required runtime installation atomicity from the applet-visible Java Card transaction state, or specify and implement an allowed nesting model. Add install tests for depth, begin/commit/abort, exceptions, transient arrays, static initialization, and tears.

### K-08 — Medium: the declared method return type is not checked against the executed return instruction

**Classification:** source-confirmed missing Option B runtime counterpart.  
**Requirements:** `BCV-18`, Section 7.1, `SEC_INV_018` admission assurance.  
**Impact:** malformed bytecode can execute `areturn`, `sreturn`, `ireturn`, or `return` without comparison to the Descriptor-declared method result. Typed pops and typed callers often cause a later failure, limiting demonstrated impact, but that is not equivalent to enforcing the target method contract.

`choupi/src/jc_bytecodes/bc_return.cpp:58-213` records the actual `ReturnKind`, obtains the actual value, pops the frame, and pushes the return value to the caller. There is no comparison against a resolved declared return type before frame transition. The existence of `recordMethodReturn()` does not itself perform the required validation.

**Required remediation direction:** resolve the method declaration once in the validated metadata and check actual return kind against it on every return path, including root calls and sensitive results. Publish the BCV-by-BCV runtime mapping and add cross-product tests for mismatched declaration, opcode, and caller use.

### K-09 — High availability risk: unauthenticated SCP03 failures permanently lock card management

**Classification:** source-confirmed deliberate departure; user-accepted residual availability risk.  
**Requirements:** `SRX-03`, `GP-03`, `RES-20`, availability and security-reaction requirements.  
**Impact:** an unauthenticated host can submit ten bad EXTERNAL AUTHENTICATE cryptograms, permanently lock card management, and erase the stored keyset. Recovery requires empty-card reflash/reprovisioning.

The implementation durably charges failed attempts before comparison, satisfying an important `SEC_INV_022` design property. Charging is not the problem. The permanent unauthenticated reaction contradicts the v3 requirement that pre-authentication input cause at most temporary reactions. The user explicitly accepted this departure on 2026-11-30; it must remain visible as an availability limitation, not be relabeled compliant.

### K-10 — Medium: applicable CCID termination and session-policy behavior is incomplete

**Classification:** source-confirmed omissions plus missing end-to-end evidence.  
**Requirements:** `CCID-04`, `CCID-05`, `CCID-10`, `CCID-12`, `T1-09`, `SEC_INV_024`, `SEC_INV_012`.  
**Impact:** interrupted or stalled host interactions may not reliably terminate every command/session state intended by the interface event.

Positive controls include CCID length/type/slot/reserved-field validation in `src/ccid_rx_framing.hpp`, bounded dispatch and response buffers in `src/ccid_device.cpp`, and power-on/off handling that clears selection, secure-channel, CAP-transfer, and pending-response state. SELECT also resets applicable session state.

However, the reviewed ABORT handling responds with SlotStatus without a complete class-request plus bulk-abort state machine. No complete suspend/resume security policy was identified. Time-extension servicing exists during long operations, but there is no overall authenticated-session inactivity deadline spanning commands. Consequently a stalled host can retain a session beyond a defined total policy. These paths need race and state-machine acceptance, not only parser tests.

### K-11 — Medium: persistent secrets and obsolete copies lack physical confidentiality and rollback protection

**Classification:** source-confirmed architecture limitation; explicitly documented residual risk.  
**Requirements:** `MIE-03`, `NVM-03`, `CRY-12`, `LIFE-11`, `SEC_INV_013`, `SEC_INV_016`; physical-attacker limitations.  
**Impact:** Java Card keys, PIN material, and the SCP03 keyset are stored as plaintext in flash-backed records with CRC-based integrity rather than authenticated encryption. Superseded records can remain in journal or old COW storage until reuse. A flash reader or modifier is outside the software-only API controls.

CRC is appropriate for accidental corruption detection and commit validation, but supplies neither secret confidentiality nor adversarial integrity. Fallback to a prior committed snapshot is valid recovery from an interrupted publication; it is not an anti-rollback counter against deliberate flash manipulation. These distinctions are correctly reflected in parts of the architecture documentation and should be preserved.

### K-12 — Medium/low: normal deletion-enabled code contains unconditional diagnostic output

**Classification:** source-confirmed production diagnostic-output concern.  
**Requirements:** `MEM-19`, development/diagnostics separation, product `INV-24`; related `DEV` requirements.  
**Impact:** requesting object deletion emits package and applet/owner identifiers. This is not shown to expose keys or applet data, but normal builds are supposed to omit diagnostic collection/output.

`choupi/src/jni.cpp:2153-2162` unconditionally calls `fprintf(stderr, "OBJECT_DELETION:REQUEST ...")` under `CHOUPI_ENABLE_OBJECT_DELETION`. Object deletion is required ON in normal builds, so this is not confined to a diagnostic profile. Other prints in the codebase are gated or required failure/acceptance output and should not be indiscriminately classified as secret leaks.

**Required remediation direction:** remove the output from the normal path or classify and gate it under the diagnostics contract. Verify the exact normal UF2 with `tools/test-no-debug-traces` as required by `tests/README.md`; source gating alone is not release evidence.

### K-13 — Plausible lifetime risk: 16-bit handles rely on complete invalidation rather than generation checking

**Classification:** plausible defect/missing proof, **not** a confirmed stale-reference exploit.  
**Requirements:** `SEC_INV_004`, `SEC_INV_005`, `SEC_INV_016`, deletion and garbage-collection families.  
**Impact:** if any stale root survives deletion/reuse or a missed cache invalidation, a handle can refer to a different object because lookup has no generation component.

`choupi/src/jc_types/jref_t.hpp:37-103` defines a tagged 16-bit handle with array discrimination and offset but no generation. Allocation in `choupi/src/heap.cpp` reuses empty handles. Lookup in `choupi/src/heap.cpp:2694-2765` bounds-checks the local handle table and rejects null slots, but does not compare a generation. Safety consequently depends on complete reachability walks, persistent/volatile root invalidation, CAP/store revisions, proxy cleanup, and cache flushing.

This design can be safe if those invariants are complete, and the source contains many such controls. No new end-to-end stale-handle authorization bypass was established. Required evidence is adversarial deletion/reallocation across stack, locals, statics, fields, foreign references, SIO proxies, transactions, reset/recovery, and GC. A generation or equivalent identity check would reduce reliance on exhaustive root walking but is a design choice, not the only permissible fix.

### K-14 — Medium: resource isolation, side-channel evaluation, and reaction coverage are not established

**Classification:** missing mechanisms and evidence.  
**Requirements:** `COV-01`–`COV-06`, `RES` family, `SRX` family, `SEC_INV_017`, `AT-34`, Sections 13 and 25.  
**Impact:** one applet may affect another through heap/GC/CPU pressure or observable shared-resource behavior; reaction paths may themselves create denial of service. No concrete cross-applet secret extraction is claimed here.

The immutable 3,600,000,000 μs ordinary-applet execution budget in `choupi/src/interpretor.cpp:50-60`, `454-510`, the 5 s install budget, bounded frames, and bounded storage structures are useful availability controls. They are not per-owner quotas and do not establish fairness, bounded native loops, GC completion, or absence of non-colluding-applet side channels. Colluding-applet covert channels may be accepted by policy; non-colluding side channels still require the specified measurements.

### K-15 — Policy hazard: GCM no-IV behavior restarts with the same zero nonce

**Classification:** source-confirmed behavior; API-conformant overload, security policy gap.  
**Requirements:** `CLIB-10`, `CRY-17`, application key/nonce requirements.  
**Impact:** repeated encryption under one key with the same nonce destroys GCM's nonce assumptions and can compromise confidentiality and authenticity.

`choupi/src/native_cipher.cpp:1094-1146` uses a static 12-byte zero IV for the no-IV mode and restarts with zero IV after finalization. The no-IV Java Card overload is not itself an implementation nonconformance, and applet-supplied IV APIs cannot generally guarantee global nonce uniqueness. Therefore this must not be misreported as “zero IV equals an API bug.” It is nevertheless a real product/application nonce-management hazard. If applet callers are responsible for uniqueness, state that limitation and test correct explicit-IV usage; if the platform claims prevention, persistent counters or another construction are needed.

`verifyTag()` uses a fixed-length comparison and SensitiveResult recording, and applet-facing plaintext before tag verification is allowed by the stated `CRY-15` scope. Internal platform consumers must still authenticate before using plaintext.

### K-16 — Latent helper defect: APDU response chaining trusts an undersized output buffer in one branch

**Classification:** latent source defect, not a demonstrated reachable overflow in current callers.  
**Requirements:** APDU/memory-safety robustness; relevant to `SEC_INV_009` if exposed by a future caller.  
**Impact:** conditional native overwrite if a caller supplies `output_capacity < remaining < expected_length`.

`ShortApduResponseChain::take()` in `src/short_apdu.hpp` chooses `remaining` when `remaining < expected_length`, without ALSO bounding that branch by `output_capacity`. Current identified callers in `src/ccid_device.cpp` and `choupi/src/main.cpp` provide capacity based on response buffers sized for the maximum chain, so no current overflow was established. The existing unit test at `tests/unit/short_apdu/short_apdu_test.cpp:133-152` uses adequate chunks and does not exercise the undersized case. The helper should nevertheless have the simple capacity check and a negative unit test before reuse.

### K-17 — High assurance gap: Section 25 evidence does not support release

**Classification:** missing evidence across parser coverage, testing, fuzzing, tear testing, fault injection, leakage, vectors, static analysis, quotas, cross-context behavior, and exact-image diagnostics.

Even a defect-free snapshot would fail the current release process without this evidence. Here it compounds known defects. Section 5 below gives the gate-by-gate assessment.

### K-18 — Medium: APDU logical-channel and chaining CLA bits are never validated in dispatch

**Classification:** source-confirmed missing validation.  
**Requirements:** `APDU-04`, `APDU-05`, `APDU-07`, `FW-21`, `SEC_INV_021`.  
**Impact:** channel-scoped applet authentication or session logic can be reached from a different channel number than the applet observes.

`route_ccid_apdu` (`src/ccid_apdu_route.hpp:85-118`) routes purely on CLA value and INS; it never inspects the logical-channel bits of the CLA byte. There is no MANAGE CHANNEL (INS 0x70) handler anywhere in `src/` or `choupi/src/`. A command with CLA `0x01`, `0x12` or `0x4x` (channels 1–19) — or the invalid CLA `0xFF` — is delivered to the applet selected on the basic channel, while `APDU.getChannel()` inside the applet reports channel N. The chaining bit (CLA `0x1x`) is likewise not rejected: the first block of an intended chain is processed as a complete command. Given the single-channel, fully-buffered design this is applet-logic confusion rather than direct cross-channel data disclosure, but the platform must either reject non-basic CLA encodings or implement the channel semantics it reports to applets. The `apdu_cla.hpp` helpers (`cla_channel`, `is_chaining_cla`, `is_secure_messaging_cla`) exist but are used only by the Java Card API surface (`choupi/src/jni.cpp:1534-1550`), not by dispatch.

### K-19 — Medium: PUT KEY failure-restore path ignores `fs_erase`/`fs_write` return values

**Classification:** source-confirmed unchecked failure path.  
**Requirements:** `NVM-01`, `GP-07`, `SEC_INV_015`.  
**Impact:** after a failed keyset replacement the host can be told `0x6581` (key rejected) while the store subsequently publishes the new keyset.

In `src/scp03.cpp:630-652`, when the durable commit of a new keyset fails, the code attempts to restore the previous keyset with `(void)fs_erase(...)` and `(void)fs_write(...)`. If that restore write also fails, the RAM overlay still holds the *new* keyset while the host received a failure response; the next APDU-end `fs_sync` (`src/ccid_device.cpp:1428`) would then publish the keys the host was told were not stored. The probability is low (identical record size, both writes would have to hit degraded flash), but this is exactly the "callers handle every failure" case `NVM-01` requires. Every other persistent-write caller in `choupi/src/jc_handlers/flashmemory.cpp` routes through `throw_persistent_write_status`/`write_persistent_tag_or_throw`.

### K-20 — Medium: references to aborted-transaction objects escape the nulling sweep across contexts

**Classification:** source-confirmed documented shortcut; spec deviation.  
**Requirements:** `TX-26`, `TX-16`, `SEC_INV_004`, `SEC_INV_005`.  
**Impact:** an in-RAM reference to a transaction-created object can remain dereferenceable after the transaction aborts, contrary to JCRE §7.6.3 ("references… behave as null").

`choupi/src/context.cpp:537-560` (`on_applet_transaction_end`) nulls aborted-transaction references only via `getStack().nullReference(...)` and `nullTransientReferences(...)` of the *allocating* context, with the explicit comment `shortcut: bytecode, makeTransient* and buildKey allocations are tracked, and only this context's stack is scanned (inventory G28)`. The persistent record is erased by `rollback_persistent_writes` (`jc_handlers/flashmemory.cpp:399-407`), so flash-side reads fail closed; but a reference handed to another context before the abort (e.g. stored into a different context's RAM-resident array or retained structure) survives as a live reference to reclaimed storage. The GC-completeness gates (`heap.cpp:2549-2574`) limit but do not eliminate the window.

### K-21 — Medium: no power-up or on-demand known-answer self-tests

**Classification:** source-confirmed missing mechanism.  
**Requirements:** `CLIB-01`, `CRY-19`, `SEC_INV_015`.  
**Impact:** a corrupted primitive (bad build, bit-rot flash page, faulted AES table) silently produces wrong ciphertext/keys from power-up with no detection.

No self-test or KAT code exists anywhere in `choupi/src/` (grep for `selftest|known answer|KAT` returns nothing); `CMakeLists.txt:252-320` compiles a hand-picked subset of mbedtls files and never `selftest.c`. `CLIB-01` is MAND for every enabled algorithm.

### K-22 — Low: unvalidated legacy store path and PC `--resume` bypass

**Classification:** latent/dead code (firmware) and developer-tool exposure (PC).  
**Requirements:** `LOAD-08`, `CAP-25`.  

`src/cap_store.cpp:786-812` defines legacy compatibility functions (`cap_store_write` writes package 63 with a hardcoded AID, **no validation at all**) with zero firmware callers — dead code that should be deleted before someone wires it up. The PC host build's `--resume` mode (`choupi/src/main_pc.cpp:2298-2320`) stores a caller-supplied CAP image without `validate_cap_code`/`validate_cap_control_flow`; it is a developer/CI tool only, but any test result obtained via `--resume` exercises an unvalidated image and must not be used as admission evidence. Relatedly, boot-time package restore (`cap_load.cpp:1821-1831`, `1856-1861`) deliberately re-runs only the structural validation, not the control-flow pass — safe only because every executable instance must already have passed the INSTALL-time re-check; that coupling should be stated where the shortcut lives.

### K-23 — Low/medium: residual crypto-layer weaknesses

**Classification:** source-confirmed, individually bounded.  
**Requirements:** `CLIB-03`, `CLIB-06`, `CLIB-08`, `CLIB-12`, `CRY-01`.  

- `KeyPair.getPublic()` returns the *private* key reference and vice versa (`choupi/src/native_ec_keypair.cpp:584-595`) — deliberate per the CAP method-token swap, but fragile: if the token mapping is ever corrected, accessors would hand out private keys. Add a defensive assert.
- PACE-GM key agreement uses `mbedtls_ecp_muladd`, which mbedTLS itself documents as not constant-time with a private scalar (`native_ec_key_agreement.cpp:299-306`; `ecp.c:2765-2787`). Disabled in the `baseline` profile, enabled under `key_agreement_ec_pace_gm`.
- RSA-OAEP is hard-wired to SHA-1 as hash/MGF1 (`native_rsa_cipher.cpp:98-120`).
- PKCS#1 v1.5 unpadding has a data-dependent separator scan (`while (result[separator] != 0)`, `native_rsa_cipher.cpp:303`) and a short-circuit on the type byte — the *status* is uniform (no APDU oracle, `CLIB-08` status-level met) but timing is not.
- No key-pair consistency verification after generation (no sign-then-verify or `d·e ≡ 1` re-check) despite otherwise sound prime generation (`native_ec_keypair.cpp:236-255`), leaving `CLIB-03` partial against generation-time faults.

### K-24 — Low: documentation diverges from implemented behavior in both directions

**Classification:** documentation defects; some hide strengths, some hide residual risk.  
**Requirements:** `TRM-08`, `TRM-13`, `TX-21`, `TX-24`, `NVM-02`.  

`docs/security/architecture-security.md` §3.1 claims array release and transaction undo do not wipe, but the code does: `JCVMArray::release` zeroes the backing (`choupi/src/jcvm_types/jcvmarray.hpp:48-59`), before-images are wiped (`flashmemory.cpp:126-136`), and `WipeBytesOnExit` covers exception paths. The doc understates implemented controls and misleads reviewers. Conversely, `Util.arrayCopyNonAtomic` is *atomic across power loss* in this implementation (writes go to the RAM overlay; publish replaces the whole record via one journal entry — `pico_filesystem.cpp:2805-2870`), which is stronger than the "potentially partial" documented semantics of `TX-21`. The implemented behavior should be documented as the product's NVM-02 granularity statement rather than left implicit.

### K-25 — Low: Descriptor-less packages execute and bypass declared-static-type validation; the source comment claims otherwise

**Classification:** source-confirmed gap in an Option-B runtime counterpart, with an inaccurate safety comment.  
**Requirements:** `BCV-22` (runtime counterpart), `BCV-14`, Section 7.1 static-access row, `SEC_INV_018`.  
**Impact:** confined to an applet confusing its *own* statics (width reinterpretation within the primitive region); no cross-context or memory-safety consequence, because the reference/primitive region split and slot bounds in `validateStaticSlot` are Descriptor-independent.

`validateDeclaredStaticType` (`choupi/src/jc_handlers/jc_static.cpp:76-156`) makes no declared-type claim when the Descriptor is absent (`:84`), commenting that "the method-boundary policy separately rejects execution without it". That is incorrect: `find_from_offsets` (`src/cap_method_body_bounds.hpp:112-163`) exists precisely to bound method bodies by structural-table enumeration when the Descriptor is omitted (standard GPPro LOAD omits it), so Descriptor-less packages are loadable *and* executable. Without a Descriptor, `getstatic_b`/`putstatic_s` can reinterpret a static written at another width — the stored-value type check (`validateStaticPrimitiveType`, `:60-69`) only fires for previously persisted values, not initial-image reads. Fix the comment and either require a Descriptor for packages that execute static access, or accept and document the self-limited reinterpretation.

### K-26 — Medium: persistent secrets have no physical erasure — journal and COW design retains old key bytes by construction

**Classification:** source-confirmed mechanism; extends `K-11`/`MIE-03`/`NVM-03` with the precise residue model.  
**Requirements:** `CRY-08`, `CRY-12`, `LIFE-10`, `LIFE-11`, `NVM-03`, `SEC_INV_016`.  
**Impact:** a physical flash reader can recover deleted or overwritten key material after `clearKeyBytes`, key updates, and package deletion — from the base snapshot, the inactive COW slot, and every committed intermediate value in the journal region. No new attacker class (the same reader already gets current plaintext, `K-11`); the residue extends the window for image-rollback attacks.

Three mechanisms, all verified in `src/pico_filesystem.cpp`:

1. **Journal entries carry full record contents.** `fs_commit_tag` (`:3048-3101`) and the sync path (`persist_overlay:888`) append entries containing the *complete new value* of the changed tag (`JournalPacker::add(exists, tag, tag_length, data, length)`, `:3074-3082`). Every committed key update therefore leaves its full bytes in the active slot's journal region, and they accumulate until the journal fills.
2. **The inactive COW slot survives a full generation.** A full snapshot (`persist_overlay:893-958`) erases the *opposite* slot (`flash_range_erase`, `:426`) and writes the new snapshot there, header last. The previously active slot — old snapshot plus all its journal entries — remains physically intact until the *next* full snapshot erases it. Boot fallback deliberately retains and can re-publish the older slot (`fs_init:2989-3003`), so this retention is a deliberate tear-safety feature that simultaneously defeats secure deletion.
3. **`fs_erase` is a logical tombstone.** `fs_erase` (`:3395-3424`) sets `kOverlayDeleted` in the RAM overlay; the underlying flash record bytes survive until compaction plus a snapshot switch. Package deletion (GP DELETE) follows the same path.

`clearKeyBytes` (`choupi/src/native_key.cpp:342-354`) writes a zero record through `writePersistentField_Array_Byte`; that is logically effective for every API read immediately (reads resolve through the overlay), but none of the three stale copies above is ever scrubbed. There is no secure-erase API and no post-compaction scrub pass. `LIFE-10`/`LIFE-11`/`CRY-08` are met only at the logical layer.

### K-27 — Low (latent): ROM-package static fields skip declared-type/width validation; currently unreachable, one line closes it

**Classification:** source-confirmed latent gap in the ROM trust model.  
**Requirements:** `FW-11`, Section 7.1 static-access row, `BCV-16` runtime counterpart.  
**Impact:** if any future ROM package exports a mutable static, uploaded code could `putstatic_s` into it with per-field width checks skipped (`validateDeclaredStaticType` returns early for non-dynamic target packages, `jc_static.cpp:76-78`), clobbering the adjacent static slot. Today the path is dead: the ROM mask generator exports only non-final public/protected statics (`rommask/ExportComponentFromJCA.java:124-138`) and the javacard-api sources contain no non-final public static fields, so LOAD's `static_field_count` bound (`src/cap_load.cpp:1004-1007`) is 0. The structural fix mirrors the existing InstanceFieldref rejection (`src/cap_load.cpp:950-957`): reject external `StaticFieldref` targeting non-dynamic packages at LOAD. Related defence-in-depth gap in the same trust family: `owner_pin_instance` (`choupi/src/native_owner_pin.cpp:45-52`) accepts any non-null resolvable instance without a class check — mitigated because the natives are reachable only through ROM Java bodies behind uploaded-caller `invokevirtual` receiver checks (`bc_invoke.cpp:541-568`), so a hostile receiver would have to be a genuine `OwnerPIN` subclass with the matching flat field layout.

---

## 3. All 24 fundamental security invariants

The status column is the independently recomputed tracker status; the assessment column is this review's source/evidence judgment. No invariant is recorded `pass`.

| Invariant | Tracker | Review assessment |
|---|---|---|
| `SEC_INV_001` private cross-context read | **fail** | Confirmed static-reference owner laundering (`K-01`), with prior private-read reproduction and user deferral. |
| `SEC_INV_002` private cross-context modification | **fail** | Same provenance failure defeats the ownership distinction used for object access; do not reduce this to read-only metadata. A separate new write exploit was not run. |
| `SEC_INV_003` no arbitrary native execution | partial | Uploaded `impdep1`/`impdep2` are rejected and native dispatch is constrained. No arbitrary native execution was found, but hostile native/API and malformed-CAP coverage is incomplete. |
| `SEC_INV_004` no forged reference/identity | partial | Typed words and owner tags are strong controls, but `K-01` creates a false current-owner identity. Handle lifetime also depends on complete invalidation. |
| `SEC_INV_005` valid/live/authorized accesses | partial | Bounds, null, array/instance, and class checks exist; library statics violate authorization, and stale-handle coverage remains incomplete. |
| `SEC_INV_006` authorized executable regions | partial | Dynamic-package body bounds and code publication/revision controls exist. Full untaken-path and exact private-entry validation is not established, especially without Descriptor. |
| `SEC_INV_007` valid control-flow destinations | partial | Taken branch and handler instruction-boundary checks, frame limits, and rejection of uploaded `jsr`/`ret` are implemented. Complete control-flow and exception-path coverage remains unproven. |
| `SEC_INV_008` applet cannot modify trusted VM metadata | not-assessed | Native opcodes are gated and metadata APIs are bounded, but there is no complete metadata writability inventory or independent memory barrier. |
| `SEC_INV_009` malformed input cannot corrupt native memory | partial | Framing, bounds, overflow, and typed checks are widespread. Fuzz/sanitizer release evidence and complete malformed-CAP/interpreter coverage are absent. |
| `SEC_INV_010` secure state after power interruption | partial | Journals, generations, snapshots, rollback, and fail-closed recovery are implemented. Every write/erase/recovery boundary and physical tear class is not covered. |
| `SEC_INV_011` transient secrets safe from reuse | partial | Improved wiping of arrays, native temporaries, transaction records, and response buffers. Stack/heap/context and all reset/reuse paths still need complete proof. |
| `SEC_INV_012` no privilege gain through transitions | partial | Reset/deselect and SensitiveResult clearing exist, but ABORT/suspend/session termination is incomplete and all exception/context combinations are not covered. |
| `SEC_INV_013` crypto secrets only via authorized interfaces | not-assessed | API authorization exists; plaintext flash copies, native shared domain, and incomplete secret-lifetime evidence prevent a broad claim. |
| `SEC_INV_014` one failed check does not compromise platform | not-assessed | No independent MPU/privilege containment or mutation/fault proof. Software layers alone have not established this property. |
| `SEC_INV_015` security failures fail closed | partial | Persistent recovery fails closed, invalid code is unpublished, and many argument errors throw. Not every native, persistence, or transport failure path has negative evidence. |
| `SEC_INV_016` deletion cannot expose former private data | partial | Package/proxy/reference cleanup and some wiping exist. Obsolete flash copies remain and handle-reuse/root-walk evidence is incomplete. |
| `SEC_INV_017` resource exhaustion cannot violate boundaries | not-assessed | Execution/storage bounds help, but per-owner quotas, GC/native exhaustion, side channels, and security-preserving reactions are unproven. |
| `SEC_INV_018` executable content passes selected admission architecture | partial | Structural/linkage validation occurs before LOAD commit and again at INSTALL/restore. Option B lacks a complete published runtime mapping; `BCV-18` is a concrete omission. |
| `SEC_INV_019` decisions remain valid across lifecycle | partial | CAP revision invalidation, import resolution, dependency checks, and registry recovery exist. Library statics, library initialization, deletion/tear, and update gaps prevent a pass. |
| `SEC_INV_020` recovery grants no extra privileges | partial | Recovery validates storage and reconciles registry/package state. No new recovery privilege bypass was found; rollback/fault/update and all recovery-boundary evidence is missing. |
| `SEC_INV_021` transport cannot corrupt/reroute/bypass | partial | CCID framing and APDU route authorization are implemented. No routing bypass was found; exhaustive fuzzing, ABORT/reset races, and native-memory evidence remain absent. |
| `SEC_INV_022` authentication charged durably before result | partial | OwnerPIN and SCP03 durable-before-compare designs are present and are major controls. All Java/native sequencing, reset/tear cases, and `AT-46` acceptance remain incomplete. |
| `SEC_INV_023` one fault cannot reverse security decision | **fail** | RSA-CRT lacks result verification; duplicate SensitiveResult storage alone is not fault proof. Applicable single-fault simulation is not assessed. |
| `SEC_INV_024` every reset/deactivation terminates required state | **fail** | Important power/reset clearing exists, but applicable interface events and complete CCID ABORT/suspend/session semantics are not established. |

---

## 4. Requirement-family assessment

Counts below are for requirement records excluding the 24 invariants. “Pass” means a tracker evidence status, not an independently rerun acceptance result.

| Family | Pass / partial / fail / not-assessed | Assessment |
|---|---:|---|
| APDU (25) | 2 / 6 / 0 / 17 | APDU state, length, range, output, GET RESPONSE chaining and wiping controls exist. Logical-channel features are conditionally absent; all parser/State/race acceptance is not complete. |
| API (17) | 1 / 8 / 0 / 8 | Native APIs perform many argument, transient-event, and key checks. Complete API security mapping and return/install transaction semantics remain open. |
| ASY (9) | 0 / 0 / 0 / 9 | Asynchronous interrupt, DMA, callback, fault-handler and native-unwind requirements are unassessed. USB work deferral is a useful partial control; multi-core `ASY-08` is non-applicable. |
| AT (62) | 3 / 5 / 0 / 54 | The acceptance catalogue is mostly unassessed. Existing suites are useful but cannot establish catalogue-wide acceptance. |
| BCV (35) | 11 / 5 / 0 / 19 | Structural checks cover many properties; no full Option B mapping and no declared-return-type check. |
| CAP (33) | 8 / 22 / 0 / 3 | Broad component, linkage, import, Class/Export, and code-bound controls. Descriptor-free exact entries, hostile combinations, and load-only initialization remain open. |
| CCID (16) | 1 / 2 / 0 / 13 | Hostile parser checks and power reset controls exist; ABORT, suspend/resume, deadlines, and race acceptance are missing. |
| CL (8) | 0 / 0 / 0 / 8 | Contactless functionality is not implemented; conditional protocol requirements are non-applicable, not failures. |
| CLIB (15) | 0 / 5 / 3 / 7 | RNG architecture, RSA-CRT verification, and a further library requirement fail; GCM tag comparison/wiping improvements are present. |
| COV (6) | 0 / 0 / 0 / 6 | No quantitative non-colluding-applet covert/side-channel evidence. |
| CRY (25) | 4 / 3 / 0 / 18 | mbedTLS use, key validation, wiping, and several known-answer controls; full vectors, fault/timing, nonce, and entropy evidence absent. |
| DEV (22) | 2 / 4 / 1 / 15 | Tooling and review discipline exist; release static-analysis/toolchain evidence and normal-image diagnostics remain incomplete. |
| FLT (8) | 1 / 4 / 0 / 3 | SensitiveResult and some redundant behavior exist; systematic single-fault containment is not established. |
| FW (29) | 4 / 7 / 2 / 16 | Owner-aware ordinary fields/arrays and SIO proxies are real controls, but shared-library static provenance is a confirmed failure. |
| GP (8) | 2 / 2 / 0 / 4 | Factory key and PUT KEY behavior are intentional; secure-channel authorization and failure charging exist. Personalization and permanent lockout policy remain unresolved. |
| HW (14) | 0 / 0 / 4 / 10 | Hardware isolation fails; other physical/debug/boot requirements are unassessed or residual risk. |
| INST (7) | 1 / 3 / 0 / 3 | Install authorization, import closure, and rollback exist; applet-visible transaction and full install recovery semantics remain incomplete. |
| LIFE (16) | 2 / 9 / 0 / 5 | Selection/deletion/recovery controls exist; obsolete copies, issuance, deletion/tear, and update lifecycle remain open. |
| LOAD (18) | 4 / 10 / 0 / 4 | LOAD validates assembled CAP before persistence and INSTALL revalidates. Mutation, replacement, dependency, and tear evidence is partial. |
| MECH (18) | 2 / 3 / 1 / 12 | Mechanism inventory exists, but independent isolation and required mechanism evidence are not demonstrated. |
| MEM (24) | 0 / 11 / 2 / 11 | Typed/bounds checks and wiping are substantial. Native guards, normal diagnostics, secret lifetime, and memory acceptance remain incomplete. |
| MIE (7) | 0 / 4 / 1 / 2 | CRC/generation recovery is not cryptographic memory protection; plaintext persistent storage is an accepted physical residual risk. |
| MIF (4) | 0 / 0 / 0 / 4 | Multi-interface requirements are conditionally non-applicable without multiple physical/logical interfaces. |
| NVM (6) | 0 / 2 / 1 / 3 | Atomic commit/recovery controls exist, but cryptographic protection, exhaustive tear, and endurance/resource assurances are incomplete. |
| PRV (7) | 0 / 1 / 2 / 4 | Factory provisioning credential is explicit; irreversible production transition and manufacturing/test-state removal are not established. |
| RES (20) | 0 / 2 / 0 / 18 | Budgets and fixed structures are not complete quotas/fairness/reaction proof. Permanent unauthenticated lockout is an explicit availability departure. |
| RT (20) | 3 / 8 / 1 / 8 | Typed stack, bounds, invocation checks, and branch controls; one runtime requirement fails and the per-instruction matrix is incomplete. |
| SHR (12) | 4 / 1 / 1 / 6 | SIO proxies, argument marshalling, previous-context identity, and global-object store bans exist; shared-library static references break the model. |
| SRX (7) | 0 / 2 / 1 / 4 | Some failures reset sessions and fail closed. Permanent unauthenticated termination is accepted but noncompliant; reaction matrix incomplete. |
| TOOL (23) | 2 / 7 / 0 / 14 | Test clients and offline backends exist; required transport fuzzer, fault simulator, mutation harness, and quantitative infrastructure are not accepted. |
| TRM (17) | 0 / 1 / 0 / 16 | CoR/CoD clearing on important events exists; complete event matrix and residual RAM evidence are mostly unassessed. |
| TX (30) | 7 / 16 / 0 / 7 | Persistent before-images, volatile undo, non-atomic semantics, PIN exceptions, rollback generation, and aborted-allocation nulling are strong controls. Install semantics and exhaustive tear proof remain. |
| UPD (8) | 0 / 0 / 7 / 1 | No compliant secure update/anti-rollback/revocation evidence. Residual-risk decisions do not convert these failures to passes. |
| T1 (10) | 0 / 0 / 0 / 10 | Seven T1 records are non-applicable; `T1-01`, `T1-09`, and `T1-10` remain applicable and unassessed. |

### Controls that should not be lost during remediation

The following are source-supported implemented controls, although each still needs its applicable acceptance evidence:

1. **Typed execution state:** stack/local words distinguish primitives, reference values, int words, and return addresses; typed pops reject mismatches. Frame depth and saved return-address state are bounded.
2. **Reference provenance in ordinary paths:** owner metadata propagates through operands, arrays, fields, static roots, and persistence. The static-library exception is a defect in this model, not evidence that the whole model is absent.
3. **Owner-aware fields and arrays:** null, bounds, kind, receiver, proxy, and ownership checks are present. Global arrays, temporary entry-point objects, and JCRE exception objects are normally prohibited from persistent storage.
4. **SIO mediation:** shareable proxies, tagged argument marshalling, context switching, and previous-context identity checks constrain direct cross-context access.
5. **CAP admission:** LOAD validates assembled component/reference structure before persistence; INSTALL revalidates and resolves imports; restore/publication uses CRC and revision checks. External package-private virtual-method tokens are rejected by `valid_import_tokens()` in `src/cap_constant_pool_validation.hpp:35-55`.
6. **Executable-region controls:** dynamic method bodies are bounded, taken branches and handlers check decoded boundaries, and uploaded `jsr`/`ret` are rejected. This is distinct from load-time structural validation.
7. **Native dispatch:** dynamic packages cannot directly use `impdep1`/`impdep2`; imported APIs resolve through checked ROM/linkage paths and native key/class validation.
8. **Transactional memory:** before-images, volatile undo, rollback generation changes, non-atomic-operation baseline behavior, and nulling of references to aborted allocations are implemented across many factories.
9. **Authentication charging:** OwnerPIN retry state is made durable before comparison results are exposed; persistent-PIN validated state is RAM-only and outside transactions. SCP03 failed authentication is also charged before comparison.
10. **Lifecycle transactions:** ordinary process/select/deselect paths abort applet-owned transactions left open; failed install has outer rollback protection.
11. **Transport/APDU:** CCID framing validation, deferred single-command dispatch, bounded APDU buffers, route authorization, output limits, response chaining, and buffer wiping are present.
12. **Reset handling:** important power/reset paths clear selected-applet state, secure channels, CoR/CoD arrays, OwnerPIN validation where required, OneShot state, and other session state.
13. **SensitiveResult:** independent kind/value/reference storage, mismatch assertions, and an Unassigned reset state exist. This supports API semantics but does not by itself prove single-fault resistance.
14. **Crypto implementation hygiene:** native mbedTLS-backed operations, several key/type checks, constant-time comparisons, RAM temporary wiping, and final-block-bounded ISO9797 M2 unpadding are present.
15. **PUT KEY:** the keyset replacement path uses authenticated GP operations and atomic, fail-closed persistence design; the intentional factory credential should not be confused with an unreplaceable test key.

---

## 5. Applicability and scope analysis

Feature absence is not a vulnerability. Conversely, removing an interface does not remove core APDU, memory, lifecycle, or session requirements that still apply to the implemented basic interface.

| Feature/attack surface | Applicability conclusion |
|---|---|
| Logical channels and `MultiSelectable` | Unsupported in the declared profile. Channel-selection/multiselect-specific requirements are conditionally non-applicable. Basic-channel authorization, selection, reset, and APDU requirements remain applicable. |
| Contact T=0/T=1 physical transport | The CCID APDU path does not imply a separate physical smart-card contact controller. Pure wire-level T=0/T=1 mechanisms that are not implemented are conditional. Tracker marks `T1-01`, `T1-09`, and `T1-10` applicable, so their interpreter/timeout/session behavior cannot be dismissed as wholly non-applicable. |
| Contactless / ISO 14443 | Not implemented; CL protocol-specific requirements are non-applicable. Shared applet, crypto, APDU, and lifecycle controls remain assessable through CCID. |
| Multi-interface behavior | Not implemented; MIF-specific concurrency/interface-switch requirements are non-applicable. USB CDC + CCID + reset interfaces still require their own composite-device boundary analysis. |
| Array views | No supported array-view feature was established. View-specific aliasing requirements are conditional; ordinary array bounds, element types, owner propagation, and atomic bulk operations remain fully applicable. |
| Static resources / library packages | Uploaded packages and shared-library statics are implemented and security-relevant. Static field type/owner checks, initialization, persistence, GC roots, and deletion are applicable; `K-01` and `K-06` cannot be scoped out as unsupported features. |
| Extended CAP features | Only conditionally supported features may be excluded. Every extended form accepted by the parser must have corresponding bounds/linkage/runtime validation; unsupported encodings must fail safely. The supported profile, not the CAP filename, decides applicability. |
| Extended APDU | Supported up to 1022 bytes with fully buffered commands and no partial `receiveBytes()` streaming. Requirements for streaming/partial reception beyond that profile are conditional; length overflow, Le/chaining, buffer, and status behavior for the supported maximum are applicable. |
| SensitiveArrays | Unsupported. Their feature-specific requirements are non-applicable. This must not be confused with supported `SensitiveResult`, whose reset and type/value semantics are applicable. |
| Secure firmware update | Reviewed applicable requirements remain unresolved. BOOTSEL/secure-boot/OTP lockdown may be accepted platform residual risk, but that does not make authenticated update, anti-rollback, revocation, or production transition requirements pass. |
| Physical attacks/faults | CMB-0 remains mandatory. If CMB-2 or physical fault resistance is claimed, applicable fault simulation and RSA/security-decision controls are required. General-purpose RP2350 limitations can be residual risk, not evidence of resistance. |
| Side channels | Physical leakage hardening is best effort/residual risk under product scope; APDU-level timing and non-colluding-applet shared-resource channels remain in scope where tracker says applicable. CMB-4 claims require the specified leakage evaluation. |
| Hazard3 RISC-V | Outside product build, runtime, and physical gates under `SPEC.md`; no conclusion in this report relies on the RISC-V wrapper. |

The SCP03 permanent lockout, static-library firewall defect, plaintext persistent secrets, and physical lockdown limitations must be included in product security guidance. They affect deployment decisions even when the user accepts them. An attacker model that excludes physical flash access may validly prioritize logical attacks, but it cannot claim physical secure-element equivalence.

The minimum logical attacker is a host able to send arbitrary USB/CCID/APDU traffic and an authenticated issuer able to load a deliberately malicious CAP. Authentication of LOAD does not make the CAP trusted. The shared-library finding is especially important because it crosses contexts after installation rather than merely crashing the attacker's own applet.

---

## 6. Section-by-section review of the v3 document

### Section 1 — Purpose and scope

The review covers the ARM Cortex-M33 (`rp2350-arm-s`) native C++ VM and GP behavior using existing CAPs, as required by product instructions. It does not assess Hazard3 as a release product. The source implements a Java Card 3.0.5 baseline with bounded 3.2 preview PQ functionality; algorithm breadth is not itself assurance. Scope exclusions must be recorded as residual risks and not used to erase applicable logical requirements.

### Section 2 — Threat model

CMB-0 malformed/hostile logical input is mandatory and remains inadequately proven across all entry points. CMB-2 physical/fault claims fail or lack evidence in hardware isolation, secure boot/update, RSA verification, and fault simulation. Side-channel CMB-4 evidence is absent. Uploaded CAPs remain hostile after authenticated loading. The threat model must also include malicious library/client interactions, not just single-applet bytecode and direct native opcode attacks.

### Section 3 — Fundamental invariants

All 24 are assessed in Section 3 above. Four are tracker `fail`, sixteen `partial`, four `not-assessed`, zero `pass`. The confirmed `SEC_INV_001/002/023/024` failures alone preclude a claim of invariant compliance.

### Section 4 — Firewall and context isolation

Package contexts, per-package heaps, typed references, proxy-based SIO, and global-object restrictions form a coherent software model. The library static store/read path selects executing package identity rather than originating applet identity and breaks it (`K-01`). Sibling applets in a package sharing a context is intentional, not a separate cross-package vulnerability. Independent containment and full hostile multi-applet evidence are absent.

### Section 5 — CAP parsing and installation

The loader performs substantial framing, required-component, constant-pool, Class/Export, import, token, descriptor, and linkage validation. Package code is published only after validation and integrity checks. External package-private virtual-method rejection is now present, so older reports of that admission issue should not be repeated without a bypass. Load-only static initialization and install-time transaction semantics are concrete remaining gaps. More malformed-CAP and deletion/replacement testing is required.

### Section 6 — Load-time verification

The project does not implement a complete on-card type/data-flow verifier. This is not automatically noncompliant if the selected Option B architecture supplies every Tier T property at runtime before side effects and publishes the mapping. The required comprehensive BCV-by-BCV mapping is absent, and `BCV-18` is a concrete missing counterpart. Descriptor-free method bounds are conservative but do not independently authenticate every private/internal method start. Older architecture notes saying control-flow validation is not called should be checked against current source rather than copied as current fact.

### Section 7 — Runtime instruction validation

Typed operands, PC/body bounds, taken-branch decoded targets, frame limits, receiver/type checks, invocation argument counts, native dispatch restrictions, and array checks provide meaningful defense. Uploaded `jsr`/`ret` rejection removes a dangerous legacy mechanism. The missing declared-return check demonstrates why an explicit per-instruction matrix is necessary. Every opcode/failure-mode combination still requires positive and negative testing.

### Section 8 — Memory architecture and security

Persistent storage uses CRC, generation, COW snapshots, and journal groups; these detect corruption and support atomic recovery but do not encrypt or authenticate against physical modification. Transient arrays are RAM-only and excluded from transactions. Clearing exists at important reset/deselect events, and wiping has improved. The full event matrix, CCID/special-event behavior, RAM reuse, operand/native temporaries, and obsolete flash copies remain incomplete. `SensitiveResult` is supported; `SensitiveArrays` is not.

### Section 9 — Defense in depth and independent isolation

The current architecture lacks an independent per-context MPU/native privilege boundary. Software checks in a common native domain are valuable but do not prove that one disabled check is contained. Single-failure containment instrumentation and mutation results are missing. This is a substantive `SEC_INV_014` gap, not a request for redundant copies of the same owner byte.

The asynchronous-event requirements need separate treatment. Current source contains useful controls: TinyUSB's low-priority USB worker callback defers APDU parsing, flash work, allocation, and Java execution to the main loop (`src/ccid_device.cpp:1726-1737`); TinyUSB and custom CCID response handling are kept on one thread (`src/choupi_pico2.cpp:397-404`); receive and response storage are separate; and `NativeProgressGuard` prevents nested service-path re-entry (`src/native_progress_guard.hpp:3-33`). These support parts of `ASY-01` and `ASY-05` and bound some callback behavior. They do not establish interrupt-atomic context/protection changes (`ASY-02`), DMA buffer/descriptor ownership (`ASY-03`), operation-bound stale-completion rejection (`ASY-04`), reset/brown-out and fault-handler behavior (`ASY-06`/`ASY-07`), or exact native resource/context restoration for every exception (`ASY-09`). All eight applicable ASY records remain unassessed. `ASY-08` is non-applicable to the selected single-TCB-core profile; this does not make interrupts or asynchronous USB callbacks non-applicable.

### Section 10 — Transactions and persistent consistency

The implementation has one of its strongest areas here: rollback before-images, volatile undo, non-atomic-copy/fill semantics outside transaction rollback, transaction cache invalidation, PIN exclusions, and aborted-allocation reference nulling. Registry/package recovery and deletion markers are designed to maintain metadata integrity. Install transaction exposure (`K-07`) differs from applet expectations. The required exhaustive emulated and physical tear campaigns have not been established; atomic source design cannot substitute for them.

### Section 11 — Native APIs and cryptographic services

Native argument checks, overlap-safe copies, key validation, mbedTLS primitives, sensitive temporaries cleanup, and fixed-length comparisons are present. RSA-CRT result verification is absent. RNG paths do not share one demonstrated assurance argument. GCM no-IV behavior is API-conformant but hazardous under repeated use; applet-visible plaintext before verification is allowed by the stated scope, while internal consumers must authenticate first. Full Wycheproof/known-answer/negative-vector/timing and point/padding evidence is not accepted.

### Section 12 — APDU, transport, and external interfaces

The fully buffered APDU model matches the declared profile. Framing checks and output bounds are meaningful controls. No current APDU response overflow was established because callers size capacities adequately, but the helper has a latent undersized-output bug. CCID ABORT, suspend/resume policy, total secure-session deadlines, and power/reset race coverage are incomplete. Unsupported logical channels/contactless must not inflate the defect list.

### Section 13 — Resource exhaustion and availability

Execution budgets and fixed quotas bound some applet behavior. There is no complete per-owner resource accounting, fairness/GC proof, shared-channel analysis, or security reaction matrix. Permanent SCP03 lockout after unauthenticated failures is an explicit user-accepted denial-of-service departure. Availability attacks must be assessed for security-boundary effects as well as throughput.

### Section 14 — Lifecycle, provisioning, and update

Selection, deletion, package dependency checks, proxy invalidation, registry recovery, and authenticated key replacement are implemented in important paths. No new deletion authorization bypass was found. Obsolete persistent copies, load-only library initialization, irreversible production transition, secure update, anti-rollback, and revocation remain unresolved. Factory key `40..4F` is deliberate and replaceable; assess personalization rather than calling it an accidental embedded test key.

### Section 15 — Lessons from previous implementation failures

The tree has regressions for several past findings: external package-private method rejection, RAM rollback and aborted allocations, SCP03 failure resets/charging, response wiping, ISO9797 M2 final-block bounds, CAP replacement/revision, and others. These should be preserved. `AT-39` remains unassessed as a consolidated historical-vulnerability campaign. Prior review observations are leads, not current truth; this review excluded stale claims where current source showed fixes.

The published-failure classes map to this tree as follows:

| Historical lesson | Current assessment |
|---|---|
| Verified/loaded bytecode can still be ill-typed (Mostowski/Poll and related VM escapes) | Option B runtime checks are substantial but incomplete; no independent memory barrier and no complete negative matrix. |
| Verifier/linkage weaknesses can reach native execution | Import/dependency and native-dispatch controls are present; exact Descriptor-free entries and hostile-linkage evidence remain incomplete. |
| Combined fault + logical attacks bypass `checkcast`/bounds/authorization | Runtime checks exist, but systematic single-fault simulation is absent and `SEC_INV_023` fails. |
| Fault-driven control flow into data | Dynamic bytecode body/branch controls exist, but native NX/CFI and MPU protection are absent. |
| Malicious Reference Location/export metadata redirects the linker | Constant-pool/export resolution is checked against on-card data; malicious relocation/operand-type and export-manipulation campaigns still need full acceptance (`CAP-26`, `AT-50`). |
| `dup_x`/`swap_x`/frame-allocation underflow exposes frame data | Typed return addresses, stack bounds, frame limits, and invocation checks are controls; dedicated frame/underflow variants must be part of `AT-04`/`AT-39`. |
| Non-atomic API ambiguity breaks rollback | Non-atomic semantics intentionally update rollback baselines and are documented; transaction variants need tear and token-level regression evidence. |
| Crypto errors form oracles | Several constant-time comparisons and normalized exceptions exist; padding-oracle/error-timing acceptance is not established (`AT-48`). |
| Reference implementation memory/firewall bugs affect commercial cards | This native C++ implementation likewise needs sanitizers, hostile CAPs, and independent isolation; Java Card API compatibility is not a safety argument. |
| ROCA-style structured RSA generation | mbedTLS use and key checks are not independent key-structure/statistical acceptance; `AT-49` is not established. |
| Minerva nonce-length timing and EUCLEAK inversion leakage | No qualifying secret-dependent timing/EM/inversion assessment exists. Physical residual-risk acceptance does not establish `CLIB-06`/`CLIB-07`. |
| Parser overflows and transport fuzzing findings | CCID/APDU bounds and deferred processing are good controls; required sustained USB/CAP fuzzing and race testing are missing. |

The regression catalogue must test these **classes**, not only a single historical payload. In particular, `K-01` is precisely the kind of context-transition/static-access variant that an isolated one-applet test misses.

### Section 16 — Application development best practices

Application guidance is needed for nonce management, PIN use, transactions, transient clearing, key lifecycle, and avoiding shared-library static object handoff. Such guidance cannot repair platform firewall or native memory defects. Until `K-01` is fixed, marking library statics “application misuse” would incorrectly shift a platform ownership failure onto applet developers.

### Section 17 — Verification and testing strategy

Unit/integration tests, fake-flash backends, immutable CAP fixtures, physical-token procedures, normal/diagnostic build distinctions, and independent review roles are useful foundations. The current evidence does not constitute the required malicious-CAP matrix, per-instruction tests, single-failure containment, mutation campaign, exhaustive tears, or release UF2 acceptance. Historical logs must remain tied to their commit/image and not be generalized to this baseline.

### Section 18 — Formal verification

No accepted formal model/proof establishing the core firewall, transaction, or control-flow invariants was identified. Formal verification is not a substitute for hostile implementation testing, and its absence should be stated where the roadmap expects machine-checked assurance. The hand-proven ownership argument is already defeated by `K-01`, showing the need to model library calls and persistent provenance explicitly.

### Section 19 — LLM-assisted security analysis

The repository contains multiple review artifacts and tracks implementation, attack, and judgment roles. That is good process, but agreement among generated reviews is not independent execution evidence. The validation plan itself states it initially used the README without source inspection and still names baseline v2.0. Review findings need current-source confirmation and rerunnable tests; tracker agreement alone cannot close a requirement.

### Section 20 — Tools and infrastructure

Required categories include malicious CAP generation/mutation, parser and transport fuzzers, emulated flash tear/fault tools, side-channel rigs, coverage instrumentation, static analysis, and mutation testing. Their presence as scripts or test wrappers is not equivalent to a completed campaign. `TOOL-19`, `TOOL-21`, and `TOOL-22` are examples of applicable unassessed critical/high tools for transport fuzzing, fault simulation, and security-check mutation.

### Section 21 — Security acceptance catalogue

Only 3 of 62 AT records are pass, five partial, and 54 not-assessed. Important unassessed cases include `AT-18` power interruption/recovery, `AT-39` historical regression, `AT-46` PIN anti-tearing, `AT-48` crypto negative vectors/point validation/padding-oracle resistance, `AT-51` single-fault simulation, and `AT-52` combined CMB-0…CMB-2 acceptance. `AT-34` physical side-channel residual-risk marking does not remove applicable APDU timing work.

### Section 22 — Traceability

The YAML/tooling structure and human applicability review provide broad coverage of requirements and explicit SEC_INV mapping. Weaknesses are evidence freshness and breadth, not absence of a tracker. A record citing source plus an old log is not automatically a release pass. The validation plan's v2.0 label should be reconciled with v3 so that new/changed v3 gates are not accidentally omitted.

The mechanism inventory must also record dependencies and independent fallbacks, not only names and source links. Typed references, object bounds, and owner checks that all consume the same corrupted metadata are not independent containing layers. The reviewed MECH records are mostly not-assessed/partial, `MECH-02` fails, and `MECH-06` is absent as an independent MPU/context-region mechanism. Normative SPEC sources must be checked against the actual JC 3.2/target editions; v3 itself leaves GP/JCVM clause references marked TBC, so the Section 25 clause-level release check remains open. Threat-to-test links should include the confirmed library-static path and ASY/COV/FLT additions, not just earlier single-applet cases.

### Section 23 — Secure implementation practices

The project has wrappers, fixtures, build modes, source review discipline, and security regression requirements. Normal-build diagnostic output in `K-12`, incomplete static-analysis/release records, and the remaining user-deferred firewall violation prevent a development-practice pass. No source remediation was attempted in this review.

### Section 24 — Implementation/evaluation roadmap

The appropriate order is: fix the concrete cross-context ownership failure; complete Option B/runtime inventory; close transaction/library initialization issues; add RSA and entropy controls; decide whether independent isolation/update are product requirements or explicitly reduced claims; then perform quantitative campaigns on the exact release image. Extensive low-level new tests before correcting `K-01` would only reconfirm an already-known release blocker.

### Section 25 — Release security acceptance criteria

The following gates are **not satisfied by the reviewed evidence**:

| Gate | Result |
|---|---|
| Pre-authentication parser coverage ≥95% lines and ≥90% branches, every uncovered branch justified | No accepted current per-parser report meeting both thresholds and the uncovered-branch justification requirement. This applies to CAP, CCID, APDU and secure-channel parsers, plus any applicable T=1/ISO 14443 parser. |
| Every security check positive and negative tested | No complete security-check inventory with linked bidirectional tests. |
| Every opcode/failure combination | No complete matrix/acceptance result; return-type check itself is missing. |
| Critical mutants 100% killed/attributed; overall ≥95%; zero unexplained survivors | No qualifying mutation campaign/results. |
| ≥500 CPU-hours per pre-auth parser per release; no new final-24-hour coverage | No qualifying per-target duration/coverage-stability logs. |
| ≥200 CPU-hours per other fuzz target | No qualifying records. |
| Zero open crashes/sanitizer/invariant findings | Not established; confirmed invariant failures also remain. |
| Every Section 10.3 write/erase boundary, and every recovery boundary with a second interruption; 100% with zero violations | No complete boundary-enumerated emulated tear proof, including repeated recovery interruption. |
| ≥10,000 randomized physical tears with zero violations separately for transaction, PIN, install, delete, key generation and GP key update | No qualifying physical campaign evidence per class. |
| CMB-2 single faults: one instruction skip; one register/word set to zero, all ones or random; or one bit flip, once at every security-critical site; 100% detected or without security effect | Not assessed; the required emulator fault model, complete sites, tooling and results are absent. |
| First-order fixed-vs-random Welch leakage \|t\|<4.5 for every secret-dependent primitive and PIN/MAC comparison; trace count set by claimed attack potential (POL, e.g. ≥100,000 for a basic claim) | No qualifying measurement plan/results or filled trace-count policy. Physical residual-risk acceptance is not a measured pass. |
| APDU remote timing \|t\|<4.5 with ≥10,000 measurements per secret class for PIN, MAC, signature, decryption and key agreement | No qualifying remote timing results. |
| 100% applicable crypto vectors | Full applicable vector/negative-vector acceptance not established. |
| Zero open high-severity static-analysis findings | No qualifying exact-release static-analysis result. |
| POL quotas and resource limits filled/tested | Not established: maximum persistent NVM per context; CoR and CoD RAM per context; operand/frame/cross-context call depths; transaction commit capacity with `TX-27` behavior; APDU/watchdog/time-extension maximum; and maximum platform persistent writes per APDU/power session, including security counters, within declared endurance/lifetime. |
| No unauthorized cross-context access | **Fails by `K-01`.** |
| No single-fault security reversal | **Fails for RSA result verification and lacks systematic simulation.** |
| Reset/deactivation requirements | **Fails/incomplete for `SEC_INV_024` and transport event matrix.** |
| Exact normal UF2 diagnostics/build acceptance | No new exact-image evidence; source contains unconditional deletion diagnostic. |

A release decision cannot average these gates or replace them with the aggregate number of ordinary functional tests. Each mandatory gate must be met for the release configuration and identified hardware/image.

The qualitative checklist is also unmet as a whole: all critical implementation and AT evidence, no unresolved high/critical vulnerabilities, verified reference lifetimes and transient clearing, independently supported defense in depth, production-equivalent mechanisms, complete historical regression, a declared and AT-52-supported combined-attack level, a completed dependency-aware mechanism inventory, confirmed clause-level sources with no open TBC, authenticated/disabled production vendor or escape commands, applicable negative crypto/leakage results, explicitly approved residual risks, and independent release approval. This independent review is not independent release approval. The intentional factory `40..4F` provisioning credential under `GP-01` must be distinguished from stray test keys; issuance still requires the defined replacement/personalization policy.

### Section 26 — Primary references

The requirements appropriately draw on Java Card VM/JCRE/API, GlobalPlatform, CCID, cryptographic standards, fault/side-channel practice, and assurance methods. Conformance to a referenced algorithm API is not proof of protocol, platform, fault, or lifecycle security. This review used those references through the v3 requirement text and current source claims, not through external hardware certification.

### Section 27 — Recommended deliverables

The architecture map, trust model, invariant/tracker data, tests, and validation plan are useful artifacts. Missing deliverables include the complete security-check/BCV mapping, current coverage/mutation/fuzz reports, exhaustive tear/fault matrices, leakage/vector/static-analysis records, per-release hash-bound acceptance, and a consistent residual-risk/user-security guide. Deliverables must describe current source; older candidate-finding tables should carry resolved/open status explicitly.

### Section 28 — Highest-priority objectives

1. Correct and regress shared-library reference provenance (`K-01`).
2. Publish and complete the Option B per-instruction runtime mapping, including `BCV-18`.
3. Resolve install/load-only semantics and verify recovery around them.
4. Add RSA fault-output verification and unify entropy assurance.
5. Either implement independent hardware containment and secure update/provisioning or obtain explicit user-approved reductions in claimed requirements/attack levels.
6. Complete CCID termination/session policy and reset/deactivation matrix.
7. Run Section 25 quantitative campaigns on the exact normal release UF2 after source blockers are fixed.

### Section 29 — Assumptions and limitations

This is a source/evidence review, not a certification, formal proof, fuzz campaign, or physical evaluation. Native toolchain provenance, compiler output, exact UF2 bytes, device flash contents, USB electrical behavior, and hardware fault/leakage responses were not measured. Existing recorded failures are sufficient to withhold a release claim even where other controls appear well designed. Accepted platform limitations are listed rather than concealed.

The factory `40..4F` credential, non-applicable interfaces, unsupported SensitiveArrays/logical channels, applet-visible plaintext before requested AEAD verification, and GCM no-IV overload are intentionally treated with nuance. Unsupported or standards-permitted behavior is not automatically a vulnerability.

### Section 30 — Final architectural recommendation

Do not claim a secure multi-applet Java Card platform until cross-context provenance is corrected and independently tested. Continue the defensive-runtime Option B architecture only with a complete, reviewable mapping and negative tests. If the product targets hostile co-resident CAPs or CMB-level assurance, add an independent isolation layer and secure platform lifecycle; otherwise explicitly position it as a research/development VM with strong logical-input defenses but material accepted limits. Release only after mandatory gates pass on the final image.

### Appendix A — Revision history

The review used the v3 document and its Section 25/Appendix requirements rather than the validation plan's stale v2.0 baseline label. No requirement was removed because a prior version lacked it. The current tracker and plan should be reconciled so future reviewers can distinguish v3 additions from legacy evidence.

The v2-to-v3 additions were specifically carried into the assessment: per-requirement classification and normative traceability; event-specific reset semantics; PIN presentation versus administrative transaction behavior; AEAD plaintext-release scope; independent load/instance/registry state machines; Tier S/T verification architecture; field/receiver/static/`ret` runtime checks; explicit limits of NX and region isolation; mutation layer attribution; CMB-0…CMB-4; COV shared-resource channels; ASY asynchronous events; FLT APIs; MIE memory-integrity distinctions; SRX reaction abuse; PRV/UPD provisioning and update trust; AT-52…AT-62; quantitative release gates; and dependency-aware MECH inventory. None is treated as satisfied merely because its requirement family exists in the tracker. The v1-to-v2 additions—lower-layer transports, HAL/NVM/crypto in the TCB, additional firewall/CAP/runtime cases, expanded memory/transaction requirements, crypto library rules, historical failures, and test tooling—remain part of the inherited baseline.

---

## 7. Historical findings and regression quality

Several earlier findings must **not** be reported as current open defects without a new bypass:

- External tag-3 package-private virtual-method references are rejected during admission (`src/cap_constant_pool_validation.hpp:35-55`).
- RAM transaction rollback and aborted-allocation reference handling are substantially implemented, including nulling across typed roots and transient references.
- ISO9797 M2 unpadding now bounds processing to the final block rather than the older unsafe behavior.
- Uploaded `jsr`/`ret` are rejected.
- RESET/deselect clears several OwnerPIN, SensitiveResult, OneShot, CoR/CoD, secure-channel and selection states; it is inaccurate to claim no transaction or session cleanup exists.
- Non-atomic `Util.arrayCopy`/`arrayFill` and PIN state intentionally have special transaction behavior matching the product persistence directive.
- Many crypto/response/transaction temporaries are now wiped; residual risk is concentrated in remaining copies, flash history, and incomplete event proof, not universal absence of wiping.

Conversely, the library-static owner finding remains open despite the presence of owner parameters and previous partial fixes. It needs an executable adversarial regression on the final implementation, including mutation and array operations, not only the originally recorded read case. `AT-39` should become a consolidated historical suite with variants for every fixed bug and explicit links to current test results.

---

## 8. Residual risks and deployment guidance

The following risks require explicit deployment acceptance even after logical defects are repaired:

1. **Physical flash disclosure/modification:** plaintext keys/PINs and CRC-only persistent records do not provide secure-element confidentiality or adversarial integrity.
2. **BOOTSEL/SWD/secure boot/OTP:** unauthenticated bootloader entry and absence of an irreversible production transition permit firmware replacement unless separately controlled.
3. **No independent containment:** a native memory error or missed software check can affect the whole VM domain.
4. **Permanent management lockout:** ten unauthenticated failed SCP03 authentications can require complete reprovisioning.
5. **General-purpose MCU leakage/fault resistance:** no CMB-4/leakage or comprehensive CMB-2 evidence supports secure-element-equivalent claims.
6. **Application nonce responsibility:** GCM no-IV reuse and caller-supplied IVs require careful key/nonce policy.
7. **Shared-library static references:** until repaired, do not deploy mutually distrusting applets that share libraries using object statics. This mitigation is narrower than a fix and does not establish platform firewall compliance.

If these are accepted, the product should be described as a native Java Card research/development implementation with documented logical and physical limitations, not as a certified secure element. Acceptance should specify the deployment attacker model and whether mutually distrusting applet packages are allowed.

---

## 9. Final release judgment

**No release against `Java_Card_VM_Security_Requirements_v3.md` is supported.**

The immediate blockers are:

- `SEC_INV_001`/`SEC_INV_002` source-confirmed firewall violation;
- `SEC_INV_023` failure, including unverified RSA-CRT output;
- `SEC_INV_024` incomplete event/session guarantee;
- absent independent isolation and unresolved secure update/provisioning requirements;
- concrete CAP/install/runtime semantic defects;
- 31 failed and 346 not-assessed non-invariant requirement records;
- failure to provide Section 25's mandatory quantitative and exact-image evidence.

User deferrals and residual-risk decisions should be preserved accurately. They can change whether the project chooses to ship with known exposure, but they do not make the unchanged invariants or release criteria pass. This review recommends remediation and rerunnable independent acceptance, not a status-only reclassification.

The addendum below (Section 10) independently re-verified the highest-severity findings against current source and adds medium/low findings `K-18`…`K-24`; none change this release judgment, and `K-18`…`K-21` reinforce it.

---

## 10. Addendum — independent layer-by-layer code verification

This addendum records a second verification pass over the same baseline (`797a5998`): each layer was re-read directly (load-time, interpreter/firewall, transactions/persistence, transport, crypto, assurance system), and the citations of the highest-severity findings were re-checked first-hand. It confirms the body of this review and supplies the file:line evidence behind the family table of Section 4.

### 10.1 First-hand verification of the headline findings

| Finding | Verification |
|---|---|
| `K-01` | Mechanism confirmed in source: `bc_putstatic_a` (`choupi/src/jc_bytecodes/bc_static.cpp:331-353`) persists the reference with `context.getCurrentPackageID()` when the popped owner is the "current" pseudo-owner — inside library **L** this stamps **L**; `Static_Handler::getPersistentRefWithOwner` (`choupi/src/jc_handlers/jc_static.cpp:295-325`) maps a stored owner equal to the currently executing package back to `0xff`, which ordinary consumers (`Stack::pop_Reference`, `stack.cpp:440-486`) accept as caller-owned. The recorded reproduction `build/review-regressions/sio-review.log:74-77` shows the four open cases (`pass=0 fail=4`), including `71DC9000` where `7101` was required. |
| `K-02` | `rsaCrtModExp` (`choupi/src/native_rsa_math.hpp:159-194`) verified line by line: both CRT exponentiations, recombination, output — no `result^e mod n == input` check anywhere on the path; used by both RSA signing (`native_rsa_signature.cpp:613-627`) and decryption (`native_rsa_cipher.cpp:285-295`). Exponent blinding (`:125-140`) is present and irrelevant to fault attacks. |
| `K-04` | The RPI vendor reset interface is exposed (interface 3, `src/ccid_device.cpp:90`), `PICO_USB_RESET_SUPPORT_RESET_TO_BOOTSEL` left at default 1; the CDC 1200-baud path defers `reset_usb_boot` (`src/choupi_pico2.cpp:202-208`, `61-64`). No authentication on either. |
| `K-05` | Profile matrix confirmed from `config/javacard-support.json`: `baseline` enables only `secure_random` (raw `get_rand_32`, `native_random.cpp:80-88`) — the SHA-256-conditioned TRNG with stuck/repeat detection (`conditionTrng`, `native_random.cpp:91-149`) and the CTR_DRBG with advance-before-observe state (`native_random.cpp:165-238`) exist but are enabled only in `max_crypto`/`asymm_crypto`-class profiles. The parts exist; the default profile does not use them. |
| `K-09` | `src/scp03.cpp:388-424` verified: limit check with `erase_keyset_of_locked_card()`, then `store_auth_failures(failures + 1)` **before** the constant-time cryptogram comparison — charging order is correct (satisfies `SEC_INV_022`), the permanent unauthenticated reaction is the `SRX-03` violation. |
| `K-18` | `route_ccid_apdu` (`src/ccid_apdu_route.hpp:85-118`) read in full: no channel-bit inspection; no MANAGE CHANNEL handler exists in the tree. |

### 10.2 Layer verdicts with evidence

**Load-time (CAP/LOAD/INST/BCV).** Tier-S structural validation is unusually thorough and genuinely implemented: complete instruction decoding with fail-closed unknown opcodes (`src/cap_instruction_boundaries.hpp:45-133`); every method body must decode exactly to its end (`:217-225`); all branch/switch targets must land on instruction starts (`:229-245`); exception handlers validated to instruction starts inside the owning body (`choupi/src/jc_handlers/jc_method.cpp:293-323`); component framing, duplicates and unknown tags rejected (`choupi/src/jc_handlers/jc_cap.cpp:832-972`) with an independent second walk at LOAD (`src/cap_load.cpp:1137-1183`); overflow-safe length arithmetic throughout (`CAP-08/21` met by construction); imports resolved only against on-card installed Export/Class data with token remaps (`cap_load.cpp:862-1035` — `CAP-33`/`BCV-34` met); custom and Debug components rejected outright (`CAP-27/28` met); Static Resources and extended-CAP are safe-rejected (`CAP-29/30` N-A by absence); install ordering runs `install()` strictly after re-validation of the stored bytes inside a journaled transaction (`cap_load.cpp:1370-1586`, `LOAD-06/07` met with the CRC32 caveat); load-file/instance/registry recovery is independent and ordered (`INST-01..06` met). Partials: `CAP-26` is met only vacuously — no linker/relocation writes exist, and the Reference Location offsets have zero consumers; `CAP-32` header consistency is runtime-enforced only; the dead `cap_store_write` and PC `--resume` paths are `K-22`. Tier T is absent everywhere (`MECH-02` fail confirmed) and no published verification mapping exists — the `BCV-18` gap (`K-08`) is one concrete instance, not the only one.

**Interpreter/firewall/runtime (FW/SHR/RT/MEM).** The typed execution state is real and complete: 3-bit `ValueKind` tags plus a per-slot reference-owner byte (`choupi/src/stack.hpp:78-93`), typed pops for every kind including `ReturnAddress` (`stack.cpp:401-533`), locals bounds- and type-checked with zeroing on frame push (`stack.cpp:43-70, 175-180`), frame overflow guarded (`stack.cpp:126-131`, `frame.cpp:36-46`), `dup_x`/`swap_x` m/n validated (`bc_stack.cpp` per handlers). `jsr`/`ret` provenance is genuinely trusted: return addresses are indices into the current frame's saved-PC list created only by `jsr`, restored with double-use rejection and method-identity checks (`frame.cpp:203-246`, `pc_t.hpp:102-108`) — arithmetic cannot forge one. References are 16-bit tagged handles, never native addresses (`jc_types/jref_t.hpp:39-48`), resolved through bounds-checked tables that reject kind mismatch and freed slots (`heap.cpp:2694-2765`). Field access resolves tokens against the receiver's actual class chain (`bc_object_field.cpp:145-202` — the §7.1 declaring-class requirement); invocation checks receiver assignability, nargs, and target-entry bounds; branches require in-method instruction boundaries for uploaded code (`pc_t.hpp:131-150`); the dispatch table is `constexpr` in flash with a fail-closed default (`bytecodes.cpp:35-863`, `RT-18` met). Firewall checks are per-access at pop time; JCRE-owned temporaries cannot be stored (`heap.cpp:825-853`); `FW-25` CLEAR_ON_DESELECT access is enforced per array bytecode (`deselect_transient_access.hpp:13-20`); `getPreviousContextAID` is VM-maintained (`context.cpp:51-64`). SIO sharing goes through a trusted proxy registry with marshalled, provenance-tagged arguments and exception-graph sanitisation (`bc_invoke.cpp:1299-1530`). Residuals: no generation counters on handles (`K-13`); single-evaluation security checks (`RT-16` partial); `std::out_of_range` from `.at()` escapes as an uncatchable 6F00 rather than a JCVM exception (fail-closed, availability only); no interpreter-layer reaction counters (`RT-20`).

**Transactions/persistence (TX/TRM/MIE/NVM).** The two-layer atomicity model is sound: RAM before-image journal with reverse-order rollback (`jc_handlers/flashmemory.cpp:191-237, 392-452`), flash redo journal with generation+sequence+CRC32 group semantics and read-back `memcmp` (`src/pico_filesystem.cpp:249-275, 592-612, 724-868`), two-slot COW snapshots with header-last programming, and idempotent boot replay with fail-closed `FAULT` halt when nothing restores (`fs_init`, `:2935-3012`). PIN anti-tearing is correctly ordered on every path examined — OwnerPIN decrements before the length check and constant-time compare (`javacard-sdk/.../OwnerPIN.java:214-236`), made durable via single-record journal commit outside transaction participation (`jc_instance.cpp:660-677`, `flashmemory.cpp:2356-2378`); `OwnerPINxWithPredecrement` is likewise durable-before-return with success-only refund (`native_owner_pin.cpp:180-226`). Commit-capacity enforcement and `BUFFER_FULL` behavior are correct (`TX-27`); lifecycle-boundary aborts of abandoned transactions are implemented (`main.cpp:2563-2632`); transient clearing is explicit on every Section 8.6 event the firmware implements, including CCID power on/off as a full cold reset (`ccid_device.cpp:775-799`). This layer's verdicts are noticeably better than its tracker statuses (TRM: 16/17 not-assessed in the YAML, yet the code implements the event matrix) — the tracker understates real controls here. Gaps: `MIE-03` plaintext-flash residual (`K-11`), the PUT KEY restore path (`K-19`), the cross-context abort nulling shortcut (`K-20`), reset-time abort failure degrades to implicit fail-closed without a Section 13.3 reaction, and durable PIN writes throw `NO_RESOURCE` while journal appends are disabled by a torn tail (fail-closed availability limit that `TX-25` testing must cover).

**Transport (APDU/CCID/MIF/GP).** CCID framing is strictly validated: `dwLength` against received bytes and max payload before any copy with overflow-safe arithmetic (`ccid_rx_framing.hpp:46-52, 104-108`), unknown types/slots/reserved fields rejected with the specified slot errors, `bSeq` echoed, payloads wiped on every drop and completion path (`ccid_device.cpp:108-111, 1687, 1785`). `IccPowerOn`/`IccPowerOff` are implemented as a full cold-reset boundary (selection cleared without `deselect()`, secure channel reset, CAP transfer aborted, chains cleared — `ccid_device.cpp:775-799`), which is the §8.6 *recommended* option and the strongest transport control. `61xx` chains are discarded on any state change; case-1/2S/3S/4S and extended lengths are exactly enforced (`short_apdu.hpp:23-85`); GP commands gate on the SCP03 channel with `6982`, PUT KEY additionally demands C-DECRYPTION, failure charging is durable before comparison, error responses are oracle-free and constant-time (`scp03.cpp:292-424`). T1/CL families are confirmed N/A — no contact or RF interface exists (configuration descriptor carries only CDC + CCID + vendor-reset). Gaps: CLA channel/chaining bits (`K-18`), no CCID ABORT state machine and no busy-slot response while a command runs (NAKed endpoint instead — no memory-safety impact since APDUs complete synchronously), no suspend/resume policy, `dwFeatures` advertisement nit vs enforced 1022-byte extended APDUs, and GET STATUS reports a hardcoded lifecycle byte `0x07` (`GP-04` gap, consistent with no lifecycle state machine).

**Crypto (API/CRY/CLIB/FLT).** Native API argument validation is thorough and uniform: receiver class/package re-validation, overflow-safe offset/length checks, null handling per specification, init-state checks, overlap-safe buffering, constant-time key re-validation preventing clearKey-then-setKey revival — `API-01..09/11/14/17` met at this layer. Zeroisation is notably strong (`SensitiveBufferGuard` on virtually every path including error exits). `AEADCipher.verifyTag` is constant-time with `SensitiveResult` recording (`native_cipher.cpp:1523-1546`; `CRY-15` platform half met); no AEAD nonce-reuse prevention exists (`CLIB-10` gap, `K-15`); `SensitiveResult` reset/assignment semantics met except the SIO-return-boundary reset (`FLT-03` partial). mbedTLS 3.6.6 usage gives constant-time modular inversion (`bignum_core.c:1080-1110`, no EUCLEAK-class defect) and RNG-blinded ECDSA; residuals are `K-02` (CRT), `K-21` (self-tests), `K-23` (accessor swap, PACE-GM, OAEP/SHA-1, v1.5 timing, key-pair consistency), symmetric software implementations without masking (`CLIB-09` — MAND+HW, unmet on this hardware), and no Wycheproof negative suite wired into the tree (`CLIB-15` partial).

**Assurance system.** The tracker is generated, status vocabulary closed, and failure-owning (all 31 failing IDs named in `security/DASHBOARD.md`); evidence usually cites artifacts with the commit they were run at, and `artifacts/logs` holds thousands of dated runs. The weaknesses are staleness (many re-runs cite `bef9029b`, ~60 commits behind this baseline), 50% of applicable rows carrying empty evidence, residual-risk rows (`HW-09/10/11`) recorded only in rationale prose, and passes riding on bare cross-references (`LIFE-05`). There is no real fuzzing campaign: two deterministic seeded random-input unit tests exist (`tests/unit/apdu_parser_fuzz/apdu_parser_fuzz.cpp`, 250k iterations; `tools/test-cap-parser`, 100k inputs over a seed-derived corpus), with no coverage-guided tooling, corpora, crash logs or CPU-hour records anywhere — `DEV-15` fail confirmed. `COV-01..06` and `ASY-01..07/09` are wholly unassessed; 51 of 62 AT families unassessed; the document's own §21 status column is stale relative to the YAML.

### 10.3 Corrections to the tracker worth recording

1. **TRM family is understated.** The code implements the Section 8.6 clearing matrix explicitly (power on/off, reset, qualifying deselect, driver reset) with `TRM-09` enforcement and `TRM-15` explicit clearing; the 16/17 not-assessed statuses understate implemented controls. A clear-on-deselect nuance exists: the whole context heap's COD arrays clear without checking whether another instance of the same context is active on another channel — over-clearing only (availability, not confidentiality), and moot while logical channels are unsupported.
2. **`FW-25`/`FW-28` fixes from 2026-11 are real** (JCRE-owned exception storage refusal, `heap.cpp:825-853`; owner-aware store guards) — the still-open cases are exactly the four in `sio-review.log`.
3. **RNG tracker rows should reflect the profile split** (`K-05`): the conditioned TRNG and CTR_DRBG exist in source; the shipped default profile exercises neither. A single `CLIB-02` fail row loses that distinction.
4. **The doc-vs-code divergence of `K-24`** also runs in the tracker's favor on wiping: implemented behavior is stronger than the architecture document claims.

### 10.4 Reviewer's note on independence and limits

The layer passes above were performed read-only against the same baseline as the body of this review; no build, flash, hardware run, or test execution was performed. Citations were checked at the quoted lines. Where a layer pass and the tracker disagreed, both readings are recorded above rather than averaged. This addendum does not change the Section 9 release judgment.

---

## 11. Deep-dive addendum — ROM internals, static-field sub-checks, fs-layer key residue

This section exhaustively covers the three areas Section 10.4 flagged as reviewed only to cited depth: ROM-package internals (how ROM is represented and which checks are gated to uploaded packages), the `Static_Handler` opcode/type sub-checks (the runtime counterpart matrix for `getstatic_*`/`putstatic_*`), and the fs-layer physical overwrite semantics behind key residue. Findings `K-25`…`K-27` summarize the defects; the evidence follows.

### 11.1 ROM-package internals

**Representation.** ROM packages are ordinary CAP payloads in a "ROM mask" blob linked into the firmware image (`choupi_rommask_start/end`, `src/pico_filesystem.cpp:20-21`; parsed in place by `find_rom_file`, `:2167+`; the first 1 MiB of flash is reserved for firmware and the mask, `src/cap_store.cpp:28-29`). Package IDs 0–55 are assigned by mask build order; the same mask generates both `jni.hpp` (the C++ native dispatch, 278 cases) and `javacard-rom-metadata.h`, so hardcoded native class indices cannot drift from the CAP structures (`choupi/CMakeLists.txt:290-338`, `tools/extract-rom-metadata.py`). ROM CAP payloads are *not* re-validated at runtime — `FlashMemory_Handler::getCap` constructs `JC_Cap` with payload validation disabled for ROM packages and notes they are "prelinked structures generated from JCA files" (`choupi/src/jc_handlers/flashmemory.cpp:3113-3155`); dynamic CAPs get full validation. There is no write path to ROM CAP storage: mutable ROM state lives in overlay records under the static-field tag namespace, while CAP payload tags are read-only, and `cap_store` write/delete/read all hard-reject package IDs below 56 (`src/cap_store.cpp:476-482, 521-537`). Tampering with ROM metadata therefore requires reflashing the firmware image — the same attacker as `K-04`, not a card command.

**Trust-gate enumeration (exhaustive grep of `is_dynamic_package`/`isDynamicPackageID`/uploaded/ROM gating).** Every check skipped for ROM code concerns only the integrity of ROM's *own* bytecode, which is fixed firmware:

| Gate (file:line) | Check skipped for ROM | Assessment |
|---|---|---|
| `bc_others.cpp:98-101, 145-148` | `impdep1`/`impdep2` native dispatch | Gate *blocks* uploaded callers — the core ROM-native bridge; unknown native indices rejected (`:104-108`) |
| `pc_t.hpp:130-150` + `bc_branching.cpp:40-51` | branch/switch targets at instruction starts | ROM code fixed; LOAD validates uploaded bodies (`jc_method.cpp:265-269`) |
| `jc_method.cpp:494-507` | per-method body bounds for the PC frame | ROM frame PC range is the whole Method component; ROM branch targets valid by construction; exception-handler boundary checks apply unconditionally to ROM frames too (`bc_exceptions.cpp:454-473`) |
| `jc_method.cpp:270-278` | `jsr`/`ret` rejected at LOAD | LOAD-only; ROM mask prebuilt |
| `bc_object_field.cpp:55-61, 157-165` | declared field type vs opcode; uploaded code touching ROM-declared instance fields | Blocked at LOAD (`cap_load.cpp:950-957`) and at runtime; flat-array offset arithmetic cannot reach ROM slots below subclass fields |
| `jc_static.cpp:76-78` | declared static type/width | **`K-27`** — latent, dead today (no exported mutable ROM statics; `static_field_count = 0` bound at LOAD, `cap_load.cpp:1004-1007`) |
| `bc_invoke.cpp:537-569, 823-848, 850-880, 1537-1582` | receiver instanceof, constructor-pending, declaring-class tie, nargs match — enforced for uploaded callers only | Safe: instance-field resolution checks the receiver's class chain *unconditionally* (`bc_object_field.cpp:168-186`); interface dispatch resolves through the receiver's own metadata (`jc_class.cpp:677-718`); natives re-validate receiver classes (OwnerPIN exception in `K-27`) |
| `jc_import.cpp:254-268` | import allowlist | Uploaded packages may import only allowlisted public-API ROM packages (`kPublicApiAids:94-125`); `pico.jcvm.runtime` and other internal ROM packages are import-forbidden; ROM always wins AID resolution, so spoofing a ROM AID gains nothing |
| `flashmemory.cpp:3113-3155` | ROM CAP not re-validated | Safe: ROM mask is firmware (above) |
| `bc_static.cpp:60-63`, `jc_class.cpp:44-70`, `jc_cp.cpp:42-47` | JC305 token remaps apply only to dynamic importers | Safe: remap tables are mask-generated and export-bounded |

Also verified as *unconditional* (no ROM gate): exception-handler instruction-boundary checks, `checkcast`/`instanceof` interface-candidate resolution against trusted metadata (defeating numeric-token aliasing, `bc_object.cpp:604-654`), shareable-proxy wrapping keeping global references opaque, and all array-access checks.

**Native-receiver forging.** Natives store no raw C++ pointers in Java-visible fields — crypto contexts are stack objects with only pointer-free running state serialized into instance fields (`native_cipher.cpp:1045-1062`; same pattern in `native_random.cpp`, `native_message_digest.cpp`, `native_pqc.cpp`). Class indices always come from resolution against the ROM Export component, never from CAP bytes, and `bc_new`'s failure to pre-reject interface/abstract exported classes fails closed at use (`jc_cp.cpp:707-721`; `jc_class.cpp:601-608`) at the cost of one wasted heap slot.

**Verdict:** the ROM trust model is coherent; no high or critical finding. The two residual items are `K-27` (latent static-field gate, one-line LOAD fix) and the OwnerPIN receiver-check defence-in-depth gap noted there.

### 11.2 `Static_Handler` opcode/type sub-checks

The complete opcode-to-accessor matrix was verified in `choupi/src/jc_bytecodes/bc_static.cpp` and `choupi/src/jc_handlers/jc_static.cpp`:

| Opcode | Accessor | Stack op | Slot validation | Declared-type validation |
|---|---|---|---|---|
| `getstatic_a` (0x7b) | `getPersistentRefWithOwner` | `push_Reference(ref, owner)` | ref region: width 2, even, `< reference_bytes` | OBJECT |
| `getstatic_b` (0x7c) | `getPersistentByte` | `push_Byte` | primitive region: `>= reference_bytes`, width 1 | BYTE (BOOLEAN-compatible) |
| `getstatic_s` (0x7d) | `getPersistentShort` | `push_Short` | width 2 in primitive region | SHORT |
| `getstatic_i` (0x7e) | `getPersistentInt` | `push_Int` | width 4 | INT |
| `putstatic_a` (0x7f) | `setPersistentRef` (3-arg, owner-aware) | `pop_ReferenceValue` | ref region | OBJECT |
| `putstatic_b` (0x80) | `setPersistentByte` | `pop_Byte` | width 1 | BYTE |
| `putstatic_s` (0x81) | `setPersistentShort` | `pop_Short` | width 2 | SHORT |
| `putstatic_i` (0x82) | `setPersistentInt` | `pop_Int` | width 4 | INT |

Every accessor runs `validateStaticSlot` (`jc_static.cpp:40-58`: overflow-safe, region- and width-checked) and `validateDeclaredStaticType` (`:76-156`, dynamic packages with Descriptor), and every read/write of a *persisted* value re-validates the stored `FieldType` tag (`validateStaticPrimitiveType:60-69`) — so primitive/reference static confusion and cross-width confusion of persisted values are both rejected. Resolution of external static refs goes through the provider's on-card Export component with token bounds and class-token remaps for dynamic importers (`bc_static.cpp:48-75`); the reachable field offsets are exactly the exported ones. `setPersistentRef` refuses JCRE-owned temporaries (`:340-342`) and validates foreign owners through retained-context heap identity (`:365-376`); the `0xff`/`0xfe` owner paths are the `K-01` laundering defect. Residual items: `K-25` (Descriptor-less packages make no declared-type claim — the comment claiming execution is rejected without a Descriptor is wrong, `find_from_offsets` exists for exactly that case), `K-27` (ROM target packages skip the check), and `field_offsets.at()` throwing `std::out_of_range` rather than a catchable JCVM exception (the `RT-15` cosmetic class, fail-closed).

### 11.3 fs-layer physical overwrite semantics for key residue

The stale-copy model behind `K-26`, verified end to end in `src/pico_filesystem.cpp`:

1. **Reads resolve through the RAM overlay**; the committed state is the active slot's snapshot plus journal replay (`fs_init:2957-2967`). A zeroed or tombstoned record is therefore invisible to every API path immediately after commit — the logical layer of `CRY-08`/`LIFE-10` holds.
2. **Every committed update appends a journal entry with the full new record value** (`fs_commit_tag:3068-3091`; sync prefers `append_journal_entry`, `persist_overlay:888`). Old values are never *removed* from flash by an update — they remain in the base snapshot the journal shadows.
3. **Full snapshots alternate slots**: `persist_overlay:893-958` erases the opposite slot (`flash_range_erase:426`), programs the new snapshot there with the CRC header last, then flips `filesystem_active_slot`. The old slot — old snapshot *and all its journal entries* — survives until the *next* full snapshot erases it. The journal itself is only reset by a full snapshot (`journal_next/sequence` reset, `:949-953`), and later journal sectors are erased on demand (`:531-544`).
4. **`fs_erase` is a logical tombstone** (`kOverlayDeleted`, `:3400-3423`); tombstones and their payload bytes persist until `compact_deleted_overlay_records` plus a snapshot switch.
5. **Boot fallback re-publishes the older slot** when the current one is corrupt (`fs_init:2989-3003`) — a deliberate tear-safety feature that also guarantees the old generation stays readable.

Consequence for secrets: after `clearKeyBytes` (`choupi/src/native_key.cpp:342-354`) or a key update or package deletion, the old key bytes remain physically recoverable from (a) the active slot's base snapshot until a slot switch, (b) the inactive slot for at least one further full-snapshot generation, and (c) every committed intermediate value in the journal region since the last snapshot. There is no secure-erase API, no post-compaction scrub, and no wear-levelling layer that would incidentally churn the copies. This is the concrete mechanism behind the `MIE-03`/`NVM-03`/`LIFE-11` tracker failures; it does not add an attacker class beyond `K-11` (physical flash read), but it defeats any secure-deletion claim and extends rollback windows (an attacker reflashing an older flash image restores older key state, compounding the missing monotonic counter).

### 11.4 Conclusion of the deep dive

The three flagged areas are now reviewed to the same standard as the rest of this report. `K-25` (Descriptor-less static-type bypass with a wrong safety comment) and `K-27` (latent ROM static-field gate) are low severity; `K-26` (no physical erasure of persistent secrets) is medium and supplies the mechanism for existing physical-layer tracker failures. None changes the Section 9 release judgment; `K-26` reinforces the `K-11`/`MIE-03` blocker family for any deployment claiming secure-element equivalence.
