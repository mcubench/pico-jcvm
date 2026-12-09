# Follow-up red-team execution plan — 2026-12-07

## Objective

Execute the remaining high-value analyses identified after `docs/review_rt_kimi_20261206_2.md`, prioritizing integrity compromise, exact pre/post-fix transaction behavior, physical confirmation of type confusion, persistent-state recovery, and unresolved bytecode/SIO hypotheses. Record outcomes incrementally in `docs/review_rt_kimi_20261207.md`.

This is an analysis task, not a fix task. Do not modify product source, checked-in fixtures, security status, or requirements YAML. Preserve concurrent worktree edits, including the peer's current `choupi/src/interpretor.cpp` and `tests/unit/stack_frame_guards/stack_frame_guards_test.cpp` changes. Generated sources, CAPs, archived binaries, and harnesses belong under `build/review-20261207/` or existing generated review directories. Do not commit or push.

## Evidence rules and common gates

1. Treat all CAP bytes and GlobalPlatform dependency metadata as hostile even when SCP03 authentication is required.
2. Record source commit, actual changed paths, emulator/UF2 hashes, CAP hashes, exact reader/chip ID, raw APDUs/statuses, and bounded timeout for every decisive run.
3. Keep pre-fix and post-fix builds separate. Use generated source archives or binaries when the shared worktree changes during testing. A current-source reject is not a vulnerable-baseline reproduction.
4. Use host/VPCD for semantic reachability. Only normal ARM `max_crypto` evidence supports physical exploitability, allocation thresholds, watchdog resets, or hardware recovery.
5. A security exception is a failed setup unless the intended vulnerable operation is proven to precede it. Zero-valued result fields are not a passing oracle.
6. A compact handle is not a collision without two distinct live objects and independent identity/data oracles. Abort survival is not UAF without reuse and identity/type evidence.
7. For every actual reset, require DF7E/watchdog evidence and subsequent valid ISD, GP, and applet operations. For persistent recovery, additionally check the specific fields, object graph, registry, and journal invariants involved.
8. Before hardware, inspect `.agent/HANDOFF.md`, active campaigns, USB `iSerial`, and peer coordination. Reserve one released token by chip ID. Use elevated host execution and `PICO_JCVM_HOST_USB_ACCESS=1`; never use `pcsc_scan`.
9. Flash only warning-free normal ARM builds or previously verified normal packages. No OTP, partition, boot-security, machine-configuration, or destructive Git operations. Restore a coordinated normal image and leave the card clean.
10. Bound each experiment. Stop after the decisive security outcome; do not binary-search thresholds or add variants that only repeat an established mechanism.

## Phase 0 — Baseline and reusable fixtures

- Verify immutable fixtures with `./tools/fixture-path --verify`.
- Inventory the two existing normal recovery packages, pre-fix `84c610a3` emulator, current emulator, generated RTK-01/02/03/allocation fixtures, and concurrent source deltas.
- Create an evidence index in the new report and mark each item `not started`, `running`, `confirmed`, `rejected`, `indeterminate`, or `blocked`.
- Do not use F42D until the peer releases its announced A1 cycle. EE11 may be used only after explicit coordination and an idle-campaign check.

**Completion:** evidence paths and hashes exist; concurrent edits are not overwritten; report created.

## Phase 1 — RTK-01 integrity and global-array exploitation

### 1A. Localize the global-`Object[]` `7D04` result

Reuse `build/review-redteam-global01/`. Add the smallest client-side staged oracle that distinguishes library store, client provenance check, service SIO boundary, global get, cast, array length, and element read. Do not weaken firewall checks or turn a denied setup into a claimed pass.

**Pass/fail:** disclosure only if the service returns the client's private `0x5C`; secure control must deny at the intended boundary. Otherwise classify the exact failing stage.

### 1B. Distinct-object collision and write oracle

Create two independently identified objects/arrays with different contents and owners. Attempt the library-mediated reference transfer, then separately test victim identity, length/data, ownership, and mutation. Include commit/reset/GC controls as needed to distinguish aliasing from stale/null/denied references.

**Pass/fail:** integrity impact requires an observed write to the distinct victim. A read failure, equal numeric handle without identity proof, or client-side null is insufficient.

### 1C. Physical gate

Run only a decisive host oracle on released EE11 normal vulnerable firmware. Prove the next valid APDU and clean all generated AIDs.

**Stop:** once global read/write is confirmed or the remaining failure is localized to a dominant guard. No unbounded variant generation.

## Phase 2 — RTK-02/05 exact transaction semantics

### 2A. Fresh non-JCRE SIO exception copy

Repair the generated trigger so the server creates and propagates a fresh non-JCRE VM exception without a preceding cross-context firewall failure. Exercise local, field/static, and caller-global retention, commit control, explicit abort, subsequent field reads, and allocation reuse. Run the same fixture against pre-fix `84c610a3` and fixed `267569a4` or a clearly identified later archive.

**Pass/fail:** vulnerable behavior is a non-null usable copied exception after abort; fixed behavior is null-equivalence. Setup must prove a fresh copy was caught. JCRE cached exceptions are separate controls.

### 2B. Foreign roots and SIO-return retention

Starting from the confirmed caller-global case, test foreign transient `Object[]`, foreign persistent/global containers where legal, and SIO-returned caller-created arrays. Preserve the existing security checks. Record whether each route is architecturally denied before retention or actually retains an aborted object.

### 2C. GC/reuse and physical confirmation

After confirmed survival, force bounded GC and allocations of distinguishable replacement objects. Check identity, type, owner, length, and payload for stale-reference confusion. Run the strongest global/foreign oracle on normal ARM only after the host oracle is decisive.

**Stop:** when each route is either confirmed, denied before the vulnerable state, or blocked by a specifically identified setup limitation. Do not call generic transaction-suite passes decisive.

## Phase 3 — RTK-03 physical type confusion and integrity

- Reuse the emitted-CP-proven three-package fixture from `build/review-redteam-rtk03/`.
- Diagnose the `5E02` same-type control separately; do not replace it with a same-CAP control.
- Extend the successful unrelated `U[]` case with owner-sensitive and victim-data operations that establish whether type confusion yields private-object integrity impact or remains a type/contract violation.
- Install the exact generated CAPs on released EE11 vulnerable normal ARM, run attack/control APDUs and next-valid health, then delete all packages.

**Pass/fail:** physical confirmation requires the same staged `C303` or an improved integrity oracle on ARM. If setup fails, report it without claiming physical exploitation.

**Stop:** one physical attack run plus necessary cleanup/health; additional variants only for a failed prerequisite.

## Phase 4 — Recovery consistency under native resets

Use the existing allocation-reset CAP and known stable triggers only after F42D is released and its firmware hash is recorded. Do not re-run the seven already-established basic reset cases.

1. **Transaction:** begin a persistent transaction, perform mixed persistent/transient updates, trigger the native reset before completion, then verify rollback and null-equivalence after reboot.
2. **Persistent arrays/PIN-adjacent state:** establish known committed values and retry/validated flags where a safe existing fixture supports it; after reset verify committed state and no unauthorized flag change.
3. **LOAD/INSTALL:** use the established high-method reset and verify no partial package, stale registry entry, or blocked subsequent independent LOAD/DELETE.
4. **Deletion/GC:** where reachable without new product code, reset during or immediately after deletion/GC pressure and verify registry/object metadata and subsequent allocation/deletion.

**Pass/fail:** Java Card atomicity and VM metadata invariants must hold after actual reset. A healthy ISD response alone is not a persistence pass. Any external flash/reboot is excluded as a natural fault.

**Stop:** after one decisive reset per reachable category. If a trigger cannot be placed inside the required window without modifying firmware, record the coverage gap and use a clearly labeled host/tear model rather than claiming physical proof.

## Phase 5 — Remaining bytecode and SIO hypotheses

Prioritize concrete security sinks, not specification mismatches alone.

1. **H02 `invokespecial`:** generate Descriptor-free classes A/B with incompatible layouts and a private operation whose result depends on receiver identity. Require an actual wrong-object field/native/owner effect beyond the already-documented association gap.
2. **H05 SIO return kind:** create short-declared/reference-returning and reference-declared/short-returning pairs; follow the value into owner-checked field access, array access, native dispatch, and reference comparison. Require a concrete authority/data effect.
3. **H07 `dup_x`/`swap_x`:** fuzz legal and illegal int-half arrangements and trace the resulting tags into typed loads, arithmetic, branches, references, and returns. Promote only if a consumer loses the tag/kind invariant.
4. **Switch/ malformed instruction controls:** reuse the bounded instruction-boundary generator for unsorted/duplicate keys, padding, handler ranges, and malformed stack words. Check for native faults, hangs, cross-method targets, or persistent corruption.
5. **H04 restore:** do not claim a current CAP-ingestion bypass. Execute only a clearly labeled legacy/tamper model if a valid archived state exists; otherwise leave out of hostile-upload scope.

Each hypothesis needs a small negative control and a security-relevant terminal oracle. A conformance-only mismatch remains a limitation, not a new vulnerability.

## Phase 6 — Fixed import-cycle regression breadth

Against a clearly identified `bb2de862`+ host build:

- test cycle lengths 3 and 4;
- add an external incoming dependent and prove dependency protection remains fail-closed;
- admit a cycle on the vulnerable build, then restore/reopen it with the fixed build only in an isolated VPCD registry to assess upgrade recovery without risking physical state;
- test installed-instance and DELETE-related interactions where constructible without changing fixtures;
- verify independent LOAD/DELETE after every rejection and clean registry state.

**Pass/fail:** cycle-completing LOAD must reject recoverably; legitimate external dependents must still block deletion; no unrelated package or slot may be lost. Physical breadth is optional only if host finds a regression; the already-proven two-cycle physical vulnerable/fixed result need not be repeated.

## Phase 7 — Consolidation and restoration

- Append each phase's raw results, negative controls, skipped paths, and attribution to `docs/review_rt_kimi_20261207.md` as soon as it completes.
- Re-read cited logs and independently recompute decoded values/hashes. Exclude harness failures from product outcomes.
- Rank any new findings by demonstrated impact and link them to SPEC/security invariants.
- Run `./tools/fixture-path --verify` again. Remove generated physical packages/applets, verify ISD-only or the coordinated pre-test state, run final normal `CYCLE:PASS` if firmware changed, and release tokens to the peer.
- Confirm no active emulator/monitor/campaign remains and `git status` shows only approved reports plus pre-existing/concurrent changes.

## Expected benefit and stopping rule

The campaign ends when every planned item has either a decisive outcome, a named dominant guard, or a concrete blocker with evidence. The primary benefit is determining whether known confidentiality/type/availability issues extend to integrity compromise or persistent corruption and whether the concurrent fixes have exact dynamic coverage. Repeating already-established resets or generating variants without a new security oracle is out of scope.

---

# Follow-up campaign B — prioritized red-team plan

**Status:** planned, not executed. Campaign A above is complete.

## Objective and priority

Escalate the proven semantic violations into realistic and durable security impact, close the remaining reference-lifetime and recovery questions, and test attack surfaces that the previous CAP/bytecode campaign did not reach. Do not repeat the established demonstration-byte write, basic watchdog resets, two-package cycle reproduction, or generic instruction fuzzing without a new terminal security oracle.

Execution order is **B1 RTK-03 escalation → B2 RTK-01 sensitive/durable victim → B3 real flash tears → B4 lifecycle/root invalidation → B5 fixed ARM acceptance**, followed by the differential/native/GP tracks as budget permits. Results will be appended under clearly marked Campaign B headings in `docs/review_rt_kimi_20261207.md`.

## Campaign-wide gates

1. Preserve all existing source, fixture, peer, and untracked changes. This remains an analysis task: no product edits, algorithm implementations in Java/CAPs, requirement-status changes, commits, or pushes.
2. Re-establish current HEAD and binary provenance at execution time. Do not assume an archived emulator, UF2, CAP, or source line still represents current source. Keep vulnerable and fixed comparisons explicitly paired and labeled.
3. Re-run `./tools/fixture-path --verify`; use unchanged upstream CAPs for real Java Card API behavior and minimal generated oracles only to expose VM behavior. Every generated input and binary must be hashed.
4. Use host/VPCD for broad reachability and normal ARM `max_crypto` for physical claims. Fixed/vulnerable source tags, UF2/emulator hashes, CAP hashes, chip IDs, raw APDUs, bounded timeouts, and subsequent health checks are mandatory evidence.
5. A successful cast, non-null reference, status word, or card-manager response is not enough. Promote only with independent identity/type/owner/payload effects, persistent metadata checks, or a concrete security-relevant native effect. Failed setup is not a pass.
6. Before hardware, check `.agent/HANDOFF.md`, live campaigns, USB `iSerial`, and peer coordination. Reserve one released token by chip ID; use a second only for a stated comparison. Preserve coordinated pre-test packages and restore/leave the agreed clean state.
7. Flash only warning-free normal ARM builds or verified normal packages. No OTP, partition, boot-security, or machine-configuration changes. If firmware changes, run the required full `CYCLE:PASS`/`TEST:PASS choupi_runtime` gate and record the UF2 hash.
8. Bound every experiment and stop once the security outcome is known. Use host tear models only as explicitly labeled supplements, never as substitutes for a physical-tear claim.

## B0 — Fresh baseline and fixture selection

- Inventory the current fixed tree and vulnerable archived binaries separately; identify which A1/B9/N5/H07/cycle fixes are included in each candidate image.
- Select reusable RTK-01/03, recovery, SIO, and deletion fixtures. Repair harness failures independently of product verdicts.
- Verify immutable fixtures, build identities, USB/PCSC availability, and the exact initial card state.
- Define for each phase the terminal oracle, negative control, stop condition, and cleanup requirements before running it.

**Completion:** all selected fixtures have positive controls, provenance, hashes, and a reachable intended operation. A missing positive control blocks security conclusions for that phase.

## B1 — RTK-03 type-confusion escalation

1. Localize the previous retained-library observer `6F00`. Establish a working library-owned retained `T[]`, original-element identity check, and same-type positive control before testing unrelated `U`.
2. Generate emitted-CP-proven `T`/`U` layouts that distinguish reference fields, primitive fields, array lengths, and field offsets. Do not infer type confusion from matching CP numbers alone.
3. After the unrelated store, test retained-owner identity, private-field read/write, reference-versus-integer interpretation, array metadata, native argument use, and subsequent owner/firewall checks.
4. Check whether effects survive transaction abort, reset, GC, and independent library/client operations. Keep raw native pointer-corruption claims out unless independently demonstrated.
5. Run the strongest decisive oracle on vulnerable normal ARM, then against the corresponding fixed archive/image if a relevant fix exists.

**Pass/fail:** escalation requires a concrete private-data, integrity, reference-fabrication, or native-authority effect beyond the already proven `C303` cast/store/read/`instanceof`. A dominant guard must be identified by stage and operation. Stop after one decisive private-state effect or a fully traced dominant guard.

## B2 — RTK-01 sensitive and durable victim analysis

1. Reuse the already decisive distinct-object oracle only as a setup/control, not as a new finding by itself.
2. Target realistic security state with existing APIs: PIN retry/validated/blocking state, applet authorization flags, key/container state, transaction buffers, or capability/configuration objects. Do not implement cryptographic algorithms in test CAPs.
3. Prove victim identity, independent baseline, exact changed field/bytes, unaffected controls, and whether normal API operations observe the modified state.
4. Carry the forged/mis-owned reference through reset, GC/compaction, package/dependent deletion, AID/package reinstallation, and slot reuse. Test durability and whether cleanup invalidates it.
5. If persistence behavior or firmware persistence code changes, measure profiling-build `CHOUPI:FS_APDU` `sync_bytes` and `journal_bytes`; collect acceptance evidence on normal builds.

**Pass/fail:** durable impact requires the unauthorized security-state change or retained access to survive the named lifecycle boundary with valid subsequent service. Absence of a sensitive victim is not evidence that the original byte-array violation was harmless. Stop once realistic durable impact is established or all intended sensitive operations are blocked at identified checks.

## B3 — Real flash-tear and recovery testing

1. Use an existing controlled power-cut/tear mechanism; do not simulate arbitrary registry/flash corruption and call it a power tear. If no physical mechanism can hit a window without new firmware instrumentation, record that gap and use only a labeled host tear model.
2. Exercise faults before, during, and immediately after flash synchronization for:
   - persistent field/array updates, transaction commit/rollback, and transaction-created references;
   - PIN retry decrement, validated state, blocking state, and comparison-result visibility;
   - LOAD publication/INSTALL and package-registry updates;
   - DELETE/delete-related, GC, and compaction/metadata relocation;
   - non-atomic copy/fill, explicitly checking its weaker atomicity contract rather than demanding transaction semantics it does not have.
3. After every interruption, verify exact prior/new-state possibilities, object/reference identity and reachability, journal/CRC recovery, package/instance metadata, and independent allocation/LOAD/DELETE. A healthy ISD response alone is insufficient.
4. Bound to one decisive tear per reachable window and preserve physical evidence per chip ID. Restore the coordinated image/card state after destructive cases.

**Pass/fail:** mixed persistent states, unreachable-but-registered objects, stale references, inconsistent package metadata, unauthorized PIN-state transitions, or unrecoverable supported operations are candidate findings. Expected rollback or non-atomic partial payload behavior must be classified according to SPEC rather than automatically labeled corruption.

## B4 — Reference lifetime across abort, deletion, reset, and reuse

1. Build a bounded matrix of allocation owner, retaining context, root kind, transaction nesting, and lifecycle event. Cover nested SIO chains, library statics, cached/fresh exceptions, global/transient arrays, instance/static fields, and indirectly retained object graphs.
2. Combine abort with DELETE/delete-related, deselect/reset, GC, package replacement, AID reuse, and dynamic-package slot reuse. Include both legal and architecturally denied retention routes.
3. After replacement allocations, check reference identity, owner, type, length, payload, and native/API usability. Use distinguishable replacements and independent aliases to distinguish nulling, stale references, handle reuse, and UAF.
4. Test B9 and later fixes against exactly the same matrix, but do not infer whole-matrix correctness from the previously closed global-array path.

**Pass/fail:** promote only when a retained or reused object has an independently observable wrong identity/type/owner/data effect. Bounded no-UAF outcomes remain coverage evidence, not proof of absence.

## B5 — Exact fixed-oracle acceptance on normal ARM

1. Replay the unchanged malicious CAPs and victim oracles for A1 `78373966`, B9 `b25e7ded`, N5 `27a111e4`, H07 `c1e4679c`, and fixed import-cycle admission.
2. Pair each fixed run with the vulnerable operation already proven, plus legitimate SIO, transaction, array, and package-management controls. Ensure fixed setup reaches the intended boundary before crediting rejection.
3. Follow each case with next-valid APDUs, reset where lifecycle state matters, GC, and independent LOAD/DELETE. Use deletion ON and diagnostics OFF for acceptance.
4. Use freshly packaged empty-card UF2s where campaign rules require them; preserve unrelated existing card contents by choosing another released token instead of deleting it.

**Completion:** each exact fix has a physical pass/fail result or an explicit hardware/setup blocker. Host-only results remain visibly separate.

## B6 — Descriptor and whole-CAP differential campaign

- Construct semantically equivalent Descriptor-present and Descriptor-free CAPs and compare receiver association, CP/type resolution, access kinds, static initialization, method-body selection, exception handling, and interface dispatch.
- Add structure-aware component mutation: duplicate/optional components, inconsistent component/header lengths, cross-component count disagreements, truncated final components, extreme but bounded counts, and conflicting class/export/CP metadata.
- Differentially compare host sanitized parsing and selected physical cases; check controlled rejection, next-valid service, and absence of partial package publication.
- Prioritize disagreements that reach a concrete integrity/native/persistent sink. Pure converter/conformance differences remain non-security findings.

**Do not repeat:** unbounded random bytecode mutation already covered by the 100,000-input instruction-boundary campaign unless a new cross-component oracle is attached.

## B7 — GlobalPlatform/APDU transport and state-machine campaign

- Exercise short/extended APDU length inconsistencies, chaining boundaries, interleaved SELECT/RESET, reconnect races, and secure-channel termination during sensitive operations.
- Test LOAD block replay/reordering/omission, repeated final blocks, premature INSTALL, oversized logical images within bounded storage, and disconnects between LOAD and INSTALL.
- Test SCP03 session replay/state assumptions, key replacement and old-key rejection, package replacement, and interrupted DELETE/delete-related operations.
- Verify that rejected/interrupted operations neither publish partial packages nor alter unrelated packages, applet selections, persistent objects, or future authentication.

**Scope:** classify protocol-only interoperability failures separately from authorization bypass, persistent corruption, or next-valid-service failure.

## B8 — Native API and nested-SIO boundary campaign

1. Systematically test signed lengths, near-maximum values, overlapping ranges, transient/persistent mixtures, and source==destination behavior in `Util`, APDU, crypto, PIN, random, and key APIs.
2. Exercise uninitialized/reused objects, crypto `update`/`doFinal` transitions, exceptions after partial native work, native scratch pressure, and subsequent legitimate reuse. Require concrete OOB access, cross-object mutation, secret persistence, or uncontrolled native failure for promotion.
3. Build caller→server→second-server SIO chains with transactions, exceptions, return-kind mismatches, deselect, and reset at each level.
4. Verify current/previous context, owner, JCRE privileges, and exception-frame restoration after every nested unwind. Repair the blocked reverse-H05 server-reference and H02 wrong-object positive controls before judging those paths.

**Stop:** once each API/SIO family has either a concrete sink, a dominant input/owner guard, or a specifically documented unreachable setup. No general API-conformance campaign without a security oracle.

## B9 — Consolidation and restoration

- Append raw results, positive/negative controls, setup failures, exact attribution, and limitations after every completed phase.
- Re-read decisive logs, recompute hashes/decoded fields, and independently distinguish vulnerable reproduction, fixed rejection, conformance behavior, and harness failure.
- Rank new findings by realistic confidentiality, integrity, persistence, and availability impact; map them to SPEC and security requirements without changing requirement status.
- Re-run fixture verification, remove generated packages, restore coordinated firmware/card state, run required normal ARM gates after any flash, and release all tokens.
- Confirm no emulator/monitor/campaign remains and inspect final Git status without reverting peer or pre-existing work.

**Campaign stopping rule:** B1–B5 must each end in a demonstrated effect, named dominant guard, or concrete setup/hardware blocker. B6–B8 may be deferred explicitly; deferral is not a pass. The campaign ends without repeated variants once the terminal security question for each executed track is answered.
