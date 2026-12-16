# Reconstructing Pico JCVM security architecture

This is the execution plan. Begin work on `docs/SECURITY_ARCHITECTURE.md` only in the subsequent documentation assignment. The reader should be able to follow a decision from principal and input through trusted state, enforcement, outcome and evidence. Organize by security property and mechanism. Put chronology only where it explains a design choice.

## 1. Freeze the evidence

Planning snapshot on 2026-12-16 for mcubench/pico-jcvm, Git `144aa16b25c3d1a56f98ea8876594b5db623adb6`. Exclude the local release note edit and untracked daily review dated 2026-12-16 from pinned claims. Record separately any newer user decisions. Recursive checkout observed below.

| Path | Git revision |
|---|---|
| choupi/javacard-sdk/javacard-api | ea7259be9508ffb4b29c6104ac0a7fa01494f2ba |
| choupi/javacard-sdk/javacard-api/sdks | 282c7f510d704045ad12c8a6525287e7ab7b82d5 |
| choupi/javacard-sdk/rommask | 6736a0cd93bcb1318e4064134218f5ffb6d5dfe6 |
| choupi/javacard-sdk/rommask/capmap-free | c94b09a128eaa7c4d20d53d9c24e4c12f810caf4 |
| choupi/os | f12c59797c24e86af9419ebdf5b00df4132b749c |
| choupi/os/STM32CubeF4 | 5d01400afd60410f6e049cbd19179a67d44d53fd (gitlink only, uninitialized) |

Use the full `pico2_choupi` target, RP2350 ARM Cortex-M33 `rp2350-arm-s`, normal `max_crypto` as the primary source configuration. Object deletion on, telemetry, profiling and test hooks off. Compare baseline, symm_crypto, asymm_crypto and other selections in `config/javacard-support.json` (SHA-256 `acdf5562b098c0d429e46aee91f3fd873b4bbeb0f157430320a935ded54b7c1d`). Separate PC/VPCD, smoke, diagnostic and ad hoc Hazard3 evidence. Local `build/arm/build-provenance.txt` showed normal baseline, CPLC source ID `0xFA5D1C445D13293C`. No matching max_crypto binary assumed.

Run from repository root before assigning work and again at integration.

```sh
git rev-parse HEAD
git status --short --ignore-submodules=none
git submodule status --recursive
sha256sum config/javacard-support.json
git ls-files AGENTS.md '*/AGENTS.md' docs security src choupi tests tools config third_party
./tools/security-requirements check
```

Record the selected source SHA as R. Use `git show R:path` and `git grep -n pattern R -- path` with actual substitutions. For submodules use their own pinned Git objects. Never reset a shared checkout. On drift compare `git diff --name-status R HEAD`, including pins, generated inputs and test changes. Keep one coherent R or explicitly rebaseline and reopen affected rows and consumers. Mark inaccessible dependencies unknown. Check actual target inclusion before attributing an effect to missing STM32 sources.

### Authority and discovery

* Read AGENTS.md, SPEC.md, SEC_SPEC.md, .agent/SESSION_CONTINUITY.md and .agent/HANDOFF.md first. SPEC product INV-xx prevails. Security requirements v3 §3 INV-NN maps to SEC_INV_0NN. Never merge these namespaces. Only the user changes invariants. Stop affected work on new conflicts, record through .agent/EXT_REQUESTS.md and request owner disposition including required ledger residual-risk handling. Leave YAML untouched under this mandate.
* Read `docs/security/Java_Card_VM_Security_Requirements_v3.md` and `docs/security/pico-jcvm_Security_Validation_Plan.md`. Take IDs, applicability, reviewer decisions and evidence pointers from `security/requirements.yaml`. Compare generated `security/DASHBOARD.md`. Preserve reviewed and draft distinctions. Only the user sets reviewed applicability. Preserve independent reviewer/user verdicts separately from observations.
* Design inputs under docs/ include FIRMWARE_JCVM_ARCHITECTURE.md, CAP_EXECUTION_TRUST_MODEL.md, supported-profile.md, FILESYSTEM_ABI.md, flash-layout-migration.md, NATIVE_PROGRESS_CALLBACKS.md and diagnostics-migration-plan.md. Read all docs/security/ maps including security-policy-notes.md, static-review-list.md and held-out-regressions.md. Date each via Git. Recheck old memory maps, line numbers and verifier decisions.
* Compare TODO.md, RELEASE_PLAN.md, README.md, pinned release notes, .agent/QKB.md, .agent/EXT_REQUESTS.md, .agent/archive/, docs/archive/, docs/reviews/KIMI_REVIEW.md, docs/reviews/, docs/*review*, docs/security_analysis_summary*, fix plans and progress.md. Search by ID, symbol and Step-Id. Use `git log --follow -- path`, `git log -S 'symbol' R -- path`, `git show SHA -- path` and compare against R. Track original observation, remediation, subsequent changes, independent closure and current scope separately.
* Enumerate target translation units, headers, generated ROM and JNI tables, compile definitions, link inputs and excluded alternatives from CMakeLists.txt, choupi/CMakeLists.txt, choupi/diagnostics.cmake, tools/build and generation scripts. Check .gitmodules, third_party/README.md (mlkem-native 438f0da19dc3, mldsa-native d2149e63337e), local PQC settings, .agent/TOOLCHAIN.md, SDK, TinyUSB and Mbed TLS pins from available provenance. Distinguish declared upstream revision from verified bytes. Compare matching cache, build.ninja, ELF map, support manifest, ROM/JNI hashes, normal-image checks and UF2 hash when available. Missing artifacts limit binary claims.
* Inventory tests/README.md, tests/{unit,integration,hardware,redteam}, tests/fixtures/manifest.json, tools/test-security-unit, tools/test-review-regressions and linked wrappers. Follow references to artifacts/, build/ and archived results. Record missing or overwritten logs explicitly.

## 2. Repeatable analysis procedure

Use the following contract in **every** package below. A session covers one named stage, opcode/API family, transition group or at most 25 ledger entries. Split larger groups and retain a list of remaining members. Stop at a recorded boundary with the next exact path, symbol or ID.

1. State the asset, owner, required confidentiality, integrity, availability or lifetime property, and incoming principal. List inputs, mutable state, boundary, trusted dependencies and downstream consumers.
2. Attach product and security IDs, exact requirement text anchors, applicability and design intent. Separate obligations, documented choices, historical behavior, current source, execution evidence and inference. Mark rationale inferred with its basis or unknown.
3. Start from entry points and follow calls to the state change or output. Then start from state writers, dispatch tables and shared guards and enumerate callers. Include compile guards, indirect calls, restore paths, alternate backends and exceptions. Record excluded paths with reasons.
4. Give each distinct decision a stable local key such as C2.01. Record stage, triggering event, operand origin and units, actor/context, predicate including bounds and ordering, state consulted, authority granted, protected property and why the check belongs here. Split compound checks with different effects. Group identical paths only with an explicit member list and shared evidence.
5. Trace both outcomes through callers. Capture exact return, exception, status word or transport outcome where defined, translation layer, side effects already visible, cleanup, rollback, restored identity, durable state and next command behavior. Mark unknowns. Separate intended guarantees from observed postconditions.
6. Connect adjacent layers. Identify what each assumes of the previous layer, which later check repeats a property, and whether both depend on the same metadata or code. Record common dependencies before describing independent protection.
7. Match each decision to existing cases and their actual assertions. Check positive, rejection, cleanup and subsequent-state coverage where relevant. Identify what was observed only indirectly. Follow the historical trail above and confirm the current symbol and callers.
8. Join requirements → mechanisms → evidence and mechanisms → purposes → requirements. Give unassigned mechanisms a reason and review owner. Give every unmapped requirement an explicit disposition. Record contradictions with both citations, affected claim, uncertainty and next documentary check. Track known gaps through TODO references. Do not repair them.
9. Deliver the section, indexed decisions, diagram edges, evidence rows, uncovered members and open questions. Reconcile with neighboring packages before closing. A documented unknown can complete analysis only with search scope, impact and next evidence needed.

### Threat model worksheet

For every boundary fill in actor, initial privilege, controlled input or event, credentials, inaccessible state assumed, requested operation, decision maker, asset, allowed effect, forbidden effect, invariant, mechanism keys, evidence and residual assumption. Follow each asset from creation through use, delegation, reset, deletion and reuse. Distinguish logical authority from processor privilege. Use the following starting hypotheses and verify each against R.

| Principal or event | Boundary and question | Initial anchors |
|---|---|---|
| External host | USB to CCID to APDU. What selects the recipient and limits session authority? | INV-06/09/22, SEC_INV_021/024 |
| Authenticated administrator | SCP03 to registry and key operations. Which commands and states are authorized, and what assurance does a public default credential provide? | INV-11/12/18, GP-01, SEC_INV_018 |
| Supplied CAP | Bytes to metadata to executable package. What is established locally and what depends on a producer? | INV-18, SEC_INV_003/006/018 |
| Installed applet | Bytecode to VM state, native APIs and resource pools. Which identities and privileges persist? | SEC_INV_004/008/013/017 |
| Foreign applet or delegated service | Distinguish same-package peers, other contexts, JCRE and shareable calls. What authority returns with a reference? | INV-19, SEC_INV_001/002/005/012 |
| Physical actor or interruption | Distinguish reset, tear, fault, observation and firmware replacement. Which effects are modeled? | INV-14/20/21, SEC_INV_010/020/022/023/024 |
| Build or firmware controller | Which toolchain, ROM, linked code and boot assumptions determine the trusted base? | INV-01–05/23–25, SEC_INV_003/014 |

INV-18 explicitly keeps uploaded code untrusted after authenticated LOAD. Trace administrative permission, structural acceptance, executable admission and runtime authority separately. Treat boot lockdown, BOOTSEL, SWD and OTP after upload as external residual assumptions. Do not infer protection from the ARM target name or treat side-channel best effort as certification.

## 3. Work packages

All rows inherit sections 1–2 and the recording rules below. Paths without prefixes in implementation columns are relative to src/ or choupi/src/ as indicated by the group. S, M, L and XL mean one, two, three to four, and five or more bounded sessions respectively. Dependencies refer to availability of the upstream inventory. Final reconciliation occurs in Z.

| ID, size, needs | Additional inputs and implementation starting points | Questions and required evidence for completion | Chapter |
|---|---|---|---|
| P M, none | Authority set, configuration and checkout above | Freeze R and assign every ledger ID, target family and artifact to a package. Record exclusions and missing provenance. | 2, 17 |
| A M, P | Firmware overview, toolchain, CMake, src/choupi_pico2.cpp, flash_layout.hpp, choupi/src/main_arm.cpp, ROM inputs | Trace reset to ready, image identity, startup trust, privilege, MPU and memory regions, single-core and shared execution assumptions. Deliver component, dependency and privilege map with evidence for explicit settings versus inherited defaults. | 3–6, 8, 9A |
| B1 M, A | Supported profile, callback design, src/ccid_device.cpp, ccid_rx_framing.hpp, ccid_apdu_route.hpp, apdu_cla.hpp, short_apdu.hpp | Map packet assembly, length units, buffers, extended APDU eligibility, CLA/channel handling, selection, progress, abort and disconnect. Deliver routing table and per-event state effects including excluded logical channels and T=1 waiting-time extension. | 9B, 11 |
| B2 L, B1 | Security policy, src/scp03.cpp, choupi_pico2.cpp, gp_registry.hpp, gp_delete.hpp, gp_get_data.hpp | Trace authentication, key replacement, secure messaging levels, integrity, counters, session termination and per-command permissions including queries. Map LOAD, INSTALL and DELETE authority, registry changes and failure outcomes to C and G. Deliver command/state matrix without secrets. | 5, 8, 9B |
| C1 L, B2 | Trust model, admission-map.md, CAPIN reviews, src/cap_load.cpp, cap_store.cpp, choupi/src/jc_cap | Separate LOAD assembly, framing, required components, versions, counts, lengths, package/module/instance/ROM AID uniqueness and publication. Deliver component and namespace tables including failure before and after staging. | 9C, 11 |
| C2 XL, C1 | Requirements §6, architecture-security.md, src/cap_* headers, choupi/src/jc_handlers, vm_cap_initialization.cpp | Split Descriptor present/absent, Class, Method, constant pool, Export, Import, static data, dependency cycles and linking. Trace cross-component offsets, tokens, signatures, body bounds, executable regions, INSTALL entry contract, upgrade, initialization and rollback. Deliver per-stage coverage of off-card assumptions, on-card checks, deferred checks and unproven verifier goals. | 8, 9C, 12 |
| D1 L, C1 | check-inventory.md, choupi/src/interpretor.cpp, stack.cpp, frame.cpp, jc_bytecodes/, src/cap_instruction_boundaries.hpp | Inventory opcode table and handlers. Trace operand fetch, PC, branches, switch targets, arithmetic, stack/local bounds, types, reference representation and metadata protection. Deliver opcode family table including unsupported encodings and termination. | 9D |
| D2 L, D1 and C2 | Trust model, choupi/src/jc_bytecodes/bc_invoke.cpp, bc_return.cpp, bc_exceptions.cpp, jni.cpp, execution_budget.cpp | Trace frame creation, resolution, argument and return kinds, handlers, unwind, budget and ROM-only native dispatch including impdep restrictions. Deliver frame and authority transition table on success and exception. | 9D, 11 |
| E XL, D2 | Isolation reviews, choupi/src/context.cpp, context_registry.hpp, heap.cpp, applet_owner_allocator.hpp, jc_bytecodes/, src/vm_applet_context.hpp | Map owner creation, liveness, object, array, field, static and native access. Distinguish applet, package, JCRE exceptions and shareable interfaces. Trace nested calls, callbacks, arguments, saved roots, returns, exceptional exits and stale references. Deliver access matrix and context diagram covering same and foreign packages. | 9E, 11–12 |
| F1 L, D2 | check-inventory.md, ROM/JNI tables, choupi/src/jni.cpp, native_*, util_array_ops.hpp | Enumerate reachable native entries and receiver, argument, object, type, range, context, alias and result checks. Trace exception translation and unsupported services. Deliver per-family dispatch inventory reconciled to selected ROM and support manifest. | 9F |
| F2 XL, F1 and E | crypto-vectors.md, entropy-inventory.md, choupi/src/native_key.cpp, native_random.cpp, sensitive_buffer.hpp, pqc/, src/choupi_mbedtls_user_config.h | Follow entropy, generation, import, persistence, authorized use, replacement, clearing, deletion and intermediate buffers on both exits. Separate API semantics from backend guarantees, profile subsets, PQC and hardware KAT evidence. Deliver key lifetime and algorithm/backend tables. | 9F, 15 |
| G1 XL, A and B2 | FILESYSTEM_ABI.md, nvm-recovery-model.md, src/pico_filesystem.cpp, gp_lifecycle_recovery.cpp, cap_store.cpp, choupi/src/persistent_inventory* | Map flash records, journal, commit point, recovery choices, integrity uncertainty, registry and installation consistency. Separate individual atomic writes, atomic Util blocks, non-atomic operations, transactions, aborted new references and metadata grouping. Deliver before/during/after recovery table including failed rollback. | 9G, 11 |
| G2 L, G1 and E | OwnerPIN review, choupi/src/native_owner_pin.cpp, heap.cpp, context.cpp, deselect_transient_access.hpp, src/object_deletion_policy.hpp | Trace retry durability before observation, validated/blocking state outside transactions, transient clear events, deletion roots, incomplete traversal, lifetime and reuse. Deliver state lifetime table including disconnect, reset, deselect and power loss. | 9G, 11 |
| H L, B–G | containment.md, diagnostics plan, src/recoverable_allocation.cpp, native_progress_guard.hpp, vm_diagnostics.h, build switches | Reconcile resource limits, exhaustion, watchdog, failure translation, redundant decisions, fault and side-channel assumptions, diagnostic exposure and production exclusions. Deliver failure matrix, profile deltas and shared dependencies for each claimed layer. | 7, 10–12, 15 |
| V L, P then A–H | Validation plan, release-evidence.md, fixtures, wrappers, logs, history and ledger | Classify every cited case, result, applicability decision and open discrepancy. Compare test assertions to mechanism rows and exact image scope. Deliver evidence index, discrepancies and both trace directions. | 13–17 |
| Z M, H and V | All completed rows and diagrams | Walk host command, admission through first invocation, delegated call through unwind, key use and reset, and deletion through recovery end to end. Resolve inconsistent names and scope. Apply checklist and write summary last. | 1–17 |

## 4. Coverage register

Each primary owner reconciles the full invariant text with contributing packages. These are assignments, never verdicts. P and Z also review every product invariant. V checks all rows.

| Security ID | Primary | Contributors and decision to trace |
|---|---|---|
| SEC_INV_001 | E | D2 F1 G2 private reads |
| SEC_INV_002 | E | D2 F1 G1 private writes |
| SEC_INV_003 | D2 | A C2 F1 native authority |
| SEC_INV_004 | E | C2 D1 G2 reference and owner origin |
| SEC_INV_005 | E | D1 F1 G2 live authorized region |
| SEC_INV_006 | D1 | C2 D2 executable extent |
| SEC_INV_007 | D1 | C2 D2 transfer destinations |
| SEC_INV_008 | D1 | A E G1 trusted metadata |
| SEC_INV_009 | B1 | C1 D1 F1 H input and memory bounds |
| SEC_INV_010 | G1 | B2 G2 interrupted updates |
| SEC_INV_011 | G2 | E F2 transient reuse |
| SEC_INV_012 | D2 | B1 E G2 privilege restoration |
| SEC_INV_013 | F2 | B2 E F1 G1 secret access |
| SEC_INV_014 | H | C2 D1 E independent defenses |
| SEC_INV_015 | H | A–G failure postconditions |
| SEC_INV_016 | G2 | B2 E F2 G1 deletion |
| SEC_INV_017 | H | B1 D2 F2 G2 resource containment |
| SEC_INV_018 | C2 | B2 C1 D1 executable admission |
| SEC_INV_019 | G1 | B2 C2 E G2 lifecycle consistency |
| SEC_INV_020 | G1 | B2 E G2 recovery authority |
| SEC_INV_021 | B1 | B2 H transport and routing |
| SEC_INV_022 | G2 | B2 G1 durable authentication charge |
| SEC_INV_023 | H | A B2 F2 G1 G2 fault assumptions and redundancy |
| SEC_INV_024 | B1 | B2 E G2 reset and deactivation |

| Product IDs | Owners |
|---|---|
| INV-01, INV-02, INV-03, INV-04, INV-05 | A D2 F1 F2 |
| INV-06, INV-07, INV-08, INV-09 | B1 C2 F1 F2 V |
| INV-10, INV-11, INV-12 | B2 G1 V |
| INV-13, INV-14, INV-15, INV-16 | G1 G2 H |
| INV-18, INV-19 | C1 C2 D1 D2 E |
| INV-20, INV-21, INV-22 | A B1 C1 F2 G1 H |
| INV-23, INV-24, INV-25, INV-26, INV-27 | P A H V |
| INV-28 | C1 D2 F2 G1 H |

INV-17 and INV-29 are intentionally unused. Include GP-01 explicitly in B2. Retain the educational-use and well-known default SCP03 key disclosure, replaceability and user decision that SP-GP-PROVISION is no release gate.

P extracts IDs with `git show R:security/requirements.yaml | awk '/^- id: / {print $3}'`. Expect 610 distinct entries at planning R (24 invariants, 483 requirements, 18 mechanisms, 62 acceptance tests, 23 tools). Classify by text and ledger section. Assign mechanism and requirement rows by affected boundary, acceptance and tool rows to V with a subsystem counterpart. Include excluded and undecided entries with rationale and review authority. At Z compare sorted unique ledger IDs against the register in both directions, check duplicate primary assignments before deduplication and separately compare SPEC headings and SEC_SPEC rows. Recompute counts on revision changes. Reconcile handler, native, command and configuration inventories against mechanism membership to catch controls without IDs.

## 5. Evidence and continuity

At execution start create working tables in the eventual document's appendices so evidence survives session changes. Keep stable keys when moving prose. Use one row per item in each table.

* Package register — package/slice, R, owner, queued/active/blocked/review/done, completed members, remaining members, dependencies, section, Step-Id and next action.
* Requirement register — namespace and ID, applicability and reviewer flag as recorded, ledger verdict and date, owner, decision keys, evidence keys, chapter and disposition.
* Decision register — key, actor and asset, precondition and predicate, stage, source and caller, configuration, success and failure postconditions, requirement IDs, evidence keys, implementation status and confidence basis.
* Evidence register — key, kind, revision, test and case, assertion, wrapper and arguments, environment and pins, observed result, artifact and digest, verification tags and limitations.
* Question register — key, competing citations, affected property, impact on wording, owner, next check, linked TODO or external request and resolution authority.

At handoff append a progress.md record under .agent/SESSION_CONTINUITY.md with the Step-Id, reviewed range, checks, decisions and pending keys. Refresh .agent/HANDOFF.md after rereading it, preserving active runs and board state. Use scoped documentation commits and the matching Step-Id and Agent-Model trailers. Resume from R and the package register after compaction. Check the last Step-Id in progress.md and reconcile intervening changes before continuing. Never depend on chat memory or an ignored build directory as the sole record.

### Citation grammar

Use repository-relative paths with one-based inclusive lines from `git show R:path | nl -ba`. Define R once in the document. Use full hashes in the reference index and unique short hashes in prose. Cite a claim adjacent to its decision or table row.

* Current source example — `[src R src/cap_load.cpp#L189-L193 aid_is_reserved]` and `[caller R src/cap_load.cpp#L1288-L1290]`. Follow the caller to its outward result before claiming a status word. Re-find `validate_cap_code` at line 1182 and calls at 1443, 1606, 2030 and 2066 at planning R. Earlier architecture notes use different lines.
* Policy and history — `[SPEC INV-18]`, `[SEC_SPEC SEC_INV_018]`, `[ledger R id=SEC_INV_018]`, `[history bad0dced C12R2-02]`. Include review path and heading for findings. Label documented intent, inference and historical behavior explicitly.
* Verification — `[test revision path::case assertion]`, `[run Step-Id artifact#lines result]`. For example inspect `tests/integration/sio_cross_aid_vpcd_test.py` against `progress.md` Step-Id `20261216-0702-rtk3-a2-a4-single-revert`. Preserve the distinction between suite behavior and independent evidence for each overlapping check. Do not reproduce historical source edits.
* For generated material give generator, input revision, artifact digest and symbol. For gitlinks give nested path and SHA. Where a log is unavailable cite the record as a report and mark raw evidence unavailable. Never fabricate a rationale from a commit title.

Assign **implementation** independently per decision and configuration. Implemented means all scoped routes identified and covered in source. Partially implemented names the covered subset. Not implemented requires a documented search of relevant paths. Configuration-dependent lists each branch and status. Not applicable needs supported scope reasoning. Unresolved covers insufficient or conflicting evidence.

Assign **verification** tags separately. Use source confirmed, existing test identified, historical pass, historical failure, executed pass, executed failure, or not independently verified. Multiple dated observations may coexist. A case name alone establishes no result. Never overwrite ledger status from these classifications.

### Validation limits

Default to source and previously recorded evidence. Only if separately authorized, inspect an existing wrapper and all side effects first, then run a bounded isolated offline non-destructive case with repository wrappers, explicit expectation, timeout, exit status, summary and log. Stop on failure or unexpected effects and report. Exclude live USB, PC/SC, flashing, resets, hardware campaigns, shared services, configuration changes, new tests, exploit work, bypass demonstrations and extraction. No firmware, requirements, test, fixture or build changes. Do not regenerate the dashboard. No new release judgment.

For historical acceptance claims check normal mode, empty-card image, UF2 SHA-256, source/CPLC, chip and exact reader, profile, client and CAP hashes, campaign completeness and cleanup. Consult tests/README.md and fixture manifest, use `./tools/fixture-path --verify` before any acceptance conclusion. Separate jc305 1.8.5 baseline, jc32 1.8.6 preview and external Windows jc32 default with pinned client. Keep diagnostics, VPCD, serial smoke and preserved-storage cycles separate. Preserve accepted power removal for 6efec0c0 and the waiver without evidence for 36aa6d5a. Neither transfers to R. Do not reopen these decisions.

## 6. Proposed document contents and figures

1. Executive summary of supported claims and their limits
2. Scope, revision, configuration and applicability
3. System architecture overview
4. Protected assets and security objectives
5. Threat model and excluded capabilities
6. Trust boundaries and trusted computing base
7. Security invariants and architectural principles
8. Major decisions, rationale and alternatives documented at the time
9. Detailed architecture by subsystem A–G, using the decision register
10. Cross-cutting mechanisms and failure handling
11. Lifecycle and security state transitions
12. Defense in depth and shared dependencies
13. Verification methods and assurance evidence
14. Invariant traceability matrix and reverse mechanism index
15. Residual risks, limitations and assumptions
16. Documentation discrepancies and unresolved questions
17. References, revision index and supporting registers

Use repository-style Mermaid. A draws a component diagram with platform and PC variants separated and a data-flow diagram labeling principals, trust crossings and assets. B2/C draw a sequence from management authorization through staging, linking, publication, invocation and removal with rejection branches. E draws a nested context sequence including caller restoration on unwind. G draws transaction and recovery states. B1/H supply a reset-event matrix across sessions, applets and transient state. Label edges with decision keys and data or authority transferred. Supply textual equivalents. Check every node and edge against R, distinguish assumptions in the legend and omit hypothetical mechanisms from observed paths.

## 7. Definition of done for the reconstruction

Completion means a reader can trace each scoped property to a current decision or an explicit evidence limit. This is a documentation milestone independent of release approval.

- [ ] R, pins, target, toolchain evidence, profile differences, exclusions and missing artifacts are recorded.
- [ ] All sections and figures are present, legible and source-linked. Every principal and asset has a boundary and lifetime disposition.
- [ ] Every package and slice is reviewed. No unexplained inventory omissions, duplicate owners, dangling evidence keys or unassigned questions remain.
- [ ] Both ID comparisons pass. All 24 security and 27 active product invariants at planning R have explicit analysis. Every ledger entry has an owner and disposition.
- [ ] Each decision gives conditions, caller, protected effect, failure translation, cleanup and evidence limits. Reverse tracing reaches a purpose for every significant mechanism.
- [ ] All five Z walkthroughs agree across sections and diagrams. Check normal and exceptional outcomes, identity restoration and durable effects.
- [ ] Historical findings have current-source dispositions. Every verification claim distinguishes identified, reported and independently observed results. Unsupported claims are narrowed or marked unresolved.
- [ ] Check paths, symbols, line ranges, links, commit IDs, case names, artifact availability and Markdown rendering. Review discrepancies against TODO, progress and user decisions.
- [ ] Review the scoped diff, run `git diff --check` on documentation changes and `./tools/security-requirements check`. Confirm unchanged protected files and no device activity. Record validation limits and handoff.
