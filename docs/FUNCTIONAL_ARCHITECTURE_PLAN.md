# Plan — Pico JCVM functional architecture reconstruction

Saved from the 2026-12-16 planning conversation. The planning checkout was `05946e134a546db5557c7cf198008f6d93177a56`. Freeze the actual execution revision separately in [the register](FUNCTIONAL_ARCHITECTURE_PROGRESS.md). Deliver [the functional architecture](FUNCTIONAL_ARCHITECTURE.md).

## 1. Scope and intended outcome

Write for a developer who knows embedded systems and Java Card but has never seen this implementation. Enable them to follow APDUs, install and run CAPs, understand native services and persistent state, find change sites and downstream effects, and distinguish implemented behavior from obligations and evidence. Organize around behavior and cooperation. Keep exhaustive API listings and security assessments in their existing homes.

## 2. Preliminary repository assessment

The planning checkout was main, three commits ahead of local origin/main. SA (docs/SECURITY_ARCHITECTURE.md) first appeared at `05946e13` with implementation and ledger pinned at `c4f12bcfbfad4ae35f3cec76d8b72823bbc53a39`. The intervening changes were documentary. Compare candidate `36aa6d5a` independently. Preserve working edits to SA, release notes, handoff, progress and reviews.

Use Raspberry Pi Pico 2 RP2350 ARM Cortex-M33 `rp2350-arm-s` full VM, normal max_crypto with deletion enabled. Separate the local baseline build. Check Java Card Classic 3.0.5, selected 3.2 preview and CAP 2.1/2.2/2.3 support independently.

Recheck javacard-api ea7259be9508, sdks 282c7f510d70, rommask 6736a0cd93bc, capmap-free c94b09a128ea, choupi/os f12c59797c24 and uninitialized STM32CubeF4 5d01400afd60. Check SDK 079c6f390236, Mbed TLS 0bebf8b8c7f0, TinyUSB 86ad6e56c170, mlkem-native 438f0da19dc3 and mldsa-native d2149e63337e against actual inputs.

Read AGENTS.md, SPEC.md, SEC_SPEC.md, docs/{FIRMWARE_JCVM_ARCHITECTURE,SECURITY_ARCHITECTURE,CAP_EXECUTION_TRUST_MODEL,FILESYSTEM_ABI,NATIVE_PROGRESS_CALLBACKS,supported-profile,diagnostics-migration-plan}.md, docs/{SECURITY_ARCHITECTURE_PLAN,SECURITY_ARCHITECTURE_PROGRESS}.md, security/requirements.yaml, tests/README.md, TODO.md, RELEASE_PLAN.md and progress.md. Discover further sources through the build, fixtures, Git history and current callers.

## 3. Method

Separate REQ (product), SPEC (external), DESIGN (intention), IMPL (source), BUILD (selected artifacts), TEST (observation), HIST (historical), INFER (interpretation) and GAP (unresolved). Product INV-xx prevails over security requirements. Keep SEC_INV_xxx separate. Follow repository conflict procedures.

For every package identify obligations and observable behavior, establish target inclusion, trace callers and callbacks, identify types and owners, follow success, failure, cleanup, exhaustion and reset, compare configurations, reconcile documents and history, collect tests and limitations, then write and record the result immediately. Cite revision, path, symbol and line range. For generated code identify producer, inputs and artifact. Each chapter should cover purpose, interfaces, data model, transitions, processing, errors, resource limits, variants, rationale, evidence, limitations and SA references.

## 4. Working decomposition

```mermaid
flowchart TB
 H[Host and PC/SC] --> U[TinyUSB and CCID] --> R[APDU routing]
 R --> G[GlobalPlatform] --> L[CAP loading and linking] --> J[JCRE]
 R --> J --> V[Interpreter] --> N[ROM and native APIs] --> C[Crypto]
 V --> O[Objects]
 N --> O
 J --> O
 G --> P[Persistence]
 L --> P
 O --> P --> F[Platform]
 C --> F
 U --> F
 B[Generated configuration] -.-> N
 B -.-> V
 B -.-> C
 B -.-> F
```

Verify arrows, globals and layer crossings. A source directory need not be a component.

## 5. Work packages

Paths below use S for src and J for choupi/src. Parentheses give prerequisites.

### P — Evidence baseline

Run `git rev-parse HEAD`, `git status --short --branch`, `git submodule status --recursive`, `git diff --name-status c4f12bcf HEAD`, `git diff --name-status 36aa6d5a HEAD` and `git ls-files`. Use log, blame and progress records for decisions. Freeze revisions, configuration and source inventory. Assign every major requirement, component and evidence source to a package.

### A — Platform (P)

Follow CMake, S/choupi_pico2.cpp, J/main*.cpp, S/flash_layout.hpp, pico_stdio_stream.c, usb_task_budget.hpp and reference/{board,silicon}.md. Trace SDK startup, clocks, interrupts, peripherals, watchdog, cooperative scheduling, memory, allocation failure, reset and recovery to the first APDU. Deliver initialization sequence, platform dependencies and memory map.

### B — Build and deployment (P)

Trace both CMake files, tools/{build,build-pc,cycle,package-empty-card-uf2,javacard-support.py,extract-rom-metadata.py}, S/choupi_rommask.S.in and third_party/README.md. Compare baseline, base, no_aes, minimal, symm_crypto, asymm_crypto, symm_crypto_ctr and max_crypto in config/javacard-support.json. Follow inheritance, ROM, native metadata, manifests, flags, modes, image identity, deployment and PC/VPCD differences. Account for producers and consumers.

### C — External communication (A, B)

Trace S/ccid_device.cpp, ccid_{rx_framing,apdu_route,progress_flow}.hpp, short_apdu.hpp, apdu_{cla,status}.hpp and J/vpcd_{protocol,session}.cpp. Map enumeration, assembly, cases, lengths, ownership, routing, transmission, status, chaining, GET RESPONSE and time extension. Check the 1,022-byte declaration and channel exclusions. Deliver transport states and routing matrix.

### D — Management (C)

Read S/ccid_device.cpp, gp_{registry,get_data,delete}.hpp, gp_lifecycle_recovery.cpp, scp03.cpp and cap_load.cpp. Map ISD, identity, registry, session stages, LOAD, INSTALL, SELECT, DELETE, GET STATUS, GET DATA, PUT KEY, pagination and recovery. Trace empty to installed to deleted and record state effects and responses.

### E — CAP (B, D)

Follow S/cap_{load,store}.cpp, cap_package_dependencies.hpp, J/vm_cap_initialization.cpp, jc_cap and jc_handlers. Separate archive, transfer, staging, component views, linked metadata, durable records and execution. Inventory component treatment, imports, exports, class, constant pool, method offsets, descriptors, statics, ROM, slots 56–63, installation and restoration. Produce transformation and lifecycle views.

### F — VM (E)

Start at J/interpretor.cpp Interpretor::run, interpretor_entry.hpp, jc_bytecodes, stack.cpp, frame.cpp, exceptions.hpp and execution_budget.cpp. Follow decoding, operands, kinds, locals, PC, invocation forms, field/array operations, arithmetic, conversions, branches, returns, handlers, native transitions and progress. Derive coverage from dispatch. Show a nested call and unwind.

### G — Runtime (C, E, F)

Trace J/context.cpp, context_registry.hpp, main.cpp, jni.cpp, S/vm_lifecycle.h and vm_applet_context.hpp. Reconstruct registration, selection, process, deselection, context restoration, shareable calls, runtime-owned services and reset. Verify channel and multiselection scope. Deliver event and context transitions.

### H — Memory (E, F, G)

Read J/heap.cpp, jcvm_types, jc_types, types.hpp, applet_owner_allocator.hpp, persistent_inventory.cpp, S/object_deletion_policy.hpp and recoverable_allocation.cpp. Explain object, reference, array, field, owner and root representations. Trace allocation through use, failure, reuse, reclamation and restore. Account for fragmentation and capacities.

### I — ROM and APIs (B, F, G, H)

Trace J/jni.cpp, jc_bytecodes, SDK, S/choupi_rommask.S.in, tools/{rom-api-inventory.py,extract-rom-metadata.py}, J/native_owner_pin.cpp and util_array_ops.hpp. Follow API declaration to generated member to receiver, argument conversion, object access, native result or exception. Include APDU, JCSystem, Util and PIN. Keep SEC-NATIVE-INDEX visible.

### J — Crypto (B, H, I)

Inspect J/native_*, pqc, S/choupi_mbedtls_user_config.h, third_party and support selection. Map key construction, initialization, cipher, signature, digest, random, key pair, agreement, MAC, symmetric, RSA, EC and PQC. Show operation state, update/final, workspace, progress, backend, profile, errors and verification.

### K — Storage (A, D, E, H)

Compare FILESYSTEM_ABI, flash-layout-migration and security/nvm-recovery-model with S/flash_layout.hpp, pico_filesystem.cpp, pc_rp2350_overlay_fs.cpp, cap_store.cpp, gp_lifecycle_recovery.cpp and J/persistent_inventory_flash.cpp. Trace records, indices, overlay, journal, dirty writes, restoration, deletion and exhaustion. Map individual, bulk, non-atomic, transient, PIN and transactional effects across commit, abort and interruption. Check 96 KiB and 8,192 slots.

## 6. Cross-cutting packages

L traces L01 cold boot, L02 restore, L03 activation, L04 LOAD, L05 installation, L06 select/process, L07 extended APDU, L08 native return, L09 crypto progress, L10 commit, L11 abort, L12 deselect/reset, L13 delete, L14 reclamation, L15 exception and L16 recovery. For each retain entry, participants, decisions, representations, ownership, mutations, errors, exit and tests.

M consolidates firmware, RAM, heap, stack, frames, APDU, crypto, storage, timers, reclamation, performance and flash writes. Distinguish declared, measured, calculated and inferred limits. N maps obligations to evidence. O recovers explicit decisions and labels inferred consequences across native execution, portability, scheduling, profiles, storage, identity, deletion, extended APDUs and interoperability.

## 7. Security reuse

Use SA §§2–3,6,8 for A–B, §9 B1/B2 for C/D, C1–2 for E, D1–2 for F, E for G/H, F1/F2 for I/J and G1–2 for K. Compare §§11–12 with L, §§13–14 with N and §§8,15–17 with O. Reconcile reset, identities, dispatch, records and support. Preserve verdicts and discrepancies.

## 8. Verification

Map ID, behavior, authority, component, symbol, configuration, test, result, status, remaining gap and security reference. Separate source, generated evidence, unit tests, PC integration, physical development, normal empty-card campaigns and independent clients. Review tests/{unit,integration,hardware,fixtures}, GPPro, JCAlgTest, API suite, ECTester, KAT, persistence, pressure, Linux and Windows reports. Prefer existing evidence and focused non-destructive checks. If fresh build evidence is necessary use tools/doctor, tools/fixture-path --verify and tools/build arm --profile max_crypto. Follow AGENTS for hardware and candidate exceptions. Preserve jc305 and preview pins, client identities and external Windows selection.

## 9. Illustrations

Cover context, dependencies, build, boot, memory, APDU, management, CAP, interpreter, frame, applet, object, native, backend, storage, transaction and verification relationships. Use maintainable Mermaid or precise tables where appropriate. Check every arrow.

## 10. Manuscript

Sections 1–4 summary, evidence, compatibility, components. Sections 5–15 A–K. Sections 16–23 lifecycle, walkthroughs, errors, resources, verification, decisions, limitations, navigation. Include component, structure, requirement, build, evidence, SA and terminology indexes inline or as appendices.

## 11. Order

P → A/B → C/D → E → F/G → H → I/J → K → L/M → N → O → review. Establish the platform and command path before detailed VM analysis. Revisit chapter drafts at integration.

## 12. Continuity

Maintain the linked register, update progress and handoff per .agent/SESSION_CONTINUITY.md, preserve unrelated edits, use scoped commits. Resume from the plan, register and partial document. On drift compare the pin with HEAD and reopen affected consumers.

## 13. Acceptance

Check subsystem, interface, data, normal and exceptional flow coverage. Resolve citations, artifact provenance, limits and diagrams. Give each product invariant a disposition. Distinguish exclusions, gaps, test tiers and candidate decisions. Compare SA without altering conclusions. A newcomer must be able to locate an API extension, installation, APDU delivery, reference resolution, durable update, crypto selection, physical verification and affected regression suites.

## 14. Starting point

Begin with P, A and B and trace a full APDU. Maintain navigation from functionality to implementation and evidence and from implementation to affected obligations.
