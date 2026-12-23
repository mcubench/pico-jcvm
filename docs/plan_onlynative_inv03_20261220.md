# INV03-NATIVE-ONLY — Native implementations for built-in Java Card APIs

Proposed 2026-12-20. Baseline commit `c0cd6379` on `migration/monorepo`.
The [product specification](../SPEC.md) and [security invariants](../SEC_SPEC.md)
govern this work. This plan tracks the two existing INV-03 entries in
[TODO.md](../TODO.md), "Finish native API migration" and "Remove the
remaining built-in Java method bodies". Their counts (338 and 388) predate
the current inventory and are refreshed in Phase 0.

## Goal and scope

Eliminate executable Java implementation bodies from the built-in ROM.
Keep the native C++ JCVM interpreter and its support for unchanged, externally
installed CAPs (INV-02). Implement Java Card API behavior in native C++
through trusted ROM dispatch (INV-03). Use approved cryptographic libraries
and hardware known-answer tests (INV-04).

Today a call from an installed applet can run a built-in Java Card bytecode
method, which can in turn call a native method. The target path is:

```text
Installed CAP → JCVM interpreter → ROM method resolution
              → trusted native dispatch → C++ implementation
```

Retain package AIDs and versions, class inheritance, interfaces, method
signatures and tokens, field definitions, persistent object layouts and
native bindings. Permit only the minimal generated instructions needed to
enter and return from trusted dispatch. Keep API behavior out of those
instructions. Host-side Java tools and build-time declarations may remain.

## Baseline and sequence

Reproduce the inventory from the repository root, using the same profile
for generation and linking. `tools/build` regenerates the shared
`build/choupi-pc` ROM outputs for the selected profile, so run the inventory
straight after each build. Repeat with `--profile baseline` before changing
code.

```sh
./tools/build arm --profile max_crypto
python3 tools/rom-api-inventory.py
```

The normal ARM `max_crypto` build contained **449 native signatures and 217
remaining concrete Java signatures** (666 total, excluding abstract methods).
The linked ROM filesystem SHA-256 was
`a5c12af72db32275d646d06ae6854a50f2af37b39f722d584835d6abb2ea55e1`.
The [inventory tool](../tools/rom-api-inventory.py) compares the generated
filesystem with the linked image and classifies signatures using JCA and
dispatch records. It does not establish runtime reachability of each method.
The target is zero remaining Java implementation bodies. The final native
count depends on which internal methods can be retired safely.

| Phase | Scope | Remaining signatures | Priority |
|---|---|---:|---|
| 0 | Inventory, tooling and regression baseline | — | P0 |
| 1 | Java Card framework | 27 | P0 |
| 2 | Security and crypto | 23 | P0 |
| 3 | Services and RMI | 12 | P1 |
| 4 | Framework utilities and math | 17 | P1 |
| 5 | Strings | 23 | P1 |
| 6 | BER-TLV | 49 | P1 |
| 7 | Biometry and external memory | 15 | P2 |
| 8 | GlobalPlatform | 47 | P1 |
| 9 | Bootstrap and runtime | 4 | P1 |
| 10 | Enforce native-only built-in ROM | — | P0 |
| | **Total** | **217** | |

### Phase 0 — Establish a regression baseline

- Extend the inventory with JSON output keyed by package, class, method
  and descriptor. Record profile, image identity, implementation type,
  expected behavior, migration status and evidence.
- Classify each entry using the table below. Identify direct ROM calls,
  external CAP calls, callbacks and profile-specific paths. Document
  unknown reachability. Estimate effort after classification.
- Record passing and failing PC and hardware tests, firmware and ROM sizes,
  RAM use and available heap. Capture package exports, method tokens and
  object layouts for later comparisons.
- Resolve the known SEC-NATIVE-INDEX discrepancy (see
  [TODO.md](../TODO.md), Security validation) in the generated APDU
  global-array check. Preserve its semantic assertion.
- Replace the stale counts in both TODO.md INV-03 entries with the
  Phase 0 inventory.
- Record two design prerequisites before the dependent batches start:
  the shared runtime-owned exception instance used by every `throwIt`
  (`Heap::addRuntimeException`, needed by Phases 1–3 and 7), and native
  re-entry into overridable bytecode methods (needed by Phase 3). Earlier
  slices left these methods in Java because neither mechanism exists.
- Fail the build on any new unapproved Java signature. Compare signature
  sets per profile so one removal cannot conceal a new implementation.
  Remove entries as each batch passes validation.

| Existing body | Action |
|---|---|
| Functional Java implementation | Port behavior and error handling to C++ |
| Wrapper around an existing native | Reuse the native path directly |
| Empty constructor | Preserve required initialization and receiver checks |
| Exception factory | Reuse native exception construction and propagation |
| Placeholder or unsupported API | Establish the specified unsupported behavior and report support honestly under INV-08 |
| Internal bootstrap | Move necessary initialization into native code |
| Obsolete method | Prove absence of linkage, layout and runtime dependencies before removal |
| Duplicate functionality | Consolidate in a shared native implementation |

### Phase 1 — Core framework

Start with the eight `throwIt` exception factories once the shared
exception-instance design exists. Each `throwIt` must reuse the one
runtime-owned instance rather than allocate. `Applet.install` depends on
the same design through `ISOException.throwIt`. Then convert
`Util.arrayCopy` and `Util.arrayCopyNonAtomic`, and the 16 OwnerPIN-related
methods (`OwnerPIN` 9, `OwnerPINxBase` 4, `OwnerPINxImpl`, `OwnerPINBuilder`
and `OwnerPINBuilderProvider`). Test exception reasons, catch behavior,
overlapping copies, persistent and transient destinations, transaction
aborts and applet context.

Preserve INV-14 atomicity and recovery. Non-atomic copies bypass transaction
handling. Keep OwnerPIN retry, validated and blocking state outside
transactions. Charge the retry durably before any comparison result becomes
observable. Distinguish administrative OwnerPINx operations from retry state.
The OwnerPIN retry and update paths and the persistent `Util.arrayCopy` path
need the PERSIST suite on fresh state on an identified normal `max_crypto`
token, plus profiling `sync_bytes` and `journal_bytes`.

### Phase 2 — Security and cryptographic APIs

Cover the 20 `javacard.security` and three `javacardx.crypto` signatures.
Review digest, signature, random and cipher OneShot lifecycles, key building,
parameter names, provider calls, constructors and exception paths. Reuse
native state and vetted backends. Test initialization, reset, close, reuse,
key clearing and unsupported algorithm reporting. A native that wraps a
sensitive-result producer must be listed in `SENSITIVE_PRODUCERS`
(RV-20261106-25). `RandomDataProvider.getInstance` is emitted as Java by the
ROM generator, so its conversion changes the generator.

Treat the five `OneShot.open` conversions as a dedicated regression task.
Commit `7a5c06e0` passed the emulator suites but stalled on hardware in
`tools/test-symm-crypto-pcsc` at an RSA signature APDU. The stall came after
1,948 to 2,195 passes, while a passing run completes 2,208. Bisection tied
it to the five `open` natives. Commit `0dabbe4a` reverted them, and the root
cause is still unknown. Find the cause before converting them again. Then
require a complete `tools/test-symm-crypto-pcsc` run on hardware, including
reset and cleanup. See Step-Id `20261214-1600-revert-oneshot-open-natives`
in [progress.md](../progress.md).

### Phase 3 — Services and RMI

Convert BasicService (3), Dispatcher (5), RMIService (3) and
ServiceException (1). `BasicService.fail`, `succeed` and
`succeedWithStatusWord` call the overridable `setProcessed`. `Dispatcher` and
`RMIService.processCommand` call overridable `Service` and `APDU` members.
These need the native re-entry design from Phase 0. It must invoke applet
overrides through the interpreter under the caller's firewall context.
Preserve callback order, virtual dispatch, context switches, shareable
references, return types and exception propagation.
Exercise existing service and RMI suites on emulator and hardware.

### Phases 4–7 — Java Card extensions

These phases cover 104 signatures. [supported-profile.md](supported-profile.md)
lists `javacardx.framework.math`, `string`, `tlv`, `util`, `biometry`,
`biometry1toN` and `external` as unavailable. Their Java bodies are largely
placeholders, for example `BERTag.size()` returns 0. A CAP importing the
biometry or external packages is refused at INSTALL on `max_crypto`. Native
ports of these bodies would therefore add support that is not offered today.

Before any batch, confirm per profile whether each package is importable
and whether ROM code depends on it. Then record one of two outcomes:

- **Remove** unreachable packages or methods from the ROM mask under the
  "Obsolete method" rule. This is the default for packages whose imports are
  refused.
- **Implement** native support only after the user decides to offer the
  package. Update the support manifest and supported-profile.md under
  INV-08, and add tests for the specified behavior.

Do not replace a placeholder with a native placeholder that reports success.
Resolve the conflict between the native public `ArrayLogic` methods and the
"unavailable" status of `javacardx.framework.util`.
The bullets below apply when a package is implemented.

- **4. Utilities and math.** Cover three utility and 14 math methods.
  Check atomic and non-atomic primitive copies, array types, range handling,
  BCD semantics, numeric limits and exceptions.
- **5. Strings.** Classify the 23 methods first. Some StringUtil methods
  currently return placeholder values. Test specified behavior for supported
  operations and explicit unsupported responses elsewhere.
- **6. BER-TLV.** Migrate the 49 interdependent methods in dependency order.
  Start with tags and lengths, then primitive and constructed objects.
  Verify nested values, bounds, object ownership and error behavior.
- **7. Biometry and external memory.** Review 12 biometry and three external
  methods. Preserve profile exclusions and advertised capabilities. Avoid
  introducing additional hardware requirements.

### Phase 8 — GlobalPlatform

Classify GPSystem (11), PlateformeGlobale and nested classes (19),
entity_file (14), and globalServiceProvider and its nested class (3).
Separate applet-facing services, registry initialization and obsolete paths.
Reuse the existing native card manager for shared behavior. Preserve
selection, lifecycle, SCP03, LOAD, INSTALL, DELETE and DAP behavior.
Check registry and service relationships after reset and deletion.

### Phase 9 — Bootstrap and runtime

Account for `VmBootstrap.<init>`, `VmBootstrap.enterVpcdInstallerContext`,
`VmBootstrap.initializeCardRegistry` and `SecureRandomBridge.<init>`.
Preserve native initialization order, the empty-card startup state and
the emulator installer entry point. Test fresh startup and recovery.

### Phase 10 — Enforce the ROM boundary

Make ROM generation fail on any remaining Java implementation body,
including generator-emitted bodies,
unresolved native binding or unexpected instruction sequence. Independently
check the linked ARM ROM method records against the approved dispatch
instruction forms and native binding table. Verify abstract methods remain
abstract. Check every profile and add negative tests for rejection of an
unexpected body or missing binding. Keep native dispatch inaccessible to
uploaded CAPs except through authorized API calls (SEC_INV_003).

Example completion report:

```text
java_implementation_methods=0
unresolved_native_bindings=0
unexpected_bytecode_methods=0
ROM_NATIVE_CHECK:PASS
```

## Procedure for each migration batch

1. Select related signatures and record their required behavior and existing
   callers. Prefer batches of 3–10 methods, with complex changes isolated.
2. Add focused regression tests first. For security fixes, assign the
   requirement ID, demonstrate the failing regression and retain the evidence.
3. Reuse existing C++ handlers or implement the missing behavior. Preserve
   receiver checks, reference ownership, exceptions and transaction semantics.
4. Register the exact signature in [javacard-support.py](../tools/javacard-support.py).
   Review [native handlers](../choupi/src/jni.cpp), [invocation](../choupi/src/jc_bytecodes/bc_invoke.cpp),
   [metadata extraction](../tools/extract-rom-metadata.py) and the
   [dispatch generator](../choupi/javacard-sdk/rommask/src/main/java/pico/jcvm/rommask/jcaparser/mask/JCNativeFunctions.java).
   Regenerate outputs through the repository wrappers.
5. Compare exports, class and method tokens, fields, installed object layouts
   and supported capabilities. Exercise calls from unchanged CAPs and from ROM.
6. Build ARM and PC, run focused PC suites and perform the physical cycle
   and relevant hardware tests under [AGENTS.md](../AGENTS.md) and
   [tests/README.md](../tests/README.md). For persistence changes capture
   profiling `sync_bytes` and `journal_bytes` and collect acceptance evidence
   on a normal build.
7. Rerun the linked ROM inventory. Check the exact signatures removed,
   retained and added. Record profile, mode, image hash, token identity,
   test results, resource changes and outstanding issues in progress.md.
   Update TODO.md and commit each verified batch separately.

Reference conversions include `ba623957` (Util fills), `5299bc1d`
(SensitiveArrays), `0c88231e` (OwnerPIN getters), `179a2ba4` (Applet and
CardRemoteObject) and `eb9f227d` (RMIService).

## Acceptance checklist

- [x] No built-in Java implementation bodies, Java providers or adapters,
      unresolved bindings or unexpected ROM bytecode in any supported profile.
      *All 8 profiles: `rom_java_bodies=0`, unresolved 0, unexpected 0; the
      gate fails on any body (`f6a141f5`, hardened through `1fcc626e`).*
- [x] Existing CAP linkage, method tokens, field layouts and persistent
      objects remain compatible. Installed applet bytecode still executes.
      *`GPSystem` keeps token 12 (`04d8cf7b`); development cycles preserved
      installed storage and `choupi_runtime` passed; unchanged CAPs install.*
- [x] No supported algorithm lost or falsely advertised. Native cryptography
      meets INV-04 and all relevant hardware known-answer tests pass.
      *Final image: symmetric 2208/0 (incl. boot-KAT factories) twice, PQC
      1350/0 (`20261221-2000-inv03-final-acceptance`).*
- [x] All supported ARM profiles build within INV-28 limits. Record firmware
      size, ROM size, RAM and heap changes against Phase 0.
      *max_crypto binary 756,068 B (+8,224), text 760,136 (+8,224), bss
      358,144 (unchanged); all profiles warning-free (progress.md).*
- [x] PC regression and security suites pass. Preserve existing tests and
      distinguish pre-existing failures from migration regressions.
      *Unit tier 50/50; VPCD tier 41 pass, 1 pre-existing
      (`gp-state-matrix-vpcd`), 16 need a test-hooks build.*
- [x] Verify pinned fixtures and complete physical acceptance under INV-26/27
      on identified normal empty-card images using unchanged clients and CAPs.
      Include the relevant JCAlgTest, PQC and extension campaigns.
      *`FIXTURES:PASS`; F42D empty-card image `994efb0d…79eb` (firmware UF2
      `88903448…7b6b`). Full campaigns replaced by recorded runs (user
      decision 2026-12-21).*
- [x] Record persistence measurements and normal-image acceptance evidence
      wherever required. Obtain independent review for security judgments.
      *No persistence change. Independent review `14e93b04` through
      `75af906b`: findings D1-D6 closed.*
- [x] Record evidence in `security/requirements.yaml` and run
      `tools/security-requirements check` and `dashboard`.
      *CAP-11, SEC_INV_003 evidence recorded; check 0 errors; statuses set
      by the reviewer (partial for G8 and MPU/XN only, outside this plan).*
- [x] Ask the user whether the firmware changes reopen the real
      power-removal test for the new release candidate.
      *User 2026-12-21: no, keep the waiver.*

## Coordination and later work

After monorepo acceptance, use a proposed integration branch
`development/native-only-api`. Separate worktrees may cover framework,
crypto, services, extensions, GlobalPlatform and bootstrap. Coordinate
registration, generated dispatch and physical token scheduling centrally.

1. Move supported Java Card APIs to native-only execution.
2. Eliminate remaining built-in Java bodies, including bootstrap and
   GlobalPlatform. Enforce this in generation and linked-image checks.
3. **Separate follow-up project.** Consider generating ROM metadata and
   native bindings directly from independently maintained API definitions.
   Preserve package identities, layouts and CAP compatibility. Review source
   provenance and licensing separately. INV-03 does not require replacing
   the host-side Java compiler or ROM generator.
