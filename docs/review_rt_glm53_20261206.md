# Adversarial Security Review — JCVM Handling and Execution of CAP Content

- **Date:** 2026-12-06
- **Baseline:** `main @ 797a5998` (plus pre-existing untracked review docs)
- **Method:** Static code review only. All CAP file content (components, bytecode, descriptor tables, install parameters) treated as untrusted input. No reproducers, PoCs, builds, or hardware were used; no source files were modified.
- **Scope:** CAP ingestion and load-time validation, flash persistence of installed packages, bytecode interpreter (operand stack, locals, branches, exception dispatch, reference resolution, object model), trusted-native Java Card API dispatch, GlobalPlatform and SCP03 command handling.

## Executive Summary

No confirmed memory-corruption, type-confusion, or firewall-bypass vulnerability reachable from untrusted CAP content was found. Approximately 30 targeted hotspots across the three trust surfaces (CAP ingestion, interpreter, native dispatch) were traced end-to-end from attacker-controlled input to the consuming code; all but the findings below closed under provable load-time or runtime gates.

The layered defense held up under adversarial tracing:

- Load-time validation (structural component validation, control-flow and branch-target validation, constant-pool/export/import cross-checks) runs on every CAP at LOAD, is re-run at INSTALL, and is re-run again on every restore/power-cycle path before any stored bytes are exposed.
- All hardening macros (`JCRE_STACK_OVERFLOW_PROTECTION`, `JCVM_SECURE_HEAP_ACCESS`, `JCVM_DYNAMIC_CHECKS_CAP`, `JCVM_FIREWALL_CHECKS`, `JCVM_ARRAY_SIZE_CHECK`, `JCRE_CLEAN_STACK`) are unconditionally defined in `choupi/src/jc_config.h:38-46`, with compile-time `#error` enforcement at `choupi/src/interpretor.cpp:73-78` — neither the ARM nor PC build can silently drop them.
- Uploaded (dynamic) packages are provably confined to package IDs 56–63 (`src/cap_load.cpp:1090-1102`, `src/cap_execution_policy.hpp:10-16`), and the per-frame package ID is restored on every cross-package call/return, so untrusted bytecode can never execute under a ROM package identity.

What remains:

| # | Severity | Confidence | Status | Summary |
|---|----------|------------|--------|---------|
| SEC-01 | Medium | Confirmed | Known, still open | Input-sized scratch allocations panic the card on heap exhaustion (untrusted applet DoS where the API requires a catchable exception) |
| SEC-02 | Low | Confirmed | New | Quadratic Descriptor re-walk in load-time validation enables a bounded multi-second CPU stall per LOAD/INSTALL/restore |
| SEC-03 | Low | Confirmed | New (defense-in-depth) | Unchecked per-instance `applet_aid_length` in stored slot headers — 239-byte stack overwrite if flash corruption passes CRC32 |
| SEC-04 | Low | Confirmed | New (hardening) | `pop_Value` decrements TOS before the underflow check; exception-path containment holds by convention, not construction |
| SEC-05 | Low | Confirmed | New (hardening) | `invokeinterface` nargs consistency check applies only to uploaded callers |
| SEC-06 | Low | Hypothesis | New | `RuntimeBridge` RMI natives exported to dynamic packages may allow cross-applet RMI invocation without terminal involvement |
| SEC-07 | Info | Confirmed | New (nuance) | 16-bit RMI method-hash first-match dispatch |
| SEC-08 | Info | Confirmed | New (robustness) | Reads-before-bounds-check ordering in class-record walkers relies on call ordering rather than local proof |
| SEC-09 | Info | Confirmed | Known, still open | OwnerPIN validated-state table eviction across 9 PINs (prior review item 1) |

SEC-01 and SEC-09 were previously reported in `docs/review_20261127.md` (items 3 and 1) and are re-verified here as still present, not re-derived. All other findings are new to this review.

## Review Coverage

### Components reviewed

**CAP ingestion and load-time validation**
- `src/cap_load.cpp` — INSTALL-for-load / LOAD / INSTALL-for-install parsing (`read_aid`/`read_lv`/`read_ber_length` primitives and every caller), `finishLoad`, `validate_cap_code`, `validate_internal_class_references`, `validate_cap_imports`, dependency closure, restore paths
- `src/cap_constant_pool_validation.hpp` — constant-pool framing, import/export token validation, descriptor walks, export-offset bitmaps
- `src/cap_method_bounds.hpp`, `src/cap_method_body_bounds.hpp`, `src/cap_instruction_boundaries.hpp` — method-body bounds and instruction-boundary/switch-target validation
- `src/cap_import_reference_validation.hpp`, `src/cap_package_dependencies.hpp`, `src/cap_applet_install_offset.hpp`, `src/cap_execution_policy.hpp`
- `choupi/src/jc_handlers/jc_cap.cpp` — two-pass component walk, per-component payload validators, Directory cross-checks

**Flash persistence**
- `src/cap_store.cpp` — header/owner-map validation, generation-based primary/mirror selection, code CRC gating, instance record consumers
- `choupi/src/jc_handlers/flashmemory.cpp` — `getCap` re-validation and view caching (sampled)

**Interpreter**
- `choupi/src/interpretor.cpp` — main dispatch loop, exception dispatch, recovery
- `choupi/src/stack.cpp`, `frame.cpp` — frame push, operand push/pop, typed pops, locals, package-ID switching
- `choupi/src/jc_bytecodes/` — branching (incl. `stableswitch`/`slookupswitch`), array access, invokes (virtual/static/interface/shareable), object fields, exceptions, stack ops, `impdep1`/`impdep2`
- `choupi/src/jc_handlers/jc_method.cpp`, `jc_cp.cpp`, `jc_class.cpp` — method resolution, CP lookups, token remapping, control-flow validation
- `choupi/src/jc_types/jc_array.cpp`, `jc_instance.cpp`, `choupi/src/heap.cpp` — array element access, persistent backing math, handle resolution, owner tracking

**Trusted-native boundary**
- `choupi/src/jni.cpp` — Util/ArrayLogic copy/fill/compare, AID, RMI `processRemoteInvoke`, and the generated dispatcher contract (`build/arm/choupi-generated/jni.hpp` cross-checked against `tools/extract-rom-metadata.py` index generation)
- `choupi/src/native_*.cpp` — key, cipher, signature, digest, checksum, random, PQC, OwnerPIN argument validation (full `checkArrayRange`-coverage audit)
- `src/scp03.cpp` — C-DECRYPTION, pad-strip, CMAC sizing, static-key fallback
- `src/gp_delete.hpp`, `src/gp_registry.hpp`, `src/gp_get_data.hpp` — GP BER-TLV parsing and response builders
- `choupi/src/context.cpp` — APDU outgoing/receive bounds, APDU buffer zero-fill, remote-object tables

### Not covered (exclusions)

- The rommask Java generator logic (`choupi/javacard-sdk/rommask/`) — only its generated outputs were reviewed; a generator bug would be invisible to this review (see SEC-06 note and residual risks).
- mbedtls library internals and the self-implemented PQC algorithm internals (argument marshalling into them was reviewed).
- ROM-mask package contents (trusted by policy).
- Low-level flash drivers, USB/CCID transport framing beyond the APDU boundary.
- Physical flash-write attackers (outside the CAP-upload threat model per SEC_SPEC scope); SEC-03 is the one finding where this matters.
- Dynamic testing — this is a static review; timing claims in SEC-02 are order-of-magnitude estimates from operation counts, not measurements.

---

## Findings

### SEC-01 — Medium / Confirmed (known, still open): input-sized scratch allocations panic the card on heap exhaustion

- **Affected:** `choupi/src/jni.cpp:530` (`std::vector<uint8_t> elements(byte_length)` in `copyArrayRange`), `jni.cpp:567` (`repeated` in `fillArrayRange`), `jni.cpp:2376` and `jni.cpp:2406` (`utilArrayCopyNonAtomic` / `utilArrayFillNonAtomic`); allocator gate `src/recoverable_allocation.cpp:66-70`
- **Root cause:** Native Util/ArrayLogic copies allocate the full requested byte range (up to 32767 elements × 4 bytes for `int[]` ≈ 128 KiB) in the C++ heap before copying. `operator new` at `recoverable_allocation.cpp:66-70` panics on failure whenever `recoverable_allocation_depth == 0`; the `RecoverableAllocationScope` that converts failure into a catchable `std::bad_alloc` is entered only around frame push (`jc_method.cpp:515`), object-deletion reclaim, and PQC operations — never around these scratch allocations.
- **Triggering conditions:** Any installed applet (CAP content is untrusted) calls `Util.arrayCopyNonAtomic` or ArrayLogic copy/fill with a large length while transient RAM is nearly exhausted.
- **Impact:** Device reset (panic) — denial of service by an untrusted applet in a situation where the Java Card API contract requires a catchable `SystemException.NO_RESOURCE` (INV-07/INV-22). No memory-safety impact; the panic path is fail-safe.
- **Status:** This is `docs/review_20261127.md` item 3 — verified still present in this baseline, not re-derived here.
- **Recommended mitigation:** As the prior review states: bound scratch usage in chunks (preserving overlap semantics for the atomic path), or wrap these sites in `RecoverableAllocationScope` and map `std::bad_alloc` to `SystemException.NO_RESOURCE`, reserving resources before touching destination state.

### SEC-02 — Low / Confirmed (new): quadratic Descriptor re-walk enables bounded CPU stall at LOAD/INSTALL/restore

- **Affected:** `valid_descriptor_static_method_offsets`, `src/cap_constant_pool_validation.hpp:240-292`, invoked from `src/cap_load.cpp:833` inside `validate_cap_import_independent`
- **Root cause:** For each internal `CONSTANT_StaticMethodref` constant-pool entry, the entire Descriptor class/method table is re-walked. Worst case is (CP entries ≈ 16383) × (method records ≈ 5460 in one class record) ≈ 9×10⁷ `read_be16`-and-compare iterations before the first mismatch rejects — all inside one APDU handler with no chunked progress.
- **Triggering conditions:** A crafted CAP (≤ 64 KiB) whose Descriptor carries one class record with a maximal method count and whose ConstantPool is filled with internal static-method-ref entries targeting a single valid method offset. The stall repeats per final LOAD block, per INSTALL (also per dependency-closure package via `validate_cap_imports`), and per `validate_cap_code` on restore paths.
- **Impact:** Bounded CPU denial of service (order of seconds at 150 MHz; no unbounded loop — project comments cite a ~15 s watchdog). Affects card-manager availability only; no memory-safety impact. Timing estimate is arithmetic, not measured.
- **Recommended mitigation:** Precompute a sorted method-offset set (or the existing bitmap pattern from `descriptor_method_offsets`) once per Descriptor and query it per entry, or memoize per target offset.

### SEC-03 — Low / Confirmed (new, defense-in-depth): unchecked per-instance `applet_aid_length` in stored slot-header consumers

- **Affected:** `validate_header`, `src/cap_store.cpp:202-212` (bounds package AID length but no per-instance field); consumers `cap_store_find_instance` at `src/cap_store.cpp:726-727` and `cap_store_package_instance_at` at `src/cap_store.cpp:776-780`, which `memcpy` `record.applet_aid` with attacker-… flash-supplied `applet_aid_length` into caller buffers of `uint8_t[16]`
- **Root cause:** `validate_owner_map` (`cap_store.cpp:214-235`) range-checks `instance_aid_length` (5..16) and only for current (`kHeaderVersion`) headers; **`applet_aid_length` in the instance records is never range-checked on read, for any header version.** A stored `applet_aid_length` of 255 with a header CRC that still matches yields a 239-byte stack overwrite in `cap_store_find_instance`'s callers (e.g. `existing_applet_aid[16]` at `cap_store.cpp:745`).
- **Triggering conditions:** Not reachable through CAP upload: the sole firmware writer (`cap_store_write_package` via `finishLoad`) always writes lengths 5..16 (`aid_valid`, `cap_store.cpp:198-200`, `:609-611`), and applet AIDs are re-derived from the code-CRC-validated CAP bytes, not from the header. Reaching the bug requires flash bit-rot that passes CRC32 (≈ 2⁻³² per attempt) or physical flash-write access — the latter is outside the current threat model per SEC_SPEC scope.
- **Impact:** If ever reached: stack memory corruption (up to 239 bytes) with header-derived content. Today: corruption-only, defense-in-depth gap.
- **Recommended mitigation:** Add `record.applet_aid_length >= 5 && <= 16` for every instance in `validate_header` (one loop, runs once per slot per boot/rescan).

### SEC-04 — Low / Confirmed (new, hardening): `pop_Value` decrements TOS before the underflow check

- **Affected:** `Frame::pop_Value`, `choupi/src/frame.cpp:59-76`
- **Root cause:** `this->tos--` executes before the `tos < op` check, so the thrown `StackUnderflowException` leaves the frame with TOS one word below the operand base — below the `jc_stack` array for a zero-locals root frame. Uploaded CAPs **can** reach this state: there is no operand-stack-shape analysis at load time (`cap_instruction_boundaries.hpp` validates decode and branch targets only), and the Method header's `max_stack` nibble is attacker data, so a `pop` opcode with an empty operand region is representable.
- **Why it is not exploitable today (verified trace):** `StackUnderflowException` is not mapped in the Java-exception dispatch switch (`bc_object.cpp:377-472`, default → no dispatch), so `interpretor.cpp:630-668` unwinds to entry depth and returns 0x6F00 without reading or writing the corrupted TOS. When a Java-mapped exception **is** dispatched, `doThrow` calls `clearOperands()` (`bc_exceptions.cpp:458`) before pushing the exception reference, so handler bytecode always begins from `tos == op`. No code between the throw and the reset touches TOS.
- **Impact:** None beyond 0x6F00 today. The risk is regression fragility: the invariant "frame pointers are valid while an exception is in flight" holds by convention across two distant files, not by construction — any future code touching the stack during exception dispatch would read/write one word out of bounds.
- **Recommended mitigation:** Move the decrement after the check: `if (this->tos <= this->op) throw …; this->tos--; return *(this->tos);` (one line, preserves semantics for all well-formed paths).

### SEC-05 — Low / Confirmed (new, hardening): `invokeinterface` nargs consistency check applies only to uploaded callers

- **Affected:** `choupi/src/jc_bytecodes/bc_invoke.cpp:1576-1582`
- **Root cause:** The "bytecode-supplied nargs must equal the resolved method header's nargs" check is guarded by `if (uploaded_caller)`. ROM callers rely on `push_Frame`'s underflow check (`stack.cpp:111-114`) and typed local reads instead — two different enforcement regimes for one instruction.
- **Triggering conditions:** None today: ROM code is trusted, and a hypothetical mismatch for a ROM caller would either throw underflow or leave extra/typed-mismatched words that the `ValueKind` stack checks reject. (`bc_invokevirtual` already applies the equivalent check unconditionally at `bc_invoke.cpp:602`.)
- **Impact:** No current exploit; asymmetry is a latent hazard if ROM mask content ever changes.
- **Recommended mitigation:** Make the check unconditional for symmetry with `bc_invokevirtual`.

### SEC-06 — Low / Hypothesis (new): `RuntimeBridge` RMI natives exported to dynamic packages may allow cross-applet RMI invocation

- **Affected:** generated `build/arm/choupi-generated/jni.hpp:21-25` (export tokens for `PICO_JCVM_RUNTIME` classes, including `RUNTIMEBRIDGE 0x00`); dispatch `runtime_RuntimeBridge_processRemoteInvoke`, `choupi/src/jni.cpp:932-1463`; remote-object tables resolved against the **active** applet instance, `choupi/src/context.cpp:800-839`
- **Hypothesis:** A dynamic CAP that declares an Import of the `pico.jcvm.runtime` package AID can `invokestatic` `RuntimeBridge.processRemoteInvoke`/`getRemoteObject` directly. Load-time external-reference validation resolves imports against any resident package (`src/cap_load.cpp:905-916` — no whitelist restricting which packages may be imported), so the import itself appears admissible; however, full reachability (whether the exported-token resolution actually binds for a dynamic importer) was **not** proven in this review.
- **If reachable:** while applet A is selected and package B's code executes (e.g. via a shareable entry point), B can supply its own crafted command buffer (the arguments come from a passed array, not the real APDU) and invoke A's exported remote methods — i.e., drive A's RMI surface without terminal involvement. This is a *reachability extension*, not new authority: those methods are A's published RMI surface, reachable by the terminal whenever A is selected, and the invoked method still executes under normal firewall reference-owner checks. No memory-safety issue exists on the path — its bounds, hash, arg-count, and re-entry checks all hold (verified: `jni.cpp:948-951`, `:963-1018`, `:1041-1226`, `:1237-1241`, `:1353-1412`).
- **Recommended mitigation:** Restrict `processRemoteInvoke`/`getRemoteObject` dispatch to the ROM framework service (e.g., assert the active applet's package is the ROM dispatcher's package), or move those natives out of the exported `RuntimeBridge` class. Confirm reachability first with a load-time import check or a crafted-CAP test — this review is static-only.

### SEC-07 — Info / Confirmed (new, nuance): 16-bit RMI method-hash first-match dispatch

- **Affected:** `choupi/src/jni.cpp:1024-1030`
- **Root cause:** Remote-method resolution is a linear scan on a 16-bit `method_hash`, first match wins. An applet whose own remote interface declares colliding 16-bit hashes gets whichever method is listed first.
- **Impact:** Self-harm only — the affected surface is the declaring applet's own RMI responses; the resolved method must still match `nargs` exactly (`jni.cpp:1237-1241`). No cross-applet or memory-safety impact.
- **Recommended mitigation:** None required; optionally document the collision semantics or widen the hash.

### SEC-08 — Info / Confirmed (new, robustness): reads-before-bounds-check ordering in class-record walkers

- **Affected:** `src/cap_load.cpp:607-620` (first class walk), `src/cap_import_reference_validation.hpp:39-83`, `choupi/src/jc_handlers/jc_method.cpp:145-152`, `choupi/src/jc_handlers/jc_cap.cpp:491-513`
- **Root cause:** These walkers call `getSize()`/`getSize22()` (which dereference record fields such as interface and method counts) before checking `record_size > remaining`. Safety rests entirely on call ordering: in every dynamic-CAP path, full `JC_Cap` payload validation (with `validate_payloads=true`, `jc_cap.hpp:77-78`) has already run — at LOAD (`cap_load.cpp:1119-1128`) and again from `FlashMemory_Handler::getCap` (`flashmemory.cpp:3126`) — and the size formulas were verified identical to the validators'. If a future caller invoked these walkers on a non-validated `JC_Cap`, reads could extend up to ~1.3 KiB past a component end.
- **Impact:** None today (gate verified on every current path).
- **Recommended mitigation:** Assert or document the precondition, or move the size computation after a minimal-prefix bounds check.

### SEC-09 — Info / Confirmed (known, still open): OwnerPIN validated-state table eviction

- **Affected:** `choupi/src/native_owner_pin.cpp:107-112` (capacity `kValidatedPinCapacity`, oldest-entry eviction when full)
- **Summary:** An applet holding more than the table capacity of validated persistent PINs can have an earlier PIN's `isValidated()` report false after later validations succeed — INV-07 correctness issue, no memory-safety impact. This is `docs/review_20261127.md` item 1; verified unchanged at this baseline.
- **Recommended mitigation:** As the prior review: keep validation state per PIN object with lifetime tied to the PIN and card reset.

---

## Hypotheses Logged for Follow-up (unproven, no finding claimed)

These were traced but could not be confirmed or refuted within this static review:

1. **`invokeinterface` array-receiver path** (`bc_invoke.cpp:1546-1557`): uses the caller frame's local 0 as `this` to resolve `Object`'s interface method. Uploaded callers are blocked at `:1543-1545`; only trusted ROM code reaches it. Unproven: that every ROM call site has a reference in local 0 (the main gate is `callMethod` rejecting `nargs == 0` for virtual methods).
2. **SIO cross-context marshalling** (`bc_invoke.cpp:1399-1482`): serializes typed words across heaps via a nibble parser. Fail-closed comments and the nargs check at `:1382` were verified, but the nibble parser was not fully audited for a mislabeled-word path.
3. **Flash restore record-length consistency** (persistent-inventory restore paths): in-RAM consistency was verified, but not every deserialization-time record-length validation; `borrowPersistentArrayData` would reject type/length mismatches at first persistent access, so this is likely closed.

## Verified-Clean Hotspots (gates that closed them)

For auditability, the candidate hotspots that were adversarially traced and closed, with their killing gates:

- **LOAD block accumulation** (`cap_load.cpp:1256-1271`): subtraction-safe overflow check; `load_data_` (66560 B) strictly larger than any BER length `read_ber_length` accepts (65536) and any length `validate_cap_code` accepts (65535); the two same-named `kMaxLoadTlvLength` constants diverge benignly. `beginInstallForLoad` resets state, so no cross-CAP reassembly.
- **Duplicated Applet-component walkers** (`cap_load.cpp:1161-1179`, `:128-156`, `cap_applet_install_offset.hpp:24-63`): all three independently self-bounding (cursor invariants re-derived); the stored-bytes walker runs only on code-CRC-matched views of CAPs that passed `validate_cap_code` at LOAD — the sole firmware write path is post-validation.
- **`record_starts` bitmap** (`cap_load.cpp:605-620`): write index ≤ 8191 because `class_size` is a u16 frame length bounded by `JC_Cap` framing; caveat = SEC-08.
- **StaticField layout vs consumer** (`jc_cap.cpp:624-656` vs `vm_cap_initialization.cpp:23-126`): the consumer independently revalidates every entry (bounds, type whitelist, `static_offset + sizeof(jref_t) > image_size` rejection, final count equality).
- **Export-offset bitmaps** (`cap_constant_pool_validation.hpp:444-524`): every index site provably fed a value assembled from two payload bytes (≤ 65535) after pre-checks.
- **Descriptor-parser arithmetic** (all five near-copies): each walk checks `descriptor_size - offset < 9` and `methods > (descriptor_size - method_start)/12` before reads; `size_t` arithmetic throughout.
- **`cap_store` deserialization / torn writes**: erase-then-program ordering, both headers address one code region selected by CRC; generation logic picks the newer of two *valid* headers; gap = SEC-03 only.
- **INSTALL parameter primitives** (`read_aid`/`read_lv`/`read_ber_length`): `offset ≤ length` maintained on success and failure; every caller re-checks remaining.
- **Operand-stack underflow memory safety** (frame.cpp): contained per the SEC-04 trace.
- **Branch alignment / package-ID confinement** (`bc_branching.cpp:37-50`): uploaded code provably always executes under a dynamic package ID; PC always confined to `[method_begin, method_end)` via `pc_t` bounds.
- **Exception-handler runtime vs load-time arithmetic** (`jc_method.cpp:293-323` vs `bc_exceptions.cpp:301-376`): runtime independently re-derives and self-guards (subtraction underflow, size checks, alignment for **all** packages).
- **Field-resolution offset cache** (`bc_object_field.cpp:204-243`): key covers all resolution inputs; `FieldResolutionScope` created once per APDU (`main.cpp:2679`) clears the table; delete+reinstall is always a separate APDU.
- **`invokevirtual` override/nargs chain** (`bc_invoke.cpp:477-622`): CAPIN-06 receiver assignability for uploaded callers; reverse-token dispatch resolves through the receiver's own hierarchy; target nargs re-checked; residual confusion contained by `ValueKind`-tagged stack and per-use class checks.
- **Persistent array backing math** (`jc_array.cpp`): persistent-tagged arrays only via the restore constructor / `setPersistentTag`; every access preceded by `checkArrayEntryIndex` against logical length; `FlashMemory_Handler` validates record length before lending data.
- **Switch jump tables** (`bc_branching.cpp:1019+`): reads go through bounds-checked `pc.getNextShort()`; load-time and runtime use identical body-bounds computation (`cap_method_body_bounds::find` / `find_from_offsets`); Descriptor-less dynamic bodies fail closed at invoke.
- **`checkedLocalIndex` boundary** (`stack.cpp:43-70`): `local_offset > local_count || width > local_count - local_offset` with width ≥ 1 makes `==` unreachable; locals cannot overlap the operand region; typed local reads verify `ValueKind`.
- **`aastore`/`aaload` owner remapping** (`jc_array.cpp:925-1134`, `bc_array_access.cpp:328-339`): foreign-owned entries keep their owner on push and are rejected at typed use; persistent foreign references fail closed; volatile foreign retention restricted to the active applet's own arrays.
- **`Heap::getArray` `.at(getOffset()-1)`** (`heap.cpp:2684+`): minted handles always have offset ≥ 1; any forged/corrupt handle yields `std::out_of_range` caught by `catch(...)` in the interpreter loop → 0x6F00 with unwind (fail-safe).
- **`impdep1` gate** (`bc_others.cpp:89-121`): dynamic-package check uses the per-frame current package; package IDs for uploaded CAPs come exclusively from the dynamic range; the 16-bit native index is validated against the generated case list (`isKnownNativeMethodIndex`, generated from the same `jni.hpp` by `tools/extract-rom-metadata.py:28-47`, wired via `choupi/CMakeLists.txt:308-312`); typed pops enforce kind and owner on every native argument.
- **Import-token remapping** (`jc_cp.cpp:55-460`): remap tables are compile-time constants; remapped tokens still resolve through load-validated Export components and runtime `JCVM_ARRAY_SIZE_CHECK`-guarded lookups; out-of-range returns land on `SecurityException`.
- **RMI `processRemoteInvoke` bounds** (`jni.cpp:932-1463`): incoming-length, cursor, superclass-walk, nibble-parse, arg-count, and return-write checks all hold (see SEC-06 for the residual reachability question only).
- **`copyArrayRange`/`fillArrayRange`/`compareArrayRange` arithmetic** (`jni.cpp:501-576`): source/destination ranges validated with uint32 arithmetic before any access; divisibility, `INT16_MAX`, and type-equality checks present; array element counts ≤ 32767 preclude 16-bit wrap.
- **Re-narrowing casts** (`native_cipher.cpp:878`, `:896-898`; `jni.cpp:2621`): narrowed values re-enter `checkArray`/`checkRangeForOutput` which reject negatives; AID source sizes are 5..16 so the `jbyte_t` cast cannot truncate meaningfully.
- **`checkArrayRange` coverage**: every reviewed native module validates (arrayRef, offset, length) with negative-before-widening checks against `array.size()`; source and destination both validated where both are touched; key `setKey` enforces exact sizes; PQC keys sized by validated parameter sets.
- **SCP03** (`src/scp03.cpp`): pad-strip requires a 0x80 terminator and bounds padding to 1..16; C-DECRYPTION body ≤ 239 ≤ buffer capacity; CMAC input 272 ≥ 21+247; static-key fallback only in unpersonalized factory state (documented INV-12 default test key) and fails closed once personalized; failed auth locks and erases the keyset.
- **GP parsers** (`gp_delete.hpp`, `gp_registry.hpp`, `gp_get_data.hpp`): shortest-form BER enforcement, cursor wrap guards, every iteration consumes ≥ 2 bytes (no infinite loop), response builders capacity-checked and self-verifying.
- **APDU stale data**: `main.cpp:2810-2817` copies only header+Lc and zero-fills the remainder; `setAPDUBufferRef` zero-fills the response buffer each APDU (`context.cpp:1112`) — no cross-APDU buffer leak.
- **Secrets hygiene** on reviewed paths: `SensitiveBufferGuard`/`SensitiveBytesGuard` wipe CMAC keys, keysets, and PIN buffers.

## Residual Risks

1. **Generated-dispatcher blind spot:** the `jni.hpp` argument-marshalling switch and `isKnownNativeMethodIndex` are machine-generated; this review verified their outputs at the current build but not the generator. A regeneration that drifts from the audited artifact would be invisible. Recommend CI-diffing freshly generated `jni.hpp` against the audited one.
2. **Static-only scope:** SEC-02's stall duration, SEC-06's reachability, and hypotheses H1–H3 need targeted dynamic confirmation, which this review deliberately did not perform.
3. **Physical flash corruption** (SEC-03) is accepted residual risk under the current threat model; the CRC32 gate is integrity-only, not cryptographic.
