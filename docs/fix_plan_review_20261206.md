# Fix plan: aggregated Kimi/GLM-5.3 review findings (P0 and P1)

- **Date:** 2026-12-06
- **Draft status:** plan only. Nothing is implemented. Review it before any step starts.
- **Source:** [aggregated review](review_claude_kimi_glm53_aggregated_20261206.md) (IDs A1, B1…B13, D9…D14). Baseline `797a5998`. The `review_rt_*` findings were folded in the same day (aggregate section 6).
- **Governing rules:** [AGENTS.md](../AGENTS.md), [SPEC.md](../SPEC.md), [SEC_SPEC.md](../SEC_SPEC.md).
- **Not covered here:** P2 to P5 items of the aggregate (entropy, DES, hygiene, tracker, quantitative campaigns) and the user decisions E1 to E6. These are listed in section 4.

## 0. Rules for every item

1. **Requirement ID first.** Name the existing `SEC_INV_0xx` or requirement ID in the table. If none fits, add a row to `security/requirements.yaml`. Agent drafts use `applicability_reviewed: false`. Run `tools/security-requirements check` and `dashboard` after each YAML edit.
2. **Failing regression before the fix.** Write the test, run it, record that it fails for the right reason, then fix and record that it passes. Keep existing tests.
3. **Build and hardware.** After source changes run `./tools/build arm`. Fix every warning. Then `./tools/cycle choupi --serial ID` using host access, as AGENTS.md describes. Items marked "PC only" can stay on the VPCD or unit-test level until the batched hardware run.
4. **One scoped commit per coherent step.** Add the `progress.md` record with the same `YYYYMMDD-HHMM-short-slug` Step-Id. Add the `Agent-Model` trailer. Do not amend.
5. **Persistence changes** also record `CHOUPI:FS_APDU` `sync_bytes` and `journal_bytes` from a profiling build in `progress.md`. This affects B4 and B7 only if they touch the store.
6. **Batch hardware.** Group A1, B2, B3, B6 into one normal-image physical run where possible.

## 1. P0

### A1. Static-field owner laundering (`SEC_INV_001/002`, FW-01/04, SHR-01)

**Blocked on a user decision.** This is a deferred invariant violation (commit `35e57edf`). Record the choice in `.agent/EXT_REQUESTS.md` before any code change:

- **Option 1: fix it.** Preserve the creating context across library static stores and reads.
- **Option 2: permanent limitation.** Add an applet-facing rule and a deployment warning. The requirement stays failed.

**Mechanism (from both reviews, not re-run):**

- `choupi/src/jc_bytecodes/bc_static.cpp:345-353`: `putstatic_a` replaces the "current" pseudo-owner `0xff` with `context.getCurrentPackageID()`. Inside library L this stamps L, not the applet that created the object.
- `choupi/src/jc_handlers/jc_static.cpp:292-325` (`getPersistentRefWithOwner`): a stored owner equal to the executing package maps back to `0xff`. Applet B calling L then sees applet A's reference as its own.
- `Stack::pop_Reference` (`choupi/src/stack.cpp:440-486`) accepts `0xff`.

**Fix direction for Option 1.**

1. Define what owner a static reference should carry. Candidate: the applet context that allocated the object, not the executing package. For a reference that was global or null, keep the existing special cases.
2. On `putstatic_a`, resolve `0xff` to the allocating context's identity, not the executing package.
3. On read-back, return `0xff` only when the stored owner equals the context now executing the **client**, not the library.
4. Walk every other consumer of the stored static owner: GC roots, `setPersistentRef` retained-context validation (`jc_static.cpp:365-376`), SIO argument marshalling, deletion and reload.

**Open design questions** (answer before coding):

- When two applets in different packages share one library, whose context is "current" for a static read? Does the answer change for sibling applets in one package, which share a context?
- Does an applet that stores a reference into a library static intend to share it? If so the supported mechanism is SIO, so should a cross-context static store be rejected outright?

**Added by RTK-01 (rt review).** A call into library code moves argument words into the new frame without rebasing their owner markers (`jc_method.cpp:398-400,513-526`, `stack.cpp:126-180`). The pseudo-owner `0xff` therefore stands for the library package while the heap that holds the object is the calling applet's. Two consequences for the fix:

- `bc_putstatic_a` must resolve `0xff` to the **active applet context** (the heap's owner), not `getCurrentPackageID()`. Same for the read-back comparison in `getPersistentRefWithOwner`.
- Add a handle-collision test: victim V has a live array at the same raw handle `h` that A passed. V's call must get a `SecurityException`, not V's own array.

**Regression tests** (extend the existing suite):

- `tests/integration/sio_cross_aid_vpcd_test.py:1292-1316` and fixture `tests/fixtures/local/sio_cross_aid_fixture/service/ServiceApplet.java:637-649`. Run `tools/test-sio-cross-aid-vpcd` and `tools/test-review-regressions` first. Per the Kimi review the four open cases are in `build/review-regressions/sio-review.log`. Case 8070 expects `7101` and gets `71DC`.
- Add variants: write as well as read, arrays, instances, repeated calls, reset/reload, deletion, two distinct packages sharing one library.
- Hardware: `tools/test-sio-cross-aid-physical`.

**Done when:** the four logged cases pass and the added variants pass. `SEC_INV_001/002` status is set by the reviewer or user, not by the agent.

## 2. P1

Each item is a small, bounded fix. Order below is the suggested order.

### B1. RSA-CRT result verification (CLIB-04, CRY-19, `SEC_INV_023`)

- **Files:** `choupi/src/native_rsa_math.hpp:95-194` (`rsaCrtModExp`). Callers: `native_rsa_signature.cpp:613-627`, `native_rsa_cipher.cpp:285-295`.
- **Fix:** after recombination, compute `result^e mod n` and compare with the input. On mismatch, zeroise the output and fail closed with a fault status. The open question is keys without the public exponent: either require `e`, or use an infective construction. Check what the Java Card API guarantees about `e` being set on CRT keys.
- **Failing test first:** a unit or VPCD test that injects a fault into one CRT exponentiation and into the recombination step. It must fail now (wrong output released) and pass after.
- **Watch:** the extra exponentiation costs time. The RSA-CRT reply path has the open HOST-01 Windows item in `TODO.md`, so measure on hardware before and after.

### B2. Declared return type check (BCV-18, `SEC_INV_018`)

- **Files:** `choupi/src/jc_bytecodes/bc_return.cpp` (`bc_areturn`, `bc_sreturn`, `bc_ireturn`, `bc_return`). Each calls `stack.recordMethodReturn(kind)` (`stack.hpp:208`) but compares nothing.
- **Fix:** resolve the declared return type of the executing method once, from validated Descriptor metadata, and compare it with the opcode's kind before the frame is popped. Throw on mismatch. Cover the root frame and the sensitive-return path.
- **Open question:** Descriptor-less packages have no declared return type (see D2 in the aggregate). Decide whether mismatch checking applies only when a Descriptor is present, or whether such packages must be rejected for this check.
- **Also (rt review):** `select()` reads a returned reference as true (`main.cpp:2522-2602`, `choupi_vm_select_applet`). Require a `Short` result at that native boundary and add the same check on the SIO return path. Not counted as a security hole by the reviewers, but it is a return-contract defect.
- **Failing test first:** a malformed CAP whose method returns a different kind from its declaration, and an applet whose `select()` returns a reference. Use the `test-cap-malformed-vpcd` pattern.

### B3. Static initialisation for load-only libraries (CAP-14, `SEC_INV_019`)

- **Files:** `src/cap_load.cpp` (`finishLoad()` around 1273-1367 does not call it; `initializeCapStaticArrays` is called only at line 1509, in `installAndMakeSelectable()`).
- **Fix:** run static initialisation on the load path for packages with no applet, inside a transaction so failure rolls back.
- **Open question:** a library with an applet gets initialised at INSTALL. Decide whether load-time initialisation applies to all packages or only to library-only ones, and whether a later INSTALL must not initialise twice.
- **Test:** `tests/integration/load_only_static_vpcd_test.py` via `tools/test-load-only-static-vpcd`. Run it first to see whether it already fails. Add failed-init, reset-recovery, replacement and deletion cases.

### B4. Install transaction visible to the applet (INST-02, TX-06, TX-23)

- **Files:** `choupi/src/jc_handlers/flashmemory.cpp:718-827` (runtime begin sets a global flag). `src/cap_load.cpp:1370-1587` (`installAndMakeSelectable()`).
- **Fix direction:** keep the runtime-owned transaction for install atomicity, but report `getTransactionDepth()` as 0 to the applet's `install()` and let the applet begin and commit its own nested level. Or define and document the nesting model the platform supports.
- **Needs a decision:** this changes semantics. Confirm the intended model with you before coding. Extend `tools/test-persistent-transaction` and `tests/integration/jcsystem_transaction_applet_test.py` with install-time depth, begin, commit, abort, exception and tear cases.
- **Persistence:** record `sync_bytes` and `journal_bytes`.

### B5. Unconditional deletion `fprintf` (MEM-19, INV-24/27)

- **File:** `choupi/src/jni.cpp:2153-2162` (`runtime_RuntimeBridge_requestObjectDeletion`).
- **Fix:** remove the `std::fprintf` or move it under the diagnostics gate per `docs/diagnostics-migration-plan.md`. The `CHOUPI_ENABLE_OBJECT_DELETION` guard does not help, because it is ON in normal builds.
- **Test:** `tools/test-no-debug-traces` against the exact normal UF2. It should fail on the string now.
- **Check:** whether any test relies on that output (grep `OBJECT_DELETION:REQUEST` under `tools/` and `tests/`) and move it to a diagnostic profile if so.

### B6. CLA channel and chaining bits (APDU-04/05/07, `SEC_INV_021`)

- **Files:** `src/ccid_apdu_route.hpp:85-118` (`route_ccid_apdu`). Helpers in `apdu_cla.hpp` (`cla_channel`, `is_chaining_cla`), used today only at `choupi/src/jni.cpp:1534-1538`.
- **Open question:** `SPEC.md` INV-09 excludes logical channels. Choose between rejecting any CLA that is not a basic-channel encoding (status `6881` or `6E00`, per the Java Card and ISO 7816 usage for unsupported channels), or implementing channels. Rejecting is the small option and matches the profile. Decide which statuses the platform returns for the chaining bit and for CLA `0xFF`.
- **Care:** GP commands use CLA `0x80`, `0x84` and `0x00`. Do not break SCP03 secure messaging (`0x84`) or GET RESPONSE routing, which the `ccid_apdu_route_test.cpp` suite covers.
- **Test:** extend `tests/unit/ccid_apdu_route_test.cpp` (`tools/test-ccid-apdu-route`) with CLA `0x01`, `0x12`, `0x4x`, `0xFF` and the chaining bit, and a VPCD check that `APDU.getChannel()` stays 0.

### B7. PUT KEY failure-restore ignores results (NVM-01, GP-07)

- **File:** `src/scp03.cpp:630-652`. The restore uses `(void)fs_erase(...)` and `(void)fs_write(...)`.
- **Fix:** check both statuses. If the restore also fails, fail closed in a way that keeps RAM and flash consistent: either do not publish the new keyset, or lock out until the next successful write. Check what `pico_filesystem.cpp` offers for discarding an uncommitted overlay entry before inventing anything new.
- **Test:** extend `tools/test-scp03-keys` (unit `tests/unit/scp03_keys`) with a fake-flash backend that fails the commit and then fails the restore. After a failed PUT KEY, the next sync must not publish the new keyset.
- **Persistence:** record `sync_bytes` and `journal_bytes`.

### B8. Response-chain output bound (SEC_INV_009)

- **File:** `src/short_apdu.hpp:117-122` (`ShortApduResponseChain::take`). When `remaining < expected_length` it takes `remaining` without limiting to `output_capacity`.
- **Fix:** the count is `min(remaining, expected_length, output_capacity)`.
- **Test first:** `tests/unit/short_apdu/short_apdu_test.cpp` with `output_capacity < remaining < expected_length`. Run via `tools/test-short-apdu`. Current callers size their buffers, so no behavior should change for them.

### B9. Aborted-transaction references in other contexts (TX-16/26, `SEC_INV_004/005`)

- **Reachable (RTK-02, rt review).** Server B keeps a `CLEAR_ON_RESET` `Object[]`. Client A starts a transaction, creates an object, passes it to B over SIO, B stores it in the array, A aborts, and a later B call returns the entry. SIO return restores `0xff` when the owner is A, so A gets a live reference where Java Card requires null-equivalent behavior. No use-after-free is claimed: the object is revived, not reclaimed.
- **Files:** `choupi/src/context.cpp:528-561` (`on_applet_transaction_end`, nulls only `allocation.context`), `choupi/src/jc_types/jc_array.cpp:925-1000` (`setReferenceEntry`, foreign entries allowed in volatile arrays) and `:1379-1399` (`nullTransientReferenceEntries`, skips foreign owners), `shareable_arguments.hpp:217-247`, `bc_invoke.cpp:1500-1522`, `heap.cpp:2549-2574`.
- **Fix:** for each tracked aborted `(owner package, handle)`, also invalidate matching entries in every registered foreign-reference array and instance and in other roots, not only the creating stack and heap. Do not skip a foreign entry whose recorded source owner matches the aborted allocation. Reclaim only after that sweep.
- **Test first:** the SIO scenario above. Add variants for persistent and transient allocations, native factories, commit (no nulling), and later collection and reuse. Put it in `tools/test-sio-cross-aid-vpcd` or `tools/test-review-regressions`.

### B10. Power-up known-answer tests (CLIB-01, CRY-19)

- **Needs a decision first:** scope. Options: test every enabled algorithm at boot, or only a small set (AES, SHA-256, RNG, one asymmetric). Boot time and flash use grow with scope.
- **Fix direction:** add a self-test module, run it at boot, disable the algorithm on failure and report `FAULT`. Reuse existing known-answer vectors from the test harnesses, not new ones. mbedTLS `selftest.c` is not compiled (`CMakeLists.txt:252-320`).
- **Test:** inject a corrupted vector in a PC build and confirm the algorithm is disabled.

### B11. Reference-array component type namespace (BCV-15, `SEC_INV_018`)

- **Files:** `choupi/src/jc_types/jc_array.hpp:68-71` (`reference_type` is a cp offset only), `bc_array_access.cpp:172-200`, `jc_array.cpp:989-1063`, `bc_object.cpp:791-815`. Tracked as RV-20261106-27 in `TODO.md`.
- **Fix:** keep the defining package ID (or a resolved package-plus-class identity) with the array, resolve source and target types in their own namespaces on every `aastore`, `checkcast` and `instanceof`, including nested arrays and restore from persistent metadata. Keep the `0xffff` `Object[]` wildcard explicit.
- **Test first:** two packages with colliding cp indexes, an array allocated in a library and then stored into by an applet, compatible and incompatible elements, and a fresh restore.

### B12. Scratch allocation panic in Util/ArrayLogic copy and fill (SEC_INV_017, SEC_INV_015)

- **Files:** `choupi/src/jni.cpp:530,567,2376,2406`, `src/recoverable_allocation.cpp:66-70`. Known from `docs/review_20261127.md` item 3.
- **Fix:** copy in chunks that keep the overlap semantics of the atomic path, or enter `RecoverableAllocationScope` and map `bad_alloc` to `SystemException.NO_RESOURCE`. Reserve resources before changing destination state.
- **Test first:** a large `arrayCopyNonAtomic` or ArrayLogic copy with transient RAM nearly exhausted. Today the card panics; after the fix the applet must see a catchable exception.

### B13. OwnerPIN validated-state eviction (SEC_INV_022, TX-22)

- **Files:** `choupi/src/native_owner_pin.cpp:36,107-112`. Known from `docs/review_20261127.md` item 1.
- **Fix:** keep validated state per PIN with a lifetime tied to the PIN object and to card reset. Do not weaken the durable-before-compare charging.
- **Test first:** an applet that validates 9 PINs, then checks `isValidated()` on the first.

### D9 to D14. Hardening and confirm-first items

Small items from the rt reviews, all low severity. Details and requirement IDs are in the aggregate (P3 table):

| Item | Change |
|---|---|
| D9 | `frame.cpp:59-72`: check `tos <= op` before decrementing. `stack.cpp:542-643`: check the depth before forming `TOS - n`. Sanitizer test at those boundaries. |
| D10 | `cap_store.cpp` `validate_header`: require `applet_aid_length` 5..16 for every instance. Unit test with a forged header and matching CRC. |
| D11 | `shareable_arguments.hpp`: typed `Primitive` check for one-word SIO parameters and a valid low/high pair for int. Test with a reference word in a short argument. |
| D12 | Measure the Descriptor re-walk stall with a crafted CAP, then precompute an offset set once per Descriptor. |
| D13 | `bc_invoke.cpp:1576-1582`: make the `invokeinterface` nargs check unconditional. |
| D14 | Confirm first, no fix yet: RMI natives exported to dynamic packages (SEC-06), Descriptor-free `invokespecial` (RTK-H02), exception range PC (`bc_exceptions.cpp:338-345`, RTK-H05), restore re-validation (RTK-H04). |

## 3. Suggested sequence

| Step | Items | Why together |
|---|---|---|
| 1 | A1 decision, recorded in `EXT_REQUESTS.md` | Blocks the most important fix. |
| 2 | B8, B5, B7 | Smallest and fully local. Unit-level tests. |
| 3 | B6, B2 | Interpreter and dispatch. One VPCD and one hardware batch. |
| 4 | B1 | Measure RSA timing before and after on hardware. |
| 5 | B3, B4, B9 | Install and transaction semantics. Needs the B4 decision. |
| 6 | A1 (Option 1) | After the tests and design questions are settled. |
| 7 | B10 | After the scope decision. |
| 8 | B11, B12, B13 | Medium items from the rt reviews. B11 and B12 are tracked or known already. |
| 9 | D9 to D13 | Small hardening, batch in one commit. D12 and D14 need confirmation first. |

## 4. Not in this plan

- P2 to P5 items of the aggregate. Add their sections here when you pick them.
- User decisions E1 to E6. Record each in `.agent/EXT_REQUESTS.md` with its own ID.
- Tracker updates (aggregate F1 to F7). The cheap first one is re-running `tools/test-stack-frame-guards`.

## 4a. Decisions recorded 2026-12-06 (user)

| Item | Decision |
|---|---|
| A1 | **Fix now.** Option 1: store the allocating context as owner. This lifts the 2026-12-01 deferral (`35e57edf`). |
| B4 | **Hide the runtime install transaction.** `install()` sees depth 0 and may nest its own transaction. |
| B6 | **Reject non-basic CLA** (6881 for channel bits, 6E00 for invalid CLA). Keep GP `0x80`/`0x84`/`0x00` paths. |
| B10 | **Small core set** of boot KATs: AES, SHA-256, RNG health, one RSA, one EC. Disable the algorithm and report FAULT on failure. |

A1 design decisions (user, 2026-12-06):

| Question | Decision |
|---|---|
| Stored owner | **Creator context.** `putstatic_a` records the context that owns the object (reuse the `setPersistentForeignReference` branch), not the executing package. |
| Foreign read | **SecurityException.** Return the stored owner (PA) so `Stack::pop_Reference` rejects it for another applet. Sharing only via SIO. |
| Granularity | **Package context.** Owner byte stays the package ID. Siblings in one package share access. |
| Creator deleted | **Null the static.** DELETE clears every library static whose stored owner is the deleted package, inside the delete transaction. Same for a rolled-back install. |

More decisions (user, 2026-12-06):

| Item | Decision |
|---|---|
| A1 arrays | **Keep rejecting** applet-owned arrays stored into library statics. Add a regression that pins it. |
| B2 | **Check only when a Descriptor is present.** Descriptor-less packages rely on typed pops. Document it. |
| B3 | **Initialise at LOAD commit for library-only packages**, in a transaction. Packages with applets still initialise at INSTALL. Guard against double initialisation. |
| B1 | **Verify with `e` when set; otherwise an infective or independent second computation.** Always fail closed on mismatch. |

Test-driven decisions (user, 2026-12-06): a null check on a foreign-owned library static does not throw (#19 stays a coherence test: the service must see the client's current value, including `null`); an access to a foreign-owned array or instance throws SecurityException on use. Consequence: the fix must also make library statics coherent across contexts. Today each context caches its own static root, so a write in one context is not seen in another (#19 got 7300, the write-direction case got NullPointerException). Failing cases: `SIO_CROSS_AID_REVIEW_CASES=1 tools/test-sio-cross-aid-vpcd` (#1, handle collision, write direction, #19), 0 of 5 passing at HEAD.

Implementation notes from reading the code: `getPersistentRefWithOwner` (`jc_static.cpp:292-325`) maps `owner == current_package` to `0xff`, where `current_package` is the library when L is executing. The fix is to compare against the **calling applet's** package, not L. `setPersistentRef` (`:334-380`) already has a foreign-owner branch but is reached only when `reference_owner` is not `0xff`, and `bc_putstatic_a` converts `0xff` to the library's package ID first (`bc_static.cpp:345-353`). Instances only: arrays owned by an applet are rejected there (`value.isArray()` throws), so decide in the test plan whether storing an applet-owned array in a library static stays forbidden (it is today).

## 4b. External requests created 2026-12-06

Added to `.agent/EXT_REQUESTS.md`: `REVIEW-FIX-A1-20261206`, `REVIEW-FIX-HW-BATCH-20261206` and `REVIEW-CCID-ABORT-20261206`. E1 to E5 stay in this plan only, by user decision.

## 5. What to add elsewhere after you approve this plan

- `TODO.md`: one line per item pointing at the section here, under the relevant priority. Match its existing P0 to P3 layout.
- `security/requirements.yaml`: new rows only where no existing ID fits.
- `.agent/EXT_REQUESTS.md`: the A1 decision and the B4, B6 and B10 choices.
