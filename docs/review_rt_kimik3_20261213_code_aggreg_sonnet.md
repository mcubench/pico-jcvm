# RTK3-G01 Source-Review Aggregate — Independent Assessment

**Inputs:** `docs/review_rt_kimik3_20261213_code.md` (R1, "G01-Cxx" IDs) and `docs/review_rt_kimik3_20261213_2_code.md` (R2, "RTK3-Cxx" IDs)
**Assessor:** Claude Sonnet 5.5, 2026-12-14
**Method:** read-only. I re-read the cited source for every finding myself (not just the reports' prose). Nothing was built, run, or flashed; nothing is dynamically reproduced. No requirement status, YAML, or source was changed.
**Source read:** working tree at `main` (HEAD `87f9b672`).

## 1. Bottom line

R1 and R2 report the **same five defects** with different numbering. They are one review repeated, not two independent confirmations, so their agreement adds little evidence beyond "both read the same code the same way". I confirmed all five at source level. My assessments differ from the reports in **severity and reachability**, not existence:

| Aggregate ID | R1 | R2 | Source defect | My verdict | My severity |
|---|---|---|---|---|---|
| **A-1** | C01 | C04 | SIO argument marshalling stamps `getCurrentPackageID()` (library frame) instead of active applet | **Confirmed** | P0 (root cause of the cross-context chain) |
| **A-2** | C02 | C02 | Array bytecodes authorize with executing package, resolve in active-applet heap | **Confirmed, but largely dependent on A-1 for reachability** | P0 as a defense-in-depth fix; P1 standalone |
| **A-3** | C03 | C01 | SIO acquisition drops returned-reference owner before server-heap resolution | **Confirmed**; reachable without A-1 | P0/P1 (see §3.3) |
| **A-4** | C04 | C03 | `setPersistentRef` treats `reference_owner == package_id` as active-heap-local | **Confirmed; reachable only via A-1** | P1 |
| **A-5** | C05 | C05 | Array undo callback skips restore when array was promoted mid-transaction | **Confirmed, and already acknowledged in code** | P1 (INV-14), independent of the firewall |

Neither report is overstated about proof level: both say "source-derived, not dynamically reproduced". My disagreement is that the **headline "complete unauthorized read/write mechanism" (R1 §1) is more conditional than stated** — see §3.1–3.2.

`SEC_INV_001/002` fail status should stand. RTK3-G01 stays open.

## 2. What the reports got right (and I verified)

- `Context::getCurrentPackageID()` follows the top method frame; `getAppletPackageID()` is the active applet (`choupi/src/context.cpp:624-640`). They differ whenever library code runs. `getHeap()` returns the **active applet's** owner heap (`context.cpp:1603-1608`).
- The correct active-applet conversion exists already in `bc_putstatic_a` (R1/R2 cite `bc_static.cpp:342-355`); the SIO path simply does not use it.
- The A1 library-static fix is correct on the ordinary path: `setPersistentRef` routes `reference_owner == getAppletPackageID()` through `setPersistentForeignReference` (`jc_handlers/jc_static.cpp:382-390`).
- Both reports correctly decline to call the library-static sharing rule (JCRE 3.0.5 §6.1.2) a defect, and correctly reject the "native foreign-argument bypass" and "persisted-proxy field bypass" theories.

## 3. Independent assessment per finding

### 3.1 A-1 — SIO argument marshalling uses the wrong identity (R1-C01 / R2-C04)

**Confirmed.** `bc_invoke.cpp:1411-1431` passes `context.getCurrentPackageID()` into both `buildShareableInitialLocals` and `buildShareableTaggedInitialLocals`; both helpers rewrite a non-null, non-global `kCurrentReferenceOwner` argument to that value (`shareable_arguments.hpp:77-95`, `238-268`). The return path has the mirror-image bug: caller-owned return restoration compares `returned_reference.owner` with `getCurrentPackageID()` (`bc_invoke.cpp:1515-1523`).

**Reachability condition the reports under-state.** The bug only matters when the SIO call is issued **from a library frame** (executing ≠ active). A direct applet-frame call is correct. This is an unusual but legal shape (a shared library wrapping `invokeinterface` on a Shareable). So A-1 is real, but narrower than "all SIO calls". R2 says this accurately ("commonly causes denial or incorrect opaque propagation"); R1's wording ("complete … mechanism") is stronger than the evidence.

**Impact I can support:** wrong owner provenance on SIO arguments and returns (SEC_INV_004), with a possible equality/retention consequence. **Impact I cannot support from source alone:** disclosure/modification; that needs A-2 plus a handle collision (below).

**Fix direction (agree with both):** use `getAppletPackageID()` for current-reference conversion and return normalization; keep explicit non-current owners untouched. Both marshallers and the return path must change together.

### 3.2 A-2 — array receiver gate vs. heap selection (R1-C02 / R2-C02)

**Confirmed as a design inconsistency.** `pop_ReferenceFromPackage(pkg)` accepts `owner == pkg` (`stack.cpp:486-501`); every array bytecode passes `getCurrentPackageID()` then resolves through `context.getHeap()` (e.g. `bc_array_access.cpp:504-523`). Heap lookup does not re-check ownership.

**My reachability analysis (differs from R2).** For the gate to accept an explicit owner `X`, the frame package must equal `X` while the active applet is a different package `Y`. A frame package can differ from the active applet only when library code (or a nested SIO frame) is executing. So `X` must be a *library* package, and a reference explicitly owned by a library package arises, per the code I read, essentially only from A-1's mislabeling (static reads of library-owned objects are remapped to "current", `jc_static.cpp:292-334`). R2 says the state is "reachable without relying on C04" via foreign-owner reference arrays and `aaload`; those yield owners equal to an *applet* package ≠ active, which the gate would **reject** (owner ≠ frame package) unless that applet package is also the frame package. I did not find an independent path and I did not exhaustively search for one.

**Assessment:** treat A-2 as P0 for correction because it is the mechanism that turns A-1 from "wrong label" into "wrong object", and because fixing only A-1 leaves a gate that is unsound by construction. Standalone it is hardening (P1). Both reports' fix direction (make owner and resolution heap a single decision; don't just loosen the stack check) is right.

**Composed A-1 + A-2 chain.** Requires: A calls SIO via library L; B's target method executes in L (a library-implemented Shareable, inherited or otherwise); the target does array access on the argument; a live, type-compatible array exists at the same compact handle in B's heap. Each condition is plausible, but the conjunction is specific, and handle allocation was not analysed by either report ("deliberate handle non-vacuity" is correctly listed as a required test). **I rate the chain a credible source-level violation of INV-19, not a demonstrated exploit.**

### 3.3 A-3 — SIO acquisition drops owner (R1-C03 / R2-C01)

**Confirmed, and reachable without A-1.** `main.cpp:2481-2487` takes the cross-context root return through the raw `jref_t` overload, then `getInstance(server_reference)` in the server heap and proxy registration follow without any owner check (`main.cpp:2492-2522`). The same-context branch above it uses strict `pop_Reference()`, which does reject foreign owners; the asymmetry is the defect.

**Assessment:** the provider (applet B, running its own code) can return a foreign-owned Shareable it retained. I agree with R1/R2 that effect is wrong-object *Shareable dispatch* only (interface and method resolution still gate it), not arbitrary field access, and that the existing fixture stops short of this return shape. Because it needs no library-frame precondition, **this is the most independently reachable of the five firewall findings** and I'd put its fix first or alongside A-1. Note it is a provider-side action: the "attacker" is the server applet, so the harmed party is the client that acquired the proxy.

**Fix:** read the owner-qualified return (`Stack::ReferenceValue`) and reject any non-current owner before resolution/registration. Also keep the existing `isArray()`/`isGlobalInstance()` rejection.

### 3.4 A-4 — static persistence branch (R1-C04 / R2-C03)

**Confirmed.** `setPersistentRef` takes the first branch for `reference_owner == 0xff || reference_owner == package_id` and serializes in the passed (active) heap (`jc_static.cpp:377-380`) before the retained-owner routing below it. Same-package applets are unaffected (owner == active package == static package is correct). The harmful case needs `reference_owner == static package` with the active applet in a *different* package, i.e. a library-labeled value from A-1. **Without A-1 I found no reachable path.** P1, to be fixed with A-1; add the owner/heap agreement check rather than relying on callers.

### 3.5 A-5 — promotion during a transaction (R1-C05 / R2-C05)

**Confirmed, and the code already records it.** `snapshotVolatileContents()`'s undo callback returns early when `array.isPersistent()` and carries the comment *"shortcut: an array promoted to flash later in the same transaction is left to record rollback; restore it too if that case shows up"* (`jc_types/jc_array.cpp:210-219`). Promotion inside a transaction deliberately keeps the RAM copy (`jc_handlers/flashmemory.cpp:1360-1373`). So a modify → promote → abort sequence leaves modified RAM data authoritative. The reports are right that this is an INV-14 atomicity defect independent of the firewall. It is a known-and-deferred shortcut rather than a newly discovered surprise, so it belongs in `TODO.md` with a regression, not only in this review. I did not verify the downstream "republishes aborted data" step beyond the cited lines; treat that consequence as source-derived.

## 4. Gaps and disagreements between the two reports

- **Numbering collision:** R1-C01 is R2-C04, R1-C03 is R2-C01, R1-C04 is R2-C03. Use the aggregate IDs A-1…A-5 above in follow-up work, and keep the mapping in §1.
- **Strength of claim:** R1 calls C01+C02 a "complete source-derived unauthorized array read/write mechanism"; R2 calls the same composition conditional. I side with R2's wording (§3.2).
- **R1-only content I accept:** secondary consequences of A-1 (equality normalization, reference-array foreignness, abort-cleanup owner search) are plausible but I only spot-checked them; treat as "to verify during the fix". The latent native-return provenance gap (R1 §7.2) is correctly labelled non-reachable today and I did not re-verify the native inventory.
- **R2-only content I accept:** exact-image physical evidence for `43256b97` (R2 §7.3) and the rejected persisted-proxy theory. I did not open those logs.

## 5. What I did not verify

- Every test-coverage statement ("no existing test exercises X"), the archived log contents, and `progress.md` records.
- Compact-handle allocation behavior, so whether collisions are practically reachable.
- Native `Util`/key/cipher receiver claims and the generated dispatcher (`JCNativeFunctions.java`).
- Whether any other code path builds a library-owned explicit reference (affects A-2/A-4 independent reachability).

## 6. Recommended order

1. Add failing regressions (existing `SEC_INV_001/002/004/005`, FW/SHR; `SPEC INV-14`/TX for A-5) including handle-collision non-vacuity and unchanged-state assertions; preserve existing tests.
2. Fix **A-1 and A-3** (identity at SIO boundary, both directions) and **A-2/A-4** together as the owner/heap-binding correction; do not loosen the stack gate in isolation.
3. Fix **A-5** separately (restore RAM before-image after promotion; keep nulling of aborted allocations); record `CHOUPI:FS_APDU` `sync_bytes`/`journal_bytes` per INV-14 directive.
4. Re-run on one identified normal `max_crypto` UF2 for acceptance (INV-24/27); independent reviewer or user sets requirement status.

## 7. Invariants touched

`SPEC INV-19` (not satisfied as a general claim; A-1..A-4), `INV-14` (A-5), `INV-18` (declared gap unaffected). `SEC_INV_001/002` remain **fail**; `004/005` remain **partial**; `SEC_INV_010` only with an interrupted-transaction variant of A-5.
