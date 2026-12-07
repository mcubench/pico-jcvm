# Security testing suite: state and improvement plan

**Date:** 2026-12-07
**Author:** Claude (Opus 5.5)
**Inputs:** `docs/review_rt_kimi_20261206.md` (static review), `docs/review_rt_kimi_20261206_2.md` (dynamic validation), `docs/review_rt_kimi_20261207.md` (follow-up, in progress), `docs/security/*`, `security/requirements.yaml`, `tools/test-*`, `tests/`.
**Method:** I mapped coverage from file names, grep, and the files each fix commit touched. I ran no tests and did not read all 132 test scripts one by one, so a few RTK-02/05 cases could exist under names I did not match.

## 1. How the suite is organised

The suite has four layers. They connect through `security/requirements.yaml`, not through one shared test runner.

| Layer | What it is | Where |
|---|---|---|
| **Requirements as data** | 610 requirements in 35 families, each with a status and its evidence. A tool checks the file and builds `DASHBOARD.md` from it. Current totals: 64 pass / 169 partial / 31 fail / 307 not assessed. | `security/requirements.yaml`, `tools/security-requirements`, `security/DASHBOARD.md` |
| **Plan and gap list** | A 17-step validation plan, the security architecture, and a list of which runtime checks exist for each bytecode and API (gaps G1–G18). | `docs/security/*.md`, `SEC_SPEC.md` |
| **Test scripts (132 `tools/test-*`)** | **Unit tests** (C++, about 7 built with ASan/UBSan): CAP parser, instruction boundaries, method/body bounds, constant pool, import cycle, stack/frame guards, short APDU, SCP03 keys, RMI registry, transaction, filesystem overlay.<br>**VPCD tests** (Python, emulator): malicious CAPs, SIO across applets, transactions, `dup_x`, `invokespecial`, return types, key confusion, SCP03 failure and rate limit, object deletion, persistence across restart.<br>**Physical tests** (`*-physical`, Java/Python probes): the same attacks on the RP2350 board, plus tear/rollback, reclaimer and filesystem capacity. | `tests/unit`, `tests/integration`, `tests/hardware` |
| **Red regressions** | `tools/test-review-regressions` runs checks that are expected to fail until their bug is fixed. XPASS means a fix landed and the check should move into its normal suite. | covers `review_claude_20261127` findings only |

Two fuzzers also exist: the APDU parser fuzzer (`tools/test-apdu-parser-fuzz`) and a 100k-input mutation run inside the CAP parser and instruction-boundary tests. Both are custom loops, not libFuzzer.

## 2. What the Kimi reviews found, and whether a test now guards it

| Finding | Shown dynamically? | Regression test in the repo |
|---|---|---|
| RTK-01 library-static owner laundering (Critical) | yes, physical ARM | ✅ cases in `tests/integration/sio_cross_aid_vpcd_test.py` (2ad43ad7, 78373966). The global `Object[]` form is still unknown. |
| RTK-02 objects survive transaction abort through global/foreign arrays | yes, host before the fix | ⚠️ none found for the global-container form. The foreign-transient form was never reached. |
| RTK-03 cross-package array type confusion | yes, host + physical (12-07) | ❌ none. The harness exists only in `build/review-redteam-rtk03`. |
| RTK-04 allocation panic → watchdog reset | 7 physical resets | ❌ none. Probe exists only in `build/review-redteam-allocation`. |
| RTK-05 SIO exception copy survives abort | **trigger never reached** | ⚠️ the fix (267569a4) added 2 test lines and has never been seen to fail without the fix |
| RTK-06 8,192-method CAP panics during LOAD | physical reset | ❌ none. The generator exists only in `build/rtk-06/generate.py`. |
| RTK-07 import cycle makes packages undeletable | physical | ✅ `tools/test-cap-import-cycle`, `tools/test-import-cycle-vpcd` (bb2de862) |
| H05 / H07 / `select()` / CLA / response-chain / SIO numeric args | — | ✅ mostly unit or VPCD tests (27a111e4, 84c610a3, 39b6b56f, 8e061b7d, 16c8a55c). `e3510951` (stack bounds) and `c1e4679c` (`dup_x` split ints) added no test files in their commits. |

## 3. Improvements needed, most important first

1. **The red-team harnesses are being lost.** The CAP generators, fixtures and oracle scripts for RTK-01/03/04/06/07 are in `build/` (`review-redteam-*`, `review-20261207-*`, `rtk-06`, `rtk-07`), which git ignores. Move them into `tests/` and `tools/test-rtk-*`. That is the cheapest way to get regression coverage for exactly these bugs.
2. **The red-regression runner is out of date.** `tools/test-review-regressions` only knows the 11-27 review. In the review run on 12-06 it also exited 1 because two checks had started passing (`cap-package-method-ref`, `stack-frame-guards`) and were never moved into their normal suites. Move those two, then add RTK-02/03/04/06 as expected-fail checks. AGENTS.md already requires a failing test before a fix, but nothing enforces it.
3. **There is no single entry point and no CI.** Nothing runs "all security tests" with tiers. Add one script with three tiers: host unit + ASan, VPCD, physical. Without it, regressions are only found when someone remembers to run the right script.
4. **There is no resource-exhaustion test category.** RTK-04 and RTK-06 belong to a class no suite covers: memory pressure combined with CAP-controlled sizes, ending in a panic. The fault-injection hook exists (`tools/test-frame-alloc-injection-vpcd`). Extend it to array, transient and `Util`/ArrayLogic scratch allocations, and to the CFG validator. The pass condition is a controlled status word, not a reset.
5. **Fuzzing (validation plan step 7) is half done.** There are no libFuzzer harnesses, and none for CCID, SCP03, the linker or the interpreter. Nothing runs nightly, and crashes are not automatically saved as regression tests.
6. **Firewall/isolation tests don't check enough.** Validation plan step 9 says a test passes only if the victim's state is unchanged. Several current oracles only check status words. RTK-01 and RTK-03 were semantic violations that returned `9000`. Add before/after checks of victim state, and cover the write path (SEC_INV_002 was never tested for writes).
7. **Variant analysis is missing.** The validation plan asks for it after every confirmed finding. For example, every place that resolves a CP entry in the caller's package (RTK-03) and every allocation path outside the recovery scope (RTK-04/06) should get a test. The 12-07 follow-up campaign (`docs/plan_review_rt_kimi_20261207.md`) still has most phases not started.
8. **The hidden adversarial test set (validation plan step 17) doesn't exist.** This matters here because the code is written by agents.

The quickest wins are items 1 and 2: the attack inputs already exist and only need to be committed and wired in.

## 4. Risk

`build/` is easy to wipe with a clean rebuild, and it currently holds the only copy of the RTK-03/04/06 reproductions.
