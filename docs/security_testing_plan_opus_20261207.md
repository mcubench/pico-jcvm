# Security testing suite: state and improvement plan

**Date:** 2026-12-07 (updated the same day with the completed follow-up campaign)
**Author:** Claude (Opus 5.5)
**Inputs:** `docs/review_rt_kimi_20261206.md` (static review), `docs/review_rt_kimi_20261206_2.md` (dynamic validation), `docs/review_rt_kimi_20261207.md` (follow-up campaign, complete), `docs/security/*`, `security/requirements.yaml`, `tools/test-*`, `tests/`.
**Method:** I mapped coverage from file names, grep, and the files each fix commit touched. I ran no tests and did not read all 132 test scripts one by one, so a few cases could exist under names I did not match.

## 1. How the suite is organised

The suite has four layers. They connect through `security/requirements.yaml`, not through one shared test runner.

| Layer | What it is | Where |
|---|---|---|
| **Requirements as data** | 610 requirements in 35 families, each with a status and its evidence. A tool checks the file and builds `DASHBOARD.md` from it. Current totals: 64 pass / 169 partial / 31 fail / 307 not assessed. | `security/requirements.yaml`, `tools/security-requirements`, `security/DASHBOARD.md` |
| **Plan and gap list** | A 17-step validation plan, the security architecture, and a list of which runtime checks exist for each bytecode and API (gaps G1–G18). | `docs/security/*.md`, `SEC_SPEC.md` |
| **Test scripts (132 `tools/test-*`)** | **Unit tests** (C++, about 7 built with ASan/UBSan): CAP parser, instruction boundaries, method/body bounds, constant pool, import cycle, stack/frame guards, short APDU, SCP03 keys, RMI registry, transaction, filesystem overlay.<br>**VPCD tests** (Python, emulator): malicious CAPs, SIO across applets, transactions, `dup_x`, `invokespecial`, return types, key confusion, SCP03 failure and rate limit, object deletion, persistence across restart.<br>**Physical tests** (`*-physical`, Java/Python probes): the same attacks on the RP2350 board, plus tear/rollback, reclaimer and filesystem capacity. | `tests/unit`, `tests/integration`, `tests/hardware` |
| **Red regressions** | `tools/test-review-regressions` runs checks that are expected to fail until their bug is fixed. XPASS means a fix landed and the check should move into its normal suite. | covers `review_claude_20261127` findings only |

Two fuzzers also exist: the APDU parser fuzzer (`tools/test-apdu-parser-fuzz`) and a 100k-input mutation run inside the CAP parser and instruction-boundary tests. Both are custom loops, not libFuzzer.

## 2. Findings, current evidence, and regression coverage

"Vulnerable" and "fixed" refer to the builds the reviews ran. No fix below has been validated on physical hardware; all fixed-build results are host/VPCD.

| Finding | What the reviews established | Fix | Regression test in the repo |
|---|---|---|---|
| RTK-01 library-static owner laundering (Critical) | Physical ARM: private-byte **read** (12-06) and **write to a distinct victim object** (`0x21 -> 0x66`, 47 other victims unchanged, 12-07). | A1 `78373966`: host rejects the service cast with `SecurityException` before the scan/write. | ⚠️ The read case is in `tests/integration/sio_cross_aid_vpcd_test.py`. The 48-victim write oracle exists only in `build/review-20261207-rtk01`. |
| RTK-02 aborted objects survive in global containers | Physical ARM: aborted arrays survive in two global containers and through SIO-returned aliases. Payload rollback and foreign-access denial still held. Bounded GC/reuse (16 replacements): no UAF. | B9 `b25e7ded`: host nulls every tested global entry. | ⚠️ B9 added 6 lines to `sio_cross_aid_vpcd_test.py`. The full commit/abort/abort+GC oracle exists only in `build/review-20261207-semantics/run-oracles.py`. |
| RTK-03 cross-package array type confusion | Physical ARM: library `T[]` accepted as caller `U[]` (`C3039000`). The extra owner-state integrity check is indeterminate (observer setup `6F00`). | **none** | ❌ none. Harness only in `build/review-redteam-rtk03`, `build/review-20261207-rtk03`. |
| RTK-04 allocation panic → watchdog reset | 7 physical resets (12-06). Not revisited. | **none** | ❌ none. Probe only in `build/review-redteam-allocation`. |
| RTK-05 SIO exception copy survives abort | Physical ARM: confirmed (local and global copies). **The first fix `267569a4` was incomplete**: on host the caller-global copy still survived. | B9 `b25e7ded`: host nulls local/field/static/global copies. | ⚠️ `267569a4` added 2 lines and passed with the bug still present. B9 coverage is the same 6 lines as RTK-02. The 3-build oracle exists only in `build/review-20261207-semantics`. |
| RTK-06 8,192-method CAP panics during LOAD | Physical reset (12-06). B3 physical recovery during a high-method LOAD passed: the registry and existing applets stayed valid. | **none** | ❌ none. Generator only in `build/rtk-06/generate.py`. |
| RTK-07 import cycle makes packages undeletable | Fixed host: cycles of length 3 and 4 are rejected, external dependents are protected. **A cycle admitted by the old firmware stays undeletable after the upgrade.** An installed instance inside a cycle was not constructed (INSTALL `6A88`). | `bb2de862` stops new cycles; nothing repairs a cycle that already exists. | ⚠️ `tools/test-cap-import-cycle` and `tools/test-import-cycle-vpcd` cover the 2-package cycle and self-import only. The length-3/4, external-dependent and upgrade cases exist only in `build/review-20261207-cycles`. |
| H02 descriptor-free `invokespecial` | Host: wrong-object field access is denied. Native/owner sinks untested. | — | ⚠️ `tools/test-invokespecial-vpcd`. The H02 fixture exists only in `build/review-20261207-bytecode`. |
| H05 SIO return kind vs declared kind | Short-declared returning a reference is fixed on host. The reverse direction never reached a positive control. | `27a111e4` | ✅ unit test in `rmi_registry_test.cpp`. The reverse case is not covered. |
| H07 `dup_x`/`swap_x` split ints | Vulnerable build diverged on 2 of 9 cases; current source rejects all split boundaries. ASan/UBSan stack tests 15/15. | `c1e4679c` | ⚠️ the stack unit test passes, but the 9-case VPCD oracle exists only in `build/review-20261207-bytecode`. |
| Duplicate `lookupswitch` key | Key 100 selects the default branch. Conformance anomaly, no security impact shown. | — | ❌ none |
| H04 restore trusts earlier admission | Not run: no archived legacy state was available. | — | ❌ none |
| B3 reset during a transaction / LOAD | Physical: rollback, nulling, registry and fresh LOAD/DELETE all valid after watchdog. PIN retry state and a reset inside DELETE/GC were not exercised. | — | ⚠️ the physical run is not a repeatable script in `tools/`. |

## 3. Improvements needed, most important first

1. **Commit the red-team harnesses before `build/` is cleaned.** The 12-07 campaign added four more directories under `build/`, which git ignores: `review-20261207-rtk01`, `-semantics`, `-bytecode` and `-cycles`. These join the 12-06 ones (`review-redteam-*`, `rtk-06`, `rtk-07`). Together they are the only reproductions of RTK-01 write, RTK-02/05, RTK-03, RTK-04, RTK-06, the extended RTK-07 cases and H07. Move the generators, fixtures and oracle scripts into `tests/` and add `tools/test-rtk-*` wrappers.
2. **Every fix test must fail on the vulnerable build.** RTK-05 showed the gap: the first fix (`267569a4`) shipped a test that passed while the global copy still survived. The 12-07 semantics oracle shows the right pattern:
   - run the same CAPs on the pre-fix, partly fixed and fixed builds;
   - require a setup check (`setup_fail=0`) and a commit control with non-zero values, so that an all-zero result cannot pass because setup failed;
   - keep the pre-fix result as the expected failure.

   Make this the template for regression tests (AGENTS.md already requires a failing test before a fix).
3. **Update the red-regression runner.** `tools/test-review-regressions` still lists only the 11-27 findings, and two of its checks already pass (`cap-package-method-ref`, `stack-frame-guards`). Move those two into their normal suites. Then add the open findings as expected-fail checks: RTK-03, RTK-04, RTK-06, the RTK-07 upgrade case, and the reverse H05 direction.
4. **Add a physical acceptance tier for fixes.** A1, B9, H07 and the cycle fix were validated only on the host. Add a scripted run of the same oracles on a normal `max_crypto` ARM image, so a fix does not count as done until the physical oracle flips.
5. **Add upgrade and legacy-state tests.** The RTK-07 upgrade case shows that fixing admission does not repair state the old firmware already stored, and H04 could not run without archived legacy state. Keep archived vulnerable registries as fixtures (`build/review-20261207-cycles/registries/upgrade.bin` is the first). Test that the fixed firmware either repairs that state or deletes it cleanly. Today no fix exists for this, so the test starts as expected-fail.
6. **There is no single entry point and no CI.** Nothing runs "all security tests" with tiers. Add one script with three tiers: host unit + ASan, VPCD, physical. Without it, regressions are only found when someone remembers to run the right script.
7. **There is no resource-exhaustion test category.** RTK-04 and RTK-06 still have no fix and no test. Extend the existing fault-injection hook (`tools/test-frame-alloc-injection-vpcd`) to array, transient and `Util`/ArrayLogic scratch allocations, and to the CFG validator. The pass condition is a controlled status word, not a reset.
8. **Turn the reset-window tests into scripts.** B3 showed watchdog recovery during a transaction and during LOAD. Make that a repeatable physical script, and add the windows nobody exercised: PIN retry/validated state, and a reset inside DELETE or GC.
9. **Firewall tests should compare victim state before and after.** The 12-07 RTK-01 oracle does this well: it allocates 48 victims and checks that exactly one changed while the others stayed the same. That turned a read finding into a proven write (SEC_INV_002). Use it as the template for the SIO and firewall suites, which today mostly check status words.
10. **Fuzzing (validation plan step 7) is half done.** There are no libFuzzer harnesses, and none for CCID, SCP03, the linker or the interpreter. Nothing runs nightly, and crashes are not automatically saved as regression tests.
11. **Variant analysis is missing.** The validation plan asks for it after every confirmed finding. Targets:
    - every place that resolves a CP entry in the caller's package (RTK-03);
    - every allocation path outside the recovery scope (RTK-04/06);
    - every root the abort sweep could miss (RTK-02/05, now covered by B9 for the tested roots only).
12. **The hidden adversarial test set (validation plan step 17) doesn't exist.** This matters here because the code is written by agents, and RTK-05 already showed a fix test that passed while the bug remained.

The quickest wins are items 1–3: the attack inputs and oracles already exist and only need to be committed and wired in.

## 4. Open security work this plan does not close

- RTK-03, RTK-04 and RTK-06 have no fix.
- RTK-07: a cycle stored by the old firmware stays undeletable.
- Fixed physical acceptance is missing for A1, B9, H07 and the cycle fix.
- Reverse H05 and the H02 native/owner sinks are untested and not declared safe.

## 5. Risk

`build/` is easy to wipe with a clean rebuild. It currently holds the only copy of most red-team reproductions, including all 12-07 oracles.
