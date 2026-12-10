# Security testing suite: state and improvement plan

**Date:** 2026-12-07; updated 2026-12-08 with Campaign B (`docs/review_rt_kimi_20261207_2.md`), the committed harnesses (`3dbfe6b8`, `0ac53c5f`), the unit-test repair (`7475d16b`) and the security unit runner (`f59a3cbd`); updated 2026-12-09 with its VPCD tier (`2f3a71b8`) and physical tier (`56fb244a`, first token run and fixes `96f1b865`); updated 2026-12-10 with the nested-SIO (`eb9b946e`), OwnerPIN (`293c086a`) and rollback-failure (`d11b5047`, `4185c8c4`) fixes
**Author:** Claude (Opus 5.5)
**Inputs:**
- `docs/review_rt_kimi_20261206.md` (static review)
- `docs/review_rt_kimi_20261206_2.md` (dynamic validation)
- `docs/review_rt_kimi_20261207.md` (Campaign A follow-up)
- `docs/review_rt_kimi_20261207_2.md` (Campaign B: fixed-firmware ARM acceptance, lifetime, Descriptor/CAP, GP state machine, native/SIO)
- `docs/security/*`, `security/requirements.yaml`, `tools/test-*`, `tests/`

**Method:** I mapped coverage from file names, grep, and the files each fix commit touched. I ran no tests and did not read all 132 test scripts one by one, so a few cases could exist under names I did not match.

## 1. How the suite is organised

The suite has five layers. They connect through `security/requirements.yaml`, not through one shared test runner.

| Layer | What it is | Where |
|---|---|---|
| **Requirements as data** | 610 requirements in 35 families, each with a status and its evidence. A tool checks the file and builds `DASHBOARD.md` from it. Totals at the time of writing: 64 pass / 169 partial / 31 fail / 307 not assessed. | `security/requirements.yaml`, `tools/security-requirements`, `security/DASHBOARD.md` |
| **Plan and gap list** | A 17-step validation plan, the security architecture, and a list of which runtime checks exist for each bytecode and API (gaps G1–G18). | `docs/security/*.md`, `SEC_SPEC.md` |
| **Test scripts (132 `tools/test-*`)** | **Unit tests** (C++, about 7 built with ASan/UBSan): CAP parser, instruction boundaries, method/body bounds, constant pool, import cycle, stack/frame guards, short APDU, SCP03 keys, RMI registry, transaction, filesystem overlay.<br>**VPCD tests** (Python, emulator): malicious CAPs, SIO across applets, transactions, `dup_x`, `invokespecial`, return types, key confusion, SCP03 failure and rate limit, object deletion, persistence across restart.<br>**Physical tests** (`*-physical`, Java/Python probes): the same attacks on the RP2350 board, plus tear/rollback, reclaimer and filesystem capacity. | `tests/unit`, `tests/integration`, `tests/hardware` |
| **Red-team harnesses** | Generators, fixtures, oracle scripts and recorded results from all three campaigns: 12-06 and Campaign A (14 directories, `3dbfe6b8`) and Campaign B (6 directories, `0ac53c5f`). Paths derive from the script location; outputs still go to `build/<campaign>/`. `tests/redteam/README.md` maps each directory to its finding. Not yet wired into any suite. | `tests/redteam/` |
| **Red regressions** | `tools/test-review-regressions` runs checks that are expected to fail until their bug is fixed. XPASS means a fix landed and the check should move into its normal suite. | covers `review_claude_20261127` findings only |

Two fuzzers also exist: the APDU parser fuzzer (`tools/test-apdu-parser-fuzz`) and a 100k-input mutation run inside the CAP parser and instruction-boundary tests. Both are custom loops, not libFuzzer.

## 2. Findings, current evidence, and regression coverage

"Physical fixed" means the current normal `max_crypto` UF2 `4a2e7c9c…` (source `3983a794`) on token F42D, from Campaign B phase B5.

| Finding | What the reviews established | Fix and fixed-build result | Regression test in the repo |
|---|---|---|---|
| RTK-01 library-static owner laundering (Critical) | Physical ARM: private-byte read, then a write to a distinct victim object. Campaign B, archived vulnerable host: flips a service-owned **persistent authorization flag** used by a protected operation; the flip survives restart and client replacement. Older EE11 firmware returned `ClassCastException` at setup, so that escalation was not reproduced on ARM. | A1 `78373966`. **Physical fixed: pass** for the victim-write and authorization oracles (service cast rejected, 48 controls intact). | ⚠️ Read case in `tests/integration/sio_cross_aid_vpcd_test.py`. The write oracle is in `tests/redteam/review-20261207-rtk01`, not wired. The authorization fixture is in `tests/redteam/review-20261207b-rtk01`, not wired. |
| RTK-02 aborted objects survive in global containers | Physical ARM vulnerable: confirmed. Campaign B host: before B9, aborted objects stay usable in caller, field/static, global-array, SIO-returned and exception roots. | B9 `b25e7ded`. **Physical fixed: pass** (non-zero commit control, all abort roots null). Host: null across deselect, reset, restart and 480 replacement allocations. Physical instance/package/slot reuse gave clean roots and no usable stale SIO. | ⚠️ B9 added 6 lines to `sio_cross_aid_vpcd_test.py`. The 3-build oracle is in `tests/redteam/review-20261207-semantics`, not wired. The lifetime matrix is in `tests/redteam/review-20261207b-lifecycle`, not wired. |
| RTK-03 cross-package array type confusion | Physical ARM: library `T[]` accepted as caller `U[]`. Campaign B: a retained-array fixture with a CP proof was stopped at `checkcast` stage 2 before any `U` store, so **no private-integrity escalation**. The original confusion remains. | **none** | ❌ none. Harnesses in `tests/redteam/review-redteam-rtk03` and `-rtk03-integrity`. Campaign B variants v1–v3 are in `tests/redteam/review-20261207b-rtk03`. |
| RTK-04 allocation panic → watchdog reset | 7 physical resets (12-06). Not revisited. | **none** | ❌ none. Probe source in `tests/redteam/review-redteam-allocation`, no build script. |
| RTK-05 SIO exception copy survives abort | Physical ARM vulnerable: confirmed. The first fix `267569a4` left the caller-global copy alive. | B9 `b25e7ded`. **Physical fixed: pass** (`1F0F…` commit, `1F00…` abort). Cached-JCRE exception propagation is still indeterminate. | ⚠️ as RTK-02 |
| RTK-06 8,192-method CAP panics during LOAD | Physical reset (12-06). Physical recovery during a high-method LOAD passed. | **none** | ❌ none. Generator in `tests/redteam/rtk-06`, not wired. |
| RTK-07 import cycle makes packages undeletable | Fixed host: cycles of length 3 and 4 rejected, external dependents protected. A cycle admitted by old firmware stays undeletable after upgrade. | `bb2de862`. **Physical fixed: pass** for length-3 cycle admission and registry health afterwards. Legacy cycle: no repair. | ⚠️ `tools/test-cap-import-cycle`, `tools/test-import-cycle-vpcd` cover the 2-package cycle and self-import. Other cases are in `tests/redteam/review-20261207-cycles`, not wired. |
| **N5 / H05 SIO return kind vs declared kind** | Host: short-declared returning a reference is rejected. **Campaign B physical: current ARM still forwards short `0x1235` as a declared reference** (with and without a Descriptor), where host returns `030000`. Typed and null-compare consumers still deny; no usable-reference effect. Reverse direction: a short-declared server returning a global reference passes reference operations. | `27a111e4`. **Physical fixed: FAIL**, a host/ARM differential not yet explained. | ⚠️ unit test in `rmi_registry_test.cpp`, host only. Nothing catches the ARM behaviour. |
| H07 `dup_x`/`swap_x` split ints | Vulnerable build diverged on 2 of 9 cases. | `c1e4679c`. **Physical fixed: pass** (all 7 split consumers reject, legal controls pass). | ⚠️ stack unit test (running again since `7475d16b`). The 9-case oracle is in `tests/redteam/review-20261207-bytecode`, not wired. |
| H02 descriptor-free `invokespecial` | Campaign B host: **wrong-receiver private method and private native dispatch proven**. The native fill mutated a caller-supplied array of the same package. The private-field guard still blocks reading A's secret. No cross-owner effect. | — | ⚠️ `tools/test-invokespecial-vpcd`. The B8 fixture is in `tests/redteam/review-20261207b-native-sio`, not wired. |
| Nested SIO replaced `ISOException` (Campaign B, found 2026-12-08) | Campaign B host, before the fix: at two nesting levels, `ISOException(6A88/6A89)` arrived as `SecurityException` (`bc_invoke.cpp:1436-1487`). This changed applet control flow; no data access shown. | `eb9b946e`. **Host fixed: pass**: cached/fresh ISO and native exceptions keep class and reason across one and two nested boundaries (`run-nested.py` `NESTED:RAW_COMPLETE failures=0`, 2026-12-09; rerun 0 failures 2026-12-10 after `14c7765d`). **Physical: not run**: no nested runner; ARM evidence is a normal `CYCLE:PASS` and the unchanged SIO and transaction suites on 22A9. | ⚠️ `tests/redteam/review-20261207b-native-sio/run-nested.py`, VPCD only and not wired into a `tools/test-*` runner. |
| OwnerPIN validated state rolled back on abort (Campaign B) | Campaign B host, before the fix: after a successful check inside an aborted transaction, the retry count was kept (correct) but `isValidated()` became false (wrong: it must not take part in transactions). Failed closed (forced re-authentication). | `293c086a` (per-object native session flag). Host: case 186 red before, green after; transaction suite 175/175. **Physical fixed: pass** for targeted cases 102-106 and 185-190 on F42D (normal UF2 `9aad3a68…`, 2026-12-08); 185-190 are also in `jcsystem-transaction-physical` (42/42 on 22A9, 2026-12-10). Forced tag/handle reuse, OwnerPINx injection and a power cut are not tested. | ✅ cases 185-190 in `tests/integration/jcsystem_transaction_applet_test.py` and `tests/hardware/JCSystemTransactionPhysicalProbe.java`. The Campaign B fixture (`run-native.py`) is not wired. |
| Duplicate `lookupswitch` key; mixed-return Descriptor INSTALL `6A80`; Export flag with omitted Export | Conformance anomalies with no security impact shown. | — | ❌ none. The CAP structural matrix (21/21) and Descriptor differential (12/12) are in `tests/redteam/review-20261207b-capdiff`, not wired. |
| H04 restore trusts earlier admission | Not run: no archived legacy state. | — | ❌ none |
| GP/APDU state machine (B7) | Host: 22/22 pass: replay, reorder, omitted block, premature final, repeated final, framing, reset, disconnect, delete, key controls. | — | ⚠️ harness in `tests/redteam/review-20261207b-gpstate`, not wired. |
| Reset and power loss (B3, B4) | Physical watchdog resets during a transaction and during LOAD recovered correctly. **A real flash tear is blocked: there is no controlled power-cut mechanism.** `tools/test-rollback-failure-physical` injects failures through test hooks and is not a power cut. | — | ⚠️ the watchdog runs are not scripted. Power tear: none possible. ✅ `rollback-failure-physical` passes on EE11 (2026-12-09) with fix `d11b5047`. It had failed on `56fb244a`: INSTALL of `JCTransactionProbe` on the diagnostic image returned `6A80`. Cause: the diagnostic-only allocation fault injection (`631f06c5`) also hit scopes added on Dec 8–9 that reject instead of retrying (CAP CFG validation, RTK-04 heap/jni). Only the two reclaim scopes now opt in. Not an install-transaction bug. Passes on EE11 at `afa352c7` (2026-12-10, diagnostic `8bb7d5b9…`, run/prepare-cold/verify-cold `fail=0`, cleanup trap restored normal `ab1b8c13…`, ISD-only) and in both 22A9 physical-tier runs of 2026-12-10. |

## 3. Health of the existing suite

Campaign B found security unit tests that did not run. A follow-up check found more. All were repaired in `7475d16b` (test files only, no product change):

| Test | Was broken by | Symptom | Now |
|---|---|---|---|
| `stack-frame-guards`, `short-apdu` (`apdu_context_test`) | RTK-03 fix `24527857` (stub signature) and B9 `b25e7ded` (`nullReferenceFromOwner` missing from stubs) | did not compile, then did not link | pass (stack-frame-guards 15/15) |
| `rmi-registry`, `jcarray`, `transient-allocation-failures` | `24527857` (shared `filesystem_stub.cpp`) | did not compile | pass |
| `rmi-registry` | H07 `c1e4679c` (`swap` now refuses split ints; two cases relied on it) | uncaught exception at start | cases now assert the refusal and build the malformed stack with an untyped `pop()` |
| `persistent-transaction` under ASan | test shim lacked nothrow `new` | `alloc-dealloc-mismatch` | passes normally and under ASan/UBSan |
| `cap-classref-bound` | test-layout migration `54174a48` (RMI fixture moved under `build/tests/fixtures/`) | read a stale 2026-11-06 CAP at the old path; failed on any clean checkout | path fixed, `96f1b865`; found by the physical-tier run from a clean worktree |
| `rp2350-fs-overlay` | RTK-04 `9701727d` (non-PC `heap.cpp` now calls `choupi_recoverable_allocation_enter/exit`) | did not link | no-op stubs in the test, `f59a3cbd`; found by the new runner on its first run |

Validated on a clean export of HEAD `719dc12b`. The worktree held another session's unfinished `choupi/src/heap.cpp` edit, which does not compile.

**Lesson:** four security fixes in three days broke six unit binaries, and none of their commits noticed, because nothing ran the unit tests together. `tools/test-security-unit` (`f59a3cbd`, item 11) now does: `TEST:SUMMARY pass=44 fail=0` in the repo. It is not run automatically, so a fix still breaks tests unnoticed unless its author runs it.

Still open:

- The archived host emulators used for pre-fix comparisons **assert on DELETE** (`src/syscall/fs.rs:825`). Pre-fix vs fixed comparisons therefore cannot cover deletion or reuse on the host. Campaign B had to fall back to hardware (item 10).

## 4. Improvements needed, most important first

1. ~~**Fix the broken security unit tests.**~~ **Done** in `7475d16b` (§3). Five unit binaries run again. `tools/test-security-unit` now runs them all; until a hook or CI runs it (item 11), a fix can still break them unnoticed.
2. **Close the reproducibility gaps in the committed harnesses.** All three campaigns' sources are now in `tests/redteam/` (`3dbfe6b8`, `0ac53c5f`), but some still depend on state that only exists in `build/` or was never scripted:
   - `review-20261207b-native-sio/build-controls`: `prepare-controls.py` patches `InvokeSpecialApplet.java` and a Campaign A H05 JCA in place under `build/`, and no script records where that JCA came from. Make the patch produce a new file from committed inputs.
   - No build script was kept for `native_parse_driver.cpp` and `trace-throws.cpp` (capdiff), `AllocationProbe.java` (RTK-04), `RawDeleteProbe.java` (RTK-07 physical) or `Rtk01PhysicalSender.java`.
   - `review-20261207-bytecode/build-current-host` needs a source snapshot in `build/` that nothing recreates.
   - The lifetime and RTK-01 harnesses run against the pre-fix comparison emulators (`build/review-redteam-global01/pc-max`, `build/review-20261207-semantics/pc-*`). These can be rebuilt from `git archive`, but only by running the campaign build scripts first.

   Until these are fixed, a clean `build/` loses those reproductions even though the sources are committed.
3. **Every fix test must fail on the vulnerable build.** RTK-05's first fix shipped a test that passed while the bug remained. The Campaign A/B semantics oracle shows the right pattern:
   - run the same CAPs on the pre-fix, partly fixed and fixed builds;
   - require a successful setup and a commit control with non-zero values, so that an all-zero result cannot pass because setup failed;
   - keep the pre-fix result as the expected failure.

   Make this the template.
4. **Wire the harnesses into suites.** `tests/redteam/` has entry scripts but no `tools/test-rtk-*` wrappers. Wrap them, and put the fixed oracles (A1, B9, H07, cycle) into their normal suites.
5. **Update the red-regression runner.** `tools/test-review-regressions` still lists only the 11-27 findings, and two checks already pass (`cap-package-method-ref`, `stack-frame-guards`; the latter runs again since `7475d16b`, so its XPASS is real). Add these as expected-fail checks:
   - RTK-03, RTK-04 and RTK-06;
   - the RTK-07 legacy-cycle upgrade;
   - N5 on ARM and reverse H05;
   - nested SIO `ISOException`;
   - OwnerPIN rollback.
6. **Add a physical acceptance tier, and treat host/ARM disagreement as a test failure.** Campaign B ran the fixed oracles on the board by hand: A1, B9, H07 and the cycle fix passed, and N5 failed although it passed on the host. So a host pass is not enough. Script the physical oracle runs (load, oracle, cleanup, health), run them on every fix, and compare host and ARM responses byte for byte.
7. **Promote the Campaign B matrices to standing suites.** The 21-case CAP structural matrix, the 12-case Descriptor differential and the 22-case GP/APDU state machine are ready-made regression suites. Their sources and recorded results are committed (`tests/redteam/review-20261207b-capdiff`, `-gpstate`); add `tools/test-*` wrappers that compare against the recorded results.
8. **Add upgrade and legacy-state tests.** The RTK-07 upgrade case and H04 both need archived old-firmware state as fixtures. Start with `build/review-20261207-cycles/registries/upgrade.bin`. Test that fixed firmware either repairs that state or deletes it cleanly; this starts as expected-fail.
9. **Get a real power-cut rig.** Physical flash-tear testing (validation plan step 11) is blocked on hardware, not software: a controllable USB-power relay or external power switch. Until then, record "power tear: not assessed" rather than counting watchdog or test-hook results as tear evidence. Script the watchdog windows already tested, and add the missing ones: PIN retry/validated state, and a reset inside DELETE or GC.
10. **Make the host comparison builds usable for lifecycle tests.** Fix or bypass the `fs.rs:825` DELETE assertion in archived emulators, or document which commits can't be used, so the pre/post-fix pattern covers deletion and reuse.
11. **Single entry point and CI: host-unit, VPCD and physical tiers done, the rest open.** `tools/test-security-unit` (`f59a3cbd`; `--tier unit|vpcd|all|physical`, default `unit`) builds and runs 43 security unit runners plus `tests/unit/security_requirements_test.py`, prints `TEST:PASS`/`TEST:FAIL` and `TEST:SUMMARY`, and exits 1 on any failure. It runs `tools/build-pc --profile max_crypto` first when generated headers are missing. It fails when a `tools/test-*` runner that uses `tests/unit` is in neither its security list nor its tooling list (5 tooling runners excluded), so a new test cannot be skipped silently.

    The VPCD tier (`2f3a71b8`) runs 36 security `*-vpcd` runners (35 at `2f3a71b8`; `install-exception-status-vpcd` added in `14c7765d`) and lists 14 functional ones as excluded: crypto KATs, JCAlgTest, `division`, `load-only-static`, `vpcd-multipackage` and the shared `pc-vpcd-applet` harness. The split is a judgment call; review it. An unclassified `*-vpcd` runner fails the run. The 14 runners that use PC/SC (they call `require_host_usb_access`) print `TEST:SKIP` unless `PICO_JCVM_HOST_USB_ACCESS=1` is set and no campaign is live, because pcscd is shared with physical tokens (AGENTS.md). The summary reports `tier=` and `skip=`. First run on 2026-12-09: 18 pass, 3 fail, 14 skip, in about 25 minutes. The three failures were a compile error from another session's in-progress `flashmemory.cpp` edit (committed later as `2d528f4f`), and all three pass on the current tree. Still open:
    The physical tier (`56fb244a`, fixed in `96f1b865`) takes `--reader '<exact reader name>'`, reads the chip ID from it, and runs 12 security `*-physical` runners on one token. It is never part of `--tier all`. It refuses (exit 2) without host access, during a live campaign, or without a chip ID. It does not flash: the token must already run the firmware under test. `rollback-failure` runs last because it reflashes a diagnostic image and then the normal one. Two security runners are in a manual list (below), and seven capacity, wear, CCID and paging runners are excluded. First run, 2026-12-09, on EE11 with a normal image built from a clean worktree of HEAD `56fb244a` (sha256 `5b52872f…`): 11 pass (CAP validation, dead branch, key confusion, SIO, static offset, SCP03 failure, same-CAP isolation, JCSystem transaction, RTK-06, RTK-04 allocation pressure); `rollback-failure` failed (§2). The token was restored to the normal image and ISD-only. The same run caught a runner bug (the physical tier also ran the unit tier) and the stale `cap-classref-bound` input (§3), both fixed in `96f1b865`. Second full run, 2026-12-10, on 22A9 with normal UF2 `2a962b32…` (firmware source `14c7765d`): 12/12 pass, including `rollback-failure` with its cleanup trap (`4185c8c4`); the token ended on the normal image `ab1b8c13…` (CPLC `afa352c7`), ISD-only. Log: `artifacts/logs/physical-tier-22A9-20261210.log`. Third full run, 2026-12-10 13:27-13:34, on 22A9 with normal UF2 `ab1b8c13…` (same firmware source): 12/12 pass. The run was listed in the handoff's Active PC/SC runs section throughout, and the runner proceeded through `PICO_JCVM_PCSC_OWN_RUN` (`fd3fdb7a`). The token ended on normal `844d12bf…` (CPLC `90dcd0ce`), 18/18 runtime, ISD-only. Log: `artifacts/logs/physical-tier-22A9-listed-20261210.log`.

    - **Automation.** Run it before commits (hook or AGENTS.md rule) or in CI. Today it runs only by hand.
    - **PC/SC part of the VPCD tier: run once.** With host access on 2026-12-10 (after `e1ac285f`) the full tier passed 36/36 with no skips, including the 14 PC/SC runners (RTK-03, B12/RTK-04 scratch allocation, SIO, self-test). Log: `artifacts/logs/pcsc-preflight-vpcd-tier-2-20261210.log`. A second host-access run on 2026-12-10 at `a8de1973` (about 16 minutes, ending 14:16) passed 35/36 with no skips; `array-component-package-vpcd`, the first runner, failed in 1 s because `build/choupi-pc/choupi` was missing at start, and passed on re-run. It still runs only by hand.
    - **Clean tree for the VPCD tier.** Each runner rebuilds `build/choupi-pc` from the worktree with its own flags. A concurrent session's unfinished edit therefore breaks the run, and the rebuild can change the emulator under that session. Run the tier from a clean export or a separate worktree. A missing `build/choupi-pc` emulator failed the first runner on 2026-12-10; since `a908c191` the tier runs `tools/build-pc` first when it is missing (checked against a fake build tree, not yet in a real run).
    - **Failure lines.** Some VPCD runners write their errors to `artifacts/logs/`, so the runner's `TEST:FAIL` line has no error text for them.
    - **`rollback-failure-physical`** (§2, reset and power loss row): the `6A80` is fixed (`d11b5047`), and the script now has a cleanup trap (`4185c8c4`) that removes the probe and reflashes the normal image on any exit. Passes on EE11 at `afa352c7`; the trap's cleanup ran on a token after a pass, while its failure path is tested only with stubs.
    - **Physical manual runners.** `scp03-rate-limit-physical` needs a token you will wipe; `rmi-arrays-physical` needs a token with the JCAlgTest applet installed. Neither has a scripted setup.
    - **Sanitizers.** It runs each runner as written, so only the roughly 7 that already build with ASan/UBSan get them.
    - **`util-compare` false pass.** Its "stays ROM Java" checks only grep for absence, so they pass when `build/choupi-pc/jni.hpp` is missing. The runner builds that header first; the test itself should fail on a missing input.
12. **There is no resource-exhaustion test category.** RTK-04 and RTK-06 still have no fix and no test. Extend the fault-injection hook (`tools/test-frame-alloc-injection-vpcd`) to array, transient and `Util`/ArrayLogic scratch allocations, and to the CFG validator. The pass condition is a controlled status word, not a reset.
13. **Firewall tests should compare victim state before and after.** The RTK-01 oracles do this well: 48 victims with exactly one changed, and then a persistent authorization flag checked after restart. Use them as the template for the SIO and firewall suites, which mostly check status words.
14. **Fuzzing (validation plan step 7) is half done.** There are no libFuzzer harnesses, and none for CCID, SCP03, the linker or the interpreter. Campaign B notes that no generic bytecode fuzzing was run. Nothing runs nightly, and crashes are not automatically saved as regression tests.
15. **Variant analysis is missing.** Targets:
    - every place that resolves a CP entry in the caller's package (RTK-03);
    - every allocation path outside the recovery scope (RTK-04/06);
    - every root the abort sweep could miss: cached-JCRE exceptions, nested second-server objects and indirect graphs are still unproven after B9;
    - every place that turns a nested result back into an exception (nested SIO `ISOException`);
    - every native state that must stay outside transactions (OwnerPIN).
16. **The hidden adversarial test set (validation plan step 17) doesn't exist.** RTK-05 already showed a fix test that passed while the bug remained.

The quickest wins are items 11 (automate the host-unit runner), 4 and 7. The tests and inputs already exist, and the work is wiring.

## 5. Open security work this plan does not close

- **No fix:** RTK-03, RTK-04, RTK-06. (Nested SIO `ISOException` substitution and OwnerPIN validated-state rollback are fixed; see §2.)
- **Fixed but failing on ARM:** N5. The host passes and the board doesn't; the cause is unknown.
- **No repair for old-firmware state:** a cycle loaded under the old firmware stays undeletable (RTK-07).
- **Bounded, not declared safe:** the H02 wrong-receiver native sink (same-package only so far); reverse H05 with a global reference; cached-JCRE exceptions, nested second-server lifetime and indirect graphs after B9.
- **Not assessed:**
  - physical flash tear (no rig);
  - the RTK-01 authorization escalation on an exact `267569a4` ARM build;
  - the nested-SIO fix on hardware (no physical nested runner) and empty-card acceptance of the OwnerPIN fix.

## 6. Risk

A fix can still break the unit or VPCD tests unnoticed (§3): `tools/test-security-unit` catches it only when someone runs it. Without host access it skips 14 security VPCD runners, including the RTK-03 and B12 regressions, and exits 3 when nothing ran; only the two 2026-12-10 host-access runs (36/36, and 35/36 plus a passing re-run) show they pass. `rollback-failure-physical` passes on hardware at `afa352c7` (EE11) and in the two 22A9 tier runs (latest 2026-12-10 13:27, firmware source `14c7765d`); later firmware changes need a re-run. The red-team harnesses are committed but not wired, so nothing reruns them; a fix can regress silently. The pre-fix emulators, patched native-SIO inputs and generated CAPs are still only in `build/` (item 2), so a clean rebuild loses part of the ability to reproduce the vulnerable behaviour.
