# Red-team harnesses

Sources of the red-team campaigns in `docs/review_rt_kimi_20261206_2.md`,
`docs/review_rt_kimi_20261207.md` (Campaign A) and
`docs/review_rt_kimi_20261207_2.md` (Campaign B), moved out of the git-ignored `build/`.
Each directory keeps its campaign name, so the logs under `artifacts/logs/`
still match.

Only sources are kept here: scripts, Java fixtures and small recorded
evidence (CAP hashes, CP proofs, the cycle manifest). The scripts still write
CAPs, emulator builds and memory images to `build/<same name>/`. Running a
generator overwrites the outputs a review cited there.

These are campaign harnesses, not wired suites. They still need
`tools/test-rtk-*` wrappers and expected-fail entries in
`tools/test-review-regressions` (`docs/security_testing_plan_opus_20261207.md`
items 1–3).

| Directory | Finding | Entry points |
|---|---|---|
| `review-redteam-global01` | RTK-01 global `Object[]` (12-06) | `build-fixture.sh`, `vpcd_test.py` |
| `review-redteam-rtk01` | RTK-01 physical read (EE11) | `run-rtk01-physical.sh`; compile `Rtk01PhysicalSender.java` into `build/review-redteam-rtk01/classes` first |
| `review-20261207-rtk01` | RTK-01 distinct-victim write, A1 post-fix control | `build-fixture.sh`, `build-postfix-78373966`, `run_vpcd.py` (`RTK01_EMULATOR`, `RTK01_ROM_MASK`, `RTK01_MEMORY`) |
| `review-redteam-semantics` | RTK-02/05 (12-06) | `build-prechange-pc`, `build-fixture`, `run-oracles.py` |
| `review-20261207-semantics` | RTK-02/05 three-build oracle (pre-fix / `267569a4` / B9) | `build-host <commit> <name>`, `build-fixture`, `run-oracles.py` |
| `review-redteam-rtk03` | RTK-03 type confusion | `build-fixture.sh`, `inspect_cap.py` (CP proof), `run_vpcd.py` |
| `review-20261207-rtk03-integrity` | RTK-03 owner-state extension (setup blocked) | `build-fixture.sh`, `run_vpcd.py` |
| `review-redteam-allocation` | RTK-04 allocation probe | `src/allocprobe/AllocationProbe.java` only; no build script was kept (12-06 report §7 has the CAP hash and the `ApduTimer` run command) |
| `rtk-06` | RTK-06 8,192-method CAP | `generate.py`, `vpcd_test.py` |
| `rtk-07` | RTK-07 cycle exhaustion | `generate.py`, `vpcd_test.py` |
| `review-redteam-rtk07-physical` | RTK-07 physical DELETE | `RawDeleteProbe.java` only |
| `review-20261207-cycles` | RTK-07 lengths 3/4, external dependent, upgrade | `generate.py`, `run_case.py` |
| `review-20261207-bytecode` | H02, H05, H07, switch, malformed matrix | `build-current-host`, `build-{h02,h05,h07,switch}-fixture`, `mutate-*.py`, `run-h05.py`, `run-malformed.py` |
| `review-20261207-recovery` | B3 physical reset recovery probe | `build-fixture.sh` |
| `review-20261207b-rtk01` | Campaign B: RTK-01 persistent authorization victim, vulnerable vs A1 host | `build-fixture.sh`, `run_vpcd.py` |
| `review-20261207b-rtk03` | Campaign B: RTK-03 retained-array escalation (`original`, `original-type`, `v1`–`v3`) | `<variant>/build-fixture.sh`, `run_<variant>.py`, `inspect_v*_cap.py` (CP proof), `decode_v3_log.py` |
| `review-20261207b-lifecycle` | Campaign B4: reference lifetime across abort, deletion, reset, reuse | `build-{small,derived,global}-fixture.sh`, `run-original.py`, `run-samecap.py`; uses the `review-20261207-semantics` emulators |
| `review-20261207b-capdiff` | Campaign B6: Descriptor differential and 21-case CAP structural matrix | `build-host`, `build-fixtures`, `mutate-components.py`, `run-vpcd.py`, `run-native.py`; `manifest.json` and `results-*.json` are the recorded results. No build script was kept for `native_parse_driver.cpp` or `trace-throws.cpp`/`.gdb` |
| `review-20261207b-gpstate` | Campaign B7: 22-case GP/APDU state machine | `gp_state_matrix.py` |
| `review-20261207b-native-sio` | Campaign B8: nested SIO `ISOException`, OwnerPIN abort, H02 native sink, reverse H05 | `build-current-sanitized`, `build-{nested,native}-fixture`, `build-h05-global`, `run-{nested,native,h02,h05}.py` |

Inputs the scripts expect to exist already:

- `tools/build-pc` output in `build/choupi-pc`;
- `build/tests/jcalgtest/algtest-v184-load-code.bin`;
- the fixtures built by the existing `tools/build-*-fixture` scripts (`interface-only-library`, `lookup-aid-fixture`, `load-only-static-fixture`, `same-cap-sibling-fixture`, `sio-cross-aid-fixture`, `unrelated-client-fixture`);
- the JC305 kit (`tools/fixture-path toolchain.jc305`) and Java 8 in `.local-toolchain/java8` or `JAVA8_HOME`.

`build-host`, `build-prechange-pc` and `build-postfix-*` build an emulator from a `git archive` of the named commit. `build-current-host`, `review-20261207b-capdiff/build-host` and `review-20261207b-native-sio/build-current-sanitized` recreate their source trees from the commit each prints, through `tests/redteam/extract-source`.

Campaign B notes:

- `review-20261207b-native-sio/build-controls` runs `prepare-controls.py`. That script patches `InvokeSpecialApplet.java` and the Campaign A H05 `service.jca` in place under `build/review-20261207b-native-sio/`. The committed `InvokeSpecialApplet.java` is the already-patched copy. Do not point the patch script at it: a second run inserts the code twice.
- `review-20261207b-rtk03/original` and `original-type` are copies of `review-20261207-rtk03-integrity` and `review-redteam-rtk03`, and they write into those campaigns' `build/` directories.
