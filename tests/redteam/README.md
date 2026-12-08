# Red-team harnesses

Sources of the red-team campaigns in `docs/review_rt_kimi_20261206_2.md` and
`docs/review_rt_kimi_20261207.md`, moved out of the git-ignored `build/`.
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

Inputs the scripts expect to exist already:

- `tools/build-pc` output in `build/choupi-pc`;
- `build/tests/jcalgtest/algtest-v184-load-code.bin`;
- the fixtures built by the existing `tools/build-*-fixture` scripts (`interface-only-library`, `lookup-aid-fixture`, `load-only-static-fixture`, `same-cap-sibling-fixture`, `sio-cross-aid-fixture`, `unrelated-client-fixture`);
- the JC305 kit (`tools/fixture-path toolchain.jc305`) and Java 8 in `.local-toolchain/java8` or `JAVA8_HOME`.

`build-host`, `build-prechange-pc` and `build-postfix-*` build an emulator from a `git archive` of the named commit. `build-current-host` expects `build/review-20261207-bytecode/source-current` to exist already.
