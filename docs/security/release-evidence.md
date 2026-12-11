# Release evidence checklist (SP-RELEASE-EVIDENCE)

Requirements v3 §25 against the live ledger (`security/requirements.yaml`,
[DASHBOARD](../../security/DASHBOARD.md)) as of `20261211-1424-release-evidence-refresh`.
This is the gate view; the dashboard is only a status rollup. No current release
candidate has been designated. The latest CAPIN-01 runtime check used
development UF2 `ce91a000…3a04` and preserved storage. The historical staged
empty-card image `b0fb125b…4dfa` contains a marker rejected by the current
normal-image checker. An exact-image release claim needs AC-02 (REV6-B5). Every row below is **open** until
that image is named and its evidence is rerun on it.

Fundamental invariants: 0 pass, 16 partial, 4 fail (SEC_INV_001, 002, 023,
024), 4 not assessed (008, 013, 014, 017).

## §25.2 checklist

| # | Entry | Evidence now | Gap |
| --- | --- | --- | --- |
| 1 | Critical requirements have implementation evidence | Ledger: 0 of 24 fundamental invariants pass | Fundamental invariants above |
| 2 | Critical acceptance test families pass | Security unit, VPCD and physical tiers (`tools/test-security-unit`) on development images | Rerun on the release image |
| 3 | No unresolved critical/high vulnerabilities | Aggregate review items tracked in security-plans.md | Open review items; independent judgment |
| 4 | No unauthorized cross-context read/write | SIO, firewall and RTK03 regressions pass | SEC_INV_001/002 fail in the ledger |
| 5 | Malformed CAP cannot cause unauthorized execution | [admission-map.md](admission-map.md); malformed-CAP mutation runners (VPCD and physical) | Option B acceptance is a user decision; Tier T absent |
| 6 | No unresolved native memory-safety defects | Sanitizer inventory (SP-SANITIZER-COVERAGE); `tools/test-jni-deselect-guards` | Bounded host parser job passes. Full interpreter and native coverage and ARM static analysis remain open |
| 7 | Transaction and power-interruption invariants | [nvm-recovery-model.md](nvm-recovery-model.md): record-class cut models and one interrupted snapshot repair | Paired journal cuts and physical tears remain open (SP-PHYSICAL-TEAR, DR-09-INSTALL: rig) |
| 8 | Reference lifetime and allocation integrity | Typed stack/locals, transaction-abort nulling tests, RESOURCE-01/02 | SEC_INV_008 not assessed |
| 9 | Transient clearing | Clear-on-reset/deselect API tests; `test-jni-deselect-guards` | SEC_INV_024 fail (event table) |
| 10 | Defense-in-depth independently supported | [containment.md](containment.md): all controls share one privileged context | HW-04 fail; SEC_INV_014 not assessed |
| 11 | Production builds retain mechanisms | `tools/build` records normal mode; diagnostics contract | Check effective flags of the exact release UF2 |
| 12 | Crypto and physical objectives evaluated | [crypto-vectors.md](crypto-vectors.md) | Fixed-key RSA performance data exists. Statistical leakage and timing assessment remain open |
| 13 | Historical regressions pass | `tools/test-review-regressions` red list empty | Independent held-out set (SP-REVIEWER-REGRESSIONS) |
| 14 | Pre-auth parsers fuzzed for the agreed duration | `tools/test-parser-sanitizers` covers bounded CCID framing/routing, APDU and CAP cases | Release-scale campaign and USB-stack coverage remain open |
| 15 | §8.6 events verified | — | SEC_INV_024 fail |
| 16 | §25.1 met and every *(POL)* value set | See below | Policy values unset |
| 17 | Combined-attack level declared, AT-52 | — | `SECURITY-POLICY-DECISIONS-20261210` item 3 |
| 18 | Mechanism inventory with independence | containment.md, admission-map.md | No full §22.4 inventory |
| 19 | SPEC clauses sourced (no TBC) | — | Not audited |
| 20 | No unauthenticated vendor/debug command in production | Normal builds omit debug/trace; GP commands need SCP03 | Exact-image command scan |
| 21 | No default or test keys in production | SPEC INV-12 requires the factory provisioning credential on the initial empty card | SP-GP-PROVISION must verify its replacement and audit other test credentials on the exact image |
| 22 | Crypto library passes negative vectors and leakage | Pinned Wycheproof negatives and PQC ACVP subset | Required coverage and leakage evidence on the release candidate |
| 23 | Residual risks documented and approved | E2 (2026-11-28), E3 (2026-11-30), G12 recorded | E4 and DES pending (`SECURITY-POLICY-DECISIONS-20261210`) |
| 24 | Independent security review | Reviewer passes on parts (ledger owners) | Full independent review of the release image |

## §25.1 measurements

| Criterion | Now | Needed |
| --- | --- | --- |
| Parser line/branch coverage | Not measured; no coverage build | gcov/llvm-cov build of the host parser units |
| Security-check positive/negative coverage | Per-requirement tests, no check inventory | Mechanism inventory to count against |
| Interpreter opcode × failure matrix | Partial (BCV and stack-frame units) | Matrix |
| Mutation testing of checks | None (CAP mutation is input mutation) | Mutation tool over check sites |
| Fuzzing budget (500 / 200 CPU-hours) | Unit-scale runs only | Offline fuzz job (needs a CI or host decision) |
| Fuzzing findings open | 0 known | — |
| Emulated tears, incl. second cut in recovery | Single-cut models and one interrupted snapshot repair | Paired journal and applet-level cuts |
| Physical tears ≥ 10,000 per class | None | Rig |
| Fault model CMB-2 | `tools/test-rsa-crt-fault` only | Fault-simulation tool; SEC_INV_023 fail |
| Leakage (\|t\| < 4.5) | None | Trace setup; trace count is *(POL)* |
| Remote timing | Scoped fixed-key RSA CRT timing on ARM (`20261211-0832-rsa-crt-fixed-key-timing`) | Statistical timing campaign across supported inputs and keys |
| Crypto vectors 100 % | Scoped positive and negative vector runs | Map applicable vectors and exceptions to the exact release image |
| Static analysis | No tool runs | Choose and run one |
| *(POL)* persistent / transient quota | No quota (G12 user decision) | Approved residual-risk record for "none" |
| *(POL)* execution limits | Operand stack 256 words (`JCVM_STACK_SIZE`); native depth unbounded | User values |
| *(POL)* commit capacity, APDU time, NVM endurance | Measured per change (`CHOUPI:FS_APDU` sync/journal bytes), no declared bound | User values |

The *(POL)* values are filed as `RELEASE-POLICY-VALUES-20261210`.
