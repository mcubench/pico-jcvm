# Kimi commit review

Scope is the rolling 72 hours ending 2026-12-12 20:10 CET, using the root working-tree `progress.md` and Git committer times. Only exact case-insensitive `Model: kimi` records qualify. This review uses each candidate's first-parent diff and archived evidence. References in findings use the reviewed commit's line numbers.

## Checklist

- [x] `024095bf` — `20261212-1647-rv40-crypto-reset`
- [x] `17d3585c` — `20261212-1715-rv08-cipher-lifetime`
- [x] `38541610` — `20261212-1915-rv07-deep-chain` reservation
- [x] `61410b45` — `20261212-1915-rv07-deep-chain` implementation and evidence
- [x] `b2e4bac0` — `20261212-1918-native-basic-service-response-finish`

## Original and recovered mappings

- `20261212-1433-rv03-zero-depth` and `20261212-1606-rv03-boundary-acceptance` describe isolated uncommitted changes at `5e7577ea`. The current dirty stack/test files match the described paths. No matching Step-Id or independently attributable commit has been located. The shared base and a separate GPT-6 RV-03 commit did not establish attribution. The exact combined source and tests from the isolated validation tree were later published under `20261212-2043-kimi-rv03-source` (stable patch ID `de7221fb8e66`).

The four December 8/9 Kimi records map to `293c086a`, `c1aaf3b8`, `c3856855`, and `eb9b946e`. Their committer times precede the cutoff.

## Individual reviews

### 024095bf5b18e422052ca718f7482e63dca76f72 — persistent crypto initialization

Parent `a9cd86ef`. Exact Step-Id, Kimi co-author, matching progress insertion and crypto/test paths. The commit was found through reflog/worktree history.

- **Withdrawn on recheck — Zero IV after reset is required.** The pinned SDK documentation for `Cipher` and `Signature` specifies a zero IV after tear or card reset for AES and DES CBC. The reset fixture actually initializes a nonzero IV at `tests/fixtures/local/symm_crypto_applet/SymmCryptoProbe.java:351–390` and expects a zero-IV known answer after logical and cold reset at `tests/integration/test_symm_crypto_vpcd.py:517–543,580–602`. Keep the existing reset behavior. [Oracle Cipher API](https://docs.oracle.com/cd/E59935_01/api/javacardx/crypto/Cipher.html) [Oracle Signature API](https://docs.oracle.com/cd/E59935_01/api/javacard/security/Signature.html)
- **Medium — Feature-disabled compilation regression (INV-23).** `choupi/src/native_signature.cpp:970–971` declares `algorithm` unconditionally in the newly added restore function. Its uses at lines 973 and 985 are compiled out when both RSA and ECDSA support are disabled. The later BasicService progress entry reports the baseline unused-variable warning as an error. Place the declaration under the same feature condition as its uses and exercise baseline as well as max_crypto.

Evidence: the two normal CYCLE records agree on `7774eb2c…e064` and the physical probe records 27 passes, zero failures, and cleanup. The intervening diagnostic cycle has its own `69680a77…5d4d` digest. The code review confirms nonzero initial parameters and the prescribed reset result. These are archived observations. The wider suite counts and profiling aggregate were not independently reproduced for this commit.

### 17d3585c734baf8807acd8e3976fad074a067a7d — Cipher workspace lifetime

Parent `dbfad102`. Exact Step-Id and matching progress insertion and workspace/test changes.

- **High — Garbage collection rejects live Cipher array roots (INV-15, INV-16).** `choupi/src/native_cipher.cpp:152–157,185–194` and the RSA workspace allocator now store arrays in native-session reference slots. `choupi/src/jc_types/jc_instance.cpp:318–327` tags each such slot as `FIELD_TYPE_OBJECT`. The unchanged heap scanner at `choupi/src/heap.cpp:1729–1738` explicitly throws on an array in those slots. The scan records an edge-load failure at lines 2132–2148. Collection cannot fully traverse a reachable initialized Cipher, even when its current workspace also has a persistent identity. Teach native-session tracing to validate and visit array handles as array roots. Add collection under pressure with a rooted Cipher whose live workspace differs from its rolled-back persistent field, and verify reclamation and subsequent Cipher output.

Evidence: both physical logs report 45/45 and cleanup, with cycles on the stated normal UF2. The workspace log reports 13/13 and five sentinel passes. Running the committed inventory script on the archived 17:39:05 flash image reproduced 18 identities with zero persisted payload bytes. Those checks do not exercise collection of a live divergent session workspace. The broader suite counts and profiling aggregate were not independently reproduced.

### 38541610182bf199b0f046f9347ac30e2e52d2e2 — reserve hierarchy validation

Parent `a6b2ebab`. Same exact Step-Id as the later fixture commit, with an earlier timestamp and a distinct reservation-only change for RV-07.

- **Medium — RV-03 closure is mixed into the RV-07 reservation.** `TODO.md:707` marks RV-03 resolved based on the 32-case and hardware results and cites the separate boundary Step-Id. This diff changes only TODO. The described source/test work is still visible as dirty changes and neither RV-03 progress entry maps to a source commit. The validation applies to the isolated image, but the reviewed tree cannot reproduce it from this closure record. Link the exact source/test revision before recording repository-level closure.

Evidence: `TODO.md:711` reserves RV-07; this commit adds no hierarchy harness and makes no RV-07 pass claim. The shared Step-Id connects it to the later implementation, and the RV-03 citation is a documentation reference only.

### 61410b45295f902b1f43493f62948ef101e2bbf5 — deep superclass fixture

Parent `38541610`. Exact Step-Id, matching fixture/test paths, and matching progress insertion.

- **Withdrawn on recheck — Final registry query already gates cleanup.** The original commit checks the last `--list` status at `tools/test-deep-hierarchy-physical:48–54` with `|| cleanup_status=1`. Its status is preserved through the AID checks and reported as a cleanup failure.
- **Low — Physical probe omits the unsupported-instruction case claimed in progress (INV-22 coverage).** `tests/hardware/DeepHierarchyPhysicalProbe.java:56–68` performs valid SELECTs and valid sums only. `tools/test-deep-hierarchy-vpcd:21–24` includes the unsupported-INS check. Add the same check and a following known-answer response on ARM, or scope that claim to VPCD.

Evidence: the physical log confirms the exact reader, image hash, 12/12, cleanup message and eight timings of 20.858–21.231 ms with median 20.978 ms. The diagnostic 64-level trace contains the reported stack overflow. The committed generator produces the 16-level sum `0x1088`. The available VPCD log shows both pass sections and restored registry; it does not contain the claimed 8/8 host verdict.

### b2e4bac0e1e9f1d4c4bd811426b67cc43be23298 — native BasicService response accessors

Parent `61410b45`. Exact Step-Id, matching progress insertion and dispatch, ROM-generation and fixture changes. The test image lists isolated base `38541610`; the intervening parent commit changes only the hierarchy harness and records.

- **Low — Empty-card wrapper has no passing verdict (INV-10, INV-27 evidence gap).** The new APDUs pass, but the inherited wrapper at `tools/test-rmi-arrays-physical:39–49,73–79` requires JCAlgTest to be present and reports `VERIFY_FAILED` after removing the RMI test package from an initially empty registry. Preserve the observed initial registry across a test run so the same wrapper can verify empty-card cleanup. Treat the archived Java probe verdict as focused functional evidence.
- No new native-accessor correctness regression was identified. The setter preserves the SDK implementation's bounds, null handling and byte storage. The getters preserve the unsigned conversion and outgoing-state check. Clearing bytecode exception handlers when replacing their protected ranges is consistent with the new native stub. The fixture checks exceptional reasons and a successful response through the actual dispatch path.

Evidence: archived support 19/19, native index 9/9, 102 fixture pins, VPCD 44/44 and 3/3, and normal ARM cycle/no-debug all agree with the progress record. The physical response and its cleanup limitation are both present in the logs. The stock VPCD wrapper's preliminary baseline build fails with `native_signature.cpp:970: unused variable 'algorithm'`, confirmed in its build log and attributed above to the earlier commit.

## Coverage and priorities

- Six eligible root-log entries. Four mapped to five commits, all reviewed in ascending committer time. The hierarchy Step-Id maps to both a reservation and its implementation.
- Two RV-03 entries remain without attributable source commits. The archived RV-03 cycle and exact-boundary results identify a tested image independently of the missing Git mapping. The `38541610` TODO edit cross-references that work.
- One high finding, two medium findings and two low findings after the IV reset and hierarchy cleanup findings were withdrawn on recheck.
- Scope is the root `progress.md` supplied by the workspace. Separate progress versions in detached worktrees contain branch-specific records, including REV6-A1, outside this selection. No other model's commits were reviewed.
- Verification was static and archival except for the offline Cipher inventory replay. No builds, USB/PCSC sessions, or source changes were made. Exact per-commit hardware reproduction and the unconfirmed bulk test and profiling totals remain outside the observed verification.

## Fix tracking

- [x] Baseline Signature build guard fixed in `af1a31c5`, pushed to `origin/kimi-review-fixes`.
- [x] Cipher GC traverses native-session array roots. Regression and validation are recorded under `20261212-2036-kimi-cipher-gc`.
- [x] CBC reset IV finding withdrawn after checking Java Card semantics.
- [x] Hierarchy cleanup-timeout finding withdrawn after rechecking the original shell guard.
- [x] RV-03 closure links the reproduced source revision under `20261212-2043-kimi-rv03-source`.
- [x] Deep-hierarchy physical recovery checks the unsupported instruction and the next valid command under `20261212-2046-kimi-hierarchy-recovery`.
- [x] BasicService RMI wrapper preserves the observed starting registry. Both ISD-only and populated physical controls passed under `20261212-2048-kimi-rmi-registry`.
