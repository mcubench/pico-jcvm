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

## One-day continuation — 2026-12-13

The current objective uses the 24-hour snapshot ending 2026-12-13 09:08 CET. The earlier 72-hour report is retained as historical review evidence. The root working-tree progress log contains 19 exact case-insensitive Kimi entries in this snapshot. Matching the Step-Ids against refs and reflogs gives 23 candidate commits for 17 entries, including reservations and one integration merge. The other two entries are the RV-03 isolated work described above. The later publication establishes combined patch provenance but does not identify a separate original commit for either step.

- [x] `024095bf` — 20261212-1647-rv40-crypto-reset (review above)
- [x] `683cb68b` — 20261212-1715-rv08-cipher-lifetime (reservation)
- [x] `17d3585c` — same step (implementation, review above)
- [x] `38541610` — 20261212-1915-rv07-deep-chain (reservation, review above)
- [x] `61410b45` — same step (implementation, review above)
- [x] `b2e4bac0` — 20261212-1918-native-basic-service-response-finish (review above)
- [x] `21e3911f` — 20261212-1955-ccid-abort (reservation)
- [x] `78c08957` — same step (harness and evidence)
- [x] `6e1b35ca` — 20261212-2034-rv47-abort-alias-reuse (reservation)
- [x] `1b355218` — same step (implementation)
- [x] `19761fcc` — 20261212-2132-rv47-main-merge (integration)
- [x] `54281b4f` — same step (evidence)
- [x] `1d18b829` — 20261213-0658-rv55-indirect-closure (reservation)
- [x] `88edef26` — same step (fixtures and evidence)
- [x] `3191ef67` — 20261213-0714-dr13-exception-header
- [x] `c41d1d5d` — 20261213-0736-dr13-wrapper-listings
- [x] `b16b5ec3` — 20261213-0745-dr13-image-identity
- [x] `14ddcf1b` — 20261213-0808-dr13-root-return-abort
- [x] `db38f84a` — 20261213-0829-capin03-package-state
- [x] `e92543f4` — 20261213-0833-ctx03-same-cap-acceptance
- [x] `81841389` — 20261213-0838-ctx03-record-placement
- [x] `aa409ef7` — 20261213-0900-ctx01-external-access
- [x] `6c543052` — 20261213-0905-rv14-install-budget-physical

### 683cb68b247d60d53c839e8c504b10a2417890ee — Cipher reservation

Parent `71b946cc`. Exact Step-Id, Kimi co-author and reservation inside the logged work interval. The sole diff adds ownership at `TODO.md:708`. The 36/0 historical count and pending coverage text are inherited byte for byte. No new runtime or test claim and no regression identified.

### 21e3911fa6889102f6090adda5719e5668c2b0a8 — CCID reservation

Parent `95e74d7f`. Exact Step-Id and Kimi trailer. `TODO.md:590` reserves the existing open hardware task. The line records work in progress, and the commit introduces no test verdict or runtime behavior.

### 78c089576b82c5ea33d511a79ecc0bc2290047e8 — CCID characterization harness

Exact Step-Id, Kimi trailer and progress insertion. **Medium — in-flight evidence can pass after command completion (INV-27).** At `tests/hardware/ccid_progress_physical.py:255–262,297–309,335–349`, the worker sleeps for a caller-provided delay, the main thread joins it even after the command finishes, and the final check combines an eventual STALL with an eventual passing APDU. There is no ordering assertion. Bound the worker delay, capture transfer and command completion times, and require overlap for the in-flight verdict. The control-only path also emits a bulk behavior label at lines 344–346 without observing that transport path. Attribute that label to source inspection or gate it on separate wire evidence.

The archived build and cycle confirm the quoted normal-image digest and runtime pass. The physical run log ends in `open_target`, before any test exchange, as the progress entry states. The archived exception alone does not distinguish failure to enumerate from inability to open a matching device. The host suite counts were not independently reproduced.

### 6e1b35cabaca3c7209912f69bbd95ff3c2594777 — RV-47 reservation

Parent `d8638629`. Exact Step-Id, Kimi trailer, and reservation within the logged interval. `TODO.md:780` assigns Claude while the commit trailer and progress record say Kimi. The co-author supports the possibility of shared work. Retain the Step-Id mapping and clarify the reservation's owner if assignment matters. No runtime or validation changes.

### 1b355218cfa1ba21eec45fef465e443746f786cc — RV-47 cross-context rollback

Parent `6e1b35ca`. Exact Step-Id, Kimi trailer, and matching progress and source changes. **High — abort invalidation omits the saved root return (INV-14, SEC_INV_005).** `choupi/src/stack.cpp:226–242` scans typed stack storage only. The same Stack has separately stored typed root results starting at line 244. The new native regression checks only a pushed reference. Extend invalidation to the saved result using the same owner check, and cover root returns including unrelated references. The later `14ddcf1b` implements this follow-up.

Archived logs confirm the new failing assertion before the change, zero failures afterward, the listed VPCD counts, the final normal-cycle digest and the two zero-byte diagnostic INS 23 records. The red log also contains a second failing assertion concerning snapshot allocation. The red run establishes that the new case failed, but it does not isolate a single failing case.

### 19761fccc2ca9017f089cda86cd3c3b91d44b4ef — RV-47 integration merge

First parent `1b355218`, second parent `69e96525`. Exact Step-Id and matching merge described in the next record. In the first-parent diff, the changes are the incoming review fixes and their evidence. Comparing the second-parent side confirms that the RV-47 stack, context and test changes survive, and the RV-47 progress block is present once. No merge-specific correctness finding. The stash history and exact conflict-resolution procedure are unverified.

### 54281b4f31d6fe0ba9b0f4116ae5f945d9b53ef3 — merged RV-47 evidence

Parent `19761fcc`. Exact Step-Id and matching record. Only handoff and progress change. The archived merged transaction summary is fail=0, VPCD is 8/8, the normal cycle quotes the claimed digest, and the physical runner records the matching reader, reinstall and cleanup passes. These observations cover the merged test paths. No new runtime or test regression identified.

### 1d18b829cb04f871fc04783d1a9d22382fbb316a — RV-55 reservation

Parent `54281b4f`. Exact Step-Id and Kimi trailer. `TODO.md:788` reserves indirect dependency, cycle rejection and recovery, preserving the existing acceptance criteria. No test claim or runtime change.

### 88edef26dbd39cc9a38f33e9674b162467c8c4ba — RV-55 dependency regression fixtures

Parent `53da406a`. Exact Step-Id and matching fixture paths and progress insertion. The fixture build compiles both packages against the matching exports and retains the original applet. The cases at `tests/integration/rmi_external_interface_vpcd_test.py:313–347` gate positive and negative outcomes and verify corrected installation in the cycle case. **Low — publication claim is stronger than the test oracle (INV-11).** The cycle case asserts rejection and subsequent successful install, with no intermediate package-registry assertion. The results show rejection and recovery. To establish that the rejected package was never published, add a registry assertion before loading the corrected package or narrow the progress claim.

The archive shows absent-C INSTALL refusal, present-C success, and cycle rejection and corrected recovery on physical 07E7 with cleanup. VPCD per-case logs corroborate the absent and successful installation outcomes. The aggregate converter, suite and fixture-pin counts were not independently reproduced.

### 3191ef6702e5cc8eab93d3d537ecf08e5e4dc833 — exception header probe

Parent `88edef26`. Exact Step-Id, matching allocator and progress edits. At `src/recoverable_allocation.cpp:72–85`, the modeled 128-byte ABI header now falls entirely within the final aligned 192-byte slot. Slot selection, freeing and capacity limits are unchanged. The sanitizer test models the ARM ABI and checks the neighboring canary and slot reuse. The archived red and green runs distinguish the two implementations, and the normal final cycle and diagnostic graph and serial logs corroborate the scoped claim. The diagnostic run exercises heap-exhaustion recovery. It does not independently measure the header's bounds on ARM. No new regression identified.

### c41d1d5d26dfd869ca7bfb1b223b67eed31c8163 — physical registry guards

Parent `3191ef67`. Exact Step-Id and matching wrapper, Java probe and progress changes. The wrappers check the GPPro command status before arming cleanup and fail on an unsuccessful final listing. **Low — regex errors still count as absence in the shared helpers (INV-27).** At `tools/common.sh:94–105`, a grep error is treated like a no-match result. This affects both the cleanup arming guard and the final verdict. Current callers use valid expressions. Require grep status 1 explicitly and cover invalid expressions in the mocked tests. The Java probe checks initial registry ownership before scheduling deletion for its run modes. The progress entry's scope is offline validation. This review did not rerun the wrapper tests.

### b16b5ec3721464e32b59a4ec395dafe7246dc48c — running-image identity

Parent `e0e1f48c`. Exact Step-Id and matching ARM build, GET DATA, helper and progress changes. The TLV encodes a per-build ID and effective mode, and CPLC continues to supply the source prefix. The archived physical record and cycle agree on the normal image and digest. **High — the physical helper can attribute a pass to different local UF2 bytes (INV-25, INV-27).** `tools/common.sh:119–132,144–153` validates the card against the provenance fields, then prints the digest of whatever local UF2 is present. It never binds those bytes to the validated provenance. Compare the measured UF2 digest against the provenance digest before recording a match, and add a mismatched-file test. The on-card ID check alone still improves detection of same-source builds.

### 14ddcf1bbb2b73b6144afdf0fa1168567afc152f — root SIO abort invalidation

Parent `f66b988a`. Exact Step-Id and matching stack, test and progress changes. At `choupi/src/stack.cpp:241–256`, abort clears the saved reference and both return-kind markers after checking availability, type, compact value and owner. This addresses the finding on `1b355218`. The updated unit regression verifies an allocating context's saved root, a foreign pushed alias and exact post-GC reuse. **Low — the new root test misses owner-filter cases.** At `tests/unit/persistent_transaction/persistent_transaction_test.cpp:238–252`, the saved return is in the allocating stack. Add separate checks for a matching explicit foreign owner, an unrelated owner with an equal handle, and an unaffected committed result. The archived physical and VPCD logs confirm the scoped same-CAP scenarios and matching normal identity. That physical case does not independently isolate saved-root behavior.

### db38f84aa6fdd2a79aa593d84964f1d86f786e26 — running-package validation

Parent `14ddcf1b`. Exact Step-Id and matching CAPIN-03 progress, TODO and handoff. This evidence-only diff records scoped coverage and keeps independent review pending. The isolated cross-AID physical log corroborates exception unwind `6A079000`, caller recovery and cleanup. The same-image same-CAP log supplies the return controls. The exact combined native and VPCD totals were not independently rerun. No new correctness or evidence-placement finding.

### e92543f46e7488ede0e149ff62e1f6cb05778988 — same-CAP ownership and transients

Parent `db38f84a`. Exact Step-Id and matching evidence-only change. The archived runs show the same-CAP sibling deselect and reset responses `006B9000` and `00009000`, restored applet state, and physical wrapper cleanup. The separate-CAP activity probe covers both siblings. **Low — the TODO note is attached to the wrong task.** `TODO.md:238–242` places CTX-03 validation directly beneath the UserException API migration note. Move it to CTX-03, as `81841389` subsequently does. This does not change the scoped test evidence.

### 81841389014c8e745979e149b73a67af7a02473e — CTX-03 record placement

Parent `e92543f4`. Exact Step-Id and matching documentation move. The first-parent diff removes the note from PROFILE-01 and inserts the same five lines once beneath CTX-03 at `TODO.md:346–350`. No firmware or test data change and no new finding.

### aa409ef769e9cce7185479f0cb4db88718e9c2eb — external-access crypto factories

Parent `81841389`. Exact Step-Id and matching factory, fixture and progress changes. The five native files remove the external-access rejection while preserving algorithm checks and owner-side allocation. **Medium — the new fixture establishes factory availability and owner-context operation, with no direct foreign-use control (INV-19 coverage).** At `tests/fixtures/local/sio_cross_aid_fixture/service/ServiceApplet.java:531–562`, the SIO method constructs the crypto objects, retains the digest and calls its operations itself. The client never invokes a crypto object directly. Both flag values now take the same implementation path. Add a scoped API contract test covering the intended foreign access and the corresponding private-object restriction before claiming that distinction is verified.

Archived focused VPCD reports 4/4 and the full VPCD log reports 35/35. The normal max_crypto cycle and physical identity quote the same digest, and the focused physical and reset logs show cleanup and the known-answer outcomes. These establish the SIO-owner lifecycle demonstrated by the fixture. The full pin and offline diagnostic-exclusion claims were not rerun.

### 6c543052646c76a82031aed46771c9912ca3dc7c — INSTALL execution-budget evidence

Parent `aa409ef7`. Exact Step-Id and matching progress and handoff. The archived physical log independently shows the exact normal image ID and digest, a timed `6A80` refusal, SELECT and READ `9000` with expected bytes following ordinary installation, and cleanup success. The 5,458 ms wrapper wall time and the individual 5,135 ms exchange measure different intervals. The record adds no product or wrapper changes. The 20 mocked checks were not rerun.

## One-day coverage and priorities

- **High.** Prioritize the artifact-to-provenance binding gap in `b16b5ec3`. Within the reviewed patches, `14ddcf1b` addresses the saved-root invalidation gap in `1b355218`. The previous review and fix tracking record the live Cipher GC regression in `17d3585c`.
- **Medium.** Require real transfer overlap before accepting the CCID in-flight verdict in `78c08957`, and verify foreign crypto access and the corresponding private-object restriction for `aa409ef7`. Earlier findings on baseline Signature compilation and the RV-03 closure link have follow-up fixes recorded above.
- **Low.** Improve the registry helper's match-error handling, RV-55 publication oracle and saved-root owner coverage. The CTX-03 note placement was corrected in the reviewed range. The earlier hierarchy and BasicService evidence gaps have follow-up fixes recorded above.
- **Coverage.** 19 eligible progress records, 17 mapped to 23 individually reviewed commits. The two unresolved original RV-03 mappings are `20261212-1433-rv03-zero-depth` and `20261212-1606-rv03-boundary-acceptance`. Their combined source was subsequently published, but neither maps to its own original commit. The window is fixed at goal start and timestamps are CET.
- **Verification limits.** Parent diffs and archived evidence provide the review basis. The prior review also replayed the offline Cipher inventory. Hardware, full builds and aggregate suite reruns were skipped. Evidence limitations are recorded with the affected findings.
