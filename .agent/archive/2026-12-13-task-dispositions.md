# Task dispositions — 2026-12-13

[TODO.md](../../TODO.md) retains open work and [RELEASE_PLAN.md](../../RELEASE_PLAN.md)
sets the release scope. These entries preserve completed scopes and their
recorded evidence. Any remaining independent review or exact-image checks
stay with the open task. See the [December 11 dispositions](2026-12-11-task-dispositions.md)
for earlier closures, including [CAPIN-07](2026-12-11-task-dispositions.md#capin-07),
[CAPIN-09](2026-12-11-task-dispositions.md#capin-09) and
[CAPIN-11](2026-12-11-task-dispositions.md#capin-11).

## STORE-01

- [x] Verify physical package DELETE compaction over repeated API sweeps. On 22A9, two pinned JCAlgTest BASIC sweeps returned 97,378 B after each DELETE against a 97,329 B baseline. Each inventory retained all 58 baseline records and reclaimed 366 records from the loaded snapshot. The registry and retained control field passed each check, and final cleanup restored the starting registry. See `20261212-2027-store01-full-inventory` and `tools/test-delete-compaction-physical --full --inventory`.

## API-03

- [x] Retest the unchanged API 3.0.5 Service CAP on the normal native BasicService image. All 124 calls passed on EE11, and cleanup restored the exact starting registry (`20261212-2025-api03-service-results`).

- [x] Repair exact-reader selection in the API deploy wrapper. An absent reader is refused before deployment, and the normal EE11 exact-reader Service check passed 124 calls with cleanup (`20261212-2032-api03-reader-results`).

- [x] Run the pinned API 3.0.5 Core, Multi and Ext deploy scenarios on the normal ARM image. EE11 passed 277 calls and reported 14 documented unsupported cases. All three packages deployed and were removed, restoring the starting registry (`20261213-0702-api03-core-results`).

- [x] Check the pinned optional Javacardx, JavacardxExt and JavacardxInt deploy outcomes. On normal EE11, each CAP loaded, INSTALL returned the expected `6A88`, and rollback restored the starting registry (`20261213-0710-api03-optional-results`).

- [x] Rerun jc305 `ALG_SUPPORT_EXTENDED` with the new reference and current
  image/manifest. The saved 2026-12-01 VPCD report matches all 8,626 row
  identities. After resolving the report naming discrepancies, it still has
  110 error statuses and 33 missing declared identities. Its plain VPCD log
  records 110 out-of-flash events. Use the RP2350 overlay with object deletion
  for the rerun. A replay through APDU 538 recovered the first resource failure
  and confirmed that the 15 PQCKeyFactory/KEM `6A86` responses persist with
  storage headroom. Resolve the baseline/preview evidence boundary for the
  full support comparison. See `20261203-1330-jcalgtest-overlay-prefix` in
  [progress.md](../../progress.md).
  **Rerun 2026-12-12 (`20261212-1306-jcalgtest-extended-overlay`), overlay with object deletion, current source:**
  8,626 rows match; 15 error statuses (12 PQCKeyFactory and 3 KEM `6A86`,
  down from 110) and no out-of-flash events (storage peak 15%). Declared
  support: 11 missing, 10 unexpected. Reconciled in `20261212-1326-jcalgtest-declared-support`: the
  manifest now uses the pinned client's PQC row names and drops rows the
  client never prints (AES-512, CCM/GCM through the 3-argument factory); the
  comparator maps the 4-argument HMAC rows. The emulator's ALG_TRNG row is
  hardware-only. The jc305 comparison skips PQCKeyFactory and KEM, which the
  1.8.5 CAP does not test (`6A86`); the jc32 variant checks them. The same
  report now passes: 257/257 declared rows, no errors.

- [x] Complete physical evidence for the parameterized Cipher factories.
  The comparator now preserves their declared identities. Fresh overlay
  probes passed for the CFB/XTS parameterized factories and the CCM/GCM
  AEADCipher factories. The pinned extended client omits the CCM/GCM
  parameterized Cipher rows. See `20261203-1333-jcalgtest-cipher-factory-rows`
  in [progress.md](../../progress.md).
  Physical (`20261212-1305-cipher-factories-physical`): `tools/test-cipher-factories-physical` sends the same
  four probes with the pinned 1.8.5 CAP; CFB, XTS, CCM and GCM report support
  with 9000 on 07E7. The client's missing CCM/GCM extended rows stay a client
  limitation.

## HMAC-01

- [x] Finish any outstanding HMAC lifecycle, vector and extended support coverage. The 18 previously failing HMAC key/AES MAC measurements passed on F42D (`4d0681aa`). The 18 HMAC KAT vectors (six digests; one-shot, split update and 64-byte block key with getKey/clearKey) now pass on 07E7 too (`20261212-1305-hmac-kat-physical`, `tools/test-hmac-physical`). The six HMAC rows of both Signature sections report support in the 2026-12-12 extended rerun (`20261212-1326-jcalgtest-declared-support`).

## PROFILE-01

- [x] Confirm the native `JCSystem` API on physical ARM. The generated ROM
  binds all 23 public method signatures to C++. VPCD covers memory queries,
  transient clearing, global-array storage restrictions, applet identity,
  deletion requests and cross-applet SIO lookup with `SensitiveResult`.
  Physical (`20261212-1008-failed-select-memory-leak`): 21 single-APDU JCSystem cases (memory type, transient
  events, global arrays, integrity-sensitive arrays, lookupAID, isAppletActive,
  isTransient, register, shareable lookup) pass on 07E7; ARM enables object
  deletion, so case 34 expects success. SIO lookup and `SensitiveResult` across
  SIO now pass on 07E7 too (`20261212-1256-jcsystem-aid-physical-close`: `tools/test-sio-cross-aid-physical`
  `cross_aid_shareable` and `JCSystemSensitiveResults`; cases 28/94 and
  `tools/test-sio-activity-physical`).

- [x] Confirm the native `AID` API on physical ARM. The generated ROM binds
  the constructor and all six methods to C++. The unchanged jc305 Core CAP
  covers 5- and 16-byte creation, full copies and both partial-copy forms.
  VPCD also covers null arrays, full and prefix matches, RID equality and
  boolean `SensitiveResult` across SIO.
  Physical (`20261212-1008-failed-select-memory-leak`): case 75 (equals with null, full and partial matches)
  passes on 07E7. RID equality (including `null`), partial and full equality
  with boolean `SensitiveResult` across SIO also pass on 07E7 (`20261212-1256-jcsystem-aid-physical-close`:
  `AIDSensitiveResults` in `tools/test-sio-cross-aid-physical`).

- [x] Complete jc305 acceptance evidence for RSA and RSA-CRT 3072 key-pair generation (INV-08). Rerun basic support with the pinned 1.8.6-20261201-1155 client on the same normal release image and identified token. Keep the old client's raw 248/250 result with its original identity. See `20261201-0808-jc305-rsa-support-query` in [progress.md](../../progress.md). Done (`20261212-1331-jc305-rsa3072-basic`): on 07E7 (normal `fd46fb3b…`) with the unchanged 1.8.5 jc305 CAP and the pinned 1.8.6 client, the client sends `0C 00` and `ALG_RSA`/`ALG_RSA_CRT LENGTH_RSA_3072` report yes (26.9 s and 64.6 s). Every declared row the run covers is supported (including ALG_TRNG) and none is unexpected, except the KEM rows the 1.8.5 CAP does not test (`6A86`).

- [x] Classify the archived ECTester campaign under PROFILE-01. The 413
  groups include 309 successes, 78 client-reported unsupported cases,
  25 failures on other unsupported domains, and one P-224 compression
  group. See `20261212-1440-ectester-classification`. PROFILE-02 remains
  deferred. CAPIN-06 retains the fixture pin and release-candidate evidence.

- [x] Finish ML-DSA physical validation on 07E7/F42D (`20261212-1345-pqc-physical-07e7`: `tools/test-pqc-pcsc`
  999/0 on 07E7 `fd46fb3b…` and on F42D `bb16dc1f…`). DHKEM and named-parameter
  XDH remain unavailable. For XDH, SDK exports supply the ABI and the reference
  CAP and expected outputs remain outstanding (CRYPTO-XDH-ABI-20261121).

## CTX-02

- [x] Broaden physical SensitiveResult/SIO validation beyond JCSystem to AID, atomic Util and reset. Cover JNI conversion invalidation (RV-20261106-25). Done on 07E7, normal `fd46fb3b` (`20261212-1242-sensitive-result-physical`): committed `tools/test-sio-cross-aid-physical` asserts JCSystem, AID, atomic Util and reset results (`SIO_PHYSICAL:PASS`); RV-25 runs in `tools/test-persistent-boolean-physical` (`47417356`).

## GP-01

- [x] Verify Windows GP DELETE after the symmetric workload on the exact normal empty-card ARM `683cb68b` image. On 4CDA, GPPro uninstall took 4.061 s against the 10 s limit, the DELETE APDU returned `9000` in 1.186 s, the registry returned to ISD-only, and DF7E counters were unchanged (`20261212-1827-windows-focused-delete`).

- [x] Verify three Windows cold reconnects on normal ARM `683cb68b`. Device arrival to successful ISD SELECT took 311.6, 254.9 and 245.9 ms (`20261212-1902-windows-additional-results`).

- [x] Verify Windows DELETE after the full mixed campaign on normal ARM `683cb68b`. GPPro uninstall took 4.561 s against the 10 s limit, the DELETE APDU returned `9000` in 1.717 s, and the registry returned to ISD-only with unchanged DF7E counters (`20261213-0708-windows-campaign-close`).

## Host and integration

- [x] **RV-20261106-20.** The README now identifies the full ARM VM cycle, required runtime markers, and smoke aliases. Confirmed against wrapper help and EE11 normal max_crypto cycle evidence (`20261213-0703-rv20-cycle-results`).

## BOOTSEL-01

- [x] Verify chip-pinned software BOOTSEL entry at idle and under load. On 22A9, the flash wrapper resolved the selected USB path to CDC interface 0, recovered during a JCAlgTest RSA-2048 operation, and returned to a healthy VM with the CAP still selected successfully after reboot. See `20261212-1553-bootsel-recovery`.

## Project and release follow-ups

- [x] **PLAN-DIAG-RELEASE · AC-02.** Check effective ARM and PC flags
  after a diagnostic-to-normal reconfigure and run the no-debug checker on
  the exact packaged normal empty-card UF2. Verify non-printable hooks,
  health output, zeroed DF7E debug fields and a normal failed INSTALL
  response. Resolve the unconditional self-test output classification
  while preserving required failure reporting. Use a separate bounded
  profiling run where needed. Reconfigure flags (ARM and PC), the packaged empty-card no-debug check, DF7E and the failed INSTALL response were checked (`20261212-0916-plan-diag-release`); The normal ELF symbol review found no development hook (`diag-hook-symbol-review`). The self-test output is classified as startup pass/fail in the contract (`20261212-0928-plan-diag-selftest-classification`). Done; awaiting independent review. [Diagnostics contract](../../docs/diagnostics-migration-plan.md)

## REV6-TRACKER

- [x] Recheck the stack guards and refresh evidence for CAP-32, RT,
  FW-22/29, INST-02/04, BCV-32, TRM and CLIB-02
  (`20261211-2218-rev6-tracker-evidence`). The stack checks passed 19/19.
  Formal statuses remain with the designated reviewers.

## Firmware and persistence

- [x] **DR-09-ALLOC · REV6-B12 · INV-22 / SEC_INV_017.**
  `20261211-2215-dr09-native-workspace-fault` verifies separate injected
  construction and copy failures for the same native HMAC workspace. Both
  report `SystemException.NO_RESOURCE` and succeed on the next attempt.
  Persistent publication and reclamation remain under RV17-OOM and RV17-RECLAIM.
  Cover handle-vector growth and direct transient-workspace construction with
  recoverable allocation. Verify injected failures at both boundaries return
  the correct Java resource exception, leave state consistent, and allow a
  normal follow-up APDU.
  2026-12-10 (`20261210-1926-array-handle-alloc`): both boundaries are
  recoverable. The host handle-injection cases fail before the fix and pass
  after it. Physical natural-pressure rerun (`20261211-0807-dr09-alloc-natural-pressure`, 22A9 normal UF2): 4096
  and 8192 RAM objects raise a caught `SystemException.NO_RESOURCE` (`5E05`)
  without a reset, and follow-up APDUs pass. Exhaustion during persistent
  publication now rolls back (RV17-OOM, awaiting review).

## Open review acceptance

- [x] **RV-20261106-03 — Check local/stack bounds before metadata and pointer access.** **Resolved (Kimi, 2026-12-12).** A two-word operand push reserves capacity before writing either word (`20261212-0702-rv03-wide-push`), and zero-depth deep-operand access fails at runtime instead of relying on release-disabled assertions. The release-semantics sanitizer suite passes 32/32, including exact high-local/wide-local and operand edges. On empty-card normal F42D, the full VM cycle passed 18 runtime checks, the focused invalid/legal operand fixture passed 10/10 with cleanup, and the unchanged pinned JCAlgTest BASIC campaign completed before ISD-only cleanup (`20261212-1606-rv03-boundary-acceptance`). The stack and sanitizer patch tested on isolated base `5e7577ea` is published under Step-Id `20261212-2043-kimi-rv03-source` (stable patch ID `de7221fb8e66`). Owner: HARD-01. Source ordering was fixed in `b36e9cf1`. [R03](../../docs/archive/review_20261106.md#r03--p1-local-metadata-is-indexed-before-the-local-variable-bounds-check)

## Performance

- [x] Reprofile the XOR control and interpreter fetch/decode phases. On EE11,
  normal max_crypto measured 1.48 ms per XOR operation against the archived
  1.46 ms. Diagnostic fetch plus decode accounted for 12.3% of sampled time
  at 50 repeats and 15.5% at 500 repeats (`20261212-2030-xor-profile-results`).
  See the [November measurements](../../docs/archive/jcvm-bytecode-performance-20261122.md)
  and [follow-up](../../docs/archive/review_VMperf_second_pass_20261122.md).

- [x] **PC-FS-DEFRAG-20261212 — Emulator flash store thrashes after transactional churn.** P3; owner: EMU-01.
  In `tools/test-execution-budget-vpcd`, after INS 01 increments a persistent counter inside a transaction for 2 s, every later write of one 19-byte record logs `CHOUPI:FS_OUT_OF_FLASH` (about 40 times per run) and the defragmenter alternates between sectors 2 and 3, while sectors 0 and 1 stay full of invalid records (`next_block` 16376/16378, valid 107/0) and are never chosen (`choupi/os/src/fs/mod.rs` `write`). Intermittently a later applet command then fails with `6F00`: twice for INS 0C after the INS 09 cases (`artifacts/logs/execution-budget-vpcd-20261212T120011Z.log`), not in two later reruns. The RV-47 APDUs run before INS 01 to stay deterministic (`20261212-1303-rv47-abort-references-physical`). ARM uses a different store.
  Closed (`20261212-1330-pc-fs-defrag-close`): not a defect. Each `edit_at` appends a 19-byte copy, so
  INS 01's 2 s loop refills a 16 KiB sector about every 860 edits.
  `FS_OUT_OF_FLASH` is the trace `available_sector` prints before `write`
  defragments; the defragmenter clears the sector with no valid data, and the
  reverse stable sort reaches 3 or 2 before 1. Sectors 4/5 are the applet and
  defrag sectors. The `6F00` did not recur: five runs from clean `ec125790`
  with the old order (INS 0C after INS 09) all pass. The failing run came from
  the marker-bisection session on modified fixture source.

## Completed physical review cases

| Task IDs | Disposition and evidence |
| --- | --- |
| RV-20261106-09 / RV-20261106-10 | Done on ARM (`20261212-1229-rv09-rv10-cipher-physical`): `tools/test-cipher-lifecycle-pcsc` now sends the cipher-workspace vectors, including INS 15 (aligned update then empty final) and INS 16 (method-2 marker bounds, `ILLEGAL_USE`, valid reinit control). 43/0 on 07E7. |
