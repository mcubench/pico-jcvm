# Independent review: December 9–21 review follow-up (`4d66b1a2..8deeac60`)

- Date: 2026-12-21
- Reviewer: Claude Opus 5.5 (`claude-opus-5-5`), with four read-only
  sub-reviewers (native/ROM mask, AID and SD persistence, test oracles and
  tooling, records and evidence). All sub-review findings cited here were
  checked against the code or logs by the lead reviewer.
- Range: 24 commits after `4d66b1a2` through `8deeac60`. Final
  hardware-tested firmware source: `450bd159`. `8deeac60` changes only
  records.
- Acceptance criteria: `git show 4d66b1a2:TODO.md`, section "Untracked
  findings (audit of December 9–21 reviews, 2026-12-21)".
- Constraints honoured: no firmware, test, invariant or ledger edits; no
  flashing; no physical PC/SC; no history rewrite or push. Untracked
  `docs/reviews/daily/2026-12-21.md` preserved.

## Overall verdict: **CHANGES REQUESTED**

No firmware change in the range introduces a High-severity defect, a
privilege gain or an INV-03 violation in its final state. The ARM build is
warning-free and every regression I reran passes. However:

1. The 17/19 completion claim is **not justified**. Six tasks are partial on
   their original criteria (DR-14-OWNERPIN-VALIDATED, DR-20-SD-PERSIST,
   DR-20-GP-FUZZ, DR-STEP-METADATA, DR-RECORDS, DR-MINOR-COVERAGE). Two of
   those (SD-PERSIST, STEP-METADATA) and DR-RECORDS are ticked `[x]`.
2. The SD reconnect evidence that closes DR-20-SD-PERSIST came from a dirty,
   uncommitted image whose CPLC names `234b9624` (INV-25).
3. A pre-existing first-snapshot tear lockout (INV-14 / SEC_INV_010) was
   found by this range's new test, worked around, and recorded only as one
   sentence inside a closed TODO entry.
4. Main is no longer the documented v0.4 candidate. `RELEASE_NOTES_v0.4.md`
   must not be used to tag HEAD.

## Findings (most severe first)

### M-1 · Medium · SD persistence hardware evidence is on a mis-attributed dirty image
- **Commit:** `286f86b4` (record `20261221-1038-sd-reconnect`), TODO.md:959-963.
- **Evidence:** `build/dr-normal-cycle.log` reports
  `BUILD:SOURCE_TREE_STATE state=dirty head=234b9624` and
  `CPLC_COMMIT_PREFIX 0x234B9624…`. `build/dr-sd-normal-id.log` shows
  UF2 `5ab93683…3697`, `cplc_source_id=0x234B9624260D8841`. The image
  contained the uncommitted `src/ccid_device.cpp` reorder (committed later in
  `286f86b4`) and the `32fac40b` CMake/AES-hook changes. It also contained
  the transient `f2f28d4c` ROM-Java `isValidated` (see L-4). The record
  discloses only the GCM change.
- **Impact:** No commit reproduces the image whose reconnect persistence was
  observed. The `[x]` for DR-20-SD-PERSIST rests on it. The run was not
  repeated on `450bd159`.
- **Invariants:** INV-25 (CPLC carries the source commit), INV-27
  (development evidence only; not claimed as acceptance).
- **Fix:** Repeat the SD create → reboot → delete → reboot sequence on a
  clean, committed normal image. Until then, reopen or qualify the TODO
  entry and append a correction record.

### M-2 · Medium · First-snapshot tear lockout found but left untracked
- **Code:** `src/pico_filesystem.cpp:3017-3035` (pre-existing since
  `0283efafd`, 2026-10-31). Discovered by the first run of `527f9520`'s SD
  tear test.
- **Evidence:** `build/dr-sd.log` shows `FAULT FS snapshot unavailable;
  preserve flash for recovery` and `TEST:FAIL
  sd_create_failure_and_every_cut` when the test starts on erased media. The
  test was then seeded with a committed record and passed (`build/dr-sd2.log`).
- **Impact:** `fs_init` refuses the store when a slot header magic exists but
  no snapshot validates. A cut during the first snapshot write produces
  exactly that, and the card then requires a reflash. This fails closed, so
  there is no confidentiality loss, but the previous ("empty") state is not
  recovered.
- **Invariants:** INV-14, INV-13, SEC_INV_010.
- **Fix:** Open a dedicated TODO item with a requirement ID and a cut loop
  that starts from erased flash. Make the header magic the last write, or
  treat a lone invalid snapshot as empty media. Determine whether shipped
  empty-card UF2s can ever reach a first-snapshot write.

### M-3 · Medium · HEAD diverges from the documented v0.4 candidate
- **File:** `RELEASE_NOTES_v0.4.md:44` ("Source `fd15bd31` (later commits up
  to the release tag change documentation only)") and `:31` (directional AID
  known limit). These are pre-existing statements; `8e432260` edited nearby
  lines without addressing the drift.
- **Impact:** Ten commits in this range change firmware. These include
  `src/cap_load.cpp`, `src/scp03.cpp`, `src/gp_security_domain.hpp`,
  `src/pico_filesystem.cpp`, `choupi/src/native_owner_pin.cpp`, two ROM-mask
  generator patches and `CMakeLists.txt`. Tagging main with these notes would
  misstate firmware identity, hashes and known limits. The AGENTS.md release
  decisions apply only to the named candidates (`6efec0c0`, `36aa6d5a`).
- **Invariants:** INV-25, INV-27, INV-12 (release-note duties).
- **Fix:** Release from `fd15bd31` exactly, or designate a new candidate
  with fresh empty-card evidence and notes that describe the AID, OwnerPIN,
  exception-order, SD-rollback and key-wipe changes. That decision is the
  user's.

### M-4 · Medium · Physical runs proceeded while the runner detected a live campaign
- **Commits:** `e1c67fbd`, `8deeac60`.
- **Evidence:** I confirmed `PCSC:REFRESH_SKIPPED reason=live_campaign` in
  `build/dr-fill.log`, `build/dr-static-final.log`,
  `build/dr-desc-final.log`,
  `artifacts/logs/jcsystem-transaction-physical-20261221T092454Z.log`,
  `static-offset-physical-20261221T094348Z.log` and
  `descriptor-class-refs-physical-20261221T094403Z.log`. Record
  `20261221-1038-sd-reconnect` admits F42D was in use by another session.
  `.agent/HANDOFF.md` kept `## Active PC/SC runs` as `- none`.
- **Impact:** This breaks the AGENTS.md "Hardware and shared PC/SC" rules.
  The match may have been the agent's own `tools/monitor`, which cannot be
  determined from the records. The results themselves are internally
  consistent: identity, status words and cleanup.
- **Fix:** Append a correction record that explains the `pgrep` match or
  names the concurrent session.

### M-5 · Medium · GP/DAP/FN-DSA parsers still have no maintained fuzz target
- **Commits:** `234b9624`, `fd1f8626` (DR-20-GP-FUZZ, correctly left `[ ]`).
- **Evidence:** The only fuzz harnesses are the pre-existing
  `tests/unit/apdu_parser_fuzz/` and review-only copies under
  `docs/reviews/security_v0.4.1_20261220_evidence/`. None is wired to a
  `tools/test-*` wrapper.
- **Added coverage:** Malformed-then-valid same-session recovery for SSD
  INSTALL, DELETE, empty DAP block and truncated DAP PUT KEY
  (`tests/integration/aid_namespace_duplicate_executable_module_vpcd_test.py:37-48`,
  `tests/integration/gp_v041_review_vpcd_test.py:63-65`). These cases print
  no `TEST:PASS` lines (they fail only by raising), so `build/dr-recovery.log`
  is byte-identical to `build/dr-reverse-after.log`. The cases are VPCD only.
  SCP03 PUT KEY (P2=81) inside an SSD is not covered.
- **Invariants:** INV-22 ("Parsers are fuzzed under sanitizers"),
  SEC_INV_009.
- **Fix:** Add libFuzzer/ASan targets for DAP, PUT KEY, the SD record and the
  FN-DSA decoders, each with a wrapper. Emit `TEST:PASS` per recovery step.

### L-1 · Low · OwnerPIN override ignored across uploaded-library hierarchies
- **Code:** `choupi/src/jc_handlers/jc_class.cpp:485-521`, used by
  `choupi/src/native_owner_pin.cpp:103-116` (`450bd159`).
- **Mechanism:** The reverse-map walk stops at the first external superclass
  reference. If that reference is to another uploaded package L (whose class
  extends `OwnerPIN`), `remap_embedded_virtual_method_token` sees a non-API
  AID and keeps embedded token 1. `resolve_superclass` also resets to token 1
  at every dynamic-to-dynamic crossing. Both tables are therefore searched
  with JC305 token 1 (`check([BSB)Z`) instead of 3.
- **Impact:** A `getValidatedFlag` override in the applet class or in L is
  skipped and the ROM getter runs. If either class overrides `check`, the
  argument-count guard throws `SecurityException`. Both outcomes fail closed,
  with no privilege gain. The same resolver path already served ROM-originated
  callbacks (`reset()`, `checkPIN` → `setValidatedFlag`), so this is
  pre-existing, but it leaves DR-14-OWNERPIN-VALIDATED incomplete.
- **Invariants:** INV-07. SEC_INV_018/019 are not violated.
- **Fix:** Apply the inverse API map only at the boundary where the
  hierarchy reaches the API class. Add a library-level `OwnerPIN` subclass
  fixture.

### L-2 · Low · DR-STEP-METADATA is a CI check, not enforcement; first push will fail
- **Files:** `.github/workflows/step-metadata.yml:20-23` (`12a92dc2`).
- **What works:** I simulated the job under `bash --noprofile --norc -eo
  pipefail`. It exits 1 for `4d66b1a2..8deeac60` because of `f2f28d4c`, and
  0 from `f2f28d4c..8deeac60`. Push, new branch or tag (`origin/<default>`
  fallback) and PR bases are handled correctly.
- **Gaps:**
  - The workflow has never run: main is 26 commits ahead of `origin/main`.
  - It has no exception mechanism for the disclosed `f2f28d4c`, so the
    first push turns CI red.
  - It stops at the first failing commit.
  - An unreachable `before` after a force-push fails with an unhelpful
    error.
  - No local hook exists (`.git/hooks` holds samples only and
    `core.hooksPath` is unset), and branch protection is unverified.
  - Status-only commits are not detected; `904d445d` in this range is one
    (L-5).
- **Fix:** Add a machine-readable allowlist for disclosed exceptions, collect
  all failures before exiting, fall back when `before` is missing, and add a
  local `commit-msg`/`pre-push` hook or document required checks.

### L-3 · Low · `fs_erase_committed` restore paths under-tested; inconsistent status word
- **Code:** `src/pico_filesystem.cpp:3441-3452`, `src/gp_security_domain.hpp:238-241`
  (`801156e4`).
- **Analysis:** The production restore is sound. If the commit fails before
  any flash write, flash keeps the old record and RAM is re-staged to the
  same bytes. A partially programmed journal entry fails its CRC. The only
  RAM/flash disagreement is a fully written journal entry that is then
  reported as failed, which is equivalent to a tear.
- **Gaps:**
  - The `801156e4` unit regression
    (`tests/unit/scp03_keys/scp03_keys_test.cpp:127-137`) tests a stub copy
    of the function, without the lock branch.
  - The production function is exercised only by `527f9520`'s overlay test,
    which injects failure before any flash write.
  - The restore-failure branch (`overlay_recovery_required`,
    `FS_STATUS_IO_LOCKED`) is untested.
  - `sd_delete` maps IO_LOCKED to 6581, while `sd_store_status_word`
    (`gp_security_domain.hpp:124`) maps it to 6F00.
  - The SD auth-failure counter erase (`:244`) is never present in the tear
    tests.
- **Invariants:** INV-14, INV-22.
- **Fix:** Add a forced restore-failure case and an SD-with-counter tear
  case. Return `sd_store_status_word(status)`.

### L-4 · Low · Transient INV-03 deviation reached a development token
- **Commit:** `f2f28d4c`, which removed the `OwnerPIN.isValidated` native
  from `tools/javacard-support.py`. The ROM Java body then ran, adding one
  ROM Java API body.
- **Impact:** The `234b9624`-based image of M-1 was flashed to 07E7 between
  `f2f28d4c` and `450bd159`. `450bd159` restored native dispatch, so the final
  state complies with INV-03. The `f2f28d4c` progress record landed in
  `4ecc3d86`, which is the known metadata failure.
- **Fix:** None for code. Records should state that the 286f86b4 image
  carried this deviation.

### L-5 · Low · Record hygiene: in-place edits, status-only commit, format
- `8511382c` rewrote the historical `6efec0c0` static-offset Validation line
  in `progress.md` with no dated correction marker. The `cde142c1` and
  four reader-name corrections are dated. SESSION_CONTINUITY forbids "fixing"
  old records.
- `904d445d` changes only TODO labels plus its record. It closes the
  `RV-20261106-14 · December 13 finding 8` item (TODO.md:929) without saying
  so in record `20261221-1037-reviewed-findings`. The basis,
  `docs/reviews/daily/2026-12-14.md:113`, does support "reviewed". AGENTS.md
  reserves fix status for the reviewer or user.
- None of the 24 progress records states measured work minutes in its
  heading. Most lack When, Result, Decision or Artifacts fields, and five
  headings are bare slugs. The records that do have When windows overlap.
  Seventeen commits landed between 10:22 and 10:28.
- `8deeac60` replaced the DR entries' acceptance criteria with one-line
  summaries. It redefined `[x]` ("Checks below track implementation and
  scoped tests") after the fact, which is how `[x]` sits beside "Independent
  review pending" (TODO.md:961) and "Windows execution pending" (TODO.md:979).
- **Fix:** Append correction records. Do not rewrite records.

### L-6 · Low · BOOTSEL wording overstates the release-note disclosure
- `docs/architecture_review_mythos52_20261216_opusreview.md:80` and `:276`
  (`8511382c`) say the release notes disclose "host-reachable reset".
  `RELEASE_NOTES_v0.4.md:37` mentions only BOOTSEL, SWD, secure boot and OTP
  lockdown as out of scope.
- **Fix:** Reword the review document, or add the sentence to the notes.
  The second option is a user scope decision.

### L-7 · Low · AID admission residuals
- `src/cap_load.cpp:1401,1794-1796` (`a8d8063c`): `own_module=true` disables
  `loaded_module_exists` entirely, not just for the selected module. This is
  safe today because LOAD keeps module AIDs unique. It is unsafe on a store
  carrying duplicate module AIDs from firmware older than C12R2-02.
  - **Fix:** Exclude only `(resolved_package_id, applet_aid)`.
- Reverse-direction tests are missing for three cases: LOAD of a package or
  module equal to an existing SSD, INSTALL with an instance AID equal to an
  SSD, and an instance AID equal to another module of the same package. The
  code routes all of these through `cap_load_aid_in_use`.
- The legitimate default instance AID positive control exists:
  `install_applet(OTHER_PACKAGE, FREE_MODULE, FREE_MODULE)`.

### L-8 · Low · Fixture provenance and token robustness
- `f1701d25` changed `tests/fixtures/local/pqc_applet/PqcProbe.java`, but
  the pinned `pqc-probe-fndsa-20261219.cap`
  (`tests/fixtures/manifest.json:716-719`) was not rebuilt. Its "built from
  PqcProbe.java" provenance now disagrees with the source, and physical PQC
  runs do not exercise the negative-length regression. The evidence is VPCD
  only, using a rebuilt CAP. A rebuild is a new pin (INV-26), so this is a
  user decision.
- `choupi/src/native_owner_pin.cpp:109` hard-codes embedded token 1 with no
  build-time assertion. Inserting a method before `getValidatedFlag` in ROM
  `OwnerPIN.java` would silently retarget dispatch. **Fix:** Generate a
  token macro or check it in `tools/test-native-index`.

### L-9 · Low · Evidence durability and reproducibility
- Every log cited for this range lives under git-ignored `build/` or
  `artifacts/`. AGENTS.md accepts a rerunnable test instead, which exists for
  most items, but the hardware logs are not reproducible.
- The GCM-only check (`32fac40b`) used an uncommitted `gcm_only` profile in
  a separate dirty checkout (`build/dr-gcm4.log`: `state=dirty
  head=234b9624`). It was verified only with `nm`, and no GCM-only image
  booted. The generator unit test is a maintained regression for the
  predicate. The `32fac40b` record has no When field.
- The `450bd159` hardware build is also `state=dirty`. My own HEAD build is
  dirty solely because of the untracked `docs/reviews/daily/2026-12-21.md`,
  so this is probably benign, but the record does not say so.

### Info
- **DR-14-NATIVE-PRECEDENCE:** The generated code was checked
  (`build/arm/choupi-generated/jni.hpp`). `Applet.register` pops `param_02`
  and `param_01`, then calls `checkAppletRegistrationLength`, then converts
  the array. All 12 `oneShotDelegate(get_Pushed_Reference(N))` sites use
  depth `params+1`. The depth assumes single-word parameters; a future `int`
  parameter would fail closed, because `get_Pushed_Reference` checks the
  value kind.
- **The OwnerPIN foreign-context guard** (`if (native_receiver_context)
  throw SecurityException`) is unreachable for any `OwnerPIN`. Only
  Cipher/Signature/MessageDigest/Checksum/KeyAgreement set external access.
  It causes no regression.
- **Stack handling in the new native is correct:**
  - ROM stub `aload_0; sspush; impdep1; sreturn`.
  - Receiver at depth 1.
  - `callVirtualMethod` consumes it as local 0 and the callee's `sreturn`
    feeds the stub's `sreturn`.
- **DR-14-SENSITIVE-OWNER:** The disposition is justified. `context.hpp:118-122`
  makes the scalar fields static. Object results are tagged with the active
  applet package, and every object producer is a static API method.
- **DR-20-SD-KEY-WIPE:** The `SecurityDomainRecord` destructor keeps the
  type an aggregate. No `memcpy`/`memset`/union use exists, and every record
  copy is wiped. `keyVersion` now skips strict `sd_record_decode`, which is
  negligible because damaged SDs are not selectable and authentication still
  decodes strictly.
- **GCM-only AES hook:** `runAesSelfTest` is weak
  (`choupi/src/native_selftest.cpp:11`). A profile with AES keys but no AES
  cipher or MAC marks AES untested and fails closed. All eight repository
  profiles evaluate `JC_SUPPORT_AES_ANY` as intended.
- **SEC-NATIVE-INDEX** still fails 8/9 on the ARM header ("APDU buffer
  entry points preserve the JCRE global array reference"). This is
  pre-existing and unrelated to the range. The INV-03 gap remains.

## Task dispositions

| Task | Disposition | Basis |
|---|---|---|
| DR-20-SSD-MODULE-AID | **Verified** | `loaded_module_exists` added to `cap_load_aid_in_use`, used by `gp_ssd_install`. The VPCD regression requires 6A80 and would fail on the parent. Rerun: pass. |
| DR-16-AID-REVERSE | **Verified** (Low residuals L-7) | One shared admission function for package, module, instance and SSD. Four reverse cases plus a default-instance positive control. No status-word change on re-LOAD. |
| DR-14-OWNERPIN-VALIDATED | **Partial** | Native virtual dispatch is restored for a direct applet subclass, verified VPCD 37/37 and on 07E7 (`0E → 0F`, `450bd159`). Multi-package hierarchies still bypass the override (L-1). No fallback, recursion or `check()`-path tests. Token not build-checked (L-8). |
| DR-16-NEG-ORACLES | **Verified** | Both tests require exactly 6A80, with valid controls on the same loader. Stage isolation for the pinned fixture is not demonstrated, which `8e432260` discloses. |
| DR-16-DESCRIPTOR-CONTROL | **Verified** | `tools/test-static-offset-physical:141` uses the Descriptor-keeping loader. The physical log shows `DESCRIPTOR_LOAD:PASS … code_bytes=193`. |
| DR-20-SSD-DELETE-COMMIT | **Verified** (L-3) | Production restore is sound and covered by the overlay injection test, including post-reboot state. Restore-failure branch untested; status-word inconsistency. |
| DR-20-GP-FUZZ | **Partial** (as claimed) | Deterministic recovery only. No maintained fuzz targets (M-5). |
| DR-20-SD-PERSIST | **Partial** (ticked `[x]`) | Commit-failure and journal cut loop pass. SD-attributed counters were measured. The reconnect run was on a mis-attributed dirty image (M-1). First-snapshot tear (M-2), snapshot-fallback paths and the counter record are not covered. Independent review pending per the TODO itself. |
| DR-20-PQC-UPDATE-LEN | **Verified** (implementation); evidence VPCD only | Throws AIOOBE like the siblings. The regression failed first (6F44). Pinned CAP not rebuilt (L-8). |
| DR-20-SD-KEY-WIPE | **Verified** | Guards on raw, scratch and previous buffers. Record destructor. GET DATA reads only the version and KVN bytes (`CRY-12: key version reads no full record` passes). |
| DR-14-NATIVE-PRECEDENCE | **Verified** | Generated code confirmed. VPCD and 07E7 (`08 → 1F`, `10 → 03`). Only MessageDigest OneShot is tested for closed+null. |
| DR-14-SENSITIVE-OWNER | **Verified** | Disposition justified. Direct foreign `doFinal`/`verify` asserts added (VPCD). |
| DR-15-FILL-METRICS | **Verified** | Profiling build, isolated INS 71/72 (`journal_bytes=256`, `sync_bytes=0`). DR10 items are requested in DR10-PROFILE-20261221. |
| DR-16-CAP-SELECTOR | **Verified** (implementation); Windows not executed | The guard throws before `New-Item` and the flash. The unit test is a static string match with no `tools/` wrapper. |
| DR-TEST-ONE-LINERS | **Verified** | Ordering test discriminates pre/post fix. SIO count derived. Case 208 selectable (bound still hard-coded). |
| DR-RELEASE-NOTES | **Verified** (documentation) | All three corrections are present and accurate. The narrowed claim was an allowed option. The notes remain `fd15bd31`-specific (M-3). |
| DR-RECORDS | **Partial** (ticked `[x]`) | Most items done. BOOTSEL overstated (L-6), undated in-place rewrite and unstated RV-14 closure (L-5). |
| DR-STEP-METADATA | **Partial** (ticked `[x]`) | CI logic is correct but never run, has no allowlist and no local enforcement. Status-only commit in range (L-2, L-5). |
| DR-MINOR-COVERAGE | **Partial** (as claimed) | GCM-only checked at link time from an uncommitted profile. Windows FN-DSA rerun requested (WIN-FNDSA-20261221). Linux 333/333 rests on local logs only. |

**Completion claim.** The TODO marks 17 of 19 tasks `[x]`. On the original
criteria I find **13 verified and 6 partial**. DR-20-SD-PERSIST,
DR-RECORDS and DR-STEP-METADATA are ticked but partial.
DR-14-OWNERPIN-VALIDATED is ticked and meets its literal criterion for direct
subclasses only. **The 17/19 claim is not justified.** It would be 14/19 if
the user accepts L-1 as a separate pre-existing resolver item.

## Tests independently executed

All runs were at HEAD `8deeac60` on this host, through repository wrappers,
with logs in the session scratchpad.

| Command | Result |
|---|---|
| `./tools/build arm --profile max_crypto` | Pass, 0 C/C++ warnings, `mode=normal`. UF2 `1c811e5e…33fe` (CPLC `0x8DEEAC60…`; differs from evidence UF2 `53724fee…` by source commit, as expected). |
| `./tools/test-rp2350-fs-overlay` | Pass, 191 checks, including `sd_create_failure_and_every_cut` and `sd_delete_failure_and_every_cut`. |
| `./tools/test-scp03-keys` | Pass 121/0, including `CRY-12: key version reads no full record`. |
| `./tools/test-pcsc-preflight` | Pass, fail=0. |
| `./tools/test-native-selftest` | Pass, fail=0. |
| `./tools/test-sensitive-buffer` | Pass 4/0. |
| `./tools/test-javacard-support.py` | 20 tests OK. |
| `python3 tests/unit/windows_cap_selector_test.py` | 1 test OK. |
| `./tools/test-gp-v041-review-vpcd` | Pass 25/0. |
| `./tools/test-aid-namespace-duplicate-executable-module-vpcd` | Pass, 15 checks, fail=0. |
| `./tools/test-aid-namespace-vpcd` | Pass, 9 checks, fail=0. |
| `./tools/test-descriptor-duplicate-class-ref-vpcd` | Pass, fail=0. |
| `./tools/test-static-offset-vpcd` | Pass 7/0. |
| `./tools/test-exception-field-vpcd` | Pass 37/0 (APDU 33 = OwnerPIN override). |
| `./tools/test-jcsystem-transaction-applet` | Pass 192/0. |
| `./tools/test-sio-cross-aid-vpcd` (host access, no live campaign) | Pass 35/0, 25/0, 1/0. |
| `./tools/test-pqc-sio-vpcd` (host access) | Pass 2/0. |
| `./tools/check-step-metadata` on each of the 24 commits | 23 pass. `f2f28d4c` fails (known). |
| Local simulation of the step-metadata workflow | Fails on `f2f28d4c` as designed. |
| `./tools/security-requirements check` | 0 errors. |

Sub-reviewers also ran:
- `tools/test-native-index` on the ARM header: 8/9, the known SEC-NATIVE-INDEX failure.
- The asymm wrapper ordering harness against the pre-fix wrapper: discriminates.
- `tools/extract-progress-analysis.py --committed-only` regeneration: byte-identical at `737e9ff8`.

Not executed: physical hardware (by instruction), Windows, a GCM-only build
(no repository profile), and fuzzing (no targets exist).

## Remaining coverage gaps and release implications

- **Release:** HEAD is not the documented candidate (M-3). A new candidate
  needs empty-card normal evidence per INV-27, updated notes, and a user
  decision on power-removal testing (AGENTS.md release decisions do not
  extend to it).
- **INV-14 / SEC_INV_010:**
  - first-snapshot tear lockout (M-2);
  - SD tear through snapshot fallback and with the counter record;
  - restore-failure branch (L-3).
- **INV-22:** GP/DAP/SD record and FN-DSA decoder fuzzing (M-5).
- **INV-07:** OwnerPIN override in multi-package hierarchies (L-1);
  closed-OneShot precedence tested only for MessageDigest.
- **Evidence:**
  - a clean-image SD reconnect run (M-1);
  - a Windows run of the CAP selector and of `run-features.ps1` FN-DSA;
  - archived logs for the 450bd159 hardware results;
  - a hardware red control for OwnerPIN and the exception order.
- **Process:**
  - the step-metadata allowlist before the first push (L-2);
  - correction records for M-1, M-4 and L-5;
  - independent security judgment for the 17 implementation items. This
    review does not set fix status in `security/requirements.yaml`.
