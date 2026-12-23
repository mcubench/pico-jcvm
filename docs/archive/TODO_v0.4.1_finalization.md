# TODO: v0.4.1 finalization (agent task prompt)

Created 2026-12-20. This is a prompt for an implementation agent, modelled on
[TODO_v0.4_finalization.md](TODO_v0.4_finalization.md). It does not replace
[TODO.md](../../TODO.md) or [RELEASE_PLAN.md](../../RELEASE_PLAN.md); claim work there by
existing ID.

# Task: close the gaps before sign-off of v0.4.1 in pico2-jcvm

Working directory: /home/agentdev/projects/pico2-jcvm

## Startup
1. Read AGENTS.md, SPEC.md, SEC_SPEC.md, RELEASE_PLAN.md, TODO.md,
   .agent/HANDOFF.md, .agent/SESSION_CONTINUITY.md and .agent/QKB.md. Follow
   AGENTS.md exactly. Only the user may change an invariant. On any conflict,
   stop and record it in .agent/EXT_REQUESTS.md.
2. Preserve existing uncommitted worktree changes. Do not commit or push unless
   the user asks. No destructive git commands.
3. Read the newest docs/reviews/daily/*.md. List its findings, and add them to
   the work below only if they are in v0.4.1 scope. Report out-of-scope findings
   and do not start them.

## Where things stand (facts to verify, not to trust)
- `v0.4` is tagged at `6cc21a9b`. Its evidence is for candidate `fd15bd31`
  (progress `20261219-1100-candidate-fd15bd31`; Linux offline 105/0, physical 26/0
  on `07E74C5D7A038DEC`, Windows focused campaign `campaign_20261219_083655`,
  power removal waived by the user).
- Firmware sources changed after the tag (`git log v0.4..HEAD -- src choupi/src
  sdk-ext CMakeLists.txt choupi/CMakeLists.txt`): `6fe10a85` retain committed
  foreign GC roots, `74cd9bfb` FN-DSA-512/1024 (CHOUPI extension), `98204e58`
  GP DAP parsers and SD record codec, `b2915cd1` SD registry and per-domain SCP03
  key source, `38860b9d` DAP, SSD install, PUT KEY, signed LOAD, `e1b99184`
  Mbed TLS DAP verify, `08f1337e` extended APDUs in the card manager under SCP03.
  Evidence for `fd15bd31` does not transfer to this source.
- `RELEASE_NOTES_v0.4.1.md` (renamed from the v0.5 draft on 2026-12-20) holds FN-DSA,
  GP DAP/SSD, extended APDUs and the foreign-root fix; its validation section is
  placeholders until the candidate exists.
- Known open items touching the release: independent review of the foreign-root
  and SEC_INV_001/002/005 fixes, GP-05 (DAP) draft evidence without review,
  FNDSA-01/02/03, SP-GP-PROVISION (not a release gate), and the low-priority
  retained allocation after INS 07 (TODO, `20261220-1446-gp-extapdu`).

## Evidence so far (updated 2026-12-21; details in progress.md)
- Firmware changed after the 2026-12-20 evidence: security review fixes F-01..F-08
  (`daa2275d`..`b4829772`, `810f0e9d`), then the December follow-ups up to `8deeac60`
  (SD/DAP recovery, SSD AID admission, OwnerPIN dispatch, PQC update length,
  SD key wipe, GCM-only profile).
- Before the fixes (stale, not candidate evidence): GP suite 69/69 Linux
  (`07E74C5D7A038DEC`) and Windows (`4CDA5BC1B136E46A`); Windows feature checks
  ext-apdu 7/7, ssd-dap 30/30, fndsa 333/333. The `ssd-dap` expectations changed (F-06,
  SHA-256 load-file hash), so rerun on a new package.
- After the fixes: F42D normal image `9fd17c4c` passed cycle, no-debug-traces, GPPro DAP
  and 1488/0 PQC vectors (`20261221-0030-v041-fixes-hw`). Daily-review follow-up
  `5d69136c`: bounded FN-DSA run, exact 333 count, C-DECRYPTION regressions at 03/13/33.
  `450bd159` on `07E74C5D7A038DEC` (UF2 `53724fee...`): cycle, static-offset and
  descriptor physical checks, packaged FN-DSA 333/333 on Linux. Windows package ZIP
  `22bdb166...` is built; Windows execution requested (`WIN-FNDSA-20261221`).
- Independent review of `4d66b1a2..8deeac60` (`docs/reviews/review_dr_followup_20261221.md`):
  CHANGES REQUESTED (medium: SD reconnect evidence ran on a dirty image, an untracked
  first-snapshot tear lockout, HEAD diverges from the notes' candidate, no GP/FN-DSA
  fuzz targets). Read it before designating a candidate.
- Decided (user, 2026-12-20): the Windows `run-all.ps1` campaign is NOT required for
  v0.4.1; the Windows evidence is the GP suite and the feature checks.
- Candidate source decided (user, 2026-12-22): new build from `main` at or
  after `2dbba4d7`. Candidate `47192cc2` packaged (`20261222-0040-win-package-47192cc2`,
  ZIP `3c4bdcea…1850`); on 07E7 GP suite 69/0, ext-apdu 7/0, fndsa 471/0,
  ssd-dap 30/0 (`20261222-0950-cand-07e7`). Windows run by the user: GP suite 69/69, ext-apdu 7/7, fndsa 471/471, ssd-dap 30/30
  (`20261222-2010-win-results-47192cc2`). Power removal waived (user, 2026-12-22).
  Optional Windows `all` run `all_20261222_193323` (6 h, 1,936 methods, client exit 0, 3 host PC/SC resets): checker `fail=2` (`sw_error` 14 to 18, last `6999`); see progress.md `20261223-0900-win-all-47192cc2`.
  Linux security tiers done on 07E7 (`20261223-0030-cand-physical-tiers`). Still open: review of fixes, final notes, tag and release on the user's word.

## Decisions that belong to the USER (ask via AskUserQuestion first)
1. **What v0.4.1 contains.** DECIDED (user, 2026-12-20): everything on `main`
   (FN-DSA, GP DAP/SSD, extended APDUs, foreign-root fix) is v0.4.1; there is no
   v0.5 yet. The user runs the Windows tests.
2. **Candidate image.** DECIDED (user, 2026-12-22, review M-3): a new candidate
   built from `main`, at or after `2dbba4d7` (the last firmware change), with
   fresh empty-card evidence. `fd15bd31` cannot be reused. The notes describe
   the follow-up firmware changes (AID admission, OwnerPIN, exception order,
   SD DELETE restore, key wipe, first snapshot).
3. **Power removal.** AGENTS.md says to ask before reopening it when firmware
   changes. It was waived for `fd15bd31`; ask again for the new candidate.
4. **Windows scope.** Which modes are required (see C) and whether
   extended-APDU use over the Windows reader stack must be shown.
Work only on items that do not depend on these answers until they arrive.

## Work to do (in this order)

### A. Independent of the decisions
1. **Release notes.** Draft `RELEASE_NOTES_v0.4.1.md` (done by renaming the v0.5 draft): title, changelog link `v0.4...v0.4.1`, what changed, known
   limits, compatibility and validation, and the default SCP03 key disclosure.
   Leave candidate hash and SHA-256 values as clearly marked placeholders. Do not
   invent evidence. Known limits to state at least:
   - the card manager accepts extended commands up to 1,022 bytes under SCP03;
     extended unauthenticated SELECT/GET DATA and malformed extended framing
     answer `6700`; GET RESPONSE stays short-only;
   - GlobalPlatformPro's own extended behaviour is unverified;
   - DAP: RSA-1024 only, RSA-2048 PSS blocked by the SD record format;
   - FN-DSA is pre-standard (FNDSA-01/02/03) and has no JCAlgTest coverage;
   - transient arrays use a malloc heap, so one very large contiguous array can
     fail with `NO_TRANSIENT_SPACE` after churn (graceful `SystemException`).
2. **Evidence audit for each new feature.** For DAP/SSD (GP-05), extended APDUs
   (MECH-18) and FN-DSA, list the rerunnable test, the token and image it ran on,
   and what is missing. Typical gaps: one token only (F42D), development rather
   than candidate image, no independent review. Do not upgrade a status beyond
   the evidence and do not set `applicability_reviewed: true` or any fix status.
3. **Test coverage gaps to close offline or on VPCD:** an extended-APDU
   case on the Windows-reachable path if the answer to decision 4 requires it;
   host tests for the candidate scope (`tools/test-security-unit`,
   `test-gppro-*-vpcd`, `test-scp03-*-vpcd`, `test-pqc-*`).
4. **Consistency.** Update README, docs/supported-profile.md, RELEASE_PLAN.md,
   TODO.md and .agent/HANDOFF.md to the real state (version strings, feature
   list, known limits). Run `tools/security-requirements check` and `dashboard`
   after any YAML edit, `./tools/fixture-path --verify`, and
   `./tools/check-step-metadata HEAD` before any push.

### B. After the user chooses scope and candidate
1. Build `./tools/build arm --profile max_crypto` from the chosen source with
   zero warnings. Record profile, mode, UF2 SHA-256 and CPLC. Normal mode only:
   telemetry, profiling and test hooks OFF.
2. `tools/test-no-debug-traces` must give `NO_DEBUG_TRACES:PASS` on the exact
   normal image. Check the effective flags and command scan (release-evidence
   rows 11 and 20).
3. Flash the empty-card UF2 (`tools/package-empty-card-uf2`, `tools/flash`).
   Identify the token by chip ID first. Physical identity check: match accepted
   by every runner, build-ID mismatch refused.
4. Offline `--tier all` and physical `--tier physical` (with
   `SIO_CROSS_AID_REVIEW_TEST=1`), the F-01 nested suite
   (`SIO_CROSS_AID_NESTED_TEST=1`), the 64/65-frame batch, and three clean-flash
   support-parity passes (about 3 h; same scenario and criteria as for
   `fd15bd31`, required because firmware changed).
5. New-feature physical checks on the candidate: `tools/test-persistent-boolean-physical`,
   `test-scp03-extended-vpcd` (also over PC/SC), `test-gppro-scp03-vpcd`,
   `test-gppro-empty-install-vpcd`, `test-gppro-dap-vpcd` plus the DAP/SSD
   hardware runs from `docs/plan_dap_20261219.md`, and FN-DSA via
   `tools/test-pqc-pcsc` and the boot known-answer tests.
6. Persistence changes since `v0.4` (DAP, SD registry, PUT KEY): confirm the
   `sync_bytes`/`journal_bytes` measurements are recorded in progress.md; take
   acceptance evidence from the normal build.
7. Two tokens where possible (`07E74C5D7A038DEC`, `F42DD9D07D6D2B07`,
   `22A9DEAAA3D09795`), per-token evidence, ISD only after each run.

### C. External Windows test package (the user runs it; agents prepare it)
1. Build the package from the exact candidate with
   `./tools/package-maxcrypto-windows-test` (also the symmetric/asymmetric
   variants if they are in scope: `package-symm-crypto-windows-test`,
   `package-asymm-symm-windows-test`). It refuses a non-normal build and records
   provenance and checksums. Keep the firmware UF2, empty-card UF2 and bundle
   SHA-256 values. Confirm the CAPs inside are the unchanged user-supplied ones
   (JCAlgTest 1.8.5 `applet.cap`, 1.8.6 `applet-jc32.cap` default in every mode,
   JCMathLib `unit_tests.cap`, hash-pinned).
2. Windows run-all campaign: NOT required for v0.4.1 (user decision, 2026-12-20). The
   required Windows runs are `run-features.ps1` (ext-apdu, ssd-dap, fndsa) and the GP suite
   (`-Modes gp`), both done on `4CDA5BC1B136E46A`; repeat them on the designated candidate
   if its image differs.
3. Feature checks are in the package (`run-features.ps1`, `tests/windows/PicoFeatureChecks.java`,
   data from `tools/build-windows-feature-data`): `ext-apdu` (7 checks, the Windows
   extended-APDU question), `ssd-dap` (30), `fndsa` (333 vectors). They passed from the
   unpacked package on F42D over Linux PC/SC; `run-features.ps1` has not been run.
4. Open a `WIN-...` entry in .agent/EXT_REQUESTS.md with the exact package, the
   token chip ID, how to run it and the closure conditions. Do not run Windows
   campaigns yourself.
5. When results return, run `tools/check-windows-results.py RESULT.zip` and record
   every `CHECK:` line, reader name, chip ID, firmware hash, CAP version and
   client hash in progress.md. Report failures plainly (resets, serial faults,
   timeouts, a non-empty GP listing).

### D. Release artifacts
- Final release notes with the real candidate commit, UF2 and bundle SHA-256
  values and the Linux/Windows results. No TBD entries.
- The tag, the GitHub release and attached files are done only on the user's
  instruction. No push without explicit authorization.

## Hard constraints
- Hardware: every USB or PC/SC command uses host access on its first attempt
  (PICO_JCVM_HOST_USB_ACCESS=1). If host access is unavailable, stop hardware
  work and continue offline. Identify the token by chip ID first
  (`lsusb -v -d 2e8a:0009`, iSerial). Check HANDOFF.md and run
  `pgrep -fa 'AlgTestJClient|jcalgtest-apdu-watchdog|tools/monitor'` as a separate
  command before any PC/SC use. Never run pcsc_scan. Use the sudo helper only in
  the exact form and conditions AGENTS.md allows.
- Prohibited: picotool otp/erase, boot security/OTP/partition-table changes,
  writes outside the repository.
- Do not set `applicability_reviewed: true`, security "fix" status, or sign-off.
  Independent review and the release gate belong to the independent reviewer or
  the user. Record "awaiting independent review".
- The well-known SCP03 key ships and is disclosed in the notes (user decision
  2026-12-14). SP-GP-PROVISION is not a release gate.
- Long runs: state the scenario, pass/fail criteria, stop condition and expected
  benefit, and prefer a focused test. Log the reason and result in progress.md.
- Do not start deferred scope (see TODO.md "Deferred work").
- Every pass or partial claim needs a rerunnable test, commit or archived log.

## Sign-off checklist (all must be true; the user or reviewer signs, not the agent)
- [x] Scope decided (decision 1, 2026-12-20) and notes match it.
- [x] One exact candidate built, warning-free, normal `max_crypto`, hash recorded.
- [x] `NO_DEBUG_TRACES:PASS`; identity match accepted, mismatch refused.
- [x] Offline `--tier all`, physical `--tier physical`, F-01 nested, 64/65 batch,
      three support-parity passes all pass on the candidate.
- [ ] New-feature tests (extended APDU, DAP/SSD, FN-DSA, persistent boolean) pass
      on the candidate image, with per-token evidence. (Extended APDU, DAP/SSD and
      FN-DSA done on 07E7 and 4CDA; `test-persistent-boolean-physical` not run on the candidate.)
- [x] Windows feature checks and GP suite pass on the designated candidate image
      (run-all campaign not required, user decision 2026-12-20); evidence in progress.md.
- [x] Power removal result or an explicit user waiver for this candidate.
- [ ] Independent review recorded for the open security items; statuses set by
      the reviewer or user only.
- [x] `security-requirements check` 0 errors, `check-step-metadata` PASS,
      `fixture-path --verify` PASS.
- [ ] Release notes final, no placeholders; tag and release done on the user's word.

## Deliverable
A final report with:
1. Done items, each with run ID, commit and evidence path.
2. Items still open and exactly who must act (user, independent reviewer, host
   access, Windows operator).
3. The changed files and the state of the worktree.
4. The remaining blockers before sign-off.
Update .agent/HANDOFF.md at the end.
