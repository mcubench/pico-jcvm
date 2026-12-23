# TODO: v0.4.2 finalization (agent task prompt)

Created 2026-12-23. This is a prompt for an implementation agent, modelled on
[TODO_v0.4.1_finalization.md](TODO_v0.4.1_finalization.md). It does not replace
[TODO.md](../../TODO.md) or [RELEASE_PLAN.md](../../RELEASE_PLAN.md); claim work there by
existing ID.

# Task: close the gaps before sign-off of v0.4.2 in pico2-jcvm

Working directory: /home/agentdev/projects/pico2-jcvm

## Startup
1. Read AGENTS.md, SPEC.md, SEC_SPEC.md, RELEASE_PLAN.md, TODO.md,
   .agent/HANDOFF.md, .agent/SESSION_CONTINUITY.md, .agent/QKB.md,
   [choupi/SOURCES.md](../../choupi/SOURCES.md) and
   [docs/plan_onlynative_inv03_20261220.md](../../docs/plan_onlynative_inv03_20261220.md).
   Follow AGENTS.md exactly. Only the user may change an invariant. On any
   conflict, stop and record it in .agent/EXT_REQUESTS.md.
2. Preserve existing uncommitted worktree changes. Do not commit or push unless
   the user asks. No destructive git commands.
3. Read the newest docs/reviews/daily/*.md. List its findings, and add them to
   the work below only if they are in v0.4.2 scope. Report out-of-scope findings
   and do not start them.

## Where things stand (facts to verify, not to trust)
- `v0.4.1` is tagged at `d58d1f50`. Its evidence is for candidate `47192cc2`
  (notes: [RELEASE_NOTES_v0.4.1.md](../../RELEASE_NOTES_v0.4.1.md); Linux offline
  112/0, physical 26/0 on `07E74C5D7A038DEC`, GP 69/69 Linux and Windows,
  feature checks, power removal waived by the user).
- On 2026-12-23 `main` was fast-forwarded to `migration/monorepo` (`101ce089`).
  The old submodule checkouts of the main checkout were moved, not deleted, to
  `build/pre-monorepo-submodules/`. Firmware and SDK sources changed after the
  tag (`git log v0.4.1..HEAD -- src choupi sdk-ext CMakeLists.txt`):
  - **Monorepo.** `choupi/os`, `choupi/javacard-sdk/rommask` and
    `choupi/javacard-sdk/javacard-api` are imported sources, not submodules;
    `tools/apply-choupi-sdk-patches` and its patches are gone (history at
    `e1b99184`). Remaining submodules: `javacard-api/sdks`,
    `rommask/capmap-free`, and `choupi/os/STM32CubeF4` (`update = none`).
  - **INV-03 native-only API.** Every built-in Java Card API method body runs
    as native C++. `./tools/build arm` rejects any Java body
    (`ROM_NATIVE_CHECK`); all 8 profiles report 0
    (`20261221-0400-inv03-extension-packages`). It includes ROM virtual and
    interface re-entry for overridable hooks (OwnerPIN, Service, Dispatcher).
  - **User decisions of 2026-12-21:** `javacardx.framework.{math,string,tlv}`,
    `javacardx.biometry`, `biometry1toN` and `external` keep only a code-free
    placeholder interface at the same ROM index. The registry-backed `GPSystem`
    members refuse natively, and the legacy `PlateformeGlobale` registry is
    removed. util keeps `ArrayLogic` and `UtilException`.
  - **ROM generator fix (CAP-11).** Descriptor counts and superinterface
    references are corrected (`20261221-0100-inv03-rom-boundary`).
  - **Native precedence.** The OneShot receiver is checked before array
    arguments are converted, and Applet.register checks the AID length
    (`20261222-1100-merge-main-monorepo`).
  - **Host emulator.** The NOR model accepts programming 0xff
    (`20261223-1230-overlay-fs-program-ff`).
  Evidence for `47192cc2` does not transfer to this source.
- **Development evidence (not candidate evidence).**
  - F42D merge image `352aa777`, normal `max_crypto`, empty-card UF2
    `4a8055e0…1a42` (`20261222-1130-merge-main-validation`): GP 69/0, symm
    2208/0, PQC 1350/0, JCSystem transaction 76/0, exception-field 35/0, RMI
    arrays, static offset and Descriptor checks.
  - Emulator: security unit 52/0, VPCD 59/1. The one failure,
    `install-failure-inventory-vpcd`, is fixed in `101ce089` (2/0).
  - INV-03 regression 26/0 and native-check negative tests 20/0.
- **Performance.** Symm APDU span varies from 111 to 128 s between builds with
  the same code, set by flash code layout (PERF-MERGE-20261222, LAYOUT-STALL
  closed). The symm wrapper's whole-run budget is 300 s. Not a correctness
  defect.
- **Known open items touching the release:**
  - TODO `INV03-NATIVE-ONLY`: independent review of the CAP-11 generator fix
    and of the INV-03 security judgments.
  - `SignatureMessageRecovery` interface calls on a JCRE-owned
    `Signature.OneShot` throw `SecurityException`, and a related
    `invokeinterface` resolution item. Both predate INV-03 (TODO).
  - The capmap submodule copy of `ClassDescriptorInfo.clone()` is still wrong
    for callers other than the ROM generator.
  - Carried over from v0.4.1 (TODO `SEC-V041-REVIEW`):
    - Reviewer fix status for F-01..F-08 is not set.
    - Medium findings of `docs/reviews/review_dr_followup_20261221.md`.
    - The internal-error counter rose from 14 to 18 (`6999`) in Windows run
      `all_20261222_193323`.
    - `test-persistent-boolean-physical` and `rollback-failure-physical` were
      not run on the candidate.
    - Retained allocation after INS 07.
  - Daily review 2026-12-22 findings not tracked in TODO yet:
    - **Medium.** A protected GET DATA `2F00` application list of 1,008–1,022
      bytes returns `6F00` under R-MAC/R-ENC instead of a `61xx` chain.
    - **Low.** OwnerPIN overrides are bypassed across uploaded-library
      hierarchies (`native_owner_pin.cpp` token mapping). Recheck this
      against the INV-03 OwnerPIN re-entry before deciding.

## Decisions of the USER (asked 2026-12-23)
1. **What v0.4.2 contains.** DECIDED (user, 2026-12-23): everything on `main`
   (monorepo, INV-03 native-only, the 2026-12-21 package and GP decisions), and
   the 2026-12-22 medium finding (`2F00` under R-MAC/R-ENC answers `6F00`) is
   fixed for v0.4.2, with a failing regression first.
2. **Candidate image.** DECIDED (user, 2026-12-23): a new normal `max_crypto`
   build from `main` after the last firmware change (after the `2F00` fix), with
   fresh empty-card evidence.
3. **Power removal.** DECIDED (user, 2026-12-23): rerun the real power-removal
   test on Windows (three cuts, as for `6efec0c0`) on the candidate. The native
   OwnerPIN retry/update paths are what it guards. No waiver.
4. **Windows scope.** DECIDED (user, 2026-12-23): GP suite, feature checks
   (`run-features.ps1`) and the JCAlgTest support mode. The `all` run is not
   required.
5. **Redistribution of the imported API sources.** DECIDED (user, 2026-12-23):
   review the terms before `main` is pushed. An agent lists every imported file
   with an Oracle notice and what it is (API stubs, SDK code, kits); the user
   decides on publishing. Nothing is pushed until then. Inventory:
   [docs/reviews/oracle_notice_inventory_20261223.md](../../docs/reviews/oracle_notice_inventory_20261223.md).
   DECIDED (user, 2026-12-23, after the inventory): `javacard-api` goes back to
   a submodule (INV-03 API edits live in a fork); `rommask` and `os` stay
   in-tree. The imported API history must leave `main` before any push, which
   is a history rewrite: the method (filter or new history), the fork location
   and the rewrite itself each need the user's explicit go-ahead.
   Then (user, 2026-12-23): the API sources were converted to clean MIT stubs
   (`20261223-1600-api-mit-stubs`): no Oracle documentation text or notice
   remains in the tree, and the ROM mask is byte-identical. Earlier commits of
   the imported API history still hold the 2020 files, so whether to keep the
   submodule plan or the history rewrite is still open with the user.
   DECIDED (user, 2026-12-23): rewrite the history and keep the API in-tree
   (replaces the submodule plan). Done locally
   (`20261223-1700-api-history-rewrite`); the old history stays only on the
   local branch `backup/main-before-api-history-rewrite-20261223`, which must
   not be pushed (`migration/monorepo` and its worktree were deleted,
   `20261223-1745-remove-monorepo-branch`). A second rewrite removed the GlobalPlatform
   API javadoc from every commit as well (`20261223-1800-gp-javadoc-history`;
   backup `backup/main-before-gp-javadoc-rewrite-20261223`, also not to be
   pushed).
6. **Performance.** DECIDED (user, 2026-12-23): accept the layout-dependent
   symm timing (111–128 s, about ±8%) and state it in the notes. SRAM placement
   of hot VM code stays a TODO item for a later release.
7. **Deferred review items.** DECIDED (user, 2026-12-23): R042-1-4 (callback
   stack margin), R042-1-5 (receiver assignability in PIN and service natives)
   and the `6999` internal-error counter rise move after v0.4.2. They are not
   release gates.
8. **Linux candidate tests.** Done on `d39da9d8` (2026-12-23), all passing
   after the reruns; see progress.md `20261223-2030-v042-linux-candidate`.
   Windows runs are requested in EXT_REQUESTS `WIN-V042-CAND-20261223`.
10. **Fresh-clone build (work item 2).** Done 2026-12-23 on `eb19aacd`: a
   `--no-local` clone fetched both remaining submodule pins from their remotes
   (STM32CubeF4 skipped by `update = none`) and `./tools/build arm --profile
   max_crypto` passed with `ROM_NATIVE_CHECK:PASS errors=0`, using the main
   checkout's `.local-toolchain`. `fixture-path --verify` needs the locally
   provisioned Java Card kit, so it was verified in the main checkout instead
   (`FIXTURES:PASS files=111`). The user authorized the tag and push.
9. **Windows candidate runs.** GP suite, feature checks and JCAlgTest support
   mode passed on `4CDA5BC1B136E46A` (2026-12-23, progress.md
   `20261223-2040-v042-windows-results`). Power removal (decision 3) passed:
   `power-removal_20261223_204242`, three cuts (progress.md
   `20261223-2055-v042-power-removal`).

## Work to do (in this order)

### A. Independent of the decisions
1. **Release notes.** Draft `RELEASE_NOTES_v0.4.2.md`: title, changelog link
   `v0.4.1...v0.4.2`, what changed, known limits, compatibility and validation,
   and the default SCP03 key disclosure. Leave candidate hash and SHA-256 values
   as clearly marked placeholders. Do not invent evidence. State at least:
   - all built-in API methods are native C++ (INV-03); installed CAPs, method
     tokens and field layouts are unchanged;
   - the six extension packages are code-free placeholders at the same ROM
     index; which `GPSystem` members refuse and with which exception;
   - the monorepo layout: existing clones must deinit the three old submodules
     (or reclone) before checking out v0.4.2; see `choupi/SOURCES.md`;
   - symm timing depends on flash code layout, about ±8% between builds
     (decision 6);
   - carried-over limits from v0.4.1 that still hold (extended APDU limits,
     DAP RSA-1024 only, FN-DSA pre-standard, PUT KEY P1=00 replaces the keyset,
     transient heap fragmentation).
2. **Fresh-clone build.** From a fresh recursive clone of the pushed commit (or
   a local clone of it), confirm `./tools/build arm --profile max_crypto` and
   `./tools/fixture-path --verify` pass with only the remaining submodules. This
   checks that no step relies on the old submodule checkouts.
3. **Triage the 2026-12-22 daily review findings.** Add TODO entries with IDs.
   For the `2F00` finding add a failing regression first (AGENTS.md security
   rules), then fix it (decision 1). Recheck the uploaded-library OwnerPIN
   finding against the INV-03 re-entry and report it.
4. **Redistribution inventory (decision 5).** List every file under
   `choupi/` with an Oracle or OTN notice, its origin and role, and whether the
   build needs it. Report to the user; do not push before the user decides.
5. **Evidence audit for each new behaviour.** For INV-03 (native dispatch,
   re-entry, refusing `GPSystem` members, placeholders) and the CAP-11 fix, list
   the rerunnable test, the token and image it ran on, and what is missing. Do
   not upgrade a status beyond the evidence. Do not set
   `applicability_reviewed: true` or any fix status.
6. **Host tests for the candidate scope:**
   - `tools/test-security-unit` (unit and VPCD tiers);
   - `tools/test-inv03-regression`, `tools/test-rom-native-check-negative`,
     `tools/test-native-index`, `tools/test-gp-system-vpcd`;
   - `test-exception-field-vpcd`, `test-gppro-*-vpcd`, `test-scp03-*-vpcd`,
     `test-pqc-*`;
   - the native check in all 8 profiles.
7. **Consistency.** Update README (release link, build-from-clone notes),
   docs/supported-profile.md, RELEASE_PLAN.md, TODO.md and .agent/HANDOFF.md
   to the real state. Run `tools/security-requirements check` and `dashboard`
   after any YAML edit, `./tools/fixture-path --verify`, and
   `./tools/check-step-metadata HEAD` before any push.

### B. After the user chooses scope and candidate
1. Build `./tools/build arm --profile max_crypto` from the chosen source with
   zero warnings and `ROM_NATIVE_CHECK` errors=0. Record profile, mode, UF2
   SHA-256 and CPLC. Normal mode only: telemetry, profiling and test hooks OFF.
2. `tools/test-no-debug-traces` must give `NO_DEBUG_TRACES:PASS` on the exact
   normal image. Check the effective flags and command scan.
3. Flash the empty-card UF2 (`tools/package-empty-card-uf2`, `tools/flash`).
   Identify the token by chip ID first. Physical identity check: match accepted
   by every runner, build-ID mismatch refused.
4. Offline `--tier all` and physical `--tier physical` (with
   `SIO_CROSS_AID_REVIEW_TEST=1`), the F-01 nested suite
   (`SIO_CROSS_AID_NESTED_TEST=1`), the 64/65-frame batch, and three clean-flash
   support-parity passes (about 3 h; required because API dispatch changed).
5. INV-03 physical checks on the candidate:
   - JCSystem transaction probe (cases up to 214, including OwnerPIN case 209),
     exception-field, RMI arrays, static offset and Descriptor class refs;
   - PQC vectors (`tools/test-pqc-pcsc`) and symm (`tools/test-symm-crypto-pcsc`,
     300 s budget; report the APDU span);
   - the PERSIST/OwnerPIN durability checks, since the retry paths are now
     native (`test-persistent-boolean-physical` and the OwnerPIN tear cases).
6. Feature checks carried from v0.4.1 on the candidate: GP suite (69), ext-apdu,
   ssd-dap, fndsa (471). Then reflash, because ssd-dap leaves the
   Mandated-DAP SSD.
7. Persistence: the OwnerPIN native paths touch retry-counter writes. Confirm
   `CHOUPI:FS_APDU` `sync_bytes`/`journal_bytes` are recorded in progress.md
   (INV-14); take acceptance evidence from the normal build.
8. Two tokens where possible (`07E74C5D7A038DEC`, `F42DD9D07D6D2B07`,
   `EE116F37C7E4A04E`), per-token evidence, ISD only after each run.

### C. External Windows test package (the user runs it; agents prepare it)
1. Build the package from the exact candidate with
   `./tools/package-maxcrypto-windows-test`. It refuses a non-normal build and
   records provenance and checksums. Keep the firmware UF2, empty-card UF2 and
   bundle SHA-256 values. Confirm the CAPs inside are the unchanged,
   hash-pinned, user-supplied ones.
2. Required Windows runs (decision 4): the GP suite (`-Modes gp`),
   `run-features.ps1` and the JCAlgTest support mode; the `all` run is not
   required. Also the real power-removal test, three cuts (decision 3).
3. Open a `WIN-...` entry in .agent/EXT_REQUESTS.md with the exact package, the
   token chip ID, how to run it and the closure conditions. Do not run Windows
   campaigns yourself.
4. When results return, run `tools/check-windows-results.py RESULT.zip` and
   record every `CHECK:` line, reader name, chip ID, firmware hash, CAP version
   and client hash in progress.md. Report failures plainly.

### D. Release artifacts
- Final release notes with the real candidate commit, UF2 and bundle SHA-256
  values and the Linux/Windows results. No TBD entries.
- The tag, the GitHub release and attached files are done only on the user's
  instruction. Pushing `main` (now the monorepo layout) needs explicit
  authorization.

## Hard constraints
- Hardware:
  - Every USB or PC/SC command uses host access on its first attempt
    (PICO_JCVM_HOST_USB_ACCESS=1). If host access is unavailable, stop hardware
    work and continue offline.
  - Identify the token by chip ID first (`lsusb -v -d 2e8a:0009`, iSerial).
  - Before any PC/SC use, check HANDOFF.md and run
    `pgrep -fa 'AlgTestJClient|jcalgtest-apdu-watchdog|tools/monitor'` as a
    separate command. Never run pcsc_scan.
  - Use the sudo helper only in the exact form and conditions AGENTS.md
    allows.
- Prohibited: picotool otp/erase, boot security/OTP/partition-table changes,
  writes outside the repository.
- Do not set `applicability_reviewed: true`, security "fix" status, or sign-off.
  Independent review and the release gate belong to the independent reviewer or
  the user. Record "awaiting independent review".
- The well-known SCP03 key ships and is disclosed in the notes (user decision
  2026-12-14). SP-GP-PROVISION is not a release gate.
- No full performance campaigns for baselines; use the recorded Windows/Linux
  measurements. Short perf checks (symm, PQC) are fine.
- Long runs: state the scenario, pass/fail criteria, stop condition and expected
  benefit, and prefer a focused test. Log the reason and result in progress.md.
- Do not start deferred scope (see TODO.md "Deferred work").
- Every pass or partial claim needs a rerunnable test, commit or archived log.

## Sign-off checklist (all must be true; the user or reviewer signs, not the agent)
- [x] Scope decided (decision 1, 2026-12-23).
- [ ] Release notes match the decided scope.
- [ ] `2F00` R-MAC/R-ENC fix with its regression, red before and green after.
- [ ] Imported API sources cleared for redistribution by the user (decision 5).
- [ ] Fresh-clone build and `fixture-path --verify` pass on the release commit.
- [ ] One exact candidate built, warning-free, `ROM_NATIVE_CHECK` errors=0,
      normal `max_crypto`, hash recorded.
- [ ] `NO_DEBUG_TRACES:PASS`; identity match accepted, mismatch refused.
- [ ] Offline `--tier all`, physical `--tier physical`, F-01 nested, 64/65 batch,
      three support-parity passes all pass on the candidate.
- [ ] INV-03 physical checks and OwnerPIN/PERSIST durability pass on the
      candidate image, with per-token evidence.
- [ ] GP suite and feature checks pass on Linux and Windows, and the Windows
      JCAlgTest support mode passes, on the candidate.
- [ ] Real power removal (three cuts, Windows) passes on the candidate
      (decision 3: no waiver).
- [ ] 2026-12-22 daily review findings fixed or listed as known limits.
- [ ] Independent review recorded for the CAP-11 fix, the INV-03 judgments and
      the carried-over security items; statuses set by the reviewer or user only.
- [ ] `security-requirements check` 0 errors, `check-step-metadata` PASS,
      `fixture-path --verify` PASS.
- [ ] Release notes final, no placeholders; tag and release done on the user's
      word.

## Deliverable
A final report with:
1. Done items, each with run ID, commit and evidence path.
2. Items still open and exactly who must act (user, independent reviewer, host
   access, Windows operator).
3. The changed files and the state of the worktree.
4. The remaining blockers before sign-off.
Update .agent/HANDOFF.md at the end.
