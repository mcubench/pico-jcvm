# TODO: v0.4.2 finalization (agent task prompt)

Created 2026-12-23. This is a prompt for an implementation agent, modelled on
[TODO_v0.4.1_finalization.md](TODO_v0.4.1_finalization.md). It does not replace
[TODO.md](TODO.md) or [RELEASE_PLAN.md](RELEASE_PLAN.md); claim work there by
existing ID.

# Task: close the gaps before sign-off of v0.4.2 in pico2-jcvm

Working directory: /home/agentdev/projects/pico2-jcvm

## Startup
1. Read AGENTS.md, SPEC.md, SEC_SPEC.md, RELEASE_PLAN.md, TODO.md,
   .agent/HANDOFF.md, .agent/SESSION_CONTINUITY.md, .agent/QKB.md,
   [choupi/SOURCES.md](choupi/SOURCES.md) and
   [docs/plan_onlynative_inv03_20261220.md](docs/plan_onlynative_inv03_20261220.md).
   Follow AGENTS.md exactly. Only the user may change an invariant. On any
   conflict, stop and record it in .agent/EXT_REQUESTS.md.
2. Preserve existing uncommitted worktree changes. Do not commit or push unless
   the user asks. No destructive git commands.
3. Read the newest docs/reviews/daily/*.md. List its findings, and add them to
   the work below only if they are in v0.4.2 scope. Report out-of-scope findings
   and do not start them.

## Where things stand (facts to verify, not to trust)
- `v0.4.1` is tagged at `d58d1f50`. Its evidence is for candidate `47192cc2`
  (notes: [RELEASE_NOTES_v0.4.1.md](RELEASE_NOTES_v0.4.1.md); Linux offline
  112/0, physical 26/0 on `07E74C5D7A038DEC`, GP 69/69 Linux and Windows,
  feature checks, power removal waived by the user).
- On 2026-12-23 `main` was fast-forwarded to `migration/monorepo` (`6f3702ba`).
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
  - F42D merge image `7e8b4c6d`, normal `max_crypto`, empty-card UF2
    `4a8055e0…1a42` (`20261222-1130-merge-main-validation`): GP 69/0, symm
    2208/0, PQC 1350/0, JCSystem transaction 76/0, exception-field 35/0, RMI
    arrays, static offset and Descriptor checks.
  - Emulator: security unit 52/0, VPCD 59/1. The one failure,
    `install-failure-inventory-vpcd`, is fixed in `6f3702ba` (2/0).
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

## Decisions that belong to the USER (ask via AskUserQuestion first)
1. **What v0.4.2 contains.** Everything on `main` at the chosen commit (monorepo,
   INV-03 native-only, the 2026-12-21 package and GP decisions), or a subset.
   State whether the 2026-12-22 medium finding (`2F00` under R-MAC/R-ENC) must
   be fixed for v0.4.2 or listed as a known limit.
2. **Candidate image.** A new build from `main` at or after the last firmware
   change, with fresh empty-card evidence.
3. **Power removal.** AGENTS.md says to ask before reopening it when firmware
   changes. The firmware changed broadly: API dispatch, ROM layout, OwnerPIN
   retry paths now native. It was waived for `47192cc2`; ask again for the new
   candidate.
4. **Windows scope.** For v0.4.1 the GP suite and the feature checks were
   required and `run-all.ps1` was not. API dispatch changed for every built-in
   method, so ask whether a JCAlgTest support or `all` mode is required this
   time.
5. **Redistribution of the imported API sources.** `choupi/SOURCES.md` says the
   API notes refer to Oracle OTN terms, to be reviewed before redistribution.
   The release now ships those sources in the repository; the user decides
   whether that is acceptable (and the release-note wording).
6. **Performance.** Accept the layout-dependent ±8% symm timing as is, or plan
   hot VM code in SRAM (RAM cost; bss is 358 KB).
Work only on items that do not depend on these answers until they arrive.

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
   - carried-over limits from v0.4.1 that still hold (extended APDU limits,
     DAP RSA-1024 only, FN-DSA pre-standard, PUT KEY P1=00 replaces the keyset,
     transient heap fragmentation).
2. **Fresh-clone build.** From a fresh recursive clone of the pushed commit (or
   a local clone of it), confirm `./tools/build arm --profile max_crypto` and
   `./tools/fixture-path --verify` pass with only the remaining submodules. This
   checks that no step relies on the old submodule checkouts.
3. **Triage the 2026-12-22 daily review findings.** Add TODO entries with IDs.
   For the `2F00` finding add a failing regression first (AGENTS.md security
   rules), then fix only if decision 1 puts it in scope.
4. **Evidence audit for each new behaviour.** For INV-03 (native dispatch,
   re-entry, refusing `GPSystem` members, placeholders) and the CAP-11 fix, list
   the rerunnable test, the token and image it ran on, and what is missing. Do
   not upgrade a status beyond the evidence. Do not set
   `applicability_reviewed: true` or any fix status.
5. **Host tests for the candidate scope:**
   - `tools/test-security-unit` (unit and VPCD tiers);
   - `tools/test-inv03-regression`, `tools/test-rom-native-check-negative`,
     `tools/test-native-index`, `tools/test-gp-system-vpcd`;
   - `test-exception-field-vpcd`, `test-gppro-*-vpcd`, `test-scp03-*-vpcd`,
     `test-pqc-*`;
   - the native check in all 8 profiles.
6. **Consistency.** Update README (release link, build-from-clone notes),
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
2. Required Windows runs: the GP suite (`-Modes gp`) and `run-features.ps1`,
   plus whatever decision 4 adds.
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
- [ ] Scope decided (decision 1) and notes match it.
- [ ] Imported API sources cleared for redistribution (decision 5).
- [ ] Fresh-clone build and `fixture-path --verify` pass on the release commit.
- [ ] One exact candidate built, warning-free, `ROM_NATIVE_CHECK` errors=0,
      normal `max_crypto`, hash recorded.
- [ ] `NO_DEBUG_TRACES:PASS`; identity match accepted, mismatch refused.
- [ ] Offline `--tier all`, physical `--tier physical`, F-01 nested, 64/65 batch,
      three support-parity passes all pass on the candidate.
- [ ] INV-03 physical checks and OwnerPIN/PERSIST durability pass on the
      candidate image, with per-token evidence.
- [ ] GP suite and feature checks pass on Linux and Windows on the candidate.
- [ ] Power removal result or an explicit user waiver for this candidate.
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
