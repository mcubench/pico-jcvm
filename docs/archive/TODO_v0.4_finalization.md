# TODO: v0.4 finalization (agent task prompt)

Created 2026-12-18. This is a prompt for an implementation agent. It does not
replace [TODO.md](../../TODO.md) or [RELEASE_PLAN.md](../../RELEASE_PLAN.md); claim work
there by existing ID.

# Task: close the implementable gaps for the v0.4 release in pico2-jcvm

Working directory: /home/agentdev/projects/pico2-jcvm

## Startup
1. Read AGENTS.md, SPEC.md, SEC_SPEC.md, RELEASE_PLAN.md, TODO.md,
   .agent/HANDOFF.md, .agent/SESSION_CONTINUITY.md and .agent/QKB.md.
   Follow AGENTS.md exactly. Only the user may change an invariant. On any
   conflict, stop and record it in .agent/EXT_REQUESTS.md.
2. Preserve existing uncommitted worktree changes (progress.md, docs/progress_*,
   tools/extract-progress-analysis.py, docs/reviews/daily/2026-12-18.md,
   docs/architecture_review_mythos52_20261216_opusreview.md). Do not commit
   or push unless the user asks. No destructive git commands.
3. Read docs/reviews/daily/2026-12-18.md. List its findings, and add them to
   the work below only if they are in v0.4 scope under RELEASE_PLAN.md.
   Report out-of-scope findings and do not start them.

## Context
- The tag `v0.4-rc1` (candidate `36aa6d5a`) predates firmware changes in
  choupi/src/{context.cpp,jni.cpp,main.cpp,jc_bytecodes/bc_return.cpp}.
  These are H1-H3 (e8691074, a059023f, b2f74710) and the F-01 nested-callback
  fix (d682f2e9). Evidence for 36aa6d5a does not transfer to this source.
- Which image is the candidate is the USER's decision (RELEASE_PLAN item 3b).
  Do NOT decide it, and do not start campaigns on a new candidate until the
  user answers. Ask via AskUserQuestion at the start with the options
  "keep 36aa6d5a and list the later fixes as post-rc1 changes" and "build a
  new candidate from HEAD". Work only on items that do not depend on the answer
  until then.

## Work to do (in this order)

### A. Independent of the candidate decision
1. **F-01 RMI path regression** (SIO-REENTRANT-CALLBACK, SEC_INV_001/002/008/012).
   Per AGENTS.md, add a failing regression first, confirm it fails with the
   `isRootFrame()` behaviour restored, then confirm it passes with the fix.
   Cover the RMI dispatcher in jni.cpp (the root-return slot read). Run it on
   VPCD. Record the run ID and results in progress.md and TODO.md.
2. **C12-09 discriminating case** (A-1/A-2/A-4). Find a route that makes it
   reachable, or document precisely why VPCD cannot reach it. Add a regression
   that is red without the fix.
3. **F12-01 / C12-07/08 gaps.** Add offline or VPCD regressions for the
   uninjected failure paths where this is possible. State clearly what stays
   open (SEC_INV_015/018) and do not upgrade any status beyond the evidence.
4. **Release notes.** Draft the final RELEASE_NOTES_v0.4.md (title, changelog
   link v0.3...v0.4, F-01 limits text, known limits, and the default SCP03 key
   disclosure). Leave the candidate hash and SHA-256 values as clearly marked
   placeholders until the candidate is decided. Do not invent evidence.
5. **Consistency.** Update RELEASE_PLAN.md, TODO.md and .agent/HANDOFF.md to
   match the real state. Run `tools/security-requirements check` and
   `dashboard` after any YAML edit, and `./tools/fixture-path --verify`.

### B. After the user chooses the candidate
- If "new candidate from HEAD":
  1. Build with `./tools/build arm --profile max_crypto` and fix every error and
     warning. Flash only after a warning-free ARM build.
  2. Verify the normal image carries no debug traces (`NO_DEBUG_TRACES:PASS`)
     and record the UF2 SHA-256, profile and mode.
  3. Run the physical identity check against this image: the match case must be
     accepted and the mismatch case refused (RELEASE_PLAN item 1).
  4. Run the offline `--tier all` and `--tier physical` security tiers, the
     64/65-frame batch, and the support-manifest parity checks per tests/README.md
     and docs/security/release-evidence.md.
  5. Prepare the Windows bundle and its run instructions. Do not run Windows
     campaigns yourself.
- If "keep 36aa6d5a": do not rebuild. List H1-H3 and F-01 as post-rc1
  changes in the notes, and update the plan accordingly.

## Hard constraints
- Hardware: every USB or PC/SC command uses host access on its first attempt
  (PICO_JCVM_HOST_USB_ACCESS=1, require_escalated if in Codex). If host access
  is unavailable, stop hardware work and continue offline. Identify the token by
  chip ID first (`lsusb -v -d 2e8a:0009`, iSerial). Check HANDOFF.md and run
  `pgrep -fa 'AlgTestJClient|jcalgtest-apdu-watchdog|tools/monitor'` before any
  PC/SC use. Never run pcsc_scan. Use the sudo helper only in the exact form
  and conditions AGENTS.md allows.
- Prohibited: picotool otp/erase, boot security/OTP/partition-table changes,
  writes outside the repository.
- Power removal: do not run or reopen it. Ask the user first if firmware changes.
- Do not set `applicability_reviewed: true`, security "fix" status, or sign-off.
  Independent review and the release gate belong to the independent reviewer or
  the user. Record "awaiting independent review" instead.
- Persistence changes: measure CHOUPI:FS_APDU sync_bytes and journal_bytes on a
  profiling build and record them in progress.md. Acceptance evidence comes
  from a normal build.
- Long runs: state the scenario, pass/fail criteria, stop condition and
  expected benefit, and prefer a focused test. Log the reason and the result
  in progress.md.
- Do not start deferred scope (see TODO.md "Deferred work").
- Every pass or partial claim needs a rerunnable test, commit or archived log.
  Report failures plainly (TEST:FAIL, FAULT, timeouts).

## Deliverable
A final report with:
1. Done items, each with run ID, commit and evidence path.
2. Items still open and exactly who must act (user, independent reviewer, host
   access).
3. The changed files and the state of the worktree.
4. The remaining blockers before the release gate (RELEASE_PLAN item 4).
Update .agent/HANDOFF.md at the end.
