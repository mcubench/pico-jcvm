# v0.4 release plan

v0.4 hardens the v0.3 feature set on Pico 2 ARM. Keep the Java Card 3.0.5
baseline and the declared Java Card 3.2 PQC preview. Follow [SPEC.md](SPEC.md),
[SEC_SPEC.md](SEC_SPEC.md) and [AGENTS.md](AGENTS.md).

This file defines the active scope and priority order. Claim work by its
existing ID in [TODO.md](TODO.md) and check the [handoff](.agent/HANDOFF.md)
before using hardware. All open work outside the scope named here is deferred.
Status was reconciled on 2026-12-13 against local commits, the recorded
`origin/main` history and [progress.md](progress.md). Evidence on earlier
images remains scoped to those images.

- Exception allocation correction and independent re-review are complete
  (`3191ef67`, `aa17330a`). The fallback canary and exhausted-heap cascade
  passed, followed by 18 runtime checks on the normal image.
- The GP listing and matcher guards, mismatched-UF2 regression, and timed
  INSTALL-budget oracle are implemented. The INSTALL-budget probe and scoped
  physical artifact identity checks passed on prior images. Repeat the
  identity gate on the exact release candidate.
- Direct foreign digest access has local VPCD and physical evidence for
  private denial, shared access and reset restore
  (`358f20c8`, corrected in `d88ae41c`). Independent review of the correction
  remains open. Same-CAP isolation, SIO, saved-root rollback, and frame/operand
  recovery have scoped evidence. The cold foreign-root read returns `6F00`
  with and without GC after restart, so restored-root recovery remains open
  (`9a77d13c`).
- Offline cuts cover paired journals, applet commits, non-atomic writes,
  SCP03 failed-auth charging and the composed OwnerPIN presentation path.
  The legacy tag-copy guard passed its allocation regression. Physical tears,
  legacy-store coverage and coordinated CCID characterization remain open.
- KEM result invalidation passed 1,017 physical vectors (`1220bb14`).
  BasicService incoming-state checks and the jc305 extended-support matrix
  passed on prior normal images (`abd93330`, `2d444040` on `origin/main`).
  JavacardxSec has an 84-call VPCD pass. Candidate API reconciliation remains
  open.

## P0 — Clear release blockers

1. [x] **Exception allocation memory safety.** The
   `DR-12-THROW-RESERVE` first-throw ABI header fix passed canary and
   fallback-slot allocation, free, and reuse controls under memory pressure.
   Independent re-review accepted the correction.
   [Daily review finding 1](docs/reviews/daily/2026-12-13.md#1-high--first-exception-initializes-its-abi-header-before-the-static-slot-array)
2. [ ] **Physical test safety and evidence integrity.** Resolve December 13
   findings 2, 3 and 8 before the candidate campaign. Require successful GP
   listings before arming cleanup and before reporting final cleanup. Bind
   acceptance to the artifact actually flashed, including profile and mode.
   Require the INSTALL-budget oracle to distinguish a budget expiry from
   an unrelated refusal. Cover the failure cases in regression checks.
   [Daily review](docs/reviews/daily/2026-12-13.md#findings)
   - [x] Treat registry matcher errors as failures in `gp_require_absent`
     and `gp_cleanup_check`. Require an explicit no-match status before
     arming cleanup or reporting cleanup success. Add mocked invalid-pattern
     coverage for both paths. [Kimi review](KIMI_REVIEW.md#c41d1d5d26dfd869ca7bfb1b223b67eed31c8163--physical-registry-guards)
   - [ ] Verify on the release candidate that the physical identity check
     binds the measured UF2 digest to provenance and matches the running
     build ID and mode. The digest check and mismatched-file regression
     landed in `c3ba4cad`. Confirm that a mismatch prevents an acceptance
     record. [Kimi review](KIMI_REVIEW.md#b16b5ec3721464e32b59a4ec395dafe7246dc48c--running-image-identity)
3. [ ] **Applet isolation and reference lifetime.** Finish `REV6-A1`,
   `CTX-01/03`, `RV-47` and `DR-10-COLD-GC` for ownership, authorized SIO,
   foreign-context denial, library-static rollback, abort nullification
   including the separate SIO root-return slot, and cold GC with a foreign
   array as the sole durable root. Run the current-candidate physical
   controls and obtain independent judgment for `SEC_INV_001/002`.
   [REV6-A1](TODO.md#rev6-a1) · [Firewall tasks](TODO.md#ctx-01) · [Daily review follow-ups](TODO.md#daily-review-follow-ups)
   - [ ] Under `CTX-01`, add a direct foreign-context crypto API contract
     test for `externalAccess=true` and the corresponding private-object
     restriction. Verify the documented outcomes for both flag values
     separately from the existing SIO owner-context lifecycle test.
     [Kimi review](KIMI_REVIEW.md#aa409ef769e9cce7185479f0cb4db88718e9c2eb--external-access-crypto-factories)
   - [x] Under `RV-47`, extend the saved-root abort regression to cover a
     matching explicit foreign owner, an unrelated owner with the same
     compact handle, and a committed root result that remains valid. The
     saved-root invalidation itself landed in `14ddcf1b`.
     [Kimi review](KIMI_REVIEW.md#14ddcf1bbb2b73b6144afdf0fa1168567afc152f--root-sio-abort-invalidation)
4. [ ] **Fail-closed CAP admission and interpreter recovery.** Finish
   `CAPIN-01/03/04/12` and `RV-01/02/60` for LOAD/linkage, stored-CAP restore,
   nested caller state and malformed-input recovery. Batch the 64/65-frame
   boundary, invalid operands, follow-up APDUs and cross-AID SIO on the
   candidate. Review the existing scoped physical `RV-55` dependency
   closure evidence.
   [CAP tasks](TODO.md#cap-and-interpreter-safety) · [Review acceptance](TODO.md#open-review-acceptance)
   - [x] Under `RV-55`, assert that a rejected dependency cycle leaves
     the rejected package absent from the registry before the corrected
     LOAD and INSTALL. Keep the existing recovery check.
     [Kimi review](KIMI_REVIEW.md#88edef26dbd39cc9a38f33e9674b162467c8c4ba--rv-55-dependency-regression-fixtures)

## P1 — Finish hardening and evidence

5. [ ] **Persistence and session recovery.** Under `PERSIST-01/02/03`,
   `DR-09-INSTALL`, `REV6-B7`, `SP-NVM-RECOVERY-MODEL`,
   `SP-PHYSICAL-TEAR`, `SP-PIN-RESTORE-FAILURE` and
   `SEC-INTEGRATION-GP03`, finish paired journal/recovery cuts offline and
   verify actual power removal and controlled interruption for nested
   INSTALL, DELETE, transaction commits, OwnerPIN retry charging and SCP03
   key replacement. Verify session and transient clearing for supported
   reset and deactivation events (`SEC_INV_022/024`). Include the legacy
   migration allocation recovery from December 13 finding 5. Log profiling
   flash metrics separately from normal-image acceptance. Controlled cuts
   need a rig. Raw CCID ABORT needs coordinated USB/PC/SC access under
   `REVIEW-CCID-ABORT-20261206`.
   [Persistence tasks](TODO.md#storage-and-resource-acceptance) · [Security work packages](TODO.md#security-work-packages)
   - [x] Fix the CCID characterization verdict before the coordinated
     hardware run. Bound the worker delay, capture transfer and command
     completion times, and require observed overlap for an in-flight
     pass. Add an offline regression that rejects a transfer observed
     after command completion. Report bulk behavior only from separate
     bulk evidence or attribute it explicitly to source inspection.
     [Kimi review](KIMI_REVIEW.md#78c089576b82c5ea33d511a79ecc0bc2290047e8--ccid-characterization-harness)
6. [ ] **Native API and crypto regression work.** Under `PROFILE-01` and
   `API-01/03`, close the KEM SensitiveResult and BasicService state
   findings, inventory remaining executable Java API bodies and finish
   native API migration under INV-03, and complete JavacardxSec and
   physical extended-support reconciliation. Preserve the jc305 baseline
   and jc32 preview checks. Reuse scoped ML-DSA evidence and confirm on
   the candidate.
   [API and profile tasks](TODO.md#api-firewall-and-card-management) · [Daily review](docs/reviews/daily/2026-12-13.md#findings)
7. [ ] **Security validation and owner decisions.** Start ARM static analysis,
   parser coverage measurement, and release-scale fuzzing planning under
   `SP-SANITIZER-COVERAGE` and `SP-RELEASE-EVIDENCE`. Extend existing bounded
   evidence and record the security-check mutation gap. In parallel,
   resolve the verifier and attack-level claims, entropy routing,
   DES/3DES, secure deletion and release policy limits under
   `SP-SECURITY-POLICY` and `SP-ENTROPY-INVENTORY`. Coordinate independent
   held-out runs under `SP-REVIEWER-REGRESSIONS`. Clean-checkout automation
   under `SP-RUNNER-AUTOMATION` depends on reachable submodule pins.
   Track outstanding §25 evidence and obtain owner approval for scope and
   residual-risk decisions.
   [Release checklist](docs/security/release-evidence.md) · [External requests](.agent/EXT_REQUESTS.md)

## Release gate — One exact candidate

8. [ ] **Run `AC-01/02` and `SP-RELEASE-EVIDENCE`.** After blocking fixes land,
   designate a warning-free normal empty-card ARM `max_crypto` UF2. Record
   the source identity, UF2 SHA-256, profile, mode, chip and reader. Run
   three clean-flash ARM integration passes using the unchanged pinned
   clients and CAPs, covering Linux and Windows PC/SC, support and manifest
   parity, GP provisioning and cleanup, and repeatability after actual
   power removal. Verify the diagnostics exclusions on the exact image
   under `REV6-B5` and factory-key replacement under `SP-GP-PROVISION`.
   Obtain independent sign-off. Under `HOST-01`, finish the Windows
   baseline and packaged profile workflows and investigate the intermittent
   arrival timeout. The Windows mixed workload, DELETE and reconnect repeat
   already passed on `683cb68b`. Publish release notes with the supported
   profile, remaining verifier and firewall limits, and the educational-use
   and factory-key disclosures.
   [AC-01](TODO.md#ac-01) · [AC-02](TODO.md#ac-02) · [Release evidence](docs/security/release-evidence.md) · [v0.3 notes](RELEASE_NOTES_v0.3.md)

## Deferred until after v0.4

The remainder of [TODO.md](TODO.md) and the archived backlog is
deferred. This includes full on-card bytecode verification (`ONCARD-BCV`),
named-parameter XDH and other new algorithm support, SDK naming changes,
speculative performance work, and unrelated emulator enhancements.
Retain existing evidence and external dependencies. Reopen deferred scope
when the user schedules it.
