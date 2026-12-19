# v0.4 release plan

v0.4 hardens the v0.3 feature set on Pico 2 ARM. Keep the Java Card 3.0.5
baseline and the declared Java Card 3.2 PQC preview. Follow [SPEC.md](SPEC.md),
[SEC_SPEC.md](SEC_SPEC.md) and [AGENTS.md](AGENTS.md).

Claim work in [TODO.md](TODO.md) by existing ID. Only the P0 items and
release gate below are active. Check the [handoff](.agent/HANDOFF.md)
before hardware work. Evidence applies only to the tested image.
See [item 4](#release-gate--one-exact-candidate) for `36aa6d5a` and waivers.

- The GP listing and matcher guards, mismatched-UF2 regression, and timed
  INSTALL-budget oracle are implemented. The INSTALL-budget probe and scoped
  physical artifact identity checks passed on prior images. Repeat the
  identity gate on the exact release candidate.
- Direct foreign digest access has local VPCD and physical evidence for
  private denial, shared access and reset restore
  (`358f20c8`, corrected in `d88ae41c`). Independent review of the correction
  remains open. Same-CAP isolation, SIO, saved-root rollback, and frame/operand
  recovery have scoped evidence. The cold foreign-root read passes with and
  without GC on VPCD and on a clean-checkout physical image
  (`20261213-2330-dr10-clean-checkout`); independent `SEC_INV_005` review remains.

## P0 — Release blockers

1. [ ] **Physical test safety and evidence integrity.** Resolve December 13
   findings 2, 3 and 8 before the candidate campaign. Require successful GP
   listings before arming cleanup and before reporting final cleanup. Bind
   acceptance to the artifact actually flashed, including profile and mode.
   Require the INSTALL-budget oracle to distinguish a budget expiry from
   an unrelated refusal. Cover the failure cases in regression checks.
   [Daily review](docs/reviews/daily/2026-12-13.md#findings)
   - [x] Treat registry matcher errors as failures in `gp_require_absent`
     and `gp_cleanup_check`. Require an explicit no-match status before
     arming cleanup or reporting cleanup success. Add mocked invalid-pattern
     coverage for both paths. [Kimi review](docs/reviews/KIMI_REVIEW.md#c41d1d5d26dfd869ca7bfb1b223b67eed31c8163--physical-registry-guards)
   - [x] Verify on the release candidate that the physical identity check
     binds the measured UF2 digest to provenance and matches the running
     build ID and mode. The digest check and mismatched-file regression
     landed in `c3ba4cad`. Confirm that a mismatch prevents an acceptance
     record (hardware refusal observed on 22A9 with a deliberately
     mismatched `build/arm`, `20261213-2640-identity-mismatch-physical`, then 20 further
     `test-*-physical` wrappers refused likewise in
     `20261213-2730-identity-mismatch-wrappers`; the matching half still
     needs the designated candidate; 2026-12-15 (`20261215-2800-identity-check-observed`):
     on 22A9 the guard refused 9 physical runners with `token image identity ...` after
     `build/arm` was rebuilt for another token, and accepted the same 11 runners once
     the token was re-cycled to match, so both halves behave on the working tree
     (source `fe0576c5`, normal `max_crypto`); done on candidate `374264ef`, 2026-12-19: match accepted by all 26 runners and a build-ID mismatch refused, `20261218-2300-candidate-374264ef`). [Kimi review](docs/reviews/KIMI_REVIEW.md#b16b5ec3721464e32b59a4ec395dafe7246dc48c--running-image-identity)
2. [ ] **Applet isolation and reference lifetime.** Finish `REV6-A1`,
   `CTX-01/03`, `RV-47` and `DR-10-COLD-GC` for ownership, authorized SIO,
   foreign-context denial, library-static rollback, abort nullification
   including the separate SIO root-return slot, and cold GC with a foreign
   array as the sole durable root. Keep evidence scoped to the tested image.
   The user set `SEC_INV_001/002` to pass for `36aa6d5a`
   (`20261215-6100-sec-inv-001-002-pass`).
   [REV6-A1](TODO.md#rev6-a1) · [Firewall tasks](TODO.md#ctx-01) · [Daily review follow-ups](TODO.md#daily-review-follow-ups)
   - [x] Under `CTX-01`, add a direct foreign-context crypto API contract
     test for `externalAccess=true` and the corresponding private-object
     restriction (digest, checksum, cipher, signature, key agreement and initialized
     digest; `20261213-2345-ctx01-direct-contract`,
     `20261213-2410-ctx01-direct-contract-2`; physical 22A9 pass
     `20261213-2450-ctx01-direct-physical`). Verify the documented outcomes for both flag values
     separately from the existing SIO owner-context lifecycle test.
     [Kimi review](docs/reviews/KIMI_REVIEW.md#aa409ef769e9cce7185479f0cb4db88718e9c2eb--external-access-crypto-factories)
   - [x] Under `RV-47`, extend the saved-root abort regression to cover a
     matching explicit foreign owner, an unrelated owner with the same
     compact handle, and a committed root result that remains valid. The
     saved-root invalidation itself landed in `14ddcf1b`.
     [Kimi review](docs/reviews/KIMI_REVIEW.md#14ddcf1bbb2b73b6144afdf0fa1168567afc152f--root-sio-abort-invalidation)
   - **Tasks from the second independent review of `RTK3-G01`** (source
     review, nothing dynamically reproduced; IDs A-1..A-5 are the aggregate
     IDs in [the aggregate report](docs/review_rt_kimik3_20261213_code_aggreg_sonnet.md)).
     Do them in this order. Preserve all existing regressions.
     - [ ] **Regressions first** (A-5 done; A-3 case `807F00` is discriminating by itself (`20261215-1500-rtk3-a3-discrimination`): with the A-3 fix (`0b645a52`) reverted it fails with `85029000`, expected `85039000`, so the refusal bit is lost and the acquisition is not vacuous; it passes with the fix. Victim-state bit added (`20261215-1800-rtk3-a3-victim-state`): the service's retained Shareable is still set after the refused acquisition (`807F00` now expects `8507`); it holds both with and without the A-3 fix, so it guards against a future fix that clears the victim, it does not discriminate the current one; 2026-12-15 (`20261215-1400-rtk3-discrimination-check`): the A-1/A-2/A-4 library-frame cases `807F02`/`807F03` ARE discriminating, but only when the defences are reverted together: with the A-1 (`3544e3ab`) and A-2 (`b41481e2`) fixes both reverted `807F02` fails (`87019000`, expected `87039000`), and with A-4 (`8540692a`) reverted as well `807F03` fails too (`88019000`, expected `88039000`); with any one layer left in, they stay green, because the layers overlap. No colliding-handle decoy is needed. The Descriptor-mode run passes 21/0 on the current tree; VPCD only. Still open from this bullet: the A-3 handle-collision and victim-state assertions; A-3 red in `SIO_CROSS_AID_REVIEW_CASES=1 tools/test-sio-cross-aid-vpcd` (INS `807F00`, got `8502`, wants `8503`); the A-1 library-frame case (`807F01`) passes today, so it is a control only. Still open: a discriminating A-1/A-2/A-4 case needs a library-implemented Shareable plus a colliding handle, the Descriptor-mode run (`SIO_CROSS_AID_INCLUDE_DESCRIPTOR=1`) and the A-3 handle-collision/victim-state assertions.) Add failing tests under existing
       `SEC_INV_001/002/004/005` and FW/SHR IDs for A-1..A-4, and under
       `SPEC INV-14`/TX for A-5. Include handle-collision non-vacuity,
       unchanged-victim-state assertions, a positive sharing control and a
       follow-up legitimate use. **A-5 done (2026-12-14, red as intended):**
       `abort_restores_preexisting_array_promoted_in_transaction` and
       `legitimate_update_after_promoted_array_abort` in
       `tests/unit/persistent_transaction`; abort leaves byte 0 at the
       in-transaction value. A-1..A-4 still open. A-1 needs a library-frame SIO call in both
       Descriptor modes; A-3 needs a retained foreign Shareable returned
       through acquisition with a live interface-compatible colliding handle.
     - [ ] **A-1 + A-3: SIO identity at the boundary.** A-3 fixed 2026-12-14 (`20261214-2300-rtk3-a3-fix`, VPCD 35/13/1 pass, no hardware run). A-1 fixed (`20261214-2400-rtk3-a1-fix`): SIO marshalling and caller-owned return use the active applet; VPCD 35/15/1 in both Descriptor modes, no hardware run. A-2/A-4 independent hardening is still open: a blanket `setPersistentRef` check (explicit owner == static package requires active applet in that package) made every INSTALL fail with 6F00 in VPCD and was reverted, so static initialisation uses that path legitimately. Any check must exempt install-time initialisation. Landed in the bytecode path instead (`20261214-3000-rtk3-a4-putstatic-gate`): `bc_putstatic_a` refuses an explicit owner equal to the static's package when the active applet is in another package; the shared `setPersistentRef` and its install-time overload are untouched. A-2 hardening landed (`20261214-2600-rtk3-a2-gate`): array bytecodes gate on the active applet's package, matching the heap they resolve in. It has no separate red test because the mislabelled reference is only reachable through A-1; the A-1 cases cover it. A-1: marshal current
       references and normalize caller-owned returns with
       `getAppletPackageID()`, not `getCurrentPackageID()`
       (`bc_invoke.cpp:1411-1431,1515-1523`, `shareable_arguments.hpp`).
       A-3: consume the owner-qualified root return in acquisition and
       reject a non-current owner before server-heap resolution or proxy
       registration (`main.cpp:2481-2522`).
     - [x] **A-2 + A-4: owner and heap as one decision.** (2026-12-15, `20261215-2100-rtk3-a4-caller-audit`: every caller of `Static_Handler::setPersistentRef` audited. The explicit-owner overload has one caller, `bc_putstatic_a`, which has the A-4 gate (`8540692a`); the 3-argument overload has one caller, install-time static initialisation in `vm_cap_initialization.cpp`, which must not be gated by the active applet. A check inside the shared function would duplicate the gate and is the one that failed every INSTALL, so none was added. Reopen if a second explicit-owner caller appears or the reviewer wants the defence in depth anyway.) Array bytecodes
       must resolve an explicit package-owned reference in its owner's heap
       or require active-applet ownership (`stack.cpp:486-501`,
       `bc_array_access.cpp`). `Static_Handler::setPersistentRef` must
       require owner/heap agreement before the active-heap branch
       (`jc_static.cpp:377-380`). Do not loosen the stack gate alone.
       Keep library-static sharing (JCRE 3.0.5 §6.1.2) working.
     - [ ] **A-5: promotion during a transaction.** Primitive-array fix and regression landed 2026-12-14 (`20261214-2100-rtk3-a5-promoted-array-undo`); reference-array case added and red without the fix; reset/cold-restore and republish cases added and green (no durable root after abort; republish restores the pre-abort values); INV-14 flash metrics measured (`20261214-3400-rtk3-a5-flash-metrics`: sync_bytes=0, journal_bytes=256 for the applet-level abort case on 22A9; no pre-fix baseline). Applet-level case 208 added in `JCTransactionProbe` and covered on the emulator and on hardware. Restore the RAM
       before-image on abort for a pre-existing array promoted mid-transaction
       (the `shortcut:` in `jc_array.cpp:210-219`). Keep nulling of objects
       created in the aborted transaction. Cover primitive and reference
       arrays, reset, and a later legitimate update. Record
       `CHOUPI:FS_APDU` `sync_bytes`/`journal_bytes` in `progress.md`
       (INV-14).
     - **Acceptance scope** See [prior runs](.agent/archive/2026-12-16-task-dispositions.md#prior-rtk3-acceptance-runs) and item 4 for the current candidate.
       Open candidates from read-only subagent reviews (`20261214-3700-rtk3-subagent-review`), none confirmed, none changed: (1) `if_acmpeq/ne` in `bc_branching.cpp` still normalise `0xFF` with `getCurrentPackageID()`, so in a library frame a `0xFF` reference and the same object labelled with the applet package compare unequal; reachability unknown. Not changed: instance-field labels are stored by the receiver's package, so switching this comparison to the applet package could break equality for library receivers; a reproducer is needed first. Control `807F060000` (`8B039000`): a library frame comparing a client-owned instance field with the same array passed as an argument sees them equal, on the VPCD (18/18) and on 22A9 (17/17). The natural shape does not reproduce a divergence; shapes mixing two differently labelled references remain untried. (2) `putfield_a` and instance/array stores were not given the A-4 mislabel check; the finding concerned statics only. Control `807F050000` (`8A039000`) now shows a library-frame store into a client-owned instance field leaves the array readable by its owner on the VPCD and on 22A9; the cross-applet direction is now tested: `807F070000` (`8C019000`) shows the service applet gets a `SecurityException` reading the client's holder (and so its field) from the library static, on the VPCD (19/19) and on 22A9 (18/18). The leak is not reproduced; the case is green, not a red regression. (3) Sibling instances of one package: the same-CAP library-static suite is built on applets of one package sharing one context, and its step "sibling reader reads the writer's array and writes 33" (`8020330000` → `11229000`) passes on the VPCD and on hardware including the candidate, so a creator-owned handle does resolve correctly in the sibling; this candidate is considered covered unless the reviewer sees a different shape. (4) The A-4 check in `bc_putstatic_a` is untested for install-time and `<clinit>` writes by a context whose applet package differs. The install-time and library `<clinit>` writes are exercised by the VPCD suites that passed after the A-4 change (static-offset, load-only-static, same-cap-library-static, multipackage 48/48); no bypass has been shown, and no red test exists. By code inspection (2026-12-14) `Static_Handler::setPersistentRef` has two callers outside `jc_static.cpp`: `bc_putstatic_a`, which now carries the check and which every `<clinit>` and runtime reference write goes through, and CAP static-image initialisation in `vm_cap_initialization.cpp:114`, which stores an array the VM itself just created in a fresh heap from CAP bytes, with no attacker-supplied reference. So no separate install-time path exists to bypass; the reviewer should confirm this reading. A-3 control (server-created field-held Shareable still acquired) was tried and passes (`807F04`). Run the focused cases and the hostile multi-applet
       matrix on one identified empty-card normal `max_crypto` UF2 (INV-24/27).
3. [ ] **Fail-closed CAP admission and interpreter recovery.** Keep the
   Export static-field LOAD emulator case (`20261214-2800-capin01-export-e2e`).
   Require a failing regression before CAPIN-12 changes. Finish
   `CAPIN-01/03/04/12` and `RV-01/02/60` for LOAD/linkage, stored-CAP restore,
   nested caller state and malformed-input recovery. Check invalid operands,
   follow-up APDUs and cross-AID coverage against the candidate batch below. Review the existing scoped physical `RV-55` dependency
   closure evidence.
   [CAP tasks](TODO.md#cap-and-interpreter-safety) · [Review acceptance](TODO.md#open-review-acceptance)
   - [x] Under `RV-55`, assert that a rejected dependency cycle leaves
     the rejected package absent from the registry before the corrected
     LOAD and INSTALL. Keep the existing recovery check.
     [Kimi review](docs/reviews/KIMI_REVIEW.md#88edef26dbd39cc9a38f33e9674b162467c8c4ba--rv-55-dependency-regression-fixtures)
   - [First CAPIN-12 review, fixes C12-01 through C12-08 and development runs](.agent/archive/2026-12-16-task-dispositions.md#capin-12-first-review-and-development-runs).
     The clean VPCD tier on `fa5d1c44` passed 53/53 (`20261215-5600-vpcd-tier-final`).
     Diagnostic C12-03 INSTALL refusal and C12-04 failed LOAD each recorded
     0 sync bytes and 256 journal bytes (`20261215-3400-c12-03-hardware`,
     `20261215-3100-c12-04-flash-metric`). Preserve the normal-image evidence separately.
     - [ ] Keep F12-01 partial. The restart guard does not isolate the C12-04
       cleanup path (`20261215-4800-review-f12-01-restart`). Retain the
       uninjected failure paths and C12-07/08 hardware evidence gaps (SEC_INV_015/018).
       2026-12-18 (`20261218-1615-c12-04-uninjected-exhaustion`): one uninjected path now
       has a VPCD regression (library static-init exhaustion after the CAP-store write,
       red with the cleanup delete disabled). Still open: restart on that path, C12R2-D2/D3
       fault hooks, the store-to-delete power cut, and C12-07/08 hardware evidence (their
       regressions need test-hook builds).
     - [x] C12-09 reproduced on VPCD through the SIO lookup route and fixed in SIO
       argument marshalling (user decision 2026-12-18, `20261218-1440-c1209-lookup-route`;
       `807F080400` red `8D00`, green `8D01`). The retained-argument routes are refused by
       `instanceof`/`invokeinterface` on a foreign object, not by reentrancy. Awaiting
       independent review. The A-1/A-2/A-4 single-layer discriminating case remains open
       (needs a colliding live handle).
     - [x] **C12-12 (evidence only): cross-reference the older physical cache
       A/B** (`progress.md:33648-33680`, EE116F37C7E4A04E) in `TODO.md` CAPIN-12
       and state that it combines the CAP-view and field-offset cache changes.
       No firmware change. Done 2026-12-15 (`20261215-0900-capin12-cache-xref`).
     - Green controls the review recommends (no red test): C12-10
       `library_frame_client_field_store_remains_foreign_to_other_package`,
       C12-11 `install_static_image_and_clinit_reference_owner_gate`.
     - Not covered by the review: full `finishLoad` on the malformed
       Descriptor/StaticField CAPs, RP2350/physical runs of the AID cases,
       tear timing inside `finishLoad`, Descriptor-free Export semantics.
     - [Second review fixes and test records](.agent/archive/2026-12-16-task-dispositions.md#second-capin-12-review)
       cover C12R2-01 through C12R2-05 and F13-01/02. Preserve valid-CAP controls
       (JCAlgTest 30/0, multipackage 48/0, SIO 21/0 and Descriptor-free library/client).
       C12R2-D1 remains deferred for owner decision.

3b. [ ] **2026-12-16 review high findings H1–H3.** Implemented in `e8691074`,
   `a059023f`, `b2f74710` (firmware changed in `choupi/src/context.cpp` and `jni.cpp`).
   Implementation status only; independent review has not judged them.
   [Review](docs/reviews/daily/2026-12-16.md#findings) · [TODO](TODO.md#review-2026-12-16-high-findings-h1h3)
   - [x] H1 `~Context` clears the pending deletion request. `test-install-deletion-physical`
     failed on a reverted telemetry image and passed with the fix, also passing on a
     normal image (smoke only) on 22A9 (`20261216-1730-h1-install-deletion-regression`).
   - [x] H2/H3 both AID wrappers preflight every owned AID absent; reserved ISD/ROM LOADs are
     opt-in. Pass and abort path observed on 22A9 (`20261216-1800-h2h3-physical-run`).
   - [x] Reserved ISD/ROM/biometry LOADs refused `6A80` with the opt-in set, on empty-card
     22A9 with the fixed firmware (`20261216-1850-reserved-aid-loads-physical`). The unfixed
     path was not exercised.
   - [x] Interrupted `test-install-entry-nargs-physical` (SIGINT after the nargs2 LOAD) removed
     its packages, ended `FAIL` with exit 1, and left the 22A9 listing ISD only
     (`20261216-1930-interrupted-cleanup-physical`). The AID-namespace wrapper was not interrupted.
   - [x] Full security tiers on the H1 build (source `d8c20d36`, normal `max_crypto`, 22A9): offline
     `--tier all` 102/0/0; `--tier physical` 27/0/0 (`20261216-2030-h1-regression-suites`). A first
     physical run on a wrongly built `baseline` image failed 5 runners and is not evidence. This is
     not acceptance of a new candidate: no AC/PERSIST/Windows runs, no power removal.
   - [ ] Independent review of H1–H3.
   - [x] **User decision 2026-12-18: build a new candidate from HEAD** (AskUserQuestion,
     TODO_v0.4_finalization). It includes H1–H3, F-01, the RMI result-kind gate and the
     C12-09 fix. `36aa6d5a` stays tagged `v0.4-rc1`; its evidence does not transfer.
     Former item text: Decide with the user whether `36aa6d5a` stays the candidate. Its UF2 and evidence
     are untouched; its results do not transfer to a build of this source. Any new image
     needs its own acceptance repeats, and the user must be asked before power removal is
     reopened.

## Release gate — One exact candidate

4. [ ] **AC-01/02 and SP-RELEASE-EVIDENCE** — Obtain independent sign-off
   on the exact normal ARM `max_crypto` empty-card image of the new candidate built
   from HEAD (user decision 2026-12-18; designation recorded in `progress.md` once built).
   The `36aa6d5a` results below are history for v0.4-rc1
   (`20261215-5200-candidate-36aa6d5a-designated`). Keep the source, UF2 SHA-256,
   mode, profile, chip and reader together. Verify the warning gate, diagnostics
   exclusions (REV6-B5), GP cleanup and manifest parity against the pinned inputs.

   - **Candidate `fd15bd31` (v0.4), designated 2026-12-19**
     (`20261219-1100-candidate-fd15bd31`): firmware UF2 `cf285f77…6de3`, empty-card
     UF2 `83fec20e…7e29`, Windows bundle `96752630…6aed`, normal `max_crypto`,
     0 warnings, `NO_DEBUG_TRACES:PASS`. Offline `--tier all` 105/0; on
     07E74C5D7A038DEC (`01 00`) physical tier 26/0 (without `rollback-failure`,
     with the C12-09 review vectors), F-01 nested suite 11/11, 64/65-frame batch
     6/0, three clean-flash support passes (259/259 jc305, 19/19 jc32 PQC, ISD
     only), identity match accepted and build-ID mismatch refused. Windows:
     focused campaign passed on 4CDA5BC1B136E46A (`20261219-0909-windows-fd15bd31`;
     pqc, symmetric, all and reconnect modes not run). Real power removal:
     waived for `fd15bd31` (user decision 2026-12-19). Open: independent review
     of the F-01/RMI/C12-09/H1/H2 fixes and sign-off.
   - Superseded 2026-12-19: `374264ef` (`20261218-2300-candidate-374264ef`) passed the
     same Linux set; the 2026-12-19 review fixes (`fd15bd31`) changed firmware.
   - Superseded 2026-12-18: `29377f05` (`20261218-1800-candidate-29377f05`) passed
     the same Linux set, then the H1 follow-up (`374264ef`) changed firmware.
     Windows passed all six modes and both reconnect batches on `29377f05`
     (`20261219-0708-windows-29377f05`). This does not cover `374264ef`.
   - History, v0.4-rc1: Linux on 07E74C5D7A038DEC passed 25 physical runners, the 64/65-frame
     batch and three clean-flash support passes (`20261215-5400-campaign-36aa6d5a`).
     The run excluded `rollback-failure`. The descriptor-class-refs runner
     needed a locally built CAP absent from a clean checkout. The SIO review
     passed 18/18 and each support pass covered 259 jc305 and 19 jc32 rows.
   - Windows on 4CDA5BC1B136E46A completed 1,933 cases across two sessions
     and passed DELETE (`20261216-1246-windows-resume`). The user accepted
     the partial run before continuation. Focused DELETE and reconnect also passed.
   - Windows jc305 comparison and real power removal were waived and untested
     on this image. Ask the user before reopening power removal if firmware changes.
     [Older candidates and decisions](.agent/archive/2026-12-16-task-dispositions.md#candidate-history-and-staging-results)
     remain scoped to their original images.

   Publish the [rc1 notes](RELEASE_NOTES_v0.4.md) with the supported profile,
   verifier and firewall limits, educational-use warning and default key disclosure.
   SP-GP-PROVISION is outside the gate. See [AC-01](TODO.md#ac-01),
   [AC-02](TODO.md#ac-02) and the [release checklist](docs/security/release-evidence.md).

## Deferred until after v0.4

The remainder of [TODO.md](TODO.md) and the archived backlog is
deferred. This includes the persistence, native API and security validation items moved to
[TODO.md](TODO.md#moved-out-of-v04-scope-2026-12-13), full on-card bytecode verification (`ONCARD-BCV`),
named-parameter XDH and other new algorithm support, SDK naming changes,
speculative performance work, and unrelated emulator enhancements.
### Deferred from the second CAPIN-12 review (2026-12-15)

Source: `docs/review_capin12_fixes_kimi_20261215.md`. Not scheduled for v0.4;
disclose in the release notes where marked.

- **C12R2-D1 (Medium, INV-18, SEC_INV_018; review F12-04): a plain
  Descriptor-free GlobalPlatformPro LOAD bypasses the C12-02 type check and the
  C12-06 Export-coverage check.** Confirmed for an omitted Export field;
  initializer-type bypass is by source. Known limitation: plain `gp --load` drops
  the Descriptor and banning every such CAP would refuse valid libraries.
  **Needs a user decision**: accept as a documented verification boundary
  (then say so in `RELEASE_NOTES_v0.4.md`, C12-02/C12-06 are then "closed when a
  Descriptor is present") or design admission for the Descriptor-free case.
  Regression sketch `descriptor_free_static_metadata_admission_matrix`.
- **C12R2-D2 (Medium, INV-11/14, SEC_INV_010/019; review F12-05): a store failure
  returns before the cleanup in `CapLoadSession::finishLoad`.** Source only
  (`src/cap_load.cpp:1420-1443`, `src/cap_store.cpp:521-529`). Needs a store-failure
  fault hook. Regression `load_store_failure_after_valid_write_rolls_back` with
  immediate GET STATUS absence, then restart and retry.
- **C12R2-D3 (Medium, INV-11/14/22, SEC_INV_015/019; review F12-06): the cleanup
  ignores the result of `cap_store_delete_package`.** Source only
  (`src/cap_load.cpp:1440-1442`). Needs a delete-failure fault. Regression
  `load_publish_and_delete_failures_are_failure_atomic`. Also covers the open
  power-cut-between-store-and-delete variant noted in `20261215-4800-review-f12-01-restart`.
- **C12R2-D4 — moved into v0.4 and fixed 2026-12-18** (see item 3; `20261218-1440-c1209-lookup-route`).
  Original text: **(Low, INV-07; review F12-09): C12-09 "closed as unreachable" is
  unproven.** The review finds a source-feasible proxy-mediated C to S to C route
  through an L-implemented Shareable (`bc_invoke.cpp:1298-1444`, `stack.cpp:518-545`)
  that my fixture did not exercise. Treat the claim as unproven, not closed.
  Reproduce first with `sio_proxy_reentrant_library_if_acmp_all_modes`; no
  comparison change without a red test.

Retain existing evidence and external dependencies. Reopen deferred scope
when the user schedules it.
