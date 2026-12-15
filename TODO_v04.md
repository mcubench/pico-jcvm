# v0.4 release plan

v0.4 hardens the v0.3 feature set on Pico 2 ARM. Keep the Java Card 3.0.5
baseline and the declared Java Card 3.2 PQC preview. Follow [SPEC.md](SPEC.md),
[SEC_SPEC.md](SEC_SPEC.md) and [AGENTS.md](AGENTS.md).

This file defines the active scope (release blockers and the release gate only; everything else was moved to
[TODO.md](TODO.md#moved-out-of-v04-scope-2026-12-13)) and priority order. Claim work by its
existing ID in [TODO.md](TODO.md) and check the [handoff](.agent/HANDOFF.md)
before using hardware. All open work outside the scope named here is deferred.
Status was reconciled on 2026-12-13 against local commits, the recorded
`origin/main` history and [progress.md](progress.md). Evidence on earlier
images remains scoped to those images.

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
     coverage for both paths. [Kimi review](KIMI_REVIEW.md#c41d1d5d26dfd869ca7bfb1b223b67eed31c8163--physical-registry-guards)
   - [ ] Verify on the release candidate that the physical identity check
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
     (source `fe0576c5`, normal `max_crypto`); still not shown on the designated image). [Kimi review](KIMI_REVIEW.md#b16b5ec3721464e32b59a4ec395dafe7246dc48c--running-image-identity)
2. [ ] **Applet isolation and reference lifetime.** Finish `REV6-A1`,
   `CTX-01/03`, `RV-47` and `DR-10-COLD-GC` for ownership, authorized SIO,
   foreign-context denial, library-static rollback, abort nullification
   including the separate SIO root-return slot, and cold GC with a foreign
   array as the sole durable root. Run the current-candidate physical
   controls and obtain independent judgment for `SEC_INV_001/002`.
   [REV6-A1](TODO.md#rev6-a1) · [Firewall tasks](TODO.md#ctx-01) · [Daily review follow-ups](TODO.md#daily-review-follow-ups)
   - [x] Under `CTX-01`, add a direct foreign-context crypto API contract
     test for `externalAccess=true` and the corresponding private-object
     restriction (digest, checksum, cipher, signature, key agreement and initialized
     digest; `20261213-2345-ctx01-direct-contract`,
     `20261213-2410-ctx01-direct-contract-2`; physical 22A9 pass
     `20261213-2450-ctx01-direct-physical`). Verify the documented outcomes for both flag values
     separately from the existing SIO owner-context lifecycle test.
     [Kimi review](KIMI_REVIEW.md#aa409ef769e9cce7185479f0cb4db88718e9c2eb--external-access-crypto-factories)
   - [x] Under `RV-47`, extend the saved-root abort regression to cover a
     matching explicit foreign owner, an unrelated owner with the same
     compact handle, and a committed root result that remains valid. The
     saved-root invalidation itself landed in `14ddcf1b`.
     [Kimi review](KIMI_REVIEW.md#14ddcf1bbb2b73b6144afdf0fa1168567afc152f--root-sio-abort-invalidation)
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
     - [ ] **Acceptance** (development-level physical pass 2026-12-14, `20261214-2700-rtk3-physical-review`: 22A9 normal max_crypto from the main checkout, 14/14 review vectors and the default SIO probe pass with cleanup; not a clean-checkout empty-card image, hostile multi-applet matrix not run). Candidate pass `20261214-3500-candidate-6efec0c0-physical`: clean checkout, empty-card normal max_crypto on 07E7, 20 security-tier runners and the 14 review vectors pass. Independent `SEC_INV_001/002` judgment still open.
       Open candidates from read-only subagent reviews (`20261214-3700-rtk3-subagent-review`), none confirmed, none changed: (1) `if_acmpeq/ne` in `bc_branching.cpp` still normalise `0xFF` with `getCurrentPackageID()`, so in a library frame a `0xFF` reference and the same object labelled with the applet package compare unequal; reachability unknown. Not changed: instance-field labels are stored by the receiver's package, so switching this comparison to the applet package could break equality for library receivers; a reproducer is needed first. Control `807F060000` (`8B039000`): a library frame comparing a client-owned instance field with the same array passed as an argument sees them equal, on the VPCD (18/18) and on 22A9 (17/17). The natural shape does not reproduce a divergence; shapes mixing two differently labelled references remain untried. (2) `putfield_a` and instance/array stores were not given the A-4 mislabel check; the finding concerned statics only. Control `807F050000` (`8A039000`) now shows a library-frame store into a client-owned instance field leaves the array readable by its owner on the VPCD and on 22A9; the cross-applet direction is now tested: `807F070000` (`8C019000`) shows the service applet gets a `SecurityException` reading the client's holder (and so its field) from the library static, on the VPCD (19/19) and on 22A9 (18/18). The leak is not reproduced; the case is green, not a red regression. (3) Sibling instances of one package: the same-CAP library-static suite is built on applets of one package sharing one context, and its step "sibling reader reads the writer's array and writes 33" (`8020330000` → `11229000`) passes on the VPCD and on hardware including the candidate, so a creator-owned handle does resolve correctly in the sibling; this candidate is considered covered unless the reviewer sees a different shape. (4) The A-4 check in `bc_putstatic_a` is untested for install-time and `<clinit>` writes by a context whose applet package differs. The install-time and library `<clinit>` writes are exercised by the VPCD suites that passed after the A-4 change (static-offset, load-only-static, same-cap-library-static, multipackage 48/48); no bypass has been shown, and no red test exists. By code inspection (2026-12-14) `Static_Handler::setPersistentRef` has two callers outside `jc_static.cpp`: `bc_putstatic_a`, which now carries the check and which every `<clinit>` and runtime reference write goes through, and CAP static-image initialisation in `vm_cap_initialization.cpp:114`, which stores an array the VM itself just created in a fresh heap from CAP bytes, with no attacker-supplied reference. So no separate install-time path exists to bypass; the reviewer should confirm this reading. A-3 control (server-created field-held Shareable still acquired) was tried and passes (`807F04`). Run the focused cases and the hostile multi-applet
       matrix on one identified empty-card normal `max_crypto` UF2 (INV-24/27).
       The independent reviewer or user sets `SEC_INV_001/002` status.
3. [ ] **Fail-closed CAP admission and interpreter recovery.** (2026-12-14: the 64/65-frame boundary and nested-caller abort pass on the clean-checkout empty-card candidate `6efec0c0` on 07E7 (`20261214-3800-candidate-frame-batch`); the Export static-field LOAD check now has an end-to-end emulator case, `20261214-2800-capin01-export-e2e`. What remains needs the designated candidate: the 64/65-frame, invalid-operand, follow-up-APDU and cross-AID batch. CAPIN-12 changes only with a failing regression.) Finish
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
   - Hardware pass of the CAPIN-12 firmware (`20261215-2200-capin12-physical`, source `fe0576c5`, 22A9DEAAA3D09795, normal `max_crypto`): `cycle choupi` PASS, 14 RTK3-G01 review vectors and the default cross-AID probe, malformed-CAP (36 images), same-CAP library-static, static-offset and cap-upgrade physical suites all pass with cleanup. Development token run of the working tree, not the designated candidate: this firmware is not `6efec0c0`, so item 4 still needs a designation and the full candidate campaign. The whole physical security tier (21 runners) then passed too (`20261215-2300-capin12-physical-tier`). **IN PROGRESS (Claude session, re-running the 15 host-access-skipped VPCD tests, no token used; do not start in parallel).** A clean VPCD tier run at HEAD is still open (my runs were invalidated or stopped; no result recorded). F12-02, F12-03 fixed and F12-01 restart guard added (`20261215-4700-review-f12-02-03`, `20261215-4800-review-f12-01-restart`); the VPCD tier at HEAD still needs a clean run (an earlier run was invalidated by PC VM rebuilds). VPCD security tier at `bb1c7601`: 34 pass, 0 fail, 15 skipped for `no_host_access` (`20261215-4600-vpcd-tier-head`); the 15 are not run. C12-01 instance-AID cases added to `tools/test-aid-namespace-physical` (`20261215-4500-c12-01-instance-physical`; hardware red without the INSTALL preflight, green with it). C12-05 now has a discriminating regression on PC and hardware (`20261215-4300-c12-05-regression`): `tests/integration/descriptor_duplicate_class_ref_vpcd_test.py` and `tools/test-descriptor-class-refs-physical` (JCAlgTest classes 4 and 7). The earlier `contract`-library mutations were refused by `valid_export_class_offsets` first. Windows bundle for HEAD `937e2c4e` packaged, NOT designated (`20261215-4200-kimi-fixes-review-prompt`); the user decides. Kimi review prompt for the fixes: `docs/prompts/kimi_capin12_fixes_review_goal.md`. Full physical security tier re-run on the final source (`20261215-4100-physical-tier-final`): 24 runners pass in three batches. (Superseded by `20261215-4300-c12-05-regression`.) C12-05 hardware case attempted and dropped (`20261215-4000-c12-05-physical-attempt`): two mutations of the cross-AID contract library's Descriptor (class 1 given class 0's reference; class 3 given class 1's, same shape) are refused `6A80` on hardware even with the C12-05 check reverted, so another validator catches them first and no wrapper could fail without the fix; C12-05 keeps its parser unit regression only. Rerunnable wrapper `tools/test-static-array-initializer-physical` for C12-02 (`20261215-3900-c12-02-physical`; hardware red without the fix, green with it). C12-06 omitted-Export-static-field case added to `tools/test-static-offset-physical` (`20261215-3800-c12-06-physical`; hardware red without the fix, green with it). Rerunnable wrapper `tools/test-aid-namespace-physical` for the C12-01 LOAD half (`20261215-3600-c12-01-physical-wrapper`; red without the fix, which also leaves reserved-AID packages on the card, green with it). Rerunnable wrapper `tools/test-install-foreign-applet-physical` added (`20261215-3500-c12-03-physical-wrapper`): red without the C12-03 fix, green with it, on 22A9. C12-03 reproduced and measured on hardware (`20261215-3400-c12-03-hardware`): loading the grafted Q and the client P through `RawLoadCodeProbe` (raw bytes, `sw=9000` each), P's `gp --create` is refused `0x6A80`, and its INSTALL reports `writes=4 write_bytes=8 elided=1 sync_bytes=0 journaled=1 journal_bytes=256` (diagnostic image, 22A9). The earlier refusal of Q (`20261215-3300-c12-03-metric-attempt`) came from the zip/GP loader route, not the VM. C12-04 flash metric MEASURED 2026-12-15 (`20261215-3100-c12-04-flash-metric`, diagnostic image on 22A9, source `00037af1` plus the diagnostic hooks): the final LOAD block that fails after the CAP-store write reports `writes=0 write_bytes=0 sync_bytes=0 journaled=1 journal_bytes=256`; the same block of a successful LOAD reports `writes=3 write_bytes=5 sync_bytes=0 journaled=2 journal_bytes=512`. C12-03's INSTALL refusal is still unmeasured (needs the hand-built library CAP loaded through GP). No flash-metric figure exists for a normal image, since only diagnostic builds print FS_APDU. Earlier (`20261215-3000-fs-apdu-scope`: `report_fs_apdu` in `ccid_device.cpp` runs only for applet APDUs through the VM, so GP LOAD/INSTALL never print `CHOUPI:FS_APDU`; the AGENTS.md metric needs new GP-path instrumentation as well as a fault hook, or an accepted alternative measure). Checked 2026-12-15 (`20261215-2500-flash-metrics-feasibility`): `CHOUPI:FS_APDU` is emitted only by the ARM `src/ccid_device.cpp`, so a PC profiling build cannot measure it. INV-14 flash metrics (`sync_bytes`/`journal_bytes`) are NOT measured for C12-03 and C12-04: C12-04's failure path fires only through the PC test hook `CHOUPI_TEST_FAIL_LOAD_PUBLISH_ONCE`, and C12-03's refused INSTALL needs the hand-built library CAP, which only the VPCD test generates (no hardware loader for it); a profiling-image measurement needs new tooling first: an ARM-side fault hook for C12-04 (the existing diagnostic `INS FD` fs-sync failure injection in `ccid_device.cpp` covers applet APDUs only, not GP LOAD, so it does not reach `finishLoad`), and a GP-loadable CAP of the hand-built library for C12-03 (`20261215-2400-capin12-flash-metrics-gap`). Not run on hardware: `aid-namespace`, `load-publish-failure`, `foreign-applet`, `token-entry` and `entry-argument-count` (VPCD or hook only), flash metrics.
   - **Tasks from the independent CAPIN-12 review** ([Kimi, 2026-12-14](docs/review_capin12_kimi_20261214.md),
     baseline `6efec0c0`; spot-checked 2026-12-15: C12-05 and C12-01 match the
     source, no `finishLoad` or hardware run). The review judges CAPIN-12 not
     closeable. For each item write the failing regression named in the review
     first, then fix, then confirm green. Preserve existing regressions. A fix
     changes firmware, so the candidate `6efec0c0` and its evidence are void;
     ask the user before reopening the designation and the accepted
     power-removal test.
     - [x] **C12-01 (Medium, confirmed, INV-11/13, SEC_INV_019): AID namespace
       collisions.** LOAD and INSTALL must refuse a package, instance or
       executable-module AID that equals a dynamic package/instance, ROM
       package or ISD AID, before any persistence. Regression
       `aid_namespace_collisions_vpcd_test.py` (instance/package, ISD, ROM,
       Applet-component AIDs); require unambiguous follow-up DELETE/SELECT.
       (`src/cap_load.cpp:1385-1396`, `src/cap_store.cpp:723-771`)
       Done 2026-12-15 (`20261215-0200-capin12-aid-namespace`): VPCD only, no
       hardware run. Executable-module AID duplicates across packages are not
       checked.
     - [x] **C12-02 (Medium, confirmed, INV-18, SEC_INV_018): static array
       initializer type vs Descriptor field type.** Refuse a `short[]`
       Descriptor field with a `byte[]` initializer (and boolean mutation).
       Regression `capin12_static_array_initializer_matches_descriptor_type`;
       require refusal, package absence and a following valid LOAD.
       Done 2026-12-15 (`20261215-0300-capin12-static-init-type`): VPCD and
       unit tests only, no hardware run. Primitive-typed Descriptor fields are
       skipped, so a primitive field over an initializer slot is not caught.
     - [x] **C12-06 (Low, confirmed, INV-18, SEC_INV_018): Export must cover
       every visible static Descriptor field.** Regression
       `capin12_export_static_fields_cover_descriptor` (reduce Export
       `static_field_count` 3 to 2) plus an end-to-end refused-then-valid LOAD.
       (`src/cap_constant_pool_validation.hpp:461-538`)
       Done 2026-12-15 (`20261215-0400-capin12-export-coverage`): VPCD and unit
       tests only, no hardware run. Primitive static final constants are not
       required in Export.
     - [x] **C12-05 (Low, confirmed, INV-18, SEC_INV_018): Descriptor to Class
       mapping must be one-to-one.** Regression
       `descriptor_class_refs_must_be_bijective_{21,22,23}` in
       `tests/unit/cap_parser/cap_parser_test.cpp`; fix with a seen-record
       bitmap in `descriptor_class_refs_match_class_records()`.
       Done 2026-12-15 (`20261215-0500-capin12-descriptor-bijective`): host
       parser tests and VPCD only, no hardware run. Implemented as a pairwise
       duplicate check on the (at most 255) references, not a bitmap.
     - [x] **C12-03 (Medium, confirmed 2026-12-15, INV-11/13, SEC_INV_005/019): INSTALL
       must reject a registered applet whose defining package differs from the
       installing package** and roll back both P and Q records. Build the
       two-CAP fixture first; regression
       `install_foreign_applet_package_vpcd_test.py`. If it does not
       reproduce, record that and close.
       Reproduced and fixed 2026-12-15 (`20261215-1600-capin12-foreign-applet`): see
       `tests/integration/install_foreign_applet_package_vpcd_test.py`. The route needs a
       hand-built LIBRARY CAP (no Applet component) that holds a concrete Applet subclass
       and exports it: an applet package may export only Shareable interfaces (LOAD refuses
       anything else, `valid_export_class_offsets`), and the converter will not build such
       a library. Before the fix P's INSTALL was accepted (9000); now it is refused
       (6A80) because `runtime_install_method` compares the registered applet's package
       with the installing one. VPCD only; no flash metrics, no hardware, no restart/SELECT
       check of the pre-fix state.
     - [x] **C12-04 (Medium, plausible, INV-11/13/14, SEC_INV_010/019):
       post-store LOAD failure must not leave a visible package.** Inject a
       failure right after `choupi_store_cap_package`; require GET STATUS
       absence, immediate identical retry success and absence after restart
       (`load_publish_failure_rolls_back_cap_registry_vpcd_test.py`). Record
       `sync_bytes`/`journal_bytes` in `progress.md` (INV-14).
       Done 2026-12-15 (`20261215-0700-capin12-load-publish-rollback`): one
       injected failure (before the publish transaction) on the PC VM with
       `CHOUPI_ENABLE_TEST_HOOKS=ON`; the other failure points (commit, sync,
       static init, exception) share the same cleanup but are not injected
       separately. No flash metrics measured, no restart check, no hardware.
     - [x] **C12-07 / C12-08 (Low, plausible, trusted-entry hardening, INV-22,
       SEC_INV_015/018): contain token-entry exceptions
       (`interpretor.cpp:228,337-340`) and enforce exact argument count on
       non-caller entry (`stack.cpp:149-181`).** No untrusted-CAP route was
       found; do them after the items above, or defer with a recorded reason.
       Regressions `interpretor_token_entry_exception_is_contained` and
       `noncaller_entry_rejects_argument_count_mismatch`.
       Fixed 2026-12-15 (`20261215-0800-capin12-entry-hardening`) WITHOUT the
       failing regressions: no APDU can supply a mismatched count or a bad
       token entry, so both need a harness that constructs `Interpretor`
       directly. C12-08's count rule is now a pure helper with six unit
       checks (`20261215-1100-capin12-entry-count-test`, in
       `tests/unit/stack_frame_guards`); they pin the rule, not the wiring in
       `Interpretor::run()`. C12-07 now has a failing regression
       (`20261215-1700-capin12-token-entry-test`): `tests/integration/token_entry_exception_test.py`
       through the test-hooks-only PC option `--test-token-entry P C M`; without the
       containment the process aborts (SIGABRT), with it `runtime()` returns 6F00.
       C12-08 wiring now has a failing regression (`20261215-1900-capin12-entry-count-wiring`):
       `tests/integration/entry_argument_count_vpcd_test.py` with the test-hooks-only env
       `CHOUPI_TEST_PROCESS_ONE_ARGUMENT=1` (one word instead of two to `Applet.process`):
       SELECT is refused with the check and returns 9000 without it. Open: SEC_INV_015/018
       evidence on hardware.
     - [ ] **C12-09 (Low, plausible, INV-07): `if_acmpeq/ne` normalises `0xFF`
       with `getCurrentPackageID()` in a library frame.** Reproduce first with
       `sio_reentrant_library_frame_if_acmpeq_own_array_aliases` (C to S to C,
       four opcodes, both Descriptor modes, with controls). Do not change the
       comparison without a red test; it overlaps candidate (1) of
       `20261214-3700-rtk3-subagent-review`.
       Looked at 2026-12-15 (`20261215-1000-capin12-c1209-scoping`), not
       started: the reproducer needs a new Java fixture (client C passes its
       array to service S, S calls a Shareable method implemented in a library
       and passes the array back) on top of `tests/integration/sio_cross_aid_vpcd_test.py`.
       `tools/test-sio-cross-aid-vpcd` refuses to run without the USB host-access
       marker although the Python test itself only uses VPCD over TCP; running
       it directly is host-only. Unclaimed.
       Fixture survey 2026-12-15 (`20261215-1200-capin12-c1209-fixture-survey`):
       `tests/fixtures/local/sio_cross_aid_fixture` already has the pieces for
       the non-reentrant shape (`LibPeekImpl` in the contract library,
       `Holder`, control `807F06`, client-implemented `ClientEcho`). The
       missing shape is a client-exposed Shareable implemented by the library
       (`new LibPeekImpl()` returned from the client's
       `getShareableInterfaceObject`) that the service calls with the client's
       array while also holding the client's `Holder`, so the library frame
       compares an argument (client-labelled) with a field load (`0xFF`).
       That needs a new `LibPeek` method plus edits to `ClientApplet` (1275
       lines), `ServiceApplet` (1228 lines) and `Probe`, and a new INS in
       `sio_cross_aid_vpcd_test.py`. The same fixture is what the open A-1/A-2/A-4
       "discriminating case" in P0 item 2 needs, so build it once for both.
       Built and run 2026-12-15 (`20261215-1300-capin12-c1209-unreachable`): the
       reentrant shape is not reachable. A client passes a library-implemented
       Shareable (`LibPeekImpl` holding the client's array in a field) to the
       service with `keepClientShareable`; the service's later call into it
       while the client is on the call stack raises `SecurityException`, with
       the client's array and with `null` alike (cases `807F080000`/`807F080100`,
       green controls, VPCD only). Acquiring it by `getAppletShareableInterfaceObject`
       returns null for the same reason. So C12-09 is closed as unreachable
       through these routes; a route where the client is not on the stack but
       the service still holds a client-labelled array was not found. The
       fixture did not yield the A-1/A-2/A-4 discriminating case, which stays
       open.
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
     - [ ] **Second CAPIN-12 review: confirmed findings** (Kimi, adversarial,
       `docs/review_capin12_fixes_kimi_20261215.md`, reviewed `65a036d2`; IDs
       `C12R2-nn` avoid the clash with the first review's `C12-nn` and the
       shorter GPT-6.3-Astra review's `F12-nn`). Each was reproduced by execution
       in the review; none has been checked by this session yet. Write the
       failing regression first, then the fix; keep valid-CAP controls
       (JCAlgTest 30/0, multipackage 48/0, SIO review 21/0, a valid
       Descriptor-free library/client) green.
       - [x] **C12R2-01 done `20261215-5100-c12r2-01-rom-aids` (Medium, INV-11/13, SEC_INV_019; review F12-02): resident
         ROM AIDs are missing from the reserved set.** Renaming the tables package
         to the resident `javacardx.biometry` AID `A000000062020202` loads (`9000`).
         My C12-01 `aid_is_reserved` is a hand-kept list. Derive the reserved set
         from every resident ROM header AID and alias (public and private,
         version-independent). Regression
         `aid_namespace_every_rom_header_aid_vpcd`, parameterised over every ROM AID.
       - [x] **C12R2-02 done `20261215-5300-c12r2-02-module-aids` (Medium, INV-11/13, SEC_INV_019; review F12-01): duplicate
         executable-module (Applet component) AIDs are not refused.** Two packages
         with distinct package AIDs and the same Applet-component AID both load, GET
         STATUS `10` lists two identical modules, and both INSTALLs fail `6A88`.
         Refuse a module AID equal to another module, the ISD, a ROM AID or an
         existing instance before persistence. Regression
         `aid_namespace_duplicate_executable_module_vpcd`.
       - [x] **C12R2-03 done `20261215-5200-c12r2-03-type-base` (Medium, INV-18, SEC_INV_015/018; review F12-03): the
         C12-02 type check accepts a match at either type-offset base.** A
         consistent two-slot mutation (base 0 says `short[]`, base 2 says `byte[]`,
         initializer `byte[]`) loads. Pass the parser-selected base into
         `valid_static_array_initializer_types` in
         `src/cap_constant_pool_validation.hpp` instead of trying both. Regression
         `static_initializer_uses_parser_selected_type_base` (full LOAD, package
         absent after refusal, valid control).
       - [x] **C12R2-04 done `20261215-5400-c12r2-04-external-kind` (Low, INV-18, SEC_INV_018; review F12-08): an external
         Descriptor kind lets an Export field be omitted.** Omitting token 2 and
         changing its field-reference tag `00` to `80` loads. In
         `valid_export_static_fields_with_descriptor` do not treat an
         external or kind-inconsistent declaration of an exported class's own
         static field as permission to omit coverage. Regression
         `export_omission_cannot_hide_behind_external_kind` (`6A80`, no package,
         then a valid LOAD).
       - [x] **C12R2-05 done `20261215-5500-c12r2-05-install-nargs` (Low, INV-18/22, SEC_INV_015/018; review F12-07): the
         install entry accepts a method header with `nargs=4`.** LOAD and INSTALL
         both return `9000` (`nargs=2` is refused later with `6A80`). Check the
         install method's declared argument count before entry (`choupi/src/interpretor.cpp`
         install path, the VM supplies three words). Regression
         `install_entry_rejects_nargs_0_1_2_4`; add a method that reads slot 3 to
         see whether stale data is observable.
       - [x] **F13-01 done `20261215-5800-f13-test-fixes` (Medium, INV-22/27; review r3): `tools/test-install-entry-nargs-physical` counted any failing `gp --create` (timeout, transport error) as a refusal.** It now requires `0x6A80` in the output and fails otherwise.
       - [x] **F13-02 done `20261215-5800-f13-test-fixes` (Low, INV-18/27; review r3): `with_install_nargs` packed nibbles into an extended method header.** Extended headers now use separate `nargs` and `max_locals` bytes; `install_entry_nargs_vpcd_test.py` runs an identity/rewrite self-check for both forms (red on the old helper, green now).
       - [x] Hardware (done with each task, see their records): add the new refusals to the matching physical wrappers
         (`tools/test-aid-namespace-physical`, `test-static-array-initializer-physical`,
         `test-static-offset-physical`) once the PC regressions are red/green.

## Release gate — One exact candidate

4. [ ] **Run `AC-01/02` and `SP-RELEASE-EVIDENCE`.** (**2026-12-15: the user designated `36aa6d5a` as the release candidate** (Windows bundle `build/external-tests/pico-jcvm-max_crypto-arm-pico2-36aa6d5a_20261215.zip`, `20261215-5200-candidate-36aa6d5a-designated`). It supersedes `6efec0c0` and `65a036d2`; the evidence below this note was gathered on `6efec0c0` and must be repeated on `36aa6d5a`, and the Windows mixed performance run `all_20261215_132847` (1,388 of 1,933 measurements, interrupted by a host shutdown) is accepted as sufficient by the user (2026-12-15, `20261215-5700-partial-all-accepted`); the remaining Windows items for `36aa6d5a` (focused `delete` run, reconnect timings, full jc305 support comparison) are waived by the user (2026-12-15, `20261215-5800-windows-remaining-waived`; not run on that image); real power removal is waived for `36aa6d5a` by the user (2026-12-15, no evidence exists for that image; do not list it as an open gate). 2026-12-14: the diagnostics exclusions and fixture integrity pass on the working candidate `6efec0c0`, `20261214-3900-candidate-diagnostics`. Three clean-flash Linux PC/SC support passes (jc305 comparison with the PQC skip flags plus jc32 PQC check) passed on the candidate token (`20261214-4000-candidate-linux-support`, `20261214-4200-candidate-support-passes`); a further three consecutive clean-flash passes in one script also passed (`20261214-4500-candidate-b2b-passes`); the jc32 variant has no jCardSim reference by design, and the performance options were not run. Open: Windows PC/SC runs, real power removal (needs a person at the token), three consecutive clean-flash passes with complete support runs, and independent sign-off (`SP-GP-PROVISION` is not a gate, see below).) After blocking fixes land,
   designate a warning-free normal empty-card ARM `max_crypto` UF2. Record
   the source identity, UF2 SHA-256, profile, mode, chip and reader. Run
   three clean-flash ARM integration passes using the unchanged pinned
   clients and CAPs, covering Linux and Windows PC/SC, support and manifest
   parity, GP provisioning and cleanup, and repeatability after actual
   power removal. Verify the diagnostics exclusions on the exact image
   under `REV6-B5`. Shipping with the default SCP03 test keys is intended
   (user decision, 2026-12-14); `SP-GP-PROVISION` is not a release gate, and
   the notes only disclose that users may change the GP keys themselves.
   Obtain independent sign-off. Release notes are drafted in [RELEASE_NOTES_v0.4.md](RELEASE_NOTES_v0.4.md) with `TBD` fields for the
   candidate. Publish release notes with the supported
   profile, remaining verifier and firewall limits, and the educational-use
   and factory-key disclosures.
   [AC-01](TODO.md#ac-01) · [AC-02](TODO.md#ac-02) · [Release evidence](docs/security/release-evidence.md) · [v0.3 notes](RELEASE_NOTES_v0.3.md)

   Windows staging results returned on 2026-12-14 for `87f9b672` on
   `4CDA5BC1B136E46A`. The jc305 symmetric workload and focused DELETE,
   three cold USB reconnects, 19 jc32 PQC support rows, 33 PQC performance
   measurements and the JCMathLib shift check passed. The reconnect logs
   verify ISD availability after replug. Installed-state persistence and
   per-replug DF7E checks remain open. The Linux passes above used
   `6efec0c0`. The release gate still requires evidence on one designated
   UF2, including full Windows baseline support and manifest parity.
   [Windows staging evidence and exact UF2 hash](TODO.md#windows-staging-evidence-2026-12-14)

   **User decisions, 2026-12-14:** `6efec0c0` is designated as the release
   candidate (empty-card UF2 `3b696858…8f67`). The user says the independent
   review was the finished Kimi model session review (RTK3-G01), so there is no
   other reviewer; `SEC_INV_001/002` status stays with the user. The user runs
   the Windows and real power-removal tests on a Windows machine with the
   empty-card UF2 from the `6efec0c0` bundle
   (`build/external-tests/pico-jcvm-max_crypto-arm-pico2-6efec0c0_20261214-empty-card.uf2`).
   CAPIN-12 has no independent review yet; the review prompt for a Kimi
   session is `docs/prompts/kimi_capin12_review_goal.md`.

   **Returned for the candidate image so far:** the Windows focused DELETE run `delete_20261214_210037` on `4CDA5BC1B136E46A` passes the results checker (`20261214-5200-candidate-windows-delete`). The campaign `campaign_20261214_210031` adds three cold unplug/replug timings (309 to 366 ms to ISD SELECT `9000`, `20261214-5300-candidate-windows-campaign`); it has no per-replug DF7E record and the replugs ran after DELETE, so installed-state persistence across a power cut is not shown. No PQC support, full jc305 support comparison or mixed performance results are in the folder yet.

   **Decision (user, 2026-12-14): the power-removal test is accepted as success for `6efec0c0` and is not required again.** The failure described below stays recorded as unexplained.

   **Update:** a later run `power-removal_20261214_215454` passed three consecutive cuts with every check (`20261214-5900-power-removal-pass`), so the failure below is one board failure out of five cuts with the applet installed and was not reproduced; its cause is still unexplained.

   **Open observation, 2026-12-14 (`20261214-5700-power-removal-cut2-no-boot`):** in the first full `power-removal.ps1` run on the designated image, cut 1 passed all checks (applet and registry kept, `boot_count=1`, uptime 13,742 ms, chip reset `0x00010000`, `sw_error` 14), but after the second replug the board did not come back and its LED was not lit. The returned zip (`results/power-removal_20261214_214128.zip`) shows the reader missing for the full 300 s and afterwards (`Reader "Pico2 JCVM CCID 0" not found`); the user reports the LED is lit steadily instead of pulsing. In `src/reader_led.cpp` the LED is off in idle, pulses for 1.6 s every 10 s in reader mode and flashes for 120 ms per APDU, so a steady level suggests the PWM output froze, which would point at a hang; that is an inference from the source, not an observation. Cause unknown: host USB, or a cold-boot or early-run hang of the image. It must be triaged before the power-removal line is filled; a firmware cause would void this candidate.

   **Gap found 2026-12-14:** the Windows staging build `87f9b672` predates the
   RTK3-G01 A-1..A-5 firmware fixes (`3c173946`..`8540692a`) that the Linux
   candidate `6efec0c0` contains, so the Windows results do not cover the
   candidate. A Windows bundle for `6efec0c0` (same empty-card UF2
   `3b696858…8f67` that the Linux passes used) is packaged at
   `build/external-tests/pico-jcvm-max_crypto-arm-pico2-6efec0c0_20261214.zip`
   (ZIP SHA-256 `5634c360…2dcf0`; `20261214-4600-candidate-windows-bundle`).
   The Windows run on it, the full jc305 support comparison, per-replug
   DF7E checks and real power removal are the missing evidence. The
   alternative is to designate `87f9b672` and repeat the Linux passes on it,
   which would drop the A-1..A-5 fixes from the release.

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
- **C12R2-D4 (Low, INV-07; review F12-09): C12-09 "closed as unreachable" is
  unproven.** The review finds a source-feasible proxy-mediated C to S to C route
  through an L-implemented Shareable (`bc_invoke.cpp:1298-1444`, `stack.cpp:518-545`)
  that my fixture did not exercise. Treat the claim as unproven, not closed.
  Reproduce first with `sio_proxy_reentrant_library_if_acmp_all_modes`; no
  comparison change without a red test.

Retain existing evidence and external dependencies. Reopen deferred scope
when the user schedules it.
