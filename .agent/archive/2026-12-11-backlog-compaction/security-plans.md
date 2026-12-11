# Security plan tasks

Assessed 2026-12-10 against `fd3fdb7a`, the current requirements ledger, and
recorded test evidence. Product and security invariants govern this queue.
Use existing TODO IDs when listed below. New SP IDs cover work from the
documents that has no equivalent task in the main backlog. Status describes
the evidence available for triage. The independent reviewer or user sets
formal security status, and the user sets reviewed applicability.

The 2026-12-10 full host-access VPCD tier ran 36/36. The physical tier ran
12/12 on 22A9, including diagnostic rollback injection and cleanup back to a
normal image. That run supplies scoped regression evidence. A controlled
hardware power cut and final empty-card acceptance are still open. See
[progress](../../../progress.md#2026-12-10-handoff-preflight-parsing-fix-and-vpcd-tier-with-host-access-19-min)
and [physical tier](../../../progress.md#2026-12-10-physical-security-tier-on-22a9-9-min).

## Ready for agent pickup

- [ ] **SP-ADMISSION-MAP · BCV, CAP-32, FW-25, MECH-02, SEC_INV_018.**
  Build a verifier coverage map per applicable BCV requirement. Trace the
  current LOAD, INSTALL, restore, and dispatch checks through the supported
  CAP layouts. Cite a control and an existing test where available. Mark
  unverified controls and the distinction between trusted ROM and uploaded
  CAPs. The architecture and opcode inventory exist, but the per-BCV map
  and Tier T evidence do not. Feed the map to SEC-VAL / ONCARD-BCV for the
  subsequent design decision. Map: [admission-map.md](../../../docs/security/admission-map.md)
  (`20261210-2209-admission-map`); Tier T evidence remains open. [Architecture](../../../docs/security/architecture-security.md#1-verifier-decision)
- [x] **SP-SECURITY-DOCS · REV6-TRACKER / DR-10-PLAN.**
  Reconciled the remaining inventory and architecture discrepancies, the scoped
  legacy array upgrade and the natural-pressure evidence in
  `20261211-1408-security-docs-evidence`. Runtime gaps remain under their
  existing firmware tasks.
  Done in `20261210-2104-security-docs-labels`: the validation plan cites the v3
  baseline and SEC_INV_024; inventory G4/G13/G16 updated in `20261210-2105-inventory-g13-g16`. Architecture C8 and the OwnerPIN state row updated in `20261210-2106-architecture-c8-ownerpin`; C11 stays open (`OwnerPIN.check` is still ROM Java). C3, C5, C7 and G23 reconciled with the source in `20261211-0054-architecture-c3-c5-c7`. NVM-02 granularity and tear assumptions documented in `20261211-0055-nvm02-physical-memory`.
  Update the v2.0 label in the validation plan to the v3 baseline and correct
  its reset invariant reference to SEC_INV_024. Reconcile architecture C3,
  C5, C7, C8, C11 and inventory G4, G13, G16, G23 with the current source
  and evidence. In particular, keep the G4 restore gap, scope G13 to legacy
  unknown provenance, and distinguish ROM native migration from remaining
  API bodies. Check actual `NVM-02` durability granularity and wipe scope
  before editing. In DR-10-PLAN, preserve the 36/36 VPCD and 12/12 physical
  results and remove contradictory rerun/failure language that describes
  those checks as outstanding. Attach evidence, including the scoped ARM
  H05 fix and recoverable-allocation/validator limits. Leave status
  decisions in the tracker with the reviewer. [Testing plan](../../../docs/security_testing_plan_opus_20261207.md)
- [ ] **SP-REGRESSION-PROMOTION · TOOL-01/02, DEV.**
  Promote the existing fixed A1, B9, H07 and import-cycle checks and the
  bounded 21-case CAP, 12-case Descriptor and 22-case GP state-machine
  matrices into maintained wrappers. Base them on committed inputs after
  DR-09-BUILDERS, and keep the documented cases, positive setup controls,
  outcome assertions, and cleanup. Use expected rejection as the oracle
  for negative controls. Update `tools/test-review-regressions` to move
  already passing CAP package-method and stack-frame checks into normal
  coverage. H07 is promoted as `tools/test-h07-split-int-vpcd` in the VPCD
  tier (`20261211-0014-h07-wrapper`). B9 is promoted as
  `tools/test-b9-abort-nulling-vpcd` (`20261211-0016-b9-wrapper`; its RTK-02
  commit control changed with persistent foreign references in `eb9b946e`).
  A1 is promoted as `tools/test-a1-library-static-vpcd`
  (`20261211-0017-a1-wrapper`); import-cycle was already maintained as
  `tools/test-import-cycle-vpcd` (REV6-N2). The 22-case GP state matrix is
  `tools/test-gp-state-matrix-vpcd` (`20261211-0018-gp-state-matrix`); the
  21-case CAP matrix and 12-oracle Descriptor differential are
  `tools/test-capdiff-matrix-vpcd` (`20261211-0019-capdiff-matrix`). All
  named wrappers are in the VPCD tier; current-image ARM comparisons remain. (Review-regression moves done with probe 149, SIO review and load-only-static in
  `20261210-2113-review-regressions-promote`; randomness fixed in `20261210-2133-scp03-shared-rng`, 156/158 in `20261210-2200-athrow-iso-subclass-throwable`; the red list is now empty), and keep open legacy-state work explicit. Require reliable
  current-image comparisons where an existing host and ARM pair exists.
  [Testing plan items 2–8](../../../docs/security_testing_plan_opus_20261207.md#4-improvements-needed-most-important-first)
- [ ] **SP-RUNNER-AUTOMATION · DEV, TOOL.**
  **Blocked on fresh-checkout dependencies (2026-12-11).** All three
  configured submodule remotes refused their pinned revisions. See
  [PICO-JCVM-CUTOVER-20261130](../../EXT_REQUESTS.md#pico-jcvm-cutover-20261130--github-and-workspace-rename).
  The unit runner now prints the failed build’s output, and offline preflight
  acceptance passed (`20261211-1410-unit-bootstrap-evidence`).
  Automate the unit tier after verifying a clean checkout and generated
  headers. Restore meaningful failure output, run the preflight refusal
  tests and mixed-selection accounting, and make the `util-compare` oracle
  fail if the required generated header is absent. (Done: `20261210-2231-util-compare-header`.) Start with offline CI
  coverage. Keep the PC/SC and physical tiers under existing host and token
  coordination gates. A separate worktree or build output is needed for
  concurrent VPCD runs. Report supported and intentionally manual runners,
  including the two physical manual cases.
- [ ] **SP-SANITIZER-COVERAGE · INV-22, validation Step 7.**
  The bounded offline parser job is available through
  `tools/test-parser-sanitizers` (`20261211-1412-offline-parser-sanitizers`).
  It verifies the pinned fixtures and runs the CCID framing and routing,
  APDU parser, CAP parser and constant-pool checks with ASan and UBSan.
  Inventory existing sanitizer parser checks and both current mutation
  runners. Build an offline ASan/UBSan job with bounded deterministic
  coverage, starting with CCID/APDU parsing and then CAP parser/linker
  checks. Report scope, stable corpus identity, controlled return and
  next-valid-service assertions, sanitizer results, and remaining coverage.
  Add SCP03, interpreter and native-library targets incrementally as
  isolated defensive checks. Keep release-duration fuzz criteria in
  SP-RELEASE-EVIDENCE. [Validation plan](../../../docs/security/pico-jcvm_Security_Validation_Plan.md#phase-2--find-defects-automatically-highest-return)
  **Inventory (`20261210-2244-sanitizer-ccid`):** ASan+UBSan: `apdu_parser_fuzz`,
  `cap_instruction_boundaries` (100k-input fuzz), `cap_parser`, `pqc_backend`,
  `rmi_registry`, `stack_frame_guards`, the seven inline `tools/test-cap-*`
  bound checks, and now `ccid-rx-framing`, `ccid-apdu-route`,
  `ccid-progress-flow` and `short_apdu_test`, `vpcd-protocol`,
  `vpcd-session`, `scp03_keys`, and since `20261211-0020-ubsan-units` also
  `jcarray`, `native_ec_group`, `native_selftest`, `rsa_crt_fault` and
  `sensitive_buffer`. None: the other host units (GP, persistence,
  `apdu_context_test`). Interpreter and natives: `CHOUPI_PC_SANITIZE=ON`
  builds the PC emulator with ASan+UBSan, and `tools/test-pc-sanitize-vpcd`
  runs 11 VPCD runners on it (`20261211-0032-pc-sanitize`). Mutation runners:
  `tests/integration/cap_malformed_vpcd_test.py` (VPCD) and
  `tools/test-cap-malformed-physical`. The offline parser job does not run
  the target or the full emulator. VPCD protocol/session (ASan+UBSan) and `scp03_keys`
  (UBSan added) followed in `20261210-2246-sanitizer-vpcd-scp03`.
- [ ] **SP-NVM-RECOVERY-MODEL · TX-11, NVM, SEC_INV_010/022.**
  Snapshot repair now has a host cut check (`20261211-1414-nvm-interrupted-repair`).
  Inventory which persistent operations current host and diagnostic
  injection exercises cover. Use the existing host store and model checks
  to build a deterministic old-or-new committed-state and retry-state
  matrix, including interruption during recovery, transaction allocation,
  install/delete, non-atomic copy/fill, PIN retry charging and secure-channel
  state. Record which boundaries are modeled, genuine hardware gaps and
  any failed invariants. Coordinate INSTALL with DR-09-INSTALL and PUT KEY
  with REV6-B7 so each gap has one implementation owner. Matrix: [nvm-recovery-model.md](../../../docs/security/nvm-recovery-model.md)
  (`20261210-2304-nvm-recovery-model`); unmodeled: paired cuts during
  journal recovery, applet-level commit cuts, PIN charge/compare and GP-03 counter ordering.
- [ ] **SP-PIN-RESTORE-FAILURE · SEC-INTEGRATION-GP03 / SEC_INV_015/022.**
  Classic OwnerPIN sets the validated flag before restoring the try limit,
  while the native predecrement variant restores the limit first. Confirm the
  classic failure-state concern through the supported fault hook and normal
  positive controls. If confirmed, preserve durable precomparison charging
  and ensure a failed post-comparison restore cannot leave validation set.
  Coordinate with PROFILE-01 if the classic check is migrated to native code.
  Cite `20261203-1358-ownerpin-retry-review`; replace emulator stderr-only
  citations with client assertions where available. **Confirmed and fixed
  natively in `20261210-2237-ownerpin-restore-failure`**: a failed tries write
  clears validation (hook `--inject-ownerpin-restore`, red `e5000201`, green
  `e5000200`). Physical fault injection remains out of reach (PC-only hook).
- [ ] **SP-LEGACY-RECOVERY · CAPIN-01, REV6-N2 / REV6-D14.**
  The two retained RTK-07 image/sidecar pairs pass CRC checks. The archived
  three-package replay verifies independent inventory and cleanup
  (`20261211-1415-legacy-recovery-inventory`). H04 remains blocked on a
  provenance-verified installed state that reaches the earlier admission case.
  Inventory retained old-format stores, exact source and fixture hashes,
  and existing dependency checks. Check recovery and independent package
  inventory using valid archived states in an isolated host store. The
  historical cycle upgrade case is reported but its plan path is under
  `build/`. H04 still lacks a verified usable archived state. If inputs
  are missing, specify them as a prerequisite. Report evidence before
  proposing a legacy repair/deletion policy. Keep legacy array provenance
  under DR-09-ARRAY-LEGACY. [Campaign A phase 6](../../../docs/plan_review_rt_kimi_20261207.md#phase-6--fixed-import-cycle-regression-breadth)
- [ ] **SP-ENTROPY-INVENTORY · CLIB-02, CRY-05, PRV-01.**
  Map the source, seed, health-test, reseed and failure paths for exposed RNG
  APIs, native crypto and SCP03 across profiles. Verify the current
  `tools/test-randomness-sources` outcome and reconcile the existing failing
  CLIB-02 evidence with the actual raw, TRNG and DRBG paths. Return a
  grounded policy proposal for any routing change. Keep KAT failure handling
  in DR-09-KAT. Inventory and proposal: [entropy-inventory.md](../../../docs/security/entropy-inventory.md)
  (`20261210-2205-entropy-inventory`); the routing proposal awaits a user decision. [Aggregate C1/F3](../../../docs/review_claude_kimi_glm53_aggregated_20261206.md#p2-crypto-and-entropy-assurance)
- [x] **SP-CRYPTO-VECTORS · CLIB, CRY, validation Step 12.**
  Inventory existing negative and known-answer vectors for the supported
  profile. Fill gaps for applicable ECDH, ECDSA, RSA and padding APIs using
  pinned reviewed vectors and unchanged compatible upstream CAPs. Publish
  host coverage and scoped normal ARM outcomes with image identity. Keep
  statistical key-generation, leakage and timing claims separate and report
  their required evidence in SP-RELEASE-EVIDENCE. Inventory:
  [crypto-vectors.md](../../../docs/security/crypto-vectors.md) (`20261210-2310-crypto-vectors`).
  The four missing negative classes (ECDH peer points, ECDSA signatures,
  RSA padding, AEAD tags and nonce lengths) landed between
  `20261211-0004` and `20261211-0130-aead-nonce-lengths`. Peer-point classes also cover P-384/P-521 (`20261211-0140-ecdh-peer-p384-p521`). ECDSA negatives too (`20261211-0144-ecdsa-negatives-p384-p521`). Pinned Wycheproof P-256 ECDH/ECDSA subset and a DER
  strictness fix (`20261211-0200-wycheproof-p256-der`). P-384/P-521 Wycheproof in `20261211-0223-wycheproof-p384-p521`. AES-GCM Wycheproof in `20261211-0227-wycheproof-aes-gcm`. AES-CCM in `20261211-0233-wycheproof-aes-ccm`. AES-CBC in `20261211-0236-wycheproof-aes-cbc`. HMAC in `20261211-0243-wycheproof-hmac`. RSA PKCS#1 v1.5 signatures in `20261211-0319-wycheproof-rsa-sig`. RSA-PSS in `20261211-0339-wycheproof-rsa-pss`. RSA decryption in `20261211-0409-wycheproof-rsa-dec`. RSA padding vectors use one extended key-setup APDU per group and separate
  ciphertext APDUs. The normal ARM run passed 230 RSA decryption APDUs
  within 4,700 total checks and verified cleanup. See
  `20261211-1416-rsa-vector-evidence`.
- [ ] **SP-GP-PROVISION · GP-01, GP-02, PRV-01, INV-12.**
  **In progress (Codex, 2026-12-11).** Identify the release candidate and audit its provisioning evidence before reserving a token.
  Inventory the exact normal released image and linked inputs for test
  credentials outside the KTV boundary. On a coordinated empty-card
  candidate, verify supported GlobalPlatform tooling authenticates with
  the required factory credential, replaces it, authenticates with the
  replacement across restart, and refuses the superseded factory
  credential. Unit and historical physical evidence cover pieces. The
  current image and release inventory remain open. Check REV6-B7 before
  claiming interrupted-key replacement behavior. [GP-01 ledger](../../../security/requirements.yaml)
- [x] **SP-NATIVE-GUARDS · FW-10, FW-28, API-02.**
  Current host checks passed in `20261211-1422-native-guard-scope`.
  Review the residual candidates D3, D6, D7 of the aggregate against the
  current native dispatcher and wrapper generation. Verify type/owner
  and deselect guards in generated output, including legitimate
  subclasses and malformed internal metadata rejection. Report what is
  reachable in the normal product and which candidates merit defensive
  changes. Track caller-visible compatibility constraints before edits.
  **Review `20261210-2243-native-guards-review`:**
  - D3 statics: unreachable. The ROM API exports no non-constant public or
    protected static field, so every ROM class has `static_field_count` 0,
    and the existing INSTALL bound (`cap_load.cpp`
    `valid_export_member_token`) already refuses any external ROM
    StaticFieldref. No change.
  - D3 OwnerPIN natives: `RuntimeBridge` lives in `pico/jcvm/runtime`. That
    package is not in the import allowlist (`jc_import.cpp`
    `kPublicApiAids`), and `tools/build-cap-import-policy-fixture` covers
    it, so only ROM code reaches these natives. OwnerPINx natives are
    reached through dispatch on the implementation class. A class check
    would be defense-in-depth only; it must accept applet subclasses of
    `OwnerPIN`. Deferred.
  - D6: the `catch (...)` in `isUnstorableJcreReference` (`heap.cpp`)
    returns false only when `getActiveContext()` throws. That happens only
    outside applet execution (restore, install setup), which the code
    comment justifies. Failing closed there would break those paths. No
    change.
  - D7: new unit-tier `tools/test-jni-deselect-guards` requires the deselect
    guard after each of the 115 typed array fetches in the generated
    `jni.hpp`. It fails on a missing guard or a missing header.
    Object-typed arguments stay the natives' own responsibility. For the
    generic OwnerPIN bridge, instance resolution rejects null and array
    handles, and the input-array paths apply the deselect check themselves.
    The generated-array test does not assert class ancestry or ownership.
- [x] **SP-BOUNDED-STATIC-REVIEW · DEV, validation Step 6.**
  Queue refreshed through `5355fa16` in `20261211-1423-static-review-refresh`.
  Independent follow-up and scanner evidence remain separate.
  Build a requirement/family review list from the independent daily
  reviews and existing check inventory. Capture file and line evidence
  for renewed CCID/APDU, SCP03, loader, interpreter, firewall,
  persistence and cryptography review only where current source lacks a
  result. Verify the scope of any CodeQL/clang-tidy automation against
  the firmware wrappers before treating scan results as release evidence.
  List: [static-review-list.md](../../../docs/security/static-review-list.md)
  (`20261210-2340-static-review-list`): 12 unreviewed source commits by
  family; no scanner configured.
- [ ] **SP-RELEASE-EVIDENCE · SEC-VAL, validation Step 16 / v3 §25.**
  Checklist refreshed against the live ledger in
  `20261211-1424-release-evidence-refresh`. Exact-image evidence and policy
  decisions remain external prerequisites.
  Produce an exact-image release checklist backed by the live ledger.
  The current dashboard is a status rollup, not the complete release gate.
  Report evidence for the 24 checklist entries and the §25.1 policy and
  measurement gaps, including coverage, static analysis, sanitizer budget,
  tear totals, permitted fault simulations, timing and leakage. Cite
  already declared limits and request user values or approved residual
  risk for unset policies. Keep INV-27 acceptance separate from bring-up
  and diagnostic evidence. The ledger currently records zero passing
  fundamental invariants, 16 partial, four fail and four not assessed.
  [Dashboard](../../../security/DASHBOARD.md). Checklist:
  [release-evidence.md](../../../docs/security/release-evidence.md)
  (`20261210-2316-release-evidence`); policy values filed as
  `RELEASE-POLICY-VALUES-20261210`. Exact-image evidence waits for AC-02.
- [ ] **SP-REVIEWER-REGRESSIONS · validation Step 17.**
  **In progress (Codex, 2026-12-11).** Verify the handoff and independent reviewer access prerequisites.
  Propose access and ownership for independent held-out regression
  evidence. Keep implementation, test ownership and judgment distinct.
  No separate repository or CI job was found. Arrange repository access
  with the user before execution and record the evidence and revision
  reviewed. Proposal: [held-out-regressions.md](../../../docs/security/held-out-regressions.md)
  (`20261210-2316-held-out-proposal`); access filed as
  `HELD-OUT-REGRESSIONS-20261210`. [Validation plan](../../../docs/security/pico-jcvm_Security_Validation_Plan.md#phase-6--gate-and-keep-it-running)

## Waiting on a dependency or decision

- [ ] **SP-PHYSICAL-TEAR · PERSIST-01/02/03, DR-09-INSTALL.**
  A controlled switching rig, identified test token, allowed host access,
  and agreed restoration state are prerequisites. Campaign B and the
  later diagnostic rollback test do not close this. Until the rig is
  available, use SP-NVM-RECOVERY-MODEL and report the scope of watchdog
  recovery and test-hook evidence. [Campaign B3](../../../docs/review_rt_kimi_20261207_2.md#b3--physical-flash-tear-blocker)
- [ ] **SP-CONTAINMENT · HW-04/06, SEC_INV_014, validation Step 14.**
  Determine an independent stack/heap containment design and permitted
  diagnostic evidence before changing hardware protection. The ledger
  still reports HW-04 fail and the architecture records no MPU barrier.
  First document independence and shared dependencies. Changes in product
  scope or platform security require the user's decision. Independence
  analysis: [containment.md](../../../docs/security/containment.md)
  (`20261210-2315-containment-analysis`).
- [ ] **SP-SECURITY-POLICY · aggregate C2–C4/E1–E5.**
  Document existing nonce responsibility, legacy algorithms, and the
  remaining focused crypto checks. Request policy only for behavior that
  changes supported algorithms, provisioning/erasure guarantees, or
  verification architecture. Keep G12 no-quota as the recorded user
  decision and preserve the permanent GP-03 lock policy. Keep BOOTSEL,
  SWD, secure boot, OTP and physical key residue within the recorded scope.
  Record B10 as algorithm disable plus FAULT under the 2026-12-06 user
  decision. A whole-card halt or a different manifest contract requires
  a decision before implementing it. Notes:
  [security-policy-notes.md](../../../docs/security/security-policy-notes.md)
  (`20261210-2313-security-policy-notes`); decisions filed as
  `SECURITY-POLICY-DECISIONS-20261210`. [Fix plan decisions](../../../docs/fix_plan_review_20261206.md#4a-decisions-recorded-2026-12-06-user)

## Existing owners and source disposition

| Source | Disposition and destination |
| --- | --- |
| Validation Steps 1–3 | Ledger, dashboard, tool, agent rules and reviewed applicability exist. SP-SECURITY-DOCS and SP-RELEASE-EVIDENCE maintain their evidence. |
| Steps 4–6 | Architecture, check inventory and independent reviews exist. SP-ADMISSION-MAP, SP-SECURITY-DOCS and SP-BOUNDED-STATIC-REVIEW close the gaps. |
| Steps 7–9 | Partial. Existing host and ARM checks plus specific victim-state results establish bounded coverage. SP-SANITIZER-COVERAGE, SP-REGRESSION-PROMOTION and CTX-01 own the rest. |
| Steps 10–13 | Partial. SP-NVM-RECOVERY-MODEL, SP-PHYSICAL-TEAR, SP-CRYPTO-VECTORS and SP-GP-PROVISION. CCID power-off/reset belongs to JC-RESET-01 and the CCID external requests. |
| Steps 14–17 | Containment and assurance are open under SP-CONTAINMENT, SP-RELEASE-EVIDENCE, SP-REVIEWER-REGRESSIONS. Step 15 is a recorded scope decision, with release guidance tracked in SP-SECURITY-POLICY. |
| Testing plan items 1–4 | Unit suite restored by `7475d16b` and aggregate runner `f59a3cbd`. Remaining builders in DR-09-BUILDERS, maintained positive controls and wrapper promotion in SP-REGRESSION-PROMOTION. |
| Testing plan items 5–8 | Stale expected-fail candidates include fixed RTK-03 current records, targeted RTK-04/06, SIO H05, nested exceptions and OwnerPIN. SP-REGRESSION-PROMOTION and SP-LEGACY-RECOVERY. Physical routine exists and latest tier passed. Per-oracle physical coverage remains scoped. |
| Testing plan items 9–12 | Rig in SP-PHYSICAL-TEAR. Document unusable archived lifecycle comparison images under SP-LEGACY-RECOVERY. Aggregate unit/VPCD/physical tiers already exist. SP-RUNNER-AUTOMATION owns CI and oracle gaps. Allocation/validator coverage is partial under DR-09-ALLOC, REV6-B12, REV6-N3 and D12. |
| Testing plan items 13–16 | Better victim-state checks and maintained positive controls in SP-REGRESSION-PROMOTION, sanitizer coverage in SP-SANITIZER-COVERAGE, bounded variant checking by relevant firmware owner, and held-out coverage in SP-REVIEWER-REGRESSIONS. |
| Fix plan A1/B1–B4 | REV6-A1 targeted ARM pass, retain exact candidate coverage. REV6-B1 verification landed, DR-09-RSA-CRT owns hardening. REV6-B2 and DR-09-SELECT own declared return-kind coverage. REV6-B3 retains physical persistence and replacement evidence gaps. REV6-B4 install fixes landed, DR-09-INSTALL owns failure metrics and interruption scope. |
| Fix plan B5–B9 | REV6-B5/B6 carry release image diagnostics and physical CLA scope. REV6-B7 remains open for failed restore containment despite reported failure status. REV6-B8 has its focused unit check. REV6-B9/DR-10-COLD-GC retain physical nested and durable-root coverage. |
| Fix plan B10–B13 | DR-09-KAT, DR-09-ARRAY-LEGACY and DR-09-ALLOC cover open boundaries. REV6-B13 has scoped ARM and host evidence, remaining OwnerPINx and physical tear evidence follows SP-NVM-RECOVERY-MODEL / SP-PHYSICAL-TEAR. |
| Fix plan and aggregate D9–D14 | REV6-D owns D9/10/11/13 implemented checks and D12 host optimization with ARM timing still open. D14 RuntimeBridge import concern rejected in tested scope, H02 decision-gated under ONCARD-BCV, H04 evidence prerequisite under SP-LEGACY-RECOVERY. No duplicate fix task. |
| Aggregate C1–C4, D1–D8 | C1 in SP-ENTROPY-INVENTORY. C2–C4 in SP-SECURITY-POLICY and SP-CRYPTO-VECTORS. D1/D2/D4/D5 in SP-ADMISSION-MAP as an inventory of host-only legacy writers, Descriptor omissions, inert relocation and import exceptions. D3/D6/D7 in SP-NATIVE-GUARDS. D8 assessed as controlled failure, no new queue. |
| Aggregate E1–E6, F1–F7 | E1 in SP-CONTAINMENT; E2–E4 recorded user/residual policy; E5 in SP-ADMISSION-MAP and ONCARD-BCV; E6 in REVIEW-CCID-ABORT-20261206. F1/F2 in REV6-TRACKER, F3 in SP-ENTROPY-INVENTORY, F4/F5 in SP-SECURITY-DOCS, F6/F7 in SP-RELEASE-EVIDENCE. |
| Architecture C1–C11 | C1/C6 residual policy. C2 in SP-CONTAINMENT. C3 now has SCP03 failure and rate-limit evidence, C4/C5 implemented within tested scope. C7 current fail-closed policy remains subject to REV6-B7 recovery. C8 maps to G4/legacy. C9 recorded package-context model. C10 maps to G2. C11 has native PIN evidence, remaining ROM APIs under PROFILE-01. |
| Inventory G1–G12 | G1/G3/G5/G10 scoped fixes. G2/G9 assessed closed. G4 partial at restore, SP-LEGACY-RECOVERY. G6/G7/G11 mitigations and limitations in SP-ADMISSION-MAP. G8 in ONCARD-BCV. G12 recorded residual availability decision. |
| Inventory G13–G29 | G13 legacy residual in DR-09-ARRAY-LEGACY. G14/G15/G18/G21/G22/G24 have scoped fixes. G16/17/19/20/26/27 assessed limitations, recheck only through relevant BCV or native guard coverage. G23 is PROFILE-01. G25 addressed inherited Remote loading within tested scope. G28 and G29 map to REV6-B9 and DR-10-COLD-GC coverage. |
| Campaign A phases 0–7 | Evidence collection, historical experiments and restoration recorded. Residuals are current acceptance under REV6-A1/B9, DR-09-ARRAY-LEGACY, SP-LEGACY-RECOVERY and controlled recovery modeling. No replay task for the historical analysis campaign. |
| Campaign B B0–B9 | B0/B9 evidence and consolidation recorded. B1/B2/B4/B5 yielded scoped results, including the later H05 fix and open nested/lifecycle cross-products. B3 blocked on rig. B6/B7 have bounded matrices for promotion. B8 yielded implemented nested SIO, OwnerPIN and scoped return-kind fixes, with H02 decision and DR-09-ALLOC boundaries still open. |
| December 9 last-20 review #1–#8 and OwnerPIN concern | #1/#4/#5 in DR-09-KAT, #2 fixed by `14c7765d`, #3 disputed by the fix record and scoped in DR-09-INSTALL, #6 in DR-09-ALLOC, #7 in PLAN-DIAG-RELEASE, #8 in DR-09-ARRAY-LEGACY/DR-09-INSTALL. The OwnerPIN concern is SP-PIN-RESTORE-FAILURE. The later host-access run closes the skipped-tier evidence gap. [Review](../../../docs/security_review_kimi_last20_20261209.md) |
| December 8 synthesis prompts 1–10 | 1/2/4 scoped implementation and evidence complete. 3 now has nested SIO and cold GC fixes, with DR-10-COLD-GC open. 5 folds into DR-09-INSTALL, REV6-B7 and legacy recovery. 6 remains targeted acceptance. 7–10 route to admission mapping, entropy/provisioning, regression infrastructure and release/physical prerequisites above. |

The standing requirements and acceptance catalogue remain in
[requirements v3](../../../docs/security/Java_Card_VM_Security_Requirements_v3.md).
Source review and archived results informed this assessment.
