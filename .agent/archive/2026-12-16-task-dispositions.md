# December 16 task dispositions

Historical excerpts retain the instructions and observations of their dates. Later entries can supersede earlier ones. Use the [backlog](../../TODO.md), [release plan](../../RELEASE_PLAN.md) and [external requests](../EXT_REQUESTS.md) for current work.

## DR10 owner decision

### DR10-FOREIGN-ARRAY-POLICY-20261213 — Durable foreign entries in `Object[]`?

Created 2026-12-13. The cold foreign-root probe (`SIO_CROSS_AID_TEST_COLD_GC`)
returned `6F00` because `setPersistentField_Reference` deliberately persists a
volatile `Object[]` holding foreign references as null (commit `ec00a265`,
asserted by the `6A6E9000` check from `2f50699b`; QKB 2026-11-05: preserve the
persistent-array fail-closed policy). The DR-10 probe stores a client OwnerPIN
in exactly such an array and expects it to survive restart. The two
expectations conflict. This is a policy decision for the owner, not an agent
decision.

- Option A: persist foreign entries as owner-qualified aliases (as persistent
  arrays and instance fields already do). Original patch:
  `dr10-durable-foreign-array-entries.patch` (removed in a6bb3d61).
  With it the probe passes with and without GC on VPCD; the `6A6E9000` check
  must then be changed to expect the restored value.
- Option B: keep null-on-restore and move the probe to a foreign reference in
  an instance field. That path currently fails first because an SIO return of
  a foreign-owned object read from an instance field is rejected in
  `wrapShareableReference` (`bc_invoke.cpp`, SecurityException).
- [x] Owner decision 2026-12-13: Option A. Applied in step `20261213-2200-dr10-option-a`; the `6A6E9000` check now expects the restored array (`6A6F9000`). The patch file was removed after it was applied.

## Windows campaign on 683cb68b

### WIN-MAXCRYPTO-20261212 — ARM max_crypto Windows test package

Created 2026-12-12 18:03 CET. The normal empty-card ARM max_crypto image was
built from `683cb68b`. Use the
[Windows ZIP](../../build/external-test/pico-jcvm-max_crypto-arm-pico2-683cb68b_20261212.zip),
[ZIP checksum](../../build/external-test/pico-jcvm-max_crypto-arm-pico2-683cb68b_20261212.zip.sha256),
and [run instructions](../../build/external-test/pico-jcvm-max_crypto-arm-pico2-683cb68b_20261212/README.md).
Run the selected Windows campaign modes from the extracted package. Return the
campaign ZIP with the chip ID, exact reader name, firmware identity and any
failure logs. Offline package verification passed in progress step
`20261212-1801-windows-maxcrypto-package`.

- [x] Focused `delete` mode passed on chip `4CDA5BC1B136E46A`, reader
  `Pico2 JCVM CCID 0`. The pinned jc305 client completed the symmetric
  workload in 855 s with zero reconnects. GPPro uninstall took 4.061 s,
  the DELETE APDU returned `9000` in 1.186 s, and the final registry was
  ISD-only. DF7E stayed at boot count 1 and internal-error count 14.
  See the [returned archive](../../artifacts/results/windows-683cb68b-4cda-20261212/delete_20261212_180753.zip)
  and progress step `20261212-1827-windows-focused-delete`.
- [x] Cold reconnect passed all three ISD SELECT checks in 311.6, 254.9
  and 245.9 ms.
- [x] jc32 PQC support passed all 19 expected rows.
- [x] jc32 PQC performance completed all 33 measurements.
- [x] JCMathLib passed descriptor-preserving install and the expected
  BnShiftRight replay in 1.264 s.
- [x] The standalone symmetric workload repeated successfully in 855 s.
- [x] The full mixed `all` run completed in 20,281 s with 948 timing blocks.
  GPPro uninstall took 4.561 s and restored the ISD-only registry.
- [x] The focused reconnect repeat passed all three ISD SELECTs in 294.3,
  250.3 and 223.0 ms.

The planned campaign checks are complete. One combined run timed out in
the Windows device-arrival watcher before PC/SC polling. Its cause is still
open under HOST-01. See `20261213-0708-windows-campaign-close`.

The four additional ZIPs are in the [local evidence archive](../../artifacts/results/windows-683cb68b-4cda-20261212/).
See progress step `20261212-1902-windows-additional-results`.

## DR-10 diagnosis and owner decision

Independent `SEC_INV_005` review remains. Earlier note: diagnose
  the red restored foreign-root/PIN-state control, then finish cold-GC coverage.
  Extend physical coverage to a durable foreign array as the sole root for a
  native-session target. After cold restart and session initialization, verify
  coordinated collection before any read of the durable array element retains
  the target and its live state. Link the existing cold-GC unit and record the
  remaining persistent-root/indirect-graph physical coverage. The opt-in probe
  now preserves this scenario (`20261213-1655-dr10-cold-root-probe`): on normal
  07E7 both the GC run and no-GC control pass storage, cold restart and PIN
  validation but return `6F00` at the final foreign-root read. Diagnose restored
  root/native-session state first; the current result is not GC-specific.
  Diagnosis (`20261213-2130-dr10-cold-root-diagnosis`): the read fails
  before any GC because a volatile `Object[]` with foreign entries is persisted
  as null under the [previous policy](#dr10-owner-decision). With the policy bypassed two
  further defects appeared and are fixed: the reclaim scan kept only the
  foreign alias record, so the target body was erased
  (`persistent_inventory.cpp`), and the in-memory target was dropped and its
  RAM-only session state (validated flag) lost because cold foreign sources
  were not roots (`Context::visitRootReferences`). Owner chose option A
  (`20261213-2200-dr10-option-a`): foreign `Object[]` entries now persist as
  owner-qualified aliases. The cold probe passed with and without GC on VPCD.

## Windows staging on 87f9b672

Windows 11 Education build 26300, chip `4CDA5BC1B136E46A`, reader
`Pico2 JCVM CCID 0`. Staging source `87f9b672b9b45357`, normal empty-card
ARM `max_crypto` UF2 SHA-256
`55460fc869314cd1e2660cfc64e51316586ae4b8cec1603e9f0716636c376065`.
The [six returned ZIPs](../../build/external-tests/pico-jcvm-max_crypto-arm-pico2-87f9b672_20261214/results/)
passed ZIP integrity and the Windows results checker (`fail=0`). The
packaged checksums and repository fixture verification also passed.

- Pinned jc305 symmetric workload completed in 1,071 s in focused DELETE
  mode and 1,072 s standalone, with zero reconnects and zero interventions.
  GPPro uninstall took 4.318 s in the focused run. The card returned
  `9000` for DELETE in 1.252 s, and the registry returned to ISD-only.
- Three cold USB replugs reached ISD SELECT `9000` in 305.3, 240.4 and
  1,580.6 ms from Windows device arrival. The driver preinstall state was
  unknown. The reconnect archive contains no per-replug DF7E or applet
  persistence check.
- Pinned jc32 support reported all 19 expected PQC rows as supported.
  PQC performance completed 33 measurements in 100 s with zero reconnects,
  interventions or reported errors. JCMathLib returned the expected
  32-byte BnShiftRight result with `9000` in 1.389 s.
- DF7E boot count stayed at 1 and its internal-error count stayed at the
  setup value of 14 across each workload and the focused DELETE.

The full Windows jc305 support comparison and mixed performance campaign
remain open for this image. AC-02 still needs exact-candidate evidence.

## CTX-01 sibling fixes

- [x] **CTX-SIBLING-ACTIVE-INSTANCE · INV-19 (2026-12-13).** Fixed in `20261213-2935-sibling-active-instance`; awaiting independent review.
  After `JCSystem.getAppletShareableInterfaceObject` to a same-package sibling instance, the VM keeps the sibling as the
  active applet instance: `JCSystem.getAID()` then reports the sibling for later APDUs, and the next lookup passes the
  wrong caller AID (the second lookup returned null). Reproduced on VPCD with `SIO_CROSS_AID_TEST_NESTED_CALLBACKS=1`
  (`8060000000` gives `6C02`, expected `6C01`). Cause: in `choupi_vm_get_applet_shareable_interface_object`
  (`main.cpp`) the client-restore lambda latched after its first call, so the second restore, after the same-package
  server was re-activated to root its object, did nothing. The latch is gone. Regression: the nested-callbacks VPCD
  mode now checks the active instance before and after a sibling lookup and repeats the lookup (7/7; it was 6C02).
- [x] **CTX-SIBLING-SIO-INVOKE · INV-19 (2026-12-13).** Fixed in `20261213-2950-sibling-sio-invoke`; awaiting independent review. Cause: the `checkcast` on a sibling proxy (`bc_object.cpp`) activated the server sibling and never restored the client, so the proxy lookup in the invoke failed with a `SecurityException`. The helper now restores the running instance. Original report: calling a method through a same-package sibling's
  Shareable proxy (`805F000200` in the nested-callbacks mode) throws a `RuntimeException` (stage `6F76`) from the
  same-context branch of the SIO invoke (`bc_invoke.cpp`, `server_context == &context`). Not diagnosed: it may be a
  `SecurityException` from the argument-count or proxy checks. The agent review also noted that branch re-activates
  the client before the callee frame runs, so the callee would see the client instance. Needs a debug-build trace.
- [x] **CTX-SIBLING-CALLEE-INSTANCE · INV-19 (2026-12-13).** Fixed in `20261213-3030-sibling-callee-frame-restore`; awaiting independent review.
  A method called through a same-package sibling's proxy ran with the client instance active, so `JCSystem.getAID()` and
  new allocations used the client's AID and heap. Two causes: (1) the same-context SIO invoke restored the client as soon
  as the callee frame was pushed; a sibling call now records the caller's instance index in the callee `Frame` and
  `Stack::pop_Frame`/`unwindToDepth` re-select it, which also covers exception unwinding; (2) `choupi_vm_find_or_restore_applet_context`
  keyed the instance by the class applet AID, so the sibling reported `...0401`; it now uses the instance AID (the two are
  equal for single-instance packages). Regression: `805F000200` returns `6C02` and `8060000000` afterwards `6C01` in the
  nested-callbacks VPCD mode. Each `Frame` grew by two words.

## PROFILE-01 service and exceptions

- [x] BasicService.setStatusWord uses native dispatch. The physical Service
  probe passed incoming-state writes and null APDU handling (`20261213-1820-native-service-status`).

- [x] StringException, TLVException and UtilException constructors use native
  dispatch. The UtilException reason passed the physical RMI probe. String
  and TLV bindings have linked ROM evidence (`20261213-1817-native-utility-exceptions`).

- [x] The no-op RuntimeBridge constructor uses native dispatch
  (`20261213-1815-native-runtime-bridge`).

- [x] TransactionException and ServiceException constructors use native
  dispatch. Both reasons passed the physical RMI probe
  (`20261213-1812-native-service-tx-exceptions`).

## PROFILE-01 Cipher and Util

- [x] The empty Cipher and AEADCipher constructors use native dispatch.
  Cipher lifecycle and physical factory controls passed
  (`20261213-1825-native-cipher-constructors`).

- [x] Util.setShort uses native dispatch. The physical transaction probe
  passed capacity refusal, standalone writes and rollback, and the RMI
  probe confirmed the BasicService result (`20261213-1823-native-util-set-short`).

## API-03 prior runs

- [x] Retest the unchanged API 3.0.5 Service CAP on the normal native BasicService image. All 124 calls passed on EE11, and cleanup restored the exact starting registry (`20261212-2025-api03-service-results`).
- [x] Repair exact-reader selection in the API deploy wrapper. An absent reader is refused before deployment, and the normal EE11 exact-reader Service check passed 124 calls with cleanup (`20261212-2032-api03-reader-results`).
- [x] Run the pinned API 3.0.5 Core, Multi and Ext deploy scenarios on the normal ARM image. EE11 passed 277 calls and reported 14 documented unsupported cases. All three packages deployed and were removed, restoring the starting registry (`20261213-0702-api03-core-results`).
- [x] Check the pinned optional Javacardx, JavacardxExt and JavacardxInt deploy outcomes. On normal EE11, each CAP loaded, INSTALL returned the expected `6A88`, and rollback restored the starting registry (`20261213-0710-api03-optional-results`).
- [x] Run physical `ALG_SUPPORT_EXTENDED` with the pinned jc305 CAP/client. On normal EE11, all 8,626 row identities matched the reference and all 259 declared capabilities matched. The three `Cipher.getInstance` AES-CTR, AES-CBC and DES-CBC `PAD_NOPAD` rows returned yes. Cleanup restored the starting registry (`20261213-0733-api03-extended-results`).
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

## Candidate history and staging results

4. [ ] **Run `AC-01/02` and `SP-RELEASE-EVIDENCE`.** (**2026-12-15: the user designated `36aa6d5a` as the release candidate** (Windows bundle `build/external-tests/pico-jcvm-max_crypto-arm-pico2-36aa6d5a_20261215.zip`, `20261215-5200-candidate-36aa6d5a-designated`). It supersedes `6efec0c0` and `65a036d2`; the Linux campaign passed on one token (`20261215-5400-campaign-36aa6d5a`). The user accepted the partial Windows mixed run on December 15. The December 16 continuation completed all 1,933 cases across two sessions and passed DELETE (`20261216-1246-windows-resume`). The previously waived focused DELETE and reconnect checks also have passing evidence. The Windows jc305 comparison and real power removal remain waived and untested on this candidate. See [release notes](../../RELEASE_NOTES_v0.4.md) for the candidate-specific results. Independent sign-off remains separate.) After blocking fixes land,
   designate a warning-free normal empty-card ARM `max_crypto` UF2. Record
   the source identity, UF2 SHA-256, profile, mode, chip and reader. Run
   three clean-flash ARM integration passes using the unchanged pinned
   clients and CAPs, covering Linux and Windows PC/SC, support and manifest
   parity, GP provisioning and cleanup, and repeatability after actual
   power removal. Verify the diagnostics exclusions on the exact image
   under `REV6-B5`. Shipping with the default SCP03 test keys is intended
   (user decision, 2026-12-14); `SP-GP-PROVISION` is not a release gate, and
   the notes only disclose that users may change the GP keys themselves.
   Obtain independent sign-off. Release notes are drafted in [RELEASE_NOTES_v0.4.md](../../RELEASE_NOTES_v0.4.md) with `TBD` fields for the
   candidate. Publish release notes with the supported
   profile, remaining verifier and firewall limits, and the educational-use
   and factory-key disclosures.
   [AC-01](../../TODO.md#ac-01) · [AC-02](../../TODO.md#ac-02) · [Release evidence](../../docs/security/release-evidence.md) · [v0.3 notes](../../RELEASE_NOTES_v0.3.md)

   Windows staging results returned on 2026-12-14 for `87f9b672` on
   `4CDA5BC1B136E46A`. The jc305 symmetric workload and focused DELETE,
   three cold USB reconnects, 19 jc32 PQC support rows, 33 PQC performance
   measurements and the JCMathLib shift check passed. The reconnect logs
   verify ISD availability after replug. Installed-state persistence and
   per-replug DF7E checks remain open. The Linux passes above used
   `6efec0c0`. The release gate still requires evidence on one designated
   UF2, including full Windows baseline support and manifest parity.
   [Windows staging evidence and exact UF2 hash](../../TODO.md#windows-staging-evidence-2026-12-14)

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

## Second CAPIN-12 review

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

## C12-09 fixture scope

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

## CAPIN-12 first review and development runs

- Hardware pass of the CAPIN-12 firmware (`20261215-2200-capin12-physical`, source `fe0576c5`, 22A9DEAAA3D09795, normal `max_crypto`): `cycle choupi` PASS, 14 RTK3-G01 review vectors and the default cross-AID probe, malformed-CAP (36 images), same-CAP library-static, static-offset and cap-upgrade physical suites all pass with cleanup. Development token run of the working tree, not the designated candidate: this firmware is not `6efec0c0`, so item 4 still needs a designation and the full candidate campaign. The whole physical security tier (21 runners) then passed too (`20261215-2300-capin12-physical-tier`). **IN PROGRESS (Claude session, re-running the 15 host-access-skipped VPCD tests, no token used; do not start in parallel).** A clean VPCD tier run at HEAD is still open (my runs were invalidated or stopped; no result recorded). F12-02, F12-03 fixed and F12-01 restart guard added (`20261215-4700-review-f12-02-03`, `20261215-4800-review-f12-01-restart`); the VPCD tier at HEAD still needs a clean run (an earlier run was invalidated by PC VM rebuilds). VPCD security tier at `bb1c7601`: 34 pass, 0 fail, 15 skipped for `no_host_access` (`20261215-4600-vpcd-tier-head`); the 15 are not run. C12-01 instance-AID cases added to `tools/test-aid-namespace-physical` (`20261215-4500-c12-01-instance-physical`; hardware red without the INSTALL preflight, green with it). C12-05 now has a discriminating regression on PC and hardware (`20261215-4300-c12-05-regression`): `tests/integration/descriptor_duplicate_class_ref_vpcd_test.py` and `tools/test-descriptor-class-refs-physical` (JCAlgTest classes 4 and 7). The earlier `contract`-library mutations were refused by `valid_export_class_offsets` first. Windows bundle for HEAD `937e2c4e` packaged, NOT designated (`20261215-4200-kimi-fixes-review-prompt`); the user decides. Kimi review prompt for the fixes: `docs/prompts/kimi_capin12_fixes_review_goal.md`. Full physical security tier re-run on the final source (`20261215-4100-physical-tier-final`): 24 runners pass in three batches. (Superseded by `20261215-4300-c12-05-regression`.) C12-05 hardware case attempted and dropped (`20261215-4000-c12-05-physical-attempt`): two mutations of the cross-AID contract library's Descriptor (class 1 given class 0's reference; class 3 given class 1's, same shape) are refused `6A80` on hardware even with the C12-05 check reverted, so another validator catches them first and no wrapper could fail without the fix; C12-05 keeps its parser unit regression only. Rerunnable wrapper `tools/test-static-array-initializer-physical` for C12-02 (`20261215-3900-c12-02-physical`; hardware red without the fix, green with it). C12-06 omitted-Export-static-field case added to `tools/test-static-offset-physical` (`20261215-3800-c12-06-physical`; hardware red without the fix, green with it). Rerunnable wrapper `tools/test-aid-namespace-physical` for the C12-01 LOAD half (`20261215-3600-c12-01-physical-wrapper`; red without the fix, which also leaves reserved-AID packages on the card, green with it). Rerunnable wrapper `tools/test-install-foreign-applet-physical` added (`20261215-3500-c12-03-physical-wrapper`): red without the C12-03 fix, green with it, on 22A9. C12-03 reproduced and measured on hardware (`20261215-3400-c12-03-hardware`): loading the grafted Q and the client P through `RawLoadCodeProbe` (raw bytes, `sw=9000` each), P's `gp --create` is refused `0x6A80`, and its INSTALL reports `writes=4 write_bytes=8 elided=1 sync_bytes=0 journaled=1 journal_bytes=256` (diagnostic image, 22A9). The earlier refusal of Q (`20261215-3300-c12-03-metric-attempt`) came from the zip/GP loader route, not the VM. C12-04 flash metric MEASURED 2026-12-15 (`20261215-3100-c12-04-flash-metric`, diagnostic image on 22A9, source `00037af1` plus the diagnostic hooks): the final LOAD block that fails after the CAP-store write reports `writes=0 write_bytes=0 sync_bytes=0 journaled=1 journal_bytes=256`; the same block of a successful LOAD reports `writes=3 write_bytes=5 sync_bytes=0 journaled=2 journal_bytes=512`. C12-03's INSTALL refusal is still unmeasured (needs the hand-built library CAP loaded through GP). No flash-metric figure exists for a normal image, since only diagnostic builds print FS_APDU. Earlier (`20261215-3000-fs-apdu-scope`: `report_fs_apdu` in `ccid_device.cpp` runs only for applet APDUs through the VM, so GP LOAD/INSTALL never print `CHOUPI:FS_APDU`; the AGENTS.md metric needs new GP-path instrumentation as well as a fault hook, or an accepted alternative measure). Checked 2026-12-15 (`20261215-2500-flash-metrics-feasibility`): `CHOUPI:FS_APDU` is emitted only by the ARM `src/ccid_device.cpp`, so a PC profiling build cannot measure it. INV-14 flash metrics (`sync_bytes`/`journal_bytes`) are NOT measured for C12-03 and C12-04: C12-04's failure path fires only through the PC test hook `CHOUPI_TEST_FAIL_LOAD_PUBLISH_ONCE`, and C12-03's refused INSTALL needs the hand-built library CAP, which only the VPCD test generates (no hardware loader for it); a profiling-image measurement needs new tooling first: an ARM-side fault hook for C12-04 (the existing diagnostic `INS FD` fs-sync failure injection in `ccid_device.cpp` covers applet APDUs only, not GP LOAD, so it does not reach `finishLoad`), and a GP-loadable CAP of the hand-built library for C12-03 (`20261215-2400-capin12-flash-metrics-gap`). Not run on hardware: `aid-namespace`, `load-publish-failure`, `foreign-applet`, `token-entry` and `entry-argument-count` (VPCD or hook only), flash metrics.
- **Tasks from the independent CAPIN-12 review** ([Kimi, 2026-12-14](../../docs/review_capin12_kimi_20261214.md),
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

## Prior RTK3 acceptance runs

- [ ] **Acceptance** (development-level physical pass 2026-12-14, `20261214-2700-rtk3-physical-review`: 22A9 normal max_crypto from the main checkout, 14/14 review vectors and the default SIO probe pass with cleanup; not a clean-checkout empty-card image, hostile multi-applet matrix not run). Candidate pass `20261214-3500-candidate-6efec0c0-physical`: clean checkout, empty-card normal max_crypto on 07E7, 20 security-tier runners and the 14 review vectors pass. Independent `SEC_INV_001/002` judgment still open.
