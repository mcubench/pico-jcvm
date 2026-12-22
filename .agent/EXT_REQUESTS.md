# External validation requests

[Completed Windows campaign and DR10 owner decision](archive/2026-12-16-task-dispositions.md).
The intermittent arrival timeout remains open under HOST-01 and WIN-ARRIVAL-SNAPSHOT-20261213.

## ARRAY-LEGACY-MIGRATION-20261211 — optional migration of typed-array provenance

Created 2026-12-11 13:10 CET. Artifact: `tests/README.md` legacy typed-array
upgrade and progress step `20261211-1308-legacy-array-arm`. The current
firmware restores old arrays and refuses typed operations that need a
missing defining package. Decide whether to retain this policy or request
a migration using additional trusted provenance. Expected return if requesting
migration: a historical store and a verified source for its defining-package
mapping, so the migration can validate that mapping before updating records.

## HELD-OUT-REGRESSIONS-20261210 — independent adversarial test set

Created 2026-12-10 23:16 CET. Artifact: `docs/security/held-out-regressions.md`.
Decide: (1) create or designate a private repository for held-out cases
that the implementing agent cannot read; (2) who runs it (reviewer agent
account or the user); (3) whether a CI job runs it. Expected return: the
repository location and runner, so the reviewer can seed it.

## RELEASE-POLICY-VALUES-20261210 — v3 §25.1 policy values

Created 2026-12-10 23:16 CET. Artifact: `docs/security/release-evidence.md`
("§25.1 measurements"). Set or approve as residual risk: persistent and
transient quota (G12 records none), execution limits (operand-stack and
native depth), commit capacity, maximum APDU time, NVM writes per APDU and
per session, and the leakage trace count for the claimed attack level.
Expected return: a value or an approved residual-risk record per item.

## SECURITY-POLICY-DECISIONS-20261210 — DES gating, secure deletion, attack level

Created 2026-12-10 23:13 CET. Artifact: `docs/security/security-policy-notes.md`
("Decisions requested"). Decide: (1) keep DES and 3DES enabled in
`max_crypto` or gate them; (2) whether the product claims secure deletion
of key and PIN bytes in flash (aggregate E4); (3) the claimed attack level
and verifier option (E1/E5, with `docs/security/admission-map.md`).
Expected return: one answer per item, recorded as a user decision.

## ENTROPY-ROUTING-DECISION-20261210 — DRBG and raw-source health tests (CLIB-02)

Created 2026-12-10 22:05 CET. Artifact: `docs/security/entropy-inventory.md`
section 4. Every consumer now draws through one checked function, but its
source is SDK `pico_rand` (xoroshiro128**), with no SP 800-90A DRBG and no
online raw-source test. Decide whether to route it through one CTR_DRBG
reseeded from the conditioned raw TRNG with SP 800-90B RCT/APT tests and a
fixed reseed interval (proposal items 1–4), or record another policy.
Expected return: accept, reject or amend each item. Implementation and
the RAM, boot-time and RSA key-generation measurements follow acceptance.

## REVIEW-FIX-HW-BATCH-20261206 — one normal-image run for A1, B2, B3, B6

Created 2026-12-06 15:24 CET. Not ready yet. After the A1, B2 (declared
return type), B3 (load-only static init) and B6 (CLA rejection) fixes pass
offline, build one warning-free normal `max_crypto` ARM image and run, on one
working token chosen by `lsusb -v -d 2e8a:0009` `iSerial` (host access, per
AGENTS.md): `tools/test-sio-cross-aid-physical`, the load-only static test,
the CLA rejection checks and `tools/test-no-debug-traces` on the exact UF2.
Expected return: pass/fail per test with the chip ID, UF2 hash, profile and
logs under `artifacts/`. Do not start while a campaign is live.

## REVIEW-CCID-ABORT-20261206 — settle the CCID ABORT disagreement on hardware

Created 2026-12-06 15:24 CET. The Kimi review (K-10) says ABORT answers with
SlotStatus without a full class-request plus bulk-abort state machine and that
there is no suspend/resume policy. The GLM review rates CCID-05 partial-met.
The reading is inconclusive, and the outcome decides whether SEC_INV_024
counts as met. Run the existing `tools/test-ccid-progress-physical` and
`tools/test-ccid-raw-frames` ABORT cases on one working token chosen at run
time by `iSerial`, reader `Pico 2 CHOUPI CCID [JCVM CCID] (<CHIPID>) 00 00`.
Add the cases that are missing: control-pipe ABORT during a long command,
bulk ABORT, ABORT while idle, and a stalled-host session. Expected return:
per-case result, the status bytes returned, chip ID, UF2 hash and logs, plus a
statement of whether a missing state machine was observed.

2026-12-12 update (`20261212-1955-ccid-abort`): the long-command control case
and raw idle/stalled-frame cases are implemented. On 07E74C5D7A038DEC, isolated
source `6f9c103c` produced normal max_crypto UF2
`9ad3c98d52421d24a36f736cd29161c50004c1e6de140b27d0631fb9f4979537` and passed
`CYCLE:PASS`. The ABORT attempt stopped before sending any ABORT request because
`libusb_open` could not open the token; USB enumeration still succeeds. The raw
interface also remains owned by pcscd. Owner device access and a pcscd-release
window are still required, with no campaign live. After confirming the current
reader suffix, run:
`PICO_JCVM_HOST_USB_ACCESS=1 tools/test-ccid-progress-physical --serial 07E74C5D7A038DEC --reader-name '<exact reader>' --abort-after-start-ms 100`
and `PICO_JCVM_HOST_USB_ACCESS=1 tools/test-ccid-raw-frames 07E74C5D7A038DEC`.
Bulk ABORT during a long command remains unimplemented in the raw runner.

## WIN-MAXCRYPTO-20261205 — run the refreshed ARM Windows campaign

Created 2026-12-05 09:05 CET. The normal ARM max_crypto image was built
from `97b0077d`. Use the [Windows ZIP](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205.zip),
[ZIP checksum](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205.zip.sha256), and
[run instructions](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205/README.md).

The [09:31 campaign return](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205/results/campaign_20261205_093118.zip)
passed focused DELETE on chip `4CDA5BC1B136E46A`. GPPro uninstall took
3.835 s, the DELETE APDU returned `9000` in 1.217 s, and the registry
contained only the ISD. DF7E stayed at boot count 1 and error count 14.
Replugs 1 and 2 reached ISD SELECT in 294.9 ms and 236.8 ms. Replug 3
timed out in the Windows device arrival watcher before PC/SC polling and
produced no timing. The tester also reported that the green LED stayed
dark on the third replug. The firmware starts the idle heartbeat after
the CCID endpoints open. On the retry, record whether the LED pulses
during a full 10-second heartbeat period. The [earlier failed return](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205/results/campaign_20261205_091731.zip)
also timed out in the watcher and had an empty PC/SC list after flashing.

Follow-up on the same token and port: while the failed connection remained
plugged in, Windows listed neither a Pico VID nor a reader. BOOTSEL then
mounted a healthy `RP2350` volume at `D:`. A subsequent normal replug
without copying a UF2 restored the heartbeat, USB composite device,
CCID and COM11. GPPro connected over T=1 and listed only the ISD.
This manual recovery has no timing and does not replace replug 3.

The [10:24 reconnect-only return](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205/results/campaign_20261205_102407.zip)
completed all three cold replugs on the same installed image. Time from
Windows device arrival to ISD SELECT was 258.9, 215.6 and 226.0 ms.
All three SELECTs returned `9000`. Focused DELETE and the three-timing
check are complete. The earlier intermittent enumeration failure remains
unexplained. The [10:27 PQC support return](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205/results/pqc_20261205_102702.zip)
passed all 19 expected rows on chip `4CDA5BC1B136E46A` with the pinned jc32
CAP and shared client. DF7E stayed at boot count 1 and internal-error
count 14. The [10:45 PQC performance return](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205/results/pqcperf_20261205_104534.zip)
passed all 33 measurements with the same pins, completing the shared
Windows client check (WIN-PQC-CLIENT-20261201). The [11:07 JCMathLib return](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205/results/jcmathlib_20261205_110757.zip)
passed descriptor-preserving install and the expected BnShiftRight
response (`9000`, 1.242 s), with no reset or new internal errors.
The full mixed workload and its post-campaign DELETE remain open.

## CCID02-RAW-USB-20261201 — run the raw CCID frame test on one token

Created 2026-12-01 19:59 CET. CCID-02 stays partial without a raw-CCID run:
the slot-error replies are unit-tested (`tools/test-ccid-rx-framing`) but
never seen on the wire, because pcscd and libccid never send such frames.
The agent cannot run it: libusb_open on the token nodes fails with
LIBUSB_ERROR_ACCESS (-3) for this user, and pcscd holds each token's CCID
interface. Granting device access or stopping pcscd is the owner's call.

Steps, with no PC/SC campaign live and on an idle token (F42DD9D07D6D2B07
runs normal max_crypto `dd7d0632`+, UF2 `7893f1ac…`):

1. Give the running user access to that token's USB node and make pcscd
   release it (for example stop `pcscd.service`/`pcscd.socket` for the run).
2. `PICO_JCVM_HOST_USB_ACCESS=1 tools/test-ccid-raw-frames F42DD9D07D6D2B07`
3. Restart pcscd and confirm the reader is listed again.

Expected return: the tool output (`TEST:SUMMARY pass=18 fail=0` expected),
or any `TEST:FAIL` line. The tool refuses to send anything if the interface
is busy or the node cannot be opened.

## WIN-PROFILES-EMPTY-CARD-20261203 — verify the symmetric and asymmetric Windows profiles

Created 2026-12-03 13:40 CET for AC-01. Use the
[verified combined archive](../artifacts/results/windows-profile-packaging-20261203T123639Z/verified/pico-jcvm-windows-test.zip)
and [archive checksums](../artifacts/results/windows-profile-packaging-20261203T123639Z/verified/SHA256SUMS.txt).
The combined archive covers both profile images. The separate symmetric
archive covers the same workflow for `symm_crypto`.

1. Verify and extract the ZIP on Windows. Use a test Pico 2 whose card
   storage may be cleared.
2. Follow the enclosed README for `symm_crypto` and then `asymm_crypto`.
   After flashing each UF2, confirm the exact PC/SC reader name and an
   ISD-only GPPro listing, then install the pinned jc305 CAP.
3. Keep the raw JCAlgTest extended report and comparison output for each
   profile, including any comparator failures.

Expected return: the chip ID, exact reader name, flashed UF2 SHA-256,
pre-install listing, CAP install result, raw support CSV, and comparator
output and exit status for each profile.

## PICO-JCVM-CUTOVER-20261130 — GitHub and workspace rename

Created 2026-11-30 16:41 CET. The [rename plan](../docs/rename-pico-jcvm-plan.md)
covers the owner-side cutover.

- Rename `mcubench/pico2-jcvm` to `mcubench/pico-jcvm` on GitHub, then run
  `git remote set-url origin git@github.com:mcubench/pico-jcvm.git` in the checkout.
- Make the existing SDK gitlinks available to fresh clones. The required
  commits are `ea7259be9508ffb4b29c6104ac0a7fa01494f2ba` for
  `choupi/javacard-sdk/javacard-api` and
  `6736a0cd93bcb1318e4064134218f5ffb6d5dfe6` for
  `choupi/javacard-sdk/rommask`. Check `choupi/os` at
  `f12c59797c24e86af9419ebdf5b00df4132b749c` as well. The workspace has them locally. Publish
  reachable refs in owner-controlled forks and set their URLs in
  `.gitmodules` if required. Check a fresh recursive checkout.
  Reproduced 2026-12-11 at main `481f8571`: each of the three configured
  remotes rejected the corresponding pin with `upload-pack: not our ref`.
  This also blocks clean-checkout CI for SP-RUNNER-AUTOMATION. Rerun
  `git submodule update --init --recursive` in a fresh checkout after
  publishing the refs, then provide the resolved URLs and revisions.
- After all sessions are stopped, move the workspace to
  `/home/agentdev/projects/pico-jcvm`, migrate the session configurations
  and Claude memory paths, and reconfigure the build from a clean directory.
  Preserve the existing build logs and release evidence when moving.
- The staged [ARM empty-card image](../build/release/pico-jcvm/pico-jcvm-max_crypto-arm-pico2__latest.uf2)
  and [checksum](../build/release/pico-jcvm/SHA256SUMS.txt) identify the
  `c258cd3e` rename candidate. Its jc305 manifest check remains open under
  PROFILE-01. Use the same asset basename for the accepted release revision.
  Report the confirmed remote URL, new workspace path and fresh-checkout build result.

## ARM-JC32-LOAD-COMPARISON-20261128 — capture the final LOAD on Windows

Created 2026-11-28 21:51 CET. Both Hazard3 setup attempts lost the reader
at final LOAD and reported a watchdog reboot in the subsequent DF7E record.
Windows 4CDA subsequently completed jc32 PQC on ARM `91af9a85`
(`20261129-0817-windows-91af9a85-results`). The focused comparison still
needs the serial and before/after health capture below.

- Use the [normal ARM 91af9a85 ZIP](../build/external-test/pico2-jcvm-maxcrypto-91af9a85_20261128.zip)
  and the same idle 4CDA token and Windows USB path. Flash the empty-card
  image, then run one unchanged jc32 CAP install. Stop after setup.
- Capture serial from before the install through its response or reboot.
  Return GPPro APDU output, DF7E immediately before/after setup, CPLC, chip
  ID, reader name and flashed image SHA-256. Compare the final LOAD
  response against the [Hazard3 return](../build/external-test/pico2-jcvm-maxcrypto-riscv-9fb083f0_20261128/results).
- If a Hazard3 firmware fix is wanted, confirm that INV-01 permits
  firmware changes and another focused hardware run for this issue.

## DIAGNOSTICS-ARM-20261128 — physical validation of compile-time diagnostics

Created 2026-11-28 13:14 CET. Offline isolation checks are recorded in
`20261128-1956-diagnostics-fixes`. The
[diagnostics contract](../docs/diagnostics-migration-plan.md) lists the
instrumented and normal evidence still needed from physical ARM.

- Build normal `max_crypto` with `./tools/build arm --profile max_crypto` from the
  revision containing the diagnostics recheck fixes and run `./tools/test-no-debug-traces`. The full image is
  `build/arm/pico2_choupi.uf2`. Select a board by freshly observed chip ID and
  run the full `./tools/cycle choupi --profile max_crypto --serial ID` through
  host access. Save its finite serial log and exact UF2 SHA-256.
- For acceptance, first run `./tools/fixture-path --verify`. Package and check the
  normal empty-card UF2 with `./tools/package-empty-card-uf2` and
  `./tools/test-no-debug-traces <empty-card.uf2>`. Use the pinned CAP/client
  pairs in [tests/README.md](../tests/README.md) on the empty-card image. Check
  ISD `DF7E` for preserved health counters and zeroed debug fields, and confirm
  an INSTALL failure returns its SW with no trace payload. Include response
  bytes, chip ID, reader name and hashes in the evidence.
- In a separate diagnostic run, use `CHOUPI_ENABLE_PROFILING=ON` on the full
  build/cycle. Capture `FS_APDU` `sync_bytes` and `journal_bytes` for the same
  bounded persistence scenario, and one VM sampler or long-operation trace.
  Share the profile provenance and log with the normal-run evidence.

## WIN-RSACRT2048-B4ADBE13-20261127 — answer from memory only

Created 2026-11-27 07:51 CET, reduced 10:20. No serial log is needed. For the
Windows `b4adbe13` run that returned `6F00` at APDU 7110, state what you remember:
was the empty-card UF2 flashed right before installing jc32, what ran before,
and were there resets or replugs. "Unknown" is a valid answer. It closes the
request as not reproduced (the exact Linux replay returned `AA 9000`). The new
campaign's health record then serves as the regression check.

## CRYPTO-XDH-ABI-20261121 — Java Card named-parameter XDH

Created 2026-11-21 15:02 CET. Supply matching Java Card SDK API sources or
export files for the target XDH API and an unchanged reference CAP that
exercises named-parameter key import and agreement. Include expected
X25519/X448 shared-secret outputs and invalid-public-key results for the
curves the target supports. The current build uses JC305 exports and has no
named-parameter XDH key ABI.

Update 2026-11-24: the user supplied the Java Card SDK 26.1 (export files in
`.local-toolchain/java-card/provided/jc_26_1/lib/tools.jar`), which covers the
API/export part. Still needed: an unchanged reference CAP and expected
X25519/X448 outputs and invalid-public-key results.

## LEGACY-RESTORE-STATE-20261211 — Provenance for H04 restore validation

Created 2026-12-11 14:16 CET. SP-LEGACY-RECOVERY needs a retained pre-check
host image and its matching `.cap-registry` from a known historical firmware
commit, with the originally installed applet and fixture hashes. Include the
profile, exact source revision, and recorded inventory from the original run.
The existing RTK-07 pairs in `build/review-20261207-cycles/registries/` establish
import-cycle inventory only. Return the artifact paths and hashes for a
read-only provenance check before scheduling a replay.

## WIN-ARRIVAL-SNAPSHOT-20261213 — Capture Windows USB state at a reconnect timeout

Created 2026-12-13 08:06 CET. Use the same token, USB port and normal empty-card
image as [WIN-MAXCRYPTO-20261212](archive/2026-12-16-task-dispositions.md#windows-campaign-on-683cb68b). Replace the extracted bundle's
`tools/measure-windows-reconnect.ps1` with the
[updated helper](../tools/measure-windows-reconnect.ps1) from step
`20261213-0805-windows-arrival-diagnostics`, then run its reconnect-only campaign.

If the watcher fails, return `reconnect-transcript.txt`, the partial CSV if
present, and whether the LED pulsed during a full 10-second period after the
failure. Keep the token plugged in until those observations are recorded.
If every replug passes, return the transcript and complete timing CSV.

## WIN-V041-20261220 — run the v0.4.1 Windows campaign and feature checks

Created 2026-12-20. Normal ARM `max_crypto` image from `08f1337e` (FN-DSA, GP
DAP/SSD, extended card-manager APDUs, foreign-root fix). Package:
`build/external-test/pico-jcvm-max_crypto-arm-pico2-08f1337e_20261220.zip`,
SHA-256 `7eb42e99…9c8b`; firmware UF2 SHA-256 `c7e0ee88…a873`, empty-card UF2
SHA-256 `9e0ad5e3…a575` (`NO_DEBUG_TRACES:PASS`). Follow the `README.md` inside the
package and use a Pico 2 that is the only smart-card reader.

1. Campaign: `run-all.ps1` (`pqc`, `pqcperf`, `jcmathlib`, reconnect timings,
   `symmetric`, `all`) and the focused `-Modes delete,reconnect`.
2. Feature checks: `run-features.ps1` (Java 17+ for `ssd-dap` and `fndsa`):
   `ext-apdu` (extended SCP03 commands through the Windows reader stack, 7 checks),
   `ssd-dap` (SSD, DAP key, signed and refused loads, 30 checks), `fndsa` (333
   FN-DSA vectors). Pass criteria are in the README. If `ext-apdu` fails with a
   transmit error instead of a status word, report the message: it means the
   Windows reader stack does not pass extended APDUs.

Closure: return the result ZIPs. An agent runs `tools/check-windows-results.py`
on the campaign ZIP and records every `CHECK:` line, reader name, chip ID and
hashes in `progress.md`; the `features_*.zip` is read for `FEATURE:` lines.
The Java checks passed from the unpacked package on Linux against F42D
(`PicoFeatureChecks` 7/30/333, 0 failing); `run-features.ps1` itself has not
been executed (no PowerShell on the build host). Power removal and the jc305
comparison are not part of this request.

Progress 2026-12-20 16:12 CET: the feature checks (`run-features.ps1`) were run on chip `4CDA5BC1B136E46A` and passed (ext-apdu 7/7, ssd-dap 30/30, fndsa 333/333; `build/external-test/pico-jcvm-max_crypto-arm-pico2-08f1337e_20261220/results/features_20261220_160927.zip`, recorded in progress.md). Still open for this request: the `run-all.ps1` campaign and `check-windows-results.py` on its ZIP.

## GP-CLR-20261220 and GP-SUITE-20261220 — 2026-12-20 16:12 CET

GPPro 26.06.04 sends EXTERNAL AUTHENTICATE P1=00 for --mode clr. The card
returns 6982. Successful management at that level conflicts with GP-02
(minimum C-MAC, C-DECRYPTION for key loading). No firmware change.
See [the investigation](../docs/plan_gp_testing_20261220.md).

Windows GP completed 69/69. See progress step `20261220-1837-windows-gp`.

## DR10-PROFILE-20261221 — nested settlement and legacy promotion

Created 2026-12-21 10:25 CET. Supply a disposable token fixture for the
foreign instance array publication and injected failure from
`20261213-3100-dr10-nested-settle`, plus a pre-migration store with the
foreign wrapper in a legacy Object[] from `20261213-3150-dr10-legacy-foreign`.
Use the unit states in tests/unit/persistent_transaction as controls. Return
a reproducible way to drive each state from an APDU, or a profiling harness
for the internal calls. Capture separate CHOUPI:FS_APDU sync_bytes and
journal_bytes for publication, failure and promotion with the exact reader,
profile, mode and image hash. Keep the original legacy store unchanged.

## WIN-FNDSA-20261221 — rerun the bounded feature path

Created 2026-12-21 10:39 CET. Use the normal max_crypto Windows package
`build/external-test/pico-jcvm-max_crypto-arm-pico2-450bd159_20261221.zip`
(SHA-256 `22bdb166ef09cd8acd629b698d245abb7ee32a39125500f2ef5211fc5cab1601`).
On a dedicated disposable Windows token (the script flashes an empty card),
use Java 17+ and run `powershell -NoProfile -File .\run-features.ps1 -Modes fndsa`.
Return the results/features_*.zip, package SHA-256, reader and chip ID.
Expect all 333 vectors, zero failures, normal exit and probe removal.
Report any timeout with the child log. The December 20 run predates the
bounded runner and exact-count check.

## WIN-V041-CAND-20261222 — Windows GP suite and feature checks on the v0.4.1 candidate

Created 2026-12-22. Supersedes WIN-FNDSA-20261221 (the `450bd159` package
predates the review fixes). Candidate: `47192cc2` (user decision for review
M-3), normal `max_crypto`. Package
`build/external-test/pico-jcvm-max_crypto-arm-pico2-47192cc2_20261222.zip`
(SHA-256 `3c4bdceaec124dca4db793b702835b2204da374f028df957f6ee6bd4ca801850`),
empty-card UF2 `d8a12123331cfd54edf1bfabe78ae18d01c55a9ed0a7cec6a1b1f33379bd0a0e`.
Use a dedicated disposable token; every run flashes the empty card. Java 17+.

1. `powershell -NoProfile -ExecutionPolicy Bypass -File .\run-features.ps1 -Modes gp`:
   every GP suite row passes, none fail; DF7E boot count stays 1.
2. `powershell -NoProfile -ExecutionPolicy Bypass -File .\run-features.ps1`
   (`ext-apdu`, `fndsa`, `ssd-dap`): ext-apdu 7/7, `fndsa`
   `APDU:SUMMARY pass=471 fail=0` (333 pinned vectors plus 138 malformed
   private-key imports, v0.4.1 review F-01), ssd-dap 30/30.

The `run-all.ps1` JCAlgTest campaign is not required (user decision
2026-12-20). Return both `results\features_*.zip`, the package SHA-256,
reader name and chip ID. Not yet run on Linux with this exact UF2.

Result (2026-12-22, user run, chip `4CDA5BC1B136E46A`): items 1 and 2 passed (GP 69/0, ext-apdu 7/0, fndsa 471/0, ssd-dap 30/0); a campaign of delete, pqc, pqcperf, jcmathlib, symmetric and reconnect also passed; the final `all` run is ignored (token not removed, user decision). Details in progress.md `20261222-2010-win-results-47192cc2`.
