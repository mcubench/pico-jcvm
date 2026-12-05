# External validation requests

## WIN-MAXCRYPTO-20261205 — run the refreshed ARM Windows campaign

Created 2026-12-05 09:05 CET. The normal ARM max_crypto image was built
from `97b0077d`. Use the [Windows ZIP](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205.zip),
[ZIP checksum](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205.zip.sha256), and
[run instructions](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205/README.md).

1. Verify and extract the ZIP on Windows. Use Java 8 or newer and one idle
   Pico 2 whose applet storage can be cleared.
2. Run `powershell -NoProfile -ExecutionPolicy Bypass -File .\run-all.ps1`
   from the extracted directory and follow the BOOTSEL prompts.
3. Return `results\campaign_<timestamp>.zip`, including logs from any
   failures. The README lists available modes and expected results.

2026-12-05 09:23 CET return: [campaign ZIP](../build/external-test/pico-jcvm-max_crypto-arm-pico2-97b0077d_20261205/results/campaign_20261205_091731.zip).
GPPro printed a reader header with no reader names on all 24 attempts after
the BOOTSEL copy. DELETE stopped before CAP installation. The reconnect
helper timed out waiting for the first Windows device arrival event and
produced no CSV. Its hash matches the helper used in the successful
November 29 run.

The December 5 follow-up with `97b0077d` plugged in normally returned no
present `VID_2E8A` devices, an empty GPPro listing, and `certutil -scinfo`
reported `SCARD_E_NO_READERS_AVAILABLE` (`0x8010002E`) while the Smart Card
Resource Manager was running. The next comparison is with `6ca9856b`.
Record whether the `rp2350` volume appears in BOOTSEL on that same port
before copying the reference image.

Before restarting the full campaign, plug in normally without BOOTSEL.
On the same Windows machine and USB port, capture the output of these quick
checks from the extracted package directory:

```powershell
Get-PnpDevice -PresentOnly | Where-Object InstanceId -like '*VID_2E8A*' |
  Format-Table Status, Class, FriendlyName, InstanceId -AutoSize
java -jar .\tools\gp.jar --list --debug
```

Return both outputs, including empty listings. If the reader is still absent,
use the same idle token and port for a comparison with the
[known-good November 29 empty-card image](../build/external-test/pico2-jcvm-arm-reconnect-6ca9856b_20261129/firmware/pico2-jcvm-maxcrypto-6ca9856b_20261129-empty-card.uf2),
then return both outputs again. This comparison flash clears applet storage.
Label each capture with the image and confirm whether the runtime USB device
and smart-card reader appear. A successful GPPro listing is enough for this
check.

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

## WIN-PQC-CLIENT-20261201 — verify the shared JCAlgTest client on Windows

Created 2026-12-01 12:07 CET. Download the [ARM max_crypto Windows bundle](../build/external-test/pico-jcvm-max_crypto-arm-pico2-d5cf278c_20261201.zip)
and its [SHA-256 file](../build/external-test/pico-jcvm-max_crypto-arm-pico2-d5cf278c_20261201.zip.sha256).
The matching [unpacked package README](../build/external-test/pico-jcvm-max_crypto-arm-pico2-d5cf278c_20261201/README.md)
is also available in `build/external-test`.
The bundle uses source `d5cf278c` and the supplied client `1.8.6-20261201-1155`.

On Windows, verify the ZIP hash and extract it. With Java 8 or newer on
`PATH`, open PowerShell in the extracted folder and use an idle Pico 2 whose
card storage can be cleared. Follow the BOOTSEL prompts for each mode.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\run-all.ps1 -Modes pqc,pqcperf
```

Return `results\campaign_<timestamp>.zip`, including failure logs if a test
stops. The package README describes the expected 19 PQC support rows and 33
performance measurements. The recorded chip ID, reader, UF2 hash and serial
output identify each run.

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
