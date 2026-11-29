# External validation requests

## WIN-SETUP-6999-20261129 — capture the first 33 CCID transfers

Created 2026-11-29 08:36 CET. Updated 2026-11-29 with the
[ARM SELECT trace ZIP](../build/external-test/pico2-jcvm-arm-select-trace_20261129.zip).
For the diagnostic pass, use the ZIP's README and `run-select-trace.ps1`.
Return the results ZIP even if setup fails. `CHOUPI:SELECT_TRACE` records
include the APDU index, requested AID or raw header, and SW. If opening
CDC changes the outcome, use the normal-image USB capture below. The
normal capture can also supply the normal ARM install evidence requested
below.

- Use the [91af9a85 Windows bundle](../build/external-test/pico2-jcvm-maxcrypto-91af9a85_20261128.zip)
  and idle token `4CDA5BC1B136E46A` on the same Windows USB path. Start USB
  capture on its controller before flashing the bundle's empty-card UF2
  in BOOTSEL. Keep capturing across CCID enumeration. The capture must
  include bulk OUT and IN, including traffic before the first Java process.
- From the extracted bundle, run the following setup steps in PowerShell.
  Keep the same Java, GPPro, CAP and reader as the original run. Stop after
  health. No JCAlgTest client run is needed.

  ```powershell
  $reader = 'Pico2 JCVM CCID 0'
  java -jar tools\gp.jar --reader $reader --list --debug *> setup-list-before.txt
  java -jar tools\gp.jar --reader $reader --debug --install applet-jc32.cap *> setup-install.txt
  java -jar tools\gp.jar --reader $reader --list --debug *> setup-list-after.txt
  powershell -NoProfile -ExecutionPolicy Bypass -File tools\health.ps1 -Reader $reader -OutFile setup-health.txt
  ```

- Return the USB capture and those four text files, with chip ID and UF2
  SHA-256. Preserve every `PC_to_RDR_XfrBlock` and
  `RDR_to_PC_DataBlock` pair for the token. The evidence needed is the
  first and last error APDUs, including P1/P2, command length and status.
  Keep extra DF7E probes out of the first capture so they do not change
  the setup ordering. If needed, take a separate run with checkpoints at
  connection, preinstall and postinstall.

## ARM-JC32-LOAD-COMPARISON-20261128 — capture the final LOAD on Windows

Created 2026-11-28 21:51 CET. The Hazard3 return supersedes the pending
short-check request. Both returned campaigns lost the reader at final
LOAD and reported a watchdog reboot in the subsequent DF7E record.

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

Created 2026-11-28 13:14 CET. This session has no host-access execution path.
The [migration plan](../docs/diagnostics-migration-plan.md) lists the instrumented
and normal evidence contracts.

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

## WIN-CAMPAIGN-91AF9A85-20261128 — test the diagnostics-fixed Windows bundle

Created 2026-11-28 20:04 CET. Supersedes WIN-CAMPAIGN-FE5D1BC9-20261128
for new runs. Keep earlier results under their original firmware identities.
This bundle incorporates the ARM diagnostics fixes and includes the
Java 8 JCMathLib loader with the pinned GPPro.

Intermediate `01a151df` results received on 2026-11-28. PQC support and
performance completed. The absolute DF7E gate still sees 14 pre-client errors.
One cold reconnect succeeded. The old JCMathLib run stopped under Java 8.
The symmetric run finished 337 cases with the jc305 CAP and the
intentionally substituted 1.8.6 client. Boot stayed at 1 and the health
error count stayed at 14. The `all` snapshot is partial and reports client
1.8.6 as well. See `20261128-1634-windows-intermediate` and
`20261128-1820-windows-symmetric-return`.

- [Windows ZIP](../build/external-test/pico2-jcvm-maxcrypto-91af9a85_20261128.zip),
  SHA-256 `f052b3fcb6e17311f661e1c60c0bca385fd8945f71429288efcbc09297e92aaa`,
  11,702,423 bytes.
- [Empty-card UF2](../artifacts/firmware/pico2-jcvm-maxcrypto-91af9a85_20261128-empty-card.uf2),
  SHA-256 `b043b53bb40ac44fab7b5bb74d87a97a19a8e4055474c4cd9bdadcf5c8bea20a`,
  CPLC `91AF9A851D9674B9`. Normal ARM `max_crypto`. The exact packaged image
  passed the trace, ELF and empty-card checks. The ZIP hashes, pinned
  inputs and Java 8 loader class version were verified offline. Flashing
  clears applet storage. The 2026-11-29 return covers both PQC modes,
  the Java 8 JCMathLib shift and pinned jc305 symmetric. See
  `20261129-0817-windows-91af9a85-results`. Reconnect exited 1 without a CSV.
  The `all` snapshot ends at a pending RSA-4096 measurement. If those
  runs continued, return the final artifacts. Otherwise, capture reconnect
  stdout/stderr and all three timing rows, and return the completed `all`
  run with post-run DF7E, timed DELETE and the ISD-only listing. The recurring
  pre-client DF7E errors remain open.
- The regular campaign uses the GPPro and JCAlgTest 1.8.6/jc32 JARs supplied
  in `inbox/gp`, from their byte-identical pinned fixtures. The 1.8.5/jc305
  baseline keeps its separately pinned 1.8.5-20261121 client. See the bundle's
  `BUILD-PROVENANCE.txt` for all hashes.

With Java 8 or newer on `PATH`, attach only the Pico 2 under test. Extract
the ZIP and run from its root:

```powershell
powershell -ExecutionPolicy Bypass -File run-all.ps1
```

At each flash prompt, reconnect the Pico 2 while holding BOOTSEL. The
campaign runs six modes:

- `pqc` should report 19/19 support rows and no internal-error SWs.
  `pqcperf` should record 33 clean measurements.
- `jcmathlib` should preserve the CAP Descriptor and pass the shift check.
- `reconnect` should capture three successful cold unplug/replug timings
  (HOST-02).
- Complete `symmetric` and `all` with the pinned jc305 baseline, boot count 1
  and no internal-error SWs (LONGOP-01, JC-RESET-01, AC-01). GPPro DELETE
  after `all` must finish in under 10 seconds and leave only the ISD (GP-01).

To rerun just the JCMathLib shift check, use the same Java 8 runtime:

```powershell
powershell -ExecutionPolicy Bypass -File run-all.ps1 -Modes jcmathlib
```

Return the generated `results\campaign_<timestamp>.zip` files, including
partial or failed runs. Check the return with `tools/check-windows-results.py`
and confirm that all requested modes are present. Use the GPPro setup APDU
traces and DF7E counts to locate any recurrence of the pre-client
`6999` from the [3be60283 run](../artifacts/results/windows-3be60283-4cda-20261128/).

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
