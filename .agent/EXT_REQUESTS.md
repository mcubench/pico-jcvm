# External validation requests


## DIAGNOSTICS-ARM-20261128 — physical validation of compile-time diagnostics

Created 2026-11-28 13:14 CET. This session has no host-access execution path.
The [migration plan](../docs/diagnostics-migration-plan.md) lists the instrumented
and normal evidence contracts.

- Build normal `max_crypto` with `./tools/build arm --profile max_crypto` from the
  migration commit and run `./tools/test-no-debug-traces`. The full image is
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

## WIN-CAMPAIGN-01A151DF-20261128 — validate the current Windows bundle

Created 2026-11-28 14:16 CET. Replaces WIN-CAMPAIGN-3BE60283-20261127.
The [previous return](../artifacts/results/windows-3be60283-4cda-20261128/)
passed all 19 PQC support rows. DF7E already counted 14 errors before the
client ran and the count stayed at 14. The new runner records GPPro setup
APDUs so those errors can be attributed if they recur. The older
`9b03a1e0` performance failure is tracked separately in TODO and progress.

- [Windows ZIP](../build/external-test/pico2-jcvm-maxcrypto-01a151df_20261128.zip),
  SHA-256 `bbe93e1a029b9ad7e822ee7c8f2bf0c7ed9031d8b44cdb07dbfbaa78b277894b`,
  18,597,998 bytes.
- [Empty-card UF2](../artifacts/firmware/pico2-jcvm-maxcrypto-01a151df_20261128-empty-card.uf2),
  SHA-256 `2f61bfb3fee7c8ba7e8b980d3303d6271cd3cdabd3825f13faf765ed2c3eb3df`.
  CPLC `01A151DF84869C9C`. Normal ARM `max_crypto`; the exact package passed
  the trace check and fixture verification. Flashing clears applet storage.

The first launch on 2026-11-28 stopped before flashing. The initial runner
applied the bundled GPPro's Java 17 requirement even when the tester had
replaced its JAR. Copy the [updated run-test.ps1](../build/external-test/pico2-jcvm-maxcrypto-01a151df_20261128-runner-update/run-test.ps1)
over the same file in the extracted campaign folder. This runner tests
whether the current `tools\gp.jar` starts with the current Java runtime and
records the JAR's SHA-256 in each result.

With the tester's Java 8-compatible `tools\gp.jar`, run this subset from
the extracted campaign folder:

```powershell
powershell -ExecutionPolicy Bypass -Command "& .\run-all.ps1 -Modes pqc,pqcperf,reconnect,symmetric,all"
```

JCMathLib mode uses the bundled GPPro's library API and needs the original
JAR with Java 17 or newer. To select Java 17 for this session, replace the
example path with the JDK directory and verify the resolved executable.
If needed, extract the Windows ZIP for your architecture from the
[Microsoft OpenJDK downloads](https://learn.microsoft.com/en-us/java/openjdk/download-major-urls).

```powershell
$jdk = 'C:\Tools\jdk-17'
$env:Path = "$jdk\bin;$env:Path"
Get-Command java.exe | Select-Object -ExpandProperty Source
java --version
```

Once the version is 17 or newer, attach only the Pico 2 under test. Extract
the campaign ZIP and run this from its root in the same PowerShell session:

```powershell
powershell -ExecutionPolicy Bypass -File run-all.ps1
```

At each flash prompt, reconnect the Pico 2 while holding BOOTSEL. To run a
subset on the same image, pass the mode list within PowerShell, for example
`powershell -ExecutionPolicy Bypass -Command "& .\run-all.ps1 -Modes pqc,pqcperf"`.

- `pqc` should report 19/19 support rows and no internal-error SWs.
  `pqcperf` should record 33 clean measurements. `jcmathlib` should pass
  the shift replay.
- `reconnect` should capture three successful cold unplug/replug timings
  (HOST-02).
- Complete `symmetric` and `all` with the pinned jc305 baseline, boot count 1
  and no internal-error SWs (LONGOP-01, JC-RESET-01, AC-01). GPPro DELETE after
  `all` must finish in under 10 seconds and leave only the ISD (GP-01).

Return `results\campaign_<timestamp>.zip`. It collects each mode's identity,
client logs and CSVs, GPPro APDU traces, DF7E snapshots and any serial output.
Return partial or failed runs too. Check the return with
`tools/check-windows-results.py` and confirm that all requested modes are present.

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
