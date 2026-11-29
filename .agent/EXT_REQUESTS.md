# External validation requests

## WIN-V03-ARM-RELEASE-IMAGES-20261129 — test both release UF2s

Created 2026-11-29 17:12 CET. Use the
[complete v0.3 Windows test folder](../build/external-test/pico2-jcvm-v0.3-arm-external-test/)
or its [ZIP](../build/external-test/pico2-jcvm-v0.3-arm-external-test.zip).
It contains the exact normal and diagnostic `c6445d7d` ARM release UF2s,
pinned fixtures and the two launchers. Flashing either image clears card data.

- Normal Windows check passed on the exact release UF2. The pinned
  symmetric run completed 337 cases, then DELETE took 3.984 s and left
  only the ISD. See `20261129-1923-v03-normal-windows-return`.
- The first diagnostic attempt installed jc32 successfully on a card
  returning normal-mode DF7E fields and no telemetry. The old diagnostic
  launcher verified the file on disk and left flashing to the operator.
  Use the [diagnostic retry ZIP](../build/external-test/pico2-jcvm-v0.3-arm-diagnostic-retry.zip).
  Its launcher prompts for BOOTSEL, copies the verified diagnostic UF2,
  and requires a live SELECT trace before installing jc32.
  Return its `results\select-trace_*.zip`. No normal rerun is needed.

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
