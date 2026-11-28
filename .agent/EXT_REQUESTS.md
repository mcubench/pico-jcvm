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

## WIN-CAMPAIGN-3BE60283-20261127 — partial result received, replacement bundle pending

Created 2026-11-27 10:20 CET. Updated 2026-11-28 13:58 CET.

Received the Windows 11 `pqc` support run on `4CDA5BC1B136E46A` (CPLC
`3BE60283A059019A`, pinned jc32 pair). GPPro listed the ISD-only card and
installed the applet. All 19 PQC rows passed. Boot count stayed at 1 and
all 8,934 client APDUs returned `9000`. DF7E already counted 14 internal
errors before the client started, with the last at APDU 33 (`00A4 6999`).
That count stayed at 14. The checker therefore failed the two absolute
health checks. The earlier start failed at GPPro startup under Java 8.
PowerShell reported a serial-capture parser error on the retry. See
[`3be60283` return](../artifacts/results/windows-3be60283-4cda-20261128/)
and progress `20261128-1358-windows-results`.

The overnight variable-data run belongs to CPLC `9B03A1E0D653B0D1`
and is [archived under that image](../artifacts/results/windows-9b03a1e0-vardata-20261127/).
All 33 PQC cases returned `6F00`. Windows `pqcperf` remains outstanding.

Follow-up waits for a verified replacement Windows ZIP. The old
`3be60283` UF2 contains development strings (INV-24). Packaging work and
the setup-error investigation are tracked in [TODO.md](../TODO.md).

Once the replacement is available, use Java 17+ for GPPro and run
`powershell -ExecutionPolicy Bypass -File run-all.ps1` from the extracted ZIP.
Use `-Modes` to resume. The remaining evidence is:

- `pqc` on the trace-free image, with setup APDU logs or health snapshots
  around GPPro listing and installation, followed by `pqcperf` with 33 clean
  measurements and the JCMathLib shift check.
- Three successful cold unplug/replug timings (HOST-02).
- Complete `symmetric` and `all` with the pinned jc305 baseline, boot count 1
  and no internal-error SWs (LONGOP-01, JC-RESET-01, AC-01). After `all`, GPPro
  DELETE must finish in under 10 seconds and leave only the ISD (GP-01).

Return `results\campaign_<timestamp>.zip` with each run's identity, client
logs and CSVs, GPPro outputs and DF7E snapshots. Keep snapshots on the same boot.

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
