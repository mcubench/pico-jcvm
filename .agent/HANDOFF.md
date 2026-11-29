# Handoff

Updated 2026-11-29. See [TODO.md](../TODO.md) for active work and
[EXT_REQUESTS.md](EXT_REQUESTS.md) for external dependencies.

## Security integration

- Merge commit `8ca6ab75` combines `82d5329a` and `638b4d0b`. The CAP LOAD
  stash conflict was resolved after the merge. The full ARM build linked, but
  SDK and Maven warnings blocked flashing. USB enumeration saw 9795.
  SEC-INTEGRATION-GP03 is tracked in TODO as a fix for SEC_INV_022.
- Logs are in `artifacts/logs/integration`. No integrated firmware flashed.
- EE11 last ran ARM `c6445d7d` diagnostic max_crypto with storage preserved.
  Both release variants passed self-tests and diagnostic SELECT AID was verified.
- Diagnostic isolation fixes passed offline. Physical validation remains
  tracked under DIAGNOSTICS-ARM-20261128. Experimental diagnostics overlap
  SDK watchdog scratch 4. See `docs/riscv_support_20261129.md` for the deferred
  Hazard3 findings.

## Current EE11 work
- P0 HOST-01 exact v0.3-rc1 jc32 replay completed 7,110 APDUs. APDU 7110
  returned `AA 9000`; Windows serial and starting state are requested.
- P0 RAM-pressure ran 208/208 checks. EE11 (`EE116F37C7E4A04E`, reader
  suffix `00 00`) ran the normal max_crypto build from `5f24421e`. The expanded transaction probe passed 25/25, including
  ArrayLogic exception catches and persistent byte, short and int rollback, and atomic capacity rejection. Cleanup passed.
  Oversized non-atomic updates survived a firmware reboot. Cleanup returned
  EE11 to ISD-only. See progress `20261127-0851-arraylogic-int-rollback`.

## Last observed physical state
- Development token `22A9DEAAA3D09795` (reader suffix `03 00`) runs normal
  max_crypto firmware from `05fb3d0b` (UF2 `2736e15a…1e81`) with storage
  preserved. ECTester `ECTester033x` is installed. Full 12-suite campaign
  (chunked via `ECTester033b`): 309/413, no FAULT, no ECDH/ECDSA UXSUCCESS
  (`artifacts/results/ectester-full-05fb3d0b-9795/`). Open: compressed P-224.
  Check live processes and USB identities before hardware or PC/SC work.
- F42D `F42DD9D07D6D2B07` (reader suffix `02 00`) runs a **diagnostic profiling**
  build of the `security-analysis` branch (a GP-03 flash measurement was in flight when the
  session ended). Reflash it (normal image, or from `main`) before any evidence or other use.
  Storage preserved; JCAlgTest installed; keys are the default test key.
- 07E7 `07E74C5D7A038DEC` runs the ARM LOAD progress development image
  (`afb6e014…9a19`) and holds JCMathLib. Wipe it before acceptance use.
- EE11 is the working token for the P0 physical checks. 07E7 previously
  exhausted storage during an API probe. F42D retained ~83 KB of applet
  storage. Use the [QKB roster](QKB.md#physical-token-roster) for chip IDs.

## Next work
- Claude review fixes (`20261128-1139-review-findings-fixes`): 15 regressions pass in VPCD and on EE11 (42/42, cleanup to ISD-only). Open review items are listed in that progress record.
- Windows 4CDA completed jc32 PQC, jc305 symmetric and Java 8 JCMathLib on
  `91af9a85`. See `20261129-0817-windows-91af9a85-results` and
  `20261129-0907-close-windows-discovery`.

- Continue P0 physical acceptance. CAPIN-04 frame limit and RV-60 legal
  matrix passed on EE11, and fixture cleanup returned it to ISD-only.
- Focused Windows DELETE and HOST-02 reconnect passed on normal ARM
  `6ca9856b`. DELETE took 4.193 s and left only the ISD. The corrected
  helper measured three cold reconnects from 254.4 to 290.0 ms to SELECT
  `9000`. The focused request is closed. The later `all` run was stopped
  manually after 1,628 cases and manual DELETE passed in 4.732 s.
  The release criterion is closed on prior completed physical ARM evidence.
- ARM v0.3 UF2s are in `build/release/v0.3`; the Windows bundle is
  `build/external-test/pico2-jcvm-v0.3-arm-external-test`. Both images passed
  matched Windows workloads. See `20261129-2041-v03-diagnostic-matched-return`.
