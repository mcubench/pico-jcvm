# Handoff

Updated 2026-11-28. See [TODO.md](../TODO.md) for active work and
[EXT_REQUESTS.md](EXT_REQUESTS.md) for external dependencies.

## Hazard3 Windows return

- Both 4CDA runs timed out on final LOAD at 15 seconds. DF7E flagged a
  watchdog reboot, and the registry was ISD-only. Windows runner now
  gates on the applet registry and passes failures through to the campaign.
  Linux ARM fallback 07E7 passed final LOAD in 905 ms before and 973 ms
  with cooperative LOAD progress. JCMathLib survived both cleanups. EE11 flashed and passed serial but was absent
  in PC/SC. EE11 later returned. User authorized a focused Hazard3 run.

## Development diagnostics audit
- Both [diagnostics recheck findings](../docs/diagnostics-recheck-20261128.md)
  are fixed and verified offline. The ARM wrapper clears ambient compiler
  flags, the release check detects linked reclaim fault injection, and only
  telemetry builds capture and print the raw storage tag. Physical checks
  remain open under DIAGNOSTICS-ARM-20261128.

## Current EE11 work
- P0 HOST-01 exact v0.3-rc1 jc32 replay completed 7,110 APDUs. APDU 7110
  returned `AA 9000`; Windows serial and starting state are requested.
- P0 RAM-pressure ran 208/208 checks. EE11 (`EE116F37C7E4A04E`, reader
  suffix `00 00`) now runs the normal max_crypto build from `5f24421e`. The expanded transaction probe passed 25/25, including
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
- 07E7 `07E74C5D7A038DEC` runs the ARM LOAD progress development image
  (`afb6e014…9a19`) and holds JCMathLib. Wipe it before acceptance use.
- EE11 is the working token for the P0 physical checks. 07E7 previously
  exhausted storage during an API probe. F42D retained ~83 KB of applet
  storage. Use the [QKB roster](QKB.md#physical-token-roster) for chip IDs.

## Next work
- Claude review fixes (`20261128-1139-review-findings-fixes`): 15 regressions pass in VPCD and on EE11 (42/42, cleanup to ISD-only). Open review items are listed in that progress record.

- Windows 4CDA (`4CDA5BC1B136E46A`): `01a151df` intermediate return passed
  19/19 PQC support rows and 33/33 timings. Both health snapshots kept boot 1
  and 14 pre-client errors. One cold reconnect succeeded. Symmetric completed
  with the intentional 1.8.6 client substitution and the jc305 CAP. The
  `all` snapshot is partial. The new `91af9a85` bundle passed offline checks,
  includes the diagnostics fixes and retains the Java 8 JCMathLib loader.
  Windows execution remains open under WIN-CAMPAIGN-91AF9A85-20261128.
  See `20261128-1820-windows-symmetric-return` for the older results.
- Continue P0 physical acceptance. CAPIN-04 frame limit and RV-60 legal
  matrix passed on EE11, and fixture cleanup returned it to ISD-only.
  Remaining subcases are tracked in [TODO.md](../TODO.md).
- Continue batched P0 physical checks on EE11. RSA/RSA-CRT 4096 physical runs
  remain deferred at user request.
- v0.2 is published per the prioritized TODO. Current release work targets v0.3.
