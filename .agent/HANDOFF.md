# Handoff

Updated 2026-11-29. See [TODO.md](../TODO.md) for active work and
[EXT_REQUESTS.md](EXT_REQUESTS.md) for external dependencies.

## CAP offset review

- EE11 runs the ARM `c6445d7d` diagnostic max_crypto build from a
  storage-preserving cycle. Both release variants passed self-tests.
  Diagnostic SELECT AID output was verified on EE11.
- Prior Hazard3 diagnostic LOAD passed. INSTALL timed out. Separate CREATE
  and GETVERSION passed. A normal Hazard3 install and Windows retest remain open.
- Experimental diagnostics remain pending. The trap overlaps SDK watchdog scratch 4.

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
- 07E7 `07E74C5D7A038DEC` runs the ARM LOAD progress development image
  (`afb6e014…9a19`) and holds JCMathLib. Wipe it before acceptance use.
- EE11 is the working token for the P0 physical checks. 07E7 previously
  exhausted storage during an API probe. F42D retained ~83 KB of applet
  storage. Use the [QKB roster](QKB.md#physical-token-roster) for chip IDs.

## Next work
- Claude review fixes (`20261128-1139-review-findings-fixes`): 15 regressions pass in VPCD and on EE11 (42/42, cleanup to ISD-only). Open review items are listed in that progress record.

- Windows 4CDA (`4CDA5BC1B136E46A`), normal ARM `91af9a85`: jc32 PQC
  19/19 support rows and 33/33 timings passed. Java 8 JCMathLib shift passed.
  Pinned jc305 symmetric completed 337 cases. DF7E stayed at boot 1 and
  14 pre-client errors in all four completed modes. Reconnect exited 1
  without timings. The `all` return ends in RSA-4096 without final health or
  DELETE evidence. See `20261129-0817-windows-91af9a85-results`.
  The Windows discovery
  issue is closed as expected host behavior. The diagnostic trace recorded
  three documented AID probes and SELECT MF. See
  `20261129-0907-close-windows-discovery`.
- Continue P0 physical acceptance. CAPIN-04 frame limit and RV-60 legal
  matrix passed on EE11, and fixture cleanup returned it to ISD-only.
  Remaining subcases are tracked in [TODO.md](../TODO.md).
- Focused Windows DELETE and HOST-02 reconnect passed on normal ARM
  `6ca9856b`. DELETE took 4.193 s and left only the ISD. The corrected
  helper measured three cold reconnects from 254.4 to 290.0 ms to SELECT
  `9000`. The focused request is closed. The later `all` run was stopped
  manually after 1,628 cases and manual DELETE passed in 4.732 s.
  The release criterion is closed on prior completed physical ARM evidence.
- ARM v0.3 normal and diagnostic UF2s are staged in `build/release/v0.3`.
  Full Windows test folder: `build/external-test/pico2-jcvm-v0.3-arm-external-test`.
  The exact normal image passed Windows symmetric and DELETE (3.984 s).
  The diagnostic Windows SELECT trace and jc32 install passed. A package
  with matched normal/diagnostic symmetric and DELETE launchers is staged
  at `build/external-test/pico2-jcvm-v0.3-arm-matched-test`.
