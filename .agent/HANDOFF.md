# Handoff

Updated 2026-11-30 16:10 CET. Active work and dependencies are in [TODO.md](../TODO.md) and [EXT_REQUESTS.md](EXT_REQUESTS.md).

## Security integration

- Merge `8ca6ab75` is integrated. SEC-INTEGRATION-GP03 is fixed (`74049720`)
  and independently reviewed: GP-03 pass, SEC_INV_022 partial (OwnerPIN not
  re-assessed). Open user decision: GP03-LIMIT-WEAR-20261129. The SDK/Maven
  converter notices do not block flashing (precedent in progress.md).
- `docs/security/check-inventory.md`: every gap has a status (§6). GP-03 now
  locks card management for good at 10 failures (user 2026-11-30), reviewed;
  `tools/test-scp03-rate-limit-physical` locks a token (needs
  PICO2_ALLOW_GP_LOCK=1; wipe afterwards). G21/G22/G28 fixed (G22 corrected
  for INV-14), G8 hardened (honest Descriptor CAPs). Open: on-card verifier
  (future, keeps G8 open).
- 2026-11-30: requirement statuses set by independent reviewers (56 pass, 168
  partial, 40 fail; `ca03bc6c`). CCID-02 fixed (`check_command`), awaiting an
  independent review and a status. Next fails worth taking: GP-02, APDU-06, CRY-07/09.
- EE11 runs normal max_crypto `a29b54b9`-era source (UF2 `77dcb05a…bff9`),
  ISD-only after the RMI comparison.
- Diagnostic isolation fixes passed offline. Physical validation remains
  tracked under DIAGNOSTICS-ARM-20261128 (Hazard3 notes:
  `docs/riscv_support_20261129.md`).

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
- F42D `F42DD9D07D6D2B07` (reader suffix `02 00`): empty card (ISD only),
  normal max_crypto with the DELETE policy fixes (UF2 `cc616d8f…ad55`), default key.
- 07E7 `07E74C5D7A038DEC` runs the ARM LOAD progress development image
  (`afb6e014…9a19`) and holds JCMathLib. Wipe it before acceptance use.
- EE11 is the working token for the P0 physical checks. 07E7 previously
  exhausted storage during an API probe. F42D retained ~83 KB of applet
  storage. Use the [QKB roster](QKB.md#physical-token-roster) for chip IDs.

## Next work

- [CHOUPI naming migration](../docs/choupi-naming-migration-plan.md) is drafted for review. No implementation or hardware work for the rename has started.
- Claude review fixes (`20261128-1139-review-findings-fixes`): 15 regressions pass in VPCD and on EE11 (42/42, cleanup to ISD-only). Open review items are listed in that progress record.
- Windows 4CDA completed jc32 PQC, jc305 symmetric and Java 8 JCMathLib on
  `91af9a85`. See `20261129-0817-windows-91af9a85-results` and
  `20261129-0907-close-windows-discovery`.
- Continue P0 physical acceptance. CAPIN-04 frame limit and RV-60 legal
  matrix passed on EE11, and fixture cleanup returned it to ISD-only.
- Windows DELETE and HOST-02 reconnect are closed (normal ARM `6ca9856b`). See progress for timings.
- ARM v0.3 UF2s are in `build/release/v0.3`; the Windows bundle is
  `build/external-test/pico2-jcvm-v0.3-arm-external-test`. Both images passed
  matched Windows workloads. See `20261129-2041-v03-diagnostic-matched-return`.
