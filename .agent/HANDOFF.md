# Handoff

Updated 2026-12-01 13:18 CET. Active work and dependencies are in [TODO.md](../TODO.md) and [EXT_REQUESTS.md](EXT_REQUESTS.md).

## Security integration

- Merge `8ca6ab75` is integrated. SEC-INTEGRATION-GP03 is fixed (`74049720`)
  and independently reviewed: GP-03 pass, SEC_INV_022 partial (OwnerPIN not
  re-assessed). Open user decision: GP03-LIMIT-WEAR-20261129. The SDK/Maven
  converter notices do not block flashing (precedent in progress.md).
- `docs/security/check-inventory.md`: every gap has a status (§6). GP-03 now
  locks card management for good at 10 failures (user 2026-11-30), reviewed;
  `tools/test-scp03-rate-limit-physical` locks a token (needs
  PICO_JCVM_ALLOW_GP_LOCK=1; wipe afterwards). G21/G22/G28 fixed (G22 corrected
  for INV-14), G8 hardened (honest Descriptor CAPs). Open: on-card verifier
  (future, keeps G8 open).
- Reqs (12-01): GP-02, APDU-06, CRY-07/09, FW-28, SHR-07/08 pass; G31 fixed; CCID-02 partial. Next: SEC_INV_001/002 (#1).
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
  max_crypto `c258cd3e` (UF2 `fb8971b2…cb9fd`) with all three applets
  preserved. The latest ECTester SELECT returns `6A82` on both old and new
  images. Historical campaign evidence is in
  `artifacts/results/ectester-full-05fb3d0b-9795/`.
  Check live processes and USB identities before hardware or PC/SC work.
- F42D `F42DD9D07D6D2B07` (reader suffix `02 00`) completed the rename
  support runs and was later reflashed for GP-02. Last recorded state is ISD-only.
- 07E7 `07E74C5D7A038DEC` runs the ARM LOAD progress development image
  (`afb6e014…9a19`) and holds JCMathLib. Wipe it before acceptance use.
- EE11 is the working token for the P0 physical checks. 07E7 previously
  exhausted storage during an API probe. F42D retained ~83 KB of applet
  storage. Use the [QKB roster](QKB.md#physical-token-roster) for chip IDs.

## Next work

- Pico JCVM naming is implemented locally. F42D passed jc32 PQC 19/19. The pinned 1.8.6-20261201-1155 client for jc305 sends the correct 3072- and 4096-bit KeyPair lengths. PROFILE-01 tracks the same-image physical rerun. The [external cutover](EXT_REQUESTS.md#pico-jcvm-cutover-20261130--github-and-workspace-rename) is pending.
- Claude review fixes (`20261128-1139-review-findings-fixes`): 15 regressions pass in VPCD and on EE11 (42/42, cleanup to ISD-only). Open review items are listed in that progress record.
- Windows 4CDA completed jc32 PQC, jc305 symmetric and Java 8 JCMathLib on
  `91af9a85`. See `20261129-0817-windows-91af9a85-results` and
  `20261129-0907-close-windows-discovery`.
- Continue P0 physical acceptance. CAPIN-04 frame limit and RV-60 legal
  matrix passed on EE11, and fixture cleanup returned it to ISD-only.
- Windows DELETE and HOST-02 reconnect are closed (normal ARM `6ca9856b`). See progress for timings.
- The ARM Windows bundle for `d5cf278c` with the shared PQC client is ready.
  Windows results are pending under [WIN-PQC-CLIENT-20261201](EXT_REQUESTS.md#win-pqc-client-20261201--verify-the-shared-jcalgtest-client-on-windows).
  Earlier v0.3 matched Windows evidence is in `20261129-2041-v03-diagnostic-matched-return`.
