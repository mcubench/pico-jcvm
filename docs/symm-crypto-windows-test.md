# Windows test package: `symm_crypto`

> For general Windows campaigns, use the current max_crypto package and
> instructions in [the Windows request](../.agent/EXT_REQUESTS.md).

This package tests only the `symm_crypto` ARM firmware profile. It contains no
asymmetric-profile firmware. The CAP is the unchanged user-supplied JCAlgTest 1.8.5
JC305 artifact.

## Flash and check PC/SC

Flashing the packaged UF2 replaces card storage. Use a test token whose installed
applets, keys and persistent data may be cleared.

1. Extract `build/external-test/symm-crypto-windows-test.zip` on Windows.
2. Hold BOOTSEL while connecting the Pico 2. When the `RPI-RP2` drive appears,
   open PowerShell in the extracted directory and verify/copy the firmware:

   ```powershell
   Get-FileHash .\firmware\pico-jcvm-symm_crypto-arm-pico2.uf2 -Algorithm SHA256
   $boot = (Get-Volume -FileSystemLabel 'RPI-RP2').DriveLetter + ':\'
   Copy-Item .\firmware\pico-jcvm-symm_crypto-arm-pico2.uf2 $boot
   ```

   Wait for the board to reboot.
3. Check Windows PC/SC. Start PowerShell as Administrator only if the service
   is stopped:

   ```powershell
   Get-Service SCardSvr
   Start-Service SCardSvr
   certutil -scinfo
   ```

   Confirm that a Pico 2 CHOUPI CCID reader appears. Use the exact reader name
   shown by Windows in the commands below. If `SCardSvr` was already running,
   skip `Start-Service`.

## Ensure an empty card, then install JCAlgTest explicitly

Set the reader name and confirm the freshly flashed card contains only the
ISD before installing the CAP.

```powershell
$reader = Read-Host 'Paste the exact Pico 2 CHOUPI CCID reader name'
$listed = & java -jar .\tools\gp.jar --reader $reader --list 2>&1
if ($LASTEXITCODE -ne 0) { throw 'GPPro --list failed' }
$listing = $listed | Out-String
$listing
if ($listing -notmatch '(?m)^ISD:' -or $listing -match '(?m)^(APP|SSD|PKG):') {
  throw 'Expected an empty card with only the ISD'
}

# Upload the unchanged upstream CAP only after the empty-card check.
java -jar .\tools\gp.jar --reader $reader --install .\applet\AlgTest_v1.8.5_jc305.cap
if ($LASTEXITCODE -ne 0) { throw 'GPPro LOAD/INSTALL failed' }
java -jar .\tools\AlgTestJClient.jar -op ALG_SUPPORT_EXTENDED -fresh -cardname CHOUPI_symm_crypto -outpath .\results\symm_crypto
if ($LASTEXITCODE -ne 0) { throw 'JCAlgTest client failed' }
```

At the client reader prompt, select the same Pico entry. Record its chip ID,
reader name and the flashed UF2 SHA-256 with the results. Compare the result
CSV against the generated support list:

```powershell
$csv = Get-ChildItem .\results\symm_crypto\*ALGSUPPORT*.csv | Select-Object -First 1
$reference = '.\reference\jcardsim-alg-support-extended.csv'
py .\tools\compare-jcalgtest-support.py $csv.FullName $reference --applet-version-pair 1.8.6_jc305 1.8.5_jc305 --expected-support .\expected\expected-support-symm_crypto.csv
```

The expected CSV lists the capabilities selected for this build profile.

This package ships the JCAlgTest **1.8.6-20261201-1155** host client (SHA-256
`5563f25c6f788620e39a5037ed8566d509d14b5c53bb9eff7f12d49306def8f2`) as
`tools\AlgTestJClient.jar`, with applet 1.8.5_jc305. Older clients do not
deliver the card-reset/object-deletion APDU. The client needs the adjacent
tools/lib directory. The CSV's embedded client version is unreliable; report
the JAR hash.
Historical profile outcomes require a fresh run against this baseline; the
migration alone does not establish the expected firmware support results.
