# Windows Pico 2 profile test

> For general Windows campaigns, use the current max_crypto package and
> instructions in [the Windows request](../.agent/EXT_REQUESTS.md).

Use the supplied ARM UF2s to compare the `symm_crypto` and `asymm_crypto`
profiles on a Windows PC. The asymmetric profile contains the symmetric
profile's enabled capabilities plus the current asymmetric selections.

## Files

The generated archive `build/external-test/pico-jcvm-windows-test.zip`
contains both empty-card UF2 images, the user-supplied AlgTest 1.8.5/jc305 CAP,
GPPro, the JCAlgTest 1.8.6-20261201-1155 host client, expected support CSVs, a
CSV comparator, and this run sheet. Check `SHA256SUMS.txt` before use.

## Flash and check PC/SC

Flashing the packaged UF2 replaces card storage. Use a test token whose installed
applets, keys and persistent data may be cleared.

1. Extract the archive. Hold BOOTSEL while connecting the Pico 2, then copy
   `firmware/pico-jcvm-symm_crypto-arm-pico2.uf2` to the `RPI-RP2` drive. Wait for the
   board to reboot. Run this test first; repeat with the asymmetric image for
   the second profile.
2. In PowerShell, check the Windows Smart Card service and reader:

   ```powershell
   Get-Service SCardSvr
   # In an elevated PowerShell only if the service is stopped:
   Start-Service SCardSvr
   certutil -scinfo
   ```

   Confirm that the Pico 2 CHOUPI CCID reader appears. If other readers are present,
   note the Pico's index in the JCAlgTest client's reader list.

## Ensure an empty card, install upstream applet, and run JCAlgTest

From the extracted archive directory, run:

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
java -jar .\tools\AlgTestJClient.jar -op ALG_SUPPORT_EXTENDED -fresh -cardname "CHOUPI_symm_crypto" -outpath .\results\symm_crypto
if ($LASTEXITCODE -ne 0) { throw 'JCAlgTest client failed' }
```

At the JCAlgTest reader prompt, select the same Pico entry. Record its chip ID,
reader name and the flashed UF2 SHA-256 with the results.

Compare the completed output CSV to the profile's expected support set. Find
the actual CSV under `results\symm_crypto`, then run this command (the
jCardSim reference is a required second positional argument):

```powershell
py .\tools\compare-jcalgtest-support.py .\results\symm_crypto\<actual-file>.csv .\reference\jcardsim-alg-support-extended.csv --applet-version-pair 1.8.6_jc305 1.8.5_jc305 --expected-support .\expected\expected-support-symm_crypto.csv
```

For the second profile, repeat BOOTSEL flashing with
`firmware/pico-jcvm-asymm_crypto-arm-pico2.uf2`, then repeat installation and testing
with `asymm_crypto` in the output path and card name, and use
`expected-support-asymm_crypto.csv`.

Compare against the asymmetric profile CSV packaged with the image. The
bundled client sends the requested lengths for the 3072- and 4096-bit
RSA and RSA-CRT KeyPair probes. The historical 143/145 result came from an
older client that sent 4096 for the 3072-bit rows.

This package ships the JCAlgTest **1.8.6-20261201-1155** host client (SHA-256
`5563f25c6f788620e39a5037ed8566d509d14b5c53bb9eff7f12d49306def8f2`) as
`tools\AlgTestJClient.jar`, with applet 1.8.5_jc305. Older clients do not
deliver the card-reset/object-deletion APDU. The client needs the adjacent
tools/lib directory. The CSV's embedded client version is unreliable; report
the JAR hash.
Historical profile outcomes require a fresh run against this baseline; the
migration alone does not establish the expected firmware support results.
