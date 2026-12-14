# JCAlgTest physical runbook

Run commands from the repository root. Read the USB and PC/SC rules in
[AGENTS.md](../AGENTS.md) and check the [handoff](../.agent/HANDOFF.md)
before reserving a token.

## Identify the token and verify inputs

Before any PC/SC operation, check for live campaigns and monitors with
`pgrep -fa 'AlgTestJClient|jcalgtest-apdu-watchdog|tools/monitor'`.
Identify cards by chip ID using `PICO_JCVM_HOST_USB_ACCESS=1 lsusb -v -d 2e8a:0009`
with elevated execution. Every hardware command below also requires elevated
execution and the host-access environment marker as shown. Verify the exact
PC/SC reader name for the selected chip ID. Use bounded reader listing only
when necessary. Use the approved PC/SC helper only when a token is present on
USB, absent from PC/SC, and no campaign is live.

```sh
./tools/fixture-path --verify
cap=$(./tools/fixture-path jcalgtest.cap)
client_jar=$(./tools/fixture-path jcalgtest.client)
sha256sum "$cap" "$client_jar"
```

| Input | SHA-256 |
| --- | --- |
| JCAlgTest 1.8.5/jc305 CAP | `fa64582e0dc968f7440434f01851c1aa72b57821e099fb08091dae32521b48fb` |
| JCAlgTest 1.8.6/jc32 PQC CAP | `5f19662dfa8c1941299423a6c4dcac44c931bb7c29e631d07abc82647b816f8f` |
| JCAlgTest 1.8.6-20261201-1155 client | `5563f25c6f788620e39a5037ed8566d509d14b5c53bb9eff7f12d49306def8f2` |

The wrapper defaults to this pin. Pass `--client-jar "$client_jar"` to make
the selection explicit and record its SHA-256 with the results.
For the PQC preview, set `cap=$(./tools/fixture-path jcalgtest.cap.1.8.6-jc32)`
and use the same client.

## Prepare a clean card for acceptance

Use a normal `max_crypto` build. The empty-card UF2 clears installed packages
and persistent objects on the selected token. Confirm that the token is
available for this use before flashing.

```sh
./tools/build arm --profile max_crypto
```

After a warning-free build, verify `mode=normal` in `build/arm/build-provenance.txt`. Set
`chip_id` to the confirmed 16-hex chip ID and choose a unique `result_dir`
for that token and campaign. Record both identities in the results.

```sh
mkdir -p "$result_dir"
cp build/arm/build-provenance.txt "$result_dir/build-provenance.txt"
cp build/javacard-support/jcalgtest-supported.csv "$result_dir/expected.csv"
image="$result_dir/max_crypto-empty-card.uf2"
./tools/package-empty-card-uf2 build/arm/pico2_choupi.uf2 "$image"
sha256sum "$image" "$cap" "$client_jar" > "$result_dir/input-sha256.txt"
PICO_JCVM_HOST_USB_ACCESS=1 ./tools/flash --chipid "$chip_id" "$image"
PICO_JCVM_HOST_USB_ACCESS=1 ./tools/monitor --serial "$chip_id" --seconds 8 > "$result_dir/startup.log"
```

Check the serial startup result for failures, then verify the re-enumerated
reader and set `reader_name` to its exact PC/SC name. Use GPPro to verify
only the ISD is present before installing the CAP.

```sh
PICO_JCVM_HOST_USB_ACCESS=1 ./tools/env java -jar .local-toolchain/globalplatformpro/tool/target/gp.jar \
  --reader "$reader_name" --list
PICO_JCVM_HOST_USB_ACCESS=1 ./tools/env java -jar .local-toolchain/globalplatformpro/tool/target/gp.jar \
  --reader "$reader_name" --install "$cap"
```

## Run and compare results

For a focused support report:

```sh
PICO_JCVM_HOST_USB_ACCESS=1 ./tools/run-jcalgtest --client-jar "$client_jar" \
  --reader-name "$reader_name" -op ALG_SUPPORT_EXTENDED -fresh -outpath "$result_dir"
python3 ./tools/compare-jcalgtest-support.py "$result_dir"/*ALGSUPPORT*.csv \
  "$(./tools/fixture-path jcalgtest.reference)" \
  --applet-version-pair 1.8.6_jc305 1.8.5_jc305 \
  --expected-support "$result_dir/expected.csv" \
  --skip-section javacardx.security.pqc.PQCKeyFactory \
  --skip-section 'javacardx.crypto.kem.KEM ALG_ML_KEM'
```

The 1.8.5/jc305 CAP has no PQCKeyFactory or ML-KEM tests and answers `6A86`,
so skip those two sections here (the VPCD wrapper does the same). Check them
on the same card with the jc32 CAP instead: uninstall the jc305 CAP, install
`$(./tools/fixture-path jcalgtest.cap.1.8.6-jc32)`, rerun the `-op
ALG_SUPPORT_EXTENDED` command with a new `-outpath`, and run
`python3 ./tools/check-jcalgtest-pqc-support.py "$jc32_dir"/*ALGSUPPORT*.csv`.
Without the skip flags the comparator exits 1 on those rows even when the
card is correct.

Use a separate result directory and generated CSV for each image in a
development profile comparison. For long acceptance campaigns, prioritize
menu option `2 -> PERFORMANCE TEST` with 256-byte data and
`1 -> All algorithms`. Run the two campaigns on distinct identified tokens
when possible. Set `JCALGTEST_TIMEOUT_SECONDS` for the campaign because the
wrapper defaults to 900 seconds. Keep bounded serial telemetry, client logs,
results and image identity per device. Record the chip ID, exact reader name,
firmware hash, CAP hash and client JAR hash. Record any timeout, reset or
disconnect and use an available identified token if a board fails.

For the independent Windows run, use the current max_crypto release package
and its included capture instructions. [Active Windows request](../.agent/EXT_REQUESTS.md)
