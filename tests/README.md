# Tests and validation fixtures

Use the stable `tools/test-*` wrappers from the repository root. Tests live in
`unit/`, `integration/`, and `hardware/`. Repository-owned applet sources
live in `fixtures/local/`. Put generated tests, CAPs and images under
`build/`, logs and results under `artifacts/`, and SDKs and converters under
`.local-toolchain/`. See [testing-data migration](../docs/testing-data-migration.md)
for original distributions and provenance.

## JCAlgTest inputs

- **Baseline for all new 3.0.5 runs.** The unchanged 1.8.5/jc305 CAP
  (`./tools/fixture-path jcalgtest.cap`, GETVERSION `1.8.5_jc305`,
  SHA-256 `fa64582e0dc968f7440434f01851c1aa72b57821e099fb08091dae32521b48fb`)
  and client `jcalgtest.client` (SHA-256
  `5563f25c6f788620e39a5037ed8566d509d14b5c53bb9eff7f12d49306def8f2`).
  This 1.8.6-20261201-1155 build includes PQC support and performance tests
  and uses the corrected 3072- and 4096-bit RSA and RSA-CRT KeyPair requests.
  The physical and VPCD wrappers select it by default for both variants. Use
  `jcalgtest.client.1.8.6-20261201-1155` to reproduce this specific pin.
- **Supplemental 3.2 preview.** Use CAP key `jcalgtest.cap.1.8.6-jc32`
  with the same `jcalgtest.client`. Use this CAP for PQC results and
  performance option 4. See the
  [1.8.6 fixture notes](fixtures/external/jcalgtest/1.8.6/README.md).
  For VPCD, run
  `JCALGTEST_VARIANT=jc32 JCALGTEST_OBJECT_DELETION=1 ./tools/test-jcalgtest-support-vpcd`
  to use the RP2350 storage overlay.
  Both CAPs share package and applet AIDs. Delete the installed variant
  before switching and restore 1.8.5/jc305 after board testing.
- **Extended baseline support reference.** Resolve `jcalgtest.reference`
  for the pinned 1.8.6 client’s bundled jCardSim applet report. Compare it
  with 1.8.5/jc305 card results using
  `--applet-version-pair 1.8.6_jc305 1.8.5_jc305`. See the
  [reference provenance](fixtures/reference/jcalgtest/1.8.6-20261201-1155/README.md).
  For a full VPCD support run, use the RP2350 overlay with object deletion
  enabled. The plain emulator exhausted its store during the saved extended
  run. The pinned jc305 CAP returns `6A86` for the shared client's 15
  PQCKeyFactory and KEM probes. Use the jc32 CAP for those probes.

  ```sh
  PICO_JCVM_HOST_USB_ACCESS=1 JCALGTEST_OBJECT_DELETION=1 ./tools/test-jcalgtest-support-vpcd
  ```
- **Historical inputs.** Preserve 1.8.2, 1.8.4, and earlier 1.8.5 results under
  their original identities. Existing campaigns may finish with their
  original client. The original workspace-built jc32 client remains
  available as `jcalgtest.client.1.8.6`. The 1.8.4 client did not deliver
  INS_CARD_RESET because of a negative APDU length bug. The current baseline CAP fixes the RSA
  NOPAD setup input. The historical 1.8.5-client simulator reference used
  the 1.8.4/jc305 applet and is available as `jcalgtest.reference.1.8.5`.

Keep supplied CAP/JAR bytes unchanged. Run `./tools/fixture-path --verify`
before acceptance. The [manifest](fixtures/manifest.json) pins paths and hashes.
Record the CAP version and client hash separately. CSV version labels can be
wrong, and evidence without the client hash does not count for acceptance.

## ECTester inputs

The unchanged ECTester 0.3.2 CAP (`./tools/fixture-path ectester.cap`, SHA-256
`0b4d493607dd9d4ff0234fca344a6d086c606c90670b608fad2906a4afd6d708`) and
ECTesterReader 0.3.3 distribution (`ectester.reader`, SHA-256
`6b8281dbfa1967733150da42f8fc9477e00ceb75877f6fdabd6b6e4667106c7c`) are
pinned together. `tools/run-ectester-physical` compiles the repository-owned
`ExactReader.java` with Java 8, loads the CAP with its Descriptor, and selects
the chunked `ECTester033b` instance with the required ten-byte install params.
Its default scope is `signature default`; the archived 12-suite campaign used a
development store and is not standalone empty-card release acceptance.

## Diagnostic and profiling runs

Use `CHOUPI_ENABLE_TEST_HOOKS=ON ./tools/build-pc --profile max_crypto`
before running VPCD install or delete recovery probes that inject a
failure. Build with `CHOUPI_ENABLE_TELEMETRY=ON` for development traces.
ARM profiling uses `CHOUPI_ENABLE_PROFILING=ON ./tools/build arm --profile
max_crypto`. It emits `FS_APDU`, `USB_PROGRESS`, RSA/PQC resource samples and
the VM sampler output. The RSA-1984 serial measurement probe also requires
telemetry for its CCID response snapshots. Record all instrumented runs as
diagnostic evidence. Use normal firmware for acceptance.

For a normal ARM release, run `./tools/test-no-debug-traces` and pass the
exact empty-card UF2 as its argument when checking a package.

### Legacy typed-array upgrade

For DR-09-ARRAY-LEGACY, build `6fd76d17`, the last revision before the
defining-package byte, in a separate worktree with its pinned submodules.
Build both revisions with `tools/build-pc --profile max_crypto` and
confirm their ROM-mask files are identical. From the current checkout,
set `legacy_pc` to the historical `build/choupi-pc` directory and run
the following over VPCD loopback. The harness selects the unchanged
jc305 fixture and starts with an empty store.

```bash
cmp "$legacy_pc/flash" build/choupi-pc/flash
allocate=B0800000160011000DFFFFFFFFFFFF00070001FFFFFFFF0001000100
reuse=B0800100160011000DFFFFFFFFFFFF00070001FFFFFFFF0001000100
./tools/test-pc-vpcd-applet --emulator "$legacy_pc/choupi" \
  --resume-emulator build/choupi-pc/choupi --passes 2 \
  --flash-copy build/legacy-array-upgrade.bin \
  --apdu "$allocate" --expect-apdu-response 00019000 \
  --resume-apdu "$reuse" --expect-resume-apdu-response 00019000 \
  --resume-apdu "$allocate" --expect-resume-apdu-response 00009000 \
  --resume-apdu B0E1000000 --expect-resume-apdu-response 312E382E355F6A633330359000
```

The applet reports the number of Cipher objects it used or allocated.
The first command stores one object in a `Cipher[]`. The current
firmware restores and uses it, then the applet catches rejection of a
new typed store and reports zero allocations. For the historical restart
control, omit `--resume-emulator` and expect one allocation after restart.
For the current-format control, also omit `--emulator`.

## Physical campaigns

Follow [AGENTS.md](../AGENTS.md) for host access, normal max_crypto and
empty-card acceptance. Use the exact reader and the pinned client:

```bash
PICO_JCVM_HOST_USB_ACCESS=1 ./tools/run-jcalgtest \
  --client-jar "$(./tools/fixture-path jcalgtest.client)" \
  --reader-name '<exact identified PC/SC reader name>'
```

Prioritize option 2 **PERFORMANCE TEST** (all JC API methods, 256-byte data,
1–3 hours) and option 1 **All algorithms** (5–8 hours). Use different
identified tokens when possible. A run starts when the client connects to the
exact physical reader. Record reader name, chip ID, firmware hash, CAP version
and client hash. Keep per-token result directories and serial logs. Continue
on another available token after a stall or loss, with separate evidence.
Windows results are independent of physical Linux validation.

With object deletion enabled, runtime emits one
`OBJECT_DELETION:PRE_CLEANUP` line before each persistent reclamation pass.
It records the current raw file count and bytes/capacity for both applet-
requested and automatic requests. `tools/check-object-deletion-headroom.py`
aggregates the peak and fails if telemetry is absent, malformed, inconsistent,
or ever exceeds 90% of the arena. The VPCD JCAlgTest runner invokes this gate
when `JCALGTEST_OBJECT_DELETION=1` and saves its summary as `headroom.log`.

## Independent Java Card API suite

Use snapshot `provided-20261107`, including its own CAP variants and client.
Resolve `api.caps`, `api.client`, `api.runner`, and `api.gp` with
`./tools/fixture-path`. Use `tools/run-api-test --list` for the suite plan.
Use `tools/run-api-test --reader-name '<exact PC/SC reader name>'` for a
single identified token. The wrapper supplies the pinned inputs and the
runner uses the same reader for GlobalPlatformPro and the API client.
The JCAlgTest host client does not provide the API suite entry point used by
`tools/run-api-test` and `tools/run-deploy-parallel`.

## GlobalPlatformPro 26.06.04 lifecycle suite

Use Java 17+ and a dedicated, freshly flashed normal ARM max_crypto token.
The suite installs and removes applets and temporary SSDs. Empty-card flashing
erases installed data and keys. Only temporary SSD keys rotate during testing.
Use the physical-token procedure in AGENTS.md to verify the chip ID and idle
PC/SC state. Build the matching firmware and package the empty image before
running the physical test. The Linux runner does not flash.

```bash
./tools/fixture-path --verify
./tools/build arm --profile max_crypto
./tools/package-empty-card-uf2
# Only after confirming the dedicated chip ID and a warning-free build
PICO_JCVM_HOST_USB_ACCESS=1 ./tools/flash --serial "$ID" artifacts/firmware/pico-jcvm-max_crypto-arm-pico2-empty-card-current.uf2
PICO_JCVM_HOST_USB_ACCESS=1 ./tools/test-gppro-physical --chipid "$ID"
```

For simulation build the PC VM from the same revision with
`./tools/build-pc --profile max_crypto` and use
`PICO_JCVM_HOST_USB_ACCESS=1 ./tools/test-gppro-physical --vpcd`.
The virtual run uses fresh storage and omits physical serial and DF7E checks.
For offline checks run `./tools/env javac -d build/gp-test tests/windows/PicoFeatureChecks.java`
and `./tools/env java -cp build/gp-test PicoFeatureChecks gp-selftest`.

On Windows extract the max_crypto package, connect only the test board and run
`powershell -NoProfile -ExecutionPolicy Bypass -File .\run-features.ps1 -Modes gp`.
Follow the BOOTSEL prompt. GP includes SSD/DAP and requires fresh flashing.
Use `-Modes gp,ext-apdu,fndsa` for combined coverage. Linux uses jc305 and
Windows uses jc32. Return the features ZIP, including failed runs.

Inspect the summary, results.csv and numbered GPPro traces under
`artifacts/results/gp-*` or the Windows ZIP. Require a zero exit, no failures,
the final ISD-only check and clean serial/health evidence. A failed dependency
stops the suite. Preserve logs, then reflash before retrying. Traces are for
public test credentials only. See [the matrix](../docs/plan_gp_testing_20261220.md).
