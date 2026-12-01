# Issue knowledge base

Reusable diagnoses and recovery procedures. See [HANDOFF](HANDOFF.md) for last
observations, [TODO](../TODO.md) for unfinished work and [progress](../progress.md)
for evidence. The [November incident archive](archive/2026-11-21-backlog-compaction/QKB.md)
preserves the detailed records. For historical evidence, search the [archived catalog](archive/QKB_INDEX.md) by issue or evidence ID.

## Physical token roster

Known chip IDs. Confirm current attachment and exact reader names before use.
The suffix after the chip ID can change after re-enumeration.

| Token | Chip ID |
|---|---|
| EE11 | `EE116F37C7E4A04E` |
| 07E7 | `07E74C5D7A038DEC` |
| F42D | `F42DD9D07D6D2B07` |
| 22A9 | `22A9DEAAA3D09795` |

Historical tokens: `8E464F4E2BBC0A19`, `D92E743D5F640C0F`,
`2BED26ED20556535`, `48E9A50BB405634E`.

## USB, PC/SC and BOOTSEL

- Follow [AGENTS.md](../AGENTS.md) and the [physical-token procedure](../reference/physical-token-access/SKILL.md). Every USB or PC/SC operation needs host access from the first attempt. Use finite captures and select by chip ID. Run the full `tools/cycle choupi` for JCVM validation.
- USB `2e8a:000f` is BOOTSEL. USB `2e8a:0009` is runtime and may be generic firmware. Check product/interface and USB serial before investigating PC/SC. On BOOTSEL, pin the target using the documented identity procedure because the runtime USB serial may disappear.
- Before PC/SC, check HANDOFF and live processes. The approved helper `sudo -n /usr/local/sbin/pico2-pcsc-reader` restarts shared pcscd. Use it only for a USB-visible token missing from PC/SC and only when all campaigns are idle. Driver installation can cause the same interruption. A storage-preserving cycle of the same image recovered a live-but-unregistered token after a restart.
- Wait for the exact nonempty reader name before invoking GPPro or SmartcardIO. GPPro with an empty reader redirected management APDUs to another token and disrupted its campaign. GPPro CAP inspection can initialize PC/SC too.
- After an apparently successful flash followed by picotool failure, inspect the selected token's re-enumeration and bounded runtime output before deciding whether to retry. See [verified-flash incident](archive/2026-11-21-backlog-compaction/QKB.md#picotool-aborts-after-verified-flash--identity-pinned-runtime-recovery--2026-11-14).
- If the CDC BOOTSEL transition reports a chip-ID mismatch or a missing sysfs serial during re-enumeration, check USB product `2e8a:000f` through host access. When its stable serial matches the selected chip, retry from that confirmed BOOTSEL state with the same chip ID. This recovered both EE11 profiling cycles on 2026-11-22 and again on 2026-11-25 (`picotool` status 249, then "does not match USB path").
- For a response stall, correlate applet return, filesystem sync, pending final response, IN submit/completion and USB/PCSC state. Idle IN with a pending final response once came from a stale time-extension retry state. Reader disappearance alone cannot identify that failure.

- If a pinned flash reports a missing sysfs `serial` during CDC-to-BOOTSEL
  transition, the old USB directory may be disappearing while it is read.
  The flash wrapper treats the missing attribute as transient and waits for
  the pinned chip ID. A confirmed identity mismatch still stops the flash.

## Campaigns and VPCD

- Windows campaign return `20261128-1358-windows-results`: bundled GPPro
  uses class-file major version 61, so use Java 17+ for GPPro. The serial
  capture script fails to parse `$OutFile:` in an interpolated string. The
  filename interpolation requires `${OutFile}:`. Windows ZIPs can store
  paths with backslashes. The checker now accepts those paths on Linux
  (`20261128-1414-windows-runner-fixes`).
  Identify firmware from CPLC before attributing results to a card-name label.
- The legacy GPPro 20.01.23 `--version` lists PC/SC readers. Use `--help`
  for a card-free Java compatibility check on the bundled and legacy JARs.
  Use the host-access path whenever intentionally listing readers.
- In the `01a151df` Windows return, COM11 opened but the completed PQC
  captures were empty and the headroom gate failed for missing samples.
  Check CDC DTR before attributing this to absent reclamation. The capture
  script leaves DTR at its default and the Pico SDK gates stdio on DTR
  by default. This explanation still needs physical confirmation.
- Verify fixtures before acceptance. Use the pinned CAP and explicit current client JAR from AGENTS.md. Trust the JAR SHA-256 over the CSV version. Record image hash, reader, chip ID and serial telemetry per token. Normal empty-card images are required for acceptance. A development cycle preserves storage.
- Give each campaign a dedicated working directory and card name. Stale resume lists can silently skip methods. For an intentional resume, reuse the same card name and archived resume list, omit `-fresh`, and answer the actual resume prompt. Route reader selection by prompt.
- Direct VPCD replay needs an allowed localhost socket. PC/SC-backed VPCD can show a connected emulator while GPPro exits before sending an APDU. Preserve GPPro stderr and emulator logs, use direct VPCD where it answers the question, and defer any shared service restart while physical campaigns run.
- Deletion runs require the RP2350-overlay emulator. The runner rebuilds it and captures identity. Other VPCD suites can overwrite the shared PC build with a different profile, so build the suite's required profile first. Use a fresh emulator image and registry together, or deliberately resume both.
- The plain VPCD store can run out of flash before jc32 PQC support probes and return `SystemException_NO_RESOURCE` for all 19 rows. Run `tools/test-jcalgtest-support-vpcd` with `JCALGTEST_VARIANT=jc32` and `JCALGTEST_OBJECT_DELETION=1` to use the RP2350 overlay. See `20261201-1203-jcalgtest-pqc-client` in [progress.md](../progress.md).
- The old RSA-3072 option-1 panic combined cached-key handle pressure and deletion-pass allocation failure. Smaller handles and a Java allocation reserve reduced pressure (`a1639b68`), and safe reclaimer deferral fixed the panic (`9228c583`). MEM-01 T7/T8/T10 evidence is indexed in the [archive](archive/2026-11-21-backlog-compaction/README.md). Use the focused same-prefix replay before rerunning a full campaign.
- JCAlgTest 1.8.5-20261121 sends `10 00` (4096) and `00 40` (64) for the RSA and RSA-CRT KeyPair rows labeled 3072 and 4096, respectively. Use the pinned 1.8.6-20261201-1155 client for new jc305 runs. It sends `0C 00` and `10 00` and works with the same CAP. Preserve the earlier raw mismatch under its original client hash. See `20261201-0808-jc305-rsa-support-query` in [progress.md](../progress.md).

- `tools/run-jcalgtest` stops the client after `JCALGTEST_TIMEOUT_SECONDS` (default 900 s; prints `JCALGTEST_WATCHDOG:TIMEOUT suite exceeded 900s`). Set it explicitly for any run longer than 15 minutes.
- A wait loop using `pgrep -f AlgTestJClient` matches its own shell command line and never sees the client exit. Use `pgrep -a java | grep AlgTest`.

## Persistence and reclamation

- Distinguish live records, tombstones and stale indexes. Measure retained RAM, live handles, overlay occupancy and flash traffic independently. Low-watermark compaction must consider the pre-sweep free space and applet-requested deletion too.
- Unreadable roots, ambiguous aliases and invalid index structure must fail closed. A valid-looking body can belong to the wrong parent. Verify canonical tag hashes and trace reachable aliases through their bodies, package statics and foreign edges. A conservative partial RAM sweep is distinct from persistent erasure.
- Defer persistent reclamation during active transactions. Recoverable post-APDU reclamation failure can defer cleanup. Persistent-write exhaustion has a no-retry policy (MEM-01 T10) to avoid replaying applet effects.
- Preserve durable identity and rollback journal state on failure. Use fake flash for repeatable cut points and physical power cuts for acceptance. A successful storage-preserving firmware cycle proves a narrower recovery case.

## Build and API troubleshooting

- In an isolated checkout, `fixture-path --verify` reports `fixture escapes repository: toolchain.jc305` if `.local-toolchain` is a symlink outside that checkout. Copy the `.local-toolchain/java-card` fixture directory into the checkout. The other toolchain entries can link to the original workspace.

- LeakSanitizer can fail at startup in the restricted sandbox. The EC-group test requires leak detection and passes through host execution. Native SCP03 key and sensitive-buffer tests pass with ASan enabled and `ASAN_OPTIONS=detect_leaks=0`.
- The jc305 VPCD runner once rejected the documented client override because it pinned the older 1.8.5 JAR. The runner now checks the 2026-11-21 pin from the fixture catalog.
- The ad-hoc RISC-V `max_crypto` build failed at `native_random.cpp` with
  missing `hardware/riscv.h`. **Viable solution:** link `hardware_riscv_headers`
  to the VM object target when compiling the TRNG backend for RISC-V. The Pico
  SDK exposes the dependency through `hardware_hazard3` but omits it from
  the headers-only target used by the object build.
- Full Hazard3 compilation on GCC 16 defaulted to a newer C++ standard and
  rejected the volatile boot counter increment. **Viable solution:** build
  the full target with C++17, matching the VM objects and PC build.
- Ambient compiler flags could compile fault injection into normal ARM firmware. **Viable solution:** use the ARM wrapper, which resets compiler flags and records the matching ELF hash. Run `tools/test-no-debug-traces` against a fresh build and package. The checker requires the build ELF for its symbol check. See `20261128-1956-diagnostics-fixes`.

- In a new git worktree, `git submodule update --init` fails for `choupi/javacard-sdk/javacard-api` with `upload-pack: not our ref ea7259be…`: the pinned submodule commits exist only in the main checkout's local submodule repositories. **Viable solution (2026-11-28):** after the failed init, fetch each gitlink commit from the main checkout and check it out: `git ls-tree HEAD <path>` gives the SHA; then `git -C <path> fetch /home/agentdev/projects/pico2-jcvm/<path> <sha> && git -C <path> checkout <sha>`, for `choupi/javacard-sdk/javacard-api`, `choupi/javacard-sdk/rommask` and `choupi/os`. Nested submodules need the same treatment: `choupi/javacard-sdk/javacard-api/sdks` (otherwise `tools/build-pc` fails on missing `jc305u3_kit/lib`) and `choupi/javacard-sdk/rommask/capmap-free` (otherwise the ROM build logs a Maven `BUILD FAILURE` for a missing POM but still succeeds; the ROM hash is unchanged). Copy `.local-toolchain` from the main checkout with `cp -a`; it is a reflink copy on this filesystem.
- `tools/test-persistent-transaction` fails to link (`undefined reference to jcvm::Heap::takeReusedTraceCount` and `takeReachableTagIndexPeakBytes`): those functions are compiled only under `CHOUPI_ENABLE_PROFILING` (`choupi/src/heap.cpp:2019`), and the unit test build does not define it. Observed 2026-11-29 at `05cd5c1d`; not yet fixed (define the macro in the test CMake or stub the functions).
- `tools/test-sio-cross-aid-physical` fails on F42D (`F42DD9D07D6D2B07`): the service package INSTALL returns `6A88` (install stage 10, imported package not resident) right after the contract package LOAD verified as resident. Reproduced on 2026-11-29 with the branch firmware and with firmware built from `2f835ba0` (pre-session baseline, UF2 `c9f3fd7b…`), so the failure was already there before the security branch. The same CAP sequence installs in VPCD, with and without Descriptor. Cause not diagnosed; F42D holds JCAlgTest, which may matter.
- Follow the warning-free ARM flash gate. The pinned Rust OS and jobserver warnings were observed in [the digest build log](../artifacts/logs/build-arm-digest-streaming.log). Check the current wrapper output before treating the recorded blocker as current.
- Append new `RuntimeBridge` methods to preserve existing tokens. The converter orders classes by name. Keep `RuntimeBridge` before `SecureRandomBridge` and verify that its class token stays 0 for the SIO intercept. The ROM tool fixes package order for the Pico JCVM image because directory traversal can change after a source move. Compare the ROM payload and re-run the transaction/API suite after ROM API changes.
- Both build wrappers apply the tracked SDK naming patches at the pinned gitlinks. Use a separate checkout of those pins to rebuild an older revision, and copy the pinned Rust OS build's local `Cargo.lock` when the old checkout must build offline.
- The pre-rename ROM generator's STM32 `--compactHex` path fails above 32 KiB with an index of `-32768`. The Pico 2 ARM wrapper does not use that path. Both bootstrap names were verified using their compact binary and generated startup coordinates in `build/rename-baseline/`.
- If ECTester v0.3.2 installs but `GET INFO` returns `FF05`, its constructor skips buffer initialization when the install argument length is nine bytes or less. Recreate the instance with GPPro `--params 00000000000000000000`. Run the supplied v0.3.3 distribution JAR on Java 8. On this Linux host, point `sun.security.smartcardio.library` at `/usr/lib/x86_64-linux-gnu/libpcsclite.so.1`.
- When a Java Card API call reaches the wrong operation, check the uploaded JC305 token order against ROM exports, including inherited Key methods. Use the full native descriptor for overloads.
- On physical crypto preflight, include explicit Le where required by the probe. For JCAlgTest AES-512 ECB, `01 90 00` at prepare is correct. The benchmark supplies an XTS-sized key to ECB. The AES-256 control passes with the same CAP and input (`4e219e15`). Distinguish this from OAEP input length and raw RSA input range errors.
- On EE11, the broad symmetric probe returned `6F00` at different points in the AES-XTS 512 sequence across two runs. The instrumented rerun plateaued at 2,983 overlay bytes and panicked `Out of memory` during GP cleanup. A passing overlay simulator prefix had 95,429 bytes free. Use physical heap evidence to diagnose this failure. See `20261121-2149-ee11-kat-oom`. **Viable solution (2026-11-24, `20261124-2205-gp-delete-no-snapshot`):** GP DELETE kept one ~150 B RAM rollback snapshot per erased record, which panicked `Out of memory` once an applet owned ~1,000 records (after a JCAlgTest perf run). DELETE now uses `beginUnsnapshottedWriteTransaction()`, and rollback reloads the committed overlay with `fs_init()`. On EE11, 1,064 records: before, `SCARD_E_NOT_TRANSACTED` after 15 s with an OOM panic; after, `9000` in 2.17 s.
- The transaction probe's light install selector accepts a raw `7F` or GlobalPlatform application-parameter TLV `C9 01 7F`. A probe that only accepts the raw byte can allocate its 32,767-byte capacity array and fail physical INSTALL with `6A80` and serial `PERSIST_WRITE_FAIL size=32770`. Use GPPro `--params 7f` with the updated probe.
- Applet probes must not use `CLA 80 INS 50` (or other GlobalPlatform INS values): the card manager answers `80 50` as INITIALIZE UPDATE with `6A86` even while the applet is selected, although the PC emulator forwards it. Seen with the PQC probe FREE command (moved to INS `60`, 2026-11-24).
- PQC operations need a free persistent area and a heap block of up to 42.3 KB (ML-DSA-87 sign). EE11 with retained campaign state had 95.8 KB of 98.3 KB persistent bytes used and returned `9D05` (NO_RESOURCE) at the first ML-KEM key chunk. Viable: run the PQC suite on an empty-card image (`tools/package-empty-card-uf2` + `tools/flash`).
- SDK 26.1 tools (`.local-toolchain/java-card/provided/jc_26_1`, fixture key `toolchain.jc261`) need JDK 17; `exp2text` reads the preview export files embedded in `lib/tools.jar` (`api_export_files_preview/`). The 3.0.5 converter cannot read export format 2.3, so `-exportmap` is unusable for the ROM build; ROM tokens of the new packages are checked against the official layout instead.
- ECTester v0.3.2 extended applet (`ECTester033x`) fails every command whose data exceeds 255 bytes (P-384/P-521 external curve sets return `ILLEGAL_VALUE`). Its `readAPDU` hard-codes `cdata=5` for directly sent commands, and the reader sends extended APDUs directly whenever `…033x` selects. **Viable solution:** for full coverage, instantiate the unchanged applet class under `454354657374657230333362` (`ECTester033b`) with GPPro `--create … --params 00000000000000000000` and remove the `…033x` instance. The reader then uses `INS_BUFFER`/`INS_PERFORM` chunking. Restore `…033x` afterwards. ECTester also reads the hybrid/compressed parity byte one past the point (`buf[off+len]`), so hybrid failures are expected and correct.

### GPPro can exit zero after a Windows reader loss during CAP LOAD

The 4CDA Hazard3 return for `9fb083f0` lost the reader at final LOAD
(`84 E8 80 73`) after about 15 seconds in both runs. GPPro's exit status
allowed the old runner to continue, but the registry was ISD-only and both
clients failed SELECT. Viable solution for campaign reporting: require the
expected selectable applet in GPPro's post-install registry, preserve setup
logs, and propagate failures from the test runner. For watchdog attribution,
capture DF7E before setup and after recovery as well as serial during LOAD.


### Windows reconnect with the only reader unplugged

The Windows tester saw `0x8010001E` (PC/SC resource manager stopped) during
reader enumeration after disconnecting the last reader. The reconnect helper
now treats stopped or unavailable service as an empty reader list and opens
a fresh context on each poll. Unexpected PC/SC errors still surface. Mock
tests passed. The corrected helper then passed all three physical Windows
reconnects on normal ARM `6ca9856b`.
