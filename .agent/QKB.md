# Issue knowledge base

Reusable diagnoses and recovery procedures. Search the
[archived catalog](archive/QKB_INDEX.md) for historical incidents and
[progress](../progress.md) for evidence IDs.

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

- **Viable solution (2026-12-12).** When picotool cannot reset the running
  CDC/CCID composite device, the flash wrapper revalidates the chip and maps
  the selected sysfs USB path to its CDC interface 0. On 22A9, this reset
  interrupted normal RSA key generation and returned to a healthy VM.
  See `20261212-1553-bootsel-recovery`.

- Driver installation can interrupt PC/SC campaigns. A storage-preserving
  cycle of the same image recovered a live-but-unregistered token after a
  restart. See the [physical-token procedure](../reference/physical-token-access/SKILL.md).
- Wait for the exact nonempty reader name before invoking GPPro or SmartcardIO. GPPro with an empty reader redirected management APDUs to another token and disrupted its campaign. GPPro CAP inspection can initialize PC/SC too.
- **Viable solution (2026-12-03).** The power-up probe checks GPPro's
  connection trace and the SmartcardIO reader name against the same
  exact reader. The two-reader regression passes offline. Use the
  standalone APDU probe's `--reader` option whenever several readers match.
- After an apparently successful flash followed by picotool failure, inspect the selected token's re-enumeration and bounded runtime output before deciding whether to retry. See [verified-flash incident](archive/2026-11-21-backlog-compaction/QKB.md#picotool-aborts-after-verified-flash--identity-pinned-runtime-recovery--2026-11-14).
- On a CDC-to-BOOTSEL transition, the disappearing runtime sysfs directory
  can temporarily lack its serial. The wrapper waits for the selected chip
  ID. If it reports failure and a stable BOOTSEL serial matches that chip,
  retry from the confirmed BOOTSEL state through host access. A confirmed
  mismatch stops the flash.
- **Viable solution (2026-12-09).** A CCID reset did not restore fresh native
  allocation conditions for a maximum-size positive control. Release probe
  references and restart the application through CDC-to-BOOTSEL plus
  `picotool reboot -a --ser <chip-id>`, then poll the bounded exact reader.
  This preserves storage while giving the allocation retry a fresh runtime;
  see the 15-case RTK-04 matrix in the 2026-12-08 CAP-validation review.
- For a response stall, correlate applet return, filesystem sync, pending
  response, IN submit/completion and USB/PC/SC state. A stale time-extension
  retry once left IN idle with a pending response.
- An interrupted `test-symm-crypto-pcsc` (`SCARD_E_NOT_TRANSACTED`,
  `PCSC:CLEANUP_FAIL`) leaves its probe (`A00000015100020101`,
  `A000000151000201`) installed, and the next run refuses with "probe AID
  is already present". Viable solution (2026-12-21, F42D): list the card,
  then use the same GPPro command as the test's cleanup, `--delete` the
  applet and then the package, and list again. Before blaming a firmware
  change, A/B the image: PCSC-DROP-LAYOUT-20261221 in TODO reproduced 3
  times out of 3 with a change nothing reads, and passed 3 times out of 3
  without it. That A/B was misleading: another session had reflashed the
  token mid-run. Before blaming firmware for a sudden PC/SC drop or USB
  re-enumeration, check every worktree's `artifacts/logs/cycle-*` and
  physical logs for the chip ID in that window. Also check that the serial
  output matches the expected build mode: profiling lines on a "normal"
  image mean another image is running.

## Campaigns and VPCD

- **Viable solution (2026-12-10).** PC/SC runners skipping with
  `reason=live_campaign` while nothing runs: the preflight
  (`pcsc_busy_reason`, `tools/common.sh`) uses `pgrep -f`, so any live
  shell whose command line contains `AlgTestJClient`, `jcalgtest-apdu-watchdog`
  or `tools/monitor` matches. That includes a shell that ran the AGENTS.md
  check `pgrep -fa '...'` and then started the tier in the same command.
  Run the check as its own command, then start the tier separately.
- Check the bundled GPPro JAR's Java compatibility before Windows runs.
  The 2026-11-28 bundle used class-file major version 61 (Java 17+).
  See `20261128-1414-windows-runner-fixes` for the PowerShell interpolation
  and ZIP separator fixes. Attribute firmware using CPLC.
- **Viable solution (2026-12-03).** The Windows profile packagers use
  `tools/package-empty-card-uf2` and check the packaged UF2 against its normal
  build. The plain build UF2 preserves card storage. Packaging holds the
  shared build lock through staging so each image stays paired with its
  generated support CSV.
- **Viable solution (2026-12-13).** A concurrent ARM build can replace
  shared UF2 provenance between a flash and an identity-checked PC/SC probe.
  Hold `build/.tools-build.lock` on descriptor 9 through the cycle and the
  bounded probe. The wrappers inherit that descriptor. A profiling retry on
  22A9 passed image identity, the applet check and cleanup with this lock held.
- The legacy GPPro 20.01.23 `--version` lists PC/SC readers. Use `--help`
  for a card-free Java compatibility check on the bundled and legacy JARs.
  Use the host-access path whenever intentionally listing readers.
- In the `01a151df` Windows return, COM11 opened but the completed PQC
  captures were empty and the headroom gate failed for missing samples.
  Check CDC DTR before attributing this to absent reclamation. The capture
  script leaves DTR at its default and the Pico SDK gates stdio on DTR
  by default. This explanation still needs physical confirmation.
- Give each campaign a dedicated working directory and card name. Stale resume lists can silently skip methods. For an intentional resume, reuse the same card name and archived resume list, omit `-fresh`, and answer the actual resume prompt. Route reader selection by prompt.
- Direct VPCD replay needs an allowed localhost socket. PC/SC-backed VPCD can show a connected emulator while GPPro exits before sending an APDU. Preserve GPPro stderr and emulator logs, use direct VPCD where it answers the question, and defer any shared service restart while physical campaigns run.
- Deletion runs require the RP2350-overlay emulator. The runner rebuilds it and captures identity. Other VPCD suites can overwrite the shared PC build with a different profile, so build the suite's required profile first. Use a fresh emulator image and registry together, or deliberately resume both.
- If all 19 jc32 PQC probes return `SystemException_NO_RESOURCE` in VPCD,
  check for an undersized plain store. The [test procedure](../tests/README.md#jcalgtest-inputs)
  selects the RP2350 storage overlay.
- The old RSA-3072 option-1 panic combined cached-key handle pressure and deletion-pass allocation failure. Smaller handles and a Java allocation reserve reduced pressure (`a1639b68`), and safe reclaimer deferral fixed the panic (`9228c583`). MEM-01 T7/T8/T10 evidence is indexed in the [archive](archive/2026-11-21-backlog-compaction/README.md). Use the focused same-prefix replay before rerunning a full campaign.
- A historical JCAlgTest client mislabeled the RSA/RSA-CRT 3072 and 4096
  KeyPair requests. Use the current pin and preserve old results with their
  original JAR hash (`20261201-0808-jc305-rsa-support-query`).
- **Viable solution (2026-12-03).** The pinned 1.8.6 client runs its bundled
  1.8.6_jc305 applet in jCardSim. For a 1.8.5_jc305 extended card report,
  use `jcalgtest.reference` with
  `--applet-version-pair 1.8.6_jc305 1.8.5_jc305`. A status or profile
  failure after `COMPARE:ROWS` needs separate investigation.

- `tools/run-jcalgtest` stops the client after `JCALGTEST_TIMEOUT_SECONDS` (default 900 s; prints `JCALGTEST_WATCHDOG:TIMEOUT suite exceeded 900s`). Set it explicitly for any run longer than 15 minutes.
- A wait loop using `pgrep -f AlgTestJClient` matches its own shell command line and never sees the client exit. Use `pgrep -a java | grep AlgTest`.

## Persistence and reclamation

- Distinguish live records, tombstones and stale indexes. Measure retained RAM, live handles, overlay occupancy and flash traffic independently. Low-watermark compaction must consider the pre-sweep free space and applet-requested deletion too.
- Unreadable roots, ambiguous aliases and invalid index structure must fail closed. A valid-looking body can belong to the wrong parent. Verify canonical tag hashes and trace reachable aliases through their bodies, package statics and foreign edges. A conservative partial RAM sweep is distinct from persistent erasure.
- Defer persistent reclamation during active transactions. Recoverable post-APDU reclamation failure can defer cleanup. Persistent-write exhaustion has a no-retry policy (MEM-01 T10) to avoid replaying applet effects.
- Preserve durable identity and rollback journal state on failure. Use fake flash for repeatable cut points and physical power cuts for acceptance. A successful storage-preserving firmware cycle proves a narrower recovery case.

## Build and API troubleshooting

- Images from `tools/build` are never byte-identical, even from the same
  commit. Each build embeds a random 16-byte `image_build_id`
  (`tools/build`, `secrets.token_hex(16)`; on-card identity from `b16b5ec3`),
  and `cplc_source_id` holds the commit. Confirmed 2026-12-21 (`754cf4ee`,
  max_crypto, same build tree): two builds differ only in those 16 bytes
  (`.bin` offset 578805). ROM, JNI header and support-selection hashes are
  equal. To compare images, mask the ID or compare the provenance hashes;
  identify a flashed image by its ID, not its UF2 hash. A fresh checkout in
  another path was not tested.

### Scripted edits can rewrite mixed CRLF sources

Some sources mix CRLF and LF lines (for example `choupi/src/context.cpp`,
`stack.hpp`, `jc_handlers/jc_method.cpp`). Python `read_text`/`write_text`
turns every line into LF, so `git diff --stat` shows the whole file changed.
Viable solution (2026-12-20): edit such files with the Edit tool or in binary
mode, and compare `git diff --stat` with the intended change before tests;
to repair, rebuild the file from `git show HEAD:<file>` keeping each unchanged
line's original ending.

- **Viable solution (2026-12-12).** If the PC linker reports BFD errors and
  `No space left on device` under `/tmp`, confirm the filesystem with `df -h`.
  Create a temporary directory on the workspace volume and set `TMPDIR` to
  its absolute path for `tools/build-pc`. See
  `20261212-1514-native-framework-constructors` in the progress log.

- In an isolated checkout, `fixture-path --verify` reports `fixture escapes repository: toolchain.jc305` if `.local-toolchain` is a symlink outside that checkout. Copy the `.local-toolchain/java-card` fixture directory into the checkout. The other toolchain entries can link to the original workspace.

- LeakSanitizer can fail at startup in the restricted sandbox. The EC-group test requires leak detection and passes through host execution. Native SCP03 key and sensitive-buffer tests pass with ASan enabled and `ASAN_OPTIONS=detect_leaks=0`.
- For the ad hoc Hazard3 TRNG and C++ build history, see the
  [investigation](../docs/archive/riscv_support_20261129.md) and the
  pre-cleanup QKB at `b800e760`.
- Ambient compiler flags could compile fault injection into normal ARM firmware. **Viable solution:** use the ARM wrapper, which resets compiler flags and records the matching ELF hash. Run `tools/test-no-debug-traces` against a fresh build and package. The checker requires the build ELF for its symbol check. See `20261128-1956-diagnostics-fixes`.

- **Viable solution on the monorepo branch:** use a fresh worktree, initialize only the [two ARM/PC dependencies](../choupi/SOURCES.md) and build normally. The following two notes concern historical checkouts.
- In a pre-migration worktree, `git submodule update --init` fails for `choupi/javacard-sdk/javacard-api` with `upload-pack: not our ref ea7259be…`: the pinned submodule commits exist only in the main checkout's local submodule repositories. **Viable solution (2026-11-28):** after the failed init, fetch each gitlink commit from the main checkout and check it out: `git ls-tree HEAD <path>` gives the SHA; then `git -C <path> fetch /home/agentdev/projects/pico2-jcvm/<path> <sha> && git -C <path> checkout <sha>`, for `choupi/javacard-sdk/javacard-api`, `choupi/javacard-sdk/rommask` and `choupi/os`. Nested submodules need the same treatment: `choupi/javacard-sdk/javacard-api/sdks` (otherwise `tools/build-pc` fails on missing `jc305u3_kit/lib`) and `choupi/javacard-sdk/rommask/capmap-free` (otherwise the ROM build logs a Maven `BUILD FAILURE` for a missing POM but still succeeds; the ROM hash is unchanged). Copy `.local-toolchain` from the main checkout with `cp -a`; it is a reflink copy on this filesystem.
- Bisecting in a worktree (`20261201-1931-global-heap-exit-order`): `tools/build-pc` does not apply the `choupi-os-*` patches (only `tools/build` does), so run `tools/apply-choupi-os-patches` after each checkout or the emulator panics in `fs.rs`; `git bisect run` exports `GIT_DIR`, so the script must `unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE` or nested `git -C` calls (Mbed TLS revision check) see the worktree. **Viable solution:** both, plus a hard-linked `.local-toolchain` (`cp -al`) to pass the fixture guard.
- An ARM build regenerates the ROM mask under `build/choupi-pc` and can leave it without the `choupi` emulator binary; VPCD tests then fail with `--emulator not found`. Rerun `tools/build-pc --profile max_crypto`.
- `jc_cap_class_component::classInfoStartOffset()` is only valid for CAP 2.2+; on a CAP 2.1 Class component it can misread data as a signature pool and return a mid-record offset. Production callers gate on `minor_version >= 2` (CAPIN-07 review `419b44b0`).
- `tools/test-persistent-transaction` fails to link (`undefined reference to jcvm::Heap::takeReusedTraceCount` and `takeReachableTagIndexPeakBytes`): those functions are compiled only under `CHOUPI_ENABLE_PROFILING` (`choupi/src/heap.cpp:2019`), and the unit test build does not define it. Observed 2026-11-29 at `05cd5c1d`; not yet fixed (define the macro in the test CMake or stub the functions).
- F42D returned `6A88` on SIO service INSTALL after the contract was
  verified resident, including on baseline `2f835ba0`. The same CAP sequence
  passed in VPCD with or without Descriptor. The SIO cause is unverified.
  A distinct RMI INSTALL `6A88` on F42D cleared after an approved wipe. See
  RMI-PHYSICAL-6A88 in the [disposition record](archive/2026-12-01-task-dispositions.md#security-work-history).
- Follow the warning-free ARM flash gate. The pinned Rust OS and jobserver warnings were observed in [the digest build log](../artifacts/logs/build-arm-digest-streaming.log). Check the current wrapper output before treating the recorded blocker as current.
- Append new `RuntimeBridge` methods to preserve existing tokens. The converter orders classes by name. Keep `RuntimeBridge` before `SecureRandomBridge` and verify that its class token stays 0 for the SIO intercept. The ROM tool fixes package order for the Pico JCVM image because directory traversal can change after a source move. Compare the ROM payload and re-run the transaction/API suite after ROM API changes.
- Both build wrappers apply the tracked SDK naming patches at the pinned gitlinks. Use a separate checkout of those pins to rebuild an older revision, and copy the pinned Rust OS build's local `Cargo.lock` when the old checkout must build offline.
- If ECTester v0.3.2 installs but `GET INFO` returns `FF05`, its constructor skips buffer initialization when the install argument length is nine bytes or less. Recreate the instance with GPPro `--params 00000000000000000000`. Run the supplied v0.3.3 distribution JAR on Java 8. On this Linux host, point `sun.security.smartcardio.library` at `/usr/lib/x86_64-linux-gnu/libpcsclite.so.1`.
- If PC/VPCD GP DELETE of a package fails with `6581` and `VPCD:DELETE_FAIL stage=3` after a ROM change, check the PC ROM parser before the code under test. `choupi/src/pc_rommask.cpp` once ignored the ROM filesystem record framing and kept reading components past a CAP record. When the record's CRC byte was an unused component tag (8 = Static Field), `javacardx.crypto` gained a garbage Static Field component and `clearStaticReferencesOwnedBy` rejected it (`InvalidStaticLayout`). The ARM firmware reads exact record lengths and was unaffected. **Viable solution (2026-12-20, `20261220-1530-inv03-batch1`):** the PC parser takes each ROM package from its filesystem record `{0x01, id}`; `tools/test-pc-rommask` covers a CRC byte equal to a component tag.
- When a Java Card API call reaches the wrong operation, check the uploaded JC305 token order against ROM exports, including inherited Key methods. Use the full native descriptor for overloads.
- On physical crypto preflight, include explicit Le where required by the probe. For JCAlgTest AES-512 ECB, `01 90 00` at prepare is correct. The benchmark supplies an XTS-sized key to ECB. The AES-256 control passes with the same CAP and input (`4e219e15`). Distinguish this from OAEP input length and raw RSA input range errors.
- On EE11, the broad symmetric probe returned `6F00` at different points in the AES-XTS 512 sequence across two runs. The instrumented rerun plateaued at 2,983 overlay bytes and panicked `Out of memory` during GP cleanup. A passing overlay simulator prefix had 95,429 bytes free. Use physical heap evidence to diagnose this failure. See `20261121-2149-ee11-kat-oom`. **Viable solution (2026-11-24, `20261124-2205-gp-delete-no-snapshot`):** GP DELETE kept one ~150 B RAM rollback snapshot per erased record, which panicked `Out of memory` once an applet owned ~1,000 records (after a JCAlgTest perf run). DELETE now uses `beginUnsnapshottedWriteTransaction()`, and rollback reloads the committed overlay with `fs_init()`. On EE11, 1,064 records: before, `SCARD_E_NOT_TRANSACTED` after 15 s with an OOM panic; after, `9000` in 2.17 s.
- The transaction probe's light install selector accepts a raw `7F` or GlobalPlatform application-parameter TLV `C9 01 7F`. A probe that only accepts the raw byte can allocate its 32,767-byte capacity array and fail physical INSTALL with `6A80` and serial `PERSIST_WRITE_FAIL size=32770`. Use GPPro `--params 7f` with the updated probe.
- Applet probes must not use `CLA 80 INS 50` (or other GlobalPlatform INS values): the card manager answers `80 50` as INITIALIZE UPDATE with `6A86` even while the applet is selected, although the PC emulator forwards it. Seen with the PQC probe FREE command (moved to INS `60`, 2026-11-24).
- PQC operations need a free persistent area and a heap block of up to 42.3 KB (ML-DSA-87 sign). EE11 with retained campaign state had 95.8 KB of 98.3 KB persistent bytes used and returned `9D05` (NO_RESOURCE) at the first ML-KEM key chunk. Viable: run the PQC suite on an empty-card image (`tools/package-empty-card-uf2` + `tools/flash`).
- SDK 26.1 tools (`.local-toolchain/java-card/provided/jc_26_1`, fixture key `toolchain.jc261`) need JDK 17; `exp2text` reads the preview export files embedded in `lib/tools.jar` (`api_export_files_preview/`). The 3.0.5 converter cannot read export format 2.3, so `-exportmap` is unusable for the ROM build; ROM tokens of the new packages are checked against the official layout instead.
- ECTester v0.3.2 extended applet (`ECTester033x`) fails every command whose data exceeds 255 bytes (P-384/P-521 external curve sets return `ILLEGAL_VALUE`). Its `readAPDU` hard-codes `cdata=5` for directly sent commands, and the reader sends extended APDUs directly whenever `…033x` selects. **Viable solution:** for full coverage, instantiate the unchanged applet class under `454354657374657230333362` (`ECTester033b`) with GPPro `--create … --params 00000000000000000000` and remove the `…033x` instance. The reader then uses `INS_BUFFER`/`INS_PERFORM` chunking. Restore `…033x` afterwards. ECTester also reads the hybrid/compressed parity byte one past the point (`buf[off+len]`), so hybrid failures are expected and correct.
- A physical `tools/test-symm-crypto-pcsc` that times out mid-run after about 2,000 passes while the token stays enumerated and the cleanup DELETE succeeds may be LAYOUT-STALL, not the change under test: on `63824bf8` adding five unrelated natives removes the stall that the five `OneShot.open` natives cause. Before blaming a change, add an unrelated native of similar size and rerun (`tests/regressions/layout-stall`, Step-Id `20261220-1740-inv03-oneshot-open`). Not a viable solution yet: the root cause is open.
- **Update (2026-12-22, `20261222-1900-perf-merge-layout`):** check the APDU span (first to last `transmit_ns`) before suspecting a hang. `test-symm-crypto-pcsc` applied `PICO_JCVM_APDU_TIMEOUT_SECONDS` (default 120 s) to the whole run, and normal images need 106–127 s depending only on code layout (XIP cache). Archived "stalls" all end at an APDU span of about 119 s. **Viable solution (confirmed by rerunning both LAYOUT-STALL patches, `20261222-2100-layout-stall-rerun`: 2208/0 in 128 s and 112 s):** the default is now 300 s, and the wrapper prints `PCSC:RUN_BUDGET_EXCEEDED` when the budget expires. Do not compare symm timings across builds as a code-path cost unless the difference exceeds layout variance (about ±8 %).

### GPPro can exit zero after a Windows reader loss during CAP LOAD

On 4CDA (`9fb083f0`, Hazard3), final LOAD lost the reader after about
15 seconds twice. GPPro exited successfully with only the ISD installed.
Viable solution for reporting: verify the selectable applet in the registry,
retain setup logs and propagate runner failures. For watchdog attribution,
capture DF7E before setup and after recovery plus serial during LOAD.

### Windows reconnect with the only reader unplugged

A last-reader disconnect can stop the PC/SC service (`0x8010001E`).
The reconnect helper treats stopped or unavailable service as an empty list,
opens a fresh context per poll and surfaces other errors. Mock tests and
three physical Windows reconnects passed on normal ARM `6ca9856b`.
