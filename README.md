# Pico JCVM

## 1. Educational project — read first

<img src="docs/pico-jcvm_logo.png" alt="Pico JCVM logo" align="right" width="33%">

> [!WARNING]
> This project is **NOT production-ready. Do not use it for security-critical tasks.** It was almost completely coded by large language models, mostly GPT-6 Sol, GPT-6 Luna, and Claude Opus 5.5.
>
> This is a self-educational attempt to understand how to:
> 1. Perform complex agentic development with real physical hardware.
> 2. Keep agents working effectively day and night using skills, `/goal`, task lists, guardrails, acceptance gates, and repository cleanup.
> 3. Conduct effective functional, performance, and security reviews.
> 4. Give humans insight into what agents implemented over a day, week, or month.
> 5. Understand the architecture of the resulting system.

<br clear="right">

## 2. What this project does

This project turns a Raspberry Pi Pico 2 into a physical USB token that emulates a smart-card reader with an inserted Java Card. Your operating system sees it as a **PC/SC reader with a card**, accessible through standard smart-card tools.

The firmware implements a functional **Java Card virtual machine** and **GlobalPlatform applet management**. You can upload, install, and use Java Card applets supplied as CAP files, provided they use the supported bytecode and API subset. Applets execute on the Pico itself, with persistent data stored in flash.

The implementation is based on [CHOUPI, an open-source Java Card Virtual Machine](https://github.com/gavz/choupi), extended with Pico 2 hardware support, USB CCID transport, applet management, persistence, and native cryptography.

**v0.3** adds a Java Card 3.2 preview for ML-KEM and ML-DSA, extended APDUs, and expanded SCP03 support. Java Card Classic 3.0.5 remains the compatibility baseline. See the [v0.3 release notes](RELEASE_NOTES_v0.3.md).

![Pico JCVM firmware architecture on Pico 2](docs/pico_jcvm_firmware_architecture_flat.png)

## 3. Why to try it?

The implementation is fully functional, although not yet hardened. It is useful for:

1. Demonstrating JavaCard applets when a real smartcard is not available or does not support the required algorithms (e.g., PQC).
2. Testing applet prototypes that might block a real card (e.g., due to fault counters) — if the card gets corrupted, re-upload a fresh pico-jcvm firmware.
3. Development and analysis requiring modification of smartcard native binaries (e.g., insertion of profiling triggers into the JavaCard Virtual Machine).
4. Just curiosity — have fun :)

### Known usages

- Measured with the pinned JCAlgTest applets on the normal `max_crypto` image (one Pico 2, 2026-11-30): the 1.8.5/jc305 run completed, matching all 4,444 row identities of the jCardSim comparison with no error statuses, and the 1.8.6/jc32 run passed all 19 PQC support rows. See [Runtime support](#runtime-support) for the algorithm list, and the [JCAlgTest database](http://jcalgtest.org/) to compare with other cards.
- Test device for differential fuzzing by [JCSmartScan](https://github.com/xhanulik/JCSmartScan).

## 4. Try it

You need a Raspberry Pi Pico 2, a USB data cable, Java, and PC/SC support.

1. Download the following files.

   - The normal ARM empty-card firmware from the [Pico JCVM v0.3 release](https://github.com/mcubench/pico-jcvm/releases/tag/v0.3). Starting with the next release, the current ARM asset is named `pico-jcvm-max_crypto-arm-pico2__latest.uf2`.
   - `gp.jar` from the [latest GlobalPlatformPro release](https://github.com/martinpaljak/GlobalPlatformPro/releases/latest).
   - The pinned [1.8.5/jc305 applet CAP](tests/fixtures/external/jcalgtest/1.8.5/AlgTest_v1.8.5_jc305.cap) and [1.8.6-20261201-1155 host client](tests/fixtures/external/jcalgtest/1.8.6-20261201-1155/client/AlgTestJClient.jar) from this repository. Save the CAP as `jcalgtest.cap` beside `gp.jar`. Keep the client's [dependency directory](tests/fixtures/external/jcalgtest/1.8.4/client/lib) beside its JAR as `lib`. A repository checkout already has this layout.

2. Hold **BOOTSEL** while connecting the Pico 2. Copy the image onto the **RPI-RP2** drive; the board reboots as a USB smart-card reader. An **empty-card image erases installed applets and persistent data**.
3. Install the pinned JCAlgTest applet.

   ```bash
   java -jar gp.jar --install jcalgtest.cap
   ```

4. Run the JCAlgTest client and select the Pico reader when prompted.

   ```bash
   java -jar AlgTestJClient.jar
   ```

Unsupported algorithms are expected. A support report does not establish security or full Java Card conformance.

## 5. Architecture and development

The Pico 2 runs a native C++ Java Card VM derived from CHOUPI. It interprets installed CAP files and dispatches Java Card APIs and cryptography to native C++ code.

```text
Host application → PC/SC → USB CCID → Card manager / JCRE
                                    → CAP interpreter → Native APIs
                                                      → Flash storage
```

The compatibility baseline is **Java Card Classic 3.0.5**, with a **Java Card 3.2 preview subset** for ML-KEM and ML-DSA. The pinned JCAlgTest 1.8.5/jc305 CAP is the acceptance baseline. The pinned 1.8.6/jc32 CAP exercises the preview APIs. Both use the pinned 1.8.6-20261201-1155 host client. Full conformance to either specification remains unverified.

### Runtime support

Pico JCVM runs compatible CAPs over USB CCID, manages applets through
GlobalPlatform SCP03, and implements Java Card APIs with native
cryptography and persistent storage. The baseline is Java Card Classic
3.0.5. The 3.2 preview adds ML-KEM and ML-DSA. General firewall and
physical power-loss validation remain open.

### Current crypto coverage

The [supported profile](docs/supported-profile.md#current-crypto-coverage)
lists algorithms, key sizes and exclusions. Each image's generated support
manifest identifies the capabilities enabled for that image.

### Java Card API coverage

<a name="javacard-api-coverage"></a>
<a name="javacard-security-coverage"></a>

See the [API coverage matrix](docs/supported-profile.md#javacard-api-coverage),
[`javacard.security` coverage](docs/supported-profile.md#javacard-security-coverage),
and [3.2 preview subset](docs/supported-profile.md#java-card-32-preview-post-quantum-api).

- [Declared Java Card profile and limits](docs/supported-profile.md)
- [Architecture and layering](docs/FIRMWARE_JCVM_ARCHITECTURE.md)
- [Persistence and filesystem](docs/FILESYSTEM_ABI.md)

See [SPEC.md](SPEC.md) for product requirements and [AGENTS.md](AGENTS.md)
for development rules. [TODO.md](TODO.md) tracks open work, the
[agent handoff](.agent/HANDOFF.md) tracks current sessions, and
[progress.md](progress.md) records dated evidence. The [original port plan](docs/archive/plan.md)
records the initial scope.

## 6. Build from source

Build setup is currently manual. Initialize the required submodules and provision the dependencies described in the [toolchain notes](.agent/TOOLCHAIN.md): Pico SDK, ARM toolchain, CMake/Ninja, Rust, Java/Ant/Maven, and Java Card development dependencies.

From the repository root, use the wrappers:

```sh
./tools/doctor
./tools/build arm --profile max_crypto
./tools/package-empty-card-uf2
```

Outputs:

- Firmware: `build/arm/pico2_choupi.uf2`
- Empty-card image: `artifacts/firmware/pico-jcvm-max_crypto-arm-pico2-empty-card-current.uf2`

ARM Cortex-M33 runs the complete JCVM firmware; RISC-V (Hazard3) is out of scope.

For a full development VM cycle, identify the token and use the host USB
procedure in [AGENTS.md](AGENTS.md).

```sh
PICO_JCVM_HOST_USB_ACCESS=1 ./tools/cycle choupi --profile max_crypto --chipid "$chip_id"
```

Verify `TEST:PASS choupi_runtime` and `CYCLE:PASS` with
`target=choupi firmware=jcvm`. Record the profile, mode, and UF2 hash from
the cycle summary. The `arm-smoke` and `riscv-smoke` targets, with legacy
aliases `arm` and `riscv`, run board smoke tests.

## Test organization

1. The [JCAlgTest applet CAP](tests/fixtures/external/jcalgtest/1.8.5) and its pinned host client.
2. The [Java Card API CAP suite](tests/fixtures/external/javacard-api/provided-20261107/caps) generated from the Java Card API, exercised with its own client.
3. Known-answer cryptographic test vectors, including initialization vectors for cipher modes that use them.
4. Custom [unit tests](tests/unit), [integration tests](tests/integration), and [hardware tests](tests/hardware).

See [tests/README.md](tests/README.md) for test commands. Verify supplied fixtures with `./tools/fixture-path --verify`.
