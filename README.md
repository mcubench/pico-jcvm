# Pico JCVM

## 1. What this project does

This project turns a Raspberry Pi Pico 2 into a physical USB token that emulates a smart-card reader with an inserted Java Card. Your operating system sees it as a **PC/SC reader with a card**, accessible through standard smart-card tools.

The firmware implements a functional **Java Card virtual machine** and **GlobalPlatform applet management**. You can upload, install, and use Java Card applets supplied as CAP files, provided they use the supported bytecode and API subset. Applets execute on the Pico itself, with persistent data stored in flash.

The implementation is based on [CHOUPI, an open-source Java Card Virtual Machine](https://github.com/gavz/choupi), extended with Pico 2 hardware support, USB CCID transport, applet management, persistence, and native cryptography.

**v0.4** strengthens applet isolation, CAP validation and error recovery. Java Card Classic 3.0.5 remains the compatibility baseline, with a Java Card 3.2 preview for ML-KEM and ML-DSA. See the [v0.4 release notes](RELEASE_NOTES_v0.4.md).

![Pico JCVM firmware architecture on Pico 2](docs/pico_jcvm_firmware_architecture_flat.png)

## 2. Educational project — read first

<img src="docs/pico-jcvm_logo.png" alt="Pico JCVM logo" align="right" width="33%">

> [!WARNING]
> This project is **NOT production-ready. Do not use it for security-critical tasks.** It was coded entirely by large language models, mostly GPT-6 Sol, GPT-6 Luna, and Claude Opus 5.5.
>
> This is a self-educational attempt to understand how to:
> 1. Perform complex agentic development with real physical hardware.
> 2. Keep agents working effectively day and night using skills, `/goal`, task lists, guardrails, acceptance gates, and repository cleanup.
> 3. Conduct effective functional, performance, and security reviews.
> 4. Give humans insight into what agents implemented over a day, week, or month.
> 5. Understand the architecture of the resulting system.

<br clear="right">

## 3. Why to try it?

The implementation is fully functional and is security hardened (but not yet equal to certified cryptographic smartcards). It is useful for:

1. Demonstrating JavaCard applets when a real smartcard is not available or does not support the required algorithms (e.g., PQC).
2. Testing applet prototypes that might block a real card (e.g., due to fault counters) — if the card gets corrupted, re-upload a fresh pico-jcvm firmware.
3. Development and analysis requiring modification of smartcard native binaries (e.g., insertion of profiling triggers into the JavaCard Virtual Machine).
4. Just curiosity — have fun :)

### Known usages

- Comparing [crypto coverage](#current-crypto-coverage) with other cards using [JCAlgTest](http://jcalgtest.org/).
- Test device for differential fuzzing by [JCSmartScan](https://github.com/xhanulik/JCSmartScan).

## 4. Try it

You need a Raspberry Pi Pico 2, a USB data cable, Java, and PC/SC support.

1. Buy a [Raspberry Pi Pico 2](https://www.raspberrypi.com/products/raspberry-pi-pico-2/) (~$6, Wi-Fi not required).
2. Download the following files.

   - The normal ARM empty-card firmware `pico-jcvm-max_crypto-arm-pico2__latest.uf2` from the [Pico JCVM v0.4.2 release](https://github.com/mcubench/pico-jcvm/releases/tag/v0.4.2).
   - `gp.jar` from the [latest GlobalPlatformPro release](https://github.com/martinpaljak/GlobalPlatformPro/releases/latest).
   - The pinned [JCAlgTest 1.8.6/jc32 applet CAP with PQC support](tests/fixtures/external/jcalgtest/1.8.6/AlgTest_v1.8.6_jc32.cap) and [JCAlgTest 1.8.6 host client](tests/fixtures/external/jcalgtest/1.8.6-20261201-1155/client/AlgTestJClient.jar) from this repository. Save the CAP as `jcalgtest.cap` beside `gp.jar`. Keep the client's [dependency directory](tests/fixtures/external/jcalgtest/1.8.4/client/lib) beside its JAR as `lib`. A repository checkout already has this layout.

3. Hold **BOOTSEL** button while connecting the Pico 2 into USB port. Copy the image onto the **RPI-RP2** drive; the board reboots as a USB smart-card reader. An **empty-card image erases installed applets and persistent data**.
4. Install the pinned JCAlgTest applet.

   ```bash
   java -jar gp.jar --install jcalgtest.cap
   ```

5. Run the JCAlgTest client and select the Pico reader when prompted.

   ```bash
   java -jar AlgTestJClient.jar
   ```

Unsupported algorithms are expected, but the current coverage of JavaCard API is surpassing all known cards in [JCAlgTest database](https://jcalgtest.org).

## 5. Architecture and development

Pico JCVM is a native C++ VM derived from CHOUPI.

- [Functional architecture](docs/FUNCTIONAL_ARCHITECTURE.md) follows an APDU from USB transport through bytecode execution and explains how the VM manages objects and persistent storage.
- [Security architecture](docs/SECURITY_ARCHITECTURE.md) describes trust boundaries, CAP validation, applet isolation and known limitations.
- [Architecture and layering](docs/FIRMWARE_JCVM_ARCHITECTURE.md)
- [Persistence and filesystem](docs/FILESYSTEM_ABI.md)
- [Security specification](SEC_SPEC.md) and [product specification](SPEC.md) define the invariants that guide development.

```text
Host application → PC/SC → USB CCID → Card manager / JCRE
                                    → CAP interpreter → Native APIs
                                                      → Flash storage
```

The compatibility baseline is **Java Card Classic 3.0.5**, with a **Java Card 3.2 preview subset** for ML-KEM and ML-DSA. Full conformance to either specification remains unverified.

### Runtime support

| Feature | Status | Coverage / limits |
| --- | --- | --- |
| CAP loading and bytecode interpretation | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Accepts CAP 2.1/2.2 and Compact CAP 2.3 when the components and virtual method token mappings are compatible. Newer imports are accepted for selected ROM packages. Installation rejects references to unavailable API classes or methods. |
| Applet lifecycle | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Installation, selection, and deletion. |
| GlobalPlatform card management | ![Supported](https://img.shields.io/badge/supported-brightgreen) | SCP03 S8, including command and response authentication and encryption, plus LOAD, INSTALL, SELECT, DELETE, GET DATA, GET STATUS and PUT KEY. An empty card starts with test key `40..4F`. Replace it with `gp --mode enc --lock KEY`. PUT KEY requires command encryption. |
| Framework APIs | ![Partial](https://img.shields.io/badge/partial-yellow) | `Util`, `OwnerPIN`, and implemented `JCSystem` transient-memory and transaction operations. See [Java Card API coverage](#javacard-api-coverage) for details. |
| Native cryptography | ![Partial](https://img.shields.io/badge/partial-yellow) | AES, DES and RSA ciphers, SHA digests, checksums, random number generation, MACs, digital signatures, elliptic-curve key agreement, and the Java Card 3.2 preview ML-KEM and ML-DSA APIs in `max_crypto`. See [Java Card API coverage for `javacard.security`](#javacard-security-coverage). |
| Garbage collection | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Enabled in normal builds. `JCSystem.requestObjectDeletion()` queues reclamation of unreachable persistent objects after the APDU unwinds. Mixed-owner reachability and recovery after interruption remain open. |
| Persistent objects in flash | ![Partial](https://img.shields.io/badge/partial-yellow) | Installed packages, applet instances and persistent objects survive a reset. The CRC-protected flash journal supports atomic individual updates, atomic `Util` block updates and transactions. Transient data stays in RAM. |
| Cross-applet sharing and firewall | ![Partial](https://img.shields.io/badge/partial-yellow) | A reachable Shareable proxy blocks deletion of its provider until the reference is released or the card is reset. General firewall and multi-applet isolation remain incomplete. |
| Optional packages absent from the ROM mask | ![Unsupported](https://img.shields.io/badge/unsupported-red) | Imports such as `javacardx.external` are rejected. |
| Logical channels | ![Unsupported](https://img.shields.io/badge/unsupported-red) | Outside the current firmware scope. |
| Short APDUs and response chaining | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Standard short command/response path. |
| Extended-length APDUs | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Up to 1,022 bytes of command or response data for applets implementing `ExtendedLength`. Each command fits in one CCID XfrBlock. The GlobalPlatform card manager also accepts extended commands of up to 1,022 bytes under SCP03 (C-MAC over the extended header). |
| T=1 waiting-time extension | ![Unsupported](https://img.shields.io/badge/unsupported-red) | Outside the current firmware scope. |

### Current crypto coverage

| Area | Implemented algorithms |
| --- | --- |
| Symmetric ciphers | AES in CBC, ECB, CTR, CFB128 and XTS modes. XTS uses paired keys totaling 256 or 512 bits and accepts data units of 16 to 32,767 bytes. AES-CCM and AES-GCM through `AEADCipher`. DES and two-key or three-key Triple DES in CBC and ECB modes. AES and DES-family CBC/ECB support no padding, ISO 9797-1 methods 1 and 2, and PKCS #5 padding. |
| Asymmetric ciphers | Raw RSA, RSAES-PKCS1-v1_5 and RSAES-OAEP. Elliptic-curve encryption (ECIES) is unavailable. |
| Digital signatures | Elliptic Curve Digital Signature Algorithm (ECDSA) with SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512. RSA PKCS #1 v1.5 and RSA-PSS with the same SHA variants, plus RSA ISO 9796 with SHA-1, including message recovery. |
| Message authentication codes | HMAC with SHA-1, SHA-256, SHA-384, SHA-512, MD5 or RIPEMD-160. AES CBC-MAC without padding and AES-CMAC. DES-family 4- and 8-byte MACs with no padding, ISO 9797-1 methods 1 and 2 (including algorithm 3), or PKCS #5 padding. |
| Digests and checksums | SHA-1, SHA-224/256/384/512, SHA3-224/256/384/512, and ISO 3309 CRC16 and CRC32. `InitializedMessageDigest` supports SHA-1 and SHA-2 state import. |
| Key management | AES-128/192/256 and paired AES keys for XTS, DES, two-key and three-key Triple DES, and HMAC keys. Key storage and on-card key-pair generation for RSA, RSA-CRT and supported prime-field elliptic curves. `KeyPair(PublicKey, PrivateKey)` reuses matching supplied RSA, RSA-CRT or EC keys. RSA generation retains a preloaded public exponent, and EC generation accepts an alternate generator on the built-in curve and validates preloaded public domain parameters. |
| Elliptic-curve key agreement | ECDH and cofactor ECDH with hashed or raw output, ECDH with raw X/Y output, and PACE Generic Mapping. Accepts X9.62 uncompressed and parity-checked hybrid public points, plus compressed points on supported curves with field prime p ≡ 3 (mod 4). Compressed P-224 points are unavailable. EC private keys can hold the 161-bit scalar needed for secp160r1. |
| Post-quantum cryptography | ML-KEM-512/768/1024 encapsulation and decapsulation, and ML-DSA-44/65/87 signing and verification, including pure ML-DSA with streaming messages and the external-μ variants. FN-DSA-512/1024 (Falcon, pre-standard FIPS 206 draft) hedged signing and verification with streaming messages and external μ, as a [CHOUPI extension](docs/supported-profile.md#choupi-extensions-fn-dsa-pre-standard) using proprietary constants. |
| Random data | Pseudo-random, secure random and preseeded DRBG, plus hardware TRNG on the Pico 2. |

The table describes `max_crypto`, which enables RSA and RSA-CRT through 3072 bits. The [build profile configuration](config/javacard-support.json) defines the algorithm and key-size selections. The generated manifest identifies the capabilities enabled in each image.

`ALG_XDH` remains unavailable because the ROM lacks its named-parameter key types. The legacy RSA ISO14888/ISO9796 **Cipher** IDs and the 192-/256-bit-block AES CBC/ECB and MAC NOPAD IDs are excluded. Standard 128-bit-block AES CBC/ECB and MAC support 192- and 256-bit keys.

### Java Card API coverage

<a name="javacard-api-coverage"></a>

The table describes [Java Card Classic 3.0.5 API](https://docs.oracle.com/en/java/javacard/3.0.5/index.html) coverage and the [Java Card 3.2 PQC preview](docs/supported-profile.md#java-card-32-preview-post-quantum-api). The class lists include dependencies referenced by the [API test CAPs](tests/fixtures/external/javacard-api/provided-20261107/caps). See [Declared Java Card profile and limits](docs/supported-profile.md).

| API package | Classes and interfaces | Coverage |
| --- | --- | --- |
| `java.rmi` | `Remote` | ![Partial](https://img.shields.io/badge/partial-yellow)<br>**Supported:** the `Remote` interface used by Java Card RMI. |
| `javacard.framework` | `AID`, `APDU`, `APDUException`, `Applet`, `AppletEvent`, `CardException`, `CardRuntimeException`, `ISO7816`, `ISOException`, `JCSystem`, `MultiSelectable`, `OwnerPIN`, `OwnerPINBuilder`, `OwnerPINx`, `OwnerPINxWithPredecrement`, `PIN`, `PINException`, `SensitiveArrays`, `Shareable`, `SystemException`, `TransactionException`, `UserException`, `Util` | ![Partial](https://img.shields.io/badge/partial-yellow)<br>**Supported:** applet lifecycle, short and extended APDUs, transactions, transient memory, PIN operations and object deletion.<br>**Unsupported:** `SensitiveArrays.makeIntegritySensitiveArray()` and integrity checks on such arrays, and `MultiSelectable.select(boolean)` and `deselect(boolean)` across logical channels. |
| `javacard.framework.service` | `BasicService`, `CardRemoteObject`, `Dispatcher`, `RMIService`, `RemoteService`, `SecurityService`, `Service`, `ServiceException` | ![Supported](https://img.shields.io/badge/supported-brightgreen) Supports service dispatch, security services and RMI service APIs. |
| <a name="javacard-security-coverage"></a>`javacard.security` | `AESKey`, `Checksum`, `CryptoException`, `DESKey`, `DHKey`, `DHPrivateKey`, `DHPublicKey`, `DSAKey`, `DSAPrivateKey`, `DSAPublicKey`, `ECKey`, `ECPrivateKey`, `ECPublicKey`, `HMACKey`, `InitializedMessageDigest`, `InitializedMessageDigest.OneShot`, `Key`, `KeyAgreement`, `KeyBuilder`, `KeyPair`, `KoreanSEEDKey`, `MessageDigest`, `MessageDigest.OneShot`, `PrivateKey`, `PublicKey`, `RSAPrivateCrtKey`, `RSAPrivateKey`, `RSAPublicKey`, `RandomData`, `RandomData.OneShot`, `SecretKey`, `Signature`, `Signature.OneShot`, `SignatureMessageRecovery` | ![Partial](https://img.shields.io/badge/partial-yellow)<br>**Supported:** Key management, digests, checksums, random data, signatures, key agreement and variable-length HMAC keys.<br>**Unsupported:** `KoreanSEEDKey`, `DSAKey`, `DSAPublicKey`, `DSAPrivateKey`, `DHKey`, `DHPublicKey` and `DHPrivateKey`. |
| `javacardx.apdu` | `ExtendedLength` | ![Supported](https://img.shields.io/badge/supported-brightgreen) Applet opt-in for extended APDUs. |
| `javacardx.apdu.util` | `APDUUtil` | ![Supported](https://img.shields.io/badge/supported-brightgreen) Supports the `APDUUtil` CLA helpers. |
| `javacardx.biometry` | `BioBuilder`, `BioException`, `BioTemplate`, `OwnerBioTemplate`, `SharedBioTemplate` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.biometry1ton` | `Bio1toNBuilder`, `Bio1toNException`, `BioMatcher`, `BioTemplateData`, `OwnerBioMatcher`, `OwnerBioTemplateData`, `SharedBioMatcher`, `SharedBioTemplateData` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.crypto` | `AEADCipher`, `Cipher`, `Cipher.OneShot`, `KeyEncryption` | ![Partial](https://img.shields.io/badge/partial-yellow)<br>**Supported:** AES, DES and RSA through `Cipher` and `Cipher.OneShot`, and `AES-CCM` and `AES-GCM` through `AEADCipher`.<br>**Unsupported:** `Korean SEED`, the legacy wide-block AES factory IDs and encrypted key import through `KeyEncryption`. |
| `javacardx.external` | `ExternalException`, `Memory`, `MemoryAccess` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.framework` | `ClassicSIOProxy` | ![Partial](https://img.shields.io/badge/partial-yellow)<br>**Supported:** Shareable interface proxies.<br>**Limitations:** Full cross-context coverage remains open. |
| `javacardx.framework.math` | `BCDUtil`, `BigNumber`, `ParityBit` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.framework.string` | `StringException`, `StringUtil` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.framework.tlv` | `BERTLV`, `BERTag`, `ConstructedBERTLV`, `ConstructedBERTag`, `PrimitiveBERTLV`, `PrimitiveBERTag`, `TLVException` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.framework.util` | `ArrayLogic`, `UtilException` | ![Partial](https://img.shields.io/badge/partial-yellow)<br>**Supported:** generic array fill, comparison and search. |
| `javacardx.framework.util.intx` | `JCint` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.security` | `SensitiveResult` | ![Supported](https://img.shields.io/badge/supported-brightgreen) Supports `SensitiveResult`. |
| **PQC (Java Card 3.2 preview)**<br>`javacardx.crypto.kem`, `javacardx.security.pqc`, `javacard.security` | `KEM`, `PQCKeyFactory`, `NamedParameterSpec`, `AlgorithmParameterSpec`, `Signature` | ![Partial](https://img.shields.io/badge/partial-yellow)<br>**Supported:** ML-KEM encapsulation and decapsulation, ML-DSA signing and verification, and key generation, import and export for all six parameter sets.<br>**Unsupported:** DHKEM and HashML-DSA. |

### Agentic development

AI agents write all project code. There is no manual coding. A larger model uses `/plan` to break down the work, and a lower-cost model uses `/goal` to implement the plan. Automated reviews check each day’s commits, and a daily “CTO” summary highlights progress, risks and open decisions. Humans guide security analysis and testing.

The [development timeline](docs/progress_timeline.html) traces the project’s major milestones.

See [SPEC.md](SPEC.md) for product requirements and [AGENTS.md](AGENTS.md)
for development rules. [TODO.md](TODO.md) tracks open work, the
[agent handoff](.agent/HANDOFF.md) tracks current sessions, and
[progress.md](progress.md) records dated evidence. The [original port plan](docs/archive/plan.md)
records the initial scope.

By v0.4, the firmware had grown from 9,654 lines of code in upstream Choupi to 57,291 lines in Pico JCVM. Tests and supporting tools accounted for another 99,391 lines, including 42,730 added between v0.3 and v0.4. Of the 100,971 nonblank documentation lines, 71% recorded development progress and agent history. The [full codebase analysis](docs/stats/repo_codebase_stats_v04_20261219.md) breaks down growth by release and shows how much of the original VM changed.

### Test organization

See the [test guide](tests/README.md) for JCAlgTest, the separate Java Card API
client, known-answer vectors and unit, integration and hardware tests.
Verify supplied fixtures with `./tools/fixture-path --verify`.

## 6. Build from source

The OS, Java Card API implementation and ROM generator are [tracked in this repository](choupi/SOURCES.md). Use a fresh checkout when moving from the old submodule layout. Initialize the two external dependencies for ARM and PC builds, then provision the [local toolchain](.agent/TOOLCHAIN.md).

```sh
git submodule update --init -- choupi/javacard-sdk/javacard-api/sdks choupi/javacard-sdk/rommask/capmap-free
```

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

## 7. Acknowledgements

This project stands on the shoulders of giants. It would not have been possible without the following people, projects and organizations.

- **[Guillaume Bouffard](https://www.bouffard.info/)** for creating [Choupi](https://github.com/gavz/choupi), the original open-source, MIT-licensed Java Card VM on which Pico JCVM is built.
- **Tim Hudson** ([Cryptsoft](https://www.cryptsoft.com/), [OpenSSL](https://www.openssl.org/)) for the idea behind this project.
- **[OpenSSL Foundation](https://openssl-foundation.org/)** for the beautifully packaged Raspberry Pi Pico 2 (RP2350) USB tokens.
- **[Martin Paljak](https://javacard.pro/)** for excellent Java Card tools including [GlobalPlatformPro](https://github.com/martinpaljak/GlobalPlatformPro/), [ant-javacard](https://github.com/martinpaljak/ant-javacard) and [JCardEngine](https://github.com/martinpaljak/JCardEngine/).
- **[jCardSim](https://github.com/licel/jcardsim)** for the Java Card simulator used in testing.
- **[JCAlgTest](https://github.com/crocs-muni/JCAlgTest/)** for testing algorithm support and measuring performance.
- **[Mbed TLS](https://github.com/Mbed-TLS/mbedtls)** for providing most of the firmware’s native cryptographic code.
- **Thomas Pornin** for the [fast implementation of FN-DSA (Falcon)](https://eprint.iacr.org/2026/1915.pdf) for ARM.
- **[Masaryk University’s e-INFRA service](https://llm.ai.e-infra.cz/status/)** for providing inference for open-weight models.
- **[Codex](https://openai.com/codex/), [Claude](https://claude.ai/) and [OpenCode](https://opencode.ai/)** for the coding agent tools and access to proprietary models used during development.
