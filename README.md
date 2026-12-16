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

- Measured with the pinned JCAlgTest applets on the normal `max_crypto` image (one Pico 2, 2026-11-30): the 1.8.5/jc305 run completed, matching all 4,444 row identities of the jCardSim comparison with no error statuses, and the 1.8.6/jc32 run passed all 19 PQC support rows. See [Current crypto coverage](#current-crypto-coverage) for the algorithm list, and the [JCAlgTest database](http://jcalgtest.org/) to compare with other cards.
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

Pico JCVM is a native C++ VM derived from CHOUPI.

- [Functional architecture](docs/FUNCTIONAL_ARCHITECTURE.md) follows an APDU from USB transport through bytecode execution and explains how the VM manages objects and persistent storage.
- [Security architecture](docs/SECURITY_ARCHITECTURE.md) describes trust boundaries, CAP validation, applet isolation and known limitations.
- [Product specification](SPEC.md) defines the invariants that guide development.

```text
Host application → PC/SC → USB CCID → Card manager / JCRE
                                    → CAP interpreter → Native APIs
                                                      → Flash storage
```

The compatibility baseline is **Java Card Classic 3.0.5**, with a **Java Card 3.2 preview subset** for ML-KEM and ML-DSA. The pinned JCAlgTest 1.8.5/jc305 CAP is the acceptance baseline. The pinned 1.8.6/jc32 CAP exercises the preview APIs. Both use the pinned 1.8.6-20261201-1155 host client. Full conformance to either specification remains unverified.

### Runtime support

| Feature | Status | Coverage / limits |
| --- | --- | --- |
| CAP loading and bytecode interpretation | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Accepts CAP 2.1/2.2 and Compact CAP 2.3 when the components and virtual method token mappings are compatible. Newer imports are accepted for selected ROM packages. Installation rejects references to unavailable API classes or methods. |
| Applet lifecycle | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Installation, selection, and deletion. |
| GlobalPlatform card management | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Tested SCP03 S8, including command and response authentication and encryption, plus LOAD, INSTALL, SELECT, DELETE, GET DATA, GET STATUS and PUT KEY. An empty card starts with test key `40..4F`. Replace it with `gp --mode enc --lock KEY`. PUT KEY requires command encryption. |
| Framework APIs | ![Partial](https://img.shields.io/badge/partial-yellow) | `Util`, `OwnerPIN`, and implemented `JCSystem` transient-memory and transaction operations. See [Java Card API coverage](#javacard-api-coverage) for detailed results. |
| Native cryptography | ![Partial](https://img.shields.io/badge/partial-yellow) | AES, DES and RSA ciphers, SHA digests, checksums, random number generation, MACs, digital signatures, elliptic-curve key agreement, and the Java Card 3.2 preview ML-KEM and ML-DSA APIs in `max_crypto`. See [Java Card API coverage for `javacard.security`](#javacard-security-coverage). |
| Garbage collection | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Enabled in normal builds. `JCSystem.requestObjectDeletion()` queues reclamation of unreachable persistent objects after the APDU unwinds. Mixed-owner reachability and recovery after interruption remain open. |
| Persistent objects in flash | ![Partial](https://img.shields.io/badge/partial-yellow) | Installed packages, applet instances and persistent objects survive a reset. The CRC-protected flash journal supports atomic individual updates, atomic `Util` block updates and transactions. Transient data stays in RAM. Real power removal was waived and untested for [v0.4 RC1](RELEASE_NOTES_v0.4.md). |
| Cross-applet sharing and firewall | ![Partial](https://img.shields.io/badge/partial-yellow) | Targeted physical tests cover cross-AID sharing and proxy cleanup. A reachable Shareable proxy blocks deletion of its provider until the reference is released or the card is reset. General firewall and multi-applet isolation remain incomplete. |
| Optional packages absent from the ROM mask | ![Unsupported](https://img.shields.io/badge/unsupported-red) | Imports such as `javacardx.external` are rejected. |
| Logical channels | ![Unsupported](https://img.shields.io/badge/unsupported-red) | Outside the current firmware scope. |
| Short APDUs and response chaining | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Standard short command/response path. |
| Extended-length APDUs | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Up to 1,022 bytes of command or response data for applets implementing `ExtendedLength`. Each command fits in one CCID XfrBlock. GlobalPlatform management uses short APDUs. |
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
| Post-quantum cryptography | ML-KEM-512/768/1024 encapsulation and decapsulation, and ML-DSA-44/65/87 signing and verification, including pure ML-DSA with streaming messages and the external-μ variants. Hardware vector tests passed on Pico 2. |
| Random data | Pseudo-random, secure random and preseeded DRBG, plus hardware TRNG on the Pico 2. |

The table describes `max_crypto`, which enables RSA and RSA-CRT through 3072 bits. The [build profile configuration](config/javacard-support.json) defines the algorithm and key-size selections. The generated manifest identifies the capabilities enabled in each image.

`ALG_XDH` remains unavailable because the ROM lacks its named-parameter key types. The legacy RSA ISO14888/ISO9796 **Cipher** IDs and the 192-/256-bit-block AES CBC/ECB and MAC NOPAD IDs are excluded. Standard 128-bit-block AES CBC/ECB and MAC support 192- and 256-bit keys.

### Java Card API coverage

<a name="javacard-api-coverage"></a>

The table describes Java Card Classic 3.0.5 API coverage. The class lists include dependencies referenced by the [API test CAPs](tests/fixtures/external/javacard-api/provided-20261107/caps).

| API package | Classes and interfaces | 3.0.5 coverage |
| --- | --- | --- |
| `java.rmi` | `Remote` | ![Partial](https://img.shields.io/badge/partial-yellow) Supports the `Remote` interface used by Java Card RMI. |
| `javacard.framework` | `AID`, `APDU`, `APDUException`, `Applet`, `AppletEvent`, `CardException`, `CardRuntimeException`, `ISO7816`, `ISOException`, `JCSystem`, `MultiSelectable`, `OwnerPIN`, `OwnerPINBuilder`, `OwnerPINx`, `OwnerPINxWithPredecrement`, `PIN`, `PINException`, `SensitiveArrays`, `Shareable`, `SystemException`, `TransactionException`, `UserException`, `Util` | ![Partial](https://img.shields.io/badge/partial-yellow) Supports applet lifecycle, short and extended APDUs, transactions, transient memory, PIN operations and object deletion. `SensitiveArrays.makeIntegritySensitiveArray()` and integrity checks on such arrays are unavailable, as are `MultiSelectable.select(boolean)` and `deselect(boolean)` across logical channels. |
| `javacard.framework.service` | `BasicService`, `CardRemoteObject`, `Dispatcher`, `RMIService`, `RemoteService`, `SecurityService`, `Service`, `ServiceException` | ![Supported](https://img.shields.io/badge/supported-brightgreen) Supports service dispatch, security services and RMI service APIs. Targeted RMI array and allocation-pressure checks passed on Pico 2. |
| <a name="javacard-security-coverage"></a>`javacard.security` | `AESKey`, `Checksum`, `CryptoException`, `DESKey`, `DHKey`, `DHPrivateKey`, `DHPublicKey`, `DSAKey`, `DSAPrivateKey`, `DSAPublicKey`, `ECKey`, `ECPrivateKey`, `ECPublicKey`, `HMACKey`, `InitializedMessageDigest`, `InitializedMessageDigest.OneShot`, `Key`, `KeyAgreement`, `KeyBuilder`, `KeyPair`, `KoreanSEEDKey`, `MessageDigest`, `MessageDigest.OneShot`, `PrivateKey`, `PublicKey`, `RSAPrivateCrtKey`, `RSAPrivateKey`, `RSAPublicKey`, `RandomData`, `RandomData.OneShot`, `SecretKey`, `Signature`, `Signature.OneShot`, `SignatureMessageRecovery` | ![Partial](https://img.shields.io/badge/partial-yellow) Supports key management, digests, checksums, random data, signatures and key agreement. `KoreanSEEDKey`, `DSAKey`, `DSAPublicKey`, `DSAPrivateKey`, `DHKey`, `DHPublicKey` and `DHPrivateKey` are unsupported. `HMACKey` accepts an 8-byte key and the signature API implements `ALG_HMAC_RIPEMD160`. `ALG_RSA_SHA_512_PKCS1_PSS` requires an RSA key large enough for the digest and salt. |
| `javacardx.apdu` | `ExtendedLength` | ![Supported](https://img.shields.io/badge/supported-brightgreen) Applet opt-in for extended APDUs. |
| `javacardx.apdu.util` | `APDUUtil` | ![Supported](https://img.shields.io/badge/supported-brightgreen) Supports the `APDUUtil` CLA helpers. |
| `javacardx.biometry` | `BioBuilder`, `BioException`, `BioTemplate`, `OwnerBioTemplate`, `SharedBioTemplate` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.biometry1ton` | `Bio1toNBuilder`, `Bio1toNException`, `BioMatcher`, `BioTemplateData`, `OwnerBioMatcher`, `OwnerBioTemplateData`, `SharedBioMatcher`, `SharedBioTemplateData` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.crypto` | `AEADCipher`, `Cipher`, `Cipher.OneShot`, `KeyEncryption` | ![Partial](https://img.shields.io/badge/partial-yellow) Supports AES, DES and RSA through `Cipher` and `Cipher.OneShot`, and `AES-CCM` and `AES-GCM` through `AEADCipher`. `Korean SEED`, the legacy wide-block AES factory IDs and encrypted key import through `KeyEncryption` are unavailable. |
| `javacardx.external` | `ExternalException`, `Memory`, `MemoryAccess` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.framework` | `ClassicSIOProxy` | ![Partial](https://img.shields.io/badge/partial-yellow) Supports Shareable interface proxies. Full cross-context coverage remains open. |
| `javacardx.framework.math` | `BCDUtil`, `BigNumber`, `ParityBit` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.framework.string` | `StringException`, `StringUtil` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.framework.tlv` | `BERTLV`, `BERTag`, `ConstructedBERTLV`, `ConstructedBERTag`, `PrimitiveBERTLV`, `PrimitiveBERTag`, `TLVException` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.framework.util` | `ArrayLogic`, `UtilException` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.framework.util.intx` | `JCint` | ![Unsupported](https://img.shields.io/badge/unsupported-red) This package is unavailable. |
| `javacardx.security` | `SensitiveResult` | ![Supported](https://img.shields.io/badge/supported-brightgreen) Supports `SensitiveResult`. |

The 3.2 preview subset includes `javacardx.crypto.kem` for ML-KEM operations, `javacardx.security.pqc` for key generation and import/export, and `NamedParameterSpec` and `AlgorithmParameterSpec` in `javacard.security` for the six ML parameter sets. ML-DSA uses `Signature`. DHKEM and HashML-DSA are unavailable. [Java Card 3.2 preview API details](docs/supported-profile.md#java-card-32-preview-post-quantum-api)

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

See the [test guide](tests/README.md) for JCAlgTest, the separate Java Card API
client, known-answer vectors and unit, integration and hardware tests.
Verify supplied fixtures with `./tools/fixture-path --verify`.
