# Declared Java Card profile

## Compatibility target

CHOUPI uses Java Card Classic 3.0.5 as its acceptance baseline and accepts
CAP 2.1 and CAP 2.2 input formats where their components are implemented by the loader. The Pico 2
executes native JCVM code that interprets CAP bytecode. Java source and Java
`.class` files are build inputs for generating the host-side ROM mask; they are
not firmware programs and are never executed by the card.

The [Java Card 3.2 preview subset](#java-card-32-preview-post-quantum-api)
supplements this baseline. Full conformance to either version remains
unverified. Applets must be converted against the API packages
present in the ROM mask, and any dynamically loaded package must have all of
its imports resolved at installation.

The hardware target is the RP2350 Arm Cortex-M33 image. Hazard3 RISC-V
builds are ad hoc and out of scope: they have no build gate and no runtime or
physical measurement behind them (SPEC INV-01).

## Runtime surface

The currently exercised applet path includes the Java Card framework and
applet lifecycle, short APDUs and response chaining, `Util`, the implemented
`JCSystem` transient-memory and transaction operations, Security key classes,
and native `javacardx.crypto` operations. `javacardx.security.SensitiveResult`
is supported natively for uploaded callers and is reset to Unassigned on
entry to install, select, deselect and process
(`tests/integration/sio_cross_aid_vpcd_test.py`).
`javacard.framework.SensitiveArrays` is not supported:
`isIntegritySensitiveArraysSupported` returns false. GlobalPlatform card management
supports the tested SCP03, CAP LOAD/INSTALL, SELECT, DELETE, GET DATA, and GET
STATUS flows. Package and applet AIDs can be loaded dynamically, subject to
available storage and supported imports. SCP03 supports S8 with an
eight-byte challenge and security levels C-MAC (`01`), C-MAC+C-DECRYPTION
(`03`), C-MAC+R-MAC (`11`), C-MAC+C-DECRYPTION+R-MAC (`13`) and
C-MAC+C-DECRYPTION+R-MAC+R-ENCRYPTION (`33`), i.e. gppro `--mode mac`, `enc`,
`rmac`, `enc --mode rmac` and `renc`. Responses with error status words
carry no data and no R-MAC, as Amendment D requires. Long R-MAC responses
are not chained: GET STATUS pages shrink to fit the MAC and padding. The card manager uses the well-known
test key `40..4F` by default. PUT KEY (`gp --mode enc --lock KEY`; it requires C-DECRYPTION, so the
default MAC-only mode is refused with `6982`) replaces it with one
AES-128 ENC/MAC/DEK keyset (KVN 1-7F) that persists across power cycles and is
reported by GET DATA `00E0`; an empty-card wipe restores the default key.
After 10 consecutive failed EXTERNAL AUTHENTICATE attempts, card management
is locked for good. INITIALIZE UPDATE and EXTERNAL AUTHENTICATE then answer
`6983`, also after a reset and with the correct key. Any host can lock a blank
card that still has the default key. When the lock triggers, a keyset set by
PUT KEY is erased; applet data is kept. Only an empty-card reflash, which
erases all applets, recovers the card.
Supplementary Security Domains (SSD, up to four) and load-file DAP are
supported: `gp --install` of `A0000001515350`/`A000000151535041` with
`--domain AID --privs DAPVerification` or `MandatedDAPVerification` creates an SSD.
SELECT of its AID opens a card-manager session with its own SCP03 keyset (the
test key `40..4F` until `--lock`; own failure counter, 10 attempts). In an SSD
session PUT KEY replaces its SCP03 keyset (P2=`81`) or stores its one DAP key
(P2=`01`, RSA-1024, 128-byte modulus), both only with C-DECRYPTION (else
`6982`), GET STATUS shows only the SSD itself, and
INSTALL, LOAD and DELETE answer `6985`. A load whose INSTALL [for load] carries
a load-file data block hash is always checked (`6A80` on mismatch); each `E2` DAP
block must verify (RSA-1024, PKCS#1 v1.5 SHA-1 over the hash) and every
Mandated-DAP SSD must have one, else `6982` before anything is stored. With a
DAP block, or while a Mandated-DAP SSD exists, the hash must be SHA-256 (32
bytes, else `6982`). The ISD cannot delete a Mandated-DAP SSD (`6985`); only an
empty-card reflash removes it. A damaged SD record is skipped by GET STATUS and
does not block card management for the other domains. Not
supported: RSA-2048 DAP (blocked by the SD record format and PSS; the card manager already accepts extended APDUs), ECC DAP,
loading to an SSD, Delegated Management and tokens, extradition.
GP DELETE of an applet or package returns `6985` while another applet can
still reach a Shareable (SIO) proxy to it. Proxies last only for the card
session, so a card reset releases them; a reference persisted in a field
then fails closed as a stale proxy.
Proprietary GET DATA `DF7E` (ISD selected, no secure channel) returns a
health record for runs without a serial capture. It never writes flash.
Value, version 2, big-endian: version (1), flags (1: bit0 watchdog-caused
reboot, bit1 VM instruction trace retained from the previous boot), boot
count since power-on (4, POWMAN scratch), POWMAN `CHIP_RESET` (4), retained
trace PC (4) and info (4), uptime ms (4), APDU responses since boot (4),
internal-error responses (`6F00`, `6999`) since boot (4), index of the last
one (4), its CLA/INS (2) and its SW (2). Normal firmware clears the retained
trace flag and returns zero for trace PC, trace info, last APDU index and
CLA/INS. A telemetry build fills these debug fields. The version and offsets
stay compatible with `tools/windows-health.ps1`.
This project is for educational use.

Cryptographic capabilities are selected by `config/javacard-support.json`.
The `max_crypto` profile combines the baseline, symmetric, asymmetric, and
AES-CTR profiles. Its generated manifest is authoritative for the selected
JCAlgTest capabilities; it does not imply support for every algorithm defined
by Java Card.

The RP2350 max_crypto build exposes `RandomData.ALG_TRNG` through both
RandomData factories. The PC simulator reports this algorithm unavailable
because it has no RP2350 entropy peripheral.

Profiles with EC FP, RSA or RSA-CRT key-pair generation accept matching keys
in `KeyPair(PublicKey, PrivateKey)` and retain the supplied key objects. RSA
generation retains a preloaded public exponent. EC generation validates
preloaded public domain parameters against the built-in curve for the key
size and supports an alternative generator on that curve.

EC key initialization and ECDSA allow an omitted cofactor K. Cofactor ECDH
requires explicit K. The supported prime-field curves all have K equal to 1,
and EC operations reject an inconsistent supplied value.

### Java Card 3.2 preview post-quantum API

The ROM mask also carries the Java Card 3.2 preview packages
`javacardx.crypto.kem` (AID `A000000062020101`, version 17.0) and
`javacardx.security.pqc` (AID `A000000062020505`, version 17.0), with class,
method and constant layout from the Java Card SDK 26.1 preview export files,
plus `javacard.security.NamedParameterSpec` and `AlgorithmParameterSpec`. The
profile keys `mlkem_512/768/1024` and `mldsa_44/65/87` select:

- `PQCKeyFactory.buildKey/generateKeyPair` (fresh and from seed),
  `MLKEMPublicKey`, `MLKEMPrivateKey` (seed or expanded, `getPublicKey`),
  `MLDSAPublicKey`, `MLDSAPrivateKey` (seed or expanded), `EncodableKey`
  import/export with FIPS 203/204 key checks, and `KeyPair(PublicKey,
  PrivateKey).genKeyPair()` for these keys;
- `KEM.getInstance(ALG_ML_KEM, ...)` with encapsulation, decapsulation and
  `MODE_EXPAND`, into byte arrays or AES/DES/HMAC keys;
- `Signature.getInstance(ALG_NULL, SIG_CIPHER_ML_DSA[_EXTERNAL_MU][_EXPAND_SEED],
  PAD_NULL, false)`: hedged pure ML-DSA with a 0–255 byte context and streamed
  `update()`, and external-mu signing/verification.

Not implemented: `KEM.ALG_DHKEM`, HashML-DSA, the other `NamedParameterSpec`
names (`getInstance` throws `NO_SUCH_ALGORITHM`), and the remaining 3.1/3.2
API additions. `Key.getSize()` of an ML key reports the FIPS parameter-set
number (512/768/1024 or 44/65/87). Primitives come from mlkem-native and
mldsa-native (`third_party/`).

CAPs built with SDK 26.1 `-enable-preview` are CAP format 2.3 and import
`javacard.framework` 1.9 and `javacard.security` 17.9. The loader accepts
Compact-format CAP 2.3 when each class's virtual method token mapping equals
the implicit CAP 2.2 mapping, and accepts those newer imports of the
JC305-level ROM packages (framework up to 1.9, security up to 1.8 or 17.9,
javacardx.crypto up to 1.8). References to 3.1/3.2 classes the ROM lacks
resolve to an invalid token and fail closed.

### CHOUPI extensions: FN-DSA (pre-standard)

The profile keys `fndsa_512` and `fndsa_1024` (enabled only in
`max_crypto`) add FN-DSA-512 and FN-DSA-1024 through the same 3.2 preview
API. They follow the FIPS 206 draft as implemented by c-fn-dsa-alt
(`third_party/`); FIPS 206 is not final, so encodings and hashing may change
when it is, and keys and signatures are not guaranteed to stay compatible.
No ROM package or class is added. The values below are proprietary CHOUPI
values and do not collide with the SDK 26.1 preview export:

| API | Constant | Value |
|---|---|---|
| `NamedParameterSpec` | `FN_DSA_512`, `FN_DSA_1024` | `0x7E01`, `0x7E02` |
| `Signature` | `SIG_CIPHER_FN_DSA`, `SIG_CIPHER_FN_DSA_EXTERNAL_MU` | `0x70`, `0x71` |
| `KeyBuilder` | `TYPE_FN_DSA` (`Key.getType()`) | `0x70` |

Applets compile against `sdk-ext/choupi/pqcext/FNDSAConsts.java`, whose
`static final` values are inlined by javac; the CAP must not import its
package (`tools/build-pqc-probe` checks this). Supported:

- `PQCKeyFactory.buildKey/generateKeyPair` and `KeyPair.genKeyPair()`.
  Keys are `EncodableKey` plus `PublicKey`/`PrivateKey`; `getParams()`
  reports the FN-DSA name and `getSize()` 512 or 1024.
- Import/export of the library encodings: public key `logn‖h` (897/1793
  bytes, coefficients checked to be below q), private key
  `0x50+logn‖f‖g‖F‖hvk` (1345/2369 bytes). A private key must pass the key
  generator's checks (coefficient range, norm of (f,g), f invertible mod q,
  orthogonalized norm), the NTRU equation fG − gF = q, and its `hvk` must equal
  the hash of the public key g/f; otherwise `CryptoException.ILLEGAL_VALUE`.
  The 1281/2305-byte form without `hvk` is refused (TODO FNDSA-02).
- `Signature.getInstance(ALG_NULL, SIG_CIPHER_FN_DSA[_EXTERNAL_MU], PAD_NULL,
  false)`: hedged pure FN-DSA with a fresh 40-byte TRNG seed per signature,
  a 0–255 byte context and streamed `update()`, and external-mu signing and
  verification (mu = SHAKE256(hvk‖0‖|ctx|‖ctx‖M), hvk = SHAKE256(pk)).

Refused: seed private keys (`ATTR_SEED`, `CryptoException.ILLEGAL_VALUE`),
seed expansion, HashFN-DSA and a key of the other DSA family. Floating point
is constant-time integer emulation, never the FPU. A boot known-answer test
per set verifies a reference signature, rejects a tampered one and checks a
fresh sign/verify round trip; on failure FN-DSA is disabled
(`NO_SUCH_ALGORITHM` from `NamedParameterSpec`, `Signature.getInstance` and key use). FN-DSA has no JCAlgTest row; it is tested with the
pinned probe CAP and vectors (`tools/test-pqc-pcsc`, SPEC INV-26/27).
On the RP2350 at 150 MHz, measured on a profiling build: keygen 0.44–0.54 s (512) and
1.0–1.3 s (1024), sign 0.22 s and 0.47 s, verify 3.5 ms and 6.6 ms.

## Known exclusions and limits

- Applets implementing `javacardx.apdu.ExtendedLength` can exchange
  extended APDUs with up to 1,022 bytes of command data and 1,022 bytes of
  response data. Each command fits in one CCID XfrBlock.
- After `setIncomingAndReceive()`, `receiveBytes()` returns zero for a
  valid offset because the command is fully buffered. It reports
  `ILLEGAL_USE` outside the incoming state and `BUFFER_BOUNDS` for offsets
  outside the APDU buffer. An empty receive can start at the buffer end.
- A short command without Le (case 3) may still return response data:
  `APDU.setOutgoing()` reports 256, as when Le is unknown.
- `setOutgoingLength()` allows up to 256 bytes for a short-buffer applet
  and 1,022 bytes for an `ExtendedLength` applet. After
  `setOutgoingNoChaining()`, the limit is 252 bytes or the host's Le,
  whichever is smaller. `setOutgoing()` can report a host Le larger than
  the applet's usable response capacity.
- T=1 waiting-time extension is not implemented.
- Logical channels are out of scope for the current firmware. The runtime
  implements retained applet contexts, owner-aware references and SIO
  dispatch. Focused VPCD and physical probes cover portions of these paths.
  General firewall enforcement and broader hostile multi-applet acceptance
  remain open under INV-19.
- Normal builds enable `JCSystem.requestObjectDeletion()`. The completed
  Linux physical option 1 and 2 campaigns satisfy the MEM-01 T8 long-run gate.
  Mixed-owner reachability and physical interruption recovery remain open.
- Buffered multipart `Signature` operations have a cumulative 32,767-byte
  message limit and require transient workspace for the accumulated message.
  A longer message raises `CryptoException.ILLEGAL_USE`. The buffer doubles
  as it grows, and the old and new buffers coexist during each step. On the
  RP2350 `max_crypto` image, 16,384 bytes sign and verify, but growth towards
  32,767 bytes needs about 48 KiB of transient RAM and fails with
  `SystemException.NO_RESOURCE`. The object stays usable after `init`.
  (RV-20261106-18, measured on 07E7 on 2026-12-12.)
- Optional API packages absent from the ROM mask, including
  `javacardx.external`, are rejected when CAP imports are resolved.
- The maximum crypto profile (`max_crypto`) supports RSA and RSA-CRT keys
  and key-pair generation through 3072 bits. The asymmetric profile
  (`asymm_crypto`) still enables 4096 bits, with physical validation deferred.
- The max crypto profile selects the Java Card 3.1 AES-CFB and AES-XTS
  identifiers through the existing Cipher factories. XTS accepts concatenated
  256- or 512-bit keys and buffers one data unit of 16 to 32,767 bytes for
  ciphertext stealing at finalization. These modes have simulator vector
  coverage. Physical algorithm validation is pending.
- `MessageDigest` and `InitializedMessageDigest` stream input directly from
  applet byte arrays across calls. Per-call offsets and lengths are Java Card
  `short` values. The cumulative message, including any initialized prefix,
  must be shorter than 2^64 bits for SHA-1/224/256 or 2^128 bits for
  SHA-384/512. State lives in a fixed-size transient buffer and clears on
  `reset()`, successful `doFinal()`, and card reset. Incremental SHA-256
  uses Mbed TLS so each instance can keep independent state across APDUs.

## Capability details

| Feature | Status | Coverage / limits | Evidence |
| --- | --- | --- | --- |
| CAP loading and bytecode interpretation | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Accepts CAP 2.1/2.2 and Compact CAP 2.3 when the components and virtual method token mappings are compatible. Newer imports are accepted for selected ROM packages. Installation rejects references to unavailable API classes or methods. | Emulator: `test-cap-malformed-vpcd`, `test-capdiff-matrix-vpcd`. Token: `test-cap-malformed-physical`. |
| Applet lifecycle | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Installation, selection, and deletion. | Emulator: `test-pc-vpcd-applet`, `test-gp-state-matrix-vpcd`. Token: `test-same-cap-siblings-physical`, `test-jcsystem-transaction-physical`. |
| GlobalPlatform card management | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Tested SCP03 authentication (C-MAC, command encryption, R-MAC and response encryption), LOAD/INSTALL, SELECT, DELETE, GET DATA, GET STATUS and PUT KEY (`gp --mode enc --lock`, C-DECRYPTION required; default key stays the test key `40..4F`) flows. A physical regression confirms ordinary applet APDUs remain accessible after GPPro disconnects from SCP03. | Emulator: `test-gppro-scp03-vpcd`, `test-scp03-failure-vpcd`. Token: `test-scp03-failure-physical`, `test-get-status-multipage-physical`. |
| Framework APIs | ![Partial](https://img.shields.io/badge/partial-yellow) | `Util`, `OwnerPIN`, and implemented `JCSystem` transient-memory and transaction operations. See [JavaCard API coverage](#javacard-api-coverage) for detailed results. | Host: `test-persistent-transaction`, `test-apdu-util`. Emulator: `test-jcsystem-transaction-applet`. Token: `test-jcsystem-transaction-physical`. |
| Native cryptography | ![Partial](https://img.shields.io/badge/partial-yellow) | AES, DES and RSA ciphers, SHA digests, checksums, random number generation, MACs, digital signatures, elliptic-curve key agreement, and the Java Card 3.2 preview ML-KEM and ML-DSA APIs in `max_crypto`. See [JavaCard API coverage for `javacard.security`](#javacard-security-coverage). | Emulator: `test-symm-crypto-vpcd`, `test-asymm-crypto-vpcd`. Token: `test-symm-crypto-pcsc`, `test-asymm-crypto-pcsc`, `test-pqc-pcsc`, `run-ectester-physical`. |
| Garbage collection | ![Supported](https://img.shields.io/badge/supported-brightgreen) | `JCSystem.requestObjectDeletion()` queues reclamation of unreachable persistent objects after the APDU unwinds. Object deletion is enabled normally. Mixed-owner reachability and interrupted reclamation remain open. | Host: `test-persistent-transaction`. Emulator: `test-object-deletion-vpcd`. Token: `test-persistent-reclaimer-physical` and the MEM-01 T8 option 1/2 campaigns. |
| Persistent objects in flash | ![Partial](https://img.shields.io/badge/partial-yellow) | The CRC-protected flash journal supports atomic individual updates, atomic `Util` blocks and transactions. Transient data stays in RAM. Physical power-loss validation remains open. | Host: `test-persistent-transaction` (injected write failures). Emulator: `test-vpcd-persistence`. Token: `test-rollback-failure-physical`. No power-removal evidence yet. |
| Cross-applet sharing and firewall | ![Partial](https://img.shields.io/badge/partial-yellow) | Targeted cross-AID sharing, proxy lifecycle, and firewall tests exist. Coordinated cross-context garbage-collection roots/cycles have host-unit coverage; full isolation semantics and device RAM bounds remain unestablished. | Emulator: `test-sio-cross-aid-vpcd`, `test-rmi-client-vpcd`. Token: `test-sio-cross-aid-physical`, `test-rmi-arrays-physical`. |
| Optional packages absent from the ROM mask | ![Unsupported](https://img.shields.io/badge/unsupported-red) | Imports such as `javacardx.external` are rejected. | Install-time import resolution; no dedicated wrapper. |
| Logical channels | ![Unsupported](https://img.shields.io/badge/unsupported-red) | Not implemented. | None. |
| Short APDUs and response chaining | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Standard short command/response path. | Host: `test-short-apdu`, `test-apdu-parser-fuzz`. Emulator: `test-vpcd-session`. Token: every physical wrapper; `test-get-status-le-physical`. |
| Extended-length APDUs | ![Supported](https://img.shields.io/badge/supported-brightgreen) | Up to 1,022 bytes of command or response data for applets implementing `ExtendedLength`. Each command fits in one CCID XfrBlock. The GlobalPlatform card manager also accepts extended commands of up to 1,022 bytes under SCP03 (C-MAC over the extended header, with or without C-DECRYPTION). | Emulator and token: the Wycheproof RSA signature vectors in `test-asymm-crypto-vpcd` and `test-asymm-crypto-pcsc` use extended APDUs. |
| T=1 waiting-time extension | ![Unsupported](https://img.shields.io/badge/unsupported-red) | Not implemented. | None. |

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

The [build profile configuration](../config/javacard-support.json) lists the exact capability selections and key sizes for each image. In v0.3, `max_crypto` supports RSA and RSA-CRT through 3072 bits. Key allocation and supported curve operations have distinct limits.

`ALG_XDH` remains unavailable because the ROM lacks its named-parameter key types. The legacy RSA ISO14888/ISO9796 **Cipher** IDs and the 192-/256-bit-block AES CBC/ECB and MAC NOPAD IDs are excluded. Standard 128-bit-block AES CBC/ECB and MAC support 192- and 256-bit keys.

### Java Card API coverage

<a name="javacard-api-coverage"></a>

The table describes current Java Card 3.0.5 API support. The class lists include dependencies referenced by the [API test CAPs](../tests/fixtures/external/javacard-api/provided-20261107/caps).

| API package | Included classes and interfaces | 3.0.5 coverage |
| --- | --- | --- |
| `java.rmi` | `Remote` | ![Partial](https://img.shields.io/badge/partial-yellow) Supports the `Remote` interface used by Java Card RMI. |
| `javacard.framework` | `AID`, `APDU`, `APDUException`, `Applet`, `AppletEvent`, `CardException`, `CardRuntimeException`, `ISO7816`, `ISOException`, `JCSystem`, `MultiSelectable`, `OwnerPIN`, `OwnerPINBuilder`, `OwnerPINx`, `OwnerPINxWithPredecrement`, `PIN`, `PINException`, `SensitiveArrays`, `Shareable`, `SystemException`, `TransactionException`, `UserException`, `Util` | ![Partial](https://img.shields.io/badge/partial-yellow) Supports applet lifecycle, short and extended APDUs, transactions, transient memory, PIN operations and object deletion. `SensitiveArrays.makeIntegritySensitiveArray()` and integrity checks on such arrays are unavailable, as are `MultiSelectable.select(boolean)` and `deselect(boolean)` across logical channels. |
| `javacard.framework.service` | `BasicService`, `CardRemoteObject`, `Dispatcher`, `RMIService`, `RemoteService`, `SecurityService`, `Service`, `ServiceException` | ![Supported](https://img.shields.io/badge/supported-brightgreen) Supports service dispatch, security services and RMI service APIs. Scoped RMI array and allocation-pressure checks passed on Pico 2. |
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

The 3.2 preview subset includes `javacardx.crypto.kem` for ML-KEM operations, `javacardx.security.pqc` for key generation and import/export, and `NamedParameterSpec` and `AlgorithmParameterSpec` in `javacard.security` for the six ML parameter sets. ML-DSA uses `Signature`. DHKEM and HashML-DSA are unavailable. [Supported API profile](#java-card-32-preview-post-quantum-api)

## Evidence and remaining work

The Evidence column names the rerunnable `tools/` wrappers behind each row, at
three levels that are not interchangeable. Host tests exercise native code
directly. Emulator results come from the PC VPCD build, whose persistence is a
saved image and whose `getAvailableMemory()` reports zero, so they do not
establish RP2350 RAM bounds or power-loss behavior. Token results come from
an identified physical token and apply to the UF2 hash that the run logged.
A gap named in Coverage / limits stays open until token evidence covers it.

New JCAlgTest runs use the supplied 1.8.6-20261201-1155 host client with the
unchanged 1.8.5/jc305 baseline CAP and the 1.8.6/jc32 CAP for the PQC preview.
Record the CAP and client SHA-256 separately. See the
[physical runbook](jcalgtest-physical-runbook.md).

The completed Linux campaigns apply to their recorded firmware and input
hashes. The active backlog tracks clean-card API coverage, physical recovery,
and the current Windows campaign. [Product invariants](../SPEC.md) ·
[Backlog](../TODO.md) · [Progress log](../progress.md)
