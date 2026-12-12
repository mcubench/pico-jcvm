# Cryptographic vector inventory (SP-CRYPTO-VECTORS)

Known-answer and negative vectors the host and VPCD suites send through the
native crypto paths for the `max_crypto` profile, as of
`20261210-2309-plan-docs`. "Oracle" names where expected values come from.
Formal CLIB/CRY status stays in `security/requirements.yaml`.
Key-generation statistics, leakage and timing are not vector questions;
they go to SP-RELEASE-EVIDENCE.

## Coverage

| Family | Runner | Oracle | Positive | Negative |
| --- | --- | --- | --- | --- |
| AES/DES cipher modes and padding (ECB, CBC, NOPAD, M1, M2, PKCS5), CMAC/MAC | `tools/test-symm-crypto-vpcd` (`test_symm_crypto_vpcd.py`) | Python `cryptography` (OpenSSL) computed at run time | 81 cipher, 67 MAC, 9 IV vectors | MAC verify rejects an incorrect MAC; IV, lifecycle and reset cases. Tampered padding: the pinned Wycheproof AES-CBC-PKCS5 set (216 cases, `20261211-0236-wycheproof-aes-cbc`) checks that bad padding raises ILLEGAL_USE; DES and the M1/M2 paddings have none |
| AES-CTR | `tools/test-aes-ctr-vpcd` | `cryptography` | counter vectors | — |
| AES-CCM/GCM (AEAD) | `test_symm_crypto_vpcd.py` | `cryptography` | GCM and CCM vectors over several AAD lengths and tag sizes | Flipped tag byte (existing, operation 3; the first draft of this table missed it). Modified ciphertext, AAD and nonce (`20261211-0008-aead-tamper-vectors`); all verify false. Nonce lengths (`20261211-0130-aead-nonce-lengths`): GCM 8/16/60 and CCM 7/13 bytes round-trip and reject a flipped tag; GCM 0 and CCM 6/14 bytes → CryptoException ILLEGAL_VALUE |
| HMAC (6 algorithms) | `tools/test-hmac-vpcd` | `cryptography` | 18 vectors | — |
| SHA family | `test_asymm_crypto_vpcd.py` | `hashlib` | 10 vectors | — |
| RSA PKCS#1 v1.5 signature (SHA-1, SHA-2) | `tools/test-asymm-crypto-vpcd` | `cryptography` | sign, verify, precomputed-hash sign/verify | Flipped last byte; signature equal to modulus |
| RSA PKCS#1 v1.5 / OAEP cipher | same | `cryptography` | encrypt/decrypt round trips; empty message and minimum padding | Malformed blocks (`20261211-0007-rsa-padding-vectors`): PKCS#1 7-byte PS, block type 1, nonzero first byte, missing separator; OAEP label-hash mismatch, wrong delimiter, nonzero first byte; all CryptoException ILLEGAL_USE |
| RSA-CRT fault checks and blinding | `tools/test-rsa-crt-fault` (host) | Fault injection | — | Faulted CRT halves refused |
| RSA modulus edge | `tools/test-rsa-modulus-msb-vpcd` | `cryptography` | MSB-set moduli | — |
| ECDSA (P-256, SHA-256/384) | `tools/test-asymm-crypto-vpcd` | `cryptography` verifies card signatures | sign/verify across key lifetimes, cofactor handling | Inconsistent K at init. Malformed signatures (`20261211-0004-ecdsa-negative-vectors`): modified s, r or s = 0, r or s = n, r + n, truncated DER, trailing bytes, wrong SEQUENCE tag, empty; all verify false. The same 11 cases on built-in P-384/SHA-384 and P-521/SHA-512 (`20261211-0144-ecdsa-negatives-p384-p521`) |
| ECDH (DH, DHC, plain) | same | `cryptography` | agreement vectors, cofactor | Uninitialized or inconsistent K. Invalid peer points (`20261211-0002-ecdh-peer-vectors`): off-curve, infinity, truncated, unknown tag, x = p, wrong hybrid parity, (0, 0), all CryptoException ILLEGAL_VALUE; the same classes on built-in P-384 and P-521 (`20261211-0140-ecdh-peer-p384-p521`). Small subgroup is not applicable to P-256 (cofactor 1) |
| EC key generation | same | curve check by `cryptography` | KeyPair generation | Off-curve generator rejected |
| EC group arithmetic | `tools/test-native-ec-group` (host) | Internal | group-law cases | — |
| ML-KEM / ML-DSA | `tools/test-pqc-backend` (host), `test_pqc_vpcd.py` | **Committed NIST ACVP subset** (`pqc_vectors.py`) | keygen from seed, decapsulation, verification (pure with context, external mu) | FIPS 203 encapsulation/decapsulation key checks |
| Boot KATs (AES, SHA-256, RSA, EC, RNG) | `tools/test-native-selftest` (host), `tools/test-selftest-vpcd` | Fixed vectors in `native_selftest.hpp` | power-on checks | Forced failures disable each family |

## Findings

- The table's original runners (except PQC and the boot KATs) use oracles
  computed at run time by the host `cryptography` library, not pinned,
  reviewed vector sets. The Wycheproof subsets below are pinned. A
  `cryptography` upgrade changes no expected value of a deterministic
  algorithm, but the vectors are not identified by hash.
- Missing negative classes, in priority order:
  1. ~~ECDH peer points~~: P-256, P-384 and P-521 (`20261211-0140-ecdh-peer-p384-p521`); smaller curves not yet.
  2. ~~ECDSA signatures~~: P-256/SHA-256, P-384/SHA-384, P-521/SHA-512 (`20261211-0144-ecdsa-negatives-p384-p521`).
  3. ~~RSA decryption padding~~: the 512-bit probe checks the failure
     reason. The pinned larger-key vectors check for CryptoException and
     compare exact plaintext for valid ciphertext. Equal failure timing (padding-oracle
     resistance) is a timing question for SP-RELEASE-EVIDENCE; the PKCS#1
     decoder returns early on the first bad byte.
  4. ~~AEAD~~: tamper cases and non-12-byte nonces added (`20261211-0130-aead-nonce-lengths`).
- Wycheproof (`20261211-0200-wycheproof-p256-der`): `tests/fixtures/external/wycheproof/c0cfeee0/p256-subset.json`
  pins the P-256 ECDH ecpoint cases (355; the single "acceptable" case is
  skipped) and the ECDSA SHA-256 verify cases that fit one short APDU (481 of
  484). It found that ECDSA verify accepted BER signatures with non-minimal
  long-form lengths (tcId 8, 67, 114); `decodeDer` now rejects them. `p384-p521-subset.json`
  (`20261211-0223-wycheproof-p384-p521`) adds P-384/P-521 ECDH (1,451) and ECDSA with SHA-384/512 (1,040,
  W sent once per key group); all pass on VPCD and ARM. `aes-gcm-subset.json`
  (`20261211-0227-wycheproof-aes-gcm`) adds 277 AES-GCM cases (all key sizes, IVs 0..1024 bits); all
  pass on VPCD and ARM. `aes-ccm-subset.json`
  (`20261211-0233-wycheproof-aes-ccm`) adds 513 AES-CCM cases (tags 2..16 bytes, nonces 0..268 bytes);
  all pass. `aes-cbc-subset.json`
  (`20261211-0236-wycheproof-aes-cbc`) adds all 216 AES-CBC-PKCS5 cases; bad padding raises ILLEGAL_USE.
  `hmac-subset.json`
  (`20261211-0243-wycheproof-hmac`) adds HMAC-SHA1/SHA-256 (340 cases, keys 10..65 bytes); all pass.
  `rsa-sig-subset.json`
  (`20261211-0319-wycheproof-rsa-sig`) adds RSA PKCS#1 v1.5 SHA-256 verification at 2048 and 3072
  bits (516 cases, extended APDUs); all pass. `rsa-pss-subset.json`
  (`20261211-0339-wycheproof-rsa-pss`) adds RSA-PSS SHA-256, 32-byte salt, at 2048 and 3072 bits
  (216 cases); all pass. `rsa-dec-subset.json` (`20261211-0409-wycheproof-rsa-dec`) adds RSA
  decryption: OAEP SHA-1/MGF1-SHA-1 2048 (empty label) and PKCS#1 v1.5
  2048/3072. The probe sets each private key once using an extended APDU,
  then sends ciphertext separately. The normal `max_crypto` image
  `feec55dc…8d5a` on 22A9 passed 230 decryption APDUs (67 key setups and
  163 cases), with cleanup. Seven OAEP cases with nonempty labels are
  outside the supported `Cipher` interface. See `20261211-0409-wycheproof-rsa-dec`.
- ARM scope (`20261211-0012-crypto-vectors-arm`): on token 22A9DEAAA3D09795
  with development UF2 `20301911…6213` (firmware `7adaa4dc`, normal
  `max_crypto`), `tools/test-asymm-crypto-pcsc` passed 154/0, carrying 139
  vectors including the new ECDH, ECDSA and RSA decrypt cases, and
  `tools/test-symm-crypto-pcsc` passed 241/0, including the AEAD tamper
  cases. This is development evidence, not release acceptance.
