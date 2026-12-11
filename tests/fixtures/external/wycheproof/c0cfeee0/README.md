# Wycheproof ECDH and ECDSA subsets

`p256-subset.json` holds the C2SP/wycheproof `testvectors_v1` cases from
`ecdh_secp256r1_ecpoint_test.json` (all 355) and
`ecdsa_secp256r1_sha256_test.json` (481 of 484; the 3 whose message and
signature do not fit one short probe APDU are dropped and counted) at revision
`c0cfeee0654850a5f407628a00381e6e685227cd`
(<https://github.com/C2SP/wycheproof/tree/c0cfeee0654850a5f407628a00381e6e685227cd/testvectors_v1>).
The SHA-256 of each source file is recorded inside the file. Wycheproof is
Apache-2.0 licensed.

Regenerate with `tools/wycheproof-subset.py <dir with the two files>
--revision <commit> -o p256-subset.json`.

`p384-p521-subset.json` (`--set p384-p521`) holds the same revision's
`ecdh_secp384r1_ecpoint_test.json` (790) and `ecdh_secp521r1_ecpoint_test.json`
(661) cases, plus `ecdsa_secp384r1_sha384_test.json` (501 of 504) and
`ecdsa_secp521r1_sha512_test.json` (539 of 542) grouped by public key; the
probe receives each key once, so only the 3 + 3 cases whose message and
signature exceed one short APDU are dropped.

`aes-gcm-subset.json` (`--set aes-gcm`) holds the same revision's
`aes_gcm_test.json` cases that fit one short APDU (277 of 316; 39 valid cases
with long messages or IVs are dropped). `aes-ccm-subset.json` (`--set aes-ccm`) holds the `aes_ccm_test.json` cases
that fit (513 of 552). Consumer of both AEAD subsets: `wycheproof_gcm_vectors()` in
`tests/integration/test_symm_crypto_vpcd.py` (VPCD and `tools/test-symm-crypto-pcsc`),
through AEAD operation bits 0x30 of the local probe (key and tag length
from the APDU).

`aes-cbc-subset.json` (`--set aes-cbc`) holds all 216 `aes_cbc_pkcs5_test.json`
cases. Consumer: `wycheproof_cbc_vectors()` in the same test module, through
probe INS 0x33.

`hmac-subset.json` (`--set hmac`) holds the HMAC-SHA1 (168 of 170) and
HMAC-SHA-256 (172 of 174) cases that fit one APDU. Consumer:
`wycheproof_hmac_vectors()`, through probe INS 0x34.

`rsa-sig-subset.json` (`--set rsa-sig`) holds all RSA PKCS#1 v1.5 SHA-256
signature cases for 2048 (259) and 3072 (259) bits, grouped by public key.
Consumer: `wycheproof_rsa_signature_vectors()` in
`tests/integration/test_asymm_crypto_vpcd.py`, through probe INS 0x35 with
extended APDUs.

`rsa-pss-subset.json` (`--set rsa-pss`) holds all RSA-PSS SHA-256/MGF1-SHA-256
32-byte-salt cases for 2048 and 3072 bits (108 each), same consumer and layout.

Consumers of the EC subsets: `wycheproof_vectors()` in `tests/integration/test_asymm_crypto_vpcd.py`
(VPCD and `tools/test-asymm-crypto-pcsc`), through the local crypto probe
(key agreement options 8 and 9, ECDSA operations 12 to 14).
