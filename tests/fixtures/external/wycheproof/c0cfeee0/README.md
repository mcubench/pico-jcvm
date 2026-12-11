# Wycheproof P-256 ECDH and ECDSA subset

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

Consumers: `wycheproof_vectors()` in `tests/integration/test_asymm_crypto_vpcd.py`
(VPCD and `tools/test-asymm-crypto-pcsc`), through the local crypto probe
(key agreement option 8, ECDSA operation 12).
