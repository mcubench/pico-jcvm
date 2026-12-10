# Security policy notes (SP-SECURITY-POLICY)

Current behavior and recorded decisions for aggregate review items C2–C4
and E1–E5 ([aggregate](../review_claude_kimi_glm53_aggregated_20261206.md),
[fix-plan decisions](../fix_plan_review_20261206.md#4a-decisions-recorded-2026-12-06-user)).
This note changes no behavior. Items marked **decision** need the user
before anything changes.

## Cryptography

| Item | Current behavior (source) | Disposition |
| --- | --- | --- |
| C2 legacy algorithms | `max_crypto` (the acceptance profile) enables single DES, 2-key and 3-key 3DES keys, DES ECB/CBC ciphers in every padding, and DES MAC4/MAC8 including ISO 9797-1 alg. 3 (`config/javacard-support.json`). JCAlgTest and the API suite exercise them. | **Decision**: accept them as enabled for compatibility, or gate them per profile or lifecycle. Disabling them changes the supported algorithm list (SPEC profile scope). |
| C3 GCM without IV | `Cipher.init` for AES-GCM without a nonce starts with a 12-byte zero nonce (`native_cipher.cpp` `initializeGcm`, `zeroNonce`). That is API-conformant. Reusing a key with it repeats the nonce. | Applet responsibility: an applet using GCM must supply a unique nonce per key. A platform-side guarantee (persistent counter) would be needed only if the platform claimed nonce-reuse prevention. It does not. |
| C4 OAEP | OAEP is fixed to SHA-1 with MGF1-SHA-1 and an empty label (`native_rsa_cipher.cpp` `oaepEncode`/`oaepDecode`), matching `ALG_RSA_PKCS1_OAEP`. | No change. |
| C4 PACE-GM | Uses `mbedtls_ecp_muladd` (not constant time) after `mbedtls_ecp_check_pubkey` on the peer point (`native_ec_key_agreement.cpp`). | Low priority. Timing evidence belongs to SP-RELEASE-EVIDENCE. |
| C4 PKCS#1 v1.5 unpadding timing, key-pair consistency after generation, `getPublic`/`getPrivate` swap assert | Not changed. | Low priority, separate small tasks. Negative vectors are tracked in [crypto-vectors.md](crypto-vectors.md). |
| B10 KAT failure | A failed boot KAT disables the affected family and reports a fault (user decision 2026-12-06; `20261210-1840-boot-kat-gates`). | Recorded. A whole-card halt or another manifest contract needs a decision. |
| Entropy | One checked entry point; source is SDK `pico_rand`. | **Decision** filed: `ENTROPY-ROUTING-DECISION-20261210` ([entropy-inventory.md](entropy-inventory.md)). |

## Platform and lifecycle

| Item | Current behavior | Disposition |
| --- | --- | --- |
| E1 containment | No MPU, XN, stack guard region or privilege separation; HW-04 fails in the ledger. | SP-CONTAINMENT. **Decision** on claimed attack level or design before changes. |
| E2 update and boot | No signed update, anti-rollback or production state; BOOTSEL and CDC 1200-baud reset are open. | User-declared residual risk (2026-11-28), with BOOTSEL, SWD, secure boot and OTP lockdown out of scope (AGENTS.md). Keep the residual-risk text in user guidance. |
| E3 SCP03 lock | Ten failed authentications permanently lock card management and erase the keyset (GP-03). | Accepted 2026-11-30. Keep it. The counter is a single durable tag; wear and cut behavior are in [nvm-recovery-model.md](nvm-recovery-model.md). |
| E4 key and PIN residue | Plaintext keys and PINs in flash; journal, copy-on-write and tombstone residue can keep old bytes after `clearKey` or an update; no secure erase. | Physical-attacker residual risk. **Decision**: whether secure deletion is claimed. A scrub pass or encryption is a design change. |
| E5 verifier mapping | Option B per-BCV mapping now exists: [admission-map.md](admission-map.md). Tier T is still absent. | Documentation done. Accepting Option B is the user's **decision**. |
| G12 quota | No per-applet quota. | Recorded user decision; keep. |

## Decisions requested

1. C2: keep DES and 3DES enabled in `max_crypto`, or gate them.
2. E4: whether the product claims secure deletion of key and PIN bytes.
3. E1/E5: attack level and verifier option (with SP-CONTAINMENT and
   SEC-VAL / ONCARD-BCV).
4. Entropy routing (already filed in EXT_REQUESTS).
