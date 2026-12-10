# Entropy inventory (SP-ENTROPY-INVENTORY)

Source map of randomness on the ARM product (`rp2350-arm-s`) and the PC
emulator. It records the state at `20261210-2133-scp03-shared-rng` and
later. Formal CLIB-02, CRY-05 and PRV-01 status stays with the reviewer or
user. The policy proposal in section 4 is a proposal only: routing changes
need a decision.

## 1. Sources

| Source | Where | What it is |
| --- | --- | --- |
| `selftest::platformWord` | `choupi/src/native_selftest_state.hpp` | The only hardware read (`tools/test-randomness-sources` enforces this). ARM: SDK `get_rand_32()`. PC: `std::random_device`. |
| SDK `pico_rand` (ARM) | `.local-toolchain/sdk/src/rp2_common/pico_rand/rand.c` | A **xoroshiro128\*\* PRNG**, not an SP 800-90A DRBG. It is seeded at first use from the boot random, ROSC, TRNG, time, bus counter and RAM hash. On every call it XORs splitmix64-hashed fresh TRNG, ROSC, time and bus-counter samples into its state (SDK defaults: all sources on, RP2350 TRNG present), then outputs one 64-bit step. It performs no health test and reports no source failure. |
| Raw TRNG, conditioned | `native_random.cpp` `conditionTrng` | Only for `RandomData.ALG_TRNG`. 50 blocks of 6 raw `ehr_data` words, SHA-256 conditioned, with a per-call repeat/stuck check on raw samples and the TRNG valid flag. 16 output bytes per digest. Fails with `CryptoException.ILLEGAL_USE`. |
| mbedTLS CTR_DRBG | `native_random.cpp` `Drbg` | Only for `ALG_PRESEEDED_DRBG` and `ALG_PSEUDO_RANDOM`. SP 800-90A CTR_DRBG with mbedTLS defaults (no project overrides: reseed interval 10000, prediction resistance off). The entropy callback is `platformWord`, so the PRNG output above, not raw TRNG. `setSeed` mixes applet input with `ctr_drbg_update` and reseeds. State lives in a transient array. |

## 2. Consumers

All of these go through `selftest::randomBytes` (mbedTLS `f_rng`, returns
-1) or `selftest::fillRandom` (throws `NO_SUCH_ALGORITHM`) and stop when the
boot RNG check failed:

| Consumer | Call site |
| --- | --- |
| `RandomData.ALG_SECURE_RANDOM` | `native_random.cpp` `generateSecure` (`require(Rng)`, then `platformWord` directly) |
| EC key generation | `native_ec_keypair.cpp` `randomBytes` → `selftest::randomBytes` |
| RSA key generation (primes) | same callback, with watchdog/CCID progress |
| ECDSA nonce (randomized, not RFC 6979) | `native_ecdsa_signature.cpp:388` |
| ECDH blinding | `native_ec_key_agreement.cpp:310` |
| RSA exponent blinding (CRT and fault checks) | `native_rsa_math.hpp:133` |
| RSA OAEP seed and PKCS#1 v1.5 padding, RSA PSS salt | `native_rsa_cipher.cpp`, `native_rsa_signature.cpp` `randomByte` |
| ML-KEM / ML-DSA seeds and hedged signing | `native_pqc.cpp` `fillRandom` |
| SCP03 card challenge | `src/scp03.cpp` `initializeUpdate` (since `20261210-2133`) |

Unchecked by design: the boot KATs draw through `platformRandomBytes`.

## 3. Health tests and failure handling

- **Boot only.** `rngKat` (`native_selftest.hpp`) reads 8 blocks of 4 words
  from `platformWord` and fails on a stuck block or a block equal to its
  predecessor. A failure clears `Alg::Rng`, and every consumer above then
  fails closed (VPCD evidence: `tools/test-selftest-vpcd`, including SCP03
  `6A86`).
- **It tests the PRNG output, not the source.** `platformWord` is
  xoroshiro output, which essentially never repeats even if every entropy
  input is constant. The boot check therefore catches a broken call path,
  not a dead TRNG/ROSC. No continuous (SP 800-90B RCT/APT style) test runs
  on the source behind `ALG_SECURE_RANDOM`, key generation, nonces or SCP03.
  Only `ALG_TRNG` checks raw samples, and only per call.
- **Profile gap.** The `minimal` profile has `secure_random: false`, so
  `native_random.cpp` defines no `runRngSelfTest` (weak hook). `Alg::Rng`
  stays enabled untested, and SCP03 still draws challenges there.
- **PC.** `std::random_device`, no health test beyond the same boot check.

## 4. Gap against CLIB-02 and a proposal

CLIB-02 asks for a physical source with online health tests and
total-failure detection, a recognised DRBG and a documented reseed policy.
Current state:

| CLIB-02 element | State |
| --- | --- |
| Physical source | RP2350 TRNG + ROSC, but reached only through `pico_rand` mixing (all paths but `ALG_TRNG`) |
| Online health tests | Not on the shared path. Boot check on PRNG output only (section 3) |
| Total-failure detection | Not detectable through `pico_rand`, which has no failure signal |
| Recognised DRBG | Shared path: no (xoroshiro128\*\*). `ALG_PRESEEDED_DRBG`/`ALG_PSEUDO_RANDOM`: CTR_DRBG, but seeded from the PRNG |
| Reseed policy | `pico_rand` mixes fresh samples per call (undocumented as policy). CTR_DRBG: mbedTLS defaults, not documented in project docs |

Proposal (needs a user decision; not implemented):

1. Make `selftest::platformBytes` a single process-wide CTR_DRBG
   (AES-256, SP 800-90A), instantiated at boot and reseeded from the
   conditioned raw TRNG path (`conditionTrng`, SHA-256 over raw `ehr_data`).
   Consumers stay unchanged: they already call one function.
2. Add SP 800-90B repetition-count and adaptive-proportion tests on the raw
   TRNG samples, run at boot and on every reseed. A failure clears
   `Alg::Rng`, so all consumers fail closed as today.
3. Fix and document the reseed policy: reseed on boot, after N requests (for
   example 2^16 instead of the mbedTLS default 10000), and before key
   generation. Seed `ALG_PRESEEDED_DRBG`/`ALG_PSEUDO_RANDOM` from the same
   conditioned source.
4. Register the RNG hook independently of `secure_random`, so the `minimal`
   profile tests the source SCP03 uses.

Cost to measure before deciding: AES state in RAM (about 300 bytes), boot
time of the raw-sample tests, and latency of RSA prime generation, which
draws heavily. The `ALG_TRNG` path's `conditionTrng` already does 50 raw
blocks per 16 output bytes.

## 5. Evidence

- `tools/test-randomness-sources`: PASS since `20261210-2133-scp03-shared-rng`
  (red with the earlier `scp03.cpp`). Part of the security unit tier.
- `tools/test-selftest-vpcd`: forced RNG failure disables RandomData, EC
  key generation and SCP03 INITIALIZE UPDATE.
- CLIB-02's recorded failing evidence (`requirements.yaml`, reviewer B
  2026-11-30) names direct `get_rand_*` calls. Those are gone, but the
  missing DRBG and online source tests in section 4 remain, so the
  requirement stays failing on substance.
