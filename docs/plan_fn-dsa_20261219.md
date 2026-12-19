# Plan: FN-DSA (c-fn-dsa-alt) in the Java Card 3.2-preview PQC API

> **First action after approval:** copy this plan unchanged into
> `docs/plan_fn-dsa_20261219.md`. Include the "/goal for the implementing
> agent" section at the end. Do not commit unless the user asks. Nothing else
> is implemented in this session.

## Context
The card already supports ML-KEM and ML-DSA through the Java Card 3.2 preview
API (`javacardx.security.pqc`, `NamedParameterSpec`, `Signature.SIG_CIPHER_ML_DSA*`).
The user wants FN-DSA (pre-FIPS 206, Falcon-based) from
https://github.com/pornin/c-fn-dsa-alt (Unlicense) to work in the same way. It
should be as close to the ML-DSA usage as possible, with no new package.

User decisions (2026-12-19):
- **Constants only.** No new ROM package and no new classes. FN-DSA keys come from
  `PQCKeyFactory` and are used as `EncodableKey` plus `PublicKey`/`PrivateKey`.
  Applets get the new values from a compile-time-only constants class.
  `static final` primitives are inlined by the converter, so the CAP stays a
  plain 3.2-preview CAP that imports no extra package.
- **Proprietary value range.** This avoids collisions with future Oracle
  assignments.
- **FN-DSA-512 and FN-DSA-1024**, each with its own profile key.
- **Enabled in `max_crypto`** and treated like ML-DSA. This needs invariant
  changes first (step 0).

Applet usage, the same as ML-DSA except for the constants:
```java
Key sk = PQCKeyFactory.buildKey(FNDSAConsts.FN_DSA_512, (short)(0x8000|mem));
Key pk = PQCKeyFactory.buildKey(FNDSAConsts.FN_DSA_512, mem);
PQCKeyFactory.generateKeyPair((PublicKey)pk, (PrivateKey)sk);
Signature s = Signature.getInstance(MessageDigest.ALG_NULL,
    FNDSAConsts.SIG_CIPHER_FN_DSA, Cipher.PAD_NULL, false);
s.init(sk, Signature.MODE_SIGN, ctx, off, len);   // or init(Key, byte)
```

## Step 0: invariant gate (before any code)
Only the user may change an invariant (AGENTS.md). Record these in
`.agent/EXT_REQUESTS.md` and wait for the user to edit SPEC:
- **INV-04:** allow `c-fn-dsa-alt` as a primitive source. It is a pre-standard
  "best guess" of the FIPS 206 draft. Pin the upstream commit.
- **INV-07:** add a "CHOUPI extensions beyond the 3.2 preview" clause for the
  FN-DSA constants and their reporting (INV-08).
- **INV-26/27:** JCAlgTest has no FN-DSA. Acceptance for FN-DSA uses the
  repo's own `pqc-probe` vectors, not JCAlgTest.

## Constants (proprietary range, CHOUPI extension)
| Name | Value | Mirrors |
|---|---|---|
| `NamedParameterSpec` FN_DSA_512 / FN_DSA_1024 | `0x7E01` / `0x7E02` | ML_DSA_44 = 0x0701 |
| `Signature` SIG_CIPHER_FN_DSA | `0x70` | SIG_CIPHER_ML_DSA = 21 |
| `Signature` SIG_CIPHER_FN_DSA_EXTERNAL_MU | `0x71` | …_EXTERNAL_MU = 22 |
| `KeyBuilder` TYPE_FN_DSA | `0x70` | TYPE_ML_DSA = 45 |

Before fixing the values, check that none of them is used in the SDK 26.1
preview export (`toolchain.jc261`) or in the 3.1 export. There are no
EXPAND_SEED variants and no ATTR_SEED keys, because the seeded keygen
derivation in c-fn-dsa-alt "may change without notice".
`buildKey(FN_DSA_*, ATTR_SEED)` throws `CryptoException.ILLEGAL_VALUE`.
`Key.getSize()` returns 512 or 1024. HashFN-DSA is not supported, the same as
HashML-DSA.

## Implementation steps
1. **Vendor** `third_party/c-fn-dsa-alt/` without changes, at a pinned commit.
   Add a row to `third_party/README.md`. Read the sources to confirm three things:
   it uses integer-emulated (constant-time) floating point and not the FPU,
   because the M33 FPU is single precision only (INV-20); its SHAKE256 is
   self-contained; and its OS-RNG hook can be replaced by a seed from
   `get_rand`/TRNG.
2. **Backend** `choupi/src/pqc/pqc_fndsa.c` plus additions to `pqc_backend.h`:
   `pqc_fndsa_sizes` (pk 897/1793, sk 1345/2369 in the library form with the
   hashed vkey, sig 666/1280), `pqc_fndsa_scratch` (22n+31 / 59n+31 / 4n+31),
   `pqc_fndsa_keypair`, `pqc_fndsa_sign_mu` (through `fndsa_sign_seeded_temp`
   with `FNDSA_HASH_ID_EXTMU` and a 40-byte TRNG seed, so signing is hedged),
   `pqc_fndsa_verify_mu`, and `pqc_fndsa_hvk_from_pk`. Everything uses the
   `_temp` variants on the existing arena (`pqc_arena.c`) and runs under
   `pqc_run_on_stack`.
3. **Streaming mu.** FN-DSA mu = SHAKE256(hvk‖0‖|ctx|‖ctx‖M), the same shape as
   ML-DSA. Reuse `pqc_mldsa_mu_init`/`pqc_shake256_*` with hvk in place of tr.
   Cross-check against `fndsa_compute_mu` in the backend unit test.
4. **Native layer** `choupi/src/native_pqc.{hpp,cpp}`:
   - Add two rows to `kParameterSets`. Replace the `bool kem` field with a
     family enum {MLKEM, MLDSA, FNDSA}.
   - Key classes: reuse `PQCKeyImplDSAPublicKey/PrivateKey`, but report the
     FN-DSA name and set through `getParams()`.
   - Generalize the `mldsaSignature*` functions and `isMlDsaCipher` in
     `native_signature.cpp` (line 774 onward) to DSA-family dispatch keyed by
     the cipher byte.
   - Check `setEncoded` imports: accept the 1345/2369-byte library form, and
     reject the 1281-byte form unless the library has an internal routine that
     rebuilds the public key from the private key (check while vendoring, and
     record the result in TODO.md).
   - Keep the persistent chunking at 1632 bytes. Its two chunks fit the
     FN-DSA-1024 private key, so it needs no change.
5. **ROM mask / API sources** (`choupi/javacard-sdk/javacard-api/src`): add the
   constants to `NamedParameterSpec.java`, `Signature.java` and
   `KeyBuilder.java`, commented as CHOUPI extensions. `NamedParameterSpec.getInstance`
   accepts the FN names when they are enabled. `tools/check-pqc-api-tokens.py`
   must still pass: the constants do not change token layout.
6. **Constants class for applets:** `sdk-ext/choupi/pqcext/FNDSAConsts.java`,
   a compile-time-only jar, with a note that the CAP must not import it. Add a
   check to `tools/build-pqc-probe` that the converted CAP's Import component
   does not list its package.
7. **Profiles:** add the keys `fndsa_512` and `fndsa_1024` to
   `config/javacard-support.json`, enabled in `max_crypto` and disabled
   elsewhere. Add them to `tools/javacard-support.py` (`FNDSA_ANY`, folded
   into `PQC_ANY`), to `CMakeLists.txt` (the PQC sources block, with `-O2`),
   and to `tests/unit/test_javacard_support.py`.
8. **Self-test / KAT** (`native_selftest.cpp`): a verify KAT on one fixed
   c-fn-dsa vector per set, plus a sign→verify round trip. Signing test
   vectors cannot be reproduced by design.
9. **Probe vectors:** extend `tests/fixtures/local/pqc_applet/PqcProbe.java`
   and `tests/integration/pqc_vectors.py` to cover keygen, import/export, sign
   and verify with a context of 0–255 bytes, external mu, streamed `update()`,
   tampered-signature rejection, error paths (ATTR_SEED, wrong cipher/key,
   ctx > 255), and verification of host-generated c-fn-dsa (non-alt) signatures.
   The host computes reference signatures with c-fn-dsa built under
   `tests/unit/pqc_backend`.
10. **Docs:** `docs/supported-profile.md` gets a new "CHOUPI extensions"
   subsection that lists the values and the pre-standard status.
   `RELEASE_NOTES`, `TODO.md` (FIPS 206 final re-pin, 1281-byte import),
   `progress.md` and the security requirements YAML (new ID and failing
   regression first, per AGENTS security rules, then `generate`, `check` and
   `dashboard`).

## Critical files
`choupi/src/native_pqc.{hpp,cpp}`, `choupi/src/native_signature.cpp`,
`choupi/src/pqc/pqc_backend.h`, new `choupi/src/pqc/pqc_fndsa.c`,
`CMakeLists.txt`, `config/javacard-support.json`, `tools/javacard-support.py`,
`choupi/javacard-sdk/javacard-api/src/javacard/security/{NamedParameterSpec,Signature,KeyBuilder}.java`,
`tests/fixtures/local/pqc_applet/PqcProbe.java`, `tests/integration/pqc_vectors.py`,
`tests/unit/pqc_backend/`, `third_party/README.md`.

## Risks
- **FN-DSA-1024 RAM.** It needs a 60 KB temp block, plus buffers and the 8 KiB
  stack, all from one heap block. Measure `CHOUPI:PQC` arena and stack peaks.
  If a RESOURCE run on hardware shows NO_RESOURCE regressions, ship
  `fndsa_1024` disabled and record it in TODO.md.
- **Pre-standard algorithm.** FIPS 206 final may change encodings or hashing.
  Re-pin when it is published.
- **Latency.** Keygen time on the M33 is unknown. Measure it and confirm that
  the watchdog and `choupi_pqc_progress` hooks are serviced during long keygen.

## Verification
1. `tests/unit/pqc_backend` on the host: c-fn-dsa-alt and reference c-fn-dsa
   cross-verify both ways; the streamed mu equals `fndsa_compute_mu`.
2. `tools/build-pc` and `tests/integration/test_pqc_vpcd.py` pass, with the new
   FN-DSA vectors, on the emulator.
3. `./tools/build arm --profile max_crypto` with zero warnings.
4. Run `./tools/cycle choupi --profile max_crypto --serial <CHIPID>` on a
   token identified with `lsusb -v -d 2e8a:0009`. It must give
   `CYCLE:PASS target=choupi firmware=jcvm` and `TEST:PASS choupi_runtime`,
   and the self-test KATs must pass.
5. `tools/test-pqc-pcsc` with the extended probe on hardware: all FN-DSA
   vectors pass. Record the UF2 hash, chip ID and reader.
6. Regression: the JCAlgTest jc305 baseline and the jc32 PQC runs are unchanged.
   A RESOURCE-01/02 run on normal `max_crypto` shows no new NO_RESOURCE.

## /goal for the implementing agent

```
/goal Implement FN-DSA-512 and FN-DSA-1024 (pornin/c-fn-dsa-alt) in pico-jcvm
following docs/plan_fn-dsa_20261219.md exactly.

Read AGENTS.md, SPEC.md, SEC_SPEC.md, .agent/HANDOFF.md and
.agent/SESSION_CONTINUITY.md first.

Gate: first check that SPEC.md INV-04, INV-07 and INV-26/27 were amended by
the user for FN-DSA (plan step 0). If they were not, add the requests to
.agent/EXT_REQUESTS.md, report back and stop. Do not edit invariants yourself.

Decisions already made by the user (2026-12-19). Do not reopen them:
- Use constants only: no new ROM package or classes. FN-DSA keys come from
  PQCKeyFactory and are used as EncodableKey + PublicKey/PrivateKey.
- Use the proprietary values: NamedParameterSpec FN_DSA_512=0x7E01 and
  FN_DSA_1024=0x7E02; Signature SIG_CIPHER_FN_DSA=0x70 and
  SIG_CIPHER_FN_DSA_EXTERNAL_MU=0x71; KeyBuilder TYPE_FN_DSA=0x70. First
  check that no value collides with the SDK 26.1 preview export.
- Applets get these values from a compile-time-only FNDSAConsts class. Verify
  that the probe CAP does not import its package.
- Support both parameter sets, as profile keys fndsa_512 and fndsa_1024,
  enabled in max_crypto.
- Reject seed keys (ATTR_SEED -> ILLEGAL_VALUE). Do not add EXPAND_SEED
  variants or HashFN-DSA.

Rules:
- Vendor upstream unchanged at a pinned commit.
- Use the _temp APIs on the existing PQC arena with pqc_run_on_stack.
- Use constant-time integer-emulated floating point, never the FPU.
- Get the signing seed from the TRNG (hedged signing).
- Add a security requirement ID and a failing regression before the fix.
- Build warning-free with ./tools/build arm --profile max_crypto.

Done when:
- Host cross-verification against reference c-fn-dsa passes.
- test_pqc_vpcd passes with the new FN-DSA vectors.
- ./tools/cycle choupi --profile max_crypto on an identified token gives
  CYCLE:PASS and TEST:PASS choupi_runtime, and the FN-DSA self-test KATs pass.
- tools/test-pqc-pcsc FN-DSA vectors pass on hardware, recorded with the UF2
  hash, chip ID and reader.
- The jc305 and jc32 JCAlgTest results are unchanged, and RESOURCE-01/02
  shows no new NO_RESOURCE. If FN-DSA-1024 does not fit in RAM, disable
  fndsa_1024 and record it in TODO.md.
- docs/supported-profile.md, TODO.md, progress.md, the release notes and
  security/requirements.yaml are updated (run generate, check and dashboard).

Follow the hardware and PC/SC rules in AGENTS.md. Do not push. Commit only
with the attribution trailer.
```
