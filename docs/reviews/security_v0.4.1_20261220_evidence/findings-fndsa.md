# FN-DSA CHOUPI extension: independent attack review

- Scope: commit 74cd9bfb (FN-DSA-512/1024), reviewed at HEAD `0944c227`. Files:
  `choupi/src/pqc/pqc_fndsa.c`, `choupi/src/pqc/pqc_backend.h`, `choupi/src/native_pqc.cpp/.hpp`,
  `choupi/src/native_signature.cpp`, `choupi/src/native_selftest*.{cpp,hpp}`,
  `sdk-ext/choupi/pqcext/FNDSAConsts.java`, `tools/patches/choupi-javacard-api-fndsa-constants.patch`, CMake.
  The vendored c-fn-dsa-alt is treated as vetted. The focus is on the glue and on how the glue uses the library.
- Constraints I followed: no firmware or requirements edits, no commits, no hardware, USB or PC/SC access,
  and no `tools/build*` runs. I used the existing `build/choupi-pc/choupi` (max_crypto) with scratch flash
  and log paths only.
- Scratch directory: `/home/agentdev/claude-tmp/claude-1006/s/879128953391/scratchpad/fndsa/`
  (harnesses, logs, e2e scripts).

## Commands run and results

| # | Command | Result |
|---|---|---|
| 1 | `./tools/test-pqc-backend` (builds only `build/tests/unit/pqc-backend`, not choupi-pc) | `TEST:SUMMARY pass=126 fail=0` |
| 2 | `fndsa/harness_asan 10` (ASan+UBSan; `pqc_fndsa.c` + `pqc_arena.c` + c-fn-dsa-alt, `FNDSA_SSE2=0 FNDSA_AVX2=0`, the same emulated FP as the M33) | No sanitizer report. 8 of 26 malformed-sk sign cases never returned (killed by a 10 s alarm). Log: `fndsa/run_asan.log` |
| 3 | `fndsa/harness_fast 20` (-O2, same cases) | Same hangs. A valid sign takes 0.001 s (512) and 0.003 s (1024). Log: `fndsa/run_fast.log` |
| 4 | `fndsa/harness_fast 180 f1_g1_F0` | FN-DSA-512 sign with f=1, g=1, F=0 was still running after **180 s** (SIGALRM). Log: `fndsa/long180.log` |
| 5 | `gdb -p <child> -ex bt` while it hangs | `fndsa_fpr_add <- fndsa_sampler_next <- ffsamp_fft_deepest <- ffsamp_fft_inner ...`: stuck in the unbounded SamplerZ rejection loop (`sign_sampler.c:929 for (;;)`) |
| 6 | `python3 fndsa/e2e_dos.py 512 60` (VPCD, `build/choupi-pc/choupi` max_crypto, **pinned probe CAP** `4fe6138b...ddf7d`) | APDU 1–15 9000: control keygen and sign `029A029A9000`, malformed sk **accepted by setEncoded (9000)**, init 9000. APDU 16 (sign) **timed out after 60.06 s** (`VPCD:PHASE name=custom_APDU_16 status=fail elapsed_s=60.059`, `TEST:FAIL timed out`). Log: `fndsa/e2e-512.log` |
| 7 | `python3 fndsa/e2e_vectors.py` (the FN-DSA subset of `pqc_vectors.vectors()` on the same emulator and pinned CAP) | `TEST:SUMMARY pass=338 fail=0`, 336 APDUs |
| 8 | `CHOUPI_SELFTEST_FAIL_MASK=32 python3 fndsa/e2e_kat.py` | Not usable. `build/choupi-pc` is not a test-hooks build, so `NamedParameterSpec.getInstance(0x7E01)` returned 9000. Finding F2 therefore rests on code reading only. |
| 9 | `fndsa/ratio` (-O2) | A malformed F with valid f,g makes sign fail after all 27 attempts: 512 takes 31.3 ms vs 1.17 ms valid; 1024 takes 67.3 ms vs 2.50 ms (**ratio 26.8–26.9**) |
| 10 | `fndsa/pkfromsk` (ASan) | Recomputing h = g/f mod q from the sk with the library internals (the `kgen.c:94-105` sequence) gives `pk_from_sk_equals_pk=1 hvk_matches=1` for 512 and 1024 |
| 11 | `fndsa/candcheck` (ASan) | Keygen's own acceptance checks (range, ‖(f,g)‖² < 16823, `mqpoly_is_invertible`, `check_ortho_norm`) accept 20/20 valid keys per set and reject every hanging case |
| 12 | `timeout 300 fndsa/fuzzcand` (bounded fuzz) | Scenario: perturbed (f,g) that pass the check in #11, with random F. Pass criterion: sign returns within 10 s. Stop after 60 cases or the first hang. Result: `tested=60 rejected_by_candidate=312 sign_ok=0 sign_fail=60 hang=0` |
| 13 | `arm-none-eabi-objdump -d` of `build/arm/.../c-fn-dsa-alt/*.o` and `pqc_fndsa.c.o` (built 2026-12-20 19:11) | 0 VFP instructions, 0 `__aeabi_d*/f*` soft-float calls, 0 `sdiv/udiv` in all 20 objects |

Total bounded long runs: one 180 s host case (#4, to establish non-termination rather than slowness) and one 60 s
emulator APDU (#6). Both were stopped once the outcome was known.

## Findings

### F1 — MEDIUM — A malformed FN-DSA private key accepted by `setEncoded` makes `Signature.sign` loop indefinitely (card-wide hang, then watchdog reset)

- **Status: CONFIRMED** on the host library harness and end to end on the PC emulator with the pinned probe CAP.
  It has **not** been run on hardware, which I had no access to.
- **Mapping:** SPEC **INV-22**: malformed input must produce a controlled status word, "never a FAULT or hang".
  SEC_INV_015 (fail closed) and SEC_INV_017 (resource exhaustion). Requirements **CRY-22** ("Validate key import
  formats, lengths and constraints"; its evidence lists the gap as a range check only, not a hang), RES-11 and RES-12.
  SEC_INV_009 holds: ASan and UBSan found no memory error.
- **Where:**
  - `choupi/src/pqc/pqc_fndsa.c:66-74`: `pqc_fndsa_check_sk` checks only `sk[0] == 0x50+logn`.
  - `choupi/src/native_pqc.cpp:944-949`: `setEncoded` stores any body with a valid header.
  - `choupi/src/pqc/pqc_fndsa.c:76-92`: `pqc_fndsa_sign_mu` → `fndsa_sign_seeded_temp`. Its only key guard is
    `sign_core.c:100` (‖(g,-f)‖² ≤ 16822), an *upper* bound.
  - With a degenerate (f,g) of small norm, the leaf sigmas computed from q²/(f·adj f + g·adj g) far exceed
    sigma_max. The SamplerZ rejection loop `sign_sampler.c:929 for (;;)` then almost never accepts.
    The 27-attempt bound in `sign_core.c:60` never applies because a single attempt does not finish.
- **Exact input, FN-DSA-512:** sk = `59` ‖ trim_i8(f = x⁰) ‖ trim_i8(g = x⁰) ‖ F = 0 (512 bytes) ‖ hvk (64 × `11`).
  That is 1345 bytes, `fndsa/sk512_bad.hex`, starting `5901000000…`. The probe APDUs:
  - `80 21 01 00 04 0A28 0541` (setEncoded slot 1, off 2600, len 1345) → `9000` (accepted).
  - `80 41 01 01` (init MODE_SIGN) → `9000`.
  - `80 42 00 00 08 1C84 0021 0000 0000 00` (sign) → no response within 60 s. On the host the call still had not
    returned after 180 s, against about 1 ms for a valid key.
- **Other hanging bodies:** f=1,g=0,F=0; f,g ternary (512); f,g with 4 nonzero ±1 coefficients each
  (512 and 1024); f=1,g=1 (1024).
- **Bodies that fail cleanly** (rc −1, 9C01): all-zero; valid f,g with any F; raw random body; coefficient −2^(nb−1).
- **Impact:**
  - On the M33 the VM deadline is checked only when the native call returns. The watchdog is fed only by the
    interpreter and progress hooks (`src/choupi_pico2.cpp:63-87`). The 15 s watchdog therefore resets the whole
    card: every session, every applet's CLEAR_ON_RESET data and any SCP03 session are lost. On the PC emulator
    the hang is permanent.
  - Any applet that imports FN-DSA private keys from APDU data lets an off-card party trigger this repeatedly.
    That covers personalization and key-import commands, and the probe applet itself is an example.
  - A default-selected applet that signs in `select()` with such a stored key would reset the card on every
    SELECT. This scenario was not tested.
  - There is no confidentiality or integrity impact: the key is attacker-chosen.
- **Worse than documented:** `RELEASE_NOTES_v0.4.1.md` "Known limits" and TODO FNDSA-02 say only that private
  key import "checks the header only". They do not say this can hang the card. TODO FNDSA-03 cites a worst case
  of 0.47 s for signing.
- **Related bounded case** (same root cause, SUSPECTED on hardware): valid f,g with a garbage F always uses all
  27 attempts. That is ×26.9 the sign time on the host (#9), or about 27 × 0.468 s ≈ 12.6 s for FN-DSA-1024 at
  the measured hardware rate. This is close to the 15 s watchdog, and no progress hook runs during it (FNDSA-03).
- **Suggested fix:** in `pqc_fndsa_check_sk`, run keygen's own acceptance checks. They are exposed by the vendored
  headers, so the vendored code stays unchanged:
  1. Coefficient range for the trim encoding.
  2. ‖(f,g)‖² < 16823.
  3. `mqpoly_is_invertible`.
  4. `check_ortho_norm` (`kgen_inner.h:1088`).
  5. Recompute h = g/f mod q (see F3) and compare SHAKE256(logn‖h) with the stored hvk.
  6. Optionally, check the NTRU equation fG − gF = q with small G, to reject a garbage F up front.

  Steps 1–4 accepted 40/40 valid keys and rejected every hanging case (#11). A 60-case bounded fuzz of bodies
  that pass them produced no hang (#12). As defense in depth, consider a VM-deadline or watchdog-aware abort
  path for FN-DSA signing.
- **Regression tests:**
  - (a) In `tests/unit/test_pqc_backend.py` / `pqc_backend_test.c`, `fndsa_check_sk` must return −1 for the
    f=1,g=1,F=0 and 4-sparse bodies above (512 and 1024), and `fndsa_sign_mu` on those bodies must return within
    a bounded time, under an alarm.
  - (b) In `tests/integration/pqc_vectors.py`, add "setEncoded degenerate sk" → `9C01` for both sets. Write it
    before the fix so it fails first. The current behaviour is 9000 followed by a hang at sign.
  - (c) Add the same vector to the PC/SC probe run (INV-27).

### F2 — LOW — FN-DSA `Signature.getInstance` is not gated by the FN-DSA boot KAT

- **Status: CONFIRMED by code reading.** A runtime check needs a test-hooks emulator. The available
  `build/choupi-pc` ignores `CHOUPI_SELFTEST_FAIL_MASK` (#8).
- **Mapping:** SPEC **INV-08** (honest support reporting) and INV-04, requirement **CLIB-01** ("failure disables
  the algorithm"; its evidence claims "FN-DSA factories call require(Alg::FnDsa)"), and SEC_INV_015.
- **Where:** `choupi/src/native_signature.cpp:776-781`. `createPqcDsaSignature` checks only `JC_SUPPORT_FNDSA_ANY`.
  The classic factories gate getInstance on the KAT (`native_signature.cpp:725-729`, `selftest::require`). For
  FN-DSA the KAT gate sits only in `requireEnabled` (`native_pqc.cpp:486`), which runs in NamedParameterSpec,
  buildKey, setEncoded, generateKeyPair, KeyPair and `Signature.init` (`native_pqc.cpp:1233`).
- **Impact:** after an FN-DSA KAT failure, `Signature.getInstance(ALG_NULL, 0x70|0x71, PAD_NULL, false)` still
  returns an object. A support probe would report FN-DSA as available. No signing can happen, because `init`
  throws `NO_SUCH_ALGORITHM` and keys cannot be built, so the crypto still fails closed. The gap is in reporting
  consistency.
- **Existing tests:** `tools/test-selftest-vpcd` `fndsa_disabled_by_failed_selftest` checks only the first FN-DSA
  vector (NamedParameterSpec).
- **Fix:** in `createPqcDsaSignature`, call `selftest::require(selftest::Alg::FnDsa)` when `isFnDsaCipher(cipher)`.
- **Regression test:** in `test_selftest_factories_vpcd.py`, with mask 32, probe INS 0x40 P1=0x70 and P1=0x71
  must return `9C03`.

### F3 — INFO — The premise of TODO FNDSA-02 is incorrect: pk and hvk can be derived from the sk with the vendored library

- **Status: CONFIRMED** (host test #10).
- **Mapping:** CRY-22 and INV-04. This is about documentation and gap closure.
- **Where:**
  - `choupi/src/pqc/pqc_fndsa.c:67-70` ("cannot … rebuild pk").
  - `TODO.md:1075-1080` ("Neither library can rebuild h (and so hvk) from f,g,F").
  - `docs/supported-profile.md:158-162`.
- **Evidence:** keygen itself computes h with `mqpoly_small_to_int`, `mqpoly_int_to_ntt`, `mqpoly_div_ntt` and
  `mqpoly_int_to_ext` (`kgen.c:94-100`). All four are declared in `inner.h`, which `pqc_fndsa.c` already includes
  for `mqpoly_decode`. Following that sequence reproduces the keygen pk byte for byte, and SHAKE256(pk) equals
  the stored hvk (`pk_from_sk_equals_pk=1 hvk_matches=1`).
- **Consequence:** the 1281/2305-byte short form can be accepted, and the stored hvk can be checked against
  f and g, without changing the vendored code. An hvk check alone does **not** fix F1: the attacker can supply a
  matching hvk. F1 needs the norm, ortho and invertibility checks.

### F4 — INFO — The hedging seed is not wiped when `ws.run` throws during signing

- **Status:** observed in code. No exploitation path was found.
- **Mapping:** SEC_INV_011 and SEC_INV_013.
- **Where:** `choupi/src/native_pqc.cpp:1336-1343`. `rnd[40]` and `mu` are wiped only after `ws.run` returns
  normally. `Workspace::run` throws `SecurityException` on a private-stack overflow (`native_pqc.cpp` at
  line 440), so `rnd` stays in the native stack frame.
- **Impact:** negligible. The derived nonce also needs SHAKE256(f‖g), the native stack is not reachable from
  Java, and the measured stack use is 1.9 KB of 8 KB.
- **Fix:** use `SensitiveBytesGuard` for `rnd`, as `pqcGenerateKeyPair` already does for `seed`.

## Hypotheses tested and found sound

- **Key headers, lengths and logn mismatch.** These hold:
  - `setEncoded` requires the exact length per set: 897/1793 and 1345/2369.
  - pk: `pk[0]==logn`, and `mqpoly_decode` rejects coefficients ≥ q (`check_pk` all-FF → −1, wrong logn → −1).
    The degenerate h=0 pk is accepted, but a zero signature against it does not verify, and no forgery is possible.
  - sk: the header is pinned to the set, and `sign_mu` re-checks it (`pqc_fndsa.c:82`).
  - A 512 key cannot be used where a 1024 set is required, or the reverse. The Signature has no set of its own,
    the key decides it, and KeyPair and generateKeyPair require the same set.
  - A signature of the wrong length makes `verify` return false before the library is called.
- **Key type confusion.**
  - `loadPqcKey` checks the PQC package and the four key classes, and refuses unknown set names.
  - init and `signatureKey` require `key.set->family == cipherFamily(cipher)`, so an ML-DSA key with an FN-DSA
    cipher is ILLEGAL_VALUE. This is in the probe vectors, which passed (#7).
  - KEM paths require `isKem()`.
  - FN-DSA seed keys cannot be built (`native_pqc.cpp:713-716`). `expandPrivate` and the ML-DSA seed branch are
    therefore unreachable for FN-DSA.
- **Context, update and external mu.**
  - ctx length 0–255 is enforced, and 256 → 9C01 (vector).
  - ctx with an external-mu cipher → 9C01.
  - `update()` with an external-mu cipher → ILLEGAL_USE.
  - External mu requires exactly 64 bytes (`finishMu`).
  - The streamed mu state is rewound after each sign or verify.
  - init clears INITIALIZED before the work starts, so a failed init cannot leave a usable stale state.
  - The hvk offset is static-asserted not to straddle key chunks.
- **Buffers and stack.**
  - Workspace buffers are sized from the set: sk+sig, pk+sig, pk+sk.
  - The arena is the keygen size, 22n+31 rounded up, for every operation. That covers sign's 20n+31 and the
    host ASan test enforces it.
  - Output ranges are checked before any computation (`checkRange(output, outputOffset, set.extra)`), so no
    partial output is written.
  - The FN-DSA-1024 block is about 34.5 KB, smaller than the ML-DSA-87 sign block (42 KB).
  - The measured private stack is 1.9 KB of 8 KB, and an overflow is detected afterwards and turned into
    SecurityException.
  - The Workspace destructor wipes the whole block (buffers, arena and private stack) on every exit, including
    exceptions.
  - ASan and UBSan found nothing over all malformed inputs (#2).
- **Constant time and FP backend.**
  - `fpr` is `uint64_t` integer emulation on every target.
  - The ARM objects contain no VFP, soft-float or hardware-divide instructions (#13).
  - `FNDSA_64=0` on the M33 selects the constant-time 32-bit shift paths, and `FNDSA_ASM_CORTEXM4=0`.
  - The PC build forces `FNDSA_SSE2=0`/`FNDSA_AVX2=0`.
  - The glue branches only on the public set and header bytes.
- **Hedged signing and RNG.**
  - The 40-byte `rnd` comes from `selftest::fillRandom`, which requires the RNG KAT. If that KAT failed it
    throws NO_SUCH_ALGORITHM before any signing.
  - The keygen seed is held by a `SensitiveBytesGuard`.
  - The KAT wipes its `rnd` and the whole block.
  - The library mixes the impl_id, H(f‖g), mu and rnd.
- **KAT gating.**
  - The `fndsa` entry (bit 0x20) runs at boot for each enabled set. If it is not linked, it lands in
    `untestedMask`.
  - An allocation failure returns false, which disables the family (fail closed).
  - `requireEnabled` gates every key, NamedParameterSpec and `Signature.init` path. The exception is
    Signature.getInstance (F2).
- **Constants.** 0x70/0x71 do not collide with SIG_CIPHER values 1–24, and `isPqcDsaCipher` is tested before the
  classic tuple lookup. 0x7E01/0x7E02 and TYPE 0x70 match the SDK patch and `FNDSAConsts.java`.
