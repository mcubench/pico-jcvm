# GP DAP attack review — pico2-jcvm (HEAD 0944c227), commits 98204e58, 38860b9d, e1b99184

Attacker: independent. No firmware sources or requirements YAML were modified, nothing was
committed, no hardware/USB was touched, and `tools/build` / `tools/build-pc` were not run.
Scripts and logs are in `/home/agentdev/claude-tmp/claude-1006/s/879128953391/scratchpad/dap/`.

## Summary

The DAP crypto and parser core is sound. Fuzzing found no memory-safety bug and no broken invariant.
Mbed TLS rejected every padding/DigestInfo malleation tried, including a Bleichenbacher e=3 forgery.
Mandated DAP is enforced on every load from the ISD that I tried. Nothing was stored after a refused
load, and partial or resumed loads did not get around the check. The weaknesses are policy-level: the
privileged parties can remove Mandated DAP, plus a GP-02 regression on the new PUT KEY path.

| # | Severity | Title | Status |
|---|---|---|---|
| F1 | Medium | The ISD can DELETE the Mandated-DAP SSD, and the next unsigned load then succeeds | CONFIRMED (behaviour); GP-conformance SUSPECTED |
| F2 | Medium (Low under INV-12) | A new SSD gets the well-known 40..4F keys. Anyone can then install or replace its DAP key (no ISD auth) | CONFIRMED |
| F3 | Low | DAP PUT KEY (P2=01) accepted at C-MAC only, which bypasses the GP-02 "C-DECRYPTION for key loading" policy | CONFIRMED |
| F4 | Low | A SHA-1 LFDBH is accepted under (Mandated) DAP, so a SHA-1 chosen-prefix collision can carry a signature over to another load file | CONFIRMED (acceptance); exploit theoretical |
| F5 | Info | An INSTALL [for load]/LOAD sequence survives SCP03 session end and SELECT of an SSD, then completes in a later ISD session | CONFIRMED |
| F6 | Info | `parse_load_file` leaves partially filled `LoadFile` on an E2-loop failure, though the C4 failure path clears it | CONFIRMED (harmless today) |
| F7 | Info | Firmware DAP path has no hardware evidence. Unit tests and fuzzing use `mbedtls_config_pc.h`, not the firmware config | Open evidence |

## Commands run and exact results

1. Code review: `git diff v0.4..HEAD -- src/gp_dap.hpp src/cap_load.{cpp,hpp} src/ccid_device.cpp src/gp_security_domain.hpp src/scp03.{cpp,hpp} src/choupi_mbedtls_user_config.h choupi/src/mbedtls_config_pc.h`, plus `choupi/src/main_pc.cpp` (emulator card manager, which uses the same `CapLoadSession`/`gp_*` helpers).
2. `./tools/test-gp-dap` (ASan+UBSan, `-fno-sanitize-recover=all`): `TEST:PASS gp_dap checks=443`.
3. Preconditions for the emulator: `pgrep -fa 'AlgTestJClient|jcalgtest-apdu-watchdog|tools/monitor'` returned nothing (rc=1). `.agent/HANDOFF.md` "Active PC/SC runs" said "- none".
   `PICO_JCVM_HOST_USB_ACCESS=1 ./tools/test-gppro-dap-vpcd` printed
   `GPPRO_DAP:PASS reader=Virtual PCD 00 00 artifacts=artifacts/results/gppro-dap-vpcd-20261220T181154Z` (baseline).
4. RSA signature-malleability set: `sigvariants.py | sigcheck` (`sigcheck.cpp` calls the real `gp::parse_rsa_put_key` + `gp::dap_verify` under ASan/UBSan, using fresh 1024-bit keys with e=3 and e=65537). Results:
   - `valid`: ACCEPT for both e=3 and e=65537.
   - Rejected for both exponents: `di_no_null_params`, `sha256_di_same_msg`, `md5_di`, `raw_hash_no_di` (no DigestInfo), `hash_of_hash_wrong`, `bt02`, `long_form_len_di` (BER 81 21 in the DigestInfo), `oid_param_garbage`, `garbage_after_digest` (short PS + trailing bytes), `no_separator`, `short_ps`, `sig_zero`, `sig_one`, `sig_n_minus_1`, `valid_wrong_lfdbh_len` (signature over the 32-byte LFDBH presented with a 20-byte one).
   - Rejected for e=3 only: `bleichenbacher_e3_forgery` (cube-root forgery without d), `sig_eq_modulus`.
5. Dynamic bypass attempts against a private emulator instance: `python3 dap_attack.py` (ephemeral 127.0.0.1 port, flash `run/card.bin`, copied ROM mask `run/rom-mask.bin`, harness helpers from `tests/integration/pc_vpcd_multipackage_test.py`, SCP03 level C-MAC). `SUMMARY total=51 unexpected=0`. Full log: `run/attack.log`. Key lines:
   ```
   SSD AID == ISD 6A80 | SSD duplicate of A 6A80 | privilege without SD bit 6A80 | AID len 4/17 6A80
   mandated SD no key: unsigned load 6982 | hash only 6982 | E2 with VA sig 6982
   pkg not stored after refusals: False | INSTALL [for install] after refused load: 6A82
   PUT DAP key into B with default SD keys: 9000
   load signed only for B (attacker) w/ mandated A present: 6982
   PUT DAP key into mandated A using default SD keys (no ISD auth): 9000          <- F2
   E2 A sig 127 / 129 / zero-length: 6982 | E2 ok but no LFDBH: 6982
   valid sig, code tampered (hash mismatch): 6A80 | sig over SHA-256 LFDBH, LFDBH given as SHA-1: 6982
   E2 duplicated: 6A80 | E2 after C4: 6A80 | E2 for ISD AID: 6982 | unknown SD: 6982
   junk inside E2: 6A80 | 5-byte prefix of SD AID: 6982
   non-minimal BER 82 00 xx: 9000 (accepted leniency, value-equivalent) | E2 split over 7-byte LOAD blocks: 9000
   E2 A + E2 B both valid: 9000 | E2 A valid + E2 B invalid: 6982
   SHA-1 LFDBH signed by VA accepted: 9000                                           <- F4
   replace A DAP key with attacker key (P1=KVN, default SD keys): 9000              <- F2
   load signed by attacker key for A now accepted: 9000                              <- F2
   SSD context LOAD / DELETE / INSTALL: 6985
   ISD deletes mandated-DAP SSD: 9000 | unsigned load after: 9000                     <- F1
   re-create A mandated: 9000 | unsigned load after re-create: 6982
   ```
6. Load-sequence lifetime: `python3 dap_resume.py`:
   ```
   install for load 9000 / block0 9000 / [SELECT ISD + new SCP03 session] / remaining blocks -> 9000   <- F5
   block0 9000 / [SELECT SSD, auth] LOAD -> 6985 / [SELECT ISD, auth] remaining blocks -> 9000       <- F5
   block0 9000 / [VPCD power off/on] block1 -> 6A80 (aborted, correct)
   ```
7. Fuzzing: see the "Fuzz campaign" section below.

## Findings

### F1 — The ISD can delete the Mandated-DAP SSD, which removes the policy (Medium)
- Mapping: GP-05 (requirements.yaml; status not-assessed), SEC_INV_018 (admission validation), SEC_INV_019 (security decisions stay valid across deletion), SEC_INV_012 (no privilege gain through context transitions). SPEC INV-11 (card management) and INV-18 (uploaded CAPs untrusted).
- Location: `src/ccid_device.cpp:1175-1178` and `choupi/src/main_pc.cpp:1762` call `gp_sd_delete` (`src/cap_load.cpp:1405`) → `gp::sd_delete` (`src/gp_security_domain.hpp:136`). Nothing checks Mandated DAP / `sd_is_mandated_dap`, and only the ISD session is needed.
- CONFIRMED: `DELETE 4F06 050505050505` (ISD session, C-MAC) → `9000`, then an unsigned LOAD (no LFDBH, no E2) → `9000`. The repo's own `tools/test-gppro-dap-vpcd` step 10 asserts this as intended behaviour ("With the Mandated DAP domain gone an unsigned load works again").
- Impact: Mandated DAP adds no guarantee against the only party that can LOAD, the ISD key holder. Under INV-12 that is anyone on a default card. GP intends a Verification Authority's mandated DAP to constrain the issuer. I could not check the exact GPCS clause offline, so "GP forbids deleting a mandated-DAP SD" is SUSPECTED, not confirmed. Regardless of GP, GP-05 should not be passed with a one-APDU removal path left undocumented.
- Suggested fix or decision: refuse DELETE of an SSD with Mandated DAP (6985), or allow it only from the SSD's own authenticated context, or record it as a user-accepted residual in GP-05.
- Regression: in the VPCD harness, create a C1 SSD, PUT its DAP key, DELETE it from the ISD and expect `6985`. Then LOAD unsigned and expect `6982`.

### F2 — A new SSD uses the well-known default keys, so anyone can set or replace its DAP key (Medium; Low while INV-12 ships the ISD test key)
- Mapping: GP-05, GP-02/GP-06 (SD key management), SEC_INV_018, SEC_INV_013; asset A-25 "DAP / token-verification keys and verification-authority trust anchors" (Requirements v3 §asset table). SPEC INV-12.
- Location: `src/gp_security_domain.hpp:25` (`kSdDefaultKey` 40..4F) and `sd_create` (keyset copied from the default and lifecycle SELECTABLE). `sd_put_dap_key` (`src/gp_security_domain.hpp:152`) needs only an SD-context SCP03 session.
- CONFIRMED: without opening any ISD session, SELECT `050505050505` → SCP03 with 40..4F → `PUT KEY P1=00 P2=01` (attacker RSA key) → `9000`. Later, `PUT KEY P1=73 P2=01` with another key → `9000`, and a load signed with the attacker key for that SD → `9000`.
- Impact: until the VA rotates the SSD's SCP03 keys, any terminal can plant or swap the trust anchor of a Mandated-DAP SSD. The wrapper rotates them to `kdf3:default`, but the plan notes that diversification data stays zero, so those keys can also be derived from public data. Combined with F1 and INV-12, a default card has no effective DAP protection. That may be acceptable for an educational project, but GP-05 evidence should say so.
- Suggested fix: create SSDs with keys supplied by the ISD (INSTALL parameters / PUT KEY from the ISD under DEK) or a random keyset, or refuse DAP-key PUT KEY while the SSD keyset is still the default (lifecycle SELECTABLE).
- Regression: right after SSD creation, a PUT KEY P2=01 in SD context while the keyset is still default is expected to fail with `6985`.

### F3 — DAP PUT KEY accepted without C-DECRYPTION, a GP-02 policy regression (Low)
- Mapping: GP-02 ("C-DECRYPTION for key loading"; currently `status: pass`), SEC_INV_015.
- Location: `src/ccid_device.cpp:1145-1157` and `choupi/src/main_pc.cpp:1736-1745` route `P2=01` to `gp_sd_put_dap_key` before `Scp03Session::putKey`. Only `putKey` checks `(security_level_ & 0x02) == 0 → 6982` (`src/scp03.cpp:653-654`).
- CONFIRMED: the harness authenticates at level 01 (`84 82 01 00`, C-MAC only), and both DAP PUT KEYs above returned `9000`.
- Impact: the key is public, so confidentiality is not at stake and integrity comes from C-MAC. Even so, the "pass" evidence for GP-02 no longer covers every key-loading path. Either extend the check or record a scoped exception for public keys.
- Regression: in a level-01 SD session, PUT KEY P2=01 is expected to return `6982` (or a documented exception test).

### F4 — SHA-1 LFDBH accepted under Mandated DAP (Low)
- Mapping: GP-05 ("checked against the exact load file"), SEC_INV_018. Crypto-strength policy (CRY-*).
- Location: `src/gp_dap.hpp:147-149` (`lfdbh_length_valid` accepts 20) and `lfdbh_matches` (SHA-1 branch). `authorize_load` (`src/cap_load.cpp:610`) does not require 32 bytes when an E2 or Mandated DAP applies.
- CONFIRMED: E2 for the mandated SD with a VA signature over the SHA-1 LFDBH, and INSTALL [for load] carrying that 20-byte hash → `9000`.
- Impact: the DAP binds only the LFDBH. With a SHA-1 LFDBH, a chosen-prefix SHA-1 collision lets a VA signature on a benign CAP authorize a different, colliding CAP. That costs roughly tens of thousands of dollars of GPU time, and the CAP format leaves room for collision blocks (custom components/static data). GPPro signs SHA-1 LFDBHs by default (the wrapper passes `--sha256` explicitly), so this is a compatibility trade-off.
- Suggested fix: when any E2 block is present or any SD is Mandated DAP, accept only a 32-byte LFDBH (`6982`/`6A80` otherwise). Keep SHA-1 for loads without DAP.
- Regression: with a mandated SD keyed, a SHA-1 LFDBH plus valid VA signature is expected to be refused, and the SHA-256 equivalent accepted.

### F5 — Load sequence not bound to the secure-channel session (Info)
- Mapping: SEC_INV_024 (reset/session-end effect), SEC_INV_019.
- Location: `CapLoadSession` state (`loading_`, `load_hash_`, `next_block_`, `load_data_`) is cleared only by `beginInstallForLoad`/`reset` and by `abortTransfer` on power/reset (`src/ccid_device.cpp:810,823,1717`; `choupi/src/main_pc.cpp:1330`). SELECT and SCP03 session end do not abort it.
- CONFIRMED (dap_resume.py): INSTALL [for load] and block 0 in session 1, SELECT ISD and re-authenticate, remaining blocks → `9000`. A detour through SSD context (LOAD there gives `6985`) and back also completes → `9000`.
- Impact: no DAP bypass, because authorization runs on the reassembled data at the final block, against the SD state at that moment, and every block needs an ISD-authenticated session. GP expects the LOAD sequence to directly follow its INSTALL [for load] in the same session. Ending a session should abort a pending load.
- Regression: start a load, reset the secure channel (SELECT ISD or SELECT SSD), continue with P2=01 and expect a non-9000 status.

### F6 — Inconsistent `LoadFile` state on parser failure (Info)
- `src/gp_dap.hpp:105-111,117-128`: an early `return false` inside the E2 loop leaves `file.block_count` and `blocks[]` partly filled, while the C4 failure path does `file = {}`. Found by the fuzzer's invariant check (input saved as `dap/crashes_info/partial-file-on-e2-failure.bin`). The only caller (`finishLoad`) ignores `file` on failure, so this is harmless today. Clearing on every failure path would make it consistent. Mapping: SEC_INV_015 (defense in depth).

### F7 — Evidence gap (Info)
- The unit tests, my fuzzer and `sigcheck` all build Mbed TLS with `choupi/src/mbedtls_config_pc.h`. The firmware uses SDK defaults plus `src/choupi_mbedtls_user_config.h`. Both configs undefine `MBEDTLS_PKCS1_V21`, and the defaults include SHA-1/MD/OID, so a misconfiguration should fail closed (`mbedtls_md_info_from_type` NULL → verify error → `6982`). TODO GP-05-DAP lists hardware evidence as still open. No firmware DAP run exists.

## Fuzz campaign (written before running)

- Scenario: libFuzzer (clang 14, `-fsanitize=address,undefined,fuzzer -fno-sanitize-recover=all`) on `src/gp_dap.hpp` with Mbed TLS 3.6.6 (PC config). A selector byte picks the target: `parse_load_file`, `parse_rsa_put_key`, `sd_record_decode`, `parse_ssd_install` or `read_ber_length`. Each input is copied into an exact-size heap buffer so ASan catches over-reads. Seeds: valid load files with 0/1/4 E2 blocks, a PUT KEY with the fixture modulus, SD records with and without a DAP key, a GPPro SSD INSTALL, and BER 82 xx xx.
- Pass criteria: no ASan/UBSan report, no timeout/OOM, and these invariants hold.
  - On a successful parse, C4 is last and `code + code_length == end`, every signature lies inside the buffer before C4, block_count ≤ 4, AIDs are 5..16 bytes and unique, code_length ≤ 0xFFFF.
  - An accepted PUT KEY has a 128-byte modulus with top bit set and odd, an odd exponent of 1..4 bytes ≥ 3 with no leading zero, does not verify a junk signature, and survives an SD record round trip.
  - `sd_record_decode` success implies `encode(decode(x)) == x` (the "canonical only" claim), and the registry entry length is consistent.
  - An accepted SSD install has an AID of 5..16 bytes and the SD privilege bit set.
- Stop condition: first crash or invariant failure, or 480 s (`-max_total_time=480`, wrapped in `timeout 540`). Bounded at ≤ 10 min.
- Result: run 1 stopped at once, after 1,229 execs, on a broken invariant in my harness: I had asserted that `LoadFile` is cleared on every failure. That is finding F6, which is harmless. I relaxed the assertion and saved the input. Run 2 was clean: `Done 23525654 runs in 481 second(s)`, ~48.9k exec/s, 504 new units, final cov 1462, ft 3640, corpus 247 entries, peak RSS 508 MB, `EXIT 0`. There were no ASan/UBSan reports, no timeouts and no invariant failures, including the `encode(decode(x)) == x` canonical-record property. Before that, the existing unit tests passed under ASan/UBSan (443 checks).

## Hypotheses tested and found sound

- **BER/TLV lengths:**
  - `read_ber_length` accepts only 1-byte, 81 xx and 82 xx xx lengths; 83/84/80 are refused, which the fuzzer confirms (no value > 0xFFFF).
  - Every value is bounds-checked against its enclosing buffer (`value_length > length - offset`), with no additions that could overflow.
  - Inner E2 TLVs are parsed within `block_length`, and `inner == block_length` is required.
  - Multi-block reassembly is capped by `sizeof(load_data_)`, and `code_length > kMaxLoadTlvLength` is refused.
- **Structural rules:**
  - Refused: E2 after C4, a duplicate SD AID, more than 4 E2 blocks, trailing data, extra or reordered elements inside E2, AID length 0..4 or > 16, and a signature length other than 128.
  - E2 split across LOAD blocks works.
- **RSA:**
  - `mbedtls_rsa_pkcs1_verify(MD_SHA1)` re-encodes EM and compares all of it. Every DigestInfo, padding and BT variant was rejected, as was the e=3 Bleichenbacher forgery.
  - Signatures ≥ N, 0, 1 and N−1 are rejected.
  - Key checks: modulus exactly 1024 bits (top bit set, odd); exponent odd, ≥ 3 and without a leading zero (so e=1 or even is impossible); plus `mbedtls_rsa_check_pubkey` and `rsa_get_len == 128`.
  - PSS is compiled out (`MBEDTLS_PKCS1_V21` undefined), so padding cannot be confused.
- **What is signed:**
  - The DAP covers SHA-1(LFDBH bytes). The LFDBH comes from INSTALL [for load] and is compared in constant time against the hash of the exact C4 value before any signature is checked.
  - An E2 present without an LFDBH, and a mandated SD with no LFDBH, are both refused with `6982`.
  - The signed LFDBH is the one compared against the code, so a valid signature over H cannot be paired with content that hashes elsewhere (tamper gives `6A80`).
  - LFDBH length 20 vs 32 cannot be swapped (`6982`).
  - The package AID is bound by the existing CAP-header/INSTALL AID match.
- **Enforcement ordering:** `authorize_load` runs before `validate_cap_code` and any store or flash work. After a refused load, nothing is listed and INSTALL [for install] returns `6A82`. A refused final block sets `loading_ = false`, so continuing needs a fresh INSTALL [for load], which resets the hash.
- **Mandated DAP coverage:**
  - Every mandated slot must be marked verified, and E2 blocks for other SDs do not substitute: an attacker-made DAP SSD signature without the mandated E2 gets `6982`.
  - Any failing E2 refuses the whole load.
  - A mandated SSD without a key refuses everything.
  - An SD record fault fails closed with `6581` (`sd_find`/`sd_load_slot` return Fault).
  - Privileges are decoded as `byte0 & 0xC1 == 0xC1`, the same as GPPro's `MandatedDAPVerification` mask.
- **SSD rules:**
  - Refused: AID collision with the ISD or an existing SD (`6A80`), a privilege without the SD bit, and AID lengths 4 and 17.
  - LOAD, DELETE and INSTALL in SSD context get `6985`.
  - Loads cannot target an SSD (INSTALL [for load] requires the ISD AID).
  - A power cycle mid-load aborts it (`6A80`).
- **Atomicity:** each SD is one fixed-length record written with `fs_write_committed`, and delete is one erase+commit, so a tear leaves the old or new SD (INV-14). I did not inject tears; this follows from review only.

## Artifacts
- Harness/scripts: `dap/fuzz_dap.cpp`, `dap/seeds.py`, `dap/sigcheck.cpp`, `dap/sigvariants.py`, `dap/dap_attack.py`, `dap/dap_resume.py`, `dap/psa_stub.c` (link stubs for unused md.c PSA helpers).
- Logs: `dap/fuzz.log`, `dap/run/attack.log`, `dap/run/emulator-*.log`. GPPro baseline: `artifacts/results/gppro-dap-vpcd-20261220T181154Z/` in the repo (the wrapper writes it).
