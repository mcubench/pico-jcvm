# Independent security review: pico2-jcvm v0.4.1 (changes since v0.4)

Date 2026-12-20. Reviewer: independent reviewer agent (Claude Opus 5.5), working
from `docs/prompts/security_review_v0.4.1_goal.md`. The reviewer did not write
the code under review. Five attack passes ran in parallel, one per area. Each
attacker reported raw results. The reviewer then checked every finding listed
here against the code and reran the key reproducers. Implementation, attack and
judgment stay separate: no firmware source, `security/requirements.yaml`
status, `applicability_reviewed` value or fix status was changed. No commit or
push was made.

Raw attack reports, reproducers and verification notes:
[security_v0.4.1_20261220_evidence/](security_v0.4.1_20261220_evidence/README.md).

## 1. Scope, method and coverage

**Commit range.** `v0.4..0944c227` (HEAD, `v0.4-30-g0944c227`), limited to
`git diff v0.4..HEAD -- src choupi sdk-ext CMakeLists.txt tools/patches`
(26 files, +2365/−222). Firmware-changing commits are 6fe10a85, 74cd9bfb,
98204e58, b2915cd1, 38860b9d, e1b99184 and 08f1337e (checked with
`git log v0.4..HEAD -- src choupi/src`).

**Builds.**
- `./tools/build-pc --profile max_crypto`: exit 0, ROMMASK:PASS,
  rommask `4176ce36…3f9d`, support selection `6b2f38f8…94ca`.
- `./tools/build arm --profile max_crypto`: rc 0, no warnings. Provenance
  `mode=normal telemetry=OFF profiling=OFF test_hooks=OFF object_deletion=ON`,
  CPLC source `0x0944C2273E5818B3`. UF2
  `f95c1d944ef706046a495d7419a41c5e190eb9bc86bb29834ba77152a2ae5abf`, ELF
  `88946d37…6adf`. This build replaced the earlier `build/arm` artifacts. This
  is not a release candidate image.

**Commands run, with results.**

| Command | Result |
|---|---|
| `tools/test-no-debug-traces` (normal ARM image) | PASS, but see F-08 |
| `scp03_keys_test` (ASan/UBSan) | `TEST:SUMMARY pass=93 fail=0` |
| `short_apdu_test` / `apdu_context_test` | 49/0, 123/0 |
| `apdu_parser_fuzz` | `TEST:PASS short_inputs=250000 extended_inputs=12288` |
| `tools/test-gp-dap` | `TEST:PASS gp_dap checks=443` |
| `tools/test-pqc-backend` | 126 pass, 0 fail |
| `tools/test-persistent-transaction` | 290 pass, fail=0 (includes `committed_foreign_root_retains_target_during_gc`) |
| `python3 tests/integration/scp03_extended_vpcd_test.py` | `TEST:SUMMARY pass=6 fail=0` |
| `PICO_JCVM_HOST_USB_ACCESS=1 tools/test-gppro-dap-vpcd`, after `pgrep` (no campaign) and HANDOFF (no active run) | `GPPRO_DAP:PASS`, `artifacts/results/gppro-dap-vpcd-20261220T181154Z` |
| FN-DSA probe vector subset on VPCD (pinned probe CAP `4fe6138b…`) | 338 pass, 0 fail |

**Bounded fuzz runs.** Each run had its scenario, pass criteria and stop
condition written down before it started, as AGENTS.md requires.
- **SCP03 extended framing.** An authenticated session received random
  CLA 84 short and extended frames, with bodies up to 1014 bytes. An
  independent ISO 7816-4 and SCP03 model predicted each status word and
  whether the session should survive. The stop condition was 240 s per level
  or the first anomaly. Result: `FUZZ:PASS` at level 01 (1,883,650
  iterations) and level 03 (1,713,686 iterations).
- **DAP, PUT KEY, SD record and SSD install parsers.** libFuzzer with
  clang 14 and ASan/UBSan, stopped at 480 s. Result: 23,525,654 runs with no
  sanitizer report, timeout or invariant failure.
- **FN-DSA keys.** Bodies that pass the proposed private-key check were run
  for 5 minutes. Result: 0 hangs.

**Not covered.**
- **No physical-token run.** No hardware was needed to confirm any finding.
  Hardware-specific claims are marked SUSPECTED.
- **No tear or power-loss injection.** No tear hook exists for SD records,
  and the power-removal test is out of scope.
- **The shared PC emulator is not ASan-instrumented.** Memory-safety evidence
  comes from the unit-level ASan/UBSan builds.
- **No extended-length run with GPPro or Windows.**
- **The extended path was not tested in SSD context.**
- **No profiling build was made,** so `sync_bytes` and `journal_bytes` for
  SD records were not measured.
- **The vendored c-fn-dsa-alt and Mbed TLS were treated as vetted.** Only the
  glue was reviewed. The RSA attack set was the exception: it drove Mbed TLS
  with the PC configuration.

## 2. Findings (most severe first)

Status labels:
- **CONFIRMED:** reproduced, with the exact input and output.
- **CONFIRMED (model):** reproduced in a host component test that uses the
  real code, with no end-to-end trigger.
- **SUSPECTED:** found by code reading only.

Summary: 0 critical, 0 high, 3 medium, 4 low and 6 informational in the diff, plus 1 pre-existing low (F-08).

### F-01 Medium: malformed FN-DSA private key makes `Signature.sign` never return
- **Invariants:** SPEC INV-22. SEC_INV_015 and SEC_INV_017.
- **Requirements:** CRY-22 (not-assessed), RES-11 (not-assessed), RES-12
  (partial).
- **Location:** `choupi/src/pqc/pqc_fndsa.c:66-74` (`pqc_fndsa_check_sk`
  checks only `sk[0]`). Called from `choupi/src/native_pqc.cpp:944-949`
  (`setEncoded`). The loop is the unbounded `for (;;)` in
  `third_party/c-fn-dsa-alt/sign_sampler.c:929`.
- **Description:** private-key import accepts any body with the right header
  byte. When f and g have a very small norm, for example f=1, g=1 and F=0, or
  four ±1 coefficients each, the Gaussian sampler never finishes one signing
  attempt. The library's 27-attempt limit therefore never applies.
- **Reproduction, host (CONFIRMED, rerun by the reviewer):** run
  `evidence/fndsa/harness.c` built as `harness_fast 20`. Valid keys sign in
  0.001 s (512) and 0.003 s (1024). These cases were killed by SIGALRM after
  20.0 s with no return:
  - `f1_g0_F0`, `f1_g1_F0` and `f_sparse4_g_sparse4` for both parameter sets
  - `f_ternary_g_ternary` for FN-DSA-512

  Under gdb the process is stuck in `fndsa_sampler_next`. ASan and UBSan
  report no memory error.
- **Reproduction, emulator (CONFIRMED by the attacker,
  `evidence/fndsa/e2e_dos.py`):** with the pinned probe CAP, a control sign
  returns `…9000`. `setEncoded` of the 1345-byte bad key
  (`evidence/fndsa/sk512_bad.hex`) returns `9000`, `init` returns `9000`, and
  `sign` gives no response in 60 s.
- **Hardware (SUSPECTED):** no code on the PQC path calls `watchdog_update` or
  a progress hook. The 15 s watchdog (`src/choupi_pico2.cpp:393`) would
  therefore reset the card. That drops every session, SCP03 and all transient
  state. A related bounded case is valid f and g with a garbage F. It uses all
  27 attempts, about 27 times the normal time, which is an estimated 12.6 s for
  FN-DSA-1024 on the M33. That was not measured.
- **Impact:**
  - Any installed applet, which is untrusted code under INV-18, can import
    such a key and hang or reset the card.
  - So can any applet that imports FN-DSA private keys sent in APDUs.
  - This is worse than the declared limit "private key import checks the
    header only", which does not mention a hang.
- **Suggested regression (fail first):**
  - A host `pqc_backend` test in which `pqc_fndsa_check_sk` rejects the four
    hanging bodies and accepts the KAT keys.
  - A probe vector expecting `setEncoded` to return `9C01` for
    `sk512_bad.hex`.
- **Side note:** the attacker found that the library's own keygen
  acceptance checks are enough to reject these bodies: coefficient range, norm
  below 16823, `mqpoly_is_invertible` and `check_ortho_norm`.

### F-02 Medium: extended commands under C-DECRYPTION over 240 bytes are refused and end the session
- **Invariants:** SPEC INV-08 (honest reporting of the declared profile) and
  INV-11.
- **Requirements:** APDU-03 (not-assessed) and GP-02 (pass).
- **Location:** `src/scp03.hpp:81` still declares `uint8_t command_data_[240]`.
  Commit 08f1337e only added a `kMaxExtendedApduData` comment. The refusal is
  at `src/scp03.cpp:527`, and `reset()` follows at `src/scp03.cpp:544`.
- **Description:** at security levels 03, 13 and 33, an extended command
  whose ciphertext is longer than 240 bytes fails to decrypt by design. The
  card answers `6982` and tears down the secure channel. There is no memory
  error: the copy is bounded by `sizeof(command_data_)`.
- **Claims this contradicts:**
  - the commit message of 08f1337e
  - `RELEASE_NOTES_v0.4.1.md`: "SCP03 C-MAC and command encryption now cover
    extended commands up to 1,022 data bytes"
  - `docs/plan_gp_extapdu_20261220.md:31`
- **Reproduction (CONFIRMED on the emulator, `evidence/scp03/attacks.py`),
  level 03, extended STORE DATA:**

  | Plaintext | Ciphertext | Status word | Session afterwards |
  |---|---|---|---|
  | 239 bytes | 240 bytes | `6D00` | kept |
  | 240, 300 or 1000 bytes | 256 bytes or more | `6982` | lost (next command `6982`) |

  A 400-byte extended LOAD block gives `6982` at level 03 and loses the
  session. At level 01 it gives `6A80` and keeps the session. The unit
  regression `evidence/scp03/cdec_extended_test.cpp` gives `TEST:FAIL …
  plaintext=240 ciphertext=256 active_after=0`, and fails the same way at 500
  and 1000.
- **Impact:**
  - Functional and claims only.
  - Fails closed.
  - Large encrypted LOAD, INSTALL or STORE DATA blocks are unusable, which
    blocks the RSA-2048 DAP path that motivated the change.
  - The release notes overstate the feature.
- **Suggested regression:** a VPCD case at level 03 with an encrypted
  extended command of 1014 ciphertext bytes, expecting the dispatcher's status
  word and the session still active.

### F-03 Medium: SSD DAP key (PUT KEY P2=01) is accepted without C-DECRYPTION
- **Invariants:** SEC_INV_002 (policy) and SEC_INV_013.
- **Requirements:** GP-02 (status pass, applicability reviewed) and GP-07
  (partial).
- **Location:** `src/ccid_device.cpp:1145-1155` and
  `choupi/src/main_pc.cpp:1736-1744` call `gp_sd_put_dap_key`
  (`src/cap_load.cpp:1416`) without any security-level check. The C-DECRYPTION
  check exists only in `Scp03Session::putKey` (`src/scp03.cpp:654`), which
  this branch skips.
- **Description:** GP-02 requires "C-DECRYPTION for key loading". The keyset
  path (P2=81) enforces it, but the new DAP-key path does not.
- **Reproduction (CONFIRMED on the emulator, `evidence/sd/`):** in an SSD
  session at level 01 (C-MAC only),
  `84D80001 92 01A18180C055…01A0030100010081D8103F9CEAF09700` returns
  `01 9000`. The P2=81 keyset PUT KEY at the same level returns `6982`.
- **Impact:**
  - The key is public, so nothing is disclosed.
  - The DAP trust anchor is still installed under weaker protection than
    policy requires.
  - GP-02 is marked `pass`, but its evidence covers only the P2=81 path, so
    that status no longer holds for HEAD.
- **Suggested regression:** a VPCD case in an SSD session at level 01 where
  PUT KEY P2=01 must return `6982` and store nothing. Repeat it at level 03,
  expecting `9000`.

### F-04 Low: committed foreign root left dangling by the pre-DELETE per-context sweep
- **Invariants:** SPEC INV-15. SEC_INV_017, and SEC_INV_005 if it becomes
  reachable.
- **Requirements:** RES-17 (not-assessed).
- **Location:** commit 6fe10a85 adds the saved root-frame return value only
  to the coordinated visitor (`choupi/src/context.cpp:185-192`). The
  pre-DELETE sweep `collect_context_before_applet_delete`
  (`choupi/src/main.cpp:165-172`) predates v0.4 (fcfd69e1). It uses only each
  context's own roots and runs on every GP DELETE (`main.cpp:184-189` and
  `214-220`), including refused DELETEs and DELETEs for unrelated AIDs.
- **Description:**
  - The sweep reclaims the very object the fix keeps alive. The peer's
    `root_return_value` slot then dangles.
  - Every later coordinated collection reports `complete=0 invalid=1`, so
    object deletion and heap-pressure GC stop card-wide. Card reset does not
    help; it recovers only when the holding context runs again or the device
    reboots.
  - A package DELETE followed by a reinstall that reuses the package ID has
    the same effect.
  - The dangling handle can be reused for a new object (S2
    `reused_handle=1`). No reader of the slot was found that runs before a
    fresh run overwrites it, so no cross-context read is shown.
- **Reproduction (CONFIRMED (model), rerun by the reviewer):**
  `evidence/gcrel/stale_root_test.cpp` gives `TEST:PASS
  S1_control_foreign_root_retains_target`, but S2, S3 and S4 fail
  (`TEST:SUMMARY fail=5`). For example:
  `INFO S2 after_local_sweep stale_root_kept=1 coordinated_complete=0 invalid=1`.
  No end-to-end applet trigger was shown.
- **Impact:** availability (INV-15 memory plateau) only. Deletion stays
  reachability-safe, because an invalid walk deletes nothing.
- **Suggested regression:** a persistent-transaction unit case: commit a
  foreign root, run `collect_context_before_applet_delete` on the owner, then
  expect a complete coordinated GC with the target still live.

### F-05 Low: one undecodable SD record blocks every DELETE, INSTALL and LOAD for good
- **Invariants:** SPEC INV-14. SEC_INV_010 and SEC_INV_015.
- **Requirements:** GP-06/GP-07 (persistence).
- **Location:**
  - `src/gp_security_domain.hpp:81`: one fault in any slot makes the whole
    `sd_find` a fault.
  - `src/cap_load.cpp:1405-1413`: `gp_sd_delete` returns true with `6581`
    for every DELETE.
  - `src/cap_load.cpp:198`: `aid_is_reserved` treats every AID as reserved.
  - `src/cap_load.cpp:621,634`: LOAD returns `6581`.
- **Description:** failing closed is right, but the scope is the whole card.
  No command can delete or repair the damaged record, so only an empty-card
  reflash recovers. A tear does not cause this, because `fs_write_committed`
  goes through the CRC journal. A bit flip or a firmware downgrade across a
  change in the record version can.
- **Reproduction (SUSPECTED, code reading only):** no fault-injection hook
  exists.
- **Suggested regression:** a unit test with one corrupted SD tag, expecting
  DELETE of an unrelated package to return its normal status, or a documented
  recovery path.

### F-06 Low: the ISD can delete a Mandated-DAP SSD, which removes DAP enforcement
- **Invariants:** SEC_INV_018 and SEC_INV_019, with SPEC INV-11 and INV-18 as
  context.
- **Requirements:** GP-05 (agent draft, `applicability_reviewed: false`).
- **Location:** `src/ccid_device.cpp:1175` and `choupi/src/main_pc.cpp:1762`
  lead to `gp_sd_delete` and then `sd_delete`
  (`src/gp_security_domain.hpp:136`), with no Mandated-DAP check.
- **Reproduction (CONFIRMED on the emulator):** DELETE of the Mandated-DAP
  SSD returns `9000`, and the next unsigned LOAD returns `9000`.
  `tools/test-gppro-dap-vpcd` step 10 asserts this as intended behaviour.
- **Impact:** with the well-known ISD key (INV-12), the Mandated DAP
  guarantee is only as strong as the ISD key. Whether GlobalPlatform forbids
  deleting a Mandated-DAP SD has not been checked against the specification.
  This is a policy decision for the user under GP-05. It is rated Low because
  the behaviour is deliberate and tested.
- **Suggested regression:** none until the user decides. Then either keep
  step 10, or make it expect `6985`.

### F-07 Low: FN-DSA `Signature.getInstance` is not gated on the FN-DSA power-up self-test
- **Invariants:** SPEC INV-08 and SEC_INV_015.
- **Requirements:** CLIB-01 (not-assessed; its draft evidence says every
  FN-DSA factory is gated).
- **Location:** `choupi/src/native_signature.cpp:776-781` has no
  `selftest::require(Alg::FnDsa)`. The classical factories have one
  (`native_signature.cpp:725-729`). The gate exists only later, in
  `requireEnabled` (`choupi/src/native_pqc.cpp:486`).
- **Description:** after a failed FN-DSA KAT, `getInstance(0x70/0x71)` still
  succeeds and so reports the algorithm as available. `init` and key building
  still throw `NO_SUCH_ALGORITHM`, so this fails closed for use but not for
  reporting.
- **Reproduction (SUSPECTED, code verified by the reviewer):** a runtime check
  needs a test-hooks build that honours `CHOUPI_SELFTEST_FAIL_MASK`.
- **Suggested regression:** a self-test VPCD case with the FN-DSA bit set,
  expecting `getInstance` to throw `NO_SUCH_ALGORITHM`.

### Informational
- **I-01 (CONFIRMED, pre-existing since `aeecd243a`).** With R-MAC on,
  `wrapResponse` (`src/scp03.cpp:577-582`) treats a segmented `61xx` as an
  error and sends only the status word. At level 13, `GET DATA 2F00` with
  Le=0x10 returns `6104`, then `GET RESPONSE` returns only `51000000 9000`, so
  8 of 12 bytes are lost. APDU-22.
- **I-02 (CONFIRMED).**
  - Extended Le is ignored (`apdu_status.hpp:16-34`): a case 4E GET STATUS
    with Le=0001 returned 19 bytes and `9000`.
  - A malformed extended INITIALIZE UPDATE answers `6700` but ends the open
    session (`initializeUpdate` calls `reset()` first). That is fail-closed
    and matches GP, but the release-note sentence "malformed extended framing
    on an open channel … leaves the session intact" holds only for CLA 84
    commands.
- **I-03 (CONFIRMED, emulator fidelity).**
  - `vpcd_select_card_manager` (`choupi/src/main_pc.cpp:1306-1320`) keeps an
    ISD secure channel across a re-SELECT of the ISD and across SELECT applet
    followed by SELECT ISD. The firmware resets in both cases
    (`src/ccid_device.cpp:906-913`). The emulator also falls back to ISD
    context after a failed SELECT in SSD context, where the firmware does not.
  - On an open channel, an extended SELECT answers `6700` on the emulator and
    `6982` on the firmware (code reading).
  - VPCD results therefore cannot serve as evidence for SEC_INV_024 or FW-22
    on these paths.
- **I-04 (documentation).** New SSDs start with `40…4F`, which the release
  notes disclose. Not disclosed: until the owner runs PUT KEY, anyone with
  APDU access can take over an SSD and plant its DAP key (CONFIRMED). On a
  Mandated-DAP SSD that lets an attacker approve their own loads, or block
  every load until the ISD deletes the SSD. This is not reported as a defect,
  because INV-12 and the user's release decision cover default keys.
- **I-05.**
  - A SHA-1 load-file hash is accepted under Mandated DAP
    (`src/gp_dap.hpp:147`, `src/cap_load.cpp:610`). The DAP scheme is the
    disclosed RSA-1024/PKCS#1 v1.5 SHA-1.
  - `parse_load_file` leaves a partly filled `LoadFile` when it fails
    (`src/gp_dap.hpp:105-128`). That is harmless because the only caller
    ignores it.
  - A pending INSTALL [for load] or LOAD survives the end of the
    secure-channel session and completes in a later ISD session. Authorization
    still runs at the last block, so this is not a bypass.
  - PUT KEY P1=00 silently replaces a personalized keyset
    (`src/scp03.cpp:662-663`).
- **I-06.**
  - The FN-DSA hedging seed `rnd` is not wiped on the private-stack overflow
    exception path (`choupi/src/native_pqc.cpp:1336-1343`).
  - Each SSD authentication rewrites the whole SD record of about 192 bytes,
    keys included, twice. This was not measured, and AGENTS.md asks for
    minimal flash writes.
  - TODO FNDSA-02's premise is wrong: the public key can be rebuilt from the
    private key with the library's internal functions in the same order as
    `kgen.c:94-100`.

### Pre-existing, outside the diff (reported per SPEC rules)
- **F-08 Low, INV-24, CONFIRMED.** The normal `max_crypto` ELF contains
  `METHOD:ABSTRACT header=%02X %02X %02X` and
  `METHOD:ZERO_NARGS header=%02X %02X %02X package=%u`
  (`strings build/arm/pico2_choupi.elf`). The source is the `fprintf(stderr…)`
  calls at `choupi/src/jc_handlers/jc_method.cpp:453,485`, under
  `JCVM_DYNAMIC_CHECKS_CAP`, and they were present at v0.4. INV-24 says
  "Non-diagnostic images contain no debug strings." `tools/test-no-debug-traces`
  misses them because it checks a list of forbidden markers rather than an
  allowlist.
  Suggested regression: extend `test-no-debug-traces` with a check for
  `%02X`-style format strings.

## 3. Hypotheses tested and found sound

- **Extended SCP03 framing (08f1337e).**
  - No overflow of `command_data_`, the CMAC input (`16+7+1022`) or the
    R-MAC/R-ENC buffers.
  - Lc boundaries 1022/1023, Lc=0, truncated headers and cases 2E/3E/4E
    answer `6700` or `6982` without disturbing the session.
  - A MAC computed over a short header but sent extended, and the reverse,
    gives `6982` and ends the session.
  - Replay is rejected.
  - Padding is removed only after the MAC check, so there is no padding
    oracle.
  - The encryption counter stays in step.
  - No old session key is usable after a new or failed INITIALIZE UPDATE.
  - Unauthenticated extended SELECT, GET DATA and ISO GET DATA answer `6700`.
  - GET RESPONSE is short-only.
  - Downstream LOAD, INSTALL, PUT KEY, DELETE, GET STATUS and SSD install use
    `size_t` lengths with bounds checks.
  - No route reaches an applet or skips the level checks (SEC_INV_021).
- **SD registry (b2915cd1, 38860b9d).**
  - Strict record decode, with at most 4 SDs.
  - No ISD/SSD slot confusion. Every resolving SELECT resets the channel and
    context.
  - A re-created SSD inherits no keys, DAP key or counter.
  - Per-domain counters are charged before the comparison and reset on
    success. The 10th failure answers `6983` and stays locked across a power
    cycle. The counters are independent (SEC_INV_022).
  - SSD sessions get `6985` for LOAD, INSTALL and DELETE, and `6D00` for
    SET STATUS and STORE DATA. GET STATUS shows only the SSD itself
    (GP-06 direction).
  - PUT KEY P2=81 enforces level, KVN, KCV, DEK and length.
  - SD AIDs cannot collide with the ISD, the API, packages, instances or
    other SDs.
  - The reviewer also noted that `Scp03Session::reset()` does not clear
    `domain_slot_` (`src/scp03.cpp:272-285`). That is harmless, because
    `initializeUpdate` sets it again and `in_sd_context` is read only on the
    authenticated path.
- **DAP (98204e58, e1b99184).**
  - BER lengths are 1-byte, 81 or 82 only and checked against the buffer.
  - The parser refuses E2 after C4, duplicate E2 blocks, more than four E2
    blocks, trailing data, AID lengths below 5 or above 16, and signature
    lengths other than 128.
  - Mbed TLS PKCS#1 v1.5 rejected every DigestInfo or padding variant, an e=3
    Bleichenbacher forgery and the signature values 0, 1, N−1 and N.
  - The signed hash is the compared hash, compared in constant time.
  - DAP is checked before any store work. Nothing is stored after a refused
    load, and INSTALL afterwards answers `6A82`.
  - A signature for another SD does not satisfy the mandated one.
  - A mandated SSD with no key refuses every load.
  - A damaged record fails closed.
  - All 51 bypass attempts on the emulator behaved as expected.
- **FN-DSA (74cd9bfb), other than F-01 and F-07.**
  - Header, length and 512/1024 checks are in place, and ML-DSA/FN-DSA/KEM
    key confusion is refused.
  - Context length is limited to 0–255, external mu must be exactly 64 bytes,
    and `update()` is refused in external-mu mode.
  - Signature and output bounds are checked before any computation, with no
    partial writes.
  - The stack peak is about 1.9 KB of 8 KB, the workspace is wiped on every
    exit, and the arena fits.
  - The ARM objects contain no FPU, soft-float or divide instructions, which
    is consistent with constant-time integer emulation.
  - Signing randomness is gated on the RNG self-test.
- **Foreign GC roots (6fe10a85), other than F-04.**
  - The root is the saved return slot of the top-level frame
    (`stack.hpp:95-99`).
  - All three readers (`bc_invoke.cpp:1517`, `main.cpp:2491` and
    `jni.cpp:1460-1584`) read it right after a fresh run that returned
    `9000`.
  - Transaction abort nulls it.
  - Coordinated GC stays reachability-safe.
  - SEC_INV_001/002/005/008 hold for the paths examined.
- **Release image.**
  - Normal-mode provenance is clean.
  - The new FN-DSA KAT print is profiling-only, and INS `FD` is test-hooks
    only, as at v0.4.
  - No vendor command is reachable before authentication. The CCID message
    types are unchanged from v0.4.
  - The only key material is two raw copies of `40…4F` (ISD `kStaticKey` and
    SSD `kSdDefaultKey`). There are no other hard-coded credentials, and no
    fallback reverts to the default key.

## 4. Requirement status recommendations

The reviewer does not edit `security/requirements.yaml`. The user or the
designated reviewer sets these statuses.

| ID | Current | Recommended | Evidence |
|---|---|---|---|
| GP-02 | pass | **partial** (fail for the DAP-key path) | F-03, `evidence/sd/` |
| APDU-03 | not-assessed | **partial** | F-02. C-MAC extended up to 1014 data bytes passes (`scp03_extended_vpcd_test.py` 6/0, fuzz). C-DECRYPTION over 240 bytes fails. |
| APDU-22 | partial | partial (unchanged) | I-01, I-02. The new extended Lc checks pass. |
| CRY-22 | not-assessed | **fail** (FN-DSA private key) | F-01 |
| RES-11 / RES-12 | not-assessed / partial | **fail** / partial | F-01: no bound or watchdog progress inside FN-DSA sign |
| CLIB-01 | not-assessed | **partial** | F-07. The KAT gates use, not `getInstance`. |
| GP-07 | partial | partial | Keyset path sound; F-03 and I-05 |
| GP-06 | not-assessed | **partial** (draft for user review) | SSD refuses LOAD, INSTALL and DELETE (`6985`); GET STATUS scoped; no ISD-key access path found |
| GP-05 | not-assessed (agent draft) | partial (draft) | DAP core sound (§3). F-06 needs a user decision. |
| SEC_INV_021 | partial | partial; the extended card-manager path can be added as evidence | `apdu_parser_fuzz`, `scp03_extended_vpcd_test.py`, SCP03 fuzz |
| SEC_INV_022 | partial | partial; per-domain counters can be added as evidence | `evidence/sd/` counter runs |
| RES-17 / SEC_INV_017 | not-assessed | not-assessed; F-04 recorded as a gap | F-04 model test |
| SEC_INV_024 / FW-22 | fail / partial | unchanged | I-03: VPCD evidence is not valid for select-reset paths |

## 5. Release recommendation for v0.4.1

**Do not release HEAD `0944c227` as v0.4.1 until these blockers are
resolved.**

**Blockers:**
1. **F-01.** A confirmed INV-22 violation (malformed input causes a hang or a
   watchdog reset) in a feature this release introduces. The fix is small:
   validate f, g and F as keygen does. Alternatively, state the hazard and
   gate FN-DSA private-key import, but that needs a user decision because it
   affects INV-22.
2. **F-03.** A requirement the user accepted as `pass` (GP-02) no longer holds
   for a new code path. The fix is a one-line level check, plus a regression.
3. **F-02.** Either enlarge `command_data_` to `kMaxExtendedApduData`, as the
   plan intended (about +782 bytes of RAM), or correct the release notes and
   `docs/supported-profile.md` to say that C-DECRYPTION covers up to 240
   ciphertext bytes. As it stands, the release notes misstate the feature
   (INV-08).

**Non-blockers to record:**
- F-04, F-05 and F-07 in TODO.md, with their regressions.
- F-06 as a user decision on GP-05.
- F-08, the pre-existing INV-24 debug strings, preferably fixed together with
  the `test-no-debug-traces` allowlist.
- I-01 to I-06.
- A sentence in the release notes on the I-04 consequence for SSDs.

**Re-run on the final candidate image:**
- **Normal `max_crypto` build.** `tools/build arm`, then
  `tools/test-no-debug-traces` with the F-08 check added, then provenance and
  `strings` checks.
- **Host tiers.** `tools/test-security-unit --tier all`, including
  `scp03-keys`, `short-apdu`, `apdu-parser-fuzz`, `gp-dap`, `pqc-backend` and
  `persistent-transaction`.
- **Emulator and GPPro.** `tests/integration/scp03_extended_vpcd_test.py`
  with the new F-02 and F-03 cases, and `tools/test-gppro-dap-vpcd`.
- **Physical acceptance** on an identified token with an empty-card normal
  image:
  - the GP suite (69 checks)
  - the extended-APDU and SSD/DAP feature checks
  - `tools/test-pqc-pcsc` with the F-01 negative vector added (INV-27)
  - per-token evidence: UF2 SHA-256, chip ID and reader name
- **Windows.** The GP suite and feature checks on the final package.
- **Power removal.** Ask the user. Firmware has changed since the decisions on
  `6efec0c0` and `36aa6d5a`.

No conflict with SPEC or SEC_SPEC invariants needed an
`.agent/EXT_REQUESTS.md` entry. F-06 is a GP-05 applicability and policy
question, which belongs to the user.
