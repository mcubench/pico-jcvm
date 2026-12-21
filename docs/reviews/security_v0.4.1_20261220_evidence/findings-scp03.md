# SCP03 extended-APDU framing in the card manager: attack review

- Scope: commit `08f1337e` (plus the scp03 parts of `38860b9d`/`b2915cd1`), checked at HEAD `0944c227`.
  Files: `src/scp03.cpp`, `src/scp03.hpp`, `src/short_apdu.hpp`, `src/ccid_device.cpp`, `src/cap_load.cpp/.hpp`,
  the PC emulator paths `choupi/src/main_pc.cpp` and `choupi/src/vpcd_session.cpp`, and the downstream parsers
  `gp_dap.hpp`, `gp_delete.hpp`, `gp_registry.hpp`, `gp_security_domain.hpp` and `apdu_status.hpp`.
- Constraints I followed: no source, YAML or git changes, no hardware, PC/SC or GPPro. I did not rebuild
  `build/choupi-pc` and used it read-only (`--rom-mask build/choupi-pc/flash` is only read, main_pc.cpp:2282).
  All attack storage and logs are under `scratchpad/scp03/`.
- Emulator caveat: the shared PC emulator binary has no ASan instrumentation (no `__asan_report` symbols), so
  emulator runs can only show crashes, hangs and wrong status words. ASan/UBSan coverage comes from the unit
  tests and from my unit regression.

## Commands run and results

| # | Command | Result |
|---|---|---|
| 1 | `tools/env cmake -S tests/unit/scp03_keys -B scratchpad/scp03/build/scp03-keys` + build + run (ASan/UBSan; same steps as `tools/test-scp03-keys`, but the build directory is in the scratchpad) | `TEST:SUMMARY pass=93 fail=0` |
| 2 | Same for `tests/unit/short_apdu` (`short_apdu_test`, `apdu_context_test`) | 49 PASS / 0 FAIL; 123 PASS / 0 FAIL, exit 0 |
| 3 | Same for `tests/unit/apdu_parser_fuzz` with `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1` | `TEST:PASS apdu_parser_fuzz short_inputs=250000 extended_inputs=12288`, exit 0 |
| 4 | `python3 tests/integration/scp03_extended_vpcd_test.py` (unchanged. It starts its own emulator on an ephemeral port and writes only `build/scp03-extended-vpcd.bin` and `artifacts/logs/`, not `build/choupi-pc/flash`) | `TEST:SUMMARY pass=6 fail=0` (A 9000, B 6D00, C 6700/9000, D 6700/6700) |
| 5 | `python3 scratchpad/scp03/attacks.py a b c d e` (own harness, scratch storage) | See the findings and the sound-hypothesis table. Emulator alive throughout. |
| 6 | `python3 scratchpad/scp03/rmac_segment.py` | F2 confirmed |
| 7 | `scratchpad/scp03/unit/cdec_extended_test` (ASan/UBSan; includes `tests/unit/scp03_keys/scp03_keys_test.cpp` for its fs stubs) | `TEST:SUMMARY fail=3`: plaintext 200/239 PASS, 240/500/1000 FAIL with `active_after=0`. No sanitizer report. |
| 8 | `python3 scratchpad/scp03/fuzz.py 01 240 1` (bounded fuzz, see below) | `FUZZ level=01 seed=1 iterations=1883650 seconds=240 alive=True` → `FUZZ:PASS no anomaly` |
| 9 | `python3 scratchpad/scp03/fuzz.py 03 240 2` | `FUZZ level=03 seed=2 iterations=1713686 seconds=240 alive=True` → `FUZZ:PASS no anomaly` (51365 frames hit the known F1 and behaved as F1 predicts) |

### Bounded fuzz (stated before running)

- **Scenario.** One emulator per run, with an authenticated SCP03 session at level 01 (C-MAC) or 03
  (C-MAC + C-DEC). The fuzzer sends random CLA 84 frames:
  - INS from {E2, F2, CA, CB, E4, E6, E8, C0, 70, D8}.
  - Random P1/P2.
  - Body sizes drawn from {0–24, 228–260, 990–1014, 0–1014}, sent short or extended.
  - Le absent, 1-byte or 2-byte.
- **Classes and oracle.** The oracle is an independent ISO 7816-4 + SCP03 model. It does not reuse the card's
  parser.
  - `valid`: correct MAC and well-formed. Expect no 6700/6982 (6982 allowed only for PUT KEY at level 01, per
    GP-02), and the chain advances.
  - `badframe`: framing made invalid by truncation, a trailing byte, Lc ±1/±2/+300, Lc ∈ {0000, 03FF, FFFF,
    0400}, a short Lc tweak, or a cut header. Expect exactly `6700`, and a follow-up chained command gets 9000.
  - `badmac`: a bit flip in P1/P2/body/MAC, framing still valid. Expect exactly `6982`, the session is
    terminated (a follow-up chained command gets 6982), then re-authenticate.
  - `shortlc`: Lc < 8. Expect `6982` with the session kept.
  - `f1` (level 03, ciphertext > 240): expect `6982` with the session terminated. This is the known behaviour
    of F1, so the fuzzer does not report it as a new anomaly.
- **Fail criteria.** Any other status word, any response data on a refused frame, emulator exit, or a 15 s
  APDU timeout.
- **Stop condition.** 240 s per level (8 min total) or the first anomaly.
- **Result.** No anomaly in about 3.6 M frames. Emulator logs (`scratchpad/scp03/log-fuzz0{1,3}-*.log`) have
  no FAULT, ASan or abort lines. They show only FS defragmentation from the about 360 k EXTERNAL
  AUTHENTICATE counter writes.

## Findings

### F1: MEDIUM, CONFIRMED. Extended commands under C-DECRYPTION with more than 240 bytes of ciphertext are refused and kill the secure channel; the commit, release notes and plan say this was fixed

- **Mapping.**
  - INV-11 (SCP03-authenticated LOAD/INSTALL/DELETE, usable with unchanged GPPro).
  - APDU-03 "Handle short and supported extended APDUs" (protects SEC_INV_009, SEC_INV_018; status
    `not-assessed`).
  - GP-02 (C-DECRYPTION is the mandated level for key loading).
  - MECH-18 evidence note of 2026-12-20 (SEC_INV_021). It lists only C-MAC vectors, so its evidence does not
    cover C-ENC.
  - Not a SEC_INV_009/021 memory issue: the path fails closed (SEC_INV_015 holds).
- **Location.**
  - `src/scp03.hpp:81`: `uint8_t command_data_[240]{}; // pico_jcvm::kMaxExtendedApduData`. Commit `08f1337e`
    added only the comment; the array was not grown.
  - `src/scp03.cpp:526-547`: `body_length <= sizeof(command_data_)` fails → `reset()` at line 544 → `return false`.
  - `src/ccid_device.cpp:1074-1083`: the command then answers 6982.
- **Description.**
  - The commit message says "SCP03 C-MAC and C-ENC now cover extended commands up to 1022 data bytes
    (command_data_ grows to 1022)". `RELEASE_NOTES_v0.4.1.md:25-26` says "C-MAC and command encryption now
    cover extended commands up to 1,022 data bytes". `docs/plan_gp_extapdu_20261220.md:31` plans the same
    resize.
  - The buffer is still 240 bytes. Any extended command at level 03/13/33 whose ciphertext exceeds 240 bytes
    (plaintext ≥ 240) passes the C-MAC, advances the chain and the counter, then fails the size check.
    `verifyCommand` then calls `reset()`, which terminates the authenticated session, and the card answers
    6982.
  - No existing test exercises extended C-DEC: `scp03_keys_test` has C-MAC-only extended vectors, and
    `scp03_extended_vpcd_test.py` and the Windows ext-apdu checks run at level 01.
- **Evidence (emulator, `attacks.py a`).** Wire bytes: `84E2000000` + `Lc(2)` + ciphertext + C-MAC.
  - `A ext STORE DATA plaintext=239 cipher=240`: `84E200000000F8…` → `6D00`; the next chained command → `9000`.
  - `A ext STORE DATA plaintext=240 cipher=256`: `84E2000000010 8…` (Lc=0x0108) → `6982`; the next chained
    command → `6982` (session gone).
  - Plaintext 300 (Lc 0x0138) and 1000 (Lc 0x03F8) behave the same: `6982`, then `6982`.
  - Realistic consumer, level 03: INSTALL [for load] → `9000`, then `LOAD last block 400 bytes ext (C-DEC)`
    `84E880000001A8…` → `6982`; the next command → `6982`.
  - The same LOAD at level 01 → `6A80` (reaches the CAP parser) and the session is kept → `9000`.
- **Evidence (unit, ASan/UBSan, `scratchpad/scp03/unit/cdec_extended_test`).**
  `TEST:FAIL extended C-DECRYPTION plaintext=240 ciphertext=256 active_after=0` (also for 500/1008), and
  `TEST:PASS` for 208/240-byte ciphertext.
- **Impact.**
  - Availability and functionality, not a confidentiality or authorization bypass.
  - A GPPro or other client that uses extended LOAD blocks or STORE DATA with `--mode enc` (C-DEC) cannot load
    and loses its session on the first block over 240 bytes.
  - The release notes and the commit evidence overstate what is supported. Anyone testing only at level 01
    sees no failure.
  - It blocks the RSA-2048 DAP PUT KEY path planned in `gp_dap.hpp:10-12` if that ever runs under C-DEC.
  - The dropped session is fail-closed behaviour, so it is not a security bypass.
- **Suggested regression.**
  - Add `scratchpad/scp03/unit/cdec_extended_test.cpp` to `tests/unit/scp03_keys`: encrypted extended
    commands with 240-, 256-, 512- and 1008-byte ciphertext (1014 is not a multiple of 16; 1008 is the
    maximum) must verify, return the plaintext and keep `active()`.
  - Add a level-03 case to `scp03_extended_vpcd_test.py`: a 300-byte extended STORE DATA under C-DEC answers
    6D00, not 6982, and the chain continues.
  - Also add level 33 with R-ENC on that path.

### F2: LOW, CONFIRMED (pre-existing since `aeecd243a`, not introduced by `08f1337e`). Under R-MAC, segmented card-manager responses (`61xx`) lose their data

- **Mapping.**
  - INV-11 (usable card manager).
  - APDU-22 (Lc/Le consistency, SEC_INV_009/018, `partial`).
  - CRY-25 / APDU-13 on the secure-messaging semantics.
  - SEC_INV_021 (the transport must not corrupt APDU-level results). This is integrity of responses, not
    memory.
- **Location.**
  - `src/scp03.cpp:577-582` (`wrapResponse`): any status word other than 9000/62xx/63xx is sent bare, and its
    data is truncated.
  - `src/ccid_device.cpp:197-221` (`segment_card_manager_response`) builds `data || 61xx` for an
    authenticated GET DATA, and `ccid_device.cpp:1391` then wraps it.
  - The emulator does the same for GET DATA 2F00 (`main_pc.cpp:1839-1857` + `1897`).
- **Description.**
  - When a response is longer than `responseDataLimit(Le)`, the first segment ends with `61xx`.
  - With R-MAC on, `wrapResponse` treats 61xx as an error and replaces the response with only `61 xx`. The
    first segment's data is lost silently.
  - GET RESPONSE then returns only the remainder, with a valid R-MAC.
- **Evidence (emulator, `rmac_segment.py`, level 13).**
  - `84CA2F0018…(C-DEC data 5C00 + MAC)10` (Le=0x10) → `6104`.
  - `84C0000008A93871CD6B68ACB504` → `510000007D5C3EABBDB3210B9000`; after unwrapping, `51000000 9000`
    (R-MAC ok).
  - The host receives only the last 4 of the 12 bytes `610A4F08A000000151000000`.
  - The same command at level 01, or at level 13 with Le=00, returns the full template.
- **Impact.**
  - Silent truncation of authenticated GET DATA output, such as the application list, whenever Le, or the
    R-ENC/R-MAC overhead, forces segmentation.
  - Extended commands mostly avoid it (limit 1007/1014), but short Le=00 at level 33 segments after 239
    bytes, which is about 12 instances in the application list.
  - No authorization bypass.
- **Suggested regression.** At levels 13 and 33, an authenticated `GET DATA 2F00` with a small short Le must
  return all the data across the 61xx chain, with valid R-MAC. Fix options: let wrapResponse protect 61xx
  segments, or compute segmentation over the wrapped length.

### F3: LOW/INFO, CONFIRMED. Extended Le is ignored for card-manager responses

- **Mapping.** APDU-22 (Lc/Le consistency, SEC_INV_009/018) and INV-11.
- **Location.** `src/apdu_status.hpp:16-34`: every extended form returns `fallback_limit` (1022). It is used by
  `ccid_device.cpp:206` and `1335`, and by `main_pc.cpp`.
- **Evidence.** `B5b case 4E Le=0001 GET STATUS` (C-MAC, `84F2800200000A4F00<mac8>0001`) →
  `E3114F08A0000001510000009F700101C501009000`. That is 19 data bytes for Ne=1, with no 6Cxx or 61xx.
- **Impact.** An ISO 7816-4 deviation: the card returns more than Ne. A strict reader or host could reject or
  truncate it. No security impact. The plan names a case-3 implicit Le as a documented deviation, but case 4E
  with an explicit small Le is not covered by that note.
- **Regression.** A case 4E GET STATUS with Le=0001 must return at most 1 byte, or the documented status word.

### F4: INFO, SUSPECTED (code reading; not reproducible on the emulator). A short case-3 authenticated command can receive more than 256 response bytes

- **Location.** `apdu_status.hpp:24-29`: a short case 3 (no Le) also returns `fallback_limit` = 1022. So an
  authenticated short GET STATUS without Le can get up to 1014/1007 data bytes (`ccid_device.cpp:1333-1340`).
- **Status.** Pre-existing (`425811360`). It was not reachable on the empty-card emulator, because the
  responses are under 256 bytes.
- **Impact.** A short APDU gets a response longer than Ne_max=256, a protocol violation for hosts that expect
  short semantics. GPPro always sends Le=00, so it is not affected.
- **Mapping.** APDU-22.

### F5: INFO, CONFIRMED / SUSPECTED. The emulator and the firmware differ on an extended SELECT while a channel is open

- **Emulator, CONFIRMED.**
  - `vpcd_session.cpp:151-158` answers `6700` to `00A40400000008A000000151000000` with the ISD selected and
    SCP03 active, and the session is kept (`B16`: `6700`, then probe `9000`).
  - In the firmware, the extended-SELECT 6700 gate (`ccid_device.cpp:951-965`) runs only when
    `!secure_channel.active()`.
- **Firmware, SUSPECTED by code reading.** On an active channel the frame routes `NoApplet` →
  `verifyCommand` returns false on CLA 00 without a reset (`scp03.cpp:500-503`) → `6982` at
  `ccid_device.cpp:1386-1388`. The session is still kept.
- **Impact.** None for security. Emulator evidence does not stand in for firmware evidence for this case.
- **Mapping.** INV-24/26 (emulator vs firmware acceptance parity).

### F6: INFO, CONFIRMED. A malformed extended INITIALIZE UPDATE answers 6700 but still ends the open session

- `D1`: `80500000000008 0000000000000000 0000` → `6700`. The old chain then gets `6982`.
- Cause: `initializeUpdate()` calls `reset()` first (`scp03.cpp:335`).
- This contradicts the literal claim "malformed extended framing on an open channel answers 6700 without
  resetting". It matches GP, where INITIALIZE UPDATE aborts the current session, and it is fail-closed
  (SEC_INV_024 holds). The documentation could narrow the claim to CLA 84 commands.

## Hypotheses checked and found sound

| Hypothesis | Verdict | Evidence / code that makes it sound |
|---|---|---|
| Overflow of `command_data_` by extended C-DEC data | Sound (fails closed; see F1 for the availability cost) | `scp03.cpp:527`: `body_length <= sizeof(command_data_)` is checked before the `memcpy` at :531. The ASan unit run has no report. |
| CMAC input buffer `16+7+1022` overflow | Sound | `make_cmac_input` (`scp03.cpp:246-249`) caps data at 1014 (extended) or 247 (short) and checks `input_capacity < header + data_length`. The array is `16+7+1022` (:411). B1 (Lc=1022, body 1014) → `6D00`, chain OK. |
| Lc arithmetic, off-by-one at 247/1014/1022/1023 | Sound | `short_apdu.hpp:168-170`: `field==0 || field>1022` → invalid; `length == 7+Lc` or `7+Lc+2` only. B1 Lc=1022 → 6D00; B2 Lc=1023 → `6700`, session kept; fuzz Lc±1/±2/+300/03FF/0400/FFFF → always `6700`. |
| Lc=0 extended forms, truncated extended headers | Sound | B11 `84E2000000000011…` → `6700`; B7b `84E200000001` → `6700`; B8 case 2E `84F28002000000` → `6982`, session kept (`scp03.cpp:503` returns before any reset); B4 Lc=0007 → `6982`, session kept. |
| Case 2E/3E/4E and the 1-byte-Le-after-extended-Lc mix | Sound | B5a/B5b case 4E → 9000; B6 extended Lc + 1-byte Le → `6700`, kept; B12 trailing byte → `6700`, kept. |
| Short/extended MAC confusion (re-encoding a MACed command in the other format) | Sound | The MAC covers the header as sent (`scp03.cpp:250-262`). B9 (extended frame, MAC over a short header) and B9b (the reverse) → `6982`, session terminated. |
| Replay of an extended command | Sound | B10: the replay of the accepted `84F2…0000` → `6982`, then the session is dead. The chain advances only on success (:421). |
| ISO 9797-1 M2 padding removal on extended data / padding oracle | Sound | The MAC is checked before decryption (`scp03.cpp:507-514`), so there is no oracle without a valid MAC. Padding rules (:536-545): a trailing 0x80 is required and more than 15 zero bytes is rejected. |
| Encryption counter desynchronisation through refused frames | Sound | 6700 framing errors (`ccid_device.cpp:1061-1072`) and Lc<8 return before `verifyCommand` advances the counter. The level-03 fuzz kept counter sync through about 1.7 M frames. |
| R-MAC/R-ENC on large responses (buffer bounds) | Sound for bounds (data loss: F2) | `responseDataLimit` (:557-564) gives 1014/1007. `wrapResponse` checks `padded + 8 + 2 <= capacity` and `16 + data + 2 <= input.size()` (:591, :603-604). Level 13/33 extended GET STATUS/GET DATA: R-MAC verified, R-ENC decrypted (C runs). |
| Malformed framing on an active channel answers 6700 without a reset | Sound for CLA 84 (except INIT UPDATE: F6) | `ccid_device.cpp:1061-1072` and `main_pc.cpp:1680-1686`. Fuzz: 742 k `badframe` frames, all `6700`, and every follow-up chained command got `9000`. |
| Old session keys usable after a new or failed INIT UPDATE or before EXT AUTH | Sound | `initializeUpdate` calls `reset()` first (:335); `externalAuthenticate` resets on failure (:477). D2: a valid IU → old chain `6982`; a bogus EA → `6982`; old chain → `6982`. D3: EA on an active session → `6982` without a reset, and the chain still works. |
| Unauthenticated extended SELECT / GET DATA / ISO GET DATA | Sound (6700) | E1/E2/E3/E4/E5/E10/E10b → `6700`; E6 (malformed extended GET DATA) → `6A80`; E8 extended IU → `6700`; E9 extended GET STATUS without a session → `6982`. Short GET DATA afterwards → 9000. |
| GET RESPONSE short-only | Sound | `ccid_device.cpp:966-982` and `1109-1122` use `parse_short_apdu`, so the extended form gives `6A86`. E7 `00C00000000100` → `6982` (nothing pending). |
| Downstream consumers with 8-bit length assumptions | Sound | `addLoadBlock` (`cap_load.cpp:1500-1511`, size_t, `sizeof(load_data_)` bound); `beginInstallForLoad` / `installAndMakeSelectable` (`read_aid`/`read_lv`/`read_ber_length`, `cap_load.cpp:560-596`, all size_t, bounded by `length - offset`, exact-end check); PUT KEY (exact 67 bytes, `scp03.cpp:656`); DAP PUT KEY (`gp_dap.hpp:182-206`, modulus must be 128 bytes); `parse_ssd_install` (`gp_dap.hpp:385-421`); DELETE (`gp_delete.hpp:49-80`, `aid_length == data_length - cursor`); GET STATUS search data (`ccid_device.cpp:1320`, > 255 → 6A80). The fuzz sent valid-MAC 1014-byte bodies to E4/E6/E8/D8/F2/CA/CB: only 6A80/6A86/6A88/6D00/9000. |
| The extended path routes to an applet or bypasses the SCP03 level checks (SEC_INV_021) | Sound | The route decision happens before framing (`ccid_apdu_route.hpp:99-133`). Extended framing does not change `to_card_manager`, and protected INS on an active channel without a valid MAC → `AuthenticationFailed`. B14 CLA 80 extended E2 → `6982`; B15 CLA 80 extended GET DATA on active → `6982`. GP-02 (PUT KEY at level 01 → 6982) also holds for extended frames (fuzz `valid` 6982 count, D8 only). An SSD context still refuses E4/E6/E8 (`ccid_device.cpp:1104-1108`). |
| Emulator crash/hang under extended framing | Sound | 3.6 M fuzz frames plus all targeted cases: alive, no FAULT. The PC binary has no ASan, so memory errors that do not crash would not show. The unit tests with ASan cover the parser and Scp03Session. |

## Notes for the coordinator

- F1 contradicts shipped claims (`RELEASE_NOTES_v0.4.1.md:25-26`, the commit message, `plan_gp_extapdu_20261220.md:31`).
  The likely fix is to grow `command_data_` to `pico_jcvm::kMaxExtendedApduData`, which costs about 780 B of
  RAM, as the plan says. Bring it to the user or the implementer. I made no source change.
- Not tested: physical tokens, the Windows/GPPro extended mode, and the SSD-context extended path (same code,
  so the risk is low).
- Artifacts:
  - `scratchpad/scp03/harness.py` (SCP03 host for levels 01/03/13/33, short and extended)
  - `scratchpad/scp03/attacks.py`
  - `scratchpad/scp03/rmac_segment.py`
  - `scratchpad/scp03/fuzz.py`
  - `scratchpad/scp03/unit/cdec_extended_test.cpp` + `CMakeLists.txt`
  - `scratchpad/scp03/log-*.log`

  Here `scratchpad` = `/home/agentdev/claude-tmp/claude-1006/s/879128953391/scratchpad`.
