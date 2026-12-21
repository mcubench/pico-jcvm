# Attack review: GP Supplementary Security Domains and per-domain SCP03 keys

Scope: commits 98204e58 (SD record codec), b2915cd1, 38860b9d. HEAD 0944c227.
Files read: src/gp_security_domain.hpp, src/gp_dap.hpp (codec, parsers), src/scp03.cpp/.hpp,
src/ccid_device.cpp (SELECT and card-manager dispatch), src/cap_load.cpp (gp_ssd_install,
gp_sd_delete, gp_sd_put_dap_key, aid_is_reserved, authorize_load), choupi/src/main_pc.cpp,
choupi/src/vpcd_session.cpp, src/ccid_apdu_route.hpp, src/pico_filesystem.cpp (fs_write_committed,
CRC journal).
Reviewer stance: attacker. I did not modify firmware, requirements.yaml or git state. I did not access
any hardware, did not run any rebuild of build/choupi-pc, and did not run GPPro wrappers.

## Commands run and results

All scripts are in `/home/agentdev/claude-tmp/claude-1006/s/879128953391/scratchpad/sd/`. The harness
`sdlib.py` launches `build/choupi-pc/choupi` (read-only use) on an ephemeral VPCD port. It uses a
private copy of the ROM mask (`rom-flash.bin`), a private copy of the load code, and a private memory
image `mem-<name>.bin` in the scratch directory. No shared build state is written.

| Command | Result |
|---|---|
| cmake + build `tests/unit/scp03_keys` into scratch `ut/scp03`, run `scp03_keys_test` | `TEST:SUMMARY pass=93 fail=0` |
| cmake + build `tests/unit/gp_dap` into scratch `ut/dap`, run `gp_dap_test` | `TEST:PASS gp_dap checks=443` |
| `python3 sd/t1_basic.py` (log `sd/t1.out`) | SSD create, SSD command matrix, PUT KEY rules, DAP PUT KEY level |
| `python3 sd/t2_counters.py` (log `sd/t2.out`) | per-domain counters, lock, isolation, delete/re-create, SELECT semantics |
| `python3 sd/t3_select.py` (log `sd/t3.out`) | AID namespace, 4-slot limit, privilege parsing |
| `python3 sd/t4_applet.py` (log `sd/t4.out`) | ISD re-SELECT on the emulator |
| `python3 sd/t5_applet.py` (log `sd/t5.out`) | loads/installs the JCAlgTest 1.8.5 CAP (private copy). Tests SSD↔instance/package AID collisions and the ISD session across an applet SELECT |

SSD creation APDU (ISD session, C-MAC+C-DEC), plaintext data:
`07 A0000001515350 08 A000000151535041 06 050505050505 01 80 02 C900 00` → `9000`.

## Findings

### F1 — DAP verification key (PUT KEY P2=01) can be loaded without C-DECRYPTION (Medium, CONFIRMED)

- Mapping: GP-02 (policy: "C-DECRYPTION for key loading"; user decision 2026-11-30), GP-07, AT-47;
  SEC_INV_002 (key modification below the mandated level); SPEC INV-12 (the key-replacement rules).
- Location: src/ccid_device.cpp:1145-1155 and choupi/src/main_pc.cpp:1736-1744 route `in_sd_context && p2 == 0x01`
  to `gp_sd_put_dap_key` (src/cap_load.cpp:1416). Neither checks the session's security level.
  `Scp03Session::putKey` (src/scp03.cpp:653-654) enforces the level, but only on the P2=81 keyset path.
- Description: in an SSD session opened at security level 01 (C-MAC only), PUT KEY P2=01 adds or replaces
  the SSD's RSA DAP public key. The DAP key decides which load files a Mandated-DAP SSD accepts (GP-05).
- Reproduction (t1.out, T1.8). SSD2 has privileges C0 and an empty card with default SSD keys:
  - `00A404000606060606060600` → `6F0884060606060606069000`
  - `80500000080123456789ABCDEF00` → `00000000000000000000000360E375991EE3522EF66FE8272D9B7BB6D59000`
  - `8482010010A1476D4225BB4FECF2A5E432A80D2B9E00` (level **01**) → `9000`
  - `84D800019201A18180C0555555…5501A0030100010081D8103F9CEAF09700` (the full hex is in t1.out under
    `[SSD2 PUT KEY DAP C-MAC only]`) → **`019000`**
  - For comparison, the P2=81 keyset path at level 01 answers `6982` (T1.3).
  - After this, GET STATUS shows lifecycle 0F (PERSONALIZED): `E3114F060606060606069F70010FC503C000009000`.
- Impact: the DAP key is public, so confidentiality is not at stake, and C-MAC still protects integrity.
  However, the documented policy (GP-02, which is marked pass) says key loading needs C-DECRYPTION, and the
  card violates it on this path. Its evidence entry describes only the P2=81 check. The fix status of GP-02
  is therefore based on incomplete coverage.
- Suggested regression: in tools/test-scp03-keys (or a VPCD test), open a DAP SSD session at level 01 and
  send PUT KEY P2=01. Expect `6982`, and expect the SD record to be unchanged (has_dap_key false). Do the same
  for P1=KVN (replace). The same request at level 03 must succeed.

### F2 — Emulator keeps the ISD secure channel across ISD re-SELECT and across applet SELECT (Low, CONFIRMED, PC emulator only)

- Mapping: SEC_INV_024 (event must end the session) and SEC_INV_012; FW-22 ("deselection cannot
  preserve stale privileged state"), AT-22. Fidelity gap between the emulator and the firmware.
- Location: choupi/src/main_pc.cpp:1306-1320 `vpcd_select_card_manager`. It resets only when
  `target != vpcd_selected_sd_slot || is_sd`. An ISD→ISD SELECT never resets, and the applet SELECT path
  (vpcd_session.cpp:176-193) does not reset either. The firmware does reset in both cases
  (src/ccid_device.cpp:906-913, "deselecting the ISD (or reselecting it) ends its secure channel"). The
  v0.4 VPCD code also had no reset, so this is pre-existing, but the new callback hard-codes the gap.
- Reproduction:
  - t2.out T2.6: ISD session open, then `00A4040000` → `6F0A…9000`, then
    `84F280020A4F005551BCE594C6E41E00` (MAC chained from the old session) →
    `E3114F08A0000001510000009F700101C501009000` (accepted). The same happens for the explicit
    `00A4040008A000000151000000`.
  - t5.out T5.2 (real JCAlgTest instance installed): ISD session open, `00A404000A4A43416C67546573743100`
    selects the applet, `00A4040000`, then `84F280020A4F000340D8395BF0476B00` →
    `E3114F08A0000001510000009F700101C501009000`. The pre-select session still works.
  - Inverse divergence (t2.out, end): in an SSD session, a failed `00A4040005090909090900` → `6A82`
    silently moves the emulator to the ISD context and drops the SSD session (`6982` afterwards). The
    firmware keeps the SSD context on a failed SELECT.
- Impact: there is no firmware vulnerability (the firmware path resets). However, every VPCD-based
  regression for SELECT and secure-channel lifetime is blind: such a test passes on the emulator whether or
  not the firmware is correct, and the emulator accepts sequences the product refuses.
- Suggested regression: a VPCD test with three cases. (a) ISD auth, re-SELECT ISD, chained command →
  `6982`. (b) ISD auth, SELECT an applet, SELECT ISD, chained command → `6982`. (c) SSD auth, failed SELECT
  of an unknown AID, chained command → `9000` (matching the firmware). Fix: make the emulator reset on every
  SELECT that resolves (ISD/SD/applet), as ccid_device.cpp does.

### F3 — One undecodable SD record blocks all card management, with no in-band recovery (Low, SUSPECTED, code reasoning)

- Mapping: SPEC INV-14 (fail closed is required, but the blast radius exceeds the damaged object),
  SEC_INV_010, GP-04/GP-06, RES-* (availability).
- Location:
  - src/gp_security_domain.hpp:75-91: `sd_find` returns Fault if any slot fails to decode.
  - src/cap_load.cpp:190-198: `aid_is_reserved` treats Fault as a collision, so every new INSTALL/LOAD AID
    is refused.
  - src/cap_load.cpp:1405-1414: `gp_sd_delete` returns true with 6581 on Fault. src/ccid_device.cpp:1175-1179
    and main_pc.cpp:1760-1764 then short-circuit every DELETE, including deletes of unrelated packages and
    instances.
  - src/cap_load.cpp:631-639: `authorize_load` answers 6581 for every LOAD.
  - src/gp_security_domain.hpp:108-122: `sd_create` answers 6581.
  - The damaged slot itself can never be erased, because sd_delete needs sd_find.
- Triggers: tear does **not** trigger this, because fs_write_committed plus the CRC-checked journal yields
  either the old or the new image (pico_filesystem.cpp:3441-3470, 743-770). Realistic triggers are a firmware
  downgrade after a future `kSdRecordVersion` bump (the decoder at gp_dap.hpp:300-302 rejects any version
  other than 1) and an NVM bit error. I found no fault-injection hook in the PC build for GP records (grep of
  choupi/src and tools found none), so I did not reproduce this.
- Impact: the ISD loses DELETE, INSTALL and LOAD until an empty-card reflash. Blocking LOAD is right (a
  Mandated DAP might be hidden in the bad slot). Blocking DELETE of non-SD objects and blocking recovery of
  the slot is not required for safety.
- Suggested regression: a unit test with in-memory fs stubs (as in tests/unit/scp03_keys) that stores a
  record with version byte 02 in slot 2. Assert that LOAD authorization returns 6581 (keep this), and assert
  a defined recovery path, for example that ISD DELETE of a package still works or that the ISD can erase a
  faulted slot.

### F4 — New SSDs always start with the well-known key 40..4F, also on a personalized card (Low, CONFIRMED)

- Mapping: GP-01 and SPEC INV-12 (that rule covers the "initial empty card", not domains created later),
  GP-05 (DAP authority), SEC_INV_013.
- Location: src/gp_security_domain.hpp:124-130. `sd_create` copies `kSdDefaultKey` into ENC/MAC/DEK
  with KVN 0. parse_ssd_install (gp_dap.hpp:385-423) ignores any key material in the install parameters.
- Reproduction (t2.out T2.5): the ISD deletes SSD2 and re-installs it with privileges `C1` (Mandated DAP).
  Then `00A404000606060606060600`, followed by INIT UPDATE/EXT AUTH with 40..4F at level 03, gives `9000`.
  Then `84D80001 98 A759B8…E400` (PUT KEY DAP, P1=00) → **`019000`**. Anyone who can reach the reader
  before the owner personalizes the SSD can authenticate. They can then rotate the SSD keyset (locking out
  the SSD owner) or plant the DAP key of a Mandated-DAP SSD. Loads still need the ISD. Combined with F1,
  this works at level 01.
- Impact: this exposure window is inherent to GP SSD creation and matches the release decision for the
  ISD, but it is not documented for SSDs. Severity depends on deployment.
- Suggested regression or documentation: state the SSD default-key behaviour in the release notes and in
  GP-01 evidence. Optionally accept initial SSD keys in the INSTALL parameters, or create the SSD
  unselectable until the ISD runs PUT KEY.

### F5 — PUT KEY semantics: a second PUT KEY in the same session unwraps with the new DEK, and P1=00 replaces an existing keyset (Info, CONFIRMED)

- Mapping: GP-07 ("validates … version; key replacement atomic").
- Location: src/scp03.cpp:662 (`loadDomainKeyset(current)` re-reads the stored keyset for every PUT KEY)
  and :663 (P1=00 accepted whatever the current KVN is).
- Reproduction (t1.out T1.4): the SSD session was opened with the default keys and rotated to KVN 30 with
  K1. A second `84D8008158 95F5BE…4F00` (KVN 31, wrapped under the *new* DEK 33..33, P1=00) →
  `31098542C655915F8AF99000`.
- Impact: this is a minor deviation from GP. "Add key set" (P1=00) silently overwrites a personalized
  keyset, and the KEK changes mid-session. It applies to both the ISD and the SSD paths. There is no
  privilege gain.
- Suggested regression: a negative-vector test for P1=00 over a non-default keyset (decide on 6A80/6A84,
  or document the replacement), and for a second PUT KEY in the same session.

### F6 — Flash-write amplification of the SSD failure counter (Info, code reasoning, not measured)

- Mapping: AGENTS.md persistence rules ("keep flash writes to what durability … require", measure
  `sync_bytes`/`journal_bytes`), INV-14.
- Location: src/scp03.cpp:316-328. Every EXTERNAL AUTHENTICATE rewrites the whole record of about 192 B
  (kSdRecordLength), keyset and DAP key included: once to charge and once to reset on success. The ISD uses
  a separate 2-byte GPFAIL record. The header comment at gp_security_domain.hpp:4-8 justifies grouping the
  counter with the keys, but the counter has no integrity coupling with the keys.
- Impact: roughly 100× the journal traffic per authentication compared with the ISD. Successful sessions
  are unbounded. I have no profiling measurement (it needs a profiling build, which I did not run).
- Suggested check: record CHOUPI:FS_APDU sync_bytes/journal_bytes for SSD versus ISD EXT AUTH in
  progress.md, or move the SD counter to its own small record per slot.

### Open question for the reviewer or user (not a finding)

- The ISD can DELETE a Mandated-DAP SSD (t2.out T2.5 `ISD DELETE …` → `9000`) and so remove DAP
  enforcement. Check whether GPC 2.3 restricts deleting an SD that holds Mandated DAP / Controlling
  Authority privileges (GP-05).

## Hypotheses tested and found sound

1. **SD record codec** (gp_dap.hpp:297-333). The length must equal kSdRecordLength exactly. Version must be
   1. AID length must be 5..16, and AID padding must be zero. Lifecycle must be 07 or 0F. The DAP flag must
   be ≤1, and DAP fields must be all-zero when absent. The modulus length is fixed at 128, the exponent
   length must be 1..4, and the exponent padding must be zero. Every failure maps to `SdLookup::Fault`
   (gp_security_domain.hpp:38-53), which callers treat as fail closed (blocked auth: scp03.cpp:303-313;
   6581 on LOAD/DELETE/INSTALL). The count cannot exceed 4 because there are exactly four fixed tags, slot
   ≥4 returns Fault (:40), and `sd_store_slot` checks the bound. The encoder only emits decodable records,
   because all writers go through parse_rsa_put_key and parse_ssd_install. gp_dap_test passes 443 checks.
2. **Slot confusion between ISD and SSD.** `initializeUpdate` sets `domain_slot_` from the SELECT context
   (scp03.cpp:337-341). In the firmware, every resolving SELECT calls `reset_secure_channel()` and sets the
   new context (ccid_device.cpp:906-913). Confirmed on the emulator:
   - ISD auth then SELECT SSD → the ISD-MAC DELETE answers `6982`.
   - SSD auth then SELECT ISD → the SSD-MAC command answers `6982`.
   - Re-SELECT of the SSD → `6982`.
   - ISD and SSD key separation: after SSD PUT KEY the ISD still authenticates with 40..4F, and the SSD
     refuses the old key (card cryptogram mismatch, T1.5/T1.6).
   - After DELETE, SELECT of the deleted SSD answers `6A82`.
   - A re-created SSD inherits nothing: key info `E0009000`, DAP replace `6A88`, counter reset (T2.5).
3. **Persistence and tear.** Each SD is one fixed-length record written through `fs_write_committed`
   (gp_security_domain.hpp:57-65; scp03.cpp:697-710 for PUT KEY; :316-328 for the counter). On commit
   failure it restores the image in RAM, and the CRC-checked journal yields either the old or the new image.
   ISD PUT KEY writes the keyset first and then the GPPERS marker (scp03.cpp:711-730), so a tear leaves new
   keys without a marker and never a card with an erased ISD keyset that falls back to the default key. The
   unit test "failed commit keeps the previous SD record" passes. I found no PC tear-injection hook, so tear
   is reasoned from code only.
4. **Counters and lockout per domain** (SEC_INV_022, GP-03). The charge is stored (and the store checked)
   before the cryptogram compare (scp03.cpp:456-462), and the lock gate writes nothing (:450-455).
   Confirmed:
   - 9 failures followed by a success resets the counter (9 more failures still allow success, T2.1).
   - The 10th failure locks: INIT UPDATE answers `6983`, also after a VPCD power cycle in the middle of the
     run and after it (T2.2).
   - The SSD lock does not affect the ISD or SSD2 (T2.3).
   - 9 SSD2 failures plus 9 ISD failures still allow ISD and SSD2 success, so the counters are independent
     (T2.4).
   - The ISD can delete a locked SSD (by design).
5. **SSD permission matrix** (GP-06). In an SSD session (T1.2):
   - DELETE itself, DELETE ISD, DELETE another SSD, INSTALL SSD, INSTALL [for personalization], INSTALL
     [for load] and LOAD all answer `6985`.
   - SET STATUS and STORE DATA answer `6D00`.
   - GET STATUS P1=80/20/10 answers `6A88`. P1=40 returns only its own entry.
   - The ISD context check comes before any dispatch (ccid_device.cpp:1104-1109, main_pc.cpp:1699-1705).
     `ssd_install` is evaluated only when `!in_sd_context` (ccid_device.cpp:1095-1097).
   - PUT KEY P2=01 in the ISD context answers `6A86`. PUT KEY P2=01 on a non-DAP SSD answers `6985`.
6. **PUT KEY P2=81 validation** (T1.3/T1.4):
   - C-MAC only → `6982`.
   - Wrong P1 KVN → `6A88`.
   - New KVN 00 or 80 → `6A80`.
   - Wrong DEK (KCV mismatch) → `6A80`.
   - Truncated data → `6A80`.
   - A valid request returns KVN||KCVs with `9000`, and the lifecycle moves to 0F.
7. **AID namespace** (T3/T5). SSD AID equal to the ISD AID or to java.lang → `6A80`. Equal to an installed
   instance or package → `6A80`. A duplicate SSD → `6A80`. A fifth SD → `6A84`. Applet INSTALL with an SSD's
   AID → `6A80`. Privileges must be 1 or 3 bytes with bit 0x80 set, otherwise `6A80`.

## Not done / limits

- No hardware run (as instructed). The firmware SELECT behaviour (F2 baseline) is checked by code reading
  only.
- No tear injection (no hook exists). F3 and the tear-safety reasoning are based on code.
- No profiling build, so F6 is not measured.
