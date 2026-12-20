# Extended APDUs in the GP card manager + ISO 7816-4 conformance pass

## Context
Applets that implement `ExtendedLength` already get extended APDUs (≤1,022 data
bytes each way, one CCID XfrBlock; `src/short_apdu.hpp` `parse_applet_apdu`,
`choupi/src/main.cpp:2755-2850`, CCID `dwFeatures` advertises extended level).
The gap is the **card manager**: SCP03 `verifyCommand` and GP handlers only
read a 1-byte Lc (`apdu[4]`, `apdu + 5`). Any extended command to the ISD/SSD
is rejected as an auth failure (6982), which also blocks future work that needs
>255-byte payloads (RSA-2048 DAP key, 256-byte DAP signatures, large LOAD blocks).
User picked: (1) GP card manager extended support, (2) conformance audit of the
existing APDU path.

INV check: INV-11 does not require short APDUs (the "INV-11 stays short-APDU"
note in `src/gp_dap.hpp:10` is a local reading, not SPEC text). INV-09 text only
names applets; no SPEC edit by agent. Profile docs change only.

Out of scope (stays in TODO.md:427): RSA-2048 PSS DAP itself — it changes the
SD record flash format (`kDapModulusLength`, record offsets) and needs PSS.
This plan only makes the transport ready for it.

## Changes

### 1. SCP03 extended C-MAC/C-ENC — `src/scp03.cpp`, `src/scp03.hpp`
- `verifyCommand`: parse with `parse_applet_apdu`; take `lc`, `data_offset`
  from it instead of `apdu[4]` / `apdu + 5`. Reject length mismatches as today.
- `make_cmac_input`: drop the `data_length > 255` limit; encode the MAC'ed Lc
  as `Lc+8` (short) or `00 Lc1 Lc2` (extended), per GP Amd D §6.2.4 (MAC input
  uses the modified header as sent). Pass an `extended` flag; size the input
  buffer for 16 + 7 + 1022.
- `command_data_[240]` → `kMaxExtendedApduData` (≈+780 B RAM; it's the
  decrypted body — check the RAM map after build).
- `wrapResponse`: `input` array `16+256+2` → `16 + kMaxExtendedApduData + 2`
  so R-MAC works on responses >256 (e.g. GET STATUS with many apps).

### 2. Card manager handlers — `src/ccid_device.cpp`, `choupi/src/main_pc.cpp` (VPCD twin)
- Replace `apdu_length - 5` and `apdu + 5` uses in the authenticated path
  (~1116, 1143, 1185, 1373-1383) with the parsed `data_offset`/`command_data`.
- Unauthenticated SELECT/GET DATA (~876-927, 973): extended form → `6700`
  (they never need >255); keep short behaviour unchanged.
- Malformed/extended-but-unparseable command with active channel → `6700`,
  not `6982`, and must **not** reset the session (only a real C-MAC failure
  does). Do it before `verifyCommand` so the counter isn't advanced.
- GET RESPONSE for card-manager chains: keep short-only (ISO: GET RESPONSE is
  short), but accept Le=00 meaning 256 as today.
- LOAD/INSTALL/PUT KEY/STORE DATA bodies now may be up to 1,022 bytes; audit
  each consumer for 255-assumed local buffers (`gp_dap.hpp`, `gp_security_domain.hpp`,
  `cap_load.cpp` block append) — widen only where a `uint8_t` length or fixed
  255 buffer exists.

### 3. Conformance pass on `src/short_apdu.hpp` + applet path
Add a table-driven case matrix to `tests/unit/short_apdu/short_apdu_test.cpp`
(failing first per AGENTS security rule if a bug is found) covering ISO 7816-4
§5.1: 1, 2S/3S/4S, 2E (Le 0000→65536 clamped to 32767 per JC), 3E/4E, Lc=0
extended (invalid), Lc>1022 (6700), short/extended ambiguity at length 7,
4E Le 0000, trailing byte junk. Fix only what fails. Known items to confirm:
- extended command to non-`ExtendedLength` applet → `6700` (present).
- case-3 implicit Le = 1022 for extended applets (documented deviation; keep).
Extend `tests/unit/apdu_parser_fuzz` with SCP03 extended inputs.
Add SCP03 extended C-MAC/C-ENC known-answer vectors to
`tests/unit/scp03_keys/scp03_keys_test.cpp` (cross-check with GlobalPlatformPro
or a small python `cryptography` script in scratch, values pasted as KAT).

### 4. Docs
- `docs/supported-profile.md` + `README.md`: "GlobalPlatform management uses
  short APDUs" → card manager accepts extended commands ≤1,022 bytes under SCP03.
- `src/gp_dap.hpp:10` comment: drop the INV-11 claim; RSA-2048 now blocked
  only by record format/PSS.
- `TODO.md:427`: transport unblocked. Security: assign requirement ID in
  `security/requirements.yaml` (agent draft `applicability_reviewed: false`),
  run `tools/security-requirements check` + `dashboard`.
- `progress.md`: measured work + evidence. No persistence change → no
  `sync_bytes` measurement needed (confirm no flash path touched).

## Verification
1. Host unit tests: short_apdu, apdu_parser_fuzz, scp03_keys (new KATs).
2. `./tools/build arm` warning-free (check RAM headroom after buffer growth).
3. VPCD: `tools/test-gppro-scp03-vpcd` and `tools/test-gppro-empty-install-vpcd`
   still pass (short path unchanged); new VPCD test sending an SCP03-wrapped
   extended STORE DATA / INSTALL with >255 bytes via a raw-APDU client
   (GlobalPlatformPro's extended behaviour unverified — check whether
   `gp --apdu` with a long hex emits extended; otherwise use the repo's Java
   API client).
4. Hardware: `./tools/cycle choupi --serial <CHIPID>` → `CYCLE:PASS`,
   `TEST:PASS choupi_runtime`; rerun the extended SCP03 test over PC/SC on the
   token per HANDOFF/physical-token procedure; existing
   `20261212-1248-rv42-extended-physical` applet test still passes.
