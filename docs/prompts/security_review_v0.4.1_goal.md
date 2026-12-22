# Task: independent security review of pico2-jcvm v0.4.1 (changes since v0.4)

Working directory: /home/agentdev/projects/pico2-jcvm

You are the independent reviewer. You did not write this code. Do not trust
progress.md, TODO.md or the release notes as proof; they are claims to test.
Do not fix anything. Produce a review report.

## Startup
1. Read AGENTS.md, SPEC.md, SEC_SPEC.md and security/requirements.yaml (status and
   evidence only for the IDs you touch). Follow AGENTS.md exactly. Only the user
   may change an invariant. Record any conflict in .agent/EXT_REQUESTS.md.
2. Keep implementation, attack and judgment separate. You judge. You may write
   attack scripts or red regression tests under tests/ or the scratchpad to
   test a suspicion, but do not change firmware sources and do not edit
   requirements.yaml statuses, `applicability_reviewed`, or any "fix" status.
   Propose statuses in the report only.
3. Preserve the worktree. Do not commit or push. No destructive git commands.

## Scope: `git diff v0.4..HEAD -- src choupi sdk-ext CMakeLists.txt tools/patches`
Firmware-changing commits (verify with `git log v0.4..HEAD -- src choupi/src`):
- 6fe10a85  retain committed foreign GC roots (choupi/src/context.cpp)
- 74cd9bfb  FN-DSA-512/1024 CHOUPI extension (choupi/src/native_pqc.*, pqc/pqc_fndsa.c,
            native_signature.cpp, sdk-ext/choupi/pqcext/FNDSAConsts.java)
- 98204e58, b2915cd1, 38860b9d, e1b99184  GlobalPlatform DAP, SD registry, per-domain
            SCP03 keys, SSD install/select/PUT KEY, signed LOAD
            (src/gp_dap.hpp, src/gp_security_domain.hpp, src/scp03.*, src/cap_load.*,
            src/ccid_device.cpp, choupi/src/main_pc.cpp, vpcd_session.cpp)
- 08f1337e  extended APDUs in the card manager under SCP03 (src/scp03.cpp,
            src/ccid_device.cpp, short_apdu.hpp consumers)

## What to attack (hypotheses, not conclusions)
1. Extended SCP03 framing: `parse_applet_apdu` / `verifyCommand` / `make_cmac_input` /
   `wrapResponse`; the 1022-byte `command_data_` and the CMAC input buffer
   (`16 + 7 + 1022`); Lc arithmetic (data + 8), 16-bit Lc, off-by-one at 247/1014/1022;
   MAC chain and replay; what happens to the session on malformed framing (must answer
   6700 without resetting an active channel, and must not leak an authenticated state
   after a failed or fresh INITIALIZE UPDATE); unauthenticated extended SELECT and GET DATA;
   GET RESPONSE short-only; downstream consumers of the larger data (LOAD, INSTALL,
   PUT KEY, STORE DATA) that assume 255-byte buffers.
2. SD registry and per-domain keys: record codec bounds and versioning, slot confusion
   (`domain_slot_ == -1` for the ISD vs SSD slots), persistence atomicity and tear
   behaviour, failure counters and lockout (10 attempts) per domain, ISD keyset erasure
   rules, PUT KEY paths (P2=81 keyset, P2=01 DAP key), SSD session permissions (INSTALL,
   LOAD, DELETE must be 6985), whether an SSD can reach ISD data or keys.
3. DAP: BER/TLV parsing of C4/E2 blocks (length overflow, nested lengths, duplicates),
   RSA-1024 PKCS#1 v1.5 SHA-1 verification through Mbed TLS (padding and hash-length
   checks, key size, exponent), load-file data block hash comparison, Mandated DAP
   enforcement bypasses (LOAD without E2, partial or multi-block loads, aborting and
   resuming, INSTALL after a failed load, loading to an SSD, deleting the SSD to drop
   the requirement), state left after a refused load.
4. FN-DSA: input validation (key headers, FNDSA-02 limits, context length 0-255,
   streamed update and external mu), buffer and stack bounds, heap use under the
   16 KB reserve, constant-time claims for the integer-emulated floating point, hedged
   TRNG seeding, KAT failure disabling the family, behaviour on transient exhaustion.
5. Foreign GC roots (6fe10a85): can a committed foreign root keep an object alive
   across owners, or retain a cross-context reference past its owner's deletion?
   SEC_INV_001/002/005/008.
6. Release image: normal-mode `max_crypto` carries no telemetry, profiling or test hooks
   (`tools/test-no-debug-traces`, build-provenance.txt), no unauthenticated vendor
   command, and the well-known SCP03 key is the only test credential. The default key is
   disclosed by user decision; do not report it as a finding, but check that nothing else
   weakens it.

## Evidence and method
- Read the code first, with the SEC_SPEC.md invariant rules. Map each issue to
  `INV-xx` / `SEC_INV_0xx` and the requirement ID in security/requirements.yaml.
- Reproduce on VPCD where possible (`tools/build-pc --profile max_crypto`, the
  `tools/test-*-vpcd` wrappers, tests/integration/scp03_extended_vpcd_test.py and
  tools/test-gppro-dap-vpcd as models). Use hardware only if needed and only per
  AGENTS.md: every USB/PC/SC command with PICO_JCVM_HOST_USB_ACCESS=1, identify the
  token by chip ID (`lsusb -v -d 2e8a:0009`), check .agent/HANDOFF.md, run
  `pgrep -fa 'AlgTestJClient|jcalgtest-apdu-watchdog|tools/monitor'` as a separate
  command first, never run pcsc_scan. Prohibited: picotool otp/erase, boot security,
  OTP, partition tables, writes outside the repo. Do not run power-removal tests.
- The unit tests (`tests/unit/scp03_keys`, `short_apdu`, `apdu_parser_fuzz`, `gp_dap`) run
  under ASan/UBSan; run them, then try to break them with your own inputs. Consider a
  longer fuzz run of the SCP03 extended framing and the DAP parsers (state the scenario,
  criteria and stop condition first, per AGENTS.md).
- Distinguish "confirmed" (you reproduced it, with the exact input and output) from
  "suspected" (code reading only). Do not report style issues or the known limits
  listed in RELEASE_NOTES_v0.4.1.md unless you can show they are worse than stated.

## Deliverable
Write `docs/reviews/security_v0.4.1_<YYYYMMDD>.md` with:
1. Scope, commit range, commands run, and what you did not cover.
2. Findings, most severe first. Each: ID, severity, `INV-xx`/`SEC_INV_0xx`,
   `file:line`, description, exact reproduction or why it is only suspected,
   impact, suggested regression test. No fixes.
3. Requirements you recommend moving, with the evidence you relied on. The user or
   you as designated reviewer sets statuses; do not edit requirements.yaml yourself
   unless the user tells you to.
4. A release recommendation for v0.4.1: blockers, non-blockers, and what to re-run
   on the final candidate image.
Report back with the file path, the finding count by severity, and any blocker.
