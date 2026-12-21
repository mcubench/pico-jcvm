# Evidence for security_v0.4.1_20261220.md

These are the raw reports and reproducers of the five attack passes behind the
review. They were copied from the session scratchpad on 2026-12-20. The scripts
still hard-code scratchpad paths, such as private flash and ROM-mask copies.
Change those paths before you rerun them.

- `findings-*.md` are the raw attacker reports, one per area. They are attack
  notes, not judgments.
- `judge-notes.md` records the reviewer's independent verification of each
  finding.
- `scp03/` holds the extended framing attacks (`attacks.py`), the bounded fuzz
  (`fuzz.py`), the R-MAC segmentation case and the C-DECRYPTION
  unit regression (`cdec_extended_test.cpp`).
- `sd/` holds the SSD registry, PUT KEY and failure-counter scripts (t1–t5).
- `dap/` holds the DAP bypass set, the resume and abort cases and the libFuzzer
  harness.
- `fndsa/` holds the malformed private-key harness (`harness.c`), the hanging
  key bodies (`sk512_bad.hex`, `sk1024_bad.hex`) and the emulator DoS case
  (`e2e_dos.py`).
- `gcrel/` holds the stale foreign-root component test (`stale_root_test.cpp`).
