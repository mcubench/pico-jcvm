# Compile-time diagnostics

The [2026-11-28 source audit](archive/debugging_code_20261128.md) and
[recheck](archive/diagnostics-recheck-20261128.md) document the migration
baseline. Follow the [release review rules](../AGENTS.md#development-code-and-release-review)
and [SPEC build modes](../SPEC.md#5-builds-identity-and-evidence).

## Target configuration

| CMake option | Scope | Default |
| --- | --- | --- |
| `CHOUPI_ENABLE_TELEMETRY` | Debug traces, traffic dumps, crash breadcrumbs, diagnostic counters and inventories, and debug data exposed to a host. | OFF |
| `CHOUPI_ENABLE_PROFILING` | Timing, flash traffic and resource measurements collected solely for performance analysis. | OFF |
| `CHOUPI_ENABLE_TEST_HOOKS` | Fault injection, simulated interrupted operations and debug-only waits or assertions that alter runtime behavior. | OFF |

Give the ARM and PC wrappers the same public switch names. Use affirmative CMake target definitions for enabled options and leave them undefined when disabled. Keep `PC_VERSION` for platform selection. Keep `pico_jcvm_smoke`, the PC simulator, and host test harnesses in their existing separate targets. A normal ARM image has all three switches OFF and object deletion ON. Derive provenance from effective build definitions. Any enabled development switch or disabled object deletion makes an ARM build diagnostic. On ARM, test hooks arm one recoverable reclaim allocation failure every fourth eligible pass. `CHOUPI_SERIAL_WAIT_MS` configures the optional wait within that class.

`CHOUPI_SELFTEST_FAIL_MASK` selects boot KAT faults by decimal bit mask
(AES 1, SHA-256 2, RNG 4, RSA 8, EC 16, FN-DSA 32). For ARM, set it when running
`tools/build arm` with `CHOUPI_ENABLE_TEST_HOOKS=ON`. The build provenance
records the mask. For PC, set it in the emulator process environment after
building with hooks. Stage the factory probe on healthy firmware before
testing RNG faults, which prevent SCP03 challenge generation.
Generate the expected APDUs with
`tools/env python3 tests/integration/test_selftest_factories_vpcd.py --physical-vectors MASK`
and pass the TSV to `ApduVectorRunner <exact reader name> A00000015100020101 <vectors.tsv>`.
Exercise each family separately with the other families and DES as controls.
Use `tools/flash` and `tools/monitor` for the expected FAULT. The normal
`tools/cycle` gate rejects any FAULT. Restore healthy firmware before
removing the probe, then verify the normal runtime.

### Evidence contracts used by the implementation

- Normal firmware retains startup pass/fail, filesystem recovery events,
  object-deletion headroom and collection summaries, and aggregate `DF7E`
  health. These records support the current readiness and acceptance checks.
- The boot known-answer self-test output is startup pass/fail, not
  telemetry: `FAULT selftest alg=<name> disabled` for each failed algorithm
  and one `CHOUPI:SELFTEST failed_mask=<hex>` line print in every build
  (`src/choupi_pico2.cpp`). `tools/cycle` rejects any `FAULT`, and
  `tools/test-no-debug-traces` does not treat these markers as development
  output.
- `DF7E` stays at version 2. With telemetry disabled the trace and last
  error command fields (APDU index and CLA/INS) are zero. In every build
  the error count and last error SW record only `6F00` (internal error)
  and `6999` (lost applet context), not ordinary refusals such as
  `6A82` (`src/ccid_device.cpp` `send_response`). With telemetry enabled they retain their
  documented meanings. The Windows decoder and checker can read both forms.
- Per-APDU flash traffic, USB service timing, RSA/PQC memory measurements
  and VM sampling are profiling output. Record measurement runs separately.
  The CCID progress check can verify live traffic during a long operation
  on a normal image without the profiling output.
- The telemetry switch reports persistent GC inventory without running the old experimental reclaim pass. Normal object deletion keeps its existing reclamation path.
- INSTALL failure data carries only the required SW with telemetry OFF.
  The telemetry build retains the older debug payload subject to SCP03
  response handling.

## Release checks and remaining evidence

- Check effective ARM and PC definitions, including reconfiguring a
  diagnostic cache in normal mode. Check each switch independently when
  changing collection, and preserve the matching provenance and ELF.
- Run `tools/test-no-debug-traces` on the exact normal empty-card UF2.
  Use the link map or targeted behavior checks for hooks without printable
  strings. Verify the packaged bytes and empty-card state.
- Keep the headroom and acceptance checks in place. Use profiling output
  for per-APDU persistence measurements and normal ARM for acceptance.
- Offline isolation work is recorded under
  `20261128-1956-diagnostics-fixes`. The outstanding physical normal and
  profiling checks are in [DIAGNOSTICS-ARM-20261128](../.agent/EXT_REQUESTS.md#diagnostics-arm-20261128--physical-validation-of-compile-time-diagnostics).
- [`tools/build-vm-perf-profile`](../tools/build-vm-perf-profile) is a
  convenience entry point. Since `4d10a935` it runs the normal ARM wrapper
  (`tools/build arm --profile max_crypto`) with `CHOUPI_ENABLE_PROFILING=ON`
  and no longer injects sources. Captures made with the earlier
  source-injected version (`67a0e8a5`, `be737f0e`, 2026-11-22) are
  historical evidence for their own images. Any sampler-equivalence check
  between old and new captures belongs to PLAN-DIAG-RELEASE with a bounded
  workload.
