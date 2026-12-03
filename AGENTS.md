# Pico JCVM development instructions

Read [SPEC.md](SPEC.md) at startup. It governs the ARM Cortex-M33
(`rp2350-arm-s`) product and native C++ VM. The firmware interprets installed CAPs
and implements Java Card API behavior and cryptography through trusted native
dispatch. Use existing upstream CAPs to exercise that behavior. Java programs,
Java providers or adapters in firmware, and CAP changes that implement algorithms
are prohibited. Hazard3 RISC-V is outside build, runtime, and physical gates.
Its wrapper is available for ad hoc checks.

Only the user may change an invariant. Stop and record a conflict in
[EXT_REQUESTS.md](.agent/EXT_REQUESTS.md). Reviews check all product invariants
and identify violations by `INV-xx`. Known gaps remain TODO work.

## Build and validate

Use repository wrappers for all compiler work.

- After source changes run `./tools/build arm [--profile P]`, fix every error
  and warning, then run `./tools/cycle choupi [--profile P] --serial ID` (or
  `--chipid`/`--usb-path`) for the full VM. The `arm-smoke` and `riscv-smoke`
  targets flash smoke firmware (legacy names `arm` and `riscv`). Full VM
  bring-up requires `CYCLE:PASS` with `target=choupi firmware=jcvm` and
  `TEST:PASS choupi_runtime`. Keep the logged profile, mode and UF2 hash.
- Inspect finite serial output from the cycle or `./tools/monitor --seconds 8`.
  Treat `TEST:FAIL`, `FAULT`, timeouts, and nonzero status as failures.
  Diagnose and repeat until hardware passes or host access is unavailable.
  Known-answer tests report `TEST:PASS`, `TEST:FAIL`, and `TEST:SUMMARY`.
- Use `./tools/doctor` for host setup and [TOOLCHAIN.md](.agent/TOOLCHAIN.md)
  for dependencies.

## Hardware and shared PC/SC

- Prohibited: `picotool otp`, `picotool erase`, changes to boot security, OTP,
  partition tables or machine configuration, writes outside this repository,
  and autonomous `sudo` except the approved helper below. Flash only after a
  warning-free ARM build.
- Every USB or PC/SC command uses host access on its first attempt. In Codex,
  set `sandbox_permissions: "require_escalated"` for direct commands and
  wrappers. For each wrapper command, also set `PICO_JCVM_HOST_USB_ACCESS=1`
  (legacy alias `PICO2_HOST_USB_ACCESS=1`). If host access is unavailable, stop
  hardware work and continue offline. Never probe or retry in the restricted
  execution context.
- Before hardware work, identify the available 16-hex chip IDs via
  `PICO_JCVM_HOST_USB_ACCESS=1 lsusb -v -d 2e8a:0009` through host access
  (`iSerial`). Select by chip ID. Use one working token until unavailable,
  record failure and switch in progress, and use two only for a stated
  comparison or independent long runs. Keep evidence per token. See the
  [physical-token skill](reference/physical-token-access/SKILL.md) and
  [roster](.agent/QKB.md#physical-token-roster).
- Before any PC/SC step, check [HANDOFF.md](.agent/HANDOFF.md) and
  `pgrep -fa 'AlgTestJClient|jcalgtest-apdu-watchdog|tools/monitor'` for live runs.
  Prefer hotplug. Reader listing can disrupt campaigns. Use the bounded
  `./tools/list-readers [--pico-only]` only when confirmation is needed.
  Never run `pcsc_scan`. Match the exact name
  `Pico 2 CHOUPI CCID [JCVM CCID] (<CHIPID>) 00 00` and confirm the suffix
  when needed.
- The sole sudo exception is `sudo -n /usr/local/sbin/pico2-pcsc-reader`.
  Run it through elevated execution in exactly that form, with no prefix
  or additions, only when USB sees the token, PC/SC does not, and no campaign
  is live. It restarts shared `pcscd.service` and drops every PC/SC session.

## Persistence and flash writes

Apply the 2026-11-19 directive with SPEC INV-14. Keep flash writes to what
durability and Java Card atomicity require.

- An individual persistent field, class field, or array element update is
  atomic. Persistent `Util.arrayCopy`, `Util.arrayFill`, and `Util.setShort`
  are atomic blocks. Non-atomic copy/fill bypass the transaction facility
  even inside a transaction, and can leave partial changes after a tear.
- Transactional updates are all-or-nothing. Tear or abort rolls them back,
  and references to objects created in an aborted transaction become null.
  Separate updates outside a transaction have no group atomicity.
- Transient arrays never participate in transactions, receive atomicity
  guarantees, or reach flash.
- OwnerPIN retry, validated, and blocking state never participates in
  transactions. The decrement must be durable before any comparison result
  becomes observable.
- Keep VM object, reference, identity, and filesystem-index metadata
  consistent across tears. Group records when metadata integrity requires
  it and explain why in code. Avoid copies, journals, or snapshots used
  solely to make independent applet updates atomic.
- For every persistence change measure `CHOUPI:FS_APDU` `sync_bytes` and
  `journal_bytes` in a profiling build and record them in `progress.md`.
  Collect acceptance evidence on a normal build.

## Security validation

Read [SEC_SPEC.md](SEC_SPEC.md) before security work and follow its invariant
rules. Requirements document `INV-NN` maps to `SEC_INV_0NN`. Use the
[requirements](docs/security/Java_Card_VM_Security_Requirements_v3.md),
[validation plan](docs/security/pico-jcvm_Security_Validation_Plan.md), and
`security/requirements.yaml` for status and evidence.

- Run `tools/security-requirements generate` after requirements document
  changes, and `check` and `dashboard` after every YAML edit. Run `check`
  before committing. Generate `security/DASHBOARD.md` through the tool.
- Assign a requirement ID and add a failing regression before a fix. Verify
  it passes afterward. Preserve existing security tests. Record a rerunnable
  test, commit or archived log for every pass or partial status. Keep
  implementation, attack and judgment separate. The independent reviewer
  or user sets fix status.
- The user sets `applicability_reviewed: true`. Agent drafts use `false`.
  Applicability decisions cannot override SPEC (for example GP-01 against
  INV-12). Scope is JCVM and GlobalPlatform. BOOTSEL, SWD, secure boot, and
  OTP lockdown after upload are residual risks and outside the current scope.

## Validation suites

Use [tests/README.md](tests/README.md) for immutable fixtures, campaign
selection, and evidence. Run `./tools/fixture-path --verify` before acceptance.
Use the pinned JC305 baseline and JC32 preview pairs from SPEC INV-26 and
the separate API suite's own client.

- Acceptance and campaigns (MEM-01 T8, RESOURCE-01/02, PERSIST, AC and
  options 1/2) use normal `max_crypto` on an identified physical token.
  Package an empty-card UF2 with `tools/package-empty-card-uf2`, flash it
  with `tools/flash`, then install the unchanged CAP. PERSIST power-loss
  checks create their own fresh state. Development `cycle choupi` preserves
  installed storage.
- Normal builds have object deletion ON and all debug/trace switches OFF.
  Any enabled debug switch or `PICO_JCVM_ENABLE_OBJECT_DELETION=0` is
  diagnostic. `tools/build` records the mode. See SPEC INV-24/27.

### Development code and release review

Classify development switches as telemetry, profiling or test hooks. Reserve
`PC_VERSION` for platform selection. Verify normal builds omit diagnostic
collection and output while preserving runtime checks and acceptance evidence.
Check effective flags and the exact release UF2. See the
[diagnostics contract](docs/diagnostics-migration-plan.md).

### Long simulator/emulator runs

State the exact scenario, pass/fail criteria, stop condition and expected
benefit. Prefer a focused test, synthesized state, reduced campaign or replay
if it reaches the same path. Run long only when needed to reproduce the state
faithfully or obtain the required end-to-end run. Bound the run, capture
decision telemetry, stop once the outcome is known, and log the reason,
alternatives, expected benefit and result in `progress.md`.

## Change discipline and continuity

Follow [session continuity](.agent/SESSION_CONTINUITY.md) on substantial work.
Preserve existing worktree changes. Validate each coherent step, append its
[progress record](.agent/SESSION_CONTINUITY.md#progress-record) and create one
new scoped commit. Put the unique `YYYYMMDD-HHMM-short-slug` Step-Id in both
places and add the `Agent-Model` commit trailer. Never amend, backfill a hash,
or commit a status-only restatement. Destructive Git commands and pushes
require explicit authorization. If a Git write hits read-only
`.git/index.lock`, retry only the required operation through elevated execution.

Keep the [handoff](.agent/HANDOFF.md) current and record reusable recovery
findings in [QKB.md](.agent/QKB.md), marking confirmed fixes as viable solutions.
For external work, use [EXT_REQUESTS.md](.agent/EXT_REQUESTS.md) with a unique
descriptive ID, timestamp, artifact paths, steps and expected return. Prune
fulfilled or obsolete requests when maintaining the queue.
