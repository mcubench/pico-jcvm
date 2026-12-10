# USB startup and diagnostic builds for agents

The normal ARM build starts without a serial terminal. The wrapper sets
`CHOUPI_SERIAL_WAIT_MS=0` on each invocation by default, including builds
that reuse a diagnostic CMake cache. Use both development switches below
if the early startup trace needs to be captured. Test hooks allow the wait,
and telemetry enables the startup trace.

```sh
./tools/build arm --profile max_crypto
CHOUPI_ENABLE_TEST_HOOKS=ON CHOUPI_ENABLE_TELEMETRY=ON \
  CHOUPI_SERIAL_WAIT_MS=30000 ./tools/build arm --profile max_crypto
```

The wait ends when CDC DTR is asserted or the deadline is reached. USB is
serviced on the same context during the wait. Values are limited to
0–120000 ms. The build image is `build/arm/pico2_choupi.uf2`. Its provenance
records the wait, mode, flags and image SHA-256.

## Agent hardware workflow after implementation

All commands below that touch USB/PCSC require **host-access execution**:
`PICO_JCVM_HOST_USB_ACCESS=1` on that command **and**
`sandbox_permissions: "require_escalated"` on the execution tool call.
The environment marker alone is insufficient. Follow [AGENTS.md](../AGENTS.md),
refresh board identity, and stop hardware work if host access is unavailable.

With `board_serial` set to the freshly identified device, a diagnostic cycle
preserves the wait option through its internal builds and captures a finite
serial log:

```sh
PICO_JCVM_HOST_USB_ACCESS=1 CHOUPI_ENABLE_TEST_HOOKS=ON CHOUPI_ENABLE_TELEMETRY=ON \
  CHOUPI_SERIAL_WAIT_MS=30000 \
  ./tools/cycle choupi --profile max_crypto --serial "$board_serial"
```

An additional bounded capture, if needed:

```sh
PICO_JCVM_HOST_USB_ACCESS=1 ./tools/monitor --serial "$board_serial" --seconds 8
```

The existing cycle builds the ARM image before flashing and then opens
the serial monitor. Require `TEST:PASS`, the expected `TEST:SUMMARY`, and no
`TEST:FAIL`, `FAULT`, timeout, or nonzero status. Opening a monitor that asserts
DTR ends the diagnostic wait; this is intentional for early-log capture.

## Acceptance and return to normal development

1. Verify diagnostic startup both with DTR and without it: the wait must end
   on connection or its configured deadline. Capture startup phase timestamps.
2. Rebuild **the ARM image with value zero** using the normal commands
   above, then flash the identified ARM normal image through the authorized
   host path and inspect its finite serial log.
3. Separately unplug/reconnect on Windows with **no terminal, serial monitor,
   or auto-reconnecting COM-port client**. Measure at least three cold
   reconnects from insertion to PC/SC reader listing and a successful read-only
   APDU. Record the UF2 hash, timing method, reader name, and whether driver
   installation was already complete. Keep first-install timing separate.
4. Compare against the original image under the same conditions. Distinguish
   USB enumeration, driver startup, PC/SC listing, and application readiness.
   Use a Windows USB trace if a substantial delay remains. Opening a serial
   monitor during this measurement can hide the original bug.
5. Record results and remaining limitations in a `progress.md` record with a
   Step-Id; update HANDOFF only when next steps or blockers change.

Status: diagnostic DTR and no-DTR gates had scoped ARM passes in November.
Normal Windows cold reconnect passed in `20261129-1020-windows-reconnect-return`
and again for a newer image in `20261205-1025-windows-reconnect-pass`. Take
intermittent enumeration problems to HOST-01 and Windows campaign coverage
to AC-01.

### Windows no-console reconnect measurement

Use `tools/measure-windows-reconnect.ps1` on the Windows host. It listens for a
Windows PnP arrival event, measures until the configured Pico reader appears
in `SCardListReaders`, then connects and sends the read-only ISD SELECT APDU
`00 A4 04 00 08 A0 00 00 01 51 00 00 00 00`. It writes one CSV row per run with
the image hash, reader, PnP-to-reader time, reader-to-APDU time, response, OS,
and driver-install state. Timing begins at the Windows PnP arrival event, not
at the physical connector, so it excludes the operator's replug reaction time.
Do not connect any other USB device during a timed run; the WMI arrival event
is system-wide.

Close serial terminals, monitors, and COM-port auto-connect tools first. Use
an already-installed CCID driver and run three unplug/replug cycles. Set
`-ReaderPrefix` to the exact reader identity of the token under test (its
16-hex chip ID in place of `<CHIPID>`). The script's default
`Pico2 JCVM CCID` is a historical reader name.

```powershell
Set-ExecutionPolicy -Scope Process Bypass
$image = 'C:\path\to\pico-jcvm-max_crypto-arm-pico2-empty-card-current.uf2'
$hash = (Get-FileHash -Algorithm SHA256 $image).Hash
.\tools\measure-windows-reconnect.ps1 `
  -BuildLabel normal `
  -ImageSha256 $hash `
  -DriverPreinstalled yes `
  -ReaderPrefix 'Pico 2 CHOUPI CCID [JCVM CCID] (<CHIPID>)' `
  -Runs 3 `
  -OutputPath '.\artifacts\windows-reconnect-normal.csv'
```

Repeat with `-BuildLabel original`, the original image path/hash, and a separate
CSV before comparing timings. Keep first-driver-install results separate from
the preinstalled-driver runs. The script uses Windows PowerShell 5.1 APIs and
must be run on the Windows host; this Linux VM cannot execute or independently
validate that Windows measurement.

This implementation removes the 30-second wait and 500 ms sleep from normal
startup. This document does not establish a particular build, physical
hardware result, or measured Windows startup time; check `progress.md` and
`.agent/HANDOFF.md` for current evidence.
