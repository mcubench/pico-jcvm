---
name: pico2-token-access
description: Diagnose Pico 2 USB, BOOTSEL, libusb, and PC/SC access failures, and choose which of several attached physical tokens to use (identify by chip ID, stay on one working token, switch only when it is unavailable). Use when a physical token is missing, cannot be flashed, is absent from PC/SC, or when starting hardware work with more than one token attached; exclude VPCD-only testing.
---

# Pico 2 physical-token access

Use this when a Pico 2 repeatedly disappears between the VM, `picotool`, and
PC/SC. Diagnose each layer independently; visibility in one does not prove
access in another.

## Choose the execution context first

Follow the [host-access rules](../../AGENTS.md#hardware-and-shared-pcsc).
USB/PCSC commands require host access on their first attempt. The wrappers
also check the explicit access marker and `NoNewPrivs: 0`.

## Identify the failure layer

Run diagnostics through host access. `./tools/doctor` is safe in the default
context, but direct hardware checks must use host access:

```sh
./tools/doctor
# In the host-access execution context:
lsusb -d 2e8a:0009
lsusb -d 2e8a:000f
```

- `2e8a:0009` is the running CHOUPI CCID device; `2e8a:000f` is commonly the
  RP2350 BOOTSEL device. Confirm the actual mode with `./tools/env picotool
  info -a` when USB access works.
- A VirtualBox “attached” indicator is not proof that the guest owns the USB
  device. If guest `lsusb` cannot see it, detach and reattach it from the VM's
  USB device menu, then check guest `lsusb` again. Do not start flash retries
  while the guest cannot enumerate the Pico.
- Follow the live-run check and sudo exception in [AGENTS.md](../../AGENTS.md).
  When USB sees a token and PC/SC does not, allow for hotplug before using the
  approved helper. Replugging changes the USB device node, so an ACL on an
  older node may no longer help.
- A list containing only `Virtual PCD` readers does not establish physical
  access. Use the bounded reader check and exact name in AGENTS.md.
- `libusb -99` or picotool initialization errors mean direct USB access is
  unavailable in the current host/VM context, even if another layer reported
  the device. Restore guest USB passthrough and recheck before flashing.

## Flash and recover

- Use `./tools/flash <image.uf2>` or the repository cycle wrapper. They can
  request BOOTSEL through the firmware reset interface or CDC fallback when
  USB is accessible. Require a warning-free ARM build before flashing.
- For manual recovery, hold BOOTSEL while connecting the board, then confirm
  `boot type: bootsel` with picotool before loading firmware.
- Do not infer BOOTSEL from PC/SC state: BOOTSEL is a bootloader mode, while a
  PC/SC reader is exposed by running firmware.
- Stop after a bounded failed visibility or reset attempt. Record guest
  `lsusb`, `picotool info`, a bounded Java PC/SC probe, and the wrapper log;
  fix that layer before repeating. Never retry the same command in the
  restricted context.

## Choosing and keeping a token

1. Enumerate runtime chip IDs through host access and select the working
   token by identity. Record it in [HANDOFF](../../.agent/HANDOFF.md).
   Use `--chipid ID` with the cycle wrapper (or its documented serial or
   USB-path options). Keep the [roster](../../.agent/QKB.md#physical-token-roster)
   for reference and check current attachment before each hardware session.
2. Keep using that token while it is available. If it becomes unusable,
   record the old and new IDs and the reason in `progress.md`.
3. State the reason before using two tokens for a comparison or independent
   long runs. Keep image identity, serial logs, results and storage state
   attributable to one chip ID. Use a fresh empty card for acceptance.

## Evidence

Record separately whether the VM enumerated the Pico, picotool confirmed the
expected mode, PC/SC found the physical reader, firmware was flashed, and a
bounded hardware response was observed. Never report a build, reader listing,
or attempted flash as proof that an on-device test passed.
