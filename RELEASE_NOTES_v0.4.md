# Pico 2 JCVM v0.4 (DRAFT, not released)

**Draft status.** Release candidate `6efec0c0` (designated by the user on 2026-12-14) has the physical security tier, review vectors, frame batch and diagnostics check on one token, and six clean-flash Linux support passes on one token. Still to run before publication: the Windows run and real power removal on this candidate, both by the user. The user counts the finished Kimi session review as the independent review. CAPIN-12 has no independent review yet. Every line marked `TBD` must be filled from the exact candidate before publication. See [TODO_v04.md](TODO_v04.md).

v0.4 hardens the v0.3 feature set on the Raspberry Pi Pico 2 (ARM Cortex-M33). It keeps the Java Card 3.0.5 baseline and the declared Java Card 3.2 post-quantum preview, and adds no new algorithm families.

## Candidate identity

- Working candidate (named by the assistant, not signed off): source `6efec0c0`, clean checkout · firmware UF2 SHA-256 `e73339ed85c03d241692c08b2d82f72d02436ef49b45fff00ec4e7a308d0b976`, empty-card UF2 `3b696858aea60e98ea1cdc38339a72706fa67163c124ddfdf04d7296cf3e8f67` · profile: `max_crypto` · mode: normal · chip `07E74C5D7A038DEC`, reader `Pico 2 CHOUPI CCID [JCVM CCID] (07E74C5D7A038DEC) 01 00`. A later firmware change makes this candidate void. Staging build, not designated: `87f9b672`, UF2 `55460fc8…6065`, in `build/external-tests/`.

## What changed

- **Applet isolation and reference lifetime.** Foreign references held in persistent `Object[]` fields now survive a card restart as owner-qualified aliases, together with the target's live state (for example an `OwnerPIN` validated flag held by another applet's array). Cold garbage collection keeps such a target when a foreign array is its only durable root.
- **Direct `externalAccess` crypto from a foreign applet.** Digest, `InitializedMessageDigest`, `Checksum`, `Cipher`, `Signature` and `KeyAgreement` objects created with `externalAccess=true` can be used from another applet through an authorized Shareable interface. Objects created with `false` are denied to a foreign caller (`SecurityException`).
- **Fail-closed CAP admission and interpreter recovery.** Malformed or inconsistent CAPs are refused at LOAD or INSTALL, and a faulting method leaves the card manager usable. The 64-frame boundary, nested caller state and nested exception dispatch across three packages were checked on hardware.
- **Physical test safety.** The physical test wrappers refuse to run when the image on the token is not the local build, and do not report cleanup success unless the GlobalPlatform listing confirms it.

## Known limits

- **Re-entrant Shareable callbacks.** `JCSystem.getAppletShareableInterfaceObject` returns `null` when the server applet's package already has frames on the call stack (for example a client calling a service that calls back into the same package). It fails closed; it is not supported in v0.4 (`SIO-REENTRANT-CALLBACK`).
- **Object arguments to `externalAccess` natives.** A non-null object argument that the caller does not own is refused (`SecurityException`) until owner-aware marshalling exists. A direct foreign reference that is saved across a reset needs its owner context restored by the next call.
- **Bytecode verification.** Uploaded CAPs get structural, linkage and receiver checks, not full on-card bytecode verification (`ONCARD-BCV`). Do not load untrusted code.
- **Independent review.** `SEC_INV_001/002` and `SEC_INV_005` fixes have implementation evidence; no independent security judgment has been made. This is an open limit of v0.4.
- **Scope.** BOOTSEL, SWD, secure boot and OTP lockdown after upload are residual risks outside the project's current scope.

## Compatibility and validation

- **Platforms.** Linux PC/SC: six clean-flash passes on the working candidate `6efec0c0` (chip `07E74C5D7A038DEC`), each a jc305 support comparison against the pinned reference and the build's manifest plus a jc32 PQC check, all passed (`20261214-4200-candidate-support-passes`, `20261214-4500-candidate-b2b-passes`). Windows PC/SC on the candidate image `3b696858…8f67` (chip `4CDA5BC1B136E46A`, Windows 11 build 26300): the pinned jc305 symmetric workload with focused DELETE passed (about 17 minutes, uninstall 3.956 s, registry ISD-only, DF7E boot count 1); the jc32 PQC support run and the full jc305 support comparison are `TBD` (Windows and power-removal steps are in the staging bundle's `RUNBOOK-windows-and-power-removal.md`). Repeatability after real power removal: on Windows, with the JCAlgTest applet installed, three consecutive USB unplug/replug cycles all passed (`boot_count` 1, uptime shorter than the time since the unplug, chip reset cause `0x00010000` as at baseline, no new internal error SW, package and applet still listed, applet SELECT `9000`; unplugged 7.9 to 43.1 s; script `power-removal.ps1`, run `20261214_215454`). An earlier attempt on the same image had one failed cut (the board did not return after a second cut; not reproduced, cause not established). The maintainer accepted the power-removal evidence for this candidate. Three cold replugs on an ISD-only card also reached ISD SELECT `9000` in 309 to 366 ms. Support and manifest parity: Linux, 8,626 rows matched and 259 of 259 declared capabilities present with the PQC sections checked on the jc32 CAP; Windows `TBD`.
- **Diagnostics.** The exact release image must pass the no-debug-traces check: `NO_DEBUG_TRACES:PASS` for the working candidate `6efec0c0` (empty-card UF2 `3b696858…8f67`, firmware `e73339ed…b976`); the exact image must be rechecked if the candidate changes. The earlier `87f9b672` staging build also passed.

**Educational use only.** The empty-card image starts with the well-known SCP03 test key `40 41 … 4F`. The firmware ships with these default keys by design and you can change the GP keys yourself; replace them before any use that matters, and never use this firmware for security-critical purposes.
