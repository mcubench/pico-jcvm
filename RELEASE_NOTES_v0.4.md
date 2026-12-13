# Pico 2 JCVM v0.4 (DRAFT, not released)

**Draft status.** No release candidate has been designated and `AC-01/02` have not run. Every line marked `TBD` must be filled from the exact candidate before publication. See [TODO_v04.md](TODO_v04.md).

v0.4 hardens the v0.3 feature set on the Raspberry Pi Pico 2 (ARM Cortex-M33). It keeps the Java Card 3.0.5 baseline and the declared Java Card 3.2 post-quantum preview, and adds no new algorithm families.

## Candidate identity

- Source: `TBD` · UF2 SHA-256: `TBD` · profile: `max_crypto` · mode: normal · chip and reader: `TBD`.

## What changed

- **Applet isolation and reference lifetime.** Foreign references held in persistent `Object[]` fields now survive a card restart as owner-qualified aliases, together with the target's live state (for example an `OwnerPIN` validated flag held by another applet's array). Cold garbage collection keeps such a target when a foreign array is its only durable root.
- **Direct `externalAccess` crypto from a foreign applet.** Digest, `InitializedMessageDigest`, `Checksum`, `Cipher`, `Signature` and `KeyAgreement` objects created with `externalAccess=true` can be used from another applet through an authorized Shareable interface. Objects created with `false` are denied to a foreign caller (`SecurityException`).
- **Fail-closed CAP admission and interpreter recovery.** Malformed or inconsistent CAPs are refused at LOAD or INSTALL, and a faulting method leaves the card manager usable. The 64-frame boundary, nested caller state and nested exception dispatch across three packages were checked on hardware.
- **Physical test safety.** The physical test wrappers refuse to run when the image on the token is not the local build, and do not report cleanup success unless the GlobalPlatform listing confirms it.

## Known limits

- **Re-entrant Shareable callbacks.** `JCSystem.getAppletShareableInterfaceObject` returns `null` when the server applet's package already has frames on the call stack (for example a client calling a service that calls back into the same package). It fails closed; it is not supported in v0.4 (`SIO-REENTRANT-CALLBACK`).
- **Object arguments to `externalAccess` natives.** A non-null object argument that the caller does not own is refused (`SecurityException`) until owner-aware marshalling exists. A direct foreign reference that is saved across a reset needs its owner context restored by the next call.
- **Applet instances of one package.** Sibling applet instances installed from the same package share a context. A method called through a sibling's Shareable object runs with the *caller's* instance active, so `JCSystem.getAID()` and new allocations in that method use the caller's AID and heap rather than the sibling's (`CTX-SIBLING-CALLEE-INSTANCE`). The two cases where a sibling lookup or a Shareable cast left the sibling active are fixed. Keep per-instance state out of methods reached this way.
- **Bytecode verification.** Uploaded CAPs get structural, linkage and receiver checks, not full on-card bytecode verification (`ONCARD-BCV`). Do not load untrusted code.
- **Independent review.** `SEC_INV_001/002` and `SEC_INV_005` fixes have implementation evidence; independent security judgment is `TBD`.
- **Scope.** BOOTSEL, SWD, secure boot and OTP lockdown after upload are residual risks outside the project's current scope.

## Compatibility and validation

- **Platforms.** Linux and Windows PC/SC runs: `TBD`. Repeatability after real power removal: `TBD`. Support and manifest parity: `TBD`.
- **Diagnostics.** The exact release image must pass the no-debug-traces check: `TBD`.

**Educational use only.** The empty-card image starts with the well-known SCP03 test key `40 41 … 4F`. Replace the factory keys before any use that matters, and never use this firmware for security-critical purposes (`SP-GP-PROVISION`: `TBD`).
