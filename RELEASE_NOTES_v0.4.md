# Pico 2 JCVM v0.4

v0.4 hardens the v0.3 feature set on the Raspberry Pi Pico 2 (ARM Cortex-M33). It keeps the Java Card 3.0.5 baseline and the declared Java Card 3.2 post-quantum preview, and adds no new algorithm families. The focus is applet isolation, stricter CAP admission, fail-closed error recovery and more of the Java Card API running as native C++.

## What changed

- **Applet isolation and reference lifetime.** Foreign references held in persistent `Object[]` fields survive a card restart as owner-qualified aliases, together with the target's live state (for example an `OwnerPIN` validated flag held by another applet's array). Cold garbage collection keeps such a target when a foreign array is its only durable root. Shareable interface (SIO) calls run as the right applet instance, including from a library frame, and SIO returns are invalidated when a transaction aborts.
- **Direct `externalAccess` crypto from a foreign applet.** Digest, `InitializedMessageDigest`, `Checksum`, `Cipher`, `Signature` and `KeyAgreement` objects created with `externalAccess=true` can be used from another applet through an authorized Shareable interface. Objects created with `false` are denied to a foreign caller (`SecurityException`).
- **Stricter CAP admission.** Malformed or inconsistent CAPs are refused at LOAD or INSTALL instead of being admitted. New checks include:
  - package, instance and executable-module AIDs are checked against the ISD, every ROM package and the existing packages and instances in the directions listed under Known limits (`4f197594`, C12R2-01, C12R2-02);
  - static array initializer types are checked against the Descriptor, using the Descriptor's own type-offset base (C12-02, C12R2-03);
  - Descriptor class references must map one-to-one to Class records (C12-05);
  - Export must cover every visible static field, and an external-kind field cannot hide an omission (C12-06, C12R2-04);
  - import cycles, oversized CAPs, mislabelled exception catch types, method bodies that fall through and extended-header return types are refused;
  - an INSTALL whose registered applet belongs to another package, or whose `install` method does not take exactly three words, is refused (C12-03, C12R2-05);
  - a LOAD that fails after its CAP record is stored removes that record when the removal itself succeeds (C12-04; see Known limits).
- **Interpreter recovery.** A faulting method or a token-entry exception leaves the card manager usable and answers `6F00` (C12-07, C12-08). The 64-frame boundary, nested caller state and nested exception dispatch across three packages were checked on hardware.
- **Recoverable out-of-memory and flash failures.** Scratch, array, snapshot and native workspace allocation failures now roll back and report `SystemException.NO_RESOURCE` instead of panicking. A failed legacy array migration and a persistent graph store that fails part-way are rolled back.
- **Cryptographic self-checks.** Boot known-answer tests run for each algorithm family, and a family whose test fails is disabled. RSA-CRT results are verified and fail closed on a fault, with blinded fault-check exponents. A pinned Wycheproof P-256 subset is part of the tests and BER-encoded ECDSA signatures are rejected.
- **PIN and secure channel durability.** `OwnerPIN` validated state is kept per object, an attempt stays charged when its restore commit fails, and validation is cleared when a retry-count write fails. Uncommitted SCP03 key replacements are discarded after a failure, and `PUT KEY` reports an undetermined state if its restore fails.
- **More of the Java Card API is native.** Large parts of the framework API moved from interpreted ROM bytecode to native C++ dispatch: `JCSystem`, `Util`, `AID`, APDU accessors, `BasicService`, `Applet`, OneShot crypto objects, `OwnerPIN`, `SensitiveArrays`, `ArrayLogic`, `RMIService` and the exception constructors. Atomic `Util.arrayFill` and `Util.setShort` are native.
- **Nested Shareable callbacks (F-01).** A callback into a package that is already on the call stack now completes, and the suspended caller's operand stack is left unchanged. Before this fix the nested return was pushed onto the suspended caller's frame; v0.4-rc1 wrongly described that as failing closed. Returns follow the interpreter's entry depth for short, int, reference and exceptional returns.
- **RMI result checks.** The RMI dispatcher marshals only a result of the kind the remote signature declares, and only a reference owned by the applet or the JCRE. A mismatched result (possible for a CAP loaded without its Descriptor) is refused with the RMI error `99 0005` instead of being returned as a success.
- **Library-frame reference identity (C12-09).** An array passed back into its owner applet through a Shareable call now compares equal to the same array read from a field inside library code. Before, `==` returned false in that case.
- **INSTALL-time deletion request (H1).** An INSTALL that calls `JCSystem.requestObjectDeletion()` no longer leaves a dangling pointer to its temporary context.
- **Physical test safety.** The physical test wrappers refuse to run when the image on the token is not the local build, and do not report cleanup success unless the GlobalPlatform listing confirms it.

## Known limits

- **Nested Shareable callback fix (F-01).** <!-- CANDIDATE: fill after phase B --> Evidence: VPCD red/green regressions for short, int, reference and exceptional nested returns and for the RMI dispatcher; physical passes on one token (`22A9DEAAA3D09795`) on development images before the candidate. No hardware red control, and no independent review of the new same-package callback behaviour. Nested exits through allocation failure or the execution timeout are untested.
- **INSTALL-time object deletion.** A `JCSystem.requestObjectDeletion()` made inside `install()` is dropped with the INSTALL context rather than serviced before the next `process()` (2026-12-17 review). Objects that `install()` leaves unreachable are reclaimed by a later deletion request.
- **AID namespace checks are directional.** LOAD and INSTALL refuse collisions with the ISD, ROM packages and existing packages and instances, but some reverse-direction cases are not checked: a package named like another package's executable module, a module equal to an existing dynamic package or to its own package, and an instance equal to another package's module.
- **Failed LOAD clean-up is not failure-atomic.** If the CAP store write itself fails, or the removal of a stored record fails, the record can remain (C12R2-D2/D3). A power cut between the store and the removal is untested.
- **Object arguments to `externalAccess` natives.** A non-null object argument that the caller does not own is refused (`SecurityException`) until owner-aware marshalling exists. A direct foreign reference saved across a reset needs its owner context restored by the next call.
- **Bytecode verification.** Uploaded CAPs get structural, linkage and receiver checks, not full on-card bytecode verification (`ONCARD-BCV`). Do not load untrusted code.
- **CAPs without a Descriptor.** The checks that compare CAP components with the Descriptor (static initializers, class references, Export coverage) run only when the CAP carries a Descriptor. GlobalPlatformPro drops the Descriptor by default; use the loader that keeps it (`tools/load-cap-with-descriptor`) for checked loads.
- **Independent review.** `SEC_INV_001/002` and `SEC_INV_005` fixes have implementation evidence; no independent security judgment has been made. The CAPIN-12 fixes were reviewed by an external model-based review (no hardware, no adversarial execution), not by an independent security reviewer. The F-01, H1, RMI result-check and C12-09 fixes have implementation evidence only and await independent review.
- **Scope.** BOOTSEL, SWD, secure boot and OTP lockdown after upload are residual risks outside the project's current scope.

## Compatibility and validation

<!-- CANDIDATE PLACEHOLDERS: every value marked TBD is filled from the phase-B
     evidence for the new candidate. Do not reuse 36aa6d5a values. -->

- **Candidate.** Source `TBD-CANDIDATE-COMMIT`, profile `max_crypto`, normal mode. Empty-card UF2 SHA-256 `TBD-UF2-SHA256`; Windows bundle ZIP SHA-256 `TBD-BUNDLE-SHA256`. No-debug-traces check: `TBD`. Every external mode installs the `applet-jc32.cap` package (`PICO_JCVM_RUN_CAP=jc305` selects the jc305 one).
- **Host and hardware security tests.** Offline `--tier all`: `TBD`. Physical `--tier physical` on chip `TBD`: `TBD`. 64/65-frame batch: `TBD`. Support-manifest parity (jc305 rows and jc32 PQC rows): `TBD`. Physical identity check (matching image accepted, mismatched image refused): `TBD`.
- **Windows PC/SC.** `TBD` (bundle prepared for the maintainer; not run by the release agent).
- **Power removal.** Not run on this candidate. Firmware changed after the earlier candidates, so the maintainer must decide whether to run it (`TBD`).
- **Earlier candidates (not evidence for v0.4).** `36aa6d5a` (v0.4-rc1, UF2 `611a5e2a…6d88`) passed the Linux campaign on `07E74C5D7A038DEC` (`20261215-5400-campaign-36aa6d5a`) and 1,933 Windows mixed-performance cases on `4CDA5BC1B136E46A` (`20261216-1246-windows-resume`); `6efec0c0` passed three power-removal cycles. The F-01, H1, RMI and C12-09 firmware changes came after them, so their results do not transfer.

**Educational use only.** The empty-card image starts with the well-known SCP03 test key `40 41 … 4F`. The firmware ships with these default keys by design and you can change the GP keys yourself; replace them before any use that matters, and never use this firmware for security-critical purposes.

[Full changelog](https://github.com/mcubench/pico-jcvm/compare/v0.3...v0.4)
