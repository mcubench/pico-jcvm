<!--
INTERNAL, hidden on GitHub. Delete before publishing.
Candidate: 36aa6d5a (designated by the user 2026-12-15; real power removal waived by the user for this candidate).
Windows bundle: build/external-tests/pico-jcvm-max_crypto-arm-pico2-36aa6d5a_20261215.zip
  ZIP SHA-256 fb4379c3a103ae48681daa39b40df56db6bdbd98a45e3aecaecfc9b7f302803f
  empty-card UF2 SHA-256 611a5e2a8c52ad26a615e233d64b05a5d5a04511b7ba14fb24138fbaf76c6d88 (no-debug-traces check passed)
Evidence for 6efec0c0 and 65a036d2 is superseded; the earlier draft text is in git history.
Open items: see TODO_v04.md.
-->

# Pico 2 JCVM v0.4

v0.4 hardens the v0.3 feature set on the Raspberry Pi Pico 2 (ARM Cortex-M33). It keeps the Java Card 3.0.5 baseline and the declared Java Card 3.2 post-quantum preview, and adds no new algorithm families. The focus is applet isolation, stricter CAP admission, fail-closed error recovery and more of the Java Card API running as native C++.

## What changed

- **Applet isolation and reference lifetime.** Foreign references held in persistent `Object[]` fields survive a card restart as owner-qualified aliases, together with the target's live state (for example an `OwnerPIN` validated flag held by another applet's array). Cold garbage collection keeps such a target when a foreign array is its only durable root. Shareable interface (SIO) calls run as the right applet instance, including from a library frame, and SIO returns are invalidated when a transaction aborts.
- **Direct `externalAccess` crypto from a foreign applet.** Digest, `InitializedMessageDigest`, `Checksum`, `Cipher`, `Signature` and `KeyAgreement` objects created with `externalAccess=true` can be used from another applet through an authorized Shareable interface. Objects created with `false` are denied to a foreign caller (`SecurityException`).
- **Stricter CAP admission.** Malformed or inconsistent CAPs are refused at LOAD or INSTALL instead of being admitted. New checks include:
  - AIDs of packages, instances and executable modules must not collide with each other, the ISD or any ROM package (`4f197594`, C12R2-01, C12R2-02);
  - static array initializer types are checked against the Descriptor, using the Descriptor's own type-offset base (C12-02, C12R2-03);
  - Descriptor class references must map one-to-one to Class records (C12-05);
  - Export must cover every visible static field, and an external-kind field cannot hide an omission (C12-06, C12R2-04);
  - import cycles, oversized CAPs, mislabelled exception catch types, method bodies that fall through and extended-header return types are refused;
  - an INSTALL whose registered applet belongs to another package, or whose `install` method does not take exactly three words, is refused (C12-03, C12R2-05);
  - a LOAD that fails after its CAP record is stored removes that record (C12-04).
- **Interpreter recovery.** A faulting method or a token-entry exception leaves the card manager usable and answers `6F00` (C12-07, C12-08). The 64-frame boundary, nested caller state and nested exception dispatch across three packages were checked on hardware.
- **Recoverable out-of-memory and flash failures.** Scratch, array, snapshot and native workspace allocation failures now roll back and report `SystemException.NO_RESOURCE` instead of panicking. A failed legacy array migration and a persistent graph store that fails part-way are rolled back.
- **Cryptographic self-checks.** Boot known-answer tests run for each algorithm family, and a family whose test fails is disabled. RSA-CRT results are verified and fail closed on a fault, with blinded fault-check exponents. A pinned Wycheproof P-256 subset is part of the tests and BER-encoded ECDSA signatures are rejected.
- **PIN and secure channel durability.** `OwnerPIN` validated state is kept per object, an attempt stays charged when its restore commit fails, and validation is cleared when a retry-count write fails. Uncommitted SCP03 key replacements are discarded after a failure, and `PUT KEY` reports an undetermined state if its restore fails.
- **More of the Java Card API is native.** Large parts of the framework API moved from interpreted ROM bytecode to native C++ dispatch: `JCSystem`, `Util`, `AID`, APDU accessors, `BasicService`, `Applet`, OneShot crypto objects, `OwnerPIN`, `SensitiveArrays`, `ArrayLogic`, `RMIService` and the exception constructors. Atomic `Util.arrayFill` and `Util.setShort` are native.
- **Physical test safety.** The physical test wrappers refuse to run when the image on the token is not the local build, and do not report cleanup success unless the GlobalPlatform listing confirms it.

## Known limits

- **Re-entrant Shareable callbacks.** `JCSystem.getAppletShareableInterfaceObject` returns `null` when the server applet's package already has frames on the call stack (for example a client calling a service that calls back into the same package). It fails closed and is not supported in v0.4 (`SIO-REENTRANT-CALLBACK`).
- **Object arguments to `externalAccess` natives.** A non-null object argument that the caller does not own is refused (`SecurityException`) until owner-aware marshalling exists. A direct foreign reference saved across a reset needs its owner context restored by the next call.
- **Bytecode verification.** Uploaded CAPs get structural, linkage and receiver checks, not full on-card bytecode verification (`ONCARD-BCV`). Do not load untrusted code.
- **CAPs without a Descriptor.** The checks that compare CAP components with the Descriptor (static initializers, class references, Export coverage) run only when the CAP carries a Descriptor. GlobalPlatformPro drops the Descriptor by default; use the loader that keeps it (`tools/load-cap-with-descriptor`) for checked loads.
- **Independent review.** `SEC_INV_001/002` and `SEC_INV_005` fixes have implementation evidence; no independent security judgment has been made. The CAPIN-12 fixes were reviewed by an external model-based review (no hardware, no adversarial execution), not by an independent security reviewer.
- **Scope.** BOOTSEL, SWD, secure boot and OTP lockdown after upload are residual risks outside the project's current scope.

## Compatibility and validation

- **Candidate.** Source `36aa6d5a`, profile `max_crypto`, normal mode. Windows bundle ZIP SHA-256 `fb4379c3a103ae48681daa39b40df56db6bdbd98a45e3aecaecfc9b7f302803f`; empty-card UF2 SHA-256 `611a5e2a8c52ad26a615e233d64b05a5d5a04511b7ba14fb24138fbaf76c6d88`. The exact image passed the no-debug-traces check. Every external mode installs the `applet-jc32.cap` package (`PICO_JCVM_RUN_CAP=jc305` selects the jc305 one).
- **Host and hardware security tests.** At source `fa5d1c44` (firmware sources identical to the candidate): VPCD security tier `pass=53 fail=0 skip=0`; each CAPIN-12 fix has a regression that fails without it and passes with it on the emulator and, for the five second-round fixes, on a Pico 2 (chip `22A9DEAAA3D09795`); unit suites for CAP parsing, constant-pool validation and stack guards pass. Hardware evidence is from one token.
- **Linux PC/SC.** On `36aa6d5a` (token `07E74C5D7A038DEC`, clean-checkout empty-card image, `20261215-5400-campaign-36aa6d5a`): 25 physical security runners, the 64/65-frame batch and three clean-flash support passes all passed. Each pass compared the pinned jc305 support run with the build's manifest (8,626 rows matched, declared support 259/259, PQC and ML-KEM sections skipped) and checked PQC on the jc32 CAP (19/19 rows). One token only. On the earlier candidate `6efec0c0`, six clean-flash passes each compared the pinned jc305 support run with the build's manifest and checked PQC on the jc32 CAP; 8,626 rows matched and 259 of 259 declared capabilities were present. Firmware changed afterwards, so this is not evidence for v0.4.
- **Windows PC/SC.** On `36aa6d5a` (chip `4CDA5BC1B136E46A`, empty-card UF2 `611a5e2a…6d88`, every mode on `applet-jc32.cap`; checker `fail=0` on each returned ZIP; `boot_count` 1, chip reset cause unchanged and `sw_error` 14 before and after each run): `pqc` support run passed with 19 of 19 PQC rows `yes` (14 min); `pqcperf` passed (33 measurements, 1 min 34 s, no error rows); `jcmathlib` passed; `symmetric` passed (16 min, 2,642 CSV lines, no error rows). The mixed performance campaign (`all`, `ALG_PERFORMANCE_STATIC`) was interrupted by a host shutdown after 1,388 of 1,933 measurements (72 %) at about 18:31, during an RSA-CRT 1984-bit PSS sign; the serial log shows no firmware fault and no error rows precede the interruption. It is partial and was not treated as a failure; the maintainer accepted it as sufficient for the mixed performance campaign on this candidate. The focused `delete` run (symmetric workload, 17 min) passed with GPPro uninstall 4.145 s, registry ISD-only, `boot_count` 1 and `sw_error` 14 unchanged, and three cold unplug/replug cycles on an ISD-only card reached ISD SELECT `9000` in 308 to 387 ms (`delete_20261215_212016`, `campaign_20261215_212010`). Not run on this image, and waived by the maintainer: the full jc305 support comparison on Windows. Earlier, on `6efec0c0`, the pinned jc305 symmetric run with focused DELETE passed (uninstall 3.956 s, registry ISD-only), and a 22,768-APDU mixed performance campaign over 6 h 17 min completed with no reset and no firmware fault.
- **Power removal.** Not run on `36aa6d5a`; the maintainer waived it for this candidate. On `6efec0c0`, three consecutive unplug and replug cycles with an applet installed all passed.
- **Diagnostics.** The release image carries no debug traces (`NO_DEBUG_TRACES:PASS` for the exact image above).

**Educational use only.** The empty-card image starts with the well-known SCP03 test key `40 41 … 4F`. The firmware ships with these default keys by design and you can change the GP keys yourself; replace them before any use that matters, and never use this firmware for security-critical purposes.

[Full changelog](https://github.com/mcubench/pico2-jcvm/compare/v0.3...v0.4)
