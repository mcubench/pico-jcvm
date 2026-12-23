# Pico 2 JCVM v0.4.2

> **Draft.** Values marked `<TBD>` are filled in from the designated release
> candidate (see [TODO_v0.4.2_finalization.md](TODO_v0.4.2_finalization.md)).
> Nothing below that names the candidate has been measured yet.

## What changed

- **Every built-in Java Card API method runs as native C++ (INV-03).** The ROM
  no longer contains executable Java bodies for the Java Card, GlobalPlatform
  and CHOUPI runtime APIs. This includes `OwnerPIN` and its builders, the
  `Util.arrayCopy` family, the exception `throwIt` factories, the `OneShot`
  classes, `Applet.install`, `BasicService`, `Dispatcher`, `RMIService` and the
  VM bootstrap. Overridable hooks still reach applet subclasses: for example,
  `OwnerPIN.check` calls an overriding `getValidatedFlag`, and RMI dispatch calls
  the applet's `Service` methods. `./tools/build arm` refuses a ROM with any Java
  body left (`ROM_NATIVE_CHECK`). Installed CAPs, method tokens, field layouts
  and stored applet data are unchanged; an applet built for v0.4.1 installs and
  runs without rebuilding.
- **OwnerPIN durability is unchanged.** The retry counter decrement is still
  durable before the comparison result is visible and stays outside
  transactions; it is now written by native code instead of ROM bytecode.
- **Packages without support keep their place.** `javacardx.framework.math`,
  `javacardx.framework.string`, `javacardx.framework.tlv`, `javacardx.biometry`,
  `javacardx.biometry1toN` and `javacardx.external` were already listed as
  unsupported. They now hold only a code-free placeholder at the same ROM
  package index, so later package and class tokens do not move. An applet that
  imports one of them is still refused at INSTALL.
- **GlobalPlatform API without the legacy registry.** The registry-backed
  `GPSystem` members (`getCardState`, `getCardContentState`, `getRegistryEntry`,
  `getService` and the related ones) refuse with `SecurityException`, as they
  effectively did before; `getCVM`, `getSecureChannel` and `setATRHistBytes`
  behave as before. The old `PlateformeGlobale`, `entity_file` and
  `globalServiceProvider` classes keep their export class tokens, so CAPs built
  against earlier ROM exports still link `GPSystem`, but they have no members.
- **ROM generator fixes.** Descriptor component records were misaligned for 10
  of the 22 ROM packages, and some internal superinterface and type-descriptor
  references were wrong. The generator now emits them correctly, and the build
  checks the linked ROM methods, their Descriptor records and their native
  bindings independently (INV-03 review D1–D6).
- **Large protected application lists.** Under R-MAC or R-ENC, a GET DATA
  `2F00` list of 1,008 to 1,022 bytes answered `6F00`. It now arrives through
  `61xx` and GET RESPONSE like shorter lists (daily review 2026-12-22,
  DR-20261222-M1).
- **One source tree.** The CHOUPI OS, the ROM generator and the Java Card API
  are now part of this repository instead of git submodules, with their patches
  applied in place (see [choupi/SOURCES.md](choupi/SOURCES.md)). Two small
  submodules remain (`javacard-api/sdks`, `rommask/capmap-free`).
- **Java Card and GlobalPlatform API sources are MIT stubs.** They contain the
  package, class and member declarations, constants and this project's method
  bodies, without API documentation text or the 2020 Oracle notice. The
  generated ROM is byte-identical to the one built from the earlier sources.
  The Oracle Java Card SDK used to build the API is still fetched separately.

## Upgrading a checkout

The three former submodules are now ordinary directories. Clone again, or in
an existing clone remove the old submodule checkouts before you pull:

```bash
git submodule deinit -f choupi/os choupi/javacard-sdk/rommask choupi/javacard-sdk/javacard-api
rm -rf .git/modules/choupi
git pull
git submodule update --init choupi/javacard-sdk/javacard-api/sdks choupi/javacard-sdk/rommask/capmap-free
```

`tools/apply-choupi-sdk-patches` is gone; edit the sources under `choupi/`
directly.

## Known limits

- **Timing depends on code layout.** Hot VM code runs from flash through the
  RP2350's 16 KB XIP cache. Builds of the same code can differ by about ±8% in
  symmetric-crypto throughput (111 to 128 s for the same 2,208 checks) only
  because functions move. Correctness is not affected.
- **FN-DSA is pre-standard.** FIPS 206 is not final; keys and signatures may
  not stay compatible with the final standard (TODO FNDSA-01). Seed private
  keys, HashFN-DSA and the 1281/2305-byte private key form without `hvk` are
  refused (FNDSA-02). FN-DSA has no JCAlgTest coverage.
- **GlobalPlatform DAP scope.** RSA-1024 DAP only. ECC DAP, loading to an SSD,
  Delegated Management and tokens and extradition are not supported.
- **Extended APDUs are tested against the project's own client.**
  GlobalPlatformPro's behaviour with extended commands is unverified.
- **Interface calls on a JCRE-owned `Signature.OneShot`.** Casting it to
  `SignatureMessageRecovery` and calling through the interface throws
  `SecurityException`; a direct call works. This predates v0.4.2 (TODO).
- **Large transient arrays can fragment.** After heavy allocation churn a very
  large contiguous transient array may fail with
  `SystemException.NO_TRANSIENT_SPACE` even if the total free memory is larger.
- **Default SCP03 key.** The empty-card image starts with the well-known SCP03
  test key `40 41 … 4F`, also in a new SSD. Replace it before any real use.
- **PUT KEY P1=00 replaces the keyset.** An ISD or SSD PUT KEY with P1=00
  replaces the one stored keyset instead of adding a version; GPPro `--lock`
  relies on this.
- **The SSD/DAP feature checks leave the Mandated-DAP SSD on the card.** Flash
  the empty-card UF2 before any other run on that token.
- `<TBD: limits found on the candidate, for example the internal-error counter
  rise seen in the v0.4.1 Windows all run if it recurs or is explained>`

## Compatibility and validation

- **Candidate.** Source `<TBD commit>`, profile `max_crypto`, normal mode
  (telemetry, profiling and test hooks off). Firmware UF2 SHA-256 `<TBD>`,
  empty-card UF2 SHA-256 `<TBD>`, Windows bundle SHA-256 `<TBD>`.
  `ROM_NATIVE_CHECK` errors=0 in all 8 profiles: `<TBD on the candidate>`.
- **GlobalPlatform suite.** `<TBD>`/69 on Linux (`<TBD chip ID>`) and
  `<TBD>`/69 on Windows (`<TBD chip ID>`) on the candidate's empty-card image.
- **Feature checks.** Extended card-manager APDUs `<TBD>`/7, SSD/DAP
  `<TBD>`/30 and FN-DSA `<TBD>`/471 on Linux and Windows.
- **Windows JCAlgTest.** Support mode on the candidate: `<TBD>` (required for
  this release, maintainer decision 2026-12-23, because every API method's
  dispatch changed). The 6-hour `all` run is not required.
- **INV-03 checks on hardware.** JCSystem transaction probe (including the
  OwnerPIN subclass case), exception fields, RMI arrays, static offsets,
  Descriptor class references, PQC vectors and symmetric crypto: `<TBD>`.
  OwnerPIN persistence checks (`test-persistent-boolean-physical` and the
  OwnerPIN tear cases): `<TBD>`.
- **Host and hardware security tests.** Offline `--tier all`: `<TBD>`.
  Physical tier: `<TBD>`; nested-callback suite `<TBD>`; 64/65-frame batch
  `<TBD>`; three clean-flash JCAlgTest support passes `<TBD>`.
- **Power removal.** Real power removal with three cuts on Windows is required
  for this candidate (maintainer decision 2026-12-23): `<TBD>`.
- **Development evidence before the candidate** (not candidate evidence):
  - **F42D, merge image (normal `max_crypto`):** GP 69/0, symmetric crypto
    2208/0, PQC 1350/0, JCSystem transaction 76/0, exception fields 35/0.
  - **F42D, with the `2F00` fix:** GP 69/0.
  - **Emulator:**
    - security unit tier 52/0;
    - the v0.4.1 review suite, with the four new 1,021-byte list cases, 30/0;
    - INV-03 regression 26/0;
    - native-check negative tests 20/0.
- **Independent review.** `<TBD>`. Open for review:
  - the CAP-11 ROM generator fix and the INV-03 security judgments;
  - the `2F00` fix (DR-20261222-M1);
  - the v0.4.1 findings F-01 to F-08, whose fix status is still not set
    (TODO `SEC-V041-REVIEW`).

[Full changelog](https://github.com/mcubench/pico-jcvm/compare/v0.4.1...v0.4.2)
