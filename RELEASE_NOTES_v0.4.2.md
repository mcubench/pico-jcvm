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
- **Internal-error counter.** The rise from 14 to 18 (`6999`) seen in the
  v0.4.1 Windows `all` run is unexplained. It did not recur in the candidate's
  Windows runs (the counter stayed at its boot value of 14 throughout), but
  the 5–8 h `all` run was only run in part (34 min, interrupted on purpose). Diagnosis is deferred after v0.4.2.

## Compatibility and validation

- **Candidate.** Source `d39da9d8`, profile `max_crypto`, normal mode
  (telemetry, profiling and test hooks off; `NO_DEBUG_TRACES:PASS`), CPLC
  `D39DA9D88638B046`, image build ID `AF6F05FF0F6A95895CB08E3AF9BCA7DE`.
  Firmware UF2 SHA-256
  `1d039f3a3984eff7928950b51dd079248795e11ce754689669d759d58824900d`,
  empty-card UF2 SHA-256
  `6ad41e4bbc020eaa4be4ea9561687ef843dc7946b8a1557bfdf1e729bcaa25e7`,
  Windows bundle SHA-256
  `9ec324df6df7fa22cae7b7636849c29854b662a73426f0d1d0b09cfb4ea40ac9`.
  `ROM_NATIVE_CHECK` errors=0 on the candidate `max_crypto` build and in all
  8 support profiles built from the same sources (`baseline`, `base`,
  `no_aes`, `minimal`, `symm_crypto`, `asymm_crypto`, `symm_crypto_ctr`,
  `max_crypto`), with no compiler warnings.
- **GlobalPlatform suite.** 69/69 on Linux (`F42DD9D07D6D2B07`) and
  69/69 on Windows (`4CDA5BC1B136E46A`, Windows 11 build 26300) on the
  candidate's empty-card image; boot count 1 and no new internal errors.
- **Feature checks.** Extended card-manager APDUs 7/7, SSD/DAP 30/30 and
  FN-DSA 471/471 on Linux (`F42DD9D07D6D2B07`, with the bundle's own feature
  classes) and on Windows (`4CDA5BC1B136E46A`).
- **Windows JCAlgTest** on `4CDA5BC1B136E46A`, jc32 CAP, each mode from a
  fresh empty-card flash, boot count 1 and internal-error count unchanged in
  every run:
  - support mode (`pqc`): all 19 PQC rows `yes`, no error rows (required for
    this release, maintainer decision 2026-12-23, because every API method's
    dispatch changed);
  - `pqcperf` 33 measurements; `symmetric` 273 measurements and `delete` (273
    measurements, then uninstall in 3.9 s, ISD only), with no error rows;
  - `jcmathlib` PASS; three cold reconnects 216–238 ms from USB arrival to
    ISD SELECT.
  The 5–8 h `all` run was not required. A deliberately interrupted `all` run
  (34 min, 334 of about 1,930 methods, through RSA 896) had no faults or
  resets and matched the v0.4.1 run's outcomes except RSA `ALG_RSA_NOPAD`
  public-key `doFinal`, whose `ILLEGAL_USE` moves between key lengths from run
  to run because JCAlgTest's random input can exceed the modulus. Median
  per-operation time was 6.7% above the v0.4.1 run (within the accepted
  layout-dependent variation).
- **INV-03 checks on hardware.** JCSystem transaction probe (including the
  OwnerPIN subclass case), exception fields, RMI arrays, static offsets,
  Descriptor class references, PQC vectors and symmetric crypto: all pass on
  F42D (transaction probe 76/0, PQC 1350/0, symmetric crypto 2208/0 in 124 s
  against the 300 s budget, asymmetric crypto 4713/0 with RSA-4096 refused as
  this profile declares). `test-persistent-boolean-physical` passes; no dedicated physical
  OwnerPIN tear test exists; installed-state durability across real power cuts
  is shown by the Windows power-removal run below.
- **Host and hardware security tests.** Offline `--tier all`: 114/0.
  Physical tier on F42D: 26/26 (24 in the first run; the transaction and
  allocation-pressure runners passed when rerun alone after a harness
  conflict); nested-callback suite 11/11; 64/65-frame batch 6/6; physical
  identity check refuses a mismatched build ID (4/4 refusals). Three
  clean-flash JCAlgTest support passes on `07E74C5D7A038DEC`: each
  `COMPARE:PASS` (8,626 rows) and `PQC_SUPPORT:PASS` (19 rows), ISD only
  afterwards.
- **Power removal.** Real power removal with three cuts on Windows is required
  for this candidate (maintainer decision 2026-12-23): `POWER_REMOVAL:PASS` on
  `4CDA5BC1B136E46A` (Windows run `power-removal_20261223_204242`). After each
  of three 6-second USB power cuts with JCAlgTest installed: package and
  applet still registered, applet SELECT `9000`, a fresh boot with boot count
  1, reset cause unchanged and no new internal-error status words; ISD only
  after the final uninstall.
- **Development evidence before the candidate** (not candidate evidence):
  - **F42D, merge image (normal `max_crypto`):** GP 69/0, symmetric crypto
    2208/0, PQC 1350/0, JCSystem transaction 76/0, exception fields 35/0.
  - **F42D, with the `2F00` fix:** GP 69/0.
  - **Emulator:**
    - security unit tier 52/0;
    - the v0.4.1 review suite, with the four new 1,021-byte list cases, 30/0;
    - INV-03 regression 26/0;
    - native-check negative tests 20/0.
- **Independent review.** Two reviews on 2026-12-23. The reviewer gave no
  verdict on the release as a whole.
  - `docs/reviews/review_v042_inv03_cap11_2f00_20261223.md` (on `01c2df08`):
    - **INV-03:** changes requested. The native-only inventory is complete,
      but two medium findings blocked the release.
    - **CAP-11 ROM generator fix:** accepted, with finding R042-2-1.
    - **`2F00` fix:** accepted, no findings; DR-20261222-M1 closed.
  - `docs/reviews/review_v042_r042_1_1_1_2_followup_20261223.md` (`d39da9d8`):
    accepts the fixes for both blockers:
    - R042-1-1, OwnerPIN overrides through an uploaded library;
    - R042-1-2, no card service after a failed VM bootstrap.
  - Known open items, not release blockers:
    - **R042-2-1 (medium).** The ROM generator's build-time gate checks that
      a field's type offset lands in the constant pool, not that it names
      the right entry. No such bad offset exists in this image.
    - **R042-1-3 (low).** A placeholder import of resident math answers
      `6982`, where `6A88` would be expected.
    - **R042-1-4 and R042-1-5 (low, deferred after v0.4.2):** native stack
      margin under recursive callbacks, and receiver checks in the PIN and
      service natives.
    - The fix status of the v0.4.1 findings F-01 to F-08 is still not set
      (TODO `SEC-V041-REVIEW`).

[Full changelog](https://github.com/mcubench/pico-jcvm/compare/v0.4.1...v0.4.2)
