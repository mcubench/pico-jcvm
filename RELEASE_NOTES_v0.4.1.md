# Pico 2 JCVM v0.4.1

## What changed

- **FN-DSA-512 and FN-DSA-1024 (CHOUPI extension, pre-standard).** The
  `max_crypto` profile adds FN-DSA (FIPS 206 draft, Falcon-based) from
  c-fn-dsa-alt `77e4870ae03a`, through the Java Card 3.2 preview
  `PQCKeyFactory`, `EncodableKey` and `Signature` API. It uses proprietary values
  (`NamedParameterSpec` `0x7E01`/`0x7E02`, `Signature` cipher `0x70`/`0x71`,
  key type `0x70`) that applets compile in from
  `sdk-ext/choupi/pqcext/FNDSAConsts.java`; no ROM package or class is added.
  Signing is hedged with a TRNG seed and supports a 0–255 byte context,
  streamed `update()` and external mu. Floating point is constant-time
  integer emulation. Boot known-answer tests cover both sets. See
  [the declared profile](docs/supported-profile.md#choupi-extensions-fn-dsa-pre-standard).
- **GlobalPlatform Supplementary Security Domains and load-file DAP.** Up to four
  SSDs can be created with `gp --install` of the SSD package and
  `--domain AID --privs DAPVerification` or `MandatedDAPVerification`. Each SSD
  has its own SCP03 keyset (well-known test key until `--lock`) and failure
  counter. PUT KEY in an SSD session replaces its SCP03 keyset or stores its one
  RSA-1024 DAP key; both need a session with command encryption (C-DECRYPTION),
  otherwise `6982`. A LOAD with a load-file data block hash is always checked;
  each DAP block is verified through Mbed TLS (RSA-1024, PKCS#1 v1.5 SHA-1), and a
  Mandated-DAP SSD must have one or the load is refused with `6982` before
  anything is stored. With a DAP block, or while a Mandated-DAP SSD exists, the
  load-file data block hash must be SHA-256 (GPPro's default). A Mandated-DAP SSD
  cannot be deleted (`6985`): the rule holds until an empty-card reflash. See
  [the declared profile](docs/supported-profile.md).
- **Extended APDUs in the card manager.** SCP03 C-MAC and command encryption now
  cover extended commands up to 1,022 data bytes, in plaintext and encrypted. An
  extended SELECT or GET DATA without a secure channel, and malformed extended
  framing on an open channel, answer `6700` and leave the session intact. A
  response longer than Le is wrapped (R-MAC/R-ENC) once and then split with
  `61xx`; GET RESPONSE stays short-only.
- **Foreign GC roots.** A committed foreign root held by an applet is now retained
  across a collection (`6fe10a85`), also by the per-applet collections before a
  DELETE, and released when its heap goes.
- **Security review fixes (v0.4.1 review, `docs/reviews/security_v0.4.1_20261220.md`).**
  - FN-DSA private key import (`setEncoded`) applies the key generator's
    checks, the NTRU equation and the public-key hash, and refuses a malformed
    key with `CryptoException.ILLEGAL_VALUE`; such a key could make
    `Signature.sign` loop for ever.
  - A failed FN-DSA boot self-test also refuses `Signature.getInstance`.
  - One damaged SD record no longer blocks every DELETE, INSTALL and LOAD; it
    stays refused itself and is left out of GET STATUS.
  - Selecting an applet closes the card-manager secure channel; an INSTALL
    [for load] started in one session cannot be continued in another.
  - An SSD's failure counter has its own 1-byte record, so an authentication
    no longer rewrites the SD record with its keys.
  - A per-applet collection (before a DELETE, or of the selected or an
    inactive applet) no longer frees an object that another applet still holds
    as a saved root, a cached static root or a Shareable server object.
  - Method-header diagnostic prints are no longer in the normal image; the
    checks and exceptions behind them stay.
- **Follow-up fixes (December 2026 reviews).**
  - AID admission is shared by LOAD, INSTALL and SSD creation and now refuses
    the reverse-direction collisions that v0.4 listed as a known limit: a
    package named like another package's executable module, a module equal to
    an existing package or to its own package, and an instance equal to
    another package's module (`6A80`). An SSD cannot take the AID of any
    loaded module. A module can still provide its own default instance AID.
  - If the commit of an SSD DELETE fails, the SD record is restored, or card
    management stays locked until it can be recovered, instead of being left
    half erased.
  - SD keysets and scratch buffers are wiped when they go out of scope, and
    GET DATA reads only key version metadata.
  - `OwnerPIN.isValidated` goes through the protected `getValidatedFlag`, so
    a subclass that overrides it is honoured.
  - For a closed OneShot object or an invalid `Applet.register` length, that
    exception is now thrown before any argument conversion error.
  - PQC `Signature.update` with a negative length throws instead of being
    accepted.
  - An AES-GCM-only build profile now links the DAP digests and the AES boot
    self-test.
  - A power cut while the first filesystem snapshot is written on an empty
    card now leaves an empty store that boots. Before, a cut just after the
    header magic left the store refused until a reflash.

## Known limits

- **FN-DSA is pre-standard.** FIPS 206 is not final; keys and signatures may
  not stay compatible with the final standard (TODO FNDSA-01). Seed private
  keys, HashFN-DSA and the 1281/2305-byte private key form without `hvk` are
  refused (FNDSA-02).
- **FN-DSA has no JCAlgTest coverage.** It is tested with the pinned probe
  CAP and vectors (`tools/test-pqc-pcsc`), host differential tests against the
  reference c-fn-dsa and the boot known-answer tests.
- **GlobalPlatform DAP scope.** RSA-1024 DAP only. RSA-2048 PSS DAP is blocked by
  the SD record format, not by the transport. ECC DAP, loading to an SSD,
  Delegated Management and tokens and extradition are not supported.
- **Extended APDUs are tested against the project's own client.** GlobalPlatformPro's
  behaviour with extended commands is unverified
  (see Compatibility and validation).
- **Large transient arrays can fragment.** Transient arrays live in a `malloc`
  heap. After heavy allocation churn a very large contiguous array may fail with
  `SystemException.NO_TRANSIENT_SPACE` even if the total free memory is larger. The
  failure is a catchable exception, and 1 KB arrays recover their full capacity
  after reclaim.
- **Default SCP03 key.** The empty-card image starts with the well-known SCP03 test
  key `40 41 … 4F`, also in a new SSD. Replace it before any real use. Until an
  SSD's keyset is replaced, anyone who knows the test key can open that SSD
  and, with C-DECRYPTION, load its DAP key.
- **PUT KEY P1=00 replaces the keyset.** As at v0.4, an ISD or SSD PUT KEY with
  P1=00 replaces the one stored keyset instead of adding a version; GPPro
  `--lock` relies on this.
- **Internal-error counter in one long Windows run.** In the optional 6-hour
  `all` run the device's internal-error status counter rose from 14 to 18 (last
  status `6999`) next to three host-side PC/SC card resets. The cause is not
  confirmed (see Compatibility and validation).
- **Not run on the candidate.** `test-persistent-boolean-physical` and
  `rollback-failure-physical` (it reflashes the token) were not run on the
  candidate image; power removal is waived.
- **The SSD/DAP feature checks leave the Mandated-DAP SSD on the card.** Flash
  the empty-card UF2 before any other run on that token.

## Compatibility and validation

- **Candidate.** Source `47192cc23acda687be36a23e2414244c04c39639`, profile `max_crypto`, normal mode (telemetry, profiling and test hooks off). Firmware UF2 SHA-256 `b46ecf89a7efe03b235acfba56231548e96484fe468bd72a4c9d97c3f56be2a4`, empty-card UF2 SHA-256 `d8a12123331cfd54edf1bfabe78ae18d01c55a9ed0a7cec6a1b1f33379bd0a0e`, Windows bundle SHA-256 `3c4bdceaec124dca4db793b702835b2204da374f028df957f6ee6bd4ca801850`. No firmware source has changed since this commit.
- **GlobalPlatform suite.** Lifecycle across SCP03 levels 01, 03, 11, 13 and 33 (level 00 refused with `6982`), SSD/DAP and signed LOAD/INSTALL with GPPro 26.06.04: 69/69 on Linux (`07E74C5D7A038DEC`) and 69/69 on Windows (`4CDA5BC1B136E46A`, Java 17), both on the candidate's empty-card image. The suite leaves the Mandated-DAP SSD on the card.
- **Feature checks.** Extended card-manager APDUs 7/7, SSD/DAP 30/30 and FN-DSA 471/471 (333 pinned vectors and 138 malformed private-key imports) on both Linux and Windows with the candidate image. Extended APDUs pass the Windows reader stack.
- **Windows JCAlgTest campaign.** Not required for this release (maintainer decision, 2026-12-20). The optional modes were run on the candidate on `4CDA5BC1B136E46A` and passed: delete, PQC support (19 rows) and performance (33/33), JCMathLib, symmetric performance and three cold reconnects, each with one boot, no new internal-error status and no serial fault. The full `all` run (`all_20261222_193323`, jc32 CAP, 1,936 methods, 21,567 s, client exit 0, no human intervention, one boot, no serial fault, GPPro uninstall 2.7 s and ISD-only afterwards) also completed. The checker flags two items: the device's internal-error status counter rose from 14 to 18 (last status `6999`, the VM lost the selected applet), alongside three host-side PC/SC card resets (`SCARD_W_RESET_CARD`, three reconnects) that the client recovered from by re-selecting the applet. The counter rise has not been attributed APDU by APDU (the client log shows no `6F00`/`6999`), so the link to those resets is an inference. The earlier `all` attempt of the same day was aborted because the token was not removed and is ignored.
- **Host and hardware security tests.** Offline `--tier all`: 112 runners pass, none fail. Physical tier on `07E74C5D7A038DEC` with a worktree build of the same source (`47192cc2`, image ID `08FDAAE2…`; the Windows bundle is a separate build with image ID `69D115C7…`): 26/0 without `rollback-failure`, nested-callback suite 11/11, 64/65-frame batch 6/0, the identity guard refuses a changed image ID, and three clean-flash JCAlgTest support passes each match (declared support 259/259, 19 PQC rows, ISD only after each).
- **Power removal.** Not tested for this candidate; waived by the maintainer on 2026-12-22 (earlier: accepted for `6efec0c0`, waived for `36aa6d5a` and `fd15bd31`).
- **Independent review.** The v0.4.1 security review (`docs/reviews/security_v0.4.1_20261220.md`) findings F-01 to F-08 are fixed; fix status is not yet set by the reviewer. Later reviews are in `docs/reviews/`; the follow-up review of `4d66b1a2..8deeac60` requested changes (open items are in TODO.md `SEC-V041-REVIEW`).

[Full changelog](https://github.com/mcubench/pico-jcvm/compare/v0.4...v0.4.1)
