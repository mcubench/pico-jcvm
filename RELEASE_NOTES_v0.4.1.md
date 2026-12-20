# Pico 2 JCVM v0.4.1 (draft, unreleased)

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
  RSA-1024 DAP key. A LOAD with a load-file data block hash is always checked;
  each DAP block is verified through Mbed TLS (RSA-1024, PKCS#1 v1.5 SHA-1), and a
  Mandated-DAP SSD must have one or the load is refused with `6982` before
  anything is stored. See [the declared profile](docs/supported-profile.md).
- **Extended APDUs in the card manager.** SCP03 C-MAC and command encryption now
  cover extended commands up to 1,022 data bytes. An extended SELECT or GET DATA
  without a secure channel, and malformed extended framing on an open channel,
  answer `6700` and leave the session intact. GET RESPONSE stays short-only.
- **Foreign GC roots.** A committed foreign root held by an applet is now retained
  across a collection (`6fe10a85`).

## Known limits

- **FN-DSA is pre-standard.** FIPS 206 is not final; keys and signatures may
  not stay compatible with the final standard (TODO FNDSA-01). Seed private
  keys, HashFN-DSA and the 1281/2305-byte private key form without `hvk` are
  refused, and private key import checks the header only (FNDSA-02).
- **FN-DSA has no JCAlgTest coverage.** It is tested with the pinned probe
  CAP and vectors (`tools/test-pqc-pcsc`), host differential tests against the
  reference c-fn-dsa and the boot known-answer tests.
- **GlobalPlatform DAP scope.** RSA-1024 DAP only. RSA-2048 PSS DAP is blocked by
  the SD record format, not by the transport. ECC DAP, loading to an SSD,
  Delegated Management and tokens and extradition are not supported.
- **Extended APDUs are tested against the project's own client.** GlobalPlatformPro's
  behaviour with extended commands and the Windows reader stack are unverified
  (see Compatibility and validation).
- **Large transient arrays can fragment.** Transient arrays live in a `malloc`
  heap. After heavy allocation churn a very large contiguous array may fail with
  `SystemException.NO_TRANSIENT_SPACE` even if the total free memory is larger. The
  failure is a catchable exception, and 1 KB arrays recover their full capacity
  after reclaim.
- **Default SCP03 key.** The empty-card image starts with the well-known SCP03 test
  key `40 41 … 4F`, also in a new SSD. Replace it before any real use.

## Compatibility and validation

<!-- Fill from the evidence of the designated candidate. Do not invent values. -->

- **Candidate.** Source `<COMMIT>`, profile `max_crypto`, normal mode. Firmware UF2
  SHA-256 `<TBD>`, empty-card UF2 SHA-256 `<TBD>`, Windows bundle SHA-256 `<TBD>`.
- **Host and hardware security tests.** `<TBD: offline --tier all, physical --tier physical, tokens>`
- **GlobalPlatform suite.** Lifecycle across SCP03 levels 01, 03, 11, 13 and 33 (level 00 refused with `6982`), SSD/DAP and signed LOAD/INSTALL with GPPro 26.06.04: 69/69 on Linux (`07E74C5D7A038DEC`) and 69/69 on Windows (`4CDA5BC1B136E46A`, Java 17), ISD only afterwards. Not yet repeated on the designated candidate image.
- **Windows feature checks.** Extended card-manager APDUs 7/7, SSD/DAP 30/30 and 333/333 FN-DSA vectors on `4CDA5BC1B136E46A` (package `08f1337e`). Extended APDUs pass the Windows reader stack.
- **Windows PC/SC campaign.** The JCAlgTest `run-all.ps1` campaign was not run for v0.4.1 (maintainer decision, 2026-12-20). The v0.4 Windows campaign (`campaign_20261219_083655`) predates the v0.4.1 firmware changes and is not evidence for this release; the Windows evidence is the GlobalPlatform suite and feature checks above.
- **Power removal.** `<TBD: run or waiver>`
- **Independent review.** Awaiting independent review.

[Full changelog](https://github.com/mcubench/pico-jcvm/compare/v0.4...v0.4.1)
