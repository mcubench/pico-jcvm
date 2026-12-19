# Pico 2 JCVM v0.5 (draft, unreleased)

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

## Known limits

- **FN-DSA is pre-standard.** FIPS 206 is not final; keys and signatures may
  not stay compatible with the final standard (TODO FNDSA-01). Seed private
  keys, HashFN-DSA and the 1281/2305-byte private key form without `hvk` are
  refused, and private key import checks the header only (FNDSA-02).
- **FN-DSA has no JCAlgTest coverage.** It is tested with the pinned probe
  CAP and vectors (`tools/test-pqc-pcsc`), host differential tests against the
  reference c-fn-dsa and the boot known-answer tests.
