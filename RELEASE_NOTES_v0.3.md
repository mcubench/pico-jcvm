# Pico 2 JCVM v0.3

v0.3 adds a Java Card 3.2 post-quantum preview, extended APDUs, and more GlobalPlatform SCP03 options on the Raspberry Pi Pico 2 (ARM Cortex-M33). Java Card Classic 3.0.5 remains the compatibility baseline.

## New functionality

- **Post-quantum cryptography preview.** The native `max_crypto` implementation adds ML-KEM-512/768/1024 encapsulation and decapsulation and ML-DSA-44/65/87 signing and verification. The preview APIs cover key generation from fresh randomness or a seed, encoded key import and export, and streaming ML-DSA signing and verification. The loader accepts compatible compact CAP 2.3 files and rejects unresolved API imports. [Supported Java Card profile](https://github.com/mcubench/pico2-jcvm/blob/v0.3/docs/supported-profile.md)
- **Extended APDUs.** Applets implementing `javacardx.apdu.ExtendedLength` can exchange up to 1,022 bytes of command data and 1,022 bytes of response data per APDU.
- **Expanded SCP03.** GlobalPlatform now supports command encryption, response MACs and response encryption. `PUT KEY` can replace the default AES-128 keyset with one that survives power cycles. Selecting an applet ends the active secure-channel session.
- **Key pair and EC interoperability.** `KeyPair` can use existing matching EC, RSA and RSA-CRT key objects. Key generation can use a preloaded RSA public exponent or supported EC domain parameters. EC handling accepts X9.62 compressed and hybrid point encodings where supported.
- **Native `ArrayLogic` repacking.** Applets can repack byte, short and int arrays. Atomic updates to persistent destinations respect transaction capacity and roll back on abort. Non-atomic writes remain outside transaction rollback.
- **Host diagnostics and runtime reliability.** The read-only `GET DATA DF7E` health record exposes reset and APDU counters without a serial connection. Windows campaign tools capture health, DELETE and cold reconnect results. The runtime keeps CCID and the watchdog serviced during final CAP LOAD and handles frame allocation failures without a panic.

## Compatibility and validation

- **RSA size change.** `max_crypto` supports RSA and RSA-CRT through 3072 bits. The `asymm_crypto` profile retains 4096-bit configuration, with physical validation deferred.
- **Windows testing.** On the exact normal v0.3 ARM image, the pinned JCAlgTest 1.8.5/jc305 symmetric run completed 337 cases. GlobalPlatform DELETE took 3.984 seconds and left only the Issuer Security Domain. On an earlier normal ARM build, the pinned JCAlgTest 1.8.6/jc32 preview run passed all 19 PQC capability checks and completed all 33 timings. Three cold reconnects on the v0.3 candidate took 254–290 ms from device arrival to successful SELECT.
- **Firmware images.** The normal ARM image starts with an empty card and object deletion enabled. The telemetry-enabled image is for troubleshooting.

**Educational use only.** The empty-card image starts with the well-known SCP03 test key `40 41 … 4F`. Never use this firmware for security-critical purposes.

[Full changelog](https://github.com/mcubench/pico2-jcvm/compare/v0.2...v0.3)
