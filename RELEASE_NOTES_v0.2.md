# Pico 2 JCVM v0.2

Covers v0.1 (2026-11-05) to v0.2 (2026-11-24). This release adds a lot of native crypto coverage, makes persistence cheaper and more robust, and tightens CAP loading and firewall checks.

## New features

### Crypto and API (all native C++)
- SHA3-224, SHA3-256, SHA3-384 and SHA3-512 streaming digests.
- Streaming AES-GCM and AES-CCM `AEADCipher`.
- AES-CFB128, plus AES-XTS with ciphertext stealing.
- DES MAC4 (no padding).
- CRC16 and reflected CRC32 `Checksum` (ISO 3309).
- Native `RandomData`: a hardware-backed RP2350 TRNG, a pseudo-random generator and a preseeded CTR_DRBG.
- `InitializedMessageDigest` and the Java Card `OneShot` classes. These are RAM-only temporary objects, bound to the owning applet package and released when `select()` or `deselect()` returns.
- Native RSA-4096 and RSA-CRT-4096 key generation, and 112-bit prime-field EC private keys in `max_crypto`.
- `MessageDigest` reads input directly from applet arrays, with no copy.
- Several `JCSystem` transaction entry points and the OwnerPIN predecrement and legacy secure-random methods moved to native dispatch.
- Out of scope: legacy RSA Cipher IDs, wide-block AES cipher IDs and wide-block AES MAC IDs.

### Persistence and flash
- A commit journal replaces the whole-snapshot rewrite. Commits of any size form one atomic entry group, and sectors are erased on demand when the journal slot fills.
- Flash is written only when needed:
  - APDUs whose net change is empty skip the snapshot rewrite.
  - Same-size overlay records are rewritten in place.
  - An EC key's components are stored in one persistent record.
  - Primitive array reads come from one checked record.
- The OwnerPIN try counter is durable and kept out of transactions. OwnerPINx administration is transactional, and PIN state is verified across cold restarts.
- Per-APDU `CHOUPI:FS_APDU` telemetry reports filesystem write and sync bytes.
- Persistent array range updates are atomic, and non-atomic repacks are preserved.

### Object deletion and memory
- Applet-requested object deletion is faster and more thorough:
  - A pass drains within one call.
  - A batch is reclaimed from one complete inventory scan.
  - Passes are skipped when reachability is unchanged.
  - Tombstones are compacted.
  - Erasures are committed before the overlay is compacted.
- Java heap handles are reclaimed under runtime RAM pressure.

## Security and robustness

- CAP validation is much stricter and runs before INSTALL. It covers:
  - constant pool tags, import, export and class tokens, static, instance and virtual member tokens, `Descriptor` static method targets and class reference targets;
  - superclass ordering, cyclic superclasses and internal superinterfaces;
  - virtual method tables and interface index maps;
  - Export `class_offset`s and exception handler offsets.
- Firewall and bytecode checks for uploaded code:
  - `invokespecial`, `invokevirtual` and `invokeinterface` receivers are checked, including `invokespecial` on constructed ROM-class objects;
  - access to ROM instance fields is denied;
  - deletion of imported CAP packages is rejected.
- Out-of-memory conditions in key generation and deletion paths are handled instead of panicking.
- RSA exponentiation and GlobalPlatform DELETE scans keep the watchdog and CCID serviced. The execution deadline is raised for RSA-4096 key generation.
- Runtime exception instances can use the reserved heap, so allocation failures can still raise exceptions.

## Fixes

- HMAC key lengths, AES MAC key sizes and the JC305 HMACKey token map.
- Signed Java Card branch offsets.
- CCID `GET RESPONSE` routing.
- `6F00` errors: the reserve fix, and the RSA-CRT-3072 case reported on Windows (confirmed gone on the current image).
- Random RSA NOPAD `F105` in JCAlgTest: a modulus MSB regression probe was added and the baseline switched to the 1.8.5/jc305 CAP.
- GP DELETE: bounded scans, no RAM rollback snapshots, and an erase-prefix OS patch.
- Heap OOM in JCAlgTest option 1 and option 2 runs:
  - smaller object handles, and heap reserved for native code;
  - RSA cipher key workspace reused, and `Signature` buffers allocated on first use;
  - 128/160-bit EC curve parameters freed after use.
- `JC_Array` tags are stored at exact length, and the RAM copy of committed persistent arrays is released.
- Picotool selector ordering, USB hotplug handling and flash target selection with several RP boards.

## Performance and size

- Validated CAP views are reused within an APDU and across APDUs, keyed by storage revision.
- Checked reference field offsets are reused within applet APDUs.
- Persistent overlay tag prefixes are compressed, and the overlay limit is a safe 96 KiB.
- Firmware size is down:
  - only ROM filesystem records are embedded;
  - `fprintf` goes through the Pico SDK `printf`;
  - unused Mbed TLS curves and SHA-3 are trimmed from the firmware config;
  - the libstdc++ demangler is gone.
- Bytecode, RSA key-generation and CAP-cache benchmarks on Pico 2 are documented.

## Validation

- Long unchanged-client JCAlgTest campaigns passed on physical Pico 2 tokens: option 2 on F42D, and option 1 on 07E7 (MEM-01 T8 closed).
- The v0.2 baseline used the JCAlgTest 1.8.5-20261121 client with the 1.8.5/jc305 CAP. See the [fixture instructions](tests/README.md) for the current client.
- The Java Card API validation suite results were refreshed (d7e90a18), and README support coverage and the API class inventory are updated.

## Notes

- The target is ARM Cortex-M33 (`rp2350-arm-s`). Hazard3 RISC-V is out of scope.
- Java Card 3.2 PQC (ML-KEM, ML-DSA) is not part of this release.
