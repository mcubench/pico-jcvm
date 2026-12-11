# Security architecture and memory map (validation plan Step 4)

This document records the RP2350 ARM full-JCVM image (`pico2_choupi`) as it
exists at the source commit that adds this file. It is a map of the
implementation, not an assessment. Requirement statuses in
`security/requirements.yaml` are unchanged. Observations at the end are
**candidate findings**. Each one needs confirmation and a regression test
(plan Step 6 and the AGENTS.md security rules) before anyone fixes it or
marks it `fail`.

The map was built by reading the source. Citations are relative to the
repository root. No hardware run and no build were made for this step. The
ELF map, actual `.bss` use and stack depth were not measured.

Related documents: [CAP execution trust model](../CAP_EXECUTION_TRUST_MODEL.md),
[firmware architecture](../FIRMWARE_JCVM_ARCHITECTURE.md),
[filesystem ABI](../FILESYSTEM_ABI.md).

## 1. Verifier decision

There is **no on-card bytecode verifier** (no type inference, stack maps,
operand-type or stack-merge checks). Admission is structural and linkage-based:

- LOAD and INSTALL run `validate_cap_code` (`src/cap_load.cpp:1103-1183`):
  component framing, required components, constant-pool tags and tokens,
  internal static field/method offsets, class/superclass/interface references
  and Export offsets.
- INSTALL also runs `validate_cap_imports` (`src/cap_load.cpp:1031`). It
  resolves the dependency closure and external tokens. An import allow-list
  limits uploaded packages to public ROM APIs
  (`choupi/src/jc_handlers/jc_import.cpp:258-267`).
- `validate_control_flow` (`src/cap_instruction_boundaries.hpp:206`) exists
  but the loader does not call it. Instruction-boundary checks run only on
  taken branches and exception handlers.

Consequence: the **runtime defensive checks are the primary barrier** against
hostile bytecode (requirement-document Section 7, SEC_INV_018). Section 4
lists them. SPEC INV-18 already records this as a known gap.

## 2. Platform hardware isolation

- **No MPU configuration and no stack guard on RP2350.** `mpu_init_javacard`
  exists only in `choupi/src/main_arm.cpp`, which belongs to the old STM32
  build and is excluded from the Pico build (`CMakeLists.txt:90`). Neither
  `PICO_USE_STACK_GUARDS` nor `-fstack-protector` is set. TrustZone-M is not
  used: the image runs entirely in the secure state (`rp2350-arm-s`).
- **Memory layout**: SDK default `memmap_default.ld`:
  - RAM is 512 KiB at `0x20000000`.
  - SCRATCH_X and SCRATCH_Y are 4 KiB each.
  - The main stack starts at the top of SCRATCH_Y. It can grow through
    SCRATCH_X into the heap without a guard.
  - The heap runs from the end of `.bss` to `0x20080000`
    (`src/choupi_pico2.cpp:194-231`).
- **Firmware integrity**: no secure boot, OTP or flash write protection. The
  ROM-FS CRC-8 is skipped when read (`src/pico_filesystem.cpp:2204`).
- **Unauthenticated USB path to BOOTSEL.** Either of these reboots the device
  into the ROM USB bootloader:
  - the CDC 1200-baud line coding (`src/choupi_pico2.cpp:185-191`);
  - the SDK reset interface (`usb_reset_interface_driver`,
    `src/ccid_device.cpp:1605`).

  From BOOTSEL a host can read or reflash all of flash. That is not limited
  to physical possession: any host process with USB access can do it.
  Platform lockdown is outside the current scope (user decision 2026-11-28):
  the analysis covers the JCVM and GlobalPlatform.

## 3. Memory map

### 3.1 Volatile (SRAM)

| Structure | Location and size | Cleared when | Citations |
|---|---|---|---|
| JC operand stack and locals | Per `Context` (heap): 256 × 16-bit words, with kind and owner bytes. Frames in a `std::list` | Locals are zeroed on push. The operand stack is never scrubbed; `JCRE_CLEAN_STACK` is defined but unused | `choupi/src/jc_config.h:31-42`, `choupi/src/stack.cpp:124-179`, `choupi/src/frame.cpp:37-73` |
| Native C stack | SCRATCH_Y (4 KiB nominal), no guard. Large locals such as `response[1024]` | Never | `src/ccid_device.cpp:718`, `src/scp03.cpp:280` |
| Active context, retained contexts | `active_context` pointer, `retained_contexts[40]`, `selected_applet_context`, `inactive_applet_contexts[39]` (.bss). Contexts are retained across deselect | Selection flags on reset/deselect | `choupi/src/context.cpp:39-62`, `choupi/src/main.cpp:138-150` |
| APDU buffer | A global heap byte array: 260 B, or 1029 B extended. `apdu_response_data` 1022 B | Overwritten and zero-filled for each APDU | `choupi/src/main.cpp:2740-2783`, `choupi/src/context.cpp:1028-1047` |
| Transient arrays (CoR/CoD) | Contents in a malloc'd `JCVMArray`. Identity in `Heap::shared_storage->arrays`. They may get a persistent tag; contents never leave RAM | CoR and CoD on reset, CoD on deselect (`fill(0)`). Release uses `delete[]` without zeroizing | `choupi/src/heap.cpp:983-995,1071-1086`, `choupi/src/main.cpp:2115-2151` |
| SCP03 session | Static `Scp03Session` (.bss, about 350 B): keys, chaining value, counter, level | `reset()` zeroizes on IccPowerOn/Off, bus reset, SELECT, INITIALIZE UPDATE and C-DEC failure. Not on a C-MAC failure or a failed EXTERNAL AUTHENTICATE | `src/scp03.hpp:56-68`, `src/scp03.cpp:193-212,370-381`, `src/ccid_device.cpp:662-677` |
| DRBG | CTR_DRBG state in a CoR transient array. The working `Drbg` is on the stack and its free zeroizes it. `chunk[64]` is not wiped | Reset | `choupi/src/native_random.cpp:167-233,292-297` |
| Crypto intermediates | mbedTLS contexts on the stack, zeroized by `*_free`. RSA uses `RsaSensitiveBufferGuard`. Key copies in `std::vector` (MAC/HMAC/Cipher) and the SCP03 CMAC subkeys are not wiped | Partial | `choupi/src/native_rsa_math.hpp:23-33`, `choupi/src/native_signature.cpp:955-982`, `choupi/src/native_cipher.cpp:518`, `src/scp03.cpp:56-111` |
| CCID buffers | Static `rx_buffer[1041]`, `tx_buffer[1034]`, two 1022 B response chains. Separate from the Java heap | Never zeroed; only lengths are reset | `src/ccid_device.cpp:39-46,84-85,167`, `src/short_apdu.hpp:84-100` |
| Persistent store mirror | `overlay[8192]` index (64 KiB) and `overlay_bytes` (96 KiB) in .bss: the whole persistent store, including keys and PINs, in plaintext SRAM | n/a | `src/pico_filesystem.cpp:43,90,180-224` |
| Transaction undo | RAM only (`persistent_write_snapshots`, heap vectors); the flash journal is redo-only | `clear()` on commit/abort, without wiping | `choupi/src/jc_handlers/flashmemory.cpp:90-110,370-427,673-760` |
| JCRE exception objects | Lazily created per applet heap and reused | Never | `choupi/src/heap.cpp:1200-1240` |
| OwnerPIN validated flag | Per-object native-session fields of each PIN instance, RAM-only and nontransactional (`293c086a`; previously a global table of 8 persistent PIN tags, which evicted older PINs) | Reset and applet deletion. Not deselect (matches JCAPI) | `choupi/src/native_owner_pin.cpp:1-13,33-38,63-82` |

### 3.2 Persistent (XIP flash, 2 MiB at `0x10000000`, `src/flash_layout.hpp:9-33`)

| Structure | Location | Write method | Integrity | Citations |
|---|---|---|---|---|
| Firmware and ROM mask | `[0x000000,0x100000)` | Link time only | None at runtime; no write protection | `src/choupi_rommask.S.in`, `src/pico_filesystem.cpp:2153-2207` |
| Installed CAP code (packages 56–63) | 8 slots × 0x11000 at `[0x100000,0x188000)`, interpreted from XIP | Erase, program code, then metadata last | CRC32 on header and code. A failing slot is treated as absent | `src/cap_store.cpp:29-73,286-319,476-519` |
| CAP LOAD staging | RAM `load_data_` (64 KiB + 1 KiB). Written to flash after validation | — | Read-back memcmp | `src/cap_load.hpp:111-112`, `src/cap_load.cpp:1300-1390` |
| Registry (instances, AIDs, owner IDs) | Slot header sector, plus a COW mirror at `[0x1B0000,0x1B8000)` | Alternating, 16-bit generation | CRC32. Duplicate owner IDs fail boot | `src/cap_store.cpp:76-91,214-235,367-456` |
| Persistent heap (JFS2) | Slots at `[0x188000,0x1B0000)` and `[0x1C8000,0x1F0000)`, 160 KiB each | RAM overlay. Sync appends a journal group; otherwise a COW snapshot (header last, generation+1, verified) | Header and payload CRC32, CRC32 per journal entry. No MAC, no encryption | `src/pico_filesystem.cpp:43-142,233-705,849-947` |
| Object ownership | The owner context ID is byte 2 of the record tag. Cross-owner references use `FOREIGN_REFERENCE` records | As heap | As heap | `src/pico_filesystem.cpp:3633-3662`, `choupi/src/jc_handlers/flashmemory.cpp:613-660` |
| Java Card keys | Plaintext byte arrays in the heap | As heap | As heap | `choupi/src/native_key.cpp:97-98,281-283,343-362` |
| SCP03 keyset | Tag `{02,FE,'GPKEYS'}`, 49 B plaintext. **A missing record means the default 40..4F key** | PUT KEY: write and commit a one-record journal group | As heap | `src/scp03.cpp:24-55,511-529` |
| OwnerPIN try counter | Byte field of the PIN record | Durable write outside the transaction (`setField_ByteDurable`) before returning | As heap | `choupi/src/native_owner_pin.cpp:68-112,179-218`, `choupi/src/jc_handlers/flashmemory.cpp:2328-2353` |
| Array identity counter | Tag `{02,FE,'JCVMARRID'}`, reserved in blocks of 64 | Transactional | As heap | `choupi/src/jc_handlers/flashmemory.cpp:75-77,429-447,529-580` |
| SCP03 sequence counter, RNG seed, attack counters | Not present. SCP03 uses a random card challenge and a RAM counter | — | — | `src/scp03.cpp:204,236-239`, `choupi/src/native_random.cpp:192-205` |

**Boot recovery** (`src/choupi_pico2.cpp:334-339`, `src/pico_filesystem.cpp:2921-3012`):

1. Check the firmware bound.
2. Run `cap_store_initialize`.
3. Load the newest valid snapshot and replay its journal. A CRC-valid entry
   that cannot be applied is a FAULT.
4. Fall back to older formats.
5. If nothing restores, report `FAULT` and stop serving APDUs (fail closed).

CAP and registry reconciliation runs at each CCID power-on. If it fails,
LOAD and INSTALL are blocked (`src/ccid_device.cpp:667`,
`src/cap_load.cpp:494-508`).

## 4. Runtime defensive checks (primary barrier)

- **Typed operand stack.** Each word carries a 3-bit kind (primitive,
  reference, int-low, int-high, return address) and an owner byte. Typed
  pops throw SecurityException on mismatch, which blocks reference forging at
  run time (`choupi/src/stack.hpp:76-93`, `choupi/src/stack.cpp:357-678`).
- **Stack bounds.** Frame depth is capped at 64. Frame size is bounded, and
  push/pop are bounded under `JCRE_STACK_OVERFLOW_PROTECTION`
  (`choupi/src/stack.cpp:86,123-128`, `choupi/src/frame.cpp:43-70`).
- **PC.** Operand fetches go through `require_readable`. Method-body bounds
  are mandatory for dynamic packages. Taken branches in dynamic packages must
  land on an instruction start (`choupi/src/jcvm_types/pc_t.hpp:144,205-220`,
  `choupi/src/jc_bytecodes/bc_branching.cpp:40-51`).
- **Heap access.**
  - Null checks, array bounds and element types are checked
    (`choupi/src/heap.cpp:2563-2617`,
    `choupi/src/jc_types/jc_array.cpp:454-492`).
  - Arrays and instances cannot be confused.
- **Firewall (software only).**
  - `pop_Reference` accepts only an owner equal to the current context
    (`0xFF`) or global (`0xFE`) (`choupi/src/stack.cpp:413-419,536-541`).
  - Field tokens must match the receiver's class chain.
  - Uploaded code cannot access ROM-class instance fields.
  - Shareable proxies reject field access
    (`choupi/src/jc_bytecodes/bc_object_field.cpp:43-47,157-186`).
  - Global arrays and temporary entry-point objects cannot be stored in
    fields or statics (`choupi/src/jc_types/jc_instance.cpp:742-745`,
    `choupi/src/jc_types/jc_static.cpp:340`).
- **Native entry (SPEC INV-18).** `impdep1`/`impdep2` throw when the top
  frame's package is dynamic, i.e. 56–63
  (`choupi/src/jc_bytecodes/bc_others.cpp:97-100,139-142`,
  `src/cap_execution_policy.hpp:10-17`).
- **Ownership model.** Object headers have no owner field. References are
  16-bit handles into the current context's heap. Provenance travels with
  the reference: the stack owner byte, per-entry owners in arrays and fields,
  and the persistent record tag. Sibling applets in one package share a
  context and heap storage. The SIO call path is
  `choupi/src/jc_bytecodes/bc_invoke.cpp:1307-1510`.

## 5. Trust boundaries

| # | Boundary | Enforced by |
|---|---|---|
| 1 | USB host → CCID | `ccid_rx::inspect` (`src/ccid_rx_framing.hpp:35-58`), `transfer_fits` (`src/ccid_device.cpp:1549`). **Bypassed by the two BOOTSEL paths (Section 2)** |
| 2 | CCID → APDU | Route classification (`src/ccid_apdu_route.hpp:85-121`), slot and power checks (`src/ccid_device.cpp:702-709`) |
| 3 | Unauthenticated → SCP03 | Without a session, protected INS (D8/E4/E6/E8/F2) get 6982 (`src/ccid_device.cpp:828-834`). With a session: `verifyCommand` and `authorize_ccid_apdu_route` (`src/scp03.cpp:328`, `src/ccid_apdu_route.hpp:123-135`). Applet APDUs never pass through SCP03 |
| 4 | CAP bytes → installed package | `validate_cap_code`, `validate_cap_imports`, import allow-list, CAP view revalidation (Section 1) |
| 5 | Applet → applet | Stack owner tags, SIO proxies, global-object store bans (Section 4) |
| 6 | Applet → native/ROM | impdep guard, ROM-field ban, import allow-list |
| 7 | VM → flash | CRC32 and generation publication. No authentication against deliberate modification |

Pre-authentication entry points reachable by any USB host (fuzzing priority,
plan Step 7):

- the CCID framing and message handlers;
- SELECT;
- GET DATA and GET RESPONSE;
- INITIALIZE UPDATE and EXTERNAL AUTHENTICATE;
- every APDU to a selected applet;
- the CDC line coding;
- the USB reset interface.

## 6. Candidate findings for plan Step 6

None of these is confirmed by a test yet. IDs refer to
`security/requirements.yaml`.

| # | Observation | Requirement IDs |
|---|---|---|
| C1 | Out of current scope (user decision 2026-11-28; recorded as residual risk): unauthenticated BOOTSEL entry over USB allows a full flash read and reflash | HW-09, HW-10, HW-11, CCID-15 |
| C2 | No MPU, no stack guard; the native stack can overflow into the heap | HW-04, HW-06, MEM-*, SEC_INV_014 |
| C3 | SCP03 session survives a C-MAC failure; a failed EXTERNAL AUTHENTICATE keeps the challenge state; no attempt limit. **Confirmed by `tools/test-scp03-failure-vpcd`:** a correctly MACed command after a bad C-MAC returns 9000, and the correct cryptogram after a wrong one returns 9000. **Fixed:** a C-MAC mismatch on a secure-messaging command and a failed EXTERNAL AUTHENTICATE reset the session (`src/scp03.cpp`). Verified on hardware with `tools/test-scp03-failure-physical` (a review found that the first version answered `6D00` on the CCID path; fixed in `src/ccid_device.cpp`). **Limit implemented (GP-03, accepted 2026-11-30):** the `GPFAIL` counter is charged durably before the cryptogram is compared; at 10 failures card management locks and the keyset is erased (`src/scp03.cpp`, `kAuthenticationFailureLimit`, `erase_keyset_of_locked_card`) | GP-03, GP-08, APDU-07 |
| C4 | SCP03 cryptogram and MAC compared with `memcmp` (not constant-time). **Fixed:** `mbedtls_ct_memcmp` (review-only; timing was not measured) | CRY-23, COV-05, GP-08 |
| C5 | Freed secrets not zeroized: transient-array `delete[]`, crypto key `std::vector`s, undo snapshots, CMAC subkeys, operand stack, CCID buffers. **Partly fixed (2026-11-29):** native key/secret temporaries (check-inventory G5); `JCVMArray` storage before `delete[]` (`choupi/src/jcvm_types/jcvmarray.hpp`); transaction before-images and volatile undo records before clearing (`choupi/src/jc_handlers/flashmemory.cpp`). The operand stack is also wiped on frame pop (`choupi/src/stack.cpp`, under `JCRE_CLEAN_STACK`). The CCID rx APDU payload is wiped after each command (`src/ccid_device.cpp`, `choupi_ccid_task`; the header is kept for deferred responses). The CCID tx payload is wiped when the final response's IN transfer completes, and the response chain on each new queue and after its last chunk (`src/short_apdu.hpp`). C5 is closed (`wipe_ccid_payloads` in `src/ccid_device.cpp` also runs on USB driver reset, endpoint recovery and a dropped final response) | SEC_INV_011, SEC_INV_016, CRY-12, TRM-*, CCID-13, MEM-* |
| C6 | Silent rollback to an older snapshot generation when the newest fails CRC, so PIN counters and keys can revert; no anti-rollback counter. **Analysed (2026-11-29), residual risk:** the fallback (`src/pico_filesystem.cpp:1080-1121`) is the correct recovery from a torn snapshot write, because the header is programmed last, so a tear leaves an absent or CRC-failing header and the previous committed state is what SPEC INV-14 allows. Rolling back a committed generation requires post-commit flash corruption, which is physical or flash-manipulation access, out of the current scope (platform lockdown decision). An anti-rollback counter (e.g. in OTP) would belong to platform hardening | SEC_INV_010, TX-*, NVM-* |
| C7 | Quarantine can drop a record from a CRC-valid snapshot. Losing `GPKEYS` silently restores the default 40..4F key. **Analysed (2026-11-29):** `GPKEYS` has a fixed, always-reconstructable tag (`src/scp03.cpp:24-55`), so it is lost only through corruption or a C6 rollback, both out of current scope. **Fail-closed (user decision 2026-11-29):** the `GPPERS` marker is written after the first PUT KEY commit; with the marker present and the keyset missing, `load_keyset` refuses instead of restoring the default key (`src/scp03.cpp`) | SEC_INV_015, GP-01 |
| C8 | `validate_control_flow` was not called at load; untaken edges and Descriptor-free method starts were unverified. **Fixed at LOAD and INSTALL** (check-inventory G4): `validate_cap_control_flow` checks every branch, switch and handler target of every body, untaken edges included. **Residual:** applet restore does not rerun the control-flow pass. Stored applet lookup checks component framing and install header fit, and the runtime checks taken branches. Descriptor-free private method starts lack independent validation | SEC_INV_006, SEC_INV_007, BCV-*, CAP-* |
| C9 | Persistent fields carry no package provenance; sibling applets in one package share heap storage. **By design:** applets of one package share a context (JCRE §6.1.2), so the firewall does not separate them; cross-package isolation relies on the owner tags (Section 4) | SEC_INV_001, SEC_INV_002, FW-* |
| C10 | Static field access from uploaded code to ROM classes not restricted like instance fields (sampled, not exhaustive). **Closed as check-inventory G2:** INSTALL rejects any uploaded reference to a ROM static field | FW-*, SEC_INV_005 |
| C11 | **`OwnerPIN.check` is not implemented natively (SPEC INV-03 violation).** See Section 7 | SPEC INV-03, FLT-04, TX-25, TX-30, AT-46 |

Not inspected in Step 4: native API argument marshalling (`choupi/src/native_*.cpp`,
`choupi/src/jni.cpp`, the generated dispatch header), checkcast, getstatic and
putstatic in full, and the VPCD path. These belong to plan Step 5.

## 7. OwnerPIN implementation (SPEC INV-03)

**`OwnerPIN.check` is not native. This violates SPEC INV-03** ("All Java Card
API behavior … implemented in native C++"). It is a known invariant gap
already tracked as TODO PROFILE-01 (449 concrete Java method bodies remain in
ROM).

- The classic `OwnerPIN` class is ROM Java bytecode compiled from the
  `javacard-api` submodule (`choupi/javacard-sdk/javacard-api`, pinned at
  `ea7259be`, file `src/javacard/framework/OwnerPIN.java`). The submodules are
  not initialized in this worktree. The file was read from the main checkout
  at the same pinned commit.
- `check()` calls `checkPIN()`, whose control flow is Java (lines 209-238):
  1. clear the validated flag;
  2. return if `triesLeft == 0`;
  3. call the native `ownerPinSetTries(triesLeft - 1)`, which is durable and
     outside transactions;
  4. check the length;
  5. call the native constant-time `ownerPinCompare`;
  6. on success, set the validated flag and restore the counter natively.
- Only the primitives are native (`choupi/src/native_owner_pin.cpp:68-135`):
  `ownerPinSetTries`, `ownerPinGetValidated`, `ownerPinSetValidated` and
  `ownerPinCompare`. `reset()`, `resetAndUnblock()`, `update()` and
  `getTriesRemaining()` (which reads the `triesLeft` field) are also Java.
- The `OwnerPINx`/`OwnerPINxImpl` range checks are Java templates injected
  into the ROM build from `tools/java-support/OwnerPINxBase.java` and
  `OwnerPINxImpl.java` (`tools/javacard-support.py:876-885`). This is also
  Java API behavior.
- `OwnerPINxWithPredecrement` is fully native
  (`choupi/src/native_owner_pin.cpp:160-270`).

The security-relevant order is correct as written: the durable decrement
happens before the comparison, and the comparison is constant time. The
violation is where the logic lives. The order is enforced by ROM bytecode
interpreted by the VM, not by native code, so it depends on the interpreter
and on the ROM build. AT-46 and the plan Step 10 tear tests must exercise the
ROM path.
