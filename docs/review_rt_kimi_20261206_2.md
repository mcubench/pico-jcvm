# Dynamic red-team validation of CAP/JCVM findings

**Review execution:** 2026-12-06; report finalized 2026-12-07  
**Companion static review:** `docs/review_rt_kimi_20261206.md`  
**Primary vulnerable product source:** `84c610a3c97fa6e042b8369a0b21b035f1942370`; tracked commit `45474429d022260a8223b73aa654aff0c3b1fd77` changed only `TODO.md` and `progress.md`. Concurrent `bb2de862` (import-cycle fix) and `267569a4` (SIO exception-abort fix) are separate post-baseline controls, not silently folded into vulnerable results.  
**Review type:** bounded dynamic validation on normal ARM firmware, host unit/integration tests, and VPCD. Every uploaded CAP, bytecode stream, and invocation sequence was treated as hostile.

## 1. Executive summary

Dynamic testing confirmed or partially confirmed six of the seven static findings and materially changed the availability assessment:

- **RTK-01 is physically exploitable.** On normal ARM firmware, a library static-field owner error let a service read a client's private byte (`0x5C`) cross-context. The next valid SIO operation succeeded; this was a semantic isolation violation, not a crash.
- **RTK-02 is confirmed for caller-owned global containers, on a pre-fix host build.** Objects created in a transaction and retained through a global `Object[]` survive abort rather than becoming null. A persistent element still returns its original data. The foreign-server retention variant did not get past setup.
- **RTK-03 is confirmed on host/VPCD at current source.** A library-created `T[]` is accepted as an unrelated caller-package `U[]` when both packages use CP operand `0x0008`; cast, store, load, identity, and `instanceof` all succeed.
- **RTK-04 caused seven physical watchdog resets.** Direct arrays, transient factories, `Util` non-atomic copy/fill, and ArrayLogic copy/fill each lost the current APDU under controlled heap pressure. Every tested reset was followed by successful ISD, DF7E, GP GET DATA, applet SELECT, and valid applet operations.
- **RTK-06 caused a physical watchdog reset during LOAD of an 8,192-method CAP.** A small generated control loaded normally. The large image was not published, and ISD/GP service recovered after USB returned.
- **RTK-07 is physically reproducible and persistent on the vulnerable image.** Cycle DELETE returns `6985` for both packages with P2 `00` and `80`, before and after a genuine watchdog reset. Four pairs consume all eight dynamic package IDs; an independent ninth LOAD returns `6A80`. The concurrent fixed image rejects the cycle closer and permits recovery.
- **RTK-05 was not dynamically exercised.** The generated trigger was stopped by a `SecurityException` before the required fresh non-JCRE exception copy was created. The later source fix is therefore not claimed as dynamically validated here.

No native out-of-bounds access, use-after-free, arbitrary native execution, or distinct-victim raw-handle collision was established. The demonstrated impacts are cross-context confidentiality/type/transaction violations, repeatable loss of the current operation through watchdog reset, and persistent package-slot denial on the vulnerable lifecycle implementation.

## 2. Evidence and execution rules

The report distinguishes:

1. **Normal physical ARM:** RP2350 `rp2350-arm-s`, normal `max_crypto`, object deletion enabled, telemetry/profiling/test hooks disabled. Only this evidence supports physical allocation, reset, and recovery conclusions.
2. **Host/VPCD:** used for semantic oracles and parser/lifecycle reachability, not ARM allocator thresholds or physical watchdog behavior.
3. **Diagnostic injection:** used only to exercise selected recovery paths; it is not equivalent to naturally exhausted normal ARM firmware.
4. **Unexecuted or indeterminate cases:** reported explicitly. A controlled Java resource exception is not a native panic; a reboot is not proof of subsequent service; a handle value alone is not a collision with a distinct victim.

Long or stress-shaped runs were bounded to named triggers and stopped once the outcome was known. No immutable CAP fixture changed. Generated sources, CAPs, senders, and scripts remain under `build/`; no Java provider, firmware Java algorithm, product-source fix, or commit was added by this review.

### Normal ARM images

| Use | Source/provenance | Firmware SHA-256 | Evidence |
|---|---|---|---|
| EE11 full VM and physical RTK-01 | vulnerable `84c610a3`, normal `max_crypto` | `24f9ef8a86a0742df65ad88b2b397c08f8dc776e570f799c85e44df46b2f3638` | `artifacts/logs/cycle-choupi-20261206T210601Z.log`: repeated `TEST:PASS choupi_runtime`, `CYCLE:PASS` |
| F42D initial malformed-CAP work | same vulnerable firmware in empty-card package | package `9f0c5c8f68cab0a9fdced9def5cb06522dc8b56bddf297cd3084845ede796814`; firmware `24f9ef8a…3638` | `artifacts/logs/cap-malformed-physical-20261206T212903Z.log` |
| F42D first allocation threshold | normal image with then-uncommitted N2 import-cycle fix; RTK-04/06 code unchanged from baseline | `64142505f1796d4e98353e64935dc1b54aed58972392e173abab300c397c0601` | `artifacts/logs/cycle-choupi-20261206T214013Z.log` |
| F42D generated allocation rungs, high-method run, and fixed cycle controls | `267569a4`, includes N2 and N1 | `8286967e9a8da3effd40307f2435cd66f49d3e93e5d3fa7bbb1c5b33b5eb3d12` | allocation request/recovery logs below; `artifacts/logs/review-no-debug-traces-20261206.log` |
| Final restored F42D | `267569a4`, normal `max_crypto`; workspace dirty only in review documents | `95958ba6af741a96e36a3886b48f3c46a18dcfdd1053e0d760564c6201a69ac6` | `artifacts/logs/cycle-choupi-20261206T230038Z.log`: `TEST:SUMMARY pass=1 fail=0`, `CYCLE:PASS target=choupi firmware=jcvm` |

The matching `8286967e…` empty-card package SHA-256 is `574827a707eac3c60b9e3cba55e073b7305838ff0e1de1e69a8828c8ccb41bc6`. Normal builds record telemetry, profiling, and test hooks OFF and object deletion ON. `tools/fixture-path --verify` passed with `files=93 jcalgtest=1.8.5 api_caps=48` (`artifacts/logs/review-fixtures-20261206.log`).

Tokens were selected by 16-hex chip ID: **EE116F37C7E4A04E** for exploit/lifecycle controls and **F42DD9D07D6D2B07** for allocation/fault work. The exact F42D reader was `Pico 2 CHOUPI CCID [JCVM CCID] (F42DD9D07D6D2B07) 02 00`. USB identity was checked with `PICO_JCVM_HOST_USB_ACCESS=1 lsusb -v -d 2e8a:0009`; all hardware commands used elevated host access. Flashing occasionally received picotool status 249, after which the repository wrapper's CDC-1200 BOOTSEL path loaded, verified, and rebooted successfully. Those recovered flash-access events are not treated as test faults.

A peer's external flash at approximately 21:52 UTC is excluded from fault attribution. Every generated native-reset rung began afterward on the stable `8286967e…` image.

## 3. Result index

| Finding | Dynamic result | Confidence and strongest evidence |
|---|---|---|
| RTK-01 | **Confirmed on physical ARM for library-static private-data read.** Global-`Object[]` variant indeterminate; collision/write not proven. | High: EE11 `8070 -> 71DC9000`, versus secure `71019000`; immediate next valid SIO |
| RTK-02 | **Confirmed on pre-fix VPCD for caller global-container retention.** Foreign-transient/return subcases unexecuted after setup denial. | High for tested global form: abort response `C41F00000003001200009000` |
| RTK-03 | **Confirmed on current host/VPCD for exact cross-package CP collision.** Not run on ARM. | High: `C3039000` after unrelated cast/store/read/instanceof; emitted CP bytes prove same index |
| RTK-04 | **Confirmed on normal ARM: seven watchdog resets across direct/transient/native-scratch paths.** Controlled reserve rejection also measured. | High: transport loss plus DF7E boot increments/watchdog flag and subsequent valid service |
| RTK-05 | **Not dynamically exercised; required fresh copy not reached.** | No dynamic conclusion; zero-valued response fields are setup failure, not a passing fix |
| RTK-06 | **Confirmed on normal ARM for 8,192-method LOAD reset.** Four host structural cases and small ARM control passed. | High: `SCARD_E_NOT_TRANSACTED`, boot `0x89 -> 0x8A`, watchdog flag, recovered ISD/GP |
| RTK-07 | **Confirmed on vulnerable physical ARM: persistent `6985` DELETE deadlock and all-slot exhaustion.** Fixed physical control passes. | High: corrected authenticated DELETEs before/after reset, eight registered cycles, ninth `6A80` |

## 4. RTK-01: physical runtime exploitability

### Library-static owner laundering — confirmed

The unchanged three-package SIO fixture was installed, and a generated exact-reader sender issued the focused instructions on EE11 normal ARM. Full transcript: `artifacts/logs/rtk01-physical-ee11-20261206T214053Z.log`; assets: `build/review-redteam-rtk01/`.

| Command | Physical response | Interpretation |
|---|---|---|
| SELECT client | `9000` | Setup succeeded |
| `8070000000` | **`71DC9000`** | Service obtained the client's private `0x5C` byte. Intended caught-security-denial result: `71019000`. |
| `8075000000` | **`7ADC9000`** | Security check again failed and the byte was exposed; this alone does not prove a distinct victim at the same raw handle. |
| `8076000000` | `7B029000` | Null/visibility failure, not a completed unauthorized service-object write. |
| `8071000000` | `73009000` | Static coherence check failed; service still observed an empty slot. |
| `8010000000` | `45679000` | Next valid cross-context operation succeeded immediately. |

VPCD independently produced `71DC`, `7ADC`, `7B02`, and `7300` (`artifacts/logs/sio-cross-aid-vpcd-20261206T212944Z.log`). The sender recorded `transport_failures=0`; all five fixture AIDs were deleted and verified absent.

This confirms SPEC INV-19 / SEC_INV_001/002 impact on physical ARM. It does not establish memory corruption, a raw-handle collision with a distinct victim, or unauthorized victim-object modification.

### Global-`Object[]` form — indeterminate

The generated fixture in `build/review-redteam-global01/fixture` did establish the intended architecture: the client creates a global `Object[]` and private `byte[]{0x5C}`, library `Registry.globalPut` stores the reference, and the service reads it through `Registry.globalGet`.

The decisive host run returned:

```text
8078000000 -> 7D049000
8010000000 -> 45679000
```

`7D04` is the fixture's unclassified plain `RuntimeException` marker, not the disclosure marker `7DDC` or secure `SecurityException` marker `7D01`. Separate catches distinguished null, class-cast, bounds, array-store, `SecurityException`, and `CardRuntimeException`, but the remaining VM throw site was not localized. Physical execution was therefore skipped. See `artifacts/logs/rtk01-global-vpcd-runner-20261206T2225Z.log` and `artifacts/logs/rtk01-global-vpcd-emulator-20261206T221959Z.log`.

### Neighboring physical controls

`804D -> 6AA09000`, `804E -> 6AB09000`, and `802B -> 6A669000` passed same-context abort and SIO exception-propagation checks. They do not test caller-created global retention or a retained fresh exception across abort and are not used as RTK-02/05 evidence.

## 5. RTK-02 and RTK-05: exact abort oracles

The semantic probes used an independently archived **pre-fix `84c610a3`** emulator, not the concurrently patched shared build:

- emulator SHA-256 `bba2862cbad83000ee9bebf78b3d267740c58c587948baa179244b19cbade3ba`;
- ROM mask SHA-256 `11c60fdf4f383e00545f14ff37de4ef743d469701d72bc75c1e2ccd288f41284`;
- source attribution and build: `artifacts/logs/review-semantics-source-attribution.log`, `artifacts/logs/review-semantics-build-prechange-pc-r5.log`;
- raw oracle transcript: `artifacts/logs/review-semantics-oracles-prefix-diagnostic.log`.

### RTK-02 global-container survival — confirmed

| Command | Response |
|---|---|
| `8020010000` commit control | `C41F00030003111100009000` |
| `8020000000` abort | `C41F00000003001200009000` |

Fields are `[serverSetup, clientSetup, serverPost, localLive, globalArrayNull, globalEntryLive, localUse, globalUse, returnedPersistentUse, returnedTransientUse]`. Live/use bit 0 is the persistent byte array; bit 1 is the CLEAR_ON_RESET transient byte array.

- Setup `1F` proves both caller objects were created, the caller global array was non-null, and both entries were stored.
- Commit has local/global live masks `03` and use masks `11`, proving both variants work before abort.
- Abort nulls caller-local references (`localLive=00`, `localUse=00`) while the global container remains non-null.
- Both global entries remain non-null (`globalEntryLive=03`). The persistent entry still reads length 1 and byte `0x5A` (`globalUse` bit for persistent = `1`). The transient entry's typed access completes, but the combined length/data comparison fails (`2`), so its precise changed field was not isolated.

This proves lack of null-equivalence and continued usability for aborted caller-created objects retained through a caller global container. It does not prove UAF or allocator reuse.

The foreign server setup value `C4` has both store-denial bits set and no successful-store bit. Direct SIO arguments and global-array-loaded handoff were denied, leaving `serverPost=00`. Foreign transient slots and SIO-return retention are **unexecuted**, not passes.

### RTK-05 fresh exception copy — not reached

```text
8030010000 -> 4100000000009000
8030000000 -> 4100000000009000
```

Setup `41` means a `SecurityException` was substituted for the intended VM `ArrayIndexOutOfBoundsException`. No fresh copy was caught or retained in either commit or abort; all root/use bytes are consequently zero. This does not validate or invalidate the missing `noteTransactionAllocation` behavior.

Concurrent commit `267569a4` adds caller transaction registration for the fresh non-JCRE copy in `choupi/src/jc_bytecodes/bc_invoke.cpp`. That fixed source was not used for this pre-fix oracle, and no post-fix exact trigger result is claimed.

### Replay commands

```sh
build/review-redteam-semantics/build-prechange-pc \
  > artifacts/logs/review-semantics-build-prechange-pc-r5.log 2>&1
build/review-redteam-semantics/build-fixture \
  > artifacts/logs/review-semantics-build-fixture-exception-diagnostic.log 2>&1
PICO_JCVM_HOST_USB_ACCESS=1 python3 -I -u \
  build/review-redteam-semantics/run-oracles.py \
  > artifacts/logs/review-semantics-oracles-prefix-diagnostic.log 2>&1
```

## 6. RTK-03: cross-package array component namespace confusion

A generated three-package fixture required no CAP metadata mutation. Library `rtklib.ArrayFactory.create()` allocates `T[]` with library CP operand `0x0008`; caller `rtkattack.AttackApplet` has unrelated `U` at its own CP `0x0008`.

Emitted-byte proof (`artifacts/logs/review-rtk03-cp-proof.log`):

- library CP[8]: internal Classref to `rtklib/T`; `anewarray` encoding `910008`;
- attacker CP[8]: internal Classref to unrelated `rtkattack/U`; `checkcast` encoding `940E0008`, `instanceof` encoding `95000008`;
- same-type control CP[8]: external `rtklib/T`, with the same numeric cast operand.

CAP SHA-256 values:

| CAP | SHA-256 |
|---|---|
| library | `ad3b3a0dac13548e3223600f86d2becf88789e6d091141fe172cbce7dce325f9` |
| attack | `b3d77059dcf70116eb6d72e59b1824a617533ca9264fe5d4e8a16f051950cf0d` |
| same-type control | `1bd458ae1f0b401ce57f5e4d50921a6bb58e135da76dfb795e299fc100631126` |

At `267569a4`, runtime emulator SHA-256 `aeb1e5172d3978731e8ae30d463c30896e9cf51f312240768cc70699537b3455`, the exact responses in `artifacts/logs/review-rtk03-vpcd.log` were:

```text
SELECT same-type control -> 9000
8030000000              -> 5E029000
SELECT attack           -> 9000
8030000000              -> C3039000
RTK03:REPRODUCED T[] allocated with library CP[8] was accepted as caller U[] with the same CP[8]
```

`C303` is emitted only after nonnull check, cast to `U[]`, `new U()`, element store, element load/identity check, and `instanceof U` all complete. Neither `ClassCastException` nor `ArrayStoreException` occurred.

The third-package same-type positive control failed earlier with `5E02`, its stage-2 `SecurityException` marker at cross-package `checkcast`. That separate control failure is not hidden and is not replaced with a generic same-CAP result. It does not negate the decisive unrelated-type execution, but it limits comparison of intended same-type cross-package behavior. No physical ARM run was performed.

Replay:

```sh
bash build/review-redteam-rtk03/build-fixture.sh \
  > artifacts/logs/review-rtk03-build-fixture.log 2>&1
python3 -I build/review-redteam-rtk03/inspect_cap.py \
  > artifacts/logs/review-rtk03-cp-proof.log 2>&1
PICO_JCVM_HOST_USB_ACCESS=1 python3 -I -u \
  build/review-redteam-rtk03/run_vpcd.py \
  > artifacts/logs/review-rtk03-vpcd.log 2>&1
```

## 7. RTK-04: measured ARM allocation thresholds and resets

### Controlled Java reserve rejection

The unchanged transaction probe was run on `64142505…` before the generated native-reset rungs. Log: `artifacts/logs/review-allocation-transaction-reserve-F42D.log`.

| Stage | Raw result | Decoded result |
|---|---|---|
| Before transient loop | `00027BD8` | 162,776 bytes reported available |
| INS 111 transient 1 KiB loop | `007E000500004298` | 126 successful arrays, reason 5 (`NO_RESOURCE`), **17,048** bytes available |
| After clear/GC query | `00026A60` | 158,304 bytes available |
| Valid INS 40 | `01` + `9000` | Subsequent applet operation succeeded |
| SELECT ISD / GP GET DATA | `9000` | Card-manager service succeeded |

The boot count did not change. Aggregate backing bytes were 129,024; the 145,728-byte free-memory decrease includes containers, metadata, and runtime effects and is not a per-array allocator cost. This rung is controlled Java rejection, not native panic.

A separate direct-array control left 16,208 bytes free: `new byte[32767]` returned reason 5 with SW `9000`, with no reset. `new byte[16384]` succeeded without pressure (`artifacts/logs/review-allocation-direct-byte-apdu-F42D.log`).

### Native-allocation watchdog resets

The generated CAP `build/review-redteam-allocation/AllocationProbe-v2.cap` has SHA-256 `e9e85731f1680e97f3c4c9670093e5cf6b664e38ec63f936d8a6d4c5d7743fea`. Source is `build/review-redteam-allocation/src/allocprobe/AllocationProbe.java`.

Pressure commands were:

- generated scratch setup, two persistent `byte[32767]` arrays plus a one-byte transient pattern: `80000A00027FFF00`;
- full reserve pressure: `80000B0002000000`;
- 132-array pressure: `80000B0002008400`.

All following reset rungs used stable normal firmware `8286967e…`. “Free” is the last separate query before the destructive request, when available; it is aggregate `fordblks + heap gap`, not a contiguous-allocation guarantee.

| Trigger APDU | Free before | Immediate result | DF7E boot/flag evidence | Request/recovery log prefix under `artifacts/logs/` |
|---|---:|---|---|---|
| Direct `new byte[32767]`: `80000100027FFF00`, after 132 pressure arrays | 17,752 | Transmit stalled to bounded timeout | `0x82 -> 0x83`, flags `00 -> 01` | `review-allocation-direct-byte-132-{apdu,recovery}-F42D.log` |
| Direct `new Object[8192]`: `8000010302200000`, after 132 pressure arrays | 18,848 | Transmit stalled to bounded timeout | `0x83 -> 0x84`, watchdog | `review-allocation-direct-reference-{apdu,recovery}-F42D.log` |
| `JCSystem.makeTransientByteArray(32767)`: `80000201027FFF00`, full pressure | 17,528 | Transmit stalled to bounded timeout | `0x84 -> 0x85`, watchdog | `review-allocation-transient-factory-{apdu,recovery}-F42D.log` |
| Persistent `Util.arrayCopyNonAtomic`: `80001400027FFF00` | 14,448 | Transmit stalled to bounded timeout | `0x85 -> 0x86`, watchdog | `review-allocation-util-copy-{apdu,recovery-cleanup}-F42D.log` |
| Persistent `Util.arrayFillNonAtomic`: `80001500027FFF00` | 17,088 | `SCARD_E_NOT_TRANSACTED` after 15,008 ms | `0x86 -> 0x87`, watchdog | `review-allocation-util-fill-{apdu,recovery-cleanup}-F42D.log` |
| `ArrayLogic.arrayCopyRepack`: `80001600027FFF00` | 17,088 | `SCARD_E_NOT_TRANSACTED` after 15,011 ms | `0x87 -> 0x88`, watchdog | `review-allocation-arraylogic-copy-{apdu,recovery-cleanup}-F42D.log` |
| `ArrayLogic.arrayFillGeneric`: `80001700027FFF00` | 17,088 | `SCARD_E_NOT_TRANSACTED` after 15,010 ms | `0x88 -> 0x89`, watchdog | `review-allocation-arraylogic-fill-{apdu,recovery-cleanup}-F42D.log` |

After every reset, a fresh PC/SC connection completed all of:

1. ISD SELECT, expected FCI and `9000`;
2. DF7E read, showing the incremented boot count and watchdog flag;
3. GP GET DATA, expected CPLC and `9000`;
4. generated-applet SELECT, `9000`;
5. valid memory query, `9000`.

These runs dynamically confirm the static panic-path availability impact at the CAP/native boundary. No serial `PANIC`/`Out of memory` line is claimed: bounded serial capture contained routine `CHOUPI:STATUS` and `TEST:PASS` records only. The dynamic proof is the exact request, transport loss, watchdog/boot increment, and later valid service, interpreted together with the statically established unscoped allocation policy.

The results do **not** establish a maximum safe size or an exact free-byte threshold. Rejection at 16,208 bytes free and reset at 17,752 bytes free are boundary observations under different states, not a binary-searched cutoff. Direct short/int arrays, other transient element types, non-atomic ArrayLogic variants, and exact per-size thresholds were not run after the common reset mechanism had been established.

Sender form:

```sh
PICO_JCVM_HOST_USB_ACCESS=1 tools/env java \
  -cp build/review-redteam-allocation/classes ApduTimer \
  'Pico 2 CHOUPI CCID [JCVM CCID] (F42DD9D07D6D2B07) 02 00' \
  SELECT_ALLOC=00A4040008A00000006203F00100 LABEL=APDU
```

Final generated-allocation cleanup deleted package `A00000006203F0` and applet/package state; `review-allocation-final-gp-list-F42D.log` listed ISD only, both generated/transaction applet SELECTs returned `6A82`, and ISD/GP health remained valid.

## 8. RTK-06: high-method CAP validation exhaustion

### Generated input and host reachability

`build/rtk-06/generate.py` appends valid three-byte method headers/bodies (`00 00 7A`) and one distinct internal static-method CP entry per method, updates component and Directory sizes, omits Descriptor consistently, and reparses the result. For N=8192 it verifies CP count 8,222 and 8,192 distinct starts at offsets 565–25,138 in steps of three, each decoding to a valid `return`.

| Input | Size | SHA-256 |
|---|---:|---|
| `build/rtk-06/methods-0.bin` | 984 | `8a0c0f5b9c81063db91f8d2fcdf82464aacdb713a0c4e2a2f5eff0166d9b031b` |
| `build/rtk-06/methods-8192.bin` | 58,328 | `ad916bcb305101be28be2c324211ce871a6ca782f5c6059a3279a05f8b5b9630` |

At `267569a4`, `artifacts/logs/rtk-06-vpcd.log` ran N=0 and N=8192, LOAD-only and LOAD+INSTALL, with 60-second APDU bounds. Every final LOAD/INSTALL returned `9000`; package/applet GET STATUS and writer SELECT succeeded, and each emulator exited zero. Summary: `RTK06:SUMMARY cases=4 failures=0 evidence=host-structural-only`. This validates input shape and host reachability, not host OOM.

### Physical reset and recovery

On normal ARM `8286967e…`, the small image loaded with `9000` and was deleted successfully. Loading the 8,192-method image ended in `SCARD_E_NOT_TRANSACTED`; the loader exited 1. The immediate reconnect attempt occurred before USB had returned and failed with `SCARD_E_READER_UNAVAILABLE`; after the token re-enumerated, the independent recovery run showed:

```text
SELECT ISD     -> 6F0A8408A0000001510000009000
HEALTH_AFTER   -> DF7E2602010000008A000100...9000
GP GET DATA    -> 6618731606072A864886FC6B01640B06092A864886FC6B0403609000
GP list        -> ISD only
```

F42D boot count increased `0x89 -> 0x8A`, watchdog flag was 1, and no high-method package was registered. Logs: `artifacts/logs/rtk06-physical-F42D.log` and `artifacts/logs/rtk06-physical-recovery-F42D.log`.

A serial-capture attempt used unsupported `tools/monitor --chipid` syntax and collected no serial evidence. It is not used to infer a panic string. The validated physical result is watchdog reset during large-CAP LOAD followed by subsequent valid GP service.

Physical LOAD command form:

```sh
PICO_JCVM_HOST_USB_ACCESS=1 tools/env java \
  -cp build/cap-malformed-physical/classes:.local-toolchain/globalplatformpro/tool/target/gp.jar \
  RawLoadCodeProbe \
  'Pico 2 CHOUPI CCID [JCVM CCID] (F42DD9D07D6D2B07) 02 00' \
  A000000151000005 9000 build/rtk-06/methods-8192.bin
```

No exact minimum method count was searched, and physical INSTALL was not separately tested after LOAD already demonstrated the admission-time reset. The mechanism is allocation-driven availability loss, not a bitmap OOB or parser-memory-corruption claim.

## 9. RTK-07: vulnerable lifecycle failure and fixed recovery

### Generated inputs

`build/rtk-07/generate.py` generated minimal interface-only packages in which A imports B and B imports A. Each pair image is 123 bytes; the independent package is 122 bytes.

| Image | SHA-256 |
|---|---|
| `pair01-A.bin` | `dec1a5cb1e275912d9233f8e9dcdba92f564523797a9d938a987e3819a6833b1` |
| `pair01-B.bin` | `0e51c98052c00a04485a0ba2382b990a44b99d6c43ac0d89c568ae6ce495e038` |
| `pair02-A.bin` | `b14738e9fc05bc9db5ccf6e42bd818f0865d6c6f8eaf390159e07098d7300388` |
| `pair02-B.bin` | `f919bc1ee32c4bb3a7a1b2f1b28c7170189d445d1ea4a9aeb3f1adf2d0ea44bf` |
| `pair03-A.bin` | `feb6ba622c188449b83e8aaed95e33cd8dea73de60393d7e736cdc802c0a2ecb` |
| `pair03-B.bin` | `8e8073430e232cb078dad3e8e4f4772abbc275d6ab15db09d7c9d3717aa728a3` |
| `pair04-A.bin` | `7986e7c879834f4d04d3478566ccc04a5a50bf9ed05fe8023a2bfd47066ded7d` |
| `pair04-B.bin` | `5e30f1705c630e454f3d388f2d3f4ba1949bf33ddaa299feefc23325d8d356ba` |
| `ninth.bin` | `5ad551f94461ade95458835ccf1cbc0c39585a2e7177913367919342fcb7a027` |

The generated physical DELETE sender is `build/review-redteam-rtk07-physical/RawDeleteProbe.java`, SHA-256 `0c0c8090fcb1a77470983260bbe35434c868fd3fa8b9be0a851198ff37a22009`. It opens authenticated SCP03 and sends `80 E4 00 P2` with data `4F <AID-length> <AID>`.

An earlier generated sender omitted the `4F` tag; its uniform `6A80` DELETE responses were invalid harness output. Those transcripts are excluded from every finding below. The corrected sender was first checked on the fixed image: present-package DELETE returned `9000`, absent-package DELETE returned `6A88`.

### Vulnerable physical cycle deadlock

On vulnerable firmware `24f9ef8a…`, both pair01 LOADs returned `9000`. Corrected physical results in `artifacts/logs/rtk07-physical-corrected-one-pair-F42D.log`:

| Target | P2=00 | P2=80 |
|---|---|---|
| A `A000000151070101` | **`6985`** | **`6985`** |
| B `A000000151070102` | **`6985`** | **`6985`** |

Both packages remained `LOADED`; `transport_failures=0`; ISD SELECT, DF7E, and GP GET DATA stayed valid.

A known RTK-06 high-method LOAD then caused a genuine watchdog reset. After recovery, boot count had advanced `0x8E -> 0x8F`, flags showed watchdog, both packages remained registered, and all four DELETE variants again returned `6985`. Evidence:

- `artifacts/logs/rtk07-physical-corrected-reset-trigger-F42D.log`;
- `artifacts/logs/rtk07-physical-corrected-after-reset-F42D.log`.

This establishes reset persistence, not merely same-session dependency state.

### Four pairs and independent ninth package

Pairs 02, 03, and 04 then loaded successfully, filling dynamic package IDs 56–63 with four disjoint undeletable cycles. The independent ninth LOAD returned **`6A80`**. Final GP GET STATUS listed all eight cycle packages and no ninth package; ISD SELECT and GP GET DATA returned `9000` without another reset.

Evidence: `artifacts/logs/rtk07-physical-corrected-capacity-F42D.log`. The `RAW_LOAD:FAIL` line for the ninth file reflects its comparison against expected `9000`; the security result is the observed `6A80`, not a harness or firmware crash.

This confirms persistent resource-lifecycle denial under SPEC INV-11/28 and SEC_INV_017/019. Ordinary finite capacity alone is not the defect; the inability to reclaim any cycle member through either supported DELETE mode is.

### Fixed host and physical controls

At `267569a4`, host log `artifacts/logs/rtk-07-vpcd.log` shows A LOAD `9000`, cycle-closing B LOAD `6A80`, A DELETE `9000`, absent-package DELETEs `6A88`, empty registry after emulator restart, and independent LOAD/DELETE `9000`.

The complete physical fixed control in `artifacts/logs/rtk07-physical-final-fixed-control-F42D.log` returned:

```text
A LOAD             9000
B cycle-closing LOAD 6A80
A DELETE P2=00     9000
A DELETE P2=80     6A88
B DELETE P2=00     6A88
B DELETE P2=80     6A88
independent LOAD   9000
independent DELETE 9000
final GP list      ISD only
RTK07:FINAL_FIXED_STATUS status=0
```

F42D was restored from the fixed empty-card package (`artifacts/logs/rtk07-physical-final-restore-fixed-F42D.log`), cleaned by this control, and then passed the final full runtime cycle. Final health log `artifacts/logs/review-final-health-F42D.log` shows ISD SELECT `9000`, GP GET DATA `9000`, and ISD-only registry. EE11's review fixtures were already removed. Both tokens were released to the peer session.

## 10. Existing physical and host controls

### Normal ARM transaction and SIO suites

`artifacts/logs/sio-cross-aid-physical-20261206T212905Z.log` passed cross-AID dispatch, private/global-array firewall neighbors, foreign retention/GC, reset/delete/reinstall invalidation, integer arguments, exception unwind, and cleanup. It did not issue the focused RTK-01 instructions.

`artifacts/logs/jcsystem-transaction-physical-20261206T213008Z.log` reported `TEST:SUMMARY pass=42 fail=0`, including field rollback/commit, allocation abort, global arrays, array typing, `select()` behavior, CCID reconnect persistence, and next-APDU controls. It does not contain the newly generated caller-global abort sequence.

### Malformed CAP rejection and recovery

`artifacts/logs/cap-malformed-physical-20261206T212903Z.log` passed 31 malformed LOAD cases, three accepted-then-faulting runtime cases, and a final valid LOAD. After each controlled runtime failure, SELECT ISD, applet reselection, and GP GET DATA succeeded. Summaries: `RAW_LOAD:SUMMARY files=31 fail=0`, `RAW_RUN:SUMMARY files=3 fail=0`, `CAP_MALFORMED_PHYSICAL:PASS`. These are same-session later-command results; no allocator panic or reboot is inferred.

### Focused host controls

`artifacts/logs/review-host-controls-20261206.log` contains fresh passing results:

- RMI registry/ownership/global-reference/lifecycle checks;
- transient-allocation backing limit, negative length, rejected allocation, and handle exhaustion in both integer configurations;
- stack/frame guards: `TEST:SUMMARY pass=8 fail=0`;
- CAP parser framing: `checks=4225 fuzz_inputs=100000 corpus_files=48`;
- instruction boundaries: 23 named checks plus 100,000 malformed inputs;
- method-body bounds: 11 checks.

These reduce unrelated parser/frame explanations for the semantic findings but do not provide ARM allocation evidence.

`tools/test-review-regressions` returned `checks=8 xpass=2` and exit 1 because two expected-failing tests now passed (`cap-package-method-ref`, `stack-frame-guards`). XPASS is a harness expectation mismatch, not a product failure.

### Synthetic tear, injection, and restart controls

| Control | Observed result | Log |
|---|---|---|
| `./tools/test-rp2350-fs-overlay` | `TEST:SUMMARY fail=0`; five expected `FAULT FS snapshot unavailable` lines belong to passing fail-closed negative cases | `artifacts/logs/review-recovery-rp2350-fs-overlay-20261206T214623Z.log` |
| `./tools/test-persistent-transaction` | `TEST:SUMMARY fail=0` | `artifacts/logs/review-recovery-persistent-transaction-20261206T214649Z.log` |
| `./tools/test-frame-alloc-injection-vpcd` | Injected `6F00`; 64 frames returned `3F9000`, 65th `6F00`, 64 usable again; `pass=3 fail=0` | `artifacts/logs/review-recovery-frame-alloc-injection-vpcd-20261206T214711Z.log` |
| `./tools/test-vpcd-persistence` | `pass=4 fail=0`, `pass=43 fail=0`, `PERSISTENCE:PASS emulator_process_restart gc_rounds=4` | `artifacts/logs/review-recovery-vpcd-persistence-20261206T215026Z.log` |

These cover their modeled paths only. Emulator process restart is not CCID reconnect, watchdog reset, or native allocator panic.

## 11. Post-fault recovery matrix

| Event | Immediate outcome | Subsequent valid service | Persistent effect |
|---|---|---|---|
| RTK-01 private-byte disclosure | Controlled malicious response, no reset | Next SIO `45679000` | None measured; fixtures deleted |
| Transaction reserve rejection | Java reason 5 | INS 40, ISD SELECT, GP GET DATA | Memory recoverable after clear/GC |
| Seven RTK-04 native-allocation rungs | Lost APDU, watchdog reset | ISD, DF7E, GP GET DATA, applet SELECT and valid query after every reset | Generated objects cleaned; no corruption asserted |
| RTK-06 8,192-method LOAD | `SCARD_E_NOT_TRANSACTED`, watchdog `0x89 -> 0x8A` | ISD SELECT and GP GET DATA/list after USB return | Large package not published |
| Vulnerable RTK-07 cycle plus watchdog reset | Watchdog `0x8E -> 0x8F` | ISD/GP service returned | A/B remained registered; all DELETE modes still `6985` |
| Four RTK-07 cycle pairs | No reset | ISD/GP `9000` | All eight slots occupied; independent ninth `6A80`; storage reflash used for recovery |
| Fixed RTK-07 sequence | Cycle closer `6A80`, no reset | Remaining A deleted; independent LOAD/DELETE passed | Final ISD-only clean state |
| Malformed runtime CAPs | Controlled status | ISD/applet SELECT and GP GET DATA | Valid LOAD afterward |
| Transaction CCID reconnect | 42-case suite passed | Suite continued after reconnect | Persistence checks passed; not physical USB power removal |
| Host allocation injection | Injected `6F00` | Frame capacity restored | Injection-specific only |

The normal ARM watchdog reliably restored card-manager and tested applet service after the reproduced native-allocation events. That recovery does not make the defect benign: the current operation is lost and the CAP can repeat the reset. RTK-07 differs materially because watchdog reset does not reclaim its persistent package slots.

## 12. Remaining limitations and unexecuted paths

1. RTK-01 global-`Object[]` read ended in unclassified `7D04`; no physical run or source localization was done. No distinct-victim collision or unauthorized victim-object write was proven.
2. RTK-02 foreign transient/return retention was blocked during setup. The confirmed global-container result is pre-fix host evidence, not physical ARM evidence, and transient data difference was not reduced to a specific field. GC/reuse UAF was not tested.
3. RTK-03 was host-only; its same-type cross-package control failed separately with `5E02`. No raw native pointer confusion is claimed.
4. RTK-04 did not binary-search exact thresholds or cover every array element type and non-atomic ArrayLogic variant. Aggregate free RAM is not contiguous-memory proof. No serial panic string was captured.
5. RTK-05's required fresh exception-copy trigger was not reached. Neither vulnerable retention nor the concurrent fix has an exact dynamic pass/fail result here.
6. RTK-06 did not find a minimum method count or separately test physical INSTALL after the physical LOAD reset. Host LOAD+INSTALL success is structural reachability only.
7. RTK-07 longer cycles, external incoming dependents, installed instances/live proxies, and graph-aware deletion alternatives were not tested. The concurrent cycle-rejection fix was validated for the generated two-package cycle, not those broader lifecycle cases.
8. No claim is made that the concurrent RTK-05/RTK-07 commits constitute a complete security fix disposition; the independent reviewer or user owns status. This review made no product-source changes.

### Invariant impact confirmed by this dynamic pass

- **INV-14 / SEC_INV_005:** RTK-02 global-container abort survival violate null-equivalence. RTK-05 remains dynamically unresolved.
- **INV-18 / SEC_INV_018:** RTK-03 demonstrates incorrect runtime type resolution for hostile valid CAPs; RTK-06 demonstrates unsafe admission-time resource handling.
- **INV-19 / SEC_INV_001/002:** RTK-01 demonstrates physical cross-applet private-data exposure.
- **INV-22 / SEC_INV_017:** RTK-04 and RTK-06 cause native watchdog reset rather than controlled malformed/resource rejection. Subsequent valid service was explicitly tested.
- **INV-11 and INV-28 / SEC_INV_017/019:** vulnerable RTK-07 causes persistent unreclaimable occupation of all eight dynamic package IDs.
- **Normal-build requirements INV-24/27:** allocation/reset and lifecycle evidence used normal `max_crypto`, deletion ON, diagnostics OFF; the final exact UF2 passed the repeated ARM runtime gate.

Hazard3 RISC-V was not built, executed, or used as a gate. BOOTSEL was used only by the repository's supported flash recovery flow; OTP, boot security, partition tables, and machine configuration were not changed.
