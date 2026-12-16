# Pico JCVM functional architecture

[System](#1-what-runs-where) · [Build](#6-constructing-and-deploying-the-image) · [Transport](#7-from-a-transfer-to-an-apdu) · [Loader](#9-turning-cap-bytes-into-an-application) · [VM](#10-executing-a-method) · [Objects](#12-objects-references-and-reclamation) · [Storage](#15-persistent-storage-and-transactions) · [Flows](#17-end-to-end-navigation) · [Evidence](#20-functional-verification-and-traceability) · [Change guide](#23-implementation-navigation-and-consistency-review)

## 1. What runs where

A PC sees a USB smart-card reader with a card already inserted. Both ends of the reader-to-card boundary live on the Pico. GlobalPlatformPro can install an application, then a different PC/SC client can select it and exchange APDUs. The installed program consists of Java Card instructions and package metadata. The Cortex-M33 runs the C++ interpreter, framework and cryptographic implementations. Replacing an applet changes card storage. Changing the native API surface requires regenerating and building firmware.

Three questions help locate a behavior. **Who received the command?** The CCID handler can complete it without entering the VM. **Which identity is being used?** A package, an installable module, a registered instance and a current execution context serve different purposes. **Which lifetime applies?** An invocation, a selection, a powered session and a committed flash record end at different boundaries.

```mermaid
flowchart LR
  GP[GlobalPlatformPro] --> PC[OS PC/SC]
  Client[Applet client] --> PC
  PC --> USB[TinyUSB and CCID]
  subgraph Pico
    USB --> M[Manager and CAP store]
    USB --> J[Selection and delivery]
    M --> J
    J --> VM[Interpreter]
    VM --> ROM[ROM bridge and native APIs]
    VM --> O[Objects and filesystem]
    ROM --> O
    M --> O
  end
```

## 2. Reading the evidence

R = `f93a9485227aa1ab06da52c4fae889ed24fc5b24`. All source ranges are inclusive at R. `S/` expands to `src/` and `J/` to `choupi/src/`. Use `git show R:path` with those substitutions. Names alongside ranges identify the code to recheck after movement. Unless marked measured or tested, descriptions below are source observations. Consequences described as inferences are engineering interpretations. [Progress and reproducibility](FUNCTIONAL_ARCHITECTURE_PROGRESS.md) records the analysis boundary.

[Product invariants](../SPEC.md) govern scope. [Agent instructions](../AGENTS.md) refine persistence and acceptance. [SEC_SPEC](../SEC_SPEC.md) uses a separate namespace and defers to the product specification. [Security architecture](SECURITY_ARCHITECTURE.md) (SA below) pins `c4f12bcfbfad4ae35f3cec76d8b72823bbc53a39`. The diff through R changes documentation and tracking only. SA first appeared at `05946e13`. See §23 for working-copy corrections. [Firmware overview](FIRMWARE_JCVM_ARCHITECTURE.md) is a shorter introduction.

## 3. Compatibility contract

The target is Java Card Classic 3.0.5 with CAP 2.1/2.2, plus mappable 2.3 content and selected 3.2 preview APIs. CAP version, imported package version, ROM member availability and selected algorithm are four separate questions. A readable archive can still lack a resolvable import, and a callable factory can reject an algorithm. [Declared profile](supported-profile.md) maintains the capability tables. The external contracts used here are Java Card VM, Runtime Environment and API, ISO 7816 command/response conventions, USB CCID and a GlobalPlatform SCP03 management subset. No complete revision-wide GP or ISO conformance is inferred. This is an educational card with a public initial management key (INV-12).

**Development dependencies.** The pins in [security plan §1](../security/SECURITY_ARCHITECTURE_PLAN.md) match R, including the nested Java Card SDK and ROM generators. The observed local SDK at `079c6f390236` contains Mbed TLS `0bebf8b8c7f0` and TinyUSB `86ad6e56c170`. Vendored mlkem-native `438f0da19dc3` and mldsa-native `d2149e63337e` are selected through project configuration. Local toolchain observations do not establish which SDK built every archived image.

## 4. Component boundaries

The layers in §1 are responsibilities within one image. CCID owns both endpoint state and management dispatch. The C interfaces in `S/vm_lifecycle.h:10–24 runtime_install_method, choupi_vm_restore_applet` and `S/vm_filesystem.h:10–18 fs_sync, fs_commit_tag` cross the board/runtime boundary. The runtime shares package views, contexts and object storage between interpreter and native code. The flash implementation participates in lifecycle completion, so a successful Java return alone cannot establish installation. Follow §§5–6 for construction, §§7–10 for delivery to instructions, §§11–15 for state and services, and §§16–23 for event traces, evidence and change guidance.


## 5. From reset to a working reader

```mermaid
sequenceDiagram
 participant B as SDK and main
 participant A as main_arm
 participant F as fs_init
 participant U as USB and CCID
 B->>A: ARM entry
 A->>U: stdio_init_all and bounded service
 A->>F: Open store and reconcile lifecycle
 alt storage error
   A->>A: Report failure and stop
 else ready
   A->>A: Native self tests and watchdog
   loop main loop
     A->>U: Service events and pending work
     A->>A: LED and watchdog
   end
 end
```

`J/main.cpp:101–117 main` selects `main_pc` only under PC_VERSION. The ARM target explicitly links `S/choupi_pico2.cpp` alongside that file (`CMakeLists.txt:263–280`). The similarly named `J/main_arm.cpp` is a misleading place to change this board. Board selection and SDK startup supply the clock and device initialization environment (`tools/build:138–160`). `CMakeLists.txt:3–8` defaults to pico2 and a reported 2 MiB. In the observed Pico SDK, `src/rp2_common/pico_runtime_init/runtime_init_clocks.c:32–150 runtime_init_clocks` sets up PLL-derived system and USB clocks, selects the system source for peripherals and starts ticks. `src/rp2350/hardware_regs/include/hardware/platform_defs.h:116–140` defaults to 150 MHz system and 48 MHz USB. These are SDK defaults, not measured frequencies. The SDK’s interrupt background USB task is disabled. The application supplies composite descriptors while retaining CDC stdio (`CMakeLists.txt:438–450`). That leaves one context driving endpoint operations even when native computations cooperate with USB.

`S/choupi_pico2.cpp:327–460 main_arm` examines watchdog scratch state, records the boot, starts USB without waiting for a serial terminal in normal mode, and opens storage (§15). A nonzero `fs_init` prints TEST:FAIL and loops. Otherwise the self-test mask names disabled AES, SHA256, RNG, RSA and EC families. A reported FAULT fails validation even though the loop can run. The watchdog is requested with 15,000 ms. The loop services USB, CCID, LED and watchdog. `S/usb_task_budget.hpp:9–15 service_usb_task` asks TinyUSB to consume at most eight events per service point. Extra events wait in its FIFO. This bounds one polling opportunity, **not** APDU latency. During computation see §14. No generic OS shutdown drains Java state. Durability depends on explicit boundaries (§15).

## 6. Constructing and deploying the image

```mermaid
flowchart LR
  Config[Profile JSON] --> G[Support generator]
  API[SDK Java API] --> H[Host ROM build]
  G --> H
  H --> T[JNI and token metadata]
  H --> F[Extract ROM record chain]
  T --> A[ARM compile and link]
  F --> A
  G --> A
  SDK[SDK and selected libraries] --> A
  A --> D[Development UF2]
  D --> E[Empty-card packager]
```

1. `tools/javacard-support.py:306–462 validate_capabilities, load_config` chooses one named map, default baseline. These are explicit selections. Counting literal true entries among 183 JSON entries per profile at R gives minimal 0, base 10, no_aes 10, baseline 15, symm_crypto 46, symm_crypto_ctr 48, asymm_crypto 147 and max_crypto 178. These counts describe flags, not algorithms. For example base enables AES-128 keys while no_aes disables them. Even max_crypto has exclusions.
2. `tools/build:95–137` checks generation inputs and invokes `tools/build-pc --rommask-only` when stale. `tools/build-pc:75–139` builds API/token inputs, checks PQC tokens, builds the ROM, extracts metadata and hashes generated files. The Java sources and host conversion utilities are build inputs. The installed applet comes separately from a Java Card converter's CAP via GPPro. Tests use unchanged pins (§20).
3. `CMakeLists.txt:238–280 choupi_romfs, pico2_choupi` extracts the ROM record chain from the larger host flash image, embeds it via `S/choupi_rommask.S.in` and links platform, runtime and interpreter. Source gates at 325–436 select PQC, Mbed TLS modules, Pico SHA, diagnostics and deletion. The separation saves target flash but requires keeping generated tables synchronized with both SDK and dispatch. `pico_add_extra_outputs` (452) supplies deployable formats.
4. `tools/build:138–221` configures Pico 2, builds targets and records source, selection, JNI, ROM and image identities. Use `./tools/build arm --profile max_crypto`. Normal requires deletion on and telemetry, profiling and test hooks off. Any such instrumentation or disabled deletion is diagnostic. Compare the effective flags and generated manifest, then identify the actual flashed UF2 by SHA-256, CPLC source, chip and reader. Smoke targets lack this full path.
5. A development `tools/cycle choupi` preserves storage. `tools/package-empty-card-uf2:28–70` validates container, family and firmware addresses and adds FF-filled storage blocks. Flashing that package **replaces installed state**. Acceptance starts with only the issuer security domain (ISD). Hardware selection and deployment follow [AGENTS](../AGENTS.md).

The host executable reuses runtime sources but `J/vpcd_session.cpp:41–81,95–268 Session::handle_message, disconnect` uses reader messages, callbacks and vectors. An ATR probe and disconnect there cannot demonstrate USB timing, endpoint completion or physical flash behavior. The PC overlay can exercise storage algorithms separately. Hazard3 and the uninitialized STM32 dependency are outside this target. See SA §§2–3.

## 7. From a transfer to an APDU

```mermaid
sequenceDiagram
 participant H as PC/SC
 participant D as CCID driver
 participant R as process_message
 participant V as VM or manager
 H->>D: XfrBlock in USB packets
 D->>D: Accumulate header and declared payload
 D->>R: Complete message
 R->>R: Slot, power, CLA, selection and pending response
 R->>V: Dispatch command
 opt Long operation
   V-->>D: Cooperative progress
   D-->>H: CCID time extension
 end
 V-->>R: Response bytes and status
 R->>D: Submit final DataBlock
 D-->>H: IN transfer and optional zero-length packet
```

**Transport.** `S/ccid_device.cpp:47–108,2012–2048 kConfiguration, usbd_app_driver_get_cb` describes the composite device. The descriptor advertises CCID 1.10 with APDU-level short and extended exchange. Interface 2 uses bulk OUT 03 and IN 83 hex alongside CDC and a reset interface. The ATR is 3B 80 01 81. A 64-byte endpoint packet can be a fragment. `S/ccid_rx_framing.hpp:24–58 next_transfer_size, inspect` waits for a ten-byte header and compares the little-endian payload length with available space. `S/ccid_device.cpp:346–410,1586–1781 driver_open, driver_xfer, try_queue_out` posts receive space, accumulates fragments and handles completion and rearming. A failed transfer or bad slot is a reader-level event. A card status word belongs inside a successful data transfer. XfrBlock rejects nonzero level parameters at bytes 8–9 (803–820). The receive budget is 10 + 9 + 1,022 bytes. The response has room for 1,022 data bytes, two status bytes and ten CCID bytes.

**Routing.** `process_message` (751–858) handles power on (62), off (63), status (65) and transfer (6F). Power operations drop selected and session state. Bulk Abort (72, 1490–1502) returns slot status. Do not infer cancellation of arbitrary executing code. `S/ccid_apdu_route.hpp:58–156 route_ccid_xfr_block, route_ccid_apdu` orders decisions as follows.

| Condition | Destination or result |
|---|---|
| Wrong slot, missing command or unpowered | Reader/invalid route before applet handling |
| Invalid CLA, interindustry nonbasic channel, interindustry chaining | Respectively 6E00, 6881, 6884. There is one current selection and no per-channel registry |
| Default or explicit ISD SELECT, then other SELECT by AID | Manager or applet selection |
| Selected applet | Ordinary commands, including proprietary instructions resembling GP commands, go to the applet except pending manager GET RESPONSE |
| Remaining C0 and recognized GP instructions | Continuation or manager (§8), otherwise no application |

**Parsing.** `S/short_apdu.hpp:10–86 ShortApduCommand, parse_short_apdu, parse_applet_apdu` retains incoming length, presence and value of Le, data offset and extended flag. Four bytes mean no body. A fifth alone is Le (zero means 256). Otherwise Lc must explain exactly the data at offset 5 and optional trailing Le. Only after short parsing fails can a zero marker and two big-endian bytes denote extended Le or Lc. Data start at 7. Case 4E adds two Le bytes. Extended Le zero or above 32767 becomes 32767 internally. It does not enlarge the transport. ExtendedLength applets receive at most 1,022 bytes in a single XfrBlock. Management uses short APDUs. ISO command chaining, GP LOAD blocks, USB fragmentation and response continuation are different mechanisms.

**Completion.** `S/ccid_device.cpp:1290–1490 process_message` gives the VM a bounded response destination. On an ordinary handled command (status other than the internal FFFF sentinel), it uses the returned byte count and calls `fs_sync`. Sync failure replaces the response with 6F00. The no-applet fallback uses 6999. `send_response` (602–724), `service_pending_final_response` (397–535), `choupi_ccid_task` and `choupi_ccid_native_crypto_progress` (1798–1890) separate pending output from extension traffic. Nonempty exact packet multiples require a terminating zero-length packet. CCID time extension is distinct from excluded T=1 WTX. See SA §9 B1 and tests T1–T4 (§20).

## 8. Management and the registry

The ISD is the built-in management recipient. Card recognition data advertise SCP03 i=60 with response MAC and encryption (`S/gp_get_data.hpp:34–42`). Dynamic records live in the CAP store. `S/gp_registry.hpp:232–277 RegistryView` borrows AID pointers and lengths and distinguishes a loaded package from an installed applet. A module AID identifies an install entry. Its instance AID identifies what the host selects. `S/ccid_device.cpp:188–345 segment_card_manager_response, build_dynamic_get_status_page` projects these records onto response bytes. A pending byte remainder and a registry enumeration cursor solve different problems.

| Request | Action inside `S/ccid_device.cpp process_message` | Effect |
|---|---|---|
| ISD SELECT, GET DATA, GET RESPONSE | 858–945 | Select manager, fetch public data when session inactive, or drain a manager response under its continuation rules |
| INITIALIZE UPDATE, EXTERNAL AUTHENTICATE | 950–1006 | Create candidate session, then activate it or return a failure including 6983 when blocked |
| PUT KEY, DELETE | 1048–1095 | Replace persistent management material or resolve a deletion request and retire affected contexts |
| E6 P1=02, E8, E6 P1=0C | 1096–1183 | Begin staging, feed blocks, install and make selectable (§9) |
| GET STATUS F2 | 1184–1274 | First or matching next query, return 6310 while entries remain, 9000 on completion |

`S/scp03.hpp:7–80 Scp03Session` keeps initialized/active flags, challenge and session material, counters, command scratch and pending wrap state. `S/scp03.cpp:258–550 reset, initializeUpdate, externalAuthenticate, verifyCommand, wrapResponse` advances session state and exposes command data to the manager. Response wrapping follows processing. A failed command check can terminate the session. `putKey` (561–638) persists replacement independently of the ephemeral session. The initial test credential and persistent management lock policy are described in SA §9 B2. A GP client disconnect does not imply a USB reset. The selected-applet routing rule lets a second client use the application independently of the management session. See [GP interoperability results](supported-profile.md#capability-details).


**Reading the management surface.** `S/gp_get_data.hpp:34–109,170–215 get_data_object` returns synthetic CPLC for 9F7F, card recognition data for 0066, key information for 00E0, build identity for DF7F and ARM health for DF7E. `tools/build:72–76,152–153` splits 16 source hex digits across two equipment IDs. DF7F instead identifies a particular configuration with a version, 128-bit build ID and mode. `S/gp_registry.hpp:135–204,264–314` encodes E3 entries with 4F identity and 9F70 lifecycle. P1 selects ISD (80), applications (40), load files (20) or load files with module AIDs (10, tag 84). A loaded file is reported as 01 and a selectable instance as 07. These are registry projections. A selected context is separate live state. `segment_card_manager_response` reserves space for the session's response protection before queueing excess bytes.

## 9. Turning CAP bytes into an application

```mermaid
sequenceDiagram
 participant H as GPPro
 participant L as CapLoadSession
 participant C as CAP store
 participant V as VM and filesystem
 H->>L: INSTALL for load then LOAD blocks
 L->>L: Parse C4 and component views
 L->>C: Store package in dynamic slot
 L->>V: Enable package and initialize library statics
 H->>L: INSTALL and make selectable
 L->>C: Locate module and reserve identity logically
 L->>V: Resolve imports and initialize statics
 V->>V: Run install and capture registration
 L->>V: Journal and commit
 L->>C: Publish instance and owner
 L->>V: Clear journal
 L-->>H: Status
```

### 9.1 Transfer and representations

GPPro supplies the load-file stream. The device does not open a ZIP archive. `S/cap_load.cpp:1368–1471 CapLoadSession::beginInstallForLoad` resets the session, reads package and ISD AIDs and length-prefixed parameters, accepting GPPro's optional empty token. `addLoadBlock` requires the expected low byte of the sequence number, copies into `load_data_` and increments the count. P1=00 continues, 80 ends staging. A bad block resets the session. `finishLoad` unwraps the C4 BER length and checks the requested identity. The framing allowance (`S/cap_load.hpp:110–113`) is 64 KiB + 1,024. The package code limit is 65,535 bytes.

`J/jc_handlers/jc_cap.cpp:550–770,805–1042 JC_Cap` first locates version information, then walks tag + two-byte big-endian size + payload. It retains typed pointers into the bytes. Directory comparisons wait until the components are known because serialization order can vary. Moving a pointer-bearing view does not move its backing bytes. `S/cap_load.cpp:1182–1262 validate_cap_code` extracts the package and, when present, module identifiers and install offsets. A library can omit Applet.

| Component | How its information is consumed |
|---|---|
| Header, Directory | Version and package identity, component lengths and static summary |
| Applet | AID and Method offset per installable module |
| Import, Export | Local package token to AID/version, external class and static member tokens to offsets |
| Constant Pool, Class | Tagged symbolic references, hierarchy, interface mappings and virtual tables |
| Method | Count, eight-byte exception entries, then headers and bytecode |
| Static Field | Image size, reference slots, typed array initializers and primitive defaults |
| Reference Location | Parsed component with encoded location runs. Runtime calls still consult the pool |
| Compact Descriptor | When supplied, class/member declarations, types and method extents. Absence limits resolution checks |
| Other tags | The constructor switch's default rejects unknown components. No general Debug component loader |

```mermaid
flowchart LR
 P[Package ID] --> C[CAP views]
 C --> A[Applet entry] --> M[Method offset]
 C --> K[Constant pool]
 K --> I[Import token] --> X[Other package Export]
 X --> M
 K --> T[Class and virtual token] --> M
 C --> D[Descriptor if present] --> M
 M --> F[Frame PC]
```

### 9.2 Linking and publication

LOAD checks the local component relationships and executable extents and rejects import cycles. It does not need to construct a running applet to store a package. INSTALL resolves the requested module, reopens bytes from the slot and repeats executable checks. `S/cap_load.cpp:827–1167 validate_cap_import_independent, validate_cap_imports_single, validate_cap_imports` distinguishes local offsets from imported tokens. A worklist visits reachable dynamic dependencies once. An import identifies the provider, its Export tables translate class/member tokens, and invocation use determines the static method mapping. ROM packages participate as providers. A missing dependency can give 6A88, a private ROM import 6982 and a link failure 6F00 (`S/cap_load.hpp:40–69 installFailureStatusWord`). See SA §9 C1–C2 and [trust model](CAP_EXECUTION_TRUST_MODEL.md) for admission scope.

`S/cap_store.cpp:32–97 CapSlotHeader, AppletInstanceRecord, AppletOwnerMap` separates package identity from instance publication. Slot IDs 56–63 select eight XIP regions. A packed CAP3 v5 header contains ID, length-prefixed AID, code length and CRC, generation, instance count, up to 40 module/instance AID pairs with class indices, and header CRC. A separately checksummed AOR1 tail maps instance AIDs to owner IDs while retaining the older header layout. The slot metadata limit does not multiply the runtime applet limit. `cap_store_write_package` and `cap_store_delete_package` (489–544) rescan headers after media changes.

`S/cap_load.cpp:1472–1568 finishLoad` allocates a free slot after identity checks, stores bytes and enables the package inside a persistent-write sequence. Library statics initialize here. A post-store refusal requests removal but discards the cleanup result. A failed initial write also need not mean unchanged media.

**Static initialization.** `J/vm_cap_initialization.cpp:23–125 initializeCapStaticArrays` consumes type and byte count, converts byte/boolean, short or int entries by width, allocates a heap array and stores its reference at the corresponding 16-bit slot. An existing initialized slot can be reused. `J/jc_handlers/jc_static.cpp:158–344,422–475 Static_Handler` obtains primitive defaults from the CAP if a stored value is absent. Writes target package/offset tags. Reference reads also recover ownership. Thus a sibling instance can see package static state independently of its own instance fields.

**Installation.** `S/cap_load.cpp:1570–1791 installAndMakeSelectable` reads package, module, instance and parameters, reconciles pending lifecycle work, checks capacity and allocates an owner. In a runtime transaction it initializes applet statics and invokes `J/main.cpp:3121–3187 runtime_install_method`. `J/interpretor.cpp:245–269` expects three argument words for parameter array, offset and length. The runtime captures the registered instance and defining class. Success requires 9000, registration and a valid class. The manager rechecks registry space, writes an install journal, syncs and commits before publishing the instance in the slot and clearing the journal. Earlier errors attempt rollback. Late publication failure can leave committed work for `recover_pending_install_journals` (345–413). A subsequent lookup uses `restorePackageForAid, restoreInstalledForAid` (2014–2089). It does not run install again.

### 9.3 Removal

`S/cap_load.cpp:1793–1985 deleteObject` reconciles pending work and distinguishes instance from package deletion. A live dependency or blocked reference can yield 6985. The backend passed to `gp::commit_delete_state` clears one owner's state or enumerates related owners, clears package static references and records package deletion where applicable. It commits before removing the instance metadata or package slot. Storage failure can yield 6581 even after logical deletion. The CCID handler retires stale contexts via `J/main.cpp:2203–2282 choupi_vm_forget_deleted_applet_contexts`. This explicit lifecycle is separate from collecting unreachable objects in a live package (§12).

## 10. Executing a method

### 10.1 Entry and dispatch

`J/interpretor.cpp:245–269,382–450,510–768 Interpretor::run` supports installation and execution from a supplied method offset and initial locals. It fetches from the current frame inside the exception boundary. `J/jc_bytecodes/bytecodes.cpp:35–861 Bytecodes::decode` indexes `bytecodes[value]`, switches on the decoded category and returns a C++ member-function pointer. The loop invokes it on the bytecode handler. There is no per-applet native compilation.

```mermaid
flowchart LR
 F[Frame PC] --> B[Fetch and advance]
 B --> D[Category table and switch]
 D --> H[Member handler]
 H -->|next or branch| F
 H -->|invoke| C[Push callee] --> F
 H -->|return| R[Caller or root result]
 H -->|throw| E[Match or unwind]
 E -->|caught| F
```

| Family at `Bytecodes::decode` | Actual semantics and boundaries |
|---|---|
| Constants, local loads/stores, array access and stack operations (35–318) | Handlers operate on tagged words. `J/stack.cpp:851–1059 dup, swap` account for paired int words |
| Arithmetic, shifts and conversions (319–459) | Int forms depend on JCVM_INT_SUPPORTED (`J/jc_config.h:31–48`). `J/jc_bytecodes/bc_arithmetic.cpp:264–281 bc_idiv` handles minimum int divided by −1 and throws ArithmeticException on zero |
| Tests, jumps, short/int tables and lookup switches (460–562 and wide branches later) | `J/jc_bytecodes/bc_branching.cpp:40–51 update_branch` uses instruction boundaries for dynamic packages. Decoder entries for jsr/ret do not make those forms admissible in uploads |
| Returns, static/instance fields, calls, arrays, allocation, casts and exceptions (563–846) | Dispatch depends on pool references, receiver, widths and runtime state. Wide and implicit-this field forms change operand sourcing |
| Internal and unsupported (847–861) | ROM bridge in §13. Unsupported/default throws SecurityException |

`J/jcvm_types/pc_t.hpp:130–154,205–222 setBranchFromOffset, getNextByte, getNextShort` bounds targets and operand reads. `S/cap_instruction_boundaries.hpp:43–134,152–261` decodes widths including switch payloads to identify instruction starts. A fetch failure returns 6F00 after unwinding to entry depth. The table above describes reachable families, not proof for every opcode/operand combination.

### 10.2 Frames and calls

`S/cap_method_bounds.hpp:8–19 header_size` implements the normal/extended distinction from JCVMS 3.0.5 §6.10.3. `J/jc_handlers/jc_method.cpp:380–577 Method_Handler::getMethodFromOffset, callMethod` translates a component offset past the handler count and table, reads a two- or four-byte header and obtains arguments, additional locals, stack capacity and initial PC. Dynamic bodies use Descriptor ranges or, without a Descriptor, bounds inferred from callable offsets. A missing usable dynamic range fails the call. The method handler changes executing package after successful frame insertion.

```text
caller operands  [remaining values][arg0 ... argN] ← old top
callee local area                  [same arguments][extra locals]
callee operands                                                   [base ... top ... limit]
parallel metadata per word          value kind and reference owner
frame metadata                      entry, bounded PC, locals, operand bounds, saved state
```

`J/stack.cpp:43–228 Stack::push_Frame, pop_Frame` verifies arguments before subtracting them from the caller top. Arguments become the first locals. Additional locals start zero with unknown kind. Native entry can have consumed operands already. Failed insertion preserves the caller. `J/frame.cpp:36–116` owns word access. `J/stack.hpp:52–85` bounds depth at 64 independently of the 256 two-byte words, including methods reserving no words. Short and compact reference each use one word, int uses two tagged halves. The return-address kind is distinct. Owners FF and FE mean current and global. Copies must preserve the associated metadata (`J/stack.cpp:328–518,571–755`). An underflow, overflow or incompatible kind is an exception, not an ordinary result.

**Worked call.** A virtual invoke reads a pool index in the caller's package. `J/jc_bytecodes/bc_invoke.cpp:481–694 bc_invokevirtual` gets the declared class/token, resolves an initial offset to learn argument count, locates the receiver beneath the arguments, then resolves again against its actual package and class. `J/jc_handlers/jc_class.cpp:510–660 Class_Handler::getMethodOffset` uses public or package virtual tables. The effective method must agree on argument count. After the frame transition, local zero identifies the receiver. The caller's PC has consumed the invocation operands. Returning a reference extracts the pair before retiring the callee and pushes it onto the caller, or stores it as a root result when no caller remains.

Other dispatch paths in `bc_invoke.cpp` differ at resolution.

- `bc_invokespecial` (695–947) handles direct constructor/static-method references and superclass method resolution. Ordinary new instances carry a constructor-pending marker. The ROM-constructor path consumes it where required.
- `bc_invokestatic` (948–1227) uses the internal offset or an Import AID, provider Export and class/method token pair. Compatibility remapping belongs here, before method entry.
- `bc_invokeinterface` (1228–1616) resolves the interface reference and receiver implementation. `J/jc_handlers/jc_class.cpp:678–721 getImplementedInterfaceMethodOffset` resolves each implemented interface using the declaring package, matches package and interface, indexes the method mapping by interface method number and dispatches via a public method token. Shareable proxies can require a second context (§11).
- A call resolving to ROM can enter a wrapper whose internal instruction dispatches native code (§13). A Java token is not itself a native function index.

`J/jc_bytecodes/bc_return.cpp:80–165,191–355 declaredReturn, bc_areturn, bc_sreturn, bc_ireturn, bc_return` distinguishes reference, short, int and void. Known Descriptor mismatches fail. Unknown declarations limit checking. Frame retirement restores saved instance state and wipes retired words and tags. Root results stay available to the invoking runtime.

### 10.3 A throw changes the continuation

For an explicit throw `J/jc_bytecodes/bc_exceptions.cpp:175–240,345–525 bc_athrow, doThrow` takes the reference and owner, resolves the throwable class and scans active Method ranges. It converts offsets past the handler table and adjusts the caller comparison for a saved invoke site. Catch index zero matches any throwable. A typed catch resolves a pool class and compares types. On a match the VM clears operands, pushes the exception reference and sets the handler PC. Otherwise it pops the frame and repeats in the caller. A nested shareable call can stop at its entry depth to transfer the exception.

For a VM-originated error such as division by zero, `J/interpretor.cpp:663–768,803–899 Interpretor::run, startJCVMException` handles runtime exceptions and attempts Java delivery where applicable. An uncaught ISO status preserves its value. An uncaught Java reference records owner and reference and yields 6F00. Unwinding alone does not roll back earlier independent writes. See SA §9 D1–D2 for enforcement and T6 for frame tests.


## 11. Runtime, selection and APDU ownership

A context holds the execution stack, heap access, current package, active instance state, pending exception reasons and APDU state. A selected application can call code in another package without selecting another applet. Conversely two installed instances can share package code and statics but have different persistent roots. `J/context.cpp:708–770,1432–1495,1596–1627 Context::restoreAppletInstance, visitRootReferences, changePackageID` and `J/main.cpp:2034–2162 choupi_vm_restore_applet` make this separation concrete.

```mermaid
stateDiagram-v2
 [*] --> Registered: INSTALL commits and publishes
 Registered --> Restored: Lookup root for SELECT
 Restored --> Selecting: Invoke token 6
 Selecting --> Inactive: false or exception
 Selecting --> Active: true and SELECT processing succeeds
 Active --> Active: process command
 Active --> Inactive: deselect or reset
 Inactive --> Restored: SELECT again
 Inactive --> [*]: DELETE completes
```

These are conceptual states. Flags such as `selected_applet_is_active` and `selected_applet_select_process_pending` differentiate steps. A restored instance need not be active.

**SELECT.** `S/ccid_device.cpp:1275–1412 process_message` locates the AID and restores the instance. `choupi_vm_restore_applet` can reuse a retained package context or create one. `Context::restoreAppletInstance` builds a root tag from owner, package and class, resolves the stored reference, checks the instance's actual package/class, loads fields and records the restored handle. `J/main.cpp:2586–2660 choupi_vm_select_applet, choupi_vm_deselect_applet` calls select token 6, passing reselection state separately. False, a thrown selection error or a leftover transaction ordinarily produces 6999. Abort failure produces 6F00. On success the SELECT command itself goes through process with selecting state. CCID handles a failed process or sync separately. Deselect clears pending response and deselect-lifetime storage. Reset bypasses the callback (§16). Reselection flags do not implement simultaneous selection on multiple logical channels.

**One process call.** `J/main.cpp:2661–2948 choupi_vm_process_applet` checks selection and pending rollback, parses the command and handles any queued GET RESPONSE before invoking applet code. It checks the applet class against the ExtendedLength interface. On first use it allocates and pins a global transient byte array, 260 bytes for ordinary applets or 7 + 1,022 for extended. Unsupported extended input gives 6700. It copies through the data extent, clears unused bytes and records Le separately. With extended capability and no Le it supplies the transport window. The APDU object is a global instance resolved from the framework export. Process token 7 is looked up on the restored class. Initial locals are the applet and APDU references.

`J/context.cpp:1133–1184,1229–1350 setAPDUBufferRef, beginAPDUOutgoing, setAPDUOutgoingLength, setAPDUOutgoing` separates the reusable command buffer from staged response data. Incoming data are already resident. Receive completion sets state 2. Outgoing setup sets 3, declaring length sets 4, partial transfer 5 and completion 6. Chunks copy into response storage against the declared total. No-chaining imposes an additional IFSD−2 and Le limit. Invalid order or extent raises an API error.

`J/main.cpp:2985–3078` accepts complete data on success and selected 62xx/63xx warnings. Incomplete outgoing states or an oversized result can yield 6F00. If a successful response exceeds explicit Le, the first chunk returns with 61xx and the remainder goes into `pending_apdu_response`. The next eligible GET RESPONSE consumes that queue. Normal return with an open applet transaction triggers abort, discards output and reports 6F00. OneShot release and post-call collection occur before the response returns to CCID. An exception can therefore affect output, transaction state and lifetime independently.

**Shareable interfaces.** `J/main.cpp:2283–2526 choupi_vm_find_or_restore_applet_context` and the following request path retain the client and resolve the server by AID. `J/context.cpp:927–1118 registerShareableProxy, retainShareableObjectRoot` links a client proxy to a live server target. `J/jc_bytecodes/bc_invoke.cpp:1320–1536 bc_invokeinterface` can bind a sibling on a saved frame or prepare a separate interpreter. `J/jc_bytecodes/shareable_arguments.hpp:50–279` builds initial locals from a signature or tagged values when metadata is unavailable. The return path restores the client, translates ownership, wraps shareable results or transfers an exception. A server-local number alone cannot identify the object in the client. See SA §9 E for isolation scope and incomplete cases.

## 12. Objects, references and reclamation

```mermaid
flowchart TD
 V[Word plus owner] --> H{Local or global}
 H --> L[Owner heap]
 H --> G[Runtime global slots]
 L --> A[Array slots]
 L --> I[Instance slots]
 I --> K[Package and class]
 I --> F[Typed fields]
 A --> E[Elements and component type]
 F --> T[Persistent tag if promoted]
 E --> T
 T --> R[Filesystem record]
```

**Representation.** `J/jc_types/jref_t.hpp:37–96 jref_t` packs an array discriminator and 15-bit offset in a word. Offset zero is null. Within the offset 4000 hex marks global and 3FFF hex masks the one-based index (`J/jc_types/jref_t.cpp:66–88,141–143`). A stack owner is separate from these bits. `J/heap.cpp:2853–2925 Heap::getArray, getInstance` chooses global or local storage and checks kind and slot. Null and a mismatched live-object lookup have different exceptions. The compact word is neither an address nor a portable flash identity.

**Allocation.** `J/jc_bytecodes/bc_object.cpp:585–609 bc_new` reaches `J/heap.cpp:1321–1369 addInstance` with package and class. A vacant shared-storage slot is reused before appending a new shared instance. `J/jc_types/jc_instance.cpp:122–160 JC_Instance` initializes field slots. `J/jc_handlers/jc_class.cpp:722–768 getInstanceFieldsSize` has native class exceptions and otherwise sums declared sizes up the resolved superclass chain with a 256-step bound. The result of ordinary allocation is constructor-pending and recorded for transaction cleanup. `J/jc_bytecodes/bc_array_access.cpp:86–210 bc_newarray, bc_anewarray` consume an element count and type or class reference. `J/heap.cpp:1082–1178 addArray, addTransientArray` uses separate array slots. Both local tables have a representation ceiling of 0x3FFF and allocation can fail much earlier. The reserve check precedes ordinary Java allocation. This is a C++ container-backed heap. The old `JCVM_MAX_HEAP_SIZE` definition alone does not measure live capacity.

| Runtime structure | State and lifetime |
|---|---|
| `J/jc_types/jc_instance.hpp:50–90 JC_Instance` | Defining package/class, field storage, constructor flag, optional compact persistent identity, rollback generation and optional native-session vector. Session fields let native services keep state outside durable Java fields |
| `J/jc_types/jc_array.hpp:50–100 JC_Array` | Element type, logical count, transient flag and clear event, byte storage, component pool index and defining package for reference arrays, metadata cache and optional canonical tag. Logical length excludes serialized metadata |
| `J/jc_types/jc_instance.cpp:748–770,821–999,1087–1251 setField_Short, setField_Reference, getFields` | RAM fields are authoritative until persistent. Stored fields are reloaded when the rollback generation changes. Missing never-assigned fields take defaults. A stored reference can carry foreign ownership |
| `J/jc_handlers/jc_static.cpp:220–344 Static_Handler` | A package slot has its own persistent tag and CAP default. No receiver object is needed |

A byte read (`J/jc_bytecodes/bc_array_access.cpp:504–524 bc_baload`) pops index and reference, resolves the right heap and calls `J/jc_types/jc_array.cpp:539–587 getByteEntry`. A reference store additionally retains owner and checks assignment against the allocating package's component type (1034–1129 `setReferenceEntry`). `J/jc_bytecodes/bc_object_field.cpp:43–145` distinguishes ordinary instance access from a proxy and consults available declarations. Persistent references are resolved through storage identities when restored (§15). A transient array can have persistent identity information without its values surviving reset.

**Reclamation.** `J/jni.cpp:2460–2472,2553–2555 requestObjectDeletion` records a request. `J/main.cpp:500–628 service_physical_object_deletion_request` coordinates package, applet and static roots, checks completeness and can skip an unchanged complete pass by epoch. `collect_heap_after_apdu` (1470–1758) deals with current and retained heaps and transient globals after native/interpreter temporaries expire. `J/context.cpp:1483–1595 visitRootReferences` supplies live references. A missing root inventory blocks persistent deletion. A free slot can be reused without renumbering surviving handles. Retention and fragmentation can still exhaust RAM. Reachability is separate from GP deletion and from physical sector erasure. See SA §9 G2.

## 13. ROM and the native API boundary

```mermaid
sequenceDiagram
 participant A as Uploaded method
 participant R as ROM method
 participant B as Generated bridge
 participant N as Native C++ API
 A->>R: Resolved call and argument words
 R->>B: impdep1 with native index
 B->>B: Pop typed arguments and resolve receiver
 B->>N: Converted values or raw references
 alt normal
   N-->>B: Result
   B-->>R: Push typed words
   R-->>A: Java return
 else exception
   N-->>B: Exception and pending reason
   B-->>A: VM handler search
 end
```

`J/jc_bytecodes/bc_others.cpp:89–159 bc_impdep1, bc_impdep2` accepts the first internal operation on the trusted path, pops a short, checks generated membership and calls `callJCNativeMethod`. Dynamic uploads cannot directly choose this path. The second operation is unimplemented. `tools/extract-rom-metadata.py:99–125` produces index bitmaps. The generator at `choupi/javacard-sdk/rommask/src/main/java/pico/jcvm/rommask/jcaparser/mask/JCNativeFunctions.java:342–539` emits the dispatch switch, typed pops in argument-consumption order, receiver extraction and result pushes. It distinguishes raw references from converted arrays and owner-bearing values. Array conversion checks the heap and element type. A raw-reference method must perform its own resolution. `J/jc_bytecodes/external_native_receiver.hpp:18–36 resolveExternalNativeReceiver` separates argument context from a retained receiver context. The exceptional path can transfer pending reasons back to the caller. This is an internal generated C++ interface, not a host JVM.

| Java surface | Concrete integration |
|---|---|
| Applet.register | `J/jni.cpp:878–905,2658–2668` passes the install AID or an array slice to runtime registration. §9 checks the resulting object before publication |
| APDU.getBuffer and current buffer | `J/jni.cpp:1672–1674,1714–1716` uses global array identity. `J/context.cpp:1165–1184 getAPDUBufferRefFor` finds an active receiver even across a temporary context switch. After processing the API cannot retrieve it. T4 covers lifetime, SA V10 records the generated-code test limitation |
| JCSystem | `J/jni.cpp:371–428,2267–2320,2460–2472` translates clear events, creates transient arrays, maps transaction results to exceptions and requests deletion |
| Util | `J/jni.cpp:450–567,2719–2813` checks primitive widths, ranges, byte counts and destination extent. Atomic policy follows the operation into storage (§15) |
| OwnerPIN | `J/native_owner_pin.cpp:50–162,208–255` separates durable tries, native validation state and byte comparison. The predecrement variant consumes its pending flag. Reset clears session validation |

INV-03 requires native API behavior. The remaining migration work includes ROM orchestration. The pinned SDK inputs `choupi/javacard-sdk/javacard-api/src/javacard/framework/OwnerPIN.java:209–238 checkPIN` and `choupi/javacard-sdk/javacard-api/src/javacard/framework/Util.java:92–134,216–235 arrayCopy` express sequencing as well as native calls. The former clears validation, checks blocking, charges before comparison and restores tries on success. A failed durable restore clears validation. The latter can open its own transaction and abort unfinished work. The B1 inventory (§19) confirms concrete signatures on that candidate. An R image would require its own inventory. SA §9 F1/G1/G2 distinguishes these inputs too.

## 14. Cryptographic operations

The generated surface, enabled algorithm, initialized key and active operation are separate layers. `J/native_selftest.cpp:17–44 runAll` records missing family hooks separately from failed ones. `J/native_selftest_state.hpp:29–43 require` can refuse either with NO_SUCH_ALGORITHM. A zero printed failure mask does not establish support for every mode.

**Keys.** `J/native_key.cpp:77–95,284–324,355–422 nativeKey, buildNativeKey, setComponent` resolves ROM key classes, checks selected type and size, sets initial fields and stores component arrays and lengths. An unsupported encrypted construction is refused. Generation and import populate state. `NativeKey_clearKey` (690–725) clears representation-specific components and initialization state. An operation retains a binding to the key. `J/native_cipher.cpp:486–533 rememberCipherKey, checkCipherKeyStillInitialized, checkSymmetricKeyBytes` distinguishes session and durable bindings and detects replacement of copied symmetric material. A caller must be prepared to reinitialize after a key change.

**Worked example — streaming SHA-256.** `J/native_message_digest.cpp:27–75,123–205,233–269 newDigest, withDigestContext` handles algorithm 4 under its support and family gates. The active heap creates a ROM MessageDigest instance and records the allocation. It stores the algorithm and a reference to a CLEAR_ON_RESET byte array. Byte zero says whether a context exists. The remaining bytes hold a backend state, sized for the selected context types. On update, a local state is started or copied back from that array. The implementation feeds a checked view of the input slice to Mbed TLS and saves the state. Empty update returns immediately. `MessageDigest_doFinal` (347–394) checks both ranges, processes the last slice, finishes a copy into a 64-byte temporary, copies the selected digest length into the output array, clears input state and returns a short length via the bridge. Backend failure yields ILLEGAL_USE. Reset invalidates streaming state. Workspace depends on backend state, not accumulated message length. A separate helper, `J/native_sha256.cpp:31–110 computeSha256`, contains a Pico SHA branch and a host Mbed TLS branch. Its presence does not establish that the streaming factory uses the accelerator.

| Family | Selection, operation and backend |
|---|---|
| Symmetric, RSA and AEAD cipher | `J/native_cipher.cpp:1318–1502,1532–1619 Cipher_init, Cipher_update, Cipher_doFinal` dispatch according to algorithm and mode. CCM/GCM have AAD and separate tag retrieval/verification. Decryption output is tentative until verification. Mbed TLS module gates are in `CMakeLists.txt:334–430` |
| RSA and EC | `J/native_ec_keypair.cpp:191–230,326–360 generateRsaPair, generateEcPair` checks exponent (default 65537) or curve and RNG readiness. `J/native_signature.cpp:1554–1609 Signature_verify` routes RSA, ECDSA, recovery, MAC and ML-DSA. A false verification result differs from a thrown API exception |
| RandomData | `J/native_random.cpp:29–38,85–157,320–349 generateTrng, RandomData_nextBytes` includes a selected RP2350 TRNG conditioning path. `J/native_selftest_state.hpp:46–77 platformWord` uses SDK get_rand_32 or host random_device. The two environments have different sources |
| Preview | `J/native_pqc.cpp:140–211,1158–1316 loadPqcKey, mldsaSignatureInit/Update/Sign/Verify` selects key class and parameter set, maintains incremental signature state and dispatches to selected vendored code. `CMakeLists.txt:325–348` and [third-party revisions](../third_party/README.md) identify mlkem-native and mldsa-native. This is a subset of javacardx.crypto.kem, javacardx.security.pqc and supporting parameter APIs |

Only max_crypto selects ML-KEM and random_trng in the current maps. AES CTR appears in symm_crypto_ctr and max_crypto. Consult [crypto coverage](supported-profile.md#current-crypto-coverage) for modes and key sizes. Long calls reach cooperative progress (for example `J/native_pqc.cpp:1327–1330 choupi_pqc_progress` and the native-return hook in §13). `J/execution_budget.cpp:5–47 ExecutionBudget` keeps the outer start across nested work. Reporting progress updates a separate timestamp. It cannot reset the execution deadline. See [callback design](NATIVE_PROGRESS_CALLBACKS.md) and SA §9 F2.


**Other stateful paths.** `J/native_ec_key_agreement.cpp:159–340 KeyAgreement_getInstance, init, generateSecret` binds a private key, loads its group and scalar, decodes a peer point, invokes Mbed TLS point arithmetic and formats output according to the selected variant (including hashed or plain X). Invalid input can yield ILLEGAL_VALUE. `J/native_pqc.cpp:940–1048 KEMImpl` stores algorithm, parameter set and mode in a ROM instance. Its overloads select an encoded input or key object and forward array slices to encapsulation or decapsulation. The separate size queries matter when allocating output within an APDU. A large key need not fit one command simply because its algorithm is selected.

**Generated example, candidate B1 (§19).** In `arm/choupi-generated/jni.hpp:3600–3630` the MessageDigest doFinal case pops output offset, output reference, input length, input offset, input reference, then the native receiver. It calls the C++ routine with converted arrays in declaration order and pushes a short. The candidate ELF contains both `callJCNativeMethod` and `javacard_security_MessageDigest_doFinal`. This links a real generator result to the source example without claiming every ROM method behaves identically.

## 15. Persistent storage and transactions

### 15.1 Two durable stores and a RAM index

`S/flash_layout.hpp:6–40 flash_layout` uses offsets relative to XIP address 0x10000000. Treat its layout as a compatibility contract even on boards with more flash.

| Start–end exclusive (hex) | Purpose |
|---|---|
| 000000–100000 | Firmware and embedded ROM. Boot checks the linked end strictly below the boundary |
| 100000–188000 | Eight 0x11000 CAP slots, each with a header sector and code area |
| 188000–1B0000 | Filesystem snapshot slot 0 and its journal |
| 1B0000–1B8000 | Eight mirrored CAP metadata sectors |
| 1C0000–1C8000 | Preserved legacy CAP2 region |
| 1C8000–1F0000 | Filesystem snapshot slot 1 and its journal |

Unlisted gaps confer no application capacity. `S/cap_store.cpp:202–257,380–471 cap_store_initialize` compares generation and checksums for main/mirror metadata and validates code before caching. The applet root and its persistent fields belong to the separate filesystem. This separation explains the install journal in §9.

`S/pico_filesystem.cpp:48–111,138–155 OverlayFile, FilesystemHeader` defines JFS2 version 5. RAM has an eight-byte index entry containing a hash, tag length, flags, offset and size. Offset extension uses flag bits. `find_overlay` (1460–1505) starts at hash modulo 8,192 and linearly probes, comparing actual tags. `find_file` (2730–2741) uses the overlay first. A tombstone masks a ROM entry. Only absence falls back to the embedded record chain. A tag is a byte sequence, not a path string. The [filesystem ABI](FILESYSTEM_ABI.md) allows 1–128 bytes. `allocate_overlay` additionally checks encoded length against 127. Do not equate ABI length and space for an arbitrary encoded tag.

```mermaid
flowchart LR
  W[Field or range] --> T[Tag and typed bytes]
  T --> O[Overlay index and arena]
  O --> D{Dirty at commit}
  D -->|Tracked and fits| J[Append journal group]
  D -->|Snapshot needed| S[Other slot payload then header]
  D -->|No net change| N[No program needed]
  S --> B[Boot selects snapshot]
  J --> R[Replay complete groups]
  B --> R --> O
```

**Identity on reload.** `J/jc_handlers/flashmemory.cpp:73–83,533–546,1598–1654,1690–1970 getAppletInstanceTag, getPersistentField_ReferenceImpl` reserves field FF for the applet root. Static offsets can use a compact or 16-bit path. An alias stores FE (object) or FD (array), target length and tag bytes. The loader consults the heap's tag-to-handle association before constructing another value. An object record carries package and class, while an array record distinguishes primitive, reference and transient layouts. Reference array restoration retains its component pool offset and package when available. Alias lookup can follow a target into the appropriate owner heap. The strict path bounds alias depth at 32. Reusing the canonical identity preserves sharing across reload even if RAM slot numbers change.

### 15.2 Worked write and physical publication

Suppose a persistent short field becomes 0x1234. `J/jc_types/jc_instance.cpp:748–770 setField_Short` snapshots volatile state where needed, obtains current fields and checks the type. `J/jc_handlers/flashmemory.cpp:1378–1410 computeTag` appends the two-byte field index, high byte first, to the instance identity. `setPersistentField_Short` (2773–2787) passes a three-byte record (short type, 12 hex, 34 hex) to `setDataFromTag`. The instance updates its cached word after the storage call. This order and encoding matter when changing field layouts. On reload `getFields` (§12) reads typed records rather than reusing a previous RAM address.

`S/pico_filesystem.cpp:3237–3324 fs_write` updates the overlay. Changes since last publication can be compared with saved values (213–242, 64 entries and 2,048 pool bytes). Dirty slots also have a bitmap. An untracked mutation prevents relying on the small comparison log. `fs_sync` (3041–3053) returns success without publishing during an active persistent transaction. Otherwise `persist_overlay` (872–972) can skip unchanged state, append known changes or compact into the other slot. Only the successful publication boundary establishes durable progress.

**Three kinds of recovery state serve different needs.** VM before-images support in-process rollback. The filesystem commit journal records durable writes and erases. The install journal is a logical record linking that filesystem to the CAP registry. `S/pico_filesystem.cpp:247–287,501–556,723–855 JournalEntryHeader, replay_journal` uses page-aligned entries up to 2,048 bytes with generation, sequence, record count, body length and CRC validation. JNL2 means more entries follow. JNL1 closes the group. Replay locates the end before applying members so a reference and its dependent records can be recovered together. A torn tail can force the next sync to use a snapshot. Snapshot publication writes payload before its final header containing generation, counts, length and CRCs. Grouping dependent metadata does not promise atomicity across unrelated applet calls.

### 15.3 Transaction ownership

```mermaid
stateDiagram-v2
 [*] --> Idle
 Idle --> Active: begin
 Active --> Active: snapshot and stage changes
 Active --> Publishing: outer commit
 Active --> Restoring: abort
 Publishing --> Idle: sync succeeds
 Publishing --> Restoring: sync fails
 Restoring --> Idle: restored
 Restoring --> RecoveryRequired: cannot restore
 RecoveryRequired --> Idle: successful recovery
```

`J/jc_handlers/flashmemory.cpp:837–1007 beginAppletWriteTransaction, commitAppletWriteTransaction, commitPersistentWriteTransaction, rollbackPersistentWriteTransaction` distinguishes VM-owned and applet-owned work. INSTALL can already own a transaction while Java sees depth zero. An applet begin then saves the outer snapshot boundary and capacity usage. Inner commit discards duplicate before-images and retains outer rollback capability. Inner abort restores the inner level. This does not grant arbitrary Java nesting. At outer commit the active flag is cleared so `fs_sync` actually publishes. Failed sync reinstates rollback processing and returns failure. Rollback generation changes invalidate stale cached fields. `J/main.cpp:2694–2755` can retry outstanding rollback before processing the next command.

| Operation | Unit and effect on abort or interruption |
|---|---|
| Persistent field, class field, element | One update including necessary metadata. Separate calls outside a transaction have no collective guarantee |
| Persistent Util.arrayCopy, arrayFill, setShort | Atomic block. Copy can join an existing transaction. `J/jni.cpp:2752–2813` writes setShort in big-endian order. `J/jc_types/jc_array.cpp:1405–1468 copyPrimitiveEntriesFrom` delegates persistent ranges. Capacity refusal can become TransactionException |
| Non-atomic copy/fill | `J/jc_bytecodes/bc_invoke.cpp:1007–1018,1118–1143` intercepts the external non-atomic copy. `J/jc_handlers/flashmemory.cpp:3043–3170 writePersistentArrayRange` preserves those changed bytes across ordinary abort. A tear may leave partial changes |
| Transaction-created references | `J/context.cpp:559–597 noteTransactionAllocation` and end hook clear tracked references on abort, including retained holders. Exhaustive coverage of allocation origins remains open |
| Transient contents | RAM only, outside atomicity and rollback. Matching lifecycle event clears contents |
| OwnerPIN retry state | `J/jc_handlers/flashmemory.cpp:2652–2742 setPersistentFieldDurableRecord` and `S/pico_filesystem.cpp:3057–3118 fs_commit_tag` commit a selected record separately and reconcile rollback state. A failed operation can require recovery. Validation state lives in native session fields |

**DELETE exception to snapshotting.** `J/jc_handlers/flashmemory.cpp:103–105,441–458,854–865 beginUnsnapshottedWriteTransaction` documents why copying every deleted record exhausted RAM. On ARM this path first syncs earlier changes, defers publication and omits per-record snapshots. Rollback reopens the committed store with `fs_init`. Reload failure marks recovery required. The PC branch retains copies because its ordinary backend writes synchronously. Do not extrapolate transaction memory cost from one backend to the other.

For detailed recovery properties see SA §9 G1–G2. The above describes mechanisms and intended operation boundaries. T7–T8 exercise selected rollback and interrupted-write cases.

## 16. Lifecycle and reconstruction after reset

```mermaid
sequenceDiagram
 participant B as Firmware
 participant F as Filesystem
 participant C as CAP registry
 participant V as Runtime
 B->>F: fs_init
 F->>C: Scan and validate headers
 F->>F: Select snapshot and replay complete groups
 B->>V: Card activation clears volatile selection
 B->>C: restoreInstalled
 C->>F: Reconcile install journal and lifecycle
 C->>V: Attempt first restorable instance
 B->>V: Later SELECT resolves requested AID
```

`S/pico_filesystem.cpp:2947–3040 fs_init` resets RAM accounting, checks image placement, scans CAPs and restores a current snapshot. Older supported formats migrate via another slot. A proven older generation can remain usable if republishing over a rejected newer one fails. With no restorable snapshot, a readable CAP or matching current/legacy header magic blocks empty initialization. That predicate does not check every flash byte. A replay error stops startup.

`S/ccid_device.cpp:775–804 process_message` handles IccPowerOn separately from boot. `S/cap_load.cpp:529–544,1991–2013 recover_pending_lifecycle_state, restoreInstalled` first replays installation journals, then invokes dynamic reconciliation. `S/gp_lifecycle_recovery.hpp:16–59 recover_lifecycle` removes disabled staged CAPs, clears enabled packages lacking code and removes instances lacking roots. Failure stops this pass. After orphan cleanup the search stops at the first successful instance restore. The routine returns void. An ATR establishes reader activation, not successful restoration of every applet.

| Event | State transition and owner |
|---|---|
| Re-select | CCID requests deselect, then re-enters select/process with flags. The previous callback result is discarded by the routing layer. Selection success is decided separately (§11) |
| CCID power off/on | Both clear selection, session, LOAD, paging and manager continuation. Off sets inactive, on sets active and returns the ATR after attempted restoration |
| VM reset cleanup | `J/main.cpp:2163–2202 choupi_vm_clear_selected_applet` releases OneShot, attempts applet abort, clears pending response, shareable state and both transient events for selected and inactive contexts. It skips deselect code. An abort error is traced |
| USB bus reset | `S/ccid_device.cpp:1554–1585 driver_reset` drops endpoints, selection, session and transfer state. Do not assume every manager queue or suspend event has the same reset semantics |
| Actual loss of power | RAM handles, frames, buffers and transaction snapshots disappear. Recovery starts from durable stores, independent of whether any callback ran |

## 17. End-to-end navigation

Use the following routes to follow one request across chapters. T numbers are current host observations. H numbers refer to historical reports (§20). A named path without a result is a test target.

| Flow | Entry → intermediate state → observable exit | Check |
|---|---|---|
| L01 Empty boot | main_arm → empty-store guard → self-tests → ISD reader (§§5,16) | H1 |
| L02 Populated boot | fs_init → validated generation and CAP cache → restore by root (§§9,16) | T8, recovery model only |
| L03 Activation | 62 → cleared VM/session → restoreInstalled → ATR (§16) | H1 indirect, physical event matrix open |
| L04 LOAD | E6/02 → E8 staging → component views → enabled slot (§§8–9) | T5, T14, H1 |
| L05 Install | E6/0C → install locals → register → journal → instance (§9) | H1, H3 |
| L06 SELECT and command | A4 → restore → token 6 → token 7 → sync → DataBlock (§§7,11) | T1, T4, H3 |
| L07 Extended | XfrBlock → case 3E/4E → capability check → 1,029-byte array or 6700 (§11) | T4, supported profile |
| L08 Native return | Pool token → ROM → native index → C++ → typed push → caller (§§10,13–14) | B1 generated case, T6 |
| L09 Long crypto | Native work → progress callback → extension if due → final response (§§7,14,19) | T3, T15–16, H2 |
| L10 Commit | Field index → tag → typed record → overlay → group or snapshot (§15) | T7–8 |
| L11 Abort | Before-images → cache invalidation → tracked references nulled (§15) | T7 |
| L12 Deselect/reset | Callback or implicit reset → appropriate clear events → inactive (§16) | SA §11, incomplete |
| L13 Delete | E4 → dependency decision → logical commit → metadata cleanup (§9) | T12, H1–2 |
| L14 Reclaim | Request/pressure → safe point → roots → bounded erase and compaction (§§12,19) | T17–18 |
| L15 Exception | Throw → range/type search → handler or unwind → response cleanup (§§10–11) | T6, T15 partial |
| L16 Interruption | Select snapshot → replay complete groups → reconcile registry (§16) | T8 simulated, H4 candidate-specific |


## 18. Reading errors across boundaries

Start with the layer that produced the error. A PC/SC transport failure, a CCID slot status, an APDU status word, a VM exception and a filesystem status have different domains. A successful command can also report a negative application result such as a false signature verification.

| Boundary | Translation and continuation |
|---|---|
| USB → CCID | `S/ccid_device.cpp:1640–1781 driver_xfer` handles transfer errors and rearming. A malformed frame can be dropped without a card status. An extension completion must not consume a pending final response (`S/ccid_progress_flow.hpp:55–82`) |
| Card command | `process_message` (842–945) starts with 6D00 unsupported instruction. More specific routes override it. CLA errors precede dispatch (§7). Bad parameters can give 6A86. 61xx requests byte continuation and 6310 continues registry enumeration |
| Installation | `S/cap_load.hpp:40–69 failureStatusWordForStage` maps missing package to 6A82, absent import to 6A88, invalid data, failed install or duplicate/full registry to 6A80, unavailable transaction to 6985 and storage stages 6/8 to 6581. Reconcile after late errors before assuming absence |
| Execution | A failed method extent or operand check raises a VM exception. Java may catch it. `Interpretor::run` returns explicit ISO status or an unhandled failure (§10). `choupi_vm_process_applet` discards output on most errors and aborts unfinished applet work (§11) |
| Native API | `J/context.cpp:1432–1482` stores and consumes System, APDU, Crypto and Transaction reasons. A missing algorithm differs from an uninitialized key, bad arguments or illegal operation state. Handle the Java exception before falling back to card-level status |
| Resource pressure | `S/recoverable_allocation.cpp:254–322 operator new` can release reserve and throw bad_alloc in guarded scopes. Frame insertion maps that to StackOverflowException. Do not promise graceful handling for every unguarded platform allocation |
| Filesystem | [ABI return values](FILESYSTEM_ABI.md#return-values) distinguish capacity (1), missing tag (2), invalid tag (3), lock (81 hex), offset (82 hex) and I/O (83 hex). A missing default field is recoverable. Failed sync can override applet output. Failed startup restore prevents the loop |

## 19. Resource and performance architecture

### B1 — measured build artifact, separate from R

A preserved clean-checkout build at `36aa6d5adcf484315a251b903bb6cab623a10158` provides a concrete ARM example. No firmware source, profile or gitlink changed from that candidate to R. One integration test and several documentation and assessment files did change. Build identity still differs. Under `build/clean-checkout-36aa6d5a/build/`, `arm/build-provenance.txt` identifies normal max_crypto, deletion on, three diagnostics off. SHA checks of ELF, original UF2, configuration and host generation manifest passed. The generated JSON equals the 183-entry max_crypto map at R. All five false entries are 4096-bit RSA key/CRT/key-pair options. See the [register](FUNCTIONAL_ARCHITECTURE_PROGRESS.md) for hashes.

- `nm -n` places __flash_binary_end at 0x10099A18. Subtracting XIP base gives 629,272 bytes of address span. `size` reports text 633,348, data 0 and BSS 353,584 bytes. Section accounting and flash extent answer different questions. UF2 file size includes framing.
- __bss_end__ is 0x20058E10 and __HeapLimit is 0x20080000. The calculated gap is 160,240 bytes before runtime allocation and alignment. The linked __StackBottom to __StackTop interval is 0x20081800–0x20082000 (2,048 bytes). Linker symbols are not stack high-water measurements or the Java operand stack.
- `tools/rom-api-inventory.py:10–81` matched the extracted ROM to the linked binary interval and compared generated JNI headers. It counted **449 native signatures and 217 remaining concrete Java signatures** (27 in javacard/framework), including OwnerPIN.checkPIN and Util.arrayCopy. The inventory includes internal and inaccessible packages. It is not a supported-method count. This gives concrete evidence of the INV-03 migration gap on B1. The PROFILE-01 backlog count of 338 belongs to an earlier inventory.

### Budgets that interact

| Resource | Bound and consequence |
|---|---|
| Filesystem | 8,192 × 8 bytes of RAM index plus a 96 KiB arena. `S/pico_filesystem.cpp:88–111 overlay_byte_limit` caps arena usage at min(98,304, 163,840 − 4,096 − 1,024 − 8 × file count). At 8,192 entries this gives 93,184 bytes. Both INV-28 ceilings exist but cannot be fully used simultaneously. Tag bytes and tombstones also cost space |
| Transaction | `J/jc_handlers/flashmemory.cpp:73–108,190–205` caps enforced accounting at 0x7FFF. Charge includes old payload when present, tag and three metadata bytes. New records need an erase marker. Snapshot capacity and free filesystem bytes can fail independently |
| VM | 256 words plus kind/owner arrays and up to 64 frames (§10). `J/jc_config.h:31–36` declares 40 applets and 64 package IDs. Published dynamic slots are only the upper eight |
| Transfer | LOAD staging alone reserves 66,560 bytes (§9). USB and Java buffers have distinct copies and lifetimes (§§7,11). The maximum Java response after setOutgoingNoChaining is min(252, Le) |
| Native workspace | Digest state is fixed (§14). Buffered signature input grows by doubling from at least 64 to at most 32,767 bytes (`J/native_signature.cpp:345–370`). Old and new buffers coexist. The [profile](supported-profile.md#known-exclusions-and-limits) reports 16,384-byte success and NO_RESOURCE during growth on 07E7 max_crypto, 2026-12-12. This is path-specific |
| Time | `J/interpretor.cpp:52–87,231–235,568–577` selects 5,000,000 µs for install and 3,600,000,000 µs for ordinary applet entry, with a host override. An execution budget is not a host timeout or a latency guarantee |

**Heap pressure.** `S/choupi_pico2.cpp:227–263 choupi_available_transient_memory_bytes` adds allocator free bytes to the unused program-break gap. The total does not guarantee a single contiguous allocation. `S/object_deletion_policy.hpp:7–81` preserves 16 KiB for non-Java work. RAM collection becomes eligible below 24 KiB or after 128 allocations, subject to cooldown and transaction state. Persistent reclamation has a distinct 20 KiB trigger, empty-stack requirement and eight-APDU retry delay after a fruitless attempt. `J/persistent_inventory.cpp:797–873,1175–1216,1499–1535 reclaimUnreachableObjectDeletionBatch` reuses one root trace and sorted tag lookup, scans applet candidates first and spends remaining erase/time budget on package statics. Incomplete work defers the second scan. A deletion batch can trigger compaction under pressure or after 256 tombstones.

**Long calls.** `S/choupi_pico2.cpp:73–98 choupi_native_crypto_progress` checks the execution budget and services the watchdog. `S/ccid_progress_flow.hpp:97–136` gates USB work on an active operation and an outstanding or due extension (one-second interval). It checks endpoint availability before submission. The USB callback can queue a message, but `S/ccid_device.cpp:1798–1818 choupi_ccid_task` alone dispatches it and clears the APDU payload while retaining the header for deferred output. This avoids entering a second APDU inside a native operation.

**Measured costs.** In [progress](../progress.md) step `20261215-3100-c12-04-flash-metric` a diagnostic max_crypto run on 22A9DEAAA3D09795 with profiling and test hooks recorded sync_bytes=0 and journal_bytes=256 for the failed final LOAD cleanup versus 512 journal bytes for the successful block. One observation per case, no general write rate. H2 below supplies normal client timings. No new performance or wear measurements were made.


## 20. Functional verification and traceability

Read these layers in order. A compiled function can be unreachable, a support response can lack a working operation, and a working operation can still fail after reuse or reset.

```mermaid
flowchart LR
 R[Product requirement] --> S[Source path and gates]
 S --> B[Generated selection and binary]
 S --> T[Host unit checks]
 B --> P[Physical client campaign]
 V[PC integration and independent oracle] --> D[Compare observations]
 P --> D
 T --> D
 D --> L[Scoped result and gaps]
```

### 20.1 Current observations at R

Each T row ran via `./tools/test-` followed by the wrapper suffix. Sources are relative to `tests/unit/` unless specified. The host checks use repository wrappers and leak detection was disabled because of the recorded ptrace limitation. PASS-line counts are not necessarily unique test cases. The [execution register](FUNCTIONAL_ARCHITECTURE_PROGRESS.md) includes replay instructions.

| ID | Wrapper and source | Expected behavior and actual host result |
|---|---|---|
| T1 | ccid-apdu-route · `ccid_apdu_route_test.cpp` | Basic/proprietary delivery and routing exclusions, 45/0 |
| T2 | ccid-rx-framing · `ccid_rx_framing_test.cpp` | Lengths, slots, state and fragmentation PASS |
| T3 | ccid-progress-flow · `ccid_progress_flow_test.cpp` | Extension and final transfer ordering, 43/0 |
| T4 | short-apdu · `short_apdu/{short_apdu,apdu_context}_test.cpp` | Length parsing and context lifetime, 155 PASS lines including buffer persistence across a switch and unavailability after processing |
| T5 | cap-constant-pool-validation · `cap_constant_pool_validation_test.cpp` | Initializer type, Export and invocation mapping, 99/0 |
| T6 | stack-frame-guards · `stack_frame_guards/stack_frame_guards_test.cpp` | Word kinds, frame limits and underflow including swap_x, 38/0 |
| T7 | persistent-transaction · `persistent_transaction/persistent_transaction_test.cpp` | 290 PASS lines, fail=0. Includes `abort_invalidates_explicit_foreign_root_return` and `non_atomic_array_range_survives_overlapping_atomic_write_and_abort` |
| T8 | rp2350-fs-overlay · `rp2350_fs_overlay/rp2350_fs_overlay_test.cpp` | 189 PASS lines, fail=0. Includes `journal_append_every_power_cut_is_atomic`, legacy migration and exact capacity after refusal. Simulated media |
| T9 | native-selftest · `native_selftest/native_selftest_test.cpp` | 20 PASS lines, fail=0 including missing KAT refusal. Host family behavior only |
| T10 | javacard-support.py · `test_javacard_support.py` | Generator tests, 19 OK |
| T11 | gp-registry · `gp_registry/gp_registry_test.cpp` | Exact TLV bytes, lengths, first and subsequent queries, 54/0 |
| T12 | gp-delete · `gp_delete/gp_delete_test.cpp` | Package clearing, rollback, sync and commit failures, 26/0 |
| T13 | gp-get-data · `gp_get_data/gp_get_data_test.cpp` | Manager response data, 32/0 |
| T14 | cap-static-field → test-cap-parser · `cap_parser/cap_parser_test.cpp` | Parser PASS, 4,237 checks, 100,000 generated inputs, 48 corpus files. Four ignored-return-qualifier compiler warnings in jc_cap_class.hpp and jc_cap_header.hpp |
| T15 | execution-budget · `execution_budget/execution_budget_test.cpp` | Deadline, nesting, progress, wraparound, unwind and subsequent APDU PASS |
| T16 | native-progress-guard · `native_progress_guard_test.cpp` | Progress guard, 6/0 |
| T17 | object-deletion-policy · `object_deletion_policy_test.cpp` | Reclamation thresholds, 25 checks PASS |
| T18 | persistent-inventory · `persistent_inventory/persistent_inventory_test.cpp` | Root enumeration, cursor and alias depth, 22 PASS lines, fail=0 |
| T19 | apdu-util · `apdu_util/APDUUtilTest.java` | Host Java CLA utilities, 17/0. Does not execute firmware |
| T20 | native-index · `tools/test-native-index:13–65` on B1 ARM header | **8 passed, 1 failed, exit 1**. All 449 bitmap cases matched. The APDU global-array assertion failed |

T20 reproduces SEC-NATIVE-INDEX (SA §13 V10). The pattern at lines 55–61 accepts only whitespace between call and conversion. The three B1 conversions are present at 1518, 2457 and 2613. The instance getter at 2455–2457 inserts `native_receiver_scope_entered = false`. This explains the textual mismatch. T4 exercises a different level. Neither observation substitutes for executing every generated binding.

`./tools/fixture-path --verify` passed 104 files including 48 API CAPs. [Fixture policy](../tests/README.md) and [manifest](../tests/fixtures/manifest.json) pin unchanged JCAlgTest 1.8.5/jc305, additional 1.8.6/jc32 and client 1.8.6-20261201-1155. Both variants use the same AIDs and must be switched by deletion. Compare jc305 with the pinned jCardSim report using the documented version pairing. The 15 PQCKeyFactory/KEM probes on jc305 can return 6A86. Evaluate them on jc32. Windows packages default to jc32 even for long runs, with PICO_JCVM_RUN_CAP=jc305 as override. The independent Java Card API suite uses `tools/run-api-test` and its own client.

### 20.2 Historical observations

These are reviewed reports, not reruns. Locate the exact Step-Ids in [progress.md](../progress.md). H1 and H2 share empty-card UF2 `611a5e2a8c52ad26a615e233d64b05a5d5a04511b7ba14fb24138fbaf76c6d88`, normal max_crypto candidate 36aa6d5a. The original build UF2 in B1 has a different hash.

| ID | Environment and evidence | Result and boundary |
|---|---|---|
| H1 | `20261215-5400-campaign-36aa6d5a`, Linux chip 07E74C5D7A038DEC, reader suffix 01 00 | Three clean-flash passes, each 259/259 declared jc305 capabilities, 19 jc32 PQC rows and ISD-only cleanup. 64/65-frame batch 6/0. 25 physical runners passed after supplying a missing local CAP for one runner. The diagnostic reflash runner was excluded |
| H2 | `20261216-1246-windows-resume`, Windows chip 4CDA5BC1B136E46A, Pico2 JCVM CCID 0, jc32 | 1,388 original plus 545 resumed cases. 981 timings, 924 NO_SUCH_ALGORITHM, 28 illegal-value/use. DELETE 4.934 s, ISD only. 410 timings marked CHECK and seven nonpositive averages. Split-session coverage, no uninterrupted-run or general throughput claim |
| H3 | [TODO API-03](../TODO.md#api-03), normal EE11, independent 3.0.5 client. `20261213-0833-ctx03-same-cap-acceptance`, VPCD and normal 07E7 | Service 124 calls passed, Core/Multi/Ext 277 passed and 14 documented unsupported. Optional imports failed installation with 6A88 and registry rollback. Focused sibling identity, static restore, transient and delete/reinstall checks passed. Different images |
| H4 | `20261214-5900-power-removal-pass`, Windows 4CDA5BC1B136E46A, candidate 6efec0c0 | Accepted three consecutive physical cuts in power-removal_20261214_215454. An earlier attempt had a reader loss. Candidate 36aa6d5a has a user waiver and no such evidence. Neither result transfers to R |
| H5 | `20261211-0008-aead-tamper-vectors`, normal max_crypto PC, `tools/test-symm-crypto-vpcd` | 230/0 including 13 added CCM/GCM cases. [Vector inventory](security/crypto-vectors.md) identifies independent oracles, KAT runners and remaining coverage |
| H6 | `20261213-1321-capin06-close` reviewing `20261211-0842-capin06-ectester-physical`, normal F42D | ECTester 0.3.2 CAP and 0.3.3 reader, Descriptor LOAD, signature 23/23, default 7/13 with recovery and cleanup. Partial interoperability |

For further differential work use `tools/compare-jcalgtest-support.py` with the manifest and reference, `tools/check-jcalgtest-pqc-support.py` for preview rows and the [physical runbook](jcalgtest-physical-runbook.md). [API-03](../TODO.md#api-03) records how plain VPCD storage exhaustion skewed an earlier support comparison. The overlay rerun and reconciled report matched 257/257 declared emulator rows. Host ALG_TRNG scope differs from hardware. A row match does not establish a hardware known-answer result.

### 20.3 Product requirement matrix

All 27 active [SPEC](../SPEC.md) identifiers appear below. INV-17 (wear) and INV-29 (latency) are deliberately unassigned. Section pointers include the named source ranges in those sections. “Source” means inspected at R, B1 means artifact analysis, T means current host run and H means historical. These dispositions describe functional coverage and leave security judgments to SA §14.

| ID | Obligation and applicable contract | Responsible mechanism and implementation status | Verification and remaining limit |
|---|---|---|---|
| INV-01 | RP2350 ARM | §§5–6 main_arm and CMake target implemented | B1, H1. Hazard3 excluded |
| INV-02 | Interpret installed CAPs | §§9–10 JC_Cap and Interpretor implemented | T14, H1. No JVM class loader |
| INV-03 | Native APIs and crypto | §§13–14 bc_impdep1 and generated bridge, **partial** | B1 concrete Java methods remain, PROFILE-01. T20 failed |
| INV-04 | Vetted primitives and physical KAT | §14 native backends, configuration-dependent | T9, H5–6, vector inventory. Physical coverage incomplete |
| INV-05 | One core and USB context | §§5,19 main loop and progress hooks implemented | T3, T16, source. No second-core design assumed |
| INV-06 | CCID over Linux/Windows PC/SC | §7 driver and process_message implemented | H1–2. Windows interruption unresolved |
| INV-07 | Classic 3.0.5, preview subset, CAP compatibility | §§3,9–14 parser, ROM and runtime partial | T5, T14, H1, H3, H6. See profile |
| INV-08 | Honest capability reporting | §§6,14,20 profile selection and factory errors implemented for mapped paths | T10, H1 and differential report. Unprinted variants need direct tests |
| INV-09 | ISO APDUs and exclusions | §§7,11 parse_applet_apdu and Context implemented | T1–4, T19. Basic channel, no T=1 WTX |
| INV-10 | Empty shipped card | §6 package-empty-card-uf2 implemented | H1–2. Development cycle preserves state |
| INV-11 | GPPro management | §§8–9 process_message and CapLoadSession subset implemented | T11–14, H1–2. Full late-failure coverage open |
| INV-12 | Replaceable initial test key | §8 Scp03Session::putKey implemented | SA §9 B2 and §13 V2. Public initial key intentional |
| INV-13 | Persistence and transient clearing | §§11–16 fs_init and clearTransientArrays implemented | T7–8, H3–4. Event coverage partial |
| INV-14 | Atomic updates and recovery | §15 FlashMemory_Handler and replay_journal implemented with cross-store limits | T7–8, H4. Physical interruption matrix incomplete |
| INV-15 | Reachability-safe reclamation | §§12,19 requestObjectDeletion and persistent inventory enabled | T17–18, historical MEM-01 T8. Mixed-owner coverage incomplete |
| INV-16 | Bounded repeated allocation | §§11–14 reuse, streaming and cleanup partial | T4, H2 and RESOURCE-02. No universal plateau proof |
| INV-18 | Uploaded CAP execution model | §§9–10 checks at admission and execution partial | T5–6, T14, SA C2/D2. Full verifier planned |
| INV-19 | Isolation and shareable objects | §§11–12 contexts and proxies partial | H3, SA §9 E. General cross-applet coverage open |
| INV-20 | Best-effort side-channel measures | §14 native backends, limited scope | SA §§9 F2,15. No resistance or certification claim |
| INV-21 | Key storage | §§12,14–15 ordinary persistent objects implemented | Source and SA F2. Dedicated storage planned |
| INV-22 | Controlled malformed-input handling | §§7,9,18 framing, validation and status translation partial | T1–5, T14, SA §13 V1–3. No exhaustive recovery proof |
| INV-23 | Build-time profiles | §6 load_config and generated selection implemented | T10, B1. Other profile binaries unverified |
| INV-24 | Normal/diagnostic modes | §6 tools/build and CMake gates implemented | B1 flag record. Full binary diagnostics exclusion unverified |
| INV-25 | CPLC and result identity | §§6,8 tools/build and GET DATA implemented | T13, B1 and H1. Match the actual packaged hash |
| INV-26 | Unchanged pinned inputs | §20 fixture selection implemented | 104 files verified. Preserve variant and client pin |
| INV-27 | Physical acceptance protocol | §§6,20 deployment and external campaigns defined | H1–4 scoped. No R acceptance claimed |
| INV-28 | Flash, packages, overlay, digest | §§9,14–15,19 layout, tables and streaming implemented | B1, T8, calculated joint bound. No long digest run here |

The [active release plan](../TODO_v04.md) and [backlog](../TODO.md) track work against these obligations. CAPIN and RV items refine §§9–10, CTX-01/03 refine §§11–12, PROFILE-01 and API-01/03 refine §§13–14, PERSIST-01/02/03 and RESOURCE-01/02 refine §§15–19. GP-01 tracks management and replacement checks. HOST-01, LONGOP-01, JC-RESET-01 and AC-01/02 track interoperability and acceptance. They are work items, not additional product invariants. Security requirements v3 use their own [ledger](../security/requirements.yaml) and [validation plan](security/pico-jcvm_Security_Validation_Plan.md).


## 21. Why the design looks this way

| Decision and evidence | Consequence for a change |
|---|---|
| **Required**, INV-01–05. One Cortex-M33 interprets upstream CAPs with native primitives. `CMakeLists.txt:438–450` explicitly avoids competing USB workers | The shared engine makes host tests useful, but a long operation needs progress callbacks to keep the reader responsive. A second core would change endpoint and state ownership |
| **Inferred** from §§9–10. Pool tokens, component views and member-function dispatch keep uploaded code in CAP form | No separate target code generator or persisted machine addresses. Each invocation can require table walks. A change to an opcode must agree with width decoding, admission, execution and operand kinds |
| **Inferred** from §§10–12. Word-sized references and parallel metadata keep stack payloads compact | Owner and kind must follow every stack copy, field store, exception and shareable return. `9cb9ca14` illustrates why a frame also restores sibling instance state |
| **Documented** in `J/jc_types/jc_array.hpp:57–97` and `S/pico_filesystem.cpp:88–111`. Pack frequently retained metadata and use a snapshot occupancy bitmap | More space for application state, with version-aware restore and a joint byte/slot limit. Static state uses package tags while instance state uses owner roots. Changing either affects alias tracing |
| **Documented** in `S/pico_filesystem.cpp:213–264`. Skip net-zero writes and group dependent records for referential consistency | Small commits can append instead of erasing a full slot. Boot pays replay cost. Torn tails and compaction need another publication path. `41af0b7e` records paired-cut work |
| **Documented** in `S/gp_lifecycle_recovery.hpp:8–16`. Two independently updated stores require idempotent reconciliation | Package code can stay in XIP while individual objects change. A late failure cannot be diagnosed from a status word alone |
| **Documented** in `CMakeLists.txt:74–81,238–257`. Trim unused library features and embed only the ROM record chain | Profile changes affect generated metadata and library configuration together. Binary size and support must be checked together. The complete generated method list still overstates accessible APIs |
| **Inferred** from §§13–14. Common factories delegate to specialized backend state machines | Streaming limits digest RAM, whereas buffering simplifies some multipart operations at the cost of peak RAM. Software and Pico paths have different resource and timing behavior |

## 22. Limits, discrepancies and open work

- **Deliberate scope.** One basic channel, one active selection, no ISO command chaining or T=1 WTX. Presence of MultiSelectable in an API list does not supply a concurrent channel lifecycle. The GP subset exposes registry state and supported transitions. No general card personalization/lifecycle suite is claimed. The public SCP03 test key is intentional, including in released images.
- **Compatibility.** [API coverage](supported-profile.md#java-card-api-coverage) distinguishes framework, service and APDU facilities from partial security, crypto, RMI and shareable functionality. Optional packages including javacardx.external, biometry, math, string and TLV are outside declared support. Even generated method bodies in those namespaces do not prove an installable dependency. ECIES and XDH are unavailable. The 3.2 preview adds specific APIs only. CFB/XTS factory evidence does not settle physical algorithm validation. asymm_crypto selects 4096-bit RSA separately from max_crypto.
- **Implementation gaps.** INV-03 migration remains under PROFILE-01 (§19). INV-18 has no complete on-card type/link proof. Descriptor-free static initializer and Export interpretation remains an owner decision. INV-19 has scoped sibling and shareable evidence, with broader isolation incomplete. [C12R2-D1 through D4](../TODO_v04.md#deferred-from-the-second-capin-12-review-2026-12-15) also track failed store, cleanup and proxy comparison uncertainty. Do not equate refused LOAD with proven absence.
- **Operational limits.** Fixed package slots, growing rollback metadata, fragmentation and retained contexts constrain workloads. An applet can run out of memory within a command before post-command collection. Mixed-owner reclamation and interrupted cross-store recovery need more evidence. An earlier report of a completed Linux T8 campaign does not close RESOURCE-02 or Windows timing questions.
- **Verification debt.** T20 remains red. H2 has an unresolved interruption and timing quality issues. H6 is partial. Raw control ABORT, suspend, cold registry behavior, full native equivalence and exact-R hardware results remain unverified. These gaps do not change a candidate waiver. See SA §§14–16 for security judgments.
- **Coupling.** Routing and management share `ccid_device.cpp`. `J/main.cpp` coordinates context retention, applet callbacks, collection and response preparation. `FlashMemory_Handler` and the board filesystem share a transaction-active signal. Tests of one layer cannot reveal every ordering dependency.

## 23. Implementation navigation and consistency review

### Where to start a change

| Question | Follow the producer through its consumers | First regression checks |
|---|---|---|
| Add a native method | §6 API/token inputs → §13 generator and membership → receiver conversion → implementation → profile and manifest → linked ROM | T10, T20, ROM inventory, independent API suite and physical KAT where applicable |
| Change a CAP component | §9 parser → import and method views → §10 offsets → §15 restored records | T5, T14, H1 install path |
| Change command routing | §7 frame/CLA → §8 manager or §11 applet → pending response and sync | T1–4, T11–13, then both VPCD and ARM |
| Change instruction or field semantics | §10 decoder, frame and handlers → §12 slot/type and owner → §15 serialization | T5–8, T15, same-CAP and cross-context suites |
| Change durability | §15 typed write → before-image and overlay → §16 restart → §19 reclamation | T7–8, T17–18. Follow AGENTS for profiling counters and normal hardware evidence |
| Explain a missing capability | Compare generated profile, reachable ROM import, factory gates, key readiness, backend and test variant | T9–10, B1 methodology, H1 support and H5 operation oracles |

### Cross-document results

The [SA plan](../security/SECURITY_ARCHITECTURE_PLAN.md), [register](../security/SECURITY_ARCHITECTURE_PROGRESS.md) and SA §17 supply the reverse index into enforcement and existing evidence. The following comparison covers both the SA committed at R and the local 20261216-1102-architecture-review corrections. The latter are working evidence, not part of R.

| Functional sections | Complementary SA sections | Result of comparison |
|---|---|---|
| §§1–6,19 | §§2–3,6,8 | Same ARM source target. SA's baseline local artifact is not the B1 build examined here. B1 narrows the linked-ROM uncertainty for that candidate only |
| §§7–8,16,18 | §9 B1/B2 and §11 | Same router and selection state. Working corrections distinguish SELECT, deselect, open data and manager continuation. Explicit queue clearing at card power events is absent from driver_reset. USB event equivalence remains unresolved |
| §9 | §9 C1/C2 and §12 | Same staging and publication boundaries. INSTALL repeats executable checks. The corrected discussion distinguishes a failed store from subsequent cleanup and a postcommit failure |
| §§10–12 | §9 D1/D2/E | Same bounded frames, owner-bearing words and context restoration. The older [security notes](security/architecture-security.md) on unused stack cleaning are superseded by `Stack::pop_Frame` and SA §16 |
| §§13–14 | §9 F1/F2, §13 V10 | Generated native and streaming examples agree with the division of responsibilities. B1 confirms remaining Java signatures. The failed textual assertion persists. Neither source supports treating a manifest as hardware verification |
| §§15–19 | §9 G1/G2 and §§10–11 | Same separate stores and RAM lifetimes. `fs_init` restores media. `restoreInstalled` performs the subsequent lifecycle pass. The working corrections narrow assumptions about damaged headers and failed aborts |
| §§20–22 | §§13–16 | Same evidence tiers and open limits. H2 adds split-session client results after the SA implementation pin. No change to requirement status, security verdicts or acceptance decisions |

To update this document, diff the recorded baseline including gitlinks, generated inputs and fixtures. Follow each changed producer to its consumers in the table, recheck source anchors and recompute image-derived claims. Keep old results attached to their own build. For terms used throughout, **AID** identifies a package, module or instance according to the containing record, **PC** inside a frame is the program counter, **XIP** is memory-mapped execute-in-place flash, **overlay** is the mutable record layer above ROM, and **root** is a starting point for resolving or retaining an object graph.
