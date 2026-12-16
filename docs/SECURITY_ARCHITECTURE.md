# Pico JCVM security architecture

## 1. Executive summary

A host can ask the card manager to install a package. Once installed, the package can ask the virtual machine to execute instructions. Neither request gives the package the right to choose a native function, name another applet's private memory or alter the recovery record. Those decisions occur at different times and use different identities. Their separation is the central protection of this educational card.

The implementation relies on trusted firmware interpreting potentially hostile bytecode in a shared address space. It checks structure, selected links and control flow before execution, and checks operands, access and transitions while executing. It does not establish a complete static typing proof. Persistent records and recovery protocols carry decisions across resets. The default administrative credential is public. The invariant ledger records two pass decisions, sixteen partial assessments, four unassessed properties and two failures. The failures concern single-fault protection and the full set of reset and deactivation events (§14). Do not rely on this platform for security-critical use.

## 2. Scope and reading the evidence

R = `c4f12bcfbfad4ae35f3cec76d8b72823bbc53a39`. R pins the implementation, configuration and ledger. The architecture document, execution register and SEC-NATIVE-INDEX task first appear in `05946e13`. Source line ranges refer to R. In all source citations, **S** expands to `src/` and **J** to `choupi/src/` throughout. Evidence keys V1–V10 refer to §13. SEC numbers refer to SEC_SPEC.md, e.g. 018 means SEC_INV_018. Product INV numbers refer to SPEC.md, which prevails over security requirements v3 in a conflict. The latter's INV numbers are security IDs. Observations here do not change either specification or the assessment ledger.

Scope is the ARM Cortex-M33 full VM on Raspberry Pi Pico 2, `rp2350-arm-s`, normal `max_crypto`, deletion enabled and telemetry, profiling and test hooks disabled. The selection describes source behavior. The local binary has different provenance. Local build/arm/build-provenance.txt describes baseline at CPLC source FA5D1C445D13293C. Support selection SHA and the hash of the whole configuration are distinct. The latter is `acdf5562b098c0d429e46aee91f3fd873b4bbeb0f157430320a935ded54b7c1d`. For another image match CPLC, UF2 digest, effective flags, generated support list, JNI header and ROM hash before transferring a claim.

Pins under choupi/javacard-sdk are javacard-api ea7259be9508, nested sdks 282c7f510d70, rommask 6736a0cd93bc and capmap-free c94b09a128ea. choupi/os is f12c59797c24, nested STM32CubeF4 5d01400afd60 uninitialized. Full pins are in security/SECURITY_ARCHITECTURE_PLAN.md §1. PC OS/VPCD, simulator, smoke and Hazard3 observations do not establish RP2350 behavior. No dependence on an STM32 executable is assumed.

The observed local ARM cache names arm-gnu-14.2 and .local-toolchain/sdk. That SDK checkout resolves to 079c6f39023649b154152db30f1d781e884879bc, Mbed TLS 0bebf8b8c7f07abe3571ded48a11aa907a1ffb20 and TinyUSB 86ad6e56c1700e85f1c5678607a762cfe3aa2f47. These are local observations. No fresh R firmware was built.

## 3. System architecture · A

```mermaid
flowchart LR
  H[Host and PC/SC] --> U
  subgraph Trusted ARM firmware
    U[TinyUSB and CCID] --> R[APDU router]
    R --> M[Manager and SCP03]
    M --> L[CAP admission]
    L --> C[Package registry]
    R --> V[Selected context and interpreter]
    C --> V
    V --> N[ROM bridge and native APIs]
    N --> K[SDK and crypto libraries]
    V --> F[Object store and recovery]
    M --> F
  end
  X[Untrusted CAP bytes] --> H
```

Terms used below include CAP (converted applet package), AID (application identifier), APDU (application protocol data unit), CCID (USB chip card interface device), GP (GlobalPlatform), SCP03 (Secure Channel Protocol 03), JCRE (Java Card runtime environment), SIO (shareable interface object), PC (program counter in interpreter discussions) and KAT (known-answer test). Status words and instruction bytes are hexadecimal.

The registry stores untrusted content under trusted bookkeeping. The VM fetches instructions from that content. Native code and the registry remain inside the trusted computing base (TCB). In particular, a package becoming resident changes its reachability while leaving its trust class unchanged.

`CMakeLists.txt:109–183,325–377,434–452` selects VM and algorithm sources, PQC glue, SDK libraries, diagnostics, deletion and ROM dependencies for pico2_choupi. `S/choupi_pico2.cpp:327–429 main_arm` services USB, initializes storage, loops on fs_init failure, reports boot self-test failure bits for AES, SHA256, RNG, RSA and EC, enables a watchdog and invokes the starting ROM method. The main loop services deferred CCID work. USB class callbacks can also run in a worker IRQ (§11). The target excludes the legacy J/main_arm.cpp through CMakeLists.txt:108–111. A watchdog is a liveness fallback. Successful restart alone says nothing about atomicity.

`S/flash_layout.hpp:6–40 flash_layout` separates a 1 MiB firmware window from eight 0x11000 CAP slots, two 0x28000 filesystem slots and mirrored CAP headers, with space reserved for legacy data. These are storage offsets. They impose no CPU access permissions. The historical linker map in docs/security/containment.md §Layout distinguishes the heap-resident Java stack from the native core stack in SCRATCH_Y. No application-enforced MPU domain per applet, execute-never policy or privileged service transition was established in this target's startup and dispatch. SDK defaults and exact stack high-water marks remain unverified.

## 4. Assets and objectives

| Asset | Authority, lifetime and required property |
|---|---|
| Firmware, ROM, API map, native code | Build and platform owner until replacement. Integrity underpins every logical decision. |
| CAP, module and instance identifiers | Manager from admission through deletion. Selection must bind to the admitted package and live owner. |
| PC, frame bounds, operand kinds, owner tags and roots | Interpreter during execution and saved calls. Applet data must never become authority merely by having the right numeric value. |
| Private objects, static fields and arrays | Package/context and delegated services. Restrict reads, writes and lifetime through reuse. |
| PIN, retry count and validated state | Application authentication API. Separate durable attempt cost from short-lived authorization. |
| Management keys, challenges, counters and chaining values | Issuer security domain (ISD). Separate persistent credentials from one session's proof. |
| Key objects, workspace and temporary data | Authorized API caller for the object's lifetime, operation or clear event. Bound exposure during use and reclamation. |
| Transaction records and identity indexes | Firmware across commands and boots. Recovery must preserve the same authorization relationships. |

## 5. Threat model

| Principal and capability | Boundary and expected containment | Mechanisms |
|---|---|---|
| Unauthenticated host controls framing, commands, timing and interface power events | Cannot select a different channel implicitly or gain manager rights through malformed input | B1, B2, H |
| Credential holder requests management operations | May change installed content subject to manager policy. No direct right to issue native calls as an applet | B2, C1–2, D2 |
| CAP producer controls component bytes and declarations | Structural assertions must be checked before being used as offsets or authority | C1–2, D1 |
| Running applet controls instructions, references passed to it and API requests | Confine control flow, resource use and access to live authorized objects | D–F, H |
| Peer or service in another context can receive calls and return references or exceptions | Preserve owner and caller identity across delegation and unwind | E, G2 |
| Actor interrupting power | Preserve committed authorization and charge attempts before observable results | B2, G1–2 |
| Physical observer, fault injector, debugger or firmware replacer | Tear semantics cover specific interrupted writes. Physical secrecy, single-fault resilience and firmware immutability remain outside demonstrated assurance | A, H, §15 |
| Toolchain or native-code controller | Can change the decision makers. Trusted by construction | A, F |

## 6. Trusted computing base

Trust extends from startup and the SDK through TinyUSB, native parsers, interpreter, allocator, storage, generated ROM/JNI mapping and cryptographic implementations. The build operator determines which packages can bridge to native code. The external installer and off-card converter are not relied upon to prove type safety. An authenticated peer with the shipped test credential cannot be distinguished cryptographically from any other holder of that credential. Physical control over BOOTSEL, SWD, OTP policy and replacement firmware lies outside this logical boundary.

## 7. Governing principles

Product INV-01–05 fix the platform, single-core model and native implementation. INV-06–09 constrain interoperable transport and honest API subsets. INV-10–12 govern empty-card management. INV-13–16 distinguish persistence, atomicity, reclamation and allocation discipline. INV-18–22 constrain uploaded code, isolation, side channels, keys and malformed input. INV-23–28 govern profiles, modes, image identity, fixtures, acceptance and limits. INV-17 and INV-29 are unused. §14 maps these obligations to security properties without treating a requirement as evidence.

## 8. Decisions and trade-offs

* **Explicit** — INV-18 and docs/CAP_EXECUTION_TRUST_MODEL.md distinguish trusted ROM from uploaded code. The on-card verification goal remains broader than the structural and runtime controls below. The alternatives discussed in docs/security/architecture-security.md §1 are design history. No mandatory external proof is assumed.
* **Explicit** — G4 in `S/cap_load.cpp:1453–1462` checks decoded method bodies at LOAD, including untaken transfers. INSTALL repeats the check on stored code, including packages from older firmware (`S/cap_load.cpp:1598–1617`). Ordinary restore avoids that work for latency and PC memory-model reasons. Consequently stored identity and integrity remain important even with runtime checks.
* **Explicit** — INV-12 trades issuer exclusivity at first use for educational interoperability. INV-21 uses the ordinary store for keys. Protected key memory is a goal. A correct algorithm result does not imply protected storage.
* **Inferred** — compact reference words plus separate kind and owner metadata allow the Java representation to stay small. Every copy, saved return and restore must move the corresponding authority metadata. Similar complexity arises when registry publication crosses two storage formats. The implementation uses replayable state to bridge that boundary.

## 9. Enforcement by subsystem

### B1 · From bytes to a recipient (009, 015, 021, 024 · V1)

`S/ccid_rx_framing.hpp:24–58 next_transfer_size, inspect` limits each receive to endpoint size, free buffer and expected remainder. It waits for ten header bytes, compares the little-endian payload length with the maximum **before** addition, rejects overrun and separates incomplete from complete frames. On complete messages, `S/ccid_rx_framing.hpp:68–110 check_command, transfer_fits` separates unsupported type, slot outside the single slot (05) and inactive XfrBlock (FE). Payload-free commands require zero length, legal power selection and zero reserved fields. `S/ccid_device.cpp:751–811 process_message` handles slot events and rejects nonzero XfrBlock level parameters with CCID failure and error 08. This path expects one APDU. CCID time extension during long operations is distinct from T=1 WTX.

`S/ccid_apdu_route.hpp:58–156 ccid_invalid_cla_status, route_ccid_apdu, authorize_ccid_apdu_route` distinguishes invalid CLA (6E00), interindustry nonbasic channel (6881) and chaining (6884). SELECT by AID can switch recipients. With an applet selected, ordinary commands go to it even when the instruction resembles management, except GET RESPONSE for pending manager data. No independent logical-channel state exists to close. `S/short_apdu.hpp:10–85 parse_short_apdu, parse_applet_apdu` tries short cases first. Extended input needs the zero marker and at least seven bytes. A data-bearing command needs nonzero Lc up to 1022 and exactly that payload plus zero or two Le bytes. Extended Le zero or above 32767 becomes 32767. That normalization grants no additional buffer space.

### B2 · Manager authority (013, 015, 019, 022, 024 · V2)

`S/ccid_device.cpp:858–1006 process_message` separates ISD selection, public data and response retrieval, INITIALIZE UPDATE and EXTERNAL AUTHENTICATE from protected operations. The router preserves whether the session was active before MAC verification because verification can reset it. Protected commands return 6982 both when no session is active and when verification fails on an active session (`S/ccid_device.cpp:945–951,988–1006`). The protected set is PUT KEY, DELETE, INSTALL, LOAD and GET STATUS. SELECT of the ISD or a known applet ends the old session before selection completes. An unknown AID returns 6A82 and preserves selection (`S/ccid_device.cpp:845–878,1277–1283`).

| Command family | Decision and result in process_message |
|---|---|
| GET DATA, GET RESPONSE | Open GET DATA requires an inactive session. Pending data has separate routing and length checks (886–945). Authenticated continuation requires matching parameters and Le (1016–1031). |
| INITIALIZE UPDATE, EXTERNAL AUTHENTICATE | Establish candidate state then verify proof. Blocked management is reported as 6983 (950–981). |
| PUT KEY, DELETE | Authenticated branch delegates to keyset checks or parses a deletion request and returns its status (1048–1095). |
| INSTALL for load, LOAD, INSTALL and make selectable | E6 with 02/00 begins transfer, E8 feeds blocks, E6 with 0C/00 requests installation. LOAD returns 9000 or 6A80. INSTALL maps a stage to status (1096–1183). |
| GET STATUS | Authenticated F2 checks paging P2 and cursor state. Protected responses pass through wrapResponse (1184–1274). |

`S/scp03.cpp:258–359 Scp03Session::reset, initializeUpdate, verifyAndAdvance` separates long-term keys from challenge-derived session material and chained MAC state. The eight-byte host and card challenges form the derivation context for separate encryption, command MAC and response MAC keys. verifyAndAdvance bounds command data at 247 bytes, authenticates the header and data with the prior chain, compares eight bytes and updates the full 16-byte chain only on success. Reset clears both challenges, the counter, chain, level and pending wrap as well as key bytes. `S/scp03.cpp:360–419 externalAuthenticate` accepts levels 01, 03, 11, 13 and 33. `S/scp03.cpp:39–80 load_auth_failures, store_auth_failures` distinguish a missing counter from a corrupt read, which returns UINT16_MAX. A stored count of ten blocks further authentication across resets. Format and security-level checks precede charging. A validly framed attempt is charged before cryptogram comparison. Charge failure terminates the attempt, failed proof resets state and reaching the limit invokes keyset erasure. Restoring zero on success must also succeed. Erasure is not a physical sanitization guarantee.

`S/scp03.cpp:420–491 verifyCommand` requires active state, CLA 84, room for the eight-byte MAC and exact Lc framing with optional Le. Failed C-MAC or invalid decrypted padding resets the session. Early malformed-length returns do not all take that reset branch. Bit 02 selects command decryption and increments the counter even for empty data. `S/scp03.cpp:492–550 wrapResponse` consumes a pending-response flag. With bit 10 it protects 9000 and 62xx/63xx warnings, reducing other responses to the status bytes. Bit 20 additionally selects encryption for nonempty response data. Wrapping failure yields 6F00. Do not assume encryption at level 01.

`S/scp03.cpp:87–109,561–638 load_keyset, putKey` use the factory credential only on a missing keyset and a missing personalization marker. A present marker with missing keys prevents fallback. Replacement additionally requires command decryption, P2=81, expected encoding, acceptable old version and new version 1–127. ENC/MAC/DEK blocks are decrypted and checked against three-byte check values before storage. Wrong level gives 6982, wrong version selection can give 6A88 and malformed material 6A80. The personalization marker is separate. Marker write or commit failure leaves the key update in place and does not change the success status. A successful PUT KEY therefore confirms less than durable personalization. See GP-01–03 and 5980a2da. The default-key disclosure remains mandatory, with no SP-GP-PROVISION release gate.

### C1 · Staging and identity (009, 018, 019 · V3)

```mermaid
flowchart LR
  A[Authorized transfer] --> B[Staged blocks]
  B --> C[Local checks and control flow]
  C --> D[CAP record]
  D --> E[Enable package]
  E --> F[INSTALL and link]
  F --> G[Run install in transaction]
  G --> H[Committed journal]
  H --> I[Publish instance]
  D --> J[On refusal request record removal]
  G --> K[Precommit failure invokes rollback]
  H --> L[Recovery can replay publication]
```

`S/cap_load.cpp:1368–1452 CapLoadSession::beginInstallForLoad, addLoadBlock, finishLoad` requires an active transfer, matching low byte of block number, P1 continuation/final flag and room before copying. The staging buffer allows 64 KiB plus 1024 bytes for framing (`S/cap_load.hpp:110–113 kMaxLoadTlvLength`). Bad block state resets transfer. Final C4 BER length must consume the remainder and package identity must match the request. `S/cap_load.cpp:1182–1262 validate_cap_code` rejects null, empty and over-16-bit input, constructs JC_Cap, checks component headers against remaining lengths, rejects duplicate Header or Applet tables, and walks 5–16 byte AIDs with room for install offsets. A library may omit Applet.

Identity has several namespaces. `S/cap_load.cpp:189–193 aid_is_reserved` covers ISD, public API and resident ROM packages (C12-01 4f197594, C12R2-01 06d28973). `S/cap_load.cpp:1269–1335 module_aid_collides` checks each module against reserved names, installed instances, earlier modules and resident module entries (C12R2-02 bad0dced). `S/cap_load.cpp:1472–1507 finishLoad` separately checks an existing package and instance before slot allocation. `S/cap_load.cpp:1678–1688,1732–1739 installAndMakeSelectable` checks the instance against reserved names, package names and registry availability. These are directional checks. Do not infer universal pairwise inequality between a module and its instance.

### C2 · Admission, linking and publication (003, 006–007, 018–020 · V3)

* **Local consistency.** `J/jc_handlers/jc_cap.cpp:113–157 descriptor_class_refs_match_class_records` checks record starts and one-to-one coverage when the Descriptor applies (C12-05, 665bd60d). `S/cap_load.cpp:827–899 validate_cap_import_independent` checks import tokens, internal member offsets, Descriptor static methods, array initializers, Export offsets and internal class references. `S/cap_constant_pool_validation.hpp:463–557 valid_static_array_initializer_types` compares initializer tags 2–5 with boolean, byte, short or int array descriptors at the selected offset base 0 or 2. When the parser reports FF, either interpretation remains acceptable (C12-02 a95fb166, C12R2-03 e7568c31). `S/cap_constant_pool_validation.hpp:558–661 valid_export_static_fields_with_descriptor` checks coverage in reverse too, including refusing an external-kind declaration for a visible static field of the exporting class (C12-06 5bc53cf9, C12R2-04 30682a98). Descriptor-dependent checks cannot certify missing metadata.
* **Executable extent.** `J/jc_handlers/jc_method.cpp:209–355 validate_cap_control_flow` deduplicates callable offsets, excludes handler bytes, skips abstract bodies, uses Descriptor bounds or the next callable start and rejects empty concrete extents. `S/cap_instruction_boundaries.hpp:152–261 check_target, validate_switch_targets, validate_control_flow` decodes an instruction-start bitmap and then checks signed targets including switch defaults and cases. Uploaded jsr/ret are refused. Typed catch entries need Classref, zero is catch-all. Range ends may equal body end, handler destinations may not. Handler coverage follows runtime-dispatchable ranges. Unreferenced or merged Descriptor-free bodies limit inference. Static call use tracking leaves out-of-range pool indices to runtime.
* **Dependencies.** `S/cap_load.cpp:1453–1471 finishLoad` rejects an import cycle that would prevent deletion (REV6-N2). `S/cap_load.cpp:900–1167 validate_cap_imports_single, validate_cap_imports` resolve imports, virtual links, Export class and member tokens, remote interfaces and static call remaps according to invocation use. A bounded worklist queues each reachable dynamic package once, including dependencies of imported libraries. `S/cap_load.cpp:1570–1676 installAndMakeSelectable` resolves a dynamic package and its Applet entry before execution. Missing imports give 6A88, private ROM imports 6982 and internal link errors can give 6F00 (`S/cap_load.hpp:40–69 installFailureStatusWord`).
* **Publication.** `S/cap_load.cpp:1508–1568 finishLoad` requests deletion after post-store refusal (C12-04 d3273e4b). Its cleanup lambda discards the deletion result, so refusal does not establish durable removal under a second storage failure. Enabling the package and initializing library statics use a transaction. Applet statics initialize at INSTALL. `J/interpretor.cpp:255–269 getArgumentCount` requires three argument words for array, offset and length before entering install (C12R2-05 fa5d1c44). This check alone does not establish a full type signature. `J/main.cpp:3121–3187 runtime_install_method` checks the registered object's defining package before persistence (C12-03 d0376b03).
* **Commit boundary.** `S/cap_load.cpp:1689–1791 installAndMakeSelectable` allocates an owner, initializes statics and requires VM success, registration and a valid class index. It rechecks registry availability and writes the installation journal. After transaction start, precommit refusals attempt rollback. Stage 8 can indicate failed rollback, failed commit or a later publication or journal cleanup failure. After commit, instance publication or journal clearing can still fail. `S/cap_load.cpp:345–413 recover_pending_install_journals` bridges that interval. `S/cap_load.cpp:2014–2089 restorePackageForAid, restoreInstalledForAid` reuse structural validation. Whole-body checking remains an admission responsibility.

The cleanup above begins after a successful store. `S/cap_store.cpp:489–544 cap_store_write_package, cap_store_delete_package` rescan surviving headers after flash operations. A failed write may have changed media. The initial storage refusal at `S/cap_load.cpp:1490–1514` precedes the post-store cleanup lambda. TODO_v04.md C12R2-D2/D3 therefore leave durable absence unresolved under storage or cleanup failure. C12R2-D4 separately leaves reentrant proxy comparison coverage unproven.

### D1 · Execution state and operand confinement (003–009, 011 · V4)

```mermaid
flowchart TD
  A[Method entry and bounds] --> B[Frame and typed locals]
  B --> C[Fetch opcode and operands]
  C --> D[Decode and execute]
  D --> E[Checked next PC]
  E --> C
  D --> F[Object or field check]
  D --> G[ROM bridge]
  G --> H[Native conversion and API checks]
  D --> I[Exception matching or unwind]
```

**Executable region.** `J/jc_handlers/jc_method.cpp:380–577 Method_Handler::getMethodFromOffset, callMethod` resolves the entry and method body before frame setup. `S/cap_method_bounds.hpp:8–19 header_size` distinguishes two-byte and extended four-byte headers. At admission `S/cap_instruction_boundaries.hpp:227–235 validate_control_flow` restricts the last decoded instruction to a non-fall-through form. At execution `J/jcvm_types/pc_t.hpp:130–154,205–222 setBranchFromOffset, getNextByte, getNextShort` bounds a target before assigning the PC and checks read width before advancing. `J/jc_bytecodes/bc_branching.cpp:40–51 update_branch, set_branch` select instruction-boundary checking for dynamic packages. Branch bounds alone would permit entering the middle of an operand. `J/interpretor.cpp:510–539 Interpretor::run` places even frame lookup and fetch inside its exception boundary. Fetch failure unwinds to entry depth and returns 6F00.

The admission width table (`S/cap_instruction_boundaries.hpp:43–134 instruction_width`) recognizes fixed and variable forms. It excludes the two internal opcodes. At execution the dispatcher's default refuses unknown instructions. `J/jc_bytecodes/bc_stack_store.cpp:65–85 bc_astore` writes a reference and its owner or a distinct return-address kind. A primitive cannot take either route. `J/jc_bytecodes/bc_object.cpp:970–1010 bc_checkcast` resolves external receivers and treats proxies separately. Unresolved proxy casts raise SecurityException and incompatible casts raise ClassCastException.

**Frame allocation.** `J/jc_config.h:31–52` sets 256 words, cleaning, overflow protection, secure heap and firewall checks. `J/stack.cpp:43–181 Stack::validatedLocalIndex, push_Frame` validates alignment and membership of caller operand base and top, checks available argument words before subtraction, and compares arguments plus locals plus operand capacity with remaining space. Java arguments occupy the bottom of the new frame. Native entry can have consumed its operands already. The caller top changes after frame insertion. Nonargument locals start zero with unknown kind and current-owner marker. A wide local must fit in full inside the local region. Invalid capacity and missing arguments raise StackOverflowException and StackUnderflowException respectively.

**Use, copy and retirement.** `J/frame.cpp:36–116 Frame::push_Value, pop_Value, readLocal_Value, writeLocal_Value` confines single-word operations. `J/stack.cpp:328–518,571–691,701–755` couples values to kind and reference-owner slots. pop_Int checks depth and paired halves. pop_Reference checks a reference kind and current/global owner. pop_ReferenceFromPackage also accepts the specified package. pop_ReferenceValue carries the owner forward for a later decision. A wrong kind or unauthorized owner gives SecurityException. `J/stack.cpp:851–1059 boundarySplitsInt, dup, swap` handle multiword shape and capacity. These active checks matter even though the old JCVM_TYPED_STACK macro is undefined. `J/jc_bytecodes/bc_arithmetic.cpp:264–281 bc_idiv` throws ArithmeticException on zero and handles minimum int divided by −1 without native signed overflow.

`J/stack.cpp:186–228 pop_Frame, restoreInstanceOf, wipeFrame` restores saved instance state and clears the retiring frame's words, kinds and owner markers when JCRE_CLEAN_STACK is defined and the interval belongs to this stack. Return values are transferred separately. This restricts reads of stale operands and prevents interpreting ordinary short values as key handles. It does not erase key objects, native stack copies or flash. Protection of a secret also depends on owner propagation, object class validation and the API's actual permission to use it.

### D2 · Calls, returns and exceptional control (003, 007, 012, 015 · V3–V5)

`J/jc_bytecodes/bytecodes.cpp:35–848 Bytecodes::decode` maps opcodes to compiled handlers. Unsupported and default cases throw SecurityException (855–861). In `J/jc_bytecodes/bc_invoke.cpp:481–614 bc_invokevirtual` the declared argument count locates the receiver. The implementation uses a reference with owner, checks receiver compatibility and compares the resolved target's argument count before invocation. Special, static and interface dispatch have distinct entry paths (695, 948, 1228). A class token, method token and operand word count answer separate questions.

`J/jc_bytecodes/bc_object.cpp:585–609 bc_new` marks ordinary new instances constructor-pending and records transaction allocation. `J/jc_bytecodes/bc_invoke.cpp:833–894 bc_invokespecial` rejects global instances and arrays for uploaded callers. Uploaded targets require uploaded receivers. A ROM target on a ROM-class receiver consumes a pending-construction marker. This permits applet construction of a runtime class while protecting existing runtime objects (CAPIN-05). For an internal target with a Descriptor declaring class, a bounded superclass walk checks assignability. Without that mapping this specific check is unavailable (G8).

`J/jc_bytecodes/bc_return.cpp:80–165 declaredReturn, requireDeclaredReturn` tries header positions two and four bytes before the first instruction and consults Descriptor offsets including handler-table bytes. A known mismatch throws SecurityException. Missing metadata or ambiguous matches can yield Unknown, for which this comparison does not reject. The extended-header correction (BCV-18, 829aafa4) is a **runtime** control. `J/jc_bytecodes/bc_return.cpp:194–261 bc_areturn, bc_sreturn` also separates root returns from caller-stack returns and records sensitive short or boolean results.

`J/jc_bytecodes/bc_exceptions.cpp:175–215,345–483 Bytecodes::bc_athrow, doThrow` passes the reference and owner, rejects null and array throwable inputs, and resolves the catch index against the constant pool for typed catches. Zero denotes catch-all. `J/interpretor.cpp:663–768 Interpretor::run` distinguishes an uncaught Java reference with owner, ISOException with explicit status and other VM exceptions. It attempts Java exception processing where applicable. Uncaught Java exit records the reference and owner and returns 6F00. An ISO status exit preserves its value. Unwinding removes callee authority. It does not itself undo independent persistent writes.

For an explicit throw, `J/jc_bytecodes/bc_exceptions.cpp:215–240 doThrow` checks current, global or current-package ownership before resolving the class. It requires a Throwable for athrow. Violations first attempt Java SecurityException dispatch, then propagate if not handled. This matters when an uploaded method has no static type proof.

### E · Object identity and delegation (001, 002, 004, 005, 012, 016 · V5)

A package defines code and a context for access. An installed instance has its own AID and owner state. A compact reference is interpreted relative to a heap. The owner carried with a reference, the package executing library code and the selected applet need not coincide. The same number in two heaps does not establish object identity.

| Operation | Source decision | Failure and limit |
|---|---|---|
| Resolve array or instance | `J/heap.cpp:2853–2925 Heap::getArray, getInstance` distinguish null, global route, reference shape and live slot under secure heap access | NullPointerException for null, SecurityException for wrong shape or empty slot. Lookup requires the correct heap first. |
| Read or write an instance field | `J/jc_bytecodes/bc_object_field.cpp:43–145 rejectShareableProxyFieldAccess, validateDeclaredInstanceType` distinguish live or stale proxy from ordinary object and check dynamic declarations when available | SecurityException on proxy field access. ROM and absent Descriptor take separate paths. |
| Read byte array | `J/jc_bytecodes/bc_array_access.cpp:504–524 bc_baload` pops typed index and package-authorized reference, rejects negative index, resolves heap, checks deselect access, delegates to `J/jc_types/jc_array.cpp:539–587 getByteEntry` | Index, access and element checks are separate. A passed owner test cannot authorize an invalid index. |
| Store object in array | `J/jc_bytecodes/bc_array_access.cpp:439–464 bc_aastore` retains value owner. `J/jc_types/jc_array.cpp:1034–1129 setReferenceEntry` rejects unstorable JCRE values, checks reference array type, foreign ownership and component assignability in the allocating package | Foreign values need applicable owner/global rules. Native wildcard component FFFF and null have special treatment. Failed cast gives ArrayStoreException. |
| Store static reference | `J/jc_bytecodes/bc_static.cpp:328–365 bc_putstatic_a` rejects a non-null explicit owner equal to the static's package when the active applet belongs elsewhere | SecurityException rather than relabeling another heap's reference. See RTK3-G01 A-4, 8540692a. |
| Use temporary objects | `J/deselect_transient_access.hpp:10–46 checkDeselectTransientAccess, checkDeselectKeyAccess` restrict CLEAR_ON_DESELECT arrays and enumerated transient key types to permitted contexts | FW-25 throws SecurityException. A global APDU buffer is separately allocated by `J/main.cpp:2798–2812 choupi_vm_process_applet`. Global visibility grants no general right to retain it. |

```mermaid
sequenceDiagram
  participant C as Client
  participant P as Proxy and VM
  participant S as Server
  C->>P: Interface call with tagged arguments
  P->>P: Resolve live server and method
  alt Same context
    P->>S: Bind instance and save restoration state
  else Different context
    P->>S: Construct server locals and run interpreter
  end
  S-->>P: Result or exception
  P->>P: Check kind and translate ownership
  P-->>C: Restore caller or propagate failure
```

`J/context.cpp:927–1118 findShareableProxy, registerShareableProxy, getShareableProxy, retainShareableObjectRoot` associates local proxies with server identities and keeps authorized targets reachable. `J/jc_bytecodes/bc_invoke.cpp:1320–1444 bc_invokeinterface` requires a proxy mapping, client identity, live server context, object and matching argument count. Same-context sibling calls can save the client instance on a frame (9cb9ca14). For a distinct context, `J/jc_bytecodes/shareable_arguments.hpp:50–135,137–279 buildShareableTaggedInitialLocals, buildShareableInitialLocals` provide separate tagged and signature-based conversions. Descriptor unavailability permits the fallback. A malformed available signature is not that condition.

`J/jc_bytecodes/bc_invoke.cpp:1468–1536 bc_invokeinterface` checks uncaught exception ownership before copying into the client and compares actual root return kind with a found signature. A caller-owned return can regain its local interpretation. Server objects require the shareable wrapping path (`J/jc_bytecodes/bc_invoke.cpp:365–405 wrapShareableReference`). `J/stack.cpp:272–324` saves the root reference owner separately from numeric results. An exception object cannot simply be transferred as a server-local number. This mechanism relies on retained contexts, saved roots and correct restoration across nested calls.

### F1 · Interpreted to native (003, 005, 008, 013, 015 · V4–V6)

`J/jc_bytecodes/bc_others.cpp:89–159 bc_impdep1, bc_impdep2` checks the executing package before the internal instruction can consume a native index. Dynamic packages get SecurityException. The first bridge pops a short and rejects unknown generated indices. For sensitive result producers it resets prior result state before conversion can throw (FLT-02). It passes receiver context to callJCNativeMethod. The second instruction is unimplemented even on the trusted path. Authentication of LOAD plays no part here.

`J/jc_bytecodes/external_native_receiver.hpp:18–36 resolveExternalNativeReceiver` leaves current/global references in the caller heap. A foreign receiver must be an instance with a retained owner context, outside dynamic packages and marked externalAccess. Otherwise it throws SecurityException. Argument conversion is scoped to the caller and receiver authority is separate (d88ae41c, 358f20c8). Exact generated-switch membership depends on ROM and build inputs.

`J/jni.cpp:371–428 getTransientClearEvent, makeTransientArray` handles event and allocation constraints. `J/jni.cpp:450–567 checkArrayRange, copyArrayRange` validate source range, destination offset, primitive types, divisibility by destination width and end against storage and signed-short bounds. The atomic parameter follows the copy into storage. An API taking a raw reference still needs operation-specific validation even when the bridge supplied a well-typed word.

**Generated bridge.** In the pinned rommask submodule, `choupi/javacard-sdk/rommask/src/main/java/pico/jcvm/rommask/jcaparser/mask/JCNativeFunctions.java:92–105,381–412,449–502,527–534` distinguishes owned references, raw arguments and ordinary arrays. Converted arrays get heap, deselect and element-type checks. Raw references defer checks to the callee. The generated exception path adopts pending reasons when execution had entered a foreign native receiver. `tools/extract-rom-metadata.py:99–125` emits separate membership bitmaps for dispatch and sensitive result producers.

**APDU lifetime.** `J/jni.cpp:1672–1674,1714–1716 javacard_framework_APDU_getBuffer, getCurrentAPDUBuffer` use the global array. `J/context.cpp:1165–1184 getAPDUBufferRefFor` requires a global receiver matching an active APDU process in the current or a retained context. This accommodates a temporary SIO switch. `J/heap.cpp:290–303 globalArrayResult` returns the existing global transient slot only on identity match, otherwise SecurityException. V1 and V10 distinguish the host lifetime test from the failed generated-code assertion.

### F2 · Cryptographic authority and secret lifetime (011, 013, 014, 023 · V6)

| Stage | Enforced decision and scope |
|---|---|
| Boot and family selection | `J/native_selftest.cpp:17–44 runAll` records failed tests separately from absent weak hooks. `J/native_selftest_state.hpp:29–43 enabled, require` refuses either mask with NO_SUCH_ALGORITHM at gated callers. A missing hook need not appear in the printed failure mask. This is family gating, not a KAT for every mode. |
| Entropy | `J/native_selftest_state.hpp:46–77 platformWord, randomBytes, fillRandom` uses get_rand_32 on target and random_device on PC. A failed RNG gate returns an error to C callbacks or throws through require. `S/scp03.cpp:292–318 initializeUpdate` checks the challenge draw. `J/native_random.cpp:29–38,85–157,320–349 conditionTrng, generateTrng, RandomData_nextBytes` also has a target-only TRNG path when enabled. It bounds waiting, rejects invalid, repeated or uniform sample blocks, hashes samples, restores peripheral settings and clears scratch. It needs RNG and SHA gates. Range, zero length and selected algorithm are checked separately. No entropy estimate follows from these checks. |
| Construction and import | `J/native_key.cpp:77–95 nativeKey, arrayField` checks reference form, ROM package and exact key class, deselect restrictions and array type. `J/native_key.cpp:284–324 buildNativeKey` refuses encrypted construction or unsupported type/size with NO_SUCH_ALGORITHM, records type and size and sets initial state. `J/native_key.cpp:355–422 writeKeyBytes, storeHmacKey, setComponent` separate key bytes from component lengths. Persistent material shares normal object storage. |
| Generation | `J/native_ec_keypair.cpp:191–230 generateRsaPair` verifies exponent array and accepts an odd exponent of at least three within bit width, defaulting to 65537. RSA and RNG gates precede prime generation. `J/native_ec_keypair.cpp:326–360 generateEcPair` checks private-key access, EC and RNG gates and group selection. Unsupported group and backend computation errors have different CryptoException reasons. |
| Use and replacement | `J/native_cipher.cpp:486–533 rememberCipherKey, checkCipherKeyStillInitialized, checkSymmetricKeyBytes` distinguish durable binding from a session reference. They reject missing or uninitialized bindings and compare workspace bytes with the current symmetric key. Replacing a key cannot authorize continued use of stale copied bytes on this path. `J/native_cipher.cpp:1133–1150 initializeGcm` uses a 12-byte zero nonce when omitted. Nonce uniqueness under a reused key is an applet obligation. |
| Digest and verification | `J/native_message_digest.cpp:359–390 MessageDigest_doFinal` resets result state, checks output type, both ranges and algorithm length, finishes a copy of the streaming state and publishes length after writing and clearing input state. Backend failure gives ILLEGAL_USE. `J/native_signature.cpp:1554–1609 Signature_verify` separates ML-DSA, recovery, ECDSA, RSA and MAC handling. A false verification result is distinct from invalid arguments. |
| PQC | `J/native_pqc.cpp:140–211 checkRange, loadPqcKey` distinguishes supported key classes and parameter sets from arbitrary objects. `CMakeLists.txt:325–348` selects native glue and vendored sources. third_party/README.md records mlkem-native 438f0da19dc3 and mldsa-native d2149e63337e. This is the declared 3.2 preview subset alongside Classic 3.0.5. |
| Destruction | `J/native_key.cpp:690–725 NativeKey_clearKey` clears RSA components and lengths, EC state or symmetric bytes and initialization state according to representation. `J/sensitive_buffer.hpp:10–48 wipe_memory, SensitiveBufferGuard, SensitiveBytesGuard` use volatile stores on guarded scope exit including exception unwind. `S/scp03.cpp:258–271 reset` zeroizes session keys and command bytes. These mechanisms cover selected live buffers. Historical flash generations, copies and unguarded temporaries require separate evidence. |

In config/javacard-support.json only max_crypto enables random_trng and ML-KEM. symm_crypto_ctr and max_crypto enable cipher_aes_ctr. baseline, symm_crypto and asymm_crypto all select secure_random, SHA-256 and AES-128 keys. minimal omits those selections. The supported profile controls which AES/DES, MAC, digest, RSA, EC and PQC implementations are linked. The SDK and Mbed TLS supply primitives and platform services. Java Card errors, object ownership and state transitions remain firmware responsibilities. Legacy algorithm availability is a compatibility property. It conveys no recommendation for new protocols.

**Authenticated encryption and PQC limits.** `J/native_cipher.cpp:1565–1619 AEADCipher_doFinal, AEADCipher_verifyTag` exposes output processing and authentication as separate calls. The latter requires decryption state, checks the received range, rejects a shorter tag through the accumulated difference and compares the required prefix. A caller must treat decrypted output as tentative until verification succeeds. `J/native_pqc.cpp:339–420 Workspace::run` allocates an arena and private stack, wipes the workspace on destruction and rejects excessive measured stack use. `J/native_pqc.cpp:515–630 encapsulate, decapsulate` check mode, applicable key role and initialization, ciphertext range and either output capacity or secret-key sink compatibility. Seed expansion requires the corresponding mode. A nonzero decapsulation backend result raises ILLEGAL_VALUE. The temporary shared secret has a wipe guard. These controls do not establish native memory isolation.

### G1 · Publication, transactions and recovery (010, 015, 019, 020, 022 · V7)

The manager must coordinate package bytes, a registry of instances and a tagged object store. A valid CAP without its matching enable state is insufficient to run an instance. A filesystem transaction alone cannot make a later registry-sector write indivisible.

```mermaid
flowchart TD
  A[Object or field write] --> B[RAM overlay]
  B --> C[Commit window]
  C --> D[Complete journal group]
  C --> E[Alternate snapshot with header last]
  D --> F[Boot replay over selected snapshot]
  E --> F
  G[CAP code and mirrored headers] --> H[Validated registry]
  H --> I[Install and lifecycle reconciliation]
  F --> I
  I --> J[Restorable instance and root]
```

**Media and replay.** `S/cap_store.cpp:202–257,380–471 validate_header, validate_owner_map, write_metadata, cap_store_initialize` check slot metadata, AID lengths and header CRC, choose valid primary or mirror by generation, check code CRC before caching and reject duplicate nonzero mapped owners. Invalid code can cause a slot to be skipped. Duplicate owners can fail initialization. CRC detects accidental damage under the storage model and supplies no issuer authentication.

`S/pico_filesystem.cpp:48–102,381–420,872–972 kMaxOverlayFiles, filesystem_slot_valid, persist_overlay` limits the overlay to 8192 entries and 96 KiB. Clean or net-unchanged state can avoid physical writes. A dirty overlay must fit. Journal append is attempted before compacting to another slot with the header programmed last. `S/pico_filesystem.cpp:723–855 replay_journal` checks entry magic, sequence, extent and CRC and locates a group's final entry before applying any member. A torn tail stops replay. Each accepted operation still needs bounded tag and data fields and a recognized write or erase. A dirty partial sector can preclude further appends until a new snapshot.

`S/pico_filesystem.cpp:2947–3040 fs_init` requires the CAP store and flash layout, replays a current snapshot, migrates supported older layouts via the opposite slot and can republish a proven older generation after rejecting a newer one. A failed repair can leave the proven copy usable. When no snapshot restores, the final guard returns failure if a CAP is readable through the store or a current or legacy slot has the expected magic. This guard does not test whether every flash byte is erased. `S/pico_filesystem.cpp:3041–3118 fs_sync, fs_commit_tag` distinguish deferred transaction sync from a targeted durable commit. A successful deferred sync is not the transaction's physical commit point.

**Update units.** Product INV-14 and the persistence directive distinguish the following cases.

| Operation | Mechanism and rollback boundary |
|---|---|
| Individual persistent field, static or element | One logical update may require related metadata. Separate calls outside a transaction have no collective all-or-nothing promise. `J/jc_handlers/flashmemory.cpp:3043–3098,3116–3170` distinguish byte and range updates. |
| Atomic block | `J/jni.cpp:2752–2813 utilArrayFill, javacard_framework_Util_setShort` send a range with atomic selection. setShort checks two bytes and writes big-endian. `J/jc_types/jc_array.cpp:1405–1468 copyPrimitiveEntriesFrom` delegates persistent ranges to `FlashMemory_Handler::writePersistentArrayRange`. It validates width, extent and stored layout, checks standalone capacity and replaces a record, wiping the temporary copy. Capacity refusal can throw TransactionException. |
| Atomic copy | The pinned ROM input `choupi/javacard-sdk/javacard-api/src/javacard/framework/Util.java:92–134,216–235 arrayCopy` checks ranges, joins an existing transaction or opens one, uses an internal copy loop and aborts its own incomplete transaction on exit. This is ROM input evidence. Exact generated bytes require the image's ROM hash. |
| Non-atomic copy or fill | `J/jc_bytecodes/bc_invoke.cpp:1007–1018,1118–1143 bc_invokestatic` intercepts the external Util non-atomic copy and checks references, byte arrays and deselect access. `J/jni.cpp:2719–2789 utilArrayCopyNonAtomic, utilArrayFill` and `J/jc_handlers/flashmemory.cpp:3140–3161` use non-atomic writes and preserve the changed range in rollback state. An abort must not refund those writes. A tear may leave partial changes. |
| Applet transaction | `J/jc_handlers/flashmemory.cpp:837–1007 beginAppletWriteTransaction, commitAppletWriteTransaction, commitPersistentWriteTransaction, abortAppletWriteTransaction` distinguish applet depth from the enclosing runtime INSTALL transaction. Nested commit keeps outer before-images. Nested abort restores only the inner level. Outer commit sync failure invokes restoration and reports failure. |
| New objects on abort | `J/context.cpp:559–597 on_applet_transaction_end, noteTransactionAllocation` null tracked references in local and retained stacks, transient arrays and foreign holders. The source explicitly describes bytecode, makeTransient and buildKey tracking. Coverage of other allocation origins is unresolved. |
| Transient contents | Clear-event storage is RAM state. Its values receive neither transaction rollback nor persistent atomicity. A persistent reference or identity record must be distinguished from the transient payload. See G2. |

**Removal.** `S/cap_load.cpp:1793–1985 CapLoadSession::deleteObject` first reconciles earlier work. It checks package/instance scope, dependent packages, live shareable proxies and remaining ownership references. A dependency can block deletion with 6985. Storage or dependency-read failure can give 6581. Package removal includes clearing library static references in the transaction. A later CAP deletion or instance removal can still fail after object-store changes. `S/gp_lifecycle_recovery.cpp:74–78 recover_dynamic_lifecycle_state` calls `S/gp_lifecycle_recovery.hpp:16–59 recover_lifecycle`. The order in `S/cap_load.cpp:529–544 recover_pending_lifecycle_state` is journal recovery first, dynamic reconciliation second. The latter removes unenabled staged packages, clears and disables a package with no CAP, and removes registry instances lacking their root. Backend failure stops reconciliation. This makes identity reuse depend on both stores. Treat replacement as the observed lifecycle operations, with no assumed secure in-place upgrade or firmware rollback protection.

### G2 · Authentication state and reclamation (005, 010–012, 016, 022, 024 · V5, V7, V8)

**Charging a PIN.** `choupi/javacard-sdk/javacard-api/src/javacard/framework/OwnerPIN.java:209–238 checkPIN` in the pinned ROM input clears validation, tests blocking, charges one attempt before evaluating length or contents, and restores the limit on success. `J/native_owner_pin.cpp:50–94,118–162 runtime_RuntimeBridge_ownerPinSetTries, ownerPinSetValidated, ownerPinCompare` use durable count writes and native session state. A failed restore clears a set validated flag. Comparison checks null and intervals, then accumulates XOR differences across the supplied length. This limits content-dependent early exit without hiding length or proving timing resistance.

`J/jc_handlers/flashmemory.cpp:2652–2742 setPersistentFieldDurableRecord` reserves snapshot capacity before publication, saves the staged prior value, commits a tag separately and refreshes existing-record rollback snapshots only after success. On failed durable commit it attempts to restore staging, can require recovery and raises SystemException. A later sync must not publish the failed refund. Transaction-created records remain subject to removal. `J/native_owner_pin.cpp:208–255 OwnerPINxWithPredecrementImpl_check` additionally requires a pending predecrement, consumes the flag, validates array and interval, and restores attempts before validating on success. Retry charging differs from administrative updates such as the subclass setter in OwnerPIN.java:338–345. Do not extend the check path's semantics to all changes of policy.

**Reclaiming memory.** `S/object_deletion_policy.hpp:7–34 should_reclaim_heap` defines 16 KiB of Java allocation headroom. It recommends RAM collection below 24 KiB or after 128 allocations, subject to cooldown and transaction state. Persistent deletion has a separate automatic trigger at or below 20 KiB with an empty stack, no pending request, no transaction and elapsed cooldown (`S/object_deletion_policy.hpp:35–49`). `J/main.cpp:500–628 service_physical_object_deletion_request` defers pending work at unsafe times, uses an epoch to skip unchanged complete passes, and requires coordinated heap tracing, retained package roots, statics and applet roots. Incomplete enumeration prevents proceeding on an assumed empty root set. Reclamation can reduce memory consumption but cannot promise progress if references remain live or enumeration never completes. Logical deletion and clearing are distinct from erasing every physical copy.

## 10. Cross-cutting controls · H (014, 015, 017, 023)

* `J/execution_budget.cpp:5–47 ExecutionBudget::enter, reportProgress, expired, leave` starts elapsed time at outer entry. Nested work shares that deadline. Progress updates a separate timestamp. Unsigned subtraction tolerates timer wrap within the measured interval. `J/interpretor.cpp:563–590 run` samples expiry at 256-instruction intervals for method-offset execution and unwinds with 6400 on the budget exit. Cooperative native progress and watchdog servicing do not prove a hard APDU latency bound.
* `S/recoverable_allocation.cpp:254–322 operator new` releases a reserve and throws bad_alloc on guarded failure. Outside a recovery scope allocation uses the platform malloc path, which the source describes as panic-capable. `J/jc_handlers/jc_method.cpp:209–225 validate_cap_control_flow` scopes allocation for admission. Resource controls reduce pressure, with no universal graceful failure claim.
* `choupi/diagnostics.cmake:1–11` separates telemetry, profiling and test hooks. `S/ccid_device.cpp:1032–1047,1118–1183 process_message` conditionally includes test behavior and extended INSTALL diagnostics. Normal INSTALL returns a status word. Profiling records flash traffic. Diagnostic observations can explain implementation but cannot establish normal-image acceptance. `PC_VERSION` distinguishes platform paths. Normal-image string and effective-flag checks remain binary-specific.
* Sensitive result invalidation (D2, F1), content comparisons (B2, G2) and self-tests (F2) address different failure classes. None demonstrates that an independent second decision rejects a faulted first decision. SEC_INV_023 remains failed in the ledger.

## 11. Lifecycle and observed failure semantics

| Event | Security effect and residual state | Source at R |
|---|---|---|
| Invalid USB frame | Clear receive lengths and buffer, rearm OUT and return false. A malformed frame need not produce an APDU status. Complete frames defer VM work from the USB worker IRQ to the main loop. | `S/ccid_device.cpp:1738–1757 driver_xfer` |
| Unsupported extended command | Class capability and buffer size are checked separately from parsing. Unsupported extended use can give 6700. | `J/main.cpp:2798–2847 choupi_vm_process_applet` |
| Applet select callback | Clears the pending applet response and invokes select. A false result, exception or transaction left open gives 6999. Failure to abort that transaction takes precedence and gives 6F00. Failed selection deactivates the instance. | `J/main.cpp:2586–2627 choupi_vm_select_applet` |
| Deselect or reselect | Calls deselect for an active instance, aborts leftover applet work, deactivates and clears CLEAR_ON_DESELECT. Successful deselection for the same applet sets reselection state. The CCID SELECT handler discards the deselect status (`S/ccid_device.cpp:869–875`). CLEAR_ON_RESET is separate. | `J/main.cpp:2628–2657 choupi_vm_deselect_applet` |
| CCID power off/on | Both drop selection, reset SCP03, abort transfer and clear manager paging and response state. Both skip the applet deselect callback. Power-on attempts recovery and stops at the first restorable instance. It sends the answer to reset (ATR) even if recovery returns early or no instance restores. | `S/ccid_device.cpp:775–799 process_message`, `S/cap_load.cpp:1991–2012 restoreInstalled` |
| USB bus reset | Clears selection, wipes the receive buffer and transmit payload, clears endpoint and transfer state, marks the slot inactive, resets SCP03 and aborts LOAD. The explicit manager response queue clear in the power handlers is absent from driver_reset. Deinit and retained-power suspend must not be assumed equivalent. | `S/ccid_device.cpp:1535–1585 driver_deinit, driver_reset` |
| VM reset cleanup | Releases OneShot state, attempts applet transaction abort, clears pending response, both transient categories and shareable session state across selected and inactive contexts. Abort failure is traced in this void cleanup path. | `J/main.cpp:2163–2199 choupi_vm_clear_selected_applet`, `J/context.cpp:821–834 clearShareableSessionState` |
| Heap clear event | Matching transient arrays clear contents. Reset clears native session fields including PIN validation. Context eligibility for deselect storage considers active or installing siblings. | `J/heap.cpp:1251–1270 clearTransientArrays`, `J/context.cpp:821–827 canAllocateDeselectTransientArray` |
| Management failure or closure | Bad proof, bad MAC and decryption error have distinct exits from early parse refusal. Persistent charge survives session loss. No independent logical channel closure. | B1–B2 |
| Rejected package or installation | Transfer reset, prepublication cleanup, transaction rollback or postcommit replay depend on stage. Stage 5 gives 6A80, 7 gives 6985 and 8 gives 6581. | C1–2, `S/cap_load.hpp:40–69 failureStatusWordForStage` |
| Exception, budget or native error | Java handlers may process exceptions. Otherwise preserve explicit ISO status or use VM error status and restore frame depth. Separate transaction cleanup is still required. | D2, F1, H |
| Power loss, abort or deletion | Volatile authority is rebuilt on restart. Only proven complete groups replay. Non-atomic updates and durable charges have different abort semantics from ordinary transactional fields. Deletion reconciles roots before reuse. | G1–2 |

`S/ccid_device.cpp:1625–1639 driver_control` accepts the class/interface setup for GetDataRates and otherwise returns false. The bulk Abort case (1494–1496) replies with slot status. Neither path establishes a reset or cancellation of an in-flight VM operation. USB suspend, transport disconnect without power loss and true power interruption require separate evidence.

## 12. How the layers cooperate

1. **Host command.** Framing bounds bytes. Routing binds a recipient. Session verification authorizes manager work. A well-framed request can still be unauthorized. A selected applet command uses the applet's context, independent of the administrator's prior session.
2. **Admission to first instruction.** Local checks constrain offsets and all decoded targets. Installation binds imports and instance identity. Frame creation checks available argument words and runtime PC checks constrain fetch. These checks share component interpretation and stored bytes. Repeating the same parser does not supply independent verification.
3. **Delegation and unwind.** Tagged arguments constrain the server's view. The proxy restricts the target and the return path translates references. Frame restoration and exception copying prevent the caller from inheriting server context. All rely on trustworthy owner creation. Historical overlapping guards in V5 illustrate why a passing end-to-end case need not exercise each check independently.
4. **Key use across reset.** A reference must pass stack, heap and class checks. A cipher also needs current initialized key material and an enabled algorithm. Reset clears session state. A persistent key can survive reset while a transient key loses its value. This does not imply flash confidentiality.
5. **Deletion through recovery.** Dependency checks decide whether deletion may start. Root enumeration protects live objects. Transaction commit and lifecycle replay protect registry coherence after interruption. A checksum cannot decide whether a reference is authorized, and a complete root walk cannot determine which generation committed.

## 13. Assurance and its limits · V

**Independent documentation review (2026-12-16).** At `05946e13` the implementation and ledger matched R. All 13 passing wrappers below passed again with leak detection disabled. V10 reproduced 8/1 on both listed headers. Fixture verification and the requirements check passed. The review checked the source references and ledger dispositions. Historical campaigns remain attributed reports. No new ARM image or hardware result was obtained.

**Original runs.** The following host runs used the checkout at R on 2026-12-16. Reproduce in a matching repository environment with `mkdir -p build/architecture-review`, then `TMPDIR="$PWD/build/architecture-review" ASAN_OPTIONS=detect_leaks=0 timeout 100 ./tools/test-NAME` substituting the name below. Initial default runs of ccid-rx-framing and sensitive-buffer failed because LeakSanitizer could not operate under ptrace. With leak detection disabled the eleven wrappers in the table exited zero. No leak result is claimed. These host units use their own CMake or compiler flags and stubs. V10 below records three further wrappers including a failure. The ARM configuration in §2 describes the firmware under study.

| Key | Wrapper suffix and source relative to tests/unit | Observed outcome and discrimination |
|---|---|---|
| V1 | ccid-rx-framing · ccid_rx_framing_test.cpp | PASS for wrapped lengths, boundaries, slots, state and fragmentation |
| V1 | ccid-apdu-route · ccid_apdu_route_test.cpp | Summary 45/0 including basic and proprietary routing |
| V1 | short-apdu · short_apdu/{short_apdu,apdu_context}_test.cpp | 155 PASS lines including buffer lifetime across context switch and loss after processing |
| V2 | scp03-keys · scp03_keys/scp03_keys_test.cpp | 34/0 including missing personalized keyset, C-MAC termination, insufficient PUT KEY level, failed write restoration, tenth failure and malformed counter |
| V3 | cap-constant-pool-validation · cap_constant_pool_validation_test.cpp | 99/0 including byte/short array mismatch, exported slot offsets and invocation remaps |
| V4 | cap-bytecode-pc-bounds · cap_bytecode_pc_bounds_test.cpp | 27/0 including backward transfer and operand adjustment |
| V4 | stack-frame-guards · stack_frame_guards/stack_frame_guards_test.cpp | 38/0 including BCV-14 reference/short confusion, RV-03 wide-local edge, dup/swap refusal preserving depth and saved PC capacity |
| V4 | execution-budget · execution_budget/execution_budget_test.cpp | PASS for immutable deadline, nested calls, progress, wraparound, unwind and fresh APDU |
| V6 | sensitive-buffer · sensitive_buffer/sensitive_buffer_test.cpp | 4/0 covering normal vector exit, nested buffers, array and raw-buffer unwind |
| V7 | rp2350-fs-overlay · rp2350_fs_overlay/rp2350_fs_overlay_test.cpp | 189 PASS lines, fail=0. Includes journal_group_every_power_cut_is_atomic, applet_transaction_every_commit_power_cut_is_atomic_and_retries, ownerpin_durable_charge_and_native_compare_cuts_preserve_order and missing-root recovery |
| V7 | persistent-transaction · persistent_transaction/persistent_transaction_test.cpp | 290 PASS lines, fail=0. Includes abort_invalidates_explicit_foreign_root_return, abort_preserves_unrelated_root_return_with_same_handle and promoted_array_abort_then_republish_restores_cold |

**V10 · Additional native checks.** Under the same host conditions, tools/test-cap-native-opcode-policy passed 5/5 (tests/unit/cap_native_opcode_policy_test.cpp, package-ID classification) and tools/test-native-selftest reported 20 PASS lines and fail=0 (tests/unit/native_selftest/native_selftest_test.cpp, including missing hooks and RSA blinding without RNG).

**Failed test.** tools/test-native-index reported **8 passed, 1 failed, exit 1** both with its default build/choupi-pc/jni.hpp and with build/arm/choupi-generated/jni.hpp. Both have SHA-256 `cb874c157df7e1d012edd8274ccf16c01192f09a51f498f99813a7c7f8cae5c4`. The bitmap matched all 449 dispatcher cases. The failing APDU global-array assertion at tools/test-native-index:55–61 expects whitespace alone between call and conversion. In this artifact the three conversions occur at lines 1518, 2457 and 2613. The instance method at 2455–2457 includes a receiver-scope flag assignment in between, consistent with JCNativeFunctions.java:491–497. This explains the textual mismatch. Direct inspection does not turn the failed assertion into a pass or verify a fresh max_crypto image.

**Historical evidence.** The following are reports in progress.md by Step-Id or in security/requirements.yaml by ID. They were reviewed separately from the fresh runs. No new physical, VPCD, long simulator or fuzz campaign was performed. The PC/SC, flashing and shared-service side effects of integration campaigns were outside this isolated review. Historical summary evidence has lower reproducibility when the cited raw log is absent.

* **V1–V2.** SEC_INV_009 records the November 30 reviewer rerun of tools/test-cap-parser (4215 checks and 100000 fuzz inputs) and tools/test-apdu-parser-fuzz (262288 inputs). SEC_INV_022 records SCP03 rate-limit tests at 4/4 on VPCD and 4/4 on F42DD9D07D6D2B07 normal max_crypto. Finite parser corpora and recorded retry behavior cover different claims.
* **V3.** Steps 20261215-4300-c12-05-regression and 20261215-5100-c12r2-01-rom-aids through 20261215-5500-c12r2-05-install-nargs record focused PC and physical cases. The intervening suffixes are 5200-c12r2-03-type-base, 5300-c12r2-02-module-aids and 5400-c12r2-04-external-kind. Evidence includes a duplicate class shape, three module collisions and wrong argument counts two and four. It does not cover every AID length, ambiguous Descriptor or malformed signature. SEC_INV_003, 006 and 007 point to tools/test-cap-malformed-vpcd, test-dead-branch-vpcd and test-jsr-reject-vpcd.
* **V4.** 20261213-2850-capin04-ext-header-return records the VPCD return-kind regression. 20261213-2900-capin04-ext-header-hw at 829aafa4 reports related physical suites passing on normal max_crypto. It explicitly excludes direct physical testing of the extended-header case.
* **V5.** 20261211-0418-a1-sibling-physical reports 16/16 APDUs on 22A9DEAAA3D09795 with same-package sharing and foreign denial. 20261211-0420-a1-failed-install-rollback reports 18/18 with prior static preserved. SEC_INV_004, 005, 012 and 019 record nested ownership, cold roots, exception restoration and stale proxies. 20261216-0702-rtk3-a2-a4-single-revert records 21/0 for each single change and for restored VPCD code in tests/integration/sio_cross_aid_vpcd_test.py. Earlier combined changes distinguished failures. This supports the overlap interpretation. Independent test sensitivity for every layer remains unproven. The December 15 user verdict on 001/002 concerns candidate 36aa6d5a (3117af03).
* **V6.** docs/security/crypto-vectors.md lists Python cryptography comparisons, negative vectors and missing coverage. 20261211-0008-aead-tamper-vectors reports 230/0 on normal max_crypto PC for the expanded symmetric suite. 20261211-0236-wycheproof-aes-cbc reports 1885/0 VPCD and matching ARM results on 22A9DEAAA3D09795 including 216 CBC cases. The boot KAT change is recorded at 20261210-1840-boot-kat-gates. Algorithm comparisons do not establish firewall or timing properties.
* **V7–V8.** docs/security/nvm-recovery-model.md distinguishes modeled cuts and permitted partial non-atomic results. 20261203-1359-reset-session-review records 29/29 VPCD session checks and 30/30 route checks and cites 20261201-0834-cry0709-rereview for later passing transient-key probes 150–153 and 170/171. The original failures in SEC_INV_024 remain part of the assessment history. Passing those probes does not cover every deactivation event.
* **V9.** 20261215-5600-vpcd-tier-final at fa5d1c44 reports 53 passed, zero failed or skipped. 20261215-5400-campaign-36aa6d5a records the Linux empty-card campaign on reader `Pico 2 CHOUPI CCID [JCVM CCID] (07E74C5D7A038DEC) 01 00`, UF2 SHA-256 `611a5e2a8c52ad26a615e233d64b05a5d5a04511b7ba14fb24138fbaf76c6d88`. Twenty-four physical runners passed initially. A missing workspace fixture was supplied before the 25th passed. The reflashing rollback runner was excluded. SIO review was 18/18 and the frame batch 6/0. R has no diff from that candidate in src/, choupi/, config/ or CMakeLists.txt. That comparison does not establish binary identity.
* **V9 review scope.** The 2026-11-30 independent assessment under SEC_INV_023 found no general duplicate or complementary decision evaluation. It records a review judgment, not a physical fault experiment. docs/security/static-review-list.md §§Source commits and Automated scanning inventories review work and reports no configured firmware scanner then. No current whole-program static-analysis pass is claimed. Review sources include docs/review_capin12_fixes_kimi_20261215_r3.md and docs/review_rt_opus55_20261215.md. Independent dispositions remain in the ledger. docs/security/held-out-regressions.md distinguishes a proposed reviewer split from current practice.

`./tools/fixture-path --verify` passed here with 104 files, active JCAlgTest 1.8.5 and 48 API CAPs. The baseline uses unchanged jc305 1.8.5 and the preview adds jc32 1.8.6 with client 1.8.6-20261201-1155 per tests/fixtures/manifest.json. External Windows packages default to jc32. Hash checks establish fixture identity. Compatibility, security tests and physical acceptance answer different questions. AGENTS.md accepts the three-cut Windows run power-removal_20261214_215454 for 6efec0c0 and waives it for 36aa6d5a. No physical power-removal result exists for the latter. Neither disposition becomes a new gate here.

The failed V10 observation is tracked under SEC-NATIVE-INDEX in TODO.md at `05946e13`. It limits automated assurance for APDU buffer identity, independently of protocol parsing results.

## 14. Security invariant traceability

Read the mechanism column as a reverse index into §9 or §10. Each key supplies path, symbol, stage and rejection semantics. The source column names the principal enforcement anchor at R. **Scope** is this reconstruction's implementation assessment. Partial means an identified control with narrower coverage than the property. Conditional identifies dependence on event, configuration or declaration. **Verification** distinguishes inspected source (S), a relevant host test executed here (T), historical evidence (H), reported or observed failure (F, see the keyed result for environment) and unverified global property (U). A failing evidence check such as V10 does not by itself establish a firmware defect. A passing test applies only to its named behavior. The final column is the independent ledger status at R.

| Security ID | Property and threat | Mechanism and source | Scope and residual limit | Verification | Ledger |
|---|---|---|---|---|---|
| SEC_INV_001 | Peer private reads | E, Stack::pop_ReferenceFromPackage and bc_baload | Implemented on traced paths. Depends on correct owner labels | S H V5 | pass |
| SEC_INV_002 | Peer private writes | E, setReferenceEntry and bc_putstatic_a | Implemented on traced paths. Alias and delegation coverage finite | S H V5 | pass |
| SEC_INV_003 | Applet native execution | C2 D2 F1, bc_impdep1/2 | Implemented bridge restriction. Trusts ROM and dispatcher | S H V3 T V10 | partial |
| SEC_INV_004 | Forged identity from bytecode | D1 E, Stack::pop_ReferenceValue and proxy lookup | Partial. Complete static typing absent | S T V4 H V5 | partial |
| SEC_INV_005 | Invalid or unauthorized region | D1 E G2, Heap::getArray and root collection | Partial. All lifetime combinations unproven | S T V7 H V5 | partial |
| SEC_INV_006 | Execution outside method | C2 D1, validate_cap_control_flow and pc_t | Conditional on reconstructed body and prior admission | S T V4 H V3 | partial |
| SEC_INV_007 | Invalid transfer | C2 D1 D2, check_target and setBranchFromOffset | Partial. Descriptor-free linkage remains limited | S T V4 H V3 | partial |
| SEC_INV_008 | Applet modifies VM metadata | A D1 F1, validatedLocalIndex and bridge | Partial. No per-applet hardware domain | S T V4 U | not-assessed |
| SEC_INV_009 | Host or CAP corrupts native memory | B1 C1 F1, inspect and validate_cap_code | Partial. Parser tests cannot exhaust native paths | S T V1 V3 H V1 | partial |
| SEC_INV_010 | Tear leaves mixed security state | G1, replay_journal and install journal | Conditional on media model and complete metadata | S T V7 H V9 | partial |
| SEC_INV_011 | New allocation exposes secrets | D1 F2 G2, wipeFrame and SensitiveBufferGuard | Partial. No whole-memory reuse proof | S T V6 H V8 | partial |
| SEC_INV_012 | Privilege gain on unwind | D2 E G2, pop_Frame and bc_invokeinterface | Partial. Saved instance and retained roots trusted | S H V5 T V7 | partial |
| SEC_INV_013 | Unauthorized crypto access | B2 F2, nativeKey and checkDeselectKeyAccess | Partial. Ordinary store and authorized caller assumptions | S T V2 H V6 U | not-assessed |
| SEC_INV_014 | One failed defense defeats system | C2 D1 E H, PC and owner checks | Partial. Shared parsers and identity data | S H V5 U | not-assessed |
| SEC_INV_015 | Rejection leaves authority | B2 D2 G1 H, reset and rollback | Partial. Cleanup itself can fail | S T V2 V7 | partial |
| SEC_INV_016 | Reuse after deletion | E G1 G2, deleteObject and proxy invalidation | Partial. No physical erasure guarantee | S T V7 H V5 | partial |
| SEC_INV_017 | Applet exhausts shared resources | H G2, ExecutionBudget and guarded allocation | Partial. Native progress and allocator scope matter | S T V4 V7 U | not-assessed |
| SEC_INV_018 | Unauthorized executable admission | C1 C2 D1, validate_cap_code and validate_cap_imports | Partial. Structural and runtime controls lack full verifier | S T V3 H V3 | partial |
| SEC_INV_019 | Lifecycle changes invalidate decisions | B2 C2 G1, installAndMakeSelectable and recover_lifecycle | Partial. Multi-store publication requires replay | S T V7 H V5 | partial |
| SEC_INV_020 | Recovery adds privilege | B2 G1, load_keyset and fs_init | Conditional on marker and provable generations | S T V2 V7 | partial |
| SEC_INV_021 | Transport corruption or misrouting | B1, inspect and route_ccid_apdu | Partial. USB control and asynchronous events not fully verified | S T V1 F V10 | partial |
| SEC_INV_022 | Tear refunds authentication | B2 G2, store_auth_failures and setPersistentFieldDurableRecord | Implemented on traced retry paths. Physical ordering not independently measured | S T V2 V7 H V2 | partial |
| SEC_INV_023 | Single fault reverses decision | H F1, sensitive result reset and family gates | General redundant decision enforcement not established | S F V9 U | fail |
| SEC_INV_024 | Stale authority after termination | B1 B2 G2 §11, driver_reset and clearTransientArrays | Partial. Suspend and all deactivation paths unresolved | S F H V8 T V2 | fail |

## 15. Residual risk and applicability

The primary boundary is software interpretation. A hostile native component, altered ROM, compromised build, debug access or replacement firmware can change that boundary. Physical tampering, timing and power disclosure, induced faults, anti-rollback and flash remanence have no general protection claim. The device is educational and ships with a well-known SCP03 test key. Replacing it changes administrative authentication, not the interpreter's trust in uploaded packages.

Full bytecode verification, all-context firewall semantics, complete reference lifetime coverage and exhaustive reset behavior remain unestablished. Bounded replay tests assume the modeled flash implementation. They cannot establish wear endurance, safety under arbitrary corruption or complete electrical behavior. A normal profile still contains shared native code and physical resources. No certification, complete Java Card conformance, universal availability bound or production readiness follows.

## 16. Discrepancies and open questions

| Question | Resolution at R and next evidence needed |
|---|---|
| Does the old security memory map still apply? | docs/security/architecture-security.md §3.1 says operand stack cleaning is unused and lists MAC failures without reset. D1 (7e7af529) and B2 show actual cleaning and termination paths. See 20261129-1300-c5-stack-wipe and V2. Keep the scope of each cleanup explicit. |
| Is the verifier complete? | docs/security/admission-map.md distinguishes structural and runtime controls. C2 and D2 preserve INV-18's known gap, including ambiguous offsets and unknown returns. C12R2-D1 (Descriptor-dependent initializer and Export coverage) in TODO_v04.md requires owner disposition on Descriptor-free scope. |
| Is all randomness on one path? | docs/security/security-policy-notes.md summarizes SDK entropy. F2 identifies the separate selected ARM TRNG conditioner. Match generated support and actual backend before claiming a single source. |
| Do old review failures determine today's behavior? | The marker in load_keyset and the later transient-key cases narrow historical claims in SEC_INV_020/024. General event coverage remains incomplete. SEC_INV_023 records a negative independent review on 2026-11-30. Neither verdict is changed here. |
| Does incomplete reset evidence reopen release decisions? | No. docs/security/release-evidence.md predates the later candidate campaigns. AGENTS.md controls candidate-specific exceptions. Investigate retained-power suspend separately through existing evidence. |
| Are all generated native and ROM paths equivalent? | Source selections and wrapper inputs are available. Exact target ELF, generated tables, SDK revisions, normal-image diagnostics exclusion and complete per-entry equivalence remain unverified at R. A provenance-matched artifact comparison would narrow this. |

## 17. Reference and maintenance index

Start with [product requirements](../SPEC.md), [security invariants](../SEC_SPEC.md), [security requirements v3](security/Java_Card_VM_Security_Requirements_v3.md), [validation plan](security/pico-jcvm_Security_Validation_Plan.md) and [assessment ledger](../security/requirements.yaml). The [execution register](../security/SECURITY_ARCHITECTURE_PROGRESS.md) indexes the original review. Its document line numbers refer to `05946e13`. For background use [firmware architecture](FIRMWARE_JCVM_ARCHITECTURE.md), [CAP trust model](CAP_EXECUTION_TRUST_MODEL.md), [check inventory](security/check-inventory.md), [filesystem ABI](FILESYSTEM_ABI.md) and [supported subset](supported-profile.md).

Resolve abbreviated hashes with `git rev-parse`. Use `git show R:path | nl -ba` with the SHA from §2, or the corresponding nested Git revision for ROM inputs. Find run records in [progress.md](../progress.md) by exact Step-Id. When updating, compare changed source, dependencies, configuration, wrappers and ledger entries. Recheck all clients of shared decisions, especially ownership, error translation and reboot paths. Retain the original environment of historical evidence.
