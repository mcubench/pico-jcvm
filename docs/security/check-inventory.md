# Security-check inventory (validation plan Step 5)

This inventory covers the runtime checks the VM performs per instruction
group and per native API. It compares them with requirement-document §7.1
and §11.1. Source is pinned at this file's commit, with submodules
`javacard-api` `ea7259be`, `rommask` `6736a0cd` and `os` `f12c5979`.

The inventory was built by reading the source. Four read-only agents did the
reading. The agent claims marked ✔ in the gap list were re-checked by hand.
No build and no hardware run were made. Nothing here changes a requirement
status. Gaps are **candidate findings**: each needs a reproducing test before
a fix (AGENTS.md security rules).

Status key: **Impl** implemented; **Part** partial; **Miss** missing; **Dyn**
enforced only when the executing package is uploaded (56–63). ROM code is
trusted by design (SPEC INV-18).

## 0. Build switches that gate checks (`choupi/src/jc_config.h`)

| Macro | State | Gates |
|---|---|---|
| `JCRE_STACK_OVERFLOW_PROTECTION` | on (:42) | push/pop bounds, swap_x depth, untyped `pop` underflow |
| `JCVM_SECURE_HEAP_ACCESS` | on (:43) | array/instance confusion, array element type |
| `JCVM_DYNAMIC_CHECKS_CAP` | on | CP tag checks, external SuperMethodref rejection |
| `JCVM_FIREWALL_CHECKS` | on (:45) | `aastore` assignability, `ret` single use |
| `JCVM_ARRAY_SIZE_CHECK` | on (:46) | `JCVMArray::at` bounds, `ret` index bound |
| `JCVM_INT_SUPPORTED` | on (:39-41) | int opcodes |
| `JCRE_SWITCH_PROTECTION`, `JCVM_TYPED_STACK`, `JCVM_TYPED_HEAP` | off (`#undef`, :50-52) | compiled out; kind tagging runs regardless |

Removing any "on" macro silently removes security checks (see G18).

## 1. Bytecode groups vs §7.1

### 1.1 Stack and locals

| Check | Status | Evidence |
|---|---|---|
| Local index < max_locals (all forms, `sinc_w`/`iinc_w`) | Impl | `choupi/src/stack.cpp:42-69`, `choupi/src/frame.cpp:83-113` |
| Stack within [OP, EOS] | Impl (macro) | `choupi/src/frame.cpp:41-71`, typed pops `choupi/src/stack.cpp:354-492` |
| Type tag on load/store (Primitive/IntLow/IntHigh/Reference/ReturnAddress) | Impl | `choupi/src/stack.cpp:629-772`, `choupi/src/jc_bytecodes/bc_stack_store.cpp:76-85` |
| `dup_x`/`swap_x` m,n bounds; tags and owner preserved | Impl | `choupi/src/stack.cpp:812-961` |
| `pop`/`pop2` typed; int pairs not split | Miss (by design) | `choupi/src/stack.cpp:342-345`; int consumers need an adjacent Low/High pair (:390-395) |

### 1.2 Control flow

| Check | Status | Evidence |
|---|---|---|
| Target inside method | Impl | `choupi/src/jc_bytecodes/bc_branching.cpp:40-51`, `choupi/src/jcvm_types/pc_t.hpp:64-80,131-135` |
| Target on instruction boundary | Dyn, run time only | `choupi/src/jcvm_types/pc_t.hpp:136-147`. `validate_control_flow` (`src/cap_instruction_boundaries.hpp:206`) is called only from tests |
| Switch tables inside method | Impl | `choupi/src/jcvm_types/pc_t.hpp:82-128,205-235` |
| `ret` operand is a tagged jsr return address | Impl | `choupi/src/stack.cpp:331-337,690-698` |
| `ret` address from the same invocation, single use | Part | `choupi/src/frame.cpp:203-245` (see G14, G15) |

### 1.3 Return and exceptions

| Check | Status | Evidence |
|---|---|---|
| Return opcode matches declared return type | Miss | `choupi/src/jc_bytecodes/bc_return.cpp:58-208` (typed pops catch mismatches later) |
| Frame and context restored | Impl | `choupi/src/stack.cpp:149-179`, `choupi/src/frame.hpp:56`, `choupi/src/jc_bytecodes/bc_invoke.cpp:1460-1463` |
| `athrow` operand: reference, non-null, not array, not foreign | Impl | `choupi/src/jc_bytecodes/bc_exceptions.cpp:~133-157` |
| Handler PC inside method, on boundary (ROM too) | Impl | `choupi/src/jc_bytecodes/bc_exceptions.cpp:274,323-374,455-472` |

### 1.4 Arithmetic

| Check | Status | Evidence |
|---|---|---|
| `sdiv`/`srem`/`idiv`/`irem` by zero → ArithmeticException; MIN/-1 handled | Impl | `choupi/src/jc_bytecodes/bc_arithmetic.cpp:274-279,574-579,1038-1042,1286-1290` |
| Shift counts masked; wrapping arithmetic | Impl | `choupi/src/jc_bytecodes/bc_arithmetic.cpp:38-43` (wrapping helpers not read) |

### 1.5 Array access

| Check | Status | Evidence |
|---|---|---|
| Non-null, valid and live, array not instance | Impl | `choupi/src/heap.cpp:2557-2584` (out-of-range handle → `std::out_of_range`, see G9) |
| Element type equals opcode | Impl (macro) | `choupi/src/jc_types/jc_array.cpp:473-482,751-760` |
| Index in bounds | Impl | `choupi/src/jc_types/jc_array.cpp:60-64,492`, `choupi/src/jcvm_types/jcvmarray.hpp:195-206` |
| Owner/context | Impl (owner tags) | `choupi/src/stack.cpp:424-440`; global arrays reachable from any context |
| `aastore` assignability | Impl (macro), Part | `choupi/src/jc_types/jc_array.cpp:989-1073`. Typed stores resolve the component through the array’s recorded package. Legacy arrays with unknown provenance reject typed non-null stores (G13) |

### 1.6 Field access

| Check | Status | Evidence |
|---|---|---|
| Object valid and live; proxies rejected | Impl | `choupi/src/heap.cpp:2601-2627`, `choupi/src/jc_bytecodes/bc_object_field.cpp:43-48` |
| Receiver class is declaring class or subclass | Impl | `choupi/src/jc_bytecodes/bc_object_field.cpp:168-186` |
| Offset within declaring class instance size | Part | `choupi/src/jc_bytecodes/bc_object_field.cpp:187-201` (G11) |
| Field type matches opcode | Part | Runtime slot tag: `choupi/src/jc_types/jc_instance.cpp:80-91` (an UNINITIALIZED slot takes any kind). Declared type: Dyn, and only with a Descriptor, `choupi/src/jc_bytecodes/bc_object_field.cpp:55-143` (G6) |
| Uploaded code cannot touch ROM instance fields | Impl | `choupi/src/jc_bytecodes/bc_object_field.cpp:157-165` |
| `putfield_a` owner recorded; foreign → persistent rejected | Impl | `choupi/src/jc_types/jc_instance.cpp:737-766` |
| `putfield_a` declared class compatibility | Miss | (G7) |

### 1.7 Static access

| Check | Status | Evidence |
|---|---|---|
| Slot inside static image, reference vs primitive region | Impl | `choupi/src/jc_handlers/jc_static.cpp:39-57` |
| Export class/token range | Impl | `choupi/src/jc_bytecodes/bc_static.cpp:66-72` |
| External offset byte order | **Inconsistent** ✔ | `choupi/src/jc_bytecodes/bc_static.cpp:72` uses raw; internal `:52` uses `NTOHS`; `choupi/src/jc_handlers/jc_export.cpp:121` uses `HTONS` (G3) |
| Caller permitted: final, protected, ROM statics | Part | Uploaded code may get/put any export-listed ROM static (G2) |
| Type matches opcode | Part | Dyn, Descriptor-only `choupi/src/jc_handlers/jc_static.cpp:76-155` (G6) |
| `putstatic_a` foreign/global reference rejected | Impl | `choupi/src/jc_handlers/jc_static.cpp:334-376` |

### 1.8 Invocation

| Check | Status | Evidence |
|---|---|---|
| Receiver non-null, owner-tagged | Impl | `choupi/src/stack.cpp:536-543` |
| `invokevirtual` receiver instanceof declaring class | Dyn | `choupi/src/jc_bytecodes/bc_invoke.cpp:485-517` |
| `invokeinterface` receiver implements interface | Impl | `choupi/src/jc_handlers/jc_class.cpp:678-722` |
| `invokespecial` restrictions | Part | External SuperMethodref rejected (`choupi/src/jc_bytecodes/bc_invoke.cpp:719`). An internal StaticMethodref is not tied to the receiver class (G8) |
| Target in executable region, body bounds | Impl | `choupi/src/jc_handlers/jc_method.cpp:210-381` |
| Argument count / types | Part / Miss (stack tags mitigate) | `choupi/src/jc_bytecodes/bc_invoke.cpp:550,1584` |
| vtable/interface index range | Impl | `choupi/src/jc_handlers/jc_class.cpp:547,597,701` |
| External package-private method token rejected | Not found | `choupi/src/jc_handlers/jc_class.cpp:574-611` (G10) |
| Shareable firewall (proxy, SHAREABLE interface, return wrapping, arrays never cross) | Impl | `choupi/src/jc_bytecodes/bc_invoke.cpp:309-349,479,763,1307-1510` |
| Frame depth/size limits | Impl | `choupi/src/stack.cpp:86-130` |

### 1.9 Object creation and type tests

| Check | Status | Evidence |
|---|---|---|
| `new` class token: Classref, in range, not interface | Part | `choupi/src/jc_handlers/jc_cp.cpp:628-634,707-719` (record boundary and abstract not checked) |
| `newarray` type/count; size overflow | Impl | `choupi/src/jc_bytecodes/bc_array_access.cpp:98-120`, `choupi/src/jc_types/jc_array.cpp:77-88` |
| `anewarray` class index validated at creation | Miss (lazy) | `choupi/src/jc_bytecodes/bc_array_access.cpp:190` |
| Per-owner allocation quota | Miss | Global reserve only, `choupi/src/heap.cpp:58,68-77` (G12) |
| Zeroed before visible | Impl | `choupi/src/jcvm_types/jcvmarray.hpp:70`, `choupi/src/jc_types/jc_instance.cpp:46-53` |
| `checkcast`/`instanceof` on trusted metadata; foreign refs rejected | Part | `choupi/src/jc_bytecodes/bc_object.cpp:515-745`. Uses the uploaded CAP's own class metadata; re-tags a global reference as current (`:895`, G17) |

## 2. Native APIs vs §11.1

There is no single marshalling helper. The layers are:

1. `bc_impdep1` blocks uploaded packages
   (`choupi/src/jc_bytecodes/bc_others.cpp:94-100`).
2. The generated dispatcher
   (`choupi/javacard-sdk/rommask/.../JCNativeFunctions.java:287-443`) pops
   each array via `pop_Reference` → `Heap::getArray` → element-type check.
3. `Stack::pop_Reference` is the **only firewall point (API-05)**. Owner must
   be current (`0xFF`) or global (`0xFE`) (`choupi/src/stack.cpp:407-421`).
4. Each native file has its own range helper (offset ≥ 0, length ≥ 0, 32-bit
   `offset+length ≤ size`) and instance helper.

| File | Range helper | Receiver/key type (API-02) | Output capacity (API-14) | Key copies wiped (CRY-12) |
|---|---|---|---|---|
| `choupi/src/jni.cpp` (~78; Util ArrayLogic, AID, APDU) | `checkArrayRange` :416-423 | n/a | Impl (`choupi/src/context.cpp:1142-1157`) | n/a |
| `choupi/src/native_cipher.cpp` | `checkArray`, `checkRangeForOutput` | NativeKey class, type, init, size :641-670 | Impl | **No**, `symmetricKey()` vector :447-452 |
| `choupi/src/native_signature.cpp` | `checkRange` | **Package only** ✔ :791-797 | Impl; MAC result size not verified :1395-1397 | **No**, :955-974 |
| `choupi/src/native_ecdsa_signature.cpp` | inline | **Package only** ✔ :60-66 | Impl :396-400 | **No**, :307,381 |
| `choupi/src/native_ec_key_agreement.cpp` | `inputArray` | **Package only** :198-199,248-249 | Impl :343-344 | **No**, :210,315-345 |
| `choupi/src/native_key.cpp` | `checkInput` | `nativeKey` class check; non-HMAC `setKey` skips the key type :714-732 | Impl :719,777 | **No**, :384-431,755 |
| `choupi/src/native_rsa_*.cpp` | `checkArray`/`checkRange` | class check | Impl | Yes, `RsaSensitiveBufferGuard` |
| `choupi/src/native_message_digest.cpp`, `choupi/src/native_checksum.cpp`, `choupi/src/native_sha256.cpp`, `choupi/src/native_mbedtls_digest.cpp` | `checkRange` | class check | Impl | n/a |
| `choupi/src/native_random.cpp` | `checkRange` | `SecureRandomData_*` ignore the receiver :255-278 | Impl | `chunk[64]` not wiped :225 |
| `choupi/src/native_owner_pin.cpp` | own | **No class check** :45-52 | Impl | n/a; compare constant time :113-129 |
| `choupi/src/native_pqc.cpp` | `checkRange` (uint32) | `loadPqcKey`/`receiverKem` | Impl | Yes (workspace, ss, mu, rnd) |
| `choupi/src/native_oneshot.cpp` | `checkedOpenSlot` | explicit caller-context ownership :90-94 | Impl | n/a |

All 13 raw `getByteDataView()+offset` uses are preceded by a range check.
Overlapping copies are safe (temporary buffers, `choupi/src/jni.cpp:519-525`).

## 3. Java API logic left in ROM (SPEC INV-03)

`tools/javacard-support.py:637-767` and the rommask `--native-methods` list
turn listed methods native at build time. That list covers all crypto
classes, KeyBuilder, NativeKey, RandomData, transactions and
`OwnerPINxWithPredecrement`. The security-relevant Java that remains
(about 42 non-trivial bodies in `javacard.framework`/`javacard.security`):

| Area | Java logic | Evidence (`choupi/javacard-sdk/javacard-api/src/javacard/framework/`) |
|---|---|---|
| PIN | `OwnerPIN` check/update/reset/resetAndUnblock, init checks; `OwnerPINx` range checks (`tools/java-support/OwnerPINxBase.java:15-31`). The durable decrement happens before a native constant-time compare. Admin writes are transactional, as TX-25/TX-30 require | `OwnerPIN.java:129-343` |
| Implicit transactions | `Util.arrayCopy`/`arrayFill`/`setShort`: bounds checks, begin/commit/abort control flow | `Util.java:92-137,289-328,545-584` |
| Array copy/compare | ROM-internal calls to `arrayCopyNonAtomic`/`arrayFillNonAtomic`/`arrayCompare` run Java loops. Only external calls are intercepted natively (`choupi/src/jc_bytecodes/bc_invoke.cpp:883,916-930`). `arrayCompare` exits early | `Util.java:216-239,389-402,458-476` |
| AID | equals/partialEquals/RIDEquals; `new byte[16]` per call | `AID.java:76-358` |
| APDU | state and bounds checks (native re-checks output limits); `receiveBytes` returns 0 by design, since the whole APDU is buffered | `APDU.java:429-1047` |
| SIO fallback | `RuntimeBridge.getAppletShareableInterfaceObject` Java body, normally replaced by the token-53 intercept | `pico/jcvm/runtime/RuntimeBridge.java:500-513`; `choupi/src/jc_bytecodes/bc_invoke.cpp:912-915,995-1010` |

## 4. SensitiveResult and SensitiveArrays

- **SensitiveResult: supported, natively.**
  - Storage: `Context::SensitiveResultKind` (`choupi/src/context.hpp:49,117-121`).
  - Natives: `choupi/src/context.cpp:1194-1240` and `choupi/src/jni.cpp:1542-1575`.
  - The result resets to Unassigned on APDU processing, install and selected
    applet method entry (`choupi/src/main.cpp:2492,2664,3059`).
  - select (token 6) and deselect (token 4) also reset it. Both run through
    `invoke_selected_applet_method` (`choupi/src/main.cpp`). The SIO cross-AID
    VPCD suite checks this: the client assigns a result in `process()`, and
    `deselect()` and the next `select()` each see it Unassigned (FLT-02). The
    check fails when the reset is removed (negative control).
  - Tagging fires only when the caller is an uploaded package (FLT-01..03).
  - `docs/supported-profile.md` declares it.
    `config/javacard-support.json` lists optional per-profile features; SensitiveResult is always built in, so it has no entry.
- **SensitiveArrays: declared, unsupported.**
  - `isIntegritySensitiveArraysSupported` returns false.
  - The other methods throw SystemException (`choupi/src/jni.cpp:2044-2112`).
  - FLT-05 is conditional, "if supported".

## 5. Gap backlog (candidate findings)

Severity is the analyst's estimate before testing. ✔ = re-checked by hand
in source.

| ID | Gap | Req. IDs | Est. |
|---|---|---|---|
| G1 | Native key arguments are checked for the `javacard.security` package only, not the key class. **Confirmed by `tools/test-key-confusion-vpcd`:** KeyPair, MessageDigest, RandomData and Signature objects passed to HMAC/ECDSA `Signature.init` and ECDH `KeyAgreement.init` raise IndexOutOfBoundsException (`NativeKey` field index beyond the object's fields) instead of CryptoException.ILLEGAL_VALUE. No key confusion and no VM fault were observed; the rejection is accidental. **Fixed** (`isNativeKeyInstance`, `choupi/src/native_key.cpp`): CryptoException.ILLEGAL_VALUE in VPCD and on hardware | API-02, SEC_INV_004 | Fixed |
| G2 | **Not reachable.** Since `20261221-0400-inv03-extension-packages` the ROM API exports no static reference field at all (the only one, `public static final byte[] PlateformeGlobale.bGP_AID`, was removed with the legacy registry, INV03-GP-API-20261220), so the fixture `tools/build-rom-static-fixture` was retired. Before that (VPCD): INSTALL rejects any uploaded CAP that references a ROM static field (stage 9). ROM Export components carry `static_field_count=0` (e.g. `PlateformeGlobale` class 11), so `bGP_AID` cannot be referenced; this fails closed. It also means legitimate applets cannot use exported ROM statics (compatibility, not security). The missing final/protected check stays latent | FW-*, SEC_INV_008 | Not reachable |
| G3 | Cross-package getstatic/putstatic resolved the export offset from a **by-value copy** of `jc_cap_class_export_info`. That struct has a flexible array member, so `static_field_offsets()` read stack memory past the 4-byte copy (an out-of-bounds stack read). The offset was also used without `NTOHS`. Confirmed by `tools/test-static-offset-vpcd` (SecurityException; review item #17 returned 6F00). Within the exporting package a stack value could have selected a wrong in-range slot; across packages it could not. **Fixed** (`choupi/src/jc_bytecodes/bc_static.cpp`: bind by reference, `NTOHS`); VPCD and hardware pass | SEC_INV_005, SEC_INV_009, MEM-* | Fixed |
| G4 | Load-time control-flow validation was missing (Step 4 C8). **Fixed for branches and switches:** `validate_cap_control_flow` (`choupi/src/jc_handlers/jc_method.cpp`) runs at LOAD. It resolves every method body exactly as `callMethod` does, rejects any branch or switch target that is not an instruction start inside the body, untaken edges included, and also rejects undecodable and `impdep` bodies. Deduplicated offsets plus a bitmap pass keep it linear (review F1: the first version was quadratic, a hostile LOAD could pass the watchdog). Evidence: `tools/test-dead-branch-vpcd` 4/4, 52 real CAPs load with and without Descriptor (`tests/integration/control_flow_compat_vpcd_test.py` 104/104), 34/34 malformed mutations (17 now rejected at LOAD), `tools/test-dead-branch-physical` on F42D. Exception handlers are also checked at LOAD: every handler the runtime could dispatch must keep its range end and target on instruction boundaries in its body, and handlers outside the Method component are rejected. The check runs at LOAD and at INSTALL, which also catches packages stored by older firmware when they are next installed. At INSTALL the same decode also records which external StaticMethodrefs `invokestatic` and `invokespecial` use, so each must resolve through the remap that opcode uses at run time (CAPIN-06, `20261210-2102`). It does not run at applet restore: running it there (`e9ef8bbc`) crashed the PC emulator, whose MPU model rejects host-heap use during SELECT, and added about 7 ms per SELECT; reverted in `20261129-1840-g4-restore-regression`. Residual: instances installed by pre-branch firmware are not rechecked and rely on the runtime taken-branch checks. The PC registry-restore path stores without the check (VPCD only). malformed-test variants that keep bodies decodable (so runtime CP/`ret`/branch checks keep end-to-end coverage) and assertions of the rejection reason | SEC_INV_006, SEC_INV_007, BCV-*, SPEC INV-18 | Partial |
| G5 | Key material and secrets left in freed or stale memory. **Fixed; CRY-12 = pass** after independent review: native temporaries, AEAD, VM arrays, transaction snapshots and undo records, Java Card frames (including unwind), `Util.arrayCopy`, record images, overlay RAM tail, CCID rx/tx/response chains. CCID error paths, local response buffers, SCP03 input and the overlay mirror after a failed restore are also wiped. The only residual risk is flash-journal retention (CRY-12 evidence in `security/requirements.yaml`) | CRY-12, SEC_INV_011 | Fixed |
| G6 | Declared field/static type checks only for uploaded packages **with** a Descriptor. **Mitigated (analysis 2026-11-29):** runtime slot tags make every typed read reject a reference/primitive mismatch (`choupi/src/jc_types/jc_instance.cpp:80-91`), and reference/primitive static regions are split (`choupi/src/jc_handlers/jc_static.cpp:39-57`), so no reference can be forged. The remaining gap is opcode-width strictness on uninitialized slots | BCV-*, FW-* | Low (mitigated) |
| G7 | `putfield_a`, `putstatic_a` and `aastore` into Object[] don't check the stored object's class against the declared type. **Mitigated (analysis 2026-11-29):** every consumer re-checks the class. Uploaded `invokevirtual` checks the receiver (`choupi/src/jc_bytecodes/bc_invoke.cpp:485-516`); field access checks the receiver's class chain for all callers (G8 test); natives check key classes (G1). A mistyped stored object fails closed at first use | SEC_INV_004, API-02 | Low (mitigated) |
| G8 | `invokespecial` via an internal StaticMethodref was not tied to the receiver's class: a private method of class A ran on an unrelated B receiver (field access from it was already refused). **Hardened for honest CAPs that carry a Descriptor (`20261130-1300-g8-invokespecial-class`; independent review: partial):** for uploaded packages, the Descriptor's method-to-class map gives the declaring class, and the receiver's class chain must contain it, otherwise SecurityException. `tools/test-invokespecial-vpcd` is now strict and failed before the fix. LOAD also rejects a Descriptor that lists an internal StaticMethodref target under an interface or external-class record (`20261130-1400-g8-load-hardening`), which closes two of the three forgeries found by the review. Residual (no on-card verifier, SPEC INV-18): a hostile CAP can still list a method under the wrong internal class or omit the Descriptor, and GPPro LOADs omit it by default. Against such CAPs the field-access class-chain check is still the only guard, so data is not exposed. Each internal invokespecial now scans the Descriptor linearly | SEC_INV_007, RT-* | Open: awaiting an on-card verifier (user decision 2026-11-30, TODO ONCARD-BCV); hardened meanwhile |
| G9 | Non-Java C++ exceptions (e.g. `std::out_of_range` from `Heap::getArray`) are caught by `catch (...)` (`choupi/src/interpretor.cpp:371,433,663`). **Reviewed:** they are recorded as SecurityException, the stack is unwound to the entry frame, the card returns `6F00` and stays usable (review probe case 157 guards this). Java handlers are not invoked, which is fail-closed. No bytecode reproducer: a bad handle needs reference forging, which the typed stack blocks; field-index overflow surfaces as a catchable Java IndexOutOfBoundsException (G1 test) | SEC_INV_015, RT-15, SPEC INV-22 | Closed (no change) |
| G10 | External package-private virtual method tokens were accepted at LOAD. The existing review-#3 test (`tools/test-cap-package-method-ref-vpcd`) never exercised this: it used tag 6 (StaticMethodref) instead of 3 (VirtualMethodref). With the tag corrected, LOAD accepted entry 51. **Fixed** (`src/cap_constant_pool_validation.hpp` `valid_import_tokens`): `6A80` in VPCD and on hardware; the 52 compatibility CAPs still load | FW-*, LOAD-*, SEC_INV_001 | Fixed |
| G11 | Instance field token not bounded by the declaring class's `declared_instance_size` **Assessed:** only slots of the same object are reachable, and field resolution checks the receiver's class chain and slot types; low. | MEM-*, FW-* | Low |
| G12 | No per-owner allocation quota | RES-*, SEC_INV_017 | Med (availability) |
| G13 | `aastore` and reference-array `checkcast` resolved the component type through the current package's CP, not the creating package's. **Fixed for new arrays (B11 `24527857`):** each reference array records its defining package, and typed operations resolve the component there (`tools/test-array-component-package-vpcd`, `tools/test-rtk03-vpcd`). **Legacy records without that package** (stored by older firmware) now fail closed with SecurityException for typed stores and casts; null stores and wildcard arrays still work (`20261210-1855`, `legacy_typed_array_refuses_unresolved_component_package`). A storage-preserving upgrade on 22A9 using the unchanged JCAlgTest 1.8.5/jc305 CAP confirmed the legacy rejection and fresh-array control (`20261211-1308-legacy-array-arm`). The separate RTK-03 cross-package scenario still lacks hardware evidence. | SEC_INV_004 | Low |
| G14 | A duplicated return address stays valid after `ret` frees its slot; the next `jsr` reuses the index, so the stale copy jumps to that jsr's return site (same method) ✔ **Assessed:** the stale address can only reach another jsr return site in the same method. Removing it would mean rejecting `jsr`/`ret` at LOAD (javac ≥ 6 does not emit them), a compatibility decision under SPEC INV-07; low. **Fixed (user decision 2026-11-29):** uploaded CAPs that contain `jsr`/`ret` are rejected at LOAD (`tools/test-jsr-reject-vpcd`). | RT-*, §7.1 jsr/ret | Fixed |
| G15 | ReturnAddress-tagged argument words pass into a callee's locals (not fully verified) **Assessed:** the index resolves against the callee's own saved-PC list, so it stays in the callee; low (same option as G14). **Fixed (user decision 2026-11-29):** uploaded CAPs that contain `jsr`/`ret` are rejected at LOAD (`tools/test-jsr-reject-vpcd`). | RT-* | Fixed |
| G16 | Return opcode not checked against the declared return type (typed pops catch it later) **Assessed:** typed pops on the caller side reject a kind mismatch; low. **SIO returns across contexts:** `c1aaf3b8` enforces the declared return kind in both mismatch directions when a Descriptor is present (host and EE11 45/45 per Descriptor mode, `tools/test-return-type-vpcd`); Descriptor-free returns keep the bounded actual-kind fallback. Same-context returns are unchanged. | §7.1 return | Low |
| G17 | `checkcast` re-tags a global (`0xFE`) reference as current (`0xFF`) **Assessed:** the `jref` global bits are kept, so global-array store bans still apply; low. | FW-* | Low |
| G18 | Security checks depend on compile-time macros with no assertion that they are on. **Fixed:** `choupi/src/interpretor.cpp` fails the build with `#error` if any security switch from `jc_config.h` is undefined | RT-16, DEV-* | Fixed |
| G19 | `invokevirtual` receiver check, `invokeinterface` nargs and `invokespecial` receiver rules apply only to uploaded callers; ROM callers with applet-supplied receivers are not re-checked **Assessed:** ROM code with an applet-supplied receiver still passes field class-chain checks (G7/G8 analysis); low. | SEC_INV_014 | Low |
| G20 | Native receivers not type-checked: `OwnerPIN` natives, `SecureRandomData_*`. **Mitigated (analysis 2026-11-29):** they are reached only from ROM methods passing `this`, and an uploaded caller's `invokevirtual` has already proven the receiver is an instance of that class (`choupi/src/jc_bytecodes/bc_invoke.cpp:485-516`). An explicit check would be defence in depth (it must accept OwnerPIN subclasses) | API-02 | Low (mitigated) |
| G21 | The generated native dispatcher has no `default:`, and its indices have gaps (219 cases over 0..220), so an unhandled index returned without touching the stack. **Fixed in this repo (`20261130-0915-g21-native-index`, user decision 2026-11-30):** `tools/extract-rom-metadata.py` emits a bitmap of the handled indices from `jni.hpp`, and `bc_impdep1` throws SecurityException for any other index. The rommask generator is untouched. `tools/test-native-index` (4 checks) failed before the fix | RT-10 | Fixed |
| G22 | ROM Java `Util.arrayCompare` exited at the first difference (timing) for ROM callers such as `AID.equals`, and so did the external-call intercept. The ROM `*NonAtomic` loops return silently on a negative length. **Fixed in this repo (user decision 2026-11-30):** ROM `Util.arrayCompare` is native, and both it and the intercept use a constant-time compare with a value barrier (`choupi/src/util_array_compare.hpp`, `choupi/src/util_array_ops.hpp`). The submodules are untouched; `tools/test-util-compare` failed before the fix. **Correction (`20261130-1110-g22-keep-nonatomic-java`):** the first fix (`5532810a`) also made the two NonAtomic methods native. That broke SPEC INV-14: ROM `Util.arrayCopy`/`arrayFill` call them inside their own transaction, so the native writes escaped it (found by independent review; SIO check `8055` returned `6AD3`). They are ROM Java again. Their negative-length behaviour stays ROM-only: ROM `arrayCopy`/`arrayFill` check ranges first, and external callers get the checked intercept | CRY-23, SPEC INV-03, SPEC INV-14 | Fixed (re-review pass; ARM disassembly shows a branch-free loop) |
| G23 | Security-relevant API logic in ROM Java (Section 3). Natives now hold the OwnerPIN tries write and the constant-time compare (`RuntimeBridge.ownerPinSetTries`/`ownerPinCompare`); the `check` control flow itself is still ROM Java (C11) | SPEC INV-03 (PROFILE-01) | Process |
| G24 | Dormant fixed-stride accessors over variable-length records (`jc_cap_applet_component::applet()`, `jc_cap_directory_component::customcomponents()`). **Fixed:** both deleted (no callers) | MEM-*, DEV-* | Fixed |
| G25 | RMI (`processRemoteInvoke`) walks the superclass chain to find the Remote class. A same-package superclass resets `class_index` on every pass (`choupi/src/jni.cpp:972-975`), so the loop fails closed with `0x0002`. **Not reached by converter output:** the JCDK converter marks every subclass of a remote class `.remote` itself (fixture `rmi_subclass_fixture`), so the walk stops at depth 0. Writing that fixture uncovered a real compatibility bug: LOAD rejected every remote method inherited from a superclass (`validate_remote_interface_info`, token below the class's own base). **Fixed** (`20261130-0130-rmi-inherited-remote-fix`; independent review: pass. Residual under SPEC INV-18: nothing checks that a remote token names a method of a declared Remote interface, but it resolves only on the receiver's own chain and typed stacks fail closed); `tools/test-rmi-subclass-vpcd` failed before the fix and passes after it. The walk itself remains reachable only with hand-built CAPs | RMI, SPEC INV-07 | Fixed (LOAD); walk Low |
| G26 | RMI trusts the CAP's remote-method signature for the return type; only the argument slot count is compared with the method (`choupi/src/jni.cpp:1081,1229,1260-1359`). A mismatch leaves an extra word on `RMIService.processCommand`'s stack, or fails the typed pop (`0x99`). Stack bounds and value tags still apply. **Assessed (two independent readings, 2026-11-30):** a wrong signature can only target public methods on the receiver's own class chain (`jc_class.cpp:534-569`), and typed stack pops reject a kind mismatch (`stack.cpp:702`), so it fails closed. A hand-built CAP reproducer was judged not worth its cost; no change. | SEC_INV_018 | Low |
| G27 | The remote object table accepts global (JCRE) instances (`choupi/src/jni.cpp:740-755`). That includes temporary entry-point objects such as OneShot, which field stores refuse. A stale entry could resolve to a reused global slot. Invocation needs a Remote class, so no exploit path is known. **Assessed:** invoking an entry needs a Remote class, and temporary JCRE objects (OneShot, etc.) have none, so a stale entry cannot be invoked; no change. | SEC_INV_005 | Low |
| G28 | Transaction abort nulled references to objects created in the aborted transaction only for bytecode `new`. **Fixed for reachable channels:**
  - `makeTransient*Array` allocations are tracked (`20261130-0010-g28-transient-fix`, reviewed).
  - `KeyBuilder.buildKey` allocations are tracked (`20261130-0250-g28-buildkey-fix`; independent review: pass for the fix).
  - Cross-context checks in `tools/test-sio-cross-aid-vpcd`: an entry the server creates in its own transient `Object[]` during the client's transaction is nulled. A server-created non-Shareable object cannot be returned to the client at all, because the firewall refuses it. Each test failed before its fix and passes after it.
  - Native factories are tracked (`20261130-0410-g28-factories-fix`; independent review: pass): MessageDigest, Signature (including ML-DSA), Cipher, RandomData, Checksum and KeyAgreement `getInstance`, `PQCKeyFactory.buildKey` and `KEM.getInstance`. The test failed with created `37`/survivors `37` before the fix. NamedParameterSpec instances, including the one `PQCKeyFactory.buildKey` returns via `getParams()`, are tracked too (`20261130-0815-g28-pqc-params-fix`; PQC probe INS `61` failed with `82` before the fix). The SensitiveResult slot keeps a stale reference until the next APDU; it is a GC root only.
| G29 | `Stack::nullReference` (`choupi/src/stack.cpp:212-226`) treats a current-owner (`0xFF`) slot as matching any package. **Not reachable (`20261130-0320-g29-not-reachable`):** an SIO server runs on its own Context and stack (`choupi/src/jc_bytecodes/bc_invoke.cpp:1361-1494`). Each aborted allocation is recorded with the Context that made it, so an abort nulls server allocations only on the server's stack and client allocations only on the client's. A temporary instrumented emulator run confirmed it: server allocations were requested under package `39`, client allocations under `3a`, and every slot that was nulled was the expected one. The guard check `8050` in `tools/test-sio-cross-aid-vpcd` (68 unrelated client references kept) did not hit a handle collision in that run, so it is a smoke check, not proof | SEC_INV_002 | Not reachable |

Step 4 candidates C3–C7 and C9–C11 (SCP03 session/compare, wiping,
rollback, `GPKEYS` loss, package-shared heap, ROM statics, OwnerPIN Java)
stay open alongside these.

Follow-up of the items this inventory first left uninspected (2026-11-29,
step `20261129-2340-inventory-uninspected`):

- **`processRemoteInvoke` and `remapVirtualMethodRef`.** A separate reader
  agent audited them and the results were re-checked by hand.
  - Correct: APDU cursor and response bounds, signature-pool limits,
    argument kinds, firewall on the receiver and the returned object, vtable
    ranges, and unwinding on errors.
  - The reader's "class index not at a record start" candidate is not
    reachable from uploaded code. LOAD requires internal classrefs and
    superclass refs to be record starts (`src/cap_load.cpp:626-753`).
  - The external package-private token pass-through in
    `remapVirtualMethodRef` is G10, rejected at LOAD.
  - The "RMI arrays freed unwiped" candidate is refuted:
    `JCVMArray::release()` zeroes the array.
  - New items: G25 to G27.
- **Built `jni.hpp`.** All 106 array parameters are element-type checked
  after `heap.getArray`. There is no `default:` (G21 confirmed in the built
  output).
- **Wrapping arithmetic** (`choupi/src/jc_utils.hpp:88-150`). Arithmetic is
  done in unsigned types and the short multiply widens to 32 bits, so there
  is no signed-overflow UB. Shift counts are masked.
- **Native overrides.** rommask exits with an error if any
  `javacard-native-methods.txt` target is not found
  (`choupi/javacard-sdk/rommask/.../Main.java:229-233`), and a missing C
  implementation fails the link. So every override is applied, or the build
  fails.
- **Heap handle reuse with stale references.** A separate reader agent
  audited this; key points were re-checked by hand. No way to reuse a freed
  handle while a reachable reference survives was found.
  - `jref_t` has no generation tag, so safety rests on every free following
    a complete root walk. That holds: collection runs only at APDU
    boundaries with all stacks empty (`choupi/src/context.cpp:184-190`).
    The roots cover statics, exception roots, global arrays, remote and
    shareable objects, the AID, applet refs, the APDU buffer, SensitiveResult
    and the return value, and an incomplete trace frees nothing.
  - Temporary global instances and arrays cannot be stored anywhere.
  - Outside GC, the OneShot delegate free (`choupi/src/heap.cpp:770-822`)
    releases only transient arrays referenced from the delegate's fields.
    The natives sampled (cipher, digest, RSA/ECDSA signature, EC key
    agreement, key) store only arrays they allocate themselves in those
    fields. Key references are instances, which are skipped. Not every
    native was read.
  - New items: G28, G29.

## 6. Status and next steps (updated 2026-11-29)

| State | Gaps |
|---|---|
| Fixed, with a regression test that failed first, independent review, and VPCD and hardware evidence | G1 (key class), G3 (static export stack over-read), G5 (CRY-12 pass: key, secret, plaintext, array, snapshot, stack, record-image, overlay and CCID wiping), G10 (package-private method tokens), G18 (switch guard), G24 (accessors deleted); Step 4 C3/C4 (SCP03 failure handling, constant-time compares) |
| Closed without change | G2 (not reachable: ROM statics cannot be referenced), G9 (catch-all fails closed), G29 (not reachable: per-Context abort nulling) |
| Fixed 2026-11-30 (test first, independent review) | GP-03 attempt charging (SEC_INV_022), G25 follow-up (inherited remote methods rejected at LOAD), G28 (abort nulls makeTransient, buildKey and native factory objects) |
| Decided by the user 2026-11-29 | GP-03 implemented: persistent counter. **Changed by user decision 2026-11-30:** after 10 failures card management is locked for good, also across resets, and locked attempts write nothing (`20261130-0630-gp03-permanent-lock`; `tools/test-scp03-rate-limit-vpcd`/`-physical`). This deliberately departs from SRX-03. When the lock triggers, the stored SCP03 keyset is erased (`20261130-1350-gp-locked-cleanup`). Every attempt that proceeds is charged before the comparison, and an attempt that cannot be charged is refused (SEC_INV_022, `tools/test-scp03-keys`); review pending. G12: no quota (residual risk). C7: fail closed, PUT KEY lock/unlock verified on hardware. `jsr`/`ret` rejected (G14/G15) |
| Residual risk (flash dump out of scope) | Superseded key records in the flash journal and the old COW slot |
| Mitigated by consumer-side checks (analysis) | G6, G7, G20 |
| Residual risk under the platform-scope decision | C6, C7 (`docs/security/architecture-security.md`) |
| Scoped fixes with residual cases | G4 (legacy restore), G13 (legacy typed-array scope and RTK-03 hardware coverage), G16 (same-context returns and Descriptor-free fallback) |
| Low, assessed (no change) | G11, G17, G19, G26, G27 |
| Process | G23 is PROFILE-01 |
| Possible policy options for the user | erase superseded key records on replacement (flash wear, INV-14) |

Each fix follows the AGENTS.md security rules: a reproducing test is committed
before the fix, a separate reviewer judges it, and it is validated in VPCD and on
token F42DD9D07D6D2B07. See the `20261128-2005` to `20261129-1645` records in
`progress.md`.
