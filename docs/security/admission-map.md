# Verifier coverage map (SP-ADMISSION-MAP)

Per-requirement map of the bytecode verifier (BCV) requirements and CAP-32,
FW-25 and MECH-02 against the current controls, at
`20261210-2200-athrow-iso-subclass-throwable` and later. The design choice
it feeds (on-card verifier, Tier T, Options A/B/C) is in
[architecture section 1](architecture-security.md#1-verifier-decision). Formal
status stays in `security/requirements.yaml` with the reviewer or user; this
map gives no new status.

## Stages and trust

| Stage | What runs | Applies to |
| --- | --- | --- |
| LOAD | Component and token validation (`src/cap_load.cpp`), method header/body bounds (`src/cap_method_bounds.hpp`, `src/cap_method_body_bounds.hpp`), `validate_cap_control_flow` (`choupi/src/jc_handlers/jc_method.cpp`, `src/cap_instruction_boundaries.hpp`) | Uploaded CAPs, authenticated or not (SPEC INV-18, BCV-28) |
| INSTALL | External linking: `validate_cap_imports` against on-card export components, the StaticMethodref use map (`src/cap_constant_pool_validation.hpp`), control flow again | Uploaded CAPs |
| Restore (boot) | Package registry and object restore. **Control flow is not re-run** (architecture C8 residual) | Packages already admitted |
| Dispatch (run time) | Typed operand stack and locals (`Stack::ValueKind`: Primitive, Reference, int halves, ReturnAddress; mismatch → SecurityException), frame and push/pop bounds (`JCRE_STACK_OVERFLOW_PROTECTION`, build fails if undefined), operand-fetch bounds, receiver/field/owner checks, firewall | All code |
| Trusted ROM | `validate_payloads=false` (`jc_cap.cpp`): the ROM mask is built from pinned sources and not validated | ROM packages only |

"T" in the tables means a load-time (Tier T) verifier property. Today the
only Tier T checks are structural. Type properties are enforced, when at
all, by run-time tags (Option B style).

## Structural (BCV-01 to BCV-09, BCV-28 to BCV-31)

| ID | Control | Stage | Tests | Gap |
| --- | --- | --- | --- | --- |
| BCV-01 opcodes valid | Undefined opcodes and impdep fail decoding | LOAD, INSTALL | `tools/test-cap-instruction-boundaries`, malformed `impdep1/2` | — |
| BCV-02 complete operands | Every operand fits the body | LOAD, INSTALL | `truncated-sipush` (LOAD rejection), `tools/test-cap-bytecode-pc-bounds` | — |
| BCV-03 methods in region | Header and body inside the Method component; rechecked in `callMethod` | LOAD, dispatch | `tools/test-cap-method-bounds`, `tools/test-cap-method-body-bounds`, `zero-process-body-length` | — |
| BCV-04 decoding inside method | Decoding bounded to the body at LOAD; run-time operand fetches bounds-checked | LOAD, dispatch | `tools/test-cap-bytecode-pc-bounds` | **A body whose last instruction falls through its end is accepted at LOAD** (`fall-through` mutation: SELECT 9000, process 6F00). Fix candidate: reject bodies whose final instruction can fall through |
| BCV-05 branch targets on boundaries | Every target, taken or not | LOAD, INSTALL | `tools/test-dead-branch-vpcd`, `-physical`, branch/conditional/wide mutations | — |
| BCV-06 branches stay in method | Targets inside the same body | LOAD, INSTALL | `branch-outside-method` | — |
| BCV-07 switch tables | Sizes, `low<=high`, all targets | LOAD, INSTALL | four switch mutations | — |
| BCV-08 handler targets | Dispatchable handler targets on instruction starts | LOAD | `exception-handler-target-into-operand` | Handlers the runtime cannot dispatch are checked only at run time (mutation answers process 6F00) |
| BCV-09 handler ranges | Range end on boundary, inside the Method component | LOAD, dispatch | three `exception-handler-range-*` mutations | Same as BCV-08 |
| BCV-28 authorization cannot override | Validation independent of SCP03 | LOAD | every malformed mutation sent over SCP03 | — |
| BCV-29 bounded verifier | O(n log n) control-flow pass | LOAD | "large all-branch body" unit case | No ARM worst-case LOAD timing |
| BCV-30 unsupported instructions rejected | Undefined, impdep, jsr/ret | LOAD | `tools/test-cap-native-opcode-policy`, `tools/test-jsr-reject-vpcd` | — |
| BCV-31 return-address type | jsr/ret rejected for uploaded CAPs; `ValueKind::ReturnAddress` tag at run time | LOAD, dispatch | `tools/test-jsr-reject-vpcd`, `ret-non-return-address{,-aligned}` | — |

## Stack and locals (BCV-10 to BCV-13, BCV-32, BCV-33, CAP-32)

| ID | Control | Stage | Tests | Gap |
| --- | --- | --- | --- | --- |
| BCV-10 stack depth on all paths | None at LOAD. Run-time push/pop bounds per frame | dispatch | `tools/test-stack-frame-guards` | T: no abstract interpretation of depth |
| BCV-11 under/overflow | `StackOverflowException`/`StackUnderflowException` on every push/pop; frame sized from header | dispatch | `tools/test-stack-frame-guards` (passes since the review #4/#25 fixes), `tests/unit/stack_frame_guards` | Recorded evidence (`requirements.yaml`) predates the fixes |
| BCV-12 local indexes | `Frame::readLocal_*`/`writeLocal_*` bound the index by the frame's locals area | dispatch | — (no dedicated case) | T: not checked against `max_locals` at LOAD. Needs a run-time regression |
| BCV-13 locals initialized | A local never written keeps `ValueKind::Unknown`; typed reads throw SecurityException | dispatch | — (no dedicated case) | T: none. Needs a run-time regression |
| BCV-32 `dup_x`/`swap_x` m/n | Run-time shuffle bounded by the current frame's operands | dispatch | `tools/test-dup-x-vpcd`, RV-20261106-60 physical shuffle | m/n encoding not validated at LOAD |
| BCV-33 int support, split ints | `IntLowWord`/`IntHighWord` tags; `dup_x`/`swap_x` refuse to split an int | dispatch | `tests/unit/stack_frame_guards` int-half cases, REV6-D11/D13 split-int evidence | Int opcodes are compiled per `JCVM_INT_SUPPORTED`; LOAD-time rejection of int code on an int-less build is not established here |
| CAP-32 header consistency | Frame allocated from `max_stack`/`max_locals`/`nargs`; nargs vs. call site checked for invokeinterface (CAPIN-06) | INSTALL, dispatch | `invokeinterface-nargs-mismatch`, stack-frame-guards | No verifier computes `max_stack` |

## Types, fields, invocation (BCV-14 to BCV-24)

| ID | Control | Stage | Tests | Gap |
| --- | --- | --- | --- | --- |
| BCV-14 primitive/reference confusion | `ValueKind` tags on stack and locals | dispatch | int-half cases only (`tests/unit/stack_frame_guards`) | T: none. No regression for a reference read as a short or the reverse |
| BCV-15 array types | Typed `aastore`/`checkcast`/`instanceof`; legacy arrays without a package fail closed (G13) | dispatch | `tools/test-review-regressions` history, DR-09-ARRAY-LEGACY regressions | T: none |
| BCV-16 fields | CP field refs bounded; receiver class checked for get/putfield; ROM instance fieldref rejected at INSTALL | INSTALL, dispatch | `getfield-unrelated-receiver`, `putfield-unrelated-receiver`, `getfield-rom-receiver`, `external-rom-instance-fieldref`, `tools/test-static-offset-vpcd` | Field type vs. instruction type only by run-time tags |
| BCV-17 invocation arguments | Receiver checks for invokevirtual/special/interface; nargs check; StaticMethodref use map (G4) | INSTALL, dispatch | `invokevirtual-receiver-mismatch`, `invokespecial-global-receiver`, `invokeinterface-array-receiver`, `invokeinterface-nargs-mismatch`, `invoke-*-cp-out-of-range` | Argument types vs. signature not checked |
| BCV-18 return type | Return kind tracked (`Stack::ReturnKind`); SIO return kind vs. Descriptor (G16) | dispatch | `tools/test-return-type-vpcd` | Descriptor-free CAPs: kind not checked against a signature |
| BCV-19 object initialization | None beyond `new` + `invokespecial` receiver checks | — | — | T: uninitialized-object tracking absent |
| BCV-20 class hierarchies | Superclass cycle and mid-record rejected; hierarchy walks bounded at 256 | LOAD, dispatch | `superclass-self-cycle`, `superclass-mid-record`, external-superclass mutations | — at the stated scope |
| BCV-21 interface implementations | Interface index and table bounds | LOAD, dispatch | `tools/test-cap-interface-index-vpcd`, `tools/test-interface-only-library-vpcd` | Method compatibility not checked |
| BCV-22 access modifiers | Firewall and package-private checks at run time | dispatch | SIO/firewall suites (`tools/test-sio-cross-aid-vpcd`) | T: none |
| BCV-23 compatible overrides | vtable offset bounds | LOAD | `vtable-offset-out-of-range` | Signature compatibility not checked |
| BCV-24 merge consistency | None | — | — | T: requires a type-inferring verifier |
| athrow operand (review #27) | Class chain must reach `java.lang.Throwable`, else SecurityException | dispatch | probe case 158 | — |

## Linking and binding (BCV-25 to BCV-27, BCV-34, BCV-35, MECH-02)

| ID | Control | Stage | Tests | Gap |
| --- | --- | --- | --- | --- |
| BCV-25 external references | Tokens checked against on-card exports; package token bound (CAPIN-06) | INSTALL (LOAD for package token) | `tools/test-cap-constant-pool-validation` (75 cases), `cp-package-token-out-of-range` | Signatures/types of external refs not matched |
| BCV-26 link-time transformations | JC305 token remaps (`jc_cp.cpp`) applied identically at INSTALL validation and dispatch | INSTALL, dispatch | StaticMethodref use-map unit cases | No proof the remap preserves a verified property: there is none to preserve yet |
| BCV-27 trusted type info | Only on-card export components are trusted for tokens; Descriptor data is CAP-supplied | INSTALL | as BCV-25 | Descriptor types are trusted where used (G16 return kind) |
| BCV-34 no off-card exports | As BCV-27 | INSTALL | as BCV-25 | as BCV-27 |
| BCV-35 result bound to executed bytes | Not applicable today: no load-time type result exists. Structural results are not rebound or re-run at restore | — | — | Becomes mandatory with Option A/C (hash binding) |
| MECH-02 Tier T | Absent | — | — | Open (G8, SPEC INV-18 plan) |
| FW-25 CLEAR_ON_DESELECT access | Context check on transient access (`deselect_transient_access.hpp`) | dispatch | recorded pass | — |

## Summary for the design decision

- Structural verification (BCV-01 to 09, 28 to 31) is Tier T at LOAD and
  INSTALL. The one open structural item is the BCV-04 fall-through, a small
  fix.
- Type safety (BCV-10 to 24) relies on run-time tags and bounds. It stops
  confusion between primitives, references and return addresses at the
  point of use. It does not stop uninitialized objects (BCV-19), merge
  inconsistencies (BCV-24) or signature mismatches between equal-kind values
  (BCV-17, 18, 21, 23).
- No result is re-verified at restore. A Tier T verifier needs BCV-35
  binding, which also covers C8.
- Regressions missing for existing run-time controls: BCV-12 (local index
  past the frame), BCV-13 (uninitialized local read) and BCV-14 (reference
  read as a primitive and the reverse).
