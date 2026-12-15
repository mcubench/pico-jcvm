# Independent CAPIN-12 review — 2026-12-14

Reviewer: Kimi. Production and scoped test baseline: `6efec0c0`.
Documentary evidence cutoff: `2f78ce33`, the last docs-only descendant before
unrelated tool changes and the descendant containing
`20261214-3600-capin12-trace`. The scoped production and test files are
byte-identical between those commits and the inspected checkout. Post-cutoff
evidence is identified separately and is not silently folded into the frozen
judgment.

The work was split across six fresh, read-only review workstreams. The parent
reviewer reran the scratch parser probes and the raw host-VPCD AID collision
sequences described below. No firmware, tools, tests, requirements, progress or
TODO files were changed. No physical hardware, USB, PC/SC or `pcsc_scan` was
used. Raw VPCD over TCP was host-only and did not use PC/SC.

Verdicts: **CONFIRMED** means reproduced on the host during this review;
**PLAUSIBLE** means code reading only; **REFUTED** means the proposed path was
checked and is closed. Severity reflects demonstrated impact, not merely the
possibility of a malformed input.

## 1. Static-field layout validation at LOAD

**Verdict: not closed — C12-02 and C12-06 are CONFIRMED admission defects.**

The original structural checks stand up:

- `choupi/src/jc_handlers/jc_cap.cpp:616-648` requires the StaticField image
  equation, bounds initializer count by reference count, rejects unsupported
  tags and partial elements, and consumes exactly the declared primitive bytes.
- `choupi/src/vm_cap_initialization.cpp:39-125` independently checks initializer
  framing, element width, reference slots and final non-default byte count.
- `choupi/src/jc_handlers/jc_cap.cpp:724-760` compares the Directory summary
  against StaticField after component collection, independent of order.
- `src/cap_constant_pool_validation.hpp:490-535` checks each exported offset
  against a visible, static, internal Descriptor field of the same class and
  token; `:577-600` separately checks bounds and duplicate offsets.

Those checks do not compare the array initializer's component type with the
Descriptor array type (C12-02), and they do not require every exportable static
Descriptor field to appear in Export (C12-06). The existing swapped-offset case
is therefore effective for its own shape but does not cover either reverse
relation.

The three removed wrong accessors remain absent from
`choupi/src/jc_cap/jc_cap_static_field.hpp:35-48`.

## 2. Descriptor ↔ Class consistency and packed reads

**Verdict: not closed — C12-05 is CONFIRMED for CAP 2.1, 2.2 and 2.3 parser
admission.**

`descriptor_class_refs_match_class_records()` at
`choupi/src/jc_handlers/jc_cap.cpp:113-147` checks equal counts and that every
`this_class_ref` names a valid Class record start. It does not ensure that the
mapping is one-to-one. Two Descriptor records can therefore claim the first
Class record while the second has no Descriptor.

The following candidates were REFUTED:

- Component order/version handling: Header is found before payload validation
  at `choupi/src/jc_handlers/jc_cap.cpp:784-823`, and Class parsing is repeated
  after collection at `:967-993`. Valid reversed `Descriptor, Class, Header`
  images parsed for all three versions; interior-byte references were refused.
- Alignment: the same valid reversed images parsed at displacement one under
  ASan/UBSan. Scoped scalar access is byte-wise through
  `choupi/src/jc_utils.hpp:71-78`; no remaining packed `uint16_t *` scalar cast
  was found in the reviewed CAP sources.
- StaticField variable-length walking: no unsupported fixed-stride initializer
  read was found in the paths cited in section 1.
- Validated-view construction: `choupi/src/jc_handlers/flashmemory.cpp:3477-3497`
  constructs a validating `JC_Cap` before caching it.

C12-05 was reproduced at `JC_Cap` admission. Full `CapLoadSession::finishLoad`
was not run for this malformed image, so this is not claimed as an end-to-end
LOAD or runtime exploit.

## 3. Frame, throw and entry validation

**Verdict: the historical memory-safety cases are guarded; C12-07 and C12-08
remain PLAUSIBLE low-severity gaps at trusted/generic entry boundaries. No
untrusted-CAP route to either was established.**

REFUTED historical cases:

- Empty current-frame access throws before `frames.front()` at
  `choupi/src/stack.cpp:1090-1095`.
- `Frame::pop_Value()` checks underflow before decrementing TOS at
  `choupi/src/frame.cpp:59-77`.
- The 64/65-frame boundary is enforced before mutation at
  `choupi/src/stack.cpp:82-89`; host tests also preserved caller state on failed
  method entry.
- Normal and extended method headers, Descriptor/Descriptor-free bodies,
  branches, switches and handlers are bounded by
  `src/cap_method_bounds.hpp:9-19`,
  `src/cap_method_body_bounds.hpp:27-255` and
  `choupi/src/jc_handlers/jc_method.cpp:53-570`, with LOAD/INSTALL admission at
  `src/cap_load.cpp:1363-1371,1480-1489`.
- Ordinary `athrow` of a non-Throwable is converted to `SecurityException` by
  `choupi/src/jc_bytecodes/bc_exceptions.cpp:175-240`, with a bounded superclass
  walk at `:86-110`.

The token-entry path remains outside `Interpretor::run()`'s recovery regions at
`choupi/src/interpretor.cpp:228,337-340` (C12-07). The generic non-caller-stack
entry API checks only that supplied words fit, not that their count equals the
method's `nargs`; frame initialization clears only locals after the declared
argument area at `choupi/src/stack.cpp:174-180` (C12-08). Current ordinary
invoke, SIO and RMI callers have their own exact-count checks, so neither item
is a demonstrated uploaded-CAP exploit.

## 4. AID namespaces and invalid LOAD/INSTALL recovery

**Verdict: not closed — C12-01 is CONFIRMED on host VPCD; C12-03 and C12-04 are
PLAUSIBLE persistent-state defects.**

LOAD checks only dynamic-package duplication at `src/cap_load.cpp:1385-1396`.
INSTALL preflight checks only dynamic instances at
`src/cap_store.cpp:723-771`. Package, instance, executable-module, ROM and ISD
AIDs therefore do not form one admission namespace. The reproduced operational
effects are ambiguous DELETE and an installed applet hidden by ISD SELECT
routing.

The stray-LOAD concern was REFUTED as an observable stale-session defect:
`reset()` at `src/cap_load.cpp:1312-1320` aborts the transfer, but INSTALL,
DELETE, SELECT and power-on resolve or restore their own state. No stale view
was found in the `getCap` key: revision, data pointer and length must all match
at `choupi/src/jc_handlers/flashmemory.cpp:3477-3497`, and revision zero forces
revalidation.

Pre-commit INSTALL failures roll back before registry publication at
`src/cap_load.cpp:1565-1637`. Post-commit registry/journal failure is instead a
recoverable published state and must not be tested as clean absence.

## 5. Existing evidence

**Verdict: the recorded host suites substantially support their claims, but the
fuzz count is robustness evidence rather than semantic-verifier coverage. The
frozen evidence set lacked the exact physical swapped-Export LOAD case; a
post-cutoff record now supplies it.**

Host-only checks run for this review included:

- CAP parser: `TEST:PASS cap_parser_framing checks=4231 fuzz_inputs=100000
  corpus_files=48` under the configured ASan/UBSan run.
- Constant-pool/Export validation: 82/82.
- Classref bounds: four real CAP 2.1/2.2/2.3 images and 20 truncated cases,
  fail=0; RMI CAP metadata passed.
- Stack frame guards: 32/32; RMI registry, including 64/65 frames and failed
  entry caller preservation, passed.
- Method body bounds 12/12, method bounds 7/7, method flags 3/3, bytecode PC
  bounds 27/27, and instruction boundaries 26/26 including 100,000 malformed
  bytecode inputs.
- The scratch Descriptor and StaticField/Export probes and the raw host-VPCD
  AID scenarios were rerun by the parent reviewer with the results in C12-01,
  C12-02, C12-05 and C12-06.

`tests/unit/cap_parser/cap_parser_test.cpp:727-739` discards arbitrary-fuzz parse
results; those 100,000 cases prove bounded/no-crash behavior, not 100,000
semantic rejections. The deterministic cases supply the semantic evidence.
`tests/integration/static_offset_vpcd_test.py:83-123` accepts any LOAD refusal
for the swapped offsets, so it is not a stand-alone reason oracle, but
`20261214-2800-capin01-export-e2e` records a disabled-check red control that
makes the emulator case non-vacuous.

At the frozen cutoff, `TODO.md:194-195` and
`progress.md:49690-49700` still identified the physical Descriptor-present
swapped-Export case as missing. Post-cutoff `20261214-5100-capin01-export-physical`
(`progress.md:50155-50162`) records that exact case on the clean `6efec0c0`
candidate: refused LOAD with `6A80`, no package left, then a valid LOAD. The
entry itself notes that the precise refusal reason is inferred rather than
traced. This fills the previous smallest evidence-only gap; it does not resolve
the new code findings.

C12-12 records a separate evidence-index issue concerning the cache cost.

## Ranked findings

### C12-01 — CONFIRMED, Medium — LOAD/INSTALL admit cross-namespace AID collisions

- **Files:** `src/cap_load.cpp:1385-1396,1674-1687`;
  `src/cap_store.cpp:723-771`; `src/ccid_apdu_route.hpp:108-113`.
- **Input/sequence:** `python3 -I /tmp/capin12_aid_audit.py`, using the existing
  host emulator and raw VPCD TCP. (1) Install instance `A00000015100DEAD`, then
  LOAD a different package with that AID. (2) LOAD and INSTALL using ISD AID
  `A000000151000000`. (3) LOAD and INSTALL using ROM package AID
  `A000000062010101`.
- **Expected:** refuse every collision before persistence.
- **Actual:** all returned `9000`. In case 1, GET STATUS showed the same AID as
  package and instance; DELETE removed the instance and left the package. In
  case 2, SELECT returned the ISD FCI, leaving the installed applet unreachable
  by its AID. Case 3 admitted dynamic package and instance records with the ROM
  AID. Duplicate executable-module AIDs across packages were also admitted in
  case 1. No ROM import hijack or cross-applet data access was demonstrated.
- **First failing regression:** `aid_namespace_collisions_vpcd_test.py`, with
  those three sequences and Applet-component AIDs colliding with ISD/ROM;
  require refusal before registry/flash changes and unambiguous follow-up
  DELETE/SELECT.
- **Invariants:** SPEC INV-11/13; SEC_INV_019.

### C12-02 — CONFIRMED, Medium — Static array initializer type is unchecked against Descriptor

- **Files:** `choupi/src/jc_handlers/jc_cap.cpp:623-640`;
  `choupi/src/vm_cap_initialization.cpp:47-70`;
  `choupi/src/jc_handlers/jc_static.cpp:76-156,344-350`;
  `src/cap_load.cpp:814-876`.
- **Input:** in the valid load-only-static CAP, change the Descriptor field type
  from `byte[]` (`01 B0`) to `short[]` (`01 C0`) at raw CAP offset 180 while
  retaining the `byte[3]` initializer `03 0003 112233`. An initializer-only
  byte-to-boolean mutation was also tried.
- **Expected:** refuse the mismatched initializer/field declaration.
- **Actual:** sanitized host parsing and the exact scoped Export/LOAD helper
  returned `PARSE:PASS EXPORT_VALID=1 INITIALIZER_TYPE=3`; the boolean mutation
  also passed. Initialization allocates from the initializer tag, while the
  static Descriptor check requires only reference kind. Runtime typed array
  checks should reject a width mismatch; no memory corruption or isolation
  bypass was demonstrated.
- **First failing regression:**
  `capin12_static_array_initializer_matches_descriptor_type`, using the one-byte
  mutation; require LOAD refusal, package absence and a following valid LOAD.
- **Invariants:** SPEC INV-18; SEC_INV_018.

### C12-03 — PLAUSIBLE, Medium — Registered applet package is not checked at INSTALL

- **Files:** `choupi/src/main.cpp:3155-3166`;
  `src/cap_load.cpp:1588-1598,1642-1645`; `choupi/src/jni.cpp:865-883`;
  `choupi/src/context.cpp:713-739`.
- **Sequence:** package P's install method constructs an Applet subclass from
  imported package Q and invokes a public Q helper that calls `register()`.
- **Expected:** reject a registered object whose defining package differs from
  the installing package and roll back all state.
- **Actual by code:** the root is persisted using `applet->getPackageID()` while
  the registry is committed under resolved package P; no comparison is made.
  Later restore explicitly rejects the package/class mismatch, so the expected
  observable result is INSTALL success followed by failed SELECT/restore. This
  two-CAP fixture was not built or run.
- **First failing regression:** `install_foreign_applet_package_vpcd_test.py`;
  require INSTALL refusal and absence of both P registry and Q root records.
- **Invariants:** SPEC INV-11/13; SEC_INV_005/019.

### C12-04 — PLAUSIBLE, Medium — Post-store LOAD refusal can leave a visible package and block retry

- **Files:** `src/cap_load.cpp:1385-1438,1146-1155`;
  `src/ccid_device.cpp:261-341`; `src/cap_load.cpp:1885-1909`.
- **Sequence:** allow `choupi_store_cap_package` to succeed, then fail at
  transaction begin, static initialization, sync, commit or the following
  exception path before `loaded_ = true`.
- **Expected:** refused LOAD leaves no visible package and an identical retry
  can succeed.
- **Actual by code:** these returns do not delete the CAP registry record.
  `package_exists` then rejects retry; GET STATUS enumerates CAP-store records
  without consulting the enabled bitmap. DELETE may provide manual cleanup.
  The required publish-fault injection was not run.
- **First failing regression:**
  `load_publish_failure_rolls_back_cap_registry_vpcd_test.py`; inject failure
  immediately after the CAP-store write, require GET STATUS absence, immediate
  identical retry success and absence after restart.
- **Invariants:** SPEC INV-11/13/14; SEC_INV_010/019.

### C12-05 — CONFIRMED, Low — Descriptor-to-Class mapping need not be bijective

- **File:** `choupi/src/jc_handlers/jc_cap.cpp:113-147`, especially `:126-145`.
- **Input:** for each CAP 2.1/2.2/2.3, reverse components to
  `Descriptor, Class, Header`, provide two valid Class records, and point both
  Descriptor `this_class_ref` values at the first record.
- **Expected:** reject the duplicate mapping and undescribed second Class.
- **Actual:** `/tmp/capin12-audit-6efec0c0/descriptor_probe` printed three
  `TEST:FAIL ...duplicate_class_descriptor_rejected actual=1 expected=0` lines.
  Valid reversed, interior-reference and unaligned controls behaved correctly.
  Duplicate method offsets are separately rejected by
  `src/cap_method_body_bounds.hpp:168-200`; no memory-safety impact was shown.
- **First failing regression:**
  `descriptor_class_refs_must_be_bijective_{21,22,23}` in
  `tests/unit/cap_parser/cap_parser_test.cpp`, with Descriptor before Class and
  a seen-Class-record bitmap as the intended fix shape.
- **Invariants:** SPEC INV-18; SEC_INV_018. SEC_INV_009 was not demonstrated.

### C12-06 — CONFIRMED, Low — Export may omit a visible static Descriptor field

- **File:** `src/cap_constant_pool_validation.hpp:461-538`; compare the complete
  method-side relation at `:436-451`.
- **Input:** in the static-offset library,
  `tests/fixtures/local/static_offset_fixture/lib/Statics.java:10-12` declares
  three public non-final static fields. Reduce Export `static_field_count` from
  three to two, remove token 2's offset, and update Export and Directory sizes.
- **Expected:** reject because the visible exportable static field token is not
  represented.
- **Actual:** `/tmp/capin12-audit/audit` returned
  `omitted-export-field.cap PARSE:PASS EXPORT_VALID=1`, matching the valid
  control. Clients using token 2 subsequently fail the member-token bound; no
  wrong-slot access was shown.
- **First failing regression:** `capin12_export_static_fields_cover_descriptor`;
  require `valid_export_offsets(...)` to reject this mutation, with an
  end-to-end refused-then-valid LOAD companion.
- **Invariants:** SPEC INV-18; SEC_INV_018.

### C12-07 — PLAUSIBLE, Low — Token-entry exceptions escape `noexcept` recovery

- **Files:** `choupi/src/interpretor.cpp:228,337-340`; current trusted caller
  `src/choupi_pico2.cpp:404-417`.
- **Sequence:** token-based `runtime(package,class,method)` with an exported
  static lookup or `callStaticMethod` that throws.
- **Expected:** controlled entry failure.
- **Actual by C++ semantics:** an exception escaping `Interpretor::run()`
  invokes `std::terminate`; the caller's outer `try` cannot intercept it. The
  current ARM caller supplies generated trusted ROM constants, and no uploaded
  CAP route to this token-entry branch was found.
- **First failing regression:** `interpretor_token_entry_exception_is_contained`;
  use a missing export or invalid target and require a controlled error rather
  than termination.
- **Invariants:** SPEC INV-22; SEC_INV_015. SPEC INV-18/SEC_INV_018 apply only
  if an untrusted target is later shown to reach it.

### C12-08 — PLAUSIBLE, Low — Generic non-caller entry does not enforce exact argument count

- **Files:** `choupi/src/stack.cpp:149-181`;
  `choupi/src/interpretor.cpp:342-456`, especially `:370-393`;
  `choupi/src/main.cpp:2912-2940`.
- **Sequence:** enter a method declaring `nargs=2` with one supplied initial
  reference and enough total local slots.
- **Expected:** reject the count mismatch or deterministically initialize every
  argument slot.
- **Actual by code:** only total capacity is checked, and
  `push_Frame(..., arguments_on_caller_stack=false)` clears words starting at
  `new_fp + nargs`, leaving unassigned argument slots with prior contents.
  Ordinary invoke, SIO and RMI enforce exact counts elsewhere; no current unsafe
  caller or uploaded-CAP disclosure was established.
- **First failing regression:** `noncaller_entry_rejects_argument_count_mismatch`;
  require rejection before entry and separately seed stack words to check that
  no unassigned argument is observable.
- **Invariants:** SPEC INV-18/22; SEC_INV_015/018.

### C12-09 — PLAUSIBLE, Low — Library-frame reference equality normalizes `0xFF` to the wrong package

See the optional-candidate section below for the full C12-09 sequence and
qualifications. It is ranked here as a low compatibility defect, not a shown
firewall breach.

### C12-12 — CONFIRMED, Low (evidence only) — Cache-status note overlooks older physical A/B evidence

- **Files:** `TODO.md:200-201`; `progress.md:49721-49723`; compare
  `progress.md:33648-33656,33672-33680`.
- **Input:** documentary audit of the claim that only host validation cost is
  measured and on-token before/after cost remains absent.
- **Expected:** status should reference the existing cache invalidation tests
  and physical A/B.
- **Actual:** the older entry records stable-revision, same-address/same-length
  replacement and CRC-failure tests plus physical before/after measurements on
  EE116F37C7E4A04E. That A/B combines CAP-view and reference-field offset cache
  changes, so it does not isolate one full on-token `JC_Cap` validation; it does
  refute the broader implication that no physical cache A/B exists.
- **First failing regression:** none; add an evidence cross-reference and state
  the combined-measurement limitation. No firmware change is justified by this
  item.
- **Invariants:** evidence hygiene under SPEC INV-27; no product invariant
  violation shown.

## Optional source-review candidates

### C12-09 — PLAUSIBLE, Low — `if_acmpeq/ne` in a reentrant library frame

- **Files:** `choupi/src/jc_bytecodes/bc_branching.cpp:474-490,524-540,1852-1868,1905-1921`;
  `choupi/src/stack.cpp:518-545`;
  `choupi/src/jc_bytecodes/shareable_arguments.hpp:77-96,238-269`;
  `choupi/src/jc_types/jc_instance.cpp:625-640,840-844`;
  `choupi/src/jc_bytecodes/bc_invoke.cpp:1365-1379,1440-1443`.
- **Sequence:** client C passes its array A to service S through SIO; S retains
  the opaque C-labelled reference and calls a Shareable method on C, passing A
  back. Let the target implementation be in library L. The argument has owner C,
  while loading A from one of C's instance fields yields owner `0xFF`. In the
  library frame, executing package L differs from active applet package C.
- **Expected:** both operands identify A, so `if_acmpeq` is taken and
  `if_acmpne` is not.
- **Actual by code:** all four branch handlers normalize `0xFF` with
  `getCurrentPackageID()` (L), while the other operand remains C-labelled;
  equal handles therefore compare unequal. The source-derived sequence was not
  dynamically reproduced, hence PLAUSIBLE rather than CONFIRMED. A false
  inequality normally fails closed; no unauthorized access or forged reference
  follows by itself.
- **First failing regression:**
  `sio_reentrant_library_frame_if_acmpeq_own_array_aliases`, covering C → S → C,
  all four branch opcodes and both Descriptor modes, with an array-read
  non-vacuity control and a distinct-array negative control.
- **Invariant:** SPEC INV-07. SEC_INV_004 is adjacent but not shown breached;
  no SEC_INV_001/002/005 violation is claimed.

### C12-10 — REFUTED — Library-frame instance-field store exposes the array to another applet

- **Files:** `choupi/src/jc_bytecodes/bc_object_field.cpp:635-655,1628-1650,1958-1982`;
  `choupi/src/jc_types/jc_instance.cpp:821-844,887-899,959-998`;
  `choupi/src/jc_handlers/jc_static.cpp:296-334,344-388`;
  `choupi/src/stack.cpp:469-501`.
- **Sequence:** library code stores a client-owned array into a client holder,
  publishes the holder through a library static, and another package attempts
  to read the holder field or array.
- **Expected in the alleged exploit:** the library store relabels the object or
  makes it readable cross-context.
- **Actual:** the store preserves explicit provenance and resolves genuine
  foreign arrays in their owner's retained heap. Static publication preserves
  the client owner for a foreign reader; `Stack::pop_Reference` and
  `pop_ReferenceFromPackage` then reject that reader before field/array access.
  Same-package sibling access is same-context behavior, not this leak.
- **Regression:** no failing regression is justified. A green control is
  `library_frame_client_field_store_remains_foreign_to_other_package`, asserting
  client readability and foreign `SecurityException`, including cold restore.
  A post-cutoff existing control also records `807F070000` returning `8C019000`
  on VPCD and hardware (`progress.md:50145-50151`); it was not rerun here.
- **Invariants reviewed:** SPEC INV-19; SEC_INV_001/002/004/005, with no
  violation found.

### C12-11 — REFUTED — Install-time or `<clinit>` static write bypasses `bc_putstatic_a`

- **Files:** `choupi/src/jc_bytecodes/bytecodes.cpp:599-600`;
  `choupi/src/jc_bytecodes/bc_static.cpp:328-363`;
  `choupi/src/vm_cap_initialization.cpp:39-70,92-115`;
  `choupi/src/jc_handlers/jc_static.cpp:407-413`.
- **Sequence:** interpreted `<clinit>` reference writes, and direct static-image
  initialization during LOAD/INSTALL.
- **Expected:** every attacker-controlled static reference write is subject to
  the active-applet/static-package owner check.
- **Actual:** every interpreted `<clinit>` reference write dispatches through
  `bc_putstatic_a`. The only separate production caller initializes a fresh,
  VM-created primitive array from CAP bytes in a local heap and labels it with
  the static's own package; it cannot inject an attacker-labelled existing
  reference. No security bypass was found in the reviewed callers.
- **Regression:** none failing. A green control,
  `install_static_image_and_clinit_reference_owner_gate`, should cover valid
  static-image initialization and foreign-mislabelled `<clinit>` refusal.
- **Invariants reviewed:** SPEC INV-18/19; SEC_INV_002/004/005, with no
  violation found.

## Judgment

**CAPIN-12 is not closeable on the reviewed evidence.** The smallest useful next
step is a focused red-regression/fix batch for the four host-confirmed admission
and namespace defects (C12-01, C12-02, C12-05 and C12-06), followed by targeted
resolution of C12-03/C12-04; another broad parser campaign or the already
recorded physical swapped-Export run cannot close those defects. C12-07/C12-08
remain low-priority hardening because no untrusted-CAP caller was found. The
post-cutoff physical Export record fills the former evidence-only hole, and the
older physical cache A/B should be cross-referenced with its combined-cache
limitation rather than repeated blindly.

## Not checked

No physical ARM or PC/SC run was performed. The new malformed Descriptor and
StaticField CAPs were not run through full `CapLoadSession::finishLoad`; the AID
cases were host VPCD, not RP2350-overlay or physical evidence. The foreign-Q/P
registration fixture, LOAD publish-fault injection, token-entry termination and
non-caller argument mismatch were not dynamically reproduced. Actual tear timing
inside `finishLoad`, legacy revision-zero stores, Descriptor-free Export
semantics, module-AID-versus-ROM/ISD end-to-end variants, general duplicate
Descriptor field tokens, exhaustive RMI/native field writers, and full bytecode
type verification were not audited. Post-cutoff physical records were read as
evidence claims, not rerun. No long fuzzing was started; existing bounded suites
were rerun only.
