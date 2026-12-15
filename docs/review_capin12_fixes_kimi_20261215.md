# Independent adversarial review of the CAPIN-12 fixes — 2026-12-15

Reviewer: Kimi. Baseline: `6efec0c0`. Requested target: `937e2c4e`.
Final reviewed descendant: `65a036d283a5c58040317326cceeaace6ad1f465`.
The latter adds only tests, tools and records relative to `937e2c4e`; `git diff
937e2c4e..65a036d2 -- src choupi/src` is empty. In particular, it includes the
new discriminating C12-05 regression and the strengthened failed-publish and
entry-count tests added while this review was running.

I read `SPEC.md` and `SEC_SPEC.md` first. Repository comments, progress entries
and test names were treated as claims. **Confirmed** below means independently
executed during this review; **source-only** means no dynamic reproduction.
No hardware, USB, PC/SC, sudo, power removal, firmware flashing, or tracker
updates were used. Builds and mutated CAPs stayed under
`/dev/shm/capin12-fixes-review`; the only repository file written is this report.

## Overall judgment

The exact regression vectors are mostly effective, and C12-05, C12-03 and the
original C12-07 token-entry path are closed at the reviewed level. The batch as
a whole is **not closed**: hostile CAPs still admit duplicate executable-module
AIDs and omitted ROM AIDs, a conflicting Descriptor type-base interpretation,
an omitted Export field through two neighboring routes, and an install method
whose declared argument count exceeds the VM's three supplied words. Failed
LOAD cleanup also has two source-derived failure-atomicity holes.

No valid CAP refusal was demonstrated. The unchanged JCAlgTest applet suite
passed 30/30, multi-package passed 48/48, SIO review cases passed 21/21, and a
valid Descriptor-free library/client loaded, installed and returned the expected
static-field result.

## Independent execution

The final normal PC build was made from `65a036d2` with `max_crypto` and with
telemetry, profiling and test hooks all `OFF`:

- emulator SHA-256 `e51462a0b314f8e79a4350e9196611cc888580527ba23d6287117a992a024362`;
- ROM-mask SHA-256 `4176ce360d4336cf4da3e62065aa6dc7e8ea541ff747b3929d13da8863f43f9d`;
- support-selection SHA-256 `08a56c9554ac6bd78caec833de5ad03d9a4681235880d19d0f87f1d469c4ba9a`.

Hook tests used a separate `CHOUPI_ENABLE_TEST_HOOKS=ON` build. Results:

- constant-pool validation: 92/92 under ASan/UBSan;
- stack-frame guards: 38/38;
- CAP parser: 4,237 checks, 100,000 fuzz inputs and 48 corpus files;
- fixture verification: 104 files, including the pinned JCAlgTest inputs;
- AID collisions: fail=0; static initializer: 4/0; static offsets: 6/0;
- foreign-applet INSTALL: fail=0; new C12-05 VPCD case: fail=0;
- fixed hook tests for failed LOAD, token entry and argument count: fail=0,
  including the new restart and exact-`6F00`/following-ISD assertions;
- final unchanged-input runs: applet 30/0, multipackage 48/0, SIO review 21/0.

Each focused reversion below changed only the relevant scratch predicate or
cleanup action, rebuilt, and restored the source afterward. Whole-commit
reverse application was abandoned where later fixes overlapped its context.

## 1. C12-01 — AID namespaces

**Verdict: not closed.** INV-11/13; SEC_INV_019.

The new package/instance/ISD checks work for the tested exact-length AIDs, and
`aid_matches` does not over-reserve a shared prefix. Package AIDs are checked
against instances, instance AIDs against packages, and an ordinary duplicate
package cannot reach `refuse_after_store` and delete the old package. Orphan
recovery runs before refusal, but in a consistent store it does not select the
victim package merely because the incoming AID names it.

Two neighboring namespaces remain open:

1. **Executable modules are not checked.** `src/cap_load.cpp:1238-1256` parses
   Applet-component AIDs without comparing them to package, instance, ISD or ROM
   namespaces. The LOAD check at `src/cap_load.cpp:1406-1426` examines only the
   Header package AID; INSTALL at `:1607-1615` examines only the new instance
   AID. **Confirmed:** two packages `A00000015100000B` and `...0C` containing the
   same module `A00000015100000B01` both loaded with `9000`; GET STATUS `10`
   listed that module twice. Subsequent INSTALLs of either package/module
   returned `6A88`, so the admitted duplicate is not harmless metadata.
2. **The ROM reservation table is incomplete.** `aid_is_reserved` at
   `src/cap_load.cpp:189-192` delegates to the selected public-API aliases in
   `choupi/src/jc_handlers/jc_import.cpp:96-123`, not the complete ROM Header
   inventory. For example, `javacardx.biometry` is resident as eight-byte AID
   `A000000062020202` (`choupi/javacard-sdk/javacard-api/build.xml:167-176`),
   while the table reserves only six-byte `A00000006202`. **Confirmed:** a valid
   tables CAP renamed to that resident AID loaded with `9000` and appeared in
   GET STATUS `20`. No import hijack was needed or claimed.

Legacy collisions created before the fix are not scanned at boot; DELETE still
resolves an instance before a same-named package. Restore and DELETE of such an
ambiguous seeded registry were not dynamically tested.

The focused C12-01 reversion made all seven collision assertions fail; valid
LOAD/INSTALL controls stayed green. The physical wrapper's newer ISD/ROM/package
instance cases are archived evidence only here.

## 2. C12-02 — static array initializer types

**Verdict: partially closed.** INV-18; SEC_INV_015/018.

The `2*i` slot mapping and tag-to-nibble mapping agree with
`vm_cap_initialization.cpp`. Pointer walks are bounded by prior component
validation. The exact byte-array/short-array Descriptor mismatch is now refused,
and disabling only the new call makes that regression fail.

However, `valid_static_array_initializer_types` at
`src/cap_constant_pool_validation.hpp:508-540` accepts a match under **either**
type-offset base instead of using the base selected for the whole Descriptor by
`JC_Cap`. This is an over-acceptance, not a requirement to reject valid CAPs that
use the other convention.

**Confirmed full-CAP input:** starting from the tables library, add a second
private reference slot, update StaticField and Directory image sizes to four,
and use two Descriptor fields plus method/CP types valid under base 0. The type
bytes are `0001 000A 01C0 01B0 01B0 0110`. Under the parser-selected base 0,
field 0 at offset 4 is `short[]`, contradicting its `byte[]` initializer; the
alternative base 2 happens to resolve field 0 to `byte[]`, but is invalid for the
other records. LOAD returned `9000` and listed the package. A helper-only probe
also returned accepted; the full LOAD result is the decisive evidence.

Two other candidates did **not** survive end-to-end testing and are not findings:

- changing the field to primitive `short` returned `6A80`;
- removing its field record and corresponding Export entry returned `6A80`.

Thus the unit assertion that a primitive field is skipped is not, by itself, a
demonstrated full-loader bypass; the static-layout checks catch those concrete
images.

Finally, the check runs only when Descriptor is present
(`src/cap_load.cpp:858-875`). Plain GlobalPlatformPro omits Descriptor, so a
Descriptor-free CAP receives no initializer-to-declared-type comparison at all;
StaticField's initializer tag remains the allocation authority.

## 3. C12-05 — one-to-one Descriptor/Class mapping

**Verdict: closed at parser and full-LOAD level.** INV-18; SEC_INV_018.
No SEC_INV_009 impact was established.

`descriptor_class_refs_match_class_records` is at
`choupi/src/jc_handlers/jc_cap.cpp:113-154`. `descriptor_class_count` is a `u1`,
so 255 records use indices 0–254 and fit exactly in
`uint16_t class_refs[UINT8_MAX]`; only initialized earlier entries are compared.
Equal counts, valid record-start membership and uniqueness prove one-to-one
coverage. The record-start bitmap accesses remain within its 8,192 bytes.

The old Export-bearing `contract` mutations were non-discriminating because
`valid_export_class_offsets` (`src/cap_constant_pool_validation.hpp:126-189`)
refused them first. The newer JCAlgTest case has no Export and duplicates the
reference for same-shaped classes 4 and 7. **Confirmed:** fixed firmware refused
it with `6A80` and loaded the control; disabling only the duplicate comparison
made the VPCD test accept it with `9000` and fail. The parser test also went red
at its CAP 2.1 case; the test stops there, so 2.2/2.3 were not independently
observed red, although they share the same loop.

The archived physical logs were read, not rerun: fixed
`descriptor-class-refs-physical-20261215T073648Z.log` has duplicate `6A80`,
control `9000` and PASS; reverted `...073742Z.log` has duplicate `9000`, FAIL and
a valid control. This supersedes the earlier “parser-only” gap, but remains
one-token development evidence.

## 4. C12-06 — Export coverage

**Verdict: partially closed.** INV-18; SEC_INV_018.

For ordinary internal fields, the reverse relation at
`src/cap_constant_pool_validation.hpp:613-628` correctly requires every visible
(public/protected), static, nonconstant Descriptor field under its own token and
offset. Primitive static-final constants are correctly exempt; private and
package-private fields do not acquire a spurious requirement. Source review
found no over-rejection for inherited statics, interface constants,
constants-only classes or multi-class exports. Those Java shapes were not all
built dynamically.

Two bypasses remain:

- **External-kind mutation, confirmed.** Omit token 2 as in the existing test,
  then set that Descriptor field's reference tag from `00` to `80`. The reverse
  loop skips it as external instead of rejecting the inconsistent declaration.
  LOAD returned `9000` and listed the library.
- **Descriptor-free route, confirmed.** Apply the same omission, remove
  Descriptor and zero its Directory size. LOAD again returned `9000` and listed
  the library. A valid Descriptor-free control library/client loaded and
  installed with `9000` and returned `1234000001009000`, so this is an assurance
  gap, not a claim that Descriptor-free CAPs are generally rejected.

Disabling the Descriptor static-field relation made both the swapped-offset and
omitted-field VPCD cases fail. The latest physical wrapper now requires the
card's literal `LOAD: 0x6A80`, closing the earlier host-exit-status false-PASS
concern; its newest archived log reports `STATIC_OFFSET_PHYSICAL:PASS cases=4`.

## 5. C12-04 — failed LOAD cleanup

**Verdict: partially closed.** INV-11/13/14; SEC_INV_010/015/019.

For the implemented post-store hook, cleanup removes the newly allocated CAP
record. It cannot delete an ordinary pre-existing duplicate: those paths return
before allocation and before the lambda. The strengthened fixed test passes
immediate absence, retry, restart, deletion and slot reuse.

Two routes still violate “refused LOAD leaves clean state”:

1. `cap_store_write_package` explicitly says a failed write can leave the slot
   changed (`src/cap_store.cpp:521-529`). If valid headers/code survive but
   `flash_safe_execute`, verification or rescan reports failure,
   `package_stored` is false and `finishLoad` returns at
   `src/cap_load.cpp:1420-1434`, **before** `refuse_after_store` exists. GET
   STATUS enumerates CAP records without consulting the enabled bitmap
   (`src/ccid_device.cpp:261-269`). Source-only fault sequence: complete a valid
   slot write, then report store failure; immediate GET STATUS still exposes the
   refused package.
2. The lambda discards `cap_store_delete_package` failure
   (`src/cap_load.cpp:1440-1442`), although deletion can fail at
   `src/cap_store.cpp:534-543`. A publish failure plus deletion failure leaves
   the same visible record and can obstruct retry. Source only; the PC backend
   always deletes an existing in-memory record and cannot model this ARM fault.

Ordinary power-cut recovery is better covered by source: disabled-with-CAP is
deleted by `gp_lifecycle_recovery.hpp:21-25` on recovery, while enabled-with-CAP
is the committed new state. That does not repair immediate post-refusal
visibility or a durable deletion failure. No actual tear or store/delete fault
was injected in this review.

With cleanup disabled, the strengthened test failed only its immediate GET
STATUS absence assertion. Retry and all restart assertions still passed because
subsequent recovery hides the residue; those are useful controls but are not
standalone discriminators for C12-04.

## 6. C12-03 — foreign applet at INSTALL

**Verdict: closed for the reported defect.** INV-11/13/14;
SEC_INV_005/010/019.

The comparison at `choupi/src/main.cpp:3166-3177` uses the instantiated class's
package. It throws before `registered_class_index` is accepted and before the
applet root write at `:3178-3184`; the INSTALL transaction and registry/journal
publication roll back in `src/cap_load.cpp:1657-1703`.

Source audit found the other registration routes converging appropriately:
second registration is rejected, the alternate-AID overload requires equality
with the INSTALL AID, registration outside installation is blocked, and a
locally defined subclass of an imported superclass retains the local defining
package and remains valid. Restore/SELECT also reject an old package/class
mismatch rather than making it selectable.

**Confirmed:** fixed INSTALL of P registering Q's applet returned `6A80`, left
no P instance and allowed clean package deletion. Disabling only the comparison
made INSTALL return `9000` and the regression fail. The archived physical green
log contains Q's valid self-install control, P's `6A80`, and PASS.

Neither test directly white-box checks absence of Q's root record before package
deletion, nor tears immediately before the comparison. Source ordering says the
root write has not happened; this is an evidence limitation, not a discovered
code bypass.

## 7. C12-07/C12-08 — entry hardening

### C12-07 token-entry containment

**Verdict: closed for the original path.** INV-22; SEC_INV_015.

The token lookup and static call are both inside the catch at
`choupi/src/interpretor.cpp:337-347`. It records SecurityException, unwinds with
nonthrowing `unwindToDepth`, and returns `6F00`. The token entry owns a fresh
context; no persistent context reuse defect was found. The general entry,
process, select and install cleanup paths were not shown to lose required VM
fault handling to this catch.

**Confirmed:** the hook returns `6F00` and exits normally with the fix; changing
only this catch to rethrow produced return code `-6` with no status line and a
failing regression. The hook process exits immediately, so it does not itself
prove a following token-entry operation.

### C12-08 exact argument counts

**Verdict: partially closed.** INV-18/22; SEC_INV_015/018.

`interpretor_entry.hpp` correctly counts Reference/Byte/Short as one word and
Int as two; there is no separate Long entry-local kind. The generic virtual
entry checks the count before frame creation. Process, select/deselect, SIO and
RMI callers reviewed supply compatible counts, and the strengthened process
regression returns exact `6F00`, followed by successful ISD SELECT. Disabling
only the generic predicate makes SELECT return `9000` and the regression fail.

The static install entry is separate. At `interpretor.cpp:254-268` it calls the
method and writes reference/short/short into locals 0–2 without first requiring
`nargs == 3`. **Confirmed:** in the cap-upgrade CAP, change only the install
method header from three to four arguments. LOAD returned `9000` and INSTALL
returned `9000`; expected behavior under the new exact-count rule is controlled
refusal before entry. The `nargs=2` variant returned `6A80` later, not through
the missing check. The executed four-argument method did not read its stale
fourth slot, so no stale-secret disclosure is claimed. Exported-static token
entry likewise has no explicit zero-argument check, but only a trusted caller
was found for that route.

The pure stack-frame helper tests do not test interpreter wiring: they still
pass when the call to the helper is disabled.

## 8. Diagnostic and test-hook additions

**Verdict: closed for the scoped additions.** INV-24/27; SEC_INV_021.

The PC failure hooks require both `PC_VERSION` and
`CHOUPI_ENABLE_TEST_HOOKS`; `--test-token-entry` is hook-gated; ARM fail-next-LOAD
excludes PC and requires hooks; and `INS FD P1=03` is inside the authenticated
branch at `src/ccid_device.cpp:1006,1031-1046`. GP `CHOUPI:FS_APDU` output is
profiling-only. No unauthenticated ARM route was found.

The final normal PC cache has all three diagnostic options `OFF`. The existing
normal ARM image also passed `tools/test-no-debug-traces` with telemetry,
profiling and hooks off in provenance. Offline inspection of the exact target
package found UF2 SHA-256
`3e80a6165ed2cd15be83dd97a1a2575461ea2f6f43f207ebe571736ece87756d`, matching
the record, with neither `CHOUPI:FS_APDU` nor `cap_load_test_fail_next_publish`
text present. ZIP SHA-256 was
`f4506ffa12d75fb7a6a819405deef5625d0d33710d690e55a345a0b7026ce4b4`.
No ARM firmware was built or executed by this review.

## Related claims

- **C12-09: broad unreachability is not established.** The executed SIO review
  cases pass 21/21, but the raw retained-receiver route is refused by
  `external_native_receiver.hpp:25-33`; it does not execute the alleged
  comparison. A distinct proxy-mediated C→S→C route appears source-feasible:
  proxy dispatch at `bc_invoke.cpp:1298-1444` can enter an L-implemented
  Shareable while C is suspended. A field-held local reference can carry owner
  `0xFF`, and `referencesEqual` normalizes it with `getCurrentPackageID()` in
  the L frame (`stack.cpp:518-545`), while the argument remains C-labelled.
  This is a source-derived candidate, not a reproduced wrong comparison or a
  firewall breach (INV-07).
- **`setPersistentRef` caller-audit closure is accepted for the present call
  graph.** The explicit-owner caller is gated `bc_putstatic_a`; install-time
  initialization creates a fresh VM-owned primitive array in a local heap. No
  attacker-selected explicit owner reaches the three-argument overload.
- **A-1/A-2/A-4:** the records say A-1 alone stays green, A-1+A-2 produces one
  failure, and removing A-4 as well produces a second. That supports combined
  defense discrimination, not independently red tests for every layer. These
  reversions were not rerun here.
- **A-3:** the recorded acquisition case fails by itself without its fix; the
  added victim-state bit stays green and is a guard, not a discriminator. The
  fixed 21-case suite passed here, but the A-3 reverse run was not repeated.

## Ranked findings

### F12-01 — Medium — executable-module AIDs remain outside the namespace fix

- **INV:** INV-11/13; SEC_INV_019.
- **Location:** `src/cap_load.cpp:1238-1256,1406-1426,1607-1615`.
- **Input:** load two distinct package AIDs with the same Applet-component AID,
  then enumerate modules and attempt INSTALL.
- **Expected:** refuse the colliding module before persistence.
- **Actual, confirmed:** both LOADs `9000`, two identical module entries in GET
  STATUS `10`, and both attempted INSTALLs `6A88`.
- **First regression:** `aid_namespace_duplicate_executable_module_vpcd`, with
  P1/P2 sharing one module and separate module=ISD/ROM/existing-instance cases;
  require refusal, unchanged GET STATUS `10/20/40`, and valid follow-up
  SELECT/DELETE.

### F12-02 — Medium — resident ROM AIDs are missing from reservations

- **INV:** INV-11/13; SEC_INV_019.
- **Location:** `src/cap_load.cpp:189-192`;
  `choupi/src/jc_handlers/jc_import.cpp:96-123`;
  `choupi/javacard-sdk/javacard-api/build.xml:167-176`.
- **Input:** rename the valid eight-byte tables package to resident
  `javacardx.biometry` AID `A000000062020202`.
- **Expected:** refuse before allocation/storage regardless of CAP version.
- **Actual, confirmed:** LOAD `9000`, package visible in GET STATUS `20`.
- **First regression:** `aid_namespace_every_rom_header_aid_vpcd`, parameterized
  over every resident public/private ROM AID and alias, including this biometry
  AID and a version different from the resident version.

### F12-03 — Medium — either-base matching admits a type contradiction

- **INV:** INV-18; SEC_INV_015/018.
- **Location:** `src/cap_constant_pool_validation.hpp:508-540`.
- **Input:** the fully consistent two-static-slot tables mutation described in
  section 2; parser-selected base 0 says `short[]`, alternate base 2 says
  `byte[]`, initializer is `byte[]`.
- **Expected:** use the component-wide parser-selected base and refuse the
  mismatch.
- **Actual, confirmed:** LOAD `9000`, package listed.
- **First regression:** `static_initializer_uses_parser_selected_type_base`, a
  full LOAD with valid method/CP offsets only under base 0, package absence after
  refusal, then a valid control. Pass the parser-selected base into the helper.

### F12-04 — Medium — plain Descriptor-free GP LOAD bypasses both new relations

- **INV:** INV-18; SEC_INV_018.
- **Location:** `src/cap_load.cpp:858-895`;
  `src/cap_constant_pool_validation.hpp:668-682`.
- **Input:** omit a visible Export static field, remove Descriptor and zero its
  Directory size; separately, a Descriptor-free StaticField initializer has no
  declared Descriptor type against which to check it.
- **Expected:** admission enforcement on the ordinary GPPro route, or an
  explicitly accepted and documented verification-boundary decision rather than
  a claim that C12-02/C12-06 are generally closed.
- **Actual:** omitted-Export LOAD `9000` and package listed (**confirmed**);
  initializer type comparison is skipped by source (**source-only**). A valid
  Descriptor-free control works, so banning every such CAP would be a
  compatibility regression.
- **First regression:** `descriptor_free_static_metadata_admission_matrix`, with
  omitted Export and mismatched initializer cases through the exact plain-GPPro
  component set, plus unchanged valid library/applet controls.

### F12-05 — Medium — store-failure return bypasses cleanup

- **INV:** INV-11/14; SEC_INV_010/019.
- **Location:** `src/cap_load.cpp:1420-1443`; `src/cap_store.cpp:521-529`;
  `src/ccid_device.cpp:261-269`.
- **Input/fault:** allow valid CAP headers/code to survive, then make the store
  operation or its verification return failure.
- **Expected:** refused LOAD leaves no enumerable package.
- **Actual, source-only:** the false `package_stored` branch returns before the
  cleanup lambda; the valid disabled CAP remains enumerable until later
  recovery.
- **First regression:** `load_store_failure_after_valid_write_rolls_back`, using
  an RP2350-faithful overlay fault after the write; assert immediate GET STATUS
  absence before any other lifecycle command, then restart and retry.

### F12-06 — Medium — cleanup ignores deletion failure

- **INV:** INV-11/14/22; SEC_INV_015/019.
- **Location:** `src/cap_load.cpp:1440-1442`; `src/cap_store.cpp:534-543`.
- **Input/fault:** arm post-store publish failure and fail the ensuing CAP
  deletion once.
- **Expected:** no visible refused package, controlled recovery and successful
  identical retry.
- **Actual, source-only:** deletion's Boolean result is discarded, so the LOAD
  refusal can leave the record visible and the next LOAD can see it as existing.
- **First regression:** `load_publish_and_delete_failures_are_failure_atomic`,
  asserting immediate absence, restart absence and retry; require the test to go
  red when the deletion result is ignored.

### F12-07 — Low — install entry does not enforce three argument words

- **INV:** INV-18/22; SEC_INV_015/018.
- **Location:** `choupi/src/interpretor.cpp:254-268`.
- **Input:** cap-upgrade install method header changed from `nargs=3` to 4.
- **Expected:** controlled rejection before method execution.
- **Actual, confirmed:** LOAD `9000`, INSTALL `9000`. The `nargs=2` control was
  refused later with `6A80`; no stale-slot read was demonstrated.
- **First regression:** `install_entry_rejects_nargs_0_1_2_4`, requiring
  pre-entry refusal, clean registry/root state and a following valid INSTALL;
  add a method that reads slot 3 to determine whether stale data is observable.

### F12-08 — Low — external Descriptor kind permits Export omission

- **INV:** INV-18; SEC_INV_018.
- **Location:** `src/cap_constant_pool_validation.hpp:613-643`.
- **Input:** omit token 2 and change its field reference tag `00 → 80`.
- **Expected:** reject an exported class's external/kind-inconsistent declaration
  rather than treating it as permission to omit coverage.
- **Actual, confirmed:** LOAD `9000`, package listed.
- **First regression:** `export_omission_cannot_hide_behind_external_kind`, using
  the full static-offset CAP and requiring `6A80`, no package, then valid LOAD.

### F12-09 — Low — C12-09's universal unreachability claim outruns its test

- **INV:** INV-07; no INV-19 breach demonstrated.
- **Location:** `choupi/src/jc_bytecodes/external_native_receiver.hpp:25-33`;
  `choupi/src/jc_bytecodes/bc_invoke.cpp:1298-1444`;
  `choupi/src/stack.cpp:518-545`; all four `if_acmp*` handlers in
  `choupi/src/jc_bytecodes/bc_branching.cpp`.
- **Input/sequence:** proxy-mediated C→S→C with an L-implemented Shareable; S
  passes C's array A back, and L compares the argument with the same field-held
  A.
- **Expected:** equal references compare equal in every legal reentrant route.
- **Actual, source-only:** the current raw-receiver test is refused before any
  comparison; the proxy route was not executed, while the source still
  normalizes field `0xFF` using executing package L rather than owner C.
- **First regression:** `sio_proxy_reentrant_library_if_acmp_all_modes`, covering
  all four branch opcodes, Descriptor present/absent, null/distinct-array and
  non-reentrant controls. Until then, record the claim as unproven, not closed.

## Tests demonstrated to fail without their fix

| Regression | Fixed result | Focused scratch reversion result |
|---|---|---|
| `aid_namespace_collisions_vpcd_test.py` | fail=0 | seven collision FAILs; valid controls pass |
| `load_only_static_vpcd_test.py` mismatch case | 4/0 | mismatch LOAD `9000`, test FAIL |
| `static_offset_vpcd_test.py` | 6/0 | swapped and omitted Export LOADs accepted, two FAILs |
| `cap_parser_test` bijection case | 4,237 checks + 100k fuzz | CAP 2.1 bijection FAIL (first failure stops run) |
| `descriptor_duplicate_class_ref_vpcd_test.py` | fail=0 | duplicate LOAD `9000`, test FAIL; control loads |
| `install_foreign_applet_package_vpcd_test.py` | fail=0 | INSTALL `9000`, test FAIL |
| `load_publish_failure_vpcd_test.py` | fail=0, including restart | immediate GET STATUS absence FAIL; other assertions pass |
| `token_entry_exception_test.py` | `6F00`, fail=0 | process abort `-6`, test FAIL |
| `entry_argument_count_vpcd_test.py` | exact `6F00`, ISD follow-up, fail=0 | SELECT `9000`, test FAIL; ISD follow-up still passes |

Not independently discriminating:

- valid-CAP suites and positive controls are compatibility evidence, not red
  regressions;
- the C12-08 pure helper checks do not test that `Interpretor::run()` calls the
  helper;
- the old Export-bearing C12-05 hardware candidates are refused by
  `valid_export_class_offsets` with or without the bijection fix;
- C12-04 retry/restart assertions pass without cleanup because later recovery
  removes the residue; immediate GET STATUS is the discriminating assertion;
- the parser's CAP 2.2/2.3 bijection cases were not individually observed red;
- A-1-only and A-3 victim-state assertions are not standalone discriminators.

## Evidence limits and items not checked

No physical test was run. Archived hardware logs and the `20261215-0200` through
later physical entries were reviewed as claims and spot-checked against their
logs; they describe one identified token and development images, not a new
release-candidate acceptance campaign. C12-03/C12-04 flash figures
`sync_bytes=0`, `journal_bytes=256` remain diagnostic-image measurements.

Not dynamically checked: actual power cuts, store/delete fault injection, the
C12-09 proxy sequence, a synthetic 255-class boundary, every ROM alias,
legacy ambiguous-registry restore/DELETE, Q-root white-box absence after C12-03,
all valid interface/inherited/multi-class Java library shapes, every RMI/SIO /
select/deselect entry signature, or the A-1/A-2/A-4 and A-3 reverse campaigns.
No Windows run, ARM rebuild, full physical campaign, or release acceptance is
claimed. No status was set in `TODO.md` or `security/requirements.yaml`.
