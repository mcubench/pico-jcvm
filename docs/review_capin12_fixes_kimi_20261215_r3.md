# CAPIN-12 R3 · Compatibility, correctness and regression coverage

Reviewed 6efec0c0 through fa5d1c44 at 94d2036d. The last commit changes only progress and handoff records. I compared the prior review in docs/review_capin12_fixes_kimi_20261215.md with the five firmware files changed since its target 65a036d2. I found **two reproducible test defects** in the new INSTALL coverage. Neither demonstrates a firmware regression. The archived INSTALL run actually reports card status words.

This is a scoped compatibility and evidence review. I did not perform adversarial vulnerability discovery. Verdicts apply to the stated checks, with “partially closed” indicating limited scope or unresolved evidence. They do not set tracker status. Unless marked executed or archived, evidence is source reading.

**Executed at R3** — tools/test-cap-constant-pool-validation passed 99 checks under its sanitizer configuration. I also ran two isolated offline test-harness checks detailed below. The earlier 97-check count is historical. In the earlier review session the parser passed 4,237 checks with 48 corpus files and 100,000 fuzz inputs, and stack guards passed 38 checks. Their unit sources did not change since 65a036d2. Those runs do not exercise the new interpreter branch.

**Invariant scope** — SPEC.md and SEC_SPEC.md govern separately. The changes keep native implementation and the existing target (INV-01–03). I reviewed compatibility, lifecycle, persistence, execution, isolation and evidence against the invariants named below. No changes to cryptographic providers, core allocation, transport limits, default provisioning, key storage, support profiles or declared capacities were apparent in this round. I did not requalify unchanged features.

## 1. C12-01 · AID namespaces — partially closed

INV-07/11/13, SEC_INV_019. The prior assessment changes for resident and module names under sections 9 and 11. Exact length and byte comparison preserves distinct prefixes. The orphan sweep still precedes collision testing. Its erase loop skips slots recognized by either store (src/cap_load.cpp:457–503). In consistent storage the incoming name does not select a live slot for clearing. The namespace VPCD and physical controls exercise valid operations after refusals. They do not establish legacy ambiguous restore, DELETE or all instance naming combinations.

## 2. C12-02 · Static arrays — partially closed

INV-07/11/18, SEC_INV_018. The runtime offset remains twice the initializer index (vm_cap_initialization.cpp:77). The validator associates even offsets with that index and tags 2–5 with A–D. Primitive Descriptor records are excluded. Section 10 updates the offset verdict. Descriptor-free loads still use StaticField data without this cross-component comparison. The unknown-tag case in load_only_static_vpcd_test.py tests a distinct obligation. D1 remains deferred.

## 3. C12-05 · Class correspondence — closed for the parser rule

INV-07/18/28, SEC_INV_018. No change in verdict. In jc_cap.cpp:113–144 count equality, record-start membership and uniqueness together establish one-to-one coverage. The byte count permits indices 0–254. Larger bitmap counts fail equality. The parser unit and no-Export JCAlgTest regression exercise distinct levels. The earlier Export-bearing control has an independent class-offset check. The archived 073648Z and 073742Z descriptor-class-refs physical logs show different duplicate results with successful controls. No new duplicate variants or ARM stack measurements were attempted.

## 4. C12-06 · Export coverage — partially closed

INV-07/18, SEC_INV_018. Section 12 changes the prior external-kind verdict. The comparison groups fields by declaring class and matches token and image offset. It does not require inherited declarations to be repeated. Package-private fields and primitive final constants do not add obligations. StaticField supplies storage bounds, not access flags. The omitted-field unit and static-offset integration cases do not constitute a complete converter compatibility matrix.

## 5. C12-04 · Failed LOAD cleanup — partially closed

INV-11/13/14/28, SEC_INV_010/019. No new implementation change. Allocation requires absence in both stores. The publication failure test checks listing and immediate retry, then restarts after successful retry and installation. This verifies a committed state. It cannot establish the state at interruption before retry. D2 and D3 remain deferred. No new recovery finding is claimed.

## 6. C12-03 · Registered applet package — closed for the reviewed comparison

INV-11/14/19, SEC_INV_004. No change to main.cpp:3164–3193. The registered object's package determines the comparison independently of the chosen instance name. A local subclass reporting its local package satisfies it. The foreign-applet VPCD case checks deletion outcomes and the physical wrapper includes a valid installation control. Neither proves all registration overloads, restoration, repeated registration, cache state or durable owner reuse.

## 7. C12-07 and C12-08 · Entry — closed for token containment and supported word counts

INV-07/18/22, SEC_INV_007/015. The token exception test checks a normal process exit and 6F00. It cannot distinguish exception categories or prove reuse of that context. The process wiring test now requires 6F00 and successful ISD selection. Its one-word setup remains hook-dependent. Reference mode counts references. Typed mode counts Int twice and Byte, Short and Reference once. There is no Long variant in interpretor_entry.hpp. Process supplies two references, select/deselect one, SIO and JNI construct typed locals, and the bridge forwards its count (main.cpp:2276,2473,2564,2931, jni.cpp:1415, bc_invoke.cpp:1440). INSTALL has a separate path reviewed in section 13. RMI and all signatures were not replayed.

## 8. Diagnostics — closed at source level

INV-24/25/27, SEC_INV_021. No change to hook guards. PC environment hooks require PC_VERSION and test hooks. The token option belongs to the hook-enabled PC entry point. The ARM setter excludes PC and the FD branch is nested under authenticated dispatch (ccid_device.cpp:1006–1046). GP statistics require profiling. The previously inspected ARM cache and Ninja definitions had deletion enabled and telemetry, profiling and hooks disabled. I did not bind those prior files to fa5d1c44 or inspect a new binary. The normal tier cannot certify hook-dependent tests.

## 9. C12R2-01 · Resident AIDs — closed for enumerated resident headers

INV-07/11/13, SEC_INV_019. This changes previous F12-02. At jc_import.cpp:191 onward the loop covers existing non-dynamic package IDs below JCVM_MAX_PACKAGES and compares Header length and bytes for lengths 5–16. Package version does not affect identity. A different dynamic version does not remove a resident match. Public import resolution retains isPublicApiAid. Existing storage migration is a separate question.

The ROM test derives a same-length subset from XML (aid_namespace_every_rom_header_aid_vpcd_test.py:28–45). It checks refusal, listing and a positive library control. It does not enumerate the compiled image. The physical wrapper checks an eight-byte biometry case. No independent exhaustive ROM census was performed.

## 10. C12R2-03 · Descriptor offset base — closed for determined bases, partially closed overall

INV-07/18, SEC_INV_018. This changes previous F12-03. jc_cap.cpp:709–725 validates both origins over the Descriptor, rejects neither-valid and reports 0, 2 or FF. src/cap_load.cpp:874 forwards that result. A determined origin constrains the helper. FF retains either interpretation. Structural validity of both origins alone does not establish semantic equivalence. No harmful effect or valid-input regression was demonstrated here.

**Executed** — cap_constant_pool_validation_test.cpp:451–461 accepts matching examples for both selected origins and checks the opposite selections. The FF assertions pass the sentinel directly on separate examples. They do not exercise a parser-produced ambiguous component. The type-base VPCD case checks absence and a valid control. The physical wrapper requires 6A80 and control 9000.

## 11. C12R2-02 · Executable-module names — partially closed

INV-07/11/13, SEC_INV_019. This changes previous F12-01. src/cap_load.cpp:1269 onward iterates Applet entries, consulting reserved names, installed instances, earlier entries and stored modules. At line 1484 it runs before allocation and storage, so this refusal needs no post-store deletion. A library without Applet entries adds no module names. Distinct entries are compared by exact length and bytes.

The duplicate-module VPCD test at lines 55–80 exercises three collision categories and two distinct client packages. Two packages do not establish valid multi-applet behavior within one package. The physical wrapper checks dupmodule and rommodule. Same-CAP ordering, restored stores and the acknowledged ISD and other-package-name cases were not executed here.

## 12. C12R2-04 · External-kind static declarations — closed for exported class declarations

INV-07/18, SEC_INV_018. This changes previous F12-08. The reverse comparison in src/cap_constant_pool_validation.hpp now rejects external kind after filtering by visibility, static flag and constant status. A declaration on the class is distinct from a use of an imported field in a constant pool. The check does not itself require an inherited static to be redeclared.

**Executed** — the current 99-check suite includes the kind cases. The new static_offset_vpcd_test.py case and physical wrapper share the omitted-field fixture. tools/test-static-offset-physical:119–140 requires the card's 6A80 and checks absence. I did not run converter-generated inheritance or multi-class library controls.

## 13. C12R2-05 · INSTALL argument words — closed at static entry, partially closed for test evidence

INV-07/11/14/18/22, SEC_INV_007/010/015. This changes previous F12-07. interpretor.cpp:259 checks three words before static invocation. Method_Handler::getArgumentCount at jc_method.cpp:588–596 reads the extended byte separately from compact nargs. Array reference, offset and length occupy three words. The normal control expects that signature.

The INSTALL transaction begins before runtime entry. Lifecycle marker clearing and static initialization precede the call. Failure invokes rollback and sync before the new install journal is constructed (src/cap_load.cpp:1694–1754). The package is already loaded. “Before the install journal” is supported by this ordering. Zero flash traffic cannot be inferred. The VPCD loop deletes each client package before the valid control. It does not independently measure owner availability, cache contents or recovery after a tear. I did not establish every restore or SELECT route dynamically.

## Ranked new findings

### F13-01 · Medium · Physical INSTALL test accepts a timeout as refusal

**INV-22/27, SEC_INV_015 · tools/test-install-entry-nargs-physical:68–75 · confirmed by isolated execution.** I evaluated the exact shell branch with a local timeout function returning 124 and no output. No GP command ran. Expected a failed test because the card supplied no status. Actual output was `INSTALL_NARGS_PHYSICAL:REFUSED nargs=2` with an empty status and the failure flag still zero. Later successful listing, cleanup and control can leave that result unchallenged. The grep runs inside echo and does not enforce a match.

The archived artifacts/logs/install-entry-nargs-physical-20261215T091744Z.log lines 12 and 19 do include 0x6A80. This finding concerns future false passes. First regression **install_nargs_requires_card_refusal** should feed timeout, transport failure and a confirmed card refusal to the wrapper with stubbed commands and accept only the last.

### F13-02 · Low · Extended-header fixture helper misreads a valid three-word declaration

**INV-07/18/27, SEC_INV_018 · tests/integration/install_entry_nargs_vpcd_test.py:37–52,61–64 and tools/test-install-entry-nargs-physical:42 · confirmed by isolated execution.** I extracted only components and with_install_nargs using Python AST and supplied synthetic component fragments. Requesting the existing count of three should return three and leave bytes unchanged. Compact header `00 33` did. Extended header `80 00 03 03` returned old count zero and changed to `80 00 33 03`. The helper chooses the extended byte location but still applies compact nibble packing. Extended nargs and max_locals are separate bytes (jc_cap_method.hpp:70–81). The VPCD fixture precondition would reject that valid header. This is a helper defect, not evidence that firmware rejects a valid extended applet. First regression **install_nargs_identity_both_headers** should round-trip three in each form and check that local capacity is preserved.

## Which tests distinguish the change?

- No entire new suite was proved incapable of failing without its fix. The recorded prior run at progress.md:50943 says counts zero and one already failed before C12R2-05. Those subcases cannot independently attribute refusal to the new guard. Counts two and four reportedly changed. I did not rerun reverted firmware.
- Positive controls establish continued functionality. They cannot establish enforcement alone. The older Export-bearing duplicate case, unknown-tag case and post-retry restart have the same limits as before. F13-01 is a conditional false pass.
- The paired SIO callback checks including null establish expectations for their particular sequence. D4 remains deferred. The setPersistentRef caller inventory still consists of bc_static.cpp:356 and vm_cap_initialization.cpp:114 with forwarding at jc_static.cpp:407–413. Neither caller changed.
- The broad three-layer discrimination claim does not follow from progress.md:50421. It records one failure after two removals and a second after three. The A-3-only failure at line 50469 is recorded against the refusal bit. These are historical claims, not independently repeated experiments (INV-19/27).

## Evidence limits

The recorded 53/0/0 tier at progress.md:50956 was not rerun here. I did not execute VPCD, PC/SC, hardware, fault injection, power removal, firmware builds, full CAP mutations or independent revert campaigns. The two offline checks used only an isolated shell branch and synthetic header fragments. Prior diagnostic flash figures for C12-03/04 cannot establish normal-image acceptance or R2 write costs. The one-token development evidence does not designate a release candidate. D1–D4 are carried forward without new findings. No tracker statuses changed.
