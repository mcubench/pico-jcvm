# `/goal` prompt for the independent CAPIN-12 review (Kimi session)

Paste the text between the rules into the Kimi session as a `/goal`.

---

/goal Independently review CAPIN-12 in this repository (pico2-jcvm, commit `6efec0c0` or a descendant that changed only docs and tests) and write the result to `docs/review_capin12_kimi_20261214.md`. Do not change firmware, tools or tests, do not run hardware or PC/SC commands, and do not edit `TODO.md`, `RELEASE_PLAN.md`, `security/requirements.yaml` or `progress.md`. Read `AGENTS.md`, `SPEC.md`, `SEC_SPEC.md` and the CAPIN-12 entry in `TODO.md` first. Stop when the report is written.

Scope (CAPIN-12: "Verify Descriptor<->Class and StaticField consistency, frame/throw/entry validation, AID namespaces and invalid LOAD recovery"):
1. Static-field layout validation at LOAD: image size versus reference slots and primitive bytes, array initializer slot and type checks, Directory summary versus StaticField layout, and the Export static-field offset check against the Descriptor (`choupi/src/jc_handlers/flashmemory.cpp`, `choupi/src/jc_cap/`, `choupi/src/vm_cap_initialization.cpp`).
2. Descriptor <-> Class consistency, including the `this_class_ref` admission change for CAP 2.1-2.3 and the removal of three unused `jc_cap` accessors. Look for any other packed-struct read that assumes a layout (stride, alignment, order, version) that the CAP format does not guarantee.
3. Frame, throw and entry validation: method header/max-stack/max-locals/handler bounds, the 64/65-frame boundary, and the state left behind by a refused LOAD (registry, flash records, validated-view cache keyed by storage revision, data pointer and length in `getCap`).
4. AID namespaces: package, applet and ISD AID collisions across LOAD and INSTALL, and what a failed LOAD or INSTALL leaves in the registry.
5. Existing evidence: `tests/unit/` CAP parser and fuzz suites, `tests/integration/static_offset_vpcd_test.py` (including `swap_export_static_fields` and `malformed_export_case`), and the progress entries `20261213-0915-capin12-offline-parser`, `20261213-1018-capin12-descriptor-classrefs`, `20261213-2005-capin12-dead-accessors`, `20261214-1830-capin12-cache-exists`, `20261214-3600-capin12-trace`.

How to work: read the code and the tests, then try to build a concrete malformed CAP or LOAD sequence that the firmware admits, or that leaves state behind after a refusal. You may write throwaway scripts in a scratch directory outside the repository and run host-only parsers and unit tests that need no USB or PC/SC. Only report a finding you can tie to a file and line; label each finding CONFIRMED (you reproduced it on the host), PLAUSIBLE (code reading only) or REFUTED (you checked and it is fine). Do not report style issues.

Report format: one section per scope item above with the verdict; then a ranked finding list, each with: ID `C12-nn`, severity, file:line, the input or sequence, expected versus actual behaviour, the failing regression you would add first (name and shape only), and the INV or SEC_INV it touches. End with a one-paragraph judgment: is CAPIN-12 closeable on the evidence in the repository, and if not, the smallest missing piece. Also state what you did not check.

Optional second section if time remains, source review only: three unconfirmed candidates from `RELEASE_PLAN.md` item 2 (`if_acmpeq/ne` normalising `0xFF` with `getCurrentPackageID()` in `bc_branching.cpp`; whether a library-frame store into a client-owned instance field can make that array reachable by another applet; whether any install-time or `<clinit>` write can bypass the `bc_putstatic_a` check). Give each a verdict in the same format.

---

After the review, bring the report back to the Claude session. Status changes in `TODO.md` and `security/requirements.yaml` stay with you or the independent reviewer.
