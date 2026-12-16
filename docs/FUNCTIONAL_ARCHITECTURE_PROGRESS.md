# Functional reconstruction record

2026-12-16 · GPT-6 · 20261216-1250-functional-architecture. The initially absent [plan](FUNCTIONAL_ARCHITECTURE_PLAN.md) was saved from the conversation. It supplies P, A–O and review. Use this register and the manuscript to resume. Keep a single R, compare `git diff --name-status f93a9485 HEAD` and reopen changed producers and consumers before rebasing claims.

R = `f93a9485227aa1ab06da52c4fae889ed24fc5b24`. Excluded existing working changes to release notes, SA, progress, handoff and a daily review from pinned claims. Compared working SA separately. `git submodule status --recursive` matches all six full pins in [security plan §1](../security/SECURITY_ARCHITECTURE_PLAN.md), including the uninitialized STM32CubeF4 gitlink. Local SDK, Mbed TLS and TinyUSB Git heads match SA §2. No remote checkout assumed.

| Package | Disposition and output | Evidence or remaining boundary |
|---|---|---|
| P | Done §§1–4, baseline and authority | `git diff --name-status c4f12bcf HEAD` shows no implementation delta. Local normal baseline FA5D1C445D13293C is a different image. |
| A | Done §5 | ARM target and startup traced. SDK clock and IRQ internals delegated. |
| B | Done §6 | Counted JSON flags, checked ROM and image producers. No R ELF equivalence claim. |
| C | Done §7 | Framing, parser, routing and response, T1–T4. Physical ABORT timing unconfirmed. |
| D | Done §8 | Session, registry and command matrix. GP evidence is historical. |
| E | Done §9 | Staging through delete, T5. Descriptor-free scope and late cleanup remain limited. |
| F | Done §10 | Decode, frames, four invocation forms, return and unwind. T6 covers selected stack semantics. |
| G | Done §11 | Restoration, SELECT, APDU states, shareable calls. Multi-channel excluded. |
| H | Done §12 | Handle layout, slots, fields, roots. No plateau guarantee inferred. |
| I | Done §13 | ROM generator and API calls. Keep INV-03 orchestration and V10 separate from runtime observations. |
| J | Done §14 | Backend selection and streaming operation traced. No new physical KAT. |
| K | Done §15 | Field encoding, overlay and rollback. T7–8 model interruptions, no physical cuts. |
| L | Done §§16–17 | L01–16 navigable. Distinguish activation from restoration and resume. |
| M | Done §§18–19 | Measured B1 ELF and checked generated ROM. Kept historical performance separate. |
| N | Done §20 | All active product IDs. T1–19 passed, T20 failed, fixtures passed. H1–6 are reports. |
| O | Done §§21–23 | Explicit and inferred rationale separated. SA comparison includes working corrections and candidate evidence. |
| Review | Done §23 and checks below | Documentation coverage complete within evidence boundaries. No compliance or release decision. |

## Rerunning the offline checks

Host Linux, working source at R. The wrappers perform any necessary compiler work. The directory below is local only. Counts, discriminating cases and limitations are in [§20](FUNCTIONAL_ARCHITECTURE.md#20-functional-verification-and-traceability).

```bash
mkdir -p build/functional-f93a9485
export TMPDIR="$PWD/build/functional-f93a9485" ASAN_OPTIONS=detect_leaks=0
for t in ccid-apdu-route ccid-rx-framing ccid-progress-flow short-apdu \
  cap-constant-pool-validation stack-frame-guards persistent-transaction \
  rp2350-fs-overlay native-selftest javacard-support.py gp-registry gp-delete \
  gp-get-data cap-static-field execution-budget native-progress-guard \
  object-deletion-policy persistent-inventory apdu-util
do
  "./tools/test-$t" >"$TMPDIR/$t.log" 2>&1 || { echo "failed $t"; exit 1; }
done
./tools/fixture-path --verify
./tools/security-requirements check
```

Observed 19 successful exits. Parser compilation emitted four ignored qualifier warnings in `J/jc_cap/jc_cap_class.hpp` (261, 267, 402) and `J/jc_cap/jc_cap_header.hpp` (66). The host build was not warning-free. The fixture verifier reported 104 files and 48 API CAPs. The requirements check reported zero errors.

## B1 artifact inspection

Candidate checkout `build/clean-checkout-36aa6d5a` at `36aa6d5adcf484315a251b903bb6cab623a10158`. These observations require the preserved build. Rebuilding changes identity. Checked the three SHA records at the end of `build/arm/build-provenance.txt` and all seven entries in `build/choupi-pc/generation.sha256` from their respective locations. Compared parsed generated support JSON to R max_crypto, used `size` and `nm -n` on the ELF and `nm -C` for selected native symbols. `python3 build/clean-checkout-36aa6d5a/tools/rom-api-inventory.py` (script byte-identical to R) checked the linked payload and reported 449 native and 217 remaining concrete Java signatures. See local `rom.log`.

| Material | SHA-256 |
|---|---|
| Configuration file | `acdf5562b098c0d429e46aee91f3fd873b4bbeb0f157430320a935ded54b7c1d` |
| Selection ID from provenance | `d9dca9ba23738f53b3f1cfc2b6c939f7d17ed35749b4ee4135375ceef0be3b11` |
| Generated JSON file | `7781c55c4eb831d976470a95f67e40d7e455bce8b1d322c69f812467444aab5e` |
| Host ROM image | `4176ce360d4336cf4da3e62065aa6dc7e8ea541ff747b3929d13da8863f43f9d` |
| Linked ROM filesystem | `a5c12af72db32275d646d06ae6854a50f2af37b39f722d584835d6abb2ea55e1` |
| Generated JNI header | `cb874c157df7e1d012edd8274ccf16c01192f09a51f498f99813a7c7f8cae5c4` |
| ELF | `84ff24d537fdc70438111b58316984eda1f74a86477ce25d686fce054da6ff6c` |
| Original UF2 | `7e24db880432c007e82958421a694dbe2ca23dd78e1404d3a8dd0b0842bebe5f` |

T20 `./tools/test-native-index build/clean-checkout-36aa6d5a/build/arm/choupi-generated/jni.hpp` exited 1 (8/1, local `index.log`). The instance getter includes an intervening assignment. All three global array conversions exist. Preserve SEC-NATIVE-INDEX and the unsuccessful result. See §20.1.

## Acceptance review and plan adaptations

- Checked work packages, chapter order, flows L01–16, rows T1–20 and the 27 active SPEC headings against §20.3. Cross-checked responsibilities, entry points, state and counterexamples against SA §§2–3, 8–13 and 16–17. Source, generated candidate, host executions and reported campaigns are separate.
- Checked source range bounds, historical Step-Ids, paths, local links and headings, Markdown tables and fences. Reviewed the fourteen architecture diagrams against the surrounding flows. No Mermaid renderer was available. Used tables for exact layout, limits and backend details. Navigation, glossary and matrices are integrated into chapters instead of detached appendices.
- The planning snapshot advanced to R before execution. Saved the missing plan from the conversation, retaining its original scope. Used the preserved normal candidate instead of generating another firmware identity. The available local primary build was a different baseline image.
- No firmware or normative changes. No fresh device deployment, USB/PC/SC, long VPCD campaign or interruption test. Existing scoped evidence was sufficient for reconstruction. Fresh acceptance would need its own identified normal image, inputs and readers. Remaining questions are in §§20–23 and the linked backlog. No security verdicts or candidate exceptions were changed.
