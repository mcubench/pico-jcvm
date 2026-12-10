# Bounded static review list (SP-BOUNDED-STATIC-REVIEW)

Where current source lacks an independent review result, by family.
Sources: focused reviews in `docs/review_*.md` and
`docs/security_review_*.md` (last broad CCID/SCP03 pass:
`review_kimi_20261205.md`, `review_glm53_20261205.md`), and the daily
reviews in `docs/reviews/daily/`. The latest daily review covers
`c3856855..d7a9a839` (to 2026-12-10 04:00 CET); its findings are fixed
(`14c7765d` and follow-ups).

## Source commits with no review result (`d7a9a839..2fea3114`)

| Family | Commits | Files | Review focus |
| --- | --- | --- | --- |
| CCID/APDU | none since the 2026-12-05 reviews | — | Existing results stand |
| SCP03 | `4310481f` | `src/scp03.cpp` | Challenge failure path returns 6A86 and leaves no session state |
| Loader | `88a5a689`, `49896aa9` | `cap_instruction_boundaries.hpp`, `cap_constant_pool_validation.hpp`, `cap_load.cpp`, `jc_method.*` | Final-opcode rule vs. `wide`/switch lengths; StaticMethodref remap consistency between admission and execution |
| Interpreter | `df75d088`, `94e7d051` | `bc_exceptions.cpp`, `bytecodes.hpp`, `interpretor.cpp` | Superclass walk bounds; Throwable check at athrow; telemetry path on failed dispatch |
| Heap/types | `bfe90c97`, `04132197`, `cc800186`, `14c7765d` | `jc_array.*`, `types.hpp`, `heap.cpp`, `flashmemory.cpp`, `main.cpp` | Legacy typed arrays fail closed; recoverable handle insertion leaves no half-registered handle; cold-GC foreign roots |
| Firewall/natives | `7adaa4dc` | `native_owner_pin.cpp` | Validated flag cleared on every failed restore path |
| Crypto | `c1149380`, `59199022`, `cc800186` | `native_*` (16 files), `native_rsa_math.hpp` | Every factory/operation gated by its KAT family; CRT blinding exponent correctness; workspace recovery wipes secrets |

The next daily review run (window from 2026-12-10 04:00) covers these
commits by its own instructions; this list gives it the focus per family.

## Automated scanning

No CodeQL, clang-tidy, cppcheck or scan-build configuration exists in this
repository (no `.github/`, no tool wrapper). The only analysis artifacts
are upstream CBMC annotations in vendored `third_party/mlkem-native` and
`third_party/mldsa-native` (`cbmc.h`), whose proofs are not run here. No
scan result can be release evidence until a scanner runs on the firmware
compile commands from `tools/build` (the ARM `max_crypto` flags), not a
host approximation. Choosing a scanner, and whether it runs in CI, is open
with the CI decision noted in SP-SANITIZER-COVERAGE.
