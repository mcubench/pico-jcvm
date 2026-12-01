# Diagnostics recheck

Reviewed source `1a680c06` on 2026-11-28. The ARM wrappers map the three documented switches to compile definitions and record their requested values in provenance. The recheck covered the normal `max_crypto` build, its empty-card UF2, and the diagnostic collection and output controlled by those switches.

## Findings

1. **INV-24 and INV-27 — Fault injection can compile into a build labeled normal.** Building with `CXXFLAGS=-DCHOUPI_ENABLE_TEST_HOOKS=1 ./tools/build arm --profile max_crypto` put `inject_recoverable_failure` in the ELF. Provenance still reported `test_hooks=OFF` and `mode=normal`, and `tools/test-no-debug-traces` passed. CMake loaded the compiler environment flag after the wrapper cleared the cached value. The hook can force an allocation failure every fourth eligible outermost reclaim pass. Prevent ambient flags from enabling reserved diagnostic definitions, and add an artifact check for fault-injection code that has no printable marker. [Configure invocation](../../tools/build#L118) · [Provenance calculation](../../tools/build#L167) · [Allocation hook](../../src/recoverable_allocation.cpp#L37) · [Artifact gate](../../tools/test-no-debug-traces#L74)
2. **INV-24 — Normal firmware still dumps a raw persistent-storage tag.** When the reclaimer encounters an unresolvable candidate, `reportSkippedCandidates` prints the first tag byte by byte. The exact normal empty-card UF2 retained the `OBJECT_DELETION:INTEGRITY ... tag=` format at flash address `0x10065fd1`. The marker check allowed it. Keep the integrity status and repair outcome in the normal image. Gate the raw tag capture and rendering with telemetry, and make the artifact check reject the detailed form. [Tag capture and output](../../choupi/src/persistent_inventory.cpp#L1065) · [Marker list](../../tools/test-no-debug-traces#L16)

## Verification

- Restored a warning-free default ARM build. Provenance reported all three diagnostic switches OFF, object deletion ON and a zero serial wait. The checked build, SHA-256 `1bcb27f11197d947aacae24de463a6c04c6389e996c57a0e21388cf503f93aa0`, lacked the representative fault-injection, INSTALL trace and profiling symbols.
- The empty-card UF2 passed the payload and erased-storage check. Its SHA-256 was `cd6f4307b4126dc71965352fe5334df2ddb27d9193e964272951b9b776dafec3`. The pass verifies the current gate's coverage.
- GP GET DATA (29 checks), INSTALL status and persistent inventory tests passed. The source gates for `DF7E` trace fields and the INSTALL failure payload are present. These unit tests cover the shared handlers and status mapping.
- ARM target and profile selection, native VM boundaries, artifact storage state, and source/UF2 identity were checked where they intersect diagnostics (INV-01–05, INV-10, INV-23, INV-25, INV-28). The other runtime, persistence, crypto and fixture guarantees (INV-06–09, INV-11–16, INV-18–22, INV-26) remain outside the evidence of this focused review. INV-27 physical acceptance remains open. [Product spec](../../SPEC.md)

Build evidence is under `build/diagnostics-recheck/`. No board, USB, PC/SC or physical APDU activity took place.
