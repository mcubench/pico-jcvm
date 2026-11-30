# Rename pico2-jcvm to pico-jcvm

The user selected `pico-jcvm` on 2026-11-30. The local implementation is
complete. The [owner-side cutover](../.agent/EXT_REQUESTS.md#pico-jcvm-cutover-20261130--github-and-workspace-rename)
tracks GitHub, remote configuration and the workspace move.

## Decisions

- **Start condition:** wait until the session with uncommitted diagnostics
  migration work (`CMakeLists.txt`, `tools/build`, `src/*`, `choupi/*`) has
  committed or handed off. Check `git status` and `.agent/HANDOFF.md`.
- Use `pico-jcvm` for the project, `pico_jcvm` for CMake and C++ identifiers,
  and `PICO_JCVM_*` for project-owned macros.
- **Keep** the hardware platform names (`choupi_pico2.cpp`, `pico2_choupi.uf2`,
  USB/reader name `Pico 2 CHOUPI CCID`, `tools/libccid_add_pico2.py`,
  `pico2-pcsc-reader`).
- **Separate switch migration:** `PICO2_*` environment variables and macros
  (`PICO2_HOST_USB_ACCESS`, `PICO2_ENABLE_OBJECT_DELETION`, `PICO2_DEBUG_*`)
  move to the `PICO_JCVM_*` project prefix. Update the AGENTS.md safety rules
  and wrapper callers in the same step.
- **Keep** historical names: `progress.md`, `.agent/archive/`, `docs/archive/`,
  `artifacts/results/*`, and built files referenced by `EXT_REQUESTS.md`.
- **Release asset name** from the next release:
  `pico-jcvm-max_crypto-arm-pico2__latest.uf2`. Older releases keep their
  names.
- The [CHOUPI naming migration](choupi-naming-migration-plan.md) follows the
  code identity step in separate commits. It uses `pico.jcvm` for private
  Java packages and gives the ROM linkage changes their own validation.

## Steps (one commit and progress record each)

1. **Code identity.**
   - Rename `project(pico2_jcvm)` to `pico_jcvm`.
   - Rename the target `pico2_jcvm_smoke` to `pico_jcvm_smoke`, and update
     `tools/build` and `tools/cycle` to match.
   - Rename `namespace pico2_jcvm` to `pico_jcvm` in `src/` and `tests/unit/`.
   - Rename the `PICO2_JCVM_*` include guards to `PICO_JCVM_*`.
   - Record the ARM `.bin` hash and compare the firmware before and after.
     Account for expected name and source-revision differences, including CPLC.
   - Validate:
     - `./tools/build arm` passes with no warnings.
     - The unit tests pass.
     - `./tools/cycle choupi` runs on one identified token.
2. **Tool output names.**
   - `tools/package-empty-card-uf2`, `package-maxcrypto-windows-test` and
     `package-asymm-symm-windows-test` produce `pico-jcvm-*` names. Firmware
     image names put the board after the architecture
     (`pico-jcvm-max_crypto-arm-pico2-…`).
   - Generate the current empty-card UF2 at its new path. The generated UF2 is
     ignored by Git.
   - Update the live references to it: AGENTS.md, `tests/README.md`,
     `reference/` and README.
3. **Docs.**
   - Update the README (title, release link, asset name), live `docs/`,
     AGENTS.md and SKILL.md.
   - `git mv` the architecture PNG.
   - Residual check: `git grep -niE 'pico2[-_]jcvm' -- . ':!progress.md'
     ':!.agent/archive' ':!docs/archive' ':!artifacts/results'`. List each
     intended leftover in the progress record.
4. **External steps** (file them in `.agent/EXT_REQUESTS.md`).
   - Rename the GitHub repo to `mcubench/pico-jcvm`, then update the local
     origin with `git remote set-url`.
   - Last, while no session is running, rename the local directory to
     `pico-jcvm`. Copy the
     Claude memory folder (`~/.claude/projects/-home-agentdev-projects-pico2-jcvm/`)
     to the new path. Update other session configurations. Re-configure
     `build/` from clean.
