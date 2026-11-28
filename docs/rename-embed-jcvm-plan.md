# Rename pico2-jcvm to embed-jcvm

Plan agreed with the user on 2026-11-28. Not started.

## Decisions

- **Start condition:** wait until the session with uncommitted diagnostics
  migration work (`CMakeLists.txt`, `tools/build`, `src/*`, `choupi/*`) has
  committed or handed off. Check `git status` and `.agent/HANDOFF.md`.
- **Rename** the project identity only: `pico2_jcvm` / `pico2-jcvm` /
  `PICO2_JCVM_*` become `embed_jcvm` / `embed-jcvm` / `EMBED_JCVM_*`.
- **Keep** the hardware platform names (`choupi_pico2.cpp`, `pico2_choupi.uf2`,
  USB/reader name `Pico 2 CHOUPI CCID`, `tools/libccid_add_pico2.py`,
  `pico2-pcsc-reader`). The VM is generic; the Pico 2 port stays named Pico 2.
- **Later, separate step:** `PICO2_*` environment variables and macros
  (`PICO2_HOST_USB_ACCESS`, `PICO2_ENABLE_OBJECT_DELETION`, `PICO2_DEBUG_*`)
  become `EMBED_*`. That step must also update the AGENTS.md safety rules.
- **Keep** historical names: `progress.md`, `.agent/archive/`, `docs/archive/`,
  `artifacts/results/*`, and built files referenced by `EXT_REQUESTS.md`.
- **Release asset name** from the next release:
  `embed-jcvm-max_crypto-arm-pico2__latest.uf2`. Older releases keep their
  names.

## Steps (one commit and progress record each)

1. **Code identity.**
   - Rename `project(pico2_jcvm)` to `embed_jcvm`.
   - Rename the target `pico2_jcvm_smoke` to `embed_jcvm_smoke`, and update
     `tools/build` and `tools/cycle` to match.
   - Rename `namespace pico2_jcvm` in `src/` and `tests/unit/`.
   - Rename the `PICO2_JCVM_*` include guards.
   - Record the ARM `.bin` hash before the rename. Afterwards, the firmware
     should match it or differ only in symbol strings.
   - Validate:
     - `./tools/build arm` passes with no warnings.
     - The unit tests pass.
     - `./tools/cycle choupi` runs on one identified token.
2. **Tool output names.**
   - `tools/package-empty-card-uf2`, `package-maxcrypto-windows-test` and
     `package-asymm-symm-windows-test` produce `embed-jcvm-*` names. Firmware
     image names put the board after the architecture
     (`embed-jcvm-max_crypto-arm-pico2-…`).
   - `git mv` the current empty-card UF2.
   - Update the live references to it: AGENTS.md, `tests/README.md`,
     `reference/` and README.
3. **Docs.**
   - Update the README (title, release link, asset name), live `docs/`,
     AGENTS.md and SKILL.md.
   - `git mv` the architecture PNG.
   - Residual check: `git grep -n 'pico2[-_]jcvm' -- . ':!progress.md'
     ':!.agent/archive' ':!docs/archive' ':!artifacts/results'`. List each
     intended leftover in the progress record.
4. **External steps** (file them in `.agent/EXT_REQUESTS.md`).
   - Rename the GitHub repo `mcubench/pico2-jcvm` to `embed-jcvm`, then run
     `git remote set-url`.
   - Last, while no session is running, rename the local directory. Copy the
     Claude memory folder (`~/.claude/projects/-home-agentdev-projects-pico2-jcvm/`)
     to the new path. Update other session configurations. Re-configure
     `build/` from clean.
