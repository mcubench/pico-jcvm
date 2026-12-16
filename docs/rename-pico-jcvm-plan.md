# Rename pico2-jcvm to pico-jcvm

The user selected `pico-jcvm` on 2026-11-30. The local implementation is
complete. The [owner-side cutover](../.agent/EXT_REQUESTS.md#pico-jcvm-cutover-20261130--github-and-workspace-rename)
tracks GitHub, remote configuration and the workspace move.

## Naming decisions
- Use `pico-jcvm` for the project, `pico_jcvm` for CMake and C++ identifiers,
  and `PICO_JCVM_*` for project-owned macros.
- **Keep** the hardware platform names (`choupi_pico2.cpp`, `pico2_choupi.uf2`,
  USB/reader name `Pico 2 CHOUPI CCID`, `tools/libccid_add_pico2.py`,
  `pico2-pcsc-reader`).
- Project-owned switches use `PICO_JCVM_*`. Follow [AGENTS.md](../AGENTS.md)
  for the host-access marker and its legacy alias.
- **Keep** historical names: `progress.md`, `.agent/archive/`, `docs/archive/`,
  `artifacts/results/*`, and built files referenced by `EXT_REQUESTS.md`.
- **Release asset name** from the next release:
  `pico-jcvm-max_crypto-arm-pico2__latest.uf2`. Older releases keep their
  names.
- The [CHOUPI naming migration](archive/choupi-naming-migration-plan.md) follows the
  code identity step in separate commits. It uses `pico.jcvm` for private
  Java packages and gives the ROM linkage changes their own validation.

## Remaining work

[RENAME-01](../TODO.md#rename-01) and the [cutover request](../.agent/EXT_REQUESTS.md#pico-jcvm-cutover-20261130--github-and-workspace-rename)
track GitHub, fresh-clone gitlinks, workspace/session migration and release
asset handoff. Preserve build and release evidence when moving the workspace.
The [disposition record](../.agent/archive/2026-12-01-task-dispositions.md#superseded-bring-up-notes)
locates the historical implementation checklist.
