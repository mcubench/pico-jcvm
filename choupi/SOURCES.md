# CHOUPI source layout

Edit the OS, ROM generator and Java Card API implementation directly here.
The migration started at `e1b99184`. Its three gitlinks and twelve patches
were replaced by the corresponding patched sources. The ARM target still
uses the OS interface header and Pico filesystem. The PC emulator still
builds the Rust OS.

| Path | Original repository | Original pin | Patches incorporated |
| --- | --- | --- | --- |
| [os](os/) | [choupi-os](https://github.com/gavz/choupi-os) | `f12c59797c24e86af9419ebdf5b00df4132b749c` | 3 |
| [javacard-sdk/rommask](javacard-sdk/rommask/) | [rommask](https://github.com/gavz/rommask) | `6736a0cd93bcb1318e4064134218f5ffb6d5dfe6` | 7 |
| [javacard-sdk/javacard-api](javacard-sdk/javacard-api/) | [javacard-api](https://github.com/gavz/javacard-api) | `ea7259be9508ffb4b29c6104ac0a7fa01494f2ba` | 2 |

The migration merge has the project as its first parent, followed by OS and
ROM generator history in that order. The OS history excludes the old bundled
`Drivers/` tree. ROM generator history excludes 22 binary CAP samples under
`test/`. Those filters change commit IDs. The Java Card API history is not
imported: its source starts at the migration merge from the `ea7259be` pin,
already converted to MIT stubs. On 2026-12-23 `main` was rewritten from that
merge on so that no commit carries the 2020 API files with the Oracle
notice; commit IDs from before the rewrite are mapped in progress.md
(`20261223-1700-api-history-rewrite`). Use `git log --first-parent` or `git bisect start --first-parent`
to follow project revisions across the import. The old patch files and
application order remain available at `e1b99184` under `tools/`.

Keep the [OS license](os/LICENSE), [ROM generator license](javacard-sdk/rommask/LICENSE.txt),
[API license](javacard-sdk/javacard-api/LICENSE.txt), [API copyright and license notes](javacard-sdk/javacard-api/README.md#copyright-and-license)
and individual file notices together. The Java Card API sources are MIT
stubs without Oracle documentation text (rewritten 2026-12-23,
`tools/api-mit-stubs.py`); earlier commits of the imported API history still
hold the 2020 files with the Oracle notice. The Oracle SDK kits stay outside
the tree (`javacard-api/sdks` gitlink).

## Checkout and build

Use a fresh clone or worktree for this layout. A checkout of the old
layout can contain nested Git repositories and local work at the same
paths. Keep it intact for historical builds. Follow the [root build
instructions](../README.md#6-build-from-source) instead of the original
standalone clone instructions in the component READMEs.

The SDK kits and capmap-free remain external at their original pins in
[.gitmodules](../.gitmodules). STM32CubeF4 is only for the legacy STM32
target and has automatic updates disabled. Maven builds a copy of
capmap-free under the generator's ignored `target/` directory. Cargo uses
the existing host build's lockfile. Neither wrapper patches these sources.

To check a fresh build, run these commands from the root after setup.

```sh
./tools/build arm --profile max_crypto
./tools/build-pc --profile max_crypto
./tools/test-pc-rommask
./tools/test-jni-deselect-guards
git status --short --ignore-submodules=none
```

The last command should print nothing. Pre-migration commits still need
their original dependency repositories and build scripts.
