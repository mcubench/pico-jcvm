# Repository-local RP2350 toolchain

The local host environment does not have system package installation rights,
and the repository instructions prohibit changing files outside this checkout.
The toolchain is therefore installed under `.local-toolchain/` and excluded
from Git by the root `.gitignore`.

Run build and diagnostic commands with the local environment wrapper:

```sh
./tools/env ./tools/doctor
./tools/env ./tools/build arm
```

Installed or fetched locally:

- CMake 4.2.3, Ninja 1.13.2, Rust/Cargo stable 1.99.0 with
  `thumbv8m.main-none-eabihf`
- `arm-none-eabi-gcc` 14.2.1, binutils, Newlib, and the ARM C++ runtime
- `riscv32-pico-elf` GCC 16 and its matching target libraries
- Raspberry Pi Pico SDK 2.3.1 at commit `079c6f39023649b154152db30f1d781e884879bc`, including its submodules
- `tools/build` applies the repository patch at `tools/patches/tinyusb-0.18.0-event-budget.patch` to the pinned TinyUSB commit `86ad6e56c1700e85f1c5678607a762cfe3aa2f47`. The patch adds the nonblocking `tud_task_budgeted()` API used to cap JCVM USB event servicing; `tools/apply-tinyusb-event-budget` checks the pin and applies the patch idempotently.
- Raspberry Pi `picotool` 2.3.1 and `pioasm` 2.3.1 tools
- Apache Maven 3.10.0, exposed through `./tools/env` and the build wrappers
- Eclipse Temurin JDK 8u504 under `.local-toolchain/java8` for the legacy Java
  Card API Ant build; invoke Ant with `JAVA_HOME` and `PATH` set to that local
  JDK. The usual wrapper environment continues to use host Java 21.

The Pico SDK and Raspberry Pi binary tool archives were fetched from their
official GitHub releases. SHA-256 checks for `pico-sdk-tools-2.3.1-x86_64-lin`
(`39758f147a8e615f8c77586ce3c85a25c6728910a86612eea184fc86eb606992`),
`picotool-2.3.1-x86_64-lin`
(`878a1a1e7d8336b8be60300c7218f366d9790c0d3a211b181d6d172e80b1248e`), and
the RISC-V toolchain (`fc36f1b37f99de54a358115443638023de34e15fe199e718e50cca4d212e7e9f`)
matched release metadata. Rustup and its toolchains use local `RUSTUP_HOME` and
`CARGO_HOME` directories; no shell startup files were changed.

The top-level OS, API and ROM-mask gitlinks are pinned in the checkout.
The build wrappers apply the tracked SDK naming patches at those pins.
Check [the cutover request](EXT_REQUESTS.md#pico-jcvm-cutover-20261130--github-and-workspace-rename)
if a new recursive checkout cannot fetch the pinned commits. The legacy
STM32CubeF4 dependency is outside the Pico 2 build. Maven uses
`.local-toolchain/m2`. See [the dated bring-up notes](archive/2026-12-01-task-dispositions.md#superseded-bring-up-notes)
for the early smoke and converter history.

Maven 3.10.0 archive SHA-512:
`908b1501bfb420bf7c8affb855534a9c407fd6099367bfb9f2f2dcb8e9799102bffb84518cde74c679bd76870247c6528683abdd620581bffa90f95d92d175aa`.
Temurin JDK 8u504 archive SHA-256:
`9c70e102f527ac674ac2fe9c7d47b9a04e2d19842ba5ab8e9b33f368bbadfaea`.

## Supplied Java Card converters for test fixtures

Repository-owned applet fixture builders resolve `toolchain.jc305` and
`toolchain.ant-javacard` through `tools/fixture-path`. This workspace has the
supplied kit and Ant adapter provisioned under `.local-toolchain/java-card/provided/`.
They are ignored build dependencies, separate from immutable external CAPs.
The original kit remains in the migration backup documented in
[testing-data migration](../docs/testing-data-migration.md); restore those two named paths there when
provisioning a fresh workspace. Neither external suite requires recompiling
or modifying its supplied CAPs.
