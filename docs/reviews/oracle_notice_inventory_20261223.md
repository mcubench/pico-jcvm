# Oracle / Sun notice inventory for the monorepo `main` (2026-12-23)

Read-only inventory supporting v0.4.2 decision 5 (redistribution of imported
API sources). It states facts and options. It is not a legal assessment.

Scope: every path from `git ls-files` on `main` at `34aa9212` (2,291 entries).
Gitlinks are listed, but their contents are not inspected. The search covered
`Copyright … Oracle|Sun Microsystems`, `Oracle and/or its affiliates`,
proprietary markers, `OTN`, jar manifests, CAP manifests and
`com/sun/javacard` classes inside jars. Most other "oracle" hits in docs and
tests are "test oracle" wording and are excluded.

## Repository and baseline facts

- `git remote -v`: `origin git@github.com:mcubench/pico-jcvm.git`. Its
  visibility was not checked (no network access). README links GitHub
  releases (`/releases/tag/v0.4`), which suggests a public repository.
- `v0.4.1` is an ancestor of `origin/main` (`036a7ef9`). Local `main` is 142
  first-parent commits ahead of `origin/main`. The import is merge `6db3779d`.
- In `v0.4.1`, the three components were **gitlinks** to `gavz/choupi-os@f12c5979`,
  `gavz/rommask@6736a0cd` and `gavz/javacard-api@ea7259be`. Those are the same
  pins that `choupi/SOURCES.md` lists as imported.
- Saved pre-monorepo copies are under `build/pre-monorepo-submodules/`.
  In `javacard-api`, the local `origin/master` is `d490faf` ("Initial commit.",
  Guillaume Bouffard, 2020-04-02). The pin `ea7259be` is 52 commits ahead of it
  (44 by `petrs`, 8 by `petrsagent`). The remote-tracking refs may be stale.
  This inventory **could not confirm offline** that `ea7259be` (or the
  `rommask`/`choupi-os` pins, 17 and 27 commits ahead of their local
  `origin/master`) is published on the public `gavz/*` forks.
- `d490faf` (the original ANSSI public commit) already contains **115** files
  with the `Oracle and/or its affiliates` header. `ea7259be` also has 115.
- The import keeps the API history with its original commit IDs (`SOURCES.md`).
  Pushing `main` therefore publishes all 53 API commits in this repository,
  including the 2020 snapshot with packages later removed (biometry, tlv,
  math, string, external).

## Group A — Java Card API sources with an Oracle header (the main item)

- Path: `choupi/javacard-sdk/javacard-api/src/{java,javacard,javacardx}/**/*.java`
- Count: **87** files (`java/io` 1, `java/lang` 12, `java/rmi` 2,
  `javacard/framework` 23, `javacard/framework/service` 8, `javacard/security` 30,
  `javacardx/{annotations 2, apdu 1, apdu/util 1, crypto 3, framework/util 2,
  framework/util/intx 1, security 1}`).
- Notice (identical in all 87):
  ```
  * Java Card 3.0.5 API
  * url: https://docs.oracle.com/javacard/3.0.5/index.html
  * Copyright (C) 2020, Oracle and/or its affiliates. All rights reserved.
  ```
  The javadoc text follows the Oracle 3.0.5 API documentation, for example
  `java/lang/Object.java`. Method bodies are the ANSSI/Choupi implementation
  and later local changes.
- Origin: ANSSI Choupi `javacard-api` (`d490faf`, 2020), then the `gavz` fork
  at `ea7259be`. Compared with the saved `ea7259be` checkout, 99 of the 128
  `src` files are byte-identical. 21 are modified by the INV-03 native-only
  work, including `APDU`, `AID`, `Applet`, `JCSystem`, `OwnerPIN`, `Util`,
  `KeyBuilder`, `Signature`, `MessageDigest`, `RandomData`, `Cipher` and 3 GP
  files. 8 are new. Between `d490faf` and `ea7259be`, 21 Oracle-header files
  were already modified (40 files changed, +1310/−416 in `src/java*`).
- Role: API sources. `choupi/CMakeLists.txt:246-272` runs `ant -f
  javacard-api/build.xml`. Ant compiles them with the Oracle converter from
  `sdks/jc305u3_kit` into the export/JCA files that `rommask` turns into the
  ROM image. The compiled form is inside every released UF2, v0.4.1 included.
- Needed by build/tests: **yes**. `tools/build`, `tools/build-pc`,
  `tools/doctor`, `tools/test-apdu-util` and `tools/rommask-source-hash`
  reference them, and `tools/build:106` hashes `javacard-api/src`.
- Previously published: the 115-file 2020 version is in the original ANSSI
  public repository. The `ea7259be` versions appeared in this project only as
  a gitlink pin, not as content. Whether they are public on `gavz/javacard-api`
  is unverified (see above).

## Group B — API sources without an Oracle header but derived from Oracle SDK data

- Paths: `javacard/security/{AlgorithmParameterSpec,NamedParameterSpec,NativeKey}.java`,
  `javacardx/crypto/kem/*.java` (5), `javacardx/security/pqc/*.java` (11).
  Count: **19**. There is no copyright header.
- Evidence: `NamedParameterSpec.java` says "constants from the SDK 26.1 preview
  export file". `build.xml:215` says "AID, version and export tokens follow the
  SDK 26.1 preview export file". `tools/check-pqc-api-tokens.py` reads
  `api_export_files_preview` from the Oracle SDK `lib/tools.jar` (not
  tracked). The class, method and constant names reproduce the Java Card 3.2
  preview API.
- Origin: written in this project (`petrsagent`, from 2026-11-24) in the `gavz`
  fork. Role: ROM API sources (PQC). Needed: yes.
- Previously published: not as content in this repository. They were only
  reachable through the `ea7259be` pin.

## Group C — files with no Oracle content in the same trees

- `javacard-api/src/org/globalplatform/*` (16) and `src/pico/jcvm/*` (2) have no
  Oracle notice. The README places the GP API under MIT. The 6
  `PackagePlaceholder.java` files are project-authored (INV-03).
- `choupi/javacard-sdk/rommask/**` (263 files) carries only the ANSSI MIT header
  (`Copyright (C) 2020 National Cybersecurity Agency of France`, 257+58 hits).
  It has no Oracle notice.
- `choupi/os/**` (74 files) has the ANSSI MIT header only.

## Group D — test-harness copies of Oracle-header code (already in v0.4.1)

- `tools/java-support/OwnerPINx{Base,Impl,WithPredecrementImpl}.java`, **3**
  files. Header: `Java Card 3.0.5 API implementation support. Copyright (C) 2020,
  Oracle and/or its affiliates.` Used by `choupi/CMakeLists.txt` and
  `tools/javacard-support.py`. They were in `v0.4.1`, so this is **not new
  exposure**.

## Group E — Sun Java Card kit jars in test fixtures (already in v0.4.1)

- `tests/fixtures/external/{javacard-api/provided-20261107,jcalgtest/1.8.4}/client/lib/apduio.jar`
  (2 identical copies, sha256 `eeb8ee7f…`, 40 `com/sun/javacard` classes) and
  `…/lib/jctasks.jar` (2 copies, `5162a26d…`, 20 `com/sun/javacard` classes).
  Manifest: `Specification-Title: Java Card(TM) Application Programming
  Interface`, `Implementation-Vendor: Sun Microsystems Inc`, version 2.2 r1.1.
  They are Sun Java Card Development Kit 2.2.x jars bundled with the
  JCAlgTest client distribution.
- Role: runtime libraries of the JCAlgTest / API-test Java clients. The Windows
  packagers dereference `client/lib`
  (`tools/package-{asymm-symm,symm-crypto}-windows-test:52-54`).
- Other jars in the same `lib/` folders are not Oracle code: `jcardsim-3.0.6.0`
  (Apache LICENSE inside, with its own `javacard.framework` reimplementation),
  JNA, jcommander and intarsys `is-*`. `ECTesterReader-dist.jar` bundles jcardsim
  and Apache Commons, with LICENSE/NOTICE inside. `gp.jar` is GlobalPlatformPro.
  None of the 9 `AlgTestJClient*.jar` contain `com/sun/javacard` classes.
- In `v0.4.1`: **yes**, all of them. No `.jar`, `.cap` or `.exp` is new since
  v0.4.1.

## Group F — CAP fixtures produced with Oracle/Sun converters (already in v0.4.1)

- 55 tracked `*.cap` files: 48 under `tests/fixtures/external/javacard-api/provided-20261107/caps`,
  4 JCAlgTest CAPs, ECTester, `gp-dap` Empty and `pqc_applet`. Their manifests say
  `Java-Card-Converter-Provider: Oracle Corporation` (v3.0.3/3.0.4/3.0.5/v26.1)
  or `Sun Microsystems Inc.` (1.3). They are converter output of third-party
  or project applets, not Oracle source. They carry no Oracle notice. No `.exp`
  or `.jca` files are tracked anywhere.
- Role: test fixtures (immutable pairs, `tests/fixtures/manifest.json`). All
  were in v0.4.1.

## Gitlinks (contents not redistributed as files; listed for completeness)

| Gitlink | URL | Pin | Note |
| --- | --- | --- | --- |
| `choupi/javacard-sdk/javacard-api/sdks` | martinpaljak/oracle_javacard_sdks | `282c7f51` | Oracle JC kits jc211…jc310b43 (checkout has `jc305u3_kit` used by the build). It was a nested submodule of the API repo before. Now it is a direct submodule of this repo. |
| `choupi/javacard-sdk/rommask/capmap-free` | pancanaka/capmap-free | `c94b09a1` | not Oracle |
| `choupi/os/STM32CubeF4` | STMicroelectronics/STM32CubeF4 | `5d01400a` | ST licence, `update = none` |

The SDK 26.1 preview kit (the source of Group B tokens) is not tracked or
referenced by a gitlink. It is a local toolchain input.

## License files and key terms

- `LICENSE` (root): MIT, `Copyright (c) 2026 Petr Svenda`.
- `choupi/LICENSE`, `choupi/os/LICENSE`, `choupi/javacard-sdk/rommask/LICENSE.txt`,
  `choupi/javacard-sdk/javacard-api/LICENSE.txt`: MIT, `Copyright (c) 2020,
  National Cybersecurity Agency of France (ANSSI)`. "Permission is hereby
  granted … to use, copy, modify, merge, publish, distribute … subject to …
  The above copyright notice and this permission notice shall be included in
  all copies".
- `choupi/javacard-sdk/javacard-api/README.md` § Copyright and license:
  "This software is licensed under both MIT and Oracle OTN licenses: The Global
  Platform API and the Java Card Starter is under MIT licence … The Java Card
  technology is Copyright by Oracle (C). More information about Oracle license
  upon their OTN License
  (https://www.oracle.com/a/tech/docs/javacard-otn-license-1.4.19.html). This
  API must be used regarding this license." The OTN licence text itself is not
  in the repo and was not fetched.
- `choupi/SOURCES.md`: "The API notes refer to Oracle OTN terms for Java Card
  technology. Review those terms before redistribution."
- `third_party/*/LICENSE` (mlkem-native, mldsa-native, c-fn-dsa, c-fn-dsa-alt)
  contain no Oracle content.

## Summary table

| Group | Paths | Files | Oracle/Sun marker | Needed | In v0.4.1 tree |
| --- | --- | --- | --- | --- | --- |
| A | javacard-api `src/java*/**` | 87 | `Copyright (C) 2020, Oracle and/or its affiliates` | build (ROM) | no (gitlink only) |
| B | javacard-api PQC/KEM/NamedParameterSpec | 19 | none; tokens from Oracle SDK 26.1 preview exports | build (ROM) | no (gitlink only) |
| — | javacard-api README/LICENSE/build.xml | 3 | README cites Oracle OTN licence | docs/build | no (gitlink only) |
| C | GP/pico API, rommask, os | 18+263+74 | none (ANSSI MIT) | build | no (gitlink only) |
| D | `tools/java-support/OwnerPINx*.java` | 3 | Oracle header | build/tests | **yes** |
| E | `apduio.jar`, `jctasks.jar` ×2 | 4 | Sun JC kit 2.2 manifest | test clients | **yes** |
| F | `*.cap` | 55 | Oracle/Sun converter in manifest | test fixtures | **yes** |
| gitlink | `javacard-api/sdks` | 1 | Oracle kits (external) | build | no (was nested) |
| history | API commits from `d490faf` on | 53 commits | 115 Oracle-header files per snapshot | — | no |

**New exposure compared with the v0.4.1 public tree:** Group A (87 files),
Group B (19), the API README/LICENSE/build.xml, and the full imported API
history (including the 2020 snapshot). The `sdks` gitlink moved up from a
nested submodule to a top-level gitlink. Groups D, E and F are unchanged
since v0.4.1. The rommask/os imports have no Oracle markers. The 2020 Oracle-header
API files were already public in ANSSI's original repository. Public
availability of the `ea7259be` modifications on `gavz/javacard-api` is
unverified.

## Options for the user

1. **Keep as is (push the monorepo).** Simplest. The build stays
   self-contained and editable in one tree. The trade-off is that this
   repository becomes a direct redistributor of 87 Oracle-header files, their
   history, and 19 files derived from SDK 26.1 preview exports. This relies on
   the OTN terms the API README cites, which nobody has reviewed here.
2. **Move `javacard-api` back to a submodule (keep rommask/os in-tree).** The
   push looks like v0.4.1 for this component, with the same gitlink pattern as
   before. INV-03 edits then go to the `gavz/javacard-api` fork, which already
   holds `ea7259be`, and that fork must be pushed. The trade-off is losing
   single-tree edits and needing a rewrite of `6db3779d` (or a new history), because
   the API history is already in `main`. That rewrite is a destructive Git
   operation and needs explicit authorization.
3. **Replace the Oracle-header stubs with clean-room stubs.** Remove the Oracle
   javadoc and headers, and keep only signatures, constants and the
   ANSSI/project method bodies with an MIT header. The trade-off is effort
   across about 106 files. Signatures and constants still reproduce the API.
   Past history still contains the originals unless it is rewritten (see 2),
   and a rewrite or a squashed import is needed for a clean public history.
4. **Keep in-tree but hold `main` unpublished.** Publish only release
   binaries and notes for v0.4.2 until the OTN review is done. No code churn,
   but `origin/main` diverges further (already 142 commits), and the v0.4.2
   source tag is unavailable publicly in the meantime.
   Independently of 1–4, Groups D/E (Sun `apduio.jar`/`jctasks.jar`,
   `OwnerPINx*` headers) were already public in v0.4.1. They could be
   reviewed in the same pass, for example by fetching the jars at setup
   instead of committing them.
