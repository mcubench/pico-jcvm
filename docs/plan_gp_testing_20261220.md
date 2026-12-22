# Cross-platform GlobalPlatform conformance testing, 2026-12-20

## Objective

Use the same Java runner and pinned GlobalPlatformPro 26.06.04 JAR on Linux and external Windows with Java 17 or newer. Preserve the Java 8 campaigns and their older JAR. Keep the level 00 firmware investigation separate.

## Functional matrix

- Discover the reader, SELECT the ISD, read card recognition and key information, run --info and check the initial --list.
- Install an unchanged CAP, check the package and selectable instance, SELECT it, uninstall and check the empty registry. Reinstall across levels. Exercise separate LOAD, instance creation where supported and explicit DELETE.
- Verify EXTERNAL AUTHENTICATE in GPPro traces for each protected operation.

| GPPro mode | Expected level |
| --- | --- |
| default, mac | 01 |
| clr | 00 rejected |
| enc | 03 |
| rmac | 11 |
| enc plus rmac | 13 |
| renc | 33 |

- Create, list, select and remove temporary DAPVerification and MandatedDAPVerification domains. Rotate only temporary SSD keys under encryption. Check SSD permissions and authentication.
- Test signed LOAD and INSTALL, missing and incorrect signatures, incorrect load-file hash and unchanged registry after refusal. Confirm unsigned installation works again after domain removal.
- Require an ISD-only final registry, unchanged ISD keys and no unexpected resets, timeouts or disconnects.

## Operation

Use a dedicated freshly flashed normal max_crypto empty card. Empty-card flashing destroys all installed data. Verify board identity, firmware provenance, fixture hashes and initial state. Never run permanent lockout or power-removal tests here.

- Linux uses tools/test-gppro-physical --chipid ID with host USB access and the 1.8.5 jc305 fixture.
- External Windows uses run-features.ps1 -Modes gp with 1.8.6 jc32. Support combined modes without duplicating ssd-dap.
- Extend PicoFeatureChecks, bound child processes, check actual response status words, stop dependent tests after failures and scope cleanup to test objects.
- Preserve per-step logs, CSV results, summary, health and serial evidence, timings, reader and chip identity, hashes and versions. Return Windows results as a ZIP even on failure.

## Separate investigation of level 00

GPPro exposes CLR. The firmware accepts only 01, 03, 11, 13 and 33. GP-02 requires at least C-MAC for management and C-DECRYPTION for key loading. Level 00 gives no per-command integrity protection. Successful level 00 management conflicts with GP-02. Keep enforcement unchanged and distinguish public plain SELECT and GET DATA from authenticated management. Track this decision separately in external requests and TODO.

## Validation

Run offline parser, timeout and result checks, then VPCD, a warning-free normal ARM build and physical Linux validation. Generate and verify the external package and collect Windows results. Record evidence and outstanding gaps separately. A missing platform run remains unverified.
