# Pico JCVM codebase evolution from Choupi to v0.4

**19 December 2026 · v0.4 · `6cc21a9b`**

Firmware grew from **9,654 to 57,291 lines of code (5.9×)**. The largest contribution came from extending the original VM files. By v0.4, tests and supporting infrastructure reached **99,391 lines**, or 1.73 lines per firmware line.

The [original port plan](../archive/plan.md) in the repository's first commit (`dd2ea547`, 9 October 2026) identifies [gavz/choupi at `fb49537`](https://github.com/gavz/choupi/tree/fb49537) as the starting point. The VM files entered local Git history incrementally. This comparison therefore uses the [pinned upstream archive](https://codeload.github.com/gavz/choupi/tar.gz/fb49537) as the baseline.

## 1. Overall evolution

| Category | Original Choupi | Pico JCVM v0.4 | Net growth | Factor |
|---|---:|---:|---:|---:|
| Firmware | 9,654 | 57,291 | +47,637 | 5.9× |
| Documentation | 156 | 100,971 | +100,815 | 647× |
| Tests and supporting code | 430 | 99,391 | +98,961 | 231× |
| **Total** | **10,240** | **257,653** | **+247,413** | **25.2×** |

The original port plan estimated about 20,000 lines of Choupi source. Counting physical lines includes extensive copyright headers, comments and whitespace. The firmware counts here exclude those lines.

## 2. Evolution across releases

All release dates are in 2026. Totals combine source lines and nonblank documentation lines.

| Version | Commit | Date | Firmware | Tests & tools | Documentation | Total |
|---|---|---|---:|---:|---:|---:|
| Choupi | `fb49537` | Baseline | 9,654 | 430 | 156 | 10,240 |
| v0.1 | `77cc73d3` | Nov 5 | 37,297 | 31,557 | 56,490 | 125,344 |
| v0.2 | `03506787` | Nov 24 | 48,760 | 52,988 | 63,515 | 165,263 |
| v0.3 | `c6445d7d` | Nov 29 | 52,258 | 56,661 | 66,034 | 174,953 |
| **v0.4** | `6cc21a9b` | Dec 19 | **57,291** | **99,391** | **100,971** | **257,653** |

### Firmware growth

```text
Choupi  █████                          9,654
v0.1    ███████████████████           37,297
v0.2    ████████████████████████      48,760
v0.3    ██████████████████████████    52,258
v0.4    █████████████████████████████ 57,291
```

### Tests and supporting infrastructure growth

```text
Choupi  ▏                                430
v0.1    █████████                       31,557
v0.2    ████████████████                52,988
v0.3    █████████████████               56,661
v0.4    ██████████████████████████████  99,391
```

## 3. How much original Choupi remains?

The comparison matches upstream firmware files to their current paths under `choupi/`, ignoring differences in line endings.

| Firmware component | Files | v0.4 LoC | Share |
|---|---:|---:|---:|
| Unchanged original Choupi files | 12 | 1,126 | 2.0% |
| Modified original Choupi files | 65 | 29,385 | 51.3% |
| New VM files | 63 | 13,784 | 24.1% |
| New Pico platform files | 46 | 12,996 | 22.7% |
| **Total** | **186** | **57,291** | **100%** |

Of the 77 shared upstream VM files, **65 changed (84.4%)**. Together, the shared files grew from 9,378 to 30,511 LoC. The 109 new files account for **46.7% of v0.4 firmware**.

The original STM32 entry point accounts for the remaining 276 LoC in the upstream baseline. Pico firmware uses its own platform entry point.

The unchanged-file share measures whole files. Modified files can still contain substantial original implementations. Percentages are rounded independently.

## 4. Where firmware growth happened

| Component | Choupi | v0.1 | v0.2 | v0.3 | v0.4 |
|---|---:|---:|---:|---:|---:|
| Original shared VM files | 9,378 | 22,037 | 26,889 | 27,622 | 30,511 |
| New VM files | — | 7,644 | 10,815 | 12,847 | 13,784 |
| Pico platform | — | 7,616 | 11,056 | 11,789 | 12,996 |
| Original STM32 entry point | 276 | — | — | — | — |
| **Total firmware** | **9,654** | **37,297** | **48,760** | **52,258** | **57,291** |

The original shared VM files gained **21,133 LoC**, the largest absolute increase. Of the 13,784 lines in new VM files, 10,714 are in `native_*` files covering Java Card APIs, cryptographic integration, key management and related runtime functionality.

## 5. Development phases

| Transition | Firmware added | Tests & tools added | Documentation added |
|---|---:|---:|---:|
| Choupi → v0.1 | +27,643 | +31,127 | +56,334 |
| v0.1 → v0.2 | +11,463 | +21,431 | +7,025 |
| v0.2 → v0.3 | +3,498 | +3,673 | +2,519 |
| v0.3 → v0.4 | +5,033 | +42,730 | +34,937 |

### Choupi → v0.1 — Initial implementation

This phase accounts for **58% of net firmware growth**. Work included the RP2350 ARM Cortex-M33 port, native Java Card APIs, interpreter and object model changes, persistent storage, transaction handling, USB CCID, GlobalPlatform card management, CAP installation and automated hardware and emulator testing.

### v0.1 → v0.2 — Functional expansion

[v0.2](../../RELEASE_NOTES_v0.2.md) expanded native cryptographic coverage, improved persistence efficiency and tightened CAP validation and firewall enforcement.

### v0.2 → v0.3 — Advanced functionality

[v0.3](../../RELEASE_NOTES_v0.3.md) introduced a Java Card 3.2 post-quantum preview, extended APDUs and additional SCP03 options. The counts exclude vendored ML-KEM and ML-DSA implementations.

### v0.3 → v0.4 — Security and maturity

[v0.4](../../RELEASE_NOTES_v0.4.md) added **8.5 lines of tests and supporting infrastructure per additional firmware line**. Work focused on applet isolation, reference lifetime, CAP admission, error recovery, security regressions and API completeness.

## 6. Testing investment

| Version | Tests & tools per firmware LoC |
|---|---:|
| Original Choupi | 0.04 |
| v0.1 | 0.85 |
| v0.2 | 1.09 |
| v0.3 | 1.08 |
| v0.4 | 1.73 |

Upstream's 430 supporting lines consisted of CMake build logic and a PC entry point. In v0.4, the category includes 75,289 lines of tests and local test fixtures, 19,961 lines of tools, 3,120 lines of host emulator and PC support, and 1,021 lines of build logic.

## 7. Documentation growth

| Documentation | Choupi | v0.1 | v0.2 | v0.3 | v0.4 |
|---|---:|---:|---:|---:|---:|
| General and technical documentation | 156 | 4,775 | 8,299 | 9,603 | 29,022 |
| Progress and agent history | — | 51,715 | 55,216 | 56,431 | 71,949 |
| **Total** | **156** | **56,490** | **63,515** | **66,034** | **100,971** |

Development records in `progress.md` and `.agent/` account for 71.3% of v0.4 documentation. Excluding them, general and technical documentation grew approximately **186×**.

## 8. Summary

Over 71 days from 9 October to 19 December 2026, the repository accumulated 4,685 commits. Pico JCVM retained Choupi's VM architecture while expanding the shared implementation and adding its own platform integration, native APIs, persistence, card management and validation infrastructure. The largest firmware increase came before v0.1. The largest increase in testing and supporting code came between v0.3 and v0.4.

## Methodology and limitations

- Used `cloc` 1.96 with duplicate suppression disabled against upstream `fb49537` and the four committed release tags. The v0.4 documentation count exceeds the earlier working-tree count by three lines because of uncommitted edits. This report itself falls outside the measured snapshot.
- Counted nonblank, noncomment code lines, including headers, runtime self-tests and conditional functionality across profiles. Counted nonblank Markdown and documentation HTML lines separately.
- Included shared VM code under `choupi/src/` and Pico firmware under `src/`. Classified PC-only code, the standalone board smoke test, local test applets, scripts and CMake as supporting code. Included the ROM-mask assembly template, PowerShell templates and GDB test script.
- Excluded external dependencies, submodule contents, vendored libraries, external test fixtures, binaries, build outputs, captured artifacts, patches and data files.
- Growth is the net difference between snapshots. It does not measure total editing effort, surviving original lines inside modified files, compiled firmware size, test coverage, correctness or security assurance.
