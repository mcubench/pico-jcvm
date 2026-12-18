# Assessment of the Mythos 5.2 architecture review (2026-12-16)

Independent assessment of `docs/architecture_review_mythos52_20261216.md`
(called **the review** below). Reviewer: Claude Opus 5.5, 2026-12-17.

The review read only `docs/FUNCTIONAL_ARCHITECTURE.md` (FA) and
`docs/SECURITY_ARCHITECTURE.md` (SA) and followed no source pointer. This
assessment does the opposite. It tests the review's findings against the
source, the pinned Pico SDK and the built ARM image. It judges each finding
on whether the firmware confirms it, not on how well it reads.

The companion assessment `..._astrareview.md` was not read before this
one was written, so the two are independent.

## 1. Basis

| Item | Value |
|---|---|
| Repository HEAD | `01c5611c` |
| Review baseline | `a5346cd5`. Since then the only source change is the F-01 fix `d682f2e9` (`bc_return.cpp`, `jni.cpp`, `main.cpp`), which does not affect any check below |
| FA / SA SHA-256 | `bd4a93af…` / `cf7eef2c…`. Both match the review's section 2 |
| SDK | `.local-toolchain/sdk` (pinned TinyUSB, `pico_rand`, `pico_usb_reset`) |
| Image inspected | `build/arm/pico2_choupi.elf`, built from HEAD: `profile=baseline`, `mode=normal`, telemetry, profiling and test hooks OFF. UF2 SHA-256 `a9b845eb…8217` |

**Method.** Each finding below was checked by reading the code at the
cited location. Symbol and stack-frame figures come from `arm-none-eabi-nm`
and `objdump` on the image above. Three read-only search agents answered
bounded questions (interpreter typing, opcode tables, storage and GP). Every
agent result used here was then spot-checked directly at the cited lines.

**Not done.** No build, no test run, no hardware or PC/SC access, and no
change to `security/requirements.yaml`. Every claim about runtime behaviour
is derived from reading code. Where a consequence still needs a test, it is
labelled **suspected**.

## 2. Overall judgment

**The review is good. Its priorities are mostly right, and it is too
cautious exactly where source access was cheap.** It read two documents
carefully, kept to its evidence and labelled its hypotheses. Its
cross-document checks (X01–X27) and arithmetic (section 8.2) are accurate
wherever I checked them. Its five "would be S1 if confirmed" hypotheses
were the right questions to ask.

Checked against the code, those hypotheses split cleanly:

| Hypothesis | Outcome in source |
|---|---|
| AR-DG-06 host-reachable BOOTSEL | **Confirmed.** Present in every normal build |
| AR-DG-05 bus reset during a running command | **Confirmed, and worse than the review guessed.** VM state is torn down under the running interpreter |
| AR-UA-02 native stack | **Confirmed, and worse.** One frame alone exceeds the linked stack |
| AR-DG-02 ROM-object fields | **Refuted.** An explicit runtime rule (CAPIN-05) blocks access |
| AR-UA-03 root completeness | Not settled here. No new evidence either way |

Several of the review's lower-rated points are also confirmed in code
(AR-DD-03, AR-DD-06, AR-DD-07, AR-DD-11, AR-TO-02, AR-TO-03, AR-DG-07).
Two are resolved in the other direction (AR-DG-04, AR-DD-04), and one
review-level claim is overstated (AR-DG-01).

**What the review misses.** It never measured or asked for native frame
sizes, so it underrates stack exhaustion. It does not see that the
interpreter loop itself, not only native code, services USB. That is what
makes bus-reset teardown reachable during plain bytecode execution. It
also does not notice the static jsr/ret check or the package-method
resolver weakness, which are in the source but not in either document.
None of these could be found without source access, which the review
disclosed openly.

## 3. Finding-by-finding verification

Verdicts: **Confirmed** (the code behaves as the review feared),
**Confirmed+** (confirmed, and the consequence is larger), **Partly**,
**Refuted** (the code already prevents it), **Resolved** (the code
settles an open question without making it a defect), **Not checked**.

### 3.1 The review's S2 findings and top ten

| Finding | Verdict | Evidence | Assessment |
|---|---|---|---|
| AR-DG-06 CDC and reset interface | **Confirmed** | `CMakeLists.txt:290-294` sets `PICO_ENABLE_USB_RESET_VIA_VENDOR_INTERFACE=1` unconditionally, and `ccid_device.cpp:90,1778` registers `usb_reset_interface_driver` with string "Pico2 BOOTSEL Reset". `choupi_pico2.cpp:219-225` honours a 1200-baud line coding on CDC by calling `reset_usb_boot(0,0)` at the next cooperative point (`:78-81`, `:426-428`). The normal-mode ELF contains `rom_reset_usb_boot_extra` and `usb_reset_interface_*` | Any program on the host can reboot the token into the ROM bootloader with no physical act. From there, flash can be read or rewritten, including SCP03 keys and applet data. AGENTS.md and RELEASE_NOTES_v0.4 place "BOOTSEL" out of scope as a *physical* residual risk, and SA §6 says the same. Neither covers a software path. This is a scope decision for the owner (section 6), not a fix an agent should make. The review's severity (S2) is right |
| AR-DG-05 bus reset during an operation | **Confirmed+** | See N-01 | The review asked whether `driver_reset` touches VM state. It does: it calls `choupi_vm_clear_selected_applet()` (`ccid_device.cpp:1555`). It can also run inside a running command, including pure bytecode loops, not only native operations |
| AR-DG-04 USB context contradiction | **Resolved, FA right** | `CMakeLists.txt:441-442` sets `PICO_STDIO_USB_ENABLE_IRQ_BACKGROUND_TASK=0`, so the SDK's `stdio_usb_init` installs no worker IRQ (SDK `stdio_usb.c:216-234`). All `tud_task_budgeted` calls come from the main loop or cooperative progress | SA §3 L43 and §11 L302 are wrong. They repeat a stale source comment at `ccid_device.cpp:1752-1754` ("TinyUSB invokes this class callback from its low-priority USB worker IRQ"). Fix the SA and the comment. The real concurrency issue is re-entrancy (N-01), not interrupts |
| AR-UA-02 native stack | **Confirmed+** | See N-02 | Measured frames: `bc_invokeinterface` 3,564 B, `processRemoteInvoke` 2,628 B and `Interpretor` constructors 2,036 B, against a linked stack of 2,048 B. Cross-context shareable calls recurse on the C stack with no depth bound |
| AR-DG-02 ROM-object fields | **Refuted** | `bc_object_field.cpp:157-165` (CAPIN-05): if the executing package is dynamic and the declaring class is not, the access throws `SecurityException`. Every `getfield`/`putfield` form, including `_w` and `_this`, goes through this resolver. Internal tokens are also bounded at load (`cap_load.cpp:783-791`) | A real control the SA does not describe. Downgrade to a documentation gap at S4: add CAPIN-05 to SA §9 E |
| AR-DG-01 / AR-UA-08 tag closure | **Partly** | Instance fields carry per-slot `FieldType` tags, checked on every get and set (`jc_instance.cpp:81-92`, `:546-640`, `:747-950`). Statics are split into reference and primitive regions (`jc_static.cpp:39-69`). Array accessors check the element type (`jc_array.cpp:545-556`, `:691-695`, `:1047-1053`). `pop_Reference` checks kind (`stack.cpp:469-484`) | The review's central worry, that a short written to a field or static could be read back as a reference, is answered in code for all three storage classes. What remains true is the documentation point: SA never states this as the boundary, and AR-UA-08 (thin test evidence) still stands. Without a Descriptor, slot kinds are first-write-wins, and `putfield_a null` resets a slot to `UNINITIALIZED` (`jc_instance.cpp:886`). That gives inconsistent numbers but no forged reference. Rating: S3 documentation and test gap, no longer S2 |
| AR-DD-07 opcode tables | **Confirmed** | Width: `src/cap_instruction_boundaries.hpp:45-133`. Dispatch: `bytecode_values.hpp:288` and `Bytecodes::decode`, with handlers reading their own operands. No test compares them (`tests/unit/cap_instruction_boundaries_test.cpp` tests widths alone). Spot check of 20 opcodes, switches included: **no mismatch**. `bc_jsr`/`bc_ret` (`bc_branching.cpp:905-970`) have no dynamic-package refusal, and `ret` does no boundary check on the restored PC | Correct as a brittleness finding. No live defect was found. The one-table refactor (AR-IM-06) is sound. The runtime refusal of jsr/ret for dynamic packages is cheap and should come first |
| AR-UA-01 ledger "pass" for 001/002 | **Agree** | Not re-examined in code | Sound reasoning from SA's own definitions. Status is set by the user or an independent reviewer, so this is advice to them |
| AR-UA-04 RNG source | **Confirmed, already tracked** | `native_selftest_state.hpp:46-77`: `fillRandom` and `randomBytes` use `platformWord()`, which is `get_rand_32()`. Users include EC and RSA key generation (`native_ec_keypair.cpp:84-94,228,392`), PQC (`native_pqc.cpp:149`) and SCP03 card challenges (`scp03.cpp:299`). The conditioned TRNG plus CTR_DRBG path (`native_random.cpp:160-245`) serves only `RandomData` objects | Already a failing requirement in `security/requirements.yaml` (open finding #11/C). New detail: the comment at `native_selftest_state.hpp:45`, "Only the RNG health check and the KATs read it", is false and should be corrected. `pico_rand` mixes fresh TRNG and ROSC samples into a 128-bit xoroshiro128** state on each call (SDK `rand.c:343-356`). Whether that is acceptable for key generation is the open owner question; the review is right to rate it S2 |
| AR-DG-03 tag namespace | **Partly** | Applet tags use file types 0x01, 0x02 and 0x03 with package IDs 0–63 (`choupi/os/src/filename.rs:127-180`). Firmware records reuse type 0x02 with package byte 0xFE (SCP03 keys, marker and failure counter, `scp03.cpp:29-39`) or 0xFF (lifecycle and install journal, `cap_load.cpp:169-231`). Alias records are written only by firmware. `read_persistent_alias_target` checks length, not prefix (`flashmemory.cpp:547-557`) | No path from applet data to a firmware tag was found. The separation is a convention (a package byte outside 0–63), not a typed namespace. Add a prefix check on alias targets as defence in depth, and document the grammar. S3 rather than S2 |
| AR-DG-07 reserve for firmware records | **Confirmed** | `append_overlay` refuses on `payload_capacity` with no firmware exemption (`pico_filesystem.cpp:2115-2118`). An in-place rewrite of the same size needs no new bytes (`:2103-2104`). The formula constants: 4,096 is the header sector and 1,024 is the 8,192-bit occupancy bitmap (`:54-55`, `:90`, `:100-111`) | The first-ever SCP03 failure charge and every DELETE (new lifecycle tags) can fail on a store an applet has filled. Once the GPFAIL record exists it is never erased, only rewritten in place. AR-IM-10 is justified |
| AR-DD-01, -02, -03 registry and recovery | **Confirmed (03 checked in detail)** | `cap_store.cpp:449-453` skips a slot with bad headers or a bad code CRC exactly as it skips an empty one (`cached_codes` stays null). `gp_lifecycle_recovery.hpp:27-29` then runs `clear_and_disable_package` for an enabled package with no code, which erases its persistent state (`gp_lifecycle_recovery.cpp:24-40`) | AR-DD-03 is exactly right. One flipped bit in a code slot silently erases that package's applet data at the next power-on. The same null test feeds the `fs_init` "CAP present without snapshot" guard (`pico_filesystem.cpp:3017-3035`), so a CRC-failed slot is invisible to that guard too. I would rate AR-DD-03 S2, not S3, because it destroys user data without warning |

### 3.2 Other findings checked

| Finding | Verdict | Evidence and comment |
|---|---|---|
| AR-DD-04 per-event termination | **Partly, overstated** | Power-on, power-off and bus reset all call the same `choupi_vm_clear_selected_applet()` (`ccid_device.cpp:779,792,1555`). It clears CLEAR_ON_RESET and CLEAR_ON_DESELECT transient arrays, shareable session state, OneShot slots and the applet transaction (`main.cpp:2163-2198`). The real per-event differences are the manager response queue and `restoreInstalled`. The review's concern that "neither document says bus reset clears transient arrays" is a documentation gap; the code does clear them. The real hazard in this area is N-01, not divergence between handlers |
| AR-DD-06 `fs_sync` no-op in a transaction | **Confirmed** | `pico_filesystem.cpp:3041-3042` returns `FS_STATUS_OK` when a persistent write transaction is active. `fs_commit_tag` (`:3061-3115`) is the durable alternative |
| AR-DD-11 PUT KEY marker | **Confirmed** | Keys use `fs_write_committed` (`scp03.cpp:615`). The marker uses a separate `fs_write` plus `(void)fs_commit_tag` (`:621-632`), and failure keeps `9000`. The review's chain analysis (W06/W07) holds: the factory key cannot return because the failure count blocks authentication first |
| AR-DD-17 cancellation and watchdog | **Resolved** | The interpreter feeds the watchdog and services USB every 4,096 instructions (`interpretor.cpp:546-551` calls `choupi_vm_cooperative_progress`, which calls `watchdog_update`, `choupi_pico2.cpp:62-82`). The review's either-or is therefore settled: an applet loop can hold the card for the full 3,600 s budget. Severity S3 is right |
| AR-DG-16 boot failure | **Confirmed+** | `choupi_pico2.cpp:371-376` spins in `tight_loop_contents()` without servicing USB. CCID, CDC and the reset interface all stop, so recovery needs the physical BOOTSEL button and the `TEST:FAIL` line probably never reaches the host. The proposed "minimal health reader" would also restore software reflash |
| AR-TO-02 record granularity | **Confirmed** | `writePersistentArrayRange` rewrites the whole record (`flashmemory.cpp:3143-3148`). Non-atomic range writes mark the file dirty, and `pack_journal_group` journals the full record (`pico_filesystem.cpp:643-658`). One byte stored into a 2 KiB persistent array therefore journals 2 KiB. The measurement the review asks for is still worth recording under the AGENTS.md persistence rule |
| AR-TO-03 lockout | **Confirmed** | No unblock command exists. `store_auth_failures(0)` runs only after a successful authentication (`scp03.cpp:409`). Recovery means erasing the filesystem region. The review's "reflash presumably recovers" is right only for an empty-card UF2 that clears storage; a development `cycle` preserves storage |
| AR-UA-10 package-visible ROM members | **Partly, new issue found** | External references with a package-method token are refused at load (`cap_constant_pool_validation.hpp:47-52`). At run time, `Class_Handler::getPackageMethodOffset` (`jc_class.cpp:575-610`) climbs the superclass chain into another package whenever the token is below `package_method_table_base` or the table entry is `0xFFFF`. It never checks that the method it finds belongs to the caller's package. Load-time checks bound only the offsets (`cap_load.cpp:702-714`). See N-03 |
| AR-ST-04 bridge closed twice | **Confirmed** | Admission excludes 0xFE/0xFF (`cap_instruction_boundaries.hpp:132`). `bc_impdep1` and `bc_impdep2` refuse dynamic packages (`bc_others.cpp:89-101,147-162`) using the executing frame's package (`context.cpp:632-635`), not the selected applet. The strength is real |
| X12 dispatch surface by profile | Plausible | Not re-checked |
| Section 8.2 arithmetic | **Agree where checked** | ELF: `__bss_end__` 0x20058E10, `__StackLimit`/`__HeapLimit` 0x20080000, `__StackBottom`–`__StackTop` 0x20081800–0x20082000. It also shows `.scratch_x` and `.scratch_y` are empty and core-1 stack is zero-length (`__StackOneBottom` = `__StackOneTop` = 0x20081000). So 6 KiB of unused SRAM sits under the linked stack, as the review's counter-evidence guessed |

## 4. Issues the review missed

Each item gives what was observed, what is suspected, and the test that
would settle it. AGENTS.md requires a requirement ID and a failing
regression before any fix, and leaves status to the independent reviewer
or user. Nothing here changes a ledger status.

### N-01 Bus reset tears down VM state under a running command (INV-14, INV-13; CCID-12)

**Observed.**

1. TinyUSB handles `DCD_EVENT_BUS_RESET` inside `tud_task` by calling every
   class driver's `reset` (SDK `usbd.c:546-551,604-606`).
2. The CCID driver's `reset` is `driver_reset` (`ccid_device.cpp:1554-1585`).
   It calls `choupi_vm_clear_selected_applet()`, which does the following
   (`main.cpp:2163-2198`):
   - calls `OneShotNative::releaseAll()`
   - calls `abortAppletWriteTransaction()`
   - calls `clearShareableSessionState()`
   - clears CLEAR_ON_RESET and CLEAR_ON_DESELECT transient arrays in every context
3. `driver_reset` also wipes `rx_buffer` and `tx_buffer` and sets
   `native_operation_active = false`.
4. `tud_task_budgeted` runs inside a command. The interpreter calls
   `choupi_vm_cooperative_progress()` every 4,096 bytecodes
   (`interpretor.cpp:549`). Long native operations and every native API
   return call it too (`bc_others.cpp:125`, `choupi_pico2.cpp:83-97`).
   Through `service_ccid_native_progress` this calls `service_usb()` at
   least once a second while `native_operation_active` is set, which covers
   the whole of an ordinary applet command (`ccid_progress_flow.hpp:95-118`).

**Suspected consequence.** A host, or a hub, that resets the bus while an
applet is inside `JCSystem.beginTransaction()` aborts and rolls back the
writes made so far. The applet keeps running with no transaction open, so
its later writes become ordinary persistent writes. The post-command
`fs_sync` may then publish the second half of the "transaction" without
the first. That is a torn transaction, against INV-14 and the AGENTS.md
rule that "Transactional updates are all-or-nothing".

The same timing clears transient arrays and shareable session state under
the running code. That is probably memory-safe, because arrays stay
allocated and OneShot slots are static. It can still break applet logic
that relies on CLEAR_ON_RESET data staying fixed during one command.

Real power loss is safe, because the process stops. The hazard is a bus
reset that lets execution continue.

**Settle with.** A VPCD or host regression that injects `driver_reset` (or
its VM half) from the progress hook while an applet sits between
`beginTransaction` and `commitTransaction`. It then checks that neither
half persists, or that both do. Expected to fail today.

**Direction.** This is AR-IM-03 in its precise form. Callbacks that run
inside the progress hook must only set a "terminate session" flag. The
budget check makes the running command unwind. The clear runs at the
main-loop safe point. Severity: S1 candidate if the regression confirms
it.

### N-02 Native stack frames exceed the linked stack; shareable nesting is unbounded (INV-18, INV-19; RT-04)

**Observed.**

1. The linked main stack is 2,048 B (0x20081800–0x20082000). Measured
   `subw sp` frame sizes in the normal ELF:

   | Function | Stack frame |
   |---|---|
   | `Bytecodes::bc_invokeinterface` | 3,564 B |
   | `mlkem_poly_rej_uniform_x4` | 2,924 B |
   | `runtime_RuntimeBridge_processRemoteInvoke` | 2,628 B |
   | `mldsa65_poly_uniform_eta_4x` | 2,420 B |
   | `cap_store_mark_package_installed` | about 2,500 B |
   | two `Interpretor` constructors | 2,036 B each |

2. The cross-context shareable path builds an `Interpretor` on the C stack
   and calls `run()` (`bc_invoke.cpp:1440-1444`). It also holds
   `std::array<InterpretorInitialLocal, 255>` in the same frame
   (`:1408`; 12 B per element).
3. No interpreter-nesting counter exists. `ExecutionBudget::nesting_depth`
   shares the time budget only. The only bound is 64 frames per context's
   VM stack.

**Suspected consequence.** A single cross-context shareable call already
runs below `__StackBottom`. It works today only because the 6 KiB of empty
scratch SRAM below the stack absorbs it. Two applets that call each other
back and forth can nest far past that and descend into the top of the
malloc heap (`__HeapLimit` = 0x20080000). Nothing faults: there is no MPU
region and `MSPLIM` is not set. The result is silent corruption of heap
objects, potentially another applet's, which crosses the firewall
(RT-04).

The F-01 fix of 2026-12-17 (`d682f2e9`) shows that nested shareable calls
are already a live defect area. The review's W09 ("whether nesting
recurses on the native stack") pointed exactly here.

**Settle with.** A VPCD regression with two applets in ping-pong shareable
recursion. On ARM, a stack-painting high-water check, or simply setting
`MSPLIM` and watching for UsageFault.

**Direction.** Cortex-M33 has hardware stack-limit registers. Setting
`MSPLIM` to `__StackLimit` at boot is a one-line guard, cheaper than the
MPU region AR-IM-05 proposes. Also:

- add an explicit shareable nesting limit
- move the 3 KB `initial_locals` array off the stack, or size it to the
  method's actual argument count
- move the stack to a deliberately sized region (`PICO_STACK_SIZE`) with
  measured headroom

Severity: S1 candidate.

### N-03 Package-visible method resolution can fall through into a ROM superclass's package (INV-18, INV-19)

**Observed.** See AR-UA-10 above. A dynamic class whose superclass is a
ROM class can, by choosing `package_method_table_base` or using `0xFFFF`
entries, have an internal package-method `invokevirtual` resolve to a
package-visible method of the ROM superclass. CAPIN-06
(`bc_invoke.cpp:546-584`) checks only receiver assignability.

**Not established.** Whether any extendable ROM class (such as `Applet`)
has a non-empty package virtual-method table. If none does, this is not
exploitable today but becomes so as ROM grows.

**Settle with.** List the package-method tables of extendable ROM classes.
Build a crafted CAP whose class has base > token, run it on VPCD, and
expect `SecurityException`. **Direction:** in the resolver, refuse to
cross into a different package when climbing for a package-visible token,
because Java package-private methods never resolve across packages.

### N-04 Smaller items

- **Stale comments that mislead reviewers:**
  - `ccid_device.cpp:1752-1754` says the callback runs in a worker IRQ, which is the source of the AR-DG-04 contradiction.
  - `native_selftest_state.hpp:45` says the platform source feeds only tests (AR-UA-04).
  - `jc_static.cpp:81-83` says execution without a Descriptor is rejected, but `jc_method.cpp:536-548` falls back to inferred bounds.
- **Runtime branch check cost.** `is_instruction_start` re-decodes from the
  method start on every dynamic-package branch
  (`cap_instruction_boundaries.hpp:135-148`), so each branch costs time
  linear in method size. Admission already builds a bitmap. Caching it
  per method would remove that cost, and it bears on the review's
  unmeasured dispatch cost (F7).
- **Normal-build boot output.** `TEST:FAIL choupi_fs_init` and `FAULT
  selftest alg=… disabled` print in normal mode. That is probably
  intentional acceptance output, but check it against INV-24 ("Non-diagnostic
  images contain no debug strings") and the diagnostics contract.

## 5. Assessment of ratings and priorities

**Ratings I would change.**

| Finding | Review | This assessment | Reason |
|---|---|---|---|
| AR-DG-05 (+ N-01) | S2 gap | S1 candidate, design deficiency | Mechanism confirmed in code. Only the transaction tear needs a test |
| AR-UA-02 (+ N-02) | S2 assumption | S1 candidate, design deficiency | Overflow of the linked stack is a measured fact. Unbounded nesting confirmed |
| AR-DG-06 | S2 gap | S2, confirmed design fact | Pending an owner scope decision |
| AR-DD-03 | S3 | S2 | Confirmed silent loss of applet data on one corrupted code slot |
| AR-DG-01 | S2 | S3 | Tags are enforced on fields, statics and arrays. What remains is documentation and tests |
| AR-DG-02 | S2 | S4 | CAPIN-05 blocks it. Documentation only |
| AR-DG-03 | S2 | S3 | Convention-based but no path found |
| AR-DG-04 | S2 | S4 | Documentation error, FA is right |
| AR-DD-04 | S3 | S4 | Handlers share one clear routine. Superseded by N-01 |

**Revised top five.**

1. N-01 / AR-DG-05: make bus reset and deinit set a flag only, and add the
   transaction-tear regression first.
2. N-02 / AR-UA-02: set `MSPLIM`, bound shareable nesting, and shrink the
   `bc_invokeinterface` frame.
3. AR-DG-06: owner decision on the host-reachable BOOTSEL paths in
   release images.
4. AR-DD-03: quarantine a CRC-failed slot instead of erasing its package
   state (AR-IM-08).
5. AR-DD-07 + N-03: refuse jsr/ret at run time for dynamic packages, add
   the per-opcode width test, and close package-method fall-through.

The review's order (isolation boundary first) was the right call from the
documents alone. Against the code, the isolation tags hold up better than
it feared, while the re-entrancy and stack hazards are worse.

## 6. Assessment of the improvement proposals

| Proposal | View |
|---|---|
| AR-IM-01 closure table and ill-typed corpus | **Keep, reduce scope.** The closure largely exists in code. Write it into SA §9 D1/E, including CAPIN-05, and build the corpus as regression evidence (AR-UA-08). Add a cell for package-method resolution (N-03) |
| AR-IM-02 remove reset paths from normal builds | **Owner decision.** `tools/flash` and the development cycle rely on software reset into BOOTSEL. AGENTS.md classes BOOTSEL as out-of-scope residual risk. Options: (a) keep it and state in SA §5–§6 and the release notes that any host program can reach BOOTSEL; (b) drop it from release UF2s only. Option (a) is the minimum. Do not change it without the user |
| AR-IM-03 single termination routine with flag | **Strongly agree.** It is the fix direction for N-01. The flag must be checked by the running interpreter, and the clear must run only at the main-loop safe point |
| AR-IM-04 recovery latch | Agree |
| AR-IM-05 MPU guard and XN | **Agree, prefer `MSPLIM` first.** It is one register write, faults precisely, and needs no MPU region planning. XN on data RAM is still worthwhile |
| AR-IM-06 one opcode table | Agree. Do the runtime jsr/ret refusal first, since it is a one-line change |
| AR-IM-07 registry into the filesystem | Agree on direction, low urgency. Large format change, and AR-IM-08 removes the worst consequence more cheaply |
| AR-IM-08 intent records, quarantine on CRC | **Raise to P1.** Confirmed data-loss path |
| AR-IM-09 PUT KEY grouping | Agree |
| AR-IM-10 firmware reserve | Agree. Confirmed need |
| AR-IM-11 `fs_sync` contract | Agree |
| AR-IM-13 default profile | Agree. `tools/build:9` confirms `support_profile=baseline` |
| AR-IM-14 single DRBG | Agree. Already the subject of open finding #11/C |
| AR-IM-17 refuse GCM without nonce | Agree, owner decision. `native_cipher.cpp:1136,1370` confirms the zero nonce |
| Others | No disagreement |

## 7. Invariant summary (as AGENTS.md requires)

| Invariant | Status from this assessment |
|---|---|
| INV-14 | **Suspected violation** (N-01, torn transaction via bus reset). Confirmed data loss on a corrupted code slot (AR-DD-03) |
| INV-18 / INV-19 | **Suspected violation** (N-02 stack overflow into the heap; N-03 cross-package method resolution). Tag discipline on fields, statics and arrays confirmed |
| INV-12 | Weakened: PUT KEY can return `9000` without a durable marker (AR-DD-11) |
| INV-13 | Clearing is common to all handlers, but its timing is unsafe (N-01) |
| INV-04 | RNG for keys is `pico_rand`, already tracked as failing (#11/C) |
| INV-24 | Normal build exposes a host-reachable BOOTSEL path; boot `TEST:`/`FAULT` lines need a check against the "no debug strings" rule |
| INV-28 | No reserve for firmware records (AR-DG-07) |

Related requirement entries: RT-04 (stack, `not-assessed`), CCID-12 (bus
reset, `not-assessed`), and the RNG entry carrying finding #11/C (`fail`).
N-01, N-02 and N-03 should be assigned requirement IDs and failing
regressions before any fix, according to the SEC_SPEC workflow.

## 8. Conclusion

As a documents-only review, the Mythos 5.2 review is careful and honest,
and it asked the right questions. Its main limitation is the one it
stated: it could not tell which hypotheses were real. Checked against
the source:

- two of its S2 hypotheses are real and worse than stated (bus-reset
  teardown, native stack)
- one is confirmed as a design fact awaiting an owner decision (BOOTSEL
  over USB)
- two are answered by controls the documents do not describe (ROM-field
  rule, field and static kind tags)
- several lower-rated findings are confirmed, with one (CRC-failed slot
  erasure) deserving a higher rating

The recommended next step is the two regressions for N-01 and N-02. Each
is small, and either could turn a suspected invariant violation into a
confirmed one.
