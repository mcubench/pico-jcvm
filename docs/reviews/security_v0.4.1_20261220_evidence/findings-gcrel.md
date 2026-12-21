# Independent review: foreign GC roots (6fe10a85) and v0.4.1 release-image hygiene

Reviewer: independent agent, 2026-12-20. HEAD `0944c227` (tree dirty only by untracked
`docs/prompts/security_review_v0.4.1_goal.md`). No firmware sources, requirements.yaml,
hardware, PC/SC, GPPro or `tools/build-pc` were touched. Scratch code:
`/home/agentdev/claude-tmp/claude-1006/s/879128953391/scratchpad/gcrel/`.

## Summary

| ID | Sev | Status | Mapping | One line |
|----|-----|--------|---------|----------|
| GCR-1 | Low-Med | CONFIRMED (host unit model) | INV-15, RES-17, SEC_INV_017 (availability); SEC_INV_005 is still met (fail closed) | The stale foreign root-return slot is never cleared after use, package DELETE or card reset. The per-context sweep before every GP DELETE ignores it, so the 6fe10a85 protection is bypassed and coordinated GC fails closed until the holding context runs again |
| GCR-2 | Low | SUSPECTED (unit-level only) | INV-15 "reachability-safe", SEC_INV_005, FW-08, SHR-09 | `collect_context_before_applet_delete` uses each context's own roots and skips every `visitRetainedRootsForPackage` root, including peer-heap static-root caches. In a unit model the swept handle is reused and the peer cache then aliases a different object |
| REL-1 | Info | CONFIRMED | INV-24, AGENTS "Development code and release review" | `METHOD:ABSTRACT` / `METHOD:ZERO_NARGS` debug `fprintf(stderr)` lines are in the normal UF2 (USB-CDC stdio is enabled). They predate v0.4, and `tools/test-no-debug-traces` does not list them |
| REL-2 | Info | CONFIRMED | GP-01 / INV-12, GP-05 | Each new SSD gets the same well-known `40..4F` keyset (disclosed in RELEASE_NOTES_v0.4.1.md:53). Until its owner runs PUT KEY, anyone with APDU access can take over the SSD or plant its DAP key. For a Mandated-DAP SSD this blocks every LOAD until the ISD deletes the SSD |
| REL-3 | Info | CONFIRMED | docs | `docs/diagnostics-migration-plan.md` `CHOUPI_SELFTEST_FAIL_MASK` lists 5 bits; the image now has 6 (`fndsa`=32) |

Hypotheses found sound are listed at the end.

---

## (A) Foreign GC roots, commit 6fe10a85

### What a "foreign root" is here

This is not a static field, an SIO proxy or a global array. It is the **saved top-level
return slot of a `Stack`**: `root_return_value`/`root_reference_return_owner`
(`choupi/src/stack.hpp:95-99`). `bc_areturn` writes it when the interpreter's root frame
returns a reference (`choupi/src/jc_bytecodes/bc_return.cpp:203-207`). The owner byte is
the package ID that owns the reference (`kCurrentReferenceOwner=0xFF`, `kGlobal=0xFE`,
packages are < 64). "Foreign" means the owner is another package. Typical case: an SIO
server returns a reference that it got from another package.

6fe10a85 adds one block to `Context::visitRetainedRootsForPackage`
(`choupi/src/context.cpp:185-192`). For every retained context, a root-return slot whose
owner equals the package being traced is visited as a root in **that package's** heap.
The context's own current, global and own-package root returns were already covered in
`visitRootReferences` (`context.cpp:1646-1652`).

**When it is cleared:**
- `push_Frame` on an empty stack, i.e. the next top-level interpretation on that context
  (`stack.cpp:165-171`);
- `unwind()` / `unwindToDepth(0)` (`stack.hpp:162-189`);
- an aborted transaction, through `on_applet_transaction_end`
  (`context.cpp:605-622`), which calls `nullReference` on every retained stack.

**When it is not cleared:**
- after the consumer reads it (`bc_invoke.cpp:1517-1540`, `main.cpp:2490-2500`);
- in `choupi_vm_forget_deleted_applet_contexts`, which clears foreign array/instance
  registries and proxies but not stack root returns (`main.cpp:2206-2266`);
- in `choupi_vm_clear_selected_applet`, on card reset (`main.cpp:2163-2198`);
- in `Context::clearShareableSessionState` (`context.cpp:906-911`).

### Answers to the questions

- **Can a committed foreign root keep an object alive across owners?** Yes, by design.
  It lasts until the holding context's next top-level run. The retention is bounded at
  one slot per context, RAM only, and gone after a reboot. A permanent leak is not
  possible, so this alone does not break the INV-15 plateau.
- **Can it carry a cross-context reference past owner deletion so a later applet reaches
  it (SEC_INV_001/002/005/008, INV-15/19)?** I found no path. The slot is read in three
  places only: `bc_invoke.cpp:1517` (SIO return), `main.cpp:2491` (SIO lookup) and
  `jni.cpp:1460-1584` (RMI). Each read comes right after a fresh `Interpretor::run()` on
  that stack and requires status 0x9000. A fresh top-level run clears the slot in
  `push_Frame`, and a nested run overwrites it on its root `areturn`. A failed run never
  reaches the consumers. The stale value can only affect GC root enumeration.
- **Does deletion stay reachability-safe?** For coordinated GC, yes. A dangling or
  out-of-range stale root makes `traceAndMark` set `complete=false`
  (`heap.cpp:1972-1994`), so nothing is deleted and INV-15's second bullet holds.
  Availability suffers instead (GCR-1). The per-context sweep in GCR-2 is not coordinated.
- **Aborted transaction:** covered. Abort nulls matching root returns in every retained
  stack. The commit's own test `abort_invalidates_explicit_foreign_root_return` checks
  this, and so does `abort_preserves_unrelated_root_return_with_same_handle`.
- **Root held in a transient array:** not applicable to this slot. Transient-array
  references are handled by `nullTransientReferences` and `nullAbortedForeignReferences`
  on abort.
- **Root to an object of a deleted package:** see GCR-1 scenario S3.

### Existing regression, run

```
$ ./tools/test-persistent-transaction        # own build dir build/tests/unit/persistent-transaction, host only
rc=0 ; 290 TEST:PASS ; TEST:SUMMARY fail=0
TEST:PASS committed_foreign_root_retains_target_during_gc
```
Log: `scratchpad/gcrel/ptx.log`. Not run: `tools/test-sio-cleanup-vpcd` (needs the
shared pcscd Virtual PCD reader plus the GPPro physical wrapper),
`tools/test-sio-cross-aid-vpcd` and `tools/test-object-deletion-vpcd` (both call
`tools/build-pc`).

### GCR-1: the stale foreign root-return slot outlives its use, its owner and card reset (Low-Medium, CONFIRMED at unit level)

- **Files:** `choupi/src/stack.cpp:165-171` (cleared only on the next top-level push);
  `choupi/src/main.cpp:2206-2266` (package and instance DELETE do not clear it);
  `main.cpp:165-172` together with `:184-189` and `:214-220` (per-context sweep before
  every DELETE ignores it); `context.cpp:185-192` (visited on every coordinated GC).
- **Description:** After an SIO-style return, context C's stack keeps `{R, owner=P}`
  until C runs again.
  1. Every GP DELETE (`choupi_vm_has_live_proxy_to` /
     `choupi_vm_has_foreign_reference_to_applet`, even a refused DELETE or one for an
     unrelated AID) first runs `collect_context_before_applet_delete` on every loaded
     context. That function uses `appendRootReferences` only, so P's sweep reclaims R.
     The commit's protection does not apply on this path.
  2. C's slot then holds a dangling handle. Each later `collectRetainedHeaps` (explicit
     `requestObjectDeletion`, automatic object deletion, heap-pressure sweep at
     `main.cpp:1551`) visits it and gets `invalid_references=1` and `complete=false`.
     The firmware logs `OBJECT_DELETION:SKIP ... reason=coordinated_heap_trace_incomplete`
     and reclaims nothing on the whole card until C runs a top-level method or the device
     reboots. A card reset does not help.
  3. The same happens after package P is deleted and a package is reinstalled with the
     same (dynamic, reused) package ID. If the handle is reused instead, an unrelated
     object is retained. That is harmless, but it is another stale edge.
- **Evidence:** scratch test
  `scratchpad/gcrel/stale_root_test/stale_root_test.cpp`. It reuses the repository
  fixture's helpers and `filesystem_stub.cpp` and links the same VM sources. Output is in
  `scratchpad/gcrel/stale_root_test.log`:
  ```
  TEST:PASS S1_control_foreign_root_retains_target
  INFO S2 local_sweep complete=1 instances_reclaimed=1 target_live=0
  INFO S2 after_local_sweep stale_root_kept=1 coordinated_complete=0 invalid=1
  TEST:FAIL S2_local_sweep_does_not_leave_dangling_foreign_root
  TEST:FAIL S2_coordinated_gc_complete_after_local_sweep
  INFO S2 reused_handle=1
  INFO S3 stale_root_after_package_delete=1 owner=51 coordinated_complete=0 invalid=1
  TEST:FAIL S3_package_delete_clears_foreign_root_return
  TEST:FAIL S3_gc_complete_after_reinstall_same_package_id
  ```
  A first S4 run, before I isolated it, also showed the lockout spreading: an unrelated
  `collectHeaps(server, peer)` returned `complete=0` because of client's stale S3 slot.
- **Impact:** Availability and memory only. An installed applet pair can disable object
  deletion and GC pressure relief card-wide by making the server context idle after the
  echo. That contradicts the INV-15 plateau and RES-17. No confidentiality or integrity
  impact was found (SEC_INV_001/002/005 hold, because the slot is never consumed stale
  and the trace fails closed).
- **Suggested fix (for the implementer):** clear the root-return slot after the consumer
  reads it, in bc_invoke, the SIO lookup and RMI. Or null root returns owned by a package
  in `choupi_vm_forget_deleted_applet_contexts`. Also give
  `collect_context_before_applet_delete` the same retained roots as coordinated GC
  (`visitRetainedRootsForPackage`).
- **Suggested regression:** in `tests/unit/persistent_transaction`, set a client root
  return `{r, P}`, run `appendRootReferences` + `collectUnreachableFrom` on P (the exact
  body of `collect_context_before_applet_delete`), and expect r to survive and
  `collectHeaps` to stay `complete`. Add a second case that destroys and recreates the
  P context with the same package ID and expects `collectHeaps(...).complete`.

### GCR-2: the per-context pre-DELETE sweep ignores peer-held retained roots (Low, SUSPECTED)

- **Files:** `choupi/src/main.cpp:165-172` (`collect_context_before_applet_delete`) and
  `main.cpp:2229-2236`. Compare `context.cpp:173-203` and the comment at
  `main.cpp:1127-1131`: "Peer package contexts may cache cross-package static
  references ... include those roots".
- **Description:** The sweep traces with `Context::appendRootReferences` only. It omits
  peer heaps' `static_reference_roots` that have `reference_owner == P` and peer
  root-return slots (GCR-1). In unit scenario S4 (same log), P's sweep reclaimed an
  object that a peer heap's static-root cache still named. A new allocation reused the
  handle, so the peer's cached static aliased a different object of another class:
  ```
  INFO S4 coordinated_before complete=1 target_live=1
  INFO S4 per_context_sweep reclaimed=1 peer_cache_kept=1 cached==new_object=1
  TEST:FAIL S4_per_context_sweep_respects_peer_static_root
  ```
- **Why only SUSPECTED:** in the real `setPersistentRef` path (`jc_static.cpp:384-404`),
  storing a foreign-owned value also writes a persistent foreign alias. P's own roots
  include those aliases through `visitForeignAliasTargetsToAppletOwner`
  (`context.cpp:1584-1598`), which probably keeps the target alive. My model used a plain
  transient instance without that record. I did not find an end-to-end path. A
  reviewer should check whether any peer static-root entry with a foreign owner can exist
  without a matching alias record.
- **Impact if reachable:** a stale static reference resolves to a reused handle, which
  violates SEC_INV_005 / FW-08 / SHR-09. The read is firewall-checked against owner P, so
  the most likely effect is object substitution inside P's own namespace.
- **Suggested regression:** an end-to-end VPCD test in which a third package stores
  P's object into a library static through SIO. Then issue a GP DELETE of an unrelated
  AID, which triggers the sweep, read the static back, and assert identity.

---

## (B) Release image hygiene, normal max_crypto

### Build safety check, then build

Before building I read `tools/build`. It uses `build/arm` (separate from
`build/choupi-pc`), takes `flock` on `build/.tools-build.lock`, and does not flash. It
calls `tools/build-pc --rommask-only` only when the generation manifests are stale. I
recomputed all four hashes before building (`api`, `support-selection`,
`rommask-sources`, `generation.sha256 --check`) and they matched, so `build-pc` did not
run. The `apply-*-patches` steps are idempotent (`--reverse --check`).

**Note for the caller:** this run replaced `build/arm` artifacts. The previous
`build/arm/pico2_choupi.uf2` (sha256 `f31d1479…5739`, cplc `0x3EFBDB27…`, 16:13) is gone.
`image_build_id` is random, so UF2 hashes differ on every build.

```
$ ./tools/build arm --profile max_crypto      -> rc=0, no compiler warnings/errors in log
BUILD:IMAGE_IDENTITY id=B06C75B4EE37657FD473D9FB3BE02812 mode=normal
BUILD:SOURCE_TREE_STATE state=dirty head=0944c227     (untracked prompt file only)
build-provenance.txt: architecture=arm profile=max_crypto serial_wait_ms=0
  cplc_source_id=0x0944C2273E5818B3 selftest_fail_mask=0 telemetry=OFF profiling=OFF
  test_hooks=OFF object_deletion=ON mode=normal
  rommask_sha256=4176ce36…f43f9d jni_header_sha256=cb874c15…5c4
SHA-256:
  pico2_choupi.uf2  f95c1d944ef706046a495d7419a41c5e190eb9bc86bb29834ba77152a2ae5abf
  pico2_choupi.elf  88946d373c7fc1a4ec5f889d4364193060e338bbb9197f54a3112ff0df9e6adf
  pico2_choupi.bin  fc2745a9387da0de625e7bb7c668f51ad60774f75c6556676004c4afe58ccec2
$ python3 tools/test-no-debug-traces --arch arm
NO_DEBUG_TRACES:PASS architecture=arm sha256=f95c1d944ef706046a495d7419a41c5e190eb9bc86bb29834ba77152a2ae5abf
```
Build log: `scratchpad/gcrel/build-arm.log`.

`tools/test-no-debug-traces` checks:
- provenance entries;
- UF2 against the provenance hash, UF2 against the `.bin`, ELF against the provenance
  hash;
- the `choupi_recoverable_allocation_enter` symbol is present and
  `inject_recoverable_failure` is absent;
- a regex **denylist** of development markers;
- that `OBJECT_DELETION:HEAP_GC`/`PRE_CLEANUP` are present.

Because it is a denylist, new or unlisted debug strings pass (REL-1).

### strings / symbols on the normal image (`strings -n 5 pico2_choupi.bin`, 3360 strings)

- **`CHOUPI:` tags:** `DELETE_FAIL`, `FS_COMPACT`, `FS_INTEGRITY_FAIL/REPAIR/REPAIR_FAIL`,
  `FS_JOURNAL_REPLAY`, `FS_MIGRATE`, `FS_RECOVER/RECOVER_FAIL`, `FS_SYNC_FAIL`,
  `HEAP_GC_PARTIAL`, `HEAP_GC_SKIP`, `SELFTEST`, `STATUS`. These match the contract's
  retained classes (FS recovery events, collection summaries, startup pass/fail).
- **`OBJECT_DELETION:`:** `AUTO_TRIGGER`, `DEFER`, `HEAP_GC`, `INTEGRITY` (stage form
  without `tag=`), `LOW_WATERMARK_COMPACT`, `PRE_CLEANUP`, `READ_FAILURE`, `SKIP`,
  `UNCHANGED`. These are the documented collection summaries and are not on the
  denylist.
- **`TEST:`:** `TEST:%s choupi_runtime`, `TEST:SUMMARY pass=%u fail=%u`,
  `TEST:FAIL choupi_fs_init`, `TEST:FAIL choupi_uncaught_exception`. These are runtime
  acceptance markers used by `tools/cycle`.
- **`FAULT`:** `FAULT selftest alg=%s disabled` and two FS recovery FAULT lines
  (contract).
- **Not covered by the contract:** `METHOD:ABSTRACT header=%02X %02X %02X` and
  `METHOD:ZERO_NARGS header=%02X %02X %02X package=%u` (REL-1).
- No source paths, `/home/`, SDK paths or TRACE/DEBUG strings.
- **Key material:** raw `40 41 … 4F` occurs twice, at flash `0x10085423` and
  `0x10086b2b`: `src/scp03.cpp:23 kStaticKey` (ISD) and
  `src/gp_security_domain.hpp:25 kSdDefaultKey` (SSD). The ASCII hex form occurs 0 times.
- **ELF symbols (`arm-none-eabi-nm -C`):** no `vpcd*`, no `*test_*`/`inject*`/
  `fail_next` hooks, no `cap_load_test_fail_next_publish`, no
  `test_pending_fs_sync_failures`.
  - `getenv` is linked. Its only caller is
    `_GLOBAL__sub_I__ZN9__gnu_cxx9__freeresEv` (the libstdc++ emergency pool), so this
    is benign.
  - `vpcd_session.cpp`/`vpcd_protocol.cpp` are compiled into ARM `choupi_vm_core` by the
    GLOB, but they are `#ifdef PC_VERSION` and/or dropped by gc-sections, so nothing is
    linked.

### Diff review `git diff v0.4..HEAD -- src choupi CMakeLists.txt` (24 files, +2284/-222)

- **New diagnostics are gated:**
  - `CHOUPI:PQC op=fndsa_kat` sits under `CHOUPI_ENABLE_PROFILING`
    (`native_pqc.cpp`, denylisted `PQC `).
  - The `INS FD` P1=01/02/03 fault-injection handlers sit under
    `CHOUPI_ENABLE_TEST_HOOKS` (`src/ccid_device.cpp:1125-1139`) and inside the
    authenticated block.
  - No other new `printf`/`getenv`/`TRACE_`/`stderr` lines were added.
  - `FAULT selftest alg=%s` now has a 6th name `fndsa`; this is startup pass/fail
    (contract).
- **New code in the ARM image:** GP DAP (`src/gp_dap.hpp`), SSD registry
  (`src/gp_security_domain.hpp`), SCP03 per-domain keys and extended-length MAC
  (`src/scp03.cpp`), `authorize_load` (`src/cap_load.cpp:604-641`), and mbedtls
  `rsa/oid/md` in every profile. All of these are card-management features, not test
  hooks.
- **PC-only:** the `main_pc.cpp` and `vpcd_session.cpp` changes mirror the CCID changes
  and are not linked into ARM.

### Unauthenticated card-manager surface, ARM (`src/ccid_device.cpp`) compared with v0.4

- **CCID message types:** `62/63/65/6F/72`, the same 5 cases as v0.4.
- **Card-manager APDUs before authentication:**
  - SELECT ISD / applet;
  - **new:** SELECT of an SSD AID (`:885-929`). It only echoes `6F 84 <AID> 90 00`, resets
    the session and sets `selected_sd_slot`. The FCI buffer is 22 bytes and AID ≤ 16, so it
    is bounded.
  - **new:** an extended-length SELECT/GET DATA answers `6700` (`:951-962`).
  - GET RESPONSE `00 C0` for pending CM data.
  - GET DATA `80 CA`/`00 CB`, including `2F00`. It now reports the selected SSD's KVN,
    where `0x00` means default keys; GP KIT data is public.
  - INITIALIZE UPDATE `80 50` (now with `selected_sd_slot`) and EXTERNAL AUTHENTICATE
    `84 82`.
  - Every other card-manager APDU gets `6982`.
- No new vendor CLA/INS is reachable before authentication. In the normal build no
  vendor INS (`FD`) is reachable even after authentication.
- **SSD session limits:** `E4/E6/E8` → `6985` (`:1104-1108`); `GET STATUS` returns only
  the SSD itself; `PUT KEY P2=81` writes only that SD's record (`scp03.cpp:697-711`);
  `PUT KEY P2=01` is a DAP public key with no C-DEC needed (public data, still C-MAC'd).
  Nothing found that lets an SSD act on the ISD, on applets or on another SD (GP-06 holds
  for these paths).

### Other credentials / key-check weakening

- `grep` found no other hardcoded credential (`default key|test key|static_key|
  backdoor|bypass|master key`). The KAT vectors (`pqc_fndsa_kat.h`, RSA/EC self-tests)
  are used only by `runAll` self-tests.
- The ISD fallback to `40..4F` happens only when no keyset record **and** no
  personalized marker exist (`scp03.cpp:89-104`). A locked card erases its keyset, but
  the marker blocks fallback and `auth_blocked_` blocks INITIALIZE UPDATE.
  - A damaged counter record reads as `UINT16_MAX` (blocked).
  - KVN 0x00 and 0x80-0xFF are rejected for both SCP03 PUT KEY (`scp03.cpp:668`) and DAP
    PUT KEY (`gp_dap.hpp:191`).
  - INITIALIZE UPDATE accepts P1=00 or the stored KVN.
  - SSD counter faults read as blocked (`scp03.cpp:304-313`).
  - The SSD counter is charged durably before comparison (`scp03.cpp:455-459`,
    SEC_INV_022).
- **REL-2 (Info):** `sd_create` gives each new SSD the `40..4F` keyset
  (`gp_security_domain.hpp:129-130`). This is disclosed in `RELEASE_NOTES_v0.4.1.md:19,53`
  and falls under GP-01, so it is not reported as a defect. Residual impact to state in
  the release notes: between INSTALL of an SSD and its PUT KEY, any host with APDU access
  can authenticate to it. It can then rotate its keys (locking out the owner) or plant
  the single DAP key (P1=00, `gp_security_domain.hpp:150-166`). On a Mandated-DAP SSD
  (`cap_load.cpp:630-639`) every later LOAD then needs the attacker's DAP signature until
  the ISD deletes the SSD. This applies even when the ISD key was already rotated.
  Options: install-parameter keys, inheriting the ISD keyset, or requiring PUT KEY before
  `SELECTABLE`.
  - DAP is RSA-1024 / PKCS#1 v1.5 / SHA-1 over the LFDBH (`gp_dap.hpp:214-238`), with a
    SHA-1 LFDBH allowed. This matches the GP DAP spec and is disclosed. It is weak
    cryptography but not a defect.

### REL-1: debug `fprintf` strings in the normal image (Info, CONFIRMED, pre-existing since v0.4)

- **Where:** `choupi/src/jc_handlers/jc_method.cpp:453` (`METHOD:ABSTRACT`) and `:485`
  (`METHOD:ZERO_NARGS ... package=%u`). They are compiled under
  `JCVM_DYNAMIC_CHECKS_CAP`/`JCVM_FIREWALL_CHECKS`, which are on in normal mode, not
  under `CHOUPI_ENABLE_TELEMETRY`. The image enables USB-CDC stdio
  (`CMakeLists.txt:452`), so on a SecurityException these lines print method header bytes
  and the package ID.
- **Mapping:** this conflicts with INV-24 "Non-diagnostic images contain no debug
  strings". `tools/test-no-debug-traces` does not catch it because `METHOD:` is not on
  its denylist.
- **Suggested regression:** add `rb"METHOD:"` to `DEVELOPMENT_MARKERS` (it would fail
  now), then gate both `fprintf` calls behind `CHOUPI_ENABLE_TELEMETRY`.
- Consider an **allowlist** of retained format strings instead of a denylist.

### REL-3: doc drift (Info)

`docs/diagnostics-migration-plan.md` "`CHOUPI_SELFTEST_FAIL_MASK` ... (AES 1, SHA-256 2,
RNG 4, RSA 8, EC 16)" omits FN-DSA (32), which `native_selftest_state.hpp` added after v0.4.

---

## Hypotheses checked and found sound

1. **No stale root-return consumption.** All 3 consumers read the slot right after a fresh
   run with status 0x9000. There is no cross-context read through the slot after deletion.
2. **Aborted-transaction allocations are covered.** Abort nulls the root-return slot in
   every retained stack (owner match), and the repository test passes.
3. **Coordinated GC fails closed.** It treats an invalid or dangling root as an incomplete
   trace and deletes nothing (INV-15 bullet 2).
4. **The owner byte cannot collide with a package ID.** Packages are < 64, while
   0xFE/0xFF are sentinels.
5. **No unauthenticated vendor command in the normal ARM build.** The CCID message set is
   unchanged from v0.4, and `INS FD` exists only under TEST_HOOKS.
6. **PC/VPCD code is absent from the ARM ELF** (no `vpcd` symbols).
7. **SCP03 extended-length C-MAC/C-DEC buffers are bounded.**
   - `command_data_` decrypt is guarded by `body_length <= sizeof(command_data_)`
     (240, `scp03.cpp:525-527`).
   - The MAC input array is `16+7+1022`.
   - `make_cmac_input` bounds `data_length` by `kMaxExtendedApduData-8` (extended) or
     247 (short).
8. **SSD AIDs share the admission namespace with applets and packages.**
   `aid_is_reserved` adds `sd_find`, and a fault counts as reserved, so it fails closed.
9. **Mandated DAP with no DAP key fails closed** (`6982`). LFDBH is checked against the
   exact C4 code before DAP verification (GP-05).
10. **Only two copies of the key bytes exist in the image.** The ISD and SSD defaults are
    the only `40..4F` occurrences, and no ASCII key material is present.

## Commands run (main)

```
git show 6fe10a85 (+ --stat); grep/sed over choupi/src/{context,stack,heap,main}.cpp, bc_invoke/bc_return, jni.cpp
./tools/test-persistent-transaction                               -> 290 PASS, fail=0
scratch: cmake -S scratchpad/gcrel/stale_root_test (links repo VM sources, read-only) -> S1 PASS, S2/S3/S4 FAIL as above
recomputed tools/build generation hashes (all current) ; ./tools/build arm --profile max_crypto -> rc=0
python3 tools/test-no-debug-traces --arch arm                     -> PASS f95c1d94…
strings -n 5 build/arm/pico2_choupi.bin ; python byte search for 40..4F ; arm-none-eabi-nm/objdump on the ELF
git diff v0.4..HEAD -- src choupi CMakeLists.txt (full read of ccid_device, scp03, cap_load, gp_security_domain, CMake, vpcd)
```
