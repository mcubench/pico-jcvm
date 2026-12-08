# CAP validation and allocation-pressure verification (RTK-06 / RTK-04 / D12)

Date: 2026-12-09 (work started 2026-12-08 UTC)
Source baseline: `c1aaf3b8` plus the scoped working-tree changes listed below.

## Scope and judgment boundary

This review covers SEC_INV_015 and SEC_INV_017 for CFG-validator temporary
allocations, direct/global/transient array construction, `Util`/ArrayLogic
scratch allocation, and the Descriptor static-method re-walk. It records
implementation observations and attack/regression evidence separately. No
requirement status or `applicability_reviewed` value was changed; acceptance
and fix status remain with the independent reviewer or user.

The pinned upstream CAPs and clients were not modified. The added probes are
repository-owned development fixtures. No Java implementation of Java Card API
algorithms or firmware Java provider was introduced.

## 1. RTK-06 / REV6-N3: CFG allocation failure

### Finding and existing fix

`validate_cap_control_flow` builds a `std::vector<Body>`, method-start data,
per-body instruction bitmaps, and temporary Descriptor/boundary storage. On
ARM, an unscoped allocation failure can panic. Commit `f795d59e` had already
placed the whole function in a `RecoverableAllocationScope` and catches all
allocation failures at `choupi/src/jc_handlers/jc_method.cpp:209-339`.

The existing placement is sufficient: construction, growth, and destruction of
the temporary containers all occur before the function returns, and rejection
occurs before package publication. LOAD maps the rejection to `6A80`; INSTALL
stage-2 rejection occurs before instance/registry publication. No arbitrary
method-count limit or streaming rewrite was added.

The pre-`f795d59e` firmware was not run on hardware, so this work does not
claim an observed pre-fix watchdog reset. It recovers the missing physical
regression and tests the fixed image.

### Physical regression and result

`tools/test-rtk06-physical` uses the committed RTK-06 generator and raw LOAD
probe, an exact PC/SC reader, and a small valid sibling CAP. The generated
inputs were:

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `methods-0.bin` | 984 | `8a0c0f5b9c81063db91f8d2fcdf82464aacdb713a0c4e2a2f5eff0166d9b031b` |
| `methods-8192.bin` | 58,328 | `ad916bcb305101be28be2c324211ce871a6ca782f5c6059a3279a05f8b5b9630` |

On normal `max_crypto` firmware, the 8,192-method raw LOAD returned `6A80`.
ISD SELECT and GP GET DATA then returned `9000`; the rejected package was not
in the registry. The small valid sibling subsequently returned `9000` for
LOAD, and INSTALL plus applet SELECT succeeded:

```text
RAW_LOAD:PASS file=methods-8192.bin sw=6A80 expected=6A80
RAW_LOAD:PASS file=methods-0.bin sw=9000 expected=9000
RTK06_PHYSICAL:PASS rejection_sw=6A80 registry=unchanged retry_load_install=9000
```

This is a normal-build black-box result: it proves controlled high-method LOAD
rejection and recovery, but does not instrument which validation check or
allocation caught that particular input.

Evidence: `artifacts/logs/rtk06-physical-20261208T230428Z.log`.

## 2. D12: independent Descriptor re-walk measurement and fix

### Baseline and scope correction

The original D12 site is `valid_descriptor_static_method_offsets` in
`src/cap_constant_pool_validation.hpp:240`, called during CAP constant-pool
validation. It rescanned the Descriptor for every internal `StaticMethodref`.
The earlier `bb7ecbc2` optimization targeted `cap_method_body_bounds::find`,
a different quadratic path, and did not remove this re-walk.

A new optimized host benchmark constructs 5,460 Descriptor method records and
16,383 internal static-method references. Five calls to the original
implementation took 85,736 microseconds total (17,147 microseconds mean). The
post-change result was 103 microseconds total (20 microseconds mean), with the
same valid result.

```text
prefix: D12:BENCHMARK methods=5460 references=16383 iterations=5 total_us=85736 mean_us=17147 result=valid
postfix: D12:BENCHMARK methods=5460 references=16383 iterations=5 total_us=103 mean_us=20 result=valid
```

### Implementation and regression evidence

The implementation now uses one bounded 16 KiB static table: two bits per
16-bit method offset represent unseen, uniquely internal, and rejected states.
It performs no heap allocation and imposes no new CAP method limit. Descriptors
without internal static-method references still are not walked.

Added unit cases reject duplicate internal method-offset records and confirm
that the no-internal-reference path does not require Descriptor parsing.
Results:

- CAP constant-pool tests: `TEST:SUMMARY pass=69 fail=0`.
- Method-body-bounds tests: 12/12 passed.
- Deployed-CAP validation: 11 CAPs, 978 concrete methods, no invalid targets.

Evidence: `artifacts/logs/d12-descriptor-rewalk-prefix.log` and
`artifacts/logs/d12-descriptor-rewalk-postfix.log`; rerunnable with
`tools/bench-cap-descriptor-rewalk`. This is host timing, not an ARM latency
measurement.

## 3. RTK-04 / REV6-B12: allocation-pressure verification

### Failing regression before the runtime fix

The existing recoverable direct/transient/scratch paths were extended with
injection cases for global byte and reference arrays, direct reference arrays,
all transient types, and six `Util`/ArrayLogic scratch operations. Before the
runtime fix, injected global byte-array construction incorrectly reported
success both during injection and afterward:

```text
TEST:FAIL a global byte-array allocation: injected=01 after=01
```

The other prefix cases in that runner passed; this was a focused new failure,
not a claim that every array family was broken.

### Runtime fix

`Heap::addGlobalArray` and `Heap::addGlobalRetainedArray` now use
`RecoverableAllocationScope` and `makeArrayRecoverable`, including the global
array slot-vector insertion, in function-try-blocks. `std::bad_alloc` maps to
`FullMemoryException`; JCSystem global-array APIs expose
`NO_TRANSIENT_SPACE`. See `choupi/src/heap.cpp:173-245`.

After the fix, all 11 injected cases passed: six scratch operations, direct
byte, global byte/reference, direct reference, and transient byte. The full
normal host transaction suite passed `181/181`. Focused array and transient
unit runners each passed `3/3`. The complete security unit run initially found
only a `short-apdu` test-linkage failure; adding its missing PC-only
recoverable-allocation stubs made the final full run pass `44/44`.

Host injection is intentionally distinct from physical ARM pressure: the PC
injection proves exception mapping and state handling, while the physical
matrix below exercises the actual allocator failure path.

### Physical ARM matrix

`AllocationProbe.java`, built by `tools/build-allocation-probe` with the pinned
JC305 SDK, provides direct byte/short/int/reference arrays, global
byte/reference arrays, transient boolean/byte/short arrays, and six scratch
operations. `tools/test-allocation-pressure-physical` establishes natural heap
pressure without diagnostic hooks and requires, for every rung:

1. the expected controlled reason (`NO_RESOURCE` or `NO_TRANSIENT_SPACE`);
2. a successful subsequent valid APDU;
3. an unchanged DF7E health prefix, with no watchdog/fault transition;
4. for all six scratch operations, every destination byte still zero;
5. the same operation succeeding after reference release and a normal
   application restart.

The final matrix passed all 15 cases:

- direct: byte, short, int, reference;
- global: byte, reference;
- transient: boolean, byte, short;
- scratch: `Util.arrayCopyNonAtomic`, `Util.arrayFillNonAtomic`,
  `ArrayLogic.arrayCopyRepack`, `ArrayLogic.arrayFillGeneric`,
  `ArrayLogic.arrayCopyRepackNonAtomic`, and
  `ArrayLogic.arrayFillGenericNonAtomic`.

```text
ALLOCATION_PHYSICAL:PASS cases=15 destination=unchanged retry=success pressure_health=unchanged
```

The atomic ArrayLogic cases use a 16 KiB destination and range. This is
necessary because an atomic persistent update journals the entire destination
record; a 32,767-byte destination plus tag/metadata exceeds the `0x7fff`
commit capacity even when its modified range is smaller. The smaller record
makes the positive retry valid without weakening the pressure-failure
assertion. The other scratch cases use 32,767-byte ranges.

Evidence: `artifacts/logs/allocation-pressure-physical-20261208T234031Z.log`.

## 4. Build, physical identity, and cleanup

Normal ARM `max_crypto` build after the native changes was warning-free. The
full VM gate passed on:

- chip ID: `F42DD9D07D6D2B07`;
- reader: `Pico 2 CHOUPI CCID [JCVM CCID] (F42DD9D07D6D2B07) 02 00`;
- source/image identity: `build/arm/pico2_choupi.uf2`;
- full UF2 SHA-256: `d97b4700ce2e4cbf24e98576ae0b0adeb6eb2f335a36ea34e7ffddb037f38f84`;
- profile/mode: `max_crypto`, normal (object deletion on, debug/trace off).

The cycle reported `CYCLE:PASS target=choupi firmware=jcvm` and 18
`TEST:PASS choupi_runtime` results, with no `TEST:FAIL` or `FAULT`. Evidence:
`artifacts/logs/cycle-choupi-20261208T230345Z.log`.

`./tools/fixture-path --verify` passed with 93 files, JCAlgTest 1.8.5, and 48
API CAPs. `tools/security-requirements check` reported zero errors.

Final GP listing confirmed both generated allocation and RTK-06 fixtures were
deleted. Unrelated packages `A000000155000001`, `A000000155000002`, and
`A000000155000003` were preserved. Because those packages were present, this
is targeted development evidence on an identified physical token, not the
empty-card acceptance campaign. No empty-card UF2 was packaged or claimed.

## 5. Limits and disposition

- No persistence design was changed. `CHOUPI:FS_APDU` `sync_bytes` and
  `journal_bytes` were therefore not measured; the allocation retry's
  application restart was test setup, not a persistence change.
- D12 timing is host-only; no ARM Descriptor benchmark was run.
- The physical CFG regression proves the external rejection/recovery contract
  but does not label the exact internal rejection branch.
- No timed physical power cut, watchdog injection, or broad low-memory campaign
  was added.
- Empty-card acceptance and formal SEC_INV_015/SEC_INV_017 status remain for
  the independent reviewer or user.

Implementation evidence supports keeping the bounded Descriptor table and the
recoverable global-array paths. The 15-rung physical matrix closes the
requested targeted RTK-04 verification; it is not independent requirement
approval.

## Evidence log hashes

| Log | SHA-256 |
| --- | --- |
| `d12-descriptor-rewalk-prefix.log` | `aaa3f7632158ae9df856a5670a3ca8c5b2ef4160c698632b7890f1c9e3cd8bc5` |
| `d12-descriptor-rewalk-postfix.log` | `41f54349f6f3257db8bbb75b1181dcb450ef0b4ddc86d8c2904576354de99008` |
| `rtk04-allocation-injection-prefix.log` | `3512d15e41e8bf5a9edcc8b92728fb8d1f320bdbf7e50a63ede0cdafffc22fd3` |
| `rtk04-allocation-injection-postfix.log` | `0c03e3c9b211edebfb460476afe4aa0694bcdbecef95fe1f763671845f7dc132` |
| `rtk04-full-transaction-postfix.log` | `a0a16e477d653ba2ac9c9e45ef88fade2b4b3297d7b57dad887d775c69a0ee91` |
| `rtk06-physical-20261208T230428Z.log` | `0f13737b722fb9e7ec7b4f2c9922e7856015f2cfdb0fff4d7a28e5078cf4024c` |
| `cycle-choupi-20261208T230345Z.log` | `ee5157f590d4a861e38ed81cb677a78612ade07c7d3924d587330e6654dfec67` |
| `allocation-pressure-physical-20261208T234031Z.log` | `510ba53ff9f1434152474328d948aa3dae3c3bd599ce500225fb7bd6c3460eb1` |
| `security-unit-capvalidation-final.log` | `2da493bcaa99ab3953ca54deff316869d3d23d2152ad962405f7580de7c9ddcb` |
