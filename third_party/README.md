# Vendored third-party code

| Directory | Upstream | Revision | License |
|---|---|---|---|
| `mlkem-native/` | <https://github.com/pq-code-package/mlkem-native> | `438f0da19dc3` | Apache-2.0 OR ISC OR MIT |
| `mldsa-native/` | <https://github.com/pq-code-package/mldsa-native> | `d2149e63337e` | Apache-2.0 OR ISC OR MIT |
| `c-fn-dsa-alt/` | <https://github.com/pornin/c-fn-dsa-alt> | `77e4870ae03a` | Unlicense |
| `c-fn-dsa/` | <https://github.com/pornin/c-fn-dsa> | `1b858880dcac` | Unlicense |

Both were copied unchanged from the monobuild trees used by the sibling
`pico2-crypto-bench` project (its benchmark-only `MLD_CONFIG_REDUCE_RAM` edit to
`mldsa_native_config.h` was reverted). Project settings live in
`choupi/src/pqc/pqc_mlkem_config.h` and `pqc_mldsa_config.h`, selected with
`MLK_CONFIG_FILE` / `MLD_CONFIG_FILE`; do not edit the vendored files.

`c-fn-dsa-alt/` (firmware FN-DSA, pre-standard FIPS 206) and `c-fn-dsa/` (the
reference implementation, host cross-checks in `tests/unit/pqc_backend` only)
hold the upstream `*.c`, `*.h`, `LICENSE` and `README.md` files unchanged. The
Cortex-M4 assembly, benchmarks, test drivers, Makefiles and paper were not
copied. `choupi/src/pqc/pqc_fndsa.c` compiles the C sources with the default
configuration: on the Cortex-M33 floating point is integer-emulated (`fpr` is
`uint64_t`) and the FPU is not used. `sysrng.c` has no backend on bare metal and
returns failure there; the firmware calls only the `*_seeded_temp` functions
with TRNG seeds.
