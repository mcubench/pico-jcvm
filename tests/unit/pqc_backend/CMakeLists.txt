cmake_minimum_required(VERSION 3.20)
project(pqc_backend_test LANGUAGES C)

set(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
set(PQC_DIR "${REPO_ROOT}/choupi/src/pqc")
set(FNDSA_SOURCES codec kgen kgen_fxp kgen_gauss kgen_mp31 kgen_ntru kgen_poly
  kgen_zint31 mq sha3 sign sign_core sign_fpoly sign_fpr sign_sampler sysrng util
  vrfy)
set(SANITIZE -fsanitize=address,undefined -fno-sanitize-recover=all)
# The vendored headers define an unused static helper (and mq.c an unused
# variable on x86); the sources stay unchanged, so only these are silenced.
# Upstream doubles signed coefficients with <<, which GCC defines as two's
# complement (GCC manual, "Integers implementation"); UBSan's shift-base check
# is therefore off for the vendored files only.
set(FNDSA_VENDOR_OPTIONS -Wno-unused-function -Wno-unused-variable
  -fno-sanitize=shift-base)
# Configuration macros only (the vendored files stay unchanged): aligned loads
# for UBSan, and for c-fn-dsa-alt the same integer-emulated floating point as
# on the Cortex-M33 instead of SSE2/AVX2.
set(FNDSA_CONFIG FNDSA_UNALIGNED_64=0 FNDSA_UNALIGNED_16=0)
set(FNDSA_ALT_CONFIG ${FNDSA_CONFIG} FNDSA_SSE2=0 FNDSA_AVX2=0)

list(TRANSFORM FNDSA_SOURCES PREPEND "${REPO_ROOT}/third_party/c-fn-dsa-alt/"
  OUTPUT_VARIABLE FNDSA_ALT_SOURCES)
list(TRANSFORM FNDSA_ALT_SOURCES APPEND ".c")
list(APPEND FNDSA_ALT_SOURCES "${REPO_ROOT}/third_party/c-fn-dsa-alt/sign_mq2.c")
list(TRANSFORM FNDSA_SOURCES PREPEND "${REPO_ROOT}/third_party/c-fn-dsa/"
  OUTPUT_VARIABLE FNDSA_REF_SOURCES)
list(TRANSFORM FNDSA_REF_SOURCES APPEND ".c")

add_executable(pqc_backend_test
  pqc_backend_test.c
  "${PQC_DIR}/pqc_arena.c"
  "${PQC_DIR}/pqc_mlkem.c"
  "${PQC_DIR}/pqc_mldsa.c"
  "${PQC_DIR}/pqc_fndsa.c"
  ${FNDSA_ALT_SOURCES})
target_compile_definitions(pqc_backend_test PRIVATE CHOUPI_ENABLE_PROFILING=1)
target_include_directories(pqc_backend_test PRIVATE
  "${PQC_DIR}"
  "${REPO_ROOT}/third_party/mlkem-native"
  "${REPO_ROOT}/third_party/mldsa-native"
  "${REPO_ROOT}/third_party/c-fn-dsa-alt")
target_compile_options(pqc_backend_test PRIVATE -Wall -Wextra -Werror ${SANITIZE})
target_link_options(pqc_backend_test PRIVATE -fsanitize=address,undefined)
set_source_files_properties(${FNDSA_ALT_SOURCES} "${PQC_DIR}/pqc_fndsa.c"
  PROPERTIES COMPILE_OPTIONS "${FNDSA_VENDOR_OPTIONS}"
  COMPILE_DEFINITIONS "${FNDSA_ALT_CONFIG}")

add_executable(fndsa_ref_tool fndsa_ref_tool.c ${FNDSA_REF_SOURCES})
target_include_directories(fndsa_ref_tool PRIVATE "${REPO_ROOT}/third_party/c-fn-dsa")
target_compile_options(fndsa_ref_tool PRIVATE -Wall -Wextra -Werror ${SANITIZE})
target_link_options(fndsa_ref_tool PRIVATE -fsanitize=address,undefined)
set_source_files_properties(${FNDSA_REF_SOURCES} fndsa_ref_tool.c
  PROPERTIES COMPILE_OPTIONS "${FNDSA_VENDOR_OPTIONS}"
  COMPILE_DEFINITIONS "${FNDSA_CONFIG}")
