cmake_minimum_required(VERSION 3.20)
project(fndsa_decode_fuzz LANGUAGES C)
if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "libFuzzer needs clang: configure with CC=clang")
endif()
set(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
set(PQC_DIR "${REPO_ROOT}/choupi/src/pqc")
# Sources, vendor options and configuration as in tests/unit/pqc_backend.
set(FNDSA_SOURCES codec kgen kgen_fxp kgen_gauss kgen_mp31 kgen_ntru kgen_poly
  kgen_zint31 mq sha3 sign sign_core sign_fpoly sign_fpr sign_sampler sysrng util
  vrfy sign_mq2)
list(TRANSFORM FNDSA_SOURCES PREPEND "${REPO_ROOT}/third_party/c-fn-dsa-alt/")
list(TRANSFORM FNDSA_SOURCES APPEND ".c")
set(SANITIZE -fsanitize=address,undefined -fno-sanitize-recover=all)
set(FNDSA_VENDOR_OPTIONS -Wno-unused-function -Wno-unused-variable
  -fno-sanitize=shift-base)
set(FNDSA_ALT_CONFIG FNDSA_UNALIGNED_64=0 FNDSA_UNALIGNED_16=0 FNDSA_SSE2=0
  FNDSA_AVX2=0)

add_executable(fndsa_decode_fuzz fndsa_decode_fuzz.c
  "${PQC_DIR}/pqc_arena.c" "${PQC_DIR}/pqc_fndsa.c" ${FNDSA_SOURCES})
target_include_directories(fndsa_decode_fuzz PRIVATE "${PQC_DIR}"
  "${REPO_ROOT}/third_party/c-fn-dsa-alt")
# The whole decode path (wrapper and library) carries coverage feedback.
target_compile_options(fndsa_decode_fuzz PRIVATE -g -fsanitize=fuzzer ${SANITIZE})
target_link_options(fndsa_decode_fuzz PRIVATE -fsanitize=fuzzer ${SANITIZE})
set_source_files_properties(fndsa_decode_fuzz.c PROPERTIES
  COMPILE_OPTIONS "-Wall;-Wextra;-Werror")
set_source_files_properties(${FNDSA_SOURCES} "${PQC_DIR}/pqc_fndsa.c"
  PROPERTIES COMPILE_OPTIONS "${FNDSA_VENDOR_OPTIONS}"
  COMPILE_DEFINITIONS "${FNDSA_ALT_CONFIG}")
