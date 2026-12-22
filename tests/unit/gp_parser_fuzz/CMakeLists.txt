cmake_minimum_required(VERSION 3.20)
project(gp_parser_fuzz LANGUAGES C CXX)
if(NOT DEFINED ENV{PICO_SDK_PATH})
  message(FATAL_ERROR "PICO_SDK_PATH is required for the mbedTLS sources")
endif()
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "libFuzzer needs clang: configure with CC=clang CXX=clang++")
endif()
set(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
set(MBEDTLS_DIR "$ENV{PICO_SDK_PATH}/lib/mbedtls")
set(SANITIZE -fsanitize=address,undefined -fno-sanitize-recover=all)
# The same mbedTLS sources and configuration as tests/unit/gp_dap. Only the
# harness (with the inline parsers) gets coverage instrumentation; it would
# otherwise keep every unused mbedTLS function alive past --gc-sections.
set(MBEDTLS_SOURCES
  "${MBEDTLS_DIR}/library/rsa.c"
  "${MBEDTLS_DIR}/library/rsa_alt_helpers.c"
  "${MBEDTLS_DIR}/library/oid.c"
  "${MBEDTLS_DIR}/library/md.c"
  "${MBEDTLS_DIR}/library/bignum.c" "${MBEDTLS_DIR}/library/bignum_core.c"
  "${MBEDTLS_DIR}/library/constant_time.c" "${MBEDTLS_DIR}/library/platform_util.c"
  "${MBEDTLS_DIR}/library/sha1.c" "${MBEDTLS_DIR}/library/sha256.c")
add_executable(gp_parser_fuzz gp_parser_fuzz.cpp ${MBEDTLS_SOURCES})
target_compile_features(gp_parser_fuzz PRIVATE cxx_std_17)
target_compile_options(gp_parser_fuzz PRIVATE -g -ffunction-sections -fdata-sections
  ${SANITIZE})
set_source_files_properties(gp_parser_fuzz.cpp PROPERTIES
  COMPILE_OPTIONS "-fsanitize=fuzzer;-Wall;-Wextra;-Werror")
target_link_options(gp_parser_fuzz PRIVATE -Wl,--gc-sections
  -fsanitize=fuzzer ${SANITIZE})
target_compile_definitions(gp_parser_fuzz PRIVATE PC_VERSION
  MBEDTLS_CONFIG_FILE="mbedtls_config_pc.h")
target_include_directories(gp_parser_fuzz PRIVATE "${REPO_ROOT}/src"
  "${REPO_ROOT}/choupi/src" "${REPO_ROOT}/tests/unit/gp_dap"
  "${MBEDTLS_DIR}/include" "${MBEDTLS_DIR}/library")
