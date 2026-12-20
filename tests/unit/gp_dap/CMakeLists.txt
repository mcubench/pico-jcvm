cmake_minimum_required(VERSION 3.20)
project(gp_dap_test LANGUAGES C CXX)
if(NOT DEFINED ENV{PICO_SDK_PATH})
  message(FATAL_ERROR "PICO_SDK_PATH is required for the mbedTLS sources")
endif()
set(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
set(MBEDTLS_DIR "$ENV{PICO_SDK_PATH}/lib/mbedtls")
add_executable(gp_dap_test gp_dap_test.cpp
  "${MBEDTLS_DIR}/library/rsa.c"
  "${MBEDTLS_DIR}/library/rsa_alt_helpers.c"
  "${MBEDTLS_DIR}/library/oid.c"
  "${MBEDTLS_DIR}/library/md.c"
  "${MBEDTLS_DIR}/library/bignum.c" "${MBEDTLS_DIR}/library/bignum_core.c"
  "${MBEDTLS_DIR}/library/constant_time.c" "${MBEDTLS_DIR}/library/platform_util.c"
  "${MBEDTLS_DIR}/library/sha1.c" "${MBEDTLS_DIR}/library/sha256.c")
target_compile_features(gp_dap_test PRIVATE cxx_std_17)
target_compile_options(gp_dap_test PRIVATE -ffunction-sections -fdata-sections -g -fsanitize=address,undefined
  -fno-sanitize-recover=all $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Werror>)
target_link_options(gp_dap_test PRIVATE -Wl,--gc-sections -Wl,--wrap=mbedtls_rsa_pkcs1_verify -fsanitize=address,undefined)
target_compile_definitions(gp_dap_test PRIVATE PC_VERSION
  MBEDTLS_CONFIG_FILE="mbedtls_config_pc.h")
target_include_directories(gp_dap_test PRIVATE "${REPO_ROOT}/src"
  "${REPO_ROOT}/choupi/src" "${MBEDTLS_DIR}/include" "${MBEDTLS_DIR}/library")
