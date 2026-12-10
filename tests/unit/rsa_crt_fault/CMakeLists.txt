cmake_minimum_required(VERSION 3.20)
project(rsa_crt_fault_test LANGUAGES C CXX)

if(NOT DEFINED ENV{PICO_SDK_PATH})
  message(FATAL_ERROR "PICO_SDK_PATH is required for the mbedTLS sources")
endif()

set(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
set(CHOUPI_SOURCE_DIR "${REPO_ROOT}/choupi/src")
set(MBEDTLS_DIR "$ENV{PICO_SDK_PATH}/lib/mbedtls")

add_executable(
  rsa_crt_fault_test
  rsa_crt_fault_test.cpp
  "${MBEDTLS_DIR}/library/bignum.c"
  "${MBEDTLS_DIR}/library/bignum_core.c"
  "${MBEDTLS_DIR}/library/constant_time.c"
  "${MBEDTLS_DIR}/library/platform_util.c")

target_compile_features(rsa_crt_fault_test PRIVATE cxx_std_17)
target_compile_options(rsa_crt_fault_test PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all
  $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra>)
target_compile_definitions(rsa_crt_fault_test PRIVATE
  PC_VERSION CHOUPI_RSA_CRT_FAULT_INJECTION
  MBEDTLS_CONFIG_FILE="mbedtls_config_pc.h")
target_include_directories(rsa_crt_fault_test PRIVATE
  "${CHOUPI_SOURCE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}"
  "${MBEDTLS_DIR}/include" "${MBEDTLS_DIR}/library")
target_link_options(rsa_crt_fault_test PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all)
