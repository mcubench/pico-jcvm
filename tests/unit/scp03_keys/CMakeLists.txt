cmake_minimum_required(VERSION 3.20)
project(scp03_keys_test LANGUAGES C CXX)
if(NOT DEFINED ENV{PICO_SDK_PATH})
  message(FATAL_ERROR "PICO_SDK_PATH is required for the mbedTLS sources")
endif()
set(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
set(MBEDTLS_DIR "$ENV{PICO_SDK_PATH}/lib/mbedtls")
# scp03.cpp is #included by the test for its host-side KDF/CMAC helpers.
add_executable(scp03_keys_test scp03_keys_test.cpp
  "${MBEDTLS_DIR}/library/aes.c" "${MBEDTLS_DIR}/library/platform_util.c")
target_compile_features(scp03_keys_test PRIVATE cxx_std_17)
target_compile_options(scp03_keys_test PRIVATE -g -fsanitize=address,undefined
  -fno-sanitize-recover=all)
target_link_options(scp03_keys_test PRIVATE -fsanitize=address,undefined)
target_compile_definitions(scp03_keys_test PRIVATE PC_VERSION
  MBEDTLS_CONFIG_FILE="mbedtls_config_pc.h")
target_include_directories(scp03_keys_test PRIVATE "${REPO_ROOT}/src"
  "${REPO_ROOT}/choupi/src" "${REPO_ROOT}/choupi/os/src" "${MBEDTLS_DIR}/include")
