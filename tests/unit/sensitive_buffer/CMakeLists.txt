cmake_minimum_required(VERSION 3.20)
project(sensitive_buffer_test LANGUAGES C CXX)

if(NOT DEFINED ENV{PICO_SDK_PATH})
  message(FATAL_ERROR "PICO_SDK_PATH is required for the mbedTLS sources")
endif()

set(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../..")
set(CHOUPI_SOURCE_DIR "${REPO_ROOT}/choupi/src")
set(MBEDTLS_DIR "$ENV{PICO_SDK_PATH}/lib/mbedtls")

add_executable(sensitive_buffer_test sensitive_buffer_test.cpp
  "${MBEDTLS_DIR}/library/platform_util.c")
target_compile_features(sensitive_buffer_test PRIVATE cxx_std_17)
target_compile_options(sensitive_buffer_test PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all
  $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra>)
target_link_options(sensitive_buffer_test PRIVATE -fsanitize=address,undefined -fno-sanitize-recover=all)
target_compile_definitions(sensitive_buffer_test PRIVATE
  PC_VERSION MBEDTLS_CONFIG_FILE="mbedtls_config_pc.h")
target_include_directories(sensitive_buffer_test PRIVATE
  "${CHOUPI_SOURCE_DIR}" "${MBEDTLS_DIR}/include")
