cmake_minimum_required(VERSION 3.20)
project(exception_allocation_test LANGUAGES CXX)

add_executable(exception_allocation_test exception_allocation_test.cpp)
target_compile_features(exception_allocation_test PRIVATE cxx_std_17)
target_compile_options(exception_allocation_test PRIVATE
  -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer)
target_include_directories(exception_allocation_test PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_options(exception_allocation_test PRIVATE
  -fsanitize=address,undefined
  -Wl,--defsym=__StackLimit=0xffffffffffffffff
  -Wl,--wrap=__cxa_allocate_exception
  -Wl,--wrap=__cxa_free_exception
  -Wl,--wrap=__cxa_allocate_dependent_exception
  -Wl,--wrap=__cxa_free_dependent_exception)
