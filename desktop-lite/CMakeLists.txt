# SPDX-License-Identifier: CC0-1.0
cmake_minimum_required(VERSION 3.16)
project(nexus_lite_crypto C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(nexus_lite_crypto STATIC
    src/util.c
    src/sha512.c
    src/hkdf.c
    src/fe25519.c
    src/x25519.c
    src/ed25519.c
    src/keccak.c
    src/mlkem1024.c
    src/kalyna.c
)
target_include_directories(nexus_lite_crypto PUBLIC include)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(nexus_lite_crypto PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_executable(test_crypto tests/test_crypto.c)
target_link_libraries(test_crypto PRIVATE nexus_lite_crypto)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_crypto PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME test_crypto COMMAND test_crypto)

add_executable(bench_crypto tools/bench_crypto.c)
target_link_libraries(bench_crypto PRIVATE nexus_lite_crypto)
