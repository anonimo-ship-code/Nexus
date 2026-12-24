# SPDX-License-Identifier: CC0-1.0
cmake_minimum_required(VERSION 3.16)
project(nexus_lite C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
# C++ solo en la cascara GUI FLTK, como manda el diseño Lite.
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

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

# Fase L2a: cliente del rele v3 i CLI. Sin hilos ni asignacion
# dinamica en el cliente; sockets i CSPRNG de la plataforma en net.c.
add_library(nexus_lite_relay STATIC
    src/relay.c
    src/net.c
)
target_include_directories(nexus_lite_relay PUBLIC include)
target_link_libraries(nexus_lite_relay PUBLIC nexus_lite_crypto)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(nexus_lite_relay PRIVATE -Wall -Wextra -Wpedantic)
endif()
if(WIN32)
    target_link_libraries(nexus_lite_relay PUBLIC ws2_32 advapi32)
endif()

add_executable(test_relay tests/test_relay.c)
target_link_libraries(test_relay PRIVATE nexus_lite_relay)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_relay PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME test_relay COMMAND test_relay)

add_executable(nexus-lite tools/nexus_lite.c)
target_link_libraries(nexus-lite PRIVATE nexus_lite_client)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(nexus-lite PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Fase L2b1: vault con KDF calibrado, identidad i tarjeta v2.
# Fase L2b2: session.c entra en la misma libreria de estado, k las
# sesiones biben en el vault i no merecen libreria aparte.
# Fase L3: devices.c tambien, certificado/tarjeta v3/emparejamiento.
add_library(nexus_lite_state STATIC
    src/wire.c
    src/vault.c
    src/card.c
    src/session.c
    src/devices.c
)
target_include_directories(nexus_lite_state PUBLIC include)
target_link_libraries(nexus_lite_state PUBLIC nexus_lite_relay)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(nexus_lite_state PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(test_vault_card tests/test_vault_card.c)
target_link_libraries(test_vault_card PRIVATE nexus_lite_state)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_vault_card PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME test_vault_card COMMAND test_vault_card)

# test de sesiones L2b2, enlazado a state como el de vault i tarjeta
add_executable(test_session tests/test_session.c)
target_link_libraries(test_session PRIVATE nexus_lite_state)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_session PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME test_session COMMAND test_session)

# test de dispositivos vinculados L3, enlazado a state como los demas
add_executable(test_devices tests/test_devices.c)
target_link_libraries(test_devices PRIVATE nexus_lite_state)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_devices PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME test_devices COMMAND test_devices)

# Fase L4: la logica de la CLI pasa a libreria cliente i la
# comparten la CLI i la GUI, sin duplicar protocolo.
add_library(nexus_lite_client STATIC
    src/client.c
)
target_include_directories(nexus_lite_client PUBLIC include)
target_link_libraries(nexus_lite_client PUBLIC nexus_lite_state)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(nexus_lite_client PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(test_client tests/test_client.c)
target_link_libraries(test_client PRIVATE nexus_lite_client)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(test_client PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME test_client COMMAND test_client)

# GUI FLTK 1.3 estatica, fijada por version i sha256 del tarball
# oficial. Sin OpenGL ni Cairo ni ejemplos: render por software,
# k la GPU integrada del Pentium III no da para mas i el techo
# de consumo manda tambien en un PC actual. Solo se enlaza el
# nucleo fltk, no images/forms/gl.
option(NEXUS_LITE_GUI "compilar la GUI FLTK Lite" ON)
if(NEXUS_LITE_GUI)
    include(FetchContent)
    set(OPTION_BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
    set(OPTION_USE_GL OFF CACHE BOOL "" FORCE)
    set(OPTION_CAIRO OFF CACHE BOOL "" FORCE)
    set(OPTION_USE_SYSTEM_ZLIB OFF CACHE BOOL "" FORCE)
    set(OPTION_USE_SYSTEM_LIBJPEG OFF CACHE BOOL "" FORCE)
    set(OPTION_USE_SYSTEM_LIBPNG OFF CACHE BOOL "" FORCE)
    set(FLTK_BUILD_TEST OFF CACHE BOOL "" FORCE)
    set(FLTK_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(fltk
        URL https://www.fltk.org/pub/fltk/1.3.9/fltk-1.3.9-source.tar.gz
        URL_HASH SHA256=d736b0445c50d607432c03d5ba5e82f3fba2660b10bc1618db8e077a42d9511b
    )
    FetchContent_GetProperties(fltk)
    if(NOT fltk_POPULATED)
        FetchContent_Populate(fltk)
        add_subdirectory(${fltk_SOURCE_DIR} ${fltk_BINARY_DIR}
                         EXCLUDE_FROM_ALL)
    endif()
    add_executable(nexus-lite-gui gui/nexus_lite_gui.cpp)
    target_include_directories(nexus-lite-gui PRIVATE
        ${fltk_SOURCE_DIR} ${fltk_BINARY_DIR})
    target_link_libraries(nexus-lite-gui PRIVATE
        nexus_lite_client fltk)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(nexus-lite-gui PRIVATE
            -Wall -Wextra)
    endif()
    if(APPLE)
        target_link_libraries(nexus-lite-gui PRIVATE
            "-framework Cocoa" "-framework Carbon")
    endif()
endif()
