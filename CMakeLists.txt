cmake_minimum_required(VERSION 3.20)
project(vpn VERSION 0.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# std::format needs g++ 13 / libstdc++ 13 or newer (clang uses the system libstdc++ too).
# Fail here with a clear message instead of halfway through the build.
include(CheckCXXSourceCompiles)
check_cxx_source_compiles("
#include <format>
#include <string>
int main() { std::string s = std::format(\"{}\", 1); return s.empty() ? 1 : 0; }
" VPN_HAVE_STD_FORMAT)
if (NOT VPN_HAVE_STD_FORMAT)
    message(FATAL_ERROR
        "${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION} has no usable <format>. "
        "useless-vpn needs g++ 13 or newer (or clang 17 with libstdc++ 13+ / libc++ 17). "
        "Install a newer compiler and configure a fresh build directory with "
        "-DCMAKE_CXX_COMPILER=<path to g++ 13+>. See README.md, Installation prerequisites.")
endif()

option(VPN_BUILD_TESTS "Build the tests" ON)
option(VPN_SANITIZERS  "Enable ASan and UBSan in Debug builds" ON)
option(VPN_WERROR      "Treat compiler warnings as errors" ON)
option(VPN_FUZZ        "Build the libFuzzer targets (needs clang++)" OFF)
option(VPN_BENCH       "Build the benchmarks in tests/bench" OFF)

add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion
                    -Wnon-virtual-dtor -Woverloaded-virtual)
if (VPN_WERROR)
    add_compile_options(-Werror)
endif()
if (CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_definitions(VPN_TEST_MODE)     # server test flags, SRD/docs/07-test-server.md
endif()
if (VPN_FUZZ)
    if (NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        message(FATAL_ERROR "VPN_FUZZ needs clang++: cmake -DCMAKE_CXX_COMPILER=clang++")
    endif()
    # Coverage for every library. The fuzz targets add the libFuzzer main themselves.
    add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
elseif (VPN_SANITIZERS AND CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all
                        -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

find_package(PkgConfig REQUIRED)
pkg_check_modules(OPENSSL    REQUIRED IMPORTED_TARGET openssl>=3.0)
pkg_check_modules(LIBUV      REQUIRED IMPORTED_TARGET libuv>=1.44)
pkg_check_modules(LIBMNL     REQUIRED IMPORTED_TARGET libmnl)
pkg_check_modules(LIBNFTABLES REQUIRED IMPORTED_TARGET libnftables)
find_package(Threads REQUIRED)

include(cmake/VpnTargets.cmake)
include(cmake/VpnInstall.cmake)

add_subdirectory(common)
add_subdirectory(loop)
add_subdirectory(os)
add_subdirectory(client)
add_subdirectory(server)
add_subdirectory(cli)
if (VPN_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
    add_subdirectory(tests/proverif)
endif()
if (VPN_BUILD_TESTS OR VPN_FUZZ)
    add_subdirectory(tests/fuzz)
endif()
if (VPN_BENCH)
    add_subdirectory(tests/bench)
endif()

# Static analysis of every project source: cmake --build build --target tidy
find_program(RUN_CLANG_TIDY run-clang-tidy)
if (RUN_CLANG_TIDY)
    add_custom_target(tidy
        COMMAND ${RUN_CLANG_TIDY} -p ${CMAKE_BINARY_DIR} -quiet -j 4
                "${CMAKE_SOURCE_DIR}/(common|loop|os|client|server|cli)/.*"
        USES_TERMINAL VERBATIM)
endif()
