# One target per parser of untrusted input (SRD/docs/08-testing.md). Every fuzz_<name>.cpp defines
# LLVMFuzzerTestOneInput.
# - With VPN_FUZZ (clang++): fuzz_<name> is a libFuzzer program. Run it with corpus/<name> as its
#   corpus directory.
# - Otherwise: fuzz_<name> replays every file in corpus/<name> once, as the CTest test fuzz.<name>.
#   Crashes that fuzzing found stay there as regression tests.
file(GLOB sources CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/fuzz_*.cpp)
foreach (source ${sources})
    get_filename_component(target ${source} NAME_WE)
    string(REGEX REPLACE "^fuzz_" "" name ${target})
    add_executable(${target} ${source})
    target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(${target} PRIVATE vpn_client_core vpn_server_core)
    if (VPN_FUZZ)
        target_link_options(${target} PRIVATE -fsanitize=fuzzer)
    else()
        target_sources(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/replay_main.cpp)
        add_test(NAME fuzz.${name} COMMAND ${target} ${CMAKE_CURRENT_SOURCE_DIR}/corpus/${name})
        set_tests_properties(fuzz.${name} PROPERTIES TIMEOUT 60 LABELS fuzz)
    endif()
endforeach()
