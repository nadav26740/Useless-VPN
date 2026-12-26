# vpn_add_test_dir(<directory> <library>...)
# Every <directory>/test_<name>.cpp becomes one executable, registered as <last folder>.<name>.
# Files named test_<name>_root.cpp get the CTest label "root". Tests exit with 77 to skip.
function(vpn_add_test_dir directory)
    get_filename_component(group ${directory} NAME)
    file(GLOB sources CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/${directory}/test_*.cpp)
    foreach (source ${sources})
        get_filename_component(stem ${source} NAME_WE)
        string(REGEX REPLACE "^test_" "" name ${stem})
        set(target test_${group}_${name})
        add_executable(${target} ${source})
        target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
        target_compile_definitions(${target} PRIVATE VPN_SOURCE_DIR="${CMAKE_SOURCE_DIR}")
        target_link_libraries(${target} PRIVATE ${ARGN})
        add_test(NAME ${group}.${name} COMMAND ${target})
        set_tests_properties(${group}.${name} PROPERTIES TIMEOUT 60 SKIP_RETURN_CODE 77)
        if (name MATCHES "_root$")
            set_tests_properties(${group}.${name} PROPERTIES LABELS root)
        elseif (group STREQUAL "integration")
            set_tests_properties(${group}.${name} PROPERTIES LABELS integration TIMEOUT 180)
        endif()
        if (group STREQUAL "cli")
            foreach (tool vpnctl vpnserverctl vpn-client vpn-server)
                if (TARGET ${tool})
                    string(MAKE_C_IDENTIFIER ${tool} id)
                    string(TOUPPER ${id} upper)
                    target_compile_definitions(${target} PRIVATE
                                               ${upper}_PATH="$<TARGET_FILE:${tool}>")
                    add_dependencies(${target} ${tool})
                endif()
            endforeach()
        endif()
    endforeach()
endfunction()

vpn_add_test_dir(unit/common vpn_common)
vpn_add_test_dir(unit/loop   vpn_loop)
vpn_add_test_dir(unit/os     vpn_os)
vpn_add_test_dir(unit/client vpn_client_core)
vpn_add_test_dir(unit/server vpn_server_core)
vpn_add_test_dir(unit/cli    vpn_common vpn_client_core)
vpn_add_test_dir(integration vpn_client_core vpn_server_core)

# The install rules: installs into the build tree and checks the units (tests/install).
add_test(NAME install.layout
         COMMAND ${CMAKE_COMMAND} -DBUILD_DIR=${CMAKE_BINARY_DIR} -DSOURCE_DIR=${CMAKE_SOURCE_DIR}
                 -DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/install_check
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/install/check_install.cmake)
set_tests_properties(install.layout PROPERTIES LABELS install TIMEOUT 120)

# The 100-client test (tests/load, SRD/docs/08-testing.md §2c). ctest runs a short version; the
# full run is in tests/load/README.md.
add_executable(load_clients load/load_clients.cpp)
target_include_directories(load_clients PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(load_clients PRIVATE vpn_common)
if (TARGET vpn-server AND TARGET vpnserverctl)
    target_compile_definitions(load_clients PRIVATE
                               VPN_SERVER_PATH="$<TARGET_FILE:vpn-server>"
                               VPNSERVERCTL_PATH="$<TARGET_FILE:vpnserverctl>")
    add_dependencies(load_clients vpn-server vpnserverctl)
endif()
add_test(NAME load.clients COMMAND load_clients --clients 20 --soak 10)
set_tests_properties(load.clients PROPERTIES LABELS load TIMEOUT 300 SKIP_RETURN_CODE 77)

# Old and new programs together (tests/compat, SRD/docs/08-testing.md §2d). ctest runs new with new.
# With -DVPN_OLD_BUILD=<folder>, a build made by tests/compat/build_old.sh, it runs every pair.
set(VPN_OLD_BUILD "" CACHE PATH "Build folder of an old release, for the compatibility tests")
add_executable(compat_client compat/compat_client.cpp)
target_link_libraries(compat_client PRIVATE vpn_client_core)
if (CMAKE_BUILD_TYPE STREQUAL "Debug") # the server's test mode
    add_test(NAME compat.versions
             COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/compat/run.sh ${CMAKE_BINARY_DIR} ${VPN_OLD_BUILD})
    set_tests_properties(compat.versions PROPERTIES LABELS compat TIMEOUT 180)
endif()
