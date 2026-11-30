# Each tests/unit/test_<name>.c is one executable registered with CTest as <name>.
function(vpn_add_unit_test name)
    add_executable(test_${name} unit/test_${name}.c)
    target_include_directories(test_${name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(test_${name} PRIVATE vpn_common ${ARGN})
    add_test(NAME ${name} COMMAND test_${name})
endfunction()

vpn_add_unit_test(error)
vpn_add_unit_test(log)
vpn_add_unit_test(buffer)
vpn_add_unit_test(hkdf)
vpn_add_unit_test(crypto)
