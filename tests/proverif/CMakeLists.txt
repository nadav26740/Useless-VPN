# ProVerif models of the login (tests/proverif/README.md). Each model is login.pvl followed by
# one login*.pv, and runs as the CTest test proverif.<model> when proverif is installed.

find_program(PROVERIF proverif)
if (NOT PROVERIF)
    message(STATUS "proverif not found: the login model checks are skipped")
    return()
endif ()

set(lib "${CMAKE_CURRENT_SOURCE_DIR}/login.pvl")
file(GLOB models CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/login*.pv")
file(READ "${lib}" lib_text)

foreach (model_file IN LISTS models)
    get_filename_component(model "${model_file}" NAME_WE)
    set(joined "${CMAKE_CURRENT_BINARY_DIR}/${model}.pv")

    # Joined when CMake configures; an edit to either file configures again.
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${lib}" "${model_file}")
    file(READ "${model_file}" model_text)
    file(WRITE "${joined}" "${lib_text}\n${model_text}")
    add_test(NAME proverif.${model} COMMAND "${PROVERIF}" "${joined}")

    # ProVerif prints "RESULT <query> is true." for each query. In the *_reach models every query
    # is expected to be false: that is how ProVerif shows an event can happen.
    if (model MATCHES "_reach$")
        set(pass "is false\\.")
        set(fail "is true\\.|cannot be proved|Error")
    else ()
        set(pass "is true\\.")
        set(fail "is false\\.|cannot be proved|Error")
    endif ()
    set_tests_properties(proverif.${model} PROPERTIES
        PASS_REGULAR_EXPRESSION "${pass}"
        FAIL_REGULAR_EXPRESSION "${fail}"
        TIMEOUT 600
        LABELS proverif)
endforeach ()
