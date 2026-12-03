# Sources are globbed, so adding a file never means editing a shared list.

# vpn_add_library(<name> <public dependency>...)
# Static library from src/*.cpp (main.cpp is left out), with public headers in include/.
function(vpn_add_library name)
    file(GLOB sources CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp)
    list(FILTER sources EXCLUDE REGEX "/main\\.cpp$")
    if (NOT sources)
        set(sources ${CMAKE_BINARY_DIR}/empty.cpp)
        file(TOUCH ${sources})
    endif()
    add_library(${name} STATIC ${sources})
    target_include_directories(${name} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_link_libraries(${name} PUBLIC ${ARGN})
endfunction()

# vpn_add_program(<name> GLOBS <pattern>... LIBS <library>...)
# Executable from every file matching the patterns. Skipped while none of them is a main.cpp.
function(vpn_add_program name)
    cmake_parse_arguments(ARG "" "" "GLOBS;LIBS" ${ARGN})
    list(TRANSFORM ARG_GLOBS PREPEND ${CMAKE_CURRENT_SOURCE_DIR}/)
    file(GLOB sources CONFIGURE_DEPENDS ${ARG_GLOBS})
    if (sources MATCHES "/main\\.cpp")
        add_executable(${name} ${sources})
        target_link_libraries(${name} PRIVATE ${ARG_LIBS})
        install(TARGETS ${name} RUNTIME DESTINATION bin)
    endif()
endfunction()
