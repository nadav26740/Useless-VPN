# The install rules (cmake/VpnInstall.cmake): run as a ctest with
#   cmake -DBUILD_DIR=<build tree> -DSOURCE_DIR=<source tree> -DWORK_DIR=<scratch> -P check_install.cmake
# Installs into WORK_DIR twice, with --prefix and with DESTDIR, and checks what arrived.
#
# Nothing outside WORK_DIR may change. Every installed path must be inside it, and at the end
# revert() undoes the rest: WORK_DIR is deleted, and the build tree's install_manifest.txt, which
# `cmake --install` rewrites and which the uninstall step reads (docs/install.md §5), is put back.

set(programs vpn-server vpnserverctl vpn-client vpnctl)
set(units vpn-server.service vpn-client.service)
set(examples server.conf.example client.conf.example)
set(polkit_rule 50-useless-vpn.rules)

set(manifest ${BUILD_DIR}/install_manifest.txt)
set(saved_manifest ${BUILD_DIR}/install_manifest.txt.saved-by-install-check)

function(fail message)
    message(SEND_ERROR "${message}")
endfunction()

# Moves a real install's manifest aside. A rename works even when `sudo cmake --install` left it
# owned by root. A run that was killed before revert() left its copy aside: that one is the real one.
function(save_manifest)
    if (EXISTS ${saved_manifest})
        file(RENAME ${saved_manifest} ${manifest})
    endif()
    if (EXISTS ${manifest})
        file(SHA256 ${manifest} hash)
        set(manifest_hash ${hash} PARENT_SCOPE)
        file(RENAME ${manifest} ${saved_manifest})
    endif()
endfunction()

# Undoes everything the test changed. Called at the end and before any FATAL_ERROR.
function(revert)
    file(REMOVE_RECURSE ${WORK_DIR})
    file(REMOVE ${manifest})
    if (EXISTS ${saved_manifest})
        file(RENAME ${saved_manifest} ${manifest})
    endif()
endfunction()

function(install_into prefix destdir)
    execute_process(COMMAND ${CMAKE_COMMAND} -E env DESTDIR=${destdir}
                            ${CMAKE_COMMAND} --install ${BUILD_DIR} --prefix ${prefix}
                    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE output)
    if (NOT 0 EQUAL result)
        revert()
        message(FATAL_ERROR "cmake --install failed:\n${output}")
    endif()
    # The manifest lists every file the install wrote, without DESTDIR.
    file(STRINGS ${manifest} written)
    if (NOT written)
        fail("cmake --install wrote no manifest")
    endif()
    foreach (path ${written})
        set(path "${destdir}${path}")
        if (NOT path MATCHES "^${WORK_DIR}/" OR NOT EXISTS "${path}")
            fail("the install wrote outside ${WORK_DIR}: ${path}")
        endif()
    endforeach()
endfunction()

# Checks the installed polkit rule: config/50-useless-vpn.rules unchanged.
function(check_polkit_rule path)
    if (NOT EXISTS ${path})
        fail("${polkit_rule} is missing: ${path}")
        return()
    endif()
    file(READ ${path} installed)
    file(READ ${SOURCE_DIR}/config/${polkit_rule} original)
    if (NOT installed STREQUAL original)
        fail("${path} differs from config/${polkit_rule}")
    endif()
endfunction()

# Checks one installed unit: ExecStart and ExecStopPost point at <prefix>/bin, and the rest is
# config/<unit> unchanged.
function(check_unit path prefix)
    get_filename_component(unit ${path} NAME)
    if (NOT EXISTS ${path})
        fail("${unit} is missing: ${path}")
        return()
    endif()
    file(READ ${path} installed)
    file(READ ${SOURCE_DIR}/config/${unit} original)
    string(REPLACE "/usr/local/bin/" "${prefix}/bin/" expected "${original}")
    if (NOT installed STREQUAL expected)
        fail("${unit} differs from config/${unit} beyond the bin path:\n${installed}")
    endif()
    string(REGEX MATCHALL "Exec[A-Za-z]+=\\+?[^ \n]+" commands "${installed}")
    if (NOT commands)
        fail("${unit} has no Exec lines")
    endif()
    foreach (command ${commands})
        string(REGEX REPLACE "^Exec[A-Za-z]+=\\+?" "" program "${command}")
        if (NOT program MATCHES "^${prefix}/bin/")
            fail("${unit}: ${command} isn't under ${prefix}/bin")
        endif()
    endforeach()
endfunction()

file(REMOVE_RECURSE ${WORK_DIR})
save_manifest()

# 1. --prefix: everything under it, and the units run the programs installed with them.
set(prefix ${WORK_DIR}/prefix)
install_into(${prefix} "")
foreach (program ${programs})
    if (NOT EXISTS ${prefix}/bin/${program})
        fail("${program} wasn't installed to ${prefix}/bin")
    endif()
endforeach()
foreach (unit ${units})
    check_unit(${prefix}/lib/systemd/system/${unit} ${prefix})
endforeach()
foreach (example ${examples})
    if (NOT EXISTS ${prefix}/share/doc/useless-vpn/${example})
        fail("${example} wasn't installed to ${prefix}/share/doc/useless-vpn")
    endif()
endforeach()
if (EXISTS ${BUILD_DIR}/install-units)
    fail("the rewritten units were left in ${BUILD_DIR}/install-units")
endif()
# Another prefix: the rule stays under it, since it names /usr/local/bin/vpn-client.
check_polkit_rule(${prefix}/share/polkit-1/rules.d/${polkit_rule})

# 2. DESTDIR, as a package build uses it: the paths inside the units leave DESTDIR out.
set(destdir ${WORK_DIR}/destdir)
install_into(/usr/local ${destdir})
foreach (unit ${units})
    check_unit(${destdir}/usr/local/lib/systemd/system/${unit} /usr/local)
endforeach()
# /usr/local: the rule goes where every polkit version reads it, outside the prefix.
check_polkit_rule(${destdir}/usr/share/polkit-1/rules.d/${polkit_rule})
if (EXISTS ${destdir}/usr/local/share/polkit-1)
    fail("the polkit rule was installed under /usr/local too")
endif()

# 3. systemd's own check, where it is installed. It also checks that ExecStart is executable.
#    Other units on the host may produce warnings: only lines about ours count.
find_program(SYSTEMD_ANALYZE systemd-analyze)
if (SYSTEMD_ANALYZE)
    set(paths)
    foreach (unit ${units})
        list(APPEND paths ${prefix}/lib/systemd/system/${unit})
    endforeach()
    execute_process(COMMAND ${SYSTEMD_ANALYZE} verify ${paths}
                    OUTPUT_VARIABLE output ERROR_VARIABLE output)
    string(REGEX MATCHALL "[^\n]*vpn-(server|client)\\.service[^\n]*" complaints "${output}")
    if (complaints)
        fail("systemd-analyze verify:\n${complaints}")
    endif()
else()
    message(STATUS "systemd-analyze not found: skipped its check")
endif()

# 4. Revert, and check that it worked.
revert()
if (EXISTS ${WORK_DIR})
    fail("${WORK_DIR} is still there")
endif()
if (DEFINED manifest_hash)
    file(SHA256 ${manifest} hash)
    if (NOT hash STREQUAL manifest_hash)
        fail("install_manifest.txt wasn't restored")
    endif()
elseif (EXISTS ${manifest})
    fail("install_manifest.txt was left behind, and there was none before")
endif()
