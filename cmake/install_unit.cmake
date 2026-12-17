# Runs at install time, from VpnInstall.cmake, for one unit. The prefix is only known now, because
# `cmake --install --prefix` can change it after configuring.
#
# In:  VPN_UNIT_SOURCE  the unit in config/, written for the default prefix /usr/local
#      VPN_UNIT_DIR     where it goes, relative to the prefix or absolute
#      VPN_UNIT_WORK    a folder in the build tree for the rewritten copy
# The copy is removed again, so a `sudo cmake --install` leaves no root-owned file in the build tree.

get_filename_component(unit "${VPN_UNIT_SOURCE}" NAME)
if (IS_ABSOLUTE "${VPN_UNIT_DIR}")
    set(destination "${VPN_UNIT_DIR}")
else()
    set(destination "${CMAKE_INSTALL_PREFIX}/${VPN_UNIT_DIR}")
endif()

file(READ "${VPN_UNIT_SOURCE}" text)
string(REPLACE "/usr/local/bin/" "${CMAKE_INSTALL_PREFIX}/bin/" text "${text}")
file(MAKE_DIRECTORY "${VPN_UNIT_WORK}")
file(WRITE "${VPN_UNIT_WORK}/${unit}" "${text}")
file(INSTALL DESTINATION "${destination}" TYPE FILE
     PERMISSIONS OWNER_READ OWNER_WRITE GROUP_READ WORLD_READ
     FILES "${VPN_UNIT_WORK}/${unit}")
file(REMOVE_RECURSE "${VPN_UNIT_WORK}")
