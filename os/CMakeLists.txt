add_library(vpn_os STATIC
    src/placeholder.c
)
target_include_directories(vpn_os PUBLIC include)
target_link_libraries(vpn_os PUBLIC vpn_common PkgConfig::LIBMNL PkgConfig::LIBNFTNL)
