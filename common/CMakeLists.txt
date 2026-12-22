vpn_add_library(vpn_common PkgConfig::OPENSSL Threads::Threads)
set_source_files_properties(src/version.cpp PROPERTIES
    COMPILE_DEFINITIONS "VPN_SOFTWARE_VERSION=\"${PROJECT_VERSION}\"")
