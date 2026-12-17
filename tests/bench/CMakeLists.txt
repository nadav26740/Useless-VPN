# Benchmarks for profiling (not run by ctest). See tests/bench/README.md.
add_executable(bench_data_path bench_data_path.cpp)
target_link_libraries(bench_data_path PRIVATE vpn_client_core vpn_server_core)
target_include_directories(bench_data_path PRIVATE ${PROJECT_SOURCE_DIR}/tests)
