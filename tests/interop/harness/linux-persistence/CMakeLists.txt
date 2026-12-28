cmake_minimum_required(VERSION 3.20)
project(persist_probe LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXPORT_NO_PACKAGE_REGISTRY ON)
set(TESTING OFF CACHE BOOL "" FORCE)
add_subdirectory("${MLS_SOURCE}" mlspp)
foreach(t hpke mlspp bytes tls_syntax)
  target_compile_options(${t} PRIVATE -Wno-error)
endforeach()
add_executable(persist_probe probe.cpp
  "${DAVE_SOURCE}/src/mls/persisted_key_pair.cpp"
  "${DAVE_SOURCE}/src/mls/detail/persisted_key_pair_generic.cpp"
  "${DAVE_SOURCE}/src/mls/detail/persisted_key_pair_null.cpp"
  "${DAVE_SOURCE}/src/mls/parameters.cpp"
  "${DAVE_SOURCE}/src/logger.cpp")
target_include_directories(persist_probe PRIVATE "${DAVE_SOURCE}/includes" "${DAVE_SOURCE}/src")
target_link_libraries(persist_probe PRIVATE mlspp)
