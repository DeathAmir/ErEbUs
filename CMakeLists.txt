cmake_minimum_required(VERSION 3.20)
project(Erebus LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_executable(erebus src/launcher.cpp)
if(WIN32)
  target_link_libraries(erebus PRIVATE shell32)
  set(EREBUS_DAEMON_FILE erebusd.exe)
else()
  set(EREBUS_DAEMON_FILE erebusd)
endif()
find_program(CARGO_EXECUTABLE cargo)
if(CARGO_EXECUTABLE)
  add_custom_target(erebusd_build
    COMMAND ${CARGO_EXECUTABLE} build --release --manifest-path ${CMAKE_SOURCE_DIR}/server/Cargo.toml
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
    COMMENT "Building the Rust control plane")
  add_dependencies(erebus erebusd_build)
  add_custom_command(TARGET erebus POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      ${CMAKE_SOURCE_DIR}/server/target/release/${EREBUS_DAEMON_FILE}
      $<TARGET_FILE_DIR:erebus>/${EREBUS_DAEMON_FILE})
endif()
