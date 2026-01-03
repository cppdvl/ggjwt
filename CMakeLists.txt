cmake_minimum_required(VERSION 3.25)
project(ggjwt)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_BUILD_TYPE Debug)
set(CMAKE_EXPORT_COMPILE_COMMANDS True)
set(CMAKE_VERBOSE_BUILD True)

option(GGJWT_DEBUG "Enable debug output" OFF)
if(GGJWT_DEBUG)
  add_compile_definitions(GGJWT_DEBUG=1)
  message(STATUS "GGJWT_DEBUG enabled")
endif()

option(USE_OPENSSL_1 "Use OpenSSL 1.x instead of OpenSSL 3.x" OFF)

add_library(ssl STATIC IMPORTED)
add_library(crypto STATIC IMPORTED)

if(USE_OPENSSL_1)
  message(STATUS "Using OpenSSL 1.x")
  add_compile_definitions(USE_OPENSSL_1=1)
  set_target_properties(ssl PROPERTIES
    IMPORTED_LOCATION /opt/homebrew/Cellar/openssl@1.1/1.1.1v/lib/libssl.a
    INTERFACE_INCLUDE_DIRECTORIES /opt/homebrew/Cellar/openssl@1.1/1.1.1v/include)
  set_target_properties(crypto PROPERTIES
    IMPORTED_LOCATION /opt/homebrew/Cellar/openssl@1.1/1.1.1v/lib/libcrypto.a
    INTERFACE_INCLUDE_DIRECTORIES /opt/homebrew/Cellar/openssl@1.1/1.1.1v/include)
else()
  message(STATUS "Using OpenSSL 3.x")
  set_target_properties(ssl PROPERTIES
    IMPORTED_LOCATION /opt/homebrew/Cellar/openssl@3/3.6.0/lib/libssl.a
    INTERFACE_INCLUDE_DIRECTORIES /opt/homebrew/Cellar/openssl@3/3.6.0/include)
  set_target_properties(crypto PROPERTIES
    IMPORTED_LOCATION /opt/homebrew/Cellar/openssl@3/3.6.0/lib/libcrypto.a
    INTERFACE_INCLUDE_DIRECTORIES /opt/homebrew/Cellar/openssl@3/3.6.0/include)
endif()


add_library(ggjwt STATIC src/JWT.cpp src/JWT.h)
target_link_libraries(ggjwt PUBLIC ssl crypto)

add_executable(ggjwt_test src/main.cpp)
target_link_libraries(ggjwt_test PRIVATE ggjwt)

# Google Test
# Option 1: Use find_package (requires googletest installed, e.g., brew install googletest)
# Option 2: FetchContent (commented out, enable if you prefer downloading)

find_package(GTest QUIET)

if(GTest_FOUND)
  message(STATUS "Found GTest via find_package")
else()
  message(STATUS "GTest not found via find_package, using FetchContent")
  include(FetchContent)
  FetchContent_Declare(
    googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG v1.14.0
  )
  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(googletest)
endif()

enable_testing()

add_executable(jwt_gtest tests/JWT_test.cpp)
target_include_directories(jwt_gtest PRIVATE ${CMAKE_SOURCE_DIR}/src ${CMAKE_BINARY_DIR}/_deps/googletest-src/googletest/include)
target_link_libraries(jwt_gtest PRIVATE ggjwt ${CMAKE_BINARY_DIR}/lib/libgtest.a ${CMAKE_BINARY_DIR}/lib/libgtest_main.a)

include(GoogleTest)
gtest_discover_tests(jwt_gtest)

