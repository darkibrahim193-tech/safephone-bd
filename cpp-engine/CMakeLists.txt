# SafePhone BD — C++ binary inspection engine (Phase 05.5).
#
# Host build (unit tests + benchmark):
#   cmake -S cpp-engine -B build-cpp && cmake --build build-cpp
#   ./build-cpp/binary_inspect_tests
#
# Android build: Gradle externalNativeBuild points here when the
# `safephone.cmake` project property is set (see app/build.gradle.kts);
# otherwise the prebuilt .so files in app/src/main/jniLibs are packaged,
# the same arrangement as the Rust engine. build-native.sh rebuilds
# those .so files directly with the NDK clang++ drivers.
cmake_minimum_required(VERSION 3.22)
project(safephone_binary CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(safephone_binary_core STATIC src/binary_inspect.cpp)
target_include_directories(safephone_binary_core PUBLIC include)
target_compile_options(safephone_binary_core PRIVATE
    -Wall -Wextra -Werror)

if(ANDROID)
    add_library(safephone_binary SHARED src/jni_bridge.cpp)
    target_link_libraries(safephone_binary PRIVATE safephone_binary_core)
    target_compile_options(safephone_binary PRIVATE
        -Wall -Wextra -Werror -fvisibility=hidden)
    # 16 KB page-size alignment for modern Android devices.
    target_link_options(safephone_binary PRIVATE
        "-Wl,-z,max-page-size=16384" "-Wl,--gc-sections"
        "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/exports.map"
        "-Wl,--exclude-libs,ALL")
else()
    enable_testing()
    add_executable(binary_inspect_tests tests/test_binary_inspect.cpp)
    target_link_libraries(binary_inspect_tests PRIVATE safephone_binary_core)
    target_compile_options(binary_inspect_tests PRIVATE -Wall -Wextra -Werror)
    add_test(NAME binary_inspect_tests COMMAND binary_inspect_tests)
endif()
