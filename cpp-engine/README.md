# C++ Binary Inspection Engine

Specialized native processing only: file signature detection, ELF/PE/
ZIP structure parsing, extension-mismatch findings. C++17, CMake,
zero external dependencies, bounded input (head/tail windows).

- Android build: `./build-native.sh` (NDK clang) into
  `../app/src/main/jniLibs/`; Gradle `externalNativeBuild` CMake path
  is also configured.
- Host tests: `cmake -S . -B ../build-cpp && cmake --build ../build-cpp
  && ../build-cpp/binary_inspect_tests`
