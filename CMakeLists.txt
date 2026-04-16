# CMakeLists.txt
cmake_minimum_required(VERSION 3.16)
project(DPSS CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ----------------------------------------------------------------
# MCL library - use add_subdirectory for proper ABI compatibility
# ----------------------------------------------------------------
set(MCL_USE_GMP ON CACHE BOOL "Use GMP for MCL" FORCE)
set(MCL_USE_LLVM OFF CACHE BOOL "Disable LLVM backend" FORCE)
set(MCL_BUILD_SAMPLE OFF CACHE BOOL "Don't build MCL samples" FORCE)
set(MCL_BUILD_TESTING OFF CACHE BOOL "Don't build MCL tests" FORCE)

add_subdirectory(mcl EXCLUDE_FROM_ALL)

# Propagate MCL_USE_GMP=1 to all targets that link mcl_st.
# Without this, the Op struct layout differs between mcl_st (compiled with GMP)
# and our code (compiled without GMP), causing Fr::op_ to appear uninitialized.
target_compile_definitions(mcl_st PUBLIC MCL_USE_GMP=1)

# MCL include directory
set(MCL_INCLUDE_DIR "${CMAKE_SOURCE_DIR}/mcl/include")
include_directories(${MCL_INCLUDE_DIR})

# Use STATIC library (mcl_st) to avoid template static member duplication issue.
# With shared library (mcl), FpT<1,256>::op_ has two instances:
#   one in libmcl.dylib (initialized by initPairing) and one in the executable (uninitialized).
# With static library (mcl_st), all code is linked together with a single op_ instance.

# Find GMP library
find_library(GMP_LIB NAMES gmp HINTS /opt/homebrew/lib /usr/local/lib)
find_library(GMPXX_LIB NAMES gmpxx HINTS /opt/homebrew/lib /usr/local/lib)
find_path(GMP_INCLUDE_DIR NAMES gmp.h gmpxx.h HINTS /opt/homebrew/include /usr/local/include)
if(NOT GMP_LIB)
    message(FATAL_ERROR "GMP library not found. Install with: brew install gmp")
endif()
if(NOT GMP_INCLUDE_DIR)
    message(FATAL_ERROR "GMP headers not found. Install with: brew install gmp")
endif()
message(STATUS "Found GMP: ${GMP_LIB}")
message(STATUS "Found GMP include: ${GMP_INCLUDE_DIR}")

# Add GMP include path globally so MCL_USE_GMP=1 can find gmpxx.h
include_directories(${GMP_INCLUDE_DIR})

# ----------------------------------------------------------------
# Core library
# ----------------------------------------------------------------
set(DPSS_SOURCES
    src/utils.cpp
    src/kzg.cpp
    src/bls.cpp
    src/vss.cpp
    src/coupled_sharing.cpp
    src/batch_gen.cpp
    src/refresh.cpp
    src/reconstruct.cpp
    src/dpss.cpp
)

add_library(dpss_core STATIC ${DPSS_SOURCES})

target_link_libraries(dpss_core mcl_st ${GMP_LIB} pthread)
target_include_directories(dpss_core PUBLIC ${CMAKE_SOURCE_DIR}/src)

# ----------------------------------------------------------------
# Test executables
# ----------------------------------------------------------------
enable_testing()

foreach(TEST_NAME test_kzg test_bls test_vss test_handoff test_dpss)
    add_executable(${TEST_NAME} tests/${TEST_NAME}.cpp)
    target_link_libraries(${TEST_NAME} dpss_core)
    add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME})
endforeach()

# Minimal MCL test (standalone, no dpss_core dependency)
add_executable(test_mcl_minimal tests/test_mcl_minimal.cpp)
target_link_libraries(test_mcl_minimal mcl_st ${GMP_LIB} pthread)

# Lagrange benchmark (not a CTest target)
add_executable(bench_lagrange tests/bench_lagrange.cpp)
target_link_libraries(bench_lagrange dpss_core)

# ----------------------------------------------------------------
# Evaluation benchmarks
# ----------------------------------------------------------------
foreach(BENCH_NAME bench_scalability_n bench_scalability_m bench_dynamic bench_micro test_thread_safety)
    add_executable(${BENCH_NAME} evaluation/${BENCH_NAME}.cpp)
    target_link_libraries(${BENCH_NAME} dpss_core)
endforeach()

# ----------------------------------------------------------------
# Build type
# ----------------------------------------------------------------
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# Release flags: aggressive optimisation for benchmark accuracy
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -march=native -flto -fomit-frame-pointer")
set(CMAKE_CXX_FLAGS_DEBUG   "-g -O0")

# Enable LTO for Release builds (requires CMake 3.9+)
if(CMAKE_BUILD_TYPE STREQUAL "Release")
    include(CheckIPOSupported)
    check_ipo_supported(RESULT _ipo_ok OUTPUT _ipo_err)
    if(_ipo_ok)
        set_property(TARGET dpss_core PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
    endif()
endif()
