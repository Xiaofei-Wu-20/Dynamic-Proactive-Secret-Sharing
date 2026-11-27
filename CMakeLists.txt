cmake_minimum_required(VERSION 3.16)
project(DPSS CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ----------------------------------------------------------------
# mcl (bundled in mcl/)
# ----------------------------------------------------------------
set(MCL_USE_GMP ON CACHE BOOL "Use GMP for MCL" FORCE)
set(MCL_USE_LLVM OFF CACHE BOOL "Disable LLVM backend" FORCE)
set(MCL_BUILD_SAMPLE OFF CACHE BOOL "Don't build MCL samples" FORCE)
set(MCL_BUILD_TESTING OFF CACHE BOOL "Don't build MCL tests" FORCE)

add_subdirectory(mcl EXCLUDE_FROM_ALL)

# The static library mcl_st is used, so that the static members of the mcl
# field templates exist once per executable. MCL_USE_GMP=1 must reach every
# target that includes the mcl headers, because it changes the layout of the
# mcl structures.
target_compile_definitions(mcl_st PUBLIC MCL_USE_GMP=1)
include_directories(${CMAKE_SOURCE_DIR}/mcl/include)

# ----------------------------------------------------------------
# GMP
# ----------------------------------------------------------------
find_library(GMP_LIB NAMES gmp HINTS /opt/homebrew/lib /usr/local/lib)
find_path(GMP_INCLUDE_DIR NAMES gmp.h gmpxx.h HINTS /opt/homebrew/include /usr/local/include)
if(NOT GMP_LIB OR NOT GMP_INCLUDE_DIR)
    message(FATAL_ERROR "GMP not found. Install libgmp with its C++ headers (see README.md).")
endif()
message(STATUS "Found GMP: ${GMP_LIB}")
message(STATUS "Found GMP include: ${GMP_INCLUDE_DIR}")
include_directories(${GMP_INCLUDE_DIR})

# ----------------------------------------------------------------
# Core library
# ----------------------------------------------------------------
add_library(dpss_core STATIC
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

target_link_libraries(dpss_core mcl_st ${GMP_LIB} pthread)
target_include_directories(dpss_core PUBLIC ${CMAKE_SOURCE_DIR}/src)

# ----------------------------------------------------------------
# Tests
# ----------------------------------------------------------------
enable_testing()

foreach(TEST_NAME test_kzg test_bls test_vss test_handoff test_dpss)
    add_executable(${TEST_NAME} tests/${TEST_NAME}.cpp)
    target_link_libraries(${TEST_NAME} dpss_core)
    add_test(NAME ${TEST_NAME} COMMAND ${TEST_NAME})
endforeach()

# ----------------------------------------------------------------
# Benchmarks (write their CSV files to evaluation/results)
# ----------------------------------------------------------------
foreach(BENCH_NAME bench_scalability_n bench_dynamic bench_micro)
    add_executable(${BENCH_NAME} evaluation/${BENCH_NAME}.cpp)
    target_link_libraries(${BENCH_NAME} dpss_core)
    target_compile_definitions(${BENCH_NAME} PRIVATE
        DPSS_RESULTS_DIR="${CMAKE_SOURCE_DIR}/evaluation/results")
endforeach()

# ----------------------------------------------------------------
# Build type and flags of the targets above (mcl keeps its own flags).
# NDEBUG is not defined, so the assertions of the tests stay active.
# ----------------------------------------------------------------
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_CXX_FLAGS_RELEASE "-O3 -march=native -flto -fomit-frame-pointer")
set(CMAKE_CXX_FLAGS_DEBUG   "-g -O0")

if(CMAKE_BUILD_TYPE STREQUAL "Release")
    include(CheckIPOSupported)
    check_ipo_supported(RESULT _ipo_ok OUTPUT _ipo_err)
    if(_ipo_ok)
        set_property(TARGET dpss_core PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
    endif()
endif()
