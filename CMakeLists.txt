cmake_minimum_required(VERSION 3.13)
project(multiplexd
    LANGUAGES C
    HOMEPAGE_URL "https://github.com/hexian000/multiplexd")

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

function(get_git_version)
    find_package(Git)
    if(NOT GIT_FOUND)
        return()
    endif()
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" rev-parse --git-dir
        WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
        RESULT_VARIABLE RESULT
        OUTPUT_VARIABLE GIT_DIR
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    if(RESULT)
        return()
    endif()
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" for-each-ref --points-at=HEAD --sort=refname
            --count=1 "--format=%(refname:strip=2)" refs/tags/
        WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
        OUTPUT_VARIABLE GIT_VERSION
        OUTPUT_STRIP_TRAILING_WHITESPACE)
    if("${GIT_VERSION}" STREQUAL "")
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" rev-parse --short HEAD
            WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
            OUTPUT_VARIABLE GIT_HEAD
            OUTPUT_STRIP_TRAILING_WHITESPACE)
        set(GIT_VERSION "git-${GIT_HEAD}")
    endif()
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" diff --quiet HEAD --
        WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
        RESULT_VARIABLE RESULT)
    if(RESULT)
        set(GIT_VERSION "${GIT_VERSION}+")
    endif()
    set(PROJECT_VERSION_STRING "${GIT_VERSION}" PARENT_SCOPE)
endfunction(get_git_version)

if("${PROJECT_VERSION_STRING}" STREQUAL "")
    set(PROJECT_VERSION_STRING "dev")
    get_git_version()
endif()
message(STATUS "Project version: ${PROJECT_VERSION_STRING}")

include(CTest)

option(ENABLE_SANITIZERS "Enable address, leak, undefined sanitizer" OFF)
option(BUILD_STATIC "Build a static executable" OFF)
option(BUILD_PIE "Build a position independent executable" OFF)
option(FORCE_POSIX "Build the core features using POSIX.1 APIs only" OFF)
option(ENABLE_THREADS "Enable thread offloading" OFF)
option(LINK_STATIC_LIBS "Link against static libraries" OFF)
option(ENABLE_SYSTEMD "Enable systemd integration" OFF)
set(USE_TLS_LIBRARY "auto" CACHE STRING
    "TLS library to use: auto|openssl|mbedtls|none")
set_property(CACHE USE_TLS_LIBRARY PROPERTY STRINGS
    auto openssl mbedtls none)

if(ENABLE_SANITIZERS AND BUILD_STATIC)
    message(FATAL_ERROR "ENABLE_SANITIZERS is incompatible with BUILD_STATIC")
endif()

if(ENABLE_SYSTEMD AND BUILD_STATIC)
    message(FATAL_ERROR "ENABLE_SYSTEMD requires shared linking (BUILD_STATIC=OFF)")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(BUILD_PIE)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -ffile-prefix-map=${PROJECT_SOURCE_DIR}/=")
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -ffunction-sections -fdata-sections")
    set(CMAKE_C_FLAGS_MINSIZEREL "${CMAKE_C_FLAGS_MINSIZEREL} -ffunction-sections -fdata-sections")
    set(CMAKE_EXE_LINKER_FLAGS_RELEASE "${CMAKE_EXE_LINKER_FLAGS_RELEASE} -s -Wl,--gc-sections")
    set(CMAKE_EXE_LINKER_FLAGS_MINSIZEREL "${CMAKE_EXE_LINKER_FLAGS_MINSIZEREL} -s -Wl,--gc-sections")
    if(ENABLE_SANITIZERS)
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-omit-frame-pointer -fsanitize=address,leak,undefined -fstack-protector-all")
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fno-omit-frame-pointer -fsanitize=address,leak,undefined")
    endif()
    if(CMAKE_INTERPROCEDURAL_OPTIMIZATION)
        set(CMAKE_C_COMPILE_OPTIONS_IPO -flto -fno-fat-lto-objects)
        set(CMAKE_C_LINK_OPTIONS_IPO -flto -flto-partition=none -fuse-linker-plugin)
    else()
        # Ensure fat-LTO .a is not pulled through lto-wrapper.
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fno-use-linker-plugin")
        set(CMAKE_SHARED_LINKER_FLAGS "${CMAKE_SHARED_LINKER_FLAGS} -fno-use-linker-plugin")
        set(CMAKE_MODULE_LINKER_FLAGS "${CMAKE_MODULE_LINKER_FLAGS} -fno-use-linker-plugin")
    endif()
    if(BUILD_STATIC AND BUILD_PIE)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static-pie")
    elseif(BUILD_STATIC)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static")
    elseif(CMAKE_POSITION_INDEPENDENT_CODE)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -pie")
    endif()
    if(NOT BUILD_STATIC AND LINK_STATIC_LIBS)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static-libgcc")
    endif()
elseif(CMAKE_C_COMPILER_ID MATCHES "Clang")
    set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -ffile-prefix-map=${PROJECT_SOURCE_DIR}/=")
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -ffunction-sections -fdata-sections")
    set(CMAKE_C_FLAGS_MINSIZEREL "${CMAKE_C_FLAGS_MINSIZEREL} -ffunction-sections -fdata-sections")
    set(CMAKE_EXE_LINKER_FLAGS_RELEASE "${CMAKE_EXE_LINKER_FLAGS_RELEASE} -s -Wl,--gc-sections")
    set(CMAKE_EXE_LINKER_FLAGS_MINSIZEREL "${CMAKE_EXE_LINKER_FLAGS_MINSIZEREL} -s -Wl,--gc-sections")
    if(ENABLE_SANITIZERS)
        set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -fno-omit-frame-pointer -fsanitize=address,leak,undefined -fstack-protector-all")
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fno-omit-frame-pointer -fsanitize=address,leak,undefined")
    endif()
    if(CMAKE_INTERPROCEDURAL_OPTIMIZATION)
        set(CMAKE_C_COMPILE_OPTIONS_IPO -flto)
    endif()
    if(BUILD_STATIC AND BUILD_PIE)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static-pie")
    elseif(BUILD_STATIC)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static")
    elseif(CMAKE_POSITION_INDEPENDENT_CODE)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -pie")
    endif()
    if(NOT BUILD_STATIC AND LINK_STATIC_LIBS)
        set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static-libgcc")
    endif()
endif()

if(FORCE_POSIX)
    message(STATUS "POSIX-compliant system: ${CMAKE_SYSTEM_NAME} ${CMAKE_SYSTEM_VERSION}")
    list(APPEND CMAKE_REQUIRED_DEFINITIONS "-D_POSIX_C_SOURCE=200809L")
else()
    message(STATUS "Unix-like system: ${CMAKE_SYSTEM_NAME} ${CMAKE_SYSTEM_VERSION}")
    list(APPEND CMAKE_REQUIRED_DEFINITIONS "-D_GNU_SOURCE")
endif()

if(BUILD_TESTING)
    add_custom_target(check COMMAND ${CMAKE_CTEST_COMMAND})

    # Unit tests of the smoke and benchmark scripts themselves; they spawn no
    # real process and bind at most an ephemeral loopback port.
    find_package(Python3 COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME linearity_test_test
            COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/scripts/linearity_test_test.py")
        add_test(NAME smoke_test_test
            COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/scripts/smoke_test_test.py")
        # bench.py refuses to run outside the project root.
        add_test(NAME bench_test
            COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/scripts/bench_test.py"
            WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
        add_test(NAME gprof_test
            COMMAND "${Python3_EXECUTABLE}"
                "${PROJECT_SOURCE_DIR}/scripts/gprof_test.py"
            WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
    endif()
endif()

include(CheckCSourceCompiles)
include(CheckLibraryExists)

check_library_exists(m floor "" LIBM)

if(ENABLE_THREADS)
    find_package(Threads)
    if(Threads_FOUND)
        set(CMAKE_REQUIRED_QUIET TRUE)
        check_c_source_compiles(
            "#ifdef __STDC_NO_THREADS__
#error \"no threads\"
#endif
int main(void){return 0;}"
            HAVE_C11_THREADS)
        check_c_source_compiles(
            "#ifdef __STDC_NO_ATOMICS__
#error \"no atomics\"
#endif
int main(void){return 0;}"
            HAVE_C11_ATOMICS)
        set(CMAKE_REQUIRED_QUIET FALSE)
        if(HAVE_C11_THREADS AND HAVE_C11_ATOMICS)
            set(WITH_THREADS TRUE)
        endif()
    endif()
endif()

if(WITH_THREADS)
    # Some 32-bit targets (e.g. mipsel, armv5, riscv32) have no native 64-bit
    # atomic instructions.  The <stdatomic.h> operations on 64-bit types -- the
    # atomic_uint_least64_t counters/gauges, compiled only WITH_THREADS -- then
    # lower to __atomic_*_8 calls that live in libatomic, which is not linked by
    # default.  HAVE_C11_ATOMICS above only proves the syntax compiles, not that
    # these ops link: probe that here (argc keeps the RMW from being folded away)
    # and record the extra library, if any, in LIBATOMIC.
    set(_atomic64_probe
        "#include <stdatomic.h>
#include <stdint.h>
atomic_uint_least64_t v;
int main(int argc, char **argv)
{
(void)argv;
(void)atomic_fetch_add_explicit(&v, (uint_least64_t)argc, memory_order_seq_cst);
return (int)atomic_load_explicit(&v, memory_order_seq_cst);
}")
    set(CMAKE_REQUIRED_QUIET TRUE)
    check_c_source_compiles("${_atomic64_probe}" HAVE_ATOMIC64_BUILTIN)
    if(NOT HAVE_ATOMIC64_BUILTIN)
        set(CMAKE_REQUIRED_LIBRARIES atomic)
        check_c_source_compiles("${_atomic64_probe}" HAVE_ATOMIC64_LIBATOMIC)
        unset(CMAKE_REQUIRED_LIBRARIES)
        if(HAVE_ATOMIC64_LIBATOMIC)
            set(LIBATOMIC atomic)
        else()
            message(WARNING
                "64-bit atomics link with neither a compiler builtin nor "
                "libatomic; the executable link is expected to fail")
        endif()
    endif()
    set(CMAKE_REQUIRED_QUIET FALSE)
endif()

add_subdirectory(contrib)
add_subdirectory(src)
