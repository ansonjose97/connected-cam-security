cmake_minimum_required(VERSION 3.16)
project(leica_cam_security C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# ---------------------------------------------------------------------------
# Hardened compiler flags
# Security rationale:
#   -Wall -Wextra -Werror           : catch common coding errors at compile time
#   -fstack-protector-strong        : detect stack buffer overflows at runtime
#                                     (IEC 62443-4-1 SI-1 / CRA Req. 1(b))
#   -D_FORTIFY_SOURCE=2             : enable glibc buffer-overflow checks on
#                                     string functions (compile + runtime)
#   -Wformat=2 -Wformat-security    : flag dangerous printf format strings
#   -Wconversion                    : warn on implicit numeric narrowing
#   -fno-strict-aliasing            : avoid undefined behaviour via aliasing
#   -pie / -fPIE                    : position-independent executable (ASLR)
#   -Wl,-z,relro -Wl,-z,now        : read-only relocations after startup
# ---------------------------------------------------------------------------
set(HARDENED_FLAGS
    -Wall
    -Wextra
    -Werror
    -Wformat=2
    -Wformat-security
    -Wconversion
    -fstack-protector-strong
    -D_FORTIFY_SOURCE=2
    -fno-strict-aliasing
    -fPIE
)

set(HARDENED_LINK_FLAGS
    -pie
    -Wl,-z,relro
    -Wl,-z,now
)

# ---------------------------------------------------------------------------
# Dependency discovery
# ---------------------------------------------------------------------------
find_package(PkgConfig REQUIRED)

# libsodium: Ed25519 signing/verification (secure boot)
pkg_check_modules(SODIUM REQUIRED libsodium)

# OpenSSL: TLS 1.3 context (telemetry channel)
pkg_check_modules(OPENSSL REQUIRED openssl)

# ---------------------------------------------------------------------------
# Main executable
# ---------------------------------------------------------------------------
add_executable(cam_security
    src/main.c
    src/secure_boot.c
    src/telemetry.c
    src/input_validation.c
)

target_include_directories(cam_security PRIVATE
    src
    ${SODIUM_INCLUDE_DIRS}
    ${OPENSSL_INCLUDE_DIRS}
)

target_compile_options(cam_security PRIVATE ${HARDENED_FLAGS})
target_link_options(cam_security PRIVATE ${HARDENED_LINK_FLAGS})

target_link_libraries(cam_security PRIVATE
    ${SODIUM_LIBRARIES}
    ${OPENSSL_LIBRARIES}
)

# ---------------------------------------------------------------------------
# Optional: static analysis via clang-tidy (runs during build if available)
# ---------------------------------------------------------------------------
find_program(CLANG_TIDY clang-tidy)
if(CLANG_TIDY)
    set_target_properties(cam_security PROPERTIES
        C_CLANG_TIDY "${CLANG_TIDY};--checks=cert-*,clang-analyzer-*,security-*"
    )
    message(STATUS "clang-tidy enabled")
endif()

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
install(TARGETS cam_security DESTINATION bin)

message(STATUS "Build configuration:")
message(STATUS "  libsodium: ${SODIUM_VERSION}")
message(STATUS "  OpenSSL  : ${OPENSSL_VERSION}")
message(STATUS "  Hardened flags: ${HARDENED_FLAGS}")
