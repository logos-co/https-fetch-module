cmake_minimum_required(VERSION 3.24)
project(logos_https_fetch_module LANGUAGES CXX)

find_package(LogosSdk REQUIRED)

set(LOGOS_GENERATED_DIR "${CMAKE_CURRENT_SOURCE_DIR}/generated" CACHE PATH
    "Directory containing generated https_fetch_module bindings")
set(LOGOS_PLACEMENT "direct" CACHE STRING "Logos placement mode (direct or process)")
option(LOGOS_SHARED_RUNTIME "Link the shared C++ runtime (requires LOGOS_PLACEMENT=process)" OFF)

set(LOGOS_OPENSSL_INCLUDE_DIR "" CACHE PATH "Explicit include directory for static PIC OpenSSL")
set(LOGOS_OPENSSL_SSL_LIB "" CACHE FILEPATH "Explicit path to static PIC libssl.a")
set(LOGOS_OPENSSL_CRYPTO_LIB "" CACHE FILEPATH "Explicit path to static PIC libcrypto.a")

add_library(logos_https_fetch_module SHARED
    "${LOGOS_GENERATED_DIR}/https_fetch_module_module.cpp"
    src/url_ssrf.cpp
    src/http_client.cpp
    src/tls_trust.cpp
    src/tls_windows.cpp
    src/files.cpp
    src/spool.cpp
    src/https_fetch_module.cpp
)

target_include_directories(logos_https_fetch_module PRIVATE
    "${LOGOS_GENERATED_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
)

if(LOGOS_OPENSSL_SSL_LIB AND LOGOS_OPENSSL_CRYPTO_LIB AND LOGOS_OPENSSL_INCLUDE_DIR)
    target_include_directories(logos_https_fetch_module PRIVATE "${LOGOS_OPENSSL_INCLUDE_DIR}")
    target_link_libraries(logos_https_fetch_module PRIVATE
        "${LOGOS_OPENSSL_SSL_LIB}"
        "${LOGOS_OPENSSL_CRYPTO_LIB}"
    )
else()
    find_package(OpenSSL REQUIRED)
    target_link_libraries(logos_https_fetch_module PRIVATE OpenSSL::SSL OpenSSL::Crypto)
endif()

if(WIN32)
    target_link_libraries(logos_https_fetch_module PRIVATE crypt32 ws2_32 advapi32)
endif()

set_source_files_properties(
    src/url_ssrf.cpp
    src/http_client.cpp
    src/tls_trust.cpp
    src/tls_windows.cpp
    src/files.cpp
    src/spool.cpp
    src/https_fetch_module.cpp
    PROPERTIES COMPILE_OPTIONS "-Wall;-Wextra;-Wpedantic;-Werror"
)

set(_cfg_args
    TARGET logos_https_fetch_module
    EXPORTS_MAP "${LOGOS_GENERATED_DIR}/https_fetch_module.map"
    EXPORTS_EXP "${LOGOS_GENERATED_DIR}/https_fetch_module.exp"
    PLACEMENT "${LOGOS_PLACEMENT}"
)
if(LOGOS_SHARED_RUNTIME)
    list(APPEND _cfg_args SHARED_RUNTIME)
endif()

logos_configure_module_target(${_cfg_args})
