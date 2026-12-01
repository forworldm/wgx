cmake_minimum_required(VERSION 3.16)

project(wgx LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)

pkg_check_modules(CARES REQUIRED IMPORTED_TARGET libcares)
pkg_check_modules(LIBUV REQUIRED IMPORTED_TARGET libuv)
pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)

option(WGX_IO_URING "Enable batched TUN writes when liburing is available" ON)
if(WGX_IO_URING AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    pkg_check_modules(LIBURING IMPORTED_TARGET liburing>=2.0)
endif()

add_executable(wgx
    src/main.c
    src/blake2s.c
    src/crypto.c
    src/tai64n.c
    src/replay.c
    src/allowedips.c
    src/ip_gso.c
    src/noise.c
    src/tun.c
    src/tun_reader.c
    src/tun_writer.c
    src/device.c
    src/timers.c
    src/uapi.c
    src/tcpstack.c
    src/tcp_worker.c
    src/socks5.c
    src/forward.c
    src/conf.c
)

target_include_directories(wgx PRIVATE
    src
)

target_link_libraries(wgx PRIVATE
    PkgConfig::CARES
    PkgConfig::LIBUV
    PkgConfig::SODIUM
    Threads::Threads
)

if(WGX_IO_URING AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET PkgConfig::LIBURING)
    target_compile_definitions(wgx PRIVATE WGX_HAVE_LIBURING=1)
    target_link_libraries(wgx PRIVATE PkgConfig::LIBURING)
endif()

enable_testing()

option(WGX_BUILD_TESTS "Build the tun_writer unit tests" ON)
if(WGX_BUILD_TESTS)
    add_executable(test_tun_writer
        tests/test_tun_writer.c
        src/tun_writer.c
    )
    target_include_directories(test_tun_writer PRIVATE src)
    target_link_libraries(test_tun_writer PRIVATE
        PkgConfig::LIBUV
        Threads::Threads
    )
    if(TARGET PkgConfig::LIBURING)
        target_compile_definitions(test_tun_writer PRIVATE WGX_HAVE_LIBURING=1)
        target_link_libraries(test_tun_writer PRIVATE PkgConfig::LIBURING)
        target_link_options(test_tun_writer PRIVATE "-Wl,--wrap=io_uring_submit")
    endif()
    add_test(NAME tun_writer COMMAND test_tun_writer)

    add_executable(test_tun_reader
        tests/test_tun_reader.c
        src/tun_reader.c
    )
    target_include_directories(test_tun_reader PRIVATE src)
    target_link_libraries(test_tun_reader PRIVATE
        PkgConfig::LIBUV
        Threads::Threads
    )
    if(TARGET PkgConfig::LIBURING)
        target_compile_definitions(test_tun_reader PRIVATE WGX_HAVE_LIBURING=1)
        target_link_libraries(test_tun_reader PRIVATE PkgConfig::LIBURING)
        target_link_options(test_tun_reader PRIVATE
            "-Wl,--wrap=io_uring_submit"
            "-Wl,--wrap=io_uring_register"
            "-Wl,--wrap=uv_hrtime"
        )
    endif()
    add_test(NAME tun_reader COMMAND test_tun_reader)
endif()

install(TARGETS wgx
    RUNTIME DESTINATION bin
)
