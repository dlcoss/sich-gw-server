cmake_minimum_required(VERSION 3.16)
project(sich_gw_server C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

option(SICH_ALLOW_LOCAL_LAB "Allow localhost/192.168.64.x lab connections" OFF)
option(SICH_USE_CI_TEST_PUBKEY "Embed deterministic CI test Ed25519 pubkey (lab tests only)" OFF)
option(SICH_BUILD_TESTS "Build unit and Win32 integration tests" ON)

set(CORE_SOURCES
    src/sich_zlib.c
    src/sich_cmdset.c
    src/sich_sanitizer.c
    src/sich_ed25519.c
    src/sich_config.c
)

if(WIN32)
    if(MSVC)
        set(GW_EXPORT_SRC src/msvc_exports.cpp)
    else()
        set(GW_EXPORT_SRC exports/gw_server.def)
    endif()
    add_library(GW_Server SHARED
        ${CORE_SOURCES}
        src/sich_tls.c
        src/sich_nat_relay.c
        src/dllmain.c
        ${GW_EXPORT_SRC}
    )
    target_include_directories(GW_Server PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(GW_Server PRIVATE
        _WIN32_WINNT=0x0601
        $<$<C_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>
        $<$<BOOL:${MSVC}>:SICH_MSVC_CPP_EXPORTS=1>
        $<$<BOOL:${SICH_ALLOW_LOCAL_LAB}>:SICH_ALLOW_LOCAL_LAB=1>
        $<$<NOT:$<BOOL:${SICH_ALLOW_LOCAL_LAB}>>:SICH_ALLOW_LOCAL_LAB=0>
        $<$<BOOL:${SICH_USE_CI_TEST_PUBKEY}>:SICH_USE_CI_TEST_PUBKEY=1>
    )
    set_target_properties(GW_Server PROPERTIES
        PREFIX ""
        OUTPUT_NAME "GW_Server"
        SUFFIX ".dll"
    )
    if(MSVC)
        target_compile_options(GW_Server PRIVATE /W4 /WX /MT $<$<COMPILE_LANGUAGE:CXX>:/EHs-c-> $<$<COMPILE_LANGUAGE:CXX>:/GR->)
    else()
        target_compile_options(GW_Server PRIVATE -Wall -Wextra -Werror)
        target_link_options(GW_Server PRIVATE -static-libgcc -Wl,--enable-stdcall-fixup)
    endif()
    target_link_libraries(GW_Server PRIVATE ws2_32 secur32 crypt32 bcrypt)

    if(SICH_BUILD_TESTS)
        add_executable(test_win32_dll tests/test_win32_dll.c)
        target_include_directories(test_win32_dll PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
        target_compile_definitions(test_win32_dll PRIVATE
            _WIN32_WINNT=0x0601
            $<$<C_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>
        )
        if(MSVC)
            target_compile_options(test_win32_dll PRIVATE /W4 /WX /MT)
        else()
            target_compile_options(test_win32_dll PRIVATE -Wall -Wextra -Werror)
            target_link_options(test_win32_dll PRIVATE -static-libgcc)
        endif()
        target_link_libraries(test_win32_dll PRIVATE ws2_32)
    endif()
endif()

if(SICH_BUILD_TESTS)
    add_executable(test_core ${CORE_SOURCES} tests/test_core.c)
    target_include_directories(test_core PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    target_compile_definitions(test_core PRIVATE
        SICH_ALLOW_LOCAL_LAB=1
        $<$<C_COMPILER_ID:MSVC>:_CRT_SECURE_NO_WARNINGS>
    )
    if(MSVC)
        target_compile_options(test_core PRIVATE /W4 /WX /MT)
    else()
        target_compile_options(test_core PRIVATE -Wall -Wextra -Werror)
    endif()
endif()
