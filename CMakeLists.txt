cmake_minimum_required(VERSION 3.20)

project(
    PaPing
    VERSION 0.1.0
    DESCRIPTION "Aplicação de comunicação em LAN utilizando mTLS"
    LANGUAGES CXX
)

# c++20 padrão
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# vcpkg resolve as dependências
find_package(Threads REQUIRED)
find_package(Boost REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(GTest REQUIRED)
find_package(nlohmann_json CONFIG QUIET)
if (NOT nlohmann_json_FOUND)
    include(FetchContent)
    FetchContent_Declare(
        nlohmann_json
        URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
    )
    FetchContent_MakeAvailable(nlohmann_json)
endif()

# compatibilidade
if (NOT TARGET Boost::headers AND TARGET Boost::boost)
    add_library(Boost::headers INTERFACE IMPORTED)
    target_link_libraries(Boost::headers INTERFACE Boost::boost)
endif()

# paping_net - núcleo do mTLS
add_library(paping_net STATIC
    src/common/cli_parser.cpp
    src/common/json_payload.cpp
    src/common/stdin_reader.cpp
    src/net/tls_context_factory.cpp
    src/net/tls_session.cpp
    src/net/tls_server.cpp
    src/net/tls_client.cpp
    src/net/file_transfer.cpp
)

target_include_directories(paping_net
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

target_link_libraries(paping_net
    PUBLIC
        Boost::headers
        OpenSSL::SSL
        OpenSSL::Crypto
        nlohmann_json::nlohmann_json
        Threads::Threads
        $<$<PLATFORM_ID:Windows>:ws2_32 crypt32 bcrypt>
)

target_compile_definitions(paping_net
    PUBLIC
        $<$<PLATFORM_ID:Windows>:WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00>
)

# flags de compilacao estritas
if(MSVC)
    target_compile_options(paping_net PRIVATE /W4 /WX /permissive- /EHsc)
else()
    target_compile_options(paping_net PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

# Binario executavel principal
add_executable(paping
    src/main.cpp
)

target_link_libraries(paping
    PRIVATE
        paping_net
)

if(MSVC)
    target_compile_options(paping PRIVATE /W4 /WX /permissive- /EHsc)
else()
    target_compile_options(paping PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

# módulos pra teste
enable_testing()
include(GoogleTest)

find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_FOUND)
    add_custom_command(
        OUTPUT "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/certs/ca.crt"
        COMMAND ${Python3_EXECUTABLE} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/generate_test_certs.py"
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        COMMENT "Gerando certificados de teste para mTLS..."
    )
    add_custom_target(generate_test_certs
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/certs/ca.crt"
    )
endif()

add_executable(paping_tests
    tests/test_mtls_transport.cpp
)

if(TARGET generate_test_certs)
    add_dependencies(paping_tests generate_test_certs)
endif()

target_link_libraries(paping_tests
    PRIVATE
        paping_net
        GTest::gtest
        GTest::gmock
        GTest::gtest_main
)

if(MSVC)
    target_compile_options(paping_tests PRIVATE /W4 /WX /permissive- /EHsc)
else()
    target_compile_options(paping_tests PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

gtest_discover_tests(paping_tests
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
)