
cmake_minimum_required(VERSION 3.20)

project(RealTimeFraudDetectionEngine LANGUAGES CXX)

cmake_policy(SET CMP0135 NEW)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(FetchContent)

FetchContent_Declare(
    httplib
    URL https://github.com/yhirose/cpp-httplib/archive/refs/tags/v0.20.1.tar.gz
)

FetchContent_Declare(
    nlohmann_json
    URL https://github.com/nlohmann/json/archive/refs/tags/v3.11.3.tar.gz
)

FetchContent_MakeAvailable(httplib nlohmann_json)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

add_executable(onebankshield
    backend/src/api.cpp
)

target_include_directories(onebankshield PRIVATE
    backend/include
    ${httplib_SOURCE_DIR}
)

target_link_libraries(onebankshield PRIVATE
    httplib::httplib
    nlohmann_json::nlohmann_json
    OpenSSL::Crypto
)

if(WIN32)

    set(MARIADB_INCLUDE_DIR
        "C:/msys64/ucrt64/include/mysql"
    )

    set(MARIADB_LIBRARY
        "C:/msys64/ucrt64/lib/libmariadb.dll.a"
    )

    target_include_directories(onebankshield PRIVATE
        ${MARIADB_INCLUDE_DIR}
    )

    target_link_libraries(onebankshield PRIVATE
        ${MARIADB_LIBRARY}
        bcrypt
    )

else()

    find_package(PkgConfig REQUIRED)

    pkg_check_modules(MARIADB REQUIRED IMPORTED_TARGET libmariadb)

    target_link_libraries(onebankshield PRIVATE
        PkgConfig::MARIADB
    )

endif()