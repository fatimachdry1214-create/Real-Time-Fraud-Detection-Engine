
cmake_minimum_required(VERSION 3.20)

project(OneBankShield LANGUAGES CXX)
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

add_executable(onebankshield
    backend/src/api.cpp
)
target_include_directories(onebankshield PRIVATE
    backend/include
    ${httplib_SOURCE_DIR}
    "C:/Program Files/MariaDB/MariaDB Connector C 64-bit/include"
)
target_link_libraries(onebankshield PRIVATE
    httplib::httplib
    nlohmann_json::nlohmann_json
    "${CMAKE_SOURCE_DIR}/libmariadb.dll.a"
    bcrypt
)