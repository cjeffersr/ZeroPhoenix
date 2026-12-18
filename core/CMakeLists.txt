find_package(SQLite3 REQUIRED)

add_library(zerophoenix_core STATIC
    src/zpx_core.cpp
)

target_include_directories(zerophoenix_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(zerophoenix_core PUBLIC
    SQLite::SQLite3
    Threads::Threads
)

add_executable(zpx_core_test tests/test_core.cpp)
target_link_libraries(zpx_core_test PRIVATE zerophoenix_core)

add_test(NAME zpx_core_test COMMAND zpx_core_test)
