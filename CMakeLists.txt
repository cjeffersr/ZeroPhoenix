cmake_minimum_required(VERSION 3.20)
project(ZeroPhoenix VERSION 3.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)
enable_testing()

# v3.0 Shared Core Spine (libzerophoenix + SQLite WAL Run Ledger)
add_subdirectory(core)

# Legacy/Unified CLI engine (macOS & Linux)
add_executable(zerophoenix zerophoenix.cpp)
target_compile_options(zerophoenix PRIVATE -O2 -Wall -Wextra)

if(UNIX AND NOT APPLE)
    target_link_libraries(zerophoenix PRIVATE util Threads::Threads)
else()
    target_link_libraries(zerophoenix PRIVATE Threads::Threads)
endif()

install(TARGETS zerophoenix RUNTIME DESTINATION bin)
install(TARGETS zerophoenix_core ARCHIVE DESTINATION lib)
install(FILES core/include/zpx_c_api.h DESTINATION include/zerophoenix)
