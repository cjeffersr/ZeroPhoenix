cmake_minimum_required(VERSION 3.20)
project(ZeroPhoenix VERSION 1.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(zerophoenix zerophoenix.cpp)

target_compile_options(zerophoenix PRIVATE
    -Wall -Wextra -Wpedantic -Werror -O2
)

if(UNIX AND NOT APPLE)
    target_link_libraries(zerophoenix PRIVATE util pthread)
endif()

include(CTest)
add_test(NAME zerophoenix_selftest COMMAND zerophoenix --test)

install(TARGETS zerophoenix RUNTIME DESTINATION bin)
install(FILES
    resources/zpx_actions_catalog.json
    resources/zpx_combos.json
    DESTINATION share/zerophoenix
)
