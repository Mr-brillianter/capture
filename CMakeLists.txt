cmake_minimum_required(VERSION 3.12)
project(example-app)

# Set C++11
set(CMAKE_CXX_STANDARD 11)
# popen()/pclose() are not C++ standards
set(CMAKE_CXX_EXTENSIONS ON)

# 确保CMake的模块路径包含可以找到MyLibConfig.cmake的路径
# list(APPEND CMAKE_MODULE_PATH "/home/njust/program/pcapplusplus-23.09-ubuntu-20.04-gcc-9.4.0-x86_64/lib/cmake/pcapplusplus")

include_directories(/usr/lib/x86_64-linux-gnu) 

set(PcapPlusPlus_ROOT "/home/njust/program/pcapplusplus-23.09-ubuntu-20.04-gcc-9.4.0-x86_64/lib/cmake")

find_package(PcapPlusPlus REQUIRED)

add_executable("${PROJECT_NAME}" live_process_pac.cpp)
# We want to have the binary compiled in the same folder as the .cpp to be near the PCAP file
set_target_properties("${PROJECT_NAME}" PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
# Link with Pcap++ libraries
target_link_libraries("${PROJECT_NAME}" PUBLIC PcapPlusPlus::Pcap++ curl)
