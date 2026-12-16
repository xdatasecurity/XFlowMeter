cmake_minimum_required(VERSION 3.28)
project(XFlowMeter)

set(CMAKE_C_COMPILER "/usr/bin/gcc")
set(CMAKE_CXX_COMPILER "/usr/bin/g++")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(THREADS_PREFER_PTHREAD_FLAG TRUE)

find_package(Threads QUIET REQUIRED)
find_package(gflags REQUIRED)
find_package(ZLIB REQUIRED)
find_package(PcapPlusPlus REQUIRED)

include_directories(${ZLIB_INCLUDE_DIRS})

include_directories(zstream)

add_subdirectory(csv-parser)

set(LIBRARIES pcap gflags ${ZLIB_LIBRARIES} PcapPlusPlus::Pcap++ csv)

add_executable(pcap2csv src/main.cpp)

target_link_libraries(pcap2csv ${LIBRARIES})
