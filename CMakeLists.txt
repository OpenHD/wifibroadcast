cmake_minimum_required(VERSION 3.16.3)
project(Wifibroadcast)

cmake_minimum_required(VERSION 3.16.3)
set(CMAKE_CXX_STANDARD 20)
#set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize-address-use-after-scope -fsanitize=address")

# Get spdlog from package manager for those tests
set(WB_USE_SPDLOG_EXTERNALLY OFF)
include(wifibroadcast/WBLib.cmake)

add_executable(benchmark wifibroadcast/executables/benchmark.cpp)
target_link_libraries(benchmark PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(udp_generator_validator wifibroadcast/executables/udp_generator_validator.cpp)
target_link_libraries(udp_generator_validator PRIVATE ${WB_TARGET_LINK_LIBRARIES})

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(test_fast_repair EXCLUDE_FROM_ALL wifibroadcast/executables/test_fast_repair.cpp)
  target_link_libraries(test_fast_repair PRIVATE ${WB_TARGET_LINK_LIBRARIES})
  target_link_options(test_fast_repair PRIVATE "-Wl,--wrap=sendto")
endif()

add_executable(unit_test wifibroadcast/executables/unit_test.cpp)
target_link_libraries(unit_test PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(socket_helper_test wifibroadcast/executables/socket_helper_test.cpp)
target_link_libraries(socket_helper_test PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(udp_packet_drop_util wifibroadcast/executables/udp_packet_drop_util.cpp)
target_link_libraries(udp_packet_drop_util PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(test_txrx wifibroadcast/executables/test_txrx.cpp)
target_link_libraries(test_txrx PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(example_hello wifibroadcast/executables/example_hello.cpp)
target_link_libraries(example_hello PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(example_udp wifibroadcast/executables/example_udp.cpp)
target_link_libraries(example_udp PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(injection_rate_test wifibroadcast/executables/injection_rate_test.cpp)
find_package(Curses REQUIRED)
target_include_directories(injection_rate_test PRIVATE ${CURSES_INCLUDE_DIRS})
target_link_libraries(injection_rate_test PRIVATE ${WB_TARGET_LINK_LIBRARIES} ${CURSES_LIBRARIES})

add_executable(example_pollute wifibroadcast/executables/example_pollute.cpp)
target_link_libraries(example_pollute PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(test_listen wifibroadcast/executables/test_listen.cpp)
target_link_libraries(test_listen PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(test_dummy_link wifibroadcast/executables/test_dummy_link.cpp)
target_link_libraries(test_dummy_link PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(test_queue wifibroadcast/executables/test_queue.cpp)
target_link_libraries(test_queue PRIVATE ${WB_TARGET_LINK_LIBRARIES})

add_executable(test_devourer_rx_worker wifibroadcast/executables/test_devourer_rx_worker.cpp)
target_include_directories(test_devourer_rx_worker PRIVATE wifibroadcast/src)
target_link_libraries(test_devourer_rx_worker PRIVATE Threads::Threads)

# When it is a static library, we don't need to install it.
# But if it is a shared library, we need to install it.
#install(TARGETS wifibroadcast DESTINATION lib)
install(TARGETS benchmark DESTINATION bin)
install(TARGETS udp_generator_validator DESTINATION bin)
install(TARGETS unit_test DESTINATION bin)
install(TARGETS socket_helper_test DESTINATION bin)
install(TARGETS example_hello DESTINATION bin)
install(TARGETS example_udp DESTINATION bin)



add_executable(example_data_txrx wifibroadcast/executables/example_data_txrx.cpp)
target_link_libraries(example_data_txrx PRIVATE ${WB_TARGET_LINK_LIBRARIES})
install(TARGETS example_data_txrx DESTINATION bin)
