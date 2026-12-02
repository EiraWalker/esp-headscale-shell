# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.16)
set(ML_PACKAGE "${CMAKE_CURRENT_LIST_DIR}/vendor/esphome-tailscale/microlink")
if(NOT EXISTS "${ML_PACKAGE}/components/microlink/include/microlink.h")
  message(FATAL_ERROR "Run bash fetch-client.sh from esp-idf/ to install the pinned client.")
endif()
include("${CMAKE_CURRENT_LIST_DIR}/PrepareMicroLink.cmake")
prepare_microlink_components("${ML_PACKAGE}" "${CMAKE_BINARY_DIR}/vendor-compat" EXTRA_COMPONENT_DIRS)
# Upstream also targets PlatformIO and references this variable in its component CMake.
set(esp-idf_SOURCE_DIR "$ENV{IDF_PATH}")
set(COMPONENTS main)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(esp32s3_tail_console)
