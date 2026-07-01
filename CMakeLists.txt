cmake_minimum_required(VERSION 3.20)
project(SecurePad VERSION 1.0.0 LANGUAGES CXX OBJCXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_OBJCXX_STANDARD 17)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_OSX_DEPLOYMENT_TARGET "11.0")
set(CMAKE_OSX_ARCHITECTURES "arm64;x86_64")
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

# Host plugin interface + Scintilla (read-only; NO host changes)
set(NPP_MACOS_DIR      "${CMAKE_SOURCE_DIR}/../../notepad-plus-plus-macos")
set(NPP_PLUGIN_INCLUDE "${NPP_MACOS_DIR}/src")
set(SCINTILLA_INCLUDE  "${NPP_MACOS_DIR}/scintilla/include")

# SecurePad.mm: commands, password dialog, container format, CommonCrypto engine.
# blowfish_compat.cpp: portable Schneier Blowfish (verbatim from the Windows
#   source) used only for 1..7 byte keys (CommonCrypto rejects keys < 8 bytes).
add_library(SecurePad SHARED
    src/SecurePad.mm
    src/blowfish_compat.cpp)
target_include_directories(SecurePad PRIVATE ${NPP_PLUGIN_INCLUDE} ${SCINTILLA_INCLUDE})

# CommonCrypto is part of libSystem — no extra link flag needed. We only link
# Cocoa for the AppKit dialog / NSAlert.
target_link_libraries(SecurePad PRIVATE "-framework Cocoa")

target_compile_options(SecurePad PRIVATE
    -Wall -Wno-unused-parameter -fvisibility=hidden
    $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>)

# CRITICAL: the dylib basename must equal the .macos folder base name "SecurePad"
# so the host loads plugins/SecurePad/SecurePad.dylib. project() is already
# "SecurePad", so the default output name matches; PREFIX/SUFFIX make it
# exactly "SecurePad.dylib".
set_target_properties(SecurePad PROPERTIES PREFIX "" SUFFIX ".dylib")
target_link_options(SecurePad PRIVATE "-Wl,-current_version,${PROJECT_VERSION}")

# Install into the real plugins dir. No toolbar PNGs (the Windows plugin has no
# toolbar icon) and no runtime resources to ship.
set(PLUGIN_INSTALL_DIR "$ENV{HOME}/Library/Application Support/Nextpad++/plugins/SecurePad")
install(TARGETS SecurePad DESTINATION "${PLUGIN_INSTALL_DIR}")
