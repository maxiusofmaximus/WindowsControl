cmake_minimum_required(VERSION 3.20)

# Project configuration
project(WindowsControl 
    VERSION 1.0.0
    DESCRIPTION "World-class security software with Kaspersky-level protection"
    LANGUAGES CXX C
)

# Set C++ standard
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Set C standard for kernel driver
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# Platform check
if(NOT WIN32)
    message(FATAL_ERROR "This project is designed for Windows only")
endif()

# Build configuration
set(CMAKE_CONFIGURATION_TYPES "Debug;Release" CACHE STRING "" FORCE)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "Release" CACHE STRING "Choose the type of build" FORCE)
endif()

# Compiler flags
if(MSVC)
    # MSVC specific flags
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /W4 /WX /permissive-")
    set(CMAKE_CXX_FLAGS_DEBUG "/Od /Zi /MDd /DDEBUG")
    set(CMAKE_CXX_FLAGS_RELEASE "/O2 /Ob2 /DNDEBUG /MD")
    
    # Enable security features
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /GS /sdl /guard:cf")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} /NXCOMPAT /DYNAMICBASE")
    
    # Disable specific warnings
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /wd4996")  # Disable deprecated function warnings
else()
    # GCC/Clang flags
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Werror")
    set(CMAKE_CXX_FLAGS_DEBUG "-g -O0 -DDEBUG")
    set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG")
endif()

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/src/core
    ${CMAKE_SOURCE_DIR}/src/modules
    ${CMAKE_SOURCE_DIR}/src/kernel
    ${CMAKE_SOURCE_DIR}/src/ui
    ${CMAKE_SOURCE_DIR}/src/services
    ${CMAKE_SOURCE_DIR}/src/engines
)

# Find required packages
find_package(Threads REQUIRED)

# OpenSSL for cryptographic functions
find_package(OpenSSL)
if(OPENSSL_FOUND)
    include_directories(${OPENSSL_INCLUDE_DIR})
    set(CRYPTO_LIBRARIES ${OPENSSL_LIBRARIES})
    add_definitions(-DHAVE_OPENSSL)
else()
    message(WARNING "OpenSSL not found. Some cryptographic features may be limited.")
    set(CRYPTO_LIBRARIES "")
endif()

# cURL for HTTP requests (VirusTotal integration)
find_package(CURL)
if(CURL_FOUND)
    include_directories(${CURL_INCLUDE_DIRS})
    set(HTTP_LIBRARIES ${CURL_LIBRARIES})
    add_definitions(-DHAVE_CURL)
else()
    message(WARNING "cURL not found. VirusTotal integration may be limited.")
    set(HTTP_LIBRARIES "winhttp")  # Use Windows HTTP API as fallback
endif()

# JSON library (nlohmann/json)
find_package(nlohmann_json QUIET)
if(nlohmann_json_FOUND)
    set(JSON_LIBRARIES nlohmann_json::nlohmann_json)
    add_definitions(-DHAVE_NLOHMANN_JSON)
else()
    message(WARNING "nlohmann/json not found. Using built-in JSON parser.")
    set(JSON_LIBRARIES "")
endif()

# Windows-specific libraries
set(WINDOWS_LIBRARIES
    kernel32
    user32
    advapi32
    shell32
    ole32
    oleaut32
    uuid
    comctl32
    comdlg32
    winspool
    winmm
    version
    psapi
    pdh
    wtsapi32
    userenv
    netapi32
    ws2_32
    iphlpapi
    wininet
    winhttp
    crypt32
    wintrust
    imagehlp
    dbghelp
    ntdll
    setupapi
    cfgmgr32
    newdev
)

# Source files for core engine
set(CORE_SOURCES
    src/core/SecurityEngine.cpp
    src/core/SecurityEngine.h
    src/core/Config.cpp
    src/core/Config.h
    src/core/ConfigurationManager.cpp
    src/core/ConfigurationManager.h
)

# Source files for anti-rootkit module
set(ANTIROOTKIT_SOURCES
    src/modules/antirootkit/AntiRootkitEngine.cpp
    src/modules/antirootkit/AntiRootkitEngine.h
)

# Source files for behavioral analysis module
set(BEHAVIORAL_SOURCES
    src/modules/behavioral/BehavioralAnalysis.cpp
    src/modules/behavioral/BehavioralAnalysis.h
)

# Source files for VirusTotal integration
set(VIRUSTOTAL_SOURCES
    src/modules/virustotal/VirusTotalIntegration.cpp
    src/modules/virustotal/VirusTotalIntegration.h
)

# Source files for sandbox module
set(SANDBOX_SOURCES
    src/modules/sandbox/SandboxEngine.cpp
    src/modules/sandbox/SandboxEngine.h
)

# Source files for firewall module
set(FIREWALL_SOURCES
    src/modules/firewall/FirewallEngine.cpp
    src/modules/firewall/FirewallEngine.h
)

# Source files for web protection
set(WEBPROTECTION_SOURCES
    src/modules/webprotection/WebProtectionEngine.cpp
    src/modules/webprotection/WebProtectionEngine.h
)

# Source files for mail protection
set(MAILPROTECTION_SOURCES
    src/modules/mailprotection/MailProtectionEngine.cpp
    src/modules/mailprotection/MailProtectionEngine.h
)

# Source files for device control
set(DEVICECONTROL_SOURCES
    src/modules/devicecontrol/DeviceControlEngine.cpp
    src/modules/devicecontrol/DeviceControlEngine.h
)

# Source files for application control
set(APPCONTROL_SOURCES
    src/modules/appcontrol/ApplicationControlEngine.cpp
    src/modules/appcontrol/ApplicationControlEngine.h
)

# Source files for vulnerability management
set(VULNERABILITY_SOURCES
    src/modules/vulnerability/VulnerabilityScanner.cpp
    src/modules/vulnerability/VulnerabilityScanner.h
)

# Source files for data protection
set(DATAPROTECTION_SOURCES
    src/modules/dataprotection/DataProtectionEngine.cpp
    src/modules/dataprotection/DataProtectionEngine.h
)

# Source files for privacy control
set(PRIVACY_SOURCES
    src/modules/privacy/PrivacyControlEngine.cpp
    src/modules/privacy/PrivacyControlEngine.h
)

# Source files for incident response
set(INCIDENT_SOURCES
    src/modules/incident/IncidentResponseEngine.cpp
    src/modules/incident/IncidentResponseEngine.h
)

# Source files for SIEM integration
set(SIEM_SOURCES
    src/modules/siem/SIEMIntegration.cpp
    src/modules/siem/SIEMIntegration.h
)

# Source files for threat hunting
set(THREATHUNTING_SOURCES
    src/modules/threathunting/ThreatHuntingEngine.cpp
    src/modules/threathunting/ThreatHuntingEngine.h
)

# Source files for firmware scanner
set(FIRMWARE_SOURCES
    src/modules/firmware/FirmwareScanner.cpp
    src/modules/firmware/FirmwareScanner.h
)

# Source files for memory scanner
set(MEMORY_SOURCES
    src/modules/memory/MemoryScanner.cpp
    src/modules/memory/MemoryScanner.h
)

# Source files for monitoring modules
set(MONITORING_SOURCES
    src/modules/monitoring/ProcessMonitor.cpp
    src/modules/monitoring/ProcessMonitor.h
    src/modules/monitoring/FileSystemMonitor.cpp
    src/modules/monitoring/FileSystemMonitor.h
    src/modules/monitoring/RegistryMonitor.cpp
    src/modules/monitoring/RegistryMonitor.h
    src/modules/monitoring/NetworkMonitor.cpp
    src/modules/monitoring/NetworkMonitor.h
    src/modules/monitoring/SystemMonitor.cpp
    src/modules/monitoring/SystemMonitor.h
)

# Source files for additional security modules
set(ADDITIONAL_SECURITY_SOURCES
    src/ThreatDetection.cpp
    src/ThreatDetection.h
    src/Quarantine.cpp
    src/Quarantine.h
    src/Logging.cpp
    src/Logging.h
    src/Configuration.cpp
    src/Configuration.h
    src/Privacy.cpp
    src/Privacy.h
)

# All module sources
set(MODULE_SOURCES
    ${ANTIROOTKIT_SOURCES}
    ${BEHAVIORAL_SOURCES}
    ${VIRUSTOTAL_SOURCES}
    ${SANDBOX_SOURCES}
    ${FIREWALL_SOURCES}
    ${WEBPROTECTION_SOURCES}
    ${MAILPROTECTION_SOURCES}
    ${DEVICECONTROL_SOURCES}
    ${APPCONTROL_SOURCES}
    ${VULNERABILITY_SOURCES}
    ${DATAPROTECTION_SOURCES}
    ${PRIVACY_SOURCES}
    ${INCIDENT_SOURCES}
    ${SIEM_SOURCES}
    ${THREATHUNTING_SOURCES}
    ${FIRMWARE_SOURCES}
    ${MEMORY_SOURCES}
    ${MONITORING_SOURCES}
    ${ADDITIONAL_SECURITY_SOURCES}
)

# Main executable
add_executable(WindowsControl
    src/main.cpp
    ${CORE_SOURCES}
    ${MODULE_SOURCES}
)

# Link libraries
target_link_libraries(WindowsControl
    ${CMAKE_THREAD_LIBS_INIT}
    ${WINDOWS_LIBRARIES}
    ${CRYPTO_LIBRARIES}
    ${HTTP_LIBRARIES}
    ${JSON_LIBRARIES}
)

# Set executable properties
set_target_properties(WindowsControl PROPERTIES
    OUTPUT_NAME "WindowsControl"
    DEBUG_POSTFIX "_d"
)

# Enable Windows subsystem for release builds
if(CMAKE_BUILD_TYPE STREQUAL "Release")
    set_target_properties(WindowsControl PROPERTIES
        WIN32_EXECUTABLE TRUE
    )
endif()

# Kernel driver (optional, requires WDK)
option(BUILD_KERNEL_DRIVER "Build kernel driver" OFF)

if(BUILD_KERNEL_DRIVER)
    # Check for Windows Driver Kit
    find_path(WDK_ROOT
        NAMES "Include/wdf.h"
        PATHS
            "$ENV{WDK_DIR}"
            "C:/Program Files (x86)/Windows Kits/10"
            "C:/Program Files/Windows Kits/10"
        DOC "Windows Driver Kit root directory"
    )
    
    if(WDK_ROOT)
        message(STATUS "Found Windows Driver Kit at: ${WDK_ROOT}")
        
        # Add kernel driver target
        add_library(WindowsControlDriver MODULE
            src/kernel/WindowsControlDriver.c
            src/kernel/WindowsControlDriver.h
        )
        
        # Set driver-specific properties
        set_target_properties(WindowsControlDriver PROPERTIES
            SUFFIX ".sys"
            LINK_FLAGS "/DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry"
        )
        
        # Include WDK headers
        target_include_directories(WindowsControlDriver PRIVATE
            "${WDK_ROOT}/Include/10.0.22621.0/km"
            "${WDK_ROOT}/Include/10.0.22621.0/shared"
        )
        
        # Link WDK libraries
        target_link_directories(WindowsControlDriver PRIVATE
            "${WDK_ROOT}/Lib/10.0.22621.0/km/x64"
        )
        
        target_link_libraries(WindowsControlDriver
            ntoskrnl
            hal
            wdmsec
        )
        
    else()
        message(WARNING "Windows Driver Kit not found. Kernel driver will not be built.")
        message(WARNING "To build the kernel driver, install WDK and set WDK_DIR environment variable.")
    endif()
endif()

# Installation
install(TARGETS WindowsControl
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
)

# Install configuration files
install(FILES
    config/WindowsControl.conf
    DESTINATION config
    OPTIONAL
)

# Install documentation
install(FILES
    README.md
    DESTINATION docs
    OPTIONAL
)

# CPack configuration for creating installer
set(CPACK_PACKAGE_NAME "WindowsControl Security Suite")
set(CPACK_PACKAGE_VENDOR "WindowsControl Security Team")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "World-class security software with Kaspersky-level protection")
set(CPACK_PACKAGE_VERSION_MAJOR ${PROJECT_VERSION_MAJOR})
set(CPACK_PACKAGE_VERSION_MINOR ${PROJECT_VERSION_MINOR})
set(CPACK_PACKAGE_VERSION_PATCH ${PROJECT_VERSION_PATCH})
set(CPACK_PACKAGE_INSTALL_DIRECTORY "WindowsControl")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_SOURCE_DIR}/LICENSE")
set(CPACK_RESOURCE_FILE_README "${CMAKE_SOURCE_DIR}/README.md")

# Windows-specific installer settings
if(WIN32)
    set(CPACK_GENERATOR "NSIS")
    set(CPACK_NSIS_DISPLAY_NAME "WindowsControl Security Suite")
    set(CPACK_NSIS_PACKAGE_NAME "WindowsControl")
    set(CPACK_NSIS_CONTACT "support@windowscontrol.com")
    set(CPACK_NSIS_URL_INFO_ABOUT "https://windowscontrol.com")
    set(CPACK_NSIS_MODIFY_PATH ON)
    set(CPACK_NSIS_ENABLE_UNINSTALL_BEFORE_INSTALL ON)
endif()

include(CPack)

# Print configuration summary
message(STATUS "")
message(STATUS "WindowsControl Security Suite Configuration Summary:")
message(STATUS "  Version: ${PROJECT_VERSION}")
message(STATUS "  Build Type: ${CMAKE_BUILD_TYPE}")
message(STATUS "  C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "  Compiler: ${CMAKE_CXX_COMPILER_ID}")
message(STATUS "  OpenSSL: ${OPENSSL_FOUND}")
message(STATUS "  cURL: ${CURL_FOUND}")
message(STATUS "  nlohmann/json: ${nlohmann_json_FOUND}")
message(STATUS "  Build Kernel Driver: ${BUILD_KERNEL_DRIVER}")
if(BUILD_KERNEL_DRIVER AND WDK_ROOT)
    message(STATUS "  WDK Root: ${WDK_ROOT}")
endif()
message(STATUS "")