cmake_minimum_required(VERSION 3.20)

# Test Framework Configuration
project(WindowsControlTests VERSION 1.0.0 LANGUAGES CXX)

# Set C++ standard
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Compiler-specific options
if(MSVC)
    add_compile_options(/W4 /WX /permissive-)
    add_compile_definitions(_WIN32_WINNT=0x0A00)
    add_compile_definitions(NOMINMAX)
    add_compile_definitions(WIN32_LEAN_AND_MEAN)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Werror)
endif()

# Find required packages
find_package(Threads REQUIRED)

# Include directories
include_directories(${CMAKE_CURRENT_SOURCE_DIR})
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../src)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../include)

# Test Framework Library
add_library(TestFramework STATIC
    TestFramework.h
    TestFramework.cpp
)

target_link_libraries(TestFramework
    Threads::Threads
)

if(WIN32)
    target_link_libraries(TestFramework
        ws2_32
        iphlpapi
        psapi
        advapi32
        kernel32
        user32
        shell32
        ole32
        oleaut32
        uuid
        winmm
        version
    )
endif()

# Security Module Tests
add_executable(SecurityModuleTests
    SecurityModuleTests.cpp
    ../src/core/WindowsControlCore.cpp
    ../src/modules/behavioral/BehavioralAnalysis.cpp
    ../src/modules/virustotal/VirusTotalIntegration.cpp
    ../src/modules/memory/MemoryScanner.cpp
    ../src/modules/sandbox/Sandbox.cpp
    ../src/modules/firewall/Firewall.cpp
)

target_link_libraries(SecurityModuleTests
    TestFramework
    Threads::Threads
)

if(WIN32)
    target_link_libraries(SecurityModuleTests
        ws2_32
        iphlpapi
        psapi
        advapi32
        kernel32
        user32
        shell32
        ole32
        oleaut32
        uuid
        winmm
        version
        wintrust
        crypt32
        wininet
        urlmon
    )
endif()

# Unified System Integration Tests
add_executable(UnifiedSystemTests
    UnifiedSystemTests.cpp
    ../src/core/SecurityEngine.cpp
    ../src/core/Config.cpp
    ../src/core/ConfigurationManager.cpp
)

target_link_libraries(UnifiedSystemTests
    TestFramework
    Threads::Threads
)

if(WIN32)
    target_link_libraries(UnifiedSystemTests
        ws2_32
        iphlpapi
        psapi
        advapi32
        kernel32
        user32
        shell32
        ole32
        oleaut32
        uuid
        winmm
        version
        wintrust
        crypt32
        wininet
        urlmon
    )
endif()

# Main Test Runner
add_executable(RunAllTests
    RunAllTests.cpp
    SecurityModuleTests.cpp
    UnifiedSystemTests.cpp
    ../src/core/WindowsControlCore.cpp
    ../src/modules/behavioral/BehavioralAnalysis.cpp
    ../src/modules/virustotal/VirusTotalIntegration.cpp
    ../src/modules/memory/MemoryScanner.cpp
    ../src/modules/sandbox/Sandbox.cpp
    ../src/modules/firewall/Firewall.cpp
)

target_link_libraries(RunAllTests
    TestFramework
    Threads::Threads
)

if(WIN32)
    target_link_libraries(RunAllTests
        ws2_32
        iphlpapi
        psapi
        advapi32
        kernel32
        user32
        shell32
        ole32
        oleaut32
        uuid
        winmm
        version
        wintrust
        crypt32
        wininet
        urlmon
    )
endif()

# Unit Tests for Individual Modules
add_executable(CoreEngineTests
    CoreEngineTests.cpp
    ../src/core/WindowsControlCore.cpp
)

target_link_libraries(CoreEngineTests
    TestFramework
)

add_executable(BehavioralAnalysisTests
    BehavioralAnalysisTests.cpp
    ../src/modules/behavioral/BehavioralAnalysis.cpp
)

target_link_libraries(BehavioralAnalysisTests
    TestFramework
)

add_executable(MemoryScannerTests
    MemoryScannerTests.cpp
    ../src/modules/memory/MemoryScanner.cpp
)

target_link_libraries(MemoryScannerTests
    TestFramework
)

if(WIN32)
    target_link_libraries(MemoryScannerTests
        psapi
        advapi32
        kernel32
    )
endif()

add_executable(SandboxTests
    SandboxTests.cpp
    ../src/modules/sandbox/Sandbox.cpp
)

target_link_libraries(SandboxTests
    TestFramework
)

if(WIN32)
    target_link_libraries(SandboxTests
        advapi32
        kernel32
        user32
    )
endif()

add_executable(FirewallTests
    FirewallTests.cpp
    ../src/modules/firewall/Firewall.cpp
)

target_link_libraries(FirewallTests
    TestFramework
)

if(WIN32)
    target_link_libraries(FirewallTests
        ws2_32
        iphlpapi
        wininet
    )
endif()

# Performance Tests
add_executable(PerformanceTests
    PerformanceTests.cpp
    ../src/modules/behavioral/BehavioralAnalysis.cpp
    ../src/modules/memory/MemoryScanner.cpp
    ../src/modules/firewall/Firewall.cpp
)

target_link_libraries(PerformanceTests
    TestFramework
)

if(WIN32)
    target_link_libraries(PerformanceTests
        ws2_32
        iphlpapi
        psapi
        advapi32
        kernel32
    )
endif()

# Integration Tests
add_executable(IntegrationTests
    IntegrationTests.cpp
    ../src/core/WindowsControlCore.cpp
    ../src/modules/behavioral/BehavioralAnalysis.cpp
    ../src/modules/virustotal/VirusTotalIntegration.cpp
    ../src/modules/memory/MemoryScanner.cpp
    ../src/modules/sandbox/Sandbox.cpp
    ../src/modules/firewall/Firewall.cpp
)

target_link_libraries(IntegrationTests
    TestFramework
)

if(WIN32)
    target_link_libraries(IntegrationTests
        ws2_32
        iphlpapi
        psapi
        advapi32
        kernel32
        user32
        shell32
        ole32
        oleaut32
        uuid
        winmm
        version
        wintrust
        crypt32
        wininet
        urlmon
    )
endif()

# Test configuration
set_target_properties(RunAllTests PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
    OUTPUT_NAME "WindowsControlTests"
)

# Copy test data and configuration files
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/test_data DESTINATION ${CMAKE_BINARY_DIR})
file(COPY ${CMAKE_CURRENT_SOURCE_DIR}/test_config DESTINATION ${CMAKE_BINARY_DIR})

# Create output directories
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/test_reports)
file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/test_logs)

# Custom targets for different test types
add_custom_target(run_unit_tests
    COMMAND ${CMAKE_BINARY_DIR}/bin/WindowsControlTests --category=CORE
    DEPENDS RunAllTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    COMMENT "Running unit tests"
)

add_custom_target(run_integration_tests
    COMMAND ${CMAKE_BINARY_DIR}/bin/WindowsControlTests --integration
    DEPENDS RunAllTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    COMMENT "Running integration tests"
)

add_custom_target(run_performance_tests
    COMMAND ${CMAKE_BINARY_DIR}/bin/WindowsControlTests --performance
    DEPENDS RunAllTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    COMMENT "Running performance tests"
)

add_custom_target(run_all_tests
    COMMAND ${CMAKE_BINARY_DIR}/bin/WindowsControlTests --all
    DEPENDS RunAllTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    COMMENT "Running all tests"
)

# Test coverage target (if gcov is available)
if(CMAKE_COMPILER_IS_GNUCXX)
    add_custom_target(coverage
        COMMAND gcov -r ${CMAKE_CURRENT_BINARY_DIR}/*.gcno
        WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
        COMMENT "Generating test coverage report"
    )
endif()

# Install targets
install(TARGETS RunAllTests
    RUNTIME DESTINATION bin
    COMPONENT tests
)

install(DIRECTORY test_data test_config
    DESTINATION share/WindowsControl
    COMPONENT tests
)

# CTest integration
enable_testing()

add_test(NAME CoreEngineTests
    COMMAND CoreEngineTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
)

add_test(NAME BehavioralAnalysisTests
    COMMAND BehavioralAnalysisTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
)

add_test(NAME MemoryScannerTests
    COMMAND MemoryScannerTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
)

add_test(NAME SandboxTests
    COMMAND SandboxTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
)

add_test(NAME FirewallTests
    COMMAND FirewallTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
)

add_test(NAME IntegrationTests
    COMMAND IntegrationTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
)

add_test(NAME AllTests
    COMMAND RunAllTests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
)

# Set test properties
set_tests_properties(CoreEngineTests PROPERTIES
    TIMEOUT 60
    LABELS "unit;core"
)

set_tests_properties(BehavioralAnalysisTests PROPERTIES
    TIMEOUT 120
    LABELS "unit;behavioral"
)

set_tests_properties(MemoryScannerTests PROPERTIES
    TIMEOUT 180
    LABELS "unit;memory"
)

set_tests_properties(SandboxTests PROPERTIES
    TIMEOUT 120
    LABELS "unit;sandbox"
)

set_tests_properties(FirewallTests PROPERTIES
    TIMEOUT 90
    LABELS "unit;firewall"
)

set_tests_properties(IntegrationTests PROPERTIES
    TIMEOUT 300
    LABELS "integration"
)

set_tests_properties(AllTests PROPERTIES
    TIMEOUT 600
    LABELS "comprehensive"
)

# Print configuration summary
message(STATUS "WindowsControl Test Framework Configuration:")
message(STATUS "  Build Type: ${CMAKE_BUILD_TYPE}")
message(STATUS "  C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "  Compiler: ${CMAKE_CXX_COMPILER_ID}")
message(STATUS "  Platform: ${CMAKE_SYSTEM_NAME}")
message(STATUS "  Architecture: ${CMAKE_SYSTEM_PROCESSOR}")
message(STATUS "  Output Directory: ${CMAKE_BINARY_DIR}/bin")
message(STATUS "  Test Reports: ${CMAKE_BINARY_DIR}/test_reports")
message(STATUS "  Test Logs: ${CMAKE_BINARY_DIR}/test_logs")