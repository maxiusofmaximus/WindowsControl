/*
 * WindowsControl Unified System Integration Tests
 * Tests for unified configuration and logging system
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "TestFramework.h"
#include "../src/core/SecurityEngine.h"
#include "../src/core/ConfigurationManager.h"
#include "../src/core/Config.h"
#include <filesystem>
#include <fstream>
#include <thread>
#include <chrono>

using namespace WindowsControl;
using namespace WindowsControl::Core;

class UnifiedSystemTests : public TestFramework {
private:
    std::string testConfigPath;
    std::string testLogPath;

public:
    void SetUp() override {
        TestFramework::SetUp();
        testConfigPath = "test_config.json";
        testLogPath = "test_logs/";
        
        // Create test directories
        std::filesystem::create_directories(testLogPath);
        
        // Create test configuration file
        createTestConfiguration();
    }

    void TearDown() override {
        // Clean up test files
        if (std::filesystem::exists(testConfigPath)) {
            std::filesystem::remove(testConfigPath);
        }
        if (std::filesystem::exists(testLogPath)) {
            std::filesystem::remove_all(testLogPath);
        }
        TestFramework::TearDown();
    }

    void createTestConfiguration() {
        std::ofstream configFile(testConfigPath);
        configFile << R"({
    "system": {
        "name": "WindowsControl Test",
        "version": "1.0.0-test",
        "debug_mode": true,
        "max_threads": 4,
        "update_interval": 5000
    },
    "security_engine": {
        "enabled": true,
        "scan_interval": 30000,
        "threat_response_timeout": 10000,
        "max_concurrent_scans": 2
    },
    "logging": {
        "level": 1,
        "file_path": ")" << testLogPath << R"(test.log",
        "console_output": true,
        "file_output": true,
        "include_timestamp": true,
        "include_thread_id": true,
        "max_file_size": 1048576,
        "max_files": 3
    },
    "memory_scanner": {
        "enabled": true,
        "scan_interval": 60000,
        "deep_scan": false,
        "scan_heap": true,
        "scan_stack": true
    },
    "process_monitor": {
        "enabled": true,
        "monitor_creation": true,
        "monitor_termination": true,
        "monitor_injection": true,
        "whitelist_system_processes": true
    }
})";
        configFile.close();
    }

    void RunAllTests() override {
        std::cout << "\n=== Running Unified System Integration Tests ===\n";
        
        TestConfigurationManager();
        TestUnifiedLogging();
        TestSecurityEngineIntegration();
        TestConfigurationReload();
        TestErrorHandling();
        
        std::cout << "\n=== Unified System Tests Complete ===\n";
    }

    void TestConfigurationManager() {
        std::cout << "\nTesting Configuration Manager...\n";
        
        try {
            ConfigurationManager configManager(testConfigPath);
            
            // Test loading configuration
            ASSERT_NO_THROW(configManager.loadConfiguration(), "Configuration loading should not throw");
            
            // Test accessing configuration
            const auto& config = configManager.getConfiguration();
            ASSERT_EQUAL(config.system.name, "WindowsControl Test", "System name should match");
            ASSERT_EQUAL(config.system.version, "1.0.0-test", "System version should match");
            ASSERT_TRUE(config.system.debug_mode, "Debug mode should be enabled");
            
            // Test logging configuration
            ASSERT_EQUAL(config.logging.level, 1, "Log level should be 1 (DEBUG)");
            ASSERT_TRUE(config.logging.console_output, "Console output should be enabled");
            ASSERT_TRUE(config.logging.file_output, "File output should be enabled");
            
            // Test module configurations
            ASSERT_TRUE(config.memory_scanner.enabled, "Memory scanner should be enabled");
            ASSERT_TRUE(config.process_monitor.enabled, "Process monitor should be enabled");
            
            std::cout << "✓ Configuration Manager tests passed\n";
        } catch (const std::exception& e) {
            std::cout << "✗ Configuration Manager test failed: " << e.what() << "\n";
            test_failures++;
        }
    }

    void TestUnifiedLogging() {
        std::cout << "\nTesting Unified Logging System...\n";
        
        try {
            ConfigurationManager configManager(testConfigPath);
            configManager.loadConfiguration();
            
            const auto& config = configManager.getConfiguration();
            
            // Get logger instance
            auto& logger = Logger::getInstance();
            
            // Configure logger from unified config
            logger.setLogLevel(static_cast<LogLevel>(config.logging.level));
            logger.setLogFilePath(config.logging.file_path);
            logger.setConsoleOutput(config.logging.console_output);
            logger.setFileOutput(config.logging.file_output);
            
            // Test logging at different levels
            logger.debug("Test debug message");
            logger.info("Test info message");
            logger.warning("Test warning message");
            logger.error("Test error message");
            
            // Wait for file operations
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            
            // Verify log file was created
            ASSERT_TRUE(std::filesystem::exists(config.logging.file_path), "Log file should be created");
            
            // Verify log file contains messages
            std::ifstream logFile(config.logging.file_path);
            std::string logContent((std::istreambuf_iterator<char>(logFile)),
                                 std::istreambuf_iterator<char>());
            
            ASSERT_TRUE(logContent.find("Test info message") != std::string::npos, 
                       "Log file should contain info message");
            ASSERT_TRUE(logContent.find("Test warning message") != std::string::npos, 
                       "Log file should contain warning message");
            ASSERT_TRUE(logContent.find("Test error message") != std::string::npos, 
                       "Log file should contain error message");
            
            std::cout << "✓ Unified Logging tests passed\n";
        } catch (const std::exception& e) {
            std::cout << "✗ Unified Logging test failed: " << e.what() << "\n";
            test_failures++;
        }
    }

    void TestSecurityEngineIntegration() {
        std::cout << "\nTesting Security Engine Integration...\n";
        
        try {
            // Test SecurityEngine with unified configuration
            auto& engine = SecurityEngine::GetInstance();
            
            // The engine should initialize with the unified configuration
            ASSERT_NO_THROW(engine.Initialize(), "SecurityEngine initialization should not throw");
            
            // Test that modules are accessible
            ASSERT_NOT_NULL(engine.GetMemoryScanner(), "Memory scanner should be initialized");
            ASSERT_NOT_NULL(engine.GetProcessMonitor(), "Process monitor should be initialized");
            ASSERT_NOT_NULL(engine.GetFileSystemMonitor(), "Filesystem monitor should be initialized");
            ASSERT_NOT_NULL(engine.GetRegistryMonitor(), "Registry monitor should be initialized");
            ASSERT_NOT_NULL(engine.GetNetworkMonitor(), "Network monitor should be initialized");
            ASSERT_NOT_NULL(engine.GetSystemMonitor(), "System monitor should be initialized");
            ASSERT_NOT_NULL(engine.GetThreatDetection(), "Threat detection should be initialized");
            ASSERT_NOT_NULL(engine.GetQuarantine(), "Quarantine should be initialized");
            ASSERT_NOT_NULL(engine.GetLogging(), "Logging should be initialized");
            ASSERT_NOT_NULL(engine.GetConfiguration(), "Configuration should be initialized");
            ASSERT_NOT_NULL(engine.GetPrivacy(), "Privacy should be initialized");
            
            std::cout << "✓ Security Engine Integration tests passed\n";
        } catch (const std::exception& e) {
            std::cout << "✗ Security Engine Integration test failed: " << e.what() << "\n";
            test_failures++;
        }
    }

    void TestConfigurationReload() {
        std::cout << "\nTesting Configuration Reload...\n";
        
        try {
            ConfigurationManager configManager(testConfigPath);
            configManager.loadConfiguration();
            
            // Get initial configuration
            const auto& initialConfig = configManager.getConfiguration();
            std::string initialName = initialConfig.system.name;
            
            // Modify configuration file
            std::ofstream configFile(testConfigPath);
            configFile << R"({
    "system": {
        "name": "WindowsControl Test Modified",
        "version": "1.0.1-test",
        "debug_mode": false,
        "max_threads": 8,
        "update_interval": 10000
    },
    "logging": {
        "level": 2,
        "file_path": ")" << testLogPath << R"(modified.log",
        "console_output": false,
        "file_output": true,
        "include_timestamp": true,
        "include_thread_id": false,
        "max_file_size": 2097152,
        "max_files": 5
    }
})";
            configFile.close();
            
            // Reload configuration
            configManager.reloadConfiguration();
            
            // Verify changes
            const auto& reloadedConfig = configManager.getConfiguration();
            ASSERT_EQUAL(reloadedConfig.system.name, "WindowsControl Test Modified", 
                        "System name should be updated");
            ASSERT_EQUAL(reloadedConfig.system.version, "1.0.1-test", 
                        "System version should be updated");
            ASSERT_FALSE(reloadedConfig.system.debug_mode, "Debug mode should be disabled");
            ASSERT_EQUAL(reloadedConfig.logging.level, 2, "Log level should be updated");
            
            std::cout << "✓ Configuration Reload tests passed\n";
        } catch (const std::exception& e) {
            std::cout << "✗ Configuration Reload test failed: " << e.what() << "\n";
            test_failures++;
        }
    }

    void TestErrorHandling() {
        std::cout << "\nTesting Error Handling...\n";
        
        try {
            // Test with invalid configuration file
            std::string invalidConfigPath = "invalid_config.json";
            std::ofstream invalidFile(invalidConfigPath);
            invalidFile << "{ invalid json content }";
            invalidFile.close();
            
            ConfigurationManager configManager(invalidConfigPath);
            
            // Should handle invalid JSON gracefully
            ASSERT_THROW(configManager.loadConfiguration(), "Invalid JSON should throw exception");
            
            // Clean up
            std::filesystem::remove(invalidConfigPath);
            
            // Test with non-existent file
            ConfigurationManager configManager2("non_existent.json");
            ASSERT_THROW(configManager2.loadConfiguration(), "Non-existent file should throw exception");
            
            std::cout << "✓ Error Handling tests passed\n";
        } catch (const std::exception& e) {
            std::cout << "✗ Error Handling test failed: " << e.what() << "\n";
            test_failures++;
        }
    }
};

// Test runner
int main() {
    UnifiedSystemTests tests;
    tests.SetUp();
    tests.RunAllTests();
    tests.TearDown();
    
    return tests.GetFailureCount();
}