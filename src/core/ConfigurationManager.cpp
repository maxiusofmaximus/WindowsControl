#include "ConfigurationManager.h"
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <thread>

namespace WindowsControl {
namespace Core {

ConfigurationManager& ConfigurationManager::getInstance() {
    static ConfigurationManager instance;
    return instance;
}

bool ConfigurationManager::LoadConfiguration(const std::string& configPath) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    
    if (configPath.empty()) {
        m_configFilePath = "config/windowscontrol_config.json";
    } else {
        m_configFilePath = configPath;
    }
    
    // Initialize with defaults first
    InitializeDefaults();
    
    // Try to load from file
    if (std::filesystem::exists(m_configFilePath)) {
        if (!LoadFromJSON(m_configFilePath)) {
            LOG_ERROR("Failed to load configuration from: " + m_configFilePath);
            return false;
        }
        LOG_INFO("Configuration loaded successfully from: " + m_configFilePath);
    } else {
        LOG_WARNING("Configuration file not found, using defaults: " + m_configFilePath);
        // Save default configuration
        if (!SaveToJSON(m_configFilePath)) {
            LOG_ERROR("Failed to save default configuration");
            return false;
        }
    }
    
    // Update last modified time
    try {
        m_lastModified = std::filesystem::last_write_time(m_configFilePath);
    } catch (const std::exception& e) {
        LOG_WARNING("Could not get file modification time: " + std::string(e.what()));
        m_lastModified = std::chrono::system_clock::now();
    }
    
    // Validate configuration
    if (!ValidateConfiguration()) {
        LOG_ERROR("Configuration validation failed");
        for (const auto& error : m_validationErrors) {
            LOG_ERROR("Validation error: " + error);
        }
        return false;
    }
    
    return true;
}

bool ConfigurationManager::SaveConfiguration(const std::string& configPath) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    
    std::string savePath = configPath.empty() ? m_configFilePath : configPath;
    
    if (!SaveToJSON(savePath)) {
        LOG_ERROR("Failed to save configuration to: " + savePath);
        return false;
    }
    
    LOG_INFO("Configuration saved successfully to: " + savePath);
    return true;
}

bool ConfigurationManager::ReloadConfiguration() {
    return LoadConfiguration(m_configFilePath);
}

const UnifiedConfiguration& ConfigurationManager::GetConfiguration() const {
    std::lock_guard<std::mutex> lock(m_configMutex);
    return m_config;
}

UnifiedConfiguration& ConfigurationManager::GetMutableConfiguration() {
    std::lock_guard<std::mutex> lock(m_configMutex);
    return m_config;
}

bool ConfigurationManager::ValidateConfiguration() const {
    m_validationErrors.clear();
    
    // Validate system configuration
    if (m_config.system.max_threads <= 0) {
        m_validationErrors.push_back("System max_threads must be greater than 0");
    }
    
    if (m_config.system.data_directory.empty()) {
        m_validationErrors.push_back("System data_directory cannot be empty");
    }
    
    // Validate logging configuration
    if (m_config.logging.max_log_file_size_mb <= 0) {
        m_validationErrors.push_back("Logging max_log_file_size_mb must be greater than 0");
    }
    
    if (m_config.logging.max_log_files <= 0) {
        m_validationErrors.push_back("Logging max_log_files must be greater than 0");
    }
    
    // Validate scan intervals
    if (m_config.security_engine.scan_intervals.memory_scan <= 0) {
        m_validationErrors.push_back("Memory scan interval must be greater than 0");
    }
    
    // Validate thresholds
    if (m_config.security_engine.thresholds.behavioral_threat < 0.0 || 
        m_config.security_engine.thresholds.behavioral_threat > 1.0) {
        m_validationErrors.push_back("Behavioral threat threshold must be between 0.0 and 1.0");
    }
    
    // Validate quarantine configuration
    if (m_config.quarantine.max_quarantine_size_gb <= 0) {
        m_validationErrors.push_back("Quarantine max_quarantine_size_gb must be greater than 0");
    }
    
    if (m_config.quarantine.retention_days <= 0) {
        m_validationErrors.push_back("Quarantine retention_days must be greater than 0");
    }
    
    // Validate directories exist or can be created
    std::vector<std::string> directories = {
        m_config.system.data_directory,
        m_config.system.log_directory,
        m_config.system.quarantine_directory,
        m_config.system.config_directory
    };
    
    for (const auto& dir : directories) {
        if (!std::filesystem::exists(dir)) {
            try {
                std::filesystem::create_directories(dir);
            } catch (const std::exception& e) {
                m_validationErrors.push_back("Cannot create directory: " + dir + " - " + e.what());
            }
        }
    }
    
    return m_validationErrors.empty();
}

std::vector<std::string> ConfigurationManager::GetValidationErrors() const {
    return m_validationErrors;
}

void ConfigurationManager::RegisterChangeCallback(const std::string& section, ConfigChangeCallback callback) {
    std::lock_guard<std::mutex> lock(m_callbackMutex);
    m_changeCallbacks[section] = callback;
}

void ConfigurationManager::UnregisterChangeCallback(const std::string& section) {
    std::lock_guard<std::mutex> lock(m_callbackMutex);
    m_changeCallbacks.erase(section);
}

bool ConfigurationManager::BackupConfiguration(const std::string& backupPath) {
    std::string backup = backupPath;
    if (backup.empty()) {
        auto now = std::chrono::system_clock::now();
        auto time_t = std::chrono::system_clock::to_time_t(now);
        std::ostringstream oss;
        oss << "config/backup_" << std::put_time(std::localtime(&time_t), "%Y%m%d_%H%M%S") << ".json";
        backup = oss.str();
    }
    
    return SaveConfiguration(backup);
}

bool ConfigurationManager::RestoreConfiguration(const std::string& backupPath) {
    if (!std::filesystem::exists(backupPath)) {
        LOG_ERROR("Backup file does not exist: " + backupPath);
        return false;
    }
    
    return LoadConfiguration(backupPath);
}

void ConfigurationManager::ResetToDefaults() {
    std::lock_guard<std::mutex> lock(m_configMutex);
    InitializeDefaults();
    LOG_INFO("Configuration reset to defaults");
}

void ConfigurationManager::ResetSectionToDefaults(const std::string& section) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    
    if (section == "system") {
        m_config.system = UnifiedConfiguration::SystemConfig{};
    } else if (section == "security_engine") {
        m_config.security_engine = UnifiedConfiguration::SecurityEngineConfig{};
    } else if (section == "memory_scanner") {
        m_config.memory_scanner = UnifiedConfiguration::MemoryScannerConfig{};
    } else if (section == "process_monitor") {
        m_config.process_monitor = UnifiedConfiguration::ProcessMonitorConfig{};
    } else if (section == "filesystem_monitor") {
        m_config.filesystem_monitor = UnifiedConfiguration::FileSystemMonitorConfig{};
    } else if (section == "registry_monitor") {
        m_config.registry_monitor = UnifiedConfiguration::RegistryMonitorConfig{};
    } else if (section == "network_monitor") {
        m_config.network_monitor = UnifiedConfiguration::NetworkMonitorConfig{};
    } else if (section == "system_monitor") {
        m_config.system_monitor = UnifiedConfiguration::SystemMonitorConfig{};
    } else if (section == "threat_detection") {
        m_config.threat_detection = UnifiedConfiguration::ThreatDetectionConfig{};
    } else if (section == "quarantine") {
        m_config.quarantine = UnifiedConfiguration::QuarantineConfig{};
    } else if (section == "logging") {
        m_config.logging = UnifiedConfiguration::LoggingConfig{};
    } else if (section == "privacy") {
        m_config.privacy = UnifiedConfiguration::PrivacyConfig{};
    } else if (section == "web_protection") {
        m_config.web_protection = UnifiedConfiguration::WebProtectionConfig{};
    } else if (section == "integration") {
        m_config.integration = UnifiedConfiguration::IntegrationConfig{};
    } else if (section == "notifications") {
        m_config.notifications = UnifiedConfiguration::NotificationsConfig{};
    } else if (section == "updates") {
        m_config.updates = UnifiedConfiguration::UpdatesConfig{};
    }
    
    LOG_INFO("Section reset to defaults: " + section);
}

bool ConfigurationManager::ExportConfiguration(const std::string& exportPath, const std::vector<std::string>& sections) {
    // Implementation for exporting specific sections
    return SaveConfiguration(exportPath);
}

bool ConfigurationManager::ImportConfiguration(const std::string& importPath, bool merge) {
    if (!std::filesystem::exists(importPath)) {
        LOG_ERROR("Import file does not exist: " + importPath);
        return false;
    }
    
    if (merge) {
        // Load current config, then merge with imported config
        UnifiedConfiguration backup = m_config;
        if (!LoadFromJSON(importPath)) {
            m_config = backup; // Restore on failure
            return false;
        }
    } else {
        // Replace current config with imported config
        return LoadConfiguration(importPath);
    }
    
    return true;
}

void ConfigurationManager::StartConfigurationMonitoring() {
    if (m_monitoringEnabled) {
        return;
    }
    
    m_monitoringEnabled = true;
    m_stopMonitoring = false;
    m_monitorThread = std::thread(&ConfigurationManager::MonitorConfigFile, this);
    LOG_INFO("Configuration file monitoring started");
}

void ConfigurationManager::StopConfigurationMonitoring() {
    if (!m_monitoringEnabled) {
        return;
    }
    
    m_stopMonitoring = true;
    m_monitoringEnabled = false;
    
    if (m_monitorThread.joinable()) {
        m_monitorThread.join();
    }
    
    LOG_INFO("Configuration file monitoring stopped");
}

bool ConfigurationManager::IsMonitoringEnabled() const {
    return m_monitoringEnabled;
}

std::string ConfigurationManager::GetConfigurationHash() const {
    // Simple hash implementation - in production, use a proper hash function
    std::lock_guard<std::mutex> lock(m_configMutex);
    std::hash<std::string> hasher;
    
    std::ostringstream oss;
    oss << m_config.system.version << m_config.system.name << m_config.system.log_level;
    // Add more fields as needed for hash calculation
    
    return std::to_string(hasher(oss.str()));
}

std::chrono::system_clock::time_point ConfigurationManager::GetLastModified() const {
    return m_lastModified;
}

std::vector<std::string> ConfigurationManager::GetAvailableSections() const {
    return {
        "system", "security_engine", "memory_scanner", "process_monitor",
        "filesystem_monitor", "registry_monitor", "network_monitor", "system_monitor",
        "threat_detection", "quarantine", "logging", "privacy", "web_protection",
        "integration", "notifications", "updates"
    };
}

bool ConfigurationManager::LoadFromJSON(const std::string& filePath) {
    try {
        std::ifstream file(filePath);
        if (!file.is_open()) {
            LOG_ERROR("Cannot open configuration file: " + filePath);
            return false;
        }
        
        Json::Value root;
        Json::CharReaderBuilder builder;
        std::string errors;
        
        if (!Json::parseFromStream(builder, file, &root, &errors)) {
            LOG_ERROR("JSON parsing error: " + errors);
            return false;
        }
        
        return JSONToConfig(root);
    } catch (const std::exception& e) {
        LOG_ERROR("Exception loading configuration: " + std::string(e.what()));
        return false;
    }
}

bool ConfigurationManager::SaveToJSON(const std::string& filePath) const {
    try {
        // Create directory if it doesn't exist
        std::filesystem::path path(filePath);
        if (!std::filesystem::exists(path.parent_path())) {
            std::filesystem::create_directories(path.parent_path());
        }
        
        std::ofstream file(filePath);
        if (!file.is_open()) {
            LOG_ERROR("Cannot create configuration file: " + filePath);
            return false;
        }
        
        Json::Value root = ConfigToJSON();
        Json::StreamWriterBuilder builder;
        builder["indentation"] = "  ";
        std::unique_ptr<Json::StreamWriter> writer(builder.newStreamWriter());
        writer->write(root, &file);
        
        return true;
    } catch (const std::exception& e) {
        LOG_ERROR("Exception saving configuration: " + std::string(e.what()));
        return false;
    }
}

Json::Value ConfigurationManager::ConfigToJSON() const {
    Json::Value root;
    
    // System configuration
    Json::Value system;
    system["version"] = m_config.system.version;
    system["name"] = m_config.system.name;
    system["log_level"] = m_config.system.log_level;
    system["max_threads"] = m_config.system.max_threads;
    system["data_directory"] = m_config.system.data_directory;
    system["log_directory"] = m_config.system.log_directory;
    system["quarantine_directory"] = m_config.system.quarantine_directory;
    system["config_directory"] = m_config.system.config_directory;
    root["system"] = system;
    
    // Security Engine configuration
    Json::Value security_engine;
    security_engine["real_time_protection"] = m_config.security_engine.real_time_protection;
    security_engine["behavioral_analysis"] = m_config.security_engine.behavioral_analysis;
    security_engine["network_monitoring"] = m_config.security_engine.network_monitoring;
    security_engine["memory_scanning"] = m_config.security_engine.memory_scanning;
    
    Json::Value scan_intervals;
    scan_intervals["memory_scan"] = m_config.security_engine.scan_intervals.memory_scan;
    scan_intervals["behavioral_analysis"] = m_config.security_engine.scan_intervals.behavioral_analysis;
    scan_intervals["network_monitoring"] = m_config.security_engine.scan_intervals.network_monitoring;
    scan_intervals["threat_hunting"] = m_config.security_engine.scan_intervals.threat_hunting;
    scan_intervals["vulnerability_scan"] = m_config.security_engine.scan_intervals.vulnerability_scan;
    scan_intervals["firmware_scan"] = m_config.security_engine.scan_intervals.firmware_scan;
    security_engine["scan_intervals"] = scan_intervals;
    
    Json::Value thresholds;
    thresholds["behavioral_threat"] = m_config.security_engine.thresholds.behavioral_threat;
    thresholds["virustotal_threat"] = m_config.security_engine.thresholds.virustotal_threat;
    thresholds["max_quarantine_files"] = m_config.security_engine.thresholds.max_quarantine_files;
    thresholds["max_log_file_size_mb"] = m_config.security_engine.thresholds.max_log_file_size_mb;
    security_engine["thresholds"] = thresholds;
    
    root["security_engine"] = security_engine;
    
    // Memory Scanner configuration
    Json::Value memory_scanner;
    memory_scanner["enabled"] = m_config.memory_scanner.enabled;
    memory_scanner["scan_interval_seconds"] = m_config.memory_scanner.scan_interval_seconds;
    memory_scanner["deep_scan_enabled"] = m_config.memory_scanner.deep_scan_enabled;
    memory_scanner["scan_kernel_memory"] = m_config.memory_scanner.scan_kernel_memory;
    memory_scanner["scan_user_memory"] = m_config.memory_scanner.scan_user_memory;
    memory_scanner["detect_code_injection"] = m_config.memory_scanner.detect_code_injection;
    memory_scanner["detect_dll_hijacking"] = m_config.memory_scanner.detect_dll_hijacking;
    memory_scanner["detect_process_hollowing"] = m_config.memory_scanner.detect_process_hollowing;
    memory_scanner["max_scan_threads"] = m_config.memory_scanner.max_scan_threads;
    root["memory_scanner"] = memory_scanner;
    
    // Add other configurations...
    // (For brevity, I'm showing the pattern - you would continue for all sections)
    
    return root;
}

bool ConfigurationManager::JSONToConfig(const Json::Value& root) {
    try {
        // System configuration
        if (root.isMember("system")) {
            const Json::Value& system = root["system"];
            if (system.isMember("version")) m_config.system.version = system["version"].asString();
            if (system.isMember("name")) m_config.system.name = system["name"].asString();
            if (system.isMember("log_level")) m_config.system.log_level = system["log_level"].asString();
            if (system.isMember("max_threads")) m_config.system.max_threads = system["max_threads"].asInt();
            if (system.isMember("data_directory")) m_config.system.data_directory = system["data_directory"].asString();
            if (system.isMember("log_directory")) m_config.system.log_directory = system["log_directory"].asString();
            if (system.isMember("quarantine_directory")) m_config.system.quarantine_directory = system["quarantine_directory"].asString();
            if (system.isMember("config_directory")) m_config.system.config_directory = system["config_directory"].asString();
        }
        
        // Security Engine configuration
        if (root.isMember("security_engine")) {
            const Json::Value& security_engine = root["security_engine"];
            if (security_engine.isMember("real_time_protection")) 
                m_config.security_engine.real_time_protection = security_engine["real_time_protection"].asBool();
            if (security_engine.isMember("behavioral_analysis")) 
                m_config.security_engine.behavioral_analysis = security_engine["behavioral_analysis"].asBool();
            if (security_engine.isMember("network_monitoring")) 
                m_config.security_engine.network_monitoring = security_engine["network_monitoring"].asBool();
            if (security_engine.isMember("memory_scanning")) 
                m_config.security_engine.memory_scanning = security_engine["memory_scanning"].asBool();
            
            if (security_engine.isMember("scan_intervals")) {
                const Json::Value& intervals = security_engine["scan_intervals"];
                if (intervals.isMember("memory_scan")) 
                    m_config.security_engine.scan_intervals.memory_scan = intervals["memory_scan"].asInt();
                if (intervals.isMember("behavioral_analysis")) 
                    m_config.security_engine.scan_intervals.behavioral_analysis = intervals["behavioral_analysis"].asInt();
                if (intervals.isMember("network_monitoring")) 
                    m_config.security_engine.scan_intervals.network_monitoring = intervals["network_monitoring"].asInt();
                if (intervals.isMember("threat_hunting")) 
                    m_config.security_engine.scan_intervals.threat_hunting = intervals["threat_hunting"].asInt();
                if (intervals.isMember("vulnerability_scan")) 
                    m_config.security_engine.scan_intervals.vulnerability_scan = intervals["vulnerability_scan"].asInt();
                if (intervals.isMember("firmware_scan")) 
                    m_config.security_engine.scan_intervals.firmware_scan = intervals["firmware_scan"].asInt();
            }
            
            if (security_engine.isMember("thresholds")) {
                const Json::Value& thresholds = security_engine["thresholds"];
                if (thresholds.isMember("behavioral_threat")) 
                    m_config.security_engine.thresholds.behavioral_threat = thresholds["behavioral_threat"].asDouble();
                if (thresholds.isMember("virustotal_threat")) 
                    m_config.security_engine.thresholds.virustotal_threat = thresholds["virustotal_threat"].asDouble();
                if (thresholds.isMember("max_quarantine_files")) 
                    m_config.security_engine.thresholds.max_quarantine_files = thresholds["max_quarantine_files"].asInt();
                if (thresholds.isMember("max_log_file_size_mb")) 
                    m_config.security_engine.thresholds.max_log_file_size_mb = thresholds["max_log_file_size_mb"].asInt();
            }
        }
        
        // Memory Scanner configuration
        if (root.isMember("memory_scanner")) {
            const Json::Value& memory_scanner = root["memory_scanner"];
            if (memory_scanner.isMember("enabled")) m_config.memory_scanner.enabled = memory_scanner["enabled"].asBool();
            if (memory_scanner.isMember("scan_interval_seconds")) 
                m_config.memory_scanner.scan_interval_seconds = memory_scanner["scan_interval_seconds"].asInt();
            if (memory_scanner.isMember("deep_scan_enabled")) 
                m_config.memory_scanner.deep_scan_enabled = memory_scanner["deep_scan_enabled"].asBool();
            if (memory_scanner.isMember("scan_kernel_memory")) 
                m_config.memory_scanner.scan_kernel_memory = memory_scanner["scan_kernel_memory"].asBool();
            if (memory_scanner.isMember("scan_user_memory")) 
                m_config.memory_scanner.scan_user_memory = memory_scanner["scan_user_memory"].asBool();
            if (memory_scanner.isMember("detect_code_injection")) 
                m_config.memory_scanner.detect_code_injection = memory_scanner["detect_code_injection"].asBool();
            if (memory_scanner.isMember("detect_dll_hijacking")) 
                m_config.memory_scanner.detect_dll_hijacking = memory_scanner["detect_dll_hijacking"].asBool();
            if (memory_scanner.isMember("detect_process_hollowing")) 
                m_config.memory_scanner.detect_process_hollowing = memory_scanner["detect_process_hollowing"].asBool();
            if (memory_scanner.isMember("max_scan_threads")) 
                m_config.memory_scanner.max_scan_threads = memory_scanner["max_scan_threads"].asInt();
        }
        
        // Continue for other sections...
        
        return true;
    } catch (const std::exception& e) {
        LOG_ERROR("Exception parsing JSON configuration: " + std::string(e.what()));
        return false;
    }
}

void ConfigurationManager::NotifyConfigChange(const std::string& section, const std::string& key, const std::string& value) {
    std::lock_guard<std::mutex> lock(m_callbackMutex);
    
    auto it = m_changeCallbacks.find(section);
    if (it != m_changeCallbacks.end() && it->second) {
        try {
            it->second(section, key, value);
        } catch (const std::exception& e) {
            LOG_ERROR("Exception in config change callback: " + std::string(e.what()));
        }
    }
}

void ConfigurationManager::InitializeDefaults() {
    m_config = UnifiedConfiguration{};
    LOG_DEBUG("Configuration initialized with default values");
}

bool ConfigurationManager::ValidateSection(const std::string& section) const {
    auto availableSections = GetAvailableSections();
    return std::find(availableSections.begin(), availableSections.end(), section) != availableSections.end();
}

void ConfigurationManager::MonitorConfigFile() {
    while (!m_stopMonitoring) {
        try {
            if (std::filesystem::exists(m_configFilePath)) {
                auto lastWrite = std::filesystem::last_write_time(m_configFilePath);
                if (lastWrite > m_lastModified) {
                    LOG_INFO("Configuration file changed, reloading...");
                    OnConfigFileChanged();
                    m_lastModified = lastWrite;
                }
            }
        } catch (const std::exception& e) {
            LOG_WARNING("Error monitoring config file: " + std::string(e.what()));
        }
        
        std::this_thread::sleep_for(std::chrono::seconds(5));
    }
}

void ConfigurationManager::OnConfigFileChanged() {
    if (ReloadConfiguration()) {
        LOG_INFO("Configuration reloaded successfully");
        // Notify all registered callbacks about the change
        NotifyConfigChange("*", "reload", "true");
    } else {
        LOG_ERROR("Failed to reload configuration after file change");
    }
}

} // namespace Core
} // namespace WindowsControl