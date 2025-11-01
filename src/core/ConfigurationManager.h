#pragma once

#include <string>
#include <unordered_map>
#include <vector>
#include <memory>
#include <mutex>
#include <fstream>
#include <chrono>
#include <functional>
#include <json/json.h>
#include "Config.h"

namespace WindowsControl {
namespace Core {

// Configuration change callback
using ConfigChangeCallback = std::function<void(const std::string& section, const std::string& key, const std::string& value)>;

// Unified configuration structure
struct UnifiedConfiguration {
    // System configuration
    struct SystemConfig {
        std::string version = "1.0.0";
        std::string name = "WindowsControl Security Suite";
        std::string log_level = "INFO";
        int max_threads = 8;
        std::string data_directory = "C:\\WindowsControl\\Data";
        std::string log_directory = "C:\\WindowsControl\\Logs";
        std::string quarantine_directory = "C:\\WindowsControl\\Quarantine";
        std::string config_directory = "C:\\WindowsControl\\Config";
    } system;

    // Security Engine configuration
    struct SecurityEngineConfig {
        bool real_time_protection = true;
        bool behavioral_analysis = true;
        bool network_monitoring = true;
        bool memory_scanning = true;
        
        struct ScanIntervals {
            int memory_scan = 30;
            int behavioral_analysis = 5;
            int network_monitoring = 1;
            int threat_hunting = 300;
            int vulnerability_scan = 3600;
            int firmware_scan = 86400;
        } scan_intervals;
        
        struct Thresholds {
            double behavioral_threat = 0.7;
            double virustotal_threat = 0.5;
            int max_quarantine_files = 10000;
            int max_log_file_size_mb = 100;
        } thresholds;
    } security_engine;

    // Module configurations
    struct MemoryScannerConfig {
        bool enabled = true;
        int scan_interval_seconds = 30;
        bool deep_scan_enabled = true;
        bool scan_kernel_memory = true;
        bool scan_user_memory = true;
        bool detect_code_injection = true;
        bool detect_dll_hijacking = true;
        bool detect_process_hollowing = true;
        int max_scan_threads = 4;
    } memory_scanner;

    struct ProcessMonitorConfig {
        bool enabled = true;
        bool monitor_new_processes = true;
        bool monitor_process_termination = true;
        bool monitor_dll_loads = true;
        bool monitor_thread_creation = true;
        bool whitelist_system_processes = true;
        bool alert_on_suspicious_behavior = true;
        bool log_all_events = false;
    } process_monitor;

    struct FileSystemMonitorConfig {
        bool enabled = true;
        bool monitor_file_creation = true;
        bool monitor_file_modification = true;
        bool monitor_file_deletion = true;
        bool monitor_directory_changes = true;
        std::vector<std::string> protected_directories = {
            "C:\\Windows\\System32",
            "C:\\Program Files",
            "C:\\Program Files (x86)"
        };
        std::vector<std::string> excluded_extensions = {".tmp", ".log", ".cache"};
        bool real_time_scanning = true;
    } filesystem_monitor;

    struct RegistryMonitorConfig {
        bool enabled = true;
        bool monitor_key_creation = true;
        bool monitor_key_deletion = true;
        bool monitor_value_changes = true;
        std::vector<std::string> protected_keys = {
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services"
        };
        bool alert_on_startup_changes = true;
        bool backup_critical_keys = true;
    } registry_monitor;

    struct NetworkMonitorConfig {
        bool enabled = true;
        bool monitor_incoming_connections = true;
        bool monitor_outgoing_connections = true;
        bool block_suspicious_ips = true;
        bool dns_filtering = true;
        bool port_scanning_detection = true;
        bool ddos_protection = true;
        bool bandwidth_monitoring = true;
        std::vector<int> blocked_ports = {135, 139, 445, 1433, 3389};
        std::vector<std::string> allowed_domains = {"microsoft.com", "windows.com"};
        std::vector<std::string> blocked_domains = {"malware.com", "phishing.com"};
    } network_monitor;

    struct SystemMonitorConfig {
        bool enabled = true;
        bool monitor_cpu_usage = true;
        bool monitor_memory_usage = true;
        bool monitor_disk_usage = true;
        bool monitor_network_usage = true;
        bool performance_alerts = true;
        bool system_health_checks = true;
        bool auto_cleanup = true;
        
        struct AlertThresholds {
            int cpu_usage_percent = 90;
            int memory_usage_percent = 85;
            int disk_usage_percent = 90;
        } alert_thresholds;
    } system_monitor;

    struct ThreatDetectionConfig {
        bool enabled = true;
        bool signature_based_detection = true;
        bool heuristic_analysis = true;
        bool behavioral_analysis = true;
        bool machine_learning_detection = true;
        bool cloud_reputation = true;
        bool sandbox_analysis = true;
        bool auto_quarantine = true;
        bool threat_intelligence_feeds = true;
        bool custom_rules = true;
    } threat_detection;

    struct QuarantineConfig {
        bool enabled = true;
        bool auto_quarantine_threats = true;
        std::string quarantine_directory = "C:\\WindowsControl\\Quarantine";
        int max_quarantine_size_gb = 10;
        int retention_days = 30;
        bool encrypt_quarantined_files = true;
        bool backup_before_quarantine = true;
        bool restore_permissions = true;
        bool notification_on_quarantine = true;
    } quarantine;

    struct LoggingConfig {
        bool enabled = true;
        std::string log_level = "INFO";
        std::string log_directory = "C:\\WindowsControl\\Logs";
        int max_log_file_size_mb = 100;
        int max_log_files = 10;
        bool log_rotation = true;
        bool compress_old_logs = true;
        bool log_to_console = true;
        bool log_to_file = true;
        bool log_to_syslog = false;
        
        struct LogCategories {
            bool security_events = true;
            bool system_events = true;
            bool network_events = true;
            bool file_events = true;
            bool registry_events = true;
            bool process_events = true;
        } log_categories;
    } logging;

    struct PrivacyConfig {
        bool enabled = true;
        bool data_protection = true;
        bool consent_management = true;
        bool data_anonymization = true;
        bool gdpr_compliance = true;
        bool ccpa_compliance = true;
        bool hipaa_compliance = false;
        bool audit_logging = true;
        int data_retention_days = 365;
        bool auto_anonymization = true;
        bool privacy_by_design = true;
        bool data_subject_rights = true;
    } privacy;

    struct WebProtectionConfig {
        bool enabled = true;
        bool url_filtering = true;
        bool malware_protection = true;
        bool phishing_protection = true;
        bool content_filtering = true;
        bool safe_browsing = true;
        bool download_scanning = true;
        bool certificate_validation = true;
        std::vector<std::string> blocked_categories = {"malware", "phishing", "adult", "gambling"};
        
        struct TimeRestrictions {
            bool enabled = false;
            std::string allowed_hours = "09:00-17:00";
            std::vector<std::string> blocked_days;
        } time_restrictions;
    } web_protection;

    struct IntegrationConfig {
        struct VirusTotal {
            bool enabled = false;
            std::string api_key = "";
            double scan_threshold = 0.5;
            int rate_limit = 4;
        } virustotal;
        
        struct SIEM {
            bool enabled = false;
            std::string server_url = "";
            std::string api_key = "";
            std::string log_format = "json";
        } siem;
        
        struct ThreatIntelligence {
            bool enabled = true;
            std::vector<std::string> feeds = {"microsoft", "cisa", "mitre"};
            int update_interval_hours = 24;
        } threat_intelligence;
    } integration;

    struct NotificationsConfig {
        bool enabled = true;
        bool email_notifications = false;
        bool popup_notifications = true;
        bool sound_alerts = true;
        bool log_notifications = true;
        std::vector<std::string> severity_levels = {"HIGH", "CRITICAL"};
        
        struct NotificationChannels {
            struct Email {
                std::string smtp_server = "";
                int smtp_port = 587;
                std::string username = "";
                std::string password = "";
                std::vector<std::string> recipients;
            } email;
        } notification_channels;
    } notifications;

    struct UpdatesConfig {
        bool auto_update = true;
        int update_interval_hours = 24;
        std::string update_server = "https://updates.windowscontrol.com";
        bool beta_updates = false;
        bool signature_updates = true;
        bool engine_updates = true;
    } updates;
};

// Configuration Manager class
class ConfigurationManager {
public:
    static ConfigurationManager& getInstance();
    
    // Configuration loading and saving
    bool LoadConfiguration(const std::string& configPath = "");
    bool SaveConfiguration(const std::string& configPath = "");
    bool ReloadConfiguration();
    
    // Configuration access
    const UnifiedConfiguration& GetConfiguration() const;
    UnifiedConfiguration& GetMutableConfiguration();
    
    // Section-specific getters
    template<typename T>
    T GetConfigValue(const std::string& section, const std::string& key, const T& defaultValue = T{});
    
    template<typename T>
    void SetConfigValue(const std::string& section, const std::string& key, const T& value);
    
    // Configuration validation
    bool ValidateConfiguration() const;
    std::vector<std::string> GetValidationErrors() const;
    
    // Configuration change notifications
    void RegisterChangeCallback(const std::string& section, ConfigChangeCallback callback);
    void UnregisterChangeCallback(const std::string& section);
    
    // Configuration backup and restore
    bool BackupConfiguration(const std::string& backupPath = "");
    bool RestoreConfiguration(const std::string& backupPath);
    
    // Default configuration
    void ResetToDefaults();
    void ResetSectionToDefaults(const std::string& section);
    
    // Configuration import/export
    bool ExportConfiguration(const std::string& exportPath, const std::vector<std::string>& sections = {});
    bool ImportConfiguration(const std::string& importPath, bool merge = true);
    
    // Configuration monitoring
    void StartConfigurationMonitoring();
    void StopConfigurationMonitoring();
    bool IsMonitoringEnabled() const;
    
    // Utility methods
    std::string GetConfigurationHash() const;
    std::chrono::system_clock::time_point GetLastModified() const;
    std::vector<std::string> GetAvailableSections() const;
    
private:
    ConfigurationManager() = default;
    ~ConfigurationManager() = default;
    ConfigurationManager(const ConfigurationManager&) = delete;
    ConfigurationManager& operator=(const ConfigurationManager&) = delete;
    
    // Internal methods
    bool LoadFromJSON(const std::string& filePath);
    bool SaveToJSON(const std::string& filePath) const;
    Json::Value ConfigToJSON() const;
    bool JSONToConfig(const Json::Value& root);
    
    void NotifyConfigChange(const std::string& section, const std::string& key, const std::string& value);
    void InitializeDefaults();
    bool ValidateSection(const std::string& section) const;
    
    // File monitoring
    void MonitorConfigFile();
    void OnConfigFileChanged();
    
    // Member variables
    UnifiedConfiguration m_config;
    std::string m_configFilePath;
    std::chrono::system_clock::time_point m_lastModified;
    mutable std::mutex m_configMutex;
    
    // Change callbacks
    std::unordered_map<std::string, ConfigChangeCallback> m_changeCallbacks;
    std::mutex m_callbackMutex;
    
    // File monitoring
    bool m_monitoringEnabled = false;
    std::thread m_monitorThread;
    std::atomic<bool> m_stopMonitoring{false};
    
    // Validation errors
    mutable std::vector<std::string> m_validationErrors;
};

// Template implementations
template<typename T>
T ConfigurationManager::GetConfigValue(const std::string& section, const std::string& key, const T& defaultValue) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    
    // This would need specific implementation based on the type T
    // For now, return default value
    return defaultValue;
}

template<typename T>
void ConfigurationManager::SetConfigValue(const std::string& section, const std::string& key, const T& value) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    
    // This would need specific implementation based on the type T
    // Notify change
    NotifyConfigChange(section, key, std::to_string(value));
}

} // namespace Core
} // namespace WindowsControl