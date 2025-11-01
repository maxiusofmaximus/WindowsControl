/*
 * WindowsControl Security Engine Header
 * Main security engine that coordinates all protection modules
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#ifndef WINDOWSCONTROL_SECURITY_ENGINE_H
#define WINDOWSCONTROL_SECURITY_ENGINE_H

#include <windows.h>
#include <string>
#include <vector>
#include <memory>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <map>

// Forward declarations
namespace WindowsControl {
namespace Core {
    struct UnifiedConfiguration;
}

    class AntiRootkitEngine;
    class BehavioralAnalysis;
    class VirusTotalIntegration;
    class SandboxEngine;
    class NetworkFirewall;
    class WebProtection;
    class MailProtection;
    class DeviceControl;
    class ApplicationControl;
    class VulnerabilityManager;
    class DataProtection;
    class PrivacyControl;
    class IncidentResponse;
    class SIEMIntegration;
    class ThreatHunting;
    class FirmwareScanner;
    
    // Nuevos módulos implementados
    class MemoryScanner;
    class ProcessMonitor;
    class FileSystemMonitor;
    class RegistryMonitor;
    class NetworkMonitor;
    class SystemMonitor;
    class ThreatDetection;
    class Quarantine;
    class Logging;
    class Configuration;
    class Privacy;
}

// IOCTL codes (matching kernel driver)
#define IOCTL_WINDOWSCONTROL_SCAN_MEMORY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_WINDOWSCONTROL_DETECT_DKOM \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_WINDOWSCONTROL_SCAN_KERNEL \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

namespace WindowsControl {

// Threat information structure
struct ThreatInfo {
    std::string file_path;
    std::string file_name;
    std::string process_name;
    DWORD process_id;
    std::string threat_type;
    std::string detection_method;
    std::chrono::system_clock::time_point detection_time;
    double confidence_score;
    std::vector<std::string> indicators;
};

// System statistics
struct SystemStatistics {
    std::atomic<uint64_t> total_scans_performed{0};
    std::atomic<uint64_t> total_threats_detected{0};
    std::atomic<uint64_t> total_threats_quarantined{0};
    std::atomic<uint64_t> total_processes_monitored{0};
    std::atomic<uint64_t> total_network_connections_blocked{0};
    std::atomic<uint64_t> total_memory_scans{0};
    std::atomic<uint64_t> total_behavioral_detections{0};
    std::chrono::steady_clock::time_point engine_start_time;
    std::chrono::steady_clock::time_point last_update_time;
};

// Configuration structure
struct SecurityConfiguration {
    bool real_time_protection_enabled = true;
    bool behavioral_analysis_enabled = true;
    bool network_monitoring_enabled = true;
    bool memory_scanning_enabled = true;
    bool virustotal_integration_enabled = true;
    bool sandbox_analysis_enabled = true;
    bool firmware_scanning_enabled = true;
    bool web_protection_enabled = true;
    bool mail_protection_enabled = true;
    bool device_control_enabled = true;
    bool application_control_enabled = true;
    bool vulnerability_scanning_enabled = true;
    bool data_protection_enabled = true;
    bool privacy_control_enabled = true;
    bool incident_response_enabled = true;
    bool siem_integration_enabled = true;
    bool threat_hunting_enabled = true;
    
    // Configuraciones de módulos implementados
    bool process_monitoring_enabled = true;
    bool filesystem_monitoring_enabled = true;
    bool registry_monitoring_enabled = true;
    bool system_monitoring_enabled = true;
    bool threat_detection_enabled = true;
    bool quarantine_enabled = true;
    bool logging_enabled = true;
    bool privacy_protection_enabled = true;
    
    // Scanning intervals (in seconds)
    int memory_scan_interval = 30;
    int behavioral_analysis_interval = 5;
    int network_monitoring_interval = 1;
    int threat_hunting_interval = 300;
    int vulnerability_scan_interval = 3600;
    int firmware_scan_interval = 86400; // Daily
    
    // Thresholds
    double behavioral_threat_threshold = 0.7;
    double virustotal_threat_threshold = 0.5;
    int max_quarantine_files = 10000;
    int max_log_file_size_mb = 100;
    
    // Paths
    std::string quarantine_directory = "C:\\WindowsControl\\Quarantine";
    std::string log_directory = "C:\\WindowsControl\\Logs";
    std::string database_directory = "C:\\WindowsControl\\Database";
    std::string config_file_path = "C:\\WindowsControl\\Config\\config.json";
};

class SecurityEngine {
public:
    enum class ThreatLevel {
        LOW = 1,
        MEDIUM = 2,
        HIGH = 3,
        CRITICAL = 4
    };
    
    enum class EngineStatus {
        STOPPED,
        STARTING,
        RUNNING,
        STOPPING,
        ERROR
    };
    
    // Singleton pattern
    static SecurityEngine& GetInstance();
    
    // Core engine operations
    bool Initialize();
    void Shutdown();
    bool IsRunning() const { return is_running_; }
    EngineStatus GetStatus() const { return engine_status_; }
    
    // Threat analysis and response
    ThreatLevel AnalyzeThreat(const ThreatInfo& threat);
    bool QuarantineThreat(const ThreatInfo& threat);
    bool RestoreFromQuarantine(const std::string& quarantine_id);
    std::vector<ThreatInfo> GetQuarantinedThreats() const;
    
    // Real-time monitoring controls
    void EnableRealTimeProtection(bool enable);
    void EnableBehavioralAnalysis(bool enable);
    void EnableNetworkMonitoring(bool enable);
    void EnableMemoryScanning(bool enable);
    
    // Manual scanning operations
    bool ScanFile(const std::string& file_path);
    bool ScanDirectory(const std::string& directory_path, bool recursive = true);
    bool ScanProcess(DWORD process_id);
    bool ScanMemory();
    bool ScanSystem();
    
    // Configuration management
    bool LoadConfiguration(const std::string& config_path = "");
    bool SaveConfiguration(const std::string& config_path = "");
    SecurityConfiguration& GetConfiguration() { return config_; }
    
    // Statistics and reporting
    SystemStatistics GetStatistics() const;
    std::vector<ThreatInfo> GetRecentThreats(int count = 100) const;
    std::string GenerateReport() const;
    
    // Module access (for UI and external integrations)
    std::shared_ptr<AntiRootkitEngine> GetAntiRootkitEngine() const { return anti_rootkit_engine_; }
    std::shared_ptr<BehavioralAnalysis> GetBehavioralAnalysis() const { return behavioral_analysis_; }
    std::shared_ptr<VirusTotalIntegration> GetVirusTotalIntegration() const { return virustotal_integration_; }
    std::shared_ptr<SandboxEngine> GetSandboxEngine() const { return sandbox_engine_; }
    std::shared_ptr<NetworkFirewall> GetNetworkFirewall() const { return network_firewall_; }
    std::shared_ptr<WebProtection> GetWebProtection() const { return web_protection_; }
    std::shared_ptr<MailProtection> GetMailProtection() const { return mail_protection_; }
    std::shared_ptr<DeviceControl> GetDeviceControl() const { return device_control_; }
    std::shared_ptr<ApplicationControl> GetApplicationControl() const { return application_control_; }
    std::shared_ptr<VulnerabilityManager> GetVulnerabilityManager() const { return vulnerability_manager_; }
    std::shared_ptr<DataProtection> GetDataProtection() const { return data_protection_; }
    std::shared_ptr<PrivacyControl> GetPrivacyControl() const { return privacy_control_; }
    std::shared_ptr<IncidentResponse> GetIncidentResponse() const { return incident_response_; }
    std::shared_ptr<SIEMIntegration> GetSIEMIntegration() const { return siem_integration_; }
    std::shared_ptr<ThreatHunting> GetThreatHunting() const { return threat_hunting_; }
    std::shared_ptr<FirmwareScanner> GetFirmwareScanner() const { return firmware_scanner_; }
    
    // Acceso a módulos implementados
    std::shared_ptr<MemoryScanner> GetMemoryScanner() const { return memory_scanner_; }
    std::shared_ptr<ProcessMonitor> GetProcessMonitor() const { return process_monitor_; }
    std::shared_ptr<FileSystemMonitor> GetFileSystemMonitor() const { return filesystem_monitor_; }
    std::shared_ptr<RegistryMonitor> GetRegistryMonitor() const { return registry_monitor_; }
    std::shared_ptr<NetworkMonitor> GetNetworkMonitor() const { return network_monitor_; }
    std::shared_ptr<SystemMonitor> GetSystemMonitor() const { return system_monitor_; }
    std::shared_ptr<ThreatDetection> GetThreatDetection() const { return threat_detection_; }
    std::shared_ptr<Quarantine> GetQuarantine() const { return quarantine_; }
    std::shared_ptr<Logging> GetLogging() const { return logging_; }
    std::shared_ptr<Configuration> GetConfiguration() const { return configuration_; }
    std::shared_ptr<Privacy> GetPrivacy() const { return privacy_; }

private:
    // Singleton constructor/destructor
    SecurityEngine();
    ~SecurityEngine();
    SecurityEngine(const SecurityEngine&) = delete;
    SecurityEngine& operator=(const SecurityEngine&) = delete;
    
    // Initialization methods
    bool InitializeDriverCommunication();
    bool InitializeSecurityModules();
    bool StartMonitoringThreads();
    bool InitializeThreatIntelligence();
    
    // Monitoring thread functions
    void RealTimeProtectionThread();
    void MemoryScanningThread();
    void NetworkMonitoringThread();
    void BehavioralAnalysisThread();
    void ThreatHuntingThread();
    void SystemHealthMonitoringThread();
    void ThreatIntelligenceUpdateThread();
    
    // Internal monitoring functions
    void ScanNewProcesses();
    void MonitorFileSystemChanges();
    void MonitorRegistryChanges();
    void MonitorNetworkConnections();
    void ScanUserModeMemory();
    void DetectSuspiciousNetworkActivity();
    void DetectBehavioralAnomalies();
    void CheckIndicatorsOfCompromise();
    void MonitorSystemPerformance();
    void CheckModuleHealth();
    void UpdateStatistics();
    
    // Threat intelligence functions
    bool LoadThreatSignatures();
    bool InitializeIOCDatabase();
    void UpdateThreatSignatures();
    void UpdateIOCDatabase();
    
    // Utility functions
    void InitializeLogging();
    void LoadConfiguration();
    void ConfigureLoggingFromUnifiedConfig(const Core::UnifiedConfiguration::LoggingConfig& loggingConfig);
    void LogQuarantineAction(const ThreatInfo& threat, const std::string& quarantine_path);
    void LogInfo(const std::string& message);
    void LogWarning(const std::string& message);
    void LogError(const std::string& message);
    
    // Static members for singleton
    static std::unique_ptr<SecurityEngine> instance_;
    static std::mutex instance_mutex_;
    
    // Engine state
    std::atomic<bool> is_running_;
    std::atomic<EngineStatus> engine_status_;
    std::chrono::steady_clock::time_point start_time_;
    
    // Thread management
    std::vector<std::thread> monitoring_threads_;
    std::thread threat_intel_thread_;
    std::atomic<int> scan_thread_count_;
    
    // Synchronization
    mutable std::mutex engine_mutex_;
    mutable std::mutex analysis_mutex_;
    mutable std::mutex quarantine_mutex_;
    mutable std::mutex statistics_mutex_;
    
    // Driver communication
    HANDLE driver_handle_;
    
    // Configuration
    SecurityConfiguration config_;
    
    // Statistics
    std::atomic<uint64_t> total_threats_detected_;
    std::atomic<uint64_t> total_scans_performed_;
    
    // Security modules
    std::shared_ptr<AntiRootkitEngine> anti_rootkit_engine_;
    std::shared_ptr<BehavioralAnalysis> behavioral_analysis_;
    std::shared_ptr<VirusTotalIntegration> virustotal_integration_;
    std::shared_ptr<SandboxEngine> sandbox_engine_;
    std::shared_ptr<NetworkFirewall> network_firewall_;
    std::shared_ptr<WebProtection> web_protection_;
    std::shared_ptr<MailProtection> mail_protection_;
    std::shared_ptr<DeviceControl> device_control_;
    std::shared_ptr<ApplicationControl> application_control_;
    std::shared_ptr<VulnerabilityManager> vulnerability_manager_;
    std::shared_ptr<DataProtection> data_protection_;
    std::shared_ptr<PrivacyControl> privacy_control_;
    std::shared_ptr<IncidentResponse> incident_response_;
    std::shared_ptr<SIEMIntegration> siem_integration_;
    std::shared_ptr<ThreatHunting> threat_hunting_;
    std::shared_ptr<FirmwareScanner> firmware_scanner_;
    
    // Módulos implementados
    std::shared_ptr<MemoryScanner> memory_scanner_;
    std::shared_ptr<ProcessMonitor> process_monitor_;
    std::shared_ptr<FileSystemMonitor> filesystem_monitor_;
    std::shared_ptr<RegistryMonitor> registry_monitor_;
    std::shared_ptr<NetworkMonitor> network_monitor_;
    std::shared_ptr<SystemMonitor> system_monitor_;
    std::shared_ptr<ThreatDetection> threat_detection_;
    std::shared_ptr<Quarantine> quarantine_;
    std::shared_ptr<Logging> logging_;
    std::shared_ptr<Configuration> configuration_;
    std::shared_ptr<Privacy> privacy_;
    
    // Threat storage
    mutable std::mutex threats_mutex_;
    std::vector<ThreatInfo> recent_threats_;
    std::map<std::string, ThreatInfo> quarantined_threats_;
};

} // namespace WindowsControl

#endif // WINDOWSCONTROL_SECURITY_ENGINE_H