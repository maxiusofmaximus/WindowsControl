/*
 * WindowsControl Security Suite - Advanced Sandbox System
 * Comprehensive process containment and malware analysis sandbox
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <memory>
#include <functional>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <queue>

namespace WindowsControl {

// Forward declarations
class ProcessMonitor;
class FileSystemMonitor;
class RegistryMonitor;
class NetworkMonitor;

// Enumerations
enum class SandboxType {
    LIGHTWEIGHT,        // Basic process isolation
    STANDARD,          // Full system isolation
    HEAVY,             // Maximum security isolation
    ANALYSIS,          // Malware analysis sandbox
    CUSTOM             // User-defined configuration
};

enum class ContainmentLevel {
    NONE,              // No containment
    PROCESS_ONLY,      // Process-level containment
    FILESYSTEM,        // File system restrictions
    REGISTRY,          // Registry restrictions
    NETWORK,           // Network restrictions
    FULL_ISOLATION     // Complete system isolation
};

enum class SandboxStatus {
    INACTIVE,
    INITIALIZING,
    ACTIVE,
    SUSPENDED,
    TERMINATING,
    ERROR
};

enum class ProcessAction {
    ALLOW,
    BLOCK,
    QUARANTINE,
    TERMINATE,
    SUSPEND,
    MONITOR
};

enum class FileSystemAction {
    ALLOW_READ,
    ALLOW_WRITE,
    BLOCK_READ,
    BLOCK_WRITE,
    REDIRECT,
    VIRTUALIZE,
    QUARANTINE
};

enum class RegistryAction {
    ALLOW_READ,
    ALLOW_WRITE,
    BLOCK_READ,
    BLOCK_WRITE,
    REDIRECT,
    VIRTUALIZE
};

enum class NetworkAction {
    ALLOW,
    BLOCK,
    MONITOR,
    REDIRECT,
    RATE_LIMIT
};

enum class ThreatLevel {
    UNKNOWN,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

// Structures
struct SandboxConfiguration {
    SandboxType type;
    ContainmentLevel containment_level;
    
    // Process restrictions
    bool allow_process_creation;
    bool allow_thread_creation;
    bool allow_dll_loading;
    bool allow_code_injection;
    std::vector<std::string> allowed_processes;
    std::vector<std::string> blocked_processes;
    
    // File system restrictions
    bool enable_filesystem_virtualization;
    bool allow_file_creation;
    bool allow_file_modification;
    bool allow_file_deletion;
    std::vector<std::string> allowed_paths;
    std::vector<std::string> blocked_paths;
    std::vector<std::string> virtualized_paths;
    std::string sandbox_root_path;
    
    // Registry restrictions
    bool enable_registry_virtualization;
    bool allow_registry_creation;
    bool allow_registry_modification;
    bool allow_registry_deletion;
    std::vector<std::string> allowed_registry_keys;
    std::vector<std::string> blocked_registry_keys;
    std::vector<std::string> virtualized_registry_keys;
    
    // Network restrictions
    bool allow_network_access;
    bool allow_internet_access;
    bool allow_local_network_access;
    std::vector<std::string> allowed_domains;
    std::vector<std::string> blocked_domains;
    std::vector<uint16_t> allowed_ports;
    std::vector<uint16_t> blocked_ports;
    uint32_t bandwidth_limit_kbps;
    
    // Security settings
    bool enable_dep;
    bool enable_aslr;
    bool enable_cfg;
    bool enable_cet;
    bool disable_win32k;
    bool enable_app_container;
    bool enable_low_integrity;
    
    // Monitoring settings
    bool monitor_process_activity;
    bool monitor_file_activity;
    bool monitor_registry_activity;
    bool monitor_network_activity;
    bool monitor_api_calls;
    bool capture_screenshots;
    bool record_keystrokes;
    
    // Analysis settings
    uint32_t max_execution_time_seconds;
    uint32_t max_memory_usage_mb;
    uint32_t max_cpu_usage_percent;
    bool auto_terminate_on_threat;
    bool auto_quarantine_files;
    bool generate_analysis_report;
    
    // Logging settings
    std::string log_file_path;
    std::string report_output_path;
    bool enable_detailed_logging;
    bool enable_api_logging;
    bool enable_network_logging;
};

struct ProcessInfo {
    DWORD process_id;
    DWORD parent_process_id;
    std::string process_name;
    std::string process_path;
    std::string command_line;
    HANDLE process_handle;
    HANDLE job_object;
    uint64_t creation_time;
    uint64_t exit_time;
    ThreatLevel threat_level;
    ProcessAction action_taken;
    bool is_contained;
    bool is_monitored;
    std::vector<std::string> loaded_modules;
    std::map<std::string, std::string> environment_variables;
};

struct FileSystemEvent {
    uint64_t timestamp;
    DWORD process_id;
    std::string process_name;
    std::string operation;
    std::string source_path;
    std::string destination_path;
    FileSystemAction action_taken;
    bool was_blocked;
    bool was_virtualized;
    std::string virtual_path;
};

struct RegistryEvent {
    uint64_t timestamp;
    DWORD process_id;
    std::string process_name;
    std::string operation;
    std::string key_path;
    std::string value_name;
    std::string value_data;
    RegistryAction action_taken;
    bool was_blocked;
    bool was_virtualized;
    std::string virtual_key;
};

struct NetworkEvent {
    uint64_t timestamp;
    DWORD process_id;
    std::string process_name;
    std::string protocol;
    std::string local_address;
    uint16_t local_port;
    std::string remote_address;
    uint16_t remote_port;
    std::string domain_name;
    uint32_t bytes_sent;
    uint32_t bytes_received;
    NetworkAction action_taken;
    bool was_blocked;
};

struct APICallEvent {
    uint64_t timestamp;
    DWORD process_id;
    DWORD thread_id;
    std::string module_name;
    std::string function_name;
    std::vector<std::string> parameters;
    std::string return_value;
    bool was_hooked;
    bool was_blocked;
};

struct SandboxStatistics {
    uint64_t sandbox_start_time;
    uint64_t sandbox_uptime;
    uint32_t total_processes_contained;
    uint32_t active_processes;
    uint32_t terminated_processes;
    uint32_t quarantined_processes;
    uint32_t total_file_operations;
    uint32_t blocked_file_operations;
    uint32_t virtualized_file_operations;
    uint32_t total_registry_operations;
    uint32_t blocked_registry_operations;
    uint32_t virtualized_registry_operations;
    uint32_t total_network_connections;
    uint32_t blocked_network_connections;
    uint32_t total_api_calls_monitored;
    uint32_t blocked_api_calls;
    uint64_t total_memory_usage_bytes;
    uint64_t peak_memory_usage_bytes;
    double average_cpu_usage_percent;
    double peak_cpu_usage_percent;
};

struct SandboxReport {
    std::string sandbox_id;
    uint64_t analysis_start_time;
    uint64_t analysis_end_time;
    uint64_t analysis_duration_ms;
    SandboxConfiguration configuration;
    SandboxStatistics statistics;
    std::vector<ProcessInfo> processes;
    std::vector<FileSystemEvent> file_events;
    std::vector<RegistryEvent> registry_events;
    std::vector<NetworkEvent> network_events;
    std::vector<APICallEvent> api_events;
    std::vector<std::string> screenshots;
    std::string keystroke_log;
    ThreatLevel overall_threat_level;
    std::vector<std::string> detected_threats;
    std::vector<std::string> behavioral_indicators;
    std::string analysis_summary;
    std::string recommendations;
};

// Callback types
using ProcessEventCallback = std::function<void(const ProcessInfo&)>;
using FileSystemEventCallback = std::function<void(const FileSystemEvent&)>;
using RegistryEventCallback = std::function<void(const RegistryEvent&)>;
using NetworkEventCallback = std::function<void(const NetworkEvent&)>;
using APICallEventCallback = std::function<void(const APICallEvent&)>;
using ThreatDetectionCallback = std::function<void(const std::string&, ThreatLevel)>;
using SandboxStatusCallback = std::function<void(const std::string&, SandboxStatus)>;

// Main Sandbox class
class Sandbox {
public:
    Sandbox();
    ~Sandbox();

    // Core engine operations
    bool Initialize();
    bool Shutdown();
    bool IsInitialized() const;
    bool IsActive() const;

    // Sandbox management
    std::string CreateSandbox(const SandboxConfiguration& config);
    bool DestroySandbox(const std::string& sandbox_id);
    bool StartSandbox(const std::string& sandbox_id);
    bool StopSandbox(const std::string& sandbox_id);
    bool SuspendSandbox(const std::string& sandbox_id);
    bool ResumeSandbox(const std::string& sandbox_id);
    SandboxStatus GetSandboxStatus(const std::string& sandbox_id) const;
    std::vector<std::string> GetActiveSandboxes() const;

    // Process containment
    bool ContainProcess(const std::string& sandbox_id, DWORD process_id);
    bool ContainProcess(const std::string& sandbox_id, const std::string& executable_path, 
                       const std::string& command_line = "");
    bool ReleaseProcess(const std::string& sandbox_id, DWORD process_id);
    bool TerminateProcess(const std::string& sandbox_id, DWORD process_id);
    bool SuspendProcess(const std::string& sandbox_id, DWORD process_id);
    bool ResumeProcess(const std::string& sandbox_id, DWORD process_id);
    std::vector<ProcessInfo> GetContainedProcesses(const std::string& sandbox_id) const;

    // File system virtualization
    bool VirtualizeFileSystem(const std::string& sandbox_id);
    bool AddVirtualPath(const std::string& sandbox_id, const std::string& real_path, 
                       const std::string& virtual_path);
    bool RemoveVirtualPath(const std::string& sandbox_id, const std::string& real_path);
    std::string GetVirtualPath(const std::string& sandbox_id, const std::string& real_path) const;
    bool RestoreVirtualizedFiles(const std::string& sandbox_id, const std::string& destination_path);

    // Registry virtualization
    bool VirtualizeRegistry(const std::string& sandbox_id);
    bool AddVirtualRegistryKey(const std::string& sandbox_id, const std::string& real_key, 
                              const std::string& virtual_key);
    bool RemoveVirtualRegistryKey(const std::string& sandbox_id, const std::string& real_key);
    std::string GetVirtualRegistryKey(const std::string& sandbox_id, const std::string& real_key) const;
    bool RestoreVirtualizedRegistry(const std::string& sandbox_id);

    // Network isolation
    bool IsolateNetwork(const std::string& sandbox_id);
    bool AllowNetworkAccess(const std::string& sandbox_id, const std::string& domain, uint16_t port);
    bool BlockNetworkAccess(const std::string& sandbox_id, const std::string& domain, uint16_t port);
    bool SetBandwidthLimit(const std::string& sandbox_id, uint32_t limit_kbps);
    std::vector<NetworkEvent> GetNetworkActivity(const std::string& sandbox_id) const;

    // Monitoring and analysis
    bool StartMonitoring(const std::string& sandbox_id);
    bool StopMonitoring(const std::string& sandbox_id);
    bool IsMonitoring(const std::string& sandbox_id) const;
    std::vector<FileSystemEvent> GetFileSystemEvents(const std::string& sandbox_id) const;
    std::vector<RegistryEvent> GetRegistryEvents(const std::string& sandbox_id) const;
    std::vector<APICallEvent> GetAPICallEvents(const std::string& sandbox_id) const;

    // Threat detection and response
    ThreatLevel AnalyzeThreatLevel(const std::string& sandbox_id) const;
    std::vector<std::string> DetectThreats(const std::string& sandbox_id) const;
    std::vector<std::string> GetBehavioralIndicators(const std::string& sandbox_id) const;
    bool QuarantineThreats(const std::string& sandbox_id);
    bool TerminateThreats(const std::string& sandbox_id);

    // Reporting and statistics
    SandboxReport GenerateReport(const std::string& sandbox_id) const;
    bool ExportReport(const std::string& sandbox_id, const std::string& file_path, 
                     const std::string& format = "json") const;
    SandboxStatistics GetStatistics(const std::string& sandbox_id) const;
    SandboxStatistics GetGlobalStatistics() const;

    // Configuration management
    SandboxConfiguration GetConfiguration(const std::string& sandbox_id) const;
    bool SetConfiguration(const std::string& sandbox_id, const SandboxConfiguration& config);
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& sandbox_id, const std::string& config_file) const;

    // Callback registration
    void RegisterProcessEventCallback(ProcessEventCallback callback);
    void RegisterFileSystemEventCallback(FileSystemEventCallback callback);
    void RegisterRegistryEventCallback(RegistryEventCallback callback);
    void RegisterNetworkEventCallback(NetworkEventCallback callback);
    void RegisterAPICallEventCallback(APICallEventCallback callback);
    void RegisterThreatDetectionCallback(ThreatDetectionCallback callback);
    void RegisterSandboxStatusCallback(SandboxStatusCallback callback);

    // Utility functions
    static std::string SandboxTypeToString(SandboxType type);
    static std::string ContainmentLevelToString(ContainmentLevel level);
    static std::string SandboxStatusToString(SandboxStatus status);
    static std::string ThreatLevelToString(ThreatLevel level);
    static std::string ProcessActionToString(ProcessAction action);

private:
    // Internal state
    bool m_initialized;
    bool m_running;
    std::atomic<bool> m_shutdown_requested;
    mutable std::mutex m_mutex;
    mutable std::mutex m_sandbox_mutex;
    mutable std::mutex m_statistics_mutex;

    // Sandbox management
    std::unordered_map<std::string, std::unique_ptr<class SandboxInstance>> m_sandboxes;
    std::unordered_map<std::string, SandboxConfiguration> m_configurations;
    std::unordered_map<std::string, SandboxStatistics> m_statistics;
    uint32_t m_next_sandbox_id;

    // Monitoring threads
    std::vector<std::thread> m_monitoring_threads;
    std::atomic<bool> m_monitoring_active;

    // Global statistics
    SandboxStatistics m_global_statistics;

    // Callbacks
    std::vector<ProcessEventCallback> m_process_callbacks;
    std::vector<FileSystemEventCallback> m_filesystem_callbacks;
    std::vector<RegistryEventCallback> m_registry_callbacks;
    std::vector<NetworkEventCallback> m_network_callbacks;
    std::vector<APICallEventCallback> m_api_callbacks;
    std::vector<ThreatDetectionCallback> m_threat_callbacks;
    std::vector<SandboxStatusCallback> m_status_callbacks;

    // Internal functions
    std::string GenerateSandboxId();
    bool CreateSandboxInstance(const std::string& sandbox_id, const SandboxConfiguration& config);
    bool SetupJobObject(const std::string& sandbox_id, HANDLE& job_object);
    bool SetupAppContainer(const std::string& sandbox_id);
    bool SetupFileSystemRedirection(const std::string& sandbox_id);
    bool SetupRegistryRedirection(const std::string& sandbox_id);
    bool SetupNetworkIsolation(const std::string& sandbox_id);
    bool InstallAPIHooks(const std::string& sandbox_id);
    bool UninstallAPIHooks(const std::string& sandbox_id);

    // Monitoring functions
    void GlobalMonitoringThread();
    void ProcessMonitoringThread(const std::string& sandbox_id);
    void FileSystemMonitoringThread(const std::string& sandbox_id);
    void RegistryMonitoringThread(const std::string& sandbox_id);
    void NetworkMonitoringThread(const std::string& sandbox_id);
    void APIMonitoringThread(const std::string& sandbox_id);
    void ThreatAnalysisThread(const std::string& sandbox_id);

    // Analysis functions
    ThreatLevel AnalyzeProcessBehavior(const ProcessInfo& process_info) const;
    ThreatLevel AnalyzeFileSystemActivity(const std::vector<FileSystemEvent>& events) const;
    ThreatLevel AnalyzeRegistryActivity(const std::vector<RegistryEvent>& events) const;
    ThreatLevel AnalyzeNetworkActivity(const std::vector<NetworkEvent>& events) const;
    ThreatLevel AnalyzeAPICallActivity(const std::vector<APICallEvent>& events) const;
    std::vector<std::string> DetectBehavioralIndicators(const std::string& sandbox_id) const;

    // Utility functions
    bool CreateDirectory(const std::string& path);
    bool DeleteDirectory(const std::string& path);
    std::string GetTempPath();
    std::string GetCurrentTimestamp();
    uint64_t GetCurrentTimestampMs();
    bool IsProcessRunning(DWORD process_id);
    std::string GetProcessName(DWORD process_id);
    std::string GetProcessPath(DWORD process_id);

    // Callback invocation
    void InvokeProcessCallbacks(const ProcessInfo& process_info);
    void InvokeFileSystemCallbacks(const FileSystemEvent& event);
    void InvokeRegistryCallbacks(const RegistryEvent& event);
    void InvokeNetworkCallbacks(const NetworkEvent& event);
    void InvokeAPICallCallbacks(const APICallEvent& event);
    void InvokeThreatCallbacks(const std::string& sandbox_id, ThreatLevel level);
    void InvokeStatusCallbacks(const std::string& sandbox_id, SandboxStatus status);

    // Logging functions
    void LogSandboxEvent(const std::string& sandbox_id, const std::string& message);
    void LogProcessEvent(const std::string& sandbox_id, const ProcessInfo& process_info);
    void LogFileSystemEvent(const std::string& sandbox_id, const FileSystemEvent& event);
    void LogRegistryEvent(const std::string& sandbox_id, const RegistryEvent& event);
    void LogNetworkEvent(const std::string& sandbox_id, const NetworkEvent& event);
    void LogAPICallEvent(const std::string& sandbox_id, const APICallEvent& event);
    void LogThreatDetection(const std::string& sandbox_id, const std::string& threat, ThreatLevel level);
};

// Helper class for individual sandbox instances
class SandboxInstance {
public:
    SandboxInstance(const std::string& id, const SandboxConfiguration& config);
    ~SandboxInstance();

    bool Initialize();
    bool Shutdown();
    bool Start();
    bool Stop();
    bool Suspend();
    bool Resume();

    SandboxStatus GetStatus() const { return m_status; }
    const SandboxConfiguration& GetConfiguration() const { return m_config; }
    const SandboxStatistics& GetStatistics() const { return m_statistics; }

    bool ContainProcess(DWORD process_id);
    bool ContainProcess(const std::string& executable_path, const std::string& command_line);
    bool ReleaseProcess(DWORD process_id);
    bool TerminateProcess(DWORD process_id);

    std::vector<ProcessInfo> GetProcesses() const;
    std::vector<FileSystemEvent> GetFileSystemEvents() const;
    std::vector<RegistryEvent> GetRegistryEvents() const;
    std::vector<NetworkEvent> GetNetworkEvents() const;
    std::vector<APICallEvent> GetAPICallEvents() const;

private:
    std::string m_id;
    SandboxConfiguration m_config;
    SandboxStatus m_status;
    SandboxStatistics m_statistics;
    
    std::vector<ProcessInfo> m_processes;
    std::vector<FileSystemEvent> m_filesystem_events;
    std::vector<RegistryEvent> m_registry_events;
    std::vector<NetworkEvent> m_network_events;
    std::vector<APICallEvent> m_api_events;
    
    HANDLE m_job_object;
    std::string m_sandbox_root;
    std::string m_virtual_registry_root;
    
    mutable std::mutex m_mutex;
    std::atomic<bool> m_shutdown_requested;
    std::vector<std::thread> m_monitoring_threads;
};

} // namespace WindowsControl