#pragma once

#include <string>
#include <vector>
#include <map>
#include <memory>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <functional>
#include <queue>
#include <condition_variable>
#include <windows.h>
#include <pdh.h>
#include <psapi.h>
#include <wbemidl.h>
#include <comdef.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <winternl.h>

namespace WindowsControl {

// Forward declarations
struct SystemMetrics;
struct ProcessInfo;
struct ServiceInfo;
struct NetworkInfo;
struct DiskInfo;
struct MemoryInfo;
struct CPUInfo;
struct GPUInfo;
struct SystemEvent;
struct PerformanceAlert;
struct MonitoringConfiguration;

// Enumerations
enum class MetricType {
    CPU_USAGE,
    MEMORY_USAGE,
    DISK_USAGE,
    NETWORK_USAGE,
    PROCESS_COUNT,
    SERVICE_STATUS,
    SYSTEM_UPTIME,
    TEMPERATURE,
    POWER_STATUS,
    CUSTOM
};

enum class AlertSeverity {
    INFO,
    WARNING,
    CRITICAL,
    EMERGENCY
};

enum class EventType {
    SYSTEM_START,
    SYSTEM_SHUTDOWN,
    PROCESS_START,
    PROCESS_STOP,
    SERVICE_START,
    SERVICE_STOP,
    HIGH_CPU_USAGE,
    HIGH_MEMORY_USAGE,
    LOW_DISK_SPACE,
    NETWORK_ISSUE,
    HARDWARE_FAILURE,
    SECURITY_EVENT,
    CUSTOM_EVENT
};

enum class MonitoringMode {
    REAL_TIME,
    PERIODIC,
    ON_DEMAND,
    EVENT_DRIVEN
};

enum class ProcessPriority {
    IDLE = IDLE_PRIORITY_CLASS,
    BELOW_NORMAL = BELOW_NORMAL_PRIORITY_CLASS,
    NORMAL = NORMAL_PRIORITY_CLASS,
    ABOVE_NORMAL = ABOVE_NORMAL_PRIORITY_CLASS,
    HIGH = HIGH_PRIORITY_CLASS,
    REALTIME = REALTIME_PRIORITY_CLASS
};

enum class ServiceState {
    STOPPED = SERVICE_STOPPED,
    START_PENDING = SERVICE_START_PENDING,
    STOP_PENDING = SERVICE_STOP_PENDING,
    RUNNING = SERVICE_RUNNING,
    CONTINUE_PENDING = SERVICE_CONTINUE_PENDING,
    PAUSE_PENDING = SERVICE_PAUSE_PENDING,
    PAUSED = SERVICE_PAUSED
};

// Data structures
struct CPUInfo {
    std::string name;
    std::string vendor;
    std::string architecture;
    uint32_t cores;
    uint32_t logical_processors;
    uint32_t cache_size_l1;
    uint32_t cache_size_l2;
    uint32_t cache_size_l3;
    double base_frequency;
    double max_frequency;
    double current_frequency;
    double usage_percentage;
    double temperature;
    std::vector<double> core_usage;
    std::vector<double> core_temperatures;
    uint64_t total_time;
    uint64_t idle_time;
    uint64_t kernel_time;
    uint64_t user_time;
};

struct MemoryInfo {
    uint64_t total_physical;
    uint64_t available_physical;
    uint64_t used_physical;
    uint64_t total_virtual;
    uint64_t available_virtual;
    uint64_t used_virtual;
    uint64_t total_page_file;
    uint64_t available_page_file;
    uint64_t used_page_file;
    double usage_percentage;
    uint64_t commit_limit;
    uint64_t commit_total;
    uint64_t kernel_total;
    uint64_t kernel_paged;
    uint64_t kernel_nonpaged;
    uint64_t system_cache;
    uint64_t system_driver;
    std::map<std::string, uint64_t> process_memory;
};

struct DiskInfo {
    std::string drive_letter;
    std::string file_system;
    std::string volume_name;
    uint64_t total_space;
    uint64_t free_space;
    uint64_t used_space;
    double usage_percentage;
    double read_speed;
    double write_speed;
    uint64_t read_bytes;
    uint64_t write_bytes;
    uint32_t read_operations;
    uint32_t write_operations;
    double average_response_time;
    double queue_length;
    bool is_ssd;
    std::string model;
    std::string serial_number;
    double temperature;
    uint32_t health_percentage;
};

struct NetworkInfo {
    std::string adapter_name;
    std::string adapter_description;
    std::string mac_address;
    std::vector<std::string> ip_addresses;
    std::string gateway;
    std::vector<std::string> dns_servers;
    bool is_connected;
    uint64_t bytes_sent;
    uint64_t bytes_received;
    uint64_t packets_sent;
    uint64_t packets_received;
    uint64_t errors_sent;
    uint64_t errors_received;
    double send_speed;
    double receive_speed;
    uint64_t link_speed;
    std::string connection_type;
    double signal_strength;
    uint32_t mtu;
};

struct ProcessInfo {
    uint32_t process_id;
    uint32_t parent_process_id;
    std::string process_name;
    std::string executable_path;
    std::string command_line;
    std::string user_name;
    ProcessPriority priority;
    uint64_t memory_usage;
    double cpu_usage;
    uint32_t thread_count;
    uint32_t handle_count;
    uint64_t creation_time;
    uint64_t kernel_time;
    uint64_t user_time;
    uint64_t io_read_bytes;
    uint64_t io_write_bytes;
    uint32_t io_read_operations;
    uint32_t io_write_operations;
    bool is_64bit;
    std::string version;
    std::string company;
    std::string description;
    std::vector<std::string> loaded_modules;
    std::map<std::string, std::string> environment_variables;
};

struct ServiceInfo {
    std::string service_name;
    std::string display_name;
    std::string description;
    ServiceState state;
    std::string startup_type;
    std::string service_type;
    std::string executable_path;
    std::string user_account;
    uint32_t process_id;
    std::vector<std::string> dependencies;
    std::vector<std::string> dependents;
    bool can_stop;
    bool can_pause;
    bool can_shutdown;
    uint64_t memory_usage;
    double cpu_usage;
};

struct GPUInfo {
    std::string name;
    std::string vendor;
    std::string driver_version;
    uint64_t memory_total;
    uint64_t memory_used;
    uint64_t memory_free;
    double usage_percentage;
    double memory_usage_percentage;
    double temperature;
    double fan_speed;
    double power_usage;
    uint32_t core_clock;
    uint32_t memory_clock;
    std::string architecture;
    bool is_dedicated;
};

struct SystemEvent {
    std::string event_id;
    EventType type;
    AlertSeverity severity;
    uint64_t timestamp;
    std::string source;
    std::string message;
    std::string details;
    std::map<std::string, std::string> properties;
    bool is_acknowledged;
    std::string acknowledged_by;
    uint64_t acknowledged_time;
};

struct PerformanceAlert {
    std::string alert_id;
    MetricType metric_type;
    std::string metric_name;
    double threshold_value;
    double current_value;
    AlertSeverity severity;
    uint64_t triggered_time;
    uint64_t duration;
    std::string description;
    std::string recommended_action;
    bool is_active;
    bool is_acknowledged;
    std::string acknowledged_by;
    uint64_t acknowledged_time;
    uint32_t occurrence_count;
};

struct SystemMetrics {
    uint64_t timestamp;
    CPUInfo cpu;
    MemoryInfo memory;
    std::vector<DiskInfo> disks;
    std::vector<NetworkInfo> network_adapters;
    std::vector<GPUInfo> gpus;
    std::vector<ProcessInfo> processes;
    std::vector<ServiceInfo> services;
    double system_uptime;
    double boot_time;
    std::string os_version;
    std::string computer_name;
    std::string domain_name;
    uint32_t active_sessions;
    double power_status;
    std::map<std::string, double> custom_metrics;
};

struct MonitoringConfiguration {
    std::string config_id;
    MonitoringMode mode;
    std::chrono::milliseconds collection_interval;
    std::chrono::milliseconds alert_check_interval;
    bool enable_real_time_monitoring;
    bool enable_performance_alerts;
    bool enable_event_logging;
    bool enable_historical_data;
    bool enable_predictive_analysis;
    bool enable_auto_remediation;
    uint32_t max_historical_records;
    uint32_t max_event_records;
    std::string data_storage_path;
    std::string log_file_path;
    std::vector<MetricType> monitored_metrics;
    std::map<MetricType, double> alert_thresholds;
    std::map<std::string, std::string> custom_settings;
    std::vector<std::string> excluded_processes;
    std::vector<std::string> monitored_services;
    bool compress_historical_data;
    uint32_t data_retention_days;
};

// Callback types
using MetricsCallback = std::function<void(const SystemMetrics&)>;
using AlertCallback = std::function<void(const PerformanceAlert&)>;
using EventCallback = std::function<void(const SystemEvent&)>;
using ProcessCallback = std::function<void(const ProcessInfo&, bool started)>;
using ServiceCallback = std::function<void(const ServiceInfo&, ServiceState old_state)>;

class SystemMonitoring {
public:
    SystemMonitoring();
    ~SystemMonitoring();

    // Core functionality
    bool Initialize();
    bool Start();
    bool Stop();
    bool IsRunning() const;
    void Shutdown();

    // Metrics collection
    SystemMetrics GetCurrentMetrics();
    CPUInfo GetCPUInfo();
    MemoryInfo GetMemoryInfo();
    std::vector<DiskInfo> GetDiskInfo();
    std::vector<NetworkInfo> GetNetworkInfo();
    std::vector<GPUInfo> GetGPUInfo();
    std::vector<ProcessInfo> GetProcessInfo();
    std::vector<ServiceInfo> GetServiceInfo();

    // Process management
    std::vector<ProcessInfo> GetProcesses();
    ProcessInfo GetProcess(uint32_t process_id);
    ProcessInfo GetProcess(const std::string& process_name);
    bool KillProcess(uint32_t process_id);
    bool KillProcess(const std::string& process_name);
    bool SuspendProcess(uint32_t process_id);
    bool ResumeProcess(uint32_t process_id);
    bool SetProcessPriority(uint32_t process_id, ProcessPriority priority);
    std::vector<ProcessInfo> GetProcessesByUser(const std::string& username);
    std::vector<ProcessInfo> GetProcessesByName(const std::string& process_name);

    // Service management
    std::vector<ServiceInfo> GetServices();
    ServiceInfo GetService(const std::string& service_name);
    bool StartService(const std::string& service_name);
    bool StopService(const std::string& service_name);
    bool RestartService(const std::string& service_name);
    bool PauseService(const std::string& service_name);
    bool ResumeService(const std::string& service_name);
    bool SetServiceStartupType(const std::string& service_name, const std::string& startup_type);
    std::vector<ServiceInfo> GetServicesByState(ServiceState state);

    // Performance monitoring
    double GetCPUUsage();
    double GetMemoryUsage();
    double GetDiskUsage(const std::string& drive = "");
    double GetNetworkUsage();
    std::map<std::string, double> GetCustomMetrics();
    bool AddCustomMetric(const std::string& name, double value);
    bool RemoveCustomMetric(const std::string& name);

    // Alert management
    std::vector<PerformanceAlert> GetActiveAlerts();
    std::vector<PerformanceAlert> GetAlertHistory();
    bool AcknowledgeAlert(const std::string& alert_id, const std::string& user);
    bool CreateCustomAlert(const std::string& metric_name, double threshold, AlertSeverity severity);
    bool RemoveCustomAlert(const std::string& alert_id);
    bool SetAlertThreshold(MetricType metric_type, double threshold);
    double GetAlertThreshold(MetricType metric_type);

    // Event management
    std::vector<SystemEvent> GetEvents(EventType type = EventType::CUSTOM_EVENT);
    std::vector<SystemEvent> GetRecentEvents(uint32_t count = 100);
    bool LogCustomEvent(EventType type, AlertSeverity severity, const std::string& message, const std::string& details = "");
    bool AcknowledgeEvent(const std::string& event_id, const std::string& user);
    void ClearEvents();

    // Historical data
    std::vector<SystemMetrics> GetHistoricalMetrics(uint64_t start_time, uint64_t end_time);
    std::vector<double> GetMetricHistory(MetricType metric_type, uint64_t start_time, uint64_t end_time);
    bool ExportHistoricalData(const std::string& file_path, uint64_t start_time, uint64_t end_time);
    bool ImportHistoricalData(const std::string& file_path);
    void ClearHistoricalData();

    // System control
    bool ShutdownSystem(bool force = false);
    bool RestartSystem(bool force = false);
    bool LogoffUser();
    bool LockWorkstation();
    bool HibernateSystem();
    bool SuspendSystem();
    bool SetSystemTime(const SYSTEMTIME& time);
    std::string GetSystemUptime();

    // Configuration
    bool SetConfiguration(const MonitoringConfiguration& config);
    MonitoringConfiguration GetConfiguration() const;
    bool SaveConfiguration(const std::string& file_path = "");
    bool LoadConfiguration(const std::string& file_path = "");

    // Callbacks
    void SetMetricsCallback(MetricsCallback callback);
    void SetAlertCallback(AlertCallback callback);
    void SetEventCallback(EventCallback callback);
    void SetProcessCallback(ProcessCallback callback);
    void SetServiceCallback(ServiceCallback callback);

    // Utility methods
    std::string GetSystemInfo();
    std::map<std::string, std::string> GetEnvironmentVariables();
    std::vector<std::string> GetInstalledSoftware();
    std::vector<std::string> GetStartupPrograms();
    std::vector<std::string> GetRunningDrivers();
    bool IsProcessRunning(const std::string& process_name);
    bool IsServiceRunning(const std::string& service_name);

private:
    // Internal state
    std::atomic<bool> m_initialized{false};
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_shutdown_requested{false};
    mutable std::mutex m_config_mutex;
    mutable std::mutex m_metrics_mutex;
    mutable std::mutex m_alerts_mutex;
    mutable std::mutex m_events_mutex;
    mutable std::mutex m_historical_mutex;

    // Configuration
    MonitoringConfiguration m_configuration;

    // Data storage
    std::vector<SystemMetrics> m_historical_metrics;
    std::vector<PerformanceAlert> m_active_alerts;
    std::vector<PerformanceAlert> m_alert_history;
    std::vector<SystemEvent> m_events;
    std::map<std::string, double> m_custom_metrics;
    std::map<uint32_t, ProcessInfo> m_process_cache;
    std::map<std::string, ServiceInfo> m_service_cache;

    // Threading
    std::vector<std::thread> m_worker_threads;
    std::thread m_monitoring_thread;
    std::thread m_alert_thread;
    std::thread m_cleanup_thread;
    std::condition_variable m_condition;

    // Callbacks
    MetricsCallback m_metrics_callback;
    AlertCallback m_alert_callback;
    EventCallback m_event_callback;
    ProcessCallback m_process_callback;
    ServiceCallback m_service_callback;

    // Windows handles and objects
    PDH_HQUERY m_pdh_query;
    std::map<std::string, PDH_HCOUNTER> m_pdh_counters;
    IWbemServices* m_wmi_service;
    IWbemLocator* m_wmi_locator;

    // Internal methods
    bool InitializeWMI();
    bool InitializePDH();
    void CleanupWMI();
    void CleanupPDH();
    void CleanupResources();

    // Data collection methods
    CPUInfo CollectCPUInfo();
    MemoryInfo CollectMemoryInfo();
    std::vector<DiskInfo> CollectDiskInfo();
    std::vector<NetworkInfo> CollectNetworkInfo();
    std::vector<GPUInfo> CollectGPUInfo();
    std::vector<ProcessInfo> CollectProcessInfo();
    std::vector<ServiceInfo> CollectServiceInfo();

    // Threading methods
    void MonitoringThread();
    void AlertThread();
    void CleanupThread();
    void WorkerThread();

    // Alert processing
    void CheckAlerts(const SystemMetrics& metrics);
    void ProcessAlert(const PerformanceAlert& alert);
    void TriggerAlert(MetricType metric_type, double current_value, double threshold);

    // Event processing
    void ProcessSystemEvent(EventType type, const std::string& message, const std::string& details = "");
    void LogEvent(const SystemEvent& event);

    // Data management
    void StoreHistoricalData(const SystemMetrics& metrics);
    void CleanupHistoricalData();
    void CompressHistoricalData();

    // Utility methods
    std::string GenerateAlertId();
    std::string GenerateEventId();
    uint64_t GetCurrentTimestampMs();
    std::string FormatTimestamp(uint64_t timestamp);
    std::string MetricTypeToString(MetricType type);
    std::string AlertSeverityToString(AlertSeverity severity);
    std::string EventTypeToString(EventType type);
    std::string ServiceStateToString(ServiceState state);

    // WMI query methods
    bool ExecuteWMIQuery(const std::string& query, std::vector<std::map<std::string, std::string>>& results);
    std::string GetWMIProperty(IWbemClassObject* object, const std::wstring& property);

    // PDH counter methods
    bool AddPDHCounter(const std::string& counter_path, const std::string& counter_name);
    double GetPDHCounterValue(const std::string& counter_name);
    void UpdatePDHCounters();

    // Process utilities
    bool GetProcessInfo(HANDLE process_handle, ProcessInfo& info);
    std::string GetProcessUserName(HANDLE process_handle);
    std::string GetProcessCommandLine(uint32_t process_id);
    std::vector<std::string> GetProcessModules(uint32_t process_id);

    // Service utilities
    bool GetServiceInfo(SC_HANDLE service_handle, ServiceInfo& info);
    ServiceState GetServiceState(SC_HANDLE service_handle);
    std::string GetServiceStartupType(SC_HANDLE service_handle);

    // System utilities
    std::string GetSystemVersion();
    std::string GetComputerName();
    std::string GetDomainName();
    double GetSystemUptime();
    double GetBootTime();
};

} // namespace WindowsControl