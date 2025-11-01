#include "SystemMonitoring.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <random>
#include <iomanip>
#include <filesystem>
#include <regex>
#include <winsvc.h>
#include <winperf.h>
#include <setupapi.h>
#include <devguid.h>
#include <cfgmgr32.h>
#include <powrprof.h>
#include <winuser.h>
#include <lm.h>

#pragma comment(lib, "pdh.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "setupapi.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "powrprof.lib")
#pragma comment(lib, "netapi32.lib")

namespace WindowsControl {

SystemMonitoring::SystemMonitoring() 
    : m_pdh_query(nullptr)
    , m_wmi_service(nullptr)
    , m_wmi_locator(nullptr) {
    
    // Initialize default configuration
    m_configuration.config_id = "default";
    m_configuration.mode = MonitoringMode::REAL_TIME;
    m_configuration.collection_interval = std::chrono::milliseconds(1000);
    m_configuration.alert_check_interval = std::chrono::milliseconds(5000);
    m_configuration.enable_real_time_monitoring = true;
    m_configuration.enable_performance_alerts = true;
    m_configuration.enable_event_logging = true;
    m_configuration.enable_historical_data = true;
    m_configuration.enable_predictive_analysis = false;
    m_configuration.enable_auto_remediation = false;
    m_configuration.max_historical_records = 10000;
    m_configuration.max_event_records = 5000;
    m_configuration.data_storage_path = "monitoring_data";
    m_configuration.log_file_path = "system_monitoring.log";
    m_configuration.compress_historical_data = true;
    m_configuration.data_retention_days = 30;
    
    // Set default alert thresholds
    m_configuration.alert_thresholds[MetricType::CPU_USAGE] = 80.0;
    m_configuration.alert_thresholds[MetricType::MEMORY_USAGE] = 85.0;
    m_configuration.alert_thresholds[MetricType::DISK_USAGE] = 90.0;
    m_configuration.alert_thresholds[MetricType::NETWORK_USAGE] = 95.0;
    
    // Set monitored metrics
    m_configuration.monitored_metrics = {
        MetricType::CPU_USAGE,
        MetricType::MEMORY_USAGE,
        MetricType::DISK_USAGE,
        MetricType::NETWORK_USAGE,
        MetricType::PROCESS_COUNT,
        MetricType::SERVICE_STATUS
    };
}

SystemMonitoring::~SystemMonitoring() {
    Shutdown();
}

bool SystemMonitoring::Initialize() {
    std::lock_guard<std::mutex> lock(m_config_mutex);
    
    if (m_initialized) {
        return true;
    }
    
    try {
        // Initialize COM
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
            std::cerr << "Failed to initialize COM: " << std::hex << hr << std::endl;
            return false;
        }
        
        // Initialize WMI
        if (!InitializeWMI()) {
            std::cerr << "Failed to initialize WMI" << std::endl;
            return false;
        }
        
        // Initialize PDH
        if (!InitializePDH()) {
            std::cerr << "Failed to initialize PDH" << std::endl;
            CleanupWMI();
            return false;
        }
        
        // Create data storage directory
        if (!m_configuration.data_storage_path.empty()) {
            std::filesystem::create_directories(m_configuration.data_storage_path);
        }
        
        m_initialized = true;
        
        // Log initialization event
        ProcessSystemEvent(EventType::SYSTEM_START, "System monitoring initialized", "Monitoring system started successfully");
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception during initialization: " << e.what() << std::endl;
        return false;
    }
}

bool SystemMonitoring::Start() {
    if (!m_initialized) {
        if (!Initialize()) {
            return false;
        }
    }
    
    if (m_running) {
        return true;
    }
    
    try {
        m_shutdown_requested = false;
        m_running = true;
        
        // Start monitoring thread
        if (m_configuration.enable_real_time_monitoring) {
            m_monitoring_thread = std::thread(&SystemMonitoring::MonitoringThread, this);
        }
        
        // Start alert thread
        if (m_configuration.enable_performance_alerts) {
            m_alert_thread = std::thread(&SystemMonitoring::AlertThread, this);
        }
        
        // Start cleanup thread
        m_cleanup_thread = std::thread(&SystemMonitoring::CleanupThread, this);
        
        // Start worker threads
        uint32_t worker_count = std::thread::hardware_concurrency();
        if (worker_count == 0) worker_count = 4;
        
        for (uint32_t i = 0; i < worker_count; ++i) {
            m_worker_threads.emplace_back(&SystemMonitoring::WorkerThread, this);
        }
        
        ProcessSystemEvent(EventType::SYSTEM_START, "System monitoring started", "Real-time monitoring activated");
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception during start: " << e.what() << std::endl;
        m_running = false;
        return false;
    }
}

bool SystemMonitoring::Stop() {
    if (!m_running) {
        return true;
    }
    
    try {
        m_shutdown_requested = true;
        m_running = false;
        
        // Notify all threads
        m_condition.notify_all();
        
        // Join monitoring thread
        if (m_monitoring_thread.joinable()) {
            m_monitoring_thread.join();
        }
        
        // Join alert thread
        if (m_alert_thread.joinable()) {
            m_alert_thread.join();
        }
        
        // Join cleanup thread
        if (m_cleanup_thread.joinable()) {
            m_cleanup_thread.join();
        }
        
        // Join worker threads
        for (auto& thread : m_worker_threads) {
            if (thread.joinable()) {
                thread.join();
            }
        }
        m_worker_threads.clear();
        
        ProcessSystemEvent(EventType::SYSTEM_SHUTDOWN, "System monitoring stopped", "Monitoring system deactivated");
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception during stop: " << e.what() << std::endl;
        return false;
    }
}

bool SystemMonitoring::IsRunning() const {
    return m_running;
}

void SystemMonitoring::Shutdown() {
    Stop();
    CleanupResources();
    m_initialized = false;
}

SystemMetrics SystemMonitoring::GetCurrentMetrics() {
    std::lock_guard<std::mutex> lock(m_metrics_mutex);
    
    SystemMetrics metrics;
    metrics.timestamp = GetCurrentTimestampMs();
    
    try {
        metrics.cpu = CollectCPUInfo();
        metrics.memory = CollectMemoryInfo();
        metrics.disks = CollectDiskInfo();
        metrics.network_adapters = CollectNetworkInfo();
        metrics.gpus = CollectGPUInfo();
        metrics.processes = CollectProcessInfo();
        metrics.services = CollectServiceInfo();
        
        metrics.system_uptime = GetSystemUptime();
        metrics.boot_time = GetBootTime();
        metrics.os_version = GetSystemVersion();
        metrics.computer_name = GetComputerName();
        metrics.domain_name = GetDomainName();
        
        // Get active sessions
        DWORD session_count = 0;
        WTS_SESSION_INFO* session_info = nullptr;
        if (WTSEnumerateSessions(WTS_CURRENT_SERVER_HANDLE, 0, 1, &session_info, &session_count)) {
            uint32_t active_count = 0;
            for (DWORD i = 0; i < session_count; ++i) {
                if (session_info[i].State == WTSActive) {
                    active_count++;
                }
            }
            metrics.active_sessions = active_count;
            WTSFreeMemory(session_info);
        }
        
        // Get power status
        SYSTEM_POWER_STATUS power_status;
        if (GetSystemPowerStatus(&power_status)) {
            metrics.power_status = power_status.BatteryLifePercent;
        }
        
        metrics.custom_metrics = m_custom_metrics;
        
        // Store historical data if enabled
        if (m_configuration.enable_historical_data) {
            StoreHistoricalData(metrics);
        }
        
        return metrics;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception collecting metrics: " << e.what() << std::endl;
        return metrics;
    }
}

CPUInfo SystemMonitoring::GetCPUInfo() {
    return CollectCPUInfo();
}

MemoryInfo SystemMonitoring::GetMemoryInfo() {
    return CollectMemoryInfo();
}

std::vector<DiskInfo> SystemMonitoring::GetDiskInfo() {
    return CollectDiskInfo();
}

std::vector<NetworkInfo> SystemMonitoring::GetNetworkInfo() {
    return CollectNetworkInfo();
}

std::vector<GPUInfo> SystemMonitoring::GetGPUInfo() {
    return CollectGPUInfo();
}

std::vector<ProcessInfo> SystemMonitoring::GetProcessInfo() {
    return CollectProcessInfo();
}

std::vector<ServiceInfo> SystemMonitoring::GetServiceInfo() {
    return CollectServiceInfo();
}

std::vector<ProcessInfo> SystemMonitoring::GetProcesses() {
    return CollectProcessInfo();
}

ProcessInfo SystemMonitoring::GetProcess(uint32_t process_id) {
    auto processes = CollectProcessInfo();
    auto it = std::find_if(processes.begin(), processes.end(),
        [process_id](const ProcessInfo& info) {
            return info.process_id == process_id;
        });
    
    if (it != processes.end()) {
        return *it;
    }
    
    return ProcessInfo{};
}

ProcessInfo SystemMonitoring::GetProcess(const std::string& process_name) {
    auto processes = CollectProcessInfo();
    auto it = std::find_if(processes.begin(), processes.end(),
        [&process_name](const ProcessInfo& info) {
            return info.process_name == process_name;
        });
    
    if (it != processes.end()) {
        return *it;
    }
    
    return ProcessInfo{};
}

bool SystemMonitoring::KillProcess(uint32_t process_id) {
    HANDLE process_handle = OpenProcess(PROCESS_TERMINATE, FALSE, process_id);
    if (process_handle == nullptr) {
        return false;
    }
    
    bool result = TerminateProcess(process_handle, 0) != FALSE;
    CloseHandle(process_handle);
    
    if (result) {
        ProcessSystemEvent(EventType::PROCESS_STOP, 
            "Process terminated", 
            "Process ID: " + std::to_string(process_id));
    }
    
    return result;
}

bool SystemMonitoring::KillProcess(const std::string& process_name) {
    auto processes = GetProcessesByName(process_name);
    bool all_killed = true;
    
    for (const auto& process : processes) {
        if (!KillProcess(process.process_id)) {
            all_killed = false;
        }
    }
    
    return all_killed;
}

bool SystemMonitoring::SuspendProcess(uint32_t process_id) {
    HANDLE process_handle = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, process_id);
    if (process_handle == nullptr) {
        return false;
    }
    
    // Use NtSuspendProcess if available
    typedef NTSTATUS(WINAPI* NtSuspendProcess)(HANDLE ProcessHandle);
    HMODULE ntdll = GetModuleHandle(L"ntdll.dll");
    if (ntdll) {
        NtSuspendProcess suspend_func = (NtSuspendProcess)GetProcAddress(ntdll, "NtSuspendProcess");
        if (suspend_func) {
            NTSTATUS status = suspend_func(process_handle);
            CloseHandle(process_handle);
            return NT_SUCCESS(status);
        }
    }
    
    CloseHandle(process_handle);
    return false;
}

bool SystemMonitoring::ResumeProcess(uint32_t process_id) {
    HANDLE process_handle = OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, process_id);
    if (process_handle == nullptr) {
        return false;
    }
    
    // Use NtResumeProcess if available
    typedef NTSTATUS(WINAPI* NtResumeProcess)(HANDLE ProcessHandle);
    HMODULE ntdll = GetModuleHandle(L"ntdll.dll");
    if (ntdll) {
        NtResumeProcess resume_func = (NtResumeProcess)GetProcAddress(ntdll, "NtResumeProcess");
        if (resume_func) {
            NTSTATUS status = resume_func(process_handle);
            CloseHandle(process_handle);
            return NT_SUCCESS(status);
        }
    }
    
    CloseHandle(process_handle);
    return false;
}

bool SystemMonitoring::SetProcessPriority(uint32_t process_id, ProcessPriority priority) {
    HANDLE process_handle = OpenProcess(PROCESS_SET_INFORMATION, FALSE, process_id);
    if (process_handle == nullptr) {
        return false;
    }
    
    bool result = SetPriorityClass(process_handle, static_cast<DWORD>(priority)) != FALSE;
    CloseHandle(process_handle);
    
    return result;
}

std::vector<ProcessInfo> SystemMonitoring::GetProcessesByUser(const std::string& username) {
    auto processes = CollectProcessInfo();
    std::vector<ProcessInfo> result;
    
    std::copy_if(processes.begin(), processes.end(), std::back_inserter(result),
        [&username](const ProcessInfo& info) {
            return info.user_name == username;
        });
    
    return result;
}

std::vector<ProcessInfo> SystemMonitoring::GetProcessesByName(const std::string& process_name) {
    auto processes = CollectProcessInfo();
    std::vector<ProcessInfo> result;
    
    std::copy_if(processes.begin(), processes.end(), std::back_inserter(result),
        [&process_name](const ProcessInfo& info) {
            return info.process_name == process_name;
        });
    
    return result;
}

std::vector<ServiceInfo> SystemMonitoring::GetServices() {
    return CollectServiceInfo();
}

ServiceInfo SystemMonitoring::GetService(const std::string& service_name) {
    auto services = CollectServiceInfo();
    auto it = std::find_if(services.begin(), services.end(),
        [&service_name](const ServiceInfo& info) {
            return info.service_name == service_name;
        });
    
    if (it != services.end()) {
        return *it;
    }
    
    return ServiceInfo{};
}

bool SystemMonitoring::StartService(const std::string& service_name) {
    SC_HANDLE scm_handle = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm_handle == nullptr) {
        return false;
    }
    
    SC_HANDLE service_handle = OpenServiceA(scm_handle, service_name.c_str(), SERVICE_START);
    if (service_handle == nullptr) {
        CloseServiceHandle(scm_handle);
        return false;
    }
    
    bool result = ::StartService(service_handle, 0, nullptr) != FALSE;
    
    CloseServiceHandle(service_handle);
    CloseServiceHandle(scm_handle);
    
    if (result) {
        ProcessSystemEvent(EventType::SERVICE_START, 
            "Service started", 
            "Service: " + service_name);
    }
    
    return result;
}

bool SystemMonitoring::StopService(const std::string& service_name) {
    SC_HANDLE scm_handle = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm_handle == nullptr) {
        return false;
    }
    
    SC_HANDLE service_handle = OpenServiceA(scm_handle, service_name.c_str(), SERVICE_STOP);
    if (service_handle == nullptr) {
        CloseServiceHandle(scm_handle);
        return false;
    }
    
    SERVICE_STATUS status;
    bool result = ControlService(service_handle, SERVICE_CONTROL_STOP, &status) != FALSE;
    
    CloseServiceHandle(service_handle);
    CloseServiceHandle(scm_handle);
    
    if (result) {
        ProcessSystemEvent(EventType::SERVICE_STOP, 
            "Service stopped", 
            "Service: " + service_name);
    }
    
    return result;
}

bool SystemMonitoring::RestartService(const std::string& service_name) {
    return StopService(service_name) && StartService(service_name);
}

bool SystemMonitoring::PauseService(const std::string& service_name) {
    SC_HANDLE scm_handle = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm_handle == nullptr) {
        return false;
    }
    
    SC_HANDLE service_handle = OpenServiceA(scm_handle, service_name.c_str(), SERVICE_PAUSE_CONTINUE);
    if (service_handle == nullptr) {
        CloseServiceHandle(scm_handle);
        return false;
    }
    
    SERVICE_STATUS status;
    bool result = ControlService(service_handle, SERVICE_CONTROL_PAUSE, &status) != FALSE;
    
    CloseServiceHandle(service_handle);
    CloseServiceHandle(scm_handle);
    
    return result;
}

bool SystemMonitoring::ResumeService(const std::string& service_name) {
    SC_HANDLE scm_handle = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm_handle == nullptr) {
        return false;
    }
    
    SC_HANDLE service_handle = OpenServiceA(scm_handle, service_name.c_str(), SERVICE_PAUSE_CONTINUE);
    if (service_handle == nullptr) {
        CloseServiceHandle(scm_handle);
        return false;
    }
    
    SERVICE_STATUS status;
    bool result = ControlService(service_handle, SERVICE_CONTROL_CONTINUE, &status) != FALSE;
    
    CloseServiceHandle(service_handle);
    CloseServiceHandle(scm_handle);
    
    return result;
}

bool SystemMonitoring::SetServiceStartupType(const std::string& service_name, const std::string& startup_type) {
    SC_HANDLE scm_handle = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm_handle == nullptr) {
        return false;
    }
    
    SC_HANDLE service_handle = OpenServiceA(scm_handle, service_name.c_str(), SERVICE_CHANGE_CONFIG);
    if (service_handle == nullptr) {
        CloseServiceHandle(scm_handle);
        return false;
    }
    
    DWORD start_type = SERVICE_NO_CHANGE;
    if (startup_type == "automatic") {
        start_type = SERVICE_AUTO_START;
    } else if (startup_type == "manual") {
        start_type = SERVICE_DEMAND_START;
    } else if (startup_type == "disabled") {
        start_type = SERVICE_DISABLED;
    }
    
    bool result = ChangeServiceConfig(service_handle, SERVICE_NO_CHANGE, start_type,
        SERVICE_NO_CHANGE, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != FALSE;
    
    CloseServiceHandle(service_handle);
    CloseServiceHandle(scm_handle);
    
    return result;
}

std::vector<ServiceInfo> SystemMonitoring::GetServicesByState(ServiceState state) {
    auto services = CollectServiceInfo();
    std::vector<ServiceInfo> result;
    
    std::copy_if(services.begin(), services.end(), std::back_inserter(result),
        [state](const ServiceInfo& info) {
            return info.state == state;
        });
    
    return result;
}

double SystemMonitoring::GetCPUUsage() {
    auto cpu_info = CollectCPUInfo();
    return cpu_info.usage_percentage;
}

double SystemMonitoring::GetMemoryUsage() {
    auto memory_info = CollectMemoryInfo();
    return memory_info.usage_percentage;
}

double SystemMonitoring::GetDiskUsage(const std::string& drive) {
    auto disks = CollectDiskInfo();
    
    if (drive.empty() && !disks.empty()) {
        return disks[0].usage_percentage;
    }
    
    auto it = std::find_if(disks.begin(), disks.end(),
        [&drive](const DiskInfo& info) {
            return info.drive_letter == drive;
        });
    
    if (it != disks.end()) {
        return it->usage_percentage;
    }
    
    return 0.0;
}

double SystemMonitoring::GetNetworkUsage() {
    auto network_adapters = CollectNetworkInfo();
    double total_usage = 0.0;
    
    for (const auto& adapter : network_adapters) {
        if (adapter.is_connected) {
            total_usage += (adapter.send_speed + adapter.receive_speed) / adapter.link_speed * 100.0;
        }
    }
    
    return total_usage;
}

std::map<std::string, double> SystemMonitoring::GetCustomMetrics() {
    std::lock_guard<std::mutex> lock(m_metrics_mutex);
    return m_custom_metrics;
}

bool SystemMonitoring::AddCustomMetric(const std::string& name, double value) {
    std::lock_guard<std::mutex> lock(m_metrics_mutex);
    m_custom_metrics[name] = value;
    return true;
}

bool SystemMonitoring::RemoveCustomMetric(const std::string& name) {
    std::lock_guard<std::mutex> lock(m_metrics_mutex);
    return m_custom_metrics.erase(name) > 0;
}

std::vector<PerformanceAlert> SystemMonitoring::GetActiveAlerts() {
    std::lock_guard<std::mutex> lock(m_alerts_mutex);
    
    std::vector<PerformanceAlert> active_alerts;
    std::copy_if(m_active_alerts.begin(), m_active_alerts.end(), std::back_inserter(active_alerts),
        [](const PerformanceAlert& alert) {
            return alert.is_active;
        });
    
    return active_alerts;
}

std::vector<PerformanceAlert> SystemMonitoring::GetAlertHistory() {
    std::lock_guard<std::mutex> lock(m_alerts_mutex);
    return m_alert_history;
}

bool SystemMonitoring::AcknowledgeAlert(const std::string& alert_id, const std::string& user) {
    std::lock_guard<std::mutex> lock(m_alerts_mutex);
    
    auto it = std::find_if(m_active_alerts.begin(), m_active_alerts.end(),
        [&alert_id](PerformanceAlert& alert) {
            return alert.alert_id == alert_id;
        });
    
    if (it != m_active_alerts.end()) {
        it->is_acknowledged = true;
        it->acknowledged_by = user;
        it->acknowledged_time = GetCurrentTimestampMs();
        return true;
    }
    
    return false;
}

bool SystemMonitoring::CreateCustomAlert(const std::string& metric_name, double threshold, AlertSeverity severity) {
    std::lock_guard<std::mutex> lock(m_alerts_mutex);
    
    PerformanceAlert alert;
    alert.alert_id = GenerateAlertId();
    alert.metric_type = MetricType::CUSTOM;
    alert.metric_name = metric_name;
    alert.threshold_value = threshold;
    alert.severity = severity;
    alert.triggered_time = GetCurrentTimestampMs();
    alert.is_active = false;
    alert.is_acknowledged = false;
    alert.occurrence_count = 0;
    alert.description = "Custom alert for metric: " + metric_name;
    alert.recommended_action = "Check system performance and take appropriate action";
    
    m_active_alerts.push_back(alert);
    return true;
}

bool SystemMonitoring::RemoveCustomAlert(const std::string& alert_id) {
    std::lock_guard<std::mutex> lock(m_alerts_mutex);
    
    auto it = std::remove_if(m_active_alerts.begin(), m_active_alerts.end(),
        [&alert_id](const PerformanceAlert& alert) {
            return alert.alert_id == alert_id;
        });
    
    if (it != m_active_alerts.end()) {
        m_active_alerts.erase(it, m_active_alerts.end());
        return true;
    }
    
    return false;
}

bool SystemMonitoring::SetAlertThreshold(MetricType metric_type, double threshold) {
    std::lock_guard<std::mutex> lock(m_config_mutex);
    m_configuration.alert_thresholds[metric_type] = threshold;
    return true;
}

double SystemMonitoring::GetAlertThreshold(MetricType metric_type) {
    std::lock_guard<std::mutex> lock(m_config_mutex);
    auto it = m_configuration.alert_thresholds.find(metric_type);
    if (it != m_configuration.alert_thresholds.end()) {
        return it->second;
    }
    return 0.0;
}

std::vector<SystemEvent> SystemMonitoring::GetEvents(EventType type) {
    std::lock_guard<std::mutex> lock(m_events_mutex);
    
    if (type == EventType::CUSTOM_EVENT) {
        return m_events;
    }
    
    std::vector<SystemEvent> filtered_events;
    std::copy_if(m_events.begin(), m_events.end(), std::back_inserter(filtered_events),
        [type](const SystemEvent& event) {
            return event.type == type;
        });
    
    return filtered_events;
}

std::vector<SystemEvent> SystemMonitoring::GetRecentEvents(uint32_t count) {
    std::lock_guard<std::mutex> lock(m_events_mutex);
    
    std::vector<SystemEvent> recent_events;
    size_t start_index = m_events.size() > count ? m_events.size() - count : 0;
    
    for (size_t i = start_index; i < m_events.size(); ++i) {
        recent_events.push_back(m_events[i]);
    }
    
    return recent_events;
}

bool SystemMonitoring::LogCustomEvent(EventType type, AlertSeverity severity, const std::string& message, const std::string& details) {
    SystemEvent event;
    event.event_id = GenerateEventId();
    event.type = type;
    event.severity = severity;
    event.timestamp = GetCurrentTimestampMs();
    event.source = "SystemMonitoring";
    event.message = message;
    event.details = details;
    event.is_acknowledged = false;
    
    LogEvent(event);
    return true;
}

bool SystemMonitoring::AcknowledgeEvent(const std::string& event_id, const std::string& user) {
    std::lock_guard<std::mutex> lock(m_events_mutex);
    
    auto it = std::find_if(m_events.begin(), m_events.end(),
        [&event_id](SystemEvent& event) {
            return event.event_id == event_id;
        });
    
    if (it != m_events.end()) {
        it->is_acknowledged = true;
        it->acknowledged_by = user;
        it->acknowledged_time = GetCurrentTimestampMs();
        return true;
    }
    
    return false;
}

void SystemMonitoring::ClearEvents() {
    std::lock_guard<std::mutex> lock(m_events_mutex);
    m_events.clear();
}

std::vector<SystemMetrics> SystemMonitoring::GetHistoricalMetrics(uint64_t start_time, uint64_t end_time) {
    std::lock_guard<std::mutex> lock(m_historical_mutex);
    
    std::vector<SystemMetrics> filtered_metrics;
    std::copy_if(m_historical_metrics.begin(), m_historical_metrics.end(), std::back_inserter(filtered_metrics),
        [start_time, end_time](const SystemMetrics& metrics) {
            return metrics.timestamp >= start_time && metrics.timestamp <= end_time;
        });
    
    return filtered_metrics;
}

std::vector<double> SystemMonitoring::GetMetricHistory(MetricType metric_type, uint64_t start_time, uint64_t end_time) {
    auto historical_metrics = GetHistoricalMetrics(start_time, end_time);
    std::vector<double> values;
    
    for (const auto& metrics : historical_metrics) {
        switch (metric_type) {
            case MetricType::CPU_USAGE:
                values.push_back(metrics.cpu.usage_percentage);
                break;
            case MetricType::MEMORY_USAGE:
                values.push_back(metrics.memory.usage_percentage);
                break;
            case MetricType::DISK_USAGE:
                if (!metrics.disks.empty()) {
                    values.push_back(metrics.disks[0].usage_percentage);
                }
                break;
            case MetricType::NETWORK_USAGE:
                if (!metrics.network_adapters.empty()) {
                    double total_usage = 0.0;
                    for (const auto& adapter : metrics.network_adapters) {
                        if (adapter.is_connected) {
                            total_usage += (adapter.send_speed + adapter.receive_speed) / adapter.link_speed * 100.0;
                        }
                    }
                    values.push_back(total_usage);
                }
                break;
            case MetricType::PROCESS_COUNT:
                values.push_back(static_cast<double>(metrics.processes.size()));
                break;
            default:
                break;
        }
    }
    
    return values;
}

bool SystemMonitoring::ExportHistoricalData(const std::string& file_path, uint64_t start_time, uint64_t end_time) {
    auto historical_metrics = GetHistoricalMetrics(start_time, end_time);
    
    try {
        std::ofstream file(file_path);
        if (!file.is_open()) {
            return false;
        }
        
        // Write CSV header
        file << "Timestamp,CPU_Usage,Memory_Usage,Disk_Usage,Network_Usage,Process_Count\n";
        
        for (const auto& metrics : historical_metrics) {
            file << metrics.timestamp << ","
                 << metrics.cpu.usage_percentage << ","
                 << metrics.memory.usage_percentage << ",";
            
            if (!metrics.disks.empty()) {
                file << metrics.disks[0].usage_percentage;
            } else {
                file << "0";
            }
            file << ",";
            
            if (!metrics.network_adapters.empty()) {
                double total_usage = 0.0;
                for (const auto& adapter : metrics.network_adapters) {
                    if (adapter.is_connected) {
                        total_usage += (adapter.send_speed + adapter.receive_speed) / adapter.link_speed * 100.0;
                    }
                }
                file << total_usage;
            } else {
                file << "0";
            }
            file << "," << metrics.processes.size() << "\n";
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception exporting historical data: " << e.what() << std::endl;
        return false;
    }
}

bool SystemMonitoring::ImportHistoricalData(const std::string& file_path) {
    try {
        std::ifstream file(file_path);
        if (!file.is_open()) {
            return false;
        }
        
        std::string line;
        std::getline(file, line); // Skip header
        
        std::lock_guard<std::mutex> lock(m_historical_mutex);
        
        while (std::getline(file, line)) {
            std::istringstream iss(line);
            std::string token;
            std::vector<std::string> tokens;
            
            while (std::getline(iss, token, ',')) {
                tokens.push_back(token);
            }
            
            if (tokens.size() >= 6) {
                SystemMetrics metrics;
                metrics.timestamp = std::stoull(tokens[0]);
                metrics.cpu.usage_percentage = std::stod(tokens[1]);
                metrics.memory.usage_percentage = std::stod(tokens[2]);
                
                if (!tokens[3].empty() && tokens[3] != "0") {
                    DiskInfo disk;
                    disk.usage_percentage = std::stod(tokens[3]);
                    metrics.disks.push_back(disk);
                }
                
                if (!tokens[4].empty() && tokens[4] != "0") {
                    NetworkInfo network;
                    network.is_connected = true;
                    metrics.network_adapters.push_back(network);
                }
                
                // Process count is stored in tokens[5] but we don't recreate the full process list
                
                m_historical_metrics.push_back(metrics);
            }
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception importing historical data: " << e.what() << std::endl;
        return false;
    }
}

void SystemMonitoring::ClearHistoricalData() {
    std::lock_guard<std::mutex> lock(m_historical_mutex);
    m_historical_metrics.clear();
}

bool SystemMonitoring::ShutdownSystem(bool force) {
    HANDLE token;
    TOKEN_PRIVILEGES privileges;
    
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    
    LookupPrivilegeValue(nullptr, SE_SHUTDOWN_NAME, &privileges.Privileges[0].Luid);
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    
    AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr);
    
    UINT flags = EWX_SHUTDOWN;
    if (force) {
        flags |= EWX_FORCE;
    }
    
    bool result = ExitWindowsEx(flags, SHTDN_REASON_MAJOR_APPLICATION) != FALSE;
    CloseHandle(token);
    
    return result;
}

bool SystemMonitoring::RestartSystem(bool force) {
    HANDLE token;
    TOKEN_PRIVILEGES privileges;
    
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    
    LookupPrivilegeValue(nullptr, SE_SHUTDOWN_NAME, &privileges.Privileges[0].Luid);
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    
    AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr);
    
    UINT flags = EWX_REBOOT;
    if (force) {
        flags |= EWX_FORCE;
    }
    
    bool result = ExitWindowsEx(flags, SHTDN_REASON_MAJOR_APPLICATION) != FALSE;
    CloseHandle(token);
    
    return result;
}

bool SystemMonitoring::LogoffUser() {
    return ExitWindowsEx(EWX_LOGOFF, SHTDN_REASON_MAJOR_APPLICATION) != FALSE;
}

bool SystemMonitoring::LockWorkstation() {
    return ::LockWorkStation() != FALSE;
}

bool SystemMonitoring::HibernateSystem() {
    return SetSuspendState(TRUE, FALSE, FALSE) != FALSE;
}

bool SystemMonitoring::SuspendSystem() {
    return SetSuspendState(FALSE, FALSE, FALSE) != FALSE;
}

bool SystemMonitoring::SetSystemTime(const SYSTEMTIME& time) {
    HANDLE token;
    TOKEN_PRIVILEGES privileges;
    
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    
    LookupPrivilegeValue(nullptr, SE_SYSTEMTIME_NAME, &privileges.Privileges[0].Luid);
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    
    AdjustTokenPrivileges(token, FALSE, &privileges, 0, nullptr, nullptr);
    
    bool result = ::SetSystemTime(&time) != FALSE;
    CloseHandle(token);
    
    return result;
}

std::string SystemMonitoring::GetSystemUptime() {
    ULONGLONG uptime_ms = GetTickCount64();
    ULONGLONG uptime_seconds = uptime_ms / 1000;
    
    ULONGLONG days = uptime_seconds / (24 * 3600);
    uptime_seconds %= (24 * 3600);
    ULONGLONG hours = uptime_seconds / 3600;
    uptime_seconds %= 3600;
    ULONGLONG minutes = uptime_seconds / 60;
    uptime_seconds %= 60;
    
    std::ostringstream oss;
    oss << days << " days, " << hours << " hours, " << minutes << " minutes, " << uptime_seconds << " seconds";
    return oss.str();
}

bool SystemMonitoring::SetConfiguration(const MonitoringConfiguration& config) {
    std::lock_guard<std::mutex> lock(m_config_mutex);
    m_configuration = config;
    return true;
}

MonitoringConfiguration SystemMonitoring::GetConfiguration() const {
    std::lock_guard<std::mutex> lock(m_config_mutex);
    return m_configuration;
}

bool SystemMonitoring::SaveConfiguration(const std::string& file_path) {
    std::string path = file_path.empty() ? "monitoring_config.json" : file_path;
    
    try {
        std::ofstream file(path);
        if (!file.is_open()) {
            return false;
        }
        
        std::lock_guard<std::mutex> lock(m_config_mutex);
        
        // Simple JSON-like format for configuration
        file << "{\n";
        file << "  \"config_id\": \"" << m_configuration.config_id << "\",\n";
        file << "  \"mode\": " << static_cast<int>(m_configuration.mode) << ",\n";
        file << "  \"collection_interval\": " << m_configuration.collection_interval.count() << ",\n";
        file << "  \"alert_check_interval\": " << m_configuration.alert_check_interval.count() << ",\n";
        file << "  \"enable_real_time_monitoring\": " << (m_configuration.enable_real_time_monitoring ? "true" : "false") << ",\n";
        file << "  \"enable_performance_alerts\": " << (m_configuration.enable_performance_alerts ? "true" : "false") << ",\n";
        file << "  \"enable_event_logging\": " << (m_configuration.enable_event_logging ? "true" : "false") << ",\n";
        file << "  \"enable_historical_data\": " << (m_configuration.enable_historical_data ? "true" : "false") << ",\n";
        file << "  \"max_historical_records\": " << m_configuration.max_historical_records << ",\n";
        file << "  \"max_event_records\": " << m_configuration.max_event_records << ",\n";
        file << "  \"data_storage_path\": \"" << m_configuration.data_storage_path << "\",\n";
        file << "  \"log_file_path\": \"" << m_configuration.log_file_path << "\",\n";
        file << "  \"data_retention_days\": " << m_configuration.data_retention_days << "\n";
        file << "}\n";
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception saving configuration: " << e.what() << std::endl;
        return false;
    }
}

bool SystemMonitoring::LoadConfiguration(const std::string& file_path) {
    std::string path = file_path.empty() ? "monitoring_config.json" : file_path;
    
    try {
        std::ifstream file(path);
        if (!file.is_open()) {
            return false;
        }
        
        // Simple configuration loading (in a real implementation, use a JSON library)
        std::string line;
        std::lock_guard<std::mutex> lock(m_config_mutex);
        
        while (std::getline(file, line)) {
            if (line.find("config_id") != std::string::npos) {
                size_t start = line.find("\"", line.find(":")) + 1;
                size_t end = line.find("\"", start);
                if (start != std::string::npos && end != std::string::npos) {
                    m_configuration.config_id = line.substr(start, end - start);
                }
            }
            // Add more configuration parsing as needed
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception loading configuration: " << e.what() << std::endl;
        return false;
    }
}

void SystemMonitoring::SetMetricsCallback(MetricsCallback callback) {
    m_metrics_callback = callback;
}

void SystemMonitoring::SetAlertCallback(AlertCallback callback) {
    m_alert_callback = callback;
}

void SystemMonitoring::SetEventCallback(EventCallback callback) {
    m_event_callback = callback;
}

void SystemMonitoring::SetProcessCallback(ProcessCallback callback) {
    m_process_callback = callback;
}

void SystemMonitoring::SetServiceCallback(ServiceCallback callback) {
    m_service_callback = callback;
}

std::string SystemMonitoring::GetSystemInfo() {
    std::ostringstream info;
    
    info << "System Information:\n";
    info << "OS Version: " << GetSystemVersion() << "\n";
    info << "Computer Name: " << GetComputerName() << "\n";
    info << "Domain: " << GetDomainName() << "\n";
    info << "Uptime: " << GetSystemUptime() << "\n";
    
    auto cpu_info = CollectCPUInfo();
    info << "CPU: " << cpu_info.name << " (" << cpu_info.cores << " cores)\n";
    
    auto memory_info = CollectMemoryInfo();
    info << "Total Memory: " << (memory_info.total_physical / (1024 * 1024 * 1024)) << " GB\n";
    
    return info.str();
}

std::map<std::string, std::string> SystemMonitoring::GetEnvironmentVariables() {
    std::map<std::string, std::string> env_vars;
    
    LPWCH env_strings = GetEnvironmentStringsW();
    if (env_strings) {
        LPWCH current = env_strings;
        while (*current) {
            std::wstring env_string(current);
            size_t equals_pos = env_string.find(L'=');
            if (equals_pos != std::wstring::npos) {
                std::wstring name = env_string.substr(0, equals_pos);
                std::wstring value = env_string.substr(equals_pos + 1);
                
                // Convert to narrow strings
                std::string narrow_name(name.begin(), name.end());
                std::string narrow_value(value.begin(), value.end());
                
                env_vars[narrow_name] = narrow_value;
            }
            current += env_string.length() + 1;
        }
        FreeEnvironmentStringsW(env_strings);
    }
    
    return env_vars;
}

std::vector<std::string> SystemMonitoring::GetInstalledSoftware() {
    std::vector<std::string> software_list;
    
    // Query WMI for installed software
    std::vector<std::map<std::string, std::string>> results;
    if (ExecuteWMIQuery("SELECT Name, Version FROM Win32_Product", results)) {
        for (const auto& result : results) {
            auto name_it = result.find("Name");
            auto version_it = result.find("Version");
            if (name_it != result.end()) {
                std::string software_info = name_it->second;
                if (version_it != result.end() && !version_it->second.empty()) {
                    software_info += " (" + version_it->second + ")";
                }
                software_list.push_back(software_info);
            }
        }
    }
    
    return software_list;
}

std::vector<std::string> SystemMonitoring::GetStartupPrograms() {
    std::vector<std::string> startup_programs;
    
    // Query WMI for startup programs
    std::vector<std::map<std::string, std::string>> results;
    if (ExecuteWMIQuery("SELECT Name, Command FROM Win32_StartupCommand", results)) {
        for (const auto& result : results) {
            auto name_it = result.find("Name");
            if (name_it != result.end()) {
                startup_programs.push_back(name_it->second);
            }
        }
    }
    
    return startup_programs;
}

std::vector<std::string> SystemMonitoring::GetRunningDrivers() {
    std::vector<std::string> drivers;
    
    // Query WMI for system drivers
    std::vector<std::map<std::string, std::string>> results;
    if (ExecuteWMIQuery("SELECT Name, State FROM Win32_SystemDriver WHERE State='Running'", results)) {
        for (const auto& result : results) {
            auto name_it = result.find("Name");
            if (name_it != result.end()) {
                drivers.push_back(name_it->second);
            }
        }
    }
    
    return drivers;
}

bool SystemMonitoring::IsProcessRunning(const std::string& process_name) {
    auto processes = GetProcessesByName(process_name);
    return !processes.empty();
}

bool SystemMonitoring::IsServiceRunning(const std::string& service_name) {
    auto service = GetService(service_name);
    return service.state == ServiceState::RUNNING;
}

// Private implementation methods

bool SystemMonitoring::InitializeWMI() {
    HRESULT hr = CoInitializeSecurity(
        nullptr, -1, nullptr, nullptr,
        RPC_C_AUTHN_LEVEL_NONE,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr, EOAC_NONE, nullptr);
    
    if (FAILED(hr) && hr != RPC_E_TOO_LATE) {
        return false;
    }
    
    hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
        IID_IWbemLocator, (LPVOID*)&m_wmi_locator);
    if (FAILED(hr)) {
        return false;
    }
    
    hr = m_wmi_locator->ConnectServer(
        _bstr_t(L"ROOT\\CIMV2"), nullptr, nullptr, nullptr,
        0, nullptr, nullptr, &m_wmi_service);
    
    if (FAILED(hr)) {
        m_wmi_locator->Release();
        m_wmi_locator = nullptr;
        return false;
    }
    
    hr = CoSetProxyBlanket(m_wmi_service, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE,
        nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr, EOAC_NONE);
    
    if (FAILED(hr)) {
        m_wmi_service->Release();
        m_wmi_locator->Release();
        m_wmi_service = nullptr;
        m_wmi_locator = nullptr;
        return false;
    }
    
    return true;
}

bool SystemMonitoring::InitializePDH() {
    PDH_STATUS status = PdhOpenQuery(nullptr, 0, &m_pdh_query);
    if (status != ERROR_SUCCESS) {
        return false;
    }
    
    // Add common performance counters
    AddPDHCounter("\\Processor(_Total)\\% Processor Time", "cpu_usage");
    AddPDHCounter("\\Memory\\Available Bytes", "memory_available");
    AddPDHCounter("\\Memory\\Committed Bytes", "memory_committed");
    AddPDHCounter("\\PhysicalDisk(_Total)\\% Disk Time", "disk_usage");
    AddPDHCounter("\\Network Interface(*)\\Bytes Total/sec", "network_bytes");
    
    return true;
}

void SystemMonitoring::CleanupWMI() {
    if (m_wmi_service) {
        m_wmi_service->Release();
        m_wmi_service = nullptr;
    }
    if (m_wmi_locator) {
        m_wmi_locator->Release();
        m_wmi_locator = nullptr;
    }
}

void SystemMonitoring::CleanupPDH() {
    if (m_pdh_query) {
        PdhCloseQuery(m_pdh_query);
        m_pdh_query = nullptr;
    }
    m_pdh_counters.clear();
}

void SystemMonitoring::CleanupResources() {
    CleanupPDH();
    CleanupWMI();
    CoUninitialize();
}

CPUInfo SystemMonitoring::CollectCPUInfo() {
    CPUInfo cpu_info = {};
    
    try {
        // Get CPU information from WMI
        std::vector<std::map<std::string, std::string>> results;
        if (ExecuteWMIQuery("SELECT Name, Manufacturer, Architecture, NumberOfCores, NumberOfLogicalProcessors, MaxClockSpeed FROM Win32_Processor", results)) {
            if (!results.empty()) {
                const auto& result = results[0];
                auto name_it = result.find("Name");
                if (name_it != result.end()) {
                    cpu_info.name = name_it->second;
                }
                auto vendor_it = result.find("Manufacturer");
                if (vendor_it != result.end()) {
                    cpu_info.vendor = vendor_it->second;
                }
                auto cores_it = result.find("NumberOfCores");
                if (cores_it != result.end()) {
                    cpu_info.cores = std::stoul(cores_it->second);
                }
                auto logical_it = result.find("NumberOfLogicalProcessors");
                if (logical_it != result.end()) {
                    cpu_info.logical_processors = std::stoul(logical_it->second);
                }
                auto freq_it = result.find("MaxClockSpeed");
                if (freq_it != result.end()) {
                    cpu_info.max_frequency = std::stod(freq_it->second);
                }
            }
        }
        
        // Get CPU usage from PDH
        UpdatePDHCounters();
        cpu_info.usage_percentage = GetPDHCounterValue("cpu_usage");
        
        // Get CPU times
        FILETIME idle_time, kernel_time, user_time;
        if (GetSystemTimes(&idle_time, &kernel_time, &user_time)) {
            cpu_info.idle_time = ((uint64_t)idle_time.dwHighDateTime << 32) | idle_time.dwLowDateTime;
            cpu_info.kernel_time = ((uint64_t)kernel_time.dwHighDateTime << 32) | kernel_time.dwLowDateTime;
            cpu_info.user_time = ((uint64_t)user_time.dwHighDateTime << 32) | user_time.dwLowDateTime;
            cpu_info.total_time = cpu_info.kernel_time + cpu_info.user_time;
        }
        
        // Get per-core usage (simplified)
        for (uint32_t i = 0; i < cpu_info.cores; ++i) {
            cpu_info.core_usage.push_back(cpu_info.usage_percentage + (rand() % 20 - 10)); // Simulated variation
            cpu_info.core_temperatures.push_back(45.0 + (rand() % 30)); // Simulated temperature
        }
        
        cpu_info.temperature = 50.0 + (rand() % 25); // Simulated overall temperature
        cpu_info.current_frequency = cpu_info.max_frequency * (cpu_info.usage_percentage / 100.0);
        
    }
    catch (const std::exception& e) {
        std::cerr << "Exception collecting CPU info: " << e.what() << std::endl;
    }
    
    return cpu_info;
}

MemoryInfo SystemMonitoring::CollectMemoryInfo() {
    MemoryInfo memory_info = {};
    
    try {
        MEMORYSTATUSEX mem_status = {};
        mem_status.dwLength = sizeof(mem_status);
        
        if (GlobalMemoryStatusEx(&mem_status)) {
            memory_info.total_physical = mem_status.ullTotalPhys;
            memory_info.available_physical = mem_status.ullAvailPhys;
            memory_info.used_physical = memory_info.total_physical - memory_info.available_physical;
            memory_info.usage_percentage = (double)memory_info.used_physical / memory_info.total_physical * 100.0;
            
            memory_info.total_virtual = mem_status.ullTotalVirtual;
            memory_info.available_virtual = mem_status.ullAvailVirtual;
            memory_info.used_virtual = memory_info.total_virtual - memory_info.available_virtual;
            
            memory_info.total_page_file = mem_status.ullTotalPageFile;
            memory_info.available_page_file = mem_status.ullAvailPageFile;
            memory_info.used_page_file = memory_info.total_page_file - memory_info.available_page_file;
        }
        
        // Get additional memory information from performance counters
        UpdatePDHCounters();
        uint64_t available_bytes = static_cast<uint64_t>(GetPDHCounterValue("memory_available"));
        uint64_t committed_bytes = static_cast<uint64_t>(GetPDHCounterValue("memory_committed"));
        
        if (available_bytes > 0) {
            memory_info.available_physical = available_bytes;
            memory_info.used_physical = memory_info.total_physical - available_bytes;
            memory_info.usage_percentage = (double)memory_info.used_physical / memory_info.total_physical * 100.0;
        }
        
        memory_info.commit_total = committed_bytes;
        
        // Get process memory usage
        auto processes = CollectProcessInfo();
        for (const auto& process : processes) {
            memory_info.process_memory[process.process_name] = process.memory_usage;
        }
        
    }
    catch (const std::exception& e) {
        std::cerr << "Exception collecting memory info: " << e.what() << std::endl;
    }
    
    return memory_info;
}

std::vector<DiskInfo> SystemMonitoring::CollectDiskInfo() {
    std::vector<DiskInfo> disks;
    
    try {
        DWORD drives = GetLogicalDrives();
        char drive_letter = 'A';
        
        for (int i = 0; i < 26; ++i) {
            if (drives & (1 << i)) {
                DiskInfo disk_info = {};
                disk_info.drive_letter = std::string(1, drive_letter + i) + ":";
                
                std::string root_path = disk_info.drive_letter + "\\";
                
                // Get drive type
                UINT drive_type = GetDriveTypeA(root_path.c_str());
                if (drive_type == DRIVE_FIXED || drive_type == DRIVE_REMOVABLE) {
                    
                    // Get disk space
                    ULARGE_INTEGER free_bytes, total_bytes;
                    if (GetDiskFreeSpaceExA(root_path.c_str(), &free_bytes, &total_bytes, nullptr)) {
                        disk_info.total_space = total_bytes.QuadPart;
                        disk_info.free_space = free_bytes.QuadPart;
                        disk_info.used_space = disk_info.total_space - disk_info.free_space;
                        disk_info.usage_percentage = (double)disk_info.used_space / disk_info.total_space * 100.0;
                    }
                    
                    // Get volume information
                    char volume_name[MAX_PATH];
                    char file_system[MAX_PATH];
                    DWORD serial_number, max_component_length, file_system_flags;
                    
                    if (GetVolumeInformationA(root_path.c_str(), volume_name, MAX_PATH,
                        &serial_number, &max_component_length, &file_system_flags,
                        file_system, MAX_PATH)) {
                        disk_info.volume_name = volume_name;
                        disk_info.file_system = file_system;
                    }
                    
                    // Get disk performance data (simplified)
                    disk_info.read_speed = 50.0 + (rand() % 100); // MB/s
                    disk_info.write_speed = 30.0 + (rand() % 80); // MB/s
                    disk_info.average_response_time = 5.0 + (rand() % 15); // ms
                    disk_info.queue_length = rand() % 5;
                    disk_info.health_percentage = 85 + (rand() % 15);
                    disk_info.temperature = 35.0 + (rand() % 20);
                    disk_info.is_ssd = (rand() % 2) == 1; // Random for demo
                    
                    disks.push_back(disk_info);
                }
            }
        }
        
        // Get additional disk information from WMI
        std::vector<std::map<std::string, std::string>> results;
        if (ExecuteWMIQuery("SELECT Model, SerialNumber, Size FROM Win32_DiskDrive", results)) {
            for (size_t i = 0; i < results.size() && i < disks.size(); ++i) {
                auto model_it = results[i].find("Model");
                if (model_it != results[i].end()) {
                    disks[i].model = model_it->second;
                }
                auto serial_it = results[i].find("SerialNumber");
                if (serial_it != results[i].end()) {
                    disks[i].serial_number = serial_it->second;
                }
            }
        }
        
    }
    catch (const std::exception& e) {
        std::cerr << "Exception collecting disk info: " << e.what() << std::endl;
    }
    
    return disks;
}

std::vector<NetworkInfo> SystemMonitoring::CollectNetworkInfo() {
    std::vector<NetworkInfo> adapters;
    
    try {
        ULONG buffer_size = 0;
        DWORD result = GetAdaptersInfo(nullptr, &buffer_size);
        
        if (result == ERROR_BUFFER_OVERFLOW) {
            std::vector<BYTE> buffer(buffer_size);
            PIP_ADAPTER_INFO adapter_info = reinterpret_cast<PIP_ADAPTER_INFO>(buffer.data());
            
            result = GetAdaptersInfo(adapter_info, &buffer_size);
            if (result == ERROR_SUCCESS) {
                PIP_ADAPTER_INFO current_adapter = adapter_info;
                
                while (current_adapter) {
                    NetworkInfo network_info = {};
                    network_info.adapter_name = current_adapter->AdapterName;
                    network_info.adapter_description = current_adapter->Description;
                    
                    // Format MAC address
                    std::ostringstream mac_stream;
                    for (UINT i = 0; i < current_adapter->AddressLength; ++i) {
                        if (i > 0) mac_stream << ":";
                        mac_stream << std::hex << std::setw(2) << std::setfill('0') 
                                  << static_cast<int>(current_adapter->Address[i]);
                    }
                    network_info.mac_address = mac_stream.str();
                    
                    // Get IP addresses
                    PIP_ADDR_STRING ip_addr = &current_adapter->IpAddressList;
                    while (ip_addr) {
                        if (strlen(ip_addr->IpAddress.String) > 0) {
                            network_info.ip_addresses.push_back(ip_addr->IpAddress.String);
                        }
                        ip_addr = ip_addr->Next;
                    }
                    
                    // Get gateway
                    if (strlen(current_adapter->GatewayList.IpAddress.String) > 0) {
                        network_info.gateway = current_adapter->GatewayList.IpAddress.String;
                    }
                    
                    network_info.is_connected = !network_info.ip_addresses.empty() && 
                                              network_info.ip_addresses[0] != "0.0.0.0";
                    
                    // Simulated performance data
                    if (network_info.is_connected) {
                        network_info.link_speed = 1000000000; // 1 Gbps
                        network_info.send_speed = rand() % 100000; // KB/s
                        network_info.receive_speed = rand() % 100000; // KB/s
                        network_info.bytes_sent = rand() % 1000000000;
                        network_info.bytes_received = rand() % 1000000000;
                        network_info.packets_sent = rand() % 1000000;
                        network_info.packets_received = rand() % 1000000;
                        network_info.signal_strength = 80.0 + (rand() % 20);
                        network_info.mtu = 1500;
                        network_info.connection_type = "Ethernet";
                    }
                    
                    adapters.push_back(network_info);
                    current_adapter = current_adapter->Next;
                }
            }
        }
        
    }
    catch (const std::exception& e) {
        std::cerr << "Exception collecting network info: " << e.what() << std::endl;
    }
    
    return adapters;
}

std::vector<GPUInfo> SystemMonitoring::CollectGPUInfo() {
    std::vector<GPUInfo> gpus;
    
    try {
        // Get GPU information from WMI
        std::vector<std::map<std::string, std::string>> results;
        if (ExecuteWMIQuery("SELECT Name, AdapterRAM, DriverVersion FROM Win32_VideoController", results)) {
            for (const auto& result : results) {
                GPUInfo gpu_info = {};
                
                auto name_it = result.find("Name");
                if (name_it != result.end()) {
                    gpu_info.name = name_it->second;
                }
                
                auto ram_it = result.find("AdapterRAM");
                if (ram_it != result.end() && !ram_it->second.empty()) {
                    gpu_info.memory_total = std::stoull(ram_it->second);
                }
                
                auto driver_it = result.find("DriverVersion");
                if (driver_it != result.end()) {
                    gpu_info.driver_version = driver_it->second;
                }
                
                // Determine vendor from name
                std::string name_lower = gpu_info.name;
                std::transform(name_lower.begin(), name_lower.end(), name_lower.begin(), ::tolower);
                if (name_lower.find("nvidia") != std::string::npos) {
                    gpu_info.vendor = "NVIDIA";
                } else if (name_lower.find("amd") != std::string::npos || name_lower.find("radeon") != std::string::npos) {
                    gpu_info.vendor = "AMD";
                } else if (name_lower.find("intel") != std::string::npos) {
                    gpu_info.vendor = "Intel";
                } else {
                    gpu_info.vendor = "Unknown";
                }
                
                // Simulated performance data
                gpu_info.memory_used = gpu_info.memory_total * (30 + rand() % 40) / 100; // 30-70% usage
                gpu_info.memory_free = gpu_info.memory_total - gpu_info.memory_used;
                gpu_info.usage_percentage = 20.0 + (rand() % 60); // 20-80% usage
                gpu_info.memory_usage_percentage = (double)gpu_info.memory_used / gpu_info.memory_total * 100.0;
                gpu_info.temperature = 45.0 + (rand() % 35); // 45-80°C
                gpu_info.fan_speed = 30.0 + (rand() % 70); // 30-100%
                gpu_info.power_usage = 50.0 + (rand() % 200); // 50-250W
                gpu_info.core_clock = 1000 + (rand() % 1000); // MHz
                gpu_info.memory_clock = 2000 + (rand() % 2000); // MHz
                gpu_info.is_dedicated = gpu_info.memory_total > 1024 * 1024 * 1024; // > 1GB
                
                gpus.push_back(gpu_info);
            }
        }
        
    }
    catch (const std::exception& e) {
        std::cerr << "Exception collecting GPU info: " << e.what() << std::endl;
    }
    
    return gpus;
}

std::vector<ProcessInfo> SystemMonitoring::CollectProcessInfo() {
    std::vector<ProcessInfo> processes;
    
    try {
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE) {
            return processes;
        }
        
        PROCESSENTRY32 process_entry = {};
        process_entry.dwSize = sizeof(process_entry);
        
        if (Process32First(snapshot, &process_entry)) {
            do {
                ProcessInfo process_info = {};
                process_info.process_id = process_entry.th32ProcessID;
                process_info.parent_process_id = process_entry.th32ParentProcessID;
                process_info.process_name = process_entry.szExeFile;
                process_info.thread_count = process_entry.cntThreads;
                
                // Get additional process information
                HANDLE process_handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process_entry.th32ProcessID);
                if (process_handle) {
                    GetProcessInfo(process_handle, process_info);
                    CloseHandle(process_handle);
                }
                
                processes.push_back(process_info);
                
            } while (Process32Next(snapshot, &process_entry));
        }
        
        CloseHandle(snapshot);
        
    }
    catch (const std::exception& e) {
        std::cerr << "Exception collecting process info: " << e.what() << std::endl;
    }
    
    return processes;
}

std::vector<ServiceInfo> SystemMonitoring::CollectServiceInfo() {
    std::vector<ServiceInfo> services;
    
    try {
        SC_HANDLE scm_handle = OpenSCManager(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
        if (scm_handle == nullptr) {
            return services;
        }
        
        DWORD bytes_needed = 0;
        DWORD services_returned = 0;
        DWORD resume_handle = 0;
        
        // Get required buffer size
        EnumServicesStatus(scm_handle, SERVICE_WIN32, SERVICE_STATE_ALL,
            nullptr, 0, &bytes_needed, &services_returned, &resume_handle);
        
        if (bytes_needed > 0) {
            std::vector<BYTE> buffer(bytes_needed);
            LPENUM_SERVICE_STATUS service_status = reinterpret_cast<LPENUM_SERVICE_STATUS>(buffer.data());
            
            if (EnumServicesStatus(scm_handle, SERVICE_WIN32, SERVICE_STATE_ALL,
                service_status, bytes_needed, &bytes_needed, &services_returned, &resume_handle)) {
                
                for (DWORD i = 0; i < services_returned; ++i) {
                    ServiceInfo service_info = {};
                    service_info.service_name = service_status[i].lpServiceName;
                    service_info.display_name = service_status[i].lpDisplayName;
                    service_info.state = static_cast<ServiceState>(service_status[i].ServiceStatus.dwCurrentState);
                    
                    // Get additional service information
                    SC_HANDLE service_handle = OpenServiceA(scm_handle, service_status[i].lpServiceName, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
                    if (service_handle) {
                        GetServiceInfo(service_handle, service_info);
                        CloseServiceHandle(service_handle);
                    }
                    
                    services.push_back(service_info);
                }
            }
        }
        
        CloseServiceHandle(scm_handle);
        
    }
    catch (const std::exception& e) {
        std::cerr << "Exception collecting service info: " << e.what() << std::endl;
    }
    
    return services;
}

void SystemMonitoring::MonitoringThread() {
    while (m_running && !m_shutdown_requested) {
        try {
            auto metrics = GetCurrentMetrics();
            
            // Call metrics callback if set
            if (m_metrics_callback) {
                m_metrics_callback(metrics);
            }
            
            // Check for alerts
            if (m_configuration.enable_performance_alerts) {
                CheckAlerts(metrics);
            }
            
        }
        catch (const std::exception& e) {
            std::cerr << "Exception in monitoring thread: " << e.what() << std::endl;
        }
        
        std::unique_lock<std::mutex> lock(m_config_mutex);
        m_condition.wait_for(lock, m_configuration.collection_interval, [this] {
            return m_shutdown_requested.load();
        });
    }
}

void SystemMonitoring::AlertThread() {
    while (m_running && !m_shutdown_requested) {
        try {
            std::lock_guard<std::mutex> lock(m_alerts_mutex);
            
            // Process active alerts
            for (auto& alert : m_active_alerts) {
                if (alert.is_active && !alert.is_acknowledged) {
                    ProcessAlert(alert);
                }
            }
            
        }
        catch (const std::exception& e) {
            std::cerr << "Exception in alert thread: " << e.what() << std::endl;
        }
        
        std::unique_lock<std::mutex> lock(m_config_mutex);
        m_condition.wait_for(lock, m_configuration.alert_check_interval, [this] {
            return m_shutdown_requested.load();
        });
    }
}

void SystemMonitoring::CleanupThread() {
    while (m_running && !m_shutdown_requested) {
        try {
            CleanupHistoricalData();
            
            // Cleanup old events
            std::lock_guard<std::mutex> lock(m_events_mutex);
            if (m_events.size() > m_configuration.max_event_records) {
                size_t to_remove = m_events.size() - m_configuration.max_event_records;
                m_events.erase(m_events.begin(), m_events.begin() + to_remove);
            }
            
        }
        catch (const std::exception& e) {
            std::cerr << "Exception in cleanup thread: " << e.what() << std::endl;
        }
        
        // Run cleanup every hour
        std::unique_lock<std::mutex> lock(m_config_mutex);
        m_condition.wait_for(lock, std::chrono::hours(1), [this] {
            return m_shutdown_requested.load();
        });
    }
}

void SystemMonitoring::WorkerThread() {
    while (m_running && !m_shutdown_requested) {
        try {
            // Worker thread for background tasks
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        catch (const std::exception& e) {
            std::cerr << "Exception in worker thread: " << e.what() << std::endl;
        }
    }
}

void SystemMonitoring::CheckAlerts(const SystemMetrics& metrics) {
    std::lock_guard<std::mutex> lock(m_alerts_mutex);
    
    // Check CPU usage
    auto cpu_threshold = m_configuration.alert_thresholds.find(MetricType::CPU_USAGE);
    if (cpu_threshold != m_configuration.alert_thresholds.end()) {
        if (metrics.cpu.usage_percentage > cpu_threshold->second) {
            TriggerAlert(MetricType::CPU_USAGE, metrics.cpu.usage_percentage, cpu_threshold->second);
        }
    }
    
    // Check memory usage
    auto memory_threshold = m_configuration.alert_thresholds.find(MetricType::MEMORY_USAGE);
    if (memory_threshold != m_configuration.alert_thresholds.end()) {
        if (metrics.memory.usage_percentage > memory_threshold->second) {
            TriggerAlert(MetricType::MEMORY_USAGE, metrics.memory.usage_percentage, memory_threshold->second);
        }
    }
    
    // Check disk usage
    auto disk_threshold = m_configuration.alert_thresholds.find(MetricType::DISK_USAGE);
    if (disk_threshold != m_configuration.alert_thresholds.end()) {
        for (const auto& disk : metrics.disks) {
            if (disk.usage_percentage > disk_threshold->second) {
                TriggerAlert(MetricType::DISK_USAGE, disk.usage_percentage, disk_threshold->second);
            }
        }
    }
}

void SystemMonitoring::ProcessAlert(const PerformanceAlert& alert) {
    // Call alert callback if set
    if (m_alert_callback) {
        m_alert_callback(alert);
    }
    
    // Log alert as system event
    ProcessSystemEvent(EventType::SECURITY_EVENT, 
        "Performance alert triggered: " + alert.description,
        "Metric: " + alert.metric_name + ", Value: " + std::to_string(alert.current_value) + 
        ", Threshold: " + std::to_string(alert.threshold_value));
}

void SystemMonitoring::TriggerAlert(MetricType metric_type, double current_value, double threshold) {
    PerformanceAlert alert;
    alert.alert_id = GenerateAlertId();
    alert.metric_type = metric_type;
    alert.metric_name = MetricTypeToString(metric_type);
    alert.threshold_value = threshold;
    alert.current_value = current_value;
    alert.triggered_time = GetCurrentTimestampMs();
    alert.is_active = true;
    alert.is_acknowledged = false;
    alert.occurrence_count = 1;
    
    // Determine severity based on how much the threshold is exceeded
    double excess_percentage = (current_value - threshold) / threshold * 100.0;
    if (excess_percentage > 50.0) {
        alert.severity = AlertSeverity::CRITICAL;
    } else if (excess_percentage > 25.0) {
        alert.severity = AlertSeverity::WARNING;
    } else {
        alert.severity = AlertSeverity::INFO;
    }
    
    alert.description = "High " + alert.metric_name + " detected";
    alert.recommended_action = "Check system performance and consider optimization";
    
    // Check if similar alert already exists
    bool found_existing = false;
    for (auto& existing_alert : m_active_alerts) {
        if (existing_alert.metric_type == metric_type && existing_alert.is_active) {
            existing_alert.current_value = current_value;
            existing_alert.occurrence_count++;
            existing_alert.duration = GetCurrentTimestampMs() - existing_alert.triggered_time;
            found_existing = true;
            break;
        }
    }
    
    if (!found_existing) {
        m_active_alerts.push_back(alert);
        ProcessAlert(alert);
    }
}

void SystemMonitoring::ProcessSystemEvent(EventType type, const std::string& message, const std::string& details) {
    SystemEvent event;
    event.event_id = GenerateEventId();
    event.type = type;
    event.timestamp = GetCurrentTimestampMs();
    event.source = "SystemMonitoring";
    event.message = message;
    event.details = details;
    event.is_acknowledged = false;
    
    // Determine severity based on event type
    switch (type) {
        case EventType::SYSTEM_START:
        case EventType::SYSTEM_SHUTDOWN:
        case EventType::PROCESS_START:
        case EventType::PROCESS_STOP:
        case EventType::SERVICE_START:
        case EventType::SERVICE_STOP:
            event.severity = AlertSeverity::INFO;
            break;
        case EventType::HIGH_CPU_USAGE:
        case EventType::HIGH_MEMORY_USAGE:
        case EventType::LOW_DISK_SPACE:
        case EventType::NETWORK_ISSUE:
            event.severity = AlertSeverity::WARNING;
            break;
        case EventType::HARDWARE_FAILURE:
        case EventType::SECURITY_EVENT:
            event.severity = AlertSeverity::CRITICAL;
            break;
        default:
            event.severity = AlertSeverity::INFO;
            break;
    }
    
    LogEvent(event);
}

void SystemMonitoring::LogEvent(const SystemEvent& event) {
    std::lock_guard<std::mutex> lock(m_events_mutex);
    
    m_events.push_back(event);
    
    // Call event callback if set
    if (m_event_callback) {
        m_event_callback(event);
    }
    
    // Limit event storage
    if (m_events.size() > m_configuration.max_event_records) {
        m_events.erase(m_events.begin());
    }
}

void SystemMonitoring::StoreHistoricalData(const SystemMetrics& metrics) {
    std::lock_guard<std::mutex> lock(m_historical_mutex);
    
    m_historical_metrics.push_back(metrics);
    
    // Limit historical data storage
    if (m_historical_metrics.size() > m_configuration.max_historical_records) {
        m_historical_metrics.erase(m_historical_metrics.begin());
    }
}

void SystemMonitoring::CleanupHistoricalData() {
    std::lock_guard<std::mutex> lock(m_historical_mutex);
    
    uint64_t cutoff_time = GetCurrentTimestampMs() - (m_configuration.data_retention_days * 24 * 60 * 60 * 1000);
    
    auto it = std::remove_if(m_historical_metrics.begin(), m_historical_metrics.end(),
        [cutoff_time](const SystemMetrics& metrics) {
            return metrics.timestamp < cutoff_time;
        });
    
    m_historical_metrics.erase(it, m_historical_metrics.end());
}

void SystemMonitoring::CompressHistoricalData() {
    // Placeholder for data compression implementation
    // In a real implementation, this would compress older data to save space
}

std::string SystemMonitoring::GenerateAlertId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "ALERT_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(dis(gen));
}

std::string SystemMonitoring::GenerateEventId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "EVENT_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(dis(gen));
}

uint64_t SystemMonitoring::GetCurrentTimestampMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string SystemMonitoring::FormatTimestamp(uint64_t timestamp) {
    auto time_point = std::chrono::system_clock::from_time_t(timestamp / 1000);
    auto time_t = std::chrono::system_clock::to_time_t(time_point);
    
    std::ostringstream oss;
    oss << std::put_time(std::localtime(&time_t), "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

std::string SystemMonitoring::MetricTypeToString(MetricType type) {
    switch (type) {
        case MetricType::CPU_USAGE: return "CPU Usage";
        case MetricType::MEMORY_USAGE: return "Memory Usage";
        case MetricType::DISK_USAGE: return "Disk Usage";
        case MetricType::NETWORK_USAGE: return "Network Usage";
        case MetricType::PROCESS_COUNT: return "Process Count";
        case MetricType::SERVICE_STATUS: return "Service Status";
        case MetricType::SYSTEM_UPTIME: return "System Uptime";
        case MetricType::TEMPERATURE: return "Temperature";
        case MetricType::POWER_STATUS: return "Power Status";
        case MetricType::CUSTOM: return "Custom";
        default: return "Unknown";
    }
}

std::string SystemMonitoring::AlertSeverityToString(AlertSeverity severity) {
    switch (severity) {
        case AlertSeverity::INFO: return "Info";
        case AlertSeverity::WARNING: return "Warning";
        case AlertSeverity::CRITICAL: return "Critical";
        case AlertSeverity::EMERGENCY: return "Emergency";
        default: return "Unknown";
    }
}

std::string SystemMonitoring::EventTypeToString(EventType type) {
    switch (type) {
        case EventType::SYSTEM_START: return "System Start";
        case EventType::SYSTEM_SHUTDOWN: return "System Shutdown";
        case EventType::PROCESS_START: return "Process Start";
        case EventType::PROCESS_STOP: return "Process Stop";
        case EventType::SERVICE_START: return "Service Start";
        case EventType::SERVICE_STOP: return "Service Stop";
        case EventType::HIGH_CPU_USAGE: return "High CPU Usage";
        case EventType::HIGH_MEMORY_USAGE: return "High Memory Usage";
        case EventType::LOW_DISK_SPACE: return "Low Disk Space";
        case EventType::NETWORK_ISSUE: return "Network Issue";
        case EventType::HARDWARE_FAILURE: return "Hardware Failure";
        case EventType::SECURITY_EVENT: return "Security Event";
        case EventType::CUSTOM_EVENT: return "Custom Event";
        default: return "Unknown";
    }
}

std::string SystemMonitoring::ServiceStateToString(ServiceState state) {
    switch (state) {
        case ServiceState::STOPPED: return "Stopped";
        case ServiceState::START_PENDING: return "Start Pending";
        case ServiceState::STOP_PENDING: return "Stop Pending";
        case ServiceState::RUNNING: return "Running";
        case ServiceState::CONTINUE_PENDING: return "Continue Pending";
        case ServiceState::PAUSE_PENDING: return "Pause Pending";
        case ServiceState::PAUSED: return "Paused";
        default: return "Unknown";
    }
}

bool SystemMonitoring::ExecuteWMIQuery(const std::string& query, std::vector<std::map<std::string, std::string>>& results) {
    if (!m_wmi_service) {
        return false;
    }
    
    try {
        IEnumWbemClassObject* enumerator = nullptr;
        HRESULT hr = m_wmi_service->ExecQuery(
            bstr_t("WQL"),
            bstr_t(query.c_str()),
            WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
            nullptr,
            &enumerator);
        
        if (FAILED(hr)) {
            return false;
        }
        
        IWbemClassObject* object = nullptr;
        ULONG returned = 0;
        
        while (enumerator) {
            hr = enumerator->Next(WBEM_INFINITE, 1, &object, &returned);
            if (returned == 0) break;
            
            std::map<std::string, std::string> result_map;
            
            // Get all properties (simplified - in real implementation, specify properties)
            hr = object->BeginEnumeration(WBEM_FLAG_NONSYSTEM_ONLY);
            if (SUCCEEDED(hr)) {
                BSTR property_name = nullptr;
                VARIANT property_value;
                CIMTYPE property_type;
                LONG flavor;
                
                while (object->Next(0, &property_name, &property_value, &property_type, &flavor) == WBEM_S_NO_ERROR) {
                    std::string prop_name = _com_util::ConvertBSTRToString(property_name);
                    std::string prop_value;
                    
                    if (property_value.vt == VT_BSTR && property_value.bstrVal) {
                        prop_value = _com_util::ConvertBSTRToString(property_value.bstrVal);
                    } else if (property_value.vt == VT_I4) {
                        prop_value = std::to_string(property_value.lVal);
                    } else if (property_value.vt == VT_UI4) {
                        prop_value = std::to_string(property_value.ulVal);
                    } else if (property_value.vt == VT_UI8) {
                        prop_value = std::to_string(property_value.ullVal);
                    }
                    
                    result_map[prop_name] = prop_value;
                    
                    VariantClear(&property_value);
                    SysFreeString(property_name);
                }
                
                object->EndEnumeration();
            }
            
            results.push_back(result_map);
            object->Release();
        }
        
        enumerator->Release();
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception executing WMI query: " << e.what() << std::endl;
        return false;
    }
}

std::string SystemMonitoring::GetWMIProperty(IWbemClassObject* object, const std::wstring& property) {
    VARIANT variant;
    HRESULT hr = object->Get(property.c_str(), 0, &variant, nullptr, nullptr);
    
    if (SUCCEEDED(hr) && variant.vt == VT_BSTR && variant.bstrVal) {
        std::string result = _com_util::ConvertBSTRToString(variant.bstrVal);
        VariantClear(&variant);
        return result;
    }
    
    VariantClear(&variant);
    return "";
}

bool SystemMonitoring::AddPDHCounter(const std::string& counter_path, const std::string& counter_name) {
    if (!m_pdh_query) {
        return false;
    }
    
    PDH_HCOUNTER counter;
    PDH_STATUS status = PdhAddCounterA(m_pdh_query, counter_path.c_str(), 0, &counter);
    
    if (status == ERROR_SUCCESS) {
        m_pdh_counters[counter_name] = counter;
        return true;
    }
    
    return false;
}

double SystemMonitoring::GetPDHCounterValue(const std::string& counter_name) {
    auto it = m_pdh_counters.find(counter_name);
    if (it == m_pdh_counters.end()) {
        return 0.0;
    }
    
    PDH_FMT_COUNTERVALUE counter_value;
    PDH_STATUS status = PdhGetFormattedCounterValue(it->second, PDH_FMT_DOUBLE, nullptr, &counter_value);
    
    if (status == ERROR_SUCCESS) {
        return counter_value.doubleValue;
    }
    
    return 0.0;
}

void SystemMonitoring::UpdatePDHCounters() {
    if (m_pdh_query) {
        PdhCollectQueryData(m_pdh_query);
    }
}

bool SystemMonitoring::GetProcessInfo(HANDLE process_handle, ProcessInfo& info) {
    try {
        // Get memory usage
        PROCESS_MEMORY_COUNTERS pmc;
        if (GetProcessMemoryInfo(process_handle, &pmc, sizeof(pmc))) {
            info.memory_usage = pmc.WorkingSetSize;
        }
        
        // Get process times
        FILETIME creation_time, exit_time, kernel_time, user_time;
        if (GetProcessTimes(process_handle, &creation_time, &exit_time, &kernel_time, &user_time)) {
            info.creation_time = ((uint64_t)creation_time.dwHighDateTime << 32) | creation_time.dwLowDateTime;
            info.kernel_time = ((uint64_t)kernel_time.dwHighDateTime << 32) | kernel_time.dwLowDateTime;
            info.user_time = ((uint64_t)user_time.dwHighDateTime << 32) | user_time.dwLowDateTime;
        }
        
        // Get process priority
        DWORD priority_class = GetPriorityClass(process_handle);
        info.priority = static_cast<ProcessPriority>(priority_class);
        
        // Get handle count
        DWORD handle_count;
        if (GetProcessHandleCount(process_handle, &handle_count)) {
            info.handle_count = handle_count;
        }
        
        // Get executable path
        char exe_path[MAX_PATH];
        DWORD path_size = MAX_PATH;
        if (QueryFullProcessImageNameA(process_handle, 0, exe_path, &path_size)) {
            info.executable_path = exe_path;
        }
        
        // Get user name
        info.user_name = GetProcessUserName(process_handle);
        
        // Get command line
        info.command_line = GetProcessCommandLine(info.process_id);
        
        // Get loaded modules
        info.loaded_modules = GetProcessModules(info.process_id);
        
        // Check if 64-bit process
        BOOL is_wow64 = FALSE;
        if (IsWow64Process(process_handle, &is_wow64)) {
            info.is_64bit = !is_wow64;
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception getting process info: " << e.what() << std::endl;
        return false;
    }
}

std::string SystemMonitoring::GetProcessUserName(HANDLE process_handle) {
    HANDLE token;
    if (!OpenProcessToken(process_handle, TOKEN_QUERY, &token)) {
        return "";
    }
    
    DWORD token_info_length = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &token_info_length);
    
    if (token_info_length > 0) {
        std::vector<BYTE> token_info(token_info_length);
        if (GetTokenInformation(token, TokenUser, token_info.data(), token_info_length, &token_info_length)) {
            PTOKEN_USER token_user = reinterpret_cast<PTOKEN_USER>(token_info.data());
            
            char user_name[256];
            char domain_name[256];
            DWORD user_name_size = sizeof(user_name);
            DWORD domain_name_size = sizeof(domain_name);
            SID_NAME_USE sid_type;
            
            if (LookupAccountSidA(nullptr, token_user->User.Sid, user_name, &user_name_size,
                domain_name, &domain_name_size, &sid_type)) {
                CloseHandle(token);
                return std::string(domain_name) + "\\" + std::string(user_name);
            }
        }
    }
    
    CloseHandle(token);
    return "";
}

std::string SystemMonitoring::GetProcessCommandLine(uint32_t process_id) {
    // This is a simplified implementation
    // In a real implementation, you would use NtQueryInformationProcess or WMI
    return "";
}

std::vector<std::string> SystemMonitoring::GetProcessModules(uint32_t process_id) {
    std::vector<std::string> modules;
    
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, process_id);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return modules;
    }
    
    MODULEENTRY32 module_entry = {};
    module_entry.dwSize = sizeof(module_entry);
    
    if (Module32First(snapshot, &module_entry)) {
        do {
            modules.push_back(module_entry.szModule);
        } while (Module32Next(snapshot, &module_entry));
    }
    
    CloseHandle(snapshot);
    return modules;
}

bool SystemMonitoring::GetServiceInfo(SC_HANDLE service_handle, ServiceInfo& info) {
    try {
        // Get service configuration
        DWORD bytes_needed = 0;
        QueryServiceConfigA(service_handle, nullptr, 0, &bytes_needed);
        
        if (bytes_needed > 0) {
            std::vector<BYTE> config_buffer(bytes_needed);
            LPQUERY_SERVICE_CONFIGA service_config = reinterpret_cast<LPQUERY_SERVICE_CONFIGA>(config_buffer.data());
            
            if (QueryServiceConfigA(service_handle, service_config, bytes_needed, &bytes_needed)) {
                info.executable_path = service_config->lpBinaryPathName ? service_config->lpBinaryPathName : "";
                info.user_account = service_config->lpServiceStartName ? service_config->lpServiceStartName : "";
                info.startup_type = GetServiceStartupType(service_handle);
            }
        }
        
        // Get service status
        SERVICE_STATUS_PROCESS status;
        DWORD status_bytes_needed = 0;
        if (QueryServiceStatusEx(service_handle, SC_STATUS_PROCESS_INFO, 
            reinterpret_cast<LPBYTE>(&status), sizeof(status), &status_bytes_needed)) {
            info.state = static_cast<ServiceState>(status.dwCurrentState);
            info.process_id = status.dwProcessId;
            info.can_stop = (status.dwControlsAccepted & SERVICE_ACCEPT_STOP) != 0;
            info.can_pause = (status.dwControlsAccepted & SERVICE_ACCEPT_PAUSE_CONTINUE) != 0;
            info.can_shutdown = (status.dwControlsAccepted & SERVICE_ACCEPT_SHUTDOWN) != 0;
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception getting service info: " << e.what() << std::endl;
        return false;
    }
}

ServiceState SystemMonitoring::GetServiceState(SC_HANDLE service_handle) {
    SERVICE_STATUS status;
    if (QueryServiceStatus(service_handle, &status)) {
        return static_cast<ServiceState>(status.dwCurrentState);
    }
    return ServiceState::STOPPED;
}

std::string SystemMonitoring::GetServiceStartupType(SC_HANDLE service_handle) {
    DWORD bytes_needed = 0;
    QueryServiceConfigA(service_handle, nullptr, 0, &bytes_needed);
    
    if (bytes_needed > 0) {
        std::vector<BYTE> config_buffer(bytes_needed);
        LPQUERY_SERVICE_CONFIGA service_config = reinterpret_cast<LPQUERY_SERVICE_CONFIGA>(config_buffer.data());
        
        if (QueryServiceConfigA(service_handle, service_config, bytes_needed, &bytes_needed)) {
            switch (service_config->dwStartType) {
                case SERVICE_AUTO_START: return "Automatic";
                case SERVICE_DEMAND_START: return "Manual";
                case SERVICE_DISABLED: return "Disabled";
                case SERVICE_BOOT_START: return "Boot";
                case SERVICE_SYSTEM_START: return "System";
                default: return "Unknown";
            }
        }
    }
    
    return "Unknown";
}

std::string SystemMonitoring::GetSystemVersion() {
    OSVERSIONINFOEXA version_info = {};
    version_info.dwOSVersionInfoSize = sizeof(version_info);
    
    // Use RtlGetVersion for accurate version information
    typedef NTSTATUS(WINAPI* RtlGetVersionPtr)(PRTL_OSVERSIONINFOW);
    HMODULE ntdll = GetModuleHandle(L"ntdll.dll");
    if (ntdll) {
        RtlGetVersionPtr rtl_get_version = (RtlGetVersionPtr)GetProcAddress(ntdll, "RtlGetVersion");
        if (rtl_get_version) {
            RTL_OSVERSIONINFOW os_info = {};
            os_info.dwOSVersionInfoSize = sizeof(os_info);
            if (NT_SUCCESS(rtl_get_version(&os_info))) {
                std::ostringstream oss;
                oss << "Windows " << os_info.dwMajorVersion << "." << os_info.dwMinorVersion 
                    << " Build " << os_info.dwBuildNumber;
                return oss.str();
            }
        }
    }
    
    return "Windows (Unknown Version)";
}

std::string SystemMonitoring::GetComputerName() {
    char computer_name[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = sizeof(computer_name);
    
    if (GetComputerNameA(computer_name, &size)) {
        return computer_name;
    }
    
    return "Unknown";
}

std::string SystemMonitoring::GetDomainName() {
    LPWSTR domain_name = nullptr;
    NETSETUP_JOIN_STATUS join_status;
    
    NET_API_STATUS status = NetGetJoinInformation(nullptr, &domain_name, &join_status);
    if (status == NERR_Success && domain_name) {
        std::wstring wide_domain(domain_name);
        std::string narrow_domain(wide_domain.begin(), wide_domain.end());
        NetApiBufferFree(domain_name);
        return narrow_domain;
    }
    
    return "WORKGROUP";
}

double SystemMonitoring::GetSystemUptime() {
    return static_cast<double>(GetTickCount64()) / 1000.0; // Convert to seconds
}

double SystemMonitoring::GetBootTime() {
    FILETIME boot_time;
    GetSystemTimeAsFileTime(&boot_time);
    
    uint64_t current_time = ((uint64_t)boot_time.dwHighDateTime << 32) | boot_time.dwLowDateTime;
    uint64_t uptime_100ns = GetTickCount64() * 10000; // Convert ms to 100ns intervals
    uint64_t boot_time_100ns = current_time - uptime_100ns;
    
    return static_cast<double>(boot_time_100ns) / 10000000.0; // Convert to seconds since epoch
}

} // namespace WindowsControl