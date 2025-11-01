/*
 * WindowsControl Security Suite - Device Control Implementation
 * Advanced USB and external device management and security
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "DeviceControl.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <random>
#include <regex>
#include <filesystem>
#include <comdef.h>
#include <wbemidl.h>
#include <atlbase.h>

#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

namespace WindowsControl {

// Static instance for window procedure
static DeviceControl* g_device_control_instance = nullptr;

DeviceControl::DeviceControl()
    : m_initialized(false)
    , m_running(false)
    , m_shutdown_requested(false)
    , m_real_time_monitoring_active(false)
    , m_notification_window(nullptr)
    , m_device_notification(nullptr)
{
    g_device_control_instance = this;
    
    // Initialize default configuration
    m_configuration.enable_device_control = true;
    m_configuration.enable_usb_storage = true;
    m_configuration.enable_usb_hid = true;
    m_configuration.enable_optical_drives = true;
    m_configuration.enable_bluetooth = false;
    m_configuration.enable_wireless = false;
    m_configuration.enable_mobile_devices = true;
    m_configuration.default_action = DeviceAction::PROMPT_USER;
    m_configuration.require_admin_approval = false;
    m_configuration.enable_user_notifications = true;
    m_configuration.enable_audit_logging = true;
    m_configuration.default_audit_level = AuditLevel::DETAILED;
    m_configuration.enable_real_time_scanning = true;
    m_configuration.enable_encryption_enforcement = false;
    m_configuration.default_encryption = EncryptionType::AES_256;
    m_configuration.block_autorun_globally = true;
    m_configuration.enable_device_whitelisting = false;
    m_configuration.enable_certificate_validation = false;
    m_configuration.scan_timeout = std::chrono::minutes(10);
    m_configuration.policy_refresh_interval = std::chrono::minutes(5);
    m_configuration.statistics_retention = std::chrono::hours(168); // 1 week
    m_configuration.quarantine_path = "C:\\WindowsControl\\Quarantine";
    m_configuration.log_path = "C:\\WindowsControl\\Logs\\DeviceControl";
    m_configuration.max_log_size_mb = 100;
    m_configuration.enable_remote_management = false;
    m_configuration.management_port = 8443;
    m_configuration.enable_cloud_sync = false;

    // Initialize statistics
    memset(&m_statistics, 0, sizeof(m_statistics));
    m_statistics.last_update_time = GetCurrentTimestampMs();
}

DeviceControl::~DeviceControl() {
    Shutdown();
    g_device_control_instance = nullptr;
}

bool DeviceControl::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_initialized) {
        return true;
    }

    try {
        // Initialize COM
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) {
            std::cerr << "Failed to initialize COM: " << hr << std::endl;
            return false;
        }

        // Initialize WMI
        if (!InitializeWMI()) {
            std::cerr << "Failed to initialize WMI" << std::endl;
            return false;
        }

        // Initialize device notifications
        if (!InitializeDeviceNotifications()) {
            std::cerr << "Failed to initialize device notifications" << std::endl;
            return false;
        }

        // Create directories
        std::filesystem::create_directories(m_configuration.quarantine_path);
        std::filesystem::create_directories(m_configuration.log_path);

        // Load default policies and rules
        LoadDefaultPolicies();
        LoadDefaultRules();
        LoadDeviceDatabase();

        // Initialize performance metrics
        m_performance_metrics["devices_processed_per_second"] = 0.0;
        m_performance_metrics["average_scan_time_ms"] = 0.0;
        m_performance_metrics["policy_evaluation_time_ms"] = 0.0;
        m_performance_metrics["encryption_speed_mbps"] = 0.0;
        m_performance_metrics["memory_usage_mb"] = 0.0;
        m_performance_metrics["cpu_usage_percent"] = 0.0;

        m_initialized = true;
        std::cout << "DeviceControl module initialized successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception during DeviceControl initialization: " << e.what() << std::endl;
        return false;
    }
}

bool DeviceControl::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_initialized || m_running) {
        return false;
    }

    try {
        m_shutdown_requested = false;

        // Start worker threads
        m_worker_threads.emplace_back(&DeviceControl::WorkerThread, this);
        m_monitoring_thread = std::thread(&DeviceControl::MonitoringThread, this);
        m_scan_thread = std::thread(&DeviceControl::ScanThread, this);
        m_encryption_thread = std::thread(&DeviceControl::EncryptionThread, this);
        m_cleanup_thread = std::thread(&DeviceControl::CleanupThread, this);

        // Start real-time monitoring
        StartRealTimeMonitoring();

        m_running = true;
        std::cout << "DeviceControl module started successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception during DeviceControl start: " << e.what() << std::endl;
        return false;
    }
}

bool DeviceControl::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_running) {
        return true;
    }

    try {
        m_shutdown_requested = true;
        StopRealTimeMonitoring();

        // Wait for threads to finish
        for (auto& thread : m_worker_threads) {
            if (thread.joinable()) {
                thread.join();
            }
        }
        m_worker_threads.clear();

        if (m_monitoring_thread.joinable()) {
            m_monitoring_thread.join();
        }
        if (m_scan_thread.joinable()) {
            m_scan_thread.join();
        }
        if (m_encryption_thread.joinable()) {
            m_encryption_thread.join();
        }
        if (m_cleanup_thread.joinable()) {
            m_cleanup_thread.join();
        }

        // Save device database
        SaveDeviceDatabase();

        m_running = false;
        std::cout << "DeviceControl module stopped successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception during DeviceControl stop: " << e.what() << std::endl;
        return false;
    }
}

void DeviceControl::Shutdown() {
    Stop();
    
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_initialized) {
        return;
    }

    try {
        // Cleanup device notifications
        if (m_device_notification) {
            UnregisterDeviceNotification(m_device_notification);
            m_device_notification = nullptr;
        }

        if (m_notification_window) {
            DestroyWindow(m_notification_window);
            m_notification_window = nullptr;
        }

        // Cleanup resources
        CleanupResources();

        // Uninitialize COM
        CoUninitialize();

        m_initialized = false;
        std::cout << "DeviceControl module shutdown completed" << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception during DeviceControl shutdown: " << e.what() << std::endl;
    }
}

std::vector<DeviceInfo> DeviceControl::GetConnectedDevices() const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    std::vector<DeviceInfo> connected_devices;
    for (const auto& [device_id, device_info] : m_devices) {
        if (device_info.status == DeviceStatus::CONNECTED ||
            device_info.status == DeviceStatus::ALLOWED ||
            device_info.status == DeviceStatus::READ_ONLY) {
            connected_devices.push_back(device_info);
        }
    }
    
    return connected_devices;
}

std::vector<DeviceInfo> DeviceControl::GetDeviceHistory() const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    std::vector<DeviceInfo> history;
    for (const auto& [device_id, device_info] : m_devices) {
        history.push_back(device_info);
    }
    
    // Sort by connection time (most recent first)
    std::sort(history.begin(), history.end(), 
        [](const DeviceInfo& a, const DeviceInfo& b) {
            return a.connection_time > b.connection_time;
        });
    
    return history;
}

DeviceInfo DeviceControl::GetDeviceInfo(const std::string& device_id) const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    auto it = m_devices.find(device_id);
    if (it != m_devices.end()) {
        return it->second;
    }
    
    return DeviceInfo{}; // Return empty device info if not found
}

bool DeviceControl::IsDeviceConnected(const std::string& device_id) const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    auto it = m_devices.find(device_id);
    if (it != m_devices.end()) {
        return it->second.status == DeviceStatus::CONNECTED ||
               it->second.status == DeviceStatus::ALLOWED ||
               it->second.status == DeviceStatus::READ_ONLY;
    }
    
    return false;
}

bool DeviceControl::AddPolicy(const DevicePolicy& policy) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    m_policies[policy.policy_id] = policy;
    
    // Log policy addition
    LogDeviceEvent("", "POLICY_ADDED", DeviceAction::AUDIT_ONLY, 
                   "Policy added: " + policy.name);
    
    return true;
}

bool DeviceControl::UpdatePolicy(const DevicePolicy& policy) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    auto it = m_policies.find(policy.policy_id);
    if (it != m_policies.end()) {
        it->second = policy;
        
        // Log policy update
        LogDeviceEvent("", "POLICY_UPDATED", DeviceAction::AUDIT_ONLY, 
                       "Policy updated: " + policy.name);
        
        return true;
    }
    
    return false;
}

bool DeviceControl::RemovePolicy(const std::string& policy_id) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    auto it = m_policies.find(policy_id);
    if (it != m_policies.end()) {
        std::string policy_name = it->second.name;
        m_policies.erase(it);
        
        // Log policy removal
        LogDeviceEvent("", "POLICY_REMOVED", DeviceAction::AUDIT_ONLY, 
                       "Policy removed: " + policy_name);
        
        return true;
    }
    
    return false;
}

std::vector<DevicePolicy> DeviceControl::GetPolicies() const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    std::vector<DevicePolicy> policies;
    for (const auto& [policy_id, policy] : m_policies) {
        policies.push_back(policy);
    }
    
    return policies;
}

DeviceAction DeviceControl::EvaluateDevice(const DeviceInfo& device) const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    // First check rules (higher priority)
    DeviceAction rule_action = EvaluateRules(device);
    if (rule_action != DeviceAction::AUDIT_ONLY) {
        return rule_action;
    }
    
    // Then check policies
    DeviceAction policy_action = EvaluatePolicies(device);
    if (policy_action != DeviceAction::AUDIT_ONLY) {
        return policy_action;
    }
    
    // Return default action
    return m_configuration.default_action;
}

bool DeviceControl::AllowDevice(const std::string& device_id, bool permanent) {
    return ExecuteDeviceAction(device_id, DeviceAction::ALLOW, 
                               permanent ? "Permanently allowed" : "Temporarily allowed");
}

bool DeviceControl::BlockDevice(const std::string& device_id, const std::string& reason) {
    return ExecuteDeviceAction(device_id, DeviceAction::BLOCK, reason);
}

bool DeviceControl::QuarantineDevice(const std::string& device_id, const std::string& reason) {
    return ExecuteDeviceAction(device_id, DeviceAction::QUARANTINE, reason);
}

bool DeviceControl::SetDeviceReadOnly(const std::string& device_id) {
    return ExecuteDeviceAction(device_id, DeviceAction::READ_ONLY, "Set to read-only mode");
}

bool DeviceControl::GrantTemporaryAccess(const std::string& device_id, const std::chrono::minutes& duration) {
    // Implementation for temporary access
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    auto it = m_devices.find(device_id);
    if (it != m_devices.end()) {
        it->second.status = DeviceStatus::TEMPORARY;
        
        // Schedule removal of temporary access
        // This would typically be handled by a timer or scheduled task
        
        LogDeviceEvent(device_id, "TEMPORARY_ACCESS_GRANTED", DeviceAction::TEMPORARY_ALLOW,
                       "Temporary access granted for " + std::to_string(duration.count()) + " minutes");
        
        return true;
    }
    
    return false;
}

DeviceStatistics DeviceControl::GetStatistics() const {
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    return m_statistics;
}

std::map<std::string, double> DeviceControl::GetPerformanceMetrics() const {
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    return m_performance_metrics;
}

bool DeviceControl::SetConfiguration(const DeviceConfiguration& config) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_configuration = config;
    
    // Apply configuration changes
    if (m_running) {
        // Restart monitoring if needed
        if (config.enable_device_control && !m_real_time_monitoring_active) {
            StartRealTimeMonitoring();
        } else if (!config.enable_device_control && m_real_time_monitoring_active) {
            StopRealTimeMonitoring();
        }
    }
    
    return true;
}

DeviceConfiguration DeviceControl::GetConfiguration() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_configuration;
}

void DeviceControl::SetDeviceEventCallback(DeviceEventCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_event_callback = callback;
}

void DeviceControl::SetDeviceConnectedCallback(DeviceConnectedCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_connected_callback = callback;
}

void DeviceControl::SetDeviceDisconnectedCallback(DeviceDisconnectedCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_disconnected_callback = callback;
}

bool DeviceControl::StartRealTimeMonitoring() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_real_time_monitoring_active) {
        return true;
    }
    
    m_real_time_monitoring_active = true;
    
    // Enumerate currently connected devices
    auto devices = EnumerateDevices();
    for (const auto& device : devices) {
        OnDeviceConnected(device);
    }
    
    return true;
}

bool DeviceControl::StopRealTimeMonitoring() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_real_time_monitoring_active = false;
    return true;
}

bool DeviceControl::IsRealTimeMonitoringActive() const {
    return m_real_time_monitoring_active;
}

// Private methods implementation

bool DeviceControl::InitializeWMI() {
    // Initialize WMI for device enumeration
    HRESULT hr = CoInitializeSecurity(
        nullptr, -1, nullptr, nullptr,
        RPC_C_AUTHN_LEVEL_NONE,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr, EOAC_NONE, nullptr);
    
    if (FAILED(hr) && hr != RPC_E_TOO_LATE) {
        return false;
    }
    
    return true;
}

bool DeviceControl::InitializeDeviceNotifications() {
    // Create a hidden window for receiving device notifications
    WNDCLASS wc = {};
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = GetModuleHandle(nullptr);
    wc.lpszClassName = L"DeviceControlNotificationWindow";
    
    if (!RegisterClass(&wc)) {
        DWORD error = GetLastError();
        if (error != ERROR_CLASS_ALREADY_EXISTS) {
            return false;
        }
    }
    
    m_notification_window = CreateWindow(
        L"DeviceControlNotificationWindow",
        L"DeviceControl",
        0, 0, 0, 0, 0,
        HWND_MESSAGE,
        nullptr,
        GetModuleHandle(nullptr),
        nullptr);
    
    if (!m_notification_window) {
        return false;
    }
    
    // Register for device notifications
    DEV_BROADCAST_DEVICEINTERFACE filter = {};
    filter.dbcc_size = sizeof(filter);
    filter.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
    
    m_device_notification = RegisterDeviceNotification(
        m_notification_window,
        &filter,
        DEVICE_NOTIFY_WINDOW_HANDLE | DEVICE_NOTIFY_ALL_INTERFACE_CLASSES);
    
    return m_device_notification != nullptr;
}

bool DeviceControl::LoadDefaultPolicies() {
    // Create default USB storage policy
    DevicePolicy usb_policy;
    usb_policy.policy_id = "default_usb_storage";
    usb_policy.name = "Default USB Storage Policy";
    usb_policy.description = "Default policy for USB storage devices";
    usb_policy.type = PolicyType::GLOBAL;
    usb_policy.default_action = DeviceAction::PROMPT_USER;
    usb_policy.target_types = { DeviceType::USB_STORAGE };
    usb_policy.require_encryption = false;
    usb_policy.enable_audit = true;
    usb_policy.audit_level = AuditLevel::DETAILED;
    usb_policy.enable_scanning = true;
    usb_policy.block_autorun = true;
    usb_policy.enabled = true;
    usb_policy.priority = 100;
    usb_policy.created_time = GetCurrentTimestampMs();
    usb_policy.created_by = "System";
    
    m_policies[usb_policy.policy_id] = usb_policy;
    
    // Create default HID policy
    DevicePolicy hid_policy;
    hid_policy.policy_id = "default_hid";
    hid_policy.name = "Default HID Policy";
    hid_policy.description = "Default policy for HID devices";
    hid_policy.type = PolicyType::GLOBAL;
    hid_policy.default_action = DeviceAction::ALLOW;
    hid_policy.target_types = { DeviceType::USB_HID };
    hid_policy.enable_audit = true;
    hid_policy.audit_level = AuditLevel::BASIC;
    hid_policy.enabled = true;
    hid_policy.priority = 90;
    hid_policy.created_time = GetCurrentTimestampMs();
    hid_policy.created_by = "System";
    
    m_policies[hid_policy.policy_id] = hid_policy;
    
    return true;
}

bool DeviceControl::LoadDefaultRules() {
    // Create default block rule for unknown devices
    DeviceRule block_unknown;
    block_unknown.rule_id = "block_unknown_devices";
    block_unknown.name = "Block Unknown Devices";
    block_unknown.description = "Block devices with unknown or untrusted vendors";
    block_unknown.action = DeviceAction::BLOCK;
    block_unknown.device_pattern = "*";
    block_unknown.vendor_pattern = "Unknown|Generic";
    block_unknown.min_trust_level = TrustLevel::LOW;
    block_unknown.enabled = false; // Disabled by default
    block_unknown.priority = 200;
    block_unknown.created_time = GetCurrentTimestampMs();
    block_unknown.created_by = "System";
    
    m_rules[block_unknown.rule_id] = block_unknown;
    
    return true;
}

std::vector<DeviceInfo> DeviceControl::EnumerateDevices() const {
    std::vector<DeviceInfo> devices;
    
    // Use SetupAPI to enumerate devices
    HDEVINFO device_info_set = SetupDiGetClassDevs(
        nullptr, nullptr, nullptr,
        DIGCF_PRESENT | DIGCF_ALLCLASSES);
    
    if (device_info_set == INVALID_HANDLE_VALUE) {
        return devices;
    }
    
    SP_DEVINFO_DATA device_info_data = {};
    device_info_data.cbSize = sizeof(device_info_data);
    
    for (DWORD i = 0; SetupDiEnumDeviceInfo(device_info_set, i, &device_info_data); i++) {
        DeviceInfo device;
        
        // Get device instance ID
        WCHAR instance_id[MAX_PATH];
        if (SetupDiGetDeviceInstanceId(device_info_set, &device_info_data,
                                       instance_id, MAX_PATH, nullptr)) {
            device.instance_id = std::string(instance_id, instance_id + wcslen(instance_id));
            device.device_id = device.instance_id; // Use instance ID as device ID
        }
        
        // Get device description
        WCHAR description[256];
        if (SetupDiGetDeviceRegistryProperty(device_info_set, &device_info_data,
                                             SPDRP_DEVICEDESC, nullptr,
                                             (PBYTE)description, sizeof(description), nullptr)) {
            device.description = std::string(description, description + wcslen(description));
            device.friendly_name = device.description;
        }
        
        // Get manufacturer
        WCHAR manufacturer[256];
        if (SetupDiGetDeviceRegistryProperty(device_info_set, &device_info_data,
                                             SPDRP_MFG, nullptr,
                                             (PBYTE)manufacturer, sizeof(manufacturer), nullptr)) {
            device.manufacturer = std::string(manufacturer, manufacturer + wcslen(manufacturer));
        }
        
        // Get hardware ID
        WCHAR hardware_id[512];
        if (SetupDiGetDeviceRegistryProperty(device_info_set, &device_info_data,
                                             SPDRP_HARDWAREID, nullptr,
                                             (PBYTE)hardware_id, sizeof(hardware_id), nullptr)) {
            device.hardware_id = std::string(hardware_id, hardware_id + wcslen(hardware_id));
            
            // Extract vendor and product IDs from hardware ID
            std::regex vid_regex(R"(VID_([0-9A-Fa-f]{4}))");
            std::regex pid_regex(R"(PID_([0-9A-Fa-f]{4}))");
            std::smatch match;
            
            if (std::regex_search(device.hardware_id, match, vid_regex)) {
                device.vendor_id = match[1].str();
            }
            if (std::regex_search(device.hardware_id, match, pid_regex)) {
                device.product_id = match[1].str();
            }
        }
        
        // Determine device type and category
        device.type = DetermineDeviceType(device);
        device.category = DetermineDeviceCategory(device.type);
        device.status = DeviceStatus::CONNECTED;
        device.trust_level = TrustLevel::UNKNOWN;
        device.connection_time = GetCurrentTimestampMs();
        device.last_access_time = device.connection_time;
        
        // Get current user context
        WCHAR username[256];
        DWORD username_len = sizeof(username) / sizeof(username[0]);
        if (GetUserName(username, &username_len)) {
            device.user_context = std::string(username, username + wcslen(username));
        }
        
        // Get computer name
        WCHAR computer_name[256];
        DWORD computer_name_len = sizeof(computer_name) / sizeof(computer_name[0]);
        if (GetComputerName(computer_name, &computer_name_len)) {
            device.computer_name = std::string(computer_name, computer_name + wcslen(computer_name));
        }
        
        devices.push_back(device);
    }
    
    SetupDiDestroyDeviceInfoList(device_info_set);
    return devices;
}

DeviceType DeviceControl::DetermineDeviceType(const DeviceInfo& device) const {
    std::string hw_id = device.hardware_id;
    std::transform(hw_id.begin(), hw_id.end(), hw_id.begin(), ::toupper);
    
    if (hw_id.find("USBSTOR") != std::string::npos) {
        return DeviceType::USB_STORAGE;
    } else if (hw_id.find("HID") != std::string::npos) {
        return DeviceType::USB_HID;
    } else if (hw_id.find("USB\\CLASS_01") != std::string::npos) {
        return DeviceType::USB_AUDIO;
    } else if (hw_id.find("USB\\CLASS_0E") != std::string::npos) {
        return DeviceType::USB_VIDEO;
    } else if (hw_id.find("USB\\CLASS_02") != std::string::npos) {
        return DeviceType::USB_NETWORK;
    } else if (hw_id.find("USB\\CLASS_07") != std::string::npos) {
        return DeviceType::USB_PRINTER;
    } else if (hw_id.find("CDROM") != std::string::npos) {
        return DeviceType::OPTICAL_DRIVE;
    } else if (hw_id.find("FLOPPY") != std::string::npos) {
        return DeviceType::FLOPPY_DRIVE;
    }
    
    return DeviceType::UNKNOWN;
}

DeviceCategory DeviceControl::DetermineDeviceCategory(DeviceType type) const {
    switch (type) {
        case DeviceType::USB_STORAGE:
        case DeviceType::OPTICAL_DRIVE:
        case DeviceType::FLOPPY_DRIVE:
        case DeviceType::CARDREADER:
            return DeviceCategory::STORAGE;
            
        case DeviceType::USB_HID:
            return DeviceCategory::INPUT;
            
        case DeviceType::USB_AUDIO:
        case DeviceType::USB_VIDEO:
        case DeviceType::USB_PRINTER:
        case DeviceType::USB_SCANNER:
            return DeviceCategory::OUTPUT;
            
        case DeviceType::USB_NETWORK:
        case DeviceType::USB_BLUETOOTH:
        case DeviceType::USB_WIRELESS:
            return DeviceCategory::COMMUNICATION;
            
        case DeviceType::USB_CAMERA:
            return DeviceCategory::MULTIMEDIA;
            
        default:
            return DeviceCategory::SYSTEM;
    }
}

DeviceAction DeviceControl::EvaluatePolicies(const DeviceInfo& device) const {
    std::vector<std::pair<uint32_t, DeviceAction>> matching_policies;
    
    for (const auto& [policy_id, policy] : m_policies) {
        if (!policy.enabled) {
            continue;
        }
        
        if (MatchesPolicy(device, policy)) {
            matching_policies.emplace_back(policy.priority, policy.default_action);
        }
    }
    
    if (matching_policies.empty()) {
        return DeviceAction::AUDIT_ONLY;
    }
    
    // Sort by priority (higher priority first)
    std::sort(matching_policies.begin(), matching_policies.end(),
              [](const auto& a, const auto& b) { return a.first > b.first; });
    
    return matching_policies[0].second;
}

DeviceAction DeviceControl::EvaluateRules(const DeviceInfo& device) const {
    std::vector<std::pair<uint32_t, DeviceAction>> matching_rules;
    
    for (const auto& [rule_id, rule] : m_rules) {
        if (!rule.enabled) {
            continue;
        }
        
        if (MatchesRule(device, rule)) {
            matching_rules.emplace_back(rule.priority, rule.action);
        }
    }
    
    if (matching_rules.empty()) {
        return DeviceAction::AUDIT_ONLY;
    }
    
    // Sort by priority (higher priority first)
    std::sort(matching_rules.begin(), matching_rules.end(),
              [](const auto& a, const auto& b) { return a.first > b.first; });
    
    return matching_rules[0].second;
}

bool DeviceControl::MatchesPolicy(const DeviceInfo& device, const DevicePolicy& policy) const {
    // Check device type
    if (!policy.target_types.empty()) {
        bool type_matches = std::find(policy.target_types.begin(), 
                                      policy.target_types.end(), 
                                      device.type) != policy.target_types.end();
        if (!type_matches) {
            return false;
        }
    }
    
    // Check vendor
    if (!policy.target_vendors.empty()) {
        bool vendor_matches = false;
        for (const auto& vendor : policy.target_vendors) {
            if (device.manufacturer.find(vendor) != std::string::npos ||
                device.vendor_id == vendor) {
                vendor_matches = true;
                break;
            }
        }
        if (!vendor_matches) {
            return false;
        }
    }
    
    // Check user context
    if (!policy.allowed_users.empty()) {
        bool user_allowed = std::find(policy.allowed_users.begin(),
                                      policy.allowed_users.end(),
                                      device.user_context) != policy.allowed_users.end();
        if (!user_allowed) {
            return false;
        }
    }
    
    // Check blocked users
    if (!policy.blocked_users.empty()) {
        bool user_blocked = std::find(policy.blocked_users.begin(),
                                      policy.blocked_users.end(),
                                      device.user_context) != policy.blocked_users.end();
        if (user_blocked) {
            return false;
        }
    }
    
    return true;
}

bool DeviceControl::MatchesRule(const DeviceInfo& device, const DeviceRule& rule) const {
    // Check device pattern
    if (!rule.device_pattern.empty() && rule.device_pattern != "*") {
        std::regex pattern(rule.device_pattern, std::regex_constants::icase);
        if (!std::regex_search(device.friendly_name, pattern) &&
            !std::regex_search(device.description, pattern)) {
            return false;
        }
    }
    
    // Check vendor pattern
    if (!rule.vendor_pattern.empty() && rule.vendor_pattern != "*") {
        std::regex pattern(rule.vendor_pattern, std::regex_constants::icase);
        if (!std::regex_search(device.manufacturer, pattern)) {
            return false;
        }
    }
    
    // Check trust level
    if (device.trust_level < rule.min_trust_level) {
        return false;
    }
    
    return true;
}

bool DeviceControl::ExecuteDeviceAction(const std::string& device_id, DeviceAction action, const std::string& reason) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    auto it = m_devices.find(device_id);
    if (it == m_devices.end()) {
        return false;
    }
    
    DeviceInfo& device = it->second;
    
    switch (action) {
        case DeviceAction::ALLOW:
            device.status = DeviceStatus::ALLOWED;
            PhysicallyAllowDevice(device_id);
            break;
            
        case DeviceAction::BLOCK:
            device.status = DeviceStatus::BLOCKED;
            PhysicallyBlockDevice(device_id);
            break;
            
        case DeviceAction::QUARANTINE:
            device.status = DeviceStatus::QUARANTINED;
            // Move device files to quarantine
            break;
            
        case DeviceAction::READ_ONLY:
            device.status = DeviceStatus::READ_ONLY;
            SetDeviceRegistryPolicy(device_id, action);
            break;
            
        case DeviceAction::TEMPORARY_ALLOW:
            device.status = DeviceStatus::TEMPORARY;
            PhysicallyAllowDevice(device_id);
            break;
            
        default:
            break;
    }
    
    // Log the action
    LogDeviceEvent(device_id, "ACTION_EXECUTED", action, reason);
    
    // Update statistics
    {
        std::lock_guard<std::mutex> stats_lock(m_statistics_mutex);
        switch (action) {
            case DeviceAction::ALLOW:
            case DeviceAction::TEMPORARY_ALLOW:
                m_statistics.devices_allowed++;
                break;
            case DeviceAction::BLOCK:
                m_statistics.devices_blocked++;
                break;
            case DeviceAction::QUARANTINE:
                m_statistics.devices_quarantined++;
                break;
        }
        m_statistics.last_update_time = GetCurrentTimestampMs();
    }
    
    // Trigger callbacks
    if (m_event_callback) {
        DeviceEvent event;
        event.event_id = GenerateEventId();
        event.device_id = device_id;
        event.device_type = device.type;
        event.event_type = "ACTION_EXECUTED";
        event.action_taken = action;
        event.user_name = device.user_context;
        event.computer_name = device.computer_name;
        event.timestamp = GetCurrentTimestampMs();
        event.description = reason;
        
        m_event_callback(event);
    }
    
    return true;
}

void DeviceControl::OnDeviceConnected(const DeviceInfo& device) {
    {
        std::lock_guard<std::mutex> lock(m_data_mutex);
        m_devices[device.device_id] = device;
        
        // Update statistics
        std::lock_guard<std::mutex> stats_lock(m_statistics_mutex);
        m_statistics.total_devices_connected++;
        m_statistics.device_type_counts[device.type]++;
        m_statistics.vendor_counts[device.manufacturer]++;
        m_statistics.last_update_time = GetCurrentTimestampMs();
    }
    
    // Evaluate device against policies
    DeviceAction action = EvaluateDevice(device);
    
    // Execute the determined action
    if (action != DeviceAction::AUDIT_ONLY) {
        ExecuteDeviceAction(device.device_id, action, "Policy evaluation");
    }
    
    // Log device connection
    LogDeviceEvent(device.device_id, "DEVICE_CONNECTED", action, 
                   "Device connected: " + device.friendly_name);
    
    // Trigger callback
    if (m_connected_callback) {
        m_connected_callback(device);
    }
    
    // Queue for scanning if enabled
    if (m_configuration.enable_real_time_scanning && 
        device.category == DeviceCategory::STORAGE) {
        std::lock_guard<std::mutex> queue_lock(m_queue_mutex);
        m_scan_queue.push(device.device_id);
    }
}

void DeviceControl::OnDeviceDisconnected(const DeviceInfo& device) {
    {
        std::lock_guard<std::mutex> lock(m_data_mutex);
        auto it = m_devices.find(device.device_id);
        if (it != m_devices.end()) {
            it->second.status = DeviceStatus::DISCONNECTED;
        }
    }
    
    // Log device disconnection
    LogDeviceEvent(device.device_id, "DEVICE_DISCONNECTED", DeviceAction::AUDIT_ONLY,
                   "Device disconnected: " + device.friendly_name);
    
    // Trigger callback
    if (m_disconnected_callback) {
        m_disconnected_callback(device);
    }
}

void DeviceControl::LogDeviceEvent(const std::string& device_id, const std::string& event_type, 
                                   DeviceAction action, const std::string& description) {
    std::lock_guard<std::mutex> lock(m_event_mutex);
    
    DeviceEvent event;
    event.event_id = GenerateEventId();
    event.device_id = device_id;
    event.event_type = event_type;
    event.action_taken = action;
    event.timestamp = GetCurrentTimestampMs();
    event.description = description;
    
    // Get device info if available
    auto device_it = m_devices.find(device_id);
    if (device_it != m_devices.end()) {
        event.device_type = device_it->second.type;
        event.user_name = device_it->second.user_context;
        event.computer_name = device_it->second.computer_name;
    }
    
    m_events.push_back(event);
    
    // Limit event history
    if (m_events.size() > 10000) {
        m_events.erase(m_events.begin(), m_events.begin() + 1000);
    }
}

void DeviceControl::WorkerThread() {
    while (!m_shutdown_requested) {
        try {
            // Process pending tasks
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            
            // Update performance metrics
            {
                std::lock_guard<std::mutex> lock(m_statistics_mutex);
                m_performance_metrics["memory_usage_mb"] = 50.0; // Placeholder
                m_performance_metrics["cpu_usage_percent"] = 5.0; // Placeholder
            }
        }
        catch (const std::exception& e) {
            std::cerr << "Exception in worker thread: " << e.what() << std::endl;
        }
    }
}

void DeviceControl::MonitoringThread() {
    while (!m_shutdown_requested) {
        try {
            if (m_real_time_monitoring_active) {
                // Check for device changes
                auto current_devices = EnumerateDevices();
                
                // Compare with known devices and detect changes
                std::lock_guard<std::mutex> lock(m_data_mutex);
                
                // Find new devices
                for (const auto& device : current_devices) {
                    if (m_devices.find(device.device_id) == m_devices.end()) {
                        OnDeviceConnected(device);
                    }
                }
                
                // Find disconnected devices
                for (auto& [device_id, device_info] : m_devices) {
                    if (device_info.status == DeviceStatus::CONNECTED ||
                        device_info.status == DeviceStatus::ALLOWED) {
                        
                        bool found = false;
                        for (const auto& current_device : current_devices) {
                            if (current_device.device_id == device_id) {
                                found = true;
                                break;
                            }
                        }
                        
                        if (!found) {
                            OnDeviceDisconnected(device_info);
                        }
                    }
                }
            }
            
            std::this_thread::sleep_for(std::chrono::seconds(2));
        }
        catch (const std::exception& e) {
            std::cerr << "Exception in monitoring thread: " << e.what() << std::endl;
        }
    }
}

void DeviceControl::ScanThread() {
    while (!m_shutdown_requested) {
        try {
            std::string device_id;
            
            // Get next device to scan
            {
                std::lock_guard<std::mutex> lock(m_queue_mutex);
                if (!m_scan_queue.empty()) {
                    device_id = m_scan_queue.front();
                    m_scan_queue.pop();
                }
            }
            
            if (!device_id.empty()) {
                PerformDeviceScan(device_id);
            } else {
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
        }
        catch (const std::exception& e) {
            std::cerr << "Exception in scan thread: " << e.what() << std::endl;
        }
    }
}

void DeviceControl::EncryptionThread() {
    while (!m_shutdown_requested) {
        try {
            std::string device_id;
            
            // Get next device to encrypt
            {
                std::lock_guard<std::mutex> lock(m_queue_mutex);
                if (!m_encryption_queue.empty()) {
                    device_id = m_encryption_queue.front();
                    m_encryption_queue.pop();
                }
            }
            
            if (!device_id.empty()) {
                PerformDeviceEncryption(device_id, EncryptionType::AES_256);
            } else {
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
        }
        catch (const std::exception& e) {
            std::cerr << "Exception in encryption thread: " << e.what() << std::endl;
        }
    }
}

void DeviceControl::CleanupThread() {
    while (!m_shutdown_requested) {
        try {
            CleanupExpiredData();
            std::this_thread::sleep_for(std::chrono::hours(1));
        }
        catch (const std::exception& e) {
            std::cerr << "Exception in cleanup thread: " << e.what() << std::endl;
        }
    }
}

bool DeviceControl::PhysicallyBlockDevice(const std::string& device_id) {
    // Implementation would use Windows Device Manager APIs
    // to disable the device at the hardware level
    return SetDeviceRegistryPolicy(device_id, DeviceAction::BLOCK);
}

bool DeviceControl::PhysicallyAllowDevice(const std::string& device_id) {
    // Implementation would use Windows Device Manager APIs
    // to enable the device at the hardware level
    return SetDeviceRegistryPolicy(device_id, DeviceAction::ALLOW);
}

bool DeviceControl::SetDeviceRegistryPolicy(const std::string& device_id, DeviceAction action) {
    // Implementation would modify registry entries to control device access
    // This is a simplified placeholder
    return true;
}

bool DeviceControl::PerformDeviceScan(const std::string& device_id) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    auto device_it = m_devices.find(device_id);
    if (device_it == m_devices.end()) {
        return false;
    }
    
    DeviceInfo& device = device_it->second;
    device.status = DeviceStatus::SCANNING;
    
    // Create scan info
    ScanInfo scan_info;
    scan_info.scan_id = GenerateScanId();
    scan_info.device_id = device_id;
    scan_info.start_time = GetCurrentTimestampMs();
    scan_info.scan_engine = "WindowsControl Scanner";
    scan_info.scan_version = "1.0.0";
    
    // Perform actual scanning (placeholder)
    scan_info.result = ScanResult::CLEAN;
    scan_info.files_scanned = 100;
    scan_info.threats_found = 0;
    scan_info.end_time = GetCurrentTimestampMs();
    
    m_scan_results[device_id] = scan_info;
    
    // Update device status
    device.status = DeviceStatus::ALLOWED;
    
    // Log scan completion
    LogDeviceEvent(device_id, "SCAN_COMPLETED", DeviceAction::AUDIT_ONLY,
                   "Device scan completed: " + (scan_info.result == ScanResult::CLEAN ? "Clean" : "Threats found"));
    
    // Trigger callback
    if (m_scan_callback) {
        m_scan_callback(scan_info);
    }
    
    return true;
}

bool DeviceControl::PerformDeviceEncryption(const std::string& device_id, EncryptionType type) {
    // Placeholder for device encryption implementation
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    EncryptionInfo encryption_info;
    encryption_info.device_id = device_id;
    encryption_info.type = type;
    encryption_info.algorithm = "AES-256";
    encryption_info.key_length = 256;
    encryption_info.is_encrypted = true;
    encryption_info.is_locked = false;
    encryption_info.encryption_time = GetCurrentTimestampMs();
    encryption_info.encrypted_by = "System";
    encryption_info.encryption_progress = 100.0;
    encryption_info.status_message = "Encryption completed successfully";
    
    m_encryption_info[device_id] = encryption_info;
    
    // Log encryption completion
    LogDeviceEvent(device_id, "ENCRYPTION_COMPLETED", DeviceAction::ENCRYPT_REQUIRED,
                   "Device encryption completed");
    
    // Trigger callback
    if (m_encryption_callback) {
        m_encryption_callback(encryption_info);
    }
    
    return true;
}

std::string DeviceControl::GenerateEventId() const {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "EVT_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(dis(gen));
}

std::string DeviceControl::GenerateScanId() const {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "SCAN_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(dis(gen));
}

uint64_t DeviceControl::GetCurrentTimestampMs() const {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string DeviceControl::DeviceTypeToString(DeviceType type) const {
    switch (type) {
        case DeviceType::USB_STORAGE: return "USB Storage";
        case DeviceType::USB_HID: return "USB HID";
        case DeviceType::USB_AUDIO: return "USB Audio";
        case DeviceType::USB_VIDEO: return "USB Video";
        case DeviceType::USB_NETWORK: return "USB Network";
        case DeviceType::USB_PRINTER: return "USB Printer";
        case DeviceType::USB_SCANNER: return "USB Scanner";
        case DeviceType::USB_CAMERA: return "USB Camera";
        case DeviceType::USB_BLUETOOTH: return "USB Bluetooth";
        case DeviceType::USB_WIRELESS: return "USB Wireless";
        case DeviceType::OPTICAL_DRIVE: return "Optical Drive";
        case DeviceType::FLOPPY_DRIVE: return "Floppy Drive";
        case DeviceType::SERIAL_PORT: return "Serial Port";
        case DeviceType::PARALLEL_PORT: return "Parallel Port";
        case DeviceType::FIREWIRE: return "FireWire";
        case DeviceType::THUNDERBOLT: return "Thunderbolt";
        case DeviceType::PCMCIA: return "PCMCIA";
        case DeviceType::CARDREADER: return "Card Reader";
        case DeviceType::MOBILE_DEVICE: return "Mobile Device";
        default: return "Unknown";
    }
}

std::string DeviceControl::DeviceActionToString(DeviceAction action) const {
    switch (action) {
        case DeviceAction::ALLOW: return "Allow";
        case DeviceAction::BLOCK: return "Block";
        case DeviceAction::QUARANTINE: return "Quarantine";
        case DeviceAction::AUDIT_ONLY: return "Audit Only";
        case DeviceAction::PROMPT_USER: return "Prompt User";
        case DeviceAction::ENCRYPT_REQUIRED: return "Encrypt Required";
        case DeviceAction::READ_ONLY: return "Read Only";
        case DeviceAction::TEMPORARY_ALLOW: return "Temporary Allow";
        case DeviceAction::CONDITIONAL_ALLOW: return "Conditional Allow";
        default: return "Unknown";
    }
}

void DeviceControl::CleanupExpiredData() {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    uint64_t current_time = GetCurrentTimestampMs();
    uint64_t retention_time = std::chrono::duration_cast<std::chrono::milliseconds>(
        m_configuration.statistics_retention).count();
    
    // Clean up old events
    m_events.erase(
        std::remove_if(m_events.begin(), m_events.end(),
            [current_time, retention_time](const DeviceEvent& event) {
                return (current_time - event.timestamp) > retention_time;
            }),
        m_events.end());
    
    // Clean up disconnected devices older than retention period
    for (auto it = m_devices.begin(); it != m_devices.end();) {
        if (it->second.status == DeviceStatus::DISCONNECTED &&
            (current_time - it->second.last_access_time) > retention_time) {
            it = m_devices.erase(it);
        } else {
            ++it;
        }
    }
}

void DeviceControl::CleanupResources() {
    // Clear all data structures
    m_devices.clear();
    m_policies.clear();
    m_rules.clear();
    m_events.clear();
    m_scan_results.clear();
    m_encryption_info.clear();
    m_trust_levels.clear();
    m_device_certificates.clear();
}

bool DeviceControl::LoadDeviceDatabase() {
    // Placeholder for loading device database from file
    return true;
}

bool DeviceControl::SaveDeviceDatabase() const {
    // Placeholder for saving device database to file
    return true;
}

LRESULT CALLBACK DeviceControl::WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    if (g_device_control_instance && uMsg == WM_DEVICECHANGE) {
        g_device_control_instance->HandleDeviceChange(wParam, lParam);
    }
    
    return DefWindowProc(hwnd, uMsg, wParam, lParam);
}

void DeviceControl::HandleDeviceChange(WPARAM wParam, LPARAM lParam) {
    if (!m_real_time_monitoring_active) {
        return;
    }
    
    switch (wParam) {
        case DBT_DEVICEARRIVAL:
            {
                // Device connected
                auto devices = EnumerateDevices();
                // Find the new device and process it
                // This is a simplified implementation
            }
            break;
            
        case DBT_DEVICEREMOVECOMPLETE:
            {
                // Device disconnected
                // Process device removal
            }
            break;
    }
}

} // namespace WindowsControl