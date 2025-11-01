/*
 * WindowsControl Security Suite - Device Control Header
 * Advanced USB and external device management and security
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#pragma once

#include <windows.h>
#include <setupapi.h>
#include <devguid.h>
#include <dbt.h>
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

#pragma comment(lib, "setupapi.lib")

namespace WindowsControl {

// Forward declarations
class DeviceControl;

// Enumerations
enum class DeviceType {
    USB_STORAGE,
    USB_HID,
    USB_AUDIO,
    USB_VIDEO,
    USB_NETWORK,
    USB_PRINTER,
    USB_SCANNER,
    USB_CAMERA,
    USB_BLUETOOTH,
    USB_WIRELESS,
    OPTICAL_DRIVE,
    FLOPPY_DRIVE,
    SERIAL_PORT,
    PARALLEL_PORT,
    FIREWIRE,
    THUNDERBOLT,
    PCMCIA,
    CARDREADER,
    MOBILE_DEVICE,
    UNKNOWN
};

enum class DeviceAction {
    ALLOW,
    BLOCK,
    QUARANTINE,
    AUDIT_ONLY,
    PROMPT_USER,
    ENCRYPT_REQUIRED,
    READ_ONLY,
    TEMPORARY_ALLOW,
    CONDITIONAL_ALLOW
};

enum class DeviceStatus {
    CONNECTED,
    DISCONNECTED,
    BLOCKED,
    QUARANTINED,
    ALLOWED,
    PENDING_APPROVAL,
    SCANNING,
    ENCRYPTED,
    READ_ONLY,
    TEMPORARY
};

enum class TrustLevel {
    UNKNOWN,
    UNTRUSTED,
    LOW,
    MEDIUM,
    HIGH,
    TRUSTED,
    CORPORATE,
    SYSTEM
};

enum class DeviceCategory {
    STORAGE,
    INPUT,
    OUTPUT,
    COMMUNICATION,
    MULTIMEDIA,
    SECURITY,
    SYSTEM,
    CUSTOM
};

enum class PolicyType {
    GLOBAL,
    USER_SPECIFIC,
    GROUP_SPECIFIC,
    DEVICE_SPECIFIC,
    TIME_BASED,
    LOCATION_BASED,
    APPLICATION_BASED,
    CONDITIONAL
};

enum class EncryptionType {
    NONE,
    BITLOCKER,
    AES_256,
    CUSTOM,
    HARDWARE_BASED
};

enum class ScanResult {
    CLEAN,
    INFECTED,
    SUSPICIOUS,
    UNKNOWN,
    ENCRYPTED,
    CORRUPTED,
    SCANNING,
    FAILED
};

enum class NotificationType {
    DEVICE_CONNECTED,
    DEVICE_BLOCKED,
    POLICY_VIOLATION,
    MALWARE_DETECTED,
    ENCRYPTION_REQUIRED,
    APPROVAL_REQUIRED,
    DEVICE_REMOVED,
    SCAN_COMPLETED
};

enum class AuditLevel {
    NONE,
    BASIC,
    DETAILED,
    FULL,
    FORENSIC
};

// Structures
struct DeviceInfo {
    std::string device_id;
    std::string instance_id;
    std::string hardware_id;
    std::string vendor_id;
    std::string product_id;
    std::string serial_number;
    std::string friendly_name;
    std::string manufacturer;
    std::string description;
    DeviceType type;
    DeviceCategory category;
    DeviceStatus status;
    TrustLevel trust_level;
    uint64_t capacity_bytes;
    std::string file_system;
    std::string drive_letter;
    std::string mount_point;
    uint64_t connection_time;
    uint64_t last_access_time;
    std::string user_context;
    std::string computer_name;
    std::map<std::string, std::string> properties;
    std::vector<std::string> interfaces;
    bool is_removable;
    bool is_encrypted;
    bool is_bootable;
    bool has_autorun;
    std::string firmware_version;
    std::string driver_version;
    std::string certificate_thumbprint;
};

struct DevicePolicy {
    std::string policy_id;
    std::string name;
    std::string description;
    PolicyType type;
    DeviceAction default_action;
    std::vector<DeviceType> target_types;
    std::vector<std::string> target_vendors;
    std::vector<std::string> target_products;
    std::vector<std::string> allowed_users;
    std::vector<std::string> allowed_groups;
    std::vector<std::string> blocked_users;
    std::vector<std::string> blocked_groups;
    std::map<std::string, DeviceAction> device_actions;
    bool require_encryption;
    EncryptionType encryption_type;
    bool require_authentication;
    bool enable_audit;
    AuditLevel audit_level;
    bool enable_scanning;
    bool block_autorun;
    bool read_only_mode;
    uint32_t max_file_size_mb;
    std::vector<std::string> allowed_file_types;
    std::vector<std::string> blocked_file_types;
    std::chrono::minutes session_timeout;
    std::chrono::hours temporary_access_duration;
    bool enabled;
    uint32_t priority;
    uint64_t created_time;
    uint64_t modified_time;
    std::string created_by;
    std::string modified_by;
    std::map<std::string, std::string> conditions;
};

struct DeviceRule {
    std::string rule_id;
    std::string name;
    std::string description;
    DeviceAction action;
    std::string device_pattern;
    std::string vendor_pattern;
    std::string product_pattern;
    std::string serial_pattern;
    TrustLevel min_trust_level;
    bool match_all_criteria;
    bool enabled;
    uint32_t priority;
    uint64_t created_time;
    std::string created_by;
    uint32_t match_count;
    uint64_t last_matched;
};

struct DeviceEvent {
    std::string event_id;
    std::string device_id;
    DeviceType device_type;
    std::string event_type;
    DeviceAction action_taken;
    std::string user_name;
    std::string computer_name;
    uint64_t timestamp;
    std::string description;
    std::map<std::string, std::string> details;
    bool is_security_event;
    std::string policy_id;
    std::string rule_id;
};

struct ScanInfo {
    std::string scan_id;
    std::string device_id;
    ScanResult result;
    uint64_t start_time;
    uint64_t end_time;
    uint32_t files_scanned;
    uint32_t threats_found;
    std::vector<std::string> threat_names;
    std::string scan_engine;
    std::string scan_version;
    std::map<std::string, std::string> scan_details;
};

struct EncryptionInfo {
    std::string device_id;
    EncryptionType type;
    std::string algorithm;
    uint32_t key_length;
    bool is_encrypted;
    bool is_locked;
    std::string certificate_thumbprint;
    uint64_t encryption_time;
    std::string encrypted_by;
    double encryption_progress;
    std::string status_message;
};

struct DeviceStatistics {
    uint32_t total_devices_connected;
    uint32_t devices_allowed;
    uint32_t devices_blocked;
    uint32_t devices_quarantined;
    uint32_t devices_scanning;
    uint32_t malware_detections;
    uint32_t policy_violations;
    uint32_t encryption_requests;
    uint32_t authentication_failures;
    uint64_t total_data_transferred;
    uint64_t last_update_time;
    std::map<DeviceType, uint32_t> device_type_counts;
    std::map<std::string, uint32_t> vendor_counts;
    std::map<DeviceAction, uint32_t> action_counts;
};

struct DeviceConfiguration {
    bool enable_device_control;
    bool enable_usb_storage;
    bool enable_usb_hid;
    bool enable_optical_drives;
    bool enable_bluetooth;
    bool enable_wireless;
    bool enable_mobile_devices;
    DeviceAction default_action;
    bool require_admin_approval;
    bool enable_user_notifications;
    bool enable_audit_logging;
    AuditLevel default_audit_level;
    bool enable_real_time_scanning;
    bool enable_encryption_enforcement;
    EncryptionType default_encryption;
    bool block_autorun_globally;
    bool enable_device_whitelisting;
    bool enable_certificate_validation;
    std::chrono::minutes scan_timeout;
    std::chrono::minutes policy_refresh_interval;
    std::chrono::hours statistics_retention;
    std::string quarantine_path;
    std::string log_path;
    uint32_t max_log_size_mb;
    bool enable_remote_management;
    uint16_t management_port;
    std::string management_certificate;
    bool enable_cloud_sync;
    std::string cloud_endpoint;
    std::map<std::string, std::string> advanced_settings;
};

// Callback types
using DeviceEventCallback = std::function<void(const DeviceEvent&)>;
using DeviceConnectedCallback = std::function<void(const DeviceInfo&)>;
using DeviceDisconnectedCallback = std::function<void(const DeviceInfo&)>;
using PolicyViolationCallback = std::function<void(const DeviceInfo&, const DevicePolicy&)>;
using ScanCompletedCallback = std::function<void(const ScanInfo&)>;
using EncryptionCallback = std::function<void(const EncryptionInfo&)>;
using NotificationCallback = std::function<void(NotificationType, const std::string&, const std::map<std::string, std::string>&)>;

// Main DeviceControl class
class DeviceControl {
public:
    DeviceControl();
    ~DeviceControl();

    // Lifecycle management
    bool Initialize();
    bool Start();
    bool Stop();
    void Shutdown();

    // Device management
    std::vector<DeviceInfo> GetConnectedDevices() const;
    std::vector<DeviceInfo> GetDeviceHistory() const;
    DeviceInfo GetDeviceInfo(const std::string& device_id) const;
    bool IsDeviceConnected(const std::string& device_id) const;
    bool EjectDevice(const std::string& device_id);
    bool DisableDevice(const std::string& device_id);
    bool EnableDevice(const std::string& device_id);

    // Policy management
    bool AddPolicy(const DevicePolicy& policy);
    bool UpdatePolicy(const DevicePolicy& policy);
    bool RemovePolicy(const std::string& policy_id);
    std::vector<DevicePolicy> GetPolicies() const;
    DevicePolicy GetPolicy(const std::string& policy_id) const;
    bool ApplyPolicy(const std::string& policy_id, const std::string& device_id);
    DeviceAction EvaluateDevice(const DeviceInfo& device) const;

    // Rule management
    bool AddRule(const DeviceRule& rule);
    bool UpdateRule(const DeviceRule& rule);
    bool RemoveRule(const std::string& rule_id);
    std::vector<DeviceRule> GetRules() const;
    DeviceRule GetRule(const std::string& rule_id) const;

    // Device actions
    bool AllowDevice(const std::string& device_id, bool permanent = false);
    bool BlockDevice(const std::string& device_id, const std::string& reason = "");
    bool QuarantineDevice(const std::string& device_id, const std::string& reason = "");
    bool SetDeviceReadOnly(const std::string& device_id);
    bool GrantTemporaryAccess(const std::string& device_id, const std::chrono::minutes& duration);

    // Encryption management
    bool EncryptDevice(const std::string& device_id, EncryptionType type = EncryptionType::AES_256);
    bool DecryptDevice(const std::string& device_id);
    EncryptionInfo GetEncryptionInfo(const std::string& device_id) const;
    bool IsDeviceEncrypted(const std::string& device_id) const;
    std::vector<std::string> GetEncryptedDevices() const;

    // Scanning and security
    bool ScanDevice(const std::string& device_id);
    ScanInfo GetScanInfo(const std::string& device_id) const;
    std::vector<ScanInfo> GetScanHistory() const;
    bool IsDeviceClean(const std::string& device_id) const;
    bool QuarantineFile(const std::string& device_id, const std::string& file_path);

    // Trust management
    bool SetDeviceTrustLevel(const std::string& device_id, TrustLevel level);
    TrustLevel GetDeviceTrustLevel(const std::string& device_id) const;
    bool AddTrustedDevice(const std::string& device_id);
    bool RemoveTrustedDevice(const std::string& device_id);
    std::vector<std::string> GetTrustedDevices() const;

    // Certificate management
    bool ValidateDeviceCertificate(const std::string& device_id);
    std::string GetDeviceCertificate(const std::string& device_id) const;
    bool InstallDeviceCertificate(const std::string& device_id, const std::string& certificate);
    bool RevokeDeviceCertificate(const std::string& device_id);

    // Event and audit management
    std::vector<DeviceEvent> GetEvents(const std::chrono::hours& time_range = std::chrono::hours(24)) const;
    std::vector<DeviceEvent> GetEventsByDevice(const std::string& device_id) const;
    std::vector<DeviceEvent> GetEventsByUser(const std::string& user_name) const;
    bool LogEvent(const DeviceEvent& event);
    bool ExportAuditLog(const std::string& file_path, const std::chrono::hours& time_range) const;

    // Statistics and reporting
    DeviceStatistics GetStatistics() const;
    std::map<std::string, double> GetPerformanceMetrics() const;
    std::vector<std::string> GenerateReport(const std::string& report_type) const;
    bool ExportReport(const std::string& file_path, const std::string& format = "json") const;

    // Configuration
    bool SetConfiguration(const DeviceConfiguration& config);
    DeviceConfiguration GetConfiguration() const;
    bool ReloadConfiguration();
    bool SaveConfiguration(const std::string& file_path = "") const;
    bool LoadConfiguration(const std::string& file_path = "");

    // Callbacks
    void SetDeviceEventCallback(DeviceEventCallback callback);
    void SetDeviceConnectedCallback(DeviceConnectedCallback callback);
    void SetDeviceDisconnectedCallback(DeviceDisconnectedCallback callback);
    void SetPolicyViolationCallback(PolicyViolationCallback callback);
    void SetScanCompletedCallback(ScanCompletedCallback callback);
    void SetEncryptionCallback(EncryptionCallback callback);
    void SetNotificationCallback(NotificationCallback callback);

    // Real-time monitoring
    bool StartRealTimeMonitoring();
    bool StopRealTimeMonitoring();
    bool IsRealTimeMonitoringActive() const;

    // Remote management
    bool EnableRemoteManagement(uint16_t port = 8443);
    bool DisableRemoteManagement();
    bool IsRemoteManagementEnabled() const;

    // Data export/import
    bool ExportPolicies(const std::string& file_path) const;
    bool ImportPolicies(const std::string& file_path);
    bool ExportDeviceList(const std::string& file_path) const;
    bool ImportTrustedDevices(const std::string& file_path);

private:
    // Internal state
    bool m_initialized;
    bool m_running;
    std::atomic<bool> m_shutdown_requested;
    std::atomic<bool> m_real_time_monitoring_active;
    mutable std::mutex m_mutex;
    mutable std::mutex m_data_mutex;
    mutable std::mutex m_statistics_mutex;
    mutable std::mutex m_event_mutex;

    // Data storage
    std::unordered_map<std::string, DeviceInfo> m_devices;
    std::unordered_map<std::string, DevicePolicy> m_policies;
    std::unordered_map<std::string, DeviceRule> m_rules;
    std::vector<DeviceEvent> m_events;
    std::unordered_map<std::string, ScanInfo> m_scan_results;
    std::unordered_map<std::string, EncryptionInfo> m_encryption_info;
    std::unordered_map<std::string, TrustLevel> m_trust_levels;
    std::unordered_map<std::string, std::string> m_device_certificates;

    // Configuration and statistics
    DeviceConfiguration m_configuration;
    DeviceStatistics m_statistics;
    std::map<std::string, double> m_performance_metrics;

    // Threading
    std::vector<std::thread> m_worker_threads;
    std::thread m_monitoring_thread;
    std::thread m_scan_thread;
    std::thread m_encryption_thread;
    std::thread m_cleanup_thread;

    // Queues
    std::queue<std::string> m_scan_queue;
    std::queue<std::string> m_encryption_queue;
    mutable std::mutex m_queue_mutex;

    // Callbacks
    DeviceEventCallback m_event_callback;
    DeviceConnectedCallback m_connected_callback;
    DeviceDisconnectedCallback m_disconnected_callback;
    PolicyViolationCallback m_violation_callback;
    ScanCompletedCallback m_scan_callback;
    EncryptionCallback m_encryption_callback;
    NotificationCallback m_notification_callback;

    // Windows-specific handles
    HWND m_notification_window;
    HDEVNOTIFY m_device_notification;

    // Internal methods
    bool InitializeWMI();
    bool InitializeDeviceNotifications();
    bool LoadDefaultPolicies();
    bool LoadDefaultRules();
    bool LoadDeviceDatabase();
    bool SaveDeviceDatabase() const;

    // Device detection and management
    std::vector<DeviceInfo> EnumerateDevices() const;
    DeviceInfo GetDeviceInfoFromId(const std::string& device_id) const;
    DeviceType DetermineDeviceType(const DeviceInfo& device) const;
    DeviceCategory DetermineDeviceCategory(DeviceType type) const;
    bool UpdateDeviceInfo(const std::string& device_id);

    // Policy evaluation
    DeviceAction EvaluatePolicies(const DeviceInfo& device) const;
    DeviceAction EvaluateRules(const DeviceInfo& device) const;
    bool MatchesPolicy(const DeviceInfo& device, const DevicePolicy& policy) const;
    bool MatchesRule(const DeviceInfo& device, const DeviceRule& rule) const;

    // Device operations
    bool ExecuteDeviceAction(const std::string& device_id, DeviceAction action, const std::string& reason = "");
    bool PhysicallyBlockDevice(const std::string& device_id);
    bool PhysicallyAllowDevice(const std::string& device_id);
    bool SetDeviceRegistryPolicy(const std::string& device_id, DeviceAction action);

    // Scanning operations
    void ScanThread();
    bool PerformDeviceScan(const std::string& device_id);
    ScanResult ScanDeviceFiles(const std::string& device_path);
    bool QuarantineInfectedFiles(const std::string& device_id, const std::vector<std::string>& infected_files);

    // Encryption operations
    void EncryptionThread();
    bool PerformDeviceEncryption(const std::string& device_id, EncryptionType type);
    bool PerformDeviceDecryption(const std::string& device_id);
    bool InitializeBitLocker(const std::string& drive_letter);
    bool InitializeAESEncryption(const std::string& device_path);

    // Event handling
    void OnDeviceConnected(const DeviceInfo& device);
    void OnDeviceDisconnected(const DeviceInfo& device);
    void OnPolicyViolation(const DeviceInfo& device, const DevicePolicy& policy);
    void LogDeviceEvent(const std::string& device_id, const std::string& event_type, DeviceAction action, const std::string& description = "");

    // Threading methods
    void WorkerThread();
    void MonitoringThread();
    void CleanupThread();

    // Utility methods
    std::string GenerateEventId() const;
    std::string GenerateScanId() const;
    uint64_t GetCurrentTimestampMs() const;
    std::string DeviceTypeToString(DeviceType type) const;
    std::string DeviceActionToString(DeviceAction action) const;
    std::string TrustLevelToString(TrustLevel level) const;
    DeviceType StringToDeviceType(const std::string& type_str) const;
    DeviceAction StringToDeviceAction(const std::string& action_str) const;
    TrustLevel StringToTrustLevel(const std::string& level_str) const;

    // Windows message handling
    static LRESULT CALLBACK WindowProc(HWND hwnd, UINT uMsg, WPARAM wParam, LPARAM lParam);
    void HandleDeviceChange(WPARAM wParam, LPARAM lParam);

    // Cleanup methods
    void CleanupExpiredData();
    void OptimizeStorage();
    void CleanupResources();
};

} // namespace WindowsControl