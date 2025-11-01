/*
 * WindowsControl Anti-Rootkit Engine Header
 * Advanced rootkit detection using Kaspersky-level techniques
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#ifndef WINDOWSCONTROL_ANTIROOTKIT_ENGINE_H
#define WINDOWSCONTROL_ANTIROOTKIT_ENGINE_H

#include <windows.h>
#include <winternl.h>
#include <string>
#include <vector>
#include <memory>
#include <map>
#include <atomic>
#include <mutex>
#include <chrono>

namespace WindowsControl {

// Rootkit detection types
enum class RootkitType {
    UNKNOWN = 0,
    USER_MODE_ROOTKIT,
    KERNEL_MODE_ROOTKIT,
    BOOTKIT,
    FIRMWARE_ROOTKIT,
    HYPERVISOR_ROOTKIT,
    DKOM_ROOTKIT,
    SSDT_HOOK,
    IDT_HOOK,
    IRP_HOOK,
    INLINE_HOOK,
    SHADOW_SSDT_HOOK,
    OBJECT_HIJACKING,
    PROCESS_HIDING,
    FILE_HIDING,
    REGISTRY_HIDING,
    NETWORK_HIDING
};

// Detection method used
enum class DetectionMethod {
    DIRECT_KERNEL_OBJECT_MANIPULATION,
    SYSTEM_SERVICE_TABLE_ANALYSIS,
    INTERRUPT_DESCRIPTOR_TABLE_ANALYSIS,
    DRIVER_OBJECT_ANALYSIS,
    PROCESS_ENUMERATION_CROSS_VIEW,
    FILE_SYSTEM_CROSS_VIEW,
    REGISTRY_CROSS_VIEW,
    NETWORK_CONNECTION_CROSS_VIEW,
    MEMORY_SIGNATURE_SCANNING,
    BEHAVIORAL_ANALYSIS,
    HEURISTIC_ANALYSIS,
    INTEGRITY_CHECKING,
    HYPERVISOR_DETECTION,
    FIRMWARE_ANALYSIS
};

// Rootkit detection result
struct RootkitDetection {
    RootkitType type;
    DetectionMethod method;
    std::string description;
    std::string file_path;
    std::string process_name;
    DWORD process_id;
    PVOID memory_address;
    SIZE_T memory_size;
    double confidence_score;
    std::chrono::system_clock::time_point detection_time;
    std::vector<std::string> indicators;
    std::vector<BYTE> memory_dump;
    bool is_active;
    bool is_persistent;
};

// SSDT entry information
struct SSDTEntry {
    DWORD service_number;
    PVOID original_address;
    PVOID current_address;
    bool is_hooked;
    std::string module_name;
    std::string function_name;
};

// IDT entry information
struct IDTEntry {
    BYTE interrupt_number;
    PVOID original_handler;
    PVOID current_handler;
    bool is_hooked;
    std::string module_name;
};

// Driver object information
struct DriverObjectInfo {
    std::string driver_name;
    PVOID driver_object;
    PVOID driver_start;
    SIZE_T driver_size;
    std::string file_path;
    bool is_signed;
    bool is_suspicious;
    std::vector<PVOID> major_functions;
    std::chrono::system_clock::time_point load_time;
};

// Hidden process information
struct HiddenProcessInfo {
    DWORD process_id;
    std::string process_name;
    std::string image_path;
    PVOID eprocess_address;
    bool hidden_from_psapi;
    bool hidden_from_toolhelp;
    bool hidden_from_wmi;
    bool hidden_from_ntquerysysteminformation;
    DetectionMethod detection_method;
};

// Memory region information
struct MemoryRegionInfo {
    PVOID base_address;
    SIZE_T region_size;
    DWORD protection;
    DWORD allocation_type;
    std::string module_name;
    bool is_executable;
    bool is_suspicious;
    std::vector<BYTE> signature;
};

class AntiRootkitEngine {
public:
    AntiRootkitEngine();
    ~AntiRootkitEngine();
    
    // Initialization and cleanup
    bool Initialize();
    void Shutdown();
    bool IsInitialized() const { return is_initialized_; }
    
    // Main scanning functions
    std::vector<RootkitDetection> ScanForRootkits();
    std::vector<RootkitDetection> ScanKernelHooks();
    std::vector<RootkitDetection> ScanHiddenProcesses();
    std::vector<RootkitDetection> ScanHiddenFiles();
    std::vector<RootkitDetection> ScanHiddenRegistry();
    std::vector<RootkitDetection> ScanMemoryAnomalies();
    std::vector<RootkitDetection> ScanDriverObjects();
    std::vector<RootkitDetection> ScanSystemIntegrity();
    
    // Specific detection techniques
    std::vector<SSDTEntry> AnalyzeSystemServiceTable();
    std::vector<IDTEntry> AnalyzeInterruptDescriptorTable();
    std::vector<DriverObjectInfo> EnumerateDriverObjects();
    std::vector<HiddenProcessInfo> DetectHiddenProcesses();
    std::vector<MemoryRegionInfo> ScanSuspiciousMemoryRegions();
    
    // DKOM (Direct Kernel Object Manipulation) detection
    bool DetectDKOMAttacks();
    std::vector<RootkitDetection> ScanProcessListManipulation();
    std::vector<RootkitDetection> ScanDriverListManipulation();
    std::vector<RootkitDetection> ScanObjectTypeManipulation();
    
    // Advanced detection methods
    bool DetectHypervisorRootkits();
    bool DetectFirmwareRootkits();
    bool DetectBootkits();
    std::vector<RootkitDetection> ScanInlineHooks();
    std::vector<RootkitDetection> ScanIRPHooks();
    
    // Cross-view detection (comparing different enumeration methods)
    std::vector<HiddenProcessInfo> CrossViewProcessDetection();
    std::vector<std::string> CrossViewFileDetection(const std::string& directory);
    std::vector<std::string> CrossViewRegistryDetection(const std::string& key_path);
    std::vector<std::string> CrossViewNetworkDetection();
    
    // Signature-based detection
    bool LoadRootkitSignatures(const std::string& signature_file);
    std::vector<RootkitDetection> ScanWithSignatures();
    bool AddCustomSignature(const std::vector<BYTE>& signature, const std::string& name);
    
    // Behavioral analysis
    void StartBehavioralMonitoring();
    void StopBehavioralMonitoring();
    std::vector<RootkitDetection> AnalyzeBehavioralIndicators();
    
    // Remediation functions
    bool RemoveRootkit(const RootkitDetection& detection);
    bool UnhookSystemService(DWORD service_number);
    bool RestoreIDTEntry(BYTE interrupt_number);
    bool TerminateRootkitProcess(DWORD process_id);
    bool QuarantineRootkitFile(const std::string& file_path);
    
    // Statistics and reporting
    struct Statistics {
        std::atomic<uint64_t> total_scans_performed{0};
        std::atomic<uint64_t> total_rootkits_detected{0};
        std::atomic<uint64_t> total_hooks_detected{0};
        std::atomic<uint64_t> total_hidden_processes_detected{0};
        std::atomic<uint64_t> total_dkom_attacks_detected{0};
        std::atomic<uint64_t> total_remediation_attempts{0};
        std::atomic<uint64_t> successful_remediations{0};
        std::chrono::steady_clock::time_point last_scan_time;
        std::chrono::steady_clock::time_point last_detection_time;
    };
    
    Statistics GetStatistics() const { return statistics_; }
    std::vector<RootkitDetection> GetRecentDetections(int count = 50) const;
    std::string GenerateReport() const;
    
    // Configuration
    struct Configuration {
        bool enable_ssdt_monitoring = true;
        bool enable_idt_monitoring = true;
        bool enable_driver_monitoring = true;
        bool enable_process_monitoring = true;
        bool enable_memory_scanning = true;
        bool enable_behavioral_analysis = true;
        bool enable_signature_scanning = true;
        bool enable_cross_view_detection = true;
        bool enable_dkom_detection = true;
        bool enable_hypervisor_detection = true;
        bool enable_firmware_detection = true;
        
        int scan_interval_seconds = 60;
        double detection_threshold = 0.7;
        int max_memory_scan_size_mb = 100;
        int max_detections_to_store = 1000;
        
        std::string signature_database_path = "C:\\WindowsControl\\Database\\rootkit_signatures.db";
        std::string quarantine_path = "C:\\WindowsControl\\Quarantine\\Rootkits";
    };
    
    Configuration& GetConfiguration() { return config_; }
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file);

private:
    // Internal initialization
    bool InitializeDriverCommunication();
    bool LoadKernelSymbols();
    bool InitializeSignatureDatabase();
    bool InitializeBehavioralEngine();
    
    // Low-level detection functions
    bool ScanSSDTHooks();
    bool ScanIDTHooks();
    bool ScanDriverObjectHooks();
    bool ScanInlineHooksInMemory();
    bool ScanIRPHooksInDrivers();
    
    // Memory analysis functions
    std::vector<BYTE> ReadKernelMemory(PVOID address, SIZE_T size);
    bool WriteKernelMemory(PVOID address, const std::vector<BYTE>& data);
    std::vector<MemoryRegionInfo> EnumerateMemoryRegions(HANDLE process_handle);
    bool IsMemoryRegionSuspicious(const MemoryRegionInfo& region);
    
    // Process enumeration methods
    std::vector<DWORD> EnumerateProcessesPsApi();
    std::vector<DWORD> EnumerateProcessesToolHelp();
    std::vector<DWORD> EnumerateProcessesWMI();
    std::vector<DWORD> EnumerateProcessesNtQuerySystemInformation();
    std::vector<DWORD> EnumerateProcessesDirectKernel();
    
    // File enumeration methods
    std::vector<std::string> EnumerateFilesWin32(const std::string& directory);
    std::vector<std::string> EnumerateFilesNtQueryDirectory(const std::string& directory);
    std::vector<std::string> EnumerateFilesDirectMFT(const std::string& directory);
    
    // Registry enumeration methods
    std::vector<std::string> EnumerateRegistryWin32(const std::string& key_path);
    std::vector<std::string> EnumerateRegistryNative(const std::string& key_path);
    
    // Network enumeration methods
    std::vector<std::string> EnumerateNetworkConnectionsWinSock();
    std::vector<std::string> EnumerateNetworkConnectionsIPHelper();
    std::vector<std::string> EnumerateNetworkConnectionsWMI();
    
    // Signature matching
    bool MatchSignature(const std::vector<BYTE>& data, const std::vector<BYTE>& signature);
    std::vector<size_t> FindSignatureInMemory(const std::vector<BYTE>& memory, const std::vector<BYTE>& signature);
    
    // Behavioral analysis
    void MonitorSystemCalls();
    void MonitorFileOperations();
    void MonitorRegistryOperations();
    void MonitorProcessOperations();
    void MonitorNetworkOperations();
    void AnalyzeBehavioralPatterns();
    
    // Utility functions
    std::string GetModuleNameFromAddress(PVOID address);
    std::string GetProcessNameFromPID(DWORD process_id);
    bool IsAddressInKernelSpace(PVOID address);
    bool IsDriverSigned(const std::string& driver_path);
    PVOID GetKernelModuleBase(const std::string& module_name);
    SIZE_T GetKernelModuleSize(const std::string& module_name);
    
    // Logging functions
    void LogDetection(const RootkitDetection& detection);
    void LogInfo(const std::string& message);
    void LogWarning(const std::string& message);
    void LogError(const std::string& message);
    
    // Member variables
    std::atomic<bool> is_initialized_;
    std::atomic<bool> is_monitoring_;
    
    // Driver communication
    HANDLE driver_handle_;
    
    // Configuration
    Configuration config_;
    
    // Statistics
    mutable Statistics statistics_;
    
    // Detection storage
    mutable std::mutex detections_mutex_;
    std::vector<RootkitDetection> recent_detections_;
    
    // Signature database
    std::mutex signatures_mutex_;
    std::map<std::string, std::vector<BYTE>> rootkit_signatures_;
    
    // Behavioral monitoring
    std::atomic<bool> behavioral_monitoring_active_;
    std::thread behavioral_monitoring_thread_;
    
    // Synchronization
    mutable std::mutex engine_mutex_;
    mutable std::mutex scan_mutex_;
    
    // Kernel symbols and addresses
    std::map<std::string, PVOID> kernel_symbols_;
    PVOID ssdt_base_;
    PVOID idt_base_;
    
    // Cached system information
    std::vector<DriverObjectInfo> loaded_drivers_;
    std::vector<SSDTEntry> ssdt_entries_;
    std::vector<IDTEntry> idt_entries_;
    std::chrono::steady_clock::time_point last_cache_update_;
};

} // namespace WindowsControl

#endif // WINDOWSCONTROL_ANTIROOTKIT_ENGINE_H