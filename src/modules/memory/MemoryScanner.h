/*
 * WindowsControl Security Suite - Memory Scanner
 * Advanced real-time memory scanning for code injection and rootkit detection
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#pragma once

#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <vector>
#include <string>
#include <map>
#include <unordered_map>
#include <memory>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <functional>

namespace WindowsControl {

// Forward declarations
class SecurityEngine;

// Memory scanning types
enum class MemoryScanType {
    FULL_SCAN,
    QUICK_SCAN,
    TARGETED_SCAN,
    REAL_TIME_SCAN,
    DEEP_SCAN
};

enum class InjectionType {
    UNKNOWN,
    DLL_INJECTION,
    PROCESS_HOLLOWING,
    REFLECTIVE_DLL_LOADING,
    MANUAL_DLL_MAPPING,
    ATOM_BOMBING,
    PROCESS_DOPPELGANGING,
    THREAD_HIJACKING,
    SETWINDOWSHOOKEX,
    CREATEREMOTETHREAD,
    NTCREATETHREADEX,
    RTLCREATEUSERTHREAD,
    QUEUEUSERAPC,
    SHELLCODE_INJECTION,
    PE_INJECTION,
    INLINE_HOOKING,
    IAT_HOOKING,
    EAT_HOOKING,
    SSDT_HOOKING,
    IDT_HOOKING,
    HYPERVISOR_INJECTION
};

enum class MemoryRegionType {
    UNKNOWN,
    EXECUTABLE,
    WRITABLE,
    PRIVATE,
    MAPPED,
    IMAGE,
    HEAP,
    STACK,
    SHARED,
    GUARD,
    NOCACHE,
    WRITECOMBINE
};

enum class MemoryAnomalyType {
    UNKNOWN,
    UNEXPECTED_EXECUTABLE,
    MODIFIED_CODE_SECTION,
    SUSPICIOUS_ALLOCATION,
    HIDDEN_MODULE,
    UNLINKED_MODULE,
    HOLLOW_PROCESS,
    INJECTED_THREAD,
    MODIFIED_IMPORT_TABLE,
    MODIFIED_EXPORT_TABLE,
    SUSPICIOUS_HEAP_SPRAY,
    ROP_GADGET_CHAIN,
    SHELLCODE_PATTERN,
    ENCRYPTED_PAYLOAD,
    ANTI_DEBUG_TECHNIQUE,
    ANTI_VM_TECHNIQUE,
    PACKER_SIGNATURE,
    OBFUSCATED_CODE
};

// Structures for memory analysis
struct MemoryRegion {
    PVOID base_address;
    SIZE_T size;
    DWORD protection;
    DWORD allocation_protection;
    DWORD state;
    DWORD type;
    MemoryRegionType region_type;
    std::string module_name;
    std::string section_name;
    bool is_suspicious;
    double suspicion_score;
    std::vector<MemoryAnomalyType> anomalies;
    uint64_t timestamp;
};

struct ProcessMemoryInfo {
    DWORD process_id;
    std::string process_name;
    std::string process_path;
    HANDLE process_handle;
    std::vector<MemoryRegion> regions;
    std::vector<HMODULE> modules;
    std::map<std::string, PVOID> imported_functions;
    std::map<std::string, PVOID> exported_functions;
    bool is_hollow;
    bool has_injected_code;
    std::vector<InjectionType> injection_types;
    double threat_score;
    uint64_t last_scan_time;
};

struct InjectionDetection {
    DWORD source_process_id;
    DWORD target_process_id;
    std::string source_process_name;
    std::string target_process_name;
    InjectionType injection_type;
    PVOID injection_address;
    SIZE_T injection_size;
    std::vector<BYTE> injected_code;
    std::string description;
    double confidence;
    uint64_t detection_time;
    bool is_blocked;
};

struct MemorySignature {
    std::string name;
    std::string description;
    std::vector<BYTE> pattern;
    std::vector<BYTE> mask;
    InjectionType injection_type;
    MemoryAnomalyType anomaly_type;
    double weight;
    bool is_enabled;
};

struct HookDetection {
    std::string function_name;
    std::string module_name;
    PVOID original_address;
    PVOID hooked_address;
    PVOID hook_target;
    std::vector<BYTE> original_bytes;
    std::vector<BYTE> modified_bytes;
    InjectionType hook_type;
    DWORD process_id;
    std::string process_name;
    double confidence;
    uint64_t detection_time;
};

struct MemoryScanResult {
    MemoryScanType scan_type;
    uint64_t scan_start_time;
    uint64_t scan_end_time;
    uint32_t processes_scanned;
    uint32_t regions_scanned;
    uint32_t injections_detected;
    uint32_t hooks_detected;
    uint32_t anomalies_detected;
    std::vector<InjectionDetection> injections;
    std::vector<HookDetection> hooks;
    std::vector<MemoryRegion> suspicious_regions;
    bool scan_completed;
    std::string error_message;
};

struct MemoryScannerConfig {
    bool enable_real_time_scanning;
    bool enable_injection_detection;
    bool enable_hook_detection;
    bool enable_anomaly_detection;
    bool enable_signature_scanning;
    bool enable_heuristic_analysis;
    bool enable_behavioral_analysis;
    bool enable_deep_scanning;
    bool enable_process_hollowing_detection;
    bool enable_reflective_dll_detection;
    bool enable_manual_mapping_detection;
    bool enable_atom_bombing_detection;
    bool enable_thread_hijacking_detection;
    bool enable_shellcode_detection;
    bool enable_rop_detection;
    bool enable_heap_spray_detection;
    bool enable_anti_debug_detection;
    bool enable_anti_vm_detection;
    bool enable_packer_detection;
    bool enable_obfuscation_detection;
    
    uint32_t scan_interval_ms;
    uint32_t real_time_scan_interval_ms;
    uint32_t max_processes_per_scan;
    uint32_t max_regions_per_process;
    uint32_t signature_scan_chunk_size;
    uint32_t heuristic_threshold;
    double anomaly_threshold;
    double injection_threshold;
    double hook_threshold;
    
    bool auto_quarantine_injections;
    bool auto_terminate_malicious_processes;
    bool auto_block_suspicious_allocations;
    bool log_all_detections;
    bool log_scan_statistics;
    
    std::string signature_database_path;
    std::string quarantine_path;
    std::string log_path;
};

struct MemoryScannerStatistics {
    uint64_t engine_start_time;
    uint64_t engine_uptime;
    uint64_t total_scans_performed;
    uint64_t total_processes_scanned;
    uint64_t total_memory_regions_scanned;
    uint64_t total_injections_detected;
    uint64_t total_hooks_detected;
    uint64_t total_anomalies_detected;
    uint64_t total_threats_blocked;
    uint64_t total_processes_terminated;
    uint64_t total_allocations_blocked;
    uint64_t false_positives;
    uint64_t scan_errors;
    uint64_t memory_usage_bytes;
    double average_scan_time_ms;
    double detection_accuracy;
    uint32_t active_monitoring_threads;
    uint32_t queued_scan_requests;
};

// Callback types
using InjectionDetectionCallback = std::function<void(const InjectionDetection&)>;
using HookDetectionCallback = std::function<void(const HookDetection&)>;
using MemoryAnomalyCallback = std::function<void(const MemoryRegion&)>;
using ScanCompletionCallback = std::function<void(const MemoryScanResult&)>;

/**
 * Advanced Memory Scanner Engine
 * 
 * Provides comprehensive real-time memory scanning capabilities including:
 * - Code injection detection (DLL injection, process hollowing, etc.)
 * - Hook detection (inline hooks, IAT/EAT hooks, SSDT hooks)
 * - Memory anomaly detection (suspicious allocations, modified code sections)
 * - Signature-based scanning for known malware patterns
 * - Heuristic analysis for unknown threats
 * - Behavioral analysis for advanced persistent threats
 */
class MemoryScanner {
public:
    MemoryScanner();
    ~MemoryScanner();

    // Core engine operations
    bool Initialize();
    bool Shutdown();
    bool IsRunning() const;

    // Scanning operations
    MemoryScanResult PerformFullScan();
    MemoryScanResult PerformQuickScan();
    MemoryScanResult PerformTargetedScan(DWORD process_id);
    MemoryScanResult PerformTargetedScan(const std::vector<DWORD>& process_ids);
    MemoryScanResult PerformDeepScan(DWORD process_id);

    // Real-time monitoring
    bool StartRealTimeMonitoring();
    bool StopRealTimeMonitoring();
    bool IsRealTimeMonitoringActive() const;

    // Process-specific scanning
    ProcessMemoryInfo ScanProcessMemory(DWORD process_id);
    std::vector<InjectionDetection> DetectInjections(DWORD process_id);
    std::vector<HookDetection> DetectHooks(DWORD process_id);
    std::vector<MemoryRegion> DetectAnomalies(DWORD process_id);

    // Specific detection techniques
    bool DetectDLLInjection(DWORD process_id);
    bool DetectProcessHollowing(DWORD process_id);
    bool DetectReflectiveDLLLoading(DWORD process_id);
    bool DetectManualDLLMapping(DWORD process_id);
    bool DetectAtomBombing(DWORD process_id);
    bool DetectThreadHijacking(DWORD process_id);
    bool DetectShellcodeInjection(DWORD process_id);
    bool DetectInlineHooks(DWORD process_id);
    bool DetectIATHooks(DWORD process_id);
    bool DetectEATHooks(DWORD process_id);

    // Advanced detection
    bool DetectROPGadgets(DWORD process_id);
    bool DetectHeapSpray(DWORD process_id);
    bool DetectAntiDebugTechniques(DWORD process_id);
    bool DetectAntiVMTechniques(DWORD process_id);
    bool DetectPackerSignatures(DWORD process_id);
    bool DetectCodeObfuscation(DWORD process_id);

    // Signature and heuristic analysis
    bool LoadSignatureDatabase(const std::string& database_path);
    bool UpdateSignatureDatabase();
    std::vector<MemorySignature> GetLoadedSignatures() const;
    bool ScanWithSignatures(DWORD process_id, const std::vector<MemorySignature>& signatures);
    double CalculateHeuristicScore(const ProcessMemoryInfo& process_info);

    // Response and remediation
    bool QuarantineInjection(const InjectionDetection& injection);
    bool RemoveHook(const HookDetection& hook);
    bool TerminateProcess(DWORD process_id, const std::string& reason);
    bool BlockMemoryAllocation(DWORD process_id, PVOID address, SIZE_T size);
    bool RestoreOriginalCode(const HookDetection& hook);

    // Configuration and management
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file) const;
    MemoryScannerConfig GetConfiguration() const;
    bool SetConfiguration(const MemoryScannerConfig& config);

    // Statistics and reporting
    MemoryScannerStatistics GetStatistics() const;
    std::vector<InjectionDetection> GetRecentInjections(uint32_t count = 100) const;
    std::vector<HookDetection> GetRecentHooks(uint32_t count = 100) const;
    std::vector<MemoryRegion> GetSuspiciousRegions(uint32_t count = 100) const;

    // Callback registration
    void RegisterInjectionDetectionCallback(InjectionDetectionCallback callback);
    void RegisterHookDetectionCallback(HookDetectionCallback callback);
    void RegisterMemoryAnomalyCallback(MemoryAnomalyCallback callback);
    void RegisterScanCompletionCallback(ScanCompletionCallback callback);

    // Utility functions
    static std::string InjectionTypeToString(InjectionType type);
    static std::string MemoryAnomalyTypeToString(MemoryAnomalyType type);
    static std::string MemoryRegionTypeToString(MemoryRegionType type);

private:
    // Internal state
    std::atomic<bool> m_initialized;
    std::atomic<bool> m_running;
    std::atomic<bool> m_real_time_monitoring_active;
    mutable std::mutex m_mutex;
    mutable std::mutex m_statistics_mutex;
    mutable std::mutex m_detection_mutex;

    // Configuration and statistics
    MemoryScannerConfig m_config;
    MemoryScannerStatistics m_statistics;

    // Thread management
    std::vector<std::thread> m_monitoring_threads;
    std::atomic<bool> m_shutdown_requested;

    // Detection storage
    std::vector<InjectionDetection> m_recent_injections;
    std::vector<HookDetection> m_recent_hooks;
    std::vector<MemoryRegion> m_suspicious_regions;
    std::unordered_map<DWORD, ProcessMemoryInfo> m_process_cache;

    // Signature database
    std::vector<MemorySignature> m_signatures;
    std::unordered_map<std::string, MemorySignature> m_signature_map;

    // Callbacks
    std::vector<InjectionDetectionCallback> m_injection_callbacks;
    std::vector<HookDetectionCallback> m_hook_callbacks;
    std::vector<MemoryAnomalyCallback> m_anomaly_callbacks;
    std::vector<ScanCompletionCallback> m_scan_callbacks;

    // Internal scanning functions
    bool ScanProcessList();
    bool ScanProcessMemoryRegions(DWORD process_id, ProcessMemoryInfo& process_info);
    bool AnalyzeMemoryRegion(HANDLE process_handle, const MemoryRegion& region);
    bool DetectCodeInjection(HANDLE process_handle, const MemoryRegion& region);
    bool DetectHookingTechniques(HANDLE process_handle, const MemoryRegion& region);

    // Process analysis
    bool EnumerateProcessModules(HANDLE process_handle, std::vector<HMODULE>& modules);
    bool AnalyzeImportTable(HANDLE process_handle, HMODULE module, std::map<std::string, PVOID>& imports);
    bool AnalyzeExportTable(HANDLE process_handle, HMODULE module, std::map<std::string, PVOID>& exports);
    bool CheckModuleLinkage(HANDLE process_handle, HMODULE module);

    // Memory pattern analysis
    bool ScanMemoryForSignatures(HANDLE process_handle, PVOID address, SIZE_T size, const std::vector<MemorySignature>& signatures);
    bool MatchSignaturePattern(const BYTE* memory, SIZE_T memory_size, const MemorySignature& signature);
    bool DetectShellcodePatterns(const BYTE* memory, SIZE_T memory_size);
    bool DetectROPChains(const BYTE* memory, SIZE_T memory_size);
    bool DetectHeapSprayPatterns(HANDLE process_handle);

    // Hook detection algorithms
    bool DetectInlineHook(HANDLE process_handle, PVOID function_address, const std::string& function_name);
    bool DetectIATHook(HANDLE process_handle, HMODULE module);
    bool DetectEATHook(HANDLE process_handle, HMODULE module);
    bool VerifyFunctionIntegrity(HANDLE process_handle, PVOID function_address, const std::vector<BYTE>& expected_bytes);

    // Injection detection algorithms
    bool DetectDLLInjectionInProcess(HANDLE process_handle);
    bool DetectProcessHollowingInProcess(HANDLE process_handle);
    bool DetectReflectiveDLLInProcess(HANDLE process_handle);
    bool DetectManualMappingInProcess(HANDLE process_handle);
    bool DetectAtomBombingInProcess(HANDLE process_handle);

    // Heuristic analysis
    double CalculateRegionSuspicionScore(const MemoryRegion& region);
    double CalculateProcessSuspicionScore(const ProcessMemoryInfo& process_info);
    bool IsRegionSuspicious(const MemoryRegion& region);
    bool IsProcessSuspicious(const ProcessMemoryInfo& process_info);

    // Anti-evasion techniques
    bool DetectAntiDebugInProcess(HANDLE process_handle);
    bool DetectAntiVMInProcess(HANDLE process_handle);
    bool DetectPackerInProcess(HANDLE process_handle);
    bool DetectObfuscationInProcess(HANDLE process_handle);

    // Utility functions
    bool ReadProcessMemorySafe(HANDLE process_handle, PVOID address, PVOID buffer, SIZE_T size);
    bool WriteProcessMemorySafe(HANDLE process_handle, PVOID address, const PVOID buffer, SIZE_T size);
    std::string GetProcessName(DWORD process_id);
    std::string GetProcessPath(DWORD process_id);
    std::string GetModuleName(HANDLE process_handle, HMODULE module);
    PVOID GetModuleBaseAddress(HANDLE process_handle, const std::string& module_name);
    SIZE_T GetModuleSize(HANDLE process_handle, HMODULE module);

    // Thread functions
    void RealTimeMonitoringThread();
    void ProcessScanningThread();
    void SignatureUpdateThread();
    void StatisticsUpdateThread();

    // Logging and reporting
    void LogInjectionDetection(const InjectionDetection& injection);
    void LogHookDetection(const HookDetection& hook);
    void LogMemoryAnomaly(const MemoryRegion& region);
    void LogScanResult(const MemoryScanResult& result);

    // Callback invocation
    void InvokeInjectionCallbacks(const InjectionDetection& injection);
    void InvokeHookCallbacks(const HookDetection& hook);
    void InvokeAnomalyCallbacks(const MemoryRegion& region);
    void InvokeScanCallbacks(const MemoryScanResult& result);

    // Static members for global state
    static std::atomic<bool> s_shutdown_requested;
};

} // namespace WindowsControl