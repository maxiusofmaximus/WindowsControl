#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <memory>
#include <chrono>
#include <thread>
#include <mutex>
#include <atomic>
#include <functional>
#include <queue>
#include <set>

namespace WindowsControl::Forensics {

// Forward declarations
class EvidenceCollector;
class TimelineAnalyzer;
class ArtifactExtractor;
class MemoryAnalyzer;

// Enumerations
enum class EvidenceType {
    MEMORY_DUMP,
    DISK_IMAGE,
    REGISTRY_HIVE,
    EVENT_LOG,
    NETWORK_CAPTURE,
    FILE_SYSTEM,
    PROCESS_DUMP,
    BROWSER_ARTIFACTS,
    EMAIL_ARTIFACTS,
    SYSTEM_ARTIFACTS,
    USER_ARTIFACTS,
    NETWORK_ARTIFACTS,
    MALWARE_SAMPLE,
    TIMELINE_DATA,
    METADATA
};

enum class ArtifactType {
    // File system artifacts
    RECENTLY_ACCESSED_FILES,
    DELETED_FILES,
    HIDDEN_FILES,
    ALTERNATE_DATA_STREAMS,
    FILE_SIGNATURES,
    METADATA_CHANGES,
    
    // Registry artifacts
    REGISTRY_KEYS,
    STARTUP_PROGRAMS,
    INSTALLED_SOFTWARE,
    USER_ACTIVITY,
    SYSTEM_CONFIGURATION,
    NETWORK_SETTINGS,
    
    // Network artifacts
    NETWORK_CONNECTIONS,
    DNS_CACHE,
    ARP_CACHE,
    ROUTING_TABLE,
    FIREWALL_LOGS,
    PROXY_SETTINGS,
    
    // Process artifacts
    RUNNING_PROCESSES,
    PROCESS_MEMORY,
    LOADED_MODULES,
    HANDLES,
    THREADS,
    SERVICES,
    
    // Browser artifacts
    BROWSER_HISTORY,
    COOKIES,
    CACHE_FILES,
    DOWNLOADS,
    BOOKMARKS,
    FORM_DATA,
    
    // Email artifacts
    EMAIL_MESSAGES,
    ATTACHMENTS,
    CONTACTS,
    CALENDAR_ENTRIES,
    
    // System artifacts
    EVENT_LOGS,
    SYSTEM_LOGS,
    APPLICATION_LOGS,
    SECURITY_LOGS,
    CRASH_DUMPS,
    PREFETCH_FILES,
    
    // User artifacts
    USER_PROFILES,
    RECENT_DOCUMENTS,
    DESKTOP_ARTIFACTS,
    RECYCLE_BIN,
    TEMP_FILES,
    CLIPBOARD_DATA
};

enum class TimelineEventType {
    FILE_CREATED,
    FILE_MODIFIED,
    FILE_ACCESSED,
    FILE_DELETED,
    PROCESS_STARTED,
    PROCESS_TERMINATED,
    NETWORK_CONNECTION,
    REGISTRY_MODIFIED,
    USER_LOGIN,
    USER_LOGOUT,
    SYSTEM_BOOT,
    SYSTEM_SHUTDOWN,
    SERVICE_STARTED,
    SERVICE_STOPPED,
    MALWARE_DETECTED,
    SECURITY_EVENT,
    APPLICATION_EVENT,
    SYSTEM_EVENT,
    CUSTOM_EVENT
};

enum class AnalysisType {
    LIVE_ANALYSIS,
    POST_MORTEM,
    MEMORY_ANALYSIS,
    DISK_ANALYSIS,
    NETWORK_ANALYSIS,
    TIMELINE_ANALYSIS,
    MALWARE_ANALYSIS,
    INCIDENT_ANALYSIS,
    COMPLIANCE_ANALYSIS
};

enum class EvidenceIntegrity {
    VERIFIED,
    COMPROMISED,
    UNKNOWN,
    CORRUPTED,
    TAMPERED
};

enum class AnalysisStatus {
    PENDING,
    IN_PROGRESS,
    COMPLETED,
    FAILED,
    CANCELLED,
    PAUSED
};

enum class ExtractionMethod {
    LIVE_EXTRACTION,
    OFFLINE_EXTRACTION,
    REMOTE_EXTRACTION,
    AUTOMATED_EXTRACTION,
    MANUAL_EXTRACTION
};

// Structures
struct EvidenceItem {
    std::string evidence_id;
    EvidenceType type;
    std::string name;
    std::string description;
    std::string file_path;
    std::string hash_md5;
    std::string hash_sha1;
    std::string hash_sha256;
    uint64_t size_bytes;
    std::chrono::system_clock::time_point collection_time;
    std::chrono::system_clock::time_point creation_time;
    std::chrono::system_clock::time_point modification_time;
    EvidenceIntegrity integrity_status;
    std::string chain_of_custody;
    std::string collector_info;
    std::map<std::string, std::string> metadata;
    std::vector<std::string> tags;
    bool is_encrypted;
    bool is_compressed;
    double relevance_score;
};

struct TimelineEvent {
    std::string event_id;
    TimelineEventType type;
    std::chrono::system_clock::time_point timestamp;
    std::string source;
    std::string description;
    std::string process_name;
    uint32_t process_id;
    std::string user_name;
    std::string file_path;
    std::string registry_key;
    std::string network_address;
    std::map<std::string, std::string> attributes;
    std::vector<std::string> related_events;
    double confidence_score;
    bool is_suspicious;
    std::string artifact_source;
};

struct ForensicArtifact {
    std::string artifact_id;
    ArtifactType type;
    std::string name;
    std::string description;
    std::string source_path;
    std::string extracted_data;
    std::chrono::system_clock::time_point extraction_time;
    ExtractionMethod extraction_method;
    std::map<std::string, std::string> properties;
    std::vector<std::string> related_artifacts;
    double importance_score;
    bool is_encrypted;
    bool requires_analysis;
};

struct MemoryAnalysisResult {
    std::string analysis_id;
    std::string memory_dump_path;
    std::chrono::system_clock::time_point analysis_time;
    std::vector<std::string> running_processes;
    std::vector<std::string> loaded_modules;
    std::vector<std::string> network_connections;
    std::vector<std::string> registry_keys;
    std::vector<std::string> suspicious_patterns;
    std::vector<std::string> malware_indicators;
    std::map<std::string, std::string> system_info;
    std::vector<std::string> extracted_strings;
    bool has_rootkit_indicators;
    bool has_injection_indicators;
    double maliciousness_score;
};

struct ForensicsConfiguration {
    // Collection settings
    bool enable_live_collection;
    bool enable_memory_dumps;
    bool enable_disk_imaging;
    bool enable_network_capture;
    bool enable_registry_backup;
    bool enable_event_log_collection;
    
    // Analysis settings
    bool enable_timeline_analysis;
    bool enable_artifact_extraction;
    bool enable_memory_analysis;
    bool enable_malware_analysis;
    bool enable_hash_verification;
    bool enable_signature_verification;
    
    // Storage settings
    std::string evidence_storage_path;
    std::string working_directory;
    uint64_t max_storage_size_gb;
    uint32_t retention_days;
    bool enable_compression;
    bool enable_encryption;
    
    // Performance settings
    uint32_t max_concurrent_analyses;
    uint32_t analysis_timeout_minutes;
    uint32_t collection_timeout_minutes;
    uint32_t memory_limit_mb;
    
    // Integration settings
    bool integrate_with_siem;
    bool integrate_with_threat_intel;
    bool integrate_with_monitoring;
    std::string external_tools_path;
    
    // Notification settings
    bool enable_real_time_alerts;
    bool enable_analysis_reports;
    std::vector<std::string> notification_endpoints;
};

struct ForensicsStatistics {
    uint64_t total_evidence_collected;
    uint64_t total_analyses_performed;
    uint64_t total_artifacts_extracted;
    uint64_t total_timeline_events;
    uint64_t total_memory_dumps;
    uint64_t total_disk_images;
    uint64_t suspicious_items_found;
    uint64_t malware_samples_detected;
    uint64_t storage_used_bytes;
    double average_analysis_time_minutes;
    double average_collection_time_minutes;
    std::chrono::system_clock::time_point last_collection_time;
    std::chrono::system_clock::time_point last_analysis_time;
    std::map<EvidenceType, uint64_t> evidence_by_type;
    std::map<ArtifactType, uint64_t> artifacts_by_type;
    std::map<TimelineEventType, uint64_t> events_by_type;
};

struct AnalysisRequest {
    std::string request_id;
    AnalysisType type;
    std::vector<std::string> evidence_ids;
    std::string target_path;
    std::map<std::string, std::string> parameters;
    std::chrono::system_clock::time_point requested_time;
    std::string requester;
    uint32_t priority;
    bool urgent;
};

struct AnalysisResult {
    std::string result_id;
    std::string request_id;
    AnalysisType type;
    AnalysisStatus status;
    std::chrono::system_clock::time_point start_time;
    std::chrono::system_clock::time_point end_time;
    std::vector<ForensicArtifact> artifacts_found;
    std::vector<TimelineEvent> timeline_events;
    std::vector<std::string> indicators_found;
    std::vector<std::string> suspicious_files;
    std::map<std::string, std::string> analysis_data;
    std::string report_path;
    std::string error_message;
    double confidence_score;
    std::vector<std::string> recommendations;
};

// Callback types
using EvidenceCollectionCallback = std::function<void(const EvidenceItem&)>;
using AnalysisCompletionCallback = std::function<void(const AnalysisResult&)>;
using TimelineEventCallback = std::function<void(const TimelineEvent&)>;
using ArtifactDiscoveryCallback = std::function<void(const ForensicArtifact&)>;

// Main forensics analysis engine
class ForensicsAnalysisEngine {
public:
    ForensicsAnalysisEngine();
    ~ForensicsAnalysisEngine();

    // Lifecycle management
    bool Initialize(const ForensicsConfiguration& config);
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const { return running_; }

    // Configuration management
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file);
    ForensicsConfiguration GetConfiguration() const { return config_; }
    bool UpdateConfiguration(const ForensicsConfiguration& config);

    // Evidence collection
    std::string CollectMemoryDump(uint32_t process_id = 0);
    std::string CollectDiskImage(const std::string& drive_letter);
    std::string CollectRegistryHive(const std::string& hive_name);
    std::string CollectEventLogs(const std::string& log_name = "");
    std::string CollectNetworkCapture(uint32_t duration_seconds);
    std::string CollectProcessDump(uint32_t process_id);
    std::string CollectFileSystemSnapshot(const std::string& path);
    
    // Evidence management
    bool AddEvidence(const EvidenceItem& evidence);
    bool RemoveEvidence(const std::string& evidence_id);
    EvidenceItem GetEvidence(const std::string& evidence_id);
    std::vector<EvidenceItem> GetAllEvidence();
    std::vector<EvidenceItem> GetEvidenceByType(EvidenceType type);
    bool VerifyEvidenceIntegrity(const std::string& evidence_id);
    bool UpdateEvidenceMetadata(const std::string& evidence_id, const std::map<std::string, std::string>& metadata);

    // Analysis operations
    std::string StartAnalysis(const AnalysisRequest& request);
    bool CancelAnalysis(const std::string& analysis_id);
    bool PauseAnalysis(const std::string& analysis_id);
    bool ResumeAnalysis(const std::string& analysis_id);
    AnalysisResult GetAnalysisResult(const std::string& analysis_id);
    std::vector<AnalysisResult> GetAllAnalysisResults();
    std::vector<AnalysisResult> GetAnalysisResultsByType(AnalysisType type);

    // Artifact extraction
    std::vector<ForensicArtifact> ExtractArtifacts(const std::string& evidence_id);
    std::vector<ForensicArtifact> ExtractArtifactsByType(const std::string& evidence_id, ArtifactType type);
    ForensicArtifact GetArtifact(const std::string& artifact_id);
    std::vector<ForensicArtifact> GetAllArtifacts();
    bool AnalyzeArtifact(const std::string& artifact_id);

    // Timeline analysis
    std::vector<TimelineEvent> GenerateTimeline(const std::vector<std::string>& evidence_ids);
    std::vector<TimelineEvent> GetTimelineEvents(const std::chrono::system_clock::time_point& start_time,
                                                  const std::chrono::system_clock::time_point& end_time);
    std::vector<TimelineEvent> GetTimelineEventsByType(TimelineEventType type);
    std::vector<TimelineEvent> GetSuspiciousTimelineEvents();
    bool CorrelateTimelineEvents();

    // Memory analysis
    MemoryAnalysisResult AnalyzeMemoryDump(const std::string& dump_path);
    std::vector<std::string> ExtractProcessList(const std::string& dump_path);
    std::vector<std::string> ExtractNetworkConnections(const std::string& dump_path);
    std::vector<std::string> ExtractRegistryKeys(const std::string& dump_path);
    std::vector<std::string> ScanForMalware(const std::string& dump_path);

    // Reporting and export
    std::string GenerateForensicsReport(const std::vector<std::string>& analysis_ids);
    std::string GenerateTimelineReport(const std::vector<std::string>& evidence_ids);
    std::string GenerateArtifactReport(const std::vector<std::string>& artifact_ids);
    bool ExportEvidence(const std::string& evidence_id, const std::string& export_path);
    bool ExportAnalysisResults(const std::string& analysis_id, const std::string& export_path);

    // Search and filtering
    std::vector<EvidenceItem> SearchEvidence(const std::string& query);
    std::vector<ForensicArtifact> SearchArtifacts(const std::string& query);
    std::vector<TimelineEvent> SearchTimelineEvents(const std::string& query);
    std::vector<EvidenceItem> FilterEvidenceByDateRange(const std::chrono::system_clock::time_point& start_time,
                                                         const std::chrono::system_clock::time_point& end_time);

    // Statistics and monitoring
    ForensicsStatistics GetStatistics();
    std::map<std::string, double> GetPerformanceMetrics();
    std::vector<std::string> GetActiveAnalyses();
    uint64_t GetStorageUsage();
    bool CleanupOldEvidence();

    // Integration and callbacks
    void SetEvidenceCollectionCallback(EvidenceCollectionCallback callback);
    void SetAnalysisCompletionCallback(AnalysisCompletionCallback callback);
    void SetTimelineEventCallback(TimelineEventCallback callback);
    void SetArtifactDiscoveryCallback(ArtifactDiscoveryCallback callback);

private:
    // Internal state
    std::atomic<bool> initialized_;
    std::atomic<bool> running_;
    std::atomic<bool> shutdown_requested_;
    ForensicsConfiguration config_;
    
    // Storage
    std::unordered_map<std::string, EvidenceItem> evidence_store_;
    std::unordered_map<std::string, ForensicArtifact> artifact_store_;
    std::unordered_map<std::string, AnalysisResult> analysis_results_;
    std::vector<TimelineEvent> timeline_events_;
    
    // Analysis management
    std::queue<AnalysisRequest> analysis_queue_;
    std::unordered_map<std::string, std::thread> active_analyses_;
    
    // Thread management
    std::vector<std::thread> worker_threads_;
    std::thread collection_thread_;
    std::thread analysis_thread_;
    std::thread timeline_thread_;
    std::thread maintenance_thread_;
    
    // Synchronization
    mutable std::mutex evidence_mutex_;
    mutable std::mutex artifact_mutex_;
    mutable std::mutex analysis_mutex_;
    mutable std::mutex timeline_mutex_;
    mutable std::mutex queue_mutex_;
    mutable std::mutex statistics_mutex_;
    
    // Statistics
    ForensicsStatistics statistics_;
    
    // Callbacks
    EvidenceCollectionCallback evidence_callback_;
    AnalysisCompletionCallback analysis_callback_;
    TimelineEventCallback timeline_callback_;
    ArtifactDiscoveryCallback artifact_callback_;
    
    // Helper components
    std::unique_ptr<EvidenceCollector> evidence_collector_;
    std::unique_ptr<TimelineAnalyzer> timeline_analyzer_;
    std::unique_ptr<ArtifactExtractor> artifact_extractor_;
    std::unique_ptr<MemoryAnalyzer> memory_analyzer_;
    
    // Internal methods
    void LoadDefaultConfiguration();
    void InitializeComponents();
    void StartWorkerThreads();
    void StopWorkerThreads();
    
    // Thread functions
    void CollectionWorkerThread();
    void AnalysisWorkerThread();
    void TimelineWorkerThread();
    void MaintenanceWorkerThread();
    
    // Analysis implementations
    AnalysisResult PerformLiveAnalysis(const AnalysisRequest& request);
    AnalysisResult PerformPostMortemAnalysis(const AnalysisRequest& request);
    AnalysisResult PerformMemoryAnalysis(const AnalysisRequest& request);
    AnalysisResult PerformDiskAnalysis(const AnalysisRequest& request);
    AnalysisResult PerformNetworkAnalysis(const AnalysisRequest& request);
    AnalysisResult PerformTimelineAnalysis(const AnalysisRequest& request);
    AnalysisResult PerformMalwareAnalysis(const AnalysisRequest& request);
    
    // Utility methods
    std::string GenerateUniqueId();
    std::string CalculateFileHash(const std::string& file_path, const std::string& algorithm);
    bool ValidateEvidenceIntegrity(const EvidenceItem& evidence);
    void UpdateStatistics();
    void InvokeCallbacks(const EvidenceItem& evidence);
    void InvokeCallbacks(const AnalysisResult& result);
    void InvokeCallbacks(const TimelineEvent& event);
    void InvokeCallbacks(const ForensicArtifact& artifact);
    
    // File operations
    bool CreateDirectory(const std::string& path);
    bool CopyFile(const std::string& source, const std::string& destination);
    bool CompressFile(const std::string& file_path);
    bool EncryptFile(const std::string& file_path);
    
    // External tool integration
    bool ExecuteExternalTool(const std::string& tool_path, const std::vector<std::string>& arguments);
    std::string GetVolatilityOutput(const std::string& dump_path, const std::string& plugin);
    std::string GetSleuthKitOutput(const std::string& image_path, const std::string& command);
};

// Helper classes
class EvidenceCollector {
public:
    EvidenceCollector(ForensicsAnalysisEngine* engine);
    ~EvidenceCollector();
    
    bool CollectMemoryDump(const std::string& output_path, uint32_t process_id = 0);
    bool CollectDiskImage(const std::string& output_path, const std::string& drive_letter);
    bool CollectRegistryHive(const std::string& output_path, const std::string& hive_name);
    bool CollectEventLogs(const std::string& output_path, const std::string& log_name = "");
    bool CollectNetworkCapture(const std::string& output_path, uint32_t duration_seconds);
    bool CollectProcessDump(const std::string& output_path, uint32_t process_id);
    
private:
    ForensicsAnalysisEngine* engine_;
    bool ValidateCollectionParameters(const std::string& output_path);
    bool CreateCollectionMetadata(const std::string& evidence_path, EvidenceType type);
};

class TimelineAnalyzer {
public:
    TimelineAnalyzer(ForensicsAnalysisEngine* engine);
    ~TimelineAnalyzer();
    
    std::vector<TimelineEvent> AnalyzeFileSystemTimeline(const std::string& evidence_path);
    std::vector<TimelineEvent> AnalyzeRegistryTimeline(const std::string& evidence_path);
    std::vector<TimelineEvent> AnalyzeEventLogTimeline(const std::string& evidence_path);
    std::vector<TimelineEvent> AnalyzeMemoryTimeline(const std::string& evidence_path);
    std::vector<TimelineEvent> CorrelateEvents(const std::vector<TimelineEvent>& events);
    
private:
    ForensicsAnalysisEngine* engine_;
    TimelineEvent CreateTimelineEvent(TimelineEventType type, const std::chrono::system_clock::time_point& timestamp,
                                      const std::string& description);
    bool IsEventSuspicious(const TimelineEvent& event);
    double CalculateEventConfidence(const TimelineEvent& event);
};

class ArtifactExtractor {
public:
    ArtifactExtractor(ForensicsAnalysisEngine* engine);
    ~ArtifactExtractor();
    
    std::vector<ForensicArtifact> ExtractFileSystemArtifacts(const std::string& evidence_path);
    std::vector<ForensicArtifact> ExtractRegistryArtifacts(const std::string& evidence_path);
    std::vector<ForensicArtifact> ExtractBrowserArtifacts(const std::string& evidence_path);
    std::vector<ForensicArtifact> ExtractEmailArtifacts(const std::string& evidence_path);
    std::vector<ForensicArtifact> ExtractNetworkArtifacts(const std::string& evidence_path);
    std::vector<ForensicArtifact> ExtractSystemArtifacts(const std::string& evidence_path);
    
private:
    ForensicsAnalysisEngine* engine_;
    ForensicArtifact CreateArtifact(ArtifactType type, const std::string& name, const std::string& source_path);
    double CalculateArtifactImportance(const ForensicArtifact& artifact);
    bool RequiresAnalysis(const ForensicArtifact& artifact);
};

class MemoryAnalyzer {
public:
    MemoryAnalyzer(ForensicsAnalysisEngine* engine);
    ~MemoryAnalyzer();
    
    MemoryAnalysisResult AnalyzeDump(const std::string& dump_path);
    std::vector<std::string> ExtractProcesses(const std::string& dump_path);
    std::vector<std::string> ExtractModules(const std::string& dump_path);
    std::vector<std::string> ExtractConnections(const std::string& dump_path);
    std::vector<std::string> ExtractStrings(const std::string& dump_path);
    std::vector<std::string> ScanForIndicators(const std::string& dump_path);
    
private:
    ForensicsAnalysisEngine* engine_;
    bool HasRootkitIndicators(const std::string& dump_path);
    bool HasInjectionIndicators(const std::string& dump_path);
    double CalculateMaliciousnessScore(const MemoryAnalysisResult& result);
};

} // namespace WindowsControl::Forensics