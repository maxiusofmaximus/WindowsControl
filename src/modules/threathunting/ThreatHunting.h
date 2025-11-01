/*
 * WindowsControl Security Suite - Threat Hunting Module
 * Advanced proactive threat detection and hunting capabilities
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
#include <set>
#include <memory>
#include <functional>
#include <thread>
#include <mutex>
#include <atomic>
#include <queue>
#include <chrono>

namespace WindowsControl {

// Forward declarations
struct HuntingQuery;
struct ThreatIndicator;
struct BehaviorPattern;
struct HuntingResult;
struct AnomalyDetection;
struct ThreatSignature;
struct HuntingSession;
struct IOCMatch;
struct ThreatIntelligence;
struct HuntingStatistics;
struct HuntingConfiguration;

// Enumerations
enum class HuntingType {
    SIGNATURE_BASED,
    BEHAVIOR_BASED,
    ANOMALY_BASED,
    IOC_BASED,
    YARA_BASED,
    CUSTOM_QUERY,
    MACHINE_LEARNING,
    STATISTICAL_ANALYSIS
};

enum class ThreatSeverity {
    INFO = 1,
    LOW = 2,
    MEDIUM = 3,
    HIGH = 4,
    CRITICAL = 5
};

enum class ThreatCategory {
    MALWARE,
    APT,
    INSIDER_THREAT,
    DATA_EXFILTRATION,
    LATERAL_MOVEMENT,
    PRIVILEGE_ESCALATION,
    PERSISTENCE,
    COMMAND_CONTROL,
    RECONNAISSANCE,
    EXPLOITATION,
    DEFENSE_EVASION,
    CREDENTIAL_ACCESS,
    DISCOVERY,
    COLLECTION,
    IMPACT,
    UNKNOWN
};

enum class DataSource {
    PROCESS_EVENTS,
    NETWORK_TRAFFIC,
    FILE_SYSTEM,
    REGISTRY,
    MEMORY_DUMPS,
    EVENT_LOGS,
    DNS_QUERIES,
    HTTP_TRAFFIC,
    EMAIL_LOGS,
    AUTHENTICATION_LOGS,
    SYSTEM_CALLS,
    API_CALLS,
    CUSTOM_LOGS
};

enum class HuntingStatus {
    PENDING,
    RUNNING,
    COMPLETED,
    FAILED,
    CANCELLED,
    PAUSED
};

enum class IndicatorType {
    FILE_HASH,
    IP_ADDRESS,
    DOMAIN_NAME,
    URL,
    EMAIL_ADDRESS,
    REGISTRY_KEY,
    MUTEX_NAME,
    SERVICE_NAME,
    PROCESS_NAME,
    FILE_PATH,
    CERTIFICATE_HASH,
    USER_AGENT,
    CUSTOM
};

enum class BehaviorType {
    PROCESS_INJECTION,
    HOLLOWING,
    DLL_HIJACKING,
    PRIVILEGE_ESCALATION,
    LATERAL_MOVEMENT,
    DATA_STAGING,
    EXFILTRATION,
    PERSISTENCE_MECHANISM,
    ANTI_ANALYSIS,
    COMMUNICATION_PATTERN,
    RESOURCE_CONSUMPTION,
    TIMING_PATTERN
};

enum class AnomalyType {
    STATISTICAL,
    TEMPORAL,
    FREQUENCY,
    PATTERN,
    VOLUME,
    BEHAVIORAL,
    CONTEXTUAL,
    COLLECTIVE
};

enum class HuntingMode {
    REAL_TIME,
    BATCH,
    SCHEDULED,
    INTERACTIVE,
    AUTOMATED
};

enum class AnalysisEngine {
    YARA,
    SIGMA,
    CUSTOM_RULES,
    MACHINE_LEARNING,
    STATISTICAL,
    BEHAVIORAL,
    HEURISTIC
};

enum class ThreatActorType {
    APT_GROUP,
    CYBERCRIMINAL,
    INSIDER,
    NATION_STATE,
    HACKTIVIST,
    SCRIPT_KIDDIE,
    UNKNOWN
};

// Structures
struct ThreatIndicator {
    std::string indicator_id;
    IndicatorType type;
    std::string value;
    std::string description;
    ThreatSeverity severity;
    ThreatCategory category;
    double confidence_score;
    std::vector<std::string> tags;
    std::string source;
    uint64_t first_seen;
    uint64_t last_seen;
    uint64_t expiry_time;
    bool is_active;
    std::map<std::string, std::string> metadata;
    std::vector<std::string> related_indicators;
    std::string threat_actor;
    std::string campaign;
};

struct BehaviorPattern {
    std::string pattern_id;
    std::string name;
    std::string description;
    BehaviorType type;
    std::vector<std::string> conditions;
    std::vector<DataSource> data_sources;
    std::chrono::minutes time_window;
    int threshold_count;
    double confidence_threshold;
    ThreatSeverity severity;
    bool enabled;
    uint64_t created_time;
    uint64_t last_modified;
    std::string created_by;
    int trigger_count;
    uint64_t last_triggered;
    std::map<std::string, std::string> parameters;
};

struct HuntingQuery {
    std::string query_id;
    std::string name;
    std::string description;
    HuntingType type;
    AnalysisEngine engine;
    std::string query_text;
    std::vector<DataSource> target_sources;
    std::chrono::minutes time_range;
    std::map<std::string, std::string> parameters;
    double confidence_threshold;
    ThreatSeverity min_severity;
    bool enabled;
    uint64_t created_time;
    uint64_t last_executed;
    std::string created_by;
    int execution_count;
    std::vector<std::string> tags;
};

struct AnomalyDetection {
    std::string anomaly_id;
    AnomalyType type;
    std::string description;
    DataSource data_source;
    double anomaly_score;
    double threshold;
    std::string baseline_period;
    std::map<std::string, double> metrics;
    uint64_t detection_time;
    std::vector<std::string> affected_entities;
    std::map<std::string, std::string> context;
    bool is_confirmed;
    std::string analyst_notes;
};

struct ThreatSignature {
    std::string signature_id;
    std::string name;
    std::string description;
    AnalysisEngine engine;
    std::string signature_content;
    ThreatCategory category;
    ThreatSeverity severity;
    std::vector<std::string> target_platforms;
    std::vector<std::string> target_file_types;
    double confidence_score;
    bool enabled;
    uint64_t created_time;
    uint64_t last_updated;
    std::string author;
    std::vector<std::string> references;
    std::map<std::string, std::string> metadata;
};

struct IOCMatch {
    std::string match_id;
    std::string indicator_id;
    IndicatorType indicator_type;
    std::string indicator_value;
    std::string matched_value;
    DataSource data_source;
    std::string source_location;
    uint64_t match_time;
    double confidence_score;
    std::map<std::string, std::string> context;
    bool is_false_positive;
    std::string analyst_notes;
};

struct HuntingResult {
    std::string result_id;
    std::string query_id;
    std::string session_id;
    HuntingType hunting_type;
    ThreatSeverity severity;
    ThreatCategory category;
    std::string title;
    std::string description;
    double confidence_score;
    uint64_t detection_time;
    std::vector<std::string> affected_systems;
    std::vector<std::string> affected_users;
    std::vector<IOCMatch> ioc_matches;
    std::vector<std::string> evidence;
    std::map<std::string, std::string> metadata;
    std::string analyst_assigned;
    bool is_confirmed;
    bool is_false_positive;
    std::string resolution_notes;
    uint64_t resolved_time;
};

struct HuntingSession {
    std::string session_id;
    std::string name;
    std::string description;
    HuntingMode mode;
    HuntingStatus status;
    std::vector<std::string> query_ids;
    uint64_t start_time;
    uint64_t end_time;
    uint64_t duration;
    std::string analyst;
    std::vector<std::string> target_systems;
    std::vector<DataSource> data_sources;
    int total_queries;
    int completed_queries;
    int results_found;
    double progress_percentage;
    std::map<std::string, std::string> parameters;
    std::string notes;
};

struct ThreatIntelligence {
    std::string intel_id;
    std::string source;
    std::string threat_actor;
    ThreatActorType actor_type;
    std::string campaign;
    std::vector<ThreatIndicator> indicators;
    std::vector<std::string> ttps; // Tactics, Techniques, and Procedures
    std::string description;
    ThreatSeverity severity;
    double confidence_score;
    uint64_t first_seen;
    uint64_t last_updated;
    std::vector<std::string> target_sectors;
    std::vector<std::string> target_countries;
    std::map<std::string, std::string> metadata;
    bool is_active;
};

struct HuntingStatistics {
    uint64_t total_queries_executed;
    uint64_t total_results_found;
    uint64_t total_sessions;
    uint64_t active_sessions;
    uint64_t total_indicators;
    uint64_t active_indicators;
    uint64_t total_signatures;
    uint64_t enabled_signatures;
    uint64_t ioc_matches_today;
    uint64_t anomalies_detected_today;
    uint64_t false_positives;
    uint64_t confirmed_threats;
    double average_query_time;
    double system_load;
    uint64_t data_processed_mb;
    uint64_t last_update_time;
    std::map<ThreatCategory, int> threats_by_category;
    std::map<ThreatSeverity, int> threats_by_severity;
    std::map<DataSource, int> queries_by_source;
    std::map<std::string, double> performance_metrics;
};

struct HuntingConfiguration {
    bool auto_start_hunting;
    int max_concurrent_sessions;
    int max_queries_per_session;
    std::chrono::minutes default_time_range;
    double default_confidence_threshold;
    bool enable_real_time_hunting;
    bool enable_anomaly_detection;
    bool enable_behavioral_analysis;
    bool enable_ioc_matching;
    bool enable_yara_scanning;
    bool enable_machine_learning;
    int worker_threads;
    int analysis_threads;
    std::string data_retention_days;
    std::string storage_path;
    int max_storage_size_gb;
    bool enable_compression;
    bool enable_encryption;
    std::chrono::minutes cleanup_interval;
    bool enable_threat_intel_feeds;
    std::vector<std::string> intel_feed_urls;
    std::chrono::hours intel_update_interval;
    bool enable_notifications;
    std::vector<std::string> notification_emails;
    std::string smtp_server;
    int smtp_port;
    bool enable_api;
    int api_port;
    std::string api_key;
    bool enable_logging;
    std::string log_level;
    std::string log_path;
};

// Callback types
using HuntingResultCallback = std::function<void(const HuntingResult&)>;
using AnomalyCallback = std::function<void(const AnomalyDetection&)>;
using IOCMatchCallback = std::function<void(const IOCMatch&)>;
using SessionCallback = std::function<void(const HuntingSession&)>;

// Main ThreatHunting class
class ThreatHunting {
public:
    ThreatHunting();
    ~ThreatHunting();

    // Lifecycle management
    bool Initialize();
    bool Start();
    bool Stop();
    void Shutdown();

    // Query management
    bool AddHuntingQuery(const HuntingQuery& query);
    bool RemoveHuntingQuery(const std::string& query_id);
    bool UpdateHuntingQuery(const HuntingQuery& query);
    std::vector<HuntingQuery> GetHuntingQueries() const;
    HuntingQuery GetHuntingQuery(const std::string& query_id) const;
    bool EnableQuery(const std::string& query_id, bool enabled);

    // Session management
    std::string CreateHuntingSession(const std::string& name, const std::string& description, 
                                   HuntingMode mode, const std::vector<std::string>& query_ids);
    bool StartSession(const std::string& session_id);
    bool StopSession(const std::string& session_id);
    bool PauseSession(const std::string& session_id);
    bool ResumeSession(const std::string& session_id);
    HuntingSession GetSession(const std::string& session_id) const;
    std::vector<HuntingSession> GetActiveSessions() const;
    std::vector<HuntingSession> GetAllSessions() const;

    // Threat indicator management
    bool AddThreatIndicator(const ThreatIndicator& indicator);
    bool RemoveThreatIndicator(const std::string& indicator_id);
    bool UpdateThreatIndicator(const ThreatIndicator& indicator);
    std::vector<ThreatIndicator> GetThreatIndicators() const;
    std::vector<ThreatIndicator> GetActiveIndicators() const;
    bool CheckIndicator(const std::string& value, IndicatorType type) const;

    // Signature management
    bool AddThreatSignature(const ThreatSignature& signature);
    bool RemoveThreatSignature(const std::string& signature_id);
    bool UpdateThreatSignature(const ThreatSignature& signature);
    std::vector<ThreatSignature> GetThreatSignatures() const;
    bool EnableSignature(const std::string& signature_id, bool enabled);

    // Behavior pattern management
    bool AddBehaviorPattern(const BehaviorPattern& pattern);
    bool RemoveBehaviorPattern(const std::string& pattern_id);
    bool UpdateBehaviorPattern(const BehaviorPattern& pattern);
    std::vector<BehaviorPattern> GetBehaviorPatterns() const;
    bool EnablePattern(const std::string& pattern_id, bool enabled);

    // Hunting execution
    std::vector<HuntingResult> ExecuteQuery(const std::string& query_id);
    std::vector<HuntingResult> ExecuteCustomQuery(const std::string& query_text, 
                                                 HuntingType type, AnalysisEngine engine);
    bool ExecuteQueryAsync(const std::string& query_id, const std::string& session_id);

    // IOC matching
    std::vector<IOCMatch> ScanForIOCs(const std::vector<std::string>& data);
    std::vector<IOCMatch> ScanFile(const std::string& file_path);
    std::vector<IOCMatch> ScanMemory(DWORD process_id);
    std::vector<IOCMatch> ScanNetwork(const std::string& pcap_file);

    // Anomaly detection
    std::vector<AnomalyDetection> DetectAnomalies(DataSource source, 
                                                 const std::chrono::minutes& time_window);
    bool EnableAnomalyDetection(DataSource source, bool enabled);
    bool SetAnomalyThreshold(DataSource source, double threshold);

    // Behavioral analysis
    std::vector<HuntingResult> AnalyzeBehavior(const std::vector<std::string>& events);
    bool EnableBehavioralAnalysis(bool enabled);
    std::vector<BehaviorPattern> GetTriggeredPatterns() const;

    // YARA scanning
    std::vector<HuntingResult> YaraScanFile(const std::string& file_path);
    std::vector<HuntingResult> YaraScanDirectory(const std::string& directory_path, bool recursive);
    std::vector<HuntingResult> YaraScanMemory(DWORD process_id);
    bool LoadYaraRules(const std::string& rules_file);

    // Threat intelligence
    bool AddThreatIntelligence(const ThreatIntelligence& intel);
    std::vector<ThreatIntelligence> GetThreatIntelligence() const;
    bool UpdateThreatIntelFeeds();
    std::vector<ThreatIndicator> GetIndicatorsByActor(const std::string& actor) const;
    std::vector<ThreatIndicator> GetIndicatorsByCampaign(const std::string& campaign) const;

    // Results management
    std::vector<HuntingResult> GetResults(const std::string& session_id) const;
    std::vector<HuntingResult> GetResultsByCategory(ThreatCategory category) const;
    std::vector<HuntingResult> GetResultsBySeverity(ThreatSeverity severity) const;
    bool MarkResultAsConfirmed(const std::string& result_id, const std::string& analyst);
    bool MarkResultAsFalsePositive(const std::string& result_id, const std::string& reason);

    // Real-time monitoring
    bool StartRealTimeHunting();
    bool StopRealTimeHunting();
    bool IsRealTimeHuntingActive() const;

    // Statistics and reporting
    HuntingStatistics GetStatistics() const;
    std::map<std::string, double> GetPerformanceMetrics() const;
    std::vector<HuntingResult> GenerateReport(const std::chrono::hours& time_range) const;

    // Configuration
    bool SetConfiguration(const HuntingConfiguration& config);
    HuntingConfiguration GetConfiguration() const;
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file) const;

    // Callbacks
    void SetResultCallback(HuntingResultCallback callback);
    void SetAnomalyCallback(AnomalyCallback callback);
    void SetIOCMatchCallback(IOCMatchCallback callback);
    void SetSessionCallback(SessionCallback callback);

    // Data export/import
    bool ExportResults(const std::string& file_path, const std::vector<std::string>& result_ids) const;
    bool ImportIndicators(const std::string& file_path);
    bool ExportIndicators(const std::string& file_path) const;

private:
    // Internal state
    bool m_initialized;
    bool m_running;
    std::atomic<bool> m_shutdown_requested;
    bool m_real_time_hunting_active;
    mutable std::mutex m_mutex;

    // Configuration
    HuntingConfiguration m_configuration;

    // Data storage
    std::unordered_map<std::string, HuntingQuery> m_queries;
    std::unordered_map<std::string, HuntingSession> m_sessions;
    std::unordered_map<std::string, ThreatIndicator> m_indicators;
    std::unordered_map<std::string, ThreatSignature> m_signatures;
    std::unordered_map<std::string, BehaviorPattern> m_patterns;
    std::unordered_map<std::string, HuntingResult> m_results;
    std::unordered_map<std::string, AnomalyDetection> m_anomalies;
    std::unordered_map<std::string, ThreatIntelligence> m_threat_intel;
    mutable std::mutex m_data_mutex;

    // Threading
    std::vector<std::thread> m_worker_threads;
    std::thread m_monitoring_thread;
    std::thread m_anomaly_thread;
    std::thread m_intel_thread;
    std::thread m_cleanup_thread;

    // Queues
    std::queue<std::string> m_query_queue;
    std::queue<std::string> m_scan_queue;
    std::queue<AnomalyDetection> m_anomaly_queue;
    mutable std::mutex m_queue_mutex;

    // Statistics
    HuntingStatistics m_statistics;
    std::map<std::string, double> m_performance_metrics;
    mutable std::mutex m_statistics_mutex;

    // Callbacks
    HuntingResultCallback m_result_callback;
    AnomalyCallback m_anomaly_callback;
    IOCMatchCallback m_ioc_callback;
    SessionCallback m_session_callback;

    // Analysis engines
    std::map<AnalysisEngine, bool> m_engine_status;
    
    // Internal methods
    bool InitializeEngines();
    bool LoadDefaultQueries();
    bool LoadDefaultIndicators();
    bool LoadDefaultSignatures();
    bool LoadDefaultPatterns();
    
    // Threading methods
    void WorkerThread();
    void MonitoringThread();
    void AnomalyDetectionThread();
    void ThreatIntelThread();
    void CleanupThread();
    
    // Query execution
    std::vector<HuntingResult> ExecuteSignatureQuery(const HuntingQuery& query);
    std::vector<HuntingResult> ExecuteBehaviorQuery(const HuntingQuery& query);
    std::vector<HuntingResult> ExecuteAnomalyQuery(const HuntingQuery& query);
    std::vector<HuntingResult> ExecuteIOCQuery(const HuntingQuery& query);
    std::vector<HuntingResult> ExecuteYaraQuery(const HuntingQuery& query);
    std::vector<HuntingResult> ExecuteCustomQuery(const HuntingQuery& query);
    
    // Analysis methods
    std::vector<IOCMatch> MatchIndicators(const std::vector<std::string>& data);
    std::vector<AnomalyDetection> DetectStatisticalAnomalies(DataSource source);
    std::vector<BehaviorPattern> AnalyzePatterns(const std::vector<std::string>& events);
    
    // Data processing
    bool ProcessData(DataSource source, const std::vector<std::string>& data);
    bool IndexData(const std::string& data, DataSource source);
    
    // Utility methods
    std::string GenerateSessionId();
    std::string GenerateResultId();
    std::string GenerateAnomalyId();
    std::string GenerateMatchId();
    uint64_t GetCurrentTimestampMs() const;
    
    // Validation
    bool ValidateQuery(const HuntingQuery& query) const;
    bool ValidateIndicator(const ThreatIndicator& indicator) const;
    bool ValidateSignature(const ThreatSignature& signature) const;
    bool ValidatePattern(const BehaviorPattern& pattern) const;
    
    // Cleanup
    void CleanupExpiredData();
    void OptimizeStorage();
    void CleanupResources();
    
    // String conversion utilities
    std::string HuntingTypeToString(HuntingType type) const;
    std::string SeverityToString(ThreatSeverity severity) const;
    std::string CategoryToString(ThreatCategory category) const;
    std::string DataSourceToString(DataSource source) const;
    std::string StatusToString(HuntingStatus status) const;
    std::string IndicatorTypeToString(IndicatorType type) const;
    std::string BehaviorTypeToString(BehaviorType type) const;
    std::string AnomalyTypeToString(AnomalyType type) const;
    std::string EngineToString(AnalysisEngine engine) const;
};

} // namespace WindowsControl