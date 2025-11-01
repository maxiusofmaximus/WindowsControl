#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <set>
#include <memory>
#include <chrono>
#include <functional>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <atomic>
#include <regex>

namespace WindowsControl {
namespace ThreatHunting {

// Enumeraciones
enum class HuntingMethod {
    SIGNATURE_BASED,
    BEHAVIORAL_ANALYSIS,
    ANOMALY_DETECTION,
    IOC_MATCHING,
    YARA_RULES,
    STATISTICAL_ANALYSIS,
    MACHINE_LEARNING,
    CORRELATION_ANALYSIS,
    TIMELINE_ANALYSIS,
    GRAPH_ANALYSIS
};

enum class ThreatType {
    UNKNOWN,
    MALWARE,
    APT,
    INSIDER_THREAT,
    LATERAL_MOVEMENT,
    DATA_EXFILTRATION,
    PRIVILEGE_ESCALATION,
    PERSISTENCE,
    COMMAND_AND_CONTROL,
    RECONNAISSANCE,
    CREDENTIAL_THEFT,
    RANSOMWARE,
    ROOTKIT,
    BACKDOOR,
    TROJAN,
    WORM,
    SPYWARE,
    ADWARE,
    PHISHING,
    SOCIAL_ENGINEERING
};

enum class ThreatSeverity {
    INFO,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

enum class HuntStatus {
    PENDING,
    RUNNING,
    COMPLETED,
    FAILED,
    CANCELLED,
    PAUSED
};

enum class EvidenceType {
    FILE_HASH,
    NETWORK_TRAFFIC,
    REGISTRY_KEY,
    PROCESS_EXECUTION,
    MEMORY_ARTIFACT,
    LOG_ENTRY,
    BEHAVIORAL_PATTERN,
    STATISTICAL_ANOMALY,
    CORRELATION_RESULT,
    TIMELINE_EVENT
};

enum class ConfidenceLevel {
    VERY_LOW,
    LOW,
    MEDIUM,
    HIGH,
    VERY_HIGH
};

enum class DataSource {
    WINDOWS_EVENT_LOGS,
    SYSMON,
    PROCESS_MONITOR,
    NETWORK_MONITOR,
    FILE_SYSTEM_MONITOR,
    REGISTRY_MONITOR,
    MEMORY_DUMPS,
    NETWORK_CAPTURES,
    THREAT_INTELLIGENCE,
    EXTERNAL_FEEDS,
    CUSTOM_LOGS
};

// Estructuras de datos
struct IOC {
    std::string ioc_id;
    std::string ioc_value;
    std::string ioc_type; // hash, ip, domain, url, etc.
    ThreatType threat_type;
    ThreatSeverity severity;
    std::string description;
    std::string source;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_seen;
    bool is_active;
    std::map<std::string, std::string> metadata;
    std::vector<std::string> tags;
    double confidence_score;
};

struct YaraRule {
    std::string rule_id;
    std::string rule_name;
    std::string rule_content;
    ThreatType threat_type;
    ThreatSeverity severity;
    std::string description;
    std::string author;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_updated;
    bool is_enabled;
    std::vector<std::string> tags;
    std::map<std::string, std::string> metadata;
    uint32_t match_count;
    std::chrono::system_clock::time_point last_match;
};

struct HuntingQuery {
    std::string query_id;
    std::string query_name;
    std::string description;
    std::string query_content;
    HuntingMethod method;
    ThreatType target_threat_type;
    std::vector<DataSource> data_sources;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_executed;
    bool is_enabled;
    std::string author;
    std::vector<std::string> tags;
    std::map<std::string, std::string> parameters;
    uint32_t execution_count;
    uint32_t match_count;
    double average_execution_time_ms;
};

struct Evidence {
    std::string evidence_id;
    EvidenceType evidence_type;
    std::string description;
    std::string source_system;
    std::string source_file;
    std::chrono::system_clock::time_point timestamp;
    std::chrono::system_clock::time_point collected_time;
    std::map<std::string, std::string> attributes;
    std::vector<uint8_t> raw_data;
    std::string hash_md5;
    std::string hash_sha1;
    std::string hash_sha256;
    bool is_verified;
    ConfidenceLevel confidence;
    std::vector<std::string> related_iocs;
    std::vector<std::string> related_rules;
};

struct ThreatHit {
    std::string hit_id;
    std::string hunt_id;
    std::string query_id;
    ThreatType threat_type;
    ThreatSeverity severity;
    ConfidenceLevel confidence;
    std::string description;
    std::chrono::system_clock::time_point detected_time;
    std::string affected_system;
    std::string affected_user;
    std::vector<std::string> evidence_ids;
    std::vector<std::string> matched_iocs;
    std::vector<std::string> matched_rules;
    std::map<std::string, std::string> context;
    bool is_confirmed;
    bool is_false_positive;
    std::string analyst_notes;
    std::chrono::system_clock::time_point resolution_time;
    double risk_score;
    std::vector<std::string> mitigation_actions;
};

struct HuntingSession {
    std::string session_id;
    std::string session_name;
    std::string description;
    std::vector<std::string> query_ids;
    std::chrono::system_clock::time_point start_time;
    std::chrono::system_clock::time_point end_time;
    HuntStatus status;
    std::string analyst;
    std::vector<std::string> target_systems;
    std::chrono::system_clock::time_point time_range_start;
    std::chrono::system_clock::time_point time_range_end;
    uint32_t total_queries;
    uint32_t completed_queries;
    uint32_t total_hits;
    uint32_t confirmed_threats;
    std::map<std::string, std::string> session_metadata;
    std::vector<std::string> notes;
};

struct ThreatIntelligence {
    std::string intel_id;
    std::string source;
    ThreatType threat_type;
    std::string threat_actor;
    std::string campaign;
    std::vector<IOC> iocs;
    std::vector<std::string> ttps; // Tactics, Techniques, and Procedures
    std::string description;
    std::chrono::system_clock::time_point published_time;
    std::chrono::system_clock::time_point last_updated;
    ConfidenceLevel confidence;
    std::vector<std::string> tags;
    std::map<std::string, std::string> metadata;
    bool is_active;
};

struct HuntingConfig {
    // Configuración general
    bool enable_real_time_hunting;
    bool enable_scheduled_hunting;
    std::chrono::seconds hunting_interval;
    std::chrono::seconds ioc_update_interval;
    
    // Métodos de caza habilitados
    std::set<HuntingMethod> enabled_methods;
    
    // Configuración de datos
    std::vector<DataSource> monitored_sources;
    std::string data_directory;
    std::chrono::hours data_retention_period;
    uint64_t max_storage_size_gb;
    bool enable_data_compression;
    
    // Configuración de rendimiento
    uint32_t worker_thread_count;
    uint32_t analysis_thread_count;
    uint32_t max_memory_usage_mb;
    uint32_t query_queue_size;
    std::chrono::seconds query_timeout;
    
    // Configuración de alertas
    bool enable_alerting;
    ThreatSeverity minimum_alert_severity;
    ConfidenceLevel minimum_alert_confidence;
    std::chrono::seconds alert_suppression_time;
    
    // Configuración de IOCs
    bool enable_ioc_feeds;
    std::vector<std::string> ioc_feed_urls;
    std::chrono::seconds ioc_feed_update_interval;
    bool enable_custom_iocs;
    
    // Configuración de YARA
    bool enable_yara_scanning;
    std::string yara_rules_directory;
    bool enable_yara_rule_updates;
    std::chrono::seconds yara_update_interval;
    
    // Configuración de ML
    bool enable_ml_models;
    std::string model_directory;
    bool enable_model_retraining;
    std::chrono::hours model_retrain_interval;
    
    // Configuración de correlación
    bool enable_correlation_analysis;
    std::chrono::seconds correlation_window;
    uint32_t minimum_correlation_events;
    
    // Configuración de exportación
    bool enable_siem_integration;
    std::string siem_endpoint;
    bool enable_json_export;
    std::string export_directory;
    
    // Configuración de inteligencia de amenazas
    bool enable_threat_intelligence;
    std::vector<std::string> threat_intel_feeds;
    std::chrono::hours threat_intel_update_interval;
};

// Callbacks
using ThreatHitCallback = std::function<void(const ThreatHit&)>;
using HuntingSessionCallback = std::function<void(const HuntingSession&)>;
using IOCMatchCallback = std::function<void(const IOC&, const Evidence&)>;
using YaraMatchCallback = std::function<void(const YaraRule&, const Evidence&)>;

// Clase principal
class ThreatHunter {
public:
    ThreatHunter();
    ~ThreatHunter();
    
    // Gestión del ciclo de vida
    bool Initialize(const HuntingConfig& config = HuntingConfig{});
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const;
    
    // Configuración
    bool UpdateConfig(const HuntingConfig& config);
    HuntingConfig GetConfig() const;
    
    // Gestión de IOCs
    bool AddIOC(const IOC& ioc);
    bool UpdateIOC(const IOC& ioc);
    bool RemoveIOC(const std::string& ioc_id);
    IOC GetIOC(const std::string& ioc_id) const;
    std::vector<IOC> GetAllIOCs() const;
    std::vector<IOC> SearchIOCs(const std::string& query) const;
    bool ImportIOCs(const std::string& file_path);
    bool ExportIOCs(const std::string& file_path) const;
    
    // Gestión de reglas YARA
    bool AddYaraRule(const YaraRule& rule);
    bool UpdateYaraRule(const YaraRule& rule);
    bool RemoveYaraRule(const std::string& rule_id);
    YaraRule GetYaraRule(const std::string& rule_id) const;
    std::vector<YaraRule> GetAllYaraRules() const;
    bool ImportYaraRules(const std::string& directory_path);
    bool CompileYaraRules();
    
    // Gestión de consultas de caza
    bool AddHuntingQuery(const HuntingQuery& query);
    bool UpdateHuntingQuery(const HuntingQuery& query);
    bool RemoveHuntingQuery(const std::string& query_id);
    HuntingQuery GetHuntingQuery(const std::string& query_id) const;
    std::vector<HuntingQuery> GetAllHuntingQueries() const;
    std::vector<HuntingQuery> GetQueriesByMethod(HuntingMethod method) const;
    
    // Ejecución de caza
    std::string StartHuntingSession(const std::string& session_name, 
                                  const std::vector<std::string>& query_ids,
                                  const std::vector<std::string>& target_systems = {},
                                  std::chrono::system_clock::time_point start_time = {},
                                  std::chrono::system_clock::time_point end_time = {});
    bool StopHuntingSession(const std::string& session_id);
    bool PauseHuntingSession(const std::string& session_id);
    bool ResumeHuntingSession(const std::string& session_id);
    HuntingSession GetHuntingSession(const std::string& session_id) const;
    std::vector<HuntingSession> GetAllHuntingSessions() const;
    std::vector<HuntingSession> GetActiveHuntingSessions() const;
    
    // Ejecución de consultas individuales
    std::vector<ThreatHit> ExecuteQuery(const std::string& query_id,
                                       const std::vector<std::string>& target_systems = {},
                                       std::chrono::system_clock::time_point start_time = {},
                                       std::chrono::system_clock::time_point end_time = {});
    std::vector<ThreatHit> ExecuteCustomQuery(const HuntingQuery& query,
                                             const std::vector<std::string>& target_systems = {},
                                             std::chrono::system_clock::time_point start_time = {},
                                             std::chrono::system_clock::time_point end_time = {});
    
    // Gestión de amenazas detectadas
    std::vector<ThreatHit> GetThreatHits(const std::string& session_id = "") const;
    std::vector<ThreatHit> GetActiveThreatHits() const;
    bool ConfirmThreatHit(const std::string& hit_id, const std::string& analyst_notes = "");
    bool MarkThreatHitAsFalsePositive(const std::string& hit_id, const std::string& reason = "");
    bool AddMitigationAction(const std::string& hit_id, const std::string& action);
    
    // Gestión de evidencia
    std::string AddEvidence(const Evidence& evidence);
    Evidence GetEvidence(const std::string& evidence_id) const;
    std::vector<Evidence> GetEvidenceForHit(const std::string& hit_id) const;
    std::vector<Evidence> SearchEvidence(const std::string& query) const;
    
    // Inteligencia de amenazas
    bool AddThreatIntelligence(const ThreatIntelligence& intel);
    bool UpdateThreatIntelligence(const ThreatIntelligence& intel);
    std::vector<ThreatIntelligence> GetThreatIntelligence() const;
    std::vector<ThreatIntelligence> SearchThreatIntelligence(const std::string& query) const;
    bool UpdateThreatIntelligenceFeeds();
    
    // Análisis y correlación
    std::vector<ThreatHit> PerformCorrelationAnalysis(const std::vector<std::string>& event_ids);
    std::vector<ThreatHit> PerformTimelineAnalysis(const std::string& target_system,
                                                  std::chrono::system_clock::time_point start_time,
                                                  std::chrono::system_clock::time_point end_time);
    std::vector<ThreatHit> PerformBehavioralAnalysis(const std::string& target_entity);
    
    // Callbacks
    void SetThreatHitCallback(ThreatHitCallback callback);
    void SetHuntingSessionCallback(HuntingSessionCallback callback);
    void SetIOCMatchCallback(IOCMatchCallback callback);
    void SetYaraMatchCallback(YaraMatchCallback callback);
    
    // Búsqueda y filtrado
    std::vector<ThreatHit> SearchThreatHits(const std::string& query) const;
    std::vector<ThreatHit> FilterThreatHits(ThreatType threat_type, 
                                           ThreatSeverity min_severity = ThreatSeverity::INFO,
                                           ConfidenceLevel min_confidence = ConfidenceLevel::VERY_LOW) const;
    
    // Exportación e importación
    bool ExportHuntingResults(const std::string& session_id, const std::string& file_path) const;
    bool ImportHuntingQueries(const std::string& file_path);
    bool ExportHuntingQueries(const std::string& file_path) const;
    
    // Métricas y estadísticas
    std::map<std::string, uint64_t> GetHuntingMetrics() const;
    std::map<ThreatType, uint32_t> GetThreatTypeStatistics() const;
    std::map<HuntingMethod, uint32_t> GetMethodEffectiveness() const;
    double GetAverageFalsePositiveRate() const;
    
private:
    // Estado interno
    std::atomic<bool> m_running;
    std::atomic<bool> m_hunting;
    mutable std::mutex m_mutex;
    std::condition_variable m_cv;
    
    // Configuración
    HuntingConfig m_config;
    
    // Almacenamiento de datos
    std::unordered_map<std::string, IOC> m_iocs;
    std::unordered_map<std::string, YaraRule> m_yara_rules;
    std::unordered_map<std::string, HuntingQuery> m_hunting_queries;
    std::unordered_map<std::string, HuntingSession> m_hunting_sessions;
    std::unordered_map<std::string, ThreatHit> m_threat_hits;
    std::unordered_map<std::string, Evidence> m_evidence;
    std::unordered_map<std::string, ThreatIntelligence> m_threat_intelligence;
    
    // Colas de procesamiento
    std::queue<std::string> m_query_queue;
    std::queue<std::string> m_session_queue;
    std::queue<Evidence> m_evidence_queue;
    
    // Gestión de hilos
    std::vector<std::thread> m_worker_threads;
    std::vector<std::thread> m_analysis_threads;
    
    // Callbacks
    ThreatHitCallback m_threat_hit_callback;
    HuntingSessionCallback m_session_callback;
    IOCMatchCallback m_ioc_match_callback;
    YaraMatchCallback m_yara_match_callback;
    
    // Métodos internos - Inicialización
    bool InitializeDirectories();
    bool LoadExistingData();
    bool InitializeYaraEngine();
    bool InitializeMLModels();
    bool LoadThreatIntelligence();
    
    // Métodos internos - Hilos de trabajo
    void HuntingThread();
    void QueryExecutionThread();
    void EvidenceProcessingThread();
    void IOCUpdateThread();
    void ThreatIntelligenceUpdateThread();
    void CorrelationAnalysisThread();
    void CleanupThread();
    
    // Métodos internos - Ejecución de consultas
    std::vector<ThreatHit> ExecuteSignatureBasedQuery(const HuntingQuery& query,
                                                     const std::vector<std::string>& target_systems,
                                                     std::chrono::system_clock::time_point start_time,
                                                     std::chrono::system_clock::time_point end_time);
    std::vector<ThreatHit> ExecuteBehavioralQuery(const HuntingQuery& query,
                                                 const std::vector<std::string>& target_systems,
                                                 std::chrono::system_clock::time_point start_time,
                                                 std::chrono::system_clock::time_point end_time);
    std::vector<ThreatHit> ExecuteAnomalyDetectionQuery(const HuntingQuery& query,
                                                       const std::vector<std::string>& target_systems,
                                                       std::chrono::system_clock::time_point start_time,
                                                       std::chrono::system_clock::time_point end_time);
    std::vector<ThreatHit> ExecuteIOCMatchingQuery(const HuntingQuery& query,
                                                  const std::vector<std::string>& target_systems,
                                                  std::chrono::system_clock::time_point start_time,
                                                  std::chrono::system_clock::time_point end_time);
    std::vector<ThreatHit> ExecuteYaraQuery(const HuntingQuery& query,
                                           const std::vector<std::string>& target_systems,
                                           std::chrono::system_clock::time_point start_time,
                                           std::chrono::system_clock::time_point end_time);
    
    // Métodos internos - Análisis
    void ProcessEvidence(const Evidence& evidence);
    void PerformIOCMatching(const Evidence& evidence);
    void PerformYaraScanning(const Evidence& evidence);
    void PerformStatisticalAnalysis();
    void PerformCorrelationAnalysisInternal();
    
    // Métodos internos - Gestión de datos
    void UpdateIOCFeeds();
    void UpdateYaraRules();
    void UpdateThreatIntelligenceFeeds();
    void CleanupOldData();
    
    // Métodos internos - Utilidades
    std::string GenerateHitId();
    std::string GenerateSessionId();
    std::string GenerateEvidenceId();
    bool ValidateQuery(const HuntingQuery& query) const;
    bool ValidateIOC(const IOC& ioc) const;
    bool ValidateYaraRule(const YaraRule& rule) const;
    ThreatSeverity CalculateThreatSeverity(const ThreatHit& hit) const;
    ConfidenceLevel CalculateConfidenceLevel(const ThreatHit& hit) const;
    double CalculateRiskScore(const ThreatHit& hit) const;
    std::chrono::system_clock::time_point GetCurrentTime() const;
    
    // Métodos internos - Conversión
    std::string HuntingMethodToString(HuntingMethod method) const;
    std::string ThreatTypeToString(ThreatType type) const;
    std::string ThreatSeverityToString(ThreatSeverity severity) const;
    std::string HuntStatusToString(HuntStatus status) const;
    std::string EvidenceTypeToString(EvidenceType type) const;
    std::string ConfidenceLevelToString(ConfidenceLevel level) const;
    std::string DataSourceToString(DataSource source) const;
    
    // Clases auxiliares
    class QueryEngine;
    class IOCMatcher;
    class YaraScanner;
    class CorrelationEngine;
    class ThreatIntelligenceManager;
    class EvidenceCollector;
    
    std::unique_ptr<QueryEngine> m_query_engine;
    std::unique_ptr<IOCMatcher> m_ioc_matcher;
    std::unique_ptr<YaraScanner> m_yara_scanner;
    std::unique_ptr<CorrelationEngine> m_correlation_engine;
    std::unique_ptr<ThreatIntelligenceManager> m_threat_intel_manager;
    std::unique_ptr<EvidenceCollector> m_evidence_collector;
};

} // namespace ThreatHunting
} // namespace WindowsControl