/*
 * WindowsControl Security Suite - Advanced Threat Analysis Module
 * Advanced pattern analysis and attack correlation for threat hunting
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
#include <deque>
#include <algorithm>

namespace WindowsControl {

// Forward declarations
class ThreatHunting;
class MLIntegrationEngine;

// Enumerations
enum class AttackPhase {
    RECONNAISSANCE,
    INITIAL_ACCESS,
    EXECUTION,
    PERSISTENCE,
    PRIVILEGE_ESCALATION,
    DEFENSE_EVASION,
    CREDENTIAL_ACCESS,
    DISCOVERY,
    LATERAL_MOVEMENT,
    COLLECTION,
    COMMAND_AND_CONTROL,
    EXFILTRATION,
    IMPACT,
    UNKNOWN
};

enum class AttackTechnique {
    // Initial Access
    SPEARPHISHING_ATTACHMENT,
    SPEARPHISHING_LINK,
    DRIVE_BY_COMPROMISE,
    EXPLOIT_PUBLIC_FACING_APP,
    EXTERNAL_REMOTE_SERVICES,
    HARDWARE_ADDITIONS,
    REPLICATION_THROUGH_REMOVABLE_MEDIA,
    SUPPLY_CHAIN_COMPROMISE,
    TRUSTED_RELATIONSHIP,
    VALID_ACCOUNTS,
    
    // Execution
    COMMAND_AND_SCRIPTING_INTERPRETER,
    CONTAINER_ADMINISTRATION_COMMAND,
    DEPLOY_CONTAINER,
    EXPLOITATION_FOR_CLIENT_EXECUTION,
    INTER_PROCESS_COMMUNICATION,
    NATIVE_API,
    SCHEDULED_TASK_JOB,
    SHARED_MODULES,
    SOFTWARE_DEPLOYMENT_TOOLS,
    SYSTEM_SERVICES,
    USER_EXECUTION,
    WINDOWS_MANAGEMENT_INSTRUMENTATION,
    
    // Persistence
    ACCOUNT_MANIPULATION,
    BOOT_OR_LOGON_AUTOSTART_EXECUTION,
    BOOT_OR_LOGON_INITIALIZATION_SCRIPTS,
    BROWSER_EXTENSIONS,
    COMPROMISE_CLIENT_SOFTWARE_BINARY,
    CREATE_ACCOUNT,
    CREATE_OR_MODIFY_SYSTEM_PROCESS,
    EVENT_TRIGGERED_EXECUTION,
    EXTERNAL_REMOTE_SERVICES_PERSIST,
    HIJACK_EXECUTION_FLOW,
    IMPLANT_INTERNAL_IMAGE,
    MODIFY_AUTHENTICATION_PROCESS,
    OFFICE_APPLICATION_STARTUP,
    PRE_OS_BOOT,
    SCHEDULED_TASK_JOB_PERSIST,
    SERVER_SOFTWARE_COMPONENT,
    TRAFFIC_SIGNALING,
    VALID_ACCOUNTS_PERSIST,
    
    // Defense Evasion
    ABUSE_ELEVATION_CONTROL_MECHANISM,
    ACCESS_TOKEN_MANIPULATION,
    BINARY_PADDING,
    BUILD_IMAGE_ON_HOST,
    DEBUGGER_EVASION,
    DEOBFUSCATE_DECODE_FILES_OR_INFORMATION,
    DEPLOY_CONTAINER_EVASION,
    DIRECT_VOLUME_ACCESS,
    DOMAIN_POLICY_MODIFICATION,
    EXECUTION_GUARDRAILS,
    EXPLOITATION_FOR_DEFENSE_EVASION,
    FILE_AND_DIRECTORY_PERMISSIONS_MODIFICATION,
    HIDE_ARTIFACTS,
    HIJACK_EXECUTION_FLOW_EVASION,
    IMPAIR_DEFENSES,
    INDICATOR_REMOVAL_ON_HOST,
    INDIRECT_COMMAND_EXECUTION,
    MASQUERADING,
    MODIFY_AUTHENTICATION_PROCESS_EVASION,
    MODIFY_CLOUD_COMPUTE_INFRASTRUCTURE,
    MODIFY_REGISTRY,
    MODIFY_SYSTEM_IMAGE,
    NETWORK_BOUNDARY_BRIDGING,
    OBFUSCATED_FILES_OR_INFORMATION,
    PLIST_FILE_MODIFICATION,
    PROCESS_INJECTION,
    REFLECTIVE_CODE_LOADING,
    ROGUE_DOMAIN_CONTROLLER,
    ROOTKIT,
    SUBVERT_TRUST_CONTROLS,
    SYSTEM_BINARY_PROXY_EXECUTION,
    TEMPLATE_INJECTION,
    TRAFFIC_SIGNALING_EVASION,
    TRUSTED_DEVELOPER_UTILITIES_PROXY_EXECUTION,
    UNUSED_UNSUPPORTED_CLOUD_REGIONS,
    USE_ALTERNATE_AUTHENTICATION_MATERIAL,
    VALID_ACCOUNTS_EVASION,
    VIRTUALIZATION_SANDBOX_EVASION,
    WEAKEN_ENCRYPTION,
    XSL_SCRIPT_PROCESSING,
    
    UNKNOWN_TECHNIQUE
};

enum class CorrelationStrength {
    WEAK = 1,
    MODERATE = 2,
    STRONG = 3,
    VERY_STRONG = 4,
    DEFINITIVE = 5
};

enum class AttackConfidence {
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4
};

enum class PatternType {
    SEQUENTIAL,
    PARALLEL,
    CONDITIONAL,
    TEMPORAL,
    BEHAVIORAL,
    NETWORK,
    FILE_SYSTEM,
    REGISTRY,
    PROCESS,
    MEMORY,
    HYBRID
};

enum class AnalysisMode {
    REAL_TIME,
    BATCH,
    HISTORICAL,
    PREDICTIVE,
    FORENSIC
};

// Structures
struct AttackEvent {
    std::string event_id;
    AttackPhase phase;
    AttackTechnique technique;
    std::string description;
    uint64_t timestamp;
    std::string source_ip;
    std::string target_ip;
    std::string process_name;
    DWORD process_id;
    std::string user_account;
    std::string command_line;
    std::vector<std::string> file_paths;
    std::vector<std::string> registry_keys;
    std::vector<std::string> network_connections;
    std::map<std::string, std::string> metadata;
    double confidence_score;
    std::vector<std::string> indicators;
    std::string raw_data;
};

struct AttackPattern {
    std::string pattern_id;
    std::string name;
    std::string description;
    PatternType type;
    std::vector<AttackPhase> phases;
    std::vector<AttackTechnique> techniques;
    std::vector<std::string> event_sequence;
    std::chrono::milliseconds time_window;
    double min_confidence;
    int min_events;
    std::map<std::string, std::string> conditions;
    std::vector<std::string> tags;
    bool enabled;
    uint64_t created_time;
    uint64_t last_updated;
    std::string author;
    int priority;
};

struct EventCorrelation {
    std::string correlation_id;
    std::vector<std::string> event_ids;
    CorrelationStrength strength;
    double correlation_score;
    std::string correlation_type;
    std::chrono::milliseconds time_span;
    std::map<std::string, std::string> correlation_factors;
    uint64_t detected_time;
};

struct AttackChain {
    std::string chain_id;
    std::string attack_name;
    std::vector<AttackEvent> events;
    std::vector<EventCorrelation> correlations;
    std::vector<AttackPhase> phases_detected;
    AttackConfidence confidence;
    double overall_score;
    uint64_t start_time;
    uint64_t end_time;
    std::string primary_target;
    std::vector<std::string> affected_systems;
    std::string threat_actor;
    std::string campaign;
    std::vector<std::string> ttps;
    std::map<std::string, std::string> attribution;
    bool is_active;
    bool is_confirmed;
};

struct BehavioralBaseline {
    std::string baseline_id;
    std::string entity_type; // user, process, system, network
    std::string entity_id;
    std::map<std::string, double> normal_metrics;
    std::map<std::string, std::pair<double, double>> metric_ranges; // min, max
    std::chrono::hours learning_period;
    uint64_t last_updated;
    int sample_count;
    double confidence_level;
    std::map<std::string, std::vector<double>> historical_data;
};

struct AnomalyScore {
    std::string entity_id;
    std::string metric_name;
    double current_value;
    double baseline_value;
    double deviation_score;
    double anomaly_score;
    std::string anomaly_type;
    uint64_t detection_time;
    std::map<std::string, std::string> context;
};

struct ThreatIntelligenceMatch {
    std::string match_id;
    std::string intel_source;
    std::string indicator_value;
    std::string indicator_type;
    std::string threat_actor;
    std::string campaign;
    std::vector<std::string> ttps;
    double confidence_score;
    uint64_t match_time;
    std::string context;
    std::map<std::string, std::string> metadata;
};

struct AdvancedAnalysisResult {
    std::string analysis_id;
    std::string analysis_type;
    std::vector<AttackChain> detected_chains;
    std::vector<AttackPattern> matched_patterns;
    std::vector<AnomalyScore> anomalies;
    std::vector<ThreatIntelligenceMatch> intel_matches;
    double overall_threat_score;
    AttackConfidence confidence_level;
    std::vector<std::string> recommendations;
    std::map<std::string, std::string> analysis_metadata;
    uint64_t analysis_time;
    std::chrono::milliseconds processing_time;
};

struct AnalysisConfiguration {
    AnalysisMode mode;
    std::chrono::minutes analysis_window;
    double min_correlation_score;
    double min_anomaly_threshold;
    int max_concurrent_analyses;
    bool enable_ml_analysis;
    bool enable_behavioral_analysis;
    bool enable_pattern_matching;
    bool enable_threat_intel_correlation;
    bool enable_real_time_alerts;
    std::string output_format;
    std::vector<std::string> data_sources;
    std::map<std::string, double> technique_weights;
    std::map<std::string, double> phase_weights;
};

// Callback types
using AttackChainCallback = std::function<void(const AttackChain&)>;
using AnomalyDetectedCallback = std::function<void(const AnomalyScore&)>;
using PatternMatchCallback = std::function<void(const AttackPattern&, const std::vector<AttackEvent>&)>;
using ThreatIntelCallback = std::function<void(const ThreatIntelligenceMatch&)>;

// Main Advanced Threat Analysis class
class AdvancedThreatAnalysis {
public:
    AdvancedThreatAnalysis();
    ~AdvancedThreatAnalysis();

    // Lifecycle management
    bool Initialize();
    bool Start();
    bool Stop();
    void Shutdown();

    // Configuration
    bool SetConfiguration(const AnalysisConfiguration& config);
    AnalysisConfiguration GetConfiguration() const;
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file) const;

    // Pattern management
    bool AddAttackPattern(const AttackPattern& pattern);
    bool RemoveAttackPattern(const std::string& pattern_id);
    bool UpdateAttackPattern(const AttackPattern& pattern);
    std::vector<AttackPattern> GetAttackPatterns() const;
    bool EnablePattern(const std::string& pattern_id, bool enabled);

    // Event processing
    bool ProcessEvent(const AttackEvent& event);
    bool ProcessEvents(const std::vector<AttackEvent>& events);
    std::vector<AttackEvent> GetRecentEvents(const std::chrono::minutes& time_window) const;

    // Analysis execution
    AdvancedAnalysisResult AnalyzeEvents(const std::vector<AttackEvent>& events);
    AdvancedAnalysisResult AnalyzeTimeWindow(const std::chrono::minutes& window);
    std::vector<AttackChain> DetectAttackChains(const std::vector<AttackEvent>& events);
    std::vector<EventCorrelation> CorrelateEvents(const std::vector<AttackEvent>& events);

    // Pattern matching
    std::vector<AttackPattern> MatchPatterns(const std::vector<AttackEvent>& events);
    bool CheckPatternMatch(const AttackPattern& pattern, const std::vector<AttackEvent>& events);
    double CalculatePatternScore(const AttackPattern& pattern, const std::vector<AttackEvent>& events);

    // Behavioral analysis
    bool CreateBehavioralBaseline(const std::string& entity_type, const std::string& entity_id);
    bool UpdateBehavioralBaseline(const std::string& baseline_id, const std::vector<AttackEvent>& events);
    std::vector<AnomalyScore> DetectBehavioralAnomalies(const std::vector<AttackEvent>& events);
    BehavioralBaseline GetBehavioralBaseline(const std::string& baseline_id) const;

    // Threat intelligence correlation
    std::vector<ThreatIntelligenceMatch> CorrelateWithThreatIntel(const std::vector<AttackEvent>& events);
    bool AddThreatIntelligenceSource(const std::string& source_name, const std::string& source_url);
    bool UpdateThreatIntelligence();

    // Attack chain analysis
    AttackChain BuildAttackChain(const std::vector<AttackEvent>& correlated_events);
    std::vector<AttackChain> GetActiveAttackChains() const;
    bool ConfirmAttackChain(const std::string& chain_id, const std::string& analyst);
    bool MarkAttackChainFalsePositive(const std::string& chain_id, const std::string& reason);

    // Real-time monitoring
    bool StartRealTimeAnalysis();
    bool StopRealTimeAnalysis();
    bool IsRealTimeAnalysisActive() const;

    // Statistics and reporting
    std::map<std::string, int> GetAttackPhaseStatistics() const;
    std::map<std::string, int> GetTechniqueStatistics() const;
    std::vector<AttackChain> GenerateAttackReport(const std::chrono::hours& time_range) const;
    double GetOverallThreatLevel() const;

    // Integration with other modules
    bool IntegrateWithThreatHunting(std::shared_ptr<ThreatHunting> threat_hunting);
    bool IntegrateWithMLEngine(std::shared_ptr<MLIntegrationEngine> ml_engine);

    // Callbacks
    void SetAttackChainCallback(AttackChainCallback callback);
    void SetAnomalyCallback(AnomalyDetectedCallback callback);
    void SetPatternMatchCallback(PatternMatchCallback callback);
    void SetThreatIntelCallback(ThreatIntelCallback callback);

    // Data export/import
    bool ExportAnalysisResults(const std::string& file_path, const std::vector<std::string>& analysis_ids) const;
    bool ImportAttackPatterns(const std::string& file_path);
    bool ExportAttackPatterns(const std::string& file_path) const;

private:
    // Internal state
    bool m_initialized;
    bool m_running;
    std::atomic<bool> m_shutdown_requested;
    bool m_real_time_analysis_active;
    mutable std::mutex m_mutex;

    // Configuration
    AnalysisConfiguration m_configuration;

    // Data storage
    std::unordered_map<std::string, AttackPattern> m_patterns;
    std::deque<AttackEvent> m_event_buffer;
    std::unordered_map<std::string, AttackChain> m_attack_chains;
    std::unordered_map<std::string, BehavioralBaseline> m_baselines;
    std::unordered_map<std::string, AdvancedAnalysisResult> m_analysis_results;
    std::vector<ThreatIntelligenceMatch> m_intel_matches;
    mutable std::mutex m_data_mutex;

    // Threading
    std::vector<std::thread> m_analysis_threads;
    std::thread m_correlation_thread;
    std::thread m_baseline_thread;
    std::thread m_intel_thread;
    std::thread m_cleanup_thread;

    // Queues
    std::queue<AttackEvent> m_event_queue;
    std::queue<std::vector<AttackEvent>> m_analysis_queue;
    mutable std::mutex m_queue_mutex;

    // Statistics
    std::map<AttackPhase, int> m_phase_counts;
    std::map<AttackTechnique, int> m_technique_counts;
    std::map<std::string, double> m_performance_metrics;
    mutable std::mutex m_statistics_mutex;

    // Callbacks
    AttackChainCallback m_attack_chain_callback;
    AnomalyDetectedCallback m_anomaly_callback;
    PatternMatchCallback m_pattern_match_callback;
    ThreatIntelCallback m_threat_intel_callback;

    // Integration
    std::shared_ptr<ThreatHunting> m_threat_hunting;
    std::shared_ptr<MLIntegrationEngine> m_ml_engine;

    // Internal methods
    bool LoadDefaultPatterns();
    bool InitializeBaselines();
    
    // Threading methods
    void AnalysisThread();
    void CorrelationThread();
    void BaselineUpdateThread();
    void ThreatIntelThread();
    void CleanupThread();
    
    // Analysis methods
    std::vector<EventCorrelation> FindEventCorrelations(const std::vector<AttackEvent>& events);
    double CalculateCorrelationScore(const AttackEvent& event1, const AttackEvent& event2);
    bool AreEventsCorrelated(const AttackEvent& event1, const AttackEvent& event2);
    
    // Pattern analysis
    bool MatchSequentialPattern(const AttackPattern& pattern, const std::vector<AttackEvent>& events);
    bool MatchParallelPattern(const AttackPattern& pattern, const std::vector<AttackEvent>& events);
    bool MatchTemporalPattern(const AttackPattern& pattern, const std::vector<AttackEvent>& events);
    
    // Behavioral analysis
    void UpdateEntityBaseline(const std::string& entity_id, const AttackEvent& event);
    double CalculateAnomalyScore(const BehavioralBaseline& baseline, const AttackEvent& event);
    bool IsAnomalous(const BehavioralBaseline& baseline, const AttackEvent& event, double threshold);
    
    // Threat intelligence
    bool MatchThreatIndicator(const AttackEvent& event, const std::string& indicator);
    std::vector<std::string> ExtractIndicators(const AttackEvent& event);
    
    // Utility methods
    std::string GenerateAnalysisId();
    std::string GenerateChainId();
    std::string GenerateCorrelationId();
    std::string GenerateBaselineId();
    uint64_t GetCurrentTimestampMs() const;
    
    // Validation
    bool ValidateEvent(const AttackEvent& event) const;
    bool ValidatePattern(const AttackPattern& pattern) const;
    
    // Cleanup
    void CleanupOldEvents();
    void CleanupOldAnalysisResults();
    void OptimizeDataStructures();
    
    // String conversion utilities
    std::string AttackPhaseToString(AttackPhase phase) const;
    std::string AttackTechniqueToString(AttackTechnique technique) const;
    std::string CorrelationStrengthToString(CorrelationStrength strength) const;
    std::string AttackConfidenceToString(AttackConfidence confidence) const;
    std::string PatternTypeToString(PatternType type) const;
    
    AttackPhase StringToAttackPhase(const std::string& phase) const;
    AttackTechnique StringToAttackTechnique(const std::string& technique) const;
};

} // namespace WindowsControl