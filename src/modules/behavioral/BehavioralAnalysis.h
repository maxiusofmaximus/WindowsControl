/*
 * WindowsControl Behavioral Analysis Engine Header
 * Advanced behavioral analysis using ML and heuristics like Kaspersky
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#ifndef WINDOWSCONTROL_BEHAVIORAL_ANALYSIS_H
#define WINDOWSCONTROL_BEHAVIORAL_ANALYSIS_H

#include <windows.h>
#include <string>
#include <vector>
#include <memory>
#include <map>
#include <unordered_map>
#include <atomic>
#include <mutex>
#include <thread>
#include <chrono>
#include <queue>
#include <functional>

namespace WindowsControl {

// Behavioral event types
enum class BehavioralEventType {
    PROCESS_CREATION,
    PROCESS_TERMINATION,
    FILE_CREATION,
    FILE_MODIFICATION,
    FILE_DELETION,
    REGISTRY_KEY_CREATION,
    REGISTRY_KEY_MODIFICATION,
    REGISTRY_KEY_DELETION,
    NETWORK_CONNECTION,
    NETWORK_COMMUNICATION,
    MEMORY_ALLOCATION,
    MEMORY_MODIFICATION,
    DLL_INJECTION,
    CODE_INJECTION,
    PRIVILEGE_ESCALATION,
    SYSTEM_CALL_HOOKING,
    DRIVER_LOADING,
    SERVICE_CREATION,
    SERVICE_MODIFICATION,
    AUTOSTART_MODIFICATION,
    FIREWALL_MODIFICATION,
    SECURITY_SOFTWARE_TAMPERING,
    ENCRYPTION_ACTIVITY,
    MASS_FILE_OPERATIONS,
    SUSPICIOUS_NETWORK_ACTIVITY,
    ANTI_ANALYSIS_BEHAVIOR,
    EVASION_TECHNIQUE,
    PERSISTENCE_MECHANISM
};

// Threat classification
enum class ThreatClassification {
    BENIGN = 0,
    SUSPICIOUS = 1,
    MALICIOUS = 2,
    CRITICAL = 3
};

// Behavioral pattern types
enum class BehavioralPattern {
    RANSOMWARE_BEHAVIOR,
    TROJAN_BEHAVIOR,
    ROOTKIT_BEHAVIOR,
    SPYWARE_BEHAVIOR,
    ADWARE_BEHAVIOR,
    BACKDOOR_BEHAVIOR,
    WORM_BEHAVIOR,
    VIRUS_BEHAVIOR,
    CRYPTOMINER_BEHAVIOR,
    APT_BEHAVIOR,
    FILELESS_MALWARE,
    LIVING_OFF_THE_LAND,
    LATERAL_MOVEMENT,
    DATA_EXFILTRATION,
    COMMAND_AND_CONTROL,
    RECONNAISSANCE,
    WEAPONIZATION,
    DELIVERY,
    EXPLOITATION,
    INSTALLATION,
    ACTIONS_ON_OBJECTIVES
};

// Behavioral event structure
struct BehavioralEvent {
    BehavioralEventType type;
    std::chrono::system_clock::time_point timestamp;
    DWORD process_id;
    std::string process_name;
    std::string process_path;
    std::string target_path;
    std::string registry_key;
    std::string registry_value;
    std::string network_address;
    DWORD network_port;
    PVOID memory_address;
    SIZE_T memory_size;
    std::vector<std::string> parameters;
    std::map<std::string, std::string> metadata;
    double severity_score;
    std::string description;
};

// Process behavior profile
struct ProcessBehaviorProfile {
    DWORD process_id;
    std::string process_name;
    std::string process_path;
    std::string parent_process_name;
    DWORD parent_process_id;
    std::chrono::system_clock::time_point creation_time;
    
    // Behavioral counters
    std::atomic<uint32_t> file_operations{0};
    std::atomic<uint32_t> registry_operations{0};
    std::atomic<uint32_t> network_operations{0};
    std::atomic<uint32_t> memory_operations{0};
    std::atomic<uint32_t> process_operations{0};
    std::atomic<uint32_t> suspicious_operations{0};
    
    // Behavioral flags
    std::atomic<bool> has_network_activity{false};
    std::atomic<bool> has_file_encryption{false};
    std::atomic<bool> has_registry_modification{false};
    std::atomic<bool> has_process_injection{false};
    std::atomic<bool> has_privilege_escalation{false};
    std::atomic<bool> has_persistence_mechanism{false};
    std::atomic<bool> has_anti_analysis{false};
    std::atomic<bool> has_evasion_techniques{false};
    
    // Risk assessment
    std::atomic<double> risk_score{0.0};
    ThreatClassification classification{ThreatClassification::BENIGN};
    std::vector<BehavioralPattern> detected_patterns;
    std::vector<BehavioralEvent> events;
    
    // ML features
    std::vector<double> feature_vector;
    std::chrono::steady_clock::time_point last_update;
};

// ML model structure
struct MLModel {
    std::string model_name;
    std::string model_version;
    std::vector<std::string> feature_names;
    std::vector<double> weights;
    std::vector<double> biases;
    double threshold;
    std::chrono::system_clock::time_point last_trained;
    std::chrono::system_clock::time_point last_updated;
    double accuracy;
    double precision;
    double recall;
    double f1_score;
};

// Heuristic rule structure
struct HeuristicRule {
    std::string rule_name;
    std::string description;
    BehavioralPattern pattern;
    std::function<bool(const ProcessBehaviorProfile&)> condition;
    double weight;
    bool is_enabled;
    std::atomic<uint64_t> trigger_count{0};
    std::atomic<uint64_t> true_positive_count{0};
    std::atomic<uint64_t> false_positive_count{0};
};

// Behavioral analysis result
struct BehavioralAnalysisResult {
    DWORD process_id;
    std::string process_name;
    ThreatClassification classification;
    double confidence_score;
    std::vector<BehavioralPattern> detected_patterns;
    std::vector<std::string> triggered_rules;
    std::vector<BehavioralEvent> suspicious_events;
    std::string analysis_summary;
    std::chrono::system_clock::time_point analysis_time;
    bool requires_immediate_action;
    std::vector<std::string> recommended_actions;
};

class BehavioralAnalysis {
public:
    BehavioralAnalysis();
    ~BehavioralAnalysis();
    
    // Initialization and cleanup
    bool Initialize();
    void Shutdown();
    bool IsInitialized() const { return is_initialized_; }
    
    // Event monitoring
    void StartMonitoring();
    void StopMonitoring();
    bool IsMonitoring() const { return is_monitoring_; }
    
    // Event processing
    void ProcessEvent(const BehavioralEvent& event);
    void ProcessEvents(const std::vector<BehavioralEvent>& events);
    
    // Analysis functions
    BehavioralAnalysisResult AnalyzeProcess(DWORD process_id);
    std::vector<BehavioralAnalysisResult> AnalyzeAllProcesses();
    BehavioralAnalysisResult AnalyzeProcessBehavior(const ProcessBehaviorProfile& profile);
    
    // Real-time analysis
    void EnableRealTimeAnalysis(bool enable);
    bool IsRealTimeAnalysisEnabled() const { return real_time_analysis_enabled_; }
    
    // ML model management
    bool LoadMLModel(const std::string& model_path);
    bool SaveMLModel(const std::string& model_path);
    bool TrainMLModel(const std::vector<ProcessBehaviorProfile>& training_data);
    bool UpdateMLModel(const std::vector<ProcessBehaviorProfile>& new_data);
    double PredictThreatProbability(const ProcessBehaviorProfile& profile);
    
    // Heuristic rules management
    bool LoadHeuristicRules(const std::string& rules_file);
    bool SaveHeuristicRules(const std::string& rules_file);
    void AddHeuristicRule(const HeuristicRule& rule);
    void RemoveHeuristicRule(const std::string& rule_name);
    void EnableHeuristicRule(const std::string& rule_name, bool enable);
    std::vector<std::string> EvaluateHeuristicRules(const ProcessBehaviorProfile& profile);
    
    // Process behavior tracking
    ProcessBehaviorProfile* GetProcessProfile(DWORD process_id);
    void CreateProcessProfile(DWORD process_id, const std::string& process_name, const std::string& process_path);
    void RemoveProcessProfile(DWORD process_id);
    void UpdateProcessProfile(DWORD process_id, const BehavioralEvent& event);
    
    // Pattern detection
    std::vector<BehavioralPattern> DetectBehavioralPatterns(const ProcessBehaviorProfile& profile);
    bool DetectRansomwareBehavior(const ProcessBehaviorProfile& profile);
    bool DetectTrojanBehavior(const ProcessBehaviorProfile& profile);
    bool DetectRootkitBehavior(const ProcessBehaviorProfile& profile);
    bool DetectSpywareBehavior(const ProcessBehaviorProfile& profile);
    bool DetectAPTBehavior(const ProcessBehaviorProfile& profile);
    bool DetectFilelessMalware(const ProcessBehaviorProfile& profile);
    bool DetectLivingOffTheLand(const ProcessBehaviorProfile& profile);
    bool DetectLateralMovement(const ProcessBehaviorProfile& profile);
    bool DetectDataExfiltration(const ProcessBehaviorProfile& profile);
    
    // Feature extraction for ML
    std::vector<double> ExtractFeatures(const ProcessBehaviorProfile& profile);
    void UpdateFeatureVector(ProcessBehaviorProfile& profile);
    
    // Statistics and reporting
    struct Statistics {
        std::atomic<uint64_t> total_events_processed{0};
        std::atomic<uint64_t> total_processes_analyzed{0};
        std::atomic<uint64_t> total_threats_detected{0};
        std::atomic<uint64_t> total_patterns_detected{0};
        std::atomic<uint64_t> total_ml_predictions{0};
        std::atomic<uint64_t> total_heuristic_triggers{0};
        std::atomic<uint64_t> true_positives{0};
        std::atomic<uint64_t> false_positives{0};
        std::atomic<uint64_t> true_negatives{0};
        std::atomic<uint64_t> false_negatives{0};
        std::chrono::steady_clock::time_point engine_start_time;
        std::chrono::steady_clock::time_point last_analysis_time;
        double current_accuracy{0.0};
        double current_precision{0.0};
        double current_recall{0.0};
        double current_f1_score{0.0};
    };
    
    Statistics GetStatistics() const { return statistics_; }
    std::vector<BehavioralAnalysisResult> GetRecentAnalysisResults(int count = 100) const;
    std::string GenerateReport() const;
    
    // Configuration
    struct Configuration {
        bool enable_ml_analysis = true;
        bool enable_heuristic_analysis = true;
        bool enable_pattern_detection = true;
        bool enable_real_time_analysis = true;
        bool enable_process_tracking = true;
        bool enable_event_logging = true;
        
        double ml_threat_threshold = 0.7;
        double heuristic_threat_threshold = 0.6;
        double pattern_confidence_threshold = 0.8;
        
        int max_events_per_process = 10000;
        int max_processes_to_track = 1000;
        int analysis_interval_seconds = 5;
        int cleanup_interval_seconds = 300;
        int feature_update_interval_seconds = 30;
        
        std::string ml_model_path = "C:\\WindowsControl\\Models\\behavioral_model.bin";
        std::string heuristic_rules_path = "C:\\WindowsControl\\Rules\\behavioral_rules.json";
        std::string training_data_path = "C:\\WindowsControl\\Data\\training_data.csv";
        std::string log_directory = "C:\\WindowsControl\\Logs\\Behavioral";
    };
    
    Configuration& GetConfiguration() { return config_; }
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file);

private:
    // Internal initialization
    bool InitializeMLEngine();
    bool InitializeHeuristicEngine();
    bool InitializeEventMonitoring();
    bool InitializeProcessTracking();
    
    // Event monitoring threads
    void EventProcessingThread();
    void AnalysisThread();
    void CleanupThread();
    void FeatureUpdateThread();
    
    // Event collection
    void CollectProcessEvents();
    void CollectFileEvents();
    void CollectRegistryEvents();
    void CollectNetworkEvents();
    void CollectMemoryEvents();
    
    // ML engine functions
    bool InitializeNeuralNetwork();
    std::vector<double> ForwardPass(const std::vector<double>& input);
    void BackwardPass(const std::vector<double>& input, const std::vector<double>& target);
    void UpdateWeights(double learning_rate);
    double CalculateLoss(const std::vector<double>& predicted, const std::vector<double>& actual);
    
    // Heuristic engine functions
    void InitializeBuiltInRules();
    bool EvaluateRule(const HeuristicRule& rule, const ProcessBehaviorProfile& profile);
    void UpdateRuleStatistics(const std::string& rule_name, bool triggered, bool true_positive);
    
    // Process tracking functions
    void TrackNewProcess(DWORD process_id);
    void UntrackProcess(DWORD process_id);
    void UpdateProcessStatistics(DWORD process_id, const BehavioralEvent& event);
    void CleanupOldProcesses();
    
    // Feature engineering
    double CalculateFileOperationRate(const ProcessBehaviorProfile& profile);
    double CalculateRegistryOperationRate(const ProcessBehaviorProfile& profile);
    double CalculateNetworkOperationRate(const ProcessBehaviorProfile& profile);
    double CalculateMemoryOperationRate(const ProcessBehaviorProfile& profile);
    double CalculateProcessAge(const ProcessBehaviorProfile& profile);
    double CalculateEntropy(const std::vector<BehavioralEvent>& events);
    
    // Pattern matching algorithms
    bool MatchRansomwarePattern(const ProcessBehaviorProfile& profile);
    bool MatchTrojanPattern(const ProcessBehaviorProfile& profile);
    bool MatchRootkitPattern(const ProcessBehaviorProfile& profile);
    bool MatchSpywarePattern(const ProcessBehaviorProfile& profile);
    bool MatchAPTPattern(const ProcessBehaviorProfile& profile);
    
    // Utility functions
    void LogEvent(const BehavioralEvent& event);
    void LogAnalysisResult(const BehavioralAnalysisResult& result);
    void LogInfo(const std::string& message);
    void LogWarning(const std::string& message);
    void LogError(const std::string& message);
    
    // Member variables
    std::atomic<bool> is_initialized_;
    std::atomic<bool> is_monitoring_;
    std::atomic<bool> real_time_analysis_enabled_;
    
    // Configuration
    Configuration config_;
    
    // Statistics
    mutable Statistics statistics_;
    
    // Thread management
    std::vector<std::thread> monitoring_threads_;
    std::thread analysis_thread_;
    std::thread cleanup_thread_;
    std::thread feature_update_thread_;
    
    // Synchronization
    mutable std::mutex engine_mutex_;
    mutable std::mutex profiles_mutex_;
    mutable std::mutex events_mutex_;
    mutable std::mutex ml_mutex_;
    mutable std::mutex heuristics_mutex_;
    mutable std::mutex results_mutex_;
    
    // Event processing
    std::queue<BehavioralEvent> event_queue_;
    std::condition_variable event_condition_;
    
    // Process tracking
    std::unordered_map<DWORD, std::unique_ptr<ProcessBehaviorProfile>> process_profiles_;
    
    // ML model
    std::unique_ptr<MLModel> ml_model_;
    
    // Heuristic rules
    std::vector<HeuristicRule> heuristic_rules_;
    std::unordered_map<std::string, size_t> rule_index_map_;
    
    // Analysis results storage
    std::vector<BehavioralAnalysisResult> recent_results_;
    
    // Performance monitoring
    std::chrono::steady_clock::time_point last_performance_check_;
    std::atomic<double> events_per_second_{0.0};
    std::atomic<double> analyses_per_second_{0.0};
};

} // namespace WindowsControl

#endif // WINDOWSCONTROL_BEHAVIORAL_ANALYSIS_H