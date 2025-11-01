#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <set>
#include <queue>
#include <memory>
#include <chrono>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <functional>
#include <filesystem>

namespace WindowsControl {
namespace Behavior {

// Enumeraciones
enum class EntityType {
    USER,
    COMPUTER,
    SERVICE_ACCOUNT,
    APPLICATION,
    DEVICE,
    NETWORK_RESOURCE,
    FILE_SHARE,
    DATABASE,
    UNKNOWN
};

enum class ActivityType {
    LOGIN,
    LOGOUT,
    FILE_ACCESS,
    FILE_CREATION,
    FILE_DELETION,
    FILE_MODIFICATION,
    NETWORK_CONNECTION,
    PROCESS_EXECUTION,
    REGISTRY_MODIFICATION,
    SERVICE_START,
    SERVICE_STOP,
    PRIVILEGE_ESCALATION,
    AUTHENTICATION_FAILURE,
    RESOURCE_ACCESS,
    DATA_TRANSFER,
    SYSTEM_CONFIGURATION_CHANGE,
    UNKNOWN
};

enum class AnomalyType {
    TEMPORAL_ANOMALY,           // Actividad fuera de horarios normales
    FREQUENCY_ANOMALY,          // Frecuencia inusual de actividades
    LOCATION_ANOMALY,           // Acceso desde ubicaciones inusuales
    RESOURCE_ANOMALY,           // Acceso a recursos inusuales
    BEHAVIORAL_ANOMALY,         // Patrones de comportamiento anómalos
    PRIVILEGE_ANOMALY,          // Uso anómalo de privilegios
    VOLUME_ANOMALY,             // Volumen inusual de actividad
    SEQUENCE_ANOMALY,           // Secuencia inusual de actividades
    PEER_GROUP_ANOMALY,         // Comportamiento diferente al grupo de pares
    UNKNOWN
};

enum class RiskLevel {
    VERY_LOW,
    LOW,
    MEDIUM,
    HIGH,
    VERY_HIGH,
    CRITICAL
};

enum class AnalysisMethod {
    STATISTICAL,
    MACHINE_LEARNING,
    RULE_BASED,
    PEER_GROUP_ANALYSIS,
    TIME_SERIES_ANALYSIS,
    CLUSTERING,
    ENSEMBLE
};

enum class BaselineType {
    DAILY,
    WEEKLY,
    MONTHLY,
    SEASONAL,
    PEER_GROUP,
    GLOBAL
};

// Estructuras de datos
struct EntityProfile {
    std::string entity_id;
    EntityType entity_type;
    std::string display_name;
    std::string department;
    std::string role;
    std::vector<std::string> groups;
    std::map<std::string, std::string> attributes;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_updated;
    bool is_active;
    double risk_score;
    std::vector<std::string> associated_entities;
};

struct ActivityEvent {
    std::string event_id;
    std::string entity_id;
    EntityType entity_type;
    ActivityType activity_type;
    std::chrono::system_clock::time_point timestamp;
    std::string source_ip;
    std::string source_location;
    std::string target_resource;
    std::string target_type;
    std::map<std::string, std::string> event_details;
    std::string user_agent;
    std::string session_id;
    bool is_successful;
    double confidence_score;
    std::vector<std::string> tags;
};

struct BehaviorPattern {
    std::string pattern_id;
    std::string entity_id;
    ActivityType activity_type;
    std::vector<std::chrono::system_clock::time_point> typical_times;
    std::vector<std::string> typical_resources;
    std::vector<std::string> typical_locations;
    double frequency_mean;
    double frequency_std_dev;
    std::chrono::duration<double> duration_mean;
    std::chrono::duration<double> duration_std_dev;
    std::map<std::string, double> feature_weights;
    std::chrono::system_clock::time_point last_updated;
    uint32_t sample_count;
    double confidence_level;
};

struct BehaviorBaseline {
    std::string baseline_id;
    std::string entity_id;
    BaselineType baseline_type;
    std::chrono::system_clock::time_point start_time;
    std::chrono::system_clock::time_point end_time;
    std::map<ActivityType, BehaviorPattern> activity_patterns;
    std::map<std::string, double> statistical_features;
    std::vector<std::string> peer_group;
    double stability_score;
    bool is_valid;
    std::chrono::system_clock::time_point last_updated;
};

struct BehaviorAnomaly {
    std::string anomaly_id;
    std::string entity_id;
    AnomalyType anomaly_type;
    ActivityType related_activity;
    std::chrono::system_clock::time_point detected_time;
    std::vector<std::string> related_events;
    double anomaly_score;
    double confidence_score;
    RiskLevel risk_level;
    std::string description;
    std::map<std::string, double> contributing_factors;
    std::vector<std::string> evidence;
    bool is_confirmed;
    bool is_false_positive;
    std::string analyst_notes;
    std::chrono::system_clock::time_point resolution_time;
};

struct PeerGroup {
    std::string group_id;
    std::string group_name;
    std::vector<std::string> member_entities;
    std::map<std::string, std::string> group_criteria;
    BehaviorBaseline group_baseline;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_updated;
    bool is_active;
    double cohesion_score;
};

struct RiskAssessment {
    std::string entity_id;
    double overall_risk_score;
    RiskLevel risk_level;
    std::map<AnomalyType, double> risk_factors;
    std::vector<std::string> active_anomalies;
    std::vector<std::string> risk_indicators;
    std::chrono::system_clock::time_point assessment_time;
    std::string risk_summary;
    std::vector<std::string> recommendations;
};

struct AnalysisConfig {
    // Configuración general
    bool enable_real_time_analysis;
    bool enable_batch_analysis;
    std::chrono::seconds analysis_interval;
    std::chrono::seconds baseline_update_interval;
    
    // Configuración de detección
    std::vector<AnalysisMethod> enabled_methods;
    std::map<AnomalyType, double> anomaly_thresholds;
    double minimum_confidence_score;
    bool enable_adaptive_thresholds;
    
    // Configuración de baseline
    std::chrono::hours baseline_learning_period;
    uint32_t minimum_samples_for_baseline;
    bool enable_peer_group_analysis;
    uint32_t max_peer_group_size;
    
    // Configuración de almacenamiento
    std::string data_directory;
    std::chrono::hours data_retention_period;
    uint64_t max_storage_size_gb;
    bool enable_data_compression;
    
    // Configuración de rendimiento
    uint32_t worker_thread_count;
    uint32_t analysis_thread_count;
    uint32_t max_memory_usage_mb;
    uint32_t event_queue_size;
    
    // Configuración de alertas
    bool enable_alerting;
    std::vector<AnomalyType> alert_on_anomaly_types;
    RiskLevel minimum_alert_risk_level;
    std::chrono::seconds alert_suppression_time;
    
    // Configuración de machine learning
    bool enable_ml_models;
    std::string model_directory;
    bool enable_model_retraining;
    std::chrono::hours model_retrain_interval;
    
    // Configuración de exportación
    bool enable_siem_integration;
    std::string siem_endpoint;
    bool enable_json_export;
    std::string export_directory;
};

// Callbacks
using ActivityEventCallback = std::function<void(const ActivityEvent&)>;
using AnomalyDetectedCallback = std::function<void(const BehaviorAnomaly&)>;
using RiskAssessmentCallback = std::function<void(const RiskAssessment&)>;
using BaselineUpdatedCallback = std::function<void(const std::string& entity_id, const BehaviorBaseline&)>;

// Clase principal
class UserBehaviorAnalyzer {
public:
    UserBehaviorAnalyzer();
    ~UserBehaviorAnalyzer();

    // Gestión del ciclo de vida
    bool Initialize(const AnalysisConfig& config);
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const;

    // Configuración
    void SetConfig(const AnalysisConfig& config);
    AnalysisConfig GetConfig() const;

    // Gestión de entidades
    bool AddEntity(const EntityProfile& entity);
    bool UpdateEntity(const EntityProfile& entity);
    bool RemoveEntity(const std::string& entity_id);
    EntityProfile GetEntity(const std::string& entity_id) const;
    std::vector<EntityProfile> GetAllEntities() const;
    std::vector<EntityProfile> GetEntitiesByType(EntityType type) const;

    // Procesamiento de eventos
    bool ProcessEvent(const ActivityEvent& event);
    bool ProcessEvents(const std::vector<ActivityEvent>& events);
    std::vector<ActivityEvent> GetRecentEvents(const std::string& entity_id, 
                                              std::chrono::hours time_window) const;

    // Análisis de comportamiento
    bool AnalyzeEntity(const std::string& entity_id);
    bool AnalyzeAllEntities();
    BehaviorBaseline GetEntityBaseline(const std::string& entity_id, BaselineType type) const;
    std::vector<BehaviorPattern> GetEntityPatterns(const std::string& entity_id) const;

    // Detección de anomalías
    std::vector<BehaviorAnomaly> DetectAnomalies(const std::string& entity_id);
    std::vector<BehaviorAnomaly> GetActiveAnomalies() const;
    std::vector<BehaviorAnomaly> GetAnomaliesByType(AnomalyType type) const;
    bool AcknowledgeAnomaly(const std::string& anomaly_id, const std::string& analyst_notes = "");
    bool MarkAnomalyAsFalsePositive(const std::string& anomaly_id, const std::string& reason = "");

    // Evaluación de riesgo
    RiskAssessment AssessEntityRisk(const std::string& entity_id);
    std::vector<RiskAssessment> GetHighRiskEntities(RiskLevel minimum_level = RiskLevel::HIGH) const;
    double CalculateRiskScore(const std::string& entity_id) const;

    // Análisis de grupos de pares
    bool CreatePeerGroup(const PeerGroup& group);
    bool UpdatePeerGroup(const PeerGroup& group);
    bool RemovePeerGroup(const std::string& group_id);
    std::vector<PeerGroup> GetPeerGroups() const;
    std::vector<std::string> FindPeerEntities(const std::string& entity_id) const;
    bool AssignEntityToPeerGroup(const std::string& entity_id, const std::string& group_id);

    // Gestión de baselines
    bool UpdateBaseline(const std::string& entity_id, BaselineType type);
    bool UpdateAllBaselines();
    bool ValidateBaseline(const std::string& entity_id, BaselineType type) const;
    std::chrono::system_clock::time_point GetLastBaselineUpdate(const std::string& entity_id) const;

    // Análisis temporal
    std::vector<BehaviorAnomaly> DetectTemporalAnomalies(const std::string& entity_id);
    bool IsActivityTimeAnomaly(const ActivityEvent& event) const;
    std::vector<std::chrono::system_clock::time_point> GetTypicalActivityTimes(
        const std::string& entity_id, ActivityType activity_type) const;

    // Análisis de frecuencia
    std::vector<BehaviorAnomaly> DetectFrequencyAnomalies(const std::string& entity_id);
    double GetActivityFrequency(const std::string& entity_id, ActivityType activity_type,
                               std::chrono::hours time_window) const;
    bool IsFrequencyAnomaly(const std::string& entity_id, ActivityType activity_type,
                           double observed_frequency) const;

    // Análisis de recursos
    std::vector<BehaviorAnomaly> DetectResourceAnomalies(const std::string& entity_id);
    std::vector<std::string> GetTypicalResources(const std::string& entity_id, 
                                                ActivityType activity_type) const;
    bool IsResourceAccessAnomaly(const ActivityEvent& event) const;

    // Análisis de ubicación
    std::vector<BehaviorAnomaly> DetectLocationAnomalies(const std::string& entity_id);
    std::vector<std::string> GetTypicalLocations(const std::string& entity_id) const;
    bool IsLocationAnomaly(const ActivityEvent& event) const;

    // Machine Learning
    bool TrainModels();
    bool LoadModels();
    bool SaveModels();
    std::vector<BehaviorAnomaly> DetectMLAnomalies(const std::string& entity_id);
    double GetMLAnomalyScore(const ActivityEvent& event) const;

    // Callbacks
    void SetActivityEventCallback(ActivityEventCallback callback);
    void SetAnomalyDetectedCallback(AnomalyDetectedCallback callback);
    void SetRiskAssessmentCallback(RiskAssessmentCallback callback);
    void SetBaselineUpdatedCallback(BaselineUpdatedCallback callback);

    // Búsqueda y filtrado
    std::vector<ActivityEvent> SearchEvents(const std::string& query,
                                           std::chrono::system_clock::time_point start_time,
                                           std::chrono::system_clock::time_point end_time) const;
    std::vector<BehaviorAnomaly> FilterAnomalies(const std::map<std::string, std::string>& filters) const;

    // Exportación e importación
    bool ExportEntityData(const std::string& entity_id, const std::string& file_path) const;
    bool ImportEntityData(const std::string& file_path);
    bool ExportAnomalies(const std::vector<std::string>& anomaly_ids, 
                        const std::string& file_path) const;

    // Métricas y estadísticas
    std::map<std::string, uint64_t> GetAnalysisMetrics() const;
    std::map<AnomalyType, uint32_t> GetAnomalyStatistics() const;
    std::map<EntityType, uint32_t> GetEntityStatistics() const;

private:
    // Estado interno
    std::atomic<bool> m_running;
    std::atomic<bool> m_analyzing;
    mutable std::mutex m_mutex;
    std::condition_variable m_cv;
    AnalysisConfig m_config;

    // Almacenamiento de datos
    std::unordered_map<std::string, EntityProfile> m_entities;
    std::unordered_map<std::string, std::vector<ActivityEvent>> m_entity_events;
    std::unordered_map<std::string, std::map<BaselineType, BehaviorBaseline>> m_baselines;
    std::unordered_map<std::string, BehaviorAnomaly> m_anomalies;
    std::unordered_map<std::string, PeerGroup> m_peer_groups;
    std::unordered_map<std::string, RiskAssessment> m_risk_assessments;

    // Colas de procesamiento
    std::queue<ActivityEvent> m_event_queue;
    std::queue<std::string> m_analysis_queue;
    std::queue<BehaviorAnomaly> m_anomaly_queue;

    // Gestión de hilos
    std::vector<std::thread> m_worker_threads;
    std::vector<std::thread> m_analysis_threads;

    // Callbacks
    ActivityEventCallback m_activity_callback;
    AnomalyDetectedCallback m_anomaly_callback;
    RiskAssessmentCallback m_risk_callback;
    BaselineUpdatedCallback m_baseline_callback;

    // Métodos internos - Inicialización
    bool InitializeDirectories();
    bool LoadExistingData();
    bool InitializeMLModels();

    // Métodos internos - Hilos de trabajo
    void EventProcessingThread();
    void BehaviorAnalysisThread();
    void AnomalyDetectionThread();
    void BaselineUpdateThread();
    void RiskAssessmentThread();
    void CleanupThread();

    // Métodos internos - Análisis
    BehaviorPattern AnalyzeActivityPattern(const std::string& entity_id, ActivityType activity_type);
    BehaviorBaseline CreateBaseline(const std::string& entity_id, BaselineType type);
    bool UpdateEntityBaseline(const std::string& entity_id, BaselineType type);
    
    // Métodos internos - Detección de anomalías
    std::vector<BehaviorAnomaly> DetectStatisticalAnomalies(const std::string& entity_id);
    std::vector<BehaviorAnomaly> DetectPeerGroupAnomalies(const std::string& entity_id);
    std::vector<BehaviorAnomaly> DetectRuleBasedAnomalies(const std::string& entity_id);
    
    // Métodos internos - Análisis específicos
    bool IsTemporalAnomaly(const ActivityEvent& event, const BehaviorPattern& pattern) const;
    bool IsFrequencyAnomaly(const std::string& entity_id, ActivityType activity_type, 
                           const std::vector<ActivityEvent>& recent_events) const;
    bool IsVolumeAnomaly(const std::string& entity_id, const std::vector<ActivityEvent>& recent_events) const;
    bool IsSequenceAnomaly(const std::vector<ActivityEvent>& event_sequence) const;
    
    // Métodos internos - Cálculos estadísticos
    double CalculateZScore(double value, double mean, double std_dev) const;
    double CalculateAnomalyScore(const ActivityEvent& event, const BehaviorPattern& pattern) const;
    double CalculateConfidenceScore(const BehaviorAnomaly& anomaly) const;
    RiskLevel DetermineRiskLevel(double risk_score) const;
    
    // Métodos internos - Grupos de pares
    std::vector<std::string> FindSimilarEntities(const std::string& entity_id) const;
    double CalculateEntitySimilarity(const std::string& entity1_id, const std::string& entity2_id) const;
    bool UpdatePeerGroupBaseline(const std::string& group_id);
    
    // Métodos internos - Machine Learning
    std::vector<double> ExtractFeatures(const ActivityEvent& event) const;
    std::vector<double> ExtractEntityFeatures(const std::string& entity_id) const;
    bool TrainAnomalyDetectionModel();
    bool TrainRiskAssessmentModel();
    
    // Métodos internos - Utilidades
    std::string GenerateAnomalyId();
    std::string GenerateEventId();
    std::string GenerateBaselineId();
    std::string GeneratePeerGroupId();
    
    bool ValidateEvent(const ActivityEvent& event) const;
    bool ValidateEntity(const EntityProfile& entity) const;
    
    std::chrono::system_clock::time_point GetCurrentTime() const;
    std::string TimeToString(const std::chrono::system_clock::time_point& time) const;
    
    // Métodos internos - Conversiones
    std::string EntityTypeToString(EntityType type) const;
    std::string ActivityTypeToString(ActivityType type) const;
    std::string AnomalyTypeToString(AnomalyType type) const;
    std::string RiskLevelToString(RiskLevel level) const;
    std::string AnalysisMethodToString(AnalysisMethod method) const;
    std::string BaselineTypeToString(BaselineType type) const;
};

// Clases auxiliares
class BehaviorAnalysisEngine {
public:
    static std::vector<BehaviorAnomaly> AnalyzeEntityBehavior(
        const std::string& entity_id,
        const std::vector<ActivityEvent>& events,
        const BehaviorBaseline& baseline,
        const AnalysisConfig& config
    );
    
    static BehaviorPattern ExtractPattern(
        const std::vector<ActivityEvent>& events,
        ActivityType activity_type
    );
    
    static double CalculateBehaviorSimilarity(
        const BehaviorPattern& pattern1,
        const BehaviorPattern& pattern2
    );
};

class StatisticalAnalyzer {
public:
    static double CalculateMean(const std::vector<double>& values);
    static double CalculateStandardDeviation(const std::vector<double>& values);
    static double CalculatePercentile(const std::vector<double>& values, double percentile);
    static bool IsOutlier(double value, const std::vector<double>& distribution, double threshold = 2.0);
    static std::vector<double> DetectOutliers(const std::vector<double>& values, double threshold = 2.0);
};

class TimeSeriesAnalyzer {
public:
    static std::vector<double> DetectTrends(const std::vector<std::pair<std::chrono::system_clock::time_point, double>>& data);
    static std::vector<double> DetectSeasonality(const std::vector<std::pair<std::chrono::system_clock::time_point, double>>& data);
    static bool IsAnomalousTimestamp(const std::chrono::system_clock::time_point& timestamp,
                                   const std::vector<std::chrono::system_clock::time_point>& historical_timestamps);
};

class RiskCalculator {
public:
    static double CalculateEntityRisk(const std::string& entity_id,
                                    const std::vector<BehaviorAnomaly>& anomalies,
                                    const EntityProfile& entity);
    
    static RiskLevel DetermineRiskLevel(double risk_score);
    
    static std::vector<std::string> GenerateRiskIndicators(const std::vector<BehaviorAnomaly>& anomalies);
    
    static std::vector<std::string> GenerateRecommendations(const RiskAssessment& assessment);
};

} // namespace Behavior
} // namespace WindowsControl