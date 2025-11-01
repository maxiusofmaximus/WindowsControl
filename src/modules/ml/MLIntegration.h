/*
 * WindowsControl Security Suite - Machine Learning Integration Module
 * Advanced ML-powered threat detection and anomaly analysis
 * 
 * Author: WindowsControl Security Team
 * Version: 2.0.0
 */

#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <memory>
#include <mutex>
#include <thread>
#include <atomic>
#include <chrono>
#include <functional>
#include <queue>
#include <future>

namespace WindowsControl {

// Forward declarations
class BehavioralAnalysis;
class NetworkSecurityAdvanced;
class EndpointProtectionEngine;
class ThreatIntelligenceEngine;

// ML Model Types
enum class MLModelType {
    NEURAL_NETWORK,
    RANDOM_FOREST,
    SVM,
    GRADIENT_BOOSTING,
    DEEP_LEARNING,
    ENSEMBLE,
    AUTOENCODER,
    LSTM,
    CNN,
    TRANSFORMER
};

// ML Task Types
enum class MLTaskType {
    BINARY_CLASSIFICATION,
    MULTI_CLASS_CLASSIFICATION,
    REGRESSION,
    ANOMALY_DETECTION,
    CLUSTERING,
    TIME_SERIES_PREDICTION,
    SEQUENCE_ANALYSIS,
    FEATURE_EXTRACTION,
    DIMENSIONALITY_REDUCTION,
    REINFORCEMENT_LEARNING
};

// Data Source Types
enum class DataSourceType {
    BEHAVIORAL_EVENTS,
    NETWORK_TRAFFIC,
    FILE_OPERATIONS,
    REGISTRY_OPERATIONS,
    PROCESS_EVENTS,
    MEMORY_ANALYSIS,
    SYSTEM_CALLS,
    PERFORMANCE_METRICS,
    THREAT_INTELLIGENCE,
    USER_BEHAVIOR
};

// Feature Types
enum class FeatureType {
    NUMERICAL,
    CATEGORICAL,
    BINARY,
    TEXT,
    TIME_SERIES,
    SEQUENCE,
    IMAGE,
    GRAPH,
    EMBEDDING,
    COMPOSITE
};

// Model Status
enum class ModelStatus {
    UNINITIALIZED,
    LOADING,
    READY,
    TRAINING,
    UPDATING,
    ERROR,
    DEPRECATED,
    ARCHIVED
};

// Prediction Confidence
enum class PredictionConfidence {
    VERY_LOW = 0,
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    VERY_HIGH = 4,
    CERTAIN = 5
};

// Anomaly Severity
enum class AnomalySeverity {
    INFORMATIONAL,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL,
    EMERGENCY
};

// Training Mode
enum class TrainingMode {
    SUPERVISED,
    UNSUPERVISED,
    SEMI_SUPERVISED,
    REINFORCEMENT,
    TRANSFER_LEARNING,
    FEDERATED_LEARNING,
    ONLINE_LEARNING,
    BATCH_LEARNING
};

// Feature structures
struct MLFeature {
    std::string name;
    FeatureType type;
    double value;
    std::string string_value;
    std::vector<double> vector_value;
    bool is_normalized;
    double min_value;
    double max_value;
    double mean_value;
    double std_deviation;
    std::string description;
    double importance_score;
    std::chrono::system_clock::time_point timestamp;
};

struct FeatureVector {
    std::string id;
    std::string source_id;
    DataSourceType source_type;
    std::vector<MLFeature> features;
    std::map<std::string, std::string> metadata;
    std::chrono::system_clock::time_point created_at;
    std::chrono::system_clock::time_point updated_at;
    bool is_labeled;
    std::string label;
    double label_confidence;
};

struct MLModel {
    std::string model_id;
    std::string name;
    std::string description;
    MLModelType type;
    MLTaskType task_type;
    ModelStatus status;
    std::string version;
    std::string file_path;
    std::vector<std::string> feature_names;
    std::vector<FeatureType> feature_types;
    std::map<std::string, double> hyperparameters;
    std::map<std::string, double> performance_metrics;
    std::chrono::system_clock::time_point created_at;
    std::chrono::system_clock::time_point last_trained;
    std::chrono::system_clock::time_point last_updated;
    std::chrono::system_clock::time_point last_used;
    uint64_t training_samples;
    uint64_t prediction_count;
    double accuracy;
    double precision;
    double recall;
    double f1_score;
    double auc_score;
    bool is_active;
    bool auto_retrain;
    std::string training_data_path;
    std::string validation_data_path;
    std::string test_data_path;
};

struct MLPrediction {
    std::string prediction_id;
    std::string model_id;
    std::string input_id;
    std::vector<double> probabilities;
    std::string predicted_class;
    double confidence;
    PredictionConfidence confidence_level;
    std::map<std::string, double> class_probabilities;
    std::vector<std::string> feature_importance;
    std::chrono::system_clock::time_point timestamp;
    std::chrono::milliseconds inference_time;
    bool is_anomaly;
    double anomaly_score;
    AnomalySeverity anomaly_severity;
    std::string explanation;
    std::map<std::string, std::string> metadata;
};

struct AnomalyDetection {
    std::string anomaly_id;
    std::string source_id;
    DataSourceType source_type;
    AnomalySeverity severity;
    double anomaly_score;
    double threshold;
    std::string description;
    std::vector<std::string> affected_features;
    std::map<std::string, double> feature_deviations;
    std::chrono::system_clock::time_point detected_at;
    std::chrono::system_clock::time_point first_seen;
    std::chrono::system_clock::time_point last_seen;
    uint32_t occurrence_count;
    bool is_confirmed;
    bool is_false_positive;
    std::string analyst_notes;
    std::vector<std::string> related_anomalies;
    std::map<std::string, std::string> context;
};

struct TrainingDataset {
    std::string dataset_id;
    std::string name;
    std::string description;
    DataSourceType source_type;
    std::vector<FeatureVector> samples;
    std::map<std::string, uint32_t> class_distribution;
    std::chrono::system_clock::time_point created_at;
    std::chrono::system_clock::time_point last_updated;
    uint64_t total_samples;
    uint64_t labeled_samples;
    uint64_t unlabeled_samples;
    bool is_balanced;
    double quality_score;
    std::string file_path;
    std::vector<std::string> feature_names;
    std::map<std::string, std::string> metadata;
};

struct MLConfiguration {
    // Model settings
    std::vector<MLModelType> enabled_models;
    std::map<std::string, bool> model_auto_retrain;
    std::map<std::string, uint32_t> retrain_intervals_hours;
    std::map<std::string, uint32_t> max_training_samples;
    
    // Feature engineering
    bool enable_feature_selection;
    bool enable_feature_scaling;
    bool enable_feature_engineering;
    bool enable_dimensionality_reduction;
    uint32_t max_features;
    double feature_importance_threshold;
    
    // Training settings
    TrainingMode default_training_mode;
    uint32_t max_training_time_minutes;
    uint32_t validation_split_percent;
    uint32_t test_split_percent;
    bool enable_cross_validation;
    uint32_t cv_folds;
    
    // Prediction settings
    double default_confidence_threshold;
    bool enable_ensemble_predictions;
    bool enable_prediction_caching;
    uint32_t prediction_cache_size;
    
    // Anomaly detection
    bool enable_anomaly_detection;
    double anomaly_threshold;
    uint32_t anomaly_window_size;
    bool enable_adaptive_thresholds;
    
    // Performance settings
    uint32_t max_concurrent_predictions;
    uint32_t max_concurrent_training;
    uint32_t feature_extraction_threads;
    uint32_t model_inference_threads;
    
    // Data management
    std::string data_storage_path;
    std::string model_storage_path;
    uint32_t max_dataset_size_mb;
    uint32_t data_retention_days;
    bool enable_data_compression;
    bool enable_data_encryption;
    
    // Integration settings
    bool integrate_with_behavioral_analysis;
    bool integrate_with_network_security;
    bool integrate_with_endpoint_protection;
    bool integrate_with_threat_intelligence;
    
    // Monitoring and logging
    bool enable_model_monitoring;
    bool enable_drift_detection;
    bool enable_performance_tracking;
    std::string log_level;
    bool log_predictions;
    bool log_training_metrics;
};

struct MLStatistics {
    std::chrono::system_clock::time_point last_update;
    
    // Model statistics
    uint32_t total_models;
    uint32_t active_models;
    uint32_t training_models;
    uint32_t deprecated_models;
    
    // Prediction statistics
    uint64_t total_predictions;
    uint64_t predictions_today;
    uint64_t predictions_this_week;
    uint64_t predictions_this_month;
    double average_prediction_time_ms;
    double prediction_accuracy;
    
    // Anomaly statistics
    uint64_t total_anomalies_detected;
    uint64_t anomalies_today;
    uint64_t anomalies_this_week;
    uint64_t anomalies_this_month;
    uint64_t confirmed_anomalies;
    uint64_t false_positive_anomalies;
    double anomaly_detection_rate;
    
    // Training statistics
    uint64_t total_training_sessions;
    uint64_t successful_training_sessions;
    uint64_t failed_training_sessions;
    double average_training_time_minutes;
    std::chrono::system_clock::time_point last_training_time;
    
    // Data statistics
    uint64_t total_feature_vectors;
    uint64_t labeled_samples;
    uint64_t unlabeled_samples;
    uint64_t training_samples;
    uint64_t validation_samples;
    uint64_t test_samples;
    
    // Performance statistics
    double cpu_usage_percent;
    double memory_usage_mb;
    double disk_usage_mb;
    double network_usage_mbps;
    uint32_t active_threads;
    
    // Quality metrics
    double overall_model_accuracy;
    double overall_precision;
    double overall_recall;
    double overall_f1_score;
    double data_quality_score;
    double feature_quality_score;
};

// Callback types
using PredictionCallback = std::function<void(const MLPrediction&)>;
using AnomalyCallback = std::function<void(const AnomalyDetection&)>;
using ModelUpdateCallback = std::function<void(const MLModel&)>;
using TrainingCompleteCallback = std::function<void(const std::string& model_id, bool success)>;

// Main ML Integration Engine
class MLIntegrationEngine {
public:
    MLIntegrationEngine();
    ~MLIntegrationEngine();

    // Lifecycle management
    bool Initialize();
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const;

    // Configuration management
    bool LoadConfiguration(const std::string& config_file = "");
    bool SaveConfiguration(const std::string& config_file = "");
    MLConfiguration GetConfiguration() const;
    bool SetConfiguration(const MLConfiguration& config);

    // Model management
    bool LoadModel(const std::string& model_id, const std::string& model_path);
    bool SaveModel(const std::string& model_id, const std::string& model_path);
    bool UnloadModel(const std::string& model_id);
    std::vector<MLModel> GetLoadedModels() const;
    MLModel GetModel(const std::string& model_id) const;
    bool IsModelLoaded(const std::string& model_id) const;

    // Training and updating
    std::string StartTraining(const std::string& model_id, const TrainingDataset& dataset);
    bool StopTraining(const std::string& training_id);
    bool IsTraining(const std::string& model_id) const;
    bool UpdateModel(const std::string& model_id, const TrainingDataset& new_data);
    bool ScheduleRetraining(const std::string& model_id, std::chrono::hours interval);

    // Feature engineering
    bool ExtractFeatures(const std::string& source_id, DataSourceType source_type, FeatureVector& features);
    bool NormalizeFeatures(FeatureVector& features);
    bool SelectFeatures(FeatureVector& features, const std::vector<std::string>& selected_features);
    bool EngineerFeatures(FeatureVector& features);

    // Prediction and inference
    std::string PredictAsync(const std::string& model_id, const FeatureVector& features);
    MLPrediction Predict(const std::string& model_id, const FeatureVector& features);
    std::vector<MLPrediction> PredictBatch(const std::string& model_id, const std::vector<FeatureVector>& features);
    MLPrediction GetPredictionResult(const std::string& prediction_id);

    // Anomaly detection
    bool DetectAnomalies(const FeatureVector& features, std::vector<AnomalyDetection>& anomalies);
    bool UpdateAnomalyBaseline(const std::vector<FeatureVector>& normal_data);
    std::vector<AnomalyDetection> GetRecentAnomalies(std::chrono::hours time_window);

    // Data management
    bool AddTrainingData(const std::string& dataset_id, const FeatureVector& sample);
    bool AddTrainingDataBatch(const std::string& dataset_id, const std::vector<FeatureVector>& samples);
    TrainingDataset GetTrainingDataset(const std::string& dataset_id);
    bool CreateDataset(const std::string& dataset_id, const std::string& name, DataSourceType source_type);
    bool DeleteDataset(const std::string& dataset_id);

    // Integration with other modules
    bool IntegrateWithBehavioralAnalysis(std::shared_ptr<BehavioralAnalysis> behavioral_analysis);
    bool IntegrateWithNetworkSecurity(std::shared_ptr<NetworkSecurityAdvanced> network_security);
    bool IntegrateWithEndpointProtection(std::shared_ptr<EndpointProtectionEngine> endpoint_protection);
    bool IntegrateWithThreatIntelligence(std::shared_ptr<ThreatIntelligenceEngine> threat_intelligence);

    // Statistics and monitoring
    MLStatistics GetStatistics() const;
    std::vector<std::string> GetModelPerformanceReport() const;
    bool ExportModelMetrics(const std::string& output_path) const;

    // Callbacks
    void SetPredictionCallback(PredictionCallback callback);
    void SetAnomalyCallback(AnomalyCallback callback);
    void SetModelUpdateCallback(ModelUpdateCallback callback);
    void SetTrainingCompleteCallback(TrainingCompleteCallback callback);

    // Advanced features
    bool EnableAutoML(const std::string& dataset_id, MLTaskType task_type);
    bool OptimizeHyperparameters(const std::string& model_id, const TrainingDataset& dataset);
    bool ExplainPrediction(const std::string& prediction_id, std::map<std::string, double>& feature_importance);
    bool DetectModelDrift(const std::string& model_id, const std::vector<FeatureVector>& new_data);

private:
    // Internal state
    bool is_initialized_;
    bool is_running_;
    std::atomic<bool> stop_workers_;
    MLConfiguration config_;
    mutable std::mutex config_mutex_;

    // Model management
    std::unordered_map<std::string, MLModel> loaded_models_;
    std::unordered_map<std::string, std::shared_ptr<void>> model_instances_;
    mutable std::mutex models_mutex_;

    // Training management
    std::unordered_map<std::string, std::future<bool>> active_training_;
    mutable std::mutex training_mutex_;

    // Prediction management
    std::unordered_map<std::string, MLPrediction> prediction_cache_;
    std::queue<std::pair<std::string, FeatureVector>> prediction_queue_;
    mutable std::mutex predictions_mutex_;

    // Data management
    std::unordered_map<std::string, TrainingDataset> datasets_;
    mutable std::mutex datasets_mutex_;

    // Anomaly detection
    std::vector<AnomalyDetection> recent_anomalies_;
    std::unordered_map<DataSourceType, std::vector<FeatureVector>> baseline_data_;
    mutable std::mutex anomalies_mutex_;

    // Integration modules
    std::shared_ptr<BehavioralAnalysis> behavioral_analysis_;
    std::shared_ptr<NetworkSecurityAdvanced> network_security_;
    std::shared_ptr<EndpointProtectionEngine> endpoint_protection_;
    std::shared_ptr<ThreatIntelligenceEngine> threat_intelligence_;

    // Statistics
    MLStatistics statistics_;
    mutable std::mutex statistics_mutex_;

    // Worker threads
    std::vector<std::thread> worker_threads_;

    // Callbacks
    PredictionCallback prediction_callback_;
    AnomalyCallback anomaly_callback_;
    ModelUpdateCallback model_update_callback_;
    TrainingCompleteCallback training_complete_callback_;

    // Private methods
    void WorkerThreadMain();
    void PredictionWorker();
    void TrainingWorker();
    void AnomalyDetectionWorker();
    void ModelMonitoringWorker();
    void DataMaintenanceWorker();

    bool LoadModelFromFile(const std::string& model_id, const std::string& file_path);
    bool SaveModelToFile(const std::string& model_id, const std::string& file_path);
    bool TrainModelInternal(const std::string& model_id, const TrainingDataset& dataset);
    bool ValidateFeatureVector(const FeatureVector& features, const MLModel& model);
    bool NormalizeFeatureVector(FeatureVector& features);
    double CalculateAnomalyScore(const FeatureVector& features, const std::vector<FeatureVector>& baseline);
    
    void UpdateStatistics();
    void CleanupOldData();
    void LogEvent(const std::string& message, const std::string& level);
    std::string GenerateUniqueId();
    bool CreateDirectoryIfNotExists(const std::string& path);

    // Feature extraction helpers
    bool ExtractBehavioralFeatures(const std::string& source_id, FeatureVector& features);
    bool ExtractNetworkFeatures(const std::string& source_id, FeatureVector& features);
    bool ExtractFileFeatures(const std::string& source_id, FeatureVector& features);
    bool ExtractProcessFeatures(const std::string& source_id, FeatureVector& features);
    bool ExtractSystemFeatures(const std::string& source_id, FeatureVector& features);
};

// Specialized ML analyzers
class ThreatClassifier {
public:
    ThreatClassifier();
    ~ThreatClassifier();

    bool Initialize(const MLConfiguration& config);
    bool LoadModel(const std::string& model_path);
    bool ClassifyThreat(const FeatureVector& features, std::string& threat_type, double& confidence);
    bool UpdateModel(const std::vector<std::pair<FeatureVector, std::string>>& training_data);

private:
    bool is_initialized_;
    MLModel model_;
    std::mutex mutex_;
};

class AnomalyDetector {
public:
    AnomalyDetector();
    ~AnomalyDetector();

    bool Initialize(const MLConfiguration& config);
    bool LoadModel(const std::string& model_path);
    bool DetectAnomaly(const FeatureVector& features, AnomalyDetection& anomaly);
    bool UpdateBaseline(const std::vector<FeatureVector>& normal_data);

private:
    bool is_initialized_;
    MLModel model_;
    std::vector<FeatureVector> baseline_data_;
    std::mutex mutex_;
};

class BehaviorPredictor {
public:
    BehaviorPredictor();
    ~BehaviorPredictor();

    bool Initialize(const MLConfiguration& config);
    bool LoadModel(const std::string& model_path);
    bool PredictBehavior(const std::vector<FeatureVector>& sequence, std::vector<double>& predictions);
    bool UpdateModel(const std::vector<std::vector<FeatureVector>>& training_sequences);

private:
    bool is_initialized_;
    MLModel model_;
    std::mutex mutex_;
};

} // namespace WindowsControl