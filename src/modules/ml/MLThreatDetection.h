#pragma once

#include <vector>
#include <string>
#include <map>
#include <unordered_map>
#include <memory>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <atomic>
#include <queue>
#include <chrono>
#include <functional>
#include <fstream>

namespace WindowsControl {
namespace MachineLearning {

// Enumeraciones
enum class MLAlgorithmType {
    ISOLATION_FOREST,
    ONE_CLASS_SVM,
    LOCAL_OUTLIER_FACTOR,
    DBSCAN_CLUSTERING,
    GAUSSIAN_MIXTURE,
    AUTOENCODER,
    LSTM_ANOMALY,
    RANDOM_FOREST,
    GRADIENT_BOOSTING,
    NEURAL_NETWORK
};

enum class FeatureType {
    NUMERICAL,
    CATEGORICAL,
    TEMPORAL,
    TEXTUAL,
    BINARY,
    ORDINAL
};

enum class AnomalyType {
    POINT_ANOMALY,
    CONTEXTUAL_ANOMALY,
    COLLECTIVE_ANOMALY,
    BEHAVIORAL_ANOMALY,
    NETWORK_ANOMALY,
    PROCESS_ANOMALY,
    FILE_ANOMALY,
    USER_ANOMALY
};

enum class ThreatCategory {
    MALWARE_EXECUTION,
    LATERAL_MOVEMENT,
    DATA_EXFILTRATION,
    PRIVILEGE_ESCALATION,
    PERSISTENCE,
    COMMAND_AND_CONTROL,
    RECONNAISSANCE,
    DEFENSE_EVASION,
    CREDENTIAL_ACCESS,
    IMPACT
};

enum class ModelStatus {
    UNTRAINED,
    TRAINING,
    TRAINED,
    UPDATING,
    ERROR,
    DEPRECATED
};

enum class DataQuality {
    EXCELLENT = 90,
    GOOD = 70,
    FAIR = 50,
    POOR = 30,
    UNUSABLE = 10
};

// Estructuras de datos
struct Feature {
    std::string name;
    FeatureType type;
    double value;
    std::string string_value;
    std::chrono::system_clock::time_point timestamp;
    double weight;
    bool is_normalized;
    std::map<std::string, std::string> metadata;
};

struct FeatureVector {
    std::string id;
    std::vector<Feature> features;
    std::string label;
    std::chrono::system_clock::time_point timestamp;
    std::string source;
    double confidence;
    std::map<std::string, std::string> context;
};

struct MLModel {
    std::string model_id;
    std::string name;
    MLAlgorithmType algorithm;
    ModelStatus status;
    std::vector<std::string> feature_names;
    std::map<std::string, double> hyperparameters;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_trained;
    std::chrono::system_clock::time_point last_updated;
    uint64_t training_samples;
    double accuracy;
    double precision;
    double recall;
    double f1_score;
    std::string model_file_path;
    std::string scaler_file_path;
    std::vector<std::string> supported_threat_categories;
    bool is_online_learning;
    double drift_threshold;
    std::map<std::string, std::string> metadata;
};

struct Anomaly {
    std::string anomaly_id;
    AnomalyType type;
    ThreatCategory threat_category;
    double anomaly_score;
    double confidence;
    std::string description;
    FeatureVector feature_vector;
    std::vector<std::string> contributing_features;
    std::chrono::system_clock::time_point detected_time;
    std::string model_id;
    std::string source_system;
    std::map<std::string, std::string> context;
    std::vector<std::string> related_events;
    bool is_false_positive;
    std::string analyst_notes;
    std::string remediation_action;
};

struct ModelPerformanceMetrics {
    std::string model_id;
    std::chrono::system_clock::time_point evaluation_time;
    uint64_t total_predictions;
    uint64_t true_positives;
    uint64_t false_positives;
    uint64_t true_negatives;
    uint64_t false_negatives;
    double accuracy;
    double precision;
    double recall;
    double f1_score;
    double specificity;
    double auc_roc;
    double detection_rate;
    double false_positive_rate;
    std::map<std::string, double> per_class_metrics;
    std::vector<double> confusion_matrix;
};

struct TrainingDataset {
    std::string dataset_id;
    std::string name;
    std::vector<FeatureVector> samples;
    std::map<std::string, uint64_t> label_distribution;
    DataQuality quality_score;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_updated;
    std::string source;
    std::vector<std::string> feature_names;
    std::map<std::string, std::pair<double, double>> feature_ranges;
    bool is_balanced;
    std::string preprocessing_pipeline;
};

struct MLThreatDetectionConfig {
    // Configuración general
    bool enable_real_time_detection;
    bool enable_batch_processing;
    std::chrono::minutes batch_interval;
    int max_concurrent_models;
    std::string models_directory;
    std::string datasets_directory;
    
    // Configuración de entrenamiento
    bool enable_auto_training;
    std::chrono::hours training_interval;
    double train_test_split_ratio;
    int cross_validation_folds;
    bool enable_hyperparameter_tuning;
    int max_training_iterations;
    double convergence_threshold;
    
    // Configuración de detección
    double anomaly_threshold;
    double confidence_threshold;
    bool enable_ensemble_methods;
    std::vector<MLAlgorithmType> enabled_algorithms;
    bool enable_feature_selection;
    bool enable_dimensionality_reduction;
    
    // Configuración de datos
    int max_feature_vector_size;
    std::chrono::hours data_retention_period;
    bool enable_data_augmentation;
    bool enable_synthetic_data_generation;
    double noise_injection_ratio;
    
    // Configuración de rendimiento
    int worker_thread_count;
    int max_memory_usage_mb;
    bool enable_gpu_acceleration;
    bool enable_model_compression;
    bool enable_quantization;
    
    // Configuración de monitoreo
    bool enable_model_drift_detection;
    double drift_detection_threshold;
    bool enable_performance_monitoring;
    std::chrono::minutes monitoring_interval;
    bool enable_adaptive_thresholds;
    
    // Configuración de feedback
    bool enable_feedback_loop;
    bool enable_active_learning;
    double uncertainty_threshold;
    int feedback_batch_size;
};

// Clase principal
class MLThreatDetection {
public:
    // Constructor y destructor
    MLThreatDetection();
    ~MLThreatDetection();

    // Gestión del ciclo de vida
    bool Initialize(const MLThreatDetectionConfig& config);
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const;

    // Configuración
    bool SetConfiguration(const MLThreatDetectionConfig& config);
    MLThreatDetectionConfig GetConfiguration() const;
    bool LoadConfigurationFromFile(const std::string& config_file);
    bool SaveConfigurationToFile(const std::string& config_file) const;

    // Gestión de modelos
    bool CreateModel(const std::string& model_id, const std::string& name, MLAlgorithmType algorithm);
    bool LoadModel(const std::string& model_id, const std::string& model_file);
    bool SaveModel(const std::string& model_id, const std::string& model_file) const;
    bool DeleteModel(const std::string& model_id);
    std::vector<MLModel> GetModels() const;
    std::shared_ptr<MLModel> GetModel(const std::string& model_id) const;
    bool UpdateModel(const std::string& model_id, const MLModel& model);

    // Entrenamiento de modelos
    bool TrainModel(const std::string& model_id, const TrainingDataset& dataset);
    bool TrainModelAsync(const std::string& model_id, const TrainingDataset& dataset);
    bool UpdateModelIncremental(const std::string& model_id, const std::vector<FeatureVector>& new_samples);
    bool ValidateModel(const std::string& model_id, const TrainingDataset& test_dataset);
    ModelPerformanceMetrics EvaluateModel(const std::string& model_id, const TrainingDataset& test_dataset);

    // Detección de amenazas
    std::vector<Anomaly> DetectAnomalies(const std::vector<FeatureVector>& feature_vectors);
    std::vector<Anomaly> DetectAnomaliesRealTime(const FeatureVector& feature_vector);
    Anomaly PredictThreat(const FeatureVector& feature_vector, const std::string& model_id);
    double CalculateAnomalyScore(const FeatureVector& feature_vector, const std::string& model_id);
    std::vector<std::string> GetContributingFeatures(const FeatureVector& feature_vector, const std::string& model_id);

    // Gestión de datasets
    bool CreateDataset(const std::string& dataset_id, const std::string& name);
    bool LoadDataset(const std::string& dataset_id, const std::string& file_path);
    bool SaveDataset(const std::string& dataset_id, const std::string& file_path) const;
    bool AddSamplesToDataset(const std::string& dataset_id, const std::vector<FeatureVector>& samples);
    bool RemoveSamplesFromDataset(const std::string& dataset_id, const std::vector<std::string>& sample_ids);
    std::vector<TrainingDataset> GetDatasets() const;
    std::shared_ptr<TrainingDataset> GetDataset(const std::string& dataset_id) const;

    // Preprocesamiento de datos
    FeatureVector NormalizeFeatures(const FeatureVector& feature_vector);
    std::vector<FeatureVector> NormalizeDataset(const std::vector<FeatureVector>& dataset);
    FeatureVector SelectFeatures(const FeatureVector& feature_vector, const std::vector<std::string>& selected_features);
    std::vector<std::string> SelectBestFeatures(const TrainingDataset& dataset, int num_features);
    FeatureVector ReduceDimensionality(const FeatureVector& feature_vector, const std::string& method = "PCA");

    // Ingeniería de características
    FeatureVector ExtractTemporalFeatures(const std::vector<FeatureVector>& time_series);
    FeatureVector ExtractStatisticalFeatures(const std::vector<double>& values);
    FeatureVector ExtractTextualFeatures(const std::string& text);
    FeatureVector CreateFeatureVector(const std::map<std::string, double>& features);

    // Análisis de comportamiento
    std::vector<Anomaly> AnalyzeBehavioralPatterns(const std::vector<FeatureVector>& user_behavior);
    std::vector<Anomaly> DetectProcessAnomalies(const std::vector<FeatureVector>& process_data);
    std::vector<Anomaly> DetectNetworkAnomalies(const std::vector<FeatureVector>& network_data);
    std::vector<Anomaly> DetectFileSystemAnomalies(const std::vector<FeatureVector>& filesystem_data);

    // Ensemble methods
    std::vector<Anomaly> EnsemblePredict(const FeatureVector& feature_vector);
    double CalculateEnsembleScore(const FeatureVector& feature_vector);
    bool AddModelToEnsemble(const std::string& model_id, double weight = 1.0);
    bool RemoveModelFromEnsemble(const std::string& model_id);

    // Monitoreo y métricas
    std::map<std::string, ModelPerformanceMetrics> GetModelPerformanceMetrics() const;
    std::map<std::string, double> GetSystemMetrics() const;
    bool DetectModelDrift(const std::string& model_id, const std::vector<FeatureVector>& new_data);
    std::vector<std::string> GetDriftingModels() const;

    // Feedback y aprendizaje activo
    bool ProvideFeedback(const std::string& anomaly_id, bool is_true_positive);
    std::vector<FeatureVector> GetUncertainSamples(int num_samples);
    bool UpdateModelWithFeedback(const std::string& model_id);
    bool EnableActiveLearning(const std::string& model_id, bool enabled);

    // Explicabilidad
    std::map<std::string, double> ExplainPrediction(const FeatureVector& feature_vector, const std::string& model_id);
    std::string GenerateExplanationReport(const Anomaly& anomaly);
    std::vector<std::string> GetTopFeatureImportances(const std::string& model_id, int top_n = 10);

    // Callbacks
    using AnomalyDetectedCallback = std::function<void(const Anomaly&)>;
    using ModelTrainedCallback = std::function<void(const std::string&, bool)>;
    using ModelDriftCallback = std::function<void(const std::string&, double)>;

    void SetAnomalyDetectedCallback(AnomalyDetectedCallback callback);
    void SetModelTrainedCallback(ModelTrainedCallback callback);
    void SetModelDriftCallback(ModelDriftCallback callback);

    // Exportación e importación
    bool ExportModel(const std::string& model_id, const std::string& export_path) const;
    bool ImportModel(const std::string& import_path, const std::string& model_id);
    bool ExportDataset(const std::string& dataset_id, const std::string& export_path) const;
    bool ImportDataset(const std::string& import_path, const std::string& dataset_id);

private:
    // Estado interno
    std::atomic<bool> m_running;
    mutable std::mutex m_mutex;
    
    // Configuración
    MLThreatDetectionConfig m_config;
    
    // Almacenamiento de datos
    std::unordered_map<std::string, MLModel> m_models;
    std::unordered_map<std::string, TrainingDataset> m_datasets;
    std::unordered_map<std::string, Anomaly> m_detected_anomalies;
    std::unordered_map<std::string, ModelPerformanceMetrics> m_performance_metrics;
    
    // Ensemble
    std::map<std::string, double> m_ensemble_weights;
    
    // Gestión de hilos
    std::vector<std::thread> m_worker_threads;
    std::condition_variable m_cv;
    
    // Colas de procesamiento
    std::queue<std::pair<std::string, TrainingDataset>> m_training_queue;
    std::queue<FeatureVector> m_detection_queue;
    std::queue<std::pair<std::string, bool>> m_feedback_queue;
    
    // Callbacks
    AnomalyDetectedCallback m_anomaly_callback;
    ModelTrainedCallback m_model_trained_callback;
    ModelDriftCallback m_model_drift_callback;
    
    // Métodos internos
    void LoadDefaultModels();
    void InitializeAlgorithms();
    
    // Métodos de hilos
    void TrainingThread();
    void DetectionThread();
    void MonitoringThread();
    void FeedbackProcessingThread();
    void ModelMaintenanceThread();
    
    // Algoritmos específicos
    bool TrainIsolationForest(const std::string& model_id, const TrainingDataset& dataset);
    bool TrainOneClassSVM(const std::string& model_id, const TrainingDataset& dataset);
    bool TrainLOF(const std::string& model_id, const TrainingDataset& dataset);
    bool TrainDBSCAN(const std::string& model_id, const TrainingDataset& dataset);
    bool TrainAutoencoder(const std::string& model_id, const TrainingDataset& dataset);
    bool TrainLSTM(const std::string& model_id, const TrainingDataset& dataset);
    
    // Predicción específica por algoritmo
    double PredictIsolationForest(const FeatureVector& feature_vector, const std::string& model_id);
    double PredictOneClassSVM(const FeatureVector& feature_vector, const std::string& model_id);
    double PredictLOF(const FeatureVector& feature_vector, const std::string& model_id);
    double PredictAutoencoder(const FeatureVector& feature_vector, const std::string& model_id);
    double PredictLSTM(const FeatureVector& feature_vector, const std::string& model_id);
    
    // Utilidades de preprocesamiento
    std::vector<double> ExtractNumericalFeatures(const FeatureVector& feature_vector);
    std::vector<std::vector<double>> PrepareTrainingMatrix(const TrainingDataset& dataset);
    std::vector<int> PrepareLabels(const TrainingDataset& dataset);
    
    // Utilidades de evaluación
    ModelPerformanceMetrics CalculateMetrics(const std::vector<int>& true_labels, 
                                            const std::vector<int>& predicted_labels,
                                            const std::vector<double>& scores);
    double CalculateAUC(const std::vector<int>& true_labels, const std::vector<double>& scores);
    std::vector<double> CalculateConfusionMatrix(const std::vector<int>& true_labels, 
                                                const std::vector<int>& predicted_labels);
    
    // Utilidades de drift detection
    double CalculateKLDivergence(const std::vector<double>& p, const std::vector<double>& q);
    double CalculatePopulationStabilityIndex(const std::vector<double>& expected, 
                                            const std::vector<double>& actual);
    bool DetectDataDrift(const std::vector<FeatureVector>& baseline, 
                        const std::vector<FeatureVector>& current);
    
    // Utilidades generales
    std::string GenerateModelId();
    std::string GenerateDatasetId();
    std::string GenerateAnomalyId();
    uint64_t GetCurrentTimestamp() const;
    bool ValidateFeatureVector(const FeatureVector& feature_vector) const;
    bool ValidateModel(const MLModel& model) const;
    
    // Métodos de conversión
    std::string MLAlgorithmTypeToString(MLAlgorithmType type) const;
    std::string FeatureTypeToString(FeatureType type) const;
    std::string AnomalyTypeToString(AnomalyType type) const;
    std::string ThreatCategoryToString(ThreatCategory category) const;
    std::string ModelStatusToString(ModelStatus status) const;
};

// Clases auxiliares
class FeatureExtractor {
public:
    static FeatureVector ExtractProcessFeatures(const std::map<std::string, std::string>& process_info);
    static FeatureVector ExtractNetworkFeatures(const std::map<std::string, std::string>& network_info);
    static FeatureVector ExtractFileFeatures(const std::map<std::string, std::string>& file_info);
    static FeatureVector ExtractUserFeatures(const std::map<std::string, std::string>& user_info);
    static FeatureVector ExtractSystemFeatures(const std::map<std::string, std::string>& system_info);
};

class ModelOptimizer {
public:
    static std::map<std::string, double> OptimizeHyperparameters(MLAlgorithmType algorithm, 
                                                               const TrainingDataset& dataset);
    static std::vector<std::string> SelectOptimalFeatures(const TrainingDataset& dataset, 
                                                         int max_features);
    static bool CompressModel(const std::string& model_path);
    static bool QuantizeModel(const std::string& model_path);
};

class ExplainabilityEngine {
public:
    static std::map<std::string, double> CalculateSHAPValues(const FeatureVector& feature_vector, 
                                                           const std::string& model_id);
    static std::map<std::string, double> CalculateLIMEValues(const FeatureVector& feature_vector, 
                                                           const std::string& model_id);
    static std::string GenerateTextualExplanation(const std::map<std::string, double>& feature_importance);
};

} // namespace MachineLearning
} // namespace WindowsControl