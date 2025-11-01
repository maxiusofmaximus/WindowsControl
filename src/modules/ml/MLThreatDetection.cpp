#include "MLThreatDetection.h"
#include <json/json.h>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <random>
#include <cmath>
#include <numeric>

namespace WindowsControl {
namespace MachineLearning {

MLThreatDetection::MLThreatDetection()
    : m_running(false) {
    
    // Configuración por defecto
    m_config.enable_real_time_detection = true;
    m_config.enable_batch_processing = true;
    m_config.batch_interval = std::chrono::minutes(15);
    m_config.max_concurrent_models = 10;
    m_config.models_directory = "./ml_models";
    m_config.datasets_directory = "./ml_datasets";
    
    m_config.enable_auto_training = true;
    m_config.training_interval = std::chrono::hours(24);
    m_config.train_test_split_ratio = 0.8;
    m_config.cross_validation_folds = 5;
    m_config.enable_hyperparameter_tuning = true;
    m_config.max_training_iterations = 1000;
    m_config.convergence_threshold = 0.001;
    
    m_config.anomaly_threshold = 0.7;
    m_config.confidence_threshold = 0.6;
    m_config.enable_ensemble_methods = true;
    m_config.enabled_algorithms = {
        MLAlgorithmType::ISOLATION_FOREST,
        MLAlgorithmType::ONE_CLASS_SVM,
        MLAlgorithmType::LOCAL_OUTLIER_FACTOR,
        MLAlgorithmType::AUTOENCODER
    };
    m_config.enable_feature_selection = true;
    m_config.enable_dimensionality_reduction = false;
    
    m_config.max_feature_vector_size = 1000;
    m_config.data_retention_period = std::chrono::hours(24 * 30); // 30 días
    m_config.enable_data_augmentation = false;
    m_config.enable_synthetic_data_generation = false;
    m_config.noise_injection_ratio = 0.05;
    
    m_config.worker_thread_count = 4;
    m_config.max_memory_usage_mb = 4096;
    m_config.enable_gpu_acceleration = false;
    m_config.enable_model_compression = true;
    m_config.enable_quantization = false;
    
    m_config.enable_model_drift_detection = true;
    m_config.drift_detection_threshold = 0.1;
    m_config.enable_performance_monitoring = true;
    m_config.monitoring_interval = std::chrono::minutes(5);
    m_config.enable_adaptive_thresholds = true;
    
    m_config.enable_feedback_loop = true;
    m_config.enable_active_learning = true;
    m_config.uncertainty_threshold = 0.5;
    m_config.feedback_batch_size = 100;
}

MLThreatDetection::~MLThreatDetection() {
    Shutdown();
}

bool MLThreatDetection::Initialize(const MLThreatDetectionConfig& config) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_config = config;
    
    // Crear directorios necesarios
    std::filesystem::create_directories(m_config.models_directory);
    std::filesystem::create_directories(m_config.datasets_directory);
    
    // Inicializar algoritmos
    InitializeAlgorithms();
    
    // Cargar modelos por defecto
    LoadDefaultModels();
    
    return true;
}

bool MLThreatDetection::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_running) {
        return true;
    }
    
    // Iniciar hilos de trabajo
    for (int i = 0; i < m_config.worker_thread_count; ++i) {
        m_worker_threads.emplace_back(&MLThreatDetection::DetectionThread, this);
    }
    
    m_worker_threads.emplace_back(&MLThreatDetection::TrainingThread, this);
    m_worker_threads.emplace_back(&MLThreatDetection::MonitoringThread, this);
    m_worker_threads.emplace_back(&MLThreatDetection::FeedbackProcessingThread, this);
    m_worker_threads.emplace_back(&MLThreatDetection::ModelMaintenanceThread, this);
    
    m_running = true;
    return true;
}

bool MLThreatDetection::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_running) {
        return true;
    }
    
    m_running = false;
    
    // Notificar a todos los hilos
    m_cv.notify_all();
    
    // Esperar a que terminen los hilos
    for (auto& thread : m_worker_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_worker_threads.clear();
    
    return true;
}

bool MLThreatDetection::Shutdown() {
    Stop();
    return true;
}

bool MLThreatDetection::IsRunning() const {
    return m_running;
}

bool MLThreatDetection::CreateModel(const std::string& model_id, const std::string& name, MLAlgorithmType algorithm) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_models.find(model_id) != m_models.end()) {
        return false; // El modelo ya existe
    }
    
    MLModel model;
    model.model_id = model_id;
    model.name = name;
    model.algorithm = algorithm;
    model.status = ModelStatus::UNTRAINED;
    model.created_time = std::chrono::system_clock::now();
    model.training_samples = 0;
    model.accuracy = 0.0;
    model.precision = 0.0;
    model.recall = 0.0;
    model.f1_score = 0.0;
    model.is_online_learning = false;
    model.drift_threshold = m_config.drift_detection_threshold;
    
    // Configurar hiperparámetros por defecto según el algoritmo
    switch (algorithm) {
        case MLAlgorithmType::ISOLATION_FOREST:
            model.hyperparameters["n_estimators"] = 100;
            model.hyperparameters["contamination"] = 0.1;
            model.hyperparameters["max_samples"] = 256;
            break;
        case MLAlgorithmType::ONE_CLASS_SVM:
            model.hyperparameters["nu"] = 0.1;
            model.hyperparameters["gamma"] = 0.1;
            model.hyperparameters["kernel"] = 0; // RBF
            break;
        case MLAlgorithmType::LOCAL_OUTLIER_FACTOR:
            model.hyperparameters["n_neighbors"] = 20;
            model.hyperparameters["contamination"] = 0.1;
            break;
        case MLAlgorithmType::AUTOENCODER:
            model.hyperparameters["hidden_layers"] = 3;
            model.hyperparameters["encoding_dim"] = 32;
            model.hyperparameters["learning_rate"] = 0.001;
            model.hyperparameters["epochs"] = 100;
            break;
        default:
            break;
    }
    
    m_models[model_id] = model;
    return true;
}

std::vector<Anomaly> MLThreatDetection::DetectAnomalies(const std::vector<FeatureVector>& feature_vectors) {
    std::vector<Anomaly> anomalies;
    
    for (const auto& feature_vector : feature_vectors) {
        auto real_time_anomalies = DetectAnomaliesRealTime(feature_vector);
        anomalies.insert(anomalies.end(), real_time_anomalies.begin(), real_time_anomalies.end());
    }
    
    return anomalies;
}

std::vector<Anomaly> MLThreatDetection::DetectAnomaliesRealTime(const FeatureVector& feature_vector) {
    std::vector<Anomaly> anomalies;
    
    if (!ValidateFeatureVector(feature_vector)) {
        return anomalies;
    }
    
    // Normalizar características
    FeatureVector normalized_vector = NormalizeFeatures(feature_vector);
    
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_config.enable_ensemble_methods && !m_ensemble_weights.empty()) {
        // Usar ensemble de modelos
        double ensemble_score = CalculateEnsembleScore(normalized_vector);
        
        if (ensemble_score > m_config.anomaly_threshold) {
            Anomaly anomaly;
            anomaly.anomaly_id = GenerateAnomalyId();
            anomaly.type = AnomalyType::POINT_ANOMALY;
            anomaly.threat_category = ThreatCategory::MALWARE_EXECUTION;
            anomaly.anomaly_score = ensemble_score;
            anomaly.confidence = std::min(ensemble_score, 1.0);
            anomaly.description = "Ensemble anomaly detection";
            anomaly.feature_vector = normalized_vector;
            anomaly.detected_time = std::chrono::system_clock::now();
            anomaly.model_id = "ensemble";
            anomaly.source_system = "ML_Engine";
            anomaly.is_false_positive = false;
            
            anomalies.push_back(anomaly);
        }
    } else {
        // Usar modelos individuales
        for (const auto& [model_id, model] : m_models) {
            if (model.status != ModelStatus::TRAINED) {
                continue;
            }
            
            double anomaly_score = CalculateAnomalyScore(normalized_vector, model_id);
            
            if (anomaly_score > m_config.anomaly_threshold) {
                Anomaly anomaly;
                anomaly.anomaly_id = GenerateAnomalyId();
                anomaly.type = DetermineAnomalyType(normalized_vector);
                anomaly.threat_category = DetermineThreatCategory(normalized_vector);
                anomaly.anomaly_score = anomaly_score;
                anomaly.confidence = CalculateConfidence(anomaly_score, model);
                anomaly.description = "Anomaly detected by " + model.name;
                anomaly.feature_vector = normalized_vector;
                anomaly.contributing_features = GetContributingFeatures(normalized_vector, model_id);
                anomaly.detected_time = std::chrono::system_clock::now();
                anomaly.model_id = model_id;
                anomaly.source_system = "ML_Engine";
                anomaly.is_false_positive = false;
                
                anomalies.push_back(anomaly);
            }
        }
    }
    
    // Disparar callback si hay anomalías detectadas
    for (const auto& anomaly : anomalies) {
        if (m_anomaly_callback) {
            m_anomaly_callback(anomaly);
        }
        
        // Almacenar anomalía
        m_detected_anomalies[anomaly.anomaly_id] = anomaly;
    }
    
    return anomalies;
}

double MLThreatDetection::CalculateAnomalyScore(const FeatureVector& feature_vector, const std::string& model_id) {
    auto model_it = m_models.find(model_id);
    if (model_it == m_models.end() || model_it->second.status != ModelStatus::TRAINED) {
        return 0.0;
    }
    
    const auto& model = model_it->second;
    
    switch (model.algorithm) {
        case MLAlgorithmType::ISOLATION_FOREST:
            return PredictIsolationForest(feature_vector, model_id);
        case MLAlgorithmType::ONE_CLASS_SVM:
            return PredictOneClassSVM(feature_vector, model_id);
        case MLAlgorithmType::LOCAL_OUTLIER_FACTOR:
            return PredictLOF(feature_vector, model_id);
        case MLAlgorithmType::AUTOENCODER:
            return PredictAutoencoder(feature_vector, model_id);
        case MLAlgorithmType::LSTM_ANOMALY:
            return PredictLSTM(feature_vector, model_id);
        default:
            return 0.0;
    }
}

bool MLThreatDetection::TrainModel(const std::string& model_id, const TrainingDataset& dataset) {
    auto model_it = m_models.find(model_id);
    if (model_it == m_models.end()) {
        return false;
    }
    
    auto& model = model_it->second;
    model.status = ModelStatus::TRAINING;
    
    bool success = false;
    
    try {
        switch (model.algorithm) {
            case MLAlgorithmType::ISOLATION_FOREST:
                success = TrainIsolationForest(model_id, dataset);
                break;
            case MLAlgorithmType::ONE_CLASS_SVM:
                success = TrainOneClassSVM(model_id, dataset);
                break;
            case MLAlgorithmType::LOCAL_OUTLIER_FACTOR:
                success = TrainLOF(model_id, dataset);
                break;
            case MLAlgorithmType::AUTOENCODER:
                success = TrainAutoencoder(model_id, dataset);
                break;
            case MLAlgorithmType::LSTM_ANOMALY:
                success = TrainLSTM(model_id, dataset);
                break;
            default:
                success = false;
                break;
        }
        
        if (success) {
            model.status = ModelStatus::TRAINED;
            model.last_trained = std::chrono::system_clock::now();
            model.training_samples = dataset.samples.size();
            
            // Evaluar modelo con datos de prueba
            if (dataset.samples.size() > 10) {
                // Dividir dataset para evaluación
                auto test_size = static_cast<size_t>(dataset.samples.size() * (1.0 - m_config.train_test_split_ratio));
                TrainingDataset test_dataset;
                test_dataset.samples.assign(dataset.samples.end() - test_size, dataset.samples.end());
                
                auto metrics = EvaluateModel(model_id, test_dataset);
                model.accuracy = metrics.accuracy;
                model.precision = metrics.precision;
                model.recall = metrics.recall;
                model.f1_score = metrics.f1_score;
                
                m_performance_metrics[model_id] = metrics;
            }
        } else {
            model.status = ModelStatus::ERROR;
        }
    } catch (const std::exception& e) {
        model.status = ModelStatus::ERROR;
        success = false;
    }
    
    // Disparar callback
    if (m_model_trained_callback) {
        m_model_trained_callback(model_id, success);
    }
    
    return success;
}

bool MLThreatDetection::TrainIsolationForest(const std::string& model_id, const TrainingDataset& dataset) {
    // Implementación simplificada de Isolation Forest
    auto& model = m_models[model_id];
    
    // Extraer características numéricas
    auto training_matrix = PrepareTrainingMatrix(dataset);
    
    if (training_matrix.empty()) {
        return false;
    }
    
    // Simular entrenamiento de Isolation Forest
    // En una implementación real, aquí se usaría una librería como scikit-learn o similar
    
    // Guardar parámetros del modelo
    model.feature_names.clear();
    for (const auto& feature : dataset.samples[0].features) {
        model.feature_names.push_back(feature.name);
    }
    
    // Simular guardado del modelo
    model.model_file_path = m_config.models_directory + "/" + model_id + "_isolation_forest.model";
    
    return true;
}

bool MLThreatDetection::TrainOneClassSVM(const std::string& model_id, const TrainingDataset& dataset) {
    // Implementación simplificada de One-Class SVM
    auto& model = m_models[model_id];
    
    auto training_matrix = PrepareTrainingMatrix(dataset);
    
    if (training_matrix.empty()) {
        return false;
    }
    
    // Simular entrenamiento de One-Class SVM
    model.feature_names.clear();
    for (const auto& feature : dataset.samples[0].features) {
        model.feature_names.push_back(feature.name);
    }
    
    model.model_file_path = m_config.models_directory + "/" + model_id + "_one_class_svm.model";
    
    return true;
}

bool MLThreatDetection::TrainLOF(const std::string& model_id, const TrainingDataset& dataset) {
    // Implementación simplificada de Local Outlier Factor
    auto& model = m_models[model_id];
    
    auto training_matrix = PrepareTrainingMatrix(dataset);
    
    if (training_matrix.empty()) {
        return false;
    }
    
    // Simular entrenamiento de LOF
    model.feature_names.clear();
    for (const auto& feature : dataset.samples[0].features) {
        model.feature_names.push_back(feature.name);
    }
    
    model.model_file_path = m_config.models_directory + "/" + model_id + "_lof.model";
    
    return true;
}

bool MLThreatDetection::TrainAutoencoder(const std::string& model_id, const TrainingDataset& dataset) {
    // Implementación simplificada de Autoencoder
    auto& model = m_models[model_id];
    
    auto training_matrix = PrepareTrainingMatrix(dataset);
    
    if (training_matrix.empty()) {
        return false;
    }
    
    // Simular entrenamiento de Autoencoder
    int input_dim = training_matrix[0].size();
    int encoding_dim = static_cast<int>(model.hyperparameters["encoding_dim"]);
    int epochs = static_cast<int>(model.hyperparameters["epochs"]);
    double learning_rate = model.hyperparameters["learning_rate"];
    
    // Aquí iría la implementación real del autoencoder
    // Por ahora simulamos el entrenamiento
    
    model.feature_names.clear();
    for (const auto& feature : dataset.samples[0].features) {
        model.feature_names.push_back(feature.name);
    }
    
    model.model_file_path = m_config.models_directory + "/" + model_id + "_autoencoder.model";
    
    return true;
}

bool MLThreatDetection::TrainLSTM(const std::string& model_id, const TrainingDataset& dataset) {
    // Implementación simplificada de LSTM para detección de anomalías
    auto& model = m_models[model_id];
    
    // Para LSTM necesitamos datos secuenciales
    if (dataset.samples.size() < 10) {
        return false;
    }
    
    // Simular entrenamiento de LSTM
    model.feature_names.clear();
    for (const auto& feature : dataset.samples[0].features) {
        model.feature_names.push_back(feature.name);
    }
    
    model.model_file_path = m_config.models_directory + "/" + model_id + "_lstm.model";
    
    return true;
}

double MLThreatDetection::PredictIsolationForest(const FeatureVector& feature_vector, const std::string& model_id) {
    // Implementación simplificada de predicción con Isolation Forest
    auto numerical_features = ExtractNumericalFeatures(feature_vector);
    
    if (numerical_features.empty()) {
        return 0.0;
    }
    
    // Simular cálculo de anomaly score
    // En una implementación real, aquí se usaría el modelo entrenado
    double score = 0.0;
    for (double feature : numerical_features) {
        score += std::abs(feature - 0.5); // Simulación simple
    }
    score /= numerical_features.size();
    
    return std::min(score, 1.0);
}

double MLThreatDetection::PredictOneClassSVM(const FeatureVector& feature_vector, const std::string& model_id) {
    // Implementación simplificada de predicción con One-Class SVM
    auto numerical_features = ExtractNumericalFeatures(feature_vector);
    
    if (numerical_features.empty()) {
        return 0.0;
    }
    
    // Simular cálculo de distancia al hiperplano
    double distance = 0.0;
    for (double feature : numerical_features) {
        distance += feature * feature; // Simulación simple
    }
    distance = std::sqrt(distance);
    
    // Convertir distancia a score de anomalía
    return std::min(distance / 10.0, 1.0);
}

double MLThreatDetection::PredictLOF(const FeatureVector& feature_vector, const std::string& model_id) {
    // Implementación simplificada de predicción con LOF
    auto numerical_features = ExtractNumericalFeatures(feature_vector);
    
    if (numerical_features.empty()) {
        return 0.0;
    }
    
    // Simular cálculo de Local Outlier Factor
    double lof_score = 1.0;
    for (double feature : numerical_features) {
        lof_score += std::abs(feature - 0.5) * 2.0; // Simulación simple
    }
    
    return std::min(lof_score - 1.0, 1.0);
}

double MLThreatDetection::PredictAutoencoder(const FeatureVector& feature_vector, const std::string& model_id) {
    // Implementación simplificada de predicción con Autoencoder
    auto numerical_features = ExtractNumericalFeatures(feature_vector);
    
    if (numerical_features.empty()) {
        return 0.0;
    }
    
    // Simular error de reconstrucción
    double reconstruction_error = 0.0;
    for (double feature : numerical_features) {
        double reconstructed = feature + (std::rand() % 100 - 50) / 1000.0; // Simulación
        reconstruction_error += std::abs(feature - reconstructed);
    }
    reconstruction_error /= numerical_features.size();
    
    return std::min(reconstruction_error * 10.0, 1.0);
}

double MLThreatDetection::PredictLSTM(const FeatureVector& feature_vector, const std::string& model_id) {
    // Implementación simplificada de predicción con LSTM
    auto numerical_features = ExtractNumericalFeatures(feature_vector);
    
    if (numerical_features.empty()) {
        return 0.0;
    }
    
    // Simular predicción de secuencia temporal
    double prediction_error = 0.0;
    for (size_t i = 1; i < numerical_features.size(); ++i) {
        double predicted = numerical_features[i-1] * 0.9; // Simulación simple
        prediction_error += std::abs(numerical_features[i] - predicted);
    }
    
    if (numerical_features.size() > 1) {
        prediction_error /= (numerical_features.size() - 1);
    }
    
    return std::min(prediction_error * 5.0, 1.0);
}

std::vector<double> MLThreatDetection::ExtractNumericalFeatures(const FeatureVector& feature_vector) {
    std::vector<double> numerical_features;
    
    for (const auto& feature : feature_vector.features) {
        if (feature.type == FeatureType::NUMERICAL) {
            numerical_features.push_back(feature.value);
        } else if (feature.type == FeatureType::BINARY) {
            numerical_features.push_back(feature.value > 0.5 ? 1.0 : 0.0);
        }
    }
    
    return numerical_features;
}

std::vector<std::vector<double>> MLThreatDetection::PrepareTrainingMatrix(const TrainingDataset& dataset) {
    std::vector<std::vector<double>> matrix;
    
    for (const auto& sample : dataset.samples) {
        auto numerical_features = ExtractNumericalFeatures(sample);
        if (!numerical_features.empty()) {
            matrix.push_back(numerical_features);
        }
    }
    
    return matrix;
}

FeatureVector MLThreatDetection::NormalizeFeatures(const FeatureVector& feature_vector) {
    FeatureVector normalized = feature_vector;
    
    for (auto& feature : normalized.features) {
        if (feature.type == FeatureType::NUMERICAL && !feature.is_normalized) {
            // Normalización simple min-max a [0, 1]
            // En una implementación real, se usarían estadísticas del dataset de entrenamiento
            if (feature.value < 0) {
                feature.value = 0.0;
            } else if (feature.value > 1) {
                feature.value = 1.0;
            }
            feature.is_normalized = true;
        }
    }
    
    return normalized;
}

std::vector<std::string> MLThreatDetection::GetContributingFeatures(const FeatureVector& feature_vector, const std::string& model_id) {
    std::vector<std::string> contributing_features;
    
    // Implementación simplificada - en la realidad se usarían técnicas como SHAP o LIME
    for (const auto& feature : feature_vector.features) {
        if (feature.type == FeatureType::NUMERICAL && feature.value > 0.7) {
            contributing_features.push_back(feature.name);
        }
    }
    
    // Limitar a las 5 características más importantes
    if (contributing_features.size() > 5) {
        contributing_features.resize(5);
    }
    
    return contributing_features;
}

double MLThreatDetection::CalculateEnsembleScore(const FeatureVector& feature_vector) {
    double weighted_score = 0.0;
    double total_weight = 0.0;
    
    for (const auto& [model_id, weight] : m_ensemble_weights) {
        auto model_it = m_models.find(model_id);
        if (model_it != m_models.end() && model_it->second.status == ModelStatus::TRAINED) {
            double score = CalculateAnomalyScore(feature_vector, model_id);
            weighted_score += score * weight;
            total_weight += weight;
        }
    }
    
    return total_weight > 0 ? weighted_score / total_weight : 0.0;
}

ModelPerformanceMetrics MLThreatDetection::EvaluateModel(const std::string& model_id, const TrainingDataset& test_dataset) {
    ModelPerformanceMetrics metrics;
    metrics.model_id = model_id;
    metrics.evaluation_time = std::chrono::system_clock::now();
    
    std::vector<int> true_labels;
    std::vector<int> predicted_labels;
    std::vector<double> scores;
    
    for (const auto& sample : test_dataset.samples) {
        // Determinar etiqueta verdadera (1 para anomalía, 0 para normal)
        int true_label = (sample.label == "anomaly" || sample.label == "malicious") ? 1 : 0;
        true_labels.push_back(true_label);
        
        // Obtener predicción del modelo
        double score = CalculateAnomalyScore(sample, model_id);
        scores.push_back(score);
        
        int predicted_label = score > m_config.anomaly_threshold ? 1 : 0;
        predicted_labels.push_back(predicted_label);
    }
    
    return CalculateMetrics(true_labels, predicted_labels, scores);
}

ModelPerformanceMetrics MLThreatDetection::CalculateMetrics(const std::vector<int>& true_labels, 
                                                          const std::vector<int>& predicted_labels,
                                                          const std::vector<double>& scores) {
    ModelPerformanceMetrics metrics;
    
    if (true_labels.size() != predicted_labels.size()) {
        return metrics;
    }
    
    uint64_t tp = 0, fp = 0, tn = 0, fn = 0;
    
    for (size_t i = 0; i < true_labels.size(); ++i) {
        if (true_labels[i] == 1 && predicted_labels[i] == 1) tp++;
        else if (true_labels[i] == 0 && predicted_labels[i] == 1) fp++;
        else if (true_labels[i] == 0 && predicted_labels[i] == 0) tn++;
        else if (true_labels[i] == 1 && predicted_labels[i] == 0) fn++;
    }
    
    metrics.true_positives = tp;
    metrics.false_positives = fp;
    metrics.true_negatives = tn;
    metrics.false_negatives = fn;
    metrics.total_predictions = tp + fp + tn + fn;
    
    // Calcular métricas
    if (tp + fp + tn + fn > 0) {
        metrics.accuracy = static_cast<double>(tp + tn) / (tp + fp + tn + fn);
    }
    
    if (tp + fp > 0) {
        metrics.precision = static_cast<double>(tp) / (tp + fp);
    }
    
    if (tp + fn > 0) {
        metrics.recall = static_cast<double>(tp) / (tp + fn);
        metrics.detection_rate = metrics.recall;
    }
    
    if (metrics.precision + metrics.recall > 0) {
        metrics.f1_score = 2 * (metrics.precision * metrics.recall) / (metrics.precision + metrics.recall);
    }
    
    if (tn + fp > 0) {
        metrics.specificity = static_cast<double>(tn) / (tn + fp);
    }
    
    if (fp + tn > 0) {
        metrics.false_positive_rate = static_cast<double>(fp) / (fp + tn);
    }
    
    // Calcular AUC-ROC si hay scores disponibles
    if (!scores.empty()) {
        metrics.auc_roc = CalculateAUC(true_labels, scores);
    }
    
    return metrics;
}

double MLThreatDetection::CalculateAUC(const std::vector<int>& true_labels, const std::vector<double>& scores) {
    // Implementación simplificada de AUC-ROC
    if (true_labels.size() != scores.size() || true_labels.empty()) {
        return 0.0;
    }
    
    // Crear pares (score, label) y ordenar por score descendente
    std::vector<std::pair<double, int>> score_label_pairs;
    for (size_t i = 0; i < scores.size(); ++i) {
        score_label_pairs.emplace_back(scores[i], true_labels[i]);
    }
    
    std::sort(score_label_pairs.begin(), score_label_pairs.end(), 
              [](const auto& a, const auto& b) { return a.first > b.first; });
    
    // Calcular AUC usando la regla del trapecio
    double auc = 0.0;
    int positive_count = std::count(true_labels.begin(), true_labels.end(), 1);
    int negative_count = true_labels.size() - positive_count;
    
    if (positive_count == 0 || negative_count == 0) {
        return 0.5; // No se puede calcular AUC
    }
    
    int tp = 0, fp = 0;
    double prev_tpr = 0.0, prev_fpr = 0.0;
    
    for (const auto& pair : score_label_pairs) {
        if (pair.second == 1) {
            tp++;
        } else {
            fp++;
        }
        
        double tpr = static_cast<double>(tp) / positive_count;
        double fpr = static_cast<double>(fp) / negative_count;
        
        auc += (fpr - prev_fpr) * (tpr + prev_tpr) / 2.0;
        
        prev_tpr = tpr;
        prev_fpr = fpr;
    }
    
    return auc;
}

// Métodos de hilos
void MLThreatDetection::TrainingThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait_for(lock, std::chrono::seconds(1), [this] {
            return !m_training_queue.empty() || !m_running;
        });
        
        if (!m_running) break;
        
        if (!m_training_queue.empty()) {
            auto training_pair = m_training_queue.front();
            m_training_queue.pop();
            lock.unlock();
            
            TrainModel(training_pair.first, training_pair.second);
        }
    }
}

void MLThreatDetection::DetectionThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait_for(lock, std::chrono::milliseconds(100), [this] {
            return !m_detection_queue.empty() || !m_running;
        });
        
        if (!m_running) break;
        
        if (!m_detection_queue.empty()) {
            auto feature_vector = m_detection_queue.front();
            m_detection_queue.pop();
            lock.unlock();
            
            DetectAnomaliesRealTime(feature_vector);
        }
    }
}

void MLThreatDetection::MonitoringThread() {
    while (m_running) {
        std::this_thread::sleep_for(m_config.monitoring_interval);
        
        if (!m_running) break;
        
        // Monitorear rendimiento de modelos
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& [model_id, model] : m_models) {
            if (model.status == ModelStatus::TRAINED) {
                // Verificar drift del modelo
                // En una implementación real, aquí se analizarían nuevos datos
                
                // Simular detección de drift
                if (std::rand() % 1000 < 1) { // 0.1% de probabilidad
                    if (m_model_drift_callback) {
                        m_model_drift_callback(model_id, 0.15);
                    }
                }
            }
        }
    }
}

void MLThreatDetection::FeedbackProcessingThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait_for(lock, std::chrono::seconds(5), [this] {
            return !m_feedback_queue.empty() || !m_running;
        });
        
        if (!m_running) break;
        
        if (!m_feedback_queue.empty()) {
            auto feedback = m_feedback_queue.front();
            m_feedback_queue.pop();
            lock.unlock();
            
            // Procesar feedback
            // En una implementación real, aquí se actualizarían los modelos
        }
    }
}

void MLThreatDetection::ModelMaintenanceThread() {
    while (m_running) {
        std::this_thread::sleep_for(std::chrono::hours(1));
        
        if (!m_running) break;
        
        // Mantenimiento de modelos
        std::lock_guard<std::mutex> lock(m_mutex);
        
        // Limpiar anomalías antiguas
        auto now = std::chrono::system_clock::now();
        auto retention_time = now - m_config.data_retention_period;
        
        for (auto it = m_detected_anomalies.begin(); it != m_detected_anomalies.end();) {
            if (it->second.detected_time < retention_time) {
                it = m_detected_anomalies.erase(it);
            } else {
                ++it;
            }
        }
    }
}

void MLThreatDetection::LoadDefaultModels() {
    // Crear modelos por defecto
    CreateModel("isolation_forest_default", "Default Isolation Forest", MLAlgorithmType::ISOLATION_FOREST);
    CreateModel("one_class_svm_default", "Default One-Class SVM", MLAlgorithmType::ONE_CLASS_SVM);
    CreateModel("lof_default", "Default LOF", MLAlgorithmType::LOCAL_OUTLIER_FACTOR);
    CreateModel("autoencoder_default", "Default Autoencoder", MLAlgorithmType::AUTOENCODER);
    
    // Configurar ensemble por defecto
    m_ensemble_weights["isolation_forest_default"] = 0.3;
    m_ensemble_weights["one_class_svm_default"] = 0.25;
    m_ensemble_weights["lof_default"] = 0.25;
    m_ensemble_weights["autoencoder_default"] = 0.2;
}

void MLThreatDetection::InitializeAlgorithms() {
    // Inicializar algoritmos de ML
    // En una implementación real, aquí se cargarían las librerías necesarias
}

// Métodos de utilidad
std::string MLThreatDetection::GenerateModelId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(0, 15);
    
    std::string id = "model_";
    for (int i = 0; i < 16; ++i) {
        id += "0123456789abcdef"[dis(gen)];
    }
    return id;
}

std::string MLThreatDetection::GenerateDatasetId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(0, 15);
    
    std::string id = "dataset_";
    for (int i = 0; i < 16; ++i) {
        id += "0123456789abcdef"[dis(gen)];
    }
    return id;
}

std::string MLThreatDetection::GenerateAnomalyId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(0, 15);
    
    std::string id = "anomaly_";
    for (int i = 0; i < 16; ++i) {
        id += "0123456789abcdef"[dis(gen)];
    }
    return id;
}

bool MLThreatDetection::ValidateFeatureVector(const FeatureVector& feature_vector) const {
    if (feature_vector.features.empty()) {
        return false;
    }
    
    if (feature_vector.features.size() > static_cast<size_t>(m_config.max_feature_vector_size)) {
        return false;
    }
    
    return true;
}

uint64_t MLThreatDetection::GetCurrentTimestamp() const {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

AnomalyType MLThreatDetection::DetermineAnomalyType(const FeatureVector& feature_vector) {
    // Lógica simplificada para determinar el tipo de anomalía
    for (const auto& feature : feature_vector.features) {
        if (feature.name.find("process") != std::string::npos) {
            return AnomalyType::PROCESS_ANOMALY;
        } else if (feature.name.find("network") != std::string::npos) {
            return AnomalyType::NETWORK_ANOMALY;
        } else if (feature.name.find("file") != std::string::npos) {
            return AnomalyType::FILE_ANOMALY;
        } else if (feature.name.find("user") != std::string::npos) {
            return AnomalyType::USER_ANOMALY;
        }
    }
    
    return AnomalyType::POINT_ANOMALY;
}

ThreatCategory MLThreatDetection::DetermineThreatCategory(const FeatureVector& feature_vector) {
    // Lógica simplificada para determinar la categoría de amenaza
    for (const auto& feature : feature_vector.features) {
        if (feature.name.find("malware") != std::string::npos || 
            feature.name.find("virus") != std::string::npos) {
            return ThreatCategory::MALWARE_EXECUTION;
        } else if (feature.name.find("lateral") != std::string::npos || 
                   feature.name.find("movement") != std::string::npos) {
            return ThreatCategory::LATERAL_MOVEMENT;
        } else if (feature.name.find("exfiltration") != std::string::npos || 
                   feature.name.find("data_transfer") != std::string::npos) {
            return ThreatCategory::DATA_EXFILTRATION;
        } else if (feature.name.find("privilege") != std::string::npos || 
                   feature.name.find("escalation") != std::string::npos) {
            return ThreatCategory::PRIVILEGE_ESCALATION;
        }
    }
    
    return ThreatCategory::MALWARE_EXECUTION;
}

double MLThreatDetection::CalculateConfidence(double anomaly_score, const MLModel& model) {
    // Calcular confianza basada en el score de anomalía y las métricas del modelo
    double base_confidence = std::min(anomaly_score, 1.0);
    
    // Ajustar por precisión del modelo
    if (model.precision > 0) {
        base_confidence *= model.precision;
    }
    
    // Ajustar por número de muestras de entrenamiento
    double training_factor = std::min(static_cast<double>(model.training_samples) / 1000.0, 1.0);
    base_confidence *= (0.5 + 0.5 * training_factor);
    
    return std::max(0.0, std::min(base_confidence, 1.0));
}

// Métodos de conversión
std::string MLThreatDetection::MLAlgorithmTypeToString(MLAlgorithmType type) const {
    switch (type) {
        case MLAlgorithmType::ISOLATION_FOREST: return "Isolation Forest";
        case MLAlgorithmType::ONE_CLASS_SVM: return "One-Class SVM";
        case MLAlgorithmType::LOCAL_OUTLIER_FACTOR: return "Local Outlier Factor";
        case MLAlgorithmType::DBSCAN_CLUSTERING: return "DBSCAN Clustering";
        case MLAlgorithmType::GAUSSIAN_MIXTURE: return "Gaussian Mixture";
        case MLAlgorithmType::AUTOENCODER: return "Autoencoder";
        case MLAlgorithmType::LSTM_ANOMALY: return "LSTM Anomaly Detection";
        case MLAlgorithmType::RANDOM_FOREST: return "Random Forest";
        case MLAlgorithmType::GRADIENT_BOOSTING: return "Gradient Boosting";
        case MLAlgorithmType::NEURAL_NETWORK: return "Neural Network";
        default: return "Unknown";
    }
}

std::string MLThreatDetection::AnomalyTypeToString(AnomalyType type) const {
    switch (type) {
        case AnomalyType::POINT_ANOMALY: return "Point Anomaly";
        case AnomalyType::CONTEXTUAL_ANOMALY: return "Contextual Anomaly";
        case AnomalyType::COLLECTIVE_ANOMALY: return "Collective Anomaly";
        case AnomalyType::BEHAVIORAL_ANOMALY: return "Behavioral Anomaly";
        case AnomalyType::NETWORK_ANOMALY: return "Network Anomaly";
        case AnomalyType::PROCESS_ANOMALY: return "Process Anomaly";
        case AnomalyType::FILE_ANOMALY: return "File Anomaly";
        case AnomalyType::USER_ANOMALY: return "User Anomaly";
        default: return "Unknown";
    }
}

std::string MLThreatDetection::ThreatCategoryToString(ThreatCategory category) const {
    switch (category) {
        case ThreatCategory::MALWARE_EXECUTION: return "Malware Execution";
        case ThreatCategory::LATERAL_MOVEMENT: return "Lateral Movement";
        case ThreatCategory::DATA_EXFILTRATION: return "Data Exfiltration";
        case ThreatCategory::PRIVILEGE_ESCALATION: return "Privilege Escalation";
        case ThreatCategory::PERSISTENCE: return "Persistence";
        case ThreatCategory::COMMAND_AND_CONTROL: return "Command and Control";
        case ThreatCategory::RECONNAISSANCE: return "Reconnaissance";
        case ThreatCategory::DEFENSE_EVASION: return "Defense Evasion";
        case ThreatCategory::CREDENTIAL_ACCESS: return "Credential Access";
        case ThreatCategory::IMPACT: return "Impact";
        default: return "Unknown";
    }
}

} // namespace MachineLearning
} // namespace WindowsControl