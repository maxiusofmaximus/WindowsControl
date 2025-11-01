#include "UserBehaviorAnalyzer.h"
#include <json/json.h>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <numeric>
#include <cmath>
#include <random>
#include <iomanip>

namespace WindowsControl {
namespace Behavior {

UserBehaviorAnalyzer::UserBehaviorAnalyzer()
    : m_running(false), m_analyzing(false) {
    
    // Configuración por defecto
    m_config.enable_real_time_analysis = true;
    m_config.enable_batch_analysis = true;
    m_config.analysis_interval = std::chrono::seconds(300); // 5 minutos
    m_config.baseline_update_interval = std::chrono::seconds(3600); // 1 hora
    
    m_config.enabled_methods = {
        AnalysisMethod::STATISTICAL,
        AnalysisMethod::RULE_BASED,
        AnalysisMethod::PEER_GROUP_ANALYSIS,
        AnalysisMethod::TIME_SERIES_ANALYSIS
    };
    
    m_config.anomaly_thresholds = {
        {AnomalyType::TEMPORAL_ANOMALY, 0.7},
        {AnomalyType::FREQUENCY_ANOMALY, 0.8},
        {AnomalyType::LOCATION_ANOMALY, 0.9},
        {AnomalyType::RESOURCE_ANOMALY, 0.75},
        {AnomalyType::BEHAVIORAL_ANOMALY, 0.8},
        {AnomalyType::PRIVILEGE_ANOMALY, 0.95},
        {AnomalyType::VOLUME_ANOMALY, 0.85},
        {AnomalyType::SEQUENCE_ANOMALY, 0.8},
        {AnomalyType::PEER_GROUP_ANOMALY, 0.7}
    };
    
    m_config.minimum_confidence_score = 0.6;
    m_config.enable_adaptive_thresholds = true;
    
    m_config.baseline_learning_period = std::chrono::hours(24 * 7); // 7 días
    m_config.minimum_samples_for_baseline = 50;
    m_config.enable_peer_group_analysis = true;
    m_config.max_peer_group_size = 20;
    
    m_config.data_directory = "./behavior_data";
    m_config.data_retention_period = std::chrono::hours(24 * 30); // 30 días
    m_config.max_storage_size_gb = 5;
    m_config.enable_data_compression = true;
    
    m_config.worker_thread_count = 2;
    m_config.analysis_thread_count = 2;
    m_config.max_memory_usage_mb = 1024;
    m_config.event_queue_size = 10000;
    
    m_config.enable_alerting = true;
    m_config.alert_on_anomaly_types = {
        AnomalyType::PRIVILEGE_ANOMALY,
        AnomalyType::LOCATION_ANOMALY,
        AnomalyType::BEHAVIORAL_ANOMALY,
        AnomalyType::RESOURCE_ANOMALY
    };
    m_config.minimum_alert_risk_level = RiskLevel::MEDIUM;
    m_config.alert_suppression_time = std::chrono::seconds(300);
    
    m_config.enable_ml_models = false; // Deshabilitado por defecto
    m_config.model_directory = "./behavior_models";
    m_config.enable_model_retraining = true;
    m_config.model_retrain_interval = std::chrono::hours(24);
    
    m_config.enable_siem_integration = false;
    m_config.siem_endpoint = "";
    m_config.enable_json_export = true;
    m_config.export_directory = "./behavior_exports";
}

UserBehaviorAnalyzer::~UserBehaviorAnalyzer() {
    Shutdown();
}

bool UserBehaviorAnalyzer::Initialize(const AnalysisConfig& config) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_config = config;
    
    // Crear directorios necesarios
    if (!InitializeDirectories()) {
        return false;
    }
    
    // Cargar datos existentes
    if (!LoadExistingData()) {
        return false;
    }
    
    // Inicializar modelos de ML si están habilitados
    if (m_config.enable_ml_models) {
        if (!InitializeMLModels()) {
            return false;
        }
    }
    
    return true;
}

bool UserBehaviorAnalyzer::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_running) {
        return true;
    }
    
    // Iniciar hilos de trabajo
    for (int i = 0; i < m_config.worker_thread_count; ++i) {
        m_worker_threads.emplace_back(&UserBehaviorAnalyzer::EventProcessingThread, this);
    }
    
    for (int i = 0; i < m_config.analysis_thread_count; ++i) {
        m_analysis_threads.emplace_back(&UserBehaviorAnalyzer::BehaviorAnalysisThread, this);
    }
    
    m_worker_threads.emplace_back(&UserBehaviorAnalyzer::AnomalyDetectionThread, this);
    m_worker_threads.emplace_back(&UserBehaviorAnalyzer::BaselineUpdateThread, this);
    m_worker_threads.emplace_back(&UserBehaviorAnalyzer::RiskAssessmentThread, this);
    m_worker_threads.emplace_back(&UserBehaviorAnalyzer::CleanupThread, this);
    
    m_running = true;
    return true;
}

bool UserBehaviorAnalyzer::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_running) {
        return true;
    }
    
    m_running = false;
    m_analyzing = false;
    
    // Notificar a todos los hilos
    m_cv.notify_all();
    
    // Esperar a que terminen los hilos
    for (auto& thread : m_worker_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_worker_threads.clear();
    
    for (auto& thread : m_analysis_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_analysis_threads.clear();
    
    return true;
}

bool UserBehaviorAnalyzer::Shutdown() {
    Stop();
    
    // Guardar datos antes del cierre
    // En una implementación real, aquí se guardarían los datos en disco
    
    return true;
}

bool UserBehaviorAnalyzer::IsRunning() const {
    return m_running;
}

bool UserBehaviorAnalyzer::AddEntity(const EntityProfile& entity) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!ValidateEntity(entity)) {
        return false;
    }
    
    m_entities[entity.entity_id] = entity;
    
    // Inicializar estructuras de datos para la entidad
    m_entity_events[entity.entity_id] = std::vector<ActivityEvent>();
    m_baselines[entity.entity_id] = std::map<BaselineType, BehaviorBaseline>();
    
    return true;
}

bool UserBehaviorAnalyzer::UpdateEntity(const EntityProfile& entity) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_entities.find(entity.entity_id);
    if (it == m_entities.end()) {
        return false;
    }
    
    if (!ValidateEntity(entity)) {
        return false;
    }
    
    it->second = entity;
    return true;
}

bool UserBehaviorAnalyzer::RemoveEntity(const std::string& entity_id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // Eliminar entidad y todos sus datos asociados
    m_entities.erase(entity_id);
    m_entity_events.erase(entity_id);
    m_baselines.erase(entity_id);
    m_risk_assessments.erase(entity_id);
    
    // Eliminar anomalías relacionadas
    for (auto it = m_anomalies.begin(); it != m_anomalies.end();) {
        if (it->second.entity_id == entity_id) {
            it = m_anomalies.erase(it);
        } else {
            ++it;
        }
    }
    
    return true;
}

EntityProfile UserBehaviorAnalyzer::GetEntity(const std::string& entity_id) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_entities.find(entity_id);
    if (it != m_entities.end()) {
        return it->second;
    }
    
    return EntityProfile{}; // Entidad vacía si no se encuentra
}

std::vector<EntityProfile> UserBehaviorAnalyzer::GetAllEntities() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<EntityProfile> entities;
    for (const auto& [id, entity] : m_entities) {
        entities.push_back(entity);
    }
    
    return entities;
}

bool UserBehaviorAnalyzer::ProcessEvent(const ActivityEvent& event) {
    if (!ValidateEvent(event)) {
        return false;
    }
    
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // Verificar que la entidad existe
    if (m_entities.find(event.entity_id) == m_entities.end()) {
        return false;
    }
    
    // Añadir evento a la cola de procesamiento
    if (m_event_queue.size() < m_config.event_queue_size) {
        m_event_queue.push(event);
        m_cv.notify_one();
        return true;
    }
    
    return false; // Cola llena
}

bool UserBehaviorAnalyzer::ProcessEvents(const std::vector<ActivityEvent>& events) {
    for (const auto& event : events) {
        if (!ProcessEvent(event)) {
            return false;
        }
    }
    return true;
}

std::vector<ActivityEvent> UserBehaviorAnalyzer::GetRecentEvents(const std::string& entity_id, 
                                                               std::chrono::hours time_window) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_entity_events.find(entity_id);
    if (it == m_entity_events.end()) {
        return {};
    }
    
    auto cutoff_time = std::chrono::system_clock::now() - time_window;
    std::vector<ActivityEvent> recent_events;
    
    for (const auto& event : it->second) {
        if (event.timestamp >= cutoff_time) {
            recent_events.push_back(event);
        }
    }
    
    return recent_events;
}

bool UserBehaviorAnalyzer::AnalyzeEntity(const std::string& entity_id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_entities.find(entity_id) == m_entities.end()) {
        return false;
    }
    
    // Añadir a la cola de análisis
    m_analysis_queue.push(entity_id);
    m_cv.notify_one();
    
    return true;
}

bool UserBehaviorAnalyzer::AnalyzeAllEntities() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    for (const auto& [entity_id, entity] : m_entities) {
        if (entity.is_active) {
            m_analysis_queue.push(entity_id);
        }
    }
    
    m_cv.notify_all();
    return true;
}

std::vector<BehaviorAnomaly> UserBehaviorAnalyzer::DetectAnomalies(const std::string& entity_id) {
    std::vector<BehaviorAnomaly> anomalies;
    
    // Detectar anomalías usando diferentes métodos
    for (const auto& method : m_config.enabled_methods) {
        std::vector<BehaviorAnomaly> method_anomalies;
        
        switch (method) {
            case AnalysisMethod::STATISTICAL:
                method_anomalies = DetectStatisticalAnomalies(entity_id);
                break;
            case AnalysisMethod::RULE_BASED:
                method_anomalies = DetectRuleBasedAnomalies(entity_id);
                break;
            case AnalysisMethod::PEER_GROUP_ANALYSIS:
                method_anomalies = DetectPeerGroupAnomalies(entity_id);
                break;
            case AnalysisMethod::TIME_SERIES_ANALYSIS:
                method_anomalies = DetectTemporalAnomalies(entity_id);
                break;
            case AnalysisMethod::MACHINE_LEARNING:
                if (m_config.enable_ml_models) {
                    method_anomalies = DetectMLAnomalies(entity_id);
                }
                break;
        }
        
        anomalies.insert(anomalies.end(), method_anomalies.begin(), method_anomalies.end());
    }
    
    return anomalies;
}

std::vector<BehaviorAnomaly> UserBehaviorAnalyzer::GetActiveAnomalies() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<BehaviorAnomaly> active_anomalies;
    for (const auto& [id, anomaly] : m_anomalies) {
        if (!anomaly.is_confirmed && !anomaly.is_false_positive) {
            active_anomalies.push_back(anomaly);
        }
    }
    
    return active_anomalies;
}

bool UserBehaviorAnalyzer::AcknowledgeAnomaly(const std::string& anomaly_id, const std::string& analyst_notes) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_anomalies.find(anomaly_id);
    if (it != m_anomalies.end()) {
        it->second.is_confirmed = true;
        it->second.analyst_notes = analyst_notes;
        it->second.resolution_time = std::chrono::system_clock::now();
        return true;
    }
    
    return false;
}

bool UserBehaviorAnalyzer::MarkAnomalyAsFalsePositive(const std::string& anomaly_id, const std::string& reason) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_anomalies.find(anomaly_id);
    if (it != m_anomalies.end()) {
        it->second.is_false_positive = true;
        it->second.analyst_notes = reason;
        it->second.resolution_time = std::chrono::system_clock::now();
        return true;
    }
    
    return false;
}

RiskAssessment UserBehaviorAnalyzer::AssessEntityRisk(const std::string& entity_id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    RiskAssessment assessment;
    assessment.entity_id = entity_id;
    assessment.assessment_time = std::chrono::system_clock::now();
    
    // Obtener anomalías activas para la entidad
    std::vector<BehaviorAnomaly> entity_anomalies;
    for (const auto& [id, anomaly] : m_anomalies) {
        if (anomaly.entity_id == entity_id && !anomaly.is_false_positive) {
            entity_anomalies.push_back(anomaly);
            assessment.active_anomalies.push_back(id);
        }
    }
    
    // Calcular puntuación de riesgo
    assessment.overall_risk_score = CalculateRiskScore(entity_id);
    assessment.risk_level = DetermineRiskLevel(assessment.overall_risk_score);
    
    // Calcular factores de riesgo por tipo de anomalía
    for (const auto& anomaly : entity_anomalies) {
        assessment.risk_factors[anomaly.anomaly_type] += anomaly.anomaly_score;
    }
    
    // Generar indicadores de riesgo
    assessment.risk_indicators = RiskCalculator::GenerateRiskIndicators(entity_anomalies);
    
    // Generar recomendaciones
    assessment.recommendations = RiskCalculator::GenerateRecommendations(assessment);
    
    // Generar resumen
    std::ostringstream summary;
    summary << "Entity " << entity_id << " has " << entity_anomalies.size() 
            << " active anomalies with overall risk score " 
            << std::fixed << std::setprecision(2) << assessment.overall_risk_score;
    assessment.risk_summary = summary.str();
    
    // Almacenar evaluación
    m_risk_assessments[entity_id] = assessment;
    
    return assessment;
}

double UserBehaviorAnalyzer::CalculateRiskScore(const std::string& entity_id) const {
    double risk_score = 0.0;
    uint32_t anomaly_count = 0;
    
    // Sumar puntuaciones de anomalías activas
    for (const auto& [id, anomaly] : m_anomalies) {
        if (anomaly.entity_id == entity_id && !anomaly.is_false_positive) {
            risk_score += anomaly.anomaly_score * anomaly.confidence_score;
            anomaly_count++;
        }
    }
    
    if (anomaly_count > 0) {
        risk_score /= anomaly_count; // Promedio ponderado
        
        // Aplicar factor de multiplicación por número de anomalías
        double multiplier = 1.0 + (anomaly_count - 1) * 0.1; // 10% adicional por cada anomalía extra
        risk_score *= std::min(multiplier, 2.0); // Máximo 2x
    }
    
    return std::min(risk_score, 1.0); // Limitar a 1.0
}

// Métodos de hilos
void UserBehaviorAnalyzer::EventProcessingThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait_for(lock, std::chrono::milliseconds(100), [this] {
            return !m_event_queue.empty() || !m_running;
        });
        
        if (!m_running) break;
        
        if (!m_event_queue.empty()) {
            ActivityEvent event = m_event_queue.front();
            m_event_queue.pop();
            lock.unlock();
            
            // Procesar evento
            ProcessEventInternal(event);
        }
    }
}

void UserBehaviorAnalyzer::BehaviorAnalysisThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait_for(lock, std::chrono::seconds(1), [this] {
            return !m_analysis_queue.empty() || !m_running;
        });
        
        if (!m_running) break;
        
        if (!m_analysis_queue.empty()) {
            std::string entity_id = m_analysis_queue.front();
            m_analysis_queue.pop();
            lock.unlock();
            
            // Analizar comportamiento de la entidad
            AnalyzeEntityBehavior(entity_id);
        }
    }
}

void UserBehaviorAnalyzer::AnomalyDetectionThread() {
    while (m_running) {
        std::this_thread::sleep_for(m_config.analysis_interval);
        
        if (!m_running) break;
        
        // Detectar anomalías para todas las entidades activas
        std::vector<std::string> active_entities;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& [entity_id, entity] : m_entities) {
                if (entity.is_active) {
                    active_entities.push_back(entity_id);
                }
            }
        }
        
        for (const auto& entity_id : active_entities) {
            auto anomalies = DetectAnomalies(entity_id);
            
            for (const auto& anomaly : anomalies) {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_anomalies[anomaly.anomaly_id] = anomaly;
                m_anomaly_queue.push(anomaly);
                
                // Disparar callback
                if (m_anomaly_callback) {
                    m_anomaly_callback(anomaly);
                }
            }
        }
    }
}

void UserBehaviorAnalyzer::BaselineUpdateThread() {
    while (m_running) {
        std::this_thread::sleep_for(m_config.baseline_update_interval);
        
        if (!m_running) break;
        
        // Actualizar baselines para todas las entidades
        UpdateAllBaselines();
    }
}

void UserBehaviorAnalyzer::RiskAssessmentThread() {
    while (m_running) {
        std::this_thread::sleep_for(std::chrono::minutes(15)); // Evaluar riesgo cada 15 minutos
        
        if (!m_running) break;
        
        // Evaluar riesgo para todas las entidades activas
        std::vector<std::string> active_entities;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (const auto& [entity_id, entity] : m_entities) {
                if (entity.is_active) {
                    active_entities.push_back(entity_id);
                }
            }
        }
        
        for (const auto& entity_id : active_entities) {
            auto assessment = AssessEntityRisk(entity_id);
            
            // Disparar callback si el riesgo es alto
            if (m_risk_callback && assessment.risk_level >= m_config.minimum_alert_risk_level) {
                m_risk_callback(assessment);
            }
        }
    }
}

void UserBehaviorAnalyzer::CleanupThread() {
    while (m_running) {
        std::this_thread::sleep_for(std::chrono::hours(1)); // Limpiar cada hora
        
        if (!m_running) break;
        
        auto now = std::chrono::system_clock::now();
        auto retention_time = now - m_config.data_retention_period;
        
        std::lock_guard<std::mutex> lock(m_mutex);
        
        // Limpiar eventos antiguos
        for (auto& [entity_id, events] : m_entity_events) {
            events.erase(
                std::remove_if(events.begin(), events.end(),
                    [retention_time](const ActivityEvent& event) {
                        return event.timestamp < retention_time;
                    }),
                events.end()
            );
        }
        
        // Limpiar anomalías resueltas antiguas
        for (auto it = m_anomalies.begin(); it != m_anomalies.end();) {
            if ((it->second.is_confirmed || it->second.is_false_positive) &&
                it->second.resolution_time < retention_time) {
                it = m_anomalies.erase(it);
            } else {
                ++it;
            }
        }
    }
}

void UserBehaviorAnalyzer::ProcessEventInternal(const ActivityEvent& event) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // Almacenar evento
    m_entity_events[event.entity_id].push_back(event);
    
    // Limitar número de eventos por entidad
    auto& events = m_entity_events[event.entity_id];
    if (events.size() > 10000) { // Mantener últimos 10k eventos
        events.erase(events.begin(), events.begin() + 1000);
    }
    
    // Disparar callback
    if (m_activity_callback) {
        m_activity_callback(event);
    }
    
    // Si está habilitado el análisis en tiempo real, detectar anomalías inmediatamente
    if (m_config.enable_real_time_analysis) {
        // Análisis rápido para detectar anomalías críticas
        if (IsHighRiskActivity(event)) {
            auto anomalies = DetectImmediateAnomalies(event);
            for (const auto& anomaly : anomalies) {
                m_anomalies[anomaly.anomaly_id] = anomaly;
                if (m_anomaly_callback) {
                    m_anomaly_callback(anomaly);
                }
            }
        }
    }
}

void UserBehaviorAnalyzer::AnalyzeEntityBehavior(const std::string& entity_id) {
    // Obtener eventos recientes de la entidad
    auto recent_events = GetRecentEvents(entity_id, std::chrono::hours(24));
    
    if (recent_events.size() < m_config.minimum_samples_for_baseline) {
        return; // No hay suficientes datos
    }
    
    // Actualizar patrones de comportamiento
    std::map<ActivityType, BehaviorPattern> patterns;
    
    std::set<ActivityType> activity_types;
    for (const auto& event : recent_events) {
        activity_types.insert(event.activity_type);
    }
    
    for (const auto& activity_type : activity_types) {
        patterns[activity_type] = AnalyzeActivityPattern(entity_id, activity_type);
    }
    
    // Actualizar baseline
    UpdateEntityBaseline(entity_id, BaselineType::DAILY);
}

BehaviorPattern UserBehaviorAnalyzer::AnalyzeActivityPattern(const std::string& entity_id, ActivityType activity_type) {
    BehaviorPattern pattern;
    pattern.pattern_id = GenerateBaselineId();
    pattern.entity_id = entity_id;
    pattern.activity_type = activity_type;
    pattern.last_updated = std::chrono::system_clock::now();
    
    // Obtener eventos del tipo de actividad específico
    auto recent_events = GetRecentEvents(entity_id, std::chrono::hours(24 * 7)); // Última semana
    
    std::vector<ActivityEvent> activity_events;
    for (const auto& event : recent_events) {
        if (event.activity_type == activity_type) {
            activity_events.push_back(event);
        }
    }
    
    if (activity_events.empty()) {
        return pattern;
    }
    
    pattern.sample_count = activity_events.size();
    
    // Analizar tiempos típicos
    for (const auto& event : activity_events) {
        pattern.typical_times.push_back(event.timestamp);
    }
    
    // Analizar recursos típicos
    std::set<std::string> unique_resources;
    for (const auto& event : activity_events) {
        unique_resources.insert(event.target_resource);
    }
    pattern.typical_resources.assign(unique_resources.begin(), unique_resources.end());
    
    // Analizar ubicaciones típicas
    std::set<std::string> unique_locations;
    for (const auto& event : activity_events) {
        unique_locations.insert(event.source_location);
    }
    pattern.typical_locations.assign(unique_locations.begin(), unique_locations.end());
    
    // Calcular estadísticas de frecuencia
    if (activity_events.size() > 1) {
        std::vector<double> intervals;
        for (size_t i = 1; i < activity_events.size(); ++i) {
            auto interval = std::chrono::duration_cast<std::chrono::seconds>(
                activity_events[i].timestamp - activity_events[i-1].timestamp).count();
            intervals.push_back(static_cast<double>(interval));
        }
        
        pattern.frequency_mean = StatisticalAnalyzer::CalculateMean(intervals);
        pattern.frequency_std_dev = StatisticalAnalyzer::CalculateStandardDeviation(intervals);
    }
    
    pattern.confidence_level = std::min(1.0, static_cast<double>(pattern.sample_count) / 100.0);
    
    return pattern;
}

std::vector<BehaviorAnomaly> UserBehaviorAnalyzer::DetectStatisticalAnomalies(const std::string& entity_id) {
    std::vector<BehaviorAnomaly> anomalies;
    
    // Obtener baseline de la entidad
    std::lock_guard<std::mutex> lock(m_mutex);
    auto baseline_it = m_baselines.find(entity_id);
    if (baseline_it == m_baselines.end()) {
        return anomalies;
    }
    
    auto daily_baseline_it = baseline_it->second.find(BaselineType::DAILY);
    if (daily_baseline_it == baseline_it->second.end()) {
        return anomalies;
    }
    
    const auto& baseline = daily_baseline_it->second;
    auto recent_events = GetRecentEvents(entity_id, std::chrono::hours(1));
    
    // Detectar anomalías de frecuencia
    for (const auto& [activity_type, pattern] : baseline.activity_patterns) {
        uint32_t recent_count = 0;
        for (const auto& event : recent_events) {
            if (event.activity_type == activity_type) {
                recent_count++;
            }
        }
        
        // Calcular frecuencia esperada por hora
        double expected_hourly_frequency = pattern.frequency_mean > 0 ? 3600.0 / pattern.frequency_mean : 0;
        double z_score = 0;
        
        if (pattern.frequency_std_dev > 0) {
            z_score = std::abs(recent_count - expected_hourly_frequency) / pattern.frequency_std_dev;
        }
        
        if (z_score > 2.0) { // Anomalía si está fuera de 2 desviaciones estándar
            BehaviorAnomaly anomaly;
            anomaly.anomaly_id = GenerateAnomalyId();
            anomaly.entity_id = entity_id;
            anomaly.anomaly_type = AnomalyType::FREQUENCY_ANOMALY;
            anomaly.related_activity = activity_type;
            anomaly.detected_time = std::chrono::system_clock::now();
            anomaly.anomaly_score = std::min(z_score / 3.0, 1.0); // Normalizar a 0-1
            anomaly.confidence_score = pattern.confidence_level;
            anomaly.risk_level = DetermineRiskLevel(anomaly.anomaly_score);
            
            std::ostringstream desc;
            desc << "Unusual frequency of " << ActivityTypeToString(activity_type) 
                 << " activities: " << recent_count << " (expected: " 
                 << std::fixed << std::setprecision(1) << expected_hourly_frequency << ")";
            anomaly.description = desc.str();
            
            anomaly.contributing_factors["z_score"] = z_score;
            anomaly.contributing_factors["observed_frequency"] = recent_count;
            anomaly.contributing_factors["expected_frequency"] = expected_hourly_frequency;
            
            anomalies.push_back(anomaly);
        }
    }
    
    return anomalies;
}

std::vector<BehaviorAnomaly> UserBehaviorAnalyzer::DetectTemporalAnomalies(const std::string& entity_id) {
    std::vector<BehaviorAnomaly> anomalies;
    
    auto recent_events = GetRecentEvents(entity_id, std::chrono::hours(1));
    
    for (const auto& event : recent_events) {
        if (IsActivityTimeAnomaly(event)) {
            BehaviorAnomaly anomaly;
            anomaly.anomaly_id = GenerateAnomalyId();
            anomaly.entity_id = entity_id;
            anomaly.anomaly_type = AnomalyType::TEMPORAL_ANOMALY;
            anomaly.related_activity = event.activity_type;
            anomaly.detected_time = std::chrono::system_clock::now();
            anomaly.related_events.push_back(event.event_id);
            
            // Calcular puntuación basada en qué tan fuera del horario normal está
            auto event_time = std::chrono::system_clock::to_time_t(event.timestamp);
            auto tm = *std::localtime(&event_time);
            int hour = tm.tm_hour;
            
            // Horario normal: 8 AM - 6 PM
            double distance_from_normal = 0;
            if (hour < 8) {
                distance_from_normal = (8 - hour) / 8.0;
            } else if (hour > 18) {
                distance_from_normal = (hour - 18) / 6.0;
            }
            
            anomaly.anomaly_score = std::min(distance_from_normal, 1.0);
            anomaly.confidence_score = 0.8;
            anomaly.risk_level = DetermineRiskLevel(anomaly.anomaly_score);
            
            std::ostringstream desc;
            desc << ActivityTypeToString(event.activity_type) 
                 << " activity detected outside normal hours (" << hour << ":00)";
            anomaly.description = desc.str();
            
            anomaly.contributing_factors["hour"] = hour;
            anomaly.contributing_factors["distance_from_normal"] = distance_from_normal;
            
            anomalies.push_back(anomaly);
        }
    }
    
    return anomalies;
}

std::vector<BehaviorAnomaly> UserBehaviorAnalyzer::DetectResourceAnomalies(const std::string& entity_id) {
    std::vector<BehaviorAnomaly> anomalies;
    
    // Obtener baseline de la entidad
    std::lock_guard<std::mutex> lock(m_mutex);
    auto baseline_it = m_baselines.find(entity_id);
    if (baseline_it == m_baselines.end()) {
        return anomalies;
    }
    
    auto daily_baseline_it = baseline_it->second.find(BaselineType::DAILY);
    if (daily_baseline_it == baseline_it->second.end()) {
        return anomalies;
    }
    
    const auto& baseline = daily_baseline_it->second;
    auto recent_events = GetRecentEvents(entity_id, std::chrono::hours(1));
    
    for (const auto& event : recent_events) {
        auto pattern_it = baseline.activity_patterns.find(event.activity_type);
        if (pattern_it != baseline.activity_patterns.end()) {
            const auto& pattern = pattern_it->second;
            
            // Verificar si el recurso es típico para esta actividad
            bool is_typical_resource = std::find(pattern.typical_resources.begin(),
                                               pattern.typical_resources.end(),
                                               event.target_resource) != pattern.typical_resources.end();
            
            if (!is_typical_resource && !event.target_resource.empty()) {
                BehaviorAnomaly anomaly;
                anomaly.anomaly_id = GenerateAnomalyId();
                anomaly.entity_id = entity_id;
                anomaly.anomaly_type = AnomalyType::RESOURCE_ANOMALY;
                anomaly.related_activity = event.activity_type;
                anomaly.detected_time = std::chrono::system_clock::now();
                anomaly.related_events.push_back(event.event_id);
                anomaly.anomaly_score = 0.8; // Puntuación alta para recursos no típicos
                anomaly.confidence_score = pattern.confidence_level;
                anomaly.risk_level = DetermineRiskLevel(anomaly.anomaly_score);
                
                std::ostringstream desc;
                desc << "Access to unusual resource: " << event.target_resource 
                     << " for " << ActivityTypeToString(event.activity_type) << " activity";
                anomaly.description = desc.str();
                
                anomaly.contributing_factors["resource"] = 1.0;
                anomaly.contributing_factors["pattern_confidence"] = pattern.confidence_level;
                
                anomalies.push_back(anomaly);
            }
        }
    }
    
    return anomalies;
}

std::vector<BehaviorAnomaly> UserBehaviorAnalyzer::DetectRuleBasedAnomalies(const std::string& entity_id) {
    std::vector<BehaviorAnomaly> anomalies;
    
    auto recent_events = GetRecentEvents(entity_id, std::chrono::hours(1));
    
    for (const auto& event : recent_events) {
        // Regla: Escalada de privilegios fuera de horario
        if (event.activity_type == ActivityType::PRIVILEGE_ESCALATION) {
            auto event_time = std::chrono::system_clock::to_time_t(event.timestamp);
            auto tm = *std::localtime(&event_time);
            int hour = tm.tm_hour;
            
            if (hour < 8 || hour > 18) { // Fuera de horario laboral
                BehaviorAnomaly anomaly;
                anomaly.anomaly_id = GenerateAnomalyId();
                anomaly.entity_id = entity_id;
                anomaly.anomaly_type = AnomalyType::PRIVILEGE_ANOMALY;
                anomaly.related_activity = event.activity_type;
                anomaly.detected_time = std::chrono::system_clock::now();
                anomaly.related_events.push_back(event.event_id);
                anomaly.anomaly_score = 0.9;
                anomaly.confidence_score = 0.95;
                anomaly.risk_level = RiskLevel::HIGH;
                anomaly.description = "Privilege escalation detected outside business hours";
                
                anomalies.push_back(anomaly);
            }
        }
        
        // Regla: Múltiples fallos de autenticación
        if (event.activity_type == ActivityType::AUTHENTICATION_FAILURE) {
            uint32_t failure_count = 0;
            auto window_start = event.timestamp - std::chrono::minutes(5);
            
            for (const auto& e : recent_events) {
                if (e.activity_type == ActivityType::AUTHENTICATION_FAILURE &&
                    e.timestamp >= window_start && e.timestamp <= event.timestamp) {
                    failure_count++;
                }
            }
            
            if (failure_count >= 5) { // 5 o más fallos en 5 minutos
                BehaviorAnomaly anomaly;
                anomaly.anomaly_id = GenerateAnomalyId();
                anomaly.entity_id = entity_id;
                anomaly.anomaly_type = AnomalyType::BEHAVIORAL_ANOMALY;
                anomaly.related_activity = event.activity_type;
                anomaly.detected_time = std::chrono::system_clock::now();
                anomaly.related_events.push_back(event.event_id);
                anomaly.anomaly_score = std::min(failure_count / 10.0, 1.0);
                anomaly.confidence_score = 0.9;
                anomaly.risk_level = DetermineRiskLevel(anomaly.anomaly_score);
                
                std::ostringstream desc;
                desc << "Multiple authentication failures detected: " << failure_count << " in 5 minutes";
                anomaly.description = desc.str();
                
                anomalies.push_back(anomaly);
            }
        }
    }
    
    return anomalies;
}

std::vector<BehaviorAnomaly> UserBehaviorAnalyzer::DetectPeerGroupAnomalies(const std::string& entity_id) {
    std::vector<BehaviorAnomaly> anomalies;
    
    if (!m_config.enable_peer_group_analysis) {
        return anomalies;
    }
    
    // Encontrar grupo de pares para la entidad
    std::string peer_group_id;
    std::lock_guard<std::mutex> lock(m_mutex);
    
    for (const auto& [group_id, group] : m_peer_groups) {
        if (std::find(group.member_entities.begin(), group.member_entities.end(), entity_id) 
            != group.member_entities.end()) {
            peer_group_id = group_id;
            break;
        }
    }
    
    if (peer_group_id.empty()) {
        return anomalies; // No hay grupo de pares
    }
    
    const auto& peer_group = m_peer_groups[peer_group_id];
    
    // Comparar comportamiento con el baseline del grupo
    auto entity_events = GetRecentEvents(entity_id, std::chrono::hours(24));
    
    // Calcular métricas de la entidad
    std::map<ActivityType, uint32_t> entity_activity_counts;
    for (const auto& event : entity_events) {
        entity_activity_counts[event.activity_type]++;
    }
    
    // Comparar con el baseline del grupo
    for (const auto& [activity_type, pattern] : peer_group.group_baseline.activity_patterns) {
        auto entity_count_it = entity_activity_counts.find(activity_type);
        uint32_t entity_count = entity_count_it != entity_activity_counts.end() ? entity_count_it->second : 0;
        
        double expected_count = pattern.frequency_mean * 24; // Esperado en 24 horas
        double z_score = 0;
        
        if (pattern.frequency_std_dev > 0) {
            z_score = std::abs(entity_count - expected_count) / pattern.frequency_std_dev;
        }
        
        if (z_score > 2.5) { // Más estricto para anomalías de grupo de pares
            BehaviorAnomaly anomaly;
            anomaly.anomaly_id = GenerateAnomalyId();
            anomaly.entity_id = entity_id;
            anomaly.anomaly_type = AnomalyType::PEER_GROUP_ANOMALY;
            anomaly.related_activity = activity_type;
            anomaly.detected_time = std::chrono::system_clock::now();
            anomaly.anomaly_score = std::min(z_score / 4.0, 1.0);
            anomaly.confidence_score = pattern.confidence_level;
            anomaly.risk_level = DetermineRiskLevel(anomaly.anomaly_score);
            
            std::ostringstream desc;
            desc << "Behavior deviates from peer group for " << ActivityTypeToString(activity_type)
                 << ": " << entity_count << " (peer group average: " 
                 << std::fixed << std::setprecision(1) << expected_count << ")";
            anomaly.description = desc.str();
            
            anomaly.contributing_factors["z_score"] = z_score;
            anomaly.contributing_factors["entity_count"] = entity_count;
            anomaly.contributing_factors["peer_average"] = expected_count;
            
            anomalies.push_back(anomaly);
        }
    }
    
    return anomalies;
}

bool UserBehaviorAnalyzer::IsActivityTimeAnomaly(const ActivityEvent& event) const {
    auto event_time = std::chrono::system_clock::to_time_t(event.timestamp);
    auto tm = *std::localtime(&event_time);
    int hour = tm.tm_hour;
    int day_of_week = tm.tm_wday; // 0 = Sunday, 6 = Saturday
    
    // Considerar anómalo si es:
    // - Entre 10 PM y 6 AM en días laborales
    // - Cualquier hora en fines de semana para actividades críticas
    
    bool is_weekend = (day_of_week == 0 || day_of_week == 6);
    bool is_night_hours = (hour >= 22 || hour <= 6);
    bool is_critical_activity = (event.activity_type == ActivityType::PRIVILEGE_ESCALATION ||
                               event.activity_type == ActivityType::SYSTEM_CONFIGURATION_CHANGE ||
                               event.activity_type == ActivityType::FILE_DELETION);
    
    if (is_weekend && is_critical_activity) {
        return true;
    }
    
    if (!is_weekend && is_night_hours && is_critical_activity) {
        return true;
    }
    
    return false;
}

bool UserBehaviorAnalyzer::IsHighRiskActivity(const ActivityEvent& event) const {
    // Actividades que requieren análisis inmediato
    return event.activity_type == ActivityType::PRIVILEGE_ESCALATION ||
           event.activity_type == ActivityType::SYSTEM_CONFIGURATION_CHANGE ||
           event.activity_type == ActivityType::FILE_DELETION ||
           (event.activity_type == ActivityType::AUTHENTICATION_FAILURE && !event.is_successful);
}

std::vector<BehaviorAnomaly> UserBehaviorAnalyzer::DetectImmediateAnomalies(const ActivityEvent& event) {
    std::vector<BehaviorAnomaly> anomalies;
    
    // Análisis rápido para actividades de alto riesgo
    if (IsActivityTimeAnomaly(event)) {
        BehaviorAnomaly anomaly;
        anomaly.anomaly_id = GenerateAnomalyId();
        anomaly.entity_id = event.entity_id;
        anomaly.anomaly_type = AnomalyType::TEMPORAL_ANOMALY;
        anomaly.related_activity = event.activity_type;
        anomaly.detected_time = std::chrono::system_clock::now();
        anomaly.related_events.push_back(event.event_id);
        anomaly.anomaly_score = 0.8;
        anomaly.confidence_score = 0.9;
        anomaly.risk_level = RiskLevel::HIGH;
        anomaly.description = "High-risk activity detected outside normal hours";
        
        anomalies.push_back(anomaly);
    }
    
    return anomalies;
}

// Métodos de inicialización
bool UserBehaviorAnalyzer::InitializeDirectories() {
    try {
        std::filesystem::create_directories(m_config.data_directory);
        std::filesystem::create_directories(m_config.export_directory);
        
        if (m_config.enable_ml_models) {
            std::filesystem::create_directories(m_config.model_directory);
        }
        
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

bool UserBehaviorAnalyzer::LoadExistingData() {
    // En una implementación real, aquí se cargarían datos persistidos
    return true;
}

bool UserBehaviorAnalyzer::InitializeMLModels() {
    // En una implementación real, aquí se inicializarían los modelos de ML
    return true;
}

bool UserBehaviorAnalyzer::UpdateEntityBaseline(const std::string& entity_id, BaselineType type) {
    auto baseline = CreateBaseline(entity_id, type);
    
    std::lock_guard<std::mutex> lock(m_mutex);
    m_baselines[entity_id][type] = baseline;
    
    // Disparar callback
    if (m_baseline_callback) {
        m_baseline_callback(entity_id, baseline);
    }
    
    return true;
}

BehaviorBaseline UserBehaviorAnalyzer::CreateBaseline(const std::string& entity_id, BaselineType type) {
    BehaviorBaseline baseline;
    baseline.baseline_id = GenerateBaselineId();
    baseline.entity_id = entity_id;
    baseline.baseline_type = type;
    baseline.start_time = std::chrono::system_clock::now() - m_config.baseline_learning_period;
    baseline.end_time = std::chrono::system_clock::now();
    baseline.last_updated = std::chrono::system_clock::now();
    
    // Obtener eventos para el período de baseline
    auto events = GetRecentEvents(entity_id, 
        std::chrono::duration_cast<std::chrono::hours>(m_config.baseline_learning_period));
    
    if (events.size() < m_config.minimum_samples_for_baseline) {
        baseline.is_valid = false;
        return baseline;
    }
    
    // Analizar patrones por tipo de actividad
    std::set<ActivityType> activity_types;
    for (const auto& event : events) {
        activity_types.insert(event.activity_type);
    }
    
    for (const auto& activity_type : activity_types) {
        baseline.activity_patterns[activity_type] = AnalyzeActivityPattern(entity_id, activity_type);
    }
    
    // Calcular características estadísticas
    baseline.statistical_features["total_events"] = events.size();
    baseline.statistical_features["unique_resources"] = CalculateUniqueResources(events);
    baseline.statistical_features["unique_locations"] = CalculateUniqueLocations(events);
    baseline.statistical_features["average_session_duration"] = CalculateAverageSessionDuration(events);
    
    baseline.stability_score = CalculateStabilityScore(events);
    baseline.is_valid = baseline.stability_score > 0.5;
    
    return baseline;
}

// Métodos de utilidad
std::string UserBehaviorAnalyzer::GenerateAnomalyId() {
    static std::atomic<uint64_t> counter{0};
    return "anomaly_" + std::to_string(counter++);
}

std::string UserBehaviorAnalyzer::GenerateEventId() {
    static std::atomic<uint64_t> counter{0};
    return "event_" + std::to_string(counter++);
}

std::string UserBehaviorAnalyzer::GenerateBaselineId() {
    static std::atomic<uint64_t> counter{0};
    return "baseline_" + std::to_string(counter++);
}

bool UserBehaviorAnalyzer::ValidateEvent(const ActivityEvent& event) const {
    return !event.entity_id.empty() && 
           event.activity_type != ActivityType::UNKNOWN &&
           event.timestamp <= std::chrono::system_clock::now();
}

bool UserBehaviorAnalyzer::ValidateEntity(const EntityProfile& entity) const {
    return !entity.entity_id.empty() && 
           entity.entity_type != EntityType::UNKNOWN;
}

RiskLevel UserBehaviorAnalyzer::DetermineRiskLevel(double risk_score) const {
    if (risk_score >= 0.9) return RiskLevel::CRITICAL;
    if (risk_score >= 0.7) return RiskLevel::VERY_HIGH;
    if (risk_score >= 0.5) return RiskLevel::HIGH;
    if (risk_score >= 0.3) return RiskLevel::MEDIUM;
    if (risk_score >= 0.1) return RiskLevel::LOW;
    return RiskLevel::VERY_LOW;
}

double UserBehaviorAnalyzer::CalculateUniqueResources(const std::vector<ActivityEvent>& events) {
    std::set<std::string> unique_resources;
    for (const auto& event : events) {
        if (!event.target_resource.empty()) {
            unique_resources.insert(event.target_resource);
        }
    }
    return unique_resources.size();
}

double UserBehaviorAnalyzer::CalculateUniqueLocations(const std::vector<ActivityEvent>& events) {
    std::set<std::string> unique_locations;
    for (const auto& event : events) {
        if (!event.source_location.empty()) {
            unique_locations.insert(event.source_location);
        }
    }
    return unique_locations.size();
}

double UserBehaviorAnalyzer::CalculateAverageSessionDuration(const std::vector<ActivityEvent>& events) {
    // Implementación simplificada - en la realidad sería más compleja
    if (events.size() < 2) return 0;
    
    auto duration = std::chrono::duration_cast<std::chrono::seconds>(
        events.back().timestamp - events.front().timestamp).count();
    
    return static_cast<double>(duration) / events.size();
}

double UserBehaviorAnalyzer::CalculateStabilityScore(const std::vector<ActivityEvent>& events) {
    // Implementación simplificada - mide la consistencia temporal
    if (events.size() < 10) return 0.0;
    
    std::vector<double> intervals;
    for (size_t i = 1; i < events.size(); ++i) {
        auto interval = std::chrono::duration_cast<std::chrono::seconds>(
            events[i].timestamp - events[i-1].timestamp).count();
        intervals.push_back(static_cast<double>(interval));
    }
    
    double mean = StatisticalAnalyzer::CalculateMean(intervals);
    double std_dev = StatisticalAnalyzer::CalculateStandardDeviation(intervals);
    
    // Puntuación de estabilidad basada en la variabilidad
    if (mean > 0) {
        double cv = std_dev / mean; // Coeficiente de variación
        return std::max(0.0, 1.0 - cv); // Menor variabilidad = mayor estabilidad
    }
    
    return 0.0;
}

// Métodos de conversión
std::string UserBehaviorAnalyzer::EntityTypeToString(EntityType type) const {
    switch (type) {
        case EntityType::USER: return "User";
        case EntityType::COMPUTER: return "Computer";
        case EntityType::SERVICE_ACCOUNT: return "Service Account";
        case EntityType::APPLICATION: return "Application";
        case EntityType::DEVICE: return "Device";
        case EntityType::NETWORK_RESOURCE: return "Network Resource";
        case EntityType::FILE_SHARE: return "File Share";
        case EntityType::DATABASE: return "Database";
        default: return "Unknown";
    }
}

std::string UserBehaviorAnalyzer::ActivityTypeToString(ActivityType type) const {
    switch (type) {
        case ActivityType::LOGIN: return "Login";
        case ActivityType::LOGOUT: return "Logout";
        case ActivityType::FILE_ACCESS: return "File Access";
        case ActivityType::FILE_CREATION: return "File Creation";
        case ActivityType::FILE_DELETION: return "File Deletion";
        case ActivityType::FILE_MODIFICATION: return "File Modification";
        case ActivityType::NETWORK_CONNECTION: return "Network Connection";
        case ActivityType::PROCESS_EXECUTION: return "Process Execution";
        case ActivityType::REGISTRY_MODIFICATION: return "Registry Modification";
        case ActivityType::SERVICE_START: return "Service Start";
        case ActivityType::SERVICE_STOP: return "Service Stop";
        case ActivityType::PRIVILEGE_ESCALATION: return "Privilege Escalation";
        case ActivityType::AUTHENTICATION_FAILURE: return "Authentication Failure";
        case ActivityType::RESOURCE_ACCESS: return "Resource Access";
        case ActivityType::DATA_TRANSFER: return "Data Transfer";
        case ActivityType::SYSTEM_CONFIGURATION_CHANGE: return "System Configuration Change";
        default: return "Unknown";
    }
}

std::string UserBehaviorAnalyzer::AnomalyTypeToString(AnomalyType type) const {
    switch (type) {
        case AnomalyType::TEMPORAL_ANOMALY: return "Temporal Anomaly";
        case AnomalyType::FREQUENCY_ANOMALY: return "Frequency Anomaly";
        case AnomalyType::LOCATION_ANOMALY: return "Location Anomaly";
        case AnomalyType::RESOURCE_ANOMALY: return "Resource Anomaly";
        case AnomalyType::BEHAVIORAL_ANOMALY: return "Behavioral Anomaly";
        case AnomalyType::PRIVILEGE_ANOMALY: return "Privilege Anomaly";
        case AnomalyType::VOLUME_ANOMALY: return "Volume Anomaly";
        case AnomalyType::SEQUENCE_ANOMALY: return "Sequence Anomaly";
        case AnomalyType::PEER_GROUP_ANOMALY: return "Peer Group Anomaly";
        default: return "Unknown";
    }
}

std::string UserBehaviorAnalyzer::RiskLevelToString(RiskLevel level) const {
    switch (level) {
        case RiskLevel::VERY_LOW: return "Very Low";
        case RiskLevel::LOW: return "Low";
        case RiskLevel::MEDIUM: return "Medium";
        case RiskLevel::HIGH: return "High";
        case RiskLevel::VERY_HIGH: return "Very High";
        case RiskLevel::CRITICAL: return "Critical";
        default: return "Unknown";
    }
}

// Implementación de clases auxiliares
double StatisticalAnalyzer::CalculateMean(const std::vector<double>& values) {
    if (values.empty()) return 0.0;
    return std::accumulate(values.begin(), values.end(), 0.0) / values.size();
}

double StatisticalAnalyzer::CalculateStandardDeviation(const std::vector<double>& values) {
    if (values.size() < 2) return 0.0;
    
    double mean = CalculateMean(values);
    double sum_squared_diff = 0.0;
    
    for (double value : values) {
        double diff = value - mean;
        sum_squared_diff += diff * diff;
    }
    
    return std::sqrt(sum_squared_diff / (values.size() - 1));
}

double StatisticalAnalyzer::CalculatePercentile(const std::vector<double>& values, double percentile) {
    if (values.empty()) return 0.0;
    
    std::vector<double> sorted_values = values;
    std::sort(sorted_values.begin(), sorted_values.end());
    
    double index = (percentile / 100.0) * (sorted_values.size() - 1);
    size_t lower_index = static_cast<size_t>(std::floor(index));
    size_t upper_index = static_cast<size_t>(std::ceil(index));
    
    if (lower_index == upper_index) {
        return sorted_values[lower_index];
    }
    
    double weight = index - lower_index;
    return sorted_values[lower_index] * (1.0 - weight) + sorted_values[upper_index] * weight;
}

bool StatisticalAnalyzer::IsOutlier(double value, const std::vector<double>& distribution, double threshold) {
    if (distribution.size() < 3) return false;
    
    double mean = CalculateMean(distribution);
    double std_dev = CalculateStandardDeviation(distribution);
    
    if (std_dev == 0) return false;
    
    double z_score = std::abs(value - mean) / std_dev;
    return z_score > threshold;
}

std::vector<std::string> RiskCalculator::GenerateRiskIndicators(const std::vector<BehaviorAnomaly>& anomalies) {
    std::vector<std::string> indicators;
    
    for (const auto& anomaly : anomalies) {
        if (anomaly.risk_level >= RiskLevel::HIGH) {
            indicators.push_back("High-risk " + anomaly.description);
        }
    }
    
    return indicators;
}

std::vector<std::string> RiskCalculator::GenerateRecommendations(const RiskAssessment& assessment) {
    std::vector<std::string> recommendations;
    
    if (assessment.risk_level >= RiskLevel::MEDIUM) {
        recommendations.push_back("Enhanced monitoring recommended");
        recommendations.push_back("Review user access permissions");
    }
    
    if (assessment.active_anomalies.size() > 3) {
        recommendations.push_back("Multiple anomalies detected - comprehensive review needed");
    }
    
    return recommendations;
}

void UserBehaviorAnalyzer::UpdateAllBaselines() {
    std::vector<std::string> active_entities;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        for (const auto& [entity_id, entity] : m_entities) {
            if (entity.is_active) {
                active_entities.push_back(entity_id);
            }
        }
    }
    
    for (const auto& entity_id : active_entities) {
        UpdateEntityBaseline(entity_id, BaselineType::DAILY);
        UpdateEntityBaseline(entity_id, BaselineType::WEEKLY);
    }
}

std::vector<BehaviorAnomaly> UserBehaviorAnalyzer::DetectMLAnomalies(const std::string& entity_id) {
    std::vector<BehaviorAnomaly> anomalies;
    
    // Implementación simplificada de detección ML
    // En una implementación real, aquí se usarían modelos de ML entrenados
    
    return anomalies;
}

} // namespace Behavior
} // namespace WindowsControl RiskLevel::HIGH) {
        recommendations.push_back("Immediate investigation required");
        recommendations.push_back("Consider temporary access restrictions");
    }
    
    if (assessment.risk_level >=