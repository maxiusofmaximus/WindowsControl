#include "IncidentResponse.h"
#include <algorithm>
#include <random>
#include <sstream>
#include <iomanip>
#include <filesystem>
#include <fstream>
#include <regex>

namespace WindowsControl {
namespace IncidentResponse {

IncidentResponse::IncidentResponse()
    : m_running(false)
    , m_monitoring_active(false)
    , m_threat_hunting_module(nullptr)
    , m_advanced_analysis_module(nullptr)
    , m_ml_module(nullptr)
    , m_compliance_module(nullptr) {
    
    // Configuración por defecto
    m_config.auto_response_enabled = true;
    m_config.evidence_collection_enabled = true;
    m_config.notification_enabled = true;
    m_config.notification_channels = {"email", "sms", "webhook"};
    m_config.incident_timeout = std::chrono::minutes(60);
    m_config.evidence_retention_period = std::chrono::minutes(43200); // 30 días
    m_config.evidence_storage_path = "C:\\WindowsControl\\Evidence";
    m_config.encrypt_evidence = true;
    m_config.compress_evidence = true;
    m_config.max_concurrent_responses = 10;
    m_config.max_evidence_size_mb = 1024;
    m_config.trusted_analysts = {"admin", "security_team"};
    m_config.escalation_timeouts[IncidentSeverity::LOW] = std::chrono::minutes(240);
    m_config.escalation_timeouts[IncidentSeverity::MEDIUM] = std::chrono::minutes(120);
    m_config.escalation_timeouts[IncidentSeverity::HIGH] = std::chrono::minutes(60);
    m_config.escalation_timeouts[IncidentSeverity::CRITICAL] = std::chrono::minutes(30);
    m_config.escalation_timeouts[IncidentSeverity::EMERGENCY] = std::chrono::minutes(15);
    m_config.enable_machine_learning = true;
    m_config.ml_confidence_threshold = 0.8;
    m_config.output_format = "json";
    
    // Inicializar métricas
    memset(&m_metrics, 0, sizeof(m_metrics));
    m_metrics.last_reset = std::chrono::system_clock::now();
}

IncidentResponse::~IncidentResponse() {
    Shutdown();
}

bool IncidentResponse::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    try {
        // Crear directorio de evidencia si no existe
        if (!std::filesystem::exists(m_config.evidence_storage_path)) {
            std::filesystem::create_directories(m_config.evidence_storage_path);
        }
        
        // Cargar playbooks y reglas por defecto
        LoadDefaultPlaybooks();
        LoadDefaultRules();
        
        // Inicializar almacenamiento de evidencia
        InitializeEvidenceStorage();
        
        return true;
    }
    catch (const std::exception& e) {
        return false;
    }
}

bool IncidentResponse::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_running) {
        return true;
    }
    
    try {
        // Iniciar hilos de trabajo
        m_worker_threads.emplace_back(&IncidentResponse::EventProcessingThread, this);
        m_worker_threads.emplace_back(&IncidentResponse::ResponseExecutionThread, this);
        m_worker_threads.emplace_back(&IncidentResponse::EvidenceCollectionThread, this);
        m_worker_threads.emplace_back(&IncidentResponse::MonitoringThread, this);
        m_worker_threads.emplace_back(&IncidentResponse::CleanupThread, this);
        
        m_running = true;
        return true;
    }
    catch (const std::exception& e) {
        return false;
    }
}

bool IncidentResponse::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_running) {
        return true;
    }
    
    m_running = false;
    m_monitoring_active = false;
    m_cv.notify_all();
    
    return true;
}

bool IncidentResponse::Shutdown() {
    Stop();
    
    // Esperar a que terminen todos los hilos
    for (auto& thread : m_worker_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_worker_threads.clear();
    
    return true;
}

bool IncidentResponse::IsRunning() const {
    return m_running;
}

bool IncidentResponse::SetConfiguration(const IncidentResponseConfig& config) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_config = config;
    return true;
}

IncidentResponseConfig IncidentResponse::GetConfiguration() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_config;
}

std::string IncidentResponse::CreateIncident(const IncidentEvent& initial_event) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // Verificar si el evento se correlaciona con un incidente existente
    std::string existing_incident_id;
    if (CorrelateWithExistingIncidents(initial_event, existing_incident_id)) {
        AddEventToIncident(existing_incident_id, initial_event);
        return existing_incident_id;
    }
    
    // Crear nuevo incidente
    auto incident = std::make_shared<Incident>();
    incident->incident_id = GenerateIncidentId();
    incident->type = DetermineIncidentType({initial_event});
    incident->severity = initial_event.severity;
    incident->status = IncidentStatus::NEW;
    incident->created_time = std::chrono::system_clock::now();
    incident->last_updated = incident->created_time;
    incident->title = "Incident: " + initial_event.event_type;
    incident->description = initial_event.description;
    incident->events.push_back(initial_event);
    incident->risk_score = CalculateRiskScore(*incident);
    
    // Extraer indicadores de compromiso
    incident->indicators_of_compromise = ExtractIndicators(*incident);
    
    m_incidents[incident->incident_id] = incident;
    
    // Actualizar métricas
    {
        std::lock_guard<std::mutex> metrics_lock(m_metrics_mutex);
        m_metrics.total_incidents++;
        m_metrics.incidents_by_severity[static_cast<int>(incident->severity) - 1]++;
        m_metrics.incidents_by_type[static_cast<int>(incident->type)]++;
        m_metrics.incidents_by_status[static_cast<int>(incident->status)]++;
    }
    
    // Ejecutar callback si está configurado
    if (m_incident_callback) {
        m_incident_callback(*incident);
    }
    
    // Determinar respuesta automática
    if (m_config.auto_response_enabled) {
        auto actions = DetermineAutomaticActions(*incident);
        for (const auto& action : actions) {
            ExecuteAction(incident->incident_id, action);
        }
    }
    
    return incident->incident_id;
}

bool IncidentResponse::ProcessEvent(const IncidentEvent& event) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_event_queue.push(event);
    m_cv.notify_one();
    return true;
}

bool IncidentResponse::AddEventToIncident(const std::string& incident_id, const IncidentEvent& event) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_incidents.find(incident_id);
    if (it == m_incidents.end()) {
        return false;
    }
    
    it->second->events.push_back(event);
    it->second->last_updated = std::chrono::system_clock::now();
    
    // Recalcular severidad y riesgo
    it->second->severity = std::max(it->second->severity, event.severity);
    it->second->risk_score = CalculateRiskScore(*it->second);
    
    return true;
}

bool IncidentResponse::ExecuteAction(const std::string& incident_id, ResponseAction action,
                                   const std::map<std::string, std::string>& parameters) {
    auto incident_it = m_incidents.find(incident_id);
    if (incident_it == m_incidents.end()) {
        return false;
    }
    
    bool success = false;
    
    switch (action) {
        case ResponseAction::ISOLATE_ENDPOINT:
            success = ExecuteIsolateEndpoint(parameters.count("endpoint") ? parameters.at("endpoint") : "", parameters);
            break;
        case ResponseAction::BLOCK_IP:
            success = ExecuteBlockIP(parameters.count("ip") ? parameters.at("ip") : "", parameters);
            break;
        case ResponseAction::BLOCK_DOMAIN:
            success = ExecuteBlockDomain(parameters.count("domain") ? parameters.at("domain") : "", parameters);
            break;
        case ResponseAction::QUARANTINE_FILE:
            success = ExecuteQuarantineFile(parameters.count("file_path") ? parameters.at("file_path") : "", parameters);
            break;
        case ResponseAction::KILL_PROCESS:
            success = ExecuteKillProcess(parameters.count("process") ? parameters.at("process") : "", parameters);
            break;
        case ResponseAction::DISABLE_USER:
            success = ExecuteDisableUser(parameters.count("username") ? parameters.at("username") : "", parameters);
            break;
        case ResponseAction::NOTIFY_ADMIN:
            success = ExecuteNotifyAdmin(parameters.count("message") ? parameters.at("message") : "Incident detected", parameters);
            break;
        case ResponseAction::COLLECT_EVIDENCE:
            CollectEvidence(incident_id, EvidenceType::EVENT_LOGS);
            success = true;
            break;
        default:
            success = false;
            break;
    }
    
    // Registrar la acción tomada
    if (success) {
        incident_it->second->response_actions_taken.push_back(ResponseActionToString(action));
        
        // Actualizar métricas
        std::lock_guard<std::mutex> metrics_lock(m_metrics_mutex);
        m_metrics.automated_responses++;
    }
    
    // Ejecutar callback si está configurado
    if (m_response_callback) {
        m_response_callback(incident_id, action, success);
    }
    
    return success;
}

std::string IncidentResponse::CollectEvidence(const std::string& incident_id, EvidenceType type,
                                            const std::string& source_path) {
    auto incident_it = m_incidents.find(incident_id);
    if (incident_it == m_incidents.end()) {
        return "";
    }
    
    EvidenceItem evidence;
    evidence.evidence_id = GenerateEvidenceId();
    evidence.type = type;
    evidence.collected_time = std::chrono::system_clock::now();
    evidence.collector = "IncidentResponse";
    evidence.chain_of_custody_maintained = true;
    
    std::string evidence_path;
    
    switch (type) {
        case EvidenceType::PROCESS_DUMP:
            evidence_path = CollectProcessDump(source_path);
            break;
        case EvidenceType::MEMORY_DUMP:
            evidence_path = CollectMemoryDump(source_path);
            break;
        case EvidenceType::NETWORK_CAPTURE:
            evidence_path = CollectNetworkCapture(300);
            break;
        case EvidenceType::EVENT_LOGS:
            evidence_path = CollectEventLogs(source_path);
            break;
        case EvidenceType::REGISTRY_SNAPSHOT:
            evidence_path = CollectRegistrySnapshot(source_path);
            break;
        default:
            return "";
    }
    
    if (!evidence_path.empty()) {
        evidence.file_path = evidence_path;
        evidence.description = "Evidence collected for incident " + incident_id;
        
        // Calcular hash del archivo
        // TODO: Implementar cálculo de hash
        evidence.hash = "sha256_placeholder";
        
        // Obtener tamaño del archivo
        try {
            evidence.size = std::filesystem::file_size(evidence_path);
        } catch (...) {
            evidence.size = 0;
        }
        
        // Agregar evidencia al incidente
        m_evidence[incident_id].push_back(evidence);
        incident_it->second->evidence_collected.push_back(evidence.evidence_id);
        
        // Actualizar métricas
        std::lock_guard<std::mutex> metrics_lock(m_metrics_mutex);
        m_metrics.evidence_items_collected++;
        
        // Ejecutar callback si está configurado
        if (m_evidence_callback) {
            m_evidence_callback(incident_id, evidence);
        }
        
        return evidence.evidence_id;
    }
    
    return "";
}

IncidentSeverity IncidentResponse::ClassifyIncident(const Incident& incident) const {
    // Clasificación basada en múltiples factores
    IncidentSeverity max_severity = IncidentSeverity::LOW;
    
    // Considerar la severidad máxima de los eventos
    for (const auto& event : incident.events) {
        max_severity = std::max(max_severity, event.severity);
    }
    
    // Ajustar basado en el tipo de incidente
    switch (incident.type) {
        case IncidentType::RANSOMWARE:
        case IncidentType::APT_ACTIVITY:
        case IncidentType::DATA_BREACH:
            max_severity = std::max(max_severity, IncidentSeverity::HIGH);
            break;
        case IncidentType::SYSTEM_COMPROMISE:
        case IncidentType::PRIVILEGE_ESCALATION:
            max_severity = std::max(max_severity, IncidentSeverity::MEDIUM);
            break;
        default:
            break;
    }
    
    // Considerar el número de activos afectados
    if (incident.affected_assets.size() > 10) {
        max_severity = std::max(max_severity, IncidentSeverity::HIGH);
    } else if (incident.affected_assets.size() > 5) {
        max_severity = std::max(max_severity, IncidentSeverity::MEDIUM);
    }
    
    return max_severity;
}

IncidentType IncidentResponse::DetermineIncidentType(const std::vector<IncidentEvent>& events) const {
    std::map<std::string, int> type_indicators;
    
    for (const auto& event : events) {
        // Analizar el tipo de evento y descripción para determinar el tipo de incidente
        std::string event_lower = event.event_type;
        std::transform(event_lower.begin(), event_lower.end(), event_lower.begin(), ::tolower);
        
        if (event_lower.find("malware") != std::string::npos ||
            event_lower.find("virus") != std::string::npos ||
            event_lower.find("trojan") != std::string::npos) {
            type_indicators["malware"]++;
        }
        
        if (event_lower.find("ransomware") != std::string::npos ||
            event_lower.find("encrypt") != std::string::npos) {
            type_indicators["ransomware"]++;
        }
        
        if (event_lower.find("unauthorized") != std::string::npos ||
            event_lower.find("login") != std::string::npos ||
            event_lower.find("access") != std::string::npos) {
            type_indicators["unauthorized_access"]++;
        }
        
        if (event_lower.find("privilege") != std::string::npos ||
            event_lower.find("escalation") != std::string::npos ||
            event_lower.find("elevation") != std::string::npos) {
            type_indicators["privilege_escalation"]++;
        }
        
        if (event_lower.find("network") != std::string::npos ||
            event_lower.find("intrusion") != std::string::npos ||
            event_lower.find("lateral") != std::string::npos) {
            type_indicators["network_intrusion"]++;
        }
    }
    
    // Determinar el tipo más probable
    if (!type_indicators.empty()) {
        auto max_element = std::max_element(type_indicators.begin(), type_indicators.end(),
            [](const auto& a, const auto& b) { return a.second < b.second; });
        
        if (max_element->first == "malware") return IncidentType::MALWARE_DETECTION;
        if (max_element->first == "ransomware") return IncidentType::RANSOMWARE;
        if (max_element->first == "unauthorized_access") return IncidentType::UNAUTHORIZED_ACCESS;
        if (max_element->first == "privilege_escalation") return IncidentType::PRIVILEGE_ESCALATION;
        if (max_element->first == "network_intrusion") return IncidentType::NETWORK_INTRUSION;
    }
    
    return IncidentType::SUSPICIOUS_BEHAVIOR;
}

double IncidentResponse::CalculateRiskScore(const Incident& incident) const {
    double risk_score = 0.0;
    
    // Factor de severidad (0-40 puntos)
    risk_score += static_cast<double>(incident.severity) * 8.0;
    
    // Factor de tipo de incidente (0-30 puntos)
    switch (incident.type) {
        case IncidentType::RANSOMWARE:
        case IncidentType::APT_ACTIVITY:
        case IncidentType::DATA_BREACH:
            risk_score += 30.0;
            break;
        case IncidentType::SYSTEM_COMPROMISE:
        case IncidentType::PRIVILEGE_ESCALATION:
            risk_score += 20.0;
            break;
        case IncidentType::MALWARE_DETECTION:
        case IncidentType::NETWORK_INTRUSION:
            risk_score += 15.0;
            break;
        default:
            risk_score += 10.0;
            break;
    }
    
    // Factor de activos afectados (0-20 puntos)
    risk_score += std::min(20.0, incident.affected_assets.size() * 2.0);
    
    // Factor de indicadores de compromiso (0-10 puntos)
    risk_score += std::min(10.0, incident.indicators_of_compromise.size() * 1.0);
    
    return std::min(100.0, risk_score);
}

std::vector<std::string> IncidentResponse::ExtractIndicators(const Incident& incident) const {
    std::vector<std::string> indicators;
    
    // Expresiones regulares para diferentes tipos de indicadores
    std::regex ip_regex(R"(\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b)");
    std::regex domain_regex(R"(\b[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*\b)");
    std::regex hash_regex(R"(\b[a-fA-F0-9]{32,64}\b)");
    
    for (const auto& event : incident.events) {
        std::string text = event.description + " " + event.raw_data;
        
        // Extraer direcciones IP
        std::sregex_iterator ip_iter(text.begin(), text.end(), ip_regex);
        std::sregex_iterator ip_end;
        for (; ip_iter != ip_end; ++ip_iter) {
            indicators.push_back("IP:" + ip_iter->str());
        }
        
        // Extraer dominios
        std::sregex_iterator domain_iter(text.begin(), text.end(), domain_regex);
        std::sregex_iterator domain_end;
        for (; domain_iter != domain_end; ++domain_iter) {
            std::string domain = domain_iter->str();
            if (domain.find('.') != std::string::npos) {
                indicators.push_back("DOMAIN:" + domain);
            }
        }
        
        // Extraer hashes
        std::sregex_iterator hash_iter(text.begin(), text.end(), hash_regex);
        std::sregex_iterator hash_end;
        for (; hash_iter != hash_end; ++hash_iter) {
            indicators.push_back("HASH:" + hash_iter->str());
        }
        
        // Agregar indicadores específicos del evento
        for (const auto& indicator : event.indicators) {
            indicators.push_back(indicator);
        }
    }
    
    // Eliminar duplicados
    std::sort(indicators.begin(), indicators.end());
    indicators.erase(std::unique(indicators.begin(), indicators.end()), indicators.end());
    
    return indicators;
}

ResponseMetrics IncidentResponse::GetMetrics() const {
    std::lock_guard<std::mutex> lock(m_metrics_mutex);
    return m_metrics;
}

void IncidentResponse::ResetMetrics() {
    std::lock_guard<std::mutex> lock(m_metrics_mutex);
    memset(&m_metrics, 0, sizeof(m_metrics));
    m_metrics.last_reset = std::chrono::system_clock::now();
}

// Métodos de hilos de trabajo
void IncidentResponse::EventProcessingThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait(lock, [this] { return !m_event_queue.empty() || !m_running; });
        
        if (!m_running) break;
        
        if (!m_event_queue.empty()) {
            IncidentEvent event = m_event_queue.front();
            m_event_queue.pop();
            lock.unlock();
            
            // Procesar el evento
            CreateIncident(event);
        }
    }
}

void IncidentResponse::ResponseExecutionThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait(lock, [this] { return !m_response_queue.empty() || !m_running; });
        
        if (!m_running) break;
        
        if (!m_response_queue.empty()) {
            std::string incident_id = m_response_queue.front();
            m_response_queue.pop();
            lock.unlock();
            
            // Ejecutar respuesta automática para el incidente
            auto incident_it = m_incidents.find(incident_id);
            if (incident_it != m_incidents.end()) {
                auto actions = DetermineAutomaticActions(*incident_it->second);
                for (const auto& action : actions) {
                    ExecuteAction(incident_id, action);
                }
            }
        }
    }
}

void IncidentResponse::EvidenceCollectionThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait(lock, [this] { return !m_evidence_queue.empty() || !m_running; });
        
        if (!m_running) break;
        
        if (!m_evidence_queue.empty()) {
            auto evidence_request = m_evidence_queue.front();
            m_evidence_queue.pop();
            lock.unlock();
            
            // Recolectar evidencia
            CollectEvidence(evidence_request.first, evidence_request.second);
        }
    }
}

void IncidentResponse::MonitoringThread() {
    while (m_running) {
        std::this_thread::sleep_for(std::chrono::minutes(5));
        
        if (!m_running) break;
        
        // Verificar incidentes que requieren escalación
        std::lock_guard<std::mutex> lock(m_mutex);
        auto now = std::chrono::system_clock::now();
        
        for (auto& [incident_id, incident] : m_incidents) {
            if (incident->status == IncidentStatus::NEW || 
                incident->status == IncidentStatus::IN_PROGRESS) {
                
                auto timeout_it = m_config.escalation_timeouts.find(incident->severity);
                if (timeout_it != m_config.escalation_timeouts.end()) {
                    auto elapsed = std::chrono::duration_cast<std::chrono::minutes>(
                        now - incident->created_time);
                    
                    if (elapsed > timeout_it->second) {
                        // Escalar incidente
                        ExecuteAction(incident_id, ResponseAction::ESCALATE);
                    }
                }
            }
        }
    }
}

void IncidentResponse::CleanupThread() {
    while (m_running) {
        std::this_thread::sleep_for(std::chrono::hours(1));
        
        if (!m_running) break;
        
        CleanupOldIncidents();
        CleanupOldEvidence();
        OptimizeDataStructures();
    }
}

// Métodos internos
void IncidentResponse::LoadDefaultPlaybooks() {
    // Playbook para respuesta a malware
    ResponsePlaybook malware_playbook;
    malware_playbook.playbook_id = "malware_response_001";
    malware_playbook.name = "Malware Response Playbook";
    malware_playbook.type = PlaybookType::MALWARE_RESPONSE;
    malware_playbook.description = "Standard response for malware detection";
    malware_playbook.applicable_incident_types = {IncidentType::MALWARE_DETECTION};
    malware_playbook.applicable_severities = {IncidentSeverity::MEDIUM, IncidentSeverity::HIGH, IncidentSeverity::CRITICAL};
    malware_playbook.automated_actions = {
        ResponseAction::ISOLATE_ENDPOINT,
        ResponseAction::QUARANTINE_FILE,
        ResponseAction::COLLECT_EVIDENCE,
        ResponseAction::NOTIFY_ADMIN
    };
    malware_playbook.auto_execute = true;
    malware_playbook.priority = 1;
    m_playbooks[malware_playbook.playbook_id] = malware_playbook;
    
    // Playbook para respuesta a ransomware
    ResponsePlaybook ransomware_playbook;
    ransomware_playbook.playbook_id = "ransomware_response_001";
    ransomware_playbook.name = "Ransomware Response Playbook";
    ransomware_playbook.type = PlaybookType::RANSOMWARE_RESPONSE;
    ransomware_playbook.description = "Emergency response for ransomware attacks";
    ransomware_playbook.applicable_incident_types = {IncidentType::RANSOMWARE};
    ransomware_playbook.applicable_severities = {IncidentSeverity::HIGH, IncidentSeverity::CRITICAL, IncidentSeverity::EMERGENCY};
    ransomware_playbook.automated_actions = {
        ResponseAction::ISOLATE_ENDPOINT,
        ResponseAction::BACKUP_SYSTEM,
        ResponseAction::COLLECT_EVIDENCE,
        ResponseAction::NOTIFY_ADMIN,
        ResponseAction::ESCALATE
    };
    ransomware_playbook.auto_execute = true;
    ransomware_playbook.priority = 0; // Máxima prioridad
    m_playbooks[ransomware_playbook.playbook_id] = ransomware_playbook;
    
    // Playbook para acceso no autorizado
    ResponsePlaybook unauthorized_access_playbook;
    unauthorized_access_playbook.playbook_id = "unauthorized_access_001";
    unauthorized_access_playbook.name = "Unauthorized Access Response";
    unauthorized_access_playbook.type = PlaybookType::BREACH_RESPONSE;
    unauthorized_access_playbook.description = "Response for unauthorized access attempts";
    unauthorized_access_playbook.applicable_incident_types = {IncidentType::UNAUTHORIZED_ACCESS};
    unauthorized_access_playbook.applicable_severities = {IncidentSeverity::MEDIUM, IncidentSeverity::HIGH};
    unauthorized_access_playbook.automated_actions = {
        ResponseAction::DISABLE_USER,
        ResponseAction::RESET_PASSWORD,
        ResponseAction::COLLECT_EVIDENCE,
        ResponseAction::NOTIFY_ADMIN
    };
    unauthorized_access_playbook.auto_execute = true;
    unauthorized_access_playbook.priority = 2;
    m_playbooks[unauthorized_access_playbook.playbook_id] = unauthorized_access_playbook;
}

void IncidentResponse::LoadDefaultRules() {
    // Regla para detección de malware crítico
    ResponseRule critical_malware_rule;
    critical_malware_rule.rule_id = "critical_malware_001";
    critical_malware_rule.name = "Critical Malware Auto-Response";
    critical_malware_rule.condition = "incident.type == MALWARE_DETECTION && incident.severity >= HIGH";
    critical_malware_rule.actions = {
        ResponseAction::ISOLATE_ENDPOINT,
        ResponseAction::QUARANTINE_FILE,
        ResponseAction::COLLECT_EVIDENCE
    };
    critical_malware_rule.enabled = true;
    critical_malware_rule.priority = 1;
    critical_malware_rule.cooldown_period = std::chrono::minutes(5);
    m_response_rules[critical_malware_rule.rule_id] = critical_malware_rule;
    
    // Regla para escalación automática
    ResponseRule escalation_rule;
    escalation_rule.rule_id = "auto_escalation_001";
    escalation_rule.name = "Automatic Escalation Rule";
    escalation_rule.condition = "incident.severity == CRITICAL || incident.severity == EMERGENCY";
    escalation_rule.actions = {ResponseAction::ESCALATE, ResponseAction::NOTIFY_ADMIN};
    escalation_rule.enabled = true;
    escalation_rule.priority = 0;
    escalation_rule.cooldown_period = std::chrono::minutes(1);
    m_response_rules[escalation_rule.rule_id] = escalation_rule;
}

void IncidentResponse::InitializeEvidenceStorage() {
    // Crear subdirectorios para diferentes tipos de evidencia
    std::vector<std::string> evidence_dirs = {
        "process_dumps", "memory_dumps", "network_captures",
        "event_logs", "registry_snapshots", "file_images"
    };
    
    for (const auto& dir : evidence_dirs) {
        std::string full_path = m_config.evidence_storage_path + "\\" + dir;
        if (!std::filesystem::exists(full_path)) {
            std::filesystem::create_directories(full_path);
        }
    }
}

std::vector<ResponseAction> IncidentResponse::DetermineAutomaticActions(const Incident& incident) const {
    std::vector<ResponseAction> actions;
    
    // Evaluar reglas de respuesta
    for (const auto& [rule_id, rule] : m_response_rules) {
        if (rule.enabled && EvaluateResponseRule(rule, incident)) {
            actions.insert(actions.end(), rule.actions.begin(), rule.actions.end());
        }
    }
    
    // Buscar playbooks aplicables
    auto applicable_playbooks = GetApplicablePlaybooks(incident);
    for (const auto& playbook : applicable_playbooks) {
        if (playbook.auto_execute) {
            actions.insert(actions.end(), playbook.automated_actions.begin(), playbook.automated_actions.end());
        }
    }
    
    // Eliminar duplicados y ordenar por prioridad
    std::sort(actions.begin(), actions.end());
    actions.erase(std::unique(actions.begin(), actions.end()), actions.end());
    
    return actions;
}

bool IncidentResponse::EvaluateResponseRule(const ResponseRule& rule, const Incident& incident) const {
    // Evaluación simplificada de condiciones
    // En una implementación real, se usaría un parser de expresiones más sofisticado
    
    if (rule.condition.find("MALWARE_DETECTION") != std::string::npos &&
        incident.type == IncidentType::MALWARE_DETECTION) {
        return true;
    }
    
    if (rule.condition.find("CRITICAL") != std::string::npos &&
        incident.severity >= IncidentSeverity::CRITICAL) {
        return true;
    }
    
    if (rule.condition.find("HIGH") != std::string::npos &&
        incident.severity >= IncidentSeverity::HIGH) {
        return true;
    }
    
    return false;
}

std::vector<ResponsePlaybook> IncidentResponse::GetApplicablePlaybooks(const Incident& incident) const {
    std::vector<ResponsePlaybook> applicable;
    
    for (const auto& [playbook_id, playbook] : m_playbooks) {
        // Verificar tipo de incidente
        bool type_match = std::find(playbook.applicable_incident_types.begin(),
                                   playbook.applicable_incident_types.end(),
                                   incident.type) != playbook.applicable_incident_types.end();
        
        // Verificar severidad
        bool severity_match = std::find(playbook.applicable_severities.begin(),
                                       playbook.applicable_severities.end(),
                                       incident.severity) != playbook.applicable_severities.end();
        
        if (type_match && severity_match) {
            applicable.push_back(playbook);
        }
    }
    
    // Ordenar por prioridad
    std::sort(applicable.begin(), applicable.end(),
              [](const ResponsePlaybook& a, const ResponsePlaybook& b) {
                  return a.priority < b.priority;
              });
    
    return applicable;
}

bool IncidentResponse::CorrelateWithExistingIncidents(const IncidentEvent& event, std::string& existing_incident_id) const {
    // Buscar incidentes abiertos que puedan estar relacionados
    for (const auto& [incident_id, incident] : m_incidents) {
        if (incident->status == IncidentStatus::CLOSED ||
            incident->status == IncidentStatus::RESOLVED) {
            continue;
        }
        
        // Verificar correlación por tiempo (eventos dentro de 1 hora)
        auto time_diff = std::chrono::duration_cast<std::chrono::minutes>(
            event.timestamp - incident->created_time);
        
        if (std::abs(time_diff.count()) <= 60) {
            // Verificar correlación por indicadores
            for (const auto& indicator : event.indicators) {
                for (const auto& existing_indicator : incident->indicators_of_compromise) {
                    if (indicator == existing_indicator) {
                        existing_incident_id = incident_id;
                        return true;
                    }
                }
            }
            
            // Verificar correlación por activos afectados
            for (const auto& asset : incident->affected_assets) {
                if (event.metadata.count("affected_asset") &&
                    event.metadata.at("affected_asset") == asset) {
                    existing_incident_id = incident_id;
                    return true;
                }
            }
        }
    }
    
    return false;
}

// Métodos de ejecución de acciones específicas
bool IncidentResponse::ExecuteIsolateEndpoint(const std::string& endpoint, const std::map<std::string, std::string>& params) {
    // Implementación simplificada - en un sistema real se integraría con herramientas de gestión de endpoints
    // Por ejemplo, usando APIs de Microsoft Defender, CrowdStrike, etc.
    
    if (endpoint.empty()) {
        return false;
    }
    
    // Simular aislamiento del endpoint
    // En implementación real: llamar a API de EDR/XDR para aislar el endpoint
    
    return true;
}

bool IncidentResponse::ExecuteBlockIP(const std::string& ip_address, const std::map<std::string, std::string>& params) {
    if (ip_address.empty()) {
        return false;
    }
    
    // Implementación simplificada - en un sistema real se integraría con firewall/proxy
    // Por ejemplo, usando APIs de Palo Alto, Fortinet, etc.
    
    return true;
}

bool IncidentResponse::ExecuteBlockDomain(const std::string& domain, const std::map<std::string, std::string>& params) {
    if (domain.empty()) {
        return false;
    }
    
    // Implementación simplificada - en un sistema real se integraría con DNS filtering
    // Por ejemplo, usando APIs de Cisco Umbrella, Cloudflare, etc.
    
    return true;
}

bool IncidentResponse::ExecuteQuarantineFile(const std::string& file_path, const std::map<std::string, std::string>& params) {
    if (file_path.empty()) {
        return false;
    }
    
    try {
        // Mover archivo a cuarentena
        std::string quarantine_path = m_config.evidence_storage_path + "\\quarantine\\" + 
                                     std::to_string(GetCurrentTimestamp()) + "_" + 
                                     std::filesystem::path(file_path).filename().string();
        
        if (!std::filesystem::exists(std::filesystem::path(quarantine_path).parent_path())) {
            std::filesystem::create_directories(std::filesystem::path(quarantine_path).parent_path());
        }
        
        std::filesystem::move(file_path, quarantine_path);
        return true;
    }
    catch (const std::exception& e) {
        return false;
    }
}

bool IncidentResponse::ExecuteKillProcess(const std::string& process_info, const std::map<std::string, std::string>& params) {
    if (process_info.empty()) {
        return false;
    }
    
    // Implementación simplificada - en un sistema real se usaría WMI o APIs del sistema
    // Para terminar procesos específicos
    
    return true;
}

bool IncidentResponse::ExecuteDisableUser(const std::string& username, const std::map<std::string, std::string>& params) {
    if (username.empty()) {
        return false;
    }
    
    // Implementación simplificada - en un sistema real se integraría con Active Directory
    // Para deshabilitar cuentas de usuario
    
    return true;
}

bool IncidentResponse::ExecuteNotifyAdmin(const std::string& message, const std::map<std::string, std::string>& params) {
    // Implementación simplificada - en un sistema real se integraría con sistemas de notificación
    // Como email, SMS, Slack, Teams, etc.
    
    return true;
}

// Métodos de recolección de evidencia
std::string IncidentResponse::CollectProcessDump(const std::string& process_id) {
    std::string dump_path = m_config.evidence_storage_path + "\\process_dumps\\process_" + 
                           process_id + "_" + std::to_string(GetCurrentTimestamp()) + ".dmp";
    
    // Implementación simplificada - en un sistema real se usaría herramientas como ProcDump
    // Para crear dumps de procesos
    
    return dump_path;
}

std::string IncidentResponse::CollectMemoryDump(const std::string& target) {
    std::string dump_path = m_config.evidence_storage_path + "\\memory_dumps\\memory_" + 
                           std::to_string(GetCurrentTimestamp()) + ".dmp";
    
    // Implementación simplificada - en un sistema real se usaría herramientas como WinPmem
    // Para crear dumps de memoria
    
    return dump_path;
}

std::string IncidentResponse::CollectNetworkCapture(int duration_seconds) {
    std::string capture_path = m_config.evidence_storage_path + "\\network_captures\\capture_" + 
                              std::to_string(GetCurrentTimestamp()) + ".pcap";
    
    // Implementación simplificada - en un sistema real se usaría herramientas como Wireshark/tshark
    // Para capturar tráfico de red
    
    return capture_path;
}

std::string IncidentResponse::CollectEventLogs(const std::string& log_name) {
    std::string log_path = m_config.evidence_storage_path + "\\event_logs\\eventlog_" + 
                          std::to_string(GetCurrentTimestamp()) + ".evtx";
    
    // Implementación simplificada - en un sistema real se usaría APIs de Windows Event Log
    // Para exportar logs de eventos
    
    return log_path;
}

std::string IncidentResponse::CollectRegistrySnapshot(const std::string& key_path) {
    std::string snapshot_path = m_config.evidence_storage_path + "\\registry_snapshots\\registry_" + 
                               std::to_string(GetCurrentTimestamp()) + ".reg";
    
    // Implementación simplificada - en un sistema real se usaría APIs del registro de Windows
    // Para exportar claves del registro
    
    return snapshot_path;
}

// Métodos de utilidad
std::string IncidentResponse::GenerateIncidentId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    
    std::stringstream ss;
    ss << "INC-" << std::put_time(std::localtime(&time_t), "%Y%m%d") << "-" << dis(gen);
    return ss.str();
}

std::string IncidentResponse::GenerateEvidenceId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    
    std::stringstream ss;
    ss << "EVD-" << std::put_time(std::localtime(&time_t), "%Y%m%d") << "-" << dis(gen);
    return ss.str();
}

uint64_t IncidentResponse::GetCurrentTimestamp() const {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

bool IncidentResponse::ValidateIncident(const Incident& incident) const {
    return !incident.incident_id.empty() && 
           !incident.title.empty() && 
           !incident.events.empty();
}

void IncidentResponse::CleanupOldIncidents() {
    auto now = std::chrono::system_clock::now();
    auto retention_period = std::chrono::hours(24 * 90); // 90 días
    
    std::vector<std::string> incidents_to_remove;
    
    for (const auto& [incident_id, incident] : m_incidents) {
        if (incident->status == IncidentStatus::CLOSED ||
            incident->status == IncidentStatus::RESOLVED) {
            
            auto age = now - incident->last_updated;
            if (age > retention_period) {
                incidents_to_remove.push_back(incident_id);
            }
        }
    }
    
    for (const auto& incident_id : incidents_to_remove) {
        m_incidents.erase(incident_id);
        m_evidence.erase(incident_id);
    }
}

void IncidentResponse::CleanupOldEvidence() {
    auto now = std::chrono::system_clock::now();
    
    for (auto& [incident_id, evidence_list] : m_evidence) {
        evidence_list.erase(
            std::remove_if(evidence_list.begin(), evidence_list.end(),
                [now, this](const EvidenceItem& evidence) {
                    auto age = now - evidence.collected_time;
                    return age > m_config.evidence_retention_period;
                }),
            evidence_list.end());
    }
}

void IncidentResponse::OptimizeDataStructures() {
    // Optimizar estructuras de datos para mejorar el rendimiento
    // Implementación simplificada
}

// Métodos de conversión de cadenas
std::string IncidentResponse::IncidentSeverityToString(IncidentSeverity severity) const {
    switch (severity) {
        case IncidentSeverity::LOW: return "Low";
        case IncidentSeverity::MEDIUM: return "Medium";
        case IncidentSeverity::HIGH: return "High";
        case IncidentSeverity::CRITICAL: return "Critical";
        case IncidentSeverity::EMERGENCY: return "Emergency";
        default: return "Unknown";
    }
}

std::string IncidentResponse::IncidentTypeToString(IncidentType type) const {
    switch (type) {
        case IncidentType::MALWARE_DETECTION: return "Malware Detection";
        case IncidentType::UNAUTHORIZED_ACCESS: return "Unauthorized Access";
        case IncidentType::DATA_BREACH: return "Data Breach";
        case IncidentType::NETWORK_INTRUSION: return "Network Intrusion";
        case IncidentType::PRIVILEGE_ESCALATION: return "Privilege Escalation";
        case IncidentType::SUSPICIOUS_BEHAVIOR: return "Suspicious Behavior";
        case IncidentType::POLICY_VIOLATION: return "Policy Violation";
        case IncidentType::SYSTEM_COMPROMISE: return "System Compromise";
        case IncidentType::RANSOMWARE: return "Ransomware";
        case IncidentType::APT_ACTIVITY: return "APT Activity";
        case IncidentType::INSIDER_THREAT: return "Insider Threat";
        case IncidentType::DDOS_ATTACK: return "DDoS Attack";
        case IncidentType::PHISHING: return "Phishing";
        case IncidentType::UNKNOWN: return "Unknown";
        default: return "Unknown";
    }
}

std::string IncidentResponse::IncidentStatusToString(IncidentStatus status) const {
    switch (status) {
        case IncidentStatus::NEW: return "New";
        case IncidentStatus::ACKNOWLEDGED: return "Acknowledged";
        case IncidentStatus::IN_PROGRESS: return "In Progress";
        case IncidentStatus::INVESTIGATING: return "Investigating";
        case IncidentStatus::CONTAINED: return "Contained";
        case IncidentStatus::MITIGATED: return "Mitigated";
        case IncidentStatus::RESOLVED: return "Resolved";
        case IncidentStatus::CLOSED: return "Closed";
        case IncidentStatus::FALSE_POSITIVE: return "False Positive";
        default: return "Unknown";
    }
}

std::string IncidentResponse::ResponseActionToString(ResponseAction action) const {
    switch (action) {
        case ResponseAction::ISOLATE_ENDPOINT: return "Isolate Endpoint";
        case ResponseAction::BLOCK_IP: return "Block IP";
        case ResponseAction::BLOCK_DOMAIN: return "Block Domain";
        case ResponseAction::QUARANTINE_FILE: return "Quarantine File";
        case ResponseAction::KILL_PROCESS: return "Kill Process";
        case ResponseAction::DISABLE_USER: return "Disable User";
        case ResponseAction::RESET_PASSWORD: return "Reset Password";
        case ResponseAction::COLLECT_EVIDENCE: return "Collect Evidence";
        case ResponseAction::NOTIFY_ADMIN: return "Notify Admin";
        case ResponseAction::ESCALATE: return "Escalate";
        case ResponseAction::CREATE_TICKET: return "Create Ticket";
        case ResponseAction::BACKUP_SYSTEM: return "Backup System";
        case ResponseAction::ROLLBACK_CHANGES: return "Rollback Changes";
        case ResponseAction::PATCH_SYSTEM: return "Patch System";
        case ResponseAction::CUSTOM_SCRIPT: return "Custom Script";
        default: return "Unknown";
    }
}

std::string IncidentResponse::EvidenceTypeToString(EvidenceType type) const {
    switch (type) {
        case EvidenceType::PROCESS_DUMP: return "Process Dump";
        case EvidenceType::MEMORY_DUMP: return "Memory Dump";
        case EvidenceType::NETWORK_CAPTURE: return "Network Capture";
        case EvidenceType::FILE_SYSTEM_IMAGE: return "File System Image";
        case EvidenceType::REGISTRY_SNAPSHOT: return "Registry Snapshot";
        case EvidenceType::EVENT_LOGS: return "Event Logs";
        case EvidenceType::NETWORK_LOGS: return "Network Logs";
        case EvidenceType::APPLICATION_LOGS: return "Application Logs";
        case EvidenceType::CONFIGURATION_FILES: return "Configuration Files";
        case EvidenceType::VOLATILE_DATA: return "Volatile Data";
        case EvidenceType::TIMELINE_DATA: return "Timeline Data";
        case EvidenceType::HASH_VALUES: return "Hash Values";
        case EvidenceType::DIGITAL_SIGNATURES: return "Digital Signatures";
        default: return "Unknown";
    }
}

std::string IncidentResponse::PlaybookTypeToString(PlaybookType type) const {
    switch (type) {
        case PlaybookType::MALWARE_RESPONSE: return "Malware Response";
        case PlaybookType::BREACH_RESPONSE: return "Breach Response";
        case PlaybookType::RANSOMWARE_RESPONSE: return "Ransomware Response";
        case PlaybookType::APT_RESPONSE: return "APT Response";
        case PlaybookType::INSIDER_THREAT_RESPONSE: return "Insider Threat Response";
        case PlaybookType::DDOS_RESPONSE: return "DDoS Response";
        case PlaybookType::PHISHING_RESPONSE: return "Phishing Response";
        case PlaybookType::GENERIC_RESPONSE: return "Generic Response";
        case PlaybookType::CUSTOM: return "Custom";
        default: return "Unknown";
    }
}

} // namespace IncidentResponse
} // namespace WindowsControl