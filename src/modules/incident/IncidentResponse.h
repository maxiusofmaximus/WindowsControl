#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <memory>
#include <functional>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <atomic>
#include <chrono>
#include <fstream>
#include <json/json.h>

namespace WindowsControl {
namespace IncidentResponse {

// Enumeraciones para clasificación de incidentes
enum class IncidentSeverity {
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4,
    EMERGENCY = 5
};

enum class IncidentType {
    MALWARE_DETECTION,
    UNAUTHORIZED_ACCESS,
    DATA_BREACH,
    NETWORK_INTRUSION,
    PRIVILEGE_ESCALATION,
    SUSPICIOUS_BEHAVIOR,
    POLICY_VIOLATION,
    SYSTEM_COMPROMISE,
    RANSOMWARE,
    APT_ACTIVITY,
    INSIDER_THREAT,
    DDOS_ATTACK,
    PHISHING,
    UNKNOWN
};

enum class IncidentStatus {
    NEW,
    ACKNOWLEDGED,
    IN_PROGRESS,
    INVESTIGATING,
    CONTAINED,
    MITIGATED,
    RESOLVED,
    CLOSED,
    FALSE_POSITIVE
};

enum class ResponseAction {
    ISOLATE_ENDPOINT,
    BLOCK_IP,
    BLOCK_DOMAIN,
    QUARANTINE_FILE,
    KILL_PROCESS,
    DISABLE_USER,
    RESET_PASSWORD,
    COLLECT_EVIDENCE,
    NOTIFY_ADMIN,
    ESCALATE,
    CREATE_TICKET,
    BACKUP_SYSTEM,
    ROLLBACK_CHANGES,
    PATCH_SYSTEM,
    CUSTOM_SCRIPT
};

enum class EvidenceType {
    PROCESS_DUMP,
    MEMORY_DUMP,
    NETWORK_CAPTURE,
    FILE_SYSTEM_IMAGE,
    REGISTRY_SNAPSHOT,
    EVENT_LOGS,
    NETWORK_LOGS,
    APPLICATION_LOGS,
    CONFIGURATION_FILES,
    VOLATILE_DATA,
    TIMELINE_DATA,
    HASH_VALUES,
    DIGITAL_SIGNATURES
};

enum class PlaybookType {
    MALWARE_RESPONSE,
    BREACH_RESPONSE,
    RANSOMWARE_RESPONSE,
    APT_RESPONSE,
    INSIDER_THREAT_RESPONSE,
    DDOS_RESPONSE,
    PHISHING_RESPONSE,
    GENERIC_RESPONSE,
    CUSTOM
};

// Estructuras de datos
struct IncidentEvent {
    std::string event_id;
    std::chrono::system_clock::time_point timestamp;
    std::string source_module;
    std::string event_type;
    std::string description;
    std::map<std::string, std::string> metadata;
    IncidentSeverity severity;
    double confidence_score;
    std::vector<std::string> indicators;
    std::string raw_data;
};

struct Incident {
    std::string incident_id;
    IncidentType type;
    IncidentSeverity severity;
    IncidentStatus status;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_updated;
    std::string title;
    std::string description;
    std::vector<IncidentEvent> events;
    std::vector<std::string> affected_assets;
    std::vector<std::string> indicators_of_compromise;
    std::map<std::string, std::string> metadata;
    std::string assigned_analyst;
    std::vector<std::string> response_actions_taken;
    std::vector<std::string> evidence_collected;
    double risk_score;
    std::string playbook_used;
    std::string resolution_notes;
};

struct ResponsePlaybook {
    std::string playbook_id;
    std::string name;
    PlaybookType type;
    std::string description;
    std::vector<IncidentType> applicable_incident_types;
    std::vector<IncidentSeverity> applicable_severities;
    std::vector<ResponseAction> automated_actions;
    std::vector<std::string> manual_steps;
    std::map<std::string, std::string> action_parameters;
    bool auto_execute;
    int priority;
    std::chrono::minutes max_execution_time;
    std::vector<std::string> prerequisites;
    std::vector<std::string> success_criteria;
};

struct ResponseRule {
    std::string rule_id;
    std::string name;
    std::string condition;
    std::vector<ResponseAction> actions;
    std::map<std::string, std::string> parameters;
    bool enabled;
    int priority;
    std::chrono::minutes cooldown_period;
    std::chrono::system_clock::time_point last_triggered;
    int trigger_count;
};

struct EvidenceItem {
    std::string evidence_id;
    EvidenceType type;
    std::string file_path;
    std::string hash;
    size_t size;
    std::chrono::system_clock::time_point collected_time;
    std::string collector;
    std::string description;
    std::map<std::string, std::string> metadata;
    bool chain_of_custody_maintained;
};

struct ResponseMetrics {
    uint64_t total_incidents;
    uint64_t incidents_by_severity[5];
    uint64_t incidents_by_type[14];
    uint64_t incidents_by_status[9];
    uint64_t automated_responses;
    uint64_t manual_responses;
    uint64_t false_positives;
    double average_response_time;
    double average_resolution_time;
    uint64_t evidence_items_collected;
    uint64_t playbooks_executed;
    std::chrono::system_clock::time_point last_reset;
};

struct IncidentResponseConfig {
    bool auto_response_enabled;
    bool evidence_collection_enabled;
    bool notification_enabled;
    std::vector<std::string> notification_channels;
    std::chrono::minutes incident_timeout;
    std::chrono::minutes evidence_retention_period;
    std::string evidence_storage_path;
    bool encrypt_evidence;
    bool compress_evidence;
    int max_concurrent_responses;
    int max_evidence_size_mb;
    std::vector<std::string> trusted_analysts;
    std::map<IncidentSeverity, std::chrono::minutes> escalation_timeouts;
    std::map<std::string, std::string> integration_endpoints;
    bool enable_machine_learning;
    double ml_confidence_threshold;
    std::string output_format;
};

// Clase principal del sistema de respuesta a incidentes
class IncidentResponse {
public:
    // Constructor y destructor
    IncidentResponse();
    ~IncidentResponse();

    // Gestión del ciclo de vida
    bool Initialize();
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const;

    // Configuración
    bool SetConfiguration(const IncidentResponseConfig& config);
    IncidentResponseConfig GetConfiguration() const;
    bool LoadConfigurationFromFile(const std::string& config_file);
    bool SaveConfigurationToFile(const std::string& config_file) const;

    // Gestión de incidentes
    std::string CreateIncident(const IncidentEvent& initial_event);
    bool UpdateIncident(const std::string& incident_id, const Incident& incident);
    bool AddEventToIncident(const std::string& incident_id, const IncidentEvent& event);
    bool SetIncidentStatus(const std::string& incident_id, IncidentStatus status);
    bool AssignIncident(const std::string& incident_id, const std::string& analyst);
    std::vector<Incident> GetIncidents(IncidentStatus status = IncidentStatus::NEW) const;
    std::shared_ptr<Incident> GetIncident(const std::string& incident_id) const;
    bool CloseIncident(const std::string& incident_id, const std::string& resolution_notes);

    // Procesamiento de eventos
    bool ProcessEvent(const IncidentEvent& event);
    bool ProcessEvents(const std::vector<IncidentEvent>& events);
    std::string CorrelateEvents(const std::vector<IncidentEvent>& events);

    // Gestión de playbooks
    bool AddPlaybook(const ResponsePlaybook& playbook);
    bool RemovePlaybook(const std::string& playbook_id);
    bool UpdatePlaybook(const std::string& playbook_id, const ResponsePlaybook& playbook);
    std::vector<ResponsePlaybook> GetPlaybooks() const;
    std::shared_ptr<ResponsePlaybook> GetPlaybook(const std::string& playbook_id) const;
    std::vector<ResponsePlaybook> GetApplicablePlaybooks(const Incident& incident) const;

    // Gestión de reglas de respuesta
    bool AddResponseRule(const ResponseRule& rule);
    bool RemoveResponseRule(const std::string& rule_id);
    bool UpdateResponseRule(const std::string& rule_id, const ResponseRule& rule);
    bool EnableResponseRule(const std::string& rule_id, bool enabled);
    std::vector<ResponseRule> GetResponseRules() const;

    // Ejecución de respuestas
    bool ExecuteResponse(const std::string& incident_id, const std::string& playbook_id);
    bool ExecuteAction(const std::string& incident_id, ResponseAction action, 
                      const std::map<std::string, std::string>& parameters = {});
    bool ExecuteCustomScript(const std::string& incident_id, const std::string& script_path,
                           const std::map<std::string, std::string>& parameters = {});

    // Recolección de evidencia
    std::string CollectEvidence(const std::string& incident_id, EvidenceType type,
                               const std::string& source_path = "");
    bool AddEvidence(const std::string& incident_id, const EvidenceItem& evidence);
    std::vector<EvidenceItem> GetEvidence(const std::string& incident_id) const;
    bool ExportEvidence(const std::string& incident_id, const std::string& export_path) const;

    // Análisis y clasificación
    IncidentSeverity ClassifyIncident(const Incident& incident) const;
    IncidentType DetermineIncidentType(const std::vector<IncidentEvent>& events) const;
    double CalculateRiskScore(const Incident& incident) const;
    std::vector<std::string> ExtractIndicators(const Incident& incident) const;

    // Monitoreo en tiempo real
    bool StartRealTimeMonitoring();
    bool StopRealTimeMonitoring();
    bool IsMonitoringActive() const;

    // Estadísticas y métricas
    ResponseMetrics GetMetrics() const;
    void ResetMetrics();
    std::map<std::string, double> GetPerformanceMetrics() const;
    Json::Value GenerateReport(const std::chrono::system_clock::time_point& start_time,
                              const std::chrono::system_clock::time_point& end_time) const;

    // Integración con otros módulos
    bool IntegrateWithThreatHunting(void* threat_hunting_module);
    bool IntegrateWithAdvancedAnalysis(void* advanced_analysis_module);
    bool IntegrateWithML(void* ml_module);
    bool IntegrateWithCompliance(void* compliance_module);

    // Callbacks y notificaciones
    using IncidentCallback = std::function<void(const Incident&)>;
    using ResponseCallback = std::function<void(const std::string&, ResponseAction, bool)>;
    using EvidenceCallback = std::function<void(const std::string&, const EvidenceItem&)>;

    void SetIncidentCallback(IncidentCallback callback);
    void SetResponseCallback(ResponseCallback callback);
    void SetEvidenceCallback(EvidenceCallback callback);

    // Exportación e importación
    bool ExportIncidents(const std::string& file_path, const std::string& format = "json") const;
    bool ImportIncidents(const std::string& file_path);
    bool ExportPlaybooks(const std::string& file_path) const;
    bool ImportPlaybooks(const std::string& file_path);

private:
    // Estado interno
    std::atomic<bool> m_running;
    std::atomic<bool> m_monitoring_active;
    mutable std::mutex m_mutex;
    
    // Configuración
    IncidentResponseConfig m_config;
    
    // Almacenamiento de datos
    std::unordered_map<std::string, std::shared_ptr<Incident>> m_incidents;
    std::unordered_map<std::string, ResponsePlaybook> m_playbooks;
    std::unordered_map<std::string, ResponseRule> m_response_rules;
    std::unordered_map<std::string, std::vector<EvidenceItem>> m_evidence;
    
    // Gestión de hilos
    std::vector<std::thread> m_worker_threads;
    std::condition_variable m_cv;
    
    // Colas de procesamiento
    std::queue<IncidentEvent> m_event_queue;
    std::queue<std::string> m_response_queue;
    std::queue<std::pair<std::string, EvidenceType>> m_evidence_queue;
    
    // Estadísticas
    ResponseMetrics m_metrics;
    mutable std::mutex m_metrics_mutex;
    
    // Callbacks
    IncidentCallback m_incident_callback;
    ResponseCallback m_response_callback;
    EvidenceCallback m_evidence_callback;
    
    // Integración con otros módulos
    void* m_threat_hunting_module;
    void* m_advanced_analysis_module;
    void* m_ml_module;
    void* m_compliance_module;
    
    // Métodos internos
    void LoadDefaultPlaybooks();
    void LoadDefaultRules();
    void InitializeEvidenceStorage();
    
    // Métodos de hilos
    void EventProcessingThread();
    void ResponseExecutionThread();
    void EvidenceCollectionThread();
    void MonitoringThread();
    void CleanupThread();
    
    // Métodos de análisis
    bool EvaluateResponseRule(const ResponseRule& rule, const Incident& incident) const;
    std::vector<ResponseAction> DetermineAutomaticActions(const Incident& incident) const;
    bool CorrelateWithExistingIncidents(const IncidentEvent& event, std::string& existing_incident_id) const;
    
    // Métodos de ejecución de acciones
    bool ExecuteIsolateEndpoint(const std::string& endpoint, const std::map<std::string, std::string>& params);
    bool ExecuteBlockIP(const std::string& ip_address, const std::map<std::string, std::string>& params);
    bool ExecuteBlockDomain(const std::string& domain, const std::map<std::string, std::string>& params);
    bool ExecuteQuarantineFile(const std::string& file_path, const std::map<std::string, std::string>& params);
    bool ExecuteKillProcess(const std::string& process_info, const std::map<std::string, std::string>& params);
    bool ExecuteDisableUser(const std::string& username, const std::map<std::string, std::string>& params);
    bool ExecuteNotifyAdmin(const std::string& message, const std::map<std::string, std::string>& params);
    
    // Métodos de recolección de evidencia
    std::string CollectProcessDump(const std::string& process_id);
    std::string CollectMemoryDump(const std::string& target = "");
    std::string CollectNetworkCapture(int duration_seconds = 300);
    std::string CollectEventLogs(const std::string& log_name = "");
    std::string CollectRegistrySnapshot(const std::string& key_path = "");
    
    // Utilidades
    std::string GenerateIncidentId();
    std::string GenerateEvidenceId();
    uint64_t GetCurrentTimestamp() const;
    bool ValidateIncident(const Incident& incident) const;
    bool ValidatePlaybook(const ResponsePlaybook& playbook) const;
    void CleanupOldIncidents();
    void CleanupOldEvidence();
    void OptimizeDataStructures();
    
    // Conversión de cadenas
    std::string IncidentSeverityToString(IncidentSeverity severity) const;
    std::string IncidentTypeToString(IncidentType type) const;
    std::string IncidentStatusToString(IncidentStatus status) const;
    std::string ResponseActionToString(ResponseAction action) const;
    std::string EvidenceTypeToString(EvidenceType type) const;
    std::string PlaybookTypeToString(PlaybookType type) const;
};

} // namespace IncidentResponse
} // namespace WindowsControl