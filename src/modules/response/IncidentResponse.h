#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <memory>
#include <chrono>
#include <functional>
#include <atomic>
#include <mutex>
#include <thread>
#include <queue>
#include <condition_variable>

namespace WindowsControl {
namespace IncidentResponse {

// Enumeraciones
enum class IncidentType {
    MALWARE_INFECTION,
    DATA_BREACH,
    UNAUTHORIZED_ACCESS,
    DENIAL_OF_SERVICE,
    INSIDER_THREAT,
    PHISHING_ATTACK,
    RANSOMWARE,
    APT_ACTIVITY,
    PRIVILEGE_ESCALATION,
    LATERAL_MOVEMENT,
    DATA_EXFILTRATION,
    SYSTEM_COMPROMISE,
    NETWORK_INTRUSION,
    CREDENTIAL_THEFT,
    SUSPICIOUS_ACTIVITY,
    POLICY_VIOLATION,
    CONFIGURATION_CHANGE,
    PERFORMANCE_ANOMALY,
    SECURITY_ALERT,
    UNKNOWN
};

enum class IncidentSeverity {
    INFO,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

enum class IncidentStatus {
    NEW,
    ASSIGNED,
    IN_PROGRESS,
    INVESTIGATING,
    CONTAINING,
    REMEDIATING,
    RESOLVED,
    CLOSED,
    ESCALATED,
    ON_HOLD
};

enum class ResponseAction {
    ISOLATE_SYSTEM,
    BLOCK_IP,
    BLOCK_DOMAIN,
    KILL_PROCESS,
    DELETE_FILE,
    QUARANTINE_FILE,
    DISABLE_USER,
    RESET_PASSWORD,
    REVOKE_CERTIFICATE,
    UPDATE_FIREWALL,
    PATCH_SYSTEM,
    BACKUP_DATA,
    COLLECT_EVIDENCE,
    NOTIFY_ADMIN,
    ESCALATE_INCIDENT,
    CREATE_SNAPSHOT,
    RESTORE_BACKUP,
    SCAN_SYSTEM,
    MONITOR_ACTIVITY,
    CUSTOM_SCRIPT
};

enum class ActionStatus {
    PENDING,
    RUNNING,
    COMPLETED,
    FAILED,
    CANCELLED,
    TIMEOUT
};

enum class EscalationLevel {
    NONE,
    TEAM_LEAD,
    SECURITY_MANAGER,
    CISO,
    EXECUTIVE,
    EXTERNAL_SUPPORT
};

enum class PlaybookType {
    MALWARE_RESPONSE,
    DATA_BREACH_RESPONSE,
    PHISHING_RESPONSE,
    RANSOMWARE_RESPONSE,
    INSIDER_THREAT_RESPONSE,
    APT_RESPONSE,
    DDOS_RESPONSE,
    GENERIC_RESPONSE,
    CUSTOM
};

enum class EvidenceType {
    SYSTEM_LOGS,
    NETWORK_TRAFFIC,
    MEMORY_DUMP,
    DISK_IMAGE,
    FILE_HASH,
    REGISTRY_SNAPSHOT,
    PROCESS_LIST,
    NETWORK_CONNECTIONS,
    USER_ACTIVITY,
    CONFIGURATION_BACKUP
};

enum class NotificationChannel {
    EMAIL,
    SMS,
    SLACK,
    TEAMS,
    WEBHOOK,
    SYSLOG,
    SNMP,
    CUSTOM
};

// Estructuras de datos
struct IncidentAlert {
    std::string alert_id;
    std::string source_system;
    IncidentType incident_type;
    IncidentSeverity severity;
    std::string title;
    std::string description;
    std::chrono::system_clock::time_point timestamp;
    std::map<std::string, std::string> attributes;
    std::vector<std::string> affected_systems;
    std::vector<std::string> indicators;
    double confidence_score;
    std::string raw_data;
};

struct ResponsePlaybook {
    std::string playbook_id;
    std::string name;
    std::string description;
    PlaybookType type;
    IncidentType target_incident_type;
    IncidentSeverity minimum_severity;
    bool is_enabled;
    bool is_automated;
    std::vector<ResponseAction> actions;
    std::map<std::string, std::string> parameters;
    std::chrono::seconds timeout;
    std::string author;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_modified;
    int execution_count;
    int success_count;
    double success_rate;
};

struct ResponseActionDefinition {
    ResponseAction action_type;
    std::string name;
    std::string description;
    std::vector<std::string> required_parameters;
    std::vector<std::string> optional_parameters;
    std::chrono::seconds default_timeout;
    bool requires_approval;
    bool is_destructive;
    std::string script_path;
    std::string command_template;
};

struct ActionExecution {
    std::string execution_id;
    std::string incident_id;
    ResponseAction action_type;
    ActionStatus status;
    std::map<std::string, std::string> parameters;
    std::chrono::system_clock::time_point start_time;
    std::chrono::system_clock::time_point end_time;
    std::string output;
    std::string error_message;
    int exit_code;
    std::string executed_by;
    bool requires_approval;
    bool is_approved;
    std::string approval_notes;
};

struct Incident {
    std::string incident_id;
    std::string title;
    std::string description;
    IncidentType type;
    IncidentSeverity severity;
    IncidentStatus status;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_updated;
    std::chrono::system_clock::time_point resolved_time;
    std::string assigned_to;
    std::string created_by;
    std::vector<std::string> affected_systems;
    std::vector<std::string> alert_ids;
    std::vector<std::string> evidence_ids;
    std::vector<std::string> action_executions;
    std::vector<std::string> related_incidents;
    std::map<std::string, std::string> attributes;
    std::string resolution_notes;
    std::string lessons_learned;
    EscalationLevel escalation_level;
    double impact_score;
    std::chrono::seconds response_time;
    std::chrono::seconds resolution_time;
};

struct Evidence {
    std::string evidence_id;
    std::string incident_id;
    EvidenceType type;
    std::string description;
    std::string file_path;
    std::string hash;
    size_t size;
    std::chrono::system_clock::time_point collected_time;
    std::string collected_by;
    std::string source_system;
    std::map<std::string, std::string> metadata;
    bool is_encrypted;
    std::string chain_of_custody;
};

struct NotificationRule {
    std::string rule_id;
    std::string name;
    bool is_enabled;
    IncidentType incident_type;
    IncidentSeverity minimum_severity;
    std::vector<NotificationChannel> channels;
    std::vector<std::string> recipients;
    std::string message_template;
    std::chrono::seconds delay;
    bool suppress_duplicates;
    std::chrono::seconds suppression_window;
};

struct EscalationRule {
    std::string rule_id;
    std::string name;
    bool is_enabled;
    IncidentType incident_type;
    IncidentSeverity minimum_severity;
    std::chrono::seconds escalation_timeout;
    EscalationLevel escalation_level;
    std::vector<std::string> escalation_contacts;
    std::string escalation_message;
    bool auto_escalate;
};

struct ResponseMetrics {
    std::chrono::system_clock::time_point period_start;
    std::chrono::system_clock::time_point period_end;
    int total_incidents;
    int resolved_incidents;
    int open_incidents;
    int escalated_incidents;
    std::map<IncidentType, int> incidents_by_type;
    std::map<IncidentSeverity, int> incidents_by_severity;
    std::chrono::seconds average_response_time;
    std::chrono::seconds average_resolution_time;
    double automation_rate;
    double success_rate;
    int total_actions_executed;
    int successful_actions;
    int failed_actions;
};

struct ResponseConfiguration {
    bool enable_automated_response;
    bool enable_manual_approval;
    bool enable_escalation;
    bool enable_notifications;
    std::chrono::seconds incident_timeout;
    std::chrono::seconds action_timeout;
    std::chrono::seconds escalation_timeout;
    int max_concurrent_incidents;
    int max_concurrent_actions;
    std::string evidence_directory;
    std::string playbook_directory;
    std::string log_directory;
    size_t max_evidence_size_mb;
    std::chrono::hours evidence_retention_period;
    bool enable_evidence_encryption;
    std::string encryption_key_path;
    std::vector<std::string> trusted_sources;
    std::vector<std::string> blocked_actions;
    bool enable_sandbox_mode;
    std::string sandbox_environment;
    int worker_thread_count;
    int notification_thread_count;
    size_t incident_queue_size;
    size_t action_queue_size;
};

// Callbacks
using IncidentCallback = std::function<void(const Incident&)>;
using ActionCallback = std::function<void(const ActionExecution&)>;
using EscalationCallback = std::function<void(const Incident&, EscalationLevel)>;
using NotificationCallback = std::function<void(const Incident&, const std::string&)>;
using ApprovalCallback = std::function<bool(const ActionExecution&)>;

// Clase principal
class IncidentResponse {
public:
    IncidentResponse();
    ~IncidentResponse();

    // Gestión del ciclo de vida
    bool Initialize(const ResponseConfiguration& config = ResponseConfiguration{});
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const;

    // Configuración
    void SetConfiguration(const ResponseConfiguration& config);
    ResponseConfiguration GetConfiguration() const;

    // Gestión de incidentes
    std::string CreateIncident(const IncidentAlert& alert);
    std::string CreateIncident(const std::string& title, const std::string& description,
                              IncidentType type, IncidentSeverity severity,
                              const std::vector<std::string>& affected_systems = {});
    bool UpdateIncident(const Incident& incident);
    bool CloseIncident(const std::string& incident_id, const std::string& resolution_notes);
    bool EscalateIncident(const std::string& incident_id, EscalationLevel level, const std::string& reason);
    Incident GetIncident(const std::string& incident_id) const;
    std::vector<Incident> GetAllIncidents() const;
    std::vector<Incident> GetActiveIncidents() const;
    std::vector<Incident> GetIncidentsByType(IncidentType type) const;
    std::vector<Incident> GetIncidentsBySeverity(IncidentSeverity severity) const;
    std::vector<Incident> SearchIncidents(const std::string& query) const;

    // Gestión de playbooks
    bool AddPlaybook(const ResponsePlaybook& playbook);
    bool UpdatePlaybook(const ResponsePlaybook& playbook);
    bool RemovePlaybook(const std::string& playbook_id);
    ResponsePlaybook GetPlaybook(const std::string& playbook_id) const;
    std::vector<ResponsePlaybook> GetAllPlaybooks() const;
    std::vector<ResponsePlaybook> GetPlaybooksForIncident(IncidentType type, IncidentSeverity severity) const;
    bool EnablePlaybook(const std::string& playbook_id, bool enabled);

    // Ejecución de respuesta
    std::string ExecutePlaybook(const std::string& incident_id, const std::string& playbook_id,
                               const std::map<std::string, std::string>& parameters = {});
    std::string ExecuteAction(const std::string& incident_id, ResponseAction action,
                             const std::map<std::string, std::string>& parameters = {});
    bool CancelAction(const std::string& execution_id);
    ActionExecution GetActionExecution(const std::string& execution_id) const;
    std::vector<ActionExecution> GetActionExecutions(const std::string& incident_id) const;
    std::vector<ActionExecution> GetActiveActionExecutions() const;

    // Gestión de acciones
    bool RegisterActionDefinition(const ResponseActionDefinition& definition);
    ResponseActionDefinition GetActionDefinition(ResponseAction action) const;
    std::vector<ResponseActionDefinition> GetAllActionDefinitions() const;

    // Aprobación de acciones
    bool ApproveAction(const std::string& execution_id, const std::string& approval_notes);
    bool RejectAction(const std::string& execution_id, const std::string& rejection_reason);
    std::vector<ActionExecution> GetPendingApprovals() const;

    // Gestión de evidencia
    std::string CollectEvidence(const std::string& incident_id, EvidenceType type,
                               const std::string& source_system, const std::string& description);
    bool AddEvidence(const Evidence& evidence);
    Evidence GetEvidence(const std::string& evidence_id) const;
    std::vector<Evidence> GetEvidenceForIncident(const std::string& incident_id) const;
    bool ExportEvidence(const std::string& evidence_id, const std::string& export_path);

    // Notificaciones y escalación
    bool AddNotificationRule(const NotificationRule& rule);
    bool UpdateNotificationRule(const NotificationRule& rule);
    bool RemoveNotificationRule(const std::string& rule_id);
    std::vector<NotificationRule> GetNotificationRules() const;
    bool AddEscalationRule(const EscalationRule& rule);
    bool UpdateEscalationRule(const EscalationRule& rule);
    bool RemoveEscalationRule(const std::string& rule_id);
    std::vector<EscalationRule> GetEscalationRules() const;

    // Métricas y reportes
    ResponseMetrics GetMetrics(std::chrono::system_clock::time_point start_time,
                              std::chrono::system_clock::time_point end_time) const;
    std::string GenerateReport(const std::string& incident_id) const;
    std::string GenerateSummaryReport(std::chrono::system_clock::time_point start_time,
                                     std::chrono::system_clock::time_point end_time) const;

    // Callbacks
    void SetIncidentCallback(IncidentCallback callback);
    void SetActionCallback(ActionCallback callback);
    void SetEscalationCallback(EscalationCallback callback);
    void SetNotificationCallback(NotificationCallback callback);
    void SetApprovalCallback(ApprovalCallback callback);

    // Búsqueda y filtrado
    std::vector<Incident> FilterIncidents(const std::function<bool(const Incident&)>& filter) const;
    std::vector<ActionExecution> FilterActionExecutions(const std::function<bool(const ActionExecution&)>& filter) const;

    // Exportación/Importación
    bool ExportIncidents(const std::string& file_path, const std::vector<std::string>& incident_ids = {}) const;
    bool ImportIncidents(const std::string& file_path);
    bool ExportPlaybooks(const std::string& file_path) const;
    bool ImportPlaybooks(const std::string& file_path);

private:
    // Estado interno
    std::atomic<bool> m_running;
    std::atomic<bool> m_processing;
    mutable std::mutex m_mutex;
    std::condition_variable m_cv;

    // Configuración
    ResponseConfiguration m_config;

    // Almacenamiento de datos
    std::unordered_map<std::string, Incident> m_incidents;
    std::unordered_map<std::string, ResponsePlaybook> m_playbooks;
    std::unordered_map<std::string, ActionExecution> m_action_executions;
    std::unordered_map<std::string, Evidence> m_evidence;
    std::unordered_map<ResponseAction, ResponseActionDefinition> m_action_definitions;
    std::vector<NotificationRule> m_notification_rules;
    std::vector<EscalationRule> m_escalation_rules;

    // Colas de procesamiento
    std::queue<IncidentAlert> m_alert_queue;
    std::queue<std::string> m_incident_queue;
    std::queue<std::string> m_action_queue;
    std::queue<std::string> m_notification_queue;

    // Gestión de hilos
    std::vector<std::thread> m_worker_threads;
    std::vector<std::thread> m_notification_threads;

    // Callbacks
    IncidentCallback m_incident_callback;
    ActionCallback m_action_callback;
    EscalationCallback m_escalation_callback;
    NotificationCallback m_notification_callback;
    ApprovalCallback m_approval_callback;

    // Métodos internos de inicialización
    bool InitializeDirectories();
    bool LoadExistingData();
    bool InitializeActionDefinitions();
    bool LoadPlaybooks();
    bool LoadNotificationRules();
    bool LoadEscalationRules();

    // Hilos de trabajo
    void AlertProcessingThread();
    void IncidentProcessingThread();
    void ActionExecutionThread();
    void NotificationThread();
    void EscalationThread();
    void MetricsCollectionThread();
    void CleanupThread();

    // Procesamiento de alertas e incidentes
    void ProcessAlert(const IncidentAlert& alert);
    void ProcessIncident(const std::string& incident_id);
    void AutomatedResponse(const std::string& incident_id);
    bool ShouldAutoRespond(const Incident& incident) const;
    std::vector<std::string> SelectPlaybooks(const Incident& incident) const;

    // Ejecución de acciones
    void ExecuteActionInternal(const std::string& execution_id);
    bool ExecuteSystemAction(const ActionExecution& execution);
    bool ExecuteNetworkAction(const ActionExecution& execution);
    bool ExecuteFileAction(const ActionExecution& execution);
    bool ExecuteUserAction(const ActionExecution& execution);
    bool ExecuteCustomAction(const ActionExecution& execution);

    // Acciones específicas
    bool IsolateSystem(const std::map<std::string, std::string>& parameters);
    bool BlockIP(const std::map<std::string, std::string>& parameters);
    bool BlockDomain(const std::map<std::string, std::string>& parameters);
    bool KillProcess(const std::map<std::string, std::string>& parameters);
    bool DeleteFile(const std::map<std::string, std::string>& parameters);
    bool QuarantineFile(const std::map<std::string, std::string>& parameters);
    bool DisableUser(const std::map<std::string, std::string>& parameters);
    bool ResetPassword(const std::map<std::string, std::string>& parameters);
    bool UpdateFirewall(const std::map<std::string, std::string>& parameters);
    bool CollectEvidenceAction(const std::map<std::string, std::string>& parameters);

    // Notificaciones y escalación
    void ProcessNotifications(const std::string& incident_id);
    void ProcessEscalation(const std::string& incident_id);
    void SendNotification(const Incident& incident, const NotificationRule& rule);
    void EscalateIncidentInternal(const std::string& incident_id, const EscalationRule& rule);

    // Recolección de evidencia
    bool CollectSystemLogs(const std::string& incident_id, const std::string& system);
    bool CollectNetworkTraffic(const std::string& incident_id, const std::string& system);
    bool CollectMemoryDump(const std::string& incident_id, const std::string& system);
    bool CollectDiskImage(const std::string& incident_id, const std::string& system);
    bool CollectRegistrySnapshot(const std::string& incident_id, const std::string& system);

    // Análisis y correlación
    void AnalyzeIncident(const std::string& incident_id);
    void CorrelateIncidents();
    double CalculateImpactScore(const Incident& incident) const;
    IncidentSeverity CalculateSeverity(const Incident& incident) const;

    // Gestión de datos
    void CleanupOldData();
    void ArchiveResolvedIncidents();
    void CompressEvidence();

    // Utilidades
    std::string GenerateIncidentId();
    std::string GenerateExecutionId();
    std::string GenerateEvidenceId();
    bool ValidateIncident(const Incident& incident) const;
    bool ValidatePlaybook(const ResponsePlaybook& playbook) const;
    bool ValidateAction(const ActionExecution& execution) const;
    std::chrono::system_clock::time_point GetCurrentTime() const;

    // Conversión de enumeraciones
    std::string IncidentTypeToString(IncidentType type) const;
    std::string IncidentSeverityToString(IncidentSeverity severity) const;
    std::string IncidentStatusToString(IncidentStatus status) const;
    std::string ResponseActionToString(ResponseAction action) const;
    std::string ActionStatusToString(ActionStatus status) const;
    std::string EscalationLevelToString(EscalationLevel level) const;
    std::string PlaybookTypeToString(PlaybookType type) const;
    std::string EvidenceTypeToString(EvidenceType type) const;
    std::string NotificationChannelToString(NotificationChannel channel) const;

    // Clases auxiliares
    class PlaybookEngine;
    class ActionExecutor;
    class EvidenceCollector;
    class NotificationManager;
    class EscalationManager;
    class MetricsCollector;
    class ReportGenerator;

    std::unique_ptr<PlaybookEngine> m_playbook_engine;
    std::unique_ptr<ActionExecutor> m_action_executor;
    std::unique_ptr<EvidenceCollector> m_evidence_collector;
    std::unique_ptr<NotificationManager> m_notification_manager;
    std::unique_ptr<EscalationManager> m_escalation_manager;
    std::unique_ptr<MetricsCollector> m_metrics_collector;
    std::unique_ptr<ReportGenerator> m_report_generator;
};

} // namespace IncidentResponse
} // namespace WindowsControl