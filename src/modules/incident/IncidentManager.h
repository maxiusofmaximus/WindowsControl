/*
 * WindowsControl Security Suite - Incident Management Header
 * Advanced incident detection, response automation, and escalation management
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <memory>
#include <thread>
#include <mutex>
#include <atomic>
#include <queue>
#include <functional>
#include <chrono>
#include <regex>

namespace WindowsControl {

// Forward declarations
class SecurityEvent;
class ThreatIntelligence;

// Enumerations
enum class IncidentSeverity {
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4,
    EMERGENCY = 5
};

enum class IncidentStatus {
    NEW,
    ASSIGNED,
    IN_PROGRESS,
    INVESTIGATING,
    CONTAINED,
    RESOLVED,
    CLOSED,
    ESCALATED
};

enum class IncidentCategory {
    MALWARE_INFECTION,
    DATA_BREACH,
    UNAUTHORIZED_ACCESS,
    DENIAL_OF_SERVICE,
    PHISHING_ATTACK,
    INSIDER_THREAT,
    SYSTEM_COMPROMISE,
    NETWORK_INTRUSION,
    RANSOMWARE,
    APT_ACTIVITY,
    POLICY_VIOLATION,
    SUSPICIOUS_ACTIVITY,
    UNKNOWN
};

enum class ResponseAction {
    NONE,
    LOG_ONLY,
    ALERT,
    QUARANTINE_FILE,
    BLOCK_PROCESS,
    ISOLATE_SYSTEM,
    DISABLE_ACCOUNT,
    BLOCK_IP,
    KILL_PROCESS,
    SHUTDOWN_SYSTEM,
    NOTIFY_ADMIN,
    ESCALATE,
    CUSTOM_SCRIPT
};

enum class EscalationLevel {
    LEVEL_1 = 1,  // Automated response
    LEVEL_2 = 2,  // SOC analyst
    LEVEL_3 = 3,  // Senior analyst
    LEVEL_4 = 4,  // Security manager
    LEVEL_5 = 5   // CISO/Executive
};

enum class IncidentSource {
    ANTIVIRUS,
    FIREWALL,
    IDS_IPS,
    BEHAVIORAL_ANALYSIS,
    USER_REPORT,
    AUTOMATED_SCAN,
    THREAT_HUNTING,
    EXTERNAL_FEED,
    SIEM_CORRELATION,
    MANUAL_CREATION
};

enum class NotificationMethod {
    EMAIL,
    SMS,
    SLACK,
    TEAMS,
    WEBHOOK,
    SYSLOG,
    SNMP_TRAP,
    PUSH_NOTIFICATION
};

enum class PlaybookType {
    MALWARE_RESPONSE,
    DATA_BREACH_RESPONSE,
    PHISHING_RESPONSE,
    RANSOMWARE_RESPONSE,
    INSIDER_THREAT_RESPONSE,
    NETWORK_INTRUSION_RESPONSE,
    CUSTOM
};

// Structures
struct IncidentArtifact {
    std::string artifact_id;
    std::string artifact_type;  // file, ip, domain, hash, etc.
    std::string value;
    std::string description;
    bool is_ioc;  // Indicator of Compromise
    uint64_t created_time;
    std::map<std::string, std::string> metadata;
};

struct ResponseRule {
    std::string rule_id;
    std::string name;
    std::string description;
    IncidentCategory category;
    IncidentSeverity min_severity;
    std::vector<ResponseAction> actions;
    std::map<std::string, std::string> action_parameters;
    bool enabled;
    int priority;
    uint64_t created_time;
    uint64_t last_modified;
};

struct EscalationRule {
    std::string rule_id;
    std::string name;
    IncidentSeverity severity_threshold;
    std::chrono::minutes time_threshold;
    EscalationLevel target_level;
    std::vector<std::string> notification_contacts;
    std::vector<NotificationMethod> notification_methods;
    bool auto_escalate;
    bool enabled;
};

struct NotificationConfig {
    std::string config_id;
    NotificationMethod method;
    std::string endpoint;  // email, phone, webhook URL, etc.
    std::map<std::string, std::string> parameters;
    bool enabled;
    std::vector<IncidentSeverity> severity_filter;
    std::vector<IncidentCategory> category_filter;
};

struct PlaybookStep {
    std::string step_id;
    std::string name;
    std::string description;
    ResponseAction action;
    std::map<std::string, std::string> parameters;
    bool is_manual;
    bool is_conditional;
    std::string condition_expression;
    std::chrono::minutes timeout;
    std::vector<std::string> next_steps;
};

struct IncidentPlaybook {
    std::string playbook_id;
    std::string name;
    std::string description;
    PlaybookType type;
    std::vector<IncidentCategory> applicable_categories;
    std::vector<IncidentSeverity> applicable_severities;
    std::vector<PlaybookStep> steps;
    bool enabled;
    uint64_t created_time;
    uint64_t last_modified;
    std::string created_by;
};

struct IncidentTimeline {
    std::string event_id;
    uint64_t timestamp;
    std::string event_type;
    std::string description;
    std::string actor;  // system, user, automated
    std::map<std::string, std::string> details;
};

struct IncidentMetrics {
    std::chrono::minutes detection_time;
    std::chrono::minutes response_time;
    std::chrono::minutes containment_time;
    std::chrono::minutes resolution_time;
    int escalation_count;
    int false_positive_count;
    double severity_score;
};

struct Incident {
    std::string incident_id;
    std::string title;
    std::string description;
    IncidentCategory category;
    IncidentSeverity severity;
    IncidentStatus status;
    IncidentSource source;
    
    uint64_t created_time;
    uint64_t updated_time;
    uint64_t closed_time;
    
    std::string assigned_to;
    std::string created_by;
    std::string closed_by;
    
    std::vector<IncidentArtifact> artifacts;
    std::vector<IncidentTimeline> timeline;
    std::map<std::string, std::string> custom_fields;
    
    // Response tracking
    std::vector<std::string> executed_actions;
    std::string active_playbook_id;
    std::string current_step_id;
    
    // Escalation tracking
    EscalationLevel current_escalation_level;
    std::vector<std::string> escalation_history;
    
    // Metrics
    IncidentMetrics metrics;
    
    // Related incidents
    std::vector<std::string> related_incident_ids;
    std::string parent_incident_id;
    std::vector<std::string> child_incident_ids;
};

struct IncidentStatistics {
    uint64_t total_incidents;
    uint64_t open_incidents;
    uint64_t closed_incidents;
    uint64_t escalated_incidents;
    
    uint64_t incidents_by_severity[5];  // LOW to EMERGENCY
    uint64_t incidents_by_category[13]; // All categories
    
    double average_detection_time_minutes;
    double average_response_time_minutes;
    double average_resolution_time_minutes;
    
    uint64_t automated_responses;
    uint64_t manual_responses;
    uint64_t false_positives;
    
    uint64_t notifications_sent;
    uint64_t escalations_triggered;
    
    uint64_t last_update_time;
};

// Callback types
using IncidentCallback = std::function<void(const Incident&)>;
using ResponseCallback = std::function<bool(const Incident&, ResponseAction, const std::map<std::string, std::string>&)>;
using EscalationCallback = std::function<void(const Incident&, EscalationLevel)>;

class IncidentManager {
public:
    IncidentManager();
    ~IncidentManager();

    // Core lifecycle
    bool Initialize();
    bool Start();
    bool Stop();
    void Shutdown();

    // Incident management
    std::string CreateIncident(const std::string& title, const std::string& description,
                              IncidentCategory category, IncidentSeverity severity,
                              IncidentSource source = IncidentSource::MANUAL_CREATION);
    bool UpdateIncident(const std::string& incident_id, const Incident& updated_incident);
    bool CloseIncident(const std::string& incident_id, const std::string& resolution_notes);
    bool DeleteIncident(const std::string& incident_id);
    
    Incident GetIncident(const std::string& incident_id) const;
    std::vector<Incident> GetIncidents(IncidentStatus status = IncidentStatus::NEW) const;
    std::vector<Incident> SearchIncidents(const std::string& query) const;
    
    // Incident artifacts
    bool AddArtifact(const std::string& incident_id, const IncidentArtifact& artifact);
    bool RemoveArtifact(const std::string& incident_id, const std::string& artifact_id);
    std::vector<IncidentArtifact> GetArtifacts(const std::string& incident_id) const;
    
    // Timeline management
    bool AddTimelineEvent(const std::string& incident_id, const std::string& event_type,
                         const std::string& description, const std::string& actor = "system");
    std::vector<IncidentTimeline> GetTimeline(const std::string& incident_id) const;
    
    // Response automation
    bool ExecuteResponse(const std::string& incident_id, ResponseAction action,
                        const std::map<std::string, std::string>& parameters = {});
    bool ExecutePlaybook(const std::string& incident_id, const std::string& playbook_id);
    bool StopPlaybook(const std::string& incident_id);
    
    // Response rules
    bool AddResponseRule(const ResponseRule& rule);
    bool UpdateResponseRule(const std::string& rule_id, const ResponseRule& rule);
    bool DeleteResponseRule(const std::string& rule_id);
    bool EnableResponseRule(const std::string& rule_id, bool enabled);
    std::vector<ResponseRule> GetResponseRules() const;
    
    // Playbook management
    bool AddPlaybook(const IncidentPlaybook& playbook);
    bool UpdatePlaybook(const std::string& playbook_id, const IncidentPlaybook& playbook);
    bool DeletePlaybook(const std::string& playbook_id);
    bool EnablePlaybook(const std::string& playbook_id, bool enabled);
    std::vector<IncidentPlaybook> GetPlaybooks() const;
    IncidentPlaybook GetPlaybook(const std::string& playbook_id) const;
    
    // Escalation management
    bool AddEscalationRule(const EscalationRule& rule);
    bool UpdateEscalationRule(const std::string& rule_id, const EscalationRule& rule);
    bool DeleteEscalationRule(const std::string& rule_id);
    bool EnableEscalationRule(const std::string& rule_id, bool enabled);
    std::vector<EscalationRule> GetEscalationRules() const;
    
    bool EscalateIncident(const std::string& incident_id, EscalationLevel target_level,
                         const std::string& reason = "");
    bool AssignIncident(const std::string& incident_id, const std::string& assignee);
    
    // Notification management
    bool AddNotificationConfig(const NotificationConfig& config);
    bool UpdateNotificationConfig(const std::string& config_id, const NotificationConfig& config);
    bool DeleteNotificationConfig(const std::string& config_id);
    bool EnableNotificationConfig(const std::string& config_id, bool enabled);
    std::vector<NotificationConfig> GetNotificationConfigs() const;
    
    bool SendNotification(const std::string& incident_id, const std::string& message,
                         NotificationMethod method = NotificationMethod::EMAIL);
    
    // Integration and correlation
    bool CorrelateIncidents(const std::string& primary_incident_id,
                           const std::vector<std::string>& related_incident_ids);
    std::vector<std::string> FindRelatedIncidents(const std::string& incident_id) const;
    bool MergeIncidents(const std::string& primary_incident_id,
                       const std::vector<std::string>& incident_ids_to_merge);
    
    // Threat intelligence integration
    bool EnrichIncidentWithThreatIntel(const std::string& incident_id);
    bool UpdateThreatIntelligence(const std::vector<IncidentArtifact>& iocs);
    
    // Reporting and analytics
    IncidentStatistics GetStatistics() const;
    std::vector<Incident> GetIncidentsByTimeRange(uint64_t start_time, uint64_t end_time) const;
    std::map<IncidentCategory, int> GetIncidentTrends(int days = 30) const;
    std::vector<std::string> GenerateReport(const std::string& report_type,
                                           const std::map<std::string, std::string>& parameters = {}) const;
    
    // Configuration
    bool SetConfiguration(const std::string& key, const std::string& value);
    std::string GetConfiguration(const std::string& key) const;
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file) const;
    
    // Callbacks
    void SetIncidentCallback(IncidentCallback callback);
    void SetResponseCallback(ResponseCallback callback);
    void SetEscalationCallback(EscalationCallback callback);
    
    // Real-time monitoring
    bool StartRealTimeMonitoring();
    bool StopRealTimeMonitoring();
    bool IsMonitoringActive() const;
    
    // Cache management
    void ClearCache();
    void RefreshCache();
    
    // Utility methods
    static std::string SeverityToString(IncidentSeverity severity);
    static std::string StatusToString(IncidentStatus status);
    static std::string CategoryToString(IncidentCategory category);
    static IncidentSeverity StringToSeverity(const std::string& severity);
    static IncidentStatus StringToStatus(const std::string& status);
    static IncidentCategory StringToCategory(const std::string& category);

private:
    // Internal state
    std::atomic<bool> m_initialized;
    std::atomic<bool> m_running;
    std::atomic<bool> m_shutdown_requested;
    
    // Thread safety
    mutable std::mutex m_mutex;
    mutable std::mutex m_incidents_mutex;
    mutable std::mutex m_rules_mutex;
    mutable std::mutex m_playbooks_mutex;
    mutable std::mutex m_notifications_mutex;
    mutable std::mutex m_statistics_mutex;
    
    // Data storage
    std::unordered_map<std::string, Incident> m_incidents;
    std::vector<ResponseRule> m_response_rules;
    std::vector<EscalationRule> m_escalation_rules;
    std::unordered_map<std::string, IncidentPlaybook> m_playbooks;
    std::vector<NotificationConfig> m_notification_configs;
    
    // Configuration
    std::map<std::string, std::string> m_configuration;
    
    // Statistics
    IncidentStatistics m_statistics;
    
    // Threading
    std::vector<std::thread> m_worker_threads;
    std::thread m_monitoring_thread;
    std::thread m_escalation_thread;
    std::thread m_response_thread;
    
    // Queues
    std::queue<std::string> m_incident_queue;
    std::queue<std::pair<std::string, ResponseAction>> m_response_queue;
    std::queue<std::pair<std::string, EscalationLevel>> m_escalation_queue;
    
    // Callbacks
    IncidentCallback m_incident_callback;
    ResponseCallback m_response_callback;
    EscalationCallback m_escalation_callback;
    
    // Monitoring
    std::atomic<bool> m_monitoring_active;
    
    // Internal methods
    bool InitializeDatabase();
    bool LoadDefaultRules();
    bool LoadDefaultPlaybooks();
    bool LoadDefaultNotificationConfigs();
    
    void ProcessIncidentQueue();
    void ProcessResponseQueue();
    void ProcessEscalationQueue();
    void MonitoringThread();
    void EscalationThread();
    void ResponseThread();
    
    bool ExecuteResponseAction(const std::string& incident_id, ResponseAction action,
                              const std::map<std::string, std::string>& parameters);
    bool ExecutePlaybookStep(const std::string& incident_id, const PlaybookStep& step);
    
    bool CheckEscalationRules(const std::string& incident_id);
    bool TriggerEscalation(const std::string& incident_id, const EscalationRule& rule);
    
    bool SendNotificationInternal(const Incident& incident, const NotificationConfig& config,
                                 const std::string& message);
    
    void UpdateStatistics();
    void CleanupResources();
    
    std::string GenerateIncidentId();
    std::string GenerateUniqueId();
    uint64_t GetCurrentTimestampMs();
    
    // Static members
    static std::atomic<bool> s_shutdown_requested;
};

} // namespace WindowsControl