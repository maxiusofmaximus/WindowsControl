#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <memory>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <chrono>
#include <functional>
#include <atomic>
#include <set>
#include <algorithm>
#include <regex>
#include <json/json.h>

namespace WindowsControl {

// Enumeraciones para el sistema de monitoreo avanzado
enum class AlertPriority {
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4,
    EMERGENCY = 5
};

enum class AlertStatus {
    NEW,
    ACKNOWLEDGED,
    IN_PROGRESS,
    RESOLVED,
    ESCALATED,
    SUPPRESSED
};

enum class EventCategory {
    SECURITY,
    PERFORMANCE,
    SYSTEM,
    NETWORK,
    APPLICATION,
    USER_ACTIVITY,
    COMPLIANCE,
    THREAT_INTELLIGENCE,
    FORENSIC
};

enum class CorrelationRule {
    TIME_BASED,
    FREQUENCY_BASED,
    PATTERN_BASED,
    THRESHOLD_BASED,
    ANOMALY_BASED,
    SEQUENCE_BASED,
    GEOGRAPHIC_BASED,
    BEHAVIORAL_BASED
};

enum class DashboardWidget {
    ALERT_SUMMARY,
    THREAT_MAP,
    PERFORMANCE_METRICS,
    EVENT_TIMELINE,
    TOP_THREATS,
    SYSTEM_HEALTH,
    COMPLIANCE_STATUS,
    INCIDENT_TRENDS,
    NETWORK_ACTIVITY,
    USER_ACTIVITY
};

enum class NotificationChannel {
    EMAIL,
    SMS,
    WEBHOOK,
    SYSLOG,
    SNMP,
    SLACK,
    TEAMS,
    PUSH_NOTIFICATION,
    CONSOLE_ALERT
};

enum class EscalationLevel {
    LEVEL_1,
    LEVEL_2,
    LEVEL_3,
    EXECUTIVE
};

// Estructuras de datos avanzadas
struct AdvancedEvent {
    std::string event_id;
    std::string correlation_id;
    EventCategory category;
    AlertPriority priority;
    uint64_t timestamp;
    std::string source_module;
    std::string source_host;
    std::string event_type;
    std::string title;
    std::string description;
    std::map<std::string, std::string> attributes;
    std::vector<std::string> tags;
    std::string raw_data;
    double confidence_score;
    std::string threat_actor;
    std::vector<std::string> mitre_tactics;
    std::vector<std::string> mitre_techniques;
    std::string geolocation;
    std::string user_context;
    bool is_correlated;
    std::vector<std::string> related_events;
};

struct CorrelationPattern {
    std::string pattern_id;
    std::string name;
    std::string description;
    CorrelationRule rule_type;
    std::vector<std::string> event_types;
    std::chrono::milliseconds time_window;
    uint32_t min_events;
    uint32_t max_events;
    std::map<std::string, std::string> conditions;
    AlertPriority generated_priority;
    std::string action_template;
    bool enabled;
    uint32_t match_count;
    uint64_t last_triggered;
    double accuracy_score;
};

struct Alert {
    std::string alert_id;
    std::string correlation_id;
    AlertPriority priority;
    AlertStatus status;
    std::string title;
    std::string description;
    std::string source;
    uint64_t created_time;
    uint64_t updated_time;
    uint64_t resolved_time;
    std::string assigned_to;
    std::string acknowledged_by;
    std::vector<std::string> related_events;
    std::map<std::string, std::string> metadata;
    std::vector<std::string> actions_taken;
    std::string resolution_notes;
    EscalationLevel escalation_level;
    uint32_t escalation_count;
    std::vector<std::string> notifications_sent;
    double risk_score;
    std::string threat_classification;
    bool auto_resolved;
};

struct DashboardMetrics {
    uint32_t total_alerts;
    uint32_t critical_alerts;
    uint32_t unresolved_alerts;
    uint32_t events_per_hour;
    double system_health_score;
    double threat_level;
    std::map<EventCategory, uint32_t> events_by_category;
    std::map<AlertPriority, uint32_t> alerts_by_priority;
    std::vector<std::pair<std::string, uint32_t>> top_threats;
    std::vector<std::pair<std::string, uint32_t>> top_sources;
    uint64_t last_updated;
    double performance_score;
    uint32_t compliance_violations;
    uint32_t incidents_today;
};

struct NotificationRule {
    std::string rule_id;
    std::string name;
    std::vector<EventCategory> categories;
    std::vector<AlertPriority> priorities;
    std::vector<NotificationChannel> channels;
    std::map<std::string, std::string> recipients;
    std::string template_id;
    bool enabled;
    std::chrono::milliseconds throttle_period;
    uint64_t last_sent;
    uint32_t send_count;
    std::vector<std::string> conditions;
};

struct EscalationRule {
    std::string rule_id;
    AlertPriority trigger_priority;
    std::chrono::milliseconds timeout;
    EscalationLevel target_level;
    std::vector<std::string> escalation_contacts;
    std::string escalation_template;
    bool auto_escalate;
    uint32_t max_escalations;
};

struct MonitoringConfiguration {
    bool enable_real_time_monitoring;
    bool enable_event_correlation;
    bool enable_auto_response;
    bool enable_threat_intelligence;
    bool enable_behavioral_analysis;
    std::chrono::milliseconds correlation_window;
    std::chrono::milliseconds alert_processing_interval;
    std::chrono::milliseconds dashboard_update_interval;
    uint32_t max_events_in_memory;
    uint32_t max_alerts_in_memory;
    std::string data_storage_path;
    std::string dashboard_config_path;
    std::vector<CorrelationPattern> correlation_patterns;
    std::vector<NotificationRule> notification_rules;
    std::vector<EscalationRule> escalation_rules;
    std::map<std::string, std::string> integration_settings;
    bool enable_machine_learning;
    double anomaly_threshold;
    uint32_t retention_days;
};

struct MonitoringStatistics {
    uint64_t total_events_processed;
    uint64_t total_alerts_generated;
    uint64_t correlations_found;
    uint64_t false_positives;
    uint64_t true_positives;
    double correlation_accuracy;
    double alert_accuracy;
    std::chrono::milliseconds avg_processing_time;
    std::chrono::milliseconds avg_response_time;
    uint32_t active_correlations;
    uint32_t suppressed_alerts;
    uint64_t notifications_sent;
    uint64_t escalations_triggered;
    std::map<EventCategory, uint64_t> events_by_category;
    std::map<AlertPriority, uint64_t> alerts_by_priority;
    uint64_t last_updated;
};

// Clase principal del sistema de monitoreo y alertas avanzado
class MonitoringAlertsAdvanced {
public:
    MonitoringAlertsAdvanced();
    ~MonitoringAlertsAdvanced();

    // Ciclo de vida
    bool Initialize(const MonitoringConfiguration& config);
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const { return m_running; }

    // Configuración
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file);
    bool UpdateConfiguration(const MonitoringConfiguration& config);
    MonitoringConfiguration GetConfiguration() const;

    // Procesamiento de eventos
    bool ProcessEvent(const AdvancedEvent& event);
    bool ProcessEvents(const std::vector<AdvancedEvent>& events);
    std::vector<AdvancedEvent> GetEvents(EventCategory category = EventCategory::SECURITY, 
                                        uint32_t limit = 100);
    std::vector<AdvancedEvent> GetEventsByTimeRange(uint64_t start_time, uint64_t end_time);
    std::vector<AdvancedEvent> GetCorrelatedEvents(const std::string& correlation_id);

    // Gestión de alertas
    std::vector<Alert> GetAlerts(AlertStatus status = AlertStatus::NEW, uint32_t limit = 100);
    std::vector<Alert> GetAlertsByPriority(AlertPriority priority);
    Alert GetAlert(const std::string& alert_id);
    bool AcknowledgeAlert(const std::string& alert_id, const std::string& user);
    bool ResolveAlert(const std::string& alert_id, const std::string& resolution_notes, const std::string& user);
    bool EscalateAlert(const std::string& alert_id, EscalationLevel level);
    bool SuppressAlert(const std::string& alert_id, const std::string& reason);

    // Correlación de eventos
    bool AddCorrelationPattern(const CorrelationPattern& pattern);
    bool RemoveCorrelationPattern(const std::string& pattern_id);
    bool UpdateCorrelationPattern(const CorrelationPattern& pattern);
    std::vector<CorrelationPattern> GetCorrelationPatterns();
    bool EnableCorrelationPattern(const std::string& pattern_id, bool enabled);

    // Dashboard y métricas
    DashboardMetrics GetDashboardMetrics();
    Json::Value GetDashboardData(DashboardWidget widget);
    bool UpdateDashboardConfig(const Json::Value& config);
    Json::Value GetRealTimeMetrics();
    std::vector<std::pair<uint64_t, double>> GetMetricHistory(const std::string& metric_name, 
                                                             uint64_t start_time, uint64_t end_time);

    // Notificaciones
    bool AddNotificationRule(const NotificationRule& rule);
    bool RemoveNotificationRule(const std::string& rule_id);
    bool UpdateNotificationRule(const NotificationRule& rule);
    std::vector<NotificationRule> GetNotificationRules();
    bool SendNotification(const Alert& alert, NotificationChannel channel);
    bool TestNotification(const std::string& rule_id);

    // Escalación
    bool AddEscalationRule(const EscalationRule& rule);
    bool RemoveEscalationRule(const std::string& rule_id);
    bool UpdateEscalationRule(const EscalationRule& rule);
    std::vector<EscalationRule> GetEscalationRules();

    // Análisis y reportes
    Json::Value GenerateReport(const std::string& report_type, uint64_t start_time, uint64_t end_time);
    std::vector<std::string> GetThreatTrends(uint32_t days = 7);
    std::map<std::string, uint32_t> GetTopThreats(uint32_t limit = 10);
    double CalculateSystemHealthScore();
    double CalculateThreatLevel();

    // Integración con otros módulos
    bool RegisterEventSource(const std::string& source_name, 
                           std::function<void(const AdvancedEvent&)> callback);
    bool UnregisterEventSource(const std::string& source_name);
    bool SetAlertCallback(std::function<void(const Alert&)> callback);

    // Estadísticas
    MonitoringStatistics GetStatistics();
    void ResetStatistics();

    // Utilidades
    std::string GenerateEventId();
    std::string GenerateAlertId();
    std::string GenerateCorrelationId();
    uint64_t GetCurrentTimestamp();

private:
    // Configuración y estado
    MonitoringConfiguration m_config;
    std::atomic<bool> m_initialized;
    std::atomic<bool> m_running;
    std::atomic<bool> m_shutdown_requested;

    // Hilos de trabajo
    std::thread m_event_processing_thread;
    std::thread m_correlation_thread;
    std::thread m_alert_processing_thread;
    std::thread m_notification_thread;
    std::thread m_escalation_thread;
    std::thread m_dashboard_thread;
    std::thread m_cleanup_thread;

    // Sincronización
    mutable std::mutex m_events_mutex;
    mutable std::mutex m_alerts_mutex;
    mutable std::mutex m_patterns_mutex;
    mutable std::mutex m_config_mutex;
    mutable std::mutex m_stats_mutex;
    std::condition_variable m_event_cv;
    std::condition_variable m_alert_cv;

    // Almacenamiento de datos
    std::queue<AdvancedEvent> m_event_queue;
    std::vector<AdvancedEvent> m_events;
    std::vector<Alert> m_alerts;
    std::vector<CorrelationPattern> m_correlation_patterns;
    std::unordered_map<std::string, std::vector<AdvancedEvent>> m_correlated_events;

    // Estadísticas
    MonitoringStatistics m_statistics;
    DashboardMetrics m_dashboard_metrics;

    // Callbacks
    std::map<std::string, std::function<void(const AdvancedEvent&)>> m_event_sources;
    std::function<void(const Alert&)> m_alert_callback;

    // Métodos internos
    void EventProcessingThread();
    void CorrelationThread();
    void AlertProcessingThread();
    void NotificationThread();
    void EscalationThread();
    void DashboardThread();
    void CleanupThread();

    // Procesamiento de eventos
    void ProcessEventInternal(const AdvancedEvent& event);
    bool CorrelateEvent(const AdvancedEvent& event);
    bool MatchesPattern(const AdvancedEvent& event, const CorrelationPattern& pattern);
    std::vector<AdvancedEvent> FindRelatedEvents(const AdvancedEvent& event, 
                                                const CorrelationPattern& pattern);

    // Gestión de alertas
    Alert CreateAlert(const std::vector<AdvancedEvent>& correlated_events, 
                     const CorrelationPattern& pattern);
    void ProcessAlertInternal(const Alert& alert);
    bool ShouldEscalateAlert(const Alert& alert);
    void EscalateAlertInternal(Alert& alert);

    // Notificaciones
    void ProcessNotifications();
    bool ShouldSendNotification(const Alert& alert, const NotificationRule& rule);
    void SendNotificationInternal(const Alert& alert, const NotificationRule& rule);

    // Dashboard
    void UpdateDashboardMetrics();
    Json::Value CreateWidgetData(DashboardWidget widget);

    // Utilidades
    void CleanupOldData();
    void UpdateStatistics();
    std::string FormatTimestamp(uint64_t timestamp);
    AlertPriority CalculateAlertPriority(const std::vector<AdvancedEvent>& events);
    double CalculateRiskScore(const Alert& alert);
};

// Clases auxiliares especializadas
class EventCorrelationEngine {
public:
    EventCorrelationEngine();
    ~EventCorrelationEngine();

    bool Initialize();
    bool AddPattern(const CorrelationPattern& pattern);
    bool RemovePattern(const std::string& pattern_id);
    std::vector<std::string> CorrelateEvent(const AdvancedEvent& event);
    void UpdatePatternStatistics(const std::string& pattern_id, bool matched);

private:
    std::vector<CorrelationPattern> m_patterns;
    std::mutex m_patterns_mutex;
    std::map<std::string, std::vector<AdvancedEvent>> m_event_cache;
    std::mutex m_cache_mutex;

    bool EvaluateTimeBasedRule(const AdvancedEvent& event, const CorrelationPattern& pattern);
    bool EvaluateFrequencyBasedRule(const AdvancedEvent& event, const CorrelationPattern& pattern);
    bool EvaluatePatternBasedRule(const AdvancedEvent& event, const CorrelationPattern& pattern);
    bool EvaluateThresholdBasedRule(const AdvancedEvent& event, const CorrelationPattern& pattern);
    bool EvaluateAnomalyBasedRule(const AdvancedEvent& event, const CorrelationPattern& pattern);
    bool EvaluateSequenceBasedRule(const AdvancedEvent& event, const CorrelationPattern& pattern);
};

class AlertManager {
public:
    AlertManager();
    ~AlertManager();

    bool Initialize();
    bool AddAlert(const Alert& alert);
    bool UpdateAlert(const Alert& alert);
    std::vector<Alert> GetAlerts(AlertStatus status);
    Alert GetAlert(const std::string& alert_id);
    bool DeleteAlert(const std::string& alert_id);

private:
    std::vector<Alert> m_alerts;
    std::mutex m_alerts_mutex;
    std::unordered_map<std::string, size_t> m_alert_index;
};

class NotificationManager {
public:
    NotificationManager();
    ~NotificationManager();

    bool Initialize();
    bool AddRule(const NotificationRule& rule);
    bool RemoveRule(const std::string& rule_id);
    std::vector<NotificationRule> GetRules();
    bool SendNotification(const Alert& alert, NotificationChannel channel, 
                         const std::string& recipient);

private:
    std::vector<NotificationRule> m_rules;
    std::mutex m_rules_mutex;

    bool SendEmail(const Alert& alert, const std::string& recipient);
    bool SendSMS(const Alert& alert, const std::string& recipient);
    bool SendWebhook(const Alert& alert, const std::string& url);
    bool SendSyslog(const Alert& alert, const std::string& server);
    bool SendSNMP(const Alert& alert, const std::string& manager);
    bool SendSlack(const Alert& alert, const std::string& webhook);
    bool SendTeams(const Alert& alert, const std::string& webhook);
};

class DashboardManager {
public:
    DashboardManager();
    ~DashboardManager();

    bool Initialize();
    Json::Value GetWidgetData(DashboardWidget widget);
    bool UpdateMetrics(const DashboardMetrics& metrics);
    Json::Value GetRealTimeData();

private:
    DashboardMetrics m_metrics;
    std::mutex m_metrics_mutex;
    Json::Value m_dashboard_config;

    Json::Value CreateAlertSummaryWidget();
    Json::Value CreateThreatMapWidget();
    Json::Value CreatePerformanceMetricsWidget();
    Json::Value CreateEventTimelineWidget();
    Json::Value CreateTopThreatsWidget();
    Json::Value CreateSystemHealthWidget();
    Json::Value CreateComplianceStatusWidget();
    Json::Value CreateIncidentTrendsWidget();
    Json::Value CreateNetworkActivityWidget();
    Json::Value CreateUserActivityWidget();
};

} // namespace WindowsControl