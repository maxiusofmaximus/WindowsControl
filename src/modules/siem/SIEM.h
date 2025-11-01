/*
 * WindowsControl Security Suite - SIEM (Security Information and Event Management) Header
 * Advanced event correlation, log analysis, and centralized security monitoring
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <thread>
#include <mutex>
#include <atomic>
#include <queue>
#include <chrono>
#include <functional>
#include <regex>

namespace WindowsControl {

// Forward declarations
class EventCollector;
class CorrelationEngine;
class AlertManager;

// Enumerations
enum class EventSeverity {
    INFO = 1,
    LOW = 2,
    MEDIUM = 3,
    HIGH = 4,
    CRITICAL = 5
};

enum class EventCategory {
    AUTHENTICATION,
    AUTHORIZATION,
    NETWORK_ACTIVITY,
    FILE_SYSTEM,
    PROCESS_ACTIVITY,
    REGISTRY_CHANGES,
    SYSTEM_EVENTS,
    APPLICATION_EVENTS,
    SECURITY_EVENTS,
    MALWARE_DETECTION,
    INTRUSION_DETECTION,
    DATA_ACCESS,
    POLICY_VIOLATION,
    ANOMALY_DETECTION,
    THREAT_INTELLIGENCE,
    CUSTOM_EVENT
};

enum class EventSource {
    WINDOWS_EVENT_LOG,
    SYSLOG,
    APPLICATION_LOG,
    FIREWALL_LOG,
    ANTIVIRUS_LOG,
    IDS_IPS,
    NETWORK_DEVICE,
    DATABASE_LOG,
    WEB_SERVER_LOG,
    CUSTOM_AGENT,
    API_ENDPOINT,
    FILE_MONITOR,
    REGISTRY_MONITOR,
    PROCESS_MONITOR,
    NETWORK_MONITOR
};

enum class CorrelationRuleType {
    SEQUENCE,           // Events in specific order
    FREQUENCY,          // Event frequency threshold
    STATISTICAL,        // Statistical anomaly
    PATTERN_MATCH,      // Pattern matching
    TIME_WINDOW,        // Events within time window
    GEOLOCATION,        // Geographic correlation
    USER_BEHAVIOR,      // User behavior analysis
    THREAT_INTEL,       // Threat intelligence matching
    CUSTOM_LOGIC        // Custom correlation logic
};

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
    INVESTIGATING,
    RESOLVED,
    FALSE_POSITIVE,
    ESCALATED
};

enum class DataRetentionPolicy {
    DAYS_7 = 7,
    DAYS_30 = 30,
    DAYS_90 = 90,
    DAYS_180 = 180,
    DAYS_365 = 365,
    PERMANENT = -1
};

enum class IndexingStrategy {
    TIME_BASED,
    HASH_BASED,
    CONTENT_BASED,
    HYBRID
};

enum class CompressionType {
    NONE,
    GZIP,
    LZ4,
    ZSTD
};

// Structures
struct SecurityEvent {
    std::string event_id;
    uint64_t timestamp;
    EventSeverity severity;
    EventCategory category;
    EventSource source;
    std::string source_host;
    std::string source_ip;
    std::string user_id;
    std::string process_name;
    std::string event_type;
    std::string description;
    std::map<std::string, std::string> attributes;
    std::vector<std::string> tags;
    std::string raw_data;
    bool is_normalized;
    double confidence_score;
    std::string correlation_id;
    std::vector<std::string> related_events;
};

struct CorrelationRule {
    std::string rule_id;
    std::string name;
    std::string description;
    CorrelationRuleType type;
    std::vector<EventCategory> target_categories;
    std::vector<EventSource> target_sources;
    std::map<std::string, std::string> conditions;
    std::chrono::minutes time_window;
    int threshold_count;
    double confidence_threshold;
    AlertPriority alert_priority;
    std::string alert_template;
    bool enabled;
    uint64_t created_time;
    uint64_t last_modified;
    std::string created_by;
    int trigger_count;
    uint64_t last_triggered;
};

struct CorrelationResult {
    std::string correlation_id;
    std::string rule_id;
    std::vector<std::string> matched_events;
    double confidence_score;
    uint64_t first_event_time;
    uint64_t last_event_time;
    std::map<std::string, std::string> extracted_data;
    std::string description;
    AlertPriority priority;
    bool should_alert;
};

struct SecurityAlert {
    std::string alert_id;
    std::string title;
    std::string description;
    AlertPriority priority;
    AlertStatus status;
    EventCategory category;
    std::string rule_id;
    std::string correlation_id;
    std::vector<std::string> related_events;
    std::map<std::string, std::string> metadata;
    uint64_t created_time;
    uint64_t updated_time;
    uint64_t acknowledged_time;
    uint64_t resolved_time;
    std::string created_by;
    std::string assigned_to;
    std::string resolved_by;
    std::vector<std::string> actions_taken;
    double risk_score;
    std::string source_ip;
    std::string target_ip;
    std::string affected_user;
    std::string affected_system;
};

struct EventFilter {
    std::vector<EventSeverity> severities;
    std::vector<EventCategory> categories;
    std::vector<EventSource> sources;
    std::vector<std::string> source_hosts;
    std::vector<std::string> users;
    uint64_t start_time;
    uint64_t end_time;
    std::map<std::string, std::string> attribute_filters;
    std::vector<std::string> tag_filters;
    std::string text_search;
    bool include_normalized_only;
};

struct EventStatistics {
    uint64_t total_events;
    uint64_t events_last_hour;
    uint64_t events_last_day;
    uint64_t events_by_severity[5];
    uint64_t events_by_category[16];
    uint64_t events_by_source[15];
    uint64_t normalized_events;
    uint64_t correlated_events;
    uint64_t alerts_generated;
    uint64_t false_positives;
    double average_processing_time_ms;
    double storage_size_mb;
    uint64_t last_update_time;
};

struct ThreatIntelligence {
    std::string indicator_id;
    std::string indicator_type;  // IP, domain, hash, etc.
    std::string indicator_value;
    std::string threat_type;
    std::string description;
    double confidence_score;
    std::vector<std::string> tags;
    std::string source;
    uint64_t first_seen;
    uint64_t last_seen;
    uint64_t expiry_time;
    bool is_active;
    std::map<std::string, std::string> metadata;
};

struct DashboardWidget {
    std::string widget_id;
    std::string title;
    std::string type;  // chart, table, metric, etc.
    std::string query;
    std::map<std::string, std::string> configuration;
    int refresh_interval_seconds;
    bool enabled;
};

struct SIEMConfiguration {
    // Event collection settings
    bool auto_start_collectors;
    int max_events_per_second;
    int event_buffer_size;
    DataRetentionPolicy retention_policy;
    CompressionType compression_type;
    IndexingStrategy indexing_strategy;
    
    // Correlation settings
    bool enable_correlation;
    int correlation_threads;
    int max_correlation_window_minutes;
    double default_confidence_threshold;
    
    // Alert settings
    bool enable_alerting;
    int alert_queue_size;
    int max_alerts_per_minute;
    bool auto_acknowledge_duplicates;
    
    // Storage settings
    std::string storage_path;
    int max_storage_size_gb;
    bool enable_compression;
    bool enable_encryption;
    
    // Performance settings
    int worker_threads;
    int indexing_threads;
    int cleanup_interval_hours;
    bool enable_caching;
    int cache_size_mb;
};

// Callback types
using EventCallback = std::function<void(const SecurityEvent&)>;
using AlertCallback = std::function<void(const SecurityAlert&)>;
using CorrelationCallback = std::function<void(const CorrelationResult&)>;

// Main SIEM class
class SIEM {
public:
    SIEM();
    ~SIEM();

    // Lifecycle management
    bool Initialize();
    bool Start();
    bool Stop();
    void Shutdown();

    // Event management
    bool IngestEvent(const SecurityEvent& event);
    bool IngestEvents(const std::vector<SecurityEvent>& events);
    std::vector<SecurityEvent> QueryEvents(const EventFilter& filter, int limit = 1000) const;
    SecurityEvent GetEvent(const std::string& event_id) const;
    bool DeleteEvents(const EventFilter& filter);
    
    // Event normalization
    bool NormalizeEvent(SecurityEvent& event) const;
    bool AddNormalizationRule(const std::string& rule_id, const std::string& pattern, 
                             const std::map<std::string, std::string>& field_mappings);
    bool RemoveNormalizationRule(const std::string& rule_id);
    
    // Correlation management
    bool AddCorrelationRule(const CorrelationRule& rule);
    bool UpdateCorrelationRule(const std::string& rule_id, const CorrelationRule& rule);
    bool RemoveCorrelationRule(const std::string& rule_id);
    std::vector<CorrelationRule> GetCorrelationRules() const;
    CorrelationRule GetCorrelationRule(const std::string& rule_id) const;
    bool EnableCorrelationRule(const std::string& rule_id, bool enabled);
    
    // Alert management
    std::vector<SecurityAlert> GetAlerts(AlertStatus status = AlertStatus::NEW) const;
    SecurityAlert GetAlert(const std::string& alert_id) const;
    bool AcknowledgeAlert(const std::string& alert_id, const std::string& user);
    bool ResolveAlert(const std::string& alert_id, const std::string& resolution, const std::string& user);
    bool EscalateAlert(const std::string& alert_id, AlertPriority new_priority);
    bool MarkFalsePositive(const std::string& alert_id, const std::string& reason);
    
    // Threat intelligence
    bool AddThreatIndicator(const ThreatIntelligence& indicator);
    bool RemoveThreatIndicator(const std::string& indicator_id);
    std::vector<ThreatIntelligence> GetThreatIndicators() const;
    bool CheckThreatIndicator(const std::string& value, const std::string& type) const;
    bool UpdateThreatIntelligence();
    
    // Search and analytics
    std::vector<SecurityEvent> SearchEvents(const std::string& query, int limit = 1000) const;
    std::map<std::string, int> GetEventCounts(const EventFilter& filter, const std::string& group_by) const;
    std::vector<std::pair<uint64_t, int>> GetEventTimeline(const EventFilter& filter, 
                                                          const std::string& interval) const;
    
    // Dashboard and reporting
    bool AddDashboardWidget(const DashboardWidget& widget);
    bool RemoveDashboardWidget(const std::string& widget_id);
    std::vector<DashboardWidget> GetDashboardWidgets() const;
    std::string GenerateReport(const std::string& template_id, const std::map<std::string, std::string>& parameters) const;
    
    // Real-time monitoring
    bool StartRealTimeMonitoring();
    bool StopRealTimeMonitoring();
    bool IsMonitoringActive() const;
    
    // Statistics
    EventStatistics GetStatistics() const;
    std::map<std::string, double> GetPerformanceMetrics() const;
    
    // Configuration
    bool SetConfiguration(const SIEMConfiguration& config);
    SIEMConfiguration GetConfiguration() const;
    bool SetConfigurationValue(const std::string& key, const std::string& value);
    std::string GetConfigurationValue(const std::string& key) const;
    
    // Callbacks
    void SetEventCallback(EventCallback callback);
    void SetAlertCallback(AlertCallback callback);
    void SetCorrelationCallback(CorrelationCallback callback);
    
    // Data management
    bool ExportEvents(const EventFilter& filter, const std::string& format, const std::string& output_path) const;
    bool ImportEvents(const std::string& input_path, const std::string& format);
    bool BackupData(const std::string& backup_path) const;
    bool RestoreData(const std::string& backup_path);
    
    // Maintenance
    bool OptimizeStorage();
    bool CleanupOldData();
    bool RebuildIndexes();
    bool ValidateData() const;

private:
    // Internal state
    bool m_initialized;
    bool m_running;
    std::atomic<bool> m_shutdown_requested;
    bool m_monitoring_active;
    
    // Configuration
    SIEMConfiguration m_configuration;
    std::map<std::string, std::string> m_config_overrides;
    
    // Data storage
    std::unordered_map<std::string, SecurityEvent> m_events;
    std::unordered_map<std::string, SecurityAlert> m_alerts;
    std::unordered_map<std::string, CorrelationRule> m_correlation_rules;
    std::unordered_map<std::string, ThreatIntelligence> m_threat_indicators;
    std::vector<DashboardWidget> m_dashboard_widgets;
    
    // Normalization rules
    std::map<std::string, std::pair<std::regex, std::map<std::string, std::string>>> m_normalization_rules;
    
    // Queues and buffers
    std::queue<SecurityEvent> m_event_queue;
    std::queue<CorrelationResult> m_correlation_queue;
    std::queue<SecurityAlert> m_alert_queue;
    
    // Threading
    std::vector<std::thread> m_worker_threads;
    std::thread m_correlation_thread;
    std::thread m_alert_thread;
    std::thread m_cleanup_thread;
    std::thread m_monitoring_thread;
    
    // Synchronization
    mutable std::mutex m_mutex;
    mutable std::mutex m_events_mutex;
    mutable std::mutex m_alerts_mutex;
    mutable std::mutex m_rules_mutex;
    mutable std::mutex m_threat_intel_mutex;
    mutable std::mutex m_queue_mutex;
    mutable std::mutex m_statistics_mutex;
    
    // Statistics
    EventStatistics m_statistics;
    std::map<std::string, double> m_performance_metrics;
    
    // Callbacks
    EventCallback m_event_callback;
    AlertCallback m_alert_callback;
    CorrelationCallback m_correlation_callback;
    
    // Indexes for fast searching
    std::unordered_map<std::string, std::unordered_set<std::string>> m_category_index;
    std::unordered_map<std::string, std::unordered_set<std::string>> m_source_index;
    std::unordered_map<std::string, std::unordered_set<std::string>> m_user_index;
    std::unordered_map<std::string, std::unordered_set<std::string>> m_host_index;
    std::map<uint64_t, std::unordered_set<std::string>> m_time_index;
    
    // Internal methods
    bool InitializeStorage();
    bool InitializeIndexes();
    bool LoadConfiguration();
    bool LoadCorrelationRules();
    bool LoadThreatIntelligence();
    
    // Event processing
    void ProcessEventQueue();
    void ProcessEvent(const SecurityEvent& event);
    bool IndexEvent(const SecurityEvent& event);
    bool StoreEvent(const SecurityEvent& event);
    
    // Correlation processing
    void CorrelationThread();
    void ProcessCorrelationQueue();
    std::vector<CorrelationResult> CorrelateEvent(const SecurityEvent& event);
    bool EvaluateCorrelationRule(const CorrelationRule& rule, const SecurityEvent& event);
    CorrelationResult CreateCorrelationResult(const CorrelationRule& rule, 
                                            const std::vector<SecurityEvent>& events);
    
    // Alert processing
    void AlertThread();
    void ProcessAlertQueue();
    SecurityAlert CreateAlert(const CorrelationResult& correlation);
    bool ShouldCreateAlert(const CorrelationResult& correlation);
    
    // Monitoring
    void MonitoringThread();
    void UpdateStatistics();
    void UpdatePerformanceMetrics();
    
    // Cleanup and maintenance
    void CleanupThread();
    void PerformCleanup();
    void RemoveExpiredData();
    void OptimizeIndexes();
    
    // Utility methods
    std::string GenerateEventId();
    std::string GenerateAlertId();
    std::string GenerateCorrelationId();
    uint64_t GetCurrentTimestampMs();
    std::string SeverityToString(EventSeverity severity) const;
    std::string CategoryToString(EventCategory category) const;
    std::string SourceToString(EventSource source) const;
    std::string PriorityToString(AlertPriority priority) const;
    std::string StatusToString(AlertStatus status) const;
    
    // Search helpers
    std::vector<std::string> SearchByCategory(EventCategory category) const;
    std::vector<std::string> SearchBySource(EventSource source) const;
    std::vector<std::string> SearchByUser(const std::string& user) const;
    std::vector<std::string> SearchByHost(const std::string& host) const;
    std::vector<std::string> SearchByTimeRange(uint64_t start_time, uint64_t end_time) const;
    
    // Data validation
    bool ValidateEvent(const SecurityEvent& event) const;
    bool ValidateCorrelationRule(const CorrelationRule& rule) const;
    bool ValidateAlert(const SecurityAlert& alert) const;
    
    // Resource management
    void CleanupResources();
    
    // Static members
    static std::atomic<bool> s_shutdown_requested;
};

} // namespace WindowsControl