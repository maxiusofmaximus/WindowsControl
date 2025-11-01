/*
 * WindowsControl Security Suite - Compliance Reporting Module
 * Comprehensive compliance reporting and audit system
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
#include <chrono>
#include <functional>
#include <thread>
#include <mutex>
#include <atomic>
#include <queue>
#include <set>

namespace WindowsControl {

// Forward declarations
class ThreatHunting;
class AdvancedThreatAnalysis;
class MLIntegrationEngine;

// Enumerations
enum class ComplianceFramework {
    ISO_27001,
    NIST_CSF,
    SOC_2,
    GDPR,
    HIPAA,
    PCI_DSS,
    CIS_CONTROLS,
    COBIT,
    FISMA,
    SOX,
    CUSTOM
};

enum class ComplianceStatus {
    COMPLIANT,
    NON_COMPLIANT,
    PARTIALLY_COMPLIANT,
    NOT_ASSESSED,
    REMEDIATION_REQUIRED,
    UNDER_REVIEW
};

enum class AuditSeverity {
    CRITICAL,
    HIGH,
    MEDIUM,
    LOW,
    INFORMATIONAL
};

enum class ReportFormat {
    PDF,
    HTML,
    JSON,
    XML,
    CSV,
    EXCEL
};

enum class AuditType {
    SECURITY_AUDIT,
    COMPLIANCE_AUDIT,
    OPERATIONAL_AUDIT,
    TECHNICAL_AUDIT,
    RISK_ASSESSMENT,
    VULNERABILITY_ASSESSMENT,
    PENETRATION_TEST,
    CONFIGURATION_REVIEW
};

enum class ControlCategory {
    ACCESS_CONTROL,
    ASSET_MANAGEMENT,
    CRYPTOGRAPHY,
    COMMUNICATIONS_SECURITY,
    SYSTEM_ACQUISITION,
    SYSTEM_DEVELOPMENT,
    SYSTEM_MAINTENANCE,
    INCIDENT_RESPONSE,
    BUSINESS_CONTINUITY,
    SUPPLIER_RELATIONSHIPS,
    INFORMATION_SECURITY_MONITORING,
    OPERATIONS_SECURITY,
    HUMAN_RESOURCE_SECURITY,
    PHYSICAL_SECURITY,
    ORGANIZATION_SECURITY
};

enum class EvidenceType {
    LOG_FILE,
    CONFIGURATION_FILE,
    SCREENSHOT,
    DOCUMENT,
    CERTIFICATE,
    POLICY,
    PROCEDURE,
    SCAN_RESULT,
    INTERVIEW_NOTES,
    OBSERVATION
};

// Structures
struct ComplianceControl {
    std::string control_id;
    std::string control_name;
    std::string description;
    ComplianceFramework framework;
    ControlCategory category;
    std::string implementation_guidance;
    std::vector<std::string> requirements;
    ComplianceStatus status;
    double compliance_score;
    std::string responsible_party;
    std::chrono::system_clock::time_point last_assessed;
    std::chrono::system_clock::time_point next_assessment;
    std::vector<std::string> evidence_references;
    std::vector<std::string> findings;
    std::vector<std::string> recommendations;
    std::map<std::string, std::string> metadata;
    bool is_automated;
    std::string automation_script;
    int priority;
    std::vector<std::string> related_controls;
};

struct AuditFinding {
    std::string finding_id;
    std::string title;
    std::string description;
    AuditSeverity severity;
    AuditType audit_type;
    std::string control_reference;
    ComplianceFramework framework;
    std::string affected_system;
    std::string risk_description;
    std::string recommendation;
    std::string remediation_plan;
    std::chrono::system_clock::time_point discovered_date;
    std::chrono::system_clock::time_point target_resolution_date;
    std::chrono::system_clock::time_point actual_resolution_date;
    std::string status;
    std::string assigned_to;
    std::vector<std::string> evidence;
    std::map<std::string, std::string> custom_fields;
    double risk_score;
    std::string business_impact;
    std::vector<std::string> affected_assets;
};

struct Evidence {
    std::string evidence_id;
    std::string name;
    std::string description;
    EvidenceType type;
    std::string file_path;
    std::string hash;
    uint64_t file_size;
    std::chrono::system_clock::time_point collected_date;
    std::string collected_by;
    std::string source_system;
    std::vector<std::string> related_controls;
    std::vector<std::string> related_findings;
    std::map<std::string, std::string> metadata;
    bool is_sensitive;
    std::string retention_period;
    std::string chain_of_custody;
};

struct ComplianceReport {
    std::string report_id;
    std::string report_name;
    std::string description;
    ComplianceFramework framework;
    std::chrono::system_clock::time_point generation_date;
    std::chrono::system_clock::time_point period_start;
    std::chrono::system_clock::time_point period_end;
    std::string generated_by;
    std::string organization;
    std::string scope;
    double overall_compliance_score;
    int total_controls;
    int compliant_controls;
    int non_compliant_controls;
    int partially_compliant_controls;
    std::vector<ComplianceControl> controls;
    std::vector<AuditFinding> findings;
    std::vector<Evidence> evidence_list;
    std::map<ControlCategory, double> category_scores;
    std::vector<std::string> executive_summary;
    std::vector<std::string> recommendations;
    std::map<std::string, std::string> custom_sections;
    ReportFormat format;
    std::string output_path;
};

struct AuditConfiguration {
    std::vector<ComplianceFramework> enabled_frameworks;
    std::chrono::hours assessment_frequency;
    bool auto_generate_reports;
    std::chrono::hours report_generation_frequency;
    std::vector<ReportFormat> output_formats;
    std::string output_directory;
    bool enable_real_time_monitoring;
    bool enable_automated_evidence_collection;
    bool enable_risk_scoring;
    bool enable_remediation_tracking;
    std::vector<std::string> notification_recipients;
    std::map<AuditSeverity, bool> severity_filters;
    std::map<std::string, std::string> custom_settings;
    std::string encryption_key;
    bool compress_reports;
    int retention_days;
    bool enable_digital_signatures;
    std::string certificate_path;
};

struct ComplianceMetrics {
    double overall_compliance_percentage;
    std::map<ComplianceFramework, double> framework_scores;
    std::map<ControlCategory, double> category_scores;
    std::map<AuditSeverity, int> finding_counts;
    int total_controls_assessed;
    int automated_controls;
    int manual_controls;
    std::chrono::system_clock::time_point last_assessment;
    std::chrono::system_clock::time_point next_assessment;
    double trend_score;
    std::vector<std::pair<std::chrono::system_clock::time_point, double>> historical_scores;
    std::map<std::string, int> remediation_status_counts;
    double average_resolution_time_days;
    int overdue_findings;
};

// Callback types
using ComplianceAlertCallback = std::function<void(const AuditFinding&)>;
using ReportGeneratedCallback = std::function<void(const ComplianceReport&)>;
using AssessmentCompleteCallback = std::function<void(const std::string&, ComplianceStatus)>;
using EvidenceCollectedCallback = std::function<void(const Evidence&)>;

// Main Compliance Reporting class
class ComplianceReporting {
public:
    ComplianceReporting();
    ~ComplianceReporting();

    // Lifecycle management
    bool Initialize();
    bool Start();
    bool Stop();
    void Shutdown();

    // Configuration
    bool SetConfiguration(const AuditConfiguration& config);
    AuditConfiguration GetConfiguration() const;

    // Framework management
    bool AddComplianceFramework(ComplianceFramework framework);
    bool RemoveComplianceFramework(ComplianceFramework framework);
    std::vector<ComplianceFramework> GetEnabledFrameworks() const;

    // Control management
    bool AddComplianceControl(const ComplianceControl& control);
    bool UpdateComplianceControl(const ComplianceControl& control);
    bool RemoveComplianceControl(const std::string& control_id);
    std::vector<ComplianceControl> GetComplianceControls(ComplianceFramework framework = ComplianceFramework::CUSTOM) const;
    ComplianceControl GetComplianceControl(const std::string& control_id) const;

    // Assessment execution
    bool RunComplianceAssessment(ComplianceFramework framework);
    bool RunControlAssessment(const std::string& control_id);
    bool RunFullAssessment();
    ComplianceStatus AssessControl(const ComplianceControl& control);

    // Finding management
    bool AddAuditFinding(const AuditFinding& finding);
    bool UpdateAuditFinding(const AuditFinding& finding);
    bool ResolveAuditFinding(const std::string& finding_id, const std::string& resolution_notes);
    std::vector<AuditFinding> GetAuditFindings(AuditSeverity min_severity = AuditSeverity::INFORMATIONAL) const;
    std::vector<AuditFinding> GetOpenFindings() const;
    std::vector<AuditFinding> GetOverdueFindings() const;

    // Evidence management
    bool CollectEvidence(const Evidence& evidence);
    bool AddEvidence(const Evidence& evidence);
    bool RemoveEvidence(const std::string& evidence_id);
    std::vector<Evidence> GetEvidence(const std::string& control_id = "") const;
    bool ValidateEvidenceIntegrity(const std::string& evidence_id);

    // Report generation
    ComplianceReport GenerateComplianceReport(ComplianceFramework framework, 
                                            const std::chrono::system_clock::time_point& start_date,
                                            const std::chrono::system_clock::time_point& end_date);
    bool GenerateExecutiveSummary(const ComplianceReport& report, const std::string& output_path);
    bool ExportReport(const ComplianceReport& report, ReportFormat format, const std::string& output_path);

    // Real-time monitoring
    bool StartRealTimeMonitoring();
    bool StopRealTimeMonitoring();
    bool IsRealTimeMonitoringActive() const;

    // Metrics and analytics
    ComplianceMetrics GetComplianceMetrics() const;
    std::map<std::string, double> GetTrendAnalysis(const std::chrono::days& period) const;
    std::vector<std::string> GetComplianceGaps() const;
    std::vector<std::string> GetRecommendations() const;

    // Integration with other modules
    bool IntegrateWithThreatHunting(std::shared_ptr<ThreatHunting> threat_hunting);
    bool IntegrateWithAdvancedAnalysis(std::shared_ptr<AdvancedThreatAnalysis> advanced_analysis);
    bool IntegrateWithMLEngine(std::shared_ptr<MLIntegrationEngine> ml_engine);

    // Callbacks
    void SetComplianceAlertCallback(ComplianceAlertCallback callback);
    void SetReportGeneratedCallback(ReportGeneratedCallback callback);
    void SetAssessmentCompleteCallback(AssessmentCompleteCallback callback);
    void SetEvidenceCollectedCallback(EvidenceCollectedCallback callback);

    // Data export/import
    bool ExportComplianceData(const std::string& file_path, const std::string& format = "json");
    bool ImportComplianceData(const std::string& file_path, const std::string& format = "json");

private:
    // Internal state
    mutable std::mutex m_mutex;
    mutable std::mutex m_data_mutex;
    mutable std::mutex m_queue_mutex;
    mutable std::mutex m_statistics_mutex;
    
    std::atomic<bool> m_initialized;
    std::atomic<bool> m_running;
    std::atomic<bool> m_shutdown_requested;
    std::atomic<bool> m_real_time_monitoring_active;

    // Configuration
    AuditConfiguration m_configuration;

    // Data storage
    std::unordered_map<std::string, ComplianceControl> m_controls;
    std::unordered_map<std::string, AuditFinding> m_findings;
    std::unordered_map<std::string, Evidence> m_evidence;
    std::unordered_map<std::string, ComplianceReport> m_reports;

    // Threading
    std::vector<std::thread> m_assessment_threads;
    std::thread m_monitoring_thread;
    std::thread m_report_generation_thread;
    std::thread m_evidence_collection_thread;
    std::thread m_cleanup_thread;

    // Queues
    std::queue<std::string> m_assessment_queue;
    std::queue<Evidence> m_evidence_queue;

    // Statistics
    ComplianceMetrics m_metrics;
    std::map<ComplianceFramework, int> m_framework_counts;
    std::map<ControlCategory, int> m_category_counts;

    // Callbacks
    ComplianceAlertCallback m_compliance_alert_callback;
    ReportGeneratedCallback m_report_generated_callback;
    AssessmentCompleteCallback m_assessment_complete_callback;
    EvidenceCollectedCallback m_evidence_collected_callback;

    // Integration
    std::shared_ptr<ThreatHunting> m_threat_hunting;
    std::shared_ptr<AdvancedThreatAnalysis> m_advanced_analysis;
    std::shared_ptr<MLIntegrationEngine> m_ml_engine;

    // Private methods
    bool LoadDefaultControls();
    bool LoadFrameworkControls(ComplianceFramework framework);
    
    // Threading methods
    void AssessmentThread();
    void MonitoringThread();
    void ReportGenerationThread();
    void EvidenceCollectionThread();
    void CleanupThread();

    // Assessment methods
    ComplianceStatus AssessISO27001Control(const ComplianceControl& control);
    ComplianceStatus AssessNISTControl(const ComplianceControl& control);
    ComplianceStatus AssessSOC2Control(const ComplianceControl& control);
    ComplianceStatus AssessGDPRControl(const ComplianceControl& control);
    ComplianceStatus AssessHIPAAControl(const ComplianceControl& control);
    ComplianceStatus AssessPCIDSSControl(const ComplianceControl& control);

    // Evidence collection methods
    bool CollectSystemLogs(const std::string& control_id);
    bool CollectConfigurationFiles(const std::string& control_id);
    bool CollectSecurityPolicies(const std::string& control_id);
    bool CollectNetworkScans(const std::string& control_id);
    bool CollectVulnerabilityScans(const std::string& control_id);

    // Report generation methods
    bool GeneratePDFReport(const ComplianceReport& report, const std::string& output_path);
    bool GenerateHTMLReport(const ComplianceReport& report, const std::string& output_path);
    bool GenerateJSONReport(const ComplianceReport& report, const std::string& output_path);
    bool GenerateXMLReport(const ComplianceReport& report, const std::string& output_path);
    bool GenerateCSVReport(const ComplianceReport& report, const std::string& output_path);

    // Analysis methods
    double CalculateComplianceScore(const std::vector<ComplianceControl>& controls);
    std::vector<std::string> AnalyzeComplianceGaps(const std::vector<ComplianceControl>& controls);
    std::vector<std::string> GenerateRecommendations(const std::vector<AuditFinding>& findings);

    // Utility methods
    std::string GenerateReportId();
    std::string GenerateFindingId();
    std::string GenerateEvidenceId();
    uint64_t GetCurrentTimestampMs();
    bool ValidateControl(const ComplianceControl& control);
    bool ValidateFinding(const AuditFinding& finding);
    bool ValidateEvidence(const Evidence& evidence);
    void CleanupOldReports();
    void CleanupOldEvidence();
    void OptimizeDataStructures();

    // String conversion utilities
    std::string ComplianceFrameworkToString(ComplianceFramework framework);
    std::string ComplianceStatusToString(ComplianceStatus status);
    std::string AuditSeverityToString(AuditSeverity severity);
    std::string ControlCategoryToString(ControlCategory category);
    std::string EvidenceTypeToString(EvidenceType type);
    std::string ReportFormatToString(ReportFormat format);
};

} // namespace WindowsControl