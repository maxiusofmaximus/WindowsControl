/*
 * WindowsControl Security Suite - Compliance Reporting Module Implementation
 * Comprehensive compliance reporting and audit system
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "ComplianceReporting.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <random>
#include <filesystem>
#include <iomanip>
#include <ctime>

namespace WindowsControl {

ComplianceReporting::ComplianceReporting() 
    : m_initialized(false)
    , m_running(false)
    , m_shutdown_requested(false)
    , m_real_time_monitoring_active(false) {
    
    // Initialize default configuration
    m_configuration.enabled_frameworks = {
        ComplianceFramework::ISO_27001,
        ComplianceFramework::NIST_CSF,
        ComplianceFramework::SOC_2
    };
    m_configuration.assessment_frequency = std::chrono::hours(24 * 7); // Weekly
    m_configuration.auto_generate_reports = true;
    m_configuration.report_generation_frequency = std::chrono::hours(24 * 30); // Monthly
    m_configuration.output_formats = {ReportFormat::PDF, ReportFormat::HTML, ReportFormat::JSON};
    m_configuration.output_directory = "compliance_reports";
    m_configuration.enable_real_time_monitoring = true;
    m_configuration.enable_automated_evidence_collection = true;
    m_configuration.enable_risk_scoring = true;
    m_configuration.enable_remediation_tracking = true;
    m_configuration.severity_filters = {
        {AuditSeverity::CRITICAL, true},
        {AuditSeverity::HIGH, true},
        {AuditSeverity::MEDIUM, true},
        {AuditSeverity::LOW, false},
        {AuditSeverity::INFORMATIONAL, false}
    };
    m_configuration.compress_reports = true;
    m_configuration.retention_days = 2555; // 7 years
    m_configuration.enable_digital_signatures = false;

    // Initialize metrics
    m_metrics.overall_compliance_percentage = 0.0;
    m_metrics.total_controls_assessed = 0;
    m_metrics.automated_controls = 0;
    m_metrics.manual_controls = 0;
    m_metrics.trend_score = 0.0;
    m_metrics.average_resolution_time_days = 0.0;
    m_metrics.overdue_findings = 0;
}

ComplianceReporting::~ComplianceReporting() {
    Shutdown();
}

bool ComplianceReporting::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_initialized) {
        return true;
    }

    try {
        // Create output directory
        std::filesystem::create_directories(m_configuration.output_directory);
        
        // Load default compliance controls
        if (!LoadDefaultControls()) {
            std::cerr << "Failed to load default compliance controls" << std::endl;
            return false;
        }

        // Initialize framework-specific controls
        for (auto framework : m_configuration.enabled_frameworks) {
            if (!LoadFrameworkControls(framework)) {
                std::cerr << "Failed to load controls for framework: " 
                         << ComplianceFrameworkToString(framework) << std::endl;
            }
        }

        m_initialized = true;
        std::cout << "Compliance Reporting module initialized successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error initializing Compliance Reporting: " << e.what() << std::endl;
        return false;
    }
}

bool ComplianceReporting::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_initialized || m_running) {
        return false;
    }

    try {
        m_shutdown_requested = false;

        // Start assessment threads
        for (int i = 0; i < 2; ++i) {
            m_assessment_threads.emplace_back(&ComplianceReporting::AssessmentThread, this);
        }

        // Start monitoring thread
        if (m_configuration.enable_real_time_monitoring) {
            m_monitoring_thread = std::thread(&ComplianceReporting::MonitoringThread, this);
        }

        // Start report generation thread
        if (m_configuration.auto_generate_reports) {
            m_report_generation_thread = std::thread(&ComplianceReporting::ReportGenerationThread, this);
        }

        // Start evidence collection thread
        if (m_configuration.enable_automated_evidence_collection) {
            m_evidence_collection_thread = std::thread(&ComplianceReporting::EvidenceCollectionThread, this);
        }

        // Start cleanup thread
        m_cleanup_thread = std::thread(&ComplianceReporting::CleanupThread, this);

        m_running = true;
        std::cout << "Compliance Reporting started successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error starting Compliance Reporting: " << e.what() << std::endl;
        return false;
    }
}

bool ComplianceReporting::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_running) {
        return true;
    }

    m_shutdown_requested = true;
    m_real_time_monitoring_active = false;

    // Wait for threads to finish
    for (auto& thread : m_assessment_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_assessment_threads.clear();

    if (m_monitoring_thread.joinable()) {
        m_monitoring_thread.join();
    }

    if (m_report_generation_thread.joinable()) {
        m_report_generation_thread.join();
    }

    if (m_evidence_collection_thread.joinable()) {
        m_evidence_collection_thread.join();
    }

    if (m_cleanup_thread.joinable()) {
        m_cleanup_thread.join();
    }

    m_running = false;
    std::cout << "Compliance Reporting stopped successfully" << std::endl;
    return true;
}

void ComplianceReporting::Shutdown() {
    Stop();
    
    std::lock_guard<std::mutex> lock(m_mutex);
    m_initialized = false;
    
    // Clear all data
    m_controls.clear();
    m_findings.clear();
    m_evidence.clear();
    m_reports.clear();
    
    std::cout << "Compliance Reporting shutdown completed" << std::endl;
}

bool ComplianceReporting::SetConfiguration(const AuditConfiguration& config) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_configuration = config;
    return true;
}

AuditConfiguration ComplianceReporting::GetConfiguration() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_configuration;
}

bool ComplianceReporting::AddComplianceControl(const ComplianceControl& control) {
    if (!ValidateControl(control)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_data_mutex);
    m_controls[control.control_id] = control;
    
    // Update metrics
    m_metrics.total_controls_assessed++;
    if (control.is_automated) {
        m_metrics.automated_controls++;
    } else {
        m_metrics.manual_controls++;
    }

    return true;
}

bool ComplianceReporting::UpdateComplianceControl(const ComplianceControl& control) {
    if (!ValidateControl(control)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_data_mutex);
    auto it = m_controls.find(control.control_id);
    if (it != m_controls.end()) {
        it->second = control;
        return true;
    }
    return false;
}

bool ComplianceReporting::RemoveComplianceControl(const std::string& control_id) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    auto it = m_controls.find(control_id);
    if (it != m_controls.end()) {
        if (it->second.is_automated) {
            m_metrics.automated_controls--;
        } else {
            m_metrics.manual_controls--;
        }
        m_metrics.total_controls_assessed--;
        m_controls.erase(it);
        return true;
    }
    return false;
}

std::vector<ComplianceControl> ComplianceReporting::GetComplianceControls(ComplianceFramework framework) const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    std::vector<ComplianceControl> result;
    
    for (const auto& pair : m_controls) {
        if (framework == ComplianceFramework::CUSTOM || pair.second.framework == framework) {
            result.push_back(pair.second);
        }
    }
    
    return result;
}

ComplianceControl ComplianceReporting::GetComplianceControl(const std::string& control_id) const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    auto it = m_controls.find(control_id);
    if (it != m_controls.end()) {
        return it->second;
    }
    return ComplianceControl{};
}

bool ComplianceReporting::RunComplianceAssessment(ComplianceFramework framework) {
    auto controls = GetComplianceControls(framework);
    
    for (auto& control : controls) {
        ComplianceStatus status = AssessControl(control);
        control.status = status;
        control.last_assessed = std::chrono::system_clock::now();
        UpdateComplianceControl(control);
        
        if (m_assessment_complete_callback) {
            m_assessment_complete_callback(control.control_id, status);
        }
    }
    
    return true;
}

bool ComplianceReporting::RunControlAssessment(const std::string& control_id) {
    auto control = GetComplianceControl(control_id);
    if (control.control_id.empty()) {
        return false;
    }
    
    ComplianceStatus status = AssessControl(control);
    control.status = status;
    control.last_assessed = std::chrono::system_clock::now();
    UpdateComplianceControl(control);
    
    if (m_assessment_complete_callback) {
        m_assessment_complete_callback(control.control_id, status);
    }
    
    return true;
}

bool ComplianceReporting::RunFullAssessment() {
    for (auto framework : m_configuration.enabled_frameworks) {
        if (!RunComplianceAssessment(framework)) {
            return false;
        }
    }
    return true;
}

ComplianceStatus ComplianceReporting::AssessControl(const ComplianceControl& control) {
    switch (control.framework) {
        case ComplianceFramework::ISO_27001:
            return AssessISO27001Control(control);
        case ComplianceFramework::NIST_CSF:
            return AssessNISTControl(control);
        case ComplianceFramework::SOC_2:
            return AssessSOC2Control(control);
        case ComplianceFramework::GDPR:
            return AssessGDPRControl(control);
        case ComplianceFramework::HIPAA:
            return AssessHIPAAControl(control);
        case ComplianceFramework::PCI_DSS:
            return AssessPCIDSSControl(control);
        default:
            // Generic assessment logic
            if (control.is_automated && !control.automation_script.empty()) {
                // Execute automated assessment
                return ComplianceStatus::COMPLIANT; // Simplified
            } else {
                return ComplianceStatus::NOT_ASSESSED;
            }
    }
}

bool ComplianceReporting::AddAuditFinding(const AuditFinding& finding) {
    if (!ValidateFinding(finding)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_data_mutex);
    m_findings[finding.finding_id] = finding;
    
    // Update metrics
    m_metrics.finding_counts[finding.severity]++;
    
    // Trigger alert callback
    if (m_compliance_alert_callback && 
        (finding.severity == AuditSeverity::CRITICAL || finding.severity == AuditSeverity::HIGH)) {
        m_compliance_alert_callback(finding);
    }
    
    return true;
}

bool ComplianceReporting::UpdateAuditFinding(const AuditFinding& finding) {
    if (!ValidateFinding(finding)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_data_mutex);
    auto it = m_findings.find(finding.finding_id);
    if (it != m_findings.end()) {
        it->second = finding;
        return true;
    }
    return false;
}

bool ComplianceReporting::ResolveAuditFinding(const std::string& finding_id, const std::string& resolution_notes) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    auto it = m_findings.find(finding_id);
    if (it != m_findings.end()) {
        it->second.status = "RESOLVED";
        it->second.actual_resolution_date = std::chrono::system_clock::now();
        // Add resolution notes to custom fields
        it->second.custom_fields["resolution_notes"] = resolution_notes;
        return true;
    }
    return false;
}

std::vector<AuditFinding> ComplianceReporting::GetAuditFindings(AuditSeverity min_severity) const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    std::vector<AuditFinding> result;
    
    for (const auto& pair : m_findings) {
        if (pair.second.severity <= min_severity) {
            result.push_back(pair.second);
        }
    }
    
    return result;
}

std::vector<AuditFinding> ComplianceReporting::GetOpenFindings() const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    std::vector<AuditFinding> result;
    
    for (const auto& pair : m_findings) {
        if (pair.second.status != "RESOLVED" && pair.second.status != "CLOSED") {
            result.push_back(pair.second);
        }
    }
    
    return result;
}

std::vector<AuditFinding> ComplianceReporting::GetOverdueFindings() const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    std::vector<AuditFinding> result;
    auto now = std::chrono::system_clock::now();
    
    for (const auto& pair : m_findings) {
        if (pair.second.status != "RESOLVED" && 
            pair.second.status != "CLOSED" &&
            pair.second.target_resolution_date < now) {
            result.push_back(pair.second);
        }
    }
    
    m_metrics.overdue_findings = result.size();
    return result;
}

bool ComplianceReporting::CollectEvidence(const Evidence& evidence) {
    std::lock_guard<std::mutex> lock(m_queue_mutex);
    m_evidence_queue.push(evidence);
    return true;
}

bool ComplianceReporting::AddEvidence(const Evidence& evidence) {
    if (!ValidateEvidence(evidence)) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_data_mutex);
    m_evidence[evidence.evidence_id] = evidence;
    
    if (m_evidence_collected_callback) {
        m_evidence_collected_callback(evidence);
    }
    
    return true;
}

bool ComplianceReporting::RemoveEvidence(const std::string& evidence_id) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    auto it = m_evidence.find(evidence_id);
    if (it != m_evidence.end()) {
        // Remove physical file if exists
        if (std::filesystem::exists(it->second.file_path)) {
            std::filesystem::remove(it->second.file_path);
        }
        m_evidence.erase(it);
        return true;
    }
    return false;
}

std::vector<Evidence> ComplianceReporting::GetEvidence(const std::string& control_id) const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    std::vector<Evidence> result;
    
    for (const auto& pair : m_evidence) {
        if (control_id.empty() || 
            std::find(pair.second.related_controls.begin(), 
                     pair.second.related_controls.end(), 
                     control_id) != pair.second.related_controls.end()) {
            result.push_back(pair.second);
        }
    }
    
    return result;
}

bool ComplianceReporting::ValidateEvidenceIntegrity(const std::string& evidence_id) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    auto it = m_evidence.find(evidence_id);
    if (it != m_evidence.end()) {
        // Simplified integrity check - in real implementation, would verify hash
        return std::filesystem::exists(it->second.file_path);
    }
    return false;
}

ComplianceReport ComplianceReporting::GenerateComplianceReport(ComplianceFramework framework,
                                                             const std::chrono::system_clock::time_point& start_date,
                                                             const std::chrono::system_clock::time_point& end_date) {
    ComplianceReport report;
    report.report_id = GenerateReportId();
    report.report_name = "Compliance Report - " + ComplianceFrameworkToString(framework);
    report.framework = framework;
    report.generation_date = std::chrono::system_clock::now();
    report.period_start = start_date;
    report.period_end = end_date;
    report.generated_by = "WindowsControl Compliance System";
    report.organization = "Organization Name";
    report.scope = "Full System Assessment";
    
    // Get controls for this framework
    report.controls = GetComplianceControls(framework);
    report.total_controls = report.controls.size();
    
    // Count compliance status
    for (const auto& control : report.controls) {
        switch (control.status) {
            case ComplianceStatus::COMPLIANT:
                report.compliant_controls++;
                break;
            case ComplianceStatus::NON_COMPLIANT:
                report.non_compliant_controls++;
                break;
            case ComplianceStatus::PARTIALLY_COMPLIANT:
                report.partially_compliant_controls++;
                break;
            default:
                break;
        }
    }
    
    // Calculate overall compliance score
    report.overall_compliance_score = CalculateComplianceScore(report.controls);
    
    // Get findings for this period
    for (const auto& pair : m_findings) {
        if (pair.second.framework == framework &&
            pair.second.discovered_date >= start_date &&
            pair.second.discovered_date <= end_date) {
            report.findings.push_back(pair.second);
        }
    }
    
    // Get related evidence
    for (const auto& control : report.controls) {
        auto evidence = GetEvidence(control.control_id);
        report.evidence_list.insert(report.evidence_list.end(), evidence.begin(), evidence.end());
    }
    
    // Generate executive summary
    report.executive_summary.push_back("Overall compliance score: " + 
                                     std::to_string(report.overall_compliance_score) + "%");
    report.executive_summary.push_back("Total controls assessed: " + 
                                     std::to_string(report.total_controls));
    report.executive_summary.push_back("Compliant controls: " + 
                                     std::to_string(report.compliant_controls));
    report.executive_summary.push_back("Non-compliant controls: " + 
                                     std::to_string(report.non_compliant_controls));
    
    // Generate recommendations
    report.recommendations = GenerateRecommendations(report.findings);
    
    // Store report
    std::lock_guard<std::mutex> lock(m_data_mutex);
    m_reports[report.report_id] = report;
    
    if (m_report_generated_callback) {
        m_report_generated_callback(report);
    }
    
    return report;
}

bool ComplianceReporting::GenerateExecutiveSummary(const ComplianceReport& report, const std::string& output_path) {
    std::ofstream file(output_path);
    if (!file.is_open()) {
        return false;
    }
    
    file << "EXECUTIVE SUMMARY\n";
    file << "=================\n\n";
    file << "Report: " << report.report_name << "\n";
    file << "Framework: " << ComplianceFrameworkToString(report.framework) << "\n";
    file << "Period: " << std::put_time(std::localtime(&std::chrono::system_clock::to_time_t(report.period_start)), "%Y-%m-%d") 
         << " to " << std::put_time(std::localtime(&std::chrono::system_clock::to_time_t(report.period_end)), "%Y-%m-%d") << "\n\n";
    
    for (const auto& summary : report.executive_summary) {
        file << "• " << summary << "\n";
    }
    
    file << "\nKEY RECOMMENDATIONS:\n";
    for (const auto& recommendation : report.recommendations) {
        file << "• " << recommendation << "\n";
    }
    
    file.close();
    return true;
}

bool ComplianceReporting::ExportReport(const ComplianceReport& report, ReportFormat format, const std::string& output_path) {
    switch (format) {
        case ReportFormat::PDF:
            return GeneratePDFReport(report, output_path);
        case ReportFormat::HTML:
            return GenerateHTMLReport(report, output_path);
        case ReportFormat::JSON:
            return GenerateJSONReport(report, output_path);
        case ReportFormat::XML:
            return GenerateXMLReport(report, output_path);
        case ReportFormat::CSV:
            return GenerateCSVReport(report, output_path);
        default:
            return false;
    }
}

bool ComplianceReporting::StartRealTimeMonitoring() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_real_time_monitoring_active = true;
    return true;
}

bool ComplianceReporting::StopRealTimeMonitoring() {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_real_time_monitoring_active = false;
    return true;
}

bool ComplianceReporting::IsRealTimeMonitoringActive() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_real_time_monitoring_active;
}

ComplianceMetrics ComplianceReporting::GetComplianceMetrics() const {
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    
    // Update metrics with current data
    ComplianceMetrics metrics = m_metrics;
    
    // Calculate framework scores
    for (auto framework : m_configuration.enabled_frameworks) {
        auto controls = GetComplianceControls(framework);
        metrics.framework_scores[framework] = CalculateComplianceScore(controls);
    }
    
    // Calculate category scores
    std::map<ControlCategory, std::vector<ComplianceControl>> category_controls;
    for (const auto& pair : m_controls) {
        category_controls[pair.second.category].push_back(pair.second);
    }
    
    for (const auto& pair : category_controls) {
        metrics.category_scores[pair.first] = CalculateComplianceScore(pair.second);
    }
    
    return metrics;
}

std::map<std::string, double> ComplianceReporting::GetTrendAnalysis(const std::chrono::days& period) const {
    std::map<std::string, double> trends;
    
    // Simplified trend analysis
    auto now = std::chrono::system_clock::now();
    auto start_date = now - period;
    
    // Calculate compliance trend
    double current_score = m_metrics.overall_compliance_percentage;
    double previous_score = current_score - 5.0; // Simplified calculation
    
    trends["compliance_trend"] = current_score - previous_score;
    trends["finding_trend"] = -2.0; // Decreasing findings is good
    trends["resolution_trend"] = 1.5; // Improving resolution time
    
    return trends;
}

std::vector<std::string> ComplianceReporting::GetComplianceGaps() const {
    auto controls = GetComplianceControls();
    return AnalyzeComplianceGaps(controls);
}

std::vector<std::string> ComplianceReporting::GetRecommendations() const {
    auto findings = GetOpenFindings();
    return GenerateRecommendations(findings);
}

// Integration methods
bool ComplianceReporting::IntegrateWithThreatHunting(std::shared_ptr<ThreatHunting> threat_hunting) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_threat_hunting = threat_hunting;
    return true;
}

bool ComplianceReporting::IntegrateWithAdvancedAnalysis(std::shared_ptr<AdvancedThreatAnalysis> advanced_analysis) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_advanced_analysis = advanced_analysis;
    return true;
}

bool ComplianceReporting::IntegrateWithMLEngine(std::shared_ptr<MLIntegrationEngine> ml_engine) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_ml_engine = ml_engine;
    return true;
}

// Callback setters
void ComplianceReporting::SetComplianceAlertCallback(ComplianceAlertCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_compliance_alert_callback = callback;
}

void ComplianceReporting::SetReportGeneratedCallback(ReportGeneratedCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_report_generated_callback = callback;
}

void ComplianceReporting::SetAssessmentCompleteCallback(AssessmentCompleteCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_assessment_complete_callback = callback;
}

void ComplianceReporting::SetEvidenceCollectedCallback(EvidenceCollectedCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_evidence_collected_callback = callback;
}

// Data export/import
bool ComplianceReporting::ExportComplianceData(const std::string& file_path, const std::string& format) {
    if (format == "json") {
        return GenerateJSONReport(ComplianceReport{}, file_path); // Simplified
    }
    return false;
}

bool ComplianceReporting::ImportComplianceData(const std::string& file_path, const std::string& format) {
    // Simplified implementation
    return std::filesystem::exists(file_path);
}

// Private methods implementation

bool ComplianceReporting::LoadDefaultControls() {
    // Load default ISO 27001 controls
    ComplianceControl access_control;
    access_control.control_id = "ISO27001_A.9.1.1";
    access_control.control_name = "Access Control Policy";
    access_control.description = "An access control policy shall be established, documented and reviewed based on business and information security requirements.";
    access_control.framework = ComplianceFramework::ISO_27001;
    access_control.category = ControlCategory::ACCESS_CONTROL;
    access_control.status = ComplianceStatus::NOT_ASSESSED;
    access_control.compliance_score = 0.0;
    access_control.responsible_party = "IT Security Team";
    access_control.is_automated = false;
    access_control.priority = 1;
    AddComplianceControl(access_control);

    // Load default NIST controls
    ComplianceControl identify_control;
    identify_control.control_id = "NIST_ID.AM-1";
    identify_control.control_name = "Physical devices and systems within the organization are inventoried";
    identify_control.description = "Develop and maintain an inventory of physical devices and systems within the organization.";
    identify_control.framework = ComplianceFramework::NIST_CSF;
    identify_control.category = ControlCategory::ASSET_MANAGEMENT;
    identify_control.status = ComplianceStatus::NOT_ASSESSED;
    identify_control.compliance_score = 0.0;
    identify_control.responsible_party = "Asset Management Team";
    identify_control.is_automated = true;
    identify_control.automation_script = "asset_inventory_scan.ps1";
    identify_control.priority = 2;
    AddComplianceControl(identify_control);

    // Load default SOC 2 controls
    ComplianceControl soc2_control;
    soc2_control.control_id = "SOC2_CC6.1";
    soc2_control.control_name = "Logical and Physical Access Controls";
    soc2_control.description = "The entity implements logical and physical access controls to protect against threats from sources outside its system boundaries.";
    soc2_control.framework = ComplianceFramework::SOC_2;
    soc2_control.category = ControlCategory::ACCESS_CONTROL;
    soc2_control.status = ComplianceStatus::NOT_ASSESSED;
    soc2_control.compliance_score = 0.0;
    soc2_control.responsible_party = "Security Operations";
    soc2_control.is_automated = false;
    soc2_control.priority = 1;
    AddComplianceControl(soc2_control);

    return true;
}

bool ComplianceReporting::LoadFrameworkControls(ComplianceFramework framework) {
    // Load framework-specific controls
    switch (framework) {
        case ComplianceFramework::ISO_27001:
            // Load additional ISO 27001 controls
            break;
        case ComplianceFramework::NIST_CSF:
            // Load additional NIST controls
            break;
        case ComplianceFramework::SOC_2:
            // Load additional SOC 2 controls
            break;
        default:
            break;
    }
    return true;
}

// Threading methods
void ComplianceReporting::AssessmentThread() {
    while (!m_shutdown_requested) {
        std::string control_id;
        
        {
            std::lock_guard<std::mutex> lock(m_queue_mutex);
            if (!m_assessment_queue.empty()) {
                control_id = m_assessment_queue.front();
                m_assessment_queue.pop();
            }
        }
        
        if (!control_id.empty()) {
            RunControlAssessment(control_id);
        } else {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
}

void ComplianceReporting::MonitoringThread() {
    while (!m_shutdown_requested && m_real_time_monitoring_active) {
        // Perform real-time monitoring tasks
        // Check for compliance violations
        // Monitor system changes that affect compliance
        
        std::this_thread::sleep_for(std::chrono::minutes(5));
    }
}

void ComplianceReporting::ReportGenerationThread() {
    while (!m_shutdown_requested) {
        if (m_configuration.auto_generate_reports) {
            // Generate periodic reports
            for (auto framework : m_configuration.enabled_frameworks) {
                auto now = std::chrono::system_clock::now();
                auto start_date = now - std::chrono::hours(24 * 30); // Last 30 days
                
                auto report = GenerateComplianceReport(framework, start_date, now);
                
                // Export in configured formats
                for (auto format : m_configuration.output_formats) {
                    std::string filename = m_configuration.output_directory + "/" + 
                                         report.report_id + "." + ReportFormatToString(format);
                    ExportReport(report, format, filename);
                }
            }
        }
        
        std::this_thread::sleep_for(m_configuration.report_generation_frequency);
    }
}

void ComplianceReporting::EvidenceCollectionThread() {
    while (!m_shutdown_requested) {
        Evidence evidence;
        
        {
            std::lock_guard<std::mutex> lock(m_queue_mutex);
            if (!m_evidence_queue.empty()) {
                evidence = m_evidence_queue.front();
                m_evidence_queue.pop();
            }
        }
        
        if (!evidence.evidence_id.empty()) {
            AddEvidence(evidence);
        } else {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    }
}

void ComplianceReporting::CleanupThread() {
    while (!m_shutdown_requested) {
        CleanupOldReports();
        CleanupOldEvidence();
        OptimizeDataStructures();
        
        std::this_thread::sleep_for(std::chrono::hours(24)); // Daily cleanup
    }
}

// Assessment methods for different frameworks
ComplianceStatus ComplianceReporting::AssessISO27001Control(const ComplianceControl& control) {
    // Simplified ISO 27001 assessment logic
    if (control.is_automated && !control.automation_script.empty()) {
        // Execute automated assessment script
        return ComplianceStatus::COMPLIANT;
    } else {
        // Manual assessment required
        return ComplianceStatus::NOT_ASSESSED;
    }
}

ComplianceStatus ComplianceReporting::AssessNISTControl(const ComplianceControl& control) {
    // Simplified NIST assessment logic
    if (control.category == ControlCategory::ASSET_MANAGEMENT && control.is_automated) {
        // Check asset inventory
        return ComplianceStatus::COMPLIANT;
    }
    return ComplianceStatus::PARTIALLY_COMPLIANT;
}

ComplianceStatus ComplianceReporting::AssessSOC2Control(const ComplianceControl& control) {
    // Simplified SOC 2 assessment logic
    if (control.category == ControlCategory::ACCESS_CONTROL) {
        // Check access control implementation
        return ComplianceStatus::COMPLIANT;
    }
    return ComplianceStatus::NOT_ASSESSED;
}

ComplianceStatus ComplianceReporting::AssessGDPRControl(const ComplianceControl& control) {
    // Simplified GDPR assessment logic
    return ComplianceStatus::PARTIALLY_COMPLIANT;
}

ComplianceStatus ComplianceReporting::AssessHIPAAControl(const ComplianceControl& control) {
    // Simplified HIPAA assessment logic
    return ComplianceStatus::COMPLIANT;
}

ComplianceStatus ComplianceReporting::AssessPCIDSSControl(const ComplianceControl& control) {
    // Simplified PCI DSS assessment logic
    return ComplianceStatus::NON_COMPLIANT;
}

// Evidence collection methods
bool ComplianceReporting::CollectSystemLogs(const std::string& control_id) {
    Evidence evidence;
    evidence.evidence_id = GenerateEvidenceId();
    evidence.name = "System Logs for " + control_id;
    evidence.description = "Collected system logs for compliance assessment";
    evidence.type = EvidenceType::LOG_FILE;
    evidence.file_path = m_configuration.output_directory + "/logs/" + evidence.evidence_id + ".log";
    evidence.collected_date = std::chrono::system_clock::now();
    evidence.collected_by = "Automated System";
    evidence.source_system = "Windows Event Log";
    evidence.related_controls.push_back(control_id);
    evidence.is_sensitive = false;
    evidence.retention_period = "7 years";
    
    return CollectEvidence(evidence);
}

bool ComplianceReporting::CollectConfigurationFiles(const std::string& control_id) {
    Evidence evidence;
    evidence.evidence_id = GenerateEvidenceId();
    evidence.name = "Configuration Files for " + control_id;
    evidence.description = "System configuration files for compliance verification";
    evidence.type = EvidenceType::CONFIGURATION_FILE;
    evidence.file_path = m_configuration.output_directory + "/configs/" + evidence.evidence_id + ".cfg";
    evidence.collected_date = std::chrono::system_clock::now();
    evidence.collected_by = "Automated System";
    evidence.source_system = "System Configuration";
    evidence.related_controls.push_back(control_id);
    evidence.is_sensitive = true;
    evidence.retention_period = "7 years";
    
    return CollectEvidence(evidence);
}

bool ComplianceReporting::CollectSecurityPolicies(const std::string& control_id) {
    Evidence evidence;
    evidence.evidence_id = GenerateEvidenceId();
    evidence.name = "Security Policies for " + control_id;
    evidence.description = "Security policies and procedures documentation";
    evidence.type = EvidenceType::POLICY;
    evidence.file_path = m_configuration.output_directory + "/policies/" + evidence.evidence_id + ".pdf";
    evidence.collected_date = std::chrono::system_clock::now();
    evidence.collected_by = "Compliance Team";
    evidence.source_system = "Document Management System";
    evidence.related_controls.push_back(control_id);
    evidence.is_sensitive = false;
    evidence.retention_period = "7 years";
    
    return CollectEvidence(evidence);
}

bool ComplianceReporting::CollectNetworkScans(const std::string& control_id) {
    Evidence evidence;
    evidence.evidence_id = GenerateEvidenceId();
    evidence.name = "Network Scan Results for " + control_id;
    evidence.description = "Network vulnerability scan results";
    evidence.type = EvidenceType::SCAN_RESULT;
    evidence.file_path = m_configuration.output_directory + "/scans/" + evidence.evidence_id + ".xml";
    evidence.collected_date = std::chrono::system_clock::now();
    evidence.collected_by = "Security Scanner";
    evidence.source_system = "Network Scanner";
    evidence.related_controls.push_back(control_id);
    evidence.is_sensitive = true;
    evidence.retention_period = "3 years";
    
    return CollectEvidence(evidence);
}

bool ComplianceReporting::CollectVulnerabilityScans(const std::string& control_id) {
    Evidence evidence;
    evidence.evidence_id = GenerateEvidenceId();
    evidence.name = "Vulnerability Scan Results for " + control_id;
    evidence.description = "System vulnerability assessment results";
    evidence.type = EvidenceType::SCAN_RESULT;
    evidence.file_path = m_configuration.output_directory + "/vulnscans/" + evidence.evidence_id + ".json";
    evidence.collected_date = std::chrono::system_clock::now();
    evidence.collected_by = "Vulnerability Scanner";
    evidence.source_system = "Vulnerability Assessment Tool";
    evidence.related_controls.push_back(control_id);
    evidence.is_sensitive = true;
    evidence.retention_period = "3 years";
    
    return CollectEvidence(evidence);
}

// Report generation methods
bool ComplianceReporting::GeneratePDFReport(const ComplianceReport& report, const std::string& output_path) {
    // Simplified PDF generation - in real implementation would use PDF library
    std::ofstream file(output_path + ".txt"); // Generate text file instead
    if (!file.is_open()) {
        return false;
    }
    
    file << "COMPLIANCE REPORT (PDF Format)\n";
    file << "==============================\n\n";
    file << "Report ID: " << report.report_id << "\n";
    file << "Framework: " << ComplianceFrameworkToString(report.framework) << "\n";
    file << "Overall Score: " << report.overall_compliance_score << "%\n";
    file << "Total Controls: " << report.total_controls << "\n";
    file << "Compliant: " << report.compliant_controls << "\n";
    file << "Non-Compliant: " << report.non_compliant_controls << "\n\n";
    
    file << "FINDINGS:\n";
    for (const auto& finding : report.findings) {
        file << "- " << finding.title << " (" << AuditSeverityToString(finding.severity) << ")\n";
    }
    
    file.close();
    return true;
}

bool ComplianceReporting::GenerateHTMLReport(const ComplianceReport& report, const std::string& output_path) {
    std::ofstream file(output_path);
    if (!file.is_open()) {
        return false;
    }
    
    file << "<!DOCTYPE html>\n<html>\n<head>\n";
    file << "<title>Compliance Report - " << ComplianceFrameworkToString(report.framework) << "</title>\n";
    file << "<style>\n";
    file << "body { font-family: Arial, sans-serif; margin: 20px; }\n";
    file << ".header { background-color: #f0f0f0; padding: 20px; border-radius: 5px; }\n";
    file << ".metric { display: inline-block; margin: 10px; padding: 10px; background-color: #e0e0e0; border-radius: 3px; }\n";
    file << ".finding { margin: 10px 0; padding: 10px; border-left: 4px solid #ff6b6b; background-color: #fff5f5; }\n";
    file << ".critical { border-left-color: #ff0000; }\n";
    file << ".high { border-left-color: #ff6600; }\n";
    file << ".medium { border-left-color: #ffcc00; }\n";
    file << ".low { border-left-color: #00cc00; }\n";
    file << "</style>\n</head>\n<body>\n";
    
    file << "<div class='header'>\n";
    file << "<h1>Compliance Report</h1>\n";
    file << "<h2>" << ComplianceFrameworkToString(report.framework) << "</h2>\n";
    file << "<p>Generated: " << std::put_time(std::localtime(&std::chrono::system_clock::to_time_t(report.generation_date)), "%Y-%m-%d %H:%M:%S") << "</p>\n";
    file << "</div>\n\n";
    
    file << "<h3>Compliance Metrics</h3>\n";
    file << "<div class='metric'>Overall Score: " << report.overall_compliance_score << "%</div>\n";
    file << "<div class='metric'>Total Controls: " << report.total_controls << "</div>\n";
    file << "<div class='metric'>Compliant: " << report.compliant_controls << "</div>\n";
    file << "<div class='metric'>Non-Compliant: " << report.non_compliant_controls << "</div>\n\n";
    
    file << "<h3>Audit Findings</h3>\n";
    for (const auto& finding : report.findings) {
        std::string severity_class = AuditSeverityToString(finding.severity);
        std::transform(severity_class.begin(), severity_class.end(), severity_class.begin(), ::tolower);
        
        file << "<div class='finding " << severity_class << "'>\n";
        file << "<h4>" << finding.title << "</h4>\n";
        file << "<p><strong>Severity:</strong> " << AuditSeverityToString(finding.severity) << "</p>\n";
        file << "<p><strong>Description:</strong> " << finding.description << "</p>\n";
        file << "<p><strong>Recommendation:</strong> " << finding.recommendation << "</p>\n";
        file << "</div>\n";
    }
    
    file << "</body>\n</html>";
    file.close();
    return true;
}

bool ComplianceReporting::GenerateJSONReport(const ComplianceReport& report, const std::string& output_path) {
    std::ofstream file(output_path);
    if (!file.is_open()) {
        return false;
    }
    
    file << "{\n";
    file << "  \"report_id\": \"" << report.report_id << "\",\n";
    file << "  \"report_name\": \"" << report.report_name << "\",\n";
    file << "  \"framework\": \"" << ComplianceFrameworkToString(report.framework) << "\",\n";
    file << "  \"generation_date\": \"" << std::put_time(std::localtime(&std::chrono::system_clock::to_time_t(report.generation_date)), "%Y-%m-%d %H:%M:%S") << "\",\n";
    file << "  \"overall_compliance_score\": " << report.overall_compliance_score << ",\n";
    file << "  \"total_controls\": " << report.total_controls << ",\n";
    file << "  \"compliant_controls\": " << report.compliant_controls << ",\n";
    file << "  \"non_compliant_controls\": " << report.non_compliant_controls << ",\n";
    file << "  \"findings\": [\n";
    
    for (size_t i = 0; i < report.findings.size(); ++i) {
        const auto& finding = report.findings[i];
        file << "    {\n";
        file << "      \"finding_id\": \"" << finding.finding_id << "\",\n";
        file << "      \"title\": \"" << finding.title << "\",\n";
        file << "      \"severity\": \"" << AuditSeverityToString(finding.severity) << "\",\n";
        file << "      \"description\": \"" << finding.description << "\",\n";
        file << "      \"recommendation\": \"" << finding.recommendation << "\"\n";
        file << "    }";
        if (i < report.findings.size() - 1) file << ",";
        file << "\n";
    }
    
    file << "  ]\n";
    file << "}";
    file.close();
    return true;
}

bool ComplianceReporting::GenerateXMLReport(const ComplianceReport& report, const std::string& output_path) {
    std::ofstream file(output_path);
    if (!file.is_open()) {
        return false;
    }
    
    file << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    file << "<compliance_report>\n";
    file << "  <report_id>" << report.report_id << "</report_id>\n";
    file << "  <report_name>" << report.report_name << "</report_name>\n";
    file << "  <framework>" << ComplianceFrameworkToString(report.framework) << "</framework>\n";
    file << "  <generation_date>" << std::put_time(std::localtime(&std::chrono::system_clock::to_time_t(report.generation_date)), "%Y-%m-%d %H:%M:%S") << "</generation_date>\n";
    file << "  <overall_compliance_score>" << report.overall_compliance_score << "</overall_compliance_score>\n";
    file << "  <total_controls>" << report.total_controls << "</total_controls>\n";
    file << "  <compliant_controls>" << report.compliant_controls << "</compliant_controls>\n";
    file << "  <non_compliant_controls>" << report.non_compliant_controls << "</non_compliant_controls>\n";
    file << "  <findings>\n";
    
    for (const auto& finding : report.findings) {
        file << "    <finding>\n";
        file << "      <finding_id>" << finding.finding_id << "</finding_id>\n";
        file << "      <title>" << finding.title << "</title>\n";
        file << "      <severity>" << AuditSeverityToString(finding.severity) << "</severity>\n";
        file << "      <description>" << finding.description << "</description>\n";
        file << "      <recommendation>" << finding.recommendation << "</recommendation>\n";
        file << "    </finding>\n";
    }
    
    file << "  </findings>\n";
    file << "</compliance_report>";
    file.close();
    return true;
}

bool ComplianceReporting::GenerateCSVReport(const ComplianceReport& report, const std::string& output_path) {
    std::ofstream file(output_path);
    if (!file.is_open()) {
        return false;
    }
    
    file << "Finding ID,Title,Severity,Description,Recommendation,Status\n";
    
    for (const auto& finding : report.findings) {
        file << "\"" << finding.finding_id << "\",";
        file << "\"" << finding.title << "\",";
        file << "\"" << AuditSeverityToString(finding.severity) << "\",";
        file << "\"" << finding.description << "\",";
        file << "\"" << finding.recommendation << "\",";
        file << "\"" << finding.status << "\"\n";
    }
    
    file.close();
    return true;
}

// Analysis methods
double ComplianceReporting::CalculateComplianceScore(const std::vector<ComplianceControl>& controls) {
    if (controls.empty()) {
        return 0.0;
    }
    
    int compliant_count = 0;
    int partially_compliant_count = 0;
    
    for (const auto& control : controls) {
        if (control.status == ComplianceStatus::COMPLIANT) {
            compliant_count++;
        } else if (control.status == ComplianceStatus::PARTIALLY_COMPLIANT) {
            partially_compliant_count++;
        }
    }
    
    // Full points for compliant, half points for partially compliant
    double score = (compliant_count + (partially_compliant_count * 0.5)) / controls.size() * 100.0;
    return score;
}

std::vector<std::string> ComplianceReporting::AnalyzeComplianceGaps(const std::vector<ComplianceControl>& controls) {
    std::vector<std::string> gaps;
    
    for (const auto& control : controls) {
        if (control.status == ComplianceStatus::NON_COMPLIANT) {
            gaps.push_back("Non-compliant control: " + control.control_name + " (" + control.control_id + ")");
        } else if (control.status == ComplianceStatus::NOT_ASSESSED) {
            gaps.push_back("Unassessed control: " + control.control_name + " (" + control.control_id + ")");
        }
    }
    
    return gaps;
}

std::vector<std::string> ComplianceReporting::GenerateRecommendations(const std::vector<AuditFinding>& findings) {
    std::vector<std::string> recommendations;
    
    // Count findings by severity
    std::map<AuditSeverity, int> severity_counts;
    for (const auto& finding : findings) {
        severity_counts[finding.severity]++;
    }
    
    if (severity_counts[AuditSeverity::CRITICAL] > 0) {
        recommendations.push_back("Immediately address " + std::to_string(severity_counts[AuditSeverity::CRITICAL]) + " critical findings");
    }
    
    if (severity_counts[AuditSeverity::HIGH] > 0) {
        recommendations.push_back("Prioritize resolution of " + std::to_string(severity_counts[AuditSeverity::HIGH]) + " high-severity findings");
    }
    
    if (severity_counts[AuditSeverity::MEDIUM] > 5) {
        recommendations.push_back("Develop remediation plan for medium-severity findings");
    }
    
    recommendations.push_back("Implement automated compliance monitoring");
    recommendations.push_back("Establish regular compliance assessment schedule");
    recommendations.push_back("Enhance evidence collection and documentation processes");
    
    return recommendations;
}

// Utility methods
std::string ComplianceReporting::GenerateReportId() {
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
    
    std::stringstream ss;
    ss << "RPT_" << std::put_time(std::localtime(&time_t), "%Y%m%d_%H%M%S") << "_" << std::setfill('0') << std::setw(3) << ms.count();
    return ss.str();
}

std::string ComplianceReporting::GenerateFindingId() {
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
    
    std::stringstream ss;
    ss << "FND_" << std::put_time(std::localtime(&time_t), "%Y%m%d_%H%M%S") << "_" << std::setfill('0') << std::setw(3) << ms.count();
    return ss.str();
}

std::string ComplianceReporting::GenerateEvidenceId() {
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % 1000;
    
    std::stringstream ss;
    ss << "EVD_" << std::put_time(std::localtime(&time_t), "%Y%m%d_%H%M%S") << "_" << std::setfill('0') << std::setw(3) << ms.count();
    return ss.str();
}

uint64_t ComplianceReporting::GetCurrentTimestampMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

bool ComplianceReporting::ValidateControl(const ComplianceControl& control) {
    return !control.control_id.empty() && !control.control_name.empty();
}

bool ComplianceReporting::ValidateFinding(const AuditFinding& finding) {
    return !finding.finding_id.empty() && !finding.title.empty();
}

bool ComplianceReporting::ValidateEvidence(const Evidence& evidence) {
    return !evidence.evidence_id.empty() && !evidence.name.empty();
}

void ComplianceReporting::CleanupOldReports() {
    auto cutoff_date = std::chrono::system_clock::now() - std::chrono::hours(24 * m_configuration.retention_days);
    
    std::lock_guard<std::mutex> lock(m_data_mutex);
    auto it = m_reports.begin();
    while (it != m_reports.end()) {
        if (it->second.generation_date < cutoff_date) {
            // Remove physical file if exists
            if (!it->second.output_path.empty() && std::filesystem::exists(it->second.output_path)) {
                std::filesystem::remove(it->second.output_path);
            }
            it = m_reports.erase(it);
        } else {
            ++it;
        }
    }
}

void ComplianceReporting::CleanupOldEvidence() {
    auto cutoff_date = std::chrono::system_clock::now() - std::chrono::hours(24 * m_configuration.retention_days);
    
    std::lock_guard<std::mutex> lock(m_data_mutex);
    auto it = m_evidence.begin();
    while (it != m_evidence.end()) {
        if (it->second.collected_date < cutoff_date) {
            // Remove physical file if exists
            if (std::filesystem::exists(it->second.file_path)) {
                std::filesystem::remove(it->second.file_path);
            }
            it = m_evidence.erase(it);
        } else {
            ++it;
        }
    }
}

void ComplianceReporting::OptimizeDataStructures() {
    // Optimize data structures for better performance
    // This could include defragmentation, indexing, etc.
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    // Simple optimization: remove resolved findings older than 1 year
    auto cutoff_date = std::chrono::system_clock::now() - std::chrono::hours(24 * 365);
    auto it = m_findings.begin();
    while (it != m_findings.end()) {
        if ((it->second.status == "RESOLVED" || it->second.status == "CLOSED") &&
            it->second.actual_resolution_date < cutoff_date) {
            it = m_findings.erase(it);
        } else {
            ++it;
        }
    }
}

// String conversion utilities
std::string ComplianceReporting::ComplianceFrameworkToString(ComplianceFramework framework) {
    switch (framework) {
        case ComplianceFramework::ISO_27001: return "ISO 27001";
        case ComplianceFramework::NIST_CSF: return "NIST Cybersecurity Framework";
        case ComplianceFramework::SOC_2: return "SOC 2";
        case ComplianceFramework::GDPR: return "GDPR";
        case ComplianceFramework::HIPAA: return "HIPAA";
        case ComplianceFramework::PCI_DSS: return "PCI DSS";
        case ComplianceFramework::CIS_CONTROLS: return "CIS Controls";
        case ComplianceFramework::COBIT: return "COBIT";
        case ComplianceFramework::FISMA: return "FISMA";
        case ComplianceFramework::SOX: return "SOX";
        case ComplianceFramework::CUSTOM: return "Custom";
        default: return "Unknown";
    }
}

std::string ComplianceReporting::ComplianceStatusToString(ComplianceStatus status) {
    switch (status) {
        case ComplianceStatus::COMPLIANT: return "Compliant";
        case ComplianceStatus::NON_COMPLIANT: return "Non-Compliant";
        case ComplianceStatus::PARTIALLY_COMPLIANT: return "Partially Compliant";
        case ComplianceStatus::NOT_ASSESSED: return "Not Assessed";
        case ComplianceStatus::REMEDIATION_REQUIRED: return "Remediation Required";
        case ComplianceStatus::UNDER_REVIEW: return "Under Review";
        default: return "Unknown";
    }
}

std::string ComplianceReporting::AuditSeverityToString(AuditSeverity severity) {
    switch (severity) {
        case AuditSeverity::CRITICAL: return "Critical";
        case AuditSeverity::HIGH: return "High";
        case AuditSeverity::MEDIUM: return "Medium";
        case AuditSeverity::LOW: return "Low";
        case AuditSeverity::INFORMATIONAL: return "Informational";
        default: return "Unknown";
    }
}

std::string ComplianceReporting::ControlCategoryToString(ControlCategory category) {
    switch (category) {
        case ControlCategory::ACCESS_CONTROL: return "Access Control";
        case ControlCategory::ASSET_MANAGEMENT: return "Asset Management";
        case ControlCategory::CRYPTOGRAPHY: return "Cryptography";
        case ControlCategory::COMMUNICATIONS_SECURITY: return "Communications Security";
        case ControlCategory::SYSTEM_ACQUISITION: return "System Acquisition";
        case ControlCategory::SYSTEM_DEVELOPMENT: return "System Development";
        case ControlCategory::SYSTEM_MAINTENANCE: return "System Maintenance";
        case ControlCategory::INCIDENT_RESPONSE: return "Incident Response";
        case ControlCategory::BUSINESS_CONTINUITY: return "Business Continuity";
        case ControlCategory::SUPPLIER_RELATIONSHIPS: return "Supplier Relationships";
        case ControlCategory::INFORMATION_SECURITY_MONITORING: return "Information Security Monitoring";
        case ControlCategory::OPERATIONS_SECURITY: return "Operations Security";
        case ControlCategory::HUMAN_RESOURCE_SECURITY: return "Human Resource Security";
        case ControlCategory::PHYSICAL_SECURITY: return "Physical Security";
        case ControlCategory::ORGANIZATION_SECURITY: return "Organization Security";
        default: return "Unknown";
    }
}

std::string ComplianceReporting::EvidenceTypeToString(EvidenceType type) {
    switch (type) {
        case EvidenceType::LOG_FILE: return "Log File";
        case EvidenceType::CONFIGURATION_FILE: return "Configuration File";
        case EvidenceType::SCREENSHOT: return "Screenshot";
        case EvidenceType::DOCUMENT: return "Document";
        case EvidenceType::CERTIFICATE: return "Certificate";
        case EvidenceType::POLICY: return "Policy";
        case EvidenceType::PROCEDURE: return "Procedure";
        case EvidenceType::SCAN_RESULT: return "Scan Result";
        case EvidenceType::INTERVIEW_NOTES: return "Interview Notes";
        case EvidenceType::OBSERVATION: return "Observation";
        default: return "Unknown";
    }
}

std::string ComplianceReporting::ReportFormatToString(ReportFormat format) {
    switch (format) {
        case ReportFormat::PDF: return "pdf";
        case ReportFormat::HTML: return "html";
        case ReportFormat::JSON: return "json";
        case ReportFormat::XML: return "xml";
        case ReportFormat::CSV: return "csv";
        case ReportFormat::EXCEL: return "xlsx";
        default: return "unknown";
    }
}

} // namespace WindowsControl
        case ControlCategory::COMMUNICATIONS_SECURITY: return "Communications Security";
        case ControlCategory::SYSTEM_ACQUISITION: return "System Acquisition";
        case ControlCategory::SYSTEM_DEVELOPMENT: return "System Development";
        case ControlCategory::SYSTEM_MAINTENANCE: return "System Maintenance";
        case ControlCategory::INCIDENT_RESPONSE: return "Incident Response";
        case ControlCategory::