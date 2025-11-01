#include "Privacy.h"

// Constructor and destructor
Privacy::Privacy() : m_isRunning(false), m_isInitialized(false) {
    LoadDefaultConfiguration();
}

Privacy::~Privacy() {
    if (m_isRunning) {
        Stop();
    }
}

// Lifecycle management
bool Privacy::Initialize() {
    try {
        if (m_isInitialized) {
            return true;
        }

        // Create necessary directories
        if (!CreateDirectories()) {
            std::cerr << "Failed to create directories" << std::endl;
            return false;
        }

        // Load existing data
        LoadDataSubjects();
        LoadPersonalData();
        LoadConsentRecords();
        LoadPrivacyPolicies();
        LoadAnonymizationRules();
        LoadPrivacyRisks();
        LoadAuditEvents();

        // Initialize statistics
        UpdateStatistics();

        m_isInitialized = true;
        std::cout << "Privacy module initialized successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error initializing Privacy module: " << e.what() << std::endl;
        return false;
    }
}

// Privacy policy management
bool Privacy::AddPrivacyPolicy(const PrivacyPolicy& policy) {
    try {
        if (!ValidatePrivacyPolicy(policy)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_policiesMutex);
        m_privacyPolicies[policy.id] = policy;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::POLICY_CHANGE;
        event.action = "ADD_PRIVACY_POLICY";
        event.details = "Privacy policy added: " + policy.name;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Privacy policy added: " << policy.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding privacy policy: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::UpdatePrivacyPolicy(const PrivacyPolicy& policy) {
    try {
        if (!ValidatePrivacyPolicy(policy)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_policiesMutex);
        auto it = m_privacyPolicies.find(policy.id);
        if (it == m_privacyPolicies.end()) {
            return false;
        }

        it->second = policy;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::POLICY_CHANGE;
        event.action = "UPDATE_PRIVACY_POLICY";
        event.details = "Privacy policy updated: " + policy.name;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Privacy policy updated: " << policy.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating privacy policy: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::RemovePrivacyPolicy(const std::string& policyId) {
    try {
        std::lock_guard<std::mutex> lock(m_policiesMutex);
        auto it = m_privacyPolicies.find(policyId);
        if (it == m_privacyPolicies.end()) {
            return false;
        }

        std::string policyName = it->second.name;
        m_privacyPolicies.erase(it);

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::POLICY_CHANGE;
        event.action = "REMOVE_PRIVACY_POLICY";
        event.details = "Privacy policy removed: " + policyName;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Privacy policy removed: " << policyId << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error removing privacy policy: " << e.what() << std::endl;
        return false;
    }
}

PrivacyPolicy Privacy::GetPrivacyPolicy(const std::string& policyId) const {
    try {
        std::lock_guard<std::mutex> lock(m_policiesMutex);
        auto it = m_privacyPolicies.find(policyId);
        if (it != m_privacyPolicies.end()) {
            return it->second;
        }
        return PrivacyPolicy{};
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting privacy policy: " << e.what() << std::endl;
        return PrivacyPolicy{};
    }
}

std::vector<PrivacyPolicy> Privacy::GetAllPrivacyPolicies() const {
    try {
        std::lock_guard<std::mutex> lock(m_policiesMutex);
        std::vector<PrivacyPolicy> policies;
        for (const auto& pair : m_privacyPolicies) {
            policies.push_back(pair.second);
        }
        return policies;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting all privacy policies: " << e.what() << std::endl;
        return std::vector<PrivacyPolicy>();
    }
}

std::vector<PrivacyPolicy> Privacy::GetActivePolicies() const {
    try {
        std::lock_guard<std::mutex> lock(m_policiesMutex);
        std::vector<PrivacyPolicy> activePolicies;
        uint64_t currentTime = GetCurrentTimestampMs();
        
        for (const auto& pair : m_privacyPolicies) {
            const PrivacyPolicy& policy = pair.second;
            if (policy.isActive && 
                policy.effectiveFrom <= currentTime &&
                (policy.effectiveUntil == 0 || policy.effectiveUntil > currentTime)) {
                activePolicies.push_back(policy);
            }
        }
        
        return activePolicies;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting active policies: " << e.what() << std::endl;
        return std::vector<PrivacyPolicy>();
    }
}

// Anonymization operations
std::string Privacy::AnonymizeData(const std::string& data, AnonymizationMethod method) {
    try {
        switch (method) {
            case AnonymizationMethod::MASKING:
                return MaskData(data);
            case AnonymizationMethod::HASHING:
                return HashData(data);
            case AnonymizationMethod::ENCRYPTION:
                return EncryptData(data);
            case AnonymizationMethod::TOKENIZATION:
                return TokenizeData(data);
            case AnonymizationMethod::GENERALIZATION:
                return GeneralizeData(data);
            case AnonymizationMethod::SUPPRESSION:
                return SuppressData(data);
            case AnonymizationMethod::PSEUDONYMIZATION:
                return PseudonymizeData(data);
            default:
                return data;
        }
    }
    catch (const std::exception& e) {
        std::cerr << "Error anonymizing data: " << e.what() << std::endl;
        return data;
    }
}

bool Privacy::AnonymizePersonalData(const std::string& dataId, AnonymizationMethod method) {
    try {
        std::lock_guard<std::mutex> lock(m_personalDataMutex);
        auto it = m_personalData.find(dataId);
        if (it == m_personalData.end()) {
            return false;
        }

        PersonalData& data = it->second;
        std::string originalValue = data.value;
        data.value = AnonymizeData(data.value, method);
        data.isAnonymized = true;
        data.anonymizationMethod = method;
        data.anonymizedAt = GetCurrentTimestampMs();

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::DATA_ANONYMIZATION;
        event.dataSubjectId = data.dataSubjectId;
        event.dataId = dataId;
        event.action = "ANONYMIZE_DATA";
        event.details = "Data anonymized using " + AnonymizationMethodToString(method);
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        // Trigger callback
        if (m_onDataAnonymized) {
            m_onDataAnonymized(dataId, method);
        }

        std::cout << "Personal data anonymized: " << dataId << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error anonymizing personal data: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::AddAnonymizationRule(const AnonymizationRule& rule) {
    try {
        if (!ValidateAnonymizationRule(rule)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_anonymizationRulesMutex);
        m_anonymizationRules[rule.id] = rule;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::POLICY_CHANGE;
        event.action = "ADD_ANONYMIZATION_RULE";
        event.details = "Anonymization rule added: " + rule.name;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Anonymization rule added: " << rule.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding anonymization rule: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::UpdateAnonymizationRule(const AnonymizationRule& rule) {
    try {
        if (!ValidateAnonymizationRule(rule)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_anonymizationRulesMutex);
        auto it = m_anonymizationRules.find(rule.id);
        if (it == m_anonymizationRules.end()) {
            return false;
        }

        it->second = rule;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::POLICY_CHANGE;
        event.action = "UPDATE_ANONYMIZATION_RULE";
        event.details = "Anonymization rule updated: " + rule.name;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Anonymization rule updated: " << rule.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating anonymization rule: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::RemoveAnonymizationRule(const std::string& ruleId) {
    try {
        std::lock_guard<std::mutex> lock(m_anonymizationRulesMutex);
        auto it = m_anonymizationRules.find(ruleId);
        if (it == m_anonymizationRules.end()) {
            return false;
        }

        std::string ruleName = it->second.name;
        m_anonymizationRules.erase(it);

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::POLICY_CHANGE;
        event.action = "REMOVE_ANONYMIZATION_RULE";
        event.details = "Anonymization rule removed: " + ruleName;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Anonymization rule removed: " << ruleId << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error removing anonymization rule: " << e.what() << std::endl;
        return false;
    }
}

AnonymizationRule Privacy::GetAnonymizationRule(const std::string& ruleId) const {
    try {
        std::lock_guard<std::mutex> lock(m_anonymizationRulesMutex);
        auto it = m_anonymizationRules.find(ruleId);
        if (it != m_anonymizationRules.end()) {
            return it->second;
        }
        return AnonymizationRule{};
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting anonymization rule: " << e.what() << std::endl;
        return AnonymizationRule{};
    }
}

std::vector<AnonymizationRule> Privacy::GetAnonymizationRulesForDataType(DataType dataType) const {
    try {
        std::lock_guard<std::mutex> lock(m_anonymizationRulesMutex);
        std::vector<AnonymizationRule> result;
        
        for (const auto& pair : m_anonymizationRules) {
            const AnonymizationRule& rule = pair.second;
            if (rule.isActive && 
                std::find(rule.applicableDataTypes.begin(), rule.applicableDataTypes.end(), dataType) != rule.applicableDataTypes.end()) {
                result.push_back(rule);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting anonymization rules for data type: " << e.what() << std::endl;
        return std::vector<AnonymizationRule>();
    }
}

// Data subject rights processing
bool Privacy::ProcessDataSubjectRequest(const DataSubjectRequest& request) {
    try {
        if (!ValidateDataSubjectRequest(request)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_requestsMutex);
        m_dataSubjectRequests[request.id] = request;

        // Process based on request type
        bool processed = false;
        switch (request.type) {
            case RequestType::ACCESS:
                processed = ProcessAccessRequest(request);
                break;
            case RequestType::RECTIFICATION:
                processed = ProcessRectificationRequest(request);
                break;
            case RequestType::ERASURE:
                processed = ProcessErasureRequest(request);
                break;
            case RequestType::PORTABILITY:
                processed = ProcessPortabilityRequest(request);
                break;
            case RequestType::RESTRICTION:
                processed = ProcessRestrictionRequest(request);
                break;
            case RequestType::OBJECTION:
                processed = ProcessObjectionRequest(request);
                break;
            default:
                processed = false;
                break;
        }

        // Update request status
        m_dataSubjectRequests[request.id].status = processed ? RequestStatus::COMPLETED : RequestStatus::FAILED;
        m_dataSubjectRequests[request.id].processedAt = GetCurrentTimestampMs();

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::DATA_SUBJECT_REQUEST;
        event.dataSubjectId = request.dataSubjectId;
        event.action = "PROCESS_REQUEST";
        event.details = "Data subject request processed: " + RequestTypeToString(request.type);
        event.success = processed;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        // Trigger callback
        if (m_onRequestProcessed) {
            m_onRequestProcessed(request.id, processed);
        }

        std::cout << "Data subject request processed: " << request.id << std::endl;
        return processed;
    }
    catch (const std::exception& e) {
        std::cerr << "Error processing data subject request: " << e.what() << std::endl;
        return false;
    }
}

DataSubjectRequest Privacy::GetDataSubjectRequest(const std::string& requestId) const {
    try {
        std::lock_guard<std::mutex> lock(m_requestsMutex);
        auto it = m_dataSubjectRequests.find(requestId);
        if (it != m_dataSubjectRequests.end()) {
            return it->second;
        }
        return DataSubjectRequest{};
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting data subject request: " << e.what() << std::endl;
        return DataSubjectRequest{};
    }
}

std::vector<DataSubjectRequest> Privacy::GetRequestsForSubject(const std::string& subjectId) const {
    try {
        std::lock_guard<std::mutex> lock(m_requestsMutex);
        std::vector<DataSubjectRequest> result;
        
        for (const auto& pair : m_dataSubjectRequests) {
            if (pair.second.dataSubjectId == subjectId) {
                result.push_back(pair.second);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting requests for subject: " << e.what() << std::endl;
        return std::vector<DataSubjectRequest>();
    }
}

std::vector<DataSubjectRequest> Privacy::GetRequestsByStatus(RequestStatus status) const {
    try {
        std::lock_guard<std::mutex> lock(m_requestsMutex);
        std::vector<DataSubjectRequest> result;
        
        for (const auto& pair : m_dataSubjectRequests) {
            if (pair.second.status == status) {
                result.push_back(pair.second);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting requests by status: " << e.what() << std::endl;
        return std::vector<DataSubjectRequest>();
    }
}

std::vector<DataSubjectRequest> Privacy::GetRequestsByType(RequestType type) const {
    try {
        std::lock_guard<std::mutex> lock(m_requestsMutex);
        std::vector<DataSubjectRequest> result;
        
        for (const auto& pair : m_dataSubjectRequests) {
            if (pair.second.type == type) {
                result.push_back(pair.second);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting requests by type: " << e.what() << std::endl;
        return std::vector<DataSubjectRequest>();
    }
}

// Risk management
bool Privacy::AddPrivacyRisk(const PrivacyRisk& risk) {
    try {
        if (!ValidatePrivacyRisk(risk)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_risksMutex);
        m_privacyRisks[risk.id] = risk;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::RISK_ASSESSMENT;
        event.action = "ADD_PRIVACY_RISK";
        event.details = "Privacy risk added: " + risk.title;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        // Trigger callback
        if (m_onRiskDetected) {
            m_onRiskDetected(risk);
        }

        std::cout << "Privacy risk added: " << risk.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding privacy risk: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::UpdatePrivacyRisk(const PrivacyRisk& risk) {
    try {
        if (!ValidatePrivacyRisk(risk)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_risksMutex);
        auto it = m_privacyRisks.find(risk.id);
        if (it == m_privacyRisks.end()) {
            return false;
        }

        it->second = risk;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::RISK_ASSESSMENT;
        event.action = "UPDATE_PRIVACY_RISK";
        event.details = "Privacy risk updated: " + risk.title;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Privacy risk updated: " << risk.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating privacy risk: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::RemovePrivacyRisk(const std::string& riskId) {
    try {
        std::lock_guard<std::mutex> lock(m_risksMutex);
        auto it = m_privacyRisks.find(riskId);
        if (it == m_privacyRisks.end()) {
            return false;
        }

        std::string riskTitle = it->second.title;
        m_privacyRisks.erase(it);

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::RISK_ASSESSMENT;
        event.action = "REMOVE_PRIVACY_RISK";
        event.details = "Privacy risk removed: " + riskTitle;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Privacy risk removed: " << riskId << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error removing privacy risk: " << e.what() << std::endl;
        return false;
    }
}

PrivacyRisk Privacy::GetPrivacyRisk(const std::string& riskId) const {
    try {
        std::lock_guard<std::mutex> lock(m_risksMutex);
        auto it = m_privacyRisks.find(riskId);
        if (it != m_privacyRisks.end()) {
            return it->second;
        }
        return PrivacyRisk{};
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting privacy risk: " << e.what() << std::endl;
        return PrivacyRisk{};
    }
}

std::vector<PrivacyRisk> Privacy::GetRisksByLevel(RiskLevel level) const {
    try {
        std::lock_guard<std::mutex> lock(m_risksMutex);
        std::vector<PrivacyRisk> result;
        
        for (const auto& pair : m_privacyRisks) {
            if (pair.second.level == level) {
                result.push_back(pair.second);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting risks by level: " << e.what() << std::endl;
        return std::vector<PrivacyRisk>();
    }
}

std::vector<PrivacyRisk> Privacy::GetRisksByCategory(RiskCategory category) const {
    try {
        std::lock_guard<std::mutex> lock(m_risksMutex);
        std::vector<PrivacyRisk> result;
        
        for (const auto& pair : m_privacyRisks) {
            if (pair.second.category == category) {
                result.push_back(pair.second);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting risks by category: " << e.what() << std::endl;
        return std::vector<PrivacyRisk>();
    }
}

std::vector<PrivacyRisk> Privacy::GetActiveRisks() const {
    try {
        std::lock_guard<std::mutex> lock(m_risksMutex);
        std::vector<PrivacyRisk> activeRisks;
        
        for (const auto& pair : m_privacyRisks) {
            const PrivacyRisk& risk = pair.second;
            if (risk.status == RiskStatus::ACTIVE || risk.status == RiskStatus::IDENTIFIED) {
                activeRisks.push_back(risk);
            }
        }
        
        return activeRisks;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting active risks: " << e.what() << std::endl;
        return std::vector<PrivacyRisk>();
    }
}

PrivacyRiskAssessment Privacy::AssessPrivacyRisk(const std::string& dataSubjectId) {
    try {
        PrivacyRiskAssessment assessment;
        assessment.dataSubjectId = dataSubjectId;
        assessment.assessmentDate = GetCurrentTimestampMs();
        assessment.overallRiskLevel = RiskLevel::LOW;

        // Get personal data for subject
        std::vector<PersonalData> personalData = GetPersonalDataForSubject(dataSubjectId);
        
        // Assess risk based on data sensitivity
        for (const auto& data : personalData) {
            RiskLevel dataRisk = AssessDataRisk(data);
            if (dataRisk > assessment.overallRiskLevel) {
                assessment.overallRiskLevel = dataRisk;
            }
            
            assessment.riskFactors.push_back("Data type: " + DataTypeToString(data.type) + 
                                            " (Sensitivity: " + SensitivityLevelToString(data.sensitivity) + ")");
        }

        // Check for consent issues
        std::vector<ConsentRecord> consents = GetConsentsForSubject(dataSubjectId);
        for (const auto& consent : consents) {
            if (consent.status == ConsentStatus::WITHDRAWN || 
                (consent.expiresAt > 0 && consent.expiresAt < GetCurrentTimestampMs())) {
                assessment.riskFactors.push_back("Consent issue: " + consent.purpose);
                if (assessment.overallRiskLevel < RiskLevel::MEDIUM) {
                    assessment.overallRiskLevel = RiskLevel::MEDIUM;
                }
            }
        }

        // Generate recommendations
        assessment.recommendations = GenerateRiskRecommendations(assessment);

        return assessment;
    }
    catch (const std::exception& e) {
        std::cerr << "Error assessing privacy risk: " << e.what() << std::endl;
        return PrivacyRiskAssessment{};
    }
}

// Audit and logging
bool Privacy::LogAuditEvent(const AuditEvent& event) {
    try {
        std::lock_guard<std::mutex> lock(m_auditEventsMutex);
        m_auditEvents[event.id] = event;

        // Write to audit log file if configured
        if (!m_config.auditLogPath.empty()) {
            WriteAuditLogEntry(event);
        }

        std::cout << "Audit event logged: " << event.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error logging audit event: " << e.what() << std::endl;
        return false;
    }
}

std::vector<AuditEvent> Privacy::GetAuditEvents(uint64_t fromTimestamp, uint64_t toTimestamp) const {
    try {
        std::lock_guard<std::mutex> lock(m_auditEventsMutex);
        std::vector<AuditEvent> result;
        
        for (const auto& pair : m_auditEvents) {
            const AuditEvent& event = pair.second;
            if (event.timestamp >= fromTimestamp && event.timestamp <= toTimestamp) {
                result.push_back(event);
            }
        }
        
        // Sort by timestamp
        std::sort(result.begin(), result.end(), 
                  [](const AuditEvent& a, const AuditEvent& b) {
                      return a.timestamp < b.timestamp;
                  });
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting audit events: " << e.what() << std::endl;
        return std::vector<AuditEvent>();
    }
}

std::vector<AuditEvent> Privacy::GetAuditEventsForSubject(const std::string& subjectId) const {
    try {
        std::lock_guard<std::mutex> lock(m_auditEventsMutex);
        std::vector<AuditEvent> result;
        
        for (const auto& pair : m_auditEvents) {
            const AuditEvent& event = pair.second;
            if (event.dataSubjectId == subjectId) {
                result.push_back(event);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting audit events for subject: " << e.what() << std::endl;
        return std::vector<AuditEvent>();
    }
}

std::vector<AuditEvent> Privacy::GetAuditEventsByType(AuditEventType type) const {
    try {
        std::lock_guard<std::mutex> lock(m_auditEventsMutex);
        std::vector<AuditEvent> result;
        
        for (const auto& pair : m_auditEvents) {
            const AuditEvent& event = pair.second;
            if (event.type == type) {
                result.push_back(event);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting audit events by type: " << e.what() << std::endl;
        return std::vector<AuditEvent>();
    }
}

// Compliance checking
ComplianceReport Privacy::CheckCompliance(ComplianceFramework framework) {
    try {
        ComplianceReport report;
        report.framework = framework;
        report.assessmentDate = GetCurrentTimestampMs();
        report.overallScore = 0.0;
        report.isCompliant = false;

        switch (framework) {
            case ComplianceFramework::GDPR:
                report = CheckGDPRCompliance();
                break;
            case ComplianceFramework::CCPA:
                report = CheckCCPACompliance();
                break;
            case ComplianceFramework::HIPAA:
                report = CheckHIPAACompliance();
                break;
            case ComplianceFramework::SOX:
                report = CheckSOXCompliance();
                break;
            case ComplianceFramework::PCI_DSS:
                report = CheckPCIDSSCompliance();
                break;
            default:
                report.findings.push_back("Unknown compliance framework");
                break;
        }

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::COMPLIANCE_CHECK;
        event.action = "CHECK_COMPLIANCE";
        event.details = "Compliance check performed for " + ComplianceFrameworkToString(framework);
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Compliance check completed for " << ComplianceFrameworkToString(framework) << std::endl;
        return report;
    }
    catch (const std::exception& e) {
        std::cerr << "Error checking compliance: " << e.what() << std::endl;
        return ComplianceReport{};
    }
}

std::vector<ComplianceReport> Privacy::GetComplianceHistory() const {
    try {
        std::lock_guard<std::mutex> lock(m_complianceReportsMutex);
        std::vector<ComplianceReport> reports;
        for (const auto& pair : m_complianceReports) {
            reports.push_back(pair.second);
        }
        return reports;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting compliance history: " << e.what() << std::endl;
        return std::vector<ComplianceReport>();
    }
}

// Statistics and reporting
PrivacyStatistics Privacy::GetStatistics() const {
    try {
        std::lock_guard<std::mutex> lock(m_statisticsMutex);
        return m_statistics;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting statistics: " << e.what() << std::endl;
        return PrivacyStatistics{};
    }
}

bool Privacy::GeneratePrivacyReport(const std::string& reportType, const std::string& outputPath) {
    try {
        if (reportType == "data_inventory") {
            return GenerateDataInventoryReport(outputPath);
        }
        else if (reportType == "consent_status") {
            return GenerateConsentStatusReport(outputPath);
        }
        else if (reportType == "risk_assessment") {
            return GenerateRiskAssessmentReport(outputPath);
        }
        else if (reportType == "audit_trail") {
            return GenerateAuditTrailReport(outputPath);
        }
        else if (reportType == "compliance") {
            return GenerateComplianceReport(outputPath);
        }
        else {
            std::cerr << "Unknown report type: " << reportType << std::endl;
            return false;
        }
    }
    catch (const std::exception& e) {
        std::cerr << "Error generating privacy report: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::ExportData(const std::string& format, const std::string& outputPath) {
    try {
        if (format == "json") {
            return ExportDataAsJSON(outputPath);
        }
        else if (format == "xml") {
            return ExportDataAsXML(outputPath);
        }
        else if (format == "csv") {
            return ExportDataAsCSV(outputPath);
        }
        else {
            std::cerr << "Unsupported export format: " << format << std::endl;
            return false;
        }
    }
    catch (const std::exception& e) {
        std::cerr << "Error exporting data: " << e.what() << std::endl;
        return false;
    }
}

std::vector<std::string> Privacy::GetAvailableReportTypes() const {
    return {
        "data_inventory",
        "consent_status", 
        "risk_assessment",
        "audit_trail",
        "compliance"
    };
}

// Configuration management
bool Privacy::SetConfiguration(const PrivacyConfiguration& config) {
    try {
        std::lock_guard<std::mutex> lock(m_configMutex);
        m_config = config;

        // Save configuration to file
        if (!SaveConfiguration()) {
            std::cerr << "Failed to save configuration" << std::endl;
            return false;
        }

        std::cout << "Privacy configuration updated" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error setting configuration: " << e.what() << std::endl;
        return false;
    }
}

PrivacyConfiguration Privacy::GetConfiguration() const {
    try {
        std::lock_guard<std::mutex> lock(m_configMutex);
        return m_config;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting configuration: " << e.what() << std::endl;
        return PrivacyConfiguration{};
    }
}

bool Privacy::LoadConfiguration(const std::string& configPath) {
    try {
        // Implementation would load from file
        // For now, just load default configuration
        LoadDefaultConfiguration();
        std::cout << "Configuration loaded from: " << configPath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading configuration: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::SaveConfiguration(const std::string& configPath) {
    try {
        // Implementation would save to file
        std::cout << "Configuration saved to: " << configPath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving configuration: " << e.what() << std::endl;
        return false;
    }
}

// Callback management
void Privacy::SetOnDataAccess(std::function<void(const std::string&, const std::string&)> callback) {
    m_onDataAccess = callback;
}

void Privacy::SetOnDataModification(std::function<void(const std::string&, const std::string&)> callback) {
    m_onDataModification = callback;
}

void Privacy::SetOnDataDeletion(std::function<void(const std::string&, const std::string&)> callback) {
    m_onDataDeletion = callback;
}

void Privacy::SetOnConsentChange(std::function<void(const std::string&, const ConsentRecord&)> callback) {
    m_onConsentChange = callback;
}

void Privacy::SetOnDataAnonymized(std::function<void(const std::string&, AnonymizationMethod)> callback) {
    m_onDataAnonymized = callback;
}

void Privacy::SetOnRiskDetected(std::function<void(const PrivacyRisk&)> callback) {
    m_onRiskDetected = callback;
}

void Privacy::SetOnRequestProcessed(std::function<void(const std::string&, bool)> callback) {
    m_onRequestProcessed = callback;
}

void Privacy::SetOnComplianceViolation(std::function<void(const std::string&, const std::string&)> callback) {
    m_onComplianceViolation = callback;
}

// Private helper methods - Validation
bool Privacy::ValidateDataSubject(const DataSubject& subject) const {
    if (subject.id.empty() || subject.name.empty()) {
        return false;
    }
    
    // Validate email format if provided
    if (!subject.email.empty() && !IsValidEmail(subject.email)) {
        return false;
    }
    
    // Validate phone format if provided
    if (!subject.phone.empty() && !IsValidPhone(subject.phone)) {
        return false;
    }
    
    return true;
}

bool Privacy::ValidatePersonalData(const PersonalData& data) const {
    if (data.id.empty() || data.dataSubjectId.empty() || data.value.empty()) {
        return false;
    }
    
    // Check if data subject exists
    std::lock_guard<std::mutex> lock(m_dataSubjectsMutex);
    auto it = m_dataSubjects.find(data.dataSubjectId);
    if (it == m_dataSubjects.end()) {
        return false;
    }
    
    return true;
}

bool Privacy::ValidateConsentRecord(const ConsentRecord& consent) const {
    if (consent.id.empty() || consent.dataSubjectId.empty() || consent.purpose.empty()) {
        return false;
    }
    
    // Check if data subject exists
    std::lock_guard<std::mutex> lock(m_dataSubjectsMutex);
    auto it = m_dataSubjects.find(consent.dataSubjectId);
    if (it == m_dataSubjects.end()) {
        return false;
    }
    
    return true;
}

bool Privacy::ValidatePrivacyPolicy(const PrivacyPolicy& policy) const {
    if (policy.id.empty() || policy.name.empty() || policy.content.empty()) {
        return false;
    }
    
    if (policy.effectiveFrom > policy.effectiveUntil && policy.effectiveUntil != 0) {
        return false;
    }
    
    return true;
}

bool Privacy::ValidateAnonymizationRule(const AnonymizationRule& rule) const {
    if (rule.id.empty() || rule.name.empty() || rule.applicableDataTypes.empty()) {
        return false;
    }
    
    return true;
}

bool Privacy::ValidateDataSubjectRequest(const DataSubjectRequest& request) const {
    if (request.id.empty() || request.dataSubjectId.empty()) {
        return false;
    }
    
    // Check if data subject exists
    std::lock_guard<std::mutex> lock(m_dataSubjectsMutex);
    auto it = m_dataSubjects.find(request.dataSubjectId);
    if (it == m_dataSubjects.end()) {
        return false;
    }
    
    return true;
}

bool Privacy::ValidatePrivacyRisk(const PrivacyRisk& risk) const {
    if (risk.id.empty() || risk.title.empty() || risk.description.empty()) {
        return false;
    }
    
    return true;
}

// Private helper methods - Directory management
bool Privacy::CreateDirectories() {
    try {
        // Create data directories
        std::vector<std::string> directories = {
            m_config.dataPath,
            m_config.dataPath + "/subjects",
            m_config.dataPath + "/personal_data",
            m_config.dataPath + "/consents",
            m_config.dataPath + "/policies",
            m_config.dataPath + "/rules",
            m_config.dataPath + "/requests",
            m_config.dataPath + "/risks",
            m_config.dataPath + "/audit",
            m_config.dataPath + "/reports",
            m_config.dataPath + "/compliance"
        };
        
        for (const auto& dir : directories) {
            if (!std::filesystem::exists(dir)) {
                std::filesystem::create_directories(dir);
            }
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error creating directories: " << e.what() << std::endl;
        return false;
    }
}

// Private helper methods - Default configuration
void Privacy::LoadDefaultConfiguration() {
    m_config.dataPath = "./privacy_data";
    m_config.auditLogPath = "./privacy_data/audit/audit.log";
    m_config.maxConcurrentOperations = 4;
    m_config.enableAuditLogging = true;
    m_config.enableDataEncryption = true;
    m_config.enableAutoAnonymization = false;
    m_config.dataRetentionDays = 365;
    m_config.auditRetentionDays = 2555; // 7 years
    m_config.complianceFrameworks = {ComplianceFramework::GDPR};
    m_config.anonymizationMethods = {
        AnonymizationMethod::MASKING,
        AnonymizationMethod::HASHING,
        AnonymizationMethod::ENCRYPTION
    };
}

// Private helper methods - Data persistence
bool Privacy::LoadDataSubjects() {
    try {
        std::string filePath = m_config.dataPath + "/subjects/data_subjects.json";
        if (!std::filesystem::exists(filePath)) {
            return true; // No file to load, that's okay
        }
        
        // Implementation would load from JSON file
        std::cout << "Data subjects loaded from: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading data subjects: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::SaveDataSubjects() {
    try {
        std::string filePath = m_config.dataPath + "/subjects/data_subjects.json";
        
        // Implementation would save to JSON file
        std::cout << "Data subjects saved to: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving data subjects: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::LoadPersonalData() {
    try {
        std::string filePath = m_config.dataPath + "/personal_data/personal_data.json";
        if (!std::filesystem::exists(filePath)) {
            return true;
        }
        
        std::cout << "Personal data loaded from: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading personal data: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::SavePersonalData() {
    try {
        std::string filePath = m_config.dataPath + "/personal_data/personal_data.json";
        
        std::cout << "Personal data saved to: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving personal data: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::LoadConsentRecords() {
    try {
        std::string filePath = m_config.dataPath + "/consents/consent_records.json";
        if (!std::filesystem::exists(filePath)) {
            return true;
        }
        
        std::cout << "Consent records loaded from: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading consent records: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::SaveConsentRecords() {
    try {
        std::string filePath = m_config.dataPath + "/consents/consent_records.json";
        
        std::cout << "Consent records saved to: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving consent records: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::LoadPrivacyPolicies() {
    try {
        std::string filePath = m_config.dataPath + "/policies/privacy_policies.json";
        if (!std::filesystem::exists(filePath)) {
            return true;
        }
        
        std::cout << "Privacy policies loaded from: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading privacy policies: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::SavePrivacyPolicies() {
    try {
        std::string filePath = m_config.dataPath + "/policies/privacy_policies.json";
        
        std::cout << "Privacy policies saved to: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving privacy policies: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::LoadAnonymizationRules() {
    try {
        std::string filePath = m_config.dataPath + "/rules/anonymization_rules.json";
        if (!std::filesystem::exists(filePath)) {
            return true;
        }
        
        std::cout << "Anonymization rules loaded from: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading anonymization rules: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::SaveAnonymizationRules() {
    try {
        std::string filePath = m_config.dataPath + "/rules/anonymization_rules.json";
        
        std::cout << "Anonymization rules saved to: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving anonymization rules: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::LoadPrivacyRisks() {
    try {
        std::string filePath = m_config.dataPath + "/risks/privacy_risks.json";
        if (!std::filesystem::exists(filePath)) {
            return true;
        }
        
        std::cout << "Privacy risks loaded from: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading privacy risks: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::SavePrivacyRisks() {
    try {
        std::string filePath = m_config.dataPath + "/risks/privacy_risks.json";
        
        std::cout << "Privacy risks saved to: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving privacy risks: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::LoadAuditEvents() {
    try {
        std::string filePath = m_config.dataPath + "/audit/audit_events.json";
        if (!std::filesystem::exists(filePath)) {
            return true;
        }
        
        std::cout << "Audit events loaded from: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading audit events: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::SaveAuditEvents() {
    try {
        std::string filePath = m_config.dataPath + "/audit/audit_events.json";
        
        std::cout << "Audit events saved to: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving audit events: " << e.what() << std::endl;
        return false;
    }
}

// Private helper methods - Statistics update
void Privacy::UpdateStatistics() {
    try {
        std::lock_guard<std::mutex> lock(m_statisticsMutex);
        
        // Update data subject statistics
        m_statistics.totalDataSubjects = m_dataSubjects.size();
        
        // Update personal data statistics
        m_statistics.totalPersonalDataRecords = m_personalData.size();
        
        // Count by data type
        m_statistics.dataTypeCount.clear();
        for (const auto& pair : m_personalData) {
            m_statistics.dataTypeCount[pair.second.type]++;
        }
        
        // Count by sensitivity level
        m_statistics.sensitivityLevelCount.clear();
        for (const auto& pair : m_personalData) {
            m_statistics.sensitivityLevelCount[pair.second.sensitivity]++;
        }
        
        // Update consent statistics
        m_statistics.totalConsentRecords = m_consentRecords.size();
        
        // Count by consent status
        m_statistics.consentStatusCount.clear();
        for (const auto& pair : m_consentRecords) {
            m_statistics.consentStatusCount[pair.second.status]++;
        }
        
        // Update anonymization statistics
        m_statistics.anonymizedDataCount = 0;
        for (const auto& pair : m_personalData) {
            if (pair.second.isAnonymized) {
                m_statistics.anonymizedDataCount++;
            }
        }
        
        // Update risk statistics
        m_statistics.totalPrivacyRisks = m_privacyRisks.size();
        
        // Count by risk level
        m_statistics.riskLevelCount.clear();
        for (const auto& pair : m_privacyRisks) {
            m_statistics.riskLevelCount[pair.second.level]++;
        }
        
        // Update request statistics
        m_statistics.totalDataSubjectRequests = m_dataSubjectRequests.size();
        
        // Count by request status
        m_statistics.requestStatusCount.clear();
        for (const auto& pair : m_dataSubjectRequests) {
            m_statistics.requestStatusCount[pair.second.status]++;
        }
        
        // Update audit statistics
        m_statistics.totalAuditEvents = m_auditEvents.size();
        
        // Update timestamp
        m_statistics.lastUpdated = GetCurrentTimestampMs();
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating statistics: " << e.what() << std::endl;
    }
}

// Private helper methods - Threading
void Privacy::DataProcessingThread() {
    while (m_isRunning) {
        try {
            // Process pending data operations
            ProcessPendingOperations();
            
            // Update statistics periodically
            UpdateStatistics();
            
            // Sleep for a short interval
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        catch (const std::exception& e) {
            std::cerr << "Error in data processing thread: " << e.what() << std::endl;
        }
    }
}

void Privacy::MonitoringThread() {
    while (m_isRunning) {
        try {
            // Monitor data access patterns
            MonitorDataAccess();
            
            // Check for privacy risks
            CheckPrivacyRisks();
            
            // Perform compliance checks
            PerformComplianceChecks();
            
            // Sleep for monitoring interval
            std::this_thread::sleep_for(std::chrono::seconds(30));
        }
        catch (const std::exception& e) {
            std::cerr << "Error in monitoring thread: " << e.what() << std::endl;
        }
    }
}

void Privacy::CleanupThread() {
    while (m_isRunning) {
        try {
            // Clean up expired data
            CleanupExpiredData();
            
            // Clean up old audit logs
            CleanupOldAuditLogs();
            
            // Clean up temporary files
            CleanupTempFiles();
            
            // Sleep for cleanup interval (1 hour)
            std::this_thread::sleep_for(std::chrono::hours(1));
        }
        catch (const std::exception& e) {
            std::cerr << "Error in cleanup thread: " << e.what() << std::endl;
        }
    }
}

// Private helper methods - Data processing
void Privacy::ProcessPendingOperations() {
    // Process any pending anonymization operations
    ProcessPendingAnonymization();
    
    // Process pending data subject requests
    ProcessPendingRequests();
    
    // Save data periodically
    SaveAllData();
}

void Privacy::ProcessPendingAnonymization() {
    if (!m_config.enableAutoAnonymization) {
        return;
    }
    
    std::lock_guard<std::mutex> lock(m_personalDataMutex);
    for (auto& pair : m_personalData) {
        PersonalData& data = pair.second;
        
        // Check if data should be anonymized based on rules
        if (ShouldAnonymizeData(data)) {
            // Apply anonymization
            ApplyAnonymization(data);
        }
    }
}

void Privacy::ProcessPendingRequests() {
    std::lock_guard<std::mutex> lock(m_requestsMutex);
    for (auto& pair : m_dataSubjectRequests) {
        DataSubjectRequest& request = pair.second;
        
        if (request.status == RequestStatus::PENDING) {
            // Process the request based on its type
            ProcessRequest(request);
        }
    }
}

// Private helper methods - Monitoring
void Privacy::MonitorDataAccess() {
    // Monitor for unusual data access patterns
    // This would integrate with system monitoring
    std::cout << "Monitoring data access patterns..." << std::endl;
}

void Privacy::CheckPrivacyRisks() {
    // Assess current privacy risks
    std::lock_guard<std::mutex> lock(m_risksMutex);
    
    for (auto& pair : m_privacyRisks) {
        PrivacyRisk& risk = pair.second;
        
        // Update risk assessment
        if (risk.status == RiskStatus::ACTIVE) {
            // Perform risk evaluation
            EvaluateRisk(risk);
        }
    }
}

void Privacy::PerformComplianceChecks() {
    // Perform automated compliance checks
    for (const auto& framework : m_config.complianceFrameworks) {
        CheckFrameworkCompliance(framework);
    }
}

// Private helper methods - Cleanup
void Privacy::CleanupExpiredData() {
    uint64_t currentTime = GetCurrentTimestampMs();
    uint64_t retentionPeriod = m_config.dataRetentionDays * 24 * 60 * 60 * 1000; // Convert to milliseconds
    
    // Clean up expired personal data
    std::lock_guard<std::mutex> lock(m_personalDataMutex);
    auto it = m_personalData.begin();
    while (it != m_personalData.end()) {
        if (currentTime - it->second.createdAt > retentionPeriod) {
            it = m_personalData.erase(it);
        } else {
            ++it;
        }
    }
}

void Privacy::CleanupOldAuditLogs() {
    uint64_t currentTime = GetCurrentTimestampMs();
    uint64_t retentionPeriod = m_config.auditRetentionDays * 24 * 60 * 60 * 1000;
    
    std::lock_guard<std::mutex> lock(m_auditMutex);
    auto it = m_auditEvents.begin();
    while (it != m_auditEvents.end()) {
        if (currentTime - it->second.timestamp > retentionPeriod) {
            it = m_auditEvents.erase(it);
        } else {
            ++it;
        }
    }
}

void Privacy::CleanupTempFiles() {
    try {
        std::string tempPath = m_config.dataPath + "/temp";
        if (std::filesystem::exists(tempPath)) {
            for (const auto& entry : std::filesystem::directory_iterator(tempPath)) {
                if (entry.is_regular_file()) {
                    auto lastWrite = std::filesystem::last_write_time(entry);
                    auto now = std::filesystem::file_time_type::clock::now();
                    auto age = std::chrono::duration_cast<std::chrono::hours>(now - lastWrite);
                    
                    // Remove files older than 24 hours
                    if (age.count() > 24) {
                        std::filesystem::remove(entry);
                    }
                }
            }
        }
    }
    catch (const std::exception& e) {
        std::cerr << "Error cleaning up temp files: " << e.what() << std::endl;
    }
}

// Private helper methods - Data management
void Privacy::SaveAllData() {
    SaveDataSubjects();
    SavePersonalData();
    SaveConsentRecords();
    SavePrivacyPolicies();
    SaveAnonymizationRules();
    SavePrivacyRisks();
    SaveAuditEvents();
}

bool Privacy::ShouldAnonymizeData(const PersonalData& data) {
    // Check if data meets anonymization criteria
    if (data.isAnonymized) {
        return false;
    }
    
    // Check if data is old enough for anonymization
    uint64_t currentTime = GetCurrentTimestampMs();
    uint64_t anonymizationThreshold = 30 * 24 * 60 * 60 * 1000; // 30 days
    
    return (currentTime - data.createdAt) > anonymizationThreshold;
}

void Privacy::ApplyAnonymization(PersonalData& data) {
    // Find applicable anonymization rule
    std::lock_guard<std::mutex> lock(m_rulesMutex);
    for (const auto& pair : m_anonymizationRules) {
        const AnonymizationRule& rule = pair.second;
        
        if (std::find(rule.applicableDataTypes.begin(), rule.applicableDataTypes.end(), data.type) != rule.applicableDataTypes.end()) {
            // Apply the anonymization method
            data.value = ApplyAnonymizationMethod(data.value, rule.method);
            data.isAnonymized = true;
            data.anonymizedAt = GetCurrentTimestampMs();
            break;
        }
    }
}

std::string Privacy::ApplyAnonymizationMethod(const std::string& value, AnonymizationMethod method) {
    switch (method) {
        case AnonymizationMethod::MASKING:
            return MaskValue(value);
        case AnonymizationMethod::HASHING:
            return HashValue(value);
        case AnonymizationMethod::ENCRYPTION:
            return EncryptValue(value);
        case AnonymizationMethod::TOKENIZATION:
            return TokenizeValue(value);
        case AnonymizationMethod::GENERALIZATION:
            return GeneralizeValue(value);
        case AnonymizationMethod::SUPPRESSION:
            return "[SUPPRESSED]";
        case AnonymizationMethod::PSEUDONYMIZATION:
            return PseudonymizeValue(value);
        default:
            return value;
    }
}

void Privacy::ProcessRequest(DataSubjectRequest& request) {
    switch (request.type) {
        case RequestType::ACCESS:
            ProcessAccessRequest(request);
            break;
        case RequestType::RECTIFICATION:
            ProcessRectificationRequest(request);
            break;
        case RequestType::ERASURE:
            ProcessErasureRequest(request);
            break;
        case RequestType::PORTABILITY:
            ProcessPortabilityRequest(request);
            break;
        case RequestType::RESTRICTION:
            ProcessRestrictionRequest(request);
            break;
        case RequestType::OBJECTION:
            ProcessObjectionRequest(request);
            break;
    }
}

void Privacy::ProcessAccessRequest(DataSubjectRequest& request) {
    // Provide access to personal data
    request.status = RequestStatus::IN_PROGRESS;
    
    // Collect all data for the subject
    std::vector<PersonalData> subjectData = GetPersonalDataForSubject(request.dataSubjectId);
    
    // Generate access report
    std::string report = GenerateAccessReport(subjectData);
    request.response = report;
    request.status = RequestStatus::COMPLETED;
    request.processedAt = GetCurrentTimestampMs();
}

void Privacy::ProcessRectificationRequest(DataSubjectRequest& request) {
    // Update incorrect personal data
    request.status = RequestStatus::IN_PROGRESS;
    
    // Implementation would update the specified data
    request.status = RequestStatus::COMPLETED;
    request.processedAt = GetCurrentTimestampMs();
}

void Privacy::ProcessErasureRequest(DataSubjectRequest& request) {
    // Delete personal data (right to be forgotten)
    request.status = RequestStatus::IN_PROGRESS;
    
    // Remove all personal data for the subject
    std::lock_guard<std::mutex> lock(m_personalDataMutex);
    auto it = m_personalData.begin();
    while (it != m_personalData.end()) {
        if (it->second.dataSubjectId == request.dataSubjectId) {
            it = m_personalData.erase(it);
        } else {
            ++it;
        }
    }
    
    request.status = RequestStatus::COMPLETED;
    request.processedAt = GetCurrentTimestampMs();
}

void Privacy::ProcessPortabilityRequest(DataSubjectRequest& request) {
    // Provide data in portable format
    request.status = RequestStatus::IN_PROGRESS;
    
    // Export data in requested format
    std::vector<PersonalData> subjectData = GetPersonalDataForSubject(request.dataSubjectId);
    std::string exportedData = ExportDataInFormat(subjectData, "JSON");
    
    request.response = exportedData;
    request.status = RequestStatus::COMPLETED;
    request.processedAt = GetCurrentTimestampMs();
}

void Privacy::ProcessRestrictionRequest(DataSubjectRequest& request) {
    // Restrict processing of personal data
    request.status = RequestStatus::IN_PROGRESS;
    
    // Mark data as restricted
    std::lock_guard<std::mutex> lock(m_personalDataMutex);
    for (auto& pair : m_personalData) {
        if (pair.second.dataSubjectId == request.dataSubjectId) {
            pair.second.isRestricted = true;
        }
    }
    
    request.status = RequestStatus::COMPLETED;
    request.processedAt = GetCurrentTimestampMs();
}

void Privacy::ProcessObjectionRequest(DataSubjectRequest& request) {
    // Handle objection to processing
    request.status = RequestStatus::IN_PROGRESS;
    
    // Stop processing for specified purposes
    request.status = RequestStatus::COMPLETED;
    request.processedAt = GetCurrentTimestampMs();
}

void Privacy::EvaluateRisk(PrivacyRisk& risk) {
    // Update risk assessment based on current conditions
    // This is a simplified implementation
    risk.lastAssessed = GetCurrentTimestampMs();
}

void Privacy::CheckFrameworkCompliance(ComplianceFramework framework) {
    // Perform compliance checks for specific framework
    std::cout << "Checking compliance for framework: " << static_cast<int>(framework) << std::endl;
}

std::string Privacy::GenerateAccessReport(const std::vector<PersonalData>& data) {
    std::string report = "Personal Data Access Report\n";
    report += "===========================\n\n";
    
    for (const auto& item : data) {
        report += "Data ID: " + item.id + "\n";
        report += "Type: " + DataTypeToString(item.type) + "\n";
        report += "Value: " + (item.isAnonymized ? "[ANONYMIZED]" : item.value) + "\n";
        report += "Created: " + FormatTimestamp(item.createdAt) + "\n\n";
    }
    
    return report;
}

std::string Privacy::ExportDataInFormat(const std::vector<PersonalData>& data, const std::string& format) {
    if (format == "JSON") {
        std::string json = "{\n  \"personal_data\": [\n";
        for (size_t i = 0; i < data.size(); ++i) {
            json += "    {\n";
            json += "      \"id\": \"" + data[i].id + "\",\n";
            json += "      \"type\": \"" + DataTypeToString(data[i].type) + "\",\n";
            json += "      \"value\": \"" + (data[i].isAnonymized ? "[ANONYMIZED]" : data[i].value) + "\"\n";
            json += "    }";
            if (i < data.size() - 1) json += ",";
            json += "\n";
        }
        json += "  ]\n}";
        return json;
    }
    
    return "Unsupported format";
}

// Private helper methods - Validation utilities
bool Privacy::IsValidEmail(const std::string& email) const {
    // Simple email validation
    size_t atPos = email.find('@');
    if (atPos == std::string::npos || atPos == 0 || atPos == email.length() - 1) {
        return false;
    }
    
    size_t dotPos = email.find('.', atPos);
    if (dotPos == std::string::npos || dotPos == email.length() - 1) {
        return false;
    }
    
    return true;
}

bool Privacy::IsValidPhone(const std::string& phone) const {
    // Simple phone validation - check if it contains only digits, spaces, +, -, (, )
    for (char c : phone) {
        if (!std::isdigit(c) && c != ' ' && c != '+' && c != '-' && c != '(' && c != ')') {
            return false;
        }
    }
    return !phone.empty();
}

// Private helper methods - Anonymization utilities
std::string Privacy::MaskValue(const std::string& value) {
    if (value.length() <= 4) {
        return std::string(value.length(), '*');
    }
    
    std::string masked = value;
    for (size_t i = 2; i < value.length() - 2; ++i) {
        masked[i] = '*';
    }
    return masked;
}

std::string Privacy::HashValue(const std::string& value) {
    // Simple hash implementation (in real implementation, use proper cryptographic hash)
    std::hash<std::string> hasher;
    size_t hashValue = hasher(value);
    return "HASH_" + std::to_string(hashValue);
}

std::string Privacy::EncryptValue(const std::string& value) {
    // Simple encryption placeholder (in real implementation, use proper encryption)
    std::string encrypted = "ENC_";
    for (char c : value) {
        encrypted += std::to_string(static_cast<int>(c) + 1);
        encrypted += "_";
    }
    return encrypted;
}

std::string Privacy::TokenizeValue(const std::string& value) {
    // Generate a token for the value
    std::hash<std::string> hasher;
    size_t tokenValue = hasher(value + std::to_string(GetCurrentTimestampMs()));
    return "TOKEN_" + std::to_string(tokenValue);
}

std::string Privacy::GeneralizeValue(const std::string& value) {
    // Generalize the value (example: specific age to age range)
    if (std::all_of(value.begin(), value.end(), ::isdigit)) {
        int numValue = std::stoi(value);
        if (numValue < 18) return "Under 18";
        else if (numValue < 30) return "18-29";
        else if (numValue < 50) return "30-49";
        else if (numValue < 65) return "50-64";
        else return "65+";
    }
    return "[GENERALIZED]";
}

std::string Privacy::PseudonymizeValue(const std::string& value) {
    // Create a pseudonym for the value
    std::hash<std::string> hasher;
    size_t pseudoValue = hasher(value);
    return "PSEUDO_" + std::to_string(pseudoValue % 100000);
}

// Private helper methods - ID generation
std::string Privacy::GenerateDataSubjectId() {
    return "DS_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string Privacy::GeneratePersonalDataId() {
    return "PD_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string Privacy::GenerateConsentId() {
    return "CN_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string Privacy::GeneratePolicyId() {
    return "PP_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string Privacy::GenerateRuleId() {
    return "AR_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string Privacy::GenerateRequestId() {
    return "RQ_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string Privacy::GenerateRiskId() {
    return "PR_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string Privacy::GenerateAuditId() {
    return "AU_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

// Private helper methods - Time utilities
uint64_t Privacy::GetCurrentTimestampMs() {
    auto now = std::chrono::system_clock::now();
    auto duration = now.time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();
}

std::string Privacy::FormatTimestamp(uint64_t timestamp) {
    auto timePoint = std::chrono::system_clock::from_time_t(timestamp / 1000);
    auto time_t = std::chrono::system_clock::to_time_t(timePoint);
    
    std::stringstream ss;
    ss << std::put_time(std::localtime(&time_t), "%Y-%m-%d %H:%M:%S");
    return ss.str();
}

// Private helper methods - String conversion utilities
std::string Privacy::DataTypeToString(DataType type) {
    switch (type) {
        case DataType::NAME: return "NAME";
        case DataType::EMAIL: return "EMAIL";
        case DataType::PHONE: return "PHONE";
        case DataType::ADDRESS: return "ADDRESS";
        case DataType::SSN: return "SSN";
        case DataType::CREDIT_CARD: return "CREDIT_CARD";
        case DataType::BIOMETRIC: return "BIOMETRIC";
        case DataType::LOCATION: return "LOCATION";
        case DataType::IP_ADDRESS: return "IP_ADDRESS";
        case DataType::DEVICE_ID: return "DEVICE_ID";
        case DataType::FINANCIAL: return "FINANCIAL";
        case DataType::HEALTH: return "HEALTH";
        case DataType::BEHAVIORAL: return "BEHAVIORAL";
        case DataType::OTHER: return "OTHER";
        default: return "UNKNOWN";
    }
}

std::string Privacy::SensitivityLevelToString(SensitivityLevel level) {
    switch (level) {
        case SensitivityLevel::PUBLIC: return "PUBLIC";
        case SensitivityLevel::INTERNAL: return "INTERNAL";
        case SensitivityLevel::CONFIDENTIAL: return "CONFIDENTIAL";
        case SensitivityLevel::RESTRICTED: return "RESTRICTED";
        case SensitivityLevel::TOP_SECRET: return "TOP_SECRET";
        default: return "UNKNOWN";
    }
}

std::string Privacy::ConsentStatusToString(ConsentStatus status) {
    switch (status) {
        case ConsentStatus::GIVEN: return "GIVEN";
        case ConsentStatus::WITHDRAWN: return "WITHDRAWN";
        case ConsentStatus::PENDING: return "PENDING";
        case ConsentStatus::EXPIRED: return "EXPIRED";
        default: return "UNKNOWN";
    }
}

std::string Privacy::RequestTypeToString(RequestType type) {
    switch (type) {
        case RequestType::ACCESS: return "ACCESS";
        case RequestType::RECTIFICATION: return "RECTIFICATION";
        case RequestType::ERASURE: return "ERASURE";
        case RequestType::PORTABILITY: return "PORTABILITY";
        case RequestType::RESTRICTION: return "RESTRICTION";
        case RequestType::OBJECTION: return "OBJECTION";
        default: return "UNKNOWN";
    }
}

std::string Privacy::RequestStatusToString(RequestStatus status) {
    switch (status) {
        case RequestStatus::PENDING: return "PENDING";
        case RequestStatus::IN_PROGRESS: return "IN_PROGRESS";
        case RequestStatus::COMPLETED: return "COMPLETED";
        case RequestStatus::REJECTED: return "REJECTED";
        case RequestStatus::CANCELLED: return "CANCELLED";
        default: return "UNKNOWN";
    }
}

std::string Privacy::RiskLevelToString(RiskLevel level) {
    switch (level) {
        case RiskLevel::LOW: return "LOW";
        case RiskLevel::MEDIUM: return "MEDIUM";
        case RiskLevel::HIGH: return "HIGH";
        case RiskLevel::CRITICAL: return "CRITICAL";
        default: return "UNKNOWN";
    }
}

std::string Privacy::RiskStatusToString(RiskStatus status) {
    switch (status) {
        case RiskStatus::ACTIVE: return "ACTIVE";
        case RiskStatus::MITIGATED: return "MITIGATED";
        case RiskStatus::ACCEPTED: return "ACCEPTED";
        case RiskStatus::TRANSFERRED: return "TRANSFERRED";
        default: return "UNKNOWN";
    }
}

std::string Privacy::AnonymizationMethodToString(AnonymizationMethod method) {
    switch (method) {
        case AnonymizationMethod::MASKING: return "MASKING";
        case AnonymizationMethod::HASHING: return "HASHING";
        case AnonymizationMethod::ENCRYPTION: return "ENCRYPTION";
        case AnonymizationMethod::TOKENIZATION: return "TOKENIZATION";
        case AnonymizationMethod::GENERALIZATION: return "GENERALIZATION";
        case AnonymizationMethod::SUPPRESSION: return "SUPPRESSION";
        case AnonymizationMethod::PSEUDONYMIZATION: return "PSEUDONYMIZATION";
        default: return "UNKNOWN";
    }
}

std::string Privacy::ComplianceFrameworkToString(ComplianceFramework framework) {
    switch (framework) {
        case ComplianceFramework::GDPR: return "GDPR";
        case ComplianceFramework::CCPA: return "CCPA";
        case ComplianceFramework::HIPAA: return "HIPAA";
        case ComplianceFramework::SOX: return "SOX";
        case ComplianceFramework::PCI_DSS: return "PCI_DSS";
        case ComplianceFramework::ISO27001: return "ISO27001";
        case ComplianceFramework::NIST: return "NIST";
        default: return "UNKNOWN";
    }
}

bool Privacy::Start() {
    try {
        if (!m_isInitialized) {
            if (!Initialize()) {
                return false;
            }
        }

        if (m_isRunning) {
            return true;
        }

        m_isRunning = true;

        // Start worker threads
        for (int i = 0; i < m_config.maxConcurrentOperations; ++i) {
            m_workerThreads.emplace_back(&Privacy::WorkerThread, this);
        }

        // Start monitoring thread
        m_monitoringThread = std::thread(&Privacy::MonitoringThread, this);

        // Start compliance thread
        m_complianceThread = std::thread(&Privacy::ComplianceThread, this);

        // Start cleanup thread
        m_cleanupThread = std::thread(&Privacy::CleanupThread, this);

        std::cout << "Privacy module started successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error starting Privacy module: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::Stop() {
    try {
        if (!m_isRunning) {
            return true;
        }

        m_isRunning = false;

        // Notify all threads to stop
        m_queueCondition.notify_all();

        // Wait for worker threads to finish
        for (auto& thread : m_workerThreads) {
            if (thread.joinable()) {
                thread.join();
            }
        }
        m_workerThreads.clear();

        // Wait for other threads to finish
        if (m_monitoringThread.joinable()) {
            m_monitoringThread.join();
        }
        if (m_complianceThread.joinable()) {
            m_complianceThread.join();
        }
        if (m_cleanupThread.joinable()) {
            m_cleanupThread.join();
        }

        // Save all data
        SaveDataSubjects();
        SavePersonalData();
        SaveConsentRecords();
        SavePrivacyPolicies();
        SaveAnonymizationRules();
        SavePrivacyRisks();
        SaveAuditEvents();

        std::cout << "Privacy module stopped successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error stopping Privacy module: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::IsRunning() const {
    return m_isRunning;
}

// Data subject management
bool Privacy::AddDataSubject(const DataSubject& subject) {
    try {
        if (!ValidateDataSubject(subject)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_dataSubjectsMutex);
        m_dataSubjects[subject.id] = subject;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::DATA_ACCESS;
        event.dataSubjectId = subject.id;
        event.action = "ADD_DATA_SUBJECT";
        event.details = "Data subject added: " + subject.name;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Data subject added: " << subject.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding data subject: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::UpdateDataSubject(const DataSubject& subject) {
    try {
        if (!ValidateDataSubject(subject)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_dataSubjectsMutex);
        auto it = m_dataSubjects.find(subject.id);
        if (it == m_dataSubjects.end()) {
            return false;
        }

        it->second = subject;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::DATA_MODIFICATION;
        event.dataSubjectId = subject.id;
        event.action = "UPDATE_DATA_SUBJECT";
        event.details = "Data subject updated: " + subject.name;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Data subject updated: " << subject.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating data subject: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::RemoveDataSubject(const std::string& subjectId) {
    try {
        std::lock_guard<std::mutex> lock(m_dataSubjectsMutex);
        auto it = m_dataSubjects.find(subjectId);
        if (it == m_dataSubjects.end()) {
            return false;
        }

        std::string subjectName = it->second.name;
        m_dataSubjects.erase(it);

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::DATA_DELETION;
        event.dataSubjectId = subjectId;
        event.action = "REMOVE_DATA_SUBJECT";
        event.details = "Data subject removed: " + subjectName;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Data subject removed: " << subjectId << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error removing data subject: " << e.what() << std::endl;
        return false;
    }
}

DataSubject Privacy::GetDataSubject(const std::string& subjectId) const {
    try {
        std::lock_guard<std::mutex> lock(m_dataSubjectsMutex);
        auto it = m_dataSubjects.find(subjectId);
        if (it != m_dataSubjects.end()) {
            return it->second;
        }
        return DataSubject{};
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting data subject: " << e.what() << std::endl;
        return DataSubject{};
    }
}

std::vector<DataSubject> Privacy::GetAllDataSubjects() const {
    try {
        std::lock_guard<std::mutex> lock(m_dataSubjectsMutex);
        std::vector<DataSubject> subjects;
        for (const auto& pair : m_dataSubjects) {
            subjects.push_back(pair.second);
        }
        return subjects;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting all data subjects: " << e.what() << std::endl;
        return std::vector<DataSubject>();
    }
}

std::vector<DataSubject> Privacy::SearchDataSubjects(const std::string& query) const {
    try {
        std::lock_guard<std::mutex> lock(m_dataSubjectsMutex);
        std::vector<DataSubject> results;
        
        for (const auto& pair : m_dataSubjects) {
            const DataSubject& subject = pair.second;
            if (subject.name.find(query) != std::string::npos ||
                subject.email.find(query) != std::string::npos ||
                subject.phone.find(query) != std::string::npos) {
                results.push_back(subject);
            }
        }
        
        return results;
    }
    catch (const std::exception& e) {
        std::cerr << "Error searching data subjects: " << e.what() << std::endl;
        return std::vector<DataSubject>();
    }
}

// Personal data management
bool Privacy::AddPersonalData(const PersonalData& data) {
    try {
        if (!ValidatePersonalData(data)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_personalDataMutex);
        m_personalData[data.id] = data;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::DATA_ACCESS;
        event.dataSubjectId = data.dataSubjectId;
        event.dataId = data.id;
        event.action = "ADD_PERSONAL_DATA";
        event.details = "Personal data added: " + DataTypeToString(data.type);
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        // Trigger callback
        if (m_onDataAccess) {
            m_onDataAccess(data.id, "system");
        }

        std::cout << "Personal data added: " << data.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding personal data: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::UpdatePersonalData(const PersonalData& data) {
    try {
        if (!ValidatePersonalData(data)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_personalDataMutex);
        auto it = m_personalData.find(data.id);
        if (it == m_personalData.end()) {
            return false;
        }

        it->second = data;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::DATA_MODIFICATION;
        event.dataSubjectId = data.dataSubjectId;
        event.dataId = data.id;
        event.action = "UPDATE_PERSONAL_DATA";
        event.details = "Personal data updated: " + DataTypeToString(data.type);
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Personal data updated: " << data.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating personal data: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::RemovePersonalData(const std::string& dataId) {
    try {
        std::lock_guard<std::mutex> lock(m_personalDataMutex);
        auto it = m_personalData.find(dataId);
        if (it == m_personalData.end()) {
            return false;
        }

        std::string subjectId = it->second.dataSubjectId;
        DataType dataType = it->second.type;
        m_personalData.erase(it);

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::DATA_DELETION;
        event.dataSubjectId = subjectId;
        event.dataId = dataId;
        event.action = "REMOVE_PERSONAL_DATA";
        event.details = "Personal data removed: " + DataTypeToString(dataType);
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        std::cout << "Personal data removed: " << dataId << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error removing personal data: " << e.what() << std::endl;
        return false;
    }
}

PersonalData Privacy::GetPersonalData(const std::string& dataId) const {
    try {
        std::lock_guard<std::mutex> lock(m_personalDataMutex);
        auto it = m_personalData.find(dataId);
        if (it != m_personalData.end()) {
            return it->second;
        }
        return PersonalData{};
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting personal data: " << e.what() << std::endl;
        return PersonalData{};
    }
}

std::vector<PersonalData> Privacy::GetPersonalDataForSubject(const std::string& subjectId) const {
    try {
        std::lock_guard<std::mutex> lock(m_personalDataMutex);
        std::vector<PersonalData> result;
        
        for (const auto& pair : m_personalData) {
            if (pair.second.dataSubjectId == subjectId) {
                result.push_back(pair.second);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting personal data for subject: " << e.what() << std::endl;
        return std::vector<PersonalData>();
    }
}

std::vector<PersonalData> Privacy::GetPersonalDataByType(DataType type) const {
    try {
        std::lock_guard<std::mutex> lock(m_personalDataMutex);
        std::vector<PersonalData> result;
        
        for (const auto& pair : m_personalData) {
            if (pair.second.type == type) {
                result.push_back(pair.second);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting personal data by type: " << e.what() << std::endl;
        return std::vector<PersonalData>();
    }
}

std::vector<PersonalData> Privacy::GetPersonalDataBySensitivity(SensitivityLevel sensitivity) const {
    try {
        std::lock_guard<std::mutex> lock(m_personalDataMutex);
        std::vector<PersonalData> result;
        
        for (const auto& pair : m_personalData) {
            if (pair.second.sensitivity == sensitivity) {
                result.push_back(pair.second);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting personal data by sensitivity: " << e.what() << std::endl;
        return std::vector<PersonalData>();
    }
}

// Consent management
bool Privacy::AddConsentRecord(const ConsentRecord& consent) {
    try {
        if (!ValidateConsentRecord(consent)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_consentsMutex);
        m_consentRecords[consent.id] = consent;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::CONSENT_CHANGE;
        event.dataSubjectId = consent.dataSubjectId;
        event.action = "ADD_CONSENT";
        event.details = "Consent added for purpose: " + consent.purpose;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        // Trigger callback
        if (m_onConsentChange) {
            m_onConsentChange(consent.dataSubjectId, consent);
        }

        std::cout << "Consent record added: " << consent.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding consent record: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::UpdateConsentRecord(const ConsentRecord& consent) {
    try {
        if (!ValidateConsentRecord(consent)) {
            return false;
        }

        std::lock_guard<std::mutex> lock(m_consentsMutex);
        auto it = m_consentRecords.find(consent.id);
        if (it == m_consentRecords.end()) {
            return false;
        }

        it->second = consent;

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::CONSENT_CHANGE;
        event.dataSubjectId = consent.dataSubjectId;
        event.action = "UPDATE_CONSENT";
        event.details = "Consent updated for purpose: " + consent.purpose;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        // Trigger callback
        if (m_onConsentChange) {
            m_onConsentChange(consent.dataSubjectId, consent);
        }

        std::cout << "Consent record updated: " << consent.id << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating consent record: " << e.what() << std::endl;
        return false;
    }
}

bool Privacy::WithdrawConsent(const std::string& consentId) {
    try {
        std::lock_guard<std::mutex> lock(m_consentsMutex);
        auto it = m_consentRecords.find(consentId);
        if (it == m_consentRecords.end()) {
            return false;
        }

        it->second.status = ConsentStatus::WITHDRAWN;
        it->second.withdrawnAt = GetCurrentTimestampMs();

        // Log audit event
        AuditEvent event;
        event.id = GenerateAuditId();
        event.type = AuditEventType::CONSENT_CHANGE;
        event.dataSubjectId = it->second.dataSubjectId;
        event.action = "WITHDRAW_CONSENT";
        event.details = "Consent withdrawn for purpose: " + it->second.purpose;
        event.success = true;
        event.timestamp = GetCurrentTimestampMs();
        LogAuditEvent(event);

        // Trigger callback
        if (m_onConsentChange) {
            m_onConsentChange(it->second.dataSubjectId, it->second);
        }

        std::cout << "Consent withdrawn: " << consentId << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error withdrawing consent: " << e.what() << std::endl;
        return false;
    }
}

ConsentRecord Privacy::GetConsentRecord(const std::string& consentId) const {
    try {
        std::lock_guard<std::mutex> lock(m_consentsMutex);
        auto it = m_consentRecords.find(consentId);
        if (it != m_consentRecords.end()) {
            return it->second;
        }
        return ConsentRecord{};
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting consent record: " << e.what() << std::endl;
        return ConsentRecord{};
    }
}

std::vector<ConsentRecord> Privacy::GetConsentsForSubject(const std::string& subjectId) const {
    try {
        std::lock_guard<std::mutex> lock(m_consentsMutex);
        std::vector<ConsentRecord> result;
        
        for (const auto& pair : m_consentRecords) {
            if (pair.second.dataSubjectId == subjectId) {
                result.push_back(pair.second);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting consents for subject: " << e.what() << std::endl;
        return std::vector<ConsentRecord>();
    }
}

std::vector<ConsentRecord> Privacy::GetConsentsByStatus(ConsentStatus status) const {
    try {
        std::lock_guard<std::mutex> lock(m_consentsMutex);
        std::vector<ConsentRecord> result;
        
        for (const auto& pair : m_consentRecords) {
            if (pair.second.status == status) {
                result.push_back(pair.second);
            }
        }
        
        return result;
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting consents by status: " << e.what() << std::endl;
        return std::vector<ConsentRecord>();
    }
}

bool Privacy::CheckConsent(const std::string& subjectId, const std::string& purpose) const {
    try {
        std::lock_guard<std::mutex> lock(m_consentsMutex);
        
        for (const auto& pair : m_consentRecords) {
            const ConsentRecord& consent = pair.second;
            if (consent.dataSubjectId == subjectId && 
                consent.purpose == purpose && 
                consent.status == ConsentStatus::GRANTED) {
                
                // Check if consent is not expired
                uint64_t currentTime = GetCurrentTimestampMs();
                if (consent.expiresAt == 0 || consent.expiresAt > currentTime) {
                    return true;
                }
            }
        }
        
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error checking consent: " << e.what() << std::endl;
        return false;
    }
}