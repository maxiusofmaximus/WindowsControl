#include "MailProtection.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <random>
#include <iomanip>
#include <filesystem>
#include <condition_variable>

// Constructor
MailProtection::MailProtection() 
    : m_isRunning(false)
    , m_isInitialized(false)
    , m_bayesianEnabled(false)
    , m_reputationEnabled(false) {
    
    // Initialize default configuration
    m_config.enableRealTimeScanning = true;
    m_config.enableScheduledScanning = true;
    m_config.scanThreads = std::thread::hardware_concurrency();
    m_config.maxQueueSize = 10000;
    m_config.quarantineRetentionDays = 30;
    m_config.logRetentionDays = 90;
    m_config.enableCloudLookup = true;
    m_config.enableHeuristics = true;
    m_config.enableBayesianFilter = true;
    m_config.enableReputationFilter = true;
    m_config.quarantineDirectory = "C:\\ProgramData\\WindowsControl\\Quarantine\\Mail";
    m_config.logDirectory = "C:\\ProgramData\\WindowsControl\\Logs\\Mail";
    m_config.signatureUpdateUrl = "https://updates.windowscontrol.com/mail";
    m_config.signatureUpdateInterval = 3600; // 1 hour
    m_config.enableNotifications = true;
    m_config.notificationEmail = "admin@company.com";
    m_config.enableReporting = true;
    m_config.reportingInterval = 86400; // 24 hours
    
    // Initialize statistics
    memset(&m_statistics, 0, sizeof(m_statistics));
    m_statistics.lastReset = std::chrono::system_clock::now();
}

// Destructor
MailProtection::~MailProtection() {
    Shutdown();
}

// Initialize the mail protection system
bool MailProtection::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_isInitialized) {
        return true;
    }
    
    try {
        // Create directories
        std::filesystem::create_directories(m_config.quarantineDirectory);
        std::filesystem::create_directories(m_config.logDirectory);
        
        // Load default rules and signatures
        if (!LoadDefaultRules()) {
            std::cerr << "Failed to load default spam rules" << std::endl;
            return false;
        }
        
        if (!LoadDefaultSignatures()) {
            std::cerr << "Failed to load default malware signatures" << std::endl;
            return false;
        }
        
        if (!LoadDefaultPolicies()) {
            std::cerr << "Failed to load default policies" << std::endl;
            return false;
        }
        
        if (!LoadWhitelistBlacklist()) {
            std::cerr << "Failed to load whitelist/blacklist" << std::endl;
            return false;
        }
        
        m_isInitialized = true;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "MailProtection initialization failed: " << e.what() << std::endl;
        return false;
    }
}

// Start the mail protection service
bool MailProtection::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_isInitialized) {
        if (!Initialize()) {
            return false;
        }
    }
    
    if (m_isRunning) {
        return true;
    }
    
    try {
        // Start worker threads
        for (int i = 0; i < m_config.scanThreads; ++i) {
            m_workerThreads.emplace_back(&MailProtection::WorkerThread, this);
        }
        
        // Start monitoring thread
        m_workerThreads.emplace_back(&MailProtection::MonitoringThread, this);
        
        // Start cleanup thread
        m_workerThreads.emplace_back(&MailProtection::CleanupThread, this);
        
        // Start signature update thread
        m_workerThreads.emplace_back(&MailProtection::SignatureUpdateThread, this);
        
        m_isRunning = true;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to start MailProtection: " << e.what() << std::endl;
        return false;
    }
}

// Stop the mail protection service
bool MailProtection::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_isRunning) {
        return true;
    }
    
    m_isRunning = false;
    
    // Notify all worker threads
    m_queueCondition.notify_all();
    
    // Wait for all threads to finish
    for (auto& thread : m_workerThreads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_workerThreads.clear();
    
    return true;
}

// Add malware signature
bool MailProtection::AddMalwareSignature(const MalwareSignature& signature) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    try {
        MalwareSignature newSignature = signature;
        if (newSignature.signatureId.empty()) {
            newSignature.signatureId = GenerateSignatureId();
        }
        
        newSignature.createdAt = std::chrono::system_clock::now();
        newSignature.lastUpdated = std::chrono::system_clock::now();
        newSignature.detectionCount = 0;
        
        m_malwareSignatures[newSignature.signatureId] = newSignature;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to add malware signature: " << e.what() << std::endl;
        return false;
    }
}

// Update malware signature
bool MailProtection::UpdateMalwareSignature(const std::string& signatureId, const MalwareSignature& signature) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_malwareSignatures.find(signatureId);
    if (it == m_malwareSignatures.end()) {
        return false;
    }
    
    MalwareSignature updatedSignature = signature;
    updatedSignature.signatureId = signatureId;
    updatedSignature.lastUpdated = std::chrono::system_clock::now();
    
    // Preserve statistics
    updatedSignature.detectionCount = it->second.detectionCount;
    updatedSignature.createdAt = it->second.createdAt;
    
    m_malwareSignatures[signatureId] = updatedSignature;
    return true;
}

// Remove malware signature
bool MailProtection::RemoveMalwareSignature(const std::string& signatureId) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_malwareSignatures.find(signatureId);
    if (it == m_malwareSignatures.end()) {
        return false;
    }
    
    m_malwareSignatures.erase(it);
    return true;
}

// Get all malware signatures
std::vector<MalwareSignature> MailProtection::GetMalwareSignatures() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<MalwareSignature> signatures;
    signatures.reserve(m_malwareSignatures.size());
    
    for (const auto& [signatureId, signature] : m_malwareSignatures) {
        signatures.push_back(signature);
    }
    
    return signatures;
}

// Get specific malware signature
MalwareSignature MailProtection::GetMalwareSignature(const std::string& signatureId) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_malwareSignatures.find(signatureId);
    if (it != m_malwareSignatures.end()) {
        return it->second;
    }
    
    return MalwareSignature{}; // Return empty signature if not found
}

// Quarantine an email
bool MailProtection::QuarantineEmail(const EmailMessage& email, QuarantineReason reason) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    try {
        QuarantineEntry entry;
        entry.entryId = GenerateQuarantineId();
        entry.originalMessage = email;
        entry.reason = reason;
        entry.quarantineTime = std::chrono::system_clock::now();
        entry.expiryTime = entry.quarantineTime + std::chrono::hours(24 * m_config.quarantineRetentionDays);
        entry.quarantinePath = m_config.quarantineDirectory + "\\" + entry.entryId + ".eml";
        entry.isReleased = false;
        entry.isDeleted = false;
        
        // Save email to quarantine directory
        std::ofstream file(entry.quarantinePath, std::ios::binary);
        if (!file.is_open()) {
            return false;
        }
        
        // Write email content (simplified format)
        file << "From: " << email.sender.address << "\n";
        file << "Subject: " << email.subject << "\n";
        file << "Date: " << FormatTimestamp(email.timestamp) << "\n";
        file << "\n" << email.body;
        file.close();
        
        m_quarantine[entry.entryId] = entry;
        
        // Update statistics
        m_statistics.emailsQuarantined++;
        
        // Trigger callback
        if (m_quarantineCallback) {
            m_quarantineCallback(entry);
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to quarantine email: " << e.what() << std::endl;
        return false;
    }
}

// Release email from quarantine
bool MailProtection::ReleaseFromQuarantine(const std::string& entryId, const std::string& releasedBy) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_quarantine.find(entryId);
    if (it == m_quarantine.end()) {
        return false;
    }
    
    if (it->second.isDeleted) {
        return false;
    }
    
    it->second.isReleased = true;
    it->second.releasedBy = releasedBy;
    it->second.releaseTime = std::chrono::system_clock::now();
    
    return true;
}

// Delete email from quarantine
bool MailProtection::DeleteFromQuarantine(const std::string& entryId) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_quarantine.find(entryId);
    if (it == m_quarantine.end()) {
        return false;
    }
    
    try {
        // Delete file from disk
        std::filesystem::remove(it->second.quarantinePath);
        
        it->second.isDeleted = true;
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to delete quarantined email: " << e.what() << std::endl;
        return false;
    }
}

// Get all quarantine entries
std::vector<QuarantineEntry> MailProtection::GetQuarantineEntries() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<QuarantineEntry> entries;
    entries.reserve(m_quarantine.size());
    
    for (const auto& [entryId, entry] : m_quarantine) {
        if (!entry.isDeleted) {
            entries.push_back(entry);
        }
    }
    
    return entries;
}

// Get specific quarantine entry
QuarantineEntry MailProtection::GetQuarantineEntry(const std::string& entryId) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_quarantine.find(entryId);
    if (it != m_quarantine.end() && !it->second.isDeleted) {
        return it->second;
    }
    
    return QuarantineEntry{}; // Return empty entry if not found
}

// Cleanup expired quarantine entries
bool MailProtection::CleanupExpiredQuarantine() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto now = std::chrono::system_clock::now();
    std::vector<std::string> expiredEntries;
    
    for (const auto& [entryId, entry] : m_quarantine) {
        if (now > entry.expiryTime && !entry.isDeleted) {
            expiredEntries.push_back(entryId);
        }
    }
    
    for (const auto& entryId : expiredEntries) {
        DeleteFromQuarantine(entryId);
    }
    
    return true;
}

// Add policy
bool MailProtection::AddPolicy(const EmailPolicy& policy) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    try {
        EmailPolicy newPolicy = policy;
        if (newPolicy.policyId.empty()) {
            newPolicy.policyId = GeneratePolicyId();
        }
        
        newPolicy.createdAt = std::chrono::system_clock::now();
        newPolicy.lastModified = std::chrono::system_clock::now();
        
        m_policies[newPolicy.policyId] = newPolicy;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to add policy: " << e.what() << std::endl;
        return false;
    }
}

// Update policy
bool MailProtection::UpdatePolicy(const std::string& policyId, const EmailPolicy& policy) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_policies.find(policyId);
    if (it == m_policies.end()) {
        return false;
    }
    
    EmailPolicy updatedPolicy = policy;
    updatedPolicy.policyId = policyId;
    updatedPolicy.lastModified = std::chrono::system_clock::now();
    updatedPolicy.createdAt = it->second.createdAt;
    
    m_policies[policyId] = updatedPolicy;
    return true;
}

// Remove policy
bool MailProtection::RemovePolicy(const std::string& policyId) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_policies.find(policyId);
    if (it == m_policies.end()) {
        return false;
    }
    
    m_policies.erase(it);
    return true;
}

// Get all policies
std::vector<EmailPolicy> MailProtection::GetPolicies() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<EmailPolicy> policies;
    policies.reserve(m_policies.size());
    
    for (const auto& [policyId, policy] : m_policies) {
        policies.push_back(policy);
    }
    
    return policies;
}

// Get specific policy
EmailPolicy MailProtection::GetPolicy(const std::string& policyId) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_policies.find(policyId);
    if (it != m_policies.end()) {
        return it->second;
    }
    
    return EmailPolicy{}; // Return empty policy if not found
}

// Get applicable policy for an email
EmailPolicy MailProtection::GetApplicablePolicy(const EmailMessage& email) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    EmailPolicy bestMatch;
    int highestPriority = -1;
    
    for (const auto& [policyId, policy] : m_policies) {
        if (!policy.isEnabled) continue;
        
        bool matches = false;
        
        // Check if policy applies to sender
        for (const auto& user : policy.applicableUsers) {
            if (email.sender.address == user) {
                matches = true;
                break;
            }
        }
        
        // Check if policy applies to domain
        if (!matches) {
            std::string senderDomain = ExtractDomain(email.sender.address);
            for (const auto& domain : policy.applicableDomains) {
                if (senderDomain == domain) {
                    matches = true;
                    break;
                }
            }
        }
        
        if (matches && policy.priority > highestPriority) {
            bestMatch = policy;
            highestPriority = policy.priority;
        }
    }
    
    return bestMatch;
}

// Enable/disable policy
bool MailProtection::EnablePolicy(const std::string& policyId, bool enable) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_policies.find(policyId);
    if (it == m_policies.end()) {
        return false;
    }
    
    it->second.isEnabled = enable;
    it->second.lastModified = std::chrono::system_clock::now();
    
    return true;
}

// Add to whitelist
bool MailProtection::AddToWhitelist(const std::string& address) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_whitelist.insert(address);
    
    // Remove from blacklist if present
    m_blacklist.erase(address);
    
    return SaveWhitelistBlacklist();
}

// Remove from whitelist
bool MailProtection::RemoveFromWhitelist(const std::string& address) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_whitelist.find(address);
    if (it == m_whitelist.end()) {
        return false;
    }
    
    m_whitelist.erase(it);
    return SaveWhitelistBlacklist();
}

// Add to blacklist
bool MailProtection::AddToBlacklist(const std::string& address) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_blacklist.insert(address);
    
    // Remove from whitelist if present
    m_whitelist.erase(address);
    
    return SaveWhitelistBlacklist();
}

// Remove from blacklist
bool MailProtection::RemoveFromBlacklist(const std::string& address) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_blacklist.find(address);
    if (it == m_blacklist.end()) {
        return false;
    }
    
    m_blacklist.erase(it);
    return SaveWhitelistBlacklist();
}

// Get whitelist
std::vector<std::string> MailProtection::GetWhitelist() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    return std::vector<std::string>(m_whitelist.begin(), m_whitelist.end());
}

// Get blacklist
std::vector<std::string> MailProtection::GetBlacklist() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    return std::vector<std::string>(m_blacklist.begin(), m_blacklist.end());
}

// Check if address is whitelisted
bool MailProtection::IsWhitelisted(const std::string& address) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    return m_whitelist.find(address) != m_whitelist.end();
}

// Check if address is blacklisted
bool MailProtection::IsBlacklisted(const std::string& address) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    return m_blacklist.find(address) != m_blacklist.end();
}

// Get statistics
ScanStatistics MailProtection::GetStatistics() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    return m_statistics;
}

// Reset statistics
void MailProtection::ResetStatistics() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    memset(&m_statistics, 0, sizeof(m_statistics));
    m_statistics.lastReset = std::chrono::system_clock::now();
}

// Get recent threats
std::vector<EmailMessage> MailProtection::GetRecentThreats(int hours) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<EmailMessage> threats;
    auto cutoffTime = std::chrono::system_clock::now() - std::chrono::hours(hours);
    
    for (const auto& [entryId, entry] : m_quarantine) {
        if (entry.quarantineTime >= cutoffTime && !entry.isDeleted) {
            threats.push_back(entry.originalMessage);
        }
    }
    
    return threats;
}

// Get threat summary
std::map<ThreatType, int> MailProtection::GetThreatSummary(int days) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::map<ThreatType, int> summary;
    auto cutoffTime = std::chrono::system_clock::now() - std::chrono::hours(24 * days);
    
    for (const auto& [entryId, entry] : m_quarantine) {
        if (entry.quarantineTime >= cutoffTime && !entry.isDeleted) {
            for (const auto& threat : entry.originalMessage.detectedThreats) {
                summary[threat]++;
            }
        }
    }
    
    return summary;
}

// Generate report
std::string MailProtection::GenerateReport(const std::string& format) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::ostringstream report;
    
    if (format == "json") {
        report << "{\n";
        report << "  \"statistics\": {\n";
        report << "    \"totalEmailsScanned\": " << m_statistics.totalEmailsScanned << ",\n";
        report << "    \"spamDetected\": " << m_statistics.spamDetected << ",\n";
        report << "    \"malwareDetected\": " << m_statistics.malwareDetected << ",\n";
        report << "    \"phishingDetected\": " << m_statistics.phishingDetected << ",\n";
        report << "    \"emailsQuarantined\": " << m_statistics.emailsQuarantined << ",\n";
        report << "    \"emailsBlocked\": " << m_statistics.emailsBlocked << ",\n";
        report << "    \"emailsDelivered\": " << m_statistics.emailsDelivered << "\n";
        report << "  },\n";
        report << "  \"quarantineCount\": " << m_quarantine.size() << ",\n";
        report << "  \"rulesCount\": " << m_spamRules.size() << ",\n";
        report << "  \"signaturesCount\": " << m_malwareSignatures.size() << "\n";
        report << "}";
    } else {
        report << "Mail Protection Report\n";
        report << "=====================\n\n";
        report << "Statistics:\n";
        report << "  Total emails scanned: " << m_statistics.totalEmailsScanned << "\n";
        report << "  Spam detected: " << m_statistics.spamDetected << "\n";
        report << "  Malware detected: " << m_statistics.malwareDetected << "\n";
        report << "  Phishing detected: " << m_statistics.phishingDetected << "\n";
        report << "  Emails quarantined: " << m_statistics.emailsQuarantined << "\n";
        report << "  Emails blocked: " << m_statistics.emailsBlocked << "\n";
        report << "  Emails delivered: " << m_statistics.emailsDelivered << "\n\n";
        report << "Configuration:\n";
        report << "  Quarantine entries: " << m_quarantine.size() << "\n";
        report << "  Spam rules: " << m_spamRules.size() << "\n";
        report << "  Malware signatures: " << m_malwareSignatures.size() << "\n";
    }
    
    return report.str();
}

// Export statistics
bool MailProtection::ExportStatistics(const std::string& filePath) const {
    try {
        std::ofstream file(filePath);
        if (!file.is_open()) {
            return false;
        }
        
        file << GenerateReport("json");
        file.close();
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to export statistics: " << e.what() << std::endl;
        return false;
    }
}

// Set configuration
bool MailProtection::SetConfiguration(const MailProtectionConfig& config) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_config = config;
    return true;
}

// Get configuration
MailProtectionConfig MailProtection::GetConfiguration() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    return m_config;
}

// Load configuration from file
bool MailProtection::LoadConfiguration(const std::string& filePath) {
    try {
        std::ifstream file(filePath);
        if (!file.is_open()) {
            return false;
        }
        
        // Simple configuration loading (in a real implementation, use JSON/XML parser)
        std::string line;
        while (std::getline(file, line)) {
            size_t pos = line.find('=');
            if (pos != std::string::npos) {
                std::string key = line.substr(0, pos);
                std::string value = line.substr(pos + 1);
                
                if (key == "enableRealTimeScanning") {
                    m_config.enableRealTimeScanning = (value == "true");
                } else if (key == "scanThreads") {
                    m_config.scanThreads = std::stoi(value);
                } else if (key == "quarantineRetentionDays") {
                    m_config.quarantineRetentionDays = std::stoi(value);
                }
                // Add more configuration options as needed
            }
        }
        
        file.close();
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to load configuration: " << e.what() << std::endl;
        return false;
    }
}

// Save configuration to file
bool MailProtection::SaveConfiguration(const std::string& filePath) const {
    try {
        std::ofstream file(filePath);
        if (!file.is_open()) {
            return false;
        }
        
        file << "enableRealTimeScanning=" << (m_config.enableRealTimeScanning ? "true" : "false") << "\n";
        file << "scanThreads=" << m_config.scanThreads << "\n";
        file << "quarantineRetentionDays=" << m_config.quarantineRetentionDays << "\n";
        file << "enableCloudLookup=" << (m_config.enableCloudLookup ? "true" : "false") << "\n";
        file << "enableHeuristics=" << (m_config.enableHeuristics ? "true" : "false") << "\n";
        // Add more configuration options as needed
        
        file.close();
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to save configuration: " << e.what() << std::endl;
        return false;
    }
}

// Set email scan callback
void MailProtection::SetEmailScanCallback(EmailScanCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_emailScanCallback = callback;
}

// Set threat detected callback
void MailProtection::SetThreatDetectedCallback(ThreatDetectedCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_threatDetectedCallback = callback;
}

// Set quarantine callback
void MailProtection::SetQuarantineCallback(QuarantineCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_quarantineCallback = callback;
}

// Set policy violation callback
void MailProtection::SetPolicyViolationCallback(PolicyViolationCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_policyViolationCallback = callback;
}

// Enable Bayesian filter
bool MailProtection::EnableBayesianFilter(bool enable) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_bayesianEnabled = enable;
    return true;
}

// Train Bayesian filter
bool MailProtection::TrainBayesianFilter(const std::vector<EmailMessage>& spamEmails, 
                                       const std::vector<EmailMessage>& hamEmails) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    try {
        // Clear existing training data
        m_spamTokens.clear();
        m_hamTokens.clear();
        
        // Process spam emails
        for (const auto& email : spamEmails) {
            std::vector<std::string> tokens = TokenizeText(email.body + " " + email.subject);
            for (const auto& token : tokens) {
                m_spamTokens[token]++;
            }
        }
        
        // Process ham emails
        for (const auto& email : hamEmails) {
            std::vector<std::string> tokens = TokenizeText(email.body + " " + email.subject);
            for (const auto& token : tokens) {
                m_hamTokens[token]++;
            }
        }
        
        // Normalize probabilities
        double totalSpamTokens = 0;
        double totalHamTokens = 0;
        
        for (const auto& [token, count] : m_spamTokens) {
            totalSpamTokens += count;
        }
        
        for (const auto& [token, count] : m_hamTokens) {
            totalHamTokens += count;
        }
        
        for (auto& [token, count] : m_spamTokens) {
            count /= totalSpamTokens;
        }
        
        for (auto& [token, count] : m_hamTokens) {
            count /= totalHamTokens;
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to train Bayesian filter: " << e.what() << std::endl;
        return false;
    }
}

// Enable reputation filter
bool MailProtection::EnableReputationFilter(bool enable) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_reputationEnabled = enable;
    return true;
}

// Get sender reputation
int MailProtection::GetSenderReputation(const std::string& address) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_senderReputation.find(address);
    if (it != m_senderReputation.end()) {
        return it->second;
    }
    
    return 0; // Neutral reputation
}

// Update sender reputation
bool MailProtection::UpdateSenderReputation(const std::string& address, int score) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_senderReputation[address] = score;
    return true;
}

// Check if the service is running
bool MailProtection::IsRunning() const {
    return m_isRunning;
}

// Integration methods (simplified implementations)
bool MailProtection::IntegrateWithExchange(const std::string& serverUrl) {
    // In a real implementation, this would integrate with Exchange Server
    std::cout << "Integrating with Exchange server: " << serverUrl << std::endl;
    return true;
}

bool MailProtection::IntegrateWithOutlook() {
    // In a real implementation, this would integrate with Outlook
    std::cout << "Integrating with Outlook" << std::endl;
    return true;
}

bool MailProtection::SetupSMTPInterception(int port) {
    std::cout << "Setting up SMTP interception on port " << port << std::endl;
    return true;
}

bool MailProtection::SetupPOP3Interception(int port) {
    std::cout << "Setting up POP3 interception on port " << port << std::endl;
    return true;
}

bool MailProtection::SetupIMAPInterception(int port) {
    std::cout << "Setting up IMAP interception on port " << port << std::endl;
    return true;
}

// Emergency functions
bool MailProtection::EmergencyStop() {
    std::cout << "Emergency stop initiated" << std::endl;
    return Stop();
}

bool MailProtection::EmergencyQuarantineAll() {
    std::cout << "Emergency quarantine all emails" << std::endl;
    // Implementation would quarantine all pending emails
    return true;
}

bool MailProtection::EmergencyBlockSender(const std::string& address) {
    std::cout << "Emergency blocking sender: " << address << std::endl;
    return AddToBlacklist(address);
}

bool MailProtection::EmergencyDisableFilter(FilterType filterType) {
    std::cout << "Emergency disabling filter type: " << static_cast<int>(filterType) << std::endl;
    // Implementation would disable specific filter type
    return true;
}

// Private methods implementation

// Load default rules
bool MailProtection::LoadDefaultRules() {
    try {
        // Add some default spam rules
        SpamRule rule1;
        rule1.ruleId = GenerateRuleId();
        rule1.name = "Viagra Spam";
        rule1.description = "Detects viagra spam emails";
        rule1.filterType = FilterType::CONTENT_FILTER;
        rule1.pattern = R"(\b(viagra|cialis|levitra)\b)";
        rule1.compiledPattern = std::regex(rule1.pattern, std::regex_constants::icase);
        rule1.score = 50;
        rule1.isEnabled = true;
        rule1.isCaseSensitive = false;
        rule1.createdAt = std::chrono::system_clock::now();
        rule1.lastModified = std::chrono::system_clock::now();
        rule1.hitCount = 0;
        rule1.falsePositiveRate = 0.0;
        m_spamRules[rule1.ruleId] = rule1;
        
        SpamRule rule2;
        rule2.ruleId = GenerateRuleId();
        rule2.name = "Nigerian Prince";
        rule2.description = "Detects Nigerian prince scam emails";
        rule2.filterType = FilterType::CONTENT_FILTER;
        rule2.pattern = R"(\b(nigerian prince|inheritance|million dollars)\b)";
        rule2.compiledPattern = std::regex(rule2.pattern, std::regex_constants::icase);
        rule2.score = 80;
        rule2.isEnabled = true;
        rule2.isCaseSensitive = false;
        rule2.createdAt = std::chrono::system_clock::now();
        rule2.lastModified = std::chrono::system_clock::now();
        rule2.hitCount = 0;
        rule2.falsePositiveRate = 0.0;
        m_spamRules[rule2.ruleId] = rule2;
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to load default rules: " << e.what() << std::endl;
        return false;
    }
}

// Load default signatures
bool MailProtection::LoadDefaultSignatures() {
    try {
        // Add some default malware signatures
        MalwareSignature sig1;
        sig1.signatureId = GenerateSignatureId();
        sig1.name = "Generic Trojan";
        sig1.description = "Generic trojan signature";
        sig1.threatType = ThreatType::TROJAN;
        sig1.hashSignature = "d41d8cd98f00b204e9800998ecf8427e"; // Example MD5
        sig1.isEnabled = true;
        sig1.createdAt = std::chrono::system_clock::now();
        sig1.lastUpdated = std::chrono::system_clock::now();
        sig1.detectionCount = 0;
        sig1.confidence = ConfidenceLevel::HIGH;
        m_malwareSignatures[sig1.signatureId] = sig1;
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to load default signatures: " << e.what() << std::endl;
        return false;
    }
}

// Load default policies
bool MailProtection::LoadDefaultPolicies() {
    try {
        // Create default policy
        EmailPolicy defaultPolicy;
        defaultPolicy.policyId = GeneratePolicyId();
        defaultPolicy.name = "Default Policy";
        defaultPolicy.description = "Default email protection policy";
        defaultPolicy.isEnabled = true;
        defaultPolicy.priority = 1;
        defaultPolicy.enableSpamFilter = true;
        defaultPolicy.spamThreshold = 50;
        defaultPolicy.spamAction = ActionType::QUARANTINE;
        defaultPolicy.enableMalwareFilter = true;
        defaultPolicy.scanAttachments = true;
        defaultPolicy.malwareAction = ActionType::QUARANTINE;
        defaultPolicy.maxAttachmentSize = 25 * 1024 * 1024; // 25MB
        defaultPolicy.blockExecutables = true;
        defaultPolicy.blockArchives = false;
        defaultPolicy.enableContentFilter = true;
        defaultPolicy.enableDLP = false;
        defaultPolicy.requireAuthentication = false;
        defaultPolicy.enableSPF = true;
        defaultPolicy.enableDKIM = true;
        defaultPolicy.enableDMARC = true;
        defaultPolicy.createdAt = std::chrono::system_clock::now();
        defaultPolicy.lastModified = std::chrono::system_clock::now();
        
        // Add blocked file types
        defaultPolicy.blockedFileTypes = {".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".js"};
        
        m_policies[defaultPolicy.policyId] = defaultPolicy;
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to load default policies: " << e.what() << std::endl;
        return false;
    }
}

// Load whitelist/blacklist
bool MailProtection::LoadWhitelistBlacklist() {
    try {
        std::string whitelistPath = m_config.logDirectory + "\\whitelist.txt";
        std::string blacklistPath = m_config.logDirectory + "\\blacklist.txt";
        
        // Load whitelist
        std::ifstream whitelistFile(whitelistPath);
        if (whitelistFile.is_open()) {
            std::string address;
            while (std::getline(whitelistFile, address)) {
                if (!address.empty()) {
                    m_whitelist.insert(address);
                }
            }
            whitelistFile.close();
        }
        
        // Load blacklist
        std::ifstream blacklistFile(blacklistPath);
        if (blacklistFile.is_open()) {
            std::string address;
            while (std::getline(blacklistFile, address)) {
                if (!address.empty()) {
                    m_blacklist.insert(address);
                }
            }
            blacklistFile.close();
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to load whitelist/blacklist: " << e.what() << std::endl;
        return false;
    }
}

// Save whitelist/blacklist
bool MailProtection::SaveWhitelistBlacklist() {
    try {
        std::string whitelistPath = m_config.logDirectory + "\\whitelist.txt";
        std::string blacklistPath = m_config.logDirectory + "\\blacklist.txt";
        
        // Save whitelist
        std::ofstream whitelistFile(whitelistPath);
        if (whitelistFile.is_open()) {
            for (const auto& address : m_whitelist) {
                whitelistFile << address << "\n";
            }
            whitelistFile.close();
        }
        
        // Save blacklist
        std::ofstream blacklistFile(blacklistPath);
        if (blacklistFile.is_open()) {
            for (const auto& address : m_blacklist) {
                blacklistFile << address << "\n";
            }
            blacklistFile.close();
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to save whitelist/blacklist: " << e.what() << std::endl;
        return false;
    }
}

// Perform email scan
ScanResult MailProtection::PerformEmailScan(const EmailMessage& email) {
    try {
        m_statistics.totalEmailsScanned++;
        
        // Check whitelist first
        if (IsWhitelisted(email.sender.address)) {
            m_statistics.emailsDelivered++;
            return ScanResult::CLEAN;
        }
        
        // Check blacklist
        if (IsBlacklisted(email.sender.address)) {
            m_statistics.emailsBlocked++;
            return ScanResult::BLOCKED;
        }
        
        // Perform spam scan
        SpamLevel spamLevel = PerformSpamScan(email);
        if (spamLevel >= SpamLevel::HIGH) {
            m_statistics.spamDetected++;
            return ScanResult::QUARANTINED;
        }
        
        // Perform malware scan
        if (PerformMalwareScan(email)) {
            m_statistics.malwareDetected++;
            return ScanResult::INFECTED;
        }
        
        // Perform phishing scan
        if (PerformPhishingScan(email)) {
            m_statistics.phishingDetected++;
            return ScanResult::QUARANTINED;
        }
        
        // Scan attachments
        for (const auto& attachment : email.attachments) {
            if (PerformAttachmentScan(attachment)) {
                m_statistics.attachmentsBlocked++;
                return ScanResult::QUARANTINED;
            }
        }
        
        m_statistics.emailsDelivered++;
        return ScanResult::CLEAN;
    }
    catch (const std::exception& e) {
        std::cerr << "Error during email scan: " << e.what() << std::endl;
        return ScanResult::CLEAN;
    }
}

// Perform spam scan
SpamLevel MailProtection::PerformSpamScan(const EmailMessage& email) {
    int spamScore = CalculateSpamScore(email);
    
    if (spamScore >= 80) return SpamLevel::CRITICAL;
    if (spamScore >= 60) return SpamLevel::HIGH;
    if (spamScore >= 40) return SpamLevel::MEDIUM;
    if (spamScore >= 20) return SpamLevel::LOW;
    
    return SpamLevel::NONE;
}

// Perform malware scan
bool MailProtection::PerformMalwareScan(const EmailMessage& email) {
    // Check email content against malware signatures
    std::string content = email.body + email.htmlBody;
    std::string contentHash = CalculateHash(std::vector<uint8_t>(content.begin(), content.end()));
    
    for (const auto& [sigId, signature] : m_malwareSignatures) {
        if (!signature.isEnabled) continue;
        
        if (signature.hashSignature == contentHash) {
            return true;
        }
    }
    
    return false;
}

// Perform phishing scan
bool MailProtection::PerformPhishingScan(const EmailMessage& email) {
    // Check for suspicious links
    if (CheckSuspiciousLinks(email)) {
        return true;
    }
    
    // Validate sender
    if (!ValidateSender(email)) {
        return true;
    }
    
    // Check for phishing keywords
    std::string content = email.body + " " + email.subject;
    std::transform(content.begin(), content.end(), content.begin(), ::tolower);
    
    std::vector<std::string> phishingKeywords = {
        "urgent action required", "verify your account", "suspended account",
        "click here immediately", "confirm your identity", "update payment"
    };
    
    for (const auto& keyword : phishingKeywords) {
        if (content.find(keyword) != std::string::npos) {
            return true;
        }
    }
    
    return false;
}

// Perform attachment scan
bool MailProtection::PerformAttachmentScan(const EmailAttachment& attachment) {
    m_statistics.attachmentsScanned++;
    
    // Check file type restrictions
    if (IsExecutableFile(attachment.fileName) || 
        std::find_if(m_policies.begin(), m_policies.end(), 
                    [&](const auto& pair) {
                        const auto& policy = pair.second;
                        return policy.isEnabled && policy.blockExecutables && 
                               std::find(policy.blockedFileTypes.begin(), 
                                       policy.blockedFileTypes.end(), 
                                       attachment.fileType) != policy.blockedFileTypes.end();
                    }) != m_policies.end()) {
        return true;
    }
    
    // Check file hash against malware signatures
    for (const auto& [sigId, signature] : m_malwareSignatures) {
        if (!signature.isEnabled) continue;
        
        if (signature.hashSignature == attachment.hash) {
            return true;
        }
    }
    
    return false;
}

// Apply content filters
int MailProtection::ApplyContentFilters(const EmailMessage& email) {
    int score = 0;
    std::string content = email.body + " " + email.htmlBody + " " + email.subject;
    
    for (const auto& [ruleId, rule] : m_spamRules) {
        if (!rule.isEnabled || rule.filterType != FilterType::CONTENT_FILTER) continue;
        
        if (std::regex_search(content, rule.compiledPattern)) {
            score += rule.score;
        }
    }
    
    return score;
}

// Apply header filters
int MailProtection::ApplyHeaderFilters(const EmailMessage& email) {
    int score = 0;
    
    for (const auto& [ruleId, rule] : m_spamRules) {
        if (!rule.isEnabled || rule.filterType != FilterType::HEADER_FILTER) continue;
        
        for (const auto& header : email.headers) {
            if (std::regex_search(header.value, rule.compiledPattern)) {
                score += rule.score;
                break;
            }
        }
    }
    
    return score;
}

// Apply sender filters
int MailProtection::ApplySenderFilters(const EmailMessage& email) {
    int score = 0;
    
    for (const auto& [ruleId, rule] : m_spamRules) {
        if (!rule.isEnabled || rule.filterType != FilterType::SENDER_FILTER) continue;
        
        if (std::regex_search(email.sender.address, rule.compiledPattern)) {
            score += rule.score;
        }
    }
    
    return score;
}

// Apply attachment filters
int MailProtection::ApplyAttachmentFilters(const EmailMessage& email) {
    int score = 0;
    
    for (const auto& attachment : email.attachments) {
        if (IsExecutableFile(attachment.fileName)) {
            score += 30;
        }
        
        if (attachment.fileSize > 50 * 1024 * 1024) { // 50MB
            score += 20;
        }
    }
    
    return score;
}

// Apply Bayesian filter
double MailProtection::ApplyBayesianFilter(const EmailMessage& email) {
    if (!m_bayesianEnabled || m_spamTokens.empty() || m_hamTokens.empty()) {
        return 0.0;
    }
    
    std::vector<std::string> tokens = TokenizeText(email.body + " " + email.subject);
    double spamProbability = 1.0;
    double hamProbability = 1.0;
    
    for (const auto& token : tokens) {
        auto spamIt = m_spamTokens.find(token);
        auto hamIt = m_hamTokens.find(token);
        
        double spamTokenProb = (spamIt != m_spamTokens.end()) ? spamIt->second : 0.01;
        double hamTokenProb = (hamIt != m_hamTokens.end()) ? hamIt->second : 0.01;
        
        spamProbability *= spamTokenProb;
        hamProbability *= hamTokenProb;
    }
    
    double totalProb = spamProbability + hamProbability;
    if (totalProb > 0) {
        return spamProbability / totalProb;
    }
    
    return 0.0;
}

// Apply reputation filter
int MailProtection::ApplyReputationFilter(const EmailMessage& email) {
    if (!m_reputationEnabled) {
        return 0;
    }
    
    int reputation = GetSenderReputation(email.sender.address);
    
    if (reputation < -50) return 50;
    if (reputation < -25) return 30;
    if (reputation < 0) return 10;
    if (reputation > 50) return -20;
    if (reputation > 25) return -10;
    
    return 0;
}

// Utility methods
std::vector<std::string> MailProtection::TokenizeText(const std::string& text) {
    std::vector<std::string> tokens;
    std::istringstream iss(text);
    std::string token;
    
    while (iss >> token) {
        // Remove punctuation and convert to lowercase
        token.erase(std::remove_if(token.begin(), token.end(), ::ispunct), token.end());
        std::transform(token.begin(), token.end(), token.begin(), ::tolower);
        
        if (!token.empty() && token.length() > 2) {
            tokens.push_back(token);
        }
    }
    
    return tokens;
}

std::string MailProtection::CalculateHash(const std::vector<uint8_t>& data) {
    // Simple hash calculation (in a real implementation, use proper cryptographic hash)
    std::hash<std::string> hasher;
    std::string dataStr(data.begin(), data.end());
    size_t hashValue = hasher(dataStr);
    
    std::ostringstream oss;
    oss << std::hex << hashValue;
    return oss.str();
}

std::string MailProtection::ExtractDomain(const std::string& email) {
    size_t atPos = email.find('@');
    if (atPos != std::string::npos && atPos < email.length() - 1) {
        return email.substr(atPos + 1);
    }
    return "";
}

bool MailProtection::IsExecutableFile(const std::string& fileName) {
    std::string extension = fileName.substr(fileName.find_last_of('.'));
    std::transform(extension.begin(), extension.end(), extension.begin(), ::tolower);
    
    std::vector<std::string> executableExtensions = {
        ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".js", ".jar"
    };
    
    return std::find(executableExtensions.begin(), executableExtensions.end(), extension) 
           != executableExtensions.end();
}

bool MailProtection::IsArchiveFile(const std::string& fileName) {
    std::string extension = fileName.substr(fileName.find_last_of('.'));
    std::transform(extension.begin(), extension.end(), extension.begin(), ::tolower);
    
    std::vector<std::string> archiveExtensions = {
        ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2"
    };
    
    return std::find(archiveExtensions.begin(), archiveExtensions.end(), extension) 
           != archiveExtensions.end();
}

std::string MailProtection::SanitizeFileName(const std::string& fileName) {
    std::string sanitized = fileName;
    
    // Remove dangerous characters
    std::string dangerousChars = "<>:\"/\\|?*";
    for (char c : dangerousChars) {
        sanitized.erase(std::remove(sanitized.begin(), sanitized.end(), c), sanitized.end());
    }
    
    return sanitized;
}

// Threading methods
void MailProtection::WorkerThread() {
    while (m_isRunning) {
        std::unique_lock<std::mutex> lock(m_queueMutex);
        
        m_queueCondition.wait(lock, [this] { 
            return !m_scanQueue.empty() || !m_isRunning; 
        });
        
        if (!m_isRunning) break;
        
        if (!m_scanQueue.empty()) {
            EmailMessage email = m_scanQueue.front();
            m_scanQueue.pop();
            lock.unlock();
            
            // Process email
            ScanResult result = PerformEmailScan(email);
            
            // Trigger callback
            if (m_emailScanCallback) {
                std::vector<ThreatType> threats = GetDetectedThreats(email);
                m_emailScanCallback(email, result, threats);
            }
        }
    }
}

void MailProtection::MonitoringThread() {
    while (m_isRunning) {
        std::this_thread::sleep_for(std::chrono::minutes(5));
        
        if (!m_isRunning) break;
        
        // Perform periodic tasks
        CleanupExpiredQuarantine();
        CleanupExpiredData();
    }
}

void MailProtection::CleanupThread() {
    while (m_isRunning) {
        std::this_thread::sleep_for(std::chrono::hours(1));
        
        if (!m_isRunning) break;
        
        CleanupExpiredData();
    }
}

void MailProtection::SignatureUpdateThread() {
    while (m_isRunning) {
        std::this_thread::sleep_for(std::chrono::seconds(m_config.signatureUpdateInterval));
        
        if (!m_isRunning) break;
        
        UpdateMalwareSignatures();
    }
}

// ID generation methods
std::string MailProtection::GenerateRuleId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "RULE_" + std::to_string(dis(gen));
}

std::string MailProtection::GenerateSignatureId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "SIG_" + std::to_string(dis(gen));
}

std::string MailProtection::GeneratePolicyId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "POL_" + std::to_string(dis(gen));
}

std::string MailProtection::GenerateQuarantineId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "QUAR_" + std::to_string(dis(gen));
}

// Timestamp utilities
uint64_t MailProtection::GetCurrentTimestampMs() {
    auto now = std::chrono::system_clock::now();
    auto duration = now.time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();
}

std::string MailProtection::FormatTimestamp(const std::chrono::system_clock::time_point& timestamp) {
    auto time_t = std::chrono::system_clock::to_time_t(timestamp);
    std::ostringstream oss;
    oss << std::put_time(std::localtime(&time_t), "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

// String conversion utilities
std::string MailProtection::ThreatTypeToString(ThreatType type) {
    switch (type) {
        case ThreatType::SPAM: return "SPAM";
        case ThreatType::PHISHING: return "PHISHING";
        case ThreatType::MALWARE: return "MALWARE";
        case ThreatType::VIRUS: return "VIRUS";
        case ThreatType::TROJAN: return "TROJAN";
        case ThreatType::RANSOMWARE: return "RANSOMWARE";
        case ThreatType::SUSPICIOUS_ATTACHMENT: return "SUSPICIOUS_ATTACHMENT";
        case ThreatType::SUSPICIOUS_LINK: return "SUSPICIOUS_LINK";
        case ThreatType::DATA_LEAK: return "DATA_LEAK";
        case ThreatType::POLICY_VIOLATION: return "POLICY_VIOLATION";
        default: return "UNKNOWN";
    }
}

std::string MailProtection::ScanResultToString(ScanResult result) {
    switch (result) {
        case ScanResult::CLEAN: return "CLEAN";
        case ScanResult::SUSPICIOUS: return "SUSPICIOUS";
        case ScanResult::INFECTED: return "INFECTED";
        case ScanResult::QUARANTINED: return "QUARANTINED";
        case ScanResult::BLOCKED: return "BLOCKED";
        case ScanResult::DELETED: return "DELETED";
        default: return "UNKNOWN";
    }
}

std::string MailProtection::ActionTypeToString(ActionType action) {
    switch (action) {
        case ActionType::ALLOW: return "ALLOW";
        case ActionType::BLOCK: return "BLOCK";
        case ActionType::QUARANTINE: return "QUARANTINE";
        case ActionType::DELETE: return "DELETE";
        case ActionType::STRIP_ATTACHMENTS: return "STRIP_ATTACHMENTS";
        case ActionType::MODIFY_SUBJECT: return "MODIFY_SUBJECT";
        case ActionType::REDIRECT: return "REDIRECT";
        case ActionType::NOTIFY_ADMIN: return "NOTIFY_ADMIN";
        case ActionType::LOG_ONLY: return "LOG_ONLY";
        default: return "UNKNOWN";
    }
}

std::string MailProtection::SpamLevelToString(SpamLevel level) {
    switch (level) {
        case SpamLevel::NONE: return "NONE";
        case SpamLevel::LOW: return "LOW";
        case SpamLevel::MEDIUM: return "MEDIUM";
        case SpamLevel::HIGH: return "HIGH";
        case SpamLevel::CRITICAL: return "CRITICAL";
        default: return "UNKNOWN";
    }
}

ThreatType MailProtection::StringToThreatType(const std::string& str) {
    if (str == "SPAM") return ThreatType::SPAM;
    if (str == "PHISHING") return ThreatType::PHISHING;
    if (str == "MALWARE") return ThreatType::MALWARE;
    if (str == "VIRUS") return ThreatType::VIRUS;
    if (str == "TROJAN") return ThreatType::TROJAN;
    if (str == "RANSOMWARE") return ThreatType::RANSOMWARE;
    if (str == "SUSPICIOUS_ATTACHMENT") return ThreatType::SUSPICIOUS_ATTACHMENT;
    if (str == "SUSPICIOUS_LINK") return ThreatType::SUSPICIOUS_LINK;
    if (str == "DATA_LEAK") return ThreatType::DATA_LEAK;
    if (str == "POLICY_VIOLATION") return ThreatType::POLICY_VIOLATION;
    return ThreatType::SPAM; // Default
}

ScanResult MailProtection::StringToScanResult(const std::string& str) {
    if (str == "CLEAN") return ScanResult::CLEAN;
    if (str == "SUSPICIOUS") return ScanResult::SUSPICIOUS;
    if (str == "INFECTED") return ScanResult::INFECTED;
    if (str == "QUARANTINED") return ScanResult::QUARANTINED;
    if (str == "BLOCKED") return ScanResult::BLOCKED;
    if (str == "DELETED") return ScanResult::DELETED;
    return ScanResult::CLEAN; // Default
}

// Cleanup methods
void MailProtection::CleanupExpiredData() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto now = std::chrono::system_clock::now();
    auto cutoffTime = now - std::chrono::hours(24 * m_config.logRetentionDays);
    
    // Cleanup old quarantine entries
    std::vector<std::string> expiredEntries;
    for (const auto& [entryId, entry] : m_quarantine) {
        if (entry.quarantineTime < cutoffTime) {
            expiredEntries.push_back(entryId);
        }
    }
    
    for (const auto& entryId : expiredEntries) {
        DeleteFromQuarantine(entryId);
    }
}

void MailProtection::CleanupResources() {
    // Cleanup any allocated resources
    m_spamRules.clear();
    m_malwareSignatures.clear();
    m_policies.clear();
    m_quarantine.clear();
    m_whitelist.clear();
    m_blacklist.clear();
    m_spamTokens.clear();
    m_hamTokens.clear();
    m_senderReputation.clear();
}

// Additional helper methods
bool MailProtection::CheckSuspiciousLinks(const EmailMessage& email) {
    std::string content = email.body + " " + email.htmlBody;
    
    // Check for suspicious URL patterns
    std::regex urlPattern(R"(https?://[^\s]+)");
    std::sregex_iterator iter(content.begin(), content.end(), urlPattern);
    std::sregex_iterator end;
    
    for (; iter != end; ++iter) {
        std::string url = iter->str();
        
        // Check for suspicious domains
        if (url.find("bit.ly") != std::string::npos ||
            url.find("tinyurl") != std::string::npos ||
            url.find("suspicious-domain.com") != std::string::npos) {
            return true;
        }
        
        // Check for IP addresses instead of domains
        std::regex ipPattern(R"(\d+\.\d+\.\d+\.\d+)");
        if (std::regex_search(url, ipPattern)) {
            return true;
        }
    }
    
    return false;
}

std::vector<ThreatType> MailProtection::GetDetectedThreats(const EmailMessage& email) {
    std::vector<ThreatType> threats;
    
    // Check for spam
    if (PerformSpamScan(email) >= SpamLevel::HIGH) {
        threats.push_back(ThreatType::SPAM);
    }
    
    // Check for malware
    if (PerformMalwareScan(email)) {
        threats.push_back(ThreatType::MALWARE);
    }
    
    // Check for phishing
    if (PerformPhishingScan(email)) {
        threats.push_back(ThreatType::PHISHING);
    }
    
    // Check attachments
    for (const auto& attachment : email.attachments) {
        if (PerformAttachmentScan(attachment)) {
            threats.push_back(ThreatType::SUSPICIOUS_ATTACHMENT);
            break;
        }
    }
    
    return threats;
}

int MailProtection::GetSenderReputation(const std::string& senderAddress) {
    auto it = m_senderReputation.find(senderAddress);
    if (it != m_senderReputation.end()) {
        return it->second;
    }
    
    // Default neutral reputation
    return 0;
}

void MailProtection::UpdateSenderReputation(const std::string& senderAddress, int delta) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_senderReputation.find(senderAddress);
    if (it != m_senderReputation.end()) {
        it->second += delta;
        // Clamp between -100 and 100
        it->second = std::max(-100, std::min(100, it->second));
    } else {
        m_senderReputation[senderAddress] = std::max(-100, std::min(100, delta));
    }
}

bool MailProtection::CreateDirectories() {
    try {
        // Create log directory if it doesn't exist
        if (!std::filesystem::exists(m_config.logDirectory)) {
            std::filesystem::create_directories(m_config.logDirectory);
        }
        
        // Create quarantine directory if it doesn't exist
        std::string quarantineDir = m_config.logDirectory + "\\quarantine";
        if (!std::filesystem::exists(quarantineDir)) {
            std::filesystem::create_directories(quarantineDir);
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to create directories: " << e.what() << std::endl;
        return false;
    }
}

// Shutdown the service
void MailProtection::Shutdown() {
    Stop();
    
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // Save whitelist/blacklist
    SaveWhitelistBlacklist();
    
    // Cleanup resources
    CleanupResources();
    
    m_isInitialized = false;
}

// Scan an email message
ScanResult MailProtection::ScanEmail(const EmailMessage& email) {
    if (!m_isRunning) {
        return ScanResult::CLEAN;
    }
    
    return PerformEmailScan(email);
}

// Scan an email message asynchronously
ScanResult MailProtection::ScanEmailAsync(const EmailMessage& email) {
    if (!m_isRunning) {
        return ScanResult::CLEAN;
    }
    
    std::lock_guard<std::mutex> lock(m_queueMutex);
    
    if (m_scanQueue.size() >= m_config.maxQueueSize) {
        return ScanResult::CLEAN; // Queue full, skip scan
    }
    
    m_scanQueue.push(email);
    m_queueCondition.notify_one();
    
    return ScanResult::CLEAN; // Will be processed asynchronously
}

// Scan an attachment
ScanResult MailProtection::ScanAttachment(const EmailAttachment& attachment) {
    if (!m_isRunning) {
        return ScanResult::CLEAN;
    }
    
    return PerformAttachmentScan(attachment) ? ScanResult::INFECTED : ScanResult::CLEAN;
}

// Scan a batch of emails
std::vector<ScanResult> MailProtection::ScanEmailBatch(const std::vector<EmailMessage>& emails) {
    std::vector<ScanResult> results;
    results.reserve(emails.size());
    
    for (const auto& email : emails) {
        results.push_back(ScanEmail(email));
    }
    
    return results;
}

// Detect spam in an email
SpamLevel MailProtection::DetectSpam(const EmailMessage& email) {
    if (!m_isRunning) {
        return SpamLevel::NONE;
    }
    
    return PerformSpamScan(email);
}

// Check if an email is spam
bool MailProtection::IsSpam(const EmailMessage& email, int threshold) {
    int spamScore = CalculateSpamScore(email);
    return spamScore >= threshold;
}

// Calculate spam score for an email
int MailProtection::CalculateSpamScore(const EmailMessage& email) {
    int totalScore = 0;
    
    // Apply content filters
    totalScore += ApplyContentFilters(email);
    
    // Apply header filters
    totalScore += ApplyHeaderFilters(email);
    
    // Apply sender filters
    totalScore += ApplySenderFilters(email);
    
    // Apply attachment filters
    totalScore += ApplyAttachmentFilters(email);
    
    // Apply Bayesian filter
    if (m_bayesianEnabled) {
        double bayesianScore = ApplyBayesianFilter(email);
        totalScore += static_cast<int>(bayesianScore * 100);
    }
    
    // Apply reputation filter
    if (m_reputationEnabled) {
        totalScore += ApplyReputationFilter(email);
    }
    
    return totalScore;
}

// Get triggered spam rules for an email
std::vector<std::string> MailProtection::GetTriggeredSpamRules(const EmailMessage& email) {
    std::vector<std::string> triggeredRules;
    
    for (const auto& [ruleId, rule] : m_spamRules) {
        if (!rule.isEnabled) continue;
        
        bool matches = false;
        
        switch (rule.filterType) {
            case FilterType::CONTENT_FILTER:
                if (std::regex_search(email.body, rule.compiledPattern) ||
                    std::regex_search(email.htmlBody, rule.compiledPattern)) {
                    matches = true;
                }
                break;
                
            case FilterType::SUBJECT_FILTER:
                if (std::regex_search(email.subject, rule.compiledPattern)) {
                    matches = true;
                }
                break;
                
            case FilterType::SENDER_FILTER:
                if (std::regex_search(email.sender.address, rule.compiledPattern)) {
                    matches = true;
                }
                break;
                
            case FilterType::HEADER_FILTER:
                for (const auto& header : email.headers) {
                    if (std::regex_search(header.value, rule.compiledPattern)) {
                        matches = true;
                        break;
                    }
                }
                break;
        }
        
        if (matches) {
            triggeredRules.push_back(ruleId);
        }
    }
    
    return triggeredRules;
}

// Detect malware in an email
bool MailProtection::DetectMalware(const EmailMessage& email) {
    if (!m_isRunning) {
        return false;
    }
    
    return PerformMalwareScan(email);
}

// Scan attachment for malware
bool MailProtection::ScanAttachmentForMalware(const EmailAttachment& attachment) {
    return PerformAttachmentScan(attachment);
}

// Get detected threats in an email
std::vector<ThreatType> MailProtection::GetDetectedThreats(const EmailMessage& email) {
    std::vector<ThreatType> threats;
    
    // Check for spam
    if (IsSpam(email)) {
        threats.push_back(ThreatType::SPAM);
    }
    
    // Check for phishing
    if (DetectPhishing(email)) {
        threats.push_back(ThreatType::PHISHING);
    }
    
    // Check for malware
    if (DetectMalware(email)) {
        threats.push_back(ThreatType::MALWARE);
    }
    
    // Check attachments
    for (const auto& attachment : email.attachments) {
        if (ScanAttachmentForMalware(attachment)) {
            if (attachment.fileType == ".exe" || attachment.fileType == ".scr") {
                threats.push_back(ThreatType::VIRUS);
            } else {
                threats.push_back(ThreatType::SUSPICIOUS_ATTACHMENT);
            }
        }
    }
    
    return threats;
}

// Update malware signatures
bool MailProtection::UpdateMalwareSignatures() {
    try {
        // In a real implementation, this would download signatures from a server
        // For now, we'll simulate the update
        
        std::lock_guard<std::mutex> lock(m_mutex);
        
        // Add some sample signatures
        MalwareSignature signature;
        signature.signatureId = GenerateSignatureId();
        signature.name = "Generic.Trojan.Win32";
        signature.description = "Generic trojan signature";
        signature.threatType = ThreatType::TROJAN;
        signature.isEnabled = true;
        signature.createdAt = std::chrono::system_clock::now();
        signature.lastUpdated = std::chrono::system_clock::now();
        signature.detectionCount = 0;
        signature.confidence = ConfidenceLevel::HIGH;
        
        m_malwareSignatures[signature.signatureId] = signature;
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to update malware signatures: " << e.what() << std::endl;
        return false;
    }
}

// Detect phishing in an email
bool MailProtection::DetectPhishing(const EmailMessage& email) {
    return PerformPhishingScan(email);
}

// Check for suspicious links
bool MailProtection::CheckSuspiciousLinks(const EmailMessage& email) {
    // Simple URL pattern matching
    std::regex urlPattern(R"(https?://[^\s<>"{}|\\^`\[\]]+)");
    std::smatch matches;
    
    std::string content = email.body + " " + email.htmlBody;
    
    auto searchStart = content.cbegin();
    while (std::regex_search(searchStart, content.cend(), matches, urlPattern)) {
        std::string url = matches[0];
        
        // Check for suspicious patterns
        if (url.find("bit.ly") != std::string::npos ||
            url.find("tinyurl") != std::string::npos ||
            url.find("suspicious-domain.com") != std::string::npos) {
            return true;
        }
        
        searchStart = matches.suffix().first;
    }
    
    return false;
}

// Validate sender
bool MailProtection::ValidateSender(const EmailMessage& email) {
    // Check if sender is blacklisted
    if (IsBlacklisted(email.sender.address)) {
        return false;
    }
    
    // Check sender reputation
    if (m_reputationEnabled) {
        int reputation = GetSenderReputation(email.sender.address);
        if (reputation < -50) {
            return false;
        }
    }
    
    // Check for spoofing indicators
    std::string senderDomain = ExtractDomain(email.sender.address);
    
    // Check for common spoofing patterns
    if (senderDomain.find("paypal") != std::string::npos && senderDomain != "paypal.com" ||
        senderDomain.find("amazon") != std::string::npos && senderDomain != "amazon.com" ||
        senderDomain.find("microsoft") != std::string::npos && senderDomain != "microsoft.com") {
        return false;
    }
    
    return true;
}

// Add spam rule
bool MailProtection::AddSpamRule(const SpamRule& rule) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    try {
        SpamRule newRule = rule;
        if (newRule.ruleId.empty()) {
            newRule.ruleId = GenerateRuleId();
        }
        
        newRule.createdAt = std::chrono::system_clock::now();
        newRule.lastModified = std::chrono::system_clock::now();
        newRule.hitCount = 0;
        newRule.falsePositiveRate = 0.0;
        
        // Compile regex pattern
        std::regex_constants::syntax_option_type flags = std::regex_constants::ECMAScript;
        if (!newRule.isCaseSensitive) {
            flags |= std::regex_constants::icase;
        }
        newRule.compiledPattern = std::regex(newRule.pattern, flags);
        
        m_spamRules[newRule.ruleId] = newRule;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to add spam rule: " << e.what() << std::endl;
        return false;
    }
}

// Update spam rule
bool MailProtection::UpdateSpamRule(const std::string& ruleId, const SpamRule& rule) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_spamRules.find(ruleId);
    if (it == m_spamRules.end()) {
        return false;
    }
    
    try {
        SpamRule updatedRule = rule;
        updatedRule.ruleId = ruleId;
        updatedRule.lastModified = std::chrono::system_clock::now();
        
        // Preserve statistics
        updatedRule.hitCount = it->second.hitCount;
        updatedRule.falsePositiveRate = it->second.falsePositiveRate;
        updatedRule.createdAt = it->second.createdAt;
        
        // Recompile regex pattern
        std::regex_constants::syntax_option_type flags = std::regex_constants::ECMAScript;
        if (!updatedRule.isCaseSensitive) {
            flags |= std::regex_constants::icase;
        }
        updatedRule.compiledPattern = std::regex(updatedRule.pattern, flags);
        
        m_spamRules[ruleId] = updatedRule;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to update spam rule: " << e.what() << std::endl;
        return false;
    }
}

// Remove spam rule
bool MailProtection::RemoveSpamRule(const std::string& ruleId) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_spamRules.find(ruleId);
    if (it == m_spamRules.end()) {
        return false;
    }
    
    m_spamRules.erase(it);
    return true;
}

// Get all spam rules
std::vector<SpamRule> MailProtection::GetSpamRules() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<SpamRule> rules;
    rules.reserve(m_spamRules.size());
    
    for (const auto& [ruleId, rule] : m_spamRules) {
        rules.push_back(rule);
    }
    
    return rules;
}

// Get specific spam rule
SpamRule MailProtection::GetSpamRule(const std::string& ruleId) const {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_spamRules.find(ruleId);
    if (it != m_spamRules.end()) {
        return it->second;
    }
    
    return SpamRule{}; // Return empty rule if not found
}

// Enable/disable spam rule
bool MailProtection::EnableSpamRule(const std::string& ruleId, bool enable) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_spamRules.find(ruleId);
    if (it == m_spamRules.end()) {
        return false;
    }
    
    it->second.isEnabled = enable;
    it->second.lastModified = std::chrono::system_clock::now();
    
    return true;
}