#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <functional>
#include <thread>
#include <mutex>
#include <atomic>
#include <queue>
#include <regex>
#include <chrono>

// Forward declarations
struct EmailMessage;
struct EmailAttachment;
struct SpamRule;
struct MalwareSignature;

// Enumerations
enum class EmailProtocol {
    SMTP = 0,
    POP3 = 1,
    IMAP = 2,
    EXCHANGE = 3,
    MAPI = 4,
    OUTLOOK = 5
};

enum class EmailDirection {
    INCOMING = 0,
    OUTGOING = 1,
    INTERNAL = 2
};

enum class ThreatType {
    SPAM = 0,
    PHISHING = 1,
    MALWARE = 2,
    VIRUS = 3,
    TROJAN = 4,
    RANSOMWARE = 5,
    SUSPICIOUS_ATTACHMENT = 6,
    SUSPICIOUS_LINK = 7,
    DATA_LEAK = 8,
    POLICY_VIOLATION = 9
};

enum class ScanResult {
    CLEAN = 0,
    SUSPICIOUS = 1,
    INFECTED = 2,
    QUARANTINED = 3,
    BLOCKED = 4,
    DELETED = 5
};

enum class ActionType {
    ALLOW = 0,
    BLOCK = 1,
    QUARANTINE = 2,
    DELETE = 3,
    STRIP_ATTACHMENTS = 4,
    MODIFY_SUBJECT = 5,
    REDIRECT = 6,
    NOTIFY_ADMIN = 7,
    LOG_ONLY = 8
};

enum class SpamLevel {
    NONE = 0,
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4
};

enum class ConfidenceLevel {
    VERY_LOW = 0,
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    VERY_HIGH = 4
};

enum class FilterType {
    CONTENT_FILTER = 0,
    ATTACHMENT_FILTER = 1,
    SENDER_FILTER = 2,
    RECIPIENT_FILTER = 3,
    SUBJECT_FILTER = 4,
    HEADER_FILTER = 5,
    BAYESIAN_FILTER = 6,
    HEURISTIC_FILTER = 7,
    REPUTATION_FILTER = 8,
    SIGNATURE_FILTER = 9
};

enum class QuarantineReason {
    SPAM_DETECTED = 0,
    MALWARE_DETECTED = 1,
    PHISHING_DETECTED = 2,
    POLICY_VIOLATION = 3,
    SUSPICIOUS_CONTENT = 4,
    ATTACHMENT_BLOCKED = 5,
    SENDER_BLOCKED = 6,
    MANUAL_QUARANTINE = 7
};

enum class EmailStatus {
    PENDING = 0,
    PROCESSING = 1,
    SCANNED = 2,
    DELIVERED = 3,
    QUARANTINED = 4,
    BLOCKED = 5,
    DELETED = 6,
    FAILED = 7
};

// Structures
struct EmailAddress {
    std::string address;
    std::string displayName;
    std::string domain;
    bool isInternal;
    bool isWhitelisted;
    bool isBlacklisted;
    int reputationScore;
};

struct EmailAttachment {
    std::string fileName;
    std::string fileType;
    std::string mimeType;
    size_t fileSize;
    std::string hash;
    std::vector<uint8_t> content;
    bool isExecutable;
    bool isArchive;
    bool isEncrypted;
    ScanResult scanResult;
    std::vector<ThreatType> detectedThreats;
    std::string quarantinePath;
};

struct EmailHeader {
    std::string name;
    std::string value;
    bool isSuspicious;
    std::string suspiciousReason;
};

struct EmailMessage {
    std::string messageId;
    std::string subject;
    std::string body;
    std::string htmlBody;
    EmailAddress sender;
    std::vector<EmailAddress> recipients;
    std::vector<EmailAddress> ccRecipients;
    std::vector<EmailAddress> bccRecipients;
    std::vector<EmailHeader> headers;
    std::vector<EmailAttachment> attachments;
    std::chrono::system_clock::time_point timestamp;
    EmailDirection direction;
    EmailProtocol protocol;
    size_t messageSize;
    std::string clientIP;
    std::string serverName;
    EmailStatus status;
    SpamLevel spamLevel;
    ConfidenceLevel confidence;
    std::vector<ThreatType> detectedThreats;
    std::vector<std::string> appliedRules;
    ActionType actionTaken;
    std::string quarantinePath;
    bool isEncrypted;
    bool hasDigitalSignature;
    bool signatureValid;
};

struct SpamRule {
    std::string ruleId;
    std::string name;
    std::string description;
    FilterType filterType;
    std::string pattern;
    std::regex compiledPattern;
    int score;
    bool isEnabled;
    bool isCaseSensitive;
    std::chrono::system_clock::time_point createdAt;
    std::chrono::system_clock::time_point lastModified;
    int hitCount;
    double falsePositiveRate;
};

struct MalwareSignature {
    std::string signatureId;
    std::string name;
    std::string description;
    ThreatType threatType;
    std::vector<uint8_t> signature;
    std::string hashSignature;
    bool isEnabled;
    std::chrono::system_clock::time_point createdAt;
    std::chrono::system_clock::time_point lastUpdated;
    int detectionCount;
    ConfidenceLevel confidence;
};

struct QuarantineEntry {
    std::string entryId;
    EmailMessage originalMessage;
    QuarantineReason reason;
    std::chrono::system_clock::time_point quarantineTime;
    std::chrono::system_clock::time_point expiryTime;
    std::string quarantinePath;
    bool isReleased;
    bool isDeleted;
    std::string releasedBy;
    std::chrono::system_clock::time_point releaseTime;
    std::string notes;
};

struct EmailPolicy {
    std::string policyId;
    std::string name;
    std::string description;
    bool isEnabled;
    int priority;
    std::vector<std::string> applicableUsers;
    std::vector<std::string> applicableGroups;
    std::vector<std::string> applicableDomains;
    
    // Spam settings
    bool enableSpamFilter;
    int spamThreshold;
    ActionType spamAction;
    
    // Malware settings
    bool enableMalwareFilter;
    bool scanAttachments;
    ActionType malwareAction;
    
    // Attachment settings
    std::vector<std::string> blockedFileTypes;
    std::vector<std::string> allowedFileTypes;
    size_t maxAttachmentSize;
    bool blockExecutables;
    bool blockArchives;
    
    // Content settings
    bool enableContentFilter;
    std::vector<std::string> blockedKeywords;
    std::vector<std::string> allowedKeywords;
    bool enableDLP;
    
    // Sender settings
    std::vector<std::string> whitelist;
    std::vector<std::string> blacklist;
    bool requireAuthentication;
    bool enableSPF;
    bool enableDKIM;
    bool enableDMARC;
    
    std::chrono::system_clock::time_point createdAt;
    std::chrono::system_clock::time_point lastModified;
};

struct ScanStatistics {
    uint64_t totalEmailsScanned;
    uint64_t spamDetected;
    uint64_t malwareDetected;
    uint64_t phishingDetected;
    uint64_t attachmentsScanned;
    uint64_t attachmentsBlocked;
    uint64_t emailsQuarantined;
    uint64_t emailsBlocked;
    uint64_t emailsDelivered;
    uint64_t falsePositives;
    uint64_t falseNegatives;
    double averageScanTime;
    double throughput;
    std::chrono::system_clock::time_point lastReset;
};

struct MailProtectionConfig {
    bool enableRealTimeScanning;
    bool enableScheduledScanning;
    int scanThreads;
    int maxQueueSize;
    int quarantineRetentionDays;
    int logRetentionDays;
    bool enableCloudLookup;
    bool enableHeuristics;
    bool enableBayesianFilter;
    bool enableReputationFilter;
    std::string quarantineDirectory;
    std::string logDirectory;
    std::string signatureUpdateUrl;
    int signatureUpdateInterval;
    bool enableNotifications;
    std::string notificationEmail;
    bool enableReporting;
    int reportingInterval;
};

// Callback types
using EmailScanCallback = std::function<void(const EmailMessage&, ScanResult, const std::vector<ThreatType>&)>;
using ThreatDetectedCallback = std::function<void(const EmailMessage&, ThreatType, ConfidenceLevel)>;
using QuarantineCallback = std::function<void(const QuarantineEntry&)>;
using PolicyViolationCallback = std::function<void(const EmailMessage&, const std::string&)>;

class MailProtection {
public:
    // Constructor and Destructor
    MailProtection();
    ~MailProtection();

    // Lifecycle management
    bool Initialize();
    bool Start();
    bool Stop();
    bool IsRunning() const;
    void Shutdown();

    // Email scanning
    ScanResult ScanEmail(const EmailMessage& email);
    ScanResult ScanEmailAsync(const EmailMessage& email);
    ScanResult ScanAttachment(const EmailAttachment& attachment);
    std::vector<ScanResult> ScanEmailBatch(const std::vector<EmailMessage>& emails);
    
    // Spam detection
    SpamLevel DetectSpam(const EmailMessage& email);
    bool IsSpam(const EmailMessage& email, int threshold = 50);
    int CalculateSpamScore(const EmailMessage& email);
    std::vector<std::string> GetTriggeredSpamRules(const EmailMessage& email);
    
    // Malware detection
    bool DetectMalware(const EmailMessage& email);
    bool ScanAttachmentForMalware(const EmailAttachment& attachment);
    std::vector<ThreatType> GetDetectedThreats(const EmailMessage& email);
    bool UpdateMalwareSignatures();
    
    // Phishing detection
    bool DetectPhishing(const EmailMessage& email);
    bool CheckSuspiciousLinks(const EmailMessage& email);
    bool ValidateSender(const EmailMessage& email);
    
    // Rule management
    bool AddSpamRule(const SpamRule& rule);
    bool UpdateSpamRule(const std::string& ruleId, const SpamRule& rule);
    bool RemoveSpamRule(const std::string& ruleId);
    std::vector<SpamRule> GetSpamRules() const;
    SpamRule GetSpamRule(const std::string& ruleId) const;
    bool EnableSpamRule(const std::string& ruleId, bool enable);
    
    // Signature management
    bool AddMalwareSignature(const MalwareSignature& signature);
    bool UpdateMalwareSignature(const std::string& signatureId, const MalwareSignature& signature);
    bool RemoveMalwareSignature(const std::string& signatureId);
    std::vector<MalwareSignature> GetMalwareSignatures() const;
    MalwareSignature GetMalwareSignature(const std::string& signatureId) const;
    
    // Quarantine management
    bool QuarantineEmail(const EmailMessage& email, QuarantineReason reason);
    bool ReleaseFromQuarantine(const std::string& entryId, const std::string& releasedBy);
    bool DeleteFromQuarantine(const std::string& entryId);
    std::vector<QuarantineEntry> GetQuarantineEntries() const;
    QuarantineEntry GetQuarantineEntry(const std::string& entryId) const;
    bool CleanupExpiredQuarantine();
    
    // Policy management
    bool AddPolicy(const EmailPolicy& policy);
    bool UpdatePolicy(const std::string& policyId, const EmailPolicy& policy);
    bool RemovePolicy(const std::string& policyId);
    std::vector<EmailPolicy> GetPolicies() const;
    EmailPolicy GetPolicy(const std::string& policyId) const;
    EmailPolicy GetApplicablePolicy(const EmailMessage& email) const;
    bool EnablePolicy(const std::string& policyId, bool enable);
    
    // Whitelist/Blacklist management
    bool AddToWhitelist(const std::string& address);
    bool RemoveFromWhitelist(const std::string& address);
    bool AddToBlacklist(const std::string& address);
    bool RemoveFromBlacklist(const std::string& address);
    std::vector<std::string> GetWhitelist() const;
    std::vector<std::string> GetBlacklist() const;
    bool IsWhitelisted(const std::string& address) const;
    bool IsBlacklisted(const std::string& address) const;
    
    // Statistics and reporting
    ScanStatistics GetStatistics() const;
    void ResetStatistics();
    std::vector<EmailMessage> GetRecentThreats(int hours = 24) const;
    std::map<ThreatType, int> GetThreatSummary(int days = 7) const;
    std::string GenerateReport(const std::string& format = "json") const;
    bool ExportStatistics(const std::string& filePath) const;
    
    // Configuration
    bool SetConfiguration(const MailProtectionConfig& config);
    MailProtectionConfig GetConfiguration() const;
    bool LoadConfiguration(const std::string& filePath);
    bool SaveConfiguration(const std::string& filePath) const;
    
    // Callbacks
    void SetEmailScanCallback(EmailScanCallback callback);
    void SetThreatDetectedCallback(ThreatDetectedCallback callback);
    void SetQuarantineCallback(QuarantineCallback callback);
    void SetPolicyViolationCallback(PolicyViolationCallback callback);
    
    // Advanced features
    bool EnableBayesianFilter(bool enable);
    bool TrainBayesianFilter(const std::vector<EmailMessage>& spamEmails, 
                           const std::vector<EmailMessage>& hamEmails);
    bool EnableReputationFilter(bool enable);
    int GetSenderReputation(const std::string& address) const;
    bool UpdateSenderReputation(const std::string& address, int score);
    
    // Integration
    bool IntegrateWithExchange(const std::string& serverUrl);
    bool IntegrateWithOutlook();
    bool SetupSMTPInterception(int port = 25);
    bool SetupPOP3Interception(int port = 110);
    bool SetupIMAPInterception(int port = 143);
    
    // Emergency functions
    bool EmergencyStop();
    bool EmergencyQuarantineAll();
    bool EmergencyBlockSender(const std::string& address);
    bool EmergencyDisableFilter(FilterType filterType);

private:
    // Internal state
    std::atomic<bool> m_isRunning;
    std::atomic<bool> m_isInitialized;
    mutable std::mutex m_mutex;
    
    // Configuration
    MailProtectionConfig m_config;
    
    // Rules and signatures
    std::unordered_map<std::string, SpamRule> m_spamRules;
    std::unordered_map<std::string, MalwareSignature> m_malwareSignatures;
    std::unordered_map<std::string, EmailPolicy> m_policies;
    
    // Quarantine
    std::unordered_map<std::string, QuarantineEntry> m_quarantine;
    
    // Whitelist/Blacklist
    std::unordered_set<std::string> m_whitelist;
    std::unordered_set<std::string> m_blacklist;
    
    // Statistics
    ScanStatistics m_statistics;
    
    // Threading
    std::vector<std::thread> m_workerThreads;
    std::queue<EmailMessage> m_scanQueue;
    std::mutex m_queueMutex;
    std::condition_variable m_queueCondition;
    
    // Callbacks
    EmailScanCallback m_emailScanCallback;
    ThreatDetectedCallback m_threatDetectedCallback;
    QuarantineCallback m_quarantineCallback;
    PolicyViolationCallback m_policyViolationCallback;
    
    // Bayesian filter
    std::unordered_map<std::string, double> m_spamTokens;
    std::unordered_map<std::string, double> m_hamTokens;
    bool m_bayesianEnabled;
    
    // Reputation system
    std::unordered_map<std::string, int> m_senderReputation;
    bool m_reputationEnabled;
    
    // Internal methods
    bool LoadDefaultRules();
    bool LoadDefaultSignatures();
    bool LoadDefaultPolicies();
    bool LoadWhitelistBlacklist();
    bool SaveWhitelistBlacklist();
    
    // Scanning methods
    ScanResult PerformEmailScan(const EmailMessage& email);
    SpamLevel PerformSpamScan(const EmailMessage& email);
    bool PerformMalwareScan(const EmailMessage& email);
    bool PerformPhishingScan(const EmailMessage& email);
    bool PerformAttachmentScan(const EmailAttachment& attachment);
    
    // Filter methods
    int ApplyContentFilters(const EmailMessage& email);
    int ApplyHeaderFilters(const EmailMessage& email);
    int ApplySenderFilters(const EmailMessage& email);
    int ApplyAttachmentFilters(const EmailMessage& email);
    double ApplyBayesianFilter(const EmailMessage& email);
    int ApplyReputationFilter(const EmailMessage& email);
    
    // Utility methods
    std::vector<std::string> TokenizeText(const std::string& text);
    std::string CalculateHash(const std::vector<uint8_t>& data);
    std::string ExtractDomain(const std::string& email);
    bool IsExecutableFile(const std::string& fileName);
    bool IsArchiveFile(const std::string& fileName);
    std::string SanitizeFileName(const std::string& fileName);
    
    // Threading methods
    void WorkerThread();
    void MonitoringThread();
    void CleanupThread();
    void SignatureUpdateThread();
    
    // ID generation
    std::string GenerateRuleId();
    std::string GenerateSignatureId();
    std::string GeneratePolicyId();
    std::string GenerateQuarantineId();
    
    // Timestamp utilities
    uint64_t GetCurrentTimestampMs();
    std::string FormatTimestamp(const std::chrono::system_clock::time_point& timestamp);
    
    // String conversion utilities
    std::string ThreatTypeToString(ThreatType type);
    std::string ScanResultToString(ScanResult result);
    std::string ActionTypeToString(ActionType action);
    std::string SpamLevelToString(SpamLevel level);
    ThreatType StringToThreatType(const std::string& str);
    ScanResult StringToScanResult(const std::string& str);
    
    // Cleanup methods
    void CleanupExpiredData();
    void CleanupResources();
};