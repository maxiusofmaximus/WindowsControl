#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <functional>
#include <thread>
#include <mutex>
#include <atomic>
#include <queue>
#include <condition_variable>
#include <regex>
#include <chrono>

// Forward declarations
struct WebRequest;
struct WebResponse;
struct WebThreat;
struct ContentFilter;
struct URLCategory;
struct WebPolicy;

// Enumerations
enum class ThreatType {
    MALWARE,
    PHISHING,
    SPAM,
    ADWARE,
    SPYWARE,
    RANSOMWARE,
    TROJAN,
    VIRUS,
    BOTNET,
    SUSPICIOUS_ACTIVITY,
    UNKNOWN
};

enum class ContentCategory {
    ADULT,
    GAMBLING,
    VIOLENCE,
    DRUGS,
    WEAPONS,
    HATE_SPEECH,
    SOCIAL_MEDIA,
    GAMING,
    STREAMING,
    NEWS,
    EDUCATION,
    BUSINESS,
    SHOPPING,
    TECHNOLOGY,
    SPORTS,
    ENTERTAINMENT,
    UNCATEGORIZED
};

enum class FilterAction {
    ALLOW,
    BLOCK,
    WARN,
    LOG_ONLY,
    REDIRECT,
    QUARANTINE
};

enum class PolicyType {
    URL_FILTER,
    CONTENT_FILTER,
    TIME_RESTRICTION,
    BANDWIDTH_LIMIT,
    APPLICATION_CONTROL,
    USER_BASED,
    DEVICE_BASED
};

enum class ScanResult {
    CLEAN,
    INFECTED,
    SUSPICIOUS,
    BLOCKED,
    QUARANTINED,
    ERROR,
    TIMEOUT
};

enum class ProtectionLevel {
    DISABLED,
    LOW,
    MEDIUM,
    HIGH,
    MAXIMUM
};

enum class LogLevel {
    DEBUG,
    INFO,
    WARNING,
    ERROR,
    CRITICAL
};

// Structures
struct WebRequest {
    std::string id;
    std::string url;
    std::string method;
    std::string userAgent;
    std::string sourceIP;
    std::string destinationIP;
    int destinationPort;
    std::string protocol;
    std::unordered_map<std::string, std::string> headers;
    std::string body;
    std::string userId;
    std::string deviceId;
    uint64_t timestamp;
    size_t contentLength;
    std::string referrer;
    std::string sessionId;
};

struct WebResponse {
    std::string requestId;
    int statusCode;
    std::string statusMessage;
    std::unordered_map<std::string, std::string> headers;
    std::string body;
    size_t contentLength;
    std::string contentType;
    uint64_t responseTime;
    bool isModified;
    std::string modificationReason;
};

struct WebThreat {
    std::string id;
    std::string url;
    ThreatType type;
    std::string description;
    float riskScore;
    std::string signature;
    std::vector<std::string> indicators;
    uint64_t detectedAt;
    std::string source;
    bool isActive;
    std::string mitigation;
    std::vector<std::string> affectedUsers;
    std::string category;
    std::string severity;
};

struct ContentFilter {
    std::string id;
    std::string name;
    std::string description;
    ContentCategory category;
    FilterAction action;
    std::vector<std::string> keywords;
    std::vector<std::regex> patterns;
    std::vector<std::string> domains;
    std::vector<std::string> urls;
    bool isEnabled;
    int priority;
    uint64_t createdAt;
    uint64_t updatedAt;
    std::string createdBy;
};

struct URLCategory {
    std::string domain;
    ContentCategory category;
    float confidence;
    std::string source;
    uint64_t lastUpdated;
    bool isVerified;
    std::vector<std::string> subcategories;
    std::string reputation;
    int riskLevel;
};

struct WebPolicy {
    std::string id;
    std::string name;
    std::string description;
    PolicyType type;
    std::vector<std::string> targetUsers;
    std::vector<std::string> targetDevices;
    std::vector<std::string> targetGroups;
    std::unordered_map<std::string, std::string> rules;
    bool isEnabled;
    int priority;
    std::string schedule;
    uint64_t createdAt;
    uint64_t updatedAt;
    std::string createdBy;
};

struct TimeRestriction {
    std::string id;
    std::string name;
    std::vector<int> allowedDays; // 0-6 (Sunday-Saturday)
    std::string startTime; // HH:MM format
    std::string endTime;   // HH:MM format
    std::vector<std::string> targetUsers;
    std::vector<ContentCategory> restrictedCategories;
    bool isEnabled;
};

struct BandwidthLimit {
    std::string id;
    std::string name;
    std::vector<std::string> targetUsers;
    std::vector<std::string> targetApplications;
    size_t downloadLimit; // bytes per second
    size_t uploadLimit;   // bytes per second
    size_t dailyQuota;    // total bytes per day
    bool isEnabled;
    std::string schedule;
};

struct WebStatistics {
    uint64_t totalRequests;
    uint64_t blockedRequests;
    uint64_t allowedRequests;
    uint64_t threatsDetected;
    uint64_t threatsBlocked;
    uint64_t malwareDetected;
    uint64_t phishingDetected;
    uint64_t contentFiltered;
    uint64_t bandwidthUsed;
    uint64_t activeUsers;
    uint64_t activePolicies;
    uint64_t lastUpdated;
    std::unordered_map<std::string, uint64_t> categoryStats;
    std::unordered_map<std::string, uint64_t> threatStats;
    std::unordered_map<std::string, uint64_t> userStats;
};

struct WebConfiguration {
    ProtectionLevel protectionLevel;
    bool enableRealTimeScanning;
    bool enableContentFiltering;
    bool enableURLFiltering;
    bool enableThreatDetection;
    bool enableBandwidthControl;
    bool enableTimeRestrictions;
    bool enableLogging;
    bool enableReporting;
    bool enableNotifications;
    std::string logLevel;
    int logRetentionDays;
    int scanTimeout;
    int maxConcurrentScans;
    std::string threatDatabasePath;
    std::string categoryDatabasePath;
    std::string quarantinePath;
    std::string reportPath;
    bool enableCloudLookup;
    std::string cloudAPIKey;
    bool enableHeuristics;
    float heuristicThreshold;
    bool enableMachineLearning;
    std::string mlModelPath;
};

// Main WebProtection class
class WebProtection {
public:
    // Constructor and Destructor
    WebProtection();
    ~WebProtection();

    // Lifecycle management
    bool Initialize();
    bool Start();
    bool Stop();
    bool IsRunning() const;

    // Request processing
    WebResponse ProcessRequest(const WebRequest& request);
    bool ScanURL(const std::string& url, WebThreat& threat);
    bool ScanContent(const std::string& content, const std::string& contentType, WebThreat& threat);
    ScanResult QuickScan(const std::string& url);
    ScanResult DeepScan(const std::string& url, const std::string& content);

    // Content filtering
    bool AddContentFilter(const ContentFilter& filter);
    bool UpdateContentFilter(const std::string& filterId, const ContentFilter& filter);
    bool RemoveContentFilter(const std::string& filterId);
    ContentFilter GetContentFilter(const std::string& filterId) const;
    std::vector<ContentFilter> GetAllContentFilters() const;
    bool IsContentBlocked(const std::string& content, const std::string& url, std::string& reason);

    // URL filtering and categorization
    bool AddURLCategory(const std::string& domain, ContentCategory category);
    ContentCategory GetURLCategory(const std::string& url) const;
    bool IsURLBlocked(const std::string& url, std::string& reason);
    bool UpdateURLDatabase();
    std::vector<URLCategory> GetURLCategories() const;

    // Policy management
    bool AddWebPolicy(const WebPolicy& policy);
    bool UpdateWebPolicy(const std::string& policyId, const WebPolicy& policy);
    bool RemoveWebPolicy(const std::string& policyId);
    WebPolicy GetWebPolicy(const std::string& policyId) const;
    std::vector<WebPolicy> GetAllWebPolicies() const;
    std::vector<WebPolicy> GetPoliciesForUser(const std::string& userId) const;

    // Time restrictions
    bool AddTimeRestriction(const TimeRestriction& restriction);
    bool UpdateTimeRestriction(const std::string& restrictionId, const TimeRestriction& restriction);
    bool RemoveTimeRestriction(const std::string& restrictionId);
    bool IsAccessAllowedAtTime(const std::string& userId, ContentCategory category) const;
    std::vector<TimeRestriction> GetTimeRestrictions() const;

    // Bandwidth control
    bool AddBandwidthLimit(const BandwidthLimit& limit);
    bool UpdateBandwidthLimit(const std::string& limitId, const BandwidthLimit& limit);
    bool RemoveBandwidthLimit(const std::string& limitId);
    bool CheckBandwidthLimit(const std::string& userId, size_t requestSize) const;
    std::vector<BandwidthLimit> GetBandwidthLimits() const;

    // Threat management
    std::vector<WebThreat> GetDetectedThreats() const;
    std::vector<WebThreat> GetThreatsForUser(const std::string& userId) const;
    std::vector<WebThreat> GetThreatsByType(ThreatType type) const;
    bool QuarantineThreat(const std::string& threatId);
    bool RemoveThreat(const std::string& threatId);
    bool UpdateThreatDatabase();

    // Statistics and reporting
    WebStatistics GetStatistics() const;
    std::string GenerateReport(const std::string& reportType, uint64_t startTime, uint64_t endTime) const;
    bool ExportReport(const std::string& reportType, const std::string& filePath, uint64_t startTime, uint64_t endTime) const;
    std::vector<std::string> GetAvailableReportTypes() const;

    // Configuration management
    bool SetConfiguration(const WebConfiguration& config);
    WebConfiguration GetConfiguration() const;
    bool LoadConfiguration(const std::string& filePath);
    bool SaveConfiguration(const std::string& filePath) const;

    // Callback management
    void SetOnThreatDetected(std::function<void(const WebThreat&)> callback);
    void SetOnContentBlocked(std::function<void(const std::string&, const std::string&)> callback);
    void SetOnPolicyViolation(std::function<void(const std::string&, const std::string&)> callback);
    void SetOnBandwidthExceeded(std::function<void(const std::string&, size_t)> callback);

    // Advanced features
    bool EnableMachineLearning(const std::string& modelPath);
    bool DisableMachineLearning();
    bool TrainModel(const std::vector<std::pair<std::string, bool>>& trainingData);
    bool EnableCloudLookup(const std::string& apiKey);
    bool DisableCloudLookup();

private:
    // Private member variables
    std::atomic<bool> m_isRunning;
    std::atomic<bool> m_isInitialized;
    WebConfiguration m_config;
    WebStatistics m_statistics;

    // Data storage
    std::unordered_map<std::string, ContentFilter> m_contentFilters;
    std::unordered_map<std::string, URLCategory> m_urlCategories;
    std::unordered_map<std::string, WebPolicy> m_webPolicies;
    std::unordered_map<std::string, TimeRestriction> m_timeRestrictions;
    std::unordered_map<std::string, BandwidthLimit> m_bandwidthLimits;
    std::unordered_map<std::string, WebThreat> m_detectedThreats;

    // Threading
    std::vector<std::thread> m_scanWorkers;
    std::thread m_monitoringThread;
    std::thread m_updateThread;
    std::thread m_cleanupThread;

    // Synchronization
    mutable std::mutex m_filtersMutex;
    mutable std::mutex m_categoriesMutex;
    mutable std::mutex m_policiesMutex;
    mutable std::mutex m_restrictionsMutex;
    mutable std::mutex m_limitsMutex;
    mutable std::mutex m_threatsMutex;
    mutable std::mutex m_statisticsMutex;
    mutable std::mutex m_scanQueueMutex;
    std::condition_variable m_scanCondition;

    // Scan queue
    std::queue<std::pair<std::string, WebRequest>> m_scanQueue;

    // Callbacks
    std::function<void(const WebThreat&)> m_onThreatDetected;
    std::function<void(const std::string&, const std::string&)> m_onContentBlocked;
    std::function<void(const std::string&, const std::string&)> m_onPolicyViolation;
    std::function<void(const std::string&, size_t)> m_onBandwidthExceeded;

    // Private helper methods
    bool CreateDirectories();
    void LoadDefaultConfiguration();
    void LoadContentFilters();
    void SaveContentFilters() const;
    void LoadURLCategories();
    void SaveURLCategories() const;
    void LoadWebPolicies();
    void SaveWebPolicies() const;
    void LoadTimeRestrictions();
    void SaveTimeRestrictions() const;
    void LoadBandwidthLimits();
    void SaveBandwidthLimits() const;
    void LoadDetectedThreats();
    void SaveDetectedThreats() const;
    void UpdateStatistics();

    // Threading methods
    void ScanWorkerThread();
    void MonitoringThread();
    void UpdateThread();
    void CleanupThread();

    // Core scanning methods
    void ProcessScanRequest(const std::string& requestId, const WebRequest& request);
    bool PerformThreatScan(const std::string& url, const std::string& content, WebThreat& threat);
    bool CheckMalwareSignatures(const std::string& content, WebThreat& threat);
    bool CheckPhishingIndicators(const std::string& url, WebThreat& threat);
    bool CheckReputationDatabase(const std::string& url, WebThreat& threat);
    bool PerformHeuristicAnalysis(const std::string& url, const std::string& content, WebThreat& threat);
    bool PerformMLAnalysis(const std::string& url, const std::string& content, WebThreat& threat);

    // Content analysis methods
    bool AnalyzeContent(const std::string& content, const std::string& contentType, ContentCategory& category);
    bool CheckKeywords(const std::string& content, const ContentFilter& filter);
    bool CheckPatterns(const std::string& content, const ContentFilter& filter);
    bool CheckDomains(const std::string& url, const ContentFilter& filter);

    // Policy enforcement methods
    bool EnforcePolicies(const WebRequest& request, std::string& reason);
    bool CheckUserPolicies(const std::string& userId, const std::string& url, std::string& reason);
    bool CheckDevicePolicies(const std::string& deviceId, const std::string& url, std::string& reason);
    bool CheckTimeRestrictions(const std::string& userId, ContentCategory category);
    bool CheckBandwidthLimits(const std::string& userId, size_t requestSize);

    // Database management methods
    bool LoadThreatDatabase();
    bool SaveThreatDatabase() const;
    bool UpdateThreatSignatures();
    bool LoadCategoryDatabase();
    bool SaveCategoryDatabase() const;

    // Cleanup methods
    void CleanupExpiredData();
    void CleanupOldThreats();
    void CleanupOldLogs();
    void CleanupQuarantinedFiles();

    // Utility methods
    std::string ExtractDomain(const std::string& url) const;
    std::string NormalizeURL(const std::string& url) const;
    bool IsValidURL(const std::string& url) const;
    ContentCategory ClassifyContent(const std::string& content, const std::string& url) const;
    float CalculateRiskScore(const WebThreat& threat) const;
    void CleanupResources();

    // ID generation methods
    std::string GenerateFilterId() const;
    std::string GeneratePolicyId() const;
    std::string GenerateRestrictionId() const;
    std::string GenerateLimitId() const;
    std::string GenerateThreatId() const;
    std::string GenerateRequestId() const;

    // Time utility methods
    uint64_t GetCurrentTimestampMs() const;
    std::string FormatTimestamp(uint64_t timestamp) const;
    bool IsTimeInRange(const std::string& startTime, const std::string& endTime) const;

    // String conversion utilities
    std::string ThreatTypeToString(ThreatType type) const;
    std::string ContentCategoryToString(ContentCategory category) const;
    std::string FilterActionToString(FilterAction action) const;
    std::string PolicyTypeToString(PolicyType type) const;
    std::string ScanResultToString(ScanResult result) const;
    std::string ProtectionLevelToString(ProtectionLevel level) const;
};