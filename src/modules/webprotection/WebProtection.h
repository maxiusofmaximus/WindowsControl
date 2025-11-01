#pragma once

#include <windows.h>
#include <wininet.h>
#include <winhttp.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <functional>
#include <regex>
#include <chrono>
#include <thread>
#include <mutex>
#include <atomic>
#include <queue>

// Forward declarations
class SecurityEngine;
class Logger;
class ConfigManager;

namespace WindowsControl {
namespace WebProtection {

// Enumerations
enum class ThreatType {
    UNKNOWN = 0,
    MALWARE,
    PHISHING,
    RANSOMWARE,
    ADWARE,
    SPYWARE,
    TROJAN,
    BOTNET,
    CRYPTOCURRENCY_MINING,
    SUSPICIOUS_DOWNLOAD,
    MALICIOUS_REDIRECT,
    SOCIAL_ENGINEERING,
    FAKE_ANTIVIRUS,
    TECH_SUPPORT_SCAM
};

enum class BlockAction {
    ALLOW = 0,
    BLOCK,
    WARN,
    LOG_ONLY,
    QUARANTINE,
    REDIRECT_TO_SAFE_PAGE
};

enum class URLCategory {
    UNKNOWN = 0,
    SAFE,
    SUSPICIOUS,
    MALICIOUS,
    ADULT_CONTENT,
    GAMBLING,
    SOCIAL_MEDIA,
    STREAMING,
    SHOPPING,
    NEWS,
    EDUCATION,
    BUSINESS,
    TECHNOLOGY,
    GOVERNMENT,
    HEALTHCARE,
    FINANCE
};

enum class ProtectionLevel {
    DISABLED = 0,
    LOW,
    MEDIUM,
    HIGH,
    PARANOID
};

enum class ScanResult {
    CLEAN = 0,
    SUSPICIOUS,
    MALICIOUS,
    UNKNOWN,
    ERROR
};

enum class FilterType {
    URL_FILTER = 0,
    CONTENT_FILTER,
    DOWNLOAD_FILTER,
    SCRIPT_FILTER,
    CERTIFICATE_FILTER
};

enum class BrowserType {
    UNKNOWN = 0,
    CHROME,
    FIREFOX,
    EDGE,
    INTERNET_EXPLORER,
    OPERA,
    SAFARI,
    OTHER
};

// Structures
struct URLInfo {
    std::string url;
    std::string domain;
    std::string protocol;
    int port;
    std::string path;
    std::string query;
    URLCategory category;
    ThreatType threatType;
    int reputationScore;
    std::chrono::system_clock::time_point lastChecked;
    bool isWhitelisted;
    bool isBlacklisted;
};

struct WebThreat {
    std::string id;
    ThreatType type;
    std::string url;
    std::string description;
    int severity;
    std::vector<std::string> indicators;
    std::chrono::system_clock::time_point detectedAt;
    std::string source;
    bool isActive;
};

struct DownloadInfo {
    std::string url;
    std::string filename;
    std::string filepath;
    std::string mimeType;
    size_t fileSize;
    std::string hash;
    ScanResult scanResult;
    ThreatType threatType;
    std::chrono::system_clock::time_point downloadTime;
    BrowserType browser;
    bool isBlocked;
};

struct WebFilter {
    std::string id;
    FilterType type;
    std::string pattern;
    std::regex compiledRegex;
    BlockAction action;
    std::string description;
    bool isEnabled;
    int priority;
    std::chrono::system_clock::time_point createdAt;
    std::chrono::system_clock::time_point lastUsed;
};

struct BrowserSession {
    std::string sessionId;
    BrowserType browser;
    DWORD processId;
    std::string userAgent;
    std::vector<std::string> visitedUrls;
    std::chrono::system_clock::time_point startTime;
    bool isMonitored;
    ProtectionLevel protectionLevel;
};

struct WebStatistics {
    uint64_t totalRequests;
    uint64_t blockedRequests;
    uint64_t allowedRequests;
    uint64_t suspiciousRequests;
    uint64_t maliciousDownloads;
    uint64_t phishingAttempts;
    uint64_t adwareBlocked;
    uint64_t trackersBlocked;
    std::unordered_map<ThreatType, uint64_t> threatCounts;
    std::unordered_map<URLCategory, uint64_t> categoryCounts;
    std::chrono::system_clock::time_point lastReset;
};

struct WebConfiguration {
    ProtectionLevel protectionLevel;
    bool enableRealTimeScanning;
    bool enableDownloadScanning;
    bool enablePhishingProtection;
    bool enableAdBlocking;
    bool enableTrackerBlocking;
    bool enableSafeSearch;
    bool enableParentalControls;
    bool enableCertificateValidation;
    bool enableHeuristicAnalysis;
    int maxCacheSize;
    int cacheExpirationHours;
    std::vector<std::string> whitelistedDomains;
    std::vector<std::string> blacklistedDomains;
    std::vector<URLCategory> blockedCategories;
};

// Callback types
using ThreatDetectedCallback = std::function<void(const WebThreat&)>;
using URLBlockedCallback = std::function<void(const URLInfo&, BlockAction)>;
using DownloadBlockedCallback = std::function<void(const DownloadInfo&)>;
using ConfigChangedCallback = std::function<void(const WebConfiguration&)>;

class WebProtection {
public:
    WebProtection();
    ~WebProtection();

    // Core functionality
    bool Initialize(SecurityEngine* engine, Logger* logger, ConfigManager* config);
    bool Start();
    bool Stop();
    bool IsRunning() const;

    // URL and domain management
    BlockAction CheckURL(const std::string& url);
    URLInfo GetURLInfo(const std::string& url);
    bool AddToWhitelist(const std::string& domain);
    bool AddToBlacklist(const std::string& domain);
    bool RemoveFromWhitelist(const std::string& domain);
    bool RemoveFromBlacklist(const std::string& domain);
    std::vector<std::string> GetWhitelist() const;
    std::vector<std::string> GetBlacklist() const;

    // Filter management
    bool AddFilter(const WebFilter& filter);
    bool RemoveFilter(const std::string& filterId);
    bool UpdateFilter(const WebFilter& filter);
    std::vector<WebFilter> GetFilters() const;
    bool EnableFilter(const std::string& filterId);
    bool DisableFilter(const std::string& filterId);

    // Threat detection and analysis
    ScanResult ScanURL(const std::string& url);
    ScanResult ScanDownload(const std::string& filepath);
    std::vector<WebThreat> GetDetectedThreats() const;
    bool AnalyzeWebContent(const std::string& content, const std::string& url);
    bool CheckCertificate(const std::string& url);

    // Browser monitoring
    bool StartBrowserMonitoring();
    bool StopBrowserMonitoring();
    std::vector<BrowserSession> GetActiveSessions() const;
    bool SetSessionProtectionLevel(const std::string& sessionId, ProtectionLevel level);

    // Download protection
    bool ScanDownloadInRealTime(const std::string& url, const std::string& filepath);
    bool QuarantineFile(const std::string& filepath);
    bool RestoreFromQuarantine(const std::string& filepath);
    std::vector<DownloadInfo> GetQuarantinedFiles() const;

    // Reputation and categorization
    int GetDomainReputation(const std::string& domain);
    URLCategory CategorizeURL(const std::string& url);
    bool UpdateReputationDatabase();
    bool CheckWithCloudService(const std::string& url);

    // Parental controls
    bool EnableParentalControls();
    bool DisableParentalControls();
    bool AddBlockedCategory(URLCategory category);
    bool RemoveBlockedCategory(URLCategory category);
    bool SetTimeRestrictions(const std::string& schedule);

    // Ad and tracker blocking
    bool EnableAdBlocking();
    bool DisableAdBlocking();
    bool EnableTrackerBlocking();
    bool DisableTrackerBlocking();
    bool UpdateAdBlockLists();
    bool UpdateTrackerLists();

    // Safe search
    bool EnableSafeSearch();
    bool DisableSafeSearch();
    bool ConfigureSafeSearchEngines(const std::vector<std::string>& engines);

    // Statistics and reporting
    WebStatistics GetStatistics() const;
    void ResetStatistics();
    std::vector<std::string> GenerateReport(const std::chrono::system_clock::time_point& from,
                                          const std::chrono::system_clock::time_point& to) const;

    // Configuration
    bool LoadConfiguration();
    bool SaveConfiguration();
    WebConfiguration GetConfiguration() const;
    bool SetConfiguration(const WebConfiguration& config);
    bool SetProtectionLevel(ProtectionLevel level);

    // Event callbacks
    void SetThreatDetectedCallback(ThreatDetectedCallback callback);
    void SetURLBlockedCallback(URLBlockedCallback callback);
    void SetDownloadBlockedCallback(DownloadBlockedCallback callback);
    void SetConfigChangedCallback(ConfigChangedCallback callback);

    // Cache management
    bool ClearCache();
    bool ClearDomainCache(const std::string& domain);
    size_t GetCacheSize() const;
    bool OptimizeCache();

private:
    // Internal state
    std::atomic<bool> m_isRunning;
    std::atomic<bool> m_isInitialized;
    SecurityEngine* m_securityEngine;
    Logger* m_logger;
    ConfigManager* m_configManager;

    // Configuration and statistics
    WebConfiguration m_config;
    WebStatistics m_statistics;

    // Threading
    std::vector<std::thread> m_workerThreads;
    std::mutex m_configMutex;
    std::mutex m_statisticsMutex;
    std::mutex m_cacheMutex;
    std::mutex m_filterMutex;

    // Data structures
    std::unordered_map<std::string, URLInfo> m_urlCache;
    std::unordered_set<std::string> m_whitelist;
    std::unordered_set<std::string> m_blacklist;
    std::vector<WebFilter> m_filters;
    std::vector<WebThreat> m_detectedThreats;
    std::vector<BrowserSession> m_activeSessions;
    std::queue<DownloadInfo> m_downloadQueue;

    // Reputation databases
    std::unordered_map<std::string, int> m_domainReputations;
    std::unordered_map<std::string, URLCategory> m_domainCategories;
    std::unordered_set<std::string> m_maliciousDomains;
    std::unordered_set<std::string> m_phishingDomains;
    std::unordered_set<std::string> m_adDomains;
    std::unordered_set<std::string> m_trackerDomains;

    // Callbacks
    ThreatDetectedCallback m_threatDetectedCallback;
    URLBlockedCallback m_urlBlockedCallback;
    DownloadBlockedCallback m_downloadBlockedCallback;
    ConfigChangedCallback m_configChangedCallback;

    // Internal methods
    void WorkerThread();
    void MonitoringThread();
    void DownloadScannerThread();
    void ReputationUpdateThread();

    bool InitializeWinInet();
    bool InitializeWinHttp();
    void CleanupResources();

    // URL analysis
    URLInfo AnalyzeURL(const std::string& url);
    bool IsURLSuspicious(const URLInfo& urlInfo);
    bool CheckURLPatterns(const std::string& url);
    bool CheckDomainReputation(const std::string& domain);

    // Content analysis
    bool AnalyzeHTMLContent(const std::string& content);
    bool AnalyzeJavaScript(const std::string& script);
    bool CheckForPhishingIndicators(const std::string& content, const std::string& url);
    bool CheckForMalwareSignatures(const std::string& content);

    // Browser integration
    bool HookBrowserAPIs();
    bool UnhookBrowserAPIs();
    bool InjectBrowserExtension(BrowserType browser);
    bool MonitorNetworkTraffic();

    // Download scanning
    bool ScanFileContent(const std::string& filepath);
    bool CheckFileSignature(const std::string& filepath);
    bool AnalyzeFileMetadata(const std::string& filepath);

    // Database operations
    bool LoadReputationDatabase();
    bool SaveReputationDatabase();
    bool UpdateMalwareDomains();
    bool UpdatePhishingDomains();
    bool UpdateAdBlockLists();
    bool UpdateTrackerLists();

    // Utility functions
    std::string ExtractDomain(const std::string& url);
    std::string NormalizeURL(const std::string& url);
    bool IsValidURL(const std::string& url);
    std::string CalculateURLHash(const std::string& url);
    bool IsPrivateIP(const std::string& ip);
    
    // Logging and events
    void LogThreatDetection(const WebThreat& threat);
    void LogURLBlock(const URLInfo& urlInfo, BlockAction action);
    void LogDownloadBlock(const DownloadInfo& downloadInfo);
    void UpdateStatistics(const URLInfo& urlInfo, BlockAction action);
};

} // namespace WebProtection
} // namespace WindowsControl