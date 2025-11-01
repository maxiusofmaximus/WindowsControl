#include "WebProtection.h"
#include "../../core/SecurityEngine.h"
#include "../../utils/Logger.h"
#include "../../config/ConfigManager.h"
#include <shlwapi.h>
#include <urlmon.h>
#include <wininet.h>
#include <winhttp.h>
#include <wintrust.h>
#include <softpub.h>
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <random>

#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "urlmon.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "wintrust.lib")

namespace WindowsControl {
namespace WebProtection {

WebProtection::WebProtection()
    : m_isRunning(false)
    , m_isInitialized(false)
    , m_securityEngine(nullptr)
    , m_logger(nullptr)
    , m_configManager(nullptr)
{
    // Initialize default configuration
    m_config.protectionLevel = ProtectionLevel::MEDIUM;
    m_config.enableRealTimeScanning = true;
    m_config.enableDownloadScanning = true;
    m_config.enablePhishingProtection = true;
    m_config.enableAdBlocking = true;
    m_config.enableTrackerBlocking = true;
    m_config.enableSafeSearch = false;
    m_config.enableParentalControls = false;
    m_config.enableCertificateValidation = true;
    m_config.enableHeuristicAnalysis = true;
    m_config.maxCacheSize = 10000;
    m_config.cacheExpirationHours = 24;

    // Initialize statistics
    memset(&m_statistics, 0, sizeof(m_statistics));
    m_statistics.lastReset = std::chrono::system_clock::now();
}

WebProtection::~WebProtection() {
    Stop();
    CleanupResources();
}

bool WebProtection::Initialize(SecurityEngine* engine, Logger* logger, ConfigManager* config) {
    if (m_isInitialized) {
        return true;
    }

    if (!engine || !logger || !config) {
        return false;
    }

    m_securityEngine = engine;
    m_logger = logger;
    m_configManager = config;

    try {
        // Initialize WinInet and WinHttp
        if (!InitializeWinInet() || !InitializeWinHttp()) {
            m_logger->LogError("WebProtection", "Failed to initialize network libraries");
            return false;
        }

        // Load configuration
        if (!LoadConfiguration()) {
            m_logger->LogWarning("WebProtection", "Failed to load configuration, using defaults");
        }

        // Load reputation databases
        if (!LoadReputationDatabase()) {
            m_logger->LogWarning("WebProtection", "Failed to load reputation database");
        }

        // Initialize default filters
        InitializeDefaultFilters();

        m_isInitialized = true;
        m_logger->LogInfo("WebProtection", "Web Protection module initialized successfully");
        return true;
    }
    catch (const std::exception& e) {
        m_logger->LogError("WebProtection", "Exception during initialization: " + std::string(e.what()));
        return false;
    }
}

bool WebProtection::Start() {
    if (!m_isInitialized || m_isRunning) {
        return false;
    }

    try {
        // Start worker threads
        m_workerThreads.emplace_back(&WebProtection::WorkerThread, this);
        m_workerThreads.emplace_back(&WebProtection::MonitoringThread, this);
        m_workerThreads.emplace_back(&WebProtection::DownloadScannerThread, this);
        m_workerThreads.emplace_back(&WebProtection::ReputationUpdateThread, this);

        // Hook browser APIs if enabled
        if (m_config.enableRealTimeScanning) {
            HookBrowserAPIs();
        }

        // Start browser monitoring
        if (m_config.protectionLevel >= ProtectionLevel::MEDIUM) {
            StartBrowserMonitoring();
        }

        m_isRunning = true;
        m_logger->LogInfo("WebProtection", "Web Protection module started successfully");
        return true;
    }
    catch (const std::exception& e) {
        m_logger->LogError("WebProtection", "Exception during start: " + std::string(e.what()));
        return false;
    }
}

bool WebProtection::Stop() {
    if (!m_isRunning) {
        return true;
    }

    try {
        m_isRunning = false;

        // Unhook browser APIs
        UnhookBrowserAPIs();

        // Stop browser monitoring
        StopBrowserMonitoring();

        // Wait for worker threads to finish
        for (auto& thread : m_workerThreads) {
            if (thread.joinable()) {
                thread.join();
            }
        }
        m_workerThreads.clear();

        // Save configuration and statistics
        SaveConfiguration();
        SaveReputationDatabase();

        m_logger->LogInfo("WebProtection", "Web Protection module stopped successfully");
        return true;
    }
    catch (const std::exception& e) {
        m_logger->LogError("WebProtection", "Exception during stop: " + std::string(e.what()));
        return false;
    }
}

bool WebProtection::IsRunning() const {
    return m_isRunning;
}

BlockAction WebProtection::CheckURL(const std::string& url) {
    if (url.empty()) {
        return BlockAction::BLOCK;
    }

    try {
        std::lock_guard<std::mutex> lock(m_cacheMutex);

        // Check cache first
        auto it = m_urlCache.find(url);
        if (it != m_urlCache.end()) {
            auto now = std::chrono::system_clock::now();
            auto age = std::chrono::duration_cast<std::chrono::hours>(now - it->second.lastChecked);
            
            if (age.count() < m_config.cacheExpirationHours) {
                UpdateStatistics(it->second, it->second.isBlacklisted ? BlockAction::BLOCK : BlockAction::ALLOW);
                return it->second.isBlacklisted ? BlockAction::BLOCK : BlockAction::ALLOW;
            }
        }

        // Analyze URL
        URLInfo urlInfo = AnalyzeURL(url);
        
        // Check whitelist first
        std::string domain = ExtractDomain(url);
        if (m_whitelist.find(domain) != m_whitelist.end()) {
            urlInfo.isWhitelisted = true;
            m_urlCache[url] = urlInfo;
            UpdateStatistics(urlInfo, BlockAction::ALLOW);
            return BlockAction::ALLOW;
        }

        // Check blacklist
        if (m_blacklist.find(domain) != m_blacklist.end()) {
            urlInfo.isBlacklisted = true;
            m_urlCache[url] = urlInfo;
            UpdateStatistics(urlInfo, BlockAction::BLOCK);
            return BlockAction::BLOCK;
        }

        // Check malicious domains
        if (m_maliciousDomains.find(domain) != m_maliciousDomains.end()) {
            urlInfo.threatType = ThreatType::MALWARE;
            urlInfo.isBlacklisted = true;
            m_urlCache[url] = urlInfo;
            UpdateStatistics(urlInfo, BlockAction::BLOCK);
            return BlockAction::BLOCK;
        }

        // Check phishing domains
        if (m_phishingDomains.find(domain) != m_phishingDomains.end()) {
            urlInfo.threatType = ThreatType::PHISHING;
            urlInfo.isBlacklisted = true;
            m_urlCache[url] = urlInfo;
            UpdateStatistics(urlInfo, BlockAction::BLOCK);
            return BlockAction::BLOCK;
        }

        // Check filters
        BlockAction filterAction = ApplyFilters(url);
        if (filterAction != BlockAction::ALLOW) {
            urlInfo.isBlacklisted = (filterAction == BlockAction::BLOCK);
            m_urlCache[url] = urlInfo;
            UpdateStatistics(urlInfo, filterAction);
            return filterAction;
        }

        // Check reputation
        int reputation = GetDomainReputation(domain);
        if (reputation < 30 && m_config.protectionLevel >= ProtectionLevel::HIGH) {
            urlInfo.reputationScore = reputation;
            urlInfo.isBlacklisted = true;
            m_urlCache[url] = urlInfo;
            UpdateStatistics(urlInfo, BlockAction::BLOCK);
            return BlockAction::BLOCK;
        }

        // Check category blocking
        URLCategory category = CategorizeURL(url);
        if (std::find(m_config.blockedCategories.begin(), m_config.blockedCategories.end(), category) 
            != m_config.blockedCategories.end()) {
            urlInfo.category = category;
            urlInfo.isBlacklisted = true;
            m_urlCache[url] = urlInfo;
            UpdateStatistics(urlInfo, BlockAction::BLOCK);
            return BlockAction::BLOCK;
        }

        // URL is clean
        urlInfo.category = category;
        urlInfo.reputationScore = reputation;
        m_urlCache[url] = urlInfo;
        UpdateStatistics(urlInfo, BlockAction::ALLOW);
        return BlockAction::ALLOW;
    }
    catch (const std::exception& e) {
        m_logger->LogError("WebProtection", "Exception in CheckURL: " + std::string(e.what()));
        return BlockAction::BLOCK;
    }
}

URLInfo WebProtection::GetURLInfo(const std::string& url) {
    std::lock_guard<std::mutex> lock(m_cacheMutex);
    
    auto it = m_urlCache.find(url);
    if (it != m_urlCache.end()) {
        return it->second;
    }

    return AnalyzeURL(url);
}

bool WebProtection::AddToWhitelist(const std::string& domain) {
    if (domain.empty()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_configMutex);
    m_whitelist.insert(domain);
    m_config.whitelistedDomains.push_back(domain);
    
    m_logger->LogInfo("WebProtection", "Added domain to whitelist: " + domain);
    return true;
}

bool WebProtection::AddToBlacklist(const std::string& domain) {
    if (domain.empty()) {
        return false;
    }

    std::lock_guard<std::mutex> lock(m_configMutex);
    m_blacklist.insert(domain);
    m_config.blacklistedDomains.push_back(domain);
    
    m_logger->LogInfo("WebProtection", "Added domain to blacklist: " + domain);
    return true;
}

ScanResult WebProtection::ScanURL(const std::string& url) {
    if (url.empty()) {
        return ScanResult::ERROR;
    }

    try {
        // Check with cloud service if available
        if (CheckWithCloudService(url)) {
            // Cloud service indicates threat
            return ScanResult::MALICIOUS;
        }

        // Local analysis
        URLInfo urlInfo = AnalyzeURL(url);
        
        if (urlInfo.threatType != ThreatType::UNKNOWN) {
            return ScanResult::MALICIOUS;
        }

        if (IsURLSuspicious(urlInfo)) {
            return ScanResult::SUSPICIOUS;
        }

        return ScanResult::CLEAN;
    }
    catch (const std::exception& e) {
        m_logger->LogError("WebProtection", "Exception in ScanURL: " + std::string(e.what()));
        return ScanResult::ERROR;
    }
}

ScanResult WebProtection::ScanDownload(const std::string& filepath) {
    if (filepath.empty() || !PathFileExistsA(filepath.c_str())) {
        return ScanResult::ERROR;
    }

    try {
        // Check file signature
        if (!CheckFileSignature(filepath)) {
            return ScanResult::SUSPICIOUS;
        }

        // Scan file content
        if (!ScanFileContent(filepath)) {
            return ScanResult::MALICIOUS;
        }

        // Analyze file metadata
        if (!AnalyzeFileMetadata(filepath)) {
            return ScanResult::SUSPICIOUS;
        }

        return ScanResult::CLEAN;
    }
    catch (const std::exception& e) {
        m_logger->LogError("WebProtection", "Exception in ScanDownload: " + std::string(e.what()));
        return ScanResult::ERROR;
    }
}

bool WebProtection::StartBrowserMonitoring() {
    try {
        // Monitor common browsers
        std::vector<std::string> browserProcesses = {
            "chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe", "opera.exe"
        };

        for (const auto& process : browserProcesses) {
            // Create browser session monitoring
            BrowserSession session;
            session.sessionId = GenerateSessionId();
            session.browser = GetBrowserTypeFromProcess(process);
            session.startTime = std::chrono::system_clock::now();
            session.isMonitored = true;
            session.protectionLevel = m_config.protectionLevel;

            m_activeSessions.push_back(session);
        }

        m_logger->LogInfo("WebProtection", "Browser monitoring started");
        return true;
    }
    catch (const std::exception& e) {
        m_logger->LogError("WebProtection", "Exception in StartBrowserMonitoring: " + std::string(e.what()));
        return false;
    }
}

bool WebProtection::StopBrowserMonitoring() {
    try {
        m_activeSessions.clear();
        m_logger->LogInfo("WebProtection", "Browser monitoring stopped");
        return true;
    }
    catch (const std::exception& e) {
        m_logger->LogError("WebProtection", "Exception in StopBrowserMonitoring: " + std::string(e.what()));
        return false;
    }
}

WebStatistics WebProtection::GetStatistics() const {
    std::lock_guard<std::mutex> lock(m_statisticsMutex);
    return m_statistics;
}

void WebProtection::ResetStatistics() {
    std::lock_guard<std::mutex> lock(m_statisticsMutex);
    memset(&m_statistics, 0, sizeof(m_statistics));
    m_statistics.lastReset = std::chrono::system_clock::now();
    m_logger->LogInfo("WebProtection", "Statistics reset");
}

bool WebProtection::LoadConfiguration() {
    try {
        if (!m_configManager) {
            return false;
        }

        // Load from config manager
        auto config = m_configManager->GetSection("WebProtection");
        
        m_config.protectionLevel = static_cast<ProtectionLevel>(
            config.GetInt("ProtectionLevel", static_cast<int>(ProtectionLevel::MEDIUM)));
        m_config.enableRealTimeScanning = config.GetBool("EnableRealTimeScanning", true);
        m_config.enableDownloadScanning = config.GetBool("EnableDownloadScanning", true);
        m_config.enablePhishingProtection = config.GetBool("EnablePhishingProtection", true);
        m_config.enableAdBlocking = config.GetBool("EnableAdBlocking", true);
        m_config.enableTrackerBlocking = config.GetBool("EnableTrackerBlocking", true);
        m_config.enableSafeSearch = config.GetBool("EnableSafeSearch", false);
        m_config.enableParentalControls = config.GetBool("EnableParentalControls", false);
        m_config.enableCertificateValidation = config.GetBool("EnableCertificateValidation", true);
        m_config.enableHeuristicAnalysis = config.GetBool("EnableHeuristicAnalysis", true);
        m_config.maxCacheSize = config.GetInt("MaxCacheSize", 10000);
        m_config.cacheExpirationHours = config.GetInt("CacheExpirationHours", 24);

        // Load lists
        m_config.whitelistedDomains = config.GetStringList("WhitelistedDomains");
        m_config.blacklistedDomains = config.GetStringList("BlacklistedDomains");

        // Populate internal sets
        for (const auto& domain : m_config.whitelistedDomains) {
            m_whitelist.insert(domain);
        }
        for (const auto& domain : m_config.blacklistedDomains) {
            m_blacklist.insert(domain);
        }

        return true;
    }
    catch (const std::exception& e) {
        m_logger->LogError("WebProtection", "Exception in LoadConfiguration: " + std::string(e.what()));
        return false;
    }
}

bool WebProtection::SaveConfiguration() {
    try {
        if (!m_configManager) {
            return false;
        }

        auto config = m_configManager->GetSection("WebProtection");
        
        config.SetInt("ProtectionLevel", static_cast<int>(m_config.protectionLevel));
        config.SetBool("EnableRealTimeScanning", m_config.enableRealTimeScanning);
        config.SetBool("EnableDownloadScanning", m_config.enableDownloadScanning);
        config.SetBool("EnablePhishingProtection", m_config.enablePhishingProtection);
        config.SetBool("EnableAdBlocking", m_config.enableAdBlocking);
        config.SetBool("EnableTrackerBlocking", m_config.enableTrackerBlocking);
        config.SetBool("EnableSafeSearch", m_config.enableSafeSearch);
        config.SetBool("EnableParentalControls", m_config.enableParentalControls);
        config.SetBool("EnableCertificateValidation", m_config.enableCertificateValidation);
        config.SetBool("EnableHeuristicAnalysis", m_config.enableHeuristicAnalysis);
        config.SetInt("MaxCacheSize", m_config.maxCacheSize);
        config.SetInt("CacheExpirationHours", m_config.cacheExpirationHours);

        config.SetStringList("WhitelistedDomains", m_config.whitelistedDomains);
        config.SetStringList("BlacklistedDomains", m_config.blacklistedDomains);

        return m_configManager->SaveConfiguration();
    }
    catch (const std::exception& e) {
        m_logger->LogError("WebProtection", "Exception in SaveConfiguration: " + std::string(e.what()));
        return false;
    }
}

// Private methods implementation

void WebProtection::WorkerThread() {
    while (m_isRunning) {
        try {
            // Process download queue
            ProcessDownloadQueue();

            // Clean expired cache entries
            CleanExpiredCacheEntries();

            // Update threat intelligence
            if (ShouldUpdateThreatIntelligence()) {
                UpdateThreatIntelligence();
            }

            std::this_thread::sleep_for(std::chrono::seconds(5));
        }
        catch (const std::exception& e) {
            m_logger->LogError("WebProtection", "Exception in WorkerThread: " + std::string(e.what()));
        }
    }
}

void WebProtection::MonitoringThread() {
    while (m_isRunning) {
        try {
            // Monitor network traffic
            MonitorNetworkTraffic();

            // Check active browser sessions
            UpdateBrowserSessions();

            // Process real-time events
            ProcessRealTimeEvents();

            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        catch (const std::exception& e) {
            m_logger->LogError("WebProtection", "Exception in MonitoringThread: " + std::string(e.what()));
        }
    }
}

void WebProtection::DownloadScannerThread() {
    while (m_isRunning) {
        try {
            // Scan pending downloads
            ScanPendingDownloads();

            // Check quarantine folder
            ProcessQuarantineFolder();

            std::this_thread::sleep_for(std::chrono::seconds(2));
        }
        catch (const std::exception& e) {
            m_logger->LogError("WebProtection", "Exception in DownloadScannerThread: " + std::string(e.what()));
        }
    }
}

void WebProtection::ReputationUpdateThread() {
    while (m_isRunning) {
        try {
            // Update reputation database every hour
            auto now = std::chrono::system_clock::now();
            static auto lastUpdate = now;
            
            if (std::chrono::duration_cast<std::chrono::hours>(now - lastUpdate).count() >= 1) {
                UpdateReputationDatabase();
                lastUpdate = now;
            }

            std::this_thread::sleep_for(std::chrono::minutes(10));
        }
        catch (const std::exception& e) {
            m_logger->LogError("WebProtection", "Exception in ReputationUpdateThread: " + std::string(e.what()));
        }
    }
}

bool WebProtection::InitializeWinInet() {
    // Initialize WinInet for HTTP operations
    HINTERNET hInternet = InternetOpenA("WindowsControl WebProtection", 
                                       INTERNET_OPEN_TYPE_PRECONFIG, 
                                       NULL, NULL, 0);
    if (!hInternet) {
        return false;
    }

    InternetCloseHandle(hInternet);
    return true;
}

bool WebProtection::InitializeWinHttp() {
    // Initialize WinHttp for secure HTTP operations
    HINTERNET hSession = WinHttpOpen(L"WindowsControl WebProtection",
                                    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS,
                                    0);
    if (!hSession) {
        return false;
    }

    WinHttpCloseHandle(hSession);
    return true;
}

void WebProtection::CleanupResources() {
    // Cleanup any allocated resources
    m_urlCache.clear();
    m_whitelist.clear();
    m_blacklist.clear();
    m_filters.clear();
    m_detectedThreats.clear();
    m_activeSessions.clear();
}

URLInfo WebProtection::AnalyzeURL(const std::string& url) {
    URLInfo urlInfo;
    urlInfo.url = url;
    urlInfo.domain = ExtractDomain(url);
    urlInfo.lastChecked = std::chrono::system_clock::now();
    urlInfo.category = URLCategory::UNKNOWN;
    urlInfo.threatType = ThreatType::UNKNOWN;
    urlInfo.reputationScore = 50; // Default neutral score
    urlInfo.isWhitelisted = false;
    urlInfo.isBlacklisted = false;

    // Parse URL components
    ParseURLComponents(url, urlInfo);

    // Check for suspicious patterns
    if (CheckSuspiciousPatterns(url)) {
        urlInfo.threatType = ThreatType::SUSPICIOUS_DOWNLOAD;
    }

    // Check for phishing indicators
    if (CheckPhishingIndicators(url)) {
        urlInfo.threatType = ThreatType::PHISHING;
    }

    return urlInfo;
}

std::string WebProtection::ExtractDomain(const std::string& url) {
    try {
        // Simple domain extraction
        size_t start = url.find("://");
        if (start != std::string::npos) {
            start += 3;
        } else {
            start = 0;
        }

        size_t end = url.find("/", start);
        if (end == std::string::npos) {
            end = url.find("?", start);
        }
        if (end == std::string::npos) {
            end = url.find("#", start);
        }
        if (end == std::string::npos) {
            end = url.length();
        }

        std::string domain = url.substr(start, end - start);
        
        // Remove port if present
        size_t portPos = domain.find(":");
        if (portPos != std::string::npos) {
            domain = domain.substr(0, portPos);
        }

        return domain;
    }
    catch (const std::exception&) {
        return "";
    }
}

void WebProtection::UpdateStatistics(const URLInfo& urlInfo, BlockAction action) {
    std::lock_guard<std::mutex> lock(m_statisticsMutex);
    
    m_statistics.totalRequests++;
    
    switch (action) {
        case BlockAction::ALLOW:
            m_statistics.allowedRequests++;
            break;
        case BlockAction::BLOCK:
            m_statistics.blockedRequests++;
            break;
        case BlockAction::WARN:
        case BlockAction::LOG_ONLY:
            m_statistics.suspiciousRequests++;
            break;
    }

    if (urlInfo.threatType != ThreatType::UNKNOWN) {
        m_statistics.threatCounts[urlInfo.threatType]++;
    }

    if (urlInfo.category != URLCategory::UNKNOWN) {
        m_statistics.categoryCounts[urlInfo.category]++;
    }
}

} // namespace WebProtection
} // namespace WindowsControl