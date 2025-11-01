#include "WebProtection.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <random>
#include <iomanip>
#include <filesystem>
#include <ctime>

// Constructor
WebProtection::WebProtection() 
    : m_isRunning(false)
    , m_isInitialized(false) {
    LoadDefaultConfiguration();
}

// Destructor
WebProtection::~WebProtection() {
    if (m_isRunning) {
        Stop();
    }
    CleanupResources();
}

// Lifecycle management
bool WebProtection::Initialize() {
    if (m_isInitialized) {
        return true;
    }

    try {
        // Create necessary directories
        if (!CreateDirectories()) {
            std::cerr << "Failed to create directories" << std::endl;
            return false;
        }

        // Load data from files
        LoadContentFilters();
        LoadURLCategories();
        LoadWebPolicies();
        LoadTimeRestrictions();
        LoadBandwidthLimits();
        LoadDetectedThreats();

        // Load threat and category databases
        LoadThreatDatabase();
        LoadCategoryDatabase();

        // Initialize statistics
        UpdateStatistics();

        m_isInitialized = true;
        std::cout << "WebProtection module initialized successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to initialize WebProtection: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::Start() {
    if (!m_isInitialized) {
        if (!Initialize()) {
            return false;
        }
    }

    if (m_isRunning) {
        return true;
    }

    try {
        m_isRunning = true;

        // Start worker threads
        int numWorkers = std::max(1, static_cast<int>(std::thread::hardware_concurrency()) / 2);
        for (int i = 0; i < numWorkers; ++i) {
            m_scanWorkers.emplace_back(&WebProtection::ScanWorkerThread, this);
        }

        // Start monitoring threads
        m_monitoringThread = std::thread(&WebProtection::MonitoringThread, this);
        m_updateThread = std::thread(&WebProtection::UpdateThread, this);
        m_cleanupThread = std::thread(&WebProtection::CleanupThread, this);

        std::cout << "WebProtection module started successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Failed to start WebProtection: " << e.what() << std::endl;
        m_isRunning = false;
        return false;
    }
}

bool WebProtection::Stop() {
    if (!m_isRunning) {
        return true;
    }

    try {
        m_isRunning = false;

        // Notify all waiting threads
        m_scanCondition.notify_all();

        // Join worker threads
        for (auto& worker : m_scanWorkers) {
            if (worker.joinable()) {
                worker.join();
            }
        }
        m_scanWorkers.clear();

        // Join monitoring threads
        if (m_monitoringThread.joinable()) {
            m_monitoringThread.join();
        }
        if (m_updateThread.joinable()) {
            m_updateThread.join();
        }
        if (m_cleanupThread.joinable()) {
            m_cleanupThread.join();
        }

        // Save current state
        SaveContentFilters();
        SaveURLCategories();
        SaveWebPolicies();
        SaveTimeRestrictions();
        SaveBandwidthLimits();
        SaveDetectedThreats();

        std::cout << "WebProtection module stopped successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error stopping WebProtection: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::IsRunning() const {
    return m_isRunning;
}

// Request processing
WebResponse WebProtection::ProcessRequest(const WebRequest& request) {
    WebResponse response;
    response.requestId = request.id;
    response.statusCode = 200;
    response.statusMessage = "OK";
    response.isModified = false;

    try {
        std::string blockReason;

        // Check if URL is blocked
        if (IsURLBlocked(request.url, blockReason)) {
            response.statusCode = 403;
            response.statusMessage = "Forbidden";
            response.body = "Access blocked: " + blockReason;
            response.isModified = true;
            response.modificationReason = blockReason;

            // Trigger callback
            if (m_onContentBlocked) {
                m_onContentBlocked(request.url, blockReason);
            }

            // Update statistics
            {
                std::lock_guard<std::mutex> lock(m_statisticsMutex);
                m_statistics.blockedRequests++;
                m_statistics.totalRequests++;
            }

            return response;
        }

        // Check policies
        if (!EnforcePolicies(request, blockReason)) {
            response.statusCode = 403;
            response.statusMessage = "Policy Violation";
            response.body = "Access denied: " + blockReason;
            response.isModified = true;
            response.modificationReason = blockReason;

            // Trigger callback
            if (m_onPolicyViolation) {
                m_onPolicyViolation(request.userId, blockReason);
            }

            // Update statistics
            {
                std::lock_guard<std::mutex> lock(m_statisticsMutex);
                m_statistics.blockedRequests++;
                m_statistics.totalRequests++;
            }

            return response;
        }

        // Check bandwidth limits
        if (!CheckBandwidthLimit(request.userId, request.contentLength)) {
            response.statusCode = 429;
            response.statusMessage = "Too Many Requests";
            response.body = "Bandwidth limit exceeded";
            response.isModified = true;
            response.modificationReason = "Bandwidth limit exceeded";

            // Trigger callback
            if (m_onBandwidthExceeded) {
                m_onBandwidthExceeded(request.userId, request.contentLength);
            }

            return response;
        }

        // Perform threat scanning if enabled
        if (m_config.enableThreatDetection) {
            WebThreat threat;
            if (ScanURL(request.url, threat)) {
                response.statusCode = 403;
                response.statusMessage = "Threat Detected";
                response.body = "Threat detected: " + threat.description;
                response.isModified = true;
                response.modificationReason = "Threat: " + ThreatTypeToString(threat.type);

                // Add to detected threats
                {
                    std::lock_guard<std::mutex> lock(m_threatsMutex);
                    m_detectedThreats[threat.id] = threat;
                }

                // Trigger callback
                if (m_onThreatDetected) {
                    m_onThreatDetected(threat);
                }

                // Update statistics
                {
                    std::lock_guard<std::mutex> lock(m_statisticsMutex);
                    m_statistics.threatsDetected++;
                    m_statistics.threatsBlocked++;
                    m_statistics.blockedRequests++;
                    m_statistics.totalRequests++;
                }

                return response;
            }
        }

        // Content filtering for response body (if available)
        if (m_config.enableContentFiltering && !request.body.empty()) {
            std::string contentBlockReason;
            if (IsContentBlocked(request.body, request.url, contentBlockReason)) {
                response.statusCode = 403;
                response.statusMessage = "Content Blocked";
                response.body = "Content blocked: " + contentBlockReason;
                response.isModified = true;
                response.modificationReason = contentBlockReason;

                // Trigger callback
                if (m_onContentBlocked) {
                    m_onContentBlocked(request.url, contentBlockReason);
                }

                // Update statistics
                {
                    std::lock_guard<std::mutex> lock(m_statisticsMutex);
                    m_statistics.contentFiltered++;
                    m_statistics.blockedRequests++;
                    m_statistics.totalRequests++;
                }

                return response;
            }
        }

        // Request is allowed
        response.body = request.body;
        response.contentType = "text/html";
        response.contentLength = response.body.length();
        response.responseTime = GetCurrentTimestampMs() - request.timestamp;

        // Update statistics
        {
            std::lock_guard<std::mutex> lock(m_statisticsMutex);
            m_statistics.allowedRequests++;
            m_statistics.totalRequests++;
            m_statistics.bandwidthUsed += request.contentLength;
        }

    }
    catch (const std::exception& e) {
        std::cerr << "Error processing request: " << e.what() << std::endl;
        response.statusCode = 500;
        response.statusMessage = "Internal Server Error";
        response.body = "Error processing request";
    }

    return response;
}

bool WebProtection::ScanURL(const std::string& url, WebThreat& threat) {
    try {
        // Quick scan first
        ScanResult quickResult = QuickScan(url);
        if (quickResult == ScanResult::CLEAN) {
            return false;
        }

        // Perform detailed threat scan
        return PerformThreatScan(url, "", threat);
    }
    catch (const std::exception& e) {
        std::cerr << "Error scanning URL: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::ScanContent(const std::string& content, const std::string& contentType, WebThreat& threat) {
    try {
        return PerformThreatScan("", content, threat);
    }
    catch (const std::exception& e) {
        std::cerr << "Error scanning content: " << e.what() << std::endl;
        return false;
    }
}

ScanResult WebProtection::QuickScan(const std::string& url) {
    try {
        // Check reputation database
        WebThreat threat;
        if (CheckReputationDatabase(url, threat)) {
            return ScanResult::INFECTED;
        }

        // Check URL category
        ContentCategory category = GetURLCategory(url);
        if (category == ContentCategory::ADULT || 
            category == ContentCategory::GAMBLING || 
            category == ContentCategory::VIOLENCE) {
            return ScanResult::SUSPICIOUS;
        }

        return ScanResult::CLEAN;
    }
    catch (const std::exception& e) {
        std::cerr << "Error in quick scan: " << e.what() << std::endl;
        return ScanResult::ERROR;
    }
}

ScanResult WebProtection::DeepScan(const std::string& url, const std::string& content) {
    try {
        WebThreat threat;
        
        // Perform comprehensive threat scan
        if (PerformThreatScan(url, content, threat)) {
            return ScanResult::INFECTED;
        }

        // Perform heuristic analysis
        if (m_config.enableHeuristics && PerformHeuristicAnalysis(url, content, threat)) {
            return ScanResult::SUSPICIOUS;
        }

        // Perform ML analysis if enabled
        if (m_config.enableMachineLearning && PerformMLAnalysis(url, content, threat)) {
            return ScanResult::SUSPICIOUS;
        }

        return ScanResult::CLEAN;
    }
    catch (const std::exception& e) {
        std::cerr << "Error in deep scan: " << e.what() << std::endl;
        return ScanResult::ERROR;
    }
}

// Content filtering
bool WebProtection::AddContentFilter(const ContentFilter& filter) {
    try {
        std::lock_guard<std::mutex> lock(m_filtersMutex);
        m_contentFilters[filter.id] = filter;
        SaveContentFilters();
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding content filter: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::UpdateContentFilter(const std::string& filterId, const ContentFilter& filter) {
    try {
        std::lock_guard<std::mutex> lock(m_filtersMutex);
        auto it = m_contentFilters.find(filterId);
        if (it != m_contentFilters.end()) {
            it->second = filter;
            SaveContentFilters();
            return true;
        }
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating content filter: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::RemoveContentFilter(const std::string& filterId) {
    try {
        std::lock_guard<std::mutex> lock(m_filtersMutex);
        auto it = m_contentFilters.find(filterId);
        if (it != m_contentFilters.end()) {
            m_contentFilters.erase(it);
            SaveContentFilters();
            return true;
        }
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error removing content filter: " << e.what() << std::endl;
        return false;
    }
}

ContentFilter WebProtection::GetContentFilter(const std::string& filterId) const {
    std::lock_guard<std::mutex> lock(m_filtersMutex);
    auto it = m_contentFilters.find(filterId);
    if (it != m_contentFilters.end()) {
        return it->second;
    }
    return ContentFilter{};
}

std::vector<ContentFilter> WebProtection::GetAllContentFilters() const {
    std::lock_guard<std::mutex> lock(m_filtersMutex);
    std::vector<ContentFilter> filters;
    for (const auto& pair : m_contentFilters) {
        filters.push_back(pair.second);
    }
    return filters;
}

bool WebProtection::IsContentBlocked(const std::string& content, const std::string& url, std::string& reason) {
    try {
        std::lock_guard<std::mutex> lock(m_filtersMutex);
        
        for (const auto& pair : m_contentFilters) {
            const ContentFilter& filter = pair.second;
            
            if (!filter.isEnabled) {
                continue;
            }

            // Check keywords
            if (CheckKeywords(content, filter)) {
                reason = "Blocked by content filter: " + filter.name + " (keywords)";
                return true;
            }

            // Check patterns
            if (CheckPatterns(content, filter)) {
                reason = "Blocked by content filter: " + filter.name + " (patterns)";
                return true;
            }

            // Check domains
            if (CheckDomains(url, filter)) {
                reason = "Blocked by content filter: " + filter.name + " (domain)";
                return true;
            }

            // Check URLs
            for (const std::string& blockedUrl : filter.urls) {
                if (url.find(blockedUrl) != std::string::npos) {
                    reason = "Blocked by content filter: " + filter.name + " (URL)";
                    return true;
                }
            }
        }

        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error checking content blocking: " << e.what() << std::endl;
        return false;
    }
}

// URL filtering and categorization
bool WebProtection::AddURLCategory(const std::string& domain, ContentCategory category) {
    try {
        std::lock_guard<std::mutex> lock(m_categoriesMutex);
        
        URLCategory urlCategory;
        urlCategory.domain = domain;
        urlCategory.category = category;
        urlCategory.confidence = 1.0f;
        urlCategory.source = "manual";
        urlCategory.lastUpdated = GetCurrentTimestampMs();
        urlCategory.isVerified = true;
        urlCategory.reputation = "unknown";
        urlCategory.riskLevel = 0;

        m_urlCategories[domain] = urlCategory;
        SaveURLCategories();
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding URL category: " << e.what() << std::endl;
        return false;
    }
}

ContentCategory WebProtection::GetURLCategory(const std::string& url) const {
    try {
        std::string domain = ExtractDomain(url);
        
        std::lock_guard<std::mutex> lock(m_categoriesMutex);
        auto it = m_urlCategories.find(domain);
        if (it != m_urlCategories.end()) {
            return it->second.category;
        }

        // Try to classify based on content analysis
        return ClassifyContent("", url);
    }
    catch (const std::exception& e) {
        std::cerr << "Error getting URL category: " << e.what() << std::endl;
        return ContentCategory::UNCATEGORIZED;
    }
}

bool WebProtection::IsURLBlocked(const std::string& url, std::string& reason) {
    try {
        ContentCategory category = GetURLCategory(url);
        
        // Check if category is blocked by default
        switch (category) {
            case ContentCategory::ADULT:
                if (m_config.protectionLevel >= ProtectionLevel::MEDIUM) {
                    reason = "Adult content blocked";
                    return true;
                }
                break;
            case ContentCategory::GAMBLING:
                if (m_config.protectionLevel >= ProtectionLevel::MEDIUM) {
                    reason = "Gambling content blocked";
                    return true;
                }
                break;
            case ContentCategory::VIOLENCE:
                if (m_config.protectionLevel >= ProtectionLevel::HIGH) {
                    reason = "Violent content blocked";
                    return true;
                }
                break;
            case ContentCategory::DRUGS:
                if (m_config.protectionLevel >= ProtectionLevel::HIGH) {
                    reason = "Drug-related content blocked";
                    return true;
                }
                break;
            case ContentCategory::WEAPONS:
                if (m_config.protectionLevel >= ProtectionLevel::HIGH) {
                    reason = "Weapons-related content blocked";
                    return true;
                }
                break;
            case ContentCategory::HATE_SPEECH:
                if (m_config.protectionLevel >= ProtectionLevel::MEDIUM) {
                    reason = "Hate speech blocked";
                    return true;
                }
                break;
            default:
                break;
        }

        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error checking URL blocking: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::UpdateURLDatabase() {
    try {
        // Simulate updating URL database from external source
        std::cout << "Updating URL database..." << std::endl;
        
        // Add some sample categories
        AddURLCategory("facebook.com", ContentCategory::SOCIAL_MEDIA);
        AddURLCategory("twitter.com", ContentCategory::SOCIAL_MEDIA);
        AddURLCategory("instagram.com", ContentCategory::SOCIAL_MEDIA);
        AddURLCategory("youtube.com", ContentCategory::ENTERTAINMENT);
        AddURLCategory("netflix.com", ContentCategory::STREAMING);
        AddURLCategory("amazon.com", ContentCategory::SHOPPING);
        AddURLCategory("ebay.com", ContentCategory::SHOPPING);
        AddURLCategory("cnn.com", ContentCategory::NEWS);
        AddURLCategory("bbc.com", ContentCategory::NEWS);
        AddURLCategory("wikipedia.org", ContentCategory::EDUCATION);

        std::cout << "URL database updated successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating URL database: " << e.what() << std::endl;
        return false;
    }
}

std::vector<URLCategory> WebProtection::GetURLCategories() const {
    std::lock_guard<std::mutex> lock(m_categoriesMutex);
    std::vector<URLCategory> categories;
    for (const auto& pair : m_urlCategories) {
        categories.push_back(pair.second);
    }
    return categories;
}

// Policy management
bool WebProtection::AddWebPolicy(const WebPolicy& policy) {
    try {
        std::lock_guard<std::mutex> lock(m_policiesMutex);
        m_webPolicies[policy.id] = policy;
        SaveWebPolicies();
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding web policy: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::UpdateWebPolicy(const std::string& policyId, const WebPolicy& policy) {
    try {
        std::lock_guard<std::mutex> lock(m_policiesMutex);
        auto it = m_webPolicies.find(policyId);
        if (it != m_webPolicies.end()) {
            it->second = policy;
            SaveWebPolicies();
            return true;
        }
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating web policy: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::RemoveWebPolicy(const std::string& policyId) {
    try {
        std::lock_guard<std::mutex> lock(m_policiesMutex);
        auto it = m_webPolicies.find(policyId);
        if (it != m_webPolicies.end()) {
            m_webPolicies.erase(it);
            SaveWebPolicies();
            return true;
        }
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error removing web policy: " << e.what() << std::endl;
        return false;
    }
}

WebPolicy WebProtection::GetWebPolicy(const std::string& policyId) const {
    std::lock_guard<std::mutex> lock(m_policiesMutex);
    auto it = m_webPolicies.find(policyId);
    if (it != m_webPolicies.end()) {
        return it->second;
    }
    return WebPolicy{};
}

std::vector<WebPolicy> WebProtection::GetAllWebPolicies() const {
    std::lock_guard<std::mutex> lock(m_policiesMutex);
    std::vector<WebPolicy> policies;
    for (const auto& pair : m_webPolicies) {
        policies.push_back(pair.second);
    }
    return policies;
}

std::vector<WebPolicy> WebProtection::GetPoliciesForUser(const std::string& userId) const {
    std::lock_guard<std::mutex> lock(m_policiesMutex);
    std::vector<WebPolicy> userPolicies;
    
    for (const auto& pair : m_webPolicies) {
        const WebPolicy& policy = pair.second;
        
        if (!policy.isEnabled) {
            continue;
        }

        // Check if policy applies to this user
        if (std::find(policy.targetUsers.begin(), policy.targetUsers.end(), userId) != policy.targetUsers.end()) {
            userPolicies.push_back(policy);
        }
    }
    
    return userPolicies;
}

// Statistics and reporting
WebStatistics WebProtection::GetStatistics() const {
    std::lock_guard<std::mutex> lock(m_statisticsMutex);
    return m_statistics;
}

std::string WebProtection::GenerateReport(const std::string& reportType, uint64_t startTime, uint64_t endTime) const {
    try {
        std::ostringstream report;
        
        report << "=== Web Protection Report ===\n";
        report << "Report Type: " << reportType << "\n";
        report << "Period: " << FormatTimestamp(startTime) << " to " << FormatTimestamp(endTime) << "\n";
        report << "Generated: " << FormatTimestamp(GetCurrentTimestampMs()) << "\n\n";

        if (reportType == "summary" || reportType == "all") {
            WebStatistics stats = GetStatistics();
            report << "=== Summary Statistics ===\n";
            report << "Total Requests: " << stats.totalRequests << "\n";
            report << "Allowed Requests: " << stats.allowedRequests << "\n";
            report << "Blocked Requests: " << stats.blockedRequests << "\n";
            report << "Threats Detected: " << stats.threatsDetected << "\n";
            report << "Threats Blocked: " << stats.threatsBlocked << "\n";
            report << "Malware Detected: " << stats.malwareDetected << "\n";
            report << "Phishing Detected: " << stats.phishingDetected << "\n";
            report << "Content Filtered: " << stats.contentFiltered << "\n";
            report << "Bandwidth Used: " << stats.bandwidthUsed << " bytes\n";
            report << "Active Users: " << stats.activeUsers << "\n";
            report << "Active Policies: " << stats.activePolicies << "\n\n";
        }

        if (reportType == "threats" || reportType == "all") {
            report << "=== Detected Threats ===\n";
            std::lock_guard<std::mutex> lock(m_threatsMutex);
            for (const auto& pair : m_detectedThreats) {
                const WebThreat& threat = pair.second;
                if (threat.detectedAt >= startTime && threat.detectedAt <= endTime) {
                    report << "Threat ID: " << threat.id << "\n";
                    report << "URL: " << threat.url << "\n";
                    report << "Type: " << ThreatTypeToString(threat.type) << "\n";
                    report << "Description: " << threat.description << "\n";
                    report << "Risk Score: " << threat.riskScore << "\n";
                    report << "Detected At: " << FormatTimestamp(threat.detectedAt) << "\n";
                    report << "Active: " << (threat.isActive ? "Yes" : "No") << "\n\n";
                }
            }
        }

        if (reportType == "policies" || reportType == "all") {
            report << "=== Active Policies ===\n";
            std::lock_guard<std::mutex> lock(m_policiesMutex);
            for (const auto& pair : m_webPolicies) {
                const WebPolicy& policy = pair.second;
                if (policy.isEnabled) {
                    report << "Policy ID: " << policy.id << "\n";
                    report << "Name: " << policy.name << "\n";
                    report << "Type: " << PolicyTypeToString(policy.type) << "\n";
                    report << "Priority: " << policy.priority << "\n";
                    report << "Target Users: " << policy.targetUsers.size() << "\n";
                    report << "Created: " << FormatTimestamp(policy.createdAt) << "\n\n";
                }
            }
        }

        return report.str();
    }
    catch (const std::exception& e) {
        std::cerr << "Error generating report: " << e.what() << std::endl;
        return "Error generating report";
    }
}

bool WebProtection::ExportReport(const std::string& reportType, const std::string& filePath, uint64_t startTime, uint64_t endTime) const {
    try {
        std::string reportContent = GenerateReport(reportType, startTime, endTime);
        
        std::ofstream file(filePath);
        if (!file.is_open()) {
            std::cerr << "Failed to open file for writing: " << filePath << std::endl;
            return false;
        }

        file << reportContent;
        file.close();

        std::cout << "Report exported to: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error exporting report: " << e.what() << std::endl;
        return false;
    }
}

std::vector<std::string> WebProtection::GetAvailableReportTypes() const {
    return {"summary", "threats", "policies", "filters", "categories", "all"};
}

// Configuration management
bool WebProtection::SetConfiguration(const WebConfiguration& config) {
    try {
        m_config = config;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error setting configuration: " << e.what() << std::endl;
        return false;
    }
}

WebConfiguration WebProtection::GetConfiguration() const {
    return m_config;
}

bool WebProtection::LoadConfiguration(const std::string& filePath) {
    try {
        // Simulate loading configuration from file
        LoadDefaultConfiguration();
        std::cout << "Configuration loaded from: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading configuration: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::SaveConfiguration(const std::string& filePath) const {
    try {
        // Simulate saving configuration to file
        std::cout << "Configuration saved to: " << filePath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving configuration: " << e.what() << std::endl;
        return false;
    }
}

// Callback management
void WebProtection::SetOnThreatDetected(std::function<void(const WebThreat&)> callback) {
    m_onThreatDetected = callback;
}

void WebProtection::SetOnContentBlocked(std::function<void(const std::string&, const std::string&)> callback) {
    m_onContentBlocked = callback;
}

void WebProtection::SetOnPolicyViolation(std::function<void(const std::string&, const std::string&)> callback) {
    m_onPolicyViolation = callback;
}

void WebProtection::SetOnBandwidthExceeded(std::function<void(const std::string&, size_t)> callback) {
    m_onBandwidthExceeded = callback;
}

// Time restrictions
bool WebProtection::AddTimeRestriction(const TimeRestriction& restriction) {
    try {
        std::lock_guard<std::mutex> lock(m_restrictionsMutex);
        m_timeRestrictions[restriction.id] = restriction;
        SaveTimeRestrictions();
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding time restriction: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::UpdateTimeRestriction(const std::string& restrictionId, const TimeRestriction& restriction) {
    try {
        std::lock_guard<std::mutex> lock(m_restrictionsMutex);
        auto it = m_timeRestrictions.find(restrictionId);
        if (it != m_timeRestrictions.end()) {
            it->second = restriction;
            SaveTimeRestrictions();
            return true;
        }
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating time restriction: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::RemoveTimeRestriction(const std::string& restrictionId) {
    try {
        std::lock_guard<std::mutex> lock(m_restrictionsMutex);
        auto it = m_timeRestrictions.find(restrictionId);
        if (it != m_timeRestrictions.end()) {
            m_timeRestrictions.erase(it);
            SaveTimeRestrictions();
            return true;
        }
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error removing time restriction: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::IsAccessAllowedAtTime(const std::string& userId, ContentCategory category) const {
    try {
        std::lock_guard<std::mutex> lock(m_restrictionsMutex);
        
        for (const auto& pair : m_timeRestrictions) {
            const TimeRestriction& restriction = pair.second;
            
            if (!restriction.isEnabled) {
                continue;
            }

            // Check if restriction applies to this user
            if (std::find(restriction.targetUsers.begin(), restriction.targetUsers.end(), userId) == restriction.targetUsers.end()) {
                continue;
            }

            // Check if restriction applies to this category
            if (std::find(restriction.restrictedCategories.begin(), restriction.restrictedCategories.end(), category) == restriction.restrictedCategories.end()) {
                continue;
            }

            // Check current time against restriction
            auto now = std::chrono::system_clock::now();
            auto time_t = std::chrono::system_clock::to_time_t(now);
            auto tm = *std::localtime(&time_t);
            
            int currentDay = tm.tm_wday; // 0-6 (Sunday-Saturday)
            
            // Check if current day is restricted
            if (std::find(restriction.allowedDays.begin(), restriction.allowedDays.end(), currentDay) == restriction.allowedDays.end()) {
                return false; // Current day is not in allowed days
            }

            // Check time range
            if (!IsTimeInRange(restriction.startTime, restriction.endTime)) {
                return false; // Current time is outside allowed range
            }
        }

        return true; // No restrictions apply or all restrictions allow access
    }
    catch (const std::exception& e) {
        std::cerr << "Error checking time restrictions: " << e.what() << std::endl;
        return true; // Allow access on error
    }
}

std::vector<TimeRestriction> WebProtection::GetTimeRestrictions() const {
    std::lock_guard<std::mutex> lock(m_restrictionsMutex);
    std::vector<TimeRestriction> restrictions;
    for (const auto& pair : m_timeRestrictions) {
        restrictions.push_back(pair.second);
    }
    return restrictions;
}

// Bandwidth control
bool WebProtection::AddBandwidthLimit(const BandwidthLimit& limit) {
    try {
        std::lock_guard<std::mutex> lock(m_limitsMutex);
        m_bandwidthLimits[limit.id] = limit;
        SaveBandwidthLimits();
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error adding bandwidth limit: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::UpdateBandwidthLimit(const std::string& limitId, const BandwidthLimit& limit) {
    try {
        std::lock_guard<std::mutex> lock(m_limitsMutex);
        auto it = m_bandwidthLimits.find(limitId);
        if (it != m_bandwidthLimits.end()) {
            it->second = limit;
            SaveBandwidthLimits();
            return true;
        }
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating bandwidth limit: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::RemoveBandwidthLimit(const std::string& limitId) {
    try {
        std::lock_guard<std::mutex> lock(m_limitsMutex);
        auto it = m_bandwidthLimits.find(limitId);
        if (it != m_bandwidthLimits.end()) {
            m_bandwidthLimits.erase(it);
            SaveBandwidthLimits();
            return true;
        }
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error removing bandwidth limit: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::CheckBandwidthLimit(const std::string& userId, size_t requestSize) const {
    try {
        std::lock_guard<std::mutex> lock(m_limitsMutex);
        
        for (const auto& pair : m_bandwidthLimits) {
            const BandwidthLimit& limit = pair.second;
            
            if (!limit.isEnabled) {
                continue;
            }

            // Check if limit applies to this user
            if (std::find(limit.targetUsers.begin(), limit.targetUsers.end(), userId) == limit.targetUsers.end()) {
                continue;
            }

            // Simple bandwidth check (in real implementation, this would track actual usage)
            if (requestSize > limit.downloadLimit) {
                return false; // Request exceeds download limit
            }
        }

        return true; // No limits exceeded
    }
    catch (const std::exception& e) {
        std::cerr << "Error checking bandwidth limit: " << e.what() << std::endl;
        return true; // Allow on error
    }
}

std::vector<BandwidthLimit> WebProtection::GetBandwidthLimits() const {
    std::lock_guard<std::mutex> lock(m_limitsMutex);
    std::vector<BandwidthLimit> limits;
    for (const auto& pair : m_bandwidthLimits) {
        limits.push_back(pair.second);
    }
    return limits;
}

// Threat management
std::vector<WebThreat> WebProtection::GetDetectedThreats() const {
    std::lock_guard<std::mutex> lock(m_threatsMutex);
    std::vector<WebThreat> threats;
    for (const auto& pair : m_detectedThreats) {
        threats.push_back(pair.second);
    }
    return threats;
}

std::vector<WebThreat> WebProtection::GetThreatsForUser(const std::string& userId) const {
    std::lock_guard<std::mutex> lock(m_threatsMutex);
    std::vector<WebThreat> userThreats;
    
    for (const auto& pair : m_detectedThreats) {
        const WebThreat& threat = pair.second;
        if (std::find(threat.affectedUsers.begin(), threat.affectedUsers.end(), userId) != threat.affectedUsers.end()) {
            userThreats.push_back(threat);
        }
    }
    
    return userThreats;
}

std::vector<WebThreat> WebProtection::GetThreatsByType(ThreatType type) const {
    std::lock_guard<std::mutex> lock(m_threatsMutex);
    std::vector<WebThreat> typeThreats;
    
    for (const auto& pair : m_detectedThreats) {
        const WebThreat& threat = pair.second;
        if (threat.type == type) {
            typeThreats.push_back(threat);
        }
    }
    
    return typeThreats;
}

bool WebProtection::QuarantineThreat(const std::string& threatId) {
    try {
        std::lock_guard<std::mutex> lock(m_threatsMutex);
        auto it = m_detectedThreats.find(threatId);
        if (it != m_detectedThreats.end()) {
            it->second.isActive = false;
            it->second.mitigation = "Quarantined";
            SaveDetectedThreats();
            return true;
        }
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error quarantining threat: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::RemoveThreat(const std::string& threatId) {
    try {
        std::lock_guard<std::mutex> lock(m_threatsMutex);
        auto it = m_detectedThreats.find(threatId);
        if (it != m_detectedThreats.end()) {
            m_detectedThreats.erase(it);
            SaveDetectedThreats();
            return true;
        }
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error removing threat: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::UpdateThreatDatabase() {
    try {
        // Simulate updating threat database from external source
        std::cout << "Updating threat database..." << std::endl;
        
        // In real implementation, this would download latest threat signatures
        // and update the threat database
        
        std::cout << "Threat database updated successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating threat database: " << e.what() << std::endl;
        return false;
    }
}

// Advanced features
bool WebProtection::EnableMachineLearning(const std::string& modelPath) {
    try {
        m_config.enableMachineLearning = true;
        m_config.mlModelPath = modelPath;
        std::cout << "Machine learning enabled with model: " << modelPath << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error enabling machine learning: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::DisableMachineLearning() {
    try {
        m_config.enableMachineLearning = false;
        m_config.mlModelPath.clear();
        std::cout << "Machine learning disabled" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error disabling machine learning: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::TrainModel(const std::vector<std::pair<std::string, bool>>& trainingData) {
    try {
        // Simulate model training
        std::cout << "Training ML model with " << trainingData.size() << " samples..." << std::endl;
        
        // In real implementation, this would train the ML model
        // with the provided training data
        
        std::cout << "Model training completed successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error training model: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::EnableCloudLookup(const std::string& apiKey) {
    try {
        m_config.enableCloudLookup = true;
        m_config.cloudAPIKey = apiKey;
        std::cout << "Cloud lookup enabled" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error enabling cloud lookup: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::DisableCloudLookup() {
    try {
        m_config.enableCloudLookup = false;
        m_config.cloudAPIKey.clear();
        std::cout << "Cloud lookup disabled" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error disabling cloud lookup: " << e.what() << std::endl;
        return false;
    }
}

// Private helper methods
bool WebProtection::CreateDirectories() {
    try {
        std::vector<std::string> directories = {
            "data/web_protection",
            "data/web_protection/filters",
            "data/web_protection/categories",
            "data/web_protection/policies",
            "data/web_protection/restrictions",
            "data/web_protection/limits",
            "data/web_protection/threats",
            "data/web_protection/quarantine",
            "data/web_protection/reports",
            "data/web_protection/logs"
        };

        for (const std::string& dir : directories) {
            std::filesystem::create_directories(dir);
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Error creating directories: " << e.what() << std::endl;
        return false;
    }
}

void WebProtection::LoadDefaultConfiguration() {
    m_config.protectionLevel = ProtectionLevel::MEDIUM;
    m_config.enableRealTimeScanning = true;
    m_config.enableContentFiltering = true;
    m_config.enableURLFiltering = true;
    m_config.enableThreatDetection = true;
    m_config.enableBandwidthControl = false;
    m_config.enableTimeRestrictions = false;
    m_config.enableLogging = true;
    m_config.enableReporting = true;
    m_config.enableNotifications = true;
    m_config.logLevel = "INFO";
    m_config.logRetentionDays = 30;
    m_config.scanTimeout = 30;
    m_config.maxConcurrentScans = 10;
    m_config.threatDatabasePath = "data/web_protection/threats.db";
    m_config.categoryDatabasePath = "data/web_protection/categories.db";
    m_config.quarantinePath = "data/web_protection/quarantine";
    m_config.reportPath = "data/web_protection/reports";
    m_config.enableCloudLookup = false;
    m_config.cloudAPIKey = "";
    m_config.enableHeuristics = true;
    m_config.heuristicThreshold = 0.7f;
    m_config.enableMachineLearning = false;
    m_config.mlModelPath = "";
}

void WebProtection::LoadContentFilters() {
    try {
        // Simulate loading content filters from file
        // In real implementation, this would read from a JSON or binary file
        
        // Add some default filters
        ContentFilter adultFilter;
        adultFilter.id = GenerateFilterId();
        adultFilter.name = "Adult Content Filter";
        adultFilter.description = "Blocks adult and explicit content";
        adultFilter.category = ContentCategory::ADULT;
        adultFilter.action = FilterAction::BLOCK;
        adultFilter.keywords = {"adult", "explicit", "porn", "xxx", "sex"};
        adultFilter.isEnabled = true;
        adultFilter.priority = 1;
        adultFilter.createdAt = GetCurrentTimestampMs();
        adultFilter.updatedAt = GetCurrentTimestampMs();
        adultFilter.createdBy = "system";
        m_contentFilters[adultFilter.id] = adultFilter;

        ContentFilter gamblingFilter;
        gamblingFilter.id = GenerateFilterId();
        gamblingFilter.name = "Gambling Filter";
        gamblingFilter.description = "Blocks gambling and betting sites";
        gamblingFilter.category = ContentCategory::GAMBLING;
        gamblingFilter.action = FilterAction::BLOCK;
        gamblingFilter.keywords = {"casino", "poker", "betting", "gambling", "lottery"};
        gamblingFilter.isEnabled = true;
        gamblingFilter.priority = 2;
        gamblingFilter.createdAt = GetCurrentTimestampMs();
        gamblingFilter.updatedAt = GetCurrentTimestampMs();
        gamblingFilter.createdBy = "system";
        m_contentFilters[gamblingFilter.id] = gamblingFilter;

        std::cout << "Content filters loaded: " << m_contentFilters.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading content filters: " << e.what() << std::endl;
    }
}

void WebProtection::SaveContentFilters() const {
    try {
        // Simulate saving content filters to file
        std::cout << "Content filters saved: " << m_contentFilters.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving content filters: " << e.what() << std::endl;
    }
}

void WebProtection::LoadURLCategories() {
    try {
        // Simulate loading URL categories from file
        // In real implementation, this would read from a database or file
        
        std::cout << "URL categories loaded: " << m_urlCategories.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading URL categories: " << e.what() << std::endl;
    }
}

void WebProtection::SaveURLCategories() const {
    try {
        // Simulate saving URL categories to file
        std::cout << "URL categories saved: " << m_urlCategories.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving URL categories: " << e.what() << std::endl;
    }
}

void WebProtection::LoadWebPolicies() {
    try {
        // Simulate loading web policies from file
        // Add some default policies
        
        WebPolicy defaultPolicy;
        defaultPolicy.id = GeneratePolicyId();
        defaultPolicy.name = "Default Web Policy";
        defaultPolicy.description = "Default web access policy";
        defaultPolicy.type = PolicyType::URL_FILTER;
        defaultPolicy.isEnabled = true;
        defaultPolicy.priority = 1;
        defaultPolicy.createdAt = GetCurrentTimestampMs();
        defaultPolicy.updatedAt = GetCurrentTimestampMs();
        defaultPolicy.createdBy = "system";
        m_webPolicies[defaultPolicy.id] = defaultPolicy;

        std::cout << "Web policies loaded: " << m_webPolicies.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading web policies: " << e.what() << std::endl;
    }
}

void WebProtection::SaveWebPolicies() const {
    try {
        // Simulate saving web policies to file
        std::cout << "Web policies saved: " << m_webPolicies.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving web policies: " << e.what() << std::endl;
    }
}

void WebProtection::LoadTimeRestrictions() {
    try {
        // Simulate loading time restrictions from file
        std::cout << "Time restrictions loaded: " << m_timeRestrictions.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading time restrictions: " << e.what() << std::endl;
    }
}

void WebProtection::SaveTimeRestrictions() const {
    try {
        // Simulate saving time restrictions to file
        std::cout << "Time restrictions saved: " << m_timeRestrictions.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving time restrictions: " << e.what() << std::endl;
    }
}

void WebProtection::LoadBandwidthLimits() {
    try {
        // Simulate loading bandwidth limits from file
        std::cout << "Bandwidth limits loaded: " << m_bandwidthLimits.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading bandwidth limits: " << e.what() << std::endl;
    }
}

void WebProtection::SaveBandwidthLimits() const {
    try {
        // Simulate saving bandwidth limits to file
        std::cout << "Bandwidth limits saved: " << m_bandwidthLimits.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving bandwidth limits: " << e.what() << std::endl;
    }
}

void WebProtection::LoadDetectedThreats() {
    try {
        // Simulate loading detected threats from file
        std::cout << "Detected threats loaded: " << m_detectedThreats.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error loading detected threats: " << e.what() << std::endl;
    }
}

void WebProtection::SaveDetectedThreats() const {
    try {
        // Simulate saving detected threats to file
        std::cout << "Detected threats saved: " << m_detectedThreats.size() << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving detected threats: " << e.what() << std::endl;
    }
}

void WebProtection::UpdateStatistics() {
    try {
        std::lock_guard<std::mutex> lock(m_statisticsMutex);
        
        // Update basic statistics
        m_statistics.lastUpdated = GetCurrentTimestampMs();
        
        // Count active policies
        {
            std::lock_guard<std::mutex> policyLock(m_policiesMutex);
            m_statistics.activePolicies = 0;
            for (const auto& pair : m_webPolicies) {
                if (pair.second.isEnabled) {
                    m_statistics.activePolicies++;
                }
            }
        }

        // Update category statistics
        m_statistics.categoryStats.clear();
        {
            std::lock_guard<std::mutex> categoryLock(m_categoriesMutex);
            for (const auto& pair : m_urlCategories) {
                std::string categoryName = ContentCategoryToString(pair.second.category);
                m_statistics.categoryStats[categoryName]++;
            }
        }

        // Update threat statistics
        m_statistics.threatStats.clear();
        {
            std::lock_guard<std::mutex> threatLock(m_threatsMutex);
            for (const auto& pair : m_detectedThreats) {
                std::string threatType = ThreatTypeToString(pair.second.type);
                m_statistics.threatStats[threatType]++;
            }
        }

        std::cout << "Statistics updated" << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating statistics: " << e.what() << std::endl;
    }
}

// Threading methods
void WebProtection::ScanWorkerThread() {
    while (m_isRunning) {
        try {
            WebRequest request;
            bool hasRequest = false;

            // Get request from queue
            {
                std::unique_lock<std::mutex> lock(m_scanQueueMutex);
                m_scanQueueCondition.wait(lock, [this] { return !m_scanQueue.empty() || !m_isRunning; });

                if (!m_isRunning) break;

                if (!m_scanQueue.empty()) {
                    request = m_scanQueue.front();
                    m_scanQueue.pop();
                    hasRequest = true;
                }
            }

            if (hasRequest) {
                // Process the request
                WebResponse response = ProcessRequest(request);
                
                // Update statistics
                {
                    std::lock_guard<std::mutex> lock(m_statisticsMutex);
                    m_statistics.totalRequests++;
                    if (response.isBlocked) {
                        m_statistics.blockedRequests++;
                    }
                    if (response.threatDetected) {
                        m_statistics.threatsDetected++;
                    }
                }
            }
        }
        catch (const std::exception& e) {
            std::cerr << "Error in scan worker thread: " << e.what() << std::endl;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

void WebProtection::MonitoringThread() {
    while (m_isRunning) {
        try {
            // Update statistics
            UpdateStatistics();

            // Check for policy violations
            CheckPolicyViolations();

            // Update threat database
            if (m_config.enableCloudLookup) {
                UpdateThreatDatabase();
            }

            // Clean up old data
            CleanupOldData();

            // Save data periodically
            SaveAllData();

        }
        catch (const std::exception& e) {
            std::cerr << "Error in monitoring thread: " << e.what() << std::endl;
        }

        std::this_thread::sleep_for(std::chrono::minutes(5));
    }
}

void WebProtection::CleanupThread() {
    while (m_isRunning) {
        try {
            // Clean up expired quarantine files
            CleanupQuarantine();

            // Clean up old logs
            CleanupOldLogs();

            // Clean up old reports
            CleanupOldReports();

            // Clean up temporary files
            CleanupTempFiles();

        }
        catch (const std::exception& e) {
            std::cerr << "Error in cleanup thread: " << e.what() << std::endl;
        }

        std::this_thread::sleep_for(std::chrono::hours(1));
    }
}

// Threat analysis methods
bool WebProtection::AnalyzeThreat(const WebRequest& request, WebThreat& threat) {
    try {
        // URL analysis
        if (AnalyzeURL(request.url, threat)) {
            return true;
        }

        // Content analysis
        if (!request.content.empty() && AnalyzeContent(request.content, threat)) {
            return true;
        }

        // Header analysis
        if (AnalyzeHeaders(request.headers, threat)) {
            return true;
        }

        // Behavioral analysis
        if (AnalyzeBehavior(request, threat)) {
            return true;
        }

        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error analyzing threat: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::AnalyzeURL(const std::string& url, WebThreat& threat) {
    try {
        // Check against known malicious URLs
        if (IsKnownMaliciousURL(url)) {
            threat.type = ThreatType::MALWARE;
            threat.severity = "HIGH";
            threat.description = "Known malicious URL";
            return true;
        }

        // Check for suspicious patterns
        if (HasSuspiciousURLPattern(url)) {
            threat.type = ThreatType::PHISHING;
            threat.severity = "MEDIUM";
            threat.description = "Suspicious URL pattern detected";
            return true;
        }

        // Check domain reputation
        if (HasBadDomainReputation(url)) {
            threat.type = ThreatType::MALWARE;
            threat.severity = "MEDIUM";
            threat.description = "Bad domain reputation";
            return true;
        }

        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error analyzing URL: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::AnalyzeContent(const std::string& content, WebThreat& threat) {
    try {
        // Check for malicious scripts
        if (HasMaliciousScript(content)) {
            threat.type = ThreatType::MALWARE;
            threat.severity = "HIGH";
            threat.description = "Malicious script detected";
            return true;
        }

        // Check for phishing indicators
        if (HasPhishingIndicators(content)) {
            threat.type = ThreatType::PHISHING;
            threat.severity = "HIGH";
            threat.description = "Phishing content detected";
            return true;
        }

        // Check for inappropriate content
        if (HasInappropriateContent(content)) {
            threat.type = ThreatType::INAPPROPRIATE_CONTENT;
            threat.severity = "MEDIUM";
            threat.description = "Inappropriate content detected";
            return true;
        }

        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error analyzing content: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::AnalyzeHeaders(const std::map<std::string, std::string>& headers, WebThreat& threat) {
    try {
        // Check for suspicious headers
        for (const auto& header : headers) {
            if (IsSuspiciousHeader(header.first, header.second)) {
                threat.type = ThreatType::MALWARE;
                threat.severity = "MEDIUM";
                threat.description = "Suspicious HTTP header: " + header.first;
                return true;
            }
        }

        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error analyzing headers: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::AnalyzeBehavior(const WebRequest& request, WebThreat& threat) {
    try {
        // Check for unusual request patterns
        if (HasUnusualRequestPattern(request)) {
            threat.type = ThreatType::MALWARE;
            threat.severity = "MEDIUM";
            threat.description = "Unusual request pattern detected";
            return true;
        }

        // Check for data exfiltration attempts
        if (HasDataExfiltrationPattern(request)) {
            threat.type = ThreatType::DATA_THEFT;
            threat.severity = "HIGH";
            threat.description = "Potential data exfiltration detected";
            return true;
        }

        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Error analyzing behavior: " << e.what() << std::endl;
        return false;
    }
}

// Policy enforcement methods
bool WebProtection::ApplyPolicy(const WebRequest& request, const WebPolicy& policy, WebResponse& response) {
    try {
        if (!policy.isEnabled) {
            return false;
        }

        switch (policy.type) {
            case PolicyType::URL_FILTER:
                return ApplyURLFilterPolicy(request, policy, response);
            case PolicyType::CONTENT_FILTER:
                return ApplyContentFilterPolicy(request, policy, response);
            case PolicyType::TIME_RESTRICTION:
                return ApplyTimeRestrictionPolicy(request, policy, response);
            case PolicyType::BANDWIDTH_LIMIT:
                return ApplyBandwidthLimitPolicy(request, policy, response);
            default:
                return false;
        }
    }
    catch (const std::exception& e) {
        std::cerr << "Error applying policy: " << e.what() << std::endl;
        return false;
    }
}

bool WebProtection::ApplyURLFilterPolicy(const WebRequest& request, const WebPolicy& policy, WebResponse& response) {
    // Check if URL should be blocked based on policy rules
    if (IsURLBlocked(request.url)) {
        response.isBlocked = true;
        response.blockReason = "URL blocked by policy: " + policy.name;
        response.action = FilterAction::BLOCK;
        return true;
    }
    return false;
}

bool WebProtection::ApplyContentFilterPolicy(const WebRequest& request, const WebPolicy& policy, WebResponse& response) {
    // Check if content should be blocked based on policy rules
    if (IsContentBlocked(request.content)) {
        response.isBlocked = true;
        response.blockReason = "Content blocked by policy: " + policy.name;
        response.action = FilterAction::BLOCK;
        return true;
    }
    return false;
}

bool WebProtection::ApplyTimeRestrictionPolicy(const WebRequest& request, const WebPolicy& policy, WebResponse& response) {
    // Check if access is allowed based on time restrictions
    if (!CheckTimeAccess(request.userId, GetCurrentTimestampMs())) {
        response.isBlocked = true;
        response.blockReason = "Access denied due to time restrictions";
        response.action = FilterAction::BLOCK;
        return true;
    }
    return false;
}

bool WebProtection::ApplyBandwidthLimitPolicy(const WebRequest& request, const WebPolicy& policy, WebResponse& response) {
    // Check if bandwidth limit is exceeded
    if (!CheckBandwidthLimit(request.userId, request.size)) {
        response.isBlocked = true;
        response.blockReason = "Bandwidth limit exceeded";
        response.action = FilterAction::BLOCK;
        return true;
    }
    return false;
}

void WebProtection::CheckPolicyViolations() {
    try {
        // Check for policy violations and generate alerts
        std::cout << "Checking policy violations..." << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error checking policy violations: " << e.what() << std::endl;
    }
}

void WebProtection::UpdateThreatDatabase() {
    try {
        // Update threat database from cloud sources
        std::cout << "Updating threat database..." << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error updating threat database: " << e.what() << std::endl;
    }
}

// Data management methods
void WebProtection::SaveAllData() {
    try {
        SaveContentFilters();
        SaveURLCategories();
        SaveWebPolicies();
        SaveTimeRestrictions();
        SaveBandwidthLimits();
        SaveDetectedThreats();
        std::cout << "All data saved successfully" << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error saving data: " << e.what() << std::endl;
    }
}

void WebProtection::CleanupOldData() {
    try {
        CleanupOldLogs();
        CleanupOldReports();
        CleanupQuarantine();
        std::cout << "Old data cleaned up" << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error cleaning up old data: " << e.what() << std::endl;
    }
}

void WebProtection::CleanupOldLogs() {
    try {
        // Clean up logs older than retention period
        std::cout << "Cleaning up old logs..." << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error cleaning up old logs: " << e.what() << std::endl;
    }
}

void WebProtection::CleanupOldReports() {
    try {
        // Clean up reports older than retention period
        std::cout << "Cleaning up old reports..." << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error cleaning up old reports: " << e.what() << std::endl;
    }
}

void WebProtection::CleanupQuarantine() {
    try {
        // Clean up quarantined files older than retention period
        std::cout << "Cleaning up quarantine..." << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error cleaning up quarantine: " << e.what() << std::endl;
    }
}

void WebProtection::CleanupTempFiles() {
    try {
        // Clean up temporary files
        std::cout << "Cleaning up temporary files..." << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Error cleaning up temporary files: " << e.what() << std::endl;
    }
}

// Utility methods for threat detection
bool WebProtection::IsKnownMaliciousURL(const std::string& url) {
    // Simulate checking against known malicious URL database
    std::vector<std::string> maliciousPatterns = {
        "malware.com", "phishing.net", "virus.org", "trojan.info"
    };
    
    for (const std::string& pattern : maliciousPatterns) {
        if (url.find(pattern) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool WebProtection::HasSuspiciousURLPattern(const std::string& url) {
    // Check for suspicious URL patterns
    return url.find("bit.ly") != std::string::npos ||
           url.find("tinyurl") != std::string::npos ||
           url.find("suspicious") != std::string::npos;
}

bool WebProtection::HasBadDomainReputation(const std::string& url) {
    // Simulate domain reputation check
    return url.find("badreputation") != std::string::npos;
}

bool WebProtection::HasMaliciousScript(const std::string& content) {
    // Check for malicious script patterns
    return content.find("<script>alert('xss')</script>") != std::string::npos ||
           content.find("eval(") != std::string::npos ||
           content.find("document.cookie") != std::string::npos;
}

bool WebProtection::HasPhishingIndicators(const std::string& content) {
    // Check for phishing indicators
    return content.find("verify your account") != std::string::npos ||
           content.find("click here immediately") != std::string::npos ||
           content.find("urgent action required") != std::string::npos;
}

bool WebProtection::HasInappropriateContent(const std::string& content) {
    // Check for inappropriate content
    std::vector<std::string> inappropriateKeywords = {
        "adult", "explicit", "gambling", "violence"
    };
    
    for (const std::string& keyword : inappropriateKeywords) {
        if (content.find(keyword) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool WebProtection::IsSuspiciousHeader(const std::string& name, const std::string& value) {
    // Check for suspicious HTTP headers
    return (name == "X-Forwarded-For" && value.find("suspicious") != std::string::npos) ||
           (name == "User-Agent" && value.find("bot") != std::string::npos);
}

bool WebProtection::HasUnusualRequestPattern(const WebRequest& request) {
    // Check for unusual request patterns
    return request.size > 10000000 || // Large request size
           request.url.length() > 2000; // Very long URL
}

bool WebProtection::HasDataExfiltrationPattern(const WebRequest& request) {
    // Check for data exfiltration patterns
    return request.content.find("password") != std::string::npos ||
           request.content.find("credit_card") != std::string::npos ||
           request.content.find("ssn") != std::string::npos;
}

// ID generation methods
std::string WebProtection::GenerateFilterId() {
    return "filter_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string WebProtection::GenerateCategoryId() {
    return "category_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string WebProtection::GeneratePolicyId() {
    return "policy_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string WebProtection::GenerateRestrictionId() {
    return "restriction_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string WebProtection::GenerateLimitId() {
    return "limit_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

std::string WebProtection::GenerateThreatId() {
    return "threat_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(rand() % 10000);
}

// Time utility methods
uint64_t WebProtection::GetCurrentTimestampMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
}

std::string WebProtection::FormatTimestamp(uint64_t timestamp) {
    auto time_point = std::chrono::system_clock::from_time_t(timestamp / 1000);
    auto time_t = std::chrono::system_clock::to_time_t(time_point);
    
    std::stringstream ss;
    ss << std::put_time(std::localtime(&time_t), "%Y-%m-%d %H:%M:%S");
    return ss.str();
}

// String conversion utilities
std::string WebProtection::ThreatTypeToString(ThreatType type) {
    switch (type) {
        case ThreatType::MALWARE: return "MALWARE";
        case ThreatType::PHISHING: return "PHISHING";
        case ThreatType::SPAM: return "SPAM";
        case ThreatType::ADWARE: return "ADWARE";
        case ThreatType::SPYWARE: return "SPYWARE";
        case ThreatType::RANSOMWARE: return "RANSOMWARE";
        case ThreatType::TROJAN: return "TROJAN";
        case ThreatType::VIRUS: return "VIRUS";
        case ThreatType::WORM: return "WORM";
        case ThreatType::ROOTKIT: return "ROOTKIT";
        case ThreatType::BOTNET: return "BOTNET";
        case ThreatType::EXPLOIT: return "EXPLOIT";
        case ThreatType::SUSPICIOUS_ACTIVITY: return "SUSPICIOUS_ACTIVITY";
        case ThreatType::DATA_THEFT: return "DATA_THEFT";
        case ThreatType::INAPPROPRIATE_CONTENT: return "INAPPROPRIATE_CONTENT";
        default: return "UNKNOWN";
    }
}

std::string WebProtection::ContentCategoryToString(ContentCategory category) {
    switch (category) {
        case ContentCategory::ADULT: return "ADULT";
        case ContentCategory::GAMBLING: return "GAMBLING";
        case ContentCategory::VIOLENCE: return "VIOLENCE";
        case ContentCategory::DRUGS: return "DRUGS";
        case ContentCategory::HATE_SPEECH: return "HATE_SPEECH";
        case ContentCategory::MALWARE: return "MALWARE";
        case ContentCategory::PHISHING: return "PHISHING";
        case ContentCategory::SPAM: return "SPAM";
        case ContentCategory::SOCIAL_MEDIA: return "SOCIAL_MEDIA";
        case ContentCategory::ENTERTAINMENT: return "ENTERTAINMENT";
        case ContentCategory::NEWS: return "NEWS";
        case ContentCategory::EDUCATION: return "EDUCATION";
        case ContentCategory::BUSINESS: return "BUSINESS";
        case ContentCategory::TECHNOLOGY: return "TECHNOLOGY";
        case ContentCategory::SPORTS: return "SPORTS";
        case ContentCategory::HEALTH: return "HEALTH";
        case ContentCategory::FINANCE: return "FINANCE";
        case ContentCategory::SHOPPING: return "SHOPPING";
        case ContentCategory::TRAVEL: return "TRAVEL";
        case ContentCategory::OTHER: return "OTHER";
        default: return "UNKNOWN";
    }
}

std::string WebProtection::FilterActionToString(FilterAction action) {
    switch (action) {
        case FilterAction::ALLOW: return "ALLOW";
        case FilterAction::BLOCK: return "BLOCK";
        case FilterAction::WARN: return "WARN";
        case FilterAction::LOG: return "LOG";
        case FilterAction::QUARANTINE: return "QUARANTINE";
        default: return "UNKNOWN";
    }
}

std::string WebProtection::PolicyTypeToString(PolicyType type) {
    switch (type) {
        case PolicyType::URL_FILTER: return "URL_FILTER";
        case PolicyType::CONTENT_FILTER: return "CONTENT_FILTER";
        case PolicyType::TIME_RESTRICTION: return "TIME_RESTRICTION";
        case PolicyType::BANDWIDTH_LIMIT: return "BANDWIDTH_LIMIT";
        default: return "UNKNOWN";
    }
}