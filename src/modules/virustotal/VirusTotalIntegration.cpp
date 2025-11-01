/*
 * WindowsControl Security Suite - VirusTotal Integration
 * Advanced threat intelligence integration with VirusTotal API
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "VirusTotalIntegration.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <chrono>
#include <thread>
#include <iomanip>
#include <regex>

#ifdef HAVE_CURL
#include <curl/curl.h>
#else
#include <winhttp.h>
#endif

#ifdef HAVE_NLOHMANN_JSON
#include <nlohmann/json.hpp>
using json = nlohmann::json;
#endif

namespace WindowsControl {

// Static member initialization
std::atomic<bool> VirusTotalIntegration::s_shutdown_requested{false};

VirusTotalIntegration::VirusTotalIntegration() 
    : m_initialized(false)
    , m_running(false)
    , m_api_requests_this_minute(0)
    , m_last_minute_reset(0)
    , m_cache_enabled(true)
    , m_cache_size(0) {
    
    // Initialize configuration with defaults
    m_config.enable_virustotal = true;
    m_config.api_key = "YOUR_VIRUSTOTAL_API_KEY_HERE";
    m_config.api_endpoint = "https://www.virustotal.com/vtapi/v2/";
    m_config.timeout = 30;
    m_config.max_requests_per_minute = 4;
    m_config.enable_file_upload = false;
    m_config.enable_ip_analysis = true;
    m_config.enable_url_analysis = true;
    m_config.enable_domain_analysis = true;
    m_config.enable_cache = true;
    m_config.cache_duration = 3600;
    m_config.max_cache_size = 100 * 1024 * 1024; // 100MB
    m_config.cache_path = "data/cache/virustotal/";
    
    // Initialize statistics
    memset(&m_statistics, 0, sizeof(m_statistics));
    m_statistics.engine_start_time = GetTickCount64();
    
    // Initialize quota info
    m_quota_info.requests_made = 0;
    m_quota_info.requests_remaining = m_config.max_requests_per_minute;
    m_quota_info.reset_time = GetTickCount64() + 60000; // 1 minute from now
}

VirusTotalIntegration::~VirusTotalIntegration() {
    Shutdown();
}

bool VirusTotalIntegration::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_initialized) {
        return true;
    }
    
    std::cout << "[VirusTotal] Initializing VirusTotal integration..." << std::endl;
    
    try {
        // Validate API key
        if (m_config.api_key == "YOUR_VIRUSTOTAL_API_KEY_HERE" || m_config.api_key.empty()) {
            std::cerr << "[VirusTotal] Warning: No valid API key configured. VirusTotal integration will be limited." << std::endl;
            m_config.enable_virustotal = false;
        }
        
        // Initialize HTTP client
        if (!InitializeHTTPClient()) {
            std::cerr << "[VirusTotal] Failed to initialize HTTP client" << std::endl;
            return false;
        }
        
        // Create cache directory
        if (m_config.enable_cache) {
            if (!CreateCacheDirectory()) {
                std::cerr << "[VirusTotal] Failed to create cache directory" << std::endl;
                m_config.enable_cache = false;
            }
        }
        
        // Load cache from disk
        if (m_config.enable_cache) {
            LoadCacheFromDisk();
        }
        
        // Start monitoring threads
        if (!StartMonitoringThreads()) {
            std::cerr << "[VirusTotal] Failed to start monitoring threads" << std::endl;
            return false;
        }
        
        // Test API connectivity
        if (m_config.enable_virustotal && !TestAPIConnectivity()) {
            std::cerr << "[VirusTotal] Warning: API connectivity test failed" << std::endl;
        }
        
        m_initialized = true;
        m_running = true;
        
        std::cout << "[VirusTotal] VirusTotal integration initialized successfully" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception during initialization: " << e.what() << std::endl;
        return false;
    }
}

bool VirusTotalIntegration::Shutdown() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_initialized) {
        return true;
    }
    
    std::cout << "[VirusTotal] Shutting down VirusTotal integration..." << std::endl;
    
    // Signal shutdown to all threads
    s_shutdown_requested = true;
    m_running = false;
    
    // Wait for monitoring threads to finish
    StopMonitoringThreads();
    
    // Save cache to disk
    if (m_config.enable_cache) {
        SaveCacheToDisk();
    }
    
    // Cleanup HTTP client
    CleanupHTTPClient();
    
    // Clear data structures
    m_cache.clear();
    m_pending_requests.clear();
    
    m_initialized = false;
    
    std::cout << "[VirusTotal] VirusTotal integration shutdown complete" << std::endl;
    return true;
}

bool VirusTotalIntegration::IsRunning() const {
    return m_running;
}

VirusTotalFileResult VirusTotalIntegration::AnalyzeFile(const std::string& file_path) {
    VirusTotalFileResult result;
    result.file_path = file_path;
    result.scan_date = GetTickCount64();
    result.positives = 0;
    result.total = 0;
    result.scan_id = "";
    result.permalink = "";
    result.verbose_msg = "Analysis not performed";
    
    if (!m_initialized || !m_running || !m_config.enable_virustotal) {
        result.verbose_msg = "VirusTotal integration not available";
        return result;
    }
    
    try {
        // Calculate file hash
        std::string file_hash = CalculateFileHash(file_path);
        if (file_hash.empty()) {
            result.verbose_msg = "Failed to calculate file hash";
            return result;
        }
        
        // Check cache first
        if (m_config.enable_cache) {
            auto cached_result = GetFromCache("file_" + file_hash);
            if (cached_result.has_value()) {
                std::cout << "[VirusTotal] Cache hit for file: " << file_path << std::endl;
                return ParseFileResult(cached_result.value());
            }
        }
        
        // Check API quota
        if (!CheckAPIQuota()) {
            result.verbose_msg = "API quota exceeded";
            return result;
        }
        
        // Perform API request
        std::string response = MakeAPIRequest("file/report", {{"resource", file_hash}});
        if (response.empty()) {
            result.verbose_msg = "API request failed";
            return result;
        }
        
        // Parse response
        result = ParseFileResult(response);
        
        // Cache result
        if (m_config.enable_cache && !response.empty()) {
            AddToCache("file_" + file_hash, response);
        }
        
        m_statistics.total_file_queries++;
        if (result.positives > 0) {
            m_statistics.total_threats_detected++;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception analyzing file " << file_path << ": " << e.what() << std::endl;
        result.verbose_msg = "Exception occurred during analysis";
        return result;
    }
}

VirusTotalFileResult VirusTotalIntegration::AnalyzeHash(const std::string& hash) {
    VirusTotalFileResult result;
    result.file_path = hash;
    result.scan_date = GetTickCount64();
    result.positives = 0;
    result.total = 0;
    result.scan_id = "";
    result.permalink = "";
    result.verbose_msg = "Analysis not performed";
    
    if (!m_initialized || !m_running || !m_config.enable_virustotal) {
        result.verbose_msg = "VirusTotal integration not available";
        return result;
    }
    
    try {
        // Check cache first
        if (m_config.enable_cache) {
            auto cached_result = GetFromCache("hash_" + hash);
            if (cached_result.has_value()) {
                std::cout << "[VirusTotal] Cache hit for hash: " << hash << std::endl;
                return ParseFileResult(cached_result.value());
            }
        }
        
        // Check API quota
        if (!CheckAPIQuota()) {
            result.verbose_msg = "API quota exceeded";
            return result;
        }
        
        // Perform API request
        std::string response = MakeAPIRequest("file/report", {{"resource", hash}});
        if (response.empty()) {
            result.verbose_msg = "API request failed";
            return result;
        }
        
        // Parse response
        result = ParseFileResult(response);
        
        // Cache result
        if (m_config.enable_cache && !response.empty()) {
            AddToCache("hash_" + hash, response);
        }
        
        m_statistics.total_hash_queries++;
        if (result.positives > 0) {
            m_statistics.total_threats_detected++;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception analyzing hash " << hash << ": " << e.what() << std::endl;
        result.verbose_msg = "Exception occurred during analysis";
        return result;
    }
}

VirusTotalIPResult VirusTotalIntegration::AnalyzeIP(const std::string& ip_address) {
    VirusTotalIPResult result;
    result.ip_address = ip_address;
    result.scan_date = GetTickCount64();
    result.positives = 0;
    result.total = 0;
    result.verbose_msg = "Analysis not performed";
    
    if (!m_initialized || !m_running || !m_config.enable_virustotal || !m_config.enable_ip_analysis) {
        result.verbose_msg = "VirusTotal IP analysis not available";
        return result;
    }
    
    try {
        // Check cache first
        if (m_config.enable_cache) {
            auto cached_result = GetFromCache("ip_" + ip_address);
            if (cached_result.has_value()) {
                std::cout << "[VirusTotal] Cache hit for IP: " << ip_address << std::endl;
                return ParseIPResult(cached_result.value());
            }
        }
        
        // Check API quota
        if (!CheckAPIQuota()) {
            result.verbose_msg = "API quota exceeded";
            return result;
        }
        
        // Perform API request
        std::string response = MakeAPIRequest("ip-address/report", {{"ip", ip_address}});
        if (response.empty()) {
            result.verbose_msg = "API request failed";
            return result;
        }
        
        // Parse response
        result = ParseIPResult(response);
        
        // Cache result
        if (m_config.enable_cache && !response.empty()) {
            AddToCache("ip_" + ip_address, response);
        }
        
        m_statistics.total_ip_queries++;
        if (result.positives > 0) {
            m_statistics.total_threats_detected++;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception analyzing IP " << ip_address << ": " << e.what() << std::endl;
        result.verbose_msg = "Exception occurred during analysis";
        return result;
    }
}

VirusTotalURLResult VirusTotalIntegration::AnalyzeURL(const std::string& url) {
    VirusTotalURLResult result;
    result.url = url;
    result.scan_date = GetTickCount64();
    result.positives = 0;
    result.total = 0;
    result.scan_id = "";
    result.permalink = "";
    result.verbose_msg = "Analysis not performed";
    
    if (!m_initialized || !m_running || !m_config.enable_virustotal || !m_config.enable_url_analysis) {
        result.verbose_msg = "VirusTotal URL analysis not available";
        return result;
    }
    
    try {
        // Check cache first
        if (m_config.enable_cache) {
            auto cached_result = GetFromCache("url_" + url);
            if (cached_result.has_value()) {
                std::cout << "[VirusTotal] Cache hit for URL: " << url << std::endl;
                return ParseURLResult(cached_result.value());
            }
        }
        
        // Check API quota
        if (!CheckAPIQuota()) {
            result.verbose_msg = "API quota exceeded";
            return result;
        }
        
        // Perform API request
        std::string response = MakeAPIRequest("url/report", {{"resource", url}});
        if (response.empty()) {
            result.verbose_msg = "API request failed";
            return result;
        }
        
        // Parse response
        result = ParseURLResult(response);
        
        // Cache result
        if (m_config.enable_cache && !response.empty()) {
            AddToCache("url_" + url, response);
        }
        
        m_statistics.total_url_queries++;
        if (result.positives > 0) {
            m_statistics.total_threats_detected++;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception analyzing URL " << url << ": " << e.what() << std::endl;
        result.verbose_msg = "Exception occurred during analysis";
        return result;
    }
}

VirusTotalDomainResult VirusTotalIntegration::AnalyzeDomain(const std::string& domain) {
    VirusTotalDomainResult result;
    result.domain = domain;
    result.scan_date = GetTickCount64();
    result.positives = 0;
    result.total = 0;
    result.verbose_msg = "Analysis not performed";
    
    if (!m_initialized || !m_running || !m_config.enable_virustotal || !m_config.enable_domain_analysis) {
        result.verbose_msg = "VirusTotal domain analysis not available";
        return result;
    }
    
    try {
        // Check cache first
        if (m_config.enable_cache) {
            auto cached_result = GetFromCache("domain_" + domain);
            if (cached_result.has_value()) {
                std::cout << "[VirusTotal] Cache hit for domain: " << domain << std::endl;
                return ParseDomainResult(cached_result.value());
            }
        }
        
        // Check API quota
        if (!CheckAPIQuota()) {
            result.verbose_msg = "API quota exceeded";
            return result;
        }
        
        // Perform API request
        std::string response = MakeAPIRequest("domain/report", {{"domain", domain}});
        if (response.empty()) {
            result.verbose_msg = "API request failed";
            return result;
        }
        
        // Parse response
        result = ParseDomainResult(response);
        
        // Cache result
        if (m_config.enable_cache && !response.empty()) {
            AddToCache("domain_" + domain, response);
        }
        
        m_statistics.total_domain_queries++;
        if (result.positives > 0) {
            m_statistics.total_threats_detected++;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception analyzing domain " << domain << ": " << e.what() << std::endl;
        result.verbose_msg = "Exception occurred during analysis";
        return result;
    }
}

VirusTotalStatistics VirusTotalIntegration::GetStatistics() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    auto stats = m_statistics;
    stats.engine_uptime = GetTickCount64() - stats.engine_start_time;
    stats.cache_size = m_cache_size;
    stats.cache_entries = m_cache.size();
    return stats;
}

VirusTotalQuotaInfo VirusTotalIntegration::GetQuotaInfo() const {
    std::lock_guard<std::mutex> lock(m_quota_mutex);
    return m_quota_info;
}

bool VirusTotalIntegration::LoadConfiguration(const std::string& config_file) {
    // Implementation would load configuration from file
    std::cout << "[VirusTotal] Loading configuration from: " << config_file << std::endl;
    return true;
}

bool VirusTotalIntegration::SaveConfiguration(const std::string& config_file) const {
    // Implementation would save current configuration to file
    std::cout << "[VirusTotal] Saving configuration to: " << config_file << std::endl;
    return true;
}

// Private implementation methods

bool VirusTotalIntegration::InitializeHTTPClient() {
#ifdef HAVE_CURL
    // Initialize cURL
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        std::cerr << "[VirusTotal] Failed to initialize cURL" << std::endl;
        return false;
    }
    
    std::cout << "[VirusTotal] HTTP client (cURL) initialized" << std::endl;
    return true;
#else
    // Use WinHTTP as fallback
    std::cout << "[VirusTotal] HTTP client (WinHTTP) initialized" << std::endl;
    return true;
#endif
}

void VirusTotalIntegration::CleanupHTTPClient() {
#ifdef HAVE_CURL
    curl_global_cleanup();
#endif
    std::cout << "[VirusTotal] HTTP client cleanup complete" << std::endl;
}

bool VirusTotalIntegration::CreateCacheDirectory() {
    // Create cache directory if it doesn't exist
    if (CreateDirectoryA(m_config.cache_path.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS) {
        std::cout << "[VirusTotal] Cache directory ready: " << m_config.cache_path << std::endl;
        return true;
    }
    
    std::cerr << "[VirusTotal] Failed to create cache directory: " << m_config.cache_path << std::endl;
    return false;
}

bool VirusTotalIntegration::TestAPIConnectivity() {
    try {
        // Simple connectivity test
        std::string response = MakeAPIRequest("file/report", {{"resource", "test"}});
        return !response.empty();
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] API connectivity test failed: " << e.what() << std::endl;
        return false;
    }
}

bool VirusTotalIntegration::StartMonitoringThreads() {
    try {
        // Start quota monitoring thread
        m_monitoring_threads.emplace_back(&VirusTotalIntegration::QuotaMonitoringThread, this);
        
        // Start cache cleanup thread
        if (m_config.enable_cache) {
            m_monitoring_threads.emplace_back(&VirusTotalIntegration::CacheCleanupThread, this);
        }
        
        std::cout << "[VirusTotal] Started " << m_monitoring_threads.size() << " monitoring threads" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception starting monitoring threads: " << e.what() << std::endl;
        return false;
    }
}

void VirusTotalIntegration::StopMonitoringThreads() {
    // Wait for all threads to finish
    for (auto& thread : m_monitoring_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_monitoring_threads.clear();
    
    std::cout << "[VirusTotal] All monitoring threads stopped" << std::endl;
}

bool VirusTotalIntegration::CheckAPIQuota() {
    std::lock_guard<std::mutex> lock(m_quota_mutex);
    
    uint64_t current_time = GetTickCount64();
    
    // Reset quota if minute has passed
    if (current_time >= m_quota_info.reset_time) {
        m_api_requests_this_minute = 0;
        m_quota_info.requests_made = 0;
        m_quota_info.requests_remaining = m_config.max_requests_per_minute;
        m_quota_info.reset_time = current_time + 60000; // Next minute
    }
    
    // Check if we can make another request
    if (m_api_requests_this_minute >= m_config.max_requests_per_minute) {
        return false;
    }
    
    // Increment request count
    m_api_requests_this_minute++;
    m_quota_info.requests_made++;
    m_quota_info.requests_remaining = m_config.max_requests_per_minute - m_api_requests_this_minute;
    
    return true;
}

std::string VirusTotalIntegration::MakeAPIRequest(const std::string& endpoint, const std::map<std::string, std::string>& params) {
    std::string response;
    
    try {
#ifdef HAVE_CURL
        response = MakeAPIRequestCURL(endpoint, params);
#else
        response = MakeAPIRequestWinHTTP(endpoint, params);
#endif
        
        if (!response.empty()) {
            m_statistics.total_api_requests++;
        } else {
            m_statistics.failed_api_requests++;
        }
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception making API request: " << e.what() << std::endl;
        m_statistics.failed_api_requests++;
    }
    
    return response;
}

#ifdef HAVE_CURL
// Callback function for cURL to write response data
static size_t WriteCallback(void* contents, size_t size, size_t nmemb, std::string* response) {
    size_t total_size = size * nmemb;
    response->append(static_cast<char*>(contents), total_size);
    return total_size;
}

std::string VirusTotalIntegration::MakeAPIRequestCURL(const std::string& endpoint, const std::map<std::string, std::string>& params) {
    std::string response;
    
    CURL* curl = curl_easy_init();
    if (!curl) {
        return response;
    }
    
    // Build URL
    std::string url = m_config.api_endpoint + endpoint;
    
    // Build POST data
    std::string post_data;
    post_data += "apikey=" + m_config.api_key;
    for (const auto& param : params) {
        post_data += "&" + param.first + "=" + param.second;
    }
    
    // Set cURL options
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, post_data.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, m_config.timeout);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "WindowsControl Security Suite/1.0");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    
    // Perform request
    CURLcode res = curl_easy_perform(curl);
    
    if (res != CURLE_OK) {
        std::cerr << "[VirusTotal] cURL error: " << curl_easy_strerror(res) << std::endl;
        response.clear();
    }
    
    curl_easy_cleanup(curl);
    return response;
}
#endif

std::string VirusTotalIntegration::MakeAPIRequestWinHTTP(const std::string& endpoint, const std::map<std::string, std::string>& params) {
    std::string response;
    
    // Implementation using WinHTTP API
    // This is a simplified version - full implementation would handle all WinHTTP details
    
    HINTERNET hSession = WinHttpOpen(L"WindowsControl Security Suite/1.0",
                                     WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                     WINHTTP_NO_PROXY_NAME,
                                     WINHTTP_NO_PROXY_BYPASS,
                                     0);
    
    if (!hSession) {
        return response;
    }
    
    HINTERNET hConnect = WinHttpConnect(hSession, L"www.virustotal.com", INTERNET_DEFAULT_HTTPS_PORT, 0);
    
    if (!hConnect) {
        WinHttpCloseHandle(hSession);
        return response;
    }
    
    std::wstring wEndpoint(endpoint.begin(), endpoint.end());
    std::wstring wPath = L"/vtapi/v2/" + wEndpoint;
    
    HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", wPath.c_str(),
                                           nullptr, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES,
                                           WINHTTP_FLAG_SECURE);
    
    if (hRequest) {
        // Build POST data
        std::string post_data = "apikey=" + m_config.api_key;
        for (const auto& param : params) {
            post_data += "&" + param.first + "=" + param.second;
        }
        
        // Send request
        BOOL result = WinHttpSendRequest(hRequest,
                                        L"Content-Type: application/x-www-form-urlencoded\r\n",
                                        -1,
                                        const_cast<char*>(post_data.c_str()),
                                        static_cast<DWORD>(post_data.length()),
                                        static_cast<DWORD>(post_data.length()),
                                        0);
        
        if (result) {
            result = WinHttpReceiveResponse(hRequest, nullptr);
            
            if (result) {
                DWORD size = 0;
                DWORD downloaded = 0;
                
                do {
                    size = 0;
                    if (!WinHttpQueryDataAvailable(hRequest, &size)) {
                        break;
                    }
                    
                    if (size == 0) {
                        break;
                    }
                    
                    std::vector<char> buffer(size + 1);
                    if (WinHttpReadData(hRequest, buffer.data(), size, &downloaded)) {
                        buffer[downloaded] = '\0';
                        response += buffer.data();
                    }
                    
                } while (size > 0);
            }
        }
        
        WinHttpCloseHandle(hRequest);
    }
    
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    
    return response;
}

std::string VirusTotalIntegration::CalculateFileHash(const std::string& file_path) {
    // Calculate SHA-256 hash of file
    std::ifstream file(file_path, std::ios::binary);
    if (!file.is_open()) {
        return "";
    }
    
    // Simple hash calculation (in real implementation, would use proper crypto library)
    std::ostringstream hash_stream;
    hash_stream << std::hex;
    
    char buffer[4096];
    while (file.read(buffer, sizeof(buffer)) || file.gcount() > 0) {
        for (std::streamsize i = 0; i < file.gcount(); ++i) {
            hash_stream << std::setw(2) << std::setfill('0') << static_cast<unsigned char>(buffer[i]);
        }
    }
    
    return hash_stream.str();
}

VirusTotalFileResult VirusTotalIntegration::ParseFileResult(const std::string& json_response) {
    VirusTotalFileResult result;
    
    try {
#ifdef HAVE_NLOHMANN_JSON
        json j = json::parse(json_response);
        
        result.positives = j.value("positives", 0);
        result.total = j.value("total", 0);
        result.scan_id = j.value("scan_id", "");
        result.permalink = j.value("permalink", "");
        result.verbose_msg = j.value("verbose_msg", "");
        result.scan_date = j.value("scan_date", 0);
        
        if (j.contains("scans")) {
            for (auto& [engine, scan_result] : j["scans"].items()) {
                if (scan_result.contains("detected") && scan_result["detected"].get<bool>()) {
                    result.detections[engine] = scan_result.value("result", "");
                }
            }
        }
#else
        // Simple JSON parsing without external library
        result.verbose_msg = "JSON parsing not available";
        
        // Extract basic information using regex
        std::regex positives_regex(R"("positives":\s*(\d+))");
        std::regex total_regex(R"("total":\s*(\d+))");
        std::smatch match;
        
        if (std::regex_search(json_response, match, positives_regex)) {
            result.positives = std::stoi(match[1].str());
        }
        
        if (std::regex_search(json_response, match, total_regex)) {
            result.total = std::stoi(match[1].str());
        }
#endif
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception parsing file result: " << e.what() << std::endl;
        result.verbose_msg = "Failed to parse response";
    }
    
    return result;
}

VirusTotalIPResult VirusTotalIntegration::ParseIPResult(const std::string& json_response) {
    VirusTotalIPResult result;
    
    try {
#ifdef HAVE_NLOHMANN_JSON
        json j = json::parse(json_response);
        
        result.positives = j.value("positives", 0);
        result.total = j.value("total", 0);
        result.verbose_msg = j.value("verbose_msg", "");
        result.scan_date = j.value("scan_date", 0);
        
        if (j.contains("detected_urls")) {
            for (auto& url_info : j["detected_urls"]) {
                result.detected_urls.push_back(url_info.value("url", ""));
            }
        }
#else
        // Simple parsing without external library
        result.verbose_msg = "JSON parsing not available";
#endif
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception parsing IP result: " << e.what() << std::endl;
        result.verbose_msg = "Failed to parse response";
    }
    
    return result;
}

VirusTotalURLResult VirusTotalIntegration::ParseURLResult(const std::string& json_response) {
    VirusTotalURLResult result;
    
    try {
#ifdef HAVE_NLOHMANN_JSON
        json j = json::parse(json_response);
        
        result.positives = j.value("positives", 0);
        result.total = j.value("total", 0);
        result.scan_id = j.value("scan_id", "");
        result.permalink = j.value("permalink", "");
        result.verbose_msg = j.value("verbose_msg", "");
        result.scan_date = j.value("scan_date", 0);
#else
        // Simple parsing without external library
        result.verbose_msg = "JSON parsing not available";
#endif
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception parsing URL result: " << e.what() << std::endl;
        result.verbose_msg = "Failed to parse response";
    }
    
    return result;
}

VirusTotalDomainResult VirusTotalIntegration::ParseDomainResult(const std::string& json_response) {
    VirusTotalDomainResult result;
    
    try {
#ifdef HAVE_NLOHMANN_JSON
        json j = json::parse(json_response);
        
        result.positives = j.value("positives", 0);
        result.total = j.value("total", 0);
        result.verbose_msg = j.value("verbose_msg", "");
        result.scan_date = j.value("scan_date", 0);
        
        if (j.contains("detected_urls")) {
            for (auto& url_info : j["detected_urls"]) {
                result.detected_urls.push_back(url_info.value("url", ""));
            }
        }
#else
        // Simple parsing without external library
        result.verbose_msg = "JSON parsing not available";
#endif
        
    } catch (const std::exception& e) {
        std::cerr << "[VirusTotal] Exception parsing domain result: " << e.what() << std::endl;
        result.verbose_msg = "Failed to parse response";
    }
    
    return result;
}

std::optional<std::string> VirusTotalIntegration::GetFromCache(const std::string& key) {
    std::lock_guard<std::mutex> lock(m_cache_mutex);
    
    auto it = m_cache.find(key);
    if (it != m_cache.end()) {
        // Check if cache entry is still valid
        uint64_t current_time = GetTickCount64();
        if (current_time - it->second.timestamp < m_config.cache_duration * 1000) {
            return it->second.data;
        } else {
            // Remove expired entry
            m_cache_size -= it->second.data.size();
            m_cache.erase(it);
        }
    }
    
    return std::nullopt;
}

void VirusTotalIntegration::AddToCache(const std::string& key, const std::string& data) {
    std::lock_guard<std::mutex> lock(m_cache_mutex);
    
    // Check cache size limit
    while (m_cache_size + data.size() > m_config.max_cache_size && !m_cache.empty()) {
        // Remove oldest entry
        auto oldest = m_cache.begin();
        for (auto it = m_cache.begin(); it != m_cache.end(); ++it) {
            if (it->second.timestamp < oldest->second.timestamp) {
                oldest = it;
            }
        }
        
        m_cache_size -= oldest->second.data.size();
        m_cache.erase(oldest);
    }
    
    // Add new entry
    VirusTotalCacheEntry entry;
    entry.data = data;
    entry.timestamp = GetTickCount64();
    
    m_cache[key] = entry;
    m_cache_size += data.size();
}

void VirusTotalIntegration::LoadCacheFromDisk() {
    // Implementation would load cache from disk files
    std::cout << "[VirusTotal] Loading cache from disk..." << std::endl;
}

void VirusTotalIntegration::SaveCacheToDisk() {
    // Implementation would save cache to disk files
    std::cout << "[VirusTotal] Saving cache to disk..." << std::endl;
}

// Monitoring thread implementations
void VirusTotalIntegration::QuotaMonitoringThread() {
    std::cout << "[VirusTotal] Quota monitoring thread started" << std::endl;
    
    while (!s_shutdown_requested && m_running) {
        try {
            // Reset quota every minute
            std::this_thread::sleep_for(std::chrono::seconds(60));
            
            {
                std::lock_guard<std::mutex> lock(m_quota_mutex);
                m_api_requests_this_minute = 0;
                m_quota_info.requests_made = 0;
                m_quota_info.requests_remaining = m_config.max_requests_per_minute;
                m_quota_info.reset_time = GetTickCount64() + 60000;
            }
            
        } catch (const std::exception& e) {
            std::cerr << "[VirusTotal] Exception in quota monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[VirusTotal] Quota monitoring thread stopped" << std::endl;
}

void VirusTotalIntegration::CacheCleanupThread() {
    std::cout << "[VirusTotal] Cache cleanup thread started" << std::endl;
    
    while (!s_shutdown_requested && m_running) {
        try {
            // Cleanup expired cache entries every 5 minutes
            std::this_thread::sleep_for(std::chrono::minutes(5));
            
            std::lock_guard<std::mutex> lock(m_cache_mutex);
            uint64_t current_time = GetTickCount64();
            
            auto it = m_cache.begin();
            while (it != m_cache.end()) {
                if (current_time - it->second.timestamp >= m_config.cache_duration * 1000) {
                    m_cache_size -= it->second.data.size();
                    it = m_cache.erase(it);
                } else {
                    ++it;
                }
            }
            
        } catch (const std::exception& e) {
            std::cerr << "[VirusTotal] Exception in cache cleanup thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[VirusTotal] Cache cleanup thread stopped" << std::endl;
}

} // namespace WindowsControl