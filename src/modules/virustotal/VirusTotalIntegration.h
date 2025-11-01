/*
 * WindowsControl VirusTotal Integration Header
 * Advanced threat intelligence integration following NMC-Total pattern
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#ifndef WINDOWSCONTROL_VIRUSTOTAL_INTEGRATION_H
#define WINDOWSCONTROL_VIRUSTOTAL_INTEGRATION_H

#include <windows.h>
#include <winhttp.h>
#include <string>
#include <vector>
#include <memory>
#include <map>
#include <unordered_map>
#include <atomic>
#include <mutex>
#include <thread>
#include <chrono>
#include <queue>
#include <future>
#include <functional>

#pragma comment(lib, "winhttp.lib")

namespace WindowsControl {

// VirusTotal scan result structure
struct VirusTotalScanResult {
    std::string resource_id;
    std::string scan_id;
    std::string permalink;
    std::chrono::system_clock::time_point scan_date;
    int positives;
    int total;
    std::string md5;
    std::string sha1;
    std::string sha256;
    std::map<std::string, std::string> scans;
    bool verbose_msg_available;
    std::string verbose_msg;
    double threat_score;
    std::vector<std::string> threat_names;
    std::vector<std::string> threat_categories;
};

// IP address analysis result
struct IPAnalysisResult {
    std::string ip_address;
    std::string country;
    std::string asn;
    std::string as_owner;
    std::vector<std::string> detected_urls;
    std::vector<std::string> detected_samples;
    std::vector<std::string> detected_communicating_samples;
    std::vector<std::string> detected_downloaded_samples;
    std::vector<std::string> detected_referrer_samples;
    int positives;
    int total;
    std::chrono::system_clock::time_point last_analysis_date;
    double reputation_score;
    bool is_malicious;
    std::vector<std::string> categories;
};

// URL analysis result
struct URLAnalysisResult {
    std::string url;
    std::string scan_id;
    std::string permalink;
    std::chrono::system_clock::time_point scan_date;
    int positives;
    int total;
    std::map<std::string, std::string> scans;
    std::string filescan_id;
    double threat_score;
    bool is_malicious;
    std::vector<std::string> threat_categories;
};

// Domain analysis result
struct DomainAnalysisResult {
    std::string domain;
    std::vector<std::string> detected_urls;
    std::vector<std::string> detected_communicating_samples;
    std::vector<std::string> detected_downloaded_samples;
    std::vector<std::string> detected_referrer_samples;
    std::vector<std::string> subdomains;
    std::vector<std::string> resolutions;
    std::chrono::system_clock::time_point whois_timestamp;
    std::string whois;
    double reputation_score;
    bool is_malicious;
    std::vector<std::string> categories;
};

// File submission result
struct FileSubmissionResult {
    std::string scan_id;
    std::string sha1;
    std::string sha256;
    std::string md5;
    std::string permalink;
    std::string resource;
    int response_code;
    std::string verbose_msg;
    std::chrono::system_clock::time_point submission_time;
};

// Threat intelligence data
struct ThreatIntelligenceData {
    std::string indicator;
    std::string indicator_type; // file, ip, url, domain
    std::string threat_type;
    std::string malware_family;
    std::vector<std::string> tags;
    double confidence_score;
    std::chrono::system_clock::time_point first_seen;
    std::chrono::system_clock::time_point last_seen;
    std::string source;
    std::map<std::string, std::string> attributes;
};

// API quota information
struct APIQuotaInfo {
    int requests_per_minute;
    int requests_per_day;
    int requests_per_month;
    int current_minute_requests;
    int current_day_requests;
    int current_month_requests;
    std::chrono::system_clock::time_point quota_reset_time;
    bool is_premium;
};

// Cache entry structure
struct CacheEntry {
    std::string key;
    std::string data;
    std::chrono::system_clock::time_point timestamp;
    std::chrono::system_clock::time_point expiry_time;
    bool is_valid;
};

class VirusTotalIntegration {
public:
    enum class ScanType {
        FILE_SCAN,
        URL_SCAN,
        IP_ANALYSIS,
        DOMAIN_ANALYSIS,
        HASH_LOOKUP
    };
    
    enum class Priority {
        LOW = 1,
        NORMAL = 2,
        HIGH = 3,
        CRITICAL = 4
    };
    
    VirusTotalIntegration();
    ~VirusTotalIntegration();
    
    // Initialization and configuration
    bool Initialize(const std::string& api_key);
    void Shutdown();
    bool IsInitialized() const { return is_initialized_; }
    
    // API key management
    void SetAPIKey(const std::string& api_key);
    std::string GetAPIKey() const { return api_key_; }
    bool ValidateAPIKey();
    
    // File analysis
    std::future<VirusTotalScanResult> ScanFileAsync(const std::string& file_path, Priority priority = Priority::NORMAL);
    VirusTotalScanResult ScanFile(const std::string& file_path);
    std::future<VirusTotalScanResult> GetFileReportAsync(const std::string& resource);
    VirusTotalScanResult GetFileReport(const std::string& resource);
    std::future<FileSubmissionResult> SubmitFileAsync(const std::string& file_path);
    FileSubmissionResult SubmitFile(const std::string& file_path);
    
    // Hash lookup
    std::future<VirusTotalScanResult> LookupHashAsync(const std::string& hash);
    VirusTotalScanResult LookupHash(const std::string& hash);
    std::vector<VirusTotalScanResult> LookupMultipleHashes(const std::vector<std::string>& hashes);
    
    // URL analysis
    std::future<URLAnalysisResult> ScanURLAsync(const std::string& url, Priority priority = Priority::NORMAL);
    URLAnalysisResult ScanURL(const std::string& url);
    std::future<URLAnalysisResult> GetURLReportAsync(const std::string& resource);
    URLAnalysisResult GetURLReport(const std::string& resource);
    
    // IP address analysis
    std::future<IPAnalysisResult> AnalyzeIPAsync(const std::string& ip_address);
    IPAnalysisResult AnalyzeIP(const std::string& ip_address);
    std::vector<IPAnalysisResult> AnalyzeMultipleIPs(const std::vector<std::string>& ip_addresses);
    
    // Domain analysis
    std::future<DomainAnalysisResult> AnalyzeDomainAsync(const std::string& domain);
    DomainAnalysisResult AnalyzeDomain(const std::string& domain);
    std::vector<DomainAnalysisResult> AnalyzeMultipleDomains(const std::vector<std::string>& domains);
    
    // Threat intelligence
    std::vector<ThreatIntelligenceData> GetThreatIntelligence(const std::string& indicator);
    void UpdateThreatIntelligenceDatabase();
    bool IsIndicatorMalicious(const std::string& indicator, const std::string& type);
    double GetThreatScore(const std::string& indicator, const std::string& type);
    
    // Batch operations
    std::vector<std::future<VirusTotalScanResult>> BatchScanFiles(const std::vector<std::string>& file_paths);
    std::vector<std::future<URLAnalysisResult>> BatchScanURLs(const std::vector<std::string>& urls);
    std::vector<std::future<IPAnalysisResult>> BatchAnalyzeIPs(const std::vector<std::string>& ip_addresses);
    
    // Real-time monitoring
    void StartRealTimeMonitoring();
    void StopRealTimeMonitoring();
    bool IsRealTimeMonitoringActive() const { return real_time_monitoring_active_; }
    void MonitorProcess(DWORD process_id);
    void MonitorNetworkConnections();
    void MonitorFileOperations();
    
    // Cache management
    void EnableCache(bool enable);
    bool IsCacheEnabled() const { return cache_enabled_; }
    void SetCacheExpiry(std::chrono::seconds expiry_time);
    void ClearCache();
    size_t GetCacheSize() const;
    
    // API quota management
    APIQuotaInfo GetQuotaInfo() const;
    bool IsQuotaAvailable() const;
    void WaitForQuotaReset();
    
    // Statistics and reporting
    struct Statistics {
        std::atomic<uint64_t> total_file_scans{0};
        std::atomic<uint64_t> total_url_scans{0};
        std::atomic<uint64_t> total_ip_analyses{0};
        std::atomic<uint64_t> total_domain_analyses{0};
        std::atomic<uint64_t> total_hash_lookups{0};
        std::atomic<uint64_t> total_api_requests{0};
        std::atomic<uint64_t> successful_requests{0};
        std::atomic<uint64_t> failed_requests{0};
        std::atomic<uint64_t> cache_hits{0};
        std::atomic<uint64_t> cache_misses{0};
        std::atomic<uint64_t> threats_detected{0};
        std::atomic<uint64_t> false_positives{0};
        std::chrono::steady_clock::time_point service_start_time;
        std::chrono::steady_clock::time_point last_request_time;
        double average_response_time_ms{0.0};
        double current_quota_usage_percent{0.0};
    };
    
    Statistics GetStatistics() const { return statistics_; }
    std::string GenerateReport() const;
    
    // Configuration
    struct Configuration {
        std::string api_key;
        std::string api_base_url = "https://www.virustotal.com/vtapi/v2/";
        int max_concurrent_requests = 4;
        int request_timeout_seconds = 30;
        int retry_attempts = 3;
        int retry_delay_seconds = 5;
        bool enable_cache = true;
        std::chrono::seconds cache_expiry_time{3600}; // 1 hour
        bool enable_real_time_monitoring = true;
        bool enable_automatic_submission = false;
        bool enable_threat_intelligence = true;
        double threat_score_threshold = 0.5;
        int max_file_size_mb = 32;
        std::string cache_directory = "C:\\WindowsControl\\Cache\\VirusTotal";
        std::string threat_intel_db_path = "C:\\WindowsControl\\Database\\threat_intel.db";
        std::vector<std::string> monitored_file_extensions = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1"};
        std::vector<std::string> excluded_directories = {"C:\\Windows\\System32", "C:\\Windows\\SysWOW64"};
    };
    
    Configuration& GetConfiguration() { return config_; }
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file);

private:
    // Internal initialization
    bool InitializeHTTPClient();
    bool InitializeCache();
    bool InitializeThreatIntelligenceDB();
    bool InitializeRealTimeMonitoring();
    
    // HTTP communication
    std::string MakeHTTPRequest(const std::string& endpoint, const std::string& method, 
                               const std::string& data = "", const std::map<std::string, std::string>& headers = {});
    std::string MakeGETRequest(const std::string& endpoint, const std::map<std::string, std::string>& params = {});
    std::string MakePOSTRequest(const std::string& endpoint, const std::string& data, 
                               const std::map<std::string, std::string>& headers = {});
    bool UploadFile(const std::string& endpoint, const std::string& file_path, std::string& response);
    
    // JSON parsing
    VirusTotalScanResult ParseFileScanResult(const std::string& json_response);
    URLAnalysisResult ParseURLScanResult(const std::string& json_response);
    IPAnalysisResult ParseIPAnalysisResult(const std::string& json_response);
    DomainAnalysisResult ParseDomainAnalysisResult(const std::string& json_response);
    FileSubmissionResult ParseFileSubmissionResult(const std::string& json_response);
    
    // Cache operations
    bool GetFromCache(const std::string& key, std::string& data);
    void StoreInCache(const std::string& key, const std::string& data, std::chrono::seconds expiry = std::chrono::seconds(3600));
    void CleanupExpiredCache();
    std::string GenerateCacheKey(const std::string& resource, ScanType type);
    
    // Quota management
    void UpdateQuotaUsage();
    bool CheckQuotaLimit();
    void WaitForQuotaAvailability();
    
    // Real-time monitoring threads
    void ProcessMonitoringThread();
    void NetworkMonitoringThread();
    void FileMonitoringThread();
    void ThreatIntelligenceUpdateThread();
    
    // File operations
    std::string CalculateFileHash(const std::string& file_path, const std::string& algorithm = "sha256");
    std::string CalculateMD5(const std::string& file_path);
    std::string CalculateSHA1(const std::string& file_path);
    std::string CalculateSHA256(const std::string& file_path);
    bool IsFileMonitored(const std::string& file_path);
    
    // Network operations
    std::vector<std::string> GetActiveNetworkConnections();
    std::vector<std::string> ExtractIPAddresses(const std::vector<std::string>& connections);
    std::vector<std::string> ExtractDomains(const std::vector<std::string>& connections);
    
    // Threat intelligence operations
    void LoadThreatIntelligenceFromDB();
    void SaveThreatIntelligenceToDB();
    void UpdateThreatIndicator(const ThreatIntelligenceData& data);
    bool IsThreatIndicatorCached(const std::string& indicator, const std::string& type);
    
    // Utility functions
    std::string URLEncode(const std::string& value);
    std::string Base64Encode(const std::vector<BYTE>& data);
    std::vector<BYTE> Base64Decode(const std::string& encoded);
    std::string GenerateRequestID();
    void LogAPIRequest(const std::string& endpoint, const std::string& method, int response_code);
    void LogInfo(const std::string& message);
    void LogWarning(const std::string& message);
    void LogError(const std::string& message);
    
    // Member variables
    std::atomic<bool> is_initialized_;
    std::atomic<bool> real_time_monitoring_active_;
    std::atomic<bool> cache_enabled_;
    
    // Configuration
    Configuration config_;
    std::string api_key_;
    
    // HTTP client
    HINTERNET http_session_;
    HINTERNET http_connection_;
    
    // Statistics
    mutable Statistics statistics_;
    
    // Thread management
    std::vector<std::thread> monitoring_threads_;
    std::thread threat_intel_update_thread_;
    
    // Synchronization
    mutable std::mutex api_mutex_;
    mutable std::mutex cache_mutex_;
    mutable std::mutex quota_mutex_;
    mutable std::mutex statistics_mutex_;
    mutable std::mutex threat_intel_mutex_;
    
    // Cache storage
    std::unordered_map<std::string, CacheEntry> cache_storage_;
    
    // API quota tracking
    APIQuotaInfo quota_info_;
    std::chrono::steady_clock::time_point last_quota_reset_;
    
    // Threat intelligence database
    std::unordered_map<std::string, ThreatIntelligenceData> threat_intel_db_;
    
    // Request queue for rate limiting
    std::queue<std::chrono::steady_clock::time_point> request_timestamps_;
    
    // Performance monitoring
    std::chrono::steady_clock::time_point last_performance_update_;
    std::vector<double> response_times_;
};

} // namespace WindowsControl

#endif // WINDOWSCONTROL_VIRUSTOTAL_INTEGRATION_H