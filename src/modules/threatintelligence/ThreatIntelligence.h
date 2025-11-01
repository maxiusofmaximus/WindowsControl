#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <chrono>
#include <functional>
#include <thread>
#include <mutex>
#include <atomic>
#include <queue>
#include <regex>
#include <fstream>
#include <json/json.h>

namespace WindowsControl::ThreatIntelligence {

// Enumeraciones
enum class IOCType {
    IP_ADDRESS,
    DOMAIN,
    URL,
    FILE_HASH_MD5,
    FILE_HASH_SHA1,
    FILE_HASH_SHA256,
    EMAIL_ADDRESS,
    REGISTRY_KEY,
    MUTEX,
    USER_AGENT,
    SSL_CERTIFICATE,
    YARA_RULE,
    CVE,
    UNKNOWN
};

enum class ThreatType {
    MALWARE,
    BOTNET,
    C2_SERVER,
    PHISHING,
    EXPLOIT_KIT,
    APT,
    RANSOMWARE,
    TROJAN,
    BACKDOOR,
    SPYWARE,
    ADWARE,
    SUSPICIOUS_ACTIVITY,
    UNKNOWN
};

enum class ThreatSeverity {
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4
};

enum class FeedType {
    MISP,
    STIX_TAXII,
    JSON_FEED,
    CSV_FEED,
    XML_FEED,
    CUSTOM_API,
    OSINT,
    COMMERCIAL
};

enum class FeedStatus {
    ACTIVE,
    INACTIVE,
    ERROR,
    UPDATING,
    EXPIRED
};

enum class MatchConfidence {
    LOW = 25,
    MEDIUM = 50,
    HIGH = 75,
    VERY_HIGH = 90,
    CERTAIN = 100
};

enum class AnalysisStatus {
    PENDING,
    IN_PROGRESS,
    COMPLETED,
    FAILED,
    EXPIRED
};

enum class EnrichmentType {
    GEOLOCATION,
    WHOIS,
    DNS_RESOLUTION,
    REPUTATION_SCORE,
    MALWARE_FAMILY,
    CAMPAIGN_ATTRIBUTION,
    ACTOR_ATTRIBUTION
};

// Estructuras de datos
struct IOCIndicator {
    std::string ioc_id;
    IOCType type;
    std::string value;
    ThreatType threat_type;
    ThreatSeverity severity;
    MatchConfidence confidence;
    std::string description;
    std::string source_feed;
    std::string threat_actor;
    std::string campaign;
    std::string malware_family;
    std::vector<std::string> tags;
    std::chrono::system_clock::time_point first_seen;
    std::chrono::system_clock::time_point last_seen;
    std::chrono::system_clock::time_point expiration_time;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point updated_time;
    std::unordered_map<std::string, std::string> metadata;
    std::unordered_map<std::string, std::string> enrichment_data;
    bool is_active;
    bool is_whitelisted;
    uint64_t hit_count;
    double reputation_score;
    std::vector<std::string> references;
    std::string analyst_notes;
};

struct ThreatFeed {
    std::string feed_id;
    std::string name;
    std::string description;
    FeedType type;
    FeedStatus status;
    std::string url;
    std::string api_key;
    std::string username;
    std::string password;
    std::chrono::minutes update_interval;
    std::chrono::system_clock::time_point last_update;
    std::chrono::system_clock::time_point next_update;
    std::chrono::system_clock::time_point created_time;
    std::unordered_map<std::string, std::string> headers;
    std::unordered_map<std::string, std::string> parameters;
    std::string format; // json, xml, csv, stix
    std::string parser_config;
    bool is_enabled;
    bool requires_authentication;
    uint32_t total_indicators;
    uint32_t active_indicators;
    uint32_t error_count;
    std::string last_error;
    double reliability_score;
    std::vector<std::string> supported_ioc_types;
};

struct IOCMatch {
    std::string match_id;
    std::string ioc_id;
    IOCType ioc_type;
    std::string ioc_value;
    std::string matched_value;
    std::string data_source;
    std::string source_location;
    std::chrono::system_clock::time_point match_time;
    MatchConfidence confidence;
    ThreatSeverity severity;
    std::string context;
    std::unordered_map<std::string, std::string> metadata;
    bool is_false_positive;
    std::string analyst_notes;
    std::string remediation_action;
};

struct ThreatContext {
    std::string context_id;
    std::string threat_actor;
    std::string campaign;
    std::string malware_family;
    std::vector<std::string> ttps; // Tactics, Techniques, Procedures
    std::vector<std::string> related_iocs;
    std::string attribution_confidence;
    std::chrono::system_clock::time_point first_observed;
    std::chrono::system_clock::time_point last_observed;
    std::string description;
    std::vector<std::string> references;
    std::unordered_map<std::string, std::string> metadata;
};

struct EnrichmentData {
    std::string ioc_value;
    EnrichmentType type;
    std::unordered_map<std::string, std::string> data;
    std::chrono::system_clock::time_point enriched_time;
    std::chrono::system_clock::time_point expiration_time;
    std::string source;
    bool is_valid;
};

struct ThreatIntelligenceConfiguration {
    bool enable_automatic_updates;
    bool enable_enrichment;
    bool enable_reputation_scoring;
    bool enable_false_positive_detection;
    bool enable_ioc_expiration;
    bool enable_feed_validation;
    std::chrono::minutes default_update_interval;
    std::chrono::hours default_ioc_expiration;
    uint32_t max_concurrent_feeds;
    uint32_t max_indicators_per_feed;
    uint32_t max_enrichment_requests_per_minute;
    double minimum_confidence_threshold;
    double minimum_reputation_threshold;
    std::string storage_path;
    std::string backup_path;
    std::vector<std::string> whitelisted_sources;
    std::vector<std::string> blacklisted_sources;
    std::unordered_map<std::string, std::string> enrichment_apis;
};

struct ThreatIntelligenceStatistics {
    uint64_t total_indicators;
    uint64_t active_indicators;
    uint64_t expired_indicators;
    uint64_t whitelisted_indicators;
    uint64_t total_feeds;
    uint64_t active_feeds;
    uint64_t failed_feeds;
    uint64_t total_matches_today;
    uint64_t total_matches_week;
    uint64_t total_matches_month;
    uint64_t false_positives_today;
    uint64_t enrichment_requests_today;
    uint64_t feed_updates_today;
    std::chrono::system_clock::time_point last_update;
    std::unordered_map<std::string, uint64_t> matches_by_type;
    std::unordered_map<std::string, uint64_t> matches_by_severity;
    std::unordered_map<std::string, uint64_t> indicators_by_feed;
};

// Callbacks
using IOCMatchCallback = std::function<void(const IOCMatch&)>;
using FeedUpdateCallback = std::function<void(const std::string& feed_id, FeedStatus status)>;
using EnrichmentCallback = std::function<void(const std::string& ioc_id, const EnrichmentData&)>;

// Clases principales
class ThreatIntelligenceEngine {
public:
    ThreatIntelligenceEngine();
    ~ThreatIntelligenceEngine();

    // Lifecycle
    bool Initialize(const ThreatIntelligenceConfiguration& config);
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const;

    // Configuration
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file);
    ThreatIntelligenceConfiguration GetConfiguration() const;
    bool UpdateConfiguration(const ThreatIntelligenceConfiguration& config);

    // Feed management
    bool AddThreatFeed(const ThreatFeed& feed);
    bool RemoveThreatFeed(const std::string& feed_id);
    bool UpdateThreatFeed(const ThreatFeed& feed);
    std::vector<ThreatFeed> GetThreatFeeds() const;
    ThreatFeed GetThreatFeed(const std::string& feed_id) const;
    bool EnableFeed(const std::string& feed_id, bool enabled);
    bool UpdateFeed(const std::string& feed_id);
    bool UpdateAllFeeds();

    // IOC management
    bool AddIOC(const IOCIndicator& ioc);
    bool RemoveIOC(const std::string& ioc_id);
    bool UpdateIOC(const IOCIndicator& ioc);
    std::vector<IOCIndicator> GetIOCs() const;
    std::vector<IOCIndicator> GetActiveIOCs() const;
    IOCIndicator GetIOC(const std::string& ioc_id) const;
    std::vector<IOCIndicator> GetIOCsByType(IOCType type) const;
    std::vector<IOCIndicator> GetIOCsByFeed(const std::string& feed_id) const;
    bool WhitelistIOC(const std::string& ioc_id, const std::string& reason);
    bool BlacklistIOC(const std::string& ioc_id, const std::string& reason);

    // IOC matching and analysis
    std::vector<IOCMatch> CheckIOCs(const std::vector<std::string>& data);
    std::vector<IOCMatch> CheckIOC(const std::string& value, IOCType type = IOCType::UNKNOWN);
    bool IsIOCMatch(const std::string& value, IOCType type = IOCType::UNKNOWN);
    std::vector<IOCMatch> GetMatches(const std::chrono::system_clock::time_point& start_time,
                                   const std::chrono::system_clock::time_point& end_time);
    std::vector<IOCMatch> GetMatchesByType(IOCType type);
    std::vector<IOCMatch> GetMatchesBySeverity(ThreatSeverity severity);

    // Enrichment
    bool EnrichIOC(const std::string& ioc_id);
    bool EnrichIOCs(const std::vector<std::string>& ioc_ids);
    EnrichmentData GetEnrichmentData(const std::string& ioc_value, EnrichmentType type);
    std::vector<EnrichmentData> GetAllEnrichmentData(const std::string& ioc_value);

    // Threat context
    bool AddThreatContext(const ThreatContext& context);
    bool UpdateThreatContext(const ThreatContext& context);
    std::vector<ThreatContext> GetThreatContexts() const;
    ThreatContext GetThreatContext(const std::string& context_id) const;
    std::vector<ThreatContext> GetRelatedContexts(const std::string& ioc_id) const;

    // Analysis and reporting
    double CalculateReputationScore(const std::string& value, IOCType type);
    std::vector<IOCIndicator> GetTopThreats(uint32_t count = 10);
    std::vector<std::string> GetThreatActors() const;
    std::vector<std::string> GetCampaigns() const;
    std::vector<std::string> GetMalwareFamilies() const;

    // Statistics and metrics
    ThreatIntelligenceStatistics GetStatistics() const;
    std::unordered_map<std::string, uint64_t> GetFeedStatistics() const;
    std::unordered_map<std::string, uint64_t> GetIOCTypeStatistics() const;

    // Data management
    bool ExportIOCs(const std::string& file_path, const std::string& format = "json");
    bool ImportIOCs(const std::string& file_path, const std::string& format = "json");
    bool BackupData(const std::string& backup_path);
    bool RestoreData(const std::string& backup_path);
    bool CleanupExpiredIOCs();
    bool OptimizeDatabase();

    // Callbacks
    void SetIOCMatchCallback(IOCMatchCallback callback);
    void SetFeedUpdateCallback(FeedUpdateCallback callback);
    void SetEnrichmentCallback(EnrichmentCallback callback);

private:
    // Internal methods
    void WorkerThread();
    void FeedUpdateThread();
    void EnrichmentThread();
    void CleanupThread();
    void StatisticsThread();

    bool LoadDefaultFeeds();
    bool ParseFeedData(const std::string& feed_id, const std::string& data);
    bool ValidateIOC(const IOCIndicator& ioc);
    std::string GenerateIOCId();
    std::string GenerateMatchId();
    std::string GenerateContextId();
    uint64_t GetCurrentTimestamp();
    IOCType DetectIOCType(const std::string& value);
    bool IsValidIP(const std::string& ip);
    bool IsValidDomain(const std::string& domain);
    bool IsValidHash(const std::string& hash, const std::string& type);
    std::string NormalizeIOCValue(const std::string& value, IOCType type);

    // HTTP client methods
    std::string HttpGet(const std::string& url, const std::unordered_map<std::string, std::string>& headers = {});
    std::string HttpPost(const std::string& url, const std::string& data, 
                        const std::unordered_map<std::string, std::string>& headers = {});

    // Enrichment methods
    EnrichmentData EnrichGeolocation(const std::string& ip);
    EnrichmentData EnrichWhois(const std::string& domain);
    EnrichmentData EnrichDNS(const std::string& domain);
    EnrichmentData EnrichReputation(const std::string& value, IOCType type);

    // Member variables
    ThreatIntelligenceConfiguration config_;
    std::unordered_map<std::string, ThreatFeed> feeds_;
    std::unordered_map<std::string, IOCIndicator> iocs_;
    std::unordered_map<std::string, ThreatContext> contexts_;
    std::unordered_map<std::string, std::vector<EnrichmentData>> enrichment_cache_;
    std::vector<IOCMatch> recent_matches_;
    ThreatIntelligenceStatistics statistics_;

    // Threading
    std::atomic<bool> running_;
    std::atomic<bool> initialized_;
    std::vector<std::thread> worker_threads_;
    std::thread feed_update_thread_;
    std::thread enrichment_thread_;
    std::thread cleanup_thread_;
    std::thread statistics_thread_;

    // Synchronization
    mutable std::mutex feeds_mutex_;
    mutable std::mutex iocs_mutex_;
    mutable std::mutex contexts_mutex_;
    mutable std::mutex matches_mutex_;
    mutable std::mutex enrichment_mutex_;
    mutable std::mutex statistics_mutex_;

    // Work queues
    std::queue<std::string> feed_update_queue_;
    std::queue<std::string> enrichment_queue_;
    std::mutex feed_queue_mutex_;
    std::mutex enrichment_queue_mutex_;

    // Callbacks
    IOCMatchCallback ioc_match_callback_;
    FeedUpdateCallback feed_update_callback_;
    EnrichmentCallback enrichment_callback_;
};

// Utility classes
class FeedParser {
public:
    static std::vector<IOCIndicator> ParseMISP(const std::string& data);
    static std::vector<IOCIndicator> ParseSTIX(const std::string& data);
    static std::vector<IOCIndicator> ParseJSON(const std::string& data);
    static std::vector<IOCIndicator> ParseCSV(const std::string& data);
    static std::vector<IOCIndicator> ParseXML(const std::string& data);
};

class IOCValidator {
public:
    static bool ValidateIP(const std::string& ip);
    static bool ValidateDomain(const std::string& domain);
    static bool ValidateURL(const std::string& url);
    static bool ValidateHash(const std::string& hash, const std::string& type);
    static bool ValidateEmail(const std::string& email);
    static IOCType DetectType(const std::string& value);
};

class ThreatAnalyzer {
public:
    static double CalculateThreatScore(const IOCIndicator& ioc);
    static std::vector<std::string> ExtractTTPs(const ThreatContext& context);
    static std::string AttributeThreatActor(const std::vector<IOCIndicator>& iocs);
    static std::string IdentifyMalwareFamily(const std::vector<IOCIndicator>& iocs);
};

// Helper functions
std::string IOCTypeToString(IOCType type);
IOCType StringToIOCType(const std::string& type_str);
std::string ThreatTypeToString(ThreatType type);
ThreatType StringToThreatType(const std::string& type_str);
std::string ThreatSeverityToString(ThreatSeverity severity);
ThreatSeverity StringToThreatSeverity(const std::string& severity_str);
std::string FeedTypeToString(FeedType type);
FeedType StringToFeedType(const std::string& type_str);

} // namespace WindowsControl::ThreatIntelligence