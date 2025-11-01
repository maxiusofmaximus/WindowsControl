#pragma once

#include "ThreatIntelligence.h"
#include <curl/curl.h>
#include <openssl/ssl.h>
#include <websocketpp/config/asio_client.hpp>
#include <websocketpp/client.hpp>
#include <future>
#include <chrono>
#include <unordered_set>

namespace WindowsControl {
namespace ThreatIntelligence {

// Enumeraciones extendidas
enum class FeedConnectorType {
    REST_API,
    WEBSOCKET,
    SFTP,
    EMAIL_IMAP,
    RSS_FEED,
    GRAPHQL,
    GRPC,
    KAFKA,
    RABBITMQ,
    CUSTOM_PROTOCOL
};

enum class AuthenticationType {
    NONE,
    API_KEY,
    BEARER_TOKEN,
    BASIC_AUTH,
    OAUTH2,
    CERTIFICATE,
    CUSTOM_HEADER,
    JWT_TOKEN,
    HMAC_SIGNATURE
};

enum class DataFormat {
    JSON,
    XML,
    CSV,
    STIX_2_0,
    STIX_2_1,
    MISP_JSON,
    YARA_RULES,
    SNORT_RULES,
    IOC_PARSER,
    CUSTOM_FORMAT
};

enum class FeedPriority {
    LOW = 1,
    NORMAL = 2,
    HIGH = 3,
    CRITICAL = 4,
    EMERGENCY = 5
};

enum class CorrelationStrength {
    WEAK = 25,
    MODERATE = 50,
    STRONG = 75,
    VERY_STRONG = 90,
    DEFINITIVE = 100
};

enum class ThreatCampaignStatus {
    ACTIVE,
    DORMANT,
    CONCLUDED,
    MONITORING,
    UNKNOWN
};

enum class AttributionConfidence {
    LOW = 20,
    MEDIUM = 50,
    HIGH = 80,
    VERY_HIGH = 95
};

// Estructuras avanzadas
struct FeedConnector {
    std::string connector_id;
    std::string name;
    FeedConnectorType type;
    std::string endpoint_url;
    AuthenticationType auth_type;
    std::map<std::string, std::string> auth_credentials;
    std::map<std::string, std::string> headers;
    std::map<std::string, std::string> parameters;
    DataFormat data_format;
    FeedPriority priority;
    std::chrono::minutes update_interval;
    std::chrono::minutes timeout;
    int max_retries;
    std::chrono::minutes retry_delay;
    bool verify_ssl;
    std::string proxy_url;
    std::string user_agent;
    std::vector<std::string> supported_ioc_types;
    std::map<std::string, std::string> field_mappings;
    std::string custom_parser_script;
    bool rate_limit_enabled;
    int requests_per_minute;
    bool compression_enabled;
    std::string compression_type;
    std::chrono::system_clock::time_point last_successful_update;
    std::chrono::system_clock::time_point next_update_time;
    int consecutive_failures;
    double reliability_score;
    bool is_enabled;
    std::string status_message;
};

struct ThreatActor {
    std::string actor_id;
    std::string name;
    std::vector<std::string> aliases;
    std::string description;
    std::vector<std::string> associated_groups;
    std::string motivation;
    std::vector<std::string> target_sectors;
    std::vector<std::string> target_countries;
    std::vector<std::string> attack_patterns;
    std::vector<std::string> tools_used;
    std::vector<std::string> malware_families;
    AttributionConfidence attribution_confidence;
    std::chrono::system_clock::time_point first_observed;
    std::chrono::system_clock::time_point last_observed;
    std::map<std::string, std::string> metadata;
    std::vector<std::string> references;
    bool is_active;
};

struct ThreatCampaign {
    std::string campaign_id;
    std::string name;
    std::vector<std::string> aliases;
    std::string description;
    std::vector<std::string> associated_actors;
    std::vector<std::string> target_sectors;
    std::vector<std::string> target_countries;
    ThreatCampaignStatus status;
    std::chrono::system_clock::time_point start_date;
    std::chrono::system_clock::time_point end_date;
    std::vector<std::string> attack_patterns;
    std::vector<std::string> iocs;
    std::vector<std::string> malware_families;
    std::vector<std::string> tools_used;
    AttributionConfidence attribution_confidence;
    std::map<std::string, std::string> metadata;
    std::vector<std::string> references;
    double impact_score;
};

struct IOCCorrelation {
    std::string correlation_id;
    std::vector<std::string> related_iocs;
    CorrelationStrength strength;
    std::string correlation_type;
    std::string description;
    std::chrono::system_clock::time_point discovered_time;
    std::map<std::string, std::string> evidence;
    double confidence_score;
    std::string analyst_notes;
    bool is_validated;
};

struct ThreatIntelligenceReport {
    std::string report_id;
    std::string title;
    std::string summary;
    std::string content;
    std::vector<std::string> iocs;
    std::vector<std::string> campaigns;
    std::vector<std::string> actors;
    std::vector<std::string> malware_families;
    std::vector<std::string> attack_patterns;
    std::chrono::system_clock::time_point published_date;
    std::string source;
    std::string author;
    std::vector<std::string> tags;
    double relevance_score;
    std::map<std::string, std::string> metadata;
    std::vector<std::string> references;
};

struct FeedStatistics {
    std::string feed_id;
    uint64_t total_indicators_received;
    uint64_t unique_indicators;
    uint64_t active_indicators;
    uint64_t expired_indicators;
    uint64_t false_positives;
    uint64_t successful_updates;
    uint64_t failed_updates;
    std::chrono::system_clock::time_point last_update;
    std::chrono::minutes average_update_time;
    double data_quality_score;
    double reliability_score;
    std::map<std::string, uint64_t> ioc_type_distribution;
    std::map<std::string, uint64_t> threat_type_distribution;
};

struct EnhancedThreatIntelligenceConfig {
    // Configuración básica
    bool auto_update_enabled;
    std::chrono::minutes global_update_interval;
    int max_concurrent_updates;
    std::string storage_path;
    bool enable_caching;
    std::chrono::hours cache_expiration;
    
    // Configuración de conectores
    std::vector<FeedConnector> connectors;
    bool enable_real_time_feeds;
    bool enable_webhook_endpoints;
    int webhook_port;
    std::string webhook_secret;
    
    // Configuración de correlación
    bool enable_correlation_analysis;
    double correlation_threshold;
    std::chrono::minutes correlation_window;
    bool enable_campaign_tracking;
    bool enable_actor_attribution;
    
    // Configuración de calidad de datos
    bool enable_data_validation;
    bool enable_deduplication;
    double minimum_confidence_threshold;
    bool enable_false_positive_detection;
    
    // Configuración de integración
    std::map<std::string, std::string> external_apis;
    bool enable_enrichment_services;
    std::vector<std::string> enrichment_providers;
    
    // Configuración de notificaciones
    bool enable_real_time_alerts;
    std::vector<std::string> alert_channels;
    std::map<ThreatSeverity, bool> severity_filters;
    
    // Configuración de rendimiento
    int max_memory_usage_mb;
    int max_disk_usage_gb;
    bool enable_compression;
    bool enable_indexing;
    int worker_thread_count;
};

// Clase principal mejorada
class EnhancedThreatIntelligence {
public:
    // Constructor y destructor
    EnhancedThreatIntelligence();
    ~EnhancedThreatIntelligence();

    // Gestión del ciclo de vida
    bool Initialize(const EnhancedThreatIntelligenceConfig& config);
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const;

    // Configuración
    bool SetConfiguration(const EnhancedThreatIntelligenceConfig& config);
    EnhancedThreatIntelligenceConfig GetConfiguration() const;
    bool LoadConfigurationFromFile(const std::string& config_file);
    bool SaveConfigurationToFile(const std::string& config_file) const;

    // Gestión de conectores
    bool AddConnector(const FeedConnector& connector);
    bool RemoveConnector(const std::string& connector_id);
    bool UpdateConnector(const std::string& connector_id, const FeedConnector& connector);
    bool EnableConnector(const std::string& connector_id, bool enabled);
    std::vector<FeedConnector> GetConnectors() const;
    std::shared_ptr<FeedConnector> GetConnector(const std::string& connector_id) const;
    bool TestConnector(const std::string& connector_id);

    // Gestión de feeds en tiempo real
    bool StartRealTimeFeed(const std::string& connector_id);
    bool StopRealTimeFeed(const std::string& connector_id);
    bool IsRealTimeFeedActive(const std::string& connector_id) const;

    // Procesamiento de datos
    bool ProcessFeedData(const std::string& connector_id, const std::string& data);
    bool ProcessRealTimeData(const std::string& connector_id, const std::string& data);
    std::vector<IOCIndicator> ParseData(const std::string& data, DataFormat format);
    bool ValidateData(const std::vector<IOCIndicator>& indicators);

    // Análisis de correlación
    std::vector<IOCCorrelation> AnalyzeCorrelations(const std::vector<IOCIndicator>& indicators);
    std::vector<IOCCorrelation> FindRelatedIOCs(const std::string& ioc_id);
    bool AddCorrelation(const IOCCorrelation& correlation);
    std::vector<IOCCorrelation> GetCorrelations() const;

    // Gestión de actores de amenazas
    bool AddThreatActor(const ThreatActor& actor);
    bool UpdateThreatActor(const std::string& actor_id, const ThreatActor& actor);
    std::vector<ThreatActor> GetThreatActors() const;
    std::shared_ptr<ThreatActor> GetThreatActor(const std::string& actor_id) const;
    std::vector<ThreatActor> FindActorsByIOC(const std::string& ioc_value) const;

    // Gestión de campañas
    bool AddThreatCampaign(const ThreatCampaign& campaign);
    bool UpdateThreatCampaign(const std::string& campaign_id, const ThreatCampaign& campaign);
    std::vector<ThreatCampaign> GetThreatCampaigns() const;
    std::shared_ptr<ThreatCampaign> GetThreatCampaign(const std::string& campaign_id) const;
    std::vector<ThreatCampaign> FindCampaignsByIOC(const std::string& ioc_value) const;

    // Análisis avanzado
    double CalculateThreatScore(const std::vector<IOCIndicator>& indicators);
    std::vector<std::string> PredictNextTargets(const std::string& campaign_id);
    std::vector<IOCIndicator> GenerateHuntingHypotheses(const ThreatCampaign& campaign);
    std::map<std::string, double> AnalyzeThreatLandscape();

    // Enriquecimiento avanzado
    bool EnrichWithExternalSources(IOCIndicator& indicator);
    bool EnrichWithGeolocation(IOCIndicator& indicator);
    bool EnrichWithMalwareAnalysis(IOCIndicator& indicator);
    bool EnrichWithPassiveDNS(IOCIndicator& indicator);
    bool EnrichWithWHOIS(IOCIndicator& indicator);

    // Gestión de reportes
    bool AddThreatReport(const ThreatIntelligenceReport& report);
    std::vector<ThreatIntelligenceReport> GetReports() const;
    std::vector<ThreatIntelligenceReport> SearchReports(const std::string& query) const;
    std::vector<IOCIndicator> ExtractIOCsFromReport(const ThreatIntelligenceReport& report);

    // Webhooks y APIs
    bool StartWebhookServer();
    bool StopWebhookServer();
    bool RegisterWebhookEndpoint(const std::string& endpoint, const std::string& connector_id);
    bool ProcessWebhookData(const std::string& endpoint, const std::string& data);

    // Estadísticas y métricas
    std::map<std::string, FeedStatistics> GetFeedStatistics() const;
    std::map<std::string, uint64_t> GetThreatActorStatistics() const;
    std::map<std::string, uint64_t> GetCampaignStatistics() const;
    std::map<std::string, uint64_t> GetCorrelationStatistics() const;

    // Integración con el motor base
    bool IntegrateWithThreatIntelligenceEngine(ThreatIntelligenceEngine* engine);
    bool SyncWithBaseEngine();

    // Callbacks
    using ConnectorStatusCallback = std::function<void(const std::string&, bool, const std::string&)>;
    using CorrelationCallback = std::function<void(const IOCCorrelation&)>;
    using ThreatActorCallback = std::function<void(const ThreatActor&)>;
    using CampaignCallback = std::function<void(const ThreatCampaign&)>;

    void SetConnectorStatusCallback(ConnectorStatusCallback callback);
    void SetCorrelationCallback(CorrelationCallback callback);
    void SetThreatActorCallback(ThreatActorCallback callback);
    void SetCampaignCallback(CampaignCallback callback);

    // Exportación e importación
    bool ExportData(const std::string& file_path, const std::string& format = "json") const;
    bool ImportData(const std::string& file_path, const std::string& format = "json");
    bool BackupData(const std::string& backup_path) const;
    bool RestoreData(const std::string& backup_path);

private:
    // Estado interno
    std::atomic<bool> m_running;
    std::atomic<bool> m_webhook_server_running;
    mutable std::mutex m_mutex;
    
    // Configuración
    EnhancedThreatIntelligenceConfig m_config;
    
    // Almacenamiento de datos
    std::unordered_map<std::string, FeedConnector> m_connectors;
    std::unordered_map<std::string, ThreatActor> m_threat_actors;
    std::unordered_map<std::string, ThreatCampaign> m_threat_campaigns;
    std::unordered_map<std::string, IOCCorrelation> m_correlations;
    std::unordered_map<std::string, ThreatIntelligenceReport> m_reports;
    std::unordered_map<std::string, FeedStatistics> m_feed_statistics;
    
    // Gestión de hilos
    std::vector<std::thread> m_worker_threads;
    std::thread m_webhook_server_thread;
    std::condition_variable m_cv;
    
    // Colas de procesamiento
    std::queue<std::pair<std::string, std::string>> m_data_queue;
    std::queue<std::string> m_correlation_queue;
    std::queue<std::string> m_enrichment_queue;
    
    // Clientes de red
    CURL* m_curl_handle;
    websocketpp::client<websocketpp::config::asio_tls_client> m_websocket_client;
    
    // Integración
    ThreatIntelligenceEngine* m_base_engine;
    
    // Callbacks
    ConnectorStatusCallback m_connector_status_callback;
    CorrelationCallback m_correlation_callback;
    ThreatActorCallback m_threat_actor_callback;
    CampaignCallback m_campaign_callback;
    
    // Métodos internos
    void LoadDefaultConnectors();
    void InitializeNetworkClients();
    void CleanupNetworkClients();
    
    // Métodos de hilos
    void DataProcessingThread();
    void CorrelationAnalysisThread();
    void EnrichmentThread();
    void ConnectorMonitoringThread();
    void WebhookServerThread();
    void CleanupThread();
    
    // Métodos de conectores
    bool UpdateConnectorData(const std::string& connector_id);
    std::string FetchDataFromConnector(const FeedConnector& connector);
    bool AuthenticateConnector(const FeedConnector& connector, CURL* curl);
    bool HandleConnectorError(const std::string& connector_id, const std::string& error);
    
    // Métodos de análisis
    std::vector<IOCCorrelation> AnalyzeTemporalCorrelations(const std::vector<IOCIndicator>& indicators);
    std::vector<IOCCorrelation> AnalyzeStructuralCorrelations(const std::vector<IOCIndicator>& indicators);
    std::vector<IOCCorrelation> AnalyzeContextualCorrelations(const std::vector<IOCIndicator>& indicators);
    
    // Métodos de enriquecimiento
    std::string QueryExternalAPI(const std::string& api_name, const std::string& query);
    bool ParseEnrichmentResponse(const std::string& response, IOCIndicator& indicator);
    
    // Métodos de validación
    bool ValidateConnector(const FeedConnector& connector) const;
    bool ValidateThreatActor(const ThreatActor& actor) const;
    bool ValidateThreatCampaign(const ThreatCampaign& campaign) const;
    
    // Utilidades
    std::string GenerateCorrelationId();
    std::string GenerateActorId();
    std::string GenerateCampaignId();
    std::string GenerateReportId();
    uint64_t GetCurrentTimestamp() const;
    std::string CalculateDataHash(const std::string& data) const;
    
    // Métodos de conversión
    std::string FeedConnectorTypeToString(FeedConnectorType type) const;
    std::string AuthenticationTypeToString(AuthenticationType type) const;
    std::string DataFormatToString(DataFormat format) const;
    std::string CorrelationStrengthToString(CorrelationStrength strength) const;
    std::string ThreatCampaignStatusToString(ThreatCampaignStatus status) const;
    std::string AttributionConfidenceToString(AttributionConfidence confidence) const;
};

// Clases auxiliares
class FeedDataParser {
public:
    static std::vector<IOCIndicator> ParseSTIX21(const std::string& data);
    static std::vector<IOCIndicator> ParseMISPJSON(const std::string& data);
    static std::vector<IOCIndicator> ParseYARARules(const std::string& data);
    static std::vector<IOCIndicator> ParseSnortRules(const std::string& data);
    static std::vector<IOCIndicator> ParseCustomFormat(const std::string& data, const std::string& parser_script);
};

class ThreatCorrelationEngine {
public:
    static std::vector<IOCCorrelation> FindTemporalCorrelations(const std::vector<IOCIndicator>& indicators);
    static std::vector<IOCCorrelation> FindStructuralCorrelations(const std::vector<IOCIndicator>& indicators);
    static std::vector<IOCCorrelation> FindSemanticCorrelations(const std::vector<IOCIndicator>& indicators);
    static double CalculateCorrelationStrength(const IOCIndicator& ioc1, const IOCIndicator& ioc2);
};

class ThreatAttributionEngine {
public:
    static std::vector<ThreatActor> AttributeToActors(const std::vector<IOCIndicator>& indicators);
    static std::vector<ThreatCampaign> AttributeToCampaigns(const std::vector<IOCIndicator>& indicators);
    static double CalculateAttributionConfidence(const std::vector<IOCIndicator>& indicators, const ThreatActor& actor);
};

} // namespace ThreatIntelligence
} // namespace WindowsControl