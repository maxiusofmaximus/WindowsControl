#pragma once

#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <memory>
#include <chrono>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <functional>
#include <atomic>
#include <set>
#include <filesystem>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <pcap.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "wpcap.lib")
#endif

namespace WindowsControl {
namespace Network {

// Enumeraciones
enum class ProtocolType {
    TCP = 6,
    UDP = 17,
    ICMP = 1,
    HTTP = 80,
    HTTPS = 443,
    DNS = 53,
    FTP = 21,
    SSH = 22,
    TELNET = 23,
    SMTP = 25,
    POP3 = 110,
    IMAP = 143,
    SNMP = 161,
    LDAP = 389,
    SMB = 445,
    RDP = 3389,
    UNKNOWN = 0
};

enum class TrafficDirection {
    INBOUND,
    OUTBOUND,
    BIDIRECTIONAL,
    INTERNAL,
    EXTERNAL
};

enum class ConnectionState {
    ESTABLISHED,
    LISTEN,
    SYN_SENT,
    SYN_RECEIVED,
    FIN_WAIT1,
    FIN_WAIT2,
    CLOSE_WAIT,
    CLOSING,
    LAST_ACK,
    TIME_WAIT,
    CLOSED,
    UNKNOWN
};

enum class AlertSeverity {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

enum class AlertType {
    SUSPICIOUS_TRAFFIC,
    MALWARE_COMMUNICATION,
    DATA_EXFILTRATION,
    BRUTE_FORCE_ATTACK,
    DDoS_ATTACK,
    PORT_SCAN,
    VULNERABILITY_SCAN,
    LATERAL_MOVEMENT,
    COMMAND_AND_CONTROL,
    DNS_TUNNELING,
    PROTOCOL_ANOMALY,
    BANDWIDTH_ANOMALY,
    GEOGRAPHIC_ANOMALY,
    TIME_ANOMALY,
    BEHAVIORAL_ANOMALY
};

enum class MonitoringMode {
    PASSIVE,
    ACTIVE,
    HYBRID
};

enum class CaptureFilter {
    ALL_TRAFFIC,
    TCP_ONLY,
    UDP_ONLY,
    HTTP_HTTPS,
    DNS_ONLY,
    SUSPICIOUS_PORTS,
    EXTERNAL_ONLY,
    INTERNAL_ONLY,
    CUSTOM
};

enum class AnalysisType {
    REAL_TIME,
    BATCH,
    HISTORICAL,
    PREDICTIVE
};

enum class GeoLocation {
    DOMESTIC,
    FOREIGN,
    SUSPICIOUS_COUNTRY,
    TOR_EXIT_NODE,
    VPN_ENDPOINT,
    CLOUD_PROVIDER,
    UNKNOWN
};

// Estructuras de datos
struct NetworkInterface {
    std::string name;
    std::string description;
    std::string mac_address;
    std::vector<std::string> ip_addresses;
    std::string gateway;
    std::string subnet_mask;
    uint64_t bytes_sent;
    uint64_t bytes_received;
    uint64_t packets_sent;
    uint64_t packets_received;
    bool is_active;
    bool is_wireless;
    uint32_t speed_mbps;
    std::chrono::system_clock::time_point last_updated;
};

struct PacketInfo {
    std::string packet_id;
    std::chrono::system_clock::time_point timestamp;
    std::string source_ip;
    std::string destination_ip;
    uint16_t source_port;
    uint16_t destination_port;
    ProtocolType protocol;
    TrafficDirection direction;
    uint32_t packet_size;
    uint32_t payload_size;
    std::vector<uint8_t> payload;
    std::string interface_name;
    uint8_t ttl;
    uint16_t flags;
    std::string session_id;
    bool is_encrypted;
    bool is_fragmented;
    std::map<std::string, std::string> headers;
    std::string application_protocol;
    GeoLocation source_geo;
    GeoLocation destination_geo;
};

struct ConnectionInfo {
    std::string connection_id;
    std::string source_ip;
    std::string destination_ip;
    uint16_t source_port;
    uint16_t destination_port;
    ProtocolType protocol;
    ConnectionState state;
    TrafficDirection direction;
    std::chrono::system_clock::time_point start_time;
    std::chrono::system_clock::time_point last_activity;
    uint64_t bytes_sent;
    uint64_t bytes_received;
    uint32_t packets_sent;
    uint32_t packets_received;
    std::string process_name;
    uint32_t process_id;
    std::string user_name;
    bool is_suspicious;
    double risk_score;
    std::vector<std::string> threat_indicators;
    std::string session_fingerprint;
    GeoLocation destination_geo;
};

struct TrafficStatistics {
    std::chrono::system_clock::time_point timestamp;
    std::string interface_name;
    uint64_t total_bytes;
    uint64_t total_packets;
    uint64_t tcp_packets;
    uint64_t udp_packets;
    uint64_t icmp_packets;
    uint64_t http_requests;
    uint64_t https_requests;
    uint64_t dns_queries;
    uint32_t unique_sources;
    uint32_t unique_destinations;
    uint32_t active_connections;
    double packets_per_second;
    double bytes_per_second;
    double average_packet_size;
    std::map<uint16_t, uint32_t> port_distribution;
    std::map<std::string, uint32_t> protocol_distribution;
    std::map<std::string, uint32_t> country_distribution;
};

struct NetworkAlert {
    std::string alert_id;
    AlertType type;
    AlertSeverity severity;
    std::string title;
    std::string description;
    std::chrono::system_clock::time_point timestamp;
    std::string source_ip;
    std::string destination_ip;
    uint16_t source_port;
    uint16_t destination_port;
    ProtocolType protocol;
    std::vector<std::string> indicators;
    std::vector<PacketInfo> related_packets;
    std::vector<ConnectionInfo> related_connections;
    double confidence_score;
    std::string mitigation_suggestion;
    bool is_acknowledged;
    bool is_false_positive;
    std::string analyst_notes;
    std::map<std::string, std::string> metadata;
};

struct BandwidthUsage {
    std::chrono::system_clock::time_point timestamp;
    std::string interface_name;
    uint64_t upload_bytes;
    uint64_t download_bytes;
    double upload_rate_mbps;
    double download_rate_mbps;
    double utilization_percentage;
    uint32_t concurrent_connections;
    std::map<std::string, uint64_t> application_usage;
    std::map<std::string, uint64_t> protocol_usage;
    std::map<std::string, uint64_t> destination_usage;
};

struct DnsQuery {
    std::string query_id;
    std::chrono::system_clock::time_point timestamp;
    std::string source_ip;
    std::string dns_server;
    std::string domain;
    std::string query_type;
    std::vector<std::string> responses;
    uint32_t response_time_ms;
    bool is_suspicious;
    std::vector<std::string> threat_indicators;
    bool is_dga_domain;
    bool is_newly_registered;
    bool is_typosquatting;
    GeoLocation server_geo;
};

struct NetworkBaseline {
    std::string baseline_id;
    std::chrono::system_clock::time_point created_time;
    std::chrono::system_clock::time_point last_updated;
    std::map<std::string, double> normal_traffic_patterns;
    std::map<uint16_t, double> normal_port_usage;
    std::map<std::string, double> normal_protocol_distribution;
    std::map<std::string, double> normal_bandwidth_usage;
    std::set<std::string> trusted_destinations;
    std::set<std::string> known_applications;
    std::map<std::string, std::pair<double, double>> traffic_thresholds; // min, max
    uint32_t learning_period_days;
    bool is_active;
};

struct NetworkMonitorConfig {
    // Configuración de captura
    std::vector<std::string> monitored_interfaces;
    MonitoringMode monitoring_mode;
    CaptureFilter capture_filter;
    std::string custom_filter_expression;
    uint32_t max_packet_size;
    uint32_t capture_buffer_size;
    bool enable_promiscuous_mode;
    
    // Configuración de análisis
    bool enable_real_time_analysis;
    bool enable_deep_packet_inspection;
    bool enable_protocol_analysis;
    bool enable_behavioral_analysis;
    bool enable_geolocation_analysis;
    bool enable_dns_analysis;
    bool enable_ssl_analysis;
    
    // Configuración de alertas
    bool enable_alerting;
    std::vector<AlertType> enabled_alert_types;
    AlertSeverity minimum_alert_severity;
    uint32_t alert_rate_limit;
    std::chrono::seconds alert_suppression_time;
    
    // Configuración de almacenamiento
    std::string data_directory;
    uint64_t max_storage_size_gb;
    std::chrono::hours data_retention_period;
    bool enable_compression;
    bool enable_encryption;
    
    // Configuración de rendimiento
    uint32_t worker_thread_count;
    uint32_t analysis_thread_count;
    uint32_t max_memory_usage_mb;
    uint32_t packet_queue_size;
    uint32_t connection_timeout_seconds;
    
    // Configuración de baseline
    bool enable_baseline_learning;
    uint32_t baseline_learning_period_days;
    double anomaly_threshold;
    bool enable_adaptive_thresholds;
    
    // Configuración de integración
    bool enable_threat_intelligence_integration;
    bool enable_geoip_lookup;
    bool enable_whois_lookup;
    bool enable_reputation_checking;
    std::vector<std::string> threat_intel_feeds;
    
    // Configuración de exportación
    bool enable_syslog_export;
    bool enable_json_export;
    bool enable_pcap_export;
    std::string syslog_server;
    uint16_t syslog_port;
    std::string export_directory;
};

// Callbacks
using PacketCallback = std::function<void(const PacketInfo&)>;
using ConnectionCallback = std::function<void(const ConnectionInfo&)>;
using AlertCallback = std::function<void(const NetworkAlert&)>;
using StatisticsCallback = std::function<void(const TrafficStatistics&)>;
using BaselineUpdateCallback = std::function<void(const NetworkBaseline&)>;

// Clase principal
class NetworkMonitor {
public:
    NetworkMonitor();
    ~NetworkMonitor();
    
    // Gestión del ciclo de vida
    bool Initialize(const NetworkMonitorConfig& config);
    bool Start();
    bool Stop();
    bool Shutdown();
    bool IsRunning() const;
    
    // Configuración
    bool UpdateConfig(const NetworkMonitorConfig& config);
    NetworkMonitorConfig GetConfig() const;
    
    // Gestión de interfaces
    std::vector<NetworkInterface> GetNetworkInterfaces();
    bool AddMonitoredInterface(const std::string& interface_name);
    bool RemoveMonitoredInterface(const std::string& interface_name);
    NetworkInterface GetInterfaceInfo(const std::string& interface_name);
    
    // Captura de paquetes
    bool StartPacketCapture(const std::string& interface_name);
    bool StopPacketCapture(const std::string& interface_name);
    bool SetCaptureFilter(const std::string& filter_expression);
    std::vector<PacketInfo> GetRecentPackets(uint32_t count = 100);
    
    // Análisis de conexiones
    std::vector<ConnectionInfo> GetActiveConnections();
    std::vector<ConnectionInfo> GetConnectionHistory(const std::chrono::system_clock::time_point& start_time,
                                                   const std::chrono::system_clock::time_point& end_time);
    ConnectionInfo GetConnectionInfo(const std::string& connection_id);
    bool TerminateConnection(const std::string& connection_id);
    
    // Estadísticas de tráfico
    TrafficStatistics GetCurrentStatistics(const std::string& interface_name = "");
    std::vector<TrafficStatistics> GetStatisticsHistory(const std::chrono::system_clock::time_point& start_time,
                                                       const std::chrono::system_clock::time_point& end_time);
    BandwidthUsage GetBandwidthUsage(const std::string& interface_name = "");
    
    // Gestión de alertas
    std::vector<NetworkAlert> GetActiveAlerts();
    std::vector<NetworkAlert> GetAlertHistory(const std::chrono::system_clock::time_point& start_time,
                                            const std::chrono::system_clock::time_point& end_time);
    bool AcknowledgeAlert(const std::string& alert_id);
    bool MarkAlertAsFalsePositive(const std::string& alert_id);
    bool CreateCustomAlert(const NetworkAlert& alert);
    
    // Análisis DNS
    std::vector<DnsQuery> GetDnsQueries(const std::chrono::system_clock::time_point& start_time,
                                       const std::chrono::system_clock::time_point& end_time);
    std::vector<DnsQuery> GetSuspiciousDnsQueries();
    bool AddDnsThreatIndicator(const std::string& domain, const std::string& reason);
    
    // Gestión de baseline
    bool CreateBaseline(const std::string& baseline_id);
    bool UpdateBaseline(const std::string& baseline_id);
    NetworkBaseline GetBaseline(const std::string& baseline_id);
    std::vector<NetworkBaseline> GetAllBaselines();
    bool DeleteBaseline(const std::string& baseline_id);
    
    // Análisis avanzado
    std::vector<std::string> DetectPortScans(const std::chrono::system_clock::time_point& start_time,
                                           const std::chrono::system_clock::time_point& end_time);
    std::vector<std::string> DetectDdosAttacks(const std::chrono::system_clock::time_point& start_time,
                                             const std::chrono::system_clock::time_point& end_time);
    std::vector<std::string> DetectDataExfiltration(const std::chrono::system_clock::time_point& start_time,
                                                   const std::chrono::system_clock::time_point& end_time);
    std::vector<std::string> DetectLateralMovement(const std::chrono::system_clock::time_point& start_time,
                                                 const std::chrono::system_clock::time_point& end_time);
    
    // Geolocalización
    GeoLocation GetIpGeolocation(const std::string& ip_address);
    std::string GetCountryCode(const std::string& ip_address);
    bool IsIpSuspicious(const std::string& ip_address);
    
    // Exportación de datos
    bool ExportPacketsToFile(const std::string& file_path, const std::vector<PacketInfo>& packets);
    bool ExportConnectionsToFile(const std::string& file_path, const std::vector<ConnectionInfo>& connections);
    bool ExportAlertsToFile(const std::string& file_path, const std::vector<NetworkAlert>& alerts);
    bool ExportStatisticsToFile(const std::string& file_path, const std::vector<TrafficStatistics>& statistics);
    
    // Callbacks
    void SetPacketCallback(PacketCallback callback);
    void SetConnectionCallback(ConnectionCallback callback);
    void SetAlertCallback(AlertCallback callback);
    void SetStatisticsCallback(StatisticsCallback callback);
    void SetBaselineUpdateCallback(BaselineUpdateCallback callback);
    
    // Búsqueda y filtrado
    std::vector<PacketInfo> SearchPackets(const std::string& source_ip = "",
                                         const std::string& destination_ip = "",
                                         uint16_t port = 0,
                                         ProtocolType protocol = ProtocolType::UNKNOWN,
                                         const std::chrono::system_clock::time_point& start_time = {},
                                         const std::chrono::system_clock::time_point& end_time = {});
    
    std::vector<ConnectionInfo> SearchConnections(const std::string& source_ip = "",
                                                const std::string& destination_ip = "",
                                                uint16_t port = 0,
                                                ProtocolType protocol = ProtocolType::UNKNOWN,
                                                ConnectionState state = ConnectionState::UNKNOWN);
    
    // Métricas y monitoreo
    std::map<std::string, uint64_t> GetPerformanceMetrics();
    double GetCpuUsage();
    double GetMemoryUsage();
    uint32_t GetPacketDropRate();
    
private:
    // Estado interno
    std::atomic<bool> m_running;
    std::atomic<bool> m_capturing;
    NetworkMonitorConfig m_config;
    
    // Almacenamiento de datos
    std::unordered_map<std::string, NetworkInterface> m_interfaces;
    std::unordered_map<std::string, ConnectionInfo> m_active_connections;
    std::unordered_map<std::string, NetworkAlert> m_active_alerts;
    std::unordered_map<std::string, NetworkBaseline> m_baselines;
    std::queue<PacketInfo> m_packet_history;
    std::queue<TrafficStatistics> m_statistics_history;
    std::queue<DnsQuery> m_dns_queries;
    
    // Gestión de hilos
    std::vector<std::thread> m_worker_threads;
    std::vector<std::thread> m_capture_threads;
    std::vector<std::thread> m_analysis_threads;
    std::mutex m_mutex;
    std::condition_variable m_cv;
    
    // Colas de procesamiento
    std::queue<PacketInfo> m_packet_queue;
    std::queue<ConnectionInfo> m_connection_queue;
    std::queue<NetworkAlert> m_alert_queue;
    
    // Captura de paquetes
    std::unordered_map<std::string, pcap_t*> m_capture_handles;
    std::unordered_map<std::string, std::thread> m_interface_threads;
    
    // Análisis y detección
    std::unordered_map<std::string, std::chrono::system_clock::time_point> m_last_packet_time;
    std::unordered_map<std::string, uint32_t> m_connection_counts;
    std::unordered_map<std::string, uint64_t> m_bandwidth_usage;
    
    // Callbacks
    PacketCallback m_packet_callback;
    ConnectionCallback m_connection_callback;
    AlertCallback m_alert_callback;
    StatisticsCallback m_statistics_callback;
    BaselineUpdateCallback m_baseline_callback;
    
    // Métodos internos
    void InitializeWinsock();
    void CleanupWinsock();
    bool InitializeInterfaces();
    bool InitializePcap();
    void CleanupPcap();
    
    // Hilos de trabajo
    void PacketCaptureThread(const std::string& interface_name);
    void PacketProcessingThread();
    void ConnectionAnalysisThread();
    void AlertProcessingThread();
    void StatisticsThread();
    void BaselineUpdateThread();
    void CleanupThread();
    
    // Procesamiento de paquetes
    void ProcessPacket(const PacketInfo& packet);
    void AnalyzePacket(const PacketInfo& packet);
    PacketInfo ParsePacket(const uint8_t* packet_data, uint32_t packet_length, const std::string& interface_name);
    ProtocolType DetermineProtocol(const uint8_t* packet_data, uint32_t packet_length);
    TrafficDirection DetermineDirection(const std::string& source_ip, const std::string& destination_ip);
    
    // Análisis de conexiones
    void UpdateConnection(const PacketInfo& packet);
    void AnalyzeConnection(const ConnectionInfo& connection);
    std::string GenerateConnectionId(const std::string& source_ip, const std::string& destination_ip,
                                   uint16_t source_port, uint16_t destination_port, ProtocolType protocol);
    ConnectionState DetermineConnectionState(const PacketInfo& packet);
    
    // Detección de amenazas
    void DetectThreats(const PacketInfo& packet);
    void DetectThreats(const ConnectionInfo& connection);
    bool IsPortScanDetected(const std::string& source_ip);
    bool IsDdosDetected(const std::string& destination_ip);
    bool IsDataExfiltrationDetected(const ConnectionInfo& connection);
    bool IsSuspiciousTraffic(const PacketInfo& packet);
    bool IsMalwareCommunication(const ConnectionInfo& connection);
    
    // Análisis DNS
    void AnalyzeDnsPacket(const PacketInfo& packet);
    bool IsSuspiciousDomain(const std::string& domain);
    bool IsDgaDomain(const std::string& domain);
    bool IsTyrosquattingDomain(const std::string& domain);
    
    // Gestión de alertas
    void CreateAlert(AlertType type, AlertSeverity severity, const std::string& description,
                    const PacketInfo& packet);
    void CreateAlert(AlertType type, AlertSeverity severity, const std::string& description,
                    const ConnectionInfo& connection);
    std::string GenerateAlertId();
    bool ShouldSuppressAlert(const NetworkAlert& alert);
    
    // Estadísticas
    void UpdateStatistics(const PacketInfo& packet);
    void CalculateStatistics();
    TrafficStatistics CalculateInterfaceStatistics(const std::string& interface_name);
    
    // Baseline
    void UpdateBaselines();
    bool IsAnomalousTraffic(const PacketInfo& packet);
    bool IsAnomalousConnection(const ConnectionInfo& connection);
    double CalculateAnomalyScore(const PacketInfo& packet);
    double CalculateAnomalyScore(const ConnectionInfo& connection);
    
    // Geolocalización
    void InitializeGeoIP();
    void CleanupGeoIP();
    GeoLocation LookupGeoLocation(const std::string& ip_address);
    
    // Utilidades
    std::string GeneratePacketId();
    std::string GenerateConnectionId();
    std::string GenerateSessionId();
    uint64_t GetCurrentTimestamp();
    bool IsPrivateIP(const std::string& ip_address);
    bool IsLocalIP(const std::string& ip_address);
    std::string IpToString(uint32_t ip);
    uint32_t StringToIp(const std::string& ip_string);
    
    // Validación
    bool ValidatePacket(const PacketInfo& packet);
    bool ValidateConnection(const ConnectionInfo& connection);
    bool ValidateAlert(const NetworkAlert& alert);
    
    // Conversión de enumeraciones
    std::string ProtocolTypeToString(ProtocolType protocol) const;
    std::string TrafficDirectionToString(TrafficDirection direction) const;
    std::string ConnectionStateToString(ConnectionState state) const;
    std::string AlertSeverityToString(AlertSeverity severity) const;
    std::string AlertTypeToString(AlertType type) const;
    std::string GeoLocationToString(GeoLocation geo) const;
};

// Clases auxiliares
class PacketAnalyzer {
public:
    static ProtocolType AnalyzeProtocol(const PacketInfo& packet);
    static std::string ExtractApplicationProtocol(const PacketInfo& packet);
    static bool IsEncrypted(const PacketInfo& packet);
    static std::map<std::string, std::string> ExtractHeaders(const PacketInfo& packet);
    static std::string CalculateFingerprint(const PacketInfo& packet);
};

class ConnectionTracker {
public:
    void AddConnection(const ConnectionInfo& connection);
    void UpdateConnection(const std::string& connection_id, const PacketInfo& packet);
    void RemoveConnection(const std::string& connection_id);
    std::vector<ConnectionInfo> GetActiveConnections();
    ConnectionInfo GetConnection(const std::string& connection_id);
    void CleanupExpiredConnections(uint32_t timeout_seconds);
    
private:
    std::unordered_map<std::string, ConnectionInfo> m_connections;
    std::mutex m_mutex;
};

class ThreatDetector {
public:
    bool Initialize(const std::vector<std::string>& threat_intel_feeds);
    bool IsIpMalicious(const std::string& ip_address);
    bool IsDomainMalicious(const std::string& domain);
    bool IsPortSuspicious(uint16_t port);
    double CalculateRiskScore(const ConnectionInfo& connection);
    std::vector<std::string> GetThreatIndicators(const ConnectionInfo& connection);
    
private:
    std::set<std::string> m_malicious_ips;
    std::set<std::string> m_malicious_domains;
    std::set<uint16_t> m_suspicious_ports;
    std::mutex m_mutex;
};

class GeoIPLookup {
public:
    bool Initialize(const std::string& database_path);
    GeoLocation LookupLocation(const std::string& ip_address);
    std::string LookupCountry(const std::string& ip_address);
    std::string LookupCity(const std::string& ip_address);
    bool IsSuspiciousLocation(const std::string& ip_address);
    
private:
    void* m_geoip_db; // Puntero a la base de datos GeoIP
    std::mutex m_mutex;
};

} // namespace Network
} // namespace WindowsControl