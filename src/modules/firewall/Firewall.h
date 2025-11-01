/*
 * WindowsControl Security Suite - Advanced Firewall Engine
 * Comprehensive network protection with IDS/IPS and deep packet inspection
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#pragma once

#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netfw.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <thread>
#include <mutex>
#include <atomic>
#include <queue>
#include <functional>
#include <chrono>
#include <regex>

namespace WindowsControl {

// Forward declarations
class PacketCapture;
class TrafficAnalyzer;
class IntrusionDetection;

// Enumerations
enum class FirewallAction {
    ALLOW,
    BLOCK,
    DROP,
    REJECT,
    LOG_ONLY,
    QUARANTINE,
    RATE_LIMIT,
    DEEP_INSPECT
};

enum class ProtocolType {
    TCP,
    UDP,
    ICMP,
    HTTP,
    HTTPS,
    FTP,
    SMTP,
    DNS,
    DHCP,
    UNKNOWN
};

enum class TrafficDirection {
    INBOUND,
    OUTBOUND,
    BIDIRECTIONAL
};

enum class ThreatSeverity {
    INFO,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

enum class AttackType {
    PORT_SCAN,
    DOS_ATTACK,
    DDOS_ATTACK,
    BRUTE_FORCE,
    SQL_INJECTION,
    XSS_ATTACK,
    MALWARE_COMMUNICATION,
    BOTNET_ACTIVITY,
    DATA_EXFILTRATION,
    LATERAL_MOVEMENT,
    COMMAND_CONTROL,
    UNKNOWN_THREAT
};

enum class GeolocationRisk {
    SAFE,
    LOW_RISK,
    MEDIUM_RISK,
    HIGH_RISK,
    BLOCKED_COUNTRY
};

enum class ReputationScore {
    TRUSTED,
    GOOD,
    NEUTRAL,
    SUSPICIOUS,
    MALICIOUS,
    UNKNOWN
};

// Structures
struct NetworkInterface {
    std::string name;
    std::string description;
    std::string mac_address;
    std::vector<std::string> ip_addresses;
    bool is_active;
    bool is_monitored;
    uint64_t bytes_sent;
    uint64_t bytes_received;
    uint64_t packets_sent;
    uint64_t packets_received;
};

struct IPAddress {
    std::string address;
    bool is_ipv6;
    uint32_t subnet_mask;
    std::string country_code;
    GeolocationRisk geo_risk;
    ReputationScore reputation;
    uint64_t last_seen;
    uint32_t threat_score;
};

struct PortRange {
    uint16_t start_port;
    uint16_t end_port;
    
    PortRange(uint16_t port) : start_port(port), end_port(port) {}
    PortRange(uint16_t start, uint16_t end) : start_port(start), end_port(end) {}
};

struct FirewallRule {
    std::string rule_id;
    std::string name;
    std::string description;
    bool enabled;
    uint32_t priority;
    
    TrafficDirection direction;
    ProtocolType protocol;
    
    std::vector<std::string> source_ips;
    std::vector<std::string> destination_ips;
    std::vector<PortRange> source_ports;
    std::vector<PortRange> destination_ports;
    
    std::vector<std::string> applications;
    std::vector<std::string> services;
    
    FirewallAction action;
    uint32_t rate_limit_bps;
    uint32_t rate_limit_pps;
    
    bool log_enabled;
    bool alert_enabled;
    
    uint64_t creation_time;
    uint64_t last_modified;
    uint64_t last_triggered;
    uint64_t trigger_count;
    
    std::string schedule;
    std::vector<std::string> user_groups;
    std::vector<std::string> tags;
};

struct PacketInfo {
    uint64_t timestamp;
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
    bool is_encrypted;
    bool is_fragmented;
    uint32_t tcp_flags;
    uint32_t sequence_number;
    uint32_t acknowledgment_number;
    std::string application_protocol;
    std::unordered_map<std::string, std::string> headers;
};

struct ConnectionInfo {
    std::string connection_id;
    std::string source_ip;
    std::string destination_ip;
    uint16_t source_port;
    uint16_t destination_port;
    ProtocolType protocol;
    TrafficDirection direction;
    
    uint64_t start_time;
    uint64_t last_activity;
    uint64_t duration;
    
    uint64_t bytes_sent;
    uint64_t bytes_received;
    uint32_t packets_sent;
    uint32_t packets_received;
    
    std::string state;
    bool is_established;
    bool is_encrypted;
    
    DWORD process_id;
    std::string process_name;
    std::string process_path;
    
    ThreatSeverity threat_level;
    std::vector<std::string> threat_indicators;
    
    bool is_blocked;
    std::string block_reason;
};

struct ThreatSignature {
    std::string signature_id;
    std::string name;
    std::string description;
    AttackType attack_type;
    ThreatSeverity severity;
    
    std::vector<std::regex> patterns;
    std::vector<std::string> indicators;
    
    ProtocolType target_protocol;
    std::vector<uint16_t> target_ports;
    
    bool enabled;
    uint64_t creation_time;
    uint64_t last_updated;
    uint32_t detection_count;
    
    std::string author;
    std::string version;
    std::vector<std::string> references;
};

struct ThreatDetection {
    std::string detection_id;
    std::string signature_id;
    std::string threat_name;
    AttackType attack_type;
    ThreatSeverity severity;
    
    uint64_t detection_time;
    std::string source_ip;
    std::string destination_ip;
    uint16_t source_port;
    uint16_t destination_port;
    ProtocolType protocol;
    
    std::string matched_pattern;
    std::vector<std::string> indicators;
    std::string raw_data;
    
    FirewallAction action_taken;
    bool was_blocked;
    std::string response_details;
    
    DWORD related_process_id;
    std::string related_process_name;
    
    uint32_t confidence_score;
    std::vector<std::string> mitigation_suggestions;
};

struct BandwidthUsage {
    std::string interface_name;
    uint64_t timestamp;
    uint64_t bytes_per_second;
    uint64_t packets_per_second;
    uint32_t connections_per_second;
    double cpu_usage_percent;
    double memory_usage_mb;
};

struct FirewallStatistics {
    uint64_t total_packets_processed;
    uint64_t total_packets_allowed;
    uint64_t total_packets_blocked;
    uint64_t total_packets_dropped;
    
    uint64_t total_connections_established;
    uint64_t total_connections_blocked;
    uint64_t active_connections;
    
    uint64_t total_threats_detected;
    uint64_t total_threats_blocked;
    uint64_t total_attacks_prevented;
    
    uint64_t total_bytes_transferred;
    uint64_t total_bandwidth_saved;
    
    uint32_t rules_processed;
    uint32_t signatures_loaded;
    uint32_t active_monitors;
    
    double average_processing_time_ms;
    double peak_bandwidth_mbps;
    uint32_t peak_connections;
    
    uint64_t uptime_seconds;
    uint64_t last_update_time;
    
    std::unordered_map<std::string, uint64_t> protocol_stats;
    std::unordered_map<std::string, uint64_t> attack_type_stats;
    std::unordered_map<std::string, uint64_t> country_stats;
};

struct FirewallConfiguration {
    bool enabled;
    bool stealth_mode;
    bool log_all_traffic;
    bool block_unknown_protocols;
    bool enable_geo_blocking;
    bool enable_reputation_filtering;
    bool enable_deep_packet_inspection;
    bool enable_intrusion_detection;
    bool enable_intrusion_prevention;
    bool enable_ddos_protection;
    bool enable_bandwidth_monitoring;
    bool enable_application_control;
    
    uint32_t max_connections_per_ip;
    uint32_t max_connections_per_second;
    uint32_t connection_timeout_seconds;
    uint32_t packet_capture_buffer_size;
    uint32_t threat_detection_threads;
    uint32_t analysis_queue_size;
    
    std::string default_inbound_action;
    std::string default_outbound_action;
    std::string log_level;
    std::string log_file_path;
    uint32_t log_rotation_size_mb;
    uint32_t log_retention_days;
    
    std::vector<std::string> trusted_networks;
    std::vector<std::string> blocked_countries;
    std::vector<std::string> blocked_ips;
    std::vector<std::string> allowed_applications;
    
    uint32_t signature_update_interval_hours;
    std::string signature_update_url;
    bool auto_update_signatures;
    
    std::unordered_map<std::string, std::string> advanced_settings;
};

// Callback types
using PacketCallback = std::function<void(const PacketInfo&)>;
using ConnectionCallback = std::function<void(const ConnectionInfo&)>;
using ThreatCallback = std::function<void(const ThreatDetection&)>;
using RuleCallback = std::function<void(const FirewallRule&, FirewallAction)>;
using BandwidthCallback = std::function<void(const BandwidthUsage&)>;
using StatusCallback = std::function<void(const std::string&, bool)>;

// Main Firewall class
class Firewall {
public:
    Firewall();
    ~Firewall();

    // Core engine operations
    bool Initialize();
    bool Shutdown();
    bool IsInitialized() const;
    bool IsActive() const;
    
    // Firewall control
    bool Start();
    bool Stop();
    bool Restart();
    bool Reload();
    
    // Rule management
    bool AddRule(const FirewallRule& rule);
    bool RemoveRule(const std::string& rule_id);
    bool UpdateRule(const std::string& rule_id, const FirewallRule& rule);
    bool EnableRule(const std::string& rule_id);
    bool DisableRule(const std::string& rule_id);
    FirewallRule GetRule(const std::string& rule_id) const;
    std::vector<FirewallRule> GetAllRules() const;
    std::vector<FirewallRule> GetRulesByCategory(const std::string& category) const;
    bool ImportRules(const std::string& file_path);
    bool ExportRules(const std::string& file_path) const;
    
    // Traffic filtering
    FirewallAction ProcessPacket(const PacketInfo& packet);
    bool BlockIP(const std::string& ip_address, uint32_t duration_seconds = 0);
    bool UnblockIP(const std::string& ip_address);
    bool IsIPBlocked(const std::string& ip_address) const;
    std::vector<std::string> GetBlockedIPs() const;
    
    // Connection management
    std::vector<ConnectionInfo> GetActiveConnections() const;
    std::vector<ConnectionInfo> GetConnectionsByProcess(DWORD process_id) const;
    std::vector<ConnectionInfo> GetConnectionsByIP(const std::string& ip_address) const;
    bool TerminateConnection(const std::string& connection_id);
    bool BlockConnection(const std::string& connection_id);
    
    // Deep packet inspection
    bool EnableDeepPacketInspection();
    bool DisableDeepPacketInspection();
    bool IsDeepPacketInspectionEnabled() const;
    std::vector<std::string> InspectPacketContent(const PacketInfo& packet);
    bool AddContentFilter(const std::string& pattern, const std::string& description);
    bool RemoveContentFilter(const std::string& pattern);
    
    // Intrusion Detection System (IDS)
    bool EnableIDS();
    bool DisableIDS();
    bool IsIDSEnabled() const;
    bool LoadThreatSignatures(const std::string& file_path);
    bool AddThreatSignature(const ThreatSignature& signature);
    bool RemoveThreatSignature(const std::string& signature_id);
    bool UpdateThreatSignatures();
    std::vector<ThreatSignature> GetThreatSignatures() const;
    std::vector<ThreatDetection> GetThreatDetections(uint32_t limit = 100) const;
    std::vector<ThreatDetection> GetThreatDetectionsByType(AttackType type) const;
    
    // Intrusion Prevention System (IPS)
    bool EnableIPS();
    bool DisableIPS();
    bool IsIPSEnabled() const;
    bool SetIPSAction(AttackType attack_type, FirewallAction action);
    FirewallAction GetIPSAction(AttackType attack_type) const;
    bool AddIPSRule(const std::string& rule_name, const std::string& pattern, 
                   AttackType attack_type, FirewallAction action);
    
    // DDoS protection
    bool EnableDDoSProtection();
    bool DisableDDoSProtection();
    bool IsDDoSProtectionEnabled() const;
    bool SetDDoSThreshold(uint32_t packets_per_second, uint32_t connections_per_second);
    bool AddDDoSWhitelist(const std::string& ip_address);
    bool RemoveDDoSWhitelist(const std::string& ip_address);
    
    // Geolocation and reputation
    bool EnableGeolocationFiltering();
    bool DisableGeolocationFiltering();
    bool IsGeolocationFilteringEnabled() const;
    bool BlockCountry(const std::string& country_code);
    bool UnblockCountry(const std::string& country_code);
    std::vector<std::string> GetBlockedCountries() const;
    GeolocationRisk GetIPGeolocationRisk(const std::string& ip_address) const;
    ReputationScore GetIPReputation(const std::string& ip_address) const;
    bool UpdateReputationDatabase();
    
    // Application control
    bool EnableApplicationControl();
    bool DisableApplicationControl();
    bool IsApplicationControlEnabled() const;
    bool AllowApplication(const std::string& application_path);
    bool BlockApplication(const std::string& application_path);
    bool IsApplicationAllowed(const std::string& application_path) const;
    std::vector<std::string> GetAllowedApplications() const;
    std::vector<std::string> GetBlockedApplications() const;
    
    // Bandwidth monitoring and control
    bool EnableBandwidthMonitoring();
    bool DisableBandwidthMonitoring();
    bool IsBandwidthMonitoringEnabled() const;
    BandwidthUsage GetBandwidthUsage(const std::string& interface_name) const;
    std::vector<BandwidthUsage> GetAllBandwidthUsage() const;
    bool SetBandwidthLimit(const std::string& interface_name, uint64_t limit_bps);
    bool RemoveBandwidthLimit(const std::string& interface_name);
    
    // Network interfaces
    std::vector<NetworkInterface> GetNetworkInterfaces() const;
    bool MonitorInterface(const std::string& interface_name);
    bool UnmonitorInterface(const std::string& interface_name);
    bool IsInterfaceMonitored(const std::string& interface_name) const;
    
    // Logging and reporting
    bool EnableLogging();
    bool DisableLogging();
    bool IsLoggingEnabled() const;
    bool SetLogLevel(const std::string& level);
    std::string GetLogLevel() const;
    bool RotateLogs();
    bool ExportLogs(const std::string& file_path, uint64_t start_time, uint64_t end_time) const;
    
    // Statistics and monitoring
    FirewallStatistics GetStatistics() const;
    void ResetStatistics();
    std::vector<std::string> GetTopTalkers(uint32_t limit = 10) const;
    std::vector<std::string> GetTopThreats(uint32_t limit = 10) const;
    std::vector<std::string> GetTopBlockedIPs(uint32_t limit = 10) const;
    
    // Configuration management
    FirewallConfiguration GetConfiguration() const;
    bool SetConfiguration(const FirewallConfiguration& config);
    bool LoadConfiguration(const std::string& file_path);
    bool SaveConfiguration(const std::string& file_path) const;
    bool ResetToDefaults();
    
    // Callback registration
    void RegisterPacketCallback(PacketCallback callback);
    void RegisterConnectionCallback(ConnectionCallback callback);
    void RegisterThreatCallback(ThreatCallback callback);
    void RegisterRuleCallback(RuleCallback callback);
    void RegisterBandwidthCallback(BandwidthCallback callback);
    void RegisterStatusCallback(StatusCallback callback);
    
    // Utility functions
    static std::string ProtocolTypeToString(ProtocolType protocol);
    static std::string TrafficDirectionToString(TrafficDirection direction);
    static std::string FirewallActionToString(FirewallAction action);
    static std::string ThreatSeverityToString(ThreatSeverity severity);
    static std::string AttackTypeToString(AttackType type);
    static std::string GeolocationRiskToString(GeolocationRisk risk);
    static std::string ReputationScoreToString(ReputationScore score);

private:
    // Internal state
    bool m_initialized;
    bool m_running;
    std::atomic<bool> m_shutdown_requested;
    mutable std::mutex m_mutex;
    
    // Configuration and statistics
    FirewallConfiguration m_configuration;
    FirewallStatistics m_statistics;
    mutable std::mutex m_config_mutex;
    mutable std::mutex m_statistics_mutex;
    
    // Thread management
    std::vector<std::thread> m_worker_threads;
    std::atomic<bool> m_monitoring_active;
    
    // Rule management
    std::unordered_map<std::string, FirewallRule> m_rules;
    mutable std::mutex m_rules_mutex;
    uint32_t m_next_rule_priority;
    
    // Connection tracking
    std::unordered_map<std::string, ConnectionInfo> m_connections;
    mutable std::mutex m_connections_mutex;
    
    // Threat detection
    std::unordered_map<std::string, ThreatSignature> m_threat_signatures;
    std::queue<ThreatDetection> m_threat_detections;
    mutable std::mutex m_threats_mutex;
    
    // Blocked IPs and applications
    std::unordered_set<std::string> m_blocked_ips;
    std::unordered_set<std::string> m_blocked_applications;
    std::unordered_set<std::string> m_allowed_applications;
    mutable std::mutex m_blocked_mutex;
    
    // Network interfaces
    std::unordered_map<std::string, NetworkInterface> m_interfaces;
    std::unordered_set<std::string> m_monitored_interfaces;
    mutable std::mutex m_interfaces_mutex;
    
    // Packet capture and analysis
    std::unique_ptr<PacketCapture> m_packet_capture;
    std::unique_ptr<TrafficAnalyzer> m_traffic_analyzer;
    std::unique_ptr<IntrusionDetection> m_intrusion_detection;
    
    // Callbacks
    std::vector<PacketCallback> m_packet_callbacks;
    std::vector<ConnectionCallback> m_connection_callbacks;
    std::vector<ThreatCallback> m_threat_callbacks;
    std::vector<RuleCallback> m_rule_callbacks;
    std::vector<BandwidthCallback> m_bandwidth_callbacks;
    std::vector<StatusCallback> m_status_callbacks;
    mutable std::mutex m_callbacks_mutex;
    
    // Internal functions
    
    // Initialization and cleanup
    bool InitializeWinSock();
    bool InitializeNetworkInterfaces();
    bool InitializePacketCapture();
    bool InitializeThreatSignatures();
    bool StartWorkerThreads();
    void StopWorkerThreads();
    void CleanupResources();
    
    // Packet processing
    void PacketProcessingThread();
    void ConnectionTrackingThread();
    void ThreatDetectionThread();
    void BandwidthMonitoringThread();
    void StatisticsUpdateThread();
    
    // Rule processing
    FirewallAction EvaluateRules(const PacketInfo& packet);
    bool MatchesRule(const PacketInfo& packet, const FirewallRule& rule);
    bool MatchesIPRange(const std::string& ip, const std::vector<std::string>& ranges);
    bool MatchesPortRange(uint16_t port, const std::vector<PortRange>& ranges);
    
    // Threat analysis
    bool AnalyzePacketForThreats(const PacketInfo& packet);
    bool MatchesThreatSignature(const PacketInfo& packet, const ThreatSignature& signature);
    ThreatSeverity CalculateThreatSeverity(const PacketInfo& packet, const ThreatSignature& signature);
    void HandleThreatDetection(const ThreatDetection& detection);
    
    // Connection management
    std::string GenerateConnectionId(const PacketInfo& packet);
    void UpdateConnectionInfo(const PacketInfo& packet);
    void CleanupExpiredConnections();
    
    // DDoS detection and mitigation
    bool DetectDDoSAttack(const std::string& source_ip);
    void MitigateDDoSAttack(const std::string& source_ip);
    void UpdateDDoSCounters(const PacketInfo& packet);
    
    // Geolocation and reputation
    std::string GetCountryCode(const std::string& ip_address);
    void UpdateIPReputation(const std::string& ip_address);
    bool LoadGeolocationDatabase();
    bool LoadReputationDatabase();
    
    // Bandwidth monitoring
    void UpdateBandwidthStatistics(const PacketInfo& packet);
    void CheckBandwidthLimits();
    
    // Logging
    void LogPacket(const PacketInfo& packet, FirewallAction action);
    void LogThreatDetection(const ThreatDetection& detection);
    void LogConnectionEvent(const ConnectionInfo& connection, const std::string& event);
    void RotateLogFiles();
    
    // Callback invocation
    void InvokePacketCallbacks(const PacketInfo& packet);
    void InvokeConnectionCallbacks(const ConnectionInfo& connection);
    void InvokeThreatCallbacks(const ThreatDetection& detection);
    void InvokeRuleCallbacks(const FirewallRule& rule, FirewallAction action);
    void InvokeBandwidthCallbacks(const BandwidthUsage& usage);
    void InvokeStatusCallbacks(const std::string& component, bool status);
    
    // Utility functions
    std::string GetCurrentTimestamp();
    uint64_t GetCurrentTimestampMs();
    bool IsPrivateIP(const std::string& ip_address);
    bool IsValidIP(const std::string& ip_address);
    bool IsValidPort(uint16_t port);
    std::string IPToString(uint32_t ip);
    uint32_t StringToIP(const std::string& ip);
    std::string GenerateUniqueId();
    
    // Configuration helpers
    void ApplyDefaultConfiguration();
    bool ValidateConfiguration(const FirewallConfiguration& config);
    void UpdateStatistics();
};

} // namespace WindowsControl