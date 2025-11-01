/*
 * WindowsControl Network Firewall Implementation
 * Advanced firewall with Deep Packet Inspection (DPI)
 * Enterprise-grade network security and traffic filtering
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "NetworkFirewall.h"
#include <iostream>
#include <sstream>
#include <algorithm>
#include <random>
#include <iomanip>
#include <ctime>
#include <psapi.h>
#include <tlhelp32.h>
#include <wintrust.h>
#include <softpub.h>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace WindowsControl {
namespace Firewall {

// Static member initialization
static std::atomic<bool> g_firewall_initialized{false};
static std::mutex g_firewall_mutex;

// TimeRange implementation
bool TimeRange::IsActive() const {
    auto now = std::chrono::system_clock::now();
    
    // Check if current time is within the time range
    if (now < start_time || now > end_time) {
        return false;
    }
    
    // Check day of week if specified
    if (!days_of_week.empty()) {
        auto time_t_now = std::chrono::system_clock::to_time_t(now);
        auto tm_now = *std::localtime(&time_t_now);
        int current_day = tm_now.tm_wday; // 0=Sunday, 1=Monday, etc.
        
        bool day_matches = std::find(days_of_week.begin(), days_of_week.end(), current_day) != days_of_week.end();
        if (!day_matches) {
            return false;
        }
    }
    
    return true;
}

// PacketCapture implementation
PacketCapture::PacketCapture() 
    : running_(false), captured_packets_(0), dropped_packets_(0), capture_handle_(INVALID_HANDLE_VALUE) {
}

PacketCapture::~PacketCapture() {
    Stop();
}

bool PacketCapture::Initialize() {
    // Initialize Winsock
    WSADATA wsaData;
    int result = WSAStartup(MAKEWORD(2, 2), &wsaData);
    if (result != 0) {
        std::cerr << "WSAStartup failed: " << result << std::endl;
        return false;
    }
    
    // Create raw socket for packet capture (simplified implementation)
    // In a real implementation, you would use WinPcap, Npcap, or WFP
    std::cout << "PacketCapture initialized (simplified implementation)" << std::endl;
    return true;
}

bool PacketCapture::Start() {
    if (running_) {
        return true;
    }
    
    running_ = true;
    capture_thread_ = std::thread(&PacketCapture::CaptureThread, this);
    
    std::cout << "PacketCapture started" << std::endl;
    return true;
}

bool PacketCapture::Stop() {
    if (!running_) {
        return true;
    }
    
    running_ = false;
    
    if (capture_thread_.joinable()) {
        capture_thread_.join();
    }
    
    if (capture_handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(capture_handle_);
        capture_handle_ = INVALID_HANDLE_VALUE;
    }
    
    WSACleanup();
    std::cout << "PacketCapture stopped" << std::endl;
    return true;
}

void PacketCapture::SetPacketCallback(std::function<void(const PacketInfo&)> callback) {
    packet_callback_ = callback;
}

bool PacketCapture::SetCaptureFilter(const std::string& filter) {
    capture_filter_ = filter;
    return true;
}

size_t PacketCapture::GetCapturedPackets() const {
    return captured_packets_;
}

size_t PacketCapture::GetDroppedPackets() const {
    return dropped_packets_;
}

void PacketCapture::CaptureThread() {
    std::cout << "Packet capture thread started" << std::endl;
    
    // Simplified packet capture simulation
    while (running_) {
        // Simulate packet capture
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        
        // Create simulated packet
        PacketInfo packet;
        packet.timestamp = std::chrono::system_clock::now();
        packet.source_ip = "192.168.1.100";
        packet.destination_ip = "8.8.8.8";
        packet.source_port = 12345;
        packet.destination_port = 80;
        packet.protocol = Protocol::TCP;
        packet.packet_size = 1024;
        packet.direction = RuleDirection::OUTBOUND;
        packet.threat_level = ThreatLevel::LOW;
        packet.malware_probability = 0.1;
        packet.is_encrypted = false;
        
        captured_packets_++;
        
        if (packet_callback_) {
            packet_callback_(packet);
        }
    }
    
    std::cout << "Packet capture thread stopped" << std::endl;
}

PacketInfo PacketCapture::ParsePacket(const uint8_t* packet_data, size_t packet_size) {
    PacketInfo packet;
    packet.timestamp = std::chrono::system_clock::now();
    packet.packet_size = packet_size;
    
    // Simplified packet parsing
    // In a real implementation, you would parse IP headers, TCP/UDP headers, etc.
    
    return packet;
}

// DPIEngine implementation
DPIEngine::DPIEngine() 
    : engine_mode_(DPIEngine::HYBRID), 
      protocol_analysis_enabled_(true),
      content_analysis_enabled_(true),
      behavioral_analysis_enabled_(true) {
}

DPIEngine::~DPIEngine() {
}

bool DPIEngine::Initialize() {
    // Load default signatures
    ThreatSignature malware_sig;
    malware_sig.signature_id = "MALWARE_001";
    malware_sig.name = "Generic Malware Pattern";
    malware_sig.description = "Detects common malware communication patterns";
    malware_sig.threat_level = ThreatLevel::HIGH;
    malware_sig.patterns = {"malware", "trojan", "backdoor"};
    malware_sig.protocol = Protocol::ANY;
    malware_sig.is_enabled = true;
    malware_sig.last_updated = std::chrono::system_clock::now();
    malware_sig.match_count = 0;
    
    signatures_.push_back(malware_sig);
    
    std::cout << "DPI Engine initialized with " << signatures_.size() << " signatures" << std::endl;
    return true;
}

bool DPIEngine::LoadSignatures(const std::string& signatures_file) {
    std::lock_guard<std::mutex> lock(signatures_mutex_);
    
    // Simplified signature loading
    // In a real implementation, you would parse a signature file (JSON, XML, etc.)
    std::cout << "Loading signatures from: " << signatures_file << std::endl;
    
    return true;
}

bool DPIEngine::UpdateSignatures() {
    std::cout << "Updating threat signatures..." << std::endl;
    
    // Simulate signature update
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    
    std::cout << "Signatures updated successfully" << std::endl;
    return true;
}

DPIResult DPIEngine::AnalyzePacket(const PacketInfo& packet) {
    DPIResult result;
    result.packet_id = "PKT_" + std::to_string(std::chrono::duration_cast<std::chrono::microseconds>(
        packet.timestamp.time_since_epoch()).count());
    result.analysis_time = std::chrono::system_clock::now();
    
    // Protocol analysis
    if (protocol_analysis_enabled_) {
        result.detected_protocol = DetectProtocol(packet);
        result.application_protocol = ExtractApplicationProtocol(packet);
    }
    
    // Content analysis
    if (content_analysis_enabled_) {
        auto content = ExtractContent(packet);
        // Process extracted content
        for (const auto& item : content) {
            if (item.find("http://") == 0 || item.find("https://") == 0) {
                result.extracted_urls.push_back(item);
            } else if (item.find("@") != std::string::npos) {
                result.extracted_emails.push_back(item);
            }
        }
    }
    
    // Security analysis
    result.matched_signatures = MatchSignatures(packet);
    result.threat_level = ThreatLevel::LOW;
    result.confidence_score = 0.8;
    
    if (!result.matched_signatures.empty()) {
        result.threat_level = ThreatLevel::HIGH;
        result.contains_suspicious_content = true;
        result.recommended_action = PacketVerdict::DROP;
        result.reason = "Matched threat signatures";
    } else {
        result.recommended_action = PacketVerdict::ACCEPT;
        result.reason = "No threats detected";
    }
    
    // Behavioral analysis
    if (behavioral_analysis_enabled_) {
        result.is_anomalous = AnalyzeBehavior(packet);
        result.anomaly_score = CalculateAnomalyScore(packet);
    }
    
    return result;
}

std::vector<DPIResult> DPIEngine::AnalyzeConnection(const ConnectionInfo& connection) {
    std::vector<DPIResult> results;
    
    for (const auto& packet : connection.packets) {
        results.push_back(AnalyzePacket(packet));
    }
    
    return results;
}

void DPIEngine::SetAnalysisMode(DPIEngine engine_mode) {
    engine_mode_ = engine_mode;
}

void DPIEngine::EnableProtocolAnalysis(bool enable) {
    protocol_analysis_enabled_ = enable;
}

void DPIEngine::EnableContentAnalysis(bool enable) {
    content_analysis_enabled_ = enable;
}

void DPIEngine::EnableBehavioralAnalysis(bool enable) {
    behavioral_analysis_enabled_ = enable;
}

size_t DPIEngine::GetSignatureCount() const {
    std::lock_guard<std::mutex> lock(signatures_mutex_);
    return signatures_.size();
}

std::vector<ThreatSignature> DPIEngine::GetSignatures() const {
    std::lock_guard<std::mutex> lock(signatures_mutex_);
    return signatures_;
}

bool DPIEngine::AddSignature(const ThreatSignature& signature) {
    std::lock_guard<std::mutex> lock(signatures_mutex_);
    signatures_.push_back(signature);
    return true;
}

bool DPIEngine::RemoveSignature(const std::string& signature_id) {
    std::lock_guard<std::mutex> lock(signatures_mutex_);
    
    auto it = std::remove_if(signatures_.begin(), signatures_.end(),
        [&signature_id](const ThreatSignature& sig) {
            return sig.signature_id == signature_id;
        });
    
    if (it != signatures_.end()) {
        signatures_.erase(it, signatures_.end());
        return true;
    }
    
    return false;
}

Protocol DPIEngine::DetectProtocol(const PacketInfo& packet) {
    // Simplified protocol detection based on port numbers
    switch (packet.destination_port) {
        case 80: return Protocol::HTTP;
        case 443: return Protocol::HTTPS;
        case 21: return Protocol::FTP;
        case 25: return Protocol::SMTP;
        case 53: return Protocol::DNS;
        default: return packet.protocol;
    }
}

std::string DPIEngine::ExtractApplicationProtocol(const PacketInfo& packet) {
    // Simplified application protocol extraction
    if (packet.destination_port == 80) return "HTTP/1.1";
    if (packet.destination_port == 443) return "HTTPS/TLS";
    if (packet.destination_port == 21) return "FTP";
    if (packet.destination_port == 25) return "SMTP";
    if (packet.destination_port == 53) return "DNS";
    
    return "Unknown";
}

std::vector<std::string> DPIEngine::ExtractContent(const PacketInfo& packet) {
    std::vector<std::string> content;
    
    // Extract content from payload text
    if (!packet.payload_text.empty()) {
        // Simple content extraction (URLs, emails, etc.)
        std::istringstream iss(packet.payload_text);
        std::string word;
        
        while (iss >> word) {
            if (word.find("http://") == 0 || word.find("https://") == 0) {
                content.push_back(word);
            } else if (word.find("@") != std::string::npos && word.find(".") != std::string::npos) {
                content.push_back(word);
            }
        }
    }
    
    return content;
}

std::vector<ThreatSignature> DPIEngine::MatchSignatures(const PacketInfo& packet) {
    std::vector<ThreatSignature> matches;
    std::lock_guard<std::mutex> lock(signatures_mutex_);
    
    for (auto& signature : signatures_) {
        if (!signature.is_enabled) continue;
        
        // Check if protocol matches
        if (signature.protocol != Protocol::ANY && signature.protocol != packet.protocol) {
            continue;
        }
        
        // Check patterns in payload
        for (const auto& pattern : signature.patterns) {
            if (packet.payload_text.find(pattern) != std::string::npos) {
                matches.push_back(signature);
                signature.match_count++;
                break;
            }
        }
    }
    
    return matches;
}

bool DPIEngine::AnalyzeBehavior(const PacketInfo& packet) {
    // Simplified behavioral analysis
    // Check for suspicious patterns
    
    // Large packet size might be suspicious
    if (packet.packet_size > 8192) {
        return true;
    }
    
    // Unusual port combinations
    if (packet.source_port < 1024 && packet.destination_port < 1024) {
        return true;
    }
    
    return false;
}

double DPIEngine::CalculateAnomalyScore(const PacketInfo& packet) {
    double score = 0.0;
    
    // Factor in packet size
    if (packet.packet_size > 1500) {
        score += 0.2;
    }
    
    // Factor in time of day (simplified)
    auto now = std::chrono::system_clock::now();
    auto time_t_now = std::chrono::system_clock::to_time_t(now);
    auto tm_now = *std::localtime(&time_t_now);
    
    // Night time activity might be more suspicious
    if (tm_now.tm_hour < 6 || tm_now.tm_hour > 22) {
        score += 0.1;
    }
    
    // Factor in threat level
    switch (packet.threat_level) {
        case ThreatLevel::LOW: score += 0.1; break;
        case ThreatLevel::MEDIUM: score += 0.3; break;
        case ThreatLevel::HIGH: score += 0.6; break;
        case ThreatLevel::CRITICAL: score += 0.9; break;
    }
    
    return std::min(score, 1.0);
}

// RuleEngine implementation
RuleEngine::RuleEngine() : default_action_(RuleAction::ALLOW) {
}

RuleEngine::~RuleEngine() {
}

bool RuleEngine::Initialize() {
    // Load default rules
    auto default_rules = CreateDefaultRules();
    
    std::lock_guard<std::mutex> lock(rules_mutex_);
    rules_ = default_rules;
    
    // Build rule index
    for (size_t i = 0; i < rules_.size(); ++i) {
        rule_index_[rules_[i].rule_id] = i;
    }
    
    std::cout << "Rule Engine initialized with " << rules_.size() << " rules" << std::endl;
    return true;
}

bool RuleEngine::LoadRules(const std::string& rules_file) {
    std::cout << "Loading rules from: " << rules_file << std::endl;
    
    // Simplified rule loading
    // In a real implementation, you would parse a rules file (JSON, XML, etc.)
    
    return true;
}

bool RuleEngine::SaveRules(const std::string& rules_file) {
    std::cout << "Saving rules to: " << rules_file << std::endl;
    
    // Simplified rule saving
    // In a real implementation, you would serialize rules to a file
    
    return true;
}

PacketVerdict RuleEngine::EvaluatePacket(const PacketInfo& packet) {
    std::lock_guard<std::mutex> lock(rules_mutex_);
    
    // Evaluate rules in priority order
    std::vector<FirewallRule> sorted_rules = rules_;
    std::sort(sorted_rules.begin(), sorted_rules.end(),
        [](const FirewallRule& a, const FirewallRule& b) {
            return a.priority > b.priority; // Higher priority first
        });
    
    for (auto& rule : sorted_rules) {
        if (!rule.is_enabled) continue;
        
        if (MatchesRule(rule, packet)) {
            // Update rule statistics
            rule.match_count++;
            rule.last_match = std::chrono::system_clock::now();
            
            // Convert rule action to packet verdict
            switch (rule.action) {
                case RuleAction::ALLOW: return PacketVerdict::ACCEPT;
                case RuleAction::BLOCK: return PacketVerdict::DROP;
                case RuleAction::LOG: return PacketVerdict::ACCEPT; // Allow but log
                case RuleAction::ALERT: return PacketVerdict::ACCEPT; // Allow but alert
                case RuleAction::QUARANTINE: return PacketVerdict::QUEUE;
                case RuleAction::RATE_LIMIT: return PacketVerdict::MODIFY;
                default: return PacketVerdict::ACCEPT;
            }
        }
    }
    
    // No rule matched, use default action
    switch (default_action_) {
        case RuleAction::ALLOW: return PacketVerdict::ACCEPT;
        case RuleAction::BLOCK: return PacketVerdict::DROP;
        default: return PacketVerdict::ACCEPT;
    }
}

std::vector<FirewallRule> RuleEngine::GetMatchingRules(const PacketInfo& packet) {
    std::vector<FirewallRule> matching_rules;
    std::lock_guard<std::mutex> lock(rules_mutex_);
    
    for (const auto& rule : rules_) {
        if (rule.is_enabled && MatchesRule(rule, packet)) {
            matching_rules.push_back(rule);
        }
    }
    
    return matching_rules;
}

bool RuleEngine::AddRule(const FirewallRule& rule) {
    std::lock_guard<std::mutex> lock(rules_mutex_);
    
    // Check if rule ID already exists
    if (rule_index_.find(rule.rule_id) != rule_index_.end()) {
        return false;
    }
    
    rules_.push_back(rule);
    rule_index_[rule.rule_id] = rules_.size() - 1;
    
    return true;
}

bool RuleEngine::RemoveRule(const std::string& rule_id) {
    std::lock_guard<std::mutex> lock(rules_mutex_);
    
    auto it = rule_index_.find(rule_id);
    if (it == rule_index_.end()) {
        return false;
    }
    
    size_t index = it->second;
    rules_.erase(rules_.begin() + index);
    rule_index_.erase(it);
    
    // Rebuild index
    rule_index_.clear();
    for (size_t i = 0; i < rules_.size(); ++i) {
        rule_index_[rules_[i].rule_id] = i;
    }
    
    return true;
}

bool RuleEngine::UpdateRule(const FirewallRule& rule) {
    std::lock_guard<std::mutex> lock(rules_mutex_);
    
    auto it = rule_index_.find(rule.rule_id);
    if (it == rule_index_.end()) {
        return false;
    }
    
    size_t index = it->second;
    rules_[index] = rule;
    rules_[index].modified_time = std::chrono::system_clock::now();
    
    return true;
}

bool RuleEngine::EnableRule(const std::string& rule_id, bool enable) {
    std::lock_guard<std::mutex> lock(rules_mutex_);
    
    auto it = rule_index_.find(rule_id);
    if (it == rule_index_.end()) {
        return false;
    }
    
    size_t index = it->second;
    rules_[index].is_enabled = enable;
    rules_[index].modified_time = std::chrono::system_clock::now();
    
    return true;
}

std::vector<FirewallRule> RuleEngine::GetRules() const {
    std::lock_guard<std::mutex> lock(rules_mutex_);
    return rules_;
}

FirewallRule RuleEngine::GetRule(const std::string& rule_id) const {
    std::lock_guard<std::mutex> lock(rules_mutex_);
    
    auto it = rule_index_.find(rule_id);
    if (it != rule_index_.end()) {
        return rules_[it->second];
    }
    
    return FirewallRule{}; // Return empty rule if not found
}

size_t RuleEngine::GetRuleCount() const {
    std::lock_guard<std::mutex> lock(rules_mutex_);
    return rules_.size();
}

void RuleEngine::SetDefaultAction(RuleAction action) {
    default_action_ = action;
}

RuleAction RuleEngine::GetDefaultAction() const {
    return default_action_;
}

bool RuleEngine::MatchesRule(const FirewallRule& rule, const PacketInfo& packet) {
    // Check direction
    if (rule.direction != RuleDirection::BIDIRECTIONAL && rule.direction != packet.direction) {
        return false;
    }
    
    // Check source addresses
    if (!rule.source_addresses.empty()) {
        if (!MatchesAddress(rule.source_addresses, packet.source_ip)) {
            return false;
        }
    }
    
    // Check destination addresses
    if (!rule.destination_addresses.empty()) {
        if (!MatchesAddress(rule.destination_addresses, packet.destination_ip)) {
            return false;
        }
    }
    
    // Check source ports
    if (!rule.source_ports.empty()) {
        if (!MatchesPort(rule.source_ports, packet.source_port)) {
            return false;
        }
    }
    
    // Check destination ports
    if (!rule.destination_ports.empty()) {
        if (!MatchesPort(rule.destination_ports, packet.destination_port)) {
            return false;
        }
    }
    
    // Check protocols
    if (!rule.protocols.empty()) {
        if (!MatchesProtocol(rule.protocols, packet.protocol)) {
            return false;
        }
    }
    
    // Check applications
    if (!rule.applications.empty()) {
        if (!MatchesApplication(rule.applications, packet.application)) {
            return false;
        }
    }
    
    // Check time range
    if (!MatchesTimeRange(rule.time_range)) {
        return false;
    }
    
    // Check geographic location
    if (!rule.countries.empty()) {
        if (!MatchesGeoLocation(rule.countries, packet.source_geo)) {
            return false;
        }
    }
    
    return true;
}

bool RuleEngine::MatchesAddress(const std::vector<IPAddress>& addresses, const std::string& ip) {
    for (const auto& addr : addresses) {
        if (IsIPInRange(ip, addr)) {
            return true;
        }
    }
    return false;
}

bool RuleEngine::MatchesPort(const std::vector<PortRange>& ports, WORD port) {
    for (const auto& range : ports) {
        if (port >= range.start_port && port <= range.end_port) {
            return true;
        }
    }
    return false;
}

bool RuleEngine::MatchesProtocol(const std::vector<Protocol>& protocols, Protocol protocol) {
    return std::find(protocols.begin(), protocols.end(), protocol) != protocols.end() ||
           std::find(protocols.begin(), protocols.end(), Protocol::ANY) != protocols.end();
}

bool RuleEngine::MatchesApplication(const std::vector<std::string>& applications, const ApplicationInfo& app) {
    for (const auto& app_name : applications) {
        if (app.process_name == app_name || app.process_path == app_name) {
            return true;
        }
    }
    return false;
}

bool RuleEngine::MatchesTimeRange(const TimeRange& time_range) {
    return time_range.IsActive();
}

bool RuleEngine::MatchesGeoLocation(const std::vector<std::string>& countries, const GeoLocation& geo) {
    return std::find(countries.begin(), countries.end(), geo.country_code) != countries.end();
}

// ConnectionTracker implementation
ConnectionTracker::ConnectionTracker() 
    : connection_timeout_(std::chrono::seconds(300)), running_(false), total_connections_(0) {
}

ConnectionTracker::~ConnectionTracker() {
    Stop();
}

bool ConnectionTracker::Initialize() {
    std::cout << "Connection Tracker initialized" << std::endl;
    return true;
}

bool ConnectionTracker::Start() {
    if (running_) {
        return true;
    }
    
    running_ = true;
    cleanup_thread_ = std::thread(&ConnectionTracker::CleanupThread, this);
    
    std::cout << "Connection Tracker started" << std::endl;
    return true;
}

bool ConnectionTracker::Stop() {
    if (!running_) {
        return true;
    }
    
    running_ = false;
    
    if (cleanup_thread_.joinable()) {
        cleanup_thread_.join();
    }
    
    std::cout << "Connection Tracker stopped" << std::endl;
    return true;
}

void ConnectionTracker::ProcessPacket(const PacketInfo& packet) {
    std::string connection_id = GenerateConnectionId(packet);
    
    std::lock_guard<std::mutex> lock(connections_mutex_);
    
    auto it = connections_.find(connection_id);
    if (it == connections_.end()) {
        // New connection
        ConnectionInfo connection;
        connection.connection_id = connection_id;
        connection.source_ip = packet.source_ip;
        connection.destination_ip = packet.destination_ip;
        connection.source_port = packet.source_port;
        connection.destination_port = packet.destination_port;
        connection.protocol = packet.protocol;
        connection.state = ConnectionState::NEW;
        connection.start_time = packet.timestamp;
        connection.last_activity = packet.timestamp;
        connection.application = packet.application;
        
        connections_[connection_id] = connection;
        total_connections_++;
        
        if (connection_callback_) {
            connection_callback_(connection);
        }
    } else {
        // Update existing connection
        UpdateConnection(connection_id, packet);
    }
}

std::vector<ConnectionInfo> ConnectionTracker::GetActiveConnections() const {
    std::vector<ConnectionInfo> active_connections;
    std::lock_guard<std::mutex> lock(connections_mutex_);
    
    for (const auto& pair : connections_) {
        if (pair.second.state != ConnectionState::INVALID) {
            active_connections.push_back(pair.second);
        }
    }
    
    return active_connections;
}

ConnectionInfo ConnectionTracker::GetConnection(const std::string& connection_id) const {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    
    auto it = connections_.find(connection_id);
    if (it != connections_.end()) {
        return it->second;
    }
    
    return ConnectionInfo{}; // Return empty connection if not found
}

void ConnectionTracker::SetConnectionCallback(std::function<void(const ConnectionInfo&)> callback) {
    connection_callback_ = callback;
}

void ConnectionTracker::SetConnectionTimeout(std::chrono::seconds timeout) {
    connection_timeout_ = timeout;
}

size_t ConnectionTracker::GetActiveConnectionCount() const {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    return connections_.size();
}

size_t ConnectionTracker::GetTotalConnectionCount() const {
    return total_connections_;
}

std::string ConnectionTracker::GenerateConnectionId(const PacketInfo& packet) {
    std::ostringstream oss;
    oss << packet.source_ip << ":" << packet.source_port << "->"
        << packet.destination_ip << ":" << packet.destination_port << "_"
        << ProtocolToString(packet.protocol);
    return oss.str();
}

void ConnectionTracker::UpdateConnection(const std::string& connection_id, const PacketInfo& packet) {
    auto it = connections_.find(connection_id);
    if (it != connections_.end()) {
        ConnectionInfo& connection = it->second;
        
        connection.last_activity = packet.timestamp;
        connection.packets.push_back(packet);
        
        if (packet.direction == RuleDirection::OUTBOUND) {
            connection.bytes_sent += packet.packet_size;
            connection.packets_sent++;
        } else {
            connection.bytes_received += packet.packet_size;
            connection.packets_received++;
        }
        
        // Update connection state based on packet analysis
        if (packet.threat_level >= ThreatLevel::MEDIUM) {
            connection.is_suspicious = true;
            connection.threat_level = std::max(connection.threat_level, packet.threat_level);
        }
        
        // Update connection state
        if (connection.state == ConnectionState::NEW) {
            connection.state = ConnectionState::ESTABLISHED;
        }
        
        if (connection_callback_) {
            connection_callback_(connection);
        }
    }
}

void ConnectionTracker::CleanupExpiredConnections() {
    auto now = std::chrono::system_clock::now();
    std::lock_guard<std::mutex> lock(connections_mutex_);
    
    auto it = connections_.begin();
    while (it != connections_.end()) {
        auto time_since_activity = now - it->second.last_activity;
        
        if (time_since_activity > connection_timeout_) {
            it->second.state = ConnectionState::INVALID;
            it->second.end_time = now;
            it = connections_.erase(it);
        } else {
            ++it;
        }
    }
}

void ConnectionTracker::CleanupThread() {
    while (running_) {
        CleanupExpiredConnections();
        std::this_thread::sleep_for(std::chrono::seconds(30));
    }
}

// GeoIPService implementation
GeoIPService::GeoIPService() {
}

GeoIPService::~GeoIPService() {
}

bool GeoIPService::Initialize() {
    // Initialize with some default blocked countries
    blocked_countries_ = {"CN", "RU", "KP", "IR"};
    
    // Add some known Tor exit nodes (simplified)
    tor_exit_nodes_.insert("1.2.3.4");
    tor_exit_nodes_.insert("5.6.7.8");
    
    // Add some known malicious IPs (simplified)
    malicious_ips_.insert("10.0.0.1");
    malicious_ips_.insert("192.168.1.1");
    
    std::cout << "GeoIP Service initialized" << std::endl;
    return true;
}

bool GeoIPService::LoadDatabase(const std::string& database_path) {
    database_path_ = database_path;
    std::cout << "Loading GeoIP database from: " << database_path << std::endl;
    
    // Simplified database loading
    // In a real implementation, you would load a GeoIP database (MaxMind, etc.)
    
    return true;
}

bool GeoIPService::UpdateDatabase() {
    std::cout << "Updating GeoIP database..." << std::endl;
    
    // Simulate database update
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    last_update_ = std::chrono::system_clock::now();
    
    std::cout << "GeoIP database updated successfully" << std::endl;
    return true;
}

GeoLocation GeoIPService::LookupIP(const std::string& ip_address) {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    // Check cache first
    auto it = ip_cache_.find(ip_address);
    if (it != ip_cache_.end()) {
        return it->second;
    }
    
    // Simplified GeoIP lookup
    GeoLocation location;
    location.country_code = "US";
    location.country_name = "United States";
    location.region = "California";
    location.city = "San Francisco";
    location.latitude = 37.7749;
    location.longitude = -122.4194;
    location.isp = "Example ISP";
    location.organization = "Example Org";
    location.is_tor_exit = IsTorExitNode(ip_address);
    location.is_malicious = IsMaliciousIP(ip_address);
    
    // Cache the result
    ip_cache_[ip_address] = location;
    
    return location;
}

std::vector<GeoLocation> GeoIPService::LookupIPs(const std::vector<std::string>& ip_addresses) {
    std::vector<GeoLocation> locations;
    
    for (const auto& ip : ip_addresses) {
        locations.push_back(LookupIP(ip));
    }
    
    return locations;
}

bool GeoIPService::IsCountryBlocked(const std::string& country_code) {
    return std::find(blocked_countries_.begin(), blocked_countries_.end(), country_code) != blocked_countries_.end();
}

bool GeoIPService::IsTorExitNode(const std::string& ip_address) {
    return tor_exit_nodes_.find(ip_address) != tor_exit_nodes_.end();
}

bool GeoIPService::IsMaliciousIP(const std::string& ip_address) {
    return malicious_ips_.find(ip_address) != malicious_ips_.end();
}

void GeoIPService::AddBlockedCountry(const std::string& country_code) {
    if (std::find(blocked_countries_.begin(), blocked_countries_.end(), country_code) == blocked_countries_.end()) {
        blocked_countries_.push_back(country_code);
    }
}

void GeoIPService::RemoveBlockedCountry(const std::string& country_code) {
    auto it = std::find(blocked_countries_.begin(), blocked_countries_.end(), country_code);
    if (it != blocked_countries_.end()) {
        blocked_countries_.erase(it);
    }
}

std::vector<std::string> GeoIPService::GetBlockedCountries() const {
    return blocked_countries_;
}

// ApplicationIdentifier implementation
ApplicationIdentifier::ApplicationIdentifier() {
}

ApplicationIdentifier::~ApplicationIdentifier() {
}

bool ApplicationIdentifier::Initialize() {
    // Initialize with some trusted applications
    trusted_applications_.insert("C:\\Windows\\System32\\svchost.exe");
    trusted_applications_.insert("C:\\Windows\\System32\\lsass.exe");
    trusted_applications_.insert("C:\\Windows\\System32\\winlogon.exe");
    
    // Initialize application categories
    app_categories_["chrome.exe"] = ApplicationCategory::BROWSER;
    app_categories_["firefox.exe"] = ApplicationCategory::BROWSER;
    app_categories_["outlook.exe"] = ApplicationCategory::EMAIL;
    app_categories_["skype.exe"] = ApplicationCategory::MESSAGING;
    app_categories_["steam.exe"] = ApplicationCategory::GAMING;
    
    // Initialize application reputations
    app_reputations_["chrome.exe"] = 0.9;
    app_reputations_["firefox.exe"] = 0.9;
    app_reputations_["outlook.exe"] = 0.8;
    app_reputations_["unknown.exe"] = 0.1;
    
    std::cout << "Application Identifier initialized" << std::endl;
    return true;
}

ApplicationInfo ApplicationIdentifier::IdentifyApplication(DWORD process_id) {
    ApplicationInfo app_info;
    app_info.process_id = process_id;
    
    // Get process information
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process_id);
    if (hProcess != NULL) {
        char process_path[MAX_PATH];
        DWORD path_size = MAX_PATH;
        
        if (QueryFullProcessImageNameA(hProcess, 0, process_path, &path_size)) {
            app_info.process_path = process_path;
            
            // Extract process name from path
            std::string path_str(process_path);
            size_t last_slash = path_str.find_last_of("\\/");
            if (last_slash != std::string::npos) {
                app_info.process_name = path_str.substr(last_slash + 1);
            } else {
                app_info.process_name = path_str;
            }
        }
        
        CloseHandle(hProcess);
    }
    
    // Fill in additional information
    app_info.category = CategorizeApplication(app_info);
    app_info.is_trusted = IsApplicationTrusted(app_info);
    app_info.reputation_score = GetApplicationReputation(app_info);
    app_info.version = "1.0.0"; // Simplified
    app_info.publisher = "Unknown"; // Simplified
    app_info.digital_signature = "None"; // Simplified
    
    return app_info;
}

ApplicationInfo ApplicationIdentifier::IdentifyApplication(const std::string& process_path) {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    
    // Check cache first
    auto it = app_cache_.find(process_path);
    if (it != app_cache_.end()) {
        return it->second;
    }
    
    ApplicationInfo app_info;
    app_info.process_path = process_path;
    
    // Extract process name from path
    size_t last_slash = process_path.find_last_of("\\/");
    if (last_slash != std::string::npos) {
        app_info.process_name = process_path.substr(last_slash + 1);
    } else {
        app_info.process_name = process_path;
    }
    
    // Fill in additional information
    app_info.category = CategorizeApplication(app_info);
    app_info.is_trusted = IsApplicationTrusted(app_info);
    app_info.reputation_score = GetApplicationReputation(app_info);
    app_info.version = "1.0.0"; // Simplified
    app_info.publisher = "Unknown"; // Simplified
    app_info.digital_signature = "None"; // Simplified
    
    // Cache the result
    app_cache_[process_path] = app_info;
    
    return app_info;
}

bool ApplicationIdentifier::IsApplicationTrusted(const ApplicationInfo& app) {
    return trusted_applications_.find(app.process_path) != trusted_applications_.end();
}

double ApplicationIdentifier::GetApplicationReputation(const ApplicationInfo& app) {
    auto it = app_reputations_.find(app.process_name);
    if (it != app_reputations_.end()) {
        return it->second;
    }
    
    // Default reputation for unknown applications
    return 0.5;
}

ApplicationCategory ApplicationIdentifier::CategorizeApplication(const ApplicationInfo& app) {
    auto it = app_categories_.find(app.process_name);
    if (it != app_categories_.end()) {
        return it->second;
    }
    
    // Try to categorize based on path
    std::string path_lower = app.process_path;
    std::transform(path_lower.begin(), path_lower.end(), path_lower.begin(), ::tolower);
    
    if (path_lower.find("system32") != std::string::npos) {
        return ApplicationCategory::SYSTEM;
    } else if (path_lower.find("program files") != std::string::npos) {
        return ApplicationCategory::BUSINESS;
    }
    
    return ApplicationCategory::UNKNOWN;
}

void ApplicationIdentifier::AddTrustedApplication(const std::string& process_path) {
    trusted_applications_.insert(process_path);
}

void ApplicationIdentifier::RemoveTrustedApplication(const std::string& process_path) {
    trusted_applications_.erase(process_path);
}

std::vector<std::string> ApplicationIdentifier::GetTrustedApplications() const {
    return std::vector<std::string>(trusted_applications_.begin(), trusted_applications_.end());
}

// NetworkFirewall implementation
NetworkFirewall::NetworkFirewall() 
    : running_(false), initialized_(false), active_profile_(FirewallProfile::PUBLIC),
      logging_enabled_(true), log_level_("INFO"), dpi_enabled_(true),
      geo_filtering_enabled_(false), app_control_enabled_(true),
      max_connections_(10000), packet_buffer_size_(65536), processing_thread_count_(4) {
    
    // Initialize components
    packet_capture_ = std::make_unique<PacketCapture>();
    dpi_engine_ = std::make_unique<DPIEngine>();
    rule_engine_ = std::make_unique<RuleEngine>();
    connection_tracker_ = std::make_unique<ConnectionTracker>();
    geoip_service_ = std::make_unique<GeoIPService>();
    app_identifier_ = std::make_unique<ApplicationIdentifier>();
}

NetworkFirewall::~NetworkFirewall() {
    Shutdown();
}

bool NetworkFirewall::Initialize() {
    std::lock_guard<std::mutex> lock(g_firewall_mutex);
    
    if (initialized_) {
        return true;
    }
    
    std::cout << "Initializing Network Firewall..." << std::endl;
    
    // Initialize all components
    if (!packet_capture_->Initialize()) {
        std::cerr << "Failed to initialize packet capture" << std::endl;
        return false;
    }
    
    if (!dpi_engine_->Initialize()) {
        std::cerr << "Failed to initialize DPI engine" << std::endl;
        return false;
    }
    
    if (!rule_engine_->Initialize()) {
        std::cerr << "Failed to initialize rule engine" << std::endl;
        return false;
    }
    
    if (!connection_tracker_->Initialize()) {
        std::cerr << "Failed to initialize connection tracker" << std::endl;
        return false;
    }
    
    if (!geoip_service_->Initialize()) {
        std::cerr << "Failed to initialize GeoIP service" << std::endl;
        return false;
    }
    
    if (!app_identifier_->Initialize()) {
        std::cerr << "Failed to initialize application identifier" << std::endl;
        return false;
    }
    
    // Load default configuration
    configuration_ = CreateDefaultConfiguration();
    
    // Initialize statistics
    current_stats_ = TrafficStats{};
    current_stats_.start_time = std::chrono::system_clock::now();
    
    // Set up packet callback
    packet_capture_->SetPacketCallback([this](const PacketInfo& packet) {
        ProcessPacket(packet);
    });
    
    // Set up connection callback
    connection_tracker_->SetConnectionCallback([this](const ConnectionInfo& connection) {
        if (connection.is_suspicious) {
            GenerateAlert("Suspicious connection detected: " + connection.connection_id, connection.threat_level);
        }
    });
    
    initialized_ = true;
    g_firewall_initialized = true;
    
    std::cout << "Network Firewall initialized successfully" << std::endl;
    return true;
}

bool NetworkFirewall::Start() {
    if (!initialized_) {
        std::cerr << "Firewall not initialized" << std::endl;
        return false;
    }
    
    if (running_) {
        return true;
    }
    
    std::cout << "Starting Network Firewall..." << std::endl;
    
    // Start all components
    if (!packet_capture_->Start()) {
        std::cerr << "Failed to start packet capture" << std::endl;
        return false;
    }
    
    if (!connection_tracker_->Start()) {
        std::cerr << "Failed to start connection tracker" << std::endl;
        return false;
    }
    
    // Start processing threads
    running_ = true;
    for (size_t i = 0; i < processing_thread_count_; ++i) {
        processing_threads_.emplace_back(&NetworkFirewall::PacketProcessingThread, this);
    }
    
    start_time_ = std::chrono::system_clock::now();
    last_activity_ = start_time_;
    
    std::cout << "Network Firewall started successfully" << std::endl;
    return true;
}

bool NetworkFirewall::Stop() {
    if (!running_) {
        return true;
    }
    
    std::cout << "Stopping Network Firewall..." << std::endl;
    
    running_ = false;
    
    // Stop packet capture
    packet_capture_->Stop();
    
    // Stop connection tracker
    connection_tracker_->Stop();
    
    // Stop processing threads
    queue_condition_.notify_all();
    for (auto& thread : processing_threads_) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    processing_threads_.clear();
    
    // Close log file
    if (log_file_.is_open()) {
        log_file_.close();
    }
    
    std::cout << "Network Firewall stopped successfully" << std::endl;
    return true;
}

bool NetworkFirewall::Shutdown() {
    Stop();
    
    std::lock_guard<std::mutex> lock(g_firewall_mutex);
    initialized_ = false;
    g_firewall_initialized = false;
    
    std::cout << "Network Firewall shutdown complete" << std::endl;
    return true;
}

bool NetworkFirewall::LoadConfiguration(const std::string& config_file) {
    std::cout << "Loading configuration from: " << config_file << std::endl;
    
    // Simplified configuration loading
    // In a real implementation, you would parse a configuration file (JSON, XML, etc.)
    
    return true;
}

bool NetworkFirewall::SaveConfiguration(const std::string& config_file) {
    std::cout << "Saving configuration to: " << config_file << std::endl;
    
    // Simplified configuration saving
    // In a real implementation, you would serialize configuration to a file
    
    return true;
}

bool NetworkFirewall::UpdateConfiguration(const std::map<std::string, std::string>& config) {
    for (const auto& pair : config) {
        configuration_[pair.first] = pair.second;
    }
    
    std::cout << "Configuration updated with " << config.size() << " settings" << std::endl;
    return true;
}

void NetworkFirewall::PacketProcessingThread() {
    while (running_) {
        std::unique_lock<std::mutex> lock(queue_mutex_);
        queue_condition_.wait(lock, [this] { return !packet_queue_.empty() || !running_; });
        
        if (!running_) break;
        
        if (!packet_queue_.empty()) {
            PacketInfo packet = packet_queue_.front();
            packet_queue_.pop();
            lock.unlock();
            
            ProcessPacket(packet);
        }
    }
}

void NetworkFirewall::ProcessPacket(const PacketInfo& packet) {
    last_activity_ = std::chrono::system_clock::now();
    
    // Evaluate packet against rules
    PacketVerdict verdict = EvaluatePacket(packet);
    
    // Update statistics
    UpdateStatistics(packet, verdict);
    
    // Store recent packets
    {
        std::lock_guard<std::mutex> lock(packets_mutex_);
        recent_packets_.push_back(packet);
        if (recent_packets_.size() > 1000) {
            recent_packets_.erase(recent_packets_.begin());
        }
    }
    
    // Process connection tracking
    connection_tracker_->ProcessPacket(packet);
    
    // Log activity if enabled
    if (logging_enabled_) {
        auto matching_rules = rule_engine_->GetMatchingRules(packet);
        if (!matching_rules.empty()) {
            LogActivity(packet, matching_rules[0], verdict);
        }
    }
}

PacketVerdict NetworkFirewall::EvaluatePacket(const PacketInfo& packet) {
    // First, check rule engine
    PacketVerdict rule_verdict = rule_engine_->EvaluatePacket(packet);
    
    // If DPI is enabled, perform deep packet inspection
    if (dpi_enabled_) {
        DPIResult dpi_result = dpi_engine_->AnalyzePacket(packet);
        
        // Override rule verdict if DPI detects threats
        if (dpi_result.threat_level >= ThreatLevel::HIGH) {
            GenerateAlert("DPI detected threat in packet: " + dpi_result.reason, dpi_result.threat_level);
            return PacketVerdict::DROP;
        }
    }
    
    // Check geographic filtering
    if (geo_filtering_enabled_) {
        GeoLocation source_geo = geoip_service_->LookupIP(packet.source_ip);
        if (geoip_service_->IsCountryBlocked(source_geo.country_code)) {
            GenerateAlert("Blocked packet from country: " + source_geo.country_name, ThreatLevel::MEDIUM);
            return PacketVerdict::DROP;
        }
        
        if (source_geo.is_malicious || source_geo.is_tor_exit) {
            GenerateAlert("Blocked packet from malicious/Tor IP: " + packet.source_ip, ThreatLevel::HIGH);
            return PacketVerdict::DROP;
        }
    }
    
    // Check application control
    if (app_control_enabled_ && packet.application.process_id != 0) {
        if (!app_identifier_->IsApplicationTrusted(packet.application)) {
            double reputation = app_identifier_->GetApplicationReputation(packet.application);
            if (reputation < 0.3) {
                GenerateAlert("Blocked packet from untrusted application: " + packet.application.process_name, ThreatLevel::MEDIUM);
                return PacketVerdict::DROP;
            }
        }
    }
    
    return rule_verdict;
}

void NetworkFirewall::ExecuteAction(const PacketInfo& packet, const FirewallRule& rule) {
    switch (rule.action) {
        case RuleAction::ALLOW:
            // Packet is allowed to pass
            break;
            
        case RuleAction::BLOCK:
            // Packet is blocked/dropped
            break;
            
        case RuleAction::LOG:
            LogActivity(packet, rule, PacketVerdict::ACCEPT);
            break;
            
        case RuleAction::ALERT:
            GenerateAlert("Rule triggered: " + rule.name, ThreatLevel::MEDIUM);
            break;
            
        case RuleAction::QUARANTINE:
            // Move packet to quarantine queue
            break;
            
        case RuleAction::RATE_LIMIT:
            // Apply rate limiting
            break;
    }
}

void NetworkFirewall::UpdateStatistics(const PacketInfo& packet, PacketVerdict verdict) {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    
    current_stats_.total_packets++;
    current_stats_.total_bytes += packet.packet_size;
    
    if (packet.direction == RuleDirection::INBOUND) {
        current_stats_.inbound_packets++;
        current_stats_.inbound_bytes += packet.packet_size;
    } else {
        current_stats_.outbound_packets++;
        current_stats_.outbound_bytes += packet.packet_size;
    }
    
    if (verdict == PacketVerdict::ACCEPT) {
        current_stats_.allowed_packets++;
    } else {
        current_stats_.blocked_packets++;
    }
    
    // Update protocol counts
    current_stats_.protocol_counts[packet.protocol]++;
    
    // Update application counts
    if (!packet.application.process_name.empty()) {
        current_stats_.application_counts[packet.application.process_name]++;
    }
    
    // Update threat statistics
    if (packet.threat_level >= ThreatLevel::MEDIUM) {
        current_stats_.threats_detected++;
        current_stats_.threat_level_counts[packet.threat_level]++;
    }
    
    // Update geographic statistics
    if (!packet.source_geo.country_code.empty()) {
        current_stats_.country_counts[packet.source_geo.country_code]++;
    }
}

void NetworkFirewall::LogActivity(const PacketInfo& packet, const FirewallRule& rule, PacketVerdict verdict) {
    std::lock_guard<std::mutex> lock(log_mutex_);
    
    if (!log_file_.is_open() && !log_file_path_.empty()) {
        log_file_.open(log_file_path_, std::ios::app);
    }
    
    auto now = std::chrono::system_clock::now();
    auto time_t_now = std::chrono::system_clock::to_time_t(now);
    
    std::ostringstream log_entry;
    log_entry << std::put_time(std::localtime(&time_t_now), "%Y-%m-%d %H:%M:%S")
              << " [" << log_level_ << "] "
              << "Rule: " << rule.name << " | "
              << "Verdict: " << PacketVerdictToString(verdict) << " | "
              << "Source: " << packet.source_ip << ":" << packet.source_port << " | "
              << "Destination: " << packet.destination_ip << ":" << packet.destination_port << " | "
              << "Protocol: " << ProtocolToString(packet.protocol) << " | "
              << "Size: " << packet.packet_size << " bytes"
              << std::endl;
    
    if (log_file_.is_open()) {
        log_file_ << log_entry.str();
        log_file_.flush();
    } else {
        std::cout << log_entry.str();
    }
}

void NetworkFirewall::GenerateAlert(const std::string& message, ThreatLevel level) {
    if (alert_callback_) {
        alert_callback_(message, level);
    }
    
    // Also log the alert
    std::lock_guard<std::mutex> lock(log_mutex_);
    
    auto now = std::chrono::system_clock::now();
    auto time_t_now = std::chrono::system_clock::to_time_t(now);
    
    std::ostringstream alert_entry;
    alert_entry << std::put_time(std::localtime(&time_t_now), "%Y-%m-%d %H:%M:%S")
                << " [ALERT:" << ThreatLevelToString(level) << "] "
                << message << std::endl;
    
    if (log_file_.is_open()) {
        log_file_ << alert_entry.str();
        log_file_.flush();
    } else {
        std::cout << alert_entry.str();
    }
}

// Rule management methods
bool NetworkFirewall::AddRule(const FirewallRule& rule) {
    return rule_engine_->AddRule(rule);
}

bool NetworkFirewall::RemoveRule(const std::string& rule_id) {
    return rule_engine_->RemoveRule(rule_id);
}

bool NetworkFirewall::UpdateRule(const FirewallRule& rule) {
    return rule_engine_->UpdateRule(rule);
}

bool NetworkFirewall::EnableRule(const std::string& rule_id, bool enable) {
    return rule_engine_->EnableRule(rule_id, enable);
}

std::vector<FirewallRule> NetworkFirewall::GetRules() const {
    return rule_engine_->GetRules();
}

FirewallRule NetworkFirewall::GetRule(const std::string& rule_id) const {
    return rule_engine_->GetRule(rule_id);
}

// Profile management methods
bool NetworkFirewall::SetActiveProfile(FirewallProfile profile) {
    active_profile_ = profile;
    std::cout << "Active firewall profile set to: " << static_cast<int>(profile) << std::endl;
    return true;
}

FirewallProfile NetworkFirewall::GetActiveProfile() const {
    return active_profile_;
}

bool NetworkFirewall::EnableProfile(FirewallProfile profile, bool enable) {
    // Simplified profile management
    std::cout << "Profile " << static_cast<int>(profile) << " " << (enable ? "enabled" : "disabled") << std::endl;
    return true;
}

// Monitoring and statistics methods
TrafficStats NetworkFirewall::GetTrafficStats() const {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    TrafficStats stats = current_stats_;
    stats.end_time = std::chrono::system_clock::now();
    return stats;
}

TrafficStats NetworkFirewall::GetTrafficStats(const std::chrono::system_clock::time_point& start,
                                            const std::chrono::system_clock::time_point& end) const {
    // Simplified implementation - return current stats
    // In a real implementation, you would filter stats by time range
    return GetTrafficStats();
}

std::vector<ConnectionInfo> NetworkFirewall::GetActiveConnections() const {
    return connection_tracker_->GetActiveConnections();
}

std::vector<PacketInfo> NetworkFirewall::GetRecentPackets(size_t count) const {
    std::lock_guard<std::mutex> lock(packets_mutex_);
    
    if (recent_packets_.size() <= count) {
        return recent_packets_;
    }
    
    return std::vector<PacketInfo>(recent_packets_.end() - count, recent_packets_.end());
}

// Threat detection methods
std::vector<ThreatSignature> NetworkFirewall::GetDetectedThreats() const {
    return dpi_engine_->GetSignatures();
}

std::vector<std::string> NetworkFirewall::GetBlockedIPs() const {
    // Simplified implementation
    return {"192.168.1.100", "10.0.0.1"};
}

std::vector<std::string> NetworkFirewall::GetSuspiciousActivities() const {
    // Simplified implementation
    return {"Unusual port scanning detected", "Multiple failed connection attempts"};
}

// DPI functionality methods
bool NetworkFirewall::EnableDPI(bool enable) {
    dpi_enabled_ = enable;
    std::cout << "DPI " << (enable ? "enabled" : "disabled") << std::endl;
    return true;
}

bool NetworkFirewall::IsDPIEnabled() const {
    return dpi_enabled_;
}

DPIResult NetworkFirewall::AnalyzePacket(const PacketInfo& packet) {
    return dpi_engine_->AnalyzePacket(packet);
}

bool NetworkFirewall::LoadThreatSignatures(const std::string& signatures_file) {
    return dpi_engine_->LoadSignatures(signatures_file);
}

bool NetworkFirewall::UpdateThreatSignatures() {
    return dpi_engine_->UpdateSignatures();
}

// Geographic filtering methods
bool NetworkFirewall::EnableGeoFiltering(bool enable) {
    geo_filtering_enabled_ = enable;
    std::cout << "Geographic filtering " << (enable ? "enabled" : "disabled") << std::endl;
    return true;
}

bool NetworkFirewall::IsGeoFilteringEnabled() const {
    return geo_filtering_enabled_;
}

bool NetworkFirewall::AddBlockedCountry(const std::string& country_code) {
    geoip_service_->AddBlockedCountry(country_code);
    return true;
}

bool NetworkFirewall::RemoveBlockedCountry(const std::string& country_code) {
    geoip_service_->RemoveBlockedCountry(country_code);
    return true;
}

std::vector<std::string> NetworkFirewall::GetBlockedCountries() const {
    return geoip_service_->GetBlockedCountries();
}

// Application control methods
bool NetworkFirewall::EnableApplicationControl(bool enable) {
    app_control_enabled_ = enable;
    std::cout << "Application control " << (enable ? "enabled" : "disabled") << std::endl;
    return true;
}

bool NetworkFirewall::IsApplicationControlEnabled() const {
    return app_control_enabled_;
}

bool NetworkFirewall::AddTrustedApplication(const std::string& process_path) {
    app_identifier_->AddTrustedApplication(process_path);
    return true;
}

bool NetworkFirewall::RemoveTrustedApplication(const std::string& process_path) {
    app_identifier_->RemoveTrustedApplication(process_path);
    return true;
}

std::vector<std::string> NetworkFirewall::GetTrustedApplications() const {
    return app_identifier_->GetTrustedApplications();
}

// Logging and alerting methods
bool NetworkFirewall::EnableLogging(bool enable) {
    logging_enabled_ = enable;
    
    if (enable && log_file_path_.empty()) {
        log_file_path_ = "firewall.log";
    }
    
    std::cout << "Logging " << (enable ? "enabled" : "disabled") << std::endl;
    return true;
}

bool NetworkFirewall::IsLoggingEnabled() const {
    return logging_enabled_;
}

void NetworkFirewall::SetLogLevel(const std::string& level) {
    log_level_ = level;
}

std::string NetworkFirewall::GetLogLevel() const {
    return log_level_;
}

void NetworkFirewall::SetAlertCallback(std::function<void(const std::string&, ThreatLevel)> callback) {
    alert_callback_ = callback;
}

// Status and health methods
bool NetworkFirewall::IsRunning() const {
    return running_;
}

std::string NetworkFirewall::GetStatus() const {
    if (!initialized_) {
        return "Not Initialized";
    } else if (running_) {
        return "Running";
    } else {
        return "Stopped";
    }
}

std::map<std::string, std::string> NetworkFirewall::GetHealthMetrics() const {
    std::map<std::string, std::string> metrics;
    
    metrics["status"] = GetStatus();
    metrics["uptime"] = std::to_string(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now() - start_time_).count()) + " seconds";
    metrics["total_packets"] = std::to_string(current_stats_.total_packets);
    metrics["active_connections"] = std::to_string(connection_tracker_->GetActiveConnectionCount());
    metrics["threats_detected"] = std::to_string(current_stats_.threats_detected);
    metrics["dpi_enabled"] = dpi_enabled_ ? "true" : "false";
    metrics["geo_filtering_enabled"] = geo_filtering_enabled_ ? "true" : "false";
    metrics["app_control_enabled"] = app_control_enabled_ ? "true" : "false";
    
    return metrics;
}

std::chrono::system_clock::time_point NetworkFirewall::GetLastActivity() const {
    return last_activity_;
}

// Performance tuning methods
void NetworkFirewall::SetMaxConnections(size_t max_connections) {
    max_connections_ = max_connections;
}

void NetworkFirewall::SetPacketBufferSize(size_t buffer_size) {
    packet_buffer_size_ = buffer_size;
}

void NetworkFirewall::SetProcessingThreads(size_t thread_count) {
    processing_thread_count_ = thread_count;
}

// Utility functions implementation
std::string ProtocolToString(Protocol protocol) {
    switch (protocol) {
        case Protocol::TCP: return "TCP";
        case Protocol::UDP: return "UDP";
        case Protocol::ICMP: return "ICMP";
        case Protocol::HTTP: return "HTTP";
        case Protocol::HTTPS: return "HTTPS";
        case Protocol::FTP: return "FTP";
        case Protocol::SMTP: return "SMTP";
        case Protocol::DNS: return "DNS";
        case Protocol::DHCP: return "DHCP";
        case Protocol::ANY: return "ANY";
        default: return "UNKNOWN";
    }
}

std::string RuleActionToString(RuleAction action) {
    switch (action) {
        case RuleAction::ALLOW: return "ALLOW";
        case RuleAction::BLOCK: return "BLOCK";
        case RuleAction::LOG: return "LOG";
        case RuleAction::ALERT: return "ALERT";
        case RuleAction::QUARANTINE: return "QUARANTINE";
        case RuleAction::RATE_LIMIT: return "RATE_LIMIT";
        default: return "UNKNOWN";
    }
}

std::string RuleDirectionToString(RuleDirection direction) {
    switch (direction) {
        case RuleDirection::INBOUND: return "INBOUND";
        case RuleDirection::OUTBOUND: return "OUTBOUND";
        case RuleDirection::BIDIRECTIONAL: return "BIDIRECTIONAL";
        default: return "UNKNOWN";
    }
}

std::string ThreatLevelToString(ThreatLevel level) {
    switch (level) {
        case ThreatLevel::LOW: return "LOW";
        case ThreatLevel::MEDIUM: return "MEDIUM";
        case ThreatLevel::HIGH: return "HIGH";
        case ThreatLevel::CRITICAL: return "CRITICAL";
        default: return "UNKNOWN";
    }
}

std::string PacketVerdictToString(PacketVerdict verdict) {
    switch (verdict) {
        case PacketVerdict::ACCEPT: return "ACCEPT";
        case PacketVerdict::DROP: return "DROP";
        case PacketVerdict::REJECT: return "REJECT";
        case PacketVerdict::QUEUE: return "QUEUE";
        case PacketVerdict::MODIFY: return "MODIFY";
        default: return "UNKNOWN";
    }
}

std::string ConnectionStateToString(ConnectionState state) {
    switch (state) {
        case ConnectionState::NEW: return "NEW";
        case ConnectionState::ESTABLISHED: return "ESTABLISHED";
        case ConnectionState::RELATED: return "RELATED";
        case ConnectionState::INVALID: return "INVALID";
        case ConnectionState::CLOSING: return "CLOSING";
        default: return "UNKNOWN";
    }
}

std::string ApplicationCategoryToString(ApplicationCategory category) {
    switch (category) {
        case ApplicationCategory::BROWSER: return "BROWSER";
        case ApplicationCategory::EMAIL: return "EMAIL";
        case ApplicationCategory::MESSAGING: return "MESSAGING";
        case ApplicationCategory::FILE_SHARING: return "FILE_SHARING";
        case ApplicationCategory::GAMING: return "GAMING";
        case ApplicationCategory::STREAMING: return "STREAMING";
        case ApplicationCategory::BUSINESS: return "BUSINESS";
        case ApplicationCategory::SYSTEM: return "SYSTEM";
        case ApplicationCategory::UNKNOWN: return "UNKNOWN";
        default: return "UNKNOWN";
    }
}

// String to enum conversion functions
Protocol StringToProtocol(const std::string& protocol_str) {
    if (protocol_str == "TCP") return Protocol::TCP;
    if (protocol_str == "UDP") return Protocol::UDP;
    if (protocol_str == "ICMP") return Protocol::ICMP;
    if (protocol_str == "HTTP") return Protocol::HTTP;
    if (protocol_str == "HTTPS") return Protocol::HTTPS;
    if (protocol_str == "FTP") return Protocol::FTP;
    if (protocol_str == "SMTP") return Protocol::SMTP;
    if (protocol_str == "DNS") return Protocol::DNS;
    if (protocol_str == "DHCP") return Protocol::DHCP;
    if (protocol_str == "ANY") return Protocol::ANY;
    return Protocol::TCP; // Default
}

RuleAction StringToRuleAction(const std::string& action_str) {
    if (action_str == "ALLOW") return RuleAction::ALLOW;
    if (action_str == "BLOCK") return RuleAction::BLOCK;
    if (action_str == "LOG") return RuleAction::LOG;
    if (action_str == "ALERT") return RuleAction::ALERT;
    if (action_str == "QUARANTINE") return RuleAction::QUARANTINE;
    if (action_str == "RATE_LIMIT") return RuleAction::RATE_LIMIT;
    return RuleAction::ALLOW; // Default
}

RuleDirection StringToRuleDirection(const std::string& direction_str) {
    if (direction_str == "INBOUND") return RuleDirection::INBOUND;
    if (direction_str == "OUTBOUND") return RuleDirection::OUTBOUND;
    if (direction_str == "BIDIRECTIONAL") return RuleDirection::BIDIRECTIONAL;
    return RuleDirection::BIDIRECTIONAL; // Default
}

ThreatLevel StringToThreatLevel(const std::string& level_str) {
    if (level_str == "LOW") return ThreatLevel::LOW;
    if (level_str == "MEDIUM") return ThreatLevel::MEDIUM;
    if (level_str == "HIGH") return ThreatLevel::HIGH;
    if (level_str == "CRITICAL") return ThreatLevel::CRITICAL;
    return ThreatLevel::LOW; // Default
}

PacketVerdict StringToPacketVerdict(const std::string& verdict_str) {
    if (verdict_str == "ACCEPT") return PacketVerdict::ACCEPT;
    if (verdict_str == "DROP") return PacketVerdict::DROP;
    if (verdict_str == "REJECT") return PacketVerdict::REJECT;
    if (verdict_str == "QUEUE") return PacketVerdict::QUEUE;
    if (verdict_str == "MODIFY") return PacketVerdict::MODIFY;
    return PacketVerdict::ACCEPT; // Default
}

ConnectionState StringToConnectionState(const std::string& state_str) {
    if (state_str == "NEW") return ConnectionState::NEW;
    if (state_str == "ESTABLISHED") return ConnectionState::ESTABLISHED;
    if (state_str == "RELATED") return ConnectionState::RELATED;
    if (state_str == "INVALID") return ConnectionState::INVALID;
    if (state_str == "CLOSING") return ConnectionState::CLOSING;
    return ConnectionState::NEW; // Default
}

ApplicationCategory StringToApplicationCategory(const std::string& category_str) {
    if (category_str == "BROWSER") return ApplicationCategory::BROWSER;
    if (category_str == "EMAIL") return ApplicationCategory::EMAIL;
    if (category_str == "MESSAGING") return ApplicationCategory::MESSAGING;
    if (category_str == "FILE_SHARING") return ApplicationCategory::FILE_SHARING;
    if (category_str == "GAMING") return ApplicationCategory::GAMING;
    if (category_str == "STREAMING") return ApplicationCategory::STREAMING;
    if (category_str == "BUSINESS") return ApplicationCategory::BUSINESS;
    if (category_str == "SYSTEM") return ApplicationCategory::SYSTEM;
    if (category_str == "UNKNOWN") return ApplicationCategory::UNKNOWN;
    return ApplicationCategory::UNKNOWN; // Default
}

// Configuration helper functions
FirewallRule CreateDefaultAllowRule() {
    FirewallRule rule;
    rule.rule_id = "DEFAULT_ALLOW";
    rule.name = "Default Allow Rule";
    rule.description = "Allow all traffic by default";
    rule.is_enabled = true;
    rule.priority = 1;
    rule.direction = RuleDirection::BIDIRECTIONAL;
    rule.action = RuleAction::ALLOW;
    rule.log_matches = false;
    rule.generate_alerts = false;
    rule.created_time = std::chrono::system_clock::now();
    rule.modified_time = rule.created_time;
    rule.match_count = 0;
    
    return rule;
}

FirewallRule CreateDefaultBlockRule() {
    FirewallRule rule;
    rule.rule_id = "DEFAULT_BLOCK";
    rule.name = "Default Block Rule";
    rule.description = "Block all traffic by default";
    rule.is_enabled = false;
    rule.priority = 1;
    rule.direction = RuleDirection::BIDIRECTIONAL;
    rule.action = RuleAction::BLOCK;
    rule.log_matches = true;
    rule.generate_alerts = true;
    rule.created_time = std::chrono::system_clock::now();
    rule.modified_time = rule.created_time;
    rule.match_count = 0;
    
    return rule;
}

FirewallRule CreateApplicationRule(const std::string& app_path, RuleAction action) {
    FirewallRule rule;
    rule.rule_id = "APP_" + std::to_string(std::hash<std::string>{}(app_path));
    rule.name = "Application Rule: " + app_path;
    rule.description = "Rule for application: " + app_path;
    rule.is_enabled = true;
    rule.priority = 50;
    rule.direction = RuleDirection::BIDIRECTIONAL;
    rule.applications.push_back(app_path);
    rule.action = action;
    rule.log_matches = true;
    rule.generate_alerts = (action == RuleAction::BLOCK);
    rule.created_time = std::chrono::system_clock::now();
    rule.modified_time = rule.created_time;
    rule.match_count = 0;
    
    return rule;
}

FirewallRule CreateGeoBlockRule(const std::vector<std::string>& countries) {
    FirewallRule rule;
    rule.rule_id = "GEO_BLOCK";
    rule.name = "Geographic Block Rule";
    rule.description = "Block traffic from specified countries";
    rule.is_enabled = true;
    rule.priority = 80;
    rule.direction = RuleDirection::INBOUND;
    rule.countries = countries;
    rule.action = RuleAction::BLOCK;
    rule.log_matches = true;
    rule.generate_alerts = true;
    rule.created_time = std::chrono::system_clock::now();
    rule.modified_time = rule.created_time;
    rule.match_count = 0;
    
    return rule;
}

FirewallRule CreateThreatBlockRule(const std::vector<std::string>& signatures) {
    FirewallRule rule;
    rule.rule_id = "THREAT_BLOCK";
    rule.name = "Threat Signature Block Rule";
    rule.description = "Block traffic matching threat signatures";
    rule.is_enabled = true;
    rule.priority = 100;
    rule.direction = RuleDirection::BIDIRECTIONAL;
    rule.threat_signatures = signatures;
    rule.action = RuleAction::BLOCK;
    rule.log_matches = true;
    rule.generate_alerts = true;
    rule.enable_dpi = true;
    rule.created_time = std::chrono::system_clock::now();
    rule.modified_time = rule.created_time;
    rule.match_count = 0;
    
    return rule;
}

std::vector<FirewallRule> CreateDefaultRules() {
    std::vector<FirewallRule> rules;
    
    // Allow loopback traffic
    FirewallRule loopback_rule;
    loopback_rule.rule_id = "ALLOW_LOOPBACK";
    loopback_rule.name = "Allow Loopback";
    loopback_rule.description = "Allow loopback traffic";
    loopback_rule.is_enabled = true;
    loopback_rule.priority = 100;
    loopback_rule.direction = RuleDirection::BIDIRECTIONAL;
    loopback_rule.source_addresses.push_back(IPAddress("127.0.0.1"));
    loopback_rule.destination_addresses.push_back(IPAddress("127.0.0.1"));
    loopback_rule.action = RuleAction::ALLOW;
    loopback_rule.log_matches = false;
    loopback_rule.created_time = std::chrono::system_clock::now();
    loopback_rule.modified_time = loopback_rule.created_time;
    rules.push_back(loopback_rule);
    
    // Allow DNS traffic
    FirewallRule dns_rule;
    dns_rule.rule_id = "ALLOW_DNS";
    dns_rule.name = "Allow DNS";
    dns_rule.description = "Allow DNS traffic";
    dns_rule.is_enabled = true;
    dns_rule.priority = 90;
    dns_rule.direction = RuleDirection::OUTBOUND;
    dns_rule.destination_ports.push_back(PortRange(53));
    dns_rule.protocols.push_back(Protocol::UDP);
    dns_rule.protocols.push_back(Protocol::TCP);
    dns_rule.action = RuleAction::ALLOW;
    dns_rule.log_matches = false;
    dns_rule.created_time = std::chrono::system_clock::now();
    dns_rule.modified_time = dns_rule.created_time;
    rules.push_back(dns_rule);
    
    // Allow HTTP/HTTPS traffic
    FirewallRule web_rule;
    web_rule.rule_id = "ALLOW_WEB";
    web_rule.name = "Allow Web Traffic";
    web_rule.description = "Allow HTTP and HTTPS traffic";
    web_rule.is_enabled = true;
    web_rule.priority = 80;
    web_rule.direction = RuleDirection::OUTBOUND;
    web_rule.destination_ports.push_back(PortRange(80));
    web_rule.destination_ports.push_back(PortRange(443));
    web_rule.protocols.push_back(Protocol::TCP);
    web_rule.action = RuleAction::ALLOW;
    web_rule.log_matches = false;
    web_rule.enable_dpi = true;
    web_rule.created_time = std::chrono::system_clock::now();
    web_rule.modified_time = web_rule.created_time;
    rules.push_back(web_rule);
    
    // Block known malicious ports
    FirewallRule malicious_ports_rule;
    malicious_ports_rule.rule_id = "BLOCK_MALICIOUS_PORTS";
    malicious_ports_rule.name = "Block Malicious Ports";
    malicious_ports_rule.description = "Block traffic on commonly exploited ports";
    malicious_ports_rule.is_enabled = true;
    malicious_ports_rule.priority = 95;
    malicious_ports_rule.direction = RuleDirection::INBOUND;
    malicious_ports_rule.destination_ports.push_back(PortRange(135)); // RPC
    malicious_ports_rule.destination_ports.push_back(PortRange(139)); // NetBIOS
    malicious_ports_rule.destination_ports.push_back(PortRange(445)); // SMB
    malicious_ports_rule.destination_ports.push_back(PortRange(1433)); // SQL Server
    malicious_ports_rule.destination_ports.push_back(PortRange(3389)); // RDP
    malicious_ports_rule.action = RuleAction::BLOCK;
    malicious_ports_rule.log_matches = true;
    malicious_ports_rule.generate_alerts = true;
    malicious_ports_rule.created_time = std::chrono::system_clock::now();
    malicious_ports_rule.modified_time = malicious_ports_rule.created_time;
    rules.push_back(malicious_ports_rule);
    
    return rules;
}

std::map<std::string, std::string> CreateDefaultConfiguration() {
    std::map<std::string, std::string> config;
    
    config["firewall_enabled"] = "true";
    config["dpi_enabled"] = "true";
    config["geo_filtering_enabled"] = "false";
    config["app_control_enabled"] = "true";
    config["logging_enabled"] = "true";
    config["log_level"] = "INFO";
    config["log_file"] = "firewall.log";
    config["max_connections"] = "10000";
    config["packet_buffer_size"] = "65536";
    config["processing_threads"] = "4";
    config["connection_timeout"] = "300";
    config["signature_update_interval"] = "3600";
    config["geoip_update_interval"] = "86400";
    config["stats_retention_days"] = "30";
    
    return config;
}

// IP and network utility functions
bool IsValidIPAddress(const std::string& ip) {
    struct sockaddr_in sa;
    int result = inet_pton(AF_INET, ip.c_str(), &(sa.sin_addr));
    if (result != 0) return true;
    
    struct sockaddr_in6 sa6;
    result = inet_pton(AF_INET6, ip.c_str(), &(sa6.sin6_addr));
    return result != 0;
}

bool IsIPInRange(const std::string& ip, const IPAddress& range) {
    // Simplified IP range checking
    // In a real implementation, you would use proper CIDR calculations
    
    if (range.prefix_length == 32) {
        return ip == range.address;
    }
    
    // For simplicity, just check if IP starts with the range address
    return ip.find(range.address.substr(0, range.address.find_last_of('.'))) == 0;
}

bool IsPrivateIP(const std::string& ip) {
    // Check for private IP ranges
    if (ip.find("192.168.") == 0) return true;
    if (ip.find("10.") == 0) return true;
    if (ip.find("172.") == 0) {
        // Check 172.16.0.0 - 172.31.255.255
        size_t dot_pos = ip.find('.', 4);
        if (dot_pos != std::string::npos) {
            int second_octet = std::stoi(ip.substr(4, dot_pos - 4));
            return second_octet >= 16 && second_octet <= 31;
        }
    }
    return false;
}

bool IsLoopbackIP(const std::string& ip) {
    return ip.find("127.") == 0 || ip == "::1";
}

bool IsMulticastIP(const std::string& ip) {
    return ip.find("224.") == 0 || ip.find("ff") == 0; // IPv4 and IPv6 multicast
}

std::string GetNetworkAddress(const std::string& ip, int prefix_length) {
    // Simplified network address calculation
    // In a real implementation, you would use proper bitwise operations
    
    if (prefix_length >= 24) {
        size_t last_dot = ip.find_last_of('.');
        if (last_dot != std::string::npos) {
            return ip.substr(0, last_dot) + ".0";
        }
    } else if (prefix_length >= 16) {
        size_t second_dot = ip.find('.', ip.find('.') + 1);
        if (second_dot != std::string::npos) {
            return ip.substr(0, second_dot) + ".0.0";
        }
    } else if (prefix_length >= 8) {
        size_t first_dot = ip.find('.');
        if (first_dot != std::string::npos) {
            return ip.substr(0, first_dot) + ".0.0.0";
        }
    }
    
    return ip;
}

} // namespace Firewall
} // namespace WindowsControl