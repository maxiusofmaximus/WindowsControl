#include "NetworkMonitor.h"
#include <json/json.h>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <regex>
#include <iomanip>

namespace WindowsControl {
namespace Network {

NetworkMonitor::NetworkMonitor()
    : m_running(false), m_capturing(false) {
    
    // Configuración por defecto
    m_config.monitored_interfaces = {"all"};
    m_config.monitoring_mode = MonitoringMode::HYBRID;
    m_config.capture_filter = CaptureFilter::ALL_TRAFFIC;
    m_config.custom_filter_expression = "";
    m_config.max_packet_size = 65535;
    m_config.capture_buffer_size = 1024 * 1024; // 1MB
    m_config.enable_promiscuous_mode = false;
    
    m_config.enable_real_time_analysis = true;
    m_config.enable_deep_packet_inspection = true;
    m_config.enable_protocol_analysis = true;
    m_config.enable_behavioral_analysis = true;
    m_config.enable_geolocation_analysis = true;
    m_config.enable_dns_analysis = true;
    m_config.enable_ssl_analysis = true;
    
    m_config.enable_alerting = true;
    m_config.enabled_alert_types = {
        AlertType::SUSPICIOUS_TRAFFIC,
        AlertType::MALWARE_COMMUNICATION,
        AlertType::DATA_EXFILTRATION,
        AlertType::BRUTE_FORCE_ATTACK,
        AlertType::DDoS_ATTACK,
        AlertType::PORT_SCAN,
        AlertType::LATERAL_MOVEMENT,
        AlertType::COMMAND_AND_CONTROL
    };
    m_config.minimum_alert_severity = AlertSeverity::MEDIUM;
    m_config.alert_rate_limit = 100;
    m_config.alert_suppression_time = std::chrono::seconds(300);
    
    m_config.data_directory = "./network_data";
    m_config.max_storage_size_gb = 10;
    m_config.data_retention_period = std::chrono::hours(24 * 7); // 7 días
    m_config.enable_compression = true;
    m_config.enable_encryption = false;
    
    m_config.worker_thread_count = 4;
    m_config.analysis_thread_count = 2;
    m_config.max_memory_usage_mb = 2048;
    m_config.packet_queue_size = 10000;
    m_config.connection_timeout_seconds = 300;
    
    m_config.enable_baseline_learning = true;
    m_config.baseline_learning_period_days = 7;
    m_config.anomaly_threshold = 0.7;
    m_config.enable_adaptive_thresholds = true;
    
    m_config.enable_threat_intelligence_integration = true;
    m_config.enable_geoip_lookup = true;
    m_config.enable_whois_lookup = false;
    m_config.enable_reputation_checking = true;
    m_config.threat_intel_feeds = {
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "https://www.spamhaus.org/drop/drop.txt"
    };
    
    m_config.enable_syslog_export = false;
    m_config.enable_json_export = true;
    m_config.enable_pcap_export = false;
    m_config.syslog_server = "127.0.0.1";
    m_config.syslog_port = 514;
    m_config.export_directory = "./network_exports";
}

NetworkMonitor::~NetworkMonitor() {
    Shutdown();
}

bool NetworkMonitor::Initialize(const NetworkMonitorConfig& config) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_config = config;
    
    // Crear directorios necesarios
    std::filesystem::create_directories(m_config.data_directory);
    std::filesystem::create_directories(m_config.export_directory);
    
    // Inicializar Winsock
    InitializeWinsock();
    
    // Inicializar interfaces de red
    if (!InitializeInterfaces()) {
        return false;
    }
    
    // Inicializar libpcap
    if (!InitializePcap()) {
        return false;
    }
    
    // Inicializar GeoIP
    InitializeGeoIP();
    
    return true;
}

bool NetworkMonitor::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_running) {
        return true;
    }
    
    // Iniciar hilos de trabajo
    for (int i = 0; i < m_config.worker_thread_count; ++i) {
        m_worker_threads.emplace_back(&NetworkMonitor::PacketProcessingThread, this);
    }
    
    for (int i = 0; i < m_config.analysis_thread_count; ++i) {
        m_analysis_threads.emplace_back(&NetworkMonitor::ConnectionAnalysisThread, this);
    }
    
    m_worker_threads.emplace_back(&NetworkMonitor::AlertProcessingThread, this);
    m_worker_threads.emplace_back(&NetworkMonitor::StatisticsThread, this);
    m_worker_threads.emplace_back(&NetworkMonitor::BaselineUpdateThread, this);
    m_worker_threads.emplace_back(&NetworkMonitor::CleanupThread, this);
    
    // Iniciar captura de paquetes en interfaces monitoreadas
    for (const auto& interface_name : m_config.monitored_interfaces) {
        if (interface_name == "all") {
            // Monitorear todas las interfaces
            for (const auto& [name, interface] : m_interfaces) {
                if (interface.is_active) {
                    StartPacketCapture(name);
                }
            }
        } else {
            StartPacketCapture(interface_name);
        }
    }
    
    m_running = true;
    return true;
}

bool NetworkMonitor::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_running) {
        return true;
    }
    
    m_running = false;
    m_capturing = false;
    
    // Detener captura de paquetes
    for (auto& [interface_name, handle] : m_capture_handles) {
        if (handle) {
            pcap_breakloop(handle);
        }
    }
    
    // Notificar a todos los hilos
    m_cv.notify_all();
    
    // Esperar a que terminen los hilos de captura
    for (auto& [interface_name, thread] : m_interface_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_interface_threads.clear();
    
    // Esperar a que terminen los hilos de trabajo
    for (auto& thread : m_worker_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_worker_threads.clear();
    
    for (auto& thread : m_analysis_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_analysis_threads.clear();
    
    return true;
}

bool NetworkMonitor::Shutdown() {
    Stop();
    
    // Limpiar recursos
    CleanupPcap();
    CleanupGeoIP();
    CleanupWinsock();
    
    return true;
}

bool NetworkMonitor::IsRunning() const {
    return m_running;
}

std::vector<NetworkInterface> NetworkMonitor::GetNetworkInterfaces() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<NetworkInterface> interfaces;
    for (const auto& [name, interface] : m_interfaces) {
        interfaces.push_back(interface);
    }
    
    return interfaces;
}

bool NetworkMonitor::StartPacketCapture(const std::string& interface_name) {
    if (m_capture_handles.find(interface_name) != m_capture_handles.end()) {
        return true; // Ya está capturando
    }
    
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle = pcap_open_live(interface_name.c_str(), 
                                   m_config.max_packet_size,
                                   m_config.enable_promiscuous_mode ? 1 : 0,
                                   1000, // timeout en ms
                                   errbuf);
    
    if (!handle) {
        return false;
    }
    
    // Configurar filtro de captura
    if (!m_config.custom_filter_expression.empty()) {
        struct bpf_program filter;
        if (pcap_compile(handle, &filter, m_config.custom_filter_expression.c_str(), 0, PCAP_NETMASK_UNKNOWN) == 0) {
            pcap_setfilter(handle, &filter);
            pcap_freecode(&filter);
        }
    }
    
    m_capture_handles[interface_name] = handle;
    
    // Iniciar hilo de captura para esta interfaz
    m_interface_threads[interface_name] = std::thread(&NetworkMonitor::PacketCaptureThread, this, interface_name);
    
    return true;
}

bool NetworkMonitor::StopPacketCapture(const std::string& interface_name) {
    auto handle_it = m_capture_handles.find(interface_name);
    if (handle_it == m_capture_handles.end()) {
        return false;
    }
    
    // Detener captura
    pcap_breakloop(handle_it->second);
    
    // Esperar a que termine el hilo
    auto thread_it = m_interface_threads.find(interface_name);
    if (thread_it != m_interface_threads.end() && thread_it->second.joinable()) {
        thread_it->second.join();
        m_interface_threads.erase(thread_it);
    }
    
    // Cerrar handle
    pcap_close(handle_it->second);
    m_capture_handles.erase(handle_it);
    
    return true;
}

std::vector<ConnectionInfo> NetworkMonitor::GetActiveConnections() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<ConnectionInfo> connections;
    for (const auto& [id, connection] : m_active_connections) {
        connections.push_back(connection);
    }
    
    return connections;
}

TrafficStatistics NetworkMonitor::GetCurrentStatistics(const std::string& interface_name) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (interface_name.empty()) {
        // Estadísticas agregadas de todas las interfaces
        TrafficStatistics aggregated;
        aggregated.timestamp = std::chrono::system_clock::now();
        aggregated.interface_name = "all";
        
        for (const auto& [name, interface] : m_interfaces) {
            auto stats = CalculateInterfaceStatistics(name);
            aggregated.total_bytes += stats.total_bytes;
            aggregated.total_packets += stats.total_packets;
            aggregated.tcp_packets += stats.tcp_packets;
            aggregated.udp_packets += stats.udp_packets;
            aggregated.icmp_packets += stats.icmp_packets;
            aggregated.http_requests += stats.http_requests;
            aggregated.https_requests += stats.https_requests;
            aggregated.dns_queries += stats.dns_queries;
            aggregated.unique_sources += stats.unique_sources;
            aggregated.unique_destinations += stats.unique_destinations;
            aggregated.active_connections += stats.active_connections;
        }
        
        return aggregated;
    } else {
        return CalculateInterfaceStatistics(interface_name);
    }
}

std::vector<NetworkAlert> NetworkMonitor::GetActiveAlerts() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    std::vector<NetworkAlert> alerts;
    for (const auto& [id, alert] : m_active_alerts) {
        if (!alert.is_acknowledged) {
            alerts.push_back(alert);
        }
    }
    
    return alerts;
}

bool NetworkMonitor::AcknowledgeAlert(const std::string& alert_id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_active_alerts.find(alert_id);
    if (it != m_active_alerts.end()) {
        it->second.is_acknowledged = true;
        return true;
    }
    
    return false;
}

// Métodos de hilos
void NetworkMonitor::PacketCaptureThread(const std::string& interface_name) {
    auto handle_it = m_capture_handles.find(interface_name);
    if (handle_it == m_capture_handles.end()) {
        return;
    }
    
    pcap_t* handle = handle_it->second;
    
    while (m_running && m_capturing) {
        struct pcap_pkthdr* header;
        const u_char* packet_data;
        
        int result = pcap_next_ex(handle, &header, &packet_data);
        
        if (result == 1) {
            // Paquete capturado exitosamente
            PacketInfo packet = ParsePacket(packet_data, header->caplen, interface_name);
            
            if (ValidatePacket(packet)) {
                std::lock_guard<std::mutex> lock(m_mutex);
                if (m_packet_queue.size() < m_config.packet_queue_size) {
                    m_packet_queue.push(packet);
                    m_cv.notify_one();
                }
            }
        } else if (result == 0) {
            // Timeout - continuar
            continue;
        } else {
            // Error o fin de captura
            break;
        }
    }
}

void NetworkMonitor::PacketProcessingThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait_for(lock, std::chrono::milliseconds(100), [this] {
            return !m_packet_queue.empty() || !m_running;
        });
        
        if (!m_running) break;
        
        if (!m_packet_queue.empty()) {
            PacketInfo packet = m_packet_queue.front();
            m_packet_queue.pop();
            lock.unlock();
            
            ProcessPacket(packet);
        }
    }
}

void NetworkMonitor::ConnectionAnalysisThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait_for(lock, std::chrono::seconds(1), [this] {
            return !m_connection_queue.empty() || !m_running;
        });
        
        if (!m_running) break;
        
        if (!m_connection_queue.empty()) {
            ConnectionInfo connection = m_connection_queue.front();
            m_connection_queue.pop();
            lock.unlock();
            
            AnalyzeConnection(connection);
        }
    }
}

void NetworkMonitor::AlertProcessingThread() {
    while (m_running) {
        std::unique_lock<std::mutex> lock(m_mutex);
        m_cv.wait_for(lock, std::chrono::seconds(1), [this] {
            return !m_alert_queue.empty() || !m_running;
        });
        
        if (!m_running) break;
        
        if (!m_alert_queue.empty()) {
            NetworkAlert alert = m_alert_queue.front();
            m_alert_queue.pop();
            lock.unlock();
            
            // Procesar alerta
            if (!ShouldSuppressAlert(alert)) {
                std::lock_guard<std::mutex> alert_lock(m_mutex);
                m_active_alerts[alert.alert_id] = alert;
                
                // Disparar callback
                if (m_alert_callback) {
                    m_alert_callback(alert);
                }
            }
        }
    }
}

void NetworkMonitor::StatisticsThread() {
    while (m_running) {
        std::this_thread::sleep_for(std::chrono::seconds(60)); // Actualizar cada minuto
        
        if (!m_running) break;
        
        CalculateStatistics();
    }
}

void NetworkMonitor::BaselineUpdateThread() {
    while (m_running) {
        std::this_thread::sleep_for(std::chrono::hours(1)); // Actualizar cada hora
        
        if (!m_running) break;
        
        if (m_config.enable_baseline_learning) {
            UpdateBaselines();
        }
    }
}

void NetworkMonitor::CleanupThread() {
    while (m_running) {
        std::this_thread::sleep_for(std::chrono::minutes(30)); // Limpiar cada 30 minutos
        
        if (!m_running) break;
        
        auto now = std::chrono::system_clock::now();
        auto retention_time = now - m_config.data_retention_period;
        
        std::lock_guard<std::mutex> lock(m_mutex);
        
        // Limpiar conexiones expiradas
        for (auto it = m_active_connections.begin(); it != m_active_connections.end();) {
            if (it->second.last_activity < retention_time) {
                it = m_active_connections.erase(it);
            } else {
                ++it;
            }
        }
        
        // Limpiar alertas antiguas
        for (auto it = m_active_alerts.begin(); it != m_active_alerts.end();) {
            if (it->second.timestamp < retention_time && it->second.is_acknowledged) {
                it = m_active_alerts.erase(it);
            } else {
                ++it;
            }
        }
        
        // Limpiar historial de paquetes
        while (!m_packet_history.empty() && 
               m_packet_history.front().timestamp < retention_time) {
            m_packet_history.pop();
        }
    }
}

void NetworkMonitor::ProcessPacket(const PacketInfo& packet) {
    // Actualizar estadísticas
    UpdateStatistics(packet);
    
    // Analizar paquete
    if (m_config.enable_real_time_analysis) {
        AnalyzePacket(packet);
    }
    
    // Actualizar conexión
    UpdateConnection(packet);
    
    // Detectar amenazas
    DetectThreats(packet);
    
    // Análisis DNS
    if (m_config.enable_dns_analysis && packet.destination_port == 53) {
        AnalyzeDnsPacket(packet);
    }
    
    // Almacenar en historial
    std::lock_guard<std::mutex> lock(m_mutex);
    m_packet_history.push(packet);
    
    // Limitar tamaño del historial
    if (m_packet_history.size() > 10000) {
        m_packet_history.pop();
    }
    
    // Disparar callback
    if (m_packet_callback) {
        m_packet_callback(packet);
    }
}

void NetworkMonitor::AnalyzePacket(const PacketInfo& packet) {
    // Análisis de protocolo
    if (m_config.enable_protocol_analysis) {
        // Detectar protocolos anómalos
        if (packet.protocol == ProtocolType::UNKNOWN) {
            CreateAlert(AlertType::PROTOCOL_ANOMALY, AlertSeverity::LOW,
                       "Unknown protocol detected", packet);
        }
    }
    
    // Análisis geográfico
    if (m_config.enable_geolocation_analysis) {
        if (packet.destination_geo == GeoLocation::SUSPICIOUS_COUNTRY) {
            CreateAlert(AlertType::GEOGRAPHIC_ANOMALY, AlertSeverity::MEDIUM,
                       "Traffic to suspicious country detected", packet);
        }
    }
    
    // Análisis de tamaño de paquete
    if (packet.packet_size > 9000) { // Jumbo frame
        CreateAlert(AlertType::PROTOCOL_ANOMALY, AlertSeverity::LOW,
                   "Jumbo frame detected", packet);
    }
}

void NetworkMonitor::UpdateConnection(const PacketInfo& packet) {
    std::string connection_id = GenerateConnectionId(
        packet.source_ip, packet.destination_ip,
        packet.source_port, packet.destination_port,
        packet.protocol
    );
    
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = m_active_connections.find(connection_id);
    if (it == m_active_connections.end()) {
        // Nueva conexión
        ConnectionInfo connection;
        connection.connection_id = connection_id;
        connection.source_ip = packet.source_ip;
        connection.destination_ip = packet.destination_ip;
        connection.source_port = packet.source_port;
        connection.destination_port = packet.destination_port;
        connection.protocol = packet.protocol;
        connection.state = DetermineConnectionState(packet);
        connection.direction = packet.direction;
        connection.start_time = packet.timestamp;
        connection.last_activity = packet.timestamp;
        connection.bytes_sent = 0;
        connection.bytes_received = 0;
        connection.packets_sent = 0;
        connection.packets_received = 0;
        connection.is_suspicious = false;
        connection.risk_score = 0.0;
        connection.destination_geo = packet.destination_geo;
        
        m_active_connections[connection_id] = connection;
        
        // Añadir a cola de análisis
        m_connection_queue.push(connection);
        m_cv.notify_one();
    } else {
        // Actualizar conexión existente
        auto& connection = it->second;
        connection.last_activity = packet.timestamp;
        
        if (packet.direction == TrafficDirection::OUTBOUND) {
            connection.bytes_sent += packet.packet_size;
            connection.packets_sent++;
        } else {
            connection.bytes_received += packet.packet_size;
            connection.packets_received++;
        }
        
        connection.state = DetermineConnectionState(packet);
    }
}

void NetworkMonitor::AnalyzeConnection(const ConnectionInfo& connection) {
    // Análisis de comportamiento
    if (m_config.enable_behavioral_analysis) {
        if (IsAnomalousConnection(connection)) {
            CreateAlert(AlertType::BEHAVIORAL_ANOMALY, AlertSeverity::MEDIUM,
                       "Anomalous connection behavior detected", connection);
        }
    }
    
    // Detectar amenazas específicas de conexión
    DetectThreats(connection);
}

PacketInfo NetworkMonitor::ParsePacket(const uint8_t* packet_data, uint32_t packet_length, const std::string& interface_name) {
    PacketInfo packet;
    packet.packet_id = GeneratePacketId();
    packet.timestamp = std::chrono::system_clock::now();
    packet.interface_name = interface_name;
    packet.packet_size = packet_length;
    packet.is_encrypted = false;
    packet.is_fragmented = false;
    
    if (packet_length < 14) { // Tamaño mínimo de frame Ethernet
        return packet;
    }
    
    // Parsear header Ethernet
    const uint8_t* eth_header = packet_data;
    uint16_t eth_type = ntohs(*(uint16_t*)(eth_header + 12));
    
    if (eth_type == 0x0800) { // IPv4
        if (packet_length < 34) { // 14 (Ethernet) + 20 (IPv4 mínimo)
            return packet;
        }
        
        const uint8_t* ip_header = packet_data + 14;
        uint8_t version = (ip_header[0] >> 4) & 0x0F;
        uint8_t ihl = ip_header[0] & 0x0F;
        uint8_t protocol = ip_header[9];
        uint16_t total_length = ntohs(*(uint16_t*)(ip_header + 2));
        uint8_t ttl = ip_header[8];
        uint16_t flags = ntohs(*(uint16_t*)(ip_header + 6));
        
        if (version != 4) {
            return packet;
        }
        
        // Extraer IPs
        uint32_t src_ip = ntohl(*(uint32_t*)(ip_header + 12));
        uint32_t dst_ip = ntohl(*(uint32_t*)(ip_header + 16));
        packet.source_ip = IpToString(src_ip);
        packet.destination_ip = IpToString(dst_ip);
        packet.ttl = ttl;
        packet.flags = flags;
        packet.is_fragmented = (flags & 0x2000) != 0; // More Fragments bit
        
        // Determinar dirección del tráfico
        packet.direction = DetermineDirection(packet.source_ip, packet.destination_ip);
        
        // Geolocalización
        if (m_config.enable_geoip_lookup) {
            packet.source_geo = GetIpGeolocation(packet.source_ip);
            packet.destination_geo = GetIpGeolocation(packet.destination_ip);
        }
        
        uint32_t ip_header_length = ihl * 4;
        if (packet_length < 14 + ip_header_length + 4) {
            return packet;
        }
        
        const uint8_t* transport_header = packet_data + 14 + ip_header_length;
        
        if (protocol == 6) { // TCP
            packet.protocol = ProtocolType::TCP;
            packet.source_port = ntohs(*(uint16_t*)transport_header);
            packet.destination_port = ntohs(*(uint16_t*)(transport_header + 2));
            
            // Determinar protocolo de aplicación
            if (packet.destination_port == 80) {
                packet.application_protocol = "HTTP";
            } else if (packet.destination_port == 443) {
                packet.application_protocol = "HTTPS";
                packet.is_encrypted = true;
            } else if (packet.destination_port == 22) {
                packet.application_protocol = "SSH";
                packet.is_encrypted = true;
            } else if (packet.destination_port == 21) {
                packet.application_protocol = "FTP";
            } else if (packet.destination_port == 25) {
                packet.application_protocol = "SMTP";
            }
            
        } else if (protocol == 17) { // UDP
            packet.protocol = ProtocolType::UDP;
            packet.source_port = ntohs(*(uint16_t*)transport_header);
            packet.destination_port = ntohs(*(uint16_t*)(transport_header + 2));
            
            if (packet.destination_port == 53) {
                packet.application_protocol = "DNS";
            } else if (packet.destination_port == 67 || packet.destination_port == 68) {
                packet.application_protocol = "DHCP";
            } else if (packet.destination_port == 161) {
                packet.application_protocol = "SNMP";
            }
            
        } else if (protocol == 1) { // ICMP
            packet.protocol = ProtocolType::ICMP;
            packet.source_port = 0;
            packet.destination_port = 0;
            packet.application_protocol = "ICMP";
        }
        
        // Calcular tamaño del payload
        uint32_t headers_size = 14 + ip_header_length;
        if (packet.protocol == ProtocolType::TCP) {
            uint8_t tcp_header_length = ((transport_header[12] >> 4) & 0x0F) * 4;
            headers_size += tcp_header_length;
        } else if (packet.protocol == ProtocolType::UDP) {
            headers_size += 8; // UDP header size
        }
        
        if (packet_length > headers_size) {
            packet.payload_size = packet_length - headers_size;
            
            // Extraer payload (limitado para análisis)
            uint32_t payload_to_extract = std::min(packet.payload_size, 1024u);
            packet.payload.assign(packet_data + headers_size, 
                                packet_data + headers_size + payload_to_extract);
        }
    }
    
    return packet;
}

void NetworkMonitor::DetectThreats(const PacketInfo& packet) {
    // Detectar tráfico sospechoso
    if (IsSuspiciousTraffic(packet)) {
        CreateAlert(AlertType::SUSPICIOUS_TRAFFIC, AlertSeverity::MEDIUM,
                   "Suspicious traffic pattern detected", packet);
    }
    
    // Detectar escaneo de puertos
    if (IsPortScanDetected(packet.source_ip)) {
        CreateAlert(AlertType::PORT_SCAN, AlertSeverity::HIGH,
                   "Port scan detected from " + packet.source_ip, packet);
    }
    
    // Detectar DDoS
    if (IsDdosDetected(packet.destination_ip)) {
        CreateAlert(AlertType::DDoS_ATTACK, AlertSeverity::CRITICAL,
                   "DDoS attack detected against " + packet.destination_ip, packet);
    }
}

void NetworkMonitor::DetectThreats(const ConnectionInfo& connection) {
    // Detectar comunicación con malware
    if (IsMalwareCommunication(connection)) {
        CreateAlert(AlertType::MALWARE_COMMUNICATION, AlertSeverity::HIGH,
                   "Malware communication detected", connection);
    }
    
    // Detectar exfiltración de datos
    if (IsDataExfiltrationDetected(connection)) {
        CreateAlert(AlertType::DATA_EXFILTRATION, AlertSeverity::CRITICAL,
                   "Data exfiltration detected", connection);
    }
}

bool NetworkMonitor::IsSuspiciousTraffic(const PacketInfo& packet) {
    // Tráfico a puertos sospechosos
    std::set<uint16_t> suspicious_ports = {
        1337, 31337, 12345, 54321, 9999, 6666, 6667, 6668, 6669
    };
    
    if (suspicious_ports.count(packet.destination_port) > 0) {
        return true;
    }
    
    // Tráfico a países sospechosos
    if (packet.destination_geo == GeoLocation::SUSPICIOUS_COUNTRY) {
        return true;
    }
    
    // Paquetes con payload sospechoso
    if (!packet.payload.empty()) {
        std::string payload_str(packet.payload.begin(), packet.payload.end());
        
        // Buscar patrones sospechosos
        std::vector<std::string> suspicious_patterns = {
            "cmd.exe", "powershell", "wget", "curl", "nc.exe", "netcat"
        };
        
        for (const auto& pattern : suspicious_patterns) {
            if (payload_str.find(pattern) != std::string::npos) {
                return true;
            }
        }
    }
    
    return false;
}

bool NetworkMonitor::IsPortScanDetected(const std::string& source_ip) {
    // Implementación simplificada de detección de escaneo de puertos
    auto now = std::chrono::system_clock::now();
    auto window_start = now - std::chrono::minutes(1);
    
    std::set<uint16_t> contacted_ports;
    
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& [id, connection] : m_active_connections) {
        if (connection.source_ip == source_ip && 
            connection.start_time >= window_start) {
            contacted_ports.insert(connection.destination_port);
        }
    }
    
    // Si contacta más de 20 puertos en 1 minuto, es probable un escaneo
    return contacted_ports.size() > 20;
}

bool NetworkMonitor::IsDdosDetected(const std::string& destination_ip) {
    // Implementación simplificada de detección de DDoS
    auto now = std::chrono::system_clock::now();
    auto window_start = now - std::chrono::minutes(1);
    
    uint32_t connection_count = 0;
    
    std::lock_guard<std::mutex> lock(m_mutex);
    for (const auto& [id, connection] : m_active_connections) {
        if (connection.destination_ip == destination_ip && 
            connection.start_time >= window_start) {
            connection_count++;
        }
    }
    
    // Si hay más de 1000 conexiones en 1 minuto, es probable DDoS
    return connection_count > 1000;
}

bool NetworkMonitor::IsMalwareCommunication(const ConnectionInfo& connection) {
    // Verificar si la IP de destino está en listas de malware conocido
    // En una implementación real, esto consultaría bases de datos de threat intelligence
    
    // Patrones sospechosos de comunicación C2
    if (connection.destination_port == 8080 || 
        connection.destination_port == 8443 ||
        connection.destination_port == 443) {
        
        // Verificar patrones de tráfico regulares (beacon)
        if (connection.packets_sent > 10 && connection.packets_received > 10) {
            double ratio = static_cast<double>(connection.bytes_sent) / connection.bytes_received;
            if (ratio > 0.8 && ratio < 1.2) { // Tráfico bidireccional equilibrado
                return true;
            }
        }
    }
    
    return false;
}

bool NetworkMonitor::IsDataExfiltrationDetected(const ConnectionInfo& connection) {
    // Detectar grandes transferencias de datos salientes
    if (connection.direction == TrafficDirection::OUTBOUND) {
        // Más de 100MB transferidos
        if (connection.bytes_sent > 100 * 1024 * 1024) {
            return true;
        }
        
        // Transferencia rápida y sostenida
        auto duration = std::chrono::duration_cast<std::chrono::seconds>(
            connection.last_activity - connection.start_time).count();
        
        if (duration > 0) {
            double transfer_rate = static_cast<double>(connection.bytes_sent) / duration;
            if (transfer_rate > 1024 * 1024) { // Más de 1MB/s
                return true;
            }
        }
    }
    
    return false;
}

void NetworkMonitor::CreateAlert(AlertType type, AlertSeverity severity, const std::string& description, const PacketInfo& packet) {
    NetworkAlert alert;
    alert.alert_id = GenerateAlertId();
    alert.type = type;
    alert.severity = severity;
    alert.title = AlertTypeToString(type);
    alert.description = description;
    alert.timestamp = std::chrono::system_clock::now();
    alert.source_ip = packet.source_ip;
    alert.destination_ip = packet.destination_ip;
    alert.source_port = packet.source_port;
    alert.destination_port = packet.destination_port;
    alert.protocol = packet.protocol;
    alert.related_packets.push_back(packet);
    alert.confidence_score = 0.8; // Valor por defecto
    alert.is_acknowledged = false;
    alert.is_false_positive = false;
    
    std::lock_guard<std::mutex> lock(m_mutex);
    m_alert_queue.push(alert);
    m_cv.notify_one();
}

void NetworkMonitor::CreateAlert(AlertType type, AlertSeverity severity, const std::string& description, const ConnectionInfo& connection) {
    NetworkAlert alert;
    alert.alert_id = GenerateAlertId();
    alert.type = type;
    alert.severity = severity;
    alert.title = AlertTypeToString(type);
    alert.description = description;
    alert.timestamp = std::chrono::system_clock::now();
    alert.source_ip = connection.source_ip;
    alert.destination_ip = connection.destination_ip;
    alert.source_port = connection.source_port;
    alert.destination_port = connection.destination_port;
    alert.protocol = connection.protocol;
    alert.related_connections.push_back(connection);
    alert.confidence_score = 0.8; // Valor por defecto
    alert.is_acknowledged = false;
    alert.is_false_positive = false;
    
    std::lock_guard<std::mutex> lock(m_mutex);
    m_alert_queue.push(alert);
    m_cv.notify_one();
}

// Métodos de inicialización y limpieza
void NetworkMonitor::InitializeWinsock() {
#ifdef _WIN32
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);
#endif
}

void NetworkMonitor::CleanupWinsock() {
#ifdef _WIN32
    WSACleanup();
#endif
}

bool NetworkMonitor::InitializeInterfaces() {
#ifdef _WIN32
    // Obtener información de interfaces usando GetAdaptersInfo
    ULONG bufferSize = 0;
    GetAdaptersInfo(nullptr, &bufferSize);
    
    std::vector<uint8_t> buffer(bufferSize);
    PIP_ADAPTER_INFO adapterInfo = reinterpret_cast<PIP_ADAPTER_INFO>(buffer.data());
    
    if (GetAdaptersInfo(adapterInfo, &bufferSize) == ERROR_SUCCESS) {
        PIP_ADAPTER_INFO adapter = adapterInfo;
        while (adapter) {
            NetworkInterface interface;
            interface.name = adapter->AdapterName;
            interface.description = adapter->Description;
            
            // Convertir MAC address
            std::stringstream mac_ss;
            for (UINT i = 0; i < adapter->AddressLength; ++i) {
                if (i > 0) mac_ss << ":";
                mac_ss << std::hex << std::setw(2) << std::setfill('0') 
                       << static_cast<int>(adapter->Address[i]);
            }
            interface.mac_address = mac_ss.str();
            
            // Obtener IPs
            PIP_ADDR_STRING addr = &adapter->IpAddressList;
            while (addr) {
                if (strcmp(addr->IpAddress.String, "0.0.0.0") != 0) {
                    interface.ip_addresses.push_back(addr->IpAddress.String);
                }
                addr = addr->Next;
            }
            
            interface.gateway = adapter->GatewayList.IpAddress.String;
            interface.is_active = !interface.ip_addresses.empty();
            interface.last_updated = std::chrono::system_clock::now();
            
            m_interfaces[interface.name] = interface;
            adapter = adapter->Next;
        }
    }
#endif
    
    return !m_interfaces.empty();
}

bool NetworkMonitor::InitializePcap() {
    // Verificar que libpcap esté disponible
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_if_t* alldevs;
    
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        return false;
    }
    
    pcap_freealldevs(alldevs);
    return true;
}

void NetworkMonitor::CleanupPcap() {
    // Cerrar todos los handles de captura
    for (auto& [interface_name, handle] : m_capture_handles) {
        if (handle) {
            pcap_close(handle);
        }
    }
    m_capture_handles.clear();
}

void NetworkMonitor::InitializeGeoIP() {
    // En una implementación real, aquí se cargaría la base de datos GeoIP
    // Por ejemplo, usando MaxMind GeoIP2 o similar
}

void NetworkMonitor::CleanupGeoIP() {
    // Limpiar recursos de GeoIP
}

GeoLocation NetworkMonitor::GetIpGeolocation(const std::string& ip_address) {
    // Implementación simplificada
    if (IsPrivateIP(ip_address) || IsLocalIP(ip_address)) {
        return GeoLocation::DOMESTIC;
    }
    
    // En una implementación real, aquí se consultaría la base de datos GeoIP
    return GeoLocation::FOREIGN;
}

// Métodos de utilidad
std::string NetworkMonitor::GeneratePacketId() {
    static std::atomic<uint64_t> counter{0};
    return "packet_" + std::to_string(counter++);
}

std::string NetworkMonitor::GenerateConnectionId() {
    static std::atomic<uint64_t> counter{0};
    return "conn_" + std::to_string(counter++);
}

std::string NetworkMonitor::GenerateConnectionId(const std::string& source_ip, const std::string& destination_ip,
                                               uint16_t source_port, uint16_t destination_port, ProtocolType protocol) {
    return source_ip + ":" + std::to_string(source_port) + "->" +
           destination_ip + ":" + std::to_string(destination_port) + "_" +
           std::to_string(static_cast<int>(protocol));
}

std::string NetworkMonitor::GenerateAlertId() {
    static std::atomic<uint64_t> counter{0};
    return "alert_" + std::to_string(counter++);
}

bool NetworkMonitor::IsPrivateIP(const std::string& ip_address) {
    // Verificar rangos de IP privadas
    uint32_t ip = StringToIp(ip_address);
    
    // 10.0.0.0/8
    if ((ip & 0xFF000000) == 0x0A000000) return true;
    
    // 172.16.0.0/12
    if ((ip & 0xFFF00000) == 0xAC100000) return true;
    
    // 192.168.0.0/16
    if ((ip & 0xFFFF0000) == 0xC0A80000) return true;
    
    return false;
}

bool NetworkMonitor::IsLocalIP(const std::string& ip_address) {
    return ip_address == "127.0.0.1" || ip_address == "::1";
}

std::string NetworkMonitor::IpToString(uint32_t ip) {
    return std::to_string((ip >> 24) & 0xFF) + "." +
           std::to_string((ip >> 16) & 0xFF) + "." +
           std::to_string((ip >> 8) & 0xFF) + "." +
           std::to_string(ip & 0xFF);
}

uint32_t NetworkMonitor::StringToIp(const std::string& ip_string) {
    uint32_t ip = 0;
    std::istringstream iss(ip_string);
    std::string octet;
    
    for (int i = 0; i < 4 && std::getline(iss, octet, '.'); ++i) {
        ip = (ip << 8) | std::stoi(octet);
    }
    
    return ip;
}

TrafficDirection NetworkMonitor::DetermineDirection(const std::string& source_ip, const std::string& destination_ip) {
    bool source_private = IsPrivateIP(source_ip) || IsLocalIP(source_ip);
    bool dest_private = IsPrivateIP(destination_ip) || IsLocalIP(destination_ip);
    
    if (source_private && dest_private) {
        return TrafficDirection::INTERNAL;
    } else if (source_private && !dest_private) {
        return TrafficDirection::OUTBOUND;
    } else if (!source_private && dest_private) {
        return TrafficDirection::INBOUND;
    } else {
        return TrafficDirection::EXTERNAL;
    }
}

ConnectionState NetworkMonitor::DetermineConnectionState(const PacketInfo& packet) {
    // Implementación simplificada basada en flags TCP
    if (packet.protocol == ProtocolType::TCP) {
        // En una implementación real, se analizarían los flags TCP
        return ConnectionState::ESTABLISHED;
    } else if (packet.protocol == ProtocolType::UDP) {
        return ConnectionState::ESTABLISHED; // UDP es connectionless
    }
    
    return ConnectionState::UNKNOWN;
}

void NetworkMonitor::UpdateStatistics(const PacketInfo& packet) {
    // Actualizar estadísticas por interfaz
    auto interface_it = m_interfaces.find(packet.interface_name);
    if (interface_it != m_interfaces.end()) {
        auto& interface = interface_it->second;
        interface.packets_received++;
        interface.bytes_received += packet.packet_size;
        interface.last_updated = packet.timestamp;
    }
}

void NetworkMonitor::CalculateStatistics() {
    auto now = std::chrono::system_clock::now();
    
    for (const auto& [name, interface] : m_interfaces) {
        TrafficStatistics stats = CalculateInterfaceStatistics(name);
        
        std::lock_guard<std::mutex> lock(m_mutex);
        m_statistics_history.push(stats);
        
        // Limitar historial
        if (m_statistics_history.size() > 1440) { // 24 horas con muestras por minuto
            m_statistics_history.pop();
        }
        
        // Disparar callback
        if (m_statistics_callback) {
            m_statistics_callback(stats);
        }
    }
}

TrafficStatistics NetworkMonitor::CalculateInterfaceStatistics(const std::string& interface_name) {
    TrafficStatistics stats;
    stats.timestamp = std::chrono::system_clock::now();
    stats.interface_name = interface_name;
    
    auto interface_it = m_interfaces.find(interface_name);
    if (interface_it != m_interfaces.end()) {
        const auto& interface = interface_it->second;
        stats.total_bytes = interface.bytes_received + interface.bytes_sent;
        stats.total_packets = interface.packets_received + interface.packets_sent;
    }
    
    // Calcular estadísticas adicionales basadas en conexiones activas
    std::set<std::string> unique_sources, unique_destinations;
    uint32_t active_connections = 0;
    
    for (const auto& [id, connection] : m_active_connections) {
        unique_sources.insert(connection.source_ip);
        unique_destinations.insert(connection.destination_ip);
        
        if (connection.state == ConnectionState::ESTABLISHED) {
            active_connections++;
        }
        
        // Actualizar distribución de puertos
        stats.port_distribution[connection.destination_port]++;
        
        // Actualizar distribución de protocolos
        std::string protocol_name = ProtocolTypeToString(connection.protocol);
        stats.protocol_distribution[protocol_name]++;
    }
    
    stats.unique_sources = unique_sources.size();
    stats.unique_destinations = unique_destinations.size();
    stats.active_connections = active_connections;
    
    return stats;
}

void NetworkMonitor::UpdateBaselines() {
    // Implementación simplificada de actualización de baseline
    // En una implementación real, esto analizaría patrones históricos
}

bool NetworkMonitor::IsAnomalousConnection(const ConnectionInfo& connection) {
    // Implementación simplificada de detección de anomalías
    // Verificar duración anómala
    auto duration = std::chrono::duration_cast<std::chrono::seconds>(
        connection.last_activity - connection.start_time).count();
    
    if (duration > 3600) { // Más de 1 hora
        return true;
    }
    
    // Verificar volumen anómalo
    if (connection.bytes_sent + connection.bytes_received > 1024 * 1024 * 1024) { // Más de 1GB
        return true;
    }
    
    return false;
}

bool NetworkMonitor::ValidatePacket(const PacketInfo& packet) const {
    return !packet.source_ip.empty() && !packet.destination_ip.empty();
}

bool NetworkMonitor::ShouldSuppressAlert(const NetworkAlert& alert) {
    // Verificar si hay alertas similares recientes
    auto now = std::chrono::system_clock::now();
    auto suppression_window = now - m_config.alert_suppression_time;
    
    for (const auto& [id, existing_alert] : m_active_alerts) {
        if (existing_alert.type == alert.type &&
            existing_alert.source_ip == alert.source_ip &&
            existing_alert.destination_ip == alert.destination_ip &&
            existing_alert.timestamp >= suppression_window) {
            return true; // Suprimir alerta duplicada
        }
    }
    
    return false;
}

// Métodos de conversión
std::string NetworkMonitor::ProtocolTypeToString(ProtocolType protocol) const {
    switch (protocol) {
        case ProtocolType::TCP: return "TCP";
        case ProtocolType::UDP: return "UDP";
        case ProtocolType::ICMP: return "ICMP";
        case ProtocolType::HTTP: return "HTTP";
        case ProtocolType::HTTPS: return "HTTPS";
        case ProtocolType::DNS: return "DNS";
        case ProtocolType::FTP: return "FTP";
        case ProtocolType::SSH: return "SSH";
        case ProtocolType::TELNET: return "TELNET";
        case ProtocolType::SMTP: return "SMTP";
        case ProtocolType::POP3: return "POP3";
        case ProtocolType::IMAP: return "IMAP";
        case ProtocolType::SNMP: return "SNMP";
        case ProtocolType::LDAP: return "LDAP";
        case ProtocolType::SMB: return "SMB";
        case ProtocolType::RDP: return "RDP";
        default: return "Unknown";
    }
}

std::string NetworkMonitor::AlertTypeToString(AlertType type) const {
    switch (type) {
        case AlertType::SUSPICIOUS_TRAFFIC: return "Suspicious Traffic";
        case AlertType::MALWARE_COMMUNICATION: return "Malware Communication";
        case AlertType::DATA_EXFILTRATION: return "Data Exfiltration";
        case AlertType::BRUTE_FORCE_ATTACK: return "Brute Force Attack";
        case AlertType::DDoS_ATTACK: return "DDoS Attack";
        case AlertType::PORT_SCAN: return "Port Scan";
        case AlertType::VULNERABILITY_SCAN: return "Vulnerability Scan";
        case AlertType::LATERAL_MOVEMENT: return "Lateral Movement";
        case AlertType::COMMAND_AND_CONTROL: return "Command and Control";
        case AlertType::DNS_TUNNELING: return "DNS Tunneling";
        case AlertType::PROTOCOL_ANOMALY: return "Protocol Anomaly";
        case AlertType::BANDWIDTH_ANOMALY: return "Bandwidth Anomaly";
        case AlertType::GEOGRAPHIC_ANOMALY: return "Geographic Anomaly";
        case AlertType::TIME_ANOMALY: return "Time Anomaly";
        case AlertType::BEHAVIORAL_ANOMALY: return "Behavioral Anomaly";
        default: return "Unknown";
    }
}

std::string NetworkMonitor::AlertSeverityToString(AlertSeverity severity) const {
    switch (severity) {
        case AlertSeverity::LOW: return "Low";
        case AlertSeverity::MEDIUM: return "Medium";
        case AlertSeverity::HIGH: return "High";
        case AlertSeverity::CRITICAL: return "Critical";
        default: return "Unknown";
    }
}

} // namespace Network
} // namespace WindowsControl