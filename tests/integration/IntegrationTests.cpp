#include <gtest/gtest.h>
#include <gmock/gmock.h>
#include <chrono>
#include <thread>
#include <memory>
#include <vector>
#include <string>

// Incluir todos los módulos del sistema
#include "../../src/core/WindowsControl.h"
#include "../../src/modules/monitoring/ProcessMonitor.h"
#include "../../src/modules/monitoring/NetworkMonitor.h"
#include "../../src/modules/monitoring/FileSystemMonitor.h"
#include "../../src/modules/monitoring/RegistryMonitor.h"
#include "../../src/modules/monitoring/EventLogMonitor.h"
#include "../../src/modules/detection/ThreatDetector.h"
#include "../../src/modules/detection/MalwareScanner.h"
#include "../../src/modules/detection/NetworkAnalyzer.h"
#include "../../src/modules/detection/BehaviorAnalyzer.h"
#include "../../src/modules/detection/AnomalyDetector.h"
#include "../../src/modules/behavior/UserBehaviorAnalyzer.h"
#include "../../src/modules/hunting/ThreatHunter.h"
#include "../../src/modules/response/IncidentResponse.h"

using namespace WindowsControl;
using namespace WindowsControl::Monitoring;
using namespace WindowsControl::Detection;
using namespace WindowsControl::Behavior;
using namespace WindowsControl::ThreatHunting;
using namespace WindowsControl::IncidentResponse;

class IntegrationTestFixture : public ::testing::Test {
protected:
    void SetUp() override {
        // Configurar el sistema principal
        core_config.enable_monitoring = true;
        core_config.enable_detection = true;
        core_config.enable_response = true;
        core_config.enable_logging = true;
        core_config.log_level = LogLevel::INFO;
        core_config.data_directory = "./test_data";
        core_config.config_directory = "./test_config";
        
        // Inicializar el sistema principal
        windows_control = std::make_unique<WindowsControl>();
        ASSERT_TRUE(windows_control->Initialize(core_config));
        
        // Configurar monitores
        SetupMonitors();
        
        // Configurar detectores
        SetupDetectors();
        
        // Configurar analizadores de comportamiento
        SetupBehaviorAnalyzers();
        
        // Configurar cazador de amenazas
        SetupThreatHunter();
        
        // Configurar respuesta a incidentes
        SetupIncidentResponse();
        
        // Inicializar todos los componentes
        InitializeComponents();
    }
    
    void TearDown() override {
        // Detener todos los componentes
        if (incident_response) incident_response->Stop();
        if (threat_hunter) threat_hunter->Stop();
        if (user_behavior_analyzer) user_behavior_analyzer->Stop();
        if (anomaly_detector) anomaly_detector->Stop();
        if (behavior_analyzer) behavior_analyzer->Stop();
        if (network_analyzer) network_analyzer->Stop();
        if (malware_scanner) malware_scanner->Stop();
        if (threat_detector) threat_detector->Stop();
        if (event_log_monitor) event_log_monitor->Stop();
        if (registry_monitor) registry_monitor->Stop();
        if (filesystem_monitor) filesystem_monitor->Stop();
        if (network_monitor) network_monitor->Stop();
        if (process_monitor) process_monitor->Stop();
        
        if (windows_control) {
            windows_control->Shutdown();
        }
        
        // Limpiar archivos de prueba
        std::filesystem::remove_all("./test_data");
        std::filesystem::remove_all("./test_config");
    }
    
    void SetupMonitors() {
        // Configurar Process Monitor
        ProcessMonitorConfig pm_config;
        pm_config.enable_process_creation = true;
        pm_config.enable_process_termination = true;
        pm_config.enable_image_loads = true;
        pm_config.enable_network_connections = true;
        pm_config.scan_interval = std::chrono::seconds(1);
        pm_config.max_processes = 10000;
        process_monitor_config = pm_config;
        
        // Configurar Network Monitor
        NetworkMonitorConfig nm_config;
        nm_config.enable_packet_capture = true;
        nm_config.enable_connection_monitoring = true;
        nm_config.enable_dns_monitoring = true;
        nm_config.capture_interface = "any";
        nm_config.max_packet_size = 65536;
        nm_config.buffer_size = 1024 * 1024;
        network_monitor_config = nm_config;
        
        // Configurar FileSystem Monitor
        FileSystemMonitorConfig fm_config;
        fm_config.enable_file_creation = true;
        fm_config.enable_file_modification = true;
        fm_config.enable_file_deletion = true;
        fm_config.enable_directory_monitoring = true;
        fm_config.monitored_directories = {"C:\\Windows\\System32", "C:\\Program Files"};
        fm_config.excluded_extensions = {".tmp", ".log"};
        filesystem_monitor_config = fm_config;
        
        // Configurar Registry Monitor
        RegistryMonitorConfig rm_config;
        rm_config.enable_key_creation = true;
        rm_config.enable_key_deletion = true;
        rm_config.enable_value_changes = true;
        rm_config.monitored_keys = {
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            "HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
        };
        registry_monitor_config = rm_config;
        
        // Configurar Event Log Monitor
        EventLogMonitorConfig em_config;
        em_config.enable_security_events = true;
        em_config.enable_system_events = true;
        em_config.enable_application_events = true;
        em_config.enable_sysmon_events = true;
        em_config.monitored_channels = {"Security", "System", "Application"};
        em_config.event_ids = {4624, 4625, 4648, 4672, 4688, 4689};
        event_log_monitor_config = em_config;
    }
    
    void SetupDetectors() {
        // Configurar Threat Detector
        ThreatDetectorConfig td_config;
        td_config.enable_signature_detection = true;
        td_config.enable_heuristic_detection = true;
        td_config.enable_behavioral_detection = true;
        td_config.enable_ml_detection = false; // Deshabilitado para pruebas
        td_config.signature_database_path = "./test_data/signatures";
        td_config.scan_interval = std::chrono::seconds(5);
        threat_detector_config = td_config;
        
        // Configurar Malware Scanner
        MalwareScannerConfig ms_config;
        ms_config.enable_realtime_scanning = true;
        ms_config.enable_scheduled_scanning = false;
        ms_config.enable_cloud_lookup = false;
        ms_config.scan_archives = true;
        ms_config.scan_packed_files = true;
        ms_config.quarantine_directory = "./test_data/quarantine";
        malware_scanner_config = ms_config;
        
        // Configurar Network Analyzer
        NetworkAnalyzerConfig na_config;
        na_config.enable_traffic_analysis = true;
        na_config.enable_protocol_analysis = true;
        na_config.enable_anomaly_detection = true;
        na_config.enable_threat_intelligence = false;
        na_config.analysis_window = std::chrono::seconds(60);
        network_analyzer_config = na_config;
        
        // Configurar Behavior Analyzer
        BehaviorAnalyzerConfig ba_config;
        ba_config.enable_process_behavior = true;
        ba_config.enable_network_behavior = true;
        ba_config.enable_file_behavior = true;
        ba_config.enable_registry_behavior = true;
        ba_config.analysis_window = std::chrono::seconds(30);
        behavior_analyzer_config = ba_config;
        
        // Configurar Anomaly Detector
        AnomalyDetectorConfig ad_config;
        ad_config.enable_statistical_detection = true;
        ad_config.enable_ml_detection = false;
        ad_config.enable_baseline_comparison = true;
        ad_config.baseline_period = std::chrono::hours(24);
        ad_config.sensitivity_threshold = 0.8;
        anomaly_detector_config = ad_config;
    }
    
    void SetupBehaviorAnalyzers() {
        // Configurar User Behavior Analyzer
        UserBehaviorConfig ub_config;
        ub_config.enable_login_analysis = true;
        ub_config.enable_access_pattern_analysis = true;
        ub_config.enable_privilege_escalation_detection = true;
        ub_config.enable_anomaly_detection = true;
        ub_config.baseline_period = std::chrono::hours(24);
        ub_config.analysis_window = std::chrono::minutes(15);
        user_behavior_config = ub_config;
    }
    
    void SetupThreatHunter() {
        // Configurar Threat Hunter
        ThreatHuntingConfiguration th_config;
        th_config.enable_realtime_hunting = true;
        th_config.enable_scheduled_hunting = false;
        th_config.ioc_update_interval = std::chrono::hours(1);
        th_config.threat_intel_update_interval = std::chrono::hours(6);
        th_config.enabled_hunt_methods = {
            HuntMethod::SIGNATURE_BASED,
            HuntMethod::BEHAVIOR_ANALYSIS,
            HuntMethod::ANOMALY_DETECTION,
            HuntMethod::IOC_MATCHING
        };
        threat_hunter_config = th_config;
    }
    
    void SetupIncidentResponse() {
        // Configurar Incident Response
        ResponseConfiguration ir_config;
        ir_config.enable_automated_response = true;
        ir_config.enable_manual_approval = false; // Deshabilitado para pruebas
        ir_config.enable_escalation = true;
        ir_config.enable_notifications = true;
        ir_config.incident_timeout = std::chrono::seconds(300);
        ir_config.action_timeout = std::chrono::seconds(60);
        ir_config.max_concurrent_incidents = 10;
        ir_config.evidence_directory = "./test_data/evidence";
        incident_response_config = ir_config;
    }
    
    void InitializeComponents() {
        // Crear e inicializar monitores
        process_monitor = std::make_unique<ProcessMonitor>();
        ASSERT_TRUE(process_monitor->Initialize(process_monitor_config));
        
        network_monitor = std::make_unique<NetworkMonitor>();
        ASSERT_TRUE(network_monitor->Initialize(network_monitor_config));
        
        filesystem_monitor = std::make_unique<FileSystemMonitor>();
        ASSERT_TRUE(filesystem_monitor->Initialize(filesystem_monitor_config));
        
        registry_monitor = std::make_unique<RegistryMonitor>();
        ASSERT_TRUE(registry_monitor->Initialize(registry_monitor_config));
        
        event_log_monitor = std::make_unique<EventLogMonitor>();
        ASSERT_TRUE(event_log_monitor->Initialize(event_log_monitor_config));
        
        // Crear e inicializar detectores
        threat_detector = std::make_unique<ThreatDetector>();
        ASSERT_TRUE(threat_detector->Initialize(threat_detector_config));
        
        malware_scanner = std::make_unique<MalwareScanner>();
        ASSERT_TRUE(malware_scanner->Initialize(malware_scanner_config));
        
        network_analyzer = std::make_unique<NetworkAnalyzer>();
        ASSERT_TRUE(network_analyzer->Initialize(network_analyzer_config));
        
        behavior_analyzer = std::make_unique<BehaviorAnalyzer>();
        ASSERT_TRUE(behavior_analyzer->Initialize(behavior_analyzer_config));
        
        anomaly_detector = std::make_unique<AnomalyDetector>();
        ASSERT_TRUE(anomaly_detector->Initialize(anomaly_detector_config));
        
        // Crear e inicializar analizadores de comportamiento
        user_behavior_analyzer = std::make_unique<UserBehaviorAnalyzer>();
        ASSERT_TRUE(user_behavior_analyzer->Initialize(user_behavior_config));
        
        // Crear e inicializar cazador de amenazas
        threat_hunter = std::make_unique<ThreatHunter>();
        ASSERT_TRUE(threat_hunter->Initialize(threat_hunter_config));
        
        // Crear e inicializar respuesta a incidentes
        incident_response = std::make_unique<IncidentResponse>();
        ASSERT_TRUE(incident_response->Initialize(incident_response_config));
    }
    
    void StartAllComponents() {
        // Iniciar monitores
        ASSERT_TRUE(process_monitor->Start());
        ASSERT_TRUE(network_monitor->Start());
        ASSERT_TRUE(filesystem_monitor->Start());
        ASSERT_TRUE(registry_monitor->Start());
        ASSERT_TRUE(event_log_monitor->Start());
        
        // Iniciar detectores
        ASSERT_TRUE(threat_detector->Start());
        ASSERT_TRUE(malware_scanner->Start());
        ASSERT_TRUE(network_analyzer->Start());
        ASSERT_TRUE(behavior_analyzer->Start());
        ASSERT_TRUE(anomaly_detector->Start());
        
        // Iniciar analizadores de comportamiento
        ASSERT_TRUE(user_behavior_analyzer->Start());
        
        // Iniciar cazador de amenazas
        ASSERT_TRUE(threat_hunter->Start());
        
        // Iniciar respuesta a incidentes
        ASSERT_TRUE(incident_response->Start());
    }
    
    // Variables de configuración
    WindowsControlConfig core_config;
    ProcessMonitorConfig process_monitor_config;
    NetworkMonitorConfig network_monitor_config;
    FileSystemMonitorConfig filesystem_monitor_config;
    RegistryMonitorConfig registry_monitor_config;
    EventLogMonitorConfig event_log_monitor_config;
    ThreatDetectorConfig threat_detector_config;
    MalwareScannerConfig malware_scanner_config;
    NetworkAnalyzerConfig network_analyzer_config;
    BehaviorAnalyzerConfig behavior_analyzer_config;
    AnomalyDetectorConfig anomaly_detector_config;
    UserBehaviorConfig user_behavior_config;
    ThreatHuntingConfiguration threat_hunter_config;
    ResponseConfiguration incident_response_config;
    
    // Componentes del sistema
    std::unique_ptr<WindowsControl> windows_control;
    std::unique_ptr<ProcessMonitor> process_monitor;
    std::unique_ptr<NetworkMonitor> network_monitor;
    std::unique_ptr<FileSystemMonitor> filesystem_monitor;
    std::unique_ptr<RegistryMonitor> registry_monitor;
    std::unique_ptr<EventLogMonitor> event_log_monitor;
    std::unique_ptr<ThreatDetector> threat_detector;
    std::unique_ptr<MalwareScanner> malware_scanner;
    std::unique_ptr<NetworkAnalyzer> network_analyzer;
    std::unique_ptr<BehaviorAnalyzer> behavior_analyzer;
    std::unique_ptr<AnomalyDetector> anomaly_detector;
    std::unique_ptr<UserBehaviorAnalyzer> user_behavior_analyzer;
    std::unique_ptr<ThreatHunter> threat_hunter;
    std::unique_ptr<IncidentResponse> incident_response;
};

// Prueba de inicialización completa del sistema
TEST_F(IntegrationTestFixture, SystemInitializationTest) {
    // Verificar que todos los componentes se inicializaron correctamente
    EXPECT_TRUE(windows_control->IsRunning());
    EXPECT_TRUE(process_monitor->IsRunning());
    EXPECT_TRUE(network_monitor->IsRunning());
    EXPECT_TRUE(filesystem_monitor->IsRunning());
    EXPECT_TRUE(registry_monitor->IsRunning());
    EXPECT_TRUE(event_log_monitor->IsRunning());
    EXPECT_TRUE(threat_detector->IsRunning());
    EXPECT_TRUE(malware_scanner->IsRunning());
    EXPECT_TRUE(network_analyzer->IsRunning());
    EXPECT_TRUE(behavior_analyzer->IsRunning());
    EXPECT_TRUE(anomaly_detector->IsRunning());
    EXPECT_TRUE(user_behavior_analyzer->IsRunning());
    EXPECT_TRUE(threat_hunter->IsRunning());
    EXPECT_TRUE(incident_response->IsRunning());
}

// Prueba de flujo completo de detección y respuesta
TEST_F(IntegrationTestFixture, EndToEndDetectionAndResponseTest) {
    StartAllComponents();
    
    // Simular una amenaza
    std::string test_file = "./test_data/malicious_file.exe";
    std::ofstream file(test_file);
    file << "This is a test malicious file";
    file.close();
    
    // Esperar a que los monitores detecten el archivo
    std::this_thread::sleep_for(std::chrono::seconds(2));
    
    // Verificar que se detectó actividad sospechosa
    auto detections = threat_detector->GetRecentDetections();
    EXPECT_GT(detections.size(), 0);
    
    // Verificar que se creó un incidente
    auto incidents = incident_response->GetActiveIncidents();
    EXPECT_GT(incidents.size(), 0);
    
    // Verificar que se ejecutaron acciones de respuesta
    if (!incidents.empty()) {
        auto executions = incident_response->GetActionExecutions(incidents[0].incident_id);
        EXPECT_GT(executions.size(), 0);
    }
}

// Prueba de integración entre monitores y detectores
TEST_F(IntegrationTestFixture, MonitoringToDetectionIntegrationTest) {
    StartAllComponents();
    
    // Configurar callbacks para capturar eventos
    std::vector<ProcessEvent> process_events;
    std::vector<NetworkEvent> network_events;
    std::vector<FileSystemEvent> filesystem_events;
    
    process_monitor->SetEventCallback([&](const ProcessEvent& event) {
        process_events.push_back(event);
    });
    
    network_monitor->SetEventCallback([&](const NetworkEvent& event) {
        network_events.push_back(event);
    });
    
    filesystem_monitor->SetEventCallback([&](const FileSystemEvent& event) {
        filesystem_events.push_back(event);
    });
    
    // Simular actividad del sistema
    std::this_thread::sleep_for(std::chrono::seconds(3));
    
    // Verificar que se capturaron eventos
    EXPECT_GT(process_events.size(), 0);
    EXPECT_GT(network_events.size(), 0);
    EXPECT_GT(filesystem_events.size(), 0);
    
    // Verificar que los detectores procesaron los eventos
    auto threat_detections = threat_detector->GetRecentDetections();
    auto behavior_analysis = behavior_analyzer->GetRecentAnalysis();
    
    // Al menos uno de los detectores debería haber procesado eventos
    EXPECT_TRUE(threat_detections.size() > 0 || behavior_analysis.size() > 0);
}

// Prueba de análisis de comportamiento de usuarios
TEST_F(IntegrationTestFixture, UserBehaviorAnalysisIntegrationTest) {
    StartAllComponents();
    
    // Simular eventos de login
    UserLoginEvent login_event;
    login_event.username = "test_user";
    login_event.login_time = std::chrono::system_clock::now();
    login_event.source_ip = "192.168.1.100";
    login_event.login_type = LoginType::INTERACTIVE;
    login_event.success = true;
    
    user_behavior_analyzer->ProcessLoginEvent(login_event);
    
    // Simular acceso a archivos
    FileAccessEvent access_event;
    access_event.username = "test_user";
    access_event.file_path = "C:\\sensitive\\data.txt";
    access_event.access_time = std::chrono::system_clock::now();
    access_event.access_type = FileAccessType::READ;
    access_event.success = true;
    
    user_behavior_analyzer->ProcessFileAccessEvent(access_event);
    
    // Esperar procesamiento
    std::this_thread::sleep_for(std::chrono::seconds(2));
    
    // Verificar análisis de comportamiento
    auto user_profile = user_behavior_analyzer->GetUserProfile("test_user");
    EXPECT_FALSE(user_profile.username.empty());
    
    auto risk_assessment = user_behavior_analyzer->AssessUserRisk("test_user");
    EXPECT_GE(risk_assessment.risk_score, 0.0);
    EXPECT_LE(risk_assessment.risk_score, 1.0);
}

// Prueba de caza de amenazas
TEST_F(IntegrationTestFixture, ThreatHuntingIntegrationTest) {
    StartAllComponents();
    
    // Agregar IOCs de prueba
    IOC test_ioc;
    test_ioc.ioc_id = "test_ioc_001";
    test_ioc.type = IOCType::FILE_HASH;
    test_ioc.value = "d41d8cd98f00b204e9800998ecf8427e"; // MD5 de archivo vacío
    test_ioc.description = "Test IOC for integration testing";
    test_ioc.confidence = 0.8;
    test_ioc.severity = ThreatSeverity::MEDIUM;
    
    threat_hunter->AddIOC(test_ioc);
    
    // Crear consulta de caza
    HuntQuery query;
    query.query_id = "test_hunt_001";
    query.name = "Test Hunt Query";
    query.description = "Integration test hunt query";
    query.hunt_method = HuntMethod::IOC_MATCHING;
    query.query_text = "SELECT * FROM processes WHERE hash = 'd41d8cd98f00b204e9800998ecf8427e'";
    query.is_enabled = true;
    
    threat_hunter->AddHuntQuery(query);
    
    // Ejecutar consulta
    std::string execution_id = threat_hunter->ExecuteQuery(query.query_id);
    EXPECT_FALSE(execution_id.empty());
    
    // Esperar resultados
    std::this_thread::sleep_for(std::chrono::seconds(3));
    
    // Verificar detecciones
    auto threat_hits = threat_hunter->GetThreatHits();
    // Puede o no haber hits dependiendo del estado del sistema
}

// Prueba de respuesta automática a incidentes
TEST_F(IntegrationTestFixture, AutomatedIncidentResponseTest) {
    StartAllComponents();
    
    // Crear alerta de incidente
    IncidentAlert alert;
    alert.alert_id = "test_alert_001";
    alert.source_system = "ThreatDetector";
    alert.incident_type = IncidentType::MALWARE_INFECTION;
    alert.severity = IncidentSeverity::HIGH;
    alert.title = "Test Malware Detection";
    alert.description = "Integration test malware detection";
    alert.timestamp = std::chrono::system_clock::now();
    alert.affected_systems = {"TEST-SYSTEM-001"};
    alert.confidence_score = 0.9;
    
    // Crear incidente
    std::string incident_id = incident_response->CreateIncident(alert);
    EXPECT_FALSE(incident_id.empty());
    
    // Esperar procesamiento automático
    std::this_thread::sleep_for(std::chrono::seconds(5));
    
    // Verificar que se creó el incidente
    auto incident = incident_response->GetIncident(incident_id);
    EXPECT_EQ(incident.incident_id, incident_id);
    EXPECT_EQ(incident.type, IncidentType::MALWARE_INFECTION);
    EXPECT_EQ(incident.severity, IncidentSeverity::HIGH);
    
    // Verificar que se ejecutaron acciones automáticas
    auto executions = incident_response->GetActionExecutions(incident_id);
    EXPECT_GT(executions.size(), 0);
    
    // Verificar que al menos una acción se completó
    bool has_completed_action = false;
    for (const auto& execution : executions) {
        if (execution.status == ActionStatus::COMPLETED) {
            has_completed_action = true;
            break;
        }
    }
    EXPECT_TRUE(has_completed_action);
}

// Prueba de rendimiento del sistema
TEST_F(IntegrationTestFixture, SystemPerformanceTest) {
    StartAllComponents();
    
    auto start_time = std::chrono::high_resolution_clock::now();
    
    // Simular carga de trabajo durante 10 segundos
    for (int i = 0; i < 10; ++i) {
        // Crear archivos de prueba
        std::string test_file = "./test_data/perf_test_" + std::to_string(i) + ".txt";
        std::ofstream file(test_file);
        file << "Performance test file " << i;
        file.close();
        
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    
    auto end_time = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);
    
    // Verificar que el sistema respondió en tiempo razonable
    EXPECT_LT(duration.count(), 15000); // Menos de 15 segundos
    
    // Verificar que todos los componentes siguen funcionando
    EXPECT_TRUE(process_monitor->IsRunning());
    EXPECT_TRUE(network_monitor->IsRunning());
    EXPECT_TRUE(filesystem_monitor->IsRunning());
    EXPECT_TRUE(threat_detector->IsRunning());
    EXPECT_TRUE(incident_response->IsRunning());
}

// Prueba de manejo de errores
TEST_F(IntegrationTestFixture, ErrorHandlingTest) {
    StartAllComponents();
    
    // Intentar crear un incidente con datos inválidos
    IncidentAlert invalid_alert;
    invalid_alert.alert_id = ""; // ID vacío
    invalid_alert.title = ""; // Título vacío
    
    std::string incident_id = incident_response->CreateIncident(invalid_alert);
    // Debería manejar el error graciosamente
    
    // Intentar ejecutar una acción con parámetros inválidos
    std::string execution_id = incident_response->ExecuteAction(
        "invalid_incident_id", 
        ResponseAction::ISOLATE_SYSTEM, 
        {} // Parámetros vacíos
    );
    
    // El sistema debería manejar estos errores sin fallar
    EXPECT_TRUE(process_monitor->IsRunning());
    EXPECT_TRUE(incident_response->IsRunning());
}

// Prueba de limpieza y cierre del sistema
TEST_F(IntegrationTestFixture, SystemShutdownTest) {
    StartAllComponents();
    
    // Verificar que todos los componentes están funcionando
    EXPECT_TRUE(process_monitor->IsRunning());
    EXPECT_TRUE(threat_detector->IsRunning());
    EXPECT_TRUE(incident_response->IsRunning());
    
    // Detener componentes uno por uno
    EXPECT_TRUE(incident_response->Stop());
    EXPECT_FALSE(incident_response->IsRunning());
    
    EXPECT_TRUE(threat_hunter->Stop());
    EXPECT_FALSE(threat_hunter->IsRunning());
    
    EXPECT_TRUE(threat_detector->Stop());
    EXPECT_FALSE(threat_detector->IsRunning());
    
    EXPECT_TRUE(process_monitor->Stop());
    EXPECT_FALSE(process_monitor->IsRunning());
    
    // Verificar cierre limpio del sistema principal
    EXPECT_TRUE(windows_control->Shutdown());
}

// Función principal para ejecutar todas las pruebas
int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}