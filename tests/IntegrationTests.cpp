#include "TestFramework.h"
#include "../src/core/WindowsControlCore.h"
#include "../src/modules/behavioral/BehavioralAnalysis.h"
#include "../src/modules/virustotal/VirusTotalIntegration.h"
#include "../src/modules/memory/MemoryScanner.h"
#include "../src/modules/sandbox/Sandbox.h"
#include "../src/modules/firewall/Firewall.h"
#include <thread>
#include <chrono>
#include <fstream>

using namespace WindowsControl;
using namespace WindowsControl::Testing;

// Comprehensive Integration Tests
DEFINE_TEST_CASE(FullSystemIntegrationTest, "Full System Integration Test") {
    // Test complete system initialization and coordination
    WindowsControlCore core;
    
    // Initialize core engine
    ASSERT_TRUE(core.Initialize());
    ASSERT_TRUE(core.LoadConfiguration("config/WindowsControl.conf"));
    
    // Load all security modules
    ASSERT_TRUE(core.LoadModule("BehavioralAnalysis"));
    ASSERT_TRUE(core.LoadModule("VirusTotalIntegration"));
    ASSERT_TRUE(core.LoadModule("MemoryScanner"));
    ASSERT_TRUE(core.LoadModule("Sandbox"));
    ASSERT_TRUE(core.LoadModule("Firewall"));
    
    // Verify all modules are loaded
    ASSERT_TRUE(core.IsModuleLoaded("BehavioralAnalysis"));
    ASSERT_TRUE(core.IsModuleLoaded("VirusTotalIntegration"));
    ASSERT_TRUE(core.IsModuleLoaded("MemoryScanner"));
    ASSERT_TRUE(core.IsModuleLoaded("Sandbox"));
    ASSERT_TRUE(core.IsModuleLoaded("Firewall"));
    
    // Start protection services
    ASSERT_TRUE(core.StartProtection());
    ASSERT_TRUE(core.IsProtectionActive());
    
    // Test inter-module communication
    ASSERT_TRUE(core.SendModuleCommand("MemoryScanner", "start_monitoring"));
    ASSERT_TRUE(core.SendModuleCommand("Firewall", "enable_ids"));
    ASSERT_TRUE(core.SendModuleCommand("BehavioralAnalysis", "enable_ml_analysis"));
    
    // Simulate system operation for a short period
    std::this_thread::sleep_for(std::chrono::seconds(2));
    
    // Verify system status
    auto systemStatus = core.GetSystemStatus();
    ASSERT_TRUE(systemStatus.is_active);
    ASSERT_TRUE(systemStatus.modules_loaded > 0);
    
    // Stop protection and cleanup
    ASSERT_TRUE(core.StopProtection());
    ASSERT_FALSE(core.IsProtectionActive());
    
    core.Shutdown();
    ASSERT_FALSE(core.IsInitialized());
}

DEFINE_TEST_CASE(ThreatDetectionWorkflowTest, "Threat Detection Workflow Integration") {
    // Test complete threat detection and response workflow
    BehavioralAnalysis analyzer;
    MemoryScanner scanner;
    Sandbox sandbox;
    VirusTotalIntegration vt;
    
    // Initialize all modules
    ASSERT_TRUE(analyzer.Initialize());
    ASSERT_TRUE(scanner.Initialize());
    ASSERT_TRUE(sandbox.Initialize());
    ASSERT_TRUE(vt.Initialize());
    
    // Configure VirusTotal
    ASSERT_TRUE(vt.SetAPIKey("test_api_key_1234567890abcdef1234567890abcdef12345678"));
    
    // Start monitoring services
    ASSERT_TRUE(analyzer.StartProcessMonitoring());
    ASSERT_TRUE(analyzer.StartFileMonitoring());
    
    // Simulate suspicious process detection
    ProcessInfo suspicious_process;
    suspicious_process.process_id = 12345;
    suspicious_process.process_name = "suspicious_malware.exe";
    suspicious_process.executable_path = "C:\\temp\\suspicious_malware.exe";
    suspicious_process.command_line = "suspicious_malware.exe --stealth --inject";
    suspicious_process.parent_process_id = 1000;
    suspicious_process.creation_time = GetCurrentTimestampMs();
    
    // Step 1: Behavioral analysis detects suspicious behavior
    BehavioralEvent behavioral_event = analyzer.AnalyzeProcessBehavior(suspicious_process);
    ASSERT_EQ(behavioral_event.event_type, BehavioralEventType::PROCESS_CREATION);
    ASSERT_GT(behavioral_event.threat_score, 0.7); // High threat score
    
    // Step 2: Memory scanner performs targeted analysis
    MemoryScanResult memory_result = scanner.PerformTargetedScan(suspicious_process.process_id);
    ASSERT_TRUE(memory_result.scan_id > 0);
    ASSERT_EQ(memory_result.scan_type, MemoryScanType::TARGETED_SCAN);
    
    // Step 3: VirusTotal analysis of the executable
    VirusTotalResult vt_result = vt.AnalyzeFile(suspicious_process.executable_path);
    ASSERT_TRUE(vt_result.analysis_id > 0);
    ASSERT_EQ(vt_result.resource_type, VirusTotalResourceType::FILE);
    
    // Step 4: Sandbox containment if threat is confirmed
    if (behavioral_event.threat_score > 0.8 || memory_result.threats_detected > 0) {
        SandboxConfiguration sandbox_config;
        sandbox_config.sandbox_name = "ThreatContainment_" + std::to_string(suspicious_process.process_id);
        sandbox_config.containment_level = ContainmentLevel::HIGH;
        sandbox_config.enable_threat_analysis = true;
        sandbox_config.enable_network_isolation = true;
        
        std::string sandbox_id = sandbox.CreateSandbox(sandbox_config);
        ASSERT_FALSE(sandbox_id.empty());
        
        // Contain the suspicious process
        ASSERT_TRUE(sandbox.ContainProcess(sandbox_id, suspicious_process.process_id));
        
        // Verify containment
        std::vector<uint32_t> contained_processes = sandbox.GetContainedProcesses(sandbox_id);
        ASSERT_TRUE(std::find(contained_processes.begin(), contained_processes.end(), 
                             suspicious_process.process_id) != contained_processes.end());
        
        // Analyze threat level in sandbox
        ThreatLevel threat_level = sandbox.AnalyzeThreatLevel(sandbox_id);
        ASSERT_TRUE(threat_level >= ThreatLevel::MEDIUM);
        
        // Cleanup sandbox
        ASSERT_TRUE(sandbox.DestroySandbox(sandbox_id));
    }
    
    // Stop monitoring and cleanup
    analyzer.StopProcessMonitoring();
    analyzer.StopFileMonitoring();
    
    analyzer.Shutdown();
    scanner.Shutdown();
    sandbox.Shutdown();
    vt.Shutdown();
}

DEFINE_TEST_CASE(NetworkSecurityIntegrationTest, "Network Security Integration") {
    // Test integration between firewall and behavioral analysis for network threats
    Firewall firewall;
    BehavioralAnalysis analyzer;
    
    ASSERT_TRUE(firewall.Initialize());
    ASSERT_TRUE(analyzer.Initialize());
    
    // Configure firewall with IDS/IPS
    ASSERT_TRUE(firewall.StartEngine());
    ASSERT_TRUE(firewall.EnableDeepPacketInspection(true));
    ASSERT_TRUE(firewall.EnableIDS(true));
    ASSERT_TRUE(firewall.EnableIPS(true));
    ASSERT_TRUE(firewall.EnableDDoSProtection(true));
    
    // Add firewall rules for testing
    FirewallRule block_rule;
    block_rule.rule_name = "Block_Suspicious_Traffic";
    block_rule.action = FirewallAction::BLOCK;
    block_rule.protocol = ProtocolType::TCP;
    block_rule.source_ip = "192.168.100.100"; // Suspicious IP
    block_rule.enabled = true;
    
    std::string rule_id = firewall.AddRule(block_rule);
    ASSERT_FALSE(rule_id.empty());
    
    // Start behavioral monitoring
    ASSERT_TRUE(analyzer.StartNetworkMonitoring());
    
    // Simulate network traffic analysis
    std::vector<PacketInfo> test_packets;
    
    // Normal traffic
    PacketInfo normal_packet;
    normal_packet.source_ip = "192.168.1.100";
    normal_packet.destination_ip = "8.8.8.8";
    normal_packet.source_port = 12345;
    normal_packet.destination_port = 53;
    normal_packet.protocol = ProtocolType::UDP;
    normal_packet.direction = TrafficDirection::OUTBOUND;
    normal_packet.payload = {0x01, 0x00, 0x00, 0x01}; // DNS query
    normal_packet.timestamp = GetCurrentTimestampMs();
    test_packets.push_back(normal_packet);
    
    // Suspicious traffic
    PacketInfo suspicious_packet;
    suspicious_packet.source_ip = "192.168.100.100"; // Matches block rule
    suspicious_packet.destination_ip = "192.168.1.10";
    suspicious_packet.source_port = 4444;
    suspicious_packet.destination_port = 4444;
    suspicious_packet.protocol = ProtocolType::TCP;
    suspicious_packet.direction = TrafficDirection::INBOUND;
    suspicious_packet.payload = {0x90, 0x90, 0x90, 0x90}; // NOP sled (suspicious)
    suspicious_packet.timestamp = GetCurrentTimestampMs();
    test_packets.push_back(suspicious_packet);
    
    // Process packets through firewall
    for (const auto& packet : test_packets) {
        FirewallAction action = firewall.ProcessPacket(packet);
        
        if (packet.source_ip == "192.168.100.100") {
            // Suspicious packet should be blocked
            ASSERT_EQ(action, FirewallAction::BLOCK);
        } else {
            // Normal packet should be allowed
            ASSERT_EQ(action, FirewallAction::ALLOW);
        }
        
        // Analyze network behavior
        NetworkEvent network_event = analyzer.AnalyzeNetworkBehavior(packet);
        ASSERT_TRUE(network_event.event_id > 0);
    }
    
    // Verify firewall statistics
    FirewallStatistics stats = firewall.GetStatistics();
    ASSERT_GT(stats.total_packets_processed, 0);
    ASSERT_GT(stats.total_packets_blocked, 0);
    
    // Test DDoS detection integration
    ASSERT_TRUE(firewall.SetDDoSThreshold(10, 5)); // Low thresholds for testing
    
    // Simulate DDoS attack
    for (int i = 0; i < 15; ++i) {
        PacketInfo ddos_packet;
        ddos_packet.source_ip = "10.0.0." + std::to_string(100 + (i % 10));
        ddos_packet.destination_ip = "192.168.1.10";
        ddos_packet.source_port = 80;
        ddos_packet.destination_port = 80;
        ddos_packet.protocol = ProtocolType::TCP;
        ddos_packet.direction = TrafficDirection::INBOUND;
        ddos_packet.timestamp = GetCurrentTimestampMs();
        
        FirewallAction action = firewall.ProcessPacket(ddos_packet);
        // Some packets should be blocked due to DDoS protection
    }
    
    // Cleanup
    ASSERT_TRUE(firewall.RemoveRule(rule_id));
    analyzer.StopNetworkMonitoring();
    firewall.StopEngine();
    
    firewall.Shutdown();
    analyzer.Shutdown();
}

DEFINE_TEST_CASE(MemoryProtectionIntegrationTest, "Memory Protection Integration") {
    // Test integration between memory scanner and sandbox for memory-based threats
    MemoryScanner scanner;
    Sandbox sandbox;
    BehavioralAnalysis analyzer;
    
    ASSERT_TRUE(scanner.Initialize());
    ASSERT_TRUE(sandbox.Initialize());
    ASSERT_TRUE(analyzer.Initialize());
    
    // Start memory monitoring
    ASSERT_TRUE(scanner.StartRealTimeScanning());
    ASSERT_TRUE(analyzer.StartProcessMonitoring());
    
    // Simulate process with memory injection
    ProcessInfo target_process;
    target_process.process_id = 5678;
    target_process.process_name = "legitimate_app.exe";
    target_process.executable_path = "C:\\Program Files\\App\\legitimate_app.exe";
    target_process.creation_time = GetCurrentTimestampMs();
    
    // Behavioral analysis detects process creation
    BehavioralEvent process_event = analyzer.AnalyzeProcessBehavior(target_process);
    ASSERT_EQ(process_event.event_type, BehavioralEventType::PROCESS_CREATION);
    
    // Memory scanner detects injection attempts
    std::vector<InjectionDetection> dll_injections = scanner.DetectDLLInjection(target_process.process_id);
    std::vector<InjectionDetection> shellcode_injections = scanner.DetectShellcodeInjection(target_process.process_id);
    std::vector<HookDetection> inline_hooks = scanner.DetectInlineHooks(target_process.process_id);
    
    // If threats are detected, create sandbox for analysis
    if (!dll_injections.empty() || !shellcode_injections.empty() || !inline_hooks.empty()) {
        SandboxConfiguration config;
        config.sandbox_name = "MemoryThreatAnalysis";
        config.containment_level = ContainmentLevel::HIGH;
        config.enable_memory_virtualization = true;
        config.enable_threat_analysis = true;
        
        std::string sandbox_id = sandbox.CreateSandbox(config);
        ASSERT_FALSE(sandbox_id.empty());
        
        // Move process to sandbox for further analysis
        ASSERT_TRUE(sandbox.ContainProcess(sandbox_id, target_process.process_id));
        
        // Perform detailed memory analysis in sandbox
        MemoryScanResult detailed_scan = scanner.PerformTargetedScan(target_process.process_id);
        ASSERT_TRUE(detailed_scan.scan_id > 0);
        
        // Analyze threat level
        ThreatLevel threat_level = sandbox.AnalyzeThreatLevel(sandbox_id);
        ASSERT_TRUE(threat_level >= ThreatLevel::LOW);
        
        // Get behavioral indicators
        std::vector<std::string> indicators = sandbox.GetBehavioralIndicators(sandbox_id);
        
        // Generate analysis report
        SandboxReport report = sandbox.GenerateReport(sandbox_id);
        ASSERT_FALSE(report.report_id.empty());
        ASSERT_EQ(report.sandbox_id, sandbox_id);
        
        // Cleanup
        ASSERT_TRUE(sandbox.DestroySandbox(sandbox_id));
    }
    
    // Stop monitoring
    scanner.StopRealTimeScanning();
    analyzer.StopProcessMonitoring();
    
    scanner.Shutdown();
    sandbox.Shutdown();
    analyzer.Shutdown();
}

DEFINE_TEST_CASE(ConfigurationManagementIntegrationTest, "Configuration Management Integration") {
    // Test configuration synchronization across all modules
    WindowsControlCore core;
    
    ASSERT_TRUE(core.Initialize());
    
    // Load configuration
    ASSERT_TRUE(core.LoadConfiguration("config/WindowsControl.conf"));
    
    // Load modules
    ASSERT_TRUE(core.LoadModule("BehavioralAnalysis"));
    ASSERT_TRUE(core.LoadModule("MemoryScanner"));
    ASSERT_TRUE(core.LoadModule("Firewall"));
    ASSERT_TRUE(core.LoadModule("Sandbox"));
    
    // Test configuration updates
    CoreConfiguration new_config;
    new_config.log_level = LogLevel::DEBUG;
    new_config.enable_real_time_protection = true;
    new_config.scan_interval_seconds = 300;
    new_config.max_memory_usage_mb = 512;
    
    ASSERT_TRUE(core.UpdateConfiguration(new_config));
    
    // Verify configuration propagation to modules
    auto current_config = core.GetConfiguration();
    ASSERT_EQ(current_config.log_level, LogLevel::DEBUG);
    ASSERT_TRUE(current_config.enable_real_time_protection);
    ASSERT_EQ(current_config.scan_interval_seconds, 300);
    
    // Test module-specific configuration
    BehavioralAnalysisConfig ba_config;
    ba_config.enable_ml_analysis = true;
    ba_config.threat_threshold = 0.8;
    ba_config.max_events_per_second = 1000;
    
    ASSERT_TRUE(core.UpdateModuleConfiguration("BehavioralAnalysis", ba_config));
    
    FirewallConfig fw_config;
    fw_config.enable_deep_packet_inspection = true;
    fw_config.enable_ids = true;
    fw_config.ddos_threshold_pps = 10000;
    fw_config.max_connections = 50000;
    
    ASSERT_TRUE(core.UpdateModuleConfiguration("Firewall", fw_config));
    
    // Test configuration persistence
    ASSERT_TRUE(core.SaveConfiguration("config/WindowsControl_test.conf"));
    
    // Reload and verify
    ASSERT_TRUE(core.LoadConfiguration("config/WindowsControl_test.conf"));
    auto reloaded_config = core.GetConfiguration();
    ASSERT_EQ(reloaded_config.log_level, LogLevel::DEBUG);
    ASSERT_EQ(reloaded_config.scan_interval_seconds, 300);
    
    core.Shutdown();
}

DEFINE_TEST_CASE(EventLoggingIntegrationTest, "Event Logging Integration") {
    // Test centralized event logging across all modules
    WindowsControlCore core;
    BehavioralAnalysis analyzer;
    MemoryScanner scanner;
    Firewall firewall;
    
    ASSERT_TRUE(core.Initialize());
    ASSERT_TRUE(analyzer.Initialize());
    ASSERT_TRUE(scanner.Initialize());
    ASSERT_TRUE(firewall.Initialize());
    
    // Configure centralized logging
    LoggingConfiguration log_config;
    log_config.log_level = LogLevel::INFO;
    log_config.log_file = "logs/integration_test.log";
    log_config.enable_console_output = true;
    log_config.enable_file_output = true;
    log_config.max_log_file_size_mb = 100;
    log_config.max_log_files = 10;
    
    ASSERT_TRUE(core.ConfigureLogging(log_config));
    
    // Generate events from different modules
    
    // Behavioral analysis events
    ProcessInfo test_process;
    test_process.process_id = 9999;
    test_process.process_name = "test_process.exe";
    test_process.executable_path = "C:\\test\\test_process.exe";
    
    BehavioralEvent ba_event = analyzer.AnalyzeProcessBehavior(test_process);
    ASSERT_TRUE(ba_event.event_id > 0);
    
    // Memory scanner events
    MemoryScanResult scan_result = scanner.PerformQuickScan();
    ASSERT_TRUE(scan_result.scan_id > 0);
    
    // Firewall events
    ASSERT_TRUE(firewall.StartEngine());
    
    PacketInfo test_packet;
    test_packet.source_ip = "192.168.1.100";
    test_packet.destination_ip = "8.8.8.8";
    test_packet.protocol = ProtocolType::TCP;
    test_packet.timestamp = GetCurrentTimestampMs();
    
    FirewallAction action = firewall.ProcessPacket(test_packet);
    ASSERT_TRUE(action == FirewallAction::ALLOW || action == FirewallAction::BLOCK);
    
    // Wait for log writes
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    
    // Verify log file exists and contains events
    std::ifstream log_file(log_config.log_file);
    ASSERT_TRUE(log_file.is_open());
    
    std::string log_content;
    std::string line;
    while (std::getline(log_file, line)) {
        log_content += line + "\n";
    }
    log_file.close();
    
    // Verify different module events are logged
    ASSERT_TRUE(log_content.find("BehavioralAnalysis") != std::string::npos);
    ASSERT_TRUE(log_content.find("MemoryScanner") != std::string::npos);
    ASSERT_TRUE(log_content.find("Firewall") != std::string::npos);
    
    // Test log rotation
    ASSERT_TRUE(core.RotateLogFiles());
    
    firewall.StopEngine();
    
    core.Shutdown();
    analyzer.Shutdown();
    scanner.Shutdown();
    firewall.Shutdown();
}

DEFINE_TEST_CASE(PerformanceIntegrationTest, "Performance Integration Test") {
    // Test system performance under load with all modules active
    WindowsControlCore core;
    
    ASSERT_TRUE(core.Initialize());
    ASSERT_TRUE(core.LoadConfiguration("config/WindowsControl.conf"));
    
    // Load all modules
    ASSERT_TRUE(core.LoadModule("BehavioralAnalysis"));
    ASSERT_TRUE(core.LoadModule("MemoryScanner"));
    ASSERT_TRUE(core.LoadModule("Firewall"));
    ASSERT_TRUE(core.LoadModule("Sandbox"));
    
    // Start protection
    ASSERT_TRUE(core.StartProtection());
    
    auto start_time = std::chrono::high_resolution_clock::now();
    
    // Simulate system load
    std::vector<std::thread> load_threads;
    
    // Thread 1: Process monitoring load
    load_threads.emplace_back([&core]() {
        for (int i = 0; i < 100; ++i) {
            core.SendModuleCommand("BehavioralAnalysis", "analyze_process:" + std::to_string(1000 + i));
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    });
    
    // Thread 2: Memory scanning load
    load_threads.emplace_back([&core]() {
        for (int i = 0; i < 50; ++i) {
            core.SendModuleCommand("MemoryScanner", "quick_scan");
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
    });
    
    // Thread 3: Network traffic load
    load_threads.emplace_back([&core]() {
        for (int i = 0; i < 200; ++i) {
            std::string packet_data = "process_packet:192.168.1." + std::to_string(100 + (i % 50));
            core.SendModuleCommand("Firewall", packet_data);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    });
    
    // Wait for all threads to complete
    for (auto& thread : load_threads) {
        thread.join();
    }
    
    auto end_time = std::chrono::high_resolution_clock::now();
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);
    
    // Verify performance requirements
    ASSERT_LT(duration.count(), 30000); // Should complete within 30 seconds
    
    // Check system resource usage
    auto system_stats = core.GetSystemStatistics();
    ASSERT_LT(system_stats.memory_usage_mb, 1024); // Should use less than 1GB
    ASSERT_LT(system_stats.cpu_usage_percent, 80.0); // Should use less than 80% CPU
    
    // Verify all modules are still responsive
    ASSERT_TRUE(core.IsModuleLoaded("BehavioralAnalysis"));
    ASSERT_TRUE(core.IsModuleLoaded("MemoryScanner"));
    ASSERT_TRUE(core.IsModuleLoaded("Firewall"));
    ASSERT_TRUE(core.IsModuleLoaded("Sandbox"));
    
    core.StopProtection();
    core.Shutdown();
}

DEFINE_TEST_CASE(ErrorHandlingIntegrationTest, "Error Handling Integration") {
    // Test error handling and recovery across modules
    WindowsControlCore core;
    
    ASSERT_TRUE(core.Initialize());
    
    // Test module loading with invalid configurations
    ASSERT_FALSE(core.LoadModule("NonExistentModule"));
    ASSERT_FALSE(core.LoadConfiguration("invalid_config_file.conf"));
    
    // Load valid modules
    ASSERT_TRUE(core.LoadModule("BehavioralAnalysis"));
    ASSERT_TRUE(core.LoadModule("MemoryScanner"));
    
    // Test error recovery
    ASSERT_TRUE(core.StartProtection());
    
    // Simulate module errors
    ASSERT_TRUE(core.SendModuleCommand("BehavioralAnalysis", "invalid_command"));
    ASSERT_TRUE(core.SendModuleCommand("MemoryScanner", "scan_invalid_process:-1"));
    
    // Verify system remains stable
    ASSERT_TRUE(core.IsProtectionActive());
    ASSERT_TRUE(core.IsModuleLoaded("BehavioralAnalysis"));
    ASSERT_TRUE(core.IsModuleLoaded("MemoryScanner"));
    
    // Test graceful shutdown under error conditions
    ASSERT_TRUE(core.StopProtection());
    core.Shutdown();
}

// Helper function implementations
uint64_t GetCurrentTimestampMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

// Main function for standalone integration test execution
int main() {
    std::cout << "=== WindowsControl Integration Tests ===" << std::endl;
    
    TestRunner runner;
    runner.SetVerbose(true);
    runner.SetOutputDirectory("test_reports");
    
    TestSuite integrationSuite("Integration Tests");
    
    // Add all integration tests
    integrationSuite.AddTest(std::make_shared<FullSystemIntegrationTest>());
    integrationSuite.AddTest(std::make_shared<ThreatDetectionWorkflowTest>());
    integrationSuite.AddTest(std::make_shared<NetworkSecurityIntegrationTest>());
    integrationSuite.AddTest(std::make_shared<MemoryProtectionIntegrationTest>());
    integrationSuite.AddTest(std::make_shared<ConfigurationManagementIntegrationTest>());
    integrationSuite.AddTest(std::make_shared<EventLoggingIntegrationTest>());
    integrationSuite.AddTest(std::make_shared<PerformanceIntegrationTest>());
    integrationSuite.AddTest(std::make_shared<ErrorHandlingIntegrationTest>());
    
    runner.AddTestSuite(integrationSuite);
    
    bool success = runner.RunAllTests();
    
    // Generate reports
    runner.GenerateHTMLReport("test_reports/integration_test_report.html");
    runner.GenerateXMLReport("test_reports/integration_test_report.xml");
    runner.GenerateJSONReport("test_reports/integration_test_report.json");
    runner.GenerateTextReport("test_reports/integration_test_report.txt");
    
    TestStatistics stats = runner.GetStatistics();
    std::cout << std::endl << "Integration Test Results:" << std::endl;
    std::cout << "Total Tests: " << stats.total_tests << std::endl;
    std::cout << "Passed: " << stats.passed_tests << std::endl;
    std::cout << "Failed: " << stats.failed_tests << std::endl;
    std::cout << "Success Rate: " << std::fixed << std::setprecision(2) 
              << (static_cast<double>(stats.passed_tests) / stats.total_tests * 100.0) << "%" << std::endl;
    
    return success ? 0 : 1;
}