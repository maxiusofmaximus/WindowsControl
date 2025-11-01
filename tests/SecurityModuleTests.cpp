#include "TestFramework.h"
#include "../src/core/WindowsControlCore.h"
#include "../src/modules/behavioral/BehavioralAnalysis.h"
#include "../src/modules/virustotal/VirusTotalIntegration.h"
#include "../src/modules/memory/MemoryScanner.h"
#include "../src/modules/sandbox/Sandbox.h"
#include "../src/modules/firewall/Firewall.h"

using namespace WindowsControl;
using namespace WindowsControl::Testing;

// Core Engine Tests
DEFINE_TEST_CASE(CoreEngineInitializationTest, "Core Engine Initialization") {
    WindowsControlCore core;
    
    ASSERT_TRUE(core.Initialize());
    ASSERT_TRUE(core.IsInitialized());
    
    core.Shutdown();
    ASSERT_FALSE(core.IsInitialized());
}

DEFINE_TEST_CASE(CoreEngineConfigurationTest, "Core Engine Configuration") {
    WindowsControlCore core;
    
    ASSERT_TRUE(core.Initialize());
    
    // Test configuration loading
    ASSERT_TRUE(core.LoadConfiguration("config/WindowsControl.conf"));
    
    // Test configuration validation
    auto config = core.GetConfiguration();
    ASSERT_NOT_NULL(&config);
    
    core.Shutdown();
}

DEFINE_TEST_CASE(CoreEngineModuleManagementTest, "Core Engine Module Management") {
    WindowsControlCore core;
    
    ASSERT_TRUE(core.Initialize());
    
    // Test module loading
    ASSERT_TRUE(core.LoadModule("BehavioralAnalysis"));
    ASSERT_TRUE(core.LoadModule("MemoryScanner"));
    ASSERT_TRUE(core.LoadModule("Firewall"));
    
    // Test module status
    ASSERT_TRUE(core.IsModuleLoaded("BehavioralAnalysis"));
    ASSERT_TRUE(core.IsModuleLoaded("MemoryScanner"));
    ASSERT_TRUE(core.IsModuleLoaded("Firewall"));
    
    // Test module unloading
    ASSERT_TRUE(core.UnloadModule("BehavioralAnalysis"));
    ASSERT_FALSE(core.IsModuleLoaded("BehavioralAnalysis"));
    
    core.Shutdown();
}

// Behavioral Analysis Tests
DEFINE_TEST_CASE(BehavioralAnalysisInitializationTest, "Behavioral Analysis Initialization") {
    BehavioralAnalysis analyzer;
    
    ASSERT_TRUE(analyzer.Initialize());
    ASSERT_TRUE(analyzer.IsInitialized());
    
    analyzer.Shutdown();
    ASSERT_FALSE(analyzer.IsInitialized());
}

DEFINE_TEST_CASE(BehavioralAnalysisProcessMonitoringTest, "Behavioral Analysis Process Monitoring") {
    BehavioralAnalysis analyzer;
    
    ASSERT_TRUE(analyzer.Initialize());
    
    // Test process monitoring
    ASSERT_TRUE(analyzer.StartProcessMonitoring());
    ASSERT_TRUE(analyzer.IsProcessMonitoringActive());
    
    // Test process analysis
    ProcessInfo process;
    process.process_id = 1234;
    process.process_name = "test.exe";
    process.executable_path = "C:\\test\\test.exe";
    process.command_line = "test.exe --param";
    process.parent_process_id = 5678;
    
    BehavioralEvent event = analyzer.AnalyzeProcessBehavior(process);
    ASSERT_TRUE(event.event_id > 0);
    ASSERT_EQ(event.event_type, BehavioralEventType::PROCESS_CREATION);
    
    analyzer.StopProcessMonitoring();
    ASSERT_FALSE(analyzer.IsProcessMonitoringActive());
    
    analyzer.Shutdown();
}

DEFINE_TEST_CASE(BehavioralAnalysisFileMonitoringTest, "Behavioral Analysis File Monitoring") {
    BehavioralAnalysis analyzer;
    
    ASSERT_TRUE(analyzer.Initialize());
    
    // Test file monitoring
    ASSERT_TRUE(analyzer.StartFileMonitoring());
    ASSERT_TRUE(analyzer.IsFileMonitoringActive());
    
    // Test file analysis
    FileInfo file;
    file.file_path = "C:\\test\\malicious.exe";
    file.file_size = 1024000;
    file.creation_time = GetCurrentTimestampMs();
    file.modification_time = GetCurrentTimestampMs();
    file.is_executable = true;
    file.is_signed = false;
    
    BehavioralEvent event = analyzer.AnalyzeFileBehavior(file);
    ASSERT_TRUE(event.event_id > 0);
    ASSERT_EQ(event.event_type, BehavioralEventType::FILE_CREATION);
    
    analyzer.StopFileMonitoring();
    ASSERT_FALSE(analyzer.IsFileMonitoringActive());
    
    analyzer.Shutdown();
}

DEFINE_TEST_CASE(BehavioralAnalysisMLModelTest, "Behavioral Analysis ML Model") {
    BehavioralAnalysis analyzer;
    
    ASSERT_TRUE(analyzer.Initialize());
    
    // Test ML model loading
    ASSERT_TRUE(analyzer.LoadMLModel("models/behavioral_model.bin"));
    ASSERT_TRUE(analyzer.IsMLModelLoaded());
    
    // Test feature extraction
    ProcessInfo process;
    process.process_id = 1234;
    process.process_name = "suspicious.exe";
    process.executable_path = "C:\\temp\\suspicious.exe";
    
    auto features = analyzer.ExtractMLFeatures(process);
    ASSERT_TRUE(features.size() > 0);
    
    // Test ML inference
    double threat_score = analyzer.RunMLInference(features);
    ASSERT_GT(threat_score, 0.0);
    ASSERT_LT(threat_score, 1.0);
    
    analyzer.Shutdown();
}

// VirusTotal Integration Tests
DEFINE_TEST_CASE(VirusTotalInitializationTest, "VirusTotal Integration Initialization") {
    VirusTotalIntegration vt;
    
    ASSERT_TRUE(vt.Initialize());
    ASSERT_TRUE(vt.IsInitialized());
    
    vt.Shutdown();
    ASSERT_FALSE(vt.IsInitialized());
}

DEFINE_TEST_CASE(VirusTotalAPIKeyValidationTest, "VirusTotal API Key Validation") {
    VirusTotalIntegration vt;
    
    ASSERT_TRUE(vt.Initialize());
    
    // Test invalid API key
    ASSERT_FALSE(vt.SetAPIKey(""));
    ASSERT_FALSE(vt.SetAPIKey("invalid_key"));
    
    // Test valid API key format
    ASSERT_TRUE(vt.SetAPIKey("64_character_api_key_1234567890abcdef1234567890abcdef12345678"));
    ASSERT_TRUE(vt.IsAPIKeyValid());
    
    vt.Shutdown();
}

DEFINE_TEST_CASE(VirusTotalFileAnalysisTest, "VirusTotal File Analysis") {
    VirusTotalIntegration vt;
    
    ASSERT_TRUE(vt.Initialize());
    ASSERT_TRUE(vt.SetAPIKey("test_api_key_1234567890abcdef1234567890abcdef12345678"));
    
    // Test file analysis
    std::string test_file = "C:\\test\\sample.exe";
    VirusTotalResult result = vt.AnalyzeFile(test_file);
    
    ASSERT_TRUE(result.analysis_id > 0);
    ASSERT_EQ(result.resource_type, VirusTotalResourceType::FILE);
    ASSERT_FALSE(result.file_hash.empty());
    
    vt.Shutdown();
}

DEFINE_TEST_CASE(VirusTotalHashAnalysisTest, "VirusTotal Hash Analysis") {
    VirusTotalIntegration vt;
    
    ASSERT_TRUE(vt.Initialize());
    ASSERT_TRUE(vt.SetAPIKey("test_api_key_1234567890abcdef1234567890abcdef12345678"));
    
    // Test hash analysis
    std::string test_hash = "d41d8cd98f00b204e9800998ecf8427e"; // MD5 of empty string
    VirusTotalResult result = vt.AnalyzeHash(test_hash);
    
    ASSERT_TRUE(result.analysis_id > 0);
    ASSERT_EQ(result.resource_type, VirusTotalResourceType::HASH);
    ASSERT_EQ(result.file_hash, test_hash);
    
    vt.Shutdown();
}

DEFINE_TEST_CASE(VirusTotalCacheTest, "VirusTotal Cache Management") {
    VirusTotalIntegration vt;
    
    ASSERT_TRUE(vt.Initialize());
    
    // Test cache operations
    std::string hash = "test_hash_123";
    VirusTotalResult result;
    result.file_hash = hash;
    result.detection_ratio = 5;
    result.total_engines = 70;
    result.scan_date = GetCurrentTimestampMs();
    
    // Test cache storage
    vt.CacheResult(hash, result);
    
    // Test cache retrieval
    VirusTotalResult cached_result;
    ASSERT_TRUE(vt.GetCachedResult(hash, cached_result));
    ASSERT_EQ(cached_result.file_hash, hash);
    ASSERT_EQ(cached_result.detection_ratio, 5);
    
    // Test cache cleanup
    vt.CleanupCache();
    
    vt.Shutdown();
}

// Memory Scanner Tests
DEFINE_TEST_CASE(MemoryScannerInitializationTest, "Memory Scanner Initialization") {
    MemoryScanner scanner;
    
    ASSERT_TRUE(scanner.Initialize());
    ASSERT_TRUE(scanner.IsInitialized());
    
    scanner.Shutdown();
    ASSERT_FALSE(scanner.IsInitialized());
}

DEFINE_TEST_CASE(MemoryScannerFullScanTest, "Memory Scanner Full Scan") {
    MemoryScanner scanner;
    
    ASSERT_TRUE(scanner.Initialize());
    
    // Test full memory scan
    MemoryScanResult result = scanner.PerformFullScan();
    
    ASSERT_TRUE(result.scan_id > 0);
    ASSERT_EQ(result.scan_type, MemoryScanType::FULL_SCAN);
    ASSERT_TRUE(result.scan_duration_ms > 0);
    ASSERT_TRUE(result.total_regions_scanned > 0);
    
    scanner.Shutdown();
}

DEFINE_TEST_CASE(MemoryScannerQuickScanTest, "Memory Scanner Quick Scan") {
    MemoryScanner scanner;
    
    ASSERT_TRUE(scanner.Initialize());
    
    // Test quick memory scan
    MemoryScanResult result = scanner.PerformQuickScan();
    
    ASSERT_TRUE(result.scan_id > 0);
    ASSERT_EQ(result.scan_type, MemoryScanType::QUICK_SCAN);
    ASSERT_TRUE(result.scan_duration_ms > 0);
    
    scanner.Shutdown();
}

DEFINE_TEST_CASE(MemoryScannerInjectionDetectionTest, "Memory Scanner Injection Detection") {
    MemoryScanner scanner;
    
    ASSERT_TRUE(scanner.Initialize());
    
    // Test DLL injection detection
    uint32_t test_pid = 1234;
    std::vector<InjectionDetection> injections = scanner.DetectDLLInjection(test_pid);
    
    // Test process hollowing detection
    std::vector<InjectionDetection> hollowing = scanner.DetectProcessHollowing(test_pid);
    
    // Test shellcode injection detection
    std::vector<InjectionDetection> shellcode = scanner.DetectShellcodeInjection(test_pid);
    
    scanner.Shutdown();
}

DEFINE_TEST_CASE(MemoryScannerHookDetectionTest, "Memory Scanner Hook Detection") {
    MemoryScanner scanner;
    
    ASSERT_TRUE(scanner.Initialize());
    
    // Test inline hook detection
    uint32_t test_pid = 1234;
    std::vector<HookDetection> inline_hooks = scanner.DetectInlineHooks(test_pid);
    
    // Test IAT hook detection
    std::vector<HookDetection> iat_hooks = scanner.DetectIATHooks(test_pid);
    
    scanner.Shutdown();
}

// Sandbox Tests
DEFINE_TEST_CASE(SandboxInitializationTest, "Sandbox Initialization") {
    Sandbox sandbox;
    
    ASSERT_TRUE(sandbox.Initialize());
    ASSERT_TRUE(sandbox.IsInitialized());
    
    sandbox.Shutdown();
    ASSERT_FALSE(sandbox.IsInitialized());
}

DEFINE_TEST_CASE(SandboxCreationTest, "Sandbox Creation and Management") {
    Sandbox sandbox;
    
    ASSERT_TRUE(sandbox.Initialize());
    
    // Test sandbox creation
    SandboxConfiguration config;
    config.sandbox_name = "TestSandbox";
    config.containment_level = ContainmentLevel::HIGH;
    config.enable_file_system_virtualization = true;
    config.enable_registry_virtualization = true;
    config.enable_network_isolation = true;
    
    std::string sandbox_id = sandbox.CreateSandbox(config);
    ASSERT_FALSE(sandbox_id.empty());
    
    // Test sandbox status
    ASSERT_EQ(sandbox.GetSandboxStatus(sandbox_id), SandboxStatus::CREATED);
    
    // Test sandbox destruction
    ASSERT_TRUE(sandbox.DestroySandbox(sandbox_id));
    
    sandbox.Shutdown();
}

DEFINE_TEST_CASE(SandboxProcessContainmentTest, "Sandbox Process Containment") {
    Sandbox sandbox;
    
    ASSERT_TRUE(sandbox.Initialize());
    
    // Create sandbox
    SandboxConfiguration config;
    config.sandbox_name = "ContainmentTest";
    config.containment_level = ContainmentLevel::MEDIUM;
    
    std::string sandbox_id = sandbox.CreateSandbox(config);
    ASSERT_FALSE(sandbox_id.empty());
    
    // Test process containment
    uint32_t test_pid = 1234;
    ASSERT_TRUE(sandbox.ContainProcess(sandbox_id, test_pid));
    
    // Test contained processes retrieval
    std::vector<uint32_t> contained_processes = sandbox.GetContainedProcesses(sandbox_id);
    ASSERT_TRUE(std::find(contained_processes.begin(), contained_processes.end(), test_pid) != contained_processes.end());
    
    // Test process release
    ASSERT_TRUE(sandbox.ReleaseProcess(sandbox_id, test_pid));
    
    sandbox.DestroySandbox(sandbox_id);
    sandbox.Shutdown();
}

DEFINE_TEST_CASE(SandboxThreatAnalysisTest, "Sandbox Threat Analysis") {
    Sandbox sandbox;
    
    ASSERT_TRUE(sandbox.Initialize());
    
    // Create sandbox
    SandboxConfiguration config;
    config.sandbox_name = "ThreatAnalysisTest";
    config.enable_threat_analysis = true;
    
    std::string sandbox_id = sandbox.CreateSandbox(config);
    ASSERT_FALSE(sandbox_id.empty());
    
    // Test threat level analysis
    ThreatLevel threat_level = sandbox.AnalyzeThreatLevel(sandbox_id);
    ASSERT_TRUE(threat_level >= ThreatLevel::LOW && threat_level <= ThreatLevel::CRITICAL);
    
    // Test behavioral indicators
    std::vector<std::string> indicators = sandbox.GetBehavioralIndicators(sandbox_id);
    
    sandbox.DestroySandbox(sandbox_id);
    sandbox.Shutdown();
}

// Firewall Tests
DEFINE_TEST_CASE(FirewallInitializationTest, "Firewall Initialization") {
    Firewall firewall;
    
    ASSERT_TRUE(firewall.Initialize());
    ASSERT_TRUE(firewall.IsInitialized());
    
    firewall.Shutdown();
    ASSERT_FALSE(firewall.IsInitialized());
}

DEFINE_TEST_CASE(FirewallRuleManagementTest, "Firewall Rule Management") {
    Firewall firewall;
    
    ASSERT_TRUE(firewall.Initialize());
    
    // Test rule creation
    FirewallRule rule;
    rule.rule_name = "TestRule";
    rule.action = FirewallAction::BLOCK;
    rule.protocol = ProtocolType::TCP;
    rule.source_ip = "192.168.1.100";
    rule.destination_port = 80;
    rule.enabled = true;
    
    std::string rule_id = firewall.AddRule(rule);
    ASSERT_FALSE(rule_id.empty());
    
    // Test rule retrieval
    FirewallRule retrieved_rule;
    ASSERT_TRUE(firewall.GetRule(rule_id, retrieved_rule));
    ASSERT_EQ(retrieved_rule.rule_name, "TestRule");
    ASSERT_EQ(retrieved_rule.action, FirewallAction::BLOCK);
    
    // Test rule modification
    retrieved_rule.action = FirewallAction::ALLOW;
    ASSERT_TRUE(firewall.UpdateRule(rule_id, retrieved_rule));
    
    // Test rule removal
    ASSERT_TRUE(firewall.RemoveRule(rule_id));
    
    firewall.Shutdown();
}

DEFINE_TEST_CASE(FirewallPacketFilteringTest, "Firewall Packet Filtering") {
    Firewall firewall;
    
    ASSERT_TRUE(firewall.Initialize());
    ASSERT_TRUE(firewall.StartEngine());
    
    // Test packet processing
    PacketInfo packet;
    packet.source_ip = "192.168.1.100";
    packet.destination_ip = "8.8.8.8";
    packet.source_port = 12345;
    packet.destination_port = 53;
    packet.protocol = ProtocolType::UDP;
    packet.direction = TrafficDirection::OUTBOUND;
    packet.payload = {0x01, 0x02, 0x03, 0x04};
    packet.timestamp = GetCurrentTimestampMs();
    
    FirewallAction action = firewall.ProcessPacket(packet);
    ASSERT_TRUE(action == FirewallAction::ALLOW || action == FirewallAction::BLOCK);
    
    firewall.StopEngine();
    firewall.Shutdown();
}

DEFINE_TEST_CASE(FirewallDDoSProtectionTest, "Firewall DDoS Protection") {
    Firewall firewall;
    
    ASSERT_TRUE(firewall.Initialize());
    
    // Test DDoS protection configuration
    ASSERT_TRUE(firewall.EnableDDoSProtection(true));
    ASSERT_TRUE(firewall.SetDDoSThreshold(1000, 100)); // 1000 packets/sec, 100 connections/sec
    
    // Test DDoS whitelist
    ASSERT_TRUE(firewall.AddDDoSWhitelist("192.168.1.0/24"));
    
    std::vector<std::string> whitelist = firewall.GetDDoSWhitelist();
    ASSERT_TRUE(std::find(whitelist.begin(), whitelist.end(), "192.168.1.0/24") != whitelist.end());
    
    ASSERT_TRUE(firewall.RemoveDDoSWhitelist("192.168.1.0/24"));
    
    firewall.Shutdown();
}

DEFINE_TEST_CASE(FirewallStatisticsTest, "Firewall Statistics") {
    Firewall firewall;
    
    ASSERT_TRUE(firewall.Initialize());
    
    // Test statistics retrieval
    FirewallStatistics stats = firewall.GetStatistics();
    ASSERT_TRUE(stats.start_time > 0);
    
    // Test statistics reset
    firewall.ResetStatistics();
    
    FirewallStatistics reset_stats = firewall.GetStatistics();
    ASSERT_EQ(reset_stats.total_packets_processed, 0);
    ASSERT_EQ(reset_stats.total_packets_blocked, 0);
    
    firewall.Shutdown();
}

// Performance Tests
DEFINE_PERFORMANCE_TEST(MemoryScanPerformanceTest, "Memory Scanner Performance", 5000) {
    MemoryScanner scanner;
    scanner.Initialize();
    
    // Perform quick scan and measure performance
    MemoryScanResult result = scanner.PerformQuickScan();
    ASSERT_TRUE(result.scan_id > 0);
    
    scanner.Shutdown();
}

DEFINE_PERFORMANCE_TEST(FirewallPacketProcessingPerformanceTest, "Firewall Packet Processing Performance", 100) {
    Firewall firewall;
    firewall.Initialize();
    firewall.StartEngine();
    
    // Process multiple packets and measure performance
    for (int i = 0; i < 1000; ++i) {
        PacketInfo packet;
        packet.source_ip = TestDataGenerator::GenerateRandomIPAddress();
        packet.destination_ip = TestDataGenerator::GenerateRandomIPAddress();
        packet.source_port = TestDataGenerator::GenerateRandomPort();
        packet.destination_port = TestDataGenerator::GenerateRandomPort();
        packet.protocol = ProtocolType::TCP;
        packet.direction = TrafficDirection::OUTBOUND;
        packet.payload = TestDataGenerator::GenerateRandomBytes(64);
        packet.timestamp = GetCurrentTimestampMs();
        
        FirewallAction action = firewall.ProcessPacket(packet);
        ASSERT_TRUE(action == FirewallAction::ALLOW || action == FirewallAction::BLOCK);
    }
    
    firewall.StopEngine();
    firewall.Shutdown();
}

DEFINE_PERFORMANCE_TEST(BehavioralAnalysisPerformanceTest, "Behavioral Analysis Performance", 2000) {
    BehavioralAnalysis analyzer;
    analyzer.Initialize();
    analyzer.LoadMLModel("models/behavioral_model.bin");
    
    // Analyze multiple processes and measure performance
    for (int i = 0; i < 100; ++i) {
        ProcessInfo process;
        process.process_id = 1000 + i;
        process.process_name = TestDataGenerator::GenerateRandomProcessName();
        process.executable_path = TestDataGenerator::GenerateRandomFilePath();
        process.command_line = process.executable_path + " --test";
        process.parent_process_id = 500;
        
        BehavioralEvent event = analyzer.AnalyzeProcessBehavior(process);
        ASSERT_TRUE(event.event_id > 0);
    }
    
    analyzer.Shutdown();
}

// Integration Tests
DEFINE_TEST_CASE(CoreEngineIntegrationTest, "Core Engine Integration") {
    WindowsControlCore core;
    
    ASSERT_TRUE(core.Initialize());
    ASSERT_TRUE(core.LoadConfiguration("config/WindowsControl.conf"));
    
    // Load all modules
    ASSERT_TRUE(core.LoadModule("BehavioralAnalysis"));
    ASSERT_TRUE(core.LoadModule("VirusTotalIntegration"));
    ASSERT_TRUE(core.LoadModule("MemoryScanner"));
    ASSERT_TRUE(core.LoadModule("Sandbox"));
    ASSERT_TRUE(core.LoadModule("Firewall"));
    
    // Start protection
    ASSERT_TRUE(core.StartProtection());
    ASSERT_TRUE(core.IsProtectionActive());
    
    // Test module communication
    ASSERT_TRUE(core.SendModuleCommand("MemoryScanner", "start_monitoring"));
    ASSERT_TRUE(core.SendModuleCommand("Firewall", "enable_ids"));
    
    // Stop protection
    ASSERT_TRUE(core.StopProtection());
    ASSERT_FALSE(core.IsProtectionActive());
    
    core.Shutdown();
}

DEFINE_TEST_CASE(MultiModuleCoordinationTest, "Multi-Module Coordination") {
    // Test coordination between multiple modules
    BehavioralAnalysis analyzer;
    MemoryScanner scanner;
    Sandbox sandbox;
    
    ASSERT_TRUE(analyzer.Initialize());
    ASSERT_TRUE(scanner.Initialize());
    ASSERT_TRUE(sandbox.Initialize());
    
    // Simulate threat detection workflow
    ProcessInfo suspicious_process;
    suspicious_process.process_id = 9999;
    suspicious_process.process_name = "malware.exe";
    suspicious_process.executable_path = "C:\\temp\\malware.exe";
    
    // 1. Behavioral analysis detects suspicious behavior
    BehavioralEvent event = analyzer.AnalyzeProcessBehavior(suspicious_process);
    ASSERT_EQ(event.event_type, BehavioralEventType::PROCESS_CREATION);
    
    // 2. Memory scanner performs targeted scan
    MemoryScanResult scan_result = scanner.PerformTargetedScan(suspicious_process.process_id);
    ASSERT_TRUE(scan_result.scan_id > 0);
    
    // 3. Sandbox contains the process
    SandboxConfiguration config;
    config.sandbox_name = "ThreatContainment";
    config.containment_level = ContainmentLevel::HIGH;
    
    std::string sandbox_id = sandbox.CreateSandbox(config);
    ASSERT_FALSE(sandbox_id.empty());
    
    ASSERT_TRUE(sandbox.ContainProcess(sandbox_id, suspicious_process.process_id));
    
    // Cleanup
    sandbox.DestroySandbox(sandbox_id);
    
    analyzer.Shutdown();
    scanner.Shutdown();
    sandbox.Shutdown();
}

// Helper function implementations
uint64_t GetCurrentTimestampMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}