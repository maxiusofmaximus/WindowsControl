#include "TestFramework.h"
#include "SecurityModuleTests.cpp"
#include <iostream>
#include <filesystem>

using namespace WindowsControl::Testing;

int main(int argc, char* argv[]) {
    std::cout << "=== Windows Control Security Suite - Test Runner ===" << std::endl;
    std::cout << "Iniciando pruebas completas del sistema de seguridad..." << std::endl << std::endl;
    
    // Create output directory for test reports
    std::filesystem::create_directories("test_reports");
    
    // Initialize test runner
    TestRunner runner;
    runner.SetOutputDirectory("test_reports");
    runner.SetVerbose(true);
    
    // Create test suites
    TestSuite coreEngineTests("Core Engine Tests");
    TestSuite behavioralAnalysisTests("Behavioral Analysis Tests");
    TestSuite virusTotalTests("VirusTotal Integration Tests");
    TestSuite memoryScannerTests("Memory Scanner Tests");
    TestSuite sandboxTests("Sandbox Tests");
    TestSuite firewallTests("Firewall Tests");
    TestSuite performanceTests("Performance Tests");
    TestSuite integrationTests("Integration Tests");
    
    // Add Core Engine Tests
    coreEngineTests.AddTest(std::make_shared<CoreEngineInitializationTest>());
    coreEngineTests.AddTest(std::make_shared<CoreEngineConfigurationTest>());
    coreEngineTests.AddTest(std::make_shared<CoreEngineModuleManagementTest>());
    
    // Add Behavioral Analysis Tests
    behavioralAnalysisTests.AddTest(std::make_shared<BehavioralAnalysisInitializationTest>());
    behavioralAnalysisTests.AddTest(std::make_shared<BehavioralAnalysisProcessMonitoringTest>());
    behavioralAnalysisTests.AddTest(std::make_shared<BehavioralAnalysisFileMonitoringTest>());
    behavioralAnalysisTests.AddTest(std::make_shared<BehavioralAnalysisMLModelTest>());
    
    // Add VirusTotal Tests
    virusTotalTests.AddTest(std::make_shared<VirusTotalInitializationTest>());
    virusTotalTests.AddTest(std::make_shared<VirusTotalAPIKeyValidationTest>());
    virusTotalTests.AddTest(std::make_shared<VirusTotalFileAnalysisTest>());
    virusTotalTests.AddTest(std::make_shared<VirusTotalHashAnalysisTest>());
    virusTotalTests.AddTest(std::make_shared<VirusTotalCacheTest>());
    
    // Add Memory Scanner Tests
    memoryScannerTests.AddTest(std::make_shared<MemoryScannerInitializationTest>());
    memoryScannerTests.AddTest(std::make_shared<MemoryScannerFullScanTest>());
    memoryScannerTests.AddTest(std::make_shared<MemoryScannerQuickScanTest>());
    memoryScannerTests.AddTest(std::make_shared<MemoryScannerInjectionDetectionTest>());
    memoryScannerTests.AddTest(std::make_shared<MemoryScannerHookDetectionTest>());
    
    // Add Sandbox Tests
    sandboxTests.AddTest(std::make_shared<SandboxInitializationTest>());
    sandboxTests.AddTest(std::make_shared<SandboxCreationTest>());
    sandboxTests.AddTest(std::make_shared<SandboxProcessContainmentTest>());
    sandboxTests.AddTest(std::make_shared<SandboxThreatAnalysisTest>());
    
    // Add Firewall Tests
    firewallTests.AddTest(std::make_shared<FirewallInitializationTest>());
    firewallTests.AddTest(std::make_shared<FirewallRuleManagementTest>());
    firewallTests.AddTest(std::make_shared<FirewallPacketFilteringTest>());
    firewallTests.AddTest(std::make_shared<FirewallDDoSProtectionTest>());
    firewallTests.AddTest(std::make_shared<FirewallStatisticsTest>());
    
    // Add Performance Tests
    performanceTests.AddTest(std::make_shared<MemoryScanPerformanceTest>());
    performanceTests.AddTest(std::make_shared<FirewallPacketProcessingPerformanceTest>());
    performanceTests.AddTest(std::make_shared<BehavioralAnalysisPerformanceTest>());
    
    // Add Integration Tests
    integrationTests.AddTest(std::make_shared<CoreEngineIntegrationTest>());
    integrationTests.AddTest(std::make_shared<MultiModuleCoordinationTest>());
    
    // Add all test suites to runner
    runner.AddTestSuite(coreEngineTests);
    runner.AddTestSuite(behavioralAnalysisTests);
    runner.AddTestSuite(virusTotalTests);
    runner.AddTestSuite(memoryScannerTests);
    runner.AddTestSuite(sandboxTests);
    runner.AddTestSuite(firewallTests);
    runner.AddTestSuite(performanceTests);
    runner.AddTestSuite(integrationTests);
    
    // Parse command line arguments
    bool runPerformanceTests = false;
    bool runIntegrationTests = false;
    std::string filterCategory = "";
    
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--performance") {
            runPerformanceTests = true;
        } else if (arg == "--integration") {
            runIntegrationTests = true;
        } else if (arg == "--all") {
            runPerformanceTests = true;
            runIntegrationTests = true;
        } else if (arg.starts_with("--category=")) {
            filterCategory = arg.substr(11);
        } else if (arg == "--help") {
            std::cout << "Uso: RunAllTests [opciones]" << std::endl;
            std::cout << "Opciones:" << std::endl;
            std::cout << "  --performance     Ejecutar pruebas de rendimiento" << std::endl;
            std::cout << "  --integration     Ejecutar pruebas de integración" << std::endl;
            std::cout << "  --all             Ejecutar todas las pruebas" << std::endl;
            std::cout << "  --category=NAME   Filtrar por categoría específica" << std::endl;
            std::cout << "  --help            Mostrar esta ayuda" << std::endl;
            return 0;
        }
    }
    
    // Configure test execution
    if (!filterCategory.empty()) {
        if (filterCategory == "CORE") {
            runner.FilterByCategory(TestCategory::CORE);
        } else if (filterCategory == "SECURITY") {
            runner.FilterByCategory(TestCategory::SECURITY);
        } else if (filterCategory == "PERFORMANCE") {
            runner.FilterByCategory(TestCategory::PERFORMANCE);
        } else if (filterCategory == "INTEGRATION") {
            runner.FilterByCategory(TestCategory::INTEGRATION);
        }
    }
    
    // Run tests
    std::cout << "Ejecutando pruebas..." << std::endl;
    bool success = runner.RunAllTests();
    
    // Generate reports
    std::cout << std::endl << "Generando reportes..." << std::endl;
    runner.GenerateHTMLReport("test_reports/test_report.html");
    runner.GenerateXMLReport("test_reports/test_report.xml");
    runner.GenerateJSONReport("test_reports/test_report.json");
    runner.GenerateTextReport("test_reports/test_report.txt");
    
    // Print summary
    TestStatistics stats = runner.GetStatistics();
    std::cout << std::endl << "=== RESUMEN DE PRUEBAS ===" << std::endl;
    std::cout << "Total de pruebas: " << stats.total_tests << std::endl;
    std::cout << "Pruebas exitosas: " << stats.passed_tests << std::endl;
    std::cout << "Pruebas fallidas: " << stats.failed_tests << std::endl;
    std::cout << "Pruebas omitidas: " << stats.skipped_tests << std::endl;
    std::cout << "Tiempo total: " << stats.total_execution_time_ms << " ms" << std::endl;
    std::cout << "Tasa de éxito: " << std::fixed << std::setprecision(2) 
              << (static_cast<double>(stats.passed_tests) / stats.total_tests * 100.0) << "%" << std::endl;
    
    if (stats.failed_tests > 0) {
        std::cout << std::endl << "ADVERTENCIA: Algunas pruebas fallaron. Revise los reportes para más detalles." << std::endl;
    } else {
        std::cout << std::endl << "¡Todas las pruebas pasaron exitosamente!" << std::endl;
    }
    
    std::cout << std::endl << "Reportes generados en: test_reports/" << std::endl;
    std::cout << "- HTML: test_report.html" << std::endl;
    std::cout << "- XML: test_report.xml" << std::endl;
    std::cout << "- JSON: test_report.json" << std::endl;
    std::cout << "- Texto: test_report.txt" << std::endl;
    
    return success ? 0 : 1;
}

// Additional test utility functions
namespace WindowsControl::Testing {
    
    // Test data setup functions
    void SetupTestEnvironment() {
        // Create necessary directories
        std::filesystem::create_directories("test_data");
        std::filesystem::create_directories("test_logs");
        std::filesystem::create_directories("test_config");
        std::filesystem::create_directories("test_reports");
        
        // Create test configuration files
        CreateTestConfigFiles();
        
        // Initialize test databases
        InitializeTestDatabases();
    }
    
    void CleanupTestEnvironment() {
        // Clean up test files and directories
        try {
            std::filesystem::remove_all("test_data");
            std::filesystem::remove_all("test_logs");
            std::filesystem::remove_all("test_config");
        } catch (const std::exception& e) {
            std::cerr << "Error cleaning up test environment: " << e.what() << std::endl;
        }
    }
    
    void CreateTestConfigFiles() {
        // Create test configuration for WindowsControl
        std::ofstream config_file("test_config/WindowsControl.conf");
        config_file << "[Core]\n";
        config_file << "LogLevel=DEBUG\n";
        config_file << "LogFile=test_logs/WindowsControl.log\n";
        config_file << "EnableAllModules=true\n";
        config_file << "\n[BehavioralAnalysis]\n";
        config_file << "EnableProcessMonitoring=true\n";
        config_file << "EnableFileMonitoring=true\n";
        config_file << "MLModelPath=models/behavioral_model.bin\n";
        config_file << "\n[MemoryScanner]\n";
        config_file << "ScanInterval=300\n";
        config_file << "EnableRealTimeScanning=true\n";
        config_file << "\n[Firewall]\n";
        config_file << "EnableDPI=true\n";
        config_file << "EnableIDS=true\n";
        config_file << "EnableDDoSProtection=true\n";
        config_file << "\n[Sandbox]\n";
        config_file << "DefaultContainmentLevel=MEDIUM\n";
        config_file << "EnableThreatAnalysis=true\n";
        config_file.close();
    }
    
    void InitializeTestDatabases() {
        // Initialize test threat signature database
        std::ofstream sig_file("test_data/threat_signatures.db");
        sig_file << "# Test threat signatures\n";
        sig_file << "malware_pattern_1:suspicious_string_123\n";
        sig_file << "malware_pattern_2:evil_payload_456\n";
        sig_file.close();
        
        // Initialize test geolocation database
        std::ofstream geo_file("test_data/geolocation.db");
        geo_file << "# Test geolocation data\n";
        geo_file << "192.168.1.0/24:LOCAL:SAFE\n";
        geo_file << "10.0.0.0/8:LOCAL:SAFE\n";
        geo_file.close();
    }
    
    // Test result validation functions
    bool ValidateTestResults(const TestStatistics& stats) {
        // Validate that critical tests passed
        if (stats.failed_tests > 0) {
            std::cout << "Validación fallida: " << stats.failed_tests << " pruebas fallaron" << std::endl;
            return false;
        }
        
        // Validate minimum test coverage
        if (stats.total_tests < 30) {
            std::cout << "Validación fallida: Cobertura de pruebas insuficiente" << std::endl;
            return false;
        }
        
        // Validate performance requirements
        if (stats.total_execution_time_ms > 300000) { // 5 minutes max
            std::cout << "Validación fallida: Tiempo de ejecución excesivo" << std::endl;
            return false;
        }
        
        return true;
    }
    
    void GenerateTestCoverageReport() {
        std::ofstream coverage_file("test_reports/coverage_report.txt");
        coverage_file << "=== REPORTE DE COBERTURA DE PRUEBAS ===" << std::endl;
        coverage_file << std::endl;
        
        coverage_file << "Módulos probados:" << std::endl;
        coverage_file << "✓ Core Engine (WindowsControlCore)" << std::endl;
        coverage_file << "✓ Behavioral Analysis" << std::endl;
        coverage_file << "✓ VirusTotal Integration" << std::endl;
        coverage_file << "✓ Memory Scanner" << std::endl;
        coverage_file << "✓ Sandbox" << std::endl;
        coverage_file << "✓ Firewall" << std::endl;
        coverage_file << std::endl;
        
        coverage_file << "Tipos de pruebas:" << std::endl;
        coverage_file << "✓ Pruebas unitarias" << std::endl;
        coverage_file << "✓ Pruebas de integración" << std::endl;
        coverage_file << "✓ Pruebas de rendimiento" << std::endl;
        coverage_file << "✓ Pruebas de seguridad" << std::endl;
        coverage_file << std::endl;
        
        coverage_file << "Funcionalidades probadas:" << std::endl;
        coverage_file << "✓ Inicialización y configuración" << std::endl;
        coverage_file << "✓ Gestión de módulos" << std::endl;
        coverage_file << "✓ Monitoreo de procesos y archivos" << std::endl;
        coverage_file << "✓ Análisis de memoria" << std::endl;
        coverage_file << "✓ Contención en sandbox" << std::endl;
        coverage_file << "✓ Filtrado de tráfico de red" << std::endl;
        coverage_file << "✓ Detección de amenazas" << std::endl;
        coverage_file << "✓ Integración con servicios externos" << std::endl;
        coverage_file << std::endl;
        
        coverage_file.close();
    }
}

// Global test setup and teardown
class GlobalTestSetup {
public:
    GlobalTestSetup() {
        WindowsControl::Testing::SetupTestEnvironment();
    }
    
    ~GlobalTestSetup() {
        WindowsControl::Testing::CleanupTestEnvironment();
    }
};

// Global instance to ensure setup/teardown
static GlobalTestSetup g_test_setup;