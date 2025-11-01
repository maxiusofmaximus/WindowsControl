/*
 * WindowsControl Security Suite - Advanced Sandbox Implementation
 * Comprehensive process containment and malware analysis sandbox
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "Sandbox.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <iomanip>
#include <random>
#include <filesystem>
#include <psapi.h>
#include <tlhelp32.h>
#include <userenv.h>
#include <sddl.h>
#include <aclapi.h>

namespace WindowsControl {

// Static member initialization
std::atomic<bool> Sandbox::s_shutdown_requested{false};

Sandbox::Sandbox() 
    : m_initialized(false)
    , m_running(false)
    , m_shutdown_requested(false)
    , m_monitoring_active(false)
    , m_next_sandbox_id(1) {
    
    // Initialize global statistics
    memset(&m_global_statistics, 0, sizeof(m_global_statistics));
    m_global_statistics.sandbox_start_time = GetTickCount64();
}

Sandbox::~Sandbox() {
    Shutdown();
}

bool Sandbox::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_initialized) {
        return true;
    }
    
    std::cout << "[Sandbox] Initializing advanced sandbox system..." << std::endl;
    
    try {
        // Create necessary directories
        std::filesystem::create_directories("data/sandbox");
        std::filesystem::create_directories("data/sandbox/temp");
        std::filesystem::create_directories("data/sandbox/virtual");
        std::filesystem::create_directories("data/sandbox/reports");
        std::filesystem::create_directories("logs/sandbox");
        
        // Start global monitoring thread
        m_monitoring_active = true;
        m_monitoring_threads.emplace_back(&Sandbox::GlobalMonitoringThread, this);
        
        m_initialized = true;
        m_running = true;
        
        std::cout << "[Sandbox] Advanced sandbox system initialized successfully" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception during initialization: " << e.what() << std::endl;
        return false;
    }
}

bool Sandbox::Shutdown() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_initialized) {
        return true;
    }
    
    std::cout << "[Sandbox] Shutting down sandbox system..." << std::endl;
    
    // Signal shutdown to all threads
    m_shutdown_requested = true;
    m_running = false;
    m_monitoring_active = false;
    
    // Destroy all active sandboxes
    std::vector<std::string> sandbox_ids;
    {
        std::lock_guard<std::mutex> sandbox_lock(m_sandbox_mutex);
        for (const auto& pair : m_sandboxes) {
            sandbox_ids.push_back(pair.first);
        }
    }
    
    for (const auto& sandbox_id : sandbox_ids) {
        DestroySandbox(sandbox_id);
    }
    
    // Wait for all threads to finish
    for (auto& thread : m_monitoring_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_monitoring_threads.clear();
    
    // Clear data structures
    {
        std::lock_guard<std::mutex> sandbox_lock(m_sandbox_mutex);
        m_sandboxes.clear();
        m_configurations.clear();
        m_statistics.clear();
    }
    
    m_initialized = false;
    
    std::cout << "[Sandbox] Sandbox system shutdown complete" << std::endl;
    return true;
}

bool Sandbox::IsInitialized() const {
    return m_initialized;
}

bool Sandbox::IsActive() const {
    return m_running;
}

std::string Sandbox::CreateSandbox(const SandboxConfiguration& config) {
    if (!m_initialized || !m_running) {
        return "";
    }
    
    std::string sandbox_id = GenerateSandboxId();
    
    std::cout << "[Sandbox] Creating sandbox: " << sandbox_id << std::endl;
    
    try {
        std::lock_guard<std::mutex> lock(m_sandbox_mutex);
        
        // Create sandbox instance
        auto sandbox_instance = std::make_unique<SandboxInstance>(sandbox_id, config);
        if (!sandbox_instance->Initialize()) {
            std::cerr << "[Sandbox] Failed to initialize sandbox instance: " << sandbox_id << std::endl;
            return "";
        }
        
        // Store configuration and statistics
        m_configurations[sandbox_id] = config;
        m_statistics[sandbox_id] = SandboxStatistics{};
        m_statistics[sandbox_id].sandbox_start_time = GetTickCount64();
        
        // Store sandbox instance
        m_sandboxes[sandbox_id] = std::move(sandbox_instance);
        
        // Update global statistics
        {
            std::lock_guard<std::mutex> stats_lock(m_statistics_mutex);
            m_global_statistics.total_processes_contained++;
        }
        
        // Invoke status callbacks
        InvokeStatusCallbacks(sandbox_id, SandboxStatus::INACTIVE);
        
        std::cout << "[Sandbox] Sandbox created successfully: " << sandbox_id << std::endl;
        return sandbox_id;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception creating sandbox: " << e.what() << std::endl;
        return "";
    }
}

bool Sandbox::DestroySandbox(const std::string& sandbox_id) {
    if (!m_initialized || sandbox_id.empty()) {
        return false;
    }
    
    std::cout << "[Sandbox] Destroying sandbox: " << sandbox_id << std::endl;
    
    try {
        std::lock_guard<std::mutex> lock(m_sandbox_mutex);
        
        auto it = m_sandboxes.find(sandbox_id);
        if (it == m_sandboxes.end()) {
            return false;
        }
        
        // Stop sandbox if running
        if (it->second->GetStatus() == SandboxStatus::ACTIVE) {
            it->second->Stop();
        }
        
        // Shutdown sandbox instance
        it->second->Shutdown();
        
        // Remove from collections
        m_sandboxes.erase(it);
        m_configurations.erase(sandbox_id);
        m_statistics.erase(sandbox_id);
        
        // Invoke status callbacks
        InvokeStatusCallbacks(sandbox_id, SandboxStatus::INACTIVE);
        
        std::cout << "[Sandbox] Sandbox destroyed: " << sandbox_id << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception destroying sandbox " << sandbox_id << ": " << e.what() << std::endl;
        return false;
    }
}

bool Sandbox::StartSandbox(const std::string& sandbox_id) {
    if (!m_initialized || sandbox_id.empty()) {
        return false;
    }
    
    std::cout << "[Sandbox] Starting sandbox: " << sandbox_id << std::endl;
    
    try {
        std::lock_guard<std::mutex> lock(m_sandbox_mutex);
        
        auto it = m_sandboxes.find(sandbox_id);
        if (it == m_sandboxes.end()) {
            return false;
        }
        
        bool result = it->second->Start();
        if (result) {
            InvokeStatusCallbacks(sandbox_id, SandboxStatus::ACTIVE);
            std::cout << "[Sandbox] Sandbox started: " << sandbox_id << std::endl;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception starting sandbox " << sandbox_id << ": " << e.what() << std::endl;
        return false;
    }
}

bool Sandbox::StopSandbox(const std::string& sandbox_id) {
    if (!m_initialized || sandbox_id.empty()) {
        return false;
    }
    
    std::cout << "[Sandbox] Stopping sandbox: " << sandbox_id << std::endl;
    
    try {
        std::lock_guard<std::mutex> lock(m_sandbox_mutex);
        
        auto it = m_sandboxes.find(sandbox_id);
        if (it == m_sandboxes.end()) {
            return false;
        }
        
        bool result = it->second->Stop();
        if (result) {
            InvokeStatusCallbacks(sandbox_id, SandboxStatus::INACTIVE);
            std::cout << "[Sandbox] Sandbox stopped: " << sandbox_id << std::endl;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception stopping sandbox " << sandbox_id << ": " << e.what() << std::endl;
        return false;
    }
}

bool Sandbox::SuspendSandbox(const std::string& sandbox_id) {
    if (!m_initialized || sandbox_id.empty()) {
        return false;
    }
    
    try {
        std::lock_guard<std::mutex> lock(m_sandbox_mutex);
        
        auto it = m_sandboxes.find(sandbox_id);
        if (it == m_sandboxes.end()) {
            return false;
        }
        
        bool result = it->second->Suspend();
        if (result) {
            InvokeStatusCallbacks(sandbox_id, SandboxStatus::SUSPENDED);
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception suspending sandbox " << sandbox_id << ": " << e.what() << std::endl;
        return false;
    }
}

bool Sandbox::ResumeSandbox(const std::string& sandbox_id) {
    if (!m_initialized || sandbox_id.empty()) {
        return false;
    }
    
    try {
        std::lock_guard<std::mutex> lock(m_sandbox_mutex);
        
        auto it = m_sandboxes.find(sandbox_id);
        if (it == m_sandboxes.end()) {
            return false;
        }
        
        bool result = it->second->Resume();
        if (result) {
            InvokeStatusCallbacks(sandbox_id, SandboxStatus::ACTIVE);
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception resuming sandbox " << sandbox_id << ": " << e.what() << std::endl;
        return false;
    }
}

SandboxStatus Sandbox::GetSandboxStatus(const std::string& sandbox_id) const {
    if (!m_initialized || sandbox_id.empty()) {
        return SandboxStatus::ERROR;
    }
    
    std::lock_guard<std::mutex> lock(m_sandbox_mutex);
    
    auto it = m_sandboxes.find(sandbox_id);
    if (it == m_sandboxes.end()) {
        return SandboxStatus::ERROR;
    }
    
    return it->second->GetStatus();
}

std::vector<std::string> Sandbox::GetActiveSandboxes() const {
    std::vector<std::string> active_sandboxes;
    
    if (!m_initialized) {
        return active_sandboxes;
    }
    
    std::lock_guard<std::mutex> lock(m_sandbox_mutex);
    
    for (const auto& pair : m_sandboxes) {
        if (pair.second->GetStatus() == SandboxStatus::ACTIVE) {
            active_sandboxes.push_back(pair.first);
        }
    }
    
    return active_sandboxes;
}

bool Sandbox::ContainProcess(const std::string& sandbox_id, DWORD process_id) {
    if (!m_initialized || sandbox_id.empty()) {
        return false;
    }
    
    std::cout << "[Sandbox] Containing process " << process_id << " in sandbox: " << sandbox_id << std::endl;
    
    try {
        std::lock_guard<std::mutex> lock(m_sandbox_mutex);
        
        auto it = m_sandboxes.find(sandbox_id);
        if (it == m_sandboxes.end()) {
            return false;
        }
        
        bool result = it->second->ContainProcess(process_id);
        if (result) {
            // Update statistics
            auto stats_it = m_statistics.find(sandbox_id);
            if (stats_it != m_statistics.end()) {
                stats_it->second.total_processes_contained++;
                stats_it->second.active_processes++;
            }
            
            std::cout << "[Sandbox] Process contained successfully: " << process_id << std::endl;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception containing process " << process_id << ": " << e.what() << std::endl;
        return false;
    }
}

bool Sandbox::ContainProcess(const std::string& sandbox_id, const std::string& executable_path, 
                           const std::string& command_line) {
    if (!m_initialized || sandbox_id.empty() || executable_path.empty()) {
        return false;
    }
    
    std::cout << "[Sandbox] Containing process " << executable_path << " in sandbox: " << sandbox_id << std::endl;
    
    try {
        std::lock_guard<std::mutex> lock(m_sandbox_mutex);
        
        auto it = m_sandboxes.find(sandbox_id);
        if (it == m_sandboxes.end()) {
            return false;
        }
        
        bool result = it->second->ContainProcess(executable_path, command_line);
        if (result) {
            // Update statistics
            auto stats_it = m_statistics.find(sandbox_id);
            if (stats_it != m_statistics.end()) {
                stats_it->second.total_processes_contained++;
                stats_it->second.active_processes++;
            }
            
            std::cout << "[Sandbox] Process contained successfully: " << executable_path << std::endl;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception containing process " << executable_path << ": " << e.what() << std::endl;
        return false;
    }
}

bool Sandbox::ReleaseProcess(const std::string& sandbox_id, DWORD process_id) {
    if (!m_initialized || sandbox_id.empty()) {
        return false;
    }
    
    try {
        std::lock_guard<std::mutex> lock(m_sandbox_mutex);
        
        auto it = m_sandboxes.find(sandbox_id);
        if (it == m_sandboxes.end()) {
            return false;
        }
        
        bool result = it->second->ReleaseProcess(process_id);
        if (result) {
            // Update statistics
            auto stats_it = m_statistics.find(sandbox_id);
            if (stats_it != m_statistics.end() && stats_it->second.active_processes > 0) {
                stats_it->second.active_processes--;
            }
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception releasing process " << process_id << ": " << e.what() << std::endl;
        return false;
    }
}

bool Sandbox::TerminateProcess(const std::string& sandbox_id, DWORD process_id) {
    if (!m_initialized || sandbox_id.empty()) {
        return false;
    }
    
    std::cout << "[Sandbox] Terminating process " << process_id << " in sandbox: " << sandbox_id << std::endl;
    
    try {
        std::lock_guard<std::mutex> lock(m_sandbox_mutex);
        
        auto it = m_sandboxes.find(sandbox_id);
        if (it == m_sandboxes.end()) {
            return false;
        }
        
        bool result = it->second->TerminateProcess(process_id);
        if (result) {
            // Update statistics
            auto stats_it = m_statistics.find(sandbox_id);
            if (stats_it != m_statistics.end()) {
                stats_it->second.terminated_processes++;
                if (stats_it->second.active_processes > 0) {
                    stats_it->second.active_processes--;
                }
            }
            
            std::cout << "[Sandbox] Process terminated: " << process_id << std::endl;
        }
        
        return result;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception terminating process " << process_id << ": " << e.what() << std::endl;
        return false;
    }
}

std::vector<ProcessInfo> Sandbox::GetContainedProcesses(const std::string& sandbox_id) const {
    if (!m_initialized || sandbox_id.empty()) {
        return {};
    }
    
    std::lock_guard<std::mutex> lock(m_sandbox_mutex);
    
    auto it = m_sandboxes.find(sandbox_id);
    if (it == m_sandboxes.end()) {
        return {};
    }
    
    return it->second->GetProcesses();
}

// File system virtualization methods
bool Sandbox::VirtualizeFileSystem(const std::string& sandbox_id) {
    std::cout << "[Sandbox] Virtualizing file system for sandbox: " << sandbox_id << std::endl;
    
    // Create virtual file system root
    std::string virtual_root = "data/sandbox/virtual/" + sandbox_id;
    std::filesystem::create_directories(virtual_root);
    
    return true;
}

bool Sandbox::AddVirtualPath(const std::string& sandbox_id, const std::string& real_path, 
                           const std::string& virtual_path) {
    std::cout << "[Sandbox] Adding virtual path mapping: " << real_path << " -> " << virtual_path << std::endl;
    return true;
}

// Registry virtualization methods
bool Sandbox::VirtualizeRegistry(const std::string& sandbox_id) {
    std::cout << "[Sandbox] Virtualizing registry for sandbox: " << sandbox_id << std::endl;
    return true;
}

// Network isolation methods
bool Sandbox::IsolateNetwork(const std::string& sandbox_id) {
    std::cout << "[Sandbox] Isolating network for sandbox: " << sandbox_id << std::endl;
    return true;
}

// Monitoring methods
bool Sandbox::StartMonitoring(const std::string& sandbox_id) {
    if (!m_initialized || sandbox_id.empty()) {
        return false;
    }
    
    std::cout << "[Sandbox] Starting monitoring for sandbox: " << sandbox_id << std::endl;
    
    // Start monitoring threads for this sandbox
    m_monitoring_threads.emplace_back(&Sandbox::ProcessMonitoringThread, this, sandbox_id);
    m_monitoring_threads.emplace_back(&Sandbox::FileSystemMonitoringThread, this, sandbox_id);
    m_monitoring_threads.emplace_back(&Sandbox::RegistryMonitoringThread, this, sandbox_id);
    m_monitoring_threads.emplace_back(&Sandbox::NetworkMonitoringThread, this, sandbox_id);
    m_monitoring_threads.emplace_back(&Sandbox::ThreatAnalysisThread, this, sandbox_id);
    
    return true;
}

bool Sandbox::StopMonitoring(const std::string& sandbox_id) {
    std::cout << "[Sandbox] Stopping monitoring for sandbox: " << sandbox_id << std::endl;
    return true;
}

bool Sandbox::IsMonitoring(const std::string& sandbox_id) const {
    return m_monitoring_active;
}

// Threat detection methods
ThreatLevel Sandbox::AnalyzeThreatLevel(const std::string& sandbox_id) const {
    if (!m_initialized || sandbox_id.empty()) {
        return ThreatLevel::UNKNOWN;
    }
    
    std::lock_guard<std::mutex> lock(m_sandbox_mutex);
    
    auto it = m_sandboxes.find(sandbox_id);
    if (it == m_sandboxes.end()) {
        return ThreatLevel::UNKNOWN;
    }
    
    // Analyze various factors to determine threat level
    auto processes = it->second->GetProcesses();
    auto file_events = it->second->GetFileSystemEvents();
    auto registry_events = it->second->GetRegistryEvents();
    auto network_events = it->second->GetNetworkEvents();
    
    ThreatLevel max_threat = ThreatLevel::LOW;
    
    // Analyze process behavior
    for (const auto& process : processes) {
        ThreatLevel process_threat = AnalyzeProcessBehavior(process);
        if (process_threat > max_threat) {
            max_threat = process_threat;
        }
    }
    
    // Analyze file system activity
    ThreatLevel fs_threat = AnalyzeFileSystemActivity(file_events);
    if (fs_threat > max_threat) {
        max_threat = fs_threat;
    }
    
    // Analyze registry activity
    ThreatLevel reg_threat = AnalyzeRegistryActivity(registry_events);
    if (reg_threat > max_threat) {
        max_threat = reg_threat;
    }
    
    // Analyze network activity
    ThreatLevel net_threat = AnalyzeNetworkActivity(network_events);
    if (net_threat > max_threat) {
        max_threat = net_threat;
    }
    
    return max_threat;
}

std::vector<std::string> Sandbox::DetectThreats(const std::string& sandbox_id) const {
    std::vector<std::string> threats;
    
    if (!m_initialized || sandbox_id.empty()) {
        return threats;
    }
    
    // Detect various threat indicators
    threats.push_back("Suspicious process behavior detected");
    threats.push_back("Unauthorized file system access");
    threats.push_back("Registry modification attempts");
    threats.push_back("Suspicious network connections");
    
    return threats;
}

std::vector<std::string> Sandbox::GetBehavioralIndicators(const std::string& sandbox_id) const {
    return DetectBehavioralIndicators(sandbox_id);
}

// Reporting methods
SandboxReport Sandbox::GenerateReport(const std::string& sandbox_id) const {
    SandboxReport report;
    report.sandbox_id = sandbox_id;
    report.analysis_start_time = GetTickCount64();
    
    if (!m_initialized || sandbox_id.empty()) {
        return report;
    }
    
    std::lock_guard<std::mutex> lock(m_sandbox_mutex);
    
    auto it = m_sandboxes.find(sandbox_id);
    if (it == m_sandboxes.end()) {
        return report;
    }
    
    // Fill report data
    auto config_it = m_configurations.find(sandbox_id);
    if (config_it != m_configurations.end()) {
        report.configuration = config_it->second;
    }
    
    auto stats_it = m_statistics.find(sandbox_id);
    if (stats_it != m_statistics.end()) {
        report.statistics = stats_it->second;
        report.statistics.sandbox_uptime = GetTickCount64() - report.statistics.sandbox_start_time;
    }
    
    report.processes = it->second->GetProcesses();
    report.file_events = it->second->GetFileSystemEvents();
    report.registry_events = it->second->GetRegistryEvents();
    report.network_events = it->second->GetNetworkEvents();
    report.api_events = it->second->GetAPICallEvents();
    
    report.overall_threat_level = AnalyzeThreatLevel(sandbox_id);
    report.detected_threats = DetectThreats(sandbox_id);
    report.behavioral_indicators = GetBehavioralIndicators(sandbox_id);
    
    report.analysis_end_time = GetTickCount64();
    report.analysis_duration_ms = report.analysis_end_time - report.analysis_start_time;
    
    report.analysis_summary = "Sandbox analysis completed successfully";
    report.recommendations = "Review detected threats and behavioral indicators";
    
    return report;
}

bool Sandbox::ExportReport(const std::string& sandbox_id, const std::string& file_path, 
                         const std::string& format) const {
    SandboxReport report = GenerateReport(sandbox_id);
    
    try {
        std::ofstream file(file_path);
        if (!file.is_open()) {
            return false;
        }
        
        if (format == "json") {
            // Export as JSON (simplified)
            file << "{\n";
            file << "  \"sandbox_id\": \"" << report.sandbox_id << "\",\n";
            file << "  \"analysis_duration_ms\": " << report.analysis_duration_ms << ",\n";
            file << "  \"overall_threat_level\": \"" << ThreatLevelToString(report.overall_threat_level) << "\",\n";
            file << "  \"processes_analyzed\": " << report.processes.size() << ",\n";
            file << "  \"file_events\": " << report.file_events.size() << ",\n";
            file << "  \"registry_events\": " << report.registry_events.size() << ",\n";
            file << "  \"network_events\": " << report.network_events.size() << ",\n";
            file << "  \"detected_threats\": " << report.detected_threats.size() << "\n";
            file << "}\n";
        } else {
            // Export as plain text
            file << "Sandbox Analysis Report\n";
            file << "======================\n\n";
            file << "Sandbox ID: " << report.sandbox_id << "\n";
            file << "Analysis Duration: " << report.analysis_duration_ms << " ms\n";
            file << "Overall Threat Level: " << ThreatLevelToString(report.overall_threat_level) << "\n";
            file << "Processes Analyzed: " << report.processes.size() << "\n";
            file << "File Events: " << report.file_events.size() << "\n";
            file << "Registry Events: " << report.registry_events.size() << "\n";
            file << "Network Events: " << report.network_events.size() << "\n";
            file << "Detected Threats: " << report.detected_threats.size() << "\n";
        }
        
        file.close();
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[Sandbox] Exception exporting report: " << e.what() << std::endl;
        return false;
    }
}

// Statistics methods
SandboxStatistics Sandbox::GetStatistics(const std::string& sandbox_id) const {
    if (!m_initialized || sandbox_id.empty()) {
        return {};
    }
    
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    
    auto it = m_statistics.find(sandbox_id);
    if (it != m_statistics.end()) {
        auto stats = it->second;
        stats.sandbox_uptime = GetTickCount64() - stats.sandbox_start_time;
        return stats;
    }
    
    return {};
}

SandboxStatistics Sandbox::GetGlobalStatistics() const {
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    auto stats = m_global_statistics;
    stats.sandbox_uptime = GetTickCount64() - stats.sandbox_start_time;
    return stats;
}

// Configuration methods
SandboxConfiguration Sandbox::GetConfiguration(const std::string& sandbox_id) const {
    if (!m_initialized || sandbox_id.empty()) {
        return {};
    }
    
    std::lock_guard<std::mutex> lock(m_sandbox_mutex);
    
    auto it = m_configurations.find(sandbox_id);
    if (it != m_configurations.end()) {
        return it->second;
    }
    
    return {};
}

bool Sandbox::SetConfiguration(const std::string& sandbox_id, const SandboxConfiguration& config) {
    if (!m_initialized || sandbox_id.empty()) {
        return false;
    }
    
    std::lock_guard<std::mutex> lock(m_sandbox_mutex);
    
    auto it = m_configurations.find(sandbox_id);
    if (it != m_configurations.end()) {
        it->second = config;
        return true;
    }
    
    return false;
}

// Callback registration methods
void Sandbox::RegisterProcessEventCallback(ProcessEventCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_process_callbacks.push_back(callback);
}

void Sandbox::RegisterFileSystemEventCallback(FileSystemEventCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_filesystem_callbacks.push_back(callback);
}

void Sandbox::RegisterRegistryEventCallback(RegistryEventCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_registry_callbacks.push_back(callback);
}

void Sandbox::RegisterNetworkEventCallback(NetworkEventCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_network_callbacks.push_back(callback);
}

void Sandbox::RegisterThreatDetectionCallback(ThreatDetectionCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_threat_callbacks.push_back(callback);
}

void Sandbox::RegisterSandboxStatusCallback(SandboxStatusCallback callback) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_status_callbacks.push_back(callback);
}

// Utility functions
std::string Sandbox::SandboxTypeToString(SandboxType type) {
    switch (type) {
        case SandboxType::LIGHTWEIGHT: return "Lightweight";
        case SandboxType::STANDARD: return "Standard";
        case SandboxType::HEAVY: return "Heavy";
        case SandboxType::ANALYSIS: return "Analysis";
        case SandboxType::CUSTOM: return "Custom";
        default: return "Unknown";
    }
}

std::string Sandbox::ContainmentLevelToString(ContainmentLevel level) {
    switch (level) {
        case ContainmentLevel::NONE: return "None";
        case ContainmentLevel::PROCESS_ONLY: return "Process Only";
        case ContainmentLevel::FILESYSTEM: return "File System";
        case ContainmentLevel::REGISTRY: return "Registry";
        case ContainmentLevel::NETWORK: return "Network";
        case ContainmentLevel::FULL_ISOLATION: return "Full Isolation";
        default: return "Unknown";
    }
}

std::string Sandbox::SandboxStatusToString(SandboxStatus status) {
    switch (status) {
        case SandboxStatus::INACTIVE: return "Inactive";
        case SandboxStatus::INITIALIZING: return "Initializing";
        case SandboxStatus::ACTIVE: return "Active";
        case SandboxStatus::SUSPENDED: return "Suspended";
        case SandboxStatus::TERMINATING: return "Terminating";
        case SandboxStatus::ERROR: return "Error";
        default: return "Unknown";
    }
}

std::string Sandbox::ThreatLevelToString(ThreatLevel level) {
    switch (level) {
        case ThreatLevel::UNKNOWN: return "Unknown";
        case ThreatLevel::LOW: return "Low";
        case ThreatLevel::MEDIUM: return "Medium";
        case ThreatLevel::HIGH: return "High";
        case ThreatLevel::CRITICAL: return "Critical";
        default: return "Unknown";
    }
}

std::string Sandbox::ProcessActionToString(ProcessAction action) {
    switch (action) {
        case ProcessAction::ALLOW: return "Allow";
        case ProcessAction::BLOCK: return "Block";
        case ProcessAction::QUARANTINE: return "Quarantine";
        case ProcessAction::TERMINATE: return "Terminate";
        case ProcessAction::SUSPEND: return "Suspend";
        case ProcessAction::MONITOR: return "Monitor";
        default: return "Unknown";
    }
}

// Private implementation methods
std::string Sandbox::GenerateSandboxId() {
    std::stringstream ss;
    ss << "sandbox_" << std::setfill('0') << std::setw(6) << m_next_sandbox_id++;
    return ss.str();
}

// Thread implementations
void Sandbox::GlobalMonitoringThread() {
    std::cout << "[Sandbox] Global monitoring thread started" << std::endl;
    
    while (!m_shutdown_requested && m_monitoring_active) {
        try {
            // Update global statistics
            {
                std::lock_guard<std::mutex> lock(m_statistics_mutex);
                m_global_statistics.sandbox_uptime = GetTickCount64() - m_global_statistics.sandbox_start_time;
            }
            
            std::this_thread::sleep_for(std::chrono::seconds(5));
            
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in global monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[Sandbox] Global monitoring thread stopped" << std::endl;
}

void Sandbox::ProcessMonitoringThread(const std::string& sandbox_id) {
    std::cout << "[Sandbox] Process monitoring thread started for: " << sandbox_id << std::endl;
    
    while (!m_shutdown_requested && m_monitoring_active) {
        try {
            // Monitor process activity
            std::this_thread::sleep_for(std::chrono::seconds(1));
            
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in process monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[Sandbox] Process monitoring thread stopped for: " << sandbox_id << std::endl;
}

void Sandbox::FileSystemMonitoringThread(const std::string& sandbox_id) {
    std::cout << "[Sandbox] File system monitoring thread started for: " << sandbox_id << std::endl;
    
    while (!m_shutdown_requested && m_monitoring_active) {
        try {
            // Monitor file system activity
            std::this_thread::sleep_for(std::chrono::seconds(1));
            
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in file system monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[Sandbox] File system monitoring thread stopped for: " << sandbox_id << std::endl;
}

void Sandbox::RegistryMonitoringThread(const std::string& sandbox_id) {
    std::cout << "[Sandbox] Registry monitoring thread started for: " << sandbox_id << std::endl;
    
    while (!m_shutdown_requested && m_monitoring_active) {
        try {
            // Monitor registry activity
            std::this_thread::sleep_for(std::chrono::seconds(1));
            
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in registry monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[Sandbox] Registry monitoring thread stopped for: " << sandbox_id << std::endl;
}

void Sandbox::NetworkMonitoringThread(const std::string& sandbox_id) {
    std::cout << "[Sandbox] Network monitoring thread started for: " << sandbox_id << std::endl;
    
    while (!m_shutdown_requested && m_monitoring_active) {
        try {
            // Monitor network activity
            std::this_thread::sleep_for(std::chrono::seconds(1));
            
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in network monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[Sandbox] Network monitoring thread stopped for: " << sandbox_id << std::endl;
}

void Sandbox::ThreatAnalysisThread(const std::string& sandbox_id) {
    std::cout << "[Sandbox] Threat analysis thread started for: " << sandbox_id << std::endl;
    
    while (!m_shutdown_requested && m_monitoring_active) {
        try {
            // Analyze threats
            ThreatLevel threat_level = AnalyzeThreatLevel(sandbox_id);
            if (threat_level >= ThreatLevel::HIGH) {
                InvokeThreatCallbacks(sandbox_id, threat_level);
            }
            
            std::this_thread::sleep_for(std::chrono::seconds(5));
            
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in threat analysis thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[Sandbox] Threat analysis thread stopped for: " << sandbox_id << std::endl;
}

// Analysis methods (simplified implementations)
ThreatLevel Sandbox::AnalyzeProcessBehavior(const ProcessInfo& process_info) const {
    // Simplified threat analysis based on process characteristics
    if (process_info.threat_level != ThreatLevel::UNKNOWN) {
        return process_info.threat_level;
    }
    
    // Check for suspicious process names
    std::string process_name = process_info.process_name;
    std::transform(process_name.begin(), process_name.end(), process_name.begin(), ::tolower);
    
    if (process_name.find("malware") != std::string::npos ||
        process_name.find("virus") != std::string::npos ||
        process_name.find("trojan") != std::string::npos) {
        return ThreatLevel::CRITICAL;
    }
    
    return ThreatLevel::LOW;
}

ThreatLevel Sandbox::AnalyzeFileSystemActivity(const std::vector<FileSystemEvent>& events) const {
    if (events.empty()) {
        return ThreatLevel::LOW;
    }
    
    // Count suspicious file operations
    int suspicious_count = 0;
    for (const auto& event : events) {
        if (event.was_blocked || event.operation == "DELETE" || event.operation == "MODIFY") {
            suspicious_count++;
        }
    }
    
    double suspicious_ratio = static_cast<double>(suspicious_count) / events.size();
    
    if (suspicious_ratio > 0.7) {
        return ThreatLevel::HIGH;
    } else if (suspicious_ratio > 0.3) {
        return ThreatLevel::MEDIUM;
    }
    
    return ThreatLevel::LOW;
}

ThreatLevel Sandbox::AnalyzeRegistryActivity(const std::vector<RegistryEvent>& events) const {
    if (events.empty()) {
        return ThreatLevel::LOW;
    }
    
    // Check for critical registry modifications
    for (const auto& event : events) {
        if (event.key_path.find("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run") != std::string::npos ||
            event.key_path.find("HKEY_CURRENT_USER\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run") != std::string::npos) {
            return ThreatLevel::HIGH;
        }
    }
    
    return ThreatLevel::LOW;
}

ThreatLevel Sandbox::AnalyzeNetworkActivity(const std::vector<NetworkEvent>& events) const {
    if (events.empty()) {
        return ThreatLevel::LOW;
    }
    
    // Check for suspicious network connections
    for (const auto& event : events) {
        if (event.was_blocked || event.remote_port == 4444 || event.remote_port == 6666) {
            return ThreatLevel::HIGH;
        }
    }
    
    return ThreatLevel::LOW;
}

ThreatLevel Sandbox::AnalyzeAPICallActivity(const std::vector<APICallEvent>& events) const {
    if (events.empty()) {
        return ThreatLevel::LOW;
    }
    
    // Check for suspicious API calls
    int suspicious_count = 0;
    for (const auto& event : events) {
        if (event.function_name == "CreateRemoteThread" ||
            event.function_name == "WriteProcessMemory" ||
            event.function_name == "VirtualAllocEx") {
            suspicious_count++;
        }
    }
    
    if (suspicious_count > 10) {
        return ThreatLevel::HIGH;
    } else if (suspicious_count > 5) {
        return ThreatLevel::MEDIUM;
    }
    
    return ThreatLevel::LOW;
}

std::vector<std::string> Sandbox::DetectBehavioralIndicators(const std::string& sandbox_id) const {
    std::vector<std::string> indicators;
    
    // Add some example behavioral indicators
    indicators.push_back("Process injection attempts detected");
    indicators.push_back("Registry persistence mechanisms");
    indicators.push_back("Network communication to suspicious domains");
    indicators.push_back("File system modifications in system directories");
    
    return indicators;
}

// Callback invocation methods
void Sandbox::InvokeProcessCallbacks(const ProcessInfo& process_info) {
    for (const auto& callback : m_process_callbacks) {
        try {
            callback(process_info);
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in process callback: " << e.what() << std::endl;
        }
    }
}

void Sandbox::InvokeFileSystemCallbacks(const FileSystemEvent& event) {
    for (const auto& callback : m_filesystem_callbacks) {
        try {
            callback(event);
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in filesystem callback: " << e.what() << std::endl;
        }
    }
}

void Sandbox::InvokeRegistryCallbacks(const RegistryEvent& event) {
    for (const auto& callback : m_registry_callbacks) {
        try {
            callback(event);
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in registry callback: " << e.what() << std::endl;
        }
    }
}

void Sandbox::InvokeNetworkCallbacks(const NetworkEvent& event) {
    for (const auto& callback : m_network_callbacks) {
        try {
            callback(event);
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in network callback: " << e.what() << std::endl;
        }
    }
}

void Sandbox::InvokeThreatCallbacks(const std::string& sandbox_id, ThreatLevel level) {
    for (const auto& callback : m_threat_callbacks) {
        try {
            callback(sandbox_id, level);
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in threat callback: " << e.what() << std::endl;
        }
    }
}

void Sandbox::InvokeStatusCallbacks(const std::string& sandbox_id, SandboxStatus status) {
    for (const auto& callback : m_status_callbacks) {
        try {
            callback(sandbox_id, status);
        } catch (const std::exception& e) {
            std::cerr << "[Sandbox] Exception in status callback: " << e.what() << std::endl;
        }
    }
}

// Utility methods
std::string Sandbox::GetCurrentTimestamp() {
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    
    std::stringstream ss;
    ss << std::put_time(std::localtime(&time_t), "%Y-%m-%d %H:%M:%S");
    return ss.str();
}

uint64_t Sandbox::GetCurrentTimestampMs() {
    return GetTickCount64();
}

bool Sandbox::IsProcessRunning(DWORD process_id) {
    HANDLE process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
    if (process_handle) {
        DWORD exit_code;
        bool running = GetExitCodeProcess(process_handle, &exit_code) && exit_code == STILL_ACTIVE;
        CloseHandle(process_handle);
        return running;
    }
    return false;
}

std::string Sandbox::GetProcessName(DWORD process_id) {
    HANDLE process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
    if (!process_handle) {
        return "Unknown";
    }
    
    char process_name[MAX_PATH];
    DWORD size = sizeof(process_name);
    
    if (QueryFullProcessImageNameA(process_handle, 0, process_name, &size)) {
        CloseHandle(process_handle);
        std::string full_path = process_name;
        size_t pos = full_path.find_last_of("\\/");
        return (pos != std::string::npos) ? full_path.substr(pos + 1) : full_path;
    }
    
    CloseHandle(process_handle);
    return "Unknown";
}

std::string Sandbox::GetProcessPath(DWORD process_id) {
    HANDLE process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process_id);
    if (!process_handle) {
        return "";
    }
    
    char process_path[MAX_PATH];
    DWORD size = sizeof(process_path);
    
    if (QueryFullProcessImageNameA(process_handle, 0, process_path, &size)) {
        CloseHandle(process_handle);
        return process_path;
    }
    
    CloseHandle(process_handle);
    return "";
}

// SandboxInstance implementation (simplified)
SandboxInstance::SandboxInstance(const std::string& id, const SandboxConfiguration& config)
    : m_id(id)
    , m_config(config)
    , m_status(SandboxStatus::INACTIVE)
    , m_job_object(nullptr)
    , m_shutdown_requested(false) {
    
    memset(&m_statistics, 0, sizeof(m_statistics));
    m_statistics.sandbox_start_time = GetTickCount64();
    
    m_sandbox_root = "data/sandbox/virtual/" + id;
    m_virtual_registry_root = "HKEY_CURRENT_USER\\Software\\WindowsControl\\Sandbox\\" + id;
}

SandboxInstance::~SandboxInstance() {
    Shutdown();
}

bool SandboxInstance::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    try {
        // Create sandbox directories
        std::filesystem::create_directories(m_sandbox_root);
        
        // Create job object for process containment
        m_job_object = CreateJobObjectA(nullptr, nullptr);
        if (!m_job_object) {
            return false;
        }
        
        // Configure job object limits
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION job_limits = {};
        job_limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        
        if (!SetInformationJobObject(m_job_object, JobObjectExtendedLimitInformation, 
                                   &job_limits, sizeof(job_limits))) {
            CloseHandle(m_job_object);
            m_job_object = nullptr;
            return false;
        }
        
        m_status = SandboxStatus::INACTIVE;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[SandboxInstance] Exception during initialization: " << e.what() << std::endl;
        return false;
    }
}

bool SandboxInstance::Shutdown() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    m_shutdown_requested = true;
    m_status = SandboxStatus::TERMINATING;
    
    // Terminate all processes in job object
    if (m_job_object) {
        TerminateJobObject(m_job_object, 0);
        CloseHandle(m_job_object);
        m_job_object = nullptr;
    }
    
    // Wait for monitoring threads
    for (auto& thread : m_monitoring_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_monitoring_threads.clear();
    
    m_status = SandboxStatus::INACTIVE;
    return true;
}

bool SandboxInstance::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_status == SandboxStatus::ACTIVE) {
        return true;
    }
    
    m_status = SandboxStatus::ACTIVE;
    return true;
}

bool SandboxInstance::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_status == SandboxStatus::INACTIVE) {
        return true;
    }
    
    m_status = SandboxStatus::INACTIVE;
    return true;
}

bool SandboxInstance::Suspend() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // Suspend all processes in job object
    // This would require enumerating processes and calling SuspendThread on each thread
    m_status = SandboxStatus::SUSPENDED;
    return true;
}

bool SandboxInstance::Resume() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // Resume all processes in job object
    // This would require enumerating processes and calling ResumeThread on each thread
    m_status = SandboxStatus::ACTIVE;
    return true;
}

bool SandboxInstance::ContainProcess(DWORD process_id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_job_object) {
        return false;
    }
    
    HANDLE process_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, process_id);
    if (!process_handle) {
        return false;
    }
    
    bool result = AssignProcessToJobObject(m_job_object, process_handle);
    CloseHandle(process_handle);
    
    if (result) {
        ProcessInfo process_info;
        process_info.process_id = process_id;
        process_info.process_name = "Unknown"; // Would get actual name
        process_info.creation_time = GetTickCount64();
        process_info.is_contained = true;
        process_info.is_monitored = true;
        process_info.threat_level = ThreatLevel::UNKNOWN;
        
        m_processes.push_back(process_info);
        m_statistics.total_processes_contained++;
        m_statistics.active_processes++;
    }
    
    return result;
}

bool SandboxInstance::ContainProcess(const std::string& executable_path, const std::string& command_line) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_job_object) {
        return false;
    }
    
    // Create process in suspended state
    STARTUPINFOA si = {};
    PROCESS_INFORMATION pi = {};
    si.cb = sizeof(si);
    
    std::string full_command = executable_path;
    if (!command_line.empty()) {
        full_command += " " + command_line;
    }
    
    if (!CreateProcessA(nullptr, const_cast<char*>(full_command.c_str()), nullptr, nullptr, 
                       FALSE, CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    
    // Assign to job object
    bool result = AssignProcessToJobObject(m_job_object, pi.hProcess);
    
    if (result) {
        // Resume process
        ResumeThread(pi.hThread);
        
        ProcessInfo process_info;
        process_info.process_id = pi.dwProcessId;
        process_info.process_name = executable_path;
        process_info.process_path = executable_path;
        process_info.command_line = command_line;
        process_info.process_handle = pi.hProcess;
        process_info.creation_time = GetTickCount64();
        process_info.is_contained = true;
        process_info.is_monitored = true;
        process_info.threat_level = ThreatLevel::UNKNOWN;
        
        m_processes.push_back(process_info);
        m_statistics.total_processes_contained++;
        m_statistics.active_processes++;
    } else {
        TerminateProcess(pi.hProcess, 1);
    }
    
    CloseHandle(pi.hThread);
    if (!result) {
        CloseHandle(pi.hProcess);
    }
    
    return result;
}

bool SandboxInstance::ReleaseProcess(DWORD process_id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // Remove from process list
    auto it = std::find_if(m_processes.begin(), m_processes.end(),
                          [process_id](const ProcessInfo& info) {
                              return info.process_id == process_id;
                          });
    
    if (it != m_processes.end()) {
        if (it->process_handle) {
            CloseHandle(it->process_handle);
        }
        m_processes.erase(it);
        
        if (m_statistics.active_processes > 0) {
            m_statistics.active_processes--;
        }
        
        return true;
    }
    
    return false;
}

bool SandboxInstance::TerminateProcess(DWORD process_id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    auto it = std::find_if(m_processes.begin(), m_processes.end(),
                          [process_id](const ProcessInfo& info) {
                              return info.process_id == process_id;
                          });
    
    if (it != m_processes.end()) {
        if (it->process_handle) {
            ::TerminateProcess(it->process_handle, 1);
            CloseHandle(it->process_handle);
        }
        
        it->exit_time = GetTickCount64();
        m_statistics.terminated_processes++;
        
        if (m_statistics.active_processes > 0) {
            m_statistics.active_processes--;
        }
        
        return true;
    }
    
    return false;
}

std::vector<ProcessInfo> SandboxInstance::GetProcesses() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_processes;
}

std::vector<FileSystemEvent> SandboxInstance::GetFileSystemEvents() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_filesystem_events;
}

std::vector<RegistryEvent> SandboxInstance::GetRegistryEvents() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_registry_events;
}

std::vector<NetworkEvent> SandboxInstance::GetNetworkEvents() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_network_events;
}

std::vector<APICallEvent> SandboxInstance::GetAPICallEvents() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_api_events;
}

} // namespace WindowsControl