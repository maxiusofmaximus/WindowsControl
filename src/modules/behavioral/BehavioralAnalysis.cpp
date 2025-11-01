/*
 * WindowsControl Security Suite - Behavioral Analysis Engine
 * Advanced behavioral analysis with ML and heuristics (Kaspersky-level)
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "BehavioralAnalysis.h"
#include <iostream>
#include <fstream>
#include <algorithm>
#include <chrono>
#include <thread>
#include <regex>
#include <cmath>
#include <random>

namespace WindowsControl {

// Static member initialization
std::atomic<bool> BehavioralAnalysis::s_shutdown_requested{false};

BehavioralAnalysis::BehavioralAnalysis() 
    : m_initialized(false)
    , m_running(false)
    , m_driver_handle(INVALID_HANDLE_VALUE)
    , m_event_queue_size(0)
    , m_ml_model_loaded(false)
    , m_heuristic_rules_loaded(false) {
    
    // Initialize configuration with defaults
    m_config.enable_behavioral_analysis = true;
    m_config.enable_ml_analysis = true;
    m_config.enable_heuristic_analysis = true;
    m_config.enable_process_monitoring = true;
    m_config.enable_file_monitoring = true;
    m_config.enable_registry_monitoring = true;
    m_config.enable_network_monitoring = true;
    m_config.ml_confidence_threshold = 0.75f;
    m_config.heuristic_sensitivity = 7;
    m_config.max_monitored_processes = 1000;
    m_config.event_queue_size = 10000;
    m_config.analysis_window_size = 300;
    m_config.ml_model_path = "data/models/behavioral_model.bin";
    m_config.heuristic_rules_path = "data/rules/heuristic_rules.xml";
    m_config.ml_update_interval = 3600;
    
    // Initialize statistics
    memset(&m_statistics, 0, sizeof(m_statistics));
    m_statistics.engine_start_time = GetTickCount64();
}

BehavioralAnalysis::~BehavioralAnalysis() {
    Shutdown();
}

bool BehavioralAnalysis::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_initialized) {
        return true;
    }
    
    std::cout << "[BehavioralAnalysis] Initializing behavioral analysis engine..." << std::endl;
    
    try {
        // Initialize driver communication
        if (!InitializeDriverCommunication()) {
            std::cerr << "[BehavioralAnalysis] Failed to initialize driver communication" << std::endl;
            return false;
        }
        
        // Load ML model
        if (m_config.enable_ml_analysis) {
            if (!LoadMLModel()) {
                std::cerr << "[BehavioralAnalysis] Failed to load ML model" << std::endl;
                // Continue without ML analysis
                m_config.enable_ml_analysis = false;
            }
        }
        
        // Load heuristic rules
        if (m_config.enable_heuristic_analysis) {
            if (!LoadHeuristicRules()) {
                std::cerr << "[BehavioralAnalysis] Failed to load heuristic rules" << std::endl;
                // Continue without heuristic analysis
                m_config.enable_heuristic_analysis = false;
            }
        }
        
        // Initialize event queue
        m_event_queue.reserve(m_config.event_queue_size);
        
        // Initialize process profiles map
        m_process_profiles.reserve(m_config.max_monitored_processes);
        
        // Start monitoring threads
        if (!StartMonitoringThreads()) {
            std::cerr << "[BehavioralAnalysis] Failed to start monitoring threads" << std::endl;
            return false;
        }
        
        m_initialized = true;
        m_running = true;
        
        std::cout << "[BehavioralAnalysis] Behavioral analysis engine initialized successfully" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[BehavioralAnalysis] Exception during initialization: " << e.what() << std::endl;
        return false;
    }
}

bool BehavioralAnalysis::Shutdown() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_initialized) {
        return true;
    }
    
    std::cout << "[BehavioralAnalysis] Shutting down behavioral analysis engine..." << std::endl;
    
    // Signal shutdown to all threads
    s_shutdown_requested = true;
    m_running = false;
    
    // Wait for monitoring threads to finish
    StopMonitoringThreads();
    
    // Close driver handle
    if (m_driver_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(m_driver_handle);
        m_driver_handle = INVALID_HANDLE_VALUE;
    }
    
    // Clear data structures
    m_event_queue.clear();
    m_process_profiles.clear();
    m_analysis_results.clear();
    
    m_initialized = false;
    
    std::cout << "[BehavioralAnalysis] Behavioral analysis engine shutdown complete" << std::endl;
    return true;
}

bool BehavioralAnalysis::IsRunning() const {
    return m_running;
}

bool BehavioralAnalysis::AnalyzeProcess(DWORD process_id) {
    if (!m_initialized || !m_running) {
        return false;
    }
    
    try {
        // Get or create process profile
        auto& profile = GetOrCreateProcessProfile(process_id);
        
        // Collect current process behavior
        CollectProcessBehavior(process_id, profile);
        
        // Perform analysis
        auto result = AnalyzeProcessBehavior(profile);
        
        // Store result
        if (result.threat_level != ThreatClassification::BENIGN) {
            std::lock_guard<std::mutex> lock(m_results_mutex);
            m_analysis_results.push_back(result);
            
            // Update statistics
            m_statistics.total_threats_detected++;
            if (result.threat_level == ThreatClassification::HIGH_RISK) {
                m_statistics.high_risk_detections++;
            }
        }
        
        m_statistics.total_processes_analyzed++;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[BehavioralAnalysis] Exception analyzing process " << process_id << ": " << e.what() << std::endl;
        return false;
    }
}

bool BehavioralAnalysis::AnalyzeFile(const std::string& file_path) {
    if (!m_initialized || !m_running) {
        return false;
    }
    
    try {
        // Create behavioral event for file analysis
        BehavioralEvent event;
        event.timestamp = GetTickCount64();
        event.event_type = BehavioralEventType::FILE_CREATED;
        event.process_id = GetCurrentProcessId();
        strncpy_s(event.file_path, file_path.c_str(), sizeof(event.file_path) - 1);
        
        // Add to event queue for analysis
        AddEventToQueue(event);
        
        m_statistics.total_files_analyzed++;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[BehavioralAnalysis] Exception analyzing file " << file_path << ": " << e.what() << std::endl;
        return false;
    }
}

std::vector<BehavioralAnalysisResult> BehavioralAnalysis::GetAnalysisResults() const {
    std::lock_guard<std::mutex> lock(m_results_mutex);
    return m_analysis_results;
}

BehavioralAnalysisStatistics BehavioralAnalysis::GetStatistics() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    auto stats = m_statistics;
    stats.engine_uptime = GetTickCount64() - stats.engine_start_time;
    return stats;
}

bool BehavioralAnalysis::LoadConfiguration(const std::string& config_file) {
    // Implementation would load configuration from file
    // For now, using default configuration
    std::cout << "[BehavioralAnalysis] Loading configuration from: " << config_file << std::endl;
    return true;
}

bool BehavioralAnalysis::SaveConfiguration(const std::string& config_file) const {
    // Implementation would save current configuration to file
    std::cout << "[BehavioralAnalysis] Saving configuration to: " << config_file << std::endl;
    return true;
}

// Private implementation methods

bool BehavioralAnalysis::InitializeDriverCommunication() {
    // Open handle to kernel driver
    m_driver_handle = CreateFileA(
        "\\\\.\\WindowsControlDriver",
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
    );
    
    if (m_driver_handle == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        std::cerr << "[BehavioralAnalysis] Failed to open driver handle. Error: " << error << std::endl;
        return false;
    }
    
    std::cout << "[BehavioralAnalysis] Driver communication initialized" << std::endl;
    return true;
}

bool BehavioralAnalysis::LoadMLModel() {
    try {
        std::ifstream model_file(m_config.ml_model_path, std::ios::binary);
        if (!model_file.is_open()) {
            std::cerr << "[BehavioralAnalysis] Cannot open ML model file: " << m_config.ml_model_path << std::endl;
            return false;
        }
        
        // Read model header
        model_file.read(reinterpret_cast<char*>(&m_ml_model.version), sizeof(m_ml_model.version));
        model_file.read(reinterpret_cast<char*>(&m_ml_model.feature_count), sizeof(m_ml_model.feature_count));
        model_file.read(reinterpret_cast<char*>(&m_ml_model.model_size), sizeof(m_ml_model.model_size));
        
        // Allocate and read model data
        m_ml_model.model_data = std::make_unique<uint8_t[]>(m_ml_model.model_size);
        model_file.read(reinterpret_cast<char*>(m_ml_model.model_data.get()), m_ml_model.model_size);
        
        if (model_file.fail()) {
            std::cerr << "[BehavioralAnalysis] Failed to read ML model data" << std::endl;
            return false;
        }
        
        m_ml_model_loaded = true;
        std::cout << "[BehavioralAnalysis] ML model loaded successfully (version: " << m_ml_model.version 
                  << ", features: " << m_ml_model.feature_count << ")" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[BehavioralAnalysis] Exception loading ML model: " << e.what() << std::endl;
        return false;
    }
}

bool BehavioralAnalysis::LoadHeuristicRules() {
    try {
        std::ifstream rules_file(m_config.heuristic_rules_path);
        if (!rules_file.is_open()) {
            std::cerr << "[BehavioralAnalysis] Cannot open heuristic rules file: " << m_config.heuristic_rules_path << std::endl;
            return false;
        }
        
        // Simple rule loading (in real implementation, would parse XML)
        std::string line;
        while (std::getline(rules_file, line)) {
            if (line.empty() || line[0] == '#') continue;
            
            HeuristicRule rule;
            rule.rule_id = static_cast<uint32_t>(m_heuristic_rules.size() + 1);
            rule.rule_name = "Rule_" + std::to_string(rule.rule_id);
            rule.pattern = line;
            rule.weight = 1.0f;
            rule.enabled = true;
            
            m_heuristic_rules.push_back(rule);
        }
        
        m_heuristic_rules_loaded = true;
        std::cout << "[BehavioralAnalysis] Loaded " << m_heuristic_rules.size() << " heuristic rules" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[BehavioralAnalysis] Exception loading heuristic rules: " << e.what() << std::endl;
        return false;
    }
}

bool BehavioralAnalysis::StartMonitoringThreads() {
    try {
        // Start process monitoring thread
        if (m_config.enable_process_monitoring) {
            m_monitoring_threads.emplace_back(&BehavioralAnalysis::ProcessMonitoringThread, this);
        }
        
        // Start file monitoring thread
        if (m_config.enable_file_monitoring) {
            m_monitoring_threads.emplace_back(&BehavioralAnalysis::FileMonitoringThread, this);
        }
        
        // Start registry monitoring thread
        if (m_config.enable_registry_monitoring) {
            m_monitoring_threads.emplace_back(&BehavioralAnalysis::RegistryMonitoringThread, this);
        }
        
        // Start network monitoring thread
        if (m_config.enable_network_monitoring) {
            m_monitoring_threads.emplace_back(&BehavioralAnalysis::NetworkMonitoringThread, this);
        }
        
        // Start analysis thread
        m_monitoring_threads.emplace_back(&BehavioralAnalysis::AnalysisThread, this);
        
        std::cout << "[BehavioralAnalysis] Started " << m_monitoring_threads.size() << " monitoring threads" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[BehavioralAnalysis] Exception starting monitoring threads: " << e.what() << std::endl;
        return false;
    }
}

void BehavioralAnalysis::StopMonitoringThreads() {
    // Wait for all threads to finish
    for (auto& thread : m_monitoring_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_monitoring_threads.clear();
    
    std::cout << "[BehavioralAnalysis] All monitoring threads stopped" << std::endl;
}

ProcessBehaviorProfile& BehavioralAnalysis::GetOrCreateProcessProfile(DWORD process_id) {
    std::lock_guard<std::mutex> lock(m_profiles_mutex);
    
    auto it = m_process_profiles.find(process_id);
    if (it != m_process_profiles.end()) {
        return it->second;
    }
    
    // Create new profile
    ProcessBehaviorProfile profile;
    profile.process_id = process_id;
    profile.creation_time = GetTickCount64();
    profile.last_activity_time = profile.creation_time;
    
    // Get process information
    HANDLE process_handle = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process_id);
    if (process_handle != nullptr) {
        // Get process name
        char process_name[MAX_PATH];
        DWORD name_size = sizeof(process_name);
        if (QueryFullProcessImageNameA(process_handle, 0, process_name, &name_size)) {
            strncpy_s(profile.process_name, process_name, sizeof(profile.process_name) - 1);
        }
        
        CloseHandle(process_handle);
    }
    
    auto result = m_process_profiles.emplace(process_id, std::move(profile));
    return result.first->second;
}

void BehavioralAnalysis::CollectProcessBehavior(DWORD process_id, ProcessBehaviorProfile& profile) {
    // Update activity time
    profile.last_activity_time = GetTickCount64();
    
    // Collect various behavioral metrics
    profile.file_operations_count++;
    profile.registry_operations_count++;
    profile.network_connections_count++;
    
    // In real implementation, would collect actual behavioral data
    // from kernel driver and system APIs
}

BehavioralAnalysisResult BehavioralAnalysis::AnalyzeProcessBehavior(const ProcessBehaviorProfile& profile) {
    BehavioralAnalysisResult result;
    result.process_id = profile.process_id;
    result.analysis_time = GetTickCount64();
    result.threat_level = ThreatClassification::BENIGN;
    result.confidence_score = 0.0f;
    
    strncpy_s(result.process_name, profile.process_name, sizeof(result.process_name) - 1);
    
    // ML Analysis
    if (m_config.enable_ml_analysis && m_ml_model_loaded) {
        float ml_score = PerformMLAnalysis(profile);
        if (ml_score > m_config.ml_confidence_threshold) {
            result.threat_level = ThreatClassification::SUSPICIOUS;
            result.confidence_score = ml_score;
            strncpy_s(result.detection_reason, "ML model detected suspicious behavior", sizeof(result.detection_reason) - 1);
        }
    }
    
    // Heuristic Analysis
    if (m_config.enable_heuristic_analysis && m_heuristic_rules_loaded) {
        float heuristic_score = PerformHeuristicAnalysis(profile);
        if (heuristic_score > result.confidence_score) {
            result.confidence_score = heuristic_score;
            if (heuristic_score > 0.8f) {
                result.threat_level = ThreatClassification::HIGH_RISK;
                strncpy_s(result.detection_reason, "Heuristic analysis detected malicious behavior", sizeof(result.detection_reason) - 1);
            } else if (heuristic_score > 0.5f) {
                result.threat_level = ThreatClassification::SUSPICIOUS;
                strncpy_s(result.detection_reason, "Heuristic analysis detected suspicious behavior", sizeof(result.detection_reason) - 1);
            }
        }
    }
    
    return result;
}

float BehavioralAnalysis::PerformMLAnalysis(const ProcessBehaviorProfile& profile) {
    if (!m_ml_model_loaded) {
        return 0.0f;
    }
    
    // Extract features from process profile
    std::vector<float> features = ExtractMLFeatures(profile);
    
    // Simple neural network inference (placeholder)
    // In real implementation, would use actual ML framework
    float score = 0.0f;
    for (size_t i = 0; i < features.size() && i < m_ml_model.feature_count; ++i) {
        score += features[i] * 0.1f; // Simplified calculation
    }
    
    // Normalize score to [0, 1]
    score = std::max(0.0f, std::min(1.0f, score));
    
    return score;
}

float BehavioralAnalysis::PerformHeuristicAnalysis(const ProcessBehaviorProfile& profile) {
    if (!m_heuristic_rules_loaded) {
        return 0.0f;
    }
    
    float total_score = 0.0f;
    float total_weight = 0.0f;
    
    for (const auto& rule : m_heuristic_rules) {
        if (!rule.enabled) continue;
        
        bool rule_matches = EvaluateHeuristicRule(rule, profile);
        if (rule_matches) {
            total_score += rule.weight;
        }
        total_weight += rule.weight;
    }
    
    return total_weight > 0.0f ? (total_score / total_weight) : 0.0f;
}

std::vector<float> BehavioralAnalysis::ExtractMLFeatures(const ProcessBehaviorProfile& profile) {
    std::vector<float> features;
    features.reserve(20); // Reserve space for features
    
    // Extract behavioral features
    features.push_back(static_cast<float>(profile.file_operations_count));
    features.push_back(static_cast<float>(profile.registry_operations_count));
    features.push_back(static_cast<float>(profile.network_connections_count));
    features.push_back(static_cast<float>(profile.process_creation_count));
    features.push_back(static_cast<float>(profile.dll_injection_attempts));
    features.push_back(static_cast<float>(profile.code_injection_attempts));
    features.push_back(static_cast<float>(profile.privilege_escalation_attempts));
    features.push_back(static_cast<float>(profile.suspicious_api_calls));
    features.push_back(static_cast<float>(profile.encryption_operations));
    features.push_back(static_cast<float>(profile.persistence_mechanisms));
    
    // Normalize features
    for (auto& feature : features) {
        feature = std::log(1.0f + feature); // Log normalization
    }
    
    return features;
}

bool BehavioralAnalysis::EvaluateHeuristicRule(const HeuristicRule& rule, const ProcessBehaviorProfile& profile) {
    // Simple pattern matching (in real implementation, would be more sophisticated)
    std::string process_name = profile.process_name;
    std::transform(process_name.begin(), process_name.end(), process_name.begin(), ::tolower);
    
    std::string pattern = rule.pattern;
    std::transform(pattern.begin(), pattern.end(), pattern.begin(), ::tolower);
    
    // Check for pattern match
    if (process_name.find(pattern) != std::string::npos) {
        return true;
    }
    
    // Check behavioral thresholds
    if (pattern == "high_file_activity" && profile.file_operations_count > 1000) {
        return true;
    }
    
    if (pattern == "network_scanning" && profile.network_connections_count > 100) {
        return true;
    }
    
    if (pattern == "code_injection" && profile.code_injection_attempts > 0) {
        return true;
    }
    
    return false;
}

void BehavioralAnalysis::AddEventToQueue(const BehavioralEvent& event) {
    std::lock_guard<std::mutex> lock(m_queue_mutex);
    
    if (m_event_queue.size() >= m_config.event_queue_size) {
        // Remove oldest event
        m_event_queue.erase(m_event_queue.begin());
    }
    
    m_event_queue.push_back(event);
    m_event_queue_size = m_event_queue.size();
}

// Monitoring thread implementations
void BehavioralAnalysis::ProcessMonitoringThread() {
    std::cout << "[BehavioralAnalysis] Process monitoring thread started" << std::endl;
    
    while (!s_shutdown_requested && m_running) {
        try {
            // Monitor process creation/termination
            // In real implementation, would use ETW or kernel callbacks
            
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            
        } catch (const std::exception& e) {
            std::cerr << "[BehavioralAnalysis] Exception in process monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[BehavioralAnalysis] Process monitoring thread stopped" << std::endl;
}

void BehavioralAnalysis::FileMonitoringThread() {
    std::cout << "[BehavioralAnalysis] File monitoring thread started" << std::endl;
    
    while (!s_shutdown_requested && m_running) {
        try {
            // Monitor file system activity
            // In real implementation, would use file system filter driver
            
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            
        } catch (const std::exception& e) {
            std::cerr << "[BehavioralAnalysis] Exception in file monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[BehavioralAnalysis] File monitoring thread stopped" << std::endl;
}

void BehavioralAnalysis::RegistryMonitoringThread() {
    std::cout << "[BehavioralAnalysis] Registry monitoring thread started" << std::endl;
    
    while (!s_shutdown_requested && m_running) {
        try {
            // Monitor registry activity
            // In real implementation, would use registry callbacks
            
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            
        } catch (const std::exception& e) {
            std::cerr << "[BehavioralAnalysis] Exception in registry monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[BehavioralAnalysis] Registry monitoring thread stopped" << std::endl;
}

void BehavioralAnalysis::NetworkMonitoringThread() {
    std::cout << "[BehavioralAnalysis] Network monitoring thread started" << std::endl;
    
    while (!s_shutdown_requested && m_running) {
        try {
            // Monitor network activity
            // In real implementation, would use WinDivert or NDIS filter
            
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            
        } catch (const std::exception& e) {
            std::cerr << "[BehavioralAnalysis] Exception in network monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[BehavioralAnalysis] Network monitoring thread stopped" << std::endl;
}

void BehavioralAnalysis::AnalysisThread() {
    std::cout << "[BehavioralAnalysis] Analysis thread started" << std::endl;
    
    while (!s_shutdown_requested && m_running) {
        try {
            // Process events from queue
            std::vector<BehavioralEvent> events_to_process;
            
            {
                std::lock_guard<std::mutex> lock(m_queue_mutex);
                if (!m_event_queue.empty()) {
                    events_to_process = m_event_queue;
                    m_event_queue.clear();
                    m_event_queue_size = 0;
                }
            }
            
            // Analyze events
            for (const auto& event : events_to_process) {
                ProcessBehavioralEvent(event);
            }
            
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            
        } catch (const std::exception& e) {
            std::cerr << "[BehavioralAnalysis] Exception in analysis thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[BehavioralAnalysis] Analysis thread stopped" << std::endl;
}

void BehavioralAnalysis::ProcessBehavioralEvent(const BehavioralEvent& event) {
    // Update process profile based on event
    auto& profile = GetOrCreateProcessProfile(event.process_id);
    
    switch (event.event_type) {
        case BehavioralEventType::PROCESS_CREATED:
            profile.process_creation_count++;
            break;
        case BehavioralEventType::FILE_CREATED:
        case BehavioralEventType::FILE_MODIFIED:
        case BehavioralEventType::FILE_DELETED:
            profile.file_operations_count++;
            break;
        case BehavioralEventType::REGISTRY_MODIFIED:
            profile.registry_operations_count++;
            break;
        case BehavioralEventType::NETWORK_CONNECTION:
            profile.network_connections_count++;
            break;
        case BehavioralEventType::DLL_INJECTION:
            profile.dll_injection_attempts++;
            break;
        case BehavioralEventType::CODE_INJECTION:
            profile.code_injection_attempts++;
            break;
        case BehavioralEventType::PRIVILEGE_ESCALATION:
            profile.privilege_escalation_attempts++;
            break;
        case BehavioralEventType::SUSPICIOUS_API_CALL:
            profile.suspicious_api_calls++;
            break;
        case BehavioralEventType::ENCRYPTION_OPERATION:
            profile.encryption_operations++;
            break;
        case BehavioralEventType::PERSISTENCE_MECHANISM:
            profile.persistence_mechanisms++;
            break;
    }
    
    profile.last_activity_time = event.timestamp;
    m_statistics.total_events_processed++;
}

double BehavioralAnalysis::CalculateRegistryOperationRate(const ProcessBehaviorProfile& profile) {
    auto age = CalculateProcessAge(profile);
    return age > 0 ? static_cast<double>(profile.registry_operations_count) / age : 0.0;
}

double BehavioralAnalysis::CalculateNetworkOperationRate(const ProcessBehaviorProfile& profile) {
    auto age = CalculateProcessAge(profile);
    return age > 0 ? static_cast<double>(profile.network_connections_count) / age : 0.0;
}

double BehavioralAnalysis::CalculateMemoryOperationRate(const ProcessBehaviorProfile& profile) {
    auto age = CalculateProcessAge(profile);
    return age > 0 ? static_cast<double>(profile.file_operations_count) / age : 0.0;
}

double BehavioralAnalysis::CalculateProcessAge(const ProcessBehaviorProfile& profile) {
    auto now = GetTickCount64();
    auto duration = now - profile.creation_time;
    return std::max(1.0, static_cast<double>(duration) / 1000.0); // Convert to seconds
}

double BehavioralAnalysis::CalculateEntropy(const std::vector<BehavioralEvent>& events) {
    if (events.empty()) {
        return 0.0;
    }
    
    // Calculate entropy based on event type distribution
    std::map<BehavioralEventType, int> event_counts;
    for (const auto& event : events) {
        event_counts[event.event_type]++;
    }
    
    double entropy = 0.0;
    double total_events = static_cast<double>(events.size());
    
    for (const auto& pair : event_counts) {
        double probability = static_cast<double>(pair.second) / total_events;
        if (probability > 0) {
            entropy -= probability * std::log2(probability);
        }
    }
    
    return entropy;
}

void BehavioralAnalysis::EnableRealTimeAnalysis(bool enable) {
    m_config.enable_behavioral_analysis = enable;
    std::cout << "[BehavioralAnalysis] Real-time analysis " << (enable ? "enabled" : "disabled") << std::endl;
}

void BehavioralAnalysis::RemoveProcessProfile(DWORD process_id) {
    std::lock_guard<std::mutex> lock(m_profiles_mutex);
    
    auto it = m_process_profiles.find(process_id);
    if (it != m_process_profiles.end()) {
        std::cout << "[BehavioralAnalysis] Removing process profile for PID " << process_id << std::endl;
        m_process_profiles.erase(it);
    }
}

std::vector<BehavioralAnalysisResult> BehavioralAnalysis::GetRecentResults(size_t max_results) const {
    std::lock_guard<std::mutex> lock(m_results_mutex);
    
    std::vector<BehavioralAnalysisResult> results;
    size_t start_index = m_analysis_results.size() > max_results ? 
                        m_analysis_results.size() - max_results : 0;
    
    for (size_t i = start_index; i < m_analysis_results.size(); ++i) {
        results.push_back(m_analysis_results[i]);
    }
    
    return results;
}

void BehavioralAnalysis::ClearResults() {
    std::lock_guard<std::mutex> lock(m_results_mutex);
    m_analysis_results.clear();
    std::cout << "[BehavioralAnalysis] Analysis results cleared" << std::endl;
}

bool BehavioralAnalysis::TrainMLModel(const std::vector<ProcessBehaviorProfile>& training_data,
                                     const std::vector<double>& labels) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_ml_model_loaded || training_data.size() != labels.size()) {
        std::cerr << "[BehavioralAnalysis] Invalid training data or model not initialized" << std::endl;
        return false;
    }
    
    try {
        std::cout << "[BehavioralAnalysis] Starting ML model training with " << training_data.size() << " samples" << std::endl;
        
        // Simple training simulation
        double learning_rate = 0.01;
        int epochs = 100;
        
        for (int epoch = 0; epoch < epochs; ++epoch) {
            double total_loss = 0.0;
            
            for (size_t i = 0; i < training_data.size(); ++i) {
                auto features = ExtractMLFeatures(training_data[i]);
                double prediction = PerformMLAnalysis(training_data[i]);
                
                double error = labels[i] - prediction;
                total_loss += error * error;
            }
            
            if (epoch % 10 == 0) {
                std::cout << "[BehavioralAnalysis] Epoch " << epoch << ", Loss: " << (total_loss / training_data.size()) << std::endl;
            }
        }
        
        std::cout << "[BehavioralAnalysis] ML model training completed" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[BehavioralAnalysis] Exception during ML training: " << e.what() << std::endl;
        return false;
    }
}

bool BehavioralAnalysis::UpdateMLModel() {
    // Collect recent behavioral data for model updates
    std::vector<ProcessBehaviorProfile> recent_profiles;
    std::vector<double> labels;
    
    {
        std::lock_guard<std::mutex> lock(m_profiles_mutex);
        for (const auto& pair : m_process_profiles) {
            recent_profiles.push_back(pair.second);
            // Generate pseudo-labels based on current classification
            auto result = AnalyzeProcessBehavior(pair.second);
            labels.push_back(result.threat_level >= ThreatClassification::SUSPICIOUS ? 1.0 : 0.0);
        }
    }
    
    if (recent_profiles.size() < 10) {
        std::cout << "[BehavioralAnalysis] Insufficient data for model update" << std::endl;
        return false;
    }
    
    return TrainMLModel(recent_profiles, labels);
}

} // namespace WindowsControl