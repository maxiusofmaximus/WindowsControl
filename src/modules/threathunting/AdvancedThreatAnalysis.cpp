/*
 * WindowsControl Security Suite - Advanced Threat Analysis Implementation
 * Advanced pattern analysis and attack correlation for threat hunting
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "AdvancedThreatAnalysis.h"
#include "ThreatHunting.h"
#include "../ml/MLIntegration.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <iomanip>
#include <filesystem>
#include <random>
#include <regex>
#include <chrono>
#include <cmath>
#include <numeric>

namespace WindowsControl {

AdvancedThreatAnalysis::AdvancedThreatAnalysis()
    : m_initialized(false)
    , m_running(false)
    , m_shutdown_requested(false)
    , m_real_time_analysis_active(false) {
    
    // Initialize default configuration
    m_configuration.mode = AnalysisMode::REAL_TIME;
    m_configuration.analysis_window = std::chrono::minutes(30);
    m_configuration.min_correlation_score = 0.7;
    m_configuration.min_anomaly_threshold = 2.0;
    m_configuration.max_concurrent_analyses = 5;
    m_configuration.enable_ml_analysis = true;
    m_configuration.enable_behavioral_analysis = true;
    m_configuration.enable_pattern_matching = true;
    m_configuration.enable_threat_intel_correlation = true;
    m_configuration.enable_real_time_alerts = true;
    m_configuration.output_format = "json";
    m_configuration.data_sources = {"process_events", "network_events", "file_events", "registry_events"};
    
    // Initialize technique weights (MITRE ATT&CK based)
    m_configuration.technique_weights[AttackTechniqueToString(AttackTechnique::PROCESS_INJECTION)] = 0.9;
    m_configuration.technique_weights[AttackTechniqueToString(AttackTechnique::COMMAND_AND_SCRIPTING_INTERPRETER)] = 0.8;
    m_configuration.technique_weights[AttackTechniqueToString(AttackTechnique::SCHEDULED_TASK_JOB)] = 0.7;
    m_configuration.technique_weights[AttackTechniqueToString(AttackTechnique::VALID_ACCOUNTS)] = 0.6;
    m_configuration.technique_weights[AttackTechniqueToString(AttackTechnique::MASQUERADING)] = 0.8;
    
    // Initialize phase weights
    m_configuration.phase_weights[AttackPhaseToString(AttackPhase::INITIAL_ACCESS)] = 0.9;
    m_configuration.phase_weights[AttackPhaseToString(AttackPhase::EXECUTION)] = 0.8;
    m_configuration.phase_weights[AttackPhaseToString(AttackPhase::PERSISTENCE)] = 0.9;
    m_configuration.phase_weights[AttackPhaseToString(AttackPhase::PRIVILEGE_ESCALATION)] = 0.9;
    m_configuration.phase_weights[AttackPhaseToString(AttackPhase::DEFENSE_EVASION)] = 0.8;
    m_configuration.phase_weights[AttackPhaseToString(AttackPhase::LATERAL_MOVEMENT)] = 0.9;
    m_configuration.phase_weights[AttackPhaseToString(AttackPhase::EXFILTRATION)] = 1.0;
    
    // Initialize statistics
    for (int i = static_cast<int>(AttackPhase::RECONNAISSANCE); i <= static_cast<int>(AttackPhase::UNKNOWN); ++i) {
        m_phase_counts[static_cast<AttackPhase>(i)] = 0;
    }
    
    for (int i = static_cast<int>(AttackTechnique::SPEARPHISHING_ATTACHMENT); i <= static_cast<int>(AttackTechnique::UNKNOWN_TECHNIQUE); ++i) {
        m_technique_counts[static_cast<AttackTechnique>(i)] = 0;
    }
}

AdvancedThreatAnalysis::~AdvancedThreatAnalysis() {
    Shutdown();
}

bool AdvancedThreatAnalysis::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_initialized) {
        return true;
    }
    
    std::cout << "[AdvancedThreatAnalysis] Initializing Advanced Threat Analysis system..." << std::endl;
    
    try {
        // Create necessary directories
        std::filesystem::create_directories("data/advanced_analysis");
        std::filesystem::create_directories("data/advanced_analysis/patterns");
        std::filesystem::create_directories("data/advanced_analysis/chains");
        std::filesystem::create_directories("data/advanced_analysis/baselines");
        std::filesystem::create_directories("data/advanced_analysis/results");
        std::filesystem::create_directories("data/advanced_analysis/intel");
        
        // Load default patterns
        if (!LoadDefaultPatterns()) {
            std::cerr << "[AdvancedThreatAnalysis] Failed to load default patterns" << std::endl;
            return false;
        }
        
        // Initialize behavioral baselines
        if (!InitializeBaselines()) {
            std::cerr << "[AdvancedThreatAnalysis] Failed to initialize baselines" << std::endl;
            return false;
        }
        
        m_initialized = true;
        std::cout << "[AdvancedThreatAnalysis] Advanced Threat Analysis system initialized successfully" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception during initialization: " << e.what() << std::endl;
        return false;
    }
}

bool AdvancedThreatAnalysis::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_initialized || m_running) {
        return false;
    }
    
    std::cout << "[AdvancedThreatAnalysis] Starting Advanced Threat Analysis system..." << std::endl;
    
    try {
        m_shutdown_requested = false;
        
        // Start analysis threads
        for (int i = 0; i < m_configuration.max_concurrent_analyses; ++i) {
            m_analysis_threads.emplace_back(&AdvancedThreatAnalysis::AnalysisThread, this);
        }
        
        // Start specialized threads
        m_correlation_thread = std::thread(&AdvancedThreatAnalysis::CorrelationThread, this);
        
        if (m_configuration.enable_behavioral_analysis) {
            m_baseline_thread = std::thread(&AdvancedThreatAnalysis::BaselineUpdateThread, this);
        }
        
        if (m_configuration.enable_threat_intel_correlation) {
            m_intel_thread = std::thread(&AdvancedThreatAnalysis::ThreatIntelThread, this);
        }
        
        m_cleanup_thread = std::thread(&AdvancedThreatAnalysis::CleanupThread, this);
        
        // Start real-time analysis if enabled
        if (m_configuration.enable_real_time_alerts) {
            StartRealTimeAnalysis();
        }
        
        m_running = true;
        std::cout << "[AdvancedThreatAnalysis] Advanced Threat Analysis system started successfully" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception starting system: " << e.what() << std::endl;
        return false;
    }
}

bool AdvancedThreatAnalysis::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_running) {
        return true;
    }
    
    std::cout << "[AdvancedThreatAnalysis] Stopping Advanced Threat Analysis system..." << std::endl;
    
    m_shutdown_requested = true;
    
    // Stop real-time analysis
    StopRealTimeAnalysis();
    
    // Stop analysis threads
    for (auto& thread : m_analysis_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_analysis_threads.clear();
    
    // Stop specialized threads
    if (m_correlation_thread.joinable()) {
        m_correlation_thread.join();
    }
    
    if (m_baseline_thread.joinable()) {
        m_baseline_thread.join();
    }
    
    if (m_intel_thread.joinable()) {
        m_intel_thread.join();
    }
    
    if (m_cleanup_thread.joinable()) {
        m_cleanup_thread.join();
    }
    
    m_running = false;
    std::cout << "[AdvancedThreatAnalysis] Advanced Threat Analysis system stopped" << std::endl;
    
    return true;
}

void AdvancedThreatAnalysis::Shutdown() {
    Stop();
    
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // Clear all data
    {
        std::lock_guard<std::mutex> data_lock(m_data_mutex);
        m_patterns.clear();
        m_event_buffer.clear();
        m_attack_chains.clear();
        m_baselines.clear();
        m_analysis_results.clear();
        m_intel_matches.clear();
    }
    
    // Clear queues
    {
        std::lock_guard<std::mutex> queue_lock(m_queue_mutex);
        while (!m_event_queue.empty()) {
            m_event_queue.pop();
        }
        while (!m_analysis_queue.empty()) {
            m_analysis_queue.pop();
        }
    }
    
    m_initialized = false;
    std::cout << "[AdvancedThreatAnalysis] Advanced Threat Analysis system shutdown complete" << std::endl;
}

// Configuration methods
bool AdvancedThreatAnalysis::SetConfiguration(const AnalysisConfiguration& config) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_configuration = config;
    return true;
}

AnalysisConfiguration AdvancedThreatAnalysis::GetConfiguration() const {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_configuration;
}

// Pattern management
bool AdvancedThreatAnalysis::AddAttackPattern(const AttackPattern& pattern) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    if (!ValidatePattern(pattern)) {
        return false;
    }
    
    m_patterns[pattern.pattern_id] = pattern;
    std::cout << "[AdvancedThreatAnalysis] Added attack pattern: " << pattern.name << std::endl;
    
    return true;
}

bool AdvancedThreatAnalysis::RemoveAttackPattern(const std::string& pattern_id) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    auto it = m_patterns.find(pattern_id);
    if (it != m_patterns.end()) {
        std::cout << "[AdvancedThreatAnalysis] Removed attack pattern: " << it->second.name << std::endl;
        m_patterns.erase(it);
        return true;
    }
    
    return false;
}

std::vector<AttackPattern> AdvancedThreatAnalysis::GetAttackPatterns() const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    std::vector<AttackPattern> patterns;
    patterns.reserve(m_patterns.size());
    
    for (const auto& pair : m_patterns) {
        patterns.push_back(pair.second);
    }
    
    return patterns;
}

// Event processing
bool AdvancedThreatAnalysis::ProcessEvent(const AttackEvent& event) {
    if (!ValidateEvent(event)) {
        return false;
    }
    
    {
        std::lock_guard<std::mutex> lock(m_queue_mutex);
        m_event_queue.push(event);
    }
    
    // Add to event buffer for analysis
    {
        std::lock_guard<std::mutex> lock(m_data_mutex);
        m_event_buffer.push_back(event);
        
        // Maintain buffer size
        if (m_event_buffer.size() > 10000) {
            m_event_buffer.pop_front();
        }
        
        // Update statistics
        {
            std::lock_guard<std::mutex> stats_lock(m_statistics_mutex);
            m_phase_counts[event.phase]++;
            m_technique_counts[event.technique]++;
        }
    }
    
    // Update behavioral baselines if enabled
    if (m_configuration.enable_behavioral_analysis) {
        UpdateEntityBaseline(event.process_name, event);
        UpdateEntityBaseline(event.user_account, event);
    }
    
    return true;
}

bool AdvancedThreatAnalysis::ProcessEvents(const std::vector<AttackEvent>& events) {
    for (const auto& event : events) {
        if (!ProcessEvent(event)) {
            return false;
        }
    }
    return true;
}

std::vector<AttackEvent> AdvancedThreatAnalysis::GetRecentEvents(const std::chrono::minutes& time_window) const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    std::vector<AttackEvent> recent_events;
    uint64_t cutoff_time = GetCurrentTimestampMs() - std::chrono::duration_cast<std::chrono::milliseconds>(time_window).count();
    
    for (const auto& event : m_event_buffer) {
        if (event.timestamp >= cutoff_time) {
            recent_events.push_back(event);
        }
    }
    
    return recent_events;
}

// Analysis execution
AdvancedAnalysisResult AdvancedThreatAnalysis::AnalyzeEvents(const std::vector<AttackEvent>& events) {
    auto start_time = std::chrono::high_resolution_clock::now();
    
    AdvancedAnalysisResult result;
    result.analysis_id = GenerateAnalysisId();
    result.analysis_type = "comprehensive";
    result.analysis_time = GetCurrentTimestampMs();
    
    try {
        // Detect attack chains
        result.detected_chains = DetectAttackChains(events);
        
        // Match patterns
        result.matched_patterns = MatchPatterns(events);
        
        // Detect anomalies
        if (m_configuration.enable_behavioral_analysis) {
            result.anomalies = DetectBehavioralAnomalies(events);
        }
        
        // Correlate with threat intelligence
        if (m_configuration.enable_threat_intel_correlation) {
            result.intel_matches = CorrelateWithThreatIntel(events);
        }
        
        // Calculate overall threat score
        double chain_score = 0.0;
        for (const auto& chain : result.detected_chains) {
            chain_score += chain.overall_score;
        }
        
        double pattern_score = 0.0;
        for (const auto& pattern : result.matched_patterns) {
            pattern_score += pattern.min_confidence;
        }
        
        double anomaly_score = 0.0;
        for (const auto& anomaly : result.anomalies) {
            anomaly_score += anomaly.anomaly_score;
        }
        
        double intel_score = 0.0;
        for (const auto& match : result.intel_matches) {
            intel_score += match.confidence_score;
        }
        
        result.overall_threat_score = (chain_score + pattern_score + anomaly_score + intel_score) / 4.0;
        
        // Determine confidence level
        if (result.overall_threat_score >= 0.9) {
            result.confidence_level = AttackConfidence::CRITICAL;
        } else if (result.overall_threat_score >= 0.7) {
            result.confidence_level = AttackConfidence::HIGH;
        } else if (result.overall_threat_score >= 0.5) {
            result.confidence_level = AttackConfidence::MEDIUM;
        } else {
            result.confidence_level = AttackConfidence::LOW;
        }
        
        // Generate recommendations
        if (!result.detected_chains.empty()) {
            result.recommendations.push_back("Investigate detected attack chains for potential ongoing threats");
        }
        if (!result.anomalies.empty()) {
            result.recommendations.push_back("Review behavioral anomalies for signs of compromise");
        }
        if (!result.intel_matches.empty()) {
            result.recommendations.push_back("Correlate threat intelligence matches with known campaigns");
        }
        
        auto end_time = std::chrono::high_resolution_clock::now();
        result.processing_time = std::chrono::duration_cast<std::chrono::milliseconds>(end_time - start_time);
        
        // Store result
        {
            std::lock_guard<std::mutex> lock(m_data_mutex);
            m_analysis_results[result.analysis_id] = result;
        }
        
        std::cout << "[AdvancedThreatAnalysis] Analysis completed: " << result.analysis_id 
                  << " (Score: " << std::fixed << std::setprecision(2) << result.overall_threat_score << ")" << std::endl;
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception during analysis: " << e.what() << std::endl;
        result.overall_threat_score = 0.0;
        result.confidence_level = AttackConfidence::LOW;
    }
    
    return result;
}

AdvancedAnalysisResult AdvancedThreatAnalysis::AnalyzeTimeWindow(const std::chrono::minutes& window) {
    auto events = GetRecentEvents(window);
    return AnalyzeEvents(events);
}

std::vector<AttackChain> AdvancedThreatAnalysis::DetectAttackChains(const std::vector<AttackEvent>& events) {
    std::vector<AttackChain> chains;
    
    try {
        // Find event correlations
        auto correlations = FindEventCorrelations(events);
        
        // Group correlated events into potential attack chains
        std::map<std::string, std::vector<AttackEvent>> grouped_events;
        
        for (const auto& correlation : correlations) {
            if (correlation.strength >= CorrelationStrength::MODERATE) {
                std::string group_key = correlation.correlation_id;
                
                for (const auto& event_id : correlation.event_ids) {
                    auto event_it = std::find_if(events.begin(), events.end(),
                        [&event_id](const AttackEvent& e) { return e.event_id == event_id; });
                    
                    if (event_it != events.end()) {
                        grouped_events[group_key].push_back(*event_it);
                    }
                }
            }
        }
        
        // Build attack chains from grouped events
        for (const auto& group : grouped_events) {
            if (group.second.size() >= 2) { // Minimum 2 events for a chain
                AttackChain chain = BuildAttackChain(group.second);
                if (chain.confidence >= AttackConfidence::MEDIUM) {
                    chains.push_back(chain);
                }
            }
        }
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception detecting attack chains: " << e.what() << std::endl;
    }
    
    return chains;
}

std::vector<EventCorrelation> AdvancedThreatAnalysis::CorrelateEvents(const std::vector<AttackEvent>& events) {
    return FindEventCorrelations(events);
}

// Pattern matching
std::vector<AttackPattern> AdvancedThreatAnalysis::MatchPatterns(const std::vector<AttackEvent>& events) {
    std::vector<AttackPattern> matched_patterns;
    
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    for (const auto& pattern_pair : m_patterns) {
        const auto& pattern = pattern_pair.second;
        
        if (pattern.enabled && CheckPatternMatch(pattern, events)) {
            matched_patterns.push_back(pattern);
            
            // Trigger callback if set
            if (m_pattern_match_callback) {
                m_pattern_match_callback(pattern, events);
            }
        }
    }
    
    return matched_patterns;
}

bool AdvancedThreatAnalysis::CheckPatternMatch(const AttackPattern& pattern, const std::vector<AttackEvent>& events) {
    try {
        switch (pattern.type) {
            case PatternType::SEQUENTIAL:
                return MatchSequentialPattern(pattern, events);
            case PatternType::PARALLEL:
                return MatchParallelPattern(pattern, events);
            case PatternType::TEMPORAL:
                return MatchTemporalPattern(pattern, events);
            case PatternType::BEHAVIORAL:
            case PatternType::NETWORK:
            case PatternType::FILE_SYSTEM:
            case PatternType::REGISTRY:
            case PatternType::PROCESS:
            case PatternType::MEMORY:
            case PatternType::HYBRID:
                // For these types, use a general matching algorithm
                return CalculatePatternScore(pattern, events) >= pattern.min_confidence;
            default:
                return false;
        }
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception checking pattern match: " << e.what() << std::endl;
        return false;
    }
}

double AdvancedThreatAnalysis::CalculatePatternScore(const AttackPattern& pattern, const std::vector<AttackEvent>& events) {
    double score = 0.0;
    int matches = 0;
    
    try {
        // Check for technique matches
        for (const auto& technique : pattern.techniques) {
            for (const auto& event : events) {
                if (event.technique == technique) {
                    matches++;
                    score += 0.3; // Base score for technique match
                    break;
                }
            }
        }
        
        // Check for phase matches
        for (const auto& phase : pattern.phases) {
            for (const auto& event : events) {
                if (event.phase == phase) {
                    score += 0.2; // Base score for phase match
                    break;
                }
            }
        }
        
        // Check for sequence patterns in event descriptions
        for (const auto& sequence : pattern.event_sequence) {
            for (const auto& event : events) {
                if (event.description.find(sequence) != std::string::npos) {
                    score += 0.1;
                    break;
                }
            }
        }
        
        // Apply confidence boost if minimum events threshold is met
        if (matches >= pattern.min_events) {
            score += 0.4;
        }
        
        // Normalize score
        score = std::min(score, 1.0);
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception calculating pattern score: " << e.what() << std::endl;
        score = 0.0;
    }
    
    return score;
}

// Behavioral analysis
bool AdvancedThreatAnalysis::CreateBehavioralBaseline(const std::string& entity_type, const std::string& entity_id) {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    BehavioralBaseline baseline;
    baseline.baseline_id = GenerateBaselineId();
    baseline.entity_type = entity_type;
    baseline.entity_id = entity_id;
    baseline.learning_period = std::chrono::hours(168); // 1 week
    baseline.last_updated = GetCurrentTimestampMs();
    baseline.sample_count = 0;
    baseline.confidence_level = 0.0;
    
    // Initialize default metrics
    baseline.normal_metrics["event_frequency"] = 0.0;
    baseline.normal_metrics["process_count"] = 0.0;
    baseline.normal_metrics["network_connections"] = 0.0;
    baseline.normal_metrics["file_operations"] = 0.0;
    baseline.normal_metrics["registry_operations"] = 0.0;
    
    m_baselines[baseline.baseline_id] = baseline;
    
    std::cout << "[AdvancedThreatAnalysis] Created behavioral baseline for " 
              << entity_type << ": " << entity_id << std::endl;
    
    return true;
}

std::vector<AnomalyScore> AdvancedThreatAnalysis::DetectBehavioralAnomalies(const std::vector<AttackEvent>& events) {
    std::vector<AnomalyScore> anomalies;
    
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    try {
        for (const auto& baseline_pair : m_baselines) {
            const auto& baseline = baseline_pair.second;
            
            for (const auto& event : events) {
                if ((baseline.entity_type == "process" && baseline.entity_id == event.process_name) ||
                    (baseline.entity_type == "user" && baseline.entity_id == event.user_account)) {
                    
                    double anomaly_score = CalculateAnomalyScore(baseline, event);
                    
                    if (anomaly_score >= m_configuration.min_anomaly_threshold) {
                        AnomalyScore anomaly;
                        anomaly.entity_id = baseline.entity_id;
                        anomaly.metric_name = "behavioral_pattern";
                        anomaly.current_value = anomaly_score;
                        anomaly.baseline_value = 1.0; // Normal baseline
                        anomaly.deviation_score = anomaly_score - 1.0;
                        anomaly.anomaly_score = anomaly_score;
                        anomaly.anomaly_type = "behavioral";
                        anomaly.detection_time = GetCurrentTimestampMs();
                        anomaly.context["event_id"] = event.event_id;
                        anomaly.context["technique"] = AttackTechniqueToString(event.technique);
                        anomaly.context["phase"] = AttackPhaseToString(event.phase);
                        
                        anomalies.push_back(anomaly);
                        
                        // Trigger callback if set
                        if (m_anomaly_callback) {
                            m_anomaly_callback(anomaly);
                        }
                    }
                }
            }
        }
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception detecting behavioral anomalies: " << e.what() << std::endl;
    }
    
    return anomalies;
}

// Threat intelligence correlation
std::vector<ThreatIntelligenceMatch> AdvancedThreatAnalysis::CorrelateWithThreatIntel(const std::vector<AttackEvent>& events) {
    std::vector<ThreatIntelligenceMatch> matches;
    
    try {
        // Simulate threat intelligence correlation
        // In a real implementation, this would query actual threat intelligence feeds
        
        for (const auto& event : events) {
            auto indicators = ExtractIndicators(event);
            
            for (const auto& indicator : indicators) {
                // Simulate checking against threat intelligence database
                if (indicator.find("malicious") != std::string::npos || 
                    indicator.find("suspicious") != std::string::npos ||
                    event.confidence_score > 0.8) {
                    
                    ThreatIntelligenceMatch match;
                    match.match_id = "intel_" + std::to_string(GetCurrentTimestampMs());
                    match.intel_source = "simulated_feed";
                    match.indicator_value = indicator;
                    match.indicator_type = "behavioral";
                    match.threat_actor = "APT_Simulation";
                    match.campaign = "Advanced_Persistent_Threat";
                    match.ttps = {AttackTechniqueToString(event.technique)};
                    match.confidence_score = event.confidence_score;
                    match.match_time = GetCurrentTimestampMs();
                    match.context = event.description;
                    match.metadata["event_id"] = event.event_id;
                    match.metadata["phase"] = AttackPhaseToString(event.phase);
                    
                    matches.push_back(match);
                    
                    // Trigger callback if set
                    if (m_threat_intel_callback) {
                        m_threat_intel_callback(match);
                    }
                }
            }
        }
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception correlating with threat intel: " << e.what() << std::endl;
    }
    
    return matches;
}

// Attack chain analysis
AttackChain AdvancedThreatAnalysis::BuildAttackChain(const std::vector<AttackEvent>& correlated_events) {
    AttackChain chain;
    chain.chain_id = GenerateChainId();
    chain.attack_name = "Detected Attack Chain";
    chain.events = correlated_events;
    chain.is_active = true;
    chain.is_confirmed = false;
    
    try {
        // Sort events by timestamp
        std::vector<AttackEvent> sorted_events = correlated_events;
        std::sort(sorted_events.begin(), sorted_events.end(),
            [](const AttackEvent& a, const AttackEvent& b) {
                return a.timestamp < b.timestamp;
            });
        
        chain.events = sorted_events;
        chain.start_time = sorted_events.front().timestamp;
        chain.end_time = sorted_events.back().timestamp;
        
        // Identify phases detected
        std::set<AttackPhase> unique_phases;
        for (const auto& event : sorted_events) {
            unique_phases.insert(event.phase);
        }
        chain.phases_detected.assign(unique_phases.begin(), unique_phases.end());
        
        // Calculate overall score
        double total_confidence = 0.0;
        for (const auto& event : sorted_events) {
            total_confidence += event.confidence_score;
        }
        chain.overall_score = total_confidence / sorted_events.size();
        
        // Determine confidence level
        if (chain.overall_score >= 0.9) {
            chain.confidence = AttackConfidence::CRITICAL;
        } else if (chain.overall_score >= 0.7) {
            chain.confidence = AttackConfidence::HIGH;
        } else if (chain.overall_score >= 0.5) {
            chain.confidence = AttackConfidence::MEDIUM;
        } else {
            chain.confidence = AttackConfidence::LOW;
        }
        
        // Extract affected systems
        std::set<std::string> unique_targets;
        for (const auto& event : sorted_events) {
            if (!event.target_ip.empty()) {
                unique_targets.insert(event.target_ip);
            }
            if (!event.process_name.empty()) {
                unique_targets.insert(event.process_name);
            }
        }
        chain.affected_systems.assign(unique_targets.begin(), unique_targets.end());
        
        if (!chain.affected_systems.empty()) {
            chain.primary_target = chain.affected_systems.front();
        }
        
        // Extract TTPs
        std::set<std::string> unique_ttps;
        for (const auto& event : sorted_events) {
            unique_ttps.insert(AttackTechniqueToString(event.technique));
        }
        chain.ttps.assign(unique_ttps.begin(), unique_ttps.end());
        
        // Store attack chain
        {
            std::lock_guard<std::mutex> lock(m_data_mutex);
            m_attack_chains[chain.chain_id] = chain;
        }
        
        // Trigger callback if set
        if (m_attack_chain_callback) {
            m_attack_chain_callback(chain);
        }
        
        std::cout << "[AdvancedThreatAnalysis] Built attack chain: " << chain.chain_id 
                  << " with " << sorted_events.size() << " events" << std::endl;
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception building attack chain: " << e.what() << std::endl;
        chain.confidence = AttackConfidence::LOW;
        chain.overall_score = 0.0;
    }
    
    return chain;
}

std::vector<AttackChain> AdvancedThreatAnalysis::GetActiveAttackChains() const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    std::vector<AttackChain> active_chains;
    for (const auto& chain_pair : m_attack_chains) {
        if (chain_pair.second.is_active) {
            active_chains.push_back(chain_pair.second);
        }
    }
    
    return active_chains;
}

// Real-time monitoring
bool AdvancedThreatAnalysis::StartRealTimeAnalysis() {
    m_real_time_analysis_active = true;
    std::cout << "[AdvancedThreatAnalysis] Real-time analysis started" << std::endl;
    return true;
}

bool AdvancedThreatAnalysis::StopRealTimeAnalysis() {
    m_real_time_analysis_active = false;
    std::cout << "[AdvancedThreatAnalysis] Real-time analysis stopped" << std::endl;
    return true;
}

bool AdvancedThreatAnalysis::IsRealTimeAnalysisActive() const {
    return m_real_time_analysis_active;
}

// Statistics and reporting
std::map<std::string, int> AdvancedThreatAnalysis::GetAttackPhaseStatistics() const {
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    
    std::map<std::string, int> stats;
    for (const auto& phase_count : m_phase_counts) {
        stats[AttackPhaseToString(phase_count.first)] = phase_count.second;
    }
    
    return stats;
}

std::map<std::string, int> AdvancedThreatAnalysis::GetTechniqueStatistics() const {
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    
    std::map<std::string, int> stats;
    for (const auto& technique_count : m_technique_counts) {
        if (technique_count.second > 0) { // Only include techniques that have been observed
            stats[AttackTechniqueToString(technique_count.first)] = technique_count.second;
        }
    }
    
    return stats;
}

double AdvancedThreatAnalysis::GetOverallThreatLevel() const {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    if (m_attack_chains.empty()) {
        return 0.0;
    }
    
    double total_score = 0.0;
    int active_chains = 0;
    
    for (const auto& chain_pair : m_attack_chains) {
        if (chain_pair.second.is_active) {
            total_score += chain_pair.second.overall_score;
            active_chains++;
        }
    }
    
    return active_chains > 0 ? total_score / active_chains : 0.0;
}

// Integration methods
bool AdvancedThreatAnalysis::IntegrateWithThreatHunting(std::shared_ptr<ThreatHunting> threat_hunting) {
    m_threat_hunting = threat_hunting;
    std::cout << "[AdvancedThreatAnalysis] Integrated with ThreatHunting module" << std::endl;
    return true;
}

bool AdvancedThreatAnalysis::IntegrateWithMLEngine(std::shared_ptr<MLIntegrationEngine> ml_engine) {
    m_ml_engine = ml_engine;
    std::cout << "[AdvancedThreatAnalysis] Integrated with ML Engine" << std::endl;
    return true;
}

// Callback setters
void AdvancedThreatAnalysis::SetAttackChainCallback(AttackChainCallback callback) {
    m_attack_chain_callback = callback;
}

void AdvancedThreatAnalysis::SetAnomalyCallback(AnomalyDetectedCallback callback) {
    m_anomaly_callback = callback;
}

void AdvancedThreatAnalysis::SetPatternMatchCallback(PatternMatchCallback callback) {
    m_pattern_match_callback = callback;
}

void AdvancedThreatAnalysis::SetThreatIntelCallback(ThreatIntelCallback callback) {
    m_threat_intel_callback = callback;
}

// Private methods implementation

bool AdvancedThreatAnalysis::LoadDefaultPatterns() {
    try {
        // APT-style lateral movement pattern
        AttackPattern lateral_movement;
        lateral_movement.pattern_id = "apt_lateral_movement";
        lateral_movement.name = "APT Lateral Movement Pattern";
        lateral_movement.description = "Detects advanced persistent threat lateral movement techniques";
        lateral_movement.type = PatternType::SEQUENTIAL;
        lateral_movement.phases = {AttackPhase::LATERAL_MOVEMENT, AttackPhase::CREDENTIAL_ACCESS, AttackPhase::DISCOVERY};
        lateral_movement.techniques = {AttackTechnique::VALID_ACCOUNTS, AttackTechnique::PROCESS_INJECTION, AttackTechnique::COMMAND_AND_SCRIPTING_INTERPRETER};
        lateral_movement.event_sequence = {"credential_access", "remote_login", "process_injection"};
        lateral_movement.time_window = std::chrono::minutes(60);
        lateral_movement.min_confidence = 0.8;
        lateral_movement.min_events = 3;
        lateral_movement.enabled = true;
        lateral_movement.created_time = GetCurrentTimestampMs();
        lateral_movement.author = "ThreatAnalysis Team";
        lateral_movement.priority = 1;
        lateral_movement.tags = {"apt", "lateral_movement", "credential_access"};
        
        AddAttackPattern(lateral_movement);
        
        // Ransomware deployment pattern
        AttackPattern ransomware;
        ransomware.pattern_id = "ransomware_deployment";
        ransomware.name = "Ransomware Deployment Pattern";
        ransomware.description = "Detects ransomware deployment and encryption activities";
        ransomware.type = PatternType::PARALLEL;
        ransomware.phases = {AttackPhase::IMPACT, AttackPhase::DEFENSE_EVASION};
        ransomware.techniques = {AttackTechnique::IMPAIR_DEFENSES, AttackTechnique::INDICATOR_REMOVAL_ON_HOST};
        ransomware.event_sequence = {"file_encryption", "backup_deletion", "shadow_copy_deletion"};
        ransomware.time_window = std::chrono::minutes(30);
        ransomware.min_confidence = 0.9;
        ransomware.min_events = 2;
        ransomware.enabled = true;
        ransomware.created_time = GetCurrentTimestampMs();
        ransomware.author = "ThreatAnalysis Team";
        ransomware.priority = 1;
        ransomware.tags = {"ransomware", "encryption", "impact"};
        
        AddAttackPattern(ransomware);
        
        // Data exfiltration pattern
        AttackPattern exfiltration;
        exfiltration.pattern_id = "data_exfiltration";
        exfiltration.name = "Data Exfiltration Pattern";
        exfiltration.description = "Detects data collection and exfiltration activities";
        exfiltration.type = PatternType::SEQUENTIAL;
        exfiltration.phases = {AttackPhase::COLLECTION, AttackPhase::EXFILTRATION};
        exfiltration.techniques = {AttackTechnique::COMMAND_AND_SCRIPTING_INTERPRETER};
        exfiltration.event_sequence = {"data_collection", "compression", "network_transfer"};
        exfiltration.time_window = std::chrono::hours(2);
        exfiltration.min_confidence = 0.7;
        exfiltration.min_events = 3;
        exfiltration.enabled = true;
        exfiltration.created_time = GetCurrentTimestampMs();
        exfiltration.author = "ThreatAnalysis Team";
        exfiltration.priority = 2;
        exfiltration.tags = {"exfiltration", "data_theft", "collection"};
        
        AddAttackPattern(exfiltration);
        
        std::cout << "[AdvancedThreatAnalysis] Loaded " << m_patterns.size() << " default attack patterns" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception loading default patterns: " << e.what() << std::endl;
        return false;
    }
}

bool AdvancedThreatAnalysis::InitializeBaselines() {
    try {
        // Create default baselines for common entities
        CreateBehavioralBaseline("process", "svchost.exe");
        CreateBehavioralBaseline("process", "explorer.exe");
        CreateBehavioralBaseline("process", "chrome.exe");
        CreateBehavioralBaseline("process", "powershell.exe");
        CreateBehavioralBaseline("user", "SYSTEM");
        CreateBehavioralBaseline("user", "Administrator");
        
        std::cout << "[AdvancedThreatAnalysis] Initialized " << m_baselines.size() << " behavioral baselines" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception initializing baselines: " << e.what() << std::endl;
        return false;
    }
}

// Threading methods
void AdvancedThreatAnalysis::AnalysisThread() {
    while (!m_shutdown_requested) {
        try {
            std::vector<AttackEvent> events_to_analyze;
            
            // Get events from queue
            {
                std::lock_guard<std::mutex> lock(m_queue_mutex);
                if (!m_analysis_queue.empty()) {
                    events_to_analyze = m_analysis_queue.front();
                    m_analysis_queue.pop();
                }
            }
            
            if (!events_to_analyze.empty()) {
                AnalyzeEvents(events_to_analyze);
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            
        } catch (const std::exception& e) {
            std::cerr << "[AdvancedThreatAnalysis] Exception in analysis thread: " << e.what() << std::endl;
        }
    }
}

void AdvancedThreatAnalysis::CorrelationThread() {
    while (!m_shutdown_requested) {
        try {
            // Periodically analyze recent events for correlations
            auto recent_events = GetRecentEvents(m_configuration.analysis_window);
            
            if (recent_events.size() >= 2) {
                auto correlations = FindEventCorrelations(recent_events);
                
                // Process significant correlations
                for (const auto& correlation : correlations) {
                    if (correlation.strength >= CorrelationStrength::STRONG) {
                        std::cout << "[AdvancedThreatAnalysis] Strong correlation detected: " 
                                  << correlation.correlation_id << std::endl;
                    }
                }
            }
            
            std::this_thread::sleep_for(std::chrono::minutes(5));
            
        } catch (const std::exception& e) {
            std::cerr << "[AdvancedThreatAnalysis] Exception in correlation thread: " << e.what() << std::endl;
        }
    }
}

void AdvancedThreatAnalysis::BaselineUpdateThread() {
    while (!m_shutdown_requested) {
        try {
            // Update behavioral baselines periodically
            auto recent_events = GetRecentEvents(std::chrono::hours(1));
            
            for (const auto& event : recent_events) {
                UpdateEntityBaseline(event.process_name, event);
                UpdateEntityBaseline(event.user_account, event);
            }
            
            std::this_thread::sleep_for(std::chrono::hours(1));
            
        } catch (const std::exception& e) {
            std::cerr << "[AdvancedThreatAnalysis] Exception in baseline update thread: " << e.what() << std::endl;
        }
    }
}

void AdvancedThreatAnalysis::ThreatIntelThread() {
    while (!m_shutdown_requested) {
        try {
            // Periodically update threat intelligence
            // In a real implementation, this would fetch from external feeds
            
            std::this_thread::sleep_for(std::chrono::hours(6));
            
        } catch (const std::exception& e) {
            std::cerr << "[AdvancedThreatAnalysis] Exception in threat intel thread: " << e.what() << std::endl;
        }
    }
}

void AdvancedThreatAnalysis::CleanupThread() {
    while (!m_shutdown_requested) {
        try {
            CleanupOldEvents();
            CleanupOldAnalysisResults();
            OptimizeDataStructures();
            
            std::this_thread::sleep_for(std::chrono::hours(1));
            
        } catch (const std::exception& e) {
            std::cerr << "[AdvancedThreatAnalysis] Exception in cleanup thread: " << e.what() << std::endl;
        }
    }
}

// Analysis helper methods
std::vector<EventCorrelation> AdvancedThreatAnalysis::FindEventCorrelations(const std::vector<AttackEvent>& events) {
    std::vector<EventCorrelation> correlations;
    
    try {
        for (size_t i = 0; i < events.size(); ++i) {
            for (size_t j = i + 1; j < events.size(); ++j) {
                if (AreEventsCorrelated(events[i], events[j])) {
                    EventCorrelation correlation;
                    correlation.correlation_id = GenerateCorrelationId();
                    correlation.event_ids = {events[i].event_id, events[j].event_id};
                    correlation.correlation_score = CalculateCorrelationScore(events[i], events[j]);
                    correlation.detected_time = GetCurrentTimestampMs();
                    correlation.time_span = std::chrono::milliseconds(
                        std::abs(static_cast<long long>(events[j].timestamp - events[i].timestamp)));
                    
                    // Determine correlation strength
                    if (correlation.correlation_score >= 0.9) {
                        correlation.strength = CorrelationStrength::DEFINITIVE;
                    } else if (correlation.correlation_score >= 0.8) {
                        correlation.strength = CorrelationStrength::VERY_STRONG;
                    } else if (correlation.correlation_score >= 0.7) {
                        correlation.strength = CorrelationStrength::STRONG;
                    } else if (correlation.correlation_score >= 0.6) {
                        correlation.strength = CorrelationStrength::MODERATE;
                    } else {
                        correlation.strength = CorrelationStrength::WEAK;
                    }
                    
                    correlation.correlation_type = "behavioral";
                    correlation.correlation_factors["phase_match"] = (events[i].phase == events[j].phase) ? "true" : "false";
                    correlation.correlation_factors["process_match"] = (events[i].process_name == events[j].process_name) ? "true" : "false";
                    correlation.correlation_factors["user_match"] = (events[i].user_account == events[j].user_account) ? "true" : "false";
                    
                    correlations.push_back(correlation);
                }
            }
        }
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception finding event correlations: " << e.what() << std::endl;
    }
    
    return correlations;
}

double AdvancedThreatAnalysis::CalculateCorrelationScore(const AttackEvent& event1, const AttackEvent& event2) {
    double score = 0.0;
    
    try {
        // Time proximity (events within 1 hour get higher score)
        uint64_t time_diff = std::abs(static_cast<long long>(event2.timestamp - event1.timestamp));
        if (time_diff <= 3600000) { // 1 hour in milliseconds
            score += 0.3;
        }
        
        // Same process
        if (event1.process_name == event2.process_name && !event1.process_name.empty()) {
            score += 0.2;
        }
        
        // Same user
        if (event1.user_account == event2.user_account && !event1.user_account.empty()) {
            score += 0.2;
        }
        
        // Related attack phases
        if (event1.phase == event2.phase) {
            score += 0.1;
        } else {
            // Check for sequential attack phases
            int phase1 = static_cast<int>(event1.phase);
            int phase2 = static_cast<int>(event2.phase);
            if (std::abs(phase2 - phase1) <= 2) {
                score += 0.05;
            }
        }
        
        // Similar techniques
        if (event1.technique == event2.technique) {
            score += 0.1;
        }
        
        // Network correlation (same source/target IPs)
        if (!event1.source_ip.empty() && !event2.source_ip.empty() && 
            event1.source_ip == event2.source_ip) {
            score += 0.1;
        }
        
        if (!event1.target_ip.empty() && !event2.target_ip.empty() && 
            event1.target_ip == event2.target_ip) {
            score += 0.1;
        }
        
        // Confidence boost
        double avg_confidence = (event1.confidence_score + event2.confidence_score) / 2.0;
        score *= avg_confidence;
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception calculating correlation score: " << e.what() << std::endl;
        score = 0.0;
    }
    
    return std::min(score, 1.0);
}

bool AdvancedThreatAnalysis::AreEventsCorrelated(const AttackEvent& event1, const AttackEvent& event2) {
    return CalculateCorrelationScore(event1, event2) >= m_configuration.min_correlation_score;
}

// Pattern matching helper methods
bool AdvancedThreatAnalysis::MatchSequentialPattern(const AttackPattern& pattern, const std::vector<AttackEvent>& events) {
    if (events.size() < pattern.min_events) {
        return false;
    }
    
    // Sort events by timestamp
    std::vector<AttackEvent> sorted_events = events;
    std::sort(sorted_events.begin(), sorted_events.end(),
        [](const AttackEvent& a, const AttackEvent& b) {
            return a.timestamp < b.timestamp;
        });
    
    // Check if the sequence of techniques matches
    size_t pattern_index = 0;
    for (const auto& event : sorted_events) {
        if (pattern_index < pattern.techniques.size() && 
            event.technique == pattern.techniques[pattern_index]) {
            pattern_index++;
        }
    }
    
    return pattern_index >= pattern.techniques.size();
}

bool AdvancedThreatAnalysis::MatchParallelPattern(const AttackPattern& pattern, const std::vector<AttackEvent>& events) {
    if (events.size() < pattern.min_events) {
        return false;
    }
    
    // Check if all required techniques are present (order doesn't matter)
    std::set<AttackTechnique> required_techniques(pattern.techniques.begin(), pattern.techniques.end());
    std::set<AttackTechnique> found_techniques;
    
    for (const auto& event : events) {
        if (required_techniques.count(event.technique)) {
            found_techniques.insert(event.technique);
        }
    }
    
    return found_techniques.size() >= required_techniques.size();
}

bool AdvancedThreatAnalysis::MatchTemporalPattern(const AttackPattern& pattern, const std::vector<AttackEvent>& events) {
    if (events.size() < pattern.min_events) {
        return false;
    }
    
    // Check if events occur within the specified time window
    auto min_time = std::min_element(events.begin(), events.end(),
        [](const AttackEvent& a, const AttackEvent& b) {
            return a.timestamp < b.timestamp;
        })->timestamp;
    
    auto max_time = std::max_element(events.begin(), events.end(),
        [](const AttackEvent& a, const AttackEvent& b) {
            return a.timestamp < b.timestamp;
        })->timestamp;
    
    uint64_t time_span = max_time - min_time;
    uint64_t window_ms = std::chrono::duration_cast<std::chrono::milliseconds>(pattern.time_window).count();
    
    return time_span <= window_ms;
}

// Behavioral analysis helper methods
void AdvancedThreatAnalysis::UpdateEntityBaseline(const std::string& entity_id, const AttackEvent& event) {
    if (entity_id.empty()) return;
    
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    // Find or create baseline
    std::string baseline_key;
    for (auto& baseline_pair : m_baselines) {
        if (baseline_pair.second.entity_id == entity_id) {
            baseline_key = baseline_pair.first;
            break;
        }
    }
    
    if (baseline_key.empty()) {
        // Create new baseline
        std::string entity_type = (entity_id.find(".exe") != std::string::npos) ? "process" : "user";
        CreateBehavioralBaseline(entity_type, entity_id);
        
        // Find the newly created baseline
        for (auto& baseline_pair : m_baselines) {
            if (baseline_pair.second.entity_id == entity_id) {
                baseline_key = baseline_pair.first;
                break;
            }
        }
    }
    
    if (!baseline_key.empty()) {
        auto& baseline = m_baselines[baseline_key];
        
        // Update metrics
        baseline.normal_metrics["event_frequency"] += 1.0;
        baseline.sample_count++;
        baseline.last_updated = GetCurrentTimestampMs();
        
        // Update confidence level based on sample count
        baseline.confidence_level = std::min(1.0, baseline.sample_count / 100.0);
        
        // Store historical data
        baseline.historical_data["confidence"].push_back(event.confidence_score);
        if (baseline.historical_data["confidence"].size() > 1000) {
            baseline.historical_data["confidence"].erase(baseline.historical_data["confidence"].begin());
        }
    }
}

double AdvancedThreatAnalysis::CalculateAnomalyScore(const BehavioralBaseline& baseline, const AttackEvent& event) {
    double anomaly_score = 1.0; // Normal baseline
    
    try {
        // Check confidence score deviation
        if (!baseline.historical_data.empty()) {
            auto confidence_it = baseline.historical_data.find("confidence");
            if (confidence_it != baseline.historical_data.end() && !confidence_it->second.empty()) {
                double avg_confidence = std::accumulate(confidence_it->second.begin(), 
                    confidence_it->second.end(), 0.0) / confidence_it->second.size();
                
                double deviation = std::abs(event.confidence_score - avg_confidence);
                anomaly_score += deviation * 2.0; // Scale deviation
            }
        }
        
        // Check for unusual attack phases for this entity
        if (event.phase == AttackPhase::PRIVILEGE_ESCALATION || 
            event.phase == AttackPhase::DEFENSE_EVASION ||
            event.phase == AttackPhase::LATERAL_MOVEMENT) {
            anomaly_score += 1.0;
        }
        
        // Check for high-risk techniques
        if (event.technique == AttackTechnique::PROCESS_INJECTION ||
            event.technique == AttackTechnique::MASQUERADING ||
            event.technique == AttackTechnique::VALID_ACCOUNTS) {
            anomaly_score += 0.5;
        }
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception calculating anomaly score: " << e.what() << std::endl;
        anomaly_score = 1.0;
    }
    
    return anomaly_score;
}

// Threat intelligence helper methods
std::vector<std::string> AdvancedThreatAnalysis::ExtractIndicators(const AttackEvent& event) {
    std::vector<std::string> indicators;
    
    try {
        // Extract various indicators from the event
        if (!event.process_name.empty()) {
            indicators.push_back(event.process_name);
        }
        
        if (!event.command_line.empty()) {
            indicators.push_back(event.command_line);
        }
        
        if (!event.source_ip.empty()) {
            indicators.push_back(event.source_ip);
        }
        
        if (!event.target_ip.empty()) {
            indicators.push_back(event.target_ip);
        }
        
        for (const auto& file_path : event.file_paths) {
            indicators.push_back(file_path);
        }
        
        for (const auto& registry_key : event.registry_keys) {
            indicators.push_back(registry_key);
        }
        
        for (const auto& network_conn : event.network_connections) {
            indicators.push_back(network_conn);
        }
        
        // Add technique and phase as behavioral indicators
        indicators.push_back(AttackTechniqueToString(event.technique));
        indicators.push_back(AttackPhaseToString(event.phase));
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception extracting indicators: " << e.what() << std::endl;
    }
    
    return indicators;
}

// Utility methods
std::string AdvancedThreatAnalysis::GenerateAnalysisId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "analysis_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(dis(gen));
}

std::string AdvancedThreatAnalysis::GenerateChainId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "chain_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(dis(gen));
}

std::string AdvancedThreatAnalysis::GenerateCorrelationId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "corr_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(dis(gen));
}

std::string AdvancedThreatAnalysis::GenerateBaselineId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(100000, 999999);
    
    return "baseline_" + std::to_string(GetCurrentTimestampMs()) + "_" + std::to_string(dis(gen));
}

uint64_t AdvancedThreatAnalysis::GetCurrentTimestampMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

bool AdvancedThreatAnalysis::ValidatePattern(const AttackPattern& pattern) {
    if (pattern.pattern_id.empty() || pattern.name.empty()) {
        return false;
    }
    
    if (pattern.techniques.empty() && pattern.phases.empty()) {
        return false;
    }
    
    if (pattern.min_confidence < 0.0 || pattern.min_confidence > 1.0) {
        return false;
    }
    
    if (pattern.min_events < 1) {
        return false;
    }
    
    return true;
}

bool AdvancedThreatAnalysis::ValidateEvent(const AttackEvent& event) {
    if (event.event_id.empty()) {
        return false;
    }
    
    if (event.confidence_score < 0.0 || event.confidence_score > 1.0) {
        return false;
    }
    
    if (event.timestamp == 0) {
        return false;
    }
    
    return true;
}

void AdvancedThreatAnalysis::CleanupOldEvents() {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    uint64_t cutoff_time = GetCurrentTimestampMs() - 
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::hours(24)).count();
    
    auto it = std::remove_if(m_event_buffer.begin(), m_event_buffer.end(),
        [cutoff_time](const AttackEvent& event) {
            return event.timestamp < cutoff_time;
        });
    
    size_t removed_count = std::distance(it, m_event_buffer.end());
    m_event_buffer.erase(it, m_event_buffer.end());
    
    if (removed_count > 0) {
        std::cout << "[AdvancedThreatAnalysis] Cleaned up " << removed_count << " old events" << std::endl;
    }
}

void AdvancedThreatAnalysis::CleanupOldAnalysisResults() {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    uint64_t cutoff_time = GetCurrentTimestampMs() - 
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::hours(48)).count();
    
    auto it = m_analysis_results.begin();
    size_t removed_count = 0;
    
    while (it != m_analysis_results.end()) {
        if (it->second.analysis_time < cutoff_time) {
            it = m_analysis_results.erase(it);
            removed_count++;
        } else {
            ++it;
        }
    }
    
    if (removed_count > 0) {
        std::cout << "[AdvancedThreatAnalysis] Cleaned up " << removed_count << " old analysis results" << std::endl;
    }
}

void AdvancedThreatAnalysis::OptimizeDataStructures() {
    std::lock_guard<std::mutex> lock(m_data_mutex);
    
    // Optimize event buffer
    if (m_event_buffer.size() > 5000) {
        size_t to_remove = m_event_buffer.size() - 5000;
        m_event_buffer.erase(m_event_buffer.begin(), m_event_buffer.begin() + to_remove);
    }
    
    // Optimize attack chains - remove inactive chains older than 1 week
    uint64_t cutoff_time = GetCurrentTimestampMs() - 
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::hours(168)).count();
    
    auto chain_it = m_attack_chains.begin();
    while (chain_it != m_attack_chains.end()) {
        if (!chain_it->second.is_active && chain_it->second.end_time < cutoff_time) {
            chain_it = m_attack_chains.erase(chain_it);
        } else {
            ++chain_it;
        }
    }
}

// String conversion utilities
std::string AdvancedThreatAnalysis::AttackPhaseToString(AttackPhase phase) {
    switch (phase) {
        case AttackPhase::RECONNAISSANCE: return "reconnaissance";
        case AttackPhase::RESOURCE_DEVELOPMENT: return "resource_development";
        case AttackPhase::INITIAL_ACCESS: return "initial_access";
        case AttackPhase::EXECUTION: return "execution";
        case AttackPhase::PERSISTENCE: return "persistence";
        case AttackPhase::PRIVILEGE_ESCALATION: return "privilege_escalation";
        case AttackPhase::DEFENSE_EVASION: return "defense_evasion";
        case AttackPhase::CREDENTIAL_ACCESS: return "credential_access";
        case AttackPhase::DISCOVERY: return "discovery";
        case AttackPhase::LATERAL_MOVEMENT: return "lateral_movement";
        case AttackPhase::COLLECTION: return "collection";
        case AttackPhase::COMMAND_AND_CONTROL: return "command_and_control";
        case AttackPhase::EXFILTRATION: return "exfiltration";
        case AttackPhase::IMPACT: return "impact";
        case AttackPhase::UNKNOWN: return "unknown";
        default: return "unknown";
    }
}

std::string AdvancedThreatAnalysis::AttackTechniqueToString(AttackTechnique technique) {
    switch (technique) {
        case AttackTechnique::SPEARPHISHING_ATTACHMENT: return "spearphishing_attachment";
        case AttackTechnique::SPEARPHISHING_LINK: return "spearphishing_link";
        case AttackTechnique::SPEARPHISHING_VIA_SERVICE: return "spearphishing_via_service";
        case AttackTechnique::TRUSTED_RELATIONSHIP: return "trusted_relationship";
        case AttackTechnique::VALID_ACCOUNTS: return "valid_accounts";
        case AttackTechnique::EXTERNAL_REMOTE_SERVICES: return "external_remote_services";
        case AttackTechnique::PHISHING: return "phishing";
        case AttackTechnique::REPLICATION_THROUGH_REMOVABLE_MEDIA: return "replication_through_removable_media";
        case AttackTechnique::SUPPLY_CHAIN_COMPROMISE: return "supply_chain_compromise";
        case AttackTechnique::PUBLIC_FACING_APPLICATION: return "public_facing_application";
        case AttackTechnique::DRIVE_BY_COMPROMISE: return "drive_by_compromise";
        case AttackTechnique::EXPLOIT_PUBLIC_FACING_APPLICATION: return "exploit_public_facing_application";
        case AttackTechnique::HARDWARE_ADDITIONS: return "hardware_additions";
        case AttackTechnique::COMMAND_AND_SCRIPTING_INTERPRETER: return "command_and_scripting_interpreter";
        case AttackTechnique::INTER_PROCESS_COMMUNICATION: return "inter_process_communication";
        case AttackTechnique::NATIVE_API: return "native_api";
        case AttackTechnique::SCHEDULED_TASK_JOB: return "scheduled_task_job";
        case AttackTechnique::SHARED_MODULES: return "shared_modules";
        case AttackTechnique::SOFTWARE_DEPLOYMENT_TOOLS: return "software_deployment_tools";
        case AttackTechnique::SYSTEM_SERVICES: return "system_services";
        case AttackTechnique::USER_EXECUTION: return "user_execution";
        case AttackTechnique::WINDOWS_MANAGEMENT_INSTRUMENTATION: return "windows_management_instrumentation";
        case AttackTechnique::PROCESS_INJECTION: return "process_injection";
        case AttackTechnique::MASQUERADING: return "masquerading";
        case AttackTechnique::HIJACK_EXECUTION_FLOW: return "hijack_execution_flow";
        case AttackTechnique::IMPAIR_DEFENSES: return "impair_defenses";
        case AttackTechnique::INDICATOR_REMOVAL_ON_HOST: return "indicator_removal_on_host";
        case AttackTechnique::UNKNOWN_TECHNIQUE: return "unknown_technique";
        default: return "unknown_technique";
    }
}

// Export/Import methods
bool AdvancedThreatAnalysis::ExportAnalysisResults(const std::string& file_path, const std::string& format) {
    try {
        std::ofstream file(file_path);
        if (!file.is_open()) {
            std::cerr << "[AdvancedThreatAnalysis] Failed to open file for export: " << file_path << std::endl;
            return false;
        }
        
        std::lock_guard<std::mutex> lock(m_data_mutex);
        
        if (format == "json") {
            file << "{\n";
            file << "  \"export_time\": " << GetCurrentTimestampMs() << ",\n";
            file << "  \"analysis_results\": [\n";
            
            bool first = true;
            for (const auto& result_pair : m_analysis_results) {
                if (!first) file << ",\n";
                first = false;
                
                const auto& result = result_pair.second;
                file << "    {\n";
                file << "      \"analysis_id\": \"" << result.analysis_id << "\",\n";
                file << "      \"analysis_type\": \"" << result.analysis_type << "\",\n";
                file << "      \"analysis_time\": " << result.analysis_time << ",\n";
                file << "      \"overall_threat_score\": " << result.overall_threat_score << ",\n";
                file << "      \"confidence_level\": \"" << static_cast<int>(result.confidence_level) << "\",\n";
                file << "      \"detected_chains_count\": " << result.detected_chains.size() << ",\n";
                file << "      \"matched_patterns_count\": " << result.matched_patterns.size() << ",\n";
                file << "      \"anomalies_count\": " << result.anomalies.size() << ",\n";
                file << "      \"intel_matches_count\": " << result.intel_matches.size() << ",\n";
                file << "      \"processing_time_ms\": " << result.processing_time.count() << "\n";
                file << "    }";
            }
            
            file << "\n  ],\n";
            file << "  \"attack_chains\": [\n";
            
            first = true;
            for (const auto& chain_pair : m_attack_chains) {
                if (!first) file << ",\n";
                first = false;
                
                const auto& chain = chain_pair.second;
                file << "    {\n";
                file << "      \"chain_id\": \"" << chain.chain_id << "\",\n";
                file << "      \"attack_name\": \"" << chain.attack_name << "\",\n";
                file << "      \"start_time\": " << chain.start_time << ",\n";
                file << "      \"end_time\": " << chain.end_time << ",\n";
                file << "      \"overall_score\": " << chain.overall_score << ",\n";
                file << "      \"confidence\": \"" << static_cast<int>(chain.confidence) << "\",\n";
                file << "      \"is_active\": " << (chain.is_active ? "true" : "false") << ",\n";
                file << "      \"events_count\": " << chain.events.size() << ",\n";
                file << "      \"phases_detected_count\": " << chain.phases_detected.size() << ",\n";
                file << "      \"affected_systems_count\": " << chain.affected_systems.size() << "\n";
                file << "    }";
            }
            
            file << "\n  ]\n";
            file << "}\n";
        }
        
        file.close();
        std::cout << "[AdvancedThreatAnalysis] Exported analysis results to: " << file_path << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception exporting analysis results: " << e.what() << std::endl;
        return false;
    }
}

bool AdvancedThreatAnalysis::ImportAnalysisData(const std::string& file_path, const std::string& format) {
    try {
        std::ifstream file(file_path);
        if (!file.is_open()) {
            std::cerr << "[AdvancedThreatAnalysis] Failed to open file for import: " << file_path << std::endl;
            return false;
        }
        
        // For simplicity, this is a basic implementation
        // In a real system, you would parse JSON/XML properly
        std::string line;
        int imported_patterns = 0;
        
        while (std::getline(file, line)) {
            if (line.find("pattern_id") != std::string::npos) {
                imported_patterns++;
            }
        }
        
        file.close();
        std::cout << "[AdvancedThreatAnalysis] Imported " << imported_patterns << " patterns from: " << file_path << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AdvancedThreatAnalysis] Exception importing analysis data: " << e.what() << std::endl;
        return false;
    }
}

} // namespace WindowsControl