/*
 * WindowsControl Security Suite - Application Control Implementation
 * Advanced application execution control with whitelist/blacklist management
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "AppControl.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <iomanip>
#include <filesystem>
#include <random>
#include <openssl/md5.h>
#include <openssl/sha.h>

#pragma comment(lib, "version.lib")
#pragma comment(lib, "advapi32.lib")

namespace WindowsControl {

// Static member initialization
std::atomic<bool> AppControl::s_shutdown_requested{false};

AppControl::AppControl()
    : m_initialized(false)
    , m_running(false)
    , m_shutdown_requested(false)
    , m_monitoring_active(false)
    , m_current_policy(AppControlPolicy::HYBRID_MODE) {
    
    // Initialize statistics
    memset(&m_statistics, 0, sizeof(m_statistics));
    m_statistics.last_update_time = GetCurrentTimestampMs();
    
    // Initialize learning mode data
    m_learning_data.learning_active = false;
    m_learning_data.learning_start_time = 0;
    m_learning_data.learning_duration_ms = 0;
}

AppControl::~AppControl() {
    Shutdown();
}

bool AppControl::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_initialized) {
        return true;
    }
    
    std::cout << "[AppControl] Initializing application control module..." << std::endl;
    
    try {
        // Create necessary directories
        std::filesystem::create_directories("data/appcontrol");
        std::filesystem::create_directories("data/appcontrol/policies");
        std::filesystem::create_directories("data/appcontrol/logs");
        std::filesystem::create_directories("data/appcontrol/quarantine");
        
        // Initialize WinTrust
        if (!InitializeWinTrust()) {
            std::cerr << "[AppControl] Failed to initialize WinTrust" << std::endl;
            return false;
        }
        
        // Load default configuration
        if (!LoadDefaultConfiguration()) {
            std::cerr << "[AppControl] Failed to load default configuration" << std::endl;
            return false;
        }
        
        // Load application database
        LoadApplicationDatabase();
        
        // Load policy rules
        LoadPolicyRules();
        
        // Install process creation hook
        if (!InstallProcessCreationHook()) {
            std::cerr << "[AppControl] Failed to install process creation hook" << std::endl;
            return false;
        }
        
        m_initialized = true;
        std::cout << "[AppControl] Application control module initialized successfully" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AppControl] Exception during initialization: " << e.what() << std::endl;
        return false;
    }
}

bool AppControl::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_initialized) {
        std::cerr << "[AppControl] Module not initialized" << std::endl;
        return false;
    }
    
    if (m_running) {
        return true;
    }
    
    std::cout << "[AppControl] Starting application control..." << std::endl;
    
    try {
        m_shutdown_requested = false;
        
        // Start monitoring thread
        m_monitoring_thread = std::thread(&AppControl::ProcessMonitoringThread, this);
        
        // Start learning mode thread if active
        if (m_learning_data.learning_active) {
            m_learning_thread = std::thread(&AppControl::LearningModeThread, this);
        }
        
        m_running = true;
        std::cout << "[AppControl] Application control started successfully" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AppControl] Exception starting application control: " << e.what() << std::endl;
        return false;
    }
}

bool AppControl::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_running) {
        return true;
    }
    
    std::cout << "[AppControl] Stopping application control..." << std::endl;
    
    m_shutdown_requested = true;
    m_monitoring_active = false;
    
    // Stop worker threads
    StopWorkerThreads();
    
    m_running = false;
    std::cout << "[AppControl] Application control stopped" << std::endl;
    
    return true;
}

void AppControl::Shutdown() {
    if (!m_initialized) {
        return;
    }
    
    std::cout << "[AppControl] Shutting down application control..." << std::endl;
    
    Stop();
    
    // Remove process creation hook
    RemoveProcessCreationHook();
    
    // Save data
    SaveApplicationDatabase();
    SavePolicyRules();
    
    // Cleanup resources
    CleanupResources();
    
    m_initialized = false;
    std::cout << "[AppControl] Application control shutdown complete" << std::endl;
}

// Policy management
bool AppControl::SetPolicy(AppControlPolicy policy) {
    std::lock_guard<std::mutex> lock(m_policy_mutex);
    
    m_current_policy = policy;
    
    std::cout << "[AppControl] Policy changed to: ";
    switch (policy) {
        case AppControlPolicy::WHITELIST_ONLY:
            std::cout << "Whitelist Only";
            break;
        case AppControlPolicy::BLACKLIST_BLOCK:
            std::cout << "Blacklist Block";
            break;
        case AppControlPolicy::SIGNATURE_REQUIRED:
            std::cout << "Signature Required";
            break;
        case AppControlPolicy::HYBRID_MODE:
            std::cout << "Hybrid Mode";
            break;
        case AppControlPolicy::LEARNING_MODE:
            std::cout << "Learning Mode";
            EnableLearningMode();
            break;
        case AppControlPolicy::DISABLED:
            std::cout << "Disabled";
            break;
    }
    std::cout << std::endl;
    
    return true;
}

bool AppControl::AddPolicyRule(const PolicyRule& rule) {
    std::lock_guard<std::mutex> lock(m_policy_mutex);
    
    // Check if rule already exists
    for (const auto& existing_rule : m_policy_rules) {
        if (existing_rule.rule_id == rule.rule_id) {
            std::cerr << "[AppControl] Rule with ID " << rule.rule_id << " already exists" << std::endl;
            return false;
        }
    }
    
    m_policy_rules.push_back(rule);
    
    // Sort rules by priority
    std::sort(m_policy_rules.begin(), m_policy_rules.end(),
        [](const PolicyRule& a, const PolicyRule& b) {
            return a.priority < b.priority;
        });
    
    std::cout << "[AppControl] Added policy rule: " << rule.name << std::endl;
    return true;
}

bool AppControl::RemovePolicyRule(const std::string& rule_id) {
    std::lock_guard<std::mutex> lock(m_policy_mutex);
    
    auto it = std::remove_if(m_policy_rules.begin(), m_policy_rules.end(),
        [&rule_id](const PolicyRule& rule) {
            return rule.rule_id == rule_id;
        });
    
    if (it != m_policy_rules.end()) {
        m_policy_rules.erase(it, m_policy_rules.end());
        std::cout << "[AppControl] Removed policy rule: " << rule_id << std::endl;
        return true;
    }
    
    return false;
}

// Whitelist/Blacklist management
bool AppControl::AddToWhitelist(const std::string& file_path) {
    std::lock_guard<std::mutex> lock(m_whitelist_mutex);
    
    std::string normalized_path = file_path;
    std::transform(normalized_path.begin(), normalized_path.end(), normalized_path.begin(), ::tolower);
    
    m_whitelist.insert(normalized_path);
    
    std::cout << "[AppControl] Added to whitelist: " << file_path << std::endl;
    return true;
}

bool AppControl::AddToBlacklist(const std::string& file_path) {
    std::lock_guard<std::mutex> lock(m_blacklist_mutex);
    
    std::string normalized_path = file_path;
    std::transform(normalized_path.begin(), normalized_path.end(), normalized_path.begin(), ::tolower);
    
    m_blacklist.insert(normalized_path);
    
    std::cout << "[AppControl] Added to blacklist: " << file_path << std::endl;
    return true;
}

bool AppControl::IsWhitelisted(const std::string& file_path) const {
    std::lock_guard<std::mutex> lock(m_whitelist_mutex);
    
    std::string normalized_path = file_path;
    std::transform(normalized_path.begin(), normalized_path.end(), normalized_path.begin(), ::tolower);
    
    return m_whitelist.find(normalized_path) != m_whitelist.end();
}

bool AppControl::IsBlacklisted(const std::string& file_path) const {
    std::lock_guard<std::mutex> lock(m_blacklist_mutex);
    
    std::string normalized_path = file_path;
    std::transform(normalized_path.begin(), normalized_path.end(), normalized_path.begin(), ::tolower);
    
    return m_blacklist.find(normalized_path) != m_blacklist.end();
}

// Application analysis
ApplicationInfo AppControl::AnalyzeApplication(const std::string& file_path) {
    ApplicationInfo app_info = {};
    
    try {
        // Check cache first
        {
            std::lock_guard<std::mutex> lock(m_cache_mutex);
            auto it = m_application_cache.find(file_path);
            if (it != m_application_cache.end()) {
                return it->second;
            }
        }
        
        app_info.file_path = file_path;
        app_info.file_name = std::filesystem::path(file_path).filename().string();
        
        // Get file attributes
        WIN32_FILE_ATTRIBUTE_DATA file_data;
        if (GetFileAttributesExA(file_path.c_str(), GetFileExInfoStandard, &file_data)) {
            app_info.file_size = (static_cast<DWORD64>(file_data.nFileSizeHigh) << 32) | file_data.nFileSizeLow;
            app_info.creation_time = file_data.ftCreationTime;
            app_info.modification_time = file_data.ftLastWriteTime;
        }
        
        // Calculate file hashes
        app_info.file_hash_md5 = CalculateFileHash(file_path, "MD5");
        app_info.file_hash_sha1 = CalculateFileHash(file_path, "SHA1");
        app_info.file_hash_sha256 = CalculateFileHash(file_path, "SHA256");
        
        // Get version information
        GetFileVersionInfo(file_path, app_info);
        
        // Verify signature
        app_info.signature_status = VerifySignature(file_path);
        GetCertificateInfo(file_path, app_info);
        
        // Determine if system file
        app_info.is_system_file = IsSystemApplication(file_path);
        app_info.is_signed = (app_info.signature_status == SignatureStatus::VALID_SIGNATURE);
        
        // Assess trust level
        app_info.trust_level = AssessTrustLevel(app_info);
        
        // Categorize application
        app_info.category = CategorizeApplication(app_info);
        
        // Set timestamps
        app_info.first_seen = GetCurrentTimestampMs();
        app_info.last_seen = app_info.first_seen;
        app_info.execution_count = 0;
        
        // Cache the result
        {
            std::lock_guard<std::mutex> lock(m_cache_mutex);
            m_application_cache[file_path] = app_info;
        }
        
    } catch (const std::exception& e) {
        std::cerr << "[AppControl] Exception analyzing application " << file_path << ": " << e.what() << std::endl;
    }
    
    return app_info;
}

SignatureStatus AppControl::VerifySignature(const std::string& file_path) {
    try {
        WINTRUST_FILE_INFO file_info = {};
        file_info.cbStruct = sizeof(WINTRUST_FILE_INFO);
        
        std::wstring wide_path(file_path.begin(), file_path.end());
        file_info.pcwszFilePath = wide_path.c_str();
        file_info.hFile = NULL;
        file_info.pgKnownSubject = NULL;
        
        WINTRUST_DATA trust_data = {};
        trust_data.cbStruct = sizeof(WINTRUST_DATA);
        trust_data.pPolicyCallbackData = NULL;
        trust_data.pSIPClientData = NULL;
        trust_data.dwUIChoice = WTD_UI_NONE;
        trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
        trust_data.dwUnionChoice = WTD_CHOICE_FILE;
        trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
        trust_data.hWVTStateData = NULL;
        trust_data.pwszURLReference = NULL;
        trust_data.dwProvFlags = WTD_SAFER_FLAG;
        trust_data.dwUIContext = 0;
        trust_data.pFile = &file_info;
        
        GUID policy_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        
        LONG result = WinVerifyTrust(NULL, &policy_guid, &trust_data);
        
        // Clean up
        trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(NULL, &policy_guid, &trust_data);
        
        switch (result) {
            case ERROR_SUCCESS:
                return SignatureStatus::VALID_SIGNATURE;
            case TRUST_E_NOSIGNATURE:
                return SignatureStatus::NOT_SIGNED;
            case TRUST_E_EXPLICIT_DISTRUST:
                return SignatureStatus::REVOKED_SIGNATURE;
            case TRUST_E_SUBJECT_NOT_TRUSTED:
                return SignatureStatus::UNKNOWN_CA;
            case CRYPT_E_SECURITY_SETTINGS:
                return SignatureStatus::INVALID_SIGNATURE;
            default:
                return SignatureStatus::INVALID_SIGNATURE;
        }
        
    } catch (const std::exception& e) {
        std::cerr << "[AppControl] Exception verifying signature for " << file_path << ": " << e.what() << std::endl;
        return SignatureStatus::UNKNOWN_CA;
    }
}

TrustLevel AppControl::AssessTrustLevel(const ApplicationInfo& app_info) {
    // System files get highest trust
    if (app_info.is_system_file) {
        return TrustLevel::SYSTEM_TRUST;
    }
    
    // Check if publisher is trusted
    for (const auto& publisher : m_trusted_publishers) {
        if (app_info.certificate_subject.find(publisher) != std::string::npos) {
            return TrustLevel::HIGH_TRUST;
        }
    }
    
    // Valid signature from known CA
    if (app_info.signature_status == SignatureStatus::VALID_SIGNATURE ||
        app_info.signature_status == SignatureStatus::TRUSTED_CA) {
        return TrustLevel::MEDIUM_TRUST;
    }
    
    // Check whitelist
    if (IsWhitelisted(app_info.file_path)) {
        return TrustLevel::HIGH_TRUST;
    }
    
    // Check blacklist
    if (IsBlacklisted(app_info.file_path)) {
        return TrustLevel::UNTRUSTED;
    }
    
    // Unsigned applications get low trust
    if (!app_info.is_signed) {
        return TrustLevel::LOW_TRUST;
    }
    
    return TrustLevel::UNKNOWN;
}

ApplicationCategory AppControl::CategorizeApplication(const ApplicationInfo& app_info) {
    std::string file_name = app_info.file_name;
    std::string company = app_info.company_name;
    std::string product = app_info.product_name;
    
    std::transform(file_name.begin(), file_name.end(), file_name.begin(), ::tolower);
    std::transform(company.begin(), company.end(), company.begin(), ::tolower);
    std::transform(product.begin(), product.end(), product.begin(), ::tolower);
    
    // System applications
    if (app_info.is_system_file || company.find("microsoft") != std::string::npos) {
        return ApplicationCategory::SYSTEM_APPLICATION;
    }
    
    // Security software
    if (company.find("symantec") != std::string::npos ||
        company.find("mcafee") != std::string::npos ||
        company.find("kaspersky") != std::string::npos ||
        product.find("antivirus") != std::string::npos ||
        product.find("security") != std::string::npos) {
        return ApplicationCategory::SECURITY_SOFTWARE;
    }
    
    // Browsers
    if (file_name.find("chrome") != std::string::npos ||
        file_name.find("firefox") != std::string::npos ||
        file_name.find("edge") != std::string::npos ||
        file_name.find("safari") != std::string::npos ||
        file_name.find("opera") != std::string::npos) {
        return ApplicationCategory::BROWSER;
    }
    
    // Office suite
    if (product.find("office") != std::string::npos ||
        file_name.find("word") != std::string::npos ||
        file_name.find("excel") != std::string::npos ||
        file_name.find("powerpoint") != std::string::npos) {
        return ApplicationCategory::OFFICE_SUITE;
    }
    
    // Development tools
    if (file_name.find("visual studio") != std::string::npos ||
        file_name.find("devenv") != std::string::npos ||
        file_name.find("code") != std::string::npos ||
        product.find("development") != std::string::npos) {
        return ApplicationCategory::DEVELOPMENT_TOOL;
    }
    
    return ApplicationCategory::UNKNOWN;
}

// Execution control
AppControlAction AppControl::EvaluateExecution(const std::string& file_path, const std::string& command_line, ExecutionContext context) {
    try {
        // Analyze the application
        ApplicationInfo app_info = AnalyzeApplication(file_path);
        
        // Check current policy
        switch (m_current_policy) {
            case AppControlPolicy::DISABLED:
                return AppControlAction::ALLOW;
                
            case AppControlPolicy::WHITELIST_ONLY:
                if (IsWhitelisted(file_path) || app_info.is_system_file) {
                    return AppControlAction::ALLOW;
                }
                return AppControlAction::BLOCK;
                
            case AppControlPolicy::BLACKLIST_BLOCK:
                if (IsBlacklisted(file_path)) {
                    return AppControlAction::BLOCK;
                }
                return AppControlAction::ALLOW;
                
            case AppControlPolicy::SIGNATURE_REQUIRED:
                if (app_info.signature_status == SignatureStatus::VALID_SIGNATURE ||
                    app_info.signature_status == SignatureStatus::TRUSTED_CA ||
                    app_info.is_system_file) {
                    return AppControlAction::ALLOW;
                }
                return AppControlAction::BLOCK;
                
            case AppControlPolicy::HYBRID_MODE:
                // Evaluate policy rules
                return EvaluatePolicyRules(app_info, context);
                
            case AppControlPolicy::LEARNING_MODE:
                // Allow but log for learning
                return AppControlAction::LOG_ONLY;
        }
        
        return AppControlAction::ALLOW;
        
    } catch (const std::exception& e) {
        std::cerr << "[AppControl] Exception evaluating execution: " << e.what() << std::endl;
        return AppControlAction::BLOCK; // Fail secure
    }
}

AppControlAction AppControl::EvaluatePolicyRules(const ApplicationInfo& app_info, ExecutionContext context) {
    std::lock_guard<std::mutex> lock(m_policy_mutex);
    
    // Check blacklist first
    if (IsBlacklisted(app_info.file_path)) {
        return AppControlAction::BLOCK;
    }
    
    // Check whitelist
    if (IsWhitelisted(app_info.file_path)) {
        return AppControlAction::ALLOW;
    }
    
    // Evaluate policy rules in priority order
    for (const auto& rule : m_policy_rules) {
        if (!rule.enabled) {
            continue;
        }
        
        if (MatchesPolicyRule(rule, app_info)) {
            return rule.action;
        }
    }
    
    // Default action based on trust level
    switch (app_info.trust_level) {
        case TrustLevel::SYSTEM_TRUST:
        case TrustLevel::HIGH_TRUST:
            return AppControlAction::ALLOW;
        case TrustLevel::MEDIUM_TRUST:
            return AppControlAction::ALLOW;
        case TrustLevel::LOW_TRUST:
            return AppControlAction::LOG_ONLY;
        case TrustLevel::UNTRUSTED:
            return AppControlAction::BLOCK;
        default:
            return AppControlAction::PROMPT_USER;
    }
}

bool AppControl::MatchesPolicyRule(const PolicyRule& rule, const ApplicationInfo& app_info) {
    // Check file paths
    for (const auto& path : rule.file_paths) {
        if (app_info.file_path == path) {
            return true;
        }
    }
    
    // Check file hashes
    for (const auto& hash : rule.file_hashes) {
        if (app_info.file_hash_md5 == hash ||
            app_info.file_hash_sha1 == hash ||
            app_info.file_hash_sha256 == hash) {
            return true;
        }
    }
    
    // Check certificates
    for (const auto& cert : rule.certificates) {
        if (app_info.certificate_subject.find(cert) != std::string::npos) {
            return true;
        }
    }
    
    // Check publishers
    for (const auto& publisher : rule.publishers) {
        if (app_info.company_name.find(publisher) != std::string::npos) {
            return true;
        }
    }
    
    // Check categories
    for (const auto& category : rule.categories) {
        if (app_info.category == category) {
            return true;
        }
    }
    
    // Check path pattern
    if (std::regex_match(app_info.file_path, rule.path_pattern)) {
        return true;
    }
    
    return false;
}

// Learning mode
bool AppControl::EnableLearningMode(uint64_t duration_ms) {
    std::lock_guard<std::mutex> lock(m_learning_mutex);
    
    m_learning_data.learning_active = true;
    m_learning_data.learning_start_time = GetCurrentTimestampMs();
    m_learning_data.learning_duration_ms = duration_ms;
    
    // Clear previous learning data
    m_learning_data.execution_frequency.clear();
    m_learning_data.command_line_patterns.clear();
    m_learning_data.trust_assessments.clear();
    m_learning_data.auto_whitelist_candidates.clear();
    
    std::cout << "[AppControl] Learning mode enabled";
    if (duration_ms > 0) {
        std::cout << " for " << duration_ms / 1000 << " seconds";
    }
    std::cout << std::endl;
    
    return true;
}

bool AppControl::DisableLearningMode() {
    std::lock_guard<std::mutex> lock(m_learning_mutex);
    
    m_learning_data.learning_active = false;
    
    std::cout << "[AppControl] Learning mode disabled" << std::endl;
    
    return true;
}

// Monitoring and reporting
AppControlStatistics AppControl::GetStatistics() const {
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    
    AppControlStatistics stats = m_statistics;
    
    // Calculate rates
    if (stats.total_executions > 0) {
        stats.block_rate = static_cast<double>(stats.blocked_executions) / stats.total_executions * 100.0;
    }
    
    return stats;
}

// Internal methods
bool AppControl::InitializeWinTrust() {
    try {
        // Initialize WinTrust subsystem
        // This is typically done automatically by the system
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AppControl] Exception initializing WinTrust: " << e.what() << std::endl;
        return false;
    }
}

bool AppControl::LoadDefaultConfiguration() {
    // Set default trusted publishers
    m_trusted_publishers.insert("Microsoft Corporation");
    m_trusted_publishers.insert("Microsoft Windows");
    m_trusted_publishers.insert("Adobe Systems Incorporated");
    m_trusted_publishers.insert("Google LLC");
    m_trusted_publishers.insert("Mozilla Corporation");
    
    // Set default configuration values
    m_configuration["max_cache_size"] = "10000";
    m_configuration["learning_mode_duration"] = "3600000"; // 1 hour
    m_configuration["auto_whitelist_threshold"] = "10";
    m_configuration["signature_check_enabled"] = "true";
    m_configuration["real_time_monitoring"] = "true";
    
    return true;
}

bool AppControl::LoadApplicationDatabase() {
    try {
        std::string db_path = "data/appcontrol/applications.db";
        
        if (!std::filesystem::exists(db_path)) {
            return true; // No database to load
        }
        
        std::ifstream file(db_path, std::ios::binary);
        if (!file.is_open()) {
            return false;
        }
        
        // Simple binary format for demonstration
        // In production, use a proper database like SQLite
        
        file.close();
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AppControl] Exception loading application database: " << e.what() << std::endl;
        return false;
    }
}

bool AppControl::SaveApplicationDatabase() {
    try {
        std::string db_path = "data/appcontrol/applications.db";
        
        std::ofstream file(db_path, std::ios::binary);
        if (!file.is_open()) {
            return false;
        }
        
        // Save application cache
        // In production, use a proper database
        
        file.close();
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AppControl] Exception saving application database: " << e.what() << std::endl;
        return false;
    }
}

void AppControl::ProcessMonitoringThread() {
    std::cout << "[AppControl] Process monitoring thread started" << std::endl;
    
    while (!m_shutdown_requested && m_monitoring_active) {
        try {
            // Monitor process creation events
            // This would typically use ETW (Event Tracing for Windows)
            // or WMI events for real-time process monitoring
            
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            
        } catch (const std::exception& e) {
            std::cerr << "[AppControl] Exception in monitoring thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[AppControl] Process monitoring thread stopped" << std::endl;
}

std::string AppControl::CalculateFileHash(const std::string& file_path, const std::string& algorithm) {
    try {
        std::ifstream file(file_path, std::ios::binary);
        if (!file.is_open()) {
            return "";
        }
        
        // Read file content
        std::vector<unsigned char> buffer((std::istreambuf_iterator<char>(file)),
                                         std::istreambuf_iterator<char>());
        
        if (algorithm == "MD5") {
            unsigned char hash[MD5_DIGEST_LENGTH];
            MD5(buffer.data(), buffer.size(), hash);
            
            std::stringstream ss;
            for (int i = 0; i < MD5_DIGEST_LENGTH; i++) {
                ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
            }
            return ss.str();
        }
        else if (algorithm == "SHA1") {
            unsigned char hash[SHA_DIGEST_LENGTH];
            SHA1(buffer.data(), buffer.size(), hash);
            
            std::stringstream ss;
            for (int i = 0; i < SHA_DIGEST_LENGTH; i++) {
                ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
            }
            return ss.str();
        }
        else if (algorithm == "SHA256") {
            unsigned char hash[SHA256_DIGEST_LENGTH];
            SHA256(buffer.data(), buffer.size(), hash);
            
            std::stringstream ss;
            for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
                ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
            }
            return ss.str();
        }
        
        return "";
        
    } catch (const std::exception& e) {
        std::cerr << "[AppControl] Exception calculating hash: " << e.what() << std::endl;
        return "";
    }
}

bool AppControl::GetFileVersionInfo(const std::string& file_path, ApplicationInfo& app_info) {
    try {
        DWORD version_info_size = GetFileVersionInfoSizeA(file_path.c_str(), NULL);
        if (version_info_size == 0) {
            return false;
        }
        
        std::vector<BYTE> version_info(version_info_size);
        if (!GetFileVersionInfoA(file_path.c_str(), 0, version_info_size, version_info.data())) {
            return false;
        }
        
        // Get company name
        LPVOID company_name;
        UINT company_name_len;
        if (VerQueryValueA(version_info.data(), "\\StringFileInfo\\040904b0\\CompanyName",
                          &company_name, &company_name_len)) {
            app_info.company_name = static_cast<char*>(company_name);
        }
        
        // Get product name
        LPVOID product_name;
        UINT product_name_len;
        if (VerQueryValueA(version_info.data(), "\\StringFileInfo\\040904b0\\ProductName",
                          &product_name, &product_name_len)) {
            app_info.product_name = static_cast<char*>(product_name);
        }
        
        // Get version
        LPVOID version;
        UINT version_len;
        if (VerQueryValueA(version_info.data(), "\\StringFileInfo\\040904b0\\ProductVersion",
                          &version, &version_len)) {
            app_info.version = static_cast<char*>(version);
        }
        
        // Get description
        LPVOID description;
        UINT description_len;
        if (VerQueryValueA(version_info.data(), "\\StringFileInfo\\040904b0\\FileDescription",
                          &description, &description_len)) {
            app_info.description = static_cast<char*>(description);
        }
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[AppControl] Exception getting version info: " << e.what() << std::endl;
        return false;
    }
}

bool AppControl::IsSystemApplication(const std::string& file_path) {
    std::string normalized_path = file_path;
    std::transform(normalized_path.begin(), normalized_path.end(), normalized_path.begin(), ::tolower);
    
    // Check system directories
    if (normalized_path.find("\\windows\\system32\\") != std::string::npos ||
        normalized_path.find("\\windows\\syswow64\\") != std::string::npos ||
        normalized_path.find("\\windows\\winsxs\\") != std::string::npos ||
        normalized_path.find("\\program files\\windows") != std::string::npos) {
        return true;
    }
    
    return false;
}

uint64_t AppControl::GetCurrentTimestampMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

void AppControl::StopWorkerThreads() {
    // Stop monitoring thread
    if (m_monitoring_thread.joinable()) {
        m_monitoring_thread.join();
    }
    
    // Stop learning thread
    if (m_learning_thread.joinable()) {
        m_learning_thread.join();
    }
    
    // Stop other worker threads
    for (auto& thread : m_worker_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_worker_threads.clear();
}

void AppControl::CleanupResources() {
    std::cout << "[AppControl] Cleaning up resources..." << std::endl;
    
    // Clear data structures
    {
        std::lock_guard<std::mutex> lock(m_cache_mutex);
        m_application_cache.clear();
    }
    
    {
        std::lock_guard<std::mutex> lock(m_whitelist_mutex);
        m_whitelist.clear();
    }
    
    {
        std::lock_guard<std::mutex> lock(m_blacklist_mutex);
        m_blacklist.clear();
    }
    
    {
        std::lock_guard<std::mutex> lock(m_trust_mutex);
        m_trust_levels.clear();
        m_trusted_publishers.clear();
    }
    
    {
        std::lock_guard<std::mutex> lock(m_policy_mutex);
        m_policy_rules.clear();
    }
    
    std::cout << "[AppControl] Resource cleanup complete" << std::endl;
}

// Stub implementations for missing methods
bool AppControl::InstallProcessCreationHook() {
    // In a real implementation, this would install a process creation hook
    // using techniques like ETW, WMI events, or kernel callbacks
    return true;
}

bool AppControl::RemoveProcessCreationHook() {
    // Remove the process creation hook
    return true;
}

bool AppControl::GetCertificateInfo(const std::string& file_path, ApplicationInfo& app_info) {
    // Extract certificate information from signed files
    // This would use CryptoAPI functions
    return true;
}

void AppControl::LearningModeThread() {
    // Learning mode processing thread
}

bool AppControl::LoadPolicyRules() {
    // Load policy rules from configuration
    return true;
}

bool AppControl::SavePolicyRules() {
    // Save policy rules to configuration
    return true;
}

} // namespace WindowsControl