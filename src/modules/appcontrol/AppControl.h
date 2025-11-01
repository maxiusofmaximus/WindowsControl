/*
 * WindowsControl Security Suite - Application Control Module
 * Advanced application execution control with whitelist/blacklist management
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#pragma once

#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <thread>
#include <mutex>
#include <atomic>
#include <chrono>
#include <functional>
#include <queue>
#include <regex>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace WindowsControl {

// Forward declarations
class SecurityEngine;
class ProcessMonitor;

// Enumerations
enum class AppControlAction {
    ALLOW,
    BLOCK,
    QUARANTINE,
    TERMINATE,
    SUSPEND,
    LOG_ONLY,
    PROMPT_USER,
    SANDBOX
};

enum class AppControlPolicy {
    WHITELIST_ONLY,     // Only whitelisted apps allowed
    BLACKLIST_BLOCK,    // Block blacklisted apps
    SIGNATURE_REQUIRED, // Require digital signature
    HYBRID_MODE,        // Combination of policies
    LEARNING_MODE,      // Learn and build whitelist
    DISABLED            // No control
};

enum class TrustLevel {
    UNKNOWN,
    UNTRUSTED,
    LOW_TRUST,
    MEDIUM_TRUST,
    HIGH_TRUST,
    SYSTEM_TRUST
};

enum class SignatureStatus {
    NOT_SIGNED,
    VALID_SIGNATURE,
    INVALID_SIGNATURE,
    EXPIRED_SIGNATURE,
    REVOKED_SIGNATURE,
    UNKNOWN_CA,
    TRUSTED_CA
};

enum class ApplicationCategory {
    UNKNOWN,
    SYSTEM_APPLICATION,
    SECURITY_SOFTWARE,
    BROWSER,
    OFFICE_SUITE,
    DEVELOPMENT_TOOL,
    MEDIA_PLAYER,
    GAME,
    UTILITY,
    MALWARE,
    POTENTIALLY_UNWANTED
};

enum class ExecutionContext {
    USER_INITIATED,
    SYSTEM_SERVICE,
    SCHEDULED_TASK,
    STARTUP_PROGRAM,
    SCRIPT_EXECUTION,
    REMOTE_EXECUTION,
    INJECTION_ATTEMPT
};

// Structures
struct ApplicationInfo {
    std::string file_path;
    std::string file_name;
    std::string company_name;
    std::string product_name;
    std::string version;
    std::string description;
    std::string file_hash_md5;
    std::string file_hash_sha1;
    std::string file_hash_sha256;
    DWORD file_size;
    FILETIME creation_time;
    FILETIME modification_time;
    SignatureStatus signature_status;
    std::string certificate_issuer;
    std::string certificate_subject;
    TrustLevel trust_level;
    ApplicationCategory category;
    std::vector<std::string> tags;
    uint64_t first_seen;
    uint64_t last_seen;
    uint32_t execution_count;
    bool is_system_file;
    bool is_signed;
    bool is_trusted;
};

struct ExecutionAttempt {
    std::string application_path;
    std::string command_line;
    DWORD process_id;
    DWORD parent_process_id;
    std::string parent_process_name;
    ExecutionContext context;
    AppControlAction action_taken;
    std::string reason;
    uint64_t timestamp;
    std::string user_account;
    bool was_blocked;
    TrustLevel trust_level;
};

struct PolicyRule {
    std::string rule_id;
    std::string name;
    std::string description;
    AppControlAction action;
    std::vector<std::string> file_paths;
    std::vector<std::string> file_hashes;
    std::vector<std::string> certificates;
    std::vector<std::string> publishers;
    std::vector<ApplicationCategory> categories;
    std::regex path_pattern;
    bool enabled;
    uint32_t priority;
    uint64_t created_time;
    uint64_t modified_time;
    std::string created_by;
};

struct AppControlStatistics {
    uint64_t total_executions;
    uint64_t blocked_executions;
    uint64_t allowed_executions;
    uint64_t quarantined_executions;
    uint64_t whitelisted_apps;
    uint64_t blacklisted_apps;
    uint64_t unknown_apps;
    uint64_t signed_apps;
    uint64_t unsigned_apps;
    uint64_t policy_violations;
    uint64_t false_positives;
    uint64_t last_update_time;
    double block_rate;
    double false_positive_rate;
};

struct LearningModeData {
    std::unordered_map<std::string, uint32_t> execution_frequency;
    std::unordered_map<std::string, std::vector<std::string>> command_line_patterns;
    std::unordered_map<std::string, TrustLevel> trust_assessments;
    std::unordered_set<std::string> auto_whitelist_candidates;
    uint64_t learning_start_time;
    uint64_t learning_duration_ms;
    bool learning_active;
};

// Callback types
using ExecutionCallback = std::function<void(const ExecutionAttempt&)>;
using PolicyViolationCallback = std::function<void(const ExecutionAttempt&, const PolicyRule&)>;
using TrustLevelChangeCallback = std::function<void(const ApplicationInfo&, TrustLevel old_level, TrustLevel new_level)>;
using LearningModeCallback = std::function<void(const LearningModeData&)>;

class AppControl {
public:
    AppControl();
    ~AppControl();

    // Core functionality
    bool Initialize();
    bool Start();
    bool Stop();
    void Shutdown();
    bool IsRunning() const { return m_running; }

    // Policy management
    bool SetPolicy(AppControlPolicy policy);
    AppControlPolicy GetCurrentPolicy() const { return m_current_policy; }
    bool AddPolicyRule(const PolicyRule& rule);
    bool RemovePolicyRule(const std::string& rule_id);
    bool UpdatePolicyRule(const PolicyRule& rule);
    std::vector<PolicyRule> GetPolicyRules() const;
    bool EnableRule(const std::string& rule_id);
    bool DisableRule(const std::string& rule_id);

    // Whitelist/Blacklist management
    bool AddToWhitelist(const std::string& file_path);
    bool AddToWhitelist(const ApplicationInfo& app_info);
    bool RemoveFromWhitelist(const std::string& file_path);
    bool AddToBlacklist(const std::string& file_path);
    bool AddToBlacklist(const ApplicationInfo& app_info);
    bool RemoveFromBlacklist(const std::string& file_path);
    bool IsWhitelisted(const std::string& file_path) const;
    bool IsBlacklisted(const std::string& file_path) const;
    std::vector<std::string> GetWhitelist() const;
    std::vector<std::string> GetBlacklist() const;
    bool ClearWhitelist();
    bool ClearBlacklist();

    // Trust management
    bool SetTrustLevel(const std::string& file_path, TrustLevel level);
    TrustLevel GetTrustLevel(const std::string& file_path) const;
    bool AddTrustedPublisher(const std::string& publisher);
    bool RemoveTrustedPublisher(const std::string& publisher);
    std::vector<std::string> GetTrustedPublishers() const;

    // Application analysis
    ApplicationInfo AnalyzeApplication(const std::string& file_path);
    SignatureStatus VerifySignature(const std::string& file_path);
    TrustLevel AssessTrustLevel(const ApplicationInfo& app_info);
    ApplicationCategory CategorizeApplication(const ApplicationInfo& app_info);
    bool IsSystemApplication(const std::string& file_path);

    // Execution control
    AppControlAction EvaluateExecution(const std::string& file_path, const std::string& command_line, ExecutionContext context);
    bool BlockExecution(DWORD process_id, const std::string& reason);
    bool TerminateProcess(DWORD process_id, const std::string& reason);
    bool SuspendProcess(DWORD process_id);
    bool ResumeProcess(DWORD process_id);
    bool QuarantineApplication(const std::string& file_path);

    // Learning mode
    bool EnableLearningMode(uint64_t duration_ms = 0);
    bool DisableLearningMode();
    bool IsLearningModeActive() const { return m_learning_data.learning_active; }
    LearningModeData GetLearningData() const;
    bool ApplyLearningResults();
    bool ExportLearningResults(const std::string& file_path);

    // Monitoring and reporting
    std::vector<ExecutionAttempt> GetRecentExecutions(uint32_t count = 100) const;
    std::vector<ExecutionAttempt> GetBlockedExecutions(uint32_t count = 100) const;
    AppControlStatistics GetStatistics() const;
    bool ExportExecutionLog(const std::string& file_path);
    bool ExportPolicyConfiguration(const std::string& file_path);
    bool ImportPolicyConfiguration(const std::string& file_path);

    // Real-time monitoring
    bool StartRealTimeMonitoring();
    bool StopRealTimeMonitoring();
    bool IsRealTimeMonitoringActive() const { return m_monitoring_active; }

    // Callbacks
    void SetExecutionCallback(ExecutionCallback callback) { m_execution_callback = callback; }
    void SetPolicyViolationCallback(PolicyViolationCallback callback) { m_policy_violation_callback = callback; }
    void SetTrustLevelChangeCallback(TrustLevelChangeCallback callback) { m_trust_change_callback = callback; }
    void SetLearningModeCallback(LearningModeCallback callback) { m_learning_callback = callback; }

    // Configuration
    bool LoadConfiguration(const std::string& config_file);
    bool SaveConfiguration(const std::string& config_file);
    bool SetConfigurationValue(const std::string& key, const std::string& value);
    std::string GetConfigurationValue(const std::string& key) const;

    // Cache management
    bool RefreshApplicationCache();
    bool ClearApplicationCache();
    size_t GetCacheSize() const;

private:
    // Internal state
    std::atomic<bool> m_initialized;
    std::atomic<bool> m_running;
    std::atomic<bool> m_shutdown_requested;
    std::atomic<bool> m_monitoring_active;
    AppControlPolicy m_current_policy;

    // Data structures
    std::unordered_map<std::string, ApplicationInfo> m_application_cache;
    std::unordered_set<std::string> m_whitelist;
    std::unordered_set<std::string> m_blacklist;
    std::unordered_map<std::string, TrustLevel> m_trust_levels;
    std::unordered_set<std::string> m_trusted_publishers;
    std::vector<PolicyRule> m_policy_rules;
    std::queue<ExecutionAttempt> m_execution_history;
    LearningModeData m_learning_data;
    AppControlStatistics m_statistics;

    // Threading
    std::vector<std::thread> m_worker_threads;
    std::thread m_monitoring_thread;
    std::thread m_learning_thread;

    // Synchronization
    mutable std::mutex m_mutex;
    mutable std::mutex m_cache_mutex;
    mutable std::mutex m_whitelist_mutex;
    mutable std::mutex m_blacklist_mutex;
    mutable std::mutex m_trust_mutex;
    mutable std::mutex m_policy_mutex;
    mutable std::mutex m_execution_mutex;
    mutable std::mutex m_learning_mutex;
    mutable std::mutex m_statistics_mutex;

    // Callbacks
    ExecutionCallback m_execution_callback;
    PolicyViolationCallback m_policy_violation_callback;
    TrustLevelChangeCallback m_trust_change_callback;
    LearningModeCallback m_learning_callback;

    // Configuration
    std::unordered_map<std::string, std::string> m_configuration;

    // Internal methods
    bool InitializeWinTrust();
    bool LoadDefaultConfiguration();
    bool LoadApplicationDatabase();
    bool SaveApplicationDatabase();
    bool LoadPolicyRules();
    bool SavePolicyRules();

    // Process monitoring
    void ProcessMonitoringThread();
    void ProcessCreationCallback(DWORD process_id, const std::string& file_path, const std::string& command_line);
    bool InstallProcessCreationHook();
    bool RemoveProcessCreationHook();

    // Application analysis helpers
    std::string CalculateFileHash(const std::string& file_path, const std::string& algorithm);
    bool GetFileVersionInfo(const std::string& file_path, ApplicationInfo& app_info);
    bool GetCertificateInfo(const std::string& file_path, ApplicationInfo& app_info);
    ApplicationCategory DetectApplicationCategory(const ApplicationInfo& app_info);

    // Policy evaluation
    AppControlAction EvaluatePolicyRules(const ApplicationInfo& app_info, ExecutionContext context);
    bool MatchesPolicyRule(const PolicyRule& rule, const ApplicationInfo& app_info);
    PolicyRule* FindMatchingRule(const ApplicationInfo& app_info);

    // Learning mode helpers
    void LearningModeThread();
    void UpdateLearningData(const ExecutionAttempt& attempt);
    void AnalyzeLearningPatterns();
    TrustLevel CalculateTrustFromLearning(const std::string& file_path);

    // Utility methods
    std::string GetProcessCommandLine(DWORD process_id);
    std::string GetProcessOwner(DWORD process_id);
    ExecutionContext DetermineExecutionContext(DWORD process_id, DWORD parent_process_id);
    uint64_t GetCurrentTimestampMs();
    void LogExecutionAttempt(const ExecutionAttempt& attempt);
    void UpdateStatistics(const ExecutionAttempt& attempt);

    // Cleanup
    void CleanupResources();
    void StopWorkerThreads();

    // Static members for global state
    static std::atomic<bool> s_shutdown_requested;
};

} // namespace WindowsControl