#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <unordered_map>
#include <memory>
#include <functional>
#include <thread>
#include <mutex>
#include <atomic>
#include <queue>
#include <chrono>
#include <fstream>
#include <filesystem>
#include <regex>

namespace WindowsControl {

// Enumerations for Data Protection
enum class EncryptionAlgorithm {
    AES_128,
    AES_192,
    AES_256,
    CHACHA20,
    BLOWFISH,
    TWOFISH,
    RSA_2048,
    RSA_4096,
    ECC_P256,
    ECC_P384
};

enum class EncryptionMode {
    ECB,
    CBC,
    CFB,
    OFB,
    CTR,
    GCM,
    CCM
};

enum class KeyDerivationFunction {
    PBKDF2,
    SCRYPT,
    ARGON2,
    BCRYPT,
    HKDF
};

enum class DataClassification {
    PUBLIC,
    INTERNAL,
    CONFIDENTIAL,
    RESTRICTED,
    TOP_SECRET
};

enum class ProtectionLevel {
    NONE,
    BASIC,
    STANDARD,
    HIGH,
    MAXIMUM
};

enum class DataState {
    AT_REST,
    IN_TRANSIT,
    IN_USE,
    IN_MEMORY,
    ARCHIVED
};

enum class AccessLevel {
    READ_ONLY,
    READ_WRITE,
    WRITE_ONLY,
    EXECUTE,
    FULL_CONTROL,
    NO_ACCESS
};

enum class AuditAction {
    ACCESS_GRANTED,
    ACCESS_DENIED,
    DATA_ENCRYPTED,
    DATA_DECRYPTED,
    KEY_GENERATED,
    KEY_ROTATED,
    POLICY_APPLIED,
    VIOLATION_DETECTED
};

enum class ViolationType {
    UNAUTHORIZED_ACCESS,
    WEAK_ENCRYPTION,
    KEY_COMPROMISE,
    DATA_LEAK,
    POLICY_VIOLATION,
    INTEGRITY_FAILURE,
    SUSPICIOUS_ACTIVITY
};

enum class BackupType {
    FULL_BACKUP,
    INCREMENTAL,
    DIFFERENTIAL,
    SNAPSHOT,
    MIRROR
};

enum class CompressionType {
    NONE,
    GZIP,
    BZIP2,
    LZMA,
    LZ4,
    ZSTD
};

enum class WipeMethod {
    SIMPLE_OVERWRITE,
    DOD_3_PASS,
    DOD_7_PASS,
    GUTMANN_35_PASS,
    RANDOM_OVERWRITE,
    ZERO_FILL
};

// Data structures
struct EncryptionKey {
    std::string key_id;
    std::string algorithm;
    std::vector<uint8_t> key_data;
    std::vector<uint8_t> iv;
    std::vector<uint8_t> salt;
    uint64_t created_time;
    uint64_t expiry_time;
    bool is_active;
    std::string purpose;
    std::map<std::string, std::string> metadata;
};

struct DataPolicy {
    std::string policy_id;
    std::string name;
    std::string description;
    DataClassification classification;
    ProtectionLevel protection_level;
    EncryptionAlgorithm required_algorithm;
    EncryptionMode encryption_mode;
    KeyDerivationFunction kdf;
    uint32_t key_rotation_days;
    bool require_authentication;
    bool enable_audit_logging;
    std::vector<std::string> allowed_users;
    std::vector<std::string> allowed_groups;
    std::map<std::string, AccessLevel> access_permissions;
    std::vector<std::string> file_patterns;
    std::vector<std::string> excluded_paths;
    uint64_t created_time;
    uint64_t modified_time;
    bool is_active;
};

struct ProtectedFile {
    std::string file_id;
    std::string file_path;
    std::string original_path;
    std::string encrypted_path;
    DataClassification classification;
    ProtectionLevel protection_level;
    std::string encryption_key_id;
    EncryptionAlgorithm algorithm;
    EncryptionMode mode;
    uint64_t file_size;
    uint64_t encrypted_size;
    std::string file_hash;
    std::string encrypted_hash;
    uint64_t created_time;
    uint64_t modified_time;
    uint64_t encrypted_time;
    uint64_t last_accessed;
    bool is_encrypted;
    bool is_compressed;
    CompressionType compression;
    std::string owner;
    std::map<std::string, std::string> metadata;
    std::vector<std::string> tags;
};

struct AccessRequest {
    std::string request_id;
    std::string user_id;
    std::string file_id;
    std::string file_path;
    AccessLevel requested_access;
    std::string justification;
    uint64_t request_time;
    uint64_t expiry_time;
    bool is_approved;
    bool is_emergency;
    std::string approver;
    std::string approval_reason;
    uint64_t approval_time;
};

struct AuditEntry {
    std::string entry_id;
    std::string user_id;
    std::string file_id;
    std::string file_path;
    AuditAction action;
    std::string description;
    std::string source_ip;
    std::string user_agent;
    uint64_t timestamp;
    bool success;
    std::string error_message;
    std::map<std::string, std::string> details;
};

struct SecurityViolation {
    std::string violation_id;
    ViolationType type;
    std::string description;
    std::string user_id;
    std::string file_id;
    std::string file_path;
    std::string source_ip;
    uint64_t timestamp;
    std::string severity;
    bool is_resolved;
    std::string resolution;
    std::string resolver;
    uint64_t resolution_time;
    std::map<std::string, std::string> evidence;
};

struct BackupInfo {
    std::string backup_id;
    std::string name;
    BackupType type;
    std::string source_path;
    std::string backup_path;
    CompressionType compression;
    bool is_encrypted;
    std::string encryption_key_id;
    uint64_t original_size;
    uint64_t backup_size;
    uint64_t created_time;
    uint64_t completion_time;
    std::string checksum;
    bool is_verified;
    std::vector<std::string> included_files;
    std::vector<std::string> excluded_files;
    std::map<std::string, std::string> metadata;
};

struct DataStatistics {
    uint64_t total_files_protected;
    uint64_t total_data_encrypted;
    uint64_t total_keys_generated;
    uint64_t total_access_requests;
    uint64_t successful_accesses;
    uint64_t denied_accesses;
    uint64_t security_violations;
    uint64_t audit_entries;
    uint64_t backups_created;
    uint64_t files_wiped;
    std::map<DataClassification, uint64_t> classification_counts;
    std::map<EncryptionAlgorithm, uint64_t> algorithm_usage;
    std::map<ViolationType, uint64_t> violation_counts;
    std::map<std::string, uint64_t> user_activity;
    double average_encryption_time;
    double average_decryption_time;
    uint64_t last_updated;
};

struct DataConfiguration {
    std::string config_id;
    std::string default_algorithm;
    std::string default_mode;
    std::string default_kdf;
    uint32_t default_key_size;
    uint32_t default_key_rotation_days;
    bool enable_auto_encryption;
    bool enable_real_time_monitoring;
    bool enable_audit_logging;
    bool enable_automatic_backup;
    bool enable_key_escrow;
    bool require_strong_passwords;
    uint32_t password_min_length;
    uint32_t max_failed_attempts;
    uint32_t session_timeout_minutes;
    std::string backup_directory;
    std::string key_store_path;
    std::string audit_log_path;
    uint32_t log_retention_days;
    uint32_t max_backup_count;
    std::chrono::seconds scan_interval;
    std::vector<std::string> monitored_directories;
    std::vector<std::string> excluded_extensions;
    std::map<std::string, std::string> advanced_settings;
};

// Callback function types
using EncryptionCallback = std::function<void(const ProtectedFile&)>;
using DecryptionCallback = std::function<void(const ProtectedFile&)>;
using AccessCallback = std::function<void(const AccessRequest&)>;
using ViolationCallback = std::function<void(const SecurityViolation&)>;
using AuditCallback = std::function<void(const AuditEntry&)>;

class DataProtection {
public:
    DataProtection();
    ~DataProtection();

    // Lifecycle management
    bool Initialize();
    bool Start();
    bool Stop();
    bool IsRunning() const;
    void Shutdown();

    // File encryption/decryption
    bool EncryptFile(const std::string& file_path, const std::string& policy_id = "");
    bool DecryptFile(const std::string& file_path, const std::string& output_path = "");
    bool EncryptDirectory(const std::string& directory_path, bool recursive = true);
    bool DecryptDirectory(const std::string& directory_path, bool recursive = true);
    bool EncryptData(const std::vector<uint8_t>& data, std::vector<uint8_t>& encrypted_data, const std::string& key_id);
    bool DecryptData(const std::vector<uint8_t>& encrypted_data, std::vector<uint8_t>& decrypted_data, const std::string& key_id);

    // Key management
    std::string GenerateKey(EncryptionAlgorithm algorithm, const std::string& purpose = "");
    bool RotateKey(const std::string& key_id);
    bool RevokeKey(const std::string& key_id);
    bool ExportKey(const std::string& key_id, const std::string& export_path, const std::string& password);
    bool ImportKey(const std::string& import_path, const std::string& password);
    std::vector<EncryptionKey> GetKeys() const;
    EncryptionKey GetKey(const std::string& key_id) const;
    bool DeleteKey(const std::string& key_id);

    // Policy management
    bool CreatePolicy(const DataPolicy& policy);
    bool UpdatePolicy(const std::string& policy_id, const DataPolicy& policy);
    bool DeletePolicy(const std::string& policy_id);
    DataPolicy GetPolicy(const std::string& policy_id) const;
    std::vector<DataPolicy> GetPolicies() const;
    bool ApplyPolicy(const std::string& file_path, const std::string& policy_id);
    std::string GetApplicablePolicy(const std::string& file_path) const;

    // File management
    std::vector<ProtectedFile> GetProtectedFiles() const;
    ProtectedFile GetProtectedFile(const std::string& file_id) const;
    bool UnprotectFile(const std::string& file_id);
    bool UpdateFileClassification(const std::string& file_id, DataClassification classification);
    bool AddFileTag(const std::string& file_id, const std::string& tag);
    bool RemoveFileTag(const std::string& file_id, const std::string& tag);

    // Access control
    bool RequestAccess(const AccessRequest& request);
    bool ApproveAccess(const std::string& request_id, const std::string& approver, const std::string& reason);
    bool DenyAccess(const std::string& request_id, const std::string& approver, const std::string& reason);
    std::vector<AccessRequest> GetPendingRequests() const;
    std::vector<AccessRequest> GetAccessHistory(const std::string& user_id = "") const;
    bool CheckAccess(const std::string& user_id, const std::string& file_path, AccessLevel access_level) const;

    // Backup and recovery
    std::string CreateBackup(const std::string& source_path, BackupType type, const std::string& name = "");
    bool RestoreBackup(const std::string& backup_id, const std::string& restore_path = "");
    bool VerifyBackup(const std::string& backup_id);
    std::vector<BackupInfo> GetBackups() const;
    BackupInfo GetBackup(const std::string& backup_id) const;
    bool DeleteBackup(const std::string& backup_id);

    // Secure deletion
    bool SecureWipe(const std::string& file_path, WipeMethod method = WipeMethod::DOD_3_PASS);
    bool SecureWipeDirectory(const std::string& directory_path, WipeMethod method = WipeMethod::DOD_3_PASS);
    bool SecureWipeFreeSpace(const std::string& drive_path, WipeMethod method = WipeMethod::DOD_3_PASS);

    // Monitoring and scanning
    bool StartRealTimeMonitoring();
    bool StopRealTimeMonitoring();
    bool ScanDirectory(const std::string& directory_path, bool recursive = true);
    bool ScanForSensitiveData(const std::string& directory_path);
    bool ClassifyData(const std::string& file_path);

    // Audit and compliance
    std::vector<AuditEntry> GetAuditLog(uint64_t start_time = 0, uint64_t end_time = 0) const;
    std::vector<SecurityViolation> GetViolations(bool unresolved_only = false) const;
    bool ResolveViolation(const std::string& violation_id, const std::string& resolution, const std::string& resolver);
    bool ExportAuditLog(const std::string& export_path, const std::string& format = "json");
    bool GenerateComplianceReport(const std::string& report_path);

    // Statistics and reporting
    DataStatistics GetStatistics() const;
    std::map<std::string, double> GetPerformanceMetrics() const;
    bool ExportStatistics(const std::string& export_path) const;
    bool GenerateReport(const std::string& report_type, const std::string& output_path);

    // Configuration
    bool SetConfiguration(const DataConfiguration& config);
    DataConfiguration GetConfiguration() const;
    bool LoadConfiguration(const std::string& config_path);
    bool SaveConfiguration(const std::string& config_path) const;

    // Callbacks
    void SetEncryptionCallback(EncryptionCallback callback);
    void SetDecryptionCallback(DecryptionCallback callback);
    void SetAccessCallback(AccessCallback callback);
    void SetViolationCallback(ViolationCallback callback);
    void SetAuditCallback(AuditCallback callback);

    // Advanced features
    bool EnableKeyEscrow(const std::string& escrow_path);
    bool DisableKeyEscrow();
    bool RecoverFromEscrow(const std::string& key_id, const std::string& escrow_password);
    bool SetupHSM(const std::string& hsm_config);
    bool ValidateIntegrity(const std::string& file_path);
    bool CreateDigitalSignature(const std::string& file_path, const std::string& private_key_path);
    bool VerifyDigitalSignature(const std::string& file_path, const std::string& public_key_path);

    // Data import/export
    bool ExportProtectedFiles(const std::string& export_path) const;
    bool ImportProtectedFiles(const std::string& import_path);
    bool ExportPolicies(const std::string& export_path) const;
    bool ImportPolicies(const std::string& import_path);

private:
    // Internal state
    std::atomic<bool> m_initialized{false};
    std::atomic<bool> m_running{false};
    std::atomic<bool> m_shutdown_requested{false};
    std::atomic<bool> m_real_time_monitoring_active{false};

    // Data storage
    std::unordered_map<std::string, EncryptionKey> m_keys;
    std::unordered_map<std::string, DataPolicy> m_policies;
    std::unordered_map<std::string, ProtectedFile> m_protected_files;
    std::vector<AccessRequest> m_access_requests;
    std::vector<AuditEntry> m_audit_log;
    std::vector<SecurityViolation> m_violations;
    std::unordered_map<std::string, BackupInfo> m_backups;
    DataStatistics m_statistics;
    DataConfiguration m_configuration;
    std::map<std::string, double> m_performance_metrics;

    // Threading
    std::vector<std::thread> m_worker_threads;
    std::thread m_monitoring_thread;
    std::thread m_backup_thread;
    std::thread m_cleanup_thread;

    // Synchronization
    mutable std::mutex m_keys_mutex;
    mutable std::mutex m_policies_mutex;
    mutable std::mutex m_files_mutex;
    mutable std::mutex m_access_mutex;
    mutable std::mutex m_audit_mutex;
    mutable std::mutex m_violations_mutex;
    mutable std::mutex m_backups_mutex;
    mutable std::mutex m_statistics_mutex;
    mutable std::mutex m_config_mutex;
    mutable std::mutex m_queue_mutex;

    // Work queues
    std::queue<std::string> m_encryption_queue;
    std::queue<std::string> m_backup_queue;
    std::queue<std::string> m_scan_queue;

    // Callbacks
    EncryptionCallback m_encryption_callback;
    DecryptionCallback m_decryption_callback;
    AccessCallback m_access_callback;
    ViolationCallback m_violation_callback;
    AuditCallback m_audit_callback;

    // Internal methods
    bool InitializeKeyStore();
    bool LoadDefaultPolicies();
    bool LoadProtectedFiles();
    bool LoadConfiguration();
    bool SaveProtectedFiles() const;

    // Encryption/Decryption helpers
    bool PerformEncryption(const std::string& file_path, const EncryptionKey& key, const DataPolicy& policy);
    bool PerformDecryption(const std::string& file_path, const EncryptionKey& key);
    std::vector<uint8_t> EncryptBytes(const std::vector<uint8_t>& data, const EncryptionKey& key, EncryptionMode mode);
    std::vector<uint8_t> DecryptBytes(const std::vector<uint8_t>& encrypted_data, const EncryptionKey& key, EncryptionMode mode);
    std::string CalculateFileHash(const std::string& file_path) const;
    bool CompressData(const std::vector<uint8_t>& data, std::vector<uint8_t>& compressed_data, CompressionType type);
    bool DecompressData(const std::vector<uint8_t>& compressed_data, std::vector<uint8_t>& decompressed_data, CompressionType type);

    // Key management helpers
    EncryptionKey GenerateKeyInternal(EncryptionAlgorithm algorithm, const std::string& purpose);
    std::vector<uint8_t> DeriveKey(const std::string& password, const std::vector<uint8_t>& salt, KeyDerivationFunction kdf, uint32_t key_length);
    bool ValidateKey(const EncryptionKey& key) const;
    bool StoreKey(const EncryptionKey& key);
    bool LoadKeys();
    bool SaveKeys() const;

    // Policy helpers
    bool ValidatePolicy(const DataPolicy& policy) const;
    DataPolicy CreateDefaultPolicy(DataClassification classification) const;
    bool MatchesPattern(const std::string& file_path, const std::vector<std::string>& patterns) const;

    // Access control helpers
    bool AuthenticateUser(const std::string& user_id, const std::string& password) const;
    bool AuthorizeAccess(const std::string& user_id, const std::string& file_path, AccessLevel access_level) const;
    void LogAccess(const std::string& user_id, const std::string& file_path, AuditAction action, bool success, const std::string& details = "");
    void DetectViolation(ViolationType type, const std::string& description, const std::string& user_id = "", const std::string& file_path = "");

    // Monitoring helpers
    void MonitoringThread();
    void BackupThread();
    void CleanupThread();
    void WorkerThread();
    void ProcessEncryptionQueue();
    void ProcessBackupQueue();
    void ProcessScanQueue();

    // File system helpers
    bool IsFileProtected(const std::string& file_path) const;
    bool IsSensitiveData(const std::string& file_path) const;
    DataClassification ClassifyFileContent(const std::string& file_path) const;
    bool SecureDelete(const std::string& file_path, WipeMethod method);
    bool OverwriteFile(const std::string& file_path, const std::vector<uint8_t>& pattern, uint32_t passes);

    // Utility methods
    std::string GenerateFileId() const;
    std::string GenerateKeyId() const;
    std::string GeneratePolicyId() const;
    std::string GenerateRequestId() const;
    std::string GenerateAuditId() const;
    std::string GenerateViolationId() const;
    std::string GenerateBackupId() const;
    uint64_t GetCurrentTimestampMs() const;
    std::string EncryptionAlgorithmToString(EncryptionAlgorithm algorithm) const;
    std::string DataClassificationToString(DataClassification classification) const;
    std::string ProtectionLevelToString(ProtectionLevel level) const;
    std::string AccessLevelToString(AccessLevel level) const;
    std::string ViolationTypeToString(ViolationType type) const;
    EncryptionAlgorithm StringToEncryptionAlgorithm(const std::string& algorithm_str) const;
    DataClassification StringToDataClassification(const std::string& classification_str) const;
    ProtectionLevel StringToProtectionLevel(const std::string& level_str) const;

    // Cleanup methods
    void CleanupExpiredData();
    void OptimizeStorage();
    void CleanupResources();
};

} // namespace WindowsControl