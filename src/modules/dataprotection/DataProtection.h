/*
 * WindowsControl Security Suite - Data Protection Module
 * Advanced data encryption, DLP (Data Loss Prevention), and data protection
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <memory>
#include <mutex>
#include <thread>
#include <atomic>
#include <regex>
#include <functional>
#include <chrono>
#include <queue>

// Forward declarations
struct _OVERLAPPED;
typedef struct _OVERLAPPED OVERLAPPED;

namespace WindowsControl {

// Enumerations
enum class EncryptionAlgorithm {
    AES_128_CBC,
    AES_256_CBC,
    AES_128_GCM,
    AES_256_GCM,
    CHACHA20_POLY1305,
    RSA_2048,
    RSA_4096,
    ECC_P256,
    ECC_P384
};

enum class DataClassification {
    PUBLIC,
    INTERNAL,
    CONFIDENTIAL,
    RESTRICTED,
    TOP_SECRET
};

enum class DLPAction {
    ALLOW,
    BLOCK,
    QUARANTINE,
    ENCRYPT,
    WATERMARK,
    LOG_ONLY,
    PROMPT_USER,
    REDACT
};

enum class DataType {
    CREDIT_CARD,
    SSN,
    PHONE_NUMBER,
    EMAIL_ADDRESS,
    IP_ADDRESS,
    MEDICAL_RECORD,
    FINANCIAL_DATA,
    PERSONAL_ID,
    CUSTOM_PATTERN,
    UNKNOWN
};

enum class ProtectionLevel {
    NONE,
    BASIC,
    STANDARD,
    ENHANCED,
    MAXIMUM
};

enum class KeyDerivationFunction {
    PBKDF2,
    SCRYPT,
    ARGON2,
    BCRYPT
};

enum class CompressionType {
    NONE,
    ZLIB,
    GZIP,
    LZ4,
    ZSTD
};

enum class DataLocation {
    MEMORY,
    FILE_SYSTEM,
    REGISTRY,
    NETWORK,
    CLIPBOARD,
    REMOVABLE_MEDIA,
    CLOUD_STORAGE
};

// Structures
struct EncryptionKey {
    std::string key_id;
    std::vector<uint8_t> key_data;
    EncryptionAlgorithm algorithm;
    uint64_t creation_time;
    uint64_t expiration_time;
    bool is_master_key;
    std::string description;
    std::unordered_set<std::string> authorized_users;
    std::unordered_set<std::string> authorized_processes;
};

struct DataPattern {
    std::string pattern_id;
    std::string name;
    std::string description;
    DataType data_type;
    std::regex pattern_regex;
    int confidence_threshold;
    bool case_sensitive;
    bool enabled;
    std::vector<std::string> keywords;
    std::vector<std::string> exclusions;
};

struct DLPRule {
    std::string rule_id;
    std::string name;
    std::string description;
    std::vector<DataPattern> patterns;
    std::vector<DataLocation> monitored_locations;
    DLPAction action;
    DataClassification min_classification;
    int priority;
    bool enabled;
    std::string notification_template;
    std::unordered_set<std::string> exempted_users;
    std::unordered_set<std::string> exempted_processes;
};

struct EncryptedData {
    std::string data_id;
    std::vector<uint8_t> encrypted_content;
    std::vector<uint8_t> iv;
    std::vector<uint8_t> auth_tag;
    std::string key_id;
    EncryptionAlgorithm algorithm;
    CompressionType compression;
    uint64_t original_size;
    uint64_t encrypted_size;
    uint64_t timestamp;
    std::string metadata;
};

struct DataClassificationInfo {
    std::string file_path;
    DataClassification classification;
    std::vector<DataType> detected_types;
    int confidence_score;
    std::string owner;
    std::vector<std::string> tags;
    uint64_t classification_time;
    bool manual_override;
    std::string classification_reason;
};

struct DLPEvent {
    std::string event_id;
    std::string rule_id;
    std::string user_name;
    std::string process_name;
    std::string file_path;
    DataLocation location;
    DLPAction action_taken;
    std::vector<DataType> detected_types;
    std::string content_sample;
    uint64_t timestamp;
    std::string source_ip;
    std::string destination_ip;
    size_t data_size;
    bool blocked;
};

struct DataProtectionStatistics {
    uint64_t total_files_encrypted;
    uint64_t total_files_decrypted;
    uint64_t total_dlp_events;
    uint64_t total_blocked_transfers;
    uint64_t total_data_classified;
    uint64_t bytes_encrypted;
    uint64_t bytes_decrypted;
    uint64_t encryption_operations;
    uint64_t decryption_operations;
    uint64_t key_rotations;
    uint64_t policy_violations;
    uint64_t false_positives;
    double average_encryption_time_ms;
    double average_decryption_time_ms;
    uint64_t last_update_time;
};

struct BackupInfo {
    std::string backup_id;
    std::string source_path;
    std::string backup_path;
    uint64_t backup_time;
    uint64_t file_count;
    uint64_t total_size;
    bool encrypted;
    std::string checksum;
    bool verified;
};

// Callbacks
using DataClassificationCallback = std::function<void(const DataClassificationInfo&)>;
using DLPEventCallback = std::function<void(const DLPEvent&)>;
using EncryptionProgressCallback = std::function<void(const std::string&, int)>;

// Main DataProtection class
class DataProtection {
public:
    DataProtection();
    ~DataProtection();

    // Core functionality
    bool Initialize();
    bool Start();
    bool Stop();
    void Shutdown();

    // Encryption/Decryption
    bool EncryptFile(const std::string& file_path, const std::string& output_path = "",
                     EncryptionAlgorithm algorithm = EncryptionAlgorithm::AES_256_GCM);
    bool DecryptFile(const std::string& encrypted_file_path, const std::string& output_path = "");
    bool EncryptData(const std::vector<uint8_t>& data, EncryptedData& encrypted_data,
                     EncryptionAlgorithm algorithm = EncryptionAlgorithm::AES_256_GCM);
    bool DecryptData(const EncryptedData& encrypted_data, std::vector<uint8_t>& decrypted_data);
    
    // In-place encryption
    bool EncryptFileInPlace(const std::string& file_path);
    bool DecryptFileInPlace(const std::string& file_path);

    // Key management
    bool GenerateKey(const std::string& key_id, EncryptionAlgorithm algorithm);
    bool ImportKey(const std::string& key_id, const std::vector<uint8_t>& key_data,
                   EncryptionAlgorithm algorithm);
    bool ExportKey(const std::string& key_id, std::vector<uint8_t>& key_data);
    bool DeleteKey(const std::string& key_id);
    bool RotateKey(const std::string& key_id);
    std::vector<std::string> ListKeys() const;
    bool SetMasterKey(const std::string& key_id);

    // Data Loss Prevention (DLP)
    bool AddDLPRule(const DLPRule& rule);
    bool RemoveDLPRule(const std::string& rule_id);
    bool UpdateDLPRule(const DLPRule& rule);
    std::vector<DLPRule> GetDLPRules() const;
    bool EnableDLPRule(const std::string& rule_id, bool enabled);

    // Data pattern management
    bool AddDataPattern(const DataPattern& pattern);
    bool RemoveDataPattern(const std::string& pattern_id);
    std::vector<DataPattern> GetDataPatterns() const;

    // Data classification
    DataClassificationInfo ClassifyFile(const std::string& file_path);
    DataClassificationInfo ClassifyData(const std::vector<uint8_t>& data);
    bool SetFileClassification(const std::string& file_path, DataClassification classification);
    std::vector<DataType> DetectDataTypes(const std::string& content);

    // Real-time monitoring
    bool StartFileSystemMonitoring(const std::vector<std::string>& paths);
    bool StopFileSystemMonitoring();
    bool StartClipboardMonitoring();
    bool StopClipboardMonitoring();
    bool StartNetworkMonitoring();
    bool StopNetworkMonitoring();

    // Policy management
    bool SetProtectionLevel(ProtectionLevel level);
    ProtectionLevel GetProtectionLevel() const;
    bool SetAutoEncryption(bool enabled, const std::vector<std::string>& paths = {});
    bool SetDataRetentionPolicy(uint32_t days);

    // Backup and recovery
    bool CreateBackup(const std::string& source_path, const std::string& backup_path,
                      bool encrypt = true);
    bool RestoreBackup(const std::string& backup_id, const std::string& restore_path);
    std::vector<BackupInfo> ListBackups() const;
    bool VerifyBackup(const std::string& backup_id);

    // Secure deletion
    bool SecureDelete(const std::string& file_path, int passes = 3);
    bool SecureWipeDirectory(const std::string& directory_path, int passes = 3);
    bool SecureWipeFreeSpace(const std::string& drive_letter, int passes = 1);

    // Watermarking
    bool AddWatermark(const std::string& file_path, const std::string& watermark_text);
    bool RemoveWatermark(const std::string& file_path);
    std::string ExtractWatermark(const std::string& file_path);

    // Rights management
    bool SetFilePermissions(const std::string& file_path,
                           const std::unordered_set<std::string>& authorized_users,
                           const std::unordered_set<std::string>& authorized_processes);
    bool CheckFileAccess(const std::string& file_path, const std::string& user,
                        const std::string& process);

    // Reporting and statistics
    DataProtectionStatistics GetStatistics() const;
    std::vector<DLPEvent> GetRecentEvents(uint32_t count = 100) const;
    bool ExportAuditLog(const std::string& output_path, uint64_t start_time = 0,
                       uint64_t end_time = 0) const;

    // Configuration
    bool LoadConfiguration(const std::string& config_path);
    bool SaveConfiguration(const std::string& config_path) const;
    bool SetConfiguration(const std::string& key, const std::string& value);
    std::string GetConfiguration(const std::string& key) const;

    // Callbacks
    void SetDataClassificationCallback(DataClassificationCallback callback);
    void SetDLPEventCallback(DLPEventCallback callback);
    void SetEncryptionProgressCallback(EncryptionProgressCallback callback);

    // Utility functions
    bool IsFileEncrypted(const std::string& file_path) const;
    std::string GetFileChecksum(const std::string& file_path) const;
    bool ValidateIntegrity(const std::string& file_path) const;

private:
    // Internal state
    bool m_initialized;
    bool m_running;
    std::atomic<bool> m_shutdown_requested;
    mutable std::mutex m_mutex;

    // Protection settings
    ProtectionLevel m_protection_level;
    bool m_auto_encryption_enabled;
    std::vector<std::string> m_auto_encryption_paths;
    uint32_t m_data_retention_days;

    // Key management
    std::unordered_map<std::string, EncryptionKey> m_encryption_keys;
    std::string m_master_key_id;
    mutable std::mutex m_key_mutex;

    // DLP system
    std::vector<DLPRule> m_dlp_rules;
    std::vector<DataPattern> m_data_patterns;
    mutable std::mutex m_dlp_mutex;

    // Data classification
    std::unordered_map<std::string, DataClassificationInfo> m_file_classifications;
    mutable std::mutex m_classification_mutex;

    // Monitoring
    std::atomic<bool> m_filesystem_monitoring_active;
    std::atomic<bool> m_clipboard_monitoring_active;
    std::atomic<bool> m_network_monitoring_active;
    std::vector<std::string> m_monitored_paths;
    std::vector<HANDLE> m_directory_handles;
    std::vector<OVERLAPPED> m_overlapped_structures;

    // Worker threads
    std::vector<std::thread> m_worker_threads;
    std::thread m_filesystem_monitor_thread;
    std::thread m_clipboard_monitor_thread;
    std::thread m_network_monitor_thread;
    std::thread m_classification_thread;

    // Event handling
    std::queue<DLPEvent> m_dlp_events;
    std::queue<DataClassificationInfo> m_classification_queue;
    mutable std::mutex m_event_mutex;

    // Statistics
    mutable DataProtectionStatistics m_statistics;
    mutable std::mutex m_statistics_mutex;

    // Callbacks
    DataClassificationCallback m_classification_callback;
    DLPEventCallback m_dlp_event_callback;
    EncryptionProgressCallback m_progress_callback;

    // Configuration
    std::unordered_map<std::string, std::string> m_configuration;
    mutable std::mutex m_config_mutex;

    // Backup management
    std::vector<BackupInfo> m_backups;
    mutable std::mutex m_backup_mutex;

    // Internal methods
    bool InitializeCryptography();
    bool LoadDefaultPatterns();
    bool LoadDefaultRules();
    void CleanupResources();

    // Encryption internals
    bool GenerateRandomKey(std::vector<uint8_t>& key, size_t key_size);
    bool GenerateRandomIV(std::vector<uint8_t>& iv, size_t iv_size);
    bool DeriveKey(const std::string& password, const std::vector<uint8_t>& salt,
                   std::vector<uint8_t>& derived_key, KeyDerivationFunction kdf);

    // File operations
    bool ReadFileContent(const std::string& file_path, std::vector<uint8_t>& content);
    bool WriteFileContent(const std::string& file_path, const std::vector<uint8_t>& content);
    bool GetFileMetadata(const std::string& file_path, std::unordered_map<std::string, std::string>& metadata);

    // Monitoring threads
    void FileSystemMonitoringThread();
    void ClipboardMonitoringThread();
    void NetworkMonitoringThread();
    void DataClassificationThread();

    // DLP processing
    bool ProcessDLPEvent(const std::string& content, const std::string& source,
                        DataLocation location, const std::string& user,
                        const std::string& process);
    std::vector<DataType> AnalyzeContent(const std::string& content);
    bool MatchesPattern(const std::string& content, const DataPattern& pattern);

    // Compression
    bool CompressData(const std::vector<uint8_t>& input, std::vector<uint8_t>& output,
                     CompressionType type);
    bool DecompressData(const std::vector<uint8_t>& input, std::vector<uint8_t>& output,
                       CompressionType type);

    // Utility functions
    std::string GenerateUniqueId();
    uint64_t GetCurrentTimestampMs();
    std::string CalculateChecksum(const std::vector<uint8_t>& data);
    bool SecureZeroMemory(void* ptr, size_t size);

    // Static members
    static std::atomic<bool> s_shutdown_requested;
};

} // namespace WindowsControl