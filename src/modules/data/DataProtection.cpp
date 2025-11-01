#include "DataProtection.h"
#include <iostream>
#include <sstream>
#include <random>
#include <algorithm>
#include <iomanip>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/aes.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <wincrypt.h>
#include <bcrypt.h>

namespace WindowsControl {

DataProtection::DataProtection() {
    // Initialize default configuration
    m_configuration.config_id = "default";
    m_configuration.default_algorithm = "AES_256";
    m_configuration.default_mode = "GCM";
    m_configuration.default_kdf = "PBKDF2";
    m_configuration.default_key_size = 256;
    m_configuration.default_key_rotation_days = 90;
    m_configuration.enable_auto_encryption = true;
    m_configuration.enable_real_time_monitoring = true;
    m_configuration.enable_audit_logging = true;
    m_configuration.enable_automatic_backup = true;
    m_configuration.enable_key_escrow = false;
    m_configuration.require_strong_passwords = true;
    m_configuration.password_min_length = 12;
    m_configuration.max_failed_attempts = 3;
    m_configuration.session_timeout_minutes = 30;
    m_configuration.backup_directory = "C:\\WindowsControl\\Backups";
    m_configuration.key_store_path = "C:\\WindowsControl\\Keys";
    m_configuration.audit_log_path = "C:\\WindowsControl\\Logs\\audit.log";
    m_configuration.log_retention_days = 365;
    m_configuration.max_backup_count = 50;
    m_configuration.scan_interval = std::chrono::minutes(15);

    // Initialize statistics
    m_statistics = {};
    m_statistics.last_updated = GetCurrentTimestampMs();
}

DataProtection::~DataProtection() {
    Shutdown();
}

bool DataProtection::Initialize() {
    try {
        if (m_initialized.load()) {
            return true;
        }

        std::cout << "Initializing DataProtection module..." << std::endl;

        // Create necessary directories
        std::filesystem::create_directories(m_configuration.backup_directory);
        std::filesystem::create_directories(m_configuration.key_store_path);
        std::filesystem::create_directories(std::filesystem::path(m_configuration.audit_log_path).parent_path());

        // Initialize key store
        if (!InitializeKeyStore()) {
            std::cerr << "Failed to initialize key store" << std::endl;
            return false;
        }

        // Load configuration
        if (!LoadConfiguration()) {
            std::cout << "Using default configuration" << std::endl;
        }

        // Load existing data
        LoadDefaultPolicies();
        LoadProtectedFiles();
        LoadKeys();

        m_initialized.store(true);
        std::cout << "DataProtection module initialized successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in DataProtection::Initialize: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::Start() {
    try {
        if (!m_initialized.load()) {
            if (!Initialize()) {
                return false;
            }
        }

        if (m_running.load()) {
            return true;
        }

        std::cout << "Starting DataProtection module..." << std::endl;

        // Start worker threads
        m_worker_threads.clear();
        for (int i = 0; i < 4; ++i) {
            m_worker_threads.emplace_back(&DataProtection::WorkerThread, this);
        }

        // Start monitoring thread
        if (m_configuration.enable_real_time_monitoring) {
            m_monitoring_thread = std::thread(&DataProtection::MonitoringThread, this);
        }

        // Start backup thread
        if (m_configuration.enable_automatic_backup) {
            m_backup_thread = std::thread(&DataProtection::BackupThread, this);
        }

        // Start cleanup thread
        m_cleanup_thread = std::thread(&DataProtection::CleanupThread, this);

        m_running.store(true);
        std::cout << "DataProtection module started successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in DataProtection::Start: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::Stop() {
    try {
        if (!m_running.load()) {
            return true;
        }

        std::cout << "Stopping DataProtection module..." << std::endl;

        m_shutdown_requested.store(true);
        m_real_time_monitoring_active.store(false);

        // Wait for threads to finish
        for (auto& thread : m_worker_threads) {
            if (thread.joinable()) {
                thread.join();
            }
        }

        if (m_monitoring_thread.joinable()) {
            m_monitoring_thread.join();
        }

        if (m_backup_thread.joinable()) {
            m_backup_thread.join();
        }

        if (m_cleanup_thread.joinable()) {
            m_cleanup_thread.join();
        }

        // Save current state
        SaveProtectedFiles();
        SaveKeys();

        m_running.store(false);
        m_shutdown_requested.store(false);

        std::cout << "DataProtection module stopped successfully" << std::endl;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in DataProtection::Stop: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::IsRunning() const {
    return m_running.load();
}

void DataProtection::Shutdown() {
    try {
        if (m_running.load()) {
            Stop();
        }

        CleanupResources();
        m_initialized.store(false);
        
        std::cout << "DataProtection module shutdown complete" << std::endl;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in DataProtection::Shutdown: " << e.what() << std::endl;
    }
}

bool DataProtection::EncryptFile(const std::string& file_path, const std::string& policy_id) {
    try {
        if (!std::filesystem::exists(file_path)) {
            return false;
        }

        // Determine applicable policy
        std::string applicable_policy = policy_id.empty() ? GetApplicablePolicy(file_path) : policy_id;
        if (applicable_policy.empty()) {
            applicable_policy = "default";
        }

        auto policy_it = m_policies.find(applicable_policy);
        if (policy_it == m_policies.end()) {
            return false;
        }

        const auto& policy = policy_it->second;

        // Generate or get encryption key
        std::string key_id = GenerateKey(policy.required_algorithm, "file_encryption");
        auto key_it = m_keys.find(key_id);
        if (key_it == m_keys.end()) {
            return false;
        }

        const auto& key = key_it->second;

        // Perform encryption
        if (!PerformEncryption(file_path, key, policy)) {
            return false;
        }

        // Create protected file entry
        ProtectedFile protected_file;
        protected_file.file_id = GenerateFileId();
        protected_file.file_path = file_path;
        protected_file.original_path = file_path;
        protected_file.encrypted_path = file_path + ".encrypted";
        protected_file.classification = policy.classification;
        protected_file.protection_level = policy.protection_level;
        protected_file.encryption_key_id = key_id;
        protected_file.algorithm = policy.required_algorithm;
        protected_file.mode = policy.encryption_mode;
        protected_file.file_size = std::filesystem::file_size(file_path);
        protected_file.file_hash = CalculateFileHash(file_path);
        protected_file.created_time = GetCurrentTimestampMs();
        protected_file.encrypted_time = GetCurrentTimestampMs();
        protected_file.is_encrypted = true;
        protected_file.is_compressed = false;
        protected_file.owner = "current_user"; // Would get actual user in real implementation

        {
            std::lock_guard<std::mutex> lock(m_files_mutex);
            m_protected_files[protected_file.file_id] = protected_file;
        }

        // Update statistics
        {
            std::lock_guard<std::mutex> lock(m_statistics_mutex);
            m_statistics.total_files_protected++;
            m_statistics.total_data_encrypted += protected_file.file_size;
            m_statistics.classification_counts[policy.classification]++;
            m_statistics.algorithm_usage[policy.required_algorithm]++;
        }

        // Log audit entry
        LogAccess("current_user", file_path, AuditAction::DATA_ENCRYPTED, true, "File encrypted successfully");

        // Trigger callback
        if (m_encryption_callback) {
            m_encryption_callback(protected_file);
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in EncryptFile: " << e.what() << std::endl;
        LogAccess("current_user", file_path, AuditAction::DATA_ENCRYPTED, false, "Encryption failed: " + std::string(e.what()));
        return false;
    }
}

bool DataProtection::DecryptFile(const std::string& file_path, const std::string& output_path) {
    try {
        // Find protected file entry
        ProtectedFile protected_file;
        bool found = false;

        {
            std::lock_guard<std::mutex> lock(m_files_mutex);
            for (const auto& file_pair : m_protected_files) {
                if (file_pair.second.file_path == file_path || file_pair.second.encrypted_path == file_path) {
                    protected_file = file_pair.second;
                    found = true;
                    break;
                }
            }
        }

        if (!found) {
            return false;
        }

        // Get decryption key
        auto key_it = m_keys.find(protected_file.encryption_key_id);
        if (key_it == m_keys.end()) {
            return false;
        }

        const auto& key = key_it->second;

        // Perform decryption
        std::string target_path = output_path.empty() ? protected_file.original_path : output_path;
        if (!PerformDecryption(file_path, key)) {
            return false;
        }

        // Log audit entry
        LogAccess("current_user", file_path, AuditAction::DATA_DECRYPTED, true, "File decrypted successfully");

        // Trigger callback
        if (m_decryption_callback) {
            m_decryption_callback(protected_file);
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in DecryptFile: " << e.what() << std::endl;
        LogAccess("current_user", file_path, AuditAction::DATA_DECRYPTED, false, "Decryption failed: " + std::string(e.what()));
        return false;
    }
}

bool DataProtection::EncryptDirectory(const std::string& directory_path, bool recursive) {
    try {
        if (!std::filesystem::exists(directory_path)) {
            return false;
        }

        bool all_success = true;
        
        if (recursive) {
            for (const auto& entry : std::filesystem::recursive_directory_iterator(directory_path)) {
                if (entry.is_regular_file()) {
                    if (!EncryptFile(entry.path().string())) {
                        all_success = false;
                    }
                }
            }
        } else {
            for (const auto& entry : std::filesystem::directory_iterator(directory_path)) {
                if (entry.is_regular_file()) {
                    if (!EncryptFile(entry.path().string())) {
                        all_success = false;
                    }
                }
            }
        }

        return all_success;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in EncryptDirectory: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::DecryptDirectory(const std::string& directory_path, bool recursive) {
    try {
        if (!std::filesystem::exists(directory_path)) {
            return false;
        }

        bool all_success = true;
        
        if (recursive) {
            for (const auto& entry : std::filesystem::recursive_directory_iterator(directory_path)) {
                if (entry.is_regular_file()) {
                    if (!DecryptFile(entry.path().string())) {
                        all_success = false;
                    }
                }
            }
        } else {
            for (const auto& entry : std::filesystem::directory_iterator(directory_path)) {
                if (entry.is_regular_file()) {
                    if (!DecryptFile(entry.path().string())) {
                        all_success = false;
                    }
                }
            }
        }

        return all_success;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in DecryptDirectory: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::EncryptData(const std::vector<uint8_t>& data, std::vector<uint8_t>& encrypted_data, const std::string& key_id) {
    try {
        auto key_it = m_keys.find(key_id);
        if (key_it == m_keys.end()) {
            return false;
        }

        const auto& key = key_it->second;
        encrypted_data = EncryptBytes(data, key, EncryptionMode::GCM);
        
        return !encrypted_data.empty();
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in EncryptData: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::DecryptData(const std::vector<uint8_t>& encrypted_data, std::vector<uint8_t>& decrypted_data, const std::string& key_id) {
    try {
        auto key_it = m_keys.find(key_id);
        if (key_it == m_keys.end()) {
            return false;
        }

        const auto& key = key_it->second;
        decrypted_data = DecryptBytes(encrypted_data, key, EncryptionMode::GCM);
        
        return !decrypted_data.empty();
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in DecryptData: " << e.what() << std::endl;
        return false;
    }
}

std::string DataProtection::GenerateKey(EncryptionAlgorithm algorithm, const std::string& purpose) {
    try {
        EncryptionKey key = GenerateKeyInternal(algorithm, purpose);
        
        if (!StoreKey(key)) {
            return "";
        }

        {
            std::lock_guard<std::mutex> lock(m_keys_mutex);
            m_keys[key.key_id] = key;
        }

        // Update statistics
        {
            std::lock_guard<std::mutex> lock(m_statistics_mutex);
            m_statistics.total_keys_generated++;
        }

        // Log audit entry
        LogAccess("system", "", AuditAction::KEY_GENERATED, true, "New encryption key generated: " + key.key_id);

        return key.key_id;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in GenerateKey: " << e.what() << std::endl;
        return "";
    }
}

bool DataProtection::RotateKey(const std::string& key_id) {
    try {
        auto key_it = m_keys.find(key_id);
        if (key_it == m_keys.end()) {
            return false;
        }

        auto& key = key_it->second;
        
        // Generate new key data
        std::vector<uint8_t> new_key_data(key.key_data.size());
        if (RAND_bytes(new_key_data.data(), static_cast<int>(new_key_data.size())) != 1) {
            return false;
        }

        // Generate new IV
        std::vector<uint8_t> new_iv(16);
        if (RAND_bytes(new_iv.data(), static_cast<int>(new_iv.size())) != 1) {
            return false;
        }

        // Update key
        key.key_data = new_key_data;
        key.iv = new_iv;
        key.created_time = GetCurrentTimestampMs();

        // Store updated key
        if (!StoreKey(key)) {
            return false;
        }

        // Log audit entry
        LogAccess("system", "", AuditAction::KEY_ROTATED, true, "Key rotated: " + key_id);

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in RotateKey: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::RevokeKey(const std::string& key_id) {
    try {
        auto key_it = m_keys.find(key_id);
        if (key_it == m_keys.end()) {
            return false;
        }

        auto& key = key_it->second;
        key.is_active = false;
        key.expiry_time = GetCurrentTimestampMs();

        // Store updated key
        if (!StoreKey(key)) {
            return false;
        }

        // Log audit entry
        LogAccess("system", "", AuditAction::KEY_ROTATED, true, "Key revoked: " + key_id);

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in RevokeKey: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::ExportKey(const std::string& key_id, const std::string& export_path, const std::string& password) {
    try {
        auto key_it = m_keys.find(key_id);
        if (key_it == m_keys.end()) {
            return false;
        }

        const auto& key = key_it->second;

        // Create export data structure
        std::ostringstream export_data;
        export_data << "KEY_ID:" << key.key_id << "\n";
        export_data << "ALGORITHM:" << key.algorithm << "\n";
        export_data << "PURPOSE:" << key.purpose << "\n";
        export_data << "CREATED:" << key.created_time << "\n";

        // Encrypt key data with password
        std::vector<uint8_t> salt(16);
        RAND_bytes(salt.data(), 16);
        
        std::vector<uint8_t> derived_key = DeriveKey(password, salt, KeyDerivationFunction::PBKDF2, 32);
        
        // Simple XOR encryption for demonstration
        std::vector<uint8_t> encrypted_key_data = key.key_data;
        for (size_t i = 0; i < encrypted_key_data.size(); ++i) {
            encrypted_key_data[i] ^= derived_key[i % derived_key.size()];
        }

        // Write to file
        std::ofstream export_file(export_path, std::ios::binary);
        if (!export_file.is_open()) {
            return false;
        }

        export_file.write(export_data.str().c_str(), export_data.str().size());
        export_file.write(reinterpret_cast<const char*>(salt.data()), salt.size());
        export_file.write(reinterpret_cast<const char*>(encrypted_key_data.data()), encrypted_key_data.size());
        export_file.close();

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in ExportKey: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::ImportKey(const std::string& import_path, const std::string& password) {
    try {
        if (!std::filesystem::exists(import_path)) {
            return false;
        }

        std::ifstream import_file(import_path, std::ios::binary);
        if (!import_file.is_open()) {
            return false;
        }

        // Read header
        std::string line;
        EncryptionKey key;
        
        while (std::getline(import_file, line) && !line.empty()) {
            size_t pos = line.find(':');
            if (pos != std::string::npos) {
                std::string field = line.substr(0, pos);
                std::string value = line.substr(pos + 1);
                
                if (field == "KEY_ID") key.key_id = value;
                else if (field == "ALGORITHM") key.algorithm = value;
                else if (field == "PURPOSE") key.purpose = value;
                else if (field == "CREATED") key.created_time = std::stoull(value);
            }
        }

        // Read salt and encrypted key data
        std::vector<uint8_t> salt(16);
        import_file.read(reinterpret_cast<char*>(salt.data()), 16);
        
        std::vector<uint8_t> encrypted_key_data((std::istreambuf_iterator<char>(import_file)), std::istreambuf_iterator<char>());
        import_file.close();

        // Derive key from password
        std::vector<uint8_t> derived_key = DeriveKey(password, salt, KeyDerivationFunction::PBKDF2, 32);
        
        // Decrypt key data
        for (size_t i = 0; i < encrypted_key_data.size(); ++i) {
            encrypted_key_data[i] ^= derived_key[i % derived_key.size()];
        }

        key.key_data = encrypted_key_data;
        key.is_active = true;

        // Store imported key
        {
            std::lock_guard<std::mutex> lock(m_keys_mutex);
            m_keys[key.key_id] = key;
        }

        return StoreKey(key);
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in ImportKey: " << e.what() << std::endl;
        return false;
    }
}

std::vector<EncryptionKey> DataProtection::GetKeys() const {
    std::lock_guard<std::mutex> lock(m_keys_mutex);
    std::vector<EncryptionKey> keys;
    
    for (const auto& key_pair : m_keys) {
        keys.push_back(key_pair.second);
    }
    
    return keys;
}

EncryptionKey DataProtection::GetKey(const std::string& key_id) const {
    std::lock_guard<std::mutex> lock(m_keys_mutex);
    auto it = m_keys.find(key_id);
    
    if (it != m_keys.end()) {
        return it->second;
    }
    
    return EncryptionKey{};
}

bool DataProtection::DeleteKey(const std::string& key_id) {
    try {
        {
            std::lock_guard<std::mutex> lock(m_keys_mutex);
            auto it = m_keys.find(key_id);
            if (it == m_keys.end()) {
                return false;
            }
            m_keys.erase(it);
        }

        // Delete key file
        std::string key_file_path = m_configuration.key_store_path + "\\" + key_id + ".key";
        if (std::filesystem::exists(key_file_path)) {
            std::filesystem::remove(key_file_path);
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in DeleteKey: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::CreatePolicy(const DataPolicy& policy) {
    try {
        if (!ValidatePolicy(policy)) {
            return false;
        }

        {
            std::lock_guard<std::mutex> lock(m_policies_mutex);
            m_policies[policy.policy_id] = policy;
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in CreatePolicy: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::UpdatePolicy(const std::string& policy_id, const DataPolicy& policy) {
    try {
        if (!ValidatePolicy(policy)) {
            return false;
        }

        {
            std::lock_guard<std::mutex> lock(m_policies_mutex);
            auto it = m_policies.find(policy_id);
            if (it == m_policies.end()) {
                return false;
            }
            
            DataPolicy updated_policy = policy;
            updated_policy.modified_time = GetCurrentTimestampMs();
            m_policies[policy_id] = updated_policy;
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in UpdatePolicy: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::DeletePolicy(const std::string& policy_id) {
    try {
        {
            std::lock_guard<std::mutex> lock(m_policies_mutex);
            auto it = m_policies.find(policy_id);
            if (it == m_policies.end()) {
                return false;
            }
            m_policies.erase(it);
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in DeletePolicy: " << e.what() << std::endl;
        return false;
    }
}

DataPolicy DataProtection::GetPolicy(const std::string& policy_id) const {
    std::lock_guard<std::mutex> lock(m_policies_mutex);
    auto it = m_policies.find(policy_id);
    
    if (it != m_policies.end()) {
        return it->second;
    }
    
    return DataPolicy{};
}

std::vector<DataPolicy> DataProtection::GetPolicies() const {
    std::lock_guard<std::mutex> lock(m_policies_mutex);
    std::vector<DataPolicy> policies;
    
    for (const auto& policy_pair : m_policies) {
        policies.push_back(policy_pair.second);
    }
    
    return policies;
}

bool DataProtection::ApplyPolicy(const std::string& file_path, const std::string& policy_id) {
    try {
        auto policy_it = m_policies.find(policy_id);
        if (policy_it == m_policies.end()) {
            return false;
        }

        const auto& policy = policy_it->second;

        // Apply policy based on protection level
        switch (policy.protection_level) {
            case ProtectionLevel::BASIC:
            case ProtectionLevel::STANDARD:
            case ProtectionLevel::HIGH:
            case ProtectionLevel::MAXIMUM:
                return EncryptFile(file_path, policy_id);
            case ProtectionLevel::NONE:
                return true;
            default:
                return false;
        }
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in ApplyPolicy: " << e.what() << std::endl;
        return false;
    }
}

std::string DataProtection::GetApplicablePolicy(const std::string& file_path) const {
    std::lock_guard<std::mutex> lock(m_policies_mutex);
    
    for (const auto& policy_pair : m_policies) {
        const auto& policy = policy_pair.second;
        
        if (!policy.is_active) {
            continue;
        }

        // Check if file matches policy patterns
        if (MatchesPattern(file_path, policy.file_patterns)) {
            // Check if file is not in excluded paths
            if (!MatchesPattern(file_path, policy.excluded_paths)) {
                return policy.policy_id;
            }
        }
    }
    
    return "default";
}

std::vector<ProtectedFile> DataProtection::GetProtectedFiles() const {
    std::lock_guard<std::mutex> lock(m_files_mutex);
    std::vector<ProtectedFile> files;
    
    for (const auto& file_pair : m_protected_files) {
        files.push_back(file_pair.second);
    }
    
    return files;
}

ProtectedFile DataProtection::GetProtectedFile(const std::string& file_id) const {
    std::lock_guard<std::mutex> lock(m_files_mutex);
    auto it = m_protected_files.find(file_id);
    
    if (it != m_protected_files.end()) {
        return it->second;
    }
    
    return ProtectedFile{};
}

bool DataProtection::UnprotectFile(const std::string& file_id) {
    try {
        ProtectedFile protected_file;
        
        {
            std::lock_guard<std::mutex> lock(m_files_mutex);
            auto it = m_protected_files.find(file_id);
            if (it == m_protected_files.end()) {
                return false;
            }
            protected_file = it->second;
            m_protected_files.erase(it);
        }

        // Decrypt file if encrypted
        if (protected_file.is_encrypted) {
            if (!DecryptFile(protected_file.encrypted_path, protected_file.original_path)) {
                return false;
            }
            
            // Remove encrypted file
            if (std::filesystem::exists(protected_file.encrypted_path)) {
                std::filesystem::remove(protected_file.encrypted_path);
            }
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in UnprotectFile: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::UpdateFileClassification(const std::string& file_id, DataClassification classification) {
    try {
        std::lock_guard<std::mutex> lock(m_files_mutex);
        auto it = m_protected_files.find(file_id);
        if (it == m_protected_files.end()) {
            return false;
        }
        
        it->second.classification = classification;
        it->second.modified_time = GetCurrentTimestampMs();
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in UpdateFileClassification: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::AddFileTag(const std::string& file_id, const std::string& tag) {
    try {
        std::lock_guard<std::mutex> lock(m_files_mutex);
        auto it = m_protected_files.find(file_id);
        if (it == m_protected_files.end()) {
            return false;
        }
        
        auto& tags = it->second.tags;
        if (std::find(tags.begin(), tags.end(), tag) == tags.end()) {
            tags.push_back(tag);
        }
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in AddFileTag: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::RemoveFileTag(const std::string& file_id, const std::string& tag) {
    try {
        std::lock_guard<std::mutex> lock(m_files_mutex);
        auto it = m_protected_files.find(file_id);
        if (it == m_protected_files.end()) {
            return false;
        }
        
        auto& tags = it->second.tags;
        tags.erase(std::remove(tags.begin(), tags.end(), tag), tags.end());
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in RemoveFileTag: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::RequestAccess(const AccessRequest& request) {
    try {
        AccessRequest new_request = request;
        new_request.request_id = GenerateRequestId();
        new_request.request_time = GetCurrentTimestampMs();
        
        {
            std::lock_guard<std::mutex> lock(m_access_mutex);
            m_access_requests.push_back(new_request);
        }

        // Update statistics
        {
            std::lock_guard<std::mutex> lock(m_statistics_mutex);
            m_statistics.total_access_requests++;
        }

        // Trigger callback
        if (m_access_callback) {
            m_access_callback(new_request);
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in RequestAccess: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::ApproveAccess(const std::string& request_id, const std::string& approver, const std::string& reason) {
    try {
        std::lock_guard<std::mutex> lock(m_access_mutex);
        
        for (auto& request : m_access_requests) {
            if (request.request_id == request_id) {
                request.is_approved = true;
                request.approver = approver;
                request.approval_reason = reason;
                request.approval_time = GetCurrentTimestampMs();
                
                // Update statistics
                {
                    std::lock_guard<std::mutex> stats_lock(m_statistics_mutex);
                    m_statistics.successful_accesses++;
                }
                
                return true;
            }
        }
        
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in ApproveAccess: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::DenyAccess(const std::string& request_id, const std::string& approver, const std::string& reason) {
    try {
        std::lock_guard<std::mutex> lock(m_access_mutex);
        
        for (auto& request : m_access_requests) {
            if (request.request_id == request_id) {
                request.is_approved = false;
                request.approver = approver;
                request.approval_reason = reason;
                request.approval_time = GetCurrentTimestampMs();
                
                // Update statistics
                {
                    std::lock_guard<std::mutex> stats_lock(m_statistics_mutex);
                    m_statistics.denied_accesses++;
                }
                
                return true;
            }
        }
        
        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in DenyAccess: " << e.what() << std::endl;
        return false;
    }
}

std::vector<AccessRequest> DataProtection::GetPendingRequests() const {
    std::lock_guard<std::mutex> lock(m_access_mutex);
    std::vector<AccessRequest> pending_requests;
    
    for (const auto& request : m_access_requests) {
        if (request.approval_time == 0) {
            pending_requests.push_back(request);
        }
    }
    
    return pending_requests;
}

std::vector<AccessRequest> DataProtection::GetAccessHistory(const std::string& user_id) const {
    std::lock_guard<std::mutex> lock(m_access_mutex);
    std::vector<AccessRequest> history;
    
    for (const auto& request : m_access_requests) {
        if (user_id.empty() || request.user_id == user_id) {
            history.push_back(request);
        }
    }
    
    return history;
}

bool DataProtection::CheckAccess(const std::string& user_id, const std::string& file_path, AccessLevel access_level) const {
    try {
        // Find applicable policy
        std::string policy_id = GetApplicablePolicy(file_path);
        if (policy_id.empty()) {
            return false;
        }

        auto policy_it = m_policies.find(policy_id);
        if (policy_it == m_policies.end()) {
            return false;
        }

        const auto& policy = policy_it->second;

        // Check if user is in allowed users
        if (std::find(policy.allowed_users.begin(), policy.allowed_users.end(), user_id) != policy.allowed_users.end()) {
            return true;
        }

        // Check access permissions
        auto perm_it = policy.access_permissions.find(user_id);
        if (perm_it != policy.access_permissions.end()) {
            return perm_it->second >= access_level;
        }

        return false;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in CheckAccess: " << e.what() << std::endl;
        return false;
    }
}

DataStatistics DataProtection::GetStatistics() const {
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    return m_statistics;
}

std::map<std::string, double> DataProtection::GetPerformanceMetrics() const {
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    return m_performance_metrics;
}

bool DataProtection::SetConfiguration(const DataConfiguration& config) {
    try {
        std::lock_guard<std::mutex> lock(m_config_mutex);
        m_configuration = config;
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in SetConfiguration: " << e.what() << std::endl;
        return false;
    }
}

DataConfiguration DataProtection::GetConfiguration() const {
    std::lock_guard<std::mutex> lock(m_config_mutex);
    return m_configuration;
}

void DataProtection::SetEncryptionCallback(EncryptionCallback callback) {
    m_encryption_callback = callback;
}

void DataProtection::SetDecryptionCallback(DecryptionCallback callback) {
    m_decryption_callback = callback;
}

void DataProtection::SetAccessCallback(AccessCallback callback) {
    m_access_callback = callback;
}

void DataProtection::SetViolationCallback(ViolationCallback callback) {
    m_violation_callback = callback;
}

void DataProtection::SetAuditCallback(AuditCallback callback) {
    m_audit_callback = callback;
}

// Internal helper methods implementation will continue in the next part...

bool DataProtection::InitializeKeyStore() {
    try {
        // Create key store directory if it doesn't exist
        if (!std::filesystem::exists(m_configuration.key_store_path)) {
            std::filesystem::create_directories(m_configuration.key_store_path);
        }

        // Initialize OpenSSL
        OpenSSL_add_all_algorithms();
        
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in InitializeKeyStore: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::LoadDefaultPolicies() {
    try {
        // Create default policies for different classification levels
        std::vector<DataClassification> classifications = {
            DataClassification::PUBLIC,
            DataClassification::INTERNAL,
            DataClassification::CONFIDENTIAL,
            DataClassification::RESTRICTED,
            DataClassification::TOP_SECRET
        };

        for (auto classification : classifications) {
            DataPolicy policy = CreateDefaultPolicy(classification);
            m_policies[policy.policy_id] = policy;
        }

        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in LoadDefaultPolicies: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::LoadProtectedFiles() {
    try {
        // In a real implementation, this would load from persistent storage
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in LoadProtectedFiles: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::LoadConfiguration() {
    try {
        // In a real implementation, this would load from configuration file
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in LoadConfiguration: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::SaveProtectedFiles() const {
    try {
        // In a real implementation, this would save to persistent storage
        return true;
    }
    catch (const std::exception& e) {
        std::cerr << "Exception in SaveProtectedFiles: " << e.what() << std::endl;
        return false;
    }
}

} // namespace WindowsControl