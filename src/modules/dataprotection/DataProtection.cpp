/*
 * WindowsControl Security Suite - Data Protection Implementation
 * Advanced data encryption, DLP (Data Loss Prevention), and data protection
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "DataProtection.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <iomanip>
#include <filesystem>
#include <random>
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/pbkdf2.h>
#include <zlib.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")

namespace WindowsControl {

// Static member initialization
std::atomic<bool> DataProtection::s_shutdown_requested{false};

DataProtection::DataProtection()
    : m_initialized(false)
    , m_running(false)
    , m_shutdown_requested(false)
    , m_protection_level(ProtectionLevel::STANDARD)
    , m_auto_encryption_enabled(false)
    , m_data_retention_days(365)
    , m_filesystem_monitoring_active(false)
    , m_clipboard_monitoring_active(false)
    , m_network_monitoring_active(false) {
    
    // Initialize statistics
    memset(&m_statistics, 0, sizeof(m_statistics));
    m_statistics.last_update_time = GetCurrentTimestampMs();
}

DataProtection::~DataProtection() {
    Shutdown();
}

bool DataProtection::Initialize() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (m_initialized) {
        return true;
    }
    
    std::cout << "[DataProtection] Initializing data protection module..." << std::endl;
    
    try {
        // Create necessary directories
        std::filesystem::create_directories("data/dataprotection");
        std::filesystem::create_directories("data/dataprotection/keys");
        std::filesystem::create_directories("data/dataprotection/backups");
        std::filesystem::create_directories("data/dataprotection/logs");
        std::filesystem::create_directories("data/dataprotection/quarantine");
        
        // Initialize cryptography
        if (!InitializeCryptography()) {
            std::cerr << "[DataProtection] Failed to initialize cryptography" << std::endl;
            return false;
        }
        
        // Load default data patterns
        if (!LoadDefaultPatterns()) {
            std::cerr << "[DataProtection] Failed to load default patterns" << std::endl;
            return false;
        }
        
        // Load default DLP rules
        if (!LoadDefaultRules()) {
            std::cerr << "[DataProtection] Failed to load default rules" << std::endl;
            return false;
        }
        
        // Generate master key if not exists
        if (m_master_key_id.empty()) {
            if (!GenerateKey("master_key", EncryptionAlgorithm::AES_256_GCM)) {
                std::cerr << "[DataProtection] Failed to generate master key" << std::endl;
                return false;
            }
            SetMasterKey("master_key");
        }
        
        m_initialized = true;
        std::cout << "[DataProtection] Data protection module initialized successfully" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception during initialization: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::Start() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_initialized) {
        std::cerr << "[DataProtection] Module not initialized" << std::endl;
        return false;
    }
    
    if (m_running) {
        return true;
    }
    
    std::cout << "[DataProtection] Starting data protection..." << std::endl;
    
    try {
        m_shutdown_requested = false;
        
        // Start classification thread
        m_classification_thread = std::thread(&DataProtection::DataClassificationThread, this);
        
        // Start monitoring based on protection level
        if (m_protection_level >= ProtectionLevel::STANDARD) {
            StartFileSystemMonitoring(m_auto_encryption_paths);
        }
        
        if (m_protection_level >= ProtectionLevel::ENHANCED) {
            StartClipboardMonitoring();
        }
        
        if (m_protection_level >= ProtectionLevel::MAXIMUM) {
            StartNetworkMonitoring();
        }
        
        m_running = true;
        std::cout << "[DataProtection] Data protection started successfully" << std::endl;
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception starting data protection: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::Stop() {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    if (!m_running) {
        return true;
    }
    
    std::cout << "[DataProtection] Stopping data protection..." << std::endl;
    
    m_shutdown_requested = true;
    
    // Stop monitoring
    StopFileSystemMonitoring();
    StopClipboardMonitoring();
    StopNetworkMonitoring();
    
    // Stop worker threads
    if (m_classification_thread.joinable()) {
        m_classification_thread.join();
    }
    
    for (auto& thread : m_worker_threads) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    m_worker_threads.clear();
    
    m_running = false;
    std::cout << "[DataProtection] Data protection stopped" << std::endl;
    
    return true;
}

void DataProtection::Shutdown() {
    if (!m_initialized) {
        return;
    }
    
    std::cout << "[DataProtection] Shutting down data protection..." << std::endl;
    
    Stop();
    
    // Cleanup resources
    CleanupResources();
    
    m_initialized = false;
    std::cout << "[DataProtection] Data protection shutdown complete" << std::endl;
}

// Encryption/Decryption
bool DataProtection::EncryptFile(const std::string& file_path, const std::string& output_path,
                                EncryptionAlgorithm algorithm) {
    try {
        std::cout << "[DataProtection] Encrypting file: " << file_path << std::endl;
        
        // Read file content
        std::vector<uint8_t> file_content;
        if (!ReadFileContent(file_path, file_content)) {
            std::cerr << "[DataProtection] Failed to read file: " << file_path << std::endl;
            return false;
        }
        
        // Encrypt data
        EncryptedData encrypted_data;
        if (!EncryptData(file_content, encrypted_data, algorithm)) {
            std::cerr << "[DataProtection] Failed to encrypt data" << std::endl;
            return false;
        }
        
        // Determine output path
        std::string out_path = output_path.empty() ? file_path + ".enc" : output_path;
        
        // Write encrypted data
        std::ofstream out_file(out_path, std::ios::binary);
        if (!out_file.is_open()) {
            std::cerr << "[DataProtection] Failed to create output file: " << out_path << std::endl;
            return false;
        }
        
        // Write header
        out_file.write("WCENC", 5); // Magic number
        out_file.write(reinterpret_cast<const char*>(&encrypted_data.algorithm), sizeof(EncryptionAlgorithm));
        out_file.write(reinterpret_cast<const char*>(&encrypted_data.compression), sizeof(CompressionType));
        out_file.write(reinterpret_cast<const char*>(&encrypted_data.original_size), sizeof(uint64_t));
        
        // Write IV
        uint32_t iv_size = static_cast<uint32_t>(encrypted_data.iv.size());
        out_file.write(reinterpret_cast<const char*>(&iv_size), sizeof(uint32_t));
        out_file.write(reinterpret_cast<const char*>(encrypted_data.iv.data()), iv_size);
        
        // Write auth tag
        uint32_t tag_size = static_cast<uint32_t>(encrypted_data.auth_tag.size());
        out_file.write(reinterpret_cast<const char*>(&tag_size), sizeof(uint32_t));
        out_file.write(reinterpret_cast<const char*>(encrypted_data.auth_tag.data()), tag_size);
        
        // Write encrypted content
        uint64_t content_size = encrypted_data.encrypted_content.size();
        out_file.write(reinterpret_cast<const char*>(&content_size), sizeof(uint64_t));
        out_file.write(reinterpret_cast<const char*>(encrypted_data.encrypted_content.data()), content_size);
        
        out_file.close();
        
        // Update statistics
        {
            std::lock_guard<std::mutex> stats_lock(m_statistics_mutex);
            m_statistics.total_files_encrypted++;
            m_statistics.bytes_encrypted += file_content.size();
            m_statistics.encryption_operations++;
        }
        
        std::cout << "[DataProtection] File encrypted successfully: " << out_path << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception encrypting file: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::DecryptFile(const std::string& encrypted_file_path, const std::string& output_path) {
    try {
        std::cout << "[DataProtection] Decrypting file: " << encrypted_file_path << std::endl;
        
        std::ifstream in_file(encrypted_file_path, std::ios::binary);
        if (!in_file.is_open()) {
            std::cerr << "[DataProtection] Failed to open encrypted file: " << encrypted_file_path << std::endl;
            return false;
        }
        
        // Read and verify magic number
        char magic[6] = {0};
        in_file.read(magic, 5);
        if (std::string(magic) != "WCENC") {
            std::cerr << "[DataProtection] Invalid encrypted file format" << std::endl;
            return false;
        }
        
        // Read header
        EncryptedData encrypted_data;
        in_file.read(reinterpret_cast<char*>(&encrypted_data.algorithm), sizeof(EncryptionAlgorithm));
        in_file.read(reinterpret_cast<char*>(&encrypted_data.compression), sizeof(CompressionType));
        in_file.read(reinterpret_cast<char*>(&encrypted_data.original_size), sizeof(uint64_t));
        
        // Read IV
        uint32_t iv_size;
        in_file.read(reinterpret_cast<char*>(&iv_size), sizeof(uint32_t));
        encrypted_data.iv.resize(iv_size);
        in_file.read(reinterpret_cast<char*>(encrypted_data.iv.data()), iv_size);
        
        // Read auth tag
        uint32_t tag_size;
        in_file.read(reinterpret_cast<char*>(&tag_size), sizeof(uint32_t));
        encrypted_data.auth_tag.resize(tag_size);
        in_file.read(reinterpret_cast<char*>(encrypted_data.auth_tag.data()), tag_size);
        
        // Read encrypted content
        uint64_t content_size;
        in_file.read(reinterpret_cast<char*>(&content_size), sizeof(uint64_t));
        encrypted_data.encrypted_content.resize(content_size);
        in_file.read(reinterpret_cast<char*>(encrypted_data.encrypted_content.data()), content_size);
        
        in_file.close();
        
        // Decrypt data
        std::vector<uint8_t> decrypted_data;
        if (!DecryptData(encrypted_data, decrypted_data)) {
            std::cerr << "[DataProtection] Failed to decrypt data" << std::endl;
            return false;
        }
        
        // Determine output path
        std::string out_path = output_path;
        if (out_path.empty()) {
            out_path = encrypted_file_path;
            if (out_path.ends_with(".enc")) {
                out_path = out_path.substr(0, out_path.length() - 4);
            } else {
                out_path += ".dec";
            }
        }
        
        // Write decrypted data
        if (!WriteFileContent(out_path, decrypted_data)) {
            std::cerr << "[DataProtection] Failed to write decrypted file: " << out_path << std::endl;
            return false;
        }
        
        // Update statistics
        {
            std::lock_guard<std::mutex> stats_lock(m_statistics_mutex);
            m_statistics.total_files_decrypted++;
            m_statistics.bytes_decrypted += decrypted_data.size();
            m_statistics.decryption_operations++;
        }
        
        std::cout << "[DataProtection] File decrypted successfully: " << out_path << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception decrypting file: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::EncryptData(const std::vector<uint8_t>& data, EncryptedData& encrypted_data,
                                EncryptionAlgorithm algorithm) {
    try {
        encrypted_data.algorithm = algorithm;
        encrypted_data.compression = CompressionType::NONE;
        encrypted_data.original_size = data.size();
        encrypted_data.timestamp = GetCurrentTimestampMs();
        encrypted_data.data_id = GenerateUniqueId();
        
        // Use master key for encryption
        std::lock_guard<std::mutex> key_lock(m_key_mutex);
        auto key_it = m_encryption_keys.find(m_master_key_id);
        if (key_it == m_encryption_keys.end()) {
            std::cerr << "[DataProtection] Master key not found" << std::endl;
            return false;
        }
        
        const EncryptionKey& key = key_it->second;
        encrypted_data.key_id = key.key_id;
        
        // Generate IV
        size_t iv_size = (algorithm == EncryptionAlgorithm::AES_256_GCM) ? 12 : 16;
        if (!GenerateRandomIV(encrypted_data.iv, iv_size)) {
            std::cerr << "[DataProtection] Failed to generate IV" << std::endl;
            return false;
        }
        
        // Encrypt using AES-256-GCM
        if (algorithm == EncryptionAlgorithm::AES_256_GCM) {
            EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
            if (!ctx) {
                return false;
            }
            
            // Initialize encryption
            if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            
            // Set IV length
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv_size, NULL) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            
            // Initialize key and IV
            if (EVP_EncryptInit_ex(ctx, NULL, NULL, key.key_data.data(), encrypted_data.iv.data()) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            
            // Encrypt data
            encrypted_data.encrypted_content.resize(data.size() + 16); // Extra space for padding
            int len;
            int ciphertext_len;
            
            if (EVP_EncryptUpdate(ctx, encrypted_data.encrypted_content.data(), &len,
                                data.data(), static_cast<int>(data.size())) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            ciphertext_len = len;
            
            // Finalize encryption
            if (EVP_EncryptFinal_ex(ctx, encrypted_data.encrypted_content.data() + len, &len) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            ciphertext_len += len;
            
            // Get authentication tag
            encrypted_data.auth_tag.resize(16);
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, encrypted_data.auth_tag.data()) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            
            encrypted_data.encrypted_content.resize(ciphertext_len);
            encrypted_data.encrypted_size = ciphertext_len;
            
            EVP_CIPHER_CTX_free(ctx);
        }
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception encrypting data: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::DecryptData(const EncryptedData& encrypted_data, std::vector<uint8_t>& decrypted_data) {
    try {
        // Find encryption key
        std::lock_guard<std::mutex> key_lock(m_key_mutex);
        auto key_it = m_encryption_keys.find(encrypted_data.key_id);
        if (key_it == m_encryption_keys.end()) {
            std::cerr << "[DataProtection] Encryption key not found: " << encrypted_data.key_id << std::endl;
            return false;
        }
        
        const EncryptionKey& key = key_it->second;
        
        // Decrypt using AES-256-GCM
        if (encrypted_data.algorithm == EncryptionAlgorithm::AES_256_GCM) {
            EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
            if (!ctx) {
                return false;
            }
            
            // Initialize decryption
            if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            
            // Set IV length
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, encrypted_data.iv.size(), NULL) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            
            // Initialize key and IV
            if (EVP_DecryptInit_ex(ctx, NULL, NULL, key.key_data.data(), encrypted_data.iv.data()) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            
            // Decrypt data
            decrypted_data.resize(encrypted_data.encrypted_content.size());
            int len;
            int plaintext_len;
            
            if (EVP_DecryptUpdate(ctx, decrypted_data.data(), &len,
                                encrypted_data.encrypted_content.data(),
                                static_cast<int>(encrypted_data.encrypted_content.size())) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            plaintext_len = len;
            
            // Set authentication tag
            if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, encrypted_data.auth_tag.size(),
                                  const_cast<uint8_t*>(encrypted_data.auth_tag.data())) != 1) {
                EVP_CIPHER_CTX_free(ctx);
                return false;
            }
            
            // Finalize decryption
            int ret = EVP_DecryptFinal_ex(ctx, decrypted_data.data() + len, &len);
            EVP_CIPHER_CTX_free(ctx);
            
            if (ret <= 0) {
                std::cerr << "[DataProtection] Authentication failed during decryption" << std::endl;
                return false;
            }
            
            plaintext_len += len;
            decrypted_data.resize(plaintext_len);
        }
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception decrypting data: " << e.what() << std::endl;
        return false;
    }
}

// Key management
bool DataProtection::GenerateKey(const std::string& key_id, EncryptionAlgorithm algorithm) {
    std::lock_guard<std::mutex> lock(m_key_mutex);
    
    try {
        // Check if key already exists
        if (m_encryption_keys.find(key_id) != m_encryption_keys.end()) {
            std::cerr << "[DataProtection] Key already exists: " << key_id << std::endl;
            return false;
        }
        
        EncryptionKey new_key;
        new_key.key_id = key_id;
        new_key.algorithm = algorithm;
        new_key.creation_time = GetCurrentTimestampMs();
        new_key.expiration_time = 0; // No expiration by default
        new_key.is_master_key = false;
        new_key.description = "Auto-generated key";
        
        // Generate key based on algorithm
        size_t key_size = 32; // 256 bits for AES-256
        if (!GenerateRandomKey(new_key.key_data, key_size)) {
            std::cerr << "[DataProtection] Failed to generate random key" << std::endl;
            return false;
        }
        
        m_encryption_keys[key_id] = new_key;
        
        std::cout << "[DataProtection] Generated new key: " << key_id << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception generating key: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::SetMasterKey(const std::string& key_id) {
    std::lock_guard<std::mutex> lock(m_key_mutex);
    
    auto it = m_encryption_keys.find(key_id);
    if (it == m_encryption_keys.end()) {
        std::cerr << "[DataProtection] Key not found: " << key_id << std::endl;
        return false;
    }
    
    // Mark previous master key as regular key
    if (!m_master_key_id.empty()) {
        auto prev_master = m_encryption_keys.find(m_master_key_id);
        if (prev_master != m_encryption_keys.end()) {
            prev_master->second.is_master_key = false;
        }
    }
    
    // Set new master key
    it->second.is_master_key = true;
    m_master_key_id = key_id;
    
    std::cout << "[DataProtection] Set master key: " << key_id << std::endl;
    return true;
}

// Data classification
DataClassificationInfo DataProtection::ClassifyFile(const std::string& file_path) {
    DataClassificationInfo classification_info = {};
    
    try {
        classification_info.file_path = file_path;
        classification_info.classification_time = GetCurrentTimestampMs();
        classification_info.manual_override = false;
        
        // Read file content for analysis
        std::vector<uint8_t> file_content;
        if (!ReadFileContent(file_path, file_content)) {
            classification_info.classification = DataClassification::PUBLIC;
            classification_info.confidence_score = 0;
            classification_info.classification_reason = "Failed to read file";
            return classification_info;
        }
        
        // Convert to string for pattern matching
        std::string content(file_content.begin(), file_content.end());
        
        // Detect data types
        classification_info.detected_types = DetectDataTypes(content);
        
        // Determine classification based on detected types
        if (std::find(classification_info.detected_types.begin(),
                     classification_info.detected_types.end(),
                     DataType::SSN) != classification_info.detected_types.end() ||
            std::find(classification_info.detected_types.begin(),
                     classification_info.detected_types.end(),
                     DataType::MEDICAL_RECORD) != classification_info.detected_types.end()) {
            classification_info.classification = DataClassification::RESTRICTED;
            classification_info.confidence_score = 95;
        }
        else if (std::find(classification_info.detected_types.begin(),
                          classification_info.detected_types.end(),
                          DataType::CREDIT_CARD) != classification_info.detected_types.end() ||
                 std::find(classification_info.detected_types.begin(),
                          classification_info.detected_types.end(),
                          DataType::FINANCIAL_DATA) != classification_info.detected_types.end()) {
            classification_info.classification = DataClassification::CONFIDENTIAL;
            classification_info.confidence_score = 90;
        }
        else if (std::find(classification_info.detected_types.begin(),
                          classification_info.detected_types.end(),
                          DataType::EMAIL_ADDRESS) != classification_info.detected_types.end() ||
                 std::find(classification_info.detected_types.begin(),
                          classification_info.detected_types.end(),
                          DataType::PHONE_NUMBER) != classification_info.detected_types.end()) {
            classification_info.classification = DataClassification::INTERNAL;
            classification_info.confidence_score = 75;
        }
        else {
            classification_info.classification = DataClassification::PUBLIC;
            classification_info.confidence_score = 50;
        }
        
        classification_info.classification_reason = "Automatic classification based on content analysis";
        
        // Cache classification
        {
            std::lock_guard<std::mutex> class_lock(m_classification_mutex);
            m_file_classifications[file_path] = classification_info;
        }
        
        // Update statistics
        {
            std::lock_guard<std::mutex> stats_lock(m_statistics_mutex);
            m_statistics.total_data_classified++;
        }
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception classifying file: " << e.what() << std::endl;
        classification_info.classification = DataClassification::PUBLIC;
        classification_info.confidence_score = 0;
        classification_info.classification_reason = "Classification failed";
    }
    
    return classification_info;
}

std::vector<DataType> DataProtection::DetectDataTypes(const std::string& content) {
    std::vector<DataType> detected_types;
    
    try {
        // Check each data pattern
        for (const auto& pattern : m_data_patterns) {
            if (!pattern.enabled) {
                continue;
            }
            
            if (MatchesPattern(content, pattern)) {
                detected_types.push_back(pattern.data_type);
            }
        }
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception detecting data types: " << e.what() << std::endl;
    }
    
    return detected_types;
}

bool DataProtection::MatchesPattern(const std::string& content, const DataPattern& pattern) {
    try {
        // Use regex matching
        std::sregex_iterator iter(content.begin(), content.end(), pattern.pattern_regex);
        std::sregex_iterator end;
        
        int match_count = 0;
        for (; iter != end; ++iter) {
            match_count++;
            if (match_count >= pattern.confidence_threshold) {
                return true;
            }
        }
        
        return false;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception matching pattern: " << e.what() << std::endl;
        return false;
    }
}

// Monitoring
bool DataProtection::StartFileSystemMonitoring(const std::vector<std::string>& paths) {
    if (m_filesystem_monitoring_active) {
        return true;
    }
    
    m_monitored_paths = paths;
    m_filesystem_monitoring_active = true;
    
    m_filesystem_monitor_thread = std::thread(&DataProtection::FileSystemMonitoringThread, this);
    
    std::cout << "[DataProtection] File system monitoring started" << std::endl;
    return true;
}

bool DataProtection::StopFileSystemMonitoring() {
    if (!m_filesystem_monitoring_active) {
        return true;
    }
    
    m_filesystem_monitoring_active = false;
    
    if (m_filesystem_monitor_thread.joinable()) {
        m_filesystem_monitor_thread.join();
    }
    
    std::cout << "[DataProtection] File system monitoring stopped" << std::endl;
    return true;
}

// Statistics
DataProtectionStatistics DataProtection::GetStatistics() const {
    std::lock_guard<std::mutex> lock(m_statistics_mutex);
    return m_statistics;
}

// Internal methods
bool DataProtection::InitializeCryptography() {
    try {
        // Initialize OpenSSL
        OpenSSL_add_all_algorithms();
        
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception initializing cryptography: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::LoadDefaultPatterns() {
    try {
        // Credit card pattern
        DataPattern cc_pattern;
        cc_pattern.pattern_id = "credit_card";
        cc_pattern.name = "Credit Card Number";
        cc_pattern.description = "Detects credit card numbers";
        cc_pattern.data_type = DataType::CREDIT_CARD;
        cc_pattern.pattern_regex = std::regex(R"(\b(?:\d{4}[-\s]?){3}\d{4}\b)");
        cc_pattern.confidence_threshold = 1;
        cc_pattern.case_sensitive = false;
        cc_pattern.enabled = true;
        m_data_patterns.push_back(cc_pattern);
        
        // SSN pattern
        DataPattern ssn_pattern;
        ssn_pattern.pattern_id = "ssn";
        ssn_pattern.name = "Social Security Number";
        ssn_pattern.description = "Detects US Social Security Numbers";
        ssn_pattern.data_type = DataType::SSN;
        ssn_pattern.pattern_regex = std::regex(R"(\b\d{3}-\d{2}-\d{4}\b)");
        ssn_pattern.confidence_threshold = 1;
        ssn_pattern.case_sensitive = false;
        ssn_pattern.enabled = true;
        m_data_patterns.push_back(ssn_pattern);
        
        // Email pattern
        DataPattern email_pattern;
        email_pattern.pattern_id = "email";
        email_pattern.name = "Email Address";
        email_pattern.description = "Detects email addresses";
        email_pattern.data_type = DataType::EMAIL_ADDRESS;
        email_pattern.pattern_regex = std::regex(R"(\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b)");
        email_pattern.confidence_threshold = 1;
        email_pattern.case_sensitive = false;
        email_pattern.enabled = true;
        m_data_patterns.push_back(email_pattern);
        
        // Phone number pattern
        DataPattern phone_pattern;
        phone_pattern.pattern_id = "phone";
        phone_pattern.name = "Phone Number";
        phone_pattern.description = "Detects phone numbers";
        phone_pattern.data_type = DataType::PHONE_NUMBER;
        phone_pattern.pattern_regex = std::regex(R"(\b\(?(\d{3})\)?[-.\s]?(\d{3})[-.\s]?(\d{4})\b)");
        phone_pattern.confidence_threshold = 1;
        phone_pattern.case_sensitive = false;
        phone_pattern.enabled = true;
        m_data_patterns.push_back(phone_pattern);
        
        std::cout << "[DataProtection] Loaded " << m_data_patterns.size() << " default patterns" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception loading default patterns: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::LoadDefaultRules() {
    try {
        // High-sensitivity data rule
        DLPRule high_sensitivity_rule;
        high_sensitivity_rule.rule_id = "high_sensitivity";
        high_sensitivity_rule.name = "High Sensitivity Data Protection";
        high_sensitivity_rule.description = "Blocks transfer of highly sensitive data";
        high_sensitivity_rule.action = DLPAction::BLOCK;
        high_sensitivity_rule.min_classification = DataClassification::RESTRICTED;
        high_sensitivity_rule.priority = 1;
        high_sensitivity_rule.enabled = true;
        high_sensitivity_rule.monitored_locations = {
            DataLocation::NETWORK,
            DataLocation::REMOVABLE_MEDIA,
            DataLocation::CLOUD_STORAGE
        };
        m_dlp_rules.push_back(high_sensitivity_rule);
        
        // Financial data rule
        DLPRule financial_rule;
        financial_rule.rule_id = "financial_data";
        financial_rule.name = "Financial Data Protection";
        financial_rule.description = "Encrypts financial data transfers";
        financial_rule.action = DLPAction::ENCRYPT;
        financial_rule.min_classification = DataClassification::CONFIDENTIAL;
        financial_rule.priority = 2;
        financial_rule.enabled = true;
        financial_rule.monitored_locations = {
            DataLocation::NETWORK,
            DataLocation::REMOVABLE_MEDIA
        };
        m_dlp_rules.push_back(financial_rule);
        
        std::cout << "[DataProtection] Loaded " << m_dlp_rules.size() << " default DLP rules" << std::endl;
        return true;
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception loading default rules: " << e.what() << std::endl;
        return false;
    }
}

void DataProtection::CleanupResources() {
    std::cout << "[DataProtection] Cleaning up resources..." << std::endl;
    
    // Clear data structures
    {
        std::lock_guard<std::mutex> lock(m_key_mutex);
        m_encryption_keys.clear();
    }
    
    {
        std::lock_guard<std::mutex> lock(m_dlp_mutex);
        m_dlp_rules.clear();
        m_data_patterns.clear();
    }
    
    {
        std::lock_guard<std::mutex> lock(m_classification_mutex);
        m_file_classifications.clear();
    }
    
    std::cout << "[DataProtection] Resource cleanup complete" << std::endl;
}

bool DataProtection::GenerateRandomKey(std::vector<uint8_t>& key, size_t key_size) {
    key.resize(key_size);
    return RAND_bytes(key.data(), static_cast<int>(key_size)) == 1;
}

bool DataProtection::GenerateRandomIV(std::vector<uint8_t>& iv, size_t iv_size) {
    iv.resize(iv_size);
    return RAND_bytes(iv.data(), static_cast<int>(iv_size)) == 1;
}

bool DataProtection::ReadFileContent(const std::string& file_path, std::vector<uint8_t>& content) {
    try {
        std::ifstream file(file_path, std::ios::binary);
        if (!file.is_open()) {
            return false;
        }
        
        file.seekg(0, std::ios::end);
        size_t file_size = file.tellg();
        file.seekg(0, std::ios::beg);
        
        content.resize(file_size);
        file.read(reinterpret_cast<char*>(content.data()), file_size);
        
        return file.good();
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception reading file: " << e.what() << std::endl;
        return false;
    }
}

bool DataProtection::WriteFileContent(const std::string& file_path, const std::vector<uint8_t>& content) {
    try {
        std::ofstream file(file_path, std::ios::binary);
        if (!file.is_open()) {
            return false;
        }
        
        file.write(reinterpret_cast<const char*>(content.data()), content.size());
        
        return file.good();
        
    } catch (const std::exception& e) {
        std::cerr << "[DataProtection] Exception writing file: " << e.what() << std::endl;
        return false;
    }
}

void DataProtection::FileSystemMonitoringThread() {
    std::cout << "[DataProtection] File system monitoring thread started" << std::endl;
    
    while (m_filesystem_monitoring_active && !m_shutdown_requested) {
        try {
            // Monitor file system changes
            // This would typically use ReadDirectoryChangesW API
            // For demonstration, we'll just sleep
            
            std::this_thread::sleep_for(std::chrono::milliseconds(1000));
            
        } catch (const std::exception& e) {
            std::cerr << "[DataProtection] Exception in file system monitoring: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[DataProtection] File system monitoring thread stopped" << std::endl;
}

void DataProtection::DataClassificationThread() {
    std::cout << "[DataProtection] Data classification thread started" << std::endl;
    
    while (!m_shutdown_requested) {
        try {
            // Process classification queue
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            
        } catch (const std::exception& e) {
            std::cerr << "[DataProtection] Exception in classification thread: " << e.what() << std::endl;
        }
    }
    
    std::cout << "[DataProtection] Data classification thread stopped" << std::endl;
}

std::string DataProtection::GenerateUniqueId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(0, 15);
    
    std::stringstream ss;
    for (int i = 0; i < 32; ++i) {
        ss << std::hex << dis(gen);
    }
    
    return ss.str();
}

uint64_t DataProtection::GetCurrentTimestampMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

// Stub implementations for missing methods
bool DataProtection::EncryptFileInPlace(const std::string& file_path) {
    return EncryptFile(file_path, file_path + ".tmp") && 
           std::filesystem::remove(file_path) &&
           std::filesystem::rename(file_path + ".tmp", file_path);
}

bool DataProtection::DecryptFileInPlace(const std::string& file_path) {
    return DecryptFile(file_path, file_path + ".tmp") &&
           std::filesystem::remove(file_path) &&
           std::filesystem::rename(file_path + ".tmp", file_path);
}

bool DataProtection::StartClipboardMonitoring() {
    m_clipboard_monitoring_active = true;
    return true;
}

bool DataProtection::StopClipboardMonitoring() {
    m_clipboard_monitoring_active = false;
    return true;
}

bool DataProtection::StartNetworkMonitoring() {
    m_network_monitoring_active = true;
    return true;
}

bool DataProtection::StopNetworkMonitoring() {
    m_network_monitoring_active = false;
    return true;
}

} // namespace WindowsControl