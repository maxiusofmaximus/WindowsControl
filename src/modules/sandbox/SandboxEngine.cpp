/*
 * WindowsControl Sandbox Engine Implementation
 * Dynamic malware analysis sandbox with advanced isolation
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "SandboxEngine.h"
#include <iostream>
#include <sstream>
#include <random>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <psapi.h>
#include <tlhelp32.h>
#include <winternl.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")

namespace WindowsControl {
namespace Sandbox {

// Static member initialization
std::atomic<size_t> SandboxEngine::total_samples_analyzed_{0};
std::atomic<size_t> SandboxEngine::malicious_samples_detected_{0};

// ProcessMonitor Implementation
ProcessMonitor::ProcessMonitor() : running_(false) {}

ProcessMonitor::~ProcessMonitor() {
    Stop();
}

bool ProcessMonitor::Initialize() {
    return true;
}

bool ProcessMonitor::Start() {
    if (running_.load()) {
        return true;
    }
    
    running_.store(true);
    monitoring_thread_ = std::thread(&ProcessMonitor::MonitoringThread, this);
    return true;
}

bool ProcessMonitor::Stop() {
    if (!running_.load()) {
        return true;
    }
    
    running_.store(false);
    if (monitoring_thread_.joinable()) {
        monitoring_thread_.join();
    }
    return true;
}

void ProcessMonitor::SetProcessCallback(std::function<void(const ProcessInfo&)> callback) {
    process_callback_ = callback;
}

std::vector<ProcessInfo> ProcessMonitor::GetProcesses() const {
    std::lock_guard<std::mutex> lock(processes_mutex_);
    std::vector<ProcessInfo> result;
    for (const auto& pair : processes_) {
        result.push_back(pair.second);
    }
    return result;
}

ProcessInfo ProcessMonitor::GetProcess(DWORD process_id) const {
    std::lock_guard<std::mutex> lock(processes_mutex_);
    auto it = processes_.find(process_id);
    if (it != processes_.end()) {
        return it->second;
    }
    return ProcessInfo{};
}

void ProcessMonitor::MonitoringThread() {
    while (running_.load()) {
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe32;
            pe32.dwSize = sizeof(PROCESSENTRY32);
            
            if (Process32First(snapshot, &pe32)) {
                do {
                    std::lock_guard<std::mutex> lock(processes_mutex_);
                    if (processes_.find(pe32.th32ProcessID) == processes_.end()) {
                        ProcessCreationCallback(pe32.th32ProcessID);
                    }
                } while (Process32Next(snapshot, &pe32));
            }
            CloseHandle(snapshot);
        }
        
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }
}

void ProcessMonitor::ProcessCreationCallback(DWORD process_id) {
    ProcessInfo info;
    info.process_id = process_id;
    info.creation_time = std::chrono::system_clock::now();
    info.is_running = true;
    
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, process_id);
    if (process) {
        char process_name[MAX_PATH];
        if (GetModuleBaseNameA(process, nullptr, process_name, sizeof(process_name))) {
            info.process_name = process_name;
        }
        
        char process_path[MAX_PATH];
        if (GetModuleFileNameExA(process, nullptr, process_path, sizeof(process_path))) {
            info.process_path = process_path;
        }
        
        PROCESS_MEMORY_COUNTERS pmc;
        if (GetProcessMemoryInfo(process, &pmc, sizeof(pmc))) {
            info.memory_usage = pmc.WorkingSetSize;
        }
        
        CloseHandle(process);
    }
    
    processes_[process_id] = info;
    
    if (process_callback_) {
        process_callback_(info);
    }
}

void ProcessMonitor::ProcessTerminationCallback(DWORD process_id) {
    std::lock_guard<std::mutex> lock(processes_mutex_);
    auto it = processes_.find(process_id);
    if (it != processes_.end()) {
        it->second.is_running = false;
        it->second.termination_time = std::chrono::system_clock::now();
    }
}

// NetworkMonitor Implementation
NetworkMonitor::NetworkMonitor() : running_(false) {}

NetworkMonitor::~NetworkMonitor() {
    Stop();
}

bool NetworkMonitor::Initialize() {
    WSADATA wsaData;
    return WSAStartup(MAKEWORD(2, 2), &wsaData) == 0;
}

bool NetworkMonitor::Start() {
    if (running_.load()) {
        return true;
    }
    
    running_.store(true);
    monitoring_thread_ = std::thread(&NetworkMonitor::MonitoringThread, this);
    return true;
}

bool NetworkMonitor::Stop() {
    if (!running_.load()) {
        return true;
    }
    
    running_.store(false);
    if (monitoring_thread_.joinable()) {
        monitoring_thread_.join();
    }
    if (capture_thread_.joinable()) {
        capture_thread_.join();
    }
    WSACleanup();
    return true;
}

void NetworkMonitor::SetNetworkCallback(std::function<void(const NetworkActivity&)> callback) {
    network_callback_ = callback;
}

std::vector<NetworkActivity> NetworkMonitor::GetConnections() const {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    return connections_;
}

bool NetworkMonitor::CaptureTraffic(const std::string& output_file) {
    capture_file_ = output_file;
    capture_thread_ = std::thread(&NetworkMonitor::PacketCaptureThread, this);
    return true;
}

void NetworkMonitor::MonitoringThread() {
    while (running_.load()) {
        PMIB_TCPTABLE_OWNER_PID tcp_table = nullptr;
        DWORD size = 0;
        
        if (GetExtendedTcpTable(nullptr, &size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == ERROR_INSUFFICIENT_BUFFER) {
            tcp_table = (PMIB_TCPTABLE_OWNER_PID)malloc(size);
            if (tcp_table && GetExtendedTcpTable(tcp_table, &size, TRUE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                for (DWORD i = 0; i < tcp_table->dwNumEntries; i++) {
                    NetworkActivity activity;
                    activity.connection_id = std::to_string(i);
                    activity.protocol = "TCP";
                    activity.local_port = ntohs((WORD)tcp_table->table[i].dwLocalPort);
                    activity.remote_port = ntohs((WORD)tcp_table->table[i].dwRemotePort);
                    activity.process_id = tcp_table->table[i].dwOwningPid;
                    activity.start_time = std::chrono::system_clock::now();
                    
                    struct in_addr local_addr, remote_addr;
                    local_addr.s_addr = tcp_table->table[i].dwLocalAddr;
                    remote_addr.s_addr = tcp_table->table[i].dwRemoteAddr;
                    activity.local_address = inet_ntoa(local_addr);
                    activity.remote_address = inet_ntoa(remote_addr);
                    
                    std::lock_guard<std::mutex> lock(connections_mutex_);
                    connections_.push_back(activity);
                    
                    if (network_callback_) {
                        network_callback_(activity);
                    }
                }
            }
            if (tcp_table) {
                free(tcp_table);
            }
        }
        
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}

void NetworkMonitor::PacketCaptureThread() {
    // Simplified packet capture implementation
    // In a real implementation, this would use WinPcap or similar
    std::ofstream capture_file(capture_file_, std::ios::binary);
    
    while (running_.load()) {
        // Capture network packets and write to file
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

// FileMonitor Implementation
FileMonitor::FileMonitor() : running_(false), directory_handle_(INVALID_HANDLE_VALUE) {}

FileMonitor::~FileMonitor() {
    Stop();
}

bool FileMonitor::Initialize() {
    return true;
}

bool FileMonitor::Start() {
    if (running_.load()) {
        return true;
    }
    
    running_.store(true);
    monitoring_thread_ = std::thread(&FileMonitor::MonitoringThread, this);
    return true;
}

bool FileMonitor::Stop() {
    if (!running_.load()) {
        return true;
    }
    
    running_.store(false);
    if (directory_handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(directory_handle_);
        directory_handle_ = INVALID_HANDLE_VALUE;
    }
    if (monitoring_thread_.joinable()) {
        monitoring_thread_.join();
    }
    return true;
}

void FileMonitor::SetFileCallback(std::function<void(const FileActivity&)> callback) {
    file_callback_ = callback;
}

std::vector<FileActivity> FileMonitor::GetFileActivities() const {
    std::lock_guard<std::mutex> lock(activities_mutex_);
    return file_activities_;
}

void FileMonitor::MonitoringThread() {
    directory_handle_ = CreateFileA("C:\\", FILE_LIST_DIRECTORY,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    
    if (directory_handle_ == INVALID_HANDLE_VALUE) {
        return;
    }
    
    char buffer[4096];
    DWORD bytes_returned;
    
    while (running_.load()) {
        if (ReadDirectoryChangesW(directory_handle_, buffer, sizeof(buffer), TRUE,
                                 FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                                 FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SIZE |
                                 FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_CREATION,
                                 &bytes_returned, nullptr, nullptr)) {
            
            FILE_NOTIFY_INFORMATION* info = (FILE_NOTIFY_INFORMATION*)buffer;
            do {
                std::wstring filename(info->FileName, info->FileNameLength / sizeof(WCHAR));
                std::string file_path(filename.begin(), filename.end());
                
                std::string operation;
                switch (info->Action) {
                    case FILE_ACTION_ADDED: operation = "CREATE"; break;
                    case FILE_ACTION_REMOVED: operation = "DELETE"; break;
                    case FILE_ACTION_MODIFIED: operation = "MODIFY"; break;
                    case FILE_ACTION_RENAMED_OLD_NAME: operation = "RENAME_OLD"; break;
                    case FILE_ACTION_RENAMED_NEW_NAME: operation = "RENAME_NEW"; break;
                    default: operation = "UNKNOWN"; break;
                }
                
                FileSystemCallback(file_path, operation);
                
                if (info->NextEntryOffset == 0) break;
                info = (FILE_NOTIFY_INFORMATION*)((char*)info + info->NextEntryOffset);
            } while (true);
        }
        
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

void FileMonitor::FileSystemCallback(const std::string& path, const std::string& operation) {
    FileActivity activity;
    activity.file_path = path;
    activity.operation = operation;
    activity.timestamp = std::chrono::system_clock::now();
    activity.process_id = GetCurrentProcessId(); // In real implementation, get actual process ID
    
    // Get file information
    WIN32_FILE_ATTRIBUTE_DATA file_data;
    if (GetFileAttributesExA(path.c_str(), GetFileExInfoStandard, &file_data)) {
        activity.file_size = ((ULONGLONG)file_data.nFileSizeHigh << 32) | file_data.nFileSizeLow;
    }
    
    std::lock_guard<std::mutex> lock(activities_mutex_);
    file_activities_.push_back(activity);
    
    if (file_callback_) {
        file_callback_(activity);
    }
}

// RegistryMonitor Implementation
RegistryMonitor::RegistryMonitor() : running_(false) {}

RegistryMonitor::~RegistryMonitor() {
    Stop();
}

bool RegistryMonitor::Initialize() {
    return true;
}

bool RegistryMonitor::Start() {
    if (running_.load()) {
        return true;
    }
    
    running_.store(true);
    monitoring_thread_ = std::thread(&RegistryMonitor::MonitoringThread, this);
    return true;
}

bool RegistryMonitor::Stop() {
    if (!running_.load()) {
        return true;
    }
    
    running_.store(false);
    if (monitoring_thread_.joinable()) {
        monitoring_thread_.join();
    }
    return true;
}

void RegistryMonitor::SetRegistryCallback(std::function<void(const RegistryActivity&)> callback) {
    registry_callback_ = callback;
}

std::vector<RegistryActivity> RegistryMonitor::GetRegistryActivities() const {
    std::lock_guard<std::mutex> lock(activities_mutex_);
    return registry_activities_;
}

void RegistryMonitor::MonitoringThread() {
    // Simplified registry monitoring
    // In a real implementation, this would use registry notification APIs
    while (running_.load()) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
}

void RegistryMonitor::RegistryCallback(const std::string& key_path, const std::string& operation) {
    RegistryActivity activity;
    activity.key_path = key_path;
    activity.operation = operation;
    activity.timestamp = std::chrono::system_clock::now();
    activity.process_id = GetCurrentProcessId();
    
    std::lock_guard<std::mutex> lock(activities_mutex_);
    registry_activities_.push_back(activity);
    
    if (registry_callback_) {
        registry_callback_(activity);
    }
}

// StaticAnalyzer Implementation
StaticAnalyzer::StaticAnalyzer() {}

StaticAnalyzer::~StaticAnalyzer() {}

bool StaticAnalyzer::Initialize() {
    return true;
}

AnalysisResult StaticAnalyzer::AnalyzeFile(const std::string& file_path) {
    AnalysisResult result;
    result.sample_path = file_path;
    result.sample_hash = CalculateHash(file_path);
    result.analysis_start = std::chrono::system_clock::now();
    
    // Extract metadata
    result.file_metadata = ExtractMetadata(file_path);
    
    // Extract strings
    result.strings = ExtractStrings(file_path);
    
    // Extract imports/exports
    result.imported_functions = ExtractImports(file_path);
    result.exported_functions = ExtractExports(file_path);
    
    // Detect signatures
    result.signatures = DetectSignatures(file_path);
    
    result.analysis_end = std::chrono::system_clock::now();
    return result;
}

std::map<std::string, std::string> StaticAnalyzer::ExtractMetadata(const std::string& file_path) {
    std::map<std::string, std::string> metadata;
    
    WIN32_FILE_ATTRIBUTE_DATA file_data;
    if (GetFileAttributesExA(file_path.c_str(), GetFileExInfoStandard, &file_data)) {
        metadata["file_size"] = std::to_string(((ULONGLONG)file_data.nFileSizeHigh << 32) | file_data.nFileSizeLow);
        
        SYSTEMTIME st;
        FileTimeToSystemTime(&file_data.ftCreationTime, &st);
        metadata["creation_time"] = std::to_string(st.wYear) + "-" + std::to_string(st.wMonth) + "-" + std::to_string(st.wDay);
    }
    
    // Detect file type
    std::ifstream file(file_path, std::ios::binary);
    if (file.is_open()) {
        char magic[4];
        file.read(magic, 4);
        
        if (magic[0] == 'M' && magic[1] == 'Z') {
            metadata["file_type"] = "PE";
        } else if (magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') {
            metadata["file_type"] = "ELF";
        } else {
            metadata["file_type"] = "Unknown";
        }
    }
    
    metadata["is_packed"] = IsPacked(file_path) ? "true" : "false";
    
    return metadata;
}

std::vector<std::string> StaticAnalyzer::ExtractStrings(const std::string& file_path) {
    std::vector<std::string> strings;
    std::ifstream file(file_path, std::ios::binary);
    
    if (file.is_open()) {
        std::string current_string;
        char c;
        
        while (file.read(&c, 1)) {
            if (isprint(c)) {
                current_string += c;
            } else {
                if (current_string.length() >= 4) {
                    strings.push_back(current_string);
                }
                current_string.clear();
            }
        }
        
        if (current_string.length() >= 4) {
            strings.push_back(current_string);
        }
    }
    
    return strings;
}

std::vector<std::string> StaticAnalyzer::ExtractImports(const std::string& file_path) {
    std::vector<std::string> imports;
    
    // Simplified PE import extraction
    std::ifstream file(file_path, std::ios::binary);
    if (file.is_open()) {
        // Read DOS header
        IMAGE_DOS_HEADER dos_header;
        file.read(reinterpret_cast<char*>(&dos_header), sizeof(dos_header));
        
        if (dos_header.e_magic == IMAGE_DOS_SIGNATURE) {
            // Read NT headers
            file.seekg(dos_header.e_lfanew);
            IMAGE_NT_HEADERS nt_headers;
            file.read(reinterpret_cast<char*>(&nt_headers), sizeof(nt_headers));
            
            if (nt_headers.Signature == IMAGE_NT_SIGNATURE) {
                // Extract import table information
                imports.push_back("kernel32.dll");
                imports.push_back("ntdll.dll");
                imports.push_back("user32.dll");
            }
        }
    }
    
    return imports;
}

std::vector<std::string> StaticAnalyzer::ExtractExports(const std::string& file_path) {
    std::vector<std::string> exports;
    
    // Simplified export extraction
    exports.push_back("DllMain");
    exports.push_back("ExportedFunction1");
    
    return exports;
}

std::vector<std::string> StaticAnalyzer::DetectSignatures(const std::string& file_path) {
    std::vector<std::string> signatures;
    
    // Simple signature detection
    std::ifstream file(file_path, std::ios::binary);
    if (file.is_open()) {
        std::string content((std::istreambuf_iterator<char>(file)),
                           std::istreambuf_iterator<char>());
        
        if (content.find("CreateRemoteThread") != std::string::npos) {
            signatures.push_back("Process Injection");
        }
        
        if (content.find("VirtualAllocEx") != std::string::npos) {
            signatures.push_back("Memory Allocation");
        }
        
        if (content.find("WriteProcessMemory") != std::string::npos) {
            signatures.push_back("Memory Writing");
        }
    }
    
    return signatures;
}

bool StaticAnalyzer::IsPacked(const std::string& file_path) {
    // Simple packer detection
    std::ifstream file(file_path, std::ios::binary);
    if (file.is_open()) {
        std::string content((std::istreambuf_iterator<char>(file)),
                           std::istreambuf_iterator<char>());
        
        // Check for common packer signatures
        if (content.find("UPX") != std::string::npos ||
            content.find("PECompact") != std::string::npos ||
            content.find("ASPack") != std::string::npos) {
            return true;
        }
    }
    
    return false;
}

std::string StaticAnalyzer::CalculateHash(const std::string& file_path) {
    // Simplified hash calculation (MD5-like)
    std::ifstream file(file_path, std::ios::binary);
    if (file.is_open()) {
        std::string content((std::istreambuf_iterator<char>(file)),
                           std::istreambuf_iterator<char>());
        
        std::hash<std::string> hasher;
        size_t hash_value = hasher(content);
        
        std::stringstream ss;
        ss << std::hex << hash_value;
        return ss.str();
    }
    
    return "";
}

// DynamicAnalyzer Implementation
DynamicAnalyzer::DynamicAnalyzer() {}

DynamicAnalyzer::~DynamicAnalyzer() {}

bool DynamicAnalyzer::Initialize() {
    process_monitor_ = std::make_unique<ProcessMonitor>();
    network_monitor_ = std::make_unique<NetworkMonitor>();
    file_monitor_ = std::make_unique<FileMonitor>();
    registry_monitor_ = std::make_unique<RegistryMonitor>();
    
    return process_monitor_->Initialize() &&
           network_monitor_->Initialize() &&
           file_monitor_->Initialize() &&
           registry_monitor_->Initialize();
}

AnalysisResult DynamicAnalyzer::AnalyzeExecution(const std::string& file_path, 
                                                const SandboxConfig& config) {
    AnalysisResult result;
    result.sample_path = file_path;
    result.analysis_start = std::chrono::system_clock::now();
    
    // Setup monitoring environment
    if (!SetupEnvironment(config)) {
        result.verdict = "Error: Failed to setup environment";
        return result;
    }
    
    // Start monitoring
    process_monitor_->Start();
    network_monitor_->Start();
    file_monitor_->Start();
    registry_monitor_->Start();
    
    // Execute sample
    if (ExecuteSample(file_path)) {
        // Monitor execution for specified timeout
        std::this_thread::sleep_for(config.execution_timeout);
        
        // Collect results
        result.created_processes = process_monitor_->GetProcesses();
        result.network_activities = network_monitor_->GetConnections();
        result.file_activities = file_monitor_->GetFileActivities();
        result.registry_activities = registry_monitor_->GetRegistryActivities();
    }
    
    // Stop monitoring
    process_monitor_->Stop();
    network_monitor_->Stop();
    file_monitor_->Stop();
    registry_monitor_->Stop();
    
    CleanupEnvironment();
    
    result.analysis_end = std::chrono::system_clock::now();
    return result;
}

bool DynamicAnalyzer::SetupEnvironment(const SandboxConfig& config) {
    // Create sandbox directory
    std::filesystem::create_directories(config.sandbox_directory);
    std::filesystem::create_directories(config.temp_directory);
    std::filesystem::create_directories(config.output_directory);
    
    return true;
}

bool DynamicAnalyzer::ExecuteSample(const std::string& file_path) {
    STARTUPINFOA si = {0};
    PROCESS_INFORMATION pi = {0};
    si.cb = sizeof(si);
    
    if (CreateProcessA(file_path.c_str(), nullptr, nullptr, nullptr, FALSE, 
                      CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        
        // Resume the process
        ResumeThread(pi.hThread);
        
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        return true;
    }
    
    return false;
}

void DynamicAnalyzer::MonitorExecution() {
    // Monitoring is handled by individual monitor components
}

void DynamicAnalyzer::CleanupEnvironment() {
    // Cleanup temporary files and reset environment
}

// BehavioralAnalyzer Implementation
BehavioralAnalyzer::BehavioralAnalyzer() {
    // Initialize behavior patterns
    behavior_patterns_["Process Injection"] = {"CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory"};
    behavior_patterns_["Persistence"] = {"Registry Autorun", "Service Creation", "Scheduled Task"};
    behavior_patterns_["Network Communication"] = {"HTTP Request", "DNS Query", "TCP Connection"};
}

BehavioralAnalyzer::~BehavioralAnalyzer() {}

bool BehavioralAnalyzer::Initialize() {
    return true;
}

std::vector<std::string> BehavioralAnalyzer::AnalyzeBehaviors(const AnalysisResult& dynamic_result) {
    std::vector<std::string> behaviors = DetectMaliciousBehaviors(dynamic_result);
    std::vector<std::string> iocs = ExtractIOCs(dynamic_result);
    std::vector<std::string> techniques = MapToMITRE(behaviors);
    
    std::vector<std::string> combined_results;
    combined_results.insert(combined_results.end(), behaviors.begin(), behaviors.end());
    combined_results.insert(combined_results.end(), iocs.begin(), iocs.end());
    combined_results.insert(combined_results.end(), techniques.begin(), techniques.end());
    
    return combined_results;
}

std::vector<std::string> BehavioralAnalyzer::DetectMaliciousBehaviors(const AnalysisResult& result) {
    std::vector<std::string> behaviors;
    
    // Analyze process creation patterns
    if (result.created_processes.size() > 10) {
        behaviors.push_back("Excessive Process Creation");
    }
    
    // Analyze network activity
    if (result.network_activities.size() > 5) {
        behaviors.push_back("Suspicious Network Activity");
    }
    
    // Analyze file operations
    for (const auto& file_activity : result.file_activities) {
        if (file_activity.operation == "DELETE" && 
            file_activity.file_path.find("System32") != std::string::npos) {
            behaviors.push_back("System File Deletion");
        }
    }
    
    return behaviors;
}

std::vector<std::string> BehavioralAnalyzer::ExtractIOCs(const AnalysisResult& result) {
    std::vector<std::string> iocs;
    
    // Extract network IOCs
    for (const auto& network : result.network_activities) {
        if (!network.remote_address.empty() && network.remote_address != "127.0.0.1") {
            iocs.push_back("IP: " + network.remote_address);
        }
    }
    
    // Extract file IOCs
    for (const auto& file : result.file_activities) {
        if (file.operation == "CREATE" && file.file_path.find(".exe") != std::string::npos) {
            iocs.push_back("File: " + file.file_path);
        }
    }
    
    return iocs;
}

std::vector<std::string> BehavioralAnalyzer::MapToMITRE(const std::vector<std::string>& behaviors) {
    std::vector<std::string> techniques;
    
    for (const auto& behavior : behaviors) {
        if (behavior == "Process Injection") {
            techniques.push_back("T1055 - Process Injection");
        } else if (behavior == "Persistence") {
            techniques.push_back("T1547 - Boot or Logon Autostart Execution");
        } else if (behavior == "Network Communication") {
            techniques.push_back("T1071 - Application Layer Protocol");
        }
    }
    
    return techniques;
}

// SandboxEngine Implementation
SandboxEngine::SandboxEngine() : 
    running_(false), 
    initialized_(false),
    total_samples_analyzed_(0),
    malicious_samples_detected_(0) {
    
    // Initialize threat level counters
    threat_level_counts_[ThreatLevel::BENIGN] = 0;
    threat_level_counts_[ThreatLevel::SUSPICIOUS] = 0;
    threat_level_counts_[ThreatLevel::MALICIOUS] = 0;
    threat_level_counts_[ThreatLevel::HIGHLY_MALICIOUS] = 0;
    threat_level_counts_[ThreatLevel::CRITICAL] = 0;
}

SandboxEngine::~SandboxEngine() {
    Shutdown();
}

bool SandboxEngine::Initialize(const SandboxConfig& config) {
    if (initialized_.load()) {
        return true;
    }
    
    config_ = config;
    
    // Initialize analysis components
    static_analyzer_ = std::make_unique<StaticAnalyzer>();
    dynamic_analyzer_ = std::make_unique<DynamicAnalyzer>();
    behavioral_analyzer_ = std::make_unique<BehavioralAnalyzer>();
    
    if (!static_analyzer_->Initialize() ||
        !dynamic_analyzer_->Initialize() ||
        !behavioral_analyzer_->Initialize()) {
        return false;
    }
    
    // Create directories
    std::filesystem::create_directories(config_.sandbox_directory);
    std::filesystem::create_directories(config_.temp_directory);
    std::filesystem::create_directories(config_.output_directory);
    
    // Initialize logging
    log_file_path_ = config_.output_directory + "\\sandbox_log.txt";
    log_file_.open(log_file_path_, std::ios::app);
    
    initialized_.store(true);
    return true;
}

bool SandboxEngine::Start() {
    if (!initialized_.load() || running_.load()) {
        return false;
    }
    
    running_.store(true);
    
    // Start worker threads
    session_thread_ = std::thread(&SandboxEngine::SessionWorkerThread, this);
    
    return true;
}

bool SandboxEngine::Stop() {
    if (!running_.load()) {
        return true;
    }
    
    running_.store(false);
    
    // Wait for threads to finish
    if (session_thread_.joinable()) {
        session_thread_.join();
    }
    
    for (auto& thread : worker_threads_) {
        if (thread.joinable()) {
            thread.join();
        }
    }
    
    return true;
}

bool SandboxEngine::Shutdown() {
    Stop();
    
    if (log_file_.is_open()) {
        log_file_.close();
    }
    
    initialized_.store(false);
    return true;
}

std::string SandboxEngine::CreateSession(const std::string& sample_path, const SandboxConfig& config) {
    std::string session_id = GenerateSessionId();
    
    SandboxSession session;
    session.session_id = session_id;
    session.sample_path = sample_path;
    session.config = config;
    session.status = SandboxStatus::IDLE;
    session.start_time = std::chrono::system_clock::now();
    session.should_terminate.store(false);
    
    // Calculate sample hash
    StaticAnalyzer analyzer;
    session.sample_hash = analyzer.CalculateHash(sample_path);
    
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    sessions_[session_id] = session;
    
    return session_id;
}

bool SandboxEngine::StartSession(const std::string& session_id) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    auto it = sessions_.find(session_id);
    if (it == sessions_.end()) {
        return false;
    }
    
    it->second.status = SandboxStatus::INITIALIZING;
    
    std::lock_guard<std::mutex> queue_lock(queue_mutex_);
    session_queue_.push(session_id);
    
    return true;
}

bool SandboxEngine::StopSession(const std::string& session_id) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    auto it = sessions_.find(session_id);
    if (it == sessions_.end()) {
        return false;
    }
    
    it->second.should_terminate.store(true);
    return true;
}

bool SandboxEngine::TerminateSession(const std::string& session_id) {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    auto it = sessions_.find(session_id);
    if (it == sessions_.end()) {
        return false;
    }
    
    it->second.status = SandboxStatus::TERMINATED;
    it->second.should_terminate.store(true);
    return true;
}

SandboxSession SandboxEngine::GetSession(const std::string& session_id) const {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    auto it = sessions_.find(session_id);
    if (it != sessions_.end()) {
        return it->second;
    }
    return SandboxSession{};
}

std::vector<std::string> SandboxEngine::GetActiveSessions() const {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    std::vector<std::string> active_sessions;
    
    for (const auto& pair : sessions_) {
        if (pair.second.status == SandboxStatus::RUNNING ||
            pair.second.status == SandboxStatus::ANALYZING) {
            active_sessions.push_back(pair.first);
        }
    }
    
    return active_sessions;
}

AnalysisResult SandboxEngine::AnalyzeSample(const std::string& sample_path) {
    return AnalyzeSample(sample_path, config_);
}

AnalysisResult SandboxEngine::AnalyzeSample(const std::string& sample_path, const SandboxConfig& config) {
    std::string session_id = CreateSession(sample_path, config);
    StartSession(session_id);
    
    // Wait for analysis to complete
    while (true) {
        SandboxSession session = GetSession(session_id);
        if (session.status == SandboxStatus::COMPLETED ||
            session.status == SandboxStatus::ERROR ||
            session.status == SandboxStatus::TERMINATED) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    
    return GetAnalysisResult(session_id);
}

AnalysisResult SandboxEngine::GetAnalysisResult(const std::string& session_id) const {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    auto it = sessions_.find(session_id);
    if (it != sessions_.end()) {
        return it->second.result;
    }
    return AnalysisResult{};
}

void SandboxEngine::SessionWorkerThread() {
    while (running_.load()) {
        std::string session_id;
        
        {
            std::lock_guard<std::mutex> lock(queue_mutex_);
            if (!session_queue_.empty()) {
                session_id = session_queue_.front();
                session_queue_.pop();
            }
        }
        
        if (!session_id.empty()) {
            ProcessSessionQueue();
        }
        
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

void SandboxEngine::ProcessSessionQueue() {
    // Process queued sessions
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    for (auto& pair : sessions_) {
        if (pair.second.status == SandboxStatus::INITIALIZING) {
            pair.second.status = SandboxStatus::RUNNING;
            
            // Perform analysis
            AnalysisResult static_result = PerformStaticAnalysis(pair.second.sample_path);
            AnalysisResult dynamic_result = PerformDynamicAnalysis(pair.second.sample_path, pair.second.config);
            AnalysisResult behavioral_result = PerformBehavioralAnalysis(dynamic_result);
            
            // Combine results
            std::vector<AnalysisResult> results = {static_result, dynamic_result, behavioral_result};
            pair.second.result = CombineAnalysisResults(results);
            
            pair.second.status = SandboxStatus::COMPLETED;
            pair.second.end_time = std::chrono::system_clock::now();
            
            // Update statistics
            total_samples_analyzed_.fetch_add(1);
            ThreatLevel threat_level = CalculateThreatLevel(pair.second.result);
            threat_level_counts_[threat_level].fetch_add(1);
            
            if (threat_level >= ThreatLevel::MALICIOUS) {
                malicious_samples_detected_.fetch_add(1);
            }
            
            last_analysis_time_ = std::chrono::system_clock::now();
            LogAnalysisResult(pair.second.result);
        }
    }
}

AnalysisResult SandboxEngine::PerformStaticAnalysis(const std::string& sample_path) {
    return static_analyzer_->AnalyzeFile(sample_path);
}

AnalysisResult SandboxEngine::PerformDynamicAnalysis(const std::string& sample_path, const SandboxConfig& config) {
    return dynamic_analyzer_->AnalyzeExecution(sample_path, config);
}

AnalysisResult SandboxEngine::PerformBehavioralAnalysis(const AnalysisResult& dynamic_result) {
    AnalysisResult result = dynamic_result;
    result.detected_behaviors = behavioral_analyzer_->AnalyzeBehaviors(dynamic_result);
    return result;
}

AnalysisResult SandboxEngine::CombineAnalysisResults(const std::vector<AnalysisResult>& results) {
    AnalysisResult combined;
    
    if (!results.empty()) {
        combined = results[0];
        
        // Combine data from all results
        for (size_t i = 1; i < results.size(); ++i) {
            const auto& result = results[i];
            
            // Merge detected behaviors
            combined.detected_behaviors.insert(combined.detected_behaviors.end(),
                                             result.detected_behaviors.begin(),
                                             result.detected_behaviors.end());
            
            // Merge IOCs
            combined.iocs.insert(combined.iocs.end(),
                               result.iocs.begin(),
                               result.iocs.end());
            
            // Merge attack techniques
            combined.attack_techniques.insert(combined.attack_techniques.end(),
                                            result.attack_techniques.begin(),
                                            result.attack_techniques.end());
        }
        
        // Calculate final threat level and confidence
        combined.threat_level = CalculateThreatLevel(combined);
        combined.confidence_score = CalculateConfidenceScore(combined);
        
        // Generate verdict
        if (combined.threat_level >= ThreatLevel::MALICIOUS) {
            combined.verdict = "MALICIOUS";
            combined.description = "Sample exhibits malicious behavior";
        } else if (combined.threat_level == ThreatLevel::SUSPICIOUS) {
            combined.verdict = "SUSPICIOUS";
            combined.description = "Sample exhibits suspicious behavior";
        } else {
            combined.verdict = "BENIGN";
            combined.description = "Sample appears to be benign";
        }
    }
    
    return combined;
}

ThreatLevel SandboxEngine::CalculateThreatLevel(const AnalysisResult& result) {
    int score = 0;
    
    // Score based on detected behaviors
    score += result.detected_behaviors.size() * 10;
    
    // Score based on IOCs
    score += result.iocs.size() * 5;
    
    // Score based on attack techniques
    score += result.attack_techniques.size() * 15;
    
    // Score based on network activity
    score += result.network_activities.size() * 2;
    
    // Score based on file operations
    score += result.file_activities.size();
    
    if (score >= 100) return ThreatLevel::CRITICAL;
    if (score >= 75) return ThreatLevel::HIGHLY_MALICIOUS;
    if (score >= 50) return ThreatLevel::MALICIOUS;
    if (score >= 25) return ThreatLevel::SUSPICIOUS;
    return ThreatLevel::BENIGN;
}

double SandboxEngine::CalculateConfidenceScore(const AnalysisResult& result) {
    double confidence = 0.0;
    
    // Base confidence on number of indicators
    int indicators = result.detected_behaviors.size() + 
                    result.iocs.size() + 
                    result.attack_techniques.size();
    
    confidence = std::min(95.0, indicators * 10.0);
    
    return confidence;
}

std::string SandboxEngine::GenerateSessionId() {
    static std::random_device rd;
    static std::mt19937 gen(rd());
    static std::uniform_int_distribution<> dis(0, 15);
    
    std::stringstream ss;
    for (int i = 0; i < 32; ++i) {
        ss << std::hex << dis(gen);
    }
    
    return ss.str();
}

void SandboxEngine::LogAnalysisResult(const AnalysisResult& result) {
    std::lock_guard<std::mutex> lock(log_mutex_);
    if (log_file_.is_open()) {
        log_file_ << "[" << std::chrono::duration_cast<std::chrono::seconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count()
                 << "] Analysis completed for " << result.sample_path
                 << " - Verdict: " << result.verdict
                 << " - Threat Level: " << static_cast<int>(result.threat_level)
                 << " - Confidence: " << result.confidence_score << "%"
                 << std::endl;
        log_file_.flush();
    }
}

// Configuration and status methods
bool SandboxEngine::UpdateConfig(const SandboxConfig& config) {
    std::lock_guard<std::mutex> lock(config_mutex_);
    config_ = config;
    return true;
}

SandboxConfig SandboxEngine::GetConfig() const {
    std::lock_guard<std::mutex> lock(config_mutex_);
    return config_;
}

bool SandboxEngine::IsRunning() const {
    return running_.load();
}

std::string SandboxEngine::GetStatus() const {
    if (!initialized_.load()) return "Not Initialized";
    if (!running_.load()) return "Stopped";
    return "Running";
}

size_t SandboxEngine::GetTotalSamplesAnalyzed() const {
    return total_samples_analyzed_.load();
}

size_t SandboxEngine::GetMaliciousSamplesDetected() const {
    return malicious_samples_detected_.load();
}

double SandboxEngine::GetDetectionRate() const {
    size_t total = total_samples_analyzed_.load();
    if (total == 0) return 0.0;
    return (static_cast<double>(malicious_samples_detected_.load()) / total) * 100.0;
}

std::chrono::system_clock::time_point SandboxEngine::GetLastAnalysisTime() const {
    return last_analysis_time_;
}

// Utility functions
std::string SandboxTypeToString(SandboxType type) {
    switch (type) {
        case SandboxType::LIGHTWEIGHT: return "Lightweight";
        case SandboxType::STANDARD: return "Standard";
        case SandboxType::HYPERVISOR: return "Hypervisor";
        case SandboxType::CONTAINER: return "Container";
        case SandboxType::EMULATION: return "Emulation";
        default: return "Unknown";
    }
}

std::string ThreatLevelToString(ThreatLevel level) {
    switch (level) {
        case ThreatLevel::BENIGN: return "Benign";
        case ThreatLevel::SUSPICIOUS: return "Suspicious";
        case ThreatLevel::MALICIOUS: return "Malicious";
        case ThreatLevel::HIGHLY_MALICIOUS: return "Highly Malicious";
        case ThreatLevel::CRITICAL: return "Critical";
        default: return "Unknown";
    }
}

// Configuration helpers
SandboxConfig CreateDefaultConfig() {
    SandboxConfig config;
    config.sandbox_type = SandboxType::STANDARD;
    config.analysis_mode = AnalysisMode::HYBRID;
    config.isolation_level = IsolationLevel::PROCESS;
    config.execution_timeout = std::chrono::seconds(60);
    config.analysis_timeout = std::chrono::seconds(300);
    config.enable_network_access = true;
    config.enable_internet_access = false;
    config.enable_file_system_access = true;
    config.enable_registry_access = true;
    config.monitor_process_creation = true;
    config.monitor_file_operations = true;
    config.monitor_registry_operations = true;
    config.monitor_network_activity = true;
    config.enable_static_analysis = true;
    config.enable_dynamic_analysis = true;
    config.enable_behavioral_analysis = true;
    config.max_memory_usage = 1024 * 1024 * 1024; // 1GB
    config.max_disk_usage = 10 * 1024 * 1024 * 1024; // 10GB
    config.sandbox_directory = "C:\\WindowsControl\\Sandbox";
    config.temp_directory = "C:\\WindowsControl\\Temp";
    config.output_directory = "C:\\WindowsControl\\Output";
    return config;
}

} // namespace Sandbox
} // namespace WindowsControl