#include "Config.h"
#include <iostream>
#include <sstream>
#include <algorithm>
#include <filesystem>
#include <thread>
#include <iomanip>
#include <regex>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace WindowsControl {
namespace Core {

// Config Implementation
Config& Config::getInstance() {
    static Config instance;
    return instance;
}

bool Config::loadFromFile(const std::string& configPath) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    
    m_configPath = configPath;
    std::ifstream file(configPath);
    
    if (!file.is_open()) {
        Logger::getInstance().warning("No se pudo abrir el archivo de configuración: " + configPath);
        loadDefaultValues();
        return false;
    }
    
    // Clear existing config
    m_config.clear();
    loadDefaultValues();
    
    std::string line;
    std::string currentSection = "GENERAL";
    int lineNumber = 0;
    
    while (std::getline(file, line)) {
        lineNumber++;
        line = trim(line);
        
        // Skip empty lines and comments
        if (line.empty() || line[0] == '#' || line[0] == ';') {
            continue;
        }
        
        // Check for section headers
        if (line[0] == '[' && line.back() == ']') {
            currentSection = line.substr(1, line.length() - 2);
            continue;
        }
        
        // Parse key-value pairs
        std::string section, key, value;
        if (parseConfigLine(line, section, key, value)) {
            if (section.empty()) section = currentSection;
            m_config[section][key] = ConfigValue(value);
        } else {
            Logger::getInstance().warning("Error parsing config line " + std::to_string(lineNumber) + ": " + line);
        }
    }
    
    file.close();
    
    // Update last modified time
    try {
        auto ftime = std::filesystem::last_write_time(configPath);
        m_lastModified = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
            ftime - std::filesystem::file_time_type::clock::now() + std::chrono::system_clock::now());
    } catch (const std::exception& e) {
        Logger::getInstance().warning("No se pudo obtener la fecha de modificación del archivo de configuración: " + std::string(e.what()));
    }
    
    Logger::getInstance().info("Configuración cargada desde: " + configPath);
    return validateConfiguration();
}

bool Config::saveToFile(const std::string& configPath) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    
    std::ofstream file(configPath);
    if (!file.is_open()) {
        Logger::getInstance().error("No se pudo crear el archivo de configuración: " + configPath);
        return false;
    }
    
    file << "# WindowsControl Security Suite Configuration\n";
    file << "# Generated on: " << std::chrono::system_clock::now().time_since_epoch().count() << "\n\n";
    
    for (const auto& section : m_config) {
        file << "[" << section.first << "]\n";
        for (const auto& keyValue : section.second) {
            file << keyValue.first << "=" << keyValue.second.stringValue << "\n";
        }
        file << "\n";
    }
    
    file.close();
    Logger::getInstance().info("Configuración guardada en: " + configPath);
    return true;
}

bool Config::loadDefaults() {
    std::lock_guard<std::mutex> lock(m_configMutex);
    loadDefaultValues();
    return true;
}

void Config::loadDefaultValues() {
    // General settings
    m_config["GENERAL"]["app_name"] = ConfigValue("WindowsControl Security Suite");
    m_config["GENERAL"]["version"] = ConfigValue("1.0.0");
    m_config["GENERAL"]["update_check_interval"] = ConfigValue(3600); // 1 hour
    m_config["GENERAL"]["max_threads"] = ConfigValue(std::thread::hardware_concurrency());
    m_config["GENERAL"]["temp_directory"] = ConfigValue("C:\\Temp\\WindowsControl");
    
    // Behavioral Analysis
    m_config["BEHAVIORAL_ANALYSIS"]["enabled"] = ConfigValue(true);
    m_config["BEHAVIORAL_ANALYSIS"]["ml_model_path"] = ConfigValue("models\\behavioral_model.bin");
    m_config["BEHAVIORAL_ANALYSIS"]["sensitivity_level"] = ConfigValue(3); // 1-5 scale
    m_config["BEHAVIORAL_ANALYSIS"]["learning_mode"] = ConfigValue(true);
    m_config["BEHAVIORAL_ANALYSIS"]["max_events_buffer"] = ConfigValue(10000);
    m_config["BEHAVIORAL_ANALYSIS"]["analysis_interval"] = ConfigValue(5000); // 5 seconds
    
    // VirusTotal Integration
    m_config["VIRUSTOTAL"]["enabled"] = ConfigValue(false);
    m_config["VIRUSTOTAL"]["api_key"] = ConfigValue("");
    m_config["VIRUSTOTAL"]["cache_duration"] = ConfigValue(86400); // 24 hours
    m_config["VIRUSTOTAL"]["max_requests_per_minute"] = ConfigValue(4);
    m_config["VIRUSTOTAL"]["timeout_seconds"] = ConfigValue(30);
    m_config["VIRUSTOTAL"]["auto_submit"] = ConfigValue(false);
    
    // Memory Scanner
    m_config["MEMORY_SCANNER"]["enabled"] = ConfigValue(true);
    m_config["MEMORY_SCANNER"]["scan_interval"] = ConfigValue(300); // 5 minutes
    m_config["MEMORY_SCANNER"]["deep_scan"] = ConfigValue(false);
    m_config["MEMORY_SCANNER"]["scan_system_processes"] = ConfigValue(true);
    m_config["MEMORY_SCANNER"]["max_scan_time"] = ConfigValue(120); // 2 minutes
    
    // Sandbox
    m_config["SANDBOX"]["enabled"] = ConfigValue(true);
    m_config["SANDBOX"]["isolation_level"] = ConfigValue(2); // 1-3 scale
    m_config["SANDBOX"]["max_execution_time"] = ConfigValue(300); // 5 minutes
    m_config["SANDBOX"]["network_isolation"] = ConfigValue(true);
    m_config["SANDBOX"]["file_system_isolation"] = ConfigValue(true);
    
    // Firewall
    m_config["FIREWALL"]["enabled"] = ConfigValue(true);
    m_config["FIREWALL"]["default_policy"] = ConfigValue("ALLOW");
    m_config["FIREWALL"]["log_blocked_connections"] = ConfigValue(true);
    m_config["FIREWALL"]["auto_learn_rules"] = ConfigValue(false);
    
    // Logging
    m_config["LOGGING"]["level"] = ConfigValue("INFO");
    m_config["LOGGING"]["file_path"] = ConfigValue("logs\\windowscontrol.log");
    m_config["LOGGING"]["max_file_size"] = ConfigValue(10485760); // 10MB
    m_config["LOGGING"]["max_files"] = ConfigValue(5);
    m_config["LOGGING"]["console_output"] = ConfigValue(true);
    m_config["LOGGING"]["timestamp"] = ConfigValue(true);
    m_config["LOGGING"]["thread_id"] = ConfigValue(true);
    
    // Performance
    m_config["PERFORMANCE"]["cpu_usage_limit"] = ConfigValue(80);
    m_config["PERFORMANCE"]["memory_usage_limit"] = ConfigValue(512); // MB
    m_config["PERFORMANCE"]["disk_io_limit"] = ConfigValue(100); // MB/s
    m_config["PERFORMANCE"]["performance_monitoring"] = ConfigValue(true);
}

std::string Config::getString(ConfigSection section, const std::string& key, const std::string& defaultValue) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    std::string sectionStr = sectionToString(section);
    
    auto sectionIt = m_config.find(sectionStr);
    if (sectionIt != m_config.end()) {
        auto keyIt = sectionIt->second.find(key);
        if (keyIt != sectionIt->second.end()) {
            return keyIt->second.stringValue;
        }
    }
    return defaultValue;
}

int Config::getInt(ConfigSection section, const std::string& key, int defaultValue) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    std::string sectionStr = sectionToString(section);
    
    auto sectionIt = m_config.find(sectionStr);
    if (sectionIt != m_config.end()) {
        auto keyIt = sectionIt->second.find(key);
        if (keyIt != sectionIt->second.end()) {
            try {
                return std::stoi(keyIt->second.stringValue);
            } catch (const std::exception&) {
                return keyIt->second.intValue;
            }
        }
    }
    return defaultValue;
}

bool Config::getBool(ConfigSection section, const std::string& key, bool defaultValue) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    std::string sectionStr = sectionToString(section);
    
    auto sectionIt = m_config.find(sectionStr);
    if (sectionIt != m_config.end()) {
        auto keyIt = sectionIt->second.find(key);
        if (keyIt != sectionIt->second.end()) {
            std::string value = keyIt->second.stringValue;
            std::transform(value.begin(), value.end(), value.begin(), ::tolower);
            return value == "true" || value == "1" || value == "yes" || value == "on";
        }
    }
    return defaultValue;
}

double Config::getDouble(ConfigSection section, const std::string& key, double defaultValue) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    std::string sectionStr = sectionToString(section);
    
    auto sectionIt = m_config.find(sectionStr);
    if (sectionIt != m_config.end()) {
        auto keyIt = sectionIt->second.find(key);
        if (keyIt != sectionIt->second.end()) {
            try {
                return std::stod(keyIt->second.stringValue);
            } catch (const std::exception&) {
                return keyIt->second.doubleValue;
            }
        }
    }
    return defaultValue;
}

void Config::setString(ConfigSection section, const std::string& key, const std::string& value) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    std::string sectionStr = sectionToString(section);
    m_config[sectionStr][key] = ConfigValue(value);
}

void Config::setInt(ConfigSection section, const std::string& key, int value) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    std::string sectionStr = sectionToString(section);
    m_config[sectionStr][key] = ConfigValue(value);
}

void Config::setBool(ConfigSection section, const std::string& key, bool value) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    std::string sectionStr = sectionToString(section);
    m_config[sectionStr][key] = ConfigValue(value);
}

void Config::setDouble(ConfigSection section, const std::string& key, double value) {
    std::lock_guard<std::mutex> lock(m_configMutex);
    std::string sectionStr = sectionToString(section);
    m_config[sectionStr][key] = ConfigValue(value);
}

bool Config::validateConfiguration() {
    m_validationErrors.clear();
    
    // Validate VirusTotal API key if enabled
    if (getBool(ConfigSection::VIRUSTOTAL, "enabled")) {
        std::string apiKey = getString(ConfigSection::VIRUSTOTAL, "api_key");
        if (apiKey.empty()) {
            m_validationErrors.push_back("VirusTotal está habilitado pero no se proporcionó API key");
        }
    }
    
    // Validate thread count
    int maxThreads = getInt(ConfigSection::GENERAL, "max_threads");
    if (maxThreads <= 0 || maxThreads > 64) {
        m_validationErrors.push_back("Número de threads inválido: " + std::to_string(maxThreads));
    }
    
    // Validate memory limits
    int memoryLimit = getInt(ConfigSection::PERFORMANCE, "memory_usage_limit");
    if (memoryLimit < 64 || memoryLimit > 8192) {
        m_validationErrors.push_back("Límite de memoria inválido: " + std::to_string(memoryLimit) + "MB");
    }
    
    // Validate log file path
    std::string logPath = getString(ConfigSection::LOGGING, "file_path");
    if (!logPath.empty()) {
        std::filesystem::path path(logPath);
        if (!std::filesystem::exists(path.parent_path())) {
            try {
                std::filesystem::create_directories(path.parent_path());
            } catch (const std::exception& e) {
                m_validationErrors.push_back("No se pudo crear el directorio de logs: " + std::string(e.what()));
            }
        }
    }
    
    return m_validationErrors.empty();
}

std::vector<std::string> Config::getValidationErrors() {
    return m_validationErrors;
}

std::string Config::sectionToString(ConfigSection section) {
    switch (section) {
        case ConfigSection::GENERAL: return "GENERAL";
        case ConfigSection::BEHAVIORAL_ANALYSIS: return "BEHAVIORAL_ANALYSIS";
        case ConfigSection::VIRUSTOTAL: return "VIRUSTOTAL";
        case ConfigSection::MEMORY_SCANNER: return "MEMORY_SCANNER";
        case ConfigSection::SANDBOX: return "SANDBOX";
        case ConfigSection::FIREWALL: return "FIREWALL";
        case ConfigSection::LOGGING: return "LOGGING";
        case ConfigSection::PERFORMANCE: return "PERFORMANCE";
        default: return "GENERAL";
    }
}

bool Config::parseConfigLine(const std::string& line, std::string& section, std::string& key, std::string& value) {
    size_t equalPos = line.find('=');
    if (equalPos == std::string::npos) {
        return false;
    }
    
    key = trim(line.substr(0, equalPos));
    value = trim(line.substr(equalPos + 1));
    
    return !key.empty();
}

std::string Config::trim(const std::string& str) {
    size_t start = str.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";
    
    size_t end = str.find_last_not_of(" \t\r\n");
    return str.substr(start, end - start + 1);
}

// Logger Implementation
Logger& Logger::getInstance() {
    static Logger instance;
    return instance;
}

Logger::~Logger() {
    shutdown();
}

void Logger::trace(const std::string& message, const std::string& component) {
    writeLog(LogLevel::TRACE, message, component);
}

void Logger::debug(const std::string& message, const std::string& component) {
    writeLog(LogLevel::DEBUG, message, component);
}

void Logger::info(const std::string& message, const std::string& component) {
    writeLog(LogLevel::INFO, message, component);
}

void Logger::warning(const std::string& message, const std::string& component) {
    writeLog(LogLevel::WARNING, message, component);
}

void Logger::error(const std::string& message, const std::string& component) {
    writeLog(LogLevel::ERROR, message, component);
}

void Logger::critical(const std::string& message, const std::string& component) {
    writeLog(LogLevel::CRITICAL, message, component);
}

void Logger::setLogLevel(LogLevel level) {
    std::lock_guard<std::mutex> lock(m_logMutex);
    m_logLevel = level;
}

LogLevel Logger::getLogLevel() const {
    std::lock_guard<std::mutex> lock(m_logMutex);
    return m_logLevel;
}

void Logger::setLogFile(const std::string& filePath) {
    std::lock_guard<std::mutex> lock(m_logMutex);
    
    if (m_logFile.is_open()) {
        m_logFile.close();
    }
    
    m_logFilePath = filePath;
    
    // Create directory if it doesn't exist
    std::filesystem::path path(filePath);
    if (!std::filesystem::exists(path.parent_path())) {
        std::filesystem::create_directories(path.parent_path());
    }
    
    m_logFile.open(filePath, std::ios::app);
    if (!m_logFile.is_open()) {
        std::cerr << "Error: No se pudo abrir el archivo de log: " << filePath << std::endl;
    }
}

void Logger::writeLog(LogLevel level, const std::string& message, const std::string& component) {
    if (level < m_logLevel) {
        return;
    }
    
    std::lock_guard<std::mutex> lock(m_logMutex);
    
    std::string formattedMessage = formatLogMessage(level, message, component);
    
    if (m_consoleOutput) {
        std::cout << formattedMessage << std::endl;
    }
    
    if (m_fileOutput && m_logFile.is_open()) {
        m_logFile << formattedMessage << std::endl;
        m_logFile.flush();
        checkFileRotation();
    }
}

std::string Logger::formatLogMessage(LogLevel level, const std::string& message, const std::string& component) {
    std::ostringstream oss;
    
    if (m_timestampEnabled) {
        oss << "[" << getCurrentTimestamp() << "] ";
    }
    
    oss << "[" << logLevelToString(level) << "] ";
    
    if (m_threadIdEnabled) {
        oss << "[" << getCurrentThreadId() << "] ";
    }
    
    if (!component.empty()) {
        oss << "[" << component << "] ";
    }
    
    oss << message;
    
    return oss.str();
}

std::string Logger::logLevelToString(LogLevel level) {
    switch (level) {
        case LogLevel::TRACE: return "TRACE";
        case LogLevel::DEBUG: return "DEBUG";
        case LogLevel::INFO: return "INFO";
        case LogLevel::WARNING: return "WARN";
        case LogLevel::ERROR: return "ERROR";
        case LogLevel::CRITICAL: return "CRIT";
        default: return "UNKNOWN";
    }
}

std::string Logger::getCurrentTimestamp() {
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()) % 1000;
    
    std::ostringstream oss;
    oss << std::put_time(std::localtime(&time_t), "%Y-%m-%d %H:%M:%S");
    oss << "." << std::setfill('0') << std::setw(3) << ms.count();
    
    return oss.str();
}

std::string Logger::getCurrentThreadId() {
    std::ostringstream oss;
    oss << std::this_thread::get_id();
    return oss.str();
}

void Logger::checkFileRotation() {
    if (m_logFilePath.empty() || !m_logFile.is_open()) {
        return;
    }
    
    try {
        auto fileSize = std::filesystem::file_size(m_logFilePath);
        if (fileSize >= m_maxFileSize) {
            rotateLogFile();
        }
    } catch (const std::exception&) {
        // Ignore errors in file size check
    }
}

void Logger::rotateLogFile() {
    if (m_logFile.is_open()) {
        m_logFile.close();
    }
    
    // Rotate existing files
    for (int i = m_maxFiles - 1; i > 0; --i) {
        std::string oldFile = m_logFilePath + "." + std::to_string(i);
        std::string newFile = m_logFilePath + "." + std::to_string(i + 1);
        
        if (std::filesystem::exists(oldFile)) {
            if (i == m_maxFiles - 1) {
                std::filesystem::remove(newFile);
            }
            std::filesystem::rename(oldFile, newFile);
        }
    }
    
    // Move current log to .1
    if (std::filesystem::exists(m_logFilePath)) {
        std::filesystem::rename(m_logFilePath, m_logFilePath + ".1");
    }
    
    // Open new log file
    m_logFile.open(m_logFilePath, std::ios::app);
}

void Logger::logSecurityEvent(const std::string& eventType, const std::string& details, const std::string& severity) {
    std::ostringstream oss;
    oss << "SECURITY_EVENT [" << eventType << "] [" << severity << "] " << details;
    
    if (severity == "CRITICAL" || severity == "HIGH") {
        critical(oss.str(), "SECURITY");
    } else if (severity == "MEDIUM") {
        warning(oss.str(), "SECURITY");
    } else {
        info(oss.str(), "SECURITY");
    }
}

void Logger::logThreatDetection(const std::string& threatType, const std::string& filePath, const std::string& details) {
    std::ostringstream oss;
    oss << "THREAT_DETECTED [" << threatType << "] File: " << filePath << " Details: " << details;
    critical(oss.str(), "THREAT_DETECTION");
}

void Logger::startTimer(const std::string& operation) {
    std::lock_guard<std::mutex> lock(m_timerMutex);
    m_timers[operation] = std::chrono::steady_clock::now();
}

void Logger::endTimer(const std::string& operation) {
    std::lock_guard<std::mutex> lock(m_timerMutex);
    
    auto it = m_timers.find(operation);
    if (it != m_timers.end()) {
        auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - it->second);
        
        logPerformance(operation, duration);
        m_timers.erase(it);
    }
}

void Logger::logPerformance(const std::string& operation, std::chrono::milliseconds duration) {
    std::ostringstream oss;
    oss << "PERFORMANCE [" << operation << "] Duration: " << duration.count() << "ms";
    debug(oss.str(), "PERFORMANCE");
}

void Logger::flush() {
    std::lock_guard<std::mutex> lock(m_logMutex);
    if (m_logFile.is_open()) {
        m_logFile.flush();
    }
}

void Logger::shutdown() {
    std::lock_guard<std::mutex> lock(m_logMutex);
    if (m_logFile.is_open()) {
        m_logFile.close();
    }
}

} // namespace Core
} // namespace WindowsControl