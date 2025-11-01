#pragma once

#include <string>
#include <unordered_map>
#include <vector>
#include <memory>
#include <mutex>
#include <fstream>
#include <chrono>

namespace WindowsControl {
namespace Core {

enum class LogLevel {
    TRACE = 0,
    DEBUG = 1,
    INFO = 2,
    WARNING = 3,
    ERROR = 4,
    CRITICAL = 5
};

enum class ConfigSection {
    GENERAL,
    BEHAVIORAL_ANALYSIS,
    VIRUSTOTAL,
    MEMORY_SCANNER,
    SANDBOX,
    FIREWALL,
    LOGGING,
    PERFORMANCE
};

struct ConfigValue {
    std::string stringValue;
    int intValue;
    bool boolValue;
    double doubleValue;
    
    ConfigValue() : intValue(0), boolValue(false), doubleValue(0.0) {}
    ConfigValue(const std::string& str) : stringValue(str), intValue(0), boolValue(false), doubleValue(0.0) {}
    ConfigValue(int val) : intValue(val), boolValue(false), doubleValue(0.0) {}
    ConfigValue(bool val) : stringValue(val ? "true" : "false"), intValue(val ? 1 : 0), boolValue(val), doubleValue(0.0) {}
    ConfigValue(double val) : intValue(static_cast<int>(val)), boolValue(val != 0.0), doubleValue(val) {}
};

class Config {
public:
    static Config& getInstance();
    
    // Configuration management
    bool loadFromFile(const std::string& configPath);
    bool saveToFile(const std::string& configPath);
    bool loadDefaults();
    
    // Value getters
    std::string getString(ConfigSection section, const std::string& key, const std::string& defaultValue = "");
    int getInt(ConfigSection section, const std::string& key, int defaultValue = 0);
    bool getBool(ConfigSection section, const std::string& key, bool defaultValue = false);
    double getDouble(ConfigSection section, const std::string& key, double defaultValue = 0.0);
    std::vector<std::string> getStringArray(ConfigSection section, const std::string& key);
    
    // Value setters
    void setString(ConfigSection section, const std::string& key, const std::string& value);
    void setInt(ConfigSection section, const std::string& key, int value);
    void setBool(ConfigSection section, const std::string& key, bool value);
    void setDouble(ConfigSection section, const std::string& key, double value);
    void setStringArray(ConfigSection section, const std::string& key, const std::vector<std::string>& values);
    
    // Configuration validation
    bool validateConfiguration();
    std::vector<std::string> getValidationErrors();
    
    // Hot reload support
    void enableHotReload(bool enable);
    bool isHotReloadEnabled() const;
    void checkForConfigChanges();
    
    // Environment-specific configs
    void setEnvironment(const std::string& environment);
    std::string getEnvironment() const;
    
private:
    Config() = default;
    ~Config() = default;
    Config(const Config&) = delete;
    Config& operator=(const Config&) = delete;
    
    std::string sectionToString(ConfigSection section);
    ConfigSection stringToSection(const std::string& sectionStr);
    
    void loadDefaultValues();
    bool parseConfigLine(const std::string& line, std::string& section, std::string& key, std::string& value);
    std::string trim(const std::string& str);
    
    std::unordered_map<std::string, std::unordered_map<std::string, ConfigValue>> m_config;
    std::string m_configPath;
    std::string m_environment = "production";
    bool m_hotReloadEnabled = false;
    std::chrono::system_clock::time_point m_lastModified;
    std::vector<std::string> m_validationErrors;
    mutable std::mutex m_configMutex;
};

// Logging system
class Logger {
public:
    static Logger& getInstance();
    
    // Logging methods
    void trace(const std::string& message, const std::string& component = "");
    void debug(const std::string& message, const std::string& component = "");
    void info(const std::string& message, const std::string& component = "");
    void warning(const std::string& message, const std::string& component = "");
    void error(const std::string& message, const std::string& component = "");
    void critical(const std::string& message, const std::string& component = "");
    
    // Formatted logging
    template<typename... Args>
    void log(LogLevel level, const std::string& format, Args... args);
    
    // Configuration
    void setLogLevel(LogLevel level);
    LogLevel getLogLevel() const;
    void setLogFile(const std::string& filePath);
    void setMaxFileSize(size_t maxSize);
    void setMaxFiles(int maxFiles);
    void enableConsoleOutput(bool enable);
    void enableFileOutput(bool enable);
    void enableTimestamp(bool enable);
    void enableThreadId(bool enable);
    
    // Log rotation
    void rotateLogFile();
    void cleanOldLogFiles();
    
    // Performance logging
    void logPerformance(const std::string& operation, std::chrono::milliseconds duration);
    void startTimer(const std::string& operation);
    void endTimer(const std::string& operation);
    
    // Security event logging
    void logSecurityEvent(const std::string& eventType, const std::string& details, const std::string& severity = "INFO");
    void logThreatDetection(const std::string& threatType, const std::string& filePath, const std::string& details);
    void logSystemEvent(const std::string& eventType, const std::string& details);
    
    // Flush and cleanup
    void flush();
    void shutdown();
    
private:
    Logger() = default;
    ~Logger();
    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;
    
    void writeLog(LogLevel level, const std::string& message, const std::string& component);
    std::string formatLogMessage(LogLevel level, const std::string& message, const std::string& component);
    std::string logLevelToString(LogLevel level);
    std::string getCurrentTimestamp();
    std::string getCurrentThreadId();
    void checkFileRotation();
    
    LogLevel m_logLevel = LogLevel::INFO;
    std::string m_logFilePath;
    size_t m_maxFileSize = 10 * 1024 * 1024; // 10MB
    int m_maxFiles = 5;
    bool m_consoleOutput = true;
    bool m_fileOutput = true;
    bool m_timestampEnabled = true;
    bool m_threadIdEnabled = true;
    
    std::ofstream m_logFile;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> m_timers;
    mutable std::mutex m_logMutex;
    mutable std::mutex m_timerMutex;
};

// Utility macros for easier logging
#define LOG_TRACE(msg, ...) WindowsControl::Core::Logger::getInstance().trace(msg, ##__VA_ARGS__)
#define LOG_DEBUG(msg, ...) WindowsControl::Core::Logger::getInstance().debug(msg, ##__VA_ARGS__)
#define LOG_INFO(msg, ...) WindowsControl::Core::Logger::getInstance().info(msg, ##__VA_ARGS__)
#define LOG_WARNING(msg, ...) WindowsControl::Core::Logger::getInstance().warning(msg, ##__VA_ARGS__)
#define LOG_ERROR(msg, ...) WindowsControl::Core::Logger::getInstance().error(msg, ##__VA_ARGS__)
#define LOG_CRITICAL(msg, ...) WindowsControl::Core::Logger::getInstance().critical(msg, ##__VA_ARGS__)

#define LOG_SECURITY_EVENT(type, details, severity) \
    WindowsControl::Core::Logger::getInstance().logSecurityEvent(type, details, severity)

#define LOG_THREAT_DETECTION(type, path, details) \
    WindowsControl::Core::Logger::getInstance().logThreatDetection(type, path, details)

#define LOG_PERFORMANCE_START(operation) \
    WindowsControl::Core::Logger::getInstance().startTimer(operation)

#define LOG_PERFORMANCE_END(operation) \
    WindowsControl::Core::Logger::getInstance().endTimer(operation)

} // namespace Core
} // namespace WindowsControl