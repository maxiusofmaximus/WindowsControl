#pragma once

#include <windows.h>
#include <wininet.h>
#include <urlmon.h>
#include <string>
#include <vector>
#include <memory>
#include <atomic>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <functional>
#include <map>

// Forward declarations
class Logger;
class ConfigManager;

// Update service constants
#define WC_UPDATE_SERVICE_NAME         TEXT("WindowsControlUpdateService")
#define WC_UPDATE_SERVICE_DISPLAY_NAME TEXT("Windows Control Update Service")
#define WC_UPDATE_SERVICE_DESCRIPTION  TEXT("Manages automatic updates for Windows Control Security components and definitions")

// Update types
enum class WC_UPDATE_TYPE {
    VIRUS_DEFINITIONS = 0,
    MALWARE_SIGNATURES,
    BEHAVIORAL_RULES,
    FIREWALL_RULES,
    WEB_FILTERS,
    THREAT_INTELLIGENCE,
    APPLICATION_WHITELIST,
    VULNERABILITY_DATABASE,
    FIRMWARE_SIGNATURES,
    ENGINE_UPDATES,
    CONFIGURATION_UPDATES
};

// Update status
enum class WC_UPDATE_STATUS {
    IDLE = 0,
    CHECKING,
    DOWNLOADING,
    INSTALLING,
    COMPLETED,
    FAILED,
    CANCELLED,
    ROLLBACK
};

// Update priority
enum class WC_UPDATE_PRIORITY {
    LOW = 0,
    NORMAL,
    HIGH,
    CRITICAL,
    EMERGENCY
};

// Update source
enum class WC_UPDATE_SOURCE {
    OFFICIAL_SERVER = 0,
    MIRROR_SERVER,
    LOCAL_REPOSITORY,
    PEER_TO_PEER,
    MANUAL_UPLOAD
};

// Update information
struct WC_UPDATE_INFO {
    std::wstring wsUpdateId;
    std::wstring wsName;
    std::wstring wsDescription;
    std::wstring wsVersion;
    WC_UPDATE_TYPE Type;
    WC_UPDATE_PRIORITY Priority;
    WC_UPDATE_SOURCE Source;
    DWORD dwSize;
    std::wstring wsChecksum;
    std::wstring wsDownloadUrl;
    SYSTEMTIME ReleaseTime;
    SYSTEMTIME ExpirationTime;
    BOOL bMandatory;
    BOOL bRequiresRestart;
    std::vector<std::wstring> Dependencies;
    std::vector<std::wstring> ConflictsWith;
};

// Update task
struct WC_UPDATE_TASK {
    std::wstring wsTaskId;
    WC_UPDATE_INFO UpdateInfo;
    WC_UPDATE_STATUS Status;
    DWORD dwProgress;
    std::wstring wsLocalPath;
    std::wstring wsBackupPath;
    SYSTEMTIME StartTime;
    SYSTEMTIME EndTime;
    std::wstring wsErrorMessage;
    DWORD dwRetryCount;
    DWORD dwMaxRetries;
};

// Update configuration
struct WC_UPDATE_CONFIG {
    BOOL bAutoUpdate;
    BOOL bAutoDownload;
    BOOL bAutoInstall;
    DWORD dwCheckInterval;
    DWORD dwRetryInterval;
    DWORD dwMaxRetries;
    DWORD dwDownloadTimeout;
    DWORD dwInstallTimeout;
    std::wstring wsUpdateServer;
    std::wstring wsProxyServer;
    std::wstring wsProxyUsername;
    std::wstring wsProxyPassword;
    std::wstring wsLocalRepository;
    BOOL bUseP2P;
    BOOL bVerifySignatures;
    BOOL bCreateBackups;
    BOOL bRollbackOnFailure;
    std::vector<WC_UPDATE_TYPE> EnabledTypes;
    std::vector<std::wstring> ExcludedUpdates;
};

// Update statistics
struct WC_UPDATE_STATISTICS {
    DWORD dwTotalUpdates;
    DWORD dwSuccessfulUpdates;
    DWORD dwFailedUpdates;
    DWORD dwCancelledUpdates;
    DWORD dwRollbacks;
    LARGE_INTEGER liTotalDownloaded;
    DWORD dwAverageDownloadSpeed;
    SYSTEMTIME LastUpdateCheck;
    SYSTEMTIME LastSuccessfulUpdate;
    DWORD dwCurrentVersion;
    std::map<WC_UPDATE_TYPE, SYSTEMTIME> LastUpdateByType;
};

// Update callback
typedef std::function<void(const WC_UPDATE_TASK&)> UpdateCallback;

class UpdateService {
public:
    UpdateService();
    ~UpdateService();

    // Service lifecycle
    BOOL Initialize(Logger* pLogger, ConfigManager* pConfigManager);
    BOOL Start();
    BOOL Stop();
    BOOL Pause();
    BOOL Resume();

    // Update management
    BOOL CheckForUpdates();
    BOOL DownloadUpdate(const std::wstring& wsUpdateId);
    BOOL InstallUpdate(const std::wstring& wsUpdateId);
    BOOL CancelUpdate(const std::wstring& wsUpdateId);
    BOOL RollbackUpdate(const std::wstring& wsUpdateId);

    // Update queries
    std::vector<WC_UPDATE_INFO> GetAvailableUpdates();
    std::vector<WC_UPDATE_TASK> GetUpdateTasks();
    WC_UPDATE_TASK GetUpdateTask(const std::wstring& wsUpdateId);
    BOOL IsUpdateAvailable(WC_UPDATE_TYPE type);
    std::wstring GetLatestVersion(WC_UPDATE_TYPE type);

    // Configuration
    BOOL LoadConfiguration();
    BOOL SaveConfiguration();
    const WC_UPDATE_CONFIG& GetConfiguration() const { return m_config; }
    BOOL SetConfiguration(const WC_UPDATE_CONFIG& config);

    // Statistics
    const WC_UPDATE_STATISTICS& GetStatistics() const { return m_statistics; }
    BOOL ResetStatistics();

    // Callbacks
    BOOL RegisterUpdateCallback(UpdateCallback callback);
    BOOL UnregisterUpdateCallback();

    // Manual operations
    BOOL AddManualUpdate(const std::wstring& wsFilePath);
    BOOL ImportUpdatePackage(const std::wstring& wsPackagePath);
    BOOL ExportUpdatePackage(const std::wstring& wsOutputPath, const std::vector<std::wstring>& updateIds);

    // Repository management
    BOOL SynchronizeRepository();
    BOOL CleanupRepository();
    BOOL ValidateRepository();

private:
    // Components
    std::unique_ptr<Logger> m_pLogger;
    std::unique_ptr<ConfigManager> m_pConfigManager;

    // Configuration and state
    WC_UPDATE_CONFIG m_config;
    WC_UPDATE_STATISTICS m_statistics;
    std::atomic<bool> m_bRunning;
    std::atomic<bool> m_bPaused;

    // Threading
    std::unique_ptr<std::thread> m_pUpdateThread;
    std::unique_ptr<std::thread> m_pDownloadThread;
    std::unique_ptr<std::thread> m_pMaintenanceThread;
    std::mutex m_mtxTasks;
    std::condition_variable m_cvTasks;

    // Update data
    std::vector<WC_UPDATE_INFO> m_availableUpdates;
    std::vector<WC_UPDATE_TASK> m_updateTasks;
    std::map<std::wstring, WC_UPDATE_TASK> m_taskMap;
    UpdateCallback m_updateCallback;

    // Synchronization
    mutable std::mutex m_mtxConfig;
    mutable std::mutex m_mtxStatistics;
    mutable std::mutex m_mtxUpdates;

    // Worker threads
    void UpdateThreadProc();
    void DownloadThreadProc();
    void MaintenanceThreadProc();

    // Update operations
    BOOL CheckServerForUpdates();
    BOOL ParseUpdateManifest(const std::string& manifest);
    BOOL DownloadUpdateFile(const WC_UPDATE_INFO& updateInfo, const std::wstring& wsLocalPath);
    BOOL VerifyUpdateFile(const WC_UPDATE_INFO& updateInfo, const std::wstring& wsFilePath);
    BOOL InstallUpdateFile(const WC_UPDATE_INFO& updateInfo, const std::wstring& wsFilePath);
    BOOL CreateBackup(const WC_UPDATE_INFO& updateInfo, const std::wstring& wsBackupPath);
    BOOL RestoreBackup(const WC_UPDATE_INFO& updateInfo, const std::wstring& wsBackupPath);

    // Network operations
    BOOL DownloadFile(const std::wstring& wsUrl, const std::wstring& wsLocalPath, DWORD* pdwProgress = nullptr);
    BOOL UploadFile(const std::wstring& wsLocalPath, const std::wstring& wsUrl);
    std::string HttpGet(const std::wstring& wsUrl);
    std::string HttpPost(const std::wstring& wsUrl, const std::string& data);

    // File operations
    BOOL ExtractUpdatePackage(const std::wstring& wsPackagePath, const std::wstring& wsExtractPath);
    BOOL CreateUpdatePackage(const std::wstring& wsSourcePath, const std::wstring& wsPackagePath);
    BOOL ValidateFileSignature(const std::wstring& wsFilePath);
    std::wstring CalculateFileChecksum(const std::wstring& wsFilePath);

    // Task management
    std::wstring CreateTaskId();
    BOOL AddUpdateTask(const WC_UPDATE_INFO& updateInfo);
    BOOL UpdateTaskStatus(const std::wstring& wsTaskId, WC_UPDATE_STATUS status, DWORD dwProgress = 0);
    BOOL RemoveUpdateTask(const std::wstring& wsTaskId);
    BOOL CleanupCompletedTasks();

    // Configuration helpers
    BOOL LoadDefaultConfiguration();
    BOOL ValidateConfiguration(const WC_UPDATE_CONFIG& config);
    std::wstring GetConfigPath();
    std::wstring GetRepositoryPath();
    std::wstring GetBackupPath();
    std::wstring GetTempPath();

    // Statistics helpers
    BOOL UpdateStatistics();
    BOOL SaveStatistics();
    BOOL LoadStatistics();

    // Utility functions
    BOOL CreateDirectoryIfNotExists(const std::wstring& wsPath);
    BOOL DeleteDirectoryRecursive(const std::wstring& wsPath);
    BOOL CopyFileWithProgress(const std::wstring& wsSource, const std::wstring& wsDestination);
    BOOL MoveFileWithBackup(const std::wstring& wsSource, const std::wstring& wsDestination);
    std::wstring GetTempFileName();
    DWORD GetFileSize(const std::wstring& wsFilePath);
    SYSTEMTIME GetFileModificationTime(const std::wstring& wsFilePath);

    // Error handling
    BOOL HandleError(const std::wstring& wsError, DWORD dwErrorCode = GetLastError());
    BOOL LogUpdateEvent(const std::wstring& wsMessage, DWORD dwEventType = EVENTLOG_INFORMATION_TYPE);

    // Dependency management
    BOOL CheckDependencies(const WC_UPDATE_INFO& updateInfo);
    BOOL CheckConflicts(const WC_UPDATE_INFO& updateInfo);
    std::vector<std::wstring> GetUpdateOrder(const std::vector<std::wstring>& updateIds);

    // P2P operations
    BOOL InitializeP2P();
    BOOL CleanupP2P();
    BOOL ShareUpdate(const std::wstring& wsUpdateId);
    BOOL RequestUpdateFromPeers(const std::wstring& wsUpdateId);

    // Security operations
    BOOL ValidateUpdateSource(const std::wstring& wsUrl);
    BOOL VerifyDigitalSignature(const std::wstring& wsFilePath);
    BOOL CheckUpdateIntegrity(const WC_UPDATE_INFO& updateInfo, const std::wstring& wsFilePath);

    // Maintenance operations
    BOOL PerformMaintenance();
    BOOL CleanupOldBackups();
    BOOL CompactRepository();
    BOOL OptimizeDatabase();
};

// Update utility functions
namespace UpdateUtils {
    std::wstring GetUpdateTypeName(WC_UPDATE_TYPE type);
    std::wstring GetUpdateStatusName(WC_UPDATE_STATUS status);
    std::wstring GetUpdatePriorityName(WC_UPDATE_PRIORITY priority);
    WC_UPDATE_TYPE ParseUpdateType(const std::wstring& wsTypeName);
    WC_UPDATE_STATUS ParseUpdateStatus(const std::wstring& wsStatusName);
    WC_UPDATE_PRIORITY ParseUpdatePriority(const std::wstring& wsPriorityName);
    BOOL CompareVersions(const std::wstring& wsVersion1, const std::wstring& wsVersion2);
    std::wstring FormatFileSize(DWORD dwSize);
    std::wstring FormatDuration(DWORD dwMilliseconds);
    BOOL IsNetworkAvailable();
    DWORD GetNetworkSpeed();
}

// Update manifest parser
class UpdateManifestParser {
public:
    UpdateManifestParser();
    ~UpdateManifestParser();

    BOOL ParseManifest(const std::string& manifest);
    std::vector<WC_UPDATE_INFO> GetUpdates() const { return m_updates; }
    std::wstring GetServerVersion() const { return m_wsServerVersion; }
    SYSTEMTIME GetManifestTime() const { return m_manifestTime; }

private:
    std::vector<WC_UPDATE_INFO> m_updates;
    std::wstring m_wsServerVersion;
    SYSTEMTIME m_manifestTime;

    BOOL ParseUpdateEntry(const std::string& entry, WC_UPDATE_INFO& updateInfo);
    BOOL ParseDateTime(const std::string& dateTime, SYSTEMTIME& systemTime);
    BOOL ParseDependencies(const std::string& dependencies, std::vector<std::wstring>& deps);
};

// Global update service instance
extern UpdateService* g_pUpdateService;