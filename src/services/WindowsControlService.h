#pragma once

#include <windows.h>
#include <winsvc.h>
#include <tchar.h>
#include <strsafe.h>
#include <thread>
#include <memory>
#include <atomic>
#include <string>
#include <vector>
#include <map>
#include <functional>

// Forward declarations
class SecurityEngine;
class Logger;
class ConfigManager;

// Service constants
#define WC_SERVICE_NAME         TEXT("WindowsControlService")
#define WC_SERVICE_DISPLAY_NAME TEXT("Windows Control Security Service")
#define WC_SERVICE_DESCRIPTION  TEXT("Provides real-time security monitoring and protection for Windows systems")
#define WC_SERVICE_DEPENDENCIES TEXT("Tcpip\0Dnscache\0\0")

// Service control codes
#define WC_SERVICE_CONTROL_PAUSE_MONITORING     128
#define WC_SERVICE_CONTROL_RESUME_MONITORING    129
#define WC_SERVICE_CONTROL_RELOAD_CONFIG        130
#define WC_SERVICE_CONTROL_FORCE_SCAN           131
#define WC_SERVICE_CONTROL_UPDATE_SIGNATURES    132

// Service states
enum class WC_SERVICE_STATE {
    STOPPED = 0,
    STARTING,
    RUNNING,
    PAUSING,
    PAUSED,
    RESUMING,
    STOPPING,
    ERROR_STATE
};

// Service configuration
struct WC_SERVICE_CONFIG {
    DWORD dwStartType;
    DWORD dwErrorControl;
    BOOL bAutoRestart;
    DWORD dwRestartDelay;
    BOOL bEnableLogging;
    DWORD dwLogLevel;
    std::wstring wsLogPath;
    BOOL bEnableRealTimeProtection;
    BOOL bEnableNetworkMonitoring;
    BOOL bEnableFileSystemMonitoring;
    BOOL bEnableProcessMonitoring;
    DWORD dwScanInterval;
    DWORD dwUpdateInterval;
    DWORD dwHeartbeatInterval;
};

// Service statistics
struct WC_SERVICE_STATISTICS {
    SYSTEMTIME StartTime;
    DWORD dwUptime;
    DWORD dwThreatsDetected;
    DWORD dwThreatsBlocked;
    DWORD dwFilesScanned;
    DWORD dwNetworkConnections;
    DWORD dwProcessesMonitored;
    DWORD dwConfigReloads;
    DWORD dwErrors;
    DWORD dwWarnings;
    LARGE_INTEGER liMemoryUsage;
    DWORD dwCpuUsage;
};

// Service event callback
typedef std::function<void(DWORD, const std::wstring&)> ServiceEventCallback;

class WindowsControlService {
public:
    WindowsControlService();
    ~WindowsControlService();

    // Service lifecycle
    static BOOL InstallService();
    static BOOL UninstallService();
    static BOOL StartServiceInstance();
    static BOOL StopServiceInstance();
    static BOOL RestartServiceInstance();

    // Service control
    static VOID WINAPI ServiceMain(DWORD argc, LPTSTR* argv);
    static VOID WINAPI ServiceCtrlHandler(DWORD dwCtrl);
    static DWORD WINAPI ServiceWorkerThread(LPVOID lpParam);

    // Service management
    BOOL Initialize();
    BOOL Start();
    BOOL Stop();
    BOOL Pause();
    BOOL Resume();
    BOOL Shutdown();

    // Configuration
    BOOL LoadConfiguration();
    BOOL SaveConfiguration();
    BOOL ReloadConfiguration();
    const WC_SERVICE_CONFIG& GetConfiguration() const { return m_config; }
    BOOL SetConfiguration(const WC_SERVICE_CONFIG& config);

    // Status and monitoring
    WC_SERVICE_STATE GetState() const { return m_state; }
    const WC_SERVICE_STATISTICS& GetStatistics() const { return m_statistics; }
    BOOL IsRunning() const { return m_state == WC_SERVICE_STATE::RUNNING; }
    BOOL IsPaused() const { return m_state == WC_SERVICE_STATE::PAUSED; }

    // Event handling
    BOOL RegisterEventCallback(ServiceEventCallback callback);
    BOOL UnregisterEventCallback();

    // Control operations
    BOOL ForceScan();
    BOOL UpdateSignatures();
    BOOL ClearStatistics();

    // Logging
    BOOL LogEvent(DWORD dwEventType, const std::wstring& wsMessage);
    BOOL LogError(const std::wstring& wsError);
    BOOL LogWarning(const std::wstring& wsWarning);
    BOOL LogInfo(const std::wstring& wsInfo);

private:
    // Static members
    static WindowsControlService* s_pInstance;
    static SERVICE_STATUS s_serviceStatus;
    static SERVICE_STATUS_HANDLE s_serviceStatusHandle;

    // Instance members
    std::unique_ptr<SecurityEngine> m_pSecurityEngine;
    std::unique_ptr<Logger> m_pLogger;
    std::unique_ptr<ConfigManager> m_pConfigManager;

    // Service state
    std::atomic<WC_SERVICE_STATE> m_state;
    WC_SERVICE_CONFIG m_config;
    WC_SERVICE_STATISTICS m_statistics;
    ServiceEventCallback m_eventCallback;

    // Threading
    std::unique_ptr<std::thread> m_pWorkerThread;
    std::unique_ptr<std::thread> m_pMonitoringThread;
    std::unique_ptr<std::thread> m_pMaintenanceThread;
    HANDLE m_hStopEvent;
    HANDLE m_hPauseEvent;
    HANDLE m_hResumeEvent;

    // Synchronization
    CRITICAL_SECTION m_csConfig;
    CRITICAL_SECTION m_csStatistics;
    CRITICAL_SECTION m_csLogging;

    // Private methods
    BOOL InitializeComponents();
    BOOL StartComponents();
    BOOL StopComponents();
    BOOL CleanupComponents();

    // Worker threads
    DWORD WorkerThreadProc();
    DWORD MonitoringThreadProc();
    DWORD MaintenanceThreadProc();

    // Service status management
    BOOL SetServiceStatus(DWORD dwCurrentState, DWORD dwWin32ExitCode = NO_ERROR, DWORD dwWaitHint = 0);
    BOOL ReportServiceStatus(DWORD dwCurrentState, DWORD dwWin32ExitCode, DWORD dwWaitHint);

    // Configuration helpers
    BOOL LoadDefaultConfiguration();
    BOOL ValidateConfiguration(const WC_SERVICE_CONFIG& config);

    // Statistics helpers
    BOOL UpdateStatistics();
    BOOL ResetStatistics();

    // Event logging helpers
    BOOL InitializeEventLogging();
    BOOL CleanupEventLogging();
    HANDLE m_hEventLog;

    // Error handling
    BOOL HandleError(const std::wstring& wsError, DWORD dwErrorCode = GetLastError());
    BOOL HandleCriticalError(const std::wstring& wsError, DWORD dwErrorCode = GetLastError());

    // Utility functions
    std::wstring GetServicePath();
    std::wstring GetConfigPath();
    std::wstring GetLogPath();
    BOOL CreateDirectoryIfNotExists(const std::wstring& wsPath);
    BOOL IsElevated();
    DWORD GetProcessMemoryUsage();
    DWORD GetProcessCpuUsage();

    // Maintenance operations
    BOOL PerformMaintenance();
    BOOL CleanupLogs();
    BOOL CompactDatabase();
    BOOL UpdateComponents();

    // Security operations
    BOOL StartRealTimeProtection();
    BOOL StopRealTimeProtection();
    BOOL StartNetworkMonitoring();
    BOOL StopNetworkMonitoring();
    BOOL StartFileSystemMonitoring();
    BOOL StopFileSystemMonitoring();
    BOOL StartProcessMonitoring();
    BOOL StopProcessMonitoring();

    // Communication
    BOOL InitializeCommunication();
    BOOL CleanupCommunication();
    BOOL ProcessControlRequest(DWORD dwControl, LPVOID lpData);

    // Recovery
    BOOL InitializeRecovery();
    BOOL RecoverFromError();
    BOOL RestartComponents();
};

// Service utility functions
namespace ServiceUtils {
    BOOL IsServiceInstalled(const std::wstring& wsServiceName);
    BOOL IsServiceRunning(const std::wstring& wsServiceName);
    DWORD GetServiceStatus(const std::wstring& wsServiceName);
    BOOL SetServiceDescription(const std::wstring& wsServiceName, const std::wstring& wsDescription);
    BOOL SetServiceRecoveryOptions(const std::wstring& wsServiceName);
    BOOL GrantServiceLogonRight(const std::wstring& wsAccountName);
    std::wstring GetServiceAccount();
    std::wstring GetLastErrorString(DWORD dwError = GetLastError());
}

// Service installer class
class ServiceInstaller {
public:
    ServiceInstaller();
    ~ServiceInstaller();

    BOOL Install(const std::wstring& wsServicePath);
    BOOL Uninstall();
    BOOL Configure();
    BOOL SetDependencies(const std::vector<std::wstring>& dependencies);
    BOOL SetRecoveryOptions();
    BOOL SetSecurity();

private:
    SC_HANDLE m_hSCManager;
    SC_HANDLE m_hService;

    BOOL OpenServiceManager();
    BOOL CloseServiceManager();
    BOOL CreateServiceEntry(const std::wstring& wsServicePath);
    BOOL DeleteServiceEntry();
};

// Global service instance
extern WindowsControlService* g_pServiceInstance;

// Service entry point
int ServiceMain(int argc, wchar_t* argv[]);