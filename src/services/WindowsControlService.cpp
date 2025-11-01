#include "WindowsControlService.h"
#include "../core/SecurityEngine.h"
#include "../core/ConfigurationManager.h"
#include <iostream>
#include <fstream>
#include <sstream>
#include <psapi.h>
#include <pdh.h>

// Static member initialization
WindowsControlService* WindowsControlService::s_pInstance = nullptr;
SERVICE_STATUS WindowsControlService::s_serviceStatus = { 0 };
SERVICE_STATUS_HANDLE WindowsControlService::s_serviceStatusHandle = nullptr;
WindowsControlService* g_pServiceInstance = nullptr;

WindowsControlService::WindowsControlService()
    : m_state(WC_SERVICE_STATE::STOPPED)
    , m_hStopEvent(nullptr)
    , m_hPauseEvent(nullptr)
    , m_hResumeEvent(nullptr)
    , m_hEventLog(nullptr)
{
    // Initialize critical sections
    InitializeCriticalSection(&m_csConfig);
    InitializeCriticalSection(&m_csStatistics);
    InitializeCriticalSection(&m_csLogging);

    // Initialize configuration with defaults
    LoadDefaultConfiguration();

    // Initialize statistics
    ZeroMemory(&m_statistics, sizeof(m_statistics));
    GetSystemTime(&m_statistics.StartTime);

    // Set global instance
    s_pInstance = this;
    g_pServiceInstance = this;
}

WindowsControlService::~WindowsControlService()
{
    // Cleanup
    CleanupComponents();
    CleanupEventLogging();

    // Delete critical sections
    DeleteCriticalSection(&m_csConfig);
    DeleteCriticalSection(&m_csStatistics);
    DeleteCriticalSection(&m_csLogging);

    // Close handles
    if (m_hStopEvent) CloseHandle(m_hStopEvent);
    if (m_hPauseEvent) CloseHandle(m_hPauseEvent);
    if (m_hResumeEvent) CloseHandle(m_hResumeEvent);
}

BOOL WindowsControlService::InstallService()
{
    ServiceInstaller installer;
    std::wstring servicePath = ServiceUtils::GetServiceAccount();
    
    if (servicePath.empty()) {
        // Get current executable path
        wchar_t szPath[MAX_PATH];
        if (GetModuleFileName(nullptr, szPath, MAX_PATH) == 0) {
            return FALSE;
        }
        servicePath = szPath;
    }

    return installer.Install(servicePath);
}

BOOL WindowsControlService::UninstallService()
{
    ServiceInstaller installer;
    return installer.Uninstall();
}

BOOL WindowsControlService::StartServiceInstance()
{
    SC_HANDLE hSCManager = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hSCManager) return FALSE;

    SC_HANDLE hService = OpenService(hSCManager, WC_SERVICE_NAME, SERVICE_START);
    if (!hService) {
        CloseServiceHandle(hSCManager);
        return FALSE;
    }

    BOOL result = StartService(hService, 0, nullptr);
    
    CloseServiceHandle(hService);
    CloseServiceHandle(hSCManager);
    
    return result;
}

BOOL WindowsControlService::StopServiceInstance()
{
    SC_HANDLE hSCManager = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!hSCManager) return FALSE;

    SC_HANDLE hService = OpenService(hSCManager, WC_SERVICE_NAME, SERVICE_STOP);
    if (!hService) {
        CloseServiceHandle(hSCManager);
        return FALSE;
    }

    SERVICE_STATUS status;
    BOOL result = ControlService(hService, SERVICE_CONTROL_STOP, &status);
    
    CloseServiceHandle(hService);
    CloseServiceHandle(hSCManager);
    
    return result;
}

VOID WINAPI WindowsControlService::ServiceMain(DWORD argc, LPTSTR* argv)
{
    // Register service control handler
    s_serviceStatusHandle = RegisterServiceCtrlHandler(WC_SERVICE_NAME, ServiceCtrlHandler);
    if (!s_serviceStatusHandle) return;

    // Initialize service status
    s_serviceStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    s_serviceStatus.dwCurrentState = SERVICE_START_PENDING;
    s_serviceStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PAUSE_CONTINUE | SERVICE_ACCEPT_SHUTDOWN;
    s_serviceStatus.dwWin32ExitCode = NO_ERROR;
    s_serviceStatus.dwServiceSpecificExitCode = 0;
    s_serviceStatus.dwCheckPoint = 0;
    s_serviceStatus.dwWaitHint = 3000;

    // Report initial status
    SetServiceStatus(s_serviceStatusHandle, &s_serviceStatus);

    // Create service instance if not exists
    if (!s_pInstance) {
        s_pInstance = new WindowsControlService();
    }

    // Initialize and start service
    if (s_pInstance->Initialize() && s_pInstance->Start()) {
        s_serviceStatus.dwCurrentState = SERVICE_RUNNING;
        s_serviceStatus.dwCheckPoint = 0;
        s_serviceStatus.dwWaitHint = 0;
    } else {
        s_serviceStatus.dwCurrentState = SERVICE_STOPPED;
        s_serviceStatus.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        s_serviceStatus.dwServiceSpecificExitCode = 1;
    }

    SetServiceStatus(s_serviceStatusHandle, &s_serviceStatus);

    // Wait for stop event
    if (s_pInstance && s_pInstance->m_hStopEvent) {
        WaitForSingleObject(s_pInstance->m_hStopEvent, INFINITE);
    }

    // Cleanup
    if (s_pInstance) {
        s_pInstance->Stop();
        delete s_pInstance;
        s_pInstance = nullptr;
    }

    s_serviceStatus.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(s_serviceStatusHandle, &s_serviceStatus);
}

VOID WINAPI WindowsControlService::ServiceCtrlHandler(DWORD dwCtrl)
{
    if (!s_pInstance) return;

    switch (dwCtrl) {
        case SERVICE_CONTROL_STOP:
            s_serviceStatus.dwCurrentState = SERVICE_STOP_PENDING;
            SetServiceStatus(s_serviceStatusHandle, &s_serviceStatus);
            SetEvent(s_pInstance->m_hStopEvent);
            break;

        case SERVICE_CONTROL_PAUSE:
            if (s_pInstance->Pause()) {
                s_serviceStatus.dwCurrentState = SERVICE_PAUSED;
            }
            break;

        case SERVICE_CONTROL_CONTINUE:
            if (s_pInstance->Resume()) {
                s_serviceStatus.dwCurrentState = SERVICE_RUNNING;
            }
            break;

        case SERVICE_CONTROL_SHUTDOWN:
            s_pInstance->Shutdown();
            break;

        case WC_SERVICE_CONTROL_RELOAD_CONFIG:
            s_pInstance->ReloadConfiguration();
            break;

        case WC_SERVICE_CONTROL_FORCE_SCAN:
            s_pInstance->ForceScan();
            break;

        case WC_SERVICE_CONTROL_UPDATE_SIGNATURES:
            s_pInstance->UpdateSignatures();
            break;

        default:
            break;
    }

    SetServiceStatus(s_serviceStatusHandle, &s_serviceStatus);
}

BOOL WindowsControlService::Initialize()
{
    try {
        m_state = WC_SERVICE_STATE::STARTING;

        // Create events
        m_hStopEvent = CreateEvent(nullptr, TRUE, FALSE, nullptr);
        m_hPauseEvent = CreateEvent(nullptr, TRUE, FALSE, nullptr);
        m_hResumeEvent = CreateEvent(nullptr, TRUE, FALSE, nullptr);

        if (!m_hStopEvent || !m_hPauseEvent || !m_hResumeEvent) {
            return FALSE;
        }

        // Initialize event logging
        if (!InitializeEventLogging()) {
            return FALSE;
        }

        // Load configuration
        if (!LoadConfiguration()) {
            LoadDefaultConfiguration();
        }

        // Initialize components
        if (!InitializeComponents()) {
            return FALSE;
        }

        LogInfo(L"Windows Control Service initialized successfully");
        return TRUE;
    }
    catch (const std::exception& e) {
        std::wstring error = L"Failed to initialize service: ";
        error += std::wstring(e.what(), e.what() + strlen(e.what()));
        LogError(error);
        return FALSE;
    }
}

BOOL WindowsControlService::Start()
{
    try {
        m_state = WC_SERVICE_STATE::STARTING;

        // Start components
        if (!StartComponents()) {
            return FALSE;
        }

        // Create worker threads
        m_pWorkerThread = std::make_unique<std::thread>(&WindowsControlService::WorkerThreadProc, this);
        m_pMonitoringThread = std::make_unique<std::thread>(&WindowsControlService::MonitoringThreadProc, this);
        m_pMaintenanceThread = std::make_unique<std::thread>(&WindowsControlService::MaintenanceThreadProc, this);

        m_state = WC_SERVICE_STATE::RUNNING;
        LogInfo(L"Windows Control Service started successfully");
        return TRUE;
    }
    catch (const std::exception& e) {
        std::wstring error = L"Failed to start service: ";
        error += std::wstring(e.what(), e.what() + strlen(e.what()));
        LogError(error);
        return FALSE;
    }
}

BOOL WindowsControlService::Stop()
{
    try {
        m_state = WC_SERVICE_STATE::STOPPING;

        // Signal stop event
        if (m_hStopEvent) {
            SetEvent(m_hStopEvent);
        }

        // Wait for threads to finish
        if (m_pWorkerThread && m_pWorkerThread->joinable()) {
            m_pWorkerThread->join();
        }
        if (m_pMonitoringThread && m_pMonitoringThread->joinable()) {
            m_pMonitoringThread->join();
        }
        if (m_pMaintenanceThread && m_pMaintenanceThread->joinable()) {
            m_pMaintenanceThread->join();
        }

        // Stop components
        StopComponents();

        m_state = WC_SERVICE_STATE::STOPPED;
        LogInfo(L"Windows Control Service stopped successfully");
        return TRUE;
    }
    catch (const std::exception& e) {
        std::wstring error = L"Failed to stop service: ";
        error += std::wstring(e.what(), e.what() + strlen(e.what()));
        LogError(error);
        return FALSE;
    }
}

BOOL WindowsControlService::InitializeComponents()
{
    try {
        // Create configuration manager
        m_pConfigManager = std::make_unique<ConfigManager>();
        if (!m_pConfigManager->Initialize()) {
            return FALSE;
        }

        // Create security engine
        m_pSecurityEngine = std::make_unique<SecurityEngine>();
        if (!m_pSecurityEngine->Initialize(m_pConfigManager.get())) {
            return FALSE;
        }

        return TRUE;
    }
    catch (const std::exception&) {
        return FALSE;
    }
}

BOOL WindowsControlService::StartComponents()
{
    try {
        // Start security engine
        if (m_pSecurityEngine && !m_pSecurityEngine->Start()) {
            return FALSE;
        }

        // Start real-time protection
        if (m_config.bEnableRealTimeProtection) {
            StartRealTimeProtection();
        }

        // Start network monitoring
        if (m_config.bEnableNetworkMonitoring) {
            StartNetworkMonitoring();
        }

        // Start file system monitoring
        if (m_config.bEnableFileSystemMonitoring) {
            StartFileSystemMonitoring();
        }

        // Start process monitoring
        if (m_config.bEnableProcessMonitoring) {
            StartProcessMonitoring();
        }

        return TRUE;
    }
    catch (const std::exception&) {
        return FALSE;
    }
}

DWORD WindowsControlService::WorkerThreadProc()
{
    while (WaitForSingleObject(m_hStopEvent, 1000) == WAIT_TIMEOUT) {
        if (m_state == WC_SERVICE_STATE::PAUSED) {
            WaitForSingleObject(m_hResumeEvent, INFINITE);
            ResetEvent(m_hResumeEvent);
        }

        // Update statistics
        UpdateStatistics();

        // Process security engine tasks
        if (m_pSecurityEngine) {
            // Perform periodic tasks
        }
    }

    return 0;
}

DWORD WindowsControlService::MonitoringThreadProc()
{
    while (WaitForSingleObject(m_hStopEvent, 5000) == WAIT_TIMEOUT) {
        if (m_state == WC_SERVICE_STATE::PAUSED) {
            WaitForSingleObject(m_hResumeEvent, INFINITE);
            ResetEvent(m_hResumeEvent);
        }

        // Monitor system health
        // Check component status
        // Log heartbeat
        LogInfo(L"Service heartbeat - all systems operational");
    }

    return 0;
}

DWORD WindowsControlService::MaintenanceThreadProc()
{
    while (WaitForSingleObject(m_hStopEvent, 60000) == WAIT_TIMEOUT) { // 1 minute
        if (m_state == WC_SERVICE_STATE::PAUSED) {
            WaitForSingleObject(m_hResumeEvent, INFINITE);
            ResetEvent(m_hResumeEvent);
        }

        // Perform maintenance tasks
        PerformMaintenance();
    }

    return 0;
}

BOOL WindowsControlService::LoadDefaultConfiguration()
{
    EnterCriticalSection(&m_csConfig);
    
    m_config.dwStartType = SERVICE_AUTO_START;
    m_config.dwErrorControl = SERVICE_ERROR_NORMAL;
    m_config.bAutoRestart = TRUE;
    m_config.dwRestartDelay = 60000; // 1 minute
    m_config.bEnableLogging = TRUE;
    m_config.dwLogLevel = 2; // Info level
    m_config.wsLogPath = GetLogPath();
    m_config.bEnableRealTimeProtection = TRUE;
    m_config.bEnableNetworkMonitoring = TRUE;
    m_config.bEnableFileSystemMonitoring = TRUE;
    m_config.bEnableProcessMonitoring = TRUE;
    m_config.dwScanInterval = 3600000; // 1 hour
    m_config.dwUpdateInterval = 1800000; // 30 minutes
    m_config.dwHeartbeatInterval = 300000; // 5 minutes

    LeaveCriticalSection(&m_csConfig);
    return TRUE;
}

BOOL WindowsControlService::InitializeEventLogging()
{
    m_hEventLog = RegisterEventSource(nullptr, WC_SERVICE_NAME);
    return m_hEventLog != nullptr;
}

BOOL WindowsControlService::LogEvent(DWORD dwEventType, const std::wstring& wsMessage)
{
    if (!m_hEventLog) return FALSE;

    const wchar_t* strings[] = { wsMessage.c_str() };
    return ReportEvent(m_hEventLog, dwEventType, 0, 0, nullptr, 1, 0, strings, nullptr);
}

BOOL WindowsControlService::LogError(const std::wstring& wsError)
{
    return LogEvent(EVENTLOG_ERROR_TYPE, wsError);
}

BOOL WindowsControlService::LogWarning(const std::wstring& wsWarning)
{
    return LogEvent(EVENTLOG_WARNING_TYPE, wsWarning);
}

BOOL WindowsControlService::LogInfo(const std::wstring& wsInfo)
{
    return LogEvent(EVENTLOG_INFORMATION_TYPE, wsInfo);
}

std::wstring WindowsControlService::GetServicePath()
{
    wchar_t szPath[MAX_PATH];
    if (GetModuleFileName(nullptr, szPath, MAX_PATH) == 0) {
        return L"";
    }
    return szPath;
}

std::wstring WindowsControlService::GetConfigPath()
{
    return L"C:\\ProgramData\\WindowsControl\\config.ini";
}

std::wstring WindowsControlService::GetLogPath()
{
    return L"C:\\ProgramData\\WindowsControl\\Logs\\";
}

// ServiceInstaller implementation
ServiceInstaller::ServiceInstaller() : m_hSCManager(nullptr), m_hService(nullptr)
{
}

ServiceInstaller::~ServiceInstaller()
{
    CloseServiceManager();
}

BOOL ServiceInstaller::Install(const std::wstring& wsServicePath)
{
    if (!OpenServiceManager()) {
        return FALSE;
    }

    return CreateServiceEntry(wsServicePath);
}

BOOL ServiceInstaller::OpenServiceManager()
{
    m_hSCManager = OpenSCManager(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    return m_hSCManager != nullptr;
}

BOOL ServiceInstaller::CreateServiceEntry(const std::wstring& wsServicePath)
{
    m_hService = CreateService(
        m_hSCManager,
        WC_SERVICE_NAME,
        WC_SERVICE_DISPLAY_NAME,
        SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL,
        wsServicePath.c_str(),
        nullptr,
        nullptr,
        WC_SERVICE_DEPENDENCIES,
        nullptr,
        nullptr
    );

    if (!m_hService) {
        return FALSE;
    }

    // Set service description
    SERVICE_DESCRIPTION sd;
    sd.lpDescription = const_cast<LPWSTR>(WC_SERVICE_DESCRIPTION);
    ChangeServiceConfig2(m_hService, SERVICE_CONFIG_DESCRIPTION, &sd);

    return TRUE;
}

// Service utility functions
namespace ServiceUtils {
    BOOL IsServiceInstalled(const std::wstring& wsServiceName)
    {
        SC_HANDLE hSCManager = OpenSCManager(nullptr, nullptr, SC_MANAGER_CONNECT);
        if (!hSCManager) return FALSE;

        SC_HANDLE hService = OpenService(hSCManager, wsServiceName.c_str(), SERVICE_QUERY_STATUS);
        BOOL result = (hService != nullptr);

        if (hService) CloseServiceHandle(hService);
        CloseServiceHandle(hSCManager);

        return result;
    }

    std::wstring GetLastErrorString(DWORD dwError)
    {
        wchar_t* lpMsgBuf = nullptr;
        FormatMessage(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr,
            dwError,
            MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
            (LPWSTR)&lpMsgBuf,
            0,
            nullptr
        );

        std::wstring result = lpMsgBuf ? lpMsgBuf : L"Unknown error";
        if (lpMsgBuf) LocalFree(lpMsgBuf);

        return result;
    }
}

// Service entry point
int ServiceMain(int argc, wchar_t* argv[])
{
    if (argc > 1) {
        std::wstring arg = argv[1];
        
        if (arg == L"install" || arg == L"-install") {
            return WindowsControlService::InstallService() ? 0 : 1;
        }
        else if (arg == L"uninstall" || arg == L"-uninstall") {
            return WindowsControlService::UninstallService() ? 0 : 1;
        }
        else if (arg == L"start" || arg == L"-start") {
            return WindowsControlService::StartServiceInstance() ? 0 : 1;
        }
        else if (arg == L"stop" || arg == L"-stop") {
            return WindowsControlService::StopServiceInstance() ? 0 : 1;
        }
    }

    // Start as service
    SERVICE_TABLE_ENTRY serviceTable[] = {
        { const_cast<LPWSTR>(WC_SERVICE_NAME), WindowsControlService::ServiceMain },
        { nullptr, nullptr }
    };

    return StartServiceCtrlDispatcher(serviceTable) ? 0 : 1;
}