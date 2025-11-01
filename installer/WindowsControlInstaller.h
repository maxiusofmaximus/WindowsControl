#pragma once

#include <windows.h>
#include <msi.h>
#include <msiquery.h>
#include <shlobj.h>
#include <shellapi.h>
#include <wintrust.h>
#include <softpub.h>
#include <string>
#include <vector>
#include <memory>
#include <map>
#include <functional>

// Installer constants
#define WC_INSTALLER_VERSION        L"1.0.0"
#define WC_INSTALLER_PRODUCT_NAME   L"Windows Control Security Suite"
#define WC_INSTALLER_COMPANY_NAME   L"Windows Control Security"
#define WC_INSTALLER_PRODUCT_CODE   L"{12345678-1234-1234-1234-123456789012}"
#define WC_INSTALLER_UPGRADE_CODE   L"{87654321-4321-4321-4321-210987654321}"

// Installation types
enum class WC_INSTALL_TYPE {
    FULL = 0,
    MINIMAL,
    CUSTOM,
    UPGRADE,
    REPAIR,
    UNINSTALL
};

// Installation components
enum class WC_COMPONENT {
    CORE_ENGINE = 0,
    KERNEL_DRIVERS,
    WINDOWS_SERVICES,
    DESKTOP_APP,
    WEB_DASHBOARD,
    COMMAND_LINE_TOOLS,
    DOCUMENTATION,
    SAMPLES,
    DEVELOPMENT_TOOLS
};

// Installation status
enum class WC_INSTALL_STATUS {
    NOT_STARTED = 0,
    PREPARING,
    EXTRACTING,
    INSTALLING,
    CONFIGURING,
    REGISTERING,
    FINALIZING,
    COMPLETED,
    FAILED,
    CANCELLED,
    ROLLBACK
};

// Installation mode
enum class WC_INSTALL_MODE {
    INTERACTIVE = 0,
    SILENT,
    PASSIVE,
    BASIC_UI
};

// Installation requirements
struct WC_SYSTEM_REQUIREMENTS {
    DWORD dwMinWindowsVersion;
    DWORD dwMinServicePack;
    DWORD dwMinRAM;
    DWORD dwMinDiskSpace;
    BOOL bRequiresAdminRights;
    BOOL bRequires64Bit;
    std::vector<std::wstring> RequiredFeatures;
    std::vector<std::wstring> ConflictingProducts;
};

// Installation configuration
struct WC_INSTALL_CONFIG {
    WC_INSTALL_TYPE InstallType;
    WC_INSTALL_MODE InstallMode;
    std::wstring wsInstallPath;
    std::wstring wsDataPath;
    std::wstring wsLogPath;
    std::wstring wsConfigPath;
    std::vector<WC_COMPONENT> SelectedComponents;
    BOOL bCreateDesktopShortcut;
    BOOL bCreateStartMenuShortcut;
    BOOL bRegisterFileAssociations;
    BOOL bStartAfterInstall;
    BOOL bEnableAutoUpdate;
    BOOL bSendUsageStatistics;
    std::wstring wsLicenseKey;
    std::wstring wsUserName;
    std::wstring wsCompanyName;
};

// Installation progress
struct WC_INSTALL_PROGRESS {
    WC_INSTALL_STATUS Status;
    DWORD dwOverallProgress;
    DWORD dwCurrentStepProgress;
    std::wstring wsCurrentStep;
    std::wstring wsCurrentFile;
    DWORD dwFilesProcessed;
    DWORD dwTotalFiles;
    LARGE_INTEGER liBytesProcessed;
    LARGE_INTEGER liTotalBytes;
    SYSTEMTIME StartTime;
    SYSTEMTIME EstimatedEndTime;
    std::wstring wsStatusMessage;
    std::wstring wsErrorMessage;
};

// Installation statistics
struct WC_INSTALL_STATISTICS {
    SYSTEMTIME InstallStartTime;
    SYSTEMTIME InstallEndTime;
    DWORD dwInstallDuration;
    DWORD dwFilesInstalled;
    DWORD dwRegistryKeysCreated;
    DWORD dwServicesInstalled;
    DWORD dwDriversInstalled;
    LARGE_INTEGER liTotalBytesInstalled;
    DWORD dwShortcutsCreated;
    BOOL bRebootRequired;
    std::vector<std::wstring> InstalledComponents;
    std::vector<std::wstring> FailedComponents;
};

// Progress callback
typedef std::function<void(const WC_INSTALL_PROGRESS&)> ProgressCallback;

// Error callback
typedef std::function<BOOL(const std::wstring&, DWORD)> ErrorCallback;

class WindowsControlInstaller {
public:
    WindowsControlInstaller();
    ~WindowsControlInstaller();

    // Installer lifecycle
    BOOL Initialize();
    BOOL Cleanup();

    // System validation
    BOOL CheckSystemRequirements();
    BOOL CheckDiskSpace();
    BOOL CheckPermissions();
    BOOL CheckConflictingProducts();
    BOOL ValidateLicense(const std::wstring& wsLicenseKey);

    // Installation operations
    BOOL Install(const WC_INSTALL_CONFIG& config);
    BOOL Upgrade(const WC_INSTALL_CONFIG& config);
    BOOL Repair();
    BOOL Uninstall();
    BOOL ModifyInstallation(const std::vector<WC_COMPONENT>& components);

    // Configuration
    const WC_INSTALL_CONFIG& GetConfiguration() const { return m_config; }
    BOOL SetConfiguration(const WC_INSTALL_CONFIG& config);
    BOOL LoadConfigurationFromFile(const std::wstring& wsConfigFile);
    BOOL SaveConfigurationToFile(const std::wstring& wsConfigFile);

    // Progress monitoring
    const WC_INSTALL_PROGRESS& GetProgress() const { return m_progress; }
    const WC_INSTALL_STATISTICS& GetStatistics() const { return m_statistics; }
    BOOL RegisterProgressCallback(ProgressCallback callback);
    BOOL RegisterErrorCallback(ErrorCallback callback);

    // Component management
    std::vector<WC_COMPONENT> GetAvailableComponents() const;
    std::vector<WC_COMPONENT> GetInstalledComponents() const;
    BOOL IsComponentInstalled(WC_COMPONENT component) const;
    DWORD GetComponentSize(WC_COMPONENT component) const;
    std::wstring GetComponentDescription(WC_COMPONENT component) const;

    // Installation paths
    std::wstring GetDefaultInstallPath() const;
    std::wstring GetDefaultDataPath() const;
    std::wstring GetDefaultLogPath() const;
    std::wstring GetDefaultConfigPath() const;
    BOOL ValidateInstallPath(const std::wstring& wsPath) const;

    // Utility functions
    BOOL IsInstalled() const;
    std::wstring GetInstalledVersion() const;
    std::wstring GetInstallPath() const;
    BOOL IsNewerVersionAvailable(const std::wstring& wsNewVersion) const;
    BOOL CanUpgrade() const;
    BOOL RequiresReboot() const;

private:
    // Configuration and state
    WC_INSTALL_CONFIG m_config;
    WC_INSTALL_PROGRESS m_progress;
    WC_INSTALL_STATISTICS m_statistics;
    WC_SYSTEM_REQUIREMENTS m_requirements;

    // Callbacks
    ProgressCallback m_progressCallback;
    ErrorCallback m_errorCallback;

    // Installation data
    std::map<WC_COMPONENT, std::wstring> m_componentPaths;
    std::map<WC_COMPONENT, DWORD> m_componentSizes;
    std::vector<std::wstring> m_installedFiles;
    std::vector<std::wstring> m_createdRegistryKeys;
    std::vector<std::wstring> m_installedServices;

    // MSI handles
    MSIHANDLE m_hInstall;
    MSIHANDLE m_hDatabase;

    // Installation steps
    BOOL PrepareInstallation();
    BOOL ExtractFiles();
    BOOL InstallCoreEngine();
    BOOL InstallKernelDrivers();
    BOOL InstallWindowsServices();
    BOOL InstallDesktopApp();
    BOOL InstallWebDashboard();
    BOOL InstallCommandLineTools();
    BOOL InstallDocumentation();
    BOOL ConfigureSystem();
    BOOL RegisterComponents();
    BOOL CreateShortcuts();
    BOOL FinalizeInstallation();

    // Component installation
    BOOL InstallComponent(WC_COMPONENT component);
    BOOL UninstallComponent(WC_COMPONENT component);
    BOOL RegisterComponent(WC_COMPONENT component);
    BOOL UnregisterComponent(WC_COMPONENT component);

    // File operations
    BOOL CopyFile(const std::wstring& wsSource, const std::wstring& wsDestination);
    BOOL CopyDirectory(const std::wstring& wsSource, const std::wstring& wsDestination);
    BOOL CreateDirectory(const std::wstring& wsPath);
    BOOL DeleteFile(const std::wstring& wsPath);
    BOOL DeleteDirectory(const std::wstring& wsPath);
    BOOL SetFilePermissions(const std::wstring& wsPath, DWORD dwPermissions);

    // Registry operations
    BOOL CreateRegistryKey(HKEY hKey, const std::wstring& wsSubKey);
    BOOL SetRegistryValue(HKEY hKey, const std::wstring& wsSubKey, const std::wstring& wsValueName, const std::wstring& wsValue);
    BOOL DeleteRegistryKey(HKEY hKey, const std::wstring& wsSubKey);
    BOOL DeleteRegistryValue(HKEY hKey, const std::wstring& wsSubKey, const std::wstring& wsValueName);

    // Service operations
    BOOL InstallService(const std::wstring& wsServiceName, const std::wstring& wsServicePath);
    BOOL UninstallService(const std::wstring& wsServiceName);
    BOOL StartService(const std::wstring& wsServiceName);
    BOOL StopService(const std::wstring& wsServiceName);

    // Driver operations
    BOOL InstallDriver(const std::wstring& wsDriverName, const std::wstring& wsDriverPath);
    BOOL UninstallDriver(const std::wstring& wsDriverName);
    BOOL LoadDriver(const std::wstring& wsDriverName);
    BOOL UnloadDriver(const std::wstring& wsDriverName);

    // Shortcut operations
    BOOL CreateDesktopShortcut(const std::wstring& wsName, const std::wstring& wsTarget);
    BOOL CreateStartMenuShortcut(const std::wstring& wsName, const std::wstring& wsTarget);
    BOOL DeleteShortcut(const std::wstring& wsPath);

    // System validation helpers
    BOOL CheckWindowsVersion();
    BOOL CheckArchitecture();
    BOOL CheckRAM();
    BOOL CheckDiskSpace(const std::wstring& wsPath, DWORD dwRequiredSpace);
    BOOL CheckAdminRights();
    BOOL CheckWindowsFeatures();

    // Progress helpers
    BOOL UpdateProgress(WC_INSTALL_STATUS status, DWORD dwProgress, const std::wstring& wsMessage = L"");
    BOOL UpdateFileProgress(const std::wstring& wsFile, DWORD dwFileProgress);
    BOOL NotifyProgress();

    // Error handling
    BOOL HandleError(const std::wstring& wsError, DWORD dwErrorCode = GetLastError());
    BOOL HandleCriticalError(const std::wstring& wsError, DWORD dwErrorCode = GetLastError());
    BOOL ShowErrorDialog(const std::wstring& wsError);

    // Rollback operations
    BOOL RollbackInstallation();
    BOOL RollbackFiles();
    BOOL RollbackRegistry();
    BOOL RollbackServices();
    BOOL RollbackDrivers();

    // Configuration helpers
    BOOL LoadDefaultConfiguration();
    BOOL ValidateConfiguration(const WC_INSTALL_CONFIG& config);
    BOOL SaveInstallationInfo();
    BOOL LoadInstallationInfo();

    // Utility helpers
    std::wstring GetTempPath();
    std::wstring GetSystemPath();
    std::wstring GetProgramFilesPath();
    std::wstring GetProgramDataPath();
    BOOL CreateDirectoryRecursive(const std::wstring& wsPath);
    BOOL IsDirectoryEmpty(const std::wstring& wsPath);
    DWORD GetDirectorySize(const std::wstring& wsPath);
    BOOL VerifyFileSignature(const std::wstring& wsFilePath);
    std::wstring CalculateFileHash(const std::wstring& wsFilePath);

    // MSI helpers
    BOOL InitializeMSI();
    BOOL CleanupMSI();
    BOOL ExecuteMSIAction(const std::wstring& wsAction);
    BOOL SetMSIProperty(const std::wstring& wsProperty, const std::wstring& wsValue);
    std::wstring GetMSIProperty(const std::wstring& wsProperty);
};

// Installer utility functions
namespace InstallerUtils {
    std::wstring GetComponentName(WC_COMPONENT component);
    std::wstring GetInstallTypeName(WC_INSTALL_TYPE type);
    std::wstring GetInstallStatusName(WC_INSTALL_STATUS status);
    WC_COMPONENT ParseComponent(const std::wstring& wsComponentName);
    WC_INSTALL_TYPE ParseInstallType(const std::wstring& wsTypeName);
    BOOL CompareVersions(const std::wstring& wsVersion1, const std::wstring& wsVersion2);
    std::wstring FormatFileSize(LARGE_INTEGER liSize);
    std::wstring FormatDuration(DWORD dwMilliseconds);
    BOOL IsValidLicenseKey(const std::wstring& wsLicenseKey);
    std::wstring GenerateInstallationId();
}

// Installation package manager
class InstallationPackage {
public:
    InstallationPackage();
    ~InstallationPackage();

    BOOL LoadPackage(const std::wstring& wsPackagePath);
    BOOL ExtractPackage(const std::wstring& wsExtractPath);
    BOOL ValidatePackage();
    
    std::vector<WC_COMPONENT> GetComponents() const { return m_components; }
    std::wstring GetVersion() const { return m_wsVersion; }
    DWORD GetTotalSize() const { return m_dwTotalSize; }

private:
    std::wstring m_wsPackagePath;
    std::wstring m_wsVersion;
    DWORD m_dwTotalSize;
    std::vector<WC_COMPONENT> m_components;
    std::map<std::wstring, std::wstring> m_fileMap;

    BOOL ParseManifest(const std::wstring& wsManifestPath);
    BOOL ValidateFiles();
    BOOL VerifySignatures();
};

// Silent installer for automated deployments
class SilentInstaller {
public:
    SilentInstaller();
    ~SilentInstaller();

    BOOL InstallFromCommandLine(int argc, wchar_t* argv[]);
    BOOL InstallFromConfigFile(const std::wstring& wsConfigFile);
    BOOL GenerateResponseFile(const std::wstring& wsResponseFile);

private:
    BOOL ParseCommandLineArguments(int argc, wchar_t* argv[]);
    BOOL LoadResponseFile(const std::wstring& wsResponseFile);
    BOOL ValidateSilentConfig();
};

// Global installer instance
extern WindowsControlInstaller* g_pInstaller;