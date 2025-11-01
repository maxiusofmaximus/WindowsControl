/*
 * WindowsControl Process Monitor Driver Header
 * Advanced process monitoring and behavioral analysis
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#ifndef _PROCESS_MONITOR_H_
#define _PROCESS_MONITOR_H_

#include <ntddk.h>
#include <wdm.h>
#include <ntstrsafe.h>

// Pool tags
#define WC_PROC_POOL_TAG        'corP'
#define WC_PROC_CONTEXT_TAG     'xtcP'

// Logging macros
#define WC_PROC_LOG_INFO(fmt, ...)    DbgPrint("[WC-PROC-INFO] " fmt "\n", ##__VA_ARGS__)
#define WC_PROC_LOG_WARNING(fmt, ...) DbgPrint("[WC-PROC-WARN] " fmt "\n", ##__VA_ARGS__)
#define WC_PROC_LOG_ERROR(fmt, ...)   DbgPrint("[WC-PROC-ERROR] " fmt "\n", ##__VA_ARGS__)
#define WC_PROC_LOG_DEBUG(fmt, ...)   DbgPrint("[WC-PROC-DEBUG] " fmt "\n", ##__VA_ARGS__)

// Process event types
typedef enum _WC_PROCESS_EVENT_TYPE {
    WC_PROC_EVENT_CREATE = 1,
    WC_PROC_EVENT_TERMINATE,
    WC_PROC_EVENT_IMAGE_LOAD,
    WC_PROC_EVENT_THREAD_CREATE,
    WC_PROC_EVENT_THREAD_TERMINATE,
    WC_PROC_EVENT_HANDLE_OPERATION,
    WC_PROC_EVENT_REGISTRY_ACCESS,
    WC_PROC_EVENT_FILE_ACCESS,
    WC_PROC_EVENT_NETWORK_ACCESS,
    WC_PROC_EVENT_PRIVILEGE_ESCALATION,
    WC_PROC_EVENT_CODE_INJECTION,
    WC_PROC_EVENT_HOLLOWING,
    WC_PROC_EVENT_SUSPICIOUS_BEHAVIOR,
    WC_PROC_EVENT_MALWARE_DETECTED,
    WC_PROC_EVENT_RANSOMWARE_BEHAVIOR,
    WC_PROC_EVENT_CREDENTIAL_THEFT,
    WC_PROC_EVENT_PERSISTENCE_MECHANISM,
    WC_PROC_EVENT_DEFENSE_EVASION
} WC_PROCESS_EVENT_TYPE;

// Process states
typedef enum _WC_PROCESS_STATE {
    WC_PROC_STATE_UNKNOWN = 0,
    WC_PROC_STATE_STARTING,
    WC_PROC_STATE_RUNNING,
    WC_PROC_STATE_SUSPENDED,
    WC_PROC_STATE_TERMINATING,
    WC_PROC_STATE_TERMINATED,
    WC_PROC_STATE_BLOCKED
} WC_PROCESS_STATE;

// Threat levels
typedef enum _WC_THREAT_LEVEL {
    WC_THREAT_NONE = 0,
    WC_THREAT_LOW,
    WC_THREAT_MEDIUM,
    WC_THREAT_HIGH,
    WC_THREAT_CRITICAL
} WC_THREAT_LEVEL;

// Protection actions
typedef enum _WC_PROTECTION_ACTION {
    WC_ACTION_ALLOW = 0,
    WC_ACTION_MONITOR,
    WC_ACTION_BLOCK,
    WC_ACTION_TERMINATE,
    WC_ACTION_QUARANTINE,
    WC_ACTION_SUSPEND
} WC_PROTECTION_ACTION;

// Injection techniques
typedef enum _WC_INJECTION_TYPE {
    WC_INJECTION_NONE = 0,
    WC_INJECTION_DLL,
    WC_INJECTION_SHELLCODE,
    WC_INJECTION_PROCESS_HOLLOWING,
    WC_INJECTION_ATOM_BOMBING,
    WC_INJECTION_MANUAL_DLL_LOADING,
    WC_INJECTION_THREAD_EXECUTION_HIJACKING,
    WC_INJECTION_PROCESS_DOPPELGANGING,
    WC_INJECTION_PROCESS_GHOSTING
} WC_INJECTION_TYPE;

// Behavioral patterns
typedef enum _WC_BEHAVIOR_PATTERN {
    WC_BEHAVIOR_NORMAL = 0,
    WC_BEHAVIOR_SUSPICIOUS,
    WC_BEHAVIOR_RANSOMWARE,
    WC_BEHAVIOR_KEYLOGGER,
    WC_BEHAVIOR_CREDENTIAL_THEFT,
    WC_BEHAVIOR_PERSISTENCE,
    WC_BEHAVIOR_DEFENSE_EVASION,
    WC_BEHAVIOR_LATERAL_MOVEMENT,
    WC_BEHAVIOR_DATA_EXFILTRATION,
    WC_BEHAVIOR_COMMAND_CONTROL
} WC_BEHAVIOR_PATTERN;

// Process information structure
typedef struct _WC_PROCESS_INFO {
    ULONG ProcessId;
    ULONG ParentProcessId;
    ULONG SessionId;
    WC_PROCESS_STATE State;
    WC_THREAT_LEVEL ThreatLevel;
    WC_BEHAVIOR_PATTERN BehaviorPattern;
    
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastActivity;
    LARGE_INTEGER TerminationTime;
    
    WCHAR ImagePath[512];
    WCHAR CommandLine[1024];
    WCHAR ProcessName[256];
    WCHAR ParentProcessName[256];
    
    ULONG ThreadCount;
    ULONG HandleCount;
    ULONG ModuleCount;
    
    BOOLEAN IsProtected;
    BOOLEAN IsMonitored;
    BOOLEAN IsSuspicious;
    BOOLEAN IsBlocked;
    BOOLEAN IsSystem;
    BOOLEAN IsWow64;
    
    ULONG64 VirtualSize;
    ULONG64 WorkingSetSize;
    ULONG64 PageFileUsage;
    
    ULONG FileOperations;
    ULONG RegistryOperations;
    ULONG NetworkConnections;
    ULONG ProcessCreations;
    
    WC_INJECTION_TYPE InjectionType;
    ULONG InjectionCount;
    
    CHAR ThreatSignature[256];
    CHAR BehaviorDescription[512];
    
    LIST_ENTRY ListEntry;
    LIST_ENTRY ThreadList;
    LIST_ENTRY ModuleList;
    LIST_ENTRY HandleList;
    
    KSPIN_LOCK ProcessLock;
    
} WC_PROCESS_INFO, *PWC_PROCESS_INFO;

// Thread information
typedef struct _WC_THREAD_INFO {
    ULONG ThreadId;
    ULONG ProcessId;
    WC_PROCESS_STATE State;
    
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastActivity;
    LARGE_INTEGER TerminationTime;
    
    PVOID StartAddress;
    PVOID StackBase;
    PVOID StackLimit;
    
    BOOLEAN IsSuspicious;
    BOOLEAN IsInjected;
    BOOLEAN IsRemote;
    
    WC_INJECTION_TYPE InjectionType;
    CHAR InjectionSource[256];
    
    LIST_ENTRY ListEntry;
    
} WC_THREAD_INFO, *PWC_THREAD_INFO;

// Module information
typedef struct _WC_MODULE_INFO {
    PVOID BaseAddress;
    ULONG ImageSize;
    WCHAR ImagePath[512];
    WCHAR ModuleName[256];
    
    LARGE_INTEGER LoadTime;
    
    BOOLEAN IsSigned;
    BOOLEAN IsTrusted;
    BOOLEAN IsSuspicious;
    BOOLEAN IsInjected;
    
    CHAR HashMD5[33];
    CHAR HashSHA1[41];
    CHAR HashSHA256[65];
    
    LIST_ENTRY ListEntry;
    
} WC_MODULE_INFO, *PWC_MODULE_INFO;

// Handle information
typedef struct _WC_HANDLE_INFO {
    HANDLE Handle;
    ULONG HandleType;
    PVOID Object;
    WCHAR ObjectName[512];
    
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastAccess;
    
    ULONG AccessMask;
    BOOLEAN IsSuspicious;
    
    LIST_ENTRY ListEntry;
    
} WC_HANDLE_INFO, *PWC_HANDLE_INFO;

// Process event structure
typedef struct _WC_PROCESS_EVENT {
    LARGE_INTEGER Timestamp;
    WC_PROCESS_EVENT_TYPE EventType;
    WC_THREAT_LEVEL ThreatLevel;
    WC_PROTECTION_ACTION Action;
    
    ULONG ProcessId;
    ULONG ParentProcessId;
    ULONG ThreadId;
    
    WCHAR ProcessName[256];
    WCHAR ProcessPath[512];
    WCHAR CommandLine[1024];
    
    PVOID Address;
    ULONG Size;
    
    BOOLEAN IsBlocked;
    BOOLEAN IsSuspicious;
    
    CHAR Description[512];
    CHAR ThreatSignature[256];
    
    union {
        struct {
            WCHAR ImagePath[512];
            PVOID BaseAddress;
            ULONG ImageSize;
        } ImageLoad;
        
        struct {
            ULONG TargetProcessId;
            WC_INJECTION_TYPE InjectionType;
            PVOID InjectionAddress;
            ULONG InjectionSize;
        } CodeInjection;
        
        struct {
            ULONG TargetProcessId;
            PVOID OriginalImageBase;
            PVOID NewImageBase;
        } ProcessHollowing;
        
        struct {
            WCHAR RegistryPath[512];
            ULONG AccessType;
        } RegistryAccess;
        
        struct {
            WCHAR FilePath[512];
            ULONG AccessType;
        } FileAccess;
    };
    
} WC_PROCESS_EVENT, *PWC_PROCESS_EVENT;

// Behavioral analysis data
typedef struct _WC_BEHAVIOR_ANALYSIS {
    ULONG ProcessId;
    LARGE_INTEGER AnalysisStartTime;
    LARGE_INTEGER LastUpdate;
    
    // File system behavior
    ULONG FileCreations;
    ULONG FileDeletions;
    ULONG FileModifications;
    ULONG FileRenames;
    ULONG FileEncryptions;
    
    // Registry behavior
    ULONG RegistryCreations;
    ULONG RegistryDeletions;
    ULONG RegistryModifications;
    ULONG RegistryEnumerations;
    
    // Network behavior
    ULONG NetworkConnections;
    ULONG DNSQueries;
    ULONG DataTransfers;
    
    // Process behavior
    ULONG ProcessCreations;
    ULONG ThreadCreations;
    ULONG ModuleLoads;
    ULONG HandleOperations;
    
    // Injection attempts
    ULONG InjectionAttempts;
    ULONG SuccessfulInjections;
    
    // Privilege operations
    ULONG PrivilegeEscalations;
    ULONG TokenManipulations;
    
    // Persistence mechanisms
    ULONG StartupModifications;
    ULONG ServiceCreations;
    ULONG ScheduledTasks;
    
    // Defense evasion
    ULONG AntivirusDisabling;
    ULONG LogClearing;
    ULONG ProcessHiding;
    
    WC_BEHAVIOR_PATTERN DetectedPattern;
    WC_THREAT_LEVEL ThreatLevel;
    FLOAT SuspicionScore;
    
    LIST_ENTRY ListEntry;
    
} WC_BEHAVIOR_ANALYSIS, *PWC_BEHAVIOR_ANALYSIS;

// Process monitor statistics
typedef struct _WC_PROCESS_STATISTICS {
    LARGE_INTEGER DriverStartTime;
    LARGE_INTEGER LastResetTime;
    
    ULONG64 TotalProcesses;
    ULONG64 ActiveProcesses;
    ULONG64 TerminatedProcesses;
    ULONG64 BlockedProcesses;
    
    ULONG64 TotalThreads;
    ULONG64 ActiveThreads;
    ULONG64 SuspiciousThreads;
    
    ULONG64 TotalModules;
    ULONG64 SuspiciousModules;
    ULONG64 UnsignedModules;
    
    ULONG64 InjectionAttempts;
    ULONG64 SuccessfulInjections;
    ULONG64 BlockedInjections;
    
    ULONG64 HollowingAttempts;
    ULONG64 SuccessfulHollowing;
    ULONG64 BlockedHollowing;
    
    ULONG64 PrivilegeEscalations;
    ULONG64 CredentialThefts;
    ULONG64 PersistenceMechanisms;
    ULONG64 DefenseEvasions;
    
    ULONG64 RansomwareBehaviors;
    ULONG64 KeyloggerBehaviors;
    ULONG64 MalwareDetections;
    
    ULONG CurrentActiveProcesses;
    ULONG PeakActiveProcesses;
    ULONG CurrentActiveThreads;
    ULONG PeakActiveThreads;
    
} WC_PROCESS_STATISTICS, *PWC_PROCESS_STATISTICS;

// Process monitor configuration
typedef struct _WC_PROCESS_CONFIGURATION {
    BOOLEAN EnableProcessMonitoring;
    BOOLEAN EnableThreadMonitoring;
    BOOLEAN EnableImageLoadMonitoring;
    BOOLEAN EnableHandleMonitoring;
    BOOLEAN EnableBehavioralAnalysis;
    BOOLEAN EnableCodeInjectionDetection;
    BOOLEAN EnableProcessHollowingDetection;
    BOOLEAN EnablePrivilegeEscalationDetection;
    BOOLEAN EnableRansomwareDetection;
    BOOLEAN EnableCredentialTheftDetection;
    BOOLEAN EnablePersistenceDetection;
    BOOLEAN EnableDefenseEvasionDetection;
    BOOLEAN EnableRealTimeProtection;
    BOOLEAN EnableLogging;
    BOOLEAN EnableStatistics;
    
    WC_PROTECTION_ACTION DefaultAction;
    WC_THREAT_LEVEL MinimumThreatLevel;
    
    ULONG MaxProcesses;
    ULONG MaxThreadsPerProcess;
    ULONG MaxModulesPerProcess;
    ULONG MaxHandlesPerProcess;
    
    ULONG BehaviorAnalysisWindowMs;
    ULONG SuspicionThreshold;
    ULONG InjectionDetectionSensitivity;
    
    ULONG MaxCachedProcesses;
    ULONG MaxCachedEvents;
    ULONG MaxBehaviorAnalysisEntries;
    
    CHAR TrustedProcessPaths[10][512];
    CHAR BlockedProcessPaths[10][512];
    CHAR MonitoredProcessPaths[10][512];
    
    CHAR LogFilePath[512];
    CHAR QuarantinePath[512];
    
} WC_PROCESS_CONFIGURATION, *PWC_PROCESS_CONFIGURATION;

// Main driver data structure
typedef struct _WC_PROC_DATA {
    PDEVICE_OBJECT DeviceObject;
    UNICODE_STRING DeviceName;
    UNICODE_STRING SymbolicLinkName;
    
    WC_PROCESS_CONFIGURATION Config;
    WC_PROCESS_STATISTICS Statistics;
    
    LIST_ENTRY ProcessList;
    LIST_ENTRY EventList;
    LIST_ENTRY BehaviorAnalysisList;
    
    KSPIN_LOCK ProcessListLock;
    KSPIN_LOCK EventListLock;
    KSPIN_LOCK BehaviorListLock;
    KSPIN_LOCK StatisticsLock;
    
    FAST_MUTEX ConfigLock;
    
    BOOLEAN IsInitialized;
    BOOLEAN IsShuttingDown;
    
    HANDLE ProcessNotifyHandle;
    HANDLE ThreadNotifyHandle;
    HANDLE ImageNotifyHandle;
    
    HANDLE WorkerThread;
    HANDLE AnalysisThread;
    KEVENT ShutdownEvent;
    KEVENT WorkerEvent;
    KEVENT AnalysisEvent;
    
    PVOID ProcessCache;
    PVOID ThreadCache;
    PVOID ModuleCache;
    
} WC_PROC_DATA, *PWC_PROC_DATA;

// Function prototypes

// Driver entry and unload
NTSTATUS DriverEntry(
    PDRIVER_OBJECT DriverObject,
    PUNICODE_STRING RegistryPath
);

VOID WcProcUnload(
    PDRIVER_OBJECT DriverObject
);

// Device control
NTSTATUS WcProcCreateClose(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp
);

NTSTATUS WcProcDeviceControl(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp
);

// Process notification callbacks
VOID WcProcProcessNotifyRoutine(
    HANDLE ParentId,
    HANDLE ProcessId,
    BOOLEAN Create
);

VOID WcProcThreadNotifyRoutine(
    HANDLE ProcessId,
    HANDLE ThreadId,
    BOOLEAN Create
);

VOID WcProcImageNotifyRoutine(
    PUNICODE_STRING FullImageName,
    HANDLE ProcessId,
    PIMAGE_INFO ImageInfo
);

// Process management
NTSTATUS WcProcCreateProcessInfo(
    ULONG ProcessId,
    ULONG ParentProcessId,
    PWC_PROCESS_INFO* ProcessInfo
);

VOID WcProcDestroyProcessInfo(
    PWC_PROCESS_INFO ProcessInfo
);

PWC_PROCESS_INFO WcProcFindProcessInfo(
    ULONG ProcessId
);

NTSTATUS WcProcUpdateProcessState(
    PWC_PROCESS_INFO ProcessInfo,
    WC_PROCESS_STATE NewState
);

// Thread management
NTSTATUS WcProcCreateThreadInfo(
    ULONG ThreadId,
    ULONG ProcessId,
    PWC_THREAD_INFO* ThreadInfo
);

VOID WcProcDestroyThreadInfo(
    PWC_THREAD_INFO ThreadInfo
);

PWC_THREAD_INFO WcProcFindThreadInfo(
    ULONG ThreadId
);

// Module management
NTSTATUS WcProcCreateModuleInfo(
    PVOID BaseAddress,
    ULONG ImageSize,
    PUNICODE_STRING ImagePath,
    PWC_MODULE_INFO* ModuleInfo
);

VOID WcProcDestroyModuleInfo(
    PWC_MODULE_INFO ModuleInfo
);

PWC_MODULE_INFO WcProcFindModuleInfo(
    ULONG ProcessId,
    PVOID BaseAddress
);

// Threat detection
WC_THREAT_LEVEL WcProcAnalyzeThreat(
    PWC_PROCESS_INFO ProcessInfo
);

BOOLEAN WcProcDetectCodeInjection(
    ULONG SourceProcessId,
    ULONG TargetProcessId,
    PVOID Address,
    ULONG Size,
    PWC_INJECTION_TYPE InjectionType
);

BOOLEAN WcProcDetectProcessHollowing(
    ULONG ProcessId,
    PVOID OriginalImageBase,
    PVOID NewImageBase
);

BOOLEAN WcProcDetectPrivilegeEscalation(
    ULONG ProcessId
);

BOOLEAN WcProcDetectRansomwareBehavior(
    ULONG ProcessId
);

BOOLEAN WcProcDetectCredentialTheft(
    ULONG ProcessId
);

BOOLEAN WcProcDetectPersistenceMechanism(
    ULONG ProcessId
);

BOOLEAN WcProcDetectDefenseEvasion(
    ULONG ProcessId
);

// Behavioral analysis
NTSTATUS WcProcCreateBehaviorAnalysis(
    ULONG ProcessId,
    PWC_BEHAVIOR_ANALYSIS* Analysis
);

VOID WcProcDestroyBehaviorAnalysis(
    PWC_BEHAVIOR_ANALYSIS Analysis
);

PWC_BEHAVIOR_ANALYSIS WcProcFindBehaviorAnalysis(
    ULONG ProcessId
);

NTSTATUS WcProcUpdateBehaviorAnalysis(
    ULONG ProcessId,
    WC_PROCESS_EVENT_TYPE EventType
);

WC_BEHAVIOR_PATTERN WcProcAnalyzeBehaviorPattern(
    PWC_BEHAVIOR_ANALYSIS Analysis
);

FLOAT WcProcCalculateSuspicionScore(
    PWC_BEHAVIOR_ANALYSIS Analysis
);

// Protection actions
NTSTATUS WcProcApplyProtectionAction(
    PWC_PROCESS_INFO ProcessInfo,
    WC_PROTECTION_ACTION Action
);

NTSTATUS WcProcTerminateProcess(
    ULONG ProcessId
);

NTSTATUS WcProcSuspendProcess(
    ULONG ProcessId
);

NTSTATUS WcProcQuarantineProcess(
    ULONG ProcessId
);

// Event logging
NTSTATUS WcProcLogEvent(
    PWC_PROCESS_EVENT Event
);

NTSTATUS WcProcCreateEvent(
    WC_PROCESS_EVENT_TYPE EventType,
    PWC_PROCESS_INFO ProcessInfo,
    PCHAR Description,
    PWC_PROCESS_EVENT* Event
);

// Statistics
VOID WcProcUpdateStatistics(
    WC_PROCESS_EVENT_TYPE EventType,
    BOOLEAN IsBlocked,
    WC_THREAT_LEVEL ThreatLevel
);

NTSTATUS WcProcGetStatistics(
    PWC_PROCESS_STATISTICS Statistics
);

NTSTATUS WcProcResetStatistics(VOID);

// Configuration
NTSTATUS WcProcLoadConfiguration(VOID);
NTSTATUS WcProcSaveConfiguration(VOID);
NTSTATUS WcProcSetConfiguration(PWC_PROCESS_CONFIGURATION Config);
NTSTATUS WcProcGetConfiguration(PWC_PROCESS_CONFIGURATION Config);

// Utility functions
NTSTATUS WcProcGetProcessName(
    ULONG ProcessId,
    PWCHAR ProcessName,
    ULONG BufferSize
);

NTSTATUS WcProcGetProcessPath(
    ULONG ProcessId,
    PWCHAR ProcessPath,
    ULONG BufferSize
);

NTSTATUS WcProcGetCommandLine(
    ULONG ProcessId,
    PWCHAR CommandLine,
    ULONG BufferSize
);

BOOLEAN WcProcIsSystemProcess(
    ULONG ProcessId
);

BOOLEAN WcProcIsTrustedProcess(
    PWCHAR ProcessPath
);

BOOLEAN WcProcIsBlockedProcess(
    PWCHAR ProcessPath
);

NTSTATUS WcProcCalculateFileHash(
    PWCHAR FilePath,
    PCHAR HashMD5,
    PCHAR HashSHA1,
    PCHAR HashSHA256
);

// Memory management
PVOID WcProcAllocateMemory(
    SIZE_T Size,
    ULONG Tag
);

VOID WcProcFreeMemory(
    PVOID Memory
);

// String utilities
NTSTATUS WcProcStringCopy(
    PWCHAR Destination,
    ULONG DestinationSize,
    PWCHAR Source
);

BOOLEAN WcProcStringCompare(
    PWCHAR String1,
    PWCHAR String2
);

BOOLEAN WcProcStringContains(
    PWCHAR String,
    PWCHAR Substring
);

// Worker threads
VOID WcProcWorkerThread(
    PVOID Context
);

VOID WcProcAnalysisThread(
    PVOID Context
);

// Cache management
NTSTATUS WcProcInitializeCache(VOID);
VOID WcProcCleanupCache(VOID);
NTSTATUS WcProcCacheAdd(PVOID Cache, PVOID Key, PVOID Value);
PVOID WcProcCacheGet(PVOID Cache, PVOID Key);
NTSTATUS WcProcCacheRemove(PVOID Cache, PVOID Key);

// Global data
extern WC_PROC_DATA g_WcProcData;

// IOCTL codes
#define IOCTL_WC_PROC_GET_STATISTICS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WC_PROC_RESET_STATISTICS  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WC_PROC_GET_CONFIG        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WC_PROC_SET_CONFIG        CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WC_PROC_GET_PROCESSES     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WC_PROC_TERMINATE_PROCESS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WC_PROC_SUSPEND_PROCESS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_WC_PROC_QUARANTINE_PROCESS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_ANY_ACCESS)

#endif // _PROCESS_MONITOR_H_