/*
 * WindowsControl File System Filter Driver Header
 * Advanced file system monitoring and protection
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#ifndef _WINDOWSCONTROL_FILESYSTEM_FILTER_H_
#define _WINDOWSCONTROL_FILESYSTEM_FILTER_H_

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>
#include <ntddk.h>
#include <ntstrsafe.h>

// Pool tags
#define WC_FS_POOL_TAG 'cSfW'
#define WC_FS_CONTEXT_TAG 'tCfW'

// Maximum path length
#define WC_MAX_PATH_LENGTH 1024
#define WC_MAX_PROCESS_NAME 16

// File operation types
typedef enum _WC_FILE_OPERATION {
    WC_FILE_CREATE = 0,
    WC_FILE_READ,
    WC_FILE_WRITE,
    WC_FILE_DELETE,
    WC_FILE_RENAME,
    WC_FILE_SET_INFO,
    WC_FILE_QUERY_INFO,
    WC_FILE_DIRECTORY_CONTROL,
    WC_FILE_CLEANUP,
    WC_FILE_CLOSE,
    WC_FILE_MAXIMUM
} WC_FILE_OPERATION, *PWC_FILE_OPERATION;

// File access patterns
typedef enum _WC_ACCESS_PATTERN {
    WC_PATTERN_NORMAL = 0,
    WC_PATTERN_SUSPICIOUS,
    WC_PATTERN_RANSOMWARE,
    WC_PATTERN_DATA_EXFILTRATION,
    WC_PATTERN_SYSTEM_MODIFICATION,
    WC_PATTERN_CREDENTIAL_THEFT,
    WC_PATTERN_MAXIMUM
} WC_ACCESS_PATTERN, *PWC_ACCESS_PATTERN;

// File protection level
typedef enum _WC_PROTECTION_LEVEL {
    WC_PROTECTION_NONE = 0,
    WC_PROTECTION_MONITOR,
    WC_PROTECTION_BLOCK_WRITE,
    WC_PROTECTION_BLOCK_DELETE,
    WC_PROTECTION_BLOCK_ALL,
    WC_PROTECTION_QUARANTINE,
    WC_PROTECTION_MAXIMUM
} WC_PROTECTION_LEVEL, *PWC_PROTECTION_LEVEL;

// File event information
typedef struct _WC_FILE_EVENT {
    LARGE_INTEGER Timestamp;
    ULONG ProcessId;
    ULONG ThreadId;
    CHAR ProcessName[WC_MAX_PROCESS_NAME];
    WC_FILE_OPERATION Operation;
    WC_ACCESS_PATTERN Pattern;
    WC_PROTECTION_LEVEL ProtectionLevel;
    WCHAR FilePath[WC_MAX_PATH_LENGTH];
    ULONG FileAttributes;
    LARGE_INTEGER FileSize;
    BOOLEAN IsBlocked;
    BOOLEAN IsQuarantined;
    NTSTATUS Status;
} WC_FILE_EVENT, *PWC_FILE_EVENT;

// File context structure
typedef struct _WC_FILE_CONTEXT {
    UNICODE_STRING FileName;
    ULONG ProcessId;
    LARGE_INTEGER CreationTime;
    WC_PROTECTION_LEVEL ProtectionLevel;
    BOOLEAN IsMonitored;
    BOOLEAN IsSuspicious;
    ULONG AccessCount;
    LARGE_INTEGER LastAccessTime;
} WC_FILE_CONTEXT, *PWC_FILE_CONTEXT;

// Stream context structure
typedef struct _WC_STREAM_CONTEXT {
    UNICODE_STRING FileName;
    LARGE_INTEGER FileSize;
    ULONG Attributes;
    BOOLEAN IsEncrypted;
    BOOLEAN IsCompressed;
    BOOLEAN HasAlternateDataStream;
    WC_PROTECTION_LEVEL ProtectionLevel;
} WC_STREAM_CONTEXT, *PWC_STREAM_CONTEXT;

// Volume context structure
typedef struct _WC_VOLUME_CONTEXT {
    UNICODE_STRING VolumeName;
    ULONG VolumeType;
    BOOLEAN IsSystemVolume;
    BOOLEAN IsRemovable;
    BOOLEAN IsNetworkDrive;
    WC_PROTECTION_LEVEL DefaultProtectionLevel;
    ULONG FileEventCount;
    LARGE_INTEGER LastScanTime;
} WC_VOLUME_CONTEXT, *PWC_VOLUME_CONTEXT;

// Configuration structure
typedef struct _WC_FS_CONFIG {
    BOOLEAN EnableFileMonitoring;
    BOOLEAN EnableRansomwareProtection;
    BOOLEAN EnableDataExfiltrationProtection;
    BOOLEAN EnableSystemFileProtection;
    BOOLEAN EnableRealTimeScanning;
    BOOLEAN EnableBehavioralAnalysis;
    BOOLEAN EnableQuarantine;
    BOOLEAN EnableLogging;
    WC_PROTECTION_LEVEL DefaultProtectionLevel;
    ULONG MaxEventsPerSecond;
    ULONG MaxCachedEvents;
    ULONG ScanTimeoutMs;
} WC_FS_CONFIG, *PWC_FS_CONFIG;

// Statistics structure
typedef struct _WC_FS_STATISTICS {
    ULONG TotalFileOperations;
    ULONG BlockedOperations;
    ULONG QuarantinedFiles;
    ULONG SuspiciousOperations;
    ULONG RansomwareAttempts;
    ULONG DataExfiltrationAttempts;
    ULONG SystemFileModifications;
    LARGE_INTEGER LastResetTime;
    LARGE_INTEGER DriverStartTime;
} WC_FS_STATISTICS, *PWC_FS_STATISTICS;

// Global data structure
typedef struct _WC_FS_DATA {
    PFLT_FILTER Filter;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;
    WC_FS_CONFIG Config;
    WC_FS_STATISTICS Statistics;
    KSPIN_LOCK StatisticsLock;
    FAST_MUTEX ConfigLock;
    LIST_ENTRY EventList;
    KSPIN_LOCK EventListLock;
    ULONG EventCount;
    BOOLEAN IsShuttingDown;
} WC_FS_DATA, *PWC_FS_DATA;

// Function prototypes

// Driver entry and unload
NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath);
NTSTATUS WcFsUnload(FLT_FILTER_UNLOAD_FLAGS Flags);

// Instance setup and teardown
NTSTATUS WcFsInstanceSetup(
    PCFLT_RELATED_OBJECTS FltObjects,
    FLT_INSTANCE_SETUP_FLAGS Flags,
    DEVICE_TYPE VolumeDeviceType,
    FLT_FILESYSTEM_TYPE VolumeFilesystemType
);

VOID WcFsInstanceTeardownStart(
    PCFLT_RELATED_OBJECTS FltObjects,
    FLT_INSTANCE_TEARDOWN_FLAGS Flags
);

VOID WcFsInstanceTeardownComplete(
    PCFLT_RELATED_OBJECTS FltObjects,
    FLT_INSTANCE_TEARDOWN_FLAGS Flags
);

// Context management
VOID WcFsContextCleanup(PFLT_CONTEXT Context, FLT_CONTEXT_TYPE ContextType);

// Pre-operation callbacks
FLT_PREOP_CALLBACK_STATUS WcFsPreCreate(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS WcFsPreRead(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS WcFsPreWrite(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS WcFsPreSetInformation(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext
);

FLT_PREOP_CALLBACK_STATUS WcFsPreCleanup(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext
);

// Post-operation callbacks
FLT_POSTOP_CALLBACK_STATUS WcFsPostCreate(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID CompletionContext,
    FLT_POST_OPERATION_FLAGS Flags
);

FLT_POSTOP_CALLBACK_STATUS WcFsPostRead(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID CompletionContext,
    FLT_POST_OPERATION_FLAGS Flags
);

FLT_POSTOP_CALLBACK_STATUS WcFsPostWrite(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID CompletionContext,
    FLT_POST_OPERATION_FLAGS Flags
);

// Communication port callbacks
NTSTATUS WcFsPortConnect(
    PFLT_PORT ClientPort,
    PVOID ServerPortCookie,
    PVOID ConnectionContext,
    ULONG SizeOfContext,
    PVOID* ConnectionPortCookie
);

VOID WcFsPortDisconnect(PVOID ConnectionCookie);

NTSTATUS WcFsPortMessage(
    PVOID PortCookie,
    PVOID InputBuffer OPTIONAL,
    ULONG InputBufferLength,
    PVOID OutputBuffer OPTIONAL,
    ULONG OutputBufferLength,
    PULONG ReturnOutputBufferLength
);

// Utility functions
NTSTATUS WcFsGetFileNameInformation(
    PFLT_CALLBACK_DATA Data,
    PFLT_FILE_NAME_INFORMATION* FileNameInfo
);

BOOLEAN WcFsIsSystemFile(PUNICODE_STRING FileName);
BOOLEAN WcFsIsProtectedDirectory(PUNICODE_STRING FileName);
BOOLEAN WcFsIsSuspiciousOperation(PFLT_CALLBACK_DATA Data, PUNICODE_STRING FileName);
WC_ACCESS_PATTERN WcFsAnalyzeAccessPattern(PFLT_CALLBACK_DATA Data, PUNICODE_STRING FileName);
NTSTATUS WcFsQuarantineFile(PUNICODE_STRING FileName);
NTSTATUS WcFsLogFileEvent(PWC_FILE_EVENT Event);

// Configuration functions
NTSTATUS WcFsLoadConfiguration(VOID);
NTSTATUS WcFsSaveConfiguration(VOID);
NTSTATUS WcFsUpdateConfiguration(PWC_FS_CONFIG NewConfig);

// Statistics functions
VOID WcFsUpdateStatistics(WC_FILE_OPERATION Operation, BOOLEAN IsBlocked);
NTSTATUS WcFsGetStatistics(PWC_FS_STATISTICS Statistics);
VOID WcFsResetStatistics(VOID);

// Memory management
PVOID WcFsAllocateMemory(SIZE_T Size, ULONG Tag);
VOID WcFsFreeMemory(PVOID Memory);

// String utilities
NTSTATUS WcFsAllocateUnicodeString(PUNICODE_STRING String, USHORT Length);
VOID WcFsFreeUnicodeString(PUNICODE_STRING String);
BOOLEAN WcFsStringContains(PUNICODE_STRING String, PCWSTR Substring);

// Process utilities
NTSTATUS WcFsGetProcessName(ULONG ProcessId, PCHAR ProcessName, ULONG BufferSize);
BOOLEAN WcFsIsSystemProcess(ULONG ProcessId);
BOOLEAN WcFsIsTrustedProcess(ULONG ProcessId);

// File analysis
NTSTATUS WcFsAnalyzeFileContent(PUNICODE_STRING FileName, PBOOLEAN IsMalicious);
NTSTATUS WcFsCalculateFileHash(PUNICODE_STRING FileName, PUCHAR Hash, ULONG HashSize);
BOOLEAN WcFsIsExecutableFile(PUNICODE_STRING FileName);
BOOLEAN WcFsIsDocumentFile(PUNICODE_STRING FileName);

// Ransomware detection
BOOLEAN WcFsDetectRansomwarePattern(PFLT_CALLBACK_DATA Data, PUNICODE_STRING FileName);
BOOLEAN WcFsDetectMassFileModification(ULONG ProcessId);
BOOLEAN WcFsDetectFileExtensionChange(PUNICODE_STRING OldName, PUNICODE_STRING NewName);

// Data exfiltration detection
BOOLEAN WcFsDetectDataExfiltration(PFLT_CALLBACK_DATA Data, PUNICODE_STRING FileName);
BOOLEAN WcFsDetectLargeFileAccess(PFLT_CALLBACK_DATA Data);
BOOLEAN WcFsDetectSensitiveFileAccess(PUNICODE_STRING FileName);

// Global variables
extern WC_FS_DATA g_WcFsData;

// Macros
#define WC_FS_LOG_ERROR(format, ...) \
    DbgPrint("[WC-FS-ERROR] " format "\n", __VA_ARGS__)

#define WC_FS_LOG_WARNING(format, ...) \
    DbgPrint("[WC-FS-WARNING] " format "\n", __VA_ARGS__)

#define WC_FS_LOG_INFO(format, ...) \
    DbgPrint("[WC-FS-INFO] " format "\n", __VA_ARGS__)

#ifdef DBG
#define WC_FS_LOG_DEBUG(format, ...) \
    DbgPrint("[WC-FS-DEBUG] " format "\n", __VA_ARGS__)
#else
#define WC_FS_LOG_DEBUG(format, ...)
#endif

#endif // _WINDOWSCONTROL_FILESYSTEM_FILTER_H_