/*
 * WindowsControl File System Filter Driver Implementation
 * Advanced file system monitoring and protection
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#include "FileSystemFilter.h"

// Global data
WC_FS_DATA g_WcFsData = {0};

// Operation registration
CONST FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE,
      0,
      WcFsPreCreate,
      WcFsPostCreate },

    { IRP_MJ_READ,
      0,
      WcFsPreRead,
      WcFsPostRead },

    { IRP_MJ_WRITE,
      0,
      WcFsPreWrite,
      WcFsPostWrite },

    { IRP_MJ_SET_INFORMATION,
      0,
      WcFsPreSetInformation,
      NULL },

    { IRP_MJ_CLEANUP,
      0,
      WcFsPreCleanup,
      NULL },

    { IRP_MJ_OPERATION_END }
};

// Context registration
CONST FLT_CONTEXT_REGISTRATION Contexts[] = {
    { FLT_FILE_CONTEXT,
      0,
      WcFsContextCleanup,
      sizeof(WC_FILE_CONTEXT),
      WC_FS_CONTEXT_TAG },

    { FLT_STREAM_CONTEXT,
      0,
      WcFsContextCleanup,
      sizeof(WC_STREAM_CONTEXT),
      WC_FS_CONTEXT_TAG },

    { FLT_VOLUME_CONTEXT,
      0,
      WcFsContextCleanup,
      sizeof(WC_VOLUME_CONTEXT),
      WC_FS_CONTEXT_TAG },

    { FLT_CONTEXT_END }
};

// Filter registration
CONST FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),         // Size
    FLT_REGISTRATION_VERSION,         // Version
    0,                                // Flags
    Contexts,                         // Context
    Callbacks,                        // Operation callbacks
    WcFsUnload,                       // MiniFilterUnload
    WcFsInstanceSetup,                // InstanceSetup
    NULL,                             // InstanceQueryTeardown
    WcFsInstanceTeardownStart,        // InstanceTeardownStart
    WcFsInstanceTeardownComplete,     // InstanceTeardownComplete
    NULL,                             // GenerateFileName
    NULL,                             // GenerateDestinationFileName
    NULL                              // NormalizeNameComponent
};

// Driver entry point
NTSTATUS DriverEntry(
    PDRIVER_OBJECT DriverObject,
    PUNICODE_STRING RegistryPath
)
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING uniString;
    PSECURITY_DESCRIPTOR sd;

    UNREFERENCED_PARAMETER(RegistryPath);

    WC_FS_LOG_INFO("WindowsControl File System Filter loading...");

    // Initialize global data
    RtlZeroMemory(&g_WcFsData, sizeof(WC_FS_DATA));
    KeInitializeSpinLock(&g_WcFsData.StatisticsLock);
    KeInitializeSpinLock(&g_WcFsData.EventListLock);
    ExInitializeFastMutex(&g_WcFsData.ConfigLock);
    InitializeListHead(&g_WcFsData.EventList);

    // Load configuration
    status = WcFsLoadConfiguration();
    if (!NT_SUCCESS(status)) {
        WC_FS_LOG_WARNING("Failed to load configuration, using defaults");
        // Set default configuration
        g_WcFsData.Config.EnableFileMonitoring = TRUE;
        g_WcFsData.Config.EnableRansomwareProtection = TRUE;
        g_WcFsData.Config.EnableDataExfiltrationProtection = TRUE;
        g_WcFsData.Config.EnableSystemFileProtection = TRUE;
        g_WcFsData.Config.EnableRealTimeScanning = TRUE;
        g_WcFsData.Config.EnableBehavioralAnalysis = TRUE;
        g_WcFsData.Config.EnableQuarantine = TRUE;
        g_WcFsData.Config.EnableLogging = TRUE;
        g_WcFsData.Config.DefaultProtectionLevel = WC_PROTECTION_MONITOR;
        g_WcFsData.Config.MaxEventsPerSecond = 1000;
        g_WcFsData.Config.MaxCachedEvents = 10000;
        g_WcFsData.Config.ScanTimeoutMs = 5000;
    }

    // Register with filter manager
    status = FltRegisterFilter(DriverObject, &FilterRegistration, &g_WcFsData.Filter);
    if (!NT_SUCCESS(status)) {
        WC_FS_LOG_ERROR("Failed to register filter: 0x%08x", status);
        return status;
    }

    // Create communication port
    RtlInitUnicodeString(&uniString, L"\\WindowsControlFsPort");

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        WC_FS_LOG_ERROR("Failed to build security descriptor: 0x%08x", status);
        goto Cleanup;
    }

    InitializeObjectAttributes(&oa,
                              &uniString,
                              OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
                              NULL,
                              sd);

    status = FltCreateCommunicationPort(g_WcFsData.Filter,
                                       &g_WcFsData.ServerPort,
                                       &oa,
                                       NULL,
                                       WcFsPortConnect,
                                       WcFsPortDisconnect,
                                       WcFsPortMessage,
                                       1);

    FltFreeSecurityDescriptor(sd);

    if (!NT_SUCCESS(status)) {
        WC_FS_LOG_ERROR("Failed to create communication port: 0x%08x", status);
        goto Cleanup;
    }

    // Start filtering
    status = FltStartFiltering(g_WcFsData.Filter);
    if (!NT_SUCCESS(status)) {
        WC_FS_LOG_ERROR("Failed to start filtering: 0x%08x", status);
        goto Cleanup;
    }

    // Initialize statistics
    KeQuerySystemTime(&g_WcFsData.Statistics.DriverStartTime);
    g_WcFsData.Statistics.LastResetTime = g_WcFsData.Statistics.DriverStartTime;

    WC_FS_LOG_INFO("WindowsControl File System Filter loaded successfully");
    return STATUS_SUCCESS;

Cleanup:
    if (g_WcFsData.ServerPort != NULL) {
        FltCloseCommunicationPort(g_WcFsData.ServerPort);
    }

    if (g_WcFsData.Filter != NULL) {
        FltUnregisterFilter(g_WcFsData.Filter);
    }

    return status;
}

// Filter unload
NTSTATUS WcFsUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    WC_FS_LOG_INFO("WindowsControl File System Filter unloading...");

    g_WcFsData.IsShuttingDown = TRUE;

    // Close communication port
    if (g_WcFsData.ServerPort != NULL) {
        FltCloseCommunicationPort(g_WcFsData.ServerPort);
    }

    // Unregister filter
    if (g_WcFsData.Filter != NULL) {
        FltUnregisterFilter(g_WcFsData.Filter);
    }

    // Save configuration
    WcFsSaveConfiguration();

    WC_FS_LOG_INFO("WindowsControl File System Filter unloaded successfully");
    return STATUS_SUCCESS;
}

// Instance setup
NTSTATUS WcFsInstanceSetup(
    PCFLT_RELATED_OBJECTS FltObjects,
    FLT_INSTANCE_SETUP_FLAGS Flags,
    DEVICE_TYPE VolumeDeviceType,
    FLT_FILESYSTEM_TYPE VolumeFilesystemType
)
{
    NTSTATUS status;
    PWC_VOLUME_CONTEXT volumeContext = NULL;

    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);

    WC_FS_LOG_DEBUG("Setting up instance for volume");

    // Only attach to NTFS and FAT volumes
    if (VolumeFilesystemType != FLT_FSTYPE_NTFS &&
        VolumeFilesystemType != FLT_FSTYPE_FAT) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    // Allocate volume context
    status = FltAllocateContext(FltObjects->Filter,
                               FLT_VOLUME_CONTEXT,
                               sizeof(WC_VOLUME_CONTEXT),
                               NonPagedPool,
                               &volumeContext);

    if (!NT_SUCCESS(status)) {
        WC_FS_LOG_ERROR("Failed to allocate volume context: 0x%08x", status);
        return status;
    }

    // Initialize volume context
    RtlZeroMemory(volumeContext, sizeof(WC_VOLUME_CONTEXT));
    volumeContext->VolumeType = VolumeFilesystemType;
    volumeContext->DefaultProtectionLevel = g_WcFsData.Config.DefaultProtectionLevel;
    KeQuerySystemTime(&volumeContext->LastScanTime);

    // Set volume context
    status = FltSetVolumeContext(FltObjects->Volume,
                                FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                volumeContext,
                                NULL);

    if (volumeContext != NULL) {
        FltReleaseContext(volumeContext);
    }

    if (!NT_SUCCESS(status)) {
        WC_FS_LOG_ERROR("Failed to set volume context: 0x%08x", status);
        return status;
    }

    WC_FS_LOG_DEBUG("Instance setup completed successfully");
    return STATUS_SUCCESS;
}

// Instance teardown start
VOID WcFsInstanceTeardownStart(
    PCFLT_RELATED_OBJECTS FltObjects,
    FLT_INSTANCE_TEARDOWN_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);

    WC_FS_LOG_DEBUG("Instance teardown starting");
}

// Instance teardown complete
VOID WcFsInstanceTeardownComplete(
    PCFLT_RELATED_OBJECTS FltObjects,
    FLT_INSTANCE_TEARDOWN_FLAGS Flags
)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);

    WC_FS_LOG_DEBUG("Instance teardown completed");
}

// Context cleanup
VOID WcFsContextCleanup(
    PFLT_CONTEXT Context,
    FLT_CONTEXT_TYPE ContextType
)
{
    switch (ContextType) {
        case FLT_FILE_CONTEXT:
        {
            PWC_FILE_CONTEXT fileContext = (PWC_FILE_CONTEXT)Context;
            if (fileContext->FileName.Buffer != NULL) {
                WcFsFreeUnicodeString(&fileContext->FileName);
            }
            break;
        }

        case FLT_STREAM_CONTEXT:
        {
            PWC_STREAM_CONTEXT streamContext = (PWC_STREAM_CONTEXT)Context;
            if (streamContext->FileName.Buffer != NULL) {
                WcFsFreeUnicodeString(&streamContext->FileName);
            }
            break;
        }

        case FLT_VOLUME_CONTEXT:
        {
            PWC_VOLUME_CONTEXT volumeContext = (PWC_VOLUME_CONTEXT)Context;
            if (volumeContext->VolumeName.Buffer != NULL) {
                WcFsFreeUnicodeString(&volumeContext->VolumeName);
            }
            break;
        }
    }
}

// Pre-create callback
FLT_PREOP_CALLBACK_STATUS WcFsPreCreate(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext
)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    WC_FILE_EVENT event = {0};
    BOOLEAN isBlocked = FALSE;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!g_WcFsData.Config.EnableFileMonitoring) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Get file name information
    status = WcFsGetFileNameInformation(Data, &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Initialize event
    KeQuerySystemTime(&event.Timestamp);
    event.ProcessId = FltGetRequestorProcessId(Data);
    event.ThreadId = (ULONG)PsGetCurrentThreadId();
    event.Operation = WC_FILE_CREATE;
    
    // Get process name
    WcFsGetProcessName(event.ProcessId, event.ProcessName, sizeof(event.ProcessName));

    // Copy file path
    if (nameInfo->Name.Length < sizeof(event.FilePath)) {
        RtlCopyMemory(event.FilePath, nameInfo->Name.Buffer, nameInfo->Name.Length);
        event.FilePath[nameInfo->Name.Length / sizeof(WCHAR)] = L'\0';
    }

    // Analyze access pattern
    event.Pattern = WcFsAnalyzeAccessPattern(Data, &nameInfo->Name);

    // Check if operation should be blocked
    if (g_WcFsData.Config.EnableRansomwareProtection &&
        WcFsDetectRansomwarePattern(Data, &nameInfo->Name)) {
        isBlocked = TRUE;
        event.Pattern = WC_PATTERN_RANSOMWARE;
    }

    if (g_WcFsData.Config.EnableSystemFileProtection &&
        WcFsIsSystemFile(&nameInfo->Name)) {
        if (Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess & 
            (DELETE | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES)) {
            isBlocked = TRUE;
            event.Pattern = WC_PATTERN_SYSTEM_MODIFICATION;
        }
    }

    event.IsBlocked = isBlocked;
    event.Status = isBlocked ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;

    // Log event
    if (g_WcFsData.Config.EnableLogging) {
        WcFsLogFileEvent(&event);
    }

    // Update statistics
    WcFsUpdateStatistics(WC_FILE_CREATE, isBlocked);

    // Release name information
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }

    if (isBlocked) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

// Post-create callback
FLT_POSTOP_CALLBACK_STATUS WcFsPostCreate(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID CompletionContext,
    FLT_POST_OPERATION_FLAGS Flags
)
{
    NTSTATUS status;
    PWC_FILE_CONTEXT fileContext = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;

    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);

    if (!NT_SUCCESS(Data->IoStatus.Status) ||
        (Data->IoStatus.Status == STATUS_REPARSE)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    // Get file name information
    status = WcFsGetFileNameInformation(Data, &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    // Allocate file context
    status = FltAllocateContext(FltObjects->Filter,
                               FLT_FILE_CONTEXT,
                               sizeof(WC_FILE_CONTEXT),
                               NonPagedPool,
                               &fileContext);

    if (NT_SUCCESS(status)) {
        // Initialize file context
        RtlZeroMemory(fileContext, sizeof(WC_FILE_CONTEXT));
        
        status = WcFsAllocateUnicodeString(&fileContext->FileName, nameInfo->Name.Length);
        if (NT_SUCCESS(status)) {
            RtlCopyUnicodeString(&fileContext->FileName, &nameInfo->Name);
        }

        fileContext->ProcessId = FltGetRequestorProcessId(Data);
        KeQuerySystemTime(&fileContext->CreationTime);
        fileContext->ProtectionLevel = g_WcFsData.Config.DefaultProtectionLevel;
        fileContext->IsMonitored = TRUE;
        fileContext->AccessCount = 1;
        fileContext->LastAccessTime = fileContext->CreationTime;

        // Set file context
        status = FltSetFileContext(FltObjects->Instance,
                                  FltObjects->FileObject,
                                  FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                  fileContext,
                                  NULL);

        FltReleaseContext(fileContext);
    }

    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }

    return FLT_POSTOP_FINISHED_PROCESSING;
}

// Pre-write callback
FLT_PREOP_CALLBACK_STATUS WcFsPreWrite(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID* CompletionContext
)
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    WC_FILE_EVENT event = {0};
    BOOLEAN isBlocked = FALSE;

    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!g_WcFsData.Config.EnableFileMonitoring) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Get file name information
    status = WcFsGetFileNameInformation(Data, &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    // Initialize event
    KeQuerySystemTime(&event.Timestamp);
    event.ProcessId = FltGetRequestorProcessId(Data);
    event.ThreadId = (ULONG)PsGetCurrentThreadId();
    event.Operation = WC_FILE_WRITE;
    
    // Get process name
    WcFsGetProcessName(event.ProcessId, event.ProcessName, sizeof(event.ProcessName));

    // Copy file path
    if (nameInfo->Name.Length < sizeof(event.FilePath)) {
        RtlCopyMemory(event.FilePath, nameInfo->Name.Buffer, nameInfo->Name.Length);
        event.FilePath[nameInfo->Name.Length / sizeof(WCHAR)] = L'\0';
    }

    // Analyze access pattern
    event.Pattern = WcFsAnalyzeAccessPattern(Data, &nameInfo->Name);

    // Check for ransomware behavior
    if (g_WcFsData.Config.EnableRansomwareProtection) {
        if (WcFsDetectRansomwarePattern(Data, &nameInfo->Name) ||
            WcFsDetectMassFileModification(event.ProcessId)) {
            isBlocked = TRUE;
            event.Pattern = WC_PATTERN_RANSOMWARE;
        }
    }

    // Check for system file modification
    if (g_WcFsData.Config.EnableSystemFileProtection &&
        WcFsIsSystemFile(&nameInfo->Name)) {
        isBlocked = TRUE;
        event.Pattern = WC_PATTERN_SYSTEM_MODIFICATION;
    }

    // Check for data exfiltration
    if (g_WcFsData.Config.EnableDataExfiltrationProtection &&
        WcFsDetectDataExfiltration(Data, &nameInfo->Name)) {
        isBlocked = TRUE;
        event.Pattern = WC_PATTERN_DATA_EXFILTRATION;
    }

    event.IsBlocked = isBlocked;
    event.Status = isBlocked ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;

    // Log event
    if (g_WcFsData.Config.EnableLogging) {
        WcFsLogFileEvent(&event);
    }

    // Update statistics
    WcFsUpdateStatistics(WC_FILE_WRITE, isBlocked);

    // Release name information
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }

    if (isBlocked) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

// Utility function implementations

NTSTATUS WcFsGetFileNameInformation(
    PFLT_CALLBACK_DATA Data,
    PFLT_FILE_NAME_INFORMATION* FileNameInfo
)
{
    NTSTATUS status;

    status = FltGetFileNameInformation(Data,
                                      FLT_FILE_NAME_NORMALIZED |
                                      FLT_FILE_NAME_QUERY_DEFAULT,
                                      FileNameInfo);

    if (NT_SUCCESS(status)) {
        status = FltParseFileNameInformation(*FileNameInfo);
        if (!NT_SUCCESS(status)) {
            FltReleaseFileNameInformation(*FileNameInfo);
            *FileNameInfo = NULL;
        }
    }

    return status;
}

BOOLEAN WcFsIsSystemFile(PUNICODE_STRING FileName)
{
    PCWSTR systemPaths[] = {
        L"\\Windows\\System32\\",
        L"\\Windows\\SysWOW64\\",
        L"\\Windows\\Boot\\",
        L"\\Windows\\Fonts\\",
        L"\\Program Files\\",
        L"\\Program Files (x86)\\",
        NULL
    };

    for (int i = 0; systemPaths[i] != NULL; i++) {
        if (WcFsStringContains(FileName, systemPaths[i])) {
            return TRUE;
        }
    }

    return FALSE;
}

WC_ACCESS_PATTERN WcFsAnalyzeAccessPattern(
    PFLT_CALLBACK_DATA Data,
    PUNICODE_STRING FileName
)
{
    ULONG processId = FltGetRequestorProcessId(Data);
    
    // Check for suspicious patterns
    if (WcFsDetectRansomwarePattern(Data, FileName)) {
        return WC_PATTERN_RANSOMWARE;
    }

    if (WcFsDetectDataExfiltration(Data, FileName)) {
        return WC_PATTERN_DATA_EXFILTRATION;
    }

    if (WcFsIsSystemFile(FileName)) {
        return WC_PATTERN_SYSTEM_MODIFICATION;
    }

    // Check for credential theft patterns
    if (WcFsStringContains(FileName, L"\\AppData\\Local\\Microsoft\\Credentials\\") ||
        WcFsStringContains(FileName, L"\\AppData\\Roaming\\Microsoft\\Credentials\\") ||
        WcFsStringContains(FileName, L"\\Users\\") && WcFsStringContains(FileName, L"\\NTUSER.DAT")) {
        return WC_PATTERN_CREDENTIAL_THEFT;
    }

    return WC_PATTERN_NORMAL;
}

BOOLEAN WcFsDetectRansomwarePattern(
    PFLT_CALLBACK_DATA Data,
    PUNICODE_STRING FileName
)
{
    PCWSTR ransomwareExtensions[] = {
        L".encrypted", L".locked", L".crypto", L".crypt",
        L".vault", L".exx", L".ezz", L".ecc", L".abc",
        L".aaa", L".zzz", L".xyz", L".ttt", L".micro",
        L".cerber", L".locky", L".zepto", L".odin",
        NULL
    };

    // Check for suspicious file extensions
    for (int i = 0; ransomwareExtensions[i] != NULL; i++) {
        if (WcFsStringContains(FileName, ransomwareExtensions[i])) {
            return TRUE;
        }
    }

    // Check for mass file modification
    ULONG processId = FltGetRequestorProcessId(Data);
    if (WcFsDetectMassFileModification(processId)) {
        return TRUE;
    }

    return FALSE;
}

BOOLEAN WcFsDetectDataExfiltration(
    PFLT_CALLBACK_DATA Data,
    PUNICODE_STRING FileName
)
{
    // Check for large file access
    if (WcFsDetectLargeFileAccess(Data)) {
        return TRUE;
    }

    // Check for sensitive file access
    if (WcFsDetectSensitiveFileAccess(FileName)) {
        return TRUE;
    }

    return FALSE;
}

VOID WcFsUpdateStatistics(
    WC_FILE_OPERATION Operation,
    BOOLEAN IsBlocked
)
{
    KIRQL oldIrql;

    KeAcquireSpinLock(&g_WcFsData.StatisticsLock, &oldIrql);

    g_WcFsData.Statistics.TotalFileOperations++;

    if (IsBlocked) {
        g_WcFsData.Statistics.BlockedOperations++;
    }

    switch (Operation) {
        case WC_FILE_CREATE:
        case WC_FILE_WRITE:
            if (IsBlocked) {
                g_WcFsData.Statistics.SuspiciousOperations++;
            }
            break;
    }

    KeReleaseSpinLock(&g_WcFsData.StatisticsLock, oldIrql);
}

// Memory management functions
PVOID WcFsAllocateMemory(SIZE_T Size, ULONG Tag)
{
    return ExAllocatePoolWithTag(NonPagedPool, Size, Tag);
}

VOID WcFsFreeMemory(PVOID Memory)
{
    if (Memory != NULL) {
        ExFreePool(Memory);
    }
}

// String utility functions
NTSTATUS WcFsAllocateUnicodeString(PUNICODE_STRING String, USHORT Length)
{
    String->Buffer = (PWCH)WcFsAllocateMemory(Length + sizeof(WCHAR), WC_FS_POOL_TAG);
    if (String->Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    String->Length = 0;
    String->MaximumLength = Length + sizeof(WCHAR);
    RtlZeroMemory(String->Buffer, String->MaximumLength);

    return STATUS_SUCCESS;
}

VOID WcFsFreeUnicodeString(PUNICODE_STRING String)
{
    if (String->Buffer != NULL) {
        WcFsFreeMemory(String->Buffer);
        String->Buffer = NULL;
        String->Length = 0;
        String->MaximumLength = 0;
    }
}

BOOLEAN WcFsStringContains(PUNICODE_STRING String, PCWSTR Substring)
{
    UNICODE_STRING substring;
    RtlInitUnicodeString(&substring, Substring);
    
    return (RtlFindUnicodeSubstring(String, &substring, TRUE) != NULL);
}

// Placeholder implementations for remaining functions
NTSTATUS WcFsLoadConfiguration(VOID) { return STATUS_SUCCESS; }
NTSTATUS WcFsSaveConfiguration(VOID) { return STATUS_SUCCESS; }
NTSTATUS WcFsLogFileEvent(PWC_FILE_EVENT Event) { UNREFERENCED_PARAMETER(Event); return STATUS_SUCCESS; }
NTSTATUS WcFsGetProcessName(ULONG ProcessId, PCHAR ProcessName, ULONG BufferSize) { 
    UNREFERENCED_PARAMETER(ProcessId); 
    UNREFERENCED_PARAMETER(BufferSize);
    RtlStringCbCopyA(ProcessName, 16, "unknown"); 
    return STATUS_SUCCESS; 
}
BOOLEAN WcFsDetectMassFileModification(ULONG ProcessId) { UNREFERENCED_PARAMETER(ProcessId); return FALSE; }
BOOLEAN WcFsDetectLargeFileAccess(PFLT_CALLBACK_DATA Data) { UNREFERENCED_PARAMETER(Data); return FALSE; }
BOOLEAN WcFsDetectSensitiveFileAccess(PUNICODE_STRING FileName) { UNREFERENCED_PARAMETER(FileName); return FALSE; }

// Communication port callbacks (placeholder implementations)
NTSTATUS WcFsPortConnect(PFLT_PORT ClientPort, PVOID ServerPortCookie, PVOID ConnectionContext, ULONG SizeOfContext, PVOID* ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ClientPort);
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ConnectionPortCookie);
    return STATUS_SUCCESS;
}

VOID WcFsPortDisconnect(PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
}

NTSTATUS WcFsPortMessage(PVOID PortCookie, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnOutputBufferLength)
{
    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(InputBuffer);
    UNREFERENCED_PARAMETER(InputBufferLength);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);
    UNREFERENCED_PARAMETER(ReturnOutputBufferLength);
    return STATUS_SUCCESS;
}

// Remaining callback implementations (simplified)
FLT_PREOP_CALLBACK_STATUS WcFsPreRead(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

FLT_POSTOP_CALLBACK_STATUS WcFsPostRead(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_POSTOP_CALLBACK_STATUS WcFsPostWrite(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_PREOP_CALLBACK_STATUS WcFsPreSetInformation(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS WcFsPreCleanup(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}