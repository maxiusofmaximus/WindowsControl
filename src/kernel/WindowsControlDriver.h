/*
 * WindowsControl Security Driver Header
 * Definitions and structures for the kernel driver
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#ifndef _WINDOWSCONTROL_DRIVER_H_
#define _WINDOWSCONTROL_DRIVER_H_

#include <ntddk.h>

// Device control codes
#define IOCTL_WINDOWSCONTROL_SCAN_MEMORY \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_WINDOWSCONTROL_DETECT_DKOM \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_WINDOWSCONTROL_SCAN_KERNEL \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_WINDOWSCONTROL_HOOK_PROCESS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_WINDOWSCONTROL_UNHOOK_PROCESS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_WINDOWSCONTROL_GET_PROCESS_LIST \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_WINDOWSCONTROL_SCAN_FIRMWARE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_ANY_ACCESS)

// Constants
#define MAX_PROCESS_NAME_LENGTH 16
#define MAX_SIGNATURE_LENGTH 32
#define MAX_PROCESSES_TO_MONITOR 1024

// Process monitoring structures
typedef struct _PROCESS_INFO {
    HANDLE ProcessId;
    HANDLE ParentProcessId;
    CHAR ImageName[MAX_PROCESS_NAME_LENGTH];
    LARGE_INTEGER CreationTime;
    ULONG SessionId;
    BOOLEAN IsHidden;
    BOOLEAN IsSuspicious;
} PROCESS_INFO, *PPROCESS_INFO;

typedef struct _PROCESS_LIST_RESPONSE {
    ULONG ProcessCount;
    PROCESS_INFO Processes[MAX_PROCESSES_TO_MONITOR];
} PROCESS_LIST_RESPONSE, *PPROCESS_LIST_RESPONSE;

// Memory scanning structures
typedef struct _MEMORY_REGION_INFO {
    PVOID BaseAddress;
    SIZE_T RegionSize;
    ULONG Protection;
    ULONG Type;
    BOOLEAN IsSuspicious;
    CHAR DetectedSignature[MAX_SIGNATURE_LENGTH];
} MEMORY_REGION_INFO, *PMEMORY_REGION_INFO;

typedef struct _MEMORY_SCAN_REQUEST {
    HANDLE ProcessId;
    PVOID StartAddress;
    SIZE_T ScanSize;
    BOOLEAN ScanKernel;
    BOOLEAN ScanPhysical;
} MEMORY_SCAN_REQUEST, *PMEMORY_SCAN_REQUEST;

typedef struct _MEMORY_SCAN_RESPONSE {
    ULONG RegionCount;
    ULONG SuspiciousRegions;
    MEMORY_REGION_INFO Regions[100];
} MEMORY_SCAN_RESPONSE, *PMEMORY_SCAN_RESPONSE;

// DKOM detection structures
typedef struct _DKOM_DETECTION_INFO {
    HANDLE ProcessId;
    CHAR ProcessName[MAX_PROCESS_NAME_LENGTH];
    BOOLEAN IsHiddenFromPsActiveProcessHead;
    BOOLEAN IsHiddenFromHandleTable;
    BOOLEAN IsHiddenFromCSRSS;
    PVOID EprocessAddress;
    LARGE_INTEGER DetectionTime;
} DKOM_DETECTION_INFO, *PDKOM_DETECTION_INFO;

typedef struct _DKOM_SCAN_RESPONSE {
    ULONG HiddenProcessCount;
    DKOM_DETECTION_INFO HiddenProcesses[50];
} DKOM_SCAN_RESPONSE, *PDKOM_SCAN_RESPONSE;

// Rootkit signature definitions
typedef struct _ROOTKIT_SIGNATURE {
    CHAR Name[64];
    UCHAR Pattern[32];
    ULONG PatternLength;
    ULONG Offset;
    BOOLEAN IsActive;
} ROOTKIT_SIGNATURE, *PROOTKIT_SIGNATURE;

// Hook information structures
typedef struct _HOOK_INFO {
    PVOID OriginalFunction;
    PVOID HookedFunction;
    PVOID HookAddress;
    CHAR FunctionName[64];
    BOOLEAN IsActive;
} HOOK_INFO, *PHOOK_INFO;

typedef struct _SSDT_ENTRY {
    PVOID ServiceAddress;
    ULONG ServiceNumber;
    CHAR ServiceName[64];
    BOOLEAN IsHooked;
    PVOID OriginalAddress;
} SSDT_ENTRY, *PSSDT_ENTRY;

// Firmware scanning structures
typedef struct _FIRMWARE_SCAN_INFO {
    ULONG FirmwareType; // 0=BIOS, 1=UEFI
    PVOID FirmwareBase;
    SIZE_T FirmwareSize;
    BOOLEAN HasSuspiciousCode;
    CHAR DetectedThreat[128];
} FIRMWARE_SCAN_INFO, *PFIRMWARE_SCAN_INFO;

// Driver statistics
typedef struct _DRIVER_STATISTICS {
    ULONG ProcessesMonitored;
    ULONG MemoryScansPerformed;
    ULONG RootkitsDetected;
    ULONG DKOMAttemptsBlocked;
    ULONG HooksInstalled;
    LARGE_INTEGER DriverStartTime;
    LARGE_INTEGER LastScanTime;
} DRIVER_STATISTICS, *PDRIVER_STATISTICS;

// Function prototypes for internal use
NTSTATUS ScanForRootkitSignatures(PVOID Buffer, SIZE_T Size);
NTSTATUS DetectCodeInjection(PEPROCESS Process);
NTSTATUS ValidateProcessIntegrity(PEPROCESS Process);
NTSTATUS ScanSystemCallTable(VOID);
NTSTATUS DetectInlineHooks(VOID);
NTSTATUS ScanInterruptDescriptorTable(VOID);

// Anti-rootkit function prototypes
NTSTATUS InitializeSignatureDatabase(VOID);
VOID CleanupSignatureDatabase(VOID);
NTSTATUS UpdateSignatureDatabase(PROOTKIT_SIGNATURE NewSignatures, ULONG Count);
BOOLEAN MatchSignature(PUCHAR Buffer, SIZE_T BufferSize, PROOTKIT_SIGNATURE Signature);

// DKOM detection function prototypes
NTSTATUS WalkProcessListDirect(VOID);
NTSTATUS WalkProcessListViaHandleTable(VOID);
NTSTATUS CompareProcessLists(VOID);
NTSTATUS ValidateEprocessStructure(PEPROCESS Process);

// Memory protection function prototypes
NTSTATUS ProtectCriticalStructures(VOID);
NTSTATUS MonitorMemoryModifications(VOID);
NTSTATUS DetectUnauthorizedMemoryAccess(VOID);

// Utility macros
#define WINDOWSCONTROL_TAG 'tCnW'
#define ALIGN_UP(value, alignment) (((value) + (alignment) - 1) & ~((alignment) - 1))
#define IS_KERNEL_ADDRESS(addr) ((ULONG_PTR)(addr) >= 0x8000000000000000ULL)
#define IS_USER_ADDRESS(addr) ((ULONG_PTR)(addr) < 0x8000000000000000ULL)

// Debug macros
#ifdef DBG
#define WC_DEBUG_PRINT(format, ...) DbgPrint("[WindowsControl] " format, __VA_ARGS__)
#else
#define WC_DEBUG_PRINT(format, ...)
#endif

// Error codes
#define WC_ERROR_INVALID_PROCESS        0xE0000001
#define WC_ERROR_MEMORY_SCAN_FAILED     0xE0000002
#define WC_ERROR_DKOM_DETECTION_FAILED  0xE0000003
#define WC_ERROR_HOOK_INSTALLATION_FAILED 0xE0000004
#define WC_ERROR_SIGNATURE_NOT_FOUND    0xE0000005
#define WC_ERROR_INSUFFICIENT_RESOURCES 0xE0000006

#endif // _WINDOWSCONTROL_DRIVER_H_