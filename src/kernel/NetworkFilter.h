/*
 * WindowsControl Network Filter Driver Header
 * Advanced network monitoring and protection
 * 
 * Author: WindowsControl Security Team
 * Version: 1.0.0
 */

#ifndef _NETWORK_FILTER_H_
#define _NETWORK_FILTER_H_

#include <ntddk.h>
#include <wdf.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include <guiddef.h>
#include <initguid.h>
#include <ntstrsafe.h>

// Pool tags
#define WC_NET_POOL_TAG         'teNW'
#define WC_NET_CONTEXT_TAG      'xtNW'

// Logging macros
#define WC_NET_LOG_INFO(fmt, ...)    DbgPrint("[WC-NET-INFO] " fmt "\n", ##__VA_ARGS__)
#define WC_NET_LOG_WARNING(fmt, ...) DbgPrint("[WC-NET-WARN] " fmt "\n", ##__VA_ARGS__)
#define WC_NET_LOG_ERROR(fmt, ...)   DbgPrint("[WC-NET-ERROR] " fmt "\n", ##__VA_ARGS__)
#define WC_NET_LOG_DEBUG(fmt, ...)   DbgPrint("[WC-NET-DEBUG] " fmt "\n", ##__VA_ARGS__)

// Network event types
typedef enum _WC_NETWORK_EVENT_TYPE {
    WC_NET_EVENT_CONNECTION_ATTEMPT = 1,
    WC_NET_EVENT_CONNECTION_ESTABLISHED,
    WC_NET_EVENT_CONNECTION_TERMINATED,
    WC_NET_EVENT_DATA_TRANSFER,
    WC_NET_EVENT_DNS_QUERY,
    WC_NET_EVENT_SUSPICIOUS_ACTIVITY,
    WC_NET_EVENT_BLOCKED_CONNECTION,
    WC_NET_EVENT_MALWARE_COMMUNICATION,
    WC_NET_EVENT_DATA_EXFILTRATION,
    WC_NET_EVENT_COMMAND_CONTROL
} WC_NETWORK_EVENT_TYPE;

// Network protocols
typedef enum _WC_NETWORK_PROTOCOL {
    WC_PROTOCOL_TCP = 1,
    WC_PROTOCOL_UDP,
    WC_PROTOCOL_ICMP,
    WC_PROTOCOL_HTTP,
    WC_PROTOCOL_HTTPS,
    WC_PROTOCOL_DNS,
    WC_PROTOCOL_FTP,
    WC_PROTOCOL_SMTP,
    WC_PROTOCOL_OTHER
} WC_NETWORK_PROTOCOL;

// Traffic direction
typedef enum _WC_TRAFFIC_DIRECTION {
    WC_DIRECTION_INBOUND = 1,
    WC_DIRECTION_OUTBOUND,
    WC_DIRECTION_BIDIRECTIONAL
} WC_TRAFFIC_DIRECTION;

// Threat levels
typedef enum _WC_THREAT_LEVEL {
    WC_THREAT_NONE = 0,
    WC_THREAT_LOW,
    WC_THREAT_MEDIUM,
    WC_THREAT_HIGH,
    WC_THREAT_CRITICAL
} WC_THREAT_LEVEL;

// Block actions
typedef enum _WC_BLOCK_ACTION {
    WC_ACTION_ALLOW = 0,
    WC_ACTION_BLOCK,
    WC_ACTION_MONITOR,
    WC_ACTION_QUARANTINE,
    WC_ACTION_REDIRECT
} WC_BLOCK_ACTION;

// Connection states
typedef enum _WC_CONNECTION_STATE {
    WC_CONN_STATE_UNKNOWN = 0,
    WC_CONN_STATE_CONNECTING,
    WC_CONN_STATE_ESTABLISHED,
    WC_CONN_STATE_CLOSING,
    WC_CONN_STATE_CLOSED,
    WC_CONN_STATE_BLOCKED
} WC_CONNECTION_STATE;

// Network event structure
typedef struct _WC_NETWORK_EVENT {
    LARGE_INTEGER Timestamp;
    WC_NETWORK_EVENT_TYPE EventType;
    WC_NETWORK_PROTOCOL Protocol;
    WC_TRAFFIC_DIRECTION Direction;
    WC_THREAT_LEVEL ThreatLevel;
    WC_BLOCK_ACTION Action;
    
    ULONG ProcessId;
    CHAR ProcessName[256];
    CHAR ProcessPath[512];
    
    ULONG LocalAddress;
    USHORT LocalPort;
    ULONG RemoteAddress;
    USHORT RemotePort;
    CHAR RemoteHostname[256];
    
    ULONG64 BytesTransferred;
    ULONG PacketCount;
    
    BOOLEAN IsBlocked;
    BOOLEAN IsSuspicious;
    BOOLEAN IsEncrypted;
    BOOLEAN IsC2Communication;
    
    CHAR Description[512];
    CHAR ThreatSignature[256];
} WC_NETWORK_EVENT, *PWC_NETWORK_EVENT;

// Connection information
typedef struct _WC_CONNECTION_INFO {
    ULONG64 ConnectionId;
    WC_CONNECTION_STATE State;
    WC_NETWORK_PROTOCOL Protocol;
    WC_TRAFFIC_DIRECTION Direction;
    
    LARGE_INTEGER StartTime;
    LARGE_INTEGER LastActivity;
    LARGE_INTEGER EndTime;
    
    ULONG ProcessId;
    CHAR ProcessName[256];
    
    ULONG LocalAddress;
    USHORT LocalPort;
    ULONG RemoteAddress;
    USHORT RemotePort;
    CHAR RemoteHostname[256];
    
    ULONG64 BytesSent;
    ULONG64 BytesReceived;
    ULONG PacketsSent;
    ULONG PacketsReceived;
    
    WC_THREAT_LEVEL ThreatLevel;
    BOOLEAN IsMonitored;
    BOOLEAN IsBlocked;
    BOOLEAN IsSuspicious;
    
    LIST_ENTRY ListEntry;
} WC_CONNECTION_INFO, *PWC_CONNECTION_INFO;

// Network rule
typedef struct _WC_NETWORK_RULE {
    ULONG RuleId;
    CHAR RuleName[256];
    BOOLEAN IsEnabled;
    WC_BLOCK_ACTION Action;
    
    WC_NETWORK_PROTOCOL Protocol;
    WC_TRAFFIC_DIRECTION Direction;
    
    ULONG LocalAddressStart;
    ULONG LocalAddressEnd;
    USHORT LocalPortStart;
    USHORT LocalPortEnd;
    
    ULONG RemoteAddressStart;
    ULONG RemoteAddressEnd;
    USHORT RemotePortStart;
    USHORT RemotePortEnd;
    
    CHAR ProcessName[256];
    CHAR ProcessPath[512];
    
    CHAR Description[512];
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastModified;
    
    LIST_ENTRY ListEntry;
} WC_NETWORK_RULE, *PWC_NETWORK_RULE;

// DNS query information
typedef struct _WC_DNS_QUERY {
    LARGE_INTEGER Timestamp;
    ULONG ProcessId;
    CHAR ProcessName[256];
    CHAR QueryName[256];
    USHORT QueryType;
    ULONG ResponseAddress;
    BOOLEAN IsBlocked;
    BOOLEAN IsSuspicious;
    WC_THREAT_LEVEL ThreatLevel;
    CHAR ThreatCategory[128];
} WC_DNS_QUERY, *PWC_DNS_QUERY;

// Network statistics
typedef struct _WC_NETWORK_STATISTICS {
    LARGE_INTEGER DriverStartTime;
    LARGE_INTEGER LastResetTime;
    
    ULONG64 TotalConnections;
    ULONG64 ActiveConnections;
    ULONG64 BlockedConnections;
    ULONG64 SuspiciousConnections;
    
    ULONG64 TotalPackets;
    ULONG64 BlockedPackets;
    ULONG64 SuspiciousPackets;
    
    ULONG64 TotalBytesTransferred;
    ULONG64 BytesBlocked;
    
    ULONG64 DNSQueries;
    ULONG64 BlockedDNSQueries;
    ULONG64 SuspiciousDNSQueries;
    
    ULONG64 MalwareConnections;
    ULONG64 C2Communications;
    ULONG64 DataExfiltrationAttempts;
    
    ULONG64 HTTPConnections;
    ULONG64 HTTPSConnections;
    ULONG64 FTPConnections;
    ULONG64 SMTPConnections;
    
    ULONG CurrentActiveConnections;
    ULONG PeakActiveConnections;
} WC_NETWORK_STATISTICS, *PWC_NETWORK_STATISTICS;

// Network configuration
typedef struct _WC_NETWORK_CONFIGURATION {
    BOOLEAN EnableNetworkMonitoring;
    BOOLEAN EnableConnectionBlocking;
    BOOLEAN EnableDNSFiltering;
    BOOLEAN EnableMalwareDetection;
    BOOLEAN EnableC2Detection;
    BOOLEAN EnableDataExfiltrationProtection;
    BOOLEAN EnableDeepPacketInspection;
    BOOLEAN EnableSSLInspection;
    BOOLEAN EnableBehavioralAnalysis;
    BOOLEAN EnableThreatIntelligence;
    BOOLEAN EnableLogging;
    BOOLEAN EnableStatistics;
    
    WC_BLOCK_ACTION DefaultAction;
    WC_THREAT_LEVEL MinimumThreatLevel;
    
    ULONG MaxActiveConnections;
    ULONG MaxConnectionsPerProcess;
    ULONG MaxBytesPerSecond;
    ULONG MaxPacketsPerSecond;
    
    ULONG ConnectionTimeoutMs;
    ULONG DNSTimeoutMs;
    ULONG ScanTimeoutMs;
    
    ULONG MaxCachedConnections;
    ULONG MaxCachedDNSQueries;
    ULONG MaxCachedEvents;
    
    CHAR ThreatIntelligenceUrl[512];
    CHAR LogFilePath[512];
    CHAR QuarantinePath[512];
} WC_NETWORK_CONFIGURATION, *PWC_NETWORK_CONFIGURATION;

// Main driver data structure
typedef struct _WC_NET_DATA {
    PDEVICE_OBJECT DeviceObject;
    UNICODE_STRING DeviceName;
    UNICODE_STRING SymbolicLinkName;
    
    HANDLE EngineHandle;
    UINT32 CalloutId;
    UINT64 FilterId;
    
    WC_NETWORK_CONFIGURATION Config;
    WC_NETWORK_STATISTICS Statistics;
    
    LIST_ENTRY ConnectionList;
    LIST_ENTRY RuleList;
    LIST_ENTRY EventList;
    
    KSPIN_LOCK ConnectionListLock;
    KSPIN_LOCK RuleListLock;
    KSPIN_LOCK EventListLock;
    KSPIN_LOCK StatisticsLock;
    
    FAST_MUTEX ConfigLock;
    
    BOOLEAN IsInitialized;
    BOOLEAN IsShuttingDown;
    
    HANDLE WorkerThread;
    KEVENT ShutdownEvent;
    KEVENT WorkerEvent;
    
    PVOID ThreatIntelligenceCache;
    PVOID DNSCache;
    PVOID ConnectionCache;
    
} WC_NET_DATA, *PWC_NET_DATA;

// Function prototypes

// Driver entry and unload
NTSTATUS DriverEntry(
    PDRIVER_OBJECT DriverObject,
    PUNICODE_STRING RegistryPath
);

VOID WcNetUnload(
    PDRIVER_OBJECT DriverObject
);

// Device control
NTSTATUS WcNetCreateClose(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp
);

NTSTATUS WcNetDeviceControl(
    PDEVICE_OBJECT DeviceObject,
    PIRP Irp
);

// WFP callout functions
VOID NTAPI WcNetClassifyFn(
    const FWPS_INCOMING_VALUES* InFixedValues,
    const FWPS_INCOMING_METADATA_VALUES* InMetaValues,
    void* LayerData,
    const void* ClassifyContext,
    const FWPS_FILTER* Filter,
    UINT64 FlowContext,
    FWPS_CLASSIFY_OUT* ClassifyOut
);

NTSTATUS NTAPI WcNetNotifyFn(
    FWPS_CALLOUT_NOTIFY_TYPE NotifyType,
    const GUID* FilterKey,
    FWPS_FILTER* Filter
);

VOID NTAPI WcNetFlowDeleteFn(
    UINT16 LayerId,
    UINT32 CalloutId,
    UINT64 FlowContext
);

// Connection management
NTSTATUS WcNetCreateConnection(
    ULONG ProcessId,
    WC_NETWORK_PROTOCOL Protocol,
    ULONG LocalAddress,
    USHORT LocalPort,
    ULONG RemoteAddress,
    USHORT RemotePort,
    WC_TRAFFIC_DIRECTION Direction,
    PWC_CONNECTION_INFO* Connection
);

VOID WcNetDestroyConnection(
    PWC_CONNECTION_INFO Connection
);

PWC_CONNECTION_INFO WcNetFindConnection(
    ULONG ProcessId,
    WC_NETWORK_PROTOCOL Protocol,
    ULONG LocalAddress,
    USHORT LocalPort,
    ULONG RemoteAddress,
    USHORT RemotePort
);

NTSTATUS WcNetUpdateConnectionState(
    PWC_CONNECTION_INFO Connection,
    WC_CONNECTION_STATE NewState
);

// Rule management
NTSTATUS WcNetAddRule(
    PWC_NETWORK_RULE Rule
);

NTSTATUS WcNetRemoveRule(
    ULONG RuleId
);

PWC_NETWORK_RULE WcNetFindRule(
    ULONG RuleId
);

NTSTATUS WcNetEvaluateRules(
    PWC_CONNECTION_INFO Connection,
    PWC_BLOCK_ACTION Action
);

// Threat detection
WC_THREAT_LEVEL WcNetAnalyzeThreat(
    PWC_CONNECTION_INFO Connection,
    PVOID PacketData,
    ULONG PacketSize
);

BOOLEAN WcNetDetectMalware(
    PWC_CONNECTION_INFO Connection,
    PVOID PacketData,
    ULONG PacketSize
);

BOOLEAN WcNetDetectC2Communication(
    PWC_CONNECTION_INFO Connection,
    PVOID PacketData,
    ULONG PacketSize
);

BOOLEAN WcNetDetectDataExfiltration(
    PWC_CONNECTION_INFO Connection,
    PVOID PacketData,
    ULONG PacketSize
);

// DNS filtering
NTSTATUS WcNetProcessDNSQuery(
    PWC_DNS_QUERY DNSQuery
);

BOOLEAN WcNetIsMaliciousDomain(
    PCHAR DomainName
);

BOOLEAN WcNetIsBlockedDomain(
    PCHAR DomainName
);

// Deep packet inspection
NTSTATUS WcNetInspectPacket(
    PVOID PacketData,
    ULONG PacketSize,
    WC_NETWORK_PROTOCOL Protocol,
    PBOOLEAN IsSuspicious,
    PWC_THREAT_LEVEL ThreatLevel
);

NTSTATUS WcNetAnalyzeHTTPTraffic(
    PVOID PacketData,
    ULONG PacketSize,
    PBOOLEAN IsSuspicious
);

NTSTATUS WcNetAnalyzeHTTPSTraffic(
    PVOID PacketData,
    ULONG PacketSize,
    PBOOLEAN IsSuspicious
);

// Behavioral analysis
NTSTATUS WcNetAnalyzeBehavior(
    ULONG ProcessId,
    PWC_CONNECTION_INFO Connection,
    PBOOLEAN IsSuspicious
);

BOOLEAN WcNetDetectAnomalousTraffic(
    PWC_CONNECTION_INFO Connection
);

BOOLEAN WcNetDetectPortScanning(
    ULONG ProcessId,
    ULONG RemoteAddress
);

// Event logging
NTSTATUS WcNetLogEvent(
    PWC_NETWORK_EVENT Event
);

NTSTATUS WcNetCreateEvent(
    WC_NETWORK_EVENT_TYPE EventType,
    PWC_CONNECTION_INFO Connection,
    PCHAR Description,
    PWC_NETWORK_EVENT* Event
);

// Statistics
VOID WcNetUpdateStatistics(
    WC_NETWORK_EVENT_TYPE EventType,
    WC_NETWORK_PROTOCOL Protocol,
    BOOLEAN IsBlocked,
    ULONG64 BytesTransferred
);

NTSTATUS WcNetGetStatistics(
    PWC_NETWORK_STATISTICS Statistics
);

NTSTATUS WcNetResetStatistics(VOID);

// Configuration
NTSTATUS WcNetLoadConfiguration(VOID);
NTSTATUS WcNetSaveConfiguration(VOID);
NTSTATUS WcNetSetConfiguration(PWC_NETWORK_CONFIGURATION Config);
NTSTATUS WcNetGetConfiguration(PWC_NETWORK_CONFIGURATION Config);

// Utility functions
NTSTATUS WcNetGetProcessName(
    ULONG ProcessId,
    PCHAR ProcessName,
    ULONG BufferSize
);

NTSTATUS WcNetGetProcessPath(
    ULONG ProcessId,
    PCHAR ProcessPath,
    ULONG BufferSize
);

NTSTATUS WcNetResolveHostname(
    ULONG IPAddress,
    PCHAR Hostname,
    ULONG BufferSize
);

BOOLEAN WcNetIsPrivateAddress(
    ULONG IPAddress
);

BOOLEAN WcNetIsLocalAddress(
    ULONG IPAddress
);

ULONG WcNetGenerateConnectionId(VOID);

// Memory management
PVOID WcNetAllocateMemory(
    SIZE_T Size,
    ULONG Tag
);

VOID WcNetFreeMemory(
    PVOID Memory
);

// String utilities
NTSTATUS WcNetStringCopy(
    PCHAR Destination,
    ULONG DestinationSize,
    PCHAR Source
);

BOOLEAN WcNetStringCompare(
    PCHAR String1,
    PCHAR String2
);

BOOLEAN WcNetStringContains(
    PCHAR String,
    PCHAR Substring
);

// Worker thread
VOID WcNetWorkerThread(
    PVOID Context
);

// Cache management
NTSTATUS WcNetInitializeCache(VOID);
VOID WcNetCleanupCache(VOID);
NTSTATUS WcNetCacheAdd(PVOID Cache, PVOID Key, PVOID Value);
PVOID WcNetCacheGet(PVOID Cache, PVOID Key);
NTSTATUS WcNetCacheRemove(PVOID Cache, PVOID Key);

// Threat intelligence
NTSTATUS WcNetUpdateThreatIntelligence(VOID);
BOOLEAN WcNetIsThreatIP(ULONG IPAddress);
BOOLEAN WcNetIsThreatDomain(PCHAR DomainName);
WC_THREAT_LEVEL WcNetGetThreatLevel(ULONG IPAddress, PCHAR DomainName);

// Global data
extern WC_NET_DATA g_WcNetData;

#endif // _NETWORK_FILTER_H_