#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include <memory>
#include <atomic>
#include <thread>
#include <mutex>
#include <map>
#include <queue>
#include <functional>
#include <condition_variable>

// Forward declarations
class Logger;
class SecurityEngine;

// Communication service constants
#define WC_COMM_SERVICE_NAME         TEXT("WindowsControlCommService")
#define WC_COMM_SERVICE_DISPLAY_NAME TEXT("Windows Control Communication Service")
#define WC_COMM_SERVICE_DESCRIPTION  TEXT("Handles inter-process communication for Windows Control components")

// Communication types
enum class WC_COMM_TYPE {
    NAMED_PIPE = 0,
    SHARED_MEMORY,
    WINDOWS_MESSAGES,
    TCP_SOCKET,
    UDP_SOCKET,
    HTTP_REST,
    WEBSOCKET,
    RPC
};

// Message types
enum class WC_MESSAGE_TYPE {
    COMMAND = 0,
    QUERY,
    RESPONSE,
    NOTIFICATION,
    EVENT,
    STATUS,
    ERROR,
    HEARTBEAT
};

// Message priority
enum class WC_MESSAGE_PRIORITY {
    LOW = 0,
    NORMAL,
    HIGH,
    CRITICAL,
    EMERGENCY
};

// Client types
enum class WC_CLIENT_TYPE {
    UNKNOWN = 0,
    DESKTOP_APP,
    WEB_DASHBOARD,
    COMMAND_LINE,
    SERVICE,
    DRIVER,
    EXTERNAL_API,
    MONITORING_TOOL
};

// Communication message
struct WC_COMM_MESSAGE {
    std::wstring wsMessageId;
    WC_MESSAGE_TYPE Type;
    WC_MESSAGE_PRIORITY Priority;
    std::wstring wsSource;
    std::wstring wsDestination;
    std::wstring wsCommand;
    std::wstring wsData;
    DWORD dwDataSize;
    SYSTEMTIME Timestamp;
    DWORD dwTimeout;
    BOOL bRequiresResponse;
    std::wstring wsCorrelationId;
    std::map<std::wstring, std::wstring> Headers;
};

// Client information
struct WC_CLIENT_INFO {
    std::wstring wsClientId;
    WC_CLIENT_TYPE Type;
    std::wstring wsName;
    std::wstring wsVersion;
    DWORD dwProcessId;
    std::wstring wsExecutablePath;
    SYSTEMTIME ConnectTime;
    SYSTEMTIME LastActivity;
    BOOL bAuthenticated;
    std::wstring wsUserName;
    DWORD dwPermissions;
    std::vector<std::wstring> SubscribedEvents;
};

// Communication channel
struct WC_COMM_CHANNEL {
    std::wstring wsChannelId;
    WC_COMM_TYPE Type;
    std::wstring wsName;
    std::wstring wsAddress;
    DWORD dwPort;
    HANDLE hHandle;
    BOOL bActive;
    BOOL bSecure;
    std::vector<std::wstring> ConnectedClients;
    DWORD dwMaxClients;
    DWORD dwCurrentClients;
    SYSTEMTIME CreateTime;
    DWORD dwMessagesReceived;
    DWORD dwMessagesSent;
};

// Communication configuration
struct WC_COMM_CONFIG {
    BOOL bEnableNamedPipes;
    std::wstring wsNamedPipeName;
    DWORD dwNamedPipeInstances;
    DWORD dwNamedPipeTimeout;
    
    BOOL bEnableSharedMemory;
    std::wstring wsSharedMemoryName;
    DWORD dwSharedMemorySize;
    
    BOOL bEnableTcpSocket;
    std::wstring wsTcpAddress;
    DWORD dwTcpPort;
    DWORD dwTcpMaxConnections;
    
    BOOL bEnableHttpRest;
    std::wstring wsHttpAddress;
    DWORD dwHttpPort;
    BOOL bHttpsEnabled;
    std::wstring wsHttpsCertPath;
    
    BOOL bEnableWebSocket;
    DWORD dwWebSocketPort;
    
    BOOL bEnableAuthentication;
    BOOL bEnableEncryption;
    DWORD dwMaxMessageSize;
    DWORD dwMessageTimeout;
    DWORD dwHeartbeatInterval;
    DWORD dwClientTimeout;
    
    std::vector<std::wstring> AllowedClients;
    std::vector<std::wstring> BlockedClients;
};

// Communication statistics
struct WC_COMM_STATISTICS {
    DWORD dwTotalConnections;
    DWORD dwActiveConnections;
    DWORD dwTotalMessages;
    DWORD dwMessagesPerSecond;
    DWORD dwAverageResponseTime;
    DWORD dwFailedConnections;
    DWORD dwFailedMessages;
    LARGE_INTEGER liTotalBytesReceived;
    LARGE_INTEGER liBytesPerSecond;
    SYSTEMTIME LastActivity;
    std::map<WC_CLIENT_TYPE, DWORD> ClientsByType;
    std::map<WC_MESSAGE_TYPE, DWORD> MessagesByType;
};

// Message handler callback
typedef std::function<WC_COMM_MESSAGE(const WC_COMM_MESSAGE&)> MessageHandler;

// Event callback
typedef std::function<void(const std::wstring&, const WC_COMM_MESSAGE&)> EventCallback;

class CommunicationService {
public:
    CommunicationService();
    ~CommunicationService();

    // Service lifecycle
    BOOL Initialize(Logger* pLogger, SecurityEngine* pSecurityEngine);
    BOOL Start();
    BOOL Stop();
    BOOL Pause();
    BOOL Resume();

    // Channel management
    BOOL CreateChannel(WC_COMM_TYPE type, const std::wstring& wsName, const std::wstring& wsAddress = L"", DWORD dwPort = 0);
    BOOL DestroyChannel(const std::wstring& wsChannelId);
    std::vector<WC_COMM_CHANNEL> GetChannels() const;
    WC_COMM_CHANNEL GetChannel(const std::wstring& wsChannelId) const;

    // Client management
    BOOL AcceptClient(const std::wstring& wsChannelId, const std::wstring& wsClientId);
    BOOL DisconnectClient(const std::wstring& wsClientId);
    std::vector<WC_CLIENT_INFO> GetClients() const;
    WC_CLIENT_INFO GetClient(const std::wstring& wsClientId) const;
    BOOL AuthenticateClient(const std::wstring& wsClientId, const std::wstring& wsCredentials);

    // Message handling
    BOOL SendMessage(const WC_COMM_MESSAGE& message);
    BOOL SendMessageToClient(const std::wstring& wsClientId, const WC_COMM_MESSAGE& message);
    BOOL BroadcastMessage(const WC_COMM_MESSAGE& message);
    BOOL RegisterMessageHandler(const std::wstring& wsCommand, MessageHandler handler);
    BOOL UnregisterMessageHandler(const std::wstring& wsCommand);

    // Event handling
    BOOL PublishEvent(const std::wstring& wsEventName, const WC_COMM_MESSAGE& eventData);
    BOOL SubscribeToEvent(const std::wstring& wsClientId, const std::wstring& wsEventName);
    BOOL UnsubscribeFromEvent(const std::wstring& wsClientId, const std::wstring& wsEventName);
    BOOL RegisterEventCallback(EventCallback callback);

    // Configuration
    BOOL LoadConfiguration();
    BOOL SaveConfiguration();
    const WC_COMM_CONFIG& GetConfiguration() const { return m_config; }
    BOOL SetConfiguration(const WC_COMM_CONFIG& config);

    // Statistics
    const WC_COMM_STATISTICS& GetStatistics() const { return m_statistics; }
    BOOL ResetStatistics();

    // Security operations
    BOOL EnableEncryption(const std::wstring& wsChannelId);
    BOOL DisableEncryption(const std::wstring& wsChannelId);
    BOOL SetClientPermissions(const std::wstring& wsClientId, DWORD dwPermissions);
    BOOL ValidateClientAccess(const std::wstring& wsClientId, const std::wstring& wsCommand);

private:
    // Components
    Logger* m_pLogger;
    SecurityEngine* m_pSecurityEngine;

    // Configuration and state
    WC_COMM_CONFIG m_config;
    WC_COMM_STATISTICS m_statistics;
    std::atomic<bool> m_bRunning;
    std::atomic<bool> m_bPaused;

    // Threading
    std::unique_ptr<std::thread> m_pListenerThread;
    std::unique_ptr<std::thread> m_pProcessorThread;
    std::unique_ptr<std::thread> m_pMaintenanceThread;
    std::mutex m_mtxMessages;
    std::condition_variable m_cvMessages;

    // Communication data
    std::map<std::wstring, WC_COMM_CHANNEL> m_channels;
    std::map<std::wstring, WC_CLIENT_INFO> m_clients;
    std::queue<WC_COMM_MESSAGE> m_messageQueue;
    std::map<std::wstring, MessageHandler> m_messageHandlers;
    std::vector<EventCallback> m_eventCallbacks;

    // Synchronization
    mutable std::mutex m_mtxChannels;
    mutable std::mutex m_mtxClients;
    mutable std::mutex m_mtxConfig;
    mutable std::mutex m_mtxStatistics;
    mutable std::mutex m_mtxHandlers;

    // Worker threads
    void ListenerThreadProc();
    void ProcessorThreadProc();
    void MaintenanceThreadProc();

    // Named pipe operations
    BOOL CreateNamedPipeChannel();
    BOOL HandleNamedPipeConnection(HANDLE hPipe);
    BOOL ProcessNamedPipeMessage(HANDLE hPipe, const std::wstring& wsClientId);

    // TCP socket operations
    BOOL CreateTcpSocketChannel();
    BOOL HandleTcpConnection(SOCKET clientSocket);
    BOOL ProcessTcpMessage(SOCKET clientSocket, const std::wstring& wsClientId);

    // HTTP REST operations
    BOOL CreateHttpRestChannel();
    BOOL HandleHttpRequest(SOCKET clientSocket);
    BOOL ProcessHttpMessage(const std::string& httpRequest, std::string& httpResponse);

    // WebSocket operations
    BOOL CreateWebSocketChannel();
    BOOL HandleWebSocketConnection(SOCKET clientSocket);
    BOOL ProcessWebSocketMessage(SOCKET clientSocket, const std::wstring& wsClientId);

    // Shared memory operations
    BOOL CreateSharedMemoryChannel();
    BOOL ProcessSharedMemoryMessage();

    // Message processing
    BOOL ProcessMessage(const WC_COMM_MESSAGE& message);
    WC_COMM_MESSAGE CreateResponse(const WC_COMM_MESSAGE& request, const std::wstring& wsData = L"", BOOL bSuccess = TRUE);
    BOOL ValidateMessage(const WC_COMM_MESSAGE& message);
    std::wstring SerializeMessage(const WC_COMM_MESSAGE& message);
    WC_COMM_MESSAGE DeserializeMessage(const std::wstring& wsData);

    // Client management helpers
    std::wstring GenerateClientId();
    BOOL RegisterClient(const WC_CLIENT_INFO& clientInfo);
    BOOL UpdateClientActivity(const std::wstring& wsClientId);
    BOOL CleanupInactiveClients();

    // Channel management helpers
    std::wstring GenerateChannelId();
    BOOL ValidateChannelConfig(WC_COMM_TYPE type, const std::wstring& wsAddress, DWORD dwPort);
    BOOL CleanupChannel(const std::wstring& wsChannelId);

    // Security helpers
    BOOL EncryptMessage(WC_COMM_MESSAGE& message);
    BOOL DecryptMessage(WC_COMM_MESSAGE& message);
    BOOL ValidateClientCredentials(const std::wstring& wsCredentials);
    DWORD GetDefaultPermissions(WC_CLIENT_TYPE clientType);

    // Configuration helpers
    BOOL LoadDefaultConfiguration();
    BOOL ValidateConfiguration(const WC_COMM_CONFIG& config);
    std::wstring GetConfigPath();

    // Statistics helpers
    BOOL UpdateStatistics();
    BOOL SaveStatistics();
    BOOL LoadStatistics();

    // Utility functions
    BOOL CreateDirectoryIfNotExists(const std::wstring& wsPath);
    std::wstring GetTempFileName();
    DWORD GetCurrentTimestamp();
    std::wstring FormatTimestamp(const SYSTEMTIME& time);

    // Error handling
    BOOL HandleError(const std::wstring& wsError, DWORD dwErrorCode = GetLastError());
    BOOL LogCommEvent(const std::wstring& wsMessage, DWORD dwEventType = EVENTLOG_INFORMATION_TYPE);

    // Built-in message handlers
    WC_COMM_MESSAGE HandleStatusQuery(const WC_COMM_MESSAGE& request);
    WC_COMM_MESSAGE HandleConfigQuery(const WC_COMM_MESSAGE& request);
    WC_COMM_MESSAGE HandleStatisticsQuery(const WC_COMM_MESSAGE& request);
    WC_COMM_MESSAGE HandleClientList(const WC_COMM_MESSAGE& request);
    WC_COMM_MESSAGE HandleChannelList(const WC_COMM_MESSAGE& request);
    WC_COMM_MESSAGE HandleShutdown(const WC_COMM_MESSAGE& request);
    WC_COMM_MESSAGE HandleHeartbeat(const WC_COMM_MESSAGE& request);

    // Maintenance operations
    BOOL PerformMaintenance();
    BOOL CleanupOldMessages();
    BOOL OptimizeChannels();
    BOOL CheckChannelHealth();
};

// Communication utility functions
namespace CommUtils {
    std::wstring GetCommTypeName(WC_COMM_TYPE type);
    std::wstring GetMessageTypeName(WC_MESSAGE_TYPE type);
    std::wstring GetClientTypeName(WC_CLIENT_TYPE type);
    WC_COMM_TYPE ParseCommType(const std::wstring& wsTypeName);
    WC_MESSAGE_TYPE ParseMessageType(const std::wstring& wsTypeName);
    WC_CLIENT_TYPE ParseClientType(const std::wstring& wsTypeName);
    BOOL IsValidAddress(const std::wstring& wsAddress);
    BOOL IsValidPort(DWORD dwPort);
    std::wstring GenerateMessageId();
    std::wstring GenerateCorrelationId();
    DWORD CalculateMessageChecksum(const WC_COMM_MESSAGE& message);
}

// Message builder helper class
class MessageBuilder {
public:
    MessageBuilder();
    ~MessageBuilder();

    MessageBuilder& SetType(WC_MESSAGE_TYPE type);
    MessageBuilder& SetPriority(WC_MESSAGE_PRIORITY priority);
    MessageBuilder& SetSource(const std::wstring& wsSource);
    MessageBuilder& SetDestination(const std::wstring& wsDestination);
    MessageBuilder& SetCommand(const std::wstring& wsCommand);
    MessageBuilder& SetData(const std::wstring& wsData);
    MessageBuilder& SetTimeout(DWORD dwTimeout);
    MessageBuilder& RequireResponse(BOOL bRequire = TRUE);
    MessageBuilder& SetCorrelationId(const std::wstring& wsCorrelationId);
    MessageBuilder& AddHeader(const std::wstring& wsKey, const std::wstring& wsValue);

    WC_COMM_MESSAGE Build();

private:
    WC_COMM_MESSAGE m_message;
};

// Global communication service instance
extern CommunicationService* g_pCommService;