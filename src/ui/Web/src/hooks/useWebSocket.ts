import { useState, useEffect, useRef, useCallback } from 'react';
import { io, Socket } from 'socket.io-client';
import { API_CONFIG, WEBSOCKET_EVENTS } from '../constants';

interface UseWebSocketOptions {
  autoConnect?: boolean;
  reconnectAttempts?: number;
  reconnectDelay?: number;
  onConnect?: () => void;
  onDisconnect?: () => void;
  onError?: (error: Error) => void;
}

interface UseWebSocketReturn {
  socket: Socket | null;
  connected: boolean;
  connecting: boolean;
  error: string | null;
  connect: () => void;
  disconnect: () => void;
  emit: (event: string, data?: any) => void;
  on: (event: string, callback: (...args: any[]) => void) => void;
  off: (event: string, callback?: (...args: any[]) => void) => void;
}

/**
 * Hook for managing WebSocket connections
 * @param url - WebSocket URL (optional, uses default from config)
 * @param options - Configuration options
 * @returns WebSocket state and control functions
 */
function useWebSocket(url?: string, options: UseWebSocketOptions = {}): UseWebSocketReturn {
  const {
    autoConnect = true,
    reconnectAttempts = 5,
    reconnectDelay = 1000,
    onConnect,
    onDisconnect,
    onError,
  } = options;

  const [connected, setConnected] = useState(false);
  const [connecting, setConnecting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const socketRef = useRef<Socket | null>(null);
  const reconnectCountRef = useRef(0);
  const reconnectTimeoutRef = useRef<NodeJS.Timeout | null>(null);
  const mountedRef = useRef(true);

  const socketUrl = url || API_CONFIG.WEBSOCKET_URL;

  // Cleanup on unmount
  useEffect(() => {
    return () => {
      mountedRef.current = false;
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
      }
      if (socketRef.current) {
        socketRef.current.disconnect();
      }
    };
  }, []);

  const connect = useCallback(() => {
    if (socketRef.current?.connected || connecting) {
      return;
    }

    setConnecting(true);
    setError(null);

    try {
      const socket = io(socketUrl, {
        transports: ['websocket', 'polling'],
        timeout: API_CONFIG.WEBSOCKET_TIMEOUT,
        reconnection: false, // We handle reconnection manually
      });

      socket.on('connect', () => {
        if (!mountedRef.current) return;

        setConnected(true);
        setConnecting(false);
        setError(null);
        reconnectCountRef.current = 0;

        if (onConnect) {
          onConnect();
        }
      });

      socket.on('disconnect', reason => {
        if (!mountedRef.current) return;

        setConnected(false);
        setConnecting(false);

        if (onDisconnect) {
          onDisconnect();
        }

        // Attempt reconnection if not manually disconnected
        if (reason !== 'io client disconnect' && reconnectCountRef.current < reconnectAttempts) {
          reconnectCountRef.current++;

          if (reconnectTimeoutRef.current) {
            clearTimeout(reconnectTimeoutRef.current);
          }

          reconnectTimeoutRef.current = setTimeout(() => {
            if (mountedRef.current) {
              connect();
            }
          }, reconnectDelay * reconnectCountRef.current);
        }
      });

      socket.on('connect_error', error => {
        if (!mountedRef.current) return;

        setConnecting(false);
        setError(error.message);

        if (onError) {
          onError(error);
        }

        // Attempt reconnection
        if (reconnectCountRef.current < reconnectAttempts) {
          reconnectCountRef.current++;

          if (reconnectTimeoutRef.current) {
            clearTimeout(reconnectTimeoutRef.current);
          }

          reconnectTimeoutRef.current = setTimeout(() => {
            if (mountedRef.current) {
              connect();
            }
          }, reconnectDelay * reconnectCountRef.current);
        }
      });

      socketRef.current = socket;
    } catch (error) {
      setConnecting(false);
      setError(error instanceof Error ? error.message : 'Connection failed');

      if (onError) {
        onError(error instanceof Error ? error : new Error('Connection failed'));
      }
    }
  }, [socketUrl, connecting, reconnectAttempts, reconnectDelay, onConnect, onDisconnect, onError]);

  const disconnect = useCallback(() => {
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current);
    }

    reconnectCountRef.current = reconnectAttempts; // Prevent auto-reconnection

    if (socketRef.current) {
      socketRef.current.disconnect();
      socketRef.current = null;
    }

    setConnected(false);
    setConnecting(false);
    setError(null);
  }, [reconnectAttempts]);

  const emit = useCallback((event: string, data?: any) => {
    if (socketRef.current?.connected) {
      socketRef.current.emit(event, data);
    }
  }, []);

  const on = useCallback((event: string, callback: (...args: any[]) => void) => {
    if (socketRef.current) {
      socketRef.current.on(event, callback);
    }
  }, []);

  const off = useCallback((event: string, callback?: (...args: any[]) => void) => {
    if (socketRef.current) {
      if (callback) {
        socketRef.current.off(event, callback);
      } else {
        socketRef.current.off(event);
      }
    }
  }, []);

  // Auto-connect on mount
  useEffect(() => {
    if (autoConnect) {
      connect();
    }
  }, [autoConnect, connect]);

  return {
    socket: socketRef.current,
    connected,
    connecting,
    error,
    connect,
    disconnect,
    emit,
    on,
    off,
  };
}

/**
 * Hook for listening to specific WebSocket events
 * @param event - Event name to listen to
 * @param callback - Callback function
 * @param socket - Socket instance (optional)
 */
function useWebSocketEvent(
  event: string,
  callback: (...args: any[]) => void,
  socket?: Socket | null
): void {
  useEffect(() => {
    if (socket) {
      socket.on(event, callback);

      return () => {
        socket.off(event, callback);
      };
    }
    return undefined;
  }, [event, callback, socket]);
}

/**
 * Hook for managing security-related WebSocket events
 * @param onThreatDetected - Callback for threat detection
 * @param onScanProgress - Callback for scan progress
 * @param onSystemStatus - Callback for system status updates
 */
function useSecurityWebSocket(
  onThreatDetected?: (threat: any) => void,
  onScanProgress?: (progress: any) => void,
  onSystemStatus?: (status: any) => void
) {
  const { socket, connected, connect, disconnect } = useWebSocket();

  useWebSocketEvent(WEBSOCKET_EVENTS.THREAT_DETECTED, onThreatDetected || (() => {}), socket);
  useWebSocketEvent(WEBSOCKET_EVENTS.SCAN_PROGRESS, onScanProgress || (() => {}), socket);
  useWebSocketEvent(WEBSOCKET_EVENTS.SYSTEM_STATUS, onSystemStatus || (() => {}), socket);

  return {
    socket,
    connected,
    connect,
    disconnect,
  };
}

export default useWebSocket;
export { useWebSocketEvent, useSecurityWebSocket };
export type { UseWebSocketOptions, UseWebSocketReturn };