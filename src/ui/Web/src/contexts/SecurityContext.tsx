import React, { createContext, useContext, useReducer, useEffect, ReactNode } from 'react';
import axios from 'axios';
import { io, Socket } from 'socket.io-client';

// Types
interface ThreatInfo {
  id: string;
  name: string;
  type: 'virus' | 'malware' | 'trojan' | 'rootkit' | 'adware' | 'spyware' | 'suspicious';
  severity: 'low' | 'medium' | 'high' | 'critical';
  filePath: string;
  detectedAt: Date;
  status: 'detected' | 'quarantined' | 'removed' | 'allowed';
  description?: string;
}

interface SystemStatus {
  realTimeProtection: boolean;
  firewall: boolean;
  webProtection: boolean;
  emailProtection: boolean;
  behavioralAnalysis: boolean;
  autoUpdates: boolean;
  quarantinedItems: number;
  pendingUpdates: number;
  activeIncidents: number;
  lastScanDate?: Date;
  systemHealth: 'excellent' | 'good' | 'warning' | 'critical';
  cpuUsage: number;
  memoryUsage: number;
  diskUsage: number;
}

interface ScanProgress {
  isScanning: boolean;
  scanType: 'quick' | 'full' | 'custom' | 'scheduled' | 'real_time';
  progress: number;
  currentFile?: string;
  filesScanned: number;
  totalFiles: number;
  threatsFound: number;
  startTime?: Date;
  estimatedTimeRemaining?: number;
}

interface SecurityMetrics {
  threatsBlocked: number;
  threatsDetected: number;
  filesScanned: number;
  quarantinedItems: number;
  systemHealth: number;
  protectionModules: {
    realTime: boolean;
    firewall: boolean;
    web: boolean;
    email: boolean;
    behavioral: boolean;
    updates: boolean;
  };
}

interface SecurityState {
  systemStatus: SystemStatus | null;
  scanProgress: ScanProgress;
  recentThreats: ThreatInfo[];
  securityMetrics: SecurityMetrics | null;
  isConnected: boolean;
  isLoading: boolean;
  error: string | null;
}

interface SecurityContextType extends SecurityState {
  isScanning: boolean;
  protectionModules: any[] | null;
  systemHealth: any | null;
  firewallRules: any[] | null;
  firewallStatus: any | null;
  quarantineItems: any[] | null;
  currentScan: any | null;
  scanHistory: any[] | null;
  startScan: (type: 'quick' | 'full' | 'custom' | 'scheduled' | 'real_time', options?: any) => Promise<void>;
  stopScan: () => Promise<void>;
  quarantineThreat: (threatId: string) => Promise<void>;
  removeThreat: (threatId: string) => Promise<void>;
  allowThreat: (threatId: string) => Promise<void>;
  updateProtectionModule: (module: string, enabled: boolean) => Promise<void>;
  updateFirewallRule: (ruleId: string, rule: any) => Promise<void>;
  deleteFirewallRule: (ruleId: string) => Promise<void>;
  addFirewallRule: (rule: any) => Promise<void>;
  toggleFirewall: (enabled: boolean) => Promise<void>;
  refreshFirewallRules: () => Promise<void>;
  refreshSystemHealth: () => Promise<void>;
  refreshSystemStatus: () => Promise<void>;
  deleteQuarantineItem: (itemId: string) => Promise<void>;
  restoreQuarantineItem: (itemId: string) => Promise<void>;
  refreshQuarantine: () => Promise<void>;
  refreshScanHistory: () => Promise<void>;
  clearError: () => void;
}

// Actions
type SecurityAction =
  | { type: 'SET_LOADING'; payload: boolean }
  | { type: 'SET_ERROR'; payload: string }
  | { type: 'CLEAR_ERROR' }
  | { type: 'SET_CONNECTED'; payload: boolean }
  | { type: 'UPDATE_SYSTEM_STATUS'; payload: SystemStatus }
  | { type: 'UPDATE_SCAN_PROGRESS'; payload: Partial<ScanProgress> }
  | { type: 'ADD_THREAT'; payload: ThreatInfo }
  | { type: 'UPDATE_THREAT'; payload: { id: string; updates: Partial<ThreatInfo> } }
  | { type: 'REMOVE_THREAT'; payload: string }
  | { type: 'UPDATE_METRICS'; payload: SecurityMetrics };

// Initial state
const initialState: SecurityState = {
  systemStatus: null,
  scanProgress: {
    isScanning: false,
    scanType: 'quick',
    progress: 0,
    filesScanned: 0,
    totalFiles: 0,
    threatsFound: 0,
  },
  recentThreats: [],
  securityMetrics: null,
  isConnected: false,
  isLoading: true,
  error: null,
};
  
  // Reducer
const securityReducer = (state: SecurityState, action: SecurityAction): SecurityState => {
  switch (action.type) {
    case 'SET_LOADING':
      return { ...state, isLoading: action.payload };
    case 'SET_ERROR':
      return { ...state, error: action.payload, isLoading: false };
    case 'CLEAR_ERROR':
      return { ...state, error: null };
    case 'SET_CONNECTED':
      return { ...state, isConnected: action.payload };
    case 'UPDATE_SYSTEM_STATUS':
      return { ...state, systemStatus: action.payload };
    case 'UPDATE_SCAN_PROGRESS':
      return {
        ...state,
        scanProgress: { ...state.scanProgress, ...action.payload },
      };
    case 'ADD_THREAT':
      return {
        ...state,
        recentThreats: [action.payload, ...state.recentThreats.slice(0, 49)],
      };
    case 'UPDATE_THREAT':
      return {
        ...state,
        recentThreats: state.recentThreats.map(threat =>
          threat.id === action.payload.id ? { ...threat, ...action.payload.updates } : threat
        ),
      };
    case 'REMOVE_THREAT':
      return {
        ...state,
        recentThreats: state.recentThreats.filter(threat => threat.id !== action.payload),
      };
    case 'UPDATE_METRICS':
      return { ...state, securityMetrics: action.payload };
    default:
      return state;
  }
};

// Context
const SecurityContext = createContext<SecurityContextType | undefined>(undefined);

// Provider
interface SecurityProviderProps {
  children: ReactNode;
}

export const SecurityProvider: React.FC<SecurityProviderProps> = ({ children }) => {
  const [state, dispatch] = useReducer(securityReducer, initialState);
  const [socket, setSocket] = React.useState<Socket | null>(null);
  const [protectionModules, setProtectionModules] = React.useState<any[] | null>(null);
  const [systemHealth, setSystemHealth] = React.useState<any | null>(null);
  const [firewallRules, setFirewallRules] = React.useState<any[] | null>(null);
  const [firewallStatus, setFirewallStatus] = React.useState<any | null>(null);
  const [quarantineItems, setQuarantineItems] = React.useState<any[] | null>(null);
  const [currentScan, setCurrentScan] = React.useState<any | null>(null);
  const [scanHistory, setScanHistory] = React.useState<any[] | null>(null);

  // Initialize WebSocket connection
  useEffect(() => {
    const newSocket = io('/security', {
      transports: ['websocket'],
      autoConnect: true,
    });

    newSocket.on('connect', () => {
      dispatch({ type: 'SET_CONNECTED', payload: true });
    });

    newSocket.on('disconnect', () => {
      dispatch({ type: 'SET_CONNECTED', payload: false });
    });

    newSocket.on('system_status_update', (status: SystemStatus) => {
      dispatch({ type: 'UPDATE_SYSTEM_STATUS', payload: status });
    });

    newSocket.on('scan_progress_update', (progress: Partial<ScanProgress>) => {
      dispatch({ type: 'UPDATE_SCAN_PROGRESS', payload: progress });
    });

    newSocket.on('threat_detected', (threat: ThreatInfo) => {
      dispatch({ type: 'ADD_THREAT', payload: threat });
    });

    newSocket.on('threat_updated', (data: { id: string; updates: Partial<ThreatInfo> }) => {
      dispatch({ type: 'UPDATE_THREAT', payload: data });
    });

    newSocket.on('metrics_update', (metrics: SecurityMetrics) => {
      dispatch({ type: 'UPDATE_METRICS', payload: metrics });
    });

    newSocket.on('error', (error: string) => {
      dispatch({ type: 'SET_ERROR', payload: error });
    });

    setSocket(newSocket);

    return () => {
      newSocket.close();
    };
  }, []);

  // Load initial data
  useEffect(() => {
    const loadInitialData = async () => {
      try {
        dispatch({ type: 'SET_LOADING', payload: true });

        const [statusResponse, threatsResponse, metricsResponse] = await Promise.all([
          axios.get('/api/security/status'),
          axios.get('/api/security/threats/recent'),
          axios.get('/api/security/metrics'),
        ]);

        dispatch({ type: 'UPDATE_SYSTEM_STATUS', payload: statusResponse.data });
        dispatch({ type: 'UPDATE_METRICS', payload: metricsResponse.data });

        // Add recent threats
        threatsResponse.data.forEach((threat: ThreatInfo) => {
          dispatch({ type: 'ADD_THREAT', payload: threat });
        });
      } catch (error: any) {
        dispatch({ type: 'SET_ERROR', payload: error.message || 'Failed to load security data' });
      } finally {
        dispatch({ type: 'SET_LOADING', payload: false });
      }
    };

    loadInitialData();
  }, []);

  const startScan = async (type: 'quick' | 'full' | 'custom' | 'scheduled' | 'real_time', options?: any): Promise<void> => {
    try {
      await axios.post('/api/security/scan/start', { type, options });
      dispatch({
        type: 'UPDATE_SCAN_PROGRESS',
        payload: {
          isScanning: true,
          scanType: type,
          progress: 0,
          filesScanned: 0,
          threatsFound: 0,
          startTime: new Date(),
        },
      });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to start scan',
      });
      throw error;
    }
  };

  const stopScan = async (): Promise<void> => {
    try {
      await axios.post('/api/security/scan/stop');
      dispatch({
        type: 'UPDATE_SCAN_PROGRESS',
        payload: {
          isScanning: false,
          progress: 0,
        },
      });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to stop scan',
      });
      throw error;
    }
  };

  const quarantineThreat = async (threatId: string): Promise<void> => {
    try {
      await axios.post(`/api/security/threats/${threatId}/quarantine`);
      dispatch({
        type: 'UPDATE_THREAT',
        payload: {
          id: threatId,
          updates: { status: 'quarantined' },
        },
      });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to quarantine threat',
      });
      throw error;
    }
  };

  const removeThreat = async (threatId: string): Promise<void> => {
    try {
      await axios.post(`/api/security/threats/${threatId}/remove`);
      dispatch({ type: 'REMOVE_THREAT', payload: threatId });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to remove threat',
      });
      throw error;
    }
  };

  const allowThreat = async (threatId: string): Promise<void> => {
    try {
      await axios.post(`/api/security/threats/${threatId}/allow`);
      dispatch({
        type: 'UPDATE_THREAT',
        payload: {
          id: threatId,
          updates: { status: 'allowed' },
        },
      });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to allow threat',
      });
      throw error;
    }
  };

  const updateProtectionModule = async (module: string, enabled: boolean): Promise<void> => {
    try {
      await axios.patch(`/api/security/protection/${module}`, { enabled });
      // The system status will be updated via WebSocket
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to update protection module',
      });
      throw error;
    }
  };

  const refreshSystemStatus = async (): Promise<void> => {
    try {
      const response = await axios.get('/api/security/status');
      dispatch({ type: 'UPDATE_SYSTEM_STATUS', payload: response.data });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to refresh system status',
      });
      throw error;
    }
  };

  const refreshSystemHealth = async (): Promise<void> => {
    try {
      const response = await axios.get('/api/security/health');
      setSystemHealth(response.data);
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to refresh system health',
      });
      throw error;
    }
  };

  const clearError = (): void => {
    dispatch({ type: 'CLEAR_ERROR' });
  };

  // Firewall functions
  const updateFirewallRule = async (ruleId: string, rule: any): Promise<void> => {
    try {
      await axios.put(`/api/firewall/rules/${ruleId}`, rule);
      await refreshFirewallRules();
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to update firewall rule',
      });
      throw error;
    }
  };

  const deleteFirewallRule = async (ruleId: string): Promise<void> => {
    try {
      await axios.delete(`/api/firewall/rules/${ruleId}`);
      await refreshFirewallRules();
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to delete firewall rule',
      });
      throw error;
    }
  };

  const addFirewallRule = async (rule: any): Promise<void> => {
    try {
      await axios.post('/api/firewall/rules', rule);
      await refreshFirewallRules();
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to add firewall rule',
      });
      throw error;
    }
  };

  const toggleFirewall = async (enabled: boolean): Promise<void> => {
    try {
      await axios.patch('/api/firewall/status', { enabled });
      setFirewallStatus({ ...firewallStatus, enabled });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to toggle firewall',
      });
      throw error;
    }
  };

  const refreshFirewallRules = async (): Promise<void> => {
    try {
      const [rulesResponse, statusResponse] = await Promise.all([
        axios.get('/api/firewall/rules'),
        axios.get('/api/firewall/status'),
      ]);
      setFirewallRules(rulesResponse.data);
      setFirewallStatus(statusResponse.data);
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to refresh firewall data',
      });
      throw error;
    }
  };

  // Quarantine functions
  const deleteQuarantineItem = async (itemId: string): Promise<void> => {
    try {
      await axios.delete(`/api/quarantine/${itemId}`);
      await refreshQuarantine();
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to delete quarantine item',
      });
      throw error;
    }
  };

  const restoreQuarantineItem = async (itemId: string): Promise<void> => {
    try {
      await axios.post(`/api/quarantine/${itemId}/restore`);
      await refreshQuarantine();
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to restore quarantine item',
      });
      throw error;
    }
  };

  const refreshQuarantine = async (): Promise<void> => {
    try {
      const response = await axios.get('/api/quarantine');
      setQuarantineItems(response.data);
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to refresh quarantine items',
      });
      throw error;
    }
  };

  const refreshScanHistory = async (): Promise<void> => {
    try {
      const [currentResponse, historyResponse] = await Promise.all([
        axios.get('/api/scan/current'),
        axios.get('/api/scan/history'),
      ]);
      setCurrentScan(currentResponse.data);
      setScanHistory(historyResponse.data);
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to refresh scan history',
      });
      throw error;
    }
  };

  const value: SecurityContextType = {
    ...state,
    isScanning: state.scanProgress.isScanning,
    protectionModules,
    systemHealth,
    firewallRules,
    firewallStatus,
    quarantineItems,
    currentScan,
    scanHistory,
    startScan,
    stopScan,
    quarantineThreat,
    removeThreat,
    allowThreat,
    updateProtectionModule,
    updateFirewallRule,
    deleteFirewallRule,
    addFirewallRule,
    toggleFirewall,
    refreshFirewallRules,
    refreshSystemHealth,
    refreshSystemStatus,
    deleteQuarantineItem,
    restoreQuarantineItem,
    refreshQuarantine,
    refreshScanHistory,
    clearError,
  };

  return <SecurityContext.Provider value={value}>{children}</SecurityContext.Provider>;
};

// Hook
export const useSecurity = (): SecurityContextType => {
  const context = useContext(SecurityContext);
  if (context === undefined) {
    throw new Error('useSecurity must be used within a SecurityProvider');
  }
  return context;
};
