import axios, { AxiosInstance, AxiosRequestConfig, AxiosResponse, AxiosError } from 'axios';

// API Configuration
const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:8080/api';
const API_TIMEOUT = 30000; // 30 seconds

// Create axios instance
const api: AxiosInstance = axios.create({
  baseURL: API_BASE_URL,
  timeout: API_TIMEOUT,
  headers: {
    'Content-Type': 'application/json',
  },
});

// Request interceptor
api.interceptors.request.use(
  (config) => {
    // Add auth token if available
    const token = localStorage.getItem('authToken');
    if (token && config.headers) {
      config.headers.Authorization = `Bearer ${token}`;
    }

    // Add request timestamp
    if (config.headers) {
      config.headers['X-Request-Time'] = new Date().toISOString();
    }

    console.log(`[API Request] ${config.method?.toUpperCase()} ${config.url}`, {
      params: config.params,
      data: config.data,
    });

    return config;
  },
  (error: AxiosError) => {
    console.error('[API Request Error]', error);
    return Promise.reject(error);
  }
);

// Response interceptor
api.interceptors.response.use(
  (response: AxiosResponse) => {
    console.log(`[API Response] ${response.status} ${response.config.url}`, {
      data: response.data,
    });
    return response;
  },
  (error: AxiosError) => {
    console.error('[API Response Error]', {
      status: error.response?.status,
      statusText: error.response?.statusText,
      url: error.config?.url,
      data: error.response?.data,
    });

    // Handle specific error cases
    if (error.response?.status === 401) {
      // Unauthorized - clear token and redirect to login
      localStorage.removeItem('auth_token');
      localStorage.removeItem('refresh_token');
      window.location.href = '/login';
    } else if (error.response?.status === 403) {
      // Forbidden - show access denied message
      console.warn('Access denied to resource');
    } else if (error.response && error.response.status >= 500) {
      // Server error - show generic error message
      console.error('Server error occurred');
    }

    return Promise.reject(error);
  }
);

// API Methods
export const apiClient = {
  // Generic methods
  get: <T = any>(url: string, config?: AxiosRequestConfig): Promise<AxiosResponse<T>> =>
    api.get(url, config),

  post: <T = any>(
    url: string,
    data?: any,
    config?: AxiosRequestConfig
  ): Promise<AxiosResponse<T>> => api.post(url, data, config),

  put: <T = any>(url: string, data?: any, config?: AxiosRequestConfig): Promise<AxiosResponse<T>> =>
    api.put(url, data, config),

  patch: <T = any>(
    url: string,
    data?: any,
    config?: AxiosRequestConfig
  ): Promise<AxiosResponse<T>> => api.patch(url, data, config),

  delete: <T = any>(url: string, config?: AxiosRequestConfig): Promise<AxiosResponse<T>> =>
    api.delete(url, config),

  // Authentication
  auth: {
    login: (username: string, password: string, rememberMe?: boolean) =>
      api.post('/auth/login', { username, password, rememberMe }),

    logout: () => api.post('/auth/logout'),

    refresh: (refreshToken: string) => api.post('/auth/refresh', { refreshToken }),

    me: () => api.get('/auth/me'),
  },

  // System Status
  system: {
    getStatus: () => api.get('/system/status'),

    getMetrics: () => api.get('/system/metrics'),

    getPerformance: (timeRange?: string) =>
      api.get('/system/performance', { params: { timeRange } }),
  },

  // Security
  security: {
    getMetrics: () => api.get('/security/metrics'),

    startScan: (type: 'quick' | 'full' | 'custom', options?: any) =>
      api.post('/security/scan/start', { type, options }),

    stopScan: () => api.post('/security/scan/stop'),

    getScanProgress: () => api.get('/security/scan/progress'),

    getThreats: (page?: number, limit?: number, filter?: any) =>
      api.get('/security/threats', { params: { page, limit, ...filter } }),

    quarantineThreat: (threatId: string) => api.post(`/security/threats/${threatId}/quarantine`),

    removeThreat: (threatId: string) => api.delete(`/security/threats/${threatId}`),

    allowThreat: (threatId: string) => api.post(`/security/threats/${threatId}/allow`),
  },

  // Protection Modules
  protection: {
    getModules: () => api.get('/protection/modules'),

    updateModule: (moduleId: string, enabled: boolean, settings?: any) =>
      api.put(`/protection/modules/${moduleId}`, { enabled, settings }),

    getSettings: (moduleId: string) => api.get(`/protection/modules/${moduleId}/settings`),
  },

  // Firewall
  firewall: {
    getRules: () => api.get('/firewall/rules'),

    addRule: (rule: any) => api.post('/firewall/rules', rule),

    updateRule: (ruleId: string, rule: any) => api.put(`/firewall/rules/${ruleId}`, rule),

    deleteRule: (ruleId: string) => api.delete(`/firewall/rules/${ruleId}`),

    getProfiles: () => api.get('/firewall/profiles'),

    updateProfile: (profileId: string, settings: any) =>
      api.put(`/firewall/profiles/${profileId}`, settings),
  },

  // Quarantine
  quarantine: {
    getItems: (page?: number, limit?: number) =>
      api.get('/quarantine/items', { params: { page, limit } }),

    restoreItem: (itemId: string) => api.post(`/quarantine/items/${itemId}/restore`),

    deleteItem: (itemId: string) => api.delete(`/quarantine/items/${itemId}`),

    getItemDetails: (itemId: string) => api.get(`/quarantine/items/${itemId}`),
  },

  // Updates
  updates: {
    check: () => api.post('/updates/check'),

    getAvailable: () => api.get('/updates/available'),

    install: (updateIds: string[]) => api.post('/updates/install', { updateIds }),

    getHistory: () => api.get('/updates/history'),
  },

  // Reports
  reports: {
    getSummary: (timeRange: string) => api.get('/reports/summary', { params: { timeRange } }),

    getDetailed: (type: string, timeRange: string) =>
      api.get('/reports/detailed', { params: { type, timeRange } }),

    export: (type: string, format: string, timeRange: string) =>
      api.get('/reports/export', {
        params: { type, format, timeRange },
        responseType: 'blob',
      }),
  },

  // Settings
  settings: {
    get: () => api.get('/settings'),

    update: (settings: any) => api.put('/settings', settings),

    reset: () => api.post('/settings/reset'),

    export: () => api.get('/settings/export', { responseType: 'blob' }),

    import: (file: File) => {
      const formData = new FormData();
      formData.append('file', file);
      return api.post('/settings/import', formData, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
    },
  },

  // Notifications
  notifications: {
    get: (page?: number, limit?: number, filter?: any) =>
      api.get('/notifications', { params: { page, limit, ...filter } }),

    markAsRead: (notificationId: string) => api.put(`/notifications/${notificationId}/read`),

    delete: (notificationId: string) => api.delete(`/notifications/${notificationId}`),

    clearAll: () => api.delete('/notifications'),

    getSettings: () => api.get('/notifications/settings'),

    updateSettings: (settings: any) => api.put('/notifications/settings', settings),
  },

  // Threat Hunting
  threatHunting: {
    getQueries: () => api.get('/threat-hunting/queries'),

    executeQuery: (query: any) => api.post('/threat-hunting/execute', query),

    getResults: (queryId: string) => api.get(`/threat-hunting/results/${queryId}`),

    saveQuery: (query: any) => api.post('/threat-hunting/queries', query),
  },

  // Incident Response
  incidents: {
    get: (page?: number, limit?: number, filter?: any) =>
      api.get('/incidents', { params: { page, limit, ...filter } }),

    getById: (incidentId: string) => api.get(`/incidents/${incidentId}`),

    create: (incident: any) => api.post('/incidents', incident),

    update: (incidentId: string, incident: any) => api.put(`/incidents/${incidentId}`, incident),

    addNote: (incidentId: string, note: string) =>
      api.post(`/incidents/${incidentId}/notes`, { note }),

    changeStatus: (incidentId: string, status: string) =>
      api.put(`/incidents/${incidentId}/status`, { status }),
  },

  // Monitoring
  monitoring: {
    getMetrics: (timeRange?: string) => api.get('/monitoring/metrics', { params: { timeRange } }),

    getAlerts: () => api.get('/monitoring/alerts'),

    acknowledgeAlert: (alertId: string) => api.post(`/monitoring/alerts/${alertId}/acknowledge`),

    getDashboard: () => api.get('/monitoring/dashboard'),
  },
};

// Utility functions
export const handleApiError = (error: AxiosError): string => {
  if (error.response?.data && typeof error.response.data === 'object') {
    const data = error.response.data as any;
    return data.message || data.error || 'An unexpected error occurred';
  }

  if (error.message) {
    return error.message;
  }

  return 'Network error occurred';
};

export const isNetworkError = (error: AxiosError): boolean => {
  return !error.response && error.code === 'NETWORK_ERROR';
};

export const isTimeoutError = (error: AxiosError): boolean => {
  return error.code === 'ECONNABORTED';
};

export default api;