// Application Routes
export const ROUTES = {
  // Public routes
  LOGIN: '/login',
  REGISTER: '/register',
  FORGOT_PASSWORD: '/forgot-password',

  // Protected routes
  DASHBOARD: '/',
  PROTECTION: '/protection',
  SCAN: '/scan',
  QUARANTINE: '/quarantine',
  FIREWALL: '/firewall',
  UPDATES: '/updates',
  REPORTS: '/reports',
  SETTINGS: '/settings',
  THREAT_HUNTING: '/threat-hunting',
  INCIDENT_RESPONSE: '/incident-response',
  MONITORING: '/monitoring',

  // Profile routes
  PROFILE: '/profile',
  PREFERENCES: '/preferences',

  // Error routes
  NOT_FOUND: '/404',
  UNAUTHORIZED: '/401',
  SERVER_ERROR: '/500',
} as const;

// API Configuration
export const API_CONFIG = {
  BASE_URL: process.env.REACT_APP_API_URL || 'http://localhost:8080/api',
  WEBSOCKET_URL: process.env.REACT_APP_WS_URL || 'ws://localhost:8080',
  TIMEOUT: 30000,
  WEBSOCKET_TIMEOUT: 20000,
  RETRY_ATTEMPTS: 3,
  RETRY_DELAY: 1000,
} as const;

// API Endpoints
export const API_ENDPOINTS = {
  // Authentication
  AUTH: {
    LOGIN: '/auth/login',
    LOGOUT: '/auth/logout',
    REFRESH: '/auth/refresh',
    REGISTER: '/auth/register',
    FORGOT_PASSWORD: '/auth/forgot-password',
    RESET_PASSWORD: '/auth/reset-password',
    CHANGE_PASSWORD: '/auth/change-password',
    VERIFY_EMAIL: '/auth/verify-email',
    RESEND_VERIFICATION: '/auth/resend-verification',
    PROFILE: '/auth/profile',
  },

  // Dashboard
  DASHBOARD: {
    OVERVIEW: '/dashboard/overview',
    STATS: '/dashboard/stats',
    RECENT_ACTIVITY: '/dashboard/recent-activity',
    SYSTEM_HEALTH: '/dashboard/system-health',
  },

  // Security
  SECURITY: {
    THREATS: '/security/threats',
    SCAN: '/security/scan',
    SCAN_START: '/security/scan/start',
    SCAN_STOP: '/security/scan/stop',
    SCAN_PROGRESS: '/security/scan/progress',
    SCAN_RESULTS: '/security/scan/results',
    SCAN_HISTORY: '/security/scan/history',
    QUARANTINE: '/security/quarantine',
    REAL_TIME_PROTECTION: '/security/protection',
    PROTECTION_MODULES: '/security/protection/modules',
    FIREWALL: '/security/firewall',
    UPDATES: '/security/updates',
    UPDATE_DEFINITIONS: '/security/updates/definitions',
    DEFINITION_STATUS: '/security/definitions/status',
    STATS: '/security/stats',
    EXPORT_REPORT: '/security/reports/export',
    SYSTEM_HEALTH: '/security/system-health',
  },

  // Reports
  REPORTS: {
    SECURITY: '/reports/security',
    PERFORMANCE: '/reports/performance',
    ACTIVITY: '/reports/activity',
    EXPORT: '/reports/export',
  },

  // System
  SYSTEM: {
    HEALTH: '/system/health',
    MONITORING: '/system/monitoring',
    LOGS: '/system/logs',
    SETTINGS: '/system/settings',
  },

  // Threat Hunting
  THREAT_HUNTING: {
    SEARCH: '/threat-hunting/search',
    INDICATORS: '/threat-hunting/indicators',
    RULES: '/threat-hunting/rules',
    ANALYSIS: '/threat-hunting/analysis',
  },

  // Incident Response
  INCIDENT_RESPONSE: {
    INCIDENTS: '/incident-response/incidents',
    PLAYBOOKS: '/incident-response/playbooks',
    TIMELINE: '/incident-response/timeline',
    EVIDENCE: '/incident-response/evidence',
  },

  // Firewall
  FIREWALL: {
    STATUS: '/firewall/status',
    TOGGLE: '/firewall/toggle',
    RULES: '/firewall/rules',
    PROFILES: '/firewall/profiles',
    ACTIVITY: '/firewall/activity',
    BLOCKED: '/firewall/blocked',
    STATS: '/firewall/stats',
    RESET: '/firewall/reset',
    EXPORT: '/firewall/export',
    IMPORT: '/firewall/import',
    TEST_RULE: '/firewall/test-rule',
    SETTINGS: '/firewall/settings',
  },
} as const;

// WebSocket Events
export const WS_EVENTS = {
  // Connection
  CONNECT: 'connect',
  DISCONNECT: 'disconnect',
  ERROR: 'error',

  // Authentication
  AUTHENTICATE: 'authenticate',
  AUTHENTICATED: 'authenticated',

  // Real-time updates
  THREAT_DETECTED: 'threat_detected',
  SCAN_PROGRESS: 'scan_progress',
  SCAN_COMPLETE: 'scan_complete',
  SYSTEM_ALERT: 'system_alert',
  PROTECTION_STATUS: 'protection_status',
  FIREWALL_EVENT: 'firewall_event',
  UPDATE_AVAILABLE: 'update_available',

  // Notifications
  NOTIFICATION: 'notification',
  BROADCAST: 'broadcast',

  // System monitoring
  SYSTEM_STATS: 'system_stats',
  PERFORMANCE_METRICS: 'performance_metrics',
  HEALTH_CHECK: 'health_check',
} as const;

// Application Constants
export const APP_CONFIG = {
  NAME: 'WindowsControl',
  VERSION: '1.0.0',
  DESCRIPTION: 'Advanced Windows Security Suite',
  COMPANY: 'WindowsControl Team',

  // UI Configuration
  DRAWER_WIDTH: 280,
  DRAWER_MINI_WIDTH: 64,
  HEADER_HEIGHT: 64,
  FOOTER_HEIGHT: 48,

  // Pagination
  DEFAULT_PAGE_SIZE: 25,
  PAGE_SIZE_OPTIONS: [10, 25, 50, 100],

  // Timeouts
  NOTIFICATION_TIMEOUT: 5000,
  SESSION_TIMEOUT: 30 * 60 * 1000, // 30 minutes
  TOKEN_REFRESH_INTERVAL: 5 * 60 * 1000, // 5 minutes

  // File upload
  MAX_FILE_SIZE: 10 * 1024 * 1024, // 10MB
  ALLOWED_FILE_TYPES: ['.pdf', '.doc', '.docx', '.txt', '.csv', '.xlsx'],

  // Chart colors
  CHART_COLORS: [
    '#1976d2',
    '#dc004e',
    '#ed6c02',
    '#2e7d32',
    '#9c27b0',
    '#d32f2f',
    '#1565c0',
    '#c62828',
    '#6a1b9a',
    '#00695c',
    '#ef6c00',
    '#5d4037',
  ],
} as const;

// Security Levels
export const SECURITY_LEVELS = {
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
  CRITICAL: 'critical',
} as const;

// Threat Types
export const THREAT_TYPES = {
  VIRUS: 'virus',
  MALWARE: 'malware',
  TROJAN: 'trojan',
  SPYWARE: 'spyware',
  ADWARE: 'adware',
  ROOTKIT: 'rootkit',
  WORM: 'worm',
  RANSOMWARE: 'ransomware',
  PHISHING: 'phishing',
  SUSPICIOUS: 'suspicious',
} as const;

// Threat Severity
export const THREAT_SEVERITY = {
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
  CRITICAL: 'critical',
} as const;

// Threat Status
export const THREAT_STATUS = {
  DETECTED: 'detected',
  QUARANTINED: 'quarantined',
  REMOVED: 'removed',
  ALLOWED: 'allowed',
  PENDING: 'pending',
} as const;

// Scan Types
export const SCAN_TYPES = {
  QUICK: 'quick',
  FULL: 'full',
  CUSTOM: 'custom',
  SCHEDULED: 'scheduled',
  REAL_TIME: 'real_time',
} as const;

// Scan Status
export const SCAN_STATUS = {
  IDLE: 'idle',
  RUNNING: 'running',
  COMPLETED: 'completed',
  FAILED: 'failed',
  CANCELLED: 'cancelled',
  PAUSED: 'paused',
} as const;

// Protection Modules
export const PROTECTION_MODULES = {
  REAL_TIME: 'real_time',
  WEB_PROTECTION: 'web_protection',
  EMAIL_PROTECTION: 'email_protection',
  FIREWALL: 'firewall',
  BEHAVIOR_ANALYSIS: 'behavior_analysis',
  EXPLOIT_PROTECTION: 'exploit_protection',
  RANSOMWARE_PROTECTION: 'ransomware_protection',
  PRIVACY_PROTECTION: 'privacy_protection',
} as const;

// Protection Status
export const PROTECTION_STATUS = {
  ENABLED: 'enabled',
  DISABLED: 'disabled',
  UPDATING: 'updating',
  ERROR: 'error',
} as const;

// Firewall Rules
export const FIREWALL_ACTIONS = {
  ALLOW: 'allow',
  BLOCK: 'block',
  LOG: 'log',
} as const;

export const FIREWALL_DIRECTIONS = {
  INBOUND: 'inbound',
  OUTBOUND: 'outbound',
  BOTH: 'both',
} as const;

// Local Storage Keys
export const STORAGE_KEYS = {
  AUTH_TOKEN: 'windowscontrol_auth_token',
  REFRESH_TOKEN: 'windowscontrol_refresh_token',
  USER_DATA: 'windowscontrol_user_data',
  USER_PREFERENCES: 'windowscontrol_user_preferences',
  THEME_MODE: 'windowscontrol_theme_mode',
  LANGUAGE: 'windowscontrol_language',
  SIDEBAR_STATE: 'windowscontrol_sidebar_state',
  DASHBOARD_LAYOUT: 'windowscontrol_dashboard_layout',
  REMEMBER_ME: 'windowscontrol_remember_me',
} as const;

// Date Formats
export const DATE_FORMATS = {
  DISPLAY: 'MMM dd, yyyy',
  DISPLAY_WITH_TIME: 'MMM dd, yyyy HH:mm',
  ISO: "yyyy-MM-dd'T'HH:mm:ss.SSSxxx",
  TIME_ONLY: 'HH:mm:ss',
  DATE_ONLY: 'yyyy-MM-dd',
} as const;

// Validation Rules
export const VALIDATION = {
  PASSWORD_MIN_LENGTH: 8,
  PASSWORD_MAX_LENGTH: 128,
  USERNAME_MIN_LENGTH: 3,
  USERNAME_MAX_LENGTH: 50,
  EMAIL_MAX_LENGTH: 254,
  NAME_MAX_LENGTH: 100,
  DESCRIPTION_MAX_LENGTH: 500,
} as const;

// Error Messages
export const ERROR_MESSAGES = {
  NETWORK_ERROR: 'Network error. Please check your connection.',
  UNAUTHORIZED: 'You are not authorized to perform this action.',
  FORBIDDEN: 'Access denied.',
  NOT_FOUND: 'The requested resource was not found.',
  SERVER_ERROR: 'Internal server error. Please try again later.',
  VALIDATION_ERROR: 'Please check your input and try again.',
  SESSION_EXPIRED: 'Your session has expired. Please log in again.',
  UNKNOWN_ERROR: 'An unexpected error occurred.',
} as const;

// Success Messages
export const SUCCESS_MESSAGES = {
  LOGIN_SUCCESS: 'Successfully logged in.',
  LOGOUT_SUCCESS: 'Successfully logged out.',
  SAVE_SUCCESS: 'Changes saved successfully.',
  DELETE_SUCCESS: 'Item deleted successfully.',
  UPDATE_SUCCESS: 'Updated successfully.',
  SCAN_STARTED: 'Scan started successfully.',
  SCAN_COMPLETED: 'Scan completed successfully.',
  THREAT_QUARANTINED: 'Threat quarantined successfully.',
  SETTINGS_UPDATED: 'Settings updated successfully.',
} as const;

// Feature Flags
export const FEATURES = {
  DARK_MODE: true,
  NOTIFICATIONS: true,
  REAL_TIME_PROTECTION: true,
  THREAT_HUNTING: true,
  INCIDENT_RESPONSE: true,
  ADVANCED_FIREWALL: true,
  PERFORMANCE_MONITORING: true,
  EXPORT_REPORTS: true,
  MULTI_LANGUAGE: false,
  BETA_FEATURES: false,
} as const;

// WebSocket Events
export const WEBSOCKET_EVENTS = {
  CONNECT: 'connect',
  DISCONNECT: 'disconnect',
  SYSTEM_STATUS: 'system_status',
  THREAT_DETECTED: 'threat_detected',
  SCAN_PROGRESS: 'scan_progress',
  NOTIFICATION: 'notification',
  FIREWALL_EVENT: 'firewall_event',
  INCIDENT_UPDATE: 'incident_update',
  PROTECTION_STATUS: 'protection_status',
  ERROR: 'error',
} as const;

export type RouteKey = keyof typeof ROUTES;
export type SecurityLevel = (typeof SECURITY_LEVELS)[keyof typeof SECURITY_LEVELS];
export type ThreatType = (typeof THREAT_TYPES)[keyof typeof THREAT_TYPES];
export type ScanType = (typeof SCAN_TYPES)[keyof typeof SCAN_TYPES];
export type ProtectionStatus = (typeof PROTECTION_STATUS)[keyof typeof PROTECTION_STATUS];
export type FirewallAction = (typeof FIREWALL_ACTIONS)[keyof typeof FIREWALL_ACTIONS];
export type FirewallDirection = (typeof FIREWALL_DIRECTIONS)[keyof typeof FIREWALL_DIRECTIONS];