// Application Constants
export const APP_NAME = 'WindowsControl';
export const APP_VERSION = '1.0.0';
export const APP_DESCRIPTION = 'Advanced Windows Security Suite';

// API Configuration
export const API_BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:8080/api';
export const WS_BASE_URL = process.env.REACT_APP_WS_URL || 'ws://localhost:8080/ws';
export const API_TIMEOUT = 30000; // 30 seconds

// Storage Keys
export const STORAGE_KEYS = {
  AUTH_TOKEN: 'auth_token',
  REFRESH_TOKEN: 'refresh_token',
  USER_PREFERENCES: 'user_preferences',
  THEME_MODE: 'theme_mode',
  SIDEBAR_COLLAPSED: 'sidebar_collapsed',
  NOTIFICATION_SETTINGS: 'notification_settings',
  DASHBOARD_LAYOUT: 'dashboard_layout',
} as const;

// Routes
export const ROUTES = {
  LOGIN: '/login',
  DASHBOARD: '/dashboard',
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
} as const;

// Navigation Items
export const NAVIGATION_ITEMS = [
  {
    id: 'dashboard',
    label: 'Dashboard',
    path: ROUTES.DASHBOARD,
    icon: 'Dashboard',
    badge: null,
  },
  {
    id: 'protection',
    label: 'Protection',
    path: ROUTES.PROTECTION,
    icon: 'Security',
    badge: null,
  },
  {
    id: 'scan',
    label: 'Scan',
    path: ROUTES.SCAN,
    icon: 'Search',
    badge: 'scanProgress',
  },
  {
    id: 'quarantine',
    label: 'Quarantine',
    path: ROUTES.QUARANTINE,
    icon: 'Block',
    badge: 'quarantinedItems',
  },
  {
    id: 'firewall',
    label: 'Firewall',
    path: ROUTES.FIREWALL,
    icon: 'Firewall',
    badge: null,
  },
  {
    id: 'updates',
    label: 'Updates',
    path: ROUTES.UPDATES,
    icon: 'SystemUpdate',
    badge: 'pendingUpdates',
  },
  {
    id: 'reports',
    label: 'Reports',
    path: ROUTES.REPORTS,
    icon: 'Assessment',
    badge: null,
  },
  {
    id: 'threat-hunting',
    label: 'Threat Hunting',
    path: ROUTES.THREAT_HUNTING,
    icon: 'Search',
    badge: null,
  },
  {
    id: 'incident-response',
    label: 'Incidents',
    path: ROUTES.INCIDENT_RESPONSE,
    icon: 'Warning',
    badge: 'activeIncidents',
  },
  {
    id: 'monitoring',
    label: 'Monitoring',
    path: ROUTES.MONITORING,
    icon: 'Monitoring',
    badge: null,
  },
  {
    id: 'settings',
    label: 'Settings',
    path: ROUTES.SETTINGS,
    icon: 'Settings',
    badge: null,
  },
] as const;

// Security Status
export const SECURITY_STATUS = {
  EXCELLENT: 'excellent',
  GOOD: 'good',
  WARNING: 'warning',
  CRITICAL: 'critical',
} as const;

// Threat Types
export const THREAT_TYPES = {
  MALWARE: 'malware',
  VIRUS: 'virus',
  TROJAN: 'trojan',
  SPYWARE: 'spyware',
  ADWARE: 'adware',
  ROOTKIT: 'rootkit',
  PHISHING: 'phishing',
  SUSPICIOUS: 'suspicious',
  PUP: 'pup', // Potentially Unwanted Program
} as const;

// Scan Types
export const SCAN_TYPES = {
  QUICK: 'quick',
  FULL: 'full',
  CUSTOM: 'custom',
  SCHEDULED: 'scheduled',
} as const;

// Notification Types
export const NOTIFICATION_TYPES = {
  SECURITY: 'security',
  SYSTEM: 'system',
  UPDATE: 'update',
  SCAN: 'scan',
  FIREWALL: 'firewall',
} as const;

// Notification Severities
export const NOTIFICATION_SEVERITIES = {
  INFO: 'info',
  SUCCESS: 'success',
  WARNING: 'warning',
  ERROR: 'error',
} as const;

// Time Ranges
export const TIME_RANGES = {
  LAST_HOUR: '1h',
  LAST_24_HOURS: '24h',
  LAST_7_DAYS: '7d',
  LAST_30_DAYS: '30d',
  LAST_90_DAYS: '90d',
  LAST_YEAR: '1y',
} as const;

// Chart Colors
export const CHART_COLORS = {
  PRIMARY: '#1976d2',
  SECONDARY: '#dc004e',
  SUCCESS: '#2e7d32',
  WARNING: '#ed6c02',
  ERROR: '#d32f2f',
  INFO: '#0288d1',
  GREY: '#757575',
} as const;

// File Size Limits
export const FILE_SIZE_LIMITS = {
  SETTINGS_IMPORT: 10 * 1024 * 1024, // 10MB
  REPORT_EXPORT: 100 * 1024 * 1024, // 100MB
  LOG_EXPORT: 50 * 1024 * 1024, // 50MB
} as const;

// Pagination
export const PAGINATION = {
  DEFAULT_PAGE_SIZE: 25,
  PAGE_SIZE_OPTIONS: [10, 25, 50, 100],
  MAX_PAGE_SIZE: 1000,
} as const;

// WebSocket Events
export const WS_EVENTS = {
  // Connection
  CONNECT: 'connect',
  DISCONNECT: 'disconnect',
  ERROR: 'error',

  // System
  SYSTEM_STATUS_UPDATE: 'system_status_update',
  PERFORMANCE_UPDATE: 'performance_update',

  // Security
  THREAT_DETECTED: 'threat_detected',
  SCAN_PROGRESS: 'scan_progress',
  SCAN_COMPLETE: 'scan_complete',
  PROTECTION_STATUS_CHANGE: 'protection_status_change',

  // Notifications
  NEW_NOTIFICATION: 'new_notification',
  NOTIFICATION_UPDATE: 'notification_update',

  // Incidents
  NEW_INCIDENT: 'new_incident',
  INCIDENT_UPDATE: 'incident_update',

  // Monitoring
  ALERT_TRIGGERED: 'alert_triggered',
  METRIC_UPDATE: 'metric_update',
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

// Firewall Profiles
export const FIREWALL_PROFILES = {
  DOMAIN: 'domain',
  PRIVATE: 'private',
  PUBLIC: 'public',
} as const;

// Firewall Actions
export const FIREWALL_ACTIONS = {
  ALLOW: 'allow',
  BLOCK: 'block',
  ASK: 'ask',
} as const;

// Incident Statuses
export const INCIDENT_STATUSES = {
  OPEN: 'open',
  IN_PROGRESS: 'in_progress',
  RESOLVED: 'resolved',
  CLOSED: 'closed',
} as const;

// Incident Severities
export const INCIDENT_SEVERITIES = {
  LOW: 'low',
  MEDIUM: 'medium',
  HIGH: 'high',
  CRITICAL: 'critical',
} as const;

// Update Types
export const UPDATE_TYPES = {
  DEFINITIONS: 'definitions',
  ENGINE: 'engine',
  PROGRAM: 'program',
  SECURITY: 'security',
} as const;

// Report Types
export const REPORT_TYPES = {
  SECURITY_SUMMARY: 'security_summary',
  THREAT_ANALYSIS: 'threat_analysis',
  SYSTEM_PERFORMANCE: 'system_performance',
  FIREWALL_ACTIVITY: 'firewall_activity',
  SCAN_HISTORY: 'scan_history',
  INCIDENT_REPORT: 'incident_report',
} as const;

// Export Formats
export const EXPORT_FORMATS = {
  PDF: 'pdf',
  CSV: 'csv',
  JSON: 'json',
  XML: 'xml',
} as const;

// Theme Modes
export const THEME_MODES = {
  LIGHT: 'light',
  DARK: 'dark',
  AUTO: 'auto',
} as const;

// Animation Durations
export const ANIMATION_DURATIONS = {
  FAST: 150,
  NORMAL: 300,
  SLOW: 500,
} as const;

// Breakpoints (Material-UI)
export const BREAKPOINTS = {
  XS: 0,
  SM: 600,
  MD: 900,
  LG: 1200,
  XL: 1536,
} as const;

// Z-Index Layers
export const Z_INDEX = {
  DRAWER: 1200,
  APP_BAR: 1100,
  MODAL: 1300,
  SNACKBAR: 1400,
  TOOLTIP: 1500,
} as const;

// Regular Expressions
export const REGEX = {
  EMAIL: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  IP_ADDRESS:
    /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/,
  MAC_ADDRESS: /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/,
  URL: /^https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_\+.~#?&//=]*)$/,
  STRONG_PASSWORD: /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$/,
} as const;

// Error Messages
export const ERROR_MESSAGES = {
  NETWORK_ERROR: 'Network connection failed. Please check your internet connection.',
  UNAUTHORIZED: 'You are not authorized to access this resource.',
  FORBIDDEN: 'Access to this resource is forbidden.',
  NOT_FOUND: 'The requested resource was not found.',
  SERVER_ERROR: 'An internal server error occurred. Please try again later.',
  TIMEOUT: 'Request timed out. Please try again.',
  VALIDATION_ERROR: 'Please check your input and try again.',
  UNKNOWN_ERROR: 'An unexpected error occurred.',
} as const;

// Success Messages
export const SUCCESS_MESSAGES = {
  LOGIN_SUCCESS: 'Successfully logged in.',
  LOGOUT_SUCCESS: 'Successfully logged out.',
  SETTINGS_SAVED: 'Settings saved successfully.',
  SCAN_STARTED: 'Scan started successfully.',
  SCAN_STOPPED: 'Scan stopped successfully.',
  THREAT_QUARANTINED: 'Threat quarantined successfully.',
  FIREWALL_RULE_ADDED: 'Firewall rule added successfully.',
  UPDATE_INSTALLED: 'Update installed successfully.',
  REPORT_GENERATED: 'Report generated successfully.',
} as const;