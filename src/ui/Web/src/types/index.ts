import { ScanType } from '../constants';

// User and Authentication Types
export interface User {
  id: string;
  username: string;
  email: string;
  role: UserRole;
  permissions: Permission[];
  lastLogin: Date;
  isActive: boolean;
  profile: UserProfile;
}

export interface UserProfile {
  firstName: string;
  lastName: string;
  avatar?: string;
  phone?: string;
  department?: string;
  preferences: UserPreferences;
}

export interface UserPreferences {
  theme: 'light' | 'dark' | 'auto';
  language: string;
  notifications: NotificationPreferences;
  dashboard: DashboardPreferences;
}

export interface NotificationPreferences {
  email: boolean;
  desktop: boolean;
  sound: boolean;
  threats: boolean;
  updates: boolean;
  system: boolean;
}

export interface DashboardPreferences {
  layout: 'grid' | 'list';
  refreshInterval: number;
  showMetrics: boolean;
  showCharts: boolean;
}

export type UserRole = 'admin' | 'operator' | 'viewer';

export type Permission =
  | 'system:read'
  | 'system:write'
  | 'security:read'
  | 'security:write'
  | 'firewall:read'
  | 'firewall:write'
  | 'quarantine:read'
  | 'quarantine:write'
  | 'reports:read'
  | 'reports:write'
  | 'settings:read'
  | 'settings:write'
  | 'users:read'
  | 'users:write';

// Security Types
export interface ThreatInfo {
  id: string;
  name: string;
  type: ThreatType;
  severity: ThreatSeverity;
  status: ThreatStatus;
  detectedAt: Date;
  path: string;
  size: number;
  hash: string;
  description: string;
  actions: ThreatAction[];
}

// System Types
export interface SystemStatus {
  overall: SystemHealth;
  protection: ProtectionStatus;
  performance: PerformanceMetrics;
  lastUpdate: Date;
  uptime: number;
}

export interface ProtectionStatus {
  realTime: ModuleStatus;
  firewall: ModuleStatus;
  webProtection: ModuleStatus;
  emailProtection: ModuleStatus;
  behaviorAnalysis: ModuleStatus;
}

export interface ModuleStatus {
  enabled: boolean;
  status: 'active' | 'inactive' | 'error' | 'updating';
  lastUpdate: Date;
  version: string;
}

export interface ProtectionModule {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  status: 'active' | 'inactive' | 'error' | 'updating';
  version: string;
  lastUpdate: Date;
  category: 'realtime' | 'firewall' | 'web' | 'email' | 'behavior' | 'other';
  settings?: Record<string, any>;
}

export interface PerformanceMetrics {
  cpu: number;
  memory: number;
  disk: number;
  network: number;
}

// Scan Types
export interface ScanProgress {
  id: string;
  type: ScanType;
  status: ScanStatus;
  progress: number;
  startTime: Date;
  estimatedEndTime?: Date;
  scannedFiles: number;
  totalFiles: number;
  threatsFound: number;
  currentFile: string;
}

export interface ScanSummary {
  totalFiles: number;
  cleanFiles: number;
  infectedFiles: number;
  suspiciousFiles: number;
  quarantinedFiles: number;
  removedFiles: number;
}

// Firewall Types
export interface FirewallRule {
  id: string;
  name: string;
  enabled: boolean;
  action: FirewallAction;
  direction: FirewallDirection;
  protocol: FirewallProtocol;
  sourceIP: string;
  sourcePort: string;
  destinationIP: string;
  destinationPort: string;
  application?: string;
  description: string;
  priority: number;
  createdAt: Date;
  modifiedAt: Date;
}

export type FirewallAction = 'allow' | 'block' | 'ask';

export type FirewallDirection = 'inbound' | 'outbound' | 'both';

export type FirewallProtocol = 'tcp' | 'udp' | 'icmp' | 'any';

export interface FirewallProfile {
  id: string;
  name: string;
  active: boolean;
  rules: FirewallRule[];
  settings: FirewallSettings;
}

export interface FirewallSettings {
  defaultInboundAction: FirewallAction;
  defaultOutboundAction: FirewallAction;
  enableLogging: boolean;
  enableNotifications: boolean;
  blockSuspiciousConnections: boolean;
}

export interface NetworkActivity {
  id: string;
  timestamp: Date;
  sourceIp: string;
  sourcePort: number;
  destinationIp: string;
  destinationPort: number;
  protocol: FirewallProtocol;
  direction: FirewallDirection;
  action: FirewallAction;
  bytes: number;
  packets: number;
  duration: number;
  processName?: string;
  processId?: number;
  ruleName?: string;
}

export interface FirewallStatus {
  enabled: boolean;
  profiles: {
    domain: boolean;
    private: boolean;
    public: boolean;
  };
  activeConnections: number;
  blockedConnections: number;
  allowedConnections: number;
  lastUpdate: Date;
}

// Security Types
export interface Threat {
  id: string;
  name: string;
  type: ThreatType;
  severity: ThreatSeverity;
  status: ThreatStatus;
  description: string;
  filePath?: string;
  detectedAt: Date;
  lastSeen: Date;
  source: string;
  actions: ThreatAction[];
}

export type ThreatType = 'virus' | 'malware' | 'trojan' | 'rootkit' | 'spyware' | 'adware' | 'suspicious';
export type ThreatSeverity = 'low' | 'medium' | 'high' | 'critical';
export type ThreatStatus = 'active' | 'quarantined' | 'removed' | 'allowed' | 'pending';
export type ThreatAction = 'quarantine' | 'remove' | 'allow' | 'ignore' | 'scan';

export interface ScanResult {
  id: string;
  type: ScanType;
  status: ScanStatus;
  startTime: Date;
  endTime?: Date;
  duration?: number;
  filesScanned: number;
  threatsFound: number;
  threats: Threat[];
  progress: number;
}

export type ScanStatus = 'pending' | 'running' | 'completed' | 'cancelled' | 'failed';

export interface ScanProgress {
  scanId: string;
  progress: number;
  currentFile: string;
  filesScanned: number;
  totalFiles: number;
  threatsFound: number;
  estimatedTimeRemaining?: number;
}

export interface SystemHealth {
  overall: HealthStatus;
  components: {
    antivirus: HealthStatus;
    firewall: HealthStatus;
    updates: HealthStatus;
    realTimeProtection: HealthStatus;
  };
  lastCheck: Date;
  issues: HealthIssue[];
}

export type HealthStatus = 'good' | 'warning' | 'critical' | 'unknown';

export interface HealthIssue {
  id: string;
  component: string;
  severity: 'low' | 'medium' | 'high';
  description: string;
  recommendation: string;
  detectedAt: Date;
}

export interface QuarantineItem {
  id: string;
  threatId: string;
  fileName: string;
  originalPath: string;
  quarantinedAt: Date;
  size: number;
  threatType: ThreatType;
  severity: ThreatSeverity;
  canRestore: boolean;
}

// Notification Types
export interface Notification {
  id: string;
  type: NotificationType;
  severity: NotificationSeverity;
  title: string;
  message: string;
  timestamp: Date;
  read: boolean;
  actions?: NotificationAction[];
  metadata?: Record<string, any>;
}

export type NotificationType =
  | 'threat'
  | 'scan'
  | 'update'
  | 'system'
  | 'firewall'
  | 'quarantine'
  | 'incident';

export type NotificationSeverity = 'info' | 'warning' | 'error' | 'success';

export interface NotificationAction {
  id: string;
  label: string;
  action: string;
  primary?: boolean;
}

// Update Types
export interface UpdateInfo {
  id: string;
  type: UpdateType;
  name: string;
  version: string;
  description: string;
  size: number;
  releaseDate: Date;
  status: UpdateStatus;
  priority: UpdatePriority;
  changelog: string[];
}

export type UpdateType = 'definitions' | 'engine' | 'application' | 'security';

export type UpdateStatus = 'available' | 'downloading' | 'installing' | 'installed' | 'failed';

export type UpdatePriority = 'low' | 'medium' | 'high' | 'critical';

// Report Types
export interface Report {
  id: string;
  type: ReportType;
  name: string;
  description: string;
  period: ReportPeriod;
  format: ReportFormat;
  data: ReportData;
  generatedAt: Date;
  size: number;
}

export type ReportType =
  | 'security'
  | 'threats'
  | 'performance'
  | 'firewall'
  | 'quarantine'
  | 'incidents'
  | 'compliance';

export type ReportPeriod = 'daily' | 'weekly' | 'monthly' | 'quarterly' | 'yearly' | 'custom';

export type ReportFormat = 'pdf' | 'html' | 'csv' | 'json' | 'xml';

export interface ReportData {
  summary: Record<string, any>;
  metrics: Record<string, number>;
  charts: ChartData[];
  tables: TableData[];
}

export interface ChartData {
  type: 'line' | 'bar' | 'pie' | 'area';
  title: string;
  data: any[];
  options?: Record<string, any>;
}

export interface TableData {
  title: string;
  headers: string[];
  rows: any[][];
}

// Incident Types
export interface SecurityIncident {
  id: string;
  title: string;
  description: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  type: IncidentType;
  source: string;
  assignee?: string;
  createdAt: Date;
  updatedAt: Date;
  resolvedAt?: Date;
  timeline: IncidentEvent[];
  artifacts: IncidentArtifact[];
  tags: string[];
}

export type IncidentSeverity = 'low' | 'medium' | 'high' | 'critical';

export type IncidentStatus = 'open' | 'investigating' | 'resolved' | 'closed' | 'false_positive';

export type IncidentType =
  | 'malware'
  | 'intrusion'
  | 'data_breach'
  | 'phishing'
  | 'ddos'
  | 'insider_threat'
  | 'policy_violation'
  | 'other';

export interface IncidentEvent {
  id: string;
  timestamp: Date;
  type: 'created' | 'updated' | 'assigned' | 'resolved' | 'comment';
  description: string;
  user: string;
  metadata?: Record<string, any>;
}

export interface IncidentArtifact {
  id: string;
  type: 'file' | 'log' | 'screenshot' | 'network_capture' | 'memory_dump';
  name: string;
  path: string;
  size: number;
  hash: string;
  uploadedAt: Date;
  uploadedBy: string;
}

// API Types
export interface ApiResponse<T = any> {
  success: boolean;
  data?: T;
  error?: ApiError;
  message?: string;
  timestamp: Date;
}

export interface ApiError {
  code: string;
  message: string;
  details?: Record<string, any>;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export interface ApiRequestOptions {
  timeout?: number;
  retries?: number;
  cache?: boolean;
}

// WebSocket Types
export interface WebSocketMessage {
  type: string;
  payload: any;
  timestamp: Date;
  id?: string;
}

export interface WebSocketEvent {
  event: string;
  data: any;
}

// Common Types
export interface SelectOption {
  value: string | number;
  label: string;
  disabled?: boolean;
  group?: string;
}

export interface TableColumn {
  id: string;
  label: string;
  sortable?: boolean;
  filterable?: boolean;
  width?: number | string;
  align?: 'left' | 'center' | 'right';
  format?: (value: any) => string;
}

export interface FilterOption {
  field: string;
  operator: 'eq' | 'ne' | 'gt' | 'gte' | 'lt' | 'lte' | 'contains' | 'startsWith' | 'endsWith';
  value: any;
}

export interface SortOption {
  field: string;
  direction: 'asc' | 'desc';
}

// Form Types
export interface FormField {
  name: string;
  type:
    | 'text'
    | 'email'
    | 'password'
    | 'number'
    | 'select'
    | 'checkbox'
    | 'radio'
    | 'textarea'
    | 'file';
  label: string;
  placeholder?: string;
  required?: boolean;
  disabled?: boolean;
  options?: SelectOption[];
  validation?: ValidationRule[];
}

export interface ValidationRule {
  type: 'required' | 'email' | 'minLength' | 'maxLength' | 'pattern' | 'custom';
  value?: any;
  message: string;
}

export interface FormData {
  [key: string]: any;
}

export interface FormErrors {
  [key: string]: string;
}

// Authentication Types
export interface LoginCredentials {
  email: string;
  password: string;
  rememberMe?: boolean;
}

export interface RegisterData {
  username: string;
  email: string;
  password: string;
  confirmPassword: string;
  firstName: string;
  lastName: string;
  department?: string;
}

export interface AuthResponse {
  user: User;
  token: string;
  refreshToken: string;
  expiresIn: number;
}