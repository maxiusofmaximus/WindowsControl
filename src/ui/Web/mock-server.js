const express = require('express');
const cors = require('cors');
const app = express();
const PORT = 8080;

// Middleware
app.use(cors());
app.use(express.json());

// Mock data
const mockNotifications = [
  {
    id: '1',
    title: 'Threat Detected',
    message: 'Malware detected in Downloads folder',
    type: 'security',
    severity: 'high',
    timestamp: new Date(),
    read: false,
    category: 'security',
    actionRequired: true
  },
  {
    id: '2',
    title: 'System Update Available',
    message: 'Security definitions update available',
    type: 'info',
    severity: 'medium',
    timestamp: new Date(Date.now() - 3600000),
    read: false,
    category: 'update'
  },
  {
    id: '3',
    title: 'Scan Completed',
    message: 'Full system scan completed successfully',
    type: 'success',
    severity: 'low',
    timestamp: new Date(Date.now() - 7200000),
    read: true,
    category: 'scan'
  }
];

const mockNotificationSettings = {
  enableToasts: true,
  enableSounds: true,
  enableDesktop: false,
  criticalOnly: false
};

const mockSecurityStatus = {
  realTimeProtection: true,
  firewall: true,
  webProtection: true,
  emailProtection: true,
  behavioralAnalysis: true,
  autoUpdates: true,
  quarantinedItems: 3,
  pendingUpdates: 1,
  activeIncidents: 0,
  lastScanDate: new Date(Date.now() - 86400000),
  systemHealth: 'good',
  cpuUsage: 15,
  memoryUsage: 45,
  diskUsage: 67
};

const mockThreats = [
  {
    id: 'threat-1',
    name: 'Trojan.Win32.Generic',
    type: 'trojan',
    severity: 'high',
    filePath: 'C:\\Users\\Downloads\\suspicious.exe',
    detectedAt: new Date(),
    status: 'quarantined',
    description: 'Generic trojan detected'
  }
];

const mockMetrics = {
  threatsBlocked: 127,
  threatsDetected: 15,
  filesScanned: 45678,
  quarantinedItems: 3,
  uptime: 86400000,
  lastUpdate: new Date()
};

// API Routes
app.get('/api/notifications', (req, res) => {
  res.json(mockNotifications);
});

app.get('/api/notifications/settings', (req, res) => {
  res.json(mockNotificationSettings);
});

app.get('/api/security/status', (req, res) => {
  res.json(mockSecurityStatus);
});

app.get('/api/security/threats/recent', (req, res) => {
  res.json(mockThreats);
});

app.get('/api/security/metrics', (req, res) => {
  res.json(mockMetrics);
});

// Health check
app.get('/health', (req, res) => {
  res.json({ status: 'OK', timestamp: new Date() });
});

// Start server
app.listen(PORT, () => {
  console.log(`Mock server running on http://localhost:${PORT}`);
  console.log('Available endpoints:');
  console.log('  GET /api/notifications');
  console.log('  GET /api/notifications/settings');
  console.log('  GET /api/security/status');
  console.log('  GET /api/security/threats/recent');
  console.log('  GET /api/security/metrics');
});