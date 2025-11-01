import React, { useEffect, useState } from 'react';
import {
  Box,
  Grid,
  Card,
  CardContent,
  Typography,
  LinearProgress,
  Chip,
  Button,
  IconButton,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  ListItemSecondaryAction,
  useTheme,
  alpha,
  Skeleton,
} from '@mui/material';
import {
  Security as SecurityIcon,
  Shield as ShieldIcon,
  Warning as WarningIcon,
  CheckCircle as CheckCircleIcon,
  Error as ErrorIcon,
  Refresh as RefreshIcon,
  TrendingUp as TrendingUpIcon,
  TrendingDown as TrendingDownIcon,
  Computer as ComputerIcon,
  NetworkCheck as NetworkIcon,
  Storage as StorageIcon,
  Memory as MemoryIcon,
  Speed as SpeedIcon,
  Timeline as TimelineIcon,
  PlayArrow as PlayArrowIcon,
  Stop as StopIcon,
} from '@mui/icons-material';
import { motion } from 'framer-motion';
import {
  LineChart,
  Line,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
} from 'recharts';
import { formatDistanceToNow } from 'date-fns';

// Hooks
import { useSecurity } from '../../hooks/useSecurity';
import { useNotifications } from '../../hooks/useNotifications';

// Components
import SystemStatusIndicator from '../../components/SystemStatus/SystemStatusIndicator';

const Dashboard: React.FC = () => {
  const theme = useTheme();
  const {
    systemStatus,
    securityMetrics,
    scanProgress,
    isLoading,
    startScan,
    stopScan,
    refreshSystemStatus,
  } = useSecurity();
  const { notifications } = useNotifications();

  const [performanceData, setPerformanceData] = useState<any[]>([]);
  const [threatData, setThreatData] = useState<any[]>([]);

  useEffect(() => {
    // Generate mock performance data
    const generatePerformanceData = () => {
      const data = [];
      const now = new Date();
      for (let i = 23; i >= 0; i--) {
        const time = new Date(now.getTime() - i * 60 * 60 * 1000);
        data.push({
          time: time.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }),
          cpu: Math.random() * 100,
          memory: Math.random() * 100,
          network: Math.random() * 100,
        });
      }
      return data;
    };

    // Generate mock threat data
    const generateThreatData = () => [
      { name: 'Malware', value: 45, color: theme.palette.error.main },
      { name: 'Phishing', value: 30, color: theme.palette.warning.main },
      { name: 'Suspicious', value: 20, color: theme.palette.info.main },
      { name: 'Clean', value: 5, color: theme.palette.success.main },
    ];

    setPerformanceData(generatePerformanceData());
    setThreatData(generateThreatData());
  }, [theme]);

  const recentActivities = notifications
    .filter(n => n.type === 'security')
    .slice(0, 5)
    .map(n => ({
      id: n.id,
      title: n.title,
      message: n.message,
      timestamp: n.timestamp,
      severity: n.severity,
      type: 'security',
    }));

  const getActivityIcon = (severity: string) => {
    switch (severity) {
      case 'error':
        return <ErrorIcon fontSize="small" color="error" />;
      case 'warning':
        return <WarningIcon fontSize="small" color="warning" />;
      case 'success':
        return <CheckCircleIcon fontSize="small" color="success" />;
      default:
        return <SecurityIcon fontSize="small" color="info" />;
    }
  };

  const MetricCard: React.FC<{
    title: string;
    value: string | number;
    subtitle?: string;
    icon: React.ReactNode;
    color: string;
    trend?: 'up' | 'down' | 'stable';
    trendValue?: string;
    loading?: boolean;
  }> = ({ title, value, subtitle, icon, color, trend, trendValue, loading = false }) => (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3 }}
    >
      <Card
        sx={{
          height: '100%',
          background: `linear-gradient(135deg, ${alpha(color, 0.1)} 0%, ${alpha(color, 0.05)} 100%)`,
          border: `1px solid ${alpha(color, 0.2)}`,
          '&:hover': {
            transform: 'translateY(-2px)',
            boxShadow: theme.shadows[4],
          },
          transition: 'all 0.2s ease-in-out',
        }}
      >
        <CardContent>
          <Box
            sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 2 }}
          >
            <Box sx={{ color }}>{icon}</Box>
            {trend && trendValue && (
              <Box sx={{ display: 'flex', alignItems: 'center' }}>
                {trend === 'up' ? (
                  <TrendingUpIcon fontSize="small" color="success" />
                ) : trend === 'down' ? (
                  <TrendingDownIcon fontSize="small" color="error" />
                ) : null}
                <Typography variant="caption" sx={{ ml: 0.5 }}>
                  {trendValue}
                </Typography>
              </Box>
            )}
          </Box>

          {loading ? (
            <>
              <Skeleton variant="text" width="60%" height={32} />
              <Skeleton variant="text" width="40%" height={20} />
            </>
          ) : (
            <>
              <Typography variant="h4" fontWeight="bold" color={color}>
                {value}
              </Typography>
              <Typography variant="body2" color="text.secondary">
                {title}
              </Typography>
              {subtitle && (
                <Typography variant="caption" color="text.secondary">
                  {subtitle}
                </Typography>
              )}
            </>
          )}
        </CardContent>
      </Card>
    </motion.div>
  );

  return (
    <Box sx={{ p: 3 }}>
      {/* Header */}
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box>
          <Typography variant="h4" fontWeight="bold" gutterBottom>
            Security Dashboard
          </Typography>
          <Typography variant="body1" color="text.secondary">
            Monitor your system's security status and performance
          </Typography>
        </Box>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Button
            variant="outlined"
            startIcon={<RefreshIcon />}
            onClick={refreshSystemStatus}
            disabled={isLoading}
          >
            Refresh
          </Button>
          {scanProgress?.isScanning ? (
            <Button variant="contained" color="error" startIcon={<StopIcon />} onClick={stopScan}>
              Stop Scan
            </Button>
          ) : (
            <Button
              variant="contained"
              startIcon={<PlayArrowIcon />}
              onClick={() => startScan('quick')}
              disabled={isLoading}
            >
              Quick Scan
            </Button>
          )}
        </Box>
      </Box>

      {/* Metrics Cards */}
      <Grid container spacing={3} sx={{ mb: 3 }}>
        <Grid item xs={12} sm={6} md={3}>
          <MetricCard
            title="Threats Detected"
            value={securityMetrics?.threatsDetected || 0}
            subtitle="Last 24 hours"
            icon={<SecurityIcon />}
            color={theme.palette.error.main}
            trend="down"
            trendValue="-12%"
            loading={isLoading}
          />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <MetricCard
            title="Files Scanned"
            value={securityMetrics?.filesScanned?.toLocaleString() || '0'}
            subtitle="Total scanned"
            icon={<ShieldIcon />}
            color={theme.palette.success.main}
            trend="up"
            trendValue="+5.2K"
            loading={isLoading}
          />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <MetricCard
            title="Quarantined Items"
            value={systemStatus?.quarantinedItems || 0}
            subtitle="Isolated threats"
            icon={<WarningIcon />}
            color={theme.palette.warning.main}
            loading={isLoading}
          />
        </Grid>
        <Grid item xs={12} sm={6} md={3}>
          <MetricCard
            title="System Health"
            value={systemStatus?.systemHealth?.toUpperCase() || 'UNKNOWN'}
            subtitle="Overall status"
            icon={<CheckCircleIcon />}
            color={
              systemStatus?.systemHealth === 'excellent'
                ? theme.palette.success.main
                : systemStatus?.systemHealth === 'good'
                  ? theme.palette.info.main
                  : systemStatus?.systemHealth === 'warning'
                    ? theme.palette.warning.main
                    : theme.palette.error.main
            }
            loading={isLoading}
          />
        </Grid>
      </Grid>

      {/* Scan Progress */}
      {scanProgress?.isScanning && (
        <motion.div
          initial={{ opacity: 0, height: 0 }}
          animate={{ opacity: 1, height: 'auto' }}
          exit={{ opacity: 0, height: 0 }}
        >
          <Card sx={{ mb: 3 }}>
            <CardContent>
              <Box
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  mb: 2,
                }}
              >
                <Typography variant="h6" fontWeight="bold">
                  Scanning in Progress
                </Typography>
                <Chip label={`${scanProgress.progress}%`} color="primary" variant="outlined" />
              </Box>
              <LinearProgress
                variant="determinate"
                value={scanProgress.progress}
                sx={{ mb: 2, height: 8, borderRadius: 4 }}
              />
              <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                <Typography variant="body2" color="text.secondary">
                  {scanProgress.currentFile}
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  {scanProgress.filesScanned} / {scanProgress.totalFiles} files
                </Typography>
              </Box>
            </CardContent>
          </Card>
        </motion.div>
      )}

      <Grid container spacing={3}>
        {/* System Performance Chart */}
        <Grid item xs={12} lg={8}>
          <Card sx={{ height: 400 }}>
            <CardContent>
              <Box
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  mb: 2,
                }}
              >
                <Typography variant="h6" fontWeight="bold">
                  System Performance
                </Typography>
                <Box sx={{ display: 'flex', gap: 1 }}>
                  <Chip label="CPU" size="small" color="primary" />
                  <Chip label="Memory" size="small" color="secondary" />
                  <Chip label="Network" size="small" color="info" />
                </Box>
              </Box>
              <ResponsiveContainer width="100%" height={300}>
                <LineChart data={performanceData}>
                  <CartesianGrid strokeDasharray="3 3" />
                  <XAxis dataKey="time" />
                  <YAxis />
                  <Tooltip />
                  <Line
                    type="monotone"
                    dataKey="cpu"
                    stroke={theme.palette.primary.main}
                    strokeWidth={2}
                    dot={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="memory"
                    stroke={theme.palette.secondary.main}
                    strokeWidth={2}
                    dot={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="network"
                    stroke={theme.palette.info.main}
                    strokeWidth={2}
                    dot={false}
                  />
                </LineChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>
        </Grid>

        {/* Threat Distribution */}
        <Grid item xs={12} lg={4}>
          <Card sx={{ height: 400 }}>
            <CardContent>
              <Typography variant="h6" fontWeight="bold" sx={{ mb: 2 }}>
                Threat Distribution
              </Typography>
              <ResponsiveContainer width="100%" height={250}>
                <PieChart>
                  <Pie
                    data={threatData}
                    cx="50%"
                    cy="50%"
                    innerRadius={60}
                    outerRadius={100}
                    paddingAngle={5}
                    dataKey="value"
                  >
                    {threatData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip />
                </PieChart>
              </ResponsiveContainer>
              <Box sx={{ mt: 2 }}>
                {threatData.map((item, index) => (
                  <Box key={index} sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                    <Box
                      sx={{
                        width: 12,
                        height: 12,
                        borderRadius: '50%',
                        backgroundColor: item.color,
                        mr: 1,
                      }}
                    />
                    <Typography variant="body2" sx={{ flex: 1 }}>
                      {item.name}
                    </Typography>
                    <Typography variant="body2" fontWeight="bold">
                      {item.value}%
                    </Typography>
                  </Box>
                ))}
              </Box>
            </CardContent>
          </Card>
        </Grid>

        {/* Recent Security Activities */}
        <Grid item xs={12} lg={6}>
          <Card sx={{ height: 400 }}>
            <CardContent>
              <Typography variant="h6" fontWeight="bold" sx={{ mb: 2 }}>
                Recent Security Activities
              </Typography>
              {recentActivities.length === 0 ? (
                <Box
                  sx={{
                    display: 'flex',
                    flexDirection: 'column',
                    alignItems: 'center',
                    justifyContent: 'center',
                    height: 200,
                    textAlign: 'center',
                  }}
                >
                  <SecurityIcon sx={{ fontSize: 48, color: theme.palette.grey[400], mb: 1 }} />
                  <Typography variant="body1" color="text.secondary">
                    No recent security activities
                  </Typography>
                </Box>
              ) : (
                <List sx={{ maxHeight: 300, overflow: 'auto' }}>
                  {recentActivities.map((activity, index) => (
                    <motion.div
                      key={activity.id}
                      initial={{ opacity: 0, x: -20 }}
                      animate={{ opacity: 1, x: 0 }}
                      transition={{ duration: 0.2, delay: index * 0.1 }}
                    >
                      <ListItem
                        sx={{
                          borderRadius: 1,
                          mb: 1,
                          backgroundColor: alpha(theme.palette.background.paper, 0.5),
                          '&:hover': {
                            backgroundColor: alpha(theme.palette.action.hover, 0.1),
                          },
                        }}
                      >
                        <ListItemIcon sx={{ minWidth: 40 }}>
                          {getActivityIcon(activity.severity)}
                        </ListItemIcon>
                        <ListItemText
                          primary={activity.title}
                          secondary={
                            <Box>
                              <Typography variant="body2" color="text.secondary">
                                {activity.message}
                              </Typography>
                              <Typography variant="caption" color="text.secondary">
                                {formatDistanceToNow(new Date(activity.timestamp), {
                                  addSuffix: true,
                                })}
                              </Typography>
                            </Box>
                          }
                        />
                      </ListItem>
                    </motion.div>
                  ))}
                </List>
              )}
            </CardContent>
          </Card>
        </Grid>

        {/* System Status */}
        <Grid item xs={12} lg={6}>
          <Card sx={{ height: 400 }}>
            <CardContent>
              <Typography variant="h6" fontWeight="bold" sx={{ mb: 2 }}>
                System Status
              </Typography>
              <SystemStatusIndicator />
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Box>
  );
};

export default Dashboard;