import React, { useState, useEffect } from 'react';
import {
  Box,
  Card,
  CardContent,
  Typography,
  Switch,
  FormControlLabel,
  Grid,
  Alert,
  Button,
  Chip,
  LinearProgress,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  ListItemSecondaryAction,
  Divider,
  useTheme,
} from '@mui/material';
import {
  Security as SecurityIcon,
  Shield as ShieldIcon,
  Warning as WarningIcon,
  CheckCircle as CheckCircleIcon,
  Error as ErrorIcon,
  Refresh as RefreshIcon,
  Settings as SettingsIcon,
  Timeline as TimelineIcon,
} from '@mui/icons-material';
import { motion } from 'framer-motion';
import { useSecurity } from '../../contexts/SecurityContext';
import { useNotifications } from '../../contexts/NotificationContext';
import { PROTECTION_MODULES, PROTECTION_STATUS } from '../../constants';

const Protection: React.FC = () => {
  const theme = useTheme();
  const {
    protectionModules,
    systemHealth,
    updateProtectionModule,
    refreshSystemHealth,
    isLoading,
  } = useSecurity();
  const { showSuccess, showError } = useNotifications();

  const [refreshing, setRefreshing] = useState(false);

  // Handle module toggle
  const handleModuleToggle = async (moduleId: string, enabled: boolean) => {
    try {
      await updateProtectionModule(moduleId, enabled);
      showSuccess(`${moduleId} ${enabled ? 'enabled' : 'disabled'} successfully`);
    } catch (error: any) {
      showError(`Failed to ${enabled ? 'enable' : 'disable'} ${moduleId}: ${error.message}`);
    }
  };

  // Handle refresh
  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await refreshSystemHealth();
      showSuccess('System status refreshed');
    } catch (error: any) {
      showError(`Failed to refresh: ${error.message}`);
    } finally {
      setRefreshing(false);
    }
  };

  // Get status color
  const getStatusColor = (status: string) => {
    switch (status) {
      case PROTECTION_STATUS.ENABLED:
        return 'success';
      case PROTECTION_STATUS.UPDATING:
        return 'warning';
      case PROTECTION_STATUS.ERROR:
        return 'error';
      case PROTECTION_STATUS.DISABLED:
        return 'default';
      default:
        return 'default';
    }
  };

  // Get status icon
  const getStatusIcon = (status: string) => {
    switch (status) {
      case PROTECTION_STATUS.ENABLED:
        return <CheckCircleIcon color="success" />;
      case PROTECTION_STATUS.UPDATING:
        return <WarningIcon color="warning" />;
      case PROTECTION_STATUS.ERROR:
        return <ErrorIcon color="error" />;
      case PROTECTION_STATUS.DISABLED:
        return <SecurityIcon color="action" />;
      default:
        return <SecurityIcon color="action" />;
    }
  };

  return (
    <Box sx={{ p: 3 }}>
      {/* Header */}
      <Box sx={{ mb: 4, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <Box>
          <Typography variant="h4" fontWeight="bold" gutterBottom>
            Real-time Protection
          </Typography>
          <Typography variant="body1" color="text.secondary">
            Monitor and control your system's security modules
          </Typography>
        </Box>
        <Button
          variant="outlined"
          startIcon={<RefreshIcon />}
          onClick={handleRefresh}
          disabled={refreshing || isLoading}
        >
          {refreshing ? 'Refreshing...' : 'Refresh'}
        </Button>
      </Box>

      {/* System Health Overview */}
      <Grid container spacing={3} sx={{ mb: 4 }}>
        <Grid item xs={12} md={4}>
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.1 }}
          >
            <Card>
              <CardContent>
                <Box sx={{ display: 'flex', alignItems: 'center', mb: 2 }}>
                  <ShieldIcon color="primary" sx={{ mr: 1 }} />
                  <Typography variant="h6">Overall Status</Typography>
                </Box>
                <Chip
                  label={systemHealth?.status || 'Unknown'}
                  color={getStatusColor(systemHealth?.status || '')}
                  size="medium"
                  sx={{ mb: 2 }}
                />
                <Typography variant="body2" color="text.secondary">
                  Last updated:{' '}
                  {systemHealth?.lastUpdate
                    ? new Date(systemHealth.lastUpdate).toLocaleString()
                    : 'Never'}
                </Typography>
              </CardContent>
            </Card>
          </motion.div>
        </Grid>

        <Grid item xs={12} md={4}>
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.2 }}
          >
            <Card>
              <CardContent>
                <Box sx={{ display: 'flex', alignItems: 'center', mb: 2 }}>
                  <TimelineIcon color="primary" sx={{ mr: 1 }} />
                  <Typography variant="h6">CPU Usage</Typography>
                </Box>
                <Box sx={{ mb: 1 }}>
                  <LinearProgress
                    variant="determinate"
                    value={systemHealth?.performance?.cpuUsage || 0}
                    sx={{ height: 8, borderRadius: 4 }}
                  />
                </Box>
                <Typography variant="body2" color="text.secondary">
                  {systemHealth?.performance?.cpuUsage || 0}% of total capacity
                </Typography>
              </CardContent>
            </Card>
          </motion.div>
        </Grid>

        <Grid item xs={12} md={4}>
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.3 }}
          >
            <Card>
              <CardContent>
                <Box sx={{ display: 'flex', alignItems: 'center', mb: 2 }}>
                  <SettingsIcon color="primary" sx={{ mr: 1 }} />
                  <Typography variant="h6">Memory Usage</Typography>
                </Box>
                <Box sx={{ mb: 1 }}>
                  <LinearProgress
                    variant="determinate"
                    value={systemHealth?.performance?.memoryUsage || 0}
                    sx={{ height: 8, borderRadius: 4 }}
                  />
                </Box>
                <Typography variant="body2" color="text.secondary">
                  {systemHealth?.performance?.memoryUsage || 0}% of available memory
                </Typography>
              </CardContent>
            </Card>
          </motion.div>
        </Grid>
      </Grid>

      {/* Protection Modules */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.4 }}
      >
        <Card>
          <CardContent>
            <Typography variant="h6" gutterBottom>
              Protection Modules
            </Typography>
            <Typography variant="body2" color="text.secondary" sx={{ mb: 3 }}>
              Enable or disable individual protection components
            </Typography>

            {protectionModules && protectionModules.length > 0 ? (
              <List>
                {protectionModules.map((module, index) => (
                  <React.Fragment key={module.id}>
                    <ListItem>
                      <ListItemIcon>{getStatusIcon(module.status)}</ListItemIcon>
                      <ListItemText
                        primary={module.name}
                        secondary={
                          <Box>
                            <Typography variant="body2" color="text.secondary">
                              {module.description}
                            </Typography>
                            <Box sx={{ mt: 1 }}>
                              <Chip
                                label={module.status}
                                color={getStatusColor(module.status)}
                                size="small"
                                sx={{ mr: 1 }}
                              />
                              {module.lastScan && (
                                <Typography variant="caption" color="text.secondary">
                                  Last scan: {new Date(module.lastScan).toLocaleString()}
                                </Typography>
                              )}
                            </Box>
                          </Box>
                        }
                      />
                      <ListItemSecondaryAction>
                        <FormControlLabel
                          control={
                            <Switch
                              checked={module.enabled}
                              onChange={e => handleModuleToggle(module.id, e.target.checked)}
                              disabled={isLoading}
                            />
                          }
                          label=""
                        />
                      </ListItemSecondaryAction>
                    </ListItem>
                    {index < protectionModules.length - 1 && <Divider />}
                  </React.Fragment>
                ))}
              </List>
            ) : (
              <Alert severity="info">
                No protection modules available. Please check your system configuration.
              </Alert>
            )}
          </CardContent>
        </Card>
      </motion.div>

      {/* Quick Actions */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.5 }}
      >
        <Card sx={{ mt: 3 }}>
          <CardContent>
            <Typography variant="h6" gutterBottom>
              Quick Actions
            </Typography>
            <Grid container spacing={2}>
              <Grid item xs={12} sm={6} md={3}>
                <Button
                  fullWidth
                  variant="outlined"
                  startIcon={<SecurityIcon />}
                  onClick={() => handleModuleToggle('realtime', true)}
                  disabled={isLoading}
                >
                  Enable All
                </Button>
              </Grid>
              <Grid item xs={12} sm={6} md={3}>
                <Button
                  fullWidth
                  variant="outlined"
                  startIcon={<WarningIcon />}
                  onClick={() => handleModuleToggle('realtime', false)}
                  disabled={isLoading}
                >
                  Disable All
                </Button>
              </Grid>
              <Grid item xs={12} sm={6} md={3}>
                <Button
                  fullWidth
                  variant="outlined"
                  startIcon={<RefreshIcon />}
                  onClick={handleRefresh}
                  disabled={refreshing || isLoading}
                >
                  Refresh Status
                </Button>
              </Grid>
              <Grid item xs={12} sm={6} md={3}>
                <Button
                  fullWidth
                  variant="outlined"
                  startIcon={<SettingsIcon />}
                  disabled={isLoading}
                >
                  Advanced Settings
                </Button>
              </Grid>
            </Grid>
          </CardContent>
        </Card>
      </motion.div>
    </Box>
  );
};

export default Protection;