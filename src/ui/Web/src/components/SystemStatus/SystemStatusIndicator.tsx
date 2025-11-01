import React from 'react';
import { Box, Typography, Chip, LinearProgress, Tooltip, useTheme } from '@mui/material';
import {
  Security as SecurityIcon,
  CheckCircle as CheckCircleIcon,
  Warning as WarningIcon,
  Error as ErrorIcon,
  Info as InfoIcon,
} from '@mui/icons-material';
import { motion } from 'framer-motion';

// Hooks
import { useSecurity } from '../../hooks/useSecurity';

interface SystemStatusIndicatorProps {
  collapsed?: boolean;
}

const SystemStatusIndicator: React.FC<SystemStatusIndicatorProps> = ({ collapsed = false }) => {
  const theme = useTheme();
  const { systemStatus, isLoading } = useSecurity();

  if (isLoading || !systemStatus) {
    return (
      <Box sx={{ p: 1 }}>
        <LinearProgress />
        {!collapsed && (
          <Typography variant="caption" color="text.secondary" sx={{ mt: 1, display: 'block' }}>
            Loading system status...
          </Typography>
        )}
      </Box>
    );
  }

  const getStatusColor = (health: string) => {
    switch (health) {
      case 'excellent':
        return theme.palette.success.main;
      case 'good':
        return theme.palette.info.main;
      case 'warning':
        return theme.palette.warning.main;
      case 'critical':
        return theme.palette.error.main;
      default:
        return theme.palette.grey[500];
    }
  };

  const getStatusIcon = (health: string) => {
    switch (health) {
      case 'excellent':
        return <CheckCircleIcon fontSize="small" />;
      case 'good':
        return <InfoIcon fontSize="small" />;
      case 'warning':
        return <WarningIcon fontSize="small" />;
      case 'critical':
        return <ErrorIcon fontSize="small" />;
      default:
        return <SecurityIcon fontSize="small" />;
    }
  };

  const getStatusText = (health: string) => {
    switch (health) {
      case 'excellent':
        return 'Excellent';
      case 'good':
        return 'Good';
      case 'warning':
        return 'Warning';
      case 'critical':
        return 'Critical';
      default:
        return 'Unknown';
    }
  };

  const statusColor = getStatusColor(systemStatus.systemHealth);
  const statusIcon = getStatusIcon(systemStatus.systemHealth);
  const statusText = getStatusText(systemStatus.systemHealth);

  if (collapsed) {
    return (
      <Tooltip title={`System Health: ${statusText}`} placement="right" arrow>
        <Box
          sx={{
            display: 'flex',
            justifyContent: 'center',
            alignItems: 'center',
            p: 1,
          }}
        >
          <motion.div
            animate={{
              scale: systemStatus.systemHealth === 'critical' ? [1, 1.1, 1] : 1,
            }}
            transition={{
              duration: 1,
              repeat: systemStatus.systemHealth === 'critical' ? Infinity : 0,
            }}
          >
            <Box
              sx={{
                color: statusColor,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              {statusIcon}
            </Box>
          </motion.div>
        </Box>
      </Tooltip>
    );
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3 }}
    >
      <Box
        sx={{
          p: 2,
          borderRadius: 2,
          backgroundColor: theme.palette.background.paper,
          border: `1px solid ${theme.palette.divider}`,
        }}
      >
        {/* System Health Header */}
        <Box sx={{ display: 'flex', alignItems: 'center', mb: 2 }}>
          <Box sx={{ color: statusColor, mr: 1 }}>{statusIcon}</Box>
          <Typography variant="subtitle2" fontWeight="bold">
            System Health
          </Typography>
        </Box>

        {/* Status Chip */}
        <Chip
          label={statusText}
          size="small"
          sx={{
            backgroundColor: statusColor,
            color: 'white',
            fontWeight: 'bold',
            mb: 2,
            width: '100%',
          }}
        />

        {/* Protection Modules */}
        <Box sx={{ mb: 2 }}>
          <Typography variant="caption" color="text.secondary" sx={{ mb: 1, display: 'block' }}>
            Protection Status
          </Typography>

          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <Typography variant="caption">Real-time</Typography>
              <Box
                sx={{
                  width: 8,
                  height: 8,
                  borderRadius: '50%',
                  backgroundColor: systemStatus.realTimeProtection
                    ? theme.palette.success.main
                    : theme.palette.error.main,
                }}
              />
            </Box>

            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <Typography variant="caption">Firewall</Typography>
              <Box
                sx={{
                  width: 8,
                  height: 8,
                  borderRadius: '50%',
                  backgroundColor: systemStatus.firewall
                    ? theme.palette.success.main
                    : theme.palette.error.main,
                }}
              />
            </Box>

            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <Typography variant="caption">Web Protection</Typography>
              <Box
                sx={{
                  width: 8,
                  height: 8,
                  borderRadius: '50%',
                  backgroundColor: systemStatus.webProtection
                    ? theme.palette.success.main
                    : theme.palette.error.main,
                }}
              />
            </Box>
          </Box>
        </Box>

        {/* Resource Usage */}
        <Box>
          <Typography variant="caption" color="text.secondary" sx={{ mb: 1, display: 'block' }}>
            Resource Usage
          </Typography>

          <Box sx={{ mb: 1 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
              <Typography variant="caption">CPU</Typography>
              <Typography variant="caption">{systemStatus.cpuUsage}%</Typography>
            </Box>
            <LinearProgress
              variant="determinate"
              value={systemStatus.cpuUsage}
              sx={{
                height: 4,
                borderRadius: 2,
                backgroundColor: theme.palette.grey[200],
                '& .MuiLinearProgress-bar': {
                  backgroundColor:
                    systemStatus.cpuUsage > 80
                      ? theme.palette.error.main
                      : systemStatus.cpuUsage > 60
                        ? theme.palette.warning.main
                        : theme.palette.success.main,
                },
              }}
            />
          </Box>

          <Box sx={{ mb: 1 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
              <Typography variant="caption">Memory</Typography>
              <Typography variant="caption">{systemStatus.memoryUsage}%</Typography>
            </Box>
            <LinearProgress
              variant="determinate"
              value={systemStatus.memoryUsage}
              sx={{
                height: 4,
                borderRadius: 2,
                backgroundColor: theme.palette.grey[200],
                '& .MuiLinearProgress-bar': {
                  backgroundColor:
                    systemStatus.memoryUsage > 80
                      ? theme.palette.error.main
                      : systemStatus.memoryUsage > 60
                        ? theme.palette.warning.main
                        : theme.palette.success.main,
                },
              }}
            />
          </Box>
        </Box>

        {/* Quick Stats */}
        {(systemStatus.quarantinedItems > 0 ||
          systemStatus.pendingUpdates > 0 ||
          systemStatus.activeIncidents > 0) && (
          <Box sx={{ mt: 2, pt: 2, borderTop: `1px solid ${theme.palette.divider}` }}>
            <Typography variant="caption" color="text.secondary" sx={{ mb: 1, display: 'block' }}>
              Alerts
            </Typography>

            {systemStatus.quarantinedItems > 0 && (
              <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                <Typography variant="caption">Quarantined</Typography>
                <Chip
                  label={systemStatus.quarantinedItems}
                  size="small"
                  color="warning"
                  sx={{ height: 16, fontSize: '0.6rem' }}
                />
              </Box>
            )}

            {systemStatus.pendingUpdates > 0 && (
              <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                <Typography variant="caption">Updates</Typography>
                <Chip
                  label={systemStatus.pendingUpdates}
                  size="small"
                  color="info"
                  sx={{ height: 16, fontSize: '0.6rem' }}
                />
              </Box>
            )}

            {systemStatus.activeIncidents > 0 && (
              <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                <Typography variant="caption">Incidents</Typography>
                <Chip
                  label={systemStatus.activeIncidents}
                  size="small"
                  color="error"
                  sx={{ height: 16, fontSize: '0.6rem' }}
                />
              </Box>
            )}
          </Box>
        )}
      </Box>
    </motion.div>
  );
};

export default SystemStatusIndicator;