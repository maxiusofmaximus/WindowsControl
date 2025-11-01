import React, { useState, useEffect } from 'react';
import {
  Box,
  Card,
  CardContent,
  Typography,
  Button,
  Grid,
  LinearProgress,
  Alert,
  List,
  ListItem,
  ListItemIcon,
  ListItemText,
  ListItemSecondaryAction,
  Chip,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  FormControl,
  InputLabel,
  Select,
  MenuItem,
  TextField,
  Divider,
  IconButton,
  Tooltip,
  useTheme,
} from '@mui/material';
import {
  PlayArrow as PlayIcon,
  Stop as StopIcon,
  Refresh as RefreshIcon,
  Search as SearchIcon,
  Security as SecurityIcon,
  Warning as WarningIcon,
  CheckCircle as CheckCircleIcon,
  Error as ErrorIcon,
  Schedule as ScheduleIcon,
  Settings as SettingsIcon,
  History as HistoryIcon,
  Delete as DeleteIcon,
} from '@mui/icons-material';
import { motion } from 'framer-motion';
import { useSecurity } from '../../contexts/SecurityContext';
import { useNotifications } from '../../contexts/NotificationContext';
import { SCAN_TYPES, SCAN_STATUS } from '../../constants';

interface ScanConfig {
  type: 'quick' | 'full' | 'custom' | 'scheduled' | 'real_time';
  targets: string[];
  deepScan: boolean;
  excludeExtensions: string[];
}

const Scan: React.FC = () => {
  const theme = useTheme();
  const { currentScan, scanHistory, startScan, stopScan, refreshScanHistory, isLoading } =
    useSecurity();
  const { showSuccess, showError } = useNotifications();

  const [scanConfigOpen, setScanConfigOpen] = useState(false);
  const [scanConfig, setScanConfig] = useState<ScanConfig>({
    type: SCAN_TYPES.QUICK,
    targets: ['C:\\'],
    deepScan: false,
    excludeExtensions: ['.tmp', '.log'],
  });

  // Handle scan start
  const handleStartScan = async (config?: ScanConfig) => {
    try {
      const finalConfig = config || scanConfig;
      await startScan(finalConfig.type, {
        targets: finalConfig.targets,
        deepScan: finalConfig.deepScan,
        excludeExtensions: finalConfig.excludeExtensions,
      });
      showSuccess('Scan started successfully');
      setScanConfigOpen(false);
    } catch (error: any) {
      showError(`Failed to start scan: ${error.message}`);
    }
  };

  // Handle scan stop
  const handleStopScan = async () => {
    try {
      await stopScan();
      showSuccess('Scan stopped successfully');
    } catch (error: any) {
      showError(`Failed to stop scan: ${error.message}`);
    }
  };

  // Handle refresh history
  const handleRefreshHistory = async () => {
    try {
      await refreshScanHistory();
      showSuccess('Scan history refreshed');
    } catch (error: any) {
      showError(`Failed to refresh history: ${error.message}`);
    }
  };

  // Get scan status color
  const getScanStatusColor = (status: string) => {
    switch (status) {
      case SCAN_STATUS.RUNNING:
        return 'primary';
      case SCAN_STATUS.COMPLETED:
        return 'success';
      case SCAN_STATUS.FAILED:
        return 'error';
      case SCAN_STATUS.CANCELLED:
        return 'warning';
      default:
        return 'default';
    }
  };

  // Get scan status icon
  const getScanStatusIcon = (status: string) => {
    switch (status) {
      case SCAN_STATUS.RUNNING:
        return <SearchIcon color="primary" />;
      case SCAN_STATUS.COMPLETED:
        return <CheckCircleIcon color="success" />;
      case SCAN_STATUS.FAILED:
        return <ErrorIcon color="error" />;
      case SCAN_STATUS.CANCELLED:
        return <WarningIcon color="warning" />;
      default:
        return <SecurityIcon color="action" />;
    }
  };

  // Quick scan presets
  const quickScanPresets = [
    {
      name: 'Quick Scan',
      type: SCAN_TYPES.QUICK,
      description: 'Scan critical system areas',
      duration: '2-5 minutes',
    },
    {
      name: 'Full System Scan',
      type: SCAN_TYPES.FULL,
      description: 'Complete system scan',
      duration: '30-60 minutes',
    },
    {
      name: 'Custom Scan',
      type: SCAN_TYPES.CUSTOM,
      description: 'Configure scan parameters',
      duration: 'Variable',
    },
  ];

  return (
    <Box sx={{ p: 3 }}>
      {/* Header */}
      <Box sx={{ mb: 4, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <Box>
          <Typography variant="h4" fontWeight="bold" gutterBottom>
            Security Scan
          </Typography>
          <Typography variant="body1" color="text.secondary">
            Scan your system for threats and vulnerabilities
          </Typography>
        </Box>
        <Button
          variant="outlined"
          startIcon={<RefreshIcon />}
          onClick={handleRefreshHistory}
          disabled={isLoading}
        >
          Refresh
        </Button>
      </Box>

      {/* Current Scan Status */}
      {currentScan && (
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.1 }}
        >
          <Card sx={{ mb: 3 }}>
            <CardContent>
              <Box
                sx={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  mb: 2,
                }}
              >
                <Typography variant="h6">Current Scan</Typography>
                <Chip
                  label={currentScan.status}
                  color={getScanStatusColor(currentScan.status)}
                  icon={getScanStatusIcon(currentScan.status)}
                />
              </Box>

              <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
                {currentScan.type} - Started: {new Date(currentScan.startTime).toLocaleString()}
              </Typography>

              <Box sx={{ mb: 2 }}>
                <LinearProgress
                  variant="determinate"
                  value={currentScan.progress || 0}
                  sx={{ height: 8, borderRadius: 4 }}
                />
                <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
                  {currentScan.progress || 0}% complete -{' '}
                  {currentScan.currentFile || 'Initializing...'}
                </Typography>
              </Box>

              <Grid container spacing={2}>
                <Grid item xs={6} sm={3}>
                  <Typography variant="body2" color="text.secondary">
                    Files Scanned
                  </Typography>
                  <Typography variant="h6">{currentScan.filesScanned || 0}</Typography>
                </Grid>
                <Grid item xs={6} sm={3}>
                  <Typography variant="body2" color="text.secondary">
                    Threats Found
                  </Typography>
                  <Typography variant="h6" color="error.main">
                    {currentScan.threatsFound || 0}
                  </Typography>
                </Grid>
                <Grid item xs={6} sm={3}>
                  <Typography variant="body2" color="text.secondary">
                    Elapsed Time
                  </Typography>
                  <Typography variant="h6">{currentScan.elapsedTime || '00:00:00'}</Typography>
                </Grid>
                <Grid item xs={6} sm={3}>
                  <Box sx={{ display: 'flex', gap: 1 }}>
                    {currentScan.status === SCAN_STATUS.RUNNING && (
                      <Button
                        variant="contained"
                        color="error"
                        startIcon={<StopIcon />}
                        onClick={handleStopScan}
                        size="small"
                      >
                        Stop
                      </Button>
                    )}
                  </Box>
                </Grid>
              </Grid>
            </CardContent>
          </Card>
        </motion.div>
      )}

      {/* Quick Scan Options */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.2 }}
      >
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Typography variant="h6" gutterBottom>
              Quick Scan Options
            </Typography>
            <Grid container spacing={2}>
              {quickScanPresets.map((preset, index) => (
                <Grid item xs={12} md={4} key={preset.type}>
                  <Card variant="outlined" sx={{ height: '100%' }}>
                    <CardContent>
                      <Typography variant="h6" gutterBottom>
                        {preset.name}
                      </Typography>
                      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
                        {preset.description}
                      </Typography>
                      <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ mb: 2, display: 'block' }}
                      >
                        Estimated time: {preset.duration}
                      </Typography>
                      <Button
                        fullWidth
                        variant={preset.type === SCAN_TYPES.CUSTOM ? 'outlined' : 'contained'}
                        startIcon={<PlayIcon />}
                        onClick={() => {
                          if (preset.type === SCAN_TYPES.CUSTOM) {
                            setScanConfigOpen(true);
                          } else {
                            handleStartScan({ ...scanConfig, type: preset.type });
                          }
                        }}
                        disabled={currentScan?.status === SCAN_STATUS.RUNNING || isLoading}
                      >
                        {preset.type === SCAN_TYPES.CUSTOM ? 'Configure' : 'Start Scan'}
                      </Button>
                    </CardContent>
                  </Card>
                </Grid>
              ))}
            </Grid>
          </CardContent>
        </Card>
      </motion.div>

      {/* Scan History */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.3 }}
      >
        <Card>
          <CardContent>
            <Box
              sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}
            >
              <Typography variant="h6">Scan History</Typography>
              <IconButton onClick={handleRefreshHistory} disabled={isLoading}>
                <RefreshIcon />
              </IconButton>
            </Box>

            {scanHistory && scanHistory.length > 0 ? (
              <List>
                {scanHistory.map((scan, index) => (
                  <React.Fragment key={scan.id}>
                    <ListItem>
                      <ListItemIcon>{getScanStatusIcon(scan.status)}</ListItemIcon>
                      <ListItemText
                        primary={
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                            <Typography variant="subtitle1">{scan.type}</Typography>
                            <Chip
                              label={scan.status}
                              color={getScanStatusColor(scan.status)}
                              size="small"
                            />
                          </Box>
                        }
                        secondary={
                          <Box>
                            <Typography variant="body2" color="text.secondary">
                              Started: {new Date(scan.startTime).toLocaleString()}
                            </Typography>
                            {scan.endTime && (
                              <Typography variant="body2" color="text.secondary">
                                Duration: {scan.duration || 'N/A'}
                              </Typography>
                            )}
                            <Typography variant="body2" color="text.secondary">
                              Files: {scan.filesScanned || 0} | Threats: {scan.threatsFound || 0}
                            </Typography>
                          </Box>
                        }
                      />
                      <ListItemSecondaryAction>
                        <Tooltip title="View Details">
                          <IconButton>
                            <HistoryIcon />
                          </IconButton>
                        </Tooltip>
                        <Tooltip title="Delete">
                          <IconButton>
                            <DeleteIcon />
                          </IconButton>
                        </Tooltip>
                      </ListItemSecondaryAction>
                    </ListItem>
                    {index < scanHistory.length - 1 && <Divider />}
                  </React.Fragment>
                ))}
              </List>
            ) : (
              <Alert severity="info">
                No scan history available. Start your first scan to see results here.
              </Alert>
            )}
          </CardContent>
        </Card>
      </motion.div>

      {/* Custom Scan Configuration Dialog */}
      <Dialog
        open={scanConfigOpen}
        onClose={() => setScanConfigOpen(false)}
        maxWidth="md"
        fullWidth
      >
        <DialogTitle>Custom Scan Configuration</DialogTitle>
        <DialogContent>
          <Grid container spacing={3} sx={{ mt: 1 }}>
            <Grid item xs={12} sm={6}>
              <FormControl fullWidth>
                <InputLabel>Scan Type</InputLabel>
                <Select
                  value={scanConfig.type}
                  label="Scan Type"
                  onChange={e => setScanConfig({ ...scanConfig, type: e.target.value as 'quick' | 'full' | 'custom' | 'scheduled' | 'real_time' })}
                >
                  <MenuItem value={SCAN_TYPES.QUICK}>Quick Scan</MenuItem>
                  <MenuItem value={SCAN_TYPES.FULL}>Full System Scan</MenuItem>
                  <MenuItem value={SCAN_TYPES.CUSTOM}>Custom Scan</MenuItem>
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth
                label="Scan Targets"
                value={scanConfig.targets.join(', ')}
                onChange={e =>
                  setScanConfig({
                    ...scanConfig,
                    targets: e.target.value.split(',').map(t => t.trim()),
                  })
                }
                helperText="Comma-separated paths to scan"
              />
            </Grid>
            <Grid item xs={12}>
              <TextField
                fullWidth
                label="Exclude Extensions"
                value={scanConfig.excludeExtensions.join(', ')}
                onChange={e =>
                  setScanConfig({
                    ...scanConfig,
                    excludeExtensions: e.target.value.split(',').map(t => t.trim()),
                  })
                }
                helperText="File extensions to exclude (e.g., .tmp, .log)"
              />
            </Grid>
          </Grid>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setScanConfigOpen(false)}>Cancel</Button>
          <Button
            variant="contained"
            onClick={() => handleStartScan(scanConfig)}
            disabled={isLoading}
          >
            Start Custom Scan
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default Scan;