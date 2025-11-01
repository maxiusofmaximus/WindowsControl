import React, { useState, useEffect } from 'react';
import {
  Box,
  Card,
  CardContent,
  Typography,
  Button,
  Grid,
  Switch,
  FormControlLabel,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TablePagination,
  Paper,
  Chip,
  IconButton,
  Tooltip,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  FormControl,
  InputLabel,
  Select,
  MenuItem,
  Alert,
  Tabs,
  Tab,
  useTheme,
} from '@mui/material';
import {
  Security as SecurityIcon,
  Add as AddIcon,
  Edit as EditIcon,
  Delete as DeleteIcon,
  Block as BlockIcon,
  CheckCircle as AllowIcon,
  Refresh as RefreshIcon,
  NetworkCheck as NetworkIcon,
  Warning as WarningIcon,
  Info as InfoIcon,
} from '@mui/icons-material';
import { motion } from 'framer-motion';
import { useSecurity } from '../../contexts/SecurityContext';
import { useNotifications } from '../../contexts/NotificationContext';
import { FIREWALL_ACTIONS, FIREWALL_DIRECTIONS } from '../../constants';

interface FirewallRule {
  id: string;
  name: string;
  action: string;
  direction: string;
  protocol: string;
  localPort: string;
  remotePort: string;
  localAddress: string;
  remoteAddress: string;
  enabled: boolean;
  description: string;
}

interface TabPanelProps {
  children?: React.ReactNode;
  index: number;
  value: number;
}

function TabPanel(props: TabPanelProps) {
  const { children, value, index, ...other } = props;
  return (
    <div
      role="tabpanel"
      hidden={value !== index}
      id={`firewall-tabpanel-${index}`}
      aria-labelledby={`firewall-tab-${index}`}
      {...other}
    >
      {value === index && <Box sx={{ p: 3 }}>{children}</Box>}
    </div>
  );
}

const Firewall: React.FC = () => {
  const theme = useTheme();
  const {
    firewallRules,
    firewallStatus,
    updateFirewallRule,
    deleteFirewallRule,
    addFirewallRule,
    toggleFirewall,
    refreshFirewallRules,
    isLoading,
  } = useSecurity();
  const { showSuccess, showError } = useNotifications();

  const [tabValue, setTabValue] = useState(0);
  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(10);
  const [ruleDialog, setRuleDialog] = useState<{
    open: boolean;
    mode: 'add' | 'edit';
    rule?: FirewallRule;
  }>({ open: false, mode: 'add' });
  const [newRule, setNewRule] = useState<Partial<FirewallRule>>({
    name: '',
    action: FIREWALL_ACTIONS.ALLOW,
    direction: FIREWALL_DIRECTIONS.INBOUND,
    protocol: 'TCP',
    localPort: '',
    remotePort: '',
    localAddress: '',
    remoteAddress: '',
    enabled: true,
    description: '',
  });

  // Handle tab change
  const handleTabChange = (event: React.SyntheticEvent, newValue: number) => {
    setTabValue(newValue);
  };

  // Handle page change
  const handleChangePage = (event: unknown, newPage: number) => {
    setPage(newPage);
  };

  // Handle rows per page change
  const handleChangeRowsPerPage = (event: React.ChangeEvent<HTMLInputElement>) => {
    setRowsPerPage(parseInt(event.target.value, 10));
    setPage(0);
  };

  // Handle firewall toggle
  const handleFirewallToggle = async (enabled: boolean) => {
    try {
      await toggleFirewall(enabled);
      showSuccess(`Firewall ${enabled ? 'enabled' : 'disabled'} successfully`);
    } catch (error: any) {
      showError(`Failed to ${enabled ? 'enable' : 'disable'} firewall: ${error.message}`);
    }
  };

  // Handle rule toggle
  const handleRuleToggle = async (ruleId: string, enabled: boolean) => {
    try {
      await updateFirewallRule(ruleId, { enabled });
      showSuccess(`Rule ${enabled ? 'enabled' : 'disabled'} successfully`);
    } catch (error: any) {
      showError(`Failed to update rule: ${error.message}`);
    }
  };

  // Handle rule delete
  const handleRuleDelete = async (ruleId: string) => {
    try {
      await deleteFirewallRule(ruleId);
      showSuccess('Rule deleted successfully');
    } catch (error: any) {
      showError(`Failed to delete rule: ${error.message}`);
    }
  };

  // Handle rule save
  const handleRuleSave = async () => {
    try {
      if (ruleDialog.mode === 'add') {
        await addFirewallRule(newRule as FirewallRule);
        showSuccess('Rule added successfully');
      } else if (ruleDialog.rule) {
        await updateFirewallRule(ruleDialog.rule.id, newRule);
        showSuccess('Rule updated successfully');
      }
      setRuleDialog({ open: false, mode: 'add' });
      setNewRule({
        name: '',
        action: FIREWALL_ACTIONS.ALLOW,
        direction: FIREWALL_DIRECTIONS.INBOUND,
        protocol: 'TCP',
        localPort: '',
        remotePort: '',
        localAddress: '',
        remoteAddress: '',
        enabled: true,
        description: '',
      });
    } catch (error: any) {
      showError(`Failed to save rule: ${error.message}`);
    }
  };

  // Handle refresh
  const handleRefresh = async () => {
    try {
      await refreshFirewallRules();
      showSuccess('Firewall rules refreshed');
    } catch (error: any) {
      showError(`Failed to refresh: ${error.message}`);
    }
  };

  // Open edit dialog
  const openEditDialog = (rule: FirewallRule) => {
    setNewRule(rule);
    setRuleDialog({ open: true, mode: 'edit', rule });
  };

  // Get action color
  const getActionColor = (action: string) => {
    return action === FIREWALL_ACTIONS.ALLOW ? 'success' : 'error';
  };

  // Get action icon
  const getActionIcon = (action: string) => {
    return action === FIREWALL_ACTIONS.ALLOW ? <AllowIcon /> : <BlockIcon />;
  };

  // Paginated rules
  const paginatedRules =
    firewallRules?.slice(page * rowsPerPage, page * rowsPerPage + rowsPerPage) || [];

  return (
    <Box sx={{ p: 3 }}>
      {/* Header */}
      <Box sx={{ mb: 4, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <Box>
          <Typography variant="h4" fontWeight="bold" gutterBottom>
            Firewall
          </Typography>
          <Typography variant="body1" color="text.secondary">
            Manage network security and firewall rules
          </Typography>
        </Box>
        <Button
          variant="outlined"
          startIcon={<RefreshIcon />}
          onClick={handleRefresh}
          disabled={isLoading}
        >
          Refresh
        </Button>
      </Box>

      {/* Firewall Status */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.1 }}
      >
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Grid container spacing={3} alignItems="center">
              <Grid item xs={12} md={6}>
                <Box sx={{ display: 'flex', alignItems: 'center', mb: 2 }}>
                  <SecurityIcon color="primary" sx={{ mr: 2, fontSize: 32 }} />
                  <Box>
                    <Typography variant="h6">Firewall Status</Typography>
                    <Typography variant="body2" color="text.secondary">
                      Control overall firewall protection
                    </Typography>
                  </Box>
                </Box>
                <FormControlLabel
                  control={
                    <Switch
                      checked={firewallStatus?.enabled || false}
                      onChange={e => handleFirewallToggle(e.target.checked)}
                      disabled={isLoading}
                    />
                  }
                  label={firewallStatus?.enabled ? 'Firewall Enabled' : 'Firewall Disabled'}
                />
              </Grid>
              <Grid item xs={12} md={6}>
                <Grid container spacing={2}>
                  <Grid item xs={6}>
                    <Typography variant="body2" color="text.secondary">
                      Active Rules
                    </Typography>
                    <Typography variant="h5" fontWeight="bold">
                      {firewallRules?.filter(rule => rule.enabled).length || 0}
                    </Typography>
                  </Grid>
                  <Grid item xs={6}>
                    <Typography variant="body2" color="text.secondary">
                      Total Rules
                    </Typography>
                    <Typography variant="h5" fontWeight="bold">
                      {firewallRules?.length || 0}
                    </Typography>
                  </Grid>
                </Grid>
              </Grid>
            </Grid>
          </CardContent>
        </Card>
      </motion.div>

      {/* Tabs */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.2 }}
      >
        <Card>
          <Box sx={{ borderBottom: 1, borderColor: 'divider' }}>
            <Tabs value={tabValue} onChange={handleTabChange}>
              <Tab label="Rules" />
              <Tab label="Network Activity" />
              <Tab label="Settings" />
            </Tabs>
          </Box>

          {/* Rules Tab */}
          <TabPanel value={tabValue} index={0}>
            <Box
              sx={{ mb: 3, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}
            >
              <Typography variant="h6">Firewall Rules</Typography>
              <Button
                variant="contained"
                startIcon={<AddIcon />}
                onClick={() => setRuleDialog({ open: true, mode: 'add' })}
              >
                Add Rule
              </Button>
            </Box>

            {firewallRules && firewallRules.length > 0 ? (
              <>
                <TableContainer component={Paper} elevation={0}>
                  <Table>
                    <TableHead>
                      <TableRow>
                        <TableCell>Name</TableCell>
                        <TableCell>Action</TableCell>
                        <TableCell>Direction</TableCell>
                        <TableCell>Protocol</TableCell>
                        <TableCell>Local Port</TableCell>
                        <TableCell>Remote Address</TableCell>
                        <TableCell>Status</TableCell>
                        <TableCell align="center">Actions</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {paginatedRules.map(rule => (
                        <TableRow key={rule.id} hover>
                          <TableCell>
                            <Typography variant="body2" fontWeight="medium">
                              {rule.name}
                            </Typography>
                            {rule.description && (
                              <Typography variant="caption" color="text.secondary">
                                {rule.description}
                              </Typography>
                            )}
                          </TableCell>
                          <TableCell>
                            <Chip
                              label={rule.action}
                              color={getActionColor(rule.action)}
                              icon={getActionIcon(rule.action)}
                              size="small"
                            />
                          </TableCell>
                          <TableCell>{rule.direction}</TableCell>
                          <TableCell>{rule.protocol}</TableCell>
                          <TableCell>{rule.localPort || 'Any'}</TableCell>
                          <TableCell>{rule.remoteAddress || 'Any'}</TableCell>
                          <TableCell>
                            <Switch
                              checked={rule.enabled}
                              onChange={e => handleRuleToggle(rule.id, e.target.checked)}
                              size="small"
                              disabled={isLoading}
                            />
                          </TableCell>
                          <TableCell align="center">
                            <Tooltip title="Edit">
                              <IconButton size="small" onClick={() => openEditDialog(rule)}>
                                <EditIcon />
                              </IconButton>
                            </Tooltip>
                            <Tooltip title="Delete">
                              <IconButton
                                size="small"
                                color="error"
                                onClick={() => handleRuleDelete(rule.id)}
                              >
                                <DeleteIcon />
                              </IconButton>
                            </Tooltip>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </TableContainer>
                <TablePagination
                  rowsPerPageOptions={[5, 10, 25]}
                  component="div"
                  count={firewallRules.length}
                  rowsPerPage={rowsPerPage}
                  page={page}
                  onPageChange={handleChangePage}
                  onRowsPerPageChange={handleChangeRowsPerPage}
                />
              </>
            ) : (
              <Alert severity="info">
                No firewall rules configured. Add your first rule to get started.
              </Alert>
            )}
          </TabPanel>

          {/* Network Activity Tab */}
          <TabPanel value={tabValue} index={1}>
            <Box sx={{ textAlign: 'center', py: 4 }}>
              <NetworkIcon sx={{ fontSize: 64, color: 'text.secondary', mb: 2 }} />
              <Typography variant="h6" color="text.secondary" gutterBottom>
                Network Activity Monitor
              </Typography>
              <Typography variant="body2" color="text.secondary">
                Real-time network activity monitoring will be available in a future update.
              </Typography>
            </Box>
          </TabPanel>

          {/* Settings Tab */}
          <TabPanel value={tabValue} index={2}>
            <Typography variant="h6" gutterBottom>
              Firewall Settings
            </Typography>
            <Grid container spacing={3}>
              <Grid item xs={12} md={6}>
                <Card variant="outlined">
                  <CardContent>
                    <Typography variant="subtitle1" gutterBottom>
                      Default Policies
                    </Typography>
                    <FormControlLabel
                      control={<Switch defaultChecked />}
                      label="Block all inbound connections by default"
                    />
                    <FormControlLabel
                      control={<Switch defaultChecked />}
                      label="Allow all outbound connections by default"
                    />
                    <FormControlLabel control={<Switch />} label="Log blocked connections" />
                  </CardContent>
                </Card>
              </Grid>
              <Grid item xs={12} md={6}>
                <Card variant="outlined">
                  <CardContent>
                    <Typography variant="subtitle1" gutterBottom>
                      Notifications
                    </Typography>
                    <FormControlLabel
                      control={<Switch defaultChecked />}
                      label="Notify when rules are triggered"
                    />
                    <FormControlLabel control={<Switch />} label="Notify on suspicious activity" />
                    <FormControlLabel
                      control={<Switch defaultChecked />}
                      label="Show firewall status in system tray"
                    />
                  </CardContent>
                </Card>
              </Grid>
            </Grid>
          </TabPanel>
        </Card>
      </motion.div>

      {/* Add/Edit Rule Dialog */}
      <Dialog
        open={ruleDialog.open}
        onClose={() => setRuleDialog({ open: false, mode: 'add' })}
        maxWidth="md"
        fullWidth
      >
        <DialogTitle>
          {ruleDialog.mode === 'add' ? 'Add Firewall Rule' : 'Edit Firewall Rule'}
        </DialogTitle>
        <DialogContent>
          <Grid container spacing={3} sx={{ mt: 1 }}>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth
                label="Rule Name"
                value={newRule.name}
                onChange={e => setNewRule({ ...newRule, name: e.target.value })}
                required
              />
            </Grid>
            <Grid item xs={12} sm={6}>
              <FormControl fullWidth>
                <InputLabel>Action</InputLabel>
                <Select
                  value={newRule.action}
                  label="Action"
                  onChange={e => setNewRule({ ...newRule, action: e.target.value })}
                >
                  <MenuItem value={FIREWALL_ACTIONS.ALLOW}>Allow</MenuItem>
                  <MenuItem value={FIREWALL_ACTIONS.BLOCK}>Block</MenuItem>
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12} sm={6}>
              <FormControl fullWidth>
                <InputLabel>Direction</InputLabel>
                <Select
                  value={newRule.direction}
                  label="Direction"
                  onChange={e => setNewRule({ ...newRule, direction: e.target.value })}
                >
                  <MenuItem value={FIREWALL_DIRECTIONS.INBOUND}>Inbound</MenuItem>
                  <MenuItem value={FIREWALL_DIRECTIONS.OUTBOUND}>Outbound</MenuItem>
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12} sm={6}>
              <FormControl fullWidth>
                <InputLabel>Protocol</InputLabel>
                <Select
                  value={newRule.protocol}
                  label="Protocol"
                  onChange={e => setNewRule({ ...newRule, protocol: e.target.value })}
                >
                  <MenuItem value="TCP">TCP</MenuItem>
                  <MenuItem value="UDP">UDP</MenuItem>
                  <MenuItem value="ICMP">ICMP</MenuItem>
                  <MenuItem value="Any">Any</MenuItem>
                </Select>
              </FormControl>
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth
                label="Local Port"
                value={newRule.localPort}
                onChange={e => setNewRule({ ...newRule, localPort: e.target.value })}
                placeholder="e.g., 80, 443, 8000-8080"
              />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth
                label="Remote Port"
                value={newRule.remotePort}
                onChange={e => setNewRule({ ...newRule, remotePort: e.target.value })}
                placeholder="e.g., 80, 443, 8000-8080"
              />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth
                label="Local Address"
                value={newRule.localAddress}
                onChange={e => setNewRule({ ...newRule, localAddress: e.target.value })}
                placeholder="e.g., 192.168.1.100, Any"
              />
            </Grid>
            <Grid item xs={12} sm={6}>
              <TextField
                fullWidth
                label="Remote Address"
                value={newRule.remoteAddress}
                onChange={e => setNewRule({ ...newRule, remoteAddress: e.target.value })}
                placeholder="e.g., 192.168.1.0/24, Any"
              />
            </Grid>
            <Grid item xs={12}>
              <TextField
                fullWidth
                label="Description"
                value={newRule.description}
                onChange={e => setNewRule({ ...newRule, description: e.target.value })}
                multiline
                rows={2}
                placeholder="Optional description for this rule"
              />
            </Grid>
            <Grid item xs={12}>
              <FormControlLabel
                control={
                  <Switch
                    checked={newRule.enabled}
                    onChange={e => setNewRule({ ...newRule, enabled: e.target.checked })}
                  />
                }
                label="Enable this rule"
              />
            </Grid>
          </Grid>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setRuleDialog({ open: false, mode: 'add' })}>Cancel</Button>
          <Button variant="contained" onClick={handleRuleSave}>
            {ruleDialog.mode === 'add' ? 'Add Rule' : 'Update Rule'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default Firewall;