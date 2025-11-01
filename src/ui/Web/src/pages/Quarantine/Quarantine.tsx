import React, { useState, useEffect } from 'react';
import {
  Box,
  Card,
  CardContent,
  Typography,
  Button,
  Grid,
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
  Alert,
  Checkbox,
  FormControlLabel,
  TextField,
  InputAdornment,
  Menu,
  MenuItem,
  useTheme,
} from '@mui/material';
import {
  Delete as DeleteIcon,
  Restore as RestoreIcon,
  Search as SearchIcon,
  FilterList as FilterIcon,
  MoreVert as MoreVertIcon,
  Warning as WarningIcon,
  Security as SecurityIcon,
  Folder as FolderIcon,
  GetApp as DownloadIcon,
  Refresh as RefreshIcon,
  SelectAll as SelectAllIcon,
} from '@mui/icons-material';
import { motion } from 'framer-motion';
import { useSecurity } from '../../contexts/SecurityContext';
import { useNotifications } from '../../contexts/NotificationContext';
import { THREAT_SEVERITY, THREAT_STATUS } from '../../constants';

interface QuarantineItem {
  id: string;
  fileName: string;
  originalPath: string;
  threatType: string;
  severity: string;
  detectionDate: string;
  fileSize: number;
  status: string;
}

const Quarantine: React.FC = () => {
  const theme = useTheme();
  const {
    quarantineItems,
    deleteQuarantineItem,
    restoreQuarantineItem,
    refreshQuarantine,
    isLoading,
  } = useSecurity();
  const { showSuccess, showError } = useNotifications();

  const [page, setPage] = useState(0);
  const [rowsPerPage, setRowsPerPage] = useState(10);
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedItems, setSelectedItems] = useState<string[]>([]);
  const [confirmDialog, setConfirmDialog] = useState<{
    open: boolean;
    action: 'delete' | 'restore' | 'deleteAll';
    items: string[];
  }>({ open: false, action: 'delete', items: [] });
  const [anchorEl, setAnchorEl] = useState<null | HTMLElement>(null);
  const [filterSeverity, setFilterSeverity] = useState<string>('all');

  // Filter and search items
  const filteredItems =
    quarantineItems?.filter(item => {
      const matchesSearch =
        item.fileName.toLowerCase().includes(searchTerm.toLowerCase()) ||
        item.originalPath.toLowerCase().includes(searchTerm.toLowerCase()) ||
        item.threatType.toLowerCase().includes(searchTerm.toLowerCase());
      const matchesSeverity = filterSeverity === 'all' || item.severity === filterSeverity;
      return matchesSearch && matchesSeverity;
    }) || [];

  // Paginated items
  const paginatedItems = filteredItems.slice(page * rowsPerPage, page * rowsPerPage + rowsPerPage);

  // Handle page change
  const handleChangePage = (event: unknown, newPage: number) => {
    setPage(newPage);
  };

  // Handle rows per page change
  const handleChangeRowsPerPage = (event: React.ChangeEvent<HTMLInputElement>) => {
    setRowsPerPage(parseInt(event.target.value, 10));
    setPage(0);
  };

  // Handle item selection
  const handleSelectItem = (itemId: string) => {
    setSelectedItems(prev =>
      prev.includes(itemId) ? prev.filter(id => id !== itemId) : [...prev, itemId]
    );
  };

  // Handle select all
  const handleSelectAll = () => {
    if (selectedItems.length === paginatedItems.length) {
      setSelectedItems([]);
    } else {
      setSelectedItems(paginatedItems.map(item => item.id));
    }
  };

  // Handle delete item
  const handleDeleteItem = async (itemIds: string[]) => {
    try {
      for (const itemId of itemIds) {
        await deleteQuarantineItem(itemId);
      }
      showSuccess(`${itemIds.length} item(s) deleted successfully`);
      setSelectedItems([]);
      setConfirmDialog({ open: false, action: 'delete', items: [] });
    } catch (error: any) {
      showError(`Failed to delete items: ${error.message}`);
    }
  };

  // Handle restore item
  const handleRestoreItem = async (itemIds: string[]) => {
    try {
      for (const itemId of itemIds) {
        await restoreQuarantineItem(itemId);
      }
      showSuccess(`${itemIds.length} item(s) restored successfully`);
      setSelectedItems([]);
      setConfirmDialog({ open: false, action: 'restore', items: [] });
    } catch (error: any) {
      showError(`Failed to restore items: ${error.message}`);
    }
  };

  // Handle refresh
  const handleRefresh = async () => {
    try {
      await refreshQuarantine();
      showSuccess('Quarantine refreshed');
    } catch (error: any) {
      showError(`Failed to refresh: ${error.message}`);
    }
  };

  // Get severity color
  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case THREAT_SEVERITY.CRITICAL:
        return 'error';
      case THREAT_SEVERITY.HIGH:
        return 'warning';
      case THREAT_SEVERITY.MEDIUM:
        return 'info';
      case THREAT_SEVERITY.LOW:
        return 'success';
      default:
        return 'default';
    }
  };

  // Format file size
  const formatFileSize = (bytes: number) => {
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  };

  return (
    <Box sx={{ p: 3 }}>
      {/* Header */}
      <Box sx={{ mb: 4, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <Box>
          <Typography variant="h4" fontWeight="bold" gutterBottom>
            Quarantine
          </Typography>
          <Typography variant="body1" color="text.secondary">
            Manage quarantined files and detected threats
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

      {/* Statistics */}
      <Grid container spacing={3} sx={{ mb: 4 }}>
        <Grid item xs={12} sm={6} md={3}>
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.1 }}
          >
            <Card>
              <CardContent>
                <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                  <SecurityIcon color="primary" sx={{ mr: 1 }} />
                  <Typography variant="h6">Total Items</Typography>
                </Box>
                <Typography variant="h4" fontWeight="bold">
                  {quarantineItems?.length || 0}
                </Typography>
              </CardContent>
            </Card>
          </motion.div>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.2 }}
          >
            <Card>
              <CardContent>
                <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                  <WarningIcon color="error" sx={{ mr: 1 }} />
                  <Typography variant="h6">Critical Threats</Typography>
                </Box>
                <Typography variant="h4" fontWeight="bold" color="error.main">
                  {quarantineItems?.filter(item => item.severity === THREAT_SEVERITY.CRITICAL)
                    .length || 0}
                </Typography>
              </CardContent>
            </Card>
          </motion.div>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.3 }}
          >
            <Card>
              <CardContent>
                <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                  <FolderIcon color="warning" sx={{ mr: 1 }} />
                  <Typography variant="h6">Total Size</Typography>
                </Box>
                <Typography variant="h4" fontWeight="bold">
                  {formatFileSize(
                    quarantineItems?.reduce((total, item) => total + item.fileSize, 0) || 0
                  )}
                </Typography>
              </CardContent>
            </Card>
          </motion.div>
        </Grid>

        <Grid item xs={12} sm={6} md={3}>
          <motion.div
            initial={{ opacity: 0, y: 20 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ delay: 0.4 }}
          >
            <Card>
              <CardContent>
                <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                  <SelectAllIcon color="info" sx={{ mr: 1 }} />
                  <Typography variant="h6">Selected</Typography>
                </Box>
                <Typography variant="h4" fontWeight="bold">
                  {selectedItems.length}
                </Typography>
              </CardContent>
            </Card>
          </motion.div>
        </Grid>
      </Grid>

      {/* Controls */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.5 }}
      >
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Grid container spacing={2} alignItems="center">
              <Grid item xs={12} sm={6} md={4}>
                <TextField
                  fullWidth
                  placeholder="Search quarantine items..."
                  value={searchTerm}
                  onChange={e => setSearchTerm(e.target.value)}
                  InputProps={{
                    startAdornment: (
                      <InputAdornment position="start">
                        <SearchIcon />
                      </InputAdornment>
                    ),
                  }}
                />
              </Grid>
              <Grid item xs={12} sm={6} md={3}>
                <TextField
                  fullWidth
                  select
                  label="Filter by Severity"
                  value={filterSeverity}
                  onChange={e => setFilterSeverity(e.target.value)}
                >
                  <MenuItem value="all">All Severities</MenuItem>
                  <MenuItem value={THREAT_SEVERITY.CRITICAL}>Critical</MenuItem>
                  <MenuItem value={THREAT_SEVERITY.HIGH}>High</MenuItem>
                  <MenuItem value={THREAT_SEVERITY.MEDIUM}>Medium</MenuItem>
                  <MenuItem value={THREAT_SEVERITY.LOW}>Low</MenuItem>
                </TextField>
              </Grid>
              <Grid item xs={12} md={5}>
                <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
                  <Button
                    variant="outlined"
                    startIcon={<SelectAllIcon />}
                    onClick={handleSelectAll}
                    disabled={paginatedItems.length === 0}
                  >
                    {selectedItems.length === paginatedItems.length ? 'Deselect All' : 'Select All'}
                  </Button>
                  <Button
                    variant="outlined"
                    color="success"
                    startIcon={<RestoreIcon />}
                    onClick={() =>
                      setConfirmDialog({
                        open: true,
                        action: 'restore',
                        items: selectedItems,
                      })
                    }
                    disabled={selectedItems.length === 0}
                  >
                    Restore Selected
                  </Button>
                  <Button
                    variant="outlined"
                    color="error"
                    startIcon={<DeleteIcon />}
                    onClick={() =>
                      setConfirmDialog({
                        open: true,
                        action: 'delete',
                        items: selectedItems,
                      })
                    }
                    disabled={selectedItems.length === 0}
                  >
                    Delete Selected
                  </Button>
                </Box>
              </Grid>
            </Grid>
          </CardContent>
        </Card>
      </motion.div>

      {/* Quarantine Table */}
      <motion.div
        initial={{ opacity: 0, y: 20 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ delay: 0.6 }}
      >
        <Card>
          <CardContent sx={{ p: 0 }}>
            {filteredItems.length > 0 ? (
              <>
                <TableContainer component={Paper} elevation={0}>
                  <Table>
                    <TableHead>
                      <TableRow>
                        <TableCell padding="checkbox">
                          <Checkbox
                            checked={
                              selectedItems.length === paginatedItems.length &&
                              paginatedItems.length > 0
                            }
                            indeterminate={
                              selectedItems.length > 0 &&
                              selectedItems.length < paginatedItems.length
                            }
                            onChange={handleSelectAll}
                          />
                        </TableCell>
                        <TableCell>File Name</TableCell>
                        <TableCell>Original Path</TableCell>
                        <TableCell>Threat Type</TableCell>
                        <TableCell>Severity</TableCell>
                        <TableCell>Detection Date</TableCell>
                        <TableCell>File Size</TableCell>
                        <TableCell align="center">Actions</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {paginatedItems.map(item => (
                        <TableRow key={item.id} hover>
                          <TableCell padding="checkbox">
                            <Checkbox
                              checked={selectedItems.includes(item.id)}
                              onChange={() => handleSelectItem(item.id)}
                            />
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2" fontWeight="medium">
                              {item.fileName}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2" color="text.secondary">
                              {item.originalPath}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">{item.threatType}</Typography>
                          </TableCell>
                          <TableCell>
                            <Chip
                              label={item.severity}
                              color={getSeverityColor(item.severity)}
                              size="small"
                            />
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">
                              {new Date(item.detectionDate).toLocaleDateString()}
                            </Typography>
                          </TableCell>
                          <TableCell>
                            <Typography variant="body2">{formatFileSize(item.fileSize)}</Typography>
                          </TableCell>
                          <TableCell align="center">
                            <Tooltip title="Restore">
                              <IconButton
                                size="small"
                                color="success"
                                onClick={() =>
                                  setConfirmDialog({
                                    open: true,
                                    action: 'restore',
                                    items: [item.id],
                                  })
                                }
                              >
                                <RestoreIcon />
                              </IconButton>
                            </Tooltip>
                            <Tooltip title="Delete">
                              <IconButton
                                size="small"
                                color="error"
                                onClick={() =>
                                  setConfirmDialog({
                                    open: true,
                                    action: 'delete',
                                    items: [item.id],
                                  })
                                }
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
                  rowsPerPageOptions={[5, 10, 25, 50]}
                  component="div"
                  count={filteredItems.length}
                  rowsPerPage={rowsPerPage}
                  page={page}
                  onPageChange={handleChangePage}
                  onRowsPerPageChange={handleChangeRowsPerPage}
                />
              </>
            ) : (
              <Box sx={{ p: 4, textAlign: 'center' }}>
                <SecurityIcon sx={{ fontSize: 64, color: 'text.secondary', mb: 2 }} />
                <Typography variant="h6" color="text.secondary" gutterBottom>
                  No quarantine items found
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  {searchTerm || filterSeverity !== 'all'
                    ? 'Try adjusting your search or filter criteria'
                    : 'Your system is clean! No threats have been quarantined.'}
                </Typography>
              </Box>
            )}
          </CardContent>
        </Card>
      </motion.div>

      {/* Confirmation Dialog */}
      <Dialog
        open={confirmDialog.open}
        onClose={() => setConfirmDialog({ open: false, action: 'delete', items: [] })}
      >
        <DialogTitle>
          {confirmDialog.action === 'delete' ? 'Confirm Deletion' : 'Confirm Restoration'}
        </DialogTitle>
        <DialogContent>
          <Typography>
            Are you sure you want to {confirmDialog.action} {confirmDialog.items.length} item(s)?
            {confirmDialog.action === 'delete' && (
              <Alert severity="warning" sx={{ mt: 2 }}>
                This action cannot be undone. The files will be permanently deleted.
              </Alert>
            )}
            {confirmDialog.action === 'restore' && (
              <Alert severity="info" sx={{ mt: 2 }}>
                Files will be restored to their original locations. Make sure they are safe before
                restoring.
              </Alert>
            )}
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setConfirmDialog({ open: false, action: 'delete', items: [] })}>
            Cancel
          </Button>
          <Button
            variant="contained"
            color={confirmDialog.action === 'delete' ? 'error' : 'success'}
            onClick={() => {
              if (confirmDialog.action === 'delete') {
                handleDeleteItem(confirmDialog.items);
              } else {
                handleRestoreItem(confirmDialog.items);
              }
            }}
          >
            {confirmDialog.action === 'delete' ? 'Delete' : 'Restore'}
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default Quarantine;