import React from 'react';
import {
  Box,
  Typography,
  Paper,
  Grid,
  Card,
  CardContent,
  Button,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  Chip,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  IconButton,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
} from '@mui/material';
import {
  Warning,
  Error,
  Info,
  CheckCircle,
  PlayArrow,
  Stop,
  Visibility,
  Add,
} from '@mui/icons-material';

const IncidentResponse: React.FC = () => {
  const [openDialog, setOpenDialog] = React.useState(false);
  const [selectedIncident, setSelectedIncident] = React.useState<any>(null);

  const incidents = [
    {
      id: 'INC-001',
      title: 'Malware Detection',
      severity: 'High',
      status: 'Active',
      timestamp: '2024-01-15 10:30:00',
      description: 'Suspicious file detected in Downloads folder',
      assignee: 'Security Team',
    },
    {
      id: 'INC-002',
      title: 'Unauthorized Access Attempt',
      severity: 'Critical',
      status: 'Investigating',
      timestamp: '2024-01-15 09:15:00',
      description: 'Multiple failed login attempts detected',
      assignee: 'Admin',
    },
    {
      id: 'INC-003',
      title: 'Network Anomaly',
      severity: 'Medium',
      status: 'Resolved',
      timestamp: '2024-01-14 16:45:00',
      description: 'Unusual network traffic pattern detected',
      assignee: 'Network Team',
    },
  ];

  const responseActions = [
    {
      id: 1,
      name: 'Isolate System',
      description: 'Disconnect affected system from network',
      status: 'Available',
    },
    {
      id: 2,
      name: 'Block IP Address',
      description: 'Add suspicious IP to firewall blacklist',
      status: 'Available',
    },
    {
      id: 3,
      name: 'Quarantine File',
      description: 'Move suspicious file to quarantine',
      status: 'Available',
    },
    {
      id: 4,
      name: 'Reset Password',
      description: 'Force password reset for affected account',
      status: 'Available',
    },
  ];

  const getSeverityIcon = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'critical': return <Error color="error" />;
      case 'high': return <Warning color="warning" />;
      case 'medium': return <Info color="info" />;
      default: return <CheckCircle color="success" />;
    }
  };

  const getSeverityColor = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'critical': return 'error';
      case 'high': return 'warning';
      case 'medium': return 'info';
      default: return 'success';
    }
  };

  const getStatusColor = (status: string) => {
    switch (status.toLowerCase()) {
      case 'active': return 'error';
      case 'investigating': return 'warning';
      case 'resolved': return 'success';
      default: return 'default';
    }
  };

  const handleViewIncident = (incident: any) => {
    setSelectedIncident(incident);
    setOpenDialog(true);
  };

  const handleExecuteAction = (actionId: number) => {
    // Executing action
  };

  return (
    <Box sx={{ p: 3 }}>
      <Typography variant="h4" gutterBottom>
        Incident Response
      </Typography>
      
      <Grid container spacing={3}>
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="h6" color="error">
                Active Incidents
              </Typography>
              <Typography variant="h4">
                {incidents.filter(i => i.status === 'Active').length}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="h6" color="warning">
                Investigating
              </Typography>
              <Typography variant="h4">
                {incidents.filter(i => i.status === 'Investigating').length}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="h6" color="success">
                Resolved Today
              </Typography>
              <Typography variant="h4">
                {incidents.filter(i => i.status === 'Resolved').length}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={3}>
          <Card>
            <CardContent>
              <Typography variant="h6" color="info">
                Response Time
              </Typography>
              <Typography variant="h6">
                5.2 min
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={8}>
          <Paper sx={{ p: 3 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Typography variant="h6">
                Recent Incidents
              </Typography>
              <Button
                variant="contained"
                startIcon={<Add />}
              >
                Create Incident
              </Button>
            </Box>
            
            <TableContainer>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>ID</TableCell>
                    <TableCell>Title</TableCell>
                    <TableCell>Severity</TableCell>
                    <TableCell>Status</TableCell>
                    <TableCell>Timestamp</TableCell>
                    <TableCell>Actions</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {incidents.map((incident) => (
                    <TableRow key={incident.id}>
                      <TableCell>{incident.id}</TableCell>
                      <TableCell>{incident.title}</TableCell>
                      <TableCell>
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                          {getSeverityIcon(incident.severity)}
                          <Chip
                            label={incident.severity}
                            color={getSeverityColor(incident.severity) as any}
                            size="small"
                          />
                        </Box>
                      </TableCell>
                      <TableCell>
                        <Chip
                          label={incident.status}
                          color={getStatusColor(incident.status) as any}
                          size="small"
                        />
                      </TableCell>
                      <TableCell>{incident.timestamp}</TableCell>
                      <TableCell>
                        <IconButton
                          onClick={() => handleViewIncident(incident)}
                          size="small"
                        >
                          <Visibility />
                        </IconButton>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          </Paper>
        </Grid>
        
        <Grid item xs={12} md={4}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              Response Actions
            </Typography>
            <List>
              {responseActions.map((action) => (
                <ListItem key={action.id}>
                  <ListItemIcon>
                    <PlayArrow color="primary" />
                  </ListItemIcon>
                  <ListItemText
                    primary={action.name}
                    secondary={action.description}
                  />
                  <Button
                    size="small"
                    variant="outlined"
                    onClick={() => handleExecuteAction(action.id)}
                  >
                    Execute
                  </Button>
                </ListItem>
              ))}
            </List>
          </Paper>
        </Grid>
      </Grid>

      <Dialog open={openDialog} onClose={() => setOpenDialog(false)} maxWidth="md" fullWidth>
        <DialogTitle>
          Incident Details - {selectedIncident?.id}
        </DialogTitle>
        <DialogContent>
          {selectedIncident && (
            <Box sx={{ pt: 2 }}>
              <Grid container spacing={2}>
                <Grid item xs={12} md={6}>
                  <TextField
                    fullWidth
                    label="Title"
                    value={selectedIncident.title}
                    InputProps={{ readOnly: true }}
                  />
                </Grid>
                <Grid item xs={12} md={6}>
                  <TextField
                    fullWidth
                    label="Severity"
                    value={selectedIncident.severity}
                    InputProps={{ readOnly: true }}
                  />
                </Grid>
                <Grid item xs={12} md={6}>
                  <TextField
                    fullWidth
                    label="Status"
                    value={selectedIncident.status}
                    InputProps={{ readOnly: true }}
                  />
                </Grid>
                <Grid item xs={12} md={6}>
                  <TextField
                    fullWidth
                    label="Assignee"
                    value={selectedIncident.assignee}
                    InputProps={{ readOnly: true }}
                  />
                </Grid>
                <Grid item xs={12}>
                  <TextField
                    fullWidth
                    multiline
                    rows={4}
                    label="Description"
                    value={selectedIncident.description}
                    InputProps={{ readOnly: true }}
                  />
                </Grid>
              </Grid>
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setOpenDialog(false)}>
            Close
          </Button>
          <Button variant="contained">
            Update Incident
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
};

export default IncidentResponse;