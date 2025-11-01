import React from 'react';
import {
  Box,
  Typography,
  Paper,
  Grid,
  Card,
  CardContent,
  LinearProgress,
  Chip,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
} from '@mui/material';
import {
  Computer,
  Security,
  NetworkCheck,
  Storage,
  Memory,
  Speed,
} from '@mui/icons-material';

const Monitoring: React.FC = () => {
  const systemMetrics = [
    { name: 'CPU Usage', value: 45, color: 'primary' },
    { name: 'Memory Usage', value: 68, color: 'warning' },
    { name: 'Disk Usage', value: 32, color: 'success' },
    { name: 'Network Activity', value: 78, color: 'info' },
  ];

  const securityEvents = [
    { id: 1, type: 'Threat Blocked', time: '10:30 AM', severity: 'high' },
    { id: 2, type: 'Scan Completed', time: '10:15 AM', severity: 'low' },
    { id: 3, type: 'Update Installed', time: '09:45 AM', severity: 'medium' },
    { id: 4, type: 'Firewall Alert', time: '09:30 AM', severity: 'high' },
  ];

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'high': return 'error';
      case 'medium': return 'warning';
      case 'low': return 'success';
      default: return 'default';
    }
  };

  return (
    <Box sx={{ p: 3 }}>
      <Typography variant="h4" gutterBottom>
        System Monitoring
      </Typography>
      
      <Grid container spacing={3}>
        <Grid item xs={12} md={8}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              System Performance
            </Typography>
            <Grid container spacing={2}>
              {systemMetrics.map((metric) => (
                <Grid item xs={12} sm={6} key={metric.name}>
                  <Card>
                    <CardContent>
                      <Typography variant="subtitle1" gutterBottom>
                        {metric.name}
                      </Typography>
                      <Box sx={{ display: 'flex', alignItems: 'center', mb: 1 }}>
                        <Box sx={{ width: '100%', mr: 1 }}>
                          <LinearProgress
                            variant="determinate"
                            value={metric.value}
                            color={metric.color as any}
                          />
                        </Box>
                        <Box sx={{ minWidth: 35 }}>
                          <Typography variant="body2" color="text.secondary">
                            {metric.value}%
                          </Typography>
                        </Box>
                      </Box>
                    </CardContent>
                  </Card>
                </Grid>
              ))}
            </Grid>
          </Paper>
        </Grid>
        
        <Grid item xs={12} md={4}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              System Status
            </Typography>
            <List>
              <ListItem>
                <ListItemIcon>
                  <Computer color="success" />
                </ListItemIcon>
                <ListItemText primary="System" secondary="Online" />
              </ListItem>
              <ListItem>
                <ListItemIcon>
                  <Security color="success" />
                </ListItemIcon>
                <ListItemText primary="Security" secondary="Protected" />
              </ListItem>
              <ListItem>
                <ListItemIcon>
                  <NetworkCheck color="warning" />
                </ListItemIcon>
                <ListItemText primary="Network" secondary="Monitoring" />
              </ListItem>
              <ListItem>
                <ListItemIcon>
                  <Storage color="success" />
                </ListItemIcon>
                <ListItemText primary="Storage" secondary="Healthy" />
              </ListItem>
            </List>
          </Paper>
        </Grid>
        
        <Grid item xs={12}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              Recent Security Events
            </Typography>
            <List>
              {securityEvents.map((event) => (
                <ListItem key={event.id}>
                  <ListItemIcon>
                    <Speed />
                  </ListItemIcon>
                  <ListItemText
                    primary={event.type}
                    secondary={event.time}
                  />
                  <Chip
                    label={event.severity.toUpperCase()}
                    color={getSeverityColor(event.severity) as any}
                    size="small"
                  />
                </ListItem>
              ))}
            </List>
          </Paper>
        </Grid>
      </Grid>
    </Box>
  );
};

export default Monitoring;