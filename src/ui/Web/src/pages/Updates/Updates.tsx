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
  LinearProgress,
} from '@mui/material';
import {
  Download,
  CheckCircle,
  Schedule,
  Update,
  Security,
  BugReport,
} from '@mui/icons-material';

const Updates: React.FC = () => {
  const [isUpdating, setIsUpdating] = React.useState(false);
  const [updateProgress, setUpdateProgress] = React.useState(0);

  const availableUpdates = [
    {
      id: 1,
      name: 'Security Definitions Update',
      version: '2024.01.15.001',
      size: '12.5 MB',
      type: 'security',
      priority: 'Critical',
    },
    {
      id: 2,
      name: 'Engine Update',
      version: '5.2.1',
      size: '45.2 MB',
      type: 'engine',
      priority: 'Important',
    },
    {
      id: 3,
      name: 'Bug Fixes',
      version: '1.0.3',
      size: '8.1 MB',
      type: 'bugfix',
      priority: 'Recommended',
    },
  ];

  const updateHistory = [
    {
      id: 1,
      name: 'Security Definitions',
      version: '2024.01.14.001',
      date: '2024-01-14',
      status: 'Installed',
    },
    {
      id: 2,
      name: 'System Update',
      version: '1.0.2',
      date: '2024-01-13',
      status: 'Installed',
    },
    {
      id: 3,
      name: 'Engine Update',
      version: '5.2.0',
      date: '2024-01-12',
      status: 'Installed',
    },
  ];

  const getUpdateIcon = (type: string) => {
    switch (type) {
      case 'security': return <Security color="error" />;
      case 'engine': return <Update color="primary" />;
      case 'bugfix': return <BugReport color="warning" />;
      default: return <Download />;
    }
  };

  const getPriorityColor = (priority: string) => {
    switch (priority.toLowerCase()) {
      case 'critical': return 'error';
      case 'important': return 'warning';
      case 'recommended': return 'info';
      default: return 'default';
    }
  };

  const handleUpdateAll = () => {
    setIsUpdating(true);
    setUpdateProgress(0);
    
    const interval = setInterval(() => {
      setUpdateProgress((prev) => {
        if (prev >= 100) {
          clearInterval(interval);
          setIsUpdating(false);
          return 100;
        }
        return prev + 10;
      });
    }, 500);
  };

  return (
    <Box sx={{ p: 3 }}>
      <Typography variant="h4" gutterBottom>
        System Updates
      </Typography>
      
      <Grid container spacing={3}>
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" color="primary">
                Available Updates
              </Typography>
              <Typography variant="h4">
                {availableUpdates.length}
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" color="success">
                Last Update
              </Typography>
              <Typography variant="h6">
                Today
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" color="info">
                Auto Updates
              </Typography>
              <Typography variant="h6">
                Enabled
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={6}>
          <Paper sx={{ p: 3 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 2 }}>
              <Typography variant="h6">
                Available Updates
              </Typography>
              <Button
                variant="contained"
                onClick={handleUpdateAll}
                disabled={isUpdating}
                startIcon={<Download />}
              >
                {isUpdating ? 'Updating...' : 'Update All'}
              </Button>
            </Box>
            
            {isUpdating && (
              <Box sx={{ mb: 2 }}>
                <Typography variant="body2" gutterBottom>
                  Installing updates... {updateProgress}%
                </Typography>
                <LinearProgress variant="determinate" value={updateProgress} />
              </Box>
            )}
            
            <List>
              {availableUpdates.map((update) => (
                <ListItem key={update.id}>
                  <ListItemIcon>
                    {getUpdateIcon(update.type)}
                  </ListItemIcon>
                  <ListItemText
                    primary={update.name}
                    secondary={`Version ${update.version} • ${update.size}`}
                  />
                  <Chip
                    label={update.priority}
                    color={getPriorityColor(update.priority) as any}
                    size="small"
                  />
                </ListItem>
              ))}
            </List>
          </Paper>
        </Grid>
        
        <Grid item xs={12} md={6}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              Update History
            </Typography>
            <List>
              {updateHistory.map((update) => (
                <ListItem key={update.id}>
                  <ListItemIcon>
                    <CheckCircle color="success" />
                  </ListItemIcon>
                  <ListItemText
                    primary={update.name}
                    secondary={`Version ${update.version} • ${update.date}`}
                  />
                  <Chip
                    label={update.status}
                    color="success"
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

export default Updates;