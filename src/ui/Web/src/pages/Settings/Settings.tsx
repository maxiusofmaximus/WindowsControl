import React from 'react';
import {
  Box,
  Typography,
  Paper,
  Switch,
  FormControlLabel,
  Divider,
  Button,
  Grid,
} from '@mui/material';

const Settings: React.FC = () => {
  const [settings, setSettings] = React.useState({
    notifications: true,
    autoScan: false,
    realTimeProtection: true,
    automaticUpdates: true,
    darkMode: false,
  });

  const handleSettingChange = (setting: keyof typeof settings) => {
    setSettings(prev => ({
      ...prev,
      [setting]: !prev[setting]
    }));
  };

  return (
    <Box sx={{ p: 3 }}>
      <Typography variant="h4" gutterBottom>
        Settings
      </Typography>
      
      <Grid container spacing={3}>
        <Grid item xs={12} md={6}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              Security Settings
            </Typography>
            
            <FormControlLabel
              control={
                <Switch
                  checked={settings.realTimeProtection}
                  onChange={() => handleSettingChange('realTimeProtection')}
                />
              }
              label="Real-time Protection"
            />
            
            <FormControlLabel
              control={
                <Switch
                  checked={settings.autoScan}
                  onChange={() => handleSettingChange('autoScan')}
                />
              }
              label="Automatic Scanning"
            />
            
            <FormControlLabel
              control={
                <Switch
                  checked={settings.automaticUpdates}
                  onChange={() => handleSettingChange('automaticUpdates')}
                />
              }
              label="Automatic Updates"
            />
          </Paper>
        </Grid>
        
        <Grid item xs={12} md={6}>
          <Paper sx={{ p: 3 }}>
            <Typography variant="h6" gutterBottom>
              Application Settings
            </Typography>
            
            <FormControlLabel
              control={
                <Switch
                  checked={settings.notifications}
                  onChange={() => handleSettingChange('notifications')}
                />
              }
              label="Enable Notifications"
            />
            
            <FormControlLabel
              control={
                <Switch
                  checked={settings.darkMode}
                  onChange={() => handleSettingChange('darkMode')}
                />
              }
              label="Dark Mode"
            />
            
            <Divider sx={{ my: 2 }} />
            
            <Button variant="contained" color="primary">
              Save Settings
            </Button>
          </Paper>
        </Grid>
      </Grid>
    </Box>
  );
};

export default Settings;