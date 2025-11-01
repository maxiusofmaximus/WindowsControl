import React from 'react';
import {
  Box,
  Typography,
  Paper,
  Grid,
  Card,
  CardContent,
  Button,
  TextField,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Chip,
  IconButton,
} from '@mui/material';
import {
  Search,
  Visibility,
  Block,
  Warning,
} from '@mui/icons-material';

const ThreatHunting: React.FC = () => {
  const [searchQuery, setSearchQuery] = React.useState('');

  const threats = [
    {
      id: 1,
      name: 'Suspicious Process',
      severity: 'High',
      type: 'Malware',
      detected: '2024-01-15 10:30',
      status: 'Active',
    },
    {
      id: 2,
      name: 'Unusual Network Activity',
      severity: 'Medium',
      type: 'Network',
      detected: '2024-01-15 09:45',
      status: 'Investigating',
    },
    {
      id: 3,
      name: 'Registry Modification',
      severity: 'Low',
      type: 'System',
      detected: '2024-01-15 08:20',
      status: 'Resolved',
    },
  ];

  const getSeverityColor = (severity: string) => {
    switch (severity.toLowerCase()) {
      case 'high': return 'error';
      case 'medium': return 'warning';
      case 'low': return 'success';
      default: return 'default';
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

  return (
    <Box sx={{ p: 3 }}>
      <Typography variant="h4" gutterBottom>
        Threat Hunting
      </Typography>
      
      <Grid container spacing={3}>
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" color="error">
                Active Threats
              </Typography>
              <Typography variant="h4">
                3
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" color="warning">
                Under Investigation
              </Typography>
              <Typography variant="h4">
                7
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" color="success">
                Resolved Today
              </Typography>
              <Typography variant="h4">
                12
              </Typography>
            </CardContent>
          </Card>
        </Grid>
        
        <Grid item xs={12}>
          <Paper sx={{ p: 3 }}>
            <Box sx={{ display: 'flex', gap: 2, mb: 3 }}>
              <TextField
                fullWidth
                placeholder="Search threats, IPs, processes..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                InputProps={{
                  startAdornment: <Search sx={{ mr: 1, color: 'text.secondary' }} />,
                }}
              />
              <Button variant="contained" startIcon={<Search />}>
                Hunt
              </Button>
            </Box>
            
            <Typography variant="h6" gutterBottom>
              Detected Threats
            </Typography>
            
            <TableContainer>
              <Table>
                <TableHead>
                  <TableRow>
                    <TableCell>Threat Name</TableCell>
                    <TableCell>Type</TableCell>
                    <TableCell>Severity</TableCell>
                    <TableCell>Detected</TableCell>
                    <TableCell>Status</TableCell>
                    <TableCell>Actions</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {threats.map((threat) => (
                    <TableRow key={threat.id}>
                      <TableCell>{threat.name}</TableCell>
                      <TableCell>{threat.type}</TableCell>
                      <TableCell>
                        <Chip
                          label={threat.severity}
                          color={getSeverityColor(threat.severity) as any}
                          size="small"
                        />
                      </TableCell>
                      <TableCell>{threat.detected}</TableCell>
                      <TableCell>
                        <Chip
                          label={threat.status}
                          color={getStatusColor(threat.status) as any}
                          size="small"
                        />
                      </TableCell>
                      <TableCell>
                        <IconButton size="small" title="View Details">
                          <Visibility />
                        </IconButton>
                        <IconButton size="small" title="Block" color="error">
                          <Block />
                        </IconButton>
                        <IconButton size="small" title="Investigate" color="warning">
                          <Warning />
                        </IconButton>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </TableContainer>
          </Paper>
        </Grid>
      </Grid>
    </Box>
  );
};

export default ThreatHunting;