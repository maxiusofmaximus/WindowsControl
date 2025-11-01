import React, { useState } from 'react';
import {
  Box,
  Drawer,
  Typography,
  IconButton,
  List,
  ListItem,
  ListItemText,
  ListItemIcon,
  ListItemSecondaryAction,
  Chip,
  Button,
  Divider,
  Badge,
  Tooltip,
  useTheme,
  alpha,
} from '@mui/material';
import {
  Close as CloseIcon,
  Notifications as NotificationsIcon,
  Security as SecurityIcon,
  Warning as WarningIcon,
  Error as ErrorIcon,
  Info as InfoIcon,
  CheckCircle as CheckCircleIcon,
  Delete as DeleteIcon,
  MarkEmailRead as MarkReadIcon,
  Clear as ClearAllIcon,
  Settings as SettingsIcon,
} from '@mui/icons-material';
import { motion, AnimatePresence } from 'framer-motion';
import { formatDistanceToNow } from 'date-fns';

// Hooks
import { useNotifications } from '../../hooks/useNotifications';

interface NotificationPanelProps {
  open: boolean;
  onClose: () => void;
}

const NotificationPanel: React.FC<NotificationPanelProps> = ({ open, onClose }) => {
  const theme = useTheme();
  const {
    notifications,
    unreadCount,
    markAsRead,
    deleteNotification,
    clearAllNotifications,
    executeAction,
  } = useNotifications();

  const [filter, setFilter] = useState<'all' | 'unread' | 'security'>('all');

  const getNotificationIcon = (type: string, severity: string) => {
    switch (type) {
      case 'security':
        return <SecurityIcon fontSize="small" />;
      case 'system':
        switch (severity) {
          case 'error':
            return <ErrorIcon fontSize="small" />;
          case 'warning':
            return <WarningIcon fontSize="small" />;
          case 'success':
            return <CheckCircleIcon fontSize="small" />;
          default:
            return <InfoIcon fontSize="small" />;
        }
      default:
        return <NotificationsIcon fontSize="small" />;
    }
  };

  const getNotificationColor = (severity: string) => {
    switch (severity) {
      case 'error':
        return theme.palette.error.main;
      case 'warning':
        return theme.palette.warning.main;
      case 'success':
        return theme.palette.success.main;
      case 'info':
      default:
        return theme.palette.info.main;
    }
  };

  const filteredNotifications = notifications.filter(notification => {
    switch (filter) {
      case 'unread':
        return !notification.read;
      case 'security':
        return notification.type === 'security';
      default:
        return true;
    }
  });

  const handleMarkAsRead = (id: string) => {
    markAsRead(id);
  };

  const handleDelete = (id: string) => {
    deleteNotification(id);
  };

  const handleExecuteAction = (id: string, action: string) => {
    executeAction(id, action);
  };

  const handleClearAll = () => {
    clearAllNotifications();
  };

  return (
    <Drawer
      anchor="right"
      open={open}
      onClose={onClose}
      PaperProps={{
        sx: {
          width: { xs: '100%', sm: 400 },
          backgroundColor: theme.palette.background.default,
        },
      }}
    >
      <Box sx={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
        {/* Header */}
        <Box
          sx={{
            p: 2,
            borderBottom: `1px solid ${theme.palette.divider}`,
            backgroundColor: theme.palette.background.paper,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
            <Box sx={{ display: 'flex', alignItems: 'center' }}>
              <Badge badgeContent={unreadCount} color="error" sx={{ mr: 1 }}>
                <NotificationsIcon />
              </Badge>
              <Typography variant="h6" fontWeight="bold">
                Notifications
              </Typography>
            </Box>
            <IconButton onClick={onClose} size="small">
              <CloseIcon />
            </IconButton>
          </Box>

          {/* Filter Buttons */}
          <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
            <Button
              size="small"
              variant={filter === 'all' ? 'contained' : 'outlined'}
              onClick={() => setFilter('all')}
            >
              All ({notifications.length})
            </Button>
            <Button
              size="small"
              variant={filter === 'unread' ? 'contained' : 'outlined'}
              onClick={() => setFilter('unread')}
            >
              Unread ({unreadCount})
            </Button>
            <Button
              size="small"
              variant={filter === 'security' ? 'contained' : 'outlined'}
              onClick={() => setFilter('security')}
            >
              Security
            </Button>
          </Box>

          {/* Action Buttons */}
          {notifications.length > 0 && (
            <Box sx={{ display: 'flex', gap: 1, mt: 2 }}>
              <Tooltip title="Mark all as read">
                <IconButton
                  size="small"
                  onClick={() => notifications.forEach(n => !n.read && markAsRead(n.id))}
                >
                  <MarkReadIcon fontSize="small" />
                </IconButton>
              </Tooltip>
              <Tooltip title="Clear all notifications">
                <IconButton size="small" onClick={handleClearAll}>
                  <ClearAllIcon fontSize="small" />
                </IconButton>
              </Tooltip>
              <Tooltip title="Notification settings">
                <IconButton size="small">
                  <SettingsIcon fontSize="small" />
                </IconButton>
              </Tooltip>
            </Box>
          )}
        </Box>

        {/* Notifications List */}
        <Box sx={{ flex: 1, overflow: 'auto' }}>
          {filteredNotifications.length === 0 ? (
            <Box
              sx={{
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                height: '100%',
                p: 3,
                textAlign: 'center',
              }}
            >
              <NotificationsIcon
                sx={{
                  fontSize: 64,
                  color: theme.palette.grey[400],
                  mb: 2,
                }}
              />
              <Typography variant="h6" color="text.secondary" gutterBottom>
                No notifications
              </Typography>
              <Typography variant="body2" color="text.secondary">
                {filter === 'all'
                  ? "You're all caught up!"
                  : filter === 'unread'
                    ? 'No unread notifications'
                    : 'No security notifications'}
              </Typography>
            </Box>
          ) : (
            <List sx={{ p: 0 }}>
              <AnimatePresence>
                {filteredNotifications.map((notification, index) => (
                  <motion.div
                    key={notification.id}
                    initial={{ opacity: 0, x: 50 }}
                    animate={{ opacity: 1, x: 0 }}
                    exit={{ opacity: 0, x: -50 }}
                    transition={{ duration: 0.2, delay: index * 0.05 }}
                  >
                    <ListItem
                      sx={{
                        backgroundColor: notification.read
                          ? 'transparent'
                          : alpha(getNotificationColor(notification.severity), 0.05),
                        borderLeft: `4px solid ${getNotificationColor(notification.severity)}`,
                        mb: 1,
                        mx: 1,
                        borderRadius: 1,
                        '&:hover': {
                          backgroundColor: alpha(theme.palette.action.hover, 0.1),
                        },
                      }}
                    >
                      <ListItemIcon sx={{ minWidth: 40 }}>
                        <Box sx={{ color: getNotificationColor(notification.severity) }}>
                          {getNotificationIcon(notification.type, notification.severity)}
                        </Box>
                      </ListItemIcon>

                      <ListItemText
                        primary={
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                            <Typography
                              variant="subtitle2"
                              sx={{
                                fontWeight: notification.read ? 'normal' : 'bold',
                                flex: 1,
                              }}
                            >
                              {notification.title}
                            </Typography>
                            {!notification.read && (
                              <Box
                                sx={{
                                  width: 8,
                                  height: 8,
                                  borderRadius: '50%',
                                  backgroundColor: theme.palette.primary.main,
                                }}
                              />
                            )}
                          </Box>
                        }
                        secondary={
                          <Box>
                            <Typography variant="body2" color="text.secondary" sx={{ mb: 0.5 }}>
                              {notification.message}
                            </Typography>
                            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                              <Chip
                                label={notification.severity.toUpperCase()}
                                size="small"
                                sx={{
                                  backgroundColor: getNotificationColor(notification.severity),
                                  color: 'white',
                                  fontSize: '0.6rem',
                                  height: 20,
                                }}
                              />
                              <Typography variant="caption" color="text.secondary">
                                {formatDistanceToNow(new Date(notification.timestamp), {
                                  addSuffix: true,
                                })}
                              </Typography>
                            </Box>
                            {notification.actions && notification.actions.length > 0 && (
                              <Box sx={{ mt: 1, display: 'flex', gap: 0.5 }}>
                                {notification.actions.map(action => (
                                  <Button
                                    key={action.id}
                                    size="small"
                                    variant="outlined"
                                    onClick={() => handleExecuteAction(notification.id, action.id)}
                                    sx={{ fontSize: '0.7rem', py: 0.25 }}
                                  >
                                    {action.label}
                                  </Button>
                                ))}
                              </Box>
                            )}
                          </Box>
                        }
                      />

                      <ListItemSecondaryAction>
                        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.5 }}>
                          {!notification.read && (
                            <Tooltip title="Mark as read">
                              <IconButton
                                size="small"
                                onClick={() => handleMarkAsRead(notification.id)}
                              >
                                <MarkReadIcon fontSize="small" />
                              </IconButton>
                            </Tooltip>
                          )}
                          <Tooltip title="Delete">
                            <IconButton size="small" onClick={() => handleDelete(notification.id)}>
                              <DeleteIcon fontSize="small" />
                            </IconButton>
                          </Tooltip>
                        </Box>
                      </ListItemSecondaryAction>
                    </ListItem>
                  </motion.div>
                ))}
              </AnimatePresence>
            </List>
          )}
        </Box>
      </Box>
    </Drawer>
  );
};

export default NotificationPanel;