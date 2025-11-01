import React, { createContext, useContext, useReducer, useEffect, ReactNode } from 'react';
import axios from 'axios';
import { io, Socket } from 'socket.io-client';
import toast from 'react-hot-toast';

// Types
interface Notification {
  id: string;
  title: string;
  message: string;
  type: 'info' | 'success' | 'warning' | 'error' | 'security';
  severity: 'low' | 'medium' | 'high' | 'critical';
  timestamp: Date;
  read: boolean;
  category: 'system' | 'security' | 'update' | 'scan' | 'threat' | 'firewall' | 'general';
  actionRequired?: boolean;
  actions?: NotificationAction[];
  metadata?: Record<string, any>;
}

interface NotificationAction {
  id: string;
  label: string;
  type: 'primary' | 'secondary' | 'danger';
  action: string;
  params?: Record<string, any>;
}

interface NotificationState {
  notifications: Notification[];
  unreadCount: number;
  isLoading: boolean;
  error: string | null;
  filters: {
    category?: string;
    type?: string;
    read?: boolean;
  };
  settings: {
    enableToasts: boolean;
    enableSounds: boolean;
    enableDesktop: boolean;
    criticalOnly: boolean;
  };
}

interface NotificationContextType extends NotificationState {
  markAsRead: (id: string) => Promise<void>;
  markAllAsRead: () => Promise<void>;
  deleteNotification: (id: string) => Promise<void>;
  clearAllNotifications: () => Promise<void>;
  executeAction: (notificationId: string, actionId: string) => Promise<void>;
  updateFilters: (filters: Partial<NotificationState['filters']>) => void;
  updateSettings: (settings: Partial<NotificationState['settings']>) => Promise<void>;
  refreshNotifications: () => Promise<void>;
  clearError: () => void;
  showSuccess: (message: string) => void;
  showError: (message: string) => void;
}

// Actions
type NotificationAction_Type =
  | { type: 'SET_LOADING'; payload: boolean }
  | { type: 'SET_ERROR'; payload: string }
  | { type: 'CLEAR_ERROR' }
  | { type: 'SET_NOTIFICATIONS'; payload: Notification[] }
  | { type: 'ADD_NOTIFICATION'; payload: Notification }
  | { type: 'UPDATE_NOTIFICATION'; payload: { id: string; updates: Partial<Notification> } }
  | { type: 'REMOVE_NOTIFICATION'; payload: string }
  | { type: 'MARK_AS_READ'; payload: string }
  | { type: 'MARK_ALL_AS_READ' }
  | { type: 'UPDATE_FILTERS'; payload: Partial<NotificationState['filters']> }
  | { type: 'UPDATE_SETTINGS'; payload: Partial<NotificationState['settings']> }
  | { type: 'UPDATE_UNREAD_COUNT'; payload: number };

// Initial state
const initialState: NotificationState = {
  notifications: [],
  unreadCount: 0,
  isLoading: true,
  error: null,
  filters: {},
  settings: {
    enableToasts: true,
    enableSounds: true,
    enableDesktop: false,
    criticalOnly: false,
  },
};

// Reducer
const notificationReducer = (
  state: NotificationState,
  action: NotificationAction_Type
): NotificationState => {
  switch (action.type) {
    case 'SET_LOADING':
      return { ...state, isLoading: action.payload };
    case 'SET_ERROR':
      return { ...state, error: action.payload, isLoading: false };
    case 'CLEAR_ERROR':
      return { ...state, error: null };
    case 'SET_NOTIFICATIONS':
      const notifications = Array.isArray(action.payload) ? action.payload : [];
      return {
        ...state,
        notifications,
        unreadCount: notifications.filter(n => !n.read).length,
      };
    case 'ADD_NOTIFICATION':
      return {
        ...state,
        notifications: [action.payload, ...state.notifications],
        unreadCount: action.payload.read ? state.unreadCount : state.unreadCount + 1,
      };
    case 'UPDATE_NOTIFICATION':
      return {
        ...state,
        notifications: state.notifications.map(notification =>
          notification.id === action.payload.id
            ? { ...notification, ...action.payload.updates }
            : notification
        ),
      };
    case 'REMOVE_NOTIFICATION':
      const removedNotification = state.notifications.find(n => n.id === action.payload);
      return {
        ...state,
        notifications: state.notifications.filter(n => n.id !== action.payload),
        unreadCount:
          removedNotification && !removedNotification.read
            ? state.unreadCount - 1
            : state.unreadCount,
      };
    case 'MARK_AS_READ':
      const notification = state.notifications.find(n => n.id === action.payload);
      return {
        ...state,
        notifications: state.notifications.map(n =>
          n.id === action.payload ? { ...n, read: true } : n
        ),
        unreadCount: notification && !notification.read ? state.unreadCount - 1 : state.unreadCount,
      };
    case 'MARK_ALL_AS_READ':
      return {
        ...state,
        notifications: state.notifications.map(n => ({ ...n, read: true })),
        unreadCount: 0,
      };
    case 'UPDATE_FILTERS':
      return {
        ...state,
        filters: { ...state.filters, ...action.payload },
      };
    case 'UPDATE_SETTINGS':
      return {
        ...state,
        settings: { ...state.settings, ...action.payload },
      };
    case 'UPDATE_UNREAD_COUNT':
      return {
        ...state,
        unreadCount: action.payload,
      };
    default:
      return state;
  }
};

// Context
const NotificationContext = createContext<NotificationContextType | undefined>(undefined);

// Provider
interface NotificationProviderProps {
  children: ReactNode;
}

export const NotificationProvider: React.FC<NotificationProviderProps> = ({ children }) => {
  const [state, dispatch] = useReducer(notificationReducer, initialState);
  const [socket, setSocket] = React.useState<Socket | null>(null);

  // Initialize WebSocket connection
  useEffect(() => {
    const newSocket = io('/notifications', {
      transports: ['websocket'],
      autoConnect: true,
    });

    newSocket.on('connect', () => {
      // WebSocket connected
    });

    newSocket.on('disconnect', () => {
      // WebSocket disconnected
    });

    newSocket.on('new_notification', (notification: Notification) => {
      dispatch({ type: 'ADD_NOTIFICATION', payload: notification });

      // Show toast notification if enabled
      if (state.settings.enableToasts) {
        const shouldShow =
          !state.settings.criticalOnly ||
          notification.severity === 'critical' ||
          notification.severity === 'high';

        if (shouldShow) {
          showToastNotification(notification);
        }
      }

      // Show desktop notification if enabled and supported
      if (state.settings.enableDesktop && 'Notification' in window) {
        showDesktopNotification(notification);
      }

      // Play sound if enabled
      if (state.settings.enableSounds) {
        playNotificationSound(notification);
      }
    });

    newSocket.on('notification_updated', (data: { id: string; updates: Partial<Notification> }) => {
      dispatch({ type: 'UPDATE_NOTIFICATION', payload: data });
    });

    newSocket.on('notification_deleted', (id: string) => {
      dispatch({ type: 'REMOVE_NOTIFICATION', payload: id });
    });

    setSocket(newSocket);

    return () => {
      newSocket.close();
    };
  }, [state.settings]);

  // Load initial notifications
  useEffect(() => {
    const loadNotifications = async () => {
      try {
        dispatch({ type: 'SET_LOADING', payload: true });

        const [notificationsResponse, settingsResponse] = await Promise.all([
          axios.get('/api/notifications'),
          axios.get('/api/notifications/settings'),
        ]);

        dispatch({ type: 'SET_NOTIFICATIONS', payload: notificationsResponse.data });
        dispatch({ type: 'UPDATE_SETTINGS', payload: settingsResponse.data });
      } catch (error: any) {
        dispatch({ type: 'SET_ERROR', payload: error.message || 'Failed to load notifications' });
      } finally {
        dispatch({ type: 'SET_LOADING', payload: false });
      }
    };

    loadNotifications();
  }, []);

  // Request desktop notification permission
  useEffect(() => {
    if (state.settings.enableDesktop && 'Notification' in window) {
      if (Notification.permission === 'default') {
        Notification.requestPermission();
      }
    }
  }, [state.settings.enableDesktop]);

  const showToastNotification = (notification: Notification) => {
    const toastOptions = {
      duration: notification.severity === 'critical' ? 8000 : 4000,
      position: 'top-right' as const,
    };

    switch (notification.type) {
      case 'success':
        toast.success(notification.message, toastOptions);
        break;
      case 'warning':
        toast.error(notification.message, toastOptions);
        break;
      case 'error':
      case 'security':
        toast.error(notification.message, toastOptions);
        break;
      default:
        toast(notification.message, toastOptions);
    }
  };

  const showDesktopNotification = (notification: Notification) => {
    if (Notification.permission === 'granted') {
      const desktopNotification = new Notification(notification.title, {
        body: notification.message,
        icon: '/favicon.ico',
        tag: notification.id,
        requireInteraction: notification.severity === 'critical',
      });

      desktopNotification.onclick = () => {
        window.focus();
        markAsRead(notification.id);
        desktopNotification.close();
      };

      // Auto-close after 5 seconds unless critical
      if (notification.severity !== 'critical') {
        setTimeout(() => {
          desktopNotification.close();
        }, 5000);
      }
    }
  };

  const playNotificationSound = (notification: Notification) => {
    // Create audio element and play sound based on notification type
    const audio = new Audio();

    switch (notification.type) {
      case 'error':
      case 'security':
        audio.src = '/sounds/error.mp3';
        break;
      case 'warning':
        audio.src = '/sounds/warning.mp3';
        break;
      case 'success':
        audio.src = '/sounds/success.mp3';
        break;
      default:
        audio.src = '/sounds/notification.mp3';
    }

    audio.volume = 0.5;
    audio.play().catch(() => {
      // Ignore audio play errors (user interaction required)
    });
  };

  const markAsRead = async (id: string): Promise<void> => {
    try {
      await axios.patch(`/api/notifications/${id}/read`);
      dispatch({ type: 'MARK_AS_READ', payload: id });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to mark notification as read',
      });
      throw error;
    }
  };

  const markAllAsRead = async (): Promise<void> => {
    try {
      await axios.patch('/api/notifications/read-all');
      dispatch({ type: 'MARK_ALL_AS_READ' });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to mark all notifications as read',
      });
      throw error;
    }
  };

  const deleteNotification = async (id: string): Promise<void> => {
    try {
      await axios.delete(`/api/notifications/${id}`);
      dispatch({ type: 'REMOVE_NOTIFICATION', payload: id });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to delete notification',
      });
      throw error;
    }
  };

  const clearAllNotifications = async (): Promise<void> => {
    try {
      await axios.delete('/api/notifications');
      dispatch({ type: 'SET_NOTIFICATIONS', payload: [] });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to clear notifications',
      });
      throw error;
    }
  };

  const executeAction = async (notificationId: string, actionId: string): Promise<void> => {
    try {
      await axios.post(`/api/notifications/${notificationId}/actions/${actionId}`);
      // The notification will be updated via WebSocket
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to execute action',
      });
      throw error;
    }
  };

  const updateFilters = (filters: Partial<NotificationState['filters']>): void => {
    dispatch({ type: 'UPDATE_FILTERS', payload: filters });
  };

  const updateSettings = async (
    settings: Partial<NotificationState['settings']>
  ): Promise<void> => {
    try {
      await axios.patch('/api/notifications/settings', settings);
      dispatch({ type: 'UPDATE_SETTINGS', payload: settings });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to update settings',
      });
      throw error;
    }
  };

  const refreshNotifications = async (): Promise<void> => {
    try {
      const response = await axios.get('/api/notifications');
      dispatch({ type: 'SET_NOTIFICATIONS', payload: response.data });
    } catch (error: any) {
      dispatch({
        type: 'SET_ERROR',
        payload: error.response?.data?.message || 'Failed to refresh notifications',
      });
      throw error;
    }
  };

  const clearError = (): void => {
    dispatch({ type: 'CLEAR_ERROR' });
  };

  const showSuccess = (message: string): void => {
    toast.success(message, {
      duration: 4000,
      position: 'top-right',
    });
  };

  const showError = (message: string): void => {
    toast.error(message, {
      duration: 6000,
      position: 'top-right',
    });
  };

  const value: NotificationContextType = {
    ...state,
    markAsRead,
    markAllAsRead,
    deleteNotification,
    clearAllNotifications,
    executeAction,
    updateFilters,
    updateSettings,
    refreshNotifications,
    clearError,
    showSuccess,
    showError,
  };

  return <NotificationContext.Provider value={value}>{children}</NotificationContext.Provider>;
};

// Hook
export const useNotifications = (): NotificationContextType => {
  const context = useContext(NotificationContext);
  if (context === undefined) {
    throw new Error('useNotifications must be used within a NotificationProvider');
  }
  return context;
};
