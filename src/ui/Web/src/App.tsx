import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { SnackbarProvider } from 'notistack';
import { motion, AnimatePresence } from 'framer-motion';

// Contexts
import { AppThemeProvider } from './contexts/ThemeContext';
import { AuthProvider } from './contexts/AuthContext';
import { SecurityProvider } from './contexts/SecurityContext';
import { NotificationProvider } from './contexts/NotificationContext';

// Components
import Layout from './components/Layout/Layout';
import Login from './pages/Login/Login';
import Dashboard from './pages/Dashboard/Dashboard';

// Hooks
import { useAuth } from './hooks/useAuth';

// Utils
import { ROUTES } from './utils/constants';

// Lazy load pages for better performance
const Protection = React.lazy(() => import('./pages/Protection/Protection'));
const Scan = React.lazy(() => import('./pages/Scan/Scan'));
const Quarantine = React.lazy(() => import('./pages/Quarantine/Quarantine'));
const Firewall = React.lazy(() => import('./pages/Firewall/Firewall'));
const Updates = React.lazy(() => import('./pages/Updates/Updates'));
const Reports = React.lazy(() => import('./pages/Reports/Reports'));
const Settings = React.lazy(() => import('./pages/Settings/Settings'));
const ThreatHunting = React.lazy(() => import('./pages/ThreatHunting/ThreatHunting'));
const IncidentResponse = React.lazy(() => import('./pages/IncidentResponse/IncidentResponse'));
const Monitoring = React.lazy(() => import('./pages/Monitoring/Monitoring'));

// Loading component
const LoadingSpinner: React.FC = () => (
  <motion.div
    initial={{ opacity: 0 }}
    animate={{ opacity: 1 }}
    exit={{ opacity: 0 }}
    className="flex items-center justify-center min-h-screen"
  >
    <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-primary"></div>
  </motion.div>
);

// Protected Route component
const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { isAuthenticated, isLoading } = useAuth();

  if (isLoading) {
    return <LoadingSpinner />;
  }

  if (!isAuthenticated) {
    return <Navigate to={ROUTES.LOGIN} replace />;
  }

  return <>{children}</>;
};

// Public Route component (redirects to dashboard if authenticated)
const PublicRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { isAuthenticated, isLoading } = useAuth();

  if (isLoading) {
    return <LoadingSpinner />;
  }

  if (isAuthenticated) {
    return <Navigate to={ROUTES.DASHBOARD} replace />;
  }

  return <>{children}</>;
};

// App Routes component
const AppRoutes: React.FC = () => {
  return (
    <AnimatePresence mode="wait">
      <Routes>
        {/* Public Routes */}
        <Route
          path={ROUTES.LOGIN}
          element={
            <PublicRoute>
              <Login />
            </PublicRoute>
          }
        />

        {/* Protected Routes */}
        <Route
          path="/*"
          element={
            <ProtectedRoute>
              <Layout>
                <React.Suspense fallback={<LoadingSpinner />}>
                  <Routes>
                    <Route path={ROUTES.DASHBOARD} element={<Dashboard />} />
                    <Route path={ROUTES.PROTECTION} element={<Protection />} />
                    <Route path={ROUTES.SCAN} element={<Scan />} />
                    <Route path={ROUTES.QUARANTINE} element={<Quarantine />} />
                    <Route path={ROUTES.FIREWALL} element={<Firewall />} />
                    <Route path={ROUTES.UPDATES} element={<Updates />} />
                    <Route path={ROUTES.REPORTS} element={<Reports />} />
                    <Route path={ROUTES.SETTINGS} element={<Settings />} />
                    <Route path={ROUTES.THREAT_HUNTING} element={<ThreatHunting />} />
                    <Route path={ROUTES.INCIDENT_RESPONSE} element={<IncidentResponse />} />
                    <Route path={ROUTES.MONITORING} element={<Monitoring />} />

                    {/* Default redirect */}
                    <Route path="/" element={<Navigate to={ROUTES.DASHBOARD} replace />} />

                    {/* 404 - Not Found */}
                    <Route
                      path="*"
                      element={
                        <motion.div
                          initial={{ opacity: 0, y: 20 }}
                          animate={{ opacity: 1, y: 0 }}
                          exit={{ opacity: 0, y: -20 }}
                          className="flex flex-col items-center justify-center min-h-screen text-center"
                        >
                          <h1 className="text-6xl font-bold text-gray-400 mb-4">404</h1>
                          <h2 className="text-2xl font-semibold text-gray-600 mb-2">
                            Page Not Found
                          </h2>
                          <p className="text-gray-500 mb-8">
                            The page you're looking for doesn't exist.
                          </p>
                          <button
                            onClick={() => window.history.back()}
                            className="px-6 py-3 bg-primary text-white rounded-lg hover:bg-primary-dark transition-colors"
                          >
                            Go Back
                          </button>
                        </motion.div>
                      }
                    />
                  </Routes>
                </React.Suspense>
              </Layout>
            </ProtectedRoute>
          }
        />
      </Routes>
    </AnimatePresence>
  );
};

// Main App component
const App: React.FC = () => {
  return (
    <AppThemeProvider>
      <SnackbarProvider
        maxSnack={3}
        anchorOrigin={{
          vertical: 'top',
          horizontal: 'right',
        }}
        autoHideDuration={5000}
        dense
        preventDuplicate
      >
        <AuthProvider>
          <SecurityProvider>
            <NotificationProvider>
              <Router>
                <div className="App">
                  <AppRoutes />
                </div>
              </Router>
            </NotificationProvider>
          </SecurityProvider>
        </AuthProvider>
      </SnackbarProvider>
    </AppThemeProvider>
  );
};

export default App;