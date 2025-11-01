import React from 'react';
import { createRoot } from 'react-dom/client';
import './index.css';
import App from './App';

// Performance monitoring (optional)
import { getCLS, getFID, getFCP, getLCP, getTTFB } from 'web-vitals';

// Get the root element
const container = document.getElementById('root');
if (!container) {
  throw new Error('Failed to find the root element');
}

// Create root and render app
const root = createRoot(container);

root.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);

// Performance monitoring function
function sendToAnalytics(metric: any) {
  // Send to analytics service (Google Analytics, etc.)
  if (process.env.NODE_ENV === 'production') {
    // Performance metric logged
    // Example: gtag('event', metric.name, { value: metric.value });
  }
}

// Measure and report web vitals
if (process.env.NODE_ENV === 'production') {
  getCLS(sendToAnalytics);
  getFID(sendToAnalytics);
  getFCP(sendToAnalytics);
  getLCP(sendToAnalytics);
  getTTFB(sendToAnalytics);
}

// Service Worker registration (optional)
if ('serviceWorker' in navigator && process.env.NODE_ENV === 'production') {
  window.addEventListener('load', () => {
    navigator.serviceWorker
      .register('/sw.js')
      .then(registration => {
        // SW registered successfully
      })
      .catch(registrationError => {
        // SW registration failed
      });
  });
}

// Hot Module Replacement (HMR) for development
if (process.env.NODE_ENV === 'development' && (module as any).hot) {
  (module as any).hot.accept('./App', () => {
    const NextApp = require('./App').default;
    root.render(
      <React.StrictMode>
        <NextApp />
      </React.StrictMode>
    );
  });
}