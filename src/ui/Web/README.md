# WindowsControl Web Dashboard

A modern, responsive web dashboard for the WindowsControl Security Suite built with React, TypeScript, and Material-UI.

## Features

- 🔐 **Secure Authentication** - JWT-based authentication with refresh tokens
- 📊 **Real-time Dashboard** - Live system monitoring and security metrics
- 🛡️ **Security Management** - Threat detection, quarantine, and protection modules
- 🔥 **Firewall Control** - Advanced firewall rules and profile management
- 📈 **Analytics & Reports** - Comprehensive security reports and analytics
- 🚨 **Incident Response** - Security incident tracking and management
- 🔍 **Threat Hunting** - Advanced threat detection and analysis
- 📱 **Responsive Design** - Works seamlessly on desktop, tablet, and mobile
- 🌙 **Dark Mode** - Built-in dark/light theme support
- 🔔 **Real-time Notifications** - WebSocket-based live notifications

## Technology Stack

- **Frontend Framework**: React 18 with TypeScript
- **UI Library**: Material-UI (MUI) v5
- **State Management**: React Context API with useReducer
- **Routing**: React Router v6
- **HTTP Client**: Axios with interceptors
- **WebSocket**: Socket.io-client for real-time updates
- **Charts**: Recharts for data visualization
- **Forms**: React Hook Form with Yup validation
- **Animations**: Framer Motion
- **Date Handling**: date-fns
- **Code Quality**: ESLint, Prettier, TypeScript

## Project Structure

```
src/
├── components/          # Reusable UI components
│   ├── SystemStatus/   # System status indicators
│   └── Notifications/  # Notification components
├── contexts/           # React contexts for state management
│   ├── AuthContext.tsx
│   ├── SecurityContext.tsx
│   └── NotificationContext.tsx
├── hooks/              # Custom React hooks
├── pages/              # Page components
│   ├── Dashboard/      # Main dashboard
│   ├── Login/          # Authentication
│   ├── Protection/     # Security protection
│   ├── Scan/           # Malware scanning
│   ├── Quarantine/     # Quarantined items
│   ├── Firewall/       # Firewall management
│   ├── Updates/        # System updates
│   ├── Reports/        # Security reports
│   ├── Settings/       # Application settings
│   ├── ThreatHunting/  # Advanced threat detection
│   ├── IncidentResponse/ # Security incidents
│   └── Monitoring/     # System monitoring
├── theme/              # Material-UI theme configuration
├── utils/              # Utility functions and constants
│   ├── api.ts          # API client configuration
│   └── constants.ts    # Application constants
├── types/              # TypeScript type definitions
└── assets/             # Static assets
```

## Getting Started

### Prerequisites

- Node.js 16+ and npm/yarn
- WindowsControl backend API running on port 8080

### Installation

1. **Clone the repository**
   ```bash
   git clone <repository-url>
   cd WindowsControl/src/ui/Web
   ```

2. **Install dependencies**
   ```bash
   npm install
   # or
   yarn install
   ```

3. **Environment Configuration**
   ```bash
   cp .env.example .env
   ```
   
   Edit `.env` file with your configuration:
   ```env
   REACT_APP_API_URL=http://localhost:8080/api
   REACT_APP_WS_URL=ws://localhost:8080/ws
   ```

4. **Start the development server**
   ```bash
   npm start
   # or
   yarn start
   ```

   The application will open at `http://localhost:3000`

### Available Scripts

- `npm start` - Start development server
- `npm build` - Build for production
- `npm test` - Run tests
- `npm run lint` - Run ESLint
- `npm run lint:fix` - Fix ESLint issues
- `npm run format` - Format code with Prettier
- `npm run type-check` - Run TypeScript type checking
- `npm run analyze` - Analyze bundle size

## API Integration

The web dashboard communicates with the WindowsControl backend API through:

- **REST API**: For standard CRUD operations
- **WebSocket**: For real-time updates and notifications

### API Endpoints

- `POST /api/auth/login` - User authentication
- `GET /api/system/status` - System status
- `GET /api/security/metrics` - Security metrics
- `POST /api/security/scan/start` - Start security scan
- `GET /api/quarantine/items` - Quarantined items
- `GET /api/firewall/rules` - Firewall rules
- And many more...

### WebSocket Events

- `system_status_update` - System status changes
- `threat_detected` - New threat detection
- `scan_progress` - Scan progress updates
- `new_notification` - New notifications
- `new_incident` - Security incidents

## Authentication

The application uses JWT-based authentication with:

- **Access Tokens**: Short-lived tokens for API requests
- **Refresh Tokens**: Long-lived tokens for token renewal
- **Automatic Refresh**: Tokens are automatically refreshed before expiration
- **Secure Storage**: Tokens are stored in localStorage with proper cleanup

## State Management

State is managed using React Context API with useReducer for:

- **AuthContext**: User authentication and session management
- **SecurityContext**: Security status, metrics, and operations
- **NotificationContext**: Real-time notifications and alerts

## Responsive Design

The dashboard is fully responsive and optimized for:

- **Desktop**: Full-featured dashboard with sidebar navigation
- **Tablet**: Collapsible sidebar with touch-friendly controls
- **Mobile**: Bottom navigation with optimized layouts

## Security Features

- **Content Security Policy**: Strict CSP headers
- **XSS Protection**: Built-in XSS protection
- **CSRF Protection**: CSRF token validation
- **Secure Headers**: Security-focused HTTP headers
- **Input Validation**: Client-side and server-side validation

## Performance Optimization

- **Code Splitting**: Lazy loading of route components
- **Bundle Analysis**: Bundle size monitoring
- **Memoization**: React.memo and useMemo for performance
- **Virtual Scrolling**: For large data lists
- **Image Optimization**: Optimized image loading

## Browser Support

- Chrome 90+
- Firefox 88+
- Safari 14+
- Edge 90+

## Development Guidelines

### Code Style

- Use TypeScript for type safety
- Follow ESLint and Prettier configurations
- Use functional components with hooks
- Implement proper error boundaries
- Write meaningful commit messages

### Component Guidelines

- Keep components small and focused
- Use proper TypeScript interfaces
- Implement proper error handling
- Add loading and empty states
- Use Material-UI components consistently

### State Management

- Use Context API for global state
- Keep local state when possible
- Implement proper error handling
- Use proper TypeScript types

## Testing

```bash
# Run all tests
npm test

# Run tests in watch mode
npm test -- --watch

# Run tests with coverage
npm test -- --coverage
```

## Building for Production

```bash
# Build the application
npm run build

# Serve the built application
npm run serve
```

The build artifacts will be stored in the `build/` directory.

## Deployment

The application can be deployed to:

- **Static Hosting**: Netlify, Vercel, GitHub Pages
- **CDN**: AWS CloudFront, Azure CDN
- **Web Server**: Nginx, Apache
- **Container**: Docker with nginx

### Docker Deployment

```dockerfile
FROM node:16-alpine as build
WORKDIR /app
COPY package*.json ./
RUN npm ci --only=production
COPY . .
RUN npm run build

FROM nginx:alpine
COPY --from=build /app/build /usr/share/nginx/html
COPY nginx.conf /etc/nginx/nginx.conf
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Run linting and tests
6. Submit a pull request

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Support

For support and questions:

- Create an issue in the repository
- Check the documentation
- Contact the development team

---

**WindowsControl Web Dashboard** - Advanced Security Management Interface