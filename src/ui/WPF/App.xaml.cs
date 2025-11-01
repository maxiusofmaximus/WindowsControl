using System;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using WindowsControl.Core;
using WindowsControl.Core.Logging;

namespace WindowsControl.UI
{
    /// <summary>
    /// Interaction logic for App.xaml
    /// </summary>
    public partial class App : Application
    {
        private ILogger _logger;

        protected override void OnStartup(StartupEventArgs e)
        {
            try
            {
                // Initialize logging
                InitializeLogging();

                // Set up global exception handling
                SetupExceptionHandling();

                // Check if application is already running
                if (IsApplicationAlreadyRunning())
                {
                    MessageBox.Show("Windows Control is already running.", 
                                  "Application Already Running", 
                                  MessageBoxButton.OK, 
                                  MessageBoxImage.Information);
                    Shutdown();
                    return;
                }

                // Check administrator privileges
                if (!IsRunningAsAdministrator())
                {
                    var result = MessageBox.Show(
                        "Windows Control requires administrator privileges to function properly.\n\nRestart as administrator?",
                        "Administrator Privileges Required",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Warning);

                    if (result == MessageBoxResult.Yes)
                    {
                        RestartAsAdministrator();
                    }
                    
                    Shutdown();
                    return;
                }

                // Initialize core services
                InitializeCoreServices();

                _logger?.LogInformation("Windows Control application started successfully");

                base.OnStartup(e);
            }
            catch (Exception ex)
            {
                HandleStartupError(ex);
            }
        }

        private void InitializeLogging()
        {
            try
            {
                var logPath = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "WindowsControl",
                    "Logs");

                Directory.CreateDirectory(logPath);

                _logger = new FileLogger(Path.Combine(logPath, "WindowsControl.log"));
            }
            catch (Exception ex)
            {
                // Fallback to console logging if file logging fails
                _logger = new ConsoleLogger();
                _logger?.LogError($"Failed to initialize file logging: {ex.Message}");
            }
        }

        private void SetupExceptionHandling()
        {
            // Handle unhandled exceptions in the main UI thread
            DispatcherUnhandledException += OnDispatcherUnhandledException;

            // Handle unhandled exceptions in background threads
            AppDomain.CurrentDomain.UnhandledException += OnUnhandledException;

            // Handle unhandled exceptions in tasks
            TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
        }

        private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
        {
            try
            {
                _logger?.LogError($"Unhandled UI exception: {e.Exception}");

                var result = MessageBox.Show(
                    $"An unexpected error occurred:\n\n{e.Exception.Message}\n\nContinue running the application?",
                    "Unexpected Error",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Error);

                if (result == MessageBoxResult.Yes)
                {
                    e.Handled = true; // Continue running
                }
                else
                {
                    Shutdown(); // Close application
                }
            }
            catch (Exception ex)
            {
                // Last resort error handling
                MessageBox.Show($"Critical error in exception handler: {ex.Message}", 
                              "Critical Error", 
                              MessageBoxButton.OK, 
                              MessageBoxImage.Error);
                Shutdown();
            }
        }

        private void OnUnhandledException(object sender, UnhandledExceptionEventArgs e)
        {
            try
            {
                var exception = e.ExceptionObject as Exception;
                _logger?.LogError($"Unhandled background exception: {exception}");

                if (e.IsTerminating)
                {
                    MessageBox.Show(
                        $"A critical error occurred and the application must close:\n\n{exception?.Message}",
                        "Critical Error",
                        MessageBoxButton.OK,
                        MessageBoxImage.Error);
                }
            }
            catch (Exception ex)
            {
                // Last resort
                MessageBox.Show($"Critical error: {ex.Message}", "Critical Error", 
                              MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void OnUnobservedTaskException(object sender, UnobservedTaskExceptionEventArgs e)
        {
            try
            {
                _logger?.LogError($"Unobserved task exception: {e.Exception}");
                e.SetObserved(); // Prevent the process from terminating
            }
            catch (Exception ex)
            {
                _logger?.LogError($"Error handling unobserved task exception: {ex}");
            }
        }

        private bool IsApplicationAlreadyRunning()
        {
            try
            {
                var currentProcess = System.Diagnostics.Process.GetCurrentProcess();
                var processes = System.Diagnostics.Process.GetProcessesByName(currentProcess.ProcessName);

                return processes.Length > 1;
            }
            catch (Exception ex)
            {
                _logger?.LogError($"Error checking if application is already running: {ex.Message}");
                return false;
            }
        }

        private bool IsRunningAsAdministrator()
        {
            try
            {
                var identity = System.Security.Principal.WindowsIdentity.GetCurrent();
                var principal = new System.Security.Principal.WindowsPrincipal(identity);
                return principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch (Exception ex)
            {
                _logger?.LogError($"Error checking administrator privileges: {ex.Message}");
                return false;
            }
        }

        private void RestartAsAdministrator()
        {
            try
            {
                var startInfo = new System.Diagnostics.ProcessStartInfo
                {
                    FileName = System.Reflection.Assembly.GetExecutingAssembly().Location,
                    UseShellExecute = true,
                    Verb = "runas" // Request elevation
                };

                System.Diagnostics.Process.Start(startInfo);
            }
            catch (Exception ex)
            {
                _logger?.LogError($"Error restarting as administrator: {ex.Message}");
                MessageBox.Show(
                    "Failed to restart as administrator. Please manually run the application as administrator.",
                    "Restart Failed",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }

        private void InitializeCoreServices()
        {
            try
            {
                // Initialize security engine and other core services
                // This would typically involve dependency injection setup
                _logger?.LogInformation("Core services initialized successfully");
            }
            catch (Exception ex)
            {
                _logger?.LogError($"Error initializing core services: {ex.Message}");
                throw;
            }
        }

        private void HandleStartupError(Exception ex)
        {
            try
            {
                _logger?.LogError($"Startup error: {ex}");

                MessageBox.Show(
                    $"Failed to start Windows Control:\n\n{ex.Message}\n\nPlease check the logs for more details.",
                    "Startup Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
            catch (Exception logEx)
            {
                // Last resort error handling
                MessageBox.Show(
                    $"Critical startup error: {ex.Message}\n\nLogging error: {logEx.Message}",
                    "Critical Startup Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
            finally
            {
                Shutdown();
            }
        }

        protected override void OnExit(ExitEventArgs e)
        {
            try
            {
                _logger?.LogInformation("Windows Control application shutting down");
                
                // Cleanup resources
                _logger?.Dispose();
            }
            catch (Exception ex)
            {
                // Don't prevent shutdown due to cleanup errors
                System.Diagnostics.Debug.WriteLine($"Error during shutdown: {ex.Message}");
            }

            base.OnExit(e);
        }
    }

    // Simple logger interfaces for the UI layer
    public interface ILogger : IDisposable
    {
        void LogInformation(string message);
        void LogWarning(string message);
        void LogError(string message);
    }

    public class FileLogger : ILogger
    {
        private readonly string _logPath;
        private readonly object _lock = new object();

        public FileLogger(string logPath)
        {
            _logPath = logPath;
        }

        public void LogInformation(string message)
        {
            WriteLog("INFO", message);
        }

        public void LogWarning(string message)
        {
            WriteLog("WARN", message);
        }

        public void LogError(string message)
        {
            WriteLog("ERROR", message);
        }

        private void WriteLog(string level, string message)
        {
            try
            {
                lock (_lock)
                {
                    var logEntry = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} [{level}] {message}{Environment.NewLine}";
                    File.AppendAllText(_logPath, logEntry);
                }
            }
            catch (Exception)
            {
                // Silently handle logging errors to prevent infinite loops
            }
        }

        public void Dispose()
        {
            // Nothing to dispose for file logger
        }
    }

    public class ConsoleLogger : ILogger
    {
        public void LogInformation(string message)
        {
            Console.WriteLine($"[INFO] {message}");
        }

        public void LogWarning(string message)
        {
            Console.WriteLine($"[WARN] {message}");
        }

        public void LogError(string message)
        {
            Console.WriteLine($"[ERROR] {message}");
        }

        public void Dispose()
        {
            // Nothing to dispose for console logger
        }
    }
}