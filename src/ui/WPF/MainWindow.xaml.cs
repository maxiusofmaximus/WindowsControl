using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Threading.Tasks;
using WindowsControl.Core;
using WindowsControl.UI.Pages;

namespace WindowsControl.UI
{
    /// <summary>
    /// Interaction logic for MainWindow.xaml
    /// </summary>
    public partial class MainWindow : Window
    {
        private readonly SecurityEngine _securityEngine;
        private Button _currentActiveButton;

        public MainWindow()
        {
            InitializeComponent();
            _securityEngine = new SecurityEngine();
            InitializeApplication();
            NavigateToDashboard();
        }

        private async void InitializeApplication()
        {
            try
            {
                // Initialize security engine
                await _securityEngine.InitializeAsync();
                
                // Update status
                UpdateSystemStatus();
                
                // Start background monitoring
                StartBackgroundMonitoring();
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Error initializing application: {ex.Message}", 
                              "Initialization Error", 
                              MessageBoxButton.OK, 
                              MessageBoxImage.Error);
            }
        }

        private void NavigateToPage(object sender, RoutedEventArgs e)
        {
            if (sender is Button button)
            {
                // Update active button styling
                SetActiveButton(button);

                // Navigate based on button name
                switch (button.Name)
                {
                    case "DashboardButton":
                        NavigateToDashboard();
                        break;
                    case "RealTimeProtectionButton":
                        NavigateToRealTimeProtection();
                        break;
                    case "ScanButton":
                        NavigateToScan();
                        break;
                    case "QuarantineButton":
                        NavigateToQuarantine();
                        break;
                    case "FirewallButton":
                        NavigateToFirewall();
                        break;
                    case "UpdatesButton":
                        NavigateToUpdates();
                        break;
                    case "ReportsButton":
                        NavigateToReports();
                        break;
                    case "SettingsButton":
                        NavigateToSettings();
                        break;
                }
            }
        }

        private void SetActiveButton(Button activeButton)
        {
            // Reset previous active button
            if (_currentActiveButton != null)
            {
                _currentActiveButton.Background = Brushes.Transparent;
            }

            // Set new active button
            _currentActiveButton = activeButton;
            activeButton.Background = (SolidColorBrush)FindResource("SecondaryBrush");
        }

        private void NavigateToDashboard()
        {
            PageTitle.Text = "Dashboard";
            PageSubtitle.Text = "System Overview";
            MainFrame.Navigate(new DashboardPage(_securityEngine));
            SetActiveButton(DashboardButton);
        }

        private void NavigateToRealTimeProtection()
        {
            PageTitle.Text = "Real-time Protection";
            PageSubtitle.Text = "Active Security Monitoring";
            MainFrame.Navigate(new RealTimeProtectionPage(_securityEngine));
        }

        private void NavigateToScan()
        {
            PageTitle.Text = "Scan & Analysis";
            PageSubtitle.Text = "System Security Scan";
            MainFrame.Navigate(new ScanPage(_securityEngine));
        }

        private void NavigateToQuarantine()
        {
            PageTitle.Text = "Quarantine";
            PageSubtitle.Text = "Isolated Threats";
            MainFrame.Navigate(new QuarantinePage(_securityEngine));
        }

        private void NavigateToFirewall()
        {
            PageTitle.Text = "Firewall";
            PageSubtitle.Text = "Network Protection";
            MainFrame.Navigate(new FirewallPage(_securityEngine));
        }

        private void NavigateToUpdates()
        {
            PageTitle.Text = "Updates";
            PageSubtitle.Text = "Security Updates & Patches";
            MainFrame.Navigate(new UpdatesPage(_securityEngine));
        }

        private void NavigateToReports()
        {
            PageTitle.Text = "Reports";
            PageSubtitle.Text = "Security Analytics";
            MainFrame.Navigate(new ReportsPage(_securityEngine));
        }

        private void NavigateToSettings()
        {
            PageTitle.Text = "Settings";
            PageSubtitle.Text = "Application Configuration";
            MainFrame.Navigate(new SettingsPage(_securityEngine));
        }

        private async void QuickScan(object sender, RoutedEventArgs e)
        {
            try
            {
                StatusBarText.Text = "Starting quick scan...";
                
                var scanResult = await _securityEngine.PerformQuickScanAsync();
                
                StatusBarText.Text = $"Quick scan completed. {scanResult.ThreatsFound} threats found.";
                
                if (scanResult.ThreatsFound > 0)
                {
                    var result = MessageBox.Show(
                        $"Quick scan found {scanResult.ThreatsFound} threats. View details?",
                        "Scan Complete",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Warning);
                    
                    if (result == MessageBoxResult.Yes)
                    {
                        NavigateToScan();
                    }
                }
            }
            catch (Exception ex)
            {
                StatusBarText.Text = "Quick scan failed.";
                MessageBox.Show($"Error during quick scan: {ex.Message}", 
                              "Scan Error", 
                              MessageBoxButton.OK, 
                              MessageBoxImage.Error);
            }
        }

        private async void FullScan(object sender, RoutedEventArgs e)
        {
            try
            {
                var result = MessageBox.Show(
                    "Full scan may take several minutes. Continue?",
                    "Full Scan",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);

                if (result == MessageBoxResult.Yes)
                {
                    StatusBarText.Text = "Starting full scan...";
                    NavigateToScan();
                    
                    // The scan page will handle the actual scanning
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Error starting full scan: {ex.Message}", 
                              "Scan Error", 
                              MessageBoxButton.OK, 
                              MessageBoxImage.Error);
            }
        }

        private void UpdateSystemStatus()
        {
            try
            {
                var status = _securityEngine.GetSystemStatus();
                
                // Update status indicator
                if (status.IsProtected)
                {
                    StatusText.Text = "Protected";
                    var statusBorder = StatusText.Parent as Border;
                    if (statusBorder != null)
                    {
                        statusBorder.Background = (SolidColorBrush)FindResource("SuccessBrush");
                    }
                }
                else
                {
                    StatusText.Text = "At Risk";
                    var statusBorder = StatusText.Parent as Border;
                    if (statusBorder != null)
                    {
                        statusBorder.Background = (SolidColorBrush)FindResource("DangerBrush");
                    }
                }

                // Update last update time
                LastUpdateText.Text = $"Last Update: {status.LastUpdateTime:MMM dd, HH:mm}";
                
                // Update status bar
                StatusBarText.Text = status.IsProtected ? "System protected" : "Action required";
            }
            catch (Exception ex)
            {
                StatusBarText.Text = "Error checking system status";
            }
        }

        private async void StartBackgroundMonitoring()
        {
            try
            {
                // Start real-time monitoring
                await _securityEngine.StartRealTimeMonitoringAsync();
                
                // Subscribe to security events
                _securityEngine.ThreatDetected += OnThreatDetected;
                _securityEngine.StatusChanged += OnStatusChanged;
                
                // Update status every 30 seconds
                var timer = new System.Windows.Threading.DispatcherTimer
                {
                    Interval = TimeSpan.FromSeconds(30)
                };
                timer.Tick += (s, e) => UpdateSystemStatus();
                timer.Start();
            }
            catch (Exception ex)
            {
                StatusBarText.Text = "Background monitoring failed to start";
            }
        }

        private void OnThreatDetected(object sender, ThreatDetectedEventArgs e)
        {
            Dispatcher.Invoke(() =>
            {
                var result = MessageBox.Show(
                    $"Threat detected: {e.ThreatName}\nLocation: {e.FilePath}\n\nTake action?",
                    "Threat Detected",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);

                if (result == MessageBoxResult.Yes)
                {
                    NavigateToScan();
                }
            });
        }

        private void OnStatusChanged(object sender, StatusChangedEventArgs e)
        {
            Dispatcher.Invoke(() =>
            {
                UpdateSystemStatus();
            });
        }

        protected override void OnClosed(EventArgs e)
        {
            try
            {
                // Cleanup
                _securityEngine?.Dispose();
            }
            catch (Exception ex)
            {
                // Log error but don't prevent shutdown
            }
            
            base.OnClosed(e);
        }

        private void Window_Loaded(object sender, RoutedEventArgs e)
        {
            // Check for updates on startup
            Task.Run(async () =>
            {
                try
                {
                    var updateAvailable = await _securityEngine.CheckForUpdatesAsync();
                    if (updateAvailable)
                    {
                        Dispatcher.Invoke(() =>
                        {
                            var result = MessageBox.Show(
                                "Security updates are available. Install now?",
                                "Updates Available",
                                MessageBoxButton.YesNo,
                                MessageBoxImage.Information);

                            if (result == MessageBoxResult.Yes)
                            {
                                NavigateToUpdates();
                            }
                        });
                    }
                }
                catch (Exception ex)
                {
                    // Silently handle update check errors
                }
            });
        }
    }

    // Event argument classes
    public class ThreatDetectedEventArgs : EventArgs
    {
        public string ThreatName { get; set; }
        public string FilePath { get; set; }
        public ThreatLevel Level { get; set; }
    }

    public class StatusChangedEventArgs : EventArgs
    {
        public bool IsProtected { get; set; }
        public string Message { get; set; }
    }

    public enum ThreatLevel
    {
        Low,
        Medium,
        High,
        Critical
    }
}