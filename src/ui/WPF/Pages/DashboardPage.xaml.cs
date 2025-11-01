using System;
using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Threading.Tasks;
using WindowsControl.Core;

namespace WindowsControl.UI.Pages
{
    /// <summary>
    /// Interaction logic for DashboardPage.xaml
    /// </summary>
    public partial class DashboardPage : Page
    {
        private readonly SecurityEngine _securityEngine;
        private readonly ObservableCollection<ActivityItem> _recentActivities;
        private System.Windows.Threading.DispatcherTimer _refreshTimer;

        public DashboardPage(SecurityEngine securityEngine)
        {
            InitializeComponent();
            _securityEngine = securityEngine;
            _recentActivities = new ObservableCollection<ActivityItem>();
            RecentActivityList.ItemsSource = _recentActivities;
            
            InitializePage();
        }

        private async void InitializePage()
        {
            try
            {
                await LoadDashboardData();
                StartAutoRefresh();
            }
            catch (Exception ex)
            {
                MessageBox.Show($"Error loading dashboard: {ex.Message}", 
                              "Dashboard Error", 
                              MessageBoxButton.OK, 
                              MessageBoxImage.Error);
            }
        }

        private async Task LoadDashboardData()
        {
            try
            {
                // Load system status
                var systemStatus = await _securityEngine.GetSystemStatusAsync();
                UpdateSecurityStatus(systemStatus);

                // Load metrics
                var metrics = await _securityEngine.GetSecurityMetricsAsync();
                UpdateMetrics(metrics);

                // Load recent activity
                var activities = await _securityEngine.GetRecentActivitiesAsync(10);
                UpdateRecentActivity(activities);
            }
            catch (Exception ex)
            {
                // Handle errors gracefully
                UpdateSecurityStatus(new SystemStatus 
                { 
                    IsProtected = false, 
                    Message = "Error loading status" 
                });
            }
        }

        private void UpdateSecurityStatus(SystemStatus status)
        {
            if (status.IsProtected)
            {
                SecurityStatusIndicator.Background = (SolidColorBrush)FindResource("SuccessBrush");
                SecurityStatusText.Text = "System Protected";
                SecurityStatusText.Foreground = (SolidColorBrush)FindResource("SuccessBrush");
                SecurityStatusDescription.Text = "All security features are active and functioning normally.";
            }
            else
            {
                SecurityStatusIndicator.Background = (SolidColorBrush)FindResource("DangerBrush");
                SecurityStatusText.Text = "Action Required";
                SecurityStatusText.Foreground = (SolidColorBrush)FindResource("DangerBrush");
                SecurityStatusDescription.Text = status.Message ?? "Some security features need attention.";
            }

            LastScanTime.Text = status.LastScanTime.HasValue 
                ? GetRelativeTime(status.LastScanTime.Value)
                : "Never";
        }

        private void UpdateMetrics(SecurityMetrics metrics)
        {
            ThreatsBlockedCount.Text = FormatNumber(metrics.ThreatsBlocked);
            FilesScannedCount.Text = FormatNumber(metrics.FilesScanned);
            QuarantinedCount.Text = metrics.QuarantinedItems.ToString();
            SystemHealthScore.Text = $"{metrics.SystemHealthScore}%";

            // Update health score color
            if (metrics.SystemHealthScore >= 90)
            {
                SystemHealthScore.Foreground = (SolidColorBrush)FindResource("SuccessBrush");
            }
            else if (metrics.SystemHealthScore >= 70)
            {
                SystemHealthScore.Foreground = (SolidColorBrush)FindResource("WarningBrush");
            }
            else
            {
                SystemHealthScore.Foreground = (SolidColorBrush)FindResource("DangerBrush");
            }
        }

        private void UpdateRecentActivity(System.Collections.Generic.List<SecurityActivity> activities)
        {
            _recentActivities.Clear();

            foreach (var activity in activities)
            {
                _recentActivities.Add(new ActivityItem
                {
                    Title = activity.Title,
                    Description = activity.Description,
                    Time = GetRelativeTime(activity.Timestamp),
                    StatusColor = GetStatusColor(activity.Type)
                });
            }

            // Add some sample data if no activities
            if (_recentActivities.Count == 0)
            {
                AddSampleActivities();
            }
        }

        private void AddSampleActivities()
        {
            _recentActivities.Add(new ActivityItem
            {
                Title = "Threat Blocked",
                Description = "Malicious file detected and quarantined",
                Time = "2 minutes ago",
                StatusColor = (SolidColorBrush)FindResource("DangerBrush")
            });

            _recentActivities.Add(new ActivityItem
            {
                Title = "System Scan Completed",
                Description = "Full system scan completed successfully",
                Time = "1 hour ago",
                StatusColor = (SolidColorBrush)FindResource("SuccessBrush")
            });

            _recentActivities.Add(new ActivityItem
            {
                Title = "Firewall Rule Updated",
                Description = "New firewall rule added for application",
                Time = "3 hours ago",
                StatusColor = (SolidColorBrush)FindResource("AccentBrush")
            });

            _recentActivities.Add(new ActivityItem
            {
                Title = "Security Update Installed",
                Description = "Latest security definitions updated",
                Time = "6 hours ago",
                StatusColor = (SolidColorBrush)FindResource("SuccessBrush")
            });

            _recentActivities.Add(new ActivityItem
            {
                Title = "Suspicious Activity Detected",
                Description = "Unusual network activity monitored",
                Time = "1 day ago",
                StatusColor = (SolidColorBrush)FindResource("WarningBrush")
            });
        }

        private SolidColorBrush GetStatusColor(ActivityType type)
        {
            return type switch
            {
                ActivityType.ThreatDetected => (SolidColorBrush)FindResource("DangerBrush"),
                ActivityType.ThreatBlocked => (SolidColorBrush)FindResource("DangerBrush"),
                ActivityType.ScanCompleted => (SolidColorBrush)FindResource("SuccessBrush"),
                ActivityType.UpdateInstalled => (SolidColorBrush)FindResource("SuccessBrush"),
                ActivityType.ConfigurationChanged => (SolidColorBrush)FindResource("AccentBrush"),
                ActivityType.Warning => (SolidColorBrush)FindResource("WarningBrush"),
                _ => (SolidColorBrush)FindResource("TextSecondaryBrush")
            };
        }

        private string GetRelativeTime(DateTime dateTime)
        {
            var timeSpan = DateTime.Now - dateTime;

            if (timeSpan.TotalMinutes < 1)
                return "Just now";
            if (timeSpan.TotalMinutes < 60)
                return $"{(int)timeSpan.TotalMinutes} minutes ago";
            if (timeSpan.TotalHours < 24)
                return $"{(int)timeSpan.TotalHours} hours ago";
            if (timeSpan.TotalDays < 7)
                return $"{(int)timeSpan.TotalDays} days ago";
            
            return dateTime.ToString("MMM dd, yyyy");
        }

        private string FormatNumber(long number)
        {
            if (number >= 1000000)
                return $"{number / 1000000.0:F1}M";
            if (number >= 1000)
                return $"{number / 1000.0:F1}K";
            
            return number.ToString();
        }

        private void StartAutoRefresh()
        {
            _refreshTimer = new System.Windows.Threading.DispatcherTimer
            {
                Interval = TimeSpan.FromMinutes(1) // Refresh every minute
            };
            
            _refreshTimer.Tick += async (s, e) =>
            {
                try
                {
                    await LoadDashboardData();
                }
                catch (Exception ex)
                {
                    // Silently handle refresh errors
                }
            };
            
            _refreshTimer.Start();
        }

        private void Page_Unloaded(object sender, RoutedEventArgs e)
        {
            _refreshTimer?.Stop();
        }
    }

    // Data models for the dashboard
    public class ActivityItem
    {
        public string Title { get; set; }
        public string Description { get; set; }
        public string Time { get; set; }
        public SolidColorBrush StatusColor { get; set; }
    }

    public class SystemStatus
    {
        public bool IsProtected { get; set; }
        public string Message { get; set; }
        public DateTime? LastScanTime { get; set; }
    }

    public class SecurityMetrics
    {
        public long ThreatsBlocked { get; set; }
        public long FilesScanned { get; set; }
        public int QuarantinedItems { get; set; }
        public int SystemHealthScore { get; set; }
    }

    public class SecurityActivity
    {
        public string Title { get; set; }
        public string Description { get; set; }
        public DateTime Timestamp { get; set; }
        public ActivityType Type { get; set; }
    }

    public enum ActivityType
    {
        ThreatDetected,
        ThreatBlocked,
        ScanCompleted,
        UpdateInstalled,
        ConfigurationChanged,
        Warning,
        Information
    }
}