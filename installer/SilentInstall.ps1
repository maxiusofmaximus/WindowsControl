# Windows Control - Silent Installation Script
# This script performs automated silent installation for enterprise deployments

param(
    [Parameter(Mandatory=$false)]
    [string]$MSIPath,
    
    [Parameter(Mandatory=$false)]
    [string]$InstallPath = "${env:ProgramFiles}\Windows Control",
    
    [Parameter(Mandatory=$false)]
    [string]$LogPath = "${env:TEMP}\WindowsControl_Install.log",
    
    [Parameter(Mandatory=$false)]
    [ValidateSet("Install", "Uninstall", "Repair", "Update")]
    [string]$Action = "Install",
    
    [Parameter(Mandatory=$false)]
    [string]$ConfigFile,
    
    [Parameter(Mandatory=$false)]
    [switch]$NoReboot,
    
    [Parameter(Mandatory=$false)]
    [switch]$Force,
    
    [Parameter(Mandatory=$false)]
    [switch]$SkipPrerequisites,
    
    [Parameter(Mandatory=$false)]
    [switch]$Verbose
)

# Script configuration
$ErrorActionPreference = "Stop"
$ScriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path

# Installation configuration
$Config = @{
    ProductName = "Windows Control Security Suite"
    ProductCode = "{87654321-4321-4321-4321-210987654321}"
    MinWindowsVersion = "10.0.19041"  # Windows 10 20H1
    RequiredMemoryGB = 4
    RequiredDiskSpaceGB = 2
    RequiredServices = @("RpcSs", "EventLog", "Winmgmt")
    BlockedProcesses = @("kaspersky", "avast", "norton", "mcafee", "bitdefender")
}

# Logging function
function Write-Log {
    param(
        [string]$Message,
        [ValidateSet("INFO", "WARNING", "ERROR", "SUCCESS")]
        [string]$Level = "INFO"
    )
    
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logMessage = "[$timestamp] [$Level] $Message"
    
    # Console output with colors
    switch ($Level) {
        "INFO"    { Write-Host $logMessage -ForegroundColor White }
        "WARNING" { Write-Host $logMessage -ForegroundColor Yellow }
        "ERROR"   { Write-Host $logMessage -ForegroundColor Red }
        "SUCCESS" { Write-Host $logMessage -ForegroundColor Green }
    }
    
    # File logging
    try {
        Add-Content -Path $LogPath -Value $logMessage -ErrorAction SilentlyContinue
    } catch {
        # Ignore logging errors
    }
}

# Error handling
function Handle-Error {
    param([string]$Message, [int]$ExitCode = 1)
    Write-Log "FATAL ERROR: $Message" "ERROR"
    exit $ExitCode
}

# Check if running as administrator
function Test-Administrator {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# System requirements check
function Test-SystemRequirements {
    Write-Log "Checking system requirements..."
    
    # Administrator check
    if (-not (Test-Administrator)) {
        Handle-Error "Administrator privileges required for installation"
    }
    
    # Windows version check
    $osVersion = [System.Environment]::OSVersion.Version
    $minVersion = [Version]$Config.MinWindowsVersion
    
    if ($osVersion -lt $minVersion) {
        Handle-Error "Windows version $osVersion is not supported. Minimum required: $($Config.MinWindowsVersion)"
    }
    
    # Architecture check
    if ([Environment]::Is64BitOperatingSystem -eq $false) {
        Handle-Error "64-bit operating system required"
    }
    
    # Memory check
    $totalMemoryGB = [Math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 2)
    if ($totalMemoryGB -lt $Config.RequiredMemoryGB) {
        Handle-Error "Insufficient memory. Required: $($Config.RequiredMemoryGB)GB, Available: $($totalMemoryGB)GB"
    }
    
    # Disk space check
    $installDrive = Split-Path $InstallPath -Qualifier
    $freeSpaceGB = [Math]::Round((Get-CimInstance Win32_LogicalDisk | Where-Object DeviceID -eq $installDrive).FreeSpace / 1GB, 2)
    
    if ($freeSpaceGB -lt $Config.RequiredDiskSpaceGB) {
        Handle-Error "Insufficient disk space on $installDrive. Required: $($Config.RequiredDiskSpaceGB)GB, Available: $($freeSpaceGB)GB"
    }
    
    # Required services check
    foreach ($service in $Config.RequiredServices) {
        $svc = Get-Service -Name $service -ErrorAction SilentlyContinue
        if (-not $svc) {
            Handle-Error "Required service '$service' not found"
        }
        if ($svc.Status -ne "Running") {
            Write-Log "Starting required service: $service" "WARNING"
            try {
                Start-Service -Name $service
            } catch {
                Handle-Error "Failed to start required service: $service"
            }
        }
    }
    
    Write-Log "System requirements check passed" "SUCCESS"
}

# Check for conflicting software
function Test-ConflictingSoftware {
    Write-Log "Checking for conflicting security software..."
    
    $conflicts = @()
    
    # Check running processes
    foreach ($process in $Config.BlockedProcesses) {
        $runningProcesses = Get-Process -Name "*$process*" -ErrorAction SilentlyContinue
        if ($runningProcesses) {
            $conflicts += $runningProcesses.ProcessName
        }
    }
    
    # Check installed programs
    $installedPrograms = Get-CimInstance Win32_Product | Where-Object { 
        $_.Name -match "antivirus|security|kaspersky|avast|norton|mcafee|bitdefender" 
    }
    
    if ($installedPrograms) {
        $conflicts += $installedPrograms.Name
    }
    
    if ($conflicts.Count -gt 0 -and -not $Force) {
        Write-Log "Conflicting software detected:" "WARNING"
        $conflicts | ForEach-Object { Write-Log "  - $_" "WARNING" }
        Write-Log "Use -Force parameter to proceed anyway" "WARNING"
        Handle-Error "Installation blocked due to conflicting software"
    }
    
    if ($conflicts.Count -eq 0) {
        Write-Log "No conflicting software detected" "SUCCESS"
    }
}

# Download MSI if not provided
function Get-InstallationPackage {
    if (-not $MSIPath) {
        Write-Log "MSI path not provided, searching for latest package..."
        
        # Look for MSI in script directory
        $msiFiles = Get-ChildItem $ScriptPath -Filter "WindowsControl-*.msi" | Sort-Object LastWriteTime -Descending
        
        if ($msiFiles.Count -eq 0) {
            Handle-Error "No MSI installation package found in $ScriptPath"
        }
        
        $MSIPath = $msiFiles[0].FullName
        Write-Log "Using MSI package: $MSIPath"
    }
    
    if (-not (Test-Path $MSIPath)) {
        Handle-Error "MSI package not found: $MSIPath"
    }
    
    # Verify MSI integrity
    try {
        $msiInfo = Get-ItemProperty $MSIPath
        Write-Log "MSI package verified: $($msiInfo.Name) ($($msiInfo.Length) bytes)"
    } catch {
        Handle-Error "Invalid or corrupted MSI package: $MSIPath"
    }
}

# Prepare installation parameters
function Get-InstallationParameters {
    $params = @(
        "/i", "`"$MSIPath`""
        "/quiet"
        "/norestart"
        "/l*v", "`"$LogPath`""
        "INSTALLFOLDER=`"$InstallPath`""
    )
    
    # Add custom configuration
    if ($ConfigFile -and (Test-Path $ConfigFile)) {
        $params += "CONFIGFILE=`"$ConfigFile`""
    }
    
    # Feature selection
    $params += "ADDLOCAL=CoreFeature,KernelDriversFeature,ServicesFeature"
    
    if ($Verbose) {
        $params += "ARPSYSTEMCOMPONENT=0"  # Show in Add/Remove Programs
    }
    
    return $params
}

# Perform installation
function Invoke-Installation {
    Write-Log "Starting $Action of $($Config.ProductName)..."
    
    switch ($Action) {
        "Install" {
            $params = Get-InstallationParameters
            Write-Log "Installation parameters: msiexec $($params -join ' ')"
            
            $process = Start-Process -FilePath "msiexec.exe" -ArgumentList $params -Wait -PassThru
            
            if ($process.ExitCode -eq 0) {
                Write-Log "Installation completed successfully" "SUCCESS"
            } elseif ($process.ExitCode -eq 3010) {
                Write-Log "Installation completed successfully (reboot required)" "SUCCESS"
                if (-not $NoReboot) {
                    Write-Log "System will reboot in 60 seconds..." "WARNING"
                    Start-Sleep 60
                    Restart-Computer -Force
                }
            } else {
                Handle-Error "Installation failed with exit code: $($process.ExitCode)"
            }
        }
        
        "Uninstall" {
            $params = @(
                "/x", $Config.ProductCode
                "/quiet"
                "/norestart"
                "/l*v", "`"$LogPath`""
            )
            
            Write-Log "Uninstallation parameters: msiexec $($params -join ' ')"
            
            $process = Start-Process -FilePath "msiexec.exe" -ArgumentList $params -Wait -PassThru
            
            if ($process.ExitCode -eq 0) {
                Write-Log "Uninstallation completed successfully" "SUCCESS"
            } else {
                Handle-Error "Uninstallation failed with exit code: $($process.ExitCode)"
            }
        }
        
        "Repair" {
            $params = @(
                "/fa", $Config.ProductCode
                "/quiet"
                "/norestart"
                "/l*v", "`"$LogPath`""
            )
            
            Write-Log "Repair parameters: msiexec $($params -join ' ')"
            
            $process = Start-Process -FilePath "msiexec.exe" -ArgumentList $params -Wait -PassThru
            
            if ($process.ExitCode -eq 0) {
                Write-Log "Repair completed successfully" "SUCCESS"
            } else {
                Handle-Error "Repair failed with exit code: $($process.ExitCode)"
            }
        }
    }
}

# Post-installation configuration
function Set-PostInstallConfiguration {
    if ($Action -ne "Install") {
        return
    }
    
    Write-Log "Applying post-installation configuration..."
    
    # Verify services are running
    $services = @("WindowsControlService", "WindowsControlUpdateService", "WindowsControlCommService")
    
    foreach ($serviceName in $services) {
        $service = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
        if ($service) {
            if ($service.Status -ne "Running") {
                Write-Log "Starting service: $serviceName"
                Start-Service -Name $serviceName
            }
            Write-Log "Service $serviceName is running" "SUCCESS"
        } else {
            Write-Log "Service $serviceName not found" "WARNING"
        }
    }
    
    # Apply custom configuration if provided
    if ($ConfigFile -and (Test-Path $ConfigFile)) {
        Write-Log "Applying custom configuration from: $ConfigFile"
        
        try {
            $configDestination = Join-Path $InstallPath "config\custom.json"
            Copy-Item $ConfigFile $configDestination -Force
            Write-Log "Custom configuration applied" "SUCCESS"
        } catch {
            Write-Log "Failed to apply custom configuration: $($_.Exception.Message)" "WARNING"
        }
    }
    
    # Set up Windows Defender exclusions
    try {
        Add-MpPreference -ExclusionPath $InstallPath -ErrorAction SilentlyContinue
        Write-Log "Windows Defender exclusion added for: $InstallPath" "SUCCESS"
    } catch {
        Write-Log "Failed to add Windows Defender exclusion" "WARNING"
    }
}

# Generate installation report
function New-InstallationReport {
    $reportPath = Join-Path $env:TEMP "WindowsControl_InstallReport.html"
    
    $report = @"
<!DOCTYPE html>
<html>
<head>
    <title>Windows Control Installation Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .header { background-color: #f0f0f0; padding: 10px; border-radius: 5px; }
        .success { color: green; }
        .warning { color: orange; }
        .error { color: red; }
        table { border-collapse: collapse; width: 100%; margin: 20px 0; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #f2f2f2; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Windows Control Security Suite - Installation Report</h1>
        <p><strong>Action:</strong> $Action</p>
        <p><strong>Date:</strong> $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")</p>
        <p><strong>Computer:</strong> $env:COMPUTERNAME</p>
        <p><strong>User:</strong> $env:USERNAME</p>
    </div>
    
    <h2>Installation Details</h2>
    <table>
        <tr><th>Parameter</th><th>Value</th></tr>
        <tr><td>Installation Path</td><td>$InstallPath</td></tr>
        <tr><td>MSI Package</td><td>$MSIPath</td></tr>
        <tr><td>Log File</td><td>$LogPath</td></tr>
        <tr><td>Configuration File</td><td>$(if($ConfigFile) { $ConfigFile } else { "Default" })</td></tr>
    </table>
    
    <h2>System Information</h2>
    <table>
        <tr><th>Component</th><th>Value</th></tr>
        <tr><td>Operating System</td><td>$([System.Environment]::OSVersion.VersionString)</td></tr>
        <tr><td>Architecture</td><td>$(if([Environment]::Is64BitOperatingSystem) { "64-bit" } else { "32-bit" })</td></tr>
        <tr><td>Total Memory</td><td>$([Math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 2)) GB</td></tr>
        <tr><td>PowerShell Version</td><td>$($PSVersionTable.PSVersion)</td></tr>
    </table>
    
    <p><strong>Installation Status:</strong> <span class="success">Completed Successfully</span></p>
    <p>For detailed logs, see: <a href="file://$LogPath">$LogPath</a></p>
</body>
</html>
"@
    
    Set-Content -Path $reportPath -Value $report
    Write-Log "Installation report generated: $reportPath"
    
    if ($Verbose) {
        Start-Process $reportPath
    }
}

# Main execution function
function Main {
    try {
        Write-Log "Windows Control Silent Installation Script v1.0"
        Write-Log "Action: $Action"
        
        # Prerequisites check
        if (-not $SkipPrerequisites) {
            Test-SystemRequirements
            Test-ConflictingSoftware
        }
        
        # Get installation package
        if ($Action -in @("Install", "Update")) {
            Get-InstallationPackage
        }
        
        # Perform the requested action
        Invoke-Installation
        
        # Post-installation configuration
        Set-PostInstallConfiguration
        
        # Generate report
        New-InstallationReport
        
        Write-Log "$Action completed successfully!" "SUCCESS"
        
    } catch {
        Handle-Error "Unexpected error: $($_.Exception.Message)"
    }
}

# Script entry point
if ($MyInvocation.InvocationName -ne '.') {
    Main
}