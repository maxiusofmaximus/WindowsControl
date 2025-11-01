# WindowsControl Development Environment Setup Script
# Configures all necessary tools for building the security suite

param(
    [switch]$InstallCMake,
    [switch]$InstallVisualStudio,
    [switch]$InstallGit,
    [switch]$InstallAll,
    [switch]$VerifyOnly,
    [switch]$Help
)

# Script configuration
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

# Tool versions and URLs
$CMAKE_VERSION = "3.28.1"
$CMAKE_URL = "https://github.com/Kitware/CMake/releases/download/v$CMAKE_VERSION/cmake-$CMAKE_VERSION-windows-x86_64.msi"
$VS_BUILDTOOLS_URL = "https://aka.ms/vs/17/release/vs_buildtools.exe"
$GIT_URL = "https://github.com/git-for-windows/git/releases/latest/download/Git-2.43.0-64-bit.exe"

function Show-Help {
    Write-Host @"
WindowsControl Development Environment Setup

USAGE:
    .\SetupDevEnvironment.ps1 [OPTIONS]

OPTIONS:
    -InstallCMake          Install CMake build system
    -InstallVisualStudio   Install Visual Studio Build Tools 2022
    -InstallGit           Install Git for Windows
    -InstallAll           Install all development tools
    -VerifyOnly           Only verify current installation
    -Help                 Show this help message

EXAMPLES:
    .\SetupDevEnvironment.ps1 -InstallAll
    .\SetupDevEnvironment.ps1 -InstallCMake -InstallVisualStudio
    .\SetupDevEnvironment.ps1 -VerifyOnly

"@
}

function Write-Status {
    param([string]$Message, [string]$Status = "INFO")
    $timestamp = Get-Date -Format "HH:mm:ss"
    switch ($Status) {
        "INFO"    { Write-Host "[$timestamp] [INFO] $Message" -ForegroundColor Cyan }
        "SUCCESS" { Write-Host "[$timestamp] [SUCCESS] $Message" -ForegroundColor Green }
        "WARNING" { Write-Host "[$timestamp] [WARNING] $Message" -ForegroundColor Yellow }
        "ERROR"   { Write-Host "[$timestamp] [ERROR] $Message" -ForegroundColor Red }
    }
}

function Test-AdminRights {
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-InternetConnection {
    try {
        $response = Invoke-WebRequest -Uri "https://www.google.com" -UseBasicParsing -TimeoutSec 10
        return $response.StatusCode -eq 200
    }
    catch {
        return $false
    }
}

function Get-ToolStatus {
    $tools = @{
        "CMake" = @{
            Command = "cmake"
            Args = "--version"
            MinVersion = "3.20"
        }
        "Visual Studio C++" = @{
            Command = "cl.exe"
            Args = ""
            MinVersion = "19.0"
        }
        "Git" = @{
            Command = "git"
            Args = "--version"
            MinVersion = "2.30"
        }
        "PowerShell" = @{
            Command = "powershell"
            Args = "-version"
            MinVersion = "5.1"
        }
    }

    $status = @{}
    foreach ($tool in $tools.Keys) {
        try {
            $command = $tools[$tool].Command
            $result = Get-Command $command -ErrorAction SilentlyContinue
            if ($result) {
                $status[$tool] = @{
                    Installed = $true
                    Path = $result.Source
                    Version = "Available"
                }
            } else {
                $status[$tool] = @{
                    Installed = $false
                    Path = "Not found"
                    Version = "N/A"
                }
            }
        }
        catch {
            $status[$tool] = @{
                Installed = $false
                Path = "Not found"
                Version = "N/A"
            }
        }
    }
    return $status
}

function Install-CMake {
    Write-Status "Installing CMake $CMAKE_VERSION..."
    
    $tempFile = "$env:TEMP\cmake-installer.msi"
    try {
        Write-Status "Downloading CMake installer..."
        Invoke-WebRequest -Uri $CMAKE_URL -OutFile $tempFile -UseBasicParsing
        
        Write-Status "Installing CMake (this may take a few minutes)..."
        Start-Process -FilePath "msiexec.exe" -ArgumentList "/i", $tempFile, "/quiet", "/norestart" -Wait
        
        # Add to PATH
        $cmakePath = "${env:ProgramFiles}\CMake\bin"
        if (Test-Path $cmakePath) {
            $currentPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
            if ($currentPath -notlike "*$cmakePath*") {
                [Environment]::SetEnvironmentVariable("PATH", "$currentPath;$cmakePath", "Machine")
                $env:PATH += ";$cmakePath"
            }
        }
        
        Write-Status "CMake installation completed successfully" "SUCCESS"
    }
    catch {
        Write-Status "Failed to install CMake: $($_.Exception.Message)" "ERROR"
        throw
    }
    finally {
        if (Test-Path $tempFile) {
            Remove-Item $tempFile -Force
        }
    }
}

function Install-VisualStudioBuildTools {
    Write-Status "Installing Visual Studio Build Tools 2022..."
    
    $tempFile = "$env:TEMP\vs_buildtools.exe"
    try {
        Write-Status "Downloading Visual Studio Build Tools..."
        Invoke-WebRequest -Uri $VS_BUILDTOOLS_URL -OutFile $tempFile -UseBasicParsing
        
        Write-Status "Installing Visual Studio Build Tools (this will take several minutes)..."
        $arguments = @(
            "--quiet"
            "--wait"
            "--add", "Microsoft.VisualStudio.Workload.VCTools"
            "--add", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64"
            "--add", "Microsoft.VisualStudio.Component.Windows10SDK.19041"
            "--add", "Microsoft.VisualStudio.Component.VC.CMake.Project"
        )
        
        Start-Process -FilePath $tempFile -ArgumentList $arguments -Wait
        Write-Status "Visual Studio Build Tools installation completed successfully" "SUCCESS"
    }
    catch {
        Write-Status "Failed to install Visual Studio Build Tools: $($_.Exception.Message)" "ERROR"
        throw
    }
    finally {
        if (Test-Path $tempFile) {
            Remove-Item $tempFile -Force
        }
    }
}

function Install-Git {
    Write-Status "Installing Git for Windows..."
    
    $tempFile = "$env:TEMP\git-installer.exe"
    try {
        Write-Status "Downloading Git installer..."
        Invoke-WebRequest -Uri $GIT_URL -OutFile $tempFile -UseBasicParsing
        
        Write-Status "Installing Git..."
        Start-Process -FilePath $tempFile -ArgumentList "/SILENT", "/NORESTART" -Wait
        
        Write-Status "Git installation completed successfully" "SUCCESS"
    }
    catch {
        Write-Status "Failed to install Git: $($_.Exception.Message)" "ERROR"
        throw
    }
    finally {
        if (Test-Path $tempFile) {
            Remove-Item $tempFile -Force
        }
    }
}

function Show-EnvironmentStatus {
    Write-Host "`n" + "="*80
    Write-Host "WINDOWSCONTROL DEVELOPMENT ENVIRONMENT STATUS" -ForegroundColor Cyan
    Write-Host "="*80

    $status = Get-ToolStatus
    
    foreach ($tool in $status.Keys) {
        $toolStatus = $status[$tool]
        $statusText = if ($toolStatus.Installed) { "INSTALLED" } else { "NOT INSTALLED" }
        $color = if ($toolStatus.Installed) { "Green" } else { "Red" }
        
        Write-Host ("{0,-20} : {1,-15} ({2})" -f $tool, $statusText, $toolStatus.Path) -ForegroundColor $color
    }
    
    Write-Host "`nSYSTEM INFORMATION:" -ForegroundColor Yellow
    Write-Host "OS Version        : $((Get-WmiObject Win32_OperatingSystem).Caption)"
    Write-Host "PowerShell Version: $($PSVersionTable.PSVersion)"
    Write-Host "Architecture      : $env:PROCESSOR_ARCHITECTURE"
    Write-Host "Admin Rights      : $(if (Test-AdminRights) { 'YES' } else { 'NO' })"
    Write-Host "Internet Access   : $(if (Test-InternetConnection) { 'YES' } else { 'NO' })"
    
    Write-Host "`nPROJECT DIRECTORIES:" -ForegroundColor Yellow
    $projectDirs = @("src", "tests", "config", "logs", "data")
    foreach ($dir in $projectDirs) {
        $exists = Test-Path $dir
        $status = if ($exists) { "EXISTS" } else { "MISSING" }
        $color = if ($exists) { "Green" } else { "Yellow" }
        Write-Host ("{0,-15} : {1}" -f $dir, $status) -ForegroundColor $color
    }
    
    Write-Host "="*80
}

function Initialize-ProjectDirectories {
    Write-Status "Initializing project directories..."
    
    $directories = @(
        "build",
        "build\Debug",
        "build\Release",
        "logs\Behavioral",
        "logs\VirusTotal", 
        "logs\Security",
        "data\Models",
        "data\Rules",
        "data\Cache",
        "config\modules"
    )
    
    foreach ($dir in $directories) {
        if (-not (Test-Path $dir)) {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Write-Status "Created directory: $dir"
        }
    }
    
    Write-Status "Project directories initialized successfully" "SUCCESS"
}

# Main execution
try {
    Write-Host @"
╔══════════════════════════════════════════════════════════════════════════════╗
║                    WINDOWSCONTROL DEVELOPMENT SETUP                         ║
║                     Professional Security Suite                             ║
╚══════════════════════════════════════════════════════════════════════════════╝
"@ -ForegroundColor Cyan

    if ($Help) {
        Show-Help
        exit 0
    }

    # Check prerequisites
    if (-not (Test-AdminRights)) {
        Write-Status "Administrator rights required for installation. Please run as Administrator." "ERROR"
        exit 1
    }

    if (-not (Test-InternetConnection)) {
        Write-Status "Internet connection required for downloading tools." "ERROR"
        exit 1
    }

    # Show current status
    Show-EnvironmentStatus

    if ($VerifyOnly) {
        Write-Status "Verification complete. Use -InstallAll to install missing tools." "INFO"
        exit 0
    }

    # Install tools based on parameters
    if ($InstallAll -or $InstallCMake) {
        Install-CMake
    }

    if ($InstallAll -or $InstallVisualStudio) {
        Install-VisualStudioBuildTools
    }

    if ($InstallAll -or $InstallGit) {
        Install-Git
    }

    # Initialize project structure
    Initialize-ProjectDirectories

    # Final status check
    Write-Host "`nFINAL ENVIRONMENT STATUS:" -ForegroundColor Green
    Show-EnvironmentStatus

    Write-Status "Development environment setup completed successfully!" "SUCCESS"
    Write-Status "Please restart your terminal to ensure PATH changes take effect." "INFO"
    Write-Status "You can now build WindowsControl using: cmake --build build --config Release" "INFO"

}
catch {
    Write-Status "Setup failed: $($_.Exception.Message)" "ERROR"
    exit 1
}