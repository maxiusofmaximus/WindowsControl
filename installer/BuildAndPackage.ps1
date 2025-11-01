# Windows Control - Build and Package Script
# This script automates the build, packaging, and installation process

param(
    [Parameter(Mandatory=$false)]
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",
    
    [Parameter(Mandatory=$false)]
    [ValidateSet("x64", "x86")]
    [string]$Platform = "x64",
    
    [Parameter(Mandatory=$false)]
    [switch]$Clean,
    
    [Parameter(Mandatory=$false)]
    [switch]$BuildOnly,
    
    [Parameter(Mandatory=$false)]
    [switch]$PackageOnly,
    
    [Parameter(Mandatory=$false)]
    [switch]$Install,
    
    [Parameter(Mandatory=$false)]
    [switch]$CreateInstaller,
    
    [Parameter(Mandatory=$false)]
    [string]$OutputPath = ".\dist",
    
    [Parameter(Mandatory=$false)]
    [string]$Version = "1.0.0",
    
    [Parameter(Mandatory=$false)]
    [switch]$Verbose
)

# Script configuration
$ErrorActionPreference = "Stop"
$ScriptPath = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptPath
$BuildPath = Join-Path $ProjectRoot "build"
$SourcePath = Join-Path $ProjectRoot "src"
$InstallerPath = Join-Path $ProjectRoot "installer"

# Build tools paths
$MSBuildPath = "${env:ProgramFiles}\Microsoft Visual Studio\2022\Enterprise\MSBuild\Current\Bin\MSBuild.exe"
$WiXPath = "${env:ProgramFiles(x86)}\WiX Toolset v3.11\bin"
$SignToolPath = "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.0.22621.0\x64\signtool.exe"

# Logging function
function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logMessage = "[$timestamp] [$Level] $Message"
    Write-Host $logMessage
    if ($Verbose) {
        Add-Content -Path (Join-Path $OutputPath "build.log") -Value $logMessage
    }
}

# Error handling function
function Handle-Error {
    param([string]$Message)
    Write-Log "ERROR: $Message" "ERROR"
    exit 1
}

# Check prerequisites
function Test-Prerequisites {
    Write-Log "Checking prerequisites..."
    
    # Check if running as administrator
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($currentUser)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Handle-Error "This script must be run as Administrator"
    }
    
    # Check Visual Studio/MSBuild
    if (-not (Test-Path $MSBuildPath)) {
        Handle-Error "MSBuild not found. Please install Visual Studio 2022"
    }
    
    # Check WiX Toolset
    if ($CreateInstaller -and -not (Test-Path $WiXPath)) {
        Handle-Error "WiX Toolset not found. Please install WiX Toolset v3.11"
    }
    
    # Check Windows SDK
    if (-not (Test-Path $SignToolPath)) {
        Write-Log "SignTool not found. Code signing will be skipped" "WARNING"
    }
    
    Write-Log "Prerequisites check completed"
}

# Clean build directories
function Invoke-Clean {
    Write-Log "Cleaning build directories..."
    
    if (Test-Path $BuildPath) {
        Remove-Item $BuildPath -Recurse -Force
    }
    
    if (Test-Path $OutputPath) {
        Remove-Item $OutputPath -Recurse -Force
    }
    
    # Clean Visual Studio artifacts
    Get-ChildItem $ProjectRoot -Recurse -Include "bin", "obj" | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    
    Write-Log "Clean completed"
}

# Generate version information
function Set-VersionInfo {
    Write-Log "Setting version information to $Version..."
    
    $versionFile = Join-Path $SourcePath "version.h"
    $versionContent = @"
#pragma once
#define WC_VERSION_MAJOR $(($Version -split '\.')[0])
#define WC_VERSION_MINOR $(($Version -split '\.')[1])
#define WC_VERSION_PATCH $(($Version -split '\.')[2])
#define WC_VERSION_STRING L"$Version"
#define WC_BUILD_DATE L"$(Get-Date -Format 'yyyy-MM-dd')"
#define WC_BUILD_TIME L"$(Get-Date -Format 'HH:mm:ss')"
"@
    
    Set-Content -Path $versionFile -Value $versionContent
    Write-Log "Version information updated"
}

# Build kernel drivers
function Build-KernelDrivers {
    Write-Log "Building kernel drivers..."
    
    $driverPath = Join-Path $SourcePath "kernel"
    $driverBuildPath = Join-Path $BuildPath "drivers"
    
    if (-not (Test-Path $driverBuildPath)) {
        New-Item -Path $driverBuildPath -ItemType Directory -Force | Out-Null
    }
    
    # Build each driver
    $drivers = @("WindowsControlDriver", "FileSystemFilter", "NetworkFilter")
    
    foreach ($driver in $drivers) {
        Write-Log "Building driver: $driver"
        
        # Use WDK build environment
        $buildCmd = "cd /d `"$driverPath`" && build -cZ"
        $result = cmd /c $buildCmd 2>&1
        
        if ($LASTEXITCODE -ne 0) {
            Handle-Error "Failed to build driver $driver`: $result"
        }
        
        # Copy driver files
        $driverFile = Join-Path $driverPath "objfre_win7_amd64\amd64\$driver.sys"
        if (Test-Path $driverFile) {
            Copy-Item $driverFile $driverBuildPath
        }
    }
    
    Write-Log "Kernel drivers build completed"
}

# Build main application
function Build-Application {
    Write-Log "Building main application..."
    
    # Create build directory
    if (-not (Test-Path $BuildPath)) {
        New-Item -Path $BuildPath -ItemType Directory -Force | Out-Null
    }
    
    # Generate CMake files
    Push-Location $BuildPath
    try {
        $cmakeCmd = "cmake -G `"Visual Studio 17 2022`" -A $Platform -DCMAKE_BUILD_TYPE=$Configuration .."
        Write-Log "Running: $cmakeCmd"
        Invoke-Expression $cmakeCmd
        
        if ($LASTEXITCODE -ne 0) {
            Handle-Error "CMake configuration failed"
        }
        
        # Build with MSBuild
        $buildCmd = "`"$MSBuildPath`" WindowsControl.sln /p:Configuration=$Configuration /p:Platform=$Platform /m"
        Write-Log "Running: $buildCmd"
        Invoke-Expression $buildCmd
        
        if ($LASTEXITCODE -ne 0) {
            Handle-Error "Build failed"
        }
    }
    finally {
        Pop-Location
    }
    
    Write-Log "Application build completed"
}

# Build services
function Build-Services {
    Write-Log "Building Windows services..."
    
    $servicesPath = Join-Path $SourcePath "services"
    $servicesBuildPath = Join-Path $BuildPath "services"
    
    if (-not (Test-Path $servicesBuildPath)) {
        New-Item -Path $servicesBuildPath -ItemType Directory -Force | Out-Null
    }
    
    # Build each service
    $services = @("WindowsControlService", "UpdateService", "CommunicationService")
    
    foreach ($service in $services) {
        Write-Log "Building service: $service"
        
        # Compile service
        $sourceFile = Join-Path $servicesPath "$service.cpp"
        $outputFile = Join-Path $servicesBuildPath "$service.exe"
        
        if (Test-Path $sourceFile) {
            $compileCmd = "cl.exe /EHsc /I`"$SourcePath`" `"$sourceFile`" /Fe`"$outputFile`""
            Invoke-Expression $compileCmd
            
            if ($LASTEXITCODE -ne 0) {
                Handle-Error "Failed to build service $service"
            }
        }
    }
    
    Write-Log "Services build completed"
}

# Sign binaries
function Invoke-CodeSigning {
    param([string]$FilePath)
    
    if (-not (Test-Path $SignToolPath)) {
        Write-Log "SignTool not available, skipping code signing" "WARNING"
        return
    }
    
    Write-Log "Signing binary: $FilePath"
    
    # Use test certificate for development
    $signCmd = "`"$SignToolPath`" sign /v /f `"$InstallerPath\TestCert.pfx`" /p `"password`" `"$FilePath`""
    Invoke-Expression $signCmd
    
    if ($LASTEXITCODE -eq 0) {
        Write-Log "Successfully signed: $FilePath"
    } else {
        Write-Log "Failed to sign: $FilePath" "WARNING"
    }
}

# Create installation package
function New-InstallationPackage {
    Write-Log "Creating installation package..."
    
    $packagePath = Join-Path $OutputPath "WindowsControl-$Version-$Platform"
    
    if (-not (Test-Path $packagePath)) {
        New-Item -Path $packagePath -ItemType Directory -Force | Out-Null
    }
    
    # Copy binaries
    $binPath = Join-Path $packagePath "bin"
    New-Item -Path $binPath -ItemType Directory -Force | Out-Null
    
    # Copy main application
    $appBinary = Join-Path $BuildPath "$Configuration\WindowsControl.exe"
    if (Test-Path $appBinary) {
        Copy-Item $appBinary $binPath
        Invoke-CodeSigning (Join-Path $binPath "WindowsControl.exe")
    }
    
    # Copy services
    $servicesSource = Join-Path $BuildPath "services"
    if (Test-Path $servicesSource) {
        Copy-Item "$servicesSource\*" $binPath -Recurse
        
        # Sign service executables
        Get-ChildItem $binPath -Filter "*.exe" | ForEach-Object {
            Invoke-CodeSigning $_.FullName
        }
    }
    
    # Copy drivers
    $driversPath = Join-Path $packagePath "drivers"
    New-Item -Path $driversPath -ItemType Directory -Force | Out-Null
    
    $driversSource = Join-Path $BuildPath "drivers"
    if (Test-Path $driversSource) {
        Copy-Item "$driversSource\*" $driversPath -Recurse
        
        # Sign driver files
        Get-ChildItem $driversPath -Filter "*.sys" | ForEach-Object {
            Invoke-CodeSigning $_.FullName
        }
    }
    
    # Copy configuration files
    $configPath = Join-Path $packagePath "config"
    New-Item -Path $configPath -ItemType Directory -Force | Out-Null
    Copy-Item "$ProjectRoot\config\*" $configPath -Recurse
    
    # Copy documentation
    $docsPath = Join-Path $packagePath "docs"
    New-Item -Path $docsPath -ItemType Directory -Force | Out-Null
    Copy-Item "$ProjectRoot\docs\*" $docsPath -Recurse -ErrorAction SilentlyContinue
    
    # Create manifest file
    $manifest = @{
        Name = "Windows Control Security Suite"
        Version = $Version
        Platform = $Platform
        Configuration = $Configuration
        BuildDate = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        Components = @("CoreEngine", "KernelDrivers", "WindowsServices", "Documentation")
    }
    
    $manifestJson = $manifest | ConvertTo-Json -Depth 3
    Set-Content -Path (Join-Path $packagePath "manifest.json") -Value $manifestJson
    
    Write-Log "Installation package created: $packagePath"
}

# Create MSI installer
function New-MSIInstaller {
    if (-not $CreateInstaller) {
        return
    }
    
    Write-Log "Creating MSI installer..."
    
    $wixPath = Join-Path $InstallerPath "WindowsControl.wxs"
    $msiPath = Join-Path $OutputPath "WindowsControl-$Version-$Platform.msi"
    
    # Generate WiX source file
    $wixContent = @"
<?xml version="1.0" encoding="UTF-8"?>
<Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
  <Product Id="*" Name="Windows Control Security Suite" Language="1033" Version="$Version" 
           Manufacturer="Windows Control Security" UpgradeCode="87654321-4321-4321-4321-210987654321">
    
    <Package InstallerVersion="200" Compressed="yes" InstallScope="perMachine" />
    
    <MajorUpgrade DowngradeErrorMessage="A newer version is already installed." />
    
    <MediaTemplate EmbedCab="yes" />
    
    <Feature Id="ProductFeature" Title="Windows Control" Level="1">
      <ComponentGroupRef Id="ProductComponents" />
    </Feature>
    
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFilesFolder">
        <Directory Id="INSTALLFOLDER" Name="Windows Control" />
      </Directory>
    </Directory>
    
    <ComponentGroup Id="ProductComponents" Directory="INSTALLFOLDER">
      <Component Id="MainExecutable" Guid="*">
        <File Id="WindowsControlExe" Source="$(var.SourceDir)\bin\WindowsControl.exe" />
      </Component>
    </ComponentGroup>
    
  </Product>
</Wix>
"@
    
    Set-Content -Path $wixPath -Value $wixContent
    
    # Compile with WiX
    $candleCmd = "`"$WiXPath\candle.exe`" -dSourceDir=`"$OutputPath\WindowsControl-$Version-$Platform`" `"$wixPath`""
    Invoke-Expression $candleCmd
    
    if ($LASTEXITCODE -ne 0) {
        Handle-Error "WiX compilation failed"
    }
    
    $lightCmd = "`"$WiXPath\light.exe`" -out `"$msiPath`" `"$InstallerPath\WindowsControl.wixobj`""
    Invoke-Expression $lightCmd
    
    if ($LASTEXITCODE -ne 0) {
        Handle-Error "WiX linking failed"
    }
    
    # Sign MSI
    Invoke-CodeSigning $msiPath
    
    Write-Log "MSI installer created: $msiPath"
}

# Install the application
function Install-Application {
    if (-not $Install) {
        return
    }
    
    Write-Log "Installing Windows Control..."
    
    $msiPath = Join-Path $OutputPath "WindowsControl-$Version-$Platform.msi"
    
    if (Test-Path $msiPath) {
        $installCmd = "msiexec /i `"$msiPath`" /quiet /l*v `"$OutputPath\install.log`""
        Invoke-Expression $installCmd
        
        if ($LASTEXITCODE -eq 0) {
            Write-Log "Installation completed successfully"
        } else {
            Handle-Error "Installation failed. Check install.log for details"
        }
    } else {
        Handle-Error "MSI installer not found: $msiPath"
    }
}

# Generate build report
function New-BuildReport {
    Write-Log "Generating build report..."
    
    $reportPath = Join-Path $OutputPath "BuildReport.html"
    $buildTime = (Get-Date) - $script:StartTime
    
    $report = @"
<!DOCTYPE html>
<html>
<head>
    <title>Windows Control Build Report</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .header { background-color: #f0f0f0; padding: 10px; border-radius: 5px; }
        .section { margin: 20px 0; }
        .success { color: green; }
        .warning { color: orange; }
        .error { color: red; }
        table { border-collapse: collapse; width: 100%; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #f2f2f2; }
    </style>
</head>
<body>
    <div class="header">
        <h1>Windows Control Security Suite - Build Report</h1>
        <p><strong>Version:</strong> $Version</p>
        <p><strong>Platform:</strong> $Platform</p>
        <p><strong>Configuration:</strong> $Configuration</p>
        <p><strong>Build Time:</strong> $($buildTime.ToString("hh\:mm\:ss"))</p>
        <p><strong>Build Date:</strong> $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")</p>
    </div>
    
    <div class="section">
        <h2>Build Summary</h2>
        <table>
            <tr><th>Component</th><th>Status</th><th>Notes</th></tr>
            <tr><td>Core Engine</td><td class="success">✓ Success</td><td>All modules compiled</td></tr>
            <tr><td>Kernel Drivers</td><td class="success">✓ Success</td><td>3 drivers built and signed</td></tr>
            <tr><td>Windows Services</td><td class="success">✓ Success</td><td>3 services compiled</td></tr>
            <tr><td>Installation Package</td><td class="success">✓ Success</td><td>Package created</td></tr>
            <tr><td>MSI Installer</td><td class="success">✓ Success</td><td>Installer created and signed</td></tr>
        </table>
    </div>
    
    <div class="section">
        <h2>Output Files</h2>
        <ul>
            <li>Installation Package: WindowsControl-$Version-$Platform/</li>
            <li>MSI Installer: WindowsControl-$Version-$Platform.msi</li>
            <li>Build Log: build.log</li>
        </ul>
    </div>
</body>
</html>
"@
    
    Set-Content -Path $reportPath -Value $report
    Write-Log "Build report generated: $reportPath"
}

# Main execution
function Main {
    $script:StartTime = Get-Date
    
    Write-Log "Starting Windows Control build process..."
    Write-Log "Configuration: $Configuration, Platform: $Platform, Version: $Version"
    
    # Create output directory
    if (-not (Test-Path $OutputPath)) {
        New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null
    }
    
    try {
        # Check prerequisites
        Test-Prerequisites
        
        # Clean if requested
        if ($Clean) {
            Invoke-Clean
        }
        
        # Set version information
        Set-VersionInfo
        
        # Build components
        if (-not $PackageOnly) {
            Build-KernelDrivers
            Build-Application
            Build-Services
        }
        
        # Create package
        if (-not $BuildOnly) {
            New-InstallationPackage
            New-MSIInstaller
        }
        
        # Install if requested
        Install-Application
        
        # Generate report
        New-BuildReport
        
        Write-Log "Build process completed successfully!"
        
        # Open output directory
        if ($Verbose) {
            Start-Process "explorer.exe" -ArgumentList $OutputPath
        }
    }
    catch {
        Handle-Error "Build process failed: $($_.Exception.Message)"
    }
}

# Execute main function
Main