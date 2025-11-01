# WindowsControl - Build and Run Instructions

## Prerequisites

### Required Software
1. **Visual Studio 2019 or later** (with C++ development tools)
2. **CMake 3.20 or later**
3. **Git** (for version control)
4. **Windows 10/11 SDK**

### Optional Dependencies
1. **OpenSSL** (for enhanced cryptographic functions)
2. **cURL** (for VirusTotal integration)
3. **nlohmann/json** (for JSON parsing)
4. **Windows Driver Kit (WDK)** (for kernel driver support)

## Installation Steps

### 1. Install CMake
```powershell
# Using Chocolatey (recommended)
choco install cmake

# Or download from https://cmake.org/download/
```

### 2. Install vcpkg (for dependencies)
```powershell
git clone https://github.com/Microsoft/vcpkg.git
cd vcpkg
.\bootstrap-vcpkg.bat
.\vcpkg integrate install
```

### 3. Install Dependencies via vcpkg
```powershell
# Install required packages
.\vcpkg install openssl:x64-windows
.\vcpkg install curl:x64-windows
.\vcpkg install nlohmann-json:x64-windows

# For static linking (optional)
.\vcpkg install openssl:x64-windows-static
.\vcpkg install curl:x64-windows-static
.\vcpkg install nlohmann-json:x64-windows-static
```

## Building the Project

### 1. Clone and Navigate to Project
```powershell
cd C:\Users\maxli\OneDrive\Documentos\Projects\WindowsControl
```

### 2. Create Build Directory
```powershell
mkdir build
cd build
```

### 3. Configure with CMake
```powershell
# Basic configuration
cmake .. -DCMAKE_TOOLCHAIN_FILE=C:/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake

# With specific generator (Visual Studio)
cmake .. -G "Visual Studio 16 2019" -A x64 -DCMAKE_TOOLCHAIN_FILE=C:/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake

# With kernel driver support (requires WDK)
cmake .. -DBUILD_KERNEL_DRIVER=ON -DCMAKE_TOOLCHAIN_FILE=C:/path/to/vcpkg/scripts/buildsystems/vcpkg.cmake
```

### 4. Build the Project
```powershell
# Build all targets
cmake --build . --config Release

# Or build specific target
cmake --build . --config Release --target WindowsControl
```

### 5. Build Tests
```powershell
# Build test suite
cmake --build . --config Release --target UnifiedSystemTests
cmake --build . --config Release --target SecurityModuleTests
```

## Configuration Setup

### 1. Copy Configuration File
```powershell
# Copy the template configuration
copy ..\config\windowscontrol_config.json .\config\
```

### 2. Customize Configuration
Edit `config\windowscontrol_config.json` to match your environment:

```json
{
  "system": {
    "name": "WindowsControl Production",
    "version": "1.0.0",
    "debug_mode": false,
    "max_threads": 8,
    "update_interval": 30000
  },
  "logging": {
    "level": 2,
    "file_path": "logs/windowscontrol.log",
    "console_output": true,
    "file_output": true,
    "max_file_size": 10485760,
    "max_files": 10
  }
}
```

### 3. Create Required Directories
```powershell
mkdir logs
mkdir quarantine
mkdir temp
```

## Running the Application

### 1. Run Main Application
```powershell
# From build directory
.\Release\WindowsControl.exe

# With specific configuration
.\Release\WindowsControl.exe --config config\windowscontrol_config.json
```

### 2. Interactive Mode Commands
Once running, you can use these commands:
- `help` - Show all available commands
- `status` - Show system status
- `scan` - Start security scan
- `monitor-fs` - Check filesystem monitoring
- `monitor-reg` - Check registry monitoring
- `monitor-net` - Check network monitoring
- `quarantine` - View quarantine statistics
- `privacy` - Check privacy protection
- `threats` - View recent threats
- `config` - Show current configuration
- `exit` - Exit the application

### 3. Run Tests
```powershell
# Run unified system tests
.\Release\UnifiedSystemTests.exe

# Run all tests
.\Release\RunAllTests.exe

# Run specific module tests
.\Release\SecurityModuleTests.exe
```

## Service Installation (Optional)

### 1. Install as Windows Service
```powershell
# Run as administrator
sc create WindowsControlService binPath= "C:\path\to\WindowsControl.exe --service" start= auto
sc description WindowsControlService "WindowsControl Security Service"
```

### 2. Start Service
```powershell
sc start WindowsControlService
```

### 3. Stop Service
```powershell
sc stop WindowsControlService
```

### 4. Remove Service
```powershell
sc delete WindowsControlService
```

## Troubleshooting

### Common Build Issues

#### 1. CMake Not Found
```
Error: 'cmake' is not recognized as an internal or external command
```
**Solution**: Install CMake and add it to PATH

#### 2. Missing Dependencies
```
Error: Could not find OpenSSL/cURL/nlohmann-json
```
**Solution**: Install dependencies via vcpkg and specify toolchain file

#### 3. Visual Studio Not Found
```
Error: Could not find Visual Studio
```
**Solution**: Install Visual Studio with C++ development tools

#### 4. Permission Denied
```
Error: Access denied when creating files
```
**Solution**: Run as administrator or check file permissions

### Runtime Issues

#### 1. Configuration File Not Found
```
Error: Failed to load configuration file
```
**Solution**: Ensure config file exists and path is correct

#### 2. Log Directory Access
```
Error: Cannot create log file
```
**Solution**: Create logs directory or check permissions

#### 3. Module Initialization Failed
```
Error: Failed to initialize security module
```
**Solution**: Check system requirements and dependencies

## Performance Tuning

### 1. Configuration Optimization
```json
{
  "system": {
    "max_threads": 16,        // Increase for more CPU cores
    "update_interval": 10000  // Decrease for faster updates
  },
  "memory_scanner": {
    "scan_interval": 300000,  // Increase to reduce CPU usage
    "deep_scan": false        // Disable for better performance
  }
}
```

### 2. Logging Optimization
```json
{
  "logging": {
    "level": 3,              // Higher level = less logging
    "console_output": false, // Disable for better performance
    "max_file_size": 52428800 // Larger files = less rotation
  }
}
```

## Security Considerations

### 1. File Permissions
- Ensure configuration files are read-only for non-admin users
- Protect log files from unauthorized access
- Secure quarantine directory

### 2. Network Configuration
- Configure firewall rules for network monitoring
- Ensure VirusTotal API key is secure
- Use HTTPS for all external communications

### 3. Service Security
- Run service with minimal required privileges
- Enable Windows Defender exclusions if needed
- Regular security updates

## Monitoring and Maintenance

### 1. Log Monitoring
```powershell
# Monitor real-time logs
Get-Content logs\windowscontrol.log -Wait -Tail 10
```

### 2. Performance Monitoring
```powershell
# Check CPU and memory usage
Get-Process WindowsControl | Select-Object CPU, WorkingSet
```

### 3. Regular Maintenance
- Review and rotate log files
- Update threat signatures
- Monitor quarantine directory size
- Check for software updates

## Support and Documentation

### Additional Resources
- **Architecture Viewer**: Open `architecture-viewer.html` in browser
- **Integration Report**: See `INTEGRATION_VALIDATION_REPORT.md`
- **Test Results**: Check `tests/VALIDATION_REPORT.md`
- **Configuration Reference**: See `config/windowscontrol_config.json`

### Getting Help
1. Check log files for error details
2. Review configuration settings
3. Run diagnostic tests
4. Consult documentation files

---

**Last Updated**: January 2025  
**Version**: 1.0.0  
**Status**: Ready for Production ✅