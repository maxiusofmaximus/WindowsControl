#!/usr/bin/env powershell

param(
    [switch]$GenerateReport = $false,
    [switch]$Verbose = $false
)

# Configuracion
$ErrorActionPreference = "Continue"
$ProgressPreference = "SilentlyContinue"

# Colores para output
$Colors = @{
    Success = "Green"
    Warning = "Yellow" 
    Error = "Red"
    Info = "Cyan"
    Header = "Magenta"
}

# Funcion para logging con timestamp
function Write-Log {
    param(
        [string]$Message,
        [string]$Level = "INFO",
        [string]$Color = "White"
    )
    
    $timestamp = Get-Date -Format "HH:mm:ss"
    $logMessage = "[$timestamp] [$Level] $Message"
    
    if ($Verbose -or $Level -eq "ERROR" -or $Level -eq "SUCCESS") {
        Write-Host $logMessage -ForegroundColor $Color
    }
}

# Funcion para validar archivos
function Test-FileStructure {
    Write-Log "Validando estructura de archivos del framework..." "INFO" $Colors.Info
    
    $requiredFiles = @(
        "tests\TestFramework.h",
        "tests\TestFramework.cpp", 
        "tests\SecurityModuleTests.cpp",
        "tests\IntegrationTests.cpp",
        "tests\RunAllTests.cpp",
        "tests\CMakeLists.txt",
        "tests\RunTests.ps1",
        "tests\README.md"
    )
    
    $missingFiles = @()
    $validFiles = @()
    
    foreach ($file in $requiredFiles) {
        if (Test-Path $file) {
            $validFiles += $file
            Write-Log "OK $file" "SUCCESS" $Colors.Success
        } else {
            $missingFiles += $file
            Write-Log "FALTA $file" "ERROR" $Colors.Error
        }
    }
    
    return @{
        Valid = $validFiles
        Missing = $missingFiles
        Total = $requiredFiles.Count
        Score = [math]::Round(($validFiles.Count / $requiredFiles.Count) * 100, 2)
    }
}

# Funcion para analizar contenido de archivos
function Test-FileContent {
    Write-Log "Analizando contenido de archivos..." "INFO" $Colors.Info
    
    $contentTests = @()
    
    # Validar TestFramework.h
    if (Test-Path "tests\TestFramework.h") {
        $content = Get-Content "tests\TestFramework.h" -Raw
        $tests = @(
            @{ Name = "TestResult enum"; Pattern = "enum class TestResult"; Required = $true },
            @{ Name = "TestAssertions class"; Pattern = "class TestAssertions"; Required = $true },
            @{ Name = "TestCase class"; Pattern = "class TestCase"; Required = $true },
            @{ Name = "TestSuite class"; Pattern = "class TestSuite"; Required = $true },
            @{ Name = "TestRunner class"; Pattern = "class TestRunner"; Required = $true }
        )
        
        foreach ($test in $tests) {
            $found = $content -match $test.Pattern
            $contentTests += @{
                File = "TestFramework.h"
                Test = $test.Name
                Found = $found
                Required = $test.Required
            }
        }
    }
    
    # Validar SecurityModuleTests.cpp
    if (Test-Path "tests\SecurityModuleTests.cpp") {
        $content = Get-Content "tests\SecurityModuleTests.cpp" -Raw
        $tests = @(
            @{ Name = "Core Engine Tests"; Pattern = "CoreEngineInitializationTest"; Required = $true },
            @{ Name = "Behavioral Analysis Tests"; Pattern = "BehavioralAnalysisInitializationTest"; Required = $true },
            @{ Name = "Memory Scanner Tests"; Pattern = "MemoryScannerInitializationTest"; Required = $true },
            @{ Name = "Sandbox Tests"; Pattern = "SandboxInitializationTest"; Required = $true },
            @{ Name = "Firewall Tests"; Pattern = "FirewallInitializationTest"; Required = $true },
            @{ Name = "Performance Tests"; Pattern = "MemoryScannerPerformanceTest"; Required = $true }
        )
        
        foreach ($test in $tests) {
            $found = $content -match $test.Pattern
            $contentTests += @{
                File = "SecurityModuleTests.cpp"
                Test = $test.Name
                Found = $found
                Required = $test.Required
            }
        }
    }
    
    # Validar IntegrationTests.cpp
    if (Test-Path "tests\IntegrationTests.cpp") {
        $content = Get-Content "tests\IntegrationTests.cpp" -Raw
        $tests = @(
            @{ Name = "Full System Integration"; Pattern = "FullSystemIntegrationTest"; Required = $true },
            @{ Name = "Threat Detection Workflow"; Pattern = "ThreatDetectionWorkflowTest"; Required = $true },
            @{ Name = "Network Security Integration"; Pattern = "NetworkSecurityIntegrationTest"; Required = $true },
            @{ Name = "Memory Protection Integration"; Pattern = "MemoryProtectionIntegrationTest"; Required = $true }
        )
        
        foreach ($test in $tests) {
            $found = $content -match $test.Pattern
            $contentTests += @{
                File = "IntegrationTests.cpp"
                Test = $test.Name
                Found = $found
                Required = $test.Required
            }
        }
    }
    
    return $contentTests
}

# Funcion para contar lineas de codigo
function Get-CodeStatistics {
    Write-Log "Calculando estadisticas de codigo..." "INFO" $Colors.Info
    
    $stats = @{
        TotalFiles = 0
        TotalLines = 0
        CodeLines = 0
        CommentLines = 0
        BlankLines = 0
        TestCases = 0
    }
    
    $cppFiles = Get-ChildItem "tests\*.cpp", "tests\*.h" -ErrorAction SilentlyContinue
    
    foreach ($file in $cppFiles) {
        $stats.TotalFiles++
        $content = Get-Content $file.FullName
        $stats.TotalLines += $content.Count
        
        foreach ($line in $content) {
            $trimmed = $line.Trim()
            if ($trimmed -eq "") {
                $stats.BlankLines++
            } elseif ($trimmed.StartsWith("//") -or $trimmed.StartsWith("/*") -or $trimmed.StartsWith("*")) {
                $stats.CommentLines++
            } else {
                $stats.CodeLines++
            }
            
            # Contar casos de prueba
            if ($trimmed -match "DEFINE_TEST_CASE|TEST_CASE|void.*Test\(") {
                $stats.TestCases++
            }
        }
    }
    
    return $stats
}

# Funcion para validar configuracion CMake
function Test-CMakeConfiguration {
    Write-Log "Validando configuracion CMake..." "INFO" $Colors.Info
    
    if (-not (Test-Path "tests\CMakeLists.txt")) {
        return @{ Valid = $false; Issues = @("CMakeLists.txt no encontrado") }
    }
    
    $content = Get-Content "tests\CMakeLists.txt" -Raw
    $issues = @()
    $validations = @()
    
    # Validaciones especificas
    $checks = @(
        @{ Name = "Version CMake"; Pattern = "cmake_minimum_required"; Required = $true },
        @{ Name = "Proyecto definido"; Pattern = "project\("; Required = $true },
        @{ Name = "Estandar C++"; Pattern = "CMAKE_CXX_STANDARD"; Required = $true },
        @{ Name = "TestFramework library"; Pattern = "add_library\(TestFramework"; Required = $true },
        @{ Name = "Ejecutables de prueba"; Pattern = "add_executable\(.*Tests"; Required = $true },
        @{ Name = "Linking libraries"; Pattern = "target_link_libraries"; Required = $true }
    )
    
    foreach ($check in $checks) {
        $found = $content -match $check.Pattern
        $validations += @{
            Name = $check.Name
            Found = $found
            Required = $check.Required
        }
        
        if ($check.Required -and -not $found) {
            $issues += "Falta: $($check.Name)"
        }
    }
    
    return @{
        Valid = $issues.Count -eq 0
        Issues = $issues
        Validations = $validations
    }
}

# Funcion principal
function Start-Validation {
    Write-Host "========================================" -ForegroundColor $Colors.Header
    Write-Host "WindowsControl Security Suite - Validacion" -ForegroundColor $Colors.Header
    Write-Host "========================================" -ForegroundColor $Colors.Header
    Write-Host ""
    
    # Validar estructura de archivos
    $fileStructure = Test-FileStructure
    
    # Analizar contenido
    $contentTests = Test-FileContent
    
    # Obtener estadisticas
    $codeStats = Get-CodeStatistics
    
    # Validar CMake
    $cmakeValidation = Test-CMakeConfiguration
    
    # Mostrar resumen
    Write-Host ""
    Write-Host "RESUMEN DE VALIDACION" -ForegroundColor $Colors.Header
    Write-Host "=====================" -ForegroundColor $Colors.Header
    Write-Log "Archivos validos: $($fileStructure.Valid.Count)/$($fileStructure.Total)" "INFO" $Colors.Info
    Write-Log "Puntuacion de integridad: $($fileStructure.Score)%" "INFO" $Colors.Info
    Write-Log "Lineas de codigo: $($codeStats.CodeLines)" "INFO" $Colors.Info
    Write-Log "Casos de prueba detectados: $($codeStats.TestCases)" "INFO" $Colors.Info
    Write-Log "Configuracion CMake: $(if($cmakeValidation.Valid) { 'Valida' } else { 'Problemas detectados' })" "INFO" $Colors.Info
    
    # Mostrar detalles de contenido
    Write-Host ""
    Write-Host "VALIDACION DE CONTENIDO" -ForegroundColor $Colors.Header
    Write-Host "=======================" -ForegroundColor $Colors.Header
    
    foreach ($test in $contentTests) {
        $status = if ($test.Found) { "OK" } else { "FALTA" }
        $color = if ($test.Found) { $Colors.Success } else { $Colors.Error }
        Write-Log "$($test.File): $($test.Test) - $status" "INFO" $color
    }
    
    # Mostrar estadisticas detalladas
    Write-Host ""
    Write-Host "ESTADISTICAS DETALLADAS" -ForegroundColor $Colors.Header
    Write-Host "=======================" -ForegroundColor $Colors.Header
    Write-Log "Total de archivos: $($codeStats.TotalFiles)" "INFO" $Colors.Info
    Write-Log "Total de lineas: $($codeStats.TotalLines)" "INFO" $Colors.Info
    Write-Log "Lineas de codigo: $($codeStats.CodeLines)" "INFO" $Colors.Info
    Write-Log "Lineas de comentarios: $($codeStats.CommentLines)" "INFO" $Colors.Info
    Write-Log "Lineas en blanco: $($codeStats.BlankLines)" "INFO" $Colors.Info
    Write-Log "Casos de prueba: $($codeStats.TestCases)" "INFO" $Colors.Info
    
    # Mostrar validaciones CMake
    Write-Host ""
    Write-Host "VALIDACION CMAKE" -ForegroundColor $Colors.Header
    Write-Host "================" -ForegroundColor $Colors.Header
    
    foreach ($validation in $cmakeValidation.Validations) {
        $status = if ($validation.Found) { "OK" } else { "FALTA" }
        $color = if ($validation.Found) { $Colors.Success } else { $Colors.Error }
        Write-Log "$($validation.Name): $status" "INFO" $color
    }
    
    if ($cmakeValidation.Issues.Count -gt 0) {
        Write-Host ""
        Write-Host "PROBLEMAS DETECTADOS:" -ForegroundColor $Colors.Error
        foreach ($issue in $cmakeValidation.Issues) {
            Write-Log $issue "ERROR" $Colors.Error
        }
    }
    
    # Determinar resultado final
    $overallScore = $fileStructure.Score
    Write-Host ""
    if ($overallScore -ge 90) {
        Write-Log "VALIDACION EXITOSA - Framework completo y listo" "SUCCESS" $Colors.Success
        return 0
    } elseif ($overallScore -ge 70) {
        Write-Log "VALIDACION PARCIAL - Framework funcional con mejoras menores" "WARNING" $Colors.Warning
        return 1
    } else {
        Write-Log "VALIDACION FALLIDA - Framework incompleto" "ERROR" $Colors.Error
        return 2
    }
}

# Ejecutar validacion
exit (Start-Validation)