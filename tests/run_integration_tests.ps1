# Script para ejecutar pruebas de integración de WindowsControl
# Autor: Sistema WindowsControl
# Versión: 1.0

param(
    [string]$BuildType = "Debug",
    [string]$TestFilter = "*",
    [switch]$Verbose,
    [switch]$GenerateReport,
    [switch]$CleanBuild
)

# Configuración
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$BuildDir = Join-Path $ProjectRoot "build"
$TestDir = Join-Path $BuildDir "tests"
$ReportDir = Join-Path $ProjectRoot "test_reports"

Write-Host "=== WindowsControl Integration Tests ===" -ForegroundColor Green
Write-Host "Project Root: $ProjectRoot"
Write-Host "Build Type: $BuildType"
Write-Host "Test Filter: $TestFilter"
Write-Host ""

# Función para verificar prerrequisitos
function Test-Prerequisites {
    Write-Host "Verificando prerrequisitos..." -ForegroundColor Yellow
    
    # Verificar CMake
    try {
        $cmakeVersion = cmake --version | Select-Object -First 1
        Write-Host "✓ CMake encontrado: $cmakeVersion" -ForegroundColor Green
    }
    catch {
        Write-Error "CMake no encontrado. Por favor instale CMake."
        exit 1
    }
    
    # Verificar Visual Studio Build Tools
    $vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vsWhere) {
        $vsInstallation = & $vsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($vsInstallation) {
            Write-Host "✓ Visual Studio Build Tools encontrado: $vsInstallation" -ForegroundColor Green
        }
        else {
            Write-Warning "Visual Studio Build Tools no encontrado. Intentando usar el compilador disponible."
        }
    }
    
    # Verificar Git (para Google Test)
    try {
        $gitVersion = git --version
        Write-Host "✓ Git encontrado: $gitVersion" -ForegroundColor Green
    }
    catch {
        Write-Warning "Git no encontrado. Puede ser necesario para descargar dependencias."
    }
    
    Write-Host ""
}

# Función para limpiar build anterior
function Clear-BuildDirectory {
    if ($CleanBuild -and (Test-Path $BuildDir)) {
        Write-Host "Limpiando directorio de build..." -ForegroundColor Yellow
        Remove-Item -Recurse -Force $BuildDir
        Write-Host "✓ Directorio de build limpiado" -ForegroundColor Green
    }
}

# Función para configurar el proyecto
function Invoke-CMakeConfigure {
    Write-Host "Configurando proyecto con CMake..." -ForegroundColor Yellow
    
    if (-not (Test-Path $BuildDir)) {
        New-Item -ItemType Directory -Path $BuildDir | Out-Null
    }
    
    Push-Location $BuildDir
    
    try {
        $cmakeArgs = @(
            ".."
            "-DCMAKE_BUILD_TYPE=$BuildType"
            "-DBUILD_TESTING=ON"
            "-DENABLE_INTEGRATION_TESTS=ON"
        )
        
        if ($Verbose) {
            $cmakeArgs += "--verbose"
        }
        
        & cmake @cmakeArgs
        
        if ($LASTEXITCODE -ne 0) {
            throw "Error en configuración de CMake"
        }
        
        Write-Host "✓ Proyecto configurado correctamente" -ForegroundColor Green
    }
    catch {
        Write-Error "Error configurando el proyecto: $_"
        exit 1
    }
    finally {
        Pop-Location
    }
}

# Función para compilar el proyecto
function Invoke-Build {
    Write-Host "Compilando proyecto..." -ForegroundColor Yellow
    
    Push-Location $BuildDir
    
    try {
        $buildArgs = @(
            "--build", "."
            "--config", $BuildType
            "--target", "IntegrationTests"
        )
        
        if ($Verbose) {
            $buildArgs += "--verbose"
        }
        
        & cmake @buildArgs
        
        if ($LASTEXITCODE -ne 0) {
            throw "Error en compilación"
        }
        
        Write-Host "✓ Proyecto compilado correctamente" -ForegroundColor Green
    }
    catch {
        Write-Error "Error compilando el proyecto: $_"
        exit 1
    }
    finally {
        Pop-Location
    }
}

# Función para ejecutar pruebas de integración
function Invoke-IntegrationTests {
    Write-Host "Ejecutando pruebas de integración..." -ForegroundColor Yellow
    
    $testExecutable = Join-Path $TestDir "IntegrationTests.exe"
    if ($BuildType -eq "Debug") {
        $testExecutable = Join-Path $TestDir "IntegrationTests_d.exe"
    }
    
    if (-not (Test-Path $testExecutable)) {
        Write-Error "Ejecutable de pruebas no encontrado: $testExecutable"
        exit 1
    }
    
    # Configurar variables de entorno para las pruebas
    $env:WINDOWSCONTROL_TEST_MODE = "1"
    $env:WINDOWSCONTROL_LOG_LEVEL = "INFO"
    $env:WINDOWSCONTROL_TEST_DATA_DIR = Join-Path $ProjectRoot "tests\test_data"
    
    # Crear directorio de datos de prueba si no existe
    $testDataDir = $env:WINDOWSCONTROL_TEST_DATA_DIR
    if (-not (Test-Path $testDataDir)) {
        New-Item -ItemType Directory -Path $testDataDir -Force | Out-Null
    }
    
    try {
        $testArgs = @()
        
        if ($TestFilter -ne "*") {
            $testArgs += "--gtest_filter=$TestFilter"
        }
        
        if ($Verbose) {
            $testArgs += "--gtest_verbose"
        }
        
        if ($GenerateReport) {
            $reportFile = Join-Path $ReportDir "integration_test_results.xml"
            if (-not (Test-Path $ReportDir)) {
                New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null
            }
            $testArgs += "--gtest_output=xml:$reportFile"
        }
        
        Write-Host "Ejecutando: $testExecutable $($testArgs -join ' ')" -ForegroundColor Cyan
        
        & $testExecutable @testArgs
        
        $testExitCode = $LASTEXITCODE
        
        if ($testExitCode -eq 0) {
            Write-Host "✓ Todas las pruebas de integración pasaron" -ForegroundColor Green
        }
        else {
            Write-Host "✗ Algunas pruebas de integración fallaron (código de salida: $testExitCode)" -ForegroundColor Red
        }
        
        return $testExitCode
    }
    catch {
        Write-Error "Error ejecutando pruebas de integración: $_"
        return 1
    }
}

# Función para generar reporte de resultados
function New-TestReport {
    if (-not $GenerateReport) {
        return
    }
    
    Write-Host "Generando reporte de pruebas..." -ForegroundColor Yellow
    
    $reportFile = Join-Path $ReportDir "integration_test_results.xml"
    $htmlReportFile = Join-Path $ReportDir "integration_test_results.html"
    
    if (Test-Path $reportFile) {
        # Convertir XML a HTML (simplificado)
        $xmlContent = Get-Content $reportFile -Raw
        $htmlContent = @"
<!DOCTYPE html>
<html>
<head>
    <title>WindowsControl Integration Test Results</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .header { background-color: #f0f0f0; padding: 10px; border-radius: 5px; }
        .success { color: green; }
        .failure { color: red; }
        .test-case { margin: 10px 0; padding: 10px; border: 1px solid #ddd; border-radius: 3px; }
        pre { background-color: #f5f5f5; padding: 10px; overflow-x: auto; }
    </style>
</head>
<body>
    <div class="header">
        <h1>WindowsControl Integration Test Results</h1>
        <p>Fecha: $(Get-Date)</p>
        <p>Build Type: $BuildType</p>
        <p>Test Filter: $TestFilter</p>
    </div>
    
    <h2>Resultados XML</h2>
    <pre>$([System.Web.HttpUtility]::HtmlEncode($xmlContent))</pre>
</body>
</html>
"@
        
        $htmlContent | Out-File -FilePath $htmlReportFile -Encoding UTF8
        Write-Host "✓ Reporte HTML generado: $htmlReportFile" -ForegroundColor Green
        
        # Abrir reporte en el navegador
        if (Get-Command "Start-Process" -ErrorAction SilentlyContinue) {
            Start-Process $htmlReportFile
        }
    }
}

# Función para mostrar resumen
function Show-Summary {
    param([int]$ExitCode)
    
    Write-Host ""
    Write-Host "=== RESUMEN ===" -ForegroundColor Cyan
    Write-Host "Build Type: $BuildType"
    Write-Host "Test Filter: $TestFilter"
    
    if ($ExitCode -eq 0) {
        Write-Host "Estado: ÉXITO" -ForegroundColor Green
        Write-Host "Todas las pruebas de integración pasaron correctamente."
    }
    else {
        Write-Host "Estado: FALLO" -ForegroundColor Red
        Write-Host "Algunas pruebas de integración fallaron. Revise los logs para más detalles."
    }
    
    if ($GenerateReport) {
        $reportFile = Join-Path $ReportDir "integration_test_results.html"
        if (Test-Path $reportFile) {
            Write-Host "Reporte disponible en: $reportFile"
        }
    }
    
    Write-Host ""
}

# Función principal
function Main {
    try {
        Test-Prerequisites
        Clear-BuildDirectory
        Invoke-CMakeConfigure
        Invoke-Build
        $exitCode = Invoke-IntegrationTests
        New-TestReport
        Show-Summary -ExitCode $exitCode
        
        exit $exitCode
    }
    catch {
        Write-Error "Error en la ejecución: $_"
        exit 1
    }
}

# Ejecutar función principal
Main