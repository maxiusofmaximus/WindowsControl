# WindowsControl Security Suite - Test Automation Script
# Este script automatiza la compilación y ejecución de todas las pruebas

param(
    [string]$BuildType = "Release",
    [string]$TestType = "all",
    [switch]$Clean = $false,
    [switch]$Verbose = $false,
    [switch]$Coverage = $false,
    [switch]$GenerateReports = $true,
    [switch]$Help = $false
)

# Mostrar ayuda
if ($Help) {
    Write-Host "WindowsControl Security Suite - Test Runner" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Uso: .\RunTests.ps1 [opciones]" -ForegroundColor White
    Write-Host ""
    Write-Host "Opciones:" -ForegroundColor Yellow
    Write-Host "  -BuildType <tipo>     Tipo de compilación (Debug/Release) [Default: Release]"
    Write-Host "  -TestType <tipo>      Tipo de pruebas (unit/integration/performance/all) [Default: all]"
    Write-Host "  -Clean               Limpiar compilación anterior"
    Write-Host "  -Verbose             Salida detallada"
    Write-Host "  -Coverage            Generar reporte de cobertura"
    Write-Host "  -GenerateReports     Generar reportes de pruebas [Default: true]"
    Write-Host "  -Help                Mostrar esta ayuda"
    Write-Host ""
    Write-Host "Ejemplos:" -ForegroundColor Green
    Write-Host "  .\RunTests.ps1                          # Ejecutar todas las pruebas"
    Write-Host "  .\RunTests.ps1 -TestType unit           # Solo pruebas unitarias"
    Write-Host "  .\RunTests.ps1 -BuildType Debug -Clean  # Compilación limpia en modo Debug"
    Write-Host "  .\RunTests.ps1 -Coverage                # Generar reporte de cobertura"
    exit 0
}

# Configuración
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$BuildDir = Join-Path $ProjectRoot "build"
$TestDir = Join-Path $BuildDir "tests"
$BinDir = Join-Path $BuildDir "bin"
$ReportsDir = Join-Path $BuildDir "test_reports"

# Funciones auxiliares
function Write-Status {
    param([string]$Message, [string]$Color = "Green")
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] $Message" -ForegroundColor $Color
}

function Write-Error-Status {
    param([string]$Message)
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] ERROR: $Message" -ForegroundColor Red
}

function Write-Warning-Status {
    param([string]$Message)
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] WARNING: $Message" -ForegroundColor Yellow
}

function Test-Prerequisites {
    Write-Status "Verificando prerrequisitos..." "Cyan"
    
    # Verificar CMake
    try {
        $cmakeVersion = cmake --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Status "CMake encontrado: $($cmakeVersion[0])"
        } else {
            throw "CMake no encontrado"
        }
    } catch {
        Write-Error-Status "CMake no está instalado o no está en el PATH"
        return $false
    }
    
    # Verificar Visual Studio Build Tools
    $vsWhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vsWhere) {
        $vsInstallations = & $vsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($vsInstallations) {
            Write-Status "Visual Studio Build Tools encontrado: $vsInstallations"
        } else {
            Write-Warning-Status "Visual Studio Build Tools no encontrado, intentando con compilador por defecto"
        }
    }
    
    return $true
}

function Initialize-BuildEnvironment {
    Write-Status "Inicializando entorno de compilación..." "Cyan"
    
    # Crear directorios necesarios
    @($BuildDir, $TestDir, $BinDir, $ReportsDir) | ForEach-Object {
        if (!(Test-Path $_)) {
            New-Item -ItemType Directory -Path $_ -Force | Out-Null
            Write-Status "Creado directorio: $_"
        }
    }
    
    # Limpiar compilación anterior si se solicita
    if ($Clean) {
        Write-Status "Limpiando compilación anterior..." "Yellow"
        Get-ChildItem $BuildDir -Recurse | Remove-Item -Force -Recurse -ErrorAction SilentlyContinue
        @($BuildDir, $TestDir, $BinDir, $ReportsDir) | ForEach-Object {
            if (!(Test-Path $_)) {
                New-Item -ItemType Directory -Path $_ -Force | Out-Null
            }
        }
    }
}

function Build-Project {
    Write-Status "Compilando proyecto..." "Cyan"
    
    Push-Location $BuildDir
    try {
        # Configurar CMake
        Write-Status "Configurando CMake..."
        $cmakeArgs = @(
            ".."
            "-DCMAKE_BUILD_TYPE=$BuildType"
            "-DBUILD_TESTING=ON"
        )
        
        if ($Coverage) {
            $cmakeArgs += "-DCMAKE_CXX_FLAGS=--coverage"
        }
        
        & cmake @cmakeArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Error en configuración de CMake"
        }
        
        # Compilar
        Write-Status "Compilando..."
        & cmake --build . --config $BuildType --parallel
        if ($LASTEXITCODE -ne 0) {
            throw "Error en compilación"
        }
        
        Write-Status "Compilación completada exitosamente" "Green"
        
    } catch {
        Write-Error-Status "Error durante la compilación: $_"
        return $false
    } finally {
        Pop-Location
    }
    
    return $true
}

function Run-Tests {
    param([string]$Type)
    
    Write-Status "Ejecutando pruebas ($Type)..." "Cyan"
    
    $testExecutable = Join-Path $BinDir "WindowsControlTests.exe"
    if (!(Test-Path $testExecutable)) {
        Write-Error-Status "Ejecutable de pruebas no encontrado: $testExecutable"
        return $false
    }
    
    Push-Location $BuildDir
    try {
        $testArgs = @()
        
        switch ($Type.ToLower()) {
            "unit" { $testArgs += "--category=CORE" }
            "integration" { $testArgs += "--integration" }
            "performance" { $testArgs += "--performance" }
            "all" { $testArgs += "--all" }
            default { $testArgs += "--all" }
        }
        
        if ($Verbose) {
            $testArgs += "--verbose"
        }
        
        Write-Status "Ejecutando: $testExecutable $($testArgs -join ' ')"
        & $testExecutable @testArgs
        
        $testResult = $LASTEXITCODE
        
        if ($testResult -eq 0) {
            Write-Status "Todas las pruebas pasaron exitosamente" "Green"
        } else {
            Write-Error-Status "Algunas pruebas fallaron (código de salida: $testResult)"
        }
        
        return $testResult -eq 0
        
    } catch {
        Write-Error-Status "Error ejecutando pruebas: $_"
        return $false
    } finally {
        Pop-Location
    }
}

function Generate-CoverageReport {
    if (!$Coverage) {
        return
    }
    
    Write-Status "Generando reporte de cobertura..." "Cyan"
    
    Push-Location $BuildDir
    try {
        # Buscar archivos .gcno y .gcda
        $gcovFiles = Get-ChildItem -Recurse -Filter "*.gcno"
        if ($gcovFiles.Count -eq 0) {
            Write-Warning-Status "No se encontraron archivos de cobertura"
            return
        }
        
        # Ejecutar gcov
        foreach ($file in $gcovFiles) {
            & gcov $file.FullName 2>$null
        }
        
        # Generar reporte HTML si lcov está disponible
        try {
            & lcov --capture --directory . --output-file coverage.info 2>$null
            & genhtml coverage.info --output-directory $ReportsDir\coverage 2>$null
            Write-Status "Reporte de cobertura HTML generado en: $ReportsDir\coverage"
        } catch {
            Write-Warning-Status "lcov/genhtml no disponible, reporte básico generado"
        }
        
    } catch {
        Write-Warning-Status "Error generando reporte de cobertura: $_"
    } finally {
        Pop-Location
    }
}

function Show-TestSummary {
    Write-Status "Resumen de ejecución de pruebas" "Cyan"
    Write-Host "================================" -ForegroundColor Cyan
    
    # Buscar archivos de reporte
    $reportFiles = @(
        (Join-Path $ReportsDir "test_report.txt"),
        (Join-Path $ReportsDir "test_report.html"),
        (Join-Path $ReportsDir "test_report.xml"),
        (Join-Path $ReportsDir "test_report.json")
    )
    
    foreach ($reportFile in $reportFiles) {
        if (Test-Path $reportFile) {
            $extension = [System.IO.Path]::GetExtension($reportFile).ToUpper()
            Write-Status "Reporte $extension generado: $reportFile"
        }
    }
    
    # Mostrar estadísticas básicas si el archivo de texto existe
    $textReport = Join-Path $ReportsDir "test_report.txt"
    if (Test-Path $textReport) {
        Write-Host ""
        Write-Host "Estadísticas de pruebas:" -ForegroundColor Yellow
        $content = Get-Content $textReport
        $content | Where-Object { $_ -match "(Total|Exitosas|Fallidas|Tiempo|Tasa)" } | ForEach-Object {
            Write-Host "  $_" -ForegroundColor White
        }
    }
    
    # Mostrar ubicación de reportes
    Write-Host ""
    Write-Host "Reportes disponibles en: $ReportsDir" -ForegroundColor Green
    
    # Abrir reporte HTML si existe
    $htmlReport = Join-Path $ReportsDir "test_report.html"
    if ((Test-Path $htmlReport) -and $GenerateReports) {
        $openReport = Read-Host "¿Desea abrir el reporte HTML? (s/N)"
        if ($openReport -eq "s" -or $openReport -eq "S") {
            Start-Process $htmlReport
        }
    }
}

function Main {
    Write-Host ""
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "WindowsControl Security Suite - Tests" -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host ""
    
    $startTime = Get-Date
    
    # Verificar prerrequisitos
    if (!(Test-Prerequisites)) {
        exit 1
    }
    
    # Inicializar entorno
    Initialize-BuildEnvironment
    
    # Compilar proyecto
    if (!(Build-Project)) {
        Write-Error-Status "Falló la compilación"
        exit 1
    }
    
    # Ejecutar pruebas
    $testSuccess = Run-Tests -Type $TestType
    
    # Generar reporte de cobertura
    Generate-CoverageReport
    
    # Mostrar resumen
    Show-TestSummary
    
    $endTime = Get-Date
    $duration = $endTime - $startTime
    
    Write-Host ""
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "Tiempo total de ejecución: $($duration.ToString('mm\:ss'))" -ForegroundColor White
    
    if ($testSuccess) {
        Write-Host "¡Ejecución de pruebas completada exitosamente!" -ForegroundColor Green
        exit 0
    } else {
        Write-Host "Ejecución de pruebas completada con errores" -ForegroundColor Red
        exit 1
    }
}

# Ejecutar función principal
Main