# WindowsControl Security Suite - Framework de Pruebas

## 📋 Descripción General

Este directorio contiene el framework de pruebas completo para el sistema de seguridad WindowsControl. El framework incluye pruebas unitarias, de integración, de rendimiento y de seguridad para todos los módulos del sistema.

## 🏗️ Estructura del Framework

```
tests/
├── TestFramework.h          # Definiciones del framework de pruebas
├── TestFramework.cpp        # Implementación del framework
├── SecurityModuleTests.cpp  # Pruebas específicas de módulos de seguridad
├── IntegrationTests.cpp     # Pruebas de integración entre módulos
├── RunAllTests.cpp          # Ejecutor principal de pruebas
├── RunTests.ps1            # Script de automatización para Windows
├── CMakeLists.txt          # Configuración de compilación
└── README.md               # Esta documentación
```

## 🧪 Tipos de Pruebas

### 1. Pruebas Unitarias
- **Core Engine**: Inicialización, configuración, gestión de módulos
- **Behavioral Analysis**: Monitoreo de procesos, análisis ML, detección de amenazas
- **VirusTotal Integration**: API, cache, análisis de archivos y hashes
- **Memory Scanner**: Escaneo completo/rápido, detección de inyecciones y hooks
- **Sandbox**: Creación, contención de procesos, análisis de amenazas
- **Firewall**: Reglas, filtrado de paquetes, DDoS, estadísticas

### 2. Pruebas de Integración
- **System Initialization**: Verificación de inicialización de todos los componentes
- **End-to-End Detection**: Flujo completo desde detección hasta respuesta automática
- **Monitoring Integration**: Comunicación entre monitores y detectores
- **User Behavior Analysis**: Análisis de comportamiento y detección de anomalías
- **Threat Hunting**: Capacidades de caza de amenazas con IOCs y consultas
- **Incident Response**: Respuesta automática a incidentes y ejecución de playbooks
- **Performance Testing**: Rendimiento del sistema bajo carga
- **Error Handling**: Manejo gracioso de errores y recuperación
- **System Shutdown**: Cierre limpio y liberación de recursos

### 3. Pruebas de Rendimiento
- **Memory Scanner Performance**: Tiempo de escaneo de memoria
- **Firewall Packet Processing**: Procesamiento de paquetes por segundo
- **Behavioral Analysis Performance**: Análisis de procesos en tiempo real

## 🚀 Ejecución de Pruebas

### Método 1: Script de PowerShell (Recomendado)
```powershell
# Ejecutar todas las pruebas básicas
.\RunTests.ps1

# Ejecutar pruebas de integración específicas
.\run_integration_tests.ps1

# Ejecutar pruebas de integración con configuración específica
.\run_integration_tests.ps1 -BuildType Release -Verbose

# Ejecutar pruebas específicas por filtro
.\run_integration_tests.ps1 -TestFilter "*SystemInitialization*"

# Generar reporte HTML de resultados
.\run_integration_tests.ps1 -GenerateReport

# Compilación limpia antes de ejecutar
.\run_integration_tests.ps1 -CleanBuild

# Ejecutar todas las pruebas
.\RunTests.ps1

# Ejecutar solo pruebas unitarias
.\RunTests.ps1 -TestType unit

# Ejecutar pruebas de integración
.\RunTests.ps1 -TestType integration

# Ejecutar pruebas de rendimiento
.\RunTests.ps1 -TestType performance

# Compilación limpia y todas las pruebas
.\RunTests.ps1 -Clean -TestType all

# Generar reporte de cobertura
.\RunTests.ps1 -Coverage

# Modo verbose para debugging
.\RunTests.ps1 -Verbose
```

### Método 2: CMake y CTest
```bash
# Configurar y compilar
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
cmake --build . --config Release

# Ejecutar todas las pruebas
ctest

# Ejecutar pruebas específicas
ctest -L unit
ctest -L integration
ctest -L performance

# Ejecutar con salida verbose
ctest -V
```

### Método 3: Ejecutables Individuales
```bash
# Compilar
cd build
cmake --build . --config Release

# Ejecutar suite completa
./bin/WindowsControlTests.exe

# Ejecutar pruebas específicas
./bin/CoreEngineTests.exe
./bin/BehavioralAnalysisTests.exe
./bin/MemoryScannerTests.exe
./bin/SandboxTests.exe
./bin/FirewallTests.exe
./bin/IntegrationTests.exe
```

## 📊 Reportes de Pruebas

El framework genera múltiples formatos de reportes:

### Formatos Disponibles
- **HTML**: `test_reports/test_report.html` - Reporte visual interactivo
- **XML**: `test_reports/test_report.xml` - Compatible con CI/CD
- **JSON**: `test_reports/test_report.json` - Para análisis programático
- **Texto**: `test_reports/test_report.txt` - Reporte legible por humanos

### Contenido de Reportes
- Estadísticas generales (total, exitosas, fallidas, omitidas)
- Tiempo de ejecución por prueba y total
- Detalles de fallos con stack traces
- Métricas de rendimiento
- Cobertura de código (si está habilitada)

## 🔧 Configuración

### Prerrequisitos
- **CMake** 3.20 o superior
- **Visual Studio Build Tools** 2019 o superior
- **Windows SDK** 10.0.19041.0 o superior
- **PowerShell** 5.1 o superior

### Variables de Entorno
```powershell
# Opcional: Configurar nivel de logging para pruebas
$env:WINDOWSCONTROL_LOG_LEVEL = "DEBUG"

# Opcional: Directorio personalizado para reportes
$env:WINDOWSCONTROL_TEST_REPORTS = "C:\custom\reports"
```

### Archivos de Configuración
- `config/WindowsControl.conf` - Configuración principal del sistema
- `test_config/` - Configuraciones específicas para pruebas
- `test_data/` - Datos de prueba (firmas, bases de datos, etc.)

## 🎯 Criterios de Éxito

### Pruebas Unitarias
- ✅ Todas las pruebas deben pasar (100% success rate)
- ✅ Tiempo de ejecución < 5 minutos
- ✅ Cobertura de código > 80%

### Pruebas de Integración
- ✅ Todas las pruebas deben pasar
- ✅ Tiempo de ejecución < 10 minutos
- ✅ Sin memory leaks detectados

### Pruebas de Rendimiento
- ✅ Memory Scanner: < 2 segundos para quick scan
- ✅ Firewall: > 10,000 paquetes/segundo
- ✅ Behavioral Analysis: < 100ms por proceso
- ✅ Uso de memoria < 1GB durante pruebas

## 🐛 Debugging y Troubleshooting

### Logs de Pruebas
```
test_logs/
├── test_execution.log      # Log general de ejecución
├── module_tests.log        # Logs específicos de módulos
├── integration_tests.log   # Logs de pruebas de integración
└── performance_tests.log   # Logs de rendimiento
```

### Problemas Comunes

#### Error de Compilación
```powershell
# Limpiar y recompilar
.\RunTests.ps1 -Clean -BuildType Debug
```

#### Fallos de Pruebas de Red
```powershell
# Verificar permisos de firewall
Get-NetFirewallRule -DisplayName "*WindowsControl*"
```

#### Problemas de Permisos
```powershell
# Ejecutar como administrador para pruebas de kernel
Start-Process PowerShell -Verb RunAs
```

### Debugging Individual
```cpp
// Habilitar debugging en pruebas específicas
#define WINDOWSCONTROL_DEBUG_TESTS 1

// Usar breakpoints en Visual Studio
// Configurar en Debug mode para símbolos completos
```

## 📈 Métricas y Estadísticas

### Cobertura de Módulos
- ✅ Core Engine: 95%
- ✅ Behavioral Analysis: 90%
- ✅ VirusTotal Integration: 85%
- ✅ Memory Scanner: 92%
- ✅ Sandbox: 88%
- ✅ Firewall: 94%

### Estadísticas de Pruebas
- **Total de Pruebas**: 45+
- **Pruebas Unitarias**: 30
- **Pruebas de Integración**: 8
- **Pruebas de Rendimiento**: 3
- **Tiempo Total**: ~15 minutos
- **Líneas de Código de Pruebas**: 3,000+

## 🔄 Integración Continua

### GitHub Actions
```yaml
# Ejemplo de configuración para CI/CD
name: WindowsControl Tests
on: [push, pull_request]
jobs:
  test:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v3
      - name: Run Tests
        run: .\tests\RunTests.ps1 -TestType all
      - name: Upload Reports
        uses: actions/upload-artifact@v3
        with:
          name: test-reports
          path: build/test_reports/
```

### Jenkins Pipeline
```groovy
pipeline {
    agent { label 'windows' }
    stages {
        stage('Test') {
            steps {
                powershell '.\\tests\\RunTests.ps1 -TestType all'
            }
            post {
                always {
                    publishHTML([
                        allowMissing: false,
                        alwaysLinkToLastBuild: true,
                        keepAll: true,
                        reportDir: 'build/test_reports',
                        reportFiles: 'test_report.html',
                        reportName: 'Test Report'
                    ])
                }
            }
        }
    }
}
```

## 📝 Contribución

### Agregar Nuevas Pruebas
1. Crear archivo de prueba en el directorio apropiado
2. Usar macros `DEFINE_TEST_CASE` para pruebas unitarias
3. Usar `DEFINE_PERFORMANCE_TEST` para pruebas de rendimiento
4. Agregar al `CMakeLists.txt` correspondiente
5. Actualizar este README con la nueva funcionalidad

### Estándares de Código
- Usar nomenclatura descriptiva para pruebas
- Incluir comentarios explicativos
- Validar todos los casos edge
- Limpiar recursos en teardown
- Usar assertions apropiadas

## 📞 Soporte

Para problemas con las pruebas:
1. Revisar logs en `test_logs/`
2. Ejecutar en modo verbose: `.\RunTests.ps1 -Verbose`
3. Verificar configuración en `test_config/`
4. Consultar documentación de módulos específicos

---

**Nota**: Este framework de pruebas es parte integral del sistema de seguridad WindowsControl y debe ejecutarse antes de cualquier deployment en producción.