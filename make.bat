@echo off
rem ==============================================================================
rem Script batch para Windows (permite usar "make" mesmo sem GNU Make instalado)
rem ==============================================================================
setlocal enabledelayedexpansion

set BUILD_DIR=build
set BUILD_TYPE=Release

if "%VCPKG_ROOT%"=="" (
    set VCPKG_ROOT=C:\vcpkg
)

set VCPKG_TOOLCHAIN=%VCPKG_ROOT%\scripts\buildsystems\vcpkg.cmake

if "%1"=="help" goto do_help
if "%1"=="info" goto do_info
if "%1"=="configure" goto do_configure
if "%1"=="clean" goto do_clean
if "%1"=="distclean" goto do_distclean
if "%1"=="test" goto do_test
if "%1"=="run" goto do_run
if "%1"=="" goto do_build
if "%1"=="build" goto do_build

echo [ERRO] Comando desconhecido: %1
goto do_help

:do_configure
echo ==^> [CMake] Configurando projeto (%BUILD_TYPE%)...
echo     Toolchain vcpkg: %VCPKG_TOOLCHAIN%
cmake -B %BUILD_DIR% -S . -DCMAKE_BUILD_TYPE=%BUILD_TYPE% -DCMAKE_TOOLCHAIN_FILE="%VCPKG_TOOLCHAIN%"
exit /b %ERRORLEVEL%

:do_build
if not exist "%BUILD_DIR%\CMakeCache.txt" (
    call :do_configure
    if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!
)
echo ==^> [CMake] Compilando projeto...
cmake --build %BUILD_DIR% --config %BUILD_TYPE% --parallel
exit /b %ERRORLEVEL%

:do_run
call :do_build
if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!
echo ==^> [Execucao] Iniciando paping.exe...
if exist "%BUILD_DIR%\%BUILD_TYPE%\paping.exe" (
    "%BUILD_DIR%\%BUILD_TYPE%\paping.exe" %2 %3 %4 %5 %6 %7 %8 %9
) else if exist "%BUILD_DIR%\Debug\paping.exe" (
    "%BUILD_DIR%\Debug\paping.exe" %2 %3 %4 %5 %6 %7 %8 %9
) else if exist "%BUILD_DIR%\paping.exe" (
    "%BUILD_DIR%\paping.exe" %2 %3 %4 %5 %6 %7 %8 %9
) else (
    echo [ERRO] Executavel paping.exe nao encontrado em %BUILD_DIR%
    exit /b 1
)
exit /b %ERRORLEVEL%

:do_test
call :do_build
if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!
echo ==^> [CTest] Executando testes...
ctest --test-dir %BUILD_DIR% --output-on-failure -C %BUILD_TYPE%
exit /b %ERRORLEVEL%

:do_clean
echo ==^> [CMake] Limpando artefatos de compilacao...
if exist "%BUILD_DIR%\CMakeCache.txt" (
    cmake --build %BUILD_DIR% --target clean
)
exit /b %ERRORLEVEL%

:do_distclean
echo ==^> [CMake] Removendo pasta build...
cmake -E remove_directory %BUILD_DIR%
exit /b %ERRORLEVEL%

:do_info
echo --- Diagnostico do Ambiente PaPing (Windows) ---
echo SO              : %OS%
echo Diretorio Build : %BUILD_DIR%
echo Build Type      : %BUILD_TYPE%
echo VCPKG_ROOT      : %VCPKG_ROOT%
echo VCPKG Toolchain : %VCPKG_TOOLCHAIN%
cmake --version
exit /b 0

:do_help
echo PaPing - Comandos disponiveis (Windows):
echo   make                   Configura ^(se necessario^) e compila o projeto
echo   make run [argumentos]  Compila e executa o binario principal
echo   make test              Compila e roda os testes automatizados
echo   make configure         Forca reconfiguracao do CMake com vcpkg
echo   make clean             Limpa os arquivos compilados
echo   make distclean         Remove completamente o diretorio build\
echo   make info              Exibe informacoes do ambiente
echo   make help              Exibe esta mensagem
exit /b 0
