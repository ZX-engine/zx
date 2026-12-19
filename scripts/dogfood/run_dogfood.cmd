@echo off
setlocal EnableExtensions

for %%I in ("%~dp0..\..") do set "ROOT=%%~fI"
set "ZX=%ROOT%\target\release\zx.exe"
set "REQUEST=%~dp0bugs_request.json"

if not exist "%REQUEST%" (
  echo Dogfood request file is missing: "%REQUEST%" 1>&2
  exit /b 1
)

if not exist "%ZX%" goto :build
goto :init

:build
echo Building real ZX binaries...
pushd "%ROOT%"
cargo build --release -p zx-cli
set "RC=%ERRORLEVEL%"
popd
if not "%RC%"=="0" exit /b %RC%

:init
echo Ensuring ZX workspace metadata is initialized...
"%ZX%" init "%ROOT%"
if errorlevel 1 exit /b %ERRORLEVEL%

echo Running real ZX deep bug search against dogfood_cases...
set "RUNTIME_DIR=%TEMP%\zx-dogfood-runtime-%RANDOM%-%RANDOM%"
if not exist "%RUNTIME_DIR%" mkdir "%RUNTIME_DIR%"
if errorlevel 1 exit /b 1
copy /y "%ZX%" "%RUNTIME_DIR%\zx.exe" >nul
if errorlevel 1 (
  rmdir /s /q "%RUNTIME_DIR%" 2>nul
  exit /b 1
)
fc /b "%ZX%" "%RUNTIME_DIR%\zx.exe" >nul
if errorlevel 1 (
  rmdir /s /q "%RUNTIME_DIR%" 2>nul
  echo Temporary runtime copy integrity check failed. 1>&2
  exit /b 1
)
"%ZX%" stdio --workspace "%ROOT%" --zx-binary "%RUNTIME_DIR%\zx.exe" --request "%REQUEST%" --timeout-ms 120000 --trace
set "RC=%ERRORLEVEL%"
rmdir /s /q "%RUNTIME_DIR%" 2>nul
exit /b %RC%
