@echo off
setlocal
set "VALIDATOR=%~dp0scripts\validate_windows.ps1"
if not exist "%VALIDATOR%" (
  echo ERROR: Validation script not found:
  echo %VALIDATOR%
  pause
  exit /b 2
)
echo ============================================================
echo ZX - build, run tests, validate integrated MCP, and package
echo ============================================================
echo This checks the source and builds one public executable: zx.exe.
echo It does not install over your existing program directory.
echo.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%VALIDATOR%" -PackageWindowsX64
set "RESULT=%ERRORLEVEL%"
echo.
if "%RESULT%"=="0" (
  echo PASS: source validation and isolated installer/MCP tests succeeded.
  echo See docs\validation\FINAL_ENGINEERING_AND_TEST_RESULTS_2026-10-12.md
  echo A single-executable Windows x64 archive is under release\artifacts\x86_64-pc-windows-msvc\
) else (
  echo FAIL: validation stopped with exit code %RESULT%.
  echo Read docs\validation\FINAL_ENGINEERING_AND_TEST_RESULTS_2026-10-12.md
)
echo.
pause
exit /b %RESULT%
