@echo off
rem Double-click in File Explorer: upgrade to the version in this folder (new MCP server and skills), keeping your settings.
rem Runs install\install.ps1 -Upgrade and keeps the window open at the end.
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install\start-docker.ps1"
if errorlevel 1 goto done
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install\install.ps1" -Upgrade %*
:done
set rc=%ERRORLEVEL%
echo.
if "%rc%"=="0" (echo Finished.) else (echo Stopped with an error. The messages above say why.)
pause
exit /b %rc%
