@echo off
rem Repo-local CyberSnipe CLI launcher for Windows.
setlocal EnableExtensions
set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
if defined PYTHONPATH (
  set "PYTHONPATH=%SCRIPT_DIR%\src;%PYTHONPATH%"
) else (
  set "PYTHONPATH=%SCRIPT_DIR%\src"
)

if not exist "%SCRIPT_DIR%\.venv\Scripts\python.exe" goto try_py
"%SCRIPT_DIR%\.venv\Scripts\python.exe" -m bounty_hunter.cli %*
exit /b %ERRORLEVEL%

:try_py
where py >nul 2>nul
if errorlevel 1 goto try_python
py -3 -m bounty_hunter.cli %*
exit /b %ERRORLEVEL%

:try_python
python -m bounty_hunter.cli %*
exit /b %ERRORLEVEL%
