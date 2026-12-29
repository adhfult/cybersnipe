@echo off
setlocal
set "NoDefaultCurrentDirectoryInExePath=1"
where.exe /Q $PATH:py.exe
if errorlevel 1 goto python
py.exe -3 -I -S -B "%~dp0launch.py"
goto result
:python
where.exe /Q $PATH:python.exe
if errorlevel 1 goto missing
python.exe -I -S -B "%~dp0launch.py"
:result
if not errorlevel 1 exit /b 0
echo See START HERE.html for setup help.
pause
exit /b 1
:missing
echo Install Python 3.11 through 3.14 with SQLite, then try again.
pause
exit /b 1
