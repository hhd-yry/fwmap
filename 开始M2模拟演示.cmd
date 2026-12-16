@echo off
rem R14-M2 standalone simulation demo. This is NOT the default app entry and
rem does not start tasks, read real resources, or write preferences.
rem Keep this file ASCII-only: cmd.exe parses .cmd in the OEM codepage.
setlocal
pushd "%~dp0"
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

set "PY="

py -3.13 -c "import sys, tkinter; sys.exit(0 if sys.version_info>=(3,11) else 1)" >nul 2>&1
if not errorlevel 1 set "PY=py -3.13"
if defined PY goto run

py -3 -c "import sys, tkinter; sys.exit(0 if sys.version_info>=(3,11) else 1)" >nul 2>&1
if not errorlevel 1 set "PY=py -3"
if defined PY goto run

python -c "import sys, tkinter; sys.exit(0 if sys.version_info>=(3,11) else 1)" >nul 2>&1
if not errorlevel 1 set "PY=python"
if defined PY goto run

if exist "%LocalAppData%\Programs\Python\Python313\python.exe" (
    "%LocalAppData%\Programs\Python\Python313\python.exe" -c "import sys, tkinter; sys.exit(0 if sys.version_info>=(3,11) else 1)" >nul 2>&1
    if not errorlevel 1 set "PY=%LocalAppData%\Programs\Python\Python313\python.exe"
)
if defined PY goto run

echo.
echo   Python 3.11 or newer with tkinter not found.
echo   Install it from https://www.python.org/downloads/
echo.
pause
popd
exit /b 1

:run
%PY% -X utf8 -m desk.m2sim %*
if errorlevel 1 pause
popd
exit /b 0
