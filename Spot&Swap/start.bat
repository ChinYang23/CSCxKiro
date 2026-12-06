@echo off
REM Spot and Swap: start the local app on Windows. Double-click this file.
REM First run: creates a private Python environment and installs 3 packages (needs internet once).
cd /d "%~dp0"
set "PORT=8000"
set "URL=http://127.0.0.1:%PORT%"

set "PY=python"
where py >nul 2>nul && set "PY=py -3"
%PY% --version >nul 2>nul || goto nopython

if not exist ".venv\Scripts\python.exe" (
  echo First run: setting up, about a minute...
  %PY% -m venv .venv || goto failed
)
".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r api\requirements.txt || goto failed

echo.
echo   Spot^&Swap is running at  %URL%
echo   API docs:                %URL%/docs
echo   Close this window or press Ctrl+C to stop.
echo.

start "" cmd /c "timeout /t 3 >nul & start %URL%"
cd api
"..\.venv\Scripts\python.exe" -m uvicorn main:app --host 127.0.0.1 --port %PORT%
goto end

:nopython
echo Python 3.9 or newer is needed.
echo Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH", then run this again.
pause
goto end

:failed
echo Setup failed. Check your internet connection and try again.
pause

:end
