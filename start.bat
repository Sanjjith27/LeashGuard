@echo off
rem LeashGuard one-click launcher for Windows.
rem   start.bat         set up what is missing, start the API and the console, open the browser
rem   start.bat check   set up what is missing, then stop without starting anything
setlocal EnableExtensions
title LeashGuard
cd /d "%~dp0"

echo.
echo  LeashGuard - deterministic agent firewall
echo  ------------------------------------------

rem --- Python 3.11+ (the project's .venv is used when it exists) -------------
set "PY=python"
if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"
"%PY%" -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
if errorlevel 1 (
  echo  [x] Python 3.11 or newer was not found.
  echo      Install it from https://www.python.org/downloads/ ^(tick "Add python.exe to PATH"^), then run start.bat again.
  goto :fail
)

rem --- Node.js, for the console --------------------------------------------
where npm >nul 2>&1
if errorlevel 1 (
  echo  [x] Node.js was not found.
  echo      Install the LTS version from https://nodejs.org/, then run start.bat again.
  goto :fail
)

rem --- Local settings ----------------------------------------------------
if not exist ".env" (
  copy ".env.example" ".env" >nul
  echo  [+] Created .env from .env.example.
)

rem --- Backend packages ----------------------------------------------------
"%PY%" -c "import fastapi, uvicorn, dotenv, pydantic" >nul 2>&1
if errorlevel 1 (
  echo  [+] Installing backend packages ^(first run only^)...
  "%PY%" -m pip install -r backend\requirements.txt
  if errorlevel 1 (
    echo  [x] Installing backend packages failed. Read the pip output above.
    goto :fail
  )
)

rem --- Frontend packages ---------------------------------------------------
if not exist "frontend\node_modules" (
  echo  [+] Installing console packages ^(first run only^)...
  pushd frontend
  call npm install
  if errorlevel 1 (
    popd
    echo  [x] Installing console packages failed. Read the npm output above.
    goto :fail
  )
  popd
)

rem --- Synthetic mailbox -------------------------------------------------
if not exist "data\leashguard.db" (
  echo  [+] Creating the synthetic mailbox...
  "%PY%" -m data.seed_data
  if errorlevel 1 (
    echo  [x] Creating the mailbox failed. Read the output above.
    goto :fail
  )
)

rem --- Which agent will run ----------------------------------------------
set "AGENT=scripted stand-in (offline)"
findstr /r /c:"^LLM_API_KEY=..*" ".env" >nul 2>&1 && set "AGENT=live model from LLM_API_KEY in .env"
echo  [ok] Setup complete. Agent: %AGENT%

if /i "%~1"=="check" (
  echo      Check only: nothing was started. Run start.bat without arguments to launch.
  exit /b 0
)

rem --- Start the API and the console, each in its own window --------------
netstat -ano | findstr /r /c:":8000 .*LISTENING" >nul 2>&1
if errorlevel 1 (
  start "LeashGuard API (close to stop)" cmd /k ""%PY%" -m uvicorn backend.main:app --port 8000"
) else (
  echo  [i] Something is already listening on port 8000; using it as the API.
)

netstat -ano | findstr /r /c:":5173 .*LISTENING" >nul 2>&1
if errorlevel 1 (
  start "LeashGuard console (close to stop)" /d "%~dp0frontend" cmd /k "npm run dev"
) else (
  echo  [i] Something is already listening on port 5173; using it as the console.
)

rem --- Wait for the API, then open the console ------------------------------
echo  [..] Waiting for the API on http://localhost:8000 ...
set /a TRIES=0
:wait_api
curl -s -o nul http://127.0.0.1:8000/health >nul 2>&1 && goto :api_ready
set /a TRIES+=1
if %TRIES% geq 45 (
  echo  [!] The API did not answer within 45 seconds. Check the "LeashGuard API" window for errors.
  goto :open
)
ping -n 2 127.0.0.1 >nul
goto :wait_api

:api_ready
echo  [ok] API is up. OpenAPI docs: http://localhost:8000/docs

:open
rem Give Vite a moment on its first start.
ping -n 4 127.0.0.1 >nul
start "" "http://localhost:5173"
echo  [ok] Console opening at http://localhost:5173
echo      Sign in with the demo OTP shown on the sign-in page, then open Judge Sandbox.
echo      To stop LeashGuard, close the "LeashGuard API" and "LeashGuard console" windows.
echo.
exit /b 0

:fail
echo.
echo  Nothing was started.
pause
exit /b 1
