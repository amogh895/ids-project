@echo off
echo ===================================================
echo Starting SmartIDS (Defensive Flow-Based NIDS)
echo ===================================================
echo.

REM Check Python
where python >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Python not found. Install Python 3.11+ and add to PATH.
    pause
    exit /b 1
)

REM Check Node
where node >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Node.js not found. Install Node.js 18+ and add to PATH.
    pause
    exit /b 1
)

REM Install backend deps if needed
if not exist ".venv" (
    echo [0/2] Installing backend dependencies...
    python -m pip install -r requirements.txt --quiet
)

REM Install frontend deps if needed
if not exist "frontend\node_modules" (
    echo [0/2] Installing frontend dependencies...
    cd frontend && npm install && cd ..
)

echo [1/2] Starting FastAPI Backend on http://localhost:8000 ...
start "SmartIDS Backend" cmd /k "python -m uvicorn api.main:app --host 127.0.0.1 --port 8000"

REM Wait for backend to be ready
echo      Waiting for backend to start...
timeout /t 5 /nobreak >nul

echo [2/2] Starting React + Vite Frontend on http://localhost:3000 ...
cd frontend
start "SmartIDS Frontend" cmd /k "npm run dev"
cd ..

echo.
echo ===================================================
echo SmartIDS is running!
echo Backend API  : http://localhost:8000/docs
echo Web Dashboard: http://localhost:3000
echo.
echo Close both terminal windows to stop.
echo ===================================================
