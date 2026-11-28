@echo off
echo ===================================================
echo Starting SmartIDS (Defensive Flow-Based NIDS)
echo ===================================================

echo [1/2] Starting FastAPI Backend on http://localhost:8000 ...
start "SmartIDS Backend" cmd /k "python -m uvicorn api.main:app --host 0.0.0.0 --port 8000"

echo [2/2] Starting React + Vite Frontend on http://localhost:3000 ...
cd frontend
start "SmartIDS Frontend" cmd /k "npm run dev"

echo.
echo ===================================================
echo SmartIDS is booting up!
echo Backend API : http://localhost:8000/docs
echo Web Dashboard: http://localhost:3000
echo ===================================================
