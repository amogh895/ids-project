#!/usr/bin/env bash
set -e

echo "==================================================="
echo "Starting SmartIDS (Defensive Flow-Based NIDS)"
echo "==================================================="

echo "[1/2] Starting FastAPI Backend on http://localhost:8000 ..."
python -m uvicorn api.main:app --host 0.0.0.0 --port 8000 &
BACKEND_PID=$!

echo "[2/2] Starting React + Vite Frontend on http://localhost:3000 ..."
cd frontend && npm run dev &
FRONTEND_PID=$!

echo ""
echo "==================================================="
echo "SmartIDS is running!"
echo "Backend API  : http://localhost:8000/docs"
echo "Web Dashboard: http://localhost:3000"
echo "Press Ctrl+C to stop both services."
echo "==================================================="

trap "kill $BACKEND_PID $FRONTEND_PID 2>/dev/null" EXIT
wait
