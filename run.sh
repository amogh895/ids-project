#!/usr/bin/env bash
set -e

echo "==================================================="
echo "Starting SmartIDS (Defensive Flow-Based NIDS)"
echo "==================================================="
echo ""

# Check Python
if ! command -v python3 &>/dev/null && ! command -v python &>/dev/null; then
    echo "[ERROR] Python not found. Install Python 3.11+ first."
    exit 1
fi
PY=$(command -v python3 || command -v python)

# Check Node
if ! command -v node &>/dev/null; then
    echo "[ERROR] Node.js not found. Install Node.js 18+ first."
    exit 1
fi

# Install backend deps if needed
if [ ! -d ".venv" ] && ! $PY -c "import fastapi" 2>/dev/null; then
    echo "[0/2] Installing backend dependencies..."
    $PY -m pip install -r requirements.txt --quiet
fi

# Install frontend deps if needed
if [ ! -d "frontend/node_modules" ]; then
    echo "[0/2] Installing frontend dependencies..."
    (cd frontend && npm install)
fi

echo "[1/2] Starting FastAPI Backend on http://localhost:8000 ..."
$PY -m uvicorn api.main:app --host 127.0.0.1 --port 8000 &
BACKEND_PID=$!

# Wait for backend to be ready
echo "     Waiting for backend to start..."
for i in $(seq 1 30); do
    if curl -sf http://127.0.0.1:8000/api/status >/dev/null 2>&1; then
        echo "     Backend is ready."
        break
    fi
    sleep 1
done

echo "[2/2] Starting React + Vite Frontend on http://localhost:3000 ..."
cd frontend && npm run dev &
FRONTEND_PID=$!
cd ..

echo ""
echo "==================================================="
echo "SmartIDS is running!"
echo "Backend API  : http://localhost:8000/docs"
echo "Web Dashboard: http://localhost:3000"
echo "Press Ctrl+C to stop both services."
echo "==================================================="

cleanup() {
    echo ""
    echo "Shutting down SmartIDS..."
    kill $BACKEND_PID $FRONTEND_PID 2>/dev/null
    wait $BACKEND_PID $FRONTEND_PID 2>/dev/null
    echo "Done."
}
trap cleanup EXIT INT TERM
wait
