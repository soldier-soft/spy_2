@echo off
echo ==========================================
echo Starting spyUSB System
echo ==========================================

echo Starting Backend Server (Port 8000)...
start "Backend" cmd /k "cd backend && call venv\Scripts\activate.bat && uvicorn server:app --reload --port 8000"

echo Starting Frontend Server (Port 3000)...
start "Frontend" cmd /k "cd frontend && npm start"

echo.
echo Servers are starting in new windows.
echo Ensure MongoDB is running on localhost:27017.
echo ==========================================
