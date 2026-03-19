@echo off
echo ==========================================
echo Starting Setup for spyUSB Configuration
echo ==========================================

echo.
echo [1/3] Setting up Python 3.11 Virtual Environment...
cd backend
:: Attempt to use 'py -3.11' if available, fallback to 'python'
py -3.11 -m venv venv 2>NUL || python -m venv venv
call venv\Scripts\activate.bat

echo.
echo [2/3] Installing Backend Dependencies...
python -m pip install --upgrade pip
pip install -r requirements.txt
cd ..

echo.
echo [3/3] Installing Frontend Dependencies...
cd frontend
call npm install
cd ..

echo.
echo ==========================================
echo Setup Complete!
echo Ensure MongoDB is running on localhost:27017
echo You can now use run.bat to start the system.
echo ==========================================
pause
