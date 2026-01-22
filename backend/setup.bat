@echo off
echo ========================================
echo Zero Trust Backend Setup Script
echo ========================================
echo.

echo [1/4] Creating virtual environment...
python -m venv venv
if errorlevel 1 (
    echo ERROR: Failed to create virtual environment
    pause
    exit /b 1
)

echo [2/4] Activating virtual environment...
call venv\Scripts\activate.bat

echo [3/4] Installing dependencies...
pip install --upgrade pip
pip install -r requirements.txt
if errorlevel 1 (
    echo ERROR: Failed to install dependencies
    pause
    exit /b 1
)

echo [4/4] Creating .env file...
if not exist .env (
    copy .env.example .env 2>nul
    if errorlevel 1 (
        echo WARNING: .env.example not found, creating basic .env...
        (
            echo DEBUG=True
            echo SERVER_PORT=8000
            echo MONGODB_URI=mongodb://localhost:27017
            echo DATABASE_NAME=zerotrust_db
            echo JWT_SECRET_KEY=your-secret-key-change-this-in-production-min-32-chars
        ) > .env
    )
    echo .env file created. Please update it with your settings.
) else (
    echo .env file already exists.
)

echo.
echo ========================================
echo Setup Complete!
echo ========================================
echo.
echo Next steps:
echo 1. Make sure MongoDB is running
echo 2. Update backend\.env with your MongoDB URI if needed
echo 3. Run: python app.py
echo.
pause
