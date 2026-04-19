@echo off
setlocal

set "VENV_DIR=venv"

:: Check if python is installed
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo Python is not installed or not in the PATH.
    pause
    exit /b
)

:: Check if venv exists
if not exist "%VENV_DIR%" (
    echo Creating virtual environment...
    python -m venv %VENV_DIR%
    if %errorlevel% neq 0 (
        echo Failed to create virtual environment.
        pause
        exit /b
    )
    echo Virtual environment created.
) else (
    echo Virtual environment already exists.
)

:: Activate venv
call "%VENV_DIR%\Scripts\activate.bat"

:: Install requirements
if exist "requirements.txt" (
    echo Installing dependencies...
    pip install -r requirements.txt
    if %errorlevel% neq 0 (
        echo Failed to install dependencies.
        pause
        exit /b
    )
) else (
    echo requirements.txt not found. Skipping installation.
)

:: Run the application
echo Starting the Secure Diary Application...
python app.py

pause
