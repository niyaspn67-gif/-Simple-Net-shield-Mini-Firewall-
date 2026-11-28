@echo off
title NETSHIELD - Automated Windows Setup
color 0B

echo ===================================================================
echo   NETSHIELD - Mini Firewall and IP Blocking System
echo   Automated Windows Environment Setup & Installation
echo ===================================================================
echo.

:: 1. Verify Python Installation
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python was not found in your system PATH.
    echo Please install Python 3.11 or later from https://www.python.org/
    echo Make sure to check the box "Add Python to PATH" during installation.
    echo.
    pause
    exit /b 1
)

echo [1/4] Python found:
python --version
echo.

:: 2. Create Virtual Environment
echo [2/4] Initializing Python Virtual Environment (.venv)...
if not exist ".venv" (
    python -m venv .venv
    echo Virtual environment created successfully.
) else (
    echo Virtual environment (.venv) already exists.
)
echo.

:: 3. Upgrade pip and install dependencies
echo [3/4] Installing application dependencies from requirements.txt...
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt
echo Dependencies installed successfully.
echo.

:: 4. Initialize SQLite Database Schema
echo [4/4] Initializing NETSHIELD Database Schema...
python core\database.py
echo.

echo ===================================================================
echo   SETUP COMPLETE! NETSHIELD is ready to run.
echo.
echo   To launch in Simulation Mode:
echo     Double-click 'run.bat'
echo.
echo   To launch in Real Firewall Mode (Windows Defender Firewall):
echo     Right-click 'run_admin.bat' and select 'Run as Administrator'
echo ===================================================================
echo.
pause
