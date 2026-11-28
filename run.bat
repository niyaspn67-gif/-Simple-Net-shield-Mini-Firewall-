@echo off
title NETSHIELD // Mini Firewall & IP Defense
color 0B

echo ===================================================================
echo   NETSHIELD - Mini Firewall and IP Blocking System
echo   Launching Application (Standard User / Simulation Mode)...
echo ===================================================================
echo.

:: Check if virtual environment exists
if exist ".venv\Scripts\activate.bat" (
    call .venv\Scripts\activate.bat
    python app.py
) else (
    echo [INFO] Running using system Python...
    python app.py
)

if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Application failed to start.
    echo Please run 'setup.bat' first to install required dependencies.
    pause
)
