@echo off
title CyberTool Launcher
cd /d "%~dp0"
echo =================================================================
echo      CYBERTOOL - RECONNAISSANCE & SECURITY AUDIT
echo =================================================================
echo.
echo [*] Launching Streamlit Web Server...
echo [*] Opening browser at http://localhost:8501 ...
echo.
timeout /t 2 /nobreak >nul
start http://localhost:8501
python -m streamlit run ui\app.py --server.headless=true --server.port=8501 --theme.base=dark
pause
