@echo off
title ASTRA SecPulse SaaS v1.0
cd /d "%~dp0"
start "" "http://127.0.0.1:47950"
python server.py
pause
