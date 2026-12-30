@echo off
cd /d "%~dp0"
set SHAREGUARD_PORT=%1
if "%SHAREGUARD_PORT%"=="" set SHAREGUARD_PORT=8090
python -m shareguard.server %SHAREGUARD_PORT%

