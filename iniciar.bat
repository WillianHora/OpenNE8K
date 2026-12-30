@echo off
cd /d "%~dp0"
python -m huawei_sim --config config.json
pause
