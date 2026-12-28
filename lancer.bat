@echo off
rem Double-cliquez : installe tout au premier lancement, puis ouvre SOC.
cd /d "%~dp0"
if not exist .venv\Scripts\python.exe (
  echo Installation, une seule fois...
  py -3 -m venv .venv || python -m venv .venv || goto erreur
  .venv\Scripts\python -m pip install -q -r requirements.txt || goto erreur
)
if not exist instance\soc.db if not exist instance\socmanager.db (
  .venv\Scripts\python seed.py || goto erreur
  .venv\Scripts\python seed_demo.py || goto erreur
)
start "" cmd /c "timeout /t 3 >nul & start http://localhost:5000"
.venv\Scripts\python run.py
pause
exit /b
:erreur
echo.
echo Echec : installez Python 3.10 ou plus depuis python.org, puis relancez.
pause
