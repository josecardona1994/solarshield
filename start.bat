@echo off
echo.
echo  =========================================
echo   SolarShield -- Supply Chain Defence
echo  =========================================
echo.
call venv\Scripts\activate
echo  Starting server at http://localhost:5001
echo  Press Ctrl+C to stop.
echo.
python app/app.py
