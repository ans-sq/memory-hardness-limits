@echo off
REM ===================================================================
REM  EXP-A1 one-click runner.  Double-click this file.
REM  It just finds Python and launches bootstrap.py in this folder.
REM ===================================================================
cd /d "%~dp0"
echo Looking for Python...
where python >nul 2>nul && ( python "%~dp0bootstrap.py" & goto done )
where py     >nul 2>nul && ( py     "%~dp0bootstrap.py" & goto done )
echo.
echo   Python is not installed (or not on PATH).
echo   1. Install Python 3.12 from https://www.python.org/downloads/
echo   2. IMPORTANT: tick "Add python.exe to PATH" in the installer.
echo   3. Double-click this file again.
echo.
:done
echo.
echo ===== Script finished. Read the messages above, then tell Claude. =====
pause
