@echo off
rem Starts the dashboard hidden in the background every time you sign in to Windows,
rem so giveaways that came due while the PC was off end as soon as it's back on.
set "DIR=%~dp0"
set "VBS=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\discord-dashboard.vbs"
for /f "delims=" %%N in ('where node') do if not defined NODE set "NODE=%%N"
if not defined NODE (echo Node.js was not found. Install Node 18+ first. & pause & exit /b 1)
(
  echo Set sh = CreateObject^("WScript.Shell"^)
  echo sh.CurrentDirectory = "%DIR%"
  echo sh.Run """%NODE%"" server.js", 0, False
) > "%VBS%"
echo Installed. The dashboard will start in the background whenever you sign in.
echo Starting it now...
wscript "%VBS%"
echo Open http://localhost:5173 any time. To remove: run uninstall-autostart.bat
pause
