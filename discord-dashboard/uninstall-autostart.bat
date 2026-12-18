@echo off
del "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\discord-dashboard.vbs" 2>nul
echo Autostart removed. (A copy that's already running keeps going until you sign out or end node.exe.)
pause
