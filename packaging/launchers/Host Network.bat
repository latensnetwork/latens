@echo off
cd /d "%~dp0"
rem (an update that was cut off at the very last moment: take the old program back)
if not exist latens.exe if exist latens.exe.old ren latens.exe.old latens.exe
title Latens host node
latens.exe quickstart host %*
pause
