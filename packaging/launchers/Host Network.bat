@echo off
cd /d "%~dp0"
title Latens host node
latens.exe quickstart host %*
pause
