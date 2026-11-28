@echo off
setlocal
set "NODE_HOME=%~dp0..\tools\nodejs\node-v26.13.1-win-x64"
set "PATH=%NODE_HOME%;%PATH%"
cd /d "%~dp0"
call "%NODE_HOME%\npm.cmd" run dev -- --host 127.0.0.1
