@echo off
setlocal enableextensions

pushd "%~dp0..\builder" || exit /b 1
call ".\build" simplewall 3.9.3 simplewall
set "build_status=%errorlevel%"
popd

pause
exit /b %build_status%
