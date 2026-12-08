@echo off
setlocal enableextensions

pushd "%~dp0..\builder" || exit /b 1
call ".\build_locale" simplewall
set "build_status=%errorlevel%"
popd

pause
exit /b %build_status%
