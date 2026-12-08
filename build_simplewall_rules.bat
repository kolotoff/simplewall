@echo off
setlocal enableextensions

pushd "%~dp0..\builder" || exit /b 1
call ".\build_simplewall_rules" update "%~dp0bin\profile_internal.xml" "%~dp0bin\profile_internal.xml"
set "build_status=%errorlevel%"
popd

pause
exit /b %build_status%
