@echo off
setlocal enableextensions

pushd "%~dp0" || exit /b 1
set "build_status=1"
set "vswhere=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer"
set "vsroot="

if not exist "%vswhere%\vswhere.exe" goto missing
pushd "%vswhere%" || goto missing
for /f "delims=" %%i in ('.\vswhere.exe -latest -products * -version "[18.0,19.0)" -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 Microsoft.VisualStudio.Component.VC.Tools.ARM64 -property installationPath') do set "vsroot=%%i"
popd
if not defined vsroot goto missing

set "msbuild=%vsroot%\MSBuild\Current\Bin\amd64\MSBuild.exe"
"%msbuild%" simplewall.sln -restore -p:RestorePackagesConfig=true -p:Configuration=Release -p:Platform=x64 -verbosity:normal
set "build_status=%errorlevel%"
if not "%build_status%"=="0" goto end

"%msbuild%" simplewall.sln -restore -p:RestorePackagesConfig=true -p:Configuration=Release -p:Platform=ARM64 -verbosity:normal
set "build_status=%errorlevel%"
goto end

:missing
echo Visual Studio 2026 with the x64 and ARM64 C++ tools was not found.

:end
if "%build_status%"=="0" echo Build completed.
popd
pause
exit /b %build_status%
