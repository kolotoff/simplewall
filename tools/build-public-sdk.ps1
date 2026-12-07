#Requires -Version 7.0

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$tempRoot = Join-Path $projectRoot 'temp'
$routineRoot = Join-Path $tempRoot 'deps/routine'
$preparedRoot = Join-Path $tempRoot 'public-sdk-source'
$preparedSource = Join-Path $preparedRoot 'src'
$compatibilityTools = Join-Path $PSScriptRoot 'public-sdk'
$propsPath = Join-Path $compatibilityTools 'build.props'
$logPath = Join-Path $tempRoot 'public-sdk-build.log'
$executablePath = Join-Path $tempRoot 'public-sdk-build/simplewall.exe'

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
if (!(Test-Path -LiteralPath $vswhere -PathType Leaf)) {
    throw 'Install Visual Studio 2022 or its Build Tools with the C++ desktop workload.'
}

$msbuild = & $vswhere -latest -products '*' -version '[17.0,18.0)' `
    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'MSBuild\Current\Bin\amd64\MSBuild.exe'
if ($LASTEXITCODE -ne 0 -or !$msbuild) {
    throw 'Could not find x64 MSBuild from Visual Studio 2022 with the v143 C++ tools.'
}

$routineTag = 'v.2.7.11'
$routineCommit = 'ff8f811b6520bc0b60754244660f39f6f3007497'
$git = (Get-Command git.exe -CommandType Application | Select-Object -First 1).Source
if (!(Test-Path -LiteralPath $routineRoot)) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $routineRoot) | Out-Null
    & $git clone --branch $routineTag --depth 1 --config core.autocrlf=false https://github.com/henrypp/routine.git $routineRoot
    if ($LASTEXITCODE -ne 0) {
        throw "Could not fetch the public routine SDK at $routineTag."
    }
}

if (!(Test-Path -LiteralPath (Join-Path $routineRoot '.git') -PathType Container)) {
    throw "Expected a Git checkout of routine at $routineRoot."
}

$actualCommit = & $git -C $routineRoot rev-parse --verify HEAD
if ($LASTEXITCODE -ne 0 -or $actualCommit -ne $routineCommit) {
    throw "Expected routine commit $routineCommit at $routineRoot."
}

$routineChanges = & $git -C $routineRoot status --porcelain --untracked-files=all
if ($LASTEXITCODE -ne 0 -or $routineChanges) {
    throw "Expected a clean checkout of routine at $routineRoot."
}

$routineSource = Join-Path $routineRoot 'src/routine.c'
$sourceHash = (Get-FileHash -LiteralPath $routineSource -Algorithm SHA256).Hash
if ($sourceHash -ne 'B94D44652C4D82CDDBEBD284C0E572EF950718B19E0B519071925254998BA588') {
    throw "The SDK copy of routine.c differs from the pinned source at $routineCommit."
}

# Replace the string-length routine in the build copy with a bounded scan.
$source = [IO.File]::ReadAllText($routineSource)
$lengthFunctions = [regex]::Matches($source, '(?ms)^ULONG_PTR _r_str_getlength_ex \(.*?(?=^BOOLEAN _r_str_isequal \()')
if ($lengthFunctions.Count -ne 1) {
    throw 'Could not locate the public SDK string-length routine.'
}

$lengthFunction = $lengthFunctions[0]
$replacement = [IO.File]::ReadAllText((Join-Path $compatibilityTools 'string-length.c')).TrimEnd()
$patchedSource = $source.Substring(0, $lengthFunction.Index) + $replacement + "`r`n`r`n" +
    $source.Substring($lengthFunction.Index + $lengthFunction.Length)

New-Item -ItemType Directory -Force -Path $preparedSource | Out-Null
Copy-Item -LiteralPath (Join-Path $routineRoot 'LICENSE') -Destination $preparedRoot
foreach ($file in 'ntapi.h', 'ntrtl.h', 'rapp.c', 'rapp.h', 'rconfig.h', 'routine.h', 'rtypes.h') {
    Copy-Item -LiteralPath (Join-Path $routineRoot "src/$file") -Destination $preparedSource
}
[IO.File]::WriteAllText((Join-Path $preparedSource 'routine.c'), $patchedSource)

$buildArguments = @(
    'simplewall.sln'
    '-restore'
    '-p:RestorePackagesConfig=true'
    '-p:Configuration=Release'
    '-p:Platform=x64'
    '-p:PlatformToolset=v143'
    '-p:WindowsTargetPlatformVersion=10.0.26100.0'
    "-p:ForceImportBeforeCppTargets=$propsPath"
    "-p:PublicRoutineRoot=$preparedRoot"
    '-nologo'
    '-verbosity:minimal'
    '-fileLogger'
    "-fileLoggerParameters:LogFile=$logPath;Verbosity=normal;Encoding=UTF-8"
)

Push-Location -LiteralPath $projectRoot
try {
    & $msbuild @buildArguments
    if ($LASTEXITCODE -ne 0) {
        throw "Compatibility build failed with exit code $LASTEXITCODE. See $logPath."
    }
} finally {
    Pop-Location
}

if (!(Test-Path -LiteralPath $executablePath -PathType Leaf)) {
    throw "MSBuild finished without producing $executablePath. See $logPath."
}

Write-Host "Built: $executablePath"
