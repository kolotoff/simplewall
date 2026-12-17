#Requires -Version 7.0

# Run after the x64 Release public SDK build. All outputs and test fixtures stay in temp.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$obj = Join-Path $root 'temp/public-sdk-obj'
$sdk = Join-Path $root 'temp/public-sdk-source/src'
$out = Join-Path $root 'temp/product-identity'
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$inputs = 'routine.obj', 'rapp.obj', 'uwp.obj' | ForEach-Object { Join-Path $obj $_ }
foreach ($file in $inputs + (Join-Path $sdk 'routine.h')) {
    if (!(Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Missing $file. Build simplewall with the x64 public SDK first."
    }
}

# /GL objects need the matching compiler and linker.
$pdb = Get-ChildItem -LiteralPath $obj -Filter 'vc*.pdb' | Sort-Object LastWriteTime -Descending | Select-Object -First 1
$version = if ($pdb.Name -eq 'vc145.pdb') { '[18.0,19.0)' } else { '[17.0,18.0)' }
$vs = & $vswhere -latest -products '*' -version $version -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs -or $LASTEXITCODE) { throw "No matching MSVC x64 tools found in Visual Studio $version." }
$vcvars = Join-Path $vs 'VC/Auxiliary/Build/vcvars64.bat'
$old = @{}
foreach ($key in 'Path', 'Include', 'Lib', 'TEMP', 'TMP') { $old[$key] = [Environment]::GetEnvironmentVariable($key) }

New-Item -ItemType Directory -Force -Path $out | Out-Null
Push-Location -LiteralPath $out
try {
    $env:TEMP = $env:TMP = $out
    $settings = & $env:ComSpec /d /c "call `"$vcvars`" >nul && set"
    if ($LASTEXITCODE) { throw 'Could not initialize the MSVC x64 tools.' }
    foreach ($line in $settings) {
        if ($line -match '^(Path|Include|Lib)=(.*)$') { [Environment]::SetEnvironmentVariable($Matches[1], $Matches[2]) }
    }
    # helper.obj also references firewall and profile operations. Use only its two WinTrust functions.
    $helper = Get-Content -LiteralPath (Join-Path $root 'src/helper.c') -Raw
    $signature = [regex]::Matches($helper, '(?ms)^(?:PR_STRING _app_verifygetstring|LONG _app_verifyfromfile) \(\r?\n.*?^\}(?=\r?$)')
    if ($signature.Count -ne 2) { throw 'Could not isolate the WinTrust helpers from src/helper.c.' }
    Set-Content -LiteralPath (Join-Path $out 'product-signature.inc') -Value $signature.Value
    # Compile the real policy and XML routines with a controlled permit lookup.
    $sources = @{
        'product_policy.c' = '_app_product_getmask', '_app_product_validmask', '_app_product_loadmask', '_app_product_familyallowed', '_app_product_familyexcluded',
            '_app_recordmanual', '_app_auto_eligible_locked', '_app_auto_eligible',
            '_app_auto_covered', '_app_product_filestamp', '_app_product_iscurrent', '_app_product_blockowner',
            '_app_product_action', '_app_product_isgenerated', '_app_product_owned', '_app_product_retiredalert',
            '_app_product_packagescan', '_app_product_packagechanged', '_app_product_shouldretire'
        'notifications.c' = '_app_notify_getapp_id', '_app_notify_getnextapp_id', '_app_notify_dismiss',
            '_app_notify_ismdns', '_app_notify_quietmdns', '_app_notify_addobject', '_app_notify_reconcile'
        'log.c' = 'log_struct_to_f', '_app_log_flowdirection'
        'db.c' = '_app_db_parse_products', '_app_db_save_products', '_app_db_parse_autorule'
        'profile.c' = '_app_autorules_clearblocks', '_app_dereferenceautorule', '_app_autorules_resetchecked',
            '_app_autorules_load', '_app_autorules_add', '_app_profile_resume_store'
    }
    $functions = foreach ($source in $sources.Keys) {
        $contents = Get-Content -LiteralPath (Join-Path $root "src/$source") -Raw
        foreach ($name in $sources[$source]) {
            $matchesFound = [regex]::Matches($contents, "(?ms)^(?:static |FORCEINLINE )?(?:BOOLEAN|ULONG|VOID|FWP_ACTION_TYPE|FWP_DIRECTION|LONG64|PR_LIST|PITEM_AUTORULE) (?:NTAPI )?$name \([^\r\n]*\r?\n.*?^\}(?=\r?$)")
            if ($matchesFound.Count -ne 1) { throw "Cannot isolate $name from $source." }
            $matchesFound.Value
        }
    }
    Set-Content -LiteralPath (Join-Path $out 'product-policy.inc') -Value $functions
    $main = Get-Content -LiteralPath (Join-Path $root 'src/main.c') -Raw
    $writer = [regex]::Matches($main, '(?ms)^static HANDLE _app_acquirepolicywriter \(\r?\n.*?^\}(?=\r?$)')
    if ($writer.Count -ne 1) { throw 'Could not isolate policy writer guard.' }
    Set-Content -LiteralPath (Join-Path $out 'product-writer.inc') -Value $writer.Value
    $wfp = Get-Content -LiteralPath (Join-Path $root 'src/wfp.c') -Raw
    $builders = [regex]::Matches($wfp, '(?ms)^static ULONG _wfp_(?:createrulefilter|buildappfilters) \(\r?\n.*?^\}(?=\r?$)')
    if ($builders.Count -ne 2) { throw 'Could not isolate the filter builders.' }
    Set-Content -LiteralPath (Join-Path $out 'product-filters.inc') -Value $builders.Value
    $family = [regex]::Matches($wfp, '(?ms)^static BOOLEAN _wfp_(?:addfamilypair|buildfamilyfilters) \(\r?\n.*?^\}(?=\r?$)')
    if ($family.Count -ne 2) { throw 'Could not isolate package filter builders.' }
    Set-Content -LiteralPath (Join-Path $out 'product-family.inc') -Value $family.Value
    $session = [regex]::Matches($wfp, '(?ms)^(?:static )?(?:BOOLEAN|VOID|ULONG) _wfp_(?:keepfamilyfilters|clearfamilyfilters_locked|clearfamilyfilters|closeproductengine|familyexclusions|freefamilyexclusions|syncfamilyfilters|stagefamilyfilters|setfilterlifetime|dumpfilters) \([^\r\n]*\r?\n.*?^\}(?=\r?$)|^typedef struct _WFP_FILTER_UPDATE\r?\n.*?^\} WFP_FILTER_UPDATE, \*PWFP_FILTER_UPDATE;|^static const GUID family_tag = [^\r\n]+')
    if ($session.Count -ne 12) { throw 'Could not isolate package filter session.' }
    Set-Content -LiteralPath (Join-Path $out 'product-session.inc') -Value $session.Value
    $rebinding = [regex]::Matches($wfp, '(?ms)^(?:static )?BOOLEAN _wfp_(?:isproductkey|rebindproductfilters) \([^\r\n]*\r?\n.*?^\}(?=\r?$)')
    if ($rebinding.Count -ne 2) { throw 'Could not isolate product filter ownership.' }
    Set-Content -LiteralPath (Join-Path $out 'product-rebind.inc') -Value $rebinding.Value
    $exe = Join-Path $out 'product-identity.exe'
    $arguments = @(
        '/nologo', '/W3', '/WX', '/O2', '/MT', '/GL', '/Gy', '/TC', '/std:clatest', '/Zc:preprocessor'
        '/DUNICODE', '/D_UNICODE', '/DWIN32_LEAN_AND_MEAN', '/DSECURITY_WIN32', '/DNDEBUG'
        '/DAPP_NO_GUEST', '/DAPP_HAVE_AUTORUN', '/DAPP_HAVE_SKIPUAC', '/DAPP_HAVE_TRAY', '/DAPP_HAVE_SETTINGS', '/DAPP_HAVE_UPDATES'
        "/I$sdk", "/I$root/src", "/I$out", "/FI$PSScriptRoot/public-sdk/routine-compat.h"
        "$PSScriptRoot/tests/product-identity.c", "$root/src/product.c", "/Fe:$exe"
        '/link', '/SUBSYSTEM:CONSOLE', '/LTCG', '/OPT:REF', '/NODEFAULTLIB:fwpuclnt.lib'
        'shell32.lib', 'ole32.lib', 'uuid.lib', 'user32.lib', 'gdi32.lib', 'advapi32.lib', 'WindowsApp.lib'
    ) + $inputs
    & cl.exe @arguments
    if ($LASTEXITCODE) { throw 'Product identity test build failed.' }
    $imports = & dumpbin.exe /nologo /imports $exe
    if ($LASTEXITCODE -or $imports -match 'fwpuclnt\.dll') { throw 'Unexpected Windows Filtering Platform dependency.' }
    # Keep GetTempPath and the unsigned fixture out of the user's actual temporary directory.
    $env:TEMP = $env:TMP = Join-Path $out 'fixtures'
    $folder = Join-Path $env:TEMP 'fixture1.tmp'
    $service = Join-Path $folder 'resources/app/ServiceHub/Services/Microsoft.VisualStudio.Setup.Service'
    New-Item -ItemType Directory -Force -Path $service | Out-Null
    Set-Content -LiteralPath (Join-Path $service 'BackgroundDownload.exe') -Value 'Unsigned test data'
    # Only recent extractions are considered by discovery.
    (Get-Item -LiteralPath $folder).CreationTimeUtc = [DateTime]::UtcNow
    # vswhere also returns custom installations outside the supported locations.
    $roots = [regex]::Escape($env:ProgramFiles), [regex]::Escape(${env:ProgramFiles(x86)})
    $standard = '^(' + ($roots -join '|') + ')\\Microsoft Visual Studio\\(\d{2}|\d{4})\\(Community|Professional|Enterprise|Preview)$'
    $image = Join-Path $root 'temp/public-sdk-build/simplewall.exe'
    if (!(Test-Path -LiteralPath $image -PathType Leaf)) { throw "Missing $image. Rebuild before testing." }
    $testArgs = @($env:TEMP, $image)
    if ($vs -match $standard) { $testArgs += $vs }
    & $exe @testArgs
    if ($LASTEXITCODE) { throw 'Product identity test failed.' }
} finally {
    Pop-Location
    foreach ($key in $old.Keys) { [Environment]::SetEnvironmentVariable($key, $old[$key]) }
}
