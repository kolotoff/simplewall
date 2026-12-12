#Requires -Version 7.0
<#
Creates a new, staged simplewall v6 XML file. Does not change the live firewall.
Use a copy of the destination PC's profile or explicitly select -NewProfile.
#>
[CmdletBinding(DefaultParameterSetName='Merge')]
param(
    [Parameter(Mandatory, ParameterSetName='Merge')][string]$InputProfile,
    [Parameter(Mandatory, ParameterSetName='New')][switch]$NewProfile,
    [Parameter(Mandatory)][string]$OutputProfile,
    [string[]]$AdditionalSdkRoot = @(),
    [string[]]$NuGetExe = @(),
    [string[]]$NodeExe = @(),
    [string[]]$ActiveCodexExe = @()
)

$ErrorActionPreference = 'Stop'
$out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputProfile)
if (Test-Path -LiteralPath $out) { throw "Choose a new staging file. Already exists at $out" }
if ($NewProfile) {
    [xml]$xml = '<?xml version="1.0" encoding="UTF-8"?><root version="6" type="3"><apps/><rules_custom/><rules_config/></root>'
} else {
    $reader = [Xml.XmlReader]::Create((Get-Item -LiteralPath $InputProfile).FullName)
    try {
        $xml = [Xml.XmlDocument]::new()
        $xml.Load($reader)
    } finally { $reader.Dispose() }
}
$root = $xml.DocumentElement
if ($root.LocalName -ne 'root' -or $root.version -ne '6' -or $root.type -ne '3') {
    throw 'Expected a plain simplewall v6 application profile. Preserve unsupported inputs.'
}
foreach ($tag in 'apps','rules_custom','rules_config','product_permissions') {
    if ($root.SelectNodes($tag).Count -gt 1) { throw "Duplicate $tag section" }
    if (!$root.SelectSingleNode($tag)) { [void]$root.AppendChild($xml.CreateElement($tag)) }
}
$products = $root.SelectSingleNode('product_permissions')
if (($products.HasAttribute('version') -and $products.version -ne '1') -or
    $products.SelectNodes('selection').Count -gt 1) { throw 'Unsupported product selection' }
$products.SetAttribute('version','1')
if (!$products.SelectSingleNode('selection')) { [void]$products.AppendChild($xml.CreateElement('selection')) }
$products.SelectSingleNode('selection').SetAttribute('groups','63')
$custom = $root.SelectSingleNode('rules_custom')
$pending = [ordered]@{'MSBuild outbound'=@(); 'Node.js outbound'=@(); 'NuGet outbound'=@(); 'Codex continuity outbound'=@()}
$seen = @{}
$inventory = [Collections.Generic.List[object]]::new()

function Add-VerifiedHost([string]$Group, [string]$File, [string[]]$Signer, [string[]]$Original, [string]$Product) {
    if (!(Test-Path -LiteralPath $File -PathType Leaf)) { return }
    $item = Get-Item -LiteralPath $File
    $path = $item.FullName
    if ($seen[$path]) { return }
    $seen[$path] = $true
    if ($path -notmatch '^[A-Za-z]:\\' -or $path.Contains('%') -or
        [IO.DriveInfo]::new($item.Directory.Root.FullName).DriveType -ne 'Fixed') { throw "Use a fixed local path for $path" }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Write-Warning "Skipped link at $path. Supply its verified real path."; return }
    for ($part = $item.Directory; $part; $part = $part.Parent) {
        if ($part.Attributes -band [IO.FileAttributes]::ReparsePoint) { Write-Warning "Skipped linked path $path. Supply its verified real path."; return }
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $path
    $info = $item.VersionInfo
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.GetNameInfo('SimpleName',$false) -notin $Signer -or
        ($Original.Count -and $info.OriginalFilename -notin $Original) -or [string]$info.ProductName -notmatch $Product) {
        Write-Warning "Skipped unverified identity at $path"
        return
    }
    $app = @($root.SelectNodes('apps/item') | Where-Object { [Environment]::ExpandEnvironmentVariables($_.path) -eq $path })
    $assigned = @($custom.SelectNodes('item[@apps]') | Where-Object {
        [Environment]::ExpandEnvironmentVariables($_.apps).Split('|') -contains $path
    })
    $status = 'Add'
    if ($app.Where({$_.manual_override -eq 'true' -or $_.timer -or $_.is_silent -eq 'true' -or $_.is_undeletable -eq 'true'}).Count -or
        $assigned.Where({$_.is_block -eq 'true' -or $_.is_enabled -ne 'true'}).Count) {
        $status = 'Preserve decision'
    } elseif ($app.Where({$_.is_enabled -eq 'true'}).Count -or $assigned.Where({
        (!$_.dir -or $_.dir -in '0','2') -and !$_.protocol -and !$_.rule -and !$_.rule_local -and !$_.version
    }).Count) {
        $status = 'Already allowed'
    } elseif (($app.Count -and !$assigned.Count) -or $assigned.Where({
        $Group -ne 'NuGet outbound' -or $_.name -ne 'KedaTools NuGet HTTPS' -or $_.rule -ne '443' -or
        $_.protocol -ne '6' -or $_.rule_local -or $_.dir -or $_.version
    }).Count) {
        $status = 'Review restricted rule'
    } elseif ($root.SelectNodes('autorules/item[@action="block"]').Count) {
        throw 'Review existing block Auto-rules before adding host permissions.'
    } else {
        $pending[$Group] += $path
    }
    $inventory.Add([pscustomobject]@{Group=$Group; Status=$status; Path=$path})
}

function Add-MSBuildHost([string]$File) {
    Add-VerifiedHost 'MSBuild outbound' $File @('.NET','Microsoft Corporation','Microsoft Windows') @('MSBuild.exe','MSBuild.dll') 'Build Tools|\.NET Framework|MSBuild'
}

function Add-NodeHost([string]$File, [string]$Signer = 'OpenJS Foundation') {
    if ([IO.Path]::GetFileName($File) -ne 'node.exe') { throw "Expected node.exe at $File" }
    Add-VerifiedHost 'Node.js outbound' $File $Signer 'node.exe' '^Node\.js$'
}

$pf = [Environment]::GetFolderPath('ProgramFiles')
$pf86 = [Environment]::GetFolderPath('ProgramFilesX86')
$local = [Environment]::GetFolderPath('LocalApplicationData')
$programDirs = @($pf,$pf86) | Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $programDirs) {
    Add-NodeHost "$dir\nodejs\node.exe"
    Add-NodeHost "$dir\AgentBridge\runtime\node.exe"
    $NuGetExe += "$dir\NuGet\nuget.exe"
    foreach ($vs in Get-ChildItem -Path "$dir\Microsoft Visual Studio\*\*" -Directory -ErrorAction SilentlyContinue) {
        if ($vs.Name -notin 'Community','Professional','Enterprise','Preview','BuildTools' -or $vs.Parent.Name -notmatch '^(\d{2}|\d{4})$') { continue }
        $base = $vs.FullName
        Add-MSBuildHost "$base\MSBuild\Current\Bin\MSBuild.exe"
        Add-MSBuildHost "$base\MSBuild\Current\Bin\amd64\MSBuild.exe"
        $plugin = "$base\Common7\IDE\CommonExtensions\Microsoft\NuGet\Plugins\CredentialProvider.Microsoft\CredentialProvider.Microsoft.exe"
        Add-VerifiedHost 'NuGet outbound' $plugin 'Microsoft Corporation' 'CredentialProvider.Microsoft.exe' '^CredentialProvider\.Microsoft$'
    }
}
foreach ($arch in 'Framework','Framework64') { Add-MSBuildHost "$env:WINDIR\Microsoft.NET\$arch\v4.0.30319\MSBuild.exe" }
$sdkRoots = @($programDirs | ForEach-Object { "$_\dotnet" }) + @("$env:USERPROFILE\.dotnet") + $AdditionalSdkRoot
foreach ($sdkRoot in $sdkRoots) {
    foreach ($sdk in Get-ChildItem -LiteralPath "$sdkRoot\sdk" -Directory -ErrorAction SilentlyContinue) {
        if ($sdk.Name -notmatch '^\d+\.\d+\.\d+([.-][\w.-]+)?$' -or
            !(Test-Path -LiteralPath "$($sdk.FullName)\NuGet.CommandLine.XPlat.dll" -PathType Leaf)) { continue }
        Add-MSBuildHost "$($sdk.FullName)\MSBuild.exe"
        Add-VerifiedHost 'NuGet outbound' "$sdkRoot\dotnet.exe" @('.NET','Microsoft Corporation') @('.NET Host','dotnet.exe') '^(Microsoft )?\.NET'
    }
}
foreach ($node in Get-ChildItem -LiteralPath "$local\Programs\NodeJS" -Directory -ErrorAction SilentlyContinue) {
    if ($node.Name -match '^node-v\d+\.\d+\.\d+-win-(x64|x86|arm64)$') { Add-NodeHost "$($node.FullName)\node.exe" }
}
Add-NodeHost "$local\Programs\NodeJS\node.exe"
foreach ($file in $NodeExe) { Add-NodeHost $file }
foreach ($pkg in Get-AppxPackage -Name 'OpenAI.Codex*') {
    if (!$pkg.InstallLocation -or $pkg.Status -ne 'Ok') { continue }
    if ($pkg.PackageFamilyName -eq 'OpenAI.Codex_2p2nqsd0c76g0') {
        Add-NodeHost "$($pkg.InstallLocation)\app\resources\cua_node\bin\node.exe" 'OpenAI OpCo, LLC'
    } elseif ($pkg.PackageFamilyName -match '^OpenAI\.CodexPrimaryRuntime\.v[\d-]+_3k8sg7r9htsxt$') {
        Add-NodeHost "$($pkg.InstallLocation)\dependencies\node\bin\node.exe" 'OpenAI OpCo, LLC'
    }
}
foreach ($file in $NuGetExe) {
    if ([IO.Path]::GetFileName($file) -ne 'nuget.exe') { throw "Expected NuGet.exe at $file" }
    Add-VerifiedHost 'NuGet outbound' $file 'Microsoft Corporation' 'NuGet.exe' 'NuGet'
}
foreach ($file in $ActiveCodexExe) {
    $name = [IO.Path]::GetFileName($file)
    if ($name -notin 'ChatGPT.exe','codex.exe','node_repl.exe' -or
        $file -notin (Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($name)) -ErrorAction SilentlyContinue).Path) {
        throw "Expected an active Codex network process at $file"
    }
    Add-VerifiedHost 'Codex continuity outbound' $file 'OpenAI OpCo, LLC' @() '^(Codex)?$'
}

function Add-ProfileRule([string]$Name, [hashtable]$Fields) {
    $existing = @($custom.SelectNodes('item') | Where-Object name -eq $Name)
    if ($existing.Count -gt 1) { throw "Duplicate rule named $Name" }
    if ($existing.Count) {
        $item = $existing[0]
        if ($item.is_enabled -ne 'true' -or $item.is_block -eq 'true' -or $item.is_kernel -or $item.is_services -or $item.profile) {
            throw "Preserve and review existing rule named $Name"
        }
        foreach ($field in 'dir','version','protocol','rule','rule_local') {
            if ($item.GetAttribute($field) -ne [string]$Fields[$field]) { throw "Different scope on $Name" }
        }
        if ([bool]$item.apps -ne [bool]$Fields.apps) { throw "Different app scope on $Name" }
        if ($Fields.apps) { $item.SetAttribute('apps',($item.apps + '|' + $Fields.apps)) }
        return
    }
    $item = $xml.CreateElement('item')
    $item.SetAttribute('name',$Name)
    $item.SetAttribute('is_enabled','true')
    foreach ($key in $Fields.Keys) { $item.SetAttribute($key,$Fields[$key]) }
    [void]$custom.AppendChild($item)
}
foreach ($name in $pending.Keys) {
    if ($pending[$name].Count) { Add-ProfileRule $name @{apps=($pending[$name] -join '|')} }
}
Add-ProfileRule 'Private ping IPv4' @{dir='1';protocol='1';version='2';rule='10.0.0.0/8;172.16.0.0/12;192.168.0.0/16';rule_local='8'}
Add-ProfileRule 'Private ping IPv6' @{dir='1';protocol='58';version='23';rule='[fc00::]/7;[fe80::]/10';rule_local='128'}
$stream = [IO.File]::Open($out, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try { $xml.Save($stream) } finally { $stream.Dispose() }
$inventory
