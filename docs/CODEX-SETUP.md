# Install simplewall and configure this Windows PC

Extract `simplewall-3.9.3-Codex-x64.zip`, open the extracted folder in Codex and send this request.

> Read CODEX-SETUP.md. Install the included simplewall build on this PC and apply the developer policy below. I authorize local installation, backups, startup configuration, these firewall rules and rollback. Preserve working connectivity and independent decisions. Verify the live result and report any gaps. Do not copy another machine's profile.

The ZIP includes `app`, `tools`, a SHA-256 manifest and a build-source archive. This is a Windows x64 handoff. Run as the target desktop user in elevated 64-bit PowerShell 7. The supplied helper **only writes a staging file**. Codex must inspect, install, apply, test and arrange offline recovery on the destination. Do not run the app from the unpacked folder as a test. Launching simplewall can reapply machine-wide filters.

## 1. Check the build and record the starting state

Use the extracted ZIP root as the working directory. The kit contains a locally built, unsigned simplewall 3.9.3 x64 executable with Product permissions, built from commit `17f75b642094834ac73d8f9adf5f3e65c7a83b66`. Standard releases may lack this feature. Confirm the trusted source of the ZIP and verify the executable before use.

```powershell
$kit = (Get-Location).Path
$expected = 'F6B56B3A441CF7676FD45A5E1C488AAEE30329595E0425A6DAA6FFD521B8FBB5'
if ((Get-FileHash -LiteralPath "$kit\app\simplewall.exe").Hash -ne $expected) { throw 'Unexpected build' }
Get-Process simplewall,codex,ChatGPT,node,node_repl,dotnet,MSBuild -ErrorAction SilentlyContinue |
    Select-Object Name,Id,Path
Get-NetConnectionProfile
Get-NetFirewallProfile -PolicyStore ActiveStore
Get-Service BFE,MpsSvc,Schedule
Get-NetTCPConnection -State Established | Where-Object RemotePort -eq 443 |
    Select-Object OwningProcess,CreationTime,RemoteAddress
```

- Find the actual executable and profile. Defaults are `%ProgramFiles%\simplewall\simplewall.exe` and `%APPDATA%\Henry++\simplewall`. Check command-line options, `portable.dat`, and an adjacent `simplewall.ini` before assuming roaming mode. Keep existing portable installations in their chosen mode. Never copy a foreign profile, Windows Firewall export, startup task, user SID or local account data.
- Record the original simplewall provider and sublayer state, running process, startup entries and Windows Firewall profiles. Capture `netsh wfp show filters` with `verbose=on` and `netsh advfirewall export` to an administrator-protected backup folder. Keep the executable directory, complete profile folder, INI, XML fallback copy, previous firewall rules, startup task XML and hashes there. Give the backup folder a new name. The Windows Firewall export alone cannot restore simplewall.
- Verify Codex connectivity before touching filters. Identify the actual signed Codex network processes, DNS, VPN or proxy dependencies and any remote management path. Preserve their current decisions. On a new deployment, prepare the required exact-path connectivity rules before activating the default block policy. Do not grant a general-purpose shell, unrelated tool, publisher or temporary directory blanket access.
- Arm and test a local, elevated, network-independent scheduled rollback before the change. Use a protected script and a finite deadline, for example four minutes after the last verified checkpoint. Test it unarmed. It must restore the previous files, startup and filter state, removing only rules created during this attempt. If filters were already active, restore and relaunch the prior build without disabling filtering. If there was no prior provider, arrange recovery for **only the newly installed simplewall policy** using the app's normal removal and confirmation flow. Closing the process alone leaves persistent filters behind. Keep Windows Firewall active. Never rely on a remote session or a silent uninstall switch for recovery. If a safe offline recovery path is unavailable, stage everything and report that blocker before activating filters.

## 2. Build the target profile locally

Read `tools\New-DeveloperProfile.ps1`. Set `$stage` to an empty, protected working folder outside the live profile. Use the same user account as the running Codex session. For an existing plain version 6 profile, place an unchanged backup copy at `$stage\original.xml`. For encrypted, compressed or older profiles, use the app's supported editor or export and migrate a copy first. Preserve the existing storage mode and recovery files.

The policy has these scopes.

| Group | Requested access |
| --- | --- |
| Product permissions | Enable Codex desktop, CLI, background daemon, verified helpers, Visual Studio IDE and tools, and Visual Studio installer and background updater. All six bits total 63. |
| MSBuild | Outbound IPv4 and IPv6 for verified MSBuild.exe paths in Visual Studio, .NET Framework and local SDKs. |
| Node.js | Outbound to all ports and destinations for verified node.exe runtimes, including npm and npx hosts, AgentBridge and the two registered Codex runtime layouts when present. |
| NuGet | Outbound to all ports and destinations for verified standalone NuGet.exe when present, SDK dotnet.exe hosts and the Visual Studio NuGet provider. Existing Visual Studio and MSBuild access covers their in-process restores. |
| Ping | Inbound IPv4 echo requests from 10/8, 172.16/12 and 192.168/16, plus IPv6 echo requests from fc00::/7 and fe80::/10. Windows Firewall must limit these to the Private profile. |

Node and .NET grants apply to **all code running inside the named host**. Use only actual, trusted host paths. Do not authorize every Microsoft-signed application, every WindowsApps executable, a wildcard node.exe, or a cache or temp tree. Resolve version-manager links to the verified real binary path. Include a project-pinned SDK only when it is a known local dependency. Inspect optional command locations with `Get-Command node.exe,nuget.exe,dotnet.exe -All -ErrorAction SilentlyContinue`. Check the running processes too.

```powershell
$options = @{ OutputProfile = "$stage\candidate.xml" }
# Select exactly ONE input. Use the second form only on an empty installation.
$options.InputProfile = "$stage\original.xml"
# $options.NewProfile = $true

# Optional arrays, set only after checking paths on this PC.
# $options.AdditionalSdkRoot = @('D:\actual-sdk-root')   # contains dotnet.exe and sdk\
# $options.NuGetExe = @('C:\verified-tools\NuGet.exe')
# $options.NodeExe = @('C:\verified-runtime\node.exe')
# $options.ActiveCodexExe = @('C:\actual-running-process\codex.exe')

$inventory = & "$kit\tools\New-DeveloperProfile.ps1" @options
$inventory | Format-Table Group,Status,Path -Wrap
[xml]$candidate = Get-Content -LiteralPath $options.OutputProfile -Raw
$candidate.root.rules_custom.item | ForEach-Object OuterXml
```

For a first deployment, populate `ActiveCodexExe` with the actual running, signed Codex executables that need network access before discovery finishes. The helper accepts active `ChatGPT.exe`, `codex.exe` and `node_repl.exe` and checks their OpenAI signatures. Confirm they belong to the registered package or a trusted Codex installation. It adds a persistent outbound continuity rule only where needed. Existing grants are retained. For a live migration, preserve all independent working Codex rules. Additional dependencies such as a proxy must be handled individually.

Compare the staged XML with the original. Check manual blocks, timers, protected rows, restrictions and warnings. Resolve any missing signed tool paths. Never save an enabled application allow rule with an empty app list. Such a rule can match every application. Keep independent rules, including a narrower project HTTPS rule if present. Retire a superseded broad Auto-rule only after verifying replacement access. Older entries without ownership markers may be manual.

## 3. Install and start safely

1. Preserve existing startup behavior and installation location. For a fresh install use an administrator-controlled `%ProgramFiles%\simplewall` directory. Copy the contents of `app` there. This is a direct file deployment. It does not register an MSI or an uninstaller. Verify the installed hash again. Keep the original program, settings and a working rollback path until all checks pass.
2. On upgrades, exit only the installed simplewall process normally after checking profile saves and persistent filters. Leave active filter protection in place. If the correct binary is already running, apply the profile via a checked atomic file replacement and **Refresh (F5)**. Recheck that the live profile has not changed since staging. Otherwise put the reviewed candidate in the target profile directory as `profile.xml` before first launch. Do not put an INI next to the executable on a new roaming installation.
3. Start the installed executable as the target elevated user with `-minimized`. For new installs first verify the loaded rules in the UI, then enable persistent filtering with the option to disable Windows Firewall **cleared**. If the previous installation already has active filters, verify automatic reapplication. Do not turn protection off and on to force a refresh.
4. Configure one elevated, minimized sign-in launch for this user. Retain a working existing setup. Otherwise use a highest-privilege interactive **At log on** task restricted to this user, the exact protected executable and fixed `-minimized` argument. Allow battery startup and set an unlimited execution time. Do not give the task a network prerequisite. Avoid a duplicate Run entry. Confirm the active profile belongs to this user. Product permits return after user sign-in while simplewall runs.
5. Under **Edit → Product permissions** verify all six components. The XML representation is `<product_permissions version="1"><selection groups="63"/></product_permissions>`. Verify the registered Codex package and versioned release paths against the live WFP records. Do not enable a whole signer or folder to fix a missed path.

## 4. Match the private ping rules in Windows Firewall

The helper stages the two simplewall ping rules. It does not edit Windows Firewall. Check existing echo rules and network categories first. Keep public interfaces and VPNs in their existing categories. Run only the missing commands. Compare any existing same-name rule before reusing it. Record precisely which rules you create for rollback.

```powershell
$ping = @{
    Group = 'simplewall private ping'
    Profile = 'Private'
    Direction = 'Inbound'
    Enabled = 'True'
    Action = 'Allow'
    EdgeTraversalPolicy = 'Block'
    PolicyStore = 'PersistentStore'
}
New-NetFirewallRule @ping -Name Simplewall-Private-Ping-v4 `
    -DisplayName 'Private network ping (IPv4 Echo Request)' -Protocol ICMPv4 `
    -IcmpType '8:0' -RemoteAddress '10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'
New-NetFirewallRule @ping -Name Simplewall-Private-Ping-v6 `
    -DisplayName 'Private network ping (IPv6 Echo Request)' -Protocol ICMPv6 `
    -IcmpType '128:0' -RemoteAddress 'fc00::/7','fe80::/10'
```

## 5. Verify, then disarm recovery

- Inspect the active WFP policy and compare it with the baseline. The simplewall provider is `{b0d553e2-c6a0-4a9a-aeb8-c752483ed62f}`. Every new app permit must have an exact app identity and only `ALE_AUTH_CONNECT_V4` and `ALE_AUTH_CONNECT_V6` layers. Verify default blocks, pre-existing decisions and Private-only echo rules. Check all active Windows Firewall profiles. Never accept a missing process, partial application or an unexpected broad allow.
- Test a fresh read-only Codex request, observe a new public desktop and Visual Studio connection, and test MSBuild with a clean download-only project. Use an empty working directory and a temporary NuGet HTTP cache. Do not read credentials or change the user's configured feeds. For each installed SDK and Node runtime, test with its real executable path. Examples for the default commands follow.

```powershell
node -e "require('node:https').get('https://registry.npmjs.org/-/ping',r=>{console.log(r.statusCode,r.socket.authorized);r.resume()})"
dotnet package search Newtonsoft.Json --source https://api.nuget.org/v3/index.json --take 1 --format json
```

- Confirm HTTP 200 with certificate verification and a NuGet result without problems. Check the standalone CLI if installed. Test ping from an authorized second machine on a private network if available. A self-ping does not verify inbound access.
- Restart simplewall through its configured launch path, wait for discovery, then recheck the profile, both IP families, live connectivity and existing rules. Synchronize the target's fallback profile only after success, retaining its original backup. Disarm and remove migration-only tasks. On failure roll back and verify the original state before retrying.
- Report installed version, hash, group selection, paths covered, actual tests, untested cases, startup and local rollback location. Product permissions automatically rediscover supported signed Codex and Visual Studio updates. MSBuild, Node.js, NuGet and continuity rules are **exact paths**. After a path-changing update rerun the helper against a fresh copy, review stale entries and reapply. No automatic wildcard grants are required.
