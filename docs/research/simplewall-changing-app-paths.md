# Keeping simplewall rules across executable updates

## Allow Codex and Visual Studio across updates

Open **Edit → Product permissions**. Select the Codex desktop app, CLI, daemon and helpers you use. For Visual Studio, select the IDE and tools, the installer and background updater, or both. Save once. On a supported network alert, **Allow → Allow this product and future updates…** opens the same dialog with the product's components preselected. Review those checkboxes before saving. All groups start disabled on a new or older profile.

simplewall stores the selection and discovers matching binaries while running with filters installed. The [component list](../../src/product.c) covers the registered Codex package, default standalone and daemon releases, selected npm layouts and standard Visual Studio install paths. Only recognized locations and names with the expected trusted signer qualify.

The CLI group also recognizes native Codex under %LOCALAPPDATA%\Programs\AgentBridgeCodexCLI in a three-part numeric version folder with the expected package and vendor subdirectories. Verified helpers include the command runner, sandbox setup and voice host in supported releases, npm and AgentBridge installations, and the computer-use executables bundled in the registered desktop package. npm staging folders are excluded.

The Visual Studio group includes the versioned VCTIP.exe tool. The updater covers the installer, its layout tools and the VSIX installer and automatic updater in the installer service directories. Only the signed Visual Studio BackgroundDownload.exe qualifies in the specific temporary extraction layout. General build hosts like MSBuild.exe, search tools, interpreters, other Microsoft software, custom roots and future changes of signer or layout need separate decisions.

- The default generated permits are outbound only, for the verified executable path on IPv4 and IPv6. They last for the current simplewall session. The selection survives restarts. On supported layers the experimental IsProductPackageFamilyEnabled setting (off by default) can also require the Codex package family on desktop permits.
- Discovery runs at startup and about every ten seconds. A Store registration change requests a separate scan of the selected package components before the app list refreshes. An initial connection can still be blocked while verification finishes. Retry if necessary.
- After a permit is installed, simplewall checks queued default blocks against the permit for that executable, direction and IP family. This includes earlier drops delivered late by Windows. Later blocks and unrelated rules stay visible under the normal notification settings.
- A default outbound prompt for a missing Codex Store executable can retire when a newer version of the same component has a verified outbound permit. The original connection remains blocked. Closing an alert with **X** or **Esc** dismisses that event without granting access or muting the app.
- Clearing a component withdraws its generated permits. Changes to the registered Store package, file removal, replacement and temporary lease expiry are checked periodically. The ten-minute updater lease can be renewed after verification. A path permit is evaluated by Windows between checks. It is not continuous signer enforcement.
- Manual decisions, timers, custom rules and matching Auto-rule blocks take priority. Selected product components require verification even when an Auto-rule allows the publisher or folder. Review those rules separately under **Edit → Auto-rules**. Muting notifications or protecting a product row from deletion preserves its eligibility for fresh verification on restart. A block created by an Auto-rule is separate from the notification preference. The app details show the last automatic decision in this session.

### First connections after a Codex Store update

Under **Edit → Product permissions**, select **Desktop app**, **Command-line interface (CLI)** and **Verified helper programs**. To trust the whole Store package, also select **Trust all Codex Store family processes** and save. Clearing any of these four checkboxes revokes the family permission. Older profiles retain their previous scope. This option is separate from the experimental setting above.

The extra permission covers **every process carrying the matching Windows identity**, including future components before simplewall checks individual file signatures. It can cover processes outside the list of recognized executables. It uses the [Windows package family condition](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-) for **OpenAI.Codex_2p2nqsd0c76g0** on both outbound connect layers. The filter remains in place while Store registration and executable paths change. Connections that match an active permit can proceed immediately without a network alert.

Some processes have no usable family claim. For example, the same bundled engine can run with a different identity when launched from a shell. Standalone daemons and CLI installations use the existing file checks. First attempts from these processes can still be blocked during startup. Normal alerts remain enabled for unresolved blocks.

Explicit user block rules have higher priority. The family policy includes higher-priority exceptions for blocked executables and app-specific restrictions. These exceptions follow the exact path of the original decision. Arbitrary publisher and folder denies cannot be checked in advance for future files. Any Auto-rule deny suspends family access. An active app timer, failed user block, unresolvable exclusion or missing layer support also prevents activation. Individual file verification and separate rules continue to operate.

### Keeping Codex connected across simplewall restarts

With permanent filters enabled, select **Keep Store access and exclusions while simplewall is closed** under the Store family checkbox and save. This extra permission starts off, including on profiles that already trust the Store family. It keeps both outbound family filters and all their exclusions active after exit or a crash. The next startup replaces them together with the main rules in one [Windows Filtering Platform transaction](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management). Matching processes can connect before the executable scan finishes.

Windows removes these static filters when the Base Filtering Engine stops or Windows shuts down. After that, simplewall must apply the policy again. Clearing the option restores session-only behavior. Turning off family access removes the family permission. **Disable filters** removes the entire simplewall policy. Temporary filters and individual file grants always retain their original lifetime.

Automatic recovery from the rolling profile backup restores individual component selections. Review and reselect Store family and restart access after recovery, since the backup may predate a revocation. An explicit profile import uses the selections in the chosen file.

The GUI and command-line installer share one policy writer across Windows sessions. Use the GUI to apply changes while it is running. A concurrent `-install` exits without applying a second copy of the profile. A silent install records the conflict in the error log.

### Replies during a firewall refresh

When filters change, [Windows can reauthorize an existing connection on a reply packet](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization). For example, an incoming QUIC reply from UDP port 443 can trigger a check of an outbound connection. simplewall uses the Windows authorization layer to identify the flow direction. CONNECT is outbound and RECV_ACCEPT is inbound on both IPv4 and IPv6. Other layers keep the packet direction.

A default drop from before a verified outbound permit was committed can then be reconciled with that permit. The original dropped packet may need a retry. A later failure or an explicit block still follows the normal notification settings.

### Inbound discovery after an update

The Codex desktop executable can receive [multicast DNS](https://www.rfc-editor.org/rfc/rfc6762.html) queries from other devices on the network. The outbound permissions leave those packets blocked by default. Clicking **Allow** on an inbound alert creates a separate two-way exception for that version's executable.

With Store family access active, simplewall keeps default inbound drops for the verified desktop app silent when they target UDP port 5353 at `224.0.0.251` or `ff02::fb`. The app must pass the desktop identity check for the event or already have a current verified desktop grant. These drops remain in the network log when logging is enabled. Unicast traffic on the same port, other inbound traffic, outbound failures and explicit rules keep their normal notification behavior.

With debug logging enabled, `simplewall_debug.log` records the first **Codex desktop mDNS blocked silently** decision per session. If a prompt appears with family access selected, look for **Codex Store alert (path candidate)**. The entry separates the inbound event's desktop verification from the app's current grant mask and last decision code. It also records the WFP layer, filter ID, protocol, default-block and mDNS flags and family status. Neither entry includes paths, addresses or ports. These checks use executable paths. Events identified only by a package SID retain their normal notification behavior.

## Other Windows applications

For a Windows executable in a versioned folder, use the **Allow** or **Block** arrow on a simplewall network alert and review the **everything in …** auto-rule. For traffic that carries a Windows AppContainer package SID, select the package under **UWP apps**. If the full path stays fixed, add the executable under **File → Add app…** and enable its row or assign it to a user rule. [Auto-rule options](../../src/profile.c#L2376-L2450) · [WFP application conditions](../../src/wfp.c#L992-L1033)

## Identify the application simplewall sees

| Identity | What survives an update |
| --- | --- |
| Regular app (`FWPM_CONDITION_ALE_APP_ID`) | Replacing the binary at the same fully qualified path. Moving or renaming the executable changes the condition value. The file picker and **User rules** both use app records with this identity. [WFP filter builder](../../src/wfp.c#L1012-L1033) · [Path conversion](../../src/wfp.c#L2119-L2192) |
| Package (`FWPM_CONDITION_ALE_PACKAGE_ID`) | A path, filename, or version change within the same package family, for traffic carrying the family's SID. Windows derives the SID from the package family name, which stays the same during an in-family update. simplewall stores the package record by SID and filters on SID equality. [MSIX updates](https://learn.microsoft.com/en-us/windows/msix/app-package-updates#app-update-constraints) · [Deriving a package SID](https://learn.microsoft.com/en-us/windows/apps/develop/communication/sharing-named-objects) · [Package enumeration](../../src/packages.c#L114-L148) · [WFP filter builder](../../src/wfp.c#L992-L1003) |

Check simplewall's **Packets log** or the network alert for the process making the connection. When the event has a recognized package SID, simplewall uses that identity. Otherwise it uses the executable path from WFP. A launcher, an executable it starts, and an external browser can each have a different identity. For tighter network scope, create a **User rules** entry with the intended direction, protocol, and endpoints, then select the relevant row on its **Apps** page. An empty app selection applies the rule to all apps. [Event attribution](../../src/log.c#L563-L599) · [Rule app picker](../../src/editor.c#L632-L669) · [Rule editor strings](../../src/resource.rc#L780-L795)

## Set up an auto-rule for a regular executable

1. On a build with **Edit → Auto-rules…**, turn on **Settings → Notifications → Enable packets notifications** and reproduce a blocked connection from the app. In the **Network alert**, check the executable path and open the arrow by **Allow** or **Block**. [Notification settings](../../src/resource.rc#L695-L701) · [Menu labels](../../src/resource.rc#L864-L875) · [Notification commands](../../src/notifications.c#L1070-L1082) · [Notification conditions](../../src/log.c#L1359-L1387)
2. Select **Allow everything in …** or **Block everything in …** if the displayed path has the right scope. simplewall recognizes dotted version numbers in directory names and substitutes `*`, preserving the rest of the path. The pattern includes any executable name and can cover subdirectories. It matches paths regardless of signer. Use a directory with a narrow scope and review its write permissions before allowing it. The menu enables this option for a recognized versioned directory outside the Windows system directory. [Pattern generator](../../src/profile.c#L2020-L2130) · [Path matching](../../src/profile.c#L2182-L2194)
3. If the path has no recognizable version or changes more substantially, **Allow everything from …** or **Block everything from …** can follow the same Authenticode signer common name across directory and filename changes. The scope extends to other products and certificates that verify under that signer name. Folder rules take precedence when both types match. If neither condition survives an update, assign the rule to the new executable path. [Signer extraction](../../src/helper.c#L783-L819) · [Trust verification](../../src/helper.c#L829-L881) · [Matching order](../../src/profile.c#L2182-L2239)
4. Open **Edit → Auto-rules…** to review or delete a saved rule. Creating an auto-rule can immediately decide matching pending alerts and undecided app rows. Deleting it revokes new allows that still belong to that rule. Manual decisions and older decisions without recorded ownership remain in place. [Rule creation and management](../../src/profile.c#L2453-L2635) · [Profile persistence](../../src/db.c#L1139-L1185)

The saved rule is evaluated by simplewall after it receives a connection block from its WFP provider. The first attempt by a new executable path can therefore fail before its decision is applied. Retry the connection if necessary. Allow adds the usual exact-path permit for the new app. Block leaves the app disabled and suppresses matching default-block alerts while the rule applies. Removing the rule releases its generated decisions. Independently muted notifications stay muted. These options apply to undecided regular app records. Existing allows, silent records, protected entries, and timed decisions are skipped. [Event processing](../../src/log.c#L1338-L1387) · [Applying an auto-rule](../../src/profile.c#L2242-L2310) · [App permits](../../src/wfp.c#L1462-L1475) · [Default outbound policy](../../src/wfp.c#L1789-L1800)

The 3.9.3 checkout and its public SDK build include Auto-rules. The 3.9 build and the 3.9.2.1 upstream prerelease predate the feature. [Checkout version](../../src/app.h#L6-L9) · [Upstream prerelease](https://github.com/henrypp/simplewall/releases/tag/v.3.9.2.1) · [Merged Auto-rules change](https://github.com/henrypp/simplewall/pull/2175) · [Public SDK build](../../AGENTS.md#public-sdk-compatibility-build)

## Codex desktop on Windows

OpenAI distributes the Windows desktop app through Microsoft Store product `9PLM9XGG6VKS`. On the inspected machine, `Get-AppxPackage -Name OpenAI.Codex` reported `OpenAI.Codex_2p2nqsd0c76g0` as the package family and `OpenAI.Codex_26.1201.5006.0_x64__2p2nqsd0c76g0` as the full name. The package declares `Windows.FullTrustApplication` and `runFullTrust`. Inspected `ChatGPT.exe` and bundled `codex.exe` processes, including owners of established TCP connections, reported the package family and `TokenIsAppContainer = false`. Windows gives these full-trust desktop processes package identity. A simplewall **UWP apps** rule requires WFP to report the AppContainer SID for the connection. [OpenAI's Windows desktop guide](https://learn.chatgpt.com/docs/windows/windows-app#download-the-chatgpt-desktop-app) · [MSIX trust levels](https://learn.microsoft.com/en-us/windows/msix/msix-containerization-overview#two-trust-levels) · [WFP condition definitions](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-)

If the blocked alert names the **regular executable**, the first pattern below comes from `ChatGPT.exe` and the second from `app\resources\codex.exe`.

```text
C:\Program Files\WindowsApps\OpenAI.Codex_*_x64__2p2nqsd0c76g0\app\*
C:\Program Files\WindowsApps\OpenAI.Codex_*_x64__2p2nqsd0c76g0\app\resources\*
```

In an isolated test of the source path generator and matcher, the first pattern matched sample paths for a future version's `ChatGPT.exe`, a renamed executable in the same folder, and the bundled engine in `resources`. A different package name fell outside its scope. The second pattern matched the engine under `resources` while limiting the rule to that subtree. If a helper's alert shows a different install root, use the observed executable path or an applicable signer rule. On this host, `Get-AuthenticodeSignature` reported `Valid` and `OpenAI OpCo, LLC` for both inspected package executables. [Pattern generator](../../src/profile.c#L2020-L2130) · [Path matching](../../src/profile.c#L2182-L2194)

To allow every `.exe` under the Codex desktop package directory, close simplewall and add the following under `<root>` in a plain `profile.xml`. If `<autorules>` already exists, add the `<item>` to that section. The rule matches paths case-insensitively. The package name and publisher ID are literal text in the directory name, and `*` can span directory separators. [MSIX package naming](https://learn.microsoft.com/en-us/windows/apps/desktop/modernize/package-identity-overview#package-full-name) · [Profile parser](../../src/db.c#L518-L539) · [Path matching](../../src/profile.c#L2182-L2194)

```xml
<autorules>
  <item path="C:\Program Files\WindowsApps\OpenAI.Codex_*_2p2nqsd0c76g0\*.exe" action="allow" />
</autorules>
```

## Native Codex CLI on Windows

- **OpenAI standalone installer.** The current installer exposes `%LOCALAPPDATA%\Programs\OpenAI\Codex\bin\codex.exe` by default, using junctions through `current` to a versioned release directory under `CODEX_HOME\packages\standalone\releases` (`%USERPROFILE%\.codex` is the default `CODEX_HOME`). A stable command name is insufficient to establish the path WFP uses. Take the path from the actual connection. If it is of the form `…\releases\0.174.0-x86_64-pc-windows-msvc\bin\codex.exe`, the folder auto-rule becomes `…\releases\*-x86_64-pc-windows-msvc\bin\*`. [OpenAI Windows installer](https://github.com/openai/codex/blob/main/scripts/install/install.ps1#L973-L1004) · [Junction selection](https://github.com/openai/codex/blob/main/scripts/install/install.ps1#L1150-L1203) · [Path conversion](../../src/wfp.c#L2119-L2192)
- **npm and other Node package managers.** The Windows command wrapper launches native `codex.exe` from its platform package. Use the path seen in simplewall's alert or log. If an update keeps that executable path, a regular app rule survives. If the package manager changes it, use a matching folder or signer auto-rule where available. [Executable resolution](https://github.com/openai/codex/blob/main/codex-cli/bin/codex.js) · [Exact executable match](../../src/wfp.c#L1012-L1023)
- **Fixed install location.** OpenAI publishes native Windows release assets. A directly installed `codex.exe` can retain an exact-path rule if you update the executable in place at a dedicated, stable path. Keep the matching helper files from your distribution when you use features that need them, and check which process owns each connection. [OpenAI Windows release assets](https://github.com/openai/codex/releases/expanded_assets/rust-v0.174.0) · [Expected CLI package contents](https://github.com/openai/codex/blob/main/scripts/install/install.ps1) · [WFP app condition](../../src/wfp.c#L1012-L1023)

## Verification

Run the [public SDK build](../../AGENTS.md#public-sdk-compatibility-build) first. Pass `-VisualStudio2026` for the v145 toolset. Then run `pwsh -NoProfile -File tools/test-product-identity.ps1`. The console tests check installed signatures, rejected layouts, temporary files, XML round trips, manual priority and queued event handling with simulated permit results. The actual filter builders run against a recording sink that checks outbound layers, app identity, package descriptors and partial failures. A hidden test dialog checks the built resources without invoking the simplewall entry point. The tests have no WFP imports.

Use a disposable Windows VM for live tests. Check incremental and full application for both address families, inbound blocks, a new signed release, a changed or removed file, updater expiry, manual denial, an overlapping rule, and failed verification. Restart and reload the profile. Revoke one group and confirm independent grants still work. Check session exit and **Disable filters** for leftover filters. Test the optional family condition separately on supported Windows versions.

For the Store option, compare a launch through the registered application with a direct CLI launch. Check [GetPackageFamilyName](https://learn.microsoft.com/en-us/windows/win32/api/appmodel/nf-appmodel-getpackagefamilyname) for each process that owns a socket. Verify both family filters before the update and the first outbound request before any new per-file permit appears. Repeat with a manual block, a scoped rule, a publisher deny and a timer. Confirm that there is no family permit without its exclusions and that disabling the option removes the family policy. Check an older profile with all six groups selected for absence of the extra permission.

For restart access, check the IPv4 and IPv6 family permit and exclusion weights before exit, during a pause with simplewall closed and throughout startup. Confirm that only the family permissions survive exit, that the replacement has new filter IDs and that explicit blocks win throughout. Repeat with restart access off and with temporary filters. In a disposable VM, verify that **Disable filters** also removes the static filters.

### Earlier Auto-rule verification

On the inspected Windows host, the 3.9.3 public SDK build added and enabled an entry for the bundled `codex.exe` after loading the package-wide Auto-rule. A fresh request from that executable to read account rate limits succeeded. Running the configured Windows sign-in command in the current session also launched the installed build minimized and picked up the roaming profile. Changes to package version, architecture, and executable name were tested with sample paths. Live firewall behavior across an actual package update remains unverified. [Repository runtime workflow](../../AGENTS.md#build-and-verify)
