# AGENTS.md

simplewall is a native Win32 application that manages Windows Filtering Platform (WFP) filters. Most of the application is C. `src/uwp.cpp` bridges C++/WinRT package APIs into the C code.

## Build and verify

- Build on Windows with the Visual Studio 2026 C++ desktop tools (`v145`) and a Windows SDK. Install the ARM64 C++ tools for the ARM64 build.
- Put a compatible `routine` SDK checkout at `../routine`. The project compiles `../routine/src/routine.c` and `rapp.c` directly. This checkout has no gitlinks for the sibling paths in `.gitmodules`, so provision them separately. The public `routine` v2.7.11 source lacks APIs used here, including the three-argument `_r_config_getboolean`. The resulting signature errors are a dependency mismatch.
- From a Visual Studio Developer PowerShell, restore the `packages.config` dependency and build. Use `ARM64` for the other solution platform. Both platforms also have `Debug` configurations.

  ```powershell
  MSBuild.exe simplewall.sln -restore -p:RestorePackagesConfig=true -p:Configuration=Release -p:Platform=x64
  ```

- A successful build produces `bin/64/simplewall.exe` for x64 or `bin/arm64/simplewall.exe` for ARM64. `build_vc.bat` wraps both Release builds and pauses. The packaging and data scripts delegate to the separate `../builder` checkout.
- The repository has no checked-in automated test suite. For runtime verification, use a Windows VM with a disposable profile. Launching simplewall can reapply existing filters, and filters can remain active after exit. For WFP changes, exercise the affected path and verify that **Disable filters** removes simplewall's filters.

### Public SDK compatibility build

For an x64 Release build using the public `routine` SDK, install Git for Windows, PowerShell 7, and Visual Studio 2022 or its Build Tools with the C++ desktop workload (`v143`) and Windows SDK `10.0.26100.0`. Run this from the repository root.

```powershell
pwsh -NoProfile -File .\tools\build-public-sdk.ps1
Get-FileHash .\temp\public-sdk-build\simplewall.exe
```

The script obtains the pinned public SDK in `temp/deps/routine`, prepares a separate SDK copy, and restores C++/WinRT from `packages.config`. The first run needs access to GitHub and NuGet. Build diagnostics are in `temp/public-sdk-build.log`. The compatibility executable is linked without a PDB. Use the same MSVC and SDK versions when comparing hashes.

For public SDK API or signature errors, start with `tools/public-sdk/routine-compat.h`. This is an experimental compile-and-link build. The **Add app** dialog returns the first selected file. Use the VM workflow above for runtime checks.

## Trace changes through the code

| Area | Start here |
| --- | --- |
| Startup, command line, settings, and UI commands | `src/main.c` (`wWinMain`, `DlgProc`, `_app_parseargs`) and `src/messages.c` (menu and list actions) |
| Rule editing and syntax | `src/editor.c` and `_app_parserulestring` in `src/helper.c`. The editor and WFP filter builder share this parser. See the [README](README.md) for accepted syntax. |
| Apps, rules, and persistence | `src/profile.c` manages app and rule state, auto-rules, and profile load/save. `src/db.c` handles the on-disk XML schema and plain, compressed, and encrypted profile encoding. |
| Filter installation and removal | `src/wfp.c` owns the provider, sublayer, filter IDs, and WFP transactions. `src/main.c` queues filter application on `wfp_queue`. |
| Events and network activity | `src/log.c` receives WFP events and feeds the log and `src/notifications.c`. The live connections view is in `src/network.c`, with UDP traffic accounting in `src/udpstats.c`. |
| Application identity | `src/packages.c` enumerates Windows services and packages. `src/uwp.cpp` handles the WinRT side of package discovery. |

## Change conventions

- Follow the surrounding C style with tabs, braces on their own lines, a space before call parentheses, and SAL on matching declarations. Add new compilation units to both `simplewall.vcxproj` and `simplewall.vcxproj.filters`.
- `src/main.h` defines the shared records. `src/global.h` holds their collections, locks, and work queues. Follow existing lock scopes and `routine` reference ownership when passing app, rule, or log objects between work queues and UI handlers. Keep existing Windows version gates around newer APIs.
- When changing profile data, check the read and write paths in `src/db.c` together and preserve loading of older profiles. When changing filter behavior, trace the full apply path and the incremental app or rule update path in `src/wfp.c`.
- For UI strings, update IDs and default English text in `src/resource.h` and `src/resource.rc`. Translation sources are the `.ini` files in `bin/i18n/`, with `bin/i18n/!example.txt` as the template. `build_locale.bat` regenerates `bin/simplewall.lng` from those sources.
- For built-in rules, update `bin/profile_internal.xml` and regenerate its matching `bin/profile_internal.bin`. `src/resource.rc` embeds the binary as `IDR_PROFILE_INTERNAL`, which `src/profile.c` loads alongside the on-disk internal profile.
