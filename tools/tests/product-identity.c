// Standalone identity checks. No application initialization or firewall engine.

#define INITGUID
#include "global.h"
#include <stdio.h>

// Keep the real signature helper in cache-only mode without opening a profile.
#undef _r_config_getboolean
#define _r_config_getboolean(key, default_value, section) (default_value)
#include "product-signature.inc"

#define DOWNLOAD L"\\resources\\app\\ServiceHub\\Services\\Microsoft.VisualStudio.Setup.Service\\BackgroundDownload.exe"
#define RELEASE L"\\.codex\\packages\\standalone\\releases\\"
#define DAEMON L"\\.codex\\packages\\app-server-daemon\\releases\\"
#define TARGET L"9.25.0-x86_64-pc-windows-msvc"
#define IDE L"\\Common7\\IDE\\devenv.exe"
#define BRIDGE L"\\Programs\\AgentBridgeCodexCLI\\"
#define VENDOR L"\\package\\vendor\\x86_64-pc-windows-msvc"
#define NPM_ROOT L"\\Programs\\CodexNpmCLI\\packages\\node_modules\\@openai\\"
#define NPM_VENDOR L"\\node_modules\\@openai\\codex-win32-x64\\vendor\\x86_64-pc-windows-msvc"
#define SETUP_SERVICE L"\\resources\\app\\ServiceHub\\Services\\Microsoft.VisualStudio.Setup.Service"

static ULONG failures;
static ULONG checks;

#define EXPECT(condition, label) \
	do { \
		checks++; \
		if (!(condition)) \
		{ \
			fwprintf (stderr, L"FAIL line %d, %ls (%hs)\n", __LINE__, label, #condition); \
			failures++; \
		} \
	} while (0)

static BOOLEAN contains (
	_In_ PR_LIST paths,
	_In_ PR_STRING path
)
{
	PR_STRING item;

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (paths); i++)
	{
		item = _r_obj_getlistitem (paths, i);

		if (_r_str_isequal (&item->sr, &path->sr, TRUE))
			return TRUE;
	}

	return FALSE;
}

static VOID check_scope (
	_In_ LPCWSTR root,
	_In_ LPCWSTR suffix,
	_In_ ULONG expected
)
{
	PR_STRING path;
	BOOLEAN temporary = TRUE;

	path = _r_obj_concatstrings (2, root, suffix);
	EXPECT (_app_product_scope (path) == expected, suffix);

	if (expected)
	{
		EXPECT (_app_product_iscandidate (path), suffix);
	}
	else
	{
		EXPECT (!_app_product_identify (path, &temporary) && !temporary, suffix);
	}

	_r_obj_dereference (path);
}

static VOID check_layouts (
	_In_ LPCWSTR temp
)
{
	LPWSTR profile = NULL, programs = NULL, local = NULL;

	if (FAILED (SHGetKnownFolderPath (&FOLDERID_Profile, KF_FLAG_DONT_VERIFY, NULL, &profile)) ||
		FAILED (SHGetKnownFolderPath (&FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, NULL, &local)) ||
		FAILED (SHGetKnownFolderPath (&FOLDERID_ProgramFiles, KF_FLAG_DONT_VERIFY, NULL, &programs)))
	{
		EXPECT (FALSE, L"Known folders");
		CoTaskMemFree (local);
		CoTaskMemFree (profile);
		CoTaskMemFree (programs);
		return;
	}

	check_scope (profile, RELEASE TARGET L"\\bin\\codex.exe", PRODUCT_CLI);
	check_scope (profile, DAEMON TARGET L"\\bin\\codex.exe", PRODUCT_DAEMON);
	check_scope (profile, RELEASE L"1.0.0-aarch64-pc-windows-msvc\\bin\\codex-exec-server.exe", PRODUCT_HELPERS);
	check_scope (profile, RELEASE TARGET L"\\bin\\other.exe", 0);
	check_scope (profile, RELEASE TARGET L"\\extra\\bin\\codex.exe", 0);
	check_scope (profile, RELEASE TARGET L"\\..\\" TARGET L"\\bin\\codex.exe", 0);
	check_scope (profile, RELEASE L"current\\bin\\codex.exe", 0);
	check_scope (profile, RELEASE L"1.2.3-unknown-pc-windows-msvc\\bin\\codex.exe", 0);
	check_scope (profile, L"\\Downloads\\bin\\codex.exe", 0);
	check_scope (profile, RELEASE TARGET L"\\codex-resources\\voice\\bin\\codex-voice-host.exe", PRODUCT_HELPERS);
	check_scope (profile, DAEMON TARGET L"\\codex-resources\\codex-command-runner.exe", PRODUCT_HELPERS);
	check_scope (profile, DAEMON TARGET L"\\codex-resources\\other.exe", 0);
	check_scope (local, BRIDGE L"1.20.300" VENDOR L"\\bin\\codex.exe", PRODUCT_CLI);
	check_scope (local, BRIDGE L"2.0.0" VENDOR L"\\codex-resources\\codex-command-runner.exe", PRODUCT_HELPERS);
	check_scope (local, BRIDGE L"current" VENDOR L"\\bin\\codex.exe", 0);
	check_scope (local, BRIDGE L"1.2.3-beta" VENDOR L"\\bin\\codex.exe", 0);
	check_scope (local, BRIDGE L"1.2.3\\other" VENDOR L"\\bin\\codex.exe", 0);
	check_scope (local, BRIDGE L"1.2.3" VENDOR L"\\codex-path\\rg.exe", 0);
	check_scope (local, NPM_ROOT L"codex" NPM_VENDOR L"\\codex-resources\\voice\\bin\\codex-voice-host.exe", PRODUCT_HELPERS);
	check_scope (local, NPM_ROOT L".codex-old" NPM_VENDOR L"\\codex-resources\\codex-command-runner.exe", 0);
	check_scope (local, NPM_ROOT L"codex" NPM_VENDOR L"\\codex-resources\\node.exe", 0);
	check_scope (programs, L"\\Microsoft Visual Studio\\18\\Community" IDE, PRODUCT_VS);
	check_scope (programs, L"\\Microsoft Visual Studio\\18\\Community\\VC\\Tools\\MSVC\\16.4.123\\bin\\Hostx64\\x64\\vctip.exe", PRODUCT_VS);
	check_scope (programs, L"\\Microsoft Visual Studio\\18\\Community\\VC\\Tools\\MSVC\\other\\bin\\Hostx64\\x64\\vctip.exe", 0);
	check_scope (programs, L"\\Microsoft Visual Studio\\18\\Community\\bin\\Hostx64\\x64\\vctip.exe", 0);
	check_scope (programs, L"\\Microsoft Visual Studio\\2022\\Enterprise" IDE, PRODUCT_VS);
	check_scope (programs, L"\\Microsoft Visual Studio\\18\\Other" IDE, 0);
	check_scope (programs, L"\\Microsoft Visual Studio\\18\\..\\18\\Community" IDE, 0);
	check_scope (programs, L"\\Microsoft Visual Studio\\Installer\\setup.exe", PRODUCT_VS_UPDATER);
	check_scope (programs, L"\\Microsoft Visual Studio\\Installer\\resources\\app\\layout\\setup.exe", PRODUCT_VS_UPDATER);
	check_scope (programs, L"\\Microsoft Visual Studio\\Installer" SETUP_SERVICE L"\\VsixInstaller\\VSIXAutoUpdate.exe", PRODUCT_VS_UPDATER);
	check_scope (programs, L"\\Microsoft Visual Studio\\Installer\\VSIXAutoUpdate.exe", 0);
	check_scope (temp, L"\\fixture1.tmp" SETUP_SERVICE L"\\VSIXAutoUpdate.exe", 0);
	check_scope (temp, L"\\fixture1.tmp\\resources\\app\\layout\\setup.exe", 0);
	check_scope (temp, L"\\fixture1.tmp\\setup.exe", 0);
	check_scope (temp, L"\\fixture1.tmp\\BackgroundDownload.exe", 0);
	check_scope (temp, L"\\other" DOWNLOAD, 0);
	check_scope (temp, L"\\fixture1.tmp\\..\\fixture1.tmp" DOWNLOAD, 0);

	CoTaskMemFree (profile);
	CoTaskMemFree (local);
	CoTaskMemFree (programs);
}

static VOID expect_installed (
	_In_ PR_LIST paths,
	_In_ LPCWSTR root,
	_In_ LPCWSTR suffix,
	_In_ ULONG expected
)
{
	PR_STRING path = _r_obj_concatstrings (2, root, suffix);

	if (GetFileAttributesW (path->buffer) != INVALID_FILE_ATTRIBUTES)
	{
		EXPECT (_app_product_scope (path) == expected, suffix);
		EXPECT (contains (paths, path), suffix);
	}

	_r_obj_dereference (path);
}

static VOID check_installed (
	_In_ PR_LIST paths,
	_In_opt_ LPCWSTR vs
)
{
	PR_STRING family, name, package;
	LPWSTR programs;

	if (SUCCEEDED (SHGetKnownFolderPath (&FOLDERID_ProgramFilesX86, KF_FLAG_DONT_VERIFY, NULL, &programs)))
	{
		expect_installed (paths, programs, L"\\Microsoft Visual Studio\\Installer" DOWNLOAD, PRODUCT_VS_UPDATER);
		CoTaskMemFree (programs);
	}

	if (vs)
		expect_installed (paths, vs, IDE, PRODUCT_VS);

	family = _r_obj_createstring (L"OpenAI.Codex_2p2nqsd0c76g0");
	_app_uwp_getpackageinfo (family, TRUE, &name, &package);

	if (package)
	{
		expect_installed (paths, package->buffer, L"\\app\\Codex.exe", PRODUCT_DESKTOP);
		expect_installed (paths, package->buffer, L"\\app\\ChatGPT.exe", PRODUCT_DESKTOP);
		expect_installed (paths, package->buffer, L"\\app\\resources\\codex.exe", PRODUCT_CLI);
		expect_installed (paths, package->buffer, L"\\app\\resources\\cua_node\\bin\\node_modules\\@oai\\sky\\bin\\windows\\codex-computer-use.exe", PRODUCT_HELPERS);
		check_scope (package->buffer, L"\\app\\resources\\cua_node\\bin\\node_modules\\@oai\\other\\bin\\windows\\codex-computer-use.exe", 0);
		check_scope (package->buffer, L"\\app\\resources\\cua_node\\bin\\node.exe", 0);
		_r_obj_dereference (package);
	}

	if (name)
		_r_obj_dereference (name);

	_r_obj_dereference (family);
}

static VOID check_discovery (
	_In_ PR_LIST paths,
	_In_ PR_STRING fixture
)
{
	ULONG verified[6] = {0};
	PR_LIST subset;
	PR_STRING path;
	ULONG scope, result;
	BOOLEAN temporary, is_fixture;
	HANDLE file;

	PR_STRING old = _r_obj_createstring (L"C:\\Old\\app\\resources\\codex.exe");
	PR_STRING current = _r_obj_createstring (L"C:\\Current\\app\\resources\\codex.exe");
	subset = _r_obj_createlist (1, NULL);
	_r_obj_addlistitem (subset, current, NULL);
	EXPECT (_app_product_stalepackage (old, subset), L"Old installation still on disk");
	EXPECT (!_app_product_stalepackage (current, subset), L"Current package");
	EXPECT (!_app_product_stalepackage (fixture, subset), L"Independent updater");
	_r_obj_dereference (subset);
	_r_obj_dereference (current);
	_r_obj_dereference (old);

	EXPECT (contains (paths, fixture), L"Unsigned temporary updater fixture");
	subset = _app_product_discover (PRODUCT_ALL, TRUE);
	EXPECT (!contains (subset, fixture), L"Store change skips unrelated updater discovery");
	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (subset); i++)
	{
		path = _r_obj_getlistitem (subset, i);
		EXPECT (contains (paths, path) && _app_product_stalepackage (path, NULL), L"Only Store entries in priority scan");
	}
	_r_obj_dereference (subset);
	subset = _app_product_discover (0, FALSE);
	EXPECT (!_r_obj_getlistsize (subset), L"No components selected");
	_r_obj_dereference (subset);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (paths); i++)
	{
		path = _r_obj_getlistitem (paths, i);
		is_fixture = _r_str_isequal (&path->sr, &fixture->sr, TRUE);
		scope = _app_product_scope_ex (path, &temporary);
		EXPECT (_app_product_iscandidate (path) && (scope & PRODUCT_ALL), path->buffer);
		EXPECT (temporary == is_fixture, path->buffer);

		result = _app_product_identify_ex (path, &temporary, &file);

		if (is_fixture)
		{
			EXPECT (scope == PRODUCT_VS_UPDATER, path->buffer);
			EXPECT (!result && !temporary && !file, path->buffer);
		}
		else
		{
			EXPECT (result && result == scope && !temporary && file, path->buffer);

			for (ULONG j = 0; j < RTL_NUMBER_OF (verified); j++)
			{
				if (result == (1u << j))
					verified[j]++;
			}
		}

		if (file)
			CloseHandle (file);
	}

	for (ULONG j = 0; j < RTL_NUMBER_OF (verified); j++)
	{
		ULONG mask = 1u << j;

		subset = _app_product_discover (mask, FALSE);
		EXPECT (_r_obj_getlistsize (subset) == verified[j] + (mask == PRODUCT_VS_UPDATER), L"Component count");

		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (subset); i++)
		{
			path = _r_obj_getlistitem (subset, i);
			EXPECT (_app_product_scope (path) == mask && contains (paths, path), path->buffer);
		}

		_r_obj_dereference (subset);
	}

	wprintf (L"Verified %lu desktop, %lu CLI, %lu daemon, %lu helper, %lu VS and %lu updater binaries.\n",
		verified[0], verified[1], verified[2], verified[3], verified[4], verified[5]);
}

static INT_PTR CALLBACK test_dialog (
	_In_ HWND hwnd,
	_In_ UINT msg,
	_In_ WPARAM wparam,
	_In_ LPARAM lparam
)
{
	if (msg == WM_APP_PRODUCT_SCAN)
	{
		PR_LIST paths = (PR_LIST)lparam;
		BOOLEAN temporary;

		EXPECT (InSendMessageEx (NULL) & ISMEX_SEND, L"Cross-thread scan delivery");

		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (paths); i++)
		{
			PR_STRING path = _r_obj_getlistitem (paths, i);
			EXPECT (_app_product_scope (path) == PRODUCT_DESKTOP, L"Registered package on UI thread");
			EXPECT (_app_product_identify (path, &temporary) == PRODUCT_DESKTOP && !temporary, path->buffer);
		}

		SetWindowLongPtrW (hwnd, DWLP_MSGRESULT, TRUE);
		return TRUE;
	}

	return FALSE;
}

static DWORD WINAPI send_scan (
	_In_ LPVOID context
)
{
	PR_LIST paths = _app_product_discover (PRODUCT_DESKTOP, TRUE);
	LRESULT delivered = SendMessageW ((HWND)context, WM_APP_PRODUCT_SCAN, 0, (LPARAM)paths);
	_r_obj_dereference (paths);

	return delivered ? 0 : 1;
}

// Load only the resources of the built image. The test process uses its own
// dialog procedure and never executes simplewall's entry point.
static VOID check_resources (
	_In_ LPCWSTR image
)
{
	WCHAR buffer[512];
	HMODULE module;
	HMENU menu;
	HWND dialog;

	module = LoadLibraryExW (image, NULL, LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
	EXPECT (module != NULL, L"Map application resources");

	if (!module)
		return;

	for (UINT id = IDS_PRODUCT_PERMISSIONS; id <= IDS_POLICY_WRITER_ERROR; id++)
		EXPECT (LoadStringW (module, id, buffer, RTL_NUMBER_OF (buffer)) > 0, L"English resource");

	menu = LoadMenuW (module, MAKEINTRESOURCE (IDM_MAIN));
	EXPECT (menu && GetMenuState (GetSubMenu (menu, 1), IDM_PRODUCT_PERMISSIONS, MF_BYCOMMAND) != UINT_MAX, L"Edit menu");

	if (menu)
		DestroyMenu (menu);

	dialog = CreateDialogParamW (module, MAKEINTRESOURCE (IDD_PRODUCT_PERMISSIONS), NULL, test_dialog, 0);
	EXPECT (dialog && !IsWindowVisible (dialog), L"Hidden product dialog");

	if (dialog)
	{
		HANDLE thread;
		DWORD result;
		MSG message;

		for (INT id = IDC_PRODUCT_SCOPE; id <= IDC_PRODUCT_REVOKE; id++)
			EXPECT (GetDlgItem (dialog, id) != NULL, L"Product dialog control");

		EXPECT (GetDlgItem (dialog, IDC_PRODUCT_STORE_FAMILY) != NULL, L"Separate Store permission");
		EXPECT (GetDlgItem (dialog, IDC_PRODUCT_STORE_RESTART) != NULL, L"Separate restart permission");

		EXPECT (GetDlgItem (dialog, IDOK) && GetDlgItem (dialog, IDCANCEL), L"Save and close controls");

		thread = CreateThread (NULL, 0, &send_scan, dialog, 0, NULL);
		EXPECT (thread != NULL, L"Scan worker");

		if (thread)
		{
			while (MsgWaitForMultipleObjects (1, &thread, FALSE, INFINITE, QS_SENDMESSAGE) == WAIT_OBJECT_0 + 1)
				PeekMessageW (&message, NULL, 0, 0, PM_NOREMOVE);

			EXPECT (GetExitCodeThread (thread, &result) && !result, L"Scan delivered");
			CloseHandle (thread);
		}

		DestroyWindow (dialog);
	}

	FreeLibrary (module);
}

#include "product-policy.h"
#include "product-filters.h"

int wmain (int argc, wchar_t **argv)
{
	PR_LIST paths;
	PR_STRING fixture;

	if ((argc != 3 && argc != 4) || FAILED (CoInitializeEx (NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE)))
		return 2;

	check_resources (argv[2]);
	CoUninitialize ();

	if (FAILED (CoInitializeEx (NULL, COINIT_MULTITHREADED)))
		return 2;

	check_layouts (argv[1]);

	fixture = _r_obj_concatstrings (2, argv[1], L"\\fixture1.tmp" DOWNLOAD);
	check_policy (fixture);
	check_package_scan (fixture);
	check_notifications (argv[1]);
	check_filters (fixture);
	check_family_filters ();
	check_family_session ();
	check_family_restart ();
	check_policy_writer ();
	check_rebind (fixture);
	paths = _app_product_discover (PRODUCT_ALL, FALSE);
	check_installed (paths, argv[3]);
	check_discovery (paths, fixture);
	_r_obj_dereference (paths);
	_r_obj_dereference (fixture);
	CoUninitialize ();

	wprintf (L"%lu checks, %lu failures.\n", checks, failures);

	return failures ? 1 : 0;
}
