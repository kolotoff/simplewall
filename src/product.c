// simplewall
// Copyright (c) 2026 Henry++

#include "global.h"

// Use the same layouts for discovery and reactive matching. Wildcards are only
// directory enumeration filters and are never passed to WFP or used for trust.
#define SOURCE_PACKAGE 0x01
#define SOURCE_STANDALONE 0x02
#define SOURCE_DAEMON 0x04
#define SOURCE_NPM 0x08
#define SOURCE_VS 0x10
#define SOURCE_INSTALLER 0x20
#define SOURCE_TEMP 0x40
#define SOURCE_MSVC 0x80
#define SOURCE_AGENTBRIDGE 0x100
#define SOURCE_CLI (SOURCE_STANDALONE | SOURCE_NPM | SOURCE_AGENTBRIDGE)
#define VS_TOOLSETS L"\\VC\\Tools\\MSVC"

#define CODEX_X64 L"x86_64-pc-windows-msvc"
#define CODEX_ARM64 L"aarch64-pc-windows-msvc"
#define VS_EXTENSIBILITY L"\\Common7\\ServiceHub\\Hosts\\ServiceHub.Host.Extensibility.amd64"
#define VS_SETUP_SERVICE L"\\resources\\app\\ServiceHub\\Services\\Microsoft.VisualStudio.Setup.Service"
#define VS_DOWNLOAD VS_SETUP_SERVICE L"\\BackgroundDownload.exe"
#define CODEX_CUA L"\\app\\resources\\cua_node\\bin\\node_modules\\@oai"

typedef struct _PRODUCT_LOCATION
{
	ULONG source;
	LPCGUID folder;
	LPCWSTR subdirectory;
	LPCWSTR search;
	LPCWSTR const *variants;
} PRODUCT_LOCATION;

typedef struct _PRODUCT_FILE
{
	ULONG sources;
	ULONG component;
	LPCWSTR suffix;
	LPCWSTR original_name;
} PRODUCT_FILE;

static LPCWSTR const default_variants[] = {L"", NULL};
static LPCWSTR const vs_editions[] = {L"\\Community", L"\\Professional", L"\\Enterprise", L"\\Preview", NULL};
static LPCWSTR const agentbridge_variants[] = {L"\\package\\vendor\\" CODEX_X64, L"\\package\\vendor\\" CODEX_ARM64, NULL};

static LPCWSTR const npm_variants[] =
{
	L"\\codex\\node_modules\\@openai\\codex-win32-x64\\vendor\\" CODEX_X64,
	L"\\codex\\node_modules\\@openai\\codex-win32-arm64\\vendor\\" CODEX_ARM64,
	L"\\codex-win32-x64\\vendor\\" CODEX_X64,
	L"\\codex-win32-arm64\\vendor\\" CODEX_ARM64,
	L"\\codex\\vendor\\" CODEX_X64,
	L"\\codex\\vendor\\" CODEX_ARM64,
	NULL
};

static const PRODUCT_LOCATION product_locations[] =
{
	{SOURCE_PACKAGE, NULL, NULL, NULL, default_variants},
	{SOURCE_STANDALONE, &FOLDERID_Profile, L"\\.codex\\packages\\standalone\\releases", L"\\*-pc-windows-msvc", default_variants},
	{SOURCE_DAEMON, &FOLDERID_Profile, L"\\.codex\\packages\\app-server-daemon\\releases", L"\\*-pc-windows-msvc", default_variants},
	{SOURCE_NPM, &FOLDERID_LocalAppData, L"\\Programs\\CodexNpmCLI\\packages\\node_modules\\@openai", NULL, npm_variants},
	{SOURCE_NPM, &FOLDERID_RoamingAppData, L"\\npm\\node_modules\\@openai", NULL, npm_variants},
	{SOURCE_NPM, &FOLDERID_ProgramFiles, L"\\nodejs\\node_modules\\@openai", NULL, npm_variants},
	{SOURCE_AGENTBRIDGE, &FOLDERID_LocalAppData, L"\\Programs\\AgentBridgeCodexCLI", L"\\*.*.*", agentbridge_variants},
	{SOURCE_VS, &FOLDERID_ProgramFiles, L"\\Microsoft Visual Studio", L"\\*", vs_editions},
	{SOURCE_VS, &FOLDERID_ProgramFilesX86, L"\\Microsoft Visual Studio", L"\\*", vs_editions},
	{SOURCE_INSTALLER, &FOLDERID_ProgramFilesX86, L"\\Microsoft Visual Studio\\Installer", NULL, default_variants},
	{SOURCE_INSTALLER, &FOLDERID_ProgramFiles, L"\\Microsoft Visual Studio\\Installer", NULL, default_variants},
	{SOURCE_TEMP, NULL, NULL, L"\\????????.???", default_variants}
};

static const PRODUCT_FILE product_files[] =
{
	{SOURCE_PACKAGE, PRODUCT_DESKTOP, L"\\app\\ChatGPT.exe", L"chrome.exe"},
	{SOURCE_PACKAGE, PRODUCT_DESKTOP, L"\\app\\Codex.exe", NULL},
	{SOURCE_PACKAGE, PRODUCT_CLI, L"\\app\\resources\\codex.exe", NULL},
	{SOURCE_PACKAGE, PRODUCT_HELPERS, L"\\app\\resources\\cua_node\\bin\\node_repl.exe", NULL},
	{SOURCE_PACKAGE, PRODUCT_HELPERS, CODEX_CUA L"\\cua\\bin\\windows\\codex-computer-use.exe", NULL},
	{SOURCE_PACKAGE, PRODUCT_HELPERS, CODEX_CUA L"\\sky\\bin\\windows\\codex-computer-use.exe", NULL},
	{SOURCE_PACKAGE, PRODUCT_HELPERS, CODEX_CUA L"\\sky\\bin\\windows\\swift\\x64\\codex-computer-use-swift.exe", NULL},
	{SOURCE_PACKAGE, PRODUCT_HELPERS, L"\\app\\resources\\codex-code-mode-host.exe", NULL},
	{SOURCE_PACKAGE, PRODUCT_HELPERS, L"\\app\\resources\\codex-command-runner.exe", NULL},
	{SOURCE_PACKAGE, PRODUCT_HELPERS, L"\\app\\resources\\codex-windows-sandbox-setup.exe", NULL},
	{SOURCE_PACKAGE, PRODUCT_HELPERS, L"\\app\\resources\\codex-windows-sandbox-service.exe", NULL},
	{SOURCE_PACKAGE, PRODUCT_HELPERS, L"\\app\\resources\\codex-exec-server.exe", NULL},
	{SOURCE_CLI, PRODUCT_CLI, L"\\bin\\codex.exe", NULL},
	{SOURCE_DAEMON, PRODUCT_DAEMON, L"\\bin\\codex.exe", NULL},
	{SOURCE_CLI | SOURCE_DAEMON, PRODUCT_HELPERS, L"\\bin\\codex-code-mode-host.exe", NULL},
	{SOURCE_CLI | SOURCE_DAEMON, PRODUCT_HELPERS, L"\\bin\\codex-exec-server.exe", NULL},
	{SOURCE_CLI | SOURCE_DAEMON, PRODUCT_HELPERS, L"\\codex-resources\\codex-command-runner.exe", NULL},
	{SOURCE_CLI | SOURCE_DAEMON, PRODUCT_HELPERS, L"\\codex-resources\\codex-windows-sandbox-setup.exe", NULL},
	{SOURCE_CLI | SOURCE_DAEMON, PRODUCT_HELPERS, L"\\codex-resources\\voice\\bin\\codex-voice-host.exe", NULL},
	{SOURCE_MSVC, PRODUCT_VS, L"\\bin\\Hostx64\\x64\\vctip.exe", L"VCTIP.exe"},
	{SOURCE_MSVC, PRODUCT_VS, L"\\bin\\Hostx64\\x86\\vctip.exe", L"VCTIP.exe"},
	{SOURCE_MSVC, PRODUCT_VS, L"\\bin\\Hostx86\\x64\\vctip.exe", L"VCTIP.exe"},
	{SOURCE_MSVC, PRODUCT_VS, L"\\bin\\Hostx86\\x86\\vctip.exe", L"VCTIP.exe"},
	{SOURCE_MSVC, PRODUCT_VS, L"\\bin\\Hostarm64\\arm64\\vctip.exe", L"VCTIP.exe"},
	{SOURCE_VS, PRODUCT_VS, L"\\Common7\\IDE\\devenv.exe", L"devenv.exe"},
	{SOURCE_VS, PRODUCT_VS, L"\\Common7\\IDE\\PerfWatson2.exe", L"PerfWatson2.exe"},
	{SOURCE_VS, PRODUCT_VS, L"\\Common7\\IDE\\VSNGenRunner.exe", L"VSNgenRunner.exe"},
	{SOURCE_VS, PRODUCT_VS, L"\\Common7\\IDE\\VSIXInstaller.exe", L"VSIXInstaller.exe"},
	{SOURCE_VS, PRODUCT_VS, L"\\Common7\\ServiceHub\\Hosts\\ServiceHub.Host.netfx.x86\\ServiceHub.IdentityHost.exe", L"ServiceHub.Host.netfx.x86.exe"},
	{SOURCE_VS, PRODUCT_VS, VS_EXTENSIBILITY L"\\net8.0-windows8.0\\DevHub.exe", L"DevHub.dll"},
	{SOURCE_VS, PRODUCT_VS, VS_EXTENSIBILITY L"\\net10.0-windows10.0.19041.0\\DevHub.exe", L"DevHub.dll"},
	{SOURCE_INSTALLER, PRODUCT_VS_UPDATER, L"\\vs_installer.exe", L"vs_installer.exe"},
	{SOURCE_INSTALLER, PRODUCT_VS_UPDATER, L"\\vs_installer.windows.exe", L"vs_installer.windows.exe"},
	{SOURCE_INSTALLER, PRODUCT_VS_UPDATER, L"\\vs_installershell.exe", L"vs_installer.exe"},
	{SOURCE_INSTALLER, PRODUCT_VS_UPDATER, L"\\setup.exe", L"setup.exe"},
	{SOURCE_INSTALLER, PRODUCT_VS_UPDATER, L"\\vs_layout.exe", L"vs_layout.exe"},
	{SOURCE_INSTALLER, PRODUCT_VS_UPDATER, L"\\resources\\app\\layout\\setup.exe", L"Setup.exe"},
	{SOURCE_INSTALLER, PRODUCT_VS_UPDATER, VS_SETUP_SERVICE L"\\VSIXAutoUpdate.exe", L"VSIXAutoUpdate.exe"},
	{SOURCE_INSTALLER, PRODUCT_VS_UPDATER, VS_SETUP_SERVICE L"\\VSIXInstaller.exe", L"VSIXInstaller.exe"},
	{SOURCE_INSTALLER, PRODUCT_VS_UPDATER, VS_SETUP_SERVICE L"\\VsixInstaller\\VSIXAutoUpdate.exe", L"VSIXAutoUpdate.exe"},
	{SOURCE_INSTALLER, PRODUCT_VS_UPDATER, VS_SETUP_SERVICE L"\\VsixInstaller\\VSIXInstaller.exe", L"VSIXInstaller.exe"},
	{SOURCE_INSTALLER | SOURCE_TEMP, PRODUCT_VS_UPDATER, VS_DOWNLOAD, L"BackgroundDownload.exe"}
};

static VOID CALLBACK _app_product_resolvepackage (
	_In_opt_ PTP_CALLBACK_INSTANCE instance,
	_Inout_ PVOID context,
	_In_opt_ PTP_WORK work
)
{
	PR_STRING family, name;
	HRESULT status;

	UNREFERENCED_PARAMETER (instance);
	UNREFERENCED_PARAMETER (work);

	status = CoInitializeEx (NULL, COINIT_MULTITHREADED);

	if (FAILED (status) && status != RPC_E_CHANGED_MODE)
		return;

	family = _r_obj_createstring (L"OpenAI.Codex_2p2nqsd0c76g0");
	_app_uwp_getpackageinfo (family, TRUE, &name, (PR_STRING_PTR)context);
	_r_obj_dereference (family);

	if (name)
		_r_obj_dereference (name);

	if (SUCCEEDED (status))
		CoUninitialize ();
}

_Ret_maybenull_
static PR_STRING _app_product_getroot (
	_In_ const PRODUCT_LOCATION *location
)
{
	PR_STRING path = NULL;
	WCHAR buffer[MAX_PATH + 1];
	ULONG length;
	LPWSTR folder;

	if (location->source == SOURCE_PACKAGE)
	{
		if (!_r_sys_isosversiongreaterorequal (WINDOWS_10))
			return NULL;

		// During cross-thread SendMessage, the UI apartment cannot make the
		// outgoing COM call to PackageManager. Recheck registration on a
		// separate worker, independent of the queue waiting for this decision.
		if (InSendMessageEx (NULL) & ISMEX_SEND)
		{
			PTP_WORK work = CreateThreadpoolWork (&_app_product_resolvepackage, &path, NULL);

			if (!work)
				return NULL;

			SubmitThreadpoolWork (work);
			WaitForThreadpoolWorkCallbacks (work, FALSE);
			CloseThreadpoolWork (work);
		}
		else
		{
			_app_product_resolvepackage (NULL, &path, NULL);
		}
	}
	else if (location->source == SOURCE_TEMP)
	{
		length = GetTempPathW (RTL_NUMBER_OF (buffer), buffer);

		if (length > 3 && length < RTL_NUMBER_OF (buffer) && buffer[length - 1] == L'\\')
			path = _r_obj_createstring_ex (buffer, (length - 1) * sizeof (WCHAR));
	}
	else if (SUCCEEDED (SHGetKnownFolderPath (location->folder, KF_FLAG_DONT_VERIFY, NULL, &folder)))
	{
		path = _r_obj_concatstrings (2, folder, location->subdirectory);
		CoTaskMemFree (folder);
	}

	return path;
}

static BOOLEAN _app_product_endswith (
	_In_ LPCWSTR path,
	_In_ ULONG_PTR length,
	_In_ LPCWSTR suffix
)
{
	ULONG_PTR count = _r_str_getlength (suffix);

	return length >= count && CompareStringOrdinal (path + length - count, (INT)count, suffix, (INT)count, TRUE) == CSTR_EQUAL;
}

// Each search component occupies exactly one directory between the known root
// and the fixed suffix. Keep this check independent of directory enumeration.
static BOOLEAN _app_product_isdirectoryname (
	_In_ ULONG source,
	_In_ LPCWSTR name,
	_In_ ULONG_PTR length
)
{
	ULONG_PTR i = 0;

	if (source == SOURCE_TEMP)
	{
		// Path.GetRandomFileName() creates an eight-plus-three name.
		if (length != 12 || name[8] != L'.')
			return FALSE;

		for (i = 0; i < length; i++)
		{
			if (i != 8 && !(name[i] >= L'a' && name[i] <= L'z') && !(name[i] >= L'A' && name[i] <= L'Z') && !(name[i] >= L'0' && name[i] <= L'9'))
				return FALSE;
		}

		return TRUE;
	}

	if (source == SOURCE_VS)
	{
		if (length != 2 && length != 4)
			return FALSE;

		for (i = 0; i < length; i++)
		{
			if (name[i] < L'0' || name[i] > L'9')
				return FALSE;
		}

		return TRUE;
	}

	// MSVC toolsets and AgentBridge use a numeric three-part version.
	// Standalone and daemon releases are version-target, e.g.
	// 0.177.1-x86_64-pc-windows-msvc.
	for (ULONG part = 0; part < 3; part++)
	{
		if (i == length || name[i] < L'0' || name[i] > L'9')
			return FALSE;

		while (i < length && name[i] >= L'0' && name[i] <= L'9')
			i++;

		if ((source == SOURCE_MSVC || source == SOURCE_AGENTBRIDGE) && part == 2)
			return i == length;

		if (i == length || name[i++] != (part == 2 ? L'-' : L'.'))
			return FALSE;
	}

	return CompareStringOrdinal (name + i, (INT)(length - i), CODEX_X64, -1, TRUE) == CSTR_EQUAL ||
		CompareStringOrdinal (name + i, (INT)(length - i), CODEX_ARM64, -1, TRUE) == CSTR_EQUAL;
}

// The replacement must already have a verified Store grant. Only the four
// version numbers may change. Never generalize the directory or executable.
static BOOLEAN _app_product_packageversion (
	_Inout_ LPCWSTR *cursor,
	_Out_ PULONG64 version
)
{
	LPCWSTR name = *cursor;
	ULONG64 value = 0;

	for (ULONG part = 0; part < 4; part++)
	{
		ULONG number = 0;

		if (*name < L'0' || *name > L'9')
			return FALSE;

		while (*name >= L'0' && *name <= L'9')
		{
			number = number * 10 + (*name++ - L'0');

			if (number > USHRT_MAX)
				return FALSE;
		}

		if (*name++ != (part == 3 ? L'_' : L'.'))
			return FALSE;

		value = (value << 16) | number;
	}

	*cursor = name;
	*version = value;
	return TRUE;
}

BOOLEAN _app_product_previouspackage (
	_In_ PR_STRING path,
	_In_ PR_STRING current
)
{
	ULONG_PTR start;
	ULONG64 previous_version, current_version;
	LPCWSTR previous_name, current_name;

	start = _r_str_findstring2 (&current->sr, L"\\OpenAI.Codex_", TRUE);
	if (start == SIZE_MAX)
		return FALSE;

	start += RTL_NUMBER_OF (L"\\OpenAI.Codex_") - 1;

	if (_r_str_getlength2 (&path->sr) <= start ||
		CompareStringOrdinal (path->buffer, (INT)start, current->buffer, (INT)start, TRUE) != CSTR_EQUAL)
		return FALSE;

	previous_name = path->buffer + start;
	current_name = current->buffer + start;

	return _app_product_packageversion (&previous_name, &previous_version) &&
		_app_product_packageversion (&current_name, &current_version) && previous_version < current_version &&
		CompareStringOrdinal (previous_name, -1, current_name, -1, TRUE) == CSTR_EQUAL;
}

BOOLEAN _app_product_stalepackage (
	_In_ PR_STRING path,
	_In_opt_ PR_LIST candidates
)
{
	PR_STRING current;

	for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (product_files); i++)
	{
		if (product_files[i].sources != SOURCE_PACKAGE ||
			!_app_product_endswith (path->buffer, _r_str_getlength2 (&path->sr), product_files[i].suffix))
			continue;

		for (ULONG_PTR j = 0; candidates && j < _r_obj_getlistsize (candidates); j++)
		{
			current = _r_obj_getlistitem (candidates, j);

			if (_r_str_isequal (&path->sr, &current->sr, TRUE))
				return FALSE;
		}

		return TRUE;
	}

	return FALSE;
}

BOOLEAN _app_product_iscandidate (
	_In_ PR_STRING path
)
{
	const PRODUCT_FILE *file;
	ULONG_PTR length;

	if (_r_obj_isstringempty (path))
		return FALSE;

	length = _r_str_getlength2 (&path->sr);

	for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (product_files); i++)
	{
		file = &product_files[i];

		if (!_app_product_endswith (path->buffer, length, file->suffix))
			continue;

		// In particular, avoid offering product permissions for every setup.exe.
		if (file->sources == SOURCE_INSTALLER &&
			!_app_product_endswith (path->buffer, length - _r_str_getlength (file->suffix), L"\\Microsoft Visual Studio\\Installer"))
			continue;

		return TRUE;
	}

	return FALSE;
}

_Ret_maybenull_
static const PRODUCT_FILE *_app_product_match (
	_In_ PR_STRING path,
	_Out_ PBOOLEAN is_temporary
)
{
	const PRODUCT_LOCATION *location;
	const PRODUCT_FILE *file;
	PR_STRING root;
	ULONG_PTR length, end, start, count;
	BOOLEAN matches;

	*is_temporary = FALSE;

	if (_r_obj_isstringempty (path))
		return NULL;

	length = _r_str_getlength2 (&path->sr);

	for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (product_files); i++)
	{
		file = &product_files[i];

		if (!_app_product_endswith (path->buffer, length, file->suffix))
			continue;

		end = length - _r_str_getlength (file->suffix);

		if (file->sources == SOURCE_MSVC)
		{
			start = end;

			while (start && path->buffer[start - 1] != L'\\')
				start--;

			if (!start || !_app_product_isdirectoryname (SOURCE_MSVC, path->buffer + start, end - start) ||
				!_app_product_endswith (path->buffer, start - 1, VS_TOOLSETS))
				continue;

			end = start - 1 - _r_str_getlength (VS_TOOLSETS);
		}

		for (ULONG_PTR j = 0; j < RTL_NUMBER_OF (product_locations); j++)
		{
			location = &product_locations[j];

			if (!(file->sources & location->source) && !(file->sources == SOURCE_MSVC && location->source == SOURCE_VS))
				continue;

			root = _app_product_getroot (location);

			if (!root)
				continue;

			start = _r_str_getlength2 (&root->sr);
			matches = start <= end && _r_str_isstartswith (&path->sr, &root->sr, TRUE);
			_r_obj_dereference (root);

			if (!matches)
				continue;

			for (LPCWSTR const *variant = location->variants; *variant; variant++)
			{
				count = _r_str_getlength (*variant);

				if (count && !_app_product_endswith (path->buffer + start, end - start, *variant))
					continue;

				count = end - start - count;

				if (location->search)
				{
					if (count < 2 || path->buffer[start] != L'\\' ||
						!_app_product_isdirectoryname (location->source, path->buffer + start + 1, count - 1))
						continue;
				}
				else if (count)
				{
					continue;
				}

				*is_temporary = location->source == SOURCE_TEMP;
				return file;
			}
		}
	}

	return NULL;
}

ULONG _app_product_scope (
	_In_ PR_STRING path
)
{
	BOOLEAN is_temporary;

	return _app_product_scope_ex (path, &is_temporary);
}

ULONG _app_product_scope_ex (
	_In_ PR_STRING path,
	_Out_ PBOOLEAN is_temporary
)
{
	const PRODUCT_FILE *file;

	file = _app_product_match (path, is_temporary);

	return file ? file->component : 0;
}

// Reject aliases before probing deeper components. In particular, do not
// traverse a junction from a user-writable release or temporary directory.
static BOOLEAN _app_product_isplainpath (
	_In_ PR_STRING path,
	_In_ BOOLEAN is_directory
)
{
	WCHAR buffer[1024], drive[] = L"C:\\";
	ULONG_PTR length;
	ULONG attributes;

	length = _r_str_getlength2 (&path->sr);

	if (length < 4 || length >= RTL_NUMBER_OF (buffer) || path->buffer[1] != L':' || path->buffer[2] != L'\\')
		return FALSE;

	drive[0] = path->buffer[0];

	if (GetDriveTypeW (drive) != DRIVE_FIXED)
		return FALSE;

	memcpy (buffer, path->buffer, path->length);
	buffer[length] = UNICODE_NULL;

	for (ULONG_PTR i = 3; i <= length; i++)
	{
		if (i != length && (buffer[i] == L':' || buffer[i] == L'/' || !buffer[i]))
			return FALSE;

		if (i != length && buffer[i] != L'\\')
			continue;

		if (buffer[i - 1] == L'\\' || buffer[i - 1] == L'.' || buffer[i - 1] == L' ')
			return FALSE;

		buffer[i] = UNICODE_NULL;
		attributes = GetFileAttributesW (buffer);
		buffer[i] = L'\\';

		if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT))
			return FALSE;

		if (!!(attributes & FILE_ATTRIBUTE_DIRECTORY) != (i < length || is_directory))
			return FALSE;
	}

	return TRUE;
}

// Read the version from the verified file handle, without loading executable
// code or resolving a separate localized resource by path.
static BOOLEAN _app_product_checkversion (
	_In_ HANDLE hfile,
	_In_ const PRODUCT_FILE *file
)
{
	R_STORAGE version = {0};
	PVOID base = NULL;
	ULONG_PTR size = 0;
	PR_STRING product, original;
	LPCWSTR expected_name;
	HANDLE section;
	NTSTATUS status;
	LCID lcid;
	BOOLEAN matches = FALSE;

	status = NtCreateSection (&section, SECTION_QUERY | SECTION_MAP_READ, NULL, NULL, PAGE_READONLY,
		_r_sys_isosversiongreaterorequal (WINDOWS_8) ? SEC_IMAGE_NO_EXECUTE : SEC_IMAGE, hfile);

	if (!NT_SUCCESS (status))
		return FALSE;

	status = NtMapViewOfSection (section, NtCurrentProcess (), &base, 0, 0, NULL, &size, ViewUnmap, 0, PAGE_READONLY);
	NtClose (section);

	if (!NT_SUCCESS (status))
		return FALSE;

	status = _r_res_loadresource (&version, (HINSTANCE)base, RT_VERSION, MAKEINTRESOURCE (VS_VERSION_INFO), 0);

	if (NT_SUCCESS (status))
	{
		lcid = _r_res_querytranslation (version.buffer);
		original = _r_res_querystring (version.buffer, L"OriginalFilename", lcid);
		product = _r_res_querystring (version.buffer, L"ProductName", lcid);
		expected_name = file->original_name ? file->original_name : wcsrchr (file->suffix, L'\\') + 1;

		if (original && product && _r_str_compare (original->buffer, expected_name, TRUE) == 0)
		{
			if (file->component & PRODUCT_VS_MASK)
			{
				matches = _r_str_isequal2 (&product->sr, L"Visual Studio", TRUE) ||
					_r_str_isequal2 (&product->sr, L"Microsoft Visual Studio", TRUE) ||
					_r_str_isequal2 (&product->sr, L"Microsoft\u00AE Visual Studio\u00AE", TRUE);
			}
			else
			{
				matches = _r_str_isequal2 (&product->sr, L"Codex", TRUE);
			}
		}

		if (original)
			_r_obj_dereference (original);

		if (product)
			_r_obj_dereference (product);
	}
	else if (status == STATUS_RESOURCE_TYPE_NOT_FOUND || status == STATUS_RESOURCE_DATA_NOT_FOUND)
	{
		// Codex CLI, its launcher and helpers ship without version resources.
		// This exception applies only to the listed OpenAI binaries.
		matches = !file->original_name && (file->component & PRODUCT_CODEX_MASK);
	}

	NtUnmapViewOfSection (NtCurrentProcess (), base);

	return matches;
}

ULONG _app_product_identify (
	_In_ PR_STRING path,
	_Out_ PBOOLEAN is_temporary
)
{
	return _app_product_identify_ex (path, is_temporary, NULL);
}

ULONG _app_product_identify_ex (
	_In_ PR_STRING path,
	_Out_ PBOOLEAN is_temporary,
	_Out_opt_ PHANDLE verified_file
)
{
	GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
	WINTRUST_FILE_INFO info = {0};
	BY_HANDLE_FILE_INFORMATION attributes;
	WCHAR final_path[1024 + 4];
	const PRODUCT_FILE *file;
	PR_STRING signer = NULL;
	HANDLE hfile;
	ULONG component = 0, length;
	BOOLEAN temporary;

	*is_temporary = FALSE;

	if (verified_file)
		*verified_file = NULL;

	file = _app_product_match (path, &temporary);

	if (!file || !_app_product_isplainpath (path, FALSE))
		return 0;

	hfile = CreateFileW (path->buffer, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);

	if (hfile == INVALID_HANDLE_VALUE)
		return 0;

	if (!GetFileInformationByHandle (hfile, &attributes) ||
		(attributes.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
		goto CleanupExit;

	length = GetFinalPathNameByHandleW (hfile, final_path, RTL_NUMBER_OF (final_path), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);

	if (length <= 4 || length >= RTL_NUMBER_OF (final_path) || wcsncmp (final_path, L"\\\\?\\", 4) != 0 ||
		!_r_str_isequal2 (&path->sr, final_path + 4, TRUE))
		goto CleanupExit;

	info.cbStruct = sizeof (info);
	info.pcwszFilePath = path->buffer;
	info.hFile = hfile;

	if (_app_verifyfromfile (WTD_CHOICE_FILE, &info, &action, NULL, &signer) != ERROR_SUCCESS || !signer)
		goto CleanupExit;

	if (!_r_str_isequal2 (&signer->sr, (file->component & PRODUCT_VS_MASK) ? PRODUCT_SIGNER_VS : PRODUCT_SIGNER_CODEX, TRUE))
		goto CleanupExit;

	if (_app_product_checkversion (hfile, file))
	{
		component = file->component;
		*is_temporary = temporary;
	}

CleanupExit:

	if (signer)
		_r_obj_dereference (signer);

	if (component && verified_file)
		*verified_file = hfile;
	else
		CloseHandle (hfile);

	return component;
}

static VOID _app_product_enumerate (
	_Inout_ PR_LIST paths,
	_In_ ULONG mask,
	_In_ const PRODUCT_LOCATION *location,
	_In_ PR_STRING root
);

static VOID _app_product_collect (
	_Inout_ PR_LIST paths,
	_In_ ULONG mask,
	_In_ const PRODUCT_LOCATION *location,
	_In_ PR_STRING directory
)
{
	const PRODUCT_FILE *file;
	PR_STRING path;

	for (LPCWSTR const *variant = location->variants; *variant; variant++)
	{
		if (location->source == SOURCE_VS && (mask & PRODUCT_VS))
		{
			static const PRODUCT_LOCATION toolsets = {SOURCE_MSVC, NULL, NULL, L"\\*", default_variants};

			path = _r_obj_concatstrings (3, directory->buffer, *variant, VS_TOOLSETS);

			if (_app_product_isplainpath (path, TRUE))
				_app_product_enumerate (paths, mask, &toolsets, path);

			_r_obj_dereference (path);
		}

		for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (product_files); i++)
		{
			file = &product_files[i];

			if (!(file->component & mask) || !(file->sources & location->source))
				continue;

			path = _r_obj_concatstrings (3, directory->buffer, *variant, file->suffix);

			if (_app_product_isplainpath (path, FALSE))
				_r_obj_addlistitem (paths, path, NULL);
			else
				_r_obj_dereference (path);
		}
	}
}

static VOID _app_product_enumerate (
	_Inout_ PR_LIST paths,
	_In_ ULONG mask,
	_In_ const PRODUCT_LOCATION *location,
	_In_ PR_STRING root
)
{
	WIN32_FIND_DATAW data;
	PR_STRING pattern, directory;
	HANDLE search;
	FILETIME time;
	ULARGE_INTEGER now, created;
	ULONG inspected = 0, accepted = 0;

	pattern = _r_obj_concatstrings (2, root->buffer, location->search);
	search = FindFirstFileExW (pattern->buffer, FindExInfoBasic, &data, FindExSearchNameMatch, NULL, 0);
	_r_obj_dereference (pattern);

	if (search == INVALID_HANDLE_VALUE)
		return;

	GetSystemTimeAsFileTime (&time);
	now.LowPart = time.dwLowDateTime;
	now.HighPart = time.dwHighDateTime;

	do
	{
		if (++inspected > 512 || accepted >= 16)
			break;

		if (!(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
			continue;

		if (!_app_product_isdirectoryname (location->source, data.cFileName, _r_str_getlength (data.cFileName)))
			continue;

		if (location->source == SOURCE_TEMP)
		{
			// Only pre-discover fresh extractions. A live connection from an
			// older directory can still trigger normal identity verification.
			created.LowPart = data.ftCreationTime.dwLowDateTime;
			created.HighPart = data.ftCreationTime.dwHighDateTime;

			if (now.QuadPart < created.QuadPart || now.QuadPart - created.QuadPart > 120ULL * 10000000ULL)
				continue;
		}

		directory = _r_obj_concatstrings (3, root->buffer, L"\\", data.cFileName);
		_app_product_collect (paths, mask, location, directory);
		_r_obj_dereference (directory);
		accepted++;
	}
	while (FindNextFileW (search, &data));

	FindClose (search);
}

PR_LIST _app_product_discover (
	_In_ ULONG mask,
	_In_ BOOLEAN package_only
)
{
	const PRODUCT_LOCATION *location;
	PR_LIST paths;
	PR_STRING root;
	ULONG sources = 0;

	paths = _r_obj_createlist (16, &_r_obj_dereference);

	for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (product_files); i++)
	{
		if (product_files[i].component & mask)
			sources |= product_files[i].sources;
	}

	for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (product_locations); i++)
	{
		location = &product_locations[i];

		if (!(sources & location->source) || (package_only && location->source != SOURCE_PACKAGE))
			continue;

		root = _app_product_getroot (location);

		if (!root)
			continue;

		if (_app_product_isplainpath (root, TRUE))
		{
			if (location->search)
				_app_product_enumerate (paths, mask, location, root);
			else
				_app_product_collect (paths, mask, location, root);
		}

		_r_obj_dereference (root);
	}

	return paths;
}
