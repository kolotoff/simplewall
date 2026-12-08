// simplewall
// Copyright (c) 2016-2026 Henry++

#include "global.h"

BOOLEAN _app_package_isnotexists (
	_In_ PR_STRING package_sid
)
{
	ULONG app_hash;

	app_hash = _r_str_gethash (&package_sid->sr, TRUE);

	if (_app_isappfound (app_hash))
		return TRUE;

	// there we try to found new packages (HACK!!!)
	_app_package_getpackageslist (_r_app_gethwnd ());

	return _app_isappfound (app_hash);
}

VOID _app_package_parsepath (
	_Inout_ PR_STRING_PTR package_root_folder
)
{
	R_STRINGREF appx_names[] = {PR_STRINGREF_INIT (L"AppxManifest.xml"), PR_STRINGREF_INIT (L"VSAppxManifest.xml")}, separator_sr = PR_STRINGREF_INIT (L"\\");
	R_XML_LIBRARY xml_library = {0};
	PR_STRING manifest_path = NULL, path_string, result_path = NULL;
	R_STRINGREF executable_sr;
	BOOLEAN is_success = FALSE;
	HRESULT status;

	path_string = *package_root_folder;

	for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (appx_names); i++)
	{
		_r_obj_movereference ((PVOID_PTR)&manifest_path, _r_obj_concatstringrefs (3, &path_string->sr, &separator_sr, &appx_names[i]));

		if (_r_fs_isexists (&manifest_path->sr))
		{
			is_success = TRUE;
			break;
		}
	}

	if (!is_success)
		goto CleanupExit;

	status = _r_xml_initializelibrary (&xml_library, TRUE);

	if (FAILED (status))
		goto CleanupExit;

	status = _r_xml_parsefile (&xml_library, manifest_path->buffer);

	if (FAILED (status))
		goto CleanupExit;

	if (_r_xml_findchildbytagname (&xml_library, L"Applications"))
	{
		while (_r_xml_enumchilditemsbytagname (&xml_library, L"Application"))
		{
			if (FAILED (_r_xml_getattribute (&xml_library, L"Executable", &executable_sr)) || !executable_sr.length)
				continue;

			_r_obj_movereference ((PVOID_PTR)&result_path, _r_obj_concatstringrefs (3, &path_string->sr, &separator_sr, &executable_sr));

			if (_r_fs_isexists (&result_path->sr) && !_r_fs_isdirectory (&result_path->sr))
			{
				_r_obj_swapreference ((PVOID_PTR)package_root_folder, result_path);
				break;
			}
		}
	}

CleanupExit:

	if (manifest_path)
		_r_obj_dereference (manifest_path);

	if (result_path)
		_r_obj_dereference (result_path);

	_r_xml_destroylibrary (&xml_library);
}

VOID _app_package_getpackagebyname (
	_In_ HANDLE hroot,
	_In_ LPCWSTR path,
	_In_ PR_STRING key_name
)
{
	PR_STRING display_name = NULL, package_sid_string = NULL, real_path = NULL;
	PR_BYTE package_sid = NULL;
	PITEM_APP ptr_app;
	WCHAR buffer[0x100];
	HANDLE hsubkey = NULL;
	LONG64 timestamp;
	ULONG app_hash;
	NTSTATUS status;

	_r_str_printf (buffer, RTL_NUMBER_OF (buffer), L"%s\\%s", path, key_name->buffer);

	status = _r_reg_openkey (&hsubkey, hroot, buffer, 0, KEY_READ);

	if (!NT_SUCCESS (status))
	{
		_r_log (LOG_LEVEL_ERROR, NULL, TEXT (__FUNCTION__), buffer, status);

		goto CleanupExit;
	}

	status = _r_reg_querybinary (hsubkey, L"PackageSid", &package_sid);

	if (!NT_SUCCESS (status))
		goto CleanupExit;

	status = _r_str_fromsid (&package_sid_string, (PSID)(package_sid->buffer));

	if (!NT_SUCCESS (status))
		goto CleanupExit;

	// already exists (skip)
	app_hash = _r_str_gethash (&package_sid_string->sr, TRUE);

	if (_app_isappfound (app_hash))
		goto CleanupExit;

	// parse package information
	if (!_app_uwp_getpackageinfo (key_name, &display_name, &real_path))
		goto CleanupExit;

	if (real_path)
		_app_package_parsepath (&real_path);

	ptr_app = _app_addapplication (NULL, DATA_APP_UWP, package_sid_string, display_name, real_path);

	if (ptr_app)
	{
		status = _r_reg_queryinfo (hsubkey, NULL, &timestamp);

		if (NT_SUCCESS (status))
			_app_setappinfo (ptr_app, INFO_TIMESTAMP, &timestamp);

		_app_setappinfo (ptr_app, INFO_BYTES_DATA, _r_obj_reference (package_sid));

		_r_obj_dereference (ptr_app);
	}

CleanupExit:

	if (package_sid_string)
		_r_obj_dereference (package_sid_string);

	if (display_name)
		_r_obj_dereference (display_name);

	if (package_sid)
		_r_obj_dereference (package_sid);

	if (real_path)
		_r_obj_dereference (real_path);

	if (hsubkey)
		NtClose (hsubkey);
}

VOID _app_package_getpackagebysid (
	_In_ HANDLE hroot,
	_In_ LPCWSTR path,
	_In_ PR_STRING key_name
)
{
	PR_STRING display_name = NULL, moniker = NULL, real_path = NULL;
	PR_BYTE package_sid = NULL;
	PITEM_APP ptr_app;
	WCHAR buffer[0x100];
	HANDLE hsubkey = NULL;
	LONG64 timestamp = 0;
	ULONG app_hash;
	NTSTATUS status;

	// already exists (skip)
	app_hash = _r_str_gethash (&key_name->sr, TRUE);

	if (_app_isappfound (app_hash))
		return;

	_r_str_printf (buffer, RTL_NUMBER_OF (buffer), L"%s\\%s", path, key_name->buffer);

	status = _r_reg_openkey (&hsubkey, hroot, buffer, 0, KEY_READ);

	if (!NT_SUCCESS (status))
	{
		_r_log (LOG_LEVEL_ERROR, NULL, TEXT (__FUNCTION__), buffer, status);

		goto CleanupExit;
	}

	package_sid = _r_str_tosid (key_name);

	if (!package_sid)
		goto CleanupExit;

	// query package moniker
	status = _r_reg_querystring (hsubkey, L"Moniker", &moniker, NULL);

	if (!NT_SUCCESS (status))
		goto CleanupExit;

	// parse package information
	if (!_app_uwp_getpackageinfo (moniker, &display_name, &real_path))
		goto CleanupExit;

	if (real_path)
		_app_package_parsepath (&real_path);

	ptr_app = _app_addapplication (NULL, DATA_APP_UWP, key_name, display_name, real_path);

	if (ptr_app)
	{
		status = _r_reg_queryinfo (hsubkey, NULL, &timestamp);

		if (NT_SUCCESS (status))
			_app_setappinfo (ptr_app, INFO_TIMESTAMP, &timestamp);

		_app_setappinfo (ptr_app, INFO_BYTES_DATA, _r_obj_reference (package_sid));

		_r_obj_dereference (ptr_app);
	}

CleanupExit:

	if (display_name)
		_r_obj_dereference (display_name);

	if (package_sid)
		_r_obj_dereference (package_sid);

	if (real_path)
		_r_obj_dereference (real_path);

	if (moniker)
		_r_obj_dereference (moniker);

	if (hsubkey)
		NtClose (hsubkey);
}

VOID NTAPI _app_package_threadproc (
	_In_ PVOID arglist
)
{
	LPCWSTR paths[] = {
		L"System\\CurrentControlSet\\Services",
		L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages",
	};
	HANDLE roots[] = {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER};
	ENUM_TYPE_DATA types[] = {DATA_APP_SERVICE, DATA_APP_UWP};
	ENUM_TYPE_DATA type, watch_types[RTL_NUMBER_OF (types)];
	HANDLE events[RTL_NUMBER_OF (types)], keys[RTL_NUMBER_OF (types)];
	HWND hwnd = (HWND)arglist;
	ULONG count = 0, index;
	ULONG flags = REG_NOTIFY_CHANGE_NAME;
	BOOLEAN is_uwp_supported;
	NTSTATUS status;

	is_uwp_supported = _r_sys_isosversiongreaterorequal (WINDOWS_8);

	if (is_uwp_supported)
		flags |= REG_NOTIFY_THREAD_AGNOSTIC;

	for (ULONG i = 0; i < (is_uwp_supported ? RTL_NUMBER_OF (types) : 1); i++)
	{
		status = _r_reg_openkey (&keys[count], roots[i], paths[i], 0, KEY_NOTIFY);

		if (!NT_SUCCESS (status))
			continue;

		status = NtCreateEvent (&events[count], EVENT_MODIFY_STATE | SYNCHRONIZE, NULL, SynchronizationEvent, FALSE);

		if (!NT_SUCCESS (status))
		{
			NtClose (keys[count]);
			_r_log (LOG_LEVEL_ERROR, NULL, L"NtCreateEvent", paths[i], status);
			continue;
		}

		if (RegNotifyChangeKeyValue ((HKEY)keys[count], TRUE, flags, events[count], TRUE) != ERROR_SUCCESS)
		{
			NtClose (keys[count]);
			NtClose (events[count]);
			continue;
		}

		watch_types[count++] = types[i];
	}

	while (count)
	{
		status = _r_sys_waitformultipleobjects (count, events, INFINITE, FALSE);

		if (status < STATUS_WAIT_0 || status >= STATUS_WAIT_0 + (NTSTATUS)count)
			break;

		index = (ULONG)(status - STATUS_WAIT_0);
		type = watch_types[index];

		if (RegNotifyChangeKeyValue ((HKEY)keys[index], TRUE, flags, events[index], TRUE) != ERROR_SUCCESS)
		{
			NtClose (keys[index]);
			NtClose (events[index]);
			count -= 1;
			keys[index] = keys[count];
			events[index] = events[count];
			watch_types[index] = watch_types[count];
		}

		if (!PostMessageW (hwnd, WM_PACKAGE_CHANGED, (WPARAM)type, 0))
			break;
	}

	for (ULONG i = 0; i < count; i++)
	{
		NtClose (keys[i]);
		NtClose (events[i]);
	}
}

VOID _app_package_refresh (
	_In_ HWND hwnd,
	_In_ ENUM_TYPE_DATA type
)
{
	PITEM_APP ptr_app;
	PR_LIST apps;
	ULONG_PTR enum_key = 0;
	LONG64 current_time;
	INT listview_id;

	if (type == DATA_APP_SERVICE)
	{
		_app_package_getserviceslist (hwnd);
	}
	else if (type == DATA_APP_UWP)
	{
		_app_package_getpackageslist (hwnd);
	}
	else
	{
		return;
	}

	listview_id = _app_listview_getbytype (type);
	apps = _r_obj_createlist (0x10, &_r_obj_dereference);

	_r_queuedlock_acquireshared (&lock_apps);

	while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&ptr_app, NULL, &enum_key))
	{
		if (ptr_app->type == type)
			_r_obj_addlistitem (apps, _r_obj_reference (ptr_app), NULL);
	}

	_r_queuedlock_releaseshared (&lock_apps);

	_r_listview_deleteallitems (hwnd, listview_id);
	current_time = _r_unixtime_now ();

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (apps); i++)
	{
		ptr_app = (PITEM_APP)_r_obj_getlistitem (apps, i);
		_app_listview_addappitem (hwnd, ptr_app);

		if (ptr_app->timer)
			_app_timer_set (hwnd, ptr_app, ptr_app->timer - current_time);
	}

	_r_obj_dereference (apps);
}

VOID _app_package_getpackageslist (
	_In_opt_ HWND hwnd
)
{
	LPCWSTR reg_byname = L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\Repository\\Packages";
	LPCWSTR reg_bysid = L"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings";
	PR_STRING name;
	HANDLE hkey;
	ULONG index = 0;
	NTSTATUS status;

	// query packages by name
	status = _r_reg_openkey (&hkey, HKEY_CURRENT_USER, reg_byname, 0, KEY_READ);

	if (!NT_SUCCESS (status))
	{
		if (hwnd && status != STATUS_OBJECT_NAME_NOT_FOUND)
			_r_show_errormessage (hwnd, L"Could not query packages by name!", reg_byname, status, ET_NATIVE);
	}
	else
	{
		while (TRUE)
		{
			status = _r_reg_enumkey (hkey, index, &name, NULL);

			if (!NT_SUCCESS (status))
				break;

			_app_package_getpackagebyname (HKEY_CURRENT_USER, reg_byname, name);

			_r_obj_dereference (name);

			index += 1;
		}

		NtClose (hkey);
	}

	// query packages by sid
	status = _r_reg_openkey (&hkey, HKEY_CURRENT_USER, reg_bysid, 0, KEY_READ);

	if (!NT_SUCCESS (status))
	{
		if (hwnd && status != STATUS_OBJECT_NAME_NOT_FOUND)
			_r_show_errormessage (hwnd, L"Could not query packages by sid!", reg_bysid, status, ET_NATIVE);
	}
	else
	{
		index = 0;

		while (TRUE)
		{
			status = _r_reg_enumkey (hkey, index, &name, NULL);

			if (!NT_SUCCESS (status))
				break;

			_app_package_getpackagebysid (HKEY_CURRENT_USER, reg_bysid, name);

			_r_obj_dereference (name);

			index += 1;
		}

		NtClose (hkey);
	}
}

static VOID _app_package_addservice (
	_In_ HANDLE hservices_key,
	_In_ LPENUM_SERVICE_STATUS_PROCESS service,
	_In_ BOOLEAN is_collect_instances
)
{
	PR_STRING converted_path, name_string, service_name, service_path;
	PVOID service_sd = NULL;
	R_STRINGREF dummy_filename;
	PR_BYTE service_sid;
	EXPLICIT_ACCESS ea;
	PITEM_APP ptr_app;
	HANDLE hkey;
	LONG64 service_timestamp;
	ULONG sd_length, service_type;
	NTSTATUS status;

	if (_app_isappfound (_r_str_gethash2 (service->lpServiceName, TRUE)))
		return;

	status = _r_reg_openkey (&hkey, hservices_key, service->lpServiceName, 0, KEY_READ);

	if (!NT_SUCCESS (status))
		return;

	if (!is_collect_instances)
	{
		status = _r_reg_queryulong (hkey, L"Type", &service_type);

		if (!NT_SUCCESS (status) || (service_type & SERVICE_USERSERVICE_INSTANCE))
			goto CleanupExit;
	}

	status = _r_reg_querystring (hkey, L"ImagePath", &service_path, NULL);

	if (!NT_SUCCESS (status))
		goto CleanupExit;

	_r_path_parsecommandlinefuzzy (&service_path->sr, &dummy_filename, NULL, &converted_path);

	if (converted_path)
	{
		_r_obj_movereference ((PVOID_PTR)&service_path, converted_path);
	}
	else
	{
		_r_obj_movereference ((PVOID_PTR)&service_path, _r_path_dospathfromnt (&service_path->sr));
	}

	status = _r_sys_getservicesid (&service_sid, service->lpServiceName);

	if (NT_SUCCESS (status))
	{
		// WFP checks for FWP_ACTRL_MATCH_FILTER access in the self-relative descriptor.
		_app_setexplicitaccess (&ea, NO_INHERITANCE, GRANT_ACCESS, FWP_ACTRL_MATCH_FILTER, (PSID)(service_sid->buffer));
		status = BuildSecurityDescriptorW (NULL, NULL, 1, &ea, 0, NULL, NULL, &sd_length, &service_sd);

		if (status == ERROR_SUCCESS && service_sd)
		{
			service_name = _r_obj_createstring (service->lpServiceName);
			name_string = _r_obj_createstring (service->lpDisplayName);

			ptr_app = _app_addapplication (NULL, DATA_APP_SERVICE, service_name, name_string, service_path);

			if (ptr_app)
			{
				status = _r_reg_queryinfo (hkey, NULL, &service_timestamp);

				if (NT_SUCCESS (status))
					_app_setappinfo (ptr_app, INFO_TIMESTAMP, &service_timestamp);

				_app_setappinfo (ptr_app, INFO_BYTES_DATA, _r_obj_createbyte_ex ((LPCSTR)service_sd, sd_length));
				_r_obj_dereference (ptr_app);
			}

			_r_obj_dereference (service_name);
			_r_obj_dereference (name_string);
			LocalFree (service_sd);
		}

		_r_obj_dereference (service_sid);
	}

	if (service_path)
		_r_obj_dereference (service_path);

CleanupExit:

	NtClose (hkey);
}

VOID _app_package_getserviceslist (
	_In_opt_ HWND hwnd
)
{
	LPCWSTR services_path = L"SYSTEM\\CurrentControlSet\\Services";
	LPENUM_SERVICE_STATUS_PROCESS services;
	SC_HANDLE hsvcmgr;
	HANDLE hservices_key;
	ULONG buffer_size = 0x40000, resume_handle = 0, return_length, services_returned;
	ULONG service_type = SERVICE_WIN32_OWN_PROCESS | SERVICE_WIN32_SHARE_PROCESS;
	BOOLEAN is_collect_instances = TRUE;
	BOOL is_complete;
	NTSTATUS status;

	hsvcmgr = OpenSCManagerW (NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);

	if (!hsvcmgr)
	{
		if (hwnd)
		{
			_r_show_errormessage (hwnd, L"Could not open service manager!", NULL, NtLastError (), ET_WINDOWS);
		}
		else
		{
			_r_log (LOG_LEVEL_ERROR, NULL, L"OpenSCManagerW", NULL, NtLastError ());
		}

		return;
	}

	status = _r_reg_openkey (&hservices_key, HKEY_LOCAL_MACHINE, services_path, 0, KEY_ENUMERATE_SUB_KEYS);

	if (!NT_SUCCESS (status))
	{
		CloseServiceHandle (hsvcmgr);
		return;
	}

	// win10+
	if (_r_sys_isosversiongreaterorequal (WINDOWS_10))
	{
		service_type |= SERVICE_INTERACTIVE_PROCESS | SERVICE_USER_SERVICE;
		is_collect_instances = _r_config_getboolean (L"IsCollectUserServiceInstance", FALSE, NULL);

		if (is_collect_instances)
			service_type |= SERVICE_USERSERVICE_INSTANCE;
	}

	// The SCM returns at most 256 KiB per call.
	services = (LPENUM_SERVICE_STATUS_PROCESS)_r_mem_allocate (buffer_size);

	do
	{
		is_complete = EnumServicesStatusExW (hsvcmgr, SC_ENUM_PROCESS_INFO, service_type, SERVICE_STATE_ALL, (PBYTE)services,
			buffer_size, &return_length, &services_returned, &resume_handle, NULL);

		if (!is_complete && NtLastError () != ERROR_MORE_DATA)
			break;

		for (ULONG i = 0; i < services_returned; i++)
			_app_package_addservice (hservices_key, &services[i], is_collect_instances);
	}
	while (!is_complete && resume_handle);

	_r_mem_free (services);
	NtClose (hservices_key);
	CloseServiceHandle (hsvcmgr);
}
