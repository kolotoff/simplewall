// simplewall
// Copyright (c) 2016-2026 Henry++

#include "global.h"
#include <wctype.h>

static R_QUEUED_LOCK file_information_lock = PR_QUEUED_LOCK_INIT;

VOID NTAPI _app_dereferenceapp (
	_In_ PVOID entry
)
{
	PITEM_APP ptr_item = (PITEM_APP)entry;

	_app_timer_remove (ptr_item);

	if (ptr_item->display_name)
		_r_obj_dereference (ptr_item->display_name);

	if (ptr_item->original_path)
		_r_obj_dereference (ptr_item->original_path);

	if (ptr_item->notification)
		_r_obj_dereference (ptr_item->notification);

	if (ptr_item->short_name)
		_r_obj_dereference (ptr_item->short_name);

	if (ptr_item->real_path)
		_r_obj_dereference (ptr_item->real_path);

	if (ptr_item->comment)
		_r_obj_dereference (ptr_item->comment);

	if (ptr_item->hash)
		_r_obj_dereference (ptr_item->hash);

	if (ptr_item->bytes)
		_r_obj_dereference (ptr_item->bytes);

	if (ptr_item->guids)
		_r_obj_dereference (ptr_item->guids);
}

VOID NTAPI _app_dereferenceappinfo (
	_In_ PVOID entry
)
{
	PITEM_APP_INFO ptr_item = (PITEM_APP_INFO)entry;

	if (ptr_item->signature_info)
		_r_obj_dereference (ptr_item->signature_info);

	if (ptr_item->version_info)
		_r_obj_dereference (ptr_item->version_info);

	if (ptr_item->path)
		_r_obj_dereference (ptr_item->path);
}

VOID NTAPI _app_dereferenceruleconfig (
	_In_ PVOID entry
)
{
	PITEM_RULE_CONFIG ptr_item = (PITEM_RULE_CONFIG)entry;

	if (ptr_item->name)
		_r_obj_dereference (ptr_item->name);

	if (ptr_item->apps)
		_r_obj_dereference (ptr_item->apps);
}

VOID NTAPI _app_dereferencelog (
	_In_ PVOID entry
)
{
	PITEM_LOG ptr_item = (PITEM_LOG)entry;

	if (ptr_item->remote_host_str)
		_r_obj_dereference (ptr_item->remote_host_str);

	if (ptr_item->local_host_str)
		_r_obj_dereference (ptr_item->local_host_str);

	if (ptr_item->remote_addr_str)
		_r_obj_dereference (ptr_item->remote_addr_str);

	if (ptr_item->local_addr_str)
		_r_obj_dereference (ptr_item->local_addr_str);

	if (ptr_item->protocol_str)
		_r_obj_dereference (ptr_item->protocol_str);

	if (ptr_item->filter_name)
		_r_obj_dereference (ptr_item->filter_name);

	if (ptr_item->layer_name)

		_r_obj_dereference (ptr_item->layer_name);

	if (ptr_item->username)
		_r_obj_dereference (ptr_item->username);

	if (ptr_item->path)
		_r_obj_dereference (ptr_item->path);
}

VOID NTAPI _app_dereferencenetwork (
	_In_ PVOID entry
)
{
	PITEM_NETWORK ptr_item = (PITEM_NETWORK)entry;

	if (ptr_item->remote_host_str)
		_r_obj_dereference (ptr_item->remote_host_str);

	if (ptr_item->local_host_str)
		_r_obj_dereference (ptr_item->local_host_str);

	if (ptr_item->remote_addr_str)
		_r_obj_dereference (ptr_item->remote_addr_str);

	if (ptr_item->local_addr_str)
		_r_obj_dereference (ptr_item->local_addr_str);

	if (ptr_item->protocol_str)
		_r_obj_dereference (ptr_item->protocol_str);

	if (ptr_item->path)
		_r_obj_dereference (ptr_item->path);
}

VOID NTAPI _app_dereferencerule (
	_In_ PVOID entry
)
{
	PITEM_RULE ptr_item = (PITEM_RULE)entry;

	if (ptr_item->protocol_str)
		_r_obj_dereference (ptr_item->protocol_str);

	if (ptr_item->rule_remote)
		_r_obj_dereference (ptr_item->rule_remote);

	if (ptr_item->rule_local)
		_r_obj_dereference (ptr_item->rule_local);

	if (ptr_item->guids)
		_r_obj_dereference (ptr_item->guids);

	if (ptr_item->apps)
		_r_obj_dereference (ptr_item->apps);

	if (ptr_item->name)
		_r_obj_dereference (ptr_item->name);
}

VOID _app_addcachetable (
	_Inout_ PR_HASHTABLE hashtable,
	_In_ ULONG hash_code,
	_In_ PR_QUEUED_LOCK spin_lock,
	_In_opt_ PVOID string
)
{
	BOOLEAN is_exceed;

	// check overflow and do nothing
	_r_queuedlock_acquireshared (spin_lock);
	is_exceed = (_r_obj_gethashtablesize (hashtable) >= MAP_CACHE_MAX);
	_r_queuedlock_releaseshared (spin_lock);

	if (is_exceed)
		return;

	_r_queuedlock_acquireexclusive (spin_lock);
	_r_obj_addhashtablepointer (hashtable, hash_code, string);
	_r_queuedlock_releaseexclusive (spin_lock);
}

BOOLEAN _app_checkipisnotlocal (
	_In_ ADDRESS_FAMILY af,
	_In_ LPCVOID address
)
{
	PIN6_ADDR p6addr;
	PIN_ADDR p4addr;

	switch (af)
	{
		case AF_INET:
		{
			p4addr = (const PIN_ADDR)address;

			if (IN4_IS_ADDR_UNSPECIFIED (p4addr) || IN4_IS_ADDR_LOOPBACK (p4addr) || IN4_IS_ADDR_RFC1918 (p4addr))
				return FALSE;

			return TRUE;
		}

		case AF_INET6:
		{
			p6addr = (const PIN6_ADDR)address;

			if (IN6_IS_ADDR_UNSPECIFIED (p6addr) || IN6_IS_ADDR_LOOPBACK (p6addr) || IN6_IS_ADDR_LINKLOCAL (p6addr) || IN6_IS_ADDR_SITELOCAL (p6addr) || IN6_IS_ADDR_ULA (p6addr))
				return FALSE;

			return TRUE;
		}

		default:
		{
			return FALSE; // unknown address family
		}
	}
}

BOOLEAN _app_getcachetable (
	_Inout_ PR_HASHTABLE cache_table,
	_In_ ULONG hash_code,
	_In_ PR_QUEUED_LOCK spin_lock,
	_Out_ PR_STRING_PTR string
)
{
	PR_OBJECT_POINTER object_ptr;

	_r_queuedlock_acquireshared (spin_lock);
	object_ptr = (PR_OBJECT_POINTER)_r_obj_findhashtable (cache_table, hash_code);
	_r_queuedlock_releaseshared (spin_lock);

	if (object_ptr && object_ptr->object_body)
	{
		*string = _r_obj_reference (object_ptr->object_body);

		return TRUE;
	}

	*string = NULL;

	return FALSE;
}

PR_STRING _app_formatarpa (
	_In_ ADDRESS_FAMILY af,
	_In_ LPCVOID address
)
{
	R_STRINGBUILDER formatted_address;
	PIN6_ADDR p6addr;
	PIN_ADDR p4addr;

	_r_obj_initializestringbuilder (&formatted_address, 0);

	switch (af)
	{
		case AF_INET:
		{
			p4addr = (const PIN_ADDR)address;

			_r_obj_appendstringbuilderformat (&formatted_address, L"%hhu.%hhu.%hhu.%hhu.%s", p4addr->s_impno, p4addr->s_lh, p4addr->s_host, p4addr->s_net, DNS_IP4_REVERSE_DOMAIN_STRING);

			break;
		}

		case AF_INET6:
		{
			p6addr = (const PIN6_ADDR)address;

			for (LONG i = sizeof (IN6_ADDR) - 1; i >= 0; i--)
			{
				_r_obj_appendstringbuilderformat (&formatted_address, L"%hhx.%hhx.", p6addr->s6_addr[i] & 0xF, (p6addr->s6_addr[i] >> 4) & 0xF);
			}

			_r_obj_appendstringbuilder (&formatted_address, DNS_IP6_REVERSE_DOMAIN_STRING);

			break;
		}

		default:
		{
			_r_obj_appendstringbuilderformat (&formatted_address, L"<unknown address family %d>", af);
			break;
		}
	}

	return _r_obj_finalstringbuilder (&formatted_address);
}

_Ret_maybenull_
PR_STRING _app_formataddress (
	_In_ ADDRESS_FAMILY af,
	_In_ UINT8 proto,
	_In_ LPCVOID address,
	_In_opt_ UINT16 port,
	_In_ ULONG flags
)
{
	WCHAR addr_str[DNS_MAX_NAME_BUFFER_LENGTH];
	R_STRINGBUILDER formatted_address;
	LPCWSTR string;
	NTSTATUS status;

	_r_obj_initializestringbuilder (&formatted_address, 0);

	if (flags & FMTADDR_USE_PROTOCOL)
	{
		string = _app_db_getprotoname (proto, af, NULL);

		if (string)
		{
			_r_obj_appendstringbuilder (&formatted_address, string);
			_r_obj_appendstringbuilder (&formatted_address, L"://");
		}
	}

	status = _app_formatip (addr_str, RTL_NUMBER_OF (addr_str), af, address, !!(flags & FMTADDR_AS_RULE));

	if (NT_SUCCESS (status))
	{
		if (af == AF_INET6 && port)
		{
			_r_obj_appendstringbuilderformat (&formatted_address, L"[%s]", addr_str);
		}
		else
		{
			_r_obj_appendstringbuilder (&formatted_address, addr_str);
		}
	}

	if (port && !(flags & FMTADDR_USE_PROTOCOL))
	{
		_r_obj_appendstringbuilderformat (&formatted_address, NT_SUCCESS (status) ? L":%" TEXT (PRIu16) : L"%" TEXT (PRIu16), port);

		status = STATUS_SUCCESS;
	}

	if (NT_SUCCESS (status))
		return _r_obj_finalstringbuilder (&formatted_address);

	_r_obj_deletestringbuilder (&formatted_address);

	return NULL;
}

PR_STRING _app_formataddress_interlocked (
	_In_ volatile PVOID_PTR string,
	_In_ ADDRESS_FAMILY af,
	_In_ LPCVOID address
)
{
	PR_STRING current_string, new_string;

	current_string = (PR_STRING)_InterlockedCompareExchangePointer (string, NULL, NULL);

	if (current_string)
		return current_string;

	new_string = _app_formataddress (af, 0, address, 0, 0);

	current_string = (PR_STRING)_InterlockedCompareExchangePointer (string, new_string, NULL);

	if (!current_string)
	{
		current_string = new_string;
	}
	else
	{
		if (new_string)
			_r_obj_dereference (new_string);
	}

	return current_string;
}

_Success_ (NT_SUCCESS (return))
NTSTATUS _app_formatip (
	_Out_writes_to_ (buffer_length, buffer_length) LPWSTR buffer,
	_In_ ULONG buffer_length,
	_In_ ADDRESS_FAMILY af,
	_In_ LPCVOID address,
	_In_ BOOLEAN is_checkempty
)
{
	PIN6_ADDR p6addr;
	PIN_ADDR p4addr;

	RtlZeroMemory (buffer, buffer_length * sizeof (WCHAR));

	switch (af)
	{
		case AF_INET:
		{
			p4addr = (const PIN_ADDR)address;

			if (is_checkempty)
			{
				if (IN4_IS_ADDR_UNSPECIFIED (p4addr))
					return STATUS_INVALID_ADDRESS_COMPONENT;
			}

			return RtlIpv4AddressToStringExW (p4addr, 0, buffer, &buffer_length);
		}

		case AF_INET6:
		{
			p6addr = (const PIN6_ADDR)address;

			if (is_checkempty)
			{
				if (IN6_IS_ADDR_UNSPECIFIED (p6addr))
					return STATUS_INVALID_ADDRESS_COMPONENT;
			}

			return RtlIpv6AddressToStringExW (p6addr, 0, 0, buffer, &buffer_length);
		}

		default:
		{
			return STATUS_INVALID_PARAMETER; // unknown address family
		}
	}
}

PR_STRING _app_formatport (
	_In_ UINT16 port,
	_In_ UINT8 proto
)
{
	LPCWSTR service_string;

	service_string = _app_db_getservicename (port, proto);

	if (service_string)
		return _r_format_string (L"%" TEXT (PRIu16) L" (%s)", port, service_string);

	return _r_format_string (L"%" TEXT (PRIu16), port);
}

_Ret_maybenull_
PITEM_APP_INFO _app_getappinfobyhash2 (
	_In_ ULONG app_hash
)
{
	PITEM_APP_INFO ptr_app_info;

	_r_queuedlock_acquireshared (&lock_cache_information);
	ptr_app_info = (PITEM_APP_INFO)_r_obj_findhashtablepointer (cache_information, app_hash);
	_r_queuedlock_releaseshared (&lock_cache_information);

	return ptr_app_info;
}

_Success_ (return)
BOOLEAN _app_getappinfoparam2 (
	_In_ ULONG app_hash,
	_In_opt_ INT listview_id,
	_In_ ENUM_INFO_DATA2 info_data,
	_Out_writes_bytes_all_ (length) PVOID buffer,
	_In_ ULONG_PTR length
)
{
	PITEM_APP_INFO ptr_app_info;

	ptr_app_info = _app_getappinfobyhash2 (app_hash);

	switch (info_data)
	{
		case INFO_ICON_ID:
		{
			LONG icon_id = 0;

			if (length != sizeof (LONG))
			{
				if (ptr_app_info)
					_r_obj_dereference (ptr_app_info);

				return FALSE;
			}

			if (ptr_app_info && !_r_config_getboolean (L"IsIconsHidden", FALSE, NULL))
				icon_id = ptr_app_info->icon_id;

			if (!icon_id)
				icon_id = _app_icons_getdefaultapp_id ((listview_id == IDC_APPS_UWP) ? DATA_APP_UWP : DATA_APP_REGULAR);

			if (icon_id)
			{
				RtlCopyMemory (buffer, &icon_id, length);

				if (ptr_app_info)
					_r_obj_dereference (ptr_app_info);

				return TRUE;
			}

			break;
		}

		case INFO_SIGNATURE_STRING:
		case INFO_VERSION_STRING:
		{
			PR_STRING string = NULL;

			if (ptr_app_info && length == sizeof (PR_STRING))
			{
				_r_queuedlock_acquireshared (&file_information_lock);
				string = _r_obj_referencesafe (info_data == INFO_SIGNATURE_STRING ? ptr_app_info->signature_info : ptr_app_info->version_info);
				_r_queuedlock_releaseshared (&file_information_lock);
			}

			if (string)
			{
				if (!_r_obj_isstringempty2 (string))
				{
					RtlCopyMemory (buffer, &string, length);
					_r_obj_dereference (ptr_app_info);
					return TRUE;
				}

				_r_obj_dereference (string);
			}

			break;
		}
	}

	if (ptr_app_info)
		_r_obj_dereference (ptr_app_info);

	return FALSE;
}

BOOLEAN _app_isappsigned (
	_In_ ULONG app_hash
)
{
	PR_STRING string = NULL;
	BOOLEAN is_signed = FALSE;

	if (_app_getappinfoparam2 (app_hash, 0, INFO_SIGNATURE_STRING, &string, sizeof (PR_STRING)))
	{
		is_signed = !_r_obj_isstringempty2 (string);

		_r_obj_dereference (string);
	}

	return is_signed;
}

BOOLEAN _app_isappvalidbinary (
	_In_opt_ PR_STRING path
)
{
	if (!path)
		return FALSE;

	if (!_app_isappvalidpath (path))
		return FALSE;

	return _r_str_isendsswith2 (&path->sr, L".exe", TRUE);
}

BOOLEAN _app_isappvalidpath (
	_In_opt_ PR_STRING path
)
{
	if (_r_obj_isstringempty (path))
		return FALSE;

	if (path->length <= (4 * sizeof (WCHAR)))
		return FALSE;

	if (path->buffer[1] != L':' || path->buffer[2] != L'\\')
		return FALSE;

	return TRUE;
}

_Ret_maybenull_
PR_STRING _app_getappdisplayname (
	_In_ PITEM_APP ptr_app,
	_In_ BOOLEAN is_shortened
)
{
	PR_STRING path;

	if (ptr_app->app_hash == config.ntoskrnl_hash)
	{
		if (!_r_obj_isstringempty (ptr_app->original_path))
			return _r_obj_reference (ptr_app->original_path);
	}

	switch (ptr_app->type)
	{
		case DATA_APP_SERVICE:
		{
			if (!_r_obj_isstringempty (ptr_app->original_path))
				return _r_obj_reference (ptr_app->original_path);

			break;
		}

		case DATA_APP_UWP:
		{
			if (!_r_obj_isstringempty (ptr_app->display_name))
				return _r_obj_reference (ptr_app->display_name);

			if (_app_getappinfo (ptr_app, INFO_PATH, &path, sizeof (path)))
				return path;

			if (!_r_obj_isstringempty (ptr_app->original_path))
				return _r_obj_reference (ptr_app->original_path);

			break;
		}

		default:
		{
			break;
		}
	}

	if ((is_shortened || _r_config_getboolean (L"ShowFilenames", TRUE, NULL)) && !_r_obj_isstringempty (ptr_app->short_name))
		return _r_obj_reference (ptr_app->short_name);

	if (_app_getappinfo (ptr_app, INFO_PATH, &path, sizeof (path)))
		return path;

	return NULL;
}

_Ret_maybenull_
PR_STRING _app_getapppath (
	_In_ PITEM_APP ptr_app
)
{
	PR_STRING path = NULL, string;

	if (!_app_getappinfo (ptr_app, INFO_PATH, &path, sizeof (path)))
	{
		if (ptr_app->original_path)
			path = _r_obj_reference (ptr_app->original_path);
		else if (ptr_app->type == DATA_APP_SERVICE || ptr_app->type == DATA_APP_UWP)
			path = _r_obj_referencesafe (ptr_app->display_name);
	}

	if (path && _r_config_getboolean (L"IsShortPath", TRUE, NULL))
	{
		string = _r_str_environmentunexpandstring (&path->sr);

		_r_obj_movereference ((PVOID_PTR)&path, _r_path_compact (&string->sr, 0x40));

		_r_obj_dereference (string);
	}

	return path;
}

VOID _app_getfileicon (
	_Inout_ PITEM_APP_INFO ptr_app_info
)
{
	LONG icon_id = 0;

	if (!_app_isappvalidbinary (ptr_app_info->path))
	{
		_app_icons_loadfromfile (NULL, ptr_app_info->type, &icon_id, NULL, TRUE);
	}
	else
	{
		_app_icons_loadfromfile (ptr_app_info->path, ptr_app_info->type, &icon_id, NULL, TRUE);
	}

	ptr_app_info->icon_id = icon_id;
}

_Success_ (return)
BOOLEAN _app_calculatefilehash (
	_In_ HANDLE hfile,
	_In_opt_ LPCWSTR algorithm_id,
	_Out_ PVOID_PTR out_file_hash,
	_Out_ PULONG out_file_hash_length,
	_Out_ HCATADMIN_PTR out_hcat_admin
)
{
	static R_INITONCE init_once = PR_INITONCE_INIT;
	static CCAHFFH2 _CryptCATAdminCalcHashFromFileHandle2 = NULL;
	static CCAAC2 _CryptCATAdminAcquireContext2 = NULL;

	GUID DriverActionVerify = DRIVER_ACTION_VERIFY;
	HCATADMIN hcat_admin;
	HINSTANCE hwintrust;
	PBYTE file_hash;
	ULONG file_hash_length = 0;
	BOOLEAN is_version2;
	BOOL is_success;
	NTSTATUS status;

	if (_r_initonce_begin (&init_once))
	{
		status = _r_sys_loadlibrary2 (&hwintrust, L"wintrust.dll", 0);

		if (NT_SUCCESS (status))
		{
			_CryptCATAdminCalcHashFromFileHandle2 = (CCAHFFH2)_r_sys_getprocaddress (hwintrust, "CryptCATAdminCalcHashFromFileHandle2", 0);
			_CryptCATAdminAcquireContext2 = (CCAAC2)_r_sys_getprocaddress (hwintrust, "CryptCATAdminAcquireContext2", 0);

			//_r_sys_freelibrary (hwintrust);
		}

		_r_initonce_end (&init_once);
	}

	// init as null
	*out_file_hash_length = 0;
	*out_hcat_admin = NULL;
	*out_file_hash = NULL;

	is_version2 = _CryptCATAdminAcquireContext2 && _CryptCATAdminCalcHashFromFileHandle2;

	if (is_version2)
	{
		if (!_CryptCATAdminAcquireContext2 (&hcat_admin, &DriverActionVerify, algorithm_id, NULL, 0))
			return FALSE;

		is_success = _CryptCATAdminCalcHashFromFileHandle2 (hcat_admin, hfile, &file_hash_length, NULL, 0);
	}
	else
	{
		if (algorithm_id && _r_str_compare (algorithm_id, BCRYPT_SHA1_ALGORITHM, TRUE) != 0)
			return FALSE;

		if (!CryptCATAdminAcquireContext (&hcat_admin, &DriverActionVerify, 0))
			return FALSE;

		is_success = CryptCATAdminCalcHashFromFileHandle (hfile, &file_hash_length, NULL, 0);
	}

	if (!file_hash_length || (!is_success && NtLastError () != ERROR_INSUFFICIENT_BUFFER))
	{
		CryptCATAdminReleaseContext (hcat_admin, 0);
		return FALSE;
	}

	file_hash = (PBYTE)_r_mem_allocate (file_hash_length);

	if (is_version2)
		is_success = _CryptCATAdminCalcHashFromFileHandle2 (hcat_admin, hfile, &file_hash_length, file_hash, 0);
	else
		is_success = CryptCATAdminCalcHashFromFileHandle (hfile, &file_hash_length, file_hash, 0);

	if (!is_success)
	{
		CryptCATAdminReleaseContext (hcat_admin, 0);
		_r_mem_free (file_hash);
		return FALSE;
	}

	*out_file_hash_length = file_hash_length;
	*out_hcat_admin = hcat_admin;
	*out_file_hash = file_hash;

	return TRUE;
}

_Ret_maybenull_
PR_STRING _app_verifygetstring (
	_In_ HANDLE state_data
)
{
	PCRYPT_PROVIDER_SGNR prov_signer;
	PCRYPT_PROVIDER_DATA prov_data;
	PCRYPT_PROVIDER_CERT prov_cert;
	PR_STRING string;
	ULONG idx = 0, length;

	prov_data = WTHelperProvDataFromStateData (state_data);

	if (prov_data)
	{
		while (TRUE)
		{
			prov_signer = WTHelperGetProvSignerFromChain (prov_data, idx, FALSE, 0);

			if (!prov_signer)
				break;

			prov_cert = WTHelperGetProvCertFromChain (prov_signer, idx);

			if (!prov_cert)
				break;

			length = CertGetNameStringW (prov_cert->pCert, CERT_NAME_ATTR_TYPE, 0, szOID_COMMON_NAME, NULL, 0) - 1;

			if (length > 1)
			{
				string = _r_obj_createstring_ex (NULL, length * sizeof (WCHAR));

				CertGetNameStringW (prov_cert->pCert, CERT_NAME_ATTR_TYPE, 0, szOID_COMMON_NAME, string->buffer, length + 1);

				_r_str_trimtonullterminator (&string->sr);

				return string;
			}

			idx += 1;
		}
	}

	return NULL;
}

LONG _app_verifyfromfile (
	_In_ ULONG union_choice,
	_In_ PVOID union_data,
	_In_ LPGUID action_id,
	_In_opt_ PVOID policy_callback,
	_Out_ PR_STRING_PTR signature_string
)
{
	WINTRUST_DATA trust_data = {0};
	LONG status;

	trust_data.cbStruct = sizeof (WINTRUST_DATA);
	trust_data.dwUIChoice = WTD_UI_NONE;
	trust_data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
	trust_data.pPolicyCallbackData = policy_callback;
	trust_data.dwUnionChoice = union_choice;
	trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
	trust_data.dwProvFlags = WTD_SAFER_FLAG | WTD_DISABLE_MD2_MD4;

	if (union_choice == WTD_CHOICE_FILE)
	{
		trust_data.pFile = (PWINTRUST_FILE_INFO)union_data;
	}
	else if (union_choice == WTD_CHOICE_CATALOG)
	{
		trust_data.pCatalog = (PWINTRUST_CATALOG_INFO)union_data;
	}
	else
	{
		*signature_string = NULL;

		return STATUS_INVALID_PARAMETER;
	}

	if (_r_config_getboolean (L"IsOCSPEnabled", FALSE, NULL))
	{
		trust_data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
		trust_data.dwProvFlags = WTD_SAFER_FLAG;
	}
	else
	{
		trust_data.fdwRevocationChecks = WTD_REVOKE_NONE;
		trust_data.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;
	}

	trust_data.dwStateAction = WTD_STATEACTION_VERIFY;
	status = WinVerifyTrust (INVALID_HANDLE_VALUE, action_id, &trust_data);

	*signature_string = (status == ERROR_SUCCESS && trust_data.hWVTStateData) ? _app_verifygetstring (trust_data.hWVTStateData) : NULL;

	// close state data
	trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
	WinVerifyTrust (INVALID_HANDLE_VALUE, action_id, &trust_data);

	return status;
}

NTSTATUS _app_verifyfilefromcatalog (
	_In_ HANDLE hfile,
	_In_ LPCWSTR path,
	_In_opt_ LPCWSTR algorithm_id,
	_Out_ PR_STRING_PTR signature_string
)
{
	GUID DriverActionVerify = DRIVER_ACTION_VERIFY;
	WINTRUST_CATALOG_INFO catalog_info = {0};
	DRIVER_VER_INFO ver_info = {0};
	CATALOG_INFO ci = {0};
	PR_STRING file_hash_tag, string = NULL;
	HCATADMIN hcat_admin;
	HCATINFO hcat_info;
	PVOID file_hash;
	LONG64 file_size;
	ULONG file_hash_length;
	NTSTATUS status;

	*signature_string = NULL;
	status = _r_fs_getsize (NULL, hfile, &file_size);

	if (!NT_SUCCESS (status))
	{
		*signature_string = NULL;

		return status;
	}

	if (!file_size || file_size > _r_calc_megabytes2bytes64 (32))
	{
		*signature_string = NULL;

		return STATUS_FILE_TOO_LARGE;
	}

	if (_app_calculatefilehash (hfile, algorithm_id, &file_hash, &file_hash_length, &hcat_admin))
	{
		status = TRUST_E_NOSIGNATURE;
		hcat_info = CryptCATAdminEnumCatalogFromHash (hcat_admin, (PBYTE)file_hash, file_hash_length, 0, NULL);

		if (hcat_info)
		{
			file_hash_tag = _r_str_fromhex ((PUCHAR)file_hash, file_hash_length, TRUE);

			if (CryptCATCatalogInfoFromContext (hcat_info, &ci, 0))
			{
				// disable OS version checking by passing in a DRIVER_VER_INFO structure
				ver_info.cbStruct = sizeof (DRIVER_VER_INFO);

				catalog_info.cbStruct = sizeof (WINTRUST_CATALOG_INFO);
				catalog_info.pcwszCatalogFilePath = ci.wszCatalogFile;
				catalog_info.pcwszMemberFilePath = path;
				catalog_info.hMemberFile = hfile;
				catalog_info.pcwszMemberTag = file_hash_tag->buffer;
				catalog_info.pbCalculatedFileHash = (PBYTE)file_hash;
				catalog_info.cbCalculatedFileHash = file_hash_length;
				catalog_info.hCatAdmin = hcat_admin;

				status = _app_verifyfromfile (WTD_CHOICE_CATALOG, &catalog_info, &DriverActionVerify, &ver_info, &string);

				if (ver_info.pcSignerCertContext)
					CertFreeCertificateContext (ver_info.pcSignerCertContext);
			}

			CryptCATAdminReleaseCatalogContext (hcat_admin, hcat_info, 0);

			_r_obj_dereference (file_hash_tag);
		}

		*signature_string = string;

		CryptCATAdminReleaseContext (hcat_admin, 0);

		_r_mem_free (file_hash);
	}
	else
	{
		return TRUST_E_SUBJECT_FORM_UNKNOWN;
	}

	return status;
}

_Ret_maybenull_
PR_STRING _app_getfilesignatureinfo (
	_Inout_ PITEM_APP_INFO ptr_app_info,
	_In_ HANDLE hfile
)
{
	GUID WinTrustActionGenericVerifyV2 = WINTRUST_ACTION_GENERIC_VERIFY_V2;
	WINTRUST_FILE_INFO file_info = {0};
	PR_STRING string = NULL;
	LONG status;

	file_info.cbStruct = sizeof (WINTRUST_FILE_INFO);
	file_info.pcwszFilePath = ptr_app_info->path->buffer;
	file_info.hFile = hfile;

	status = _app_verifyfromfile (WTD_CHOICE_FILE, &file_info, &WinTrustActionGenericVerifyV2, NULL, &string);

	if (status == TRUST_E_NOSIGNATURE)
	{
		if (_r_sys_isosversiongreaterorequal (WINDOWS_8))
			status = _app_verifyfilefromcatalog (hfile, ptr_app_info->path->buffer, BCRYPT_SHA256_ALGORITHM, &string);

		if (status == TRUST_E_NOSIGNATURE || status == TRUST_E_SUBJECT_FORM_UNKNOWN)
			_app_verifyfilefromcatalog (hfile, ptr_app_info->path->buffer, BCRYPT_SHA1_ALGORITHM, &string);
	}

	_r_queuedlock_acquireexclusive (&file_information_lock);
	_r_obj_movereference ((PVOID_PTR)&ptr_app_info->signature_info, _r_obj_referencesafe (string));
	_r_queuedlock_releaseexclusive (&file_information_lock);

	return string;
}

VOID _app_getfileversioninfo (
	_Inout_ PITEM_APP_INFO ptr_app_info
)
{
	VS_FIXEDFILEINFO *ver_info = NULL;
	PR_STRING version_string = NULL;
	R_STORAGE ver_block = {0};
	R_STRINGBUILDER sb;
	HINSTANCE hlibrary = NULL;
	PR_STRING string;
	LCID lcid;
	NTSTATUS status;

	status = _r_sys_loadlibraryasresource (&hlibrary, &ptr_app_info->path->sr);

	if (!NT_SUCCESS (status))
		goto CleanupExit;

	status = _r_res_loadresource (&ver_block, hlibrary, RT_VERSION, MAKEINTRESOURCE (VS_VERSION_INFO), 0);

	if (!NT_SUCCESS (status))
		goto CleanupExit;

	_r_obj_initializestringbuilder (&sb, 0);

	lcid = _r_res_querytranslation (ver_block.buffer);

	// get file description
	string = _r_res_querystring (ver_block.buffer, L"FileDescription", lcid);

	if (string)
	{
		_r_obj_appendstringbuilder (&sb, SZ_TAB);
		_r_obj_appendstringbuilder2 (&sb, &string->sr);

		_r_obj_dereference (string);
	}

	// get file version
	if (_r_res_queryversion ((PVOID_PTR)&ver_info, ver_block.buffer))
	{
		_r_obj_appendstringbuilder (&sb, _r_obj_isstringempty2 (sb.string) ? SZ_TAB : L" ");
		_r_obj_appendstringbuilderformat (&sb, L"%d.%d", HIWORD (ver_info->dwFileVersionMS), LOWORD (ver_info->dwFileVersionMS));

		if (HIWORD (ver_info->dwFileVersionLS) || LOWORD (ver_info->dwFileVersionLS))
		{
			_r_obj_appendstringbuilderformat (&sb, L".%d", HIWORD (ver_info->dwFileVersionLS));

			if (LOWORD (ver_info->dwFileVersionLS))
				_r_obj_appendstringbuilderformat (&sb, L".%d", LOWORD (ver_info->dwFileVersionLS));
		}
	}

	if (!_r_obj_isstringempty2 (sb.string))
		_r_obj_appendstringbuilder (&sb, SZ_CRLF);

	// get file company
	string = _r_res_querystring (ver_block.buffer, L"CompanyName", lcid);

	if (string)
	{
		_r_obj_appendstringbuilder (&sb, SZ_TAB);
		_r_obj_appendstringbuilder2 (&sb, &string->sr);
		_r_obj_appendstringbuilder (&sb, SZ_CRLF);

		_r_obj_dereference (string);
	}

	version_string = _r_obj_finalstringbuilder (&sb);

	_r_str_trimstring2 (&version_string->sr, DIVIDER_TRIM, 0);

CleanupExit:

	_r_queuedlock_acquireexclusive (&file_information_lock);
	_r_obj_movereference ((PVOID_PTR)&ptr_app_info->version_info, version_string);
	_r_queuedlock_releaseexclusive (&file_information_lock);

	if (hlibrary)
		_r_sys_freelibrary (hlibrary);
}

static VOID _app_getfilehashinfo (
	_In_ HANDLE hfile,
	_In_ PITEM_APP_INFO ptr_app_info
)
{
	PITEM_APP ptr_app;
	PR_STRING path = NULL, string = NULL;

	ptr_app = _app_getappitem (ptr_app_info->app_hash);

	if (!ptr_app)
		return;

	if (ptr_app->type == ptr_app_info->type && _app_getappinfo (ptr_app, INFO_PATH, &path, sizeof (path)) &&
		_r_str_isequal (&path->sr, &ptr_app_info->path->sr, TRUE) &&
		!_app_getappinfo (ptr_app, INFO_HASH, &string, sizeof (string)))
	{
		if (NT_SUCCESS (_r_crypt_getfilehash (&string, BCRYPT_SHA256_ALGORITHM, NULL, hfile)) && string)
			_app_compareexchangeapphash (ptr_app, path, NULL, string);
	}

	if (path)
		_r_obj_dereference (path);

	if (string)
		_r_obj_dereference (string);

	_r_obj_dereference (ptr_app);
}

ULONG _app_addcolor (
	_In_ ULONG locale_id,
	_In_ LPCWSTR config_name,
	_In_ LPCWSTR config_value,
	_In_ COLORREF default_clr,
	_In_ BOOLEAN is_enabled
)
{
	ITEM_COLOR ptr_clr = {0};
	ULONG hash_code;

	ptr_clr.config_name = _r_obj_createstring (config_name);
	ptr_clr.config_value = _r_obj_createstring (config_value);
	ptr_clr.new_clr = _r_config_getulong (config_value, default_clr, L"colors");

	ptr_clr.default_clr = default_clr;
	ptr_clr.locale_id = locale_id;
	ptr_clr.is_enabled = is_enabled;

	hash_code = _r_str_gethash (&ptr_clr.config_name->sr, TRUE);

	_r_obj_addhashtableitem (colors_table, hash_code, &ptr_clr);

	return hash_code;
}

_Success_ (return != 0)
COLORREF _app_getcolorvalue (
	_In_ ULONG color_hash
)
{
	PITEM_COLOR ptr_clr = (PITEM_COLOR)_r_obj_findhashtable (colors_table, color_hash);

	if (ptr_clr)
		return ptr_clr->new_clr ? ptr_clr->new_clr : ptr_clr->default_clr;

	return 0;
}

BOOLEAN _app_setruletoapp (
	_In_ HWND hwnd,
	_Inout_ PITEM_RULE ptr_rule,
	_In_ INT item_id,
	_In_ PITEM_APP ptr_app,
	_In_ BOOLEAN is_enable
)
{
	INT listview_id;
	BOOLEAN is_assigned;

	if ((ptr_rule->is_fordriver || ptr_rule->is_forservice) && _app_issystemhash (ptr_app->app_hash))
		return FALSE;

	_r_queuedlock_acquireexclusive (&lock_profile);
	_r_queuedlock_acquireexclusive (&lock_transaction);
	is_assigned = (_r_obj_findhashtable (ptr_rule->apps, ptr_app->app_hash) != NULL);

	if (is_enable == is_assigned && (!is_enable || ptr_rule->is_enabled))
	{
		_r_queuedlock_releaseexclusive (&lock_transaction);
		_r_queuedlock_releaseexclusive (&lock_profile);
		return FALSE;
	}

	if (is_enable)
	{
		if (!is_assigned)
			_r_obj_addhashtableitem (ptr_rule->apps, ptr_app->app_hash, NULL);

		_app_ruleenable (ptr_rule, TRUE, TRUE);
	}
	else
	{
		_r_obj_removehashtableitem (ptr_rule->apps, ptr_app->app_hash);

		if (_r_obj_isempty (ptr_rule->apps) && !ptr_rule->is_fordriver && !ptr_rule->is_forservice)
			_app_ruleenable (ptr_rule, FALSE, TRUE);
	}

	_r_queuedlock_releaseexclusive (&lock_transaction);
	_r_queuedlock_releaseexclusive (&lock_profile);

	if (item_id != INT_ERROR)
	{
		listview_id = _app_listview_getbytype (ptr_rule->type);

		if (listview_id != 0)
			_app_listview_updateitemby_param (hwnd, _app_listview_getitemcontext (hwnd, listview_id, item_id), FALSE);
	}

	_app_listview_updateitemby_param (hwnd, ptr_app->app_hash, TRUE);

	return TRUE;
}

_Success_ (return)
BOOLEAN _app_parsenetworkstring (
	_In_ PCR_STRINGREF network_string,
	_Inout_ PITEM_ADDRESS address
)
{
	NET_ADDRESS_INFO ni, ni_end;
	WCHAR rule_string[0x100];
	ULONG mask, types;
	USHORT port = 0, range_port1 = 0, range_port2 = 0;
	BYTE prefix_length;
	ULONG status;

	types = NET_STRING_IP_ADDRESS_NO_SCOPE | NET_STRING_IP_SERVICE_NO_SCOPE;

	if (address->is_range)
	{
		status = ParseNetworkString (address->range_start, types, &ni, &range_port1, NULL);

		if (status != ERROR_SUCCESS)
		{
			_r_log (LOG_LEVEL_INFO, NULL, L"ParseNetworkString", address->range_start, status);

			return FALSE;
		}

		status = ParseNetworkString (address->range_end, types, &ni_end, &range_port2, NULL);

		if (status != ERROR_SUCCESS)
		{
			_r_log (LOG_LEVEL_INFO, NULL, L"ParseNetworkString", address->range_end, status);

			return FALSE;
		}

		if (ni.Format != ni_end.Format || (range_port1 && range_port2 && range_port1 != range_port2))
			return FALSE;

		port = range_port2 ? range_port2 : range_port1;
	}
	else
	{
		types |= NET_STRING_IP_NETWORK;

		_r_str_copystring (rule_string, RTL_NUMBER_OF (rule_string), network_string);

		status = ParseNetworkString (rule_string, types, &ni, &port, &prefix_length);

		if (status != ERROR_SUCCESS)
		{
			_r_log (LOG_LEVEL_INFO, NULL, L"ParseNetworkString", rule_string, status);

			return FALSE;
		}
	}

	address->format = ni.Format;
	address->port = port;

	if (ni.Format == NET_ADDRESS_IPV4)
	{
		if (address->is_range)
		{
			address->range.valueLow.type = FWP_UINT32;
			address->range.valueLow.uint32 = _r_byteswap_ulong (ni.Ipv4Address.sin_addr.S_un.S_addr);

			address->range.valueHigh.type = FWP_UINT32;
			address->range.valueHigh.uint32 = _r_byteswap_ulong (ni_end.Ipv4Address.sin_addr.S_un.S_addr);

			if (address->range.valueLow.uint32 > address->range.valueHigh.uint32)
				return FALSE;
		}
		else
		{
			if (prefix_length == (BYTE)-1)
				prefix_length = 32;

			if (ConvertLengthToIpv4Mask (prefix_length, &mask) != NOERROR)
				return FALSE;

			address->addr4.addr = _r_byteswap_ulong (ni.Ipv4Address.sin_addr.S_un.S_addr);
			address->addr4.mask = _r_byteswap_ulong (mask);
		}

		return TRUE;
	}
	else if (ni.Format == NET_ADDRESS_IPV6)
	{
		if (address->is_range)
		{
			if (memcmp (ni.Ipv6Address.sin6_addr.u.Byte, ni_end.Ipv6Address.sin6_addr.u.Byte, FWP_V6_ADDR_SIZE) > 0)
				return FALSE;

			address->range.valueLow.type = FWP_BYTE_ARRAY16_TYPE;

			RtlCopyMemory (address->addr6_low, ni.Ipv6Address.sin6_addr.u.Byte, FWP_V6_ADDR_SIZE);
			address->range.valueLow.byteArray16 = (FWP_BYTE_ARRAY16*)address->addr6_low;

			address->range.valueHigh.type = FWP_BYTE_ARRAY16_TYPE;

			RtlCopyMemory (address->addr6_high, ni_end.Ipv6Address.sin6_addr.u.Byte, FWP_V6_ADDR_SIZE);
			address->range.valueHigh.byteArray16 = (FWP_BYTE_ARRAY16*)address->addr6_high;
		}
		else
		{
			RtlCopyMemory (address->addr6.addr, ni.Ipv6Address.sin6_addr.u.Byte, FWP_V6_ADDR_SIZE);
			address->addr6.prefixLength = (prefix_length == (BYTE)-1) ? 128 : prefix_length;
		}

		return TRUE;
	}
	else
	{
		// unknown address family
	}

	return FALSE;
}

_Success_ (return)
BOOLEAN _app_preparserulestring (
	_In_ PCR_STRINGREF rule,
	_Out_ PITEM_ADDRESS address
)
{
	WCHAR valid_chars[] = {
		L'.',
		L':',
		L'[',
		L']',
		L'-',
		L'_',
		L'/',
	};

	R_STRINGREF range_start_part, range_end_part;
	ULONG_PTR length;
	BOOLEAN is_valid;

	length = _r_str_getlength2 (rule);

	if (length >= 0x100)
		return FALSE;

	for (ULONG_PTR i = 0; i < length; i++)
	{
		if (IsCharAlphaNumericW (rule->buffer[i]))
			continue;

		is_valid = FALSE;

		for (ULONG_PTR j = 0; j < RTL_NUMBER_OF (valid_chars); j++)
		{
			if (rule->buffer[i] == valid_chars[j])
			{
				is_valid = TRUE;
				break;
			}
		}

		if (!is_valid)
			return FALSE;
	}

	// parse rule range
	address->is_range = _r_str_splitatchar (rule, DIVIDER_RULE_RANGE, &range_start_part, &range_end_part);

	// extract start and end position of rule
	if (address->is_range)
	{
		// there is incorrect range syntax
		if (_r_obj_isstringempty2 (&range_start_part) || _r_obj_isstringempty2 (&range_end_part) ||
			_r_str_getlength2 (&range_start_part) >= RTL_NUMBER_OF (address->range_start) ||
			_r_str_getlength2 (&range_end_part) >= RTL_NUMBER_OF (address->range_end))
			return FALSE;

		_r_str_copystring (address->range_start, RTL_NUMBER_OF (address->range_start), &range_start_part);
		_r_str_copystring (address->range_end, RTL_NUMBER_OF (address->range_end), &range_end_part);
	}

	// check rule for port
	if (address->type == DATA_UNKNOWN)
	{
		address->type = DATA_TYPE_PORT;

		for (ULONG_PTR i = 0; i < length; i++)
		{
			if (!_r_str_isdigit (rule->buffer[i]) && rule->buffer[i] != DIVIDER_RULE_RANGE)
			{
				address->type = DATA_UNKNOWN;
				break;
			}
		}
	}

	if (address->type == DATA_UNKNOWN)
		address->type = DATA_TYPE_IP;

	return TRUE;
}

_Success_ (return)
static BOOLEAN _app_parseport (
	_In_ PCR_STRINGREF string,
	_Out_ PUINT16 port
)
{
	ULONG value = 0;
	ULONG_PTR length = _r_str_getlength2 (string);

	for (ULONG_PTR i = 0; i < length; i++)
	{
		if (!_r_str_isdigit (string->buffer[i]))
			return FALSE;

		value = value * 10 + (string->buffer[i] - L'0');

		if (value > UINT16_MAX)
			return FALSE;
	}

	if (!value)
		return FALSE;

	*port = (UINT16)value;

	return TRUE;
}

_Success_ (return)
BOOLEAN _app_parserulestring (
	_In_opt_ PCR_STRINGREF rule,
	_Out_ PITEM_ADDRESS address
)
{
	R_STRINGREF sr, trimmed_rule;

	RtlZeroMemory (address, sizeof (ITEM_ADDRESS));

	if (_r_obj_isstringempty (rule))
		return TRUE;

	trimmed_rule = *rule;

	while (trimmed_rule.length && iswspace (trimmed_rule.buffer[0]))
		_r_str_skiplength (&trimmed_rule, sizeof (WCHAR));

	while (trimmed_rule.length && iswspace (trimmed_rule.buffer[_r_str_getlength2 (&trimmed_rule) - 1]))
		trimmed_rule.length -= sizeof (WCHAR);

	if (!trimmed_rule.length)
		return FALSE;

	rule = &trimmed_rule;

	// parse rule string
	if (!_app_preparserulestring (rule, address))
		return FALSE;

	if (address->type == DATA_TYPE_PORT)
	{
		if (address->is_range)
		{
			// ...port range
			_r_obj_initializestringref (&sr, address->range_start);

			address->range.valueLow.type = FWP_UINT16;

			if (!_app_parseport (&sr, &address->range.valueLow.uint16))
				return FALSE;

			_r_obj_initializestringref (&sr, address->range_end);

			address->range.valueHigh.type = FWP_UINT16;

			if (!_app_parseport (&sr, &address->range.valueHigh.uint16))
				return FALSE;

			return (address->range.valueLow.uint16 < address->range.valueHigh.uint16);
		}
		else
		{
			// ...port
			return _app_parseport (rule, &address->port);
		}
	}
	else if (address->type == DATA_TYPE_IP)
	{
		return _app_parsenetworkstring (rule, address);
	}

	return TRUE;
}

_Ret_maybenull_
PR_STRING _app_resolveaddress (
	_In_ ADDRESS_FAMILY af,
	_In_ LPCVOID address
)
{
	PR_STRING arpa_string, string = NULL;
	PDNS_RECORD dns_records = NULL;
	ULONG arpa_hash;
	DNS_STATUS status;

	arpa_string = _app_formatarpa (af, address);
	arpa_hash = _r_str_gethash (&arpa_string->sr, TRUE);

	if (_app_getcachetable (cache_resolution, arpa_hash, &lock_cache_resolution, &string))
	{
		_r_obj_dereference (arpa_string);

		return string;
	}

	status = DnsQuery_W (arpa_string->buffer, DNS_TYPE_PTR, DNS_QUERY_NO_HOSTS_FILE | DNS_QUERY_NO_MULTICAST, NULL, &dns_records, NULL);

	if (status == ERROR_SUCCESS)
	{
		if (dns_records)
		{
			for (PDNS_RECORD dns_record = dns_records; dns_record; dns_record = dns_record->pNext)
			{
				if (dns_record->wType == DNS_TYPE_PTR)
				{
					string = _r_obj_createstring (dns_record->Data.PTR.pNameHost);
					break;
				}
			}

			DnsFree (dns_records, DnsFreeRecordList);
		}
	}

	_app_addcachetable (cache_resolution, arpa_hash, &lock_cache_resolution, _r_obj_referencesafe (string));

	_r_obj_dereference (arpa_string);

	return string;
}

PR_STRING _app_resolveaddress_interlocked (
	_In_ volatile PVOID_PTR string,
	_In_ ADDRESS_FAMILY af,
	_In_ LPCVOID address,
	_In_ BOOLEAN is_resolutionenabled
)
{
	PR_STRING current_string, new_string;

	if (!is_resolutionenabled)
		return NULL;

	current_string = (PR_STRING)_InterlockedCompareExchangePointer (string, NULL, NULL);

	if (current_string)
		return current_string;

	new_string = _app_resolveaddress (af, address);

	if (!new_string)
		new_string = _r_obj_referenceemptystring ();

	current_string = (PR_STRING)_InterlockedCompareExchangePointer (string, new_string, NULL);

	if (!current_string)
	{
		current_string = new_string;
	}
	else
	{
		_r_obj_dereference (new_string);
	}

	return current_string;
}

typedef struct _FILE_MONITOR_CHANGE
{
	PITEM_APP app;
	PR_STRING path;
	PR_STRING previous_hash;
	PR_STRING current_hash;
} FILE_MONITOR_CHANGE, *PFILE_MONITOR_CHANGE;

static R_QUEUED_LOCK file_monitor_lock = PR_QUEUED_LOCK_INIT;
static HANDLE file_monitor_thread;
static HANDLE file_monitor_stop_event;
static PR_ARRAY file_monitor_changes;

static VOID NTAPI _app_filemonitor_releasechange (
	_In_ PVOID entry
)
{
	PFILE_MONITOR_CHANGE change = (PFILE_MONITOR_CHANGE)entry;

	_r_obj_dereference (change->app);
	_r_obj_dereference (change->path);
	_r_obj_dereference (change->previous_hash);
	_r_obj_dereference (change->current_hash);
}

static VOID NTAPI _app_filemonitor_thread (
	_In_ PVOID context
)
{
	FILE_MONITOR_CHANGE change;
	PITEM_APP ptr_app = NULL;
	PR_ARRAY changes;
	PR_LIST apps;
	HWND hwnd = (HWND)context;
	ULONG_PTR enum_key;
	NTSTATUS status;

	apps = _r_obj_createlist (0x10, &_r_obj_dereference);

	do
	{
		enum_key = 0;
		changes = _r_obj_createarray (sizeof (FILE_MONITOR_CHANGE), 0x10, &_app_filemonitor_releasechange);

		_r_queuedlock_acquireshared (&lock_apps);

		while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&ptr_app, NULL, &enum_key))
			_r_obj_addlistitem (apps, _r_obj_reference (ptr_app), NULL);

		_r_queuedlock_releaseshared (&lock_apps);

		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (apps); i++)
		{
			if (_r_sys_waitforsingleobject (file_monitor_stop_event, 0) != STATUS_TIMEOUT)
				break;

			ptr_app = (PITEM_APP)_r_obj_getlistitem (apps, i);
			if (!ptr_app->is_haveerrors && !_app_isappused (ptr_app))
				continue;

			if (!_app_getappinfo (ptr_app, INFO_HASH, &change.previous_hash, sizeof (change.previous_hash)))
				continue;

			if (_app_getappinfo (ptr_app, INFO_PATH, &change.path, sizeof (change.path)))
			{
				if (_app_isappvalidbinary (change.path))
				{
					status = _r_crypt_getfilehash (&change.current_hash, BCRYPT_SHA256_ALGORITHM, &change.path->sr, NULL);

					if (NT_SUCCESS (status))
					{
						if (!_r_str_isequal (&change.previous_hash->sr, &change.current_hash->sr, TRUE))
						{
							change.app = _r_obj_reference (ptr_app);
							_r_obj_addarrayitem (changes, &change, NULL);
							continue;
						}

						_r_obj_dereference (change.current_hash);
					}
				}

				_r_obj_dereference (change.path);
			}

			_r_obj_dereference (change.previous_hash);
		}

		_r_obj_clearlist (apps);

		if (_r_obj_getarraysize (changes))
		{
			_r_queuedlock_acquireexclusive (&file_monitor_lock);
			_r_obj_movereference ((PVOID_PTR)&file_monitor_changes, changes);
			_r_queuedlock_releaseexclusive (&file_monitor_lock);

			SendNotifyMessageW (hwnd, WM_APP_MONITOR_UPDATE, 0, 0);
		}
		else
		{
			_r_obj_dereference (changes);
		}
	}
	while (_r_sys_waitforsingleobject (file_monitor_stop_event, _r_calc_minutes2milliseconds (10)) == STATUS_TIMEOUT);

	_r_obj_dereference (apps);
}

VOID _app_filemonitor_stop ()
{
	if (!file_monitor_thread)
		return;

	NtSetEvent (file_monitor_stop_event, NULL);
	_r_sys_waitforsingleobject (file_monitor_thread, INFINITE);
	NtClose (file_monitor_thread);
	NtClose (file_monitor_stop_event);
	file_monitor_thread = NULL;
	file_monitor_stop_event = NULL;
	_r_obj_clearreference ((PVOID_PTR)&file_monitor_changes);
}

VOID _app_fileloggingenable (
	_In_ HWND hwnd
)
{
	NTSTATUS status;

	if (!_r_config_getboolean (L"IsHashesEnabled", FALSE, NULL) || !_r_config_getboolean (L"IsEnableAppMonitor", FALSE, NULL))
	{
		_app_filemonitor_stop ();
		return;
	}

	if (file_monitor_thread)
		return;

	status = NtCreateEvent (&file_monitor_stop_event, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);
	if (!NT_SUCCESS (status))
	{
		_r_log (LOG_LEVEL_WARNING, NULL, L"NtCreateEvent", L"FileMonitor", status);
		return;
	}

	status = _r_sys_createthread (&file_monitor_thread, NtCurrentProcess (), &_app_filemonitor_thread, hwnd, NULL, L"FileMonitor");
	if (!NT_SUCCESS (status))
	{
		_r_log (LOG_LEVEL_WARNING, NULL, L"_r_sys_createthread", L"FileMonitor", status);
		NtClose (file_monitor_stop_event);
		file_monitor_stop_event = NULL;
		file_monitor_thread = NULL;
		return;
	}

	NtResumeThread (file_monitor_thread, NULL);
}

VOID _app_filemonitor_update (
	_In_ HWND hwnd
)
{
	PFILE_MONITOR_CHANGE change;
	PITEM_APP ptr_app;
	PR_ARRAY changes;
	BOOLEAN is_changed = FALSE;

	_r_queuedlock_acquireexclusive (&file_monitor_lock);
	changes = file_monitor_changes;
	file_monitor_changes = NULL;
	_r_queuedlock_releaseexclusive (&file_monitor_lock);

	if (!changes)
		return;

	for (ULONG_PTR i = 0; i < _r_obj_getarraysize (changes); i++)
	{
		change = _r_obj_getarrayitem (changes, i);
		ptr_app = _app_getappitem (change->app->app_hash);

		if (ptr_app == change->app && _app_compareexchangeapphash (ptr_app, change->path, change->previous_hash, change->current_hash))
		{
			if (_app_timer_reset (hwnd, ptr_app, TRUE))
				is_changed = TRUE;
			else
				_app_compareexchangeapphash (ptr_app, change->path, change->current_hash, change->previous_hash);
		}

		if (ptr_app)
			_r_obj_dereference (ptr_app);
	}

	if (is_changed)
	{
		_app_listview_updateby_id (hwnd, DATA_LISTVIEW_CURRENT, PR_UPDATE_TYPE);
		_app_profile_save (hwnd);
	}

	_r_obj_dereference (changes);
}

VOID _app_getfileinformation (
	_In_opt_ PR_STRING path,
	_In_ ULONG app_hash,
	_In_ ENUM_TYPE_DATA type,
	_In_ INT listview_id
)
{
	PITEM_APP_INFO ptr_app_info;
	BOOLEAN is_queue, is_valid_path, wants_signature, wants_hash;

	is_valid_path = _app_isappvalidbinary (path);
	_r_queuedlock_acquireexclusive (&lock_cache_information);
	ptr_app_info = (PITEM_APP_INFO)_r_obj_findhashtablepointer (cache_information, app_hash);

	if (ptr_app_info && (!is_valid_path || type != ptr_app_info->type ||
		!_r_str_isequal (&ptr_app_info->path->sr, &path->sr, TRUE)))
	{
		_r_obj_removehashtableitem (cache_information, app_hash);
		_r_obj_clearreference ((PVOID_PTR)&ptr_app_info);
	}

	if (!ptr_app_info && is_valid_path)
	{
		ptr_app_info = (PITEM_APP_INFO)_r_obj_allocate (sizeof (ITEM_APP_INFO), &_app_dereferenceappinfo);

		ptr_app_info->path = _r_obj_reference (path);
		ptr_app_info->app_hash = app_hash;
		ptr_app_info->type = type;
		ptr_app_info->listview_id = listview_id;

		if (_r_obj_addhashtablepointer (cache_information, app_hash, ptr_app_info))
			_r_obj_reference (ptr_app_info);
	}

	_r_queuedlock_releaseexclusive (&lock_cache_information);

	if (!ptr_app_info)
		return;

	wants_signature = _r_config_getboolean (L"IsCertificatesEnabled", TRUE, NULL);
	wants_hash = _r_config_getboolean (L"IsHashesEnabled", FALSE, NULL);

	_r_queuedlock_acquireexclusive (&file_information_lock);
	ptr_app_info->is_signature_requested |= wants_signature && !ptr_app_info->is_signature_loaded;
	ptr_app_info->is_hash_requested |= wants_hash;
	is_queue = !ptr_app_info->is_loading &&
		(!ptr_app_info->is_loaded || ptr_app_info->is_signature_requested || ptr_app_info->is_hash_requested);

	if (is_queue)
		ptr_app_info->is_loading = TRUE;

	_r_queuedlock_releaseexclusive (&file_information_lock);

	if (is_queue)
	{
		_r_workqueue_queueitem (&file_queue, &_app_queue_fileinformation, ptr_app_info);
	}
	else
	{
		_r_obj_dereference (ptr_app_info);
	}
}

VOID _app_queue_resolver (
	_In_ HWND hwnd,
	_In_ INT listview_id,
	_In_ ULONG hash_code,
	_In_ PVOID base_address
)
{
	PITEM_CONTEXT context;

	context = (PITEM_CONTEXT)_r_freelist_allocateitem (&context_free_list);

	context->hwnd = hwnd;
	context->listview_id = listview_id;
	context->lparam = hash_code;
	context->base_address = _r_obj_reference (base_address);

	_r_workqueue_queueitem (&resolver_queue, &_app_queue_resolveinformation, context);
}

VOID _app_resolveexistingrows (
	_In_ HWND hwnd,
	_In_ INT listview_id
)
{
	PITEM_NETWORK network;
	PITEM_LOG log;
	ULONG row_id;
	INT count = _r_listview_getitemcount (hwnd, listview_id);

	for (INT i = 0; i < count; i++)
	{
		row_id = (ULONG)_app_listview_getitemcontext (hwnd, listview_id, i);

		if (listview_id == IDC_NETWORK)
		{
			network = _app_network_getitem (row_id);

			if (!network)
				continue;

			if (!_InterlockedCompareExchangePointer ((volatile PVOID_PTR)&network->local_host_str, NULL, NULL) ||
				!_InterlockedCompareExchangePointer ((volatile PVOID_PTR)&network->remote_host_str, NULL, NULL))
				_app_queue_resolver (hwnd, listview_id, row_id, network);

			_r_obj_dereference (network);
		}
		else if (listview_id == IDC_LOG)
		{
			log = _app_getlogitem (row_id);

			if (!log)
				continue;

			if (!_InterlockedCompareExchangePointer ((volatile PVOID_PTR)&log->local_host_str, NULL, NULL) ||
				!_InterlockedCompareExchangePointer ((volatile PVOID_PTR)&log->remote_host_str, NULL, NULL))
				_app_queue_resolver (hwnd, listview_id, row_id, log);

			_r_obj_dereference (log);
		}
	}
}

VOID NTAPI _app_queue_fileinformation (
	_In_ PVOID arglist
)
{
	PITEM_APP_INFO ptr_app_info;
	PR_STRING signature;
	HANDLE hfile;
	HWND hwnd;
	BOOLEAN query_basic, query_signature, query_hash;
	NTSTATUS status;

	ptr_app_info = (PITEM_APP_INFO)arglist;

	hwnd = _r_app_gethwnd ();

	for (;;)
	{
		_r_queuedlock_acquireexclusive (&file_information_lock);

		query_basic = !ptr_app_info->is_loaded;
		query_signature = ptr_app_info->is_signature_requested;
		query_hash = ptr_app_info->is_hash_requested;
		ptr_app_info->is_signature_requested = FALSE;
		ptr_app_info->is_hash_requested = FALSE;

		if (!query_basic && !query_signature && !query_hash)
		{
			ptr_app_info->is_loading = FALSE;
			_r_queuedlock_releaseexclusive (&file_information_lock);
			break;
		}

		_r_queuedlock_releaseexclusive (&file_information_lock);

		status = _r_fs_openfile (&hfile, &ptr_app_info->path->sr, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE | FILE_SHARE_WRITE, 0, FALSE);

		if (!NT_SUCCESS (status))
		{
			if (status != STATUS_OBJECT_NAME_NOT_FOUND && status != STATUS_OBJECT_PATH_NOT_FOUND && status != STATUS_ACCESS_DENIED)
				_r_log (LOG_LEVEL_ERROR, NULL, L"_r_fs_openfile", ptr_app_info->path->buffer, status);

			_r_queuedlock_acquireexclusive (&file_information_lock);
			ptr_app_info->is_loading = FALSE;
			_r_queuedlock_releaseexclusive (&file_information_lock);
			break;
		}

		if (query_basic)
		{
			_app_getfileicon (ptr_app_info);
			_app_getfileversioninfo (ptr_app_info);
		}

		if (query_signature)
		{
			signature = _app_getfilesignatureinfo (ptr_app_info, hfile);

			if (signature)
				_r_obj_dereference (signature);
		}

		if (query_hash)
			_app_getfilehashinfo (hfile, ptr_app_info);

		NtClose (hfile);

		_r_queuedlock_acquireexclusive (&file_information_lock);
		ptr_app_info->is_loaded = TRUE;

		if (query_signature)
		{
			ptr_app_info->is_signature_loaded = TRUE;
			ptr_app_info->is_signature_requested = FALSE;
		}

		_r_queuedlock_releaseexclusive (&file_information_lock);

		if (hwnd && _r_wnd_isvisible (hwnd, FALSE) && ptr_app_info->listview_id != 0)
			_r_listview_redraw (hwnd, ptr_app_info->listview_id);
	}

	_r_obj_dereference (ptr_app_info);
}

VOID NTAPI _app_queue_notifyinformation (
	_In_ PVOID arglist
)
{
	NOTIFY_DETAILS details = {0};
	PITEM_APP_INFO ptr_app_info;
	PITEM_CONTEXT context;
	PITEM_LOG ptr_log;
	HANDLE hfile;
	NTSTATUS status;

	context = (PITEM_CONTEXT)arglist;

	ptr_log = (PITEM_LOG)context->base_address;

	// query notification host name
	if (_r_config_getboolean (L"IsNetworkResolutionsEnabled", TRUE, NULL))
	{
		details.host = _r_obj_reference (_app_resolveaddress_interlocked ((volatile PVOID_PTR)&ptr_log->remote_host_str, ptr_log->af, &ptr_log->remote_addr, TRUE));
	}

	// query signature
	if (_r_config_getboolean (L"IsCertificatesEnabled", TRUE, NULL))
	{
		_app_getappinfoparam2 (ptr_log->app_hash, 0, INFO_SIGNATURE_STRING, &details.signature, sizeof (details.signature));
		ptr_app_info = details.signature ? NULL : _app_getappinfobyhash2 (ptr_log->app_hash);

		if (ptr_app_info)
		{
			if (_app_isappvalidbinary (ptr_app_info->path))
			{
				status = _r_fs_openfile (&hfile, &ptr_app_info->path->sr, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE | FILE_SHARE_WRITE, 0, FALSE);

				if (NT_SUCCESS (status))
				{
					details.signature = _app_getfilesignatureinfo (ptr_app_info, hfile);

					NtClose (hfile);
				}
			}

			_r_obj_dereference (ptr_app_info);
		}
	}

	details.log = ptr_log;
	details.address = _app_formataddress (ptr_log->af, ptr_log->protocol, &ptr_log->remote_addr, 0, FMTADDR_USE_PROTOCOL);
	details.icon = _app_icons_getsafeapp_hicon (ptr_log->app_hash);

	_r_wnd_sendmessage (context->hwnd, 0, WM_NOTIFY_DETAILS, 0, (LPARAM)&details);

	SAFE_DELETE_ICON (details.icon);
	if (details.address)
		_r_obj_dereference (details.address);

	if (details.signature)
		_r_obj_dereference (details.signature);

	if (details.host)
		_r_obj_dereference (details.host);

	_r_freelist_deleteitem (&context_free_list, context);
	_r_obj_dereference (ptr_log);
}

VOID NTAPI _app_queue_resolveinformation (
	_In_ PVOID arglist
)
{
	PITEM_NETWORK ptr_network;
	PITEM_CONTEXT context;
	PITEM_LOG ptr_log;
	BOOLEAN is_resolutionenabled;

	context = (PITEM_CONTEXT)arglist;

	is_resolutionenabled = _r_config_getboolean (L"IsNetworkResolutionsEnabled", TRUE, NULL);

	switch (context->listview_id)
	{
		case IDC_LOG:
		{
			ptr_log = (PITEM_LOG)context->base_address;

			_app_resolveaddress_interlocked ((volatile PVOID_PTR)&ptr_log->remote_host_str, ptr_log->af, &ptr_log->remote_addr, is_resolutionenabled);
			_app_resolveaddress_interlocked ((volatile PVOID_PTR)&ptr_log->local_host_str, ptr_log->af, &ptr_log->local_addr, is_resolutionenabled);

			break;
		}

		case IDC_NETWORK:
		{
			ptr_network = (PITEM_NETWORK)context->base_address;

			_app_formataddress_interlocked ((volatile PVOID_PTR)&ptr_network->remote_addr_str, ptr_network->af, &ptr_network->remote_addr);
			_app_formataddress_interlocked ((volatile PVOID_PTR)&ptr_network->local_addr_str, ptr_network->af, &ptr_network->local_addr);

			_app_resolveaddress_interlocked ((volatile PVOID_PTR)&ptr_network->remote_host_str, ptr_network->af, &ptr_network->remote_addr, is_resolutionenabled);
			_app_resolveaddress_interlocked ((volatile PVOID_PTR)&ptr_network->local_host_str, ptr_network->af, &ptr_network->local_addr, is_resolutionenabled);

			break;
		}
	}

	PostMessageW (context->hwnd, WM_APP_ADDRESS_RESOLVED, (WPARAM)context->listview_id, context->lparam);

	_r_obj_dereference (context->base_address);

	_r_freelist_deleteitem (&context_free_list, context);
}

static BOOLEAN _app_wufixhelper (
	_In_ SC_HANDLE hsvcmgr,
	_In_ LPCWSTR service_name,
	_In_ BOOLEAN is_enable
)
{
	const DWORD registry_flags = RRF_NOEXPAND | RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ;
	R_STRINGREF svchost_name = PR_STRINGREF_INIT (PATH_SVCHOST), wusvc_name = PR_STRINGREF_INIT (PATH_WUSVC);
	SERVICE_STATUS svc_status;
	R_STRINGREF executable, prefix, suffix;
	PCR_STRINGREF old_name, new_name;
	WCHAR reg_key[0x80];
	PWSTR image_path = NULL, begin, end;
	PR_STRING new_path;
	SC_HANDLE hsvc;
	HANDLE hkey;
	DWORD image_size, image_type;
	LSTATUS reg_status;
	BOOLEAN is_quoted, is_success = FALSE;
	NTSTATUS status;

	_r_str_printf (reg_key, RTL_NUMBER_OF (reg_key), L"SYSTEM\\CurrentControlSet\\Services\\%s", service_name);

	status = _r_reg_openkey (&hkey, HKEY_LOCAL_MACHINE, reg_key, 0, KEY_READ | KEY_WRITE);

	if (!NT_SUCCESS (status))
	{
		if (status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_OBJECT_PATH_NOT_FOUND)
			return TRUE;

		_r_log (LOG_LEVEL_INFO, NULL, L"_r_reg_openkey", reg_key, status);

		return FALSE;
	}

	reg_status = RegGetValueW (hkey, NULL, L"ImagePath", registry_flags, NULL, NULL, &image_size);
	if (reg_status == ERROR_SUCCESS && image_size < sizeof (WCHAR))
		reg_status = ERROR_INVALID_DATA;

	if (reg_status == ERROR_SUCCESS)
	{
		image_path = _r_mem_allocate (image_size);
		reg_status = RegGetValueW (hkey, NULL, L"ImagePath", registry_flags, &image_type, image_path, &image_size);
	}

	if (reg_status != ERROR_SUCCESS)
	{
		_r_log (LOG_LEVEL_INFO, NULL, L"RegGetValueW", reg_key, reg_status);

		goto CleanupExit;
	}

	begin = image_path;
	while (iswspace (*begin))
		begin += 1;

	is_quoted = (*begin == L'"');
	if (is_quoted)
		begin += 1;

	end = begin;
	while (*end && (is_quoted ? *end != L'"' : !iswspace (*end)))
		end += 1;

	if (is_quoted && (*end != L'"' || (end[1] && !iswspace (end[1]))))
		goto CleanupExit;

	_r_obj_initializestringref_ex (&executable, begin, (end - begin) * sizeof (WCHAR));

	// Only switch between the system service host and simplewall's alias.
	if (is_enable)
	{
		old_name = &svchost_name;
		new_name = &wusvc_name;
		is_success = !_r_str_isequal (&executable, &config.svchost_path->sr, TRUE) &&
			!_r_str_isequal2 (&executable, L"%systemroot%\\system32" PATH_SVCHOST, TRUE);
	}
	else
	{
		old_name = &wusvc_name;
		new_name = &svchost_name;
		is_success = !_r_str_isequal (&executable, &config.wusvc_path->sr, TRUE) &&
			!_r_str_isequal2 (&executable, L"%systemroot%\\system32" PATH_WUSVC, TRUE);
	}

	if (is_success)
		goto CleanupExit;

	// Retain the original directory, quoting, value type and service parameters.
	_r_obj_initializestringref_ex (&prefix, image_path, (end - image_path) * sizeof (WCHAR) - old_name->length);
	_r_obj_initializestringref (&suffix, end);
	new_path = _r_obj_concatstringrefs (3, &prefix, new_name, &suffix);

	status = _r_reg_setvalue (hkey, L"ImagePath", image_type, new_path->buffer, (ULONG)(new_path->length + sizeof (UNICODE_NULL)));
	_r_obj_dereference (new_path);

	if (!NT_SUCCESS (status))
	{
		_r_log (LOG_LEVEL_ERROR, NULL, L"_r_reg_setvalue", reg_key, status);

		goto CleanupExit;
	}

	// Let Windows restart a service that is still running with the old image path.
	hsvc = OpenServiceW (hsvcmgr, service_name, SERVICE_STOP | SERVICE_QUERY_STATUS);

	if (hsvc)
	{
		if (QueryServiceStatus (hsvc, &svc_status))
		{
			if (svc_status.dwCurrentState != SERVICE_STOPPED && svc_status.dwCurrentState != SERVICE_STOP_PENDING)
				ControlService (hsvc, SERVICE_CONTROL_STOP, &svc_status);
		}

		CloseServiceHandle (hsvc);
	}

	is_success = TRUE;

CleanupExit:

	if (image_path)
		_r_mem_free (image_path);

	NtClose (hkey);

	return is_success;
}

VOID _app_wufixenable (
	_In_opt_ HWND hwnd,
	_In_ BOOLEAN is_enable
)
{
	SC_HANDLE hsvcmgr;
	PITEM_APP ptr_app;
	PR_LIST rules;
	BOOLEAN is_success;
	NTSTATUS status;

	hsvcmgr = OpenSCManagerW (NULL, NULL, SC_MANAGER_CONNECT);

	if (!hsvcmgr)
		return;

	if (is_enable)
	{
		if (!_r_fs_isexists (&config.wusvc_path->sr))
		{
			status = _r_fs_createhardlink (&config.svchost_path->sr, &config.wusvc_path->sr);

			if (!NT_SUCCESS (status))
				status = _r_fs_copyfile (&config.svchost_path->sr, &config.wusvc_path->sr, FALSE);

			if (!NT_SUCCESS (status))
			{
				_r_log (LOG_LEVEL_ERROR, NULL, L"_r_fs_copyfile", config.wusvc_path->buffer, status);

				goto CleanupExit;
			}
		}

		ptr_app = _app_addapplication (hwnd, DATA_UNKNOWN, config.wusvc_path, NULL, NULL);

		if (!ptr_app)
			goto CleanupExit;

		_app_setappinfo (ptr_app, INFO_IS_ENABLED, LongToPtr (TRUE));
		_app_setappinfo (ptr_app, INFO_IS_UNDELETABLE, LongToPtr (TRUE));

		rules = _r_obj_createlist (0x02, NULL);

		_r_obj_addlistitem (rules, ptr_app, NULL);

		is_success = _wfp_createappfilters (_wfp_getenginehandle (), rules, DBG_ARG, FALSE) && !ptr_app->is_haveerrors;

		_r_obj_dereference (ptr_app);
		_r_obj_dereference (rules);

		if (!is_success)
			goto CleanupExit;
	}

	is_success = _app_wufixhelper (hsvcmgr, L"wuauserv", is_enable);
	is_success &= _app_wufixhelper (hsvcmgr, L"DoSvc", is_enable);
	is_success &= _app_wufixhelper (hsvcmgr, L"UsoSvc", is_enable);

	if (!is_success)
		goto CleanupExit;

	if (!is_enable)
	{
		ptr_app = _app_getappitem (config.wusvc_hash);

		if (ptr_app)
		{
			is_success = _app_setappinfo (ptr_app, INFO_DISABLE, NULL);
			if (is_success)
				_app_setappinfo (ptr_app, INFO_IS_UNDELETABLE, LongToPtr (FALSE));

			_r_obj_dereference (ptr_app);
			if (!is_success)
				goto CleanupExit;
		}

		if (_r_fs_isexists (&config.wusvc_path->sr))
			_r_fs_deletefile (&config.wusvc_path->sr, NULL);
	}

	_r_config_setboolean (L"IsWUFixEnabled", is_enable, NULL);

CleanupExit:

	CloseServiceHandle (hsvcmgr);
}
