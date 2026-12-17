// simplewall
// Copyright (c) 2016-2026 Henry++

#include "global.h"
#include <sddl.h>

// Protected by lock_transaction. Ownership follows the committed GUID array even
// while the caller is changing a generated entry to a manual decision.
static HANDLE product_engine = NULL;
static PR_LIST product_apps = NULL;
// The family permission and all its exclusions share one lifetime. They
// either belong to a dynamic session or are static on the main engine.
static HANDLE family_engine = NULL;
static PR_ARRAY family_static_guids = NULL;
static BOOLEAN family_initialized = FALSE;
static BOOLEAN family_cleanup_pending = FALSE;
static const GUID family_tag = {0xbfdf7ec3, 0x7d26, 0x4443, {0xa8, 0x5c, 0x99, 0xba, 0x27, 0x35, 0x6a, 0x02}};
static volatile LONG family_active = FALSE;

// there is russian documentation on how WFP works:
// https://www.cyberforum.ru/drivers-programming/thread1298567.html
HANDLE _wfp_getenginehandle ()
{
	static R_INITONCE init_once = PR_INITONCE_INIT;
	static HANDLE hengine = NULL;

	FWPM_SESSION0 session;
	ULONG attempts = 6;
	ULONG status;

	if (_r_initonce_begin (&init_once))
	{
		_r_math_generateguid (&config.session_key);

		do
		{
			RtlZeroMemory (&session, sizeof (FWPM_SESSION0));

			session.displayData.name = _r_app_getname ();
			session.displayData.description = _r_app_getname ();
			session.sessionKey = config.session_key;
			session.txnWaitTimeoutInMSec = TRANSACTION_TIMEOUT;

			status = FwpmEngineOpen0 (NULL, RPC_C_AUTHN_DEFAULT, NULL, &session, &hengine);

			if (status == ERROR_SUCCESS)
			{
				break;
			}
			else
			{
				// this error says that BFE service is not in the running state, so we wait! (issue #1043)
				if (status == EPT_S_NOT_REGISTERED)
				{
					if (attempts != 0)
					{
						_r_sys_sleep (500);

						attempts -= 1;

						continue;
					}
				}

				_r_show_errormessage (_r_app_gethwnd (), L"WFP engine initialization failed! Try again later.", NULL, status, ET_WINDOWS);

				_r_log (LOG_LEVEL_CRITICAL, NULL, L"FwpmEngineOpen0", NULL, status);

				NtTerminateProcess (NtCurrentProcess (), status);

				break;
			}
		}
		while (TRUE);

		_r_initonce_end (&init_once);
	}

	return hengine;
}

BOOLEAN _wfp_isfiltersapplying ()
{
	return _r_queuedlock_islocked (&lock_apply) || _r_queuedlock_islocked (&lock_transaction);
}

ENUM_INSTALL_TYPE _wfp_isproviderinstalled (
	_In_ HANDLE engine_handle
)
{
	FWPM_PROVIDER0 *ptr_provider;
	ENUM_INSTALL_TYPE install_type;
	ULONG status;

	status = FwpmProviderGetByKey0 (engine_handle, &GUID_WfpProvider, &ptr_provider);

	if (status != ERROR_SUCCESS || !ptr_provider)
		return INSTALL_DISABLED;

	if ((ptr_provider->flags & FWPM_PROVIDER_FLAG_DISABLED) == FWPM_PROVIDER_FLAG_DISABLED)
	{
		install_type = INSTALL_DISABLED;
	}
	else if ((ptr_provider->flags & FWPM_PROVIDER_FLAG_PERSISTENT) == FWPM_PROVIDER_FLAG_PERSISTENT)
	{
		install_type = INSTALL_ENABLED;
	}
	else
	{
		install_type = INSTALL_ENABLED_TEMPORARY;
	}

	FwpmFreeMemory0 ((PVOID_PTR)&ptr_provider);

	return install_type;
}

ENUM_INSTALL_TYPE _wfp_issublayerinstalled (
	_In_ HANDLE engine_handle
)
{
	FWPM_SUBLAYER0 *ptr_sublayer;
	ENUM_INSTALL_TYPE install_type;
	ULONG status;

	status = FwpmSubLayerGetByKey0 (engine_handle, &GUID_WfpSublayer, &ptr_sublayer);

	if (status != ERROR_SUCCESS || !ptr_sublayer)
		return INSTALL_DISABLED;

	if ((ptr_sublayer->flags & FWPM_SUBLAYER_FLAG_PERSISTENT) == FWPM_SUBLAYER_FLAG_PERSISTENT)
	{
		install_type = INSTALL_ENABLED;
	}
	else
	{
		install_type = INSTALL_ENABLED_TEMPORARY;
	}

	FwpmFreeMemory0 ((PVOID_PTR)&ptr_sublayer);

	return install_type;
}

BOOLEAN _wfp_isfiltersinstalled ()
{
	return (_wfp_getinstalltype () != INSTALL_DISABLED);
}

ENUM_INSTALL_TYPE _wfp_getinstalltype ()
{
	return _wfp_isproviderinstalled (_wfp_getenginehandle ());
}

static ULONG_PTR _wfp_findproductfilters (
	_In_ PR_ARRAY guids
)
{
	PITEM_APP app;

	if (product_apps)
	{
		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (product_apps); i++)
		{
			app = (PITEM_APP)_r_obj_getlistitem (product_apps, i);

			if (app->guids == guids)
				return i;
		}
	}

	return SIZE_MAX;
}

static BOOLEAN _wfp_ownsproductfilters (
	_In_ PR_ARRAY guids
)
{
	return _wfp_findproductfilters (guids) != SIZE_MAX;
}

// An ordinary transaction can see dynamic filters in the provider dump.
// Only their owning session may replace or delete them.
static BOOLEAN _wfp_isproductkey (
	_In_ LPCGUID key
)
{
	PITEM_APP app;

	for (ULONG_PTR i = 0; product_apps && i < _r_obj_getlistsize (product_apps); i++)
	{
		app = _r_obj_getlistitem (product_apps, i);

		for (ULONG_PTR j = 0; j < _r_obj_getarraysize (app->guids); j++)
		{
			if (IsEqualGUID (key, (LPCGUID)_r_obj_getarrayitem (app->guids, j)))
				return TRUE;
		}
	}

	return FALSE;
}

static BOOLEAN _wfp_openproductengine ()
{
	FWPM_SESSION0 session = {0};
	ULONG status;

	if (product_engine)
		return TRUE;

	session.displayData.name = _r_app_getname ();
	session.flags = FWPM_SESSION_FLAG_DYNAMIC;
	session.txnWaitTimeoutInMSec = TRANSACTION_TIMEOUT;

	status = FwpmEngineOpen0 (NULL, RPC_C_AUTHN_DEFAULT, NULL, &session, &product_engine);

	if (status != ERROR_SUCCESS)
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmEngineOpen0", NULL, status);
		product_engine = NULL;
		return FALSE;
	}

	product_apps = _r_obj_createlist (0x04, &_r_obj_dereference);

	return TRUE;
}

BOOLEAN _wfp_isfamilyactive ()
{
	return !!_InterlockedCompareExchange (&family_active, 0, 0);
}

static BOOLEAN _wfp_keepfamilyfilters ()
{
	return !config.is_filterstemporary && (_app_product_getmask () & PRODUCT_STORE_RESTART);
}

BOOLEAN _wfp_clearfamilyfilters_locked ()
{
	PR_ARRAY current = NULL;
	BOOLEAN refresh_keys = !family_initialized || family_static_guids || family_cleanup_pending || _wfp_keepfamilyfilters ();
	ULONG status;

	// If any step fails, the next scan (even with consent turned off) or
	// exit must retry before treating these keys as a valid restart policy.
	family_cleanup_pending = TRUE;

	// A previous instance or a command-line refresh may have installed
	// different keys. Deleting only the cached keys can miss a replacement.
	if (refresh_keys)
	{
		status = _wfp_dumpfilters (_wfp_getenginehandle (), &GUID_WfpProvider, TRUE, &current);

		if (status != ERROR_SUCCESS && status != ERROR_NOT_FOUND)
			return FALSE;

		_r_obj_clearreference ((PVOID_PTR)&family_static_guids);
		family_static_guids = current;
		family_initialized = TRUE;
	}

	if (family_static_guids)
	{
		if (!_wfp_destroyfilters_array (_wfp_getenginehandle (), family_static_guids, DBG_ARG, TRUE))
			return FALSE;

		_r_obj_clearreference ((PVOID_PTR)&family_static_guids);
	}

	if (family_engine)
	{
		status = FwpmEngineClose0 (family_engine);

		if (status != ERROR_SUCCESS)
		{
			_r_log (LOG_LEVEL_ERROR, NULL, L"FwpmEngineClose0", PRODUCT_CODEX_FAMILY, status);
			return FALSE;
		}

		family_engine = NULL;
	}

	family_cleanup_pending = FALSE;

	// Re-evaluate after a manual or rule edit without waiting for the
	// periodic scan. A failed installation never queues its own retry.
	if (_InterlockedExchange (&family_active, FALSE))
	{
		HWND hwnd = _r_app_gethwnd ();

		if (hwnd)
			PostMessageW (hwnd, WM_TIMER, TIMER_PRODUCT_SCAN, 0);
	}

	return TRUE;
}

BOOLEAN _wfp_clearfamilyfilters ()
{
	BOOLEAN success;

	_r_queuedlock_acquireexclusive (&lock_transaction);
	success = _wfp_clearfamilyfilters_locked ();
	_r_queuedlock_releaseexclusive (&lock_transaction);

	return success;
}

static BOOLEAN _wfp_closeproductengine (
	_In_ BOOLEAN is_exit
)
{
	PITEM_APP app;
	ULONG status;
	BOOLEAN retain = is_exit && family_active && family_static_guids && !family_cleanup_pending && _wfp_keepfamilyfilters ();

	if (!retain && !_wfp_clearfamilyfilters_locked ())
		return FALSE;

	if (!product_engine)
		return TRUE;

	// BFE also removes these permits on a crash or other unexpected exit.
	status = FwpmEngineClose0 (product_engine);

	if (status != ERROR_SUCCESS)
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmEngineClose0", NULL, status);
		return FALSE;
	}

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (product_apps); i++)
	{
		app = (PITEM_APP)_r_obj_getlistitem (product_apps, i);
		app->is_haveerrors = app->is_enabled;
		_r_obj_cleararray (app->guids);
	}

	_r_obj_clearreference ((PVOID_PTR)&product_apps);
	product_engine = NULL;

	return TRUE;
}

BOOLEAN _wfp_clearproductfilters ()
{
	BOOLEAN is_success;

	_r_queuedlock_acquireexclusive (&lock_transaction);
	is_success = _wfp_closeproductengine (FALSE);
	_r_queuedlock_releaseexclusive (&lock_transaction);

	return is_success;
}

// Caller holds lock_transaction. The UI must see a committed permit for the
// event's ALE layer, even if an earlier apply reported success.
BOOLEAN _wfp_apphaspermit_locked (
	_In_ PITEM_APP ptr_app,
	_In_ FWP_DIRECTION direction,
	_In_ ADDRESS_FAMILY af
)
{
	FWPM_FILTER0 *filter;
	PITEM_APP current = NULL;
	HANDLE engine_handle;
	LPCGUID layer, condition;
	BOOLEAN has_permit = FALSE;

	if (af != AF_INET && af != AF_INET6)
		return FALSE;

	if (direction == FWP_DIRECTION_OUTBOUND)
		layer = af == AF_INET ? &FWPM_LAYER_ALE_AUTH_CONNECT_V4 : &FWPM_LAYER_ALE_AUTH_CONNECT_V6;
	else if (direction == FWP_DIRECTION_INBOUND)
		layer = af == AF_INET ? &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4 : &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
	else
		return FALSE;

	if (!ptr_app->is_enabled || ptr_app->is_haveerrors || _r_obj_isempty (ptr_app->guids))
		goto CleanupExit;

	if (!!ptr_app->product_mask != _wfp_ownsproductfilters (ptr_app->guids))
		goto CleanupExit;

	if (ptr_app->product_mask && (direction != FWP_DIRECTION_OUTBOUND || !_app_product_iscurrent (ptr_app)))
		goto CleanupExit;

	current = _app_getappitem (ptr_app->app_hash);

	if (current != ptr_app)
		goto CleanupExit;

	engine_handle = _wfp_getenginehandle ();

	if (_wfp_isproviderinstalled (engine_handle) == INSTALL_DISABLED)
		goto CleanupExit;

	if (ptr_app->type == DATA_APP_SERVICE)
		condition = &FWPM_CONDITION_ALE_USER_ID;
	else if (ptr_app->type == DATA_APP_UWP)
		condition = &FWPM_CONDITION_ALE_PACKAGE_ID;
	else
		condition = &FWPM_CONDITION_ALE_APP_ID;

	for (ULONG_PTR i = 0; i < _r_obj_getarraysize (ptr_app->guids); i++)
	{
		if (FwpmFilterGetByKey0 (engine_handle, (LPCGUID)_r_obj_getarrayitem (ptr_app->guids, i), &filter) != ERROR_SUCCESS)
			continue;

		if (filter->action.type == FWP_ACTION_PERMIT && !(filter->flags & FWPM_FILTER_FLAG_DISABLED) &&
			filter->providerKey && IsEqualGUID (filter->providerKey, &GUID_WfpProvider) &&
			IsEqualGUID (&filter->subLayerKey, &GUID_WfpSublayer) && IsEqualGUID (&filter->layerKey, layer))
		{
			for (UINT32 j = 0; j < filter->numFilterConditions; j++)
			{
				if (filter->filterCondition[j].matchType == FWP_MATCH_EQUAL &&
					IsEqualGUID (&filter->filterCondition[j].fieldKey, condition))
				{
					has_permit = TRUE;
					break;
				}
			}
		}

		FwpmFreeMemory0 ((PVOID_PTR)&filter);

		if (has_permit)
			break;
	}

CleanupExit:

	if (current)
		_r_obj_dereference (current);

	return has_permit;
}

_Ret_maybenull_
PR_STRING _wfp_getlayername (
	_In_ LPCGUID layer_guid
)
{
	LPCGUID layer_guids[] = {
		&FWPM_LAYER_ALE_AUTH_CONNECT_V4,
		&FWPM_LAYER_ALE_AUTH_CONNECT_V6,
		&FWPM_LAYER_ALE_CONNECT_REDIRECT_V4,
		&FWPM_LAYER_ALE_CONNECT_REDIRECT_V6,
		&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
		&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
		&FWPM_LAYER_ALE_AUTH_LISTEN_V4,
		&FWPM_LAYER_ALE_AUTH_LISTEN_V6,
		&FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
		&FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
		&FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
		&FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
		&FWPM_LAYER_INBOUND_TRANSPORT_V4,
		&FWPM_LAYER_INBOUND_TRANSPORT_V6,
		&FWPM_LAYER_IPFORWARD_V4,
		&FWPM_LAYER_IPFORWARD_V6,
		&FWPM_LAYER_INBOUND_ICMP_ERROR_V4,
		&FWPM_LAYER_INBOUND_ICMP_ERROR_V6,
		&FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4,
		&FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6,
	};

	R_STRINGREF layer_names[] = {
		PR_STRINGREF_INIT (L"FWPM_LAYER_ALE_AUTH_CONNECT_V4"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_ALE_AUTH_CONNECT_V6"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_ALE_CONNECT_REDIRECT_V4"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_ALE_CONNECT_REDIRECT_V6"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_ALE_AUTH_LISTEN_V4"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_ALE_AUTH_LISTEN_V6"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_OUTBOUND_TRANSPORT_V4"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_OUTBOUND_TRANSPORT_V6"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_INBOUND_TRANSPORT_V4"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_INBOUND_TRANSPORT_V6"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_IPFORWARD_V4"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_IPFORWARD_V6"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_INBOUND_ICMP_ERROR_V4"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_INBOUND_ICMP_ERROR_V6"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4"),
		PR_STRINGREF_INIT (L"FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6"),
	};

	PR_STRING string;

	C_ASSERT (RTL_NUMBER_OF (layer_guids) == RTL_NUMBER_OF (layer_names));

	for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (layer_guids); i++)
	{
		if (IsEqualGUID (layer_guid, layer_guids[i]))
			return _r_obj_createstring2 (&layer_names[i]);
	}

	_r_str_fromguid (&string, layer_guid, TRUE);

	return string;
}

static BOOLEAN _wfp_addpolicyobjects (
	_In_ HANDLE engine_handle
)
{
	FWPM_PROVIDER0 provider = {0};
	FWPM_SUBLAYER0 sublayer = {0};
	ULONG status;

	provider.displayData.name = _r_app_getname ();
	provider.displayData.description = _r_app_getname ();
	provider.providerKey = GUID_WfpProvider;

	if (!config.is_filterstemporary)
		provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;

	status = FwpmProviderAdd0 (engine_handle, &provider, NULL);

	if (status != ERROR_SUCCESS)
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmProviderAdd0", NULL, status);

		return FALSE;
	}

	sublayer.displayData.name = _r_app_getname ();
	sublayer.displayData.description = _r_app_getname ();
	sublayer.providerKey = (LPGUID)&GUID_WfpProvider;
	sublayer.subLayerKey = GUID_WfpSublayer;
	sublayer.weight = (UINT16)_r_config_getlong (L"SublayerWeight", FWW_SUBLAYER, NULL);

	if (!config.is_filterstemporary)
		sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;

	status = FwpmSubLayerAdd0 (engine_handle, &sublayer, NULL);

	if (status != ERROR_SUCCESS)
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmSubLayerAdd0", NULL, status);

		return FALSE;
	}

	return TRUE;
}

static VOID _wfp_initializeoptions (
	_In_opt_ HWND hwnd,
	_In_ HANDLE engine_handle
)
{
	FWP_VALUE0 *fwp_query = NULL, val;
	ULONG status;

	_r_queuedlock_acquireexclusive (&lock_transaction);

	// dropped packets logging (win7+)
	if (!config.is_neteventset)
	{
		// query net events state
		config.is_neteventenabled = FALSE;

		status = FwpmEngineGetOption0 (engine_handle, FWPM_ENGINE_COLLECT_NET_EVENTS, &fwp_query);

		if (status == ERROR_SUCCESS && fwp_query)
		{
			config.is_neteventenabled = (fwp_query->type == FWP_UINT32) && (!!fwp_query->uint32);

			FwpmFreeMemory0 ((PVOID_PTR)&fwp_query);
		}

		// enable net events (if it is disabled)
		if (config.is_neteventenabled)
		{
			config.is_neteventset = TRUE;
		}
		else
		{
			RtlZeroMemory (&val, sizeof (FWP_VALUE0));

			val.type = FWP_UINT32;
			val.uint32 = TRUE;

			status = FwpmEngineSetOption0 (engine_handle, FWPM_ENGINE_COLLECT_NET_EVENTS, &val);

			if (status != ERROR_SUCCESS)
			{
				_r_log (LOG_LEVEL_ERROR, NULL, L"FwpmEngineSetOption0", L"FWPM_ENGINE_COLLECT_NET_EVENTS", status);
			}
			else
			{
				config.is_neteventset = TRUE;
			}
		}

		if (config.is_neteventset)
			_wfp_logsetoption (engine_handle);
	}

	// enables inbound or forward packet queuing independently. when enabled, the system is able to evenly distribute cpu load to multiple cpus for site-to-site ipsec tunnel scenarios. (win8+)
	if (_r_sys_isosversiongreaterorequal (WINDOWS_8) && _r_config_getboolean (L"IsPacketQueuingEnabled", TRUE, NULL))
	{
		RtlZeroMemory (&val, sizeof (FWP_VALUE0));

		val.type = FWP_UINT32;
		val.uint32 = FWPM_ENGINE_OPTION_PACKET_QUEUE_INBOUND | FWPM_ENGINE_OPTION_PACKET_QUEUE_FORWARD;

		status = FwpmEngineSetOption0 (engine_handle, FWPM_ENGINE_PACKET_QUEUING, &val);

		if (status != ERROR_SUCCESS)
			_r_log (LOG_LEVEL_WARNING, NULL, L"FwpmEngineSetOption0", L"FWPM_ENGINE_PACKET_QUEUING", status);
	}

	_r_queuedlock_releaseexclusive (&lock_transaction);

	if (config.is_neteventset)
		_wfp_logsubscribe (hwnd, engine_handle);
}

BOOLEAN _wfp_transact_start (
	_In_ HANDLE engine_handle,
	_In_ LPCWSTR file_name,
	_In_ ULONG line
)
{
	ULONG status;

	status = FwpmTransactionBegin0 (engine_handle, 0);

	if (status != ERROR_SUCCESS)
	{
		_r_log_v (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmTransactionBegin0", status, L"%s:%d", DBG_ARG_VAR);

		return FALSE;
	}

	return TRUE;
}

BOOLEAN _wfp_transact_commit (
	_In_ HANDLE engine_handle,
	_In_ LPCWSTR file_name,
	_In_ ULONG line
)
{
	ULONG status;

	status = FwpmTransactionCommit0 (engine_handle);

	if (status != ERROR_SUCCESS)
	{
		_r_log_v (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmTransactionCommit0", status, L"%s:%d", DBG_ARG_VAR);

		FwpmTransactionAbort0 (engine_handle);

		return FALSE;
	}

	return TRUE;
}

BOOLEAN _wfp_deletefilter (
	_In_ HANDLE engine_handle,
	_In_ LPCGUID filter_id,
	_In_ LPCWSTR file_name,
	_In_ ULONG line
)
{
	PR_STRING string;
	ULONG status;

	status = FwpmFilterDeleteByKey0 (engine_handle, filter_id);

	if (status != ERROR_SUCCESS && status != FWP_E_FILTER_NOT_FOUND)
	{
		_r_str_fromguid (&string, filter_id, TRUE);

		_r_log_v (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmFilterDeleteByKey0", status, L"%s:%d (%s)", DBG_ARG_VAR, _r_obj_getstringordefault (string, L"<unknown filter>"));

		if (string)
			_r_obj_dereference (string);

		return FALSE;
	}

	return TRUE;
}

_Ret_maybenull_
FORCEINLINE static LPCWSTR _wfp_filtertypetostring (
	_In_ ENUM_TYPE_DATA filter_type
)
{
	switch (filter_type)
	{
		case DATA_APP_REGULAR:
		case DATA_APP_DEVICE:
		case DATA_APP_NETWORK:
		case DATA_APP_PICO:
		case DATA_APP_SERVICE:
		case DATA_APP_UWP:
		case DATA_FILTER_STORE_FAMILY:
		{
			return L"App";
		}

		case DATA_RULE_BLOCKLIST:
		{
			return L"Blocklist";
		}

		case DATA_RULE_SYSTEM:
		{
			return L"System rule";
		}

		case DATA_RULE_SYSTEM_USER:
		case DATA_RULE_USER:
		{
			return L"User rule";
		}

		case DATA_FILTER_GENERAL:
		{
			return L"Internal";
		}

		default:
		{
			return NULL;
		}
	}
}

static VOID _wfp_setfilterlifetime (
	_Inout_ FWPM_FILTER0 *filter,
	_In_ HANDLE engine_handle,
	_In_ ENUM_TYPE_DATA type
)
{
	// Static Store filters survive a process restart but expire when BFE
	// stops. Tag both permits and exclusions for subsequent revocation.
	if (engine_handle == product_engine || engine_handle == family_engine)
		return;

	if (type == DATA_FILTER_STORE_FAMILY)
	{
		filter->providerData.data = (PBYTE)&family_tag;
		filter->providerData.size = sizeof (family_tag);
	}
	else if (!config.is_filterstemporary)
	{
		filter->flags |= FWPM_FILTER_FLAG_PERSISTENT;
	}
}

ULONG _wfp_createfilter (
	_In_ HANDLE engine_handle,
	_In_ ENUM_TYPE_DATA type,
	_In_opt_ LPCWSTR filter_name,
	_In_reads_opt_ (count) FWPM_FILTER_CONDITION0 *lpcond,
	_In_ UINT32 count,
	_In_ LPCGUID layer_id,
	_In_opt_ LPCGUID callout_id,
	_In_ UINT8 weight,
	_In_ FWP_ACTION_TYPE action,
	_In_ UINT32 flags,
	_Inout_opt_ PR_ARRAY guids
)
{
	FWPM_FILTER0 filter = {0};
	WCHAR filter_description[0x80];
	PR_STRING layer_name;
	LPCWSTR filter_type;
	UINT64 filter_id;
	ULONG status;

	// generate filter guid
	_r_math_generateguid (&filter.filterKey);

	filter_type = _wfp_filtertypetostring (type);

	if (filter_type && filter_name)
	{
		_r_str_printf (filter_description, RTL_NUMBER_OF (filter_description), L"%s\\%s", filter_type, filter_name);
	}
	else if (filter_name)
	{
		_r_str_copy (filter_description, RTL_NUMBER_OF (filter_description), filter_name);
	}
	else
	{
		_r_str_copy (filter_description, RTL_NUMBER_OF (filter_description), L"<no name>");
	}

	// clear filter action right
	if ((weight == FWW_IMPORTANT) || (action == FWP_ACTION_BLOCK) || (action == FWP_ACTION_CALLOUT_TERMINATING))
		filter.flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;

	// set filter flags
	if ((flags & FWPM_FILTER_FLAG_BOOTTIME) == 0)
	{
		_wfp_setfilterlifetime (&filter, engine_handle, type);

		// filter is indexed to help enable faster lookup during classification (win8+)
		if (_r_sys_isosversiongreaterorequal (WINDOWS_8))
			filter.flags |= FWPM_FILTER_FLAG_INDEXED;
	}

	if (flags)
		filter.flags |= flags;

	filter.displayData.name = _r_app_getname ();
	filter.displayData.description = filter_description;

	RtlCopyMemory (&filter.subLayerKey, &GUID_WfpSublayer, sizeof (GUID));
	RtlCopyMemory (&filter.layerKey, layer_id, sizeof (GUID));

	if (callout_id)
		RtlCopyMemory (&filter.action.calloutKey, callout_id, sizeof (GUID));

	filter.providerKey = (LPGUID)&GUID_WfpProvider;
	filter.weight.type = FWP_UINT8;
	filter.weight.uint8 = weight;
	filter.action.type = action;

	if (count)
	{
		filter.numFilterConditions = count;
		filter.filterCondition = lpcond;
	}

	status = FwpmFilterAdd0 (engine_handle, &filter, NULL, &filter_id);

	if (status == ERROR_SUCCESS)
	{
		if (guids)
			_r_obj_addarrayitem (guids, &filter.filterKey, NULL);
	}
	else
	{
		layer_name = _wfp_getlayername (layer_id);

		_r_log_v (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmFilterAdd0", status, L"%s\\%s", _r_obj_getstringordefault (layer_name, L"<unknown layer>"), filter.displayData.description);

		if (layer_name)
			_r_obj_dereference (layer_name);
	}

	return status;
}

VOID _wfp_clearfilter_ids ()
{
	PITEM_APP ptr_app = NULL;
	PITEM_RULE ptr_rule;
	ULONG_PTR enum_key = 0;

	// clear common filters
	_r_obj_cleararray (filter_ids);

	// clear apps filters
	_r_queuedlock_acquireshared (&lock_apps);

	while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&ptr_app, NULL, &enum_key))
	{
		ptr_app->is_haveerrors = FALSE;

		_r_obj_cleararray (ptr_app->guids);
	}

	_r_queuedlock_releaseshared (&lock_apps);

	// clear rules filters
	_r_queuedlock_acquireshared (&lock_rules);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (rules_list); i++)
	{
		ptr_rule = (PITEM_RULE)_r_obj_getlistitem (rules_list, i);

		if (!ptr_rule)
			continue;

		ptr_rule->is_haveerrors = FALSE;

		_r_obj_cleararray (ptr_rule->guids);
	}

	_r_queuedlock_releaseshared (&lock_rules);
}

static VOID _wfp_securefilterarray (
	_In_ HANDLE engine_handle,
	_In_ PR_ARRAY guids,
	_In_ BOOLEAN is_secure,
	_In_ LPCWSTR file_name,
	_In_ ULONG line
)
{
	for (ULONG_PTR i = 0; i < _r_obj_getarraysize (guids); i++)
		_app_setfiltersecurity (engine_handle, (LPCGUID)_r_obj_getarrayitem (guids, i), is_secure, DBG_ARG_VAR);
}

static BOOLEAN _wfp_deletefilterarray (
	_In_ HANDLE engine_handle,
	_In_ PR_ARRAY guids,
	_In_ LPCWSTR file_name,
	_In_ ULONG line
)
{
	for (ULONG_PTR i = 0; i < _r_obj_getarraysize (guids); i++)
	{
		if (!_wfp_deletefilter (engine_handle, (LPCGUID)_r_obj_getarrayitem (guids, i), DBG_ARG_VAR))
			return FALSE;
	}

	return TRUE;
}

BOOLEAN _wfp_destroyfilters_array (
	_In_ HANDLE engine_handle,
	_Inout_ PR_ARRAY guids,
	_In_ LPCWSTR file_name,
	_In_ ULONG line,
	_In_ BOOLEAN is_locked
)
{
	BOOLEAN is_success = TRUE;
	ULONG_PTR product_index;

	if (!is_locked)
		_r_queuedlock_acquireexclusive (&lock_transaction);

	product_index = _wfp_findproductfilters (guids);

	if (product_index != SIZE_MAX)
		engine_handle = product_engine;

	if (!_r_obj_isempty (guids))
	{
		_wfp_securefilterarray (engine_handle, guids, FALSE, DBG_ARG_VAR);

		is_success = _wfp_transact_start (engine_handle, DBG_ARG_VAR);

		if (is_success)
		{
			if (_wfp_deletefilterarray (engine_handle, guids, DBG_ARG_VAR))
			{
				is_success = _wfp_transact_commit (engine_handle, DBG_ARG_VAR);
			}
			else
			{
				FwpmTransactionAbort0 (engine_handle);
				is_success = FALSE;
			}
		}

		if (is_success)
		{
			_r_obj_cleararray (guids);
		}
		else
		{
			_wfp_securefilterarray (engine_handle, guids, TRUE, DBG_ARG_VAR);
		}
	}

	if (is_success && product_index != SIZE_MAX)
		_r_obj_removelistitem (product_apps, product_index);

	if (!is_locked)
		_r_queuedlock_releaseexclusive (&lock_transaction);

	return is_success;
}

// Optional extra restriction for registered desktop images. The condition
// is a security descriptor evaluated against the package claim, not a SID.
// Only use it when the OS exposes the field on BOTH outbound ALE layers.
static BOOLEAN _wfp_hasfamilyfield (
	_In_ HANDLE engine_handle,
	_In_ LPCGUID layer_id
)
{
	FWPM_LAYER0 *layer;
	BOOLEAN found = FALSE;

	if (FwpmLayerGetByKey0 (engine_handle, layer_id, &layer) != ERROR_SUCCESS)
		return FALSE;

	for (UINT32 i = 0; i < layer->numFields; i++)
	{
		if (IsEqualGUID (layer->field[i].fieldKey, &FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME))
		{
			found = TRUE;
			break;
		}
	}

	FwpmFreeMemory0 ((PVOID_PTR)&layer);
	return found;
}

// A manual app block normally removes a permit and relies on default deny.
// Give it a higher-weight, family-scoped exception to the new permit. User
// rules still run first, including endpoint-specific allows and blocks.
static BOOLEAN _wfp_addfamilypair (
	_In_ HANDLE engine_handle,
	_In_ FWP_BYTE_BLOB *descriptor,
	_In_opt_ FWP_BYTE_BLOB *excluded,
	_Inout_ PR_ARRAY guids
)
{
	LPCGUID layers[] = {&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V6};
	FWPM_FILTER_CONDITION0 conditions[2] = {0};
	ULONG count = 0;

	if (excluded)
	{
		conditions[count].fieldKey = FWPM_CONDITION_ALE_APP_ID;
		conditions[count].matchType = FWP_MATCH_EQUAL;
		conditions[count].conditionValue.type = FWP_BYTE_BLOB_TYPE;
		conditions[count++].conditionValue.byteBlob = excluded;
	}

	conditions[count].fieldKey = FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME;
	conditions[count].matchType = FWP_MATCH_EQUAL;
	conditions[count].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
	conditions[count++].conditionValue.sd = descriptor;

	for (ULONG i = 0; i < RTL_NUMBER_OF (layers); i++)
	{
		if (_wfp_createfilter (engine_handle, DATA_FILTER_STORE_FAMILY, PRODUCT_CODEX_FAMILY, conditions, count,
			layers[i], NULL, excluded ? FWW_RULE_SYSTEM : FWW_APP,
			excluded ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT, 0, guids) != ERROR_SUCCESS)
			return FALSE;
	}

	return TRUE;
}

static BOOLEAN _wfp_buildfamilyfilters (
	_In_ HANDLE engine_handle,
	_In_ PR_LIST exclusions,
	_Inout_ PR_ARRAY guids
)
{
	FWP_BYTE_BLOB descriptor = {0};
	BOOLEAN success = FALSE;

	if (!ConvertStringSecurityDescriptorToSecurityDescriptorW (PRODUCT_CODEX_DESCRIPTOR,
		SDDL_REVISION_1, (PSECURITY_DESCRIPTOR *)&descriptor.data, (PULONG)&descriptor.size))
		return FALSE;

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (exclusions); i++)
	{
		if (!_wfp_addfamilypair (engine_handle, &descriptor, _r_obj_getlistitem (exclusions, i), guids))
			goto CleanupExit;
	}

	success = _wfp_addfamilypair (engine_handle, &descriptor, NULL, guids);

CleanupExit:

	LocalFree (descriptor.data);
	return success;
}

// Keep policy checks and path resolution outside the BFE transaction. An
// unresolved exclusion must never become an unqualified family permission.
static BOOLEAN _wfp_familyexclusions (
	_Inout_ PR_LIST exclusions,
	_In_ BOOLEAN rebuilding
)
{
	PITEM_APP app;
	FWP_BYTE_BLOB *id;
	ULONG_PTR key = 0;
	BOOLEAN success = TRUE;
	PR_LIST apps;

	if (!_app_product_familyallowed (rebuilding) ||
		!_wfp_hasfamilyfield (_wfp_getenginehandle (), &FWPM_LAYER_ALE_AUTH_CONNECT_V4) ||
		!_wfp_hasfamilyfield (_wfp_getenginehandle (), &FWPM_LAYER_ALE_AUTH_CONNECT_V6))
		return FALSE;

	apps = _r_obj_createlist (16, &_r_obj_dereference);
	_r_queuedlock_acquireshared (&lock_apps);

	while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&app, NULL, &key))
		_r_obj_addlistitem (apps, _r_obj_reference (app), NULL);

	_r_queuedlock_releaseshared (&lock_apps);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (apps); i++)
	{
		app = _r_obj_getlistitem (apps, i);

		// Expiry removes the timed allow asynchronously. Keep the family
		// session closed until the resulting block can be included.
		if (app->timer || _app_istimerset (app))
		{
			success = FALSE;
			break;
		}

		if (!_app_product_familyexcluded (app))
			continue;

		if (app->type != DATA_APP_REGULAR || _r_obj_isstringempty (app->original_path) ||
			!NT_SUCCESS (_FwpmGetAppIdFromFileName1 ((PVOID_PTR)&id, app->original_path, app->type, TRUE)))
		{
			success = FALSE;
			break;
		}

		_r_obj_addlistitem (exclusions, id, NULL);
	}

	_r_obj_dereference (apps);
	return success;
}

static VOID _wfp_freefamilyexclusions (
	_In_ PR_LIST exclusions
)
{
	FWP_BYTE_BLOB *id;

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (exclusions); i++)
	{
		id = _r_obj_getlistitem (exclusions, i);
		ByteBlobFree ((PVOID_PTR)&id);
	}

	_r_obj_dereference (exclusions);
}

// The UI calls this after full application or a selection change. Store
// registration changes do not replace an already installed family policy.
VOID _wfp_syncfamilyfilters ()
{
	FWPM_SESSION0 session = {0};
	HANDLE engine_handle;
	PR_LIST exclusions;
	PR_ARRAY guids;
	ULONG status;

	_r_queuedlock_acquireshared (&lock_profile);
	_r_queuedlock_acquireexclusive (&lock_transaction);

	if (_InterlockedCompareExchange (&wfp_pending, 0, 0))
		goto CleanupExit;

	if (family_cleanup_pending && !_wfp_clearfamilyfilters_locked ())
		goto CleanupExit;

	if (!(_app_product_getmask () & PRODUCT_STORE_FAMILY) || !family_initialized ||
		family_engine || family_static_guids || !_wfp_isfiltersinstalled ())
		goto CleanupExit;

	exclusions = _r_obj_createlist (4, NULL);
	guids = _r_obj_createarray (sizeof (GUID), 4, NULL);

	if (!_wfp_familyexclusions (exclusions, FALSE))
		goto FreeLists;

	if (_wfp_keepfamilyfilters ())
	{
		engine_handle = _wfp_getenginehandle ();
	}
	else
	{
		session.displayData.name = _r_app_getname ();
		session.flags = FWPM_SESSION_FLAG_DYNAMIC;
		session.txnWaitTimeoutInMSec = TRANSACTION_TIMEOUT;
		status = FwpmEngineOpen0 (NULL, RPC_C_AUTHN_DEFAULT, NULL, &session, &family_engine);

		if (status != ERROR_SUCCESS)
		{
			family_engine = NULL;
			_r_log (LOG_LEVEL_ERROR, NULL, L"FwpmEngineOpen0", PRODUCT_CODEX_FAMILY, status);
			goto FreeLists;
		}

		engine_handle = family_engine;
	}

	if (!_wfp_transact_start (engine_handle, DBG_ARG))
		goto CloseSession;

	if (!_wfp_buildfamilyfilters (engine_handle, exclusions, guids))
	{
		FwpmTransactionAbort0 (engine_handle);
		goto CloseSession;
	}

	if (!_wfp_transact_commit (engine_handle, DBG_ARG))
		goto CloseSession;

	if (!family_engine)
		family_static_guids = _r_obj_reference (guids);

	_InterlockedExchange (&family_active, TRUE);
	_wfp_securefilterarray (engine_handle, guids, TRUE, DBG_ARG);
	goto FreeLists;

CloseSession:

	_wfp_clearfamilyfilters_locked ();

FreeLists:

	_r_obj_dereference (guids);
	_wfp_freefamilyexclusions (exclusions);

CleanupExit:

	_r_queuedlock_releaseexclusive (&lock_transaction);
	_r_queuedlock_releaseshared (&lock_profile);
}

static ULONG _wfp_createrulefilter (
	_In_ HANDLE engine_handle,
	_In_ ENUM_TYPE_DATA filter_type,
	_In_opt_ LPCWSTR filter_name,
	_In_opt_ ULONG app_hash,
	_In_opt_ PITEM_APP expected_app,
	_In_opt_ PITEM_FILTER_CONFIG filter_config,
	_In_opt_ PCR_STRINGREF rule_remote,
	_In_opt_ PCR_STRINGREF rule_local,
	_In_ UINT8 weight,
	_In_ FWP_ACTION_TYPE action,
	_In_ UINT32 flags,
	_Inout_opt_ PR_ARRAY guids
)
{
	PCR_STRINGREF rules[] = {rule_remote, rule_local};
	FWPM_FILTER_CONDITION0 fwfc[0x08] = {0};
	FWP_BYTE_BLOB *byte_blob = NULL, *app_id = NULL;
	FWP_BYTE_BLOB family = {0};
	PITEM_APP ptr_app = NULL;
	FWP_DIRECTION direction;
	ITEM_ADDRESS addresses[RTL_NUMBER_OF (rules)];
	PITEM_ADDRESS address;
	ADDRESS_FAMILY af, requested_af, address_af;
	UINT32 count = 0;
	UINT8 protocol;
	ULONG result = ERROR_INVALID_DATA;
	NTSTATUS status;

	if (filter_config)
	{
		direction = filter_config->direction;
		protocol = filter_config->protocol;
		requested_af = filter_config->af;
	}
	else
	{
		direction = FWP_DIRECTION_MAX;
		protocol = 0;
		requested_af = AF_UNSPEC;
	}

	af = AF_UNSPEC;

	// set path condition
	if (app_hash)
	{
		ptr_app = _app_getappitem (app_hash);

		if (!ptr_app || (expected_app && expected_app != ptr_app) || _r_obj_isstringempty (ptr_app->original_path))
		{
			_r_log_v (LOG_LEVEL_WARNING, NULL, TEXT (__FUNCTION__), STATUS_NOT_FOUND, L"App \"%" TEXT (PR_ULONG) L"\" was not found!", app_hash);

			result = ERROR_NOT_FOUND;

			goto CleanupExit;
		}

		if (expected_app && (engine_handle == product_engine || ptr_app->auto_owner))
		{
			ULONG attributes = GetFileAttributesW (ptr_app->original_path->buffer);

			// Do not synthesize an automatic permit from just a drive root.
			if (ptr_app->type != DATA_APP_REGULAR || attributes == INVALID_FILE_ATTRIBUTES ||
				(attributes & FILE_ATTRIBUTE_DIRECTORY) ||
				FwpmGetAppIdFromFileName0 (ptr_app->original_path->buffer, &app_id) != ERROR_SUCCESS ||
				!app_id || !app_id->size)
			{
				result = ERROR_NOT_FOUND;
				goto CleanupExit;
			}

			fwfc[count].fieldKey = FWPM_CONDITION_ALE_APP_ID;
			fwfc[count].matchType = FWP_MATCH_EQUAL;
			fwfc[count].conditionValue.type = FWP_BYTE_BLOB_TYPE;
			fwfc[count].conditionValue.byteBlob = app_id;
			count += 1;

			if (ptr_app->product_mask == PRODUCT_DESKTOP &&
				_r_config_getboolean (L"IsProductPackageFamilyEnabled", FALSE, NULL) &&
				_wfp_hasfamilyfield (engine_handle, &FWPM_LAYER_ALE_AUTH_CONNECT_V4) &&
				_wfp_hasfamilyfield (engine_handle, &FWPM_LAYER_ALE_AUTH_CONNECT_V6))
			{
				if (!ConvertStringSecurityDescriptorToSecurityDescriptorW (
					PRODUCT_CODEX_DESCRIPTOR,
					SDDL_REVISION_1, (PSECURITY_DESCRIPTOR *)&family.data, &family.size))
				{
					result = GetLastError ();
					goto CleanupExit;
				}

				fwfc[count].fieldKey = FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME;
				fwfc[count].matchType = FWP_MATCH_EQUAL;
				fwfc[count].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
				fwfc[count].conditionValue.sd = &family;
				count += 1;
			}
		}
		else if (ptr_app->type == DATA_APP_SERVICE) // windows service
		{
			if (ptr_app->bytes)
			{
				ByteBlobAlloc ((PVOID_PTR)&byte_blob, ptr_app->bytes->buffer, RtlLengthSecurityDescriptor (ptr_app->bytes->buffer));

				fwfc[count].fieldKey = FWPM_CONDITION_ALE_USER_ID;
				fwfc[count].matchType = FWP_MATCH_EQUAL;
				fwfc[count].conditionValue.type = FWP_SECURITY_DESCRIPTOR_TYPE;
				fwfc[count].conditionValue.sd = byte_blob;

				count += 1;
			}
			else
			{
				_r_log (LOG_LEVEL_ERROR, NULL, TEXT (__FUNCTION__), _r_obj_getstring (ptr_app->original_path), STATUS_NOT_FOUND);

				result = ERROR_NOT_FOUND;

				goto CleanupExit;
			}
		}
		else if (ptr_app->type == DATA_APP_UWP) // uwp app (win8+)
		{
			if (ptr_app->bytes)
			{
				//ByteBlobAlloc ((PVOID_PTR)&byte_blob, ptr_app->bytes->buffer, ptr_app->bytes->length);

				fwfc[count].fieldKey = FWPM_CONDITION_ALE_PACKAGE_ID;
				fwfc[count].matchType = FWP_MATCH_EQUAL;
				fwfc[count].conditionValue.type = FWP_SID;
				fwfc[count].conditionValue.sid = (SID*)ptr_app->bytes->buffer;

				count += 1;
			}
			else
			{
				_r_log (LOG_LEVEL_ERROR, NULL, TEXT (__FUNCTION__), _r_obj_getstring (ptr_app->original_path), STATUS_NOT_FOUND);

				result = ERROR_NOT_FOUND;

				goto CleanupExit;
			}
		}
		else
		{
			status = _FwpmGetAppIdFromFileName1 ((PVOID_PTR)&byte_blob, ptr_app->original_path, ptr_app->type, FALSE);

			if (NT_SUCCESS (status))
			{
				fwfc[count].fieldKey = FWPM_CONDITION_ALE_APP_ID;
				fwfc[count].matchType = FWP_MATCH_EQUAL;
				fwfc[count].conditionValue.type = FWP_BYTE_BLOB_TYPE;
				fwfc[count].conditionValue.byteBlob = byte_blob;

				count += 1;
			}
			else
			{
				// do not log file not found to error log
				if (status != STATUS_OBJECT_NAME_NOT_FOUND && status != STATUS_OBJECT_PATH_NOT_FOUND)
					_r_log (LOG_LEVEL_ERROR, NULL, L"FwpmGetAppIdFromFileName", _r_obj_getstring (ptr_app->original_path), status);

				result = ERROR_NOT_FOUND;

				goto CleanupExit;
			}
		}
	}

	// Keep each endpoint's address and any IPv6 range bounds alive until WFP copies them.
	for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (rules); i++)
	{
		if (_r_obj_isstringempty (rules[i]))
			continue;

		address = &addresses[i];

		if (!_app_parserulestring (rules[i], address))
			goto CleanupExit;

		if (address->type == DATA_TYPE_IP)
		{
			if (address->format == NET_ADDRESS_IPV4)
			{
				address_af = AF_INET;
			}
			else if (address->format == NET_ADDRESS_IPV6)
			{
				address_af = AF_INET6;
			}
			else
			{
				goto CleanupExit;
			}

			if (af != AF_UNSPEC && af != address_af)
			{
				result = ERROR_NOT_SUPPORTED;

				goto CleanupExit;
			}

			af = address_af;
			fwfc[count].fieldKey = (i == 0) ? FWPM_CONDITION_IP_REMOTE_ADDRESS : FWPM_CONDITION_IP_LOCAL_ADDRESS;
		}
		else if (address->type == DATA_TYPE_PORT)
		{
			fwfc[count].fieldKey = (i == 0) ? FWPM_CONDITION_IP_REMOTE_PORT : FWPM_CONDITION_IP_LOCAL_PORT;
		}
		else
		{
			goto CleanupExit;
		}

		if (address->is_range)
		{
			fwfc[count].matchType = FWP_MATCH_RANGE;
			fwfc[count].conditionValue.type = FWP_RANGE_TYPE;
			fwfc[count].conditionValue.rangeValue = &address->range;
		}
		else
		{
			fwfc[count].matchType = FWP_MATCH_EQUAL;

			if (address->type == DATA_TYPE_PORT)
			{
				fwfc[count].conditionValue.type = FWP_UINT16;
				fwfc[count].conditionValue.uint16 = address->port;
			}
			else if (af == AF_INET)
			{
				fwfc[count].conditionValue.type = FWP_V4_ADDR_MASK;
				fwfc[count].conditionValue.v4AddrMask = &address->addr4;
			}
			else
			{
				fwfc[count].conditionValue.type = FWP_V6_ADDR_MASK;
				fwfc[count].conditionValue.v6AddrMask = &address->addr6;
			}
		}

		count += 1;

		if (address->type == DATA_TYPE_IP && address->port)
		{
			fwfc[count].fieldKey = (i == 0) ? FWPM_CONDITION_IP_REMOTE_PORT : FWPM_CONDITION_IP_LOCAL_PORT;
			fwfc[count].matchType = FWP_MATCH_EQUAL;
			fwfc[count].conditionValue.type = FWP_UINT16;
			fwfc[count].conditionValue.uint16 = address->port;

			count += 1;
		}
	}

	if (requested_af != AF_UNSPEC)
	{
		if (af != AF_UNSPEC && af != requested_af)
		{
			result = ERROR_NOT_SUPPORTED;

			goto CleanupExit;
		}

		af = requested_af;
	}

	if ((direction != FWP_DIRECTION_OUTBOUND && direction != FWP_DIRECTION_INBOUND && direction != FWP_DIRECTION_MAX) ||
		(af != AF_UNSPEC && af != AF_INET && af != AF_INET6))
	{
		goto CleanupExit;
	}

	// set protocol condition
	if (protocol)
	{
		fwfc[count].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
		fwfc[count].matchType = FWP_MATCH_EQUAL;
		fwfc[count].conditionValue.type = FWP_UINT8;
		fwfc[count].conditionValue.uint8 = protocol;

		count += 1;
	}

	result = ERROR_SUCCESS;

	if (direction == FWP_DIRECTION_OUTBOUND || direction == FWP_DIRECTION_MAX)
	{
		if (af == AF_INET || af == AF_UNSPEC)
			result = _wfp_createfilter (engine_handle, filter_type, filter_name, fwfc, count, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL, weight, action, flags, guids);

		if (result == ERROR_SUCCESS && (af == AF_INET6 || af == AF_UNSPEC))
			result = _wfp_createfilter (engine_handle, filter_type, filter_name, fwfc, count, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, NULL, weight, action, flags, guids);
	}

	if (result == ERROR_SUCCESS && (direction == FWP_DIRECTION_INBOUND || direction == FWP_DIRECTION_MAX))
	{
		if (af == AF_INET || af == AF_UNSPEC)
			result = _wfp_createfilter (engine_handle, filter_type, filter_name, fwfc, count, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NULL, weight, action, flags, guids);

		if (result == ERROR_SUCCESS && (af == AF_INET6 || af == AF_UNSPEC))
			result = _wfp_createfilter (engine_handle, filter_type, filter_name, fwfc, count, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, weight, action, flags, guids);
	}

CleanupExit:

	if (family.data)
		LocalFree (family.data);

	if (app_id)
		FwpmFreeMemory0 ((PVOID_PTR)&app_id);

	if (byte_blob)
		ByteBlobFree ((PVOID_PTR)&byte_blob);

	if (ptr_app)
		_r_obj_dereference (ptr_app);

	return result;
}

static ULONG _wfp_buildrulefilters (
	_In_ HANDLE engine_handle,
	_In_ PITEM_RULE ptr_rule,
	_Inout_ PR_ARRAY guids
)
{
	R_STRINGREF local_remaining_part, remote_remaining_part, rule_local_part, rule_remote_part;
	LPCWSTR rule_name;
	ULONG_PTR enum_key;
	ULONG hash_code;
	ULONG status;
	BOOLEAN is_added = FALSE, is_unavailable = FALSE;

	if (!ptr_rule->is_enabled)
		return ERROR_SUCCESS;

	rule_name = _r_obj_getstring (ptr_rule->name);

	if (!_r_obj_isstringempty (ptr_rule->rule_remote))
	{
		_r_str_splitatchar (&ptr_rule->rule_remote->sr, DIVIDER_RULE[0], &rule_remote_part, &remote_remaining_part);
	}
	else
	{
		_r_obj_initializestringrefempty (&remote_remaining_part);
		_r_obj_initializestringrefempty (&rule_remote_part);
	}

	if (!_r_obj_isstringempty (ptr_rule->rule_local))
	{
		_r_str_splitatchar (&ptr_rule->rule_local->sr, DIVIDER_RULE[0], &rule_local_part, &local_remaining_part);
	}
	else
	{
		_r_obj_initializestringrefempty (&local_remaining_part);
		_r_obj_initializestringrefempty (&rule_local_part);
	}

	while (TRUE)
	{
		if ((!_r_obj_isstringempty (ptr_rule->rule_remote) && rule_remote_part.length == 0) ||
			(!_r_obj_isstringempty (ptr_rule->rule_local) && rule_local_part.length == 0))
		{
			return ERROR_INVALID_DATA;
		}

		// apply rules for kernel drivers (System)
		if (ptr_rule->is_fordriver)
		{
			status = _wfp_createrulefilter (engine_handle, ptr_rule->type, rule_name, config.ntoskrnl_hash, NULL, &ptr_rule->config, &rule_remote_part, &rule_local_part, ptr_rule->weight, ptr_rule->action, 0, guids);

			if (status == ERROR_SUCCESS)
				is_added = TRUE;
			else if (status == ERROR_NOT_FOUND)
				is_unavailable = TRUE;
			else if (status != ERROR_NOT_SUPPORTED)
				return status;
		}

		// apply rules for service host (svchost)
		if (ptr_rule->is_forservice)
		{
			status = _wfp_createrulefilter (engine_handle, ptr_rule->type, rule_name, config.svchost_hash, NULL, &ptr_rule->config, &rule_remote_part, &rule_local_part, ptr_rule->weight, ptr_rule->action, 0, guids);

			if (status == ERROR_SUCCESS)
				is_added = TRUE;
			else if (status == ERROR_NOT_FOUND)
				is_unavailable = TRUE;
			else if (status != ERROR_NOT_SUPPORTED)
				return status;
		}

		if (!_r_obj_isempty (ptr_rule->apps))
		{
			enum_key = 0;

			while (_r_obj_enumhashtable (ptr_rule->apps, NULL, &hash_code, &enum_key))
			{
				if ((ptr_rule->is_fordriver || ptr_rule->is_forservice) && _app_issystemhash (hash_code))
					continue;

				status = _wfp_createrulefilter (engine_handle, ptr_rule->type, rule_name, hash_code, NULL, &ptr_rule->config, &rule_remote_part, &rule_local_part, ptr_rule->weight, ptr_rule->action, 0, guids);

				if (status == ERROR_SUCCESS)
					is_added = TRUE;
				else if (status == ERROR_NOT_FOUND)
					is_unavailable = TRUE;
				else if (status != ERROR_NOT_SUPPORTED)
					return status;
			}
		}
		else if (!ptr_rule->is_fordriver && !ptr_rule->is_forservice)
		{
			status = _wfp_createrulefilter (engine_handle, ptr_rule->type, rule_name, 0, NULL, &ptr_rule->config, &rule_remote_part, &rule_local_part, ptr_rule->weight, ptr_rule->action, 0, guids);

			if (status == ERROR_SUCCESS)
				is_added = TRUE;
			else if (status == ERROR_NOT_FOUND)
				is_unavailable = TRUE;
			else if (status != ERROR_NOT_SUPPORTED)
				return status;
		}

		if (remote_remaining_part.length == 0 && local_remaining_part.length == 0)
			break;

		if (remote_remaining_part.length != 0)
			_r_str_splitatchar (&remote_remaining_part, DIVIDER_RULE[0], &rule_remote_part, &remote_remaining_part);

		if (local_remaining_part.length != 0)
			_r_str_splitatchar (&local_remaining_part, DIVIDER_RULE[0], &rule_local_part, &local_remaining_part);
	}

	return (is_added && !is_unavailable) ? ERROR_SUCCESS : ERROR_NOT_FOUND;
}

static ULONG _wfp_buildappfilters (
	_In_ HANDLE engine_handle,
	_In_ PITEM_APP ptr_app,
	_Inout_ PR_ARRAY guids
)
{
	ITEM_FILTER_CONFIG outbound = {FWP_DIRECTION_OUTBOUND, 0, AF_UNSPEC};
	PR_STRING string;
	ULONG status;

	if (!ptr_app->is_enabled)
		return ERROR_SUCCESS;

	if (!ptr_app->app_hash || !!ptr_app->product_mask != (engine_handle == product_engine))
		return ERROR_INVALID_DATA;

	string = _app_getappdisplayname (ptr_app, TRUE);
	status = _wfp_createrulefilter (engine_handle, ptr_app->type, _r_obj_getstringordefault (string, L"<unknown app>"),
		ptr_app->app_hash, ptr_app, ptr_app->product_mask ? &outbound : NULL, NULL, NULL, FWW_APP, FWP_ACTION_PERMIT, 0, guids);

	if (string)
		_r_obj_dereference (string);

	if (status == ERROR_SUCCESS && _r_obj_getarraysize (guids) != (ptr_app->product_mask ? 2 : 4))
		return ERROR_INVALID_DATA;

	return status;
}

static BOOLEAN _wfp_createglobalfilters (
	_In_ HANDLE engine_handle,
	_Inout_ PR_ARRAY guids
)
{
	// ipv4/ipv6 loopback
	R_STRINGREF loopback_list[] = {
		PR_STRINGREF_INIT (L"0.0.0.0/8"),
		PR_STRINGREF_INIT (L"10.0.0.0/8"),
		PR_STRINGREF_INIT (L"100.64.0.0/10"),
		PR_STRINGREF_INIT (L"127.0.0.0/8"),
		PR_STRINGREF_INIT (L"169.254.0.0/16"),
		PR_STRINGREF_INIT (L"172.16.0.0/12"),
		PR_STRINGREF_INIT (L"192.0.0.0/24"),
		PR_STRINGREF_INIT (L"192.0.2.0/24"),
		PR_STRINGREF_INIT (L"192.88.99.0/24"),
		PR_STRINGREF_INIT (L"192.168.0.0/16"),
		PR_STRINGREF_INIT (L"198.18.0.0/15"),
		PR_STRINGREF_INIT (L"198.51.100.0/24"),
		PR_STRINGREF_INIT (L"203.0.113.0/24"),
		PR_STRINGREF_INIT (L"224.0.0.0/4"),
		PR_STRINGREF_INIT (L"240.0.0.0/4"),
		PR_STRINGREF_INIT (L"255.255.255.255/32"),
		PR_STRINGREF_INIT (L"[::]/0"),
		PR_STRINGREF_INIT (L"[::]/128"),
		PR_STRINGREF_INIT (L"[::1]/128"),
		PR_STRINGREF_INIT (L"[::FFFF:0:0]/96"),
		PR_STRINGREF_INIT (L"[::FFFF:0:0:0]/96"),
		PR_STRINGREF_INIT (L"[64:FF9B::]/96"),
		PR_STRINGREF_INIT (L"[100::]/64"),
		PR_STRINGREF_INIT (L"[2001::]/32"),
		PR_STRINGREF_INIT (L"[2001:20::]/28"),
		PR_STRINGREF_INIT (L"[2001:DB8::]/32"),
		PR_STRINGREF_INIT (L"[2002::]/16"),
		PR_STRINGREF_INIT (L"[FC00::]/7"),
		PR_STRINGREF_INIT (L"[FE80::]/10"),
		PR_STRINGREF_INIT (L"[FF00::]/8")
	};

	FWPM_FILTER_CONDITION0 fwfc[0x04] = {0};
	ITEM_ADDRESS address;
	FWP_ACTION_TYPE action;

	// add loopback connections permission
	if (_r_config_getboolean (L"AllowLoopbackConnections", TRUE, NULL))
	{
		// match all loopback (localhost) traffic
		fwfc[0].fieldKey = FWPM_CONDITION_FLAGS;
		fwfc[0].matchType = FWP_MATCH_FLAGS_ALL_SET;
		fwfc[0].conditionValue.type = FWP_UINT32;
		fwfc[0].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

		// tests if the network traffic is (non-)app container loopback traffic (win8+)
		if (_r_sys_isosversiongreaterorequal (WINDOWS_8))
		{
			fwfc[0].matchType = FWP_MATCH_FLAGS_ANY_SET;
			fwfc[0].conditionValue.uint32 |= FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK;
		}

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_LOOPBACK, fwfc, 1, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_LOOPBACK, fwfc, 1, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_LOOPBACK, fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_LOOPBACK, fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);

		for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (loopback_list); i++)
		{
			if (!_app_parserulestring (&loopback_list[i], &address))
				continue;

			fwfc[1].matchType = FWP_MATCH_EQUAL;

			if (address.format == NET_ADDRESS_IPV4)
			{
				fwfc[1].conditionValue.type = FWP_V4_ADDR_MASK;
				fwfc[1].conditionValue.v4AddrMask = &address.addr4;

				fwfc[1].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;

				_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_LOOPBACK, fwfc, 2, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);

				fwfc[1].fieldKey = FWPM_CONDITION_IP_LOCAL_ADDRESS;

				_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_LOOPBACK, fwfc, 2, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);
			}
			else if (address.format == NET_ADDRESS_IPV6)
			{
				fwfc[1].conditionValue.type = FWP_V6_ADDR_MASK;
				fwfc[1].conditionValue.v6AddrMask = &address.addr6;

				fwfc[1].fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;

				_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_LOOPBACK, fwfc, 2, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);

				fwfc[1].fieldKey = FWPM_CONDITION_IP_LOCAL_ADDRESS;

				_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_LOOPBACK, fwfc, 2, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);
			}
			else
			{
				// unknown address family
			}
		}
	}

	// firewall service rules
	// https://www.iana.org/assignments/icmpv6-parameters/icmpv6-parameters.xhtml
	// https://learn.microsoft.com/ru-ru/previous-versions/windows/embedded/gg462153(v=winembedded.80)
	if (_r_config_getboolean (L"AllowIPv6", TRUE, NULL))
	{
		// allows 6to4 tunneling, which enables ipv6 to run over an ipv4 network
		fwfc[0].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
		fwfc[0].matchType = FWP_MATCH_EQUAL;
		fwfc[0].conditionValue.type = FWP_UINT8;
		fwfc[0].conditionValue.uint8 = IPPROTO_IPV6; // ipv6 header

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"Allow6to4", fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);

		// allows icmpv6 router solicitation messages, which are required for the ipv6 stack to work properly
		fwfc[0].fieldKey = FWPM_CONDITION_ICMP_TYPE;
		fwfc[0].matchType = FWP_MATCH_EQUAL;
		fwfc[0].conditionValue.type = FWP_UINT16;
		fwfc[0].conditionValue.uint16 = 0x85; // router solicitation

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowIcmpV6Type133", fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);

		// allows icmpv6 router advertise messages, which are required for the ipv6 stack to work properly
		fwfc[0].conditionValue.uint16 = 0x86; // router advertisement

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowIcmpV6Type134", fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);

		// allows icmpv6 neighbor solicitation messages, which are required for the ipv6 stack to work properly
		fwfc[0].conditionValue.uint16 = 0x87; // neighbor solicitation

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowIcmpV6Type135", fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);

		// allows icmpv6 neighbor advertise messages, which are required for the ipv6 stack to work properly
		fwfc[0].conditionValue.uint16 = 0x88; // neighbor advertisement

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, L"AllowIcmpV6Type136", fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, 0, guids);
	}

	// prevent port scanning using stealth discards and silent drops
	// https://learn.microsoft.com/ru-ru/windows/win32/fwp/preventing-port-scanning
	if (_r_config_getboolean (L"UseStealthMode", TRUE, NULL))
	{
		// blocks udp port scanners
		fwfc[0].fieldKey = FWPM_CONDITION_FLAGS;
		fwfc[0].matchType = FWP_MATCH_FLAGS_NONE_SET;
		fwfc[0].conditionValue.type = FWP_UINT32;
		fwfc[0].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

		// tests if the network traffic is (non-)app container loopback traffic (win8+)
		if (_r_sys_isosversiongreaterorequal (WINDOWS_8))
			fwfc[0].conditionValue.uint32 |= FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK;

		fwfc[1].fieldKey = FWPM_CONDITION_ICMP_TYPE;
		fwfc[1].matchType = FWP_MATCH_EQUAL;
		fwfc[1].conditionValue.type = FWP_UINT16;
		fwfc[1].conditionValue.uint16 = 3; // ICMPv4 destination unreachable
		fwfc[2].fieldKey = FWPM_CONDITION_ICMP_CODE;
		fwfc[2].matchType = FWP_MATCH_EQUAL;
		fwfc[2].conditionValue.type = FWP_UINT16;
		fwfc[2].conditionValue.uint16 = 3; // ICMPv4 port unreachable

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_ICMP_ERROR, fwfc, 3, &FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, NULL, FWW_HIGHEST, FWP_ACTION_BLOCK, 0, guids);
		fwfc[1].conditionValue.uint16 = 1; // ICMPv6 destination unreachable
		fwfc[2].conditionValue.uint16 = 4; // ICMPv6 port unreachable

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_ICMP_ERROR, fwfc, 3, &FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6, NULL, FWW_HIGHEST, FWP_ACTION_BLOCK, 0, guids);

		// blocks tcp port scanners (exclude loopback)
		fwfc[0].conditionValue.uint32 |= FWP_CONDITION_FLAG_IS_IPSEC_SECURED;

		_wfp_createfilter (
			engine_handle,
			DATA_FILTER_GENERAL,
			FWN_TCP_RST_ONCLOSE,
			fwfc,
			1,
			&FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
			&FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP,
			FWW_HIGHEST,
			FWP_ACTION_CALLOUT_TERMINATING,
			0,
			guids
		);

		_wfp_createfilter (
			engine_handle,
			DATA_FILTER_GENERAL,
			FWN_TCP_RST_ONCLOSE,
			fwfc,
			1,
			&FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
			&FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP,
			FWW_HIGHEST,
			FWP_ACTION_CALLOUT_TERMINATING,
			0,
			guids
		);
	}

	// install boot-time filters (enforced at boot-time, even before BFE service starts)
	if (_r_config_getboolean (L"InstallBoottimeFilters", TRUE, NULL) && !config.is_filterstemporary)
	{
		fwfc[0].fieldKey = FWPM_CONDITION_FLAGS;
		fwfc[0].matchType = FWP_MATCH_FLAGS_ALL_SET;
		fwfc[0].conditionValue.type = FWP_UINT32;
		fwfc[0].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

		// tests if the network traffic is (non-)app container loopback traffic (win8+)
		if (_r_sys_isosversiongreaterorequal (WINDOWS_8))
		{
			fwfc[0].matchType = FWP_MATCH_FLAGS_ANY_SET;
			fwfc[0].conditionValue.uint32 |= FWP_CONDITION_FLAG_IS_APPCONTAINER_LOOPBACK;
		}

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, fwfc, 1, &FWPM_LAYER_IPFORWARD_V4, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, fwfc, 1, &FWPM_LAYER_IPFORWARD_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, fwfc, 1, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, fwfc, 1, &FWPM_LAYER_INBOUND_ICMP_ERROR_V4, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, fwfc, 1, &FWPM_LAYER_INBOUND_ICMP_ERROR_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, fwfc, 1, &FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, fwfc, 1, &FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6, NULL, FWW_IMPORTANT, FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_BOOTTIME, guids);

		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, NULL, 0, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NULL, FWW_LOWEST, FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, NULL, 0, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_LOWEST, FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, NULL, 0, &FWPM_LAYER_INBOUND_ICMP_ERROR_V4, NULL, FWW_LOWEST, FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, NULL, 0, &FWPM_LAYER_INBOUND_ICMP_ERROR_V6, NULL, FWW_LOWEST, FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, NULL, 0, &FWPM_LAYER_OUTBOUND_ICMP_ERROR_V4, NULL, FWW_LOWEST, FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_BOOTTIME, guids);
		_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, NULL, 0, &FWPM_LAYER_OUTBOUND_ICMP_ERROR_V6, NULL, FWW_LOWEST, FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_BOOTTIME, guids);

		// win7+ boot-time features
		//
		// NOTE: boot-time filters added while bfe is running are enforced immediately, so this block stays active the whole time filters are enabled. nothing else
		// ever permits forwarded traffic, which breaks mobile hotspot, internet connection sharing and nat'd vm switches (issue #425).
		if (!_r_config_getboolean (L"AllowIpForwarding", FALSE, NULL))
		{
			fwfc[0].fieldKey = FWPM_CONDITION_FLAGS;
			fwfc[0].matchType = FWP_MATCH_FLAGS_NONE_SET;
			fwfc[0].conditionValue.type = FWP_UINT32;
			fwfc[0].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_OUTBOUND_PASS_THRU | FWP_CONDITION_FLAG_IS_INBOUND_PASS_THRU;

			_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, fwfc, 1, &FWPM_LAYER_IPFORWARD_V4, NULL, FWW_APP, FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_BOOTTIME, guids);
			_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BOOTTIME, fwfc, 1, &FWPM_LAYER_IPFORWARD_V6, NULL, FWW_APP, FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_BOOTTIME, guids);
		}
	}

	action = _r_config_getboolean (L"BlockOutboundConnections", TRUE, NULL) ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT;

	// block outbound connection
	if (action == FWP_ACTION_BLOCK)
	{
		// workaround #689
		if (_r_sys_isosversiongreaterorequal (WINDOWS_8))
		{
			_wfp_createfilter (
				engine_handle,
				DATA_FILTER_GENERAL,
				FWN_BLOCK_CONNECTION,
				NULL,
				0,
				&FWPM_LAYER_ALE_AUTH_CONNECT_V4,
				&FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V4,
				FWW_LOWEST,
				FWP_ACTION_CALLOUT_TERMINATING,
				0,
				guids
			);

			_wfp_createfilter (
				engine_handle,
				DATA_FILTER_GENERAL,
				FWN_BLOCK_CONNECTION,
				NULL,
				0,
				&FWPM_LAYER_ALE_AUTH_CONNECT_V6,
				&FWPM_CALLOUT_TCP_TEMPLATES_CONNECT_LAYER_V6,
				FWW_LOWEST,
				FWP_ACTION_CALLOUT_TERMINATING,
				0,
				guids
			);
		}
	}

	// fallback
	if (_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BLOCK_CONNECTION, NULL, 0, &FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL, FWW_LOWEST, action, 0, guids) != ERROR_SUCCESS)
		return FALSE;
	if (_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BLOCK_CONNECTION, NULL, 0, &FWPM_LAYER_ALE_AUTH_CONNECT_V6, NULL, FWW_LOWEST, action, 0, guids) != ERROR_SUCCESS)
		return FALSE;

	// block inbound connections
	action = (_r_config_getboolean (L"UseStealthMode", TRUE, NULL) || _r_config_getboolean (L"BlockInboundConnections", TRUE, NULL)) ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT;

	if (_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BLOCK_RECVACCEPT, NULL, 0, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NULL, FWW_LOWEST, action, 0, guids) != ERROR_SUCCESS)
		return FALSE;
	if (_wfp_createfilter (engine_handle, DATA_FILTER_GENERAL, FWN_BLOCK_RECVACCEPT, NULL, 0, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NULL, FWW_LOWEST, action, 0, guids) != ERROR_SUCCESS)
		return FALSE;

	return TRUE;
}

static VOID _wfp_securecalloutarray (
	_In_ HANDLE engine_handle,
	_In_ PR_ARRAY callouts,
	_In_ BOOLEAN is_secure
)
{
	for (ULONG_PTR i = 0; i < _r_obj_getarraysize (callouts); i++)
		_app_setcalloutsecurity (engine_handle, (LPCGUID)_r_obj_getarrayitem (callouts, i), is_secure);
}

static BOOLEAN _wfp_deletepolicyobjects (
	_In_ HANDLE engine_handle,
	_In_opt_ PR_ARRAY callouts
)
{
	LPCGUID guid;
	ULONG status;

	if (callouts)
	{
		for (ULONG_PTR i = 0; i < _r_obj_getarraysize (callouts); i++)
		{
			guid = (LPCGUID)_r_obj_getarrayitem (callouts, i);
			status = FwpmCalloutDeleteByKey0 (engine_handle, guid);

			if (status != ERROR_SUCCESS && status != FWP_E_CALLOUT_NOT_FOUND)
			{
				_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmCalloutDeleteByKey0", NULL, status);

				return FALSE;
			}
		}
	}

	status = FwpmSubLayerDeleteByKey0 (engine_handle, &GUID_WfpSublayer);

	if (status != ERROR_SUCCESS && status != FWP_E_SUBLAYER_NOT_FOUND)
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmSubLayerDeleteByKey0", NULL, status);

		return FALSE;
	}

	status = FwpmProviderDeleteByKey0 (engine_handle, &GUID_WfpProvider);

	if (status != ERROR_SUCCESS && status != FWP_E_PROVIDER_NOT_FOUND)
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmProviderDeleteByKey0", NULL, status);

		return FALSE;
	}

	return TRUE;
}

typedef struct _WFP_FILTER_UPDATE
{
	PITEM_APP app;
	PITEM_RULE rule;
	PR_ARRAY guids;
	BOOLEAN has_error;
} WFP_FILTER_UPDATE, *PWFP_FILTER_UPDATE;

// Called inside the full replacement transaction, after all rule builds.
// Check the staged results, since the previous GUIDs do not describe them.
static BOOLEAN _wfp_stagefamilyfilters (
	_In_ HANDLE engine_handle,
	_In_ PR_ARRAY updates,
	_In_ PR_LIST exclusions,
	_Inout_ PR_ARRAY guids
)
{
	PWFP_FILTER_UPDATE update;
	PITEM_RULE rule;

	for (ULONG_PTR i = 0; i < _r_obj_getarraysize (updates); i++)
	{
		update = _r_obj_getarrayitem (updates, i);
		rule = update->rule;

		if (rule && rule->type == DATA_RULE_USER && rule->is_enabled && rule->action == FWP_ACTION_BLOCK &&
			(update->has_error || _r_obj_isempty (update->guids)))
			return TRUE;
	}

	if (!_wfp_buildfamilyfilters (engine_handle, exclusions, guids))
	{
		// Still allow the base firewall to start if a family filter failed.
		// A partial pair must never become visible, even for one IP version.
		if (!_wfp_deletefilterarray (engine_handle, guids, DBG_ARG))
			return FALSE;

		_r_obj_cleararray (guids);
	}

	return TRUE;
}

// A manual takeover or removal affecting associated rules commits in the
// ordinary session first. Never send a dynamic GUID to that transaction.
static BOOLEAN _wfp_retireproductfilters (
	_In_ PR_ARRAY guids
)
{
	if (!_wfp_ownsproductfilters (guids))
		return TRUE;

	if (_wfp_destroyfilters_array (product_engine, guids, DBG_ARG, TRUE))
		return TRUE;

	// If individual revocation fails, revoke this session's grants together.
	return _wfp_closeproductengine (FALSE);
}

// On a refresh of the current profile, transfer live permits to the new
// records only when both the selected policy and file identity still match.
// Profile imports and resets always tear down the old session instead.
BOOLEAN _wfp_rebindproductfilters ()
{
	PITEM_APP old, app;
	PR_ARRAY guids;
	BOOLEAN created, success = TRUE;

	_r_queuedlock_acquireexclusive (&lock_transaction);

	for (ULONG_PTR i = product_apps ? _r_obj_getlistsize (product_apps) : 0; i && product_apps; i--)
	{
		old = _r_obj_getlistitem (product_apps, i - 1);
		app = NULL;
		created = FALSE;

		if (_app_product_iscurrent (old) && _app_product_scope (old->original_path) == old->product_mask &&
			!_app_product_blockowner (old, old->product_mask))
		{
			app = _app_getappitem (old->app_hash);

			if (!app)
			{
				app = _app_addapplication (NULL, DATA_APP_REGULAR, old->original_path, NULL, NULL);
				created = TRUE;
			}
		}

		if (app && _app_auto_eligible_locked (app) && _r_obj_isempty (app->guids) &&
			_r_str_isequal (&app->original_path->sr, &old->original_path->sr, TRUE) &&
			((!app->is_silent && !app->is_undeletable) || app->product_restore == old->product_mask))
		{
			guids = app->guids;
			app->guids = old->guids;
			old->guids = guids;
			app->is_enabled = TRUE;
			app->product_mask = app->product_restore = old->product_mask;
			app->product_discovered = created;
			app->product_temporary = old->product_temporary;
			app->product_expiry = old->product_expiry;
			app->product_file = old->product_file;
			app->permit_sequence = old->permit_sequence;
			app->permit_time = old->permit_time;
			app->decision_reason = old->decision_reason;
			_r_obj_setlistitem (product_apps, i - 1, _r_obj_reference (app));
		}
		else if (!_wfp_retireproductfilters (old->guids))
		{
			success = FALSE;
		}

		if (app)
			_r_obj_dereference (app);
	}

	_r_queuedlock_releaseexclusive (&lock_transaction);

	return success;
}

static BOOLEAN _wfp_replacefilters (
	_In_ HANDLE engine_handle,
	_In_opt_ PR_LIST apps,
	_In_opt_ PR_LIST rules,
	_In_opt_ PR_ARRAY removed_guids,
	_In_ BOOLEAN is_full,
	_In_ BOOLEAN is_changing_lifetime,
	_In_ LPCWSTR file_name,
	_In_ ULONG line
)
{
	const ULONG_PTR app_count = apps ? _r_obj_getlistsize (apps) : 0;
	const ULONG_PTR rule_count = rules ? _r_obj_getlistsize (rules) : 0;
	const BOOLEAN is_product = (engine_handle == product_engine);
	WFP_FILTER_UPDATE update;
	PWFP_FILTER_UPDATE ptr_update;
	PR_ARRAY updates, old_guids, old_callouts = NULL, global_guids = NULL, current_guids;
	PR_ARRAY family_guids = NULL;
	PR_LIST exclusions = NULL;
	BOOLEAN is_success = FALSE;
	FILETIME commit_time;
	LONG64 commit_sequence;
	ULONG status;

	// Retire dynamic filters before the provider dump. Static filters are
	// replaced together with the old rules, never in a separate transaction.
	if ((is_full ? family_engine != NULL : rule_count != 0) && !_wfp_clearfamilyfilters_locked ())
		return FALSE;

	if (is_full)
	{
		status = _wfp_dumpfilters (engine_handle, &GUID_WfpProvider, FALSE, &old_guids);

		if (status != ERROR_SUCCESS && status != ERROR_NOT_FOUND)
			return FALSE;

		if (is_changing_lifetime)
		{
			status = _wfp_dumpcallouts (engine_handle, &GUID_WfpProvider, &old_callouts);

			if (status != ERROR_SUCCESS && status != ERROR_NOT_FOUND)
			{
				if (old_guids)
					_r_obj_dereference (old_guids);

				return FALSE;
			}

			if (old_callouts)
				_wfp_securecalloutarray (engine_handle, old_callouts, FALSE);
		}

		global_guids = _r_obj_createarray (sizeof (GUID), 0x10, NULL);

		if (_wfp_keepfamilyfilters ())
		{
			exclusions = _r_obj_createlist (4, NULL);

			if (_wfp_familyexclusions (exclusions, TRUE))
				family_guids = _r_obj_createarray (sizeof (GUID), 4, NULL);
		}
	}
	else
	{
		old_guids = _r_obj_createarray (sizeof (GUID), 0x10, NULL);

		if (!_r_obj_isempty (removed_guids) && !_wfp_ownsproductfilters (removed_guids))
			_r_obj_addarrayitems (old_guids, removed_guids->items, removed_guids->count);
	}

	updates = _r_obj_createarray (sizeof (WFP_FILTER_UPDATE), app_count + rule_count, NULL);

	for (ULONG_PTR i = 0; i < app_count + rule_count; i++)
	{
		RtlZeroMemory (&update, sizeof (update));

		if (i < app_count)
		{
			update.app = (PITEM_APP)_r_obj_getlistitem (apps, i);
			if (is_full && update.app->product_mask)
				continue;

			current_guids = update.app->guids;
		}
		else
		{
			update.rule = (PITEM_RULE)_r_obj_getlistitem (rules, i - app_count);
			current_guids = update.rule->guids;
		}

		if (!is_full && !_r_obj_isempty2 (current_guids) && is_product == _wfp_ownsproductfilters (current_guids))
			_r_obj_addarrayitems (old_guids, current_guids->items, current_guids->count);

		_r_obj_addarrayitem (updates, &update, NULL);
	}

	if (old_guids)
		_wfp_securefilterarray (engine_handle, old_guids, FALSE, DBG_ARG_VAR);

	if (!_wfp_transact_start (engine_handle, DBG_ARG_VAR))
		goto RestoreSecurity;

	if (old_guids && !_wfp_deletefilterarray (engine_handle, old_guids, DBG_ARG_VAR))
		goto AbortTransaction;

	// Create or replace the policy objects and their filters in the same transaction.
	if (is_changing_lifetime)
	{
		if (!_wfp_deletepolicyobjects (engine_handle, old_callouts) || !_wfp_addpolicyobjects (engine_handle))
			goto AbortTransaction;
	}

	for (ULONG_PTR i = 0; i < _r_obj_getarraysize (updates); i++)
	{
		ptr_update = (PWFP_FILTER_UPDATE)_r_obj_getarrayitem (updates, i);

		if (ptr_update->app ? !ptr_update->app->is_enabled : !ptr_update->rule->is_enabled)
			continue;

		ptr_update->guids = _r_obj_createarray (sizeof (GUID), 0x02, NULL);

		if (ptr_update->app)
		{
			status = _wfp_buildappfilters (engine_handle, ptr_update->app, ptr_update->guids);
		}
		else
		{
			status = _wfp_buildrulefilters (engine_handle, ptr_update->rule, ptr_update->guids);
		}

		// An incremental enable is a decision about these specific apps. A
		// successful commit with an absent app must not acknowledge the batch.
		if (!is_full && ptr_update->app && status != ERROR_SUCCESS)
			goto AbortTransaction;

		if (status == ERROR_INVALID_DATA || (ptr_update->app && status == ERROR_NOT_FOUND))
		{
			if (!_wfp_deletefilterarray (engine_handle, ptr_update->guids, DBG_ARG_VAR))
				goto AbortTransaction;

			_r_obj_cleararray (ptr_update->guids);
		}
		else if (status != ERROR_SUCCESS && status != ERROR_NOT_FOUND)
		{
			goto AbortTransaction;
		}

		ptr_update->has_error = (status != ERROR_SUCCESS);
	}

	if (is_full && !_wfp_createglobalfilters (engine_handle, global_guids))
		goto AbortTransaction;

	if (family_guids && !_wfp_stagefamilyfilters (engine_handle, updates, exclusions, family_guids))
		goto AbortTransaction;

	if (!_wfp_transact_commit (engine_handle, DBG_ARG_VAR))
		goto RestoreSecurity;

	// Publish one cutoff for the whole transaction, before the per-filter
	// security updates. Never advance it for an aborted replacement.
	GetSystemTimeAsFileTime (&commit_time);
	commit_sequence = _InterlockedCompareExchange64 (&log_event_sequence, 0, 0);
	is_success = TRUE;

	if (removed_guids && !_wfp_retireproductfilters (removed_guids))
		is_success = FALSE;

	if (is_full)
	{
		_r_obj_clearreference ((PVOID_PTR)&family_static_guids);
		family_initialized = TRUE;
		family_cleanup_pending = FALSE;

		if (!_r_obj_isempty (family_guids))
			family_static_guids = _r_obj_reference (family_guids);

		_InterlockedExchange (&family_active, family_static_guids != NULL);

		if (family_static_guids)
			_wfp_securefilterarray (engine_handle, family_static_guids, TRUE, DBG_ARG_VAR);

		_r_obj_cleararray (filter_ids);
		_r_obj_addarrayitems (filter_ids, global_guids->items, global_guids->count);
		_wfp_securefilterarray (engine_handle, filter_ids, TRUE, DBG_ARG_VAR);
	}

	for (ULONG_PTR i = 0; i < _r_obj_getarraysize (updates); i++)
	{
		ptr_update = (PWFP_FILTER_UPDATE)_r_obj_getarrayitem (updates, i);

		if (ptr_update->app)
		{
			current_guids = ptr_update->app->guids;

			if (is_product)
			{
				ULONG_PTR index = _wfp_findproductfilters (current_guids);

				if (index != SIZE_MAX && _r_obj_isempty (ptr_update->guids))
					_r_obj_removelistitem (product_apps, index);
				else if (index == SIZE_MAX && !_r_obj_isempty (ptr_update->guids))
					_r_obj_addlistitem (product_apps, _r_obj_reference (ptr_update->app), NULL);
			}
			else if (!_wfp_retireproductfilters (current_guids))
			{
				// A manual replacement was committed but both attempts to
				// retire its predecessor failed. Undo the new permits.
				if (!_r_obj_isempty (ptr_update->guids))
					_wfp_destroyfilters_array (engine_handle, ptr_update->guids, DBG_ARG_VAR, TRUE);

				ptr_update->app->is_haveerrors = TRUE;
				is_success = FALSE;
				continue;
			}

			ptr_update->app->is_haveerrors = ptr_update->has_error;

			if (!_r_obj_isempty (ptr_update->guids))
			{
				ptr_update->app->permit_sequence = commit_sequence;
				ptr_update->app->permit_time = commit_time;
			}
			else
			{
				ptr_update->app->permit_sequence = 0;
				RtlZeroMemory (&ptr_update->app->permit_time, sizeof (FILETIME));
			}
		}
		else
		{
			current_guids = ptr_update->rule->guids;
			ptr_update->rule->is_haveerrors = ptr_update->has_error;
		}

		_r_obj_cleararray (current_guids);

		if (!_r_obj_isempty (ptr_update->guids))
		{
			_r_obj_addarrayitems (current_guids, ptr_update->guids->items, ptr_update->guids->count);
			_wfp_securefilterarray (engine_handle, current_guids, TRUE, DBG_ARG_VAR);
		}
	}

	goto CleanupExit;

AbortTransaction:

	FwpmTransactionAbort0 (engine_handle);

RestoreSecurity:

	if (old_callouts)
		_wfp_securecalloutarray (engine_handle, old_callouts, TRUE);

	if (old_guids)
		_wfp_securefilterarray (engine_handle, old_guids, TRUE, DBG_ARG_VAR);

	for (ULONG_PTR i = 0; i < _r_obj_getarraysize (updates); i++)
	{
		ptr_update = (PWFP_FILTER_UPDATE)_r_obj_getarrayitem (updates, i);

		if (ptr_update->app)
		{
			// A failed incremental replacement leaves previously committed
			// filters intact. Keep their error state when rolling back.
			if (is_full || _r_obj_isempty (ptr_update->app->guids))
				ptr_update->app->is_haveerrors = TRUE;
		}
		else
		{
			ptr_update->rule->is_haveerrors = TRUE;
		}
	}

CleanupExit:

	for (ULONG_PTR i = 0; i < _r_obj_getarraysize (updates); i++)
	{
		ptr_update = (PWFP_FILTER_UPDATE)_r_obj_getarrayitem (updates, i);

		if (ptr_update->guids)
			_r_obj_dereference (ptr_update->guids);
	}

	_r_obj_dereference (updates);

	if (exclusions)
		_wfp_freefamilyexclusions (exclusions);

	if (family_guids)
		_r_obj_dereference (family_guids);

	if (old_guids)
		_r_obj_dereference (old_guids);

	if (global_guids)
		_r_obj_dereference (global_guids);

	if (old_callouts)
		_r_obj_dereference (old_callouts);

	return is_success;
}

// Hold the image against replacement from verification through commit. Perform
// signature and package checks before taking the BFE write transaction.
_Ret_maybenull_
static HANDLE _wfp_verifyproduct (
	_In_ PITEM_APP ptr_app
)
{
	PR_STRING path;
	HANDLE hfile = NULL;
	BOOLEAN is_temporary;

	if (ptr_app->type != DATA_APP_REGULAR || !_app_isappvalidbinary (ptr_app->original_path) ||
		!_app_getappinfo (ptr_app, INFO_PATH, &path, sizeof (path)))
	{
		return NULL;
	}

	if (_app_product_blockowner (ptr_app, ptr_app->product_mask) || _app_isapphaverule (ptr_app->app_hash, TRUE) ||
		!_r_str_isequal (&path->sr, &ptr_app->original_path->sr, TRUE) ||
		!(_app_product_identify_ex (path, &is_temporary, &hfile) & ptr_app->product_mask) ||
		is_temporary != ptr_app->product_temporary || !_app_product_iscurrent (ptr_app))
	{
		if (hfile)
			NtClose (hfile);

		hfile = NULL;
	}

	_r_obj_dereference (path);

	return hfile;
}

static BOOLEAN _wfp_replaceappfilters (
	_In_ HANDLE engine_handle,
	_In_ PR_LIST apps,
	_In_ LPCWSTR file_name,
	_In_ ULONG line
)
{
	PITEM_APP ptr_app;
	HANDLE hfile;
	PR_LIST files = NULL;
	BOOLEAN is_success = FALSE, has_ordinary = FALSE, has_product = FALSE;

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (apps); i++)
	{
		ptr_app = (PITEM_APP)_r_obj_getlistitem (apps, i);

		if (!ptr_app)
			goto CleanupExit;

		if (!_r_obj_isempty (ptr_app->guids))
		{
			if (_wfp_ownsproductfilters (ptr_app->guids))
				has_product = TRUE;
			else
				has_ordinary = TRUE;
		}

		if (!ptr_app->is_enabled)
			continue;

		if (!ptr_app->product_mask)
		{
			has_ordinary = TRUE;
			continue;
		}

		hfile = _wfp_verifyproduct (ptr_app);

		if (!hfile)
		{
			ptr_app->is_haveerrors = TRUE;
			goto CleanupExit;
		}

		if (!files)
			files = _r_obj_createlist (0x02, NULL);

		_r_obj_addlistitem (files, hfile, NULL);
		has_product = TRUE;
	}

	// A grant batch cannot span two BFE writer sessions. Manual takeovers
	// and mixed removals go through the ordinary session first.
	if (has_product && !has_ordinary)
	{
		if (!_wfp_openproductengine ())
			goto CleanupExit;

		engine_handle = product_engine;
	}
	else if (files)
	{
		goto CleanupExit;
	}

	is_success = _wfp_replacefilters (engine_handle, apps, NULL, NULL, FALSE, FALSE, DBG_ARG_VAR);

CleanupExit:

	if (files)
	{
		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (files); i++)
			NtClose (_r_obj_getlistitem (files, i));

		_r_obj_dereference (files);
	}

	return is_success;
}

static BOOLEAN _wfp_installfilters (
	_In_ HANDLE engine_handle
)
{
	PITEM_APP ptr_app = NULL;
	PITEM_RULE ptr_rule;
	PR_LIST apps, rules, product;
	ENUM_INSTALL_TYPE install_type;
	ULONG_PTR enum_key = 0;
	BOOLEAN is_changing_lifetime, is_success;

	apps = _r_obj_createlist (0x10, &_r_obj_dereference);
	rules = _r_obj_createlist (0x10, &_r_obj_dereference);

	// The profile can be reloaded or a product selection saved while this
	// worker is queued. Use one committed selection for the entire rebuild.
	_r_queuedlock_acquireshared (&lock_profile);
	_r_queuedlock_acquireexclusive (&lock_transaction);

	_r_queuedlock_acquireshared (&lock_apps);

	while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&ptr_app, NULL, &enum_key))
		_r_obj_addlistitem (apps, _r_obj_reference (ptr_app), NULL);

	_r_queuedlock_releaseshared (&lock_apps);

	_r_queuedlock_acquireshared (&lock_rules);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (rules_list); i++)
	{
		ptr_rule = (PITEM_RULE)_r_obj_getlistitem (rules_list, i);

		if (ptr_rule)
			_r_obj_addlistitem (rules, _r_obj_reference (ptr_rule), NULL);
	}

	_r_queuedlock_releaseshared (&lock_rules);

	_app_setenginesecurity (engine_handle);
	_app_setprovidersecurity (engine_handle, &GUID_WfpProvider, FALSE);
	_app_setsublayersecurity (engine_handle, &GUID_WfpSublayer, FALSE);

	install_type = config.is_filterstemporary ? INSTALL_ENABLED_TEMPORARY : INSTALL_ENABLED;
	is_changing_lifetime = (_wfp_isproviderinstalled (engine_handle) != install_type) ||
		(_wfp_issublayerinstalled (engine_handle) != install_type);

	// Keep live product permits throughout a normal refresh, including
	// rollback. Changing the provider lifetime requires removing dependents.
	is_success = (!is_changing_lifetime || _wfp_closeproductengine (FALSE)) &&
		_wfp_replacefilters (engine_handle, apps, rules, NULL, TRUE, is_changing_lifetime, DBG_ARG);

	// A failed refresh must not leave the previous policy's family allow
	// overriding a new block that couldn't be committed.
	if (!is_success)
		_wfp_clearfamilyfilters_locked ();

	_app_setprovidersecurity (engine_handle, &GUID_WfpProvider, TRUE);
	_app_setsublayersecurity (engine_handle, &GUID_WfpSublayer, TRUE);

	if (is_success || (is_changing_lifetime && !product_engine && _wfp_isproviderinstalled (engine_handle) != INSTALL_DISABLED))
	{
		product = _r_obj_createlist (1, NULL);

		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (apps); i++)
		{
			ptr_app = (PITEM_APP)_r_obj_getlistitem (apps, i);

			if (!ptr_app->is_enabled || !ptr_app->product_mask)
				continue;

			_r_obj_addlistitem (product, ptr_app, NULL);

			if (!_wfp_replaceappfilters (engine_handle, product, DBG_ARG))
			{
				// Verification failure invalidates even a previously committed
				// grant. A failed replacement transaction keeps its old pair.
				if (ptr_app->is_haveerrors && !_wfp_retireproductfilters (ptr_app->guids))
					is_success = FALSE;
			}

			_r_obj_clearlist (product);
		}

		_r_obj_dereference (product);
	}

	_r_queuedlock_releaseexclusive (&lock_transaction);
	_r_queuedlock_releaseshared (&lock_profile);

	_r_obj_dereference (rules);
	_r_obj_dereference (apps);

	return is_success;
}

BOOLEAN _wfp_createrulefilters (
	_In_ HANDLE engine_handle,
	_In_ PR_LIST rules,
	_In_ LPCWSTR file_name,
	_In_ ULONG line,
	_In_ BOOLEAN is_intransact
)
{
	ENUM_INSTALL_TYPE install_type;
	BOOLEAN is_success = FALSE;

	assert (!is_intransact);

	_r_queuedlock_acquireexclusive (&lock_transaction);

	install_type = _wfp_isproviderinstalled (engine_handle);

	if (install_type != INSTALL_DISABLED && !_r_obj_isempty (rules))
	{
		config.is_filterstemporary = (install_type == INSTALL_ENABLED_TEMPORARY);
		is_success = _wfp_replacefilters (engine_handle, NULL, rules, NULL, FALSE, FALSE, DBG_ARG_VAR);
	}

	_r_queuedlock_releaseexclusive (&lock_transaction);

	return is_success;
}

BOOLEAN _wfp_createappfilters (
	_In_ HANDLE engine_handle,
	_In_ PR_LIST apps,
	_In_ LPCWSTR file_name,
	_In_ ULONG line,
	_In_ BOOLEAN is_intransact
)
{
	ENUM_INSTALL_TYPE install_type;
	BOOLEAN is_success = FALSE;

	assert (!is_intransact);

	_r_queuedlock_acquireexclusive (&lock_transaction);

	install_type = _wfp_isproviderinstalled (engine_handle);

	if (install_type != INSTALL_DISABLED && !_r_obj_isempty (apps))
	{
		config.is_filterstemporary = (install_type == INSTALL_ENABLED_TEMPORARY);
		is_success = _wfp_replaceappfilters (engine_handle, apps, DBG_ARG_VAR);
	}

	_r_queuedlock_releaseexclusive (&lock_transaction);

	return is_success;
}

// The caller holds lock_transaction while staging and committing checkbox changes.
BOOLEAN _wfp_updatecheckeditems (
	_In_ HANDLE engine_handle,
	_In_ PR_LIST items,
	_In_ BOOLEAN is_app
)
{
	FWPM_PROVIDER0 *provider;
	PITEM_APP ptr_app;
	ULONG status, flags;

	status = FwpmProviderGetByKey0 (engine_handle, &GUID_WfpProvider, &provider);

	if (status == ERROR_SUCCESS)
	{
		flags = provider->flags;
		FwpmFreeMemory0 ((PVOID_PTR)&provider);
	}
	else if (status == FWP_E_PROVIDER_NOT_FOUND)
	{
		flags = FWPM_PROVIDER_FLAG_DISABLED;
	}
	else
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmProviderGetByKey0", NULL, status);
		return FALSE;
	}

	if (flags & FWPM_PROVIDER_FLAG_DISABLED)
	{
		// Manual profile edits are available offline. An automatic permit
		// cannot be acknowledged without an active provider.
		if (is_app)
		{
			for (ULONG_PTR i = 0; i < _r_obj_getlistsize (items); i++)
			{
				ptr_app = (PITEM_APP)_r_obj_getlistitem (items, i);

				if (!ptr_app || (ptr_app->is_enabled && (ptr_app->product_mask || ptr_app->auto_owner)))
					return FALSE;
			}
		}

		return _wfp_closeproductengine (FALSE);
	}

	config.is_filterstemporary = !(flags & FWPM_PROVIDER_FLAG_PERSISTENT);

	if (is_app)
		return _wfp_replaceappfilters (engine_handle, items, DBG_ARG);

	return _wfp_replacefilters (engine_handle, NULL, items, NULL, FALSE, FALSE, DBG_ARG);
}

// The caller holds lock_transaction while changing the associated rules.
BOOLEAN _wfp_removeappfilters (
	_In_ HANDLE engine_handle,
	_In_ PITEM_APP app,
	_In_ PR_LIST rules
)
{
	FWPM_PROVIDER0 *provider;
	ULONG status;

	if (!_wfp_clearfamilyfilters_locked ())
		return FALSE;

	if (_r_obj_isempty2 (app->guids) && _r_obj_isempty (rules))
		return TRUE;

	status = FwpmProviderGetByKey0 (engine_handle, &GUID_WfpProvider, &provider);

	if (status == FWP_E_PROVIDER_NOT_FOUND)
		return TRUE;

	if (status != ERROR_SUCCESS)
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmProviderGetByKey0", NULL, status);

		return FALSE;
	}

	config.is_filterstemporary = !(provider->flags & FWPM_PROVIDER_FLAG_PERSISTENT);
	FwpmFreeMemory0 ((PVOID_PTR)&provider);

	if (!_wfp_replacefilters (engine_handle, NULL, rules, app->guids, FALSE, FALSE, DBG_ARG))
		return FALSE;

	_r_obj_cleararray (app->guids);

	return TRUE;
}

_Success_ (return == ERROR_SUCCESS)
ULONG _wfp_dumpcallouts (
	_In_ HANDLE engine_handle,
	_In_ LPCGUID provider_id,
	_Outptr_ PR_ARRAY_PTR out_buffer
)
{
	FWPM_CALLOUT0 **callouts_enum = NULL, *callout;
	HANDLE enum_handle = NULL;
	PR_ARRAY guids = NULL;
	UINT32 return_count;
	ULONG status;

	*out_buffer = NULL;

	status = FwpmCalloutCreateEnumHandle0 (engine_handle, NULL, &enum_handle);

	if (status != ERROR_SUCCESS)
		return status;

	if (!enum_handle)
		return ERROR_NOT_FOUND;

	status = FwpmCalloutEnum0 (engine_handle, enum_handle, UINT32_MAX, &callouts_enum, &return_count);

	if (status != ERROR_SUCCESS)
		goto CleanupExit;

	if (!callouts_enum || !return_count)
	{
		status = ERROR_NOT_FOUND;

		goto CleanupExit;
	}

	guids = _r_obj_createarray (sizeof (GUID), return_count, NULL);

	for (UINT32 i = 0; i < return_count; i++)
	{
		callout = callouts_enum[i];

		if (!callout || !callout->providerKey)
			continue;

		if (IsEqualGUID (callout->providerKey, provider_id))
			_r_obj_addarrayitem (guids, &callout->calloutKey, NULL);
	}

	if (_r_obj_isempty2 (guids))
		status = ERROR_NOT_FOUND;

CleanupExit:

	if (status == ERROR_SUCCESS)
	{
		*out_buffer = guids;
	}
	else
	{
		if (guids)
			_r_obj_dereference (guids); // cleanup!

		*out_buffer = NULL;
	}

	if (enum_handle)
		FwpmCalloutDestroyEnumHandle0 (engine_handle, enum_handle);

	if (callouts_enum)
		FwpmFreeMemory0 ((PVOID_PTR)&callouts_enum);

	return status;
}

_Success_ (return == ERROR_SUCCESS)
ULONG _wfp_dumpfilters (
	_In_ HANDLE engine_handle,
	_In_ LPCGUID provider_id,
	_In_ BOOLEAN family_only,
	_Outptr_ PR_ARRAY_PTR out_buffer
)
{
	FWPM_FILTER0 **filters_enum = NULL;
	FWPM_FILTER0 *filter;
	PR_ARRAY guids = NULL;
	HANDLE enum_handle = NULL;
	UINT32 return_count;
	ULONG status;

	status = FwpmFilterCreateEnumHandle0 (engine_handle, NULL, &enum_handle);

	if (status != ERROR_SUCCESS)
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmFilterCreateEnumHandle0", NULL, status);

		*out_buffer = NULL;

		return status;
	}

	status = FwpmFilterEnum0 (engine_handle, enum_handle, UINT32_MAX, &filters_enum, &return_count);

	if (status != ERROR_SUCCESS)
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"FwpmFilterEnum0", NULL, status);

		goto CleanupExit;
	}

	if (!filters_enum || !return_count)
	{
		status = ERROR_NOT_FOUND;

		goto CleanupExit;
	}

	guids = _r_obj_createarray (sizeof (GUID), return_count, NULL);

	for (UINT32 i = 0; i < return_count; i++)
	{
		filter = filters_enum[i];

		if (!filter || !filter->providerKey)
			continue;

		if (family_only && (filter->providerData.size != sizeof (family_tag) || !filter->providerData.data ||
			memcmp (filter->providerData.data, &family_tag, sizeof (family_tag)) != 0 ||
			!IsEqualGUID (&filter->subLayerKey, &GUID_WfpSublayer)))
			continue;

		if (IsEqualGUID (filter->providerKey, provider_id) && !_wfp_isproductkey (&filter->filterKey))
			_r_obj_addarrayitem (guids, &filter->filterKey, NULL);
	}

	if (_r_obj_isempty2 (guids))
		status = ERROR_NOT_FOUND;

CleanupExit:

	if (status == ERROR_SUCCESS)
	{
		*out_buffer = guids;
	}
	else
	{
		if (guids)
			_r_obj_dereference (guids); // cleanup!

		*out_buffer = NULL;
	}

	if (enum_handle)
		FwpmFilterDestroyEnumHandle0 (engine_handle, enum_handle);

	if (filters_enum)
		FwpmFreeMemory0 ((PVOID_PTR)&filters_enum);

	return status;
}

static BOOLEAN _wfp_removeallfilters (
	_In_ HANDLE engine_handle
)
{
	PR_ARRAY callouts = NULL, filters = NULL;
	BOOLEAN is_success = FALSE;
	ULONG status;

	_r_queuedlock_acquireexclusive (&lock_transaction);

	// Release dynamic references before enumerating or deleting policy objects.
	if (!_wfp_closeproductengine (FALSE))
		goto CleanupExit;

	status = _wfp_dumpfilters (engine_handle, &GUID_WfpProvider, FALSE, &filters);

	if (status != ERROR_SUCCESS && status != ERROR_NOT_FOUND)
		goto CleanupExit;

	status = _wfp_dumpcallouts (engine_handle, &GUID_WfpProvider, &callouts);

	if (status != ERROR_SUCCESS && status != ERROR_NOT_FOUND)
		goto CleanupExit;

	if (filters)
		_wfp_securefilterarray (engine_handle, filters, FALSE, DBG_ARG);

	if (callouts)
		_wfp_securecalloutarray (engine_handle, callouts, FALSE);

	_app_setprovidersecurity (engine_handle, &GUID_WfpProvider, FALSE);
	_app_setsublayersecurity (engine_handle, &GUID_WfpSublayer, FALSE);

	if (!_wfp_transact_start (engine_handle, DBG_ARG))
		goto RestoreSecurity;

	if (filters && !_wfp_deletefilterarray (engine_handle, filters, DBG_ARG))
		goto AbortTransaction;

	if (!_wfp_deletepolicyobjects (engine_handle, callouts))
		goto AbortTransaction;

	if (!_wfp_transact_commit (engine_handle, DBG_ARG))
		goto RestoreSecurity;

	_wfp_clearfilter_ids ();
	is_success = TRUE;

	goto CleanupExit;

AbortTransaction:

	FwpmTransactionAbort0 (engine_handle);

RestoreSecurity:

	if (filters)
		_wfp_securefilterarray (engine_handle, filters, TRUE, DBG_ARG);

	if (callouts)
		_wfp_securecalloutarray (engine_handle, callouts, TRUE);

	_app_setprovidersecurity (engine_handle, &GUID_WfpProvider, TRUE);
	_app_setsublayersecurity (engine_handle, &GUID_WfpSublayer, TRUE);

CleanupExit:

	if (callouts)
		_r_obj_dereference (callouts);

	if (filters)
		_r_obj_dereference (filters);

	_r_queuedlock_releaseexclusive (&lock_transaction);

	return is_success;
}

BOOLEAN _wfp_uninitialize (
	_In_ HANDLE engine_handle,
	_In_ BOOLEAN is_full
)
{
	FWP_VALUE0 val = {0};
	BOOLEAN is_success = TRUE;
	ULONG status;

	if (is_full)
	{
		if (!_wfp_removeallfilters (engine_handle))
			return FALSE;
	}
	else
	{
		_r_queuedlock_acquireexclusive (&lock_transaction);
		is_success = _wfp_closeproductengine (TRUE);
		_r_queuedlock_releaseexclusive (&lock_transaction);
	}

	if (config.is_neteventset)
	{
		_wfp_logunsubscribe (engine_handle);

		if (!config.is_neteventenabled)
		{
			val.type = FWP_UINT32;
			val.uint32 = FALSE;

			status = FwpmEngineSetOption0 (engine_handle, FWPM_ENGINE_COLLECT_NET_EVENTS, &val);

			if (status == ERROR_SUCCESS)
				config.is_neteventset = FALSE;
		}
	}

	return is_success;
}

BOOLEAN _wfp_enablefilters (
	_In_opt_ HWND hwnd,
	_In_ HANDLE engine_handle
)
{
	if (!_wfp_installfilters (engine_handle))
		return FALSE;

	_wfp_initializeoptions (hwnd, engine_handle);

	return TRUE;
}

BOOLEAN _wfp_disablefilters (
	_In_opt_ HWND hwnd,
	_In_ HANDLE engine_handle,
	_In_ BOOLEAN is_change_windows_firewall
)
{
	if (is_change_windows_firewall && !_wfp_firewallenable (TRUE))
		return FALSE;

	if (!_wfp_uninitialize (engine_handle, TRUE))
		return FALSE;

	if (_r_sys_isosversiongreaterorequal (WINDOWS_10))
		_app_wufixenable (hwnd, FALSE);

	return TRUE;
}

VOID NTAPI _wfp_applythread (
	_In_ PVOID arglist
)
{
	PITEM_CONTEXT context;
	ENUM_INSTALL_TYPE install_type;
	HANDLE engine_handle;
	HWND hwnd;
	BOOLEAN is_success;

	_r_queuedlock_acquireshared (&lock_apply);

	context = (PITEM_CONTEXT)arglist;
	engine_handle = _wfp_getenginehandle ();
	hwnd = context->hwnd;

	if (context->is_install)
	{
		install_type = _wfp_isproviderinstalled (engine_handle);

		if (install_type != INSTALL_DISABLED)
			config.is_filterstemporary = (install_type == INSTALL_ENABLED_TEMPORARY);

		is_success = _wfp_enablefilters (hwnd, engine_handle);

		if (is_success)
		{
			if (context->is_change_windows_firewall)
				_wfp_firewallenable (FALSE);

			if (_r_sys_isosversiongreaterorequal (WINDOWS_10))
				_app_wufixenable (hwnd, _r_config_getboolean (L"IsWUFixEnabled", FALSE, NULL));
		}
	}
	else
	{
		_wfp_disablefilters (hwnd, engine_handle, context->is_change_windows_firewall);
	}

	_app_restoreinterfacestate (hwnd, TRUE);
	_app_setinterfacestate (hwnd, _r_dc_getwindowdpi (hwnd));
	_app_profile_save (hwnd);

	_r_freelist_deleteitem (&context_free_list, context);
	_r_queuedlock_releaseshared (&lock_apply);
	if (!_InterlockedDecrement (&wfp_pending) && hwnd && _app_product_getmask ())
		PostMessageW (hwnd, WM_TIMER, TIMER_PRODUCT_SCAN, 0);
}

BOOLEAN _wfp_firewallenable (
	_In_ BOOLEAN is_enable
)
{
	NET_FW_PROFILE_TYPE2 profile_types[] = {NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC};
	INetFwPolicy2 *INetFwPolicy = NULL;
	BOOLEAN is_success = TRUE;
	HRESULT status, co_status;

	co_status = CoInitializeEx (NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);

	if (FAILED (co_status) && co_status != RPC_E_CHANGED_MODE)
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"CoInitializeEx", NULL, co_status);

		return FALSE;
	}

	status = CoCreateInstance (&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (PVOID_PTR)&INetFwPolicy);

	if (FAILED (status))
	{
		_r_log (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"CoCreateInstance", L"IID_INetFwPolicy2", status);
		is_success = FALSE;

		goto CleanupExit;
	}

	for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (profile_types); i++)
	{
		status = INetFwPolicy2_put_FirewallEnabled (INetFwPolicy, profile_types[i], is_enable ? VARIANT_TRUE : VARIANT_FALSE);

		if (FAILED (status))
		{
			_r_log_v (LOG_LEVEL_ERROR, &GUID_TrayIcon, L"INetFwPolicy2_put_FirewallEnabled", status, L"%d", profile_types[i]);

			is_success = FALSE;
		}
	}

	INetFwPolicy2_Release (INetFwPolicy);

CleanupExit:

	if (SUCCEEDED (co_status))
		CoUninitialize ();

	return is_success;
}

BOOLEAN _wfp_firewallisenabled ()
{
	NET_FW_PROFILE_TYPE2 profile_types[] = {NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC};
	INetFwPolicy2 *INetFwPolicy = NULL;
	VARIANT_BOOL result = VARIANT_FALSE;
	HRESULT status;

	status = CoCreateInstance (&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (PVOID_PTR)&INetFwPolicy);

	if (SUCCEEDED (status))
	{
		for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (profile_types); i++)
		{
			status = INetFwPolicy2_get_FirewallEnabled (INetFwPolicy, profile_types[i], &result);

			if (SUCCEEDED (status))
			{
				if (result == VARIANT_TRUE)
					break;
			}
		}

		INetFwPolicy2_Release (INetFwPolicy);
	}

	if (result == VARIANT_TRUE)
		return TRUE;

	return FALSE;
}

_Success_ (NT_SUCCESS (return))
NTSTATUS _FwpmGetAppIdFromFileName1 (
	_Out_ PVOID_PTR byte_blob,
	_In_ PR_STRING path,
	_In_ ENUM_TYPE_DATA type,
	_In_ BOOLEAN is_family_exclusion
)
{
	R_STRINGREF path_skip_root;
	PR_STRING original_path;
	PR_STRING path_root;
	NTSTATUS status;

	*byte_blob = NULL;

	if (type == DATA_APP_REGULAR || type == DATA_APP_NETWORK || type == DATA_APP_SERVICE)
	{
		if (_r_str_gethash (&path->sr, TRUE) == config.ntoskrnl_hash)
		{
			ByteBlobAlloc (byte_blob, path->buffer, path->length + sizeof (UNICODE_NULL));

			return STATUS_SUCCESS;
		}
		else
		{
			status = _r_path_ntpathfromdos (&path->sr, TRUE, &original_path);

			if (!NT_SUCCESS (status))
			{
				// file is inaccessible or not found, maybe low-level driver preventing file access? try another way!
				// A user rule can still name an older, removed Store directory.
				// Only the extra block may synthesize that missing path.
				if (status == STATUS_OBJECT_NAME_NOT_FOUND || status == STATUS_FILE_IS_A_DIRECTORY || status == STATUS_ACCESS_DENIED ||
					(is_family_exclusion && status == STATUS_OBJECT_PATH_NOT_FOUND))
				{
					if (!_app_isappvalidpath (path))
					{
						return status;
					}
					else
					{
						// file path (without root)
						path_root = _r_obj_createstring2 (&path->sr);

						PathStripToRootW (path_root->buffer);

						_r_str_trimtonullterminator (&path_root->sr);

						status = _r_path_ntpathfromdos (&path_root->sr, FALSE, &original_path);

						if (!NT_SUCCESS (status))
						{
							_r_obj_dereference (path_root);

							return status;
						}

						// file path (without root)
						_r_obj_initializestringref (&path_skip_root, PathSkipRootW (path->buffer));

						_r_obj_movereference ((PVOID_PTR)&original_path, _r_obj_concatstringrefs (2, &original_path->sr, &path_skip_root));

						_r_str_tolower (&original_path->sr); // lower is important!

						_r_obj_dereference (path_root);
					}
				}
				else
				{
					return status;
				}
			}

			ByteBlobAlloc (byte_blob, original_path->buffer, original_path->length + sizeof (UNICODE_NULL));

			_r_obj_dereference (original_path);

			return STATUS_SUCCESS;
		}
	}
	else if (type == DATA_APP_DEVICE || type == DATA_APP_PICO)
	{
		original_path = _r_obj_createstring2 (&path->sr);

		if (type == DATA_APP_DEVICE)
			_r_str_tolower (&original_path->sr); // lower is important!

		ByteBlobAlloc (byte_blob, original_path->buffer, original_path->length + sizeof (UNICODE_NULL));

		_r_obj_dereference (original_path);

		return STATUS_SUCCESS;
	}

	return STATUS_FILE_NOT_AVAILABLE;
}

VOID ByteBlobAlloc (
	_Out_ PVOID_PTR byte_blob,
	_In_ LPCVOID data,
	_In_ ULONG_PTR bytes_count
)
{
	FWP_BYTE_BLOB *blob;

	blob = (FWP_BYTE_BLOB*)_r_mem_allocate (sizeof (FWP_BYTE_BLOB) + bytes_count);

	blob->size = (UINT32)(UINT_PTR)bytes_count;
	blob->data = PTR_ADD_OFFSET (blob, sizeof (FWP_BYTE_BLOB));

	RtlCopyMemory (blob->data, data, bytes_count);

	*byte_blob = blob;
}

VOID ByteBlobFree (
	_Inout_ PVOID_PTR byte_blob
)
{
	FWP_BYTE_BLOB *original_blob;

	original_blob = (FWP_BYTE_BLOB*)*byte_blob;
	*byte_blob = NULL;

	if (original_blob)
		_r_mem_free (original_blob);
}
