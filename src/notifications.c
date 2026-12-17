// simplewall
// Copyright (c) 2016-2026 Henry++

#include "global.h"

_Ret_maybenull_
HWND _app_notify_getwindow (
	_In_opt_ PITEM_LOG ptr_log
)
{
	HWND hwnd = (HWND)_InterlockedCompareExchangePointer ((volatile PVOID_PTR)&config.hnotification, NULL, NULL);

	if (hwnd)
	{
		if (ptr_log)
			_app_notify_show (hwnd, ptr_log);

		return hwnd;
	}

	if (!ptr_log)
		return NULL;

	_r_wnd_createwindow (_r_sys_getimagebase (), MAKEINTRESOURCE (IDD_NOTIFICATION), NULL, &NotificationProc, ptr_log);


	return (HWND)_InterlockedCompareExchangePointer ((volatile PVOID_PTR)&config.hnotification, NULL, NULL);
}

_Ret_maybenull_
PNOTIFY_CONTEXT _app_notify_getcontext (
	_In_ HWND hwnd
)
{
	return (PNOTIFY_CONTEXT)_r_wnd_getcontext (hwnd, SHORT_MAX);
}

VOID _app_notify_setcontext (
	_In_ HWND hwnd,
	_Inout_opt_ PNOTIFY_CONTEXT context
)
{
	if (context)
	{
		context->hwnd = hwnd;

		_r_wnd_setcontext (hwnd, SHORT_MAX, context);
	}
	else
	{
		_r_wnd_removecontext (hwnd, SHORT_MAX);
	}
}

BOOLEAN _app_notify_command (
	_In_ HWND hwnd,
	_In_ INT button_id,
	_In_opt_ LONG64 seconds
)
{
	PITEM_APP ptr_app;
	HWND hmain = _r_app_gethwnd ();

	ptr_app = _app_getappitem (_app_notify_getapp_id (hwnd));

	if (!ptr_app)
		return FALSE;

	if (button_id == IDC_ALLOW_BTN || button_id == IDC_BLOCK_BTN)
	{
		if (!_app_manual_decide (hmain, ptr_app, button_id == IDC_ALLOW_BTN, button_id == IDC_BLOCK_BTN, seconds))
		{
			_r_obj_dereference (ptr_app);
			_r_show_message (hwnd, MB_OK | MB_ICONERROR, NULL, _r_locale_getstring (IDS_AUTO_FAILED));
			return FALSE;
		}
	}
	else if (button_id == IDM_DISABLENOTIFICATIONS)
	{
		ptr_app->is_silent = TRUE;
	}

	ptr_app->last_notify = _r_unixtime_now ();
	_app_notify_freeobject (hwnd, ptr_app);

	if (hmain)
		_app_listview_updateby_id (hmain, ptr_app->type, PR_UPDATE_TYPE);

	_r_obj_dereference (ptr_app);
	_app_profile_save (hmain);

	return TRUE;
}

// At RECV_ACCEPT the multicast destination is the local address.
// A unicast packet to the same port remains an ordinary alert.
static BOOLEAN _app_notify_ismdns (
	_In_ PITEM_LOG event
)
{
	static const BYTE mdns4[] = {224, 0, 0, 251};
	static const BYTE mdns6[] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfb};

	if (event->direction != FWP_DIRECTION_INBOUND || event->protocol != IPPROTO_UDP || event->local_port != 5353)
		return FALSE;

	if (event->af == AF_INET)
		return memcmp (&event->local_addr, mdns4, sizeof (mdns4)) == 0;

	if (event->af == AF_INET6)
		return memcmp (event->local_addr6.u.Byte, mdns6, sizeof (mdns6)) == 0;

	return FALSE;
}

// Keep the default drop and its log entry. A multicast query shouldn't
// prompt the user to replace an outbound grant with a two-way exception.
static BOOLEAN _app_notify_quietmdns (
	_In_ PITEM_APP app,
	_In_ PITEM_LOG event
)
{
	BOOLEAN quiet = FALSE;

	if (!event->is_default_block || !_app_notify_ismdns (event) ||
		(_app_product_getmask () & PRODUCT_STORE_SELECTION) != PRODUCT_STORE_SELECTION)
		return FALSE;

	if (app->type != DATA_APP_REGULAR || app->app_hash != event->app_hash || !event->path ||
		!app->original_path || !app->real_path || !_r_str_isequal (&app->original_path->sr, &event->path->sr, TRUE) ||
		!_r_str_isequal (&app->real_path->sr, &event->path->sr, TRUE))
		return FALSE;

	_r_queuedlock_acquireshared (&lock_transaction);

	if (_wfp_isfamilyactive () && !app->manual_override && !app->auto_block_owner && !app->is_haveerrors &&
		!app->timer && !_app_istimerset (app) && !_app_isapphaverule (app->app_hash, TRUE) &&
		!_app_product_blockowner (app, PRODUCT_DESKTOP))
	{
		if (app->is_enabled)
			quiet = app->product_mask == PRODUCT_DESKTOP && _app_product_iscurrent (app);
		else
			quiet = event->is_verified_desktop;
	}

	_r_queuedlock_releaseshared (&lock_transaction);
	return quiet;
}

BOOLEAN _app_notify_addobject (
	_In_ PITEM_LOG ptr_log
)
{
	static BOOLEAN logged_mdns = FALSE;
	PITEM_APP ptr_app;
	LONG64 current_time, notification_timeout;
	BOOLEAN is_shown;

	ptr_app = _app_getappitem (ptr_log->app_hash);
	if (!ptr_app)
		return FALSE;

	notification_timeout = _r_config_getlong64 (L"NotificationsTimeout", NOTIFY_TIMEOUT_DEFAULT, NULL);
	current_time = _r_unixtime_now ();
	if (ptr_app->is_silent || (ptr_app->auto_block_owner && ptr_log->is_default_block) ||
		(notification_timeout > 0 && current_time - ptr_app->last_notify <= notification_timeout))
	{
		_r_obj_dereference (ptr_app);
		return FALSE;
	}

	if (_app_notify_quietmdns (ptr_app, ptr_log))
	{
		// Limit diagnostics to the first quiet drop per session.
		if (!logged_mdns)
		{
			_r_log_v (LOG_LEVEL_DEBUG, NULL, L"Codex desktop mDNS blocked silently", 0,
				L"layer=%s filter=%llu", _r_obj_getstringordefault (ptr_log->layer_name, L"unknown"), ptr_log->filter_id);
			logged_mdns = TRUE;
		}

		_r_obj_dereference (ptr_app);
		return FALSE;
	}

	if (_app_auto_covered (ptr_app, ptr_log) || _app_product_retiredalert (ptr_app, ptr_log))
	{
		_r_obj_dereference (ptr_app);
		return FALSE;
	}

	ptr_app->last_notify = current_time;
	_r_obj_swapreference ((PVOID_PTR)&ptr_app->notification, ptr_log);
	is_shown = _app_notify_getwindow (ptr_log) != NULL;

	// Diagnose a future unexpected Store prompt without recording paths,
	// addresses or ports, or enabling network logging.
	if (is_shown && (_app_product_getmask () & PRODUCT_STORE_FAMILY) && ptr_log->path &&
		_r_str_findstring2 (&ptr_log->path->sr, L"\\OpenAI.Codex_", TRUE) != SIZE_MAX)
	{
		_r_log_v (LOG_LEVEL_DEBUG, NULL, L"Codex Store alert (path candidate)", 0,
			L"layer=%s filter=%llu default=%d protocol=%u mdns=%d family_active=%d verified_desktop=%d grant_mask=%lu last_reason=%ld",
			_r_obj_getstringordefault (ptr_log->layer_name, L"unknown"), ptr_log->filter_id, ptr_log->is_default_block,
			(UINT)ptr_log->protocol, _app_notify_ismdns (ptr_log), _wfp_isfamilyactive (), ptr_log->is_verified_desktop,
			ptr_app->product_mask, ptr_app->decision_reason);
	}

	_r_obj_dereference (ptr_app);

	if (is_shown && _r_config_getboolean (L"IsNotificationsSound", TRUE, NULL) &&
		(!_r_config_getboolean (L"IsNotificationsFullscreenSilentMode", TRUE, NULL) || !_r_wnd_isfullscreenmode ()))
	{
		_app_notify_playsound ();
	}

	return is_shown;
}

VOID _app_notify_reconcile (
	_Inout_ PITEM_APP ptr_app
)
{
	HWND hwnd;
	BOOLEAN quiet_mdns;

	if (!ptr_app->notification)
		return;

	quiet_mdns = _app_notify_quietmdns (ptr_app, ptr_app->notification);

	if (!quiet_mdns && !_app_auto_covered (ptr_app, ptr_app->notification) &&
		!_app_product_retiredalert (ptr_app, ptr_app->notification))
		return;

	// A product approval dialog can still own the foreground. Its caller
	// reconciles the triggering alert again after the modal window closes.
	hwnd = _app_notify_getwindow (NULL);

	if (hwnd && !IsWindowEnabled (hwnd) && _app_notify_getapp_id (hwnd) == ptr_app->app_hash)
		return;

	// Discovery may have arrived before verification. Its cooldown must
	// not suppress the next unrelated connection after we retire the alert.
	if (quiet_mdns)
		ptr_app->last_notify = 0;

	_app_notify_freeobject (hwnd, ptr_app);
}

static VOID _app_notify_dismiss (
	_In_ HWND hwnd
)
{
	PITEM_APP app = _app_getappitem (_app_notify_getapp_id (hwnd));

	if (app)
	{
		// Dismiss only the displayed event. Keep other queued apps and
		// allow fresh events after the ordinary notification timeout.
		app->last_notify = _r_unixtime_now ();
		_r_obj_clearreference ((PVOID_PTR)&app->notification);
		_r_obj_dereference (app);
	}

	DestroyWindow (hwnd);
}

VOID _app_notify_freeobject (
	_In_opt_ HWND hwnd,
	_Inout_ PITEM_APP ptr_app
)
{
	if (!hwnd)
		hwnd = _app_notify_getwindow (NULL);

	if (ptr_app->notification)
		_r_obj_clearreference ((PVOID_PTR)&ptr_app->notification);

	if (hwnd && _app_notify_getapp_id (hwnd) == ptr_app->app_hash)
	{
		if (_app_notify_getnextapp_id (hwnd) != 0)
		{
			_app_notify_refresh (hwnd);
		}
		else
		{
			DestroyWindow (hwnd);
		}
	}
}

_Ret_maybenull_
PITEM_LOG _app_notify_getobject (
	_In_ ULONG app_hash
)
{
	PITEM_APP ptr_app;
	PITEM_LOG ptr_log;

	ptr_app = _app_getappitem (app_hash);

	if (!ptr_app)
		return NULL;

	ptr_log = (PITEM_LOG)_r_obj_referencesafe (ptr_app->notification);

	_r_obj_dereference (ptr_app);

	return ptr_log;
}

_Ret_maybenull_
HICON _app_notify_getapp_icon (
	_In_ HWND hwnd
)
{
	PNOTIFY_CONTEXT context = _app_notify_getcontext (hwnd);

	return context ? context->hicon : NULL;
}

_Success_ (return != 0)
ULONG _app_notify_getapp_id (
	_In_ HWND hwnd
)
{
	PNOTIFY_CONTEXT context = _app_notify_getcontext (hwnd);

	return context ? context->app_hash : 0;
}

_Success_ (return != 0)
ULONG _app_notify_getnextapp_id (
	_In_ HWND hwnd
)
{
	PNOTIFY_CONTEXT context;
	PITEM_APP ptr_app = NULL;
	ULONG_PTR enum_key = 0;
	ULONG next_hash = 0;

	context = _app_notify_getcontext (hwnd);

	if (!context)
		return 0;

	_r_queuedlock_acquireshared (&lock_apps);

	while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&ptr_app, NULL, &enum_key))
	{
		if (!ptr_app->notification)
			continue;

		// exclude current app from enumeration
		if (ptr_app->app_hash == context->app_hash)
			continue;

		next_hash = ptr_app->app_hash;

		break;
	}

	_r_queuedlock_releaseshared (&lock_apps);

	if (next_hash)
		context->app_hash = next_hash;

	return next_hash;
}

VOID _app_notify_setapp_icon (
	_In_ HWND hwnd,
	_In_opt_ HICON hicon
)
{
	PNOTIFY_CONTEXT context;
	HICON hicon_prev;

	context = _app_notify_getcontext (hwnd);

	if (!context)
		return;

	if (!hicon)
		hicon = _app_icons_getdefaultapp_hicon ();

	hicon_prev = context->hicon;
	context->hicon = hicon;

	RedrawWindow (hwnd, NULL, NULL, RDW_ALLCHILDREN | RDW_ERASE | RDW_INVALIDATE);

	if (hicon_prev)
		DestroyIcon (hicon_prev);
}

VOID _app_notify_setapp_id (
	_In_ HWND hwnd,
	_In_opt_ ULONG app_hash
)
{
	PNOTIFY_CONTEXT context = _app_notify_getcontext (hwnd);

	if (context)
		context->app_hash = app_hash;
}

VOID _app_notify_show (
	_In_ HWND hwnd,
	_In_ PITEM_LOG ptr_log
)
{
	PR_STRING empty, loading, localized_string = NULL, string = NULL;
	WCHAR window_title[0x80];
	PITEM_APP ptr_app;
	HDWP hdefer;
	BOOLEAN is_fullscreenmode;

	ptr_app = _app_getappitem (ptr_log->app_hash);

	if (!ptr_app)
	{
		DestroyWindow (hwnd);
		return;
	}

	// set notification information
	_app_notify_setapp_id (hwnd, ptr_log->app_hash);
	_app_notify_setapp_icon (hwnd, NULL);

	// set window title
	_r_str_printf (window_title, RTL_NUMBER_OF (window_title), L"%s - %s", _r_locale_getstring (IDS_NOTIFY_TITLE), _r_app_getname ());

	_r_ctrl_setstring (hwnd, 0, window_title);

	hdefer = BeginDeferWindowPos (2);

	empty = _r_locale_getstring_ex (IDS_STATUS_EMPTY);

	if (_r_obj_isstringempty (empty))
		_r_obj_movereference ((PVOID_PTR)&empty, _r_obj_createstring (L"Empty..."));

	loading = _r_locale_getstring_ex (IDS_LOADING);

	if (_r_obj_isstringempty (loading))
		_r_obj_movereference ((PVOID_PTR)&loading, _r_obj_createstring (L"Loading..."));

	// print name
	_r_obj_movereference ((PVOID_PTR)&localized_string, _r_obj_concatstrings (2, _r_locale_getstring (IDS_NAME), L":"));
	_r_obj_movereference ((PVOID_PTR)&string, _app_getappdisplayname (ptr_app, TRUE));
	_r_ctrl_settablestring (hwnd, &hdefer, IDC_FILE_ID, &localized_string->sr, IDC_FILE_TEXT, string ? &string->sr : &empty->sr);

	// print signature
	_r_obj_movereference ((PVOID_PTR)&localized_string, _r_obj_concatstrings (2, _r_locale_getstring (IDS_SIGNATURE), L":"));
	_r_ctrl_settablestring (hwnd, &hdefer, IDC_SIGNATURE_ID, &localized_string->sr, IDC_SIGNATURE_TEXT, &loading->sr);

	// print address
	_r_obj_movereference ((PVOID_PTR)&localized_string, _r_obj_concatstrings (2, _r_locale_getstring (IDS_ADDRESS), L":"));
	_r_ctrl_settablestring (hwnd, &hdefer, IDC_ADDRESS_ID, &localized_string->sr, IDC_ADDRESS_TEXT, &loading->sr);

	// print host
	_r_obj_movereference ((PVOID_PTR)&localized_string, _r_obj_concatstrings (2, _r_locale_getstring (IDS_HOST), L":"));
	_r_ctrl_settablestring (hwnd, &hdefer, IDC_HOST_ID, &localized_string->sr, IDC_HOST_TEXT, &loading->sr);

	// print port
	_r_obj_movereference ((PVOID_PTR)&localized_string, _r_obj_concatstrings (2, _r_locale_getstring (IDS_PORT), L":"));
	_r_obj_movereference ((PVOID_PTR)&string, _app_formatport (ptr_log->remote_port, ptr_log->protocol));
	_r_ctrl_settablestring (hwnd, &hdefer, IDC_PORT_ID, &localized_string->sr, IDC_PORT_TEXT, string ? &string->sr : &empty->sr);

	// print direction
	_r_obj_movereference ((PVOID_PTR)&localized_string, _r_obj_concatstrings (2, _r_locale_getstring (IDS_DIRECTION), L":"));
	_r_obj_movereference ((PVOID_PTR)&string, _app_db_getdirectionname (ptr_log->direction, ptr_log->is_loopback, TRUE));
	_r_ctrl_settablestring (hwnd, &hdefer, IDC_DIRECTION_ID, &localized_string->sr, IDC_DIRECTION_TEXT, string ? &string->sr : &empty->sr);

	// print filter name
	_r_obj_movereference ((PVOID_PTR)&localized_string, _r_obj_concatstrings (2, _r_locale_getstring (IDS_FILTER), L":"));
	_r_ctrl_settablestring (hwnd, &hdefer, IDC_FILTER_ID, &localized_string->sr, IDC_FILTER_TEXT, ptr_log->filter_name ? &ptr_log->filter_name->sr : &empty->sr);

	// print date
	_r_obj_movereference ((PVOID_PTR)&localized_string, _r_obj_concatstrings (2, _r_locale_getstring (IDS_DATE), L":"));
	_r_obj_movereference ((PVOID_PTR)&string, _r_format_unixtime (ptr_log->timestamp, FDTF_SHORTDATE | FDTF_LONGTIME));
	_r_ctrl_settablestring (hwnd, &hdefer, IDC_DATE_ID, &localized_string->sr, IDC_DATE_TEXT, string ? &string->sr : &empty->sr);

	if (hdefer)
		EndDeferWindowPos (hdefer);

	//_r_ctrl_setstring (hwnd, IDC_RULES_BTN, _r_locale_getstring (IDS_TRAY_RULES));
	_r_ctrl_setstring (hwnd, IDC_ALLOW_BTN, _r_locale_getstring (IDS_ACTION_ALLOW));
	_r_ctrl_setstring (hwnd, IDC_BLOCK_BTN, _r_locale_getstring (IDS_ACTION_BLOCK));

	// prevent fullscreen apps lose focus
	is_fullscreenmode = _r_wnd_isfullscreenmode ();

	if (!is_fullscreenmode)
		_r_wnd_top (hwnd, TRUE);

	// set safety timeout
	_app_notify_settimeout (hwnd);

	// set correct position
	_app_notify_setposition (hwnd, FALSE);

	ShowWindow (hwnd, SW_SHOWNA);
	UpdateWindow (hwnd);

	InvalidateRect (hwnd, NULL, TRUE);

	// query busy information
	_app_notify_queueinfo (hwnd, ptr_log);

	if (string)
		_r_obj_dereference (string);

	_r_obj_dereference (localized_string);
	_r_obj_dereference (ptr_app);
	_r_obj_dereference (loading);
	_r_obj_dereference (empty);
}

// play notification sound even when system have "nosound" mode
VOID _app_notify_playsound ()
{
	static PR_STRING cached_path = NULL;

	PR_STRING path;
	HANDLE hkey;
	ULONG flags = SND_ASYNC | SND_NODEFAULT | SND_NOWAIT | SND_SENTRY;
	NTSTATUS status;

	if (_r_obj_isstringempty (cached_path) || !_r_fs_isexists (&cached_path->sr))
	{
		status = _r_reg_openkey (&hkey, HKEY_CURRENT_USER, L"AppEvents\\Schemes\\Apps\\.Default\\" NOTIFY_SOUND_NAME L"\\.Default", 0, KEY_READ);

		if (NT_SUCCESS (status))
		{
			status = _r_reg_querystring (hkey, NULL, &path, NULL);

			if (NT_SUCCESS (status))
				_r_obj_movereference ((PVOID_PTR)&cached_path, path);

			NtClose (hkey);
		}
	}

	if (_r_obj_isstringempty (cached_path) || !_r_fs_isexists (&cached_path->sr) || !PlaySoundW (cached_path->buffer, NULL, flags | SND_FILENAME))
		PlaySoundW (NOTIFY_SOUND_NAME, NULL, flags);
}

VOID _app_notify_queueinfo (
	_In_ HWND hwnd,
	_In_ PITEM_LOG ptr_log
)
{
	PITEM_CONTEXT context;

	context = (PITEM_CONTEXT)_r_freelist_allocateitem (&context_free_list);

	context->hwnd = hwnd;
	context->base_address = _r_obj_reference (ptr_log);

	_r_workqueue_queueitem (&resolve_notify_queue, &_app_queue_notifyinformation, context);
}

BOOLEAN _app_notify_killprocess (
	_In_ HWND hwnd
)
{
	PSYSTEM_PROCESS_INFORMATION process, spi;
	PNOTIFY_CONTEXT context;
	PITEM_APP ptr_app;
	PR_STRING file_name, real_path;
	WCHAR path[32768];
	HANDLE hprocess;
	NTSTATUS status;
	BOOLEAN is_terminated = FALSE;

	context = _app_notify_getcontext (hwnd);
	if (!context)
		return FALSE;

	ptr_app = _app_getappitem (context->app_hash);
	if (!ptr_app)
		return FALSE;

	real_path = (PR_STRING)_r_obj_referencesafe (ptr_app->real_path);
	_r_obj_dereference (ptr_app);
	if (!real_path)
		return FALSE;

	status = _r_sys_enumprocesses (&spi);
	if (!NT_SUCCESS (status))
	{
		_r_show_errormessage (hwnd, L"Could not enumerate processes!", NULL, status, ET_NATIVE);
		_r_log (LOG_LEVEL_ERROR, NULL, L"_r_sys_enumprocesses", NULL, status);
		_r_obj_dereference (real_path);
		return FALSE;
	}

	file_name = _r_path_getbasenamestring (&real_path->sr);
	process = PR_FIRST_PROCESS (spi);

	do
	{
		R_STRINGREF process_name;
		DWORD path_length = RTL_NUMBER_OF (path);

		process_name.buffer = process->ImageName.Buffer;
		process_name.length = process->ImageName.Length;
		if (!process_name.buffer || !_r_str_isequal (&file_name->sr, &process_name, TRUE))
			continue;

		status = _r_sys_openprocess (&hprocess, HandleToULong (process->UniqueProcessId), PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE);
		if (!NT_SUCCESS (status))
			continue;

		if (QueryFullProcessImageNameW (hprocess, 0, path, &path_length) && _r_str_isequal2 (&real_path->sr, path, TRUE))
		{
			status = NtTerminateProcess (hprocess, STATUS_SUCCESS);
			if (NT_SUCCESS (status))
				is_terminated = TRUE;
			else
				_r_show_errormessage (hwnd, L"Cannot terminate process!", file_name->buffer, status, ET_NATIVE);
		}

		NtClose (hprocess);
	}
	while ((process = PR_NEXT_PROCESS (process)));

	_r_obj_dereference (file_name);
	_r_obj_dereference (real_path);
	_r_mem_free (spi);
	return is_terminated;
}

VOID _app_notify_refresh (
	_In_ HWND hwnd
)
{
	PITEM_LOG ptr_log;

	if (!_r_wnd_isvisible (hwnd, TRUE) || !_r_config_getboolean (L"IsNotificationsEnabled", TRUE, NULL))
	{
		DestroyWindow (hwnd);
		return;
	}

	ptr_log = _app_notify_getobject (_app_notify_getapp_id (hwnd));

	if (!ptr_log)
	{
		DestroyWindow (hwnd);
		return;
	}

	_app_notify_show (hwnd, ptr_log);

	_r_obj_dereference (ptr_log);
}

VOID _app_notify_setposition (
	_In_ HWND hwnd,
	_In_ BOOLEAN is_forced
)
{
	MONITORINFO monitor_info = {0};
	APPBARDATA taskbar_rect = {0};
	R_RECTANGLE window_rect;
	HMONITOR hmonitor;
	PRECT rect;
	LONG border_x;

	if (!_r_wnd_getwindowrect (hwnd, &window_rect))
		return;

	if (!is_forced && _r_wnd_isvisible (hwnd, FALSE))
	{
		_r_wnd_adjustrectangletoworkingarea (hwnd, &window_rect);
		_r_wnd_setposition (hwnd, &window_rect.position, NULL);

		return;
	}

	if (_r_config_getboolean (L"IsNotificationsOnTray", FALSE, NULL))
	{
		monitor_info.cbSize = sizeof (MONITORINFO);

		hmonitor = MonitorFromWindow (hwnd, MONITOR_DEFAULTTONEAREST);

		if (GetMonitorInfoW (hmonitor, &monitor_info))
		{
			taskbar_rect.cbSize = sizeof (APPBARDATA);

			if (SHAppBarMessage (ABM_GETTASKBARPOS, &taskbar_rect))
			{
				border_x = _r_dc_getsystemmetrics (SM_CXBORDER, _r_dc_getwindowdpi (hwnd));
				rect = &monitor_info.rcWork;

				if (taskbar_rect.uEdge == ABE_LEFT)
				{
					window_rect.left = taskbar_rect.rc.right + border_x;
					window_rect.top = (rect->bottom - window_rect.height) - border_x;
				}
				else if (taskbar_rect.uEdge == ABE_TOP)
				{
					window_rect.left = (rect->right - window_rect.width) - border_x;
					window_rect.top = taskbar_rect.rc.bottom + border_x;
				}
				else if (taskbar_rect.uEdge == ABE_RIGHT)
				{
					window_rect.left = (rect->right - window_rect.width) - border_x;
					window_rect.top = (rect->bottom - window_rect.height) - border_x;
				}
				else //if (taskbar_rect.uEdge == ABE_BOTTOM)
				{
					window_rect.left = (rect->right - window_rect.width) - border_x;
					window_rect.top = (rect->bottom - window_rect.height) - border_x;
				}

				_r_wnd_adjustrectangletoworkingarea (NULL, &window_rect);
				_r_wnd_setposition (hwnd, &window_rect.position, NULL);

				return;
			}
		}
	}

	// display window on center (depends on error, config etc...)
	_r_wnd_center (hwnd, NULL);

	_r_window_restoreposition (hwnd, L"notification");
}

VOID _app_notify_settimeout (
	_In_ HWND hwnd
)
{
	_r_ctrl_enable (hwnd, IDC_KILLPROCESS_BTN, FALSE);
	_r_ctrl_enable (hwnd, IDC_RULES_BTN, FALSE);
	_r_ctrl_enable (hwnd, IDC_ALLOW_BTN, FALSE);
	_r_ctrl_enable (hwnd, IDC_BLOCK_BTN, FALSE);
	_r_ctrl_enable (hwnd, IDC_NEXT_BTN, FALSE);

	_r_sys_settimer (hwnd, GENERAL_ID, NOTIFY_TIMER_SAFETY_TIMEOUT, NULL);
}

VOID _app_notify_initialize (
	_Inout_ PNOTIFY_CONTEXT context,
	_In_ LONG dpi_value
)
{
	NONCLIENTMETRICS ncm = {0};
	HBITMAP hbmp_allow, hbmp_block, hbmp_cross, hbmp_next, hbmp_rules;
	LONG icon_large, icon_small;

	// destroy previous resources
	SAFE_DELETE_OBJECT (context->hfont_title);
	SAFE_DELETE_OBJECT (context->hfont_link);
	SAFE_DELETE_OBJECT (context->hfont_text);

	SAFE_DELETE_ICON (context->hico_allow);
	SAFE_DELETE_ICON (context->hico_block);
	SAFE_DELETE_ICON (context->hico_cross);
	SAFE_DELETE_ICON (context->hico_next);
	SAFE_DELETE_ICON (context->hico_rules);

	icon_small = _r_dc_getsystemmetrics (SM_CXSMICON, dpi_value);
	icon_large = _r_dc_getsystemmetrics (SM_CXICON, dpi_value);

	// set window icon
	_r_wnd_seticon (context->hwnd, _r_sys_loadsharedicon (NULL, MAKEINTRESOURCE (SIH_EXCLAMATION), icon_small), _r_sys_loadsharedicon (NULL, MAKEINTRESOURCE (SIH_EXCLAMATION), icon_large));

	// set window font
	ncm.cbSize = sizeof (NONCLIENTMETRICS);

	if (_r_dc_getsystemparametersinfo (SPI_GETNONCLIENTMETRICS, ncm.cbSize, &ncm, dpi_value))
	{
		context->hfont_title = _app_createfont (&ncm.lfCaptionFont, 12, FALSE, dpi_value);
		context->hfont_link = _app_createfont (&ncm.lfMessageFont, 9, TRUE, dpi_value);
		context->hfont_text = _app_createfont (&ncm.lfMessageFont, 9, FALSE, dpi_value);

		_r_ctrl_setfont (context->hwnd, 0, context->hfont_text);

		_r_ctrl_setfont (context->hwnd, IDC_HEADER_ID, context->hfont_title);
		_r_ctrl_setfont (context->hwnd, IDC_FILE_TEXT, context->hfont_link);

		for (INT i = IDC_SIGNATURE_TEXT; i <= IDC_DATE_TEXT; i++)
			_r_edit_setmargin (context->hwnd, i, 0, 0);

		for (INT i = IDC_SIGNATURE_TEXT; i <= IDC_NEXT_BTN; i++)
			_r_ctrl_setfont (context->hwnd, i, context->hfont_text);
	}

	// load images
	_r_res_loadimage (&hbmp_rules, _r_sys_getimagebase (), L"PNG", MAKEINTRESOURCE (IDP_SETTINGS), &GUID_ContainerFormatPng, icon_small, icon_small);
	_r_res_loadimage (&hbmp_allow, _r_sys_getimagebase (), L"PNG", MAKEINTRESOURCE (IDP_ALLOW), &GUID_ContainerFormatPng, icon_small, icon_small);
	_r_res_loadimage (&hbmp_block, _r_sys_getimagebase (), L"PNG", MAKEINTRESOURCE (IDP_BLOCK), &GUID_ContainerFormatPng, icon_small, icon_small);
	_r_res_loadimage (&hbmp_cross, _r_sys_getimagebase (), L"PNG", MAKEINTRESOURCE (IDP_CROSS), &GUID_ContainerFormatPng, icon_small, icon_small);
	_r_res_loadimage (&hbmp_next, _r_sys_getimagebase (), L"PNG", MAKEINTRESOURCE (IDP_NEXT), &GUID_ContainerFormatPng, icon_small, icon_small);

	// set button configuration
	if (hbmp_rules)
	{
		context->hico_rules = _r_dc_bitmaptoicon (hbmp_rules, icon_small, icon_small);

		DeleteObject (hbmp_rules);
	}

	if (hbmp_cross)
	{
		context->hico_cross = _r_dc_bitmaptoicon (hbmp_cross, icon_small, icon_small);

		DeleteObject (hbmp_cross);
	}

	if (hbmp_allow)
	{
		context->hico_allow = _r_dc_bitmaptoicon (hbmp_allow, icon_small, icon_small);

		DeleteObject (hbmp_allow);
	}

	if (hbmp_block)
	{
		context->hico_block = _r_dc_bitmaptoicon (hbmp_block, icon_small, icon_small);

		DeleteObject (hbmp_block);
	}

	if (hbmp_next)
	{
		context->hico_next = _r_dc_bitmaptoicon (hbmp_next, icon_small, icon_small);

		DeleteObject (hbmp_next);
	}

	_r_button_seticon (context->hwnd, IDC_RULES_BTN, context->hico_rules);
	_r_button_seticon (context->hwnd, IDC_KILLPROCESS_BTN, context->hico_cross);
	_r_button_seticon (context->hwnd, IDC_ALLOW_BTN, context->hico_allow);
	_r_button_seticon (context->hwnd, IDC_BLOCK_BTN, context->hico_block);
	_r_button_seticon (context->hwnd, IDC_NEXT_BTN, context->hico_next);

	_r_button_setmargins (context->hwnd, IDC_RULES_BTN, dpi_value);
	_r_button_setmargins (context->hwnd, IDC_KILLPROCESS_BTN, dpi_value);
	_r_button_setmargins (context->hwnd, IDC_ALLOW_BTN, dpi_value);
	_r_button_setmargins (context->hwnd, IDC_BLOCK_BTN, dpi_value);
	_r_button_setmargins (context->hwnd, IDC_NEXT_BTN, dpi_value);
}

VOID _app_notify_destroy (
	_In_ HWND hwnd
)
{
	PNOTIFY_CONTEXT context;

	_InterlockedCompareExchangePointer ((volatile PVOID_PTR)&config.hnotification, NULL, hwnd);

	context = _app_notify_getcontext (hwnd);

	if (!context)
		return;

	// remove context
	_app_notify_setcontext (hwnd, NULL);

	SAFE_DELETE_OBJECT (context->hfont_title);
	SAFE_DELETE_OBJECT (context->hfont_link);
	SAFE_DELETE_OBJECT (context->hfont_text);
	SAFE_DELETE_ICON (context->hico_allow);
	SAFE_DELETE_ICON (context->hico_block);
	SAFE_DELETE_ICON (context->hico_cross);
	SAFE_DELETE_ICON (context->hico_next);
	SAFE_DELETE_ICON (context->hico_rules);
	SAFE_DELETE_ICON (context->hicon);

	_r_mem_free (context); // cleanup!
}

VOID _app_notify_drawgradient (
	_In_ HDC hdc,
	_In_ LPCRECT rect
)
{
	COLORREF gradient_arr[] = {RGB (0, 68, 112), RGB (7, 111, 95)};
	GRADIENT_RECT gradient_rect = {0};
	TRIVERTEX trivertx[2] = {0};

	static_assert (RTL_NUMBER_OF (gradient_arr) == RTL_NUMBER_OF (trivertx), "Invalid array size!");

	gradient_rect.LowerRight = 1;
	gradient_rect.UpperLeft = 0;

	for (ULONG_PTR i = 0; i < RTL_NUMBER_OF (trivertx); i++)
	{
		trivertx[i].Red = GetRValue (gradient_arr[i]) << 8;
		trivertx[i].Green = GetGValue (gradient_arr[i]) << 8;
		trivertx[i].Blue = GetBValue (gradient_arr[i]) << 8;

		if (i == 0)
		{
			trivertx[i].x = -1;
			trivertx[i].y = -1;
		}
		else
		{
			trivertx[i].x = rect->right;
			trivertx[i].y = rect->bottom;
		}
	}

	GradientFill (hdc, trivertx, RTL_NUMBER_OF (trivertx), &gradient_rect, 1, GRADIENT_FILL_RECT_H);
}

static VOID _app_notify_setdetails (
	_In_ HWND hwnd,
	_Inout_ PNOTIFY_DETAILS details
)
{
	const INT labels[] = {IDS_SIGNATURE, IDS_ADDRESS, IDS_HOST};
	const INT controls[] = {IDC_SIGNATURE_ID, IDC_ADDRESS_ID, IDC_HOST_ID};
	const INT values[] = {IDC_SIGNATURE_TEXT, IDC_ADDRESS_TEXT, IDC_HOST_TEXT};
	BOOLEAN show_signature = _r_config_getboolean (L"IsCertificatesEnabled", TRUE, NULL);
	BOOLEAN show_host = _r_config_getboolean (L"IsNetworkResolutionsEnabled", TRUE, NULL);
	PR_STRING data[] = {show_signature ? details->signature : NULL, details->address, show_host ? details->host : NULL};
	PITEM_LOG displayed_log;
	PR_STRING label;
	R_STRINGREF value;
	HDWP hdefer;
	BOOLEAN is_current;

	if (!_r_wnd_isvisible (hwnd, FALSE))
		return;

	displayed_log = _app_notify_getobject (_app_notify_getapp_id (hwnd));
	if (!displayed_log)
		return;

	is_current = displayed_log == details->log;
	_r_obj_dereference (displayed_log);
	if (!is_current)
		return;

	_app_notify_setapp_icon (hwnd, details->icon);
	details->icon = NULL;

	hdefer = BeginDeferWindowPos (RTL_NUMBER_OF (controls));
	for (ULONG i = 0; i < RTL_NUMBER_OF (controls); i++)
	{
		label = _r_obj_concatstrings (2, _r_locale_getstring (labels[i]), L":");
		_r_obj_initializestringref (&value, _r_obj_getstringordefault (data[i], _r_locale_getstring (i == 0 && show_signature ? IDS_SIGN_UNSIGNED : IDS_STATUS_EMPTY)));
		_r_ctrl_settablestring (hwnd, &hdefer, controls[i], &label->sr, values[i], &value);
		_r_obj_dereference (label);
	}
	if (hdefer)
		EndDeferWindowPos (hdefer);
}

INT_PTR CALLBACK NotificationProc (
	_In_ HWND hwnd,
	_In_ UINT msg,
	_In_ WPARAM wparam,
	_In_ LPARAM lparam
)
{
	switch (msg)
	{
		case WM_INITDIALOG:
		{
			PNOTIFY_CONTEXT context;
			PITEM_LOG ptr_log;
			HWND current_hwnd, htip;

			current_hwnd = (HWND)_InterlockedCompareExchangePointer ((volatile PVOID_PTR)&config.hnotification, hwnd, config.hnotification);

			if (current_hwnd)
				DestroyWindow (current_hwnd);

			// initialize window context
			context = (PNOTIFY_CONTEXT)_r_mem_allocate (sizeof (NOTIFY_CONTEXT));

			_app_notify_setcontext (hwnd, context);

			// set correct position
			_app_notify_setposition (hwnd, FALSE);

			_app_notify_initialize (context, _r_dc_getwindowdpi (hwnd));

			// initialize tips
			htip = _r_tooltip_create (hwnd);

			if (htip)
			{
				_r_tooltip_settext (htip, hwnd, IDC_FILE_TEXT, LPSTR_TEXTCALLBACK);
				_r_tooltip_settext (htip, hwnd, IDC_RULES_BTN, LPSTR_TEXTCALLBACK);
				_r_tooltip_settext (htip, hwnd, IDC_KILLPROCESS_BTN, LPSTR_TEXTCALLBACK);
				_r_tooltip_settext (htip, hwnd, IDC_ALLOW_BTN, LPSTR_TEXTCALLBACK);
				_r_tooltip_settext (htip, hwnd, IDC_BLOCK_BTN, LPSTR_TEXTCALLBACK);
				_r_tooltip_settext (htip, hwnd, IDC_NEXT_BTN, LPSTR_TEXTCALLBACK);
			}

			// display log information
			ptr_log = (PITEM_LOG)lparam;

			_app_notify_show (hwnd, ptr_log);

			_r_theme_initialize (hwnd);

			break;
		}

		case WM_CLOSE:
		{
			_app_notify_dismiss (hwnd);
			return TRUE;
		}

		case WM_DESTROY:
		{
			_r_window_saveposition (hwnd, L"notification");
			break;
		}

		case WM_NCDESTROY:
		{
			_app_notify_destroy (hwnd);
			break;
		}

		case WM_NOTIFY_DETAILS:
		{
			_app_notify_setdetails (hwnd, (PNOTIFY_DETAILS)lparam);
			return TRUE;
		}

		case WM_TIMER:
		{
			KillTimer (hwnd, wparam);

			if (wparam != GENERAL_ID)
				break;

			_r_ctrl_enable (hwnd, IDC_RULES_BTN, TRUE);
			_r_ctrl_enable (hwnd, IDC_KILLPROCESS_BTN, TRUE);
			_r_ctrl_enable (hwnd, IDC_ALLOW_BTN, TRUE);
			_r_ctrl_enable (hwnd, IDC_BLOCK_BTN, TRUE);
			_r_ctrl_enable (hwnd, IDC_NEXT_BTN, TRUE);

			break;
		}

		case WM_DPICHANGED:
		{
			PNOTIFY_CONTEXT context = _app_notify_getcontext (hwnd);

			_r_wnd_message_dpichanged (hwnd, wparam, lparam);

			if (context)
				_app_notify_initialize (context, LOWORD (wparam));

			_app_notify_refresh (hwnd);

			break;
		}

		case WM_SETTINGCHANGE:
		{
			_r_wnd_message_settingchange (hwnd, wparam, lparam);
			break;
		}

		case WM_PAINT:
		{
			PAINTSTRUCT ps;
			HDC hdc;

			hdc = BeginPaint (hwnd, &ps);

			if (!hdc)
				break;

			_r_dc_drawwindow (hdc, hwnd, TRUE);

			EndPaint (hwnd, &ps);

			break;
		}

		case WM_CTLCOLORDLG:
		case WM_CTLCOLORSTATIC:
		{
			HDC hdc = (HDC)wparam;
			INT text_clr = (msg == WM_CTLCOLORSTATIC && GetDlgCtrlID ((HWND)lparam) == IDC_FILE_TEXT) ? COLOR_HIGHLIGHT : COLOR_WINDOWTEXT;

			SetBkMode (hdc, TRANSPARENT); // HACK!!!

			SetTextColor (hdc, GetSysColor (text_clr));
			SetDCBrushColor (hdc, GetSysColor (COLOR_WINDOW));

			return (INT_PTR)GetStockObject (DC_BRUSH);
		}

		case WM_DRAWITEM:
		{
			LPDRAWITEMSTRUCT draw_info = (LPDRAWITEMSTRUCT)lparam;
			PR_STRING string;
			HICON hicon;
			RECT rect;
			LONG dpi_value, icon_size_x, wnd_spacing;

			if (draw_info->CtlID != IDC_HEADER_ID)
				break;

			dpi_value = _r_dc_getwindowdpi (hwnd);

			icon_size_x = _r_dc_getsystemmetrics (SM_CXICON, dpi_value);
			wnd_spacing = _r_dc_getdpi (12, dpi_value);

			SetBkMode (draw_info->hDC, TRANSPARENT); // HACK!!!

			// draw title gradient
			_app_notify_drawgradient (draw_info->hDC, &draw_info->rcItem);

			// draw title text
			string = _r_locale_getstring_ex (IDS_NOTIFY_HEADER);

			if (string)
			{
				SetTextColor (draw_info->hDC, RGB (255, 255, 255));
				SetRect (&rect, wnd_spacing, 0, _r_calc_rectwidth (&draw_info->rcItem) - (wnd_spacing * 3) - icon_size_x, _r_calc_rectheight (&draw_info->rcItem));

				_r_dc_drawtext (NULL, draw_info->hDC, &string->sr, &rect, 0, 0, DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOCLIP | DT_NOPREFIX, 0);

				_r_obj_dereference (string);
			}

			// draw title icon
			hicon = _app_notify_getapp_icon (hwnd);

			if (hicon)
			{
				SetRect (&rect, _r_calc_rectwidth (&draw_info->rcItem) - icon_size_x - wnd_spacing, (_r_calc_rectheight (&draw_info->rcItem) / 2) - (icon_size_x / 2), icon_size_x, icon_size_x);

				DrawIconEx (draw_info->hDC, rect.left, rect.top, hicon, rect.right, rect.bottom, 0, NULL, DI_IMAGE | DI_MASK);
			}

			SetWindowLongPtrW (hwnd, DWLP_MSGRESULT, TRUE);

			return TRUE;
		}

		case WM_SETCURSOR:
		{
			if (GetDlgCtrlID ((HWND)wparam) == IDC_FILE_TEXT)
			{
				SetCursor (LoadCursorW (NULL, IDC_HAND));

				SetWindowLongPtrW (hwnd, DWLP_MSGRESULT, TRUE);

				return TRUE;
			}

			break;
		}

		case WM_LBUTTONDOWN:
		{
			_r_wnd_sendmessage (hwnd, 0, WM_SYSCOMMAND, SC_MOVE | HTCAPTION, 0);
			break;
		}

		case WM_ENTERSIZEMOVE:
		case WM_EXITSIZEMOVE:
		case WM_CAPTURECHANGED:
		{
			LONG_PTR ex_style = _r_wnd_getstyle (hwnd, GWL_EXSTYLE);

			if (!(ex_style & WS_EX_LAYERED))
				_r_wnd_setstyle (hwnd, WS_EX_LAYERED, WS_EX_LAYERED, GWL_EXSTYLE);

			SetLayeredWindowAttributes (hwnd, 0, (msg == WM_ENTERSIZEMOVE) ? 150 : 255, LWA_ALPHA);
			SetCursor (LoadCursorW (NULL, (msg == WM_ENTERSIZEMOVE) ? IDC_SIZEALL : IDC_ARROW));

			break;
		}

		case WM_NOTIFY:
		{
			LPNMHDR nmlp = (LPNMHDR)lparam;

			switch (nmlp->code)
			{
				case BCN_DROPDOWN:
				{
					PNOTIFY_CONTEXT context;
					R_RECTANGLE rectangle;
					PITEM_LOG ptr_log;
					RECT rect;
					HMENU hsubmenu;

					context = _app_notify_getcontext (hwnd);

					if (!context || !_r_ctrl_isenabled (hwnd, (INT)(INT_PTR)nmlp->idFrom))
						break;

					if (nmlp->idFrom != IDC_ALLOW_BTN && nmlp->idFrom != IDC_BLOCK_BTN && nmlp->idFrom != IDC_RULES_BTN)
						break;

					hsubmenu = CreatePopupMenu ();
					if (!hsubmenu)
						break;

					ptr_log = _app_notify_getobject (context->app_hash);

					if (nmlp->idFrom == IDC_RULES_BTN)
					{
						_app_generate_rulescontrol (hsubmenu, context->app_hash, ptr_log);
					}
					else if (nmlp->idFrom == IDC_ALLOW_BTN)
					{
						_app_generate_timerscontrol (hsubmenu, context->app_hash);
						if (ptr_log && ptr_log->is_default_block && ptr_log->direction == FWP_DIRECTION_OUTBOUND)
							_app_product_addmenu (hsubmenu, context->app_hash);

						// "allow everything from this publisher / folder"
						_app_autorules_generatemenu (hsubmenu, context->app_hash, TRUE);
					}
					else if (nmlp->idFrom == IDC_BLOCK_BTN)
					{
						// "block everything from this publisher / folder"
						_app_autorules_generatemenu (hsubmenu, context->app_hash, FALSE);
					}

					if (GetClientRect (nmlp->hwndFrom, &rect))
					{
						ClientToScreen (nmlp->hwndFrom, (PPOINT)&rect);

						_r_wnd_recttorectangle (&rectangle, &rect);
						_r_wnd_adjustrectangletoworkingarea (nmlp->hwndFrom, &rectangle);
						_r_wnd_rectangletorect (&rect, &rectangle);

						UINT command_id = TrackPopupMenuEx (hsubmenu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, rect.left, rect.top, hwnd, NULL);
						if (command_id && IsWindow (hwnd))
						{
							PITEM_LOG current_log = _app_notify_getobject (_app_notify_getapp_id (hwnd));
							if (ptr_log && current_log == ptr_log)
								_r_wnd_sendmessage (hwnd, 0, WM_COMMAND, command_id, 0);

							if (current_log)
								_r_obj_dereference (current_log);
						}
					}

					DestroyMenu (hsubmenu);
					if (ptr_log)
						_r_obj_dereference (ptr_log);

					break;
				}

				case TTN_GETDISPINFO:
				{
					LPNMTTDISPINFOW lpnmdi = (LPNMTTDISPINFOW)lparam;
					static WCHAR buffer[0x200];
					PR_STRING string;
					HWND hmain;
					ULONG app_hash;
					INT ctrl_id, listview_id = 0;

					if ((lpnmdi->uFlags & TTF_IDISHWND) == 0)
						break;

					buffer[0] = UNICODE_NULL;
					ctrl_id = GetDlgCtrlID ((HWND)lpnmdi->hdr.idFrom);

					if (ctrl_id == IDC_FILE_TEXT)
					{
						app_hash = _app_notify_getapp_id (hwnd);

						hmain = _r_app_gethwnd ();

						if (hmain)
						{
							if (_app_getappinfobyhash (app_hash, INFO_LISTVIEW_ID, &listview_id, sizeof (INT)))
							{
								string = _app_gettooltipbylparam (hmain, listview_id, app_hash);

								if (string)
								{
									_r_str_copy (buffer, RTL_NUMBER_OF (buffer), string->buffer);

									_r_obj_dereference (string);
								}
							}
						}
					}
					else if (ctrl_id == IDC_RULES_BTN)
					{
						_r_str_copy (buffer, RTL_NUMBER_OF (buffer), _r_locale_getstring (IDS_NOTIFY_TOOLTIP));
					}
					else if (ctrl_id == IDC_ALLOW_BTN)
					{
						_r_str_copy (buffer, RTL_NUMBER_OF (buffer), _r_locale_getstring (IDS_ACTION_ALLOW_HINT));
					}
					else if (ctrl_id == IDC_BLOCK_BTN)
					{
						_r_str_copy (buffer, RTL_NUMBER_OF (buffer), _r_locale_getstring (IDS_ACTION_BLOCK_HINT));
					}
					else if (ctrl_id == IDC_KILLPROCESS_BTN)
					{
						_r_str_copy (buffer, RTL_NUMBER_OF (buffer), _r_locale_getstring (IDS_ACTION_TERMINATE_HINT));
					}
					else if (ctrl_id == IDC_NEXT_BTN)
					{
						_r_str_copy (buffer, RTL_NUMBER_OF (buffer), L"NEXT!");
					}
					else
					{
						string = _r_ctrl_getstring (hwnd, ctrl_id);

						if (string)
						{
							_r_str_copy (buffer, RTL_NUMBER_OF (buffer), string->buffer);

							_r_obj_dereference (string);
						}
					}

					if (!_r_str_isempty2 (buffer))
						lpnmdi->lpszText = buffer;

					break;
				}
			}

			break;
		}

		case WM_COMMAND:
		{
			INT ctrl_id = LOWORD (wparam);

			if (ctrl_id == IDM_NOTIFY_ALLOW_REMOTE || (ctrl_id >= IDX_RULES_SPECIAL && ctrl_id <= IDX_RULES_SPECIAL_END))
			{
				PITEM_RULE ptr_rule = NULL;
				PITEM_APP ptr_app;
				PITEM_LOG ptr_log;
				PR_STRING rule;
				PR_LIST rules;
				ITEM_ADDRESS address;
				HWND hmain;
				ULONG_PTR rule_idx = 0;
				ULONG app_hash;

				app_hash = _app_notify_getapp_id (hwnd);
				ptr_app = _app_getappitem (app_hash);
				if (!ptr_app)
					return FALSE;

				hmain = _r_app_gethwnd ();
				if (ctrl_id == IDM_NOTIFY_ALLOW_REMOTE)
				{
					ptr_log = _app_notify_getobject (app_hash);
					if (ptr_log)
					{
						rule = _app_formataddress (ptr_log->af, 0, &ptr_log->remote_addr, ptr_log->remote_port, FMTADDR_AS_RULE);
						if (rule && _app_parserulestring (&rule->sr, &address) &&
							(address.format == NET_ADDRESS_IPV4 || address.format == NET_ADDRESS_IPV6) &&
							(ptr_log->direction == FWP_DIRECTION_INBOUND || ptr_log->direction == FWP_DIRECTION_OUTBOUND))
						{
							ptr_rule = _app_addrule (rule, rule, NULL, ptr_log->direction, FWP_ACTION_PERMIT, ptr_log->protocol, ptr_log->af);
							ptr_rule->weight = FWW_RULE_USER;
							_app_ruleenable (ptr_rule, TRUE, FALSE);
							_r_obj_addhashtableitem (ptr_rule->apps, app_hash, NULL);

							_r_queuedlock_acquireexclusive (&lock_rules);
							_r_obj_addlistitem (rules_list, _r_obj_reference (ptr_rule), &rule_idx);
							_r_queuedlock_releaseexclusive (&lock_rules);

							if (hmain)
								_app_listview_addruleitem (hmain, ptr_rule, rule_idx, TRUE);
						}

						if (rule)
							_r_obj_dereference (rule);

						_r_obj_dereference (ptr_log);
					}
				}
				else
				{
					rule_idx = (ULONG_PTR)(ctrl_id - IDX_RULES_SPECIAL);
					ptr_rule = _app_getrulebyid (rule_idx);
					if (ptr_rule)
					{
						BOOLEAN is_enable = !(ptr_rule->is_enabled && _r_obj_findhashtable (ptr_rule->apps, app_hash));
						if (!_app_setruletoapp (hmain, ptr_rule, INT_ERROR, ptr_app, is_enable))
						{
							_r_obj_dereference (ptr_rule);
							ptr_rule = NULL;
						}
					}
				}

				if (ptr_rule)
				{
					_app_notify_freeobject (hwnd, ptr_app);
					if (_wfp_isfiltersinstalled ())
					{
						rules = _r_obj_createlist (1, NULL);
						_r_obj_addlistitem (rules, ptr_rule, NULL);
						_wfp_createrulefilters (_wfp_getenginehandle (), rules, DBG_ARG, FALSE);
						_r_obj_dereference (rules);
					}

					if (hmain)
					{
						_app_listview_updateitemby_param (hmain, app_hash, TRUE);
						_app_listview_updateitemby_param (hmain, rule_idx, FALSE);
						_app_listview_updateby_id (hmain, DATA_LISTVIEW_CURRENT, PR_UPDATE_TYPE);
					}

					_app_profile_save (hmain);
					_r_obj_dereference (ptr_rule);
				}

				_r_obj_dereference (ptr_app);
				return FALSE;
			}
			else if (ctrl_id >= IDX_TIMER && ctrl_id <= (IDX_TIMER + (RTL_NUMBER_OF (timer_array) - 1)))
			{
				ULONG_PTR timer_idx;

				if (!_r_ctrl_isenabled (hwnd, IDC_ALLOW_BTN))
					return FALSE;

				timer_idx = (ULONG_PTR)(ctrl_id - IDX_TIMER);

				_app_notify_command (hwnd, IDC_ALLOW_BTN, timer_array[timer_idx]);

				return FALSE;
			}

			switch (ctrl_id)
			{
				case IDCANCEL: // process Esc key
				{
					_app_notify_dismiss (hwnd);
					return TRUE;
				}

				case IDC_FILE_TEXT:
				{
					ULONG app_hash;

					if (!_r_app_gethwnd ())
						break;

					app_hash = _app_notify_getapp_id (hwnd);

					if (app_hash)
						_app_listview_showitemby_param (_r_app_gethwnd (), app_hash, TRUE);

					break;
				}

				case IDC_RULES_BTN:
				{
					PEDITOR_CONTEXT context;
					PITEM_APP ptr_app;

					ptr_app = _app_getappitem (_app_notify_getapp_id (hwnd));

					if (!ptr_app)
						break;

					context = _app_editor_createwindow (_r_app_gethwnd (), ptr_app, 1, FALSE, SIZE_MAX);

					if (context)
					{
						_app_profile_save (_r_app_gethwnd ());
						_app_editor_deletewindow (context);
					}

					_app_notify_freeobject (hwnd, ptr_app);

					_r_obj_dereference (ptr_app);

					break;
				}

				case IDC_ALLOW_BTN:
				case IDC_BLOCK_BTN:
				case IDC_NEXT_BTN:
				{
					if (_r_ctrl_isenabled (hwnd, ctrl_id))
						_app_notify_command (hwnd, ctrl_id, 0);

					break;
				}

				case IDM_PRODUCT_ALLOW:
				{
					ULONG app_hash = _app_notify_getapp_id (hwnd);

					if (app_hash && _app_product_dialog (hwnd, app_hash))
					{
						PITEM_APP app = _app_getappitem (app_hash);

						if (app)
						{
							_app_notify_reconcile (app);

							_r_obj_dereference (app);
						}
					}

					break;
				}

				case IDM_AUTORULE_ALLOW_PUBLISHER:
				case IDM_AUTORULE_ALLOW_PATH:
				case IDM_AUTORULE_BLOCK_PUBLISHER:
				case IDM_AUTORULE_BLOCK_PATH:
				{
					_app_autorules_createfromnotify (hwnd, ctrl_id);
					break;
				}

				case IDC_KILLPROCESS_BTN:
				{
					if (_app_notify_killprocess (hwnd))
						_r_ctrl_enable (hwnd, ctrl_id, FALSE);

					break;
				}

				case IDM_OPENRULESEDITOR:
				{
					PR_STRING app_name, rule_name, rule_string;
					PEDITOR_CONTEXT context;
					PITEM_RULE ptr_rule;
					PITEM_APP ptr_app;
					PITEM_LOG ptr_log;
					HWND hmain;
					ULONG_PTR rule_idx;

					ptr_log = _app_notify_getobject (_app_notify_getapp_id (hwnd));

					if (!ptr_log)
						break;

					ptr_app = _app_getappitem (ptr_log->app_hash);

					if (!ptr_app)
					{
						_r_obj_dereference (ptr_log);
						break;
					}

					app_name = _app_getappdisplayname (ptr_app, TRUE);
					rule_string = _app_formataddress (ptr_log->af, 0, &ptr_log->remote_addr, ptr_log->remote_port, FMTADDR_AS_RULE);
					rule_name = _r_format_string (L"%s - %s", _r_obj_getstring (app_name), _r_obj_getstring (rule_string));

					ptr_rule = _app_addrule (rule_name, rule_string, NULL, ptr_log->direction, FWP_ACTION_PERMIT, ptr_log->protocol, ptr_log->af);

					_r_obj_addhashtableitem (ptr_rule->apps, ptr_log->app_hash, NULL);

					_app_ruleenable (ptr_rule, TRUE, TRUE);

					context = _app_editor_createwindow (_r_app_gethwnd (), ptr_rule, 0, TRUE, SIZE_MAX);

					if (context)
					{
						rule_idx = _app_publishrule (ptr_rule);

						hmain = _r_app_gethwnd ();

						// set rule information
						if (hmain && rule_idx != SIZE_MAX)
						{
							_app_listview_addruleitem (hmain, ptr_rule, rule_idx, TRUE);

							// update app information
							_app_listview_updateitemby_param (hmain, ptr_log->app_hash, TRUE);

							_app_listview_updateby_id (hmain, DATA_LISTVIEW_CURRENT, PR_UPDATE_TYPE);
						}

						_app_profile_save (hwnd);

						_app_editor_deletewindow (context);
					}

					_app_notify_freeobject (hwnd, ptr_app);

					if (rule_string)
						_r_obj_dereference (rule_string);

					if (app_name)
						_r_obj_dereference (app_name);

					_r_obj_dereference (rule_name);
					_r_obj_dereference (ptr_rule);
					_r_obj_dereference (ptr_log);
					_r_obj_dereference (ptr_app);

					break;
				}

				case IDM_COPY: // ctrl+c
				case IDM_SELECT_ALL: // ctrl+a
				{
					R_STRINGREF sr = PR_STRINGREF_INIT (WC_EDIT);
					PR_STRING class_name;
					HWND hedit;

					hedit = GetFocus ();

					if (!hedit)
						break;

					class_name = _r_wnd_getclassname (hedit);

					if (!class_name)
						break;

					if (_r_str_isequal (&class_name->sr, &sr, TRUE))
					{
						if (ctrl_id == IDM_COPY)
						{
							_r_wnd_sendmessage (hedit, 0, WM_COPY, 0, 0); // edit control hotkey for "ctrl+c" (issue #597)
						}
						else if (ctrl_id == IDM_SELECT_ALL)
						{
							_r_edit_setselection (hedit, 0, 0, -1); // edit control hotkey for "ctrl+a"
						}
					}

					_r_obj_dereference (class_name);

					break;
				}
			}

			break;
		}
	}

	return FALSE;
}
