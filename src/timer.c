// simplewall
// Copyright (c) 2016-2026 Henry++

#include "global.h"

static R_QUEUED_LOCK timer_lock = PR_QUEUED_LOCK_INIT;

static VOID _app_timer_close (
	_Inout_ PITEM_APP ptr_app
)
{
	PTP_TIMER timer;

	timer = ptr_app->htimer;
	ptr_app->htimer = NULL;

	if (timer)
	{
		TpSetTimer (timer, NULL, 0, 0);
		TpReleaseTimer (timer);
	}
}

BOOLEAN _app_istimersactive ()
{
	PITEM_APP ptr_app = NULL;
	ULONG_PTR enum_key = 0;

	_r_queuedlock_acquireshared (&lock_apps);

	while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&ptr_app, NULL, &enum_key))
	{
		if (_app_istimerset (ptr_app))
		{
			_r_queuedlock_releaseshared (&lock_apps);

			return TRUE;
		}
	}

	_r_queuedlock_releaseshared (&lock_apps);

	return FALSE;
}

BOOLEAN _app_istimerset (
	_In_ PITEM_APP ptr_app
)
{
	BOOLEAN is_set;

	_r_queuedlock_acquireshared (&timer_lock);
	is_set = ptr_app->htimer && ptr_app->timer > 0;
	_r_queuedlock_releaseshared (&timer_lock);

	return is_set;
}

VOID _app_timer_set (
	_In_opt_ HWND hwnd,
	_Inout_ PITEM_APP ptr_app,
	_In_ LONG64 seconds
)
{
	_app_timer_setdeadline (hwnd, ptr_app, _r_unixtime_now () + seconds);
}

VOID _app_timer_setdeadline (
	_In_opt_ HWND hwnd,
	_Inout_ PITEM_APP ptr_app,
	_In_ LONG64 deadline
)
{
	LARGE_INTEGER timestamp;
	FILETIME file_time;
	NTSTATUS status = STATUS_SUCCESS;

	if (deadline <= _r_unixtime_now ())
	{
		_app_timer_reset (hwnd, ptr_app, TRUE);
		return;
	}

	_r_unixtime_to_filetime (&file_time, deadline);
	_r_calc_filetime2largeinteger (&timestamp, &file_time);

	_r_queuedlock_acquireexclusive (&timer_lock);

	if (!ptr_app->htimer)
		status = TpAllocTimer (&ptr_app->htimer, &_app_timer_callback, ULongToPtr (ptr_app->app_hash), NULL);

	if (NT_SUCCESS (status))
	{
		ptr_app->is_enabled = TRUE;
		ptr_app->timer = deadline;
		TpSetTimer (ptr_app->htimer, &timestamp, 0, 0);
	}

	_r_queuedlock_releaseexclusive (&timer_lock);

	if (!NT_SUCCESS (status))
	{
		_app_timer_reset (NULL, ptr_app, TRUE);

		if (hwnd)
			_r_show_errormessage (hwnd, L"Could not allocate timer!", NULL, status, ET_NATIVE);
		else
			_r_log (LOG_LEVEL_ERROR, NULL, L"TpAllocTimer", NULL, status);
	}

	if (hwnd)
		_app_listview_updateitemby_param (hwnd, ptr_app->app_hash, TRUE);
}

BOOLEAN _app_timer_reset (
	_In_opt_ HWND hwnd,
	_Inout_ PITEM_APP ptr_app,
	_In_ BOOLEAN is_destroyfilters
)
{
	LARGE_INTEGER retry_interval;
	BOOLEAN is_success;

	_r_queuedlock_acquireexclusive (&timer_lock);

	ptr_app->is_enabled = FALSE;

	_r_queuedlock_releaseexclusive (&timer_lock);

	is_success = !is_destroyfilters || _wfp_destroyfilters_array (_wfp_getenginehandle (), ptr_app->guids, DBG_ARG, FALSE);

	_r_queuedlock_acquireexclusive (&timer_lock);

	ptr_app->is_haveerrors = !is_success;

	if (is_success)
	{
		ptr_app->timer = 0;
		_app_timer_close (ptr_app);
	}
	else if (ptr_app->htimer)
	{
		ptr_app->timer = _r_unixtime_now ();
		TpSetTimer (ptr_app->htimer, _r_calc_millisecondstolargeinteger (&retry_interval, 5000), 0, 0);
	}

	_r_queuedlock_releaseexclusive (&timer_lock);

	if (hwnd)
		_app_listview_updateitemby_param (hwnd, ptr_app->app_hash, TRUE);

	return is_success;
}

VOID _app_timer_remove (
	_Inout_ PITEM_APP ptr_app
)
{
	_r_queuedlock_acquireexclusive (&timer_lock);
	ptr_app->timer = 0;
	_app_timer_close (ptr_app);
	_r_queuedlock_releaseexclusive (&timer_lock);
}

VOID NTAPI _app_timer_callback (
	_Inout_ PTP_CALLBACK_INSTANCE instance,
	_Inout_opt_ PVOID context,
	_Inout_ PTP_TIMER timer
)
{
	HWND hwnd;

	hwnd = _r_app_gethwnd ();

	if (hwnd)
		SendNotifyMessageW (hwnd, WM_APP_TIMER_EXPIRED, PtrToUlong (context), (LPARAM)timer);
}

VOID _app_timer_expire (
	_In_ HWND hwnd,
	_In_ ULONG app_hash,
	_In_ PTP_TIMER timer
)
{
	WCHAR buffer[0x100];
	PR_STRING display_name;
	PITEM_APP ptr_app;
	ULONG icon_id = NIIF_INFO;
	BOOLEAN is_expired;

	ptr_app = _app_getappitem (app_hash);

	if (!ptr_app)
		return;

	_r_queuedlock_acquireshared (&timer_lock);
	is_expired = ptr_app->htimer == timer && ptr_app->timer > 0 && ptr_app->timer <= _r_unixtime_now ();
	_r_queuedlock_releaseshared (&timer_lock);

	if (!is_expired)
	{
		_r_obj_dereference (ptr_app);
		return;
	}

	if (!_app_timer_reset (hwnd, ptr_app, TRUE))
	{
		_r_obj_dereference (ptr_app);
		return;
	}

	_app_listview_updateby_id (hwnd, ptr_app->type, PR_UPDATE_TYPE | PR_UPDATE_FORCE);

	_app_profile_save (hwnd);

	if (_r_config_getboolean (L"IsNotificationsTimer", TRUE, NULL))
	{
		if (!_r_config_getboolean (L"IsNotificationsSound", TRUE, NULL))
			icon_id |= NIIF_NOSOUND;

		display_name = _app_getappdisplayname (ptr_app, TRUE);

		_r_str_printf (buffer, RTL_NUMBER_OF (buffer), L"%s - %s", _r_app_getname (), _r_obj_getstringordefault (display_name, L"<noname>"));

		_r_tray_popup (hwnd, &GUID_TrayIcon, icon_id, buffer, _r_locale_getstring (IDS_STATUS_TIMER_DONE));

		if (display_name)
			_r_obj_dereference (display_name);
	}

	_r_obj_dereference (ptr_app);
}
