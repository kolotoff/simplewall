// simplewall
// Copyright (c) 2026 Henry++

#include "global.h"

// Consent is stored by product component. Generated executable permits
// always belong to a dynamic session, even with Store restart access.
static volatile LONG product_selection;
static volatile LONG product_generation;
static volatile LONG scan_pending;
static volatile LONG package_pending;
static volatile LONG package_generation;
static volatile LONG product_stopping;

VOID _app_product_stop ()
{
	_InterlockedExchange (&product_stopping, TRUE);
	_InterlockedIncrement (&product_generation);
}

typedef struct _PRODUCT_SCAN
{
	LONG generation;
	LONG registration;
	BOOLEAN package_only;
	PR_LIST paths;
	PR_LIST candidates;
} PRODUCT_SCAN, *PPRODUCT_SCAN;

ULONG _app_product_getmask ()
{
	return (ULONG)_InterlockedCompareExchange (&product_selection, 0, 0);
}

BOOLEAN _app_product_validmask (
	_In_ ULONG mask
)
{
	return !(mask & ~(PRODUCT_ALL | PRODUCT_STORE_FAMILY | PRODUCT_STORE_RESTART)) &&
		(!(mask & PRODUCT_STORE_FAMILY) || (mask & PRODUCT_STORE_GROUPS) == PRODUCT_STORE_GROUPS) &&
		(!(mask & PRODUCT_STORE_RESTART) || (mask & PRODUCT_STORE_FAMILY));
}

VOID _app_product_loadmask (
	_In_ ULONG mask
)
{
	if (!_app_product_validmask (mask))
		mask = 0;

	_InterlockedExchange (&product_selection, (LONG)mask);
	_InterlockedIncrement (&product_generation);
}

// A publisher or folder deny is evaluated in user mode, after the first
// packet. It cannot safely be ruled out for unknown future package files.
BOOLEAN _app_product_familyallowed (
	_In_ BOOLEAN rebuilding
)
{
	PITEM_AUTORULE rule;
	PITEM_RULE custom;
	BOOLEAN allowed = TRUE;

	if ((_app_product_getmask () & PRODUCT_STORE_SELECTION) != PRODUCT_STORE_SELECTION)
		return FALSE;

	_r_queuedlock_acquireshared (&lock_autorules);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (autorules_list); i++)
	{
		rule = _r_obj_getlistitem (autorules_list, i);

		if (rule && !rule->is_allow)
		{
			allowed = FALSE;
			break;
		}
	}

	_r_queuedlock_releaseshared (&lock_autorules);

	// A full transaction checks each new block before adding the family
	// filters. The old GUID arrays are empty on startup.
	if (!allowed || rebuilding)
		return allowed;

	// Never rely on a higher-weight user block that failed to install.
	_r_queuedlock_acquireshared (&lock_rules);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (rules_list); i++)
	{
		custom = _r_obj_getlistitem (rules_list, i);

		if (custom && custom->type == DATA_RULE_USER && custom->is_enabled && custom->action == FWP_ACTION_BLOCK &&
			(custom->is_haveerrors || _r_obj_isempty (custom->guids)))
		{
			allowed = FALSE;
			break;
		}
	}

	_r_queuedlock_releaseshared (&lock_rules);
	return allowed;
}

BOOLEAN _app_product_familyexcluded (
	_In_ PITEM_APP app
)
{
	if (!app->is_enabled && (app->manual_override || app->auto_block_owner))
		return TRUE;

	// A user rule can take ownership while a generated grant is still
	// pending withdrawal. Preserve its endpoint restrictions immediately.
	return app->type == DATA_APP_REGULAR && ((!app->is_enabled && app->is_silent) ||
		((!app->is_enabled || app->product_mask) && _app_isapphaverule (app->app_hash, TRUE)));
}

VOID _app_recordmanual (
	_Inout_ PITEM_APP ptr_app
)
{
	ptr_app->manual_override = TRUE;
	ptr_app->auto_block_owner = 0;
	ptr_app->product_restore = 0;
	ptr_app->product_mask = 0;
	ptr_app->product_temporary = FALSE;
	ptr_app->product_discovered = FALSE;
	ptr_app->auto_owner = 0;
	ptr_app->decision_reason = 0;

	if (!ptr_app->is_enabled)
	{
		ptr_app->permit_sequence = 0;
		RtlZeroMemory (&ptr_app->permit_time, sizeof (FILETIME));
	}
}

BOOLEAN _app_auto_eligible_locked (
	_In_ PITEM_APP ptr_app
)
{
	return ptr_app->type == DATA_APP_REGULAR && !ptr_app->manual_override && !ptr_app->is_enabled &&
		!ptr_app->auto_block_owner && !_app_istimerset (ptr_app) &&
		((!ptr_app->is_silent && !ptr_app->is_undeletable) || (ptr_app->product_restore & _app_product_getmask ())) &&
		!_app_isapphaverule (ptr_app->app_hash, TRUE);
}

BOOLEAN _app_auto_eligible (
	_In_ PITEM_APP ptr_app
)
{
	BOOLEAN eligible;

	// Rule membership changes use lock_transaction. Take the same lock only
	// for this snapshot, never while dispatching work to the UI.
	_r_queuedlock_acquireshared (&lock_transaction);
	eligible = _app_auto_eligible_locked (ptr_app);
	_r_queuedlock_releaseshared (&lock_transaction);

	return eligible;
}

// UI thread. A queued block may be stale, but an enabled checkbox is not
// evidence that this app, direction and IP family have a committed permit.
BOOLEAN _app_auto_covered (
	_In_ PITEM_APP ptr_app,
	_In_ PITEM_LOG ptr_log
)
{
	BOOLEAN earlier, covered;

	if (!ptr_log->is_default_block || ptr_log->event_sequence <= 0 || ptr_app->app_hash != ptr_log->app_hash ||
		!ptr_app->original_path || !ptr_log->path || !_r_str_isequal (&ptr_app->original_path->sr, &ptr_log->path->sr, TRUE))
		return FALSE;

	_r_queuedlock_acquireshared (&lock_transaction);

	// A drop may reach the WFP callback after the permit was committed.
	// For late delivery require a strict pre-commit timestamp and reject
	// missing timestamps or a clock that went backwards before receipt.
	earlier = ptr_log->event_sequence <= ptr_app->permit_sequence ||
		((ptr_log->event_time.dwHighDateTime || ptr_log->event_time.dwLowDateTime) &&
			CompareFileTime (&ptr_log->event_time, &ptr_app->permit_time) < 0 &&
			CompareFileTime (&ptr_log->received_time, &ptr_app->permit_time) >= 0);

	covered = earlier && ptr_app->is_enabled && !ptr_app->is_haveerrors &&
		_wfp_apphaspermit_locked (ptr_app, ptr_log->direction, ptr_log->af);

	_r_queuedlock_releaseshared (&lock_transaction);
	return covered;
}

static BOOLEAN _app_product_filestamp (
	_In_ PR_STRING path,
	_Out_ BY_HANDLE_FILE_INFORMATION *stamp
)
{
	HANDLE file;
	BOOLEAN success;

	file = CreateFileW (path->buffer, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_DELETE,
		NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);

	if (file == INVALID_HANDLE_VALUE)
		return FALSE;

	success = GetFileInformationByHandle (file, stamp) &&
		!(stamp->dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT));

	CloseHandle (file);

	return success;
}

BOOLEAN _app_product_iscurrent (
	_In_ PITEM_APP ptr_app
)
{
	BY_HANDLE_FILE_INFORMATION stamp;
	const BY_HANDLE_FILE_INFORMATION *saved = &ptr_app->product_file;

	if (!(_app_product_getmask () & ptr_app->product_mask) ||
		(ptr_app->product_temporary && _r_sys_gettickcount64 () >= ptr_app->product_expiry) ||
		!_app_product_filestamp (ptr_app->original_path, &stamp))
		return FALSE;

	return saved->dwVolumeSerialNumber == stamp.dwVolumeSerialNumber &&
		saved->nFileIndexHigh == stamp.nFileIndexHigh && saved->nFileIndexLow == stamp.nFileIndexLow &&
		saved->nFileSizeHigh == stamp.nFileSizeHigh && saved->nFileSizeLow == stamp.nFileSizeLow &&
		CompareFileTime (&saved->ftLastWriteTime, &stamp.ftLastWriteTime) == 0 &&
		CompareFileTime (&saved->ftCreationTime, &stamp.ftCreationTime) == 0;
}

// A deny Auto-rule must win over a product permission, including on discovery.
LONG64 _app_product_blockowner (
	_In_ PITEM_APP ptr_app,
	_In_ ULONG group
)
{
	PITEM_AUTORULE rule;
	LPWSTR publisher = (group & PRODUCT_VS_MASK) ? PRODUCT_SIGNER_VS : PRODUCT_SIGNER_CODEX;
	LONG64 owner = 0;

	// The signer required by this group is checked again at filter creation.
	// Inspect all denies, even when an earlier folder allow also matches.
	_r_queuedlock_acquireshared (&lock_autorules);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (autorules_list); i++)
	{
		rule = _r_obj_getlistitem (autorules_list, i);

		if (!rule || rule->is_allow)
			continue;

		if ((rule->publisher && _r_str_isequal2 (&rule->publisher->sr, publisher, TRUE)) ||
			(rule->path_expanded && _r_str_match (ptr_app->real_path->buffer, rule->path_expanded->buffer, TRUE)))
		{
			owner = rule->rule_id;
			break;
		}
	}

	_r_queuedlock_releaseshared (&lock_autorules);

	return owner;
}

FWP_ACTION_TYPE _app_product_action (
	_In_ PITEM_APP ptr_app,
	_In_ ULONG group,
	_Inout_opt_ PITEM_LOG event,
	_Out_ PLONG64 owner
)
{
	*owner = _app_product_blockowner (ptr_app, group);

	if (*owner)
		return FWP_ACTION_BLOCK;

	if (event && event->direction != FWP_DIRECTION_OUTBOUND)
	{
		// An inbound packet can arrive before the Store scan. Keep the
		// worker's verified identity for this notification only.
		event->is_verified_desktop = group == PRODUCT_DESKTOP;
		return FWP_ACTION_CONTINUE;
	}

	return FWP_ACTION_PERMIT;
}

BOOLEAN _app_product_grant (
	_In_ HWND hwnd,
	_Inout_ PITEM_APP ptr_app,
	_In_ ULONG group,
	_In_ BOOLEAN is_temporary
)
{
	PR_LIST apps;
	BOOLEAN applied;

	if (!(_app_product_getmask () & group) || !_app_auto_eligible (ptr_app) ||
		((ptr_app->is_silent || ptr_app->is_undeletable) && ptr_app->product_restore != group) ||
		!_wfp_isfiltersinstalled () || _app_product_blockowner (ptr_app, group))
	{
		ptr_app->decision_reason = IDS_AUTO_SKIPPED;
		return FALSE;
	}

	_r_queuedlock_acquireexclusive (&lock_profile);
	_r_queuedlock_acquireexclusive (&lock_transaction);

	if (!_app_product_filestamp (ptr_app->original_path, &ptr_app->product_file))
	{
		ptr_app->decision_reason = IDS_AUTO_MISMATCH;
		applied = FALSE;
	}
	else
	{
		ptr_app->product_mask = group;
		ptr_app->product_temporary = is_temporary;
		ptr_app->product_expiry = _r_sys_gettickcount64 () + 10 * 60 * 1000;
		ptr_app->is_enabled = TRUE;

		apps = _r_obj_createlist (1, NULL);
		_r_obj_addlistitem (apps, ptr_app, NULL);
		applied = _wfp_updatecheckeditems (_wfp_getenginehandle (), apps, TRUE) &&
			!ptr_app->is_haveerrors && _r_obj_getarraysize (ptr_app->guids) == 2;
		_r_obj_dereference (apps);

		if (applied)
		{
			ptr_app->product_restore = group;
			ptr_app->decision_reason = is_temporary ? IDS_AUTO_TEMP : IDS_AUTO_PRODUCT;
		}
		else
		{
			ptr_app->is_enabled = FALSE;
			ptr_app->product_mask = 0;
			ptr_app->product_temporary = FALSE;
			ptr_app->decision_reason = IDS_AUTO_FAILED;
		}
	}

	_r_queuedlock_releaseexclusive (&lock_transaction);
	_r_queuedlock_releaseexclusive (&lock_profile);

	_app_listview_updateitemby_param (hwnd, ptr_app->app_hash, TRUE);
	_app_listview_updateby_id (hwnd, ptr_app->type, PR_UPDATE_TYPE);

	return applied;
}

static PR_LIST _app_product_owned (
	_In_ ULONG groups,
	_In_ LONG64 auto_owner
)
{
	PITEM_APP ptr_app = NULL;
	ULONG_PTR key = 0;
	PR_LIST apps = _r_obj_createlist (8, &_r_obj_dereference);

	_r_queuedlock_acquireshared (&lock_apps);

	while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&ptr_app, NULL, &key))
	{
		if ((ptr_app->product_mask & groups) || (auto_owner && ptr_app->auto_owner == auto_owner))
			_r_obj_addlistitem (apps, _r_obj_reference (ptr_app), NULL);
	}

	_r_queuedlock_releaseshared (&lock_apps);

	return apps;
}

// The old process can outlive the Store directory. Leave the drop in the log
// and never create a permit for the retired path. Only retire its prompt when
// the same component is already covered at a newer verified location.
BOOLEAN _app_product_retiredalert (
	_In_ PITEM_APP ptr_app,
	_In_ PITEM_LOG ptr_log
)
{
	PITEM_APP current;
	PR_LIST owned;
	ULONG error;
	BOOLEAN retired = FALSE;

	if (!ptr_log->is_default_block || ptr_log->direction != FWP_DIRECTION_OUTBOUND ||
		!(_app_product_getmask () & PRODUCT_CODEX_MASK) || ptr_app->type != DATA_APP_REGULAR ||
		ptr_app->app_hash != ptr_log->app_hash || !ptr_log->path || !ptr_app->original_path ||
		!_r_str_isequal (&ptr_app->original_path->sr, &ptr_log->path->sr, TRUE) ||
		!_app_product_stalepackage (ptr_log->path, NULL) ||
		GetFileAttributesW (ptr_log->path->buffer) != INVALID_FILE_ATTRIBUTES)
		return FALSE;

	error = GetLastError ();
	if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)
		return FALSE;

	owned = _app_product_owned (PRODUCT_CODEX_MASK, 0);
	_r_queuedlock_acquireshared (&lock_transaction);

	if (_app_auto_eligible_locked (ptr_app))
	{
		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (owned); i++)
		{
			current = _r_obj_getlistitem (owned, i);

			if (current->product_mask && _app_product_previouspackage (ptr_log->path, current->original_path) &&
				_wfp_apphaspermit_locked (current, ptr_log->direction, ptr_log->af))
			{
				retired = TRUE;
				break;
			}
		}
	}

	_r_queuedlock_releaseshared (&lock_transaction);
	_r_obj_dereference (owned);
	return retired;
}

// A row created solely for discovery can be omitted from disk and removed
// on withdrawal, unless the user has since attached independent metadata.
BOOLEAN _app_product_isgenerated (
	_In_ PITEM_APP app
)
{
	PR_STRING hash;

	if (!app->product_discovered || app->manual_override || app->is_silent || app->is_undeletable ||
		app->profile || app->timer || !_r_obj_isstringempty (app->comment) || _app_isapphaverule (app->app_hash, TRUE))
		return FALSE;

	if (_app_getappinfo (app, INFO_HASH, &hash, sizeof (hash)))
	{
		_r_obj_dereference (hash);
		return FALSE;
	}

	return TRUE;
}

// UI thread. Never use generic deletion, which also removes custom rule membership.
static BOOLEAN _app_product_withdraw (
	_In_ HWND hwnd,
	_In_ PR_LIST apps
)
{
	PITEM_APP ptr_app;
	BOOLEAN applied;

	if (_r_obj_isempty2 (apps))
		return TRUE;

	_r_queuedlock_acquireexclusive (&lock_profile);
	_r_queuedlock_acquireexclusive (&lock_transaction);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (apps); i++)
	{
		ptr_app = _r_obj_getlistitem (apps, i);
		ptr_app->is_enabled = FALSE;
	}

	applied = _wfp_updatecheckeditems (_wfp_getenginehandle (), apps, TRUE);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (apps); i++)
	{
		ptr_app = _r_obj_getlistitem (apps, i);

		if (!applied)
		{
			ptr_app->is_enabled = TRUE;
			continue;
		}

		ptr_app->permit_sequence = 0;
		RtlZeroMemory (&ptr_app->permit_time, sizeof (FILETIME));
		ptr_app->product_mask = 0;
		ptr_app->product_temporary = FALSE;
		ptr_app->auto_owner = 0;
		ptr_app->decision_reason = IDS_AUTO_REVOKED;
	}

	_r_queuedlock_releaseexclusive (&lock_transaction);
	_r_queuedlock_releaseexclusive (&lock_profile);

	if (!applied)
		return FALSE;

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (apps); i++)
	{
		ptr_app = _r_obj_getlistitem (apps, i);

		if (!ptr_app->notification && _app_product_isgenerated (ptr_app))
		{
			_r_queuedlock_acquireexclusive (&lock_apps);
			_r_obj_removehashtableitem (apps_table, ptr_app->app_hash);
			_r_queuedlock_releaseexclusive (&lock_apps);
			_app_deleteappitem (hwnd, ptr_app->type, ptr_app->app_hash);
		}
		else
		{
			ptr_app->product_discovered = FALSE;
			_app_listview_updateitemby_param (hwnd, ptr_app->app_hash, TRUE);
		}
	}

	_app_listview_updateby_id (hwnd, DATA_APP_REGULAR, PR_UPDATE_TYPE);
	return TRUE;
}

BOOLEAN _app_product_revoke (
	_In_ HWND hwnd,
	_In_ ULONG groups,
	_In_ LONG64 auto_owner
)
{
	PR_LIST apps;
	BOOLEAN success;

	apps = _app_product_owned (groups, auto_owner);
	success = _app_product_withdraw (hwnd, apps);
	_r_obj_dereference (apps);

	return success;
}

// Refresh only known install layouts. A worker does the filesystem walk and
// first signature check. Apply rechecks consent, app state and file identity.
static VOID _app_product_runscan (
	_In_ HWND hwnd,
	_In_ BOOLEAN package_only,
	_In_ LONG registration
)
{
	PRODUCT_SCAN scan = {0};
	PR_STRING path;
	PITEM_APP app;
	BOOLEAN temporary, skip;
	ULONG mask;
	PR_LIST candidates;

	if (_InterlockedCompareExchange (&product_stopping, 0, 0))
		return;

	scan.package_only = package_only;
	scan.registration = registration;
	scan.generation = _InterlockedCompareExchange (&product_generation, 0, 0);
	mask = _app_product_getmask ();
	scan.paths = _r_obj_createlist (8, &_r_obj_dereference);
	candidates = _app_product_discover (mask, package_only);

	if (candidates)
	{
		for (ULONG_PTR i = 0; i < _r_obj_getlistsize (candidates); i++)
		{
			if (scan.generation != _InterlockedCompareExchange (&product_generation, 0, 0))
				break;

			path = _r_obj_getlistitem (candidates, i);
			app = _app_getappitem (_r_str_gethash (&path->sr, TRUE));

			if (app)
			{
				skip = !_app_auto_eligible (app);
				_r_obj_dereference (app);

				if (skip)
					continue;
			}

			if (_app_product_identify (path, &temporary) & mask)
				_r_obj_addlistitem (scan.paths, _r_obj_reference (path), NULL);
		}
	}

	scan.candidates = candidates;

	if (scan.generation == _InterlockedCompareExchange (&product_generation, 0, 0))
		_r_wnd_sendmessage (hwnd, 0, WM_APP_PRODUCT_SCAN, 0, (LPARAM)&scan);

	if (candidates)
		_r_obj_dereference (candidates);

	_r_obj_dereference (scan.paths);
}

static VOID NTAPI _app_product_scan (
	_In_ PVOID context
)
{
	LONG generation = _InterlockedCompareExchange (&product_generation, 0, 0);

	_app_product_runscan ((HWND)context, FALSE, _InterlockedCompareExchange (&package_generation, 0, 0));
	_InterlockedExchange (&scan_pending, 0);

	if (!product_stopping && generation != product_generation)
		PostMessageW ((HWND)context, WM_TIMER, TIMER_PRODUCT_SCAN, 0);
}

// Coalesce bursts of Store changes independently of full discovery. A full
// scan can still finish its non-Store work while the registration changes.
static VOID NTAPI _app_product_packagescan (
	_In_ PVOID context
)
{
	LONG registration;

	do
	{
		registration = _InterlockedCompareExchange (&package_generation, 0, 0);
		_app_product_runscan ((HWND)context, TRUE, registration);
		_InterlockedExchange (&package_pending, 0);
	}
	while (!product_stopping && registration != package_generation &&
		!_InterlockedCompareExchange (&package_pending, 1, 0));
}

VOID _app_product_packagechanged (
	_In_ HWND hwnd
)
{
	if (product_stopping || !(_app_product_getmask () & PRODUCT_STORE_GROUPS))
		return;

	_InterlockedIncrement (&package_generation);

	if (_wfp_isfiltersinstalled () && !_InterlockedCompareExchange (&package_pending, 1, 0))
		_r_workqueue_queueitem (&file_queue, &_app_product_packagescan, hwnd);
}

VOID _app_product_schedule (
	_In_ HWND hwnd
)
{
	PR_LIST apps, stale;
	PITEM_APP app;

	if (product_stopping || _wfp_isfiltersapplying ())
		return;

	// Also retry cleanup of inherited filters after a failed revocation.
	_wfp_syncfamilyfilters ();

	if (!_app_product_getmask () || !_wfp_isfiltersinstalled ())
		return;

	apps = _app_product_owned (PRODUCT_ALL, 0);
	stale = _r_obj_createlist (4, NULL);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (apps); i++)
	{
		app = _r_obj_getlistitem (apps, i);

		_r_queuedlock_acquireshared (&lock_transaction);
		BOOLEAN missing = app->is_haveerrors || _r_obj_isempty (app->guids);
		_r_queuedlock_releaseshared (&lock_transaction);

		if (missing || !_app_product_iscurrent (app) || _app_isapphaverule (app->app_hash, TRUE) ||
			_app_product_blockowner (app, app->product_mask))
			_r_obj_addlistitem (stale, app, NULL);
		else
			_app_notify_reconcile (app);
	}

	if (!_app_product_withdraw (hwnd, stale))
		_r_log (LOG_LEVEL_ERROR, NULL, TEXT (__FUNCTION__), NULL, STATUS_UNSUCCESSFUL);

	_r_obj_dereference (stale);
	_r_obj_dereference (apps);

	if (!_InterlockedCompareExchange (&scan_pending, 1, 0))
		_r_workqueue_queueitem (&file_queue, &_app_product_scan, hwnd);
}

// A slower scan can miss a replacement granted by a faster one. Recheck
// registration and the file before withdrawing any missing candidate.
static BOOLEAN _app_product_shouldretire (
	_In_ PITEM_APP app,
	_In_ PR_LIST candidates
)
{
	return _app_product_stalepackage (app->original_path, candidates) &&
		(!_app_product_iscurrent (app) || _app_product_scope (app->original_path) != app->product_mask);
}

VOID _app_product_scanresult (
	_In_ HWND hwnd,
	_In_ PVOID context
)
{
	PPRODUCT_SCAN scan = context;
	PITEM_APP app;
	PR_LIST pending;
	ULONG_PTR key = 0;
	PR_STRING path;
	ULONG group;
	BOOLEAN temporary;

	if (scan->generation != _InterlockedCompareExchange (&product_generation, 0, 0))
		return;

	if (_wfp_isfiltersapplying ())
	{
		if (scan->package_only)
			SetTimer (hwnd, TIMER_PRODUCT_RETRY, 250, NULL);

		return;
	}

	if (!_wfp_isfiltersinstalled ())
		return;

	// Windows may retain files from an unregistered Store version.
	PR_LIST owned = _app_product_owned (PRODUCT_CODEX_MASK, 0);
	PR_LIST stale = _r_obj_createlist (4, NULL);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (owned); i++)
	{
		app = _r_obj_getlistitem (owned, i);

		if (scan->registration == package_generation && _app_product_shouldretire (app, scan->candidates))
			_r_obj_addlistitem (stale, app, NULL);
	}

	if (!_app_product_withdraw (hwnd, stale))
		_r_log (LOG_LEVEL_ERROR, NULL, TEXT (__FUNCTION__), NULL, STATUS_UNSUCCESSFUL);

	_r_obj_dereference (stale);
	_r_obj_dereference (owned);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (scan->paths); i++)
	{
		path = _r_obj_getlistitem (scan->paths, i);
		app = _app_getappitem (_r_str_gethash (&path->sr, TRUE));

		if (!app)
		{
			app = _app_addapplication (hwnd, DATA_APP_REGULAR, path, NULL, NULL);

			if (app)
				app->product_discovered = TRUE;
		}

		if (!app)
			continue;

		if (_app_auto_eligible (app) && _r_str_isequal (&app->original_path->sr, &path->sr, TRUE))
		{
			group = _app_product_scope_ex (path, &temporary);

			if (group && _app_product_grant (hwnd, app, group, temporary))
				_app_notify_reconcile (app);
		}

		_r_obj_dereference (app);
	}

	// Alerts from retired versions may have arrived before their replacement
	// was granted. Snapshot references before changing the notification UI.
	pending = _r_obj_createlist (4, &_r_obj_dereference);
	_r_queuedlock_acquireshared (&lock_apps);

	while (_r_obj_enumhashtablepointer (apps_table, (PVOID_PTR)&app, NULL, &key))
	{
		if (app->notification && !app->is_enabled && app->type == DATA_APP_REGULAR)
			_r_obj_addlistitem (pending, _r_obj_reference (app), NULL);
	}

	_r_queuedlock_releaseshared (&lock_apps);

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (pending); i++)
		_app_notify_reconcile (_r_obj_getlistitem (pending, i));

	_r_obj_dereference (pending);
}
