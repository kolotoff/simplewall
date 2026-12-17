// Run the actual application filter builders against a recording sink.
// No WFP engine or RPC call is made.
#include <sddl.h>

static PITEM_APP test_app;
static HANDLE product_engine;
static FWP_BYTE_BLOB test_id;
static BOOLEAN family_enabled, family_supported, fail_v6;
static ULONG layers;

static ULONG record_filter (
	_In_reads_ (count) FWPM_FILTER_CONDITION0 *conditions,
	_In_ UINT32 count,
	_In_ LPCGUID layer,
	_In_ FWP_ACTION_TYPE action,
	_Inout_ PR_ARRAY guids
)
{
	EXPECT (action == FWP_ACTION_PERMIT, L"Permit");
	EXPECT (count == (family_enabled && family_supported ? 2u : 1u), L"Condition count");
	EXPECT (IsEqualGUID (&conditions[0].fieldKey, &FWPM_CONDITION_ALE_APP_ID) &&
		conditions[0].matchType == FWP_MATCH_EQUAL && conditions[0].conditionValue.byteBlob == &test_id, L"Exact application");

	if (count == 2)
	{
		EXPECT (IsEqualGUID (&conditions[1].fieldKey, &FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME) &&
			conditions[1].conditionValue.type == FWP_SECURITY_DESCRIPTOR_TYPE &&
			IsValidSecurityDescriptor (conditions[1].conditionValue.sd->data), L"Package descriptor");
	}

	if (IsEqualGUID (layer, &FWPM_LAYER_ALE_AUTH_CONNECT_V4))
		layers |= 1;
	else if (IsEqualGUID (layer, &FWPM_LAYER_ALE_AUTH_CONNECT_V6))
	{
		if (fail_v6)
			return ERROR_ACCESS_DENIED;

		layers |= 2;
	}
	else
		layers |= 4;

	_r_obj_addarrayitem (guids, (PVOID)layer, NULL);
	return ERROR_SUCCESS;
}

#undef _r_config_getboolean
#define _r_config_getboolean(key, default_value, section) family_enabled
#define _wfp_hasfamilyfield(engine, layer) family_supported
#define _app_getappitem(hash) ((PITEM_APP)_r_obj_reference (test_app))
#define _app_getappdisplayname(app, full) ((PR_STRING)NULL)
#define FwpmGetAppIdFromFileName0(path, output) ((*(output) = &test_id), ERROR_SUCCESS)
#define FwpmFreeMemory0(ptr) ((void)0)
#define _FwpmGetAppIdFromFileName1(out, path, type, exclusion) STATUS_OBJECT_NAME_NOT_FOUND
#define ByteBlobAlloc(out, data, size) ((void)0)
#define ByteBlobFree(out) ((void)0)
#define _app_parserulestring(rule, address) FALSE
#define _wfp_createfilter(engine, type, name, cond, count, layer, callout, weight, action, flags, guids) \
	record_filter (cond, count, layer, action, guids)
#include "product-filters.inc"

static ULONG family_allows, family_denies;
static HANDLE recorded_engine;

static ULONG record_family (
	_In_ HANDLE engine,
	_In_ ENUM_TYPE_DATA type,
	_In_reads_ (count) FWPM_FILTER_CONDITION0 *conditions,
	_In_ UINT32 count,
	_In_ LPCGUID layer,
	_In_ UINT8 weight,
	_In_ FWP_ACTION_TYPE action,
	_Inout_ PR_ARRAY guids
)
{
	PSECURITY_DESCRIPTOR expected = NULL;
	ULONG size;
	BOOLEAN block = (action == FWP_ACTION_BLOCK);
	ULONG bit = IsEqualGUID (layer, &FWPM_LAYER_ALE_AUTH_CONNECT_V4) ? 1 :
		(IsEqualGUID (layer, &FWPM_LAYER_ALE_AUTH_CONNECT_V6) ? 2 : 0);

	recorded_engine = engine;
	EXPECT (type == DATA_FILTER_STORE_FAMILY, L"Family permits and exclusions share the Store lifetime");
	EXPECT (bit != 0 && (block || action == FWP_ACTION_PERMIT), L"Outbound authorization only");
	EXPECT (count == (block ? 2u : 1u), L"No versioned path in a family permit");
	EXPECT (block ? weight > FWW_APP : (weight == FWW_APP && weight > FWW_LOWEST && weight < FWW_RULE_USER_BLOCK),
		L"Explicit blocks precede family, family precedes default deny");
	if (block)
	{
		EXPECT (IsEqualGUID (&conditions[0].fieldKey, &FWPM_CONDITION_ALE_APP_ID) &&
			conditions[0].matchType == FWP_MATCH_EQUAL && conditions[0].conditionValue.byteBlob == &test_id,
			L"Exact blocked executable");
	}

	FWPM_FILTER_CONDITION0 *claim = &conditions[count - 1];
	EXPECT (IsEqualGUID (&claim->fieldKey, &FWPM_CONDITION_ALE_PACKAGE_FAMILY_NAME) &&
		claim->matchType == FWP_MATCH_EQUAL && claim->conditionValue.type == FWP_SECURITY_DESCRIPTOR_TYPE,
		L"Every filter is restricted to package identity");
	if (ConvertStringSecurityDescriptorToSecurityDescriptorW (
		L"O:SYG:SYD:(XA;;CC;;;WD;(WIN://SYSAPPID Contains \"OpenAI.Codex_2p2nqsd0c76g0\"))",
		SDDL_REVISION_1, &expected, &size))
	{
		EXPECT (claim->conditionValue.sd->size == size && !memcmp (claim->conditionValue.sd->data, expected, size),
			L"Exact Codex family descriptor");
		LocalFree (expected);
	}
	else
	{
		EXPECT (FALSE, L"Convert Codex security descriptor");
	}

	if (bit == 2 && fail_v6)
		return ERROR_ACCESS_DENIED;

	if (block)
		family_denies |= bit;
	else
		family_allows |= bit;

	_r_obj_addarrayitem (guids, (PVOID)layer, NULL);
	return ERROR_SUCCESS;
}

#undef _wfp_createfilter
#define _wfp_createfilter(engine, type, name, cond, count, layer, callout, weight, action, flags, guids) \
	record_family (engine, type, cond, count, layer, weight, action, guids)
#include "product-family.inc"
#undef _wfp_createfilter

static HANDLE family_engine;
static PR_LIST product_apps;
static PR_ARRAY family_static_guids;
static BOOLEAN family_initialized, family_cleanup_pending;
static volatile LONG family_active;
static BOOLEAN fail_commit_family, fail_close_family, fail_enum_family;
static ULONG family_opens, family_commits, family_aborts;
static FWPM_FILTER0 snapshot[5], *snapshot_items[5];
static UINT32 snapshot_count;
static ULONG removed_key;

static BOOLEAN remove_family (
	_In_ PR_ARRAY guids
)
{
	EXPECT (guids->count == 2, L"Remove only the matching provider's tagged filters");
	if (fail_close_family)
		return FALSE;

	removed_key = ((LPCGUID)_r_obj_getarrayitem (guids, 0))->Data1;
	snapshot_count = 0;
	return TRUE;
}

static ULONG open_family (
	_In_ FWPM_SESSION0 *session,
	_Out_ PHANDLE engine
)
{
	EXPECT (session->flags == FWPM_SESSION_FLAG_DYNAMIC, L"Family permissions expire on exit");
	family_opens++;
	*engine = (HANDLE)&family_opens;
	return ERROR_SUCCESS;
}

#undef _r_app_gethwnd
#define _r_app_gethwnd() NULL
#undef _r_app_getname
#define _r_app_getname() L"test"
#undef _r_log
#define _r_log(...) ((void)0)
#define _wfp_isfiltersinstalled() TRUE
#define _wfp_transact_start(...) TRUE
#define _wfp_transact_commit(...) (++family_commits, !fail_commit_family)
#define FwpmTransactionAbort0(engine) (++family_aborts)
#define FwpmEngineOpen0(server, service, auth, session, engine) open_family (session, engine)
#define FwpmEngineClose0(engine) (fail_close_family ? ERROR_ACCESS_DENIED : ERROR_SUCCESS)
#define _wfp_securefilterarray(...) ((void)0)
#define _wfp_getenginehandle() ((HANDLE)&family_commits)
#define _wfp_isproductkey(key) FALSE
#define FwpmFilterCreateEnumHandle0(engine, request, out) ((*(out) = (HANDLE)&snapshot_count), ERROR_SUCCESS)
#define FwpmFilterDestroyEnumHandle0(engine, handle) ((void)0)
#define FwpmFilterEnum0(engine, handle, limit, items, count) \
	(fail_enum_family ? ERROR_ACCESS_DENIED : ((*(items) = snapshot_items), (*(count) = snapshot_count), ERROR_SUCCESS))
#define _wfp_destroyfilters_array(engine, guids, ...) remove_family (guids)
#define _wfp_deletefilterarray(...) (!fail_close_family)
#include "product-session.inc"
#undef _wfp_deletefilterarray
#undef _wfp_destroyfilters_array
#undef FwpmFilterEnum0
#undef FwpmFilterDestroyEnumHandle0
#undef FwpmFilterCreateEnumHandle0
#undef _wfp_isproductkey
#undef _wfp_getenginehandle
#undef _wfp_securefilterarray
#undef FwpmEngineClose0
#undef FwpmEngineOpen0
#undef FwpmTransactionAbort0
#undef _wfp_transact_commit
#undef _wfp_transact_start
#undef _wfp_isfiltersinstalled

// Exercise the real mutex logic under a test-only name. The installed
// firewall may be running while these checks execute.
static WCHAR test_writer_name[96];
#define CreateMutexW(sa, owner, name) CreateMutexW (sa, owner, test_writer_name)
#undef _r_show_errormessage
#define _r_show_errormessage(...) ((void)0)
#include "product-writer.inc"
#undef _r_show_errormessage
#undef CreateMutexW

static DWORD WINAPI try_install (
	_In_ LPVOID context
)
{
	HANDLE writer = _app_acquirepolicywriter (TRUE, TRUE);

	if (!writer)
		return FALSE;

	ReleaseMutex (writer);
	NtClose (writer);
	return TRUE;
}

static VOID check_policy_writer ()
{
	HANDLE gui, thread;
	DWORD result;

	_r_str_printf (test_writer_name, RTL_NUMBER_OF (test_writer_name), L"Local\\simplewall-test-%lu", GetCurrentProcessId ());
	gui = _app_acquirepolicywriter (FALSE, TRUE);
	EXPECT (gui != NULL, L"GUI owns the test policy");
	if (!gui)
		return;

	thread = CreateThread (NULL, 0, try_install, NULL, 0, NULL);
	EXPECT (thread != NULL, L"Start competing installer");
	if (thread)
	{
		EXPECT (WaitForSingleObject (thread, 2000) == WAIT_OBJECT_0 && GetExitCodeThread (thread, &result) && result == FALSE,
			L"Concurrent install cannot commit a stale policy");
		NtClose (thread);
	}

	ReleaseMutex (gui);
	NtClose (gui);
	EXPECT (try_install (NULL), L"Installer can take ownership after GUI exit");
}

static VOID set_family_snapshot (
	_In_ ULONG first_key
)
{
	RtlZeroMemory (snapshot, sizeof (snapshot));
	snapshot_count = RTL_NUMBER_OF (snapshot);

	for (UINT32 i = 0; i < snapshot_count; i++)
	{
		snapshot_items[i] = &snapshot[i];
		snapshot[i].filterKey.Data1 = first_key + i;
		snapshot[i].subLayerKey = GUID_WfpSublayer;
		snapshot[i].providerKey = (LPGUID)&GUID_WfpProvider;
		_wfp_setfilterlifetime (&snapshot[i], (HANDLE)&family_commits, i == 4 ? DATA_APP_UWP : DATA_FILTER_STORE_FAMILY);
	}

	snapshot[2].providerKey = (LPGUID)&GUID_TrayIcon;
	snapshot[3].subLayerKey = GUID_TrayIcon;
	EXPECT (!snapshot[0].flags && snapshot[0].providerData.size == sizeof (GUID), L"Static Store policy is tagged and expires with BFE");
	EXPECT (snapshot[4].flags == FWPM_FILTER_FLAG_PERSISTENT && !snapshot[4].providerData.size, L"Ordinary permissions retain their lifetime");
}

static VOID check_family_recovery ()
{
	char xml[] = "<root><autorules><item id=\"83\" publisher=\"OpenAI OpCo, LLC\" action=\"block\"/></autorules></root>";
	DB_INFORMATION db = {0};
	PITEM_AUTORULE rule;
	ULONG commits = family_commits;

	_app_product_loadmask (PRODUCT_STORE_SELECTION | PRODUCT_STORE_RESTART);
	set_family_snapshot (100);
	family_initialized = FALSE;
	fail_enum_family = TRUE;
	EXPECT (_app_profile_resume_store (STATUS_SUCCESS) && !family_cleanup_pending, L"Normal startup defers replacement to full commit");
	EXPECT (SUCCEEDED (_r_xml_initializelibrary (&db.xml_library, TRUE)), L"Auto-rule reader");
	EXPECT (SUCCEEDED (_r_xml_parsestring (&db.xml_library, xml, sizeof (xml) - 1)), L"Auto-rule XML");
	EXPECT (_r_xml_findchildbytagname (&db.xml_library, L"root") &&
		_r_xml_findchildbytagname (&db.xml_library, L"autorules") &&
		_r_xml_enumchilditemsbytagname (&db.xml_library, L"item"), L"Saved deny");
	_app_db_parse_autorule (&db);
	_r_xml_destroylibrary (&db.xml_library);
	EXPECT (autorules_list->count == 1 && !_app_product_familyallowed (TRUE), L"Enumeration failure cannot drop a saved deny");
	EXPECT (!_app_profile_resume_store (STATUS_SUCCESS) && !family_initialized && family_cleanup_pending, L"Failed startup cleanup is reported");
	fail_enum_family = FALSE;
	fail_close_family = TRUE;
	_wfp_syncfamilyfilters ();
	EXPECT (family_cleanup_pending && family_static_guids && !family_active, L"Failed removal retains discovered keys");
	fail_close_family = FALSE;
	_wfp_syncfamilyfilters ();
	EXPECT (!family_cleanup_pending && !family_static_guids && removed_key == 100 && family_commits == commits,
		L"Cleanup retries while the loaded deny prevents reauthorization");
	if (autorules_list->count)
	{
		rule = _r_obj_getlistitem (autorules_list, 0);
		EXPECT (rule->rule_id == 83 && !rule->is_allow, L"Saved deny identity survives failed cleanup");
		_r_obj_clearlist (autorules_list);
	}

	set_family_snapshot (200);
	family_initialized = FALSE;
	_app_product_loadmask (0);
	fail_enum_family = TRUE;
	EXPECT (!_app_profile_resume_store (STATUS_SUCCESS), L"Missing consent requires cleanup");
	fail_enum_family = FALSE;
	_wfp_syncfamilyfilters ();
	EXPECT (removed_key == 200 && !family_cleanup_pending && !family_active, L"Retry revocation without a product selection");
	set_family_snapshot (250);
	family_initialized = FALSE;
	fail_enum_family = TRUE;
	EXPECT (!_app_profile_resume_store (STATUS_UNSUCCESSFUL), L"Failed profile load requests revocation");
	fail_enum_family = FALSE;
	EXPECT (_wfp_closeproductengine (TRUE) && removed_key == 250 && !family_cleanup_pending,
		L"CLI exit retries cleanup without a timer");
}

static VOID check_family_session ()
{
	PITEM_APP app = _r_obj_allocate (sizeof (ITEM_APP), NULL);
	PR_STRING pattern;
	apps_table = _r_obj_createhashtablepointer (1);
	autorules_list = _r_obj_createlist (1, &_r_obj_dereference);
	rules_list = _r_obj_createlist (1, NULL);
	app->type = DATA_APP_REGULAR;
	app->app_hash = 42;
	_r_obj_addhashtablepointer (apps_table, app->app_hash, app);
	check_family_recovery ();
	_app_product_loadmask (PRODUCT_ALL);
	family_supported = TRUE;
	_wfp_syncfamilyfilters ();
	EXPECT (!family_opens, L"Old profile never opens family session");
	_app_product_loadmask (PRODUCT_STORE_SELECTION);
	family_supported = FALSE;
	_wfp_syncfamilyfilters ();
	EXPECT (!family_opens, L"Unsupported layer retains exact-file fallback");
	family_supported = TRUE;
	app->manual_override = TRUE;
	_wfp_syncfamilyfilters ();
	EXPECT (!family_opens, L"Unresolved manual exclusion prevents grant");
	app->manual_override = FALSE;
	app->timer = 1;
	_wfp_syncfamilyfilters ();
	EXPECT (!family_opens, L"Timer expiry cannot expose family grant");
	app->timer = 0;
	fail_v6 = TRUE;
	_wfp_syncfamilyfilters ();
	EXPECT (!family_engine && !family_active && family_aborts == 1 && !family_commits, L"Abort incomplete family pair");
	fail_v6 = FALSE;
	fail_commit_family = TRUE;
	_wfp_syncfamilyfilters ();
	EXPECT (!family_engine && !family_active && family_commits == 1, L"Commit failure leaves no family state");
	fail_commit_family = FALSE;
	_wfp_syncfamilyfilters ();
	EXPECT (family_engine && recorded_engine == family_engine && family_active && family_commits == 2, L"Successful dynamic family grant");
	_wfp_syncfamilyfilters ();
	EXPECT (family_opens == 3 && family_commits == 2, L"Registration refresh preserves the grant");
	fail_close_family = TRUE;
	EXPECT (!_wfp_clearfamilyfilters_locked () && family_engine && family_active, L"Failed revocation cannot be acknowledged");
	fail_close_family = FALSE;
	EXPECT (_wfp_clearfamilyfilters_locked () && !family_engine && !family_active, L"Revocation drops entire family session");
	_app_product_loadmask (PRODUCT_STORE_SELECTION | PRODUCT_STORE_RESTART);
	config.is_filterstemporary = TRUE;
	_wfp_syncfamilyfilters ();
	EXPECT (family_engine && !family_static_guids && _wfp_closeproductengine (TRUE) && !family_active,
		L"Temporary filters never leave a family grant on exit");
	config.is_filterstemporary = FALSE;
	fail_commit_family = TRUE;
	_wfp_syncfamilyfilters ();
	EXPECT (!family_static_guids && !family_engine && !family_active, L"Failed static commit publishes nothing");
	fail_commit_family = FALSE;
	_wfp_syncfamilyfilters ();
	EXPECT (!family_engine && recorded_engine == (HANDLE)&family_commits && family_active && family_static_guids && family_static_guids->count == 2,
		L"Both family filters installed outside dynamic session");
	ULONG commits = family_commits;
	_wfp_syncfamilyfilters ();
	EXPECT (family_commits == commits, L"Repeated scan preserves static keys");
	EXPECT (_wfp_closeproductengine (TRUE) && family_active && family_static_guids,
		L"Process exit leaves the static family policy in place");
	set_family_snapshot (300);
	fail_close_family = TRUE;
	EXPECT (!_wfp_clearfamilyfilters_locked () && family_static_guids && family_active,
		L"Failed static revocation retains ownership");
	fail_close_family = FALSE;
	set_family_snapshot (400);
	EXPECT (_wfp_closeproductengine (TRUE) && removed_key == 400 && !family_static_guids && !family_active,
		L"Exit retries cleanup using replacement keys instead of keeping a failed grant");
	_wfp_syncfamilyfilters ();
	set_family_snapshot (500);
	EXPECT (_wfp_closeproductengine (FALSE) && removed_key == 500 && !family_static_guids && !family_active,
		L"Disable filters removes the current static policy");
	_wfp_syncfamilyfilters ();
	set_family_snapshot (600);
	pattern = _r_obj_createstring (L"*.exe");
	EXPECT (_app_autorules_add (NULL, pattern, FALSE) &&
		removed_key == 600 && !family_active && !_app_product_familyallowed (TRUE), L"Live path deny revokes restart access");
	_r_obj_dereference (pattern);
	_r_obj_clearreference ((PVOID_PTR)&apps_table);
	_r_obj_clearreference ((PVOID_PTR)&autorules_list);
	_r_obj_clearreference ((PVOID_PTR)&rules_list);
}

static VOID check_family_filters ()
{
	PR_ARRAY guids = _r_obj_createarray (sizeof (GUID), 4, NULL);
	PR_LIST exclusions = _r_obj_createlist (1, NULL);

	fail_v6 = TRUE;
	EXPECT (!_wfp_buildfamilyfilters (NULL, exclusions, guids), L"Reject incomplete family permit");
	_r_obj_cleararray (guids);
	family_allows = family_denies = 0;
	_r_obj_addlistitem (exclusions, &test_id, NULL);
	EXPECT (!_wfp_buildfamilyfilters (NULL, exclusions, guids) && !family_allows, L"Never grant after incomplete exclusion");
	_r_obj_cleararray (guids);
	family_allows = family_denies = 0;
	fail_v6 = FALSE;
	EXPECT (_wfp_buildfamilyfilters (NULL, exclusions, guids) && family_allows == 3 && family_denies == 3 &&
		_r_obj_getarraysize (guids) == 4, L"Both address families have a permit and a higher-priority exception");
	_r_obj_dereference (guids);
	_r_obj_dereference (exclusions);
}

static VOID check_family_restart ()
{
	ITEM_RULE rule = {0};
	WFP_FILTER_UPDATE update = {0};
	PR_ARRAY updates = _r_obj_createarray (sizeof (update), 1, NULL);
	PR_ARRAY guids = _r_obj_createarray (sizeof (GUID), 4, NULL);
	PR_LIST exclusions = _r_obj_createlist (1, NULL);
	rule.type = DATA_RULE_USER;
	rule.is_enabled = TRUE;
	rule.action = FWP_ACTION_BLOCK;
	update.rule = &rule;
	update.guids = _r_obj_createarray (sizeof (GUID), 1, NULL);
	_r_obj_addarrayitem (updates, &update, NULL);
	_r_obj_addlistitem (exclusions, &test_id, NULL);
	EXPECT (_wfp_stagefamilyfilters (NULL, updates, exclusions, guids) && !guids->count,
		L"Missing staged block prevents restart grant");
	_r_obj_addarrayitem (update.guids, (PVOID)&FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL);
	((PWFP_FILTER_UPDATE)_r_obj_getarrayitem (updates, 0))->has_error = TRUE;
	EXPECT (_wfp_stagefamilyfilters (NULL, updates, exclusions, guids) && !guids->count,
		L"Partial staged block prevents restart grant");
	((PWFP_FILTER_UPDATE)_r_obj_getarrayitem (updates, 0))->has_error = FALSE;
	family_allows = family_denies = 0;
	EXPECT (_wfp_stagefamilyfilters (NULL, updates, exclusions, guids) && guids->count == 4 &&
		family_allows == 3 && family_denies == 3, L"Complete restart policy includes both permits and exclusions");
	_r_obj_cleararray (guids);
	_r_obj_clearlist (exclusions);
	fail_v6 = TRUE;
	EXPECT (_wfp_stagefamilyfilters (NULL, updates, exclusions, guids) && !guids->count,
		L"Failed IPv6 grant rolls IPv4 back before base commit");
	fail_close_family = TRUE;
	EXPECT (!_wfp_stagefamilyfilters (NULL, updates, exclusions, guids), L"Failed cleanup aborts full transaction");
	fail_v6 = fail_close_family = FALSE;
	_r_obj_dereference (update.guids);
	_r_obj_dereference (updates);
	_r_obj_dereference (guids);
	_r_obj_dereference (exclusions);
}

static BOOLEAN retired;

#define _app_product_scope(path) PRODUCT_CLI
#define _app_product_blockowner(app, group) 0
#define _app_addapplication(hwnd, type, path, display, real) NULL
#define _wfp_retireproductfilters(guids) (retired = TRUE)
#include "product-rebind.inc"
#undef _app_product_scope
#undef _app_product_blockowner
#undef _app_addapplication
#undef _wfp_retireproductfilters

static VOID check_rebind (
	_In_ PR_STRING path
)
{
	PITEM_APP old = _r_obj_allocate (sizeof (ITEM_APP), NULL);
	PITEM_APP replacement = _r_obj_allocate (sizeof (ITEM_APP), NULL);
	PR_ARRAY active = _r_obj_createarray (sizeof (GUID), 2, NULL);
	PR_ARRAY empty = _r_obj_createarray (sizeof (GUID), 2, NULL);
	GUID key = {1}, other = {2};

	_r_obj_addarrayitem (active, &key, NULL);
	_app_product_loadmask (PRODUCT_CLI);
	test_app = replacement;
	old->original_path = replacement->original_path = path;
	old->app_hash = replacement->app_hash = 42;
	old->type = replacement->type = DATA_APP_REGULAR;
	old->product_mask = replacement->product_restore = PRODUCT_CLI;
	old->is_enabled = TRUE;
	old->permit_sequence = 85;
	old->permit_time.dwLowDateTime = 123;
	replacement->is_silent = TRUE;
	old->guids = active;
	replacement->guids = empty;
	EXPECT (_app_product_filestamp (path, &old->product_file), L"Existing file");
	product_apps = _r_obj_createlist (1, &_r_obj_dereference);
	_r_obj_addlistitem (product_apps, old, NULL);
	EXPECT (_wfp_isproductkey (&key) && !_wfp_isproductkey (&other), L"Separate ordinary and dynamic keys");
	EXPECT (_wfp_rebindproductfilters () && !retired, L"Refresh preserves unchanged grant");
	EXPECT (replacement->guids == active && replacement->is_enabled && replacement->permit_sequence == 85, L"Transfer grant");
	EXPECT (replacement->permit_time.dwLowDateTime == 123, L"Preserve commit time through profile refresh");
	EXPECT (_r_obj_getlistitem (product_apps, 0) == replacement && _wfp_isproductkey (&key), L"New record owns keys");
	_app_product_loadmask (0);
	EXPECT (_wfp_rebindproductfilters () && retired, L"Withdraw excluded grant on refresh");

	_r_obj_clearreference ((PVOID_PTR)&product_apps);
	_r_obj_dereference (replacement);
	_r_obj_dereference (active);
	_r_obj_dereference (empty);
}

static VOID check_filters (
	_In_ PR_STRING path
)
{
	PR_ARRAY guids = _r_obj_createarray (sizeof (GUID), 2, NULL);

	test_app = _r_obj_allocate (sizeof (ITEM_APP), NULL);
	test_app->type = DATA_APP_REGULAR;
	test_app->product_mask = PRODUCT_DESKTOP;
	test_app->is_enabled = TRUE;
	test_app->original_path = path;
	test_app->app_hash = 42;
	product_engine = (HANDLE)&test_id;
	test_id.size = (ULONG)path->length;
	test_id.data = (BYTE *)path->buffer;

	EXPECT (_wfp_buildappfilters (NULL, test_app, guids) == ERROR_INVALID_DATA, L"Reject ordinary session");

	for (ULONG i = 0; i < 3; i++)
	{
		layers = 0;
		family_enabled = i > 0;
		family_supported = i > 1;
		EXPECT (_wfp_buildappfilters (product_engine, test_app, guids) == ERROR_SUCCESS, L"Build product filters");
		EXPECT (layers == 3 && _r_obj_getarraysize (guids) == 2, L"Only IPv4 and IPv6 outbound");
		_r_obj_cleararray (guids);
	}

	fail_v6 = TRUE;
	EXPECT (_wfp_buildappfilters (product_engine, test_app, guids) == ERROR_ACCESS_DENIED, L"Propagate partial failure");
	_r_obj_cleararray (guids);
	test_id.size = 0;
	EXPECT (_wfp_buildappfilters (product_engine, test_app, guids) == ERROR_NOT_FOUND && _r_obj_isempty (guids), L"Missing identity");
	product_engine = NULL;
	_r_obj_dereference (test_app);
	_r_obj_dereference (guids);
}
