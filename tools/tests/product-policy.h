// Included only in the isolated console test. Simulate firewall results and
// user decisions. The policy, file stamp and XML routines are production code.
static volatile LONG product_selection, product_generation;
static volatile LONG package_generation, package_pending, product_stopping;
static BOOLEAN has_timer, has_rule, has_permit;
static BOOLEAN active_family;
static ULONG prompts, sounds, diagnostics, quiet_reports;
static NOTIFY_CONTEXT popup;
static ULONG closes;
static ULONG queued, scans;

static VOID _app_product_runscan (
	_In_ HWND hwnd,
	_In_ BOOLEAN package_only,
	_In_ LONG registration
)
{
	EXPECT (package_only && registration == package_generation, L"Priority scan takes latest registration");
	if (++scans == 1)
		_app_product_packagechanged (hwnd);
}

#define _app_getappinfo(app, type, output, size) ((*(output) = _r_obj_referencesafe ((app)->hash)) != NULL)
#define _app_istimerset(app) has_timer
#define _app_isapphaverule(hash, enabled) has_rule
#define _wfp_apphaspermit_locked(app, dir, family) (has_permit && (dir) == FWP_DIRECTION_OUTBOUND && (family) == AF_INET)
#define _app_notify_getcontext(window) (&popup)
#define _app_getappitem(hash) ((PITEM_APP)_r_obj_findhashtablepointer (apps_table, hash))
#define DestroyWindow(window) (++closes)
#define _wfp_isfiltersinstalled() TRUE
#define _wfp_isfamilyactive() active_family
#undef _r_config_getlong64
#define _r_config_getlong64(key, default_value, section) (default_value)
#define _r_log_v(level, tray, title, ...) (wcscmp (title, L"Codex desktop mDNS blocked silently") ? ++diagnostics : ++quiet_reports)
#define _app_notify_getwindow(event) ((event) ? (++prompts, (HWND)&popup) : NULL)
#define _app_notify_freeobject(window, app) _r_obj_clearreference ((PVOID_PTR)&(app)->notification)
#define _r_wnd_isfullscreenmode() FALSE
#define _app_notify_playsound() (++sounds)
#define _r_workqueue_queueitem(queue, worker, context) (++queued)
#include "product-policy.inc"
#undef _r_workqueue_queueitem
#undef _app_notify_playsound
#undef _r_wnd_isfullscreenmode
#undef _app_notify_freeobject
#undef _app_notify_getwindow
#undef _r_log_v
#undef _r_config_getlong64
#undef _wfp_isfamilyactive
#undef _wfp_isfiltersinstalled
#undef DestroyWindow
#undef _app_getappitem
#undef _app_notify_getcontext

static VOID check_reauthorization (
	_Inout_ PITEM_APP app
)
{
	FWPM_NET_EVENT_CLASSIFY_DROP2 drop = {0};
	FWPM_NET_EVENT5 raw = {0};
	ITEM_LOG_CALLBACK packet;
	PITEM_LOG event = _r_obj_allocate (sizeof (ITEM_LOG), NULL);
	LONG64 owner;

	// Policy refresh triggered by an incoming QUIC reply on an outbound flow.
	raw.type = FWPM_NET_EVENT_TYPE_CLASSIFY_DROP;
	raw.classifyDrop = &drop;
	drop.msFwpDirection = FWP_DIRECTION_IN;
	drop.reauthReason = FWP_CONDITION_REAUTHORIZE_REASON_POLICY_CHANGE;
	raw.header.flags = FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET | FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET;
	raw.header.ipProtocol = IPPROTO_UDP;
	raw.header.localPort = 60250;
	raw.header.remotePort = 443;
	EXPECT (log_struct_to_f (&packet, WINDOWS_10_RS5, &raw) && packet.direction == FWP_DIRECTION_INBOUND, L"Incoming reply");

	event->path = app->original_path;
	event->app_hash = app->app_hash;
	event->protocol = packet.protocol;
	event->local_port = packet.local_port;
	event->remote_port = packet.remote_port;
	event->is_default_block = TRUE;
	event->event_sequence = 1;
	event->af = AF_INET;
	event->direction = _app_log_flowdirection (&FWPM_LAYER_ALE_AUTH_CONNECT_V4, packet.direction);
	EXPECT (event->direction == FWP_DIRECTION_OUTBOUND && event->protocol == IPPROTO_UDP &&
		event->remote_port == 443 && event->local_port == 60250, L"QUIC reply belongs to an outbound connection");
	EXPECT (_app_log_flowdirection (&FWPM_LAYER_ALE_AUTH_CONNECT_V6, packet.direction) == FWP_DIRECTION_OUTBOUND,
		L"IPv6 outbound reauthorization");
	EXPECT (_app_product_action (app, PRODUCT_DESKTOP, event, &owner) == FWP_ACTION_PERMIT && !event->is_verified_desktop,
		L"Reply uses normal outbound verification");
	app->permit_sequence = event->event_sequence;
	has_permit = TRUE;
	EXPECT (_app_auto_covered (app, event) && !_app_notify_addobject (event) && !app->last_notify,
		L"Committed outbound permit resolves a queued reply without prompting");
	event->event_sequence++;
	EXPECT (!_app_auto_covered (app, event), L"Later outbound failures stay visible");
	event->event_sequence--;
	has_permit = FALSE;
	EXPECT (!_app_auto_covered (app, event), L"Missing permit stays visible");
	has_permit = TRUE;
	event->is_default_block = FALSE;
	EXPECT (!_app_auto_covered (app, event), L"Explicit denies are independent of reply direction");

	drop.msFwpDirection = FWP_DIRECTION_OUT;
	EXPECT (log_struct_to_f (&packet, WINDOWS_10_RS5, &raw) && packet.direction == FWP_DIRECTION_OUTBOUND, L"Outgoing reply");
	event->is_default_block = TRUE;
	event->direction = _app_log_flowdirection (&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, packet.direction);
	EXPECT (event->direction == FWP_DIRECTION_INBOUND && !_app_auto_covered (app, event) &&
		_app_product_action (app, PRODUCT_DESKTOP, event, &owner) == FWP_ACTION_CONTINUE, L"No inbound permit for reverse traffic");
	EXPECT (_app_log_flowdirection (&FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, packet.direction) == FWP_DIRECTION_INBOUND,
		L"IPv6 inbound reauthorization");
	EXPECT (_app_log_flowdirection (&FWPM_LAYER_OUTBOUND_TRANSPORT_V4, packet.direction) == packet.direction,
		L"Other layers preserve packet direction");
	app->permit_sequence = 0;
	has_permit = FALSE;
	_r_obj_dereference (event);
}

static VOID check_mdns (
	_In_ PR_STRING path,
	_In_ BOOLEAN installed
)
{
	PITEM_APP app = _r_obj_allocate (sizeof (ITEM_APP), NULL);
	PITEM_LOG event = _r_obj_allocate (sizeof (ITEM_LOG), NULL);
	ITEM_AUTORULE deny = {0};
	ULONG group = PRODUCT_DESKTOP;
	BOOLEAN temporary;
	LONG64 owner;

	// Exercise the actual installed desktop identity when present. Without
	// the Store package use the fixture only for the file stamp check.
	if (installed)
	{
		group = _app_product_identify (path, &temporary);
		EXPECT (group == PRODUCT_DESKTOP && !temporary, L"Verify installed Codex desktop before replay");
	}

	prompts = sounds = diagnostics = 0;
	_app_product_loadmask (PRODUCT_STORE_SELECTION);
	active_family = TRUE;
	apps_table = _r_obj_createhashtablepointer (1);
	autorules_list = _r_obj_createlist (1, NULL);
	app->app_hash = event->app_hash = 42;
	app->type = DATA_APP_REGULAR;
	app->original_path = app->real_path = path;
	event->path = _r_obj_createstring2 (&path->sr);
	_r_str_tolower (&event->path->sr);
	_r_obj_addhashtablepointer (apps_table, app->app_hash, app);
	event->is_default_block = TRUE;
	event->event_sequence = 1;
	event->direction = FWP_DIRECTION_INBOUND;
	event->af = AF_INET;
	event->local_addr.S_un.S_addr = _r_byteswap_ulong (0xe00000fb);
	event->protocol = IPPROTO_UDP;
	event->local_port = event->remote_port = 5353;

	EXPECT (!_app_notify_quietmdns (app, event), L"Unverified desktop still prompts");
	EXPECT (_app_product_action (app, PRODUCT_HELPERS, event, &owner) == FWP_ACTION_CONTINUE &&
		!_app_notify_quietmdns (app, event), L"Verified helper still prompts");
	EXPECT (_app_product_action (app, group, event, &owner) == FWP_ACTION_CONTINUE, L"No mDNS permit");
	EXPECT (!_app_notify_addobject (event) && !app->is_enabled && !app->is_silent, L"Verified mDNS before scan remains blocked");
	event->is_verified_desktop = FALSE;
	app->is_enabled = TRUE;
	app->product_mask = group;
	EXPECT (_app_product_filestamp (path, &app->product_file), L"Desktop stamp");
	check_reauthorization (app);
	EXPECT (!_app_auto_covered (app, event) && !_app_product_retiredalert (app, event),
		L"Previous notification checks leave desktop mDNS pending");
	EXPECT (!_app_notify_addobject (event), L"Verified mDNS after scan");
	EXPECT (!app->notification && !app->last_notify && !prompts && !sounds && !diagnostics, L"No queue, cooldown, window or sound");
	EXPECT (quiet_reports == 1, L"Only one quiet discovery diagnostic per session");

	app->product_file.nFileSizeLow++;
	EXPECT (!_app_notify_quietmdns (app, event), L"Replaced executable");
	app->product_file.nFileSizeLow--;
	event->app_hash++;
	EXPECT (!_app_notify_quietmdns (app, event), L"Unrelated app");
	event->app_hash--;
	PR_STRING original = event->path;
	event->path = _r_obj_createstring (L"C:\\other\\app\\ChatGPT.exe");
	EXPECT (!_app_notify_quietmdns (app, event), L"Same hash with unrelated executable");
	_r_obj_dereference (event->path);
	event->path = original;
	app->product_mask = PRODUCT_CLI;
	EXPECT (!_app_notify_quietmdns (app, event), L"CLI does not inherit desktop behavior");
	app->product_mask = PRODUCT_DESKTOP;
	_app_product_loadmask (PRODUCT_ALL);
	EXPECT (!_app_notify_quietmdns (app, event), L"Family consent required");
	_app_product_loadmask (PRODUCT_STORE_SELECTION);
	active_family = FALSE;
	EXPECT (!_app_notify_quietmdns (app, event), L"Inactive family session");
	active_family = TRUE;
	app->manual_override = TRUE;
	EXPECT (!_app_notify_quietmdns (app, event), L"Manual decision");
	app->manual_override = FALSE;
	has_rule = TRUE;
	EXPECT (!_app_notify_quietmdns (app, event), L"App rule takes precedence");
	has_rule = FALSE;
	has_timer = TRUE;
	EXPECT (!_app_notify_quietmdns (app, event), L"Timer takes precedence");
	has_timer = FALSE;
	deny.publisher = _r_obj_createstring (PRODUCT_SIGNER_CODEX);
	deny.rule_id = 77;
	_r_obj_addlistitem (autorules_list, &deny, NULL);
	EXPECT (!_app_notify_quietmdns (app, event), L"Publisher deny takes precedence");
	deny.is_allow = TRUE;
	event->is_default_block = FALSE;
	EXPECT (!_app_notify_quietmdns (app, event), L"Other filters stay visible");
	event->is_default_block = TRUE;
	event->direction = FWP_DIRECTION_OUTBOUND;
	EXPECT (!_app_notify_quietmdns (app, event), L"Outbound multicast stays visible");
	event->direction = FWP_DIRECTION_INBOUND;
	event->protocol = IPPROTO_TCP;
	EXPECT (!_app_notify_quietmdns (app, event), L"TCP stays visible");
	event->protocol = IPPROTO_UDP;
	event->local_port = 5355;
	EXPECT (!_app_notify_quietmdns (app, event), L"Other local port");
	event->local_port = 5353;
	event->af = AF_INET6;
	RtlZeroMemory (&event->local_addr6, sizeof (event->local_addr6));
	event->local_addr6.u.Byte[0] = 0xff;
	event->local_addr6.u.Byte[1] = 2;
	event->local_addr6.u.Byte[15] = 0xfb;
	EXPECT (_app_notify_quietmdns (app, event), L"IPv6 link-local mDNS");
	event->local_addr6.u.Byte[1] = 5;
	EXPECT (!_app_notify_quietmdns (app, event), L"Other IPv6 multicast scope");

	// A real enqueue starts a cooldown. Reconciliation must retire both
	// the stale discovery event and its cooldown once family access returns.
	event->af = AF_INET;
	event->local_addr.S_un.S_addr = _r_byteswap_ulong (0xe00000fb);
	active_family = FALSE;
	EXPECT (_app_notify_addobject (event) && app->notification == event && app->last_notify, L"Queue while inactive");
	EXPECT (!_app_notify_addobject (event) && prompts == 1, L"Normal notification cooldown is active");
	active_family = TRUE;
	_app_notify_reconcile (app);
	EXPECT (!app->notification && !app->last_notify, L"Recheck queued discovery after verification");
	event->event_sequence++;
	event->local_addr.S_un.S_addr = _r_byteswap_ulong (0xc0a80101);
	EXPECT (_app_notify_addobject (event) && app->notification == event && prompts == 2 && sounds == 2,
		L"Unicast on the same port still opens a prompt");
	EXPECT (diagnostics == (installed ? 2u : 0u), L"Diagnose only Store path candidates");
	_r_obj_clearreference ((PVOID_PTR)&app->notification);
	_r_obj_dereference (deny.publisher);
	_r_obj_clearreference ((PVOID_PTR)&autorules_list);
	_r_obj_clearreference ((PVOID_PTR)&apps_table);
	_r_obj_dereference (event->path);
	_r_obj_dereference (event);
	active_family = FALSE;
}

static VOID check_package_scan (
	_In_ PR_STRING fixture
)
{
	LONG generation;
	ITEM_APP app = {0};
	PR_LIST paths, empty;

	_app_product_loadmask (PRODUCT_DAEMON);
	_app_product_packagechanged (NULL);
	EXPECT (!queued, L"Standalone selection skips Store scan");
	_app_product_loadmask (PRODUCT_ALL);
	generation = product_generation;
	_app_product_packagechanged (NULL);
	_app_product_packagechanged (NULL);
	EXPECT (queued == 1 && package_pending, L"Coalesce changes while priority worker queued");
	_app_product_packagescan (NULL);
	EXPECT (!package_pending && queued == 1 && scans == 2, L"Replay change during priority scan");
	EXPECT (generation == product_generation, L"Store change does not cancel full discovery");

	paths = _app_product_discover (PRODUCT_DESKTOP, TRUE);
	empty = _r_obj_createlist (1, NULL);
	app.product_mask = PRODUCT_DESKTOP;

	for (ULONG_PTR i = 0; i < _r_obj_getlistsize (paths); i++)
	{
		app.original_path = _r_obj_getlistitem (paths, i);
		EXPECT (_app_product_filestamp (app.original_path, &app.product_file), L"Stamp registered Store executable");
		EXPECT (!_app_product_shouldretire (&app, empty), L"Older scan cannot retire a verified replacement");
		app.product_file.nFileSizeLow++;
		EXPECT (_app_product_shouldretire (&app, empty), L"Changed identity can still be retired");
		check_mdns (app.original_path, TRUE);
	}

	if (_r_obj_isempty (paths))
		check_mdns (fixture, FALSE);

	_r_obj_dereference (empty);
	_r_obj_dereference (paths);
}

static VOID check_notifications (
	_In_ LPCWSTR root
)
{
	PITEM_APP old = _r_obj_allocate (sizeof (ITEM_APP), NULL);
	PITEM_APP replacement = _r_obj_allocate (sizeof (ITEM_APP), NULL);
	PITEM_LOG event = _r_obj_allocate (sizeof (ITEM_LOG), NULL);
	PR_STRING path;

	_app_product_loadmask (PRODUCT_CLI);
	apps_table = _r_obj_createhashtablepointer (2);
	old->app_hash = event->app_hash = popup.app_hash = 42;
	replacement->app_hash = 43;
	old->type = replacement->type = DATA_APP_REGULAR;
	old->original_path = event->path = _r_obj_concatstrings (2, root, L"\\OpenAI.Codex_26.12.9.0_x64__2p2nqsd0c76g0\\app\\resources\\codex.exe");
	replacement->original_path = _r_obj_concatstrings (2, root, L"\\openai.codex_26.12.10.0_x64__2p2nqsd0c76g0\\app\\resources\\codex.exe");
	replacement->product_mask = PRODUCT_CLI;
	replacement->is_enabled = TRUE;
	_r_obj_addhashtablepointer (apps_table, old->app_hash, old);
	_r_obj_addhashtablepointer (apps_table, replacement->app_hash, replacement);
	event->is_default_block = TRUE;
	event->direction = FWP_DIRECTION_OUTBOUND;
	event->af = AF_INET;
	old->notification = event;
	has_permit = TRUE;

	EXPECT (_app_product_retiredalert (old, event), L"Missing old Store executable with verified replacement");
	EXPECT (!_app_product_previouspackage (replacement->original_path, old->original_path), L"Newer version still pending");
	EXPECT (!_app_product_previouspackage (event->path, event->path), L"Same version");
	path = _r_obj_concatstrings (2, root, L"\\OpenAI.Codex_26.12.9.0_x64__2p2nqsd0c76g0\\app\\ChatGPT.exe");
	EXPECT (!_app_product_previouspackage (path, replacement->original_path), L"Different executable");
	_r_obj_dereference (path);
	path = _r_obj_concatstrings (2, root, L"\\OpenAI.Codex_26.12.9.0_x64__other\\app\\resources\\codex.exe");
	EXPECT (!_app_product_previouspackage (path, replacement->original_path), L"Different family");
	_r_obj_dereference (path);
	path = _r_obj_concatstrings (2, root, L"\\OpenAI.Codex_1.2.3.4\\extra_x64__2p2nqsd0c76g0\\app\\resources\\codex.exe");
	EXPECT (!_app_product_previouspackage (path, replacement->original_path), L"Different directory");
	_r_obj_dereference (path);
	has_permit = FALSE;
	EXPECT (!_app_product_retiredalert (old, event), L"No replacement permit");
	has_permit = TRUE;
	event->is_default_block = FALSE;
	EXPECT (!_app_product_retiredalert (old, event), L"Unrelated filter stays visible");
	event->is_default_block = TRUE;
	event->direction = FWP_DIRECTION_INBOUND;
	EXPECT (!_app_product_retiredalert (old, event), L"Inbound alert stays visible");
	event->direction = FWP_DIRECTION_OUTBOUND;
	event->af = AF_INET6;
	EXPECT (!_app_product_retiredalert (old, event), L"Replacement needs matching IP family");
	event->af = AF_INET;
	has_rule = TRUE;
	EXPECT (!_app_product_retiredalert (old, event), L"Keep custom rule notifications");
	has_rule = FALSE;
	old->manual_override = TRUE;
	EXPECT (!_app_product_retiredalert (old, event), L"Retain independent decision");
	old->manual_override = FALSE;

	EXPECT (!_app_notify_getnextapp_id (NULL), L"Single unresolved alert cannot select itself");
	replacement->notification = _r_obj_allocate (sizeof (ITEM_LOG), NULL);
	EXPECT (_app_notify_getnextapp_id (NULL) == 43, L"Select another pending app");
	_app_notify_dismiss (NULL);
	EXPECT (closes == 1 && !replacement->notification && old->notification == event, L"Close removes only displayed alert");
	EXPECT (!replacement->is_silent && replacement->is_enabled && replacement->last_notify, L"Close preserves permissions and notifications");
	EXPECT (_app_notify_getnextapp_id (NULL) == 42, L"Other app still pending");
	_app_notify_dismiss (NULL);
	EXPECT (closes == 2 && !_app_notify_getnextapp_id (NULL), L"No dismissed events left");
	_r_obj_dereference (replacement->original_path);
	_r_obj_dereference (old->original_path);
	_r_obj_clearreference ((PVOID_PTR)&apps_table);
}

static VOID check_read (
	_In_reads_bytes_ (length) PVOID data,
	_In_ ULONG length,
	_In_ ULONG expected
)
{
	DB_INFORMATION db = {0};

	_app_product_loadmask (PRODUCT_ALL);
	EXPECT (SUCCEEDED (_r_xml_initializelibrary (&db.xml_library, TRUE)), L"Reader");
	EXPECT (SUCCEEDED (_r_xml_parsestring (&db.xml_library, data, length)), L"Parse");
	EXPECT (_r_xml_findchildbytagname (&db.xml_library, L"root"), L"Root");
	_app_db_parse_products (&db);
	EXPECT (_app_product_getmask () == expected, L"Reloaded selection");
	_r_xml_destroylibrary (&db.xml_library);
}

static VOID check_roundtrip (
	_In_ ULONG mask
)
{
	DB_INFORMATION db = {0};
	PR_BYTE bytes = NULL;

	_app_product_loadmask (mask);
	EXPECT (SUCCEEDED (_r_xml_initializelibrary (&db.xml_library, FALSE)), L"Writer");
	EXPECT (SUCCEEDED (_r_xml_createstream (&db.xml_library, NULL, 0x400)), L"Stream");
	EXPECT (SUCCEEDED (IXmlWriter_WriteStartDocument (db.xml_library.writer, XmlStandalone_Omit)), L"Start");
	_r_xml_writestartelement (&db.xml_library, L"root");
	_r_xml_writestartelement (&db.xml_library, L"apps");
	_r_xml_writeendelement (&db.xml_library);
	_app_db_save_products (&db);
	_r_xml_writeendelement (&db.xml_library);
	EXPECT (SUCCEEDED (IXmlWriter_WriteEndDocument (db.xml_library.writer)), L"End");
	EXPECT (SUCCEEDED (IXmlWriter_Flush (db.xml_library.writer)), L"Flush");
	EXPECT (SUCCEEDED (_r_xml_readstream (&db.xml_library, &bytes)), L"Read");

	if (bytes)
	{
		check_read (bytes->buffer, (ULONG)bytes->length, mask);
		_r_obj_dereference (bytes);
	}

	_r_xml_destroylibrary (&db.xml_library);
}

static VOID check_policy (
	_In_ PR_STRING path
)
{
	ITEM_AUTORULE folder = {0}, publisher = {0};
	ITEM_RULE custom = {0};
	ITEM_APP app = {0};
	LONG64 owner;
	ITEM_LOG event = {0};
	char future[] = "<root><product_permissions version=\"2\"><selection groups=\"1\"/></product_permissions></root>";
	char invalid[] = "<root><product_permissions version=\"1\"><selection groups=\"65\"/></product_permissions></root>";
	char partial[] = "<root><product_permissions version=\"1\"><selection groups=\"3\" store_family=\"true\"/></product_permissions></root>";
	char implicit[] = "<root><product_permissions version=\"1\"><selection groups=\"127\"/></product_permissions></root>";
	char restart[] = "<root><product_permissions version=\"1\"><selection groups=\"63\" store_restart=\"true\"/></product_permissions></root>";
	char backup[] = "<root><product_permissions version=\"1\"><selection groups=\"63\" store_family=\"true\" store_restart=\"true\"/></product_permissions></root>";
	DB_INFORMATION recovery = {0};

	check_roundtrip (0);
	check_roundtrip (PRODUCT_ALL);
	check_roundtrip (PRODUCT_STORE_SELECTION);
	check_roundtrip (PRODUCT_ALL | PRODUCT_STORE_FAMILY);
	check_roundtrip (PRODUCT_STORE_SELECTION | PRODUCT_STORE_RESTART);
	check_roundtrip (PRODUCT_ALL | PRODUCT_STORE_FAMILY | PRODUCT_STORE_RESTART);
	check_read (restart, sizeof (restart) - 1, PRODUCT_ALL);
	check_read (backup, sizeof (backup) - 1, PRODUCT_ALL | PRODUCT_STORE_FAMILY | PRODUCT_STORE_RESTART);
	recovery.is_backup_recovery = TRUE;
	EXPECT (SUCCEEDED (_r_xml_initializelibrary (&recovery.xml_library, TRUE)), L"Backup reader");
	EXPECT (SUCCEEDED (_r_xml_parsestring (&recovery.xml_library, backup, sizeof (backup) - 1)), L"Backup XML");
	EXPECT (_r_xml_findchildbytagname (&recovery.xml_library, L"root"), L"Backup root");
	_app_db_parse_products (&recovery);
	EXPECT (_app_product_getmask () == PRODUCT_ALL, L"Automatic recovery cannot resurrect revoked Store consent");
	_r_xml_destroylibrary (&recovery.xml_library);
	EXPECT (!_app_product_validmask (PRODUCT_ALL | PRODUCT_STORE_RESTART), L"Restart requires family consent");
	EXPECT (!_app_product_validmask (PRODUCT_STORE_FAMILY | PRODUCT_STORE_RESTART), L"Restart requires component consent");
	check_roundtrip (PRODUCT_CLI | PRODUCT_VS_UPDATER);
	check_read (future, sizeof (future) - 1, 0);
	check_read (invalid, sizeof (invalid) - 1, 0);
	check_read (partial, sizeof (partial) - 1, PRODUCT_DESKTOP | PRODUCT_CLI);
	check_read (implicit, sizeof (implicit) - 1, 0);

	app.type = DATA_APP_REGULAR;
	app.real_path = app.original_path = event.path = path;
	autorules_list = _r_obj_createlist (2, NULL);
	folder.rule_id = 61;
	publisher.rule_id = 63;
	folder.is_allow = TRUE;
	folder.path_expanded = _r_obj_createstring (L"*.exe");
	publisher.publisher = _r_obj_createstring (PRODUCT_SIGNER_CODEX);
	_r_obj_addlistitem (autorules_list, &folder, NULL);
	_app_product_loadmask (PRODUCT_ALL);
	EXPECT (!_app_product_familyallowed (FALSE), L"Old selections do not imply family trust");
	_app_product_loadmask (PRODUCT_STORE_SELECTION);
	rules_list = _r_obj_createlist (1, NULL);
	EXPECT (_app_product_familyallowed (FALSE), L"Explicit Store permission with allow rules");
	custom.type = DATA_RULE_USER;
	custom.is_enabled = TRUE;
	custom.action = FWP_ACTION_BLOCK;
	_r_obj_addlistitem (rules_list, &custom, NULL);
	EXPECT (!_app_product_familyallowed (FALSE), L"Uninstalled user block stops family permission");
	EXPECT (_app_product_familyallowed (TRUE), L"Full rebuild checks staged blocks instead of old GUIDs");
	custom.guids = _r_obj_createarray (sizeof (GUID), 1, NULL);
	_r_obj_addarrayitem (custom.guids, (PVOID)&FWPM_LAYER_ALE_AUTH_CONNECT_V4, NULL);
	EXPECT (_app_product_familyallowed (FALSE), L"Installed user block can take precedence");
	custom.is_haveerrors = TRUE;
	EXPECT (!_app_product_familyallowed (FALSE), L"Partial user block stops family permission");
	_r_obj_dereference (custom.guids);
	_r_obj_clearreference ((PVOID_PTR)&rules_list);
	rules_list = _r_obj_createlist (1, NULL);
	_r_obj_addlistitem (autorules_list, &publisher, NULL);
	EXPECT (!_app_product_familyallowed (FALSE), L"Publisher deny disables package authorization");
	EXPECT (!_app_product_familyallowed (TRUE), L"Full rebuild also honors publisher deny");
	EXPECT (_app_product_blockowner (&app, PRODUCT_CLI) == 63, L"Publisher deny overrides folder allow");
	EXPECT (!_app_product_blockowner (&app, PRODUCT_VS), L"Unrelated signer");
	event.direction = FWP_DIRECTION_INBOUND;
	EXPECT (_app_product_action (&app, PRODUCT_CLI, &event, &owner) == FWP_ACTION_BLOCK && owner == 63, L"Inbound publisher block");
	EXPECT (_app_product_action (&app, PRODUCT_VS, &event, &owner) == FWP_ACTION_CONTINUE, L"No inbound permit");
	event.direction = FWP_DIRECTION_OUTBOUND;
	EXPECT (_app_product_action (&app, PRODUCT_VS, &event, &owner) == FWP_ACTION_PERMIT, L"Outbound product");
	folder.is_allow = FALSE;
	publisher.is_allow = TRUE;
	EXPECT (!_app_product_familyallowed (FALSE), L"Path deny disables package authorization");
	EXPECT (_app_product_blockowner (&app, PRODUCT_VS) == 61, L"Folder deny");
	_r_obj_dereference (publisher.publisher);
	_r_obj_dereference (folder.path_expanded);
	_r_obj_clearreference ((PVOID_PTR)&autorules_list);
	_r_obj_clearreference ((PVOID_PTR)&rules_list);
	app.product_discovered = TRUE;
	EXPECT (_app_product_isgenerated (&app), L"Discovery only");
	app.is_undeletable = TRUE;
	EXPECT (!_app_product_isgenerated (&app), L"Keep protected row");
	app.is_undeletable = FALSE;
	app.hash = path;
	EXPECT (!_app_product_isgenerated (&app), L"Keep hash");
	app.hash = NULL;
	app.product_discovered = FALSE;
	EXPECT (!_app_product_isgenerated (&app), L"Keep preexisting row");
	app.app_hash = event.app_hash = 42;
	event.is_default_block = TRUE;
	event.direction = FWP_DIRECTION_OUTBOUND;
	event.af = AF_INET;
	EXPECT (_app_auto_eligible (&app), L"Undecided");
	EXPECT (!_app_product_familyexcluded (&app), L"New package process eligible");
	app.manual_override = TRUE;
	EXPECT (_app_product_familyexcluded (&app), L"Manual block must have an exclusion");
	app.is_enabled = TRUE;
	EXPECT (!_app_product_familyexcluded (&app), L"Separate manual allow preserved");
	app.manual_override = FALSE;
	app.is_enabled = FALSE;
	app.auto_block_owner = 7;
	EXPECT (_app_product_familyexcluded (&app), L"Generated block preserved");
	app.auto_block_owner = 0;
	has_rule = TRUE;
	EXPECT (_app_product_familyexcluded (&app), L"Keep app-specific restrictions");
	EXPECT (!_app_auto_eligible (&app), L"Custom rule");
	has_timer = TRUE;
	has_rule = FALSE;
	EXPECT (!_app_auto_eligible (&app), L"Timer");
	has_timer = FALSE;
	app.is_silent = TRUE;
	EXPECT (!_app_auto_eligible (&app), L"Silent app");
	app.product_restore = PRODUCT_CLI;
	_app_product_loadmask (PRODUCT_DAEMON);
	EXPECT (!_app_auto_eligible (&app), L"Restore needs consent");
	_app_product_loadmask (PRODUCT_CLI);
	EXPECT (_app_auto_eligible (&app), L"Muted product can reverify");
	app.is_silent = FALSE;
	app.is_undeletable = TRUE;
	EXPECT (_app_auto_eligible (&app), L"Protected product can reverify");
	app.is_undeletable = FALSE;
	app.auto_block_owner = 63;
	EXPECT (!_app_auto_eligible (&app), L"Active Auto-rule block");

	apps_table = _r_obj_createhashtablepointer (2);
	PITEM_APP blocked = _r_obj_allocate (sizeof (ITEM_APP), NULL);
	blocked->auto_block_owner = 63;
	blocked->is_silent = TRUE;
	_r_obj_addhashtablepointer (apps_table, 42, blocked);
	_app_autorules_clearblocks (61);
	EXPECT (blocked->auto_block_owner == 63, L"Keep unrelated block");
	_app_autorules_clearblocks (63);
	EXPECT (!blocked->auto_block_owner && blocked->is_silent, L"Keep independent notification preference");
	_r_obj_clearreference ((PVOID_PTR)&apps_table);
	app.auto_block_owner = 0;
	EXPECT (_app_auto_eligible (&app), L"Block removed");

	app.product_mask = PRODUCT_CLI;
	EXPECT (_app_product_filestamp (path, &app.product_file), L"Stamp");
	EXPECT (_app_product_iscurrent (&app), L"Unchanged");
	app.product_file.nFileSizeLow++;
	EXPECT (!_app_product_iscurrent (&app), L"File changed");
	app.product_file.nFileSizeLow--;
	app.product_temporary = TRUE;
	EXPECT (!_app_product_iscurrent (&app), L"Expired");
	app.product_expiry = _r_sys_gettickcount64 () + 10000;
	EXPECT (_app_product_iscurrent (&app), L"Lease");
	_app_product_loadmask (PRODUCT_DESKTOP);
	EXPECT (!_app_product_iscurrent (&app), L"Consent removed");

	app.is_enabled = TRUE;
	app.permit_sequence = 20;
	app.permit_time.dwLowDateTime = 500;
	_app_recordmanual (&app);
	EXPECT (!app.product_mask && app.manual_override && !app.product_temporary, L"Manual ownership");
	has_permit = TRUE;

	for (event.event_sequence = 1; event.event_sequence <= 20; event.event_sequence++)
		EXPECT (_app_auto_covered (&app, &event), L"Queued default block");

	EXPECT (!_app_auto_covered (&app, &event), L"Later block");
	event.received_time.dwLowDateTime = 510;
	EXPECT (!_app_auto_covered (&app, &event), L"Missing WFP timestamp");
	event.event_time.dwLowDateTime = 501;
	EXPECT (!_app_auto_covered (&app, &event), L"After commit within the same second");
	event.event_time.dwLowDateTime = 500;
	EXPECT (!_app_auto_covered (&app, &event), L"Ambiguous timestamp at commit");
	event.event_time.dwLowDateTime = 499;
	EXPECT (_app_auto_covered (&app, &event), L"Earlier block delivered after commit");
	event.received_time.dwLowDateTime = 490;
	EXPECT (!_app_auto_covered (&app, &event), L"Clock went backwards");
	event.received_time.dwLowDateTime = 510;
	has_permit = FALSE;
	EXPECT (!_app_auto_covered (&app, &event), L"No committed permit");
	has_permit = TRUE;
	event.direction = FWP_DIRECTION_INBOUND;
	EXPECT (!_app_auto_covered (&app, &event), L"Wrong direction");
	event.direction = FWP_DIRECTION_OUTBOUND;
	event.af = AF_INET6;
	EXPECT (!_app_auto_covered (&app, &event), L"Wrong IP family");
	event.af = AF_INET;
	event.is_default_block = FALSE;
	EXPECT (!_app_auto_covered (&app, &event), L"Different filter");
	event.is_default_block = TRUE;
	app.is_haveerrors = TRUE;
	EXPECT (!_app_auto_covered (&app, &event), L"Install error");
	app.is_haveerrors = FALSE;
	event.app_hash++;
	EXPECT (!_app_auto_covered (&app, &event), L"Different app");
	app.is_enabled = FALSE;
	_app_recordmanual (&app);
	EXPECT (!_app_auto_eligible (&app) && !app.permit_sequence && !app.permit_time.dwLowDateTime, L"Manual block");
}
