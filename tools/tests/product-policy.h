// Included only in the isolated console test. Simulate firewall results and
// user decisions. The policy, file stamp and XML routines are production code.
static volatile LONG product_selection, product_generation;
static BOOLEAN has_timer, has_rule, has_permit;

#define _app_getappinfo(app, type, output, size) ((*(output) = _r_obj_referencesafe ((app)->hash)) != NULL)
#define _app_istimerset(app) has_timer
#define _app_isapphaverule(hash, enabled) has_rule
#define _wfp_apphaspermit(app, dir, family) (has_permit && (dir) == FWP_DIRECTION_OUTBOUND && (family) == AF_INET)
#include "product-policy.inc"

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
	ITEM_APP app = {0};
	LONG64 owner;
	ITEM_LOG event = {0};
	char future[] = "<root><product_permissions version=\"2\"><selection groups=\"1\"/></product_permissions></root>";
	char invalid[] = "<root><product_permissions version=\"1\"><selection groups=\"65\"/></product_permissions></root>";

	check_roundtrip (0);
	check_roundtrip (PRODUCT_ALL);
	check_roundtrip (PRODUCT_CLI | PRODUCT_VS_UPDATER);
	check_read (future, sizeof (future) - 1, 0);
	check_read (invalid, sizeof (invalid) - 1, 0);

	app.type = DATA_APP_REGULAR;
	app.real_path = app.original_path = event.path = path;
	autorules_list = _r_obj_createlist (2, NULL);
	folder.rule_id = 61;
	publisher.rule_id = 63;
	folder.is_allow = TRUE;
	folder.path_expanded = _r_obj_createstring (L"*.exe");
	publisher.publisher = _r_obj_createstring (PRODUCT_SIGNER_CODEX);
	_r_obj_addlistitem (autorules_list, &folder, NULL);
	_r_obj_addlistitem (autorules_list, &publisher, NULL);
	EXPECT (_app_product_blockowner (&app, PRODUCT_CLI) == 63, L"Publisher deny overrides folder allow");
	EXPECT (!_app_product_blockowner (&app, PRODUCT_VS), L"Unrelated signer");
	event.direction = FWP_DIRECTION_INBOUND;
	EXPECT (_app_product_action (&app, PRODUCT_CLI, &event, &owner) == FWP_ACTION_BLOCK && owner == 63, L"Inbound publisher block");
	EXPECT (_app_product_action (&app, PRODUCT_VS, &event, &owner) == FWP_ACTION_CONTINUE, L"No inbound permit");
	event.direction = FWP_DIRECTION_OUTBOUND;
	EXPECT (_app_product_action (&app, PRODUCT_VS, &event, &owner) == FWP_ACTION_PERMIT, L"Outbound product");
	folder.is_allow = FALSE;
	EXPECT (_app_product_blockowner (&app, PRODUCT_VS) == 61, L"Folder deny");
	_r_obj_dereference (publisher.publisher);
	_r_obj_dereference (folder.path_expanded);
	_r_obj_clearreference ((PVOID_PTR)&autorules_list);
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
	has_rule = TRUE;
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
	log_event_sequence = 20;
	_app_recordmanual (&app);
	EXPECT (!app.product_mask && app.manual_override && !app.product_temporary, L"Manual ownership");
	has_permit = TRUE;

	for (event.event_sequence = 1; event.event_sequence <= 20; event.event_sequence++)
		EXPECT (_app_auto_covered (&app, &event), L"Queued default block");

	EXPECT (!_app_auto_covered (&app, &event), L"Later block");
	event.event_sequence = 1;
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
	EXPECT (!_app_auto_eligible (&app) && !app.permit_sequence, L"Manual block");
}
