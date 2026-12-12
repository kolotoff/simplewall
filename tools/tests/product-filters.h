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
#define _FwpmGetAppIdFromFileName1(out, path, type) STATUS_OBJECT_NAME_NOT_FOUND
#define ByteBlobAlloc(out, data, size) ((void)0)
#define ByteBlobFree(out) ((void)0)
#define _app_parserulestring(rule, address) FALSE
#define _wfp_createfilter(engine, type, name, cond, count, layer, callout, weight, action, flags, guids) \
	record_filter (cond, count, layer, action, guids)
#include "product-filters.inc"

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
	_r_obj_dereference (test_app);
	_r_obj_dereference (guids);
}
