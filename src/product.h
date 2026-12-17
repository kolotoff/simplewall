// simplewall
// Copyright (c) 2026 Henry++

#pragma once

#define PRODUCT_SIGNER_VS L"Microsoft Corporation"
#define PRODUCT_SIGNER_CODEX L"OpenAI OpCo, LLC"

#define PRODUCT_DESKTOP 1u
#define PRODUCT_CLI 2u
#define PRODUCT_DAEMON 4u
#define PRODUCT_HELPERS 8u
#define PRODUCT_VS 16u
#define PRODUCT_VS_UPDATER 32u

#define PRODUCT_CODEX_MASK (PRODUCT_DESKTOP | PRODUCT_CLI | PRODUCT_DAEMON | PRODUCT_HELPERS)
#define PRODUCT_VS_MASK (PRODUCT_VS | PRODUCT_VS_UPDATER)
#define PRODUCT_ALL (PRODUCT_CODEX_MASK | PRODUCT_VS_MASK)

// Separate consent for the Windows package identity, never implied by
// selecting all of the individually authenticated executable groups.
#define PRODUCT_STORE_FAMILY 0x40u
#define PRODUCT_STORE_RESTART 0x80u
#define PRODUCT_STORE_GROUPS (PRODUCT_DESKTOP | PRODUCT_CLI | PRODUCT_HELPERS)
#define PRODUCT_STORE_SELECTION (PRODUCT_STORE_GROUPS | PRODUCT_STORE_FAMILY)
#define PRODUCT_CODEX_FAMILY L"OpenAI.Codex_2p2nqsd0c76g0"
#define PRODUCT_CODEX_DESCRIPTOR L"O:SYG:SYD:(XA;;CC;;;WD;(WIN://SYSAPPID Contains \"" PRODUCT_CODEX_FAMILY L"\"))"

BOOLEAN _app_product_previouspackage (
	_In_ PR_STRING path,
	_In_ PR_STRING current
);

BOOLEAN _app_product_stalepackage (
	_In_ PR_STRING path,
	_In_opt_ PR_LIST candidates
);

// Neither the candidate check nor the scope check authenticates an executable.
BOOLEAN _app_product_iscandidate (
	_In_ PR_STRING path
);

ULONG _app_product_scope (
	_In_ PR_STRING path
);

ULONG _app_product_scope_ex (
	_In_ PR_STRING path,
	_Out_ PBOOLEAN is_temporary
);

ULONG _app_product_identify (
	_In_ PR_STRING path,
	_Out_ PBOOLEAN is_temporary
);

// On success the caller owns the optional read handle and must close it.
ULONG _app_product_identify_ex (
	_In_ PR_STRING path,
	_Out_ PBOOLEAN is_temporary,
	_Out_opt_ PHANDLE verified_file
);

// The returned list owns its candidate paths. Verify each before granting access.
PR_LIST _app_product_discover (
	_In_ ULONG mask,
	_In_ BOOLEAN package_only
);
