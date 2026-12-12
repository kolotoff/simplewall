// simplewall
// Copyright (c) 2026 Henry++

#pragma once

VOID _app_product_addmenu (
	_In_ HMENU hmenu,
	_In_ ULONG app_hash
);

BOOLEAN _app_product_dialog (
	_In_ HWND hwnd,
	_In_opt_ ULONG app_hash
);
