// simplewall
// Copyright (c) 2016-2026 Henry++

#pragma once

BOOLEAN _app_package_isnotexists (
	_In_ PR_STRING package_sid
);

VOID _app_package_parsepath (
	_Inout_ PR_STRING_PTR package_root_folder
);

VOID NTAPI _app_package_threadproc (
	_In_ PVOID arglist
);

VOID _app_package_refresh (
	_In_ HWND hwnd,
	_In_ ENUM_TYPE_DATA type
);

VOID _app_package_getpackageslist (
	_In_opt_ HWND hwnd,
	_In_ BOOLEAN is_refresh
);

VOID _app_package_getserviceslist (
	_In_opt_ HWND hwnd,
	_In_ BOOLEAN is_refresh
);
