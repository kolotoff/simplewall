// simplewall
// Copyright (c) 2026 Henry++

#include "global.h"

typedef struct _PRODUCT_DIALOG_CONTEXT
{
	ULONG app_hash;
	ULONG saved_mask;
	ULONG preselected_mask;
} PRODUCT_DIALOG_CONTEXT, *PPRODUCT_DIALOG_CONTEXT;

static const struct
{
	INT ctrl_id;
	UINT locale_id;
	ULONG bit;
} product_components[] =
{
	{IDC_PRODUCT_DESKTOP, IDS_PRODUCT_DESKTOP, PRODUCT_DESKTOP},
	{IDC_PRODUCT_CLI, IDS_PRODUCT_CLI, PRODUCT_CLI},
	{IDC_PRODUCT_DAEMON, IDS_PRODUCT_DAEMON, PRODUCT_DAEMON},
	{IDC_PRODUCT_HELPERS, IDS_PRODUCT_HELPERS, PRODUCT_HELPERS},
	{IDC_PRODUCT_STORE_FAMILY, IDS_PRODUCT_STORE_FAMILY, PRODUCT_STORE_FAMILY},
	{IDC_PRODUCT_STORE_RESTART, IDS_PRODUCT_STORE_RESTART, PRODUCT_STORE_RESTART},
	{IDC_PRODUCT_VS, IDS_PRODUCT_VS, PRODUCT_VS},
	{IDC_PRODUCT_VS_UPDATER, IDS_PRODUCT_VS_UPDATER, PRODUCT_VS_UPDATER}
};

static VOID _app_product_updatefamily (
	_In_ HWND hwnd
)
{
	BOOLEAN enabled = _r_button_ischecked (hwnd, IDC_PRODUCT_DESKTOP) &&
		_r_button_ischecked (hwnd, IDC_PRODUCT_CLI) && _r_button_ischecked (hwnd, IDC_PRODUCT_HELPERS);

	if (!enabled)
		_r_button_setcheck (hwnd, IDC_PRODUCT_STORE_FAMILY, FALSE);

	_r_ctrl_enable (hwnd, IDC_PRODUCT_STORE_FAMILY, enabled);

	enabled = _r_button_ischecked (hwnd, IDC_PRODUCT_STORE_FAMILY);

	if (!enabled)
		_r_button_setcheck (hwnd, IDC_PRODUCT_STORE_RESTART, FALSE);

	_r_ctrl_enable (hwnd, IDC_PRODUCT_STORE_RESTART, enabled);
}

VOID _app_product_addmenu (
	_In_ HMENU hmenu,
	_In_ ULONG app_hash
)
{
	PR_STRING path;

	if (!_app_getappinfobyhash (app_hash, INFO_PATH, &path, sizeof (path)))
		return;

	// Defer signature verification until the user chooses the command.
	if (_app_product_iscandidate (path))
	{
		if (GetMenuItemCount (hmenu) > 0)
			_r_menu_addseparator (hmenu);

		_r_menu_additem (hmenu, IDM_PRODUCT_ALLOW, _r_locale_getstring (IDS_PRODUCT_ALLOW));
	}

	_r_obj_dereference (path);
}

static INT_PTR CALLBACK ProductPermissionsProc (
	_In_ HWND hwnd,
	_In_ UINT msg,
	_In_ WPARAM wparam,
	_In_ LPARAM lparam
)
{
	PPRODUCT_DIALOG_CONTEXT context;

	switch (msg)
	{
		case WM_INITDIALOG:
		{
			LPCWSTR preselected;
			ULONG mask;

			context = (PPRODUCT_DIALOG_CONTEXT)lparam;
			SetWindowLongPtr (hwnd, DWLP_USER, lparam);

			mask = context->saved_mask | context->preselected_mask;
			preselected = _r_locale_getstring (IDS_PRODUCT_PRESELECTED);

			_r_ctrl_setstring (hwnd, 0, _r_locale_getstring (IDS_PRODUCT_PERMISSIONS));
			_r_ctrl_setstring (hwnd, IDC_PRODUCT_SCOPE, _r_locale_getstring (
				(context->saved_mask & PRODUCT_STORE_FAMILY) && !_wfp_isfamilyactive () ? IDS_PRODUCT_STORE_INACTIVE : IDS_PRODUCT_SCOPE));
			_r_ctrl_setstring (hwnd, IDC_PRODUCT_REVOKE, _r_locale_getstring (IDS_PRODUCT_REVOKE));
			_r_ctrl_setstring (hwnd, IDOK, _r_locale_getstring (IDS_SAVE));
			_r_ctrl_setstring (hwnd, IDCANCEL, _r_locale_getstring (IDS_CLOSE));

			_r_ctrl_setstringformat (
				hwnd,
				IDC_PRODUCT_CODEX,
				context->preselected_mask == PRODUCT_CODEX_MASK ? preselected : L"%s",
				_r_locale_getstring (IDS_PRODUCT_CODEX)
			);

			_r_ctrl_setstringformat (
				hwnd,
				IDC_PRODUCT_VISUALSTUDIO,
				context->preselected_mask == PRODUCT_VS_MASK ? preselected : L"%s",
				_r_locale_getstring (IDS_PRODUCT_VISUALSTUDIO)
			);

			for (ULONG i = 0; i < RTL_NUMBER_OF (product_components); i++)
			{
				_r_ctrl_setstring (hwnd, product_components[i].ctrl_id, _r_locale_getstring (product_components[i].locale_id));
				_r_button_setcheck (hwnd, product_components[i].ctrl_id, (mask & product_components[i].bit) != 0);
			}

			_app_product_updatefamily (hwnd);
			_r_wnd_center (hwnd, GetParent (hwnd));
			_r_theme_initialize (hwnd);

			return TRUE;
		}

		case WM_COMMAND:
		{
			switch (LOWORD (wparam))
			{
				case IDC_PRODUCT_DESKTOP:
				case IDC_PRODUCT_CLI:
				case IDC_PRODUCT_HELPERS:
				case IDC_PRODUCT_STORE_FAMILY:
				{
					_app_product_updatefamily (hwnd);
					return TRUE;
				}

				case IDOK:
				{
					HWND hmain;
					BOOLEAN applied;
					ULONG mask = 0;

					context = (PPRODUCT_DIALOG_CONTEXT)GetWindowLongPtr (hwnd, DWLP_USER);
					hmain = _r_app_gethwnd ();

					// The main window and a notification can open separate dialogs.
					if (!context || !hmain || context->saved_mask != _app_product_getmask ())
					{
						_r_show_message (hwnd, MB_OK | MB_ICONWARNING, NULL, _r_locale_getstring (IDS_PRODUCT_STALE));
						EndDialog (hwnd, IDCANCEL);
						return TRUE;
					}

					for (ULONG i = 0; i < RTL_NUMBER_OF (product_components); i++)
					{
						if (_r_button_ischecked (hwnd, product_components[i].ctrl_id))
							mask |= product_components[i].bit;
					}

					if (!_app_product_setmask (hmain, mask, context->app_hash, &applied))
					{
						context->saved_mask = _app_product_getmask ();
						_r_show_message (hwnd, MB_OK | MB_ICONERROR, NULL, _r_locale_getstring (IDS_PRODUCT_ERROR));
						return TRUE;
					}

					if (!applied)
						_r_show_message (hwnd, MB_OK | MB_ICONWARNING, NULL, _r_locale_getstring (IDS_PRODUCT_SAVED));

					EndDialog (hwnd, IDOK);
					return TRUE;
				}

				case IDCANCEL:
				{
					EndDialog (hwnd, IDCANCEL);
					return TRUE;
				}
			}

			break;
		}

		case WM_DPICHANGED:
		{
			_r_wnd_message_dpichanged (hwnd, wparam, lparam);
			return TRUE;
		}

		case WM_SETTINGCHANGE:
		{
			_r_wnd_message_settingchange (hwnd, wparam, lparam);
			break;
		}
	}

	return FALSE;
}

BOOLEAN _app_product_dialog (
	_In_ HWND hwnd,
	_In_opt_ ULONG app_hash
)
{
	PRODUCT_DIALOG_CONTEXT context = {0};
	PR_STRING path;
	ULONG component = 0;
	BOOLEAN is_temporary;

	if (app_hash)
	{
		if (_app_getappinfobyhash (app_hash, INFO_PATH, &path, sizeof (path)))
		{
			component = _app_product_identify (path, &is_temporary);
			_r_obj_dereference (path);
		}

		if (!(component & PRODUCT_ALL))
		{
			_r_show_message (hwnd, MB_OK | MB_ICONWARNING, NULL, _r_locale_getstring (IDS_PRODUCT_UNVERIFIED));
			return FALSE;
		}

		context.preselected_mask = (component & PRODUCT_CODEX_MASK) ? PRODUCT_CODEX_MASK : PRODUCT_VS_MASK;
	}

	context.app_hash = app_hash;
	context.saved_mask = _app_product_getmask ();

	return _r_wnd_createmodalwindow (_r_sys_getimagebase (), MAKEINTRESOURCE (IDD_PRODUCT_PERMISSIONS), hwnd, &ProductPermissionsProc, &context) == IDOK;
}
