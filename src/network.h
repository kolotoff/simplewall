// simplewall
// Copyright (c) 2019-2026 Henry++

#pragma once

#include "udpstats.h"

typedef struct _ITEM_NETWORK_CONTEXT
{
	R_QUEUED_LOCK lock_network;

	PR_HASHTABLE network_ptr;
	PR_HASHTABLE checker_ptr;

	HWND hwnd;
	HANDLE hstop_event;
	HANDLE hthread;
	volatile LONG is_update_pending;
	PSW_UDP_STATS udp_stats;
	BOOLEAN is_udp_requested;
	BOOLEAN tcp4_complete;
	BOOLEAN tcp6_complete;
	BOOLEAN udp4_complete;
	BOOLEAN udp6_complete;
} ITEM_NETWORK_CONTEXT, *PITEM_NETWORK_CONTEXT;

PITEM_NETWORK_CONTEXT _app_network_getcontext ();

VOID _app_network_stop ();

VOID _app_network_initialize (
	_In_ HWND hwnd
);

VOID _app_network_uninitialize (
	_In_ PITEM_NETWORK_CONTEXT context
);

VOID _app_network_generatetable (
	_Inout_ PITEM_NETWORK_CONTEXT context
);

_Ret_maybenull_
PITEM_NETWORK _app_network_getitem (
	_In_ ULONG network_hash
);

ULONG _app_network_gethash (
	_In_ ADDRESS_FAMILY af,
	_In_ ULONG pid,
	_In_opt_ LPCVOID remote_addr,
	_In_opt_ ULONG remote_port,
	_In_ ULONG remote_scope_id,
	_In_opt_ LPCVOID local_addr,
	_In_opt_ ULONG local_port,
	_In_ ULONG local_scope_id,
	_In_ UINT8 proto,
	_In_opt_ ULONG state,
	_In_ ULONG64 created
);

BOOLEAN _app_network_getpath (
	_Inout_ PITEM_NETWORK ptr_network,
	_In_ ULONG pid,
	_In_opt_ PULONG64 modules
);

BOOLEAN _app_network_isapphaveconnection (
	_In_ ULONG app_hash
);

BOOLEAN _app_network_isitemfound (
	_In_ ULONG network_hash
);

BOOLEAN _app_network_isvalidconnection (
	_In_ ADDRESS_FAMILY af,
	_In_ LPCVOID address
);

VOID _app_network_printlistviewtable (
	_Inout_ PITEM_NETWORK_CONTEXT context
);

VOID _app_network_removeitem (
	_In_ ULONG network_hash
);

VOID NTAPI _app_network_threadproc (
	_In_ PVOID arglist
);
