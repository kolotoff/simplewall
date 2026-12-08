// simplewall
// Copyright (c) 2019-2026 Henry++

#include "global.h"

static VOID _app_network_update_stats_values (
	_Inout_ PITEM_NETWORK ptr_network,
	_In_ ULONG64 bytes_in,
	_In_ ULONG64 bytes_out
)
{
	ULONG64 bytes_delta, current_tick, elapsed;

	current_tick = _r_sys_gettickcount64 ();

	if (!ptr_network->is_stats_initialized)
	{
		ptr_network->last_bytes_in = bytes_in;
		ptr_network->last_bytes_out = bytes_out;
		ptr_network->last_stats_tick = current_tick;
		ptr_network->is_stats_initialized = TRUE;

		return;
	}

	elapsed = current_tick - ptr_network->last_stats_tick;

	if (!elapsed)
		return;

	bytes_delta = bytes_in >= ptr_network->last_bytes_in ? bytes_in - ptr_network->last_bytes_in : 0;

	_InterlockedExchangeAdd64 (&ptr_network->download_total, bytes_delta);
	_InterlockedExchange64 (&ptr_network->download_speed, (bytes_delta * 1000) / elapsed);

	bytes_delta = bytes_out >= ptr_network->last_bytes_out ? bytes_out - ptr_network->last_bytes_out : 0;

	_InterlockedExchangeAdd64 (&ptr_network->upload_total, bytes_delta);
	_InterlockedExchange64 (&ptr_network->upload_speed, (bytes_delta * 1000) / elapsed);

	ptr_network->last_bytes_in = bytes_in;
	ptr_network->last_bytes_out = bytes_out;
	ptr_network->last_stats_tick = current_tick;
}

static VOID _app_network_update_tcp4_stats (
	_Inout_ PITEM_NETWORK ptr_network,
	_In_ PMIB_TCPROW_OWNER_MODULE row
)
{
	TCP_ESTATS_DATA_ROD_v0 data_rod = {0};
	TCP_ESTATS_DATA_RW_v0 data_rw = {0};
	MIB_TCPROW tcp_row = {0};
	ULONG status;

	tcp_row.dwState = row->dwState;
	tcp_row.dwLocalAddr = row->dwLocalAddr;
	tcp_row.dwLocalPort = row->dwLocalPort;
	tcp_row.dwRemoteAddr = row->dwRemoteAddr;
	tcp_row.dwRemotePort = row->dwRemotePort;

	if (!ptr_network->is_stats_enabled)
	{
		data_rw.EnableCollection = TRUE;

		status = SetPerTcpConnectionEStats (&tcp_row, TcpConnectionEstatsData, (PUCHAR)&data_rw, 0, sizeof (TCP_ESTATS_DATA_RW_v0), 0);

		if (status != NO_ERROR)
			return;

		ptr_network->is_stats_enabled = TRUE;
	}

	status = GetPerTcpConnectionEStats (&tcp_row, TcpConnectionEstatsData, (PUCHAR)&data_rw, 0, sizeof (data_rw), NULL, 0, 0, (PUCHAR)&data_rod, 0, sizeof (TCP_ESTATS_DATA_ROD_v0));

	if (status == NO_ERROR && data_rw.EnableCollection)
		_app_network_update_stats_values (ptr_network, data_rod.DataBytesIn, data_rod.DataBytesOut);
}

static VOID _app_network_update_tcp6_stats (
	_Inout_ PITEM_NETWORK ptr_network,
	_In_ PMIB_TCP6ROW_OWNER_MODULE row
)
{
	TCP_ESTATS_DATA_ROD_v0 data_rod = {0};
	TCP_ESTATS_DATA_RW_v0 data_rw = {0};
	MIB_TCP6ROW tcp_row = {0};
	ULONG status;

	RtlCopyMemory (&tcp_row.LocalAddr, row->ucLocalAddr, sizeof (IN6_ADDR));
	tcp_row.dwLocalScopeId = row->dwLocalScopeId;
	tcp_row.dwLocalPort = row->dwLocalPort;
	RtlCopyMemory (&tcp_row.RemoteAddr, row->ucRemoteAddr, sizeof (IN6_ADDR));
	tcp_row.dwRemoteScopeId = row->dwRemoteScopeId;
	tcp_row.dwRemotePort = row->dwRemotePort;
	tcp_row.State = row->dwState;

	if (!ptr_network->is_stats_enabled)
	{
		data_rw.EnableCollection = TRUE;

		status = SetPerTcp6ConnectionEStats (&tcp_row, TcpConnectionEstatsData, (PUCHAR)&data_rw, 0, sizeof (TCP_ESTATS_DATA_RW_v0), 0);

		if (status != NO_ERROR)
			return;

		ptr_network->is_stats_enabled = TRUE;
	}

	status = GetPerTcp6ConnectionEStats (&tcp_row, TcpConnectionEstatsData, (PUCHAR)&data_rw, 0, sizeof (TCP_ESTATS_DATA_RW_v0), NULL, 0, 0, (PUCHAR)&data_rod, 0, sizeof (TCP_ESTATS_DATA_ROD_v0));

	if (status == NO_ERROR && data_rw.EnableCollection)
		_app_network_update_stats_values (ptr_network, data_rod.DataBytesIn, data_rod.DataBytesOut);
}

static VOID _app_network_update_udp_stats (
	_Inout_ PITEM_NETWORK ptr_network,
	_In_ PITEM_NETWORK_CONTEXT context,
	_In_ ULONG pid,
	_In_ ULONG64 created,
	_In_ ULONG scope_id
)
{
	UDP_ENDPOINT endpoint = {0};
	UDP_SNAPSHOT snapshot;

	if (!context->udp_stats)
		return;

	endpoint.pid = pid;
	endpoint.af = ptr_network->af;
	endpoint.port = ptr_network->local_port;
	endpoint.created = created;
	endpoint.scope_id = scope_id;

	RtlCopyMemory (endpoint.address, &ptr_network->local_addr, endpoint.af == AF_INET ? 4 : 16); // set correct sizes

	udp_stats_read (context->udp_stats, &endpoint, &snapshot);

	_InterlockedExchange (&ptr_network->traffic_error, snapshot.error_code);

	if (snapshot.error_code)
	{
		ptr_network->is_stats_initialized = FALSE;

		_InterlockedExchange64 (&ptr_network->download_speed, 0);
		_InterlockedExchange64 (&ptr_network->upload_speed, 0);
		return;
	}

	_app_network_update_stats_values (ptr_network, snapshot.received, snapshot.sent);

	_InterlockedExchange64 (&ptr_network->download_total, snapshot.received);
	_InterlockedExchange64 (&ptr_network->upload_total, snapshot.sent);
}

PITEM_NETWORK_CONTEXT _app_network_getcontext ()
{
	static R_INITONCE init_once = PR_INITONCE_INIT;
	static PITEM_NETWORK_CONTEXT network_context = NULL;

	if (_r_initonce_begin (&init_once))
	{
		network_context = (PITEM_NETWORK_CONTEXT)_r_mem_allocate (sizeof (ITEM_NETWORK_CONTEXT));

		network_context->network_ptr = _r_obj_createhashtablepointer (0x100);
		network_context->checker_ptr = _r_obj_createhashtablepointer (0x100);

		_r_initonce_end (&init_once);
	}

	return network_context;
}

VOID _app_network_stop ()
{
	PITEM_NETWORK_CONTEXT context;

	context = _app_network_getcontext ();

	if (context->hthread)
	{
		NtSetEvent (context->hstop_event, NULL);
		_r_sys_waitforsingleobject (context->hthread, INFINITE);
		NtClose (context->hthread);
		NtClose (context->hstop_event);

		context->hthread = NULL;
		context->hstop_event = NULL;
		_InterlockedExchange (&context->is_update_pending, FALSE);

		_app_network_uninitialize (context);
	}
}

VOID _app_network_initialize (
	_In_ HWND hwnd
)
{
	PITEM_NETWORK_CONTEXT network_context;
	R_ENVIRONMENT environment;
	NTSTATUS status;

	network_context = _app_network_getcontext ();

	if (network_context->hthread)
		return;

	network_context->hwnd = hwnd;

	// This setting requires a restart. Connections monitoring can be toggled live.
	network_context->is_udp_requested = _r_config_getboolean (L"IsUdpTrafficEnabled", FALSE, NULL);

	status = NtCreateEvent (&network_context->hstop_event, EVENT_ALL_ACCESS, NULL, NotificationEvent, FALSE);

	if (!NT_SUCCESS (status))
	{
		_r_log (LOG_LEVEL_WARNING, NULL, L"NtCreateEvent", L"NetworkMonitor", status);
		return;
	}

	// create network monitor thread
	_r_sys_setenvironment (&environment, THREAD_PRIORITY_ABOVE_NORMAL, IoPriorityNormal, MEMORY_PRIORITY_NORMAL);

	status = _r_sys_createthread (&network_context->hthread, NtCurrentProcess (), &_app_network_threadproc, network_context, &environment, L"NetworkMonitor");

	if (!NT_SUCCESS (status))
	{
		_r_log (LOG_LEVEL_WARNING, NULL, L"_r_sys_createthread", L"NetworkMonitor", status);
		NtClose (network_context->hstop_event);
		network_context->hstop_event = NULL;
		return;
	}

	NtResumeThread (network_context->hthread, NULL);
}

VOID _app_network_uninitialize (
	_In_ PITEM_NETWORK_CONTEXT context
)
{
	_r_queuedlock_acquireexclusive (&context->lock_network);
	_r_obj_clearhashtable (context->network_ptr);
	_r_queuedlock_releaseexclusive (&context->lock_network);

	_r_obj_clearhashtable (context->checker_ptr);
}

FORCEINLINE BOOLEAN _app_network_iswaitingconnection (
	_In_ ULONG pid
)
{
	if (pid == PROC_WAITING_PID && !_r_config_getboolean (L"IsNetworkShowWaitConnections", TRUE, NULL))
		return TRUE;

	return FALSE;
}

static BOOLEAN _app_network_querytable (
	_Inout_ PVOID_PTR buffer,
	_Inout_ PULONG capacity,
	_In_ ADDRESS_FAMILY af,
	_In_ UINT8 protocol
)
{
	ULONG status, size;

	for (ULONG attempt = 0; attempt < 4; attempt++)
	{
		size = *capacity;

		if (protocol == IPPROTO_TCP)
			status = GetExtendedTcpTable (*buffer, &size, FALSE, af, TCP_TABLE_OWNER_MODULE_ALL, 0);
		else
			status = GetExtendedUdpTable (*buffer, &size, FALSE, af, UDP_TABLE_OWNER_MODULE, 0);

		if (status != ERROR_INSUFFICIENT_BUFFER || size <= *capacity)
			return status == NO_ERROR;

		*buffer = *buffer ? _r_mem_reallocate (*buffer, size) : _r_mem_allocate (size);
		*capacity = size;
	}

	return FALSE;
}

VOID _app_network_generatetable (
	_Inout_ PITEM_NETWORK_CONTEXT network_context
)
{
	PMIB_TCP6TABLE_OWNER_MODULE tcp6_table;
	PMIB_UDP6TABLE_OWNER_MODULE udp6_table;
	PMIB_TCPTABLE_OWNER_MODULE tcp4_table;
	PMIB_UDPTABLE_OWNER_MODULE udp4_table;
	IN_ADDR local_addr, remote_addr;
	PITEM_NETWORK ptr_network;
	PVOID buffer = NULL;
	ULONG allocated_size = 0, network_hash;

	udp_stats_poll (network_context->udp_stats);
	udp_stats_begin_refresh (network_context->udp_stats);

	_r_obj_clearhashtable (network_context->checker_ptr);

	// TCP IPv4
	network_context->tcp4_complete = _app_network_querytable (&buffer, &allocated_size, AF_INET, IPPROTO_TCP);

	if (network_context->tcp4_complete)
	{
		tcp4_table = (PMIB_TCPTABLE_OWNER_MODULE)buffer;

		for (ULONG i = 0; i < tcp4_table->dwNumEntries; i++)
		{
			if (_app_network_iswaitingconnection (tcp4_table->table[i].dwOwningPid))
				continue;

			RtlZeroMemory (&remote_addr, sizeof (IN_ADDR));
			RtlZeroMemory (&local_addr, sizeof (IN_ADDR));

			remote_addr.S_un.S_addr = tcp4_table->table[i].dwRemoteAddr;
			local_addr.S_un.S_addr = tcp4_table->table[i].dwLocalAddr;

			network_hash = _app_network_gethash (
				AF_INET,
				tcp4_table->table[i].dwOwningPid,
				&remote_addr,
				tcp4_table->table[i].dwRemotePort,
				0,
				&local_addr,
				tcp4_table->table[i].dwLocalPort,
				0,
				IPPROTO_TCP,
				tcp4_table->table[i].dwState,
				0
			);

			ptr_network = _app_network_getitem (network_hash);

			if (ptr_network)
			{
				_app_network_update_tcp4_stats (ptr_network, &tcp4_table->table[i]);

				_r_obj_addhashtablepointer (network_context->checker_ptr, network_hash, NULL);

				_r_obj_dereference (ptr_network);

				continue;
			}

			ptr_network = (PITEM_NETWORK)_r_obj_allocate (sizeof (ITEM_NETWORK), &_app_dereferencenetwork);

			if (!_app_network_getpath (ptr_network, tcp4_table->table[i].dwOwningPid, tcp4_table->table[i].OwningModuleInfo))
			{
				_r_obj_dereference (ptr_network);

				continue;
			}

			ptr_network->af = AF_INET;
			ptr_network->protocol = IPPROTO_TCP;
			ptr_network->protocol_str = _r_obj_createstring (_app_db_getprotoname (ptr_network->protocol, ptr_network->af, L"<unknown protocol>"));

			ptr_network->remote_addr.S_un.S_addr = tcp4_table->table[i].dwRemoteAddr;
			ptr_network->remote_port = _r_byteswap_ushort ((USHORT)tcp4_table->table[i].dwRemotePort);
			ptr_network->local_addr.S_un.S_addr = tcp4_table->table[i].dwLocalAddr;
			ptr_network->local_port = _r_byteswap_ushort ((USHORT)tcp4_table->table[i].dwLocalPort);

			ptr_network->state = tcp4_table->table[i].dwState;

			_app_network_update_tcp4_stats (ptr_network, &tcp4_table->table[i]);

			if (tcp4_table->table[i].dwState == MIB_TCP_STATE_ESTAB)
			{
				if (_app_network_isvalidconnection (ptr_network->af, &ptr_network->remote_addr) || _app_network_isvalidconnection (ptr_network->af, &ptr_network->local_addr))
					ptr_network->is_connection = TRUE;
			}

			_r_queuedlock_acquireexclusive (&network_context->lock_network);
			_r_obj_addhashtablepointer (network_context->network_ptr, network_hash, ptr_network);
			_r_queuedlock_releaseexclusive (&network_context->lock_network);

			_r_obj_addhashtablepointer (network_context->checker_ptr, network_hash, _r_obj_reference (ptr_network));
		}
	}

	// TCP IPv6
	network_context->tcp6_complete = _app_network_querytable (&buffer, &allocated_size, AF_INET6, IPPROTO_TCP);

	if (network_context->tcp6_complete)
	{
		tcp6_table = (PMIB_TCP6TABLE_OWNER_MODULE)buffer;

		for (ULONG i = 0; i < tcp6_table->dwNumEntries; i++)
		{
			if (_app_network_iswaitingconnection (tcp6_table->table[i].dwOwningPid))
				continue;

			network_hash = _app_network_gethash (
				AF_INET6,
				tcp6_table->table[i].dwOwningPid,
				tcp6_table->table[i].ucRemoteAddr,
				tcp6_table->table[i].dwRemotePort,
				tcp6_table->table[i].dwRemoteScopeId,
				tcp6_table->table[i].ucLocalAddr,
				tcp6_table->table[i].dwLocalPort,
				tcp6_table->table[i].dwLocalScopeId,
				IPPROTO_TCP,
				tcp6_table->table[i].dwState,
				0
			);

			ptr_network = _app_network_getitem (network_hash);

			if (ptr_network)
			{
				_app_network_update_tcp6_stats (ptr_network, &tcp6_table->table[i]);

				_r_obj_addhashtablepointer (network_context->checker_ptr, network_hash, NULL);

				_r_obj_dereference (ptr_network);

				continue;
			}

			ptr_network = (PITEM_NETWORK)_r_obj_allocate (sizeof (ITEM_NETWORK), &_app_dereferencenetwork);

			if (!_app_network_getpath (ptr_network, tcp6_table->table[i].dwOwningPid, tcp6_table->table[i].OwningModuleInfo))
			{
				_r_obj_dereference (ptr_network);

				continue;
			}

			ptr_network->af = AF_INET6;
			ptr_network->protocol = IPPROTO_TCP;
			ptr_network->protocol_str = _r_obj_createstring (_app_db_getprotoname (ptr_network->protocol, ptr_network->af, L"<unknown protocol>"));

			RtlCopyMemory (ptr_network->remote_addr6.u.Byte, tcp6_table->table[i].ucRemoteAddr, FWP_V6_ADDR_SIZE);
			ptr_network->remote_port = _r_byteswap_ushort ((USHORT)tcp6_table->table[i].dwRemotePort);
			RtlCopyMemory (ptr_network->local_addr6.u.Byte, tcp6_table->table[i].ucLocalAddr, FWP_V6_ADDR_SIZE);
			ptr_network->local_port = _r_byteswap_ushort ((USHORT)tcp6_table->table[i].dwLocalPort);

			ptr_network->state = tcp6_table->table[i].dwState;

			_app_network_update_tcp6_stats (ptr_network, &tcp6_table->table[i]);

			if (tcp6_table->table[i].dwState == MIB_TCP_STATE_ESTAB)
			{
				if (_app_network_isvalidconnection (ptr_network->af, &ptr_network->remote_addr6) || _app_network_isvalidconnection (ptr_network->af, &ptr_network->local_addr6))
					ptr_network->is_connection = TRUE;
			}

			_r_queuedlock_acquireexclusive (&network_context->lock_network);
			_r_obj_addhashtablepointer (network_context->network_ptr, network_hash, ptr_network);
			_r_queuedlock_releaseexclusive (&network_context->lock_network);

			_r_obj_addhashtablepointer (network_context->checker_ptr, network_hash, _r_obj_reference (ptr_network));
		}
	}

	// UDP IPv4
	network_context->udp4_complete = _app_network_querytable (&buffer, &allocated_size, AF_INET, IPPROTO_UDP);

	if (network_context->udp4_complete)
	{
		udp4_table = (PMIB_UDPTABLE_OWNER_MODULE)buffer;

		for (ULONG i = 0; i < udp4_table->dwNumEntries; i++)
		{
			if (_app_network_iswaitingconnection (udp4_table->table[i].dwOwningPid))
				continue;

			RtlZeroMemory (&local_addr, sizeof (IN_ADDR));

			local_addr.S_un.S_addr = udp4_table->table[i].dwLocalAddr;

			network_hash = _app_network_gethash (
				AF_INET,
				udp4_table->table[i].dwOwningPid,
				NULL,
				0,
				0,
				&local_addr,
				udp4_table->table[i].dwLocalPort,
				0,
				IPPROTO_UDP,
				0,
				udp4_table->table[i].liCreateTimestamp.QuadPart
			);

			ptr_network = _app_network_getitem (network_hash);

			if (ptr_network)
			{
				_app_network_update_udp_stats (ptr_network, network_context, udp4_table->table[i].dwOwningPid, udp4_table->table[i].liCreateTimestamp.QuadPart, 0);

				_r_obj_addhashtablepointer (network_context->checker_ptr, network_hash, NULL);

				_r_obj_dereference (ptr_network);

				continue;
			}

			ptr_network = (PITEM_NETWORK)_r_obj_allocate (sizeof (ITEM_NETWORK), &_app_dereferencenetwork);

			if (!_app_network_getpath (ptr_network, udp4_table->table[i].dwOwningPid, udp4_table->table[i].OwningModuleInfo))
			{
				_r_obj_dereference (ptr_network);

				continue;
			}

			ptr_network->af = AF_INET;
			ptr_network->protocol = IPPROTO_UDP;
			ptr_network->protocol_str = _r_obj_createstring (_app_db_getprotoname (ptr_network->protocol, ptr_network->af, L"<unknown protocol>"));

			ptr_network->local_addr.S_un.S_addr = udp4_table->table[i].dwLocalAddr;
			ptr_network->local_port = _r_byteswap_ushort ((USHORT)udp4_table->table[i].dwLocalPort);

			_app_network_update_udp_stats (ptr_network, network_context, udp4_table->table[i].dwOwningPid, udp4_table->table[i].liCreateTimestamp.QuadPart, 0);

			if (_app_network_isvalidconnection (ptr_network->af, &ptr_network->local_addr))
				ptr_network->is_connection = TRUE;

			_r_queuedlock_acquireexclusive (&network_context->lock_network);
			_r_obj_addhashtablepointer (network_context->network_ptr, network_hash, ptr_network);
			_r_queuedlock_releaseexclusive (&network_context->lock_network);

			_r_obj_addhashtablepointer (network_context->checker_ptr, network_hash, _r_obj_reference (ptr_network));
		}
	}

	// UDP IPv6
	network_context->udp6_complete = _app_network_querytable (&buffer, &allocated_size, AF_INET6, IPPROTO_UDP);

	if (network_context->udp6_complete)
	{
		udp6_table = (PMIB_UDP6TABLE_OWNER_MODULE)buffer;

		for (ULONG i = 0; i < udp6_table->dwNumEntries; i++)
		{
			if (_app_network_iswaitingconnection (udp6_table->table[i].dwOwningPid))
				continue;

			network_hash = _app_network_gethash (
				AF_INET6,
				udp6_table->table[i].dwOwningPid,
				NULL,
				0,
				0,
				udp6_table->table[i].ucLocalAddr,
				udp6_table->table[i].dwLocalPort,
				udp6_table->table[i].dwLocalScopeId,
				IPPROTO_UDP,
				0,
				udp6_table->table[i].liCreateTimestamp.QuadPart
			);

			ptr_network = _app_network_getitem (network_hash);

			if (ptr_network)
			{
				_app_network_update_udp_stats (ptr_network, network_context, udp6_table->table[i].dwOwningPid, udp6_table->table[i].liCreateTimestamp.QuadPart, _r_byteswap_ulong (udp6_table->table[i].dwLocalScopeId));

				_r_obj_addhashtablepointer (network_context->checker_ptr, network_hash, NULL);

				_r_obj_dereference (ptr_network);

				continue;
			}

			ptr_network = (PITEM_NETWORK)_r_obj_allocate (sizeof (ITEM_NETWORK), &_app_dereferencenetwork);

			if (!_app_network_getpath (ptr_network, udp6_table->table[i].dwOwningPid, udp6_table->table[i].OwningModuleInfo))
			{
				_r_obj_dereference (ptr_network);

				continue;
			}

			ptr_network->af = AF_INET6;
			ptr_network->protocol = IPPROTO_UDP;
			ptr_network->protocol_str = _r_obj_createstring (_app_db_getprotoname (ptr_network->protocol, ptr_network->af, L"<unknown protocol>"));

			RtlCopyMemory (ptr_network->local_addr6.u.Byte, udp6_table->table[i].ucLocalAddr, FWP_V6_ADDR_SIZE);
			ptr_network->local_port = _r_byteswap_ushort ((USHORT)udp6_table->table[i].dwLocalPort);

			_app_network_update_udp_stats (ptr_network, network_context, udp6_table->table[i].dwOwningPid, udp6_table->table[i].liCreateTimestamp.QuadPart, _r_byteswap_ulong (udp6_table->table[i].dwLocalScopeId));

			if (_app_network_isvalidconnection (ptr_network->af, &ptr_network->local_addr6))
				ptr_network->is_connection = TRUE;

			_r_queuedlock_acquireexclusive (&network_context->lock_network);
			_r_obj_addhashtablepointer (network_context->network_ptr, network_hash, ptr_network);
			_r_queuedlock_releaseexclusive (&network_context->lock_network);

			_r_obj_addhashtablepointer (network_context->checker_ptr, network_hash, _r_obj_reference (ptr_network));
		}
	}

	udp_stats_end_refresh (network_context->udp_stats, network_context->udp4_complete, network_context->udp6_complete);

	if (buffer)
		_r_mem_free (buffer);
}

_Ret_maybenull_
PITEM_NETWORK _app_network_getitem (
	_In_ ULONG network_hash
)
{
	PITEM_NETWORK_CONTEXT network_context;
	PITEM_NETWORK ptr_network;

	network_context = _app_network_getcontext ();

	if (!network_context)
		return NULL;

	_r_queuedlock_acquireshared (&network_context->lock_network);
	ptr_network = (PITEM_NETWORK)_r_obj_findhashtablepointer (network_context->network_ptr, network_hash);
	_r_queuedlock_releaseshared (&network_context->lock_network);

	return ptr_network;
}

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
)
{
	WCHAR local_address[LEN_IP_MAX] = {0}, remote_address[LEN_IP_MAX] = {0}, network_string[0x100];

	if (remote_addr)
		_app_formatip (remote_address, RTL_NUMBER_OF (remote_address), af, remote_addr, FALSE);

	if (local_addr)
		_app_formatip (local_address, RTL_NUMBER_OF (local_address), af, local_addr, FALSE);

	_r_str_printf (
		network_string,
		RTL_NUMBER_OF (network_string),
		L"%u_%" TEXT (PR_ULONG) L"_%s_%" TEXT (PR_ULONG) L"_%" TEXT (PR_ULONG) L"_%s_%" TEXT (PR_ULONG) L"_%" TEXT (PR_ULONG) L"_%u_%" TEXT (PR_ULONG) L"_%" TEXT (PRIu64),
		af,
		pid,
		remote_address,
		(ULONG)(USHORT)remote_port,
		remote_scope_id,
		local_address,
		(ULONG)(USHORT)local_port,
		local_scope_id,
		proto,
		state,
		created
	);

	return _r_str_gethash2 (network_string, TRUE);
}

BOOLEAN _app_network_getpath (
	_Inout_ PITEM_NETWORK ptr_network,
	_In_ ULONG pid,
	_In_opt_ PULONG64 modules
)
{
	PTOKEN_APPCONTAINER_INFORMATION app_container = NULL;
	PR_STRING process_name = NULL;
	HANDLE hprocess, htoken;
	NTSTATUS status;

	if (pid == PROC_WAITING_PID)
	{
		ptr_network->app_hash = 0;
		ptr_network->type = DATA_APP_REGULAR;
		ptr_network->path = _r_obj_createstring (PROC_WAITING_NAME);

		return TRUE;
	}
	else if (pid == PROC_SYSTEM_PID)
	{
		ptr_network->app_hash = config.ntoskrnl_hash;
		ptr_network->type = DATA_APP_REGULAR;
		ptr_network->path = _r_obj_createstring (PROC_SYSTEM_NAME);

		return TRUE;
	}

	if (modules)
	{
		process_name = _r_sys_querytaginformation (pid, ULongToPtr (*(PULONG)modules));

		if (process_name)
			ptr_network->type = DATA_APP_SERVICE;
	}

	if (!process_name)
	{
		status = _r_sys_openprocess (&hprocess, pid, PROCESS_QUERY_LIMITED_INFORMATION);

		if (NT_SUCCESS (status))
		{
			ptr_network->type = DATA_APP_REGULAR;

			if (_r_sys_isprocessimmersive (hprocess))
			{
				status = NtOpenProcessTokenEx (hprocess, TOKEN_QUERY, 0, &htoken);

				if (NT_SUCCESS (status))
				{
					status = _r_sys_querytokeninformation ((PVOID_PTR)&app_container, htoken, TokenAppContainerSid);

					if (NT_SUCCESS (status))
					{
						if (app_container->TokenAppContainer && NT_SUCCESS (_r_str_fromsid (&process_name, app_container->TokenAppContainer)))
							ptr_network->type = DATA_APP_UWP;

						_r_mem_free (app_container);
					}

					NtClose (htoken);
				}
			}

			if (!process_name)
			{
				status = _r_sys_queryprocessstring (&process_name, hprocess, ProcessImageFileNameWin32);

				// fix for WSL processes (issue #606)
				if (status == STATUS_UNSUCCESSFUL)
					status = _r_sys_queryprocessstring (&process_name, hprocess, ProcessImageFileName);
			}

			NtClose (hprocess);
		}
	}

	if (process_name)
	{
		ptr_network->app_hash = _r_str_gethash (&process_name->sr, TRUE);
		ptr_network->path = process_name;

		return TRUE;
	}

	return FALSE;
}

BOOLEAN _app_network_isapphaveconnection (
	_In_ ULONG app_hash
)
{
	PITEM_NETWORK_CONTEXT network_context;
	PITEM_NETWORK ptr_network = NULL;
	ULONG_PTR enum_key = 0;

	network_context = _app_network_getcontext ();

	if (!network_context)
		return FALSE;

	_r_queuedlock_acquireshared (&network_context->lock_network);

	while (_r_obj_enumhashtablepointer (network_context->network_ptr, (PVOID_PTR)&ptr_network, NULL, &enum_key))
	{
		if (ptr_network->app_hash != app_hash)
			continue;

		if (ptr_network->is_connection)
		{
			_r_queuedlock_releaseshared (&network_context->lock_network);

			return TRUE;
		}
	}

	_r_queuedlock_releaseshared (&network_context->lock_network);

	return FALSE;
}

BOOLEAN _app_network_isitemfound (
	_In_ ULONG network_hash
)
{
	PITEM_NETWORK_CONTEXT network_context;
	BOOLEAN is_found;

	network_context = _app_network_getcontext ();

	if (!network_context)
		return FALSE;

	_r_queuedlock_acquireshared (&network_context->lock_network);
	is_found = (_r_obj_findhashtable (network_context->network_ptr, network_hash) != NULL);
	_r_queuedlock_releaseshared (&network_context->lock_network);

	return is_found;
}

BOOLEAN _app_network_isvalidconnection (
	_In_ ADDRESS_FAMILY af,
	_In_ LPCVOID address
)
{
	PIN6_ADDR p6addr;
	PIN_ADDR p4addr;

	switch (af)
	{
		case AF_INET:
		{
			p4addr = (const PIN_ADDR)address;

			return (!IN4_IS_ADDR_UNSPECIFIED (p4addr) &&
					!IN4_IS_ADDR_LOOPBACK (p4addr) &&
					!IN4_IS_ADDR_LINKLOCAL (p4addr) &&
					!IN4_IS_ADDR_MULTICAST (p4addr) &&
					!IN4_IS_ADDR_MC_ADMINLOCAL (p4addr) &&
					!IN4_IS_ADDR_RFC1918 (p4addr));
		}

		case AF_INET6:
		{
			p6addr = (const PIN6_ADDR)address;

			return (!IN6_IS_ADDR_UNSPECIFIED (p6addr) &&
					!IN6_IS_ADDR_LOOPBACK (p6addr) &&
					!IN6_IS_ADDR_ANYCAST (p6addr) &&
					!IN6_IS_ADDR_LINKLOCAL (p6addr) &&
					!IN6_IS_ADDR_MULTICAST (p6addr) &&
					!IN6_IS_ADDR_SITELOCAL (p6addr));
		}

		default:
		{
			return FALSE; // unknown address family
		}
	}
}

VOID _app_network_printlistviewtable (
	_Inout_ PITEM_NETWORK_CONTEXT network_context
)
{
	PITEM_NETWORK ptr_network = NULL;
	ULONG_PTR enum_key = 0;
	ULONG app_hash, network_hash;
	INT item_count;
	BOOLEAN is_complete, is_highlight = FALSE, is_refresh = FALSE;

	if (_r_config_getboolean (L"IsEnableHighlighting", TRUE, NULL) && _r_config_getboolean (L"IsHighlightConnection", TRUE, L"colors"))
		is_highlight = TRUE;

	if (!_InterlockedCompareExchange (&network_context->is_update_pending, 0, 0))
		return;

	// The worker will leave this snapshot alone until the UI has consumed it.
	while (_r_obj_enumhashtablepointer (network_context->checker_ptr, (PVOID_PTR)&ptr_network, &network_hash, &enum_key))
	{
		if (!ptr_network)
			continue;

		_app_listview_addnetworkitem (network_context->hwnd, network_hash);

		if (ptr_network->app_hash && _app_isappvalidbinary (ptr_network->path))
			_app_getfileinformation (ptr_network->path, ptr_network->app_hash, ptr_network->type, IDC_NETWORK);

		// resolve network address
		_app_queue_resolver (network_context->hwnd, IDC_NETWORK, network_hash, ptr_network);

		is_refresh = TRUE;
	}

	// remove closed connections from list
	item_count = _r_listview_getitemcount (network_context->hwnd, IDC_NETWORK);

	for (INT i = item_count - 1; i != INT_ERROR; i--)
	{
		network_hash = (ULONG)_app_listview_getitemcontext (network_context->hwnd, IDC_NETWORK, i);

		if (_r_obj_findhashtable (network_context->checker_ptr, network_hash))
			continue;

		app_hash = 0;
		ptr_network = _app_network_getitem (network_hash);

		if (ptr_network)
		{
			app_hash = ptr_network->app_hash;

			if (ptr_network->protocol == IPPROTO_TCP)
				is_complete = ptr_network->af == AF_INET ? network_context->tcp4_complete : network_context->tcp6_complete;
			else
				is_complete = ptr_network->af == AF_INET ? network_context->udp4_complete : network_context->udp6_complete;

			_r_obj_dereference (ptr_network);

			if (!is_complete)
				continue;
		}

		_r_listview_deleteitem (network_context->hwnd, IDC_NETWORK, i);
		_app_network_removeitem (network_hash);

		if (app_hash && is_highlight)
			_app_listview_updateby_param (network_context->hwnd, app_hash, PR_SETITEM_REDRAW, TRUE); // redraw listview item

		is_refresh = TRUE;
	}

	// traffic counters change on every pass
	if (is_refresh)
	{
		_app_listview_updateby_id (network_context->hwnd, IDC_NETWORK, PR_UPDATE_NORESIZE);
	}
	else
	{
		_r_listview_redraw (network_context->hwnd, IDC_NETWORK);
		_app_listview_sort (network_context->hwnd, IDC_NETWORK, INT_ERROR, FALSE);
	}

	_InterlockedExchange (&network_context->is_update_pending, FALSE);
}

VOID _app_network_removeitem (
	_In_ ULONG network_hash
)
{
	PITEM_NETWORK_CONTEXT network_context;

	network_context = _app_network_getcontext ();

	if (!network_context)
		return;

	_r_queuedlock_acquireexclusive (&network_context->lock_network);
	_r_obj_removehashtableitem (network_context->network_ptr, network_hash);
	_r_queuedlock_releaseexclusive (&network_context->lock_network);
}

VOID NTAPI _app_network_threadproc (
	_In_ PVOID arglist
)
{
	PITEM_NETWORK_CONTEXT network_context;
	BOOLEAN was_enabled = FALSE, is_enabled, is_snapshot_ready = FALSE;
	NTSTATUS status;

	network_context = (PITEM_NETWORK_CONTEXT)arglist;

	do
	{
		is_enabled = _r_config_getboolean (L"IsNetworkMonitorEnabled", TRUE, NULL);

		if (!is_snapshot_ready && (is_enabled || was_enabled) && !_InterlockedCompareExchange (&network_context->is_update_pending, TRUE, FALSE))
		{
			if (is_enabled)
			{
				if (!was_enabled && network_context->is_udp_requested)
				{
					network_context->udp_stats = udp_stats_create ();
					status = udp_stats_start (network_context->udp_stats);

					if (status != STATUS_SUCCESS && status != STATUS_ALREADY_INITIALIZED)
						_r_log (LOG_LEVEL_WARNING, NULL, L"udp_stats_start", NULL, status);
				}

				_app_network_generatetable (network_context);
			}
			else
			{
				udp_stats_destroy (network_context->udp_stats);
				network_context->udp_stats = NULL;

				_r_obj_clearhashtable (network_context->checker_ptr);
				network_context->tcp4_complete = TRUE;
				network_context->tcp6_complete = TRUE;
				network_context->udp4_complete = TRUE;
				network_context->udp6_complete = TRUE;
			}

			was_enabled = is_enabled;
			is_snapshot_ready = TRUE;
		}

		if (is_snapshot_ready && PostMessageW (network_context->hwnd, WM_NETWORK_UPDATE, 0, 0))
			is_snapshot_ready = FALSE;
	}
	while (_r_sys_waitforsingleobject (network_context->hstop_event, 2000) == STATUS_TIMEOUT);

	udp_stats_destroy (network_context->udp_stats);
	network_context->udp_stats = NULL;
}
