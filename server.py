import json
import time
import struct
import ctypes
import ctypes.wintypes
from datetime import datetime
try:
    from mcp.server.fastmcp import FastMCP as MCPServer
except (ImportError, ModuleNotFoundError):
    from mcp.server.mcpserver import MCPServer
import psutil
import win32api
import win32con
import win32process
import win32security
import win32service
import win32serviceutil
import win32ts
import pywintypes

mcp = MCPServer("process-hacker")

ntdll = ctypes.windll.ntdll
kernel32 = ctypes.windll.kernel32
advapi32 = ctypes.windll.advapi32

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_VM_OPERATION = 0x0008
THREAD_QUERY_INFORMATION = 0x0040
THREAD_SUSPEND_RESUME = 0x0002
THREAD_TERMINATE = 0x0001
THREAD_GET_CONTEXT = 0x0008
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_FREE = 0x10000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000
SE_PRIVILEGE_ENABLED = 0x00000002
TOKEN_QUERY = 0x0008

PROTECTION_FLAGS = {
    0x01: "PAGE_NOACCESS", 0x02: "PAGE_READONLY", 0x04: "PAGE_READWRITE",
    0x08: "PAGE_WRITECOPY", 0x10: "PAGE_EXECUTE", 0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE", 0x80: "PAGE_EXECUTE_WRITECOPY",
    0x100: "PAGE_GUARD", 0x200: "PAGE_NOCACHE", 0x400: "PAGE_WRITECOMBINE",
}

STATE_FLAGS = {MEM_COMMIT: "MEM_COMMIT", MEM_RESERVE: "MEM_RESERVE", MEM_FREE: "MEM_FREE"}
TYPE_FLAGS = {MEM_IMAGE: "MEM_IMAGE", MEM_MAPPED: "MEM_MAPPED", MEM_PRIVATE: "MEM_PRIVATE"}


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", ctypes.wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", ctypes.wintypes.DWORD),
        ("Protect", ctypes.wintypes.DWORD),
        ("Type", ctypes.wintypes.DWORD),
    ]


class SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX(ctypes.Structure):
    _fields_ = [
        ("Object", ctypes.c_void_p),
        ("UniqueProcessId", ctypes.c_void_p),
        ("HandleValue", ctypes.c_void_p),
        ("GrantedAccess", ctypes.c_ulong),
        ("CreatorBackTraceIndex", ctypes.c_ushort),
        ("ObjectTypeIndex", ctypes.c_ushort),
        ("HandleAttributes", ctypes.c_ulong),
        ("Reserved", ctypes.c_ulong),
    ]


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.wintypes.DWORD),
        ("cntUsage", ctypes.wintypes.DWORD),
        ("th32ThreadID", ctypes.wintypes.DWORD),
        ("th32OwnerProcessID", ctypes.wintypes.DWORD),
        ("tpBasePri", ctypes.c_long),
        ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", ctypes.wintypes.DWORD),
    ]


class MODULEENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", ctypes.wintypes.DWORD),
        ("th32ModuleID", ctypes.wintypes.DWORD),
        ("th32ProcessID", ctypes.wintypes.DWORD),
        ("GlblcntUsage", ctypes.wintypes.DWORD),
        ("ProccntUsage", ctypes.wintypes.DWORD),
        ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)),
        ("modBaseSize", ctypes.wintypes.DWORD),
        ("hModule", ctypes.wintypes.HMODULE),
        ("szModule", ctypes.c_char * 256),
        ("szExePath", ctypes.c_char * 260),
    ]


TH32CS_SNAPTHREAD = 0x00000004
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010


def _json_error(msg):
    return json.dumps({"error": msg})


def _proc_info(proc, detailed=False):
    try:
        info = proc.as_dict(attrs=[
            "pid", "name", "status", "cpu_percent",
            "memory_info", "username", "create_time",
        ])
        result = {
            "pid": info["pid"],
            "name": info["name"],
            "status": info["status"],
            "cpu_percent": info["cpu_percent"],
            "memory_mb": round(info["memory_info"].rss / 1048576, 2) if info["memory_info"] else 0,
            "username": info["username"],
            "started": datetime.fromtimestamp(info["create_time"]).isoformat() if info["create_time"] else None,
        }
        if detailed:
            extra = proc.as_dict(attrs=[
                "exe", "cmdline", "ppid", "num_threads",
                "open_files", "connections", "environ",
            ])
            result["exe"] = extra.get("exe")
            result["cmdline"] = extra.get("cmdline")
            result["ppid"] = extra.get("ppid")
            result["num_threads"] = extra.get("num_threads")
            result["open_files"] = [f.path for f in (extra.get("open_files") or [])]
            result["connections"] = [
                {"local": f"{c.laddr.ip}:{c.laddr.port}", "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None, "status": c.status}
                for c in (extra.get("connections") or [])
            ]
        return result
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None


# ============================================================
# EXISTING TOOLS (process management)
# ============================================================

@mcp.tool()
def list_processes(sort_by: str = "memory", limit: int = 50, filter_name: str = "") -> str:
    """List running processes. sort_by: memory|cpu|name|pid. filter_name: substring match on process name."""
    psutil.cpu_percent(percpu=False)
    time.sleep(0.1)
    procs = []
    for proc in psutil.process_iter():
        info = _proc_info(proc)
        if info is None:
            continue
        if filter_name and filter_name.lower() not in (info["name"] or "").lower():
            continue
        procs.append(info)
    sort_keys = {
        "memory": lambda p: p["memory_mb"],
        "cpu": lambda p: p["cpu_percent"] or 0,
        "name": lambda p: (p["name"] or "").lower(),
        "pid": lambda p: p["pid"],
    }
    key = sort_keys.get(sort_by, sort_keys["memory"])
    procs.sort(key=key, reverse=sort_by in ("memory", "cpu"))
    return json.dumps(procs[:limit], indent=2)


@mcp.tool()
def get_process(pid: int) -> str:
    """Get detailed info about a process by PID, including exe path, command line, open files, and network connections."""
    try:
        proc = psutil.Process(pid)
        info = _proc_info(proc, detailed=True)
        if info is None:
            return _json_error(f"Cannot access process {pid}")
        return json.dumps(info, indent=2)
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")


@mcp.tool()
def search_processes(query: str) -> str:
    """Search processes by name, exe path, or command line substring."""
    query_lower = query.lower()
    results = []
    for proc in psutil.process_iter():
        try:
            attrs = proc.as_dict(attrs=["pid", "name", "exe", "cmdline"])
            name = (attrs["name"] or "").lower()
            exe = (attrs["exe"] or "").lower()
            cmdline = " ".join(attrs["cmdline"] or []).lower()
            if query_lower in name or query_lower in exe or query_lower in cmdline:
                info = _proc_info(proc)
                if info:
                    results.append(info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    return json.dumps(results, indent=2)


@mcp.tool()
def process_tree(pid: int = 0) -> str:
    """Show parent/child process tree. If pid=0, shows all top-level processes with their children."""
    def build_tree(parent_pid):
        children = []
        for proc in psutil.process_iter(["pid", "ppid", "name"]):
            try:
                if proc.info["ppid"] == parent_pid:
                    children.append({
                        "pid": proc.info["pid"],
                        "name": proc.info["name"],
                        "children": build_tree(proc.info["pid"]),
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return children

    if pid == 0:
        tree = build_tree(0)
    else:
        try:
            proc = psutil.Process(pid)
            tree = [{"pid": proc.pid, "name": proc.name(), "children": build_tree(pid)}]
        except psutil.NoSuchProcess:
            return _json_error(f"No process with PID {pid}")
    return json.dumps(tree, indent=2)


@mcp.tool()
def system_info() -> str:
    """Get system resource usage: CPU, memory, disk, network, and boot time."""
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("C:\\")
    net = psutil.net_io_counters()
    return json.dumps({
        "cpu_percent": psutil.cpu_percent(interval=0.5),
        "cpu_count": psutil.cpu_count(),
        "cpu_freq_mhz": round(psutil.cpu_freq().current, 0) if psutil.cpu_freq() else None,
        "memory": {"total_gb": round(mem.total / 1073741824, 2), "used_gb": round(mem.used / 1073741824, 2), "percent": mem.percent},
        "disk": {"total_gb": round(disk.total / 1073741824, 2), "used_gb": round(disk.used / 1073741824, 2), "percent": disk.percent},
        "network": {"bytes_sent_mb": round(net.bytes_sent / 1048576, 2), "bytes_recv_mb": round(net.bytes_recv / 1048576, 2)},
        "boot_time": datetime.fromtimestamp(psutil.boot_time()).isoformat(),
    }, indent=2)


@mcp.tool()
def network_connections(pid: int = 0, kind: str = "inet") -> str:
    """List network connections. pid=0 for all. kind: inet|inet4|inet6|tcp|udp|all."""
    try:
        if pid:
            conns = psutil.Process(pid).net_connections(kind=kind)
        else:
            conns = psutil.net_connections(kind=kind)
    except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
        return _json_error(str(e))
    results = []
    for c in conns:
        results.append({
            "pid": c.pid if hasattr(c, "pid") else pid,
            "local": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None,
            "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None,
            "status": c.status,
            "type": "tcp" if c.type == 1 else "udp",
        })
    return json.dumps(results[:200], indent=2)


@mcp.tool()
def kill_process(pid: int, force: bool = False) -> str:
    """Kill a process by PID. force=True terminates immediately, otherwise tries graceful shutdown first."""
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        if force:
            proc.kill()
            return json.dumps({"status": "killed", "pid": pid, "name": name})
        proc.terminate()
        try:
            proc.wait(timeout=5)
            return json.dumps({"status": "terminated", "pid": pid, "name": name})
        except psutil.TimeoutExpired:
            proc.kill()
            return json.dumps({"status": "killed_after_timeout", "pid": pid, "name": name})
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid} — run as admin")


@mcp.tool()
def suspend_process(pid: int) -> str:
    """Suspend (pause) a process."""
    try:
        proc = psutil.Process(pid)
        proc.suspend()
        return json.dumps({"status": "suspended", "pid": pid, "name": proc.name()})
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid}")


@mcp.tool()
def resume_process(pid: int) -> str:
    """Resume a suspended process."""
    try:
        proc = psutil.Process(pid)
        proc.resume()
        return json.dumps({"status": "resumed", "pid": pid, "name": proc.name()})
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid}")


@mcp.tool()
def set_priority(pid: int, priority: str) -> str:
    """Set process priority. priority: idle|below_normal|normal|above_normal|high|realtime."""
    priority_map = {
        "idle": psutil.IDLE_PRIORITY_CLASS, "below_normal": psutil.BELOW_NORMAL_PRIORITY_CLASS,
        "normal": psutil.NORMAL_PRIORITY_CLASS, "above_normal": psutil.ABOVE_NORMAL_PRIORITY_CLASS,
        "high": psutil.HIGH_PRIORITY_CLASS, "realtime": psutil.REALTIME_PRIORITY_CLASS,
    }
    if priority not in priority_map:
        return _json_error(f"Invalid priority. Use: {', '.join(priority_map.keys())}")
    try:
        proc = psutil.Process(pid)
        proc.nice(priority_map[priority])
        return json.dumps({"status": "priority_set", "pid": pid, "name": proc.name(), "priority": priority})
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid}")


# ============================================================
# KERNEL / DRIVER TOOLS
# ============================================================

@mcp.tool()
def list_kernel_modules() -> str:
    """List loaded kernel drivers/modules with name, path, and status."""
    import subprocess
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "Get-WmiObject Win32_SystemDriver | Select-Object Name, DisplayName, PathName, State, StartMode, ServiceType | ConvertTo-Json -Depth 3"],
        capture_output=True, text=True, timeout=30
    )
    if result.returncode != 0:
        return _json_error(f"Failed to query drivers: {result.stderr.strip()}")
    return result.stdout


@mcp.tool()
def unload_driver(driver_name: str) -> str:
    """Stop/unload a kernel driver by service name. Requires admin privileges."""
    try:
        win32serviceutil.StopService(driver_name)
        return json.dumps({"status": "stopped", "driver": driver_name})
    except pywintypes.error as e:
        return _json_error(f"Failed to unload driver '{driver_name}': {e.strerror}")


@mcp.tool()
def read_kernel_memory(address: str, size: int = 64) -> str:
    """Read kernel memory at a hex address (e.g. '0xFFFFF80000000000'). Requires admin + debug privileges. Returns hex dump. Max 4096 bytes."""
    return _json_error(
        "Direct kernel memory reading requires a kernel driver (like KProcessHacker.sys). "
        "This is not safely possible from user mode. Use WinDbg or load the PH2 kernel driver for this feature."
    )


@mcp.tool()
def list_handles(pid: int, type_filter: str = "") -> str:
    """Enumerate handles (file, registry, mutex, etc.) for a process via NtQuerySystemInformation. type_filter: optional type name like 'File', 'Key', 'Mutant', 'Section', 'Event'. Requires admin."""
    STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
    SystemHandleInformation = 16

    class SYSTEM_HANDLE_TABLE_ENTRY(ctypes.Structure):
        _fields_ = [
            ("OwnerPid", ctypes.c_ushort),
            ("CreatorBackTraceIndex", ctypes.c_ushort),
            ("ObjectType", ctypes.c_ubyte),
            ("HandleAttributes", ctypes.c_ubyte),
            ("HandleValue", ctypes.c_ushort),
            ("Object", ctypes.c_void_p),
            ("GrantedAccess", ctypes.c_ulong),
        ]

    # Query all system handles
    buf_size = 0x100000
    while buf_size <= 0x4000000:
        buf = ctypes.create_string_buffer(buf_size)
        ret_len = ctypes.c_ulong(0)
        status = ntdll.NtQuerySystemInformation(SystemHandleInformation, buf, buf_size, ctypes.byref(ret_len))
        if status == STATUS_INFO_LENGTH_MISMATCH:
            buf_size *= 2
            continue
        if status < 0:
            return _json_error(f"NtQuerySystemInformation failed: 0x{status & 0xFFFFFFFF:08X}")
        break
    else:
        return _json_error("Buffer too large for handle enumeration")

    count = ctypes.c_ulong.from_buffer_copy(buf, 0).value
    entry_offset = ctypes.sizeof(ctypes.c_ulong)
    entry_size = ctypes.sizeof(SYSTEM_HANDLE_TABLE_ENTRY)

    # Known object type indices (vary by Windows version but these are common)
    type_names = {
        2: "Type", 3: "Directory", 4: "SymbolicLink", 5: "Token", 6: "Job",
        7: "Process", 8: "Thread", 9: "Partition", 11: "Event", 12: "Mutant",
        13: "Callback", 14: "Semaphore", 15: "Timer", 16: "IRTimer",
        17: "Profile", 18: "KeyedEvent", 19: "WindowStation", 20: "Desktop",
        23: "TpWorkerFactory", 25: "IoCompletion", 28: "WaitCompletionPacket",
        30: "File", 31: "TmTm", 32: "TmTx", 33: "TmRm", 34: "TmEn",
        35: "Section", 36: "Session", 37: "Key", 39: "ALPC Port",
        41: "EtwRegistration", 42: "EtwConsumer", 44: "DxgkSharedResource",
        45: "DxgkSharedSyncObject",
    }

    handles = []
    for i in range(min(count, 500000)):
        offset = entry_offset + i * entry_size
        if offset + entry_size > len(buf):
            break
        entry = SYSTEM_HANDLE_TABLE_ENTRY.from_buffer_copy(buf, offset)
        if entry.OwnerPid != pid:
            continue
        type_name = type_names.get(entry.ObjectType, f"Type_{entry.ObjectType}")
        if type_filter and type_filter.lower() not in type_name.lower():
            continue
        handles.append({
            "handle": f"0x{entry.HandleValue:04X}",
            "type": type_name,
            "type_index": entry.ObjectType,
            "object": f"0x{entry.Object or 0:016X}",
            "access": f"0x{entry.GrantedAccess:08X}",
        })
        if len(handles) >= 500:
            break

    return json.dumps({"pid": pid, "handle_count": len(handles), "handles": handles}, indent=2)


@mcp.tool()
def object_manager_browse(path: str = "\\") -> str:
    """Browse the Windows Object Manager namespace (like \\Device, \\BaseNamedObjects, \\Sessions). Uses NtOpenDirectoryObject. Requires admin."""
    DIRECTORY_QUERY = 0x0001
    STATUS_MORE_ENTRIES = 0x00000105
    STATUS_NO_MORE_ENTRIES = 0x8000001A

    class UNICODE_STRING(ctypes.Structure):
        _fields_ = [("Length", ctypes.c_ushort), ("MaximumLength", ctypes.c_ushort), ("Buffer", ctypes.c_wchar_p)]

    class OBJECT_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_ulong), ("RootDirectory", ctypes.c_void_p),
            ("ObjectName", ctypes.POINTER(UNICODE_STRING)), ("Attributes", ctypes.c_ulong),
            ("SecurityDescriptor", ctypes.c_void_p), ("SecurityQualityOfService", ctypes.c_void_p),
        ]

    class OBJECT_DIRECTORY_INFORMATION(ctypes.Structure):
        _fields_ = [("Name", UNICODE_STRING), ("TypeName", UNICODE_STRING)]

    obj_name = UNICODE_STRING()
    obj_name.Buffer = path
    obj_name.Length = len(path) * 2
    obj_name.MaximumLength = (len(path) + 1) * 2

    oa = OBJECT_ATTRIBUTES()
    oa.Length = ctypes.sizeof(oa)
    oa.RootDirectory = None
    oa.ObjectName = ctypes.pointer(obj_name)
    oa.Attributes = 0x40  # OBJ_CASE_INSENSITIVE

    handle = ctypes.c_void_p()
    status = ntdll.NtOpenDirectoryObject(ctypes.byref(handle), DIRECTORY_QUERY, ctypes.byref(oa))
    if status < 0:
        return _json_error(f"Cannot open directory '{path}': NTSTATUS 0x{status & 0xFFFFFFFF:08X}. Run as admin.")

    entries = []
    buf = ctypes.create_string_buffer(8192)
    context = ctypes.c_ulong(0)
    ret_len = ctypes.c_ulong(0)

    while True:
        status = ntdll.NtQueryDirectoryObject(
            handle, buf, 8192, False, context.value == 0, ctypes.byref(context), ctypes.byref(ret_len)
        )
        if status < 0 and status != STATUS_MORE_ENTRIES:
            break

        offset = 0
        while offset < ret_len.value:
            info = OBJECT_DIRECTORY_INFORMATION.from_buffer_copy(buf, offset)
            if not info.Name.Buffer:
                break
            entries.append({"name": info.Name.Buffer, "type": info.TypeName.Buffer if info.TypeName.Buffer else "Unknown"})
            offset += ctypes.sizeof(OBJECT_DIRECTORY_INFORMATION)
            if offset >= ret_len.value or not info.Name.Length:
                break

        if status != STATUS_MORE_ENTRIES:
            break
        if len(entries) >= 500:
            break

    ntdll.NtClose(handle)
    return json.dumps({"path": path, "entry_count": len(entries), "entries": entries}, indent=2)


# ============================================================
# THREAD TOOLS
# ============================================================

@mcp.tool()
def list_threads(pid: int) -> str:
    """List all threads of a process with their ID, CPU time, state, and priority."""
    try:
        proc = psutil.Process(pid)
        threads = proc.threads()
        results = []
        for t in threads:
            results.append({
                "thread_id": t.id,
                "user_time_sec": round(t.user_time, 3),
                "system_time_sec": round(t.system_time, 3),
                "total_time_sec": round(t.user_time + t.system_time, 3),
            })
        results.sort(key=lambda x: x["total_time_sec"], reverse=True)
        return json.dumps({"pid": pid, "name": proc.name(), "thread_count": len(results), "threads": results}, indent=2)
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid}")


@mcp.tool()
def suspend_thread(thread_id: int) -> str:
    """Suspend a specific thread by its thread ID."""
    handle = kernel32.OpenThread(THREAD_SUSPEND_RESUME, False, thread_id)
    if not handle:
        return _json_error(f"Cannot open thread {thread_id} — access denied or invalid ID")
    result = kernel32.SuspendThread(handle)
    kernel32.CloseHandle(handle)
    if result == 0xFFFFFFFF:
        return _json_error(f"Failed to suspend thread {thread_id}")
    return json.dumps({"status": "suspended", "thread_id": thread_id, "previous_suspend_count": result})


@mcp.tool()
def resume_thread(thread_id: int) -> str:
    """Resume a specific suspended thread by its thread ID."""
    handle = kernel32.OpenThread(THREAD_SUSPEND_RESUME, False, thread_id)
    if not handle:
        return _json_error(f"Cannot open thread {thread_id} — access denied or invalid ID")
    result = kernel32.ResumeThread(handle)
    kernel32.CloseHandle(handle)
    if result == 0xFFFFFFFF:
        return _json_error(f"Failed to resume thread {thread_id}")
    return json.dumps({"status": "resumed", "thread_id": thread_id, "previous_suspend_count": result})


@mcp.tool()
def kill_thread(thread_id: int, exit_code: int = 1) -> str:
    """Terminate a specific thread. WARNING: This can crash the target process."""
    handle = kernel32.OpenThread(THREAD_TERMINATE, False, thread_id)
    if not handle:
        return _json_error(f"Cannot open thread {thread_id} — access denied or invalid ID")
    result = kernel32.TerminateThread(handle, exit_code)
    kernel32.CloseHandle(handle)
    if not result:
        return _json_error(f"Failed to terminate thread {thread_id}")
    return json.dumps({"status": "terminated", "thread_id": thread_id, "exit_code": exit_code})


@mcp.tool()
def thread_stack_trace(pid: int, thread_id: int) -> str:
    """Get stack trace for a thread using GetThreadContext + RIP/RSP capture, plus thread metadata. Requires debug privileges and admin."""
    import subprocess

    # Get thread metadata via .NET
    meta_result = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"try {{ "
         f"$proc = Get-Process -Id {pid} -ErrorAction Stop; "
         f"$t = $proc.Threads | Where-Object {{ $_.Id -eq {thread_id} }} | Select-Object -First 1; "
         f"if ($t) {{ "
         f"  ConvertTo-Json @{{ "
         f"    state=$t.ThreadState.ToString(); "
         f"    wait_reason=$(if($t.ThreadState -eq 'Wait'){{$t.WaitReason.ToString()}}else{{'N/A'}}); "
         f"    start_address='0x'+$t.StartAddress.ToString('X'); "
         f"    priority=$t.PriorityLevel.ToString(); "
         f"    base_priority=$t.BasePriority; "
         f"    user_time=$t.UserProcessorTime.ToString(); "
         f"    kernel_time=$t.PrivilegedProcessorTime.ToString() "
         f"  }} -Depth 3 "
         f"}} else {{ ConvertTo-Json @{{error='Thread not found'}} }} "
         f"}} catch {{ ConvertTo-Json @{{error=$_.Exception.Message}} }}"],
        capture_output=True, text=True, timeout=15
    )

    meta = {}
    if meta_result.stdout.strip():
        try:
            meta = json.loads(meta_result.stdout)
        except json.JSONDecodeError:
            pass

    # Get register context via GetThreadContext
    CONTEXT_AMD64 = 0x00100000
    CONTEXT_CONTROL = CONTEXT_AMD64 | 0x0001
    CONTEXT_INTEGER = CONTEXT_AMD64 | 0x0002
    CONTEXT_FULL = CONTEXT_CONTROL | CONTEXT_INTEGER

    th = kernel32.OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, False, thread_id)
    registers = {}
    if th:
        kernel32.SuspendThread(th)
        # CONTEXT structure for AMD64 is large (~1232 bytes); we only need key registers
        ctx_buf = ctypes.create_string_buffer(1232)
        # Set ContextFlags at offset 48 for AMD64
        struct.pack_into("<I", ctx_buf, 48, CONTEXT_FULL)
        ok = kernel32.GetThreadContext(th, ctx_buf)
        if ok:
            rip = struct.unpack_from("<Q", ctx_buf, 248)[0]  # Rip offset in AMD64 CONTEXT
            rsp = struct.unpack_from("<Q", ctx_buf, 152)[0]  # Rsp
            rbp = struct.unpack_from("<Q", ctx_buf, 160)[0]  # Rbp
            rax = struct.unpack_from("<Q", ctx_buf, 120)[0]
            rbx = struct.unpack_from("<Q", ctx_buf, 128)[0]
            rcx = struct.unpack_from("<Q", ctx_buf, 136)[0]
            rdx = struct.unpack_from("<Q", ctx_buf, 144)[0]
            registers = {
                "rip": f"0x{rip:016X}", "rsp": f"0x{rsp:016X}", "rbp": f"0x{rbp:016X}",
                "rax": f"0x{rax:016X}", "rbx": f"0x{rbx:016X}",
                "rcx": f"0x{rcx:016X}", "rdx": f"0x{rdx:016X}",
            }

            # Walk the stack using frame pointers (simple RBP chain walk)
            proc_handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
            frames = [{"frame": 0, "return_address": f"0x{rip:016X}"}]
            if proc_handle:
                current_rbp = rbp
                for i in range(1, 32):
                    if current_rbp == 0 or current_rbp % 8 != 0:
                        break
                    buf = ctypes.create_string_buffer(16)
                    bytes_read = ctypes.c_size_t(0)
                    ok2 = kernel32.ReadProcessMemory(proc_handle, ctypes.c_void_p(current_rbp), buf, 16, ctypes.byref(bytes_read))
                    if not ok2 or bytes_read.value < 16:
                        break
                    next_rbp = struct.unpack_from("<Q", buf, 0)[0]
                    ret_addr = struct.unpack_from("<Q", buf, 8)[0]
                    if ret_addr == 0:
                        break
                    frames.append({"frame": i, "return_address": f"0x{ret_addr:016X}"})
                    current_rbp = next_rbp
                kernel32.CloseHandle(proc_handle)
        kernel32.ResumeThread(th)
        kernel32.CloseHandle(th)
    else:
        frames = []

    result = {"pid": pid, "thread_id": thread_id}
    result.update(meta)
    if registers:
        result["registers"] = registers
    if frames:
        result["stack_frames"] = frames
    elif not registers:
        result["note"] = "Could not capture thread context — run as admin with debug privileges"
    return json.dumps(result, indent=2)


@mcp.tool()
def thread_cpu_usage(pid: int, interval: float = 1.0) -> str:
    """Measure per-thread CPU usage over an interval (seconds). Shows which threads consume the most CPU."""
    try:
        proc = psutil.Process(pid)
        threads1 = {t.id: (t.user_time, t.system_time) for t in proc.threads()}
        time.sleep(min(interval, 5.0))
        threads2 = {t.id: (t.user_time, t.system_time) for t in proc.threads()}

        results = []
        for tid, (u2, s2) in threads2.items():
            u1, s1 = threads1.get(tid, (u2, s2))
            user_delta = u2 - u1
            sys_delta = s2 - s1
            total = user_delta + sys_delta
            if total > 0:
                results.append({
                    "thread_id": tid,
                    "user_time_delta": round(user_delta, 4),
                    "system_time_delta": round(sys_delta, 4),
                    "cpu_time_total": round(total, 4),
                })
        results.sort(key=lambda x: x["cpu_time_total"], reverse=True)
        return json.dumps({"pid": pid, "interval_sec": interval, "active_threads": results[:50]}, indent=2)
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid}")


# ============================================================
# MEMORY TOOLS
# ============================================================

@mcp.tool()
def memory_map(pid: int, limit: int = 100) -> str:
    """List virtual memory regions of a process: base address, size, protection, state, type."""
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid} — access denied or invalid PID")

    regions = []
    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    mbi_size = ctypes.sizeof(mbi)

    while len(regions) < limit:
        result = ctypes.windll.kernel32.VirtualQueryEx(
            handle, ctypes.c_void_p(address), ctypes.byref(mbi), mbi_size
        )
        if result == 0:
            break
        regions.append({
            "base_address": f"0x{mbi.BaseAddress or 0:016X}",
            "size_bytes": mbi.RegionSize,
            "size_kb": round(mbi.RegionSize / 1024, 1),
            "state": STATE_FLAGS.get(mbi.State, f"0x{mbi.State:X}"),
            "protect": PROTECTION_FLAGS.get(mbi.Protect & 0xFF, f"0x{mbi.Protect:X}"),
            "type": TYPE_FLAGS.get(mbi.Type, f"0x{mbi.Type:X}" if mbi.Type else "NONE"),
        })
        address = (mbi.BaseAddress or 0) + mbi.RegionSize
        if address <= (mbi.BaseAddress or 0):
            break

    kernel32.CloseHandle(handle)
    return json.dumps({"pid": pid, "region_count": len(regions), "regions": regions}, indent=2)


@mcp.tool()
def read_process_memory(pid: int, address: str, size: int = 256) -> str:
    """Read memory from a process at a hex address (e.g. '0x7FF600000000'). Returns hex dump + ASCII. Max 4096 bytes."""
    size = min(size, 4096)
    try:
        addr = int(address, 16)
    except ValueError:
        return _json_error("Address must be hex, e.g. '0x7FF600000000'")

    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid} — access denied")

    buf = ctypes.create_string_buffer(size)
    bytes_read = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(bytes_read))
    kernel32.CloseHandle(handle)

    if not ok:
        return _json_error(f"Failed to read memory at {address}")

    data = buf.raw[:bytes_read.value]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"0x{addr+i:016X}  {hex_part:<48}  {ascii_part}")

    return json.dumps({"pid": pid, "address": address, "bytes_read": bytes_read.value, "hex_dump": lines}, indent=2)


@mcp.tool()
def write_process_memory(pid: int, address: str, hex_data: str) -> str:
    """Write bytes to a process's memory. address: hex (e.g. '0x7FF600000000'). hex_data: hex bytes (e.g. '90 90 90' for NOPs). DANGEROUS — can crash processes."""
    try:
        addr = int(address, 16)
    except ValueError:
        return _json_error("Address must be hex")

    try:
        data = bytes.fromhex(hex_data.replace(" ", ""))
    except ValueError:
        return _json_error("hex_data must be valid hex bytes, e.g. '90 90 90'")

    if len(data) > 4096:
        return _json_error("Max write size is 4096 bytes")

    handle = kernel32.OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid} — access denied")

    bytes_written = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(handle, ctypes.c_void_p(addr), data, len(data), ctypes.byref(bytes_written))
    kernel32.CloseHandle(handle)

    if not ok:
        return _json_error(f"Failed to write memory at {address}")

    return json.dumps({"status": "written", "pid": pid, "address": address, "bytes_written": bytes_written.value})


@mcp.tool()
def memory_protection(pid: int, address: str) -> str:
    """Get memory protection flags for a specific address in a process."""
    try:
        addr = int(address, 16)
    except ValueError:
        return _json_error("Address must be hex")

    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")

    mbi = MEMORY_BASIC_INFORMATION()
    result = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
    kernel32.CloseHandle(handle)

    if result == 0:
        return _json_error(f"Failed to query memory at {address}")

    return json.dumps({
        "address": address,
        "base_address": f"0x{mbi.BaseAddress or 0:016X}",
        "allocation_base": f"0x{mbi.AllocationBase or 0:016X}",
        "region_size": mbi.RegionSize,
        "state": STATE_FLAGS.get(mbi.State, f"0x{mbi.State:X}"),
        "current_protect": PROTECTION_FLAGS.get(mbi.Protect & 0xFF, f"0x{mbi.Protect:X}"),
        "allocation_protect": PROTECTION_FLAGS.get(mbi.AllocationProtect & 0xFF, f"0x{mbi.AllocationProtect:X}"),
        "type": TYPE_FLAGS.get(mbi.Type, f"0x{mbi.Type:X}" if mbi.Type else "NONE"),
        "guard": bool(mbi.Protect & 0x100),
        "nocache": bool(mbi.Protect & 0x200),
    }, indent=2)


@mcp.tool()
def heap_info(pid: int) -> str:
    """Enumerate heaps for a process using Toolhelp32 snapshot — lists heap IDs and their memory blocks."""
    TH32CS_SNAPHEAPLIST = 0x00000001

    class HEAPLIST32(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_size_t),
            ("th32ProcessID", ctypes.wintypes.DWORD),
            ("th32HeapID", ctypes.c_size_t),
            ("dwFlags", ctypes.wintypes.DWORD),
        ]

    class HEAPENTRY32(ctypes.Structure):
        _fields_ = [
            ("dwSize", ctypes.c_size_t),
            ("hHandle", ctypes.c_void_p),
            ("dwAddress", ctypes.c_size_t),
            ("dwBlockSize", ctypes.c_size_t),
            ("dwFlags", ctypes.wintypes.DWORD),
            ("dwLockCount", ctypes.wintypes.DWORD),
            ("dwResvd", ctypes.wintypes.DWORD),
            ("th32ProcessID", ctypes.wintypes.DWORD),
            ("th32HeapID", ctypes.c_size_t),
        ]

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, pid)
    if snapshot == -1 or snapshot == 0xFFFFFFFF:
        # Fallback to basic memory stats
        try:
            proc = psutil.Process(pid)
            mem = proc.memory_info()
            return json.dumps({
                "pid": pid, "name": proc.name(),
                "note": "Heap32 snapshot failed (access denied or 64-bit process). Showing memory stats instead.",
                "rss_mb": round(mem.rss / 1048576, 2),
                "vms_mb": round(mem.vms / 1048576, 2),
                "private_mb": round(mem.private / 1048576, 2) if hasattr(mem, "private") else None,
                "num_page_faults": mem.num_page_faults if hasattr(mem, "num_page_faults") else None,
            }, indent=2)
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            return _json_error(str(e))

    heaps = []
    hl = HEAPLIST32()
    hl.dwSize = ctypes.sizeof(hl)

    if kernel32.Heap32ListFirst(snapshot, ctypes.byref(hl)):
        while True:
            heap_entry = {
                "heap_id": f"0x{hl.th32HeapID:X}",
                "flags": hl.dwFlags,
                "is_default": bool(hl.dwFlags & 1),
                "blocks": [],
            }
            # Walk blocks in this heap (first few)
            he = HEAPENTRY32()
            he.dwSize = ctypes.sizeof(he)
            block_count = 0
            total_size = 0
            if kernel32.Heap32First(ctypes.byref(he), hl.th32ProcessID, hl.th32HeapID):
                while block_count < 20:
                    total_size += he.dwBlockSize
                    if block_count < 5:
                        heap_entry["blocks"].append({
                            "address": f"0x{he.dwAddress:016X}",
                            "size": he.dwBlockSize,
                        })
                    block_count += 1
                    he.dwSize = ctypes.sizeof(he)
                    if not kernel32.Heap32Next(ctypes.byref(he)):
                        break
            heap_entry["block_count_sampled"] = block_count
            heap_entry["total_size_sampled_kb"] = round(total_size / 1024, 1)
            heaps.append(heap_entry)

            hl.dwSize = ctypes.sizeof(hl)
            if not kernel32.Heap32ListNext(snapshot, ctypes.byref(hl)):
                break

    kernel32.CloseHandle(snapshot)
    return json.dumps({"pid": pid, "heap_count": len(heaps), "heaps": heaps}, indent=2)


# ============================================================
# SERVICES TOOLS
# ============================================================

@mcp.tool()
def list_services(state_filter: str = "all") -> str:
    """List Windows services. state_filter: all|running|stopped."""
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE)
        type_filter = win32service.SERVICE_WIN32
        if state_filter == "running":
            state = win32service.SERVICE_ACTIVE
        elif state_filter == "stopped":
            state = win32service.SERVICE_INACTIVE
        else:
            state = win32service.SERVICE_STATE_ALL

        services = win32service.EnumServicesStatusEx(scm, win32service.SERVICE_WIN32, state, None)
        win32service.CloseServiceHandle(scm)

        results = []
        for svc in services:
            results.append({
                "name": svc["ServiceName"],
                "display_name": svc["DisplayName"],
                "status": {1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running",
                           5: "continue_pending", 6: "pause_pending", 7: "paused"}.get(svc["CurrentState"], str(svc["CurrentState"])),
                "pid": svc.get("ProcessId", 0),
                "service_type": svc.get("ServiceType", 0),
            })
        results.sort(key=lambda x: x["name"].lower())
        return json.dumps(results, indent=2)
    except pywintypes.error as e:
        return _json_error(f"Failed to enumerate services: {e.strerror}")


@mcp.tool()
def get_service(service_name: str) -> str:
    """Get detailed info about a Windows service: config, dependencies, status, description."""
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        svc_handle = win32service.OpenService(scm, service_name,
                                               win32service.SERVICE_QUERY_STATUS | win32service.SERVICE_QUERY_CONFIG)
        status = win32service.QueryServiceStatusEx(svc_handle)
        config = win32service.QueryServiceConfig(svc_handle)
        win32service.CloseServiceHandle(svc_handle)
        win32service.CloseServiceHandle(scm)

        state_map = {1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running",
                     5: "continue_pending", 6: "pause_pending", 7: "paused"}
        start_map = {0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled"}

        return json.dumps({
            "name": service_name,
            "display_name": config[1],
            "binary_path": config[3],
            "start_type": start_map.get(config[2], str(config[2])),
            "account": config[7],
            "status": state_map.get(status["CurrentState"], str(status["CurrentState"])),
            "pid": status.get("ProcessId", 0),
            "dependencies": config[6] if config[6] else [],
            "service_type": config[0],
        }, indent=2)
    except pywintypes.error as e:
        return _json_error(f"Failed to query service '{service_name}': {e.strerror}")


@mcp.tool()
def start_service(service_name: str) -> str:
    """Start a Windows service by name."""
    try:
        win32serviceutil.StartService(service_name)
        return json.dumps({"status": "started", "service": service_name})
    except pywintypes.error as e:
        return _json_error(f"Failed to start '{service_name}': {e.strerror}")


@mcp.tool()
def stop_service(service_name: str) -> str:
    """Stop a Windows service by name."""
    try:
        win32serviceutil.StopService(service_name)
        return json.dumps({"status": "stopped", "service": service_name})
    except pywintypes.error as e:
        return _json_error(f"Failed to stop '{service_name}': {e.strerror}")


@mcp.tool()
def restart_service(service_name: str) -> str:
    """Restart a Windows service (stop then start)."""
    try:
        win32serviceutil.RestartService(service_name)
        return json.dumps({"status": "restarted", "service": service_name})
    except pywintypes.error as e:
        return _json_error(f"Failed to restart '{service_name}': {e.strerror}")


@mcp.tool()
def create_service(service_name: str, display_name: str, binary_path: str, start_type: str = "manual") -> str:
    """Create a new Windows service. start_type: auto|manual|disabled."""
    start_map = {"auto": win32service.SERVICE_AUTO_START, "manual": win32service.SERVICE_DEMAND_START, "disabled": win32service.SERVICE_DISABLED}
    if start_type not in start_map:
        return _json_error(f"Invalid start_type. Use: {', '.join(start_map.keys())}")
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CREATE_SERVICE)
        svc = win32service.CreateService(
            scm, service_name, display_name,
            win32service.SERVICE_ALL_ACCESS, win32service.SERVICE_WIN32_OWN_PROCESS,
            start_map[start_type], win32service.SERVICE_ERROR_NORMAL,
            binary_path, None, 0, None, None, None
        )
        win32service.CloseServiceHandle(svc)
        win32service.CloseServiceHandle(scm)
        return json.dumps({"status": "created", "service": service_name, "binary": binary_path})
    except pywintypes.error as e:
        return _json_error(f"Failed to create service: {e.strerror}")


@mcp.tool()
def delete_service(service_name: str) -> str:
    """Delete a Windows service by name. The service must be stopped first."""
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        svc = win32service.OpenService(scm, service_name, win32service.SERVICE_ALL_ACCESS)
        win32service.DeleteService(svc)
        win32service.CloseServiceHandle(svc)
        win32service.CloseServiceHandle(scm)
        return json.dumps({"status": "deleted", "service": service_name})
    except pywintypes.error as e:
        return _json_error(f"Failed to delete service '{service_name}': {e.strerror}")


@mcp.tool()
def service_dependency_tree(service_name: str) -> str:
    """Show what a service depends on and what depends on it."""
    import subprocess
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"$svc = Get-Service '{service_name}' -ErrorAction Stop; "
         f"ConvertTo-Json @{{ "
         f"  name=$svc.Name; display_name=$svc.DisplayName; status=$svc.Status.ToString(); "
         f"  depends_on=@($svc.ServicesDependedOn | ForEach-Object {{ @{{name=$_.Name; display=$_.DisplayName; status=$_.Status.ToString()}} }}); "
         f"  depended_by=@($svc.DependentServices | ForEach-Object {{ @{{name=$_.Name; display=$_.DisplayName; status=$_.Status.ToString()}} }}) "
         f"}} -Depth 4"],
        capture_output=True, text=True, timeout=15
    )
    if result.stdout.strip():
        return result.stdout
    return _json_error(f"Failed to get dependencies for '{service_name}'")


# ============================================================
# DLL / MODULE TOOLS
# ============================================================

@mcp.tool()
def list_modules(pid: int) -> str:
    """List loaded DLLs/modules for a process with base address and size."""
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snapshot == -1:
        return _json_error(f"Cannot snapshot modules for PID {pid} — access denied or invalid PID")

    me = MODULEENTRY32()
    me.dwSize = ctypes.sizeof(me)
    modules = []

    if kernel32.Module32First(snapshot, ctypes.byref(me)):
        while True:
            modules.append({
                "name": me.szModule.decode("utf-8", errors="replace"),
                "path": me.szExePath.decode("utf-8", errors="replace"),
                "base_address": f"0x{ctypes.addressof(me.modBaseAddr.contents):016X}" if me.modBaseAddr else "0x0",
                "size_bytes": me.modBaseSize,
                "size_kb": round(me.modBaseSize / 1024, 1),
            })
            if not kernel32.Module32Next(snapshot, ctypes.byref(me)):
                break

    kernel32.CloseHandle(snapshot)
    return json.dumps({"pid": pid, "module_count": len(modules), "modules": modules}, indent=2)


# ============================================================
# ENVIRONMENT VARIABLES
# ============================================================

@mcp.tool()
def process_environment(pid: int) -> str:
    """Get environment variables of a process."""
    try:
        proc = psutil.Process(pid)
        env = proc.environ()
        return json.dumps({"pid": pid, "name": proc.name(), "environment": dict(sorted(env.items()))}, indent=2)
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid}")


# ============================================================
# TOKEN / PRIVILEGE INSPECTION
# ============================================================

@mcp.tool()
def process_token_info(pid: int) -> str:
    """Inspect security token: user, groups, privileges, integrity level for a process."""
    try:
        handle = win32api.OpenProcess(PROCESS_QUERY_INFORMATION, False, pid)
    except pywintypes.error as e:
        return _json_error(f"Cannot open process {pid}: {e.strerror}")

    try:
        token = win32security.OpenProcessToken(handle, TOKEN_QUERY)

        # User
        user_sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
        user_name, domain, _ = win32security.LookupAccountSid(None, user_sid)

        # Privileges
        privs = win32security.GetTokenInformation(token, win32security.TokenPrivileges)
        priv_list = []
        for priv_luid, priv_attr in privs:
            try:
                name = win32security.LookupPrivilegeName(None, priv_luid)
                enabled = bool(priv_attr & SE_PRIVILEGE_ENABLED)
                priv_list.append({"name": name, "enabled": enabled})
            except pywintypes.error:
                continue

        # Groups
        groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
        group_list = []
        for group_sid, attr in groups:
            try:
                gname, gdomain, _ = win32security.LookupAccountSid(None, group_sid)
                group_list.append({"name": f"{gdomain}\\{gname}", "attributes": attr})
            except pywintypes.error:
                group_list.append({"sid": str(group_sid), "attributes": attr})

        # Integrity level
        try:
            integrity_sid = win32security.GetTokenInformation(token, win32security.TokenIntegrityLevel)
            il_sid = integrity_sid[0]
            sub_auth_count = ctypes.windll.advapi32.GetSidSubAuthorityCount(int(il_sid))
            if sub_auth_count:
                count = ctypes.cast(sub_auth_count, ctypes.POINTER(ctypes.c_ubyte)).contents.value
                sub_auth = ctypes.windll.advapi32.GetSidSubAuthority(int(il_sid), count - 1)
                rid = ctypes.cast(sub_auth, ctypes.POINTER(ctypes.c_ulong)).contents.value
                il_map = {0x0000: "Untrusted", 0x1000: "Low", 0x2000: "Medium", 0x2100: "Medium Plus",
                          0x3000: "High", 0x4000: "System", 0x5000: "Protected Process"}
                integrity = il_map.get(rid, f"0x{rid:04X}")
            else:
                integrity = "Unknown"
        except Exception:
            integrity = "Unknown"

        win32api.CloseHandle(handle)
        return json.dumps({
            "pid": pid,
            "user": f"{domain}\\{user_name}",
            "integrity_level": integrity,
            "privileges": priv_list,
            "groups": group_list[:30],
        }, indent=2)
    except pywintypes.error as e:
        win32api.CloseHandle(handle)
        return _json_error(f"Failed to query token: {e.strerror}")


# ============================================================
# GPU USAGE
# ============================================================

@mcp.tool()
def gpu_usage(pid: int = 0) -> str:
    """Get GPU usage. pid=0 for system-wide. Per-process GPU usage requires Windows 10+ WDDM 2.0+."""
    import subprocess
    if pid:
        cmd = (
            f"$counters = Get-Counter '\\GPU Engine(pid_{pid}*)\\Utilization Percentage' -ErrorAction SilentlyContinue; "
            f"if ($counters) {{ "
            f"  $samples = $counters.CounterSamples | Where-Object {{ $_.CookedValue -gt 0 }} | "
            f"  ForEach-Object {{ @{{path=$_.Path; value=[math]::Round($_.CookedValue,2)}} }}; "
            f"  ConvertTo-Json @{{pid={pid}; gpu_engines=@($samples)}} -Depth 3 "
            f"}} else {{ "
            f"  ConvertTo-Json @{{pid={pid}; error='No GPU counters found for this process'}} "
            f"}}"
        )
    else:
        cmd = (
            "$adapters = Get-WmiObject Win32_VideoController | Select-Object Name, AdapterRAM, DriverVersion, Status; "
            "$usage = try { (Get-Counter '\\GPU Engine(*)\\Utilization Percentage' -ErrorAction Stop).CounterSamples | "
            "Where-Object { $_.CookedValue -gt 0 } | Sort-Object CookedValue -Descending | Select-Object -First 20 "
            "Path, @{N='Percent';E={[math]::Round($_.CookedValue,2)}} } catch { @() }; "
            "ConvertTo-Json @{adapters=@($adapters); top_gpu_users=@($usage)} -Depth 4"
        )
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", cmd],
        capture_output=True, text=True, timeout=15
    )
    if result.stdout.strip():
        return result.stdout
    return _json_error("Failed to query GPU usage. Requires Windows 10+ with WDDM 2.0+ driver.")


# ============================================================
# DISK I/O
# ============================================================

@mcp.tool()
def disk_io(pid: int = 0) -> str:
    """Get disk I/O counters. pid=0 for system-wide, otherwise per-process."""
    if pid:
        try:
            proc = psutil.Process(pid)
            io = proc.io_counters()
            return json.dumps({
                "pid": pid, "name": proc.name(),
                "read_bytes_mb": round(io.read_bytes / 1048576, 2),
                "write_bytes_mb": round(io.write_bytes / 1048576, 2),
                "read_count": io.read_count,
                "write_count": io.write_count,
                "other_bytes_mb": round(io.other_bytes / 1048576, 2),
                "other_count": io.other_count,
            }, indent=2)
        except psutil.NoSuchProcess:
            return _json_error(f"No process with PID {pid}")
        except psutil.AccessDenied:
            return _json_error(f"Access denied for PID {pid}")
    else:
        counters = psutil.disk_io_counters()
        return json.dumps({
            "read_bytes_mb": round(counters.read_bytes / 1048576, 2),
            "write_bytes_mb": round(counters.write_bytes / 1048576, 2),
            "read_count": counters.read_count,
            "write_count": counters.write_count,
            "read_time_ms": counters.read_time,
            "write_time_ms": counters.write_time,
        }, indent=2)


# ============================================================
# WINDOW ENUMERATION
# ============================================================

@mcp.tool()
def list_windows(pid: int = 0, visible_only: bool = True) -> str:
    """List windows (HWNDs). pid=0 for all. visible_only=True to skip hidden windows."""
    import win32gui
    windows = []

    def enum_callback(hwnd, _):
        if visible_only and not win32gui.IsWindowVisible(hwnd):
            return
        try:
            _, wpid = win32process.GetWindowThreadProcessId(hwnd)
            if pid and wpid != pid:
                return
            title = win32gui.GetWindowText(hwnd)
            class_name = win32gui.GetClassName(hwnd)
            rect = win32gui.GetWindowRect(hwnd)
            windows.append({
                "hwnd": f"0x{hwnd:08X}",
                "pid": wpid,
                "title": title,
                "class": class_name,
                "rect": {"left": rect[0], "top": rect[1], "right": rect[2], "bottom": rect[3]},
                "visible": win32gui.IsWindowVisible(hwnd),
            })
        except Exception:
            pass

    win32gui.EnumWindows(enum_callback, None)
    windows = [w for w in windows if w["title"]]  # filter untitled
    return json.dumps({"count": len(windows), "windows": windows[:200]}, indent=2)


# ============================================================
# ETW (Event Tracing for Windows)
# ============================================================

@mcp.tool()
def etw_sessions() -> str:
    """List active ETW (Event Tracing for Windows) sessions."""
    import subprocess
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "Get-EtwTraceSession | Select-Object Name, LogFileName, BufferSize, MinimumBuffers, MaximumBuffers, "
         "FlushTimer, LogFileMode | ConvertTo-Json -Depth 3"],
        capture_output=True, text=True, timeout=15
    )
    if result.stdout.strip():
        return result.stdout
    # Fallback to logman
    result2 = subprocess.run(
        ["logman", "query", "-ets"],
        capture_output=True, text=True, timeout=15
    )
    return json.dumps({"raw_output": result2.stdout, "note": "ETW sessions listed via logman"})


@mcp.tool()
def etw_providers(search: str = "") -> str:
    """List or search available ETW providers. search: optional substring filter."""
    import subprocess
    if search:
        cmd = f"logman query providers | Select-String -Pattern '{search}' | Select-Object -First 50 Line"
    else:
        cmd = "logman query providers | Select-Object -First 100"
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", cmd],
        capture_output=True, text=True, timeout=15
    )
    lines = [l.strip() for l in result.stdout.strip().split("\n") if l.strip()]
    providers = []
    for line in lines:
        parts = line.split("{")
        if len(parts) >= 2:
            name = parts[0].strip()
            guid = "{" + parts[1].strip().rstrip("}")  + "}"
            providers.append({"name": name, "guid": guid})
        elif line and not line.startswith("-"):
            providers.append({"raw": line})
    return json.dumps({"count": len(providers), "providers": providers}, indent=2)


@mcp.tool()
def etw_start_trace(session_name: str, provider_guid: str, log_file: str = "") -> str:
    """Start an ETW trace session. provider_guid: e.g. '{A68CA8B7-004F-D7B6-A698-04740076C4F5}'. log_file: optional .etl path."""
    import subprocess
    cmd = ["logman", "create", "trace", session_name, "-p", provider_guid, "-ets"]
    if log_file:
        cmd.extend(["-o", log_file])
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if result.returncode == 0:
        return json.dumps({"status": "started", "session": session_name, "provider": provider_guid})
    return _json_error(f"Failed to start ETW trace: {result.stderr.strip() or result.stdout.strip()}")


@mcp.tool()
def etw_stop_trace(session_name: str) -> str:
    """Stop an ETW trace session."""
    import subprocess
    result = subprocess.run(
        ["logman", "stop", session_name, "-ets"],
        capture_output=True, text=True, timeout=15
    )
    if result.returncode == 0:
        return json.dumps({"status": "stopped", "session": session_name})
    return _json_error(f"Failed to stop ETW trace: {result.stderr.strip() or result.stdout.strip()}")


# ============================================================
# MEMORY SCANNER
# ============================================================

def _scan_regions(pid, scan_fn, max_results=50):
    """Walk committed readable memory regions, calling scan_fn(handle, base, size, data) on each."""
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        return None, "Cannot open process — access denied"

    results = []
    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    readable = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}  # PAGE_READONLY, RW, WC, ER, ERW, EWC

    while len(results) < max_results:
        ret = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if ret == 0:
            break
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize

        if mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) in readable and size <= 0x10000000:
            chunk_size = min(size, 0x100000)  # read in 1MB chunks
            offset = 0
            while offset < size and len(results) < max_results:
                read_size = min(chunk_size, size - offset)
                buf = ctypes.create_string_buffer(read_size)
                bytes_read = ctypes.c_size_t(0)
                ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(base + offset), buf, read_size, ctypes.byref(bytes_read))
                if ok and bytes_read.value > 0:
                    data = buf.raw[:bytes_read.value]
                    found = scan_fn(base + offset, data)
                    results.extend(found)
                offset += chunk_size

        address = base + size
        if address <= base:
            break

    kernel32.CloseHandle(handle)
    return results[:max_results], None


@mcp.tool()
def memory_scan_value(pid: int, value_type: str, value: str, max_results: int = 50) -> str:
    """Scan process memory for a value. value_type: byte|int16|int32|int64|float|double|string|bytes.
    For numeric types, give decimal (e.g. '42', '3.14'). For string, give the text. For bytes, give hex ('90 90 CC')."""
    try:
        if value_type == "byte":
            search = struct.pack("<B", int(value))
        elif value_type == "int16":
            search = struct.pack("<h", int(value))
        elif value_type == "int32":
            search = struct.pack("<i", int(value))
        elif value_type == "int64":
            search = struct.pack("<q", int(value))
        elif value_type == "float":
            search = struct.pack("<f", float(value))
        elif value_type == "double":
            search = struct.pack("<d", float(value))
        elif value_type == "string":
            search = value.encode("utf-8")
        elif value_type == "bytes":
            search = bytes.fromhex(value.replace(" ", ""))
        else:
            return _json_error(f"Invalid value_type. Use: byte|int16|int32|int64|float|double|string|bytes")
    except (ValueError, struct.error) as e:
        return _json_error(f"Invalid value for type '{value_type}': {e}")

    def scan_fn(base, data):
        found = []
        start = 0
        while True:
            idx = data.find(search, start)
            if idx == -1:
                break
            addr = base + idx
            context_bytes = data[idx:idx+min(32, len(data)-idx)]
            found.append({
                "address": f"0x{addr:016X}",
                "hex": " ".join(f"{b:02X}" for b in context_bytes[:16]),
            })
            start = idx + 1
            if len(found) >= 20:
                break
        return found

    results, err = _scan_regions(pid, scan_fn, max_results)
    if err:
        return _json_error(err)
    return json.dumps({"pid": pid, "value_type": value_type, "value": value, "match_count": len(results), "matches": results}, indent=2)


@mcp.tool()
def memory_scan_pattern(pid: int, pattern: str, max_results: int = 50) -> str:
    """Scan for a byte pattern with wildcards. Pattern format: 'E8 ?? ?? ?? ?? 48 8B' where ?? is a wildcard byte.
    Used for signature scanning (like finding function prologues, opcodes, etc.)."""
    parts = pattern.strip().split()
    mask = []
    sig = []
    for p in parts:
        if p == "??" or p == "?":
            mask.append(False)
            sig.append(0)
        else:
            try:
                mask.append(True)
                sig.append(int(p, 16))
            except ValueError:
                return _json_error(f"Invalid pattern byte: '{p}'. Use hex bytes or '??' for wildcards.")

    sig_len = len(sig)
    if sig_len == 0:
        return _json_error("Pattern is empty")

    def scan_fn(base, data):
        found = []
        for i in range(len(data) - sig_len + 1):
            match = True
            for j in range(sig_len):
                if mask[j] and data[i + j] != sig[j]:
                    match = False
                    break
            if match:
                addr = base + i
                context = data[i:i+min(32, len(data)-i)]
                found.append({
                    "address": f"0x{addr:016X}",
                    "hex": " ".join(f"{b:02X}" for b in context[:sig_len + 8]),
                })
                if len(found) >= 20:
                    break
        return found

    results, err = _scan_regions(pid, scan_fn, max_results)
    if err:
        return _json_error(err)
    return json.dumps({"pid": pid, "pattern": pattern, "match_count": len(results), "matches": results}, indent=2)


@mcp.tool()
def memory_strings(pid: int, min_length: int = 4, max_results: int = 200, encoding: str = "both") -> str:
    """Extract readable strings from a process's memory. encoding: ascii|unicode|both. min_length: minimum string length."""
    import re
    min_length = max(min_length, 3)
    ascii_pattern = re.compile(rb'[\x20-\x7E]{' + str(min_length).encode() + rb',}')
    unicode_pattern = re.compile(rb'(?:[\x20-\x7E]\x00){' + str(min_length).encode() + rb',}')

    all_strings = []

    def scan_fn(base, data):
        found = []
        if encoding in ("ascii", "both"):
            for m in ascii_pattern.finditer(data):
                s = m.group().decode("ascii", errors="replace")
                found.append({"address": f"0x{base + m.start():016X}", "encoding": "ascii", "string": s[:200]})
        if encoding in ("unicode", "both"):
            for m in unicode_pattern.finditer(data):
                s = m.group().decode("utf-16-le", errors="replace")
                found.append({"address": f"0x{base + m.start():016X}", "encoding": "unicode", "string": s[:200]})
        return found

    results, err = _scan_regions(pid, scan_fn, max_results)
    if err:
        return _json_error(err)
    return json.dumps({"pid": pid, "string_count": len(results), "strings": results}, indent=2)


@mcp.tool()
def memory_scan_changed(pid: int, addresses_json: str, value_type: str = "int32") -> str:
    """Re-scan previously found addresses to see which values changed. Pass addresses_json as a JSON array of hex addresses
    from a previous memory_scan_value result, e.g. '["0x7FF600001234","0x7FF600005678"]'. Returns current values at those addresses."""
    try:
        addresses = json.loads(addresses_json)
    except json.JSONDecodeError:
        return _json_error("addresses_json must be a valid JSON array of hex strings")

    type_sizes = {"byte": 1, "int16": 2, "int32": 4, "int64": 8, "float": 4, "double": 8}
    type_formats = {"byte": "<B", "int16": "<h", "int32": "<i", "int64": "<q", "float": "<f", "double": "<d"}
    size = type_sizes.get(value_type, 4)
    fmt = type_formats.get(value_type, "<i")

    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")

    results = []
    for addr_str in addresses[:500]:
        try:
            addr = int(addr_str, 16)
        except ValueError:
            continue
        buf = ctypes.create_string_buffer(size)
        bytes_read = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(bytes_read))
        if ok and bytes_read.value == size:
            val = struct.unpack(fmt, buf.raw[:size])[0]
            results.append({"address": addr_str, "value": val})
        else:
            results.append({"address": addr_str, "error": "unreadable"})

    kernel32.CloseHandle(handle)
    return json.dumps({"pid": pid, "value_type": value_type, "results": results}, indent=2)


@mcp.tool()
def memory_allocate(pid: int, size: int, protection: str = "readwrite") -> str:
    """Allocate memory in a remote process. Returns the base address. protection: read|readwrite|execute_readwrite."""
    prot_map = {"read": 0x02, "readwrite": 0x04, "execute_readwrite": 0x40}
    prot = prot_map.get(protection)
    if prot is None:
        return _json_error(f"Invalid protection. Use: {', '.join(prot_map.keys())}")
    if size > 0x1000000:
        return _json_error("Max allocation size is 16MB")

    handle = kernel32.OpenProcess(PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")

    addr = kernel32.VirtualAllocEx(handle, None, size, MEM_COMMIT | MEM_RESERVE, prot)
    kernel32.CloseHandle(handle)

    if not addr:
        return _json_error("VirtualAllocEx failed")
    return json.dumps({"status": "allocated", "pid": pid, "address": f"0x{addr:016X}", "size": size, "protection": protection})


@mcp.tool()
def memory_free(pid: int, address: str) -> str:
    """Free previously allocated memory in a remote process."""
    try:
        addr = int(address, 16)
    except ValueError:
        return _json_error("Address must be hex")

    MEM_RELEASE = 0x8000
    handle = kernel32.OpenProcess(PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")

    ok = kernel32.VirtualFreeEx(handle, ctypes.c_void_p(addr), 0, MEM_RELEASE)
    kernel32.CloseHandle(handle)

    if not ok:
        return _json_error(f"VirtualFreeEx failed at {address}")
    return json.dumps({"status": "freed", "pid": pid, "address": address})


@mcp.tool()
def memory_protect(pid: int, address: str, size: int, protection: str) -> str:
    """Change memory protection flags. protection: noaccess|read|readwrite|execute|execute_read|execute_readwrite."""
    prot_map = {
        "noaccess": 0x01, "read": 0x02, "readwrite": 0x04,
        "execute": 0x10, "execute_read": 0x20, "execute_readwrite": 0x40,
    }
    prot = prot_map.get(protection)
    if prot is None:
        return _json_error(f"Invalid protection. Use: {', '.join(prot_map.keys())}")
    try:
        addr = int(address, 16)
    except ValueError:
        return _json_error("Address must be hex")

    handle = kernel32.OpenProcess(PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")

    old_prot = ctypes.wintypes.DWORD()
    ok = kernel32.VirtualProtectEx(handle, ctypes.c_void_p(addr), size, prot, ctypes.byref(old_prot))
    kernel32.CloseHandle(handle)

    if not ok:
        return _json_error(f"VirtualProtectEx failed at {address}")

    old_name = PROTECTION_FLAGS.get(old_prot.value & 0xFF, f"0x{old_prot.value:X}")
    return json.dumps({"status": "changed", "pid": pid, "address": address, "old_protection": old_name, "new_protection": protection})


if __name__ == "__main__":
    mcp.run()
