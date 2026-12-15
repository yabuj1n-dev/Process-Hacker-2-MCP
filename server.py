"""Process Hacker 2 MCP Server — game-hacking edition.

51 original tools + new tools for address expressions, pointer chains,
stateful scanning, PE parsing, disassembly, breakpoints, and remote calls.
"""

import json
import os
import re
import struct
import subprocess
import tempfile
import threading
import time
import uuid
import ctypes
import ctypes.wintypes
from datetime import datetime
from pathlib import Path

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

try:
    import capstone
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False

mcp = MCPServer("process-hacker")

# ============================================================
# Windows API constants
# ============================================================

PROCESS_ALL_ACCESS = 0x001FFFFF
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_VM_OPERATION = 0x0008
PROCESS_CREATE_THREAD = 0x0002
THREAD_QUERY_INFORMATION = 0x0040
THREAD_SUSPEND_RESUME = 0x0002
THREAD_TERMINATE = 0x0001
THREAD_GET_CONTEXT = 0x0008
THREAD_SET_CONTEXT = 0x0010
THREAD_ALL_ACCESS = 0x001FFFFF
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_FREE = 0x10000
MEM_RELEASE = 0x8000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000
SE_PRIVILEGE_ENABLED = 0x00000002
TOKEN_QUERY = 0x0008
TOKEN_ADJUST_PRIVILEGES = 0x0020
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100
INFINITE = 0xFFFFFFFF
TH32CS_SNAPTHREAD = 0x00000004
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
TH32CS_SNAPHEAPLIST = 0x00000001
CONTEXT_AMD64 = 0x00100000
CONTEXT_CONTROL = CONTEXT_AMD64 | 0x0001
CONTEXT_INTEGER = CONTEXT_AMD64 | 0x0002
CONTEXT_FULL = CONTEXT_CONTROL | CONTEXT_INTEGER
SystemHandleInformation = 16
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004

PROTECTION_FLAGS = {
    0x01: "PAGE_NOACCESS", 0x02: "PAGE_READONLY", 0x04: "PAGE_READWRITE",
    0x08: "PAGE_WRITECOPY", 0x10: "PAGE_EXECUTE", 0x20: "PAGE_EXECUTE_READ",
    0x40: "PAGE_EXECUTE_READWRITE", 0x80: "PAGE_EXECUTE_WRITECOPY",
    0x100: "PAGE_GUARD", 0x200: "PAGE_NOCACHE", 0x400: "PAGE_WRITECOMBINE",
}
STATE_FLAGS = {MEM_COMMIT: "MEM_COMMIT", MEM_RESERVE: "MEM_RESERVE", MEM_FREE: "MEM_FREE"}
TYPE_FLAGS = {MEM_IMAGE: "MEM_IMAGE", MEM_MAPPED: "MEM_MAPPED", MEM_PRIVATE: "MEM_PRIVATE"}
READABLE_PROTECTIONS = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}
WRITABLE_PROTECTIONS = {0x04, 0x08, 0x40, 0x80}
EXECUTABLE_PROTECTIONS = {0x10, 0x20, 0x40, 0x80}

# ============================================================
# Structures
# ============================================================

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

class TOKEN_PRIVILEGES_SINGLE(ctypes.Structure):
    _fields_ = [
        ("PrivilegeCount", ctypes.wintypes.DWORD),
        ("Luid", ctypes.c_int64),
        ("Attributes", ctypes.wintypes.DWORD),
    ]

# ============================================================
# WinAPI setup — proper argtypes/restype for x64 safety
# ============================================================

ntdll = ctypes.windll.ntdll
kernel32 = ctypes.windll.kernel32
advapi32 = ctypes.windll.advapi32

def _setup_winapi():
    # kernel32
    kernel32.OpenProcess.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]
    kernel32.OpenProcess.restype = ctypes.wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
    kernel32.CloseHandle.restype = ctypes.wintypes.BOOL
    kernel32.ReadProcessMemory.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    kernel32.ReadProcessMemory.restype = ctypes.wintypes.BOOL
    kernel32.WriteProcessMemory.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    kernel32.WriteProcessMemory.restype = ctypes.wintypes.BOOL
    kernel32.VirtualQueryEx.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(MEMORY_BASIC_INFORMATION), ctypes.c_size_t]
    kernel32.VirtualQueryEx.restype = ctypes.c_size_t
    kernel32.VirtualAllocEx.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.wintypes.DWORD, ctypes.wintypes.DWORD]
    kernel32.VirtualAllocEx.restype = ctypes.c_void_p
    kernel32.VirtualFreeEx.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.wintypes.DWORD]
    kernel32.VirtualFreeEx.restype = ctypes.wintypes.BOOL
    kernel32.VirtualProtectEx.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.wintypes.DWORD, ctypes.POINTER(ctypes.wintypes.DWORD)]
    kernel32.VirtualProtectEx.restype = ctypes.wintypes.BOOL
    kernel32.CreateToolhelp32Snapshot.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.DWORD]
    kernel32.CreateToolhelp32Snapshot.restype = ctypes.wintypes.HANDLE
    kernel32.Module32First.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32)]
    kernel32.Module32First.restype = ctypes.wintypes.BOOL
    kernel32.Module32Next.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32)]
    kernel32.Module32Next.restype = ctypes.wintypes.BOOL
    kernel32.Heap32ListFirst.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(HEAPLIST32)]
    kernel32.Heap32ListFirst.restype = ctypes.wintypes.BOOL
    kernel32.Heap32ListNext.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(HEAPLIST32)]
    kernel32.Heap32ListNext.restype = ctypes.wintypes.BOOL
    kernel32.Heap32First.argtypes = [ctypes.POINTER(HEAPENTRY32), ctypes.wintypes.DWORD, ctypes.c_size_t]
    kernel32.Heap32First.restype = ctypes.wintypes.BOOL
    kernel32.Heap32Next.argtypes = [ctypes.POINTER(HEAPENTRY32)]
    kernel32.Heap32Next.restype = ctypes.wintypes.BOOL
    kernel32.OpenThread.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]
    kernel32.OpenThread.restype = ctypes.wintypes.HANDLE
    kernel32.SuspendThread.argtypes = [ctypes.wintypes.HANDLE]
    kernel32.SuspendThread.restype = ctypes.wintypes.DWORD
    kernel32.ResumeThread.argtypes = [ctypes.wintypes.HANDLE]
    kernel32.ResumeThread.restype = ctypes.wintypes.DWORD
    kernel32.TerminateThread.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.DWORD]
    kernel32.TerminateThread.restype = ctypes.wintypes.BOOL
    kernel32.GetThreadContext.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p]
    kernel32.GetThreadContext.restype = ctypes.wintypes.BOOL
    kernel32.SetThreadContext.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p]
    kernel32.SetThreadContext.restype = ctypes.wintypes.BOOL
    kernel32.CreateRemoteThread.argtypes = [ctypes.wintypes.HANDLE, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p, ctypes.wintypes.DWORD, ctypes.POINTER(ctypes.wintypes.DWORD)]
    kernel32.CreateRemoteThread.restype = ctypes.wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = ctypes.wintypes.DWORD
    kernel32.GetExitCodeThread.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(ctypes.wintypes.DWORD)]
    kernel32.GetExitCodeThread.restype = ctypes.wintypes.BOOL
    kernel32.IsWow64Process.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(ctypes.wintypes.BOOL)]
    kernel32.IsWow64Process.restype = ctypes.wintypes.BOOL
    kernel32.DebugActiveProcess.argtypes = [ctypes.wintypes.DWORD]
    kernel32.DebugActiveProcess.restype = ctypes.wintypes.BOOL
    kernel32.DebugActiveProcessStop.argtypes = [ctypes.wintypes.DWORD]
    kernel32.DebugActiveProcessStop.restype = ctypes.wintypes.BOOL
    kernel32.WaitForDebugEvent.argtypes = [ctypes.c_void_p, ctypes.wintypes.DWORD]
    kernel32.WaitForDebugEvent.restype = ctypes.wintypes.BOOL
    kernel32.ContinueDebugEvent.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.DWORD, ctypes.wintypes.DWORD]
    kernel32.ContinueDebugEvent.restype = ctypes.wintypes.BOOL
    # ntdll
    ntdll.NtQuerySystemInformation.argtypes = [ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
    ntdll.NtQuerySystemInformation.restype = ctypes.c_long
    ntdll.NtOpenDirectoryObject.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_ulong, ctypes.POINTER(OBJECT_ATTRIBUTES)]
    ntdll.NtOpenDirectoryObject.restype = ctypes.c_long
    ntdll.NtQueryDirectoryObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.wintypes.BOOL, ctypes.wintypes.BOOL, ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_ulong)]
    ntdll.NtQueryDirectoryObject.restype = ctypes.c_long
    ntdll.NtClose.argtypes = [ctypes.c_void_p]
    ntdll.NtClose.restype = ctypes.c_long
    # advapi32
    advapi32.OpenProcessToken.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.DWORD, ctypes.POINTER(ctypes.wintypes.HANDLE)]
    advapi32.OpenProcessToken.restype = ctypes.wintypes.BOOL
    advapi32.LookupPrivilegeValueW.argtypes = [ctypes.wintypes.LPCWSTR, ctypes.wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int64)]
    advapi32.LookupPrivilegeValueW.restype = ctypes.wintypes.BOOL
    advapi32.AdjustTokenPrivileges.argtypes = [ctypes.wintypes.HANDLE, ctypes.wintypes.BOOL, ctypes.c_void_p, ctypes.wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    advapi32.AdjustTokenPrivileges.restype = ctypes.wintypes.BOOL

_setup_winapi()

# ============================================================
# Privilege management
# ============================================================

_privileges_enabled = set()

def _enable_privilege(name="SeDebugPrivilege"):
    if name in _privileges_enabled:
        return True
    token = ctypes.wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ctypes.byref(token)):
        return False
    luid = ctypes.c_int64()
    if not advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
        kernel32.CloseHandle(token)
        return False
    tp = TOKEN_PRIVILEGES_SINGLE(PrivilegeCount=1, Luid=luid.value, Attributes=SE_PRIVILEGE_ENABLED)
    ok = advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), ctypes.sizeof(tp), None, None)
    kernel32.CloseHandle(token)
    if ok:
        _privileges_enabled.add(name)
    return ok

def _ensure_debug_privilege():
    _enable_privilege("SeDebugPrivilege")

# ============================================================
# Helpers
# ============================================================

def _json_error(msg):
    return json.dumps({"error": msg})

def _run_ps(cmd, timeout=30):
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", cmd],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout
    )
    return result

# --- Module cache ---

_module_cache = {}
_module_cache_time = {}
MODULE_CACHE_TTL = 5.0

def _get_modules_cached(pid):
    now = time.time()
    if pid in _module_cache and now - _module_cache_time.get(pid, 0) < MODULE_CACHE_TTL:
        return _module_cache[pid]
    modules = _enum_modules(pid)
    _module_cache[pid] = modules
    _module_cache_time[pid] = now
    return modules

def _enum_modules(pid):
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    if snapshot is None or snapshot == ctypes.wintypes.HANDLE(-1).value or snapshot == 0xFFFFFFFF:
        return []
    me = MODULEENTRY32()
    me.dwSize = ctypes.sizeof(me)
    modules = []
    if kernel32.Module32First(snapshot, ctypes.byref(me)):
        while True:
            try:
                base = ctypes.cast(me.modBaseAddr, ctypes.c_void_p).value or 0
            except Exception:
                base = 0
            modules.append({
                "name": me.szModule.decode("utf-8", errors="replace"),
                "path": me.szExePath.decode("utf-8", errors="replace"),
                "base": base,
                "size": me.modBaseSize,
            })
            if not kernel32.Module32Next(snapshot, ctypes.byref(me)):
                break
    kernel32.CloseHandle(snapshot)
    return modules

def _is_wow64(pid):
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return False
    result = ctypes.wintypes.BOOL()
    ok = kernel32.IsWow64Process(handle, ctypes.byref(result))
    kernel32.CloseHandle(handle)
    return bool(ok and result.value)

def _pointer_size(pid):
    return 4 if _is_wow64(pid) else 8

# --- Address expression parser ---

def _resolve_addr(pid, expr):
    """Parse address expression: hex, decimal, 'module+0x1234', 'base+0x120'."""
    expr = expr.strip()
    # Try pure hex
    if expr.startswith("0x") or expr.startswith("0X"):
        try:
            return int(expr, 16), None
        except ValueError:
            pass
    # Try pure decimal
    try:
        return int(expr), None
    except ValueError:
        pass
    # module+offset or module-offset
    m = re.match(r'^(.+?)([+\-])(0x[0-9a-fA-F]+|\d+)$', expr)
    if not m:
        return None, f"Cannot parse address expression: '{expr}'. Use hex (0x...), decimal, or module+0xOFFSET."
    mod_name = m.group(1).strip()
    sign = 1 if m.group(2) == '+' else -1
    offset_str = m.group(3)
    offset = int(offset_str, 16) if offset_str.lower().startswith("0x") else int(offset_str)
    offset *= sign

    modules = _get_modules_cached(pid)
    if not modules:
        return None, f"Cannot enumerate modules for PID {pid} — access denied?"

    if mod_name.lower() == "base":
        if modules:
            return modules[0]["base"] + offset, None
        return None, "No modules found for 'base' alias"

    for mod in modules:
        if mod["name"].lower() == mod_name.lower():
            return mod["base"] + offset, None

    return None, f"Module '{mod_name}' not found in PID {pid}"

def _addr_to_module_str(pid, addr):
    """Convert an address to 'module+0xOFFSET' if inside a known module."""
    modules = _get_modules_cached(pid)
    for mod in modules:
        if mod["base"] <= addr < mod["base"] + mod["size"]:
            offset = addr - mod["base"]
            return f"{mod['name']}+0x{offset:X}"
    return f"0x{addr:016X}"

# --- Process info helper ---

def _proc_info(proc, detailed=False):
    try:
        info = proc.as_dict(attrs=["pid", "name", "status", "cpu_percent", "memory_info", "username", "create_time"])
        result = {
            "pid": info["pid"], "name": info["name"], "status": info["status"],
            "cpu_percent": info["cpu_percent"],
            "memory_mb": round(info["memory_info"].rss / 1048576, 2) if info["memory_info"] else 0,
            "username": info["username"],
            "started": datetime.fromtimestamp(info["create_time"]).isoformat() if info["create_time"] else None,
        }
        if detailed:
            extra = proc.as_dict(attrs=["exe", "cmdline", "ppid", "num_threads", "open_files", "connections", "environ"])
            result.update({
                "exe": extra.get("exe"), "cmdline": extra.get("cmdline"), "ppid": extra.get("ppid"),
                "num_threads": extra.get("num_threads"),
                "open_files": [f.path for f in (extra.get("open_files") or [])],
                "connections": [
                    {"local": f"{c.laddr.ip}:{c.laddr.port}", "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None, "status": c.status}
                    for c in (extra.get("connections") or [])
                ],
            })
        return result
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return None

# --- Memory scanning helpers ---

def _scan_regions(pid, scan_fn, max_results=5000, overlap=0, module_filter="",
                  region_type="all", protection="all", alignment=1):
    _ensure_debug_privilege()
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        return None, "Cannot open process — access denied or invalid PID. Run as Administrator."

    # Build module filter range
    mod_range = None
    if module_filter:
        modules = _get_modules_cached(pid)
        for mod in modules:
            if mod["name"].lower() == module_filter.lower():
                mod_range = (mod["base"], mod["base"] + mod["size"])
                break
        if mod_range is None:
            kernel32.CloseHandle(handle)
            return None, f"Module '{module_filter}' not found"

    prot_filter = None
    if protection == "writable":
        prot_filter = WRITABLE_PROTECTIONS
    elif protection == "executable":
        prot_filter = EXECUTABLE_PROTECTIONS
    elif protection == "readable":
        prot_filter = READABLE_PROTECTIONS

    type_filter = None
    if region_type == "image":
        type_filter = MEM_IMAGE
    elif region_type == "mapped":
        type_filter = MEM_MAPPED
    elif region_type == "private":
        type_filter = MEM_PRIVATE

    results = []
    total_found = 0
    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    mbi_size = ctypes.sizeof(mbi)
    carry = b""

    while True:
        ret = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), mbi_size)
        if ret == 0:
            break
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        prot = mbi.Protect & 0xFF

        skip = False
        if mbi.State != MEM_COMMIT:
            skip = True
        elif prot not in READABLE_PROTECTIONS:
            skip = True
        elif prot_filter and prot not in prot_filter:
            skip = True
        elif type_filter and mbi.Type != type_filter:
            skip = True
        elif mod_range and not (base < mod_range[1] and base + size > mod_range[0]):
            skip = True
        elif size > 0x10000000:
            skip = True

        if not skip:
            chunk_size = min(0x100000, size)
            offset = 0
            while offset < size:
                read_size = min(chunk_size, size - offset)
                buf = ctypes.create_string_buffer(read_size)
                bytes_read = ctypes.c_size_t(0)
                ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(base + offset), buf, read_size, ctypes.byref(bytes_read))
                if ok and bytes_read.value > 0:
                    data = carry + buf.raw[:bytes_read.value]
                    data_base = base + offset - len(carry)
                    found = scan_fn(data_base, data, alignment)
                    for f in found:
                        total_found += 1
                        if len(results) < max_results:
                            results.append(f)
                    if overlap > 0 and bytes_read.value > overlap:
                        carry = buf.raw[bytes_read.value - overlap:bytes_read.value]
                    else:
                        carry = b""
                else:
                    carry = b""
                offset += chunk_size
        else:
            carry = b""

        address = base + size
        if address <= base:
            break

    kernel32.CloseHandle(handle)
    return {"matches": results, "total_found": total_found, "truncated": total_found > max_results}, None

# --- Value type helpers ---

VALUE_TYPES = {
    "byte": ("<B", 1), "int16": ("<h", 2), "int32": ("<i", 4), "int64": ("<q", 8),
    "uint16": ("<H", 2), "uint32": ("<I", 4), "uint64": ("<Q", 8),
    "float": ("<f", 4), "double": ("<d", 8), "bool": ("<B", 1),
    "ptr": (None, None),  # resolved per process
}

def _pack_value(value_type, value, pid=None):
    if value_type == "ptr":
        ps = _pointer_size(pid) if pid else 8
        fmt = "<I" if ps == 4 else "<Q"
        return struct.pack(fmt, int(value, 16) if isinstance(value, str) and value.startswith("0x") else int(value))
    if value_type == "string":
        return value.encode("utf-16-le")
    if value_type == "bytes":
        return bytes.fromhex(value.replace(" ", ""))
    if value_type == "bool":
        return struct.pack("<B", 1 if value else 0)
    fmt, _ = VALUE_TYPES.get(value_type, (None, None))
    if fmt is None:
        return None
    if value_type in ("float", "double"):
        return struct.pack(fmt, float(value))
    return struct.pack(fmt, int(value))

def _unpack_value(value_type, data, pid=None):
    if value_type == "ptr":
        ps = _pointer_size(pid) if pid else 8
        fmt = "<I" if ps == 4 else "<Q"
        if len(data) < ps:
            return None
        return struct.unpack(fmt, data[:ps])[0]
    if value_type == "string":
        try:
            null_pos = data.find(b'\x00\x00')
            if null_pos >= 0:
                data = data[:null_pos + (null_pos % 2)]
            return data.decode("utf-16-le", errors="replace")
        except Exception:
            return data.hex()
    if value_type == "bytes":
        return data.hex()
    fmt, size = VALUE_TYPES.get(value_type, (None, None))
    if fmt is None or len(data) < size:
        return None
    return struct.unpack(fmt, data[:size])[0]

def _value_size(value_type, pid=None):
    if value_type == "ptr":
        return _pointer_size(pid) if pid else 8
    if value_type in ("string", "bytes"):
        return 0
    return VALUE_TYPES.get(value_type, (None, None))[1]

# --- Pattern compiler ---

def _compile_pattern(pattern_str):
    """Compile 'E8 ?? 4? FF' into a regex bytes pattern. Supports full wildcards (??) and nibble wildcards (4?)."""
    parts = pattern_str.strip().split()
    regex = b""
    for p in parts:
        if p in ("??", "?"):
            regex += b"."
        elif "?" in p:
            if p[0] == "?":
                regex += bytes([0x5B]) + bytes(range(16)) + bytes([0x5D])
                # Actually let's use proper regex for nibble wildcards
                high = int(p[0], 16) if p[0] != "?" else None
                low = int(p[1], 16) if p[1] != "?" else None
                chars = []
                for i in range(256):
                    if high is not None and (i >> 4) != high:
                        continue
                    if low is not None and (i & 0xF) != low:
                        continue
                    chars.append(i)
                regex = regex[:-len(regex)]  # reset
                # Build character class
                escaped = b""
                for c in chars:
                    escaped += re.escape(bytes([c]))
                regex += b"[" + b"".join(re.escape(bytes([c])) for c in chars) + b"]"
            else:
                high = int(p[0], 16) if p[0] != "?" else None
                low = int(p[1], 16) if p[1] != "?" else None
                chars = []
                for i in range(256):
                    if high is not None and (i >> 4) != high:
                        continue
                    if low is not None and (i & 0xF) != low:
                        continue
                    chars.append(i)
                regex += b"[" + b"".join(re.escape(bytes([c])) for c in chars) + b"]"
        else:
            try:
                regex += re.escape(bytes([int(p, 16)]))
            except ValueError:
                return None, f"Invalid pattern byte: '{p}'"
    try:
        compiled = re.compile(regex, re.DOTALL)
        return compiled, None
    except re.error as e:
        return None, f"Regex compile error: {e}"

# --- Scan state (Cheat Engine-style sessions) ---

SCAN_DIR = Path(tempfile.gettempdir()) / "ph2_mcp_scans"
SCAN_DIR.mkdir(exist_ok=True)
_scan_sessions = {}
MAX_SCAN_CANDIDATES = 20_000_000

class ScanSession:
    def __init__(self, scan_id, pid, value_type, alignment=1):
        self.scan_id = scan_id
        self.pid = pid
        self.value_type = value_type
        self.alignment = alignment
        self.addresses = []
        self.values = []
        self.path = SCAN_DIR / f"{scan_id}.json"

    def save(self):
        data = {"pid": self.pid, "value_type": self.value_type, "alignment": self.alignment,
                "addresses": [hex(a) for a in self.addresses], "values": self.values}
        self.path.write_text(json.dumps(data))

    def load(self):
        if self.path.exists():
            data = json.loads(self.path.read_text())
            self.pid = data["pid"]
            self.value_type = data["value_type"]
            self.alignment = data.get("alignment", 1)
            self.addresses = [int(a, 16) for a in data["addresses"]]
            self.values = data["values"]

    def cleanup(self):
        if self.path.exists():
            self.path.unlink()

# --- Freeze state ---

_frozen_values = {}
_freeze_threads = {}

def _freeze_loop(pid, address, value_type, value, hz):
    packed = _pack_value(value_type, value, pid)
    if not packed:
        return
    handle = kernel32.OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return
    key = (pid, address)
    interval = 1.0 / hz
    while key in _frozen_values:
        bytes_written = ctypes.c_size_t(0)
        kernel32.WriteProcessMemory(handle, ctypes.c_void_p(address), packed, len(packed), ctypes.byref(bytes_written))
        time.sleep(interval)
    kernel32.CloseHandle(handle)


# ############################################################
# TOOLS — Process Management (original, kept backwards-compatible)
# ############################################################

@mcp.tool()
def list_processes(sort_by: str = "memory", limit: int = 50, filter_name: str = "") -> str:
    """List running processes. sort_by: memory|cpu|name|pid. filter_name: substring match."""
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
    sort_keys = {"memory": lambda p: p["memory_mb"], "cpu": lambda p: p["cpu_percent"] or 0,
                 "name": lambda p: (p["name"] or "").lower(), "pid": lambda p: p["pid"]}
    key = sort_keys.get(sort_by, sort_keys["memory"])
    procs.sort(key=key, reverse=sort_by in ("memory", "cpu"))
    return json.dumps(procs[:limit], indent=2)


@mcp.tool()
def get_process(pid: int) -> str:
    """Get detailed info about a process by PID."""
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
    """Show parent/child process tree."""
    def build_tree(parent_pid):
        children = []
        for proc in psutil.process_iter(["pid", "ppid", "name"]):
            try:
                if proc.info["ppid"] == parent_pid:
                    children.append({"pid": proc.info["pid"], "name": proc.info["name"], "children": build_tree(proc.info["pid"])})
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return children
    if pid == 0:
        return json.dumps(build_tree(0), indent=2)
    try:
        proc = psutil.Process(pid)
        return json.dumps([{"pid": proc.pid, "name": proc.name(), "children": build_tree(pid)}], indent=2)
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")


@mcp.tool()
def system_info() -> str:
    """Get system resource usage: CPU, memory, disk, network, boot time."""
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("C:\\")
    net = psutil.net_io_counters()
    return json.dumps({
        "cpu_percent": psutil.cpu_percent(interval=0.5), "cpu_count": psutil.cpu_count(),
        "cpu_freq_mhz": round(psutil.cpu_freq().current, 0) if psutil.cpu_freq() else None,
        "memory": {"total_gb": round(mem.total / 1073741824, 2), "used_gb": round(mem.used / 1073741824, 2), "percent": mem.percent},
        "disk": {"total_gb": round(disk.total / 1073741824, 2), "used_gb": round(disk.used / 1073741824, 2), "percent": disk.percent},
        "network": {"bytes_sent_mb": round(net.bytes_sent / 1048576, 2), "bytes_recv_mb": round(net.bytes_recv / 1048576, 2)},
        "boot_time": datetime.fromtimestamp(psutil.boot_time()).isoformat(),
    }, indent=2)


@mcp.tool()
def network_connections(pid: int = 0, kind: str = "inet") -> str:
    """List network connections. pid=0 for all."""
    try:
        conns = psutil.Process(pid).net_connections(kind=kind) if pid else psutil.net_connections(kind=kind)
    except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
        return _json_error(str(e))
    results = [{"pid": getattr(c, "pid", pid), "local": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None,
                "remote": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None, "status": c.status,
                "type": "tcp" if c.type == 1 else "udp"} for c in conns[:200]]
    return json.dumps(results, indent=2)


@mcp.tool()
def kill_process(pid: int, force: bool = False) -> str:
    """Kill a process by PID."""
    _ensure_debug_privilege()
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
        return _json_error(f"Access denied for PID {pid} — requires Administrator")


@mcp.tool()
def suspend_process(pid: int) -> str:
    """Suspend (pause) a process."""
    _ensure_debug_privilege()
    try:
        proc = psutil.Process(pid)
        proc.suspend()
        return json.dumps({"status": "suspended", "pid": pid, "name": proc.name()})
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid} — requires Administrator")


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
    priority_map = {"idle": psutil.IDLE_PRIORITY_CLASS, "below_normal": psutil.BELOW_NORMAL_PRIORITY_CLASS,
                    "normal": psutil.NORMAL_PRIORITY_CLASS, "above_normal": psutil.ABOVE_NORMAL_PRIORITY_CLASS,
                    "high": psutil.HIGH_PRIORITY_CLASS, "realtime": psutil.REALTIME_PRIORITY_CLASS}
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


# ############################################################
# TOOLS — Kernel / Drivers
# ############################################################

@mcp.tool()
def list_kernel_modules() -> str:
    """List loaded kernel drivers/modules."""
    result = _run_ps("[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
                     "Get-CimInstance Win32_SystemDriver | Select-Object Name, DisplayName, PathName, State, StartMode | ConvertTo-Json -Depth 3")
    if result.stdout and result.stdout.strip():
        return result.stdout
    return _json_error(f"Failed to query drivers: {result.stderr.strip() if result.stderr else 'unknown error'}")


@mcp.tool()
def unload_driver(driver_name: str) -> str:
    """Stop/unload a kernel driver by service name. Requires Administrator."""
    try:
        win32serviceutil.StopService(driver_name)
        return json.dumps({"status": "stopped", "driver": driver_name})
    except pywintypes.error as e:
        return _json_error(f"Failed to unload driver '{driver_name}': {e.strerror}")


@mcp.tool()
def read_kernel_memory(address: str, size: int = 64) -> str:
    """Read kernel memory — requires a kernel driver (KProcessHacker.sys). Not available from user mode."""
    return _json_error("Direct kernel memory reading requires a signed kernel driver (e.g. KProcessHacker.sys). "
                       "This cannot be done from user mode. Use WinDbg kernel debugging instead.")


@mcp.tool()
def list_handles(pid: int, type_filter: str = "") -> str:
    """Enumerate handles for a process via NtQuerySystemInformation. type_filter: File|Key|Mutant|Event|etc."""
    _ensure_debug_privilege()
    buf_size = 0x100000
    while buf_size <= 0x4000000:
        buf = ctypes.create_string_buffer(buf_size)
        ret_len = ctypes.c_ulong(0)
        status = ntdll.NtQuerySystemInformation(SystemHandleInformation, buf, buf_size, ctypes.byref(ret_len))
        if (status & 0xFFFFFFFF) == STATUS_INFO_LENGTH_MISMATCH:
            buf_size *= 2
            continue
        if status < 0:
            return _json_error(f"NtQuerySystemInformation failed: 0x{status & 0xFFFFFFFF:08X}. Requires Administrator.")
        break
    else:
        return _json_error("Buffer too large for handle enumeration")

    type_names = {2: "Type", 3: "Directory", 4: "SymbolicLink", 5: "Token", 6: "Job",
                  7: "Process", 8: "Thread", 9: "Partition", 11: "Event", 12: "Mutant",
                  13: "Callback", 14: "Semaphore", 15: "Timer", 16: "IRTimer",
                  30: "File", 35: "Section", 37: "Key", 39: "ALPC Port"}

    count = ctypes.c_ulong.from_buffer_copy(buf, 0).value
    entry_offset = ctypes.sizeof(ctypes.c_ulong)
    entry_size = ctypes.sizeof(SYSTEM_HANDLE_TABLE_ENTRY)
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
        handles.append({"handle": f"0x{entry.HandleValue:04X}", "type": type_name, "type_index": entry.ObjectType,
                        "object": f"0x{entry.Object or 0:016X}", "access": f"0x{entry.GrantedAccess:08X}"})
        if len(handles) >= 500:
            break
    return json.dumps({"pid": pid, "handle_count": len(handles), "handles": handles}, indent=2)


@mcp.tool()
def object_manager_browse(path: str = "\\") -> str:
    """Browse the Windows Object Manager namespace. Requires Administrator."""
    DIRECTORY_QUERY = 0x0001
    obj_name = UNICODE_STRING()
    obj_name.Buffer = path
    obj_name.Length = len(path) * 2
    obj_name.MaximumLength = (len(path) + 1) * 2
    oa = OBJECT_ATTRIBUTES()
    oa.Length = ctypes.sizeof(oa)
    oa.ObjectName = ctypes.pointer(obj_name)
    oa.Attributes = 0x40
    handle = ctypes.c_void_p()
    status = ntdll.NtOpenDirectoryObject(ctypes.byref(handle), DIRECTORY_QUERY, ctypes.byref(oa))
    if status < 0:
        return _json_error(f"Cannot open directory '{path}': NTSTATUS 0x{status & 0xFFFFFFFF:08X}. Requires Administrator.")
    entries = []
    buf = ctypes.create_string_buffer(8192)
    context = ctypes.c_ulong(0)
    ret_len = ctypes.c_ulong(0)
    while True:
        status = ntdll.NtQueryDirectoryObject(handle, buf, 8192, False, context.value == 0, ctypes.byref(context), ctypes.byref(ret_len))
        if status < 0:
            break
        offset = 0
        while offset + ctypes.sizeof(OBJECT_DIRECTORY_INFORMATION) <= ret_len.value:
            info = OBJECT_DIRECTORY_INFORMATION.from_buffer_copy(buf, offset)
            if not info.Name.Buffer:
                break
            entries.append({"name": info.Name.Buffer, "type": info.TypeName.Buffer or "Unknown"})
            offset += ctypes.sizeof(OBJECT_DIRECTORY_INFORMATION)
        if len(entries) >= 500:
            break
    ntdll.NtClose(handle)
    return json.dumps({"path": path, "entry_count": len(entries), "entries": entries}, indent=2)


# ############################################################
# TOOLS — Threads
# ############################################################

@mcp.tool()
def list_threads(pid: int) -> str:
    """List all threads with CPU times."""
    try:
        proc = psutil.Process(pid)
        threads = proc.threads()
        results = [{"thread_id": t.id, "user_time_sec": round(t.user_time, 3),
                     "system_time_sec": round(t.system_time, 3),
                     "total_time_sec": round(t.user_time + t.system_time, 3)} for t in threads]
        results.sort(key=lambda x: x["total_time_sec"], reverse=True)
        return json.dumps({"pid": pid, "name": proc.name(), "thread_count": len(results), "threads": results}, indent=2)
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid}")


@mcp.tool()
def suspend_thread(thread_id: int) -> str:
    """Suspend a specific thread."""
    _ensure_debug_privilege()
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
    """Resume a suspended thread."""
    handle = kernel32.OpenThread(THREAD_SUSPEND_RESUME, False, thread_id)
    if not handle:
        return _json_error(f"Cannot open thread {thread_id}")
    result = kernel32.ResumeThread(handle)
    kernel32.CloseHandle(handle)
    if result == 0xFFFFFFFF:
        return _json_error(f"Failed to resume thread {thread_id}")
    return json.dumps({"status": "resumed", "thread_id": thread_id, "previous_suspend_count": result})


@mcp.tool()
def kill_thread(thread_id: int, exit_code: int = 1) -> str:
    """Terminate a thread. WARNING: can crash the target process."""
    _ensure_debug_privilege()
    handle = kernel32.OpenThread(THREAD_TERMINATE, False, thread_id)
    if not handle:
        return _json_error(f"Cannot open thread {thread_id}")
    result = kernel32.TerminateThread(handle, exit_code)
    kernel32.CloseHandle(handle)
    if not result:
        return _json_error(f"Failed to terminate thread {thread_id}")
    return json.dumps({"status": "terminated", "thread_id": thread_id, "exit_code": exit_code})


@mcp.tool()
def thread_stack_trace(pid: int, thread_id: int) -> str:
    """Capture CPU registers + walk stack frames for a thread. Requires Administrator."""
    _ensure_debug_privilege()
    meta_result = _run_ps(
        f"$proc = Get-Process -Id {pid} -ErrorAction Stop; "
        f"$t = $proc.Threads | Where-Object {{ $_.Id -eq {thread_id} }} | Select-Object -First 1; "
        f"if ($t) {{ ConvertTo-Json @{{ state=$t.ThreadState.ToString(); "
        f"wait_reason=$(if($t.ThreadState -eq 'Wait'){{$t.WaitReason.ToString()}}else{{'N/A'}}); "
        f"start_address='0x'+$t.StartAddress.ToString('X'); priority=$t.PriorityLevel.ToString(); "
        f"base_priority=$t.BasePriority }} -Depth 3 }} "
        f"else {{ ConvertTo-Json @{{error='Thread not found'}} }}")
    meta = {}
    if meta_result.stdout and meta_result.stdout.strip():
        try:
            meta = json.loads(meta_result.stdout)
        except json.JSONDecodeError:
            pass

    th = kernel32.OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, False, thread_id)
    registers = {}
    frames = []
    if th:
        kernel32.SuspendThread(th)
        ctx_buf = ctypes.create_string_buffer(1232)
        struct.pack_into("<I", ctx_buf, 48, CONTEXT_FULL)
        ok = kernel32.GetThreadContext(th, ctx_buf)
        if ok:
            rip = struct.unpack_from("<Q", ctx_buf, 248)[0]
            rsp = struct.unpack_from("<Q", ctx_buf, 152)[0]
            rbp = struct.unpack_from("<Q", ctx_buf, 160)[0]
            registers = {"rip": f"0x{rip:016X}", "rsp": f"0x{rsp:016X}", "rbp": f"0x{rbp:016X}",
                         "rax": f"0x{struct.unpack_from('<Q', ctx_buf, 120)[0]:016X}",
                         "rcx": f"0x{struct.unpack_from('<Q', ctx_buf, 136)[0]:016X}",
                         "rdx": f"0x{struct.unpack_from('<Q', ctx_buf, 144)[0]:016X}"}
            frames = [{"frame": 0, "address": _addr_to_module_str(pid, rip)}]
            proc_handle = kernel32.OpenProcess(PROCESS_VM_READ, False, pid)
            if proc_handle:
                current_rbp = rbp
                for i in range(1, 32):
                    if current_rbp == 0 or current_rbp % 8 != 0:
                        break
                    buf = ctypes.create_string_buffer(16)
                    br = ctypes.c_size_t(0)
                    if not kernel32.ReadProcessMemory(proc_handle, ctypes.c_void_p(current_rbp), buf, 16, ctypes.byref(br)) or br.value < 16:
                        break
                    next_rbp, ret_addr = struct.unpack_from("<QQ", buf, 0)
                    if ret_addr == 0:
                        break
                    frames.append({"frame": i, "address": _addr_to_module_str(pid, ret_addr)})
                    current_rbp = next_rbp
                kernel32.CloseHandle(proc_handle)
        kernel32.ResumeThread(th)
        kernel32.CloseHandle(th)

    result = {"pid": pid, "thread_id": thread_id}
    result.update(meta)
    if registers:
        result["registers"] = registers
    if frames:
        result["stack_frames"] = frames
    elif not registers:
        result["note"] = "Could not capture thread context — requires Administrator with debug privileges"
    return json.dumps(result, indent=2)


@mcp.tool()
def thread_cpu_usage(pid: int, interval: float = 1.0) -> str:
    """Measure per-thread CPU usage over an interval."""
    try:
        proc = psutil.Process(pid)
        t1 = {t.id: (t.user_time, t.system_time) for t in proc.threads()}
        time.sleep(min(interval, 5.0))
        t2 = {t.id: (t.user_time, t.system_time) for t in proc.threads()}
        results = []
        for tid, (u2, s2) in t2.items():
            u1, s1 = t1.get(tid, (u2, s2))
            total = (u2 - u1) + (s2 - s1)
            if total > 0:
                results.append({"thread_id": tid, "cpu_time_sec": round(total, 4)})
        results.sort(key=lambda x: x["cpu_time_sec"], reverse=True)
        return json.dumps({"pid": pid, "interval_sec": interval, "active_threads": results[:50]}, indent=2)
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid}")


# ############################################################
# TOOLS — Memory (original + enhanced)
# ############################################################

@mcp.tool()
def memory_map(pid: int, limit: int = 100) -> str:
    """List virtual memory regions of a process."""
    _ensure_debug_privilege()
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid} — requires Administrator")
    regions = []
    address = 0
    mbi = MEMORY_BASIC_INFORMATION()
    while len(regions) < limit:
        ret = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if ret == 0:
            break
        base = mbi.BaseAddress or 0
        regions.append({"base_address": f"0x{base:016X}", "size_bytes": mbi.RegionSize, "size_kb": round(mbi.RegionSize / 1024, 1),
                        "state": STATE_FLAGS.get(mbi.State, f"0x{mbi.State:X}"),
                        "protect": PROTECTION_FLAGS.get(mbi.Protect & 0xFF, f"0x{mbi.Protect:X}"),
                        "type": TYPE_FLAGS.get(mbi.Type, f"0x{mbi.Type:X}" if mbi.Type else "NONE")})
        address = base + mbi.RegionSize
        if address <= base:
            break
    kernel32.CloseHandle(handle)
    return json.dumps({"pid": pid, "region_count": len(regions), "regions": regions}, indent=2)


@mcp.tool()
def read_process_memory(pid: int, address: str, size: int = 256) -> str:
    """Read memory. address: hex, decimal, or 'module+0xOFFSET'. Max 4096 bytes. Returns hex dump + ASCII."""
    _ensure_debug_privilege()
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    size = min(size, 4096)
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid} — requires Administrator")
    buf = ctypes.create_string_buffer(size)
    br = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(br))
    kernel32.CloseHandle(handle)
    if not ok:
        return _json_error(f"Failed to read memory at 0x{addr:X}")
    data = buf.raw[:br.value]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"0x{addr+i:016X}  {hex_part:<48}  {ascii_part}")
    return json.dumps({"pid": pid, "address": f"0x{addr:016X}", "module_address": _addr_to_module_str(pid, addr),
                       "bytes_read": br.value, "hex_dump": lines}, indent=2)


@mcp.tool()
def write_process_memory(pid: int, address: str, hex_data: str) -> str:
    """Write bytes. address supports module expressions. DANGEROUS — can crash processes."""
    _ensure_debug_privilege()
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    try:
        data = bytes.fromhex(hex_data.replace(" ", ""))
    except ValueError:
        return _json_error("hex_data must be valid hex bytes, e.g. '90 90 90'")
    if len(data) > 4096:
        return _json_error("Max write size is 4096 bytes")
    handle = kernel32.OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid} — requires Administrator")
    bw = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(handle, ctypes.c_void_p(addr), data, len(data), ctypes.byref(bw))
    kernel32.CloseHandle(handle)
    if not ok:
        return _json_error(f"Failed to write memory at 0x{addr:X}")
    return json.dumps({"status": "written", "pid": pid, "address": f"0x{addr:016X}", "bytes_written": bw.value})


@mcp.tool()
def memory_protection(pid: int, address: str) -> str:
    """Get memory protection flags for an address."""
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    mbi = MEMORY_BASIC_INFORMATION()
    ret = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi))
    kernel32.CloseHandle(handle)
    if ret == 0:
        return _json_error(f"Failed to query memory at 0x{addr:X}")
    return json.dumps({"address": f"0x{addr:016X}", "base_address": f"0x{(mbi.BaseAddress or 0):016X}",
                       "region_size": mbi.RegionSize,
                       "state": STATE_FLAGS.get(mbi.State, f"0x{mbi.State:X}"),
                       "current_protect": PROTECTION_FLAGS.get(mbi.Protect & 0xFF, f"0x{mbi.Protect:X}"),
                       "allocation_protect": PROTECTION_FLAGS.get(mbi.AllocationProtect & 0xFF, f"0x{mbi.AllocationProtect:X}"),
                       "type": TYPE_FLAGS.get(mbi.Type, f"0x{mbi.Type:X}" if mbi.Type else "NONE"),
                       "guard": bool(mbi.Protect & 0x100)}, indent=2)


@mcp.tool()
def heap_info(pid: int) -> str:
    """Enumerate heaps for a process via Toolhelp32."""
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, pid)
    if snapshot is None or snapshot == ctypes.wintypes.HANDLE(-1).value:
        try:
            proc = psutil.Process(pid)
            mem = proc.memory_info()
            return json.dumps({"pid": pid, "name": proc.name(),
                               "note": "Heap32 snapshot failed. Showing memory stats instead.",
                               "rss_mb": round(mem.rss / 1048576, 2), "vms_mb": round(mem.vms / 1048576, 2)}, indent=2)
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            return _json_error(str(e))
    heaps = []
    hl = HEAPLIST32()
    hl.dwSize = ctypes.sizeof(hl)
    if kernel32.Heap32ListFirst(snapshot, ctypes.byref(hl)):
        while True:
            heap = {"heap_id": f"0x{hl.th32HeapID:X}", "is_default": bool(hl.dwFlags & 1), "blocks": []}
            he = HEAPENTRY32()
            he.dwSize = ctypes.sizeof(he)
            block_count = 0
            total_size = 0
            if kernel32.Heap32First(ctypes.byref(he), hl.th32ProcessID, hl.th32HeapID):
                while block_count < 20:
                    total_size += he.dwBlockSize
                    if block_count < 5:
                        heap["blocks"].append({"address": f"0x{he.dwAddress:016X}", "size": he.dwBlockSize})
                    block_count += 1
                    he.dwSize = ctypes.sizeof(he)
                    if not kernel32.Heap32Next(ctypes.byref(he)):
                        break
            heap["block_count_sampled"] = block_count
            heap["total_size_sampled_kb"] = round(total_size / 1024, 1)
            heaps.append(heap)
            hl.dwSize = ctypes.sizeof(hl)
            if not kernel32.Heap32ListNext(snapshot, ctypes.byref(hl)):
                break
    kernel32.CloseHandle(snapshot)
    return json.dumps({"pid": pid, "heap_count": len(heaps), "heaps": heaps}, indent=2)


# ############################################################
# TOOLS — Services
# ############################################################

@mcp.tool()
def list_services(state_filter: str = "all") -> str:
    """List Windows services. state_filter: all|running|stopped."""
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE)
        state = {"running": win32service.SERVICE_ACTIVE, "stopped": win32service.SERVICE_INACTIVE}.get(state_filter, win32service.SERVICE_STATE_ALL)
        services = win32service.EnumServicesStatusEx(scm, win32service.SERVICE_WIN32, state, None)
        win32service.CloseServiceHandle(scm)
        state_map = {1: "stopped", 2: "start_pending", 3: "stop_pending", 4: "running", 5: "continue_pending", 6: "pause_pending", 7: "paused"}
        results = [{"name": s["ServiceName"], "display_name": s["DisplayName"],
                    "status": state_map.get(s["CurrentState"], str(s["CurrentState"])), "pid": s.get("ProcessId", 0)} for s in services]
        results.sort(key=lambda x: x["name"].lower())
        return json.dumps(results, indent=2)
    except pywintypes.error as e:
        return _json_error(f"Failed to enumerate services: {e.strerror}")


@mcp.tool()
def get_service(service_name: str) -> str:
    """Get detailed service info."""
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CONNECT)
        h = win32service.OpenService(scm, service_name, win32service.SERVICE_QUERY_STATUS | win32service.SERVICE_QUERY_CONFIG)
        status = win32service.QueryServiceStatusEx(h)
        config = win32service.QueryServiceConfig(h)
        win32service.CloseServiceHandle(h)
        win32service.CloseServiceHandle(scm)
        return json.dumps({"name": service_name, "display_name": config[1], "binary_path": config[3],
                           "start_type": {0:"boot",1:"system",2:"automatic",3:"manual",4:"disabled"}.get(config[2], str(config[2])),
                           "account": config[7],
                           "status": {1:"stopped",2:"start_pending",3:"stop_pending",4:"running",5:"continue_pending",6:"pause_pending",7:"paused"}.get(status["CurrentState"], str(status["CurrentState"])),
                           "pid": status.get("ProcessId", 0), "dependencies": config[6] or []}, indent=2)
    except pywintypes.error as e:
        return _json_error(f"Failed to query service '{service_name}': {e.strerror}")


@mcp.tool()
def start_service(service_name: str) -> str:
    """Start a Windows service."""
    try:
        win32serviceutil.StartService(service_name)
        return json.dumps({"status": "started", "service": service_name})
    except pywintypes.error as e:
        return _json_error(f"Failed to start '{service_name}': {e.strerror}")


@mcp.tool()
def stop_service(service_name: str) -> str:
    """Stop a Windows service."""
    try:
        win32serviceutil.StopService(service_name)
        return json.dumps({"status": "stopped", "service": service_name})
    except pywintypes.error as e:
        return _json_error(f"Failed to stop '{service_name}': {e.strerror}")


@mcp.tool()
def restart_service(service_name: str) -> str:
    """Restart a Windows service."""
    try:
        win32serviceutil.RestartService(service_name)
        return json.dumps({"status": "restarted", "service": service_name})
    except pywintypes.error as e:
        return _json_error(f"Failed to restart '{service_name}': {e.strerror}")


@mcp.tool()
def create_service(service_name: str, display_name: str, binary_path: str, start_type: str = "manual") -> str:
    """Create a new Windows service."""
    start_map = {"auto": win32service.SERVICE_AUTO_START, "manual": win32service.SERVICE_DEMAND_START, "disabled": win32service.SERVICE_DISABLED}
    if start_type not in start_map:
        return _json_error(f"Invalid start_type. Use: {', '.join(start_map.keys())}")
    try:
        scm = win32service.OpenSCManager(None, None, win32service.SC_MANAGER_CREATE_SERVICE)
        svc = win32service.CreateService(scm, service_name, display_name, win32service.SERVICE_ALL_ACCESS,
                                          win32service.SERVICE_WIN32_OWN_PROCESS, start_map[start_type],
                                          win32service.SERVICE_ERROR_NORMAL, binary_path, None, 0, None, None, None)
        win32service.CloseServiceHandle(svc)
        win32service.CloseServiceHandle(scm)
        return json.dumps({"status": "created", "service": service_name})
    except pywintypes.error as e:
        return _json_error(f"Failed to create service: {e.strerror}")


@mcp.tool()
def delete_service(service_name: str) -> str:
    """Delete a Windows service."""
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
    """Show service dependencies (what it depends on and what depends on it)."""
    result = _run_ps(f"$svc = Get-Service '{service_name}' -ErrorAction Stop; "
                     f"ConvertTo-Json @{{ name=$svc.Name; display_name=$svc.DisplayName; status=$svc.Status.ToString(); "
                     f"depends_on=@($svc.ServicesDependedOn | ForEach-Object {{ @{{name=$_.Name; status=$_.Status.ToString()}} }}); "
                     f"depended_by=@($svc.DependentServices | ForEach-Object {{ @{{name=$_.Name; status=$_.Status.ToString()}} }}) }} -Depth 4")
    if result.stdout and result.stdout.strip():
        return result.stdout
    return _json_error(f"Failed to get dependencies for '{service_name}'")


# ############################################################
# TOOLS — DLLs / Modules
# ############################################################

@mcp.tool()
def list_modules(pid: int) -> str:
    """List loaded DLLs/modules with base address and size."""
    modules = _get_modules_cached(pid)
    if not modules:
        return _json_error(f"Cannot enumerate modules for PID {pid}")
    result = [{"name": m["name"], "path": m["path"], "base_address": f"0x{m['base']:016X}",
               "size_bytes": m["size"], "size_kb": round(m["size"] / 1024, 1)} for m in modules]
    return json.dumps({"pid": pid, "module_count": len(result), "modules": result}, indent=2)


@mcp.tool()
def module_base(pid: int, name: str) -> str:
    """Get the base address of a loaded module by name (case-insensitive)."""
    modules = _get_modules_cached(pid)
    for mod in modules:
        if mod["name"].lower() == name.lower():
            return json.dumps({"pid": pid, "module": mod["name"], "base": f"0x{mod['base']:016X}", "size": mod["size"]})
    return _json_error(f"Module '{name}' not found in PID {pid}")


# ############################################################
# TOOLS — Environment, Tokens, GPU, Disk, Windows, ETW (compact)
# ############################################################

@mcp.tool()
def process_environment(pid: int) -> str:
    """Get environment variables of a process."""
    try:
        proc = psutil.Process(pid)
        return json.dumps({"pid": pid, "name": proc.name(), "environment": dict(sorted(proc.environ().items()))}, indent=2)
    except psutil.NoSuchProcess:
        return _json_error(f"No process with PID {pid}")
    except psutil.AccessDenied:
        return _json_error(f"Access denied for PID {pid}")


@mcp.tool()
def process_token_info(pid: int) -> str:
    """Inspect security token: user, groups, privileges, integrity level."""
    try:
        handle = win32api.OpenProcess(PROCESS_QUERY_INFORMATION, False, pid)
    except pywintypes.error as e:
        return _json_error(f"Cannot open process {pid}: {e.strerror}")
    try:
        token = win32security.OpenProcessToken(handle, TOKEN_QUERY)
        user_sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
        user_name, domain, _ = win32security.LookupAccountSid(None, user_sid)
        privs = win32security.GetTokenInformation(token, win32security.TokenPrivileges)
        priv_list = []
        for luid, attr in privs:
            try:
                priv_list.append({"name": win32security.LookupPrivilegeName(None, luid), "enabled": bool(attr & SE_PRIVILEGE_ENABLED)})
            except pywintypes.error:
                continue
        groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
        group_list = []
        for gsid, attr in groups:
            try:
                gn, gd, _ = win32security.LookupAccountSid(None, gsid)
                group_list.append({"name": f"{gd}\\{gn}"})
            except pywintypes.error:
                group_list.append({"sid": str(gsid)})
        win32api.CloseHandle(handle)
        return json.dumps({"pid": pid, "user": f"{domain}\\{user_name}", "privileges": priv_list, "groups": group_list[:30]}, indent=2)
    except pywintypes.error as e:
        win32api.CloseHandle(handle)
        return _json_error(f"Failed to query token: {e.strerror}")


@mcp.tool()
def gpu_usage(pid: int = 0) -> str:
    """Get GPU usage. pid=0 for system-wide."""
    if pid:
        cmd = (f"$c = Get-Counter '\\GPU Engine(pid_{pid}*)\\Utilization Percentage' -ErrorAction SilentlyContinue; "
               f"if ($c) {{ $s = $c.CounterSamples | Where-Object {{ $_.CookedValue -gt 0 }} | "
               f"ForEach-Object {{ @{{path=$_.Path; value=[math]::Round($_.CookedValue,2)}} }}; "
               f"ConvertTo-Json @{{pid={pid}; gpu_engines=@($s)}} -Depth 3 }} "
               f"else {{ ConvertTo-Json @{{pid={pid}; error='No GPU counters'}} }}")
    else:
        cmd = ("$a = Get-CimInstance Win32_VideoController | Select-Object Name, AdapterRAM, DriverVersion; "
               "ConvertTo-Json @{adapters=@($a)} -Depth 4")
    result = _run_ps(cmd, timeout=15)
    return result.stdout.strip() if result.stdout and result.stdout.strip() else _json_error("Failed to query GPU")


@mcp.tool()
def disk_io(pid: int = 0) -> str:
    """Get disk I/O counters. pid=0 for system-wide."""
    if pid:
        try:
            proc = psutil.Process(pid)
            io = proc.io_counters()
            return json.dumps({"pid": pid, "name": proc.name(), "read_mb": round(io.read_bytes / 1048576, 2),
                               "write_mb": round(io.write_bytes / 1048576, 2), "read_count": io.read_count, "write_count": io.write_count}, indent=2)
        except psutil.NoSuchProcess:
            return _json_error(f"No process with PID {pid}")
        except psutil.AccessDenied:
            return _json_error(f"Access denied for PID {pid}")
    c = psutil.disk_io_counters()
    return json.dumps({"read_mb": round(c.read_bytes / 1048576, 2), "write_mb": round(c.write_bytes / 1048576, 2),
                       "read_count": c.read_count, "write_count": c.write_count}, indent=2)


@mcp.tool()
def list_windows(pid: int = 0, visible_only: bool = True) -> str:
    """List windows (HWNDs)."""
    import win32gui
    windows = []
    def cb(hwnd, _):
        if visible_only and not win32gui.IsWindowVisible(hwnd):
            return
        try:
            _, wpid = win32process.GetWindowThreadProcessId(hwnd)
            if pid and wpid != pid:
                return
            title = win32gui.GetWindowText(hwnd)
            if title:
                windows.append({"hwnd": f"0x{hwnd:08X}", "pid": wpid, "title": title, "class": win32gui.GetClassName(hwnd)})
        except Exception:
            pass
    win32gui.EnumWindows(cb, None)
    return json.dumps({"count": len(windows), "windows": windows[:200]}, indent=2)


@mcp.tool()
def etw_sessions() -> str:
    """List active ETW trace sessions."""
    result = _run_ps("Get-EtwTraceSession | Select-Object Name, LogFileName, BufferSize | ConvertTo-Json -Depth 3")
    if result.stdout and result.stdout.strip():
        return result.stdout
    r2 = subprocess.run(["logman", "query", "-ets"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
    return json.dumps({"raw_output": r2.stdout})


@mcp.tool()
def etw_providers(search: str = "") -> str:
    """List or search ETW providers."""
    cmd = f"logman query providers | Select-String -Pattern '{search}' | Select-Object -First 50 Line" if search else "logman query providers | Select-Object -First 100"
    result = _run_ps(cmd, timeout=15)
    lines = [l.strip() for l in (result.stdout or "").split("\n") if l.strip()]
    providers = []
    for line in lines:
        parts = line.split("{")
        if len(parts) >= 2:
            providers.append({"name": parts[0].strip(), "guid": "{" + parts[1].strip().rstrip("}") + "}"})
    return json.dumps({"count": len(providers), "providers": providers}, indent=2)


@mcp.tool()
def etw_start_trace(session_name: str, provider_guid: str, log_file: str = "") -> str:
    """Start an ETW trace session."""
    cmd = ["logman", "create", "trace", session_name, "-p", provider_guid, "-ets"]
    if log_file:
        cmd.extend(["-o", log_file])
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
    return json.dumps({"status": "started", "session": session_name}) if r.returncode == 0 else _json_error(f"Failed: {r.stderr.strip() or r.stdout.strip()}")


@mcp.tool()
def etw_stop_trace(session_name: str) -> str:
    """Stop an ETW trace session."""
    r = subprocess.run(["logman", "stop", session_name, "-ets"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
    return json.dumps({"status": "stopped", "session": session_name}) if r.returncode == 0 else _json_error(f"Failed: {r.stderr.strip()}")


# ############################################################
# P0 — NEW: Address resolution tool
# ############################################################

@mcp.tool()
def resolve_address(pid: int, expression: str) -> str:
    """Resolve an address expression to an absolute address. Supports: hex (0x...), decimal, 'module.exe+0xOFFSET', 'base+0x120'."""
    addr, err = _resolve_addr(pid, expression)
    if err:
        return _json_error(err)
    return json.dumps({"expression": expression, "address": f"0x{addr:016X}", "module_relative": _addr_to_module_str(pid, addr)})


# ############################################################
# P0 — NEW: Pointer chains
# ############################################################

@mcp.tool()
def resolve_pointer(pid: int, base_expr: str, offsets: str, pointer_size: int = 0) -> str:
    """Resolve a pointer chain (CE-style). offsets: JSON array of hex/dec offsets, e.g. '[\"0x10\", \"0x8\", \"0x40\"]'.
    Reads pointer at base, then for each offset: ptr = read(ptr + offset). Returns final address + chain trace."""
    _ensure_debug_privilege()
    base, err = _resolve_addr(pid, base_expr)
    if err:
        return _json_error(err)
    try:
        offset_list = json.loads(offsets)
    except json.JSONDecodeError:
        return _json_error("offsets must be a JSON array, e.g. '[\"0x10\", \"0x8\"]'")
    ps = pointer_size if pointer_size in (4, 8) else _pointer_size(pid)
    fmt = "<I" if ps == 4 else "<Q"
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")

    chain = [{"step": "base", "expression": base_expr, "address": f"0x{base:016X}"}]
    current = base

    for i, off_raw in enumerate(offset_list):
        off = int(off_raw, 16) if isinstance(off_raw, str) and off_raw.lower().startswith("0x") else int(off_raw)
        read_addr = current + off if i > 0 or True else current
        # For the first offset and all but the last: dereference
        if i < len(offset_list) - 1:
            # Read pointer at current + offset
            read_at = current + off
            buf = ctypes.create_string_buffer(ps)
            br = ctypes.c_size_t(0)
            ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(read_at), buf, ps, ctypes.byref(br))
            if not ok or br.value < ps:
                kernel32.CloseHandle(handle)
                chain.append({"step": f"offset[{i}]", "offset": f"0x{off:X}", "read_at": f"0x{read_at:016X}", "error": "unreadable"})
                return json.dumps({"status": "failed", "chain": chain, "failed_at_step": i}, indent=2)
            ptr = struct.unpack(fmt, buf.raw[:ps])[0]
            chain.append({"step": f"deref[{i}]", "offset": f"0x{off:X}", "read_at": f"0x{read_at:016X}",
                          "value": f"0x{ptr:016X}", "module": _addr_to_module_str(pid, ptr)})
            current = ptr
        else:
            # Last offset: just add, don't dereference
            final = current + off
            chain.append({"step": "final", "offset": f"0x{off:X}", "address": f"0x{final:016X}",
                          "module": _addr_to_module_str(pid, final)})
            current = final

    kernel32.CloseHandle(handle)
    return json.dumps({"status": "resolved", "final_address": f"0x{current:016X}",
                       "module_address": _addr_to_module_str(pid, current), "chain": chain}, indent=2)


# ############################################################
# P0 — NEW: Enhanced scanning
# ############################################################

@mcp.tool()
def memory_scan_value(pid: int, value_type: str, value: str, max_results: int = 5000, offset: int = 0,
                      module: str = "", region_type: str = "all", protection: str = "all", alignment: int = 1) -> str:
    """Scan process memory for a value. value_type: byte|int16|int32|int64|uint16|uint32|uint64|float|double|string|bytes.
    module: restrict to module. region_type: all|image|mapped|private. protection: all|readable|writable|executable. alignment: 1|2|4|8."""
    packed = _pack_value(value_type, value, pid)
    if packed is None:
        return _json_error(f"Cannot pack value '{value}' as {value_type}")
    sig_len = len(packed)

    def scan_fn(base, data, align):
        found = []
        start = 0
        while True:
            idx = data.find(packed, start)
            if idx == -1:
                break
            addr = base + idx
            if align > 1 and addr % align != 0:
                start = idx + 1
                continue
            found.append({"address": f"0x{addr:016X}", "module": _addr_to_module_str(pid, addr)})
            start = idx + 1
        return found

    result, err = _scan_regions(pid, scan_fn, max_results + offset, overlap=sig_len - 1,
                                 module_filter=module, region_type=region_type, protection=protection, alignment=alignment)
    if err:
        return _json_error(err)
    matches = result["matches"][offset:]
    return json.dumps({"pid": pid, "value_type": value_type, "value": value,
                       "total_found": result["total_found"], "returned": len(matches),
                       "truncated": result["truncated"], "matches": matches[:max_results]}, indent=2)


@mcp.tool()
def memory_scan_pattern(pid: int, pattern: str, max_results: int = 5000, offset: int = 0,
                        module: str = "", region_type: str = "all", protection: str = "all", alignment: int = 1) -> str:
    """Scan for a byte pattern with wildcards. Pattern: 'E8 ?? ?? ?? ?? 48 8B'. Supports nibble wildcards: '4?'. Fast regex engine."""
    compiled, err = _compile_pattern(pattern)
    if err:
        return _json_error(err)
    sig_len = len(pattern.strip().split())

    def scan_fn(base, data, align):
        found = []
        for m in compiled.finditer(data):
            addr = base + m.start()
            if align > 1 and addr % align != 0:
                continue
            context = data[m.start():m.start() + min(32, len(data) - m.start())]
            found.append({"address": f"0x{addr:016X}", "module": _addr_to_module_str(pid, addr),
                          "hex": " ".join(f"{b:02X}" for b in context[:sig_len + 8])})
        return found

    result, err = _scan_regions(pid, scan_fn, max_results + offset, overlap=sig_len - 1,
                                 module_filter=module, region_type=region_type, protection=protection, alignment=alignment)
    if err:
        return _json_error(err)
    matches = result["matches"][offset:]
    return json.dumps({"pid": pid, "pattern": pattern, "total_found": result["total_found"],
                       "returned": len(matches), "truncated": result["truncated"], "matches": matches[:max_results]}, indent=2)


@mcp.tool()
def memory_strings(pid: int, min_length: int = 4, max_results: int = 200, encoding: str = "both",
                   module: str = "", region_type: str = "all") -> str:
    """Extract readable strings from process memory. encoding: ascii|unicode|both."""
    min_length = max(min_length, 3)
    ascii_pat = re.compile(rb'[\x20-\x7E]{' + str(min_length).encode() + rb',}')
    unicode_pat = re.compile(rb'(?:[\x20-\x7E]\x00){' + str(min_length).encode() + rb',}')

    def scan_fn(base, data, _align):
        found = []
        if encoding in ("ascii", "both"):
            for m in ascii_pat.finditer(data):
                found.append({"address": f"0x{base + m.start():016X}", "encoding": "ascii", "string": m.group().decode("ascii")[:200]})
        if encoding in ("unicode", "both"):
            for m in unicode_pat.finditer(data):
                found.append({"address": f"0x{base + m.start():016X}", "encoding": "unicode", "string": m.group().decode("utf-16-le")[:200]})
        return found

    result, err = _scan_regions(pid, scan_fn, max_results, module_filter=module, region_type=region_type)
    if err:
        return _json_error(err)
    return json.dumps({"pid": pid, "string_count": result["total_found"], "strings": result["matches"]}, indent=2)


@mcp.tool()
def memory_scan_changed(pid: int, addresses_json: str, value_type: str = "int32") -> str:
    """Re-scan addresses to see current values. addresses_json: JSON array of hex addresses."""
    try:
        addresses = json.loads(addresses_json)
    except json.JSONDecodeError:
        return _json_error("addresses_json must be a JSON array of hex strings")
    _ensure_debug_privilege()
    vs = _value_size(value_type, pid) or 8
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    results = []
    for a in addresses[:500]:
        try:
            addr = int(a, 16)
        except ValueError:
            continue
        buf = ctypes.create_string_buffer(vs)
        br = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, vs, ctypes.byref(br))
        if ok and br.value >= vs:
            results.append({"address": a, "value": _unpack_value(value_type, buf.raw[:vs], pid)})
        else:
            results.append({"address": a, "error": "unreadable"})
    kernel32.CloseHandle(handle)
    return json.dumps({"pid": pid, "results": results}, indent=2)


@mcp.tool()
def read_memory_many(pid: int, addresses_json: str, size: int = 8) -> str:
    """Batch read memory at multiple addresses. addresses_json: JSON array of address expressions."""
    try:
        addrs = json.loads(addresses_json)
    except json.JSONDecodeError:
        return _json_error("addresses_json must be a JSON array")
    _ensure_debug_privilege()
    size = min(size, 256)
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    results = []
    for expr in addrs[:200]:
        addr, err = _resolve_addr(pid, str(expr))
        if err:
            results.append({"address": expr, "error": err})
            continue
        buf = ctypes.create_string_buffer(size)
        br = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(br))
        if ok and br.value > 0:
            results.append({"address": f"0x{addr:016X}", "hex": " ".join(f"{b:02X}" for b in buf.raw[:br.value])})
        else:
            results.append({"address": f"0x{addr:016X}", "error": "unreadable"})
    kernel32.CloseHandle(handle)
    return json.dumps({"pid": pid, "results": results}, indent=2)


@mcp.tool()
def write_memory_many(pid: int, writes_json: str) -> str:
    """Batch write memory. writes_json: JSON array of {\"address\": \"...\", \"hex\": \"90 90\"}. DANGEROUS."""
    try:
        writes = json.loads(writes_json)
    except json.JSONDecodeError:
        return _json_error("writes_json must be a JSON array of {address, hex}")
    _ensure_debug_privilege()
    handle = kernel32.OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    results = []
    for w in writes[:100]:
        addr, err = _resolve_addr(pid, w.get("address", ""))
        if err:
            results.append({"address": w.get("address"), "error": err})
            continue
        try:
            data = bytes.fromhex(w.get("hex", "").replace(" ", ""))
        except ValueError:
            results.append({"address": w.get("address"), "error": "invalid hex"})
            continue
        bw = ctypes.c_size_t(0)
        ok = kernel32.WriteProcessMemory(handle, ctypes.c_void_p(addr), data, len(data), ctypes.byref(bw))
        results.append({"address": f"0x{addr:016X}", "status": "written" if ok else "failed", "bytes": bw.value})
    kernel32.CloseHandle(handle)
    return json.dumps({"pid": pid, "results": results}, indent=2)


# ############################################################
# P0 — NEW: Stateful scan sessions (Cheat Engine loop)
# ############################################################

@mcp.tool()
def scan_begin(pid: int, value_type: str, value: str, alignment: int = 1, module: str = "", protection: str = "all") -> str:
    """Start a new scan session (like CE first scan). Returns scan_id for use with scan_filter/scan_results/scan_end."""
    packed = _pack_value(value_type, value, pid)
    if packed is None:
        return _json_error(f"Cannot pack value '{value}' as {value_type}")
    sig_len = len(packed)
    scan_id = str(uuid.uuid4())[:8]
    session = ScanSession(scan_id, pid, value_type, alignment)
    _ensure_debug_privilege()

    def scan_fn(base, data, align):
        found = []
        start = 0
        while True:
            idx = data.find(packed, start)
            if idx == -1:
                break
            addr = base + idx
            if align > 1 and addr % align != 0:
                start = idx + 1
                continue
            found.append(addr)
            start = idx + 1
        return found

    # Custom scan to collect raw addresses + values
    handle = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")

    addresses = []
    values = []
    vs = _value_size(value_type, pid) or len(packed)
    address = 0
    mbi = MEMORY_BASIC_INFORMATION()

    while len(addresses) < MAX_SCAN_CANDIDATES:
        ret = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi))
        if ret == 0:
            break
        base = mbi.BaseAddress or 0
        size = mbi.RegionSize
        if mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) in READABLE_PROTECTIONS and size <= 0x10000000:
            chunk_size = min(0x100000, size)
            offset = 0
            while offset < size and len(addresses) < MAX_SCAN_CANDIDATES:
                read_size = min(chunk_size, size - offset)
                buf = ctypes.create_string_buffer(read_size)
                br = ctypes.c_size_t(0)
                ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(base + offset), buf, read_size, ctypes.byref(br))
                if ok and br.value > 0:
                    data = buf.raw[:br.value]
                    s = 0
                    while s < len(data) - sig_len + 1:
                        idx = data.find(packed, s)
                        if idx == -1:
                            break
                        addr = base + offset + idx
                        if alignment > 1 and addr % alignment != 0:
                            s = idx + 1
                            continue
                        addresses.append(addr)
                        val = _unpack_value(value_type, data[idx:idx+vs], pid) if vs > 0 else data[idx:idx+sig_len].hex()
                        values.append(val)
                        s = idx + 1
                offset += chunk_size
        address = base + size
        if address <= base:
            break

    kernel32.CloseHandle(handle)
    session.addresses = addresses
    session.values = values
    session.save()
    _scan_sessions[scan_id] = session
    return json.dumps({"scan_id": scan_id, "count": len(addresses),
                       "capped": len(addresses) >= MAX_SCAN_CANDIDATES})


@mcp.tool()
def scan_filter(scan_id: str, mode: str, value: str = "", value2: str = "", tolerance: float = 0.001) -> str:
    """Filter scan results. mode: exact|changed|unchanged|increased|decreased|between|unknown.
    For 'exact': value is the new value. For 'between': value and value2 are bounds."""
    session = _scan_sessions.get(scan_id)
    if not session:
        return _json_error(f"No scan session '{scan_id}'. Use scan_begin first.")
    _ensure_debug_privilege()
    vs = _value_size(session.value_type, session.pid) or 4
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, session.pid)
    if not handle:
        return _json_error(f"Cannot open process {session.pid}")

    new_addrs = []
    new_vals = []
    is_float = session.value_type in ("float", "double")
    target = None
    target2 = None
    if mode == "exact" and value:
        target = float(value) if is_float else int(value)
    if mode == "between":
        target = float(value) if is_float else int(value)
        target2 = float(value2) if is_float else int(value2)

    for i, addr in enumerate(session.addresses):
        buf = ctypes.create_string_buffer(vs)
        br = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, vs, ctypes.byref(br))
        if not ok or br.value < vs:
            continue
        current = _unpack_value(session.value_type, buf.raw[:vs], session.pid)
        if current is None:
            continue
        old = session.values[i] if i < len(session.values) else None

        keep = False
        if mode == "exact":
            if is_float:
                keep = abs(current - target) <= tolerance
            else:
                keep = current == target
        elif mode == "changed":
            if old is not None:
                if is_float:
                    keep = abs(current - old) > tolerance
                else:
                    keep = current != old
        elif mode == "unchanged":
            if old is not None:
                if is_float:
                    keep = abs(current - old) <= tolerance
                else:
                    keep = current == old
        elif mode == "increased":
            if old is not None:
                keep = current > old
        elif mode == "decreased":
            if old is not None:
                keep = current < old
        elif mode == "between":
            keep = target <= current <= target2
        elif mode == "unknown":
            keep = True

        if keep:
            new_addrs.append(addr)
            new_vals.append(current)

    kernel32.CloseHandle(handle)
    session.addresses = new_addrs
    session.values = new_vals
    session.save()
    return json.dumps({"scan_id": scan_id, "mode": mode, "remaining": len(new_addrs)})


@mcp.tool()
def scan_results(scan_id: str, limit: int = 100, offset: int = 0) -> str:
    """Get current scan results with addresses and values."""
    session = _scan_sessions.get(scan_id)
    if not session:
        return _json_error(f"No scan session '{scan_id}'")
    pid = session.pid
    results = []
    for i in range(offset, min(offset + limit, len(session.addresses))):
        addr = session.addresses[i]
        results.append({"address": f"0x{addr:016X}", "module": _addr_to_module_str(pid, addr), "value": session.values[i]})
    return json.dumps({"scan_id": scan_id, "total": len(session.addresses), "offset": offset, "results": results}, indent=2)


@mcp.tool()
def scan_end(scan_id: str) -> str:
    """End a scan session and free resources."""
    session = _scan_sessions.pop(scan_id, None)
    if session:
        session.cleanup()
        return json.dumps({"status": "ended", "scan_id": scan_id})
    return _json_error(f"No scan session '{scan_id}'")


# ############################################################
# P0 — NEW: Typed reads/writes, patching, privileges, freeze
# ############################################################

@mcp.tool()
def read_value(pid: int, address: str, value_type: str = "int32") -> str:
    """Read a typed value. value_type: byte|int16|int32|int64|uint16|uint32|uint64|float|double|string|ptr|bool. address supports module expressions."""
    _ensure_debug_privilege()
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    vs = _value_size(value_type, pid) or 256
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    buf = ctypes.create_string_buffer(vs)
    br = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, vs, ctypes.byref(br))
    kernel32.CloseHandle(handle)
    if not ok:
        return _json_error(f"Failed to read at 0x{addr:X}")
    val = _unpack_value(value_type, buf.raw[:br.value], pid)
    return json.dumps({"pid": pid, "address": f"0x{addr:016X}", "module": _addr_to_module_str(pid, addr),
                       "type": value_type, "value": val})


@mcp.tool()
def write_value(pid: int, address: str, value_type: str, value: str) -> str:
    """Write a typed value. DANGEROUS — can crash the target process."""
    _ensure_debug_privilege()
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    packed = _pack_value(value_type, value, pid)
    if packed is None:
        return _json_error(f"Cannot pack '{value}' as {value_type}")
    handle = kernel32.OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    bw = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(handle, ctypes.c_void_p(addr), packed, len(packed), ctypes.byref(bw))
    kernel32.CloseHandle(handle)
    if not ok:
        return _json_error(f"Failed to write at 0x{addr:X}")
    return json.dumps({"status": "written", "address": f"0x{addr:016X}", "type": value_type, "value": value, "bytes_written": bw.value})


@mcp.tool()
def patch_bytes(pid: int, address: str, hex_data: str, auto_protect: bool = True) -> str:
    """Write bytes with automatic protection change. Returns old bytes for rollback. DANGEROUS."""
    _ensure_debug_privilege()
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    try:
        new_data = bytes.fromhex(hex_data.replace(" ", ""))
    except ValueError:
        return _json_error("Invalid hex_data")
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    # Read old bytes
    old_buf = ctypes.create_string_buffer(len(new_data))
    br = ctypes.c_size_t(0)
    kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), old_buf, len(new_data), ctypes.byref(br))
    old_bytes = " ".join(f"{b:02X}" for b in old_buf.raw[:br.value])
    # Change protection if needed
    old_prot = ctypes.wintypes.DWORD()
    if auto_protect:
        kernel32.VirtualProtectEx(handle, ctypes.c_void_p(addr), len(new_data), PAGE_EXECUTE_READWRITE, ctypes.byref(old_prot))
    # Write
    bw = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(handle, ctypes.c_void_p(addr), new_data, len(new_data), ctypes.byref(bw))
    # Restore protection
    if auto_protect and old_prot.value:
        dummy = ctypes.wintypes.DWORD()
        kernel32.VirtualProtectEx(handle, ctypes.c_void_p(addr), len(new_data), old_prot.value, ctypes.byref(dummy))
    kernel32.CloseHandle(handle)
    if not ok:
        return _json_error(f"Failed to patch at 0x{addr:X}")
    return json.dumps({"status": "patched", "address": f"0x{addr:016X}", "old_bytes": old_bytes,
                       "new_bytes": hex_data, "bytes_written": bw.value})


@mcp.tool()
def enable_privilege(name: str = "SeDebugPrivilege") -> str:
    """Enable a Windows privilege for this process. Common: SeDebugPrivilege, SeLoadDriverPrivilege."""
    ok = _enable_privilege(name)
    return json.dumps({"status": "enabled" if ok else "failed", "privilege": name,
                       "note": "Requires running as Administrator" if not ok else ""})


@mcp.tool()
def list_privileges() -> str:
    """List privileges of the current process and their status."""
    token = ctypes.wintypes.HANDLE()
    advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token))
    try:
        t = win32security.OpenProcessToken(win32api.GetCurrentProcess(), TOKEN_QUERY)
        privs = win32security.GetTokenInformation(t, win32security.TokenPrivileges)
        result = []
        for luid, attr in privs:
            try:
                result.append({"name": win32security.LookupPrivilegeName(None, luid), "enabled": bool(attr & SE_PRIVILEGE_ENABLED)})
            except pywintypes.error:
                continue
        return json.dumps(result, indent=2)
    except pywintypes.error as e:
        return _json_error(str(e))


@mcp.tool()
def freeze_value(pid: int, address: str, value_type: str, value: str, hz: int = 20) -> str:
    """Freeze a memory address to a constant value (re-writes at hz rate). DANGEROUS."""
    _ensure_debug_privilege()
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    key = (pid, addr)
    if key in _frozen_values:
        return _json_error(f"Address 0x{addr:X} is already frozen. Use unfreeze_value first.")
    _frozen_values[key] = {"type": value_type, "value": value, "hz": hz}
    t = threading.Thread(target=_freeze_loop, args=(pid, addr, value_type, value, hz), daemon=True)
    _freeze_threads[key] = t
    t.start()
    return json.dumps({"status": "frozen", "address": f"0x{addr:016X}", "type": value_type, "value": value, "hz": hz})


@mcp.tool()
def unfreeze_value(pid: int, address: str) -> str:
    """Stop freezing a memory address."""
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    key = (pid, addr)
    if key not in _frozen_values:
        return _json_error(f"Address 0x{addr:X} is not frozen")
    del _frozen_values[key]
    return json.dumps({"status": "unfrozen", "address": f"0x{addr:016X}"})


@mcp.tool()
def list_frozen() -> str:
    """List all currently frozen addresses."""
    result = []
    for (pid, addr), info in _frozen_values.items():
        result.append({"pid": pid, "address": f"0x{addr:016X}", "type": info["type"], "value": info["value"], "hz": info["hz"]})
    return json.dumps(result, indent=2)


# ############################################################
# P0 — NEW: Memory allocation/free/protect
# ############################################################

@mcp.tool()
def memory_allocate(pid: int, size: int, protection: str = "readwrite") -> str:
    """Allocate memory in a remote process. Returns the base address."""
    prot_map = {"read": PAGE_READONLY, "readwrite": PAGE_READWRITE, "execute_readwrite": PAGE_EXECUTE_READWRITE}
    prot = prot_map.get(protection)
    if prot is None:
        return _json_error(f"Invalid protection. Use: {', '.join(prot_map.keys())}")
    if size > 0x1000000:
        return _json_error("Max 16MB")
    handle = kernel32.OpenProcess(PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    addr = kernel32.VirtualAllocEx(handle, None, size, MEM_COMMIT | MEM_RESERVE, prot)
    kernel32.CloseHandle(handle)
    if not addr:
        return _json_error("VirtualAllocEx failed")
    return json.dumps({"status": "allocated", "address": f"0x{addr:016X}", "size": size})


@mcp.tool()
def memory_free(pid: int, address: str) -> str:
    """Free allocated memory in a remote process."""
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    handle = kernel32.OpenProcess(PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    ok = kernel32.VirtualFreeEx(handle, ctypes.c_void_p(addr), 0, MEM_RELEASE)
    kernel32.CloseHandle(handle)
    return json.dumps({"status": "freed" if ok else "failed", "address": f"0x{addr:016X}"})


@mcp.tool()
def memory_protect(pid: int, address: str, size: int, protection: str) -> str:
    """Change memory protection flags."""
    prot_map = {"noaccess": PAGE_NOACCESS, "read": PAGE_READONLY, "readwrite": PAGE_READWRITE,
                "execute": PAGE_EXECUTE, "execute_read": PAGE_EXECUTE_READ, "execute_readwrite": PAGE_EXECUTE_READWRITE}
    prot = prot_map.get(protection)
    if prot is None:
        return _json_error(f"Invalid protection. Use: {', '.join(prot_map.keys())}")
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    handle = kernel32.OpenProcess(PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    old_prot = ctypes.wintypes.DWORD()
    ok = kernel32.VirtualProtectEx(handle, ctypes.c_void_p(addr), size, prot, ctypes.byref(old_prot))
    kernel32.CloseHandle(handle)
    if not ok:
        return _json_error("VirtualProtectEx failed")
    return json.dumps({"status": "changed", "address": f"0x{addr:016X}",
                       "old": PROTECTION_FLAGS.get(old_prot.value & 0xFF, f"0x{old_prot.value:X}"), "new": protection})


# ############################################################
# P1 — PE Parser
# ############################################################

def _read_remote(handle, addr, size):
    buf = ctypes.create_string_buffer(size)
    br = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(br))
    return buf.raw[:br.value] if ok and br.value > 0 else None

@mcp.tool()
def pe_info(pid: int, module_name: str = "") -> str:
    """Parse PE header of a module in a live process. Returns machine type, entry point, sections, image base, SizeOfImage."""
    _ensure_debug_privilege()
    modules = _get_modules_cached(pid)
    if not modules:
        return _json_error(f"Cannot enumerate modules for PID {pid}")
    if module_name:
        mod = next((m for m in modules if m["name"].lower() == module_name.lower()), None)
    else:
        mod = modules[0] if modules else None
    if not mod:
        return _json_error(f"Module '{module_name}' not found")

    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")

    base = mod["base"]
    # Read DOS header
    dos = _read_remote(handle, base, 64)
    if not dos or len(dos) < 64 or dos[:2] != b"MZ":
        kernel32.CloseHandle(handle)
        return _json_error("Invalid DOS header")
    pe_offset = struct.unpack_from("<I", dos, 60)[0]
    # Read PE header
    pe_hdr = _read_remote(handle, base + pe_offset, 264)
    if not pe_hdr or pe_hdr[:4] != b"PE\x00\x00":
        kernel32.CloseHandle(handle)
        return _json_error("Invalid PE signature")
    machine = struct.unpack_from("<H", pe_hdr, 4)[0]
    num_sections = struct.unpack_from("<H", pe_hdr, 6)[0]
    optional_offset = 24
    magic = struct.unpack_from("<H", pe_hdr, optional_offset)[0]
    is_pe32plus = magic == 0x20B
    if is_pe32plus:
        entry_rva = struct.unpack_from("<I", pe_hdr, optional_offset + 16)[0]
        image_base = struct.unpack_from("<Q", pe_hdr, optional_offset + 24)[0]
        size_of_image = struct.unpack_from("<I", pe_hdr, optional_offset + 56)[0]
        opt_hdr_size = 112 + 16 * 8
    else:
        entry_rva = struct.unpack_from("<I", pe_hdr, optional_offset + 16)[0]
        image_base = struct.unpack_from("<I", pe_hdr, optional_offset + 28)[0]
        size_of_image = struct.unpack_from("<I", pe_hdr, optional_offset + 56)[0]
        opt_hdr_size = 96 + 16 * 8

    # Read sections
    section_offset = pe_offset + 24 + struct.unpack_from("<H", pe_hdr, 20)[0]
    section_data = _read_remote(handle, base + section_offset, num_sections * 40)
    sections = []
    if section_data:
        for i in range(num_sections):
            off = i * 40
            if off + 40 > len(section_data):
                break
            name = section_data[off:off+8].rstrip(b'\x00').decode("ascii", errors="replace")
            vsize = struct.unpack_from("<I", section_data, off + 8)[0]
            va = struct.unpack_from("<I", section_data, off + 12)[0]
            raw_size = struct.unpack_from("<I", section_data, off + 16)[0]
            raw_ptr = struct.unpack_from("<I", section_data, off + 20)[0]
            chars = struct.unpack_from("<I", section_data, off + 36)[0]
            sections.append({"name": name, "virtual_address": f"0x{va:X}", "virtual_size": vsize,
                             "raw_size": raw_size, "raw_pointer": f"0x{raw_ptr:X}",
                             "characteristics": f"0x{chars:08X}"})

    kernel32.CloseHandle(handle)
    machine_names = {0x14C: "x86 (i386)", 0x8664: "x64 (AMD64)", 0xAA64: "ARM64"}
    return json.dumps({
        "module": mod["name"], "base": f"0x{base:016X}", "machine": machine_names.get(machine, f"0x{machine:X}"),
        "pe_type": "PE32+" if is_pe32plus else "PE32",
        "entry_point": f"0x{base + entry_rva:016X}" if entry_rva else "0x0",
        "image_base": f"0x{image_base:016X}", "size_of_image": size_of_image,
        "section_count": num_sections, "sections": sections,
    }, indent=2)


@mcp.tool()
def pe_exports(pid: int, module_name: str = "", filter_name: str = "", max_results: int = 200) -> str:
    """List PE exports of a module. filter_name: substring filter on export names."""
    _ensure_debug_privilege()
    modules = _get_modules_cached(pid)
    mod = next((m for m in modules if m["name"].lower() == (module_name or modules[0]["name"]).lower()), None) if modules else None
    if not mod:
        return _json_error(f"Module not found")
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    base = mod["base"]
    dos = _read_remote(handle, base, 64)
    if not dos or dos[:2] != b"MZ":
        kernel32.CloseHandle(handle)
        return _json_error("Invalid DOS header")
    pe_off = struct.unpack_from("<I", dos, 60)[0]
    pe_hdr = _read_remote(handle, base + pe_off, 264)
    if not pe_hdr or pe_hdr[:4] != b"PE\x00\x00":
        kernel32.CloseHandle(handle)
        return _json_error("Invalid PE signature")
    magic = struct.unpack_from("<H", pe_hdr, 24)[0]
    is_pe32plus = magic == 0x20B
    export_dir_rva_off = 24 + (112 if is_pe32plus else 96)
    if export_dir_rva_off + 8 > len(pe_hdr):
        kernel32.CloseHandle(handle)
        return _json_error("PE header too short for export directory")
    export_rva = struct.unpack_from("<I", pe_hdr, export_dir_rva_off)[0]
    export_size = struct.unpack_from("<I", pe_hdr, export_dir_rva_off + 4)[0]
    if export_rva == 0:
        kernel32.CloseHandle(handle)
        return json.dumps({"module": mod["name"], "exports": [], "note": "No export directory"})

    exp_dir = _read_remote(handle, base + export_rva, 40)
    if not exp_dir or len(exp_dir) < 40:
        kernel32.CloseHandle(handle)
        return _json_error("Cannot read export directory")
    num_names = struct.unpack_from("<I", exp_dir, 24)[0]
    addr_table_rva = struct.unpack_from("<I", exp_dir, 28)[0]
    name_ptr_rva = struct.unpack_from("<I", exp_dir, 32)[0]
    ordinal_table_rva = struct.unpack_from("<I", exp_dir, 36)[0]
    ordinal_base = struct.unpack_from("<I", exp_dir, 16)[0]

    name_ptrs = _read_remote(handle, base + name_ptr_rva, num_names * 4) or b""
    ordinals = _read_remote(handle, base + ordinal_table_rva, num_names * 2) or b""
    num_funcs = struct.unpack_from("<I", exp_dir, 20)[0]
    func_addrs = _read_remote(handle, base + addr_table_rva, num_funcs * 4) or b""

    exports = []
    for i in range(min(num_names, 10000)):
        if i * 4 + 4 > len(name_ptrs) or i * 2 + 2 > len(ordinals):
            break
        name_rva = struct.unpack_from("<I", name_ptrs, i * 4)[0]
        name_bytes = _read_remote(handle, base + name_rva, 256)
        if name_bytes:
            null = name_bytes.find(b'\x00')
            name = name_bytes[:null].decode("ascii", errors="replace") if null >= 0 else name_bytes.decode("ascii", errors="replace")
        else:
            name = f"ordinal_{i}"
        if filter_name and filter_name.lower() not in name.lower():
            continue
        ord_idx = struct.unpack_from("<H", ordinals, i * 2)[0]
        func_rva = struct.unpack_from("<I", func_addrs, ord_idx * 4)[0] if ord_idx * 4 + 4 <= len(func_addrs) else 0
        exports.append({"name": name, "ordinal": ordinal_base + ord_idx, "address": f"0x{base + func_rva:016X}",
                        "rva": f"0x{func_rva:X}"})
        if len(exports) >= max_results:
            break

    kernel32.CloseHandle(handle)
    return json.dumps({"module": mod["name"], "export_count": len(exports), "exports": exports}, indent=2)


@mcp.tool()
def pe_imports(pid: int, module_name: str = "", filter_name: str = "") -> str:
    """List PE imports of a module."""
    _ensure_debug_privilege()
    modules = _get_modules_cached(pid)
    mod = next((m for m in modules if m["name"].lower() == (module_name or modules[0]["name"]).lower()), None) if modules else None
    if not mod:
        return _json_error("Module not found")
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    base = mod["base"]
    dos = _read_remote(handle, base, 64)
    if not dos or dos[:2] != b"MZ":
        kernel32.CloseHandle(handle)
        return _json_error("Invalid DOS header")
    pe_off = struct.unpack_from("<I", dos, 60)[0]
    pe_hdr = _read_remote(handle, base + pe_off, 264)
    if not pe_hdr:
        kernel32.CloseHandle(handle)
        return _json_error("Cannot read PE header")
    magic = struct.unpack_from("<H", pe_hdr, 24)[0]
    is_pe32plus = magic == 0x20B
    import_dir_off = 24 + (112 if is_pe32plus else 96) + 8
    if import_dir_off + 8 > len(pe_hdr):
        kernel32.CloseHandle(handle)
        return _json_error("PE header too short")
    import_rva = struct.unpack_from("<I", pe_hdr, import_dir_off)[0]
    if import_rva == 0:
        kernel32.CloseHandle(handle)
        return json.dumps({"module": mod["name"], "imports": []})

    imports = []
    desc_offset = 0
    while desc_offset < 2000:
        desc = _read_remote(handle, base + import_rva + desc_offset, 20)
        if not desc or len(desc) < 20:
            break
        name_rva = struct.unpack_from("<I", desc, 12)[0]
        if name_rva == 0:
            break
        dll_name_data = _read_remote(handle, base + name_rva, 128)
        dll_name = dll_name_data.split(b'\x00')[0].decode("ascii", errors="replace") if dll_name_data else "?"
        if not filter_name or filter_name.lower() in dll_name.lower():
            imports.append({"dll": dll_name})
        desc_offset += 20
        if len(imports) >= 200:
            break

    kernel32.CloseHandle(handle)
    return json.dumps({"module": mod["name"], "import_count": len(imports), "imports": imports}, indent=2)


# ############################################################
# P1 — Disassembly (requires capstone)
# ############################################################

@mcp.tool()
def disasm(pid: int, address: str, count: int = 20) -> str:
    """Disassemble instructions at address. Requires capstone library."""
    if not HAS_CAPSTONE:
        return _json_error("capstone not installed. Run: pip install capstone")
    _ensure_debug_privilege()
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    is32 = _is_wow64(pid)
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    code = _read_remote(handle, addr, count * 15)
    kernel32.CloseHandle(handle)
    if not code:
        return _json_error(f"Cannot read code at 0x{addr:X}")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32 if is32 else capstone.CS_MODE_64)
    insns = []
    for i in md.disasm(code, addr):
        insns.append({"address": f"0x{i.address:X}", "module": _addr_to_module_str(pid, i.address),
                      "bytes": " ".join(f"{b:02X}" for b in i.bytes), "mnemonic": i.mnemonic, "op_str": i.op_str})
        if len(insns) >= count:
            break
    return json.dumps({"pid": pid, "start": f"0x{addr:016X}", "arch": "x86" if is32 else "x64",
                       "instruction_count": len(insns), "instructions": insns}, indent=2)


@mcp.tool()
def jmp_patch(pid: int, src: str, dst: str) -> str:
    """Write a JMP from src to dst. Uses E9 rel32 for near jumps, FF25 abs64 for far. DANGEROUS."""
    _ensure_debug_privilege()
    src_addr, err = _resolve_addr(pid, src)
    if err:
        return _json_error(err)
    dst_addr, err = _resolve_addr(pid, dst)
    if err:
        return _json_error(err)
    diff = dst_addr - (src_addr + 5)
    if -0x80000000 <= diff <= 0x7FFFFFFF:
        patch = b"\xE9" + struct.pack("<i", diff)
        method = "E9 rel32"
    else:
        patch = b"\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", dst_addr)
        method = "FF25 abs64"
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    old_buf = _read_remote(handle, src_addr, len(patch))
    old_prot = ctypes.wintypes.DWORD()
    kernel32.VirtualProtectEx(handle, ctypes.c_void_p(src_addr), len(patch), PAGE_EXECUTE_READWRITE, ctypes.byref(old_prot))
    bw = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(handle, ctypes.c_void_p(src_addr), patch, len(patch), ctypes.byref(bw))
    if old_prot.value:
        dummy = ctypes.wintypes.DWORD()
        kernel32.VirtualProtectEx(handle, ctypes.c_void_p(src_addr), len(patch), old_prot.value, ctypes.byref(dummy))
    kernel32.CloseHandle(handle)
    return json.dumps({"status": "patched" if ok else "failed", "src": f"0x{src_addr:016X}", "dst": f"0x{dst_addr:016X}",
                       "method": method, "old_bytes": " ".join(f"{b:02X}" for b in (old_buf or b"")),
                       "new_bytes": " ".join(f"{b:02X}" for b in patch)})


@mcp.tool()
def alloc_near(pid: int, near_address: str, size: int = 4096) -> str:
    """Allocate memory within +/-2GB of an address (for rel32 hooks)."""
    _ensure_debug_privilege()
    near, err = _resolve_addr(pid, near_address)
    if err:
        return _json_error(err)
    handle = kernel32.OpenProcess(PROCESS_VM_OPERATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    low = max(near - 0x7FFF0000, 0x10000)
    high = near + 0x7FFF0000
    addr = None
    probe = low
    while probe < high:
        result = kernel32.VirtualAllocEx(handle, ctypes.c_void_p(probe), size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
        if result:
            addr = result
            break
        probe += 0x10000
    kernel32.CloseHandle(handle)
    if not addr:
        return _json_error("Could not find free space within +-2GB")
    return json.dumps({"status": "allocated", "address": f"0x{addr:016X}", "near": f"0x{near:016X}", "size": size})


@mcp.tool()
def inject_shellcode(pid: int, hex_code: str, near: str = "") -> str:
    """Inject and execute shellcode via CreateRemoteThread. DANGEROUS."""
    _ensure_debug_privilege()
    try:
        code = bytes.fromhex(hex_code.replace(" ", ""))
    except ValueError:
        return _json_error("Invalid hex shellcode")
    handle = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    if near:
        near_addr, _ = _resolve_addr(pid, near)
        low = max((near_addr or 0) - 0x7FFF0000, 0x10000)
        mem = None
        probe = low
        while probe < (near_addr or 0) + 0x7FFF0000:
            mem = kernel32.VirtualAllocEx(handle, ctypes.c_void_p(probe), len(code), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
            if mem:
                break
            probe += 0x10000
    else:
        mem = kernel32.VirtualAllocEx(handle, None, len(code), MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE)
    if not mem:
        kernel32.CloseHandle(handle)
        return _json_error("VirtualAllocEx failed")
    bw = ctypes.c_size_t(0)
    kernel32.WriteProcessMemory(handle, ctypes.c_void_p(mem), code, len(code), ctypes.byref(bw))
    tid = ctypes.wintypes.DWORD()
    th = kernel32.CreateRemoteThread(handle, None, 0, ctypes.c_void_p(mem), None, 0, ctypes.byref(tid))
    if not th:
        kernel32.CloseHandle(handle)
        return _json_error("CreateRemoteThread failed")
    kernel32.WaitForSingleObject(th, 5000)
    exit_code = ctypes.wintypes.DWORD()
    kernel32.GetExitCodeThread(th, ctypes.byref(exit_code))
    kernel32.CloseHandle(th)
    kernel32.CloseHandle(handle)
    return json.dumps({"status": "executed", "address": f"0x{mem:016X}", "thread_id": tid.value, "exit_code": exit_code.value})


# ############################################################
# P1 — Breakpoints
# ############################################################

@mcp.tool()
def set_hw_breakpoint(pid: int, thread_id: int, address: str, size: int = 8, rw: str = "write") -> str:
    """Set a hardware breakpoint on a thread via Dr0-Dr3. rw: write|readwrite|execute. size: 1|2|4|8."""
    _ensure_debug_privilege()
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    rw_map = {"execute": 0, "write": 1, "readwrite": 3}
    size_map = {1: 0, 2: 1, 4: 3, 8: 2}
    condition = rw_map.get(rw)
    len_bits = size_map.get(size)
    if condition is None:
        return _json_error(f"Invalid rw. Use: execute|write|readwrite")
    if len_bits is None:
        return _json_error(f"Invalid size. Use: 1|2|4|8")

    th = kernel32.OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, False, thread_id)
    if not th:
        return _json_error(f"Cannot open thread {thread_id}")
    kernel32.SuspendThread(th)
    ctx = ctypes.create_string_buffer(1232)
    struct.pack_into("<I", ctx, 48, CONTEXT_FULL | 0x00100010)  # CONTEXT_DEBUG_REGISTERS
    if not kernel32.GetThreadContext(th, ctx):
        kernel32.ResumeThread(th)
        kernel32.CloseHandle(th)
        return _json_error("GetThreadContext failed")

    # Dr0-Dr3 are at offsets 350, 358, 366, 374 in AMD64 CONTEXT
    # Dr7 at 390
    dr_offsets = [350, 358, 366, 374]
    dr7_offset = 390
    dr7 = struct.unpack_from("<Q", ctx, dr7_offset)[0]

    slot = None
    for i in range(4):
        if not (dr7 & (1 << (i * 2))):
            slot = i
            break
    if slot is None:
        kernel32.ResumeThread(th)
        kernel32.CloseHandle(th)
        return _json_error("All 4 hardware breakpoint slots (Dr0-Dr3) are in use")

    struct.pack_into("<Q", ctx, dr_offsets[slot], addr)
    dr7 |= (1 << (slot * 2))  # local enable
    dr7 &= ~(0xF << (16 + slot * 4))
    dr7 |= (condition << (16 + slot * 4))
    dr7 |= (len_bits << (18 + slot * 4))
    struct.pack_into("<Q", ctx, dr7_offset, dr7)

    ok = kernel32.SetThreadContext(th, ctx)
    kernel32.ResumeThread(th)
    kernel32.CloseHandle(th)
    return json.dumps({"status": "set" if ok else "failed", "slot": f"Dr{slot}", "address": f"0x{addr:016X}",
                       "type": rw, "size": size})


@mcp.tool()
def clear_hw_breakpoint(pid: int, thread_id: int, slot: int) -> str:
    """Clear a hardware breakpoint. slot: 0-3 (Dr0-Dr3)."""
    if slot not in (0, 1, 2, 3):
        return _json_error("slot must be 0-3")
    th = kernel32.OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, False, thread_id)
    if not th:
        return _json_error(f"Cannot open thread {thread_id}")
    kernel32.SuspendThread(th)
    ctx = ctypes.create_string_buffer(1232)
    struct.pack_into("<I", ctx, 48, CONTEXT_FULL | 0x00100010)
    kernel32.GetThreadContext(th, ctx)
    dr_offsets = [350, 358, 366, 374]
    dr7_offset = 390
    struct.pack_into("<Q", ctx, dr_offsets[slot], 0)
    dr7 = struct.unpack_from("<Q", ctx, dr7_offset)[0]
    dr7 &= ~(1 << (slot * 2))
    dr7 &= ~(0xF << (16 + slot * 4))
    struct.pack_into("<Q", ctx, dr7_offset, dr7)
    ok = kernel32.SetThreadContext(th, ctx)
    kernel32.ResumeThread(th)
    kernel32.CloseHandle(th)
    return json.dumps({"status": "cleared" if ok else "failed", "slot": f"Dr{slot}"})


@mcp.tool()
def set_sw_breakpoint(pid: int, address: str) -> str:
    """Set a software breakpoint (0xCC / INT3). Returns the original byte for restoration. DANGEROUS."""
    _ensure_debug_privilege()
    addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    old = _read_remote(handle, addr, 1)
    old_prot = ctypes.wintypes.DWORD()
    kernel32.VirtualProtectEx(handle, ctypes.c_void_p(addr), 1, PAGE_EXECUTE_READWRITE, ctypes.byref(old_prot))
    bw = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(handle, ctypes.c_void_p(addr), b"\xCC", 1, ctypes.byref(bw))
    if old_prot.value:
        dummy = ctypes.wintypes.DWORD()
        kernel32.VirtualProtectEx(handle, ctypes.c_void_p(addr), 1, old_prot.value, ctypes.byref(dummy))
    kernel32.CloseHandle(handle)
    return json.dumps({"status": "set" if ok else "failed", "address": f"0x{addr:016X}",
                       "original_byte": f"0x{old[0]:02X}" if old else "unknown"})


# ############################################################
# P1 — Xrefs
# ############################################################

@mcp.tool()
def find_xrefs(pid: int, target_address: str, module_name: str = "", max_results: int = 50) -> str:
    """Find code references to an address: RIP-relative (LEA, MOV, CALL, JMP with rel32) and absolute references in a module."""
    _ensure_debug_privilege()
    target, err = _resolve_addr(pid, target_address)
    if err:
        return _json_error(err)
    modules = _get_modules_cached(pid)
    mod = next((m for m in modules if m["name"].lower() == (module_name or modules[0]["name"]).lower()), None) if modules else None
    if not mod:
        return _json_error("Module not found")
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")

    base = mod["base"]
    size = mod["size"]
    refs = []
    chunk_size = 0x100000
    offset = 0
    while offset < size and len(refs) < max_results:
        read_size = min(chunk_size, size - offset)
        data = _read_remote(handle, base + offset, read_size)
        if not data:
            offset += chunk_size
            continue
        # Scan for rel32 references (E8, E9, 0F8x, 48 8B 05/0D/15/1D, 48 8D 05/0D/15/1D, FF 15/25)
        for i in range(len(data) - 5):
            addr = base + offset + i
            # E8 rel32 (CALL) or E9 rel32 (JMP)
            if data[i] in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", data, i + 1)[0]
                dest = addr + 5 + rel
                if dest == target:
                    refs.append({"address": f"0x{addr:016X}", "module": _addr_to_module_str(pid, addr),
                                 "type": "CALL rel32" if data[i] == 0xE8 else "JMP rel32",
                                 "bytes": " ".join(f"{b:02X}" for b in data[i:i+5])})
            # RIP-relative: 48 8B/8D xx rel32
            if i + 7 <= len(data) and data[i] == 0x48 and data[i+1] in (0x8B, 0x8D):
                modrm = data[i+2]
                if (modrm & 0xC7) == 0x05:  # [rip+disp32]
                    rel = struct.unpack_from("<i", data, i + 3)[0]
                    dest = addr + 7 + rel
                    if dest == target:
                        refs.append({"address": f"0x{addr:016X}", "module": _addr_to_module_str(pid, addr),
                                     "type": "LEA/MOV rip+rel32",
                                     "bytes": " ".join(f"{b:02X}" for b in data[i:i+7])})
        offset += chunk_size

    kernel32.CloseHandle(handle)
    return json.dumps({"target": f"0x{target:016X}", "module": mod["name"], "xref_count": len(refs), "xrefs": refs}, indent=2)


# ############################################################
# P1 — Remote function call
# ############################################################

@mcp.tool()
def call_function(pid: int, address: str, args: str = "[]", return_type: str = "int64", wait_ms: int = 5000) -> str:
    """Call a function in the target process via CreateRemoteThread. args: JSON array of integer arguments (max 4 for x64 fastcall).
    For more complex calls, use inject_shellcode with custom assembly. DANGEROUS."""
    _ensure_debug_privilege()
    func_addr, err = _resolve_addr(pid, address)
    if err:
        return _json_error(err)
    try:
        arg_list = json.loads(args)
    except json.JSONDecodeError:
        return _json_error("args must be a JSON array of integers")
    if len(arg_list) > 1:
        return _json_error("CreateRemoteThread only supports 1 argument (lpParameter). For multi-arg calls, use inject_shellcode with custom assembly.")
    param = arg_list[0] if arg_list else 0
    handle = kernel32.OpenProcess(PROCESS_ALL_ACCESS, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")
    tid = ctypes.wintypes.DWORD()
    th = kernel32.CreateRemoteThread(handle, None, 0, ctypes.c_void_p(func_addr), ctypes.c_void_p(param), 0, ctypes.byref(tid))
    if not th:
        kernel32.CloseHandle(handle)
        return _json_error("CreateRemoteThread failed")
    kernel32.WaitForSingleObject(th, wait_ms)
    exit_code = ctypes.wintypes.DWORD()
    kernel32.GetExitCodeThread(th, ctypes.byref(exit_code))
    kernel32.CloseHandle(th)
    kernel32.CloseHandle(handle)
    return json.dumps({"status": "called", "address": f"0x{func_addr:016X}", "thread_id": tid.value,
                       "return_value": exit_code.value, "return_hex": f"0x{exit_code.value:X}"})


# ############################################################
# P1 — Pointer scan
# ############################################################

@mcp.tool()
def pointer_scan(pid: int, target_address: str, max_depth: int = 3, max_offset: int = 0x2000,
                 module_only: bool = True, max_results: int = 200) -> str:
    """Scan for pointer chains leading to target_address (like CE pointer scan). Returns candidate chains."""
    _ensure_debug_privilege()
    target, err = _resolve_addr(pid, target_address)
    if err:
        return _json_error(err)
    ps = _pointer_size(pid)
    fmt = "<I" if ps == 4 else "<Q"
    modules = _get_modules_cached(pid)
    handle = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        return _json_error(f"Cannot open process {pid}")

    # Build pointer map: for each aligned pointer-sized value in memory, record where it points
    # This is memory-intensive so we limit scope
    pointer_to = {}  # target_region -> list of (source_addr, offset_from_target)
    scan_ranges = []
    if module_only:
        for mod in modules:
            scan_ranges.append((mod["base"], mod["size"], mod["name"]))
    else:
        address = 0
        mbi = MEMORY_BASIC_INFORMATION()
        while True:
            ret = kernel32.VirtualQueryEx(handle, ctypes.c_void_p(address), ctypes.byref(mbi), ctypes.sizeof(mbi))
            if ret == 0:
                break
            base = mbi.BaseAddress or 0
            if mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) in READABLE_PROTECTIONS and mbi.RegionSize <= 0x10000000:
                scan_ranges.append((base, mbi.RegionSize, None))
            address = base + mbi.RegionSize
            if address <= base:
                break

    # Level 0: find pointers that point within max_offset of target
    results = []
    for range_base, range_size, range_name in scan_ranges:
        chunk_size = min(0x100000, range_size)
        offset = 0
        while offset < range_size and len(results) < max_results:
            read_size = min(chunk_size, range_size - offset)
            data = _read_remote(handle, range_base + offset, read_size)
            if not data:
                offset += chunk_size
                continue
            for i in range(0, len(data) - ps + 1, ps):
                ptr_val = struct.unpack_from(fmt, data, i)[0]
                diff = target - ptr_val
                if 0 <= diff <= max_offset:
                    src_addr = range_base + offset + i
                    chain = [_addr_to_module_str(pid, src_addr), f"0x{diff:X}"]
                    results.append({"chain": chain, "depth": 1, "source": f"0x{src_addr:016X}",
                                    "final_offset": f"0x{diff:X}"})
            offset += chunk_size

    kernel32.CloseHandle(handle)
    results = results[:max_results]
    return json.dumps({"target": f"0x{target:016X}", "depth_scanned": 1, "result_count": len(results),
                       "note": f"Depth-1 scan. Full depth-{max_depth} scan is very slow for large processes.",
                       "chains": results}, indent=2)


@mcp.tool()
def pointer_scan_query(pid: int, chain_json: str) -> str:
    """Re-verify a pointer chain. chain_json: JSON array like [\"game.exe+0x2A1C30\", \"0x10\", \"0x8\"]."""
    try:
        chain = json.loads(chain_json)
    except json.JSONDecodeError:
        return _json_error("chain_json must be a JSON array")
    if not chain:
        return _json_error("Empty chain")
    # First element is the base expression, rest are offsets
    return resolve_pointer(pid, chain[0], json.dumps(chain[1:]))


if __name__ == "__main__":
    mcp.run()
