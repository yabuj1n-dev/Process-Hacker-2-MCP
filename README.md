# Process-Hacker-2-MCP
A MCP connection for your LLM through Process Hacker 2 / System Informer

## Setup

```powershell
pip install -r requirements.txt
claude mcp add process-hacker -- python server.py
```

## Tools (51 total)

### Process Management
| Tool | Description |
|------|-------------|
| `list_processes` | List processes sorted by memory/cpu/name/pid |
| `get_process` | Full details: exe, cmdline, open files, connections |
| `search_processes` | Search by name, exe, or command line |
| `process_tree` | Parent/child hierarchy |
| `kill_process` | Terminate (graceful or forced) |
| `suspend_process` | Pause a process |
| `resume_process` | Resume a paused process |
| `set_priority` | Change priority (idle to realtime) |

### Kernel / Drivers
| Tool | Description |
|------|-------------|
| `list_kernel_modules` | List loaded kernel drivers |
| `unload_driver` | Stop/unload a kernel driver |
| `read_kernel_memory` | Read kernel memory (requires kernel driver) |
| `list_handles` | Enumerate process handles via NtQuerySystemInformation |
| `object_manager_browse` | Browse Object Manager namespace via NT APIs |

### Threads
| Tool | Description |
|------|-------------|
| `list_threads` | List threads with CPU times |
| `suspend_thread` | Suspend a specific thread |
| `resume_thread` | Resume a suspended thread |
| `kill_thread` | Terminate a thread |
| `thread_stack_trace` | Capture registers + walk stack frames |
| `thread_cpu_usage` | Per-thread CPU measurement |

### Memory
| Tool | Description |
|------|-------------|
| `memory_map` | Virtual memory regions |
| `read_process_memory` | Read memory (hex dump + ASCII) |
| `write_process_memory` | Write bytes to process memory |
| `memory_protection` | Query protection flags |
| `memory_protect` | Change protection flags (VirtualProtectEx) |
| `heap_info` | Enumerate heaps via Toolhelp32 |
| `memory_allocate` | Allocate memory in a remote process |
| `memory_free` | Free allocated memory |

### Memory Scanner
| Tool | Description |
|------|-------------|
| `memory_scan_value` | Scan for byte/int16/int32/int64/float/double/string/bytes |
| `memory_scan_pattern` | Signature scan with wildcards (e.g. `E8 ?? ?? ?? ??`) |
| `memory_strings` | Extract ASCII and Unicode strings |
| `memory_scan_changed` | Rescan addresses to find changed values |

### Services
| Tool | Description |
|------|-------------|
| `list_services` | List services (all/running/stopped) |
| `get_service` | Service config and dependencies |
| `start_service` | Start a service |
| `stop_service` | Stop a service |
| `restart_service` | Restart a service |
| `create_service` | Create a new service |
| `delete_service` | Delete a service |
| `service_dependency_tree` | Dependency graph |

### Other
| Tool | Description |
|------|-------------|
| `list_modules` | DLLs/modules loaded by a process |
| `process_environment` | Environment variables of a process |
| `process_token_info` | Security tokens, privileges, integrity level |
| `gpu_usage` | GPU utilization (system or per-process) |
| `disk_io` | Disk I/O counters (system or per-process) |
| `list_windows` | Window enumeration (HWNDs) |
| `system_info` | CPU, RAM, disk, network overview |
| `network_connections` | TCP/UDP connections |
| `etw_sessions` | List active ETW trace sessions |
| `etw_providers` | List/search ETW providers |
| `etw_start_trace` | Start an ETW trace |
| `etw_stop_trace` | Stop an ETW trace |

## Notes

- Many tools require **Administrator** privileges (kill, services, memory, threads, drivers)
- Kernel memory reading requires a kernel driver (PH2's KProcessHacker.sys or WinDbg)
- GPU per-process usage requires Windows 10+ with WDDM 2.0+
- Uses `psutil` + `pywin32` + Windows NT APIs — no Process Hacker installation needed
