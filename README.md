# Process-Hacker-2-MCP
A MCP connection for your AI Agent Harness through Process Hacker 2 / System Informer — game-hacking edition.

## Setup

### 1. Install Dependencies

```powershell
pip install -r requirements.txt
```

> **Note:** Most tools require running as **Administrator** for debug privileges.

### 2. Connect to Your Agent Harness

<details>
<summary><b>Claude Code</b></summary>

```powershell
claude mcp add process-hacker -- python server.py
```

</details>

<details>
<summary><b>Pi (pi.dev)</b></summary>

**Option A — CLI:**
```powershell
pi mcp add process-hacker -- python server.py
```

**Option B — Config file** (`~/.pi/agent/mcp.json` for global, or `.pi/mcp.json` in a project):
```json
{
  "mcpServers": {
    "process-hacker": {
      "command": "python",
      "args": ["path/to/server.py"],
      "exposure": "direct"
    }
  }
}
```

Set `"exposure": "direct"` to make all tools visible to the model. Without it, tools are hidden behind codemode.

Verify with `/mcp` inside a Pi session. Logs: `~/.pi/agent/mcp.log`.

</details>

<details>
<summary><b>OpenCode</b></summary>

**Option A — CLI:**
```powershell
opencode mcp add process-hacker -- python server.py
```

Add `--global` to make it available in every project.

**Option B — Config file** (`opencode.jsonc`):
```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "process-hacker": {
        "type": "local",
        "command": ["python", "path/to/server.py"]
      }
    }
  }
}
```

Verify with `opencode mcp list` or `/mcps` in the TUI.

</details>

<details>
<summary><b>OpenClaw</b></summary>

**Option A — CLI:**
```powershell
openclaw mcp add process-hacker --command python --arg server.py --cwd "path/to/ph2-mcp"
```

**Option B — Config file** (`~/.openclaw/openclaw.json`):
```json5
{
  mcp: {
    servers: {
      "process-hacker": {
        command: "python",
        args: ["path/to/server.py"]
      }
    }
  }
}
```

Verify with `openclaw mcp doctor process-hacker --probe` or `openclaw mcp status`.

If the agent is already running, reload with `openclaw mcp reload`.

</details>

<details>
<summary><b>Any MCP-compatible client</b></summary>

The server uses **stdio transport** (JSON-RPC over stdin/stdout). Point your client at:

```
python server.py
```

Standard MCP config entry:
```json
{
  "mcpServers": {
    "process-hacker": {
      "command": "python",
      "args": ["path/to/server.py"],
      "transport": "stdio"
    }
  }
}
```

</details>

## Tools (82 total)

### Process Management (8)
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

### Kernel / Drivers (5)
| Tool | Description |
|------|-------------|
| `list_kernel_modules` | List loaded kernel drivers |
| `unload_driver` | Stop/unload a kernel driver |
| `read_kernel_memory` | Read kernel memory (requires kernel driver) |
| `list_handles` | Enumerate process handles via NtQuerySystemInformation |
| `object_manager_browse` | Browse Object Manager namespace via NT APIs |

### Threads (6)
| Tool | Description |
|------|-------------|
| `list_threads` | List threads with CPU times |
| `suspend_thread` | Suspend a specific thread |
| `resume_thread` | Resume a suspended thread |
| `kill_thread` | Terminate a thread |
| `thread_stack_trace` | Capture registers + walk stack frames |
| `thread_cpu_usage` | Per-thread CPU measurement |

### Memory (11)
| Tool | Description |
|------|-------------|
| `memory_map` | Virtual memory regions |
| `read_process_memory` | Read memory with module expressions (hex dump + ASCII) |
| `write_process_memory` | Write bytes to process memory |
| `memory_protection` | Query protection flags |
| `memory_protect` | Change protection flags (VirtualProtectEx) |
| `heap_info` | Enumerate heaps via Toolhelp32 |
| `memory_allocate` | Allocate memory in a remote process |
| `memory_free` | Free allocated memory |
| `read_memory_many` | Batch read at multiple addresses |
| `write_memory_many` | Batch write at multiple addresses |
| `patch_bytes` | Write bytes with auto VirtualProtectEx + rollback data |

### Memory Scanner (4)
| Tool | Description |
|------|-------------|
| `memory_scan_value` | Scan for typed values with module/region/protection filters |
| `memory_scan_pattern` | Fast regex signature scan with wildcards (`E8 ?? 4? FF`) |
| `memory_strings` | Extract ASCII and Unicode strings |
| `memory_scan_changed` | Rescan addresses to find changed values |

### Scan Sessions — Cheat Engine Loop (4)
| Tool | Description |
|------|-------------|
| `scan_begin` | Start a new scan (first scan) — returns scan_id |
| `scan_filter` | Filter results: exact/changed/unchanged/increased/decreased/between/unknown |
| `scan_results` | Paginated current results with values |
| `scan_end` | End session and free resources |

### Address Resolution & Pointer Chains (3)
| Tool | Description |
|------|-------------|
| `resolve_address` | Resolve hex, decimal, or `module+0xOFFSET` expressions |
| `resolve_pointer` | Walk a CE-style pointer chain with offset list |
| `module_base` | Get base address of a loaded module |

### Typed Values & Freeze (7)
| Tool | Description |
|------|-------------|
| `read_value` | Read typed value (byte/int32/float/double/ptr/string/bool) |
| `write_value` | Write typed value |
| `freeze_value` | Freeze address to constant value at configurable Hz |
| `unfreeze_value` | Stop freezing an address |
| `list_frozen` | List all frozen addresses |
| `enable_privilege` | Enable a Windows privilege (SeDebugPrivilege, etc.) |
| `list_privileges` | List current process privileges |

### PE Parser (3)
| Tool | Description |
|------|-------------|
| `pe_info` | Parse PE header: machine, entry point, sections, image base |
| `pe_exports` | List PE exports with addresses and ordinals |
| `pe_imports` | List PE import DLLs |

### Disassembly & Code Patching (4)
| Tool | Description |
|------|-------------|
| `disasm` | Disassemble instructions (capstone, x86/x64) |
| `jmp_patch` | Write a JMP (E9 rel32 or FF25 abs64) |
| `alloc_near` | Allocate within ±2GB of an address |
| `inject_shellcode` | Inject + execute shellcode via CreateRemoteThread |

### Breakpoints (3)
| Tool | Description |
|------|-------------|
| `set_hw_breakpoint` | Set hardware breakpoint (Dr0-Dr3) |
| `clear_hw_breakpoint` | Clear hardware breakpoint |
| `set_sw_breakpoint` | Set INT3 software breakpoint |

### Cross-References & Pointer Scan (3)
| Tool | Description |
|------|-------------|
| `find_xrefs` | Find code references (CALL/JMP/LEA) to an address |
| `pointer_scan` | Scan for pointer chains leading to target (CE-style) |
| `pointer_scan_query` | Re-verify a pointer chain |

### Remote Execution (1)
| Tool | Description |
|------|-------------|
| `call_function` | Call a function via CreateRemoteThread |

### Services (8)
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

### Modules (1)
| Tool | Description |
|------|-------------|
| `list_modules` | DLLs/modules loaded by a process with base addresses |

### System & Environment (10)
| Tool | Description |
|------|-------------|
| `system_info` | CPU, RAM, disk, network overview |
| `network_connections` | TCP/UDP connections |
| `process_environment` | Environment variables of a process |
| `process_token_info` | Security tokens, privileges, integrity level |
| `gpu_usage` | GPU utilization (system or per-process) |
| `disk_io` | Disk I/O counters (system or per-process) |
| `list_windows` | Window enumeration (HWNDs) |
| `etw_sessions` | List active ETW trace sessions |
| `etw_providers` | List/search ETW providers |
| `etw_start_trace` | Start an ETW trace |
| `etw_stop_trace` | Stop an ETW trace |

## Key Features

- **Address expressions** everywhere: `0x7FF612340000`, `game.exe+0x1A2B30`, `base+0x120`, decimal
- **Pointer chain resolver**: CE-style `[[[base+0x10]+0x8]+0x40]` with chain trace
- **Stateful scan sessions**: First scan → filter loop (exact/changed/increased/decreased/between)
- **Fast regex scanner**: Byte patterns with wildcards (`E8 ?? 4? FF`) compiled to Python regex
- **PE parser**: Sections, exports, imports from live process memory
- **Disassembly**: x86/x64 via capstone with module-relative addresses
- **Hardware breakpoints**: Dr0-Dr3 on any thread
- **Value freezing**: Write values at configurable Hz in background threads
- **Shellcode injection**: Allocate + write + CreateRemoteThread

## Notes

- Many tools require **Administrator** privileges (kill, services, memory, threads, drivers)
- Kernel memory reading requires a kernel driver (PH2's KProcessHacker.sys or WinDbg)
- GPU per-process usage requires Windows 10+ with WDDM 2.0+
- All ctypes calls have proper `argtypes`/`restype` declarations for x64 pointer safety
- Uses `psutil` + `pywin32` + `capstone` + Windows NT APIs — no Process Hacker installation needed
