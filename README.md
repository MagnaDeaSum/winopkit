# winopkit — Windows Command-Line Operations Toolbox

Single file · Pure Go · Zero external dependencies · Integrated operations

**v1.3.0** · Windows amd64 · MIT · Go standard library only · 33 capabilities

> One executable, 20 modules, 13 built-in commands, a localized interactive shell, rollback-capable writes and a dependency-free JSONL database.

---

## 1. Why Build This

Windows has long lacked a good GNU toolchain. PowerShell is powerful, but in many operations scenarios — batch files, CI scripts, remote SSH sessions — people prefer a set of command-line, composable, rollback-capable small tools:

- There are no native Windows equivalents for text-processing basics such as `find` / `grep` / `wc` / `xargs`.
- Registry, service, scheduled-task, and ACL changes are scattered across `reg.exe`, `sc.exe`, `schtasks.exe`, and `icacls.exe`. No single tool automatically backs up before a change and makes the change rollback-capable afterward.
- Diagnosing PE dependencies, Authenticode signatures, physical disks/partitions, event logs, network connections, and more often requires installing a pile of third-party software.
- Most tools tell you *that* they failed, but not *why*, and never how long they took.

winopkit is written from scratch in Go and ships as a single executable: 20 modules, 13 built-in commands, an interactive shell, a localized help system, a JSONL database and one rollback center — all built with the Go standard library only. The entire program is one `.go` file (~30,500 lines / ~1 MB of source) that compiles into one `.exe`.

---

## 2. Features and Advantages

| Advantage | Description |
|---|---|
| Pure Go native compilation | Standard library only; one `go build` command produces a single executable |
| Zero external dependencies | No CGO, no VC++ runtime, no DLL installation required |
| Works on 64-bit Windows | Runs on any amd64 CPU, compatible from Win7 to Win11 / Server 2025 |
| Powerful | 20 modules cover networking, processes, services, registry, ACLs, disks, event logs, PE, signatures, filesystem, backups, containers, scripting, small tools, database and rollback |
| Everything rollback-capable | Every ordinary write operation is backed up first; the unified `rollback` center restores in reverse global log order (disk repartition is the documented exception) |
| CLI + machine-readable | Most commands support `--json`; `list --tsv`, `db export`, `result --json`, `bench --json` and `--result-json` are built for scripting |
| Safety design | `--dry-run` (print the plan only) and `-f` (skip confirmation); dangerous operations are refused by default in non-interactive input |
| Unified conventions | All modules share `-o/--out`, `--no-color`, `-b/--bugs`, `--dry-run`, `--history`, `--rollback`, `--result-json`, `--no-result` |
| 10 languages | English, Simplified/Traditional Chinese, Russian, French, German (Germany), Spanish (Spain), Spanish (Latin America), Japanese, Korean |
| Observable | Every command reports its exit code, what the code means, and how long it took; `result`, `bench` and `stats` summarize the history |
| Local database | Dependency-free append-only JSONL store under `./backup/db/`; writing to it is a side channel and never breaks the operation itself |

---

## 3. Capabilities at a Glance

`winopkit list` prints all 33 capabilities alphabetically as an aligned, coloured table: short name, full name, type (`module` / `builtin` / `repl`) and a localized one-line description. `list --tsv` gives the machine-readable four-column form with one localized header line (e.g. `proc	processes	module	Process list/TUI monitor, kill/suspend/priority, Job Object limits`), `list --wide` keeps full descriptions, `--json` emits structured rows, and `--type module` filters.

Either the short name or the full name (plus many aliases) works as the first argument.

### 3.1 Modules (20)

| Subcommand | Full name | Function |
|---|---|---|
| `net` | `network` | TCP/UDP connections, adapters, DNS, hosts editing, system proxy (all rollback-capable) |
| `open` | `opener` | File type identification (magic + extension + entropy), text/hex/PE preview, weak-password decryption attempts (AES/DES/RC4 combinations); opt-in `save` |
| `pe` | `pe-inspector` | PE dependency diagnosis (simulated DLL search path), imports/exports, section table, batch directory scanning; opt-in `save` |
| `proc` | `processes` | Process list / real-time TUI monitor, kill / suspend / resume, priority, Job Object resource limits (CPU/memory/IOPS/network/process count), controlled launch |
| `reg` | `registry` | Registry reading, `.reg` import/export, JSON export, value type conversion, full rollback |
| `svc` | `services` | Service list, start/stop/pause/resume, startup type modification, full rollback |
| `sys` | `system-repair` | Interactive orchestrator for DISM / SFC / chkdsk system repair (can elevate) |
| `task` | `scheduled-tasks` | Scheduled task create/delete/enable/disable/import/export + startup item management |
| `acl` | `access-control-list` | View DACL/SDDL, change owner, add/deny ACEs (including inheritance), full rollback |
| `bkp` | `backup-center` | Unified backup center: files/directories/registry/services/scheduled tasks, pre-restore snapshots and archive cleanup |
| `disk` | `disk-manager` | Physical disk / partition / volume viewing (BusType, TRIM, Serial, partition table); `diskpart`-style `repart`, `rescan`, `reconnect`, `usb-list`; opt-in `save` |
| `doc` | `doctor` | Environment self-check: Windows version, CPU, encoding, long-path setting, writability of all backup directories; opt-in `save` |
| `evt` | `event-log` | Event log query (WEvtAPI + XPath filtering), time/level/Provider/ID, JSON export; opt-in `save` |
| `fs` | `filesystem` | GNU file tool suite: `ls/cat/cp/mv/rm/mkdir/touch/stat/find/grep/head/tail/wc/replace/xargs` + pipes + rollback |
| `hash` | `hash-signature` | MD5/SHA1/SHA256, Authenticode signature verification (WinVerifyTrust + signer/issuer extraction); opt-in `save` / `manifest` |
| `batch` | `batch-runner` | Run `.wctl` scripts, each line as its own child process, with `!parallel` blocks and timeouts |
| `box` | `box-runner` | Container-like runner: Job Objects, volumes/snapshots, health probes, restart policies |
| `util` | `utilities` | Small tools: `calc`, `cal`, `now`, `uuid`, `pass`, `base64`, `hex`, `url`, `conv`, `rand`, `ascii` |
| `db` | `database` | Append-only JSONL database for audit lines, manifests, writes, rollbacks and command results |
| `rollback` | `rollback-center` | Unified cross-module rollback in reverse global log order |

### 3.2 Built-in commands (13)

| Command | Full name | Function |
|---|---|---|
| `help` | `help` | Top-level help (localized) and copyright |
| `version` | `version` | Version and copyright |
| `about` | `about` | Product, author, license, repository, language and log path |
| `list` | `list` | Alphabetical capability table with full names |
| `stats` | `stats` | Audit-log statistics + command result/timing summary |
| `interactive` | `interactive` | Enter the interactive shell (same as no arguments) |
| `lang` | `language` | Switch UI language — **interactive shell only** |
| `result` | `command-result` | Recent results: exit codes, meanings, elapsed times, success rate and latency percentiles |
| `bench` | `benchmark` | Run a command N times and report min/avg/p50/p95/max latency and failure rate |
| `completion` | `shell-completion` | Generate PowerShell / bash / fish / cmd completion scripts |
| `config` | `preferences` | View or set persistent preferences (`result`, `color`) |
| `which` | `resolve-command` | Resolve a short/full name to its module, type and localized description |
| `man` | `command-help` | Show a module's localized help by name |

---

## 4. Quick Start

```bat
:: List all capabilities (aligned table / TSV / only modules)
winopkit list
winopkit list --tsv
winopkit list --type module

:: List all adapters and DNS
winopkit net adapters
winopkit net dns

:: See who is using port 8080
winopkit net conn --port 8080 --process

:: List the top 10 processes by CPU usage
winopkit proc sum 10

:: Real-time monitoring (TUI, arrow keys / Space / K / Z / R)
winopkit proc monitor

:: Limit a process to 1 GB of memory
winopkit proc limit 1234 --mem 1G

:: Check whether a DLL dependency set is complete
winopkit pe info C:\Windows\System32\notepad.exe

:: Determine whether a file is signed
winopkit hash sig setup.exe

:: View disks and partitions, then list USB disks
winopkit disk
winopkit disk usb-list

:: Query system error logs from the last hour
winopkit evt --channel system --level error --since 1h

:: Back up a registry key
winopkit bkp backup --reg "HKLM\SOFTWARE\MyApp"

:: Batch-delete temporary files GNU-style (look first, then delete)
winopkit fs find . -name "*.tmp"
winopkit fs find . -name "*.tmp" ::: xargs rm -rf

:: Undo the last 3 operations of any module, in global log order
winopkit rollback last 3
winopkit fs --history
winopkit fs --rollback 3

:: Database, results and small tools
winopkit db stats
winopkit db results 10
winopkit result 10
winopkit bench 20 util calc "1+1"
winopkit util calc "2^10 + sqrt(144) * 3"
winopkit util cal
winopkit util uuid
winopkit which processes
winopkit man disk
```

Every one of these ends with a result line on **stderr**, for example:

```
[Result] exit 0  success  elapsed 12.3ms
```

Interactive shell (no arguments, or `winopkit interactive`):

```
winopkit v1.3.0  -  English
Type 'help' for commands, 'list' for all capabilities, 'lang' to change language, 'exit' to quit.
winopkit v1.3.0  (c) MagnaDeaSum  MIT License  https://github.com/MagnaDeaSum/winopkit

winopkit [en]> lang zh-CN
Language set to zh-CN (简体中文)
winopkit [zh-CN]> list
winopkit [zh-CN]> proc sum 5
...
[结果] 退出码 0  成功  用时 88.4ms
winopkit [zh-CN]> exit
```

---

## 5. Interactive Shell & Languages

Running `winopkit` with no arguments enters the shell. Each input line is tokenized (quotes supported) and executed as **its own child process**, so backups, `ops/<idx>.json` manifests, audit lines and result lines keep exactly the same semantics as direct CLI invocation. Built-ins of the shell: `help`, `list`, `stats`, `about`, `version`, `lang`, `history`, `cd`, `pwd`, `clear`, `exit`.

`lang` is available **only inside the shell** (`winopkit lang ...` on the command line is rejected). The choice is persisted to `%LOCALAPPDATA%\winopkit\lang.txt` and passed to child processes via `WINOPKIT_LANG`.

Supported locales:

| Code | Language | Code | Language |
|---|---|---|---|
| `en` | English | `de-DE` | Deutsch (Deutschland) |
| `zh-CN` | 简体中文 | `es-ES` | Español (España) |
| `zh-TW` | 繁體中文 | `es-419` | Español (Latinoamérica) |
| `ru` | Русский | `ja` | 日本語 |
| `fr` | Français | `ko` | 한국어 |

Localization covers: all 21 help screens (section headings, option descriptions, the `RESULT` footer), `list` headers/descriptions, `stats`, shell banners/prompts/errors, exit-code meanings and the result line. Module *data* output (process rows, JSON, paths, option names, technical enumerations) stays in its original form on purpose. The prompt shows the active language (`winopkit [zh-CN]>`), and help output is re-aligned by display width after translation so CJK text does not break the two-column layout.

---

## 6. Unified Result Line

All exit paths (`finalExit` and `proc_exit`, 180+ call sites; the only two raw `os.Exit` calls are inside those helpers) go through one emitter. The line is written to **stderr**, so it never pollutes `-o/--out` files or `--json` on stdout:

```
[Result] exit 0  success  elapsed 12.3ms
[Result] exit 2  bad arguments or usage  elapsed 4.7ms
```

Elapsed time is measured from process start to exit and formatted as µs / ms / s / m+s as appropriate. Exit-code meanings are localized:

| Code | Meaning | Code | Meaning |
|---|---|---|---|
| 0 | success | 5 | I/O error |
| 1 | partial failure / operation error | 6 | health probe failed past retries |
| 2 | bad arguments or usage | 7 | restart budget exhausted |
| 3 | not elevated / permission denied | 8 | job limit rejected by validation |
| 4 | not found | other | unexpected exit code |

Controls:

| Control | Effect |
|---|---|
| `--result-json` | one JSON line on stderr: `product, version, module, cmd, exit, meaning, elapsed_ms, elapsed, time` |
| `--no-result` | suppress the result line |
| `WINOPKIT_RESULT=0` / `=json` | environment variable; inherited by child processes |
| `config set result off\|json\|on` | persistent preference in `%LOCALAPPDATA%\winopkit\config.json` |

The record is always mirrored to `./backup/db/results.jsonl` (failures are warnings only). `result [N] [--module M] [--json]` shows the recent rows plus success rate and avg / p50 / p95 / max latency; `bench <N> <command...>` (1..1000 runs) measures min / avg / p50 / p95 / max and failure rate; `stats` ends with the same compact summary. `--help`, `--version` and similar non-audited invocations are excluded from the history so they do not dilute the statistics.

All help screens end with a localized `RESULT` section documenting the exit codes and the two flags.

---

## 7. Rollback & Database

### 7.1 Core design of the rollback mechanism

This is the most important convention in the entire toolset. Every ordinary write operation follows this flow:

1. `beginWriteOp()` — current log line number = operation index;
2. Back up the affected objects — files → gzip/tar.gz, registry → `.reg`, services → JSON;
3. Execute the modification;
4. Write `ops/<idx>.json` — everything needed for the inverse operation;
5. Append a log line — `[full command line] [timestamp] [exit code]`.

Rollback reads the log in reverse order. `--rollback N` means "undo the most recent N rollback-capable operations". Each operation type has a clear inverse:

| Operation | Inverse operation |
|---|---|
| hosts add | Restore the entire hosts file from backup |
| proxy set | Restore the old `ProxyEnable`/`Server`/`Override`; delete them if they did not exist |
| svc start | stop |
| svc start-type auto | Restore the original auto/manual/disabled |
| task create (overwriting) | Re-create from the backed-up XML |
| task create (new) | delete |
| acl set-owner | Restore SDDL from the `.sddl` backup |
| fs cp (new target) | Delete the target; if it existed, restore from backup |
| fs mv | Move dst back to src and restore any overwritten dst |
| fs rm | Extract from `.tar.gz` / `.gz` / the original file |
| fs replace | Restore content from backup |
| bkp backup | Delete the generated backup directory |
| bkp clean | Move the archive directory back to `backup<timestamp>/` |

The **`rollback` module** is the single entry point for undo: it discovers candidates from both the shared log and `ops/<idx>.json`, enforces strict reverse global order, supports `--dry-run`, and records every performed rollback. Its commands are `list`, `status`, `last N`, `module M N`, `op IDX`; every module's own `--rollback` is routed through it, so there is one code path and one audit trail.

### 7.2 JSON manifests are the source of truth; the database is a mirror

The **authoritative** data is plain files, one JSON manifest plus one backup file per operation:

- **Transparent**: the user can `cat ops/42.json` and see exactly what this operation changed, without the tool.
- **Safe**: even if `winopkit.exe` is deleted, it can be restored manually according to the manifest.
- **Zero dependencies**: no SQLite, no background service.

The `db` module is an **append-only side-channel mirror** under `./backup/db/`:

| Table | Contents |
|---|---|
| `audit.jsonl` | every shared audit line, structured (`idx/module/cmd/time/exit`) |
| `ops.jsonl` | every `ops/<idx>.json` manifest of every module |
| `writes.jsonl` | every written file with its backup and byte count |
| `rollbacks.jsonl` | every rollback performed by the rollback center |
| `results.jsonl` | exit code, meaning and elapsed time of every command |
| `index.json` | product/version/row counts/last sync |

Commands: `init | sync` (rebuild from log and manifests), `log`, `ops`, `writes`, `rollbacks`, `results`, `query <keyword>` (full-text search across all tables), `stats`, `export <path> [--json|--csv]`, `vacuum` (deduplicate and rebuild index), `path`. A database write failure is a warning and never changes the exit code of the operation that produced the data.

### 7.3 Inspection modules are read-only by default

`pe`, `open`, `disk`, `doc`, `evt` and `hash` do not modify any files, registry, services or disks during inspection. Their only automatic write is the shared audit line. They also offer **opt-in** commands (`save <path> [subcommand args...]`, `export`, `report`, `hash manifest`) that write a report to a path *you* choose; these go through the same backup → manifest → `--rollback` flow, so such writes are rollback-capable. `util` is purely read-only and says so.

---

## 8. Safety Design

- `--dry-run` prints the plan without executing; `-f` skips confirmations; dangerous operations are refused by default in non-interactive input.
- **`disk` repartition is irreversible.** `repart`, `reconnect` and `rescan` drive the system's own `diskpart.exe` / `pnputil.exe` through managed scripts, require administrator rights and `-f` (or an interactive confirm), and are explicitly marked NOT reversible. The original layout, script copies and volume snapshots are saved under `./backup/disk/` for audit only. Plain listing stays read-only.
- `proc run --admin` and `sys` elevate with UAC (see below).
- Result lines and database writes are side channels: neither can change the outcome of the operation itself.
- The shared audit log is `./backup/winopkit_logs.log`; an existing `winctl_logs.log` is renamed to it on first run so operation indices and rollback history stay intact. Box runtime state lives under `%LOCALAPPDATA%\winctl\box\`.

---

## 9. Implementation Principles and Design

### 9.1 Why Go

One command produces a single file: `go build -trimpath -ldflags "-s -w" -o winopkit.exe winopkit.go` — no DLL and no PDB. Static linking without CGO means no MSVC, no CRT and no runtime libraries on the user's machine. The standard library covers `crypto/{aes,des,rc4,sha256,md5}`, `compress/{gzip,zlib}`, `archive/tar`, `debug/pe`, `encoding/{xml,json,asn1}` and more. `syscall` + `LazyDLL` bind Win32 APIs directly: Registry/services (advapi32), event logs (wevtapi), disks (kernel32), signature verification (wintrust), networking (iphlpapi) — `NewProc` is lazy-loaded so a missing export never crashes startup. Goroutines + `sync` naturally suit worker pools, dual stdout/stderr pumping and the TUI refresh loop. Strong typing + `unsafe.Pointer` reinterpret C structs in memory; when field order matches C, `unsafe.Sizeof` is `sizeof`.

### 9.2 Struct mapping and memory layout

The code contains many occurrences of `unsafe.Pointer(&buf[0])` followed by a cast, e.g. `row := (*net_MIB_TCPROW_OWNER_PID)(unsafe.Pointer(&buf[off]))`. The pitfalls have all been handled in the code:

- `PARTITION_INFORMATION_EX`: Windows returns 144 bytes per partition; a 176-byte definition would cause stride misalignment — the code uses `Union [112]byte`.
- `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`: because it contains pointers, Go's `unsafe.Sizeof` under amd64 does not match the C layout; it is serialized manually by offset into `[]byte` (`proc_buildExtendedLimitBuffer`).
- `WINTRUST_DATA`: Windows 10/11 validates `cbStruct`; a missing `PSignatureSettings` field makes the whole call return `E_INVALIDARG` — the code uses the complete amd64 layout.
- `EVT_RENDER` is bytes, `EVT_FORMAT_MESSAGE` is WCHAR: the "buffer size" units differ, so each is implemented separately.

### 9.3 TUI implementation

`proc monitor` uses no TUI framework: `ReadConsoleInputW` for raw keyboard/mouse events, the alternate screen buffer (`\x1b[?1049h`), per-frame `\x1b[H` + `\x1b[K` to avoid flicker, and an FPS cap with `time.NewTicker`. Sampling uses a worker pool (`--parallel`) to open process handles and collect memory/thread/GDI/handle/IO counts.

### 9.4 Elevation (UAC)

`proc run --admin` and `sys` use `ShellExecuteExW` + `lpVerb="runas"` rather than `runas` (which would mangle arguments), append an `--elevated` marker to avoid infinite elevation, and the parent waits with `WaitForSingleObject` and returns the child's exit code unchanged.

### 9.5 Encoding handling

Output from child processes (DISM/SFC/schtasks) may be OEM CP, ANSI CP, UTF-16LE or UTF-8; handling is layered: `sys` uses `GetOEMCP` → `MultiByteToWideChar` → UTF-8; `task` detects a UTF-16LE BOM, then BOM-less UTF-16LE by the ratio of NULs at odd positions (a naive heuristic is too weak for four-byte CJK strings), then falls back to ANSI CP; `reg` reads/writes `.reg` as UTF-16LE + BOM, exactly what `reg.exe` recognizes.

### 9.6 Help localization & performance

All help screens share one renderer: section headings are resolved as whole strings (so a short heading such as `LIMITS` never corrupts `RESOURCE LIMITS (...)`), option descriptions use a longest-first, non-recursive `strings.Replacer` per language, and two-column blocks are re-aligned by display width after translation (CJK counts as two columns). Command names, arguments, paths, technical enumerations and examples stay in their original form.

Startup cost is kept low on the hot path: the audit log line count is one sequential read + `bytes.Count` instead of a `bufio.Scanner` pass; the interactive shell skips `auditInit` entirely (each command's child process does it); `os.Executable()` and the db directory creation are cached with `sync.Once`; language config is loaded once.

---

## 10. Compilation

```bat
:: Single file (Windows amd64)
go build -trimpath -ldflags "-s -w" -o winopkit.exe winopkit.go

:: Verify
winopkit version
winopkit list
winopkit doc
```

Requirements: Go toolchain, `GOOS=windows`, `GOARCH=amd64`; no CGO, no third-party modules, nothing beyond the standard library. The source is the single `winopkit.go`.

---

## 11. License & Credits

MIT License. Author: **MagnaDeaSum**. Repository: <https://github.com/MagnaDeaSum/winopkit>.

Copyright line printed by `help`, `version`, `about`, the interactive shell and every module's help:

```
winopkit v1.3.0  (c) MagnaDeaSum  MIT License  https://github.com/MagnaDeaSum/winopkit
```
