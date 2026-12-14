# Cgroup v2 Stats Reader (Systems Programming Project #79)

A Linux systems programming utility written in **C (C11)** that inspects and monitors **cgroup v2** resource-control groups (`/sys/fs/cgroup`), paired with an interactive **Python Tkinter GUI Dashboard** for real-time visualization.

## Features
- **Direct Kernel Interface Parsing:**
  - **CPU:** `cpu.stat` (`usage_usec`, `user_usec`, `system_usec`, `nr_periods`, `nr_throttled`, `throttled_usec`) and `cpu.max` quota/period limits.
  - **Memory:** `memory.current`, `memory.max`, `memory.swap.current`, `memory.stat` (`anon`, `file`, `kernel` breakdown), and `memory.events` (`oom` / `oom_kill` counters).
  - **PIDs & Tasks:** `pids.current` and `pids.max`, with automatic fallback to `cgroup.procs` task counting on the root cgroup (`/`) where `pids.*` and `memory.current` are not exposed by the Linux kernel.
  - **PSI Pressure:** 10-second stall averages (`avg10`) from `cpu.pressure` and `memory.pressure`.
- **Dual Output Modes:**
  - Readable CLI summary table with binary byte scaling (`B`, `KiB`, `MiB`, `GiB`, `TiB`), formatted CPU durations, instant 100 ms one-shot CPU `%` sampling, and `CLOCK_MONOTONIC` live watch mode (`-w`).
  - RFC 8259-compliant escaped JSON output (`-j`) that safely handles `systemd` hex-escaped unit names (such as `\x2d`).
- **Process & Root Flexibility:**
  - Inspect any process's cgroup directly by PID (`-P <pid>` via `/proc/<pid>/cgroup`).
  - Override the cgroup mount root (`-r <dir>` or `CGROUP_ROOT` env var) for container mounts and deterministic fixture testing.
- **Security & Robustness:** Canonical `realpath()` root-containment validation, `"max"` unlimited bound handling, strict `C11` `<inttypes.h>` 32/64-bit portability, and clean `SIGINT`/`SIGTERM` shutdown.
- **Interactive GUI Dashboard:** Non-blocking background polling, live CPU & memory utilization bars, quota/throttling & cache breakdown readouts, and double-click sub-cgroup hierarchy navigation.

## Prerequisites
- **Operating System:** Linux with `cgroup v2` mounted at `/sys/fs/cgroup` (Ubuntu 22.04+, Debian 11+, Kali Linux, Fedora, Arch, or WSL2 with cgroup v2 enabled).
- **Build Tools:** `gcc`, `make`.
- **GUI Runtime (Optional):** `python3`, `python3-tk`.

## Build Instructions
```bash
make
```
Compiles `src/main.c`, `src/cgroup_reader.c`, and `src/formatter.c` with `-Wall -Wextra -Werror -O2 -std=c11` into `./cgroup_reader`.

## Usage Guide

### 1. Command-Line Interface (CLI)
```bash
# Inspect root cgroup once
./cgroup_reader

# Inspect a specific slice or service cgroup
./cgroup_reader -p /system.slice

# Inspect the cgroup of a running process by PID
./cgroup_reader -P 1234

# Live watch mode (supports integer or fractional seconds)
./cgroup_reader -p /user.slice -w 1.5

# Output structured JSON
./cgroup_reader -p /system.slice -j

# Inspect a custom or mock cgroup v2 directory
./cgroup_reader -r /tmp/mock_cgroup -p /app.slice
```

### 2. Graphical User Interface (GUI)
Compile `./cgroup_reader` first, then launch the dashboard:
```bash
python3 gui/dashboard.py
```

## Running Automated Tests
```bash
make test
```
Runs CLI validation tests, deterministic mock cgroup v2 fixture assertions (covering root cgroup fallbacks, CPU quotas/throttling, memory breakdown, `systemd` `\x2d` JSON escaping, and path traversal blocks), and live host `/sys/fs/cgroup` smoke tests.
