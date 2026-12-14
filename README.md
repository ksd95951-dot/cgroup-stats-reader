# Cgroup v2 Stats Reader (Systems Programming Project #79)

A Linux systems programming utility written in **C (C11)** that inspects and monitors Linux **cgroup v2** resource control groups (`/sys/fs/cgroup`), paired with an interactive **Python GUI Dashboard** for real-time visualization.

## Features
- **Direct Kernel Interface Parsing:** Reads `cpu.stat`, `memory.current`, `memory.max`, `pids.current`, and `pids.max` directly from `/sys/fs/cgroup`.
- **Dual Output Modes:**
  - Human-readable CLI table with automatic byte scaling (`B`, `KB`, `MB`, `GB`) and live watch mode (`-w`).
  - Structured JSON output (`-j`) for seamless integration with the GUI client.
- **Security & Error Handling:** Protects against path traversal (`..`), detects missing `cgroup v2` mounts, handles `"max"` (unlimited) resource bounds, and reports missing directories cleanly.
- **Interactive GUI Dashboard:** Real-time CPU utilization, memory progress bars, active PID counts, and double-click sub-cgroup hierarchy navigation.

## Prerequisites
- **Operating System:** Linux with `cgroup v2` mounted at `/sys/fs/cgroup` (Ubuntu 22.04+, Debian 11+, Kali Linux, Fedora, or WSL2 with cgroup v2 enabled).
- **Compiler & Build Tools:** `gcc`, `make`.
- **GUI Runtime:** `python3`, `python3-tk` (optional: `customtkinter` for enhanced dark-mode styling).

## Build Instructions
```bash
make
```
This compiles `src/main.c`, `src/cgroup_reader.c`, and `src/formatter.c` with strict warnings (`-Wall -Wextra -Werror -std=c11`) into the `./cgroup_reader` executable.

## Usage Guide

### 1. Command-Line Interface (CLI)
```bash
# Inspect root cgroup once
./cgroup_reader

# Inspect a specific slice/cgroup
./cgroup_reader -p /user.slice

# Live watch mode (updates every 2 seconds)
./cgroup_reader -p /user.slice -w 2

# Output raw JSON
./cgroup_reader -p / -j
```

### 2. Graphical User Interface (GUI)
Ensure `./cgroup_reader` is compiled first, then launch the dashboard:
```bash
python3 gui/dashboard.py
```

## Running Automated Tests
```bash
make test
```

## Known Limitations
- Requires Linux `cgroup v2` unified hierarchy; legacy `cgroup v1`-only kernels are not supported.
- On root cgroups (`/`), `cpu.stat` may not be exposed by the Linux kernel in some distributions, in which case CPU usage safely defaults to `0`.
