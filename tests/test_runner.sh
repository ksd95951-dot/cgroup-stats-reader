#!/usr/bin/env bash
set -u

BIN="./cgroup_reader"
PASS=0
FAIL=0

echo "=================================================="
echo "  Cgroup v2 Stats Reader - Automated Test Suite"
echo "=================================================="

pass() {
    echo "[PASS] $1"
    PASS=$((PASS + 1))
}

fail() {
    echo "[FAIL] $1"
    FAIL=$((FAIL + 1))
}

assert_exit() {
    local desc="$1"
    local expected="$2"
    shift 2
    "$@" >/dev/null 2>&1
    local actual=$?
    if [ "$actual" -eq "$expected" ]; then
        pass "$desc (exit=$actual)"
    else
        fail "$desc (expected=$expected, actual=$actual)"
    fi
}

assert_contains() {
    local desc="$1"
    local needle="$2"
    local haystack="$3"
    if printf '%s' "$haystack" | grep -Fq "$needle"; then
        pass "$desc"
    else
        fail "$desc (missing '$needle')"
    fi
}

# --------------------------------------------------
# 1. CLI Argument Validation Tests
# --------------------------------------------------
assert_exit "Help message flag (-h)" 0 "$BIN" -h
assert_exit "Invalid CLI option (-z)" 1 "$BIN" -z
assert_exit "Negative watch interval (-w -5)" 1 "$BIN" -w -5
assert_exit "Non-numeric watch interval (-w abc)" 1 "$BIN" -w abc
assert_exit "Invalid PID argument (-P -10)" 1 "$BIN" -P -10
assert_exit "Unexpected positional argument" 1 "$BIN" extra_arg
assert_exit "Missing custom cgroup v2 root (-r)" 1 "$BIN" -r /non_existent_root_xyz_999

# --------------------------------------------------
# 2. Mock Cgroup v2 Fixture Tests (Deterministic)
# --------------------------------------------------
MOCK_ROOT="$(mktemp -d)"
cleanup() {
    rm -rf "$MOCK_ROOT"
}
trap cleanup EXIT

# Populate realistic root cgroup (no memory.current / pids.current on root, per Linux kernel spec)
echo "cpu memory io pids" > "$MOCK_ROOT/cgroup.controllers"
printf "1\n2\n42\n" > "$MOCK_ROOT/cgroup.procs"
cat << 'EOF' > "$MOCK_ROOT/cpu.stat"
usage_usec 12500000
user_usec 8000000
system_usec 4500000
nr_periods 0
nr_throttled 0
throttled_usec 0
EOF

# Populate /app.slice with limits, throttling, memory breakdown, OOM events, and PSI
mkdir -p "$MOCK_ROOT/app.slice"
echo "cpu memory pids" > "$MOCK_ROOT/app.slice/cgroup.controllers"
echo "200000 100000" > "$MOCK_ROOT/app.slice/cpu.max"
cat << 'EOF' > "$MOCK_ROOT/app.slice/cpu.stat"
usage_usec 65432100
user_usec 50000000
system_usec 15432100
nr_periods 400
nr_throttled 7
throttled_usec 350000
EOF
echo "52428800" > "$MOCK_ROOT/app.slice/memory.current"
echo "104857600" > "$MOCK_ROOT/app.slice/memory.max"
echo "4194304" > "$MOCK_ROOT/app.slice/memory.swap.current"
cat << 'EOF' > "$MOCK_ROOT/app.slice/memory.stat"
anon 31457280
file 16777216
kernel 4194304
EOF
cat << 'EOF' > "$MOCK_ROOT/app.slice/memory.events"
low 0
high 0
max 3
oom 2
oom_kill 2
EOF
echo "12" > "$MOCK_ROOT/app.slice/pids.current"
echo "max" > "$MOCK_ROOT/app.slice/pids.max"
cat << 'EOF' > "$MOCK_ROOT/app.slice/cpu.pressure"
some avg10=1.25 avg60=0.50 avg300=0.10 total=1000
full avg10=0.00 avg60=0.00 avg300=0.00 total=0
EOF
cat << 'EOF' > "$MOCK_ROOT/app.slice/memory.pressure"
some avg10=0.75 avg60=0.20 avg300=0.05 total=500
full avg10=0.25 avg60=0.10 avg300=0.00 total=200
EOF

# Child directories: systemd backslash-escaped slice & valid double-dot name
mkdir -p "$MOCK_ROOT/app.slice/system-systemd\\x2dcryptsetup.slice"
mkdir -p "$MOCK_ROOT/app.slice/worker..v2.scope"
echo "" > "$MOCK_ROOT/app.slice/worker..v2.scope/cgroup.controllers"

# Test root cgroup fallback behavior
ROOT_CLI="$("$BIN" -r "$MOCK_ROOT" -p /)"
assert_exit "Mock root cgroup CLI exit code" 0 "$BIN" -r "$MOCK_ROOT" -p /
assert_contains "Root memory reports N/A instead of 0 B limit" "N/A (not exposed on root" "$ROOT_CLI"
assert_contains "Root PIDs falls back to cgroup.procs task count" "3 (via cgroup.procs" "$ROOT_CLI"

# Test /app.slice formatted CLI output
APP_CLI="$("$BIN" -r "$MOCK_ROOT" -p /app.slice)"
assert_contains "CLI formats memory current in MiB" "50.00 MiB" "$APP_CLI"
assert_contains "CLI formats memory max & percent" "100.00 MiB (50.0% used)" "$APP_CLI"
assert_contains "CLI formats CPU quota cores" "2.00 cores" "$APP_CLI"
assert_contains "CLI formats CPU throttle counter" "Throttled: 7x" "$APP_CLI"
assert_contains "CLI formats memory breakdown" "Anon 30.00 MiB | File 16.00 MiB" "$APP_CLI"
assert_contains "CLI formats unlimited PIDs" "12 / Unlimited" "$APP_CLI"
assert_contains "CLI formats PSI stall averages" "CPU 1.25%" "$APP_CLI"

# Test valid cgroup directory containing '..' substring (must not false-positive)
assert_exit "Valid cgroup name with '..' (worker..v2.scope)" 0 "$BIN" -r "$MOCK_ROOT" -p /app.slice/worker..v2.scope

# Test security & error handling on mock root
assert_exit "Non-existent cgroup error handling" 1 "$BIN" -r "$MOCK_ROOT" -p /does_not_exist
assert_exit "Path traversal blocked (-p /../../etc)" 1 "$BIN" -r "$MOCK_ROOT" -p /../../etc
assert_exit "Watch mode exits immediately on invalid path" 1 "$BIN" -r "$MOCK_ROOT" -p /../../etc -w 1

# Test JSON escaping (especially literal backslash in systemd slice name) & schema accuracy
APP_JSON="$("$BIN" -r "$MOCK_ROOT" -p /app.slice -j)"
if command -v python3 >/dev/null 2>&1; then
    if APP_JSON_ENV="$APP_JSON" python3 -c '
import json, os, sys
d = json.loads(os.environ["APP_JSON_ENV"])
assert d["valid"] is True
assert d["name"] == "/app.slice"
assert d["cpu"]["quota_usec"] == 200000
assert d["cpu"]["nr_throttled"] == 7
assert d["memory"]["available"] is True
assert d["memory"]["current_bytes"] == 52428800
assert d["memory"]["percent"] == 50.0
assert d["memory"]["anon_bytes"] == 31457280
assert d["memory"]["oom_kills"] == 2
assert d["pids"]["current"] == 12
assert d["pids"]["unlimited"] is True
assert r"system-systemd\x2dcryptsetup.slice" in d["subgroups"]
'; then
        pass "JSON output parses cleanly & preserves systemd \\x2d slice names"
    else
        fail "JSON schema or systemd backslash escaping validation failed"
    fi
else
    assert_contains "JSON escapes systemd backslash" 'system-systemd\\x2dcryptsetup.slice' "$APP_JSON"
fi

# --------------------------------------------------
# 3. Live Host Cgroup v2 Smoke Tests (if mounted)
# --------------------------------------------------
if [ -f "/sys/fs/cgroup/cgroup.controllers" ]; then
    assert_exit "Host root cgroup CLI (-p /)" 0 "$BIN" -p /
    assert_exit "Host root cgroup JSON (-p / -j)" 0 "$BIN" -p / -j
    if grep -q '^0::' "/proc/$$/cgroup" 2>/dev/null; then
        assert_exit "Host current shell PID lookup (-P $$)" 0 "$BIN" -P "$$" -j
    fi
else
    echo "[INFO] Host /sys/fs/cgroup/cgroup.controllers not mounted; mock suite verified core logic."
fi

echo "=================================================="
echo "  Test Summary: $PASS Passed, $FAIL Failed"
echo "=================================================="

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
exit 0
