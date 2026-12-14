#!/usr/bin/env bash
set -u

BIN="./cgroup_reader"
PASS=0
FAIL=0

echo "=================================================="
echo "  Cgroup v2 Stats Reader - Automated Test Suite"
echo "=================================================="

assert_exit() {
    local desc="$1"
    local expected="$2"
    shift 2
    "$@" >/dev/null 2>&1
    local actual=$?
    if [ "$actual" -eq "$expected" ]; then
        echo "[PASS] $desc (exit=$actual)"
        PASS=$((PASS + 1))
    else
        echo "[FAIL] $desc (expected=$expected, actual=$actual)"
        FAIL=$((FAIL + 1))
    fi
}

# Test 1: Help flag
assert_exit "Help message flag (-h)" 0 "$BIN" -h

# Test 2: Invalid CLI flag
assert_exit "Invalid CLI option (-z)" 1 "$BIN" -z

# Test 3: Negative watch interval
assert_exit "Negative watch interval (-w -5)" 1 "$BIN" -w -5

# Test 4: Root cgroup inspection (if cgroup v2 mounted)
if [ -f "/sys/fs/cgroup/cgroup.controllers" ]; then
    assert_exit "Root cgroup CLI output (-p /)" 0 "$BIN" -p /
    assert_exit "Root cgroup JSON output (-p / -j)" 0 "$BIN" -p / -j
    assert_exit "Non-existent cgroup path error handling" 1 "$BIN" -p /non_existent_cgroup_xyz_123
    assert_exit "Path traversal security check (..)" 1 "$BIN" -p /../../etc
else
    echo "[SKIP] /sys/fs/cgroup/cgroup.controllers not present in this container/VM"
fi

echo "=================================================="
echo "  Test Summary: $PASS Passed, $FAIL Failed"
echo "=================================================="

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
exit 0
