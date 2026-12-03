#!/system/bin/sh
MODDIR="${0%/*}"
DATA_DIR="/data/adb/flygisk"

# Ensure daemon stayed alive across late boot (daemon acquires flock before rebinding sockets).
if ! "$MODDIR/bin/flygiskd" ctl status 2>/dev/null | grep -q '"daemon_running":true'; then
    "$MODDIR/bin/flygiskd" daemon </dev/null >/dev/null 2>&1 &
fi
