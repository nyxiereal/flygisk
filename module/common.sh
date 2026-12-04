#!/system/bin/sh
DATA_DIR="${DATA_DIR:-/data/adb/flygisk}"
FLYGISK_BIN="$MODDIR/bin/flygiskd"
NATIVE_BRIDGE_PROP=ro.dalvik.vm.native.bridge

fg_run_resetprop() {
    "$@" 2>/dev/null
}

fg_resetprop() {
    for binary in /data/adb/ksu/bin/resetprop /data/adb/ap/bin/resetprop /data/adb/magisk/resetprop resetprop; do
        fg_run_resetprop "$binary" "$@" && return 0
    done
    fg_run_resetprop /data/adb/apd resetprop "$@"
}

fg_restore_bridge() {
    current=$(getprop "$NATIVE_BRIDGE_PROP") || return 1
    [ "$current" = libflygisk.so ] || return 0
    original=$("$FLYGISK_BIN" boot original-bridge 2>/dev/null) || original=0
    fg_resetprop "$NATIVE_BRIDGE_PROP" "$original"
}

fg_arm_bridge() {
    current=$(getprop "$NATIVE_BRIDGE_PROP") || return 1
    case "$current" in
        libflygisk.so) return 0 ;;
        ''|0) fg_resetprop "$NATIVE_BRIDGE_PROP" libflygisk.so ;;
        *) return 1 ;;
    esac
}

fg_status() {
    timeout 2 "$FLYGISK_BIN" ctl status 2>/dev/null
}

fg_running() {
    fg_status | grep -q '"daemon_running":true'
}

fg_daemon_alive() {
    [ ! -L "$DATA_DIR/flygiskd.pid" ] || return 1
    daemon_pid=$(cat "$DATA_DIR/flygiskd.pid" 2>/dev/null) || return 1
    fg_pid_matches "$daemon_pid"
}

fg_pid_matches() {
    case "$1" in ''|*[!0-9]*) return 1 ;; esac
    [ "$1" -gt 1 ] || return 1
    [ -r "/proc/$1/cmdline" ] || return 1
    command_line=$(tr '\000' '\n' < "/proc/$1/cmdline" 2>/dev/null) || return 1
    case "$command_line" in
        "$FLYGISK_BIN
daemon") return 0 ;;
        *) return 1 ;;
    esac
}

fg_stop_pid() {
    fg_pid_matches "$1" || return 0
    kill -TERM "$1" 2>/dev/null || return 0
    stop_count=0
    while fg_pid_matches "$1" && [ "$stop_count" -lt 50 ]; do
        sleep 0.1
        stop_count=$((stop_count + 1))
    done
    fg_pid_matches "$1" && kill -KILL "$1" 2>/dev/null
    return 0
}

fg_stop_daemon() {
    [ ! -L "$DATA_DIR/flygiskd.pid" ] || return 1
    daemon_pid=$(cat "$DATA_DIR/flygiskd.pid" 2>/dev/null) || return 0
    fg_stop_pid "$daemon_pid"
}

fg_fail() {
    "$FLYGISK_BIN" boot fail "$1" >/dev/null 2>&1
    fg_restore_bridge
    fg_stop_daemon
    fg_restore_bridge
}
