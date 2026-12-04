#!/system/bin/sh
MODDIR="${0%/*}"
. "$MODDIR/common.sh"

while :; do
    if ! "$FLYGISK_BIN" boot check >/dev/null 2>&1; then
        fg_restore_bridge
        fg_stop_daemon
        exit 1
    fi
    if ! fg_running; then
        fg_fail daemon_lost_reboot_required
        exit 1
    fi
    "$FLYGISK_BIN" boot ready >/dev/null 2>&1
    if [ "$(getprop sys.boot_completed)" = 1 ]; then
        "$FLYGISK_BIN" boot complete >/dev/null 2>&1
    fi
    sleep 3
done
