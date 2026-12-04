#!/system/bin/sh
MODDIR="${0%/*}"
. "$MODDIR/common.sh"

health_misses=0
while :; do
    if ! "$FLYGISK_BIN" boot check >/dev/null 2>&1; then
        fg_restore_bridge
        fg_stop_daemon
        exit 1
    fi
    if ! fg_running; then
        if ! fg_daemon_alive; then
            fg_fail daemon_lost_reboot_required
            exit 1
        fi
        health_misses=$((health_misses + 1))
        if [ "$health_misses" -ge 3 ]; then
            fg_fail daemon_unresponsive_reboot_required
            exit 1
        fi
        sleep 3
        continue
    fi
    health_misses=0
    "$FLYGISK_BIN" boot ready >/dev/null 2>&1
    if [ "$(getprop sys.boot_completed)" = 1 ]; then
        "$FLYGISK_BIN" boot complete >/dev/null 2>&1
    fi
    sleep 3
done
