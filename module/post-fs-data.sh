#!/system/bin/sh
MODDIR="${0%/*}"
. "$MODDIR/common.sh"

if ! "$FLYGISK_BIN" boot begin >/dev/null 2>&1; then
    fg_restore_bridge
    exit 1
fi

# Keep libraries labeled as system_lib_file for Enforcing SELinux.
for lib in \
    "$MODDIR/system/lib64/libflygisk.so" \
    "$MODDIR/system/lib/libflygisk.so" \
    "$MODDIR/lib64/libflygisk_native.so" \
    "$MODDIR/lib64/libshadowhook.so" \
    "$MODDIR/lib64/libshadowhook_nothing.so" \
    "$MODDIR/lib/libflygisk_native.so" \
    "$MODDIR/lib/libshadowhook.so" \
    "$MODDIR/lib/libshadowhook_nothing.so"; do
    [ -f "$lib" ] && chcon u:object_r:system_lib_file:s0 "$lib" 2>/dev/null
done

# Run fallback module mount only when no other metamodule handles mounting.
if ! MOUNT_OUTPUT=$("$MODDIR/bin/flygiskd" mount 2>&1); then
    printf '%s mount failed: %s\n' "$(date +%s)" "$MOUNT_OUTPUT" >> "$DATA_DIR/flygisk.log"
fi

# Retry only initial startup. service.sh never replaces an initialized daemon.
while ! fg_running; do
    if ! "$FLYGISK_BIN" boot attempt >/dev/null 2>&1; then
        fg_fail startup_retry_limit
        exit 1
    fi
    "$FLYGISK_BIN" daemon </dev/null >/dev/null 2>&1 &
    started_pid=$!
    startup_count=0
    while [ "$startup_count" -lt 3 ] && ! fg_running; do
        kill -0 "$started_pid" 2>/dev/null || break
        sleep 0.2
        startup_count=$((startup_count + 1))
    done
    if ! fg_running; then
        fg_stop_pid "$started_pid"
    fi
done

if "$FLYGISK_BIN" boot ready >/dev/null 2>&1; then
    exit 0
fi
if ! "$FLYGISK_BIN" boot check >/dev/null 2>&1; then
    fg_restore_bridge
    fg_stop_daemon
    exit 1
fi
if ! fg_arm_bridge; then
    fg_fail native_bridge_arm_failed
    exit 1
fi
