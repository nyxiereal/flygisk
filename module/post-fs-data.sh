#!/system/bin/sh
MODDIR="${0%/*}"
DATA_DIR="/data/adb/flygisk"

mkdir -p "$DATA_DIR"
chmod 0700 "$DATA_DIR"

# Keep libraries labeled as system_lib_file for Enforcing SELinux.
[ -f "$MODDIR/system/lib64/libflygisk.so" ] && chcon u:object_r:system_lib_file:s0 "$MODDIR/system/lib64/libflygisk.so" 2>/dev/null
[ -f "$MODDIR/system/lib/libflygisk.so" ] && chcon u:object_r:system_lib_file:s0 "$MODDIR/system/lib/libflygisk.so" 2>/dev/null

# Run fallback module mount only when no other metamodule handles mounting.
if ! MOUNT_OUTPUT=$("$MODDIR/bin/flygiskd" mount 2>&1); then
    printf '%s mount failed: %s\n' "$(date +%s)" "$MOUNT_OUTPUT" >> "$DATA_DIR/flygisk.log"
fi

# Arm NativeBridge property before zygote starts; flygiskd restores it to 0 once zygotes check in.
if [ -x /data/adb/ksu/bin/resetprop ]; then
    /data/adb/ksu/bin/resetprop ro.dalvik.vm.native.bridge libflygisk.so 2>/dev/null || true
fi

# Start daemon before zygote spawns (daemon acquires flock before rebinding sockets).
if ! "$MODDIR/bin/flygiskd" ctl status 2>/dev/null | grep -q '"daemon_running":true'; then
    "$MODDIR/bin/flygiskd" daemon </dev/null >/dev/null 2>&1 &
    i=0
    while [ "$i" -lt 40 ]; do
        [ -S "$DATA_DIR/ctl.sock" ] && break
        sleep 0.05
        i=$((i + 1))
    done
fi
