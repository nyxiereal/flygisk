#!/system/bin/sh
if [ -x /data/adb/ksu/bin/resetprop ]; then
    /data/adb/ksu/bin/resetprop ro.dalvik.vm.native.bridge 0 2>/dev/null || true
fi
if [ -f /data/adb/flygisk/flygiskd.pid ]; then
    PID="$(cat /data/adb/flygisk/flygiskd.pid 2>/dev/null)"
    if [ -n "$PID" ] && [ -r "/proc/$PID/cmdline" ] && tr '\0' ' ' < "/proc/$PID/cmdline" 2>/dev/null | grep -q 'flygiskd'; then
        kill -TERM "$PID" 2>/dev/null
        sleep 0.3
    fi
fi
pkill -TERM -f "flygiskd daemon" 2>/dev/null || true
sleep 0.2
rm -rf /data/adb/flygisk
