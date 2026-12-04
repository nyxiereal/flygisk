#!/system/bin/sh
SKIPUNZIP=0

FLYGISK_ANDROID_API="${API:-$(getprop ro.build.version.sdk)}"
case "$FLYGISK_ANDROID_API" in
    ''|*[!0-9]*) abort "! Cannot determine the Android API level" ;;
esac
[ "$FLYGISK_ANDROID_API" -ge 30 ] || abort "! Flygisk requires Android 11 (API 30) or newer"

case "$ARCH" in
    arm64) ;;
    arm)
        cp "$MODPATH/bin/flygisk-cp32" "$MODPATH/bin/flygiskd" || abort "! Missing ARM daemon"
        rm -rf "$MODPATH/system/lib64"
        ;;
    *) abort "! Flygisk supports arm64 and arm (detected: $ARCH)" ;;
esac

if [ "$KSU" = "true" ]; then
    ROOT_MANAGER=kernelsu
    ROOT_DOMAIN=su
    case "$(cat /proc/self/attr/current 2>/dev/null)" in *:ksu:*) ROOT_DOMAIN=ksu ;; esac
elif [ "$APATCH" = "true" ] || [ -n "$APATCH_VER_CODE" ]; then
    ROOT_MANAGER=apatch
    ROOT_DOMAIN=magisk
elif [ -n "$MAGISK_VER_CODE" ]; then
    ROOT_MANAGER=magisk
    ROOT_DOMAIN=magisk
    [ "$MAGISK_VER_CODE" -ge 26402 ] || abort "! Magisk 26402 or newer is required"
    BUILTIN_ZYGISK=$(magisk --sqlite "SELECT value FROM settings WHERE key='zygisk'" 2>/dev/null) || abort "! Cannot read Magisk settings"
    case "$BUILTIN_ZYGISK" in *value=1*) abort "! Disable Magisk's built-in Zygisk before installing Flygisk" ;; esac
else
    abort "! Install Flygisk through KernelSU, APatch or Magisk"
fi

sed -i "s/^allow zygote su unix_stream_socket/allow zygote $ROOT_DOMAIN unix_stream_socket/" "$MODPATH/sepolicy.rule" || abort "! Cannot configure SELinux policy"

ui_print "- Installing Flygisk ($ARCH)"
ui_print "- Root manager: $ROOT_MANAGER"

mkdir -p /data/adb/flygisk
chmod 0700 /data/adb/flygisk

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/bin/flygiskd" 0 0 0755
[ -f "$MODPATH/bin/flygisk-cp32" ] && set_perm "$MODPATH/bin/flygisk-cp32" 0 0 0755
[ -f "$MODPATH/post-fs-data.sh" ] && set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
[ -f "$MODPATH/service.sh" ] && set_perm "$MODPATH/service.sh" 0 0 0755
[ -f "$MODPATH/action.sh" ] && set_perm "$MODPATH/action.sh" 0 0 0755
[ -f "$MODPATH/uninstall.sh" ] && set_perm "$MODPATH/uninstall.sh" 0 0 0755
[ -f "$MODPATH/common.sh" ] && set_perm "$MODPATH/common.sh" 0 0 0755
[ -f "$MODPATH/boot-completed.sh" ] && set_perm "$MODPATH/boot-completed.sh" 0 0 0755

if [ -f "$MODPATH/system/lib64/libflygisk.so" ]; then
    set_perm "$MODPATH/system/lib64/libflygisk.so" 0 0 0644 u:object_r:system_lib_file:s0
fi
if [ -f "$MODPATH/system/lib/libflygisk.so" ]; then
    set_perm "$MODPATH/system/lib/libflygisk.so" 0 0 0644 u:object_r:system_lib_file:s0
fi

ui_print "- Flygisk installed. Reboot to start Zygisk runtime."
