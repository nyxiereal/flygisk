#!/system/bin/sh
SKIPUNZIP=0

if [ "$ARCH" != "arm64" ]; then
    abort "! Flygisk currently requires arm64 (detected: $ARCH)"
fi

ui_print "- Installing Flygisk ($ARCH)"

mkdir -p /data/adb/flygisk
chmod 0700 /data/adb/flygisk

set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/bin/flygiskd" 0 0 0755
[ -f "$MODPATH/bin/flygisk-cp32" ] && set_perm "$MODPATH/bin/flygisk-cp32" 0 0 0755
[ -f "$MODPATH/post-fs-data.sh" ] && set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
[ -f "$MODPATH/service.sh" ] && set_perm "$MODPATH/service.sh" 0 0 0755
[ -f "$MODPATH/action.sh" ] && set_perm "$MODPATH/action.sh" 0 0 0755
[ -f "$MODPATH/uninstall.sh" ] && set_perm "$MODPATH/uninstall.sh" 0 0 0755

if [ -f "$MODPATH/system/lib64/libflygisk.so" ]; then
    set_perm "$MODPATH/system/lib64/libflygisk.so" 0 0 0644 u:object_r:system_lib_file:s0
fi
if [ -f "$MODPATH/system/lib/libflygisk.so" ]; then
    set_perm "$MODPATH/system/lib/libflygisk.so" 0 0 0644 u:object_r:system_lib_file:s0
fi

ui_print "- Flygisk installed. Reboot to start Zygisk runtime."
