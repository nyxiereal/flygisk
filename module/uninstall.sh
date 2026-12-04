#!/system/bin/sh
MODDIR="${0%/*}"
. "$MODDIR/common.sh"
fg_restore_bridge
fg_stop_daemon
fg_restore_bridge
rm -rf "$DATA_DIR"
