#!/system/bin/sh
MODDIR="${0%/*}"
. "$MODDIR/common.sh"

# service.sh keeps checking until the startup deadline if Zygotes are still starting.
"$FLYGISK_BIN" boot complete >/dev/null 2>&1
