#!/system/bin/sh
# KernelSU sources this file after extraction and default permission setup.
# shellcheck disable=SC2154
[ "$ARCH" = arm64 ] || abort 'Flygisk Lab requires ARM64.'
# shellcheck disable=SC2154
[ "$API" -ge 26 ] || abort 'Flygisk Lab requires Android 8 or later.'
# shellcheck disable=SC2154
set_perm "$MODPATH/bin/flygisk-lab" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
sh "$MODPATH/action.sh" || abort 'The initial sample run failed.'
