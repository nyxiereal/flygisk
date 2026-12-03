#!/system/bin/sh
MODDIR="${0%/*}"
echo "=== Flygisk Runtime Status ==="
"$MODDIR/bin/flygiskd" ctl status 2>&1 || echo "flygiskd is not running"
echo ""
echo "=== Loaded Modules ==="
"$MODDIR/bin/flygiskd" ctl modules 2>&1 || true
