#!/system/bin/sh
set -eu
MODDIR=${0%/*}
temporary=$(mktemp "$MODDIR/webroot/.report.XXXXXX")
trap 'rm -f "$temporary"' 0
trap 'exit 1' HUP INT TERM
"$MODDIR/bin/flygisk-lab" run --module "$MODDIR/bin/libflygisk_sample.so" \
    --iterations 100000 > "$temporary"
mv -f "$temporary" "$MODDIR/webroot/report.json"
