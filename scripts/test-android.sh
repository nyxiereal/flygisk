#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 1 || -z $1 ]]; then
    echo 'Usage: scripts/test-android.sh ADB_SERIAL' >&2
    exit 2
fi
serial=$1
out=artifacts/android-arm64
mkdir -p "$out"
exec 9>"$out/.test.lock"
flock -n 9 || { echo 'Another Android test run is using this output directory.' >&2; exit 1; }
rm -f "$out/report.json" "$out"/report-{1,2,3}.json
for binary in flygisk-lab libflygisk_sample.so; do
    [[ -f $out/$binary ]] || { echo 'Run scripts/build-android.sh first.' >&2; exit 1; }
done
[[ $(adb -s "$serial" get-state) == device ]]
remote=$(adb -s "$serial" shell 'mktemp -d /data/local/tmp/flygisk-lab.XXXXXX' | tr -d '\r')
if [[ ! $remote =~ ^/data/local/tmp/flygisk-lab\.[a-zA-Z0-9]+$ ]]; then
    echo 'The phone returned an unexpected temporary directory.' >&2
    exit 1
fi
trap 'adb -s "$serial" shell "rm -rf $remote" >/dev/null 2>&1 || true' EXIT
adb -s "$serial" push "$out/flygisk-lab" "$out/libflygisk_sample.so" "$remote/" >/dev/null
adb -s "$serial" shell "chmod 700 $remote/flygisk-lab"
adb -s "$serial" shell "$remote/flygisk-lab --help" > "$out/help.txt"
for run in 1 2 3; do
    adb -s "$serial" shell "$remote/flygisk-lab run --module $remote/libflygisk_sample.so --iterations 100000" > "$out/report-$run.json"
done
python3 scripts/validate-reports.py "$out"/report-{1,2,3}.json
expect_rejection() {
    local name=$1 diagnostic=$2 command=$3 status=0
    adb -s "$serial" shell "$command" > "$out/$name.log" 2>&1 || status=$?
    if [[ $status != 1 ]] || ! grep -Fq "$diagnostic" "$out/$name.log"; then
        echo "Unexpected result for $name; see $out/$name.log." >&2
        exit 1
    fi
}
expect_rejection invalid-iterations 'flygisk-lab: iterations must be' \
    "$remote/flygisk-lab run --module $remote/libflygisk_sample.so --iterations 0"
expect_rejection missing-module 'flygisk-lab: cannot resolve module' \
    "$remote/flygisk-lab run --module $remote/missing.so"
cp "$out/report-1.json" "$out/report.json"
echo "Android checks passed; reports saved in $out."
