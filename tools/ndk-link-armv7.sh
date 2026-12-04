#!/usr/bin/env sh
set -eu
exec python3 "$(dirname "$0")/android-ndk.py" armv7-linux-androideabi "$@"
