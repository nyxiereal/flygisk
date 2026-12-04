#!/usr/bin/env sh
set -eu
exec python3 "$(dirname "$0")/android-ndk.py" aarch64-linux-android "$@"
