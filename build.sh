#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

command -v python3 >/dev/null || { echo "Python 3.11 or later is required" >&2; exit 1; }
python3 -c 'import tomllib' || { echo "Python 3.11 or later is required" >&2; exit 1; }
RUST_VERSION="$(python3 -c 'import tomllib; print(tomllib.load(open("rust-toolchain.toml", "rb"))["toolchain"]["channel"])')"
if [[ "$(rustc --version | cut -d ' ' -f 2)" != "$RUST_VERSION" ]]; then
  echo "Rust $RUST_VERSION is required. Install it with rust-src, or use rustup." >&2
  exit 1
fi
for target in aarch64-linux-android armv7-linux-androideabi; do
  python3 tools/android-ndk.py "$target" --print
done

export RUSTC_BOOTSTRAP=1

echo "==> Building aarch64-linux-android (flygiskd + libflygisk.so)"
cargo build \
  -p flygiskd -p flygisk-zygisk -p flygisk-native-host \
  --target aarch64-linux-android \
  -Z build-std=core,alloc,std,panic_abort \
  --release --locked

echo "==> Building armv7-linux-androideabi (flygiskd companion + libflygisk.so)"
cargo build \
  -p flygiskd -p flygisk-zygisk -p flygisk-native-host \
  --target armv7-linux-androideabi \
  -Z build-std=core,alloc,std,panic_abort \
  --release --locked

python3 tools/package.py "$@"
