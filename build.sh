#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

export RUSTC_BOOTSTRAP=1

echo "==> Building aarch64-linux-android (flygiskd + libflygisk.so)"
cargo build \
  -p flygiskd -p flygisk-zygisk \
  --target aarch64-linux-android \
  -Z build-std=core,alloc,std,panic_abort \
  --release

echo "==> Building armv7-linux-androideabi (flygiskd companion + libflygisk.so)"
cargo build \
  -p flygiskd -p flygisk-zygisk \
  --target armv7-linux-androideabi \
  -Z build-std=core,alloc,std,panic_abort \
  --release

STAGE="$ROOT/dist/stage"
rm -rf "$STAGE" "$ROOT/dist/flygisk.zip"
mkdir -p "$STAGE/bin" "$STAGE/system/lib64" "$STAGE/system/lib"

cp -a "$ROOT/module/." "$STAGE/"
cp "$ROOT/target/aarch64-linux-android/release/flygiskd" "$STAGE/bin/flygiskd"
cp "$ROOT/target/armv7-linux-androideabi/release/flygiskd" "$STAGE/bin/flygisk-cp32"
cp "$ROOT/target/aarch64-linux-android/release/libflygisk.so" "$STAGE/system/lib64/libflygisk.so"
cp "$ROOT/target/armv7-linux-androideabi/release/libflygisk.so" "$STAGE/system/lib/libflygisk.so"

chmod 0755 "$STAGE/bin/flygiskd" "$STAGE/bin/flygisk-cp32" \
  "$STAGE/customize.sh" "$STAGE/post-fs-data.sh" "$STAGE/service.sh" \
  "$STAGE/action.sh" "$STAGE/uninstall.sh"
chmod 0644 "$STAGE/system/lib64/libflygisk.so" "$STAGE/system/lib/libflygisk.so"

(cd "$STAGE" && zip -qr "$ROOT/dist/flygisk.zip" .)
echo "==> Packaged $ROOT/dist/flygisk.zip"
ls -lh "$ROOT/dist/flygisk.zip" "$STAGE/bin/" "$STAGE/system/lib64/" "$STAGE/system/lib/"
