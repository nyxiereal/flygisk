#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
ndk=${ANDROID_NDK_HOME:-}
if [[ -z $ndk && -n $sdk && -d $sdk/ndk ]]; then
    ndk=$(find "$sdk/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)
fi
if [[ -z $ndk ]]; then
    echo 'Set ANDROID_NDK_HOME to an installed Android NDK.' >&2
    exit 1
fi
toolchain="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$toolchain/aarch64-linux-android26-clang"
if [[ ! -x $CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER ]]; then
    echo 'The selected NDK lacks the Linux ARM64 API 26 compiler.' >&2
    exit 1
fi

target=aarch64-linux-android
libdir=$(rustc --print target-libdir --target "$target")
if compgen -G "$libdir/libstd-*.rlib" >/dev/null; then
    cargo build --locked --release --workspace --target "$target"
elif [[ -d $(rustc --print sysroot)/lib/rustlib/src/rust/library ]]; then
    # Arch supplies matching rust-src; build-std still needs Cargo's unstable gate.
    RUSTC_BOOTSTRAP=1 cargo build -Z build-std=std,panic_abort \
        --locked --release --workspace --target "$target"
else
    echo 'Install the Android Rust target with rustup, or matching rust-src on Arch.' >&2
    exit 1
fi

out=artifacts/android-arm64
mkdir -p "$out"
install -m 755 "target/$target/release/flygisk-lab" "$out/flygisk-lab"
install -m 644 "target/$target/release/libflygisk_sample.so" "$out/libflygisk_sample.so"
(
    cd "$out"
    sha256sum flygisk-lab libflygisk_sample.so > SHA256SUMS
    tar -czf flygisk-lab-android-arm64.tar.gz flygisk-lab libflygisk_sample.so SHA256SUMS
)
echo "Android build: $out/flygisk-lab-android-arm64.tar.gz"
