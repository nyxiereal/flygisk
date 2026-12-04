# Build and release

Use a Linux x86_64 or macOS development host with Python 3.11 or later. The build pins Rust 1.100.1 in `rust-toolchain.toml` and Android NDK 30.0.16248370 in `tools/android-ndk.py`. Both are published versions. See the [Rust release notes](https://doc.rust-lang.org/stable/releases.html#version-11001-2026-11-27) and [Android NDK downloads](https://developer.android.com/ndk/downloads).

The native host requires CMake 4.0.2 or newer and Ninja. CI installs CMake 4.0.3
and Ninja 1.13.0 in a Python virtual environment. Cargo builds the pinned
ShadowHook source automatically, including during direct Android test
compilation. The first build downloads and verifies its source archive. See
the [dependency build notes](../tools/native-vendor/README.md) for its pin and
licenses.

With rustup, Cargo reads `rust-toolchain.toml` and installs the pinned compiler and `rust-src`. A distribution-provided compiler also works when its version is 1.100.1 and its matching standard-library source is installed. No rustup installation is required on such a host.

Install the NDK through the Android SDK command-line tools:

```sh
sdkmanager 'ndk;30.0.16248370'
```

The linker wrappers check these locations in order:

1. `ANDROID_NDK_HOME`, then `ANDROID_NDK_ROOT`, when set. These must point to an NDK directory. An invalid explicit override stops the build.
2. `ANDROID_HOME/ndk/30.0.16248370`, then `ANDROID_SDK_ROOT/ndk/30.0.16248370`.
3. `$HOME/Android/Sdk/ndk/30.0.16248370`, then `$HOME/Library/Android/sdk/ndk/30.0.16248370`.

An explicit NDK override allows a developer to try another NDK. CI uses the pinned version. The linkers target Android API 29. `.cargo/config.toml` points to portable wrappers, so direct Cargo commands use the same discovery as `build.sh`.

```sh
./build.sh
```

This compiles an arm64 daemon and runtime library, plus an arm32 daemon companion and runtime library. Cargo uses `--locked` and the checked-in application `Cargo.lock`. The build retains the existing `RUSTC_BOOTSTRAP=1` and `-Z build-std=core,alloc,std,panic_abort` flow, which requires the matching `rust-src` component. `CARGO_TARGET_DIR` is supported.

The packager validates `module.prop` against the workspace version, checks that both architectures contain ELF artifacts of the expected class and machine, and rejects symlinks or unsafe archive paths. `versionCode` must be a positive 32-bit integer. It includes the project GPL license and existing Material icon notices.

For version `v0.2.0`, the outputs are:

- `dist/flygisk-v0.2.0.zip` and its `.sha256` file.
- `dist/flygisk.zip` and its `.sha256` file, with identical archive bytes.
- `dist/update.json`, `dist/changelog.md`, and `dist/SHA256SUMS`.
- `dist/stage/`, the unpacked module for local inspection.

The ZIP uses sorted entries, fixed permissions, and a fixed UTC timestamp. `SOURCE_DATE_EPOCH` can override the default 1980-01-01 timestamp within ZIP's 1980-2107 range. Identical payload bytes produce identical archives with the same Python/zlib versions. This does not claim that different compilers, NDKs, source paths, or compression-library versions produce identical native binaries or archives.

After compiling, packaging can run independently:

```sh
python3 tools/package.py --repository nyxiereal/flygisk --tag v0.2.0
cd dist
sha256sum --check SHA256SUMS
```

`--tag` requires the existing tag name to match the module version. This command does not create a tag. `--repository` defaults to `GITHUB_REPOSITORY` in CI and `nyxiereal/flygisk` locally. The generated `module.prop` contains the repository's latest-release `update.json` URL. The update JSON points to version-specific ZIP and changelog assets. Before a release, update `CHANGELOG.md` and keep Cargo's version, `module.prop` version, and release tag aligned. Increase `versionCode` for each published update. The packager validates its range but cannot compare it with past releases.

Run the local checks with:

```sh
python3 -m unittest discover -s tools -v
cargo test --workspace --locked
RUSTC_BOOTSTRAP=1 cargo test --workspace --locked \
  --target aarch64-linux-android --no-run \
  -Z build-std=core,alloc,std,panic_abort
```

Repeat the last command with `--target armv7-linux-androideabi` for the companion architecture. Android conformance commands compile test binaries and do not execute them. Device tests are still required for runtime behavior.

GitHub CI runs packaging checks and native tests, compiles the Android tests for both architectures, and builds the installable ZIP. A push of a matching `v*` tag also uploads the versioned ZIP, alias, checksums, changelog, and KernelSU metadata to a GitHub release. Ordinary branch pushes and pull requests only produce CI artifacts. The release job verifies that the tag already exists. It does not create a tag.
