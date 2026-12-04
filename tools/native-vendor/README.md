# Native dependency build

The native host links ShadowHook 2.0.1 from ByteDance's
[android-inline-hook repository](https://github.com/bytedance/android-inline-hook/tree/854c775c2c3676e57a0f383597ebf420b5204161).
Its public native API supplies unique inline hooks and real unhooking for ARM,
Thumb, and AArch64. Flygisk does not implement instruction relocation itself.

`lock.json` pins commit `854c775c2c3676e57a0f383597ebf420b5204161` and the source
archive SHA-256
`0e94273d629ac5226c8971a5e73c548f4362c3bbc71eabf10b672a130d8b939e`.
The build verifies the archive before extraction. No upstream source files are
modified. ShadowHook and xdl use MIT licenses. The included lss and BSD queue
licenses are retained separately. The payload includes `libshadowhook.so` and
its `libshadowhook_nothing.so` initialization helper for each ABI.

The project uses the existing Android NDK resolver in `tools/android-ndk.py`.
CMake 4.0.2 or newer and Ninja are required by the pinned upstream project. The
build keeps upstream warnings in `build.log` and disables their promotion to
errors because NDK 30's Clang adds diagnostics absent from the upstream build.
The linker permits version-map names belonging to the other supported ABI.
These are build options; instruction-relocation sources are unchanged.

Cargo's native-host `build.rs` invokes this builder automatically, including for
CI's direct Android test compilation. It copies both dependency libraries to
the Cargo profile directory by locating its `build` ancestor. This supports both
the older `build/package-hash/out` and Rust 1.100's `build/package/hash/out`
layouts. The packaging tool includes these libraries and every supplied notice.

XZ decoding uses pure-Rust `lzma-rust2` 0.25.0 with only `std` and `xz` features.
The encoder and optimization features are disabled. `Cargo.lock` pins registry
checksums. `rust-dependencies.json` lists the native host's registry dependencies,
versions, checksums, and corresponding license files. No system `liblzma` ABI is
required for Flygisk's resolver.
