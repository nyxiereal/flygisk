# Xposed functional fixture

Build with `python3 tests/xposed/build.py`. This requires a JDK, Android SDK
platform 36, and build-tools 36.0.0. The builder downloads the checksum-pinned
Xposed API 82 JAR for compilation only and creates a temporary signing key in
the output directory. Generated output defaults to `dist/xposed-validation`.

Install `flygisk-validation.apk` and `flygisk-target.apk`. In Vector, enable
the Flygisk validation module and select only `meow.nyx.flygisk.target` as its
scope. The target's launcher entry exists so the manager can list it.

Run the instrumentation in a fresh target process:

```sh
adb shell am instrument -w --abi arm64-v8a \
  meow.nyx.flygisk.target/meow.nyx.flygisk.validation.Runner
adb shell am instrument -w --abi armeabi-v7a \
  meow.nyx.flygisk.target/meow.nyx.flygisk.validation.Runner
```

Each run must report `flygisk_hook_result=hooked-by-vector` and instrumentation
code `-1`. With the module disabled, the probe returns `unmodified` and the
runner fails. Reflection prevents the runner from inlining the original
method and bypassing the hook.

This checks a Java method hook through Vector in an owned test APK. It has no
UI assertions and does not hook another app's code. Remove both APKs after
testing, including their temporary Vector scope entry.
