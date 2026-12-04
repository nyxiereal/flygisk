# Native Zygisk conformance fixtures

These temporary modules exercise APIs 1 through 5 in `meow.nyx.flygisk.target`.
Every app callback compares `nice_name` with that exact package name before
running tests. Other app and system-server callbacks only request unloading of
this fixture. The instrumentation APK and Xposed module stay in `tests/xposed`.

The ABI declarations are our own descriptions of the layouts in
[Magisk's module.hpp](https://raw.githubusercontent.com/topjohnwu/Magisk/master/native/src/core/zygisk/module.hpp).
They use pointer fields for the C++ reference members. Each build asserts its
version's size and offsets. APIs 1 and 2 omit `rlimits` and `fds_to_ignore`;
APIs 1 through 3 use regex PLT registration and exclusion; API 1 has no directory
or flags API. No upstream implementation code is bundled.

## Build

From the repository root:

```sh
python3 tests/native/build.py --zip
```

The build uses `tools/android-ndk.py`, including its Android NDK environment
variables and pinned version. The embedded JNI class also requires `javac`,
Android SDK platform 36, and build-tools 36.0.0. SDK discovery honors
`ANDROID_HOME` and `ANDROID_SDK_ROOT`, then checks the normal Linux and macOS
SDK directories. There are no downloads or device commands.

The default output is `tests/native/out`. `--output PATH` changes it. Ready
module directories are under `out/modules/flygisk_test_apiN/`, each containing:

- `module.prop` and `skip_mount`.
- `zygisk/arm64-v8a.so` and `zygisk/armeabi-v7a.so`.
- `fixtures/ABI/libflygisk_fixture_apiN.so`, required for the PLT check.

`--zip` also produces five plain ZIPs with those module-relative paths. They
are staging archives without installer scripts. `out/manifest.json` identifies
the target, tag, and module directories. Generated output is ignored by Git.

## Device run

The parent test session installs the whole module directories under
`/data/adb/modules/`, with the usual readable module contexts. Copy the helper
files too. Copying only the Zygisk libraries leaves the PLT check unavailable.
Activate the fixtures using the same module refresh/reboot used for runtime
validation, then start a fresh process for the target instrumentation APK.
Its runner class is `meow.nyx.flygisk.validation.Runner`.

Label each fixture's root directory, `module.prop`, and directories beneath
`fixtures/` as `u:object_r:system_file:s0`. Label the shared libraries as
`u:object_r:system_lib_file:s0`. The public SDK requires a readable directory
context for `getModuleDir()` descriptor passing. No policy rule is added for
the rest of `/data/adb`.

Read logcat entries with tag `FLYGISK_CONFORMANCE`. Each entry is one JSON
object, under 900 bytes, with `api`, `abi`, `pid`, and `phase`. Group a run by
app PID, API number, and ABI. There is one bounded test sequence per target
process. A registration failure emits an `entry` record with `register:false`;
success appears in the target's `pre` record. No successful registration logs
are emitted for unrelated processes.

For every API in the ABI of the launched target process, expect:

- `pre` and `post` with `register:true`, the exact target, `required_mask:511`,
  and the same app UID. The `post` EUID must equal that UID. Optional pointer
  masks and array lengths depend on Android. A null array has count `-1`, while
  `-2` means a JNI error. No specialization argument is changed.
- `flags` available for APIs 2 through 5. Zero is a valid result. API 1 reports
  unavailable.
- `module_dir` available for APIs 2 through 5, with a nonnegative fd,
  `directory:true`, and `own_id:true`. The fixture closes the returned fd.
  API 1 reports unavailable and asks its own root companion for a directory
  descriptor solely to load its PLT helper.
- Two `companion` records with nonnegative fds, `echo:true`, a positive
  `companion_pid`, and `companion_uid:0`. The client and handler close their
  descriptors. Reads and writes use one-second socket timeouts. Both replies
  should identify the same live companion process.
- `jni_missing` with `available:true`, `all_null:true`, and `exception:false`.
- `jni_owned` with `available:true`, `original_match:true`, `restored:true`,
  `replacement_value:83`, `value:47`, and `pass:true`, followed by `jni_cleanup` with
  `unregistered:true`. An unavailable record describes a skipped or failed
  success-path test and does not establish JNI hook support.
- `plt` with `available:true`, `commit:true`, `changed:true`, `excluded:true`,
  `original_present:true`, `restore_commit:true`, and `restored:true`.
  `legacy_regex` is true for APIs 1 through 3.
- `complete` with `unload_requested:true`. A failed hook restoration keeps the
  fixture loaded, preventing callbacks from pointing into an unloaded library.

APIs 4 and 5 also emit `exempt_pre` with `accepted:true` and
`invalid_rejected:true`, then `exempt_post` with `survived:true`. The check
reads its own `module.prop` after specialization and closes only a descriptor
whose device and inode still match that file. A zygote-created anonymous pipe
cannot verify this contract because app SELinux denies access to that pipe
after specialization. APIs 1 through 3 report that the fd API is unavailable.

A normal 64-bit target process tests only the 64-bit libraries. Testing the
32-bit libraries requires a target process that actually runs as 32-bit;
compiling both ABIs alone does not establish both runtime paths.

For companion recovery, record `companion_pid`, have the parent test session
terminate that companion, then start another fresh target process. The next
successful echoes must have a different companion PID. The fixture never
terminates a process itself. The ABI has one shared companion process, so all
five modules can report the same PID. A surviving app process does not rerun
specialization and cannot establish reconnection.

After validation, remove all five module directories and the temporary test
APKs through the parent test session's cleanup procedure. Do not retain these
modules in a normal installation.

## What the hooks touch

The JNI method belongs to `NativeProbe`, an embedded class loaded by a private
`InMemoryDexClassLoader`. It is separate from the Xposed verifier's `Probe`.
The hook runs inside that class's native `check()` frame, following the JNI
[FindClass loader rule](https://docs.oracle.com/javase/8/docs/technotes/guides/jni/spec/functions.html).
The replacement returns 83 and is invoked before restoration. The restored
original then returns 47, and both owned native bindings are
unregistered before the fixture requests unloading. No existing app or system
native method is replaced.

The PLT helper's two test functions call `getpid` and `getppid`. Registration
targets that helper's file identity or its exact API-specific filename. Legacy exclusion
must leave its `getppid` import unchanged while its `getpid` import changes.
The fixture then restores both imports and unloads the helper. It does not
patch libc's functions, the target APK's imports, or another module's imports.
