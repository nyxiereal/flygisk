# Explicit native host conformance

The fixture is an owned module, two native executables, and their provider
libraries. It exercises only the explicit `native-run` route. There is no APK,
activity, UI test, process attachment, init tracing, or HyperOS runtime test.

## Build and stage

Build the Flygisk CLI and host for both Android targets, then run:

```sh
python3 tests/native-host/build.py
```

The fixture builder uses `tools/android-ndk.py`. Its output is under
`tests/native-host/out` by default; `--output PATH` changes that directory.
It requires all launcher payloads to exist and fails on missing dependencies or
a wrong ELF architecture. `payload.json` records the ABI and size of each host
library copied into the handoff tree.

- `out/launcher/bin/flygiskd` and `flygisk-cp32` are the root test launcher and
  ABI-specific companion executables.
- `out/launcher/lib64/` and `lib/` contain `libflygisk_native.so`,
  `libshadowhook.so`, and `libshadowhook_nothing.so` for their respective ABI.
- `out/modules/flygisk_test_native/` contains the executable probes, provider
  libraries, native module libraries, and module declaration files.

Copy the entire launcher tree to `/data/adb/flygisk-native-test/` and the whole
fixture module to `/data/adb/modules/flygisk_test_native/`, using the parent
session's project device test runner. Keep these trees root-owned, readable,
and not writable by group or others. The two launcher binaries and the probe
executables need mode 0755. Apply the test session's module file contexts if
SELinux denies reading or executing the temporary payload. This staging does
not require replacing or restarting the live Flygisk daemon.

The fixture builder adds GNU debugdata containing its own hidden function to
the provider library, then strips its regular symbol table. This makes the
resolver's compressed-symbol path part of the device probe. The generated
mini-debug information belongs to this fixture.

## Run

Inside the project test runner, as root:

```sh
/data/adb/flygisk-native-test/bin/flygiskd native-run /data/adb/modules/flygisk_test_native/bin/arm64-v8a/native-probe64 'literal ; $(unused) *'
/data/adb/flygisk-native-test/bin/flygiskd native-run /data/adb/modules/flygisk_test_native/bin/armeabi-v7a/native-probe32 'literal ; $(unused) *'
```

Each process must exit 0. Output includes:

```text
FLYGISK_NATIVE_PROBE {"phase":"module",...,"mask":255,"plt":true,"inline":true,"companion":true,...}
flygisk_native: loaded 1 native module(s) before main
FLYGISK_NATIVE_PROBE {"phase":"main",...,"before_main":true,"mask":2047,"argv_literal":true,"pass":true}
```

The probe mask records:

- 1: the module callback changed its owned marker before `main`.
- 2: `getRuntime` returned null.
- 4: exact and prefix resolution, symbol size, one-callback iteration stop, and
  lookup/call of the hidden GNU-debugdata function passed.
- 8: the owned executable's PLT import changed and then returned to its original.
- 16: the inline replacement, original trampoline, and unhook restoration passed.
- 32: the private root companion echoed the nonce and returned its PID and UID zero.
- 64: a duplicate inline hook and a second unhook were rejected.
- 128: missing symbols reset size to zero; wrong-base and missing-image resolvers
  returned null.
- 256: unhooking one function leaves a nearby independent inline hook working.
- 512: a PLT hook affects only the requested load of an ELF loaded twice.
- 1024: two threads each complete 50 PLT hook and restoration pairs with valid
  original pointers before each call returns.

The last three checks run from `main`. Android holds the loader lock while
initial constructors run, so a constructor must not join worker threads that
need that lock. The module callback records mask 255 before `main`; the final
mask is 2047.

The expected negative API cases emit `flygisk_native` diagnostics. Those lines
are part of the probe. The hidden symbol and direct hooks belong to the fixture;
no system library's code is patched by the fixture module. ShadowHook manages
its own process-local loader support internally.

Both `name=` and `path=` declarations select the same library and declare
`companion` in both supported positions. Loading one
module rather than two confirms deduplication. The semicolon, substitution
syntax, and asterisk in the argument must reach the executable literally.

## Rejection cases and cleanup

The parent test session also checks nonroot launch, outside/system executables,
module symlinks escaping the modules root, setuid/setgid files, and library parent
traversal. All must fail before the target's `main`. Module libraries referenced
through a symlink outside their declaring module must also be rejected.

Creating `disable` in this fixture module should still permit its explicitly
selected executable to run, but no native library should load. In that case the
probe intentionally exits 1 with `before_main:false` and mask 0. The host should
report zero loaded modules. Remove the test marker before the positive cases.

Remove the temporary fixture module and launcher tree through the parent test
session's cleanup procedure. They are test artifacts and belong outside a
normal installation.

## Host checks

```sh
cargo test -p flygisk-native-common -p flygisk-native-launcher -p flygisk-native-host --locked
python3 -m unittest discover -s tools -p test_release.py
```

The Rust tests check ABI sizes, root identity, manifest grammar, path and symlink
rejection, executable ownership, disable/remove markers, sealed bootstrap
bounds, descriptor duplication, malformed ELF tables, loaded-image association,
lookup and iteration lifetime, both ELF mini-debug classes, and oversized XZ
dictionary rejection. The small compressed parser fixtures are generated from
our own ELF metadata by `fixtures/generate.py`.
