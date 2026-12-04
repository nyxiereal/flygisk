# Native host

Flygisk provides Native API v4 in two modes:

1. Automatic init attachment, enabled by default: when `init_attach` is enabled
   and at least one enabled module declares targets in `zn_modules.txt`, `flygiskd` runs a separate
   `init-tracer` process attached to PID 1 (`init`) via `PTRACE_SEIZE`. Matching
   services spawned by `init` pause at `AT_ENTRY` after the dynamic linker
   finishes loading dependencies and before `main`, receive open
   `system_lib_file`-labeled descriptors over a root-authenticated Unix socket
   (with live per-domain SELinux policy rules applied strictly for each matched
   service domain), load `libflygisk_native.so` and matching module libraries,
   and invoke `onModuleLoaded`. Companion connections from non-root or
   SELinux-confined init services are brokered through `flygiskd` to root
   `native-companion` subprocesses. When `init_attach` is disabled or no enabled
   module declares `zn_modules.txt` targets, `init-tracer` stays stopped and PID 1
   is not traced.
2. Explicit launch: `flygiskd native-run /absolute/module/executable [args...]`
   loads configured libraries from enabled modules into a new, explicitly chosen
   module-owned executable directly below `/data/adb/modules`.

Both routes call `onModuleLoaded` after dynamic dependencies are loaded and
before `main`. Flygisk provides no HyperOS callbacks; `getRuntime` returns null
because no HyperOS runtime interface is available.

The native host is separate from the ART/Zygisk library. The implementation uses
our own Rust declarations of the functional
[ZygiskNext API v4 contract](https://raw.githubusercontent.com/Dr-TSNG/ZygiskNext/main/zygisk_next_api.h).
No ZygiskNext implementation code or binaries are included. The API table is ten
function pointers. `zn_module` has a version integer and load callback;
`zn_companion_module` has a version integer, load callback, and connection callback.
The conformance target is API v4. Invalid version values or callbacks fail the
launch before the service reaches `main`.

## Module declaration

Put `zn_modules.txt` in the module directory. The grammar follows the
[public module sample](https://github.com/5ec1cff/ZygiskNextModuleSample#module-declaration):

```text
name=my-service native/arm64-v8a/module.so
path=/data/adb/modules/example/bin/my-service companion native/arm64-v8a/module.so
```

Each nonempty, non-comment line contains one scope, one library path, and an
optional `companion` marker before or after the library path. The marker permits
`connectCompanion` for that declaration. Without it, connections return `-1`.
`name=` matches the canonical executable's filename; `path=` matches its
canonical absolute path. Relative library paths start at the declaring module.
Absolute library paths must still resolve inside that module. Parent traversal,
symlink escapes, malformed records, and matching libraries with the wrong ELF
architecture are rejected. Duplicate declarations load a library once.

Only libraries from modules without `disable` or `remove` markers and without a
Flygisk `disabled_module` setting are selected. An explicitly selected executable
may belong to a disabled module, but that module's library declarations remain
disabled. This supports checking the disabled case without granting automatic
execution. Provide distinct executable names/scopes for the two ABIs.

## Launch and lifetime

The launcher requires both real and effective UID zero. Files must be regular,
canonical, root-owned, and not writable by group or others. Setuid/setgid files,
scripts, static executables, other ELF architectures, and executables outside
module directories are rejected. Arguments go directly to `execveat`; there is
no shell. An open executable descriptor pins its identity during launch.

The host payload and the companion executable are chosen next to the launcher:

```text
bin/flygiskd
bin/flygisk-cp32
lib64/libflygisk_native.so
lib64/libshadowhook.so
lib64/libshadowhook_nothing.so
lib/libflygisk_native.so
lib/libshadowhook.so
lib/libshadowhook_nothing.so
```

The launcher passes bounded, versioned bootstrap data in a root-owned, sealed
memfd. It carries the executable identity, canonical module roots, library
identities, and inherited library descriptors. The host checks these values
again, consumes the descriptors, and removes its preload/bootstrap environment
before callbacks. Bootstrap and module descriptors regain close-on-exec before
foreign callbacks. A bootstrap or load failure exits with status 125.

Module libraries remain loaded for the service's lifetime. Each declared
companion is a private root subprocess using `native-companion --bootstrap-fd N`, a sealed
one-module bootstrap, a private socket pair, and root peer checks. Its load
callback runs once. Each `connectCompanion` request receives a separate stream
socket, owned by the module. The client and callback must close their own
endpoints. A dead companion is restarted on the next connection, with one retry.
The private control connection closes when the host exits, ending the companion.
The explicit launcher prepares declared companions before module callbacks.
Recovery rejects recursive connections from a file-open hook on the same thread.
This does not use or change the Android Zygisk daemon's companion protocol.

## API behavior

PLT hooks use the existing `flygisk-plt` engine and identify one loaded image by
its base and actual mapped device/inode. Each native call applies its own request
under the loader lock, with serialized patching and no shared pending queue.
Passing the returned original pointer restores that import. Missing symbols, unknown bases, and failed patches return
`ZN_FAILED`.

Inline hooks use checksum-pinned ShadowHook in unique mode. An already hooked
address is rejected. Unhooking uses its restoration API. The device fixtures
check restored function behavior while a nearby independent hook remains active.
Inputs and returned trampolines must be executable mappings.
Failures return `ZN_FAILED`; unsupported environments are never reported as
successful hooks. This API is provided for Android ARM/Thumb and AArch64.

Resolvers accept a loaded library's absolute path or unambiguous filename.
A supplied base must match that image. File identity and program headers must
match its current mapping. Named and prefix lookup include defined symbols from
`.dynsym`, `.symtab`, and XZ-compressed `.gnu_debugdata`. Iteration stops when the
callback returns false and permits freeing its resolver inside the callback.
TLS offsets, undefined symbols, and addresses outside the image's load segments
are excluded. A resolver that no longer names a loaded image fails lookup.
Malformed images and unsupported section-table formats fail explicitly.

Limits include 64 selected libraries, a 64 KiB bootstrap/manifest, 4096-byte
paths and symbol names, 128 MiB source ELF images, one million symbol records,
and 32 MiB symbol-name storage per image. GNU debugdata has a 64 MiB decoder
budget and a 32 MiB output limit. The bundled fixture tests oversized dictionary
rejection as well as both ELF classes.

## Build and verification

The Cargo build script builds the pinned native dependency itself. CI may run
`cargo test --workspace --locked --target ... --no-run` before `build.sh`.
It uses the shared portable NDK resolver and CMake/Ninja. Downloaded source is
checksum-checked; build logs are kept in Cargo's native-host output directory.
There are no separately installed hooking binaries.

[Dependency sources, pin, and licenses](../../tools/native-vendor/README.md)
are included with the release payload. The owned device probes and exact run
expectations are in [tests/native-host](../../tests/native-host/README.md).
