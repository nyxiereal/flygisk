# Changelog

## Unreleased

Fix re-entrant JNI state access, PLT call ownership and target lifetime,
permission restoration, partial initialization rollback, and native inline
unhook ownership. JNI fixtures now verify replacement execution before restore.
Normalize Android ARM64 pointer tags for mapping checks while retaining the
original tagged pointers for memory access.
Retain FD-loaded PLT targets through a verified unique SONAME when their path
cannot be reopened. Preserve FD exemptions after direct-specialization cleanup.

Require mount propagation isolation before detach, preserve existing mount
registrations during rollback, bound root-manager output and deadlines, and
publish root-policy refreshes only after complete validation. Health checks
retry transient control failures while the recorded daemon remains alive.

Fix init-tracer cleanup signals, stop/resume handling, pending-exec wakeups,
and ARM32 wire-string bounds. Reject Android 10 at installation and runtime.
Reject unsupported specialization argument changes with diagnostics while
preserving callbacks that leave those arguments unchanged.

## v0.2.0

Zygisk modules can use APIs 1 through 5, including the legacy argument layouts
and regex PLT hooks. JNI hooks handle direct and indexed method IDs with
guarded lookup and null results on unsupported methods. Root policy discovery
supports KernelSU, APatch, and Magisk. ARM-only installs use the ARM daemon.

Boot protection limits initial starts, requires both configured Zygotes to
connect, and disables Flygisk when a ready daemon is lost. Companion processes
can reconnect within a bounded restart budget. The WebUI shows root-manager
and boot-protection status.

Native API v4 runs in explicitly launched module-owned services (`native-run`)
and in init-spawned services when `init_attach` is enabled and an
enabled module declares `zn_modules.txt` targets. It includes symbol lookup,
PLT hooks, inline hooks with restoration, and root-brokered companion IPC for
non-root init services. HyperOS runtime callbacks remain unsupported.

Native attachment now defaults on, preserves an explicit `init_attach=0`, and
accepts the upstream manifest's optional `companion` marker. Native-only modules
have WebUI loading controls. Declared companions start before explicit-launch
callbacks and can recover when a module hooks file opens. Native PLT calls patch
one requested image synchronously, including concurrent callers. Inline unhook
preserves independent nearby hooks.

Builds discover the Android NDK through standard environment variables and SDK
paths. Versioned install ZIPs include licenses, SHA-256 files, and KernelSU
update metadata. CI runs native tests, builds both Android architectures,
and uploads release assets when a matching tag is pushed.

## v0.1.0

Initial development build of the Flygisk Rust Zygisk runtime for arm64 Android,
with an arm32 companion and library, KernelSU WebUI, module management, and
mount diagnostics. Runtime compatibility still needs device testing.
