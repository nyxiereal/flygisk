# Changelog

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
and in init-spawned services when opt-in `init_attach=1` is enabled and an
enabled module declares `zn_modules.txt` targets. It includes symbol lookup,
PLT hooks, inline hooks with restoration, and root-brokered companion IPC for
non-root init services. HyperOS runtime callbacks remain unsupported.

Builds discover the Android NDK through standard environment variables and SDK
paths. Versioned install ZIPs include licenses, SHA-256 files, and KernelSU
update metadata. CI runs native tests, builds both Android architectures,
and uploads release assets when a matching tag is pushed.

## v0.1.0

Initial development build of the Flygisk Rust Zygisk runtime for arm64 Android,
with an arm32 companion and library, KernelSU WebUI, module management, and
mount diagnostics. Runtime compatibility still needs device testing.
