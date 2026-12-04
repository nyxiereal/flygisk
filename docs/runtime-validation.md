# Runtime validation

The December 4, 2026 checks use a Redmi M2006C3MNG running Android 14,
KernelSU 32308, SELinux enforcing, and kernel
`4.19.275-niigo-enanan-yoka-ks32386`. Magic Mount is the selected metamodule.
This device has both ARM Zygotes. Flygisk's original configuration and enabled
Vector installation are preserved.

## Zygisk and Vector

The seven Rust ABI tests also passed when executed directly on the Redmi in
both ARM64 and ARM32 builds.

The v0.2.0 core package booted successfully in one daemon attempt. The guard
reported ready, no pending boot, zero failures, and both configured Zygotes
connected. The NativeBridge property returned to `0`.

The temporary [native fixtures](../tests/native/README.md) passed for APIs 1
through 5 in actual arm64 and ARM32 target processes. The checks cover argument
layouts and post-specialization UID, root companion echoes, JNI missing-class
handling, owned JNI hook restoration, PLT registration and restoration, legacy
regex exclusion, and module-directory descriptors for APIs 2 through 5.
Exempted descriptors survived specialization for APIs 4 and 5.

The directory and file labels follow the public Zygisk SDK contract. An
initial anonymous-pipe test received `EACCES` from SELinux after specialization;
the final descriptor test uses the labeled fixture file. It checks file
identity and contents after the UID and SELinux transition.

The [Xposed fixture](../tests/xposed/README.md) returned
`hooked-by-vector` through Vector in both ABIs. The original method returns
`unmodified`; the runner uses reflection to prevent inlining from bypassing
the hook. This verifies module functionality beyond successful library loading.

After terminating each ABI's verified Flygisk companion, a fresh target process
received ten successful echoes from a new root companion PID. The Java hook
continued to pass, and the main daemon stayed alive.

## Boot recovery

Terminating the verified ready Flygisk daemon caused the service hook to enter
safe mode with `daemon_lost_reboot_required`. It wrote its owned disable
marker, kept the NativeBridge property at `0`, and did not restart the daemon.
The WebUI changed to Offline. `boot reset` removed the owned marker and kept
the failure count at zero. `boot begin` then rejected activation in the same
boot with `reset_pending_reboot`.

After reboot, the runtime recovered in one attempt with zero failures, both
Zygotes connected, and the guard complete. The test did not interrupt Zygote
or simulate a kernel crash.

## Explicit native services

Native API v4 probes passed in both ARM64 and ARM32 module-owned executables.
Each module ran before `main` and passed all eight checks with mask `255`.
They cover exact and prefix symbol lookup, iteration and early stop, a private
symbol in compressed GNU debugdata, PLT restoration, inline hooks and original
trampolines, unhooking and duplicate rejection, a null runtime on AOSP, and
root companion IPC. A shell-like argument reached the executable literally.

Device rejection checks passed for non-root launch, a relative executable,
an executable outside the modules directory, a symlink outside that directory,
setuid executables, and library parent traversal. With the fixture disabled,
both executables ran without loading its native module.

This is an explicit root launcher for module-owned services.

## Automatic init attachment

With `init_attach=1` enabled, `flygiskd` runs `init-tracer` attached to PID 1
(`init`) when enabled modules declare `zn_modules.txt` targets. On the Redmi
(Android 14, kernel 4.19.275, KernelSU 32308, SELinux Enforcing), the temporary
[init attachment probe](../tests/native-host/init_module.cpp) passed all eight
Native API v4 checks (`mask: 255`) across both ABIs in non-root, SELinux-confined
init services:

- Boot-time ARM32 attachment to `/system/bin/drmserver` (UID 1019 `drm`,
  `companion_uid: 0`, `mask: 255`) completed during startup alongside clean boot
  guard readiness in one attempt with zero failures.
- On-demand ARM64 attachment to `/system/bin/rss_hwm_reset` (UID 9999 `nobody`,
  `companion_uid: 0`, `mask: 255`) and on-demand ARM32 restart of
  `/system/bin/drmserver` (`companion_uid: 0`, `mask: 255`) passed with
  `init_attached_count: 3` and `init_failed_count: 0`.
- Disabling `init_attach` stopped `init-tracer`, returned `/proc/1/status`
  `TracerPid` to `0`, and prevented attachment on subsequent service starts.
- Both ARM64 and ARM32 `native-run` probes continued to exit 0 with `mask: 255`,
  `argv_literal: true`, and `pass: true`.

All temporary init-attachment fixtures and report files were removed, and the
original `config.conf` (`init_attach=0` default) was restored.

## Platform limits

KernelSU is the only root manager exercised on hardware. APatch and Magisk
policy parsing and command failures have host fixtures; installations and
SELinux behavior on those managers remain unverified.

This kernel has no NoMount API or matching kernel module. NoMount status and
deferred mounting have host coverage, but VFS redirection is not exercised on
this Redmi. NoMount must be installed separately on a supported kernel.

No HyperOS device, firmware, or source tree with `hyos_spawner` is available.
HyperOS runtime support remains disabled. Android versions outside this
device's Android 14 runtime have compile and layout coverage only.

## Build checks

The final workspace passed 95 Rust tests and 12 Python packaging and boot-hook
tests. Both Android release architectures and the full workspace Android test
binaries compiled with the pinned toolchain.
Repeated packaging produced identical ZIP bytes. JavaScript and shell syntax,
workflow YAML parsing, and Git whitespace checks passed.

The installed package matched the hashes of all 23 runtime files checked.
The final guard revision passed both native probes again after installation.
All temporary fixture modules, APKs, launcher files, and device test binaries
were removed. The final boot completed in one attempt with zero failures,
only Vector as a Zygisk module, and the original Flygisk configuration intact.
