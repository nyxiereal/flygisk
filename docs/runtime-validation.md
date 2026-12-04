# Runtime validation

The December 4, 2026 checks use a Redmi M2006C3MNG running Android 14,
KernelSU 32308, SELinux enforcing, and kernel
`4.19.275-niigo-enanan-yoka-ks32386`. Magic Mount is the selected metamodule.
This device has both ARM Zygotes. Flygisk's original configuration and enabled
Vector installation are preserved.

## Runtime safety audit

The audit repairs cover runtime borrow lifetimes, synchronous native PLT calls,
thread-owned PLT queues, loader lifetime and permission restoration, transactional
initialization, and inline-hook handle ownership. They also cover mount isolation
and registration rollback, root-manager deadlines and policy refresh, daemon
health retries, init-tracer signals and deadlines, and ARM32 wire-string bounds.

Phone tests exposed an additional Android ARM64 pointer-tag issue in mapping
checks. Those checks now compare untagged addresses while preserving the original
pointers for memory access. The existing heap-backed JNI fixtures remain in use.

Android 11 is now the minimum supported version. System-server and fallback
fork callbacks reject scalar and object-handle replacement. Direct specialization
and supported app deferral retain argument forwarding. Direct FD exemptions do
not need an ignore-array update because Android has already completed its FD
sweep. Fork fallback exemptions remain unsupported.

After these repairs, all 131 host Rust tests and 15 Python tests passed. All
workspace test binaries compiled for both Android ABIs, and 130 Rust tests
passed on the phone in each ABI. Clippy completed with warnings.

The installed revision passed the unchanged API 1 through 5 fixtures in both
ABIs. JNI replacement returned `83` before restoration and `47` afterward.
PLT commit and restoration, direct-path FD survival, root companion echoes,
and Vector's Java hook passed. Both native executable probes exited zero with
mask `2047`, including concurrent PLT calls, independent ELF loads, and nearby
inline hooks. Enabling the tracer with only owned executable declarations
attached it to init; disabling it returned init's `TracerPid` to zero.
Terminating each verified Zygisk companion and repeating the app checks
recovered both companions with new PIDs and passing results.

After cleanup, the package booted in one attempt with zero failures, both
Zygotes and companions ready, and only the original Vector Zygisk module.
All 53 installed package files matched the built ZIP. The original configuration
bytes were restored, the temporary modules and APKs were removed, and init's
`TracerPid` was zero with no native targets configured.

Signal-delivery races, failed mount propagation, permission-restoration failure,
and stalled root-manager processes have regression coverage rather than live
fault injection on the phone. This audit does not establish support on other
Android releases or root managers.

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
original `config.conf` was restored. That initial revision required opt-in;
the native compatibility revision below enables declared targets by default.

## Zygisk Next native compatibility

The native compatibility revision fixes rejection of the public sample's
three-field manifest, lazy companion startup from a file-open hook, concurrent
PLT requests, selection of one ELF load by its base, and inline restoration
beside another independent hook. It carries the manifest's companion permission
through the versioned bootstrap. Native-only modules now have loading controls
in KernelSU's built-in WebUI.

The unmodified API 3 library from
[ZygiskNextModuleSample at `3dd921b`](https://github.com/5ec1cff/ZygiskNextModuleSample/tree/3dd921bef650086685eac64c75bd833a1c766ad3)
passed in both ABIs. Its manifest targeted an owned executable rather than
`adbd`. Both PLT and inline replacements executed, and the root companion
received the owned executable's file-open requests. Terminating each verified
sample companion and opening another file recovered the connection without a
deadlock in both ABIs.

The installed API 4 probes passed all eleven checks, with final mask `2047`,
in ARM64 and ARM32. The additional checks cover two concurrent callers completing
100 PLT hook and restoration pairs, isolation between two loads of the same ELF,
and unhooking one function while a neighboring hook remains active. Those checks
run after `main` begins because Android holds the loader lock during initial
constructors. The original eight callback checks still pass before `main`.

Without a `companion` declaration, the native probe received no companion and
reported the expected mask `2015`. A disabled fixture loaded no module and
reported mask zero. Non-root and outside-module launches failed before loading.

After installing the package through KernelSU and rebooting with the original
configuration, native attachment activated without adding an `init_attach`
setting. ARM32 `drmserver` passed at boot as UID 1019 and ARM64 `rss_hwm_reset`
passed on demand as UID 9999, both with mask `255` and root companion IPC.
The boot guard was ready in one attempt with zero failures.

Disabling the native init fixture through the built-in WebUI prevented its next
service load. Re-enabling it restored the passing callback. Setting
`init_attach=0` stopped the tracer and returned PID 1's `TracerPid` to zero.
Vector's owned Java hook still returned `hooked-by-vector` in both ABIs.

All 103 host Rust tests and 12 Python tests passed. All workspace Android test
binaries compiled in both ABIs. The ABI, PLT, and native-common unit binaries
also passed on the Redmi, 36 tests in each ABI. All 53 installed package files
checked against the ZIP matched their SHA-256 hashes. Clippy completed with
warnings; this change does not establish a warning-free workspace.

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

The final workspace passed 103 Rust tests and 12 Python packaging and boot-hook
tests. Both Android release architectures and the full workspace Android test
binaries compiled with the pinned toolchain.
Repeated packaging produced identical ZIP bytes. JavaScript and shell syntax,
workflow YAML parsing, and Git whitespace checks passed.

The installed package matched the hashes of all 53 package files checked.
The final guard revision passed both native probes again after installation.
All temporary fixture modules, APKs, launcher files, and device test binaries
were removed. The final cleanup boot completed after two daemon startup
attempts with zero failed boots, only Vector as a Zygisk module, and the
original configuration bytes intact. With no native manifests installed, the
tracer stayed stopped and PID 1's `TracerPid` was zero.
