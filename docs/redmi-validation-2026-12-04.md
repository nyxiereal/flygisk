# Redmi validation, 4 December 2026

## Device and scope

The connected Xiaomi Redmi, model M2006C3MNG, runs Android 14 with KernelSU/KowSU 32308 and kernel `4.19.275-niigo-enanan-yoka-ks32386`. Its selected metamodule is Magic Mount, `meta-mm` v1.3.2. Android System WebView is 146.0.7680.153.

This check covers NoMount integration, the Material 3 WebUI, packaging, and boot compatibility with the current mounter. It does not repeat the detector audit or establish compatibility with every Zygisk module.

## NoMount

The integration follows [NoMount upstream](https://github.com/maxsteeel/nomount/tree/6849f00a342b80338fb4398765f75f014dbcd557) at commit `6849f00a342b80338fb4398765f75f014dbcd557`, including `metamount.sh`, its safe-mode marker, `nm version`, and `nm module load`.

The upstream CLI was compiled for Android arm64 and its read-only `version` probe was run as root on the Redmi. It exited with status 1 and returned no version. The current kernel does not expose this NoMount API. NoMount is not installed on the phone.

NoMount's [kernel requirements](https://github.com/maxsteeel/nomount#-do-i-need-a-custom-kernel) require a supported GKI kernel for the bundled LKM, or built-in support/a matching LKM on legacy kernels. Live NoMount VFS redirection could not be exercised on this Redmi. Magic Mount remains selected.

## Build and backend checks

- `cargo test -p flygisk-ksu -p flygiskd` passed all 22 tests on the host.
- The same 22 tests passed as Android arm64 executables on the Redmi. Four cover NoMount availability, disabled and removed modules, safe mode, ordered loading, CLI failure, and timeout handling. The loader tests use temporary mock CLI fixtures, not a live NoMount kernel.
- Both release targets, `aarch64-linux-android` and `armv7-linux-androideabi`, built successfully through `build.sh`.
- The new arm64 release binary ran on the Redmi. `mount --dry-run` deferred to the selected metamodule. `mount --force --dry-run` planned `flygisk` and `microg_privileged` under `system` without mounting them.
- Shell syntax checks and the module ZIP integrity check passed.
- Clippy passed for the affected crates. Promoting every warning to an error encounters the existing `collapsible_if` warning in `crates/flygisk-ptracer/src/lib.rs:302`; the new NoMount code passes with warnings denied.

## WebUI checks

JavaScript syntax checks passed. The paired text and background colors in both themes meet a 4.5:1 contrast ratio for the checked primary, container, surface, and supporting-text roles. The component mapping and official guideline links are recorded in [the Material 3 notes](material3-webui.md).

Manual checks ran inside KowSU/KernelSU's built-in WebUI after reboot:

- Runtime reported the live daemon, both Zygotes, both companions, the selected Magic Mount backend, and NoMount as not installed.
- All four navigation destinations opened. A shared scroll-position issue found during testing was fixed, and switching sections now starts at the top.
- The module list showed all five installed modules and an accessible Vector switch. Module loading was not toggled during this check.
- Searching for `com.metrolist.music` returned one of 161 packages. Its native policy chooser opened with the expected options, and Automatic remained selected.
- Reload config and Reload log returned live daemon data. Verbose diagnostics was switched on and off through the WebUI, with both saved values verified through `ctl config-get`.
- Light and dark themes rendered on the phone. The original dark mode and Large text setting were preserved.
- The device accessibility audit found no missing control names or undersized targets on the runtime overview and runtime switches. This is a partial automated screen audit, not a TalkBack session.

Screenshots and test logs are under `/tmp/flygisk-redmi-20261204/` on the host. Full TalkBack navigation, live NoMount redirection, and other device models remain unchecked.

## Installation

The verified `dist/flygisk.zip` was installed with the phone's KernelSU module installer and the phone rebooted successfully. Before reboot, the staged daemon and all three WebUI files matched the host's SHA-256 hashes. The scroll-position fix was then copied to the installed WebUI and checked after reopening it.

The final ZIP's SHA-256 is `38d43d172415f081caf1085db6c996e1e8725c39a3818b7e410ba8b68c20d63c`. All installed runtime binaries, libraries, and WebUI files match that package. The daemon remained running with both Zygotes injected. Configuration values match the original settings after the switch test.

## Recovery copy

The previous installed Flygisk directory and its configuration summary were saved on the host under `/tmp/flygisk-redmi-20261204/` before installation. These files are temporary and do not provide a permanent backup.
