<img src="assets/icon.svg" width="64" height="64" alt="">

# Flygisk

Created in [T3 Code](https://t3.codes).

Flygisk is a Rust Zygisk runtime packaged as a KernelSU module. Its built-in WebUI manages runtime settings, Zygisk modules, per-app policies, and mount diagnostics.

Flygisk requires Android 11 or newer. Zygisk APIs 1 through 5 are supported on
ARM64 and ARM32. Root policy discovery
supports KernelSU, APatch, and Magisk. Disable Magisk's built-in Zygisk before
installing Flygisk. The installer uses the ARM daemon on ARM-only devices.
See [runtime validation](docs/runtime-validation.md) for the Redmi results and
the platforms that still need hardware testing.

Scalar and object-handle changes in pre-specialization callbacks require a
supported app deferral or direct-specialization path. System-server and fallback
fork callbacks reject these changes with a diagnostic. State-dependent module
APIs belong to Zygote's initializing thread. See the [runtime limits](crates/flygisk-zygisk/README.md).

Native API v4 is available through automatic init attachment for services
declared in `zn_modules.txt` and the root-only `native-run` launcher for
module-owned executables. Native attachment defaults on and starts only when
an enabled module declares targets. Set `init_attach=0` to disable it.
HyperOS runtime callbacks are not
implemented. See the [native host guide](crates/native-host/README.md) for
module declarations and API behavior.

## Mounting

Flygisk works with [NoMount](https://github.com/maxsteeel/nomount) and other KernelSU metamodules. When NoMount is selected at `/data/adb/metamodule`, its `metamount.sh` handles module files through VFS redirection. Flygisk defers its boot-time mounter so the two engines do not both publish the same files.

The WebUI reports NoMount's installation, enabled state, kernel availability, and kernel version. NoMount redirections do not appear in `/proc/1/mountinfo`. The mounts list shows actual mounts only.

For diagnosis, run these as root:

```sh
/data/adb/modules/flygisk/bin/flygiskd ctl status
/data/adb/modules/flygisk/bin/flygiskd mount --dry-run
```

With NoMount selected, `mount --force` reapplies enabled modules through its installed `bin/nm module load` command, in module order. It respects `disable`, `remove`, `skip_mount`, and NoMount's safe-mode marker. A missing kernel API causes an error. If a module fails, earlier redirections remain loaded and the command reports the failure. NoMount owns persistence and boot initialization.

Install NoMount separately using its upstream instructions. Its bundled kernel modules require a supported GKI kernel. Older kernels need NoMount built in or a matching kernel module. Flygisk does not install or load a kernel module. With another metamodule selected, Flygisk defers to it. Without a metamodule, the existing fallback mounter follows `auto_mount_fallback`.

## Build

Run `./build.sh` with Python 3.11 or later, Rust 1.100.1 with `rust-src`, Android NDK 30.0.16248370, CMake 4.0.2 or newer, and Ninja. NDK discovery uses `ANDROID_NDK_HOME`, `ANDROID_NDK_ROOT`, or the standard Android SDK locations. The installable module is `dist/flygisk.zip`. The build also writes a versioned ZIP, SHA-256 files, and KernelSU update metadata.

See [build and release instructions](docs/build-release.md) for setup, reproducibility, and CI checks.

See [boot recovery](docs/boot-recovery.md) for safe-mode status, startup limits, and reset commands.

Flygisk uses GPL-3.0-or-later. See [LICENSE](LICENSE). The WebUI's Material icon paths retain their [Apache 2.0 notice](module/webroot/NOTICE) and [license](module/webroot/LICENSE-material-icons.txt).

See the [Duck Detector audit](docs/duck-detector-audit.md) for the recorded scan and its limits.
