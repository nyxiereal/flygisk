<img src="assets/icon.svg" width="64" height="64" alt="">

# Flygisk

Created in [T3 Code](https://t3.codes).

Flygisk is a Rust Zygisk runtime packaged as a KernelSU module. Its built-in WebUI manages runtime settings, Zygisk modules, per-app policies, and mount diagnostics.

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

Run `./build.sh` with the Android NDK toolchain configured in `.cargo/config.toml`. The installable module is `dist/flygisk.zip`.

See the [Duck Detector audit](docs/duck-detector-audit.md) for the recorded scan and its limits.
