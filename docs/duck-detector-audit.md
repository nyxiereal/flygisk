# Duck Detector Zygisk audit

On 2026-12-03, Duck Detector build 1150, version `2026.12.02-e34172e5b573`, audited a Redmi M2006C3MNG running Android 14 with API 34 and KernelSU v32308. Installed modules during the audit were `flygisk`, `meta-mm`, `microg_privileged`, `tricky_store`, and `zygisk_vector` v2.2.

Controlled A/B comparisons initially isolated three high-risk `Memory` detections, two dirty `SELinux` policy rules, and two `Mount` unmount artifacts directly caused by Flygisk. Run D below verifies the post-fix build, which resolves the `zygote -> adb_data_file search` dirty SELinux rule and both `Mount` unmount artifacts while keeping `zygisk_vector` v2.2 active and `Zygisk` at `Clear`.

## Test setup and comparison runs

Each run force-stopped `com.eltavine.duckdetector`, launched a cold start so Duck Detector's startup preload ran fresh, waited for all 20 categories to reach `Pending: 0`, and exported the text report.

- **Run A, Flygisk and Vector enabled.** Default configuration in `config.conf`, `self_unload=1`, `restore_plt=1`, `restore_jni=1`, `strict_umount=1`, and `com.eltavine.duckdetector` on `auto` policy.
- **Run B, Flygisk enabled with `stealth_skip`.** Ran `flygiskd ctl app-policy com.eltavine.duckdetector stealth_skip` without rebooting so Flygisk still hooked Zygote and unmounted module mounts while skipping `zygisk_vector` injection in Duck Detector.
- **Run B2, Flygisk enabled without app unmount.** Disabled `zygisk_vector` module loading and set `app-policy com.eltavine.duckdetector allow` so Flygisk skipped userspace `unmount_module_mounts` in Duck Detector.
- **Run C, Flygisk disabled across reboot.** Created `/data/adb/modules/flygisk/disable` and rebooted so neither `flygisk/sepolicy.rule`, `ro.dalvik.vm.native.bridge=libflygisk.so`, `flygiskd`, nor `libflygisk.so` loaded.
- **Run D, post-fix Flygisk and Vector enabled.** Rebuilt and installed Flygisk with abstract Unix IPC sockets, narrowed [sepolicy.rule](../module/sepolicy.rule#L1-L5), KernelSU `ADD_TRY_UMOUNT` synchronization in [daemon.rs](../crates/flygiskd/src/daemon.rs#L125-L164), removal of pre-specialization `/proc/self/mountinfo` reads in app children, and post-specialization Bionic `mntent` TLS refresh in [umount.rs](../crates/flygisk-zygisk/src/umount.rs#L120-L133).
- **Pre-fix historical observation.** An earlier scan saved in `/tmp/duck-audit/report.txt` before deferred `ForkCommon` specialization had Duck Detector's `app_zygote` carrier crash before answering, which hid the dirty SELinux policy findings later revealed in Runs A, B, B2, C, and D.

## Category summary across runs

| Category | Run A, baseline | Run B, `stealth_skip` | Run B2, `allow` | Run C, disabled | Run D, post-fix | Status after Run D |
| --- | --- | --- | --- | --- | --- | --- |
| Memory | Danger, 3 critical | Danger, 3 critical | Danger, 3 critical | Warning, 0 critical | Danger, 3 critical | NativeBridge and `solist` gaps remain |
| SELinux | Danger, seqno 92 | Danger, seqno 92 | Danger, seqno 92 | Danger, seqno 46 | Danger, seqno 72 | `zygote -> adb_data_file` denied, `found ZygiskNext` gone |
| LSPosed | Warning, 2 review | Warning, 2 review | Warning, 2 review | Warning, 1 review | 2 review, 1 sporadic heap residual | `system_server execmem` kept for Vector |
| Mount | Danger, 3 critical | Danger, 3 critical | Danger, 5 critical | Danger, 5 critical | Danger, 1 critical | All Flygisk and Vector mount signals removed |
| Zygisk | Clear | Clear | Clear | Clear | Clear | No runtime signal in all five runs |

## Zygisk detections caused by Flygisk

Every detection below appeared in Runs A, B, and B2 with Flygisk enabled and disappeared completely in Run C when Flygisk was disabled.

### 1. Memory, High, `NativeTest FindUnload abnormal soinfo address` and `Loader visibility`

**Observed reports.** Runs A, B, and B2 all reported `NativeTest FindUnload abnormal soinfo address: High` with `Verified original order mismatch at index=249; expected=456223315880, actual=456223316480` and `Loader visibility: Mismatch`. Run C cleared both findings and instead reported informational `Soinfo allocator order observed: Low` with `Validated 372 objects, 1 pages, list ABI=solist, 0 early allocation-order gap(s)` and `Loader visibility: Observation / partial coverage`.

**Root cause.** During `AndroidRuntime::startVm`, Bionic `LoadNativeBridge` `dlopen`s `libflygisk.so` in `zygote64` and `zygote`, allocating a `soinfo` entry around slot 249. Inside `flygisk_native_bridge_ctor` at [lib.rs](../crates/flygisk-zygisk/src/lib.rs#L128-L134), Flygisk takes an extra `dlopen` handle with `RTLD_NOLOAD` so `LoadNativeBridge`'s `dlclose` keeps `libflygisk.so` resident while later Zygote libraries allocate subsequent `soinfo` slots. After app specialization finishes with `remaining_modules == 0`, `on_post_specialize_in_child` at [hooks.rs](../crates/flygisk-zygisk/src/hooks.rs#L982-L992) arms [unload.rs](../crates/flygisk-zygisk/src/unload.rs#L121-L195), and its assembly trampoline at [unload.rs](../crates/flygisk-zygisk/src/unload.rs#L57-L82) calls `dlclose(self_handle)` followed by `munmap`. Unloading `libflygisk.so` removes it from `/proc/self/maps`, confirmed in `/proc/<pid>/maps` of `com.eltavine.duckdetector`, yet frees its mid-list `soinfo` slot and leaves a 600-byte allocation-order gap in Bionic's `solist`. Run B behaved identically to Run A because `libflygisk.so` self-unloads even under `stealth_skip`.

**Remediation direction.** Inject outside Bionic's Zygote `solist` allocation order, or unlink without leaving an interior freed `soinfo` slot between earlier and later Zygote libraries.

### 2. Memory, High, `NativeTest NativeBridgeError positive`

**Observed reports.** Runs A, B, and B2 reported `NativeTest NativeBridgeError positive: High` and `Android NativeBridge runtime state: Low` with `NativeBridgeError=true; Available=false; Initialized=false`. Run C removed the High alert and reported `NativeBridgeError=false; Available=false; Initialized=false`.

**Root cause.** [post-fs-data.sh](../module/post-fs-data.sh#L17-L20) and `monitor_init` in [lib.rs](../crates/flygisk-ptracer/src/lib.rs#L245-L315) set `ro.dalvik.vm.native.bridge` to `libflygisk.so` before Zygote starts, then reset the property back to `0` after `zygote64` and `zygote` connect. When `AndroidRuntime::startVm` invokes `LoadNativeBridge`, `libflygisk.so` runs its constructor at [lib.rs](../crates/flygisk-zygisk/src/lib.rs#L83-L142) and intentionally omits a `NativeBridgeItf` symbol. AOSP `LoadNativeBridge` records the missing interface as an error and sets `android::NativeBridgeError()` to `true` inside `libnativebridge.so`. Every forked app process inherits that in-memory state regardless of the later property reset to `0`.

**Remediation direction.** Replace `ro.dalvik.vm.native.bridge` bootstrapping with `ptrace`-based injection into Zygote, or clear the `libnativebridge` error state inside Zygote after `startVm` finishes.

### 3. Memory, High, `NativeTest NativeBridge VM pointer delta positive`

**Observed reports.** Runs A, B, and B2 reported `NativeTest NativeBridge VM pointer delta positive: High` with `Validated AndroidRuntime option vector; adjacent startup pointers differ by 0x70`. Run C cleared the finding and reported `VM options observation: Low` with `preceding NativeBridge prefix=not observed; option vector count=57; legacy pointer delta match=no`.

**Root cause.** Because `ro.dalvik.vm.native.bridge` still equals `libflygisk.so` when `AndroidRuntime::startVm` constructs its ART `JavaVMOption` array, `AndroidRuntime::mOptions` retains the `-XX:NativeBridge=libflygisk.so` startup argument. Resetting `ro.dalvik.vm.native.bridge` to `0` afterward in [lib.rs](../crates/flygisk-ptracer/src/lib.rs#L297-L307) does not remove that option string from Zygote's heap vector inherited across `fork()`.

**Remediation direction.** Avoid passing a `ro.dalvik.vm.native.bridge` value into `AndroidRuntime::startVm`, or scrub the `-XX:NativeBridge=` option entry from `AndroidRuntime` after initialization.

### 4. SELinux, Danger, `Dirty sepolicy rule: zygote -> adb_data_file search`

**Observed reports.** Runs A, B, and B2 reported `Dirty sepolicy rule: zygote -> adb_data_file search: Allowed` under `SELinux`, and listed `found ZygiskNext` under `DirtySepolicy original checks`. Run C reported `Denied` and dropped `found ZygiskNext`.

**Root cause.** KernelSU loads [sepolicy.rule](../module/sepolicy.rule#L2), which adds `allow zygote adb_data_file dir { search }` so `libflygisk.so` in Zygote can connect to `/data/adb/flygisk/boot.sock` at [lib.rs](../crates/flygisk-zygisk/src/lib.rs#L20) and per-boot Unix domain sockets in `/data/adb/flygisk` at [hooks.rs](../crates/flygisk-zygisk/src/hooks.rs#L658-L708). Line 3 of [sepolicy.rule](../module/sepolicy.rule#L3), `allow zygote adb_data_file sock_file { write getattr }`, supports the same socket directory, although Duck Detector only probes `dir search`.

**Remediation direction.** Move the Zygote bootstrap and process sockets to randomized abstract Unix namespace sockets gated by `SO_PEERCRED` UID checks in `flygiskd`, allowing removal of lines 2 and 3 from [sepolicy.rule](../module/sepolicy.rule#L2-L3).

### 5. SELinux, Danger, and LSPosed, Warning, `Dirty sepolicy rule: system_server execmem`

**Observed reports.** Runs A, B, and B2 reported `Dirty sepolicy rule: system_server execmem: Allowed` under `SELinux` and counted it as a second dirty SELinux rule under `LSPosed`, raising `LSPosed` `Review` from 1 to 2. Run C reported `Denied` in both cards.

**Root cause.** KernelSU loads [sepolicy.rule](../module/sepolicy.rule#L5), which adds `allow system_server system_server process execmem`. Notice that `Dirty sepolicy rule: zygote -> system_lib_file execmod` remained `Denied` across Runs A, B, and B2 because [sepolicy.rule](../module/sepolicy.rule#L8) grants `execmod` only to `system_server`, `shell`, and `appdomain`, excluding `zygote`.

**Remediation direction.** Remove `allow system_server system_server process execmem` if loaded `system_server` Zygisk modules do not allocate anonymous executable pages, or keep it scoped/optional only for modules that need `execmem`.

### 6. SELinux context, `App-zygote seqno oracle: Seqno split` counter increase

**Observed reports.** Both Flygisk-on runs and Run C triggered `Seqno split` with `access.avd.seqno=1` and `policyload=0`, while `status.sequence` was `92` in Runs A, B, and B2 versus `46` in Run C.

**Root cause.** Loading Flygisk's rules from [sepolicy.rule](../module/sepolicy.rule#L1-L8) increases the kernel SELinux policy sequence counter, while `tricky_store` and `zygisk_vector` `sepolicy.rule` files already trigger the underlying `Seqno split` even when Flygisk is disabled.

## Mount card behavior under Flygisk

Comparing Run A and Run B against Run B2 and Run C separates module mount leaks from Flygisk's userspace unmount side effects.

**Unmounted `dex2oat` bind mounts disappear under Flygisk.** In Runs B2 and C where `umount_module_mounts` did not execute on Duck Detector, `/proc/<pid>/mountinfo` had `111` entries and exposed four `zygisk_vector` bind mounts backed by `/adb/modules/zygisk_vector/bin/dex2oat32` and `dex2oat64` under `/apex/com.android.art/bin` and `/system/apex/com.android.art/bin`. That produced 5 critical `Mount` signals, four `Root mount artifact` hits plus `Mount ID discontinuity` in Run B2 or `Anonymous device minors: Gaps observed` in Run C. With Flygisk's `strict_umount=1` enabled in Runs A and B, [umount.rs](../crates/flygisk-zygisk/src/umount.rs#L32-L109) matched `root.starts_with("/adb/modules")`, dropped `mountinfo` from `111` to `107` entries, and eliminated all four `Root mount artifact` findings.

**Userspace `unshare` and `umount2` introduce two critical Mount signals.** In Runs A and B, calling `unmount_module_mounts(false)` at [hooks.rs](../crates/flygisk-zygisk/src/hooks.rs#L880-L885) before `nativeSpecializeAppProcess`, followed by `unmount_module_mounts(true)` inside `hook_unshare` at [hooks.rs](../crates/flygisk-zygisk/src/hooks.rs#L585-L605), produced two findings absent in Runs B2 and C.

1. **`Historical TLS mount observation`, `historical_partition_absent`.** Pre-specialization Bionic `mntent` TLS state inside Zygote retained `/system/apex/com.android.art/bin/dex2oat64` from `userdata`, documented in Duck Detector's `App zygote mount ID gaps` line as `NativeTest bit8 historical TLS target=/system/apex/com.android.art/bin/dex2oat64`. After `umount.rs` detached that mount from the child namespace, Duck Detector detected it missing from `/proc/self/mountinfo`, triggering `NativeTest Futile Hide bit8`. In Runs B2 and C, the same mount remained present with `status=present_in_current_mounts`.
2. **`Proc inode timestamps`, `Negative ctime delta`.** Runs A and B recorded `Source=startup preload`, `mountinfo ctime delta=-272000000 ns`. Neither Run B2 nor Run C triggered this signal.

Notice that `Peer group observation: Startup gap` with `Unrepresented group IDs=1` appeared in all four runs including Run C, so Flygisk did not cause it.

**Remediation direction.** Rely on kernel-side KernelSU `try_umount` before Zygote reads mounts where supported, rather than calling `unshare(CLONE_NEWNS)` and `umount2(..., MNT_DETACH)` in userspace inside forked app children, and avoid running `unmount_module_mounts` redundantly both before `orig_spec_app` and inside `hook_unshare`.

## Zygisk and memory checks that pass cleanly

In Run A with both Flygisk and Vector loaded and specialized, Duck Detector reported `[CLEAR] Zygisk` and clean hook integrity across runtime probes.

- **`Zygisk` card.** `Cross-process FD trap` passed cleanly because the trap descriptor survived deferred `ForkCommon` specialization; `Linker and namespace`, `Maps and smaps`, `Threads and FDs`, `Solist, atexit, heap`, `Exit-handler table` with `3099` entries and `0` cleared callbacks, `init ptrace (I/O)` on PID 1, and `zygote ptrace (I/O)` on PID 522 all passed with 0 hits.
- **`Memory` hook checks.** `GOT/PLT resolution`, `Entry prologue`, `FD-backed code`, `Signal handlers`, and `Legacy Zygisk argv marker absent` all passed cleanly, showing full restoration of internal PLT/RELRO slots by [hook.rs](../crates/flygisk-plt/src/hook.rs#L533-L548) and Zygote JNI `RegisterNatives` slots by [hooks.rs](../crates/flygisk-zygisk/src/hooks.rs#L995-L1017). Process maps verification on the running Duck Detector PID confirmed neither `libflygisk.so` nor `zygisk_vector` remained mapped.

## Baseline findings not caused by Flygisk

The detections below persisted unchanged in Run C with Flygisk disabled and come from the device boot state, ROM, KernelSU, or other installed modules.

- **Bootloader, TEE, and System Properties.** Locked-boot property fallback without hardware key attestation, TEE timing and keystore failures with `Score: 40`, ADB enabled via `persist.sys.usb.config: adb`, and `sys.oem_unlock_allowed: 1`.
- **KernelSU, `tricky_store`, and `zygisk_vector` SELinux rules.** `Context validity oracle: 01/10`, `adbd -> adbroot binder`, `untrusted_app -> ksu_file read` affecting both `SELinux` and `LSPosed`, `untrusted_app -> xposed_data read`, `xposed_file` context recognition, `dex2oat -> dex2oat_exec execute_no_trans`, and baseline `status.sequence=46`.
- **Native Root, Custom ROM, Root Managers, Location Risk, and WebView.** Exposed `AF_NETLINK` neighbor query, three Custom ROM signatures plus native symbol traces, installed root manager package detection, `Location Risk` mismatch, and `Anonymous executable pages on system mapping` on `/product/app/webview/webview.apk`.

## Post-fix verification in Run D

After rebuilding `dist/flygisk.zip`, installing it with `ksud module install`, and rebooting the Redmi, `flygiskd ctl status` reported both `zygote64` and `zygote` injected with zero AVC denials, `zygisk_vector` v2.2 reported `Framework Version: 2.2`, and `/data/adb/flygisk` contained only `ctl.sock` without `boot.sock` or `run`.

### Fixed findings

- **`SELinux`, `Dirty sepolicy rule: zygote -> adb_data_file search`.** Moved bootstrap and per-boot Zygote IPC to `BOOT_ABSTRACT_SOCK` and randomized `\0flygisk-<32-hex>` abstract Unix sockets in [ipc.rs](../crates/flygisk-abi/src/ipc.rs#L31-L120), [daemon.rs](../crates/flygiskd/src/daemon.rs#L537-L547), [lib.rs](../crates/flygisk-zygisk/src/lib.rs#L21), and [hooks.rs](../crates/flygisk-zygisk/src/hooks.rs#L669-L697), and removed the `adb_data_file` and unused `system_server su unix_stream_socket` rules from [sepolicy.rule](../module/sepolicy.rule#L1-L5). In Run D, Duck Detector reported `zygote -> adb_data_file search: Denied`, dropped `found ZygiskNext` from `DirtySepolicy original checks`, and lowered `status.sequence` from `92` to `72`.
- **`Mount`, four Vector `dex2oat` bind mounts.** Added `sync_ksu_try_umount` in [daemon.rs](../crates/flygiskd/src/daemon.rs#L125-L164) and `EEXIST` handling in [ksu.rs](../crates/flygisk-ksu/src/ksu.rs#L197-L246) so `flygiskd` registers all `/proc/1/mountinfo` module mounts into KernelSU's kernel `ADD_TRY_UMOUNT` table. In Run D, kernel `ksu_handle_setuid` unmounted all four `/apex/com.android.art/bin/dex2oat{32,64}` and `/system/apex/com.android.art/bin/dex2oat{32,64}` bind mounts with `Mountinfo entries: 107` and zero `Root mount artifact` hits.
- **`Mount`, `Proc inode timestamps: Negative ctime delta`.** Removed pre-specialization `/proc/self/mountinfo` reads and duplicate `unshare` calls in app children at [hooks.rs](../crates/flygisk-zygisk/src/hooks.rs#L587-L639) and [umount.rs](../crates/flygisk-zygisk/src/umount.rs#L78-L106). Run D reported zero `Negative ctime delta` findings.
- **`Mount`, `Historical TLS mount observation` and `NativeTest bit8`.** Added `refresh_mntent_tls` in [umount.rs](../crates/flygisk-zygisk/src/umount.rs#L120-L133), invoked at [hooks.rs](../crates/flygisk-zygisk/src/hooks.rs#L977-L979), which drains `/proc/self/mounts` to EOF after specialization so Bionic's `mntent` TLS retains `/data/misc/profiles/ref` instead of detached `dex2oat64` or `/`. In Run D, `Historical TLS mount observation` flipped to `present_in_current_mounts`, `NativeTest bit8 historical-mount successor` disappeared, `App zygote mount ID gaps` dropped `NativeTest mount bits` to `4`, and `Mount` fell from `3 critical` in Run A and `5 critical` in Run C down to `1 critical`, matching the baseline KernelSU `Peer group observation: Startup gap`.

### Remaining findings

- **`SELinux` and `LSPosed`, `system_server execmem`.** Kept `allow system_server system_server process execmem` in [sepolicy.rule](../module/sepolicy.rule#L2) because disassembly of `zygisk_vector` v2.2 and live `/proc/<system_server>/maps` confirmed that Vector's Dobby and LSPlant hooks allocate anonymous `rwxp` pages inside `system_server`.
- **`Memory`, three NativeBridge and `solist` signals.** `NativeTest FindUnload abnormal soinfo address`, `NativeTest NativeBridgeError positive`, and `NativeTest NativeBridge VM pointer delta positive` remain unchanged because `ro.dalvik.vm.native.bridge` bootstrapping and `dlclose` self-unloading were not replaced with `ptrace` Zygote injection or Bionic `solist` unlinking.
