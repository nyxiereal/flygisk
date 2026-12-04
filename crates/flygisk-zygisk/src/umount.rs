//! In-child mount namespace isolation and module mount detachment.

use libc::{c_char, CLONE_NEWNS, MNT_DETACH, MS_REC, MS_SLAVE};
use std::ffi::CString;
use std::fs;

fn unescape_mountinfo(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let o1 = bytes[i + 1];
            let o2 = bytes[i + 2];
            let o3 = bytes[i + 3];
            if (b'0'..=b'7').contains(&o1)
                && (b'0'..=b'7').contains(&o2)
                && (b'0'..=b'7').contains(&o3)
            {
                let v = ((o1 - b'0') << 6) | ((o2 - b'0') << 3) | (o3 - b'0');
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn collect_module_mount_points(mountinfo: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_parts: Vec<&str> = left.split(' ').collect();
        let right_parts: Vec<&str> = right.split(' ').collect();
        if left_parts.len() < 5 || right_parts.len() < 2 {
            continue;
        }
        let root = unescape_mountinfo(left_parts[3]);
        let mount_point = unescape_mountinfo(left_parts[4]);
        let fstype = right_parts[0];
        let source = unescape_mountinfo(right_parts[1]);
        let super_opts = right_parts.get(2).copied().unwrap_or("");

        let is_module_source = matches!(
            source.as_str(),
            "KSU" | "APatch" | "magisk" | "flygisk" | "magic_mount" | "worker"
        );
        let is_adb_bind = root.starts_with("/adb/modules")
            || root.starts_with("/data/adb/")
            || source.contains("/data/adb/");
        let is_module_overlay = fstype == "overlay"
            && (is_module_source
                || super_opts.contains("/data/adb/")
                || super_opts.contains("/adb/modules"));
        let is_system_target = mount_point.starts_with("/system")
            || mount_point.starts_with("/vendor")
            || mount_point.starts_with("/product")
            || mount_point.starts_with("/system_ext")
            || mount_point.starts_with("/odm")
            || mount_point.starts_with("/oem");

        if is_adb_bind || is_module_overlay || (is_module_source && is_system_target) {
            targets.push(mount_point);
        }
    }
    // Unmount deepest child mounts first.
    targets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    targets
}

/// Unshares the child mount namespace (making propagation slave) and detaches given mount paths
/// without opening `/proc/self/mountinfo` in the child process.
pub unsafe fn unmount_paths(targets: &[String], already_unshared: bool) -> usize {
    if targets.is_empty() {
        return 0;
    }

    if !already_unshared {
        if libc::unshare(CLONE_NEWNS) != 0 {
            return 0;
        }
    }
    let root = b"/\0";
    detach_after_isolation(
        targets,
        || {
            libc::mount(
                core::ptr::null(),
                root.as_ptr() as *const c_char,
                core::ptr::null(),
                MS_SLAVE | MS_REC,
                core::ptr::null(),
            ) == 0
        },
        |path| CString::new(path).is_ok_and(|path| libc::umount2(path.as_ptr(), MNT_DETACH) == 0),
    )
}

fn detach_after_isolation(
    targets: &[String],
    isolate: impl FnOnce() -> bool,
    mut detach: impl FnMut(&str) -> bool,
) -> usize {
    if !isolate() {
        return 0;
    }
    targets.iter().filter(|path| detach(path)).count()
}

/// Unshares the child mount namespace (making propagation slave) and detaches module mounts.
pub unsafe fn unmount_module_mounts(already_unshared: bool) -> usize {
    let Ok(text) = fs::read_to_string("/proc/self/mountinfo") else {
        return 0;
    };
    let targets = collect_module_mount_points(&text);
    unmount_paths(&targets, already_unshared)
}

/// Refreshes Bionic's per-thread `mntent` TLS buffer against the child's post-unmount
/// `/proc/self/mounts` view so stale pre-fork Zygote entries are overwritten.
#[cfg(target_os = "android")]
pub unsafe fn refresh_mntent_tls() {
    extern "C" {
        fn setmntent(filename: *const c_char, type_: *const c_char) -> *mut libc::FILE;
        fn getmntent(stream: *mut libc::FILE) -> *mut libc::c_void;
        fn endmntent(stream: *mut libc::FILE) -> libc::c_int;
    }
    let path = b"/proc/self/mounts\0";
    let mode = b"r\0";
    let fp = setmntent(
        path.as_ptr() as *const c_char,
        mode.as_ptr() as *const c_char,
    );
    if !fp.is_null() {
        while !getmntent(fp).is_null() {}
        let _ = endmntent(fp);
    }
}

#[cfg(not(target_os = "android"))]
pub unsafe fn refresh_mntent_tls() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_isolation_never_detaches_a_mount() {
        let targets = vec!["/system/example".into()];
        let detached = detach_after_isolation(&targets, || false, |_| panic!("unsafe detach"));
        assert_eq!(detached, 0);
        assert_eq!(detach_after_isolation(&targets, || true, |_| true), 1);
    }

    #[test]
    fn identifies_ksu_and_adb_mounts_deepest_first() {
        let sample = "\
15 24 0:16 / /dev rw,nosuid - tmpfs tmpfs rw
97 24 0:34 /system/etc/permissions /system/etc/permissions ro - tmpfs KSU rw
121 97 259:9 /adb/modules/microg/system/etc/permissions/a.xml /system/etc/permissions/a.xml ro - f2fs /dev/block/userdata rw
122 24 0:34 /system/priv-app /system/priv-app ro - tmpfs KSU rw
";
        let targets = collect_module_mount_points(sample);
        assert_eq!(
            targets,
            vec![
                "/system/etc/permissions/a.xml",
                "/system/etc/permissions",
                "/system/priv-app",
            ]
        );
    }
}
