use std::{fs, io};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    pub mount_id: u32,
    pub parent_id: u32,
    pub device: String,
    pub root: String,
    pub mount_point: String,
    pub mount_options: String,
    pub optional_fields: Vec<String>,
    pub fs_type: String,
    pub source: String,
    pub super_options: String,
}

fn unescape(field: &str) -> io::Result<String> {
    let mut output = Vec::with_capacity(field.len());
    let mut bytes = field.as_bytes().iter().copied();
    while let Some(b) = bytes.next() {
        if b == b'\\' {
            let digits: Vec<_> = bytes.by_ref().take(3).collect();
            if digits.len() != 3 || !digits.iter().all(|d| (b'0'..=b'7').contains(d)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid mountinfo escape",
                ));
            }
            let value = (digits[0] - b'0') as u16 * 64
                + (digits[1] - b'0') as u16 * 8
                + (digits[2] - b'0') as u16;
            if value > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid octal byte",
                ));
            }
            output.push(value as u8);
        } else {
            output.push(b);
        }
    }
    String::from_utf8(output).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub fn parse_mountinfo(text: &str) -> io::Result<Vec<MountInfo>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid mountinfo record");
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|line| {
            let (before, after) = line.split_once(" - ").ok_or_else(invalid)?;
            let a: Vec<_> = before.split_ascii_whitespace().collect();
            let b: Vec<_> = after.split_ascii_whitespace().collect();
            if a.len() < 6 || b.len() != 3 {
                return Err(invalid());
            }
            Ok(MountInfo {
                mount_id: a[0].parse().map_err(|_| invalid())?,
                parent_id: a[1].parse().map_err(|_| invalid())?,
                device: a[2].to_owned(),
                root: unescape(a[3])?,
                mount_point: unescape(a[4])?,
                mount_options: a[5].to_owned(),
                optional_fields: a[6..].iter().map(|s| (*s).to_owned()).collect(),
                fs_type: b[0].to_owned(),
                source: unescape(b[1])?,
                super_options: unescape(b[2])?,
            })
        })
        .collect()
}

fn under(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|s| s.starts_with('/'))
}

pub fn is_module_mount(mount: &MountInfo) -> bool {
    let named = [
        "KSU",
        "APatch",
        "magisk",
        "flygisk",
        "magic_mount",
        "worker",
    ]
    .iter()
    .any(|name| mount.source.eq_ignore_ascii_case(name));
    let module_root = under(&mount.root, "/adb/modules") || under(&mount.root, "/data/adb");
    let overlay = mount.fs_type == "overlay"
        && mount.super_options.split(',').any(|part| {
            let Some((_, values)) = part.split_once('=') else {
                return false;
            };
            values.split(':').any(|value| {
                under(value, "/data/adb")
                    || under(value, "/adb/modules")
                    || value.to_ascii_lowercase().contains("magisk")
                    || value.to_ascii_lowercase().contains("ksu")
            })
        });
    named || module_root || overlay
}

pub fn list_mounts(pid: u32) -> io::Result<Vec<MountInfo>> {
    parse_mountinfo(&fs::read_to_string(format!("/proc/{pid}/mountinfo"))?)
}

pub fn list_module_mounts(pid: u32) -> io::Result<Vec<MountInfo>> {
    Ok(list_mounts(pid)?
        .into_iter()
        .filter(is_module_mount)
        .collect())
}

pub fn unmount_module_mounts() -> io::Result<usize> {
    let mut mounts = list_module_mounts(std::process::id())?;
    if mounts.is_empty() {
        return Ok(0);
    }
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let root = c"/";
    if unsafe {
        libc::mount(
            std::ptr::null(),
            root.as_ptr(),
            std::ptr::null(),
            libc::MS_SLAVE | libc::MS_REC,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    mounts.sort_by(|a, b| {
        b.mount_point
            .len()
            .cmp(&a.mount_point.len())
            .then_with(|| b.mount_point.cmp(&a.mount_point))
    });
    let mut detached = 0usize;
    for m in mounts {
        if let Ok(cpath) = std::ffi::CString::new(m.mount_point.as_str()) {
            if unsafe { libc::umount2(cpath.as_ptr(), libc::MNT_DETACH) } == 0 {
                detached += 1;
            }
        }
    }
    Ok(detached)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_fields_and_optional_fields() {
        let mounts = parse_mountinfo(
            "42 1 0:7 /adb/modules/a\\040b /system/a\\040b rw shared:2 - tmpfs flygisk rw\n",
        )
        .unwrap();
        let m = &mounts[0];
        assert_eq!(m.root, "/adb/modules/a b");
        assert_eq!(m.mount_point, "/system/a b");
        assert_eq!(m.optional_fields, ["shared:2"]);
        assert!(is_module_mount(m));
    }

    #[test]
    fn parse_self_mountinfo_and_reject_bad_record() {
        assert!(!list_mounts(std::process::id()).unwrap().is_empty());
        assert!(parse_mountinfo("broken").is_err());
        assert!(unescape("bad\\09x").is_err());
    }

    #[test]
    fn detects_module_overlay_without_matching_other_data() {
        let rows = parse_mountinfo("1 0 0:1 / /system rw - overlay overlay rw,lowerdir=/data/adb/modules/a/system\n2 0 0:2 /data/adblock /x rw - ext4 /dev/x rw\n").unwrap();
        assert!(is_module_mount(&rows[0]));
        assert!(!is_module_mount(&rows[1]));
    }
}
