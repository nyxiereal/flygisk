use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::Command;

// KernelSU v3.1.0 kernel/supercalls.h uses _IOC with a zero size field.
const GET_INFO: u32 = 0x8000_4b02;
const REPORT_EVENT: u32 = 0x4000_4b03;
const GET_ALLOW_LIST: u32 = 0xc000_4b06;
const UID_GRANTED_ROOT: u32 = 0xc000_4b08;
const UID_SHOULD_UMOUNT: u32 = 0xc000_4b09;
const GET_MANAGER_UID: u32 = 0x8000_4b0a;
const ADD_TRY_UMOUNT: u32 = 0x4000_4b12;

#[repr(C)]
#[derive(Default)]
struct Info {
    version: u32,
    flags: u32,
    features: u32,
    reserved: u32,
}

#[repr(C)]
struct UidQuery {
    uid: u32,
    value: u8,
    padding: [u8; 3],
}

#[repr(C)]
struct AllowList {
    uids: [u32; 128],
    count: u32,
    allow: u8,
    padding: [u8; 3],
}

#[repr(C)]
struct ManagerUid {
    uid: u32,
}

#[repr(C, align(8))]
struct TryUmount {
    arg: u64,
    flags: u32,
    mode: u8,
    padding: [u8; 3],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppProfile {
    pub version: u32,
    pub package: String,
    pub uid: u32,
    pub granted_root: bool,
    pub should_umount: Option<bool>,
}

pub struct KsuState {
    driver: Option<OwnedFd>,
    version: Option<u32>,
    profiles: Vec<AppProfile>,
}

impl Default for KsuState {
    fn default() -> Self {
        Self::detect()
    }
}

impl KsuState {
    pub fn detect() -> Self {
        let driver = open_driver();
        let mut info = Info::default();
        let mut version = driver.as_ref().and_then(|fd| {
            ioctl(fd, GET_INFO, &mut info).ok()?;
            (info.version > 0).then_some(info.version)
        });
        #[cfg(target_os = "android")]
        if version.is_none() {
            let mut legacy_version = 0u32;
            unsafe {
                libc::prctl(
                    0xdead_beefu32 as libc::c_int,
                    2usize,
                    &mut legacy_version as *mut u32,
                    0usize,
                    0usize,
                );
            }
            version = (legacy_version > 0).then_some(legacy_version);
        }
        if version.is_none() {
            version = run_ksud(&["debug", "version"]).ok().and_then(|s| {
                s.lines().find_map(|line| {
                    line.trim()
                        .strip_prefix("Kernel Version:")?
                        .trim()
                        .parse()
                        .ok()
                })
            });
        }
        let profiles = fs::read("/data/adb/ksu/.allowlist")
            .ok()
            .and_then(|b| parse_allowlist_v3(&b).ok())
            .unwrap_or_default();
        Self {
            driver,
            version,
            profiles,
        }
    }

    pub fn ksu_version(&self) -> Option<u32> {
        self.version
    }

    pub fn profiles(&self) -> &[AppProfile] {
        &self.profiles
    }

    pub fn manager_uid(&self) -> Option<u32> {
        let fd = self.driver.as_ref()?;
        let mut cmd = ManagerUid { uid: 0 };
        ioctl(fd, GET_MANAGER_UID, &mut cmd).ok()?;
        (cmd.uid >= 10000).then_some(cmd.uid)
    }

    pub fn query_uid_flags(&self, uid: u32) -> (bool, bool) {
        let mut root = None;
        let mut umount = None;
        if let Some(fd) = &self.driver {
            let mut query = UidQuery {
                uid,
                value: 0,
                padding: [0; 3],
            };
            if ioctl(fd, UID_GRANTED_ROOT, &mut query).is_ok() {
                root = Some(query.value != 0);
            } else {
                let mut list = AllowList {
                    uids: [0; 128],
                    count: 0,
                    allow: 1,
                    padding: [0; 3],
                };
                if ioctl(fd, GET_ALLOW_LIST, &mut list).is_ok() && list.count <= 128 {
                    root = Some(list.uids[..list.count as usize].contains(&uid));
                }
            }
            query.value = 0;
            if ioctl(fd, UID_SHOULD_UMOUNT, &mut query).is_ok() {
                umount = Some(query.value != 0);
            }
        }
        #[cfg(target_os = "android")]
        if root.is_none() {
            let mut value = 0u8;
            let mut acknowledged = 0u32;
            unsafe {
                libc::prctl(
                    0xdead_beefu32 as libc::c_int,
                    12usize,
                    uid as usize,
                    &mut value as *mut u8,
                    &mut acknowledged as *mut u32,
                );
            }
            if acknowledged == 0xdead_beef {
                root = Some(value != 0);
            }
        }
        #[cfg(target_os = "android")]
        if umount.is_none() {
            let mut value = 0u8;
            let mut acknowledged = 0u32;
            unsafe {
                libc::prctl(
                    0xdead_beefu32 as libc::c_int,
                    13usize,
                    uid as usize,
                    &mut value as *mut u8,
                    &mut acknowledged as *mut u32,
                );
            }
            if acknowledged == 0xdead_beef {
                umount = Some(value != 0);
            }
        }
        if let Some(profile) = self.profiles.iter().find(|p| p.uid == uid) {
            root = root.or(Some(profile.granted_root));
            umount = umount.or(profile.should_umount);
        }
        (root.unwrap_or(false), umount.unwrap_or(false))
    }

    pub fn add_try_umount(&self, path: &Path) -> io::Result<()> {
        self.change_try_umount(path, 1)
    }

    pub fn del_try_umount(&self, path: &Path) -> io::Result<()> {
        self.change_try_umount(path, 2)
    }

    fn change_try_umount(&self, path: &Path, mode: u8) -> io::Result<()> {
        use std::os::unix::ffi::OsStrExt;
        let cpath = CString::new(path.as_os_str().as_bytes())?;
        if let Some(fd) = &self.driver {
            let mut cmd = TryUmount {
                arg: cpath.as_ptr() as u64,
                flags: libc::MNT_DETACH as u32,
                mode,
                padding: [0; 3],
            };
            match ioctl(fd, ADD_TRY_UMOUNT, &mut cmd) {
                Ok(()) => return Ok(()),
                Err(err)
                    if (mode == 1 && err.raw_os_error() == Some(libc::EEXIST))
                        || (mode == 2 && err.raw_os_error() == Some(libc::ENOENT)) =>
                {
                    return Ok(());
                }
                Err(_) => {}
            }
        }
        let path = path
            .to_str()
            .ok_or_else(|| io::Error::other("mount path is not UTF-8"))?;
        match run_ksud(&[
            "kernel",
            "umount",
            if mode == 1 { "add" } else { "del" },
            path,
        ]) {
            Ok(_) => Ok(()),
            Err(err)
                if mode == 1
                    && (err.to_string().contains("File exists")
                        || err.to_string().contains("os error 17")) =>
            {
                Ok(())
            }
            Err(err)
                if mode == 2
                    && (err.to_string().contains("No such file")
                        || err.to_string().contains("os error 2")) =>
            {
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    pub fn notify_module_mounted(&self) -> io::Result<()> {
        if let Some(fd) = &self.driver {
            let mut event = 3u32;
            if ioctl(fd, REPORT_EVENT, &mut event).is_ok() {
                return Ok(());
            }
        }
        run_ksud(&["kernel", "notify-module-mounted"]).map(|_| ())
    }
}

pub fn ksu_version() -> Option<u32> {
    KsuState::detect().ksu_version()
}
pub fn add_try_umount(path: &Path) -> io::Result<()> {
    KsuState::detect().add_try_umount(path)
}
pub fn notify_module_mounted() -> io::Result<()> {
    KsuState::detect().notify_module_mounted()
}

pub fn active_metamodule() -> Option<String> {
    let path = fs::canonicalize("/data/adb/metamodule").ok()?;
    if !path.is_dir() || path.join("disable").exists() || path.join("remove").exists() {
        return None;
    }
    path.file_name()?.to_str().map(str::to_owned)
}

fn ioctl<T>(fd: &OwnedFd, request: u32, data: &mut T) -> io::Result<()> {
    if unsafe { libc::ioctl(fd.as_raw_fd(), request as _, data as *mut T) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn open_driver() -> Option<OwnedFd> {
    #[cfg(target_os = "android")]
    {
        let mut fd = -1i32;
        unsafe {
            libc::syscall(
                libc::SYS_reboot,
                0xdead_beefu32 as libc::c_ulong,
                0xcafebabeu32 as libc::c_ulong,
                0usize,
                &mut fd as *mut i32,
            );
        }
        if fd >= 0 {
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            return Some(unsafe { OwnedFd::from_raw_fd(fd) });
        }
    }
    // Duplicate inherited descriptors so this instance owns only its copy.
    for entry in fs::read_dir("/proc/self/fd").ok()?.flatten() {
        let target = fs::read_link(entry.path()).ok();
        if matches!(
            target.as_deref().and_then(Path::to_str),
            Some("anon_inode:[ksu_driver]" | "anon_inode:[ksu_driver_su]")
        ) {
            let fd: i32 = entry.file_name().to_str()?.parse().ok()?;
            let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
            if copy >= 0 {
                return Some(unsafe { OwnedFd::from_raw_fd(copy) });
            }
        }
    }
    None
}

pub fn run_ksud(args: &[&str]) -> io::Result<String> {
    for path in ["/data/adb/ksud", "/data/adb/ksu/bin/ksud"] {
        match Command::new(path).args(args).output() {
            Ok(output) if output.status.success() => {
                return Ok(String::from_utf8_lossy(&output.stdout).into_owned())
            }
            Ok(output) => {
                return Err(io::Error::other(format!(
                    "ksud: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                )))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "ksud is not installed",
    ))
}

pub fn parse_allowlist_v3(data: &[u8]) -> io::Result<Vec<AppProfile>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported KernelSU allowlist layout",
        )
    };
    if data.len() < 8
        || data[..4] != 0x7f4b5355u32.to_le_bytes()
        || data[4..8] != 3u32.to_le_bytes()
    {
        return Err(invalid());
    }
    if data.len() == 8 {
        return Ok(Vec::new());
    }
    // shortcut: the device reports 1164-byte records; reject other layouts until verified.
    const SIZE: usize = 1164;
    if !(data.len() - 8).is_multiple_of(SIZE) {
        return Err(invalid());
    }
    let mut profiles = Vec::new();
    for record in data[8..].as_chunks::<SIZE>().0 {
        let version = u32::from_le_bytes(record[..4].try_into().unwrap());
        let end = record[4..260]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(invalid)?;
        let package = std::str::from_utf8(&record[4..4 + end])
            .map_err(|_| invalid())?
            .to_owned();
        let uid = i32::from_le_bytes(record[260..264].try_into().unwrap());
        if uid < 0 || record[264] > 1 || !(1..=3).contains(&version) {
            return Err(invalid());
        }
        profiles.push(AppProfile {
            version,
            package,
            uid: uid as u32,
            granted_root: record[264] == 1,
            // KowSU's union offsets differ from upstream. Never guess its unmount flag.
            should_umount: None,
        });
    }
    Ok(profiles)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_parses_verified_prefix_only() {
        let mut data = Vec::from(0x7f4b5355u32.to_le_bytes());
        data.extend_from_slice(&3u32.to_le_bytes());
        data.resize(8 + 1164, 0);
        data[8..12].copy_from_slice(&2u32.to_le_bytes());
        data[12..15].copy_from_slice(b"app");
        data[268..272].copy_from_slice(&10001i32.to_le_bytes());
        data[272] = 1;
        let profile = &parse_allowlist_v3(&data).unwrap()[0];
        assert_eq!(profile.package, "app");
        assert_eq!(profile.uid, 10001);
        assert!(profile.granted_root);
        assert_eq!(profile.should_umount, None);
        data.push(0);
        assert!(parse_allowlist_v3(&data).is_err());
    }

    #[test]
    fn ioctl_layout_has_zero_size_field() {
        assert_eq!((GET_INFO >> 16) & 0x3fff, 0);
        assert_eq!((GET_MANAGER_UID >> 16) & 0x3fff, 0);
        assert_eq!(std::mem::size_of::<UidQuery>(), 8);
        assert_eq!(std::mem::size_of::<ManagerUid>(), 4);
        assert_eq!(std::mem::size_of::<TryUmount>(), 16);
        assert_eq!(std::mem::size_of::<AllowList>(), 520);
    }
}
