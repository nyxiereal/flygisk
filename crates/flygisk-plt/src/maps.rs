use crate::invalid;
use std::{fs, io};

/// Android ARM64 data pointers can carry a top-byte tag absent from proc maps.
/// Use this address only for bounds checks; dereference the original pointer.
pub fn mapping_address(address: usize) -> usize {
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    {
        address & 0x00ff_ffff_ffff_ffff
    }
    #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
    {
        address
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub start: usize,
    pub end: usize,
    pub protection: libc::c_int,
    pub private: bool,
    pub file_offset: u64,
    pub device_major: u32,
    pub device_minor: u32,
    pub inode: u64,
    pub path: Option<String>,
}

impl Mapping {
    pub fn parse(line: &str) -> io::Result<Self> {
        let mut rest = line;
        let mut field = || {
            rest = rest.trim_start_matches([' ', '\t']);
            let end = rest.find([' ', '\t']).unwrap_or(rest.len());
            let value = &rest[..end];
            rest = &rest[end..];
            if value.is_empty() {
                Err(invalid("missing maps field"))
            } else {
                Ok(value)
            }
        };
        let (start, end) = field()?
            .split_once('-')
            .ok_or_else(|| invalid("invalid maps address range"))?;
        let start = usize::from_str_radix(start, 16).map_err(|_| invalid("invalid map start"))?;
        let end = usize::from_str_radix(end, 16).map_err(|_| invalid("invalid map end"))?;
        if start >= end {
            return Err(invalid("empty or reversed map range"));
        }
        let permissions = field()?.as_bytes();
        if permissions.len() != 4
            || !matches!(permissions[0], b'r' | b'-')
            || !matches!(permissions[1], b'w' | b'-')
            || !matches!(permissions[2], b'x' | b'-')
            || !matches!(permissions[3], b'p' | b's')
        {
            return Err(invalid("invalid map permissions"));
        }
        let mut protection = libc::PROT_NONE;
        for (byte, flag) in
            permissions[..3]
                .iter()
                .zip([libc::PROT_READ, libc::PROT_WRITE, libc::PROT_EXEC])
        {
            if *byte != b'-' {
                protection |= flag;
            }
        }
        let file_offset =
            u64::from_str_radix(field()?, 16).map_err(|_| invalid("invalid maps file offset"))?;
        let (major, minor) = field()?
            .split_once(':')
            .ok_or_else(|| invalid("invalid map device"))?;
        let device_major =
            u32::from_str_radix(major, 16).map_err(|_| invalid("invalid device major"))?;
        let device_minor =
            u32::from_str_radix(minor, 16).map_err(|_| invalid("invalid device minor"))?;
        let inode = field()?.parse().map_err(|_| invalid("invalid map inode"))?;
        let path = rest.trim_start_matches([' ', '\t']);
        Ok(Self {
            start,
            end,
            protection,
            private: permissions[3] == b'p',
            file_offset,
            device_major,
            device_minor,
            inode,
            path: (!path.is_empty()).then(|| path.to_owned()),
        })
    }

    pub fn contains(&self, address: usize) -> bool {
        self.start <= address && address < self.end
    }

    pub fn matches_file(&self, device: libc::dev_t, inode: libc::ino_t) -> bool {
        self.inode != 0
            && self.inode == inode as u64
            && self.device_major == libc::major(device) as u32
            && self.device_minor == libc::minor(device) as u32
    }

    pub fn path_ends_with(&self, suffix: &str) -> bool {
        if suffix.is_empty() {
            return false;
        }
        self.path.as_deref().is_some_and(|path| {
            let path = path.strip_suffix(" (deleted)").unwrap_or(path);
            path == suffix
                || path
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| suffix.starts_with('/') || prefix.ends_with('/'))
        })
    }
}

pub fn parse_maps(text: &str) -> io::Result<Vec<Mapping>> {
    text.lines().map(Mapping::parse).collect()
}

pub fn self_maps() -> io::Result<Vec<Mapping>> {
    parse_maps(&fs::read_to_string("/proc/self/maps")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_checks_remove_only_android_arm64_pointer_tags() {
        #[cfg(all(target_os = "android", target_arch = "aarch64"))]
        {
            assert_eq!(mapping_address(0xb400_0000_1234_5678), 0x1234_5678);
            assert_eq!(mapping_address(0x0000_0000_1234_5678), 0x1234_5678);
        }
        #[cfg(not(all(target_os = "android", target_arch = "aarch64")))]
        assert_eq!(mapping_address(usize::MAX), usize::MAX);
    }

    #[test]
    fn preserves_permissions_and_paths_with_spaces() {
        let mapping = Mapping::parse(
            "70000000-70001000 r--p 0001f000 103:2a 12345   /data/a b/libtest.so (deleted)",
        )
        .unwrap();
        assert_eq!(mapping.protection, libc::PROT_READ);
        assert_eq!(mapping.file_offset, 0x1f000);
        assert!(mapping.private);
        assert!(mapping.matches_file(libc::makedev(0x103, 0x2a), 12345));
        assert!(mapping.path_ends_with("libtest.so"));
        assert!(mapping.path_ends_with("/a b/libtest.so"));
        assert!(!mapping.path_ends_with("test.so"));
        assert!(!mapping.path_ends_with(""));
        assert!(mapping.contains(0x70000000));
        assert!(!mapping.contains(0x70001000));
    }

    #[test]
    fn distinguishes_writable_executable_shared_and_anonymous_mappings() {
        let mapping = Mapping::parse("1000-2000 rwxs 0 00:00 0").unwrap();
        assert_eq!(
            mapping.protection,
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC
        );
        assert!(!mapping.private);
        assert_eq!(mapping.path, None);
        assert!(!mapping.matches_file(0, 0));
        let inaccessible = Mapping::parse("1000-2000 ---p 0 00:00 0").unwrap();
        assert_eq!(inaccessible.protection, libc::PROT_NONE);
    }

    #[test]
    fn rejects_bad_maps_without_ignoring_the_line() {
        for line in [
            "",
            "2000-1000 r--p 0 00:00 0",
            "1000-1000 r--p 0 00:00 0",
            "1000-2000 rwxpz 0 00:00 0",
            "1000-2000 rw-q 0 00:00 0",
            "1000-2000 r--p 0 00:00",
            "1000-2000 r--p 0 zz:00 0",
        ] {
            assert!(Mapping::parse(line).is_err(), "{line}");
        }
    }

    #[test]
    fn reads_current_process_maps() {
        let maps = self_maps().unwrap();
        let address = reads_current_process_maps as *const () as usize;
        assert!(maps.iter().any(|mapping| {
            mapping.contains(address) && mapping.protection & libc::PROT_EXEC != 0
        }));
    }
}
