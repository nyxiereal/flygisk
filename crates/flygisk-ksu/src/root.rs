use crate::{nomount, KsuState};
use flygisk_abi::zygisk::{PROCESS_ROOT_IS_APATCH, PROCESS_ROOT_IS_KSU, PROCESS_ROOT_IS_MAGISK};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootKind {
    KernelSU,
    APatch,
    Magisk,
    Unknown,
}

impl RootKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KernelSU => "kernelsu",
            Self::APatch => "apatch",
            Self::Magisk => "magisk",
            Self::Unknown => "unknown",
        }
    }
    pub fn flag(self) -> u32 {
        match self {
            Self::KernelSU => PROCESS_ROOT_IS_KSU,
            Self::APatch => PROCESS_ROOT_IS_APATCH,
            Self::Magisk => PROCESS_ROOT_IS_MAGISK,
            Self::Unknown => 0,
        }
    }
}

#[derive(Clone)]
pub struct RootState {
    pub kind: RootKind,
    pub version: Option<String>,
    pub manager_uid: Option<u32>,
    pub error: Option<String>,
    binary: Option<PathBuf>,
    grants: BTreeSet<u32>,
    excluded_uids: BTreeSet<u32>,
    excluded_processes: BTreeMap<u32, BTreeSet<String>>,
    isolated_processes: BTreeSet<String>,
    refreshed: Instant,
}

impl RootState {
    pub fn detect(ksu: &KsuState) -> Self {
        let mut state = Self {
            kind: RootKind::Unknown,
            version: None,
            manager_uid: None,
            error: None,
            binary: None,
            grants: BTreeSet::new(),
            excluded_uids: BTreeSet::new(),
            excluded_processes: BTreeMap::new(),
            isolated_processes: BTreeSet::new(),
            refreshed: Instant::now(),
        };
        if let Some(version) = ksu.ksu_version() {
            state.kind = RootKind::KernelSU;
            state.version = Some(version.to_string());
            state.manager_uid = ksu.manager_uid();
            return state;
        }
        for (kind, candidates) in [
            (
                RootKind::APatch,
                &["/data/adb/apd", "/data/adb/ap/bin/apd"][..],
            ),
            (
                RootKind::Magisk,
                &[
                    "/sbin/magisk",
                    "/debug_ramdisk/magisk",
                    "/data/adb/magisk/magisk",
                ][..],
            ),
        ] {
            for candidate in candidates {
                let path = Path::new(candidate);
                if !path.is_file() {
                    continue;
                }
                match command(path, &["-V"]) {
                    Ok(version) if !version.trim().is_empty() => {
                        state.kind = kind;
                        state.version = Some(version.trim().chars().take(128).collect());
                        state.binary = Some(path.to_owned());
                        state.refresh_now();
                        return state;
                    }
                    Ok(_) => {}
                    Err(error) => state.error = Some(error.to_string()),
                }
            }
        }
        state
    }

    pub fn refresh(&mut self) {
        if self.kind != RootKind::KernelSU && self.refreshed.elapsed() >= Duration::from_secs(2) {
            self.refresh_now();
        }
    }

    fn refresh_now(&mut self) {
        let mut next = self.clone();
        next.error = None;
        next.refreshed = Instant::now();
        next.grants.clear();
        next.excluded_uids.clear();
        next.excluded_processes.clear();
        next.isolated_processes.clear();
        next.manager_uid = None;
        let result = (|| -> io::Result<()> {
            match next.kind {
                RootKind::APatch => {
                    let profiles =
                        parse_apatch(&fs::read_to_string("/data/adb/ap/package_config")?)?;
                    for (uid, (grant, exclude)) in profiles {
                        if grant {
                            next.grants.insert(uid);
                        }
                        if exclude {
                            next.excluded_uids.insert(uid);
                        }
                    }
                    next.manager_uid = package_uid("me.bmax.apatch");
                }
                RootKind::Magisk => {
                    let binary = next
                        .binary
                        .as_deref()
                        .ok_or_else(|| invalid("Magisk binary missing"))?;
                    // One query keeps the complete snapshot within the one-second CLI budget.
                    let snapshot = command(binary, &["--sqlite", "SELECT 'grant' AS kind, uid AS subject, '' AS value FROM policies WHERE policy=2 AND (until=0 OR until>strftime('%s','now')) UNION ALL SELECT 'deny', package_name, process FROM denylist UNION ALL SELECT 'manager', '', value FROM strings WHERE key='requester'"])?;
                    next.apply_magisk(&snapshot, package_uid)?;
                }
                _ => {}
            }
            Ok(())
        })();
        match result {
            Ok(()) => *self = next,
            Err(error) => {
                self.refreshed = next.refreshed;
                self.error = Some(error.to_string());
                self.grants.clear();
                self.manager_uid = None;
            }
        }
    }

    pub fn query_uid_flags(&self, ksu: &KsuState, uid: u32, process: &str) -> (bool, bool) {
        if self.kind == RootKind::KernelSU {
            return ksu.query_uid_flags(uid);
        }
        if self.error.is_some() && matches!(self.kind, RootKind::Magisk | RootKind::APatch) {
            return (false, true);
        }
        (
            self.grants.contains(&uid),
            self.excluded_uids.contains(&uid)
                || if uid % 100000 >= 90000 {
                    self.isolated_processes
                        .iter()
                        .any(|prefix| process.starts_with(prefix))
                } else {
                    self.excluded_processes
                        .get(&(uid % 100000))
                        .is_some_and(|processes| processes.contains(process))
                },
        )
    }

    fn apply_magisk(
        &mut self,
        snapshot: &str,
        uid_for_package: impl Fn(&str) -> Option<u32>,
    ) -> io::Result<()> {
        self.manager_uid = uid_for_package("com.topjohnwu.magisk");
        for row in sqlite_rows(snapshot)? {
            let field = |key| {
                row.get(key)
                    .map(String::as_str)
                    .ok_or_else(|| invalid("missing Magisk column"))
            };
            match field("kind")? {
                "grant" => {
                    self.grants.insert(
                        field("subject")?
                            .parse()
                            .map_err(|_| invalid("invalid Magisk uid"))?,
                    );
                }
                "deny" => {
                    let package = field("subject")?;
                    let process = field("value")?;
                    if !valid_process(package) || !valid_process(process) {
                        return Err(invalid("invalid Magisk denylist entry"));
                    }
                    if package == "isolated" {
                        self.isolated_processes.insert(process.into());
                    } else if let Some(uid) = if package == "webview_zygote" {
                        Some(1053)
                    } else {
                        uid_for_package(package)
                    } {
                        self.excluded_processes
                            .entry(uid % 100000)
                            .or_default()
                            .insert(process.into());
                    }
                }
                "manager" => {
                    let package = field("value")?;
                    if !package.is_empty() {
                        if !valid_process(package) || package.contains(':') {
                            return Err(invalid("invalid Magisk manager package"));
                        }
                        self.manager_uid = uid_for_package(package);
                    }
                }
                _ => return Err(invalid("unknown Magisk record")),
            }
        }
        Ok(())
    }

    pub fn manager_uid(&self, ksu: &KsuState) -> Option<u32> {
        if self.kind == RootKind::KernelSU {
            ksu.manager_uid()
        } else {
            self.manager_uid
        }
    }
}

fn command(binary: &Path, args: &[&str]) -> io::Result<String> {
    let args: Vec<_> = args.iter().map(std::ffi::OsStr::new).collect();
    nomount::run(binary, &args, Duration::from_secs(1))
}

fn package_uid(package: &str) -> Option<u32> {
    fs::read_to_string("/data/system/packages.list")
        .ok()?
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()? == package)
                .then(|| fields.next()?.parse().ok())
                .flatten()
        })
}

fn valid_process(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:".contains(&c))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn sqlite_rows(text: &str) -> io::Result<Vec<BTreeMap<String, String>>> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut row = BTreeMap::new();
            for field in line.split('|') {
                let (key, value) = field
                    .split_once('=')
                    .ok_or_else(|| invalid("invalid Magisk database output"))?;
                if row.insert(key.to_owned(), value.to_owned()).is_some() {
                    return Err(invalid("duplicate Magisk column"));
                }
            }
            Ok(row)
        })
        .collect()
}

fn parse_apatch(text: &str) -> io::Result<BTreeMap<u32, (bool, bool)>> {
    let mut profiles = BTreeMap::new();
    for line in text
        .trim_start_matches('\u{feff}')
        .lines()
        .filter(|line| !line.trim().is_empty())
    {
        let fields = csv_fields(line)?;
        if fields == ["pkg", "exclude", "allow", "uid", "to_uid", "sctx"] {
            continue;
        }
        if fields.len() != 6 || !valid_process(&fields[0]) || fields[0].contains(':') {
            return Err(invalid("invalid APatch profile"));
        }
        let boolean = |value| match value {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(invalid("invalid APatch boolean")),
        };
        let exclude = boolean(fields[1].as_str())?;
        let allow = boolean(fields[2].as_str())? && !exclude;
        let uid = fields[3]
            .parse::<u32>()
            .map_err(|_| invalid("invalid APatch uid"))?;
        fields[4]
            .parse::<u32>()
            .map_err(|_| invalid("invalid APatch target uid"))?;
        let profile = profiles.entry(uid).or_insert((false, false));
        profile.0 |= allow;
        profile.1 |= exclude;
    }
    Ok(profiles)
}

fn csv_fields(line: &str) -> io::Result<Vec<String>> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut closed = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    field.push('"');
                    chars.next();
                } else {
                    quoted = false;
                    closed = true;
                }
            } else {
                field.push(c);
            }
        } else if c == ',' {
            fields.push(field.trim().to_owned());
            field.clear();
            closed = false;
        } else if c == '"' {
            if !field.trim().is_empty() || closed {
                return Err(invalid("invalid APatch CSV quoting"));
            }
            field.clear();
            quoted = true;
        } else if closed {
            if !c.is_whitespace() {
                return Err(invalid("invalid APatch CSV suffix"));
            }
        } else {
            field.push(c);
        }
    }
    if quoted {
        return Err(invalid("unterminated APatch CSV field"));
    }
    fields.push(field.trim().to_owned());
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn apatch_parses_headerless_quoted_bom_and_shared_uid_profiles() {
        let text = "\u{feff}pkg,exclude,allow,uid,to_uid,sctx\n\"com.example.a\",0,1,10001,0,u:r:magisk:s0\ncom.example.b,1,0,10002,0,\ncom.example.c,0,0,10001,0,\n";
        let profiles = parse_apatch(text).unwrap();
        assert_eq!(profiles[&10001], (true, false));
        assert_eq!(profiles[&10002], (false, true));
        assert_eq!(
            parse_apatch("com.example.a,0,1,10001,0,\n").unwrap()[&10001],
            (true, false)
        );
        assert!(parse_apatch("com.example.a,0,2,10001,0,").is_err());
        assert!(parse_apatch("com.example.a,0,1,10001").is_err());
        assert!(parse_apatch("com.example.a,0,1,-1,0,").is_err());
        assert_eq!(
            parse_apatch("com.example.a,0,1,10001,0,\"u:r:magisk:s0:c512,c768\"\r\n").unwrap()
                [&10001],
            (true, false)
        );
        assert!(parse_apatch("com.example.a,0,1,10001,0,\"unterminated").is_err());
    }
    #[test]
    fn magisk_rows_preserve_values_and_reject_malformed_or_duplicate_columns() {
        assert_eq!(
            sqlite_rows("uid=10001\nuid=10002\n").unwrap()[1]["uid"],
            "10002"
        );
        assert_eq!(
            sqlite_rows("value=com.example.manager\n").unwrap()[0]["value"],
            "com.example.manager"
        );
        assert!(sqlite_rows("uid=1|uid=2").is_err());
        assert!(sqlite_rows("database unavailable").is_err());
        assert!(!valid_process("com.app';SELECT"));
        assert!(valid_process("com.app:service"));
        assert!(sqlite_rows("").unwrap().is_empty());
    }

    #[test]
    fn magisk_refresh_is_atomic_and_policy_errors_are_conservative() {
        let directory =
            std::env::temp_dir().join(format!("flygisk-root-cli-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let binary = directory.join("magisk");
        let write_cli = |script: &str| {
            let temporary = directory.join("magisk.tmp");
            fs::write(&temporary, format!("#!/bin/sh\n{script}\n")).unwrap();
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o755)).unwrap();
            fs::rename(temporary, &binary).unwrap();
        };
        write_cli("[ \"$1\" = --sqlite ] || exit 2\necho call >> \"${0%/*}/calls\"\nprintf '%s\\n' 'kind=grant|subject=10001|value=' 'kind=deny|subject=isolated|value=com.example.app:worker' 'kind=manager|subject=|value=com.example.manager'");
        let mut state = RootState {
            kind: RootKind::Magisk,
            version: Some("30000".into()),
            manager_uid: None,
            error: None,
            binary: Some(binary.clone()),
            grants: BTreeSet::new(),
            excluded_uids: BTreeSet::new(),
            excluded_processes: BTreeMap::new(),
            isolated_processes: BTreeSet::new(),
            refreshed: Instant::now(),
        };
        state.refresh_now();
        assert!(state.error.is_none());
        assert_eq!(
            fs::read_to_string(directory.join("calls")).unwrap(),
            "call\n"
        );
        let ksu = KsuState::detect();
        assert_eq!(
            state.query_uid_flags(&ksu, 10001, "com.example.app"),
            (true, false)
        );
        assert_eq!(
            state.query_uid_flags(&ksu, 99002, "com.example.app:worker:7"),
            (false, true)
        );
        assert_eq!(
            state.query_uid_flags(&ksu, 10002, "com.example.app:worker:7"),
            (false, false)
        );
        state
            .apply_magisk(
                "kind=deny|subject=com.example.app|value=com.example.app:worker\n",
                |pkg| (pkg == "com.example.app").then_some(10002),
            )
            .unwrap();
        assert_eq!(
            state.query_uid_flags(&ksu, 110002, "com.example.app:worker"),
            (false, true)
        );
        assert_eq!(
            state.query_uid_flags(&ksu, 10003, "com.example.app:worker"),
            (false, false)
        );
        assert_eq!(
            state.query_uid_flags(&ksu, 10002, "com.example.app:worker:7"),
            (false, false)
        );
        write_cli("echo 'database unavailable' >&2; exit 1");
        state.refresh_now();
        assert!(state
            .error
            .as_deref()
            .unwrap()
            .contains("database unavailable"));
        assert_eq!(
            state.query_uid_flags(&ksu, 10001, "com.example.app:worker"),
            (false, true)
        );
        assert!(state.excluded_processes[&10002].contains("com.example.app:worker"));
        assert!(state.isolated_processes.contains("com.example.app:worker"));
        write_cli("printf '%s\\n' 'kind=deny|subject=isolated|value=com.new.app' 'kind=unknown|subject=|value='");
        state.refresh_now();
        assert!(state.error.is_some());
        assert!(!state.isolated_processes.contains("com.new.app"));
        assert!(state.isolated_processes.contains("com.example.app:worker"));
        write_cli("exit 0");
        state.refresh_now();
        assert!(state.error.is_none());
        assert!(state.excluded_processes.is_empty());
        assert!(state.isolated_processes.is_empty());
        assert_eq!(
            state.query_uid_flags(&ksu, 99002, "com.example.app:worker"),
            (false, false)
        );
        fs::remove_dir_all(directory).unwrap();
    }
}
