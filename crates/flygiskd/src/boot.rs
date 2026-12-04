use crate::json;
use flygisk_abi::config::{DATA_DIR, MODULE_DIR};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const STARTUP_SECONDS: u64 = 120;
const MAX_ATTEMPTS: u8 = 3;
const BRIDGE: &str = "ro.dalvik.vm.native.bridge";
static TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn valid_boot_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn single_line(value: &str) -> bool {
    value.len() <= 256 && !value.chars().any(char::is_control)
}

#[derive(Clone, Debug, Default)]
struct State {
    boot_id: String,
    pending: bool,
    counted: bool,
    failures: u8,
    attempts: u8,
    ready: bool,
    ready_pid: u32,
    deadline: u64,
    bridge: String,
    reason: String,
    disable_token: String,
}

impl State {
    fn new(boot_id: &str) -> Self {
        Self {
            boot_id: boot_id.into(),
            bridge: "0".into(),
            ..Self::default()
        }
    }

    fn text(&self) -> String {
        format!(
            "version=1\nboot_id={}\npending={}\ncounted={}\nfailures={}\nattempts={}\nready={}\nready_pid={}\ndeadline={}\nbridge={}\nreason={}\ndisable_token={}\n",
            self.boot_id, u8::from(self.pending), u8::from(self.counted), self.failures,
            self.attempts, u8::from(self.ready), self.ready_pid, self.deadline, self.bridge, self.reason, self.disable_token
        )
    }

    fn parse(text: &str) -> io::Result<Self> {
        let mut fields = BTreeMap::new();
        for line in text.lines() {
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| invalid("malformed boot state"))?;
            if !single_line(value) || fields.insert(key, value).is_some() {
                return Err(invalid("malformed boot state"));
            }
        }
        let get = |key| {
            fields
                .get(key)
                .copied()
                .ok_or_else(|| invalid("missing boot state field"))
        };
        let boolean = |key| match get(key)? {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(invalid("invalid boot state boolean")),
        };
        let number = |key| {
            get(key)?
                .parse::<u64>()
                .map_err(|_| invalid("invalid boot state number"))
        };
        if fields.len() != 12 || get("version")? != "1" || !valid_boot_id(get("boot_id")?) {
            return Err(invalid("unsupported or malformed boot state"));
        }
        let failures = number("failures")?;
        let attempts = number("attempts")?;
        let token = get("disable_token")?;
        if failures > 2
            || attempts > u64::from(MAX_ATTEMPTS)
            || (!token.is_empty() && !valid_boot_id(token))
        {
            return Err(invalid("boot state limits are invalid"));
        }
        Ok(Self {
            boot_id: get("boot_id")?.into(),
            pending: boolean("pending")?,
            counted: boolean("counted")?,
            failures: failures as u8,
            attempts: attempts as u8,
            ready: boolean("ready")?,
            ready_pid: number("ready_pid")?
                .try_into()
                .map_err(|_| invalid("invalid ready daemon pid"))?,
            deadline: number("deadline")?,
            bridge: get("bridge")?.into(),
            reason: get("reason")?.into(),
            disable_token: token.into(),
        })
    }

    fn json(&self) -> String {
        json::object(&[
            (
                "boot_id",
                if self.boot_id.is_empty() {
                    "null".into()
                } else {
                    json::string(&self.boot_id)
                },
            ),
            ("pending", self.pending.to_string()),
            ("failures", self.failures.to_string()),
            ("attempts", self.attempts.to_string()),
            ("ready", self.ready.to_string()),
            ("ready_daemon_pid", self.ready_pid.to_string()),
            ("safe_mode", (!self.reason.is_empty()).to_string()),
            (
                "reason",
                if self.reason.is_empty() {
                    "null".into()
                } else {
                    json::string(&self.reason)
                },
            ),
            ("deadline", self.deadline.to_string()),
            (
                "disable_owned",
                (!self.disable_token.is_empty()).to_string(),
            ),
            ("reboot_required", (!self.reason.is_empty()).to_string()),
        ])
    }
}

fn directory(path: &Path, create: bool, private: bool) -> io::Result<()> {
    for ancestor in path.ancestors().skip(1) {
        if !fs::symlink_metadata(ancestor)?.is_dir() {
            return Err(invalid(
                "boot directory path contains a symlink or non-directory",
            ));
        }
    }
    if create && fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
        DirBuilder::new().mode(0o700).create(path)?;
    }
    for ancestor in path.ancestors() {
        if !fs::symlink_metadata(ancestor)?.is_dir() {
            return Err(invalid(
                "boot directory path contains a symlink or non-directory",
            ));
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(invalid(
            "boot directory must be owned by this uid and not writable by others",
        ));
    }
    if private {
        file.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn read_private(path: &Path, marker: bool) -> io::Result<Option<String>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    let forbidden = if marker { 0o022 } else { 0o077 };
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & forbidden != 0
    {
        return Err(invalid(
            "boot file must be a private regular file owned by this uid",
        ));
    }
    let mut text = String::new();
    file.take(4097).read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(invalid("boot file is too large"));
    }
    Ok(Some(text))
}

fn sync_directory(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?
        .sync_all()
}

fn load(data: &Path) -> io::Result<Option<State>> {
    directory(data, false, false)?;
    read_private(&data.join("boot.state"), false)?
        .map(|s| State::parse(&s))
        .transpose()
}

pub fn status(data: &Path) -> io::Result<String> {
    match load(data) {
        Ok(state) => Ok(state.unwrap_or_default().json()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(State::default().json()),
        Err(_) => Ok(State {
            reason: "malformed_boot_state".into(),
            ..State::default()
        }
        .json()),
    }
}

struct Guard {
    data: PathBuf,
    module: PathBuf,
    _lock: File,
    state: State,
    malformed: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        // A concurrent fork can retain the open file description until exec.
        unsafe {
            libc::flock(self._lock.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

impl Guard {
    fn open(data: &Path, module: &Path, boot_id: &str) -> io::Result<Self> {
        if !valid_boot_id(boot_id) {
            return Err(invalid("invalid Android boot id"));
        }
        directory(data, true, true)?;
        directory(module, false, false)?;
        let lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(data.join("boot.lock"))?;
        let metadata = lock.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
        {
            return Err(invalid("invalid boot lock"));
        }
        let started = Instant::now();
        while unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error);
            }
            if started.elapsed() >= Duration::from_secs(2) {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "boot guard is busy",
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let (state, malformed) = match load(data) {
            Ok(state) => (state.unwrap_or_else(|| State::new(boot_id)), false),
            Err(_) => (State::new(boot_id), true),
        };
        Ok(Self {
            data: data.into(),
            module: module.into(),
            _lock: lock,
            state,
            malformed,
        })
    }

    fn save(&self) -> io::Result<()> {
        let temporary = self.data.join(format!(
            ".boot.state.{}.{}",
            std::process::id(),
            TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temporary)?;
            file.write_all(self.state.text().as_bytes())?;
            file.sync_all()?;
            fs::rename(&temporary, self.data.join("boot.state"))?;
            sync_directory(&self.data)
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }

    fn fail(&mut self, reason: &str) -> io::Result<()> {
        if reason.is_empty() || !single_line(reason) {
            return Err(invalid(
                "failure reason must be one line of at most 256 bytes",
            ));
        }
        if self.state.pending && !self.state.counted {
            self.state.failures = self.state.failures.saturating_add(1).min(2);
            self.state.counted = true;
        }
        if self.state.reason.is_empty() {
            self.state.reason = reason.into();
        }
        self.save()?;
        let path = self.module.join("disable");
        let token = format!("flygisk-boot-guard={}\n", self.state.boot_id);
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(mut file) => {
                file.write_all(token.as_bytes())?;
                file.sync_all()?;
                self.state.disable_token = self.state.boot_id.clone();
                self.save()?;
                sync_directory(&self.module)?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }

    fn allowed(&mut self, now: u64) -> io::Result<()> {
        if self.malformed {
            self.fail("malformed_boot_state")?;
        }
        if self.state.reason.is_empty() && self.state.pending && now >= self.state.deadline {
            self.fail("startup_deadline_exceeded")?;
        }
        if !self.state.reason.is_empty() {
            return Err(io::Error::other(format!(
                "safe mode: {}; reboot required after reset",
                self.state.reason
            )));
        }
        if self.state.deadline == 0 {
            return Err(invalid("boot guard was not initialized"));
        }
        Ok(())
    }

    fn begin(&mut self, boot_id: &str, now: u64, bridge: &str) -> io::Result<()> {
        if self.malformed {
            self.fail("malformed_boot_state")?;
            return self.allowed(now);
        }
        if self.state.boot_id == boot_id && self.state.reason == "reset_pending_reboot" {
            return self.allowed(now);
        }
        let fresh = self.state.boot_id != boot_id || self.state.deadline == 0;
        if fresh {
            let failures = self
                .state
                .failures
                .saturating_add(u8::from(self.state.pending && !self.state.counted))
                .min(2);
            let reason =
                if self.state.boot_id != boot_id && self.state.reason == "reset_pending_reboot" {
                    String::new()
                } else {
                    self.state.reason.clone()
                };
            let token = self.state.disable_token.clone();
            self.state = State::new(boot_id);
            self.state.pending = true;
            self.state.failures = failures;
            self.state.reason = reason;
            self.state.disable_token = token;
            self.state.deadline = now.saturating_add(STARTUP_SECONDS);
            self.state.bridge = if bridge == "libflygisk.so" {
                "0".into()
            } else if single_line(bridge) {
                bridge.into()
            } else {
                String::new()
            };
        }
        if self.state.failures >= 2 {
            self.fail("boot_failure_limit")?;
        }
        if !single_line(bridge) || !matches!(bridge, "" | "0" | "libflygisk.so") {
            self.fail("existing_native_bridge")?;
        } else if fresh && bridge == "libflygisk.so" {
            self.fail("unowned_native_bridge")?;
        }
        if fs::symlink_metadata(self.module.join("disable")).is_ok() && self.state.reason.is_empty()
        {
            self.fail("module_disabled")?;
        }
        self.save()?;
        self.allowed(now)?;
        if !self.state.pending {
            return Err(io::Error::other("this boot is already complete"));
        }
        Ok(())
    }

    fn attempt(&mut self, now: u64) -> io::Result<()> {
        self.allowed(now)?;
        if self.state.ready || !self.state.pending {
            return Err(io::Error::other("daemon restart requires a reboot"));
        }
        if self.state.attempts >= MAX_ATTEMPTS {
            self.fail("startup_retry_limit")?;
            return self.allowed(now);
        }
        self.state.attempts += 1;
        self.save()
    }

    fn ready(
        &mut self,
        now: u64,
        runtime_ready: bool,
        pid: u32,
        boot_complete: bool,
        complete: bool,
    ) -> io::Result<()> {
        self.allowed(now)?;
        if self.state.ready && self.state.ready_pid != pid {
            self.fail("ready_daemon_lost_reboot_required")?;
            return self.allowed(now);
        }
        if !runtime_ready || pid == 0 || (complete && !boot_complete) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "waiting for Android, daemon, and required Zygotes",
            ));
        }
        if self.state.ready && (!complete || !self.state.pending) {
            return Ok(());
        }
        self.state.ready = true;
        self.state.ready_pid = pid;
        if complete {
            self.state.pending = false;
            self.state.counted = false;
            self.state.failures = 0;
        }
        self.save()
    }

    fn reset(&mut self, boot_id: &str) -> io::Result<()> {
        if !self.state.disable_token.is_empty() {
            let marker = self.module.join("disable");
            let expected = format!("flygisk-boot-guard={}\n", self.state.disable_token);
            if read_private(&marker, true).ok().flatten().as_deref() == Some(&expected) {
                fs::remove_file(marker)?;
                sync_directory(&self.module)?;
            }
        }
        let bridge = self.state.bridge.clone();
        self.state = State::new(boot_id);
        self.state.bridge = bridge;
        self.state.reason = "reset_pending_reboot".into();
        self.malformed = false;
        self.save()
    }
}

fn property(name: &str) -> io::Result<String> {
    let output = Command::new("getprop").arg(name).output()?;
    if !output.status.success() {
        return Err(io::Error::other("getprop failed"));
    }
    String::from_utf8(output.stdout)
        .map(|s| s.trim_end_matches(['\r', '\n']).to_owned())
        .map_err(|_| invalid("invalid property encoding"))
}

fn uptime() -> io::Result<u64> {
    fs::read_to_string("/proc/uptime")?
        .split_whitespace()
        .next()
        .and_then(|s| s.split('.').next())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid("invalid kernel uptime"))
}

fn runtime_ready(status: &str, zygotes: &str, alive: impl Fn(u32) -> bool) -> bool {
    let has = |key| status.contains(&format!("\"{key}\":true"));
    let Some((need64, need32)) = flygisk_ptracer::expected_zygotes(zygotes) else {
        return false;
    };
    has("daemon_running")
        && (!need64
            || (has("zygote64_injected")
                && has("companion64_ready")
                && alive(status_pid(status, "zygote64_pid"))))
        && (!need32
            || (has("zygote32_injected")
                && has("companion32_ready")
                && alive(status_pid(status, "zygote32_pid"))))
}

fn status_pid(status: &str, key: &str) -> u32 {
    status
        .split_once(&format!("\"{key}\":"))
        .and_then(|(_, tail)| {
            let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .unwrap_or(0)
}

pub fn command(args: &[String]) -> io::Result<String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "boot commands require root",
        ));
    }
    let (action, rest) = args
        .split_first()
        .ok_or_else(|| invalid("missing boot command"))?;
    if !matches!(
        action.as_str(),
        "begin"
            | "attempt"
            | "ready"
            | "complete"
            | "check"
            | "status"
            | "reset"
            | "original-bridge"
            | "fail"
    ) || (action == "fail" && rest.len() != 1)
        || (action != "fail" && !rest.is_empty())
    {
        return Err(invalid("invalid boot command or arguments"));
    }
    let data = Path::new(DATA_DIR);
    if action == "status" {
        return status(data);
    }
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    let now = uptime()?;
    // Query before taking the boot lock: ctl status reads the boot record too.
    let readiness = if matches!(action.as_str(), "ready" | "complete") {
        let report = crate::daemon::ctl(&["status".into()])?;
        Some((
            runtime_ready(&report, &property("ro.zygote")?, |pid| {
                pid > 1 && Path::new(&format!("/proc/{pid}")).is_dir()
            }),
            status_pid(&report, "daemon_pid"),
            property("sys.boot_completed")? == "1",
        ))
    } else {
        None
    };
    let mut guard = Guard::open(data, Path::new(MODULE_DIR), &boot_id)?;
    match action.as_str() {
        "begin" => guard.begin(&boot_id, now, &property(BRIDGE)?)?,
        "reset" => guard.reset(&boot_id)?,
        "fail" => {
            guard.fail(&rest[0])?;
            if property(BRIDGE)? == "libflygisk.so" {
                flygisk_ptracer::set_native_bridge_prop(&guard.state.bridge)?;
            }
        }
        "original-bridge" => {
            if guard.malformed {
                return Err(invalid("malformed boot state"));
            }
            return Ok(guard.state.bridge.clone());
        }
        _ => {
            if guard.state.boot_id != boot_id {
                return Err(invalid("boot guard was not initialized for this boot"));
            }
            match action.as_str() {
                "attempt" => guard.attempt(now)?,
                "check" => guard.allowed(now)?,
                "ready" | "complete" => {
                    let (ready, pid, complete) = readiness.unwrap();
                    guard.ready(now, ready, pid, complete, action == "complete")?;
                }
                _ => unreachable!(),
            }
        }
    }
    Ok(guard.state.json())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Fixture {
        root: PathBuf,
        data: PathBuf,
        module: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "flygisk-boot-{}-{}",
                std::process::id(),
                TEMP_ID.fetch_add(1, Ordering::Relaxed)
            ));
            DirBuilder::new().mode(0o700).create(&root).unwrap();
            let data = root.join("data");
            let module = root.join("module");
            DirBuilder::new().mode(0o700).create(&module).unwrap();
            Self { root, data, module }
        }
        fn open(&self, boot: u32) -> Guard {
            Guard::open(&self.data, &self.module, &id(boot)).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }
    fn id(number: u32) -> String {
        format!("00000000-0000-0000-0000-{number:012x}")
    }

    #[test]
    fn only_distinct_incomplete_boots_count_and_the_second_failure_disables() {
        let fixture = Fixture::new();
        {
            let mut guard = fixture.open(1);
            guard.begin(&id(1), 10, "0").unwrap();
            guard.attempt(11).unwrap();
            guard.begin(&id(1), 20, "libflygisk.so").unwrap();
            assert_eq!(guard.state.failures, 0);
            assert_eq!(guard.state.attempts, 1);
            assert_eq!(guard.state.deadline, 130);
        }
        {
            let mut guard = fixture.open(2);
            guard.begin(&id(2), 5, "0").unwrap();
            guard.begin(&id(2), 6, "0").unwrap();
            assert_eq!(guard.state.failures, 1);
            assert!(!fixture.module.join("disable").exists());
        }
        let mut guard = fixture.open(3);
        assert!(guard.begin(&id(3), 5, "0").is_err());
        assert_eq!(guard.state.failures, 2);
        assert_eq!(guard.state.reason, "boot_failure_limit");
        assert!(fixture.module.join("disable").is_file());
    }

    #[test]
    fn completion_requires_android_and_runtime_and_success_clears_failures() {
        let fixture = Fixture::new();
        {
            let mut guard = fixture.open(1);
            guard.begin(&id(1), 1, "0").unwrap();
        }
        {
            let mut guard = fixture.open(2);
            guard.begin(&id(2), 1, "0").unwrap();
            assert_eq!(guard.state.failures, 1);
            assert!(guard.ready(2, false, 10, true, true).is_err());
            assert!(guard.ready(2, true, 10, false, true).is_err());
            assert!(guard.state.pending);
            guard.ready(2, true, 10, false, false).unwrap();
            assert!(guard.attempt(3).is_err());
            guard.ready(3, true, 10, true, true).unwrap();
            assert!(!guard.state.pending);
            assert_eq!(guard.state.failures, 0);
        }
        let mut guard = fixture.open(3);
        guard.begin(&id(3), 1, "0").unwrap();
        assert_eq!(guard.state.failures, 0);
    }

    #[test]
    fn startup_deadline_and_retry_budget_survive_repeated_invocations() {
        let fixture = Fixture::new();
        {
            let mut guard = fixture.open(1);
            guard.begin(&id(1), 10, "0").unwrap();
            for _ in 0..MAX_ATTEMPTS {
                guard.attempt(11).unwrap();
            }
        }
        let mut guard = fixture.open(1);
        assert!(guard.attempt(12).is_err());
        assert_eq!(guard.state.reason, "startup_retry_limit");
        drop(guard);
        let fixture = Fixture::new();
        let mut guard = fixture.open(1);
        guard.begin(&id(1), 10, "0").unwrap();
        assert!(guard.allowed(130).is_err());
        assert_eq!(guard.state.reason, "startup_deadline_exceeded");
    }

    #[test]
    fn reset_removes_only_the_guard_marker_and_requires_a_new_boot() {
        let fixture = Fixture::new();
        {
            let mut guard = fixture.open(1);
            guard.begin(&id(1), 1, "0").unwrap();
            guard.fail("daemon_lost_reboot_required").unwrap();
            guard.fail("another_failure").unwrap();
            assert_eq!(guard.state.failures, 1);
            assert_eq!(guard.state.reason, "daemon_lost_reboot_required");
            guard.reset(&id(1)).unwrap();
            assert!(!fixture.module.join("disable").exists());
            assert!(guard.begin(&id(1), 2, "0").is_err());
        }
        let mut guard = fixture.open(2);
        guard.begin(&id(2), 1, "0").unwrap();
        assert_eq!(guard.state.failures, 0);
        guard.fail("startup_failed").unwrap();
        fs::write(fixture.module.join("disable"), "user marker\n").unwrap();
        guard.reset(&id(2)).unwrap();
        assert_eq!(
            fs::read_to_string(fixture.module.join("disable")).unwrap(),
            "user marker\n"
        );
        drop(guard);
        let mut guard = fixture.open(3);
        assert!(guard.begin(&id(3), 1, "0").is_err());
        assert_eq!(guard.state.reason, "module_disabled");
        guard.reset(&id(3)).unwrap();
        assert_eq!(
            fs::read_to_string(fixture.module.join("disable")).unwrap(),
            "user marker\n"
        );
    }

    #[test]
    fn existing_native_bridge_is_preserved_and_prevents_startup() {
        let fixture = Fixture::new();
        let mut guard = fixture.open(1);
        assert!(guard.begin(&id(1), 1, "libhoudini.so").is_err());
        assert_eq!(guard.state.bridge, "libhoudini.so");
        assert_eq!(guard.state.reason, "existing_native_bridge");
        assert_eq!(guard.state.attempts, 0);
        drop(guard);
        let fixture = Fixture::new();
        let mut guard = fixture.open(1);
        assert!(guard.begin(&id(1), 1, "libflygisk.so").is_err());
        assert_eq!(guard.state.bridge, "0");
        assert_eq!(guard.state.reason, "unowned_native_bridge");
    }

    #[test]
    fn malformed_and_symlinked_state_fail_closed_without_following_targets() {
        let fixture = Fixture::new();
        {
            let mut guard = fixture.open(1);
            guard.begin(&id(1), 1, "0").unwrap();
        }
        let state = fixture.data.join("boot.state");
        fs::write(&state, "version=99\n").unwrap();
        assert!(status(&fixture.data)
            .unwrap()
            .contains("\"reason\":\"malformed_boot_state\""));
        {
            let mut guard = fixture.open(1);
            assert!(guard.begin(&id(1), 2, "0").is_err());
            assert!(fixture.module.join("disable").exists());
        }
        let outside = fixture.root.join("outside");
        fs::write(&outside, "do not touch").unwrap();
        fs::remove_file(&state).unwrap();
        symlink(&outside, &state).unwrap();
        let mut guard = fixture.open(1);
        assert!(guard.begin(&id(1), 2, "0").is_err());
        assert_eq!(fs::read_to_string(outside).unwrap(), "do not touch");
        assert!(!fs::symlink_metadata(state)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn directory_and_lock_symlinks_are_rejected_and_saved_files_are_private() {
        let fixture = Fixture::new();
        let outside = fixture.root.join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, &fixture.data).unwrap();
        assert!(Guard::open(&fixture.data, &fixture.module, &id(1)).is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
        fs::remove_file(&fixture.data).unwrap();
        fs::create_dir(&fixture.data).unwrap();
        let sentinel = outside.join("sentinel");
        fs::write(&sentinel, "unchanged").unwrap();
        symlink(&sentinel, fixture.data.join("boot.lock")).unwrap();
        assert!(Guard::open(&fixture.data, &fixture.module, &id(1)).is_err());
        assert_eq!(fs::read_to_string(sentinel).unwrap(), "unchanged");
        fs::remove_file(fixture.data.join("boot.lock")).unwrap();
        let mut guard = fixture.open(1);
        guard.begin(&id(1), 1, "0").unwrap();
        assert_eq!(
            fs::metadata(fixture.data.join("boot.state"))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(fs::metadata(&fixture.data).unwrap().mode() & 0o777, 0o700);
    }

    #[test]
    fn required_zygotes_and_daemon_identity_are_checked() {
        let report = "{\"daemon_running\":true,\"daemon_pid\":42,\"zygote64_pid\":64,\"zygote32_pid\":null,\"zygote64_injected\":true,\"companion64_ready\":true,\"zygote32_injected\":false,\"companion32_ready\":false}";
        assert!(runtime_ready(report, "zygote64", |pid| pid == 64));
        assert!(!runtime_ready(report, "zygote64", |_| false));
        assert!(!runtime_ready(report, "zygote64_32", |pid| pid == 64));
        assert!(!runtime_ready(report, "unknown", |_| true));
        assert_eq!(status_pid(report, "daemon_pid"), 42);
        assert_eq!(status_pid("{\"daemon_pid\":null}", "daemon_pid"), 0);
        let fixture = Fixture::new();
        let mut guard = fixture.open(1);
        guard.begin(&id(1), 1, "0").unwrap();
        guard.ready(2, true, 42, true, true).unwrap();
        assert!(guard.ready(3, true, 43, true, false).is_err());
        assert_eq!(guard.state.reason, "ready_daemon_lost_reboot_required");
        assert!(fixture.module.join("disable").exists());
    }

    #[test]
    fn dropping_guard_unlocks_even_when_a_fork_inherits_the_description() {
        let fixture = Fixture::new();
        let guard = fixture.open(1);
        let inherited = guard._lock.try_clone().unwrap();
        drop(guard);
        let _next_guard = fixture.open(1);
        drop(inherited);
    }
}
