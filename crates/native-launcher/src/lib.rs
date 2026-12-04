//! Explicit root launch and a private native companion, separate from daemon IPC.

use flygisk_abi::config::{FlygiskConfig, CONFIG_PATH, MODULES_ROOT};
use flygisk_abi::ipc::{peer_cred, recv_frame, send_frame};
use flygisk_native_common::*;
use std::collections::BTreeMap;
use std::ffi::{CString, OsString};
use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub fn root_file(path: &Path, executable: bool) -> io::Result<PathBuf> {
    let path = canonical_file(path, executable)?;
    let metadata = fs::metadata(&path)?;
    if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(invalid(
            "native payloads must be root-owned and not group/world writable",
        ));
    }
    Ok(path)
}

/// Manages a private root `native-companion` subprocess for one native module on behalf of
/// an init-attached process (which may be non-root or SELinux-confined).
pub struct NativeCompanionClient {
    companion: PathBuf,
    modules_root: PathBuf,
    record: ModuleRecord,
    running: Option<(Child, UnixStream)>,
}

impl NativeCompanionClient {
    pub fn new(companion: PathBuf, modules_root: PathBuf, record: ModuleRecord) -> Self {
        Self {
            companion,
            modules_root,
            record,
            running: None,
        }
    }

    fn start(&mut self) -> io::Result<()> {
        require_root()?;
        let companion = root_file(&self.companion, true)?;
        let (mut record, library) = open_record(&self.record.root, &self.record.library)?;
        if record.dev != self.record.dev || record.ino != self.record.ino || !enabled(&record.root)
        {
            return Err(invalid("native module identity or enabled state changed"));
        }
        let (host, server) = UnixStream::pair()?;
        host.set_read_timeout(Some(Duration::from_secs(5)))?;
        host.set_write_timeout(Some(Duration::from_secs(5)))?;
        let metadata = fs::metadata(&companion)?;
        record.fd = library.as_raw_fd();
        record.has_companion = self.record.has_companion;
        let bootstrap = Bootstrap {
            role: ROLE_COMPANION,
            executable: companion.clone(),
            executable_dev: metadata.dev(),
            executable_ino: metadata.ino(),
            companion: companion.clone(),
            modules_root: self.modules_root.clone(),
            control_fd: server.as_raw_fd(),
            modules: vec![record],
        };
        let sealed = sealed_bootstrap(&bootstrap)?;
        let inherit = [sealed.as_raw_fd(), library.as_raw_fd(), server.as_raw_fd()];
        let mut command = Command::new(&companion);
        command
            .args([
                "native-companion",
                "--bootstrap-fd",
                &sealed.as_raw_fd().to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_remove(BOOTSTRAP_ENV)
            .env_remove("LD_PRELOAD");
        unsafe {
            command.pre_exec(move || {
                for fd in inherit {
                    cloexec(fd, false)?;
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        drop(server);
        drop(library);
        drop(sealed);
        match recv_frame(host.as_raw_fd(), 16) {
            Ok((body, fds)) if body == [0] && fds.is_empty() => {
                self.running = Some((child, host));
                Ok(())
            }
            Ok((_, fds)) => {
                for fd in fds {
                    unsafe {
                        libc::close(fd);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                Err(invalid("invalid native companion handshake"))
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(error)
            }
        }
    }

    pub fn connect(&mut self) -> io::Result<OwnedFd> {
        if !self.record.has_companion {
            return Err(invalid("native module did not declare a companion"));
        }
        let mut error = invalid("native companion unavailable");
        for _ in 0..2 {
            if self
                .running
                .as_mut()
                .is_some_and(|(child, _)| child.try_wait().ok().flatten().is_some())
            {
                self.running = None;
            }
            if self.running.is_none() {
                self.start()?;
            }
            let (client, server) = UnixStream::pair()?;
            let control = &self.running.as_ref().unwrap().1;
            let result = send_frame(control.as_raw_fd(), &[1], &[server.as_raw_fd()])
                .and_then(|_| recv_frame(control.as_raw_fd(), 16));
            match result {
                Ok((body, fds)) if body == [0] && fds.is_empty() => return Ok(client.into()),
                Ok((_, fds)) => {
                    for fd in fds {
                        unsafe {
                            libc::close(fd);
                        }
                    }
                    error = invalid("native companion rejected connection");
                }
                Err(failure) => error = failure,
            }
            if let Some((mut child, control)) = self.running.take() {
                drop(control);
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        Err(error)
    }
}

impl Drop for NativeCompanionClient {
    fn drop(&mut self) {
        if let Some((mut child, control)) = self.running.take() {
            drop(control);
            let deadline = Instant::now() + Duration::from_millis(400);
            while Instant::now() < deadline {
                if child.try_wait().ok().flatten().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub fn native_run(arguments: &[String]) -> io::Result<()> {
    require_root()?;
    let modules_root = fs::canonicalize(MODULES_ROOT)?;
    let executable = root_file(
        Path::new(
            arguments
                .first()
                .ok_or_else(|| invalid("native-run needs an absolute executable"))?,
        ),
        true,
    )?;
    let executable = owned_executable(&modules_root, &executable)?;
    let (class, machine) = elf_identity(&executable, true)?;
    let (library_directory, companion_name) = match (class, machine) {
        (2, 183) => ("lib64", "flygiskd"),
        (1, 40) => ("lib", "flygisk-cp32"),
        _ => {
            return Err(invalid(
                "native-run supports Android ARM and AArch64 executables",
            ))
        }
    };
    let own_executable = fs::canonicalize("/proc/self/exe")?;
    let install = own_executable
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| invalid("invalid Flygisk executable location"))?;
    let host = root_file(
        &install.join(library_directory).join("libflygisk_native.so"),
        false,
    )?;
    for dependency in ["libshadowhook.so", "libshadowhook_nothing.so"] {
        root_file(&install.join(library_directory).join(dependency), false)?;
    }
    if elf_identity(&host, false)? != (class, machine) {
        return Err(invalid("native host architecture mismatch"));
    }
    let companion = root_file(&install.join("bin").join(companion_name), true)?;
    if elf_identity(&companion, true)? != (class, machine) {
        return Err(invalid("native companion architecture mismatch"));
    }
    let config = FlygiskConfig::load(Path::new(CONFIG_PATH));
    let selected = select_modules(&modules_root, &executable, &config.disabled_modules)?;
    let mut files = Vec::new();
    let mut modules = Vec::new();
    for (library, has_companion) in selected {
        root_file(&library, false)?;
        let relative = library
            .strip_prefix(&modules_root)
            .map_err(|_| invalid("module library escapes root"))?;
        let id = relative
            .components()
            .next()
            .ok_or_else(|| invalid("missing native module id"))?;
        let root = modules_root.join(id);
        let (mut record, file) = open_record(&root, &library)?;
        record.has_companion = has_companion;
        modules.push(record);
        files.push(file);
    }
    let executable_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&executable)?;
    let identity = executable_file.metadata()?;
    if !identity.is_file()
        || identity.uid() != 0
        || identity.mode() & 0o6022 != 0
        || identity.mode() & 0o111 == 0
    {
        return Err(invalid(
            "opened native executable identity or permissions changed",
        ));
    }
    let bootstrap = Bootstrap {
        role: ROLE_HOST,
        executable: executable.clone(),
        executable_dev: identity.dev(),
        executable_ino: identity.ino(),
        companion,
        modules_root,
        control_fd: -1,
        modules,
    };
    let sealed = sealed_bootstrap(&bootstrap)?;
    for file in &files {
        cloexec(file.as_raw_fd(), false)?;
    }
    cloexec(sealed.as_raw_fd(), false)?;
    let mut environment: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
    environment.insert(BOOTSTRAP_ENV.into(), sealed.as_raw_fd().to_string().into());
    environment.insert("LD_PRELOAD".into(), host.as_os_str().to_owned());
    // The dependency loads an adjacent helper during its explicit initialization.
    let directory = host.parent().unwrap().as_os_str();
    let search = environment.get(std::ffi::OsStr::new("LD_LIBRARY_PATH"));
    let mut path = directory.to_owned();
    if let Some(search) = search.filter(|s| !s.is_empty()) {
        path.push(":");
        path.push(search);
    }
    environment.insert("LD_LIBRARY_PATH".into(), path);
    let argv: Vec<CString> = std::iter::once(executable.as_os_str())
        .chain(arguments[1..].iter().map(|s| std::ffi::OsStr::new(s)))
        .map(|s| CString::new(s.as_bytes()).map_err(|_| invalid("NUL in native argument")))
        .collect::<io::Result<_>>()?;
    let env: Vec<CString> = environment
        .iter()
        .map(|(key, value)| {
            let mut bytes = key.as_bytes().to_vec();
            bytes.push(b'=');
            bytes.extend_from_slice(value.as_bytes());
            CString::new(bytes).map_err(|_| invalid("NUL in environment"))
        })
        .collect::<io::Result<_>>()?;
    let mut argv_ptrs: Vec<_> = argv.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(core::ptr::null());
    let mut env_ptrs: Vec<_> = env.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(core::ptr::null());
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            executable_file.as_raw_fd(),
            b"\0".as_ptr().cast::<libc::c_char>(),
            argv_ptrs.as_ptr(),
            env_ptrs.as_ptr(),
            libc::AT_EMPTY_PATH,
        );
    }
    Err(io::Error::last_os_error())
}

pub fn native_companion(arguments: &[String]) -> io::Result<()> {
    require_root()?;
    if arguments.len() != 2 || arguments[0] != "--bootstrap-fd" {
        return Err(invalid("native-companion requires --bootstrap-fd N"));
    }
    let fd = arguments[1]
        .parse()
        .map_err(|_| invalid("invalid native companion bootstrap descriptor"))?;
    let bootstrap = read_bootstrap(fd)?;
    bootstrap.validate(ROLE_COMPANION)?;
    if bootstrap.control_fd == fd || bootstrap.modules.iter().any(|m| m.fd == fd) {
        return Err(invalid("duplicate bootstrap descriptor"));
    }
    if peer_cred(bootstrap.control_fd)?.0 != 0 {
        return Err(invalid("native companion peer is not root"));
    }
    let _bootstrap_fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let control = unsafe { OwnedFd::from_raw_fd(bootstrap.control_fd) };
    cloexec(control.as_raw_fd(), true)?;
    let record = &bootstrap.modules[0];
    if !record.has_companion {
        return Err(invalid("native module did not declare a companion"));
    }
    let library_fd = unsafe { OwnedFd::from_raw_fd(record.fd) };
    let handle = unsafe { load_library(record)? };
    drop(library_fd);
    let module: CompanionModule =
        unsafe { module_export(handle, b"zn_companion_module\0", record)? };
    if !(1..=API_VERSION).contains(&module.target_api_version)
        || module.on_connected.is_none()
        || module
            .on_loaded
            .is_some_and(|f| !executable_pointer(f as usize))
        || module
            .on_connected
            .is_some_and(|f| !executable_pointer(f as usize))
    {
        return Err(invalid("unsupported native companion ABI or callback"));
    }
    if let Some(on_loaded) = module.on_loaded {
        unsafe { on_loaded() };
    }
    send_frame(control.as_raw_fd(), &[0], &[])?;
    loop {
        let (request, received) = match recv_frame(control.as_raw_fd(), 16) {
            Ok(value) => value,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                ) =>
            {
                return Ok(())
            }
            Err(error) => return Err(error),
        };
        let mut fds: Vec<OwnedFd> = received
            .into_iter()
            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
            .collect();
        if request != [1] || fds.len() != 1 {
            return Err(invalid("invalid native companion request"));
        }
        let client = fds.pop().unwrap();
        if peer_cred(client.as_raw_fd())?.0 != 0 {
            return Err(invalid("native client is not root"));
        }
        let callback = module.on_connected.unwrap();
        std::thread::Builder::new()
            .name("native-module-companion".into())
            .spawn(move || {
                use std::os::fd::IntoRawFd;
                unsafe { callback(client.into_raw_fd()) };
            })?;
        send_frame(control.as_raw_fd(), &[0], &[])?;
    }
}
