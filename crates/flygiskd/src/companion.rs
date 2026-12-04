use crate::modules;
use flygisk_abi::ipc::{recv_frame, send_frame, WireReader, WireWriter};
use flygisk_abi::zygisk::ZygiskCompanionEntryFn;
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[link(name = "dl")]
unsafe extern "C" {}

pub struct CompanionSlot {
    executable: Option<PathBuf>,
    abi: u32,
    process: Option<Companion>,
    restarts: RestartBudget,
}

struct RestartBudget {
    started: Instant,
    attempts: u8,
}
impl RestartBudget {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            attempts: 0,
        }
    }
    fn take(&mut self, now: Instant) -> io::Result<()> {
        if now.duration_since(self.started) >= Duration::from_secs(60) {
            self.started = now;
            self.attempts = 0;
        }
        if self.attempts >= 3 {
            return Err(io::Error::other(
                "companion restart limit reached; retry after 60 seconds",
            ));
        }
        self.attempts += 1;
        Ok(())
    }
}

impl CompanionSlot {
    pub fn new(executable: Option<PathBuf>, abi: u32) -> Self {
        let process = executable
            .as_deref()
            .and_then(|exe| Companion::spawn(exe, abi).ok());
        Self {
            executable,
            abi,
            process,
            restarts: RestartBudget::new(),
        }
    }

    pub fn is_alive(&mut self) -> io::Result<bool> {
        match self.process.as_mut() {
            Some(c) => {
                let alive = c.is_alive()?;
                if !alive {
                    self.process = None;
                }
                Ok(alive)
            }
            None => Ok(false),
        }
    }

    /// Connects to the companion process, automatically respawning it once if it crashed or exited.
    pub fn connect_or_respawn(&mut self, module: &str) -> io::Result<(UnixStream, bool)> {
        let mut respawned = false;
        let need_spawn = match self.process.as_mut() {
            Some(c) => !c.is_alive().unwrap_or(false),
            None => true,
        };
        if need_spawn {
            self.restarts.take(Instant::now())?;
            let exe = self
                .executable
                .as_deref()
                .ok_or_else(|| io::Error::other("companion ABI unavailable"))?;
            self.process = Some(Companion::spawn(exe, self.abi)?);
            respawned = true;
        }
        let first_try = self
            .process
            .as_mut()
            .ok_or_else(|| io::Error::other("companion ABI unavailable"))?
            .connect(module, self.abi);
        match first_try {
            Ok(stream) => Ok((stream, respawned)),
            Err(_) if !respawned => {
                self.restarts.take(Instant::now())?;
                let exe = self
                    .executable
                    .as_deref()
                    .ok_or_else(|| io::Error::other("companion ABI unavailable"))?;
                self.process = Some(Companion::spawn(exe, self.abi)?);
                let stream = self.process.as_mut().unwrap().connect(module, self.abi)?;
                Ok((stream, true))
            }
            Err(err) => Err(err),
        }
    }
}

pub struct Companion {
    child: Child,
    stream: UnixStream,
}

impl Companion {
    pub fn spawn(executable: &Path, abi: u32) -> io::Result<Self> {
        let (parent, child_socket) = UnixStream::pair()?;
        parent.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
        let child_fd = child_socket.as_raw_fd();
        let mut command = Command::new(executable);
        command
            .args(["companion", "--abi", &abi.to_string()])
            .env("FLYGISK_COMPANION_FD", "3")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        unsafe {
            command.pre_exec(move || {
                if child_fd != 3 && libc::dup2(child_fd, 3) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if child_fd != 3 {
                    libc::close(child_fd);
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        drop(child_socket);
        Ok(Self {
            child,
            stream: parent,
        })
    }

    pub fn is_alive(&mut self) -> io::Result<bool> {
        Ok(self.child.try_wait()?.is_none())
    }

    pub fn connect(&mut self, module: &str, abi: u32) -> io::Result<UnixStream> {
        let library = modules::module_library(module, abi)?;
        let path = library
            .to_str()
            .ok_or_else(|| io::Error::other("module library path is not UTF-8"))?;
        let (client, remote) = UnixStream::pair()?;
        let mut request = WireWriter::new(0);
        request.push_str32(path);
        send_frame(
            self.stream.as_raw_fd(),
            &request.into_bytes(),
            &[remote.as_raw_fd()],
        )?;
        Ok(client)
    }
}

impl Drop for Companion {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn dl_error() -> io::Error {
    let pointer = unsafe { libc::dlerror() };
    let message = if pointer.is_null() {
        "dynamic loader failed".to_owned()
    } else {
        unsafe { CStr::from_ptr(pointer) }
            .to_string_lossy()
            .into_owned()
    };
    io::Error::other(message)
}

pub fn run(abi: u32) -> io::Result<()> {
    if abi != usize::BITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "companion ABI does not match executable",
        ));
    }
    let descriptor: i32 = std::env::var("FLYGISK_COMPANION_FD")
        .map_err(|_| io::Error::other("companion needs a private parent socket"))?
        .parse()
        .map_err(|_| io::Error::other("invalid companion socket descriptor"))?;
    if descriptor < 3 {
        return Err(io::Error::other("invalid companion socket descriptor"));
    }
    let socket = unsafe { OwnedFd::from_raw_fd(descriptor) };
    let mut entries: HashMap<String, (usize, ZygiskCompanionEntryFn)> = HashMap::new();
    loop {
        let (payload, raw_fds) = match recv_frame(socket.as_raw_fd(), 8192) {
            Ok(frame) => frame,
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
        let mut fds: Vec<_> = raw_fds
            .into_iter()
            .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
            .collect();
        if fds.len() != 1 {
            return Err(io::Error::other(
                "companion request must carry one descriptor",
            ));
        }
        let mut reader = WireReader::new(&payload);
        if reader.read_u8()? != 0 {
            return Err(io::Error::other("invalid companion request"));
        }
        let path = reader.read_str32()?;
        let module_path = Path::new(&path);
        let root = Path::new(flygisk_abi::config::MODULES_ROOT);
        if !module_path.starts_with(root)
            || module_path.extension().is_none_or(|ext| ext != "so")
            || std::fs::canonicalize(module_path)? != module_path
        {
            return Err(io::Error::other("untrusted companion library path"));
        }
        let entry = if let Some((_, entry)) = entries.get(&path) {
            *entry
        } else {
            let cpath = CString::new(path.as_str())?;
            unsafe {
                libc::dlerror();
            }
            let handle = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if handle.is_null() {
                eprintln!("flygisk companion: {}", dl_error());
                continue;
            }
            let symbol = unsafe { libc::dlsym(handle, c"zygisk_companion_entry".as_ptr()) };
            if symbol.is_null() {
                eprintln!("flygisk companion: {}", dl_error());
                unsafe {
                    libc::dlclose(handle);
                }
                continue;
            }
            let entry =
                unsafe { std::mem::transmute::<*mut libc::c_void, ZygiskCompanionEntryFn>(symbol) };
            entries.insert(path, (handle as usize, entry));
            entry
        };
        let client = fds.pop().unwrap();
        std::thread::Builder::new()
            .name("zygisk-companion".into())
            .spawn(move || unsafe {
                entry(client.into_raw_fd());
            })?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn companion_slot_reports_dead_when_executable_missing() {
        let mut slot = CompanionSlot::new(None, 64);
        assert!(!slot.is_alive().unwrap());
        assert!(slot.connect_or_respawn("nonexistent").is_err());
    }

    #[test]
    fn repeated_companion_crashes_are_bounded_and_the_budget_recovers() {
        let mut budget = RestartBudget::new();
        let start = budget.started;
        for _ in 0..3 {
            budget.take(start).unwrap();
        }
        assert!(budget.take(start + Duration::from_secs(59)).is_err());
        budget.take(start + Duration::from_secs(60)).unwrap();
        assert_eq!(budget.attempts, 1);
    }
}
