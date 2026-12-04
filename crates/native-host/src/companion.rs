use flygisk_abi::ipc::{recv_frame, send_frame};
use flygisk_native_common::*;
use std::{
    fs, io,
    os::{
        fd::{AsRawFd, IntoRawFd},
        unix::{fs::MetadataExt, net::UnixStream, process::CommandExt},
    },
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

pub enum Backend {
    Local(Client),
    Broker {
        socket: Arc<Mutex<UnixStream>>,
        module_index: u16,
    },
}

impl Backend {
    pub fn connect(&mut self) -> io::Result<i32> {
        match self {
            Self::Local(client) => client.connect(),
            Self::Broker {
                socket,
                module_index,
            } => {
                let guard = socket
                    .lock()
                    .map_err(|_| invalid("native companion broker lock poisoned"))?;
                let idx = module_index.to_le_bytes();
                send_frame(
                    guard.as_raw_fd(),
                    &[NATIVE_OP_CONNECT_COMPANION, idx[0], idx[1]],
                    &[],
                )?;
                let (body, fds) = recv_frame(guard.as_raw_fd(), 16)?;
                if body == [0] && fds.len() == 1 {
                    Ok(fds[0])
                } else {
                    for fd in fds {
                        unsafe {
                            libc::close(fd);
                        }
                    }
                    Err(invalid("native companion broker rejected connection"))
                }
            }
        }
    }
}

pub struct Client {
    bootstrap: Bootstrap,
    record: ModuleRecord,
    running: Option<(Child, UnixStream)>,
}
impl Client {
    pub fn new(bootstrap: Bootstrap, record: ModuleRecord) -> Self {
        Self {
            bootstrap,
            record,
            running: None,
        }
    }
    pub fn prepare(&mut self) -> io::Result<()> {
        if self.record.has_companion {
            self.start()?;
        }
        Ok(())
    }
    fn start(&mut self) -> io::Result<()> {
        require_root()?;
        let companion = canonical_file(&self.bootstrap.companion, true)?;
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
            modules_root: self.bootstrap.modules_root.clone(),
            control_fd: server.as_raw_fd(),
            modules: vec![record],
        };
        let sealed = sealed_bootstrap(&bootstrap)?;
        let inherit = [sealed.as_raw_fd(), library.as_raw_fd(), server.as_raw_fd()];
        let mut command = Command::new(companion);
        command
            .args([
                "native-companion",
                "--bootstrap-fd",
                &sealed.as_raw_fd().to_string(),
            ])
            .stdin(Stdio::null())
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
        let ready = recv_frame(host.as_raw_fd(), 16);
        match ready {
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
    pub fn connect(&mut self) -> io::Result<i32> {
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
                Ok((body, fds)) if body == [0] && fds.is_empty() => return Ok(client.into_raw_fd()),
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
            if let Some((mut child, _)) = self.running.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        Err(error)
    }
}
