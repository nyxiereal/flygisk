use crate::control::{self, State};
use crate::modules;
use flygisk_abi::config::{FlygiskConfig, CONFIG_PATH, MODULES_ROOT, MODULE_DIR};
use flygisk_abi::ipc::{peer_cred, recv_frame, send_frame, MAX_FDS_PER_MSG};
use flygisk_abi::EntryArgs;
use flygisk_native_common::{
    cloexec, collect_init_rules, elf_identity, open_record, select_modules_for_init, Bootstrap,
    ModuleRecord, NATIVE_INIT_TOKEN_LEN, NATIVE_OP_BOOTSTRAP, NATIVE_OP_CONNECT_COMPANION,
    NATIVE_OP_DONE, ROLE_INIT_HOST,
};
use flygisk_native_launcher::{root_file, NativeCompanionClient};
use flygisk_ptracer::abi_layout::{
    TRACER_OP_ATTACHED, TRACER_OP_PREPARE, TRACER_OP_RESULT, TRACER_OP_ZYGOTE_PREPARE,
    TRACER_OP_ZYGOTE_STATE,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub struct PendingSession {
    pub pid: i32,
    pub abi_bits: u8,
    pub exe: PathBuf,
    pub companion_bin: PathBuf,
    pub modules_root: PathBuf,
    pub host_files: Vec<File>,
    pub bootstrap: Bootstrap,
    pub module_files: Vec<File>,
    pub created: Instant,
}

struct PendingZygote {
    pid: i32,
    library: File,
    created: Instant,
}

pub struct InitBroker {
    pub native_sock_addr: String,
    pub pending: Mutex<BTreeMap<[u8; NATIVE_INIT_TOKEN_LEN], PendingSession>>,
    pub patched_domains: Mutex<BTreeSet<String>>,
    pub tracer: Mutex<Option<Child>>,
    reconcile: Mutex<()>,
    pending_zygotes: Mutex<BTreeMap<[u8; NATIVE_INIT_TOKEN_LEN], PendingZygote>>,
    zygote_attempts: Mutex<BTreeMap<i32, (u8, Instant)>>,
    process_sock_addr: String,
    pub zygote64_pid: Arc<AtomicU32>,
    pub zygote32_pid: Arc<AtomicU32>,
    expected_zygotes: u8,
}

impl InitBroker {
    pub fn new(
        native_sock_addr: String,
        process_sock_addr: String,
        zygote64_pid: Arc<AtomicU32>,
        zygote32_pid: Arc<AtomicU32>,
        expected_zygotes: u8,
    ) -> Self {
        Self {
            native_sock_addr,
            pending: Mutex::new(BTreeMap::new()),
            patched_domains: Mutex::new(BTreeSet::new()),
            tracer: Mutex::new(None),
            reconcile: Mutex::new(()),
            pending_zygotes: Mutex::new(BTreeMap::new()),
            zygote_attempts: Mutex::new(BTreeMap::new()),
            process_sock_addr,
            zygote64_pid,
            zygote32_pid,
            expected_zygotes,
        }
    }

    pub fn missing_zygotes(&self) -> u8 {
        let mut missing = self.expected_zygotes;
        if self.zygote32_pid.load(Ordering::Acquire) != 0 {
            missing &= !1;
        }
        if self.zygote64_pid.load(Ordering::Acquire) != 0 {
            missing &= !2;
        }
        missing
    }

    pub fn is_tracer_alive(&self) -> bool {
        let Ok(mut guard) = self.tracer.lock() else {
            return false;
        };
        if let Some(child) = guard.as_mut() {
            match child.try_wait() {
                Ok(None) => return true,
                Ok(Some(_)) => {
                    *guard = None;
                }
                Err(error) if error.raw_os_error() == Some(libc::ECHILD) => {
                    *guard = None;
                }
                Err(_) => return true,
            }
        }
        false
    }

    pub fn stop_tracer(&self) {
        let Ok(mut guard) = self.tracer.lock() else {
            return;
        };
        if let Some(mut child) = guard.take() {
            let pid = child.id() as libc::pid_t;
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(10);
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

    pub fn prune_expired(&self) {
        if let Ok(mut attempts) = self.zygote_attempts.lock() {
            attempts.retain(|_, (_, created)| created.elapsed() < Duration::from_secs(15));
        }
        if let Ok(mut map) = self.pending_zygotes.lock() {
            map.retain(|_, session| session.created.elapsed() < Duration::from_secs(15));
        }
        if let Ok(mut map) = self.pending.lock() {
            let cutoff = Duration::from_secs(15);
            map.retain(|_, session| session.created.elapsed() < cutoff);
        }
    }

    pub fn cancel_pid(&self, pid: i32) {
        if let Ok(mut map) = self.pending_zygotes.lock() {
            map.retain(|_, session| session.pid != pid);
        }
        if let Ok(mut map) = self.pending.lock() {
            map.retain(|_, session| session.pid != pid);
        }
    }

    fn take_zygote(
        &self,
        token: &[u8; NATIVE_INIT_TOKEN_LEN],
        uid: u32,
        pid: i32,
    ) -> io::Result<Option<PendingZygote>> {
        let mut map = self
            .pending_zygotes
            .lock()
            .map_err(|_| io::Error::other("zygote broker lock poisoned"))?;
        match map.get(token) {
            Some(session)
                if uid == 0
                    && session.pid == pid
                    && session.created.elapsed() < Duration::from_secs(15) =>
            {
                Ok(map.remove(token))
            }
            _ => Ok(None),
        }
    }
}

pub fn reconcile_tracer(
    broker: &Arc<InitBroker>,
    state: &Arc<Mutex<State>>,
    log_path: &Path,
    config: &FlygiskConfig,
) -> io::Result<()> {
    let _guard = broker
        .reconcile
        .lock()
        .map_err(|_| io::Error::other("tracer lock poisoned"))?;
    let (index, warnings) = collect_init_rules(Path::new(MODULES_ROOT), &config.disabled_modules)?;
    for warning in &warnings {
        let _ = control::append_log(log_path, &format!("init manifest warning: {warning}"));
    }
    let target_count = if config.init_attach { index.count() } else { 0 };
    if let Ok(mut st) = state.lock() {
        st.init_targets_configured = target_count;
    }
    let want_running = broker.missing_zygotes() != 0 || target_count != 0;
    if broker.is_tracer_alive() {
        if let Ok(guard) = broker.tracer.lock() {
            if let Some(child) = guard.as_ref() {
                unsafe {
                    libc::kill(child.id() as libc::pid_t, libc::SIGHUP);
                }
            }
        }
        return Ok(());
    }
    if want_running {
        spawn_tracer(broker, state, log_path)?;
    }
    Ok(())
}

fn spawn_tracer(
    broker: &Arc<InitBroker>,
    state: &Arc<Mutex<State>>,
    log_path: &Path,
) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let (daemon_end, tracer_end) = UnixStream::pair()?;
    let inherit_fd = tracer_end.as_raw_fd();
    let mut cmd = Command::new(&exe);
    cmd.args([
        "init-tracer",
        "--control-fd",
        &inherit_fd.to_string(),
        "--parent-pid",
        "1",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(move || cloexec(inherit_fd, false));
    }
    daemon_end.set_read_timeout(Some(Duration::from_secs(5)))?;
    daemon_end.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut child = cmd.spawn()?;
    let child_pid = child.id();
    drop(tracer_end);
    let ready = (|| {
        let (payload, fds) = recv_frame(daemon_end.as_raw_fd(), 8)?;
        let had_fds = !fds.is_empty();
        for fd in fds {
            unsafe {
                libc::close(fd);
            }
        }
        if had_fds || payload != [TRACER_OP_ATTACHED] {
            return Err(io::Error::other(
                "init-tracer did not confirm PID 1 attachment",
            ));
        }
        send_frame(daemon_end.as_raw_fd(), &[0, broker.missing_zygotes()], &[])?;
        daemon_end.set_read_timeout(None)
    })();
    if let Err(error) = ready {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    *broker
        .tracer
        .lock()
        .map_err(|_| io::Error::other("tracer lock poisoned"))? = Some(child);
    let _ = control::append_log(log_path, &format!("init-tracer started pid={child_pid}"));

    let broker_bg = Arc::clone(broker);
    let state_bg = Arc::clone(state);
    let log_bg = log_path.to_path_buf();
    let started = std::thread::Builder::new()
        .name("flygisk-init-ctl".into())
        .spawn(move || {
            serve_tracer_control(daemon_end, broker_bg, state_bg, log_bg);
        });
    if let Err(error) = started {
        broker.stop_tracer();
        return Err(error);
    }
    Ok(())
}

fn prepare_zygote(
    broker: &InitBroker,
    abi_bits: u8,
    pid: i32,
    requested_exe: &str,
) -> io::Result<([u8; NATIVE_INIT_TOKEN_LEN], EntryArgs)> {
    broker.prune_expired();
    if pid <= 1 {
        return Err(io::Error::other("invalid zygote pid"));
    }
    let exe = fs::canonicalize(format!("/proc/{pid}/exe"))?;
    let cmdline = fs::read(format!("/proc/{pid}/cmdline"))?;
    let abi = flygisk_ptracer::zygote_abi(&exe, &cmdline)
        .ok_or_else(|| io::Error::other("prepare target is not a zygote"))?;
    if exe != Path::new(requested_exe) || abi.bits() != u32::from(abi_bits) {
        return Err(io::Error::other("zygote executable or ABI mismatch"));
    }
    let library_path = Path::new(MODULE_DIR).join(if abi_bits == 64 {
        "lib64/libflygisk.so"
    } else {
        "lib/libflygisk.so"
    });
    let library_path = root_file(&library_path, false)?;
    let expected = if abi_bits == 64 { (2, 183) } else { (1, 40) };
    if elf_identity(&library_path, false)? != expected {
        return Err(io::Error::other("zygote library ABI mismatch"));
    }
    modules::label_library(&library_path)?;
    let library = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&library_path)?;
    let mut token = [0; NATIVE_INIT_TOKEN_LEN];
    File::open("/dev/urandom")?.read_exact(&mut token)?;
    let config = FlygiskConfig::load(Path::new(CONFIG_PATH));
    let args = EntryArgs::new(
        abi.bits(),
        broker.process_sock_addr.as_bytes(),
        config.debug_log,
    );
    broker
        .zygote_attempts
        .lock()
        .map_err(|_| io::Error::other("zygote attempts lock poisoned"))?
        .insert(pid, (abi_bits, Instant::now()));
    broker
        .pending_zygotes
        .lock()
        .map_err(|_| io::Error::other("zygote broker lock poisoned"))?
        .insert(
            token,
            PendingZygote {
                pid,
                library,
                created: Instant::now(),
            },
        );
    Ok((token, args))
}

fn prepare_for_pid(
    broker: &InitBroker,
    abi_bits: u8,
    pid: i32,
    exe_str: &str,
    log_path: &Path,
) -> io::Result<Option<[u8; NATIVE_INIT_TOKEN_LEN]>> {
    broker.prune_expired();
    let modules_root = fs::canonicalize(MODULES_ROOT)?;
    let exe = fs::canonicalize(exe_str)?;
    let exe_meta = fs::metadata(&exe)?;
    if !exe_meta.is_file() {
        return Ok(None);
    }
    let (class, machine) = elf_identity(&exe, true)?;
    let expected = match abi_bits {
        64 => (2, 183),
        32 => (1, 40),
        _ => return Ok(None),
    };
    if (class, machine) != expected {
        return Ok(None);
    }

    let config = FlygiskConfig::load(Path::new(CONFIG_PATH));
    if !config.init_attach {
        return Ok(None);
    }
    let (selected, warnings) =
        select_modules_for_init(&modules_root, &exe, &config.disabled_modules)?;
    for warning in warnings {
        let _ = control::append_log(log_path, &format!("init select warning: {warning}"));
    }
    if selected.is_empty() {
        return Ok(None);
    }

    let install = Path::new(MODULE_DIR);
    let (lib_dir, companion_name) = if abi_bits == 64 {
        ("lib64", "flygiskd")
    } else {
        ("lib", "flygisk-cp32")
    };
    let mut host_files = Vec::with_capacity(3);
    for name in [
        "libshadowhook_nothing.so",
        "libshadowhook.so",
        "libflygisk_native.so",
    ] {
        let path = root_file(&install.join(lib_dir).join(name), false)?;
        if elf_identity(&path, false)? != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("host payload {name} ABI mismatch"),
            ));
        }
        let _ = modules::label_library(&path);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        host_files.push(file);
    }
    let companion_bin = root_file(&install.join("bin").join(companion_name), true)?;
    if elf_identity(&companion_bin, true)? != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native companion architecture mismatch",
        ));
    }

    let mut records = Vec::new();
    let mut module_files = Vec::new();
    for (idx, (library, has_companion)) in selected.into_iter().enumerate() {
        if root_file(&library, false).is_err() {
            continue;
        }
        let Ok(relative) = library.strip_prefix(&modules_root) else {
            continue;
        };
        let Some(id) = relative.components().next() else {
            continue;
        };
        let root = modules_root.join(id);
        let _ = modules::label_library(&library);
        let Ok((mut record, file)) = open_record(&root, &library) else {
            continue;
        };
        // Placeholder unique fd >= 3; receiver overwrites with its actual received fds.
        record.fd = 3 + idx as i32;
        record.has_companion = has_companion;
        records.push(record);
        module_files.push(file);
    }
    if records.is_empty() {
        return Ok(None);
    }

    let mut token = [0u8; NATIVE_INIT_TOKEN_LEN];
    File::open("/dev/urandom")?.read_exact(&mut token)?;

    // Live-patch minimal SELinux rules strictly for this matched service's domain.
    if let Err(error) = ensure_domain_sepolicy(pid, &broker.patched_domains) {
        let _ = control::append_log(
            log_path,
            &format!("init sepolicy patch warning pid={pid}: {error}"),
        );
    }

    let bootstrap = Bootstrap {
        role: ROLE_INIT_HOST,
        executable: exe.clone(),
        executable_dev: exe_meta.dev(),
        executable_ino: exe_meta.ino(),
        companion: companion_bin.clone(),
        modules_root: modules_root.clone(),
        control_fd: -1,
        modules: records,
    };

    let session = PendingSession {
        pid,
        abi_bits,
        exe,
        companion_bin,
        modules_root,
        host_files,
        bootstrap,
        module_files,
        created: Instant::now(),
    };
    broker
        .pending
        .lock()
        .map_err(|_| io::Error::other("init broker lock poisoned"))?
        .insert(token, session);
    Ok(Some(token))
}

fn parse_selinux_domain(context: &str) -> Option<&str> {
    let trimmed = context.trim_end_matches(['\0', '\n', '\r', ' ']);
    let mut parts = trimmed.split(':');
    let _user = parts.next()?;
    let _role = parts.next()?;
    let domain = parts.next()?;
    if !domain.is_empty()
        && domain.len() <= 64
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        Some(domain)
    } else {
        None
    }
}

fn apply_live_sepolicy(rules: &[String]) -> io::Result<()> {
    let joined = rules.join("\n");
    for (bin, prefix) in [
        ("/data/adb/ksu/bin/ksud", &["sepolicy", "patch"][..]),
        ("/data/adb/ksud", &["sepolicy", "patch"][..]),
        ("/data/adb/apd", &["sepolicy", "patch"][..]),
    ] {
        match Command::new(bin)
            .args(prefix)
            .arg(&joined)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(st) if st.success() => return Ok(()),
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    for bin in ["/data/adb/magisk/magiskpolicy", "magiskpolicy"] {
        let mut cmd = Command::new(bin);
        cmd.arg("--live");
        for rule in rules {
            cmd.arg(rule);
        }
        match cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            Ok(st) if st.success() => return Ok(()),
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no live sepolicy tool found",
    ))
}

fn ensure_domain_sepolicy(pid: i32, cache: &Mutex<BTreeSet<String>>) -> io::Result<()> {
    let raw = fs::read_to_string(format!("/proc/{pid}/attr/current"))?;
    let Some(domain) = parse_selinux_domain(&raw) else {
        return Ok(());
    };
    if matches!(domain, "su" | "magisk") {
        return Ok(());
    }
    if cache
        .lock()
        .map_err(|_| io::Error::other("sepolicy cache poisoned"))?
        .contains(domain)
    {
        return Ok(());
    }
    let rules = [
        format!("allow {domain} su unix_stream_socket {{ connectto read write getattr getopt setopt shutdown }}"),
        format!("allow {domain} su fd use"),
        format!("allow {domain} system_lib_file file {{ read getattr map open execute execmod }}"),
        format!("allow {domain} system_linker_exec file {{ read getattr map open execute execmod }}"),
        format!("allow {domain} {domain} process execmem"),
        format!("allow {domain} {domain} unix_stream_socket {{ create connect read write getattr getopt setopt shutdown }}"),
    ];
    apply_live_sepolicy(&rules)?;
    if let Ok(mut guard) = cache.lock() {
        guard.insert(domain.to_owned());
    }
    Ok(())
}

fn serve_tracer_control(
    stream: UnixStream,
    broker: Arc<InitBroker>,
    state: Arc<Mutex<State>>,
    log_path: PathBuf,
) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    loop {
        let (payload, fds) = match recv_frame(stream.as_raw_fd(), 8192) {
            Ok(v) => v,
            Err(_) => break,
        };
        for fd in fds {
            unsafe {
                libc::close(fd);
            }
        }
        let Some(&op) = payload.first() else { continue };
        match op {
            TRACER_OP_ZYGOTE_STATE => {
                if send_frame(stream.as_raw_fd(), &[0, broker.missing_zygotes()], &[]).is_err() {
                    break;
                }
            }
            TRACER_OP_PREPARE | TRACER_OP_ZYGOTE_PREPARE => {
                if payload.len() < 8 {
                    let _ = send_frame(stream.as_raw_fd(), &[1], &[]);
                    continue;
                }
                let abi_bits = payload[1];
                let pid = i32::from_le_bytes(payload[2..6].try_into().unwrap());
                let exe_len = u16::from_le_bytes(payload[6..8].try_into().unwrap()) as usize;
                let Ok(exe_str) = payload
                    .get(8..8 + exe_len)
                    .ok_or(())
                    .and_then(|b| std::str::from_utf8(b).map_err(|_| ()))
                else {
                    let _ = send_frame(stream.as_raw_fd(), &[1], &[]);
                    continue;
                };
                let prepared = if op == TRACER_OP_ZYGOTE_PREPARE {
                    prepare_zygote(&broker, abi_bits, pid, exe_str)
                        .map(|(token, args)| Some((token, Some(args))))
                } else {
                    prepare_for_pid(&broker, abi_bits, pid, exe_str, &log_path)
                        .map(|token| token.map(|token| (token, None)))
                };
                match prepared {
                    Ok(Some((token, args))) => {
                        let addr = broker.native_sock_addr.as_bytes();
                        let mut reply = Vec::new();
                        reply.push(0);
                        reply.extend_from_slice(&(addr.len() as u16).to_le_bytes());
                        reply.extend_from_slice(addr);
                        reply.extend_from_slice(&token);
                        if let Some(args) = args {
                            reply.extend_from_slice(&args.encode());
                        }
                        let _ = send_frame(stream.as_raw_fd(), &reply, &[]);
                    }
                    Ok(None) => {
                        let _ = send_frame(stream.as_raw_fd(), &[1], &[]);
                    }
                    Err(error) => {
                        let _ = control::append_log(
                            &log_path,
                            &format!("init prepare failed pid={pid} exe={exe_str}: {error}"),
                        );
                        let _ = send_frame(stream.as_raw_fd(), &[1], &[]);
                    }
                }
            }
            TRACER_OP_RESULT => {
                if payload.len() >= 8 {
                    let ok = payload[1] != 0;
                    let pid = i32::from_le_bytes(payload[2..6].try_into().unwrap());
                    let msg_len = u16::from_le_bytes(payload[6..8].try_into().unwrap()) as usize;
                    let msg = payload
                        .get(8..8 + msg_len)
                        .and_then(|b| std::str::from_utf8(b).ok())
                        .unwrap_or("");
                    let zygote = broker
                        .zygote_attempts
                        .lock()
                        .ok()
                        .and_then(|mut map| map.remove(&pid))
                        .map(|(bits, _)| bits);
                    if !ok {
                        broker.cancel_pid(pid);
                    }
                    if let Some(bits) = zygote {
                        if ok {
                            let slot = if bits == 64 {
                                &broker.zygote64_pid
                            } else {
                                &broker.zygote32_pid
                            };
                            slot.store(pid as u32, Ordering::Release);
                        }
                    }
                    if let Ok(mut st) = state.lock() {
                        match zygote {
                            Some(64) => {
                                st.zygote64_pid = Some(pid as u32);
                                st.zygote64_injected = ok;
                            }
                            Some(32) => {
                                st.zygote32_pid = Some(pid as u32);
                                st.zygote32_injected = ok;
                            }
                            _ if ok => {
                                st.init_attached_count = st.init_attached_count.saturating_add(1)
                            }
                            _ => st.init_failed_count = st.init_failed_count.saturating_add(1),
                        }
                    }
                    let _ = control::append_log(
                        &log_path,
                        &format!("init attach ok={ok} pid={pid} {msg}"),
                    );
                }
                // One-way telemetry: no reply frame so prepare/reply framing stays strictly in sync.
            }
            _ => {
                let _ = send_frame(stream.as_raw_fd(), &[1], &[]);
            }
        }
    }
}

pub fn serve_native_init_session(
    mut stream: UnixStream,
    broker: Arc<InitBroker>,
    log_path: PathBuf,
) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let (uid, peer_pid) = peer_cred(stream.as_raw_fd())?;

    let mut token = [0u8; NATIVE_INIT_TOKEN_LEN];
    stream.read_exact(&mut token)?;

    let zygote = broker.take_zygote(&token, uid, peer_pid)?;
    if let Some(session) = zygote {
        return send_raw_host_fds(stream.as_raw_fd(), std::slice::from_ref(&session.library));
    }

    let session = {
        let mut map = broker
            .pending
            .lock()
            .map_err(|_| io::Error::other("init broker lock poisoned"))?;
        match map.get(&token) {
            Some(s) if s.pid == peer_pid => map.remove(&token),
            _ => None,
        }
    };
    let Some(session) = session else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unknown or mismatched init-attach session token",
        ));
    };

    // Send 1-byte trigger + 3 host library FDs via raw sendmsg (matching remote recvmsg in target).
    send_raw_host_fds(stream.as_raw_fd(), &session.host_files)?;
    drop(session.host_files);

    // Wait for flygisk_native_attach to request bootstrap.
    let (req, fds) = recv_frame(stream.as_raw_fd(), 64)?;
    for fd in fds {
        unsafe {
            libc::close(fd);
        }
    }
    if req != [NATIVE_OP_BOOTSTRAP] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected NATIVE_OP_BOOTSTRAP",
        ));
    }

    let encoded = session.bootstrap.encode()?;
    let raw_fds: Vec<i32> = session
        .module_files
        .iter()
        .map(AsRawFd::as_raw_fd)
        .collect();
    let first_batch = raw_fds.len().min(MAX_FDS_PER_MSG);
    send_frame(stream.as_raw_fd(), &encoded, &raw_fds[..first_batch])?;
    let mut offset = first_batch;
    while offset < raw_fds.len() {
        let end = (offset + MAX_FDS_PER_MSG).min(raw_fds.len());
        send_frame(stream.as_raw_fd(), &[0], &raw_fds[offset..end])?;
        offset = end;
    }
    drop(session.module_files);

    let mut companions: Vec<NativeCompanionClient> = session
        .bootstrap
        .modules
        .iter()
        .map(|record| {
            NativeCompanionClient::new(
                session.companion_bin.clone(),
                session.modules_root.clone(),
                ModuleRecord {
                    root: record.root.clone(),
                    library: record.library.clone(),
                    fd: -1,
                    dev: record.dev,
                    ino: record.ino,
                    has_companion: record.has_companion,
                },
            )
        })
        .collect();

    // After initial attach completes, remove read timeout so companion requests work for
    // the entire lifetime of the init service without spurious timeouts.
    loop {
        let (frame, extra_fds) = match recv_frame(stream.as_raw_fd(), 64) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        for fd in extra_fds {
            unsafe {
                libc::close(fd);
            }
        }
        let Some(&op) = frame.first() else {
            return Ok(());
        };
        match op {
            NATIVE_OP_CONNECT_COMPANION if frame.len() == 3 => {
                let idx = u16::from_le_bytes([frame[1], frame[2]]) as usize;
                let Some(client) = companions.get_mut(idx) else {
                    let _ = send_frame(stream.as_raw_fd(), &[1], &[]);
                    continue;
                };
                match client.connect() {
                    Ok(fd) => {
                        let fd: OwnedFd = fd;
                        send_frame(stream.as_raw_fd(), &[0], &[fd.as_raw_fd()])?;
                    }
                    Err(error) => {
                        let _ = control::append_log(
                            &log_path,
                            &format!(
                                "init companion connect failed pid={peer_pid} exe={}: {error}",
                                session.exe.display()
                            ),
                        );
                        let _ = send_frame(stream.as_raw_fd(), &[1], &[]);
                    }
                }
            }
            NATIVE_OP_DONE if frame.len() == 3 => {
                let loaded = u16::from_le_bytes([frame[1], frame[2]]);
                let _ = control::append_log(
                    &log_path,
                    &format!(
                        "init native host loaded {loaded} module(s) in pid={peer_pid} abi={} exe={}",
                        session.abi_bits,
                        session.exe.display()
                    ),
                );
                send_frame(stream.as_raw_fd(), &[0], &[])?;
                // Switch to blocking read for long-lived companion requests after onModuleLoaded.
                let _ = stream.set_read_timeout(None);
            }
            _ => {
                let _ = send_frame(stream.as_raw_fd(), &[1], &[]);
            }
        }
    }
}

fn send_raw_host_fds(sock_fd: i32, files: &[File]) -> io::Result<()> {
    let mut byte = [1u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    #[repr(C, align(8))]
    struct Cmsg([u8; 128]);
    let mut cmsg_buf = Cmsg([0u8; 128]);
    let fds: Vec<i32> = files.iter().map(AsRawFd::as_raw_fd).collect();
    let data_len = fds.len() * core::mem::size_of::<i32>();
    let mut msg: libc::msghdr = unsafe { core::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(data_len as u32) as _ };
    unsafe {
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        if hdr.is_null() {
            return Err(io::Error::other("CMSG_FIRSTHDR returned null"));
        }
        (*hdr).cmsg_level = libc::SOL_SOCKET;
        (*hdr).cmsg_type = libc::SCM_RIGHTS;
        (*hdr).cmsg_len = libc::CMSG_LEN(data_len as u32) as _;
        core::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(hdr), data_len);
    }
    loop {
        let rc = unsafe { libc::sendmsg(sock_fd, &msg, libc::MSG_NOSIGNAL) };
        if rc == 1 {
            return Ok(());
        }
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "short sendmsg for host library fds",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn broker() -> InitBroker {
        InitBroker::new(
            String::new(),
            String::new(),
            Arc::new(AtomicU32::new(0)),
            Arc::new(AtomicU32::new(0)),
            3,
        )
    }

    #[test]
    fn zygote_bootstrap_requires_a_fresh_single_use_token_and_matching_root_peer() {
        let broker = broker();
        let token = [0x42; NATIVE_INIT_TOKEN_LEN];
        broker.pending_zygotes.lock().unwrap().insert(
            token,
            PendingZygote {
                pid: 123,
                library: File::open("/dev/null").unwrap(),
                created: Instant::now(),
            },
        );
        assert!(broker.take_zygote(&token, 1000, 123).unwrap().is_none());
        assert!(broker.take_zygote(&token, 0, 124).unwrap().is_none());
        assert!(broker
            .take_zygote(&[0; NATIVE_INIT_TOKEN_LEN], 0, 123)
            .unwrap()
            .is_none());
        assert!(broker.take_zygote(&token, 0, 123).unwrap().is_some());
        assert!(broker.take_zygote(&token, 0, 123).unwrap().is_none());
        broker.pending_zygotes.lock().unwrap().insert(
            token,
            PendingZygote {
                pid: 123,
                library: File::open("/dev/null").unwrap(),
                created: Instant::now() - Duration::from_secs(16),
            },
        );
        assert!(broker.take_zygote(&token, 0, 123).unwrap().is_none());
        broker
            .zygote_attempts
            .lock()
            .unwrap()
            .insert(123, (64, Instant::now() - Duration::from_secs(16)));
        broker.prune_expired();
        assert!(broker.pending_zygotes.lock().unwrap().is_empty());
        assert!(broker.zygote_attempts.lock().unwrap().is_empty());
    }

    #[test]
    fn initialized_zygotes_clear_only_their_own_pending_abi() {
        let broker = broker();
        assert_eq!(broker.missing_zygotes(), 3);
        broker.zygote64_pid.store(123, Ordering::Release);
        assert_eq!(broker.missing_zygotes(), 1);
        broker.zygote32_pid.store(124, Ordering::Release);
        assert_eq!(broker.missing_zygotes(), 0);
        broker.zygote64_pid.store(0, Ordering::Release);
        assert_eq!(broker.missing_zygotes(), 2);
    }

    #[test]
    fn zygote_bootstrap_transfers_exactly_one_cloexec_library_descriptor() {
        use std::os::fd::FromRawFd;
        let (sender, receiver) = UnixStream::pair().unwrap();
        let file = File::open("/dev/null").unwrap();
        send_raw_host_fds(sender.as_raw_fd(), std::slice::from_ref(&file)).unwrap();
        let mut byte = [0u8];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: 1,
        };
        #[repr(C, align(8))]
        struct Control([u8; 128]);
        let mut control = Control([0; 128]);
        let mut message: libc::msghdr = unsafe { core::mem::zeroed() };
        message.msg_iov = &mut iov;
        message.msg_iovlen = 1;
        message.msg_control = control.0.as_mut_ptr().cast();
        message.msg_controllen = control.0.len();
        unsafe {
            assert_eq!(
                libc::recvmsg(receiver.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC),
                1
            );
            let header = libc::CMSG_FIRSTHDR(&message);
            assert!(!header.is_null());
            assert_eq!((*header).cmsg_level, libc::SOL_SOCKET);
            assert_eq!((*header).cmsg_type, libc::SCM_RIGHTS);
            assert_eq!((*header).cmsg_len, libc::CMSG_LEN(4) as usize);
            let fd = libc::CMSG_DATA(header).cast::<i32>().read_unaligned();
            let received = File::from_raw_fd(fd);
            assert_ne!(
                libc::fcntl(received.as_raw_fd(), libc::F_GETFD) & libc::FD_CLOEXEC,
                0
            );
            assert_eq!(
                received.metadata().unwrap().ino(),
                file.metadata().unwrap().ino()
            );
            assert!(libc::CMSG_NXTHDR(&message, header).is_null());
        }
        assert_eq!(byte, [1]);
    }
}
