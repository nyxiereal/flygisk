use crate::companion::CompanionSlot;
use crate::control::{self, Paths, State};
use crate::init_attach::{self, InitBroker};
use crate::modules;
use flygisk_abi::config::{AppPolicy, MODULE_DIR};
use flygisk_abi::ipc::*;
use flygisk_abi::zygisk::{
    PROCESS_GRANTED_ROOT, PROCESS_IS_FIRST_STARTED, PROCESS_IS_MANAGER, PROCESS_ON_DENYLIST,
};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop_handler(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

pub fn private_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata)
            if !metadata.file_type().is_dir() || metadata.uid() != unsafe { libc::geteuid() } =>
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "runtime directory must be owned by daemon uid and must not be a symlink",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir(path)?,
        Err(error) => return Err(error),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

pub fn daemon_lock(data: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(data.join("daemon.lock"))?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "daemon is running or starting",
        ));
    }
    Ok(file)
}

pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&credentials) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut size,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if size as usize != std::mem::size_of_val(&credentials) {
        return Err(io::Error::other("invalid peer credentials"));
    }
    Ok(credentials.uid)
}

fn random_socket_address() -> io::Result<String> {
    let mut random = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let mut address = String::with_capacity(33);
    address.push('\0');
    for byte in random {
        use std::fmt::Write;
        write!(address, "{byte:02x}").unwrap();
    }
    Ok(address)
}

struct BoundSocket {
    listener: UnixListener,
    path: PathBuf,
}
impl BoundSocket {
    fn new(path: PathBuf) -> io::Result<Self> {
        let address = random_socket_address()?;
        let listener = UnixListener::from(bind_unix_listener(address.as_bytes(), true)?);
        let temporary = path.with_file_name(format!(".ctl-{}.tmp", &address[1..]));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&temporary)?;
            file.write_all(&address.as_bytes()[1..])?;
            file.sync_all()?;
            fs::rename(&temporary, &path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result?;
        Ok(Self { listener, path })
    }
}
impl Drop for BoundSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn connect_control(path: &Path) -> io::Result<UnixStream> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid control address owner or permissions",
        ));
    }
    let mut address = Vec::new();
    file.take(34).read_to_end(&mut address)?;
    if address.len() != 32 || !address.iter().all(u8::is_ascii_hexdigit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid control address",
        ));
    }
    address.insert(0, 0);
    let fd = connect_unix(&address)?;
    Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

struct Shared {
    state: Arc<Mutex<State>>,
    companion64: Mutex<CompanionSlot>,
    companion32: Mutex<CompanionSlot>,
    init_broker: Arc<InitBroker>,
    registered_umounts: Mutex<BTreeSet<String>>,
    first_process_started: AtomicBool,
    process_sock_addr: String,
    zygote64_pid: Arc<AtomicU32>,
    zygote32_pid: Arc<AtomicU32>,
}

fn collect_init_module_mount_points() -> Vec<String> {
    let Ok(mounts) = flygisk_ksu::umount::list_module_mounts(1) else {
        return Vec::new();
    };
    let mut unique: BTreeSet<String> = BTreeSet::new();
    for m in mounts {
        unique.insert(m.mount_point);
    }
    let mut targets: Vec<String> = unique.into_iter().collect();
    targets.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    targets
}

fn register_umount_targets(
    targets: Vec<String>,
    registered: &mut BTreeSet<String>,
    mut register: impl FnMut(&Path) -> io::Result<()>,
) -> Vec<String> {
    targets
        .into_iter()
        .filter(|target| {
            if registered.contains(target) {
                false
            } else if register(Path::new(target)).is_ok() {
                registered.insert(target.clone());
                false
            } else {
                true
            }
        })
        .collect()
}

fn sync_ksu_try_umount(shared: &Shared) -> Vec<String> {
    let targets = collect_init_module_mount_points();
    let Ok(mut registered) = lock(&shared.registered_umounts) else {
        return targets;
    };
    let Ok(state) = lock(&shared.state) else {
        return targets
            .into_iter()
            .filter(|target| !registered.contains(target))
            .collect();
    };
    register_umount_targets(targets, &mut registered, |path| {
        state.ksu.add_try_umount(path)
    })
}

fn lock<T>(value: &Mutex<T>) -> io::Result<std::sync::MutexGuard<'_, T>> {
    value
        .lock()
        .map_err(|_| io::Error::other("daemon state lock was poisoned"))
}

fn dispatch_control(shared: &Shared, reader: &mut WireReader<'_>) -> io::Result<Vec<u8>> {
    let count = reader.read_u16()? as usize;
    if count > 32 {
        return Err(io::Error::other("too many control arguments"));
    }
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        args.push(reader.read_str16()?);
    }
    let companion64 = lock(&shared.companion64)?.is_alive()?;
    let companion32 = lock(&shared.companion32)?.is_alive()?;
    let tracer_alive = shared.init_broker.is_tracer_alive();
    let (status, response, reconcile_cfg) = {
        let mut state = lock(&shared.state)?;
        state.companion64 = companion64;
        state.companion32 = companion32;
        state.init_tracer_active = tracer_alive;
        let result = state.command(&args);
        let should_reconcile = result.is_ok()
            && matches!(
                args.first().map(String::as_str),
                Some("reload" | "module-toggle" | "config-set")
            );
        let reconcile_cfg =
            should_reconcile.then(|| (state.paths.log.clone(), state.config.clone()));
        let (status, response) = match result {
            Ok(text) => (STATUS_OK, text),
            Err(error) => (STATUS_ERR, error.to_string()),
        };
        (status, response, reconcile_cfg)
    };
    if let Some((log_path, cfg)) = reconcile_cfg {
        init_attach::reconcile_tracer(&shared.init_broker, &shared.state, &log_path, &cfg)?;
        if let Ok(mut st) = lock(&shared.state) {
            st.init_tracer_active = shared.init_broker.is_tracer_alive();
        }
    }
    let mut response_writer = WireWriter::new(status);
    response_writer.push_str32(&response);
    Ok(response_writer.into_bytes())
}

fn serve_control(stream: &UnixStream, shared: &Shared) -> io::Result<()> {
    if peer_uid(stream)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "root peer required",
        ));
    }
    stream.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    let (payload, raw_fds) = recv_frame(stream.as_raw_fd(), 64 * 1024)?;
    for fd in raw_fds {
        unsafe { libc::close(fd) };
    }
    let mut reader = WireReader::new(&payload);
    if reader.read_u8()? != OP_CTL_COMMAND {
        return Err(io::Error::other(
            "control socket only accepts control commands",
        ));
    }
    send_frame(
        stream.as_raw_fd(),
        &dispatch_control(shared, &mut reader)?,
        &[],
    )
}

fn package_from_process(nice_name: &str, app_data_dir: &str) -> String {
    if !app_data_dir.is_empty() {
        if let Some(pkg) = app_data_dir.trim_end_matches('/').rsplit('/').next() {
            if control::valid_package(pkg) {
                return pkg.to_owned();
            }
        }
    }
    nice_name.split(':').next().unwrap_or(nice_name).to_owned()
}

fn serve_process_session(stream: UnixStream, shared: Arc<Shared>) -> io::Result<()> {
    if peer_uid(&stream)? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "root peer required",
        ));
    }
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;

    // Per-connection module index -> id mapping populated during OP_GET_PROCESS_PLAN.
    let mut session_modules: Vec<String> = Vec::new();

    loop {
        let (payload, raw_fds) = match recv_frame(stream.as_raw_fd(), 64 * 1024) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::WouldBlock
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        for fd in raw_fds {
            unsafe { libc::close(fd) };
        }
        let mut reader = WireReader::new(&payload);
        let op = reader.read_u8()?;

        match op {
            OP_HELLO_ZYGOTE => {
                let abi_bits = reader.read_u8()?;
                let pid = reader.read_i32()?;
                let debug_log = {
                    let mut state = lock(&shared.state)?;
                    if pid > 0 {
                        if abi_bits == 64 {
                            state.zygote64_pid = Some(pid as u32);
                        } else if abi_bits == 32 {
                            state.zygote32_pid = Some(pid as u32);
                        }
                    }
                    let _ = control::append_log(
                        &state.paths.log,
                        &format!("zygote{abi_bits} connected pid={pid}"),
                    );
                    state.config.debug_log
                };
                let mut reply = WireWriter::new(STATUS_OK);
                reply.push_u8(if debug_log { 1 } else { 0 });
                reply.push_str16(&shared.process_sock_addr);
                send_frame(stream.as_raw_fd(), &reply.into_bytes(), &[])?;
                return Ok(());
            }
            OP_GET_PROCESS_PLAN => {
                let abi_bits = reader.read_u8()? as u32;
                let uid = reader.read_u32()?;
                let _pid = reader.read_i32()?;
                let is_system_server = reader.read_u8()? != 0;
                let nice_name = reader.read_str16()?;
                let app_data_dir = reader.read_str16()?;

                let pkg = package_from_process(&nice_name, &app_data_dir);
                let (flags, mut policy_bits, mod_list, want_umount) = {
                    let mut state = lock(&shared.state)?;
                    state.root.refresh();
                    let (granted_root, ksu_umount) =
                        state.root.query_uid_flags(&state.ksu, uid, &nice_name);
                    let is_manager = !is_system_server
                        && state
                            .root
                            .manager_uid(&state.ksu)
                            .is_some_and(|manager| manager % 100000 == uid % 100000);
                    let app_policy = state.config.app_policy(&pkg);

                    let mut flags = state.root.kind.flag();
                    if !is_system_server
                        && shared
                            .first_process_started
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                            .is_ok()
                    {
                        flags |= PROCESS_IS_FIRST_STARTED;
                    }
                    let on_denylist = if is_manager {
                        flags |= PROCESS_IS_MANAGER;
                        matches!(app_policy, AppPolicy::Umount | AppPolicy::StealthSkip)
                    } else {
                        if granted_root {
                            flags |= PROCESS_GRANTED_ROOT;
                        }
                        match app_policy {
                            AppPolicy::Allow => false,
                            AppPolicy::Umount | AppPolicy::StealthSkip => true,
                            AppPolicy::Auto => {
                                ksu_umount && !granted_root && !is_system_server && uid >= 10000
                            }
                        }
                    };
                    if on_denylist {
                        flags |= PROCESS_ON_DENYLIST;
                    }

                    let mut pbits = 0u32;
                    if !is_system_server && app_policy == AppPolicy::StealthSkip {
                        pbits |= POLICY_SKIP_INJECTION;
                    }
                    let want_umount =
                        !is_system_server && state.config.strict_umount && on_denylist;
                    if state.config.self_unload {
                        pbits |= POLICY_SELF_UNLOAD;
                    }
                    if state.config.restore_plt {
                        pbits |= POLICY_RESTORE_PLT;
                    }
                    if state.config.restore_jni {
                        pbits |= POLICY_RESTORE_JNI;
                    }
                    if state.config.debug_log {
                        pbits |= POLICY_DEBUG_LOG;
                    }

                    let scanned =
                        modules::scan(&state.paths.modules, &state.config).unwrap_or_default();
                    let active: Vec<modules::Module> = scanned
                        .into_iter()
                        .filter(|m| {
                            m.enabled
                                && m.selected
                                && ((abi_bits == 64 && m.has64) || (abi_bits == 32 && m.has32))
                        })
                        .collect();
                    (flags, pbits, active, want_umount)
                };

                let fallback_umount_targets = if want_umount {
                    sync_ksu_try_umount(&shared)
                } else {
                    Vec::new()
                };
                if !fallback_umount_targets.is_empty() {
                    policy_bits |= POLICY_UMOUNT;
                }

                session_modules.clear();
                let mut open_files: Vec<File> = Vec::new();
                let mut wire_specs: Vec<(u16, String)> = Vec::new();

                if (policy_bits & POLICY_SKIP_INJECTION) == 0 {
                    for m in mod_list {
                        let Ok(lib_path) = modules::module_library(&m.id, abi_bits) else {
                            continue;
                        };
                        let _ = modules::label_library(&lib_path);
                        let Ok(file) = OpenOptions::new()
                            .read(true)
                            .custom_flags(libc::O_CLOEXEC)
                            .open(&lib_path)
                        else {
                            continue;
                        };
                        let idx = session_modules.len() as u16;
                        session_modules.push(m.id.clone());
                        wire_specs.push((idx, m.id));
                        open_files.push(file);
                    }
                }

                let mut w = WireWriter::new(STATUS_OK);
                w.push_u32(flags);
                w.push_u32(policy_bits);
                w.push_u16(wire_specs.len() as u16);
                for (idx, id) in &wire_specs {
                    w.push_u16(*idx);
                    w.push_str16(id);
                }
                w.push_u16(fallback_umount_targets.len().min(u16::MAX as usize) as u16);
                for path in fallback_umount_targets.iter().take(u16::MAX as usize) {
                    w.push_str16(path);
                }
                let raw_fds: Vec<i32> = open_files.iter().map(AsRawFd::as_raw_fd).collect();
                let first_batch = raw_fds.len().min(MAX_FDS_PER_MSG);
                send_frame(stream.as_raw_fd(), &w.into_bytes(), &raw_fds[..first_batch])?;
                let mut offset = first_batch;
                while offset < raw_fds.len() {
                    let end = (offset + MAX_FDS_PER_MSG).min(raw_fds.len());
                    send_frame(stream.as_raw_fd(), &[STATUS_OK], &raw_fds[offset..end])?;
                    offset = end;
                }
                drop(open_files);
            }
            OP_GET_MODULE_DIR => {
                let idx = reader.read_u16()? as usize;
                let Some(id) = session_modules.get(idx) else {
                    send_frame(stream.as_raw_fd(), &[STATUS_ERR], &[])?;
                    continue;
                };
                match modules::module_directory(id).and_then(|dir| {
                    OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                        .open(&dir)
                }) {
                    Ok(dir_file) => {
                        send_frame(stream.as_raw_fd(), &[STATUS_OK], &[dir_file.as_raw_fd()])?;
                    }
                    Err(_) => {
                        send_frame(stream.as_raw_fd(), &[STATUS_ERR], &[])?;
                    }
                }
            }
            OP_CONNECT_COMPANION => {
                let abi = reader.read_u8()? as u32;
                let idx = reader.read_u16()? as usize;
                let Some(id) = session_modules.get(idx) else {
                    send_frame(stream.as_raw_fd(), &[STATUS_ERR], &[])?;
                    continue;
                };
                let res = {
                    let mut companion = lock(match abi {
                        64 => &shared.companion64,
                        32 => &shared.companion32,
                        _ => {
                            send_frame(stream.as_raw_fd(), &[STATUS_ERR], &[])?;
                            continue;
                        }
                    })?;
                    companion.connect_or_respawn(id)
                };
                match res {
                    Ok((client, respawned)) => {
                        if respawned {
                            if let Ok(state) = lock(&shared.state) {
                                let _ = control::append_log(
                                    &state.paths.log,
                                    &format!("companion{abi} respawned"),
                                );
                            }
                        }
                        send_frame(stream.as_raw_fd(), &[STATUS_OK], &[client.as_raw_fd()])?;
                    }
                    Err(_) => {
                        send_frame(stream.as_raw_fd(), &[STATUS_ERR], &[])?;
                    }
                }
            }
            OP_REPORT_EVENT => {
                let kind = reader.read_u8()?;
                let uid = reader.read_u32()?;
                let pid = reader.read_i32()?;
                let loaded_modules = reader.read_u16()?;
                let unloaded_self = reader.read_u8()? != 0;
                let umounted = reader.read_u8()? != 0;
                let nice_name = reader.read_str16()?;

                let mut state = lock(&shared.state)?;
                match kind {
                    EVENT_APP_DONE => {
                        state.apps_specialized = state.apps_specialized.saturating_add(1);
                        if unloaded_self {
                            state.apps_self_unloaded = state.apps_self_unloaded.saturating_add(1);
                        }
                        if umounted {
                            state.apps_umounted = state.apps_umounted.saturating_add(1);
                        }
                    }
                    EVENT_SERVER_DONE => {
                        state.server_specialized = state.server_specialized.saturating_add(1);
                    }
                    EVENT_ZYGOTE_HOOKED => {
                        if nice_name == "zygote64" {
                            state.zygote64_injected = true;
                            if pid > 0 {
                                state.zygote64_pid = Some(pid as u32);
                            }
                        } else if nice_name == "zygote" {
                            state.zygote32_injected = true;
                            if pid > 0 {
                                state.zygote32_pid = Some(pid as u32);
                            }
                        }
                        let _ = control::append_log(
                            &state.paths.log,
                            &format!("zygote JNI hooks active: {nice_name} pid={pid}"),
                        );
                    }
                    _ => {}
                }
                if state.config.debug_log || kind == EVENT_SERVER_DONE {
                    let _ = control::append_log(
                        &state.paths.log,
                        &format!(
                            "event={kind} pid={pid} uid={uid} name={nice_name} mods={loaded_modules} unload={unloaded_self} umount={umounted}"
                        ),
                    );
                }
                return Ok(());
            }
            _ => {
                send_frame(stream.as_raw_fd(), &[STATUS_ERR], &[])?;
                return Ok(());
            }
        }
    }
}

fn monitor_zygotes(shared: Arc<Shared>, stop: Arc<AtomicBool>, log_path: &Path) -> io::Result<()> {
    use std::time::{Duration, Instant};
    let mut waiting_since = Instant::now();
    let mut restart_window = Instant::now();
    let mut restarts = 0;
    let mut last_seen = [0; 2];
    while !stop.load(Ordering::Acquire) {
        let mut notify_tracer = false;
        for (index, (bits, slot)) in [(64, &shared.zygote64_pid), (32, &shared.zygote32_pid)]
            .into_iter()
            .enumerate()
        {
            let pid = slot.load(Ordering::Acquire);
            if last_seen[index] != 0 && last_seen[index] != pid {
                flygisk_ptracer::check_restart_budget(
                    &mut restart_window,
                    &mut restarts,
                    Instant::now(),
                )?;
                waiting_since = Instant::now();
            }
            last_seen[index] = pid;
            if pid != 0 && !Path::new(&format!("/proc/{pid}")).exists() {
                if slot
                    .compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
                {
                    continue;
                }
                flygisk_ptracer::check_restart_budget(
                    &mut restart_window,
                    &mut restarts,
                    Instant::now(),
                )?;
                last_seen[index] = 0;
                waiting_since = Instant::now();
                notify_tracer = true;
                let mut state = lock(&shared.state)?;
                if bits == 64 && state.zygote64_pid == Some(pid) {
                    state.zygote64_pid = None;
                    state.zygote64_injected = false;
                } else if bits == 32 && state.zygote32_pid == Some(pid) {
                    state.zygote32_pid = None;
                    state.zygote32_injected = false;
                }
                control::append_log(log_path, &format!("zygote{bits} exited pid={pid}"))?;
            }
        }
        if shared.init_broker.missing_zygotes() == 0 {
            waiting_since = Instant::now();
        } else if waiting_since.elapsed() >= Duration::from_secs(90) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Zygote did not initialize within 90 seconds",
            ));
        }
        let config = {
            let state = lock(&shared.state)?;
            if shared.init_broker.missing_zygotes() != 0
                || (state.config.init_attach && state.init_targets_configured != 0)
            {
                Some(state.config.clone())
            } else {
                None
            }
        };
        let tracer_alive = shared.init_broker.is_tracer_alive();
        if let Some(config) = config {
            if notify_tracer || !tracer_alive {
                init_attach::reconcile_tracer(
                    &shared.init_broker,
                    &shared.state,
                    log_path,
                    &config,
                )?;
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

pub fn run() -> io::Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "daemon requires root",
        ));
    }
    let paths = Paths::default();
    private_dir(&paths.data)?;
    let _lock = daemon_lock(&paths.data)?;
    for stale in [
        paths.ctl.clone(),
        paths.data.join("ctl.sock"),
        paths.data.join("ctl.addr.tmp"),
    ] {
        match fs::remove_file(stale) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    let process_sock_addr = random_socket_address()?;
    let native_sock_addr = random_socket_address()?;
    let process_socket = bind_unix_listener(process_sock_addr.as_bytes(), true)?;
    let native_init_socket = bind_unix_listener(native_sock_addr.as_bytes(), true)?;
    let property = std::process::Command::new("/system/bin/getprop")
        .arg("ro.zygote")
        .output()?;
    if !property.status.success() {
        return Err(io::Error::other("cannot read ro.zygote"));
    }
    let (expect_64bit, expect_32bit) =
        flygisk_ptracer::expected_zygotes(&String::from_utf8_lossy(&property.stdout))
            .ok_or_else(|| io::Error::other("unsupported ro.zygote configuration"))?;
    let expected_zygotes = u8::from(expect_32bit) | (u8::from(expect_64bit) << 1);
    let mut state = State::load(paths.clone(), true)?;
    let scanned_modules = modules::scan(&paths.modules, &state.config).unwrap_or_default();
    let _ = modules::label_libraries(&scanned_modules);
    for file in [
        "lib64/libflygisk.so",
        "lib/libflygisk.so",
        "lib64/libflygisk_native.so",
        "lib64/libshadowhook.so",
        "lib64/libshadowhook_nothing.so",
        "lib/libflygisk_native.so",
        "lib/libshadowhook.so",
        "lib/libshadowhook_nothing.so",
    ] {
        let path = Path::new(MODULE_DIR).join(file);
        if path.is_file() {
            let _ = modules::label_library(&path);
        }
    }
    let exe = std::env::current_exe()?;
    let exe64 = (usize::BITS == 64).then_some(exe.clone());
    let cp32 = Path::new(MODULE_DIR).join("bin/flygisk-cp32");
    let exe32 = if usize::BITS == 32 {
        Some(exe)
    } else if cp32.is_file() {
        Some(cp32)
    } else {
        None
    };
    let mut companion64 = CompanionSlot::new(exe64, 64);
    let mut companion32 = CompanionSlot::new(exe32, 32);
    state.companion64 = companion64.is_alive().unwrap_or(false);
    state.companion32 = companion32.is_alive().unwrap_or(false);
    let initial_config = state.config.clone();
    control::append_log(
        &paths.log,
        &format!(
            "flygiskd started pid={} cp64={} cp32={}",
            std::process::id(),
            state.companion64,
            state.companion32
        ),
    )?;
    let zygote64_pid = Arc::new(AtomicU32::new(0));
    let zygote32_pid = Arc::new(AtomicU32::new(0));
    let init_broker = Arc::new(InitBroker::new(
        native_sock_addr,
        process_sock_addr.clone(),
        Arc::clone(&zygote64_pid),
        Arc::clone(&zygote32_pid),
        expected_zygotes,
    ));
    struct TracerGuard(Arc<InitBroker>);
    impl Drop for TracerGuard {
        fn drop(&mut self) {
            self.0.stop_tracer();
        }
    }
    let _tracer_guard = TracerGuard(Arc::clone(&init_broker));
    let shared = Arc::new(Shared {
        state: Arc::new(Mutex::new(state)),
        companion64: Mutex::new(companion64),
        companion32: Mutex::new(companion32),
        init_broker: Arc::clone(&init_broker),
        registered_umounts: Mutex::new(BTreeSet::new()),
        first_process_started: AtomicBool::new(false),
        process_sock_addr: process_sock_addr.clone(),
        zygote64_pid: Arc::clone(&zygote64_pid),
        zygote32_pid: Arc::clone(&zygote32_pid),
    });
    let _ = sync_ksu_try_umount(&shared);

    STOP.store(false, Ordering::Relaxed);
    let mut old_int: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut old_term: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = stop_handler as *const () as usize;
    unsafe {
        libc::sigemptyset(&mut action.sa_mask);
    }
    if unsafe { libc::sigaction(libc::SIGINT, &action, &mut old_int) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::sigaction(libc::SIGTERM, &action, &mut old_term) } < 0 {
        let error = io::Error::last_os_error();
        unsafe {
            libc::sigaction(libc::SIGINT, &old_int, std::ptr::null_mut());
        }
        return Err(error);
    }
    struct Signals(libc::sigaction, libc::sigaction);
    impl Drop for Signals {
        fn drop(&mut self) {
            unsafe {
                libc::sigaction(libc::SIGINT, &self.0, std::ptr::null_mut());
                libc::sigaction(libc::SIGTERM, &self.1, std::ptr::null_mut());
            }
        }
    }
    let _signals = Signals(old_int, old_term);

    init_attach::reconcile_tracer(
        &shared.init_broker,
        &shared.state,
        &paths.log,
        &initial_config,
    )?;
    // Publish control only after init-tracer has confirmed its PID 1 attachment.
    let control_socket = BoundSocket::new(paths.ctl.clone())?;

    let pid_path = paths.data.join("flygiskd.pid");
    let mut pid_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&pid_path)?;
    std::io::Write::write_all(
        &mut pid_file,
        format!("{}\n", std::process::id()).as_bytes(),
    )?;
    struct PidFile(PathBuf);
    impl Drop for PidFile {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _pid_file = PidFile(pid_path);

    let monitor_stop = Arc::new(AtomicBool::new(false));
    let monitor_stop_thread = Arc::clone(&monitor_stop);
    let monitor_shared = Arc::clone(&shared);
    let log_path_for_monitor = paths.log.clone();
    let monitor_handle = std::thread::Builder::new()
        .name("flygisk-monitor".into())
        .spawn(move || {
            if let Err(error) =
                monitor_zygotes(monitor_shared, monitor_stop_thread, &log_path_for_monitor)
            {
                let _ =
                    control::append_log(&log_path_for_monitor, &format!("monitor exited: {error}"));
                let _ = crate::boot::command(&[
                    "fail".into(),
                    format!("Zygote monitor failed: {error}"),
                ]);
                STOP.store(true, Ordering::Relaxed);
            }
        })?;

    let mut polls = [
        libc::pollfd {
            fd: control_socket.listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: process_socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: native_init_socket.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    while !STOP.load(Ordering::Relaxed) {
        let ready = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, 250) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if polls[0].revents & libc::POLLIN != 0 {
            match control_socket.listener.accept() {
                Ok((stream, _)) => {
                    if let Err(error) = serve_control(&stream, &shared) {
                        let mut response = WireWriter::new(STATUS_ERR);
                        response.push_str32(&error.to_string());
                        let _ = send_frame(stream.as_raw_fd(), &response.into_bytes(), &[]);
                        let _ = control::append_log(&paths.log, &format!("ctl failed: {error}"));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    let _ = control::append_log(&paths.log, &format!("ctl accept error: {error}"));
                }
            }
        }
        for (idx, sock_fd) in [(1usize, process_socket.as_raw_fd())] {
            if polls[idx].revents & libc::POLLIN != 0 {
                match accept_unix(sock_fd) {
                    Ok(client_fd) => {
                        let stream = UnixStream::from(client_fd);
                        let s = Arc::clone(&shared);
                        let log_p = paths.log.clone();
                        let _ = std::thread::Builder::new()
                            .name("flygisk-ipc".into())
                            .spawn(move || {
                                if let Err(err) = serve_process_session(stream, s) {
                                    let _ =
                                        control::append_log(&log_p, &format!("ipc failed: {err}"));
                                }
                            });
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => {
                        let _ =
                            control::append_log(&paths.log, &format!("ipc accept error: {error}"));
                    }
                }
            }
        }
        if polls[2].revents & libc::POLLIN != 0 {
            match accept_unix(native_init_socket.as_raw_fd()) {
                Ok(client_fd) => {
                    let stream = UnixStream::from(client_fd);
                    let broker = Arc::clone(&shared.init_broker);
                    let log_p = paths.log.clone();
                    let _ = std::thread::Builder::new()
                        .name("flygisk-native-init".into())
                        .spawn(move || {
                            if let Err(err) = init_attach::serve_native_init_session(
                                stream,
                                broker,
                                log_p.clone(),
                            ) {
                                let _ = control::append_log(
                                    &log_p,
                                    &format!("native-init session failed: {err}"),
                                );
                            }
                        });
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    let _ = control::append_log(
                        &paths.log,
                        &format!("native-init accept error: {error}"),
                    );
                }
            }
        }
    }

    monitor_stop.store(true, Ordering::SeqCst);
    let _ = monitor_handle.join();
    shared.init_broker.stop_tracer();
    control::append_log(&paths.log, "daemon stopped")
}

pub fn ctl(args: &[String]) -> io::Result<String> {
    let paths = Paths::default();
    match connect_control(&paths.ctl) {
        Ok(stream) => {
            if peer_uid(&stream)? != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "control peer is not root",
                ));
            }
            stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
            stream.set_write_timeout(Some(std::time::Duration::from_secs(5)))?;
            if args.len() > 32 || args.iter().any(|arg| arg.len() > u16::MAX as usize) {
                return Err(io::Error::other("control request is too large"));
            }
            let mut writer = WireWriter::new(OP_CTL_COMMAND);
            writer.push_u16(args.len() as u16);
            for arg in args {
                writer.push_str16(arg);
            }
            send_frame(stream.as_raw_fd(), &writer.into_bytes(), &[])?;
            let (response, raw_fds) = recv_frame(stream.as_raw_fd(), 1024 * 1024)?;
            let fds: Vec<_> = raw_fds
                .into_iter()
                .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
                .collect();
            if !fds.is_empty() {
                return Err(io::Error::other("unexpected control descriptors"));
            }
            let mut reader = WireReader::new(&response);
            if reader.read_u8()? != STATUS_OK {
                return Err(io::Error::other(reader.read_str32()?));
            }
            reader.read_str32()
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            if unsafe { libc::geteuid() } != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "offline control requires root",
                ));
            }
            private_dir(&paths.data)?;
            let _guard = daemon_lock(&paths.data)?;
            State::load(paths, false)?.command(args)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_failed_ksu_registrations_need_fallback_and_are_retried() {
        let mut registered = BTreeSet::from(["/known".into()]);
        let targets = vec!["/known".into(), "/accepted".into(), "/failed".into()];
        let mut called = Vec::new();
        let fallback = register_umount_targets(targets.clone(), &mut registered, |path| {
            called.push(path.to_path_buf());
            if path == Path::new("/failed") {
                Err(io::Error::other("registration failed"))
            } else {
                Ok(())
            }
        });
        assert_eq!(fallback, ["/failed"]);
        assert_eq!(called, [Path::new("/accepted"), Path::new("/failed")]);
        called.clear();
        assert!(register_umount_targets(targets, &mut registered, |path| {
            called.push(path.to_path_buf());
            Ok(())
        })
        .is_empty());
        assert_eq!(called, [Path::new("/failed")]);
    }

    #[test]
    fn control_address_is_private_atomic_and_removed_with_the_listener() {
        let address = random_socket_address().unwrap();
        assert_eq!(address.len(), 33);
        assert_eq!(address.as_bytes()[0], 0);
        assert!(address.as_bytes()[1..].iter().all(u8::is_ascii_hexdigit));
        let directory = std::env::temp_dir().join(format!("flygisk-ctl-{}", &address[1..]));
        fs::create_dir(&directory).unwrap();
        private_dir(&directory).unwrap();
        assert_eq!(fs::metadata(&directory).unwrap().mode() & 0o777, 0o700);
        let path = directory.join("ctl.addr");
        {
            let socket = BoundSocket::new(path.clone()).unwrap();
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            let mut stored = fs::read(&path).unwrap();
            assert_eq!(stored.len(), 32);
            assert!(stored.iter().all(u8::is_ascii_hexdigit));
            stored.insert(0, 0);
            let client = unsafe { UnixStream::from_raw_fd(connect_unix(&stored).unwrap()) };
            let (server, _) = socket.listener.accept().unwrap();
            assert_eq!(peer_uid(&client).unwrap(), unsafe { libc::geteuid() });
            drop(server);
            assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        }
        assert!(!path.exists());
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn peer_credentials_come_from_kernel() {
        let (one, _two) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&one).unwrap(), unsafe { libc::geteuid() });
    }
}
