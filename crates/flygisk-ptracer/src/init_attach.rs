use crate::abi_layout::{
    encode_prepare_request, encode_result_report, TRACER_OP_ATTACHED, TRACER_OP_ZYGOTE_PREPARE,
    TRACER_OP_ZYGOTE_STATE,
};
use crate::regs::{
    get_regs, ptrace_cont, ptrace_detach, ptrace_geteventmsg, ptrace_interrupt, ptrace_listen,
    ptrace_seize, ptrace_setoptions, PTRACE_EVENT_CLONE, PTRACE_EVENT_EXEC, PTRACE_EVENT_FORK,
    PTRACE_EVENT_STOP, PTRACE_EVENT_VFORK, PTRACE_O_TRACECLONE, PTRACE_O_TRACEEXEC,
    PTRACE_O_TRACEFORK, PTRACE_O_TRACEVFORK,
};
use crate::session::{AttachSession, SavedBreakpoint, StepOutcome};
use crate::{auxv_entry, zygote_abi, Abi};
use flygisk_abi::config::FlygiskConfig;
use flygisk_abi::ipc::{recv_frame, send_frame};
use flygisk_abi::{EntryArgs, ENTRY_ARGS_SIZE};
use flygisk_native_common::{
    cloexec, collect_init_rules, elf_identity, InitManifestIndex, NATIVE_INIT_TOKEN_LEN,
};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static STOP: AtomicBool = AtomicBool::new(false);
static RELOAD: AtomicBool = AtomicBool::new(false);
static ALARM: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

extern "C" fn on_reload(_: libc::c_int) {
    RELOAD.store(true, Ordering::SeqCst);
}

extern "C" fn on_alarm(_: libc::c_int) {
    ALARM.store(true, Ordering::SeqCst);
}

enum TraceeState {
    PendingExec {
        started: Instant,
        initial_stop: bool,
    },
    WaitEntry {
        abi: Abi,
        exe: PathBuf,
        entry: u64,
        breakpoint: SavedBreakpoint,
        sock_addr: Vec<u8>,
        token: [u8; NATIVE_INIT_TOKEN_LEN],
        entry_args: Option<EntryArgs>,
        started: Instant,
    },
    Attaching(Box<AttachSession>),
    Killing {
        started: Instant,
    },
}

impl TraceeState {
    fn started(&self) -> Instant {
        match self {
            Self::PendingExec { started, .. } | Self::Killing { started } => *started,
            Self::WaitEntry { started, .. } => *started,
            Self::Attaching(s) => s.started,
        }
    }

    fn is_attaching_or_waiting(&self) -> bool {
        matches!(self, Self::WaitEntry { .. } | Self::Attaching(_))
    }

    fn timeout(&self) -> Duration {
        match self {
            Self::WaitEntry { .. } | Self::Attaching(_) => Duration::from_secs(15),
            Self::PendingExec { .. } => Duration::from_secs(30),
            Self::Killing { .. } => Duration::from_secs(2),
        }
    }

    fn entry_location(&self) -> Option<(Abi, u64)> {
        match self {
            Self::WaitEntry { abi, entry, .. } => Some((*abi, *entry)),
            Self::Attaching(session) if !session.is_cleaning_page() => {
                Some((session.abi, session.entry))
            }
            _ => None,
        }
    }

    fn clean_page_abi(&self) -> Option<Abi> {
        match self {
            Self::Attaching(session) if session.is_cleaning_page() => Some(session.abi),
            _ => None,
        }
    }
}

fn next_alarm(tracked: &BTreeMap<libc::pid_t, TraceeState>, now: Instant) -> u32 {
    tracked
        .values()
        .map(|state| {
            (state.started() + state.timeout())
                .saturating_duration_since(now)
                .as_secs()
                .clamp(1, 5) as u32
        })
        .min()
        .unwrap_or(0)
}

fn is_group_stop(signal: i32) -> bool {
    matches!(
        signal,
        libc::SIGSTOP | libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU
    )
}

fn entry_breakpoint(signal: i32, event: i32, code: i32, entry: u64, pc: u64) -> bool {
    signal == libc::SIGTRAP
        && event == 0
        && matches!(code, libc::TRAP_BRKPT | libc::SI_KERNEL)
        && pc == (entry & !1)
}

fn clean_page_stop(signal: i32, event: i32, pc: u64) -> bool {
    signal == libc::SIGSEGV && event == 0 && pc == 0
}

fn cleanup_signal(pid: libc::pid_t, signal: i32, event: i32, state: Option<&TraceeState>) -> i32 {
    if event == PTRACE_EVENT_STOP || (signal == libc::SIGTRAP && event != 0) {
        return 0;
    }
    if signal == libc::SIGSEGV && event == 0 {
        if let Some(abi) = state.and_then(TraceeState::clean_page_abi) {
            if get_regs(pid, abi)
                .ok()
                .is_some_and(|regs| clean_page_stop(signal, event, regs.pc()))
            {
                return 0;
            }
        }
    }
    if signal == libc::SIGTRAP && event == 0 {
        if let Some((abi, entry)) = state.and_then(TraceeState::entry_location) {
            let mut info: libc::siginfo_t = unsafe { core::mem::zeroed() };
            if unsafe {
                libc::ptrace(
                    libc::PTRACE_GETSIGINFO,
                    pid,
                    core::ptr::null_mut::<libc::c_void>(),
                    &mut info as *mut libc::siginfo_t,
                )
            } == 0
            {
                if get_regs(pid, abi).ok().is_some_and(|regs| {
                    entry_breakpoint(signal, event, info.si_code, entry, regs.pc())
                }) {
                    return 0;
                }
            }
        }
    }
    signal
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StopStatus {
    Stopped(i32, i32),
    Exited,
    TimedOut,
}

fn install_signal(sig: libc::c_int, handler: extern "C" fn(libc::c_int)) -> io::Result<()> {
    let mut act: libc::sigaction = unsafe { core::mem::zeroed() };
    act.sa_sigaction = handler as *const () as usize;
    // Deliberately omit SA_RESTART so waitpid wakes immediately on SIGTERM/SIGHUP/SIGALRM.
    act.sa_flags = 0;
    unsafe {
        libc::sigemptyset(&mut act.sa_mask);
    }
    if unsafe { libc::sigaction(sig, &act, core::ptr::null_mut()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn is_parent_thread(parent_pid: libc::pid_t, tid: libc::pid_t) -> bool {
    Path::new(&format!("/proc/{parent_pid}/task/{tid}")).exists()
}

fn detect_abi(exe: &Path) -> io::Result<Abi> {
    match elf_identity(exe, true)? {
        (2, 183) => Ok(Abi::Arm64),
        (1, 40) => Ok(Abi::Arm32),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported ELF architecture",
        )),
    }
}

fn set_socket_timeouts(fd: RawFd, rcv_ms: i64, snd_ms: i64) {
    let rcv = libc::timeval {
        tv_sec: (rcv_ms / 1000) as _,
        tv_usec: ((rcv_ms % 1000) * 1000) as _,
    };
    let snd = libc::timeval {
        tv_sec: (snd_ms / 1000) as _,
        tv_usec: ((snd_ms % 1000) * 1000) as _,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&rcv as *const libc::timeval).cast(),
            core::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            (&snd as *const libc::timeval).cast(),
            core::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
}

fn poll_ready(fd: RawFd, events: libc::c_short, timeout_ms: i32) -> io::Result<bool> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
    loop {
        if STOP.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "tracer stopping",
            ));
        }
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(i32::MAX as u128) as i32;
        if rem == 0 {
            return Ok(false);
        }
        let mut pfd = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, rem) };
        if rc > 0 {
            return Ok((pfd.revents & (events | libc::POLLERR | libc::POLLHUP)) != 0);
        }
        if rc == 0 {
            return Ok(false);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    }
}

fn request_prepare(
    control_fd: RawFd,
    abi: Abi,
    pid: libc::pid_t,
    exe: &Path,
    zygote: bool,
) -> io::Result<Option<(Vec<u8>, [u8; NATIVE_INIT_TOKEN_LEN], Option<EntryArgs>)>> {
    let mut payload = encode_prepare_request(abi, pid, exe)?;
    if zygote {
        payload[0] = TRACER_OP_ZYGOTE_PREPARE;
    }
    let send_ok = poll_ready(control_fd, libc::POLLOUT, 250)
        .ok()
        .is_some_and(|ready| ready && send_frame(control_fd, &payload, &[]).is_ok());
    if !send_ok {
        // Any timeout or partial frame breaks stream framing; exit tracer cleanly.
        STOP.store(true, Ordering::SeqCst);
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "daemon control write timed out or failed",
        ));
    }
    let reply = match poll_ready(control_fd, libc::POLLIN, 1000) {
        Ok(true) => recv_frame(control_fd, 4096),
        Ok(false) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "daemon prepare reply timed out",
        )),
        Err(e) => Err(e),
    };
    let (reply, fds) = match reply {
        Ok(v) => v,
        Err(error) => {
            STOP.store(true, Ordering::SeqCst);
            return Err(error);
        }
    };
    for fd in fds {
        unsafe {
            libc::close(fd);
        }
    }
    decode_prepare_reply(&reply, abi, zygote)
}

fn decode_prepare_reply(
    reply: &[u8],
    abi: Abi,
    zygote: bool,
) -> io::Result<Option<(Vec<u8>, [u8; NATIVE_INIT_TOKEN_LEN], Option<EntryArgs>)>> {
    if reply.first() != Some(&0) || reply.len() < 3 + NATIVE_INIT_TOKEN_LEN {
        return Ok(None);
    }
    let addr_len = u16::from_le_bytes([reply[1], reply[2]]) as usize;
    let tok_start = 3 + addr_len;
    let args_start = tok_start + NATIVE_INIT_TOKEN_LEN;
    if reply.len() != args_start + if zygote { ENTRY_ARGS_SIZE } else { 0 } {
        return Ok(None);
    }
    let sock_addr = reply[3..tok_start].to_vec();
    let mut token = [0u8; NATIVE_INIT_TOKEN_LEN];
    token.copy_from_slice(&reply[tok_start..tok_start + NATIVE_INIT_TOKEN_LEN]);
    let entry_args = if zygote {
        let args = EntryArgs::decode(&reply[args_start..])?;
        if args.abi_bits != abi.bits() {
            return Err(io::Error::other("zygote entry argument ABI mismatch"));
        }
        Some(args)
    } else {
        None
    };
    Ok(Some((sock_addr, token, entry_args)))
}

fn send_result(control_fd: RawFd, ok: bool, pid: libc::pid_t, message: &str) {
    let payload = encode_result_report(ok, pid, message);
    let sent = poll_ready(control_fd, libc::POLLOUT, 250)
        .ok()
        .is_some_and(|ready| ready && send_frame(control_fd, &payload, &[]).is_ok());
    if !sent {
        STOP.store(true, Ordering::SeqCst);
    }
}

fn wait_for_stop(pid: libc::pid_t, timeout: Duration) -> StopStatus {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
        if rc == pid {
            if libc::WIFSTOPPED(status) {
                let sig = libc::WSTOPSIG(status);
                let event = status >> 16;
                return StopStatus::Stopped(sig, event);
            }
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                return StopStatus::Exited;
            }
        } else if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ECHILD) {
                return StopStatus::Exited;
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    StopStatus::TimedOut
}

fn kill_tracee(pid: libc::pid_t) {
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    // If the tracee is currently stopped, resume it so SIGKILL is delivered immediately.
    let _ = ptrace_cont(pid, libc::SIGKILL);
}

fn wait_for_exit(pid: libc::pid_t, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut status: libc::c_int = 0;
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::__WALL | libc::WNOHANG) };
        if rc == pid {
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                return true;
            }
            if libc::WIFSTOPPED(status) {
                let _ = ptrace_cont(pid, libc::SIGKILL);
            }
        } else if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

/// Attempts to detach `pid` safely when it is already confirmed stopped with signal `sig`.
/// Returns `true` if detached cleanly or already exited, `false` if `SIGKILL` was issued
/// and the caller must track `pid` until exit is confirmed.
fn detach_stopped_child(pid: libc::pid_t, sig: i32, event: i32, state: &TraceeState) -> bool {
    let sig = cleanup_signal(pid, sig, event, Some(state));
    match state {
        TraceeState::PendingExec { .. } => {
            if ptrace_detach(pid, sig).is_ok() {
                return true;
            }
            if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                return true;
            }
            kill_tracee(pid);
            false
        }
        TraceeState::WaitEntry { breakpoint, .. } => {
            if breakpoint.restore(pid).is_ok() && ptrace_detach(pid, sig).is_ok() {
                return true;
            }
            kill_tracee(pid);
            false
        }
        TraceeState::Attaching(session) => {
            let at_clean_boundary = get_regs(pid, session.abi).ok().is_some_and(|r| {
                r.pc()
                    == if session.is_cleaning_page() {
                        0
                    } else {
                        session.entry & !1
                    }
            });
            if at_clean_boundary
                && !session.has_owned_fds()
                && session.restore_and_finish(pid).is_ok()
                && ptrace_detach(pid, sig).is_ok()
            {
                return true;
            }
            let _ = session.restore_breakpoint_only(pid);
            kill_tracee(pid);
            false
        }
        TraceeState::Killing { .. } => {
            kill_tracee(pid);
            false
        }
    }
}

/// Releases a timed-out child during normal operation. Returns `true` if completely released/exited,
/// or `false` if `SIGKILL` is in flight and `pid` must stay tracked as `TraceeState::Killing`.
fn release_timed_out_child(pid: libc::pid_t, state: &TraceeState) -> bool {
    if matches!(state, TraceeState::Killing { .. }) {
        kill_tracee(pid);
        return wait_for_exit(pid, Duration::from_millis(100));
    }
    let _ = ptrace_interrupt(pid);
    match wait_for_stop(pid, Duration::from_millis(250)) {
        StopStatus::Exited => true,
        StopStatus::Stopped(sig, event) => {
            if detach_stopped_child(pid, sig, event, state) {
                true
            } else {
                wait_for_exit(pid, Duration::from_millis(250))
            }
        }
        StopStatus::TimedOut => {
            kill_tracee(pid);
            wait_for_exit(pid, Duration::from_millis(250))
        }
    }
}

/// Parallel-interrupt shutdown: interrupts all tracked children and `parent_pid` up front,
/// then drains every tracee to confirmed clean detach or confirmed exit before detaching `parent_pid`.
fn shutdown_all(parent_pid: libc::pid_t, mut tracked: BTreeMap<libc::pid_t, TraceeState>) {
    for &pid in tracked.keys() {
        let _ = ptrace_interrupt(pid);
    }
    let _ = ptrace_interrupt(parent_pid);

    let mut parent_stopped_sig: Option<i32> = None;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(6);
    let mut last_kill_sweep = started;

    while (!tracked.is_empty() || parent_stopped_sig.is_none()) && Instant::now() < deadline {
        let mut status: libc::c_int = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::__WALL | libc::WNOHANG) };
        if pid > 0 {
            if pid == parent_pid {
                if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                    parent_stopped_sig = Some(0);
                } else if libc::WIFSTOPPED(status) {
                    let sig = libc::WSTOPSIG(status);
                    let event = status >> 16;
                    let fwd = cleanup_signal(pid, sig, event, None);
                    parent_stopped_sig = Some(fwd);
                }
                continue;
            }
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                tracked.remove(&pid);
                continue;
            }
            if libc::WIFSTOPPED(status) {
                let sig = libc::WSTOPSIG(status);
                let event = status >> 16;
                if let Some(state) = tracked.remove(&pid) {
                    if !detach_stopped_child(pid, sig, event, &state) {
                        tracked.insert(
                            pid,
                            TraceeState::Killing {
                                started: Instant::now(),
                            },
                        );
                    }
                } else {
                    let _ = ptrace_detach(pid, cleanup_signal(pid, sig, event, None));
                }
            }
        } else if pid == 0 {
            // Escalate any child not yet stopped after 500ms, and re-nudge Killing children every 500ms.
            if started.elapsed() >= Duration::from_millis(500)
                && last_kill_sweep.elapsed() >= Duration::from_millis(500)
            {
                last_kill_sweep = Instant::now();
                for (&child, st) in tracked.iter_mut() {
                    kill_tracee(child);
                    if !matches!(st, TraceeState::Killing { .. }) {
                        *st = TraceeState::Killing {
                            started: Instant::now(),
                        };
                    }
                }
                if parent_stopped_sig.is_none() {
                    let _ = ptrace_interrupt(parent_pid);
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ECHILD) {
                tracked.clear();
                parent_stopped_sig = Some(0);
                break;
            }
        }
    }

    // Issue one final non-blocking SIGKILL sweep for any child still unconfirmed at deadline.
    for &pid in tracked.keys() {
        kill_tracee(pid);
    }
    if let Some(sig) = parent_stopped_sig {
        if ptrace_detach(parent_pid, sig).is_err() {
            let _ = ptrace_interrupt(parent_pid);
            if let StopStatus::Stopped(retry_sig, event) =
                wait_for_stop(parent_pid, Duration::from_millis(250))
            {
                let _ = ptrace_detach(
                    parent_pid,
                    cleanup_signal(parent_pid, retry_sig, event, None),
                );
            }
        }
    } else {
        let _ = ptrace_interrupt(parent_pid);
        if let StopStatus::Stopped(sig, event) =
            wait_for_stop(parent_pid, Duration::from_millis(250))
        {
            let _ = ptrace_detach(parent_pid, cleanup_signal(parent_pid, sig, event, None));
        }
    }
}

fn is_continuable_signal(sig: i32) -> bool {
    matches!(
        sig,
        libc::SIGCHLD
            | libc::SIGPIPE
            | libc::SIGURG
            | libc::SIGWINCH
            | libc::SIGCONT
            | libc::SIGALRM
            | libc::SIGUSR1
            | libc::SIGUSR2
            | libc::SIGHUP
            | libc::SIGTSTP
            | libc::SIGTTIN
            | libc::SIGTTOU
            | libc::SIGSTOP
    )
}

fn load_index(modules_root: &Path, config_path: &Path) -> InitManifestIndex {
    let config = FlygiskConfig::load(config_path);
    if !config.init_attach {
        return InitManifestIndex::default();
    }
    collect_init_rules(modules_root, &config.disabled_modules)
        .map(|(idx, _)| idx)
        .unwrap_or_default()
}

fn request_zygote_state(control_fd: RawFd, op: u8) -> io::Result<u8> {
    send_frame(control_fd, &[op], &[])?;
    let (reply, fds) = recv_frame(control_fd, 8)?;
    let had_fds = !fds.is_empty();
    for fd in fds {
        unsafe {
            libc::close(fd);
        }
    }
    if had_fds || reply.len() != 2 || reply[0] != 0 || reply[1] & !3 != 0 {
        return Err(io::Error::other(
            "invalid tracer zygote state acknowledgement",
        ));
    }
    Ok(reply[1])
}

fn zygote_mask(abi: Abi) -> u8 {
    match abi {
        Abi::Arm32 => 1,
        Abi::Arm64 => 2,
    }
}

pub fn run_init_tracer(
    parent_pid: i32,
    control_fd: RawFd,
    modules_root: &Path,
    config_path: &Path,
) -> io::Result<()> {
    if parent_pid <= 0 || !(3..=1_048_576).contains(&control_fd) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid parent pid or control descriptor",
        ));
    }
    cloexec(control_fd, true)?;
    set_socket_timeouts(control_fd, 1000, 250);
    let control = unsafe { OwnedFd::from_raw_fd(control_fd) };
    let self_exe = fs::canonicalize("/proc/self/exe").ok();

    // Ensure tracer cleanly exits if parent flygiskd terminates unexpectedly.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0);
    }
    STOP.store(false, Ordering::SeqCst);
    RELOAD.store(false, Ordering::SeqCst);
    ALARM.store(false, Ordering::SeqCst);
    install_signal(libc::SIGTERM, on_stop)?;
    install_signal(libc::SIGINT, on_stop)?;
    install_signal(libc::SIGHUP, on_reload)?;
    install_signal(libc::SIGALRM, on_alarm)?;

    let mut index = load_index(modules_root, config_path);
    let parent_opts = PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE;
    ptrace_seize(parent_pid, parent_opts)?;
    let handshake = request_zygote_state(control.as_raw_fd(), TRACER_OP_ATTACHED);
    let mut missing_zygotes = match handshake {
        Ok(mask) => mask,
        Err(error) => {
            shutdown_all(parent_pid, BTreeMap::new());
            return Err(error);
        }
    };

    let mut tracked: BTreeMap<libc::pid_t, TraceeState> = BTreeMap::new();
    let mut terminal_error = None;

    while !STOP.load(Ordering::SeqCst) {
        if RELOAD.swap(false, Ordering::SeqCst) {
            index = load_index(modules_root, config_path);
            match request_zygote_state(control.as_raw_fd(), TRACER_OP_ZYGOTE_STATE) {
                Ok(mask) => missing_zygotes = mask,
                Err(error) => {
                    terminal_error = Some(error);
                    break;
                }
            }
        }
        if missing_zygotes == 0 && index.is_empty() {
            break;
        }
        if ALARM.swap(false, Ordering::SeqCst) || !tracked.is_empty() {
            let expired: Vec<libc::pid_t> = tracked
                .iter()
                .filter(|(_, st)| st.started().elapsed() >= st.timeout())
                .map(|(&pid, _)| pid)
                .collect();
            for pid in expired {
                if let Some(st) = tracked.remove(&pid) {
                    let was_attaching = st.is_attaching_or_waiting();
                    if !release_timed_out_child(pid, &st) {
                        tracked.insert(
                            pid,
                            TraceeState::Killing {
                                started: Instant::now(),
                            },
                        );
                    }
                    if was_attaching {
                        send_result(control.as_raw_fd(), false, pid, "init attach timed out");
                    }
                }
            }
        }

        unsafe {
            libc::alarm(next_alarm(&tracked, Instant::now()));
        }

        let mut status: libc::c_int = 0;
        let pid = unsafe { libc::waitpid(-1, &mut status, libc::__WALL) };
        if pid < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.raw_os_error() == Some(libc::ECHILD) {
                break;
            }
            unsafe {
                libc::alarm(0);
            }
            shutdown_all(parent_pid, tracked);
            return Err(err);
        }

        if pid == parent_pid {
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                break;
            }
            if !libc::WIFSTOPPED(status) {
                continue;
            }
            let sig = libc::WSTOPSIG(status);
            let event = status >> 16;
            if event == PTRACE_EVENT_STOP {
                let _ = ptrace_cont(parent_pid, 0);
                continue;
            }
            if sig == libc::SIGTRAP
                && matches!(
                    event,
                    PTRACE_EVENT_FORK | PTRACE_EVENT_VFORK | PTRACE_EVENT_CLONE
                )
            {
                if let Ok(child) = ptrace_geteventmsg(parent_pid) {
                    let child_pid = child as libc::pid_t;
                    if child_pid > 0 && child_pid != parent_pid {
                        tracked
                            .entry(child_pid)
                            .or_insert(TraceeState::PendingExec {
                                started: Instant::now(),
                                initial_stop: true,
                            });
                    }
                }
                let _ = ptrace_cont(parent_pid, 0);
                continue;
            }
            // Forward real signals (such as SIGCHLD) to init without loss.
            let _ = ptrace_cont(parent_pid, sig);
            continue;
        }

        // Child process event.
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            if let Some(st) = tracked.remove(&pid) {
                if st.is_attaching_or_waiting() {
                    send_result(
                        control.as_raw_fd(),
                        false,
                        pid,
                        "target exited before attach completed",
                    );
                }
            }
            continue;
        }
        if !libc::WIFSTOPPED(status) {
            continue;
        }

        let sig = libc::WSTOPSIG(status);
        let event = status >> 16;

        // PTRACE_EVENT_STOP covers both initial attach stop (new child) and group-stops
        // (after SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU on an already-active tracee).
        if event == PTRACE_EVENT_STOP {
            match tracked.get(&pid) {
                Some(
                    TraceeState::WaitEntry { .. }
                    | TraceeState::Attaching(_)
                    | TraceeState::PendingExec {
                        initial_stop: false,
                        ..
                    },
                ) => {
                    let result = if is_group_stop(sig) {
                        ptrace_listen(pid)
                    } else {
                        ptrace_cont(pid, 0)
                    };
                    if let Err(error) = result {
                        if let Some(state) = tracked.remove(&pid) {
                            if !detach_stopped_child(pid, sig, event, &state) {
                                tracked.insert(
                                    pid,
                                    TraceeState::Killing {
                                        started: Instant::now(),
                                    },
                                );
                            }
                        }
                        send_result(
                            control.as_raw_fd(),
                            false,
                            pid,
                            &format!("resume failed: {error}"),
                        );
                    }
                    continue;
                }
                Some(TraceeState::Killing { .. }) => {
                    kill_tracee(pid);
                    continue;
                }
                Some(TraceeState::PendingExec {
                    initial_stop: true, ..
                })
                | None => {
                    if is_parent_thread(parent_pid, pid) {
                        tracked.remove(&pid);
                        let _ = ptrace_detach(pid, 0);
                        continue;
                    }
                    tracked.entry(pid).or_insert(TraceeState::PendingExec {
                        started: Instant::now(),
                        initial_stop: true,
                    });
                    if ptrace_setoptions(pid, PTRACE_O_TRACEEXEC).is_err() {
                        tracked.remove(&pid);
                        let _ = ptrace_detach(pid, 0);
                        continue;
                    }
                    if let Some(TraceeState::PendingExec { initial_stop, .. }) =
                        tracked.get_mut(&pid)
                    {
                        *initial_stop = false;
                    }
                    let _ = ptrace_cont(pid, 0);
                    continue;
                }
            }
        }

        if sig == libc::SIGTRAP && event == PTRACE_EVENT_EXEC {
            tracked.remove(&pid);
            match handle_exec(pid, control.as_raw_fd(), &index, self_exe.as_deref()) {
                Ok(Some(wait_state)) => {
                    tracked.insert(pid, wait_state);
                    let _ = ptrace_cont(pid, 0);
                }
                Ok(None) => {
                    let _ = ptrace_detach(pid, 0);
                }
                Err(error) => {
                    send_result(
                        control.as_raw_fd(),
                        false,
                        pid,
                        &format!("exec setup failed: {error}"),
                    );
                    let _ = ptrace_detach(pid, 0);
                }
            }
            continue;
        }

        match tracked.remove(&pid) {
            Some(TraceeState::PendingExec {
                started,
                initial_stop,
            }) => {
                tracked.insert(
                    pid,
                    TraceeState::PendingExec {
                        started,
                        initial_stop,
                    },
                );
                let _ = ptrace_cont(pid, sig);
            }
            Some(TraceeState::Killing { started }) => {
                kill_tracee(pid);
                tracked.insert(pid, TraceeState::Killing { started });
            }
            Some(TraceeState::WaitEntry {
                abi,
                exe,
                entry,
                breakpoint,
                sock_addr,
                token,
                entry_args,
                started,
            }) => {
                if sig == libc::SIGTRAP && event == 0 {
                    let pc_matches = get_regs(pid, abi)
                        .ok()
                        .is_some_and(|r| r.pc() == (entry & !1));
                    if pc_matches {
                        match AttachSession::start(
                            pid,
                            abi,
                            exe.clone(),
                            entry,
                            breakpoint.clone(),
                            sock_addr,
                            token,
                            entry_args,
                            started,
                        ) {
                            Ok(session) => {
                                tracked.insert(pid, TraceeState::Attaching(Box::new(session)));
                                let _ = ptrace_cont(pid, 0);
                            }
                            Err(error) => {
                                if breakpoint.restore(pid).is_ok() && ptrace_detach(pid, 0).is_ok()
                                {
                                    send_result(
                                        control.as_raw_fd(),
                                        false,
                                        pid,
                                        &format!(
                                            "attach start failed for {}: {error}",
                                            exe.display()
                                        ),
                                    );
                                } else {
                                    kill_tracee(pid);
                                    tracked.insert(
                                        pid,
                                        TraceeState::Killing {
                                            started: Instant::now(),
                                        },
                                    );
                                }
                            }
                        }
                        continue;
                    }
                }
                // Forward unrelated signal while waiting for AT_ENTRY.
                tracked.insert(
                    pid,
                    TraceeState::WaitEntry {
                        abi,
                        exe,
                        entry,
                        breakpoint,
                        sock_addr,
                        token,
                        entry_args,
                        started,
                    },
                );
                let _ = ptrace_cont(pid, sig);
            }
            Some(TraceeState::Attaching(mut session)) => {
                let expected_stop = get_regs(pid, session.abi).ok().is_some_and(|r| {
                    if session.is_cleaning_page() {
                        clean_page_stop(sig, event, r.pc())
                    } else {
                        sig == libc::SIGTRAP && event == 0 && r.pc() == (session.entry & !1)
                    }
                });
                if expected_stop {
                    match session.on_trap(pid) {
                        StepOutcome::Continue => {
                            tracked.insert(pid, TraceeState::Attaching(session));
                            let _ = ptrace_cont(pid, 0);
                        }
                        StepOutcome::AbortKill(msg) => {
                            kill_tracee(pid);
                            tracked.insert(
                                pid,
                                TraceeState::Killing {
                                    started: Instant::now(),
                                },
                            );
                            send_result(control.as_raw_fd(), false, pid, &msg);
                        }
                        StepOutcome::Done(result) => {
                            if ptrace_detach(pid, 0).is_ok() {
                                match result {
                                    Ok(msg) => {
                                        if session.entry_args.is_some() {
                                            missing_zygotes &= !zygote_mask(session.abi);
                                        }
                                        send_result(control.as_raw_fd(), true, pid, &msg);
                                    }
                                    Err(msg) => send_result(control.as_raw_fd(), false, pid, &msg),
                                }
                            } else {
                                kill_tracee(pid);
                                tracked.insert(
                                    pid,
                                    TraceeState::Killing {
                                        started: Instant::now(),
                                    },
                                );
                                send_result(
                                    control.as_raw_fd(),
                                    false,
                                    pid,
                                    "detach failed after attach completion",
                                );
                            }
                        }
                    }
                } else if is_continuable_signal(sig) {
                    // Continuable/benign signal mid-call: keep tracing and forward it.
                    tracked.insert(pid, TraceeState::Attaching(session));
                    let _ = ptrace_cont(pid, sig);
                } else {
                    // Fatal or unrecoverable signal mid-call: cannot safely resume into the
                    // shifted scratch stack frame, so terminate the child and track until exit.
                    let _ = session.restore_breakpoint_only(pid);
                    kill_tracee(pid);
                    tracked.insert(
                        pid,
                        TraceeState::Killing {
                            started: Instant::now(),
                        },
                    );
                    send_result(
                        control.as_raw_fd(),
                        false,
                        pid,
                        &format!(
                            "fatal signal {sig} during init attach to {}",
                            session.exe.display()
                        ),
                    );
                }
            }
            None => {
                if is_parent_thread(parent_pid, pid) {
                    let _ = ptrace_detach(pid, 0);
                } else if ptrace_setoptions(pid, PTRACE_O_TRACEEXEC).is_ok() {
                    tracked.insert(
                        pid,
                        TraceeState::PendingExec {
                            started: Instant::now(),
                            initial_stop: false,
                        },
                    );
                    let _ = ptrace_cont(pid, sig);
                } else {
                    let _ = ptrace_detach(pid, 0);
                }
            }
        }
    }

    unsafe {
        libc::alarm(0);
    }
    shutdown_all(parent_pid, tracked);
    match terminal_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

fn handle_exec(
    pid: libc::pid_t,
    control_fd: RawFd,
    index: &InitManifestIndex,
    self_exe: Option<&Path>,
) -> io::Result<Option<TraceeState>> {
    let exe = match fs::canonicalize(format!("/proc/{pid}/exe")) {
        Ok(path) => path,
        Err(_) => return Ok(None),
    };
    if self_exe.is_some_and(|me| me == exe)
        || exe
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| matches!(n, "flygiskd" | "flygisk-cp32"))
    {
        return Ok(None);
    }
    let cmdline = fs::read(format!("/proc/{pid}/cmdline"))?;
    let zygote = zygote_abi(&exe, &cmdline);
    if zygote.is_none() && !index.matches_executable(&exe) {
        return Ok(None);
    }
    let abi = match detect_abi(&exe) {
        Ok(abi) => abi,
        Err(_) => return Ok(None),
    };
    let Some((sock_addr, token, entry_args)) =
        request_prepare(control_fd, abi, pid, &exe, zygote.is_some())?
    else {
        return Ok(None);
    };
    let auxv = fs::read(format!("/proc/{pid}/auxv"))?;
    let entry = auxv_entry(&auxv, abi)?;
    let breakpoint = SavedBreakpoint::install(pid, entry, abi)?;
    Ok(Some(TraceeState::WaitEntry {
        abi,
        exe,
        entry,
        breakpoint,
        sock_addr,
        token,
        entry_args,
        started: Instant::now(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_replies_keep_native_and_zygote_bootstraps_distinct() {
        let address = b"\0abcdef0123456789abcdef0123456789";
        let token = [0x42; NATIVE_INIT_TOKEN_LEN];
        let mut native = vec![0];
        native.extend_from_slice(&(address.len() as u16).to_le_bytes());
        native.extend_from_slice(address);
        native.extend_from_slice(&token);
        let (socket, received, args) = decode_prepare_reply(&native, Abi::Arm64, false)
            .unwrap()
            .unwrap();
        assert_eq!(socket, address);
        assert_eq!(received, token);
        assert!(args.is_none());
        assert!(decode_prepare_reply(&native, Abi::Arm64, true)
            .unwrap()
            .is_none());
        for abi in [Abi::Arm32, Abi::Arm64] {
            let mut reply = native.clone();
            reply.extend_from_slice(&EntryArgs::new(abi.bits(), address, false).encode());
            let (_, _, args) = decode_prepare_reply(&reply, abi, true).unwrap().unwrap();
            assert_eq!(args.unwrap().abi_bits, abi.bits());
            assert!(decode_prepare_reply(&reply, abi, false).unwrap().is_none());
            let wrong_abi = if abi == Abi::Arm64 {
                Abi::Arm32
            } else {
                Abi::Arm64
            };
            assert!(decode_prepare_reply(&reply, wrong_abi, true).is_err());
        }
        native[1..3].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(decode_prepare_reply(&native, Abi::Arm64, false)
            .unwrap()
            .is_none());
        assert!(decode_prepare_reply(&[1], Abi::Arm64, false)
            .unwrap()
            .is_none());
    }

    #[test]
    fn tracer_state_handshake_reports_missing_zygotes_and_rejects_bad_masks() {
        use std::os::unix::net::UnixStream;
        for mask in [0, 1, 2, 3, 4] {
            let (tracer, daemon) = UnixStream::pair().unwrap();
            let server = std::thread::spawn(move || {
                let (request, fds) = recv_frame(daemon.as_raw_fd(), 8).unwrap();
                assert_eq!(request, [TRACER_OP_ZYGOTE_STATE]);
                assert!(fds.is_empty());
                send_frame(daemon.as_raw_fd(), &[0, mask], &[]).unwrap();
            });
            let result = request_zygote_state(tracer.as_raw_fd(), TRACER_OP_ZYGOTE_STATE);
            if mask < 4 {
                assert_eq!(result.unwrap(), mask);
            } else {
                assert!(result.is_err());
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn cleanup_suppresses_owned_breakpoints_but_preserves_user_signals() {
        assert!(entry_breakpoint(
            libc::SIGTRAP,
            0,
            libc::TRAP_BRKPT,
            0x1001,
            0x1000
        ));
        assert!(entry_breakpoint(
            libc::SIGTRAP,
            0,
            libc::SI_KERNEL,
            0x1000,
            0x1000
        ));
        assert!(!entry_breakpoint(
            libc::SIGTRAP,
            0,
            libc::SI_USER,
            0x1000,
            0x1000
        ));
        assert!(!entry_breakpoint(
            libc::SIGTRAP,
            0,
            libc::TRAP_BRKPT,
            0x1000,
            0x2000
        ));
        assert_eq!(cleanup_signal(0, libc::SIGTRAP, PTRACE_EVENT_STOP, None), 0);
        assert_eq!(cleanup_signal(0, libc::SIGUSR1, 0, None), libc::SIGUSR1);
        assert_eq!(cleanup_signal(0, libc::SIGSTOP, 0, None), libc::SIGSTOP);
        assert_eq!(cleanup_signal(0, libc::SIGTRAP, 0, None), libc::SIGTRAP);
        assert_eq!(cleanup_signal(0, libc::SIGSEGV, 0, None), libc::SIGSEGV);
    }

    #[test]
    fn clean_page_stop_matches_only_the_sentinel_return_fault() {
        assert!(clean_page_stop(libc::SIGSEGV, 0, 0));
        assert!(!clean_page_stop(libc::SIGSEGV, 0, 0x1000));
        assert!(!clean_page_stop(libc::SIGTRAP, 0, 0));
        assert!(!clean_page_stop(libc::SIGSEGV, PTRACE_EVENT_STOP, 0));
    }

    #[test]
    fn resume_notifications_are_not_treated_as_group_stops() {
        for signal in [libc::SIGSTOP, libc::SIGTSTP, libc::SIGTTIN, libc::SIGTTOU] {
            assert!(is_group_stop(signal));
        }
        assert!(!is_group_stop(libc::SIGTRAP));
        assert!(!is_group_stop(libc::SIGCONT));
    }

    #[test]
    fn a_lone_pending_exec_always_schedules_a_deadline_wakeup() {
        let now = Instant::now();
        let mut tracked = BTreeMap::new();
        assert_eq!(next_alarm(&tracked, now), 0);
        tracked.insert(
            7,
            TraceeState::PendingExec {
                started: now,
                initial_stop: false,
            },
        );
        assert_eq!(next_alarm(&tracked, now), 5);
        assert_eq!(next_alarm(&tracked, now + Duration::from_secs(31)), 1);
    }
}
