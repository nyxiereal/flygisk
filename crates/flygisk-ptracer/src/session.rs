use crate::abi_layout::{
    cmsg_space_fds, encode_dlextinfo, encode_iovec_msghdr, parse_cmsg_fds, parse_proc_maps,
    patch_breakpoint_bytes, resolve_symbol_in_maps, rtld_flags,
};
use crate::regs::{get_regs, read_mem, set_regs, write_mem, TargetRegs};
use crate::Abi;
use flygisk_abi::ipc::make_sockaddr_un;
use flygisk_abi::EntryArgs;
use flygisk_native_common::NATIVE_INIT_TOKEN_LEN;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::Instant;

const SOCK_STREAM_CLOEXEC: u64 = (libc::SOCK_STREAM | libc::SOCK_CLOEXEC) as u64;
const MSG_NOSIGNAL_U64: u64 = libc::MSG_NOSIGNAL as u64;
const MSG_CMSG_CLOEXEC_U64: u64 = libc::MSG_CMSG_CLOEXEC as u64;

// Fixed offsets within the 1024-byte stack scratch window below the child's original SP.
const OFF_SUN: u64 = 0; // up to 110 bytes
const OFF_TOKEN: u64 = 128; // 32 bytes
const OFF_BYTE: u64 = 160; // 8 bytes (1-byte recvmsg iov payload)
const OFF_IOV: u64 = 176; // 16 bytes
const OFF_MSG: u64 = 192; // 56 bytes
const OFF_CMSG: u64 = 256; // 64 bytes
const OFF_EXT: u64 = 320; // 64 bytes
const OFF_ARGS: u64 = 512;
const OFF_STR: u64 = 384; // 128 bytes

#[derive(Clone, Debug)]
pub struct SavedBreakpoint {
    pub aligned_addr: u64,
    pub original_word: Vec<u8>,
}

impl SavedBreakpoint {
    pub fn install(pid: libc::pid_t, entry: u64, abi: Abi) -> io::Result<Self> {
        let ws = core::mem::size_of::<libc::c_long>() as u64;
        let is_thumb = abi == Abi::Arm32 && (entry & 1) != 0;
        let code_addr = entry & !1;
        let aligned_addr = code_addr & !(ws - 1);
        let original_word = read_mem(pid, aligned_addr, ws as usize)?;
        let byte_offset = (code_addr - aligned_addr) as usize;
        let patched = patch_breakpoint_bytes(&original_word, byte_offset, abi, is_thumb)?;
        write_mem(pid, aligned_addr, &patched)?;
        Ok(Self {
            aligned_addr,
            original_word,
        })
    }

    pub fn restore(&self, pid: libc::pid_t) -> io::Result<()> {
        write_mem(pid, self.aligned_addr, &self.original_word)
    }

    fn page_range(&self, page_size: u64) -> io::Result<(u64, u64)> {
        if page_size == 0 {
            return Err(io::Error::other("invalid system page size"));
        }
        let start = self.aligned_addr / page_size * page_size;
        let end = self
            .aligned_addr
            .checked_add(self.original_word.len() as u64)
            .and_then(|end| end.checked_add(page_size - 1))
            .ok_or_else(|| io::Error::other("breakpoint page range overflow"))?
            / page_size
            * page_size;
        Ok((start, end - start))
    }
}

#[derive(Clone, Copy, Debug)]
struct RemoteSymbols {
    socket: u64,
    connect: u64,
    send: u64,
    recvmsg: u64,
    close: u64,
    madvise: u64,
    android_dlopen_ext: u64,
    dlsym: u64,
}

impl RemoteSymbols {
    fn resolve(pid: libc::pid_t, abi: Abi) -> io::Result<Self> {
        let text = fs::read_to_string(format!("/proc/{pid}/maps"))?;
        let maps = parse_proc_maps(&text);
        Ok(Self {
            socket: resolve_symbol_in_maps(&maps, "libc.so", "socket", abi)?,
            connect: resolve_symbol_in_maps(&maps, "libc.so", "connect", abi)?,
            send: resolve_symbol_in_maps(&maps, "libc.so", "send", abi)?,
            recvmsg: resolve_symbol_in_maps(&maps, "libc.so", "recvmsg", abi)?,
            close: resolve_symbol_in_maps(&maps, "libc.so", "close", abi)?,
            madvise: resolve_symbol_in_maps(&maps, "libc.so", "madvise", abi)?,
            android_dlopen_ext: resolve_symbol_in_maps(
                &maps,
                "libdl.so",
                "android_dlopen_ext",
                abi,
            )?,
            dlsym: resolve_symbol_in_maps(&maps, "libdl.so", "dlsym", abi)?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Socket,
    Connect,
    SendToken,
    RecvHostFds,
    CloseSocket,
    LoadZygote,
    LoadShadowhook,
    LoadHost,
    CloseFd(usize),
    ResolveAttach,
    CallAttach,
    AbortClose,
    CleanPage,
}

pub enum StepOutcome {
    Continue,
    Done(Result<String, String>),
    AbortKill(String),
}

pub struct AttachSession {
    pub abi: Abi,
    pub exe: PathBuf,
    pub entry: u64,
    pub breakpoint: SavedBreakpoint,
    pub saved_regs: TargetRegs,
    pub started: Instant,
    scratch: u64,
    call_sp: u64,
    syms: RemoteSymbols,
    sock_addr: Vec<u8>,
    token: [u8; NATIVE_INIT_TOKEN_LEN],
    pub entry_args: Option<EntryArgs>,
    step: Step,
    sock_fd: i32,
    host_fds: [i32; 3],
    host_handle: u64,
    abort_fds: Vec<i32>,
    abort_error: Option<String>,
    completion: Option<Result<String, String>>,
}

impl AttachSession {
    pub fn start(
        pid: libc::pid_t,
        abi: Abi,
        exe: PathBuf,
        entry: u64,
        breakpoint: SavedBreakpoint,
        sock_addr: Vec<u8>,
        token: [u8; NATIVE_INIT_TOKEN_LEN],
        entry_args: Option<EntryArgs>,
        started: Instant,
    ) -> io::Result<Self> {
        let saved_regs = get_regs(pid, abi)?;
        let syms = RemoteSymbols::resolve(pid, abi)?;
        let scratch = (saved_regs.sp().saturating_sub(1024)) & !15;
        let call_sp = (scratch.saturating_sub(64)) & !15;
        let session = Self {
            abi,
            exe,
            entry,
            breakpoint,
            saved_regs,
            started,
            scratch,
            call_sp,
            syms,
            sock_addr,
            token,
            entry_args,
            step: Step::Socket,
            sock_fd: -1,
            host_fds: [-1, -1, -1],
            host_handle: 0,
            abort_fds: Vec::new(),
            abort_error: None,
            completion: None,
        };
        session.dispatch(
            pid,
            syms.socket,
            &[libc::AF_UNIX as u64, SOCK_STREAM_CLOEXEC, 0],
        )?;
        Ok(session)
    }

    pub fn restore_and_finish(&self, pid: libc::pid_t) -> io::Result<()> {
        self.restore_breakpoint_only(pid)?;
        set_regs(pid, &self.saved_regs)
    }

    pub fn restore_breakpoint_only(&self, pid: libc::pid_t) -> io::Result<()> {
        if !self.is_cleaning_page() {
            self.breakpoint.restore(pid)?;
        }
        Ok(())
    }

    pub fn is_cleaning_page(&self) -> bool {
        self.step == Step::CleanPage
    }

    fn finish(&mut self, pid: libc::pid_t, result: Result<String, String>) -> StepOutcome {
        if let Err(error) = self.restore_breakpoint_only(pid) {
            return StepOutcome::AbortKill(format!(
                "restore failed for {}: {error}",
                self.exe.display()
            ));
        }
        self.step = Step::CleanPage;
        self.completion = Some(result);
        let dispatch = || -> io::Result<()> {
            let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            if page_size <= 0 {
                return Err(io::Error::other("cannot determine system page size"));
            }
            let (page_start, page_len) = self.breakpoint.page_range(page_size as u64)?;
            // Return to an invalid PC so the restored entry instruction never runs here.
            let next = self.saved_regs.prepare_call(
                self.syms.madvise,
                0,
                self.call_sp,
                &[page_start, page_len, libc::MADV_DONTNEED as u64],
            );
            set_regs(pid, &next)
        };
        if dispatch().is_ok() {
            StepOutcome::Continue
        } else {
            self.finish_clean_page(pid)
        }
    }

    fn finish_clean_page(&mut self, pid: libc::pid_t) -> StepOutcome {
        match set_regs(pid, &self.saved_regs) {
            Ok(()) => StepOutcome::Done(self.completion.take().expect("pending attach completion")),
            Err(error) => StepOutcome::AbortKill(format!(
                "register restore failed for {}: {error}",
                self.exe.display()
            )),
        }
    }

    fn dispatch(&self, pid: libc::pid_t, func: u64, args: &[u64]) -> io::Result<()> {
        let next = self
            .saved_regs
            .prepare_call(func, self.entry, self.call_sp, args);
        set_regs(pid, &next)
    }

    fn stage_dlopen(&self, pid: libc::pid_t, name: &[u8], fd: i32, global: bool) -> io::Result<()> {
        let mut cstr = name.to_vec();
        cstr.push(0);
        write_mem(pid, self.scratch + OFF_STR, &cstr)?;
        let ext = encode_dlextinfo(self.abi, fd);
        write_mem(pid, self.scratch + OFF_EXT, &ext)?;
        self.dispatch(
            pid,
            self.syms.android_dlopen_ext,
            &[
                self.scratch + OFF_STR,
                rtld_flags(self.abi, global),
                self.scratch + OFF_EXT,
            ],
        )
    }

    pub fn has_owned_fds(&self) -> bool {
        self.sock_fd >= 0 || self.host_fds.iter().any(|&fd| fd >= 0) || !self.abort_fds.is_empty()
    }

    fn owned_fds(&mut self) -> Vec<i32> {
        let mut fds = Vec::new();
        for slot in &mut self.host_fds {
            if *slot >= 0 {
                fds.push(*slot);
                *slot = -1;
            }
        }
        if self.sock_fd >= 0 {
            fds.push(self.sock_fd);
            self.sock_fd = -1;
        }
        fds
    }

    pub fn on_trap(&mut self, pid: libc::pid_t) -> StepOutcome {
        if self.is_cleaning_page() {
            return self.finish_clean_page(pid);
        }
        if self.step == Step::AbortClose {
            if let Some(fd) = self.abort_fds.pop() {
                return match self.dispatch(pid, self.syms.close, &[fd as u64]) {
                    Ok(()) => StepOutcome::Continue,
                    Err(close_err) => {
                        let msg = self.abort_error.take().unwrap_or_else(|| {
                            format!("attach aborted for {}", self.exe.display())
                        });
                        StepOutcome::AbortKill(format!("{msg}; cleanup close failed: {close_err}"))
                    }
                };
            }
            let msg = self
                .abort_error
                .take()
                .unwrap_or_else(|| format!("attach aborted for {}", self.exe.display()));
            return self.finish(pid, Err(msg));
        }

        match self.advance(pid) {
            Ok(outcome) => outcome,
            Err(error) => {
                let msg = format!(
                    "step {:?} failed for {}: {error}",
                    self.step,
                    self.exe.display()
                );
                let mut fds = self.owned_fds();
                if let Some(first_fd) = fds.pop() {
                    self.abort_fds = fds;
                    self.abort_error = Some(msg.clone());
                    self.step = Step::AbortClose;
                    return match self.dispatch(pid, self.syms.close, &[first_fd as u64]) {
                        Ok(()) => StepOutcome::Continue,
                        Err(close_err) => StepOutcome::AbortKill(format!(
                            "{msg}; cleanup close failed: {close_err}"
                        )),
                    };
                }
                self.finish(pid, Err(msg))
            }
        }
    }

    fn advance(&mut self, pid: libc::pid_t) -> io::Result<StepOutcome> {
        let regs = get_regs(pid, self.abi)?;
        match self.step {
            Step::Socket => {
                let fd = regs.ret_i32();
                if fd < 0 {
                    return Err(io::Error::other(format!("remote socket failed: {fd}")));
                }
                self.sock_fd = fd;
                let (sun, sun_len) = make_sockaddr_un(&self.sock_addr)?;
                let sun_bytes = unsafe {
                    core::slice::from_raw_parts(
                        (&sun as *const libc::sockaddr_un).cast::<u8>(),
                        sun_len as usize,
                    )
                };
                write_mem(pid, self.scratch + OFF_SUN, sun_bytes)?;
                self.step = Step::Connect;
                self.dispatch(
                    pid,
                    self.syms.connect,
                    &[self.sock_fd as u64, self.scratch + OFF_SUN, sun_len as u64],
                )?;
                Ok(StepOutcome::Continue)
            }
            Step::Connect => {
                let rc = regs.ret_i32();
                if rc != 0 {
                    return Err(io::Error::other(format!("remote connect failed: {rc}")));
                }
                write_mem(pid, self.scratch + OFF_TOKEN, &self.token)?;
                self.step = Step::SendToken;
                self.dispatch(
                    pid,
                    self.syms.send,
                    &[
                        self.sock_fd as u64,
                        self.scratch + OFF_TOKEN,
                        self.token.len() as u64,
                        MSG_NOSIGNAL_U64,
                    ],
                )?;
                Ok(StepOutcome::Continue)
            }
            Step::SendToken => {
                let sent = regs.ret_i32();
                if sent as usize != self.token.len() {
                    return Err(io::Error::other(format!(
                        "remote token send failed: {sent}"
                    )));
                }
                let count = if self.entry_args.is_some() { 1 } else { 3 };
                let space = cmsg_space_fds(self.abi, count);
                let (iov, msg) = encode_iovec_msghdr(
                    self.abi,
                    self.scratch + OFF_BYTE,
                    self.scratch + OFF_IOV,
                    self.scratch + OFF_CMSG,
                    space,
                );
                write_mem(pid, self.scratch + OFF_BYTE, &[0u8; 8])?;
                write_mem(pid, self.scratch + OFF_IOV, &iov)?;
                write_mem(pid, self.scratch + OFF_MSG, &msg)?;
                write_mem(pid, self.scratch + OFF_CMSG, &vec![0u8; space])?;
                self.step = Step::RecvHostFds;
                self.dispatch(
                    pid,
                    self.syms.recvmsg,
                    &[
                        self.sock_fd as u64,
                        self.scratch + OFF_MSG,
                        MSG_CMSG_CLOEXEC_U64,
                    ],
                )?;
                Ok(StepOutcome::Continue)
            }
            Step::RecvHostFds => {
                let n = regs.ret_i32();
                if n != 1 {
                    return Err(io::Error::other(format!("remote recvmsg failed: {n}")));
                }
                let count = if self.entry_args.is_some() { 1 } else { 3 };
                let space = cmsg_space_fds(self.abi, count);
                let cmsg = read_mem(pid, self.scratch + OFF_CMSG, space)?;
                let fds = parse_cmsg_fds(self.abi, &cmsg, count)?;
                if self.entry_args.is_some() {
                    self.host_fds[2] = fds[0];
                    self.dispatch(pid, self.syms.close, &[self.sock_fd as u64])?;
                    self.step = Step::CloseSocket;
                    return Ok(StepOutcome::Continue);
                }
                // host_fds[0] = libshadowhook_nothing.so (passed to flygisk_native_attach for
                // fresh ShadowHook soinfo scanning); host_fds[1..=2] = shadowhook + native host.
                self.host_fds = [fds[0], fds[1], fds[2]];
                self.step = Step::LoadShadowhook;
                self.stage_dlopen(pid, b"libshadowhook.so", self.host_fds[1], true)?;
                Ok(StepOutcome::Continue)
            }
            Step::CloseSocket => {
                self.sock_fd = -1;
                self.step = Step::LoadZygote;
                self.stage_dlopen(pid, b"libji.so", self.host_fds[2], false)?;
                Ok(StepOutcome::Continue)
            }
            Step::LoadZygote => {
                self.host_handle = regs.ret_val();
                if self.host_handle == 0 {
                    return Err(io::Error::other(
                        "android_dlopen_ext(zygote library) returned null",
                    ));
                }
                self.dispatch(pid, self.syms.close, &[self.host_fds[2] as u64])?;
                self.step = Step::CloseFd(2);
                Ok(StepOutcome::Continue)
            }
            Step::LoadShadowhook => {
                if regs.ret_val() == 0 {
                    return Err(io::Error::other(
                        "android_dlopen_ext(libshadowhook.so) returned null",
                    ));
                }
                self.step = Step::LoadHost;
                self.stage_dlopen(pid, b"libflygisk_native.so", self.host_fds[2], false)?;
                Ok(StepOutcome::Continue)
            }
            Step::LoadHost => {
                let handle = regs.ret_val();
                if handle == 0 {
                    return Err(io::Error::other(
                        "android_dlopen_ext(libflygisk_native.so) returned null",
                    ));
                }
                self.host_handle = handle;
                // Close host_fds[1] and host_fds[2]; keep host_fds[0] for flygisk_native_attach.
                let fd = self.host_fds[1];
                self.dispatch(pid, self.syms.close, &[fd as u64])?;
                self.step = Step::CloseFd(1);
                Ok(StepOutcome::Continue)
            }
            Step::CloseFd(i) => {
                self.host_fds[i] = -1;
                if i + 1 < self.host_fds.len() {
                    let fd = self.host_fds[i + 1];
                    self.dispatch(pid, self.syms.close, &[fd as u64])?;
                    self.step = Step::CloseFd(i + 1);
                } else {
                    let symbol: &[u8] = if self.entry_args.is_some() {
                        b"flygisk_entry\0"
                    } else {
                        b"flygisk_native_attach\0"
                    };
                    write_mem(pid, self.scratch + OFF_STR, symbol)?;
                    self.dispatch(
                        pid,
                        self.syms.dlsym,
                        &[self.host_handle, self.scratch + OFF_STR],
                    )?;
                    self.step = Step::ResolveAttach;
                }
                Ok(StepOutcome::Continue)
            }
            Step::ResolveAttach => {
                let entry_fn = regs.ret_val();
                if entry_fn == 0 {
                    return Err(io::Error::other("dlsym(attach entry) returned null"));
                }
                if let Some(mut args) = self.entry_args {
                    args.self_handle = self.host_handle;
                    write_mem(pid, self.scratch + OFF_ARGS, &args.encode())?;
                    self.dispatch(pid, entry_fn, &[self.scratch + OFF_ARGS])?;
                    self.step = Step::CallAttach;
                    return Ok(StepOutcome::Continue);
                }
                let sock = self.sock_fd;
                let nothing_fd = self.host_fds[0];
                self.dispatch(pid, entry_fn, &[sock as u64, nothing_fd as u64])?;
                // Ownership of both sock_fd and nothing_fd transfers only after dispatch succeeds.
                self.sock_fd = -1;
                self.host_fds[0] = -1;
                self.step = Step::CallAttach;
                Ok(StepOutcome::Continue)
            }
            Step::CallAttach => {
                let rc = regs.ret_i32();
                let result = if rc == 0 {
                    Ok(format!(
                        "attached abi={} exe={}",
                        self.abi.bits(),
                        self.exe.display()
                    ))
                } else {
                    Err(format!(
                        "attach entry returned {rc} for {}",
                        self.exe.display()
                    ))
                };
                Ok(self.finish(pid, result))
            }
            Step::AbortClose | Step::CleanPage => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breakpoint_page_range_covers_the_restored_span() {
        for (addr, len, page_size, expected) in [
            (0x1234, 8, 4096, (0x1000, 0x1000)),
            (0x1ff8, 8, 4096, (0x1000, 0x1000)),
            (0x1ffc, 8, 4096, (0x1000, 0x2000)),
            (0x4000, 4, 16384, (0x4000, 0x4000)),
            (0x3ffc, 8, 16384, (0, 0x8000)),
            (0x12340, 8, 65536, (0x10000, 0x10000)),
        ] {
            let breakpoint = SavedBreakpoint {
                aligned_addr: addr,
                original_word: vec![0; len],
            };
            assert_eq!(breakpoint.page_range(page_size).unwrap(), expected);
        }
    }

    #[test]
    fn breakpoint_page_range_rejects_invalid_size_and_overflow() {
        let breakpoint = SavedBreakpoint {
            aligned_addr: u64::MAX - 7,
            original_word: vec![0; 8],
        };
        assert!(breakpoint.page_range(0).is_err());
        assert!(breakpoint.page_range(4096).is_err());
        let breakpoint = SavedBreakpoint {
            aligned_addr: u64::MAX - 15,
            original_word: vec![0; 8],
        };
        assert!(breakpoint.page_range(4096).is_err());
    }
}
