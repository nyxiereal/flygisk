use crate::Abi;
use std::io;

pub const PTRACE_SETOPTIONS: libc::c_int = 0x4200;
pub const PTRACE_GETEVENTMSG: libc::c_int = 0x4201;
pub const PTRACE_GETREGSET: libc::c_int = 0x4204;
pub const PTRACE_SETREGSET: libc::c_int = 0x4205;
pub const PTRACE_SEIZE: libc::c_int = 0x4206;
pub const PTRACE_INTERRUPT: libc::c_int = 0x4207;
pub const PTRACE_LISTEN: libc::c_int = 0x4208;

pub const PTRACE_O_TRACEFORK: usize = 0x0000_0002;
pub const PTRACE_O_TRACEVFORK: usize = 0x0000_0004;
pub const PTRACE_O_TRACECLONE: usize = 0x0000_0008;
pub const PTRACE_O_TRACEEXEC: usize = 0x0000_0010;

pub const PTRACE_EVENT_FORK: i32 = 1;
pub const PTRACE_EVENT_VFORK: i32 = 2;
pub const PTRACE_EVENT_CLONE: i32 = 3;
pub const PTRACE_EVENT_EXEC: i32 = 4;
pub const PTRACE_EVENT_STOP: i32 = 128;

const NT_PRSTATUS: usize = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Arm64Regs {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Arm32Regs {
    pub regs: [u32; 18],
}

#[derive(Clone, Copy, Debug)]
pub enum TargetRegs {
    Arm64(Arm64Regs),
    Arm32(Arm32Regs),
}

impl TargetRegs {
    pub fn pc(&self) -> u64 {
        match self {
            Self::Arm64(r) => r.pc,
            Self::Arm32(r) => r.regs[15] as u64,
        }
    }

    pub fn sp(&self) -> u64 {
        match self {
            Self::Arm64(r) => r.sp,
            Self::Arm32(r) => r.regs[13] as u64,
        }
    }

    pub fn ret_val(&self) -> u64 {
        match self {
            Self::Arm64(r) => r.regs[0],
            Self::Arm32(r) => r.regs[0] as u64,
        }
    }

    pub fn ret_i32(&self) -> i32 {
        self.ret_val() as i32
    }

    /// Prepares a fresh register frame to invoke `func(args...)` with stack pointer `call_sp`
    /// and return address `return_addr`.
    pub fn prepare_call(&self, func: u64, return_addr: u64, call_sp: u64, args: &[u64]) -> Self {
        match *self {
            Self::Arm64(mut r) => {
                for (i, &val) in args.iter().take(6).enumerate() {
                    r.regs[i] = val;
                }
                r.regs[30] = return_addr;
                r.sp = call_sp & !15;
                r.pc = func;
                Self::Arm64(r)
            }
            Self::Arm32(mut r) => {
                for (i, &val) in args.iter().take(4).enumerate() {
                    r.regs[i] = val as u32;
                }
                r.regs[13] = (call_sp as u32) & !7;
                r.regs[14] = return_addr as u32;
                let thumb = (func & 1) != 0;
                r.regs[15] = (func & !1) as u32;
                // Clear ITSTATE bits [15:10] and [26:25]; set/clear Thumb bit [5].
                let mut cpsr = r.regs[16] & !((0x3f << 10) | (0x3 << 25));
                if thumb {
                    cpsr |= 1 << 5;
                } else {
                    cpsr &= !(1 << 5);
                }
                r.regs[16] = cpsr;
                Self::Arm32(r)
            }
        }
    }
}

pub fn ptrace_raw(
    req: libc::c_int,
    pid: libc::pid_t,
    addr: usize,
    data: usize,
) -> io::Result<libc::c_long> {
    let rc = unsafe {
        libc::ptrace(
            req as _,
            pid,
            addr as *mut libc::c_void,
            data as *mut libc::c_void,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

pub fn ptrace_seize(pid: libc::pid_t, options: usize) -> io::Result<()> {
    ptrace_raw(PTRACE_SEIZE, pid, 0, options).map(|_| ())
}

pub fn ptrace_setoptions(pid: libc::pid_t, options: usize) -> io::Result<()> {
    ptrace_raw(PTRACE_SETOPTIONS, pid, 0, options).map(|_| ())
}

pub fn ptrace_interrupt(pid: libc::pid_t) -> io::Result<()> {
    ptrace_raw(PTRACE_INTERRUPT, pid, 0, 0).map(|_| ())
}

pub fn ptrace_listen(pid: libc::pid_t) -> io::Result<()> {
    ptrace_raw(PTRACE_LISTEN, pid, 0, 0).map(|_| ())
}

pub fn ptrace_cont(pid: libc::pid_t, sig: i32) -> io::Result<()> {
    ptrace_raw(libc::PTRACE_CONT as libc::c_int, pid, 0, sig as usize).map(|_| ())
}

pub fn ptrace_detach(pid: libc::pid_t, sig: i32) -> io::Result<()> {
    ptrace_raw(libc::PTRACE_DETACH as libc::c_int, pid, 0, sig as usize).map(|_| ())
}

pub fn ptrace_geteventmsg(pid: libc::pid_t) -> io::Result<u64> {
    let mut msg: libc::c_ulong = 0;
    ptrace_raw(
        PTRACE_GETEVENTMSG,
        pid,
        0,
        (&mut msg as *mut libc::c_ulong) as usize,
    )?;
    Ok(msg as u64)
}

pub fn get_regs(pid: libc::pid_t, abi: Abi) -> io::Result<TargetRegs> {
    match abi {
        Abi::Arm64 => {
            let mut regs: Arm64Regs = unsafe { core::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: (&mut regs as *mut Arm64Regs).cast(),
                iov_len: core::mem::size_of::<Arm64Regs>(),
            };
            ptrace_raw(
                PTRACE_GETREGSET,
                pid,
                NT_PRSTATUS,
                (&mut iov as *mut libc::iovec) as usize,
            )?;
            if iov.iov_len != core::mem::size_of::<Arm64Regs>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected arm64 regset length",
                ));
            }
            Ok(TargetRegs::Arm64(regs))
        }
        Abi::Arm32 => {
            let mut regs: Arm32Regs = unsafe { core::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: (&mut regs as *mut Arm32Regs).cast(),
                iov_len: core::mem::size_of::<Arm32Regs>(),
            };
            ptrace_raw(
                PTRACE_GETREGSET,
                pid,
                NT_PRSTATUS,
                (&mut iov as *mut libc::iovec) as usize,
            )?;
            if iov.iov_len != core::mem::size_of::<Arm32Regs>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected arm32 regset length",
                ));
            }
            Ok(TargetRegs::Arm32(regs))
        }
    }
}

pub fn set_regs(pid: libc::pid_t, regs: &TargetRegs) -> io::Result<()> {
    match regs {
        TargetRegs::Arm64(r) => {
            let mut copy = *r;
            let mut iov = libc::iovec {
                iov_base: (&mut copy as *mut Arm64Regs).cast(),
                iov_len: core::mem::size_of::<Arm64Regs>(),
            };
            ptrace_raw(
                PTRACE_SETREGSET,
                pid,
                NT_PRSTATUS,
                (&mut iov as *mut libc::iovec) as usize,
            )
            .map(|_| ())
        }
        TargetRegs::Arm32(r) => {
            let mut copy = *r;
            let mut iov = libc::iovec {
                iov_base: (&mut copy as *mut Arm32Regs).cast(),
                iov_len: core::mem::size_of::<Arm32Regs>(),
            };
            ptrace_raw(
                PTRACE_SETREGSET,
                pid,
                NT_PRSTATUS,
                (&mut iov as *mut libc::iovec) as usize,
            )
            .map(|_| ())
        }
    }
}

fn clear_errno() {
    #[cfg(target_os = "android")]
    unsafe {
        *libc::__errno() = 0;
    }
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    unsafe {
        *libc::__errno_location() = 0;
    }
}

pub fn peek_word(pid: libc::pid_t, aligned_addr: u64) -> io::Result<libc::c_long> {
    clear_errno();
    let val = unsafe {
        libc::ptrace(
            libc::PTRACE_PEEKDATA as _,
            pid,
            aligned_addr as usize as *mut libc::c_void,
            core::ptr::null_mut::<libc::c_void>(),
        )
    };
    let err = io::Error::last_os_error();
    if val == -1 && err.raw_os_error().unwrap_or(0) != 0 {
        return Err(err);
    }
    Ok(val)
}

pub fn poke_word(pid: libc::pid_t, aligned_addr: u64, word: libc::c_long) -> io::Result<()> {
    ptrace_raw(
        libc::PTRACE_POKEDATA as libc::c_int,
        pid,
        aligned_addr as usize,
        word as usize,
    )
    .map(|_| ())
}

pub fn read_mem(pid: libc::pid_t, addr: u64, len: usize) -> io::Result<Vec<u8>> {
    let ws = core::mem::size_of::<libc::c_long>() as u64;
    let mut out = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        let cur = addr + off as u64;
        let aligned = cur & !(ws - 1);
        let word = peek_word(pid, aligned)?.to_ne_bytes();
        let start = (cur - aligned) as usize;
        let take = (word.len() - start).min(len - off);
        out[off..off + take].copy_from_slice(&word[start..start + take]);
        off += take;
    }
    Ok(out)
}

pub fn write_mem(pid: libc::pid_t, addr: u64, data: &[u8]) -> io::Result<()> {
    let ws = core::mem::size_of::<libc::c_long>() as u64;
    let mut off = 0usize;
    while off < data.len() {
        let cur = addr + off as u64;
        let aligned = cur & !(ws - 1);
        let start = (cur - aligned) as usize;
        let take = (ws as usize - start).min(data.len() - off);
        let mut word = if start != 0 || take != ws as usize {
            peek_word(pid, aligned)?.to_ne_bytes()
        } else {
            [0u8; core::mem::size_of::<libc::c_long>()]
        };
        word[start..start + take].copy_from_slice(&data[off..off + take]);
        poke_word(pid, aligned, libc::c_long::from_ne_bytes(word))?;
        off += take;
    }
    Ok(())
}
