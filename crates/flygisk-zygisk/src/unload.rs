//! Clean self-unload trampoline that calls `dlclose(self_handle)` and tail-jumps
//! into `libc::munmap(tramp_addr, page_size)` returning cleanly to ART.

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
use libc::{
    c_void, dlsym, mmap, mprotect, MAP_ANON, MAP_FAILED, MAP_PRIVATE, PROT_EXEC, PROT_READ,
    PROT_WRITE, RTLD_DEFAULT,
};
#[cfg(target_arch = "arm")]
use libc::c_int;
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
use std::sync::atomic::{AtomicUsize, Ordering};

#[repr(C)]
pub struct UnloadCtx {
    pub dlclose_fn: usize,
    pub self_handle: usize,
    pub munmap_fn: usize,
    pub tramp_addr: usize,
    pub tramp_size: usize,
    pub saved_lr: usize,
    pub tramp_ctx: usize,
}

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
static SAVED_SELF_HANDLE: AtomicUsize = AtomicUsize::new(0);
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
static SAVED_DLCLOSE_FN: AtomicUsize = AtomicUsize::new(0);
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
static SAVED_MUNMAP_FN: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
pub static mut FLYGISK_SAVED_LR: usize = 0;

#[no_mangle]
pub static mut FLYGISK_UNLOAD_CTX: UnloadCtx = UnloadCtx {
    dlclose_fn: 0,
    self_handle: 0,
    munmap_fn: 0,
    tramp_addr: 0,
    tramp_size: 0,
    saved_lr: 0,
    tramp_ctx: 0,
};

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
pub unsafe fn cache_self_unload_handles(self_handle: *mut c_void) {
    if !self_handle.is_null() {
        SAVED_SELF_HANDLE.store(self_handle as usize, Ordering::Release);
    }
    let dlclose_fn = dlsym(RTLD_DEFAULT, b"dlclose\0".as_ptr() as *const _);
    if !dlclose_fn.is_null() {
        SAVED_DLCLOSE_FN.store(dlclose_fn as usize, Ordering::Release);
    }
    let munmap_fn = dlsym(RTLD_DEFAULT, b"munmap\0".as_ptr() as *const _);
    if !munmap_fn.is_null() {
        SAVED_MUNMAP_FN.store(munmap_fn as usize, Ordering::Release);
    }
}

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".global flygisk_unload_tramp_start",
    ".hidden flygisk_unload_tramp_start",
    ".global flygisk_unload_tramp_end",
    ".hidden flygisk_unload_tramp_end",
    "flygisk_unload_tramp_start:",
    // Input: x0=dlclose, x1=self_handle, x2=munmap, x3=tramp_addr, x4=tramp_size, x5=saved_lr
    "stp x19, x20, [sp, #-32]!",
    "stp x21, x22, [sp, #16]",
    "mov x19, x2",
    "mov x20, x3",
    "mov x21, x4",
    "mov x22, x5",
    "mov x8, x0",
    "mov x0, x1",
    "blr x8",
    "mov x0, x20",
    "mov x1, x21",
    "mov x8, x19",
    "mov x30, x22",
    "ldp x21, x22, [sp, #16]",
    "ldp x19, x20, [sp], #32",
    "br x8",
    "flygisk_unload_tramp_end:",
);

#[cfg(target_arch = "arm")]
core::arch::global_asm!(
    ".syntax unified",
    ".arm",
    ".global flygisk_unload_tramp_start",
    ".hidden flygisk_unload_tramp_start",
    ".global flygisk_unload_tramp_end",
    ".hidden flygisk_unload_tramp_end",
    "flygisk_unload_tramp_start:",
    "push {{r4, r5, r6, r7, r8, lr}}",
    "mov r4, r0",
    "ldr r5, [r4, #0]",    // dlclose
    "ldr r0, [r4, #4]",    // self_handle
    "ldr r6, [r4, #8]",    // munmap
    "ldr r7, [r4, #12]",   // tramp_addr
    "ldr r8, [r4, #16]",   // tramp_size
    "ldr r4, [r4, #20]",   // saved_lr
    "blx r5",              // dlclose(self_handle) -> unmaps libflygisk.so
    "mov r0, r7",          // tramp_addr
    "mov r1, r8",          // tramp_size
    "mov r12, r6",         // munmap
    "mov r2, r4",          // saved_lr
    "pop {{r4, r5, r6, r7, r8, lr}}",
    "mov lr, r2",
    "bx r12",              // tail-jump into libc::munmap -> returns 0 directly to ART
    "flygisk_unload_tramp_end:",
);

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
extern "C" {
    static flygisk_unload_tramp_start: u8;
    static flygisk_unload_tramp_end: u8;
}

/// Arms the self-unload trampoline so the outer ASM return shim unloads `libflygisk.so`
/// and unmaps the trampoline via `libc::munmap` before returning to ART.
#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
pub unsafe fn arm_self_unload() -> Result<(), &'static str> {
    let saved_lr = FLYGISK_SAVED_LR;
    if saved_lr == 0 {
        return Err("saved_lr is zero");
    }

    let handle = SAVED_SELF_HANDLE.load(Ordering::Acquire);
    if handle == 0 {
        return Err("self handle not cached");
    }
    let dlclose_fn = SAVED_DLCLOSE_FN.load(Ordering::Acquire);
    let munmap_fn = SAVED_MUNMAP_FN.load(Ordering::Acquire);
    if dlclose_fn == 0 || munmap_fn == 0 {
        return Err("dlclose/munmap not cached");
    }

    let ps = {
        let p = libc::sysconf(libc::_SC_PAGESIZE);
        if p > 0 { p as usize } else { 4096 }
    };
    let start = &flygisk_unload_tramp_start as *const u8 as usize;
    let end = &flygisk_unload_tramp_end as *const u8 as usize;
    let code_len = end.saturating_sub(start);
    if code_len == 0 || code_len + 64 > ps {
        return Err("invalid trampoline size");
    }

    let page = mmap(
        core::ptr::null_mut(),
        ps,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANON,
        -1,
        0,
    );
    if page == MAP_FAILED || page.is_null() {
        return Err("mmap trampoline failed");
    }

    core::ptr::copy_nonoverlapping(start as *const u8, page as *mut u8, code_len);

    #[cfg(target_arch = "arm")]
    let tramp_ctx = {
        let ctx_off = (code_len + 15) & !15;
        let ctx_addr = page as usize + ctx_off;
        let ctx_ptr = ctx_addr as *mut u32;
        core::ptr::write(ctx_ptr.add(0), dlclose_fn as u32);
        core::ptr::write(ctx_ptr.add(1), handle as u32);
        core::ptr::write(ctx_ptr.add(2), munmap_fn as u32);
        core::ptr::write(ctx_ptr.add(3), page as u32);
        core::ptr::write(ctx_ptr.add(4), ps as u32);
        core::ptr::write(ctx_ptr.add(5), saved_lr as u32);
        ctx_addr
    };
    #[cfg(not(target_arch = "arm"))]
    let tramp_ctx: usize = 0;

    if mprotect(page, ps, PROT_READ | PROT_EXEC) != 0 {
        libc::munmap(page, ps);
        return Err("mprotect RX failed");
    }

    flush_icache(page as usize, page as usize + ps);

    FLYGISK_UNLOAD_CTX = UnloadCtx {
        dlclose_fn,
        self_handle: handle,
        munmap_fn,
        tramp_addr: page as usize,
        tramp_size: ps,
        saved_lr,
        tramp_ctx,
    };
    Ok(())
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
pub unsafe fn arm_self_unload() -> Result<(), &'static str> {
    Err("unsupported host arch")
}

#[cfg(target_arch = "aarch64")]
unsafe fn flush_icache(start: usize, end: usize) {
    let mut addr = start & !63;
    while addr < end {
        core::arch::asm!("dc cvau, {0}", in(reg) addr, options(nostack, preserves_flags));
        addr += 64;
    }
    core::arch::asm!("dsb ish", options(nostack, preserves_flags));
    let mut addr = start & !63;
    while addr < end {
        core::arch::asm!("ic ivau, {0}", in(reg) addr, options(nostack, preserves_flags));
        addr += 64;
    }
    core::arch::asm!("dsb ish", "isb", options(nostack, preserves_flags));
}

#[cfg(target_arch = "arm")]
unsafe fn flush_icache(start: usize, end: usize) {
    let _ = libc::syscall(0xf0002, start, end, 0 as c_int);
}

pub unsafe fn reset_unload_ctx() {
    FLYGISK_UNLOAD_CTX.tramp_addr = 0;
}
