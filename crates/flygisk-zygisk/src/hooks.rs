//! Zygote PLT/JNI hooking, module loading, Zygisk v1-v5 API dispatch, and clean teardown.

use crate::jni::{self, RegisterNativesFn, JNI_REGISTER_NATIVES, JNI_VTABLE_LEN};
use crate::umount;
use crate::unload;
use flygisk_abi::ipc::{
    connect_unix, recv_frame, send_frame, WireReader, WireWriter, BOOT_ABSTRACT_SOCK,
    EVENT_APP_DONE, EVENT_SERVER_DONE, EVENT_ZYGOTE_HOOKED, OP_CONNECT_COMPANION,
    OP_GET_MODULE_DIR, OP_GET_PROCESS_PLAN, OP_HELLO_ZYGOTE, OP_REPORT_EVENT, POLICY_DEBUG_LOG,
    POLICY_RESTORE_JNI, POLICY_RESTORE_PLT, POLICY_SELF_UNLOAD, POLICY_SKIP_INJECTION,
    POLICY_UMOUNT, STATUS_OK,
};
use flygisk_abi::zygisk::{
    ApiTable, ApiTableBase, ApiTableV1, ApiTableV2, ApiTableV4, AppSpecializeArgs, JBoolean,
    JClass, JInt, JIntArray, JLong, JObjectArray, JString, JniEnv, JniNativeMethod, ModuleAbi,
    ServerSpecializeArgs, ZygiskModuleEntryFn, OPT_DLCLOSE_MODULE_LIBRARY,
    OPT_FORCE_DENYLIST_UNMOUNT, PROCESS_ON_DENYLIST, ZYGISK_API_VERSION_1, ZYGISK_API_VERSION_2,
    ZYGISK_API_VERSION_4, ZYGISK_API_VERSION_5,
};
use flygisk_plt::hook;
use libc::{
    c_char, c_int, c_void, dev_t, dlclose, dlsym, ino_t, pid_t, CLONE_NEWNS, RTLD_DEFAULT,
    RTLD_LOCAL, RTLD_NOW,
};
use std::ffi::{CStr, CString};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

const ANDROID_DLEXT_USE_LIBRARY_FD: u64 = 0x10;
const LIBANDROID_RUNTIME_SUFFIX: &str = "/libandroid_runtime.so";
const START_REG_SYM: &str = "_ZN7android14AndroidRuntime8startRegEP7_JNIEnv";
const FORK_COMMON_SYM_PREFIX: &str = "_ZN7android6zygote10ForkCommonEP7_JNIEnv";
const DEFERRED_CHILD_SENTINEL: pid_t = -0x5a59_4701;

#[repr(C)]
struct AndroidDlExtInfo {
    flags: u64,
    reserved_addr: *mut c_void,
    reserved_size: usize,
    relro_fd: c_int,
    library_fd: c_int,
    library_fd_offset: i64,
    library_namespace: *mut c_void,
}

type AndroidDlopenExtFn =
    unsafe extern "C" fn(*const c_char, c_int, *const AndroidDlExtInfo) -> *mut c_void;
type StartRegFn = unsafe extern "C" fn(*mut JniEnv) -> c_int;
type ForkFn = unsafe extern "C" fn() -> pid_t;
type ForkCommonFn = unsafe extern "C" fn(usize, usize, usize, usize, usize, usize) -> pid_t;
type UnshareFn = unsafe extern "C" fn(c_int) -> c_int;
type SelinuxSetContextFn =
    unsafe extern "C" fn(u32, c_int, *const c_char, *const c_char) -> c_int;
type SpecApp15Fn = unsafe extern "C" fn(
    *mut JniEnv, JClass, JInt, JInt, JIntArray, JInt, JObjectArray, JInt,
    JString, JString, JBoolean, JString, JString, JBoolean,
    JObjectArray, JObjectArray, JBoolean,
);
type SpecApp16Fn = unsafe extern "C" fn(
    *mut JniEnv, JClass, JInt, JInt, JIntArray, JInt, JObjectArray, JInt,
    JString, JString, JBoolean, JString, JString, JBoolean,
    JObjectArray, JObjectArray, JBoolean, JBoolean,
);
type SpecApp17Fn = unsafe extern "C" fn(
    *mut JniEnv, JClass, JInt, JInt, JIntArray, JInt, JObjectArray, JInt,
    JString, JString, JBoolean, JString, JString, JBoolean,
    JObjectArray, JObjectArray, JBoolean, JBoolean, JBoolean,
);

#[derive(Clone)]
struct SavedZygoteMethod {
    cls_global: JClass,
    name: CString,
    sig: CString,
    orig_fn: *mut c_void,
    arity: usize,
}

struct ModuleEntry {
    index: u16,
    _id: String,
    dl_handle: *mut c_void,
    api_table: Box<ApiTable>,
    module_abi: *mut ModuleAbi,
    allow_unload: bool,
    force_umount: bool,
}

struct ChildState {
    env: *mut JniEnv,
    uid: u32,
    nice_name: String,
    app_data_dir: String,
    is_system_server: bool,
    is_child_zygote: bool,
    flags: u32,
    policy_bits: u32,
    ipc_fd: RawFd,
    modules: Vec<ModuleEntry>,
    exempted_fds: Vec<c_int>,
    umount_targets: Vec<String>,
    umounted: bool,
    pre_ran: bool,
    can_defer_specialize: bool,
    deferred_specialize: bool,
    app_args: *mut AppSpecializeArgs,
    server_args: *mut ServerSpecializeArgs,
}

struct GlobalRuntime {
    abi_bits: u8,
    debug_log: bool,
    sock_addr: Vec<u8>,
    orig_start_reg: Option<StartRegFn>,
    orig_register_natives: Option<RegisterNativesFn>,
    orig_fork: Option<ForkFn>,
    orig_fork_common: Option<ForkCommonFn>,
    orig_unshare: Option<UnshareFn>,
    orig_selinux_setcontext: Option<SelinuxSetContextFn>,
    saved_fork_app: Option<SavedZygoteMethod>,
    saved_spec_app: Option<SavedZygoteMethod>,
    saved_fork_server: Option<SavedZygoteMethod>,
    in_fork_specialize: bool,
    child: Option<ChildState>,
}

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static mut RUNTIME: Option<GlobalRuntime> = None;
static mut TEMP_JNI_VTABLE: [*const c_void; JNI_VTABLE_LEN] = [core::ptr::null(); JNI_VTABLE_LEN];

fn rt_mut() -> Option<&'static mut GlobalRuntime> {
    unsafe { (*core::ptr::addr_of_mut!(RUNTIME)).as_mut() }
}

fn debug_msg(msg: &str) {
    let enabled = rt_mut().map(|r| r.debug_log).unwrap_or(false);
    if !enabled {
        return;
    }
    unsafe {
        static mut LOG_FN: Option<
            unsafe extern "C" fn(c_int, *const c_char, *const c_char, ...) -> c_int,
        > = None;
        let log_slot = core::ptr::addr_of_mut!(LOG_FN);
        if (*log_slot).is_none() {
            let p = dlsym(RTLD_DEFAULT, b"__android_log_print\0".as_ptr() as *const _);
            if !p.is_null() {
                *log_slot = Some(core::mem::transmute(p));
            }
        }
        if let Some(f) = *log_slot {
            if let Ok(cmsg) = CString::new(msg) {
                let tag = b"Flygisk\0".as_ptr() as *const c_char;
                let fmt = b"%s\0".as_ptr() as *const c_char;
                let _ = f(4, tag, fmt, cmsg.as_ptr());
            }
        }
    }
}

/// Initializes Flygisk inside `zygote64` or `zygote` before `AndroidRuntime::start`.
pub unsafe fn init_in_zygote(
    abi_bits: u32,
    sock_addr: &[u8],
    debug_log: bool,
    send_hello: bool,
) -> c_int {
    if INITIALIZED.swap(true, Ordering::SeqCst) {
        return 0;
    }

    RUNTIME = Some(GlobalRuntime {
        abi_bits: abi_bits as u8,
        debug_log,
        sock_addr: sock_addr.to_vec(),
        orig_start_reg: None,
        orig_register_natives: None,
        orig_fork: None,
        orig_fork_common: None,
        orig_unshare: None,
        orig_selinux_setcontext: None,
        saved_fork_app: None,
        saved_spec_app: None,
        saved_fork_server: None,
        in_fork_specialize: false,
        child: None,
    });

    debug_msg("init_in_zygote starting");

    let Some(rt) = rt_mut() else {
        return -libc::EFAULT;
    };

    // Install PLT hooks on libandroid_runtime.so.
    match hook::install_internal_hook(
        LIBANDROID_RUNTIME_SUFFIX,
        START_REG_SYM,
        hook_start_reg as *mut c_void,
    ) {
        Ok(Some(orig)) => rt.orig_start_reg = Some(core::mem::transmute(orig)),
        _ => {
            debug_msg("failed to PLT-hook AndroidRuntime::startReg");
            return -libc::ENOENT;
        }
    }

    if let Ok(Some(orig)) = hook::install_internal_hook(
        LIBANDROID_RUNTIME_SUFFIX,
        "fork",
        hook_fork as *mut c_void,
    ) {
        rt.orig_fork = Some(core::mem::transmute(orig));
    } else {
        debug_msg("failed to PLT-hook fork in libandroid_runtime.so");
        return -libc::ENOENT;
    }

    if let Ok(Some(orig)) = hook::install_internal_hook_prefix(
        LIBANDROID_RUNTIME_SUFFIX,
        FORK_COMMON_SYM_PREFIX,
        hook_fork_common as *mut c_void,
    ) {
        rt.orig_fork_common = Some(core::mem::transmute(orig));
    }

    if let Ok(Some(orig)) = hook::install_internal_hook(
        LIBANDROID_RUNTIME_SUFFIX,
        "unshare",
        hook_unshare as *mut c_void,
    ) {
        rt.orig_unshare = Some(core::mem::transmute(orig));
    }

    if let Ok(Some(orig)) = hook::install_internal_hook(
        LIBANDROID_RUNTIME_SUFFIX,
        "selinux_android_setcontext",
        hook_selinux_setcontext as *mut c_void,
    ) {
        rt.orig_selinux_setcontext = Some(core::mem::transmute(orig));
    }

    // Notify flygiskd if not already sent by the NativeBridge constructor.
    if send_hello {
        if let Ok(fd) = connect_unix(&rt.sock_addr) {
            let mut w = WireWriter::new(OP_HELLO_ZYGOTE);
            w.push_u8(rt.abi_bits);
            w.push_i32(libc::getpid());
            let _ = send_frame(fd, &w.into_bytes(), &[]);
            let _ = recv_frame(fd, 256);
            libc::close(fd);
        }
    }

    debug_msg("init_in_zygote hooked libandroid_runtime.so");
    0
}

unsafe extern "C" fn hook_start_reg(env: *mut JniEnv) -> c_int {
    let Some(rt) = rt_mut() else {
        return -1;
    };
    let Some(orig_start_reg) = rt.orig_start_reg else {
        return -1;
    };

    let mut orig_vtable: *const *const c_void = core::ptr::null();
    if !env.is_null() && !(*env).is_null() {
        orig_vtable = *env;
        let vtable_ptr = core::ptr::addr_of_mut!(TEMP_JNI_VTABLE) as *mut *const c_void;
        core::ptr::copy_nonoverlapping(orig_vtable, vtable_ptr, JNI_VTABLE_LEN);
        rt.orig_register_natives = Some(core::mem::transmute(*vtable_ptr.add(JNI_REGISTER_NATIVES)));
        *vtable_ptr.add(JNI_REGISTER_NATIVES) = hook_register_natives as *const c_void;
        *env = vtable_ptr as *const *const c_void;
    }

    let rc = orig_start_reg(env);

    // Immediately restore untouched JNINativeInterface and startReg PLT slot.
    if !env.is_null() && !orig_vtable.is_null() {
        *env = orig_vtable;
    }
    hook::restore_internal_slot_by_orig(orig_start_reg as *mut c_void);

    // Notify daemon that Zygote JNI methods were hooked.
    if let Ok(fd) = connect_unix(&rt.sock_addr) {
        let mut w = WireWriter::new(OP_REPORT_EVENT);
        w.push_u8(EVENT_ZYGOTE_HOOKED);
        w.push_u32(0);
        w.push_i32(libc::getpid());
        w.push_u16(0);
        w.push_u8(0);
        w.push_u8(0);
        w.push_str16(if rt.abi_bits == 64 { "zygote64" } else { "zygote" });
        let _ = send_frame(fd, &w.into_bytes(), &[]);
        libc::close(fd);
    }

    rc
}

fn count_jni_params(sig: &str) -> usize {
    let Some(rest) = sig.strip_prefix('(') else {
        return 0;
    };
    let Some((params, _)) = rest.split_once(')') else {
        return 0;
    };
    let bytes = params.as_bytes();
    let mut i = 0;
    let mut count = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => {
                i += 1;
            }
            b'L' => {
                count += 1;
                while i < bytes.len() && bytes[i] != b';' {
                    i += 1;
                }
                i += 1;
            }
            _ => {
                count += 1;
                i += 1;
            }
        }
    }
    count
}

unsafe extern "C" fn hook_register_natives(
    env: *mut JniEnv,
    cls: JClass,
    methods: *const JniNativeMethod,
    n_methods: JInt,
) -> JInt {
    let Some(rt) = rt_mut() else {
        return -1;
    };
    let Some(orig_reg) = rt.orig_register_natives else {
        return -1;
    };
    if methods.is_null() || n_methods <= 0 {
        return orig_reg(env, cls, methods, n_methods);
    }

    let orig_slice = core::slice::from_raw_parts(methods, n_methods as usize);
    let mut patched: Vec<JniNativeMethod> = orig_slice.to_vec();
    let mut probe_target: Option<(*const c_char, *const c_char, *mut c_void)> = None;

    for m in patched.iter_mut() {
        if m.name.is_null() || m.signature.is_null() || m.fn_ptr.is_null() {
            continue;
        }
        let Ok(name) = CStr::from_ptr(m.name).to_str() else {
            continue;
        };
        let Ok(sig) = CStr::from_ptr(m.signature).to_str() else {
            continue;
        };
        match name {
            "nativeForkAndSpecialize" => {
                let arity = count_jni_params(sig);
                let replacement: Option<*mut c_void> = match arity {
                    17 => Some(shim_fork_app_17 as *mut c_void),
                    18 => Some(shim_fork_app_18 as *mut c_void),
                    19 => Some(shim_fork_app_19 as *mut c_void),
                    _ => None,
                };
                if let Some(rep) = replacement {
                    if let (Ok(cn), Ok(cs)) = (CString::new(name), CString::new(sig)) {
                        let gref = jni::new_global_ref(env, cls);
                        rt.saved_fork_app = Some(SavedZygoteMethod {
                            cls_global: gref,
                            name: cn,
                            sig: cs,
                            orig_fn: m.fn_ptr,
                            arity,
                        });
                        m.fn_ptr = rep;
                        probe_target = Some((m.name, m.signature, rep));
                    }
                }
            }
            "nativeSpecializeAppProcess" => {
                let arity = count_jni_params(sig);
                let replacement: Option<*mut c_void> = match arity {
                    15 => Some(shim_spec_app_15 as *mut c_void),
                    16 => Some(shim_spec_app_16 as *mut c_void),
                    17 => Some(shim_spec_app_17 as *mut c_void),
                    _ => None,
                };
                if let Some(rep) = replacement {
                    if let (Ok(cn), Ok(cs)) = (CString::new(name), CString::new(sig)) {
                        let gref = jni::new_global_ref(env, cls);
                        rt.saved_spec_app = Some(SavedZygoteMethod {
                            cls_global: gref,
                            name: cn,
                            sig: cs,
                            orig_fn: m.fn_ptr,
                            arity,
                        });
                        m.fn_ptr = rep;
                    }
                }
            }
            "nativeForkSystemServer" => {
                let arity = count_jni_params(sig);
                if arity == 7 {
                    if let (Ok(cn), Ok(cs)) = (CString::new(name), CString::new(sig)) {
                        let gref = jni::new_global_ref(env, cls);
                        rt.saved_fork_server = Some(SavedZygoteMethod {
                            cls_global: gref,
                            name: cn,
                            sig: cs,
                            orig_fn: m.fn_ptr,
                            arity: 7,
                        });
                        m.fn_ptr = rust_fork_server as *mut c_void;
                    }
                }
            }
            _ => {}
        }
    }

    let rc = orig_reg(env, cls, patched.as_ptr(), n_methods);
    if rc == 0 {
        if let Some((pname, psig, pfn)) = probe_target {
            jni::probe_art_jni_offset(env, cls, pname, psig, pfn);
        }
    }
    rc
}

// ============================================================================
// Outer ASM return shims: preserve SP untouched for all 15-19 JNI stack args,
// save caller LR into FLYGISK_SAVED_LR, and jump into the self-unload
// trampoline on return when armed in a specialized child process.
// ============================================================================

#[cfg(target_arch = "aarch64")]
macro_rules! define_shim {
    ($shim:ident, $rust_fn:ident) => {
        core::arch::global_asm!(
            concat!(".global ", stringify!($shim)),
            concat!(".hidden ", stringify!($shim)),
            concat!(stringify!($shim), ":"),
            "adrp x16, :got:FLYGISK_SAVED_LR",
            "ldr  x16, [x16, :got_lo12:FLYGISK_SAVED_LR]",
            "str  x30, [x16]",
            concat!("bl ", stringify!($rust_fn)),
            "adrp x16, :got:FLYGISK_UNLOAD_CTX",
            "ldr  x16, [x16, :got_lo12:FLYGISK_UNLOAD_CTX]",
            "ldr  x17, [x16, #24]", // tramp_addr
            "cbnz x17, 1f",
            "adrp x16, :got:FLYGISK_SAVED_LR",
            "ldr  x16, [x16, :got_lo12:FLYGISK_SAVED_LR]",
            "ldr  x30, [x16]",
            "ret",
            "1:",
            "str  xzr, [x16, #24]",
            "ldr  x0, [x16, #0]",   // dlclose_fn
            "ldr  x1, [x16, #8]",   // self_handle
            "ldr  x2, [x16, #16]",  // munmap_fn
            "mov  x3, x17",         // tramp_addr
            "ldr  x4, [x16, #32]",  // tramp_size
            "ldr  x5, [x16, #40]",  // saved_lr
            "br   x3",
        );
        extern "C" {
            fn $shim();
        }
    };
}

#[cfg(target_arch = "arm")]
macro_rules! define_shim {
    ($shim:ident, $rust_fn:ident) => {
        core::arch::global_asm!(
            ".syntax unified",
            ".arm",
            concat!(".global ", stringify!($shim)),
            concat!(".hidden ", stringify!($shim)),
            concat!(stringify!($shim), ":"),
            "ldr r12, 2f",
            "10: add r12, pc, r12",
            "ldr r12, [r12]",
            "str lr, [r12]",
            concat!("bl ", stringify!($rust_fn)),
            "ldr r12, 3f",
            "11: add r12, pc, r12",
            "ldr r12, [r12]",
            "ldr r3, [r12, #12]",   // tramp_addr
            "cmp r3, #0",
            "bne 1f",
            "ldr r12, 4f",
            "12: add r12, pc, r12",
            "ldr r12, [r12]",
            "ldr lr, [r12]",
            "bx  lr",
            "1:",
            "mov r2, #0",
            "str r2, [r12, #12]",
            "ldr r0, [r12, #24]",   // tramp_ctx inside trampoline page
            "bx  r3",
            ".align 2",
            "2: .word FLYGISK_SAVED_LR(GOT_PREL) + (. - 10b - 8)",
            "3: .word FLYGISK_UNLOAD_CTX(GOT_PREL) + (. - 11b - 8)",
            "4: .word FLYGISK_SAVED_LR(GOT_PREL) + (. - 12b - 8)",
        );
        extern "C" {
            fn $shim();
        }
    };
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
macro_rules! define_shim {
    ($shim:ident, $rust_fn:ident) => {
        unsafe extern "C" fn $shim() {}
    };
}

define_shim!(shim_fork_app_17, rust_fork_app_17);
define_shim!(shim_fork_app_18, rust_fork_app_18);
define_shim!(shim_fork_app_19, rust_fork_app_19);
define_shim!(shim_spec_app_15, rust_spec_app_15);
define_shim!(shim_spec_app_16, rust_spec_app_16);
define_shim!(shim_spec_app_17, rust_spec_app_17);

// ============================================================================
// Fork & Specialize hooks
// ============================================================================

fn can_defer_fork(has_fork_common: bool, spec_arity: Option<usize>, fork_arity: usize) -> bool {
    has_fork_common && fork_arity >= 2 && spec_arity == Some(fork_arity - 2)
}

unsafe extern "C" fn hook_fork() -> pid_t {
    let (orig_fork, in_spec, can_defer) = match rt_mut() {
        Some(rt) => (
            rt.orig_fork,
            rt.in_fork_specialize,
            rt.child.as_ref().is_some_and(|c| c.can_defer_specialize),
        ),
        None => (None, false, false),
    };
    let Some(orig_fork) = orig_fork else {
        return libc::fork();
    };

    let pid = orig_fork();
    if pid == 0 && in_spec && !can_defer {
        on_pre_specialize_in_child();
    }
    pid
}

unsafe extern "C" fn hook_fork_common(
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> pid_t {
    let orig = rt_mut().and_then(|rt| rt.orig_fork_common);
    let Some(orig) = orig else {
        return -1;
    };
    let pid = orig(a0, a1, a2, a3, a4, a5);
    if pid == 0 {
        if let Some(rt) = rt_mut() {
            if rt.in_fork_specialize {
                if let Some(c) = rt.child.as_mut() {
                    if !c.is_system_server && c.can_defer_specialize && !c.deferred_specialize {
                        c.deferred_specialize = true;
                        return DEFERRED_CHILD_SENTINEL;
                    }
                }
            }
        }
    }
    pid
}

unsafe fn run_fallback_umount(child: &mut ChildState, already_unshared: bool) {
    if child.umounted || !should_umount_child(child) {
        return;
    }
    let detached = if !child.umount_targets.is_empty() {
        umount::unmount_paths(&child.umount_targets, already_unshared)
    } else if child.modules.iter().any(|m| m.force_umount) {
        umount::unmount_module_mounts(already_unshared)
    } else {
        0
    };
    if detached > 0 {
        child.umounted = true;
    }
}

unsafe extern "C" fn hook_unshare(flags: c_int) -> c_int {
    let orig_unshare = rt_mut().and_then(|rt| rt.orig_unshare);
    let Some(orig_unshare) = orig_unshare else {
        return libc::unshare(flags);
    };
    let rc = orig_unshare(flags);
    if rc == 0 && (flags & CLONE_NEWNS) != 0 {
        if let Some(child) = rt_mut().and_then(|rt| rt.child.as_mut()) {
            run_fallback_umount(child, true);
        }
    }
    rc
}

unsafe extern "C" fn hook_selinux_setcontext(
    uid: u32,
    is_system_server: c_int,
    seinfo: *const c_char,
    name: *const c_char,
) -> c_int {
    let orig = if let Some(rt) = rt_mut() {
        if let Some(child) = rt.child.as_mut() {
            run_fallback_umount(child, false);
            // Ensure no privileged Flygisk IPC socket fd survives into untrusted_app.
            if child.ipc_fd >= 0 {
                libc::close(child.ipc_fd);
                child.ipc_fd = -1;
            }
        }
        rt.orig_selinux_setcontext
    } else {
        None
    };
    if let Some(orig) = orig {
        return orig(uid, is_system_server, seinfo, name);
    }
    0
}

fn should_umount_child(child: &ChildState) -> bool {
    if child.is_system_server || child.uid == 1000 {
        return false;
    }
    let any_force = child.modules.iter().any(|m| m.force_umount);
    any_force || (child.policy_bits & POLICY_UMOUNT) != 0
}

unsafe fn load_module_so_from_fd(id: &str, fd: RawFd) -> *mut c_void {
    let ext_fn_ptr = dlsym(RTLD_DEFAULT, b"android_dlopen_ext\0".as_ptr() as *const _);
    if ext_fn_ptr.is_null() {
        return core::ptr::null_mut();
    }
    let ext_fn: AndroidDlopenExtFn = core::mem::transmute(ext_fn_ptr);
    let ext = AndroidDlExtInfo {
        flags: ANDROID_DLEXT_USE_LIBRARY_FD,
        reserved_addr: core::ptr::null_mut(),
        reserved_size: 0,
        relro_fd: -1,
        library_fd: fd,
        library_fd_offset: 0,
        library_namespace: core::ptr::null_mut(),
    };
    let name = CString::new(format!("lib{id}.so")).unwrap_or_else(|_| CString::new("libmod.so").unwrap());
    ext_fn(name.as_ptr(), RTLD_NOW | RTLD_LOCAL, &ext)
}

unsafe fn connect_with_rediscovery(abi_bits: u8, cached_sock: &mut Vec<u8>) -> Option<RawFd> {
    if let Ok(fd) = connect_unix(cached_sock) {
        return Some(fd);
    }
    // Daemon may have restarted with a fresh randomized abstract socket; re-query boot socket.
    let boot_fd = connect_unix(BOOT_ABSTRACT_SOCK).ok()?;
    let mut w = WireWriter::new(OP_HELLO_ZYGOTE);
    w.push_u8(abi_bits);
    w.push_i32(libc::getppid());
    if send_frame(boot_fd, &w.into_bytes(), &[]).is_err() {
        libc::close(boot_fd);
        return None;
    }
    let resp = recv_frame(boot_fd, 1024);
    libc::close(boot_fd);
    let (payload, fds) = resp.ok()?;
    close_all_fds(&fds);
    let mut r = WireReader::new(&payload);
    if r.read_u8().ok()? != STATUS_OK {
        return None;
    }
    let _debug = r.read_u8().ok()?;
    let new_sock = r.read_str16().ok()?;
    if new_sock.is_empty() {
        return None;
    }
    *cached_sock = new_sock.into_bytes();
    connect_unix(cached_sock).ok()
}

unsafe fn on_pre_specialize_in_child() {
    let (abi_bits, uid, is_system_server, nice_name, app_data_dir, ipc_fd) = {
        let Some(rt) = rt_mut() else {
            return;
        };
        let Some(child) = rt.child.as_mut() else {
            return;
        };
        if child.pre_ran {
            return;
        }
        child.pre_ran = true;
        if child.is_child_zygote {
            child.policy_bits = POLICY_SELF_UNLOAD | POLICY_RESTORE_PLT | POLICY_RESTORE_JNI;
            return;
        }
        let abi = rt.abi_bits;
        let uid = child.uid;
        let is_srv = child.is_system_server;
        let nice = child.nice_name.clone();
        let data = child.app_data_dir.clone();
        let Some(fd) = connect_with_rediscovery(abi, &mut rt.sock_addr) else {
            debug_msg("child failed to connect to flygiskd");
            return;
        };
        if let Some(c) = rt.child.as_mut() {
            c.ipc_fd = fd;
        }
        (abi, uid, is_srv, nice, data, fd)
    };

    let mut w = WireWriter::new(OP_GET_PROCESS_PLAN);
    w.push_u8(abi_bits);
    w.push_u32(uid);
    w.push_i32(libc::getpid());
    w.push_u8(if is_system_server { 1 } else { 0 });
    w.push_str16(&nice_name);
    w.push_str16(&app_data_dir);

    if send_frame(ipc_fd, &w.into_bytes(), &[]).is_err() {
        return;
    }

    let Ok((resp, mut fds)) = recv_frame(ipc_fd, 65536) else {
        return;
    };
    let mut r = WireReader::new(&resp);
    let Ok(status) = r.read_u8() else {
        close_all_fds(&fds);
        return;
    };
    if status != STATUS_OK {
        close_all_fds(&fds);
        return;
    }
    let Ok(flags) = r.read_u32() else {
        close_all_fds(&fds);
        return;
    };
    let Ok(policy_bits) = r.read_u32() else {
        close_all_fds(&fds);
        return;
    };
    let Ok(mod_count) = r.read_u16() else {
        close_all_fds(&fds);
        return;
    };

    if let Some(rt) = rt_mut() {
        if (policy_bits & POLICY_DEBUG_LOG) != 0 {
            rt.debug_log = true;
        }
        if let Some(child) = rt.child.as_mut() {
            child.flags = flags;
            child.policy_bits = policy_bits;
        }
    }

    let mut specs: Vec<(u16, String)> = Vec::with_capacity(mod_count as usize);
    for _ in 0..mod_count {
        let Ok(idx) = r.read_u16() else { break };
        let Ok(id) = r.read_str16() else { break };
        specs.push((idx, id));
    }

    let mut umount_targets: Vec<String> = Vec::new();
    if let Ok(umount_count) = r.read_u16() {
        umount_targets.reserve(umount_count as usize);
        for _ in 0..umount_count {
            let Ok(path) = r.read_str16() else { break };
            if !path.is_empty() {
                umount_targets.push(path);
            }
        }
    }
    if let Some(child) = rt_mut().and_then(|rt| rt.child.as_mut()) {
        child.umount_targets = umount_targets;
    }

    while fds.len() < specs.len() {
        match recv_frame(ipc_fd, 256) {
            Ok((_, more_fds)) if !more_fds.is_empty() => fds.extend(more_fds),
            _ => break,
        }
    }

    let skip_inject = (policy_bits & POLICY_SKIP_INJECTION) != 0;
    if !skip_inject {
        for (i, (index, id)) in specs.into_iter().enumerate() {
            let Some(&fd) = fds.get(i) else {
                continue;
            };
            let handle = load_module_so_from_fd(&id, fd);
            libc::close(fd);
            fds[i] = -1;
            if handle.is_null() {
                debug_msg(&format!("android_dlopen_ext failed for module {id}"));
                continue;
            }

            let entry_sym = dlsym(handle, b"zygisk_module_entry\0".as_ptr() as *const _);
            if entry_sym.is_null() {
                dlclose(handle);
                continue;
            }

            let mut api_table = Box::new(ApiTable::empty());
            api_table.base = ApiTableBase {
                impl_: core::ptr::null_mut(),
                register_module: Some(api_register_module),
            };

            // Push entry and drop &mut GlobalRuntime BEFORE calling foreign entry_fn!
            let (api_ptr, env) = {
                let Some(child) = rt_mut().and_then(|rt| rt.child.as_mut()) else {
                    dlclose(handle);
                    continue;
                };
                let mod_slot_idx = child.modules.len();
                api_table.base.impl_ = (mod_slot_idx + 1) as *mut c_void;
                let api_ptr: *mut ApiTable = &mut *api_table;
                let env = child.env;
                child.modules.push(ModuleEntry {
                    index,
                    _id: id,
                    dl_handle: handle,
                    api_table,
                    module_abi: core::ptr::null_mut(),
                    allow_unload: false,
                    force_umount: false,
                });
                (api_ptr, env)
            };

            let entry_fn: ZygiskModuleEntryFn = core::mem::transmute(entry_sym);
            entry_fn(api_ptr, env);
        }
    }

    for fd in fds {
        if fd >= 0 {
            libc::close(fd);
        }
    }

    // Invoke preAppSpecialize / preServerSpecialize without holding &mut GlobalRuntime.
    let mod_len = rt_mut()
        .and_then(|rt| rt.child.as_ref())
        .map(|c| c.modules.len())
        .unwrap_or(0);
    for i in 0..mod_len {
        let call = {
            let Some(c) = rt_mut().and_then(|rt| rt.child.as_ref()) else {
                break;
            };
            let abi_ptr = c.modules[i].module_abi;
            if abi_ptr.is_null() {
                None
            } else {
                Some((abi_ptr, c.is_system_server, c.app_args, c.server_args))
            }
        };
        if let Some((abi_ptr, is_srv, app_args, server_args)) = call {
            let abi = &*abi_ptr;
            if is_srv {
                if let Some(f) = abi.pre_server_specialize {
                    f(abi.impl_, server_args);
                }
            } else {
                abi.pre_app(app_args);
            }
        }
    }

    if let Some(c) = rt_mut().and_then(|r| r.child.as_mut()) {
        if !c.exempted_fds.is_empty() && !c.is_system_server && !c.app_args.is_null() {
            let fds_ptr = (*c.app_args).fds_to_ignore;
            if !fds_ptr.is_null() {
                let updated = jni::append_fds_to_int_array(c.env, *fds_ptr, &c.exempted_fds);
                *fds_ptr = updated;
            }
        }

        let loaded_count = c
            .modules
            .iter()
            .filter(|m| !m.module_abi.is_null() && !m.allow_unload)
            .count() as u16;
        let will_self_unload = !c.is_system_server
            && (c.policy_bits & POLICY_SELF_UNLOAD) != 0
            && (c.policy_bits & POLICY_RESTORE_PLT) != 0
            && (c.policy_bits & POLICY_RESTORE_JNI) != 0
            && loaded_count == 0;
        let umount_planned = c.umounted
            || ((c.flags & PROCESS_ON_DENYLIST) != 0 && !c.is_system_server);
        if c.ipc_fd >= 0 {
            let mut ev = WireWriter::new(OP_REPORT_EVENT);
            ev.push_u8(if c.is_system_server {
                EVENT_SERVER_DONE
            } else {
                EVENT_APP_DONE
            });
            ev.push_u32(c.uid);
            ev.push_i32(libc::getpid());
            ev.push_u16(loaded_count);
            ev.push_u8(if will_self_unload { 1 } else { 0 });
            ev.push_u8(if umount_planned { 1 } else { 0 });
            ev.push_str16(&c.nice_name);
            let _ = send_frame(c.ipc_fd, &ev.into_bytes(), &[]);
            libc::close(c.ipc_fd);
            c.ipc_fd = -1;
        }
    }
}

unsafe fn on_post_specialize_in_child() {
    let mod_len = rt_mut()
        .and_then(|rt| rt.child.as_ref())
        .map(|c| c.modules.len())
        .unwrap_or(0);
    for i in 0..mod_len {
        let call = {
            let Some(c) = rt_mut().and_then(|rt| rt.child.as_ref()) else {
                break;
            };
            let abi_ptr = c.modules[i].module_abi;
            if abi_ptr.is_null() {
                None
            } else {
                Some((abi_ptr, c.is_system_server, c.app_args, c.server_args))
            }
        };
        if let Some((abi_ptr, is_srv, app_args, server_args)) = call {
            let abi = &*abi_ptr;
            if is_srv {
                if let Some(f) = abi.post_server_specialize {
                    f(abi.impl_, server_args);
                }
            } else {
                abi.post_app(app_args);
            }
        }
    }

    let Some(rt) = rt_mut() else {
        return;
    };
    let Some(mut child) = rt.child.take() else {
        return;
    };

    if child.ipc_fd >= 0 {
        libc::close(child.ipc_fd);
    }

    if !child.is_system_server
        && (child.is_child_zygote || (child.flags & PROCESS_ON_DENYLIST) != 0 || child.umounted)
    {
        umount::refresh_mntent_tls();
    }

    let plt_restored = if (child.policy_bits & POLICY_RESTORE_PLT) != 0 {
        hook::restore_all_internal_hooks()
    } else {
        false
    };

    let jni_restored = if (child.policy_bits & POLICY_RESTORE_JNI) != 0 && !child.env.is_null() {
        restore_zygote_jni_methods(rt, child.env)
    } else {
        false
    };

    let mut remaining_modules = 0usize;
    if let Ok(mut pending) = LEGACY_PLT_PENDING.lock() {
        *pending = LegacyPltState::default();
    }
    for mut m in child.modules {
        *m.api_table = ApiTable::empty();
        zeroize_string(&mut m._id);
        if m.allow_unload || m.module_abi.is_null() {
            if !m.dl_handle.is_null() {
                dlclose(m.dl_handle);
            }
        } else {
            Box::leak(m.api_table);
            remaining_modules += 1;
        }
    }

    let should_unload = !child.is_system_server
        && (child.policy_bits & POLICY_SELF_UNLOAD) != 0
        && plt_restored
        && jni_restored
        && remaining_modules == 0;

    for target in &mut child.umount_targets {
        zeroize_string(target);
    }
    zeroize_string(&mut child.app_data_dir);

    // Only self-unload when every Flygisk PLT and JNI hook was cleanly restored.
    if should_unload {
        zeroize_bytes(&mut rt.sock_addr);
        rt.sock_addr.clear();
        match unload::arm_self_unload() {
            Ok(()) => debug_msg(&format!("armed self-unload for {}", child.nice_name)),
            Err(reason) => debug_msg(&format!("self-unload skipped for {}: {reason}", child.nice_name)),
        }
    }
    zeroize_string(&mut child.nice_name);
}

fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(s: &mut String) {
    // SAFETY: writing zeroes leaves valid UTF-8 NUL bytes before clearing.
    unsafe { zeroize_bytes(s.as_bytes_mut()) };
    s.clear();
}

unsafe fn restore_zygote_jni_methods(rt: &mut GlobalRuntime, env: *mut JniEnv) -> bool {
    let mut all_ok = true;
    for slot in [
        rt.saved_fork_app.take(),
        rt.saved_spec_app.take(),
        rt.saved_fork_server.take(),
    ] {
        if let Some(saved) = slot {
            let method = JniNativeMethod {
                name: saved.name.as_ptr(),
                signature: saved.sig.as_ptr(),
                fn_ptr: saved.orig_fn,
            };
            let rc = jni::register_natives(env, saved.cls_global, &method, 1);
            if jni::exception_check(env) || rc != 0 {
                jni::exception_clear(env);
                all_ok = false;
            }
            jni::delete_global_ref(env, saved.cls_global);
        }
    }
    all_ok
}

fn close_all_fds(fds: &[RawFd]) {
    for &fd in fds {
        if fd >= 0 {
            unsafe { libc::close(fd) };
        }
    }
}

// ============================================================================
// Zygisk v1-v5 ApiTable callbacks
// ============================================================================

fn mod_index_from_impl(impl_ptr: *mut c_void) -> Option<usize> {
    let raw = impl_ptr as usize;
    raw.checked_sub(1)
}

unsafe extern "C" fn api_register_module(table: *mut ApiTable, module: *mut ModuleAbi) -> bool {
    if table.is_null() || module.is_null() {
        return false;
    }
    let ver = (*module).api_version;
    if !(ZYGISK_API_VERSION_1..=ZYGISK_API_VERSION_5).contains(&ver) {
        return false;
    }
    let Some(idx) = mod_index_from_impl((*table).base.impl_) else {
        return false;
    };
    let Some(child) = rt_mut().and_then(|r| r.child.as_mut()) else {
        return false;
    };
    let Some(entry) = child.modules.get_mut(idx) else {
        return false;
    };
    if !entry.module_abi.is_null() || !core::ptr::eq(&*entry.api_table, table) {
        return false;
    }
    configure_api_table(&mut *table, ver);
    entry.module_abi = module;
    true
}

unsafe fn configure_api_table(table: &mut ApiTable, version: libc::c_long) {
    let base = table.base;
    *table = ApiTable::empty();
    if version >= ZYGISK_API_VERSION_4 {
        table.v4 = ApiTableV4 {
            base,
            hook_jni_native_methods: Some(api_hook_jni_native_methods),
            plt_hook_register: Some(api_plt_hook_register),
            exempt_fd: Some(api_exempt_fd),
            plt_hook_commit: Some(api_plt_hook_commit),
            connect_companion: Some(api_connect_companion),
            set_option: Some(api_set_option),
            get_module_dir: Some(api_get_module_dir),
            get_flags: Some(api_get_flags),
        };
    } else {
        table.v2 = ApiTableV2 {
            v1: ApiTableV1 {
                base,
                hook_jni_native_methods: Some(api_hook_jni_native_methods),
                plt_hook_register: Some(api_legacy_plt_hook_register),
                plt_hook_exclude: Some(api_legacy_plt_hook_exclude),
                plt_hook_commit: Some(api_legacy_plt_hook_commit),
                connect_companion: Some(api_connect_companion),
                set_option: Some(api_set_option),
            },
            get_module_dir: (version >= ZYGISK_API_VERSION_2).then_some(api_get_module_dir),
            get_flags: (version >= ZYGISK_API_VERSION_2).then_some(api_get_flags),
        };
    }
}

unsafe extern "C" fn api_hook_jni_native_methods(
    env: *mut JniEnv,
    class_name: *const c_char,
    methods: *mut JniNativeMethod,
    num_methods: c_int,
) {
    jni::hook_jni_native_methods_impl(env, class_name, methods, num_methods);
}

unsafe extern "C" fn api_plt_hook_register(
    dev: dev_t,
    ino: ino_t,
    symbol: *const c_char,
    new_func: *mut c_void,
    old_func: *mut *mut c_void,
) {
    hook::plt_hook_register(dev, ino, symbol, new_func, old_func);
}

struct LegacyRegex(Box<libc::regex_t>);

// POSIX compiled regexes own their allocations and travel with the pending queue.
unsafe impl Send for LegacyRegex {}

impl LegacyRegex {
    unsafe fn compile(pattern: *const c_char) -> Option<Self> {
        if pattern.is_null() {
            return None;
        }
        let mut compiled = Box::new(core::mem::zeroed());
        if libc::regcomp(&mut *compiled, pattern, libc::REG_NOSUB) != 0 {
            return None;
        }
        Some(Self(compiled))
    }

    fn matches(&self, path: &CStr) -> bool {
        unsafe { libc::regexec(&*self.0, path.as_ptr(), 0, core::ptr::null_mut(), 0) == 0 }
    }
}

impl Drop for LegacyRegex {
    fn drop(&mut self) {
        unsafe { libc::regfree(&mut *self.0) }
    }
}

struct LegacyPltHook {
    regex: LegacyRegex,
    symbol: CString,
    replacement: usize,
    backup: usize,
}

#[derive(Default)]
struct LegacyPltState {
    hooks: Vec<LegacyPltHook>,
    exclusions: Vec<(LegacyRegex, Option<CString>)>,
}

static LEGACY_PLT_PENDING: Mutex<LegacyPltState> = Mutex::new(LegacyPltState {
    hooks: Vec::new(),
    exclusions: Vec::new(),
});

impl LegacyPltState {
    fn matching_files(&self, maps: &[flygisk_plt::maps::Mapping]) -> Vec<(usize, dev_t, ino_t)> {
        let mut matches = Vec::new();
        for map in maps {
            if map.file_offset != 0
                || !map.private
                || map.protection & libc::PROT_READ == 0
                || map.inode == 0
            {
                continue;
            }
            let Some(path) = map.path.as_deref().and_then(|p| CString::new(p).ok()) else {
                continue;
            };
            for (index, request) in self.hooks.iter().enumerate() {
                if !request.regex.matches(&path)
                    || self.exclusions.iter().any(|(regex, symbol)| {
                        regex.matches(&path)
                            && symbol
                                .as_ref()
                                .is_none_or(|s| s.as_bytes().is_empty() || *s == request.symbol)
                    })
                {
                    continue;
                }
                let target = (
                    index,
                    libc::makedev(map.device_major, map.device_minor),
                    map.inode as ino_t,
                );
                if !matches.contains(&target) {
                    matches.push(target);
                }
            }
        }
        matches
    }
}

unsafe extern "C" fn api_legacy_plt_hook_register(
    regex: *const c_char,
    symbol: *const c_char,
    replacement: *mut c_void,
    backup: *mut *mut c_void,
) {
    if symbol.is_null()
        || replacement.is_null()
        || rt_mut().and_then(|r| r.child.as_ref()).is_none()
    {
        return;
    }
    let Some(regex) = LegacyRegex::compile(regex) else {
        return;
    };
    if let Ok(mut pending) = LEGACY_PLT_PENDING.lock() {
        pending.hooks.push(LegacyPltHook {
            regex,
            symbol: CStr::from_ptr(symbol).to_owned(),
            replacement: replacement as usize,
            backup: backup as usize,
        });
    }
}

unsafe extern "C" fn api_legacy_plt_hook_exclude(regex: *const c_char, symbol: *const c_char) {
    if rt_mut().and_then(|r| r.child.as_ref()).is_none() {
        return;
    }
    let Some(regex) = LegacyRegex::compile(regex) else {
        return;
    };
    if let Ok(mut pending) = LEGACY_PLT_PENDING.lock() {
        pending.exclusions.push((
            regex,
            (!symbol.is_null()).then(|| CStr::from_ptr(symbol).to_owned()),
        ));
    }
}

unsafe extern "C" fn api_legacy_plt_hook_commit() -> bool {
    if rt_mut().and_then(|r| r.child.as_ref()).is_none() {
        return false;
    }
    let pending = match LEGACY_PLT_PENDING.lock() {
        Ok(mut pending) => core::mem::take(&mut *pending),
        Err(_) => return false,
    };
    let Ok(maps) = flygisk_plt::maps::self_maps() else {
        return false;
    };
    for (index, dev, ino) in pending.matching_files(&maps) {
        let request = &pending.hooks[index];
        hook::plt_hook_register(
            dev,
            ino,
            request.symbol.as_ptr(),
            request.replacement as *mut c_void,
            request.backup as *mut *mut c_void,
        );
    }
    hook::plt_hook_commit()
}

unsafe extern "C" fn api_exempt_fd(fd: c_int) -> bool {
    if fd < 0 {
        return false;
    }
    if let Some(child) = rt_mut().and_then(|r| r.child.as_mut()) {
        if !child.exempted_fds.contains(&fd) {
            child.exempted_fds.push(fd);
        }
        return true;
    }
    false
}

unsafe extern "C" fn api_plt_hook_commit() -> bool {
    hook::plt_hook_commit()
}

unsafe extern "C" fn api_connect_companion(impl_ptr: *mut c_void) -> c_int {
    let Some(idx) = mod_index_from_impl(impl_ptr) else {
        return -1;
    };
    let Some(rt) = rt_mut() else {
        return -1;
    };
    let Some(child) = rt.child.as_ref() else {
        return -1;
    };
    let Some(entry) = child.modules.get(idx) else {
        return -1;
    };
    if child.ipc_fd < 0 {
        return -1;
    }

    let mut w = WireWriter::new(OP_CONNECT_COMPANION);
    w.push_u8(rt.abi_bits);
    w.push_u16(entry.index);
    if send_frame(child.ipc_fd, &w.into_bytes(), &[]).is_err() {
        return -1;
    }
    let Ok((resp, fds)) = recv_frame(child.ipc_fd, 256) else {
        return -1;
    };
    if resp.first().copied() != Some(STATUS_OK) || fds.is_empty() {
        close_all_fds(&fds);
        return -1;
    }
    for &extra in &fds[1..] {
        libc::close(extra);
    }
    fds[0]
}

unsafe extern "C" fn api_set_option(impl_ptr: *mut c_void, opt: c_int) {
    let Some(idx) = mod_index_from_impl(impl_ptr) else {
        return;
    };
    let Some(child) = rt_mut().and_then(|r| r.child.as_mut()) else {
        return;
    };
    let Some(entry) = child.modules.get_mut(idx) else {
        return;
    };
    match opt {
        OPT_FORCE_DENYLIST_UNMOUNT => entry.force_umount = true,
        OPT_DLCLOSE_MODULE_LIBRARY => entry.allow_unload = true,
        _ => {}
    }
}

unsafe extern "C" fn api_get_module_dir(impl_ptr: *mut c_void) -> c_int {
    let Some(idx) = mod_index_from_impl(impl_ptr) else {
        return -1;
    };
    let Some(child) = rt_mut().and_then(|r| r.child.as_ref()) else {
        return -1;
    };
    let Some(entry) = child.modules.get(idx) else {
        return -1;
    };
    if child.ipc_fd < 0 {
        return -1;
    }

    let mut w = WireWriter::new(OP_GET_MODULE_DIR);
    w.push_u16(entry.index);
    if send_frame(child.ipc_fd, &w.into_bytes(), &[]).is_err() {
        return -1;
    }
    let Ok((resp, fds)) = recv_frame(child.ipc_fd, 256) else {
        return -1;
    };
    if resp.first().copied() != Some(STATUS_OK) || fds.is_empty() {
        close_all_fds(&fds);
        return -1;
    }
    for &extra in &fds[1..] {
        libc::close(extra);
    }
    fds[0]
}

unsafe extern "C" fn api_get_flags(_impl_ptr: *mut c_void) -> u32 {
    rt_mut()
        .and_then(|r| r.child.as_ref())
        .map(|c| c.flags)
        .unwrap_or(0)
}

// ============================================================================
// Zygote JNI trampoline implementations (Android 10-16 arities)
// ============================================================================

unsafe fn prepare_app_child(
    env: *mut JniEnv,
    uid: JInt,
    nice_name: JString,
    app_data_dir: JString,
    app_args: *mut AppSpecializeArgs,
    for_fork: bool,
    fork_arity: usize,
) -> Option<*mut c_void> {
    unload::reset_unload_ctx();
    let nice = jni::jstring_to_string(env, nice_name);
    let data_dir = jni::jstring_to_string(env, app_data_dir);
    let rt = rt_mut()?;
    let orig_ptr = if for_fork {
        rt.saved_fork_app.as_ref()?.orig_fn
    } else {
        rt.saved_spec_app.as_ref()?.orig_fn
    };
    let can_defer_specialize = for_fork
        && can_defer_fork(
            rt.orig_fork_common.is_some(),
            rt.saved_spec_app.as_ref().map(|s| s.arity),
            fork_arity,
        );
    let is_child_zygote = !app_args.is_null()
        && !(*app_args).is_child_zygote.is_null()
        && *(*app_args).is_child_zygote != 0;
    rt.child = Some(ChildState {
        env,
        uid: uid.max(0) as u32,
        nice_name: nice,
        app_data_dir: data_dir,
        is_system_server: false,
        is_child_zygote,
        flags: 0,
        policy_bits: 0,
        ipc_fd: -1,
        modules: Vec::new(),
        exempted_fds: Vec::new(),
        umount_targets: Vec::new(),
        umounted: false,
        pre_ran: false,
        can_defer_specialize,
        deferred_specialize: false,
        app_args,
        server_args: core::ptr::null_mut(),
    });
    if for_fork {
        rt.in_fork_specialize = true;
    }
    Some(orig_ptr)
}

unsafe fn take_deferred_specialize() -> Option<*mut c_void> {
    let rt = rt_mut()?;
    rt.in_fork_specialize = false;
    let c = rt.child.as_mut()?;
    if !c.deferred_specialize {
        return None;
    }
    c.deferred_specialize = false;
    rt.saved_spec_app.as_ref().map(|s| s.orig_fn)
}

unsafe fn finish_fork_call(pid: JInt) {
    if let Some(rt) = rt_mut() {
        rt.in_fork_specialize = false;
    }
    if pid == 0 {
        on_post_specialize_in_child();
    } else if let Some(rt) = rt_mut() {
        rt.child = None;
    }
}

#[no_mangle]
pub unsafe extern "C" fn rust_fork_app_17(
    env: *mut JniEnv,
    cls: JClass,
    mut uid: JInt,
    mut gid: JInt,
    mut gids: JIntArray,
    mut runtime_flags: JInt,
    mut rlimits: JObjectArray,
    mut mount_external: JInt,
    mut se_info: JString,
    mut nice_name: JString,
    fds_to_close: JIntArray,
    mut fds_to_ignore: JIntArray,
    mut is_child_zygote: JBoolean,
    mut instruction_set: JString,
    mut app_data_dir: JString,
    mut is_top_app: JBoolean,
    mut pkg_data_info_list: JObjectArray,
    mut whitelisted_data_info_list: JObjectArray,
    mut mount_data_dirs: JBoolean,
) -> JInt {
    let mut args = AppSpecializeArgs {
        uid: core::ptr::addr_of_mut!(uid),
        gid: core::ptr::addr_of_mut!(gid),
        gids: core::ptr::addr_of_mut!(gids),
        runtime_flags: core::ptr::addr_of_mut!(runtime_flags),
        rlimits: core::ptr::addr_of_mut!(rlimits),
        mount_external: core::ptr::addr_of_mut!(mount_external),
        se_info: core::ptr::addr_of_mut!(se_info),
        nice_name: core::ptr::addr_of_mut!(nice_name),
        instruction_set: core::ptr::addr_of_mut!(instruction_set),
        app_data_dir: core::ptr::addr_of_mut!(app_data_dir),
        fds_to_ignore: core::ptr::addr_of_mut!(fds_to_ignore),
        is_child_zygote: core::ptr::addr_of_mut!(is_child_zygote),
        is_top_app: core::ptr::addr_of_mut!(is_top_app),
        pkg_data_info_list: core::ptr::addr_of_mut!(pkg_data_info_list),
        whitelisted_data_info_list: core::ptr::addr_of_mut!(whitelisted_data_info_list),
        mount_data_dirs: core::ptr::addr_of_mut!(mount_data_dirs),
        mount_storage_dirs: core::ptr::null_mut(),
        mount_sysprop_overrides: core::ptr::null_mut(),
    };
    let Some(orig_ptr) = prepare_app_child(env, uid, nice_name, app_data_dir, &mut args, true, 17) else { return -1 };

    type OrigFn = unsafe extern "C" fn(
        *mut JniEnv, JClass, JInt, JInt, JIntArray, JInt, JObjectArray, JInt,
        JString, JString, JIntArray, JIntArray, JBoolean, JString, JString,
        JBoolean, JObjectArray, JObjectArray, JBoolean,
    ) -> JInt;
    let orig: OrigFn = core::mem::transmute(orig_ptr);
    let pid = orig(
        env, cls, uid, gid, gids, runtime_flags, rlimits, mount_external,
        se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote,
        instruction_set, app_data_dir, is_top_app, pkg_data_info_list,
        whitelisted_data_info_list, mount_data_dirs,
    );
    if pid == DEFERRED_CHILD_SENTINEL {
        if let Some(spec_orig_ptr) = take_deferred_specialize() {
            on_pre_specialize_in_child();
            let spec_orig: SpecApp15Fn = core::mem::transmute(spec_orig_ptr);
            spec_orig(
                env,
                cls,
                core::ptr::read(args.uid),
                core::ptr::read(args.gid),
                core::ptr::read(args.gids),
                core::ptr::read(args.runtime_flags),
                core::ptr::read(args.rlimits),
                core::ptr::read(args.mount_external),
                core::ptr::read(args.se_info),
                core::ptr::read(args.nice_name),
                core::ptr::read(args.is_child_zygote),
                core::ptr::read(args.instruction_set),
                core::ptr::read(args.app_data_dir),
                core::ptr::read(args.is_top_app),
                core::ptr::read(args.pkg_data_info_list),
                core::ptr::read(args.whitelisted_data_info_list),
                core::ptr::read(args.mount_data_dirs),
            );
            on_post_specialize_in_child();
            return 0;
        }
    }
    finish_fork_call(pid);
    pid
}

#[no_mangle]
pub unsafe extern "C" fn rust_fork_app_18(
    env: *mut JniEnv,
    cls: JClass,
    mut uid: JInt,
    mut gid: JInt,
    mut gids: JIntArray,
    mut runtime_flags: JInt,
    mut rlimits: JObjectArray,
    mut mount_external: JInt,
    mut se_info: JString,
    mut nice_name: JString,
    fds_to_close: JIntArray,
    mut fds_to_ignore: JIntArray,
    mut is_child_zygote: JBoolean,
    mut instruction_set: JString,
    mut app_data_dir: JString,
    mut is_top_app: JBoolean,
    mut pkg_data_info_list: JObjectArray,
    mut whitelisted_data_info_list: JObjectArray,
    mut mount_data_dirs: JBoolean,
    mut mount_storage_dirs: JBoolean,
) -> JInt {
    let mut args = AppSpecializeArgs {
        uid: core::ptr::addr_of_mut!(uid),
        gid: core::ptr::addr_of_mut!(gid),
        gids: core::ptr::addr_of_mut!(gids),
        runtime_flags: core::ptr::addr_of_mut!(runtime_flags),
        rlimits: core::ptr::addr_of_mut!(rlimits),
        mount_external: core::ptr::addr_of_mut!(mount_external),
        se_info: core::ptr::addr_of_mut!(se_info),
        nice_name: core::ptr::addr_of_mut!(nice_name),
        instruction_set: core::ptr::addr_of_mut!(instruction_set),
        app_data_dir: core::ptr::addr_of_mut!(app_data_dir),
        fds_to_ignore: core::ptr::addr_of_mut!(fds_to_ignore),
        is_child_zygote: core::ptr::addr_of_mut!(is_child_zygote),
        is_top_app: core::ptr::addr_of_mut!(is_top_app),
        pkg_data_info_list: core::ptr::addr_of_mut!(pkg_data_info_list),
        whitelisted_data_info_list: core::ptr::addr_of_mut!(whitelisted_data_info_list),
        mount_data_dirs: core::ptr::addr_of_mut!(mount_data_dirs),
        mount_storage_dirs: core::ptr::addr_of_mut!(mount_storage_dirs),
        mount_sysprop_overrides: core::ptr::null_mut(),
    };
    let Some(orig_ptr) = prepare_app_child(env, uid, nice_name, app_data_dir, &mut args, true, 18) else { return -1 };

    type OrigFn = unsafe extern "C" fn(
        *mut JniEnv, JClass, JInt, JInt, JIntArray, JInt, JObjectArray, JInt,
        JString, JString, JIntArray, JIntArray, JBoolean, JString, JString,
        JBoolean, JObjectArray, JObjectArray, JBoolean, JBoolean,
    ) -> JInt;
    let orig: OrigFn = core::mem::transmute(orig_ptr);
    let pid = orig(
        env, cls, uid, gid, gids, runtime_flags, rlimits, mount_external,
        se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote,
        instruction_set, app_data_dir, is_top_app, pkg_data_info_list,
        whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs,
    );
    if pid == DEFERRED_CHILD_SENTINEL {
        if let Some(spec_orig_ptr) = take_deferred_specialize() {
            on_pre_specialize_in_child();
            let spec_orig: SpecApp16Fn = core::mem::transmute(spec_orig_ptr);
            spec_orig(
                env,
                cls,
                core::ptr::read(args.uid),
                core::ptr::read(args.gid),
                core::ptr::read(args.gids),
                core::ptr::read(args.runtime_flags),
                core::ptr::read(args.rlimits),
                core::ptr::read(args.mount_external),
                core::ptr::read(args.se_info),
                core::ptr::read(args.nice_name),
                core::ptr::read(args.is_child_zygote),
                core::ptr::read(args.instruction_set),
                core::ptr::read(args.app_data_dir),
                core::ptr::read(args.is_top_app),
                core::ptr::read(args.pkg_data_info_list),
                core::ptr::read(args.whitelisted_data_info_list),
                core::ptr::read(args.mount_data_dirs),
                core::ptr::read(args.mount_storage_dirs),
            );
            on_post_specialize_in_child();
            return 0;
        }
    }
    finish_fork_call(pid);
    pid
}

#[no_mangle]
pub unsafe extern "C" fn rust_fork_app_19(
    env: *mut JniEnv,
    cls: JClass,
    mut uid: JInt,
    mut gid: JInt,
    mut gids: JIntArray,
    mut runtime_flags: JInt,
    mut rlimits: JObjectArray,
    mut mount_external: JInt,
    mut se_info: JString,
    mut nice_name: JString,
    fds_to_close: JIntArray,
    mut fds_to_ignore: JIntArray,
    mut is_child_zygote: JBoolean,
    mut instruction_set: JString,
    mut app_data_dir: JString,
    mut is_top_app: JBoolean,
    mut pkg_data_info_list: JObjectArray,
    mut whitelisted_data_info_list: JObjectArray,
    mut mount_data_dirs: JBoolean,
    mut mount_storage_dirs: JBoolean,
    mut mount_sysprop_overrides: JBoolean,
) -> JInt {
    let mut args = AppSpecializeArgs {
        uid: core::ptr::addr_of_mut!(uid),
        gid: core::ptr::addr_of_mut!(gid),
        gids: core::ptr::addr_of_mut!(gids),
        runtime_flags: core::ptr::addr_of_mut!(runtime_flags),
        rlimits: core::ptr::addr_of_mut!(rlimits),
        mount_external: core::ptr::addr_of_mut!(mount_external),
        se_info: core::ptr::addr_of_mut!(se_info),
        nice_name: core::ptr::addr_of_mut!(nice_name),
        instruction_set: core::ptr::addr_of_mut!(instruction_set),
        app_data_dir: core::ptr::addr_of_mut!(app_data_dir),
        fds_to_ignore: core::ptr::addr_of_mut!(fds_to_ignore),
        is_child_zygote: core::ptr::addr_of_mut!(is_child_zygote),
        is_top_app: core::ptr::addr_of_mut!(is_top_app),
        pkg_data_info_list: core::ptr::addr_of_mut!(pkg_data_info_list),
        whitelisted_data_info_list: core::ptr::addr_of_mut!(whitelisted_data_info_list),
        mount_data_dirs: core::ptr::addr_of_mut!(mount_data_dirs),
        mount_storage_dirs: core::ptr::addr_of_mut!(mount_storage_dirs),
        mount_sysprop_overrides: core::ptr::addr_of_mut!(mount_sysprop_overrides),
    };
    let Some(orig_ptr) = prepare_app_child(env, uid, nice_name, app_data_dir, &mut args, true, 19) else { return -1 };

    type OrigFn = unsafe extern "C" fn(
        *mut JniEnv, JClass, JInt, JInt, JIntArray, JInt, JObjectArray, JInt,
        JString, JString, JIntArray, JIntArray, JBoolean, JString, JString,
        JBoolean, JObjectArray, JObjectArray, JBoolean, JBoolean, JBoolean,
    ) -> JInt;
    let orig: OrigFn = core::mem::transmute(orig_ptr);
    let pid = orig(
        env, cls, uid, gid, gids, runtime_flags, rlimits, mount_external,
        se_info, nice_name, fds_to_close, fds_to_ignore, is_child_zygote,
        instruction_set, app_data_dir, is_top_app, pkg_data_info_list,
        whitelisted_data_info_list, mount_data_dirs, mount_storage_dirs,
        mount_sysprop_overrides,
    );
    if pid == DEFERRED_CHILD_SENTINEL {
        if let Some(spec_orig_ptr) = take_deferred_specialize() {
            on_pre_specialize_in_child();
            let spec_orig: SpecApp17Fn = core::mem::transmute(spec_orig_ptr);
            spec_orig(
                env,
                cls,
                core::ptr::read(args.uid),
                core::ptr::read(args.gid),
                core::ptr::read(args.gids),
                core::ptr::read(args.runtime_flags),
                core::ptr::read(args.rlimits),
                core::ptr::read(args.mount_external),
                core::ptr::read(args.se_info),
                core::ptr::read(args.nice_name),
                core::ptr::read(args.is_child_zygote),
                core::ptr::read(args.instruction_set),
                core::ptr::read(args.app_data_dir),
                core::ptr::read(args.is_top_app),
                core::ptr::read(args.pkg_data_info_list),
                core::ptr::read(args.whitelisted_data_info_list),
                core::ptr::read(args.mount_data_dirs),
                core::ptr::read(args.mount_storage_dirs),
                core::ptr::read(args.mount_sysprop_overrides),
            );
            on_post_specialize_in_child();
            return 0;
        }
    }
    finish_fork_call(pid);
    pid
}

#[no_mangle]
pub unsafe extern "C" fn rust_spec_app_15(
    env: *mut JniEnv,
    cls: JClass,
    mut uid: JInt,
    mut gid: JInt,
    mut gids: JIntArray,
    mut runtime_flags: JInt,
    mut rlimits: JObjectArray,
    mut mount_external: JInt,
    mut se_info: JString,
    mut nice_name: JString,
    mut is_child_zygote: JBoolean,
    mut instruction_set: JString,
    mut app_data_dir: JString,
    mut is_top_app: JBoolean,
    mut pkg_data_info_list: JObjectArray,
    mut whitelisted_data_info_list: JObjectArray,
    mut mount_data_dirs: JBoolean,
) {
    let mut args = AppSpecializeArgs {
        uid: core::ptr::addr_of_mut!(uid),
        gid: core::ptr::addr_of_mut!(gid),
        gids: core::ptr::addr_of_mut!(gids),
        runtime_flags: core::ptr::addr_of_mut!(runtime_flags),
        rlimits: core::ptr::addr_of_mut!(rlimits),
        mount_external: core::ptr::addr_of_mut!(mount_external),
        se_info: core::ptr::addr_of_mut!(se_info),
        nice_name: core::ptr::addr_of_mut!(nice_name),
        instruction_set: core::ptr::addr_of_mut!(instruction_set),
        app_data_dir: core::ptr::addr_of_mut!(app_data_dir),
        fds_to_ignore: core::ptr::null_mut(),
        is_child_zygote: core::ptr::addr_of_mut!(is_child_zygote),
        is_top_app: core::ptr::addr_of_mut!(is_top_app),
        pkg_data_info_list: core::ptr::addr_of_mut!(pkg_data_info_list),
        whitelisted_data_info_list: core::ptr::addr_of_mut!(whitelisted_data_info_list),
        mount_data_dirs: core::ptr::addr_of_mut!(mount_data_dirs),
        mount_storage_dirs: core::ptr::null_mut(),
        mount_sysprop_overrides: core::ptr::null_mut(),
    };
    let Some(orig_ptr) = prepare_app_child(env, uid, nice_name, app_data_dir, &mut args, false, 0) else { return };
    on_pre_specialize_in_child();

    let orig: SpecApp15Fn = core::mem::transmute(orig_ptr);
    orig(
        env,
        cls,
        core::ptr::read(args.uid),
        core::ptr::read(args.gid),
        core::ptr::read(args.gids),
        core::ptr::read(args.runtime_flags),
        core::ptr::read(args.rlimits),
        core::ptr::read(args.mount_external),
        core::ptr::read(args.se_info),
        core::ptr::read(args.nice_name),
        core::ptr::read(args.is_child_zygote),
        core::ptr::read(args.instruction_set),
        core::ptr::read(args.app_data_dir),
        core::ptr::read(args.is_top_app),
        core::ptr::read(args.pkg_data_info_list),
        core::ptr::read(args.whitelisted_data_info_list),
        core::ptr::read(args.mount_data_dirs),
    );
    on_post_specialize_in_child();
}

#[no_mangle]
pub unsafe extern "C" fn rust_spec_app_16(
    env: *mut JniEnv,
    cls: JClass,
    mut uid: JInt,
    mut gid: JInt,
    mut gids: JIntArray,
    mut runtime_flags: JInt,
    mut rlimits: JObjectArray,
    mut mount_external: JInt,
    mut se_info: JString,
    mut nice_name: JString,
    mut is_child_zygote: JBoolean,
    mut instruction_set: JString,
    mut app_data_dir: JString,
    mut is_top_app: JBoolean,
    mut pkg_data_info_list: JObjectArray,
    mut whitelisted_data_info_list: JObjectArray,
    mut mount_data_dirs: JBoolean,
    mut mount_storage_dirs: JBoolean,
) {
    let mut args = AppSpecializeArgs {
        uid: core::ptr::addr_of_mut!(uid),
        gid: core::ptr::addr_of_mut!(gid),
        gids: core::ptr::addr_of_mut!(gids),
        runtime_flags: core::ptr::addr_of_mut!(runtime_flags),
        rlimits: core::ptr::addr_of_mut!(rlimits),
        mount_external: core::ptr::addr_of_mut!(mount_external),
        se_info: core::ptr::addr_of_mut!(se_info),
        nice_name: core::ptr::addr_of_mut!(nice_name),
        instruction_set: core::ptr::addr_of_mut!(instruction_set),
        app_data_dir: core::ptr::addr_of_mut!(app_data_dir),
        fds_to_ignore: core::ptr::null_mut(),
        is_child_zygote: core::ptr::addr_of_mut!(is_child_zygote),
        is_top_app: core::ptr::addr_of_mut!(is_top_app),
        pkg_data_info_list: core::ptr::addr_of_mut!(pkg_data_info_list),
        whitelisted_data_info_list: core::ptr::addr_of_mut!(whitelisted_data_info_list),
        mount_data_dirs: core::ptr::addr_of_mut!(mount_data_dirs),
        mount_storage_dirs: core::ptr::addr_of_mut!(mount_storage_dirs),
        mount_sysprop_overrides: core::ptr::null_mut(),
    };
    let Some(orig_ptr) = prepare_app_child(env, uid, nice_name, app_data_dir, &mut args, false, 0) else { return };
    on_pre_specialize_in_child();

    let orig: SpecApp16Fn = core::mem::transmute(orig_ptr);
    orig(
        env,
        cls,
        core::ptr::read(args.uid),
        core::ptr::read(args.gid),
        core::ptr::read(args.gids),
        core::ptr::read(args.runtime_flags),
        core::ptr::read(args.rlimits),
        core::ptr::read(args.mount_external),
        core::ptr::read(args.se_info),
        core::ptr::read(args.nice_name),
        core::ptr::read(args.is_child_zygote),
        core::ptr::read(args.instruction_set),
        core::ptr::read(args.app_data_dir),
        core::ptr::read(args.is_top_app),
        core::ptr::read(args.pkg_data_info_list),
        core::ptr::read(args.whitelisted_data_info_list),
        core::ptr::read(args.mount_data_dirs),
        core::ptr::read(args.mount_storage_dirs),
    );
    on_post_specialize_in_child();
}

#[no_mangle]
pub unsafe extern "C" fn rust_spec_app_17(
    env: *mut JniEnv,
    cls: JClass,
    mut uid: JInt,
    mut gid: JInt,
    mut gids: JIntArray,
    mut runtime_flags: JInt,
    mut rlimits: JObjectArray,
    mut mount_external: JInt,
    mut se_info: JString,
    mut nice_name: JString,
    mut is_child_zygote: JBoolean,
    mut instruction_set: JString,
    mut app_data_dir: JString,
    mut is_top_app: JBoolean,
    mut pkg_data_info_list: JObjectArray,
    mut whitelisted_data_info_list: JObjectArray,
    mut mount_data_dirs: JBoolean,
    mut mount_storage_dirs: JBoolean,
    mut mount_sysprop_overrides: JBoolean,
) {
    let mut args = AppSpecializeArgs {
        uid: core::ptr::addr_of_mut!(uid),
        gid: core::ptr::addr_of_mut!(gid),
        gids: core::ptr::addr_of_mut!(gids),
        runtime_flags: core::ptr::addr_of_mut!(runtime_flags),
        rlimits: core::ptr::addr_of_mut!(rlimits),
        mount_external: core::ptr::addr_of_mut!(mount_external),
        se_info: core::ptr::addr_of_mut!(se_info),
        nice_name: core::ptr::addr_of_mut!(nice_name),
        instruction_set: core::ptr::addr_of_mut!(instruction_set),
        app_data_dir: core::ptr::addr_of_mut!(app_data_dir),
        fds_to_ignore: core::ptr::null_mut(),
        is_child_zygote: core::ptr::addr_of_mut!(is_child_zygote),
        is_top_app: core::ptr::addr_of_mut!(is_top_app),
        pkg_data_info_list: core::ptr::addr_of_mut!(pkg_data_info_list),
        whitelisted_data_info_list: core::ptr::addr_of_mut!(whitelisted_data_info_list),
        mount_data_dirs: core::ptr::addr_of_mut!(mount_data_dirs),
        mount_storage_dirs: core::ptr::addr_of_mut!(mount_storage_dirs),
        mount_sysprop_overrides: core::ptr::addr_of_mut!(mount_sysprop_overrides),
    };
    let Some(orig_ptr) = prepare_app_child(env, uid, nice_name, app_data_dir, &mut args, false, 0) else { return };
    on_pre_specialize_in_child();

    let orig: SpecApp17Fn = core::mem::transmute(orig_ptr);
    orig(
        env,
        cls,
        core::ptr::read(args.uid),
        core::ptr::read(args.gid),
        core::ptr::read(args.gids),
        core::ptr::read(args.runtime_flags),
        core::ptr::read(args.rlimits),
        core::ptr::read(args.mount_external),
        core::ptr::read(args.se_info),
        core::ptr::read(args.nice_name),
        core::ptr::read(args.is_child_zygote),
        core::ptr::read(args.instruction_set),
        core::ptr::read(args.app_data_dir),
        core::ptr::read(args.is_top_app),
        core::ptr::read(args.pkg_data_info_list),
        core::ptr::read(args.whitelisted_data_info_list),
        core::ptr::read(args.mount_data_dirs),
        core::ptr::read(args.mount_storage_dirs),
        core::ptr::read(args.mount_sysprop_overrides),
    );
    on_post_specialize_in_child();
}

#[no_mangle]
pub unsafe extern "C" fn rust_fork_server(
    env: *mut JniEnv,
    cls: JClass,
    mut uid: JInt,
    mut gid: JInt,
    mut gids: JIntArray,
    mut runtime_flags: JInt,
    rlimits: JObjectArray,
    mut permitted_capabilities: JLong,
    mut effective_capabilities: JLong,
) -> JInt {
    let mut args = ServerSpecializeArgs {
        uid: &mut uid,
        gid: &mut gid,
        gids: &mut gids,
        runtime_flags: &mut runtime_flags,
        permitted_capabilities: &mut permitted_capabilities,
        effective_capabilities: &mut effective_capabilities,
    };
    let orig_ptr = {
        let Some(rt) = rt_mut() else { return -1 };
        let Some(orig_ptr) = rt.saved_fork_server.as_ref().map(|s| s.orig_fn) else { return -1 };
        unload::reset_unload_ctx();
        rt.child = Some(ChildState {
            env,
            uid: uid.max(0) as u32,
            nice_name: "system_server".to_string(),
            app_data_dir: String::new(),
            is_system_server: true,
            is_child_zygote: false,
            flags: 0,
            policy_bits: 0,
            ipc_fd: -1,
            modules: Vec::new(),
            exempted_fds: Vec::new(),
            umount_targets: Vec::new(),
            umounted: false,
            pre_ran: false,
            can_defer_specialize: false,
            deferred_specialize: false,
            app_args: core::ptr::null_mut(),
            server_args: &mut args,
        });
        rt.in_fork_specialize = true;
        orig_ptr
    };

    type OrigFn = unsafe extern "C" fn(
        *mut JniEnv, JClass, JInt, JInt, JIntArray, JInt, JObjectArray, JLong, JLong,
    ) -> JInt;
    let orig: OrigFn = core::mem::transmute(orig_ptr);
    let pid = orig(
        env, cls, uid, gid, gids, runtime_flags, rlimits,
        permitted_capabilities, effective_capabilities,
    );
    finish_fork_call(pid);
    pid
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_android14_zygote_signatures() {
        assert_eq!(
            count_jni_params("(II[II[[IILjava/lang/String;Ljava/lang/String;[I[IZLjava/lang/String;Ljava/lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZ)I"),
            18
        );
        assert_eq!(
            count_jni_params("(II[II[[IILjava/lang/String;Ljava/lang/String;ZLjava/lang/String;Ljava/lang/String;Z[Ljava/lang/String;[Ljava/lang/String;ZZ)V"),
            16
        );
        assert_eq!(count_jni_params("(II[II[[IJJ)I"), 7);
    }

    #[test]
    fn defer_fork_requires_fork_common_and_matching_specialize_arity() {
        assert!(can_defer_fork(true, Some(15), 17));
        assert!(can_defer_fork(true, Some(16), 18));
        assert!(can_defer_fork(true, Some(17), 19));
        assert!(!can_defer_fork(false, Some(16), 18));
        assert!(!can_defer_fork(true, None, 18));
        assert!(!can_defer_fork(true, Some(15), 18));
        assert!(!can_defer_fork(true, Some(0), 1));
    }

    #[test]
    fn zeroize_wipes_heap_buffer_bytes() {
        let mut s = String::from("\0flygisk-deadbeef");
        let ptr = s.as_ptr();
        let len = s.len();
        zeroize_string(&mut s);
        assert!(s.is_empty());
        // Capacity is retained after clear(), so inspecting the backing allocation verifies zeroing.
        let backing = unsafe { core::slice::from_raw_parts(ptr, len) };
        assert!(backing.iter().all(|&b| b == 0));
    }

    #[test]
    fn api_tables_select_legacy_slots_and_versioned_callbacks() {
        for version in 1..=5 {
            let mut table = ApiTable::empty();
            table.base = ApiTableBase {
                impl_: 7usize as *mut c_void,
                register_module: Some(api_register_module),
            };
            unsafe {
                configure_api_table(&mut table, version);
                assert_eq!(table.base.impl_, 7usize as *mut c_void);
                assert!(table.base.register_module.is_some());
                if version < 4 {
                    assert_eq!(
                        table.v1.plt_hook_register.unwrap() as usize,
                        api_legacy_plt_hook_register as *const () as usize
                    );
                    assert_eq!(
                        table.v1.plt_hook_exclude.unwrap() as usize,
                        api_legacy_plt_hook_exclude as *const () as usize
                    );
                    assert_eq!(
                        table.v1.plt_hook_commit.unwrap() as usize,
                        api_legacy_plt_hook_commit as *const () as usize
                    );
                    assert_eq!(table.v2.get_module_dir.is_some(), version >= 2);
                    assert_eq!(table.v2.get_flags.is_some(), version >= 2);
                    assert_eq!(
                        (table.v1.connect_companion.unwrap())(core::ptr::null_mut()),
                        -1
                    );
                } else {
                    assert_eq!(
                        table.v4.plt_hook_register.unwrap() as usize,
                        api_plt_hook_register as *const () as usize
                    );
                    assert_eq!(
                        table.v4.exempt_fd.unwrap() as usize,
                        api_exempt_fd as *const () as usize
                    );
                    assert!(!(table.v4.exempt_fd.unwrap())(-1));
                    assert!(table.v4.get_module_dir.is_some());
                    assert!(table.v4.get_flags.is_some());
                }
                table = ApiTable::empty();
                let bytes = core::slice::from_raw_parts(
                    (&table as *const ApiTable).cast::<u8>(),
                    core::mem::size_of::<ApiTable>(),
                );
                assert!(bytes.iter().all(|b| *b == 0));
            }
        }
    }

    #[test]
    fn registration_rejects_null_and_unsupported_versions_without_touching_table() {
        let mut table = ApiTable::empty();
        let mut module: ModuleAbi = unsafe { core::mem::zeroed() };
        unsafe {
            assert!(!api_register_module(core::ptr::null_mut(), &mut module));
            assert!(!api_register_module(&mut table, core::ptr::null_mut()));
            for version in [-1, 0, 6, libc::c_long::MAX] {
                module.api_version = version;
                assert!(!api_register_module(&mut table, &mut module));
                assert!(table.base.impl_.is_null());
            }
        }
    }

    fn regex(pattern: &str) -> LegacyRegex {
        unsafe { LegacyRegex::compile(CString::new(pattern).unwrap().as_ptr()).unwrap() }
    }

    #[test]
    fn legacy_regex_matches_file_identity_and_applies_symbol_and_whole_file_exclusions() {
        use flygisk_plt::maps::parse_maps;
        let maps = parse_maps(
            "1000-2000 r--p 00000000 08:02 11 /system/lib64/libone.so\n\
             2000-3000 r-xp 00001000 08:02 11 /system/lib64/libone.so\n\
             3000-4000 r--p 00000000 08:02 12 /system/lib64/libtwo.so\n\
             4000-5000 r--s 00000000 08:02 13 /system/lib64/libshared.so\n\
             5000-6000 ---p 00000000 08:02 14 /system/lib64/libunreadable.so\n\
             6000-7000 r--p 00000000 08:02 11 /system/lib64/libone.so",
        )
        .unwrap();
        let mut state = LegacyPltState::default();
        for symbol in ["open", "close"] {
            state.hooks.push(LegacyPltHook {
                regex: regex("/lib[^/]*\\.so$"),
                symbol: CString::new(symbol).unwrap(),
                replacement: 1,
                backup: 0,
            });
        }
        let dev = libc::makedev(8, 2);
        assert_eq!(
            state.matching_files(&maps),
            [(0, dev, 11), (1, dev, 11), (0, dev, 12), (1, dev, 12)]
        );
        state
            .exclusions
            .push((regex("libone"), Some(CString::new("open").unwrap())));
        assert_eq!(
            state.matching_files(&maps),
            [(1, dev, 11), (0, dev, 12), (1, dev, 12)]
        );
        state.exclusions.push((regex("libtwo"), None));
        assert_eq!(state.matching_files(&maps), [(1, dev, 11)]);
        state
            .exclusions
            .push((regex("libone"), Some(CString::default())));
        assert!(state.matching_files(&maps).is_empty());
        assert!(unsafe { LegacyRegex::compile(CString::new("[").unwrap().as_ptr()) }.is_none());
        assert!(unsafe { LegacyRegex::compile(core::ptr::null()) }.is_none());
    }
}
