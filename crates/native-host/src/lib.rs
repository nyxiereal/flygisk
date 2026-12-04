//! Native modules for explicit root launch and automatic init attachment.
#![cfg_attr(not(target_os = "android"), allow(dead_code))]
mod companion;
mod symbols;

use flygisk_abi::ipc::{peer_cred, recv_frame, send_frame};
use flygisk_native_common::*;
use libc::{c_char, c_int, c_void};
use std::{
    cell::Cell,
    collections::BTreeMap,
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    path::Path,
    sync::{
        atomic::{AtomicI32, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

static RESOLVERS: OnceLock<Mutex<BTreeMap<usize, Arc<symbols::Resolver>>>> = OnceLock::new();
static MODULES: OnceLock<Mutex<BTreeMap<usize, Arc<Mutex<companion::Backend>>>>> = OnceLock::new();
static INLINE: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());
thread_local! {
    static CONNECTING_COMPANION: Cell<bool> = const { Cell::new(false) };
}
static SHADOWHOOK_NOTHING_FD: AtomicI32 = AtomicI32::new(-1);
static ORIG_SHADOWHOOK_DLOPEN: AtomicUsize = AtomicUsize::new(0);

fn report(error: impl std::fmt::Display) {
    eprintln!("flygisk_native: {error}");
}
fn fail(error: impl std::fmt::Display) -> c_int {
    report(error);
    1
}
fn readable(address: usize, length: usize, flags: c_int) -> bool {
    let address = flygisk_plt::maps::mapping_address(address);
    address.checked_add(length).is_some_and(|end| {
        flygisk_plt::maps::self_maps().ok().is_some_and(|maps| {
            maps.iter()
                .any(|m| m.start <= address && end <= m.end && m.protection & flags == flags)
        })
    })
}

unsafe extern "C" fn plt_hook(
    base: *mut c_void,
    name: *const c_char,
    replacement: *mut c_void,
    original: *mut *mut c_void,
) -> c_int {
    if !original.is_null() {
        if !readable(
            original as usize,
            core::mem::size_of::<usize>(),
            libc::PROT_WRITE,
        ) {
            return 1;
        }
        *original = core::ptr::null_mut();
    }
    let result = (|| -> io::Result<()> {
        let name = symbols::text(name)?;
        if name.as_bytes().is_empty() || !executable_pointer(replacement as usize) {
            return Err(invalid("invalid native PLT hook arguments"));
        }
        let maps = flygisk_plt::maps::self_maps()?;
        let mapping = maps
            .iter()
            .find(|m| m.start == base as usize && m.inode != 0)
            .ok_or_else(|| invalid("PLT image base is not currently loaded"))?;
        let dev = libc::makedev(mapping.device_major, mapping.device_minor);
        let ino = mapping.inode;
        if !flygisk_plt::hook::plt_hook_at_base(
            base as usize,
            dev as _,
            ino as _,
            name.as_ptr(),
            replacement,
            original,
        ) {
            return Err(invalid("native PLT hook could not patch its symbol"));
        }
        Ok(())
    })();
    match result {
        Ok(()) => 0,
        Err(error) => fail(error),
    }
}

#[cfg(target_os = "android")]
mod engine {
    use super::*;
    #[repr(C)]
    struct Ext {
        flags: u64,
        reserved: *mut c_void,
        size: usize,
        relro: c_int,
        library: c_int,
        offset: i64,
        namespace: *mut c_void,
    }
    #[link(name = "android")]
    extern "C" {
        fn android_dlopen_ext(name: *const c_char, flags: c_int, ext: *const Ext) -> *mut c_void;
    }
    #[link(name = "shadowhook")]
    extern "C" {
        fn shadowhook_init(mode: c_int, debuggable: bool) -> c_int;
        fn shadowhook_hook_func_addr_2(
            target: *mut c_void,
            replacement: *mut c_void,
            original: *mut *mut c_void,
            flags: u32,
            ...
        ) -> *mut c_void;
        fn shadowhook_unhook(stub: *mut c_void) -> c_int;
        fn shadowhook_get_errno() -> c_int;
    }
    unsafe extern "C" fn dlopen_nothing_shim(filename: *const c_char, flags: c_int) -> *mut c_void {
        if !filename.is_null() {
            let name = core::ffi::CStr::from_ptr(filename).to_bytes();
            if name.ends_with(b"libshadowhook_nothing.so") {
                let fd = SHADOWHOOK_NOTHING_FD.load(Ordering::Acquire);
                if fd >= 0 {
                    let ext = Ext {
                        flags: 0x10,
                        reserved: core::ptr::null_mut(),
                        size: 0,
                        relro: -1,
                        library: fd,
                        offset: 0,
                        namespace: core::ptr::null_mut(),
                    };
                    return android_dlopen_ext(filename, flags, &ext);
                }
            }
        }
        let orig = ORIG_SHADOWHOOK_DLOPEN.load(Ordering::Acquire);
        if orig != 0 {
            let f: unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void =
                core::mem::transmute(orig);
            f(filename, flags)
        } else {
            libc::dlopen(filename, flags)
        }
    }
    unsafe fn init_shadowhook() -> c_int {
        let nothing_fd = SHADOWHOOK_NOTHING_FD.load(Ordering::Acquire);
        let hooked_dev_ino = if nothing_fd >= 0 {
            flygisk_plt::maps::self_maps().ok().and_then(|maps| {
                let m = maps.iter().find(|m| {
                    m.inode != 0
                        && m.path
                            .as_deref()
                            .is_some_and(|p| p.ends_with("libshadowhook.so"))
                })?;
                let dev = libc::makedev(m.device_major, m.device_minor);
                let ino = m.inode;
                let mut orig: *mut c_void = core::ptr::null_mut();
                let patched = flygisk_plt::hook::plt_hook_at_base(
                    m.start,
                    dev as _,
                    ino as _,
                    b"dlopen\0".as_ptr().cast(),
                    dlopen_nothing_shim as *mut c_void,
                    &mut orig,
                );
                if patched && !orig.is_null() {
                    ORIG_SHADOWHOOK_DLOPEN.store(orig as usize, Ordering::Release);
                    Some((m.start, dev, ino, orig))
                } else {
                    None
                }
            })
        } else {
            None
        };
        let status = shadowhook_init(1, false);
        let mut restored = true;
        if let Some((base, dev, ino, orig)) = hooked_dev_ino {
            restored = flygisk_plt::hook::plt_hook_at_base(
                base,
                dev as _,
                ino as _,
                b"dlopen\0".as_ptr().cast(),
                orig,
                core::ptr::null_mut(),
            );
            if restored {
                ORIG_SHADOWHOOK_DLOPEN.store(0, Ordering::Release);
            }
        }
        let old = SHADOWHOOK_NOTHING_FD.swap(-1, Ordering::AcqRel);
        if old >= 0 {
            libc::close(old);
        }
        if !restored {
            report("ShadowHook dlopen shim could not be restored");
            return -1;
        }
        status
    }
    pub unsafe fn hook(
        target: *mut c_void,
        replacement: *mut c_void,
        original: *mut *mut c_void,
    ) -> io::Result<usize> {
        static INITIALIZED: OnceLock<c_int> = OnceLock::new();
        let status = *INITIALIZED.get_or_init(|| init_shadowhook());
        if status != 0 {
            return Err(invalid(format!(
                "ShadowHook initialization failed: {status}"
            )));
        }
        let stub = shadowhook_hook_func_addr_2(target, replacement, original, 2);
        if stub.is_null() {
            return Err(invalid(format!(
                "inline hook failed: {}",
                shadowhook_get_errno()
            )));
        }
        Ok(stub as usize)
    }
    pub unsafe fn unhook(stub: usize) -> io::Result<()> {
        let result = shadowhook_unhook(stub as *mut c_void);
        if result == 0 {
            Ok(())
        } else {
            Err(invalid(format!("inline unhook failed: {result}")))
        }
    }
}
#[cfg(not(target_os = "android"))]
mod engine {
    use super::*;
    pub unsafe fn hook(_: *mut c_void, _: *mut c_void, _: *mut *mut c_void) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native inline hooks require Android ARM",
        ))
    }
    pub unsafe fn unhook(_: usize) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native inline hooks require Android ARM",
        ))
    }
}

fn unhook_registered(
    hooks: &mut BTreeMap<usize, usize>,
    address: usize,
    unhook: impl FnOnce(usize) -> io::Result<()>,
) -> io::Result<()> {
    let stub = *hooks
        .get(&address)
        .ok_or_else(|| invalid("native inline target was not hooked"))?;
    unhook(stub)?;
    // A successful engine call consumes its handle, regardless of nearby code.
    hooks.remove(&address);
    Ok(())
}

unsafe extern "C" fn inline_hook(
    target: *mut c_void,
    replacement: *mut c_void,
    original: *mut *mut c_void,
) -> c_int {
    if original.is_null()
        || !readable(
            original as usize,
            core::mem::size_of::<usize>(),
            libc::PROT_WRITE,
        )
    {
        return 1;
    }
    *original = core::ptr::null_mut();
    let address = target as usize;
    #[cfg(target_arch = "arm")]
    let address = address & !1;
    if !executable_pointer(target as usize)
        || !executable_pointer(replacement as usize)
        || !readable(address, 32, libc::PROT_READ)
    {
        return 1;
    }
    let Ok(mut hooks) = INLINE.lock() else {
        return 1;
    };
    if hooks.contains_key(&address) {
        return fail("native inline target is already hooked");
    }
    let previous = core::slice::from_raw_parts(address as *const u8, 32).to_vec();
    match engine::hook(target, replacement, original) {
        Ok(stub) => {
            hooks.insert(address, stub);
            let error = if (*original).is_null() || !executable_pointer(*original as usize) {
                Some("inline hook did not return an executable trampoline")
            } else if previous == core::slice::from_raw_parts(address as *const u8, 32) {
                Some("inline hook did not change target code")
            } else {
                None
            };
            if let Some(error) = error {
                if let Err(cleanup) =
                    unhook_registered(&mut hooks, address, |stub| engine::unhook(stub))
                {
                    report(cleanup);
                }
                *original = core::ptr::null_mut();
                return fail(error);
            }
            0
        }
        Err(error) => {
            *original = core::ptr::null_mut();
            fail(error)
        }
    }
}
unsafe extern "C" fn inline_unhook(target: *mut c_void) -> c_int {
    let address = target as usize;
    #[cfg(target_arch = "arm")]
    let address = address & !1;
    let Ok(mut hooks) = INLINE.lock() else {
        return 1;
    };
    if !readable(address, 1, libc::PROT_READ) {
        return fail("native inline target is no longer readable");
    }
    if let Err(error) = unhook_registered(&mut hooks, address, |stub| engine::unhook(stub)) {
        return fail(error);
    }
    0
}

unsafe extern "C" fn new_resolver(path: *const c_char, base: *mut c_void) -> *mut c_void {
    let result = (|| -> io::Result<*mut c_void> {
        let path = symbols::text(path)?;
        let path = path
            .to_str()
            .map_err(|_| invalid("resolver path is not UTF-8"))?;
        let resolver = Arc::new(symbols::Resolver::open(Path::new(path), base as usize)?);
        let key = Arc::as_ptr(&resolver) as usize;
        RESOLVERS
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| invalid("resolver lock poisoned"))?
            .insert(key, resolver);
        Ok(key as *mut c_void)
    })();
    match result {
        Ok(pointer) => pointer,
        Err(error) => {
            report(error);
            core::ptr::null_mut()
        }
    }
}
unsafe extern "C" fn free_resolver(handle: *mut c_void) {
    if let Some(registry) = RESOLVERS.get() {
        if let Ok(mut registry) = registry.lock() {
            registry.remove(&(handle as usize));
        }
    }
}
fn resolver(handle: *mut c_void) -> Option<Arc<symbols::Resolver>> {
    RESOLVERS
        .get()?
        .lock()
        .ok()?
        .get(&(handle as usize))
        .cloned()
        .filter(|r| r.current())
}
unsafe extern "C" fn get_base(handle: *mut c_void) -> *mut c_void {
    resolver(handle)
        .map(|r| r.image.base as *mut c_void)
        .unwrap_or(core::ptr::null_mut())
}
unsafe extern "C" fn lookup(
    handle: *mut c_void,
    name: *const c_char,
    prefix: bool,
    size: *mut usize,
) -> *mut c_void {
    if !size.is_null() {
        if !readable(
            size as usize,
            core::mem::size_of::<usize>(),
            libc::PROT_WRITE,
        ) {
            return core::ptr::null_mut();
        }
        *size = 0;
    }
    let Ok(name) = symbols::text(name) else {
        return core::ptr::null_mut();
    };
    let Some(resolver) = resolver(handle) else {
        return core::ptr::null_mut();
    };
    let Some(symbol) = resolver.symbols.iter().find(|s| {
        if prefix {
            s.name.as_bytes().starts_with(name.as_bytes())
        } else {
            s.name == name
        }
    }) else {
        return core::ptr::null_mut();
    };
    if !size.is_null() {
        *size = symbol.size;
    }
    symbol.address as *mut c_void
}
unsafe extern "C" fn for_each(
    handle: *mut c_void,
    callback: Option<unsafe extern "C" fn(*const c_char, *mut c_void, usize, *mut c_void) -> bool>,
    data: *mut c_void,
) {
    let Some(callback) = callback else { return };
    let Some(resolver) = resolver(handle) else {
        return;
    };
    if !executable_pointer(callback as usize) {
        return;
    }
    for symbol in &resolver.symbols {
        if !callback(
            symbol.name.as_ptr(),
            symbol.address as *mut c_void,
            symbol.size,
            data,
        ) {
            break;
        }
    }
}
unsafe extern "C" fn connect_companion(handle: *mut c_void) -> c_int {
    let client = MODULES
        .get()
        .and_then(|registry| registry.lock().ok()?.get(&(handle as usize)).cloned());
    let Some(client) = client else {
        report("invalid native companion module handle");
        return -1;
    };
    // Companion recovery can call a module's file-open hook on this same thread.
    let result = CONNECTING_COMPANION.with(|active| {
        if active.replace(true) {
            return Err(invalid("recursive native companion connection"));
        }
        let result = client
            .lock()
            .map_err(|_| invalid("native companion lock poisoned"))
            .and_then(|mut client| client.connect());
        active.set(false);
        result
    });
    match result {
        Ok(fd) => fd,
        Err(error) => {
            report(error);
            -1
        }
    }
}
unsafe extern "C" fn get_runtime() -> *const NativeRuntime {
    core::ptr::null()
}
static API: NativeApi = NativeApi {
    plt_hook,
    inline_hook,
    inline_unhook,
    new_resolver,
    free_resolver,
    get_base,
    lookup,
    for_each,
    connect_companion,
    get_runtime,
};

fn initialize(fd: i32) -> io::Result<()> {
    require_root()?;
    let bootstrap = read_bootstrap(fd)?;
    bootstrap.validate(ROLE_HOST)?;
    cloexec(fd, true)?;
    for record in &bootstrap.modules {
        cloexec(record.fd, true)?;
    }
    let _bootstrap_fd = unsafe { OwnedFd::from_raw_fd(fd) };
    for record in &bootstrap.modules {
        let library = unsafe { OwnedFd::from_raw_fd(record.fd) };
        let handle = unsafe { load_library(record)? };
        drop(library);
        let module: NativeModule = unsafe { module_export(handle, b"zn_module\0", record)? };
        if !(1..=API_VERSION).contains(&module.target_api_version)
            || module.on_loaded.is_none()
            || !executable_pointer(module.on_loaded.unwrap() as usize)
        {
            return Err(invalid("unsupported native module ABI or callback"));
        }
        let mut client = companion::Client::new(bootstrap.clone(), record.clone());
        client.prepare()?;
        let client = Arc::new(Mutex::new(companion::Backend::Local(client)));
        MODULES
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| invalid("native module registry poisoned"))?
            .insert(handle as usize, client);
        unsafe { module.on_loaded.unwrap()(handle, &API) };
    }
    eprintln!(
        "flygisk_native: loaded {} native module(s) before main",
        bootstrap.modules.len()
    );
    Ok(())
}

fn attach_from_socket(sock_fd: c_int) -> io::Result<()> {
    if !(3..=1_048_576).contains(&sock_fd) {
        return Err(invalid("invalid init-attach socket descriptor"));
    }
    cloexec(sock_fd, true)?;
    let stream = unsafe { UnixStream::from_raw_fd(sock_fd) };
    if peer_cred(stream.as_raw_fd())?.0 != 0 {
        return Err(invalid("init-attach broker peer is not root"));
    }
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    send_frame(stream.as_raw_fd(), &[NATIVE_OP_BOOTSTRAP], &[])?;
    let (payload, initial_fds) = recv_frame(stream.as_raw_fd(), MAX_BYTES)?;
    let mut owned_fds: Vec<OwnedFd> = initial_fds
        .into_iter()
        .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
        .collect();
    let mut bootstrap = Bootstrap::decode(&payload)?;
    while owned_fds.len() < bootstrap.modules.len() {
        let (chunk, more_fds) = recv_frame(stream.as_raw_fd(), 16)?;
        if chunk != [0] || more_fds.is_empty() {
            for fd in more_fds {
                unsafe {
                    libc::close(fd);
                }
            }
            return Err(invalid("malformed init-attach module descriptor batch"));
        }
        for fd in more_fds {
            owned_fds.push(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        if owned_fds.len() > bootstrap.modules.len() {
            return Err(invalid("too many init-attach descriptors"));
        }
    }
    if owned_fds.len() != bootstrap.modules.len() {
        return Err(invalid("init-attach descriptor count mismatch"));
    }
    for (record, fd) in bootstrap.modules.iter_mut().zip(owned_fds.iter()) {
        cloexec(fd.as_raw_fd(), true)?;
        record.fd = fd.as_raw_fd();
    }
    bootstrap.validate(ROLE_INIT_HOST)?;
    let socket = Arc::new(Mutex::new(stream));
    let mut loaded: u16 = 0;
    for (index, (record, library_fd)) in bootstrap
        .modules
        .iter()
        .zip(owned_fds.into_iter())
        .enumerate()
    {
        let handle = match unsafe { load_library(record) } {
            Ok(handle) => {
                drop(library_fd);
                handle
            }
            Err(error) => {
                drop(library_fd);
                report(format!("skipping {}: {error}", record.library.display()));
                continue;
            }
        };
        let module: NativeModule = match unsafe { module_export(handle, b"zn_module\0", record) } {
            Ok(module) => module,
            Err(error) => {
                report(format!("skipping {}: {error}", record.library.display()));
                continue;
            }
        };
        if !(1..=API_VERSION).contains(&module.target_api_version)
            || module.on_loaded.is_none()
            || !executable_pointer(module.on_loaded.unwrap() as usize)
        {
            report(format!(
                "skipping {}: unsupported native module ABI or callback",
                record.library.display()
            ));
            continue;
        }
        let backend = Arc::new(Mutex::new(companion::Backend::Broker {
            socket: Arc::clone(&socket),
            module_index: index as u16,
        }));
        MODULES
            .get_or_init(Default::default)
            .lock()
            .map_err(|_| invalid("native module registry poisoned"))?
            .insert(handle as usize, backend);
        unsafe { module.on_loaded.unwrap()(handle, &API) };
        loaded = loaded.saturating_add(1);
    }
    if let Ok(guard) = socket.lock() {
        let count = loaded.to_le_bytes();
        let _ = send_frame(
            guard.as_raw_fd(),
            &[NATIVE_OP_DONE, count[0], count[1]],
            &[],
        );
        let _ = recv_frame(guard.as_raw_fd(), 16);
    }
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn flygisk_native_attach(sock_fd: c_int, nothing_fd: c_int) -> c_int {
    if nothing_fd >= 3 {
        let _ = cloexec(nothing_fd, true);
        let prev = SHADOWHOOK_NOTHING_FD.swap(nothing_fd, Ordering::AcqRel);
        if prev >= 0 {
            libc::close(prev);
        }
    }
    match attach_from_socket(sock_fd) {
        Ok(()) => 0,
        Err(error) => {
            let prev = SHADOWHOOK_NOTHING_FD.swap(-1, Ordering::AcqRel);
            if prev >= 0 {
                libc::close(prev);
            }
            fail(error)
        }
    }
}

#[cfg(target_os = "android")]
unsafe extern "C" fn start() {
    let Some(value) = std::env::var_os(BOOTSTRAP_ENV) else {
        return;
    };
    std::env::remove_var(BOOTSTRAP_ENV);
    std::env::remove_var("LD_PRELOAD");
    let result = value
        .to_str()
        .and_then(|s| s.parse::<i32>().ok())
        .ok_or_else(|| invalid("invalid bootstrap descriptor environment"))
        .and_then(initialize);
    if let Err(error) = result {
        report(error);
        libc::_exit(125);
    }
}
#[cfg(target_os = "android")]
#[used]
#[link_section = ".init_array"]
static START: unsafe extern "C" fn() = start;

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn successful_unhook_consumes_handle_after_nearby_bytes_change() {
        let mut bytes = [0u8; 32];
        let address = bytes.as_ptr() as usize;
        let mut hooks = BTreeMap::from([(address, 17)]);
        bytes[24] = 9;
        let mut consumed = Vec::new();
        unhook_registered(&mut hooks, address, |stub| {
            consumed.push(stub);
            Ok(())
        })
        .unwrap();
        assert!(hooks.is_empty());
        assert!(unhook_registered(&mut hooks, address, |stub| {
            consumed.push(stub);
            Ok(())
        })
        .is_err());
        assert_eq!(consumed, [17]);
        assert_eq!(bytes[24], 9);
    }

    #[test]
    fn failed_unhook_keeps_handle_for_retry_including_install_rollback() {
        let mut hooks = BTreeMap::from([(23, 17)]);
        assert!(
            unhook_registered(&mut hooks, 23, |_| Err(invalid("test engine failure"))).is_err()
        );
        assert_eq!(hooks.get(&23), Some(&17));
        unhook_registered(&mut hooks, 23, |stub| {
            assert_eq!(stub, 17);
            Ok(())
        })
        .unwrap();
        assert!(hooks.is_empty());
    }
    #[no_mangle]
    pub extern "C" fn native_api_contract_fixture(value: i32) -> i32 {
        value + 1
    }
    struct Walk {
        handle: *mut c_void,
        count: usize,
    }
    unsafe extern "C" fn stop_and_free(
        name: *const c_char,
        address: *mut c_void,
        _: usize,
        data: *mut c_void,
    ) -> bool {
        assert!(!name.is_null() && !address.is_null());
        let state = &mut *data.cast::<Walk>();
        state.count += 1;
        free_resolver(state.handle);
        false
    }
    #[test]
    fn api_lookup_prefix_size_iteration_and_free_contract() {
        unsafe {
            std::hint::black_box(native_api_contract_fixture as *const ());
            let path = CString::new("/proc/self/exe").unwrap();
            let handle = new_resolver(path.as_ptr(), core::ptr::null_mut());
            assert!(!handle.is_null());
            assert!(!get_base(handle).is_null());
            let name = CString::new("native_api_contract_fixture").unwrap();
            let prefix = CString::new("native_api_contract_").unwrap();
            let mut size = 0;
            let exact = lookup(handle, name.as_ptr(), false, &mut size);
            assert_eq!(exact, native_api_contract_fixture as *mut c_void);
            assert!(size > 0);
            assert_eq!(
                lookup(handle, prefix.as_ptr(), true, core::ptr::null_mut()),
                exact
            );
            let missing = CString::new("native_api_absent").unwrap();
            size = 7;
            assert!(lookup(handle, missing.as_ptr(), false, &mut size).is_null());
            assert_eq!(size, 0);
            let mut walk = Walk { handle, count: 0 };
            for_each(handle, Some(stop_and_free), (&mut walk as *mut Walk).cast());
            assert_eq!(walk.count, 1);
            assert!(get_base(handle).is_null());
            free_resolver(handle);
            assert!(get_runtime().is_null());
            assert_eq!(inline_unhook(core::ptr::null_mut()), 1);
        }
    }
}
