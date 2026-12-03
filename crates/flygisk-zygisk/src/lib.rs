//! Flygisk in-process Zygisk v4/v5 runtime (`libflygisk.so`).

mod hooks;
mod jni;
mod umount;
mod unload;

#[cfg(target_os = "android")]
use flygisk_abi::ipc::{
    connect_unix, recv_frame, send_frame, WireReader, WireWriter, BOOT_ABSTRACT_SOCK,
    OP_HELLO_ZYGOTE, STATUS_OK,
};
use flygisk_abi::{EntryArgs, ENTRY_MAGIC};
use libc::c_int;
#[cfg(target_os = "android")]
use libc::{c_void, dladdr, dlopen, Dl_info, RTLD_LOCAL, RTLD_NOLOAD, RTLD_NOW};
#[cfg(target_os = "android")]
use std::fs;

#[cfg(target_os = "android")]
const BOOT_SOCKET_PATH: &[u8] = BOOT_ABSTRACT_SOCK;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedEntry {
    pub abi_bits: u32,
    pub debug_log: bool,
    socket_address: Vec<u8>,
}

impl ValidatedEntry {
    pub fn socket_address(&self) -> &[u8] {
        &self.socket_address
    }
}

/// Validates the address length before using the ABI's fixed-size storage.
pub fn validate_entry(args: &EntryArgs) -> Result<ValidatedEntry, c_int> {
    let length = args.sock_len as usize;
    if args.magic != ENTRY_MAGIC
        || args.abi_bits != usize::BITS
        || args.debug_log > 1
        || args.flags != 0
        || length == 0
        || length >= args.sock_addr.len()
    {
        return Err(libc::EINVAL);
    }
    let address = &args.sock_addr[..length];
    if address[0] == 0 {
        if length == 1 {
            return Err(libc::EINVAL);
        }
    } else if address.contains(&0) {
        return Err(libc::EINVAL);
    }
    Ok(ValidatedEntry {
        abi_bits: args.abi_bits,
        debug_log: args.debug_log != 0,
        socket_address: address.to_vec(),
    })
}

fn is_zygote_cmdline(cmdline: &[u8]) -> bool {
    let mut parts = cmdline.split(|&b| b == 0).filter(|p| !p.is_empty());
    let Some(argv0) = parts.next() else {
        return false;
    };
    if argv0 == b"zygote" || argv0 == b"zygote64" || argv0 == b"zygote32" {
        return true;
    }
    if argv0.ends_with(b"app_process")
        || argv0.ends_with(b"app_process64")
        || argv0.ends_with(b"app_process32")
    {
        return parts.any(|arg| arg == b"--zygote");
    }
    false
}

/// Runs when Android's `LoadNativeBridge` loads `libflygisk.so` during `AndroidRuntime::startVm`.
/// Only activates inside `zygote64` or `zygote`; non-zygote processes return immediately without
/// retaining a reference, so `LoadNativeBridge` unloads the library right away.
#[cfg(target_os = "android")]
unsafe extern "C" fn flygisk_native_bridge_ctor() {
    if libc::getuid() != 0 {
        return;
    }
    let Ok(cmdline) = fs::read("/proc/self/cmdline") else {
        return;
    };
    if !is_zygote_cmdline(&cmdline) {
        return;
    }

    // Contact flygiskd boot socket to receive this boot's randomized IPC socket address.
    let Ok(fd) = connect_unix(BOOT_SOCKET_PATH) else {
        return;
    };
    let abi_bits = usize::BITS as u8;
    let mut w = WireWriter::new(OP_HELLO_ZYGOTE);
    w.push_u8(abi_bits);
    w.push_i32(libc::getpid());
    if send_frame(fd, &w.into_bytes(), &[]).is_err() {
        libc::close(fd);
        return;
    }
    let resp = recv_frame(fd, 1024);
    libc::close(fd);
    let Ok((payload, fds)) = resp else {
        return;
    };
    for rfd in fds {
        libc::close(rfd);
    }
    let mut r = WireReader::new(&payload);
    if r.read_u8().ok() != Some(STATUS_OK) {
        return;
    }
    let debug_log = r.read_u8().unwrap_or(0) != 0;
    let Ok(ipc_sock_path) = r.read_str16() else {
        return;
    };
    if ipc_sock_path.is_empty() {
        return;
    }

    // Hold +1 dlopen refcount so LoadNativeBridge's dlclose (after seeing no NativeBridgeItf)
    // drops our refcount from 2 back to 1, keeping libflygisk.so cleanly dlclose-able in apps.
    let mut info: Dl_info = core::mem::zeroed();
    if dladdr(flygisk_native_bridge_ctor as *const c_void, &mut info) != 0
        && !info.dli_fname.is_null()
    {
        let handle = dlopen(info.dli_fname, RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
        unload::cache_self_unload_handles(handle);
    }

    let _ = hooks::init_in_zygote(usize::BITS, ipc_sock_path.as_bytes(), debug_log, false);
}

#[cfg(target_os = "android")]
#[used]
#[link_section = ".init_array"]
static FLYGISK_CTOR: unsafe extern "C" fn() = flygisk_native_bridge_ctor;

/// Direct entrypoint for explicit loader invocation.
///
/// # Safety
/// A non-null `args` must point to a readable `EntryArgs` for the duration of this call.
#[no_mangle]
pub unsafe extern "C" fn flygisk_entry(args: *const EntryArgs) -> c_int {
    if args.is_null() || !args.is_aligned() {
        return -libc::EINVAL;
    }
    let entry = match validate_entry(&*args) {
        Ok(v) => v,
        Err(error) => return -error,
    };
    hooks::init_in_zygote(entry.abi_bits, entry.socket_address(), entry.debug_log, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_copies_filesystem_and_abstract_addresses() {
        for address in [
            b"/tmp/flygisk.sock".as_slice(),
            b"\0flygisk-test".as_slice(),
        ] {
            let mut args = EntryArgs::new(usize::BITS, address, true);
            let entry = validate_entry(&args).unwrap();
            args.sock_addr.fill(0);
            assert_eq!(entry.socket_address(), address);
            assert_eq!(entry.abi_bits, usize::BITS);
            assert!(entry.debug_log);
        }
    }

    #[test]
    fn rejects_invalid_entry_fields() {
        let valid = EntryArgs::new(usize::BITS, b"\0flygisk-test", false);
        for change in 0..8 {
            let mut args = valid;
            match change {
                0 => args.magic = 0,
                1 => args.abi_bits = if usize::BITS == 64 { 32 } else { 64 },
                2 => args.sock_len = 0,
                3 => args.sock_len = 108,
                4 => args.sock_len = u32::MAX,
                5 => args.debug_log = 2,
                6 => args.flags = 1,
                7 => args.sock_len = 1,
                _ => unreachable!(),
            }
            assert_eq!(validate_entry(&args), Err(libc::EINVAL));
        }
        let args = EntryArgs::new(usize::BITS, b"/tmp/a\0b", false);
        assert_eq!(validate_entry(&args), Err(libc::EINVAL));
    }

    #[test]
    fn matches_only_zygote_cmdlines() {
        assert!(is_zygote_cmdline(b"zygote64\0"));
        assert!(is_zygote_cmdline(b"zygote\0"));
        assert!(is_zygote_cmdline(
            b"/system/bin/app_process64\0-Xzygote\0/system/bin\0--zygote\0--start-system-server\0"
        ));
        assert!(!is_zygote_cmdline(
            b"/system/bin/app_process\0-Djava.class.path=classes.dex\0org.matrix.TEESimulator.App\0"
        ));
        assert!(!is_zygote_cmdline(b"com.example.app\0"));
    }

    #[test]
    fn entry_rejects_bad_requests() {
        assert_eq!(unsafe { flygisk_entry(std::ptr::null()) }, -libc::EINVAL);
        let mut bad = EntryArgs::new(usize::BITS, b"\0flygisk-test", false);
        bad.magic = 0;
        assert_eq!(unsafe { flygisk_entry(&bad) }, -libc::EINVAL);
    }
}
