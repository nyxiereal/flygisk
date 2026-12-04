//! Flygisk in-process Zygisk v4/v5 runtime (`libflygisk.so`).

mod hooks;
mod jni;
mod umount;
mod unload;

use flygisk_abi::{EntryArgs, ENTRY_MAGIC};
use libc::c_int;
#[cfg(target_os = "android")]
use libc::{c_void, dladdr, dlclose, dlopen, Dl_info, RTLD_LOCAL, RTLD_NOLOAD, RTLD_NOW};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedEntry {
    pub abi_bits: u32,
    pub debug_log: bool,
    pub self_handle: usize,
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
    let Ok(self_handle) = usize::try_from(args.self_handle) else {
        return Err(libc::EINVAL);
    };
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
        self_handle,
        socket_address: address.to_vec(),
    })
}

// The direct loader retains its reference until child teardown takes ownership.
#[cfg(target_os = "android")]
unsafe fn cache_self_handle(passed_handle: usize) {
    if passed_handle != 0 {
        unload::cache_self_unload_handles(passed_handle as *mut c_void);
        return;
    }
    let mut handle = dlopen(
        b"libji.so\0".as_ptr().cast(),
        RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD,
    );
    if handle.is_null() {
        let mut info: Dl_info = core::mem::zeroed();
        if dladdr(flygisk_entry as *const c_void, &mut info) != 0 && !info.dli_fname.is_null() {
            handle = dlopen(info.dli_fname, RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
        }
    }
    unload::cache_self_unload_handles(handle);
    if !handle.is_null() {
        // Balance the lookup reference; the direct loader already owns one.
        dlclose(handle);
    }
}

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
    let result = hooks::init_in_zygote(entry.abi_bits, entry.socket_address(), entry.debug_log);
    #[cfg(target_os = "android")]
    if result == 0 {
        cache_self_handle(entry.self_handle);
    }
    result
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
    fn entry_rejects_bad_requests() {
        assert_eq!(unsafe { flygisk_entry(std::ptr::null()) }, -libc::EINVAL);
        let mut bad = EntryArgs::new(usize::BITS, b"\0flygisk-test", false);
        bad.magic = 0;
        assert_eq!(unsafe { flygisk_entry(&bad) }, -libc::EINVAL);
    }
}
