use flygisk_api::{
    ABI_VERSION, ModuleDescriptor, NAME_CAPACITY, STATUS_INCOMPATIBLE_ABI, STATUS_INVALID_INPUT,
    STATUS_OK, STATUS_PANICKED,
};

fn guarded(action: impl FnOnce() -> i32 + std::panic::UnwindSafe) -> i32 {
    std::panic::catch_unwind(action).unwrap_or(STATUS_PANICKED)
}

unsafe extern "C" fn callback(input: u64, output: *mut u64) -> i32 {
    guarded(|| {
        if output.is_null() || !output.is_aligned() {
            return STATUS_INVALID_INPUT;
        }
        let value =
            input.wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(17) ^ 0x464c_5947_4953_4b31;
        // The ABI caller owns this output for the duration of the call.
        unsafe { output.write(value) };
        STATUS_OK
    })
}

/// Returns the descriptor for this explicitly loaded sample.
///
/// # Safety
/// `output` must point to writable storage of `output_size` bytes. The module
/// retains no pointers. The caller must keep this library loaded while calling it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn flygisk_module_v1(
    host_abi_version: u32,
    output: *mut ModuleDescriptor,
    output_size: usize,
) -> i32 {
    guarded(|| {
        if host_abi_version != ABI_VERSION || output_size != size_of::<ModuleDescriptor>() {
            return STATUS_INCOMPATIBLE_ABI;
        }
        if output.is_null() || !output.is_aligned() {
            return STATUS_INVALID_INPUT;
        }
        let mut name = [0; NAME_CAPACITY];
        name[..14].copy_from_slice(b"flygisk-sample");
        let descriptor = ModuleDescriptor {
            abi_version: ABI_VERSION,
            struct_size: size_of::<ModuleDescriptor>() as u32,
            name,
            callback: Some(callback),
        };
        // The ABI caller provided aligned descriptor storage of the checked size.
        unsafe { output.write(descriptor) };
        STATUS_OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_and_calls_deterministically() {
        let mut descriptor = ModuleDescriptor::empty();
        assert_eq!(
            unsafe {
                flygisk_module_v1(ABI_VERSION, &mut descriptor, size_of::<ModuleDescriptor>())
            },
            STATUS_OK
        );
        let (name, callback) = descriptor.validate().unwrap();
        assert_eq!(name, "flygisk-sample");
        let mut first = 0;
        let mut second = 0;
        assert_eq!(unsafe { callback(42, &mut first) }, STATUS_OK);
        assert_eq!(unsafe { callback(42, &mut second) }, STATUS_OK);
        assert_eq!(first, second);
        assert_ne!(first, 0);
        assert_eq!(
            unsafe { callback(0, std::ptr::null_mut()) },
            STATUS_INVALID_INPUT
        );
    }

    #[test]
    fn rejects_bad_negotiation_without_writing() {
        let mut descriptor = ModuleDescriptor::empty();
        assert_eq!(
            unsafe {
                flygisk_module_v1(
                    ABI_VERSION + 1,
                    &mut descriptor,
                    size_of::<ModuleDescriptor>(),
                )
            },
            STATUS_INCOMPATIBLE_ABI
        );
        assert_eq!(descriptor.abi_version, 0);
        assert_eq!(
            unsafe { flygisk_module_v1(ABI_VERSION, &mut descriptor, 1) },
            STATUS_INCOMPATIBLE_ABI
        );
        assert_eq!(
            unsafe {
                flygisk_module_v1(
                    ABI_VERSION,
                    std::ptr::null_mut(),
                    size_of::<ModuleDescriptor>(),
                )
            },
            STATUS_INVALID_INPUT
        );
    }

    #[test]
    fn catches_rust_panics_before_the_c_boundary() {
        assert_eq!(guarded(|| panic!("test panic")), STATUS_PANICKED);
    }
}
