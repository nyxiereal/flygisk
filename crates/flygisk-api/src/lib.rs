//! ABI for modules explicitly loaded into the laboratory process.
//! Native modules must be trusted. Descriptor checks cannot sandbox machine code.

pub const ABI_VERSION: u32 = 1;
pub const ENTRY_SYMBOL: &[u8] = b"flygisk_module_v1\0";
pub const NAME_CAPACITY: usize = 64;
pub const STATUS_OK: i32 = 0;
pub const STATUS_INVALID_INPUT: i32 = 1;
pub const STATUS_INCOMPATIBLE_ABI: i32 = 2;
pub const STATUS_PANICKED: i32 = 3;

/// Writes one output on success and returns a status code.
///
/// # Safety
/// The caller supplies an aligned, writable `u64` pointer for the call's duration.
/// The callback must not retain it or unwind across the C boundary.
pub type Callback = unsafe extern "C" fn(input: u64, output: *mut u64) -> i32;

/// Negotiates an ABI and writes one descriptor on success.
///
/// # Safety
/// The caller supplies aligned storage for `output_size` bytes. The module checks
/// the requested ABI and size before writing and must not unwind or retain storage.
pub type EntryPoint = unsafe extern "C" fn(
    host_abi_version: u32,
    output: *mut ModuleDescriptor,
    output_size: usize,
) -> i32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ModuleDescriptor {
    pub abi_version: u32,
    pub struct_size: u32,
    /// NUL-terminated UTF-8 name stored in the descriptor, without borrowed pointers.
    pub name: [u8; NAME_CAPACITY],
    pub callback: Option<Callback>,
}

impl ModuleDescriptor {
    pub const fn empty() -> Self {
        Self {
            abi_version: 0,
            struct_size: 0,
            name: [0; NAME_CAPACITY],
            callback: None,
        }
    }

    /// Checks the ABI shape. Calling the function still requires a trusted module.
    pub fn validate(&self) -> Result<(&str, Callback), &'static str> {
        if self.abi_version != ABI_VERSION {
            return Err("unsupported module ABI version");
        }
        if self.struct_size as usize != size_of::<Self>() {
            return Err("module descriptor size mismatch");
        }
        let length = self
            .name
            .iter()
            .position(|byte| *byte == 0)
            .ok_or("module name is not NUL-terminated")?;
        let name =
            std::str::from_utf8(&self.name[..length]).map_err(|_| "module name is not UTF-8")?;
        if name.is_empty() || name.chars().any(char::is_control) {
            return Err("module name is empty or contains control characters");
        }
        let callback = self.callback.ok_or("module callback is missing")?;
        Ok((name, callback))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" fn callback(_: u64, _: *mut u64) -> i32 {
        STATUS_OK
    }

    fn descriptor() -> ModuleDescriptor {
        let mut descriptor = ModuleDescriptor {
            abi_version: ABI_VERSION,
            struct_size: size_of::<ModuleDescriptor>() as u32,
            name: [0; NAME_CAPACITY],
            callback: Some(callback),
        };
        descriptor.name[..4].copy_from_slice(b"test");
        descriptor
    }

    #[test]
    fn validates_version_size_callback_and_name() {
        assert_eq!(descriptor().validate().unwrap().0, "test");
        let mut invalid = descriptor();
        invalid.abi_version += 1;
        assert!(invalid.validate().is_err());
        invalid = descriptor();
        invalid.struct_size -= 1;
        assert!(invalid.validate().is_err());
        invalid = descriptor();
        invalid.callback = None;
        assert!(invalid.validate().is_err());
        invalid = descriptor();
        invalid.name.fill(b'x');
        assert!(invalid.validate().is_err());
        invalid.name[0] = 0;
        assert!(invalid.validate().is_err());
        invalid.name[..2].copy_from_slice(&[0xff, 0]);
        assert!(invalid.validate().is_err());
        invalid.name[..2].copy_from_slice(b"\n\0");
        assert!(invalid.validate().is_err());
    }
}
