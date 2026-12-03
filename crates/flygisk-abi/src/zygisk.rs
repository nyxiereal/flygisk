use libc::{c_char, c_int, c_long, c_void, dev_t, ino_t};

pub const ZYGISK_API_VERSION_1: c_long = 1;
pub const ZYGISK_API_VERSION_2: c_long = 2;
pub const ZYGISK_API_VERSION_3: c_long = 3;
pub const ZYGISK_API_VERSION_4: c_long = 4;
pub const ZYGISK_API_VERSION_5: c_long = 5;

pub const PROCESS_GRANTED_ROOT: u32 = 1 << 0;
pub const PROCESS_ON_DENYLIST: u32 = 1 << 1;
pub const PROCESS_IS_MANAGER: u32 = 1 << 27;
pub const PROCESS_ROOT_IS_APATCH: u32 = 1 << 28;
pub const PROCESS_ROOT_IS_KSU: u32 = 1 << 29;
pub const PROCESS_ROOT_IS_MAGISK: u32 = 1 << 30;
pub const PROCESS_IS_FIRST_STARTED: u32 = 1 << 31;

pub const OPT_FORCE_DENYLIST_UNMOUNT: c_int = 0;
pub const OPT_DLCLOSE_MODULE_LIBRARY: c_int = 1;

pub type JniEnv = *const *const c_void;
pub type JBoolean = u8;
pub type JInt = i32;
pub type JLong = i64;
pub type JObject = *mut c_void;
pub type JClass = JObject;
pub type JString = JObject;
pub type JIntArray = JObject;
pub type JObjectArray = JObject;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct JniNativeMethod {
    pub name: *const c_char,
    pub signature: *const c_char,
    pub fn_ptr: *mut c_void,
}

/// Binary-compatible with zygisk::AppSpecializeArgs (API v4 & v5).
/// Every member is a pointer into the JNI argument storage on the stack.
#[repr(C)]
pub struct AppSpecializeArgs {
    // Required arguments (references in C++ API)
    pub uid: *mut JInt,
    pub gid: *mut JInt,
    pub gids: *mut JIntArray,
    pub runtime_flags: *mut JInt,
    pub rlimits: *mut JObjectArray,
    pub mount_external: *mut JInt,
    pub se_info: *mut JString,
    pub nice_name: *mut JString,
    pub instruction_set: *mut JString,
    pub app_data_dir: *mut JString,

    // Optional arguments (pointers in C++ API)
    pub fds_to_ignore: *mut JIntArray,
    pub is_child_zygote: *mut JBoolean,
    pub is_top_app: *mut JBoolean,
    pub pkg_data_info_list: *mut JObjectArray,
    pub whitelisted_data_info_list: *mut JObjectArray,
    pub mount_data_dirs: *mut JBoolean,
    pub mount_storage_dirs: *mut JBoolean,
    // API v5 (Android 14+)
    pub mount_sysprop_overrides: *mut JBoolean,
}

/// Binary-compatible with zygisk::ServerSpecializeArgs (API v1-v5).
#[repr(C)]
pub struct ServerSpecializeArgs {
    pub uid: *mut JInt,
    pub gid: *mut JInt,
    pub gids: *mut JIntArray,
    pub runtime_flags: *mut JInt,
    pub permitted_capabilities: *mut JLong,
    pub effective_capabilities: *mut JLong,
}

/// Binary-compatible with zygisk::internal::module_abi (size = 6 pointers).
#[repr(C)]
pub struct ModuleAbi {
    pub api_version: c_long,
    pub impl_: *mut c_void,
    pub pre_app_specialize: Option<unsafe extern "C" fn(*mut c_void, *mut AppSpecializeArgs)>,
    pub post_app_specialize: Option<unsafe extern "C" fn(*mut c_void, *const AppSpecializeArgs)>,
    pub pre_server_specialize: Option<unsafe extern "C" fn(*mut c_void, *mut ServerSpecializeArgs)>,
    pub post_server_specialize:
        Option<unsafe extern "C" fn(*mut c_void, *const ServerSpecializeArgs)>,
}

/// Binary-compatible with zygisk::internal::api_table (API v4 & v5, 10 pointers).
/// Verified against Vector v2.2 disassembly:
/// +0x00 impl_, +0x08 registerModule, +0x10 hookJniNativeMethods,
/// +0x18 pltHookRegister, +0x20 exemptFd, +0x28 pltHookCommit,
/// +0x30 connectCompanion, +0x38 setOption, +0x40 getModuleDir, +0x48 getFlags.
#[repr(C)]
pub struct ApiTable {
    pub impl_: *mut c_void,
    pub register_module:
        Option<unsafe extern "C" fn(*mut ApiTable, *mut ModuleAbi) -> bool>,
    pub hook_jni_native_methods:
        Option<unsafe extern "C" fn(*mut JniEnv, *const c_char, *mut JniNativeMethod, c_int)>,
    pub plt_hook_register: Option<
        unsafe extern "C" fn(dev_t, ino_t, *const c_char, *mut c_void, *mut *mut c_void),
    >,
    pub exempt_fd: Option<unsafe extern "C" fn(c_int) -> bool>,
    pub plt_hook_commit: Option<unsafe extern "C" fn() -> bool>,
    pub connect_companion: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub set_option: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    pub get_module_dir: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub get_flags: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
}

pub type ZygiskModuleEntryFn = unsafe extern "C" fn(*mut ApiTable, *mut JniEnv);
pub type ZygiskCompanionEntryFn = unsafe extern "C" fn(c_int);

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn abi_table_layout_matches_zygisk_v4() {
        let ptr = size_of::<*mut c_void>();
        assert_eq!(size_of::<ModuleAbi>(), 6 * ptr);
        assert_eq!(size_of::<ApiTable>(), 10 * ptr);
        assert_eq!(offset_of!(ApiTable, register_module), ptr);
        assert_eq!(offset_of!(ApiTable, set_option), 7 * ptr);
        assert_eq!(offset_of!(ApiTable, get_flags), 9 * ptr);
        assert_eq!(PROCESS_IS_MANAGER, 1 << 27);
        assert_eq!(PROCESS_ROOT_IS_KSU, 1 << 29);
        assert_eq!(PROCESS_IS_FIRST_STARTED, 1 << 31);
    }
}
