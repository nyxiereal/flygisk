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

/// API v3/v4 use the first 17 fields; API v5 appends mount_sysprop_overrides.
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
    // API v5
    pub mount_sysprop_overrides: *mut JBoolean,
}

/// API v1/v2 omit rlimits and fds_to_ignore, shifting the remaining fields.
#[repr(C)]
pub struct AppSpecializeArgsV1 {
    pub uid: *mut JInt,
    pub gid: *mut JInt,
    pub gids: *mut JIntArray,
    pub runtime_flags: *mut JInt,
    pub mount_external: *mut JInt,
    pub se_info: *mut JString,
    pub nice_name: *mut JString,
    pub instruction_set: *mut JString,
    pub app_data_dir: *mut JString,
    pub is_child_zygote: *mut JBoolean,
    pub is_top_app: *mut JBoolean,
    pub pkg_data_info_list: *mut JObjectArray,
    pub whitelisted_data_info_list: *mut JObjectArray,
    pub mount_data_dirs: *mut JBoolean,
    pub mount_storage_dirs: *mut JBoolean,
}

impl From<&AppSpecializeArgs> for AppSpecializeArgsV1 {
    fn from(a: &AppSpecializeArgs) -> Self {
        Self {
            uid: a.uid,
            gid: a.gid,
            gids: a.gids,
            runtime_flags: a.runtime_flags,
            mount_external: a.mount_external,
            se_info: a.se_info,
            nice_name: a.nice_name,
            instruction_set: a.instruction_set,
            app_data_dir: a.app_data_dir,
            is_child_zygote: a.is_child_zygote,
            is_top_app: a.is_top_app,
            pkg_data_info_list: a.pkg_data_info_list,
            whitelisted_data_info_list: a.whitelisted_data_info_list,
            mount_data_dirs: a.mount_data_dirs,
            mount_storage_dirs: a.mount_storage_dirs,
        }
    }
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
    pub pre_app_specialize: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
    pub post_app_specialize: Option<unsafe extern "C" fn(*mut c_void, *const c_void)>,
    pub pre_server_specialize: Option<unsafe extern "C" fn(*mut c_void, *mut ServerSpecializeArgs)>,
    pub post_server_specialize:
        Option<unsafe extern "C" fn(*mut c_void, *const ServerSpecializeArgs)>,
}

impl ModuleAbi {
    /// API v3/v4 use the first 17 fields of the v5 arguments unchanged.
    pub unsafe fn pre_app(&self, args: *mut AppSpecializeArgs) {
        if let Some(callback) = self.pre_app_specialize {
            if self.api_version <= ZYGISK_API_VERSION_2 {
                let mut legacy = AppSpecializeArgsV1::from(&*args);
                callback(self.impl_, (&mut legacy as *mut AppSpecializeArgsV1).cast());
            } else {
                callback(self.impl_, args.cast());
            }
        }
    }

    pub unsafe fn post_app(&self, args: *const AppSpecializeArgs) {
        if let Some(callback) = self.post_app_specialize {
            if self.api_version <= ZYGISK_API_VERSION_2 {
                let legacy = AppSpecializeArgsV1::from(&*args);
                callback(self.impl_, (&legacy as *const AppSpecializeArgsV1).cast());
            } else {
                callback(self.impl_, args.cast());
            }
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ApiTableBase {
    pub impl_: *mut c_void,
    pub register_module: Option<unsafe extern "C" fn(*mut ApiTable, *mut ModuleAbi) -> bool>,
}

/// API v1 uses regex PLT hooks and has no module-directory or flags callbacks.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ApiTableV1 {
    pub base: ApiTableBase,
    pub hook_jni_native_methods:
        Option<unsafe extern "C" fn(*mut JniEnv, *const c_char, *mut JniNativeMethod, c_int)>,
    pub plt_hook_register:
        Option<unsafe extern "C" fn(*const c_char, *const c_char, *mut c_void, *mut *mut c_void)>,
    pub plt_hook_exclude: Option<unsafe extern "C" fn(*const c_char, *const c_char)>,
    pub plt_hook_commit: Option<unsafe extern "C" fn() -> bool>,
    pub connect_companion: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub set_option: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
}

/// API v2/v3 append directory and flags callbacks to the v1 table.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ApiTableV2 {
    pub v1: ApiTableV1,
    pub get_module_dir: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub get_flags: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
}

/// API v4/v5 replace the regex register/exclude slots with dev/inode and exemptFd.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ApiTableV4 {
    pub base: ApiTableBase,
    pub hook_jni_native_methods:
        Option<unsafe extern "C" fn(*mut JniEnv, *const c_char, *mut JniNativeMethod, c_int)>,
    pub plt_hook_register:
        Option<unsafe extern "C" fn(dev_t, ino_t, *const c_char, *mut c_void, *mut *mut c_void)>,
    pub exempt_fd: Option<unsafe extern "C" fn(c_int) -> bool>,
    pub plt_hook_commit: Option<unsafe extern "C" fn() -> bool>,
    pub connect_companion: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub set_option: Option<unsafe extern "C" fn(*mut c_void, c_int)>,
    pub get_module_dir: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    pub get_flags: Option<unsafe extern "C" fn(*mut c_void) -> u32>,
}

/// Layouts follow Magisk native/src/core/zygisk/module.hpp.
#[repr(C)]
pub union ApiTable {
    pub base: ApiTableBase,
    pub v1: ApiTableV1,
    pub v2: ApiTableV2,
    pub v4: ApiTableV4,
}

impl ApiTable {
    pub fn empty() -> Self {
        // Every member consists only of nullable pointers and nullable callbacks.
        unsafe { core::mem::zeroed() }
    }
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
        assert_eq!(offset_of!(ApiTableBase, register_module), ptr);
        assert_eq!(offset_of!(ApiTableV4, set_option), 7 * ptr);
        assert_eq!(offset_of!(ApiTableV4, get_flags), 9 * ptr);
        assert_eq!(PROCESS_IS_MANAGER, 1 << 27);
        assert_eq!(PROCESS_ROOT_IS_KSU, 1 << 29);
        assert_eq!(PROCESS_IS_FIRST_STARTED, 1 << 31);
    }

    #[test]
    fn legacy_tables_and_argument_offsets_match_upstream() {
        let ptr = size_of::<*mut c_void>();
        assert_eq!(size_of::<ApiTableBase>(), 2 * ptr);
        assert_eq!(size_of::<ApiTableV1>(), 8 * ptr);
        assert_eq!(size_of::<ApiTableV2>(), 10 * ptr);
        assert_eq!(size_of::<ApiTableV4>(), 10 * ptr);
        assert_eq!(offset_of!(ApiTableV1, plt_hook_register), 3 * ptr);
        assert_eq!(offset_of!(ApiTableV1, plt_hook_exclude), 4 * ptr);
        assert_eq!(offset_of!(ApiTableV1, set_option), 7 * ptr);
        assert_eq!(offset_of!(ApiTableV2, get_module_dir), 8 * ptr);
        assert_eq!(offset_of!(ApiTableV2, get_flags), 9 * ptr);
        assert_eq!(size_of::<AppSpecializeArgsV1>(), 15 * ptr);
        assert_eq!(offset_of!(AppSpecializeArgsV1, mount_external), 4 * ptr);
        assert_eq!(offset_of!(AppSpecializeArgsV1, is_child_zygote), 9 * ptr);
        assert_eq!(
            offset_of!(AppSpecializeArgsV1, mount_storage_dirs),
            14 * ptr
        );
        assert_eq!(size_of::<AppSpecializeArgs>(), 18 * ptr);
        assert_eq!(offset_of!(AppSpecializeArgs, rlimits), 4 * ptr);
        assert_eq!(offset_of!(AppSpecializeArgs, fds_to_ignore), 10 * ptr);
        assert_eq!(
            offset_of!(AppSpecializeArgs, mount_sysprop_overrides),
            17 * ptr
        );
        assert_eq!(size_of::<ServerSpecializeArgs>(), 6 * ptr);
    }

    #[test]
    fn legacy_adapter_copies_each_reference_in_abi_order() {
        let fields: [usize; 18] = core::array::from_fn(|i| (i + 1) * 16);
        let args: AppSpecializeArgs = unsafe { core::mem::transmute(fields) };
        let legacy = AppSpecializeArgsV1::from(&args);
        let actual: [usize; 15] = unsafe { core::mem::transmute(legacy) };
        assert_eq!(
            actual,
            [16, 32, 48, 64, 96, 112, 128, 144, 160, 192, 208, 224, 240, 256, 272]
        );
    }

    unsafe extern "C" fn legacy_pre(state: *mut c_void, args: *mut c_void) {
        let args = &*args.cast::<AppSpecializeArgsV1>();
        *args.uid += 1;
        *args.mount_external += 2;
        *args.mount_storage_dirs = 1;
        *state.cast::<u32>() += 1;
    }

    unsafe extern "C" fn legacy_post(state: *mut c_void, args: *const c_void) {
        let args = &*args.cast::<AppSpecializeArgsV1>();
        assert_eq!(*args.uid, 10001);
        assert_eq!(*args.mount_external, 4);
        assert_eq!(*args.mount_storage_dirs, 1);
        assert!(args.is_child_zygote.is_null());
        *state.cast::<u32>() += 1;
    }

    unsafe extern "C" fn modern_pre(state: *mut c_void, args: *mut c_void) {
        let args = &*args.cast::<AppSpecializeArgs>();
        *args.uid += 1;
        *args.mount_external += 2;
        *args.mount_storage_dirs = 1;
        *state.cast::<u32>() += 1;
    }

    unsafe extern "C" fn modern_post(state: *mut c_void, args: *const c_void) {
        let args = &*args.cast::<AppSpecializeArgs>();
        assert_eq!(*args.uid, 10001);
        assert_eq!(*args.mount_external, 4);
        assert_eq!(*args.mount_storage_dirs, 1);
        *state.cast::<u32>() += 1;
    }

    #[test]
    fn all_api_versions_preserve_argument_mutation_and_post_callbacks() {
        for version in 1..=5 {
            let mut uid = 10000;
            let mut mount_external = 2;
            let mut mount_storage_dirs = 0;
            let mut calls = 0u32;
            let mut args: AppSpecializeArgs = unsafe { core::mem::zeroed() };
            args.uid = &mut uid;
            args.mount_external = &mut mount_external;
            args.mount_storage_dirs = &mut mount_storage_dirs;
            let abi = ModuleAbi {
                api_version: version,
                impl_: (&mut calls as *mut u32).cast(),
                pre_app_specialize: Some(if version <= 2 { legacy_pre } else { modern_pre }),
                post_app_specialize: Some(if version <= 2 {
                    legacy_post
                } else {
                    modern_post
                }),
                pre_server_specialize: None,
                post_server_specialize: None,
            };
            unsafe {
                abi.pre_app(&mut args);
                abi.post_app(&args);
            }
            assert_eq!(calls, 2);
            assert_eq!(uid, 10001);
            assert_eq!(mount_external, 4);
            assert_eq!(mount_storage_dirs, 1);
            assert!(args.rlimits.is_null());
            assert!(args.fds_to_ignore.is_null());
        }
    }
}
