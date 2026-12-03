//! Minimal JNI vtable helpers and ART native method hooking.

use flygisk_abi::zygisk::{JClass, JInt, JIntArray, JObject, JString, JniEnv, JniNativeMethod};
use libc::{c_char, c_int, c_void};
use std::ffi::CStr;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const JNI_FIND_CLASS: usize = 6;
pub const JNI_EXCEPTION_CLEAR: usize = 17;
pub const JNI_NEW_GLOBAL_REF: usize = 21;
pub const JNI_DELETE_GLOBAL_REF: usize = 22;
pub const JNI_DELETE_LOCAL_REF: usize = 23;
pub const JNI_GET_METHOD_ID: usize = 33;
pub const JNI_GET_STATIC_METHOD_ID: usize = 113;
pub const JNI_GET_STRING_UTF_CHARS: usize = 169;
pub const JNI_RELEASE_STRING_UTF_CHARS: usize = 170;
pub const JNI_GET_ARRAY_LENGTH: usize = 171;
pub const JNI_NEW_INT_ARRAY: usize = 179;
pub const JNI_GET_INT_ARRAY_REGION: usize = 203;
pub const JNI_SET_INT_ARRAY_REGION: usize = 211;
pub const JNI_REGISTER_NATIVES: usize = 215;
pub const JNI_EXCEPTION_CHECK: usize = 228;
pub const JNI_VTABLE_LEN: usize = 233;

pub type RegisterNativesFn =
    unsafe extern "C" fn(*mut JniEnv, JClass, *const JniNativeMethod, JInt) -> JInt;

static ART_JNI_ENTRY_OFFSET: AtomicUsize = AtomicUsize::new(usize::MAX);

#[inline]
unsafe fn vtable_entry(env: *mut JniEnv, index: usize) -> *const c_void {
    let table = *env;
    *table.add(index)
}

pub unsafe fn find_class(env: *mut JniEnv, name: *const c_char) -> JClass {
    let f: unsafe extern "C" fn(*mut JniEnv, *const c_char) -> JClass =
        core::mem::transmute(vtable_entry(env, JNI_FIND_CLASS));
    f(env, name)
}

pub unsafe fn exception_check(env: *mut JniEnv) -> bool {
    let f: unsafe extern "C" fn(*mut JniEnv) -> u8 =
        core::mem::transmute(vtable_entry(env, JNI_EXCEPTION_CHECK));
    f(env) != 0
}

pub unsafe fn exception_clear(env: *mut JniEnv) {
    let f: unsafe extern "C" fn(*mut JniEnv) =
        core::mem::transmute(vtable_entry(env, JNI_EXCEPTION_CLEAR));
    f(env);
}

pub unsafe fn new_global_ref(env: *mut JniEnv, obj: JObject) -> JObject {
    let f: unsafe extern "C" fn(*mut JniEnv, JObject) -> JObject =
        core::mem::transmute(vtable_entry(env, JNI_NEW_GLOBAL_REF));
    f(env, obj)
}

pub unsafe fn delete_global_ref(env: *mut JniEnv, obj: JObject) {
    if obj.is_null() {
        return;
    }
    let f: unsafe extern "C" fn(*mut JniEnv, JObject) =
        core::mem::transmute(vtable_entry(env, JNI_DELETE_GLOBAL_REF));
    f(env, obj);
}

pub unsafe fn delete_local_ref(env: *mut JniEnv, obj: JObject) {
    if obj.is_null() {
        return;
    }
    let f: unsafe extern "C" fn(*mut JniEnv, JObject) =
        core::mem::transmute(vtable_entry(env, JNI_DELETE_LOCAL_REF));
    f(env, obj);
}

pub unsafe fn get_method_id(
    env: *mut JniEnv,
    cls: JClass,
    name: *const c_char,
    sig: *const c_char,
) -> *mut c_void {
    let f: unsafe extern "C" fn(*mut JniEnv, JClass, *const c_char, *const c_char) -> *mut c_void =
        core::mem::transmute(vtable_entry(env, JNI_GET_METHOD_ID));
    f(env, cls, name, sig)
}

pub unsafe fn get_static_method_id(
    env: *mut JniEnv,
    cls: JClass,
    name: *const c_char,
    sig: *const c_char,
) -> *mut c_void {
    let f: unsafe extern "C" fn(*mut JniEnv, JClass, *const c_char, *const c_char) -> *mut c_void =
        core::mem::transmute(vtable_entry(env, JNI_GET_STATIC_METHOD_ID));
    f(env, cls, name, sig)
}

pub unsafe fn register_natives(
    env: *mut JniEnv,
    cls: JClass,
    methods: *const JniNativeMethod,
    count: JInt,
) -> JInt {
    let f: RegisterNativesFn = core::mem::transmute(vtable_entry(env, JNI_REGISTER_NATIVES));
    f(env, cls, methods, count)
}

pub unsafe fn jstring_to_string(env: *mut JniEnv, jstr: JString) -> String {
    if env.is_null() || jstr.is_null() {
        return String::new();
    }
    let get_utf: unsafe extern "C" fn(*mut JniEnv, JString, *mut u8) -> *const c_char =
        core::mem::transmute(vtable_entry(env, JNI_GET_STRING_UTF_CHARS));
    let rel_utf: unsafe extern "C" fn(*mut JniEnv, JString, *const c_char) =
        core::mem::transmute(vtable_entry(env, JNI_RELEASE_STRING_UTF_CHARS));

    let ptr = get_utf(env, jstr, core::ptr::null_mut());
    if ptr.is_null() {
        if exception_check(env) {
            exception_clear(env);
        }
        return String::new();
    }
    let s = CStr::from_ptr(ptr).to_string_lossy().into_owned();
    rel_utf(env, jstr, ptr);
    s
}

pub unsafe fn append_fds_to_int_array(
    env: *mut JniEnv,
    existing: JIntArray,
    extra: &[c_int],
) -> JIntArray {
    if env.is_null() || extra.is_empty() {
        return existing;
    }
    let get_len: unsafe extern "C" fn(*mut JniEnv, JIntArray) -> JInt =
        core::mem::transmute(vtable_entry(env, JNI_GET_ARRAY_LENGTH));
    let new_arr: unsafe extern "C" fn(*mut JniEnv, JInt) -> JIntArray =
        core::mem::transmute(vtable_entry(env, JNI_NEW_INT_ARRAY));
    let get_reg: unsafe extern "C" fn(*mut JniEnv, JIntArray, JInt, JInt, *mut JInt) =
        core::mem::transmute(vtable_entry(env, JNI_GET_INT_ARRAY_REGION));
    let set_reg: unsafe extern "C" fn(*mut JniEnv, JIntArray, JInt, JInt, *const JInt) =
        core::mem::transmute(vtable_entry(env, JNI_SET_INT_ARRAY_REGION));

    let old_len = if existing.is_null() {
        0
    } else {
        get_len(env, existing).max(0) as usize
    };
    let mut vals = vec![0i32; old_len + extra.len()];
    if old_len > 0 {
        get_reg(env, existing, 0, old_len as JInt, vals.as_mut_ptr());
    }
    for (i, &fd) in extra.iter().enumerate() {
        vals[old_len + i] = fd;
    }
    let out = new_arr(env, vals.len() as JInt);
    if out.is_null() {
        if exception_check(env) {
            exception_clear(env);
        }
        return existing;
    }
    set_reg(env, out, 0, vals.len() as JInt, vals.as_ptr());
    out
}

/// Probes the byte offset of `entry_point_from_jni_` inside ART's `ArtMethod`
/// using a known registered static method on `com/android/internal/os/Zygote`.
pub unsafe fn probe_art_jni_offset(
    env: *mut JniEnv,
    cls: JClass,
    name: *const c_char,
    sig: *const c_char,
    expected_fn_ptr: *mut c_void,
) {
    if ART_JNI_ENTRY_OFFSET.load(Ordering::Relaxed) != usize::MAX {
        return;
    }
    if env.is_null() || cls.is_null() || expected_fn_ptr.is_null() {
        return;
    }
    let mid = get_static_method_id(env, cls, name, sig);
    if exception_check(env) {
        exception_clear(env);
        return;
    }
    // Opaque jmethodIDs have LSB set in ART; direct ArtMethod pointers are aligned.
    if mid.is_null() || ((mid as usize) & 1) != 0 {
        return;
    }
    let words = mid as *const usize;
    let target = expected_fn_ptr as usize;
    for idx in 0..16usize {
        if core::ptr::read_volatile(words.add(idx)) == target {
            ART_JNI_ENTRY_OFFSET.store(idx * core::mem::size_of::<usize>(), Ordering::Relaxed);
            return;
        }
    }
}

/// Zygisk `hookJniNativeMethods` implementation.
/// Replaces each requested native method via `RegisterNatives` and writes back
/// the previous native pointer into `methods[i].fn_ptr` when discoverable.
pub unsafe fn hook_jni_native_methods_impl(
    env: *mut JniEnv,
    class_name: *const c_char,
    methods: *mut JniNativeMethod,
    num_methods: c_int,
) {
    if env.is_null() || class_name.is_null() || methods.is_null() || num_methods <= 0 {
        return;
    }
    let cls = find_class(env, class_name);
    if cls.is_null() || exception_check(env) {
        exception_clear(env);
        return;
    }

    let jni_off = ART_JNI_ENTRY_OFFSET.load(Ordering::Relaxed);
    let slice = core::slice::from_raw_parts_mut(methods, num_methods as usize);
    for m in slice.iter_mut() {
        if m.name.is_null() || m.signature.is_null() || m.fn_ptr.is_null() {
            continue;
        }
        let mut old_ptr: *mut c_void = core::ptr::null_mut();
        if jni_off != usize::MAX {
            let mut mid = get_method_id(env, cls, m.name, m.signature);
            if exception_check(env) || mid.is_null() {
                exception_clear(env);
                mid = get_static_method_id(env, cls, m.name, m.signature);
                if exception_check(env) {
                    exception_clear(env);
                    mid = core::ptr::null_mut();
                }
            }
            if !mid.is_null() && ((mid as usize) & 1) == 0 {
                let slot = (mid as usize + jni_off) as *const *mut c_void;
                old_ptr = core::ptr::read_volatile(slot);
            }
        }
        if old_ptr.is_null() {
            m.fn_ptr = core::ptr::null_mut();
            continue;
        }

        let reg = JniNativeMethod {
            name: m.name,
            signature: m.signature,
            fn_ptr: m.fn_ptr,
        };
        let rc = register_natives(env, cls, &reg, 1);
        if exception_check(env) || rc != 0 {
            exception_clear(env);
            m.fn_ptr = core::ptr::null_mut();
        } else {
            m.fn_ptr = old_ptr;
        }
    }

    delete_local_ref(env, cls);
}
