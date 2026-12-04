//! Minimal JNI vtable helpers and ART native method hooking.

use flygisk_abi::zygisk::{
    JClass, JInt, JIntArray, JLong, JObject, JString, JniEnv, JniNativeMethod,
};
use flygisk_plt::maps::{mapping_address, self_maps, Mapping};
use libc::{c_char, c_int, c_void};
use std::ffi::CStr;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const JNI_FIND_CLASS: usize = 6;
pub const JNI_TO_REFLECTED_METHOD: usize = 9;
pub const JNI_EXCEPTION_CLEAR: usize = 17;
pub const JNI_NEW_GLOBAL_REF: usize = 21;
pub const JNI_DELETE_GLOBAL_REF: usize = 22;
pub const JNI_DELETE_LOCAL_REF: usize = 23;
pub const JNI_GET_OBJECT_CLASS: usize = 31;
pub const JNI_GET_METHOD_ID: usize = 33;
pub const JNI_GET_FIELD_ID: usize = 94;
pub const JNI_GET_INT_FIELD: usize = 100;
pub const JNI_GET_LONG_FIELD: usize = 101;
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

fn readable_range(maps: &[Mapping], address: usize, length: usize) -> bool {
    let address = mapping_address(address);
    address.checked_add(length).is_some_and(|end| {
        maps.iter()
            .any(|m| m.protection & libc::PROT_READ != 0 && m.start <= address && end <= m.end)
    })
}

fn executable_pointer(maps: &[Mapping], pointer: *mut c_void) -> bool {
    // ARM native entrypoints can carry the Thumb bit.
    let address = pointer as usize & !1;
    maps.iter()
        .any(|m| m.contains(address) && m.protection & libc::PROT_EXEC != 0)
}

unsafe fn clear_lookup_exception(env: *mut JniEnv) -> bool {
    let pending = exception_check(env);
    if pending {
        exception_clear(env);
    }
    pending
}

/// ToReflectedMethod decodes ART index IDs. Executable.artMethod contains the real pointer.
/// https://android.googlesource.com/platform/art/+/refs/heads/main/runtime/jni/jni_internal.cc
/// https://android.googlesource.com/platform/libcore/+/refs/heads/main/ojluni/src/main/java/java/lang/reflect/Executable.java
unsafe fn resolve_art_method(
    env: *mut JniEnv,
    cls: JClass,
    mid: *mut c_void,
    is_static: bool,
    maps: &[Mapping],
) -> Option<usize> {
    let direct = mid as usize;
    // AOSP JniIdManager::DecodeGenericId treats even IDs as ArtMethod pointers.
    if direct & 1 == 0 {
        if direct == 0 || direct % core::mem::align_of::<usize>() != 0 {
            return None;
        }
        let flags_address = direct.checked_add(4)?;
        if !readable_range(maps, flags_address, core::mem::size_of::<JInt>()) {
            return None;
        }
        // AOSP Android 10-16 place access_flags_ after the 4-byte declaring-class root.
        let flags = core::ptr::read_volatile(flags_address as *const JInt);
        return (flags & 0x100 != 0 && flags & 0x400 == 0).then_some(direct);
    }
    let reflect: unsafe extern "C" fn(*mut JniEnv, JClass, *mut c_void, u8) -> JObject =
        core::mem::transmute(vtable_entry(env, JNI_TO_REFLECTED_METHOD));
    let object_class: unsafe extern "C" fn(*mut JniEnv, JObject) -> JClass =
        core::mem::transmute(vtable_entry(env, JNI_GET_OBJECT_CLASS));
    let field: unsafe extern "C" fn(
        *mut JniEnv,
        JClass,
        *const c_char,
        *const c_char,
    ) -> *mut c_void = core::mem::transmute(vtable_entry(env, JNI_GET_FIELD_ID));
    let get_int: unsafe extern "C" fn(*mut JniEnv, JObject, *mut c_void) -> JInt =
        core::mem::transmute(vtable_entry(env, JNI_GET_INT_FIELD));
    let get_long: unsafe extern "C" fn(*mut JniEnv, JObject, *mut c_void) -> JLong =
        core::mem::transmute(vtable_entry(env, JNI_GET_LONG_FIELD));

    let reflected = reflect(env, cls, mid, is_static as u8);
    if clear_lookup_exception(env) || reflected.is_null() {
        delete_local_ref(env, reflected);
        return None;
    }
    let reflected_class = object_class(env, reflected);
    let result = (|| {
        if clear_lookup_exception(env) || reflected_class.is_null() {
            return None;
        }
        let flags_field = field(
            env,
            reflected_class,
            b"accessFlags\0".as_ptr().cast(),
            b"I\0".as_ptr().cast(),
        );
        if clear_lookup_exception(env) || flags_field.is_null() {
            return None;
        }
        let flags = get_int(env, reflected, flags_field);
        if clear_lookup_exception(env) || flags & 0x100 == 0 || flags & 0x400 != 0 {
            return None;
        }
        let method_field = field(
            env,
            reflected_class,
            b"artMethod\0".as_ptr().cast(),
            b"J\0".as_ptr().cast(),
        );
        if clear_lookup_exception(env) || method_field.is_null() {
            return None;
        }
        let method = get_long(env, reflected, method_field) as u64;
        if clear_lookup_exception(env) {
            return None;
        }
        let method = usize::try_from(method).ok()?;
        (method != 0 && method % core::mem::align_of::<usize>() == 0).then_some(method)
    })();
    delete_local_ref(env, reflected_class);
    delete_local_ref(env, reflected);
    result
}

unsafe fn find_art_jni_offset(
    method: usize,
    expected: *mut c_void,
    maps: &[Mapping],
) -> Option<usize> {
    let word = core::mem::size_of::<usize>();
    let mut found = None;
    // AOSP Android 10-11 use a 20-byte header; Android 12-16 use 16 bytes.
    // Check only their aligned data slots, never an adjacent ArtMethod.
    for offset in [16, (20 + word - 1) & !(word - 1)] {
        let address = method.checked_add(offset)?;
        if !readable_range(maps, address, word) {
            break;
        }
        if core::ptr::read_volatile(address as *const usize) == expected as usize {
            if found.is_some() {
                return None;
            }
            found = Some(offset);
        }
    }
    found
}

/// Calibrates ART's JNI data slot against a known registered static method.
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
    if env.is_null()
        || (*env).is_null()
        || cls.is_null()
        || name.is_null()
        || sig.is_null()
        || expected_fn_ptr.is_null()
        || exception_check(env)
    {
        return;
    }
    let mid = get_static_method_id(env, cls, name, sig);
    if clear_lookup_exception(env) || mid.is_null() {
        return;
    }
    let Ok(maps) = self_maps() else {
        return;
    };
    let Some(method) = resolve_art_method(env, cls, mid, true, &maps) else {
        return;
    };
    if !executable_pointer(&maps, expected_fn_ptr) {
        return;
    }
    if let Some(offset) = find_art_jni_offset(method, expected_fn_ptr, &maps) {
        ART_JNI_ENTRY_OFFSET.store(offset, Ordering::Relaxed);
    }
}

/// Returns the previous native entrypoint, or null when a request cannot be hooked.
pub unsafe fn hook_jni_native_methods_impl(
    env: *mut JniEnv,
    class_name: *const c_char,
    methods: *mut JniNativeMethod,
    num_methods: c_int,
) {
    hook_jni_native_methods_with_offset(
        env,
        class_name,
        methods,
        num_methods,
        ART_JNI_ENTRY_OFFSET.load(Ordering::Relaxed),
    );
}

unsafe fn hook_jni_native_methods_with_offset(
    env: *mut JniEnv,
    class_name: *const c_char,
    methods: *mut JniNativeMethod,
    num_methods: c_int,
    jni_off: usize,
) {
    if methods.is_null() || num_methods <= 0 {
        return;
    }
    let slice = core::slice::from_raw_parts_mut(methods, num_methods as usize);
    if env.is_null() || (*env).is_null() || class_name.is_null() || exception_check(env) {
        for m in slice {
            m.fn_ptr = core::ptr::null_mut();
        }
        return;
    }
    let cls = find_class(env, class_name);
    if clear_lookup_exception(env) || cls.is_null() {
        for m in slice {
            m.fn_ptr = core::ptr::null_mut();
        }
        delete_local_ref(env, cls);
        return;
    }
    for m in slice {
        let replacement = core::mem::replace(&mut m.fn_ptr, core::ptr::null_mut());
        if m.name.is_null()
            || m.signature.is_null()
            || replacement.is_null()
            || jni_off == usize::MAX
        {
            continue;
        }
        let mut mid = get_method_id(env, cls, m.name, m.signature);
        let mut is_static = false;
        if clear_lookup_exception(env) || mid.is_null() {
            mid = get_static_method_id(env, cls, m.name, m.signature);
            is_static = true;
            if clear_lookup_exception(env) || mid.is_null() {
                continue;
            }
        }
        let Ok(maps) = self_maps() else {
            continue;
        };
        if !executable_pointer(&maps, replacement) {
            continue;
        }
        let Some(method) = resolve_art_method(env, cls, mid, is_static, &maps) else {
            continue;
        };
        let Some(slot) = method.checked_add(jni_off) else {
            continue;
        };
        if !readable_range(&maps, slot, core::mem::size_of::<usize>()) {
            continue;
        }
        let old_ptr = core::ptr::read_volatile(slot as *const *mut c_void);
        if !executable_pointer(&maps, old_ptr) {
            continue;
        }
        let reg = JniNativeMethod {
            name: m.name,
            signature: m.signature,
            fn_ptr: replacement,
        };
        let rc = register_natives(env, cls, &reg, 1);
        if !clear_lookup_exception(env) && rc == 0 {
            m.fn_ptr = old_ptr;
        }
    }
    delete_local_ref(env, cls);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    unsafe extern "C" fn original_native() -> JInt {
        31
    }
    unsafe extern "C" fn replacement_native() -> JInt {
        32
    }

    struct MockJni {
        words: [usize; 8],
        opaque: bool,
        is_static: bool,
        missing_class: bool,
        missing_method: bool,
        missing_field: bool,
        native: bool,
        invalid_art_method: bool,
        pending: bool,
        register_rc: JInt,
        register_exception: bool,
        registered: Vec<usize>,
        reflected_static: Vec<bool>,
        local_refs_deleted: usize,
    }

    impl Default for MockJni {
        fn default() -> Self {
            let mut words = [0; 8];
            words[3] = original_native as *const () as usize;
            Self {
                words,
                opaque: false,
                is_static: false,
                missing_class: false,
                missing_method: false,
                missing_field: false,
                native: true,
                invalid_art_method: false,
                pending: false,
                register_rc: 0,
                register_exception: false,
                registered: Vec::new(),
                reflected_static: Vec::new(),
                local_refs_deleted: 0,
            }
        }
    }

    thread_local! { static MOCK: RefCell<MockJni> = RefCell::new(MockJni::default()); }

    unsafe extern "C" fn mock_find_class(_: *mut JniEnv, _: *const c_char) -> JClass {
        MOCK.with(|m| {
            let mut m = m.borrow_mut();
            if m.missing_class {
                m.pending = true;
                core::ptr::null_mut()
            } else {
                1usize as JClass
            }
        })
    }
    unsafe extern "C" fn mock_exception_check(_: *mut JniEnv) -> u8 {
        MOCK.with(|m| m.borrow().pending as u8)
    }
    unsafe extern "C" fn mock_exception_clear(_: *mut JniEnv) {
        MOCK.with(|m| m.borrow_mut().pending = false);
    }
    unsafe extern "C" fn mock_delete_local_ref(_: *mut JniEnv, _: JObject) {
        MOCK.with(|m| m.borrow_mut().local_refs_deleted += 1);
    }
    fn method_id(is_static: bool) -> *mut c_void {
        MOCK.with(|m| {
            let mut m = m.borrow_mut();
            if m.missing_method || m.is_static != is_static {
                m.pending = true;
                core::ptr::null_mut()
            } else if m.opaque {
                1usize as *mut c_void
            } else {
                let word = core::mem::size_of::<usize>();
                let shift = (4 % word) * 8;
                m.words[4 / word] &= !(0xffffusize << shift);
                m.words[4 / word] |= (if m.native { 0x100usize } else { 0 }) << shift;
                m.words.as_mut_ptr().cast()
            }
        })
    }
    unsafe extern "C" fn mock_get_method_id(
        _: *mut JniEnv,
        _: JClass,
        _: *const c_char,
        _: *const c_char,
    ) -> *mut c_void {
        method_id(false)
    }
    unsafe extern "C" fn mock_get_static_method_id(
        _: *mut JniEnv,
        _: JClass,
        _: *const c_char,
        _: *const c_char,
    ) -> *mut c_void {
        method_id(true)
    }
    unsafe extern "C" fn mock_to_reflected_method(
        _: *mut JniEnv,
        _: JClass,
        _: *mut c_void,
        is_static: u8,
    ) -> JObject {
        MOCK.with(|m| m.borrow_mut().reflected_static.push(is_static != 0));
        2usize as JObject
    }
    unsafe extern "C" fn mock_get_object_class(_: *mut JniEnv, _: JObject) -> JClass {
        3usize as JClass
    }
    unsafe extern "C" fn mock_get_field_id(
        _: *mut JniEnv,
        _: JClass,
        name: *const c_char,
        _: *const c_char,
    ) -> *mut c_void {
        MOCK.with(|m| {
            let mut m = m.borrow_mut();
            if m.missing_field {
                m.pending = true;
                core::ptr::null_mut()
            } else if CStr::from_ptr(name).to_bytes() == b"accessFlags" {
                4usize as *mut c_void
            } else {
                5usize as *mut c_void
            }
        })
    }
    unsafe extern "C" fn mock_get_int_field(_: *mut JniEnv, _: JObject, _: *mut c_void) -> JInt {
        MOCK.with(|m| if m.borrow().native { 0x100 } else { 0 })
    }
    unsafe extern "C" fn mock_get_long_field(_: *mut JniEnv, _: JObject, _: *mut c_void) -> JLong {
        MOCK.with(|m| {
            let mut m = m.borrow_mut();
            if m.invalid_art_method {
                (usize::MAX & !7) as JLong
            } else {
                m.words.as_mut_ptr() as JLong
            }
        })
    }
    unsafe extern "C" fn mock_register_natives(
        _: *mut JniEnv,
        _: JClass,
        methods: *const JniNativeMethod,
        _: JInt,
    ) -> JInt {
        MOCK.with(|m| {
            let mut m = m.borrow_mut();
            m.registered.push((*methods).fn_ptr as usize);
            m.pending = m.register_exception;
            m.register_rc
        })
    }
    fn with_env(mock: MockJni, f: impl FnOnce(*mut JniEnv)) {
        MOCK.with(|m| *m.borrow_mut() = mock);
        let mut table = [core::ptr::null(); JNI_VTABLE_LEN];
        table[JNI_FIND_CLASS] = mock_find_class as *const c_void;
        table[JNI_EXCEPTION_CHECK] = mock_exception_check as *const c_void;
        table[JNI_EXCEPTION_CLEAR] = mock_exception_clear as *const c_void;
        table[JNI_DELETE_LOCAL_REF] = mock_delete_local_ref as *const c_void;
        table[JNI_GET_METHOD_ID] = mock_get_method_id as *const c_void;
        table[JNI_GET_STATIC_METHOD_ID] = mock_get_static_method_id as *const c_void;
        table[JNI_TO_REFLECTED_METHOD] = mock_to_reflected_method as *const c_void;
        table[JNI_GET_OBJECT_CLASS] = mock_get_object_class as *const c_void;
        table[JNI_GET_FIELD_ID] = mock_get_field_id as *const c_void;
        table[JNI_GET_INT_FIELD] = mock_get_int_field as *const c_void;
        table[JNI_GET_LONG_FIELD] = mock_get_long_field as *const c_void;
        table[JNI_REGISTER_NATIVES] = mock_register_natives as *const c_void;
        let mut env = table.as_ptr();
        f(&mut env);
    }
    fn request() -> JniNativeMethod {
        JniNativeMethod {
            name: b"nativeCall\0".as_ptr().cast(),
            signature: b"()I\0".as_ptr().cast(),
            fn_ptr: replacement_native as *mut c_void,
        }
    }
    unsafe fn hook(env: *mut JniEnv, requests: &mut [JniNativeMethod], offset: usize) {
        hook_jni_native_methods_with_offset(
            env,
            b"example/Native\0".as_ptr().cast(),
            requests.as_mut_ptr(),
            requests.len() as c_int,
            offset,
        );
    }

    #[test]
    fn returns_original_for_direct_and_indexed_instance_and_static_ids() {
        for opaque in [false, true] {
            for is_static in [false, true] {
                with_env(
                    MockJni {
                        opaque,
                        is_static,
                        missing_field: !opaque,
                        ..Default::default()
                    },
                    |env| {
                        let mut methods = [request()];
                        unsafe {
                            hook(env, &mut methods, 3 * core::mem::size_of::<usize>());
                        }
                        assert_eq!(methods[0].fn_ptr, original_native as *mut c_void);
                        MOCK.with(|m| {
                            let m = m.borrow();
                            assert_eq!(m.registered, [replacement_native as *const () as usize]);
                            assert_eq!(
                                m.reflected_static,
                                if opaque { vec![is_static] } else { vec![] }
                            );
                            assert_eq!(m.local_refs_deleted, if opaque { 3 } else { 1 });
                            assert!(!m.pending);
                        });
                    },
                );
            }
        }
    }

    #[test]
    fn missing_class_nulls_every_requested_pointer_and_clears_its_exception() {
        with_env(
            MockJni {
                missing_class: true,
                ..Default::default()
            },
            |env| {
                let mut methods = [request(), request()];
                unsafe {
                    hook(env, &mut methods, 3 * core::mem::size_of::<usize>());
                }
                assert!(methods.iter().all(|m| m.fn_ptr.is_null()));
                MOCK.with(|m| {
                    assert!(!m.borrow().pending);
                    assert!(m.borrow().registered.is_empty());
                });
            },
        );
    }

    #[test]
    fn unsupported_or_invalid_method_never_registers_a_replacement() {
        let variants = [
            MockJni {
                missing_method: true,
                ..Default::default()
            },
            MockJni {
                missing_field: true,
                opaque: true,
                ..Default::default()
            },
            MockJni {
                native: false,
                ..Default::default()
            },
            MockJni {
                invalid_art_method: true,
                opaque: true,
                ..Default::default()
            },
            MockJni {
                words: [0; 8],
                ..Default::default()
            },
        ];
        for mock in variants {
            with_env(mock, |env| {
                let mut methods = [request()];
                unsafe {
                    hook(env, &mut methods, 3 * core::mem::size_of::<usize>());
                }
                assert!(methods[0].fn_ptr.is_null());
                MOCK.with(|m| {
                    assert!(m.borrow().registered.is_empty());
                    assert!(!m.borrow().pending);
                });
            });
        }
        with_env(MockJni::default(), |env| {
            let mut methods = [request()];
            unsafe {
                hook(env, &mut methods, usize::MAX);
            }
            assert!(methods[0].fn_ptr.is_null());
            MOCK.with(|m| assert!(m.borrow().registered.is_empty()));
        });
    }

    #[test]
    fn invalid_request_fields_and_environment_return_null_without_registration() {
        with_env(MockJni::default(), |env| {
            let mut methods = [request(), request(), request()];
            methods[0].name = core::ptr::null();
            methods[1].signature = core::ptr::null();
            methods[2].fn_ptr = core::ptr::null_mut();
            unsafe {
                hook(env, &mut methods, 3 * core::mem::size_of::<usize>());
            }
            assert!(methods.iter().all(|m| m.fn_ptr.is_null()));
            MOCK.with(|m| assert!(m.borrow().registered.is_empty()));
        });
        let mut methods = [request()];
        unsafe {
            hook(core::ptr::null_mut(), &mut methods, 0);
        }
        assert!(methods[0].fn_ptr.is_null());
    }

    #[test]
    fn registration_errors_return_null_and_clear_only_the_generated_exception() {
        for (register_rc, register_exception) in [(-1, false), (0, true)] {
            with_env(
                MockJni {
                    register_rc,
                    register_exception,
                    ..Default::default()
                },
                |env| {
                    let mut methods = [request()];
                    unsafe {
                        hook(env, &mut methods, 3 * core::mem::size_of::<usize>());
                    }
                    assert!(methods[0].fn_ptr.is_null());
                    MOCK.with(|m| {
                        assert_eq!(m.borrow().registered.len(), 1);
                        assert!(!m.borrow().pending);
                    });
                },
            );
        }
        with_env(
            MockJni {
                pending: true,
                ..Default::default()
            },
            |env| {
                let mut methods = [request()];
                unsafe {
                    hook(env, &mut methods, 3 * core::mem::size_of::<usize>());
                }
                assert!(methods[0].fn_ptr.is_null());
                MOCK.with(|m| {
                    assert!(m.borrow().pending);
                    assert!(m.borrow().registered.is_empty());
                });
            },
        );
    }

    #[test]
    fn public_probe_and_hook_work_with_index_ids() {
        let previous = ART_JNI_ENTRY_OFFSET.swap(usize::MAX, Ordering::Relaxed);
        let mut words = [0; 8];
        words[16 / core::mem::size_of::<usize>()] = original_native as *const () as usize;
        with_env(
            MockJni {
                words,
                opaque: true,
                is_static: true,
                ..Default::default()
            },
            |env| unsafe {
                probe_art_jni_offset(
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null(),
                    core::ptr::null(),
                    core::ptr::null_mut(),
                );
                assert_eq!(ART_JNI_ENTRY_OFFSET.load(Ordering::Relaxed), usize::MAX);
                probe_art_jni_offset(
                    env,
                    1usize as JClass,
                    b"nativeCall\0".as_ptr().cast(),
                    b"()I\0".as_ptr().cast(),
                    original_native as *mut c_void,
                );
                assert_eq!(ART_JNI_ENTRY_OFFSET.load(Ordering::Relaxed), 16);
                let mut method = request();
                hook_jni_native_methods_impl(
                    env,
                    b"example/Native\0".as_ptr().cast(),
                    &mut method,
                    1,
                );
                assert_eq!(method.fn_ptr, original_native as *mut c_void);
            },
        );
        ART_JNI_ENTRY_OFFSET.store(previous, Ordering::Relaxed);
    }

    #[test]
    fn readable_ranges_validate_tagged_addresses_and_full_mapping_bounds() {
        let maps = [
            Mapping::parse("1000-2000 r--p 0 00:00 0").unwrap(),
            Mapping::parse("2000-3000 ---p 0 00:00 0").unwrap(),
        ];
        let tag = if cfg!(all(target_os = "android", target_arch = "aarch64")) {
            0xb400_0000_0000_0000u64 as usize
        } else {
            0
        };
        assert!(readable_range(&maps, tag | 0x1000, 0x1000));
        assert!(readable_range(&maps, tag | 0x1ff8, 8));
        assert!(!readable_range(&maps, tag | 0x0ff8, 8));
        assert!(!readable_range(&maps, tag | 0x1ff8, 9));
        assert!(!readable_range(&maps, tag | 0x2000, 1));
        assert!(!readable_range(&maps, tag | 0x1ff8, usize::MAX));
    }

    #[test]
    fn probe_accepts_unique_readable_slot_and_rejects_ambiguous_or_unreadable_data() {
        let mut words = [0usize; 8];
        words[16 / core::mem::size_of::<usize>()] = original_native as *const () as usize;
        let maps = self_maps().unwrap();
        let pointer = original_native as *mut c_void;
        let base = words.as_ptr() as usize;
        assert_eq!(
            unsafe { find_art_jni_offset(base, pointer, &maps) },
            Some(16)
        );
        let second =
            (20 + core::mem::size_of::<usize>() - 1) & !(core::mem::size_of::<usize>() - 1);
        words[second / core::mem::size_of::<usize>()] = original_native as *const () as usize;
        assert_eq!(
            unsafe { find_art_jni_offset(words.as_ptr() as usize, pointer, &maps) },
            None
        );
        assert_eq!(
            unsafe { find_art_jni_offset(usize::MAX & !7, pointer, &maps) },
            None
        );
        assert!(!readable_range(&maps, usize::MAX, 8));
    }
}
