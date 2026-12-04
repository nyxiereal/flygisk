//! Runtime PLT/GOT relocation patching with exact page-protection restoration.

use crate::maps::{self_maps, Mapping};
use crate::packed::decode_aps2;
use libc::{c_char, c_int, c_void, dev_t, dl_iterate_phdr, dl_phdr_info, ino_t, mprotect, size_t};
use std::ffi::CStr;
use std::io;
use std::sync::Mutex;

const PT_DYNAMIC: u32 = 2;

const DT_NULL: usize = 0;
const DT_PLTRELSZ: usize = 2;
const DT_STRTAB: usize = 5;
const DT_SYMTAB: usize = 6;
const DT_RELA: usize = 7;
const DT_RELASZ: usize = 8;
const DT_STRSZ: usize = 10;
const DT_REL: usize = 17;
const DT_RELSZ: usize = 18;
const DT_PLTREL: usize = 20;
const DT_JMPREL: usize = 23;
const DT_ANDROID_REL: usize = 0x6000_000f;
const DT_ANDROID_RELSZ: usize = 0x6000_0010;
const DT_ANDROID_RELA: usize = 0x6000_0011;
const DT_ANDROID_RELASZ: usize = 0x6000_0012;

#[cfg(target_arch = "aarch64")]
const R_JUMP_SLOT: u32 = 1026;
#[cfg(target_arch = "aarch64")]
const R_GLOB_DAT: u32 = 1025;
#[cfg(target_arch = "aarch64")]
const R_ABS: u32 = 257;

#[cfg(target_arch = "arm")]
const R_JUMP_SLOT: u32 = 22;
#[cfg(target_arch = "arm")]
const R_GLOB_DAT: u32 = 21;
#[cfg(target_arch = "arm")]
const R_ABS: u32 = 2;

#[cfg(target_arch = "x86_64")]
const R_JUMP_SLOT: u32 = 7;
#[cfg(target_arch = "x86_64")]
const R_GLOB_DAT: u32 = 6;
#[cfg(target_arch = "x86_64")]
const R_ABS: u32 = 1;

#[cfg(target_arch = "x86")]
const R_JUMP_SLOT: u32 = 7;
#[cfg(target_arch = "x86")]
const R_GLOB_DAT: u32 = 6;
#[cfg(target_arch = "x86")]
const R_ABS: u32 = 1;

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct ElfDyn {
    d_tag: i64,
    d_val: u64,
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct ElfDyn {
    d_tag: i32,
    d_val: u32,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct ElfSym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct ElfSym {
    st_name: u32,
    st_value: u32,
    st_size: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct ElfRela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct ElfRela {
    r_offset: u32,
    r_info: u32,
    r_addend: i32,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct ElfRel {
    r_offset: u64,
    r_info: u64,
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct ElfRel {
    r_offset: u32,
    r_info: u32,
}

#[derive(Clone, Debug)]
struct PendingHook {
    dev: dev_t,
    ino: ino_t,
    base: Option<usize>,
    symbol: String,
    new_func: usize,
    old_func_out: usize,
}

#[derive(Clone, Copy, Debug)]
struct SavedSlot {
    slot_addr: usize,
    orig_val: usize,
    orig_prot: c_int,
}

static MODULE_PENDING: Mutex<Vec<PendingHook>> = Mutex::new(Vec::new());
static INTERNAL_SAVED: Mutex<Vec<SavedSlot>> = Mutex::new(Vec::new());
static NATIVE_PATCH: Mutex<()> = Mutex::new(());

struct ResolvedRequest {
    req_idx: usize,
    slot_addr: usize,
    orig_prot: c_int,
}

#[derive(Clone, Copy)]
enum SymbolMatch<'a> {
    Exact(&'a str),
    Prefix(&'a str),
}

impl SymbolMatch<'_> {
    fn matches(self, name_bytes: &[u8]) -> bool {
        match self {
            Self::Exact(s) => name_bytes == s.as_bytes(),
            Self::Prefix(s) => name_bytes.starts_with(s.as_bytes()),
        }
    }
}

enum MatchTarget<'a> {
    PathSuffix(&'a str, SymbolMatch<'a>),
    DevInoList(&'a [PendingHook]),
}

struct WalkCtx<'a> {
    maps: &'a [Mapping],
    target: MatchTarget<'a>,
    found: Vec<ResolvedRequest>,
}

unsafe extern "C" fn walk_phdr_cb(
    info: *mut dl_phdr_info,
    _size: size_t,
    data: *mut c_void,
) -> c_int {
    if info.is_null() || data.is_null() {
        return 0;
    }
    let info = &*info;
    let ctx = &mut *(data as *mut WalkCtx<'_>);
    let load_bias = info.dlpi_addr as usize;
    let phdrs = core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);

    let mut dynamic_ptr: *const ElfDyn = core::ptr::null();
    let mut probe_addr = load_bias;
    for ph in phdrs {
        if ph.p_type == PT_DYNAMIC {
            dynamic_ptr = load_bias.wrapping_add(ph.p_vaddr as usize) as *const ElfDyn;
            probe_addr = dynamic_ptr as usize;
            break;
        }
    }
    if dynamic_ptr.is_null() {
        return 0;
    }

    let name = if !info.dlpi_name.is_null() {
        CStr::from_ptr(info.dlpi_name).to_string_lossy().into_owned()
    } else {
        String::new()
    };

    let (dev, ino) = ctx
        .maps
        .iter()
        .find(|m| m.contains(probe_addr) && m.inode != 0)
        .map(|m| {
            (
                libc::makedev(m.device_major as _, m.device_minor as _),
                m.inode as ino_t,
            )
        })
        .unwrap_or((0, 0));

    let obj = LoadedObject {
        load_bias,
        dynamic_ptr,
    };

    match ctx.target {
        MatchTarget::PathSuffix(suffix, symbol) => {
            let name_matches = name.ends_with(suffix)
                || ctx.maps.iter().any(|m| {
                    m.inode != 0
                        && m.inode as ino_t == ino
                        && libc::makedev(m.device_major as _, m.device_minor as _) == dev
                        && m.path_ends_with(suffix)
                });
            if name_matches {
                for slot_addr in find_matching_slots(&obj, symbol, ctx.maps) {
                    if let Some(m) = ctx.maps.iter().find(|m| m.contains(slot_addr)) {
                        ctx.found.push(ResolvedRequest {
                            req_idx: 0,
                            slot_addr,
                            orig_prot: m.protection,
                        });
                    }
                }
            }
        }
        MatchTarget::DevInoList(reqs) => {
            for (req_idx, req) in reqs.iter().enumerate() {
                if dev != req.dev || ino != req.ino {
                    continue;
                }
                if req.base.is_some_and(|base| {
                    phdrs
                        .iter()
                        .filter(|ph| ph.p_type == 1)
                        .filter_map(|ph| load_bias.checked_add(ph.p_vaddr as usize))
                        .min()
                        != Some(base)
                }) {
                    continue;
                }
                for slot_addr in
                    find_matching_slots(&obj, SymbolMatch::Exact(&req.symbol), ctx.maps)
                {
                    if let Some(m) = ctx.maps.iter().find(|m| m.contains(slot_addr)) {
                        ctx.found.push(ResolvedRequest {
                            req_idx,
                            slot_addr,
                            orig_prot: m.protection,
                        });
                    }
                }
            }
        }
    }
    0
}

struct LoadedObject {
    load_bias: usize,
    dynamic_ptr: *const ElfDyn,
}

fn page_size() -> usize {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as usize } else { 4096 }
}

fn is_pointer_reloc(r_type: u32) -> bool {
    r_type == R_JUMP_SLOT || r_type == R_GLOB_DAT || r_type == R_ABS
}

fn resolve_dyn_addr(load_bias: usize, val: usize) -> usize {
    if val >= load_bias && load_bias != 0 {
        val
    } else {
        load_bias.wrapping_add(val)
    }
}

unsafe fn find_matching_slots(
    obj: &LoadedObject,
    target_symbol: SymbolMatch<'_>,
    maps: &[Mapping],
) -> Vec<usize> {
    let mut strtab: usize = 0;
    let mut strsz: usize = 0;
    let mut symtab: usize = 0;
    let mut jmprel: usize = 0;
    let mut pltrelsz: usize = 0;
    let mut pltrel: usize = 0;
    let mut rela: usize = 0;
    let mut relasz: usize = 0;
    let mut rel: usize = 0;
    let mut relsz: usize = 0;
    let mut android_rel: usize = 0;
    let mut android_relsz: usize = 0;
    let mut android_rela: usize = 0;
    let mut android_relasz: usize = 0;

    let mut cur = obj.dynamic_ptr;
    for _ in 0..4096 {
        let d = &*cur;
        let tag = d.d_tag as usize;
        if tag == DT_NULL {
            break;
        }
        let val = d.d_val as usize;
        match tag {
            DT_STRTAB => strtab = resolve_dyn_addr(obj.load_bias, val),
            DT_STRSZ => strsz = val,
            DT_SYMTAB => symtab = resolve_dyn_addr(obj.load_bias, val),
            DT_JMPREL => jmprel = resolve_dyn_addr(obj.load_bias, val),
            DT_PLTRELSZ => pltrelsz = val,
            DT_PLTREL => pltrel = val,
            DT_RELA => rela = resolve_dyn_addr(obj.load_bias, val),
            DT_RELASZ => relasz = val,
            DT_REL => rel = resolve_dyn_addr(obj.load_bias, val),
            DT_RELSZ => relsz = val,
            DT_ANDROID_REL => android_rel = resolve_dyn_addr(obj.load_bias, val),
            DT_ANDROID_RELSZ => android_relsz = val,
            DT_ANDROID_RELA => android_rela = resolve_dyn_addr(obj.load_bias, val),
            DT_ANDROID_RELASZ => android_relasz = val,
            _ => {}
        }
        cur = cur.add(1);
    }

    if strtab == 0 || symtab == 0 {
        return Vec::new();
    }

    let sym_matches = |sym_idx: u32| -> bool {
        if sym_idx == 0 {
            return false;
        }
        let sym = &*(symtab as *const ElfSym).add(sym_idx as usize);
        let off = sym.st_name as usize;
        if strsz != 0 && off >= strsz {
            return false;
        }
        let name_ptr = (strtab + off) as *const c_char;
        let name_bytes = CStr::from_ptr(name_ptr).to_bytes();
        target_symbol.matches(name_bytes)
    };

    let mut slots = Vec::new();

    let check_reloc = |slots: &mut Vec<usize>, r_offset: usize, sym_idx: u32, r_type: u32| {
        if !is_pointer_reloc(r_type) {
            return;
        }
        if !sym_matches(sym_idx) {
            return;
        }
        let slot_addr = obj.load_bias.wrapping_add(r_offset);
        if maps.iter().any(|m| m.contains(slot_addr)) && !slots.contains(&slot_addr) {
            slots.push(slot_addr);
        }
    };

    let scan_rela = |slots: &mut Vec<usize>, addr: usize, sz: usize| {
        if addr == 0 || sz == 0 {
            return;
        }
        let count = sz / core::mem::size_of::<ElfRela>();
        let entries = core::slice::from_raw_parts(addr as *const ElfRela, count);
        for e in entries {
            #[cfg(target_pointer_width = "64")]
            let (sym_idx, r_type) = ((e.r_info >> 32) as u32, e.r_info as u32);
            #[cfg(target_pointer_width = "32")]
            let (sym_idx, r_type) = ((e.r_info >> 8) as u32, (e.r_info & 0xff) as u32);
            check_reloc(slots, e.r_offset as usize, sym_idx, r_type);
        }
    };

    let scan_rel = |slots: &mut Vec<usize>, addr: usize, sz: usize| {
        if addr == 0 || sz == 0 {
            return;
        }
        let count = sz / core::mem::size_of::<ElfRel>();
        let entries = core::slice::from_raw_parts(addr as *const ElfRel, count);
        for e in entries {
            #[cfg(target_pointer_width = "64")]
            let (sym_idx, r_type) = ((e.r_info >> 32) as u32, e.r_info as u32);
            #[cfg(target_pointer_width = "32")]
            let (sym_idx, r_type) = ((e.r_info >> 8) as u32, (e.r_info & 0xff) as u32);
            check_reloc(slots, e.r_offset as usize, sym_idx, r_type);
        }
    };

    if jmprel != 0 && pltrelsz != 0 {
        if pltrel == DT_RELA {
            scan_rela(&mut slots, jmprel, pltrelsz);
        } else if pltrel == DT_REL {
            scan_rel(&mut slots, jmprel, pltrelsz);
        }
    }
    scan_rela(&mut slots, rela, relasz);
    scan_rel(&mut slots, rel, relsz);

    let is_64 = core::mem::size_of::<usize>() == 8;
    if android_rela != 0 && android_relasz != 0 {
        let bytes = core::slice::from_raw_parts(android_rela as *const u8, android_relasz);
        if let Ok(recs) = decode_aps2(bytes, is_64, true) {
            for r in recs {
                check_reloc(
                    &mut slots,
                    r.offset as usize,
                    r.symbol_index,
                    r.relocation_type,
                );
            }
        }
    }
    if android_rel != 0 && android_relsz != 0 {
        let bytes = core::slice::from_raw_parts(android_rel as *const u8, android_relsz);
        if let Ok(recs) = decode_aps2(bytes, is_64, false) {
            for r in recs {
                check_reloc(
                    &mut slots,
                    r.offset as usize,
                    r.symbol_index,
                    r.relocation_type,
                );
            }
        }
    }

    slots
}

unsafe fn patch_slot(slot_addr: usize, new_val: usize, orig_prot: c_int) -> io::Result<usize> {
    let ps = page_size();
    let page_start = slot_addr & !(ps - 1);
    let need_mprotect = (orig_prot & libc::PROT_WRITE) == 0;
    if need_mprotect {
        if mprotect(page_start as *mut c_void, ps, orig_prot | libc::PROT_WRITE) != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let ptr = slot_addr as *mut usize;
    let old_val = core::ptr::read_volatile(ptr);
    core::ptr::write_volatile(ptr, new_val);

    if need_mprotect {
        if mprotect(page_start as *mut c_void, ps, orig_prot) != 0 {
            let error = io::Error::last_os_error();
            core::ptr::write_volatile(ptr, old_val);
            let _ = mprotect(page_start as *mut c_void, ps, orig_prot);
            return Err(error);
        }
    }
    Ok(old_val)
}

/// Finds a mapped library's `(dev, ino)` by path suffix (e.g. `"/libandroid_runtime.so"`).
pub fn find_library_identity(path_suffix: &str) -> io::Result<Option<(dev_t, ino_t)>> {
    let maps = self_maps()?;
    for m in &maps {
        if m.inode != 0 && m.path_ends_with(path_suffix) {
            return Ok(Some((
                libc::makedev(m.device_major as _, m.device_minor as _),
                m.inode as ino_t,
            )));
        }
    }
    Ok(None)
}

unsafe fn install_internal_hook_match(
    path_suffix: &str,
    symbol: SymbolMatch<'_>,
    new_func: *mut c_void,
) -> io::Result<Option<*mut c_void>> {
    let maps = self_maps()?;
    let mut ctx = WalkCtx {
        maps: &maps,
        target: MatchTarget::PathSuffix(path_suffix, symbol),
        found: Vec::new(),
    };
    dl_iterate_phdr(Some(walk_phdr_cb), (&mut ctx as *mut WalkCtx<'_>).cast());

    let mut orig_out: Option<*mut c_void> = None;
    for item in ctx.found {
        let orig_val = patch_slot(item.slot_addr, new_func as usize, item.orig_prot)?;
        if orig_out.is_none() {
            orig_out = Some(orig_val as *mut c_void);
        }
        if let Ok(mut saved) = INTERNAL_SAVED.lock() {
            if !saved.iter().any(|s| s.slot_addr == item.slot_addr) {
                saved.push(SavedSlot {
                    slot_addr: item.slot_addr,
                    orig_val,
                    orig_prot: item.orig_prot,
                });
            }
        }
    }
    Ok(orig_out)
}

/// Installs an internal Flygisk PLT hook and records the slot for full restoration in children.
pub unsafe fn install_internal_hook(
    path_suffix: &str,
    symbol: &str,
    new_func: *mut c_void,
) -> io::Result<Option<*mut c_void>> {
    install_internal_hook_match(path_suffix, SymbolMatch::Exact(symbol), new_func)
}

/// Installs an internal Flygisk PLT hook matching a symbol name prefix and records the slot.
pub unsafe fn install_internal_hook_prefix(
    path_suffix: &str,
    symbol_prefix: &str,
    new_func: *mut c_void,
) -> io::Result<Option<*mut c_void>> {
    install_internal_hook_match(path_suffix, SymbolMatch::Prefix(symbol_prefix), new_func)
}

/// Restores a single internal hook by symbol/target address if needed early (e.g. `startReg`).
pub unsafe fn restore_internal_slot_by_orig(orig_func: *mut c_void) {
    let target = orig_func as usize;
    if let Ok(mut saved) = INTERNAL_SAVED.lock() {
        let mut i = 0;
        while i < saved.len() {
            if saved[i].orig_val == target {
                let s = saved.remove(i);
                let _ = patch_slot(s.slot_addr, s.orig_val, s.orig_prot);
            } else {
                i += 1;
            }
        }
    }
}

/// Restores every internal Flygisk PLT hook and its exact original RELRO page protections.
/// Returns `true` only if every recorded slot was restored cleanly.
pub unsafe fn restore_all_internal_hooks() -> bool {
    let entries = if let Ok(mut saved) = INTERNAL_SAVED.lock() {
        core::mem::take(&mut *saved)
    } else {
        return false;
    };
    let mut all_ok = true;
    for s in entries {
        if patch_slot(s.slot_addr, s.orig_val, s.orig_prot).is_err() {
            all_ok = false;
        }
    }
    all_ok
}

/// Zygisk API `pltHookRegister(dev, ino, symbol, new_func, old_func)`.
pub unsafe fn plt_hook_register(
    dev: dev_t,
    ino: ino_t,
    symbol: *const c_char,
    new_func: *mut c_void,
    old_func: *mut *mut c_void,
) {
    if symbol.is_null() || new_func.is_null() {
        return;
    }
    let Ok(sym) = CStr::from_ptr(symbol).to_str() else {
        return;
    };
    if let Ok(mut pending) = MODULE_PENDING.lock() {
        pending.push(PendingHook {
            dev,
            ino,
            base: None,
            symbol: sym.to_owned(),
            new_func: new_func as usize,
            old_func_out: old_func as usize,
        });
    }
}

/// Applies one native hook to one loaded instance before releasing the loader lock.
///
/// # Safety
/// `symbol` must be a readable C string and a non-null `old_func` must be writable.
/// The replacement must remain executable while the hook is installed.
pub unsafe fn plt_hook_at_base(
    base: usize,
    dev: dev_t,
    ino: ino_t,
    symbol: *const c_char,
    new_func: *mut c_void,
    old_func: *mut *mut c_void,
) -> bool {
    let Ok(_guard) = NATIVE_PATCH.lock() else {
        return false;
    };
    if symbol.is_null() || new_func.is_null() {
        return false;
    }
    let Ok(symbol) = CStr::from_ptr(symbol).to_str() else {
        return false;
    };
    let Ok(maps) = self_maps() else { return false };
    let request = [PendingHook {
        dev,
        ino,
        base: Some(base),
        symbol: symbol.to_owned(),
        new_func: new_func as usize,
        old_func_out: old_func as usize,
    }];
    struct Context<'a> {
        walk: WalkCtx<'a>,
        request: &'a PendingHook,
        patched: bool,
        failed: bool,
    }
    unsafe extern "C" fn apply(info: *mut dl_phdr_info, size: size_t, data: *mut c_void) -> c_int {
        let context = &mut *data.cast::<Context<'_>>();
        walk_phdr_cb(info, size, (&mut context.walk as *mut WalkCtx<'_>).cast());
        for item in context.walk.found.drain(..) {
            match patch_slot(item.slot_addr, context.request.new_func, item.orig_prot) {
                Ok(original) => {
                    if !context.patched && context.request.old_func_out != 0 {
                        *(context.request.old_func_out as *mut *mut c_void) =
                            original as *mut c_void;
                    }
                    context.patched = true;
                }
                Err(_) => context.failed = true,
            }
        }
        0
    }
    let mut context = Context {
        walk: WalkCtx {
            maps: &maps,
            target: MatchTarget::DevInoList(&request),
            found: Vec::new(),
        },
        request: &request[0],
        patched: false,
        failed: false,
    };
    dl_iterate_phdr(Some(apply), (&mut context as *mut Context<'_>).cast());
    context.patched && !context.failed
}

/// Zygisk API `pltHookCommit()`.
pub unsafe fn plt_hook_commit() -> bool {
    let pending = if let Ok(mut guard) = MODULE_PENDING.lock() {
        core::mem::take(&mut *guard)
    } else {
        return false;
    };
    if pending.is_empty() {
        return true;
    }
    let Ok(maps) = self_maps() else {
        return false;
    };

    let mut ctx = WalkCtx {
        maps: &maps,
        target: MatchTarget::DevInoList(&pending),
        found: Vec::new(),
    };
    dl_iterate_phdr(Some(walk_phdr_cb), (&mut ctx as *mut WalkCtx<'_>).cast());

    let mut patched = vec![false; pending.len()];
    let mut all_ok = true;
    for item in ctx.found {
        let req = &pending[item.req_idx];
        match patch_slot(item.slot_addr, req.new_func, item.orig_prot) {
            Ok(orig) => {
                if !patched[item.req_idx] && req.old_func_out != 0 {
                    *(req.old_func_out as *mut *mut c_void) = orig as *mut c_void;
                }
                patched[item.req_idx] = true;
            }
            Err(_) => {
                all_ok = false;
            }
        }
    }
    all_ok && patched.into_iter().all(|p| p)
}

#[cfg(test)]
mod tests {
    use super::SymbolMatch;

    #[test]
    fn slot_patch_restores_read_only_page_permissions() {
        unsafe {
            let size = super::page_size();
            let memory = libc::mmap(
                core::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(memory, libc::MAP_FAILED);
            let slot = memory.cast::<usize>();
            slot.write(17);
            assert_eq!(libc::mprotect(memory, size, libc::PROT_READ), 0);
            assert_eq!(
                super::patch_slot(slot as usize, 23, libc::PROT_READ).unwrap(),
                17
            );
            assert_eq!(slot.read(), 23);
            let maps = super::self_maps().unwrap();
            let mapping = maps.iter().find(|m| m.contains(slot as usize)).unwrap();
            assert_eq!(mapping.protection, libc::PROT_READ);
            assert_eq!(
                super::patch_slot(slot as usize, 17, libc::PROT_READ).unwrap(),
                23
            );
            assert_eq!(libc::munmap(memory, size), 0);
            assert!(super::patch_slot(0, 0, libc::PROT_READ).is_err());
        }
    }

    #[test]
    fn symbol_match_distinguishes_exact_and_prefix() {
        let exact = SymbolMatch::Exact("_ZN7android6zygote10ForkCommonEP7_JNIEnv");
        assert!(exact.matches(b"_ZN7android6zygote10ForkCommonEP7_JNIEnv"));
        assert!(!exact.matches(b"_ZN7android6zygote10ForkCommonEP7_JNIEnvb"));

        let prefix = SymbolMatch::Prefix("_ZN7android6zygote10ForkCommonEP7_JNIEnv");
        assert!(prefix.matches(
            b"_ZN7android6zygote10ForkCommonEP7_JNIEnvbRKNSt3__16vectorIiNS3_9allocatorIiEEEES9_bb"
        ));
        assert!(prefix.matches(
            b"_ZN7android6zygote10ForkCommonEP7_JNIEnvbRKNSt3__16vectorIiNS3_9allocatorIiEEEES9_bbb"
        ));
        assert!(!prefix.matches(b"_ZN7android6zygote7forkAppEP7_JNIEnv"));
        assert!(!prefix.matches(b"fork"));
    }
}
