//! Runtime PLT/GOT relocation patching with exact page-protection restoration.
//! Loader activity and Flygisk writes are serialized. Callers must exclude
//! independent unmapping or permission changes to the same pages.

use crate::maps::{self_maps, Mapping};
use crate::packed::decode_aps2;
use libc::{c_char, c_int, c_void, dev_t, dl_iterate_phdr, dl_phdr_info, ino_t, mprotect, size_t};
use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex};

const PT_DYNAMIC: u32 = 2;

const DT_NULL: usize = 0;
const DT_PLTRELSZ: usize = 2;
const DT_STRTAB: usize = 5;
const DT_SYMTAB: usize = 6;
const DT_RELA: usize = 7;
const DT_RELASZ: usize = 8;
const DT_STRSZ: usize = 10;
const DT_SONAME: usize = 14;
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

#[derive(Clone, Debug)]
struct SavedSlot {
    slot_addr: usize,
    orig_val: usize,
    orig_prot: c_int,
    _library: Arc<LibraryPin>,
}

#[derive(Debug)]
struct LibraryPin(usize);

impl LibraryPin {
    unsafe fn open_existing(filename: *const c_char) -> io::Result<Arc<Self>> {
        let handle = libc::dlopen(filename, libc::RTLD_NOW | libc::RTLD_NOLOAD);
        if !handle.is_null() {
            return Ok(Arc::new(Self(handle as usize)));
        }
        let error = libc::dlerror();
        Err(io::Error::other(if error.is_null() {
            "loader returned no error".into()
        } else {
            CStr::from_ptr(error).to_string_lossy().into_owned()
        }))
    }
}

impl Drop for LibraryPin {
    fn drop(&mut self) {
        unsafe {
            libc::dlclose(self.0 as *mut c_void);
        }
    }
}

#[derive(Default)]
struct PatchState {
    internal: Vec<SavedSlot>,
    retry: Vec<SavedSlot>,
}

thread_local! {
    // Queued output storage belongs to the thread that must commit it.
    static MODULE_PENDING: RefCell<Vec<PendingHook>> = const { RefCell::new(Vec::new()) };
}
static PATCH_STATE: Mutex<PatchState> = Mutex::new(PatchState {
    internal: Vec::new(),
    retry: Vec::new(),
});

struct ResolvedRequest {
    req_idx: usize,
    slot_addr: usize,
    orig_prot: c_int,
    library: Arc<LibraryPin>,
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
    error: Option<io::Error>,
    main_identity: (u64, u64),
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

    let Some(obj) = LoadedObject::from_info(info) else {
        return 0;
    };
    let probe_addr = obj.dynamic_ptr as usize;

    let name = if !info.dlpi_name.is_null() {
        CStr::from_ptr(info.dlpi_name)
            .to_string_lossy()
            .into_owned()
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

    let mut matched = Vec::new();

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
                        matched.push((0, slot_addr, m.protection));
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
                        matched.push((req_idx, slot_addr, m.protection));
                    }
                }
            }
        }
    }
    if !matched.is_empty() {
        let filename = if name.is_empty() || (dev as u64, ino as u64) == ctx.main_identity {
            core::ptr::null()
        } else {
            info.dlpi_name
        };
        let library = match retain_library(filename, &obj, ctx.maps) {
            Ok(library) => library,
            Err(error) => {
                ctx.error = Some(io::Error::other(format!(
                    "cannot retain PLT target {name:?} at {load_bias:#x}, dev={dev} ino={ino}: {error}"
                )));
                return 1;
            }
        };
        for (req_idx, slot_addr, orig_prot) in matched {
            ctx.found.push(ResolvedRequest {
                req_idx,
                slot_addr,
                orig_prot,
                library: library.clone(),
            });
        }
    }
    0
}

struct LoadedObject {
    load_bias: usize,
    dynamic_ptr: *const ElfDyn,
}

impl LoadedObject {
    unsafe fn from_info(info: &dl_phdr_info) -> Option<Self> {
        let load_bias = info.dlpi_addr as usize;
        let phdrs = core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize);
        let dynamic = phdrs.iter().find(|ph| ph.p_type == PT_DYNAMIC)?;
        Some(Self {
            load_bias,
            dynamic_ptr: load_bias.checked_add(dynamic.p_vaddr as usize)? as *const ElfDyn,
        })
    }
}

unsafe fn loaded_soname(obj: &LoadedObject, maps: &[Mapping]) -> io::Result<Option<CString>> {
    let invalid = || io::Error::other("cannot read loaded SONAME");
    let address = obj.dynamic_ptr as usize;
    let dynamic_map = maps
        .iter()
        .find(|m| m.contains(address) && m.protection & libc::PROT_READ != 0)
        .ok_or_else(invalid)?;
    if !address.is_multiple_of(core::mem::align_of::<ElfDyn>()) {
        return Err(invalid());
    }
    let count = ((dynamic_map.end - address) / core::mem::size_of::<ElfDyn>()).min(4096);
    let mut strtab = 0;
    let mut strsz = 0;
    let mut soname = None;
    let mut terminated = false;
    for entry in core::slice::from_raw_parts(obj.dynamic_ptr, count) {
        match entry.d_tag as usize {
            DT_NULL => {
                terminated = true;
                break;
            }
            DT_STRTAB => strtab = resolve_dyn_addr(obj.load_bias, entry.d_val as usize),
            DT_STRSZ => strsz = entry.d_val as usize,
            DT_SONAME => soname = Some(entry.d_val as usize),
            _ => {}
        }
    }
    if !terminated {
        return Err(invalid());
    }
    let Some(offset) = soname else {
        return Ok(None);
    };
    let name = strtab.checked_add(offset).ok_or_else(invalid)?;
    let mapping = maps
        .iter()
        .find(|m| m.contains(name) && m.protection & libc::PROT_READ != 0)
        .ok_or_else(invalid)?;
    let length = strsz
        .checked_sub(offset)
        .ok_or_else(invalid)?
        .min(mapping.end - name);
    let bytes = core::slice::from_raw_parts(name as *const u8, length);
    let name = CStr::from_bytes_until_nul(bytes).map_err(|_| invalid())?;
    Ok((!name.is_empty()).then(|| name.to_owned()))
}

unsafe fn unique_loaded_soname(target: &LoadedObject, soname: &CStr, maps: &[Mapping]) -> bool {
    struct Context<'a> {
        target: &'a LoadedObject,
        soname: &'a CStr,
        maps: &'a [Mapping],
        matches: usize,
        found_target: bool,
        complete: bool,
    }
    unsafe extern "C" fn check(info: *mut dl_phdr_info, _: size_t, data: *mut c_void) -> c_int {
        let ctx = &mut *data.cast::<Context<'_>>();
        if let Some(obj) = LoadedObject::from_info(&*info) {
            let soname = match loaded_soname(&obj, ctx.maps) {
                Ok(soname) => soname,
                Err(_) => {
                    ctx.complete = false;
                    return 1;
                }
            };
            if soname.as_deref() == Some(ctx.soname) {
                ctx.matches += 1;
                ctx.found_target |= obj.load_bias == ctx.target.load_bias
                    && obj.dynamic_ptr == ctx.target.dynamic_ptr;
            }
        }
        (ctx.matches > 1) as c_int
    }
    let mut ctx = Context {
        target,
        soname,
        maps,
        matches: 0,
        found_target: false,
        complete: true,
    };
    dl_iterate_phdr(Some(check), (&mut ctx as *mut Context<'_>).cast());
    ctx.complete && ctx.matches == 1 && ctx.found_target
}

unsafe fn retain_library(
    filename: *const c_char,
    obj: &LoadedObject,
    maps: &[Mapping],
) -> io::Result<Arc<LibraryPin>> {
    let path_error = match LibraryPin::open_existing(filename) {
        Ok(library) => return Ok(library),
        Err(error) => error,
    };
    // FD-loaded libraries can have realpaths that Bionic cannot reopen. A unique
    // loaded SONAME identifies the same instance without filesystem traversal.
    let Some(soname) = loaded_soname(obj, maps)? else {
        return Err(path_error);
    };
    if !unique_loaded_soname(obj, &soname, maps) {
        return Err(io::Error::other(format!(
            "{path_error}; loaded SONAME {soname:?} is ambiguous or could not be verified"
        )));
    }
    LibraryPin::open_existing(soname.as_ptr())
        .map_err(|error| io::Error::other(format!("{path_error}; SONAME {soname:?}: {error}")))
}

fn page_size() -> usize {
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 {
        ps as usize
    } else {
        4096
    }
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
        if maps.iter().any(|m| {
            m.contains(slot_addr)
                && m.protection & libc::PROT_READ != 0
                && slot_addr
                    .checked_add(core::mem::size_of::<usize>())
                    .is_some_and(|end| end <= m.end)
        }) && !slots.contains(&slot_addr)
        {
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

// Bionic and glibc hold a recursive loader lock across this callback. Always
// acquire PATCH_STATE inside it, so constructors cannot invert the lock order.
unsafe fn with_loader_lock<R, F: FnOnce() -> io::Result<R>>(operation: F) -> io::Result<R> {
    struct Context<F, R> {
        operation: Option<F>,
        result: Option<io::Result<R>>,
    }
    unsafe extern "C" fn run<F: FnOnce() -> io::Result<R>, R>(
        _: *mut dl_phdr_info,
        _: size_t,
        data: *mut c_void,
    ) -> c_int {
        let context = &mut *data.cast::<Context<F, R>>();
        context.result = Some(context.operation.take().unwrap()());
        1
    }
    let mut context = Context {
        operation: Some(operation),
        result: None,
    };
    dl_iterate_phdr(
        Some(run::<F, R>),
        (&mut context as *mut Context<F, R>).cast(),
    );
    context
        .result
        .unwrap_or_else(|| Err(io::Error::other("loader iteration did not run")))
}

unsafe fn with_patch_state<R>(
    operation: impl FnOnce(&mut PatchState, &mut Vec<SavedSlot>) -> io::Result<R>,
) -> io::Result<R> {
    let mut retired = Vec::new();
    let result = with_loader_lock(|| {
        let mut state = PATCH_STATE
            .lock()
            .map_err(|_| io::Error::other("PLT state lock poisoned"))?;
        operation(&mut state, &mut retired)
    });
    // The final dlclose can call library destructors that re-enter this API.
    drop(retired);
    result
}

#[derive(Debug)]
struct PatchError {
    error: io::Error,
    dirty_original: Option<usize>,
}

#[cfg(test)]
thread_local! {
    static PROTECT_FAULTS: RefCell<(usize, Vec<usize>)> = const { RefCell::new((0, Vec::new())) };
}

unsafe fn protect_page(address: usize, length: usize, protection: c_int) -> io::Result<()> {
    #[cfg(test)]
    if PROTECT_FAULTS.with(|faults| {
        let mut faults = faults.borrow_mut();
        faults.0 += 1;
        faults.1.contains(&faults.0)
    }) {
        return Err(io::Error::from_raw_os_error(libc::EACCES));
    }
    if mprotect(address as *mut c_void, length, protection) != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

unsafe fn patch_slot(
    slot_addr: usize,
    new_val: usize,
    orig_prot: c_int,
) -> Result<usize, PatchError> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let unchanged = |error| PatchError {
        error,
        dirty_original: None,
    };
    if slot_addr == 0 || !slot_addr.is_multiple_of(core::mem::align_of::<AtomicUsize>()) {
        return Err(unchanged(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unaligned PLT slot",
        )));
    }
    let ps = page_size();
    let page_start = slot_addr & !(ps - 1);
    let need_mprotect = (orig_prot & libc::PROT_WRITE) == 0;
    if need_mprotect {
        protect_page(page_start, ps, orig_prot | libc::PROT_WRITE).map_err(unchanged)?;
    }

    let slot = &*(slot_addr as *const AtomicUsize);
    let old_val = slot.swap(new_val, Ordering::SeqCst);
    if need_mprotect {
        if let Err(error) = protect_page(page_start, ps, orig_prot) {
            slot.store(old_val, Ordering::SeqCst);
            let dirty_original = protect_page(page_start, ps, orig_prot)
                .err()
                .map(|_| old_val);
            return Err(PatchError {
                error,
                dirty_original,
            });
        }
    }
    Ok(old_val)
}

unsafe fn resolve_requests(target: MatchTarget<'_>) -> io::Result<Vec<ResolvedRequest>> {
    let maps = self_maps()?;
    let main = std::fs::metadata("/proc/self/exe")?;
    let mut ctx = WalkCtx {
        maps: &maps,
        target,
        found: Vec::new(),
        error: None,
        main_identity: (main.dev(), main.ino()),
    };
    dl_iterate_phdr(Some(walk_phdr_cb), (&mut ctx as *mut WalkCtx<'_>).cast());
    match ctx.error {
        Some(error) => Err(error),
        None => Ok(ctx.found),
    }
}

unsafe fn restore_records(
    records: &mut Vec<SavedSlot>,
    retired: &mut Vec<SavedSlot>,
    matches: impl Fn(&SavedSlot) -> bool,
) -> bool {
    let mut all_ok = true;
    let mut index = records.len();
    while index != 0 {
        index -= 1;
        let record = &records[index];
        if !matches(record) {
            continue;
        }
        if patch_slot(record.slot_addr, record.orig_val, record.orig_prot).is_ok() {
            retired.push(records.remove(index));
        } else {
            all_ok = false;
        }
    }
    all_ok
}

unsafe fn retry_cleanup(state: &mut PatchState, retired: &mut Vec<SavedSlot>) -> io::Result<()> {
    if restore_records(&mut state.retry, retired, |_| true) {
        Ok(())
    } else {
        Err(io::Error::other("previous PLT rollback is incomplete"))
    }
}

// A transaction publishes originals only after all of its writes succeed.
unsafe fn apply_requests(
    resolved: &[ResolvedRequest],
    replacements: &[usize],
    retry: &mut Vec<SavedSlot>,
    retired: &mut Vec<SavedSlot>,
) -> io::Result<(Vec<SavedSlot>, Vec<Option<usize>>)> {
    let mut originals = vec![None; replacements.len()];
    let mut installed = Vec::new();
    for item in resolved {
        let mut record = SavedSlot {
            slot_addr: item.slot_addr,
            orig_val: 0,
            orig_prot: item.orig_prot,
            _library: item.library.clone(),
        };
        match patch_slot(item.slot_addr, replacements[item.req_idx], item.orig_prot) {
            Ok(original) => {
                record.orig_val = original;
                originals[item.req_idx].get_or_insert(original);
                if !installed
                    .iter()
                    .any(|saved: &SavedSlot| saved.slot_addr == record.slot_addr)
                {
                    installed.push(record);
                }
            }
            Err(failure) => {
                if let Some(original) = failure.dirty_original {
                    record.orig_val = original;
                    if !installed
                        .iter()
                        .any(|saved| saved.slot_addr == record.slot_addr)
                    {
                        installed.push(record);
                    }
                }
                restore_records(&mut installed, retired, |_| true);
                retry.append(&mut installed);
                return Err(failure.error);
            }
        }
    }
    if originals.iter().any(Option::is_none) {
        restore_records(&mut installed, retired, |_| true);
        retry.append(&mut installed);
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "PLT symbol was not found",
        ));
    }
    Ok((installed, originals))
}

/// Finds a mapped library's `(dev, ino)` by path suffix.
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
    with_patch_state(|state, retired| {
        retry_cleanup(state, retired)?;
        if new_func.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "null PLT replacement",
            ));
        }
        let resolved = resolve_requests(MatchTarget::PathSuffix(path_suffix, symbol))?;
        if resolved.is_empty() {
            return Ok(None);
        }
        if resolved
            .iter()
            .any(|item| state.internal.iter().any(|s| s.slot_addr == item.slot_addr))
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "internal PLT slot is already hooked",
            ));
        }
        let (mut installed, originals) =
            apply_requests(&resolved, &[new_func as usize], &mut state.retry, retired)?;
        state.internal.append(&mut installed);
        Ok(originals[0].map(|original| original as *mut c_void))
    })
}

/// Installs an internal Flygisk PLT hook and records the slots for restoration.
///
/// # Safety
/// The replacement must match the symbol's ABI and remain executable until restored.
pub unsafe fn install_internal_hook(
    path_suffix: &str,
    symbol: &str,
    new_func: *mut c_void,
) -> io::Result<Option<*mut c_void>> {
    install_internal_hook_match(path_suffix, SymbolMatch::Exact(symbol), new_func)
}

/// Installs an internal Flygisk PLT hook matching a symbol name prefix.
///
/// # Safety
/// The replacement must match every matched symbol's ABI and remain executable until restored.
pub unsafe fn install_internal_hook_prefix(
    path_suffix: &str,
    symbol_prefix: &str,
    new_func: *mut c_void,
) -> io::Result<Option<*mut c_void>> {
    install_internal_hook_match(path_suffix, SymbolMatch::Prefix(symbol_prefix), new_func)
}

/// Restores matching internal slots. Failed restorations remain available for retry.
///
/// # Safety
/// Callers must keep replacement code alive until in-flight calls finish.
pub unsafe fn restore_internal_slot_by_orig(orig_func: *mut c_void) {
    let _ = with_patch_state(|state, retired| {
        retry_cleanup(state, retired)?;
        restore_records(&mut state.internal, retired, |s| {
            s.orig_val == orig_func as usize
        });
        Ok(())
    });
}

/// Restores internal hooks and incomplete rollbacks, including original permissions.
/// Returns `true` only if every recorded slot was restored cleanly.
///
/// # Safety
/// Callers must keep replacement code alive until in-flight calls finish.
pub unsafe fn restore_all_internal_hooks() -> bool {
    with_patch_state(|state, retired| {
        retry_cleanup(state, retired)?;
        Ok(restore_records(&mut state.internal, retired, |_| true))
    })
    .unwrap_or(false)
}

/// Zygisk API `pltHookRegister(dev, ino, symbol, new_func, old_func)`.
/// A non-null output must remain writable through this thread's next commit.
///
/// # Safety
/// `symbol` must be a readable C string. The replacement must match its ABI and
/// remain executable while installed. Output storage must survive this thread's commit.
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
    let Ok(symbol) = CStr::from_ptr(symbol).to_str() else {
        return;
    };
    MODULE_PENDING.with(|pending| {
        pending.borrow_mut().push(PendingHook {
            dev,
            ino,
            base: None,
            symbol: symbol.to_owned(),
            new_func: new_func as usize,
            old_func_out: old_func as usize,
        })
    });
}

unsafe fn commit_requests(pending: &[PendingHook]) -> bool {
    let result = with_patch_state(|state, retired| {
        retry_cleanup(state, retired)?;
        if pending.is_empty() {
            return Ok(());
        }
        let resolved = resolve_requests(MatchTarget::DevInoList(pending))?;
        let replacements: Vec<_> = pending.iter().map(|request| request.new_func).collect();
        let (installed, originals) =
            apply_requests(&resolved, &replacements, &mut state.retry, retired)?;
        // Module hooks remain installed; only failed transactions need saved records.
        retired.extend(installed);
        for (request, original) in pending.iter().zip(originals) {
            if request.old_func_out != 0 {
                *(request.old_func_out as *mut *mut c_void) = original.unwrap() as *mut c_void;
            }
        }
        Ok(())
    });
    if let Err(error) = &result {
        report_commit_error(error);
    }
    result.is_ok()
}

fn report_commit_error(error: &io::Error) {
    let message = format!("PLT commit failed: {error}");
    #[cfg(target_os = "android")]
    unsafe {
        let print = libc::dlsym(libc::RTLD_DEFAULT, c"__android_log_print".as_ptr());
        if !print.is_null() {
            let print: unsafe extern "C" fn(c_int, *const c_char, *const c_char, ...) -> c_int =
                core::mem::transmute(print);
            if let Ok(message) = CString::new(message.as_str()) {
                print(6, c"Flygisk".as_ptr(), c"%s".as_ptr(), message.as_ptr());
                return;
            }
        }
    }
    eprintln!("flygisk_plt: {message}");
}

/// Applies one native hook synchronously, with loader lifetime and permission exclusion.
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
    if symbol.is_null() || new_func.is_null() {
        return false;
    }
    let Ok(symbol) = CStr::from_ptr(symbol).to_str() else {
        return false;
    };
    commit_requests(&[PendingHook {
        dev,
        ino,
        base: Some(base),
        symbol: symbol.to_owned(),
        new_func: new_func as usize,
        old_func_out: old_func as usize,
    }])
}

/// Applies only this thread's queued Zygisk requests before returning.
///
/// # Safety
/// All queued output pointers and replacements must still satisfy registration's requirements.
pub unsafe fn plt_hook_commit() -> bool {
    let pending = MODULE_PENDING.with(|pending| core::mem::take(&mut *pending.borrow_mut()));
    commit_requests(&pending)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Page(*mut c_void);

    impl Page {
        unsafe fn new(value: usize) -> Self {
            let memory = libc::mmap(
                core::ptr::null_mut(),
                page_size(),
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(memory, libc::MAP_FAILED);
            memory.cast::<usize>().write(value);
            assert_eq!(libc::mprotect(memory, page_size(), libc::PROT_READ), 0);
            Self(memory)
        }

        unsafe fn value(&self) -> usize {
            self.0.cast::<usize>().read()
        }

        fn protection(&self) -> c_int {
            self_maps()
                .unwrap()
                .iter()
                .find(|m| m.contains(self.0 as usize))
                .unwrap()
                .protection
        }

        unsafe fn resolved(&self, library: &Arc<LibraryPin>) -> ResolvedRequest {
            ResolvedRequest {
                req_idx: 0,
                slot_addr: self.0 as usize,
                orig_prot: libc::PROT_READ,
                library: library.clone(),
            }
        }
    }

    impl Drop for Page {
        fn drop(&mut self) {
            unsafe {
                assert_eq!(libc::munmap(self.0, page_size()), 0);
            }
        }
    }

    struct ProtectFaults;
    impl ProtectFaults {
        fn at(calls: &[usize]) -> Self {
            PROTECT_FAULTS.with(|faults| *faults.borrow_mut() = (0, calls.to_vec()));
            Self
        }
    }
    impl Drop for ProtectFaults {
        fn drop(&mut self) {
            PROTECT_FAULTS.with(|faults| *faults.borrow_mut() = (0, Vec::new()));
        }
    }

    unsafe fn main_library() -> Arc<LibraryPin> {
        let handle = libc::dlopen(core::ptr::null(), libc::RTLD_NOW);
        assert!(!handle.is_null());
        Arc::new(LibraryPin(handle as usize))
    }

    #[test]
    fn failed_second_relocation_rolls_back_first_write_and_permissions() {
        unsafe {
            let first = Page::new(17);
            let second = Page::new(19);
            let library = main_library();
            let resolved = [first.resolved(&library), second.resolved(&library)];
            let mut retry = Vec::new();
            let mut retired = Vec::new();
            let _faults = ProtectFaults::at(&[3]);
            assert!(apply_requests(&resolved, &[23], &mut retry, &mut retired).is_err());
            assert!(retry.is_empty());
            assert_eq!((first.value(), second.value()), (17, 19));
            assert_eq!(first.protection(), libc::PROT_READ);
            assert_eq!(second.protection(), libc::PROT_READ);
        }
    }

    #[test]
    fn rollback_failure_keeps_original_and_library_until_retry_succeeds() {
        unsafe {
            let first = Page::new(17);
            let second = Page::new(19);
            let library = main_library();
            let resolved = [first.resolved(&library), second.resolved(&library)];
            let mut retry = Vec::new();
            let mut retired = Vec::new();
            {
                let _faults = ProtectFaults::at(&[3, 4]);
                assert!(apply_requests(&resolved, &[23], &mut retry, &mut retired).is_err());
            }
            assert_eq!(retry.len(), 1);
            assert_eq!(retry[0].orig_val, 17);
            assert!(Arc::ptr_eq(&retry[0]._library, &library));
            assert_eq!(first.value(), 23);
            assert!(restore_records(&mut retry, &mut retired, |_| true));
            assert!(retry.is_empty());
            assert_eq!(first.value(), 17);
            assert_eq!(first.protection(), libc::PROT_READ);
        }
    }

    #[test]
    fn overlapping_requests_keep_the_first_original_for_failed_rollback() {
        unsafe {
            let first = Page::new(17);
            let second = Page::new(19);
            let library = main_library();
            let mut repeated = first.resolved(&library);
            repeated.req_idx = 1;
            let resolved = [
                first.resolved(&library),
                repeated,
                second.resolved(&library),
            ];
            let mut retry = Vec::new();
            let mut retired = Vec::new();
            {
                let _faults = ProtectFaults::at(&[5, 6]);
                assert!(apply_requests(&resolved, &[23, 29], &mut retry, &mut retired).is_err());
            }
            assert_eq!(retry.len(), 1);
            assert_eq!(retry[0].orig_val, 17);
            assert_eq!(first.value(), 29);
            assert!(restore_records(&mut retry, &mut retired, |_| true));
            assert_eq!(first.value(), 17);
        }
    }

    #[test]
    fn failed_permission_restoration_remains_retryable_after_value_rollback() {
        unsafe {
            let page = Page::new(17);
            let library = main_library();
            let resolved = [page.resolved(&library)];
            let mut retry = Vec::new();
            let mut retired = Vec::new();
            {
                let _faults = ProtectFaults::at(&[2, 3, 4]);
                assert!(apply_requests(&resolved, &[23], &mut retry, &mut retired).is_err());
            }
            assert_eq!(page.value(), 17);
            assert_eq!(page.protection(), libc::PROT_READ | libc::PROT_WRITE);
            assert_eq!(retry.len(), 1);
            {
                let _faults = ProtectFaults::at(&[1]);
                assert!(!restore_records(&mut retry, &mut retired, |_| true));
                assert_eq!(retry.len(), 1);
            }
            assert!(restore_records(&mut retry, &mut retired, |_| true));
            assert!(retry.is_empty());
            assert_eq!(page.protection(), libc::PROT_READ);
        }
    }

    #[test]
    fn queued_output_pointers_stay_with_the_registering_thread() {
        let (registered, ready) = std::sync::mpsc::channel();
        let (committed, resume) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || unsafe {
            let mut original = core::ptr::null_mut();
            plt_hook_register(
                0,
                0,
                c"missing_test_symbol".as_ptr(),
                core::ptr::dangling_mut::<c_void>(),
                &mut original,
            );
            registered.send(()).unwrap();
            resume
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            assert_eq!(MODULE_PENDING.with(|pending| pending.borrow().len()), 1);
            assert!(!plt_hook_commit());
            assert!(original.is_null());
        });
        ready
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        assert!(unsafe { plt_hook_commit() });
        committed.send(()).unwrap();
        worker.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_calls_finish_synchronously_and_internal_records_pin_the_target() {
        use std::{ffi::CString, fs, process::Command};
        let directory =
            std::env::temp_dir().join(format!("flygisk-plt-test-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let source = directory.join("fixture.c");
        let library_path = directory.join("libplt-fixture.so");
        fs::write(&source, "#include <string.h>\nsize_t (*fixture_pointer)(const char *) = strlen;\nsize_t fixture(const char *s) { return strlen(s) + fixture_pointer(s); }\n").unwrap();
        let output = Command::new("cc")
            .args([
                "-shared",
                "-fPIC",
                "-fno-builtin",
                "-Wl,-z,now,-z,relro",
                "-Wl,-soname,libplt-fixture.so",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&library_path)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        unsafe extern "C" fn first(_: *const c_char) -> usize {
            1
        }
        unsafe extern "C" fn second(_: *const c_char) -> usize {
            2
        }
        let path = CString::new(library_path.as_os_str().as_encoded_bytes()).unwrap();
        unsafe {
            let handle = libc::dlopen(path.as_ptr(), libc::RTLD_NOW);
            assert!(!handle.is_null());
            let suffix = library_path.to_str().unwrap();
            let maps = self_maps().unwrap();
            let mapping = maps
                .iter()
                .find(|m| m.path.as_deref() == Some(suffix))
                .unwrap();
            let base = mapping.start;
            let dev = libc::makedev(mapping.device_major, mapping.device_minor);
            let ino = mapping.inode as ino_t;
            unsafe fn pin_without_path(base: usize) -> io::Result<Arc<LibraryPin>> {
                struct Context {
                    base: usize,
                    result: Option<io::Result<Arc<LibraryPin>>>,
                }
                unsafe extern "C" fn pin(
                    info: *mut dl_phdr_info,
                    _: size_t,
                    data: *mut c_void,
                ) -> c_int {
                    let ctx = &mut *data.cast::<Context>();
                    if (*info).dlpi_addr as usize != ctx.base {
                        return 0;
                    }
                    let obj = LoadedObject::from_info(&*info).unwrap();
                    ctx.result = Some(self_maps().and_then(|maps| {
                        retain_library(
                            c"/flygisk-unavailable/libplt-fixture.so".as_ptr(),
                            &obj,
                            &maps,
                        )
                    }));
                    1
                }
                let mut ctx = Context { base, result: None };
                dl_iterate_phdr(Some(pin), (&mut ctx as *mut Context).cast());
                ctx.result.unwrap()
            }
            let retained = with_loader_lock(|| pin_without_path(base)).unwrap();
            assert_eq!(
                libc::dlsym(retained.0 as *mut c_void, c"fixture".as_ptr()),
                libc::dlsym(handle, c"fixture".as_ptr())
            );
            drop(retained);

            let duplicate_path = directory.join("libplt-fixture-copy.so");
            fs::copy(&library_path, &duplicate_path).unwrap();
            let duplicate_path =
                CString::new(duplicate_path.as_os_str().as_encoded_bytes()).unwrap();
            let duplicate = libc::dlopen(duplicate_path.as_ptr(), libc::RTLD_NOW);
            assert!(!duplicate.is_null());
            let error = with_loader_lock(|| pin_without_path(base)).unwrap_err();
            assert!(error.to_string().contains("ambiguous"));
            assert_eq!(libc::dlclose(duplicate), 0);

            let original = with_loader_lock(|| {
                let resolved = resolve_requests(MatchTarget::PathSuffix(
                    suffix,
                    SymbolMatch::Exact("strlen"),
                ))?;
                assert!(resolved.len() >= 2);
                Ok((resolved[0].slot_addr as *const usize).read())
            })
            .unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let mut workers = Vec::new();
            for replacement in [first as *const () as usize, second as *const () as usize] {
                let barrier = barrier.clone();
                workers.push(std::thread::spawn(move || {
                    let mut old = core::ptr::null_mut();
                    barrier.wait();
                    assert!(plt_hook_at_base(
                        base,
                        dev,
                        ino,
                        c"strlen".as_ptr(),
                        replacement as *mut c_void,
                        &mut old
                    ));
                    assert!(!old.is_null());
                    old as usize
                }));
            }
            let originals: Vec<_> = workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .collect();
            assert!(originals.contains(&original));
            assert!(
                originals.contains(&(first as *const () as usize))
                    || originals.contains(&(second as *const () as usize))
            );
            assert!(plt_hook_at_base(
                base,
                dev,
                ino,
                c"strlen".as_ptr(),
                original as *mut c_void,
                core::ptr::null_mut()
            ));

            assert_eq!(
                install_internal_hook(suffix, "strlen", first as *mut c_void).unwrap(),
                Some(original as *mut c_void)
            );
            assert_eq!(libc::dlclose(handle), 0);
            assert!(self_maps()
                .unwrap()
                .iter()
                .any(|m| m.path.as_deref() == Some(suffix)));
            {
                let _faults = ProtectFaults::at(&[1]);
                assert!(!restore_all_internal_hooks());
            }
            assert!(self_maps()
                .unwrap()
                .iter()
                .any(|m| m.path.as_deref() == Some(suffix)));
            assert!(restore_all_internal_hooks());
            assert!(!self_maps()
                .unwrap()
                .iter()
                .any(|m| m.path.as_deref() == Some(suffix)));
        }
        fs::remove_dir_all(directory).unwrap();
    }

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
