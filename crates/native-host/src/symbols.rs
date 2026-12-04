//! Checked ELF symbol images associated with libraries currently loaded here.

use flygisk_native_common::{invalid, read_bounded};
use flygisk_plt::{
    elf::ElfFile,
    maps::{mapping_address, self_maps, Mapping},
};
use libc::{c_char, c_int, c_void, dl_phdr_info, size_t};
use std::{
    ffi::{CStr, CString},
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug)]
pub struct Image {
    pub bias: usize,
    pub base: usize,
    pub path: PathBuf,
    pub ranges: Vec<(usize, usize)>,
    pub dev: u64,
    pub file_dev: u64,
    pub ino: u64,
}

pub unsafe fn text(pointer: *const c_char) -> io::Result<CString> {
    if pointer.is_null() {
        return Err(invalid("null native string"));
    }
    let address = mapping_address(pointer as usize);
    let maps = self_maps()?;
    let map = maps
        .iter()
        .find(|m| m.contains(address) && m.protection & libc::PROT_READ != 0)
        .ok_or_else(|| invalid("unreadable native string"))?;
    let limit = (map.end - address).min(4097);
    let length = libc::strnlen(pointer, limit);
    if length == limit || length > 4096 {
        return Err(invalid("unterminated or oversized native string"));
    }
    Ok(CStr::from_ptr(pointer).to_owned())
}

pub fn images() -> io::Result<Vec<Image>> {
    struct Context {
        maps: Vec<Mapping>,
        images: Vec<Image>,
    }
    unsafe extern "C" fn visit(info: *mut dl_phdr_info, _: size_t, data: *mut c_void) -> c_int {
        let context = &mut *data.cast::<Context>();
        let info = &*info;
        if info.dlpi_phnum == 0 || info.dlpi_phnum > 4096 || info.dlpi_phdr.is_null() {
            return 0;
        }
        let mut ranges = Vec::new();
        for header in core::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize) {
            if header.p_type != 1 {
                continue;
            }
            let Some(start) = (info.dlpi_addr as usize).checked_add(header.p_vaddr as usize) else {
                return 0;
            };
            let Some(end) = start.checked_add(header.p_memsz as usize) else {
                return 0;
            };
            if start < end {
                ranges.push((start, end));
            }
        }
        let Some(base) = ranges.iter().map(|r| r.0).min() else {
            return 0;
        };
        let Some(mapping) = context
            .maps
            .iter()
            .find(|m| m.contains(base) && m.inode != 0)
        else {
            return 0;
        };
        let path = if info.dlpi_name.is_null() || *info.dlpi_name == 0 {
            fs::canonicalize("/proc/self/exe").ok()
        } else {
            text(info.dlpi_name)
                .ok()
                .and_then(|s| s.to_str().ok().and_then(|s| fs::canonicalize(s).ok()))
        };
        let Some(path) = path else { return 0 };
        let Ok(metadata) = fs::metadata(&path) else {
            return 0;
        };
        // Overlayfs can expose the backing device in maps and the overlay device in stat.
        let same_path = mapping
            .path
            .as_deref()
            .and_then(|p| fs::canonicalize(p).ok())
            .is_some_and(|p| p == path);
        if !metadata.is_file() || mapping.inode != metadata.ino() || !same_path {
            return 0;
        }
        context.images.push(Image {
            bias: info.dlpi_addr as usize,
            base,
            path,
            ranges,
            dev: libc::makedev(mapping.device_major, mapping.device_minor) as u64,
            file_dev: metadata.dev(),
            ino: metadata.ino(),
        });
        0
    }
    let mut context = Context {
        maps: self_maps()?,
        images: Vec::new(),
    };
    unsafe {
        libc::dl_iterate_phdr(Some(visit), (&mut context as *mut Context).cast());
    }
    Ok(context.images)
}

pub fn select(path: &Path, base: usize) -> io::Result<Image> {
    let absolute = path.is_absolute();
    if path.as_os_str().is_empty() || !absolute && path.components().count() != 1 {
        return Err(invalid("resolver path must be absolute or a filename"));
    }
    let canonical = if absolute {
        Some(fs::canonicalize(path)?)
    } else {
        None
    };
    let mut matching = images()?.into_iter().filter(|image| {
        (if let Some(path) = &canonical {
            *path == image.path
        } else {
            path.file_name() == image.path.file_name()
        }) && (base == 0 || base == image.base)
    });
    let image = matching
        .next()
        .ok_or_else(|| invalid("resolver image is not loaded at the requested base"))?;
    if matching.next().is_some() {
        return Err(invalid("ambiguous loaded library filename"));
    }
    Ok(image)
}

#[derive(Clone)]
pub struct Symbol {
    pub name: CString,
    pub address: usize,
    pub size: usize,
}
pub struct Resolver {
    pub image: Image,
    pub symbols: Vec<Symbol>,
}

fn integer(bytes: &[u8], offset: usize, size: usize) -> io::Result<u64> {
    let end = offset
        .checked_add(size)
        .ok_or_else(|| invalid("ELF field overflow"))?;
    let field = bytes
        .get(offset..end)
        .ok_or_else(|| invalid("truncated ELF field"))?;
    let mut number = [0; 8];
    number[..size].copy_from_slice(field);
    Ok(u64::from_le_bytes(number))
}
fn region(bytes: &[u8], offset: u64, size: u64) -> io::Result<&[u8]> {
    let end = offset
        .checked_add(size)
        .ok_or_else(|| invalid("ELF section overflow"))?;
    if end > bytes.len() as u64 {
        return Err(invalid("ELF section outside image"));
    }
    Ok(&bytes[offset as usize..end as usize])
}

pub fn parse_symbols(bytes: &[u8], image: &Image) -> io::Result<Vec<Symbol>> {
    parse_symbol_image(bytes, image, true)
}

fn unpack_debugdata(bytes: &[u8]) -> io::Result<Vec<u8>> {
    use std::io::Read;
    if bytes.len() > 32 * 1024 * 1024 {
        return Err(invalid("GNU debugdata compressed size exceeds limit"));
    }
    let decoder = lzma_rust2::XzReader::new_mem_limit(bytes, false, 64 * 1024);
    let mut output = Vec::new();
    decoder
        .take(32 * 1024 * 1024 + 1)
        .read_to_end(&mut output)?;
    if output.len() > 32 * 1024 * 1024 {
        return Err(invalid("GNU debugdata output exceeds limit"));
    }
    Ok(output)
}

fn parse_symbol_image(bytes: &[u8], image: &Image, debugdata: bool) -> io::Result<Vec<Symbol>> {
    let elf = ElfFile::parse(bytes)?;
    let wide = bytes[4] == 2;
    let word = if wide { 8 } else { 4 };
    let offset = integer(bytes, if wide { 40 } else { 32 }, word)?;
    let size = integer(bytes, if wide { 58 } else { 46 }, 2)?;
    let count = integer(bytes, if wide { 60 } else { 48 }, 2)?;
    if count == 0 || count > 8192 || size != if wide { 64 } else { 40 } {
        return Err(invalid("unsupported ELF section table"));
    }
    let table = region(
        bytes,
        offset,
        size.checked_mul(count)
            .ok_or_else(|| invalid("ELF section table overflow"))?,
    )?;
    let sections: Vec<_> = table.chunks_exact(size as usize).collect();
    let mut symbols = Vec::new();
    let mut symbol_budget = 0u64;
    let mut name_budget = 0usize;
    let mut seen = std::collections::BTreeSet::new();
    for section in &sections {
        let kind = integer(section, 4, 4)?;
        if !matches!(kind, 2 | 11) {
            continue;
        }
        let file_offset = integer(section, if wide { 24 } else { 16 }, word)?;
        let length = integer(section, if wide { 32 } else { 20 }, word)?;
        let link = integer(section, if wide { 40 } else { 24 }, 4)? as usize;
        let entry_size = integer(section, if wide { 56 } else { 36 }, word)?;
        if entry_size != if wide { 24 } else { 16 }
            || length % entry_size != 0
            || length / entry_size > 1_000_000
        {
            return Err(invalid("invalid ELF symbol table size"));
        }
        symbol_budget = symbol_budget
            .checked_add(length / entry_size)
            .ok_or_else(|| invalid("ELF symbol budget overflow"))?;
        if symbol_budget > 1_000_000 {
            return Err(invalid("ELF has too many symbols"));
        }
        let strings = sections
            .get(link)
            .ok_or_else(|| invalid("invalid ELF string table link"))?;
        if integer(strings, 4, 4)? != 3 {
            return Err(invalid("ELF symbol strings do not reference STRTAB"));
        }
        let strings = region(
            bytes,
            integer(strings, if wide { 24 } else { 16 }, word)?,
            integer(strings, if wide { 32 } else { 20 }, word)?,
        )?;
        for symbol in region(bytes, file_offset, length)?.chunks_exact(entry_size as usize) {
            let name = integer(symbol, 0, 4)? as usize;
            let section_index = integer(symbol, if wide { 6 } else { 14 }, 2)?;
            let kind = integer(symbol, if wide { 4 } else { 12 }, 1)? & 15;
            if section_index == 0 || !matches!(kind, 0 | 1 | 2 | 10) {
                continue;
            }
            let value = integer(symbol, if wide { 8 } else { 4 }, word)?;
            let size = integer(symbol, if wide { 16 } else { 8 }, word)?;
            if value == 0 {
                continue;
            }
            let address = if section_index == 0xfff1 {
                usize::try_from(value).ok()
            } else {
                usize::try_from(value)
                    .ok()
                    .and_then(|v| image.bias.checked_add(v))
            };
            let Some(address) = address else {
                return Err(invalid("ELF symbol address overflow"));
            };
            #[cfg(target_arch = "arm")]
            let bounds_address = address & !1;
            #[cfg(not(target_arch = "arm"))]
            let bounds_address = address;
            let Some(end) = bounds_address.checked_add(
                usize::try_from(size).map_err(|_| invalid("ELF symbol size overflow"))?,
            ) else {
                return Err(invalid("ELF symbol bounds overflow"));
            };
            if !image.ranges.iter().any(|(start, limit)| {
                *start <= bounds_address && bounds_address < *limit && end <= *limit
            }) {
                continue;
            }
            let text = strings
                .get(name..)
                .ok_or_else(|| invalid("ELF symbol name outside strings"))?;
            let length = text
                .iter()
                .take(4097)
                .position(|b| *b == 0)
                .ok_or_else(|| invalid("unterminated ELF symbol name"))?;
            if length == 0 {
                continue;
            }
            name_budget = name_budget
                .checked_add(length + 1)
                .ok_or_else(|| invalid("ELF symbol name budget overflow"))?;
            if name_budget > 32 * 1024 * 1024 {
                return Err(invalid("ELF symbol names exceed limit"));
            }
            let name =
                CString::new(&text[..length]).map_err(|_| invalid("invalid ELF symbol name"))?;
            if seen.insert((name.clone(), address)) {
                symbols.push(Symbol {
                    name,
                    address,
                    size: size as usize,
                });
            }
        }
    }
    if debugdata {
        let strings_index = integer(bytes, if wide { 62 } else { 50 }, 2)? as usize;
        let names = sections
            .get(strings_index)
            .ok_or_else(|| invalid("ELF section names index is invalid"))?;
        if integer(names, 4, 4)? != 3 {
            return Err(invalid("ELF section names are not STRTAB"));
        }
        let names = region(
            bytes,
            integer(names, if wide { 24 } else { 16 }, word)?,
            integer(names, if wide { 32 } else { 20 }, word)?,
        )?;
        let mut found = false;
        for section in &sections {
            if integer(section, 4, 4)? != 1 {
                continue;
            }
            let name_index = integer(section, 0, 4)? as usize;
            let name = names
                .get(name_index..)
                .ok_or_else(|| invalid("ELF section name outside strings"))?;
            let end = name
                .iter()
                .take(4097)
                .position(|b| *b == 0)
                .ok_or_else(|| invalid("unterminated ELF section name"))?;
            if &name[..end] != b".gnu_debugdata" {
                continue;
            }
            if found {
                return Err(invalid("duplicate GNU debugdata sections"));
            }
            found = true;
            let compressed = region(
                bytes,
                integer(section, if wide { 24 } else { 16 }, word)?,
                integer(section, if wide { 32 } else { 20 }, word)?,
            )?;
            let uncompressed = unpack_debugdata(compressed)?;
            let debug_elf = ElfFile::parse(&uncompressed)?;
            if debug_elf.class != elf.class || debug_elf.machine != elf.machine {
                return Err(invalid("GNU debugdata architecture mismatch"));
            }
            for symbol in parse_symbol_image(&uncompressed, image, false)? {
                if seen.insert((symbol.name.clone(), symbol.address)) {
                    symbols.push(symbol);
                }
            }
        }
    }
    let _ = elf;
    if symbols.is_empty() {
        return Err(invalid("loaded ELF has no readable defined symbols"));
    }
    Ok(symbols)
}

impl Resolver {
    pub fn open(path: &Path, base: usize) -> io::Result<Self> {
        let image = select(path, base)?;
        let bytes = read_bounded(&image.path, 128 * 1024 * 1024)?;
        let metadata = fs::metadata(&image.path)?;
        if metadata.dev() != image.file_dev || metadata.ino() != image.ino {
            return Err(invalid("loaded ELF file identity changed"));
        }
        let elf = ElfFile::parse(&bytes)?;
        let ranges: Option<Vec<_>> = elf
            .program_headers
            .iter()
            .filter(|p| p.kind == 1 && p.memory_size > 0)
            .map(|p| {
                let start = image
                    .bias
                    .checked_add(usize::try_from(p.virtual_address).ok()?)?;
                Some((
                    start,
                    start.checked_add(usize::try_from(p.memory_size).ok()?)?,
                ))
            })
            .collect();
        if ranges.as_ref() != Some(&image.ranges) {
            return Err(invalid("loaded ELF program headers differ from its file"));
        }
        let symbols = parse_symbols(&bytes, &image)?;
        Ok(Self { image, symbols })
    }
    pub fn current(&self) -> bool {
        select(&self.image.path, self.image.base)
            .ok()
            .is_some_and(|image| image.dev == self.image.dev && image.ino == self.image.ino)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[no_mangle]
    pub extern "C" fn native_host_symbol_fixture(value: i32) -> i32 {
        value + 7
    }
    #[test]
    fn current_executable_symbols_have_checked_loaded_addresses() {
        std::hint::black_box(native_host_symbol_fixture as *const () as usize);
        let current = fs::canonicalize("/proc/self/exe").unwrap();
        let resolver = Resolver::open(&current, 0).unwrap();
        let symbol = resolver
            .symbols
            .iter()
            .find(|s| s.name.as_bytes() == b"native_host_symbol_fixture")
            .unwrap();
        assert_eq!(
            symbol.address,
            native_host_symbol_fixture as *const () as usize
        );
        assert!(symbol.size > 0);
        assert!(resolver.current());
        assert!(select(&current, 1).is_err());
        assert!(select(Path::new("lib_flygisk_missing.so"), 0).is_err());
    }
    #[test]
    fn malformed_elf_tables_fail_without_unchecked_reads() {
        let current = fs::canonicalize("/proc/self/exe").unwrap();
        let image = select(&current, 0).unwrap();
        let bytes = read_bounded(&current, 128 * 1024 * 1024).unwrap();
        for end in 0..128 {
            assert!(parse_symbols(&bytes[..end], &image).is_err());
        }
        let mut bad = bytes.clone();
        let field = if bytes[4] == 2 { 40 } else { 32 };
        let word = if bytes[4] == 2 { 8 } else { 4 };
        bad[field..field + word].fill(0xff);
        assert!(parse_symbols(&bad, &image).is_err());
        let mut bad = bytes;
        let count = if bad[4] == 2 { 60 } else { 48 };
        bad[count..count + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(parse_symbols(&bad, &image).is_err());
    }
    #[test]
    fn bounded_debugdata_decodes_both_elf_classes_and_rejects_large_dictionary() {
        let image = Image {
            bias: 0x1000,
            base: 0x1000,
            path: "/owned.so".into(),
            ranges: vec![(0x1000, 0x2000)],
            dev: 1,
            file_dev: 1,
            ino: 2,
        };
        for compressed in [
            include_bytes!("../../../tests/native-host/fixtures/symbols32.xz").as_slice(),
            include_bytes!("../../../tests/native-host/fixtures/symbols64.xz").as_slice(),
        ] {
            let bytes = unpack_debugdata(compressed).unwrap();
            let symbols = parse_symbols(&bytes, &image).unwrap();
            assert_eq!(symbols.len(), 1);
            assert_eq!(symbols[0].name.as_bytes(), b"owned_debug_symbol");
            assert_eq!(symbols[0].address, 0x1040);
            assert_eq!(symbols[0].size, 4);
        }
        assert!(unpack_debugdata(include_bytes!(
            "../../../tests/native-host/fixtures/over-budget.xz"
        ))
        .is_err());
        assert!(unpack_debugdata(b"invalid XZ").is_err());
    }
}
