use crate::{invalid, packed::decode_aps2};
use std::{collections::BTreeMap, io, ops::Range};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_NULL: u64 = 0;
const DT_PLTRELSZ: u64 = 2;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_REL: u64 = 17;
const DT_RELSZ: u64 = 18;
const DT_RELENT: u64 = 19;
const DT_PLTREL: u64 = 20;
const DT_JMPREL: u64 = 23;
const DT_ANDROID_REL: u64 = 0x6000_000f;
const DT_ANDROID_RELSZ: u64 = 0x6000_0010;
const DT_ANDROID_RELA: u64 = 0x6000_0011;
const DT_ANDROID_RELASZ: u64 = 0x6000_0012;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Elf32,
    Elf64,
}

impl Class {
    pub fn pointer_size(self) -> usize {
        match self {
            Self::Elf32 => 4,
            Self::Elf64 => 8,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramHeader {
    pub kind: u32,
    pub flags: u32,
    pub file_offset: u64,
    pub virtual_address: u64,
    pub file_size: u64,
    pub memory_size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relocation {
    pub offset: u64,
    pub symbol_index: u32,
    pub relocation_type: u32,
    pub addend: Option<i64>,
}

impl Relocation {
    pub(crate) fn from_info(offset: u64, info: u64, addend: Option<i64>, is_64: bool) -> Self {
        Self {
            offset,
            symbol_index: if is_64 {
                (info >> 32) as u32
            } else {
                (info >> 8) as u32
            },
            relocation_type: if is_64 {
                info as u32
            } else {
                (info & 0xff) as u32
            },
            addend,
        }
    }

    pub fn is_arm_pointer_relocation(&self, machine: u16) -> bool {
        match machine {
            183 => matches!(self.relocation_type, 257 | 1025 | 1026),
            40 => matches!(self.relocation_type, 2 | 21 | 22),
            _ => false,
        }
    }
}

/// A checked view of a little-endian ELF file, independent of host pointer size.
pub struct ElfFile<'a> {
    data: &'a [u8],
    pub class: Class,
    pub machine: u16,
    pub program_headers: Vec<ProgramHeader>,
    dynamic: BTreeMap<u64, u64>,
}

fn file_range(offset: u64, size: u64, length: usize) -> io::Result<Range<usize>> {
    let end = offset
        .checked_add(size)
        .ok_or_else(|| invalid("ELF file range overflow"))?;
    if end > length as u64 {
        return Err(invalid("ELF range exceeds file size"));
    }
    Ok(offset as usize..end as usize)
}

fn number(data: &[u8], offset: usize, size: usize) -> io::Result<u64> {
    let end = offset
        .checked_add(size)
        .ok_or_else(|| invalid("ELF field offset overflow"))?;
    let field = data
        .get(offset..end)
        .ok_or_else(|| invalid("truncated ELF field"))?;
    let mut bytes = [0u8; 8];
    bytes[..size].copy_from_slice(field);
    Ok(u64::from_le_bytes(bytes))
}

impl<'a> ElfFile<'a> {
    pub fn parse(data: &'a [u8]) -> io::Result<Self> {
        if data.get(..4) != Some(b"\x7fELF") {
            return Err(invalid("invalid ELF magic"));
        }
        let class = match data.get(4) {
            Some(1) => Class::Elf32,
            Some(2) => Class::Elf64,
            _ => return Err(invalid("unsupported ELF class")),
        };
        if data.get(5) != Some(&1) || data.get(6) != Some(&1) {
            return Err(invalid("ELF must be little-endian version 1"));
        }
        let is_64 = class == Class::Elf64;
        let header_size = if is_64 { 64 } else { 52 };
        if data.len() < header_size
            || number(data, if is_64 { 52 } else { 40 }, 2)? != header_size as u64
            || number(data, 20, 4)? != 1
        {
            return Err(invalid("invalid ELF header size or version"));
        }
        let word = class.pointer_size();
        let ph_offset = number(data, if is_64 { 32 } else { 28 }, word)?;
        let ph_size = number(data, if is_64 { 54 } else { 42 }, 2)?;
        let ph_count = number(data, if is_64 { 56 } else { 44 }, 2)?;
        if ph_count == 0xffff || ph_count > 0 && ph_size != if is_64 { 56 } else { 32 } {
            return Err(invalid("unsupported ELF program header format"));
        }
        let table = file_range(ph_offset, ph_size * ph_count, data.len())?;
        let mut program_headers = Vec::new();
        if ph_count != 0 {
            for entry in data[table].chunks_exact(ph_size as usize) {
                let header = ProgramHeader {
                    kind: number(entry, 0, 4)? as u32,
                    flags: number(entry, if is_64 { 4 } else { 24 }, 4)? as u32,
                    file_offset: number(entry, if is_64 { 8 } else { 4 }, word)?,
                    virtual_address: number(entry, if is_64 { 16 } else { 8 }, word)?,
                    file_size: number(entry, if is_64 { 32 } else { 16 }, word)?,
                    memory_size: number(entry, if is_64 { 40 } else { 20 }, word)?,
                };
                file_range(header.file_offset, header.file_size, data.len())?;
                if header.kind == PT_LOAD && header.memory_size < header.file_size {
                    return Err(invalid("ELF load segment is smaller than its file data"));
                }
                program_headers.push(header);
            }
        }
        let mut file = Self {
            data,
            class,
            machine: number(data, 18, 2)? as u16,
            program_headers,
            dynamic: BTreeMap::new(),
        };
        let mut found_dynamic = false;
        for header in &file.program_headers {
            if header.kind != PT_DYNAMIC {
                continue;
            }
            if found_dynamic || header.file_size % (word as u64 * 2) != 0 {
                return Err(invalid("invalid ELF dynamic segment"));
            }
            found_dynamic = true;
            let range = file_range(header.file_offset, header.file_size, data.len())?;
            let mut terminated = false;
            for entry in data[range].chunks_exact(word * 2) {
                let tag = number(entry, 0, word)?;
                if tag == DT_NULL {
                    terminated = true;
                    break;
                }
                let value = number(entry, word, word)?;
                if matches!(
                    tag,
                    DT_PLTRELSZ
                        | DT_STRTAB
                        | DT_SYMTAB
                        | DT_RELA
                        | DT_RELASZ
                        | DT_RELAENT
                        | DT_STRSZ
                        | DT_SYMENT
                        | DT_REL
                        | DT_RELSZ
                        | DT_RELENT
                        | DT_PLTREL
                        | DT_JMPREL
                        | DT_ANDROID_REL
                        | DT_ANDROID_RELSZ
                        | DT_ANDROID_RELA
                        | DT_ANDROID_RELASZ
                ) {
                    if file
                        .dynamic
                        .insert(tag, value)
                        .is_some_and(|old| old != value)
                    {
                        return Err(invalid("conflicting ELF dynamic entries"));
                    }
                }
            }
            if !terminated {
                return Err(invalid("unterminated ELF dynamic segment"));
            }
        }
        Ok(file)
    }

    pub fn virtual_bytes(&self, address: u64, size: u64) -> io::Result<&'a [u8]> {
        let end = address
            .checked_add(size)
            .ok_or_else(|| invalid("ELF virtual range overflow"))?;
        for header in &self.program_headers {
            if header.kind != PT_LOAD {
                continue;
            }
            let segment_end = header
                .virtual_address
                .checked_add(header.file_size)
                .ok_or_else(|| invalid("ELF load segment address overflow"))?;
            if address >= header.virtual_address && end <= segment_end {
                let offset = header
                    .file_offset
                    .checked_add(address - header.virtual_address)
                    .ok_or_else(|| invalid("ELF virtual translation overflow"))?;
                return Ok(&self.data[file_range(offset, size, self.data.len())?]);
            }
        }
        Err(invalid("ELF virtual range is not file-backed"))
    }

    fn required_tag(&self, tag: u64) -> io::Result<u64> {
        self.dynamic
            .get(&tag)
            .copied()
            .ok_or_else(|| invalid("missing ELF dynamic entry"))
    }

    pub fn symbol_name(&self, index: u32) -> io::Result<&'a [u8]> {
        let symbol_size = if self.class == Class::Elf64 { 24 } else { 16 };
        if self.required_tag(DT_SYMENT)? != symbol_size {
            return Err(invalid("invalid ELF symbol entry size"));
        }
        let symbol_address = self
            .required_tag(DT_SYMTAB)?
            .checked_add(u64::from(index) * symbol_size)
            .ok_or_else(|| invalid("ELF symbol offset overflow"))?;
        let symbol = self.virtual_bytes(symbol_address, symbol_size)?;
        let name_offset = number(symbol, 0, 4)? as usize;
        let strings =
            self.virtual_bytes(self.required_tag(DT_STRTAB)?, self.required_tag(DT_STRSZ)?)?;
        let name = strings
            .get(name_offset..)
            .ok_or_else(|| invalid("ELF symbol name exceeds string table"))?;
        let end = name
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| invalid("unterminated ELF symbol name"))?;
        Ok(&name[..end])
    }

    pub fn relocations(&self) -> io::Result<Vec<Relocation>> {
        let mut records = Vec::new();
        for (address_tag, size_tag, is_rela, packed) in [
            (DT_REL, DT_RELSZ, false, false),
            (DT_RELA, DT_RELASZ, true, false),
            (DT_ANDROID_REL, DT_ANDROID_RELSZ, false, true),
            (DT_ANDROID_RELA, DT_ANDROID_RELASZ, true, true),
        ] {
            if let Some((address, size)) = self.relocation_table(address_tag, size_tag)? {
                if packed {
                    records.extend(decode_aps2(
                        self.virtual_bytes(address, size)?,
                        self.class == Class::Elf64,
                        is_rela,
                    )?);
                } else {
                    self.read_rel_table(address, size, is_rela, &mut records)?;
                }
            }
        }
        if let Some((address, size)) = self.relocation_table(DT_JMPREL, DT_PLTRELSZ)? {
            let is_rela = match self.required_tag(DT_PLTREL)? {
                DT_REL => false,
                DT_RELA => true,
                _ => return Err(invalid("invalid ELF PLT relocation format")),
            };
            self.read_rel_table(address, size, is_rela, &mut records)?;
        }
        Ok(records)
    }

    fn relocation_table(&self, address_tag: u64, size_tag: u64) -> io::Result<Option<(u64, u64)>> {
        match (self.dynamic.get(&address_tag), self.dynamic.get(&size_tag)) {
            (None, None) | (None, Some(0)) => Ok(None),
            (Some(address), Some(size)) => Ok(Some((*address, *size))),
            _ => Err(invalid("incomplete ELF relocation table description")),
        }
    }

    fn read_rel_table(
        &self,
        address: u64,
        size: u64,
        is_rela: bool,
        records: &mut Vec<Relocation>,
    ) -> io::Result<()> {
        let word = self.class.pointer_size();
        let entry_size = word * if is_rela { 3 } else { 2 };
        let declared_size = self
            .dynamic
            .get(&if is_rela { DT_RELAENT } else { DT_RELENT });
        if size % entry_size as u64 != 0
            || declared_size.is_some_and(|value| *value != entry_size as u64)
        {
            return Err(invalid("invalid ELF relocation entry size"));
        }
        for entry in self.virtual_bytes(address, size)?.chunks_exact(entry_size) {
            let addend = if is_rela {
                let raw = number(entry, word * 2, word)?;
                Some(if word == 8 {
                    raw as i64
                } else {
                    raw as i32 as i64
                })
            } else {
                None
            };
            records.push(Relocation::from_info(
                number(entry, 0, word)?,
                number(entry, word, word)?,
                addend,
                self.class == Class::Elf64,
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(data: &mut [u8], offset: usize, size: usize, value: u64) {
        data[offset..offset + size].copy_from_slice(&value.to_le_bytes()[..size]);
    }

    fn fixture(is_64: bool) -> Vec<u8> {
        let mut data = vec![0u8; 0x500];
        data[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', if is_64 { 2 } else { 1 }, 1, 1]);
        let word = if is_64 { 8 } else { 4 };
        let header_size = if is_64 { 64 } else { 52 };
        let ph_size = if is_64 { 56 } else { 32 };
        put(&mut data, 16, 2, 3);
        put(&mut data, 18, 2, if is_64 { 183 } else { 40 });
        put(&mut data, 20, 4, 1);
        put(
            &mut data,
            if is_64 { 32 } else { 28 },
            word,
            header_size as u64,
        );
        put(
            &mut data,
            if is_64 { 52 } else { 40 },
            2,
            header_size as u64,
        );
        put(&mut data, if is_64 { 54 } else { 42 }, 2, ph_size as u64);
        put(&mut data, if is_64 { 56 } else { 44 }, 2, 2);
        let dynamic = [
            (DT_SYMTAB, 0x4280),
            (DT_SYMENT, if is_64 { 24 } else { 16 }),
            (DT_STRTAB, 0x4300),
            (DT_STRSZ, 6),
            (DT_RELA, 0x4340),
            (DT_RELASZ, word as u64 * 3),
            (DT_RELAENT, word as u64 * 3),
            (DT_REL, 0x4380),
            (DT_RELSZ, word as u64 * 2),
            (DT_RELENT, word as u64 * 2),
            (DT_JMPREL, 0x43c0),
            (DT_PLTRELSZ, word as u64 * 3),
            (DT_PLTREL, DT_RELA),
            (DT_NULL, 0),
        ];
        for (index, (tag, value)) in dynamic.iter().enumerate() {
            put(&mut data, 0x100 + index * word * 2, word, *tag);
            put(&mut data, 0x100 + index * word * 2 + word, word, *value);
        }
        for (index, kind, offset, virtual_address, size) in [
            (0, PT_LOAD, 0, 0x4000, 0x500),
            (1, PT_DYNAMIC, 0x100, 0x4100, dynamic.len() * word * 2),
        ] {
            let start = header_size + ph_size * index;
            put(&mut data, start, 4, u64::from(kind));
            put(&mut data, start + if is_64 { 4 } else { 24 }, 4, 4);
            put(&mut data, start + if is_64 { 8 } else { 4 }, word, offset);
            put(
                &mut data,
                start + if is_64 { 16 } else { 8 },
                word,
                virtual_address,
            );
            put(
                &mut data,
                start + if is_64 { 32 } else { 16 },
                word,
                size as u64,
            );
            put(
                &mut data,
                start + if is_64 { 40 } else { 20 },
                word,
                size as u64,
            );
        }
        put(&mut data, 0x280 + if is_64 { 24 } else { 16 }, 4, 1);
        data[0x300..0x306].copy_from_slice(b"\0fork\0");
        for (offset, kind) in [
            (0x340, if is_64 { 257 } else { 2 }),
            (0x380, if is_64 { 1025 } else { 21 }),
            (0x3c0, if is_64 { 1026 } else { 22 }),
        ] {
            put(&mut data, offset, word, 0x4480);
            put(
                &mut data,
                offset + word,
                word,
                (1 << if is_64 { 32 } else { 8 }) | kind,
            );
            if offset != 0x380 {
                put(&mut data, offset + word * 2, word, (-4i64) as u64);
            }
        }
        data
    }

    #[test]
    fn reads_elf32_and_elf64_without_section_headers() {
        for is_64 in [false, true] {
            let data = fixture(is_64);
            let file = ElfFile::parse(&data).unwrap();
            let records = file.relocations().unwrap();
            assert_eq!(file.program_headers.len(), 2);
            assert_eq!(records.len(), 3);
            assert!(records
                .iter()
                .all(|record| record.is_arm_pointer_relocation(file.machine)));
            for record in &records {
                assert_eq!(record.offset, 0x4480);
                assert_eq!(file.symbol_name(record.symbol_index).unwrap(), b"fork");
            }
            assert_eq!(records[0].addend, None);
            assert_eq!(records[1].addend, Some(-4));
            assert_eq!(records[2].addend, Some(-4));
            assert!(file.virtual_bytes(u64::MAX, 1).is_err());
            assert!(file.virtual_bytes(0x4500, 1).is_err());
            assert!(file.symbol_name(u32::MAX).is_err());
        }
    }

    #[test]
    fn rejects_truncated_and_inconsistent_headers() {
        for is_64 in [false, true] {
            let data = fixture(is_64);
            for end in 0..data.len() {
                assert!(ElfFile::parse(&data[..end]).is_err());
            }
            for (offset, value) in [(0, 0), (4, 0), (5, 2), (6, 0), (20, 0)] {
                let mut damaged = data.clone();
                damaged[offset] = value;
                assert!(ElfFile::parse(&damaged).is_err());
            }
        }
    }

    #[test]
    fn rejects_bad_dynamic_tables_and_unterminated_strings() {
        let mut data = fixture(true);
        put(&mut data, 0x100 + 5 * 16 + 8, 8, 23);
        assert!(ElfFile::parse(&data).unwrap().relocations().is_err());
        let mut data = fixture(true);
        put(&mut data, 0x100 + 12 * 16 + 8, 8, 1);
        assert!(ElfFile::parse(&data).unwrap().relocations().is_err());
        let mut data = fixture(true);
        data[0x305] = b'x';
        assert!(ElfFile::parse(&data).unwrap().symbol_name(1).is_err());
        let mut data = fixture(true);
        put(&mut data, 0x100 + 13 * 16, 8, DT_STRTAB);
        assert!(ElfFile::parse(&data).is_err());
    }

    #[test]
    fn reads_android_packed_tables_through_dynamic_tags() {
        for is_64 in [false, true] {
            let mut data = fixture(is_64);
            let word = if is_64 { 8 } else { 4 };
            let table = if is_64 {
                b"APS2\x01\x00\x01\x03\x08\x82\x88\x80\x80\x10".as_slice()
            } else {
                b"APS2\x01\x00\x01\x03\x08\x96\x02".as_slice()
            };
            let index = if is_64 { 4 } else { 7 };
            put(
                &mut data,
                0x100 + index * word * 2,
                word,
                if is_64 {
                    DT_ANDROID_RELA
                } else {
                    DT_ANDROID_REL
                },
            );
            put(
                &mut data,
                0x100 + (index + 1) * word * 2,
                word,
                if is_64 {
                    DT_ANDROID_RELASZ
                } else {
                    DT_ANDROID_RELSZ
                },
            );
            put(
                &mut data,
                0x100 + (index + 1) * word * 2 + word,
                word,
                table.len() as u64,
            );
            let offset = if is_64 { 0x340 } else { 0x380 };
            data[offset..offset + table.len()].copy_from_slice(table);
            let file = ElfFile::parse(&data).unwrap();
            let records = file.relocations().unwrap();
            assert_eq!(records.len(), 3);
            let record = records.iter().find(|record| record.offset == 8).unwrap();
            assert_eq!(record.symbol_index, 1);
            assert_eq!(record.relocation_type, if is_64 { 1026 } else { 22 });
            assert_eq!(record.addend, is_64.then_some(0));
            assert_eq!(file.symbol_name(record.symbol_index).unwrap(), b"fork");
        }
    }

    #[test]
    fn inspects_host_executable_relocations_and_symbol_names() {
        let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let file = ElfFile::parse(&data).unwrap();
        let relocations = file.relocations().unwrap();
        assert!(!relocations.is_empty());
        assert!(relocations
            .iter()
            .filter(|record| record.symbol_index != 0)
            .all(|record| file.symbol_name(record.symbol_index).is_ok()));
    }
}
