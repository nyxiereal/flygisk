use crate::{elf_symbol_value, Abi};
use flygisk_plt::elf::ElfFile;
use std::fs;
use std::io;
use std::path::Path;

pub const TRACER_OP_PREPARE: u8 = 1;
pub const TRACER_OP_RESULT: u8 = 2;
pub const TRACER_OP_ATTACHED: u8 = 3;
pub const TRACER_OP_ZYGOTE_PREPARE: u8 = 4;
pub const TRACER_OP_ZYGOTE_STATE: u8 = 5;

pub const ANDROID_DLEXT_USE_LIBRARY_FD: u64 = 0x10;

/// Returns Android Bionic `dlopen` / `android_dlopen_ext` flags for the target ABI.
/// Note that Bionic defines `RTLD_NOW` and `RTLD_GLOBAL` differently on LP64 vs ILP32.
pub fn rtld_flags(abi: Abi, global: bool) -> u64 {
    match (abi, global) {
        (Abi::Arm64, false) => 0x00002,          // RTLD_NOW | RTLD_LOCAL
        (Abi::Arm64, true) => 0x00002 | 0x00100, // RTLD_NOW | RTLD_GLOBAL
        (Abi::Arm32, false) => 0x00000,          // RTLD_NOW | RTLD_LOCAL
        (Abi::Arm32, true) => 0x00000 | 0x00002, // RTLD_NOW | RTLD_GLOBAL
    }
}

/// Encodes `android_dlextinfo` in the exact binary layout of the target ABI.
pub fn encode_dlextinfo(abi: Abi, library_fd: i32) -> Vec<u8> {
    match abi {
        Abi::Arm64 => {
            // 48 bytes: flags(u64), reserved_addr(u64), reserved_size(u64),
            // relro_fd(i32), library_fd(i32), library_fd_offset(i64), library_namespace(u64)
            let mut out = vec![0u8; 48];
            out[0..8].copy_from_slice(&ANDROID_DLEXT_USE_LIBRARY_FD.to_le_bytes());
            out[24..28].copy_from_slice(&(-1i32).to_le_bytes());
            out[28..32].copy_from_slice(&library_fd.to_le_bytes());
            out
        }
        Abi::Arm32 => {
            // 40 bytes: flags(u64), reserved_addr(u32), reserved_size(u32),
            // relro_fd(i32), library_fd(i32), library_fd_offset(i64), library_namespace(u32), pad(4)
            let mut out = vec![0u8; 40];
            out[0..8].copy_from_slice(&ANDROID_DLEXT_USE_LIBRARY_FD.to_le_bytes());
            out[16..20].copy_from_slice(&(-1i32).to_le_bytes());
            out[20..24].copy_from_slice(&library_fd.to_le_bytes());
            out
        }
    }
}

pub fn cmsg_align(abi: Abi, len: usize) -> usize {
    let w = abi.word_size();
    (len + w - 1) & !(w - 1)
}

pub fn cmsg_hdr_len(abi: Abi) -> usize {
    match abi {
        Abi::Arm64 => 16, // cmsg_len(u64) + cmsg_level(i32) + cmsg_type(i32)
        Abi::Arm32 => 12, // cmsg_len(u32) + cmsg_level(i32) + cmsg_type(i32)
    }
}

pub fn cmsg_space_fds(abi: Abi, count: usize) -> usize {
    cmsg_hdr_len(abi) + cmsg_align(abi, count * 4)
}

/// Encodes `(iovec, msghdr)` for `recvmsg` in the exact layout of the target ABI.
pub fn encode_iovec_msghdr(
    abi: Abi,
    byte_addr: u64,
    iov_addr: u64,
    cmsg_addr: u64,
    cmsg_space: usize,
) -> (Vec<u8>, Vec<u8>) {
    match abi {
        Abi::Arm64 => {
            let mut iov = vec![0u8; 16];
            iov[0..8].copy_from_slice(&byte_addr.to_le_bytes());
            iov[8..16].copy_from_slice(&1u64.to_le_bytes());

            let mut msg = vec![0u8; 56];
            msg[16..24].copy_from_slice(&iov_addr.to_le_bytes());
            msg[24..32].copy_from_slice(&1u64.to_le_bytes());
            msg[32..40].copy_from_slice(&cmsg_addr.to_le_bytes());
            msg[40..48].copy_from_slice(&(cmsg_space as u64).to_le_bytes());
            (iov, msg)
        }
        Abi::Arm32 => {
            let mut iov = vec![0u8; 8];
            iov[0..4].copy_from_slice(&(byte_addr as u32).to_le_bytes());
            iov[4..8].copy_from_slice(&1u32.to_le_bytes());

            let mut msg = vec![0u8; 28];
            msg[8..12].copy_from_slice(&(iov_addr as u32).to_le_bytes());
            msg[12..16].copy_from_slice(&1u32.to_le_bytes());
            msg[16..20].copy_from_slice(&(cmsg_addr as u32).to_le_bytes());
            msg[20..24].copy_from_slice(&(cmsg_space as u32).to_le_bytes());
            (iov, msg)
        }
    }
}

/// Parses an `SCM_RIGHTS` control message buffer returned by `recvmsg` in the target ABI.
pub fn parse_cmsg_fds(abi: Abi, buf: &[u8], expected: usize) -> io::Result<Vec<i32>> {
    let hdr = cmsg_hdr_len(abi);
    let data_len = expected * 4;
    if buf.len() < hdr + data_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cmsg buffer too short",
        ));
    }
    let (cmsg_len, level, kind) = match abi {
        Abi::Arm64 => (
            u64::from_le_bytes(buf[0..8].try_into().unwrap()) as usize,
            i32::from_le_bytes(buf[8..12].try_into().unwrap()),
            i32::from_le_bytes(buf[12..16].try_into().unwrap()),
        ),
        Abi::Arm32 => (
            u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize,
            i32::from_le_bytes(buf[4..8].try_into().unwrap()),
            i32::from_le_bytes(buf[8..12].try_into().unwrap()),
        ),
    };
    if level != libc::SOL_SOCKET || kind != libc::SCM_RIGHTS || cmsg_len != hdr + data_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing SCM_RIGHTS file descriptors",
        ));
    }
    let mut fds = Vec::with_capacity(expected);
    for i in 0..expected {
        let off = hdr + i * 4;
        let fd = i32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid received descriptor",
            ));
        }
        fds.push(fd);
    }
    Ok(fds)
}

#[derive(Clone, Debug)]
pub struct ProcMapEntry {
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    pub perms: String,
    pub path: String,
}

pub fn parse_proc_maps(text: &str) -> Vec<ProcMapEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(range) = parts.next() else { continue };
        let Some(perms) = parts.next() else { continue };
        let Some(off_hex) = parts.next() else {
            continue;
        };
        let Some(_dev) = parts.next() else { continue };
        let Some(_ino) = parts.next() else { continue };
        let Some((s_hex, e_hex)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end), Ok(offset)) = (
            u64::from_str_radix(s_hex, 16),
            u64::from_str_radix(e_hex, 16),
            u64::from_str_radix(off_hex, 16),
        ) else {
            continue;
        };
        let path = parts.collect::<Vec<_>>().join(" ");
        out.push(ProcMapEntry {
            start,
            end,
            offset,
            perms: perms.to_owned(),
            path,
        });
    }
    out
}

/// Computes the runtime address of `symbol` in a library mapped in `maps`.
/// Maps the symbol's ELF virtual value through its `PT_LOAD` segment into the exact
/// file-backed mapping range, preserving bit 0 for ARM32 Thumb symbols.
pub fn resolve_symbol_in_maps(
    maps: &[ProcMapEntry],
    soname: &str,
    symbol: &str,
    abi: Abi,
) -> io::Result<u64> {
    let Some(first) = maps.iter().find(|m| {
        !m.path.is_empty()
            && Path::new(&m.path).file_name().and_then(|n| n.to_str()) == Some(soname)
    }) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{soname} is not mapped in target process"),
        ));
    };
    let matching: Vec<&ProcMapEntry> = maps.iter().filter(|m| m.path == first.path).collect();
    let bytes = fs::read(&first.path)?;
    resolve_symbol_from_bytes(&matching, &bytes, symbol, abi)
}

pub fn resolve_symbol_from_bytes(
    matching: &[&ProcMapEntry],
    bytes: &[u8],
    symbol: &str,
    abi: Abi,
) -> io::Result<u64> {
    let expected_class = match abi {
        Abi::Arm64 => 2u8,
        Abi::Arm32 => 1u8,
    };
    if bytes.get(4) != Some(&expected_class) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mapped library ELF class does not match target ABI",
        ));
    }
    let st_value = elf_symbol_value(bytes, symbol)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("symbol {symbol} not found in mapped library"),
        )
    })?;
    let thumb_bit = if abi == Abi::Arm32 { st_value & 1 } else { 0 };
    let sym_vaddr = st_value & !thumb_bit;

    let elf = ElfFile::parse(bytes)?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
    let page_mask = page_size.saturating_sub(1);
    let min_vaddr = elf
        .program_headers
        .iter()
        .filter(|p| p.kind == 1) // PT_LOAD
        .map(|p| p.virtual_address & !page_mask)
        .min()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ELF has no PT_LOAD segments"))?;
    let in_load = elf.program_headers.iter().any(|p| {
        p.kind == 1
            && sym_vaddr >= p.virtual_address
            && sym_vaddr < p.virtual_address.saturating_add(p.memory_size)
    });
    if !in_load {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("symbol {symbol} is outside PT_LOAD segments"),
        ));
    }
    let base = matching
        .iter()
        .map(|m| m.start)
        .min()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no mappings for library"))?;
    let load_bias = base.wrapping_sub(min_vaddr);
    let runtime_addr = load_bias.wrapping_add(sym_vaddr);
    let executable = matching
        .iter()
        .any(|m| m.perms.contains('x') && runtime_addr >= m.start && runtime_addr < m.end);
    if !executable {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "resolved symbol {symbol} at {runtime_addr:#x} is not in an executable mapping"
            ),
        ));
    }
    Ok(runtime_addr | thumb_bit)
}

/// Computes the patched aligned word that places a software breakpoint instruction at `entry`.
/// Returns `(aligned_addr, patched_word_bytes)`.
pub fn patch_breakpoint_bytes(
    orig: &[u8],
    byte_offset: usize,
    abi: Abi,
    is_thumb: bool,
) -> io::Result<Vec<u8>> {
    let insn: &[u8] = match (abi, is_thumb) {
        (Abi::Arm64, _) => &0xd420_0000u32.to_le_bytes(), // brk #0
        (Abi::Arm32, false) => &0xe120_0070u32.to_le_bytes(), // bkpt #0 (ARM)
        (Abi::Arm32, true) => &0xbe00u16.to_le_bytes(),   // bkpt #0 (Thumb)
    };
    if byte_offset
        .checked_add(insn.len())
        .is_none_or(|end| end > orig.len())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "breakpoint offset exceeds word boundary",
        ));
    }
    let mut patched = orig.to_vec();
    patched[byte_offset..byte_offset + insn.len()].copy_from_slice(insn);
    Ok(patched)
}

pub fn encode_prepare_request(abi: Abi, pid: i32, exe: &Path) -> io::Result<Vec<u8>> {
    let text = exe
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 executable path"))?;
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid executable path length",
        ));
    }
    let mut out = Vec::with_capacity(1 + 1 + 4 + 2 + bytes.len());
    out.push(TRACER_OP_PREPARE);
    out.push(abi.bits() as u8);
    out.extend_from_slice(&pid.to_le_bytes());
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(out)
}

pub fn encode_result_report(ok: bool, pid: i32, message: &str) -> Vec<u8> {
    let msg = message.as_bytes();
    let len = msg.len().min(512);
    let mut out = Vec::with_capacity(1 + 1 + 4 + 2 + len);
    out.push(TRACER_OP_RESULT);
    out.push(u8::from(ok));
    out.extend_from_slice(&pid.to_le_bytes());
    out.extend_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(&msg[..len]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dlextinfo_and_rtld_flags_match_android_arm64_and_arm32_abis() {
        assert_eq!(rtld_flags(Abi::Arm64, false), 2);
        assert_eq!(rtld_flags(Abi::Arm64, true), 0x102);
        assert_eq!(rtld_flags(Abi::Arm32, false), 0);
        assert_eq!(rtld_flags(Abi::Arm32, true), 2);

        let ext64 = encode_dlextinfo(Abi::Arm64, 9);
        assert_eq!(ext64.len(), 48);
        assert_eq!(u64::from_le_bytes(ext64[0..8].try_into().unwrap()), 0x10);
        assert_eq!(i32::from_le_bytes(ext64[24..28].try_into().unwrap()), -1);
        assert_eq!(i32::from_le_bytes(ext64[28..32].try_into().unwrap()), 9);

        let ext32 = encode_dlextinfo(Abi::Arm32, 11);
        assert_eq!(ext32.len(), 40);
        assert_eq!(u64::from_le_bytes(ext32[0..8].try_into().unwrap()), 0x10);
        assert_eq!(i32::from_le_bytes(ext32[16..20].try_into().unwrap()), -1);
        assert_eq!(i32::from_le_bytes(ext32[20..24].try_into().unwrap()), 11);
    }

    #[test]
    fn cmsg_and_msghdr_roundtrip_for_both_abis() {
        for abi in [Abi::Arm64, Abi::Arm32] {
            let space = cmsg_space_fds(abi, 3);
            let (iov, msg) = encode_iovec_msghdr(abi, 0x1000, 0x2000, 0x3000, space);
            assert_eq!(iov.len(), abi.word_size() * 2);
            assert_eq!(msg.len(), if abi == Abi::Arm64 { 56 } else { 28 });

            let mut cmsg = vec![0u8; space];
            let hdr = cmsg_hdr_len(abi);
            let len = hdr + 12;
            match abi {
                Abi::Arm64 => {
                    cmsg[0..8].copy_from_slice(&(len as u64).to_le_bytes());
                    cmsg[8..12].copy_from_slice(&libc::SOL_SOCKET.to_le_bytes());
                    cmsg[12..16].copy_from_slice(&libc::SCM_RIGHTS.to_le_bytes());
                }
                Abi::Arm32 => {
                    cmsg[0..4].copy_from_slice(&(len as u32).to_le_bytes());
                    cmsg[4..8].copy_from_slice(&libc::SOL_SOCKET.to_le_bytes());
                    cmsg[8..12].copy_from_slice(&libc::SCM_RIGHTS.to_le_bytes());
                }
            }
            for (i, fd) in [7i32, 8, 9].iter().enumerate() {
                let off = hdr + i * 4;
                cmsg[off..off + 4].copy_from_slice(&fd.to_le_bytes());
            }
            assert_eq!(parse_cmsg_fds(abi, &cmsg, 3).unwrap(), vec![7, 8, 9]);
        }
    }

    #[test]
    fn breakpoint_patch_handles_arm64_arm32_and_thumb() {
        let orig = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let p64 = patch_breakpoint_bytes(&orig, 4, Abi::Arm64, false).unwrap();
        assert_eq!(&p64[0..4], &orig[0..4]);
        assert_eq!(&p64[4..8], &0xd420_0000u32.to_le_bytes());

        let p_thumb = patch_breakpoint_bytes(&orig, 2, Abi::Arm32, true).unwrap();
        assert_eq!(&p_thumb[0..2], &orig[0..2]);
        assert_eq!(&p_thumb[2..4], &0xbe00u16.to_le_bytes());
        assert_eq!(&p_thumb[4..8], &orig[4..8]);
    }

    #[test]
    fn parses_proc_maps_lines() {
        let sample = "7a10000000-7a10001000 r--p 00000000 fe:00 12 /apex/com.android.runtime/lib64/bionic/libdl.so\n\
                      7a10001000-7a10002000 r-xp 00001000 fe:00 12 /apex/com.android.runtime/lib64/bionic/libdl.so\n";
        let maps = parse_proc_maps(sample);
        assert_eq!(maps.len(), 2);
        assert_eq!(maps[1].start, 0x7a10001000);
        assert_eq!(maps[1].offset, 0x1000);
        assert!(maps[1].path.ends_with("libdl.so"));
    }

    #[test]
    fn resolves_symbol_through_pt_load_and_split_mappings_for_both_abis() {
        for (abi, sym_val, expected) in [
            (Abi::Arm64, 0x18c0u64, 0x7000_0000u64 + 0x18c0),
            (Abi::Arm32, 0x18c1u64, (0x7000_0000u64 + 0x18c0) | 1),
        ] {
            let is64 = abi == Abi::Arm64;
            let mut bytes = vec![0u8; 0x2000];
            bytes[..4].copy_from_slice(b"\x7fELF");
            bytes[4] = if is64 { 2 } else { 1 };
            bytes[5] = 1;
            bytes[6] = 1;
            let put16 = |b: &mut [u8], o, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
            let put32 = |b: &mut [u8], o, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
            let put64 = |b: &mut [u8], o, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
            put32(&mut bytes, 20, 1);
            let (phoff, phent, shoff, shent) = if is64 {
                (64usize, 56usize, 192usize, 64usize)
            } else {
                (52usize, 32usize, 192usize, 40usize)
            };
            let sym_sh = shoff + shent;
            let str_sh = shoff + 2 * shent;
            if is64 {
                put16(&mut bytes, 16, 3);
                put16(&mut bytes, 18, 183);
                put64(&mut bytes, 32, phoff as u64);
                put64(&mut bytes, 40, shoff as u64);
                put16(&mut bytes, 52, 64);
                put16(&mut bytes, 54, phent as u16);
                put16(&mut bytes, 56, 2);
                put16(&mut bytes, 58, shent as u16);
                put16(&mut bytes, 60, 3);
                // PT_LOAD[0]: R, offset=0, vaddr=0, size=0x8c0
                put32(&mut bytes, phoff, 1);
                put64(&mut bytes, phoff + 32, 0x8c0);
                put64(&mut bytes, phoff + 40, 0x8c0);
                // PT_LOAD[1]: R E, offset=0x8c0, vaddr=0x18c0, size=0x220
                let ph1 = phoff + phent;
                put32(&mut bytes, ph1, 1);
                put64(&mut bytes, ph1 + 8, 0x8c0);
                put64(&mut bytes, ph1 + 16, 0x18c0);
                put64(&mut bytes, ph1 + 32, 0x220);
                put64(&mut bytes, ph1 + 40, 0x220);
                // SHT_DYNSYM
                put32(&mut bytes, sym_sh + 4, 11);
                put64(&mut bytes, sym_sh + 24, 512);
                put64(&mut bytes, sym_sh + 32, 24);
                put32(&mut bytes, sym_sh + 40, 2);
                put64(&mut bytes, sym_sh + 56, 24);
                // SHT_STRTAB
                put64(&mut bytes, str_sh + 24, 560);
                put64(&mut bytes, str_sh + 32, 16);
                // Symbol
                put32(&mut bytes, 512, 1);
                put16(&mut bytes, 518, 1);
                put64(&mut bytes, 520, sym_val);
            } else {
                put16(&mut bytes, 16, 3);
                put16(&mut bytes, 18, 40);
                put32(&mut bytes, 28, phoff as u32);
                put32(&mut bytes, 32, shoff as u32);
                put16(&mut bytes, 40, 52);
                put16(&mut bytes, 42, phent as u16);
                put16(&mut bytes, 44, 2);
                put16(&mut bytes, 46, shent as u16);
                put16(&mut bytes, 48, 3);
                // PT_LOAD[0]: R, offset=0, vaddr=0, size=0x8c0
                put32(&mut bytes, phoff, 1);
                put32(&mut bytes, phoff + 16, 0x8c0);
                put32(&mut bytes, phoff + 20, 0x8c0);
                // PT_LOAD[1]: R E, offset=0x8c0, vaddr=0x18c0, size=0x220
                let ph1 = phoff + phent;
                put32(&mut bytes, ph1, 1);
                put32(&mut bytes, ph1 + 4, 0x8c0);
                put32(&mut bytes, ph1 + 8, 0x18c0);
                put32(&mut bytes, ph1 + 16, 0x220);
                put32(&mut bytes, ph1 + 20, 0x220);
                // SHT_DYNSYM
                put32(&mut bytes, sym_sh + 4, 11);
                put32(&mut bytes, sym_sh + 16, 512);
                put32(&mut bytes, sym_sh + 20, 16);
                put32(&mut bytes, sym_sh + 24, 2);
                put32(&mut bytes, sym_sh + 36, 16);
                // SHT_STRTAB
                put32(&mut bytes, str_sh + 16, 560);
                put32(&mut bytes, str_sh + 20, 16);
                // Symbol
                put32(&mut bytes, 512, 1);
                put32(&mut bytes, 516, sym_val as u32);
                put16(&mut bytes, 526, 1);
            }
            bytes[560..568].copy_from_slice(b"\0dlopen\0");
            // Mirrors Android 14 ARM32 libdl.so where both r--p and r-xp map offset 0x0.
            let map0 = ProcMapEntry {
                start: 0x7000_0000,
                end: 0x7000_1000,
                offset: 0,
                perms: "r--p".into(),
                path: "/apex/com.android.runtime/lib/bionic/libdl.so".into(),
            };
            let map1 = ProcMapEntry {
                start: 0x7000_1000,
                end: 0x7000_2000,
                offset: 0,
                perms: "r-xp".into(),
                path: "/apex/com.android.runtime/lib/bionic/libdl.so".into(),
            };
            let addr = resolve_symbol_from_bytes(&[&map0, &map1], &bytes, "dlopen", abi).unwrap();
            assert_eq!(addr, expected);
        }
    }
}
