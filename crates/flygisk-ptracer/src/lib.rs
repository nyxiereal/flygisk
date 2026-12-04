pub mod abi_layout;
pub mod init_attach;
mod regs;
mod session;

use flygisk_abi::EntryArgs;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const LIVE_INJECTION_SUPPORTED: bool = true;
pub const NATIVE_BRIDGE_PROP: &str = "ro.dalvik.vm.native.bridge";
pub const NATIVE_BRIDGE_LIB: &str = "libflygisk.so";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abi {
    Arm32,
    Arm64,
}

impl Abi {
    pub fn bits(self) -> u32 {
        match self {
            Self::Arm32 => 32,
            Self::Arm64 => 64,
        }
    }
    pub fn word_size(self) -> usize {
        self.bits() as usize / 8
    }
}

pub fn zygote_abi(exe: &Path, cmdline: &[u8]) -> Option<Abi> {
    if !cmdline.split(|&c| c == 0).any(|arg| arg == b"--zygote") {
        return None;
    }
    match exe.file_name()?.to_str()? {
        "app_process64" => Some(Abi::Arm64),
        "app_process32" => Some(Abi::Arm32),
        _ => None,
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[allow(clippy::unnecessary_cast)] // libc's auxv constants use the target's native word width.
pub fn auxv_entry(bytes: &[u8], abi: Abi) -> io::Result<u64> {
    let word = abi.word_size();
    if !bytes.len().is_multiple_of(word * 2) {
        return Err(invalid("truncated auxiliary vector"));
    }
    let mut entry = None;
    for pair in bytes.chunks_exact(word * 2) {
        let decode = |b: &[u8]| match abi {
            Abi::Arm32 => u32::from_le_bytes(b.try_into().unwrap()) as u64,
            Abi::Arm64 => u64::from_le_bytes(b.try_into().unwrap()),
        };
        let key = decode(&pair[..word]);
        let value = decode(&pair[word..]);
        if key == libc::AT_NULL as u64 {
            return entry
                .filter(|&v| v != 0)
                .ok_or_else(|| invalid("AT_ENTRY is missing"));
        }
        if key == libc::AT_ENTRY as u64 {
            entry = Some(value);
        }
    }
    Err(invalid("auxiliary vector has no AT_NULL terminator"))
}

fn slice(bytes: &[u8], offset: u64, size: u64) -> io::Result<&[u8]> {
    let offset = usize::try_from(offset).map_err(|_| invalid("ELF offset overflow"))?;
    let size = usize::try_from(size).map_err(|_| invalid("ELF size overflow"))?;
    bytes
        .get(
            offset
                ..offset
                    .checked_add(size)
                    .ok_or_else(|| invalid("ELF range overflow"))?,
        )
        .ok_or_else(|| invalid("truncated ELF"))
}

fn u16_at(bytes: &[u8], offset: u64) -> io::Result<u16> {
    Ok(u16::from_le_bytes(
        slice(bytes, offset, 2)?.try_into().unwrap(),
    ))
}
fn u32_at(bytes: &[u8], offset: u64) -> io::Result<u32> {
    Ok(u32::from_le_bytes(
        slice(bytes, offset, 4)?.try_into().unwrap(),
    ))
}
fn u64_at(bytes: &[u8], offset: u64) -> io::Result<u64> {
    Ok(u64::from_le_bytes(
        slice(bytes, offset, 8)?.try_into().unwrap(),
    ))
}

/// Returns an ELF symbol's virtual value.
pub fn elf_symbol_value(bytes: &[u8], name: &str) -> io::Result<Option<u64>> {
    if bytes.get(..4) != Some(b"\x7fELF") || bytes.get(5) != Some(&1) {
        return Err(invalid("expected a little-endian ELF"));
    }
    let elf64 = match bytes.get(4) {
        Some(1) => false,
        Some(2) => true,
        _ => return Err(invalid("invalid ELF class")),
    };
    let (table, stride, count) = if elf64 {
        (
            u64_at(bytes, 40)?,
            u16_at(bytes, 58)? as u64,
            u16_at(bytes, 60)? as u64,
        )
    } else {
        (
            u32_at(bytes, 32)? as u64,
            u16_at(bytes, 46)? as u64,
            u16_at(bytes, 48)? as u64,
        )
    };
    if count == 0 {
        return Ok(None);
    }
    if stride < if elf64 { 64 } else { 40 } {
        return Err(invalid("ELF section stride is too small"));
    }
    slice(
        bytes,
        table,
        stride
            .checked_mul(count)
            .ok_or_else(|| invalid("ELF section overflow"))?,
    )?;
    for i in 0..count {
        let section = table + i * stride;
        let ty = u32_at(bytes, section + 4)?;
        if ty != 2 && ty != 11 {
            continue;
        }
        let (offset, size, link, entry_size) = if elf64 {
            (
                u64_at(bytes, section + 24)?,
                u64_at(bytes, section + 32)?,
                u32_at(bytes, section + 40)? as u64,
                u64_at(bytes, section + 56)?,
            )
        } else {
            (
                u32_at(bytes, section + 16)? as u64,
                u32_at(bytes, section + 20)? as u64,
                u32_at(bytes, section + 24)? as u64,
                u32_at(bytes, section + 36)? as u64,
            )
        };
        if link >= count || entry_size < if elf64 { 24 } else { 16 } || size % entry_size != 0 {
            return Err(invalid("invalid ELF symbol table"));
        }
        let strings = table + link * stride;
        let (string_offset, string_size) = if elf64 {
            (u64_at(bytes, strings + 24)?, u64_at(bytes, strings + 32)?)
        } else {
            (
                u32_at(bytes, strings + 16)? as u64,
                u32_at(bytes, strings + 20)? as u64,
            )
        };
        let names = slice(bytes, string_offset, string_size)?;
        let symbols = slice(bytes, offset, size)?;
        for symbol in symbols.chunks_exact(entry_size as usize) {
            let name_offset = u32_at(symbol, 0)? as usize;
            let tail = names
                .get(name_offset..)
                .ok_or_else(|| invalid("ELF string offset out of range"))?;
            let end = tail
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| invalid("unterminated ELF symbol"))?;
            if &tail[..end] != name.as_bytes() {
                continue;
            }
            let section_index = u16_at(symbol, if elf64 { 6 } else { 14 })?;
            if section_index == 0 {
                continue;
            }
            return Ok(Some(if elf64 {
                u64_at(symbol, 8)?
            } else {
                u32_at(symbol, 4)? as u64
            }));
        }
    }
    Ok(None)
}

pub struct MonitorConfig {
    pub library64: PathBuf,
    pub library32: PathBuf,
    pub entry_args: EntryArgs,
    pub zygote64_pid: Arc<AtomicU32>,
    pub zygote32_pid: Arc<AtomicU32>,
    pub expect_64bit: bool,
    pub expect_32bit: bool,
}

#[derive(Debug)]
pub struct InjectionResult {
    pub pid: u32,
    pub abi_bits: u32,
    pub result: Result<(), String>,
}

pub fn set_native_bridge_prop(value: &str) -> io::Result<()> {
    let output = Command::new("/system/bin/getprop")
        .arg(NATIVE_BRIDGE_PROP)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("cannot read NativeBridge configuration"));
    }
    let current = String::from_utf8_lossy(&output.stdout);
    if value == "0" && current.trim() != NATIVE_BRIDGE_LIB {
        return Ok(());
    }
    if value == NATIVE_BRIDGE_LIB && !compatible_bridge(current.trim()) {
        return Err(io::Error::other(
            "NativeBridge is already used by another runtime",
        ));
    }
    for bin in [
        "/data/adb/ksu/bin/resetprop",
        "/data/adb/ap/bin/resetprop",
        "/data/adb/magisk/resetprop",
        "resetprop",
    ] {
        match Command::new(bin).args([NATIVE_BRIDGE_PROP, value]).status() {
            Ok(st) if st.success() => return Ok(()),
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        }
    }
    if Command::new("/data/adb/apd")
        .args(["resetprop", NATIVE_BRIDGE_PROP, value])
        .status()
        .is_ok_and(|status| status.success())
    {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "resetprop binary not found",
    ))
}

fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Manages the Android NativeBridge bootstrap property lifecycle for `zygote64` and `zygote`.
/// Sets `ro.dalvik.vm.native.bridge=libflygisk.so` while waiting for zygote check-in, then
/// immediately restores it to `"0"` once zygote processes have connected so apps observe stock
/// system properties. Re-arms automatically if a zygote restarts.
pub fn monitor_init(
    config: MonitorConfig,
    stop: Arc<AtomicBool>,
    on_result: impl Fn(InjectionResult) + Send + 'static,
) -> io::Result<()> {
    let mut waiting_since = Instant::now();
    let mut restart_window = Instant::now();
    let mut restarts = 0u8;
    set_native_bridge_prop(NATIVE_BRIDGE_LIB)?;
    let mut armed = true;
    let mut last_z64: u32 = 0;
    let mut last_z32: u32 = 0;

    while !stop.load(Ordering::Relaxed) {
        let z64 = config.zygote64_pid.load(Ordering::Relaxed);
        let z32 = config.zygote32_pid.load(Ordering::Relaxed);

        if z64 != 0 && z64 != last_z64 {
            last_z64 = z64;
            on_result(InjectionResult {
                pid: z64,
                abi_bits: 64,
                result: Ok(()),
            });
        }
        if z32 != 0 && z32 != last_z32 {
            last_z32 = z32;
            on_result(InjectionResult {
                pid: z32,
                abi_bits: 32,
                result: Ok(()),
            });
        }

        // Detect zygote restart and re-arm native bridge prop.
        if last_z64 != 0 && !pid_alive(last_z64) {
            if let Err(error) =
                check_restart_budget(&mut restart_window, &mut restarts, Instant::now())
            {
                let _ = set_native_bridge_prop("0");
                return Err(error);
            }
            waiting_since = Instant::now();
            last_z64 = 0;
            config.zygote64_pid.store(0, Ordering::Relaxed);
            armed = set_native_bridge_prop(NATIVE_BRIDGE_LIB).is_ok();
        }
        if last_z32 != 0 && !pid_alive(last_z32) {
            if let Err(error) =
                check_restart_budget(&mut restart_window, &mut restarts, Instant::now())
            {
                let _ = set_native_bridge_prop("0");
                return Err(error);
            }
            waiting_since = Instant::now();
            last_z32 = 0;
            config.zygote32_pid.store(0, Ordering::Relaxed);
            armed = set_native_bridge_prop(NATIVE_BRIDGE_LIB).is_ok();
        }

        // Once expected zygote(s) have checked in, restore ro.dalvik.vm.native.bridge to "0".
        if armed {
            let both_ready =
                (!config.expect_64bit || last_z64 != 0) && (!config.expect_32bit || last_z32 != 0);
            if both_ready && set_native_bridge_prop("0").is_ok() {
                armed = false;
            }
        }

        if ((config.expect_64bit && last_z64 == 0) || (config.expect_32bit && last_z32 == 0))
            && waiting_since.elapsed() > Duration::from_secs(90)
        {
            let _ = set_native_bridge_prop("0");
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Zygote did not connect within 90 seconds",
            ));
        }

        std::thread::sleep(Duration::from_millis(250));
    }

    // Restore only the property value owned by Flygisk.
    let _ = set_native_bridge_prop("0");
    let _ = fs::metadata(&config.library64);
    Ok(())
}

fn compatible_bridge(value: &str) -> bool {
    matches!(value, "" | "0" | NATIVE_BRIDGE_LIB)
}

pub fn expected_zygotes(value: &str) -> Option<(bool, bool)> {
    match value.trim() {
        "zygote64" => Some((true, false)),
        "zygote32" => Some((false, true)),
        "zygote64_32" | "zygote32_64" => Some((true, true)),
        _ => None,
    }
}

fn check_restart_budget(window: &mut Instant, attempts: &mut u8, now: Instant) -> io::Result<()> {
    if now.duration_since(*window) >= Duration::from_secs(60) {
        *window = now;
        *attempts = 0;
    }
    *attempts = attempts.saturating_add(1);
    if *attempts > 3 {
        Err(io::Error::other("Zygote restart limit reached"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn another_native_bridge_is_preserved_and_restart_budget_is_bounded() {
        assert_eq!(expected_zygotes("zygote64"), Some((true, false)));
        assert_eq!(expected_zygotes("zygote32"), Some((false, true)));
        assert_eq!(expected_zygotes("zygote64_32\n"), Some((true, true)));
        assert_eq!(expected_zygotes("unknown"), None);
        assert!(compatible_bridge("0"));
        assert!(compatible_bridge(NATIVE_BRIDGE_LIB));
        assert!(!compatible_bridge("libhoudini.so"));
        let mut window = Instant::now();
        let start = window;
        let mut attempts = 0;
        for _ in 0..3 {
            check_restart_budget(&mut window, &mut attempts, start).unwrap();
        }
        assert!(
            check_restart_budget(&mut window, &mut attempts, start + Duration::from_secs(59))
                .is_err()
        );
        check_restart_budget(&mut window, &mut attempts, start + Duration::from_secs(60)).unwrap();
        assert_eq!(attempts, 1);
    }

    #[test]
    fn only_exact_zygote_argument_and_executable_match() {
        assert_eq!(
            zygote_abi(
                Path::new("/system/bin/app_process64"),
                b"app_process\0--zygote\0"
            ),
            Some(Abi::Arm64)
        );
        assert_eq!(
            zygote_abi(
                Path::new("/system/bin/app_process32"),
                b"app_process\0--zygote\0"
            ),
            Some(Abi::Arm32)
        );
        assert_eq!(
            zygote_abi(
                Path::new("/system/bin/app_process64"),
                b"app_process\0TEESimulator\0"
            ),
            None
        );
        assert_eq!(
            zygote_abi(
                Path::new("/system/bin/app_process64"),
                b"app_process\0--zygote-other\0"
            ),
            None
        );
        assert_eq!(
            zygote_abi(Path::new("/other/tool"), b"tool\0--zygote\0"),
            None
        );
    }

    #[test]
    fn parses_both_auxv_widths() {
        for abi in [Abi::Arm32, Abi::Arm64] {
            let mut data = Vec::new();
            for value in [9u64, 0x1235, 0, 0] {
                data.extend_from_slice(&value.to_le_bytes()[..abi.word_size()]);
            }
            assert_eq!(auxv_entry(&data, abi).unwrap(), 0x1235);
            data.pop();
            assert!(auxv_entry(&data, abi).is_err());
        }
    }

    #[test]
    fn resolves_elf32_and_elf64_defined_symbols() {
        for is64 in [false, true] {
            let mut bytes = vec![0u8; 512];
            bytes[..4].copy_from_slice(b"\x7fELF");
            bytes[4] = if is64 { 2 } else { 1 };
            bytes[5] = 1;
            let put16 = |b: &mut [u8], o, v: u16| b[o..o + 2].copy_from_slice(&v.to_le_bytes());
            let put32 = |b: &mut [u8], o, v: u32| b[o..o + 4].copy_from_slice(&v.to_le_bytes());
            let put64 = |b: &mut [u8], o, v: u64| b[o..o + 8].copy_from_slice(&v.to_le_bytes());
            let stride = if is64 { 64 } else { 40 };
            let sym = 64 + stride;
            let strings = 64 + 2 * stride;
            if is64 {
                put64(&mut bytes, 40, 64);
                put16(&mut bytes, 58, stride as u16);
                put16(&mut bytes, 60, 3);
                put64(&mut bytes, sym + 24, 320);
                put64(&mut bytes, sym + 32, 24);
                put32(&mut bytes, sym + 40, 2);
                put64(&mut bytes, sym + 56, 24);
                put64(&mut bytes, strings + 24, 400);
                put64(&mut bytes, strings + 32, 8);
                put64(&mut bytes, 328, 0x4321);
                put16(&mut bytes, 326, 1);
            } else {
                put32(&mut bytes, 32, 64);
                put16(&mut bytes, 46, stride as u16);
                put16(&mut bytes, 48, 3);
                put32(&mut bytes, sym + 16, 320);
                put32(&mut bytes, sym + 20, 16);
                put32(&mut bytes, sym + 24, 2);
                put32(&mut bytes, sym + 36, 16);
                put32(&mut bytes, strings + 16, 400);
                put32(&mut bytes, strings + 20, 8);
                put32(&mut bytes, 324, 0x4321);
                put16(&mut bytes, 334, 1);
            }
            put32(&mut bytes, sym + 4, 11);
            put32(&mut bytes, 320, 1);
            bytes[400..408].copy_from_slice(b"\0symbol\0");
            assert_eq!(elf_symbol_value(&bytes, "symbol").unwrap(), Some(0x4321));
            assert_eq!(elf_symbol_value(&bytes, "missing").unwrap(), None);
            assert!(elf_symbol_value(&bytes[..100], "symbol").is_err());
        }
    }
}
