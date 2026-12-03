//! Process mapping inspection, ELF relocation decoding, and PLT/GOT hooking.

pub mod elf;
pub mod hook;
pub mod maps;
pub mod packed;

fn invalid(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, message)
}
