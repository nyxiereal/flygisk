pub mod config;
pub mod ipc;
pub mod zygisk;

pub const ENTRY_MAGIC: u32 = 0x464C_5947; // "FLYG"

/// Arguments passed by flygisk-ptracer into `flygisk_entry` inside zygote.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EntryArgs {
    pub magic: u32,
    pub abi_bits: u32,
    pub debug_log: u32,
    pub flags: u32,
    /// Null-terminated Unix domain socket path for zygote <-> flygiskd IPC.
    /// Leading '\0' denotes an abstract socket; otherwise filesystem path.
    pub sock_len: u32,
    pub sock_addr: [u8; 108],
}

impl EntryArgs {
    pub fn new(abi_bits: u32, sock_bytes: &[u8], debug_log: bool) -> Self {
        let mut sock_addr = [0u8; 108];
        let copy_len = sock_bytes.len().min(sock_addr.len() - 1);
        sock_addr[..copy_len].copy_from_slice(&sock_bytes[..copy_len]);
        Self {
            magic: ENTRY_MAGIC,
            abi_bits,
            debug_log: if debug_log { 1 } else { 0 },
            flags: 0,
            sock_len: copy_len as u32,
            sock_addr,
        }
    }

    pub fn sock_bytes(&self) -> &[u8] {
        let len = (self.sock_len as usize).min(self.sock_addr.len());
        &self.sock_addr[..len]
    }
}
