pub mod config;
pub mod ipc;
pub mod zygisk;

pub const ENTRY_MAGIC: u32 = 0x464C_5947; // "FLYG"
pub const ENTRY_ARGS_SIZE: usize = 136;

/// Arguments passed by flygisk-ptracer into `flygisk_entry` inside zygote.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EntryArgs {
    pub magic: u32,
    pub abi_bits: u32,
    pub debug_log: u32,
    pub flags: u32,
    pub self_handle: u64,
    /// Null-terminated Unix domain socket path for zygote <-> flygiskd IPC.
    /// Leading '\0' denotes an abstract socket; otherwise filesystem path.
    pub sock_len: u32,
    pub sock_addr: [u8; 108],
}

impl EntryArgs {
    pub fn encode(&self) -> [u8; ENTRY_ARGS_SIZE] {
        let mut bytes = [0; ENTRY_ARGS_SIZE];
        for (index, word) in [self.magic, self.abi_bits, self.debug_log, self.flags]
            .into_iter()
            .enumerate()
        {
            bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        bytes[16..24].copy_from_slice(&self.self_handle.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.sock_len.to_le_bytes());
        bytes[28..].copy_from_slice(&self.sock_addr);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> std::io::Result<Self> {
        if bytes.len() != ENTRY_ARGS_SIZE {
            return Err(std::io::Error::other("invalid entry arguments length"));
        }
        let word = |offset| u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        let args = Self {
            magic: word(0),
            abi_bits: word(4),
            debug_log: word(8),
            flags: word(12),
            self_handle: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            sock_len: word(24),
            sock_addr: bytes[28..].try_into().unwrap(),
        };
        if args.magic != ENTRY_MAGIC
            || !matches!(args.abi_bits, 32 | 64)
            || args.sock_len == 0
            || args.sock_len as usize >= args.sock_addr.len()
        {
            return Err(std::io::Error::other("invalid entry arguments"));
        }
        Ok(args)
    }

    pub fn new(abi_bits: u32, sock_bytes: &[u8], debug_log: bool) -> Self {
        let mut sock_addr = [0u8; 108];
        let copy_len = sock_bytes.len().min(sock_addr.len() - 1);
        sock_addr[..copy_len].copy_from_slice(&sock_bytes[..copy_len]);
        Self {
            magic: ENTRY_MAGIC,
            abi_bits,
            debug_log: if debug_log { 1 } else { 0 },
            flags: 0,
            self_handle: 0,
            sock_len: copy_len as u32,
            sock_addr,
        }
    }

    pub fn sock_bytes(&self) -> &[u8] {
        let len = (self.sock_len as usize).min(self.sock_addr.len());
        &self.sock_addr[..len]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_arguments_have_the_same_wire_layout_on_both_abis() {
        assert_eq!(core::mem::size_of::<EntryArgs>(), ENTRY_ARGS_SIZE);
        for bits in [32, 64] {
            let mut args = EntryArgs::new(bits, b"\0abcdef", true);
            args.self_handle = 0x1234_5678;
            let bytes = args.encode();
            let decoded = EntryArgs::decode(&bytes).unwrap();
            assert_eq!(decoded.abi_bits, bits);
            assert_eq!(decoded.self_handle, 0x1234_5678);
            assert_eq!(decoded.sock_bytes(), args.sock_bytes());
            assert_eq!(decoded.debug_log, 1);
            assert!(EntryArgs::decode(&bytes[..ENTRY_ARGS_SIZE - 1]).is_err());
            let mut bad = bytes;
            bad[24..28].copy_from_slice(&108u32.to_le_bytes());
            assert!(EntryArgs::decode(&bad).is_err());
        }
    }
}
