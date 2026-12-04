use libc::{
    c_int, c_void, cmsghdr, iovec, msghdr, recvmsg, sendmsg, sockaddr_un, socket, connect,
    AF_UNIX, CMSG_DATA, CMSG_FIRSTHDR, CMSG_LEN, CMSG_NXTHDR, CMSG_SPACE, MSG_CMSG_CLOEXEC,
    MSG_NOSIGNAL, SCM_RIGHTS, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_STREAM, SOL_SOCKET,
};
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

pub const OP_HELLO_ZYGOTE: u8 = 1;
pub const OP_GET_PROCESS_PLAN: u8 = 2;
pub const OP_CONNECT_COMPANION: u8 = 3;
pub const OP_GET_MODULE_DIR: u8 = 4;
pub const OP_REPORT_EVENT: u8 = 5;
pub const OP_CTL_COMMAND: u8 = 6;

pub const STATUS_OK: u8 = 0;
pub const STATUS_ERR: u8 = 1;

pub const POLICY_SKIP_INJECTION: u32 = 1 << 0;
pub const POLICY_UMOUNT: u32 = 1 << 1;
pub const POLICY_SELF_UNLOAD: u32 = 1 << 2;
pub const POLICY_RESTORE_PLT: u32 = 1 << 3;
pub const POLICY_RESTORE_JNI: u32 = 1 << 4;
pub const POLICY_DEBUG_LOG: u32 = 1 << 5;

pub const EVENT_APP_DONE: u8 = 1;
pub const EVENT_SERVER_DONE: u8 = 2;
pub const EVENT_ZYGOTE_HOOKED: u8 = 3;

pub const MAX_FDS_PER_MSG: usize = 32;
pub const BOOT_ABSTRACT_SOCK: &[u8] = b"\0flygisk-boot";

pub fn make_sockaddr_un(addr_bytes: &[u8]) -> io::Result<(sockaddr_un, libc::socklen_t)> {
    let mut sun: sockaddr_un = unsafe { core::mem::zeroed() };
    sun.sun_family = AF_UNIX as libc::sa_family_t;
    let max = sun.sun_path.len();
    if addr_bytes.is_empty() || addr_bytes.len() >= max {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid unix socket address length"));
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            addr_bytes.as_ptr(),
            sun.sun_path.as_mut_ptr() as *mut u8,
            addr_bytes.len(),
        );
    }
    let len = core::mem::offset_of!(sockaddr_un, sun_path) + addr_bytes.len();
    Ok((sun, len as libc::socklen_t))
}

pub fn connect_unix(addr_bytes: &[u8]) -> io::Result<RawFd> {
    let fd = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let (sun, len) = match make_sockaddr_un(addr_bytes) {
        Ok(v) => v,
        Err(e) => {
            unsafe { libc::close(fd) };
            return Err(e);
        }
    };
    let rc = unsafe { connect(fd, &sun as *const sockaddr_un as *const libc::sockaddr, len) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(fd)
}

pub fn bind_unix_listener(addr_bytes: &[u8], nonblocking: bool) -> io::Result<OwnedFd> {
    let flags = SOCK_STREAM | SOCK_CLOEXEC | if nonblocking { SOCK_NONBLOCK } else { 0 };
    let fd = unsafe { socket(AF_UNIX, flags, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let (sun, len) = make_sockaddr_un(addr_bytes)?;
    if unsafe { libc::bind(fd, &sun as *const sockaddr_un as *const libc::sockaddr, len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::listen(fd, 64) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

pub fn accept_unix(listener_fd: RawFd) -> io::Result<OwnedFd> {
    let fd = unsafe {
        libc::accept4(
            listener_fd,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            SOCK_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

pub fn peer_cred(fd: RawFd) -> io::Result<(u32, i32)> {
    let mut cred: libc::ucred = unsafe { core::mem::zeroed() };
    let mut len = core::mem::size_of_val(&cred) as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            fd,
            SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != core::mem::size_of_val(&cred) {
        return Err(io::Error::other("invalid peer credentials"));
    }
    Ok((cred.uid, cred.pid))
}

/// Sends a length-prefixed frame (u32 LE length + payload) with optional SCM_RIGHTS fds.
pub fn send_frame(fd: RawFd, payload: &[u8], fds: &[RawFd]) -> io::Result<()> {
    if fds.len() > MAX_FDS_PER_MSG {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "too many fds in single frame"));
    }
    let header = (payload.len() as u32).to_le_bytes();
    send_chunk_with_fds(fd, &header, fds)?;
    let mut off = 0usize;
    while off < payload.len() {
        let n = unsafe {
            libc::send(
                fd,
                payload[off..].as_ptr() as *const c_void,
                payload.len() - off,
                MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "peer closed during send"));
        }
        off += n as usize;
    }
    Ok(())
}

#[repr(C, align(8))]
struct CmsgBuf([u8; 512]);

fn send_chunk_with_fds(fd: RawFd, data: &[u8], fds: &[RawFd]) -> io::Result<()> {
    let mut iov = iovec {
        iov_base: data.as_ptr() as *mut c_void,
        iov_len: data.len(),
    };
    let mut cmsg_buf = CmsgBuf([0u8; 512]);
    let mut msg: msghdr = unsafe { core::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        let fds_bytes = core::mem::size_of_val(fds);
        let space = unsafe { CMSG_SPACE(fds_bytes as u32) as usize };
        if space > cmsg_buf.0.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "cmsg buffer overflow"));
        }
        msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut c_void;
        msg.msg_controllen = space as _;
        unsafe {
            let cmsg = CMSG_FIRSTHDR(&msg);
            if cmsg.is_null() {
                return Err(io::Error::other("CMSG_FIRSTHDR null"));
            }
            (*cmsg).cmsg_level = SOL_SOCKET;
            (*cmsg).cmsg_type = SCM_RIGHTS;
            (*cmsg).cmsg_len = CMSG_LEN(fds_bytes as u32) as _;
            core::ptr::copy_nonoverlapping(
                fds.as_ptr() as *const u8,
                CMSG_DATA(cmsg),
                fds_bytes,
            );
        }
    }

    loop {
        let n = unsafe { sendmsg(fd, &msg, MSG_NOSIGNAL) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if (n as usize) < data.len() {
            // Send remaining bytes without repeating cmsg
            let mut off = n as usize;
            while off < data.len() {
                let m = unsafe {
                    libc::send(
                        fd,
                        data[off..].as_ptr() as *const c_void,
                        data.len() - off,
                        MSG_NOSIGNAL,
                    )
                };
                if m <= 0 {
                    return Err(io::Error::last_os_error());
                }
                off += m as usize;
            }
        }
        return Ok(());
    }
}

/// Receives a length-prefixed frame and any attached SCM_RIGHTS fds.
pub fn recv_frame(fd: RawFd, max_len: usize) -> io::Result<(Vec<u8>, Vec<RawFd>)> {
    let mut header = [0u8; 4];
    let mut fds = Vec::new();
    let mut off = 0usize;

    while off < 4 {
        let mut iov = iovec {
            iov_base: header[off..].as_mut_ptr() as *mut c_void,
            iov_len: 4 - off,
        };
        let mut cmsg_buf = CmsgBuf([0u8; 512]);
        let mut msg: msghdr = unsafe { core::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut c_void;
        msg.msg_controllen = cmsg_buf.0.len() as _;

        let n = unsafe { recvmsg(fd, &mut msg, MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            for rfd in &fds {
                unsafe { libc::close(*rfd) };
            }
            return Err(e);
        }
        if n == 0 {
            for rfd in &fds {
                unsafe { libc::close(*rfd) };
            }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof reading frame header"));
        }
        unsafe {
            let mut cmsg: *mut cmsghdr = CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == SOL_SOCKET && (*cmsg).cmsg_type == SCM_RIGHTS {
                    let hdr_len = CMSG_LEN(0) as usize;
                    let total_len = (*cmsg).cmsg_len as usize;
                    if total_len >= hdr_len {
                        let data_len = total_len - hdr_len;
                        let count = data_len / core::mem::size_of::<c_int>();
                        let ptr = CMSG_DATA(cmsg) as *const c_int;
                        for i in 0..count {
                            fds.push(core::ptr::read_unaligned(ptr.add(i)));
                        }
                    }
                }
                cmsg = CMSG_NXTHDR(&msg, cmsg);
            }
        }
        off += n as usize;
    }

    let len = u32::from_le_bytes(header) as usize;
    if len > max_len {
        for rfd in &fds {
            unsafe { libc::close(*rfd) };
        }
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame exceeds max_len"));
    }

    let mut buf = vec![0u8; len];
    let mut read_off = 0usize;
    while read_off < len {
        let n = unsafe {
            libc::recv(
                fd,
                buf[read_off..].as_mut_ptr() as *mut c_void,
                len - read_off,
                0,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            for rfd in &fds {
                unsafe { libc::close(*rfd) };
            }
            return Err(e);
        }
        if n == 0 {
            for rfd in &fds {
                unsafe { libc::close(*rfd) };
            }
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof reading frame body"));
        }
        read_off += n as usize;
    }
    Ok((buf, fds))
}

pub struct WireWriter {
    buf: Vec<u8>,
}

impl WireWriter {
    pub fn new(op: u8) -> Self {
        let mut buf = Vec::with_capacity(64);
        buf.push(op);
        Self { buf }
    }

    pub fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn push_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn push_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn push_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn push_str16(&mut self, s: &str) {
        let bytes = s.as_bytes();
        let len = bytes.len().min(u16::MAX as usize);
        self.push_u16(len as u16);
        self.buf.extend_from_slice(&bytes[..len]);
    }

    pub fn push_str32(&mut self, s: &str) {
        let bytes = s.as_bytes();
        self.push_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn read_u8(&mut self) -> io::Result<u8> {
        if self.pos >= self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "u8"));
        }
        let v = self.buf[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn read_u16(&mut self) -> io::Result<u16> {
        if self.pos + 2 > self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "u16"));
        }
        let v = u16::from_le_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Ok(v)
    }

    pub fn read_u32(&mut self) -> io::Result<u32> {
        if self.pos + 4 > self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "u32"));
        }
        let v = u32::from_le_bytes([
            self.buf[self.pos],
            self.buf[self.pos + 1],
            self.buf[self.pos + 2],
            self.buf[self.pos + 3],
        ]);
        self.pos += 4;
        Ok(v)
    }

    pub fn read_i32(&mut self) -> io::Result<i32> {
        Ok(self.read_u32()? as i32)
    }

    pub fn read_str16(&mut self) -> io::Result<String> {
        let len = self.read_u16()? as usize;
        if self.pos + len > self.buf.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "str16"));
        }
        let s = String::from_utf8_lossy(&self.buf[self.pos..self.pos + len]).into_owned();
        self.pos += len;
        Ok(s)
    }

    pub fn read_str32(&mut self) -> io::Result<String> {
        let len = self.read_u32()? as usize;
        let bytes = self.buf[self.pos..]
            .get(..len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "str32"))?;
        let s = String::from_utf8_lossy(bytes).into_owned();
        self.pos += len;
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_wire_string_returns_an_error_on_every_pointer_width() {
        let bytes = u32::MAX.to_le_bytes();
        assert_eq!(
            WireReader::new(&bytes).read_str32().unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }


    #[test]
    fn frame_and_fd_roundtrip_over_socketpair() {
        let mut sv = [0 as c_int; 2];
        let rc = unsafe { libc::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv.as_mut_ptr()) };
        assert_eq!(rc, 0);

        let mut pipe_fds = [0 as c_int; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);

        let mut w = WireWriter::new(OP_GET_PROCESS_PLAN);
        w.push_u32(0xDEAD_BEEF);
        w.push_str16("com.example.app");
        send_frame(sv[0], &w.into_bytes(), &[pipe_fds[0]]).unwrap();

        let (body, fds) = recv_frame(sv[1], 4096).unwrap();
        assert_eq!(fds.len(), 1);
        let mut r = WireReader::new(&body);
        assert_eq!(r.read_u8().unwrap(), OP_GET_PROCESS_PLAN);
        assert_eq!(r.read_u32().unwrap(), 0xDEAD_BEEF);
        assert_eq!(r.read_str16().unwrap(), "com.example.app");

        unsafe {
            libc::close(fds[0]);
            libc::close(pipe_fds[0]);
            libc::close(pipe_fds[1]);
            libc::close(sv[0]);
            libc::close(sv[1]);
        }
    }

    #[test]
    fn abstract_unix_socket_roundtrip_and_peer_cred() {
        use std::os::fd::AsRawFd;
        let name = format!("\0flygisk-test-{}", std::process::id());
        let listener = bind_unix_listener(name.as_bytes(), false).unwrap();
        let client_fd = connect_unix(name.as_bytes()).unwrap();
        let server = accept_unix(listener.as_raw_fd()).unwrap();
        let (uid, pid) = peer_cred(server.as_raw_fd()).unwrap();
        assert_eq!(uid, unsafe { libc::geteuid() });
        assert_eq!(pid, std::process::id() as i32);
        unsafe { libc::close(client_fd) };
    }
}
