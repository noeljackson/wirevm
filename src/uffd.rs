//! External UFFD SCM_RIGHTS handover matching Codewire's uffd_bridge.rs.
use crate::sys;
use std::io;

const USERFAULTFD_IOC_NEW: u64 = 0xc004_aa00;

pub fn perform_external_handover(uffd_sock: &str, ram_base: u64, ram_size: u64) -> io::Result<()> {
    let sock = sys::unix_connect(uffd_sock, false)?;
    let mut rbuf = [0u8; 512];
    let (n, dev_fd_opt) = sys::recv_msg_with_optional_fd(sock, &mut rbuf)?;
    if n == 0 || !std::str::from_utf8(&rbuf[..n]).unwrap_or("").contains("create_uffd") {
        sys::close_fd(sock);
        if let Some(f) = dev_fd_opt {
            sys::close_fd(f);
        }
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unexpected uffd handshake"));
    }

    let uffd_fd = if let Some(dev_fd) = dev_fd_opt {
        let r = sys::ioctl(dev_fd, USERFAULTFD_IOC_NEW, sys::O_CLOEXEC | sys::O_NONBLOCK);
        sys::close_fd(dev_fd);
        r? as i32
    } else {
        let dev_fd = sys::open_path("/dev/userfaultfd", sys::O_RDWR | sys::O_CLOEXEC, 0)?;
        let r = sys::ioctl(dev_fd, USERFAULTFD_IOC_NEW, sys::O_CLOEXEC | sys::O_NONBLOCK);
        sys::close_fd(dev_fd);
        r? as i32
    };

    let msg = format!(
        "{{\"regions\":[{{\"host_addr\":{},\"len\":{},\"snapshot_offset\":0}}]}}\n",
        ram_base, ram_size
    );
    let send_res = sys::send_msg_with_fd(sock, msg.as_bytes(), uffd_fd);
    sys::close_fd(uffd_fd);
    send_res?;

    let (rn, _) = sys::recv_msg_with_optional_fd(sock, &mut rbuf)?;
    sys::close_fd(sock);
    if rn == 0 || !std::str::from_utf8(&rbuf[..rn]).unwrap_or("").contains("ready") {
        return Err(io::Error::new(io::ErrorKind::Other, "uffd bridge not ready"));
    }
    Ok(())
}
