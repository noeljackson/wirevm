//! Minimal, auditable raw Linux syscall & POSIX interface (zero external crates).
#![allow(dead_code)]

use std::ffi::CString;
use std::io;
use std::os::fd::RawFd;
use std::ptr;

#[cfg(target_arch = "x86_64")]
pub mod nr {
    pub const READ: usize = 0;
    pub const WRITE: usize = 1;
    pub const OPEN: usize = 2;
    pub const CLOSE: usize = 3;
    pub const STAT: usize = 4;
    pub const FSTAT: usize = 5;
    pub const LSTAT: usize = 6;
    pub const POLL: usize = 7;
    pub const LSEEK: usize = 8;
    pub const MMAP: usize = 9;
    pub const MPROTECT: usize = 10;
    pub const MUNMAP: usize = 11;
    pub const BRK: usize = 12;
    pub const RT_SIGACTION: usize = 13;
    pub const RT_SIGPROCMASK: usize = 14;
    pub const RT_SIGRETURN: usize = 15;
    pub const IOCTL: usize = 16;
    pub const PREAD64: usize = 17;
    pub const PWRITE64: usize = 18;
    pub const READV: usize = 19;
    pub const WRITEV: usize = 20;
    pub const SCHED_YIELD: usize = 24;
    pub const MREMAP: usize = 25;
    pub const MINCORE: usize = 27;
    pub const MADVISE: usize = 28;
    pub const NANOSLEEP: usize = 35;
    pub const GETPID: usize = 39;
    pub const SOCKET: usize = 41;
    pub const CONNECT: usize = 42;
    pub const SENDTO: usize = 44;
    pub const RECVFROM: usize = 45;
    pub const SENDMSG: usize = 46;
    pub const RECVMSG: usize = 47;
    pub const SHUTDOWN: usize = 48;
    pub const BIND: usize = 49;
    pub const LISTEN: usize = 50;
    pub const GETSOCKNAME: usize = 51;
    pub const SETSOCKOPT: usize = 54;
    pub const GETSOCKOPT: usize = 55;
    pub const CLONE: usize = 56;
    pub const FORK: usize = 57;
    pub const EXIT: usize = 60;
    pub const FCNTL: usize = 72;
    pub const FDATASYNC: usize = 75;
    pub const FTRUNCATE: usize = 77;
    pub const UNLINK: usize = 87;
    pub const SIGALTSTACK: usize = 131;
    pub const STATFS: usize = 137;
    pub const FSTATFS: usize = 138;
    pub const PRCTL: usize = 157;
    pub const ARCH_PRCTL: usize = 158;
    pub const GETTID: usize = 186;
    pub const FUTEX: usize = 202;
    pub const GETDENTS64: usize = 217;
    pub const RESTART_SYSCALL: usize = 219;
    pub const CLOCK_GETTIME: usize = 228;
    pub const CLOCK_NANOSLEEP: usize = 230;
    pub const EXIT_GROUP: usize = 231;
    pub const TGKILL: usize = 234;
    pub const OPENAT: usize = 257;
    pub const NEWFSTATAT: usize = 262;
    pub const UNLINKAT: usize = 263;
    pub const SET_ROBUST_LIST: usize = 273;
    pub const FALLOCATE: usize = 285;
    pub const ACCEPT4: usize = 288;
    pub const EVENTFD2: usize = 290;
    pub const PREADV: usize = 295;
    pub const PWRITEV: usize = 296;
    pub const SECCOMP: usize = 317;
    pub const GETRANDOM: usize = 318;
    pub const MEMFD_CREATE: usize = 319;
    pub const STATX: usize = 332;
    pub const RSEQ: usize = 334;
    pub const IO_URING_SETUP: usize = 425;
    pub const IO_URING_ENTER: usize = 426;
    pub const IO_URING_REGISTER: usize = 427;
    pub const CLONE3: usize = 435;
    pub const LANDLOCK_CREATE_RULESET: usize = 444;
    pub const LANDLOCK_ADD_RULE: usize = 445;
    pub const LANDLOCK_RESTRICT_SELF: usize = 446;
}

#[cfg(target_arch = "aarch64")]
pub mod nr {
    pub const IOCTL: usize = 29;
    pub const FALLOCATE: usize = 47;
    pub const OPENAT: usize = 56;
    pub const CLOSE: usize = 57;
    pub const LSEEK: usize = 62;
    pub const READ: usize = 63;
    pub const WRITE: usize = 64;
    pub const READV: usize = 65;
    pub const WRITEV: usize = 66;
    pub const PREAD64: usize = 67;
    pub const PWRITE64: usize = 68;
    pub const PREADV: usize = 69;
    pub const PWRITEV: usize = 70;
    pub const PPOLL: usize = 73;
    pub const FSTATAT64: usize = 79;
    pub const FDATASYNC: usize = 83;
    pub const FTRUNCATE: usize = 46;
    pub const UNLINKAT: usize = 35;
    pub const STATFS: usize = 43;
    pub const FSTATFS: usize = 44;
    pub const EXIT: usize = 93;
    pub const EXIT_GROUP: usize = 94;
    pub const FUTEX: usize = 98;
    pub const SET_ROBUST_LIST: usize = 99;
    pub const NANOSLEEP: usize = 101;
    pub const CLOCK_GETTIME: usize = 113;
    pub const CLOCK_NANOSLEEP: usize = 115;
    pub const SCHED_YIELD: usize = 124;
    pub const RESTART_SYSCALL: usize = 128;
    pub const TGKILL: usize = 131;
    pub const SIGALTSTACK: usize = 132;
    pub const RT_SIGACTION: usize = 134;
    pub const RT_SIGPROCMASK: usize = 135;
    pub const RT_SIGRETURN: usize = 139;
    pub const PRCTL: usize = 167;
    pub const GETPID: usize = 172;
    pub const GETTID: usize = 178;
    pub const SOCKET: usize = 198;
    pub const BIND: usize = 200;
    pub const LISTEN: usize = 201;
    pub const CONNECT: usize = 203;
    pub const GETSOCKNAME: usize = 204;
    pub const SENDTO: usize = 206;
    pub const RECVFROM: usize = 207;
    pub const SETSOCKOPT: usize = 208;
    pub const GETSOCKOPT: usize = 209;
    pub const SHUTDOWN: usize = 210;
    pub const SENDMSG: usize = 211;
    pub const RECVMSG: usize = 212;
    pub const BRK: usize = 214;
    pub const MUNMAP: usize = 215;
    pub const MREMAP: usize = 216;
    pub const CLONE: usize = 220;
    pub const MMAP: usize = 222;
    pub const MPROTECT: usize = 226;
    pub const MINCORE: usize = 232;
    pub const MADVISE: usize = 233;
    pub const ACCEPT4: usize = 242;
    pub const EVENTFD2: usize = 19;
    pub const FCNTL: usize = 25;
    pub const GETDENTS64: usize = 61;
    pub const SECCOMP: usize = 277;
    pub const GETRANDOM: usize = 278;
    pub const MEMFD_CREATE: usize = 279;
    pub const STATX: usize = 291;
    pub const RSEQ: usize = 293;
    pub const IO_URING_SETUP: usize = 425;
    pub const IO_URING_ENTER: usize = 426;
    pub const IO_URING_REGISTER: usize = 427;
    pub const CLONE3: usize = 435;
    pub const LANDLOCK_CREATE_RULESET: usize = 444;
    pub const LANDLOCK_ADD_RULE: usize = 445;
    pub const LANDLOCK_RESTRICT_SELF: usize = 446;
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall6(n: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize, a6: usize) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") n => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub unsafe fn syscall6(n: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize, a6: usize) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "svc #0",
            in("x8") n,
            inlateout("x0") a1 => ret,
            in("x1") a2,
            in("x2") a3,
            in("x3") a4,
            in("x4") a5,
            in("x5") a6,
            options(nostack)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall1(n: usize, a1: usize) -> isize {
    unsafe { syscall6(n, a1, 0, 0, 0, 0, 0) }
}
#[inline(always)]
pub unsafe fn syscall2(n: usize, a1: usize, a2: usize) -> isize {
    unsafe { syscall6(n, a1, a2, 0, 0, 0, 0) }
}
#[inline(always)]
pub unsafe fn syscall3(n: usize, a1: usize, a2: usize, a3: usize) -> isize {
    unsafe { syscall6(n, a1, a2, a3, 0, 0, 0) }
}
#[inline(always)]
pub unsafe fn syscall4(n: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    unsafe { syscall6(n, a1, a2, a3, a4, 0, 0) }
}
#[inline(always)]
pub unsafe fn syscall5(n: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    unsafe { syscall6(n, a1, a2, a3, a4, a5, 0) }
}

#[inline]
pub fn cvt(r: isize) -> io::Result<usize> {
    if r < 0 && r >= -4095 {
        Err(io::Error::from_raw_os_error((-r) as i32))
    } else {
        Ok(r as usize)
    }
}

// Common Linux constants
pub const PROT_READ: usize = 1;
pub const PROT_WRITE: usize = 2;
pub const MAP_SHARED: usize = 0x01;
pub const MAP_PRIVATE: usize = 0x02;
pub const MAP_FIXED: usize = 0x10;
pub const MAP_ANONYMOUS: usize = 0x20;
pub const MADV_WILLNEED: usize = 3;
pub const MADV_DONTNEED: usize = 4;
pub const MADV_HUGEPAGE: usize = 14;
pub const MADV_DONTDUMP: usize = 16;

pub const O_RDONLY: usize = 0;
pub const O_WRONLY: usize = 1;
pub const O_RDWR: usize = 2;
pub const O_CREAT: usize = 0o100;
pub const O_TRUNC: usize = 0o1000;
pub const O_NONBLOCK: usize = 0o4000;
pub const O_DIRECT: usize = 0o40000;
pub const O_CLOEXEC: usize = 0o2000000;
pub const O_PATH: usize = 0o10000000;
pub const AT_FDCWD: usize = (-100isize) as usize;

pub const EFD_NONBLOCK: usize = 0o4000;
pub const EFD_CLOEXEC: usize = 0o2000000;
pub const MFD_CLOEXEC: usize = 1;

pub const AF_UNIX: usize = 1;
pub const AF_INET: usize = 2;
pub const SOCK_STREAM: usize = 1;
pub const SOCK_NONBLOCK: usize = 0o4000;
pub const SOCK_CLOEXEC: usize = 0o2000000;
pub const SOL_SOCKET: usize = 1;
pub const SO_REUSEADDR: usize = 2;
pub const IPPROTO_TCP: usize = 6;
pub const TCP_NODELAY: usize = 1;
pub const SCM_RIGHTS: i32 = 1;

pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;

pub const SIGUSR1: usize = 10;
pub const SIGTERM: usize = 15;
pub const SIGINT: usize = 2;
pub const SA_RESTORER: usize = 0x0400_0000;

pub const PR_SET_SECCOMP: usize = 22;
pub const PR_SET_NO_NEW_PRIVS: usize = 38;
pub const PR_SET_SPECULATION_CTRL: usize = 53;

pub const FALLOC_FL_KEEP_SIZE: usize = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: usize = 0x02;

pub const FUTEX_WAIT_PRIVATE: usize = 128;
pub const FUTEX_WAKE_PRIVATE: usize = 129;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IoVec {
    pub base: *mut u8,
    pub len: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrUn {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MsgHdr {
    pub msg_name: *mut u8,
    pub msg_namelen: u32,
    pub _pad0: u32,
    pub msg_iov: *mut IoVec,
    pub msg_iovlen: usize,
    pub msg_control: *mut u8,
    pub msg_controllen: usize,
    pub msg_flags: i32,
    pub _pad1: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CMsgHdr {
    pub cmsg_len: usize,
    pub cmsg_level: i32,
    pub cmsg_type: i32,
}

pub fn open_path(path: &str, flags: usize, mode: usize) -> io::Result<RawFd> {
    let cs = CString::new(path).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
    let r = unsafe { syscall4(nr::OPENAT, AT_FDCWD, cs.as_ptr() as usize, flags, mode) };
    Ok(cvt(r)? as RawFd)
}

pub fn close_fd(fd: RawFd) {
    if fd >= 0 {
        unsafe {
            let _ = syscall1(nr::CLOSE, fd as usize);
        }
    }
}

pub fn unlink_path(path: &str) {
    if let Ok(cs) = CString::new(path) {
        unsafe {
            let _ = syscall3(nr::UNLINKAT, AT_FDCWD, cs.as_ptr() as usize, 0);
        }
    }
}

pub fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    let r = unsafe { syscall3(nr::READ, fd as usize, buf.as_mut_ptr() as usize, buf.len()) };
    cvt(r)
}

pub fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    let r = unsafe { syscall3(nr::WRITE, fd as usize, buf.as_ptr() as usize, buf.len()) };
    cvt(r)
}

pub fn pread_fd(fd: RawFd, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    let r = unsafe { syscall4(nr::PREAD64, fd as usize, buf.as_mut_ptr() as usize, buf.len(), offset as usize) };
    cvt(r)
}

pub fn pwrite_fd(fd: RawFd, buf: &[u8], offset: u64) -> io::Result<usize> {
    let r = unsafe { syscall4(nr::PWRITE64, fd as usize, buf.as_ptr() as usize, buf.len(), offset as usize) };
    cvt(r)
}

pub fn preadv_fd(fd: RawFd, iovs: &[IoVec], offset: u64) -> io::Result<usize> {
    let r = unsafe { syscall4(nr::PREADV, fd as usize, iovs.as_ptr() as usize, iovs.len(), offset as usize) };
    cvt(r)
}

pub fn pwritev_fd(fd: RawFd, iovs: &[IoVec], offset: u64) -> io::Result<usize> {
    let r = unsafe { syscall4(nr::PWRITEV, fd as usize, iovs.as_ptr() as usize, iovs.len(), offset as usize) };
    cvt(r)
}

pub fn ftruncate_fd(fd: RawFd, len: u64) -> io::Result<()> {
    let r = unsafe { syscall2(nr::FTRUNCATE, fd as usize, len as usize) };
    cvt(r)?;
    Ok(())
}

pub fn fdatasync_fd(fd: RawFd) -> io::Result<()> {
    let r = unsafe { syscall1(nr::FDATASYNC, fd as usize) };
    cvt(r)?;
    Ok(())
}

pub fn fallocate_fd(fd: RawFd, mode: usize, offset: u64, len: u64) -> io::Result<()> {
    let r = unsafe { syscall4(nr::FALLOCATE, fd as usize, mode, offset as usize, len as usize) };
    cvt(r)?;
    Ok(())
}

pub fn ioctl_raw(fd: RawFd, req: u64, arg: usize) -> isize {
    unsafe { syscall3(nr::IOCTL, fd as usize, req as usize, arg) }
}

pub fn ioctl(fd: RawFd, req: u64, arg: usize) -> io::Result<usize> {
    cvt(ioctl_raw(fd, req, arg))
}

pub fn mmap(addr: *mut u8, len: usize, prot: usize, flags: usize, fd: RawFd, off: u64) -> io::Result<*mut u8> {
    let r = unsafe { syscall6(nr::MMAP, addr as usize, len, prot, flags, fd as usize, off as usize) };
    Ok(cvt(r)? as *mut u8)
}

pub fn munmap(addr: *mut u8, len: usize) {
    if !addr.is_null() && len > 0 {
        unsafe {
            let _ = syscall2(nr::MUNMAP, addr as usize, len);
        }
    }
}

pub fn madvise(addr: *mut u8, len: usize, advice: usize) {
    if !addr.is_null() && len > 0 {
        unsafe {
            let _ = syscall3(nr::MADVISE, addr as usize, len, advice);
        }
    }
}

pub fn mincore(addr: *const u8, len: usize, vec: &mut [u8]) -> bool {
    let r = unsafe { syscall3(nr::MINCORE, addr as usize, len, vec.as_mut_ptr() as usize) };
    cvt(r).is_ok()
}

pub fn memfd_create(name: &str) -> io::Result<RawFd> {
    let cs = CString::new(name).unwrap();
    let r = unsafe { syscall2(nr::MEMFD_CREATE, cs.as_ptr() as usize, MFD_CLOEXEC) };
    Ok(cvt(r)? as RawFd)
}

pub fn eventfd2(initval: u32, flags: usize) -> io::Result<RawFd> {
    let r = unsafe { syscall2(nr::EVENTFD2, initval as usize, flags) };
    Ok(cvt(r)? as RawFd)
}

pub fn poll_fds(fds: &mut [PollFd], timeout_ms: i32) -> io::Result<usize> {
    #[cfg(target_arch = "x86_64")]
    {
        let r = unsafe { syscall3(nr::POLL, fds.as_mut_ptr() as usize, fds.len(), timeout_ms as usize) };
        cvt(r)
    }
    #[cfg(target_arch = "aarch64")]
    {
        let ts = if timeout_ms < 0 {
            ptr::null()
        } else {
            &Timespec {
                tv_sec: (timeout_ms / 1000) as i64,
                tv_nsec: ((timeout_ms % 1000) as i64) * 1_000_000,
            } as *const Timespec
        };
        let r = unsafe { syscall5(nr::PPOLL, fds.as_mut_ptr() as usize, fds.len(), ts as usize, 0, 8) };
        cvt(r)
    }
}

pub fn getpid() -> i32 {
    unsafe { syscall1(nr::GETPID, 0) as i32 }
}

pub fn gettid() -> i32 {
    unsafe { syscall1(nr::GETTID, 0) as i32 }
}

pub fn tgkill(pid: i32, tid: i32, sig: usize) {
    unsafe {
        let _ = syscall3(nr::TGKILL, pid as usize, tid as usize, sig);
    }
}

pub fn futex_wake_all(addr: *const u32) {
    unsafe {
        let _ = syscall3(nr::FUTEX, addr as usize, FUTEX_WAKE_PRIVATE, i32::MAX as usize);
    }
}

pub fn futex_wait(addr: *const u32, expected: u32, timeout_ns: Option<i64>) {
    let ts_val = timeout_ns.map(|ns| Timespec {
        tv_sec: ns / 1_000_000_000,
        tv_nsec: ns % 1_000_000_000,
    });
    let ts_ptr = match &ts_val {
        Some(ts) => ts as *const Timespec as usize,
        None => 0,
    };
    unsafe {
        let _ = syscall4(nr::FUTEX, addr as usize, FUTEX_WAIT_PRIVATE, expected as usize, ts_ptr);
    }
}

pub fn file_size(fd: RawFd) -> io::Result<u64> {
    let r = unsafe { syscall3(nr::LSEEK, fd as usize, 0, 2 /* SEEK_END */) };
    let end = cvt(r)? as u64;
    let _ = unsafe { syscall3(nr::LSEEK, fd as usize, 0, 0 /* SEEK_SET */) };
    Ok(end)
}

pub fn is_tmpfs(fd: RawFd) -> bool {
    let mut buf = [0u64; 16];
    let r = unsafe { syscall2(nr::FSTATFS, fd as usize, buf.as_mut_ptr() as usize) };
    cvt(r).is_ok() && buf[0] == 0x0102_1994
}

pub fn unix_socket(nonblock: bool) -> io::Result<RawFd> {
    let mut ty = SOCK_STREAM | SOCK_CLOEXEC;
    if nonblock {
        ty |= SOCK_NONBLOCK;
    }
    let r = unsafe { syscall3(nr::SOCKET, AF_UNIX, ty, 0) };
    Ok(cvt(r)? as RawFd)
}

pub fn make_sun(path: &str) -> io::Result<SockAddrUn> {
    let bytes = path.as_bytes();
    if bytes.len() >= 108 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "unix path too long"));
    }
    let mut sa = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    sa.sun_path[..bytes.len()].copy_from_slice(bytes);
    Ok(sa)
}

pub fn unix_listen(path: &str, nonblock: bool) -> io::Result<RawFd> {
    unlink_path(path);
    let fd = unix_socket(nonblock)?;
    let sa = make_sun(path)?;
    if let Err(e) = cvt(unsafe { syscall3(nr::BIND, fd as usize, &sa as *const _ as usize, size_of::<SockAddrUn>()) }) {
        close_fd(fd);
        return Err(e);
    }
    if let Err(e) = cvt(unsafe { syscall2(nr::LISTEN, fd as usize, 32) }) {
        close_fd(fd);
        return Err(e);
    }
    Ok(fd)
}

pub fn unix_connect(path: &str, nonblock: bool) -> io::Result<RawFd> {
    let fd = unix_socket(nonblock)?;
    let sa = make_sun(path)?;
    let r = unsafe { syscall3(nr::CONNECT, fd as usize, &sa as *const _ as usize, size_of::<SockAddrUn>()) };
    if r < 0 {
        let err = io::Error::from_raw_os_error((-r) as i32);
        if nonblock && err.raw_os_error() == Some(115 /* EINPROGRESS */) {
            return Ok(fd);
        }
        close_fd(fd);
        return Err(err);
    }
    Ok(fd)
}

pub fn accept4(lfd: RawFd, nonblock: bool) -> io::Result<RawFd> {
    let mut flags = SOCK_CLOEXEC;
    if nonblock {
        flags |= SOCK_NONBLOCK;
    }
    let r = unsafe { syscall4(nr::ACCEPT4, lfd as usize, 0, 0, flags) };
    Ok(cvt(r)? as RawFd)
}

pub fn send_msg_with_fd(sock: RawFd, data: &[u8], fd_to_send: RawFd) -> io::Result<usize> {
    let mut iov = IoVec {
        base: data.as_ptr() as *mut u8,
        len: data.len(),
    };
    let mut cbuf = [0u8; 32];
    let cmsg_hdr_len = size_of::<CMsgHdr>();
    let cmsg_len = cmsg_hdr_len + size_of::<i32>();
    unsafe {
        let hdr = cbuf.as_mut_ptr() as *mut CMsgHdr;
        (*hdr).cmsg_len = cmsg_len;
        (*hdr).cmsg_level = SOL_SOCKET as i32;
        (*hdr).cmsg_type = SCM_RIGHTS;
        ptr::copy_nonoverlapping(&fd_to_send as *const i32 as *const u8, cbuf.as_mut_ptr().add(cmsg_hdr_len), 4);
    }
    let msg = MsgHdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: cbuf.as_mut_ptr(),
        msg_controllen: (cmsg_len + 7) & !7,
        msg_flags: 0,
        _pad1: 0,
    };
    let r = unsafe { syscall3(nr::SENDMSG, sock as usize, &msg as *const _ as usize, 0) };
    cvt(r)
}

pub fn recv_msg_with_optional_fd(sock: RawFd, buf: &mut [u8]) -> io::Result<(usize, Option<RawFd>)> {
    let mut iov = IoVec {
        base: buf.as_mut_ptr(),
        len: buf.len(),
    };
    let mut cbuf = [0u8; 64];
    let mut msg = MsgHdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: cbuf.as_mut_ptr(),
        msg_controllen: cbuf.len(),
        msg_flags: 0,
        _pad1: 0,
    };
    let r = unsafe { syscall3(nr::RECVMSG, sock as usize, &mut msg as *mut _ as usize, 0) };
    let n = cvt(r)?;
    let mut got_fd: Option<RawFd> = None;
    let cmsg_hdr_len = size_of::<CMsgHdr>();
    if msg.msg_controllen >= cmsg_hdr_len + 4 {
        unsafe {
            let hdr = &*(cbuf.as_ptr() as *const CMsgHdr);
            if hdr.cmsg_level == SOL_SOCKET as i32 && hdr.cmsg_type == SCM_RIGHTS && hdr.cmsg_len >= cmsg_hdr_len + 4 {
                let mut f: i32 = -1;
                ptr::copy_nonoverlapping(cbuf.as_ptr().add(cmsg_hdr_len), &mut f as *mut i32 as *mut u8, 4);
                if f >= 0 {
                    got_fd = Some(f);
                }
            }
        }
    }
    Ok((n, got_fd))
}

unsafe extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

pub fn install_signal_handler(sig: i32, handler: extern "C" fn(i32)) {
    unsafe {
        let _ = signal(sig, handler);
    }
}
