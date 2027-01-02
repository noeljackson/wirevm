//! Compile-time pre-compiled static per-thread seccomp-BPF + Landlock ABI v1-v3 + process hardening.
#![allow(dead_code)]

use crate::sys;
use crate::sys::nr;

const LANDLOCK_CREATE_RULESET_VERSION: usize = 1 << 0;
const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_READ: u64 = LANDLOCK_ACCESS_FS_EXECUTE | (1 << 2) | (1 << 3);
const LANDLOCK_ACCESS_FS_WRITE_V1: u64 =
    (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12);
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[derive(Clone, Debug)]
pub struct LandlockRule {
    pub path: String,
    pub allow_write: bool,
}

pub fn apply_process_hardening() {
    unsafe {
        let _ = sys::syscall5(nr::PRCTL, sys::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        // PR_SET_SPECULATION_CTRL: force-disable SSB & indirect branch speculation
        let _ = sys::syscall5(nr::PRCTL, sys::PR_SET_SPECULATION_CTRL, 0, 1 << 3, 0, 0);
        let _ = sys::syscall5(nr::PRCTL, sys::PR_SET_SPECULATION_CTRL, 1, 1 << 3, 0, 0);
    }
}

pub fn apply_landlock(rules: &[LandlockRule]) -> bool {
    let ver_r = unsafe { sys::syscall3(nr::LANDLOCK_CREATE_RULESET, 0, 0, LANDLOCK_CREATE_RULESET_VERSION) };
    let Ok(abi_ver) = sys::cvt(ver_r) else { return false };
    let mut write_mask = LANDLOCK_ACCESS_FS_WRITE_V1;
    if abi_ver >= 2 {
        write_mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi_ver >= 3 {
        write_mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }

    let attr = LandlockRulesetAttr {
        handled_access_fs: LANDLOCK_ACCESS_FS_READ | write_mask,
    };
    let r = unsafe {
        sys::syscall3(
            nr::LANDLOCK_CREATE_RULESET,
            &attr as *const _ as usize,
            size_of::<LandlockRulesetAttr>(),
            0,
        )
    };
    let Ok(rfd_u) = sys::cvt(r) else { return false };
    let rfd = rfd_u as i32;

    for rule in rules {
        if let Ok(pfd) = sys::open_path(&rule.path, sys::O_RDONLY | sys::O_PATH | sys::O_CLOEXEC, 0) {
            let pb = LandlockPathBeneathAttr {
                allowed_access: if rule.allow_write {
                    LANDLOCK_ACCESS_FS_READ | write_mask
                } else {
                    LANDLOCK_ACCESS_FS_READ
                },
                parent_fd: pfd,
            };
            unsafe {
                let _ = sys::syscall4(nr::LANDLOCK_ADD_RULE, rfd as usize, 1, &pb as *const _ as usize, 0);
            }
            sys::close_fd(pfd);
        }
    }

    unsafe {
        let _ = sys::syscall5(nr::PRCTL, sys::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    }
    let rr = unsafe { sys::syscall2(nr::LANDLOCK_RESTRICT_SELF, rfd as usize, 0) };
    sys::close_fd(rfd);
    sys::cvt(rr).is_ok()
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_CURRENT: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_CURRENT: u32 = 0xc000_00b7;

const fn build_allowlist<const N: usize, const M: usize>(syscalls: [usize; N]) -> [SockFilter; M] {
    let mut prog = [SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; M];
    prog[0] = SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 4 };
    prog[1] = SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: AUDIT_ARCH_CURRENT };
    prog[2] = SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS };
    prog[3] = SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 0 };
    let mut i = 0;
    while i < N {
        let rem = (N - 1 - i) as u8;
        prog[4 + i] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: rem + 1,
            jf: 0,
            k: syscalls[i] as u32,
        };
        i += 1;
    }
    prog[4 + N] = SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS };
    prog[5 + N] = SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW };
    prog
}

#[cfg(target_arch = "x86_64")]
const MAIN_SYSCALLS: [usize; 79] = [
    nr::READ, nr::WRITE, nr::OPEN, nr::OPENAT, nr::CLOSE, nr::STAT, nr::FSTAT, nr::LSTAT, nr::POLL, nr::LSEEK,
    nr::MMAP, nr::MPROTECT, nr::MUNMAP, nr::BRK, nr::RT_SIGACTION, nr::RT_SIGPROCMASK, nr::RT_SIGRETURN,
    nr::IOCTL, nr::PREAD64, nr::PWRITE64, nr::READV, nr::WRITEV, nr::MADVISE, nr::MINCORE,
    nr::SOCKET, nr::CONNECT, nr::ACCEPT4, nr::SENDTO, nr::RECVFROM, nr::SENDMSG, nr::RECVMSG,
    nr::SHUTDOWN, nr::BIND, nr::LISTEN, nr::GETSOCKNAME, nr::SETSOCKOPT, nr::GETSOCKOPT, nr::CLONE, nr::CLONE3, nr::EXIT,
    nr::EXIT_GROUP, nr::FCNTL, nr::FDATASYNC, nr::FTRUNCATE, nr::UNLINK, nr::UNLINKAT, nr::GETPID,
    nr::GETTID, nr::TGKILL, nr::FUTEX, nr::SCHED_YIELD, nr::CLOCK_GETTIME, nr::CLOCK_NANOSLEEP,
    nr::NANOSLEEP, nr::EVENTFD2, nr::PREADV, nr::PWRITEV, nr::SET_ROBUST_LIST, nr::RSEQ, nr::PRCTL,
    nr::SIGALTSTACK, nr::RESTART_SYSCALL, nr::IO_URING_SETUP, nr::IO_URING_ENTER, nr::IO_URING_REGISTER,
    nr::STATX, nr::NEWFSTATAT, nr::GETRANDOM, nr::ARCH_PRCTL, nr::FSTATFS, nr::STATFS, nr::MREMAP,
    nr::FALLOCATE, nr::GETDENTS64, nr::MEMFD_CREATE, nr::SECCOMP,
    nr::LANDLOCK_CREATE_RULESET, nr::LANDLOCK_ADD_RULE, nr::LANDLOCK_RESTRICT_SELF,
];

#[cfg(target_arch = "aarch64")]
const MAIN_SYSCALLS: [usize; 73] = [
    nr::READ, nr::WRITE, nr::OPENAT, nr::CLOSE, nr::PPOLL, nr::LSEEK, nr::MMAP, nr::MPROTECT,
    nr::MUNMAP, nr::BRK, nr::RT_SIGACTION, nr::RT_SIGPROCMASK, nr::RT_SIGRETURN, nr::IOCTL,
    nr::PREAD64, nr::PWRITE64, nr::READV, nr::WRITEV, nr::MADVISE, nr::MINCORE, nr::SOCKET,
    nr::CONNECT, nr::ACCEPT4, nr::SENDTO, nr::RECVFROM, nr::SENDMSG, nr::RECVMSG, nr::SHUTDOWN,
    nr::BIND, nr::LISTEN, nr::GETSOCKNAME, nr::SETSOCKOPT, nr::GETSOCKOPT, nr::CLONE, nr::CLONE3, nr::EXIT, nr::EXIT_GROUP,
    nr::FCNTL, nr::FDATASYNC, nr::FTRUNCATE, nr::UNLINKAT, nr::GETPID, nr::GETTID, nr::TGKILL,
    nr::FUTEX, nr::SCHED_YIELD, nr::CLOCK_GETTIME, nr::CLOCK_NANOSLEEP, nr::NANOSLEEP, nr::EVENTFD2,
    nr::PREADV, nr::PWRITEV, nr::SET_ROBUST_LIST, nr::RSEQ, nr::PRCTL, nr::SIGALTSTACK,
    nr::RESTART_SYSCALL, nr::IO_URING_SETUP, nr::IO_URING_ENTER, nr::IO_URING_REGISTER, nr::STATX,
    nr::FSTATAT64, nr::GETRANDOM, nr::FSTATFS, nr::STATFS, nr::MREMAP, nr::FALLOCATE, nr::GETDENTS64,
    nr::MEMFD_CREATE, nr::SECCOMP,
    nr::LANDLOCK_CREATE_RULESET, nr::LANDLOCK_ADD_RULE, nr::LANDLOCK_RESTRICT_SELF,
];

#[cfg(target_arch = "x86_64")]
const BLK_SYSCALLS: [usize; 28] = [
    nr::READ, nr::WRITE, nr::CLOSE, nr::PREADV, nr::PWRITEV, nr::PREAD64, nr::PWRITE64,
    nr::FDATASYNC, nr::POLL, nr::FUTEX, nr::CLOCK_GETTIME, nr::CLOCK_NANOSLEEP, nr::NANOSLEEP,
    nr::IO_URING_ENTER, nr::MMAP, nr::MUNMAP, nr::MREMAP, nr::BRK, nr::MADVISE, nr::FALLOCATE,
    nr::IOCTL, nr::RESTART_SYSCALL, nr::SIGALTSTACK, nr::RT_SIGPROCMASK, nr::RT_SIGRETURN,
    nr::SCHED_YIELD, nr::EXIT, nr::EXIT_GROUP,
];

#[cfg(target_arch = "aarch64")]
const BLK_SYSCALLS: [usize; 28] = [
    nr::READ, nr::WRITE, nr::CLOSE, nr::PREADV, nr::PWRITEV, nr::PREAD64, nr::PWRITE64,
    nr::FDATASYNC, nr::PPOLL, nr::FUTEX, nr::CLOCK_GETTIME, nr::CLOCK_NANOSLEEP, nr::NANOSLEEP,
    nr::IO_URING_ENTER, nr::MMAP, nr::MUNMAP, nr::MREMAP, nr::BRK, nr::MADVISE, nr::FALLOCATE,
    nr::IOCTL, nr::RESTART_SYSCALL, nr::SIGALTSTACK, nr::RT_SIGPROCMASK, nr::RT_SIGRETURN,
    nr::SCHED_YIELD, nr::EXIT, nr::EXIT_GROUP,
];

#[cfg(target_arch = "x86_64")]
const POLLER_SYSCALLS: [usize; 27] = [
    nr::READ, nr::WRITE, nr::WRITEV, nr::CLOSE, nr::POLL, nr::SOCKET, nr::CONNECT, nr::ACCEPT4,
    nr::FCNTL, nr::SETSOCKOPT, nr::IOCTL, nr::FUTEX, nr::CLOCK_GETTIME, nr::CLOCK_NANOSLEEP,
    nr::NANOSLEEP, nr::RESTART_SYSCALL, nr::SIGALTSTACK, nr::RT_SIGPROCMASK, nr::RT_SIGRETURN,
    nr::MMAP, nr::MUNMAP, nr::MREMAP, nr::BRK, nr::MADVISE, nr::SCHED_YIELD, nr::EXIT, nr::EXIT_GROUP,
];

#[cfg(target_arch = "aarch64")]
const POLLER_SYSCALLS: [usize; 27] = [
    nr::READ, nr::WRITE, nr::WRITEV, nr::CLOSE, nr::PPOLL, nr::SOCKET, nr::CONNECT, nr::ACCEPT4,
    nr::FCNTL, nr::SETSOCKOPT, nr::IOCTL, nr::FUTEX, nr::CLOCK_GETTIME, nr::CLOCK_NANOSLEEP,
    nr::NANOSLEEP, nr::RESTART_SYSCALL, nr::SIGALTSTACK, nr::RT_SIGPROCMASK, nr::RT_SIGRETURN,
    nr::MMAP, nr::MUNMAP, nr::MREMAP, nr::BRK, nr::MADVISE, nr::SCHED_YIELD, nr::EXIT, nr::EXIT_GROUP,
];

const STATIC_MAIN_BPF: [SockFilter; MAIN_SYSCALLS.len() + 6] =
    build_allowlist::<{ MAIN_SYSCALLS.len() }, { MAIN_SYSCALLS.len() + 6 }>(MAIN_SYSCALLS);
const STATIC_BLK_BPF: [SockFilter; BLK_SYSCALLS.len() + 6] =
    build_allowlist::<{ BLK_SYSCALLS.len() }, { BLK_SYSCALLS.len() + 6 }>(BLK_SYSCALLS);
const STATIC_POLLER_BPF: [SockFilter; POLLER_SYSCALLS.len() + 6] =
    build_allowlist::<{ POLLER_SYSCALLS.len() }, { POLLER_SYSCALLS.len() + 6 }>(POLLER_SYSCALLS);

const VCPU_IOCTLS: [u32; 9] = [
    0xae80,      // KVM_RUN
    0x4008_ae61, // KVM_IRQ_LINE
    0x4040_ae79, // KVM_IOEVENTFD
    0x4020_ae76, // KVM_IRQFD
    0x8090_ae81, // KVM_GET_REGS
    0x4090_ae82, // KVM_SET_REGS
    0x8138_ae83, // KVM_GET_SREGS
    0x4138_ae84, // KVM_SET_SREGS
    0x4020_aed2, // KVM_SET_MEMORY_ATTRIBUTES
];

const fn build_vcpu_bpf<const N: usize, const M: usize>(ioctls: [u32; N]) -> [SockFilter; M] {
    let mut prog = [SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    }; M];
    prog[0] = SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 0 };
    prog[1] = SockFilter { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: nr::IOCTL as u32 };
    prog[2] = SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW };
    prog[3] = SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 24 };
    let mut i = 0;
    while i < N {
        let rem = (N - 1 - i) as u8;
        prog[4 + i] = SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: rem + 1,
            jf: 0,
            k: ioctls[i],
        };
        i += 1;
    }
    prog[4 + N] = SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS };
    prog[5 + N] = SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW };
    prog
}

const STATIC_VCPU_BPF: [SockFilter; VCPU_IOCTLS.len() + 6] =
    build_vcpu_bpf::<{ VCPU_IOCTLS.len() }, { VCPU_IOCTLS.len() + 6 }>(VCPU_IOCTLS);

fn install_thread_bpf(prog: &[SockFilter]) -> bool {
    let fp = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    unsafe {
        let _ = sys::syscall5(nr::PRCTL, sys::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        let r = sys::syscall5(nr::PRCTL, sys::PR_SET_SECCOMP, 2, &fp as *const _ as usize, 0, 0);
        sys::cvt(r).is_ok()
    }
}

pub fn apply_seccomp_main() -> bool {
    let fp = SockFprog {
        len: STATIC_MAIN_BPF.len() as u16,
        filter: STATIC_MAIN_BPF.as_ptr(),
    };
    unsafe {
        let _ = sys::syscall5(nr::PRCTL, sys::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        let r = sys::syscall3(nr::SECCOMP, 1, 1, &fp as *const _ as usize);
        if sys::cvt(r).is_ok() {
            return true;
        }
        let r2 = sys::syscall5(nr::PRCTL, sys::PR_SET_SECCOMP, 2, &fp as *const _ as usize, 0, 0);
        sys::cvt(r2).is_ok()
    }
}

pub fn apply_seccomp_vcpu_thread() -> bool {
    install_thread_bpf(&STATIC_VCPU_BPF)
}

pub fn apply_seccomp_blk_thread() -> bool {
    install_thread_bpf(&STATIC_BLK_BPF)
}

pub fn apply_seccomp_poller_thread() -> bool {
    install_thread_bpf(&STATIC_POLLER_BPF)
}
