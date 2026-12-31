const builtin = @import("builtin");
const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;

// Landlock ABI v1+ pure-Zig syscalls (x86_64: 444, 445, 446)
const LANDLOCK_ACCESS_FS_READ: u64 = (1 << 2) | (1 << 3); // READ_FILE | READ_DIR
const LANDLOCK_ACCESS_FS_WRITE: u64 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12);

const LandlockRulesetAttr = extern struct {
    handled_access_fs: u64,
};

const LandlockPathBeneathAttr = extern struct {
    allowed_access: u64,
    parent_fd: i32,
};

pub const LandlockRule = struct {
    path: []const u8,
    allow_write: bool,
};

pub const JailerConfig = struct {
    uid: u32 = 0,
    gid: u32 = 0,
    chroot_dir: ?[]const u8 = null,
    new_netns: bool = false,
};

// Built-in jailer: isolate mount/net namespaces, chroot/pivot_root into empty dir, drop uid/gid.
// Must be called after opening /dev/kvm, disks, and sockets, and before spawning vCPUs / KVM_RUN.
pub fn applyJailer(j: JailerConfig) bool {
    if (j.new_netns) {
        _ = linux.syscall1(.unshare, linux.CLONE.NEWNET);
    }
    if (j.chroot_dir) |dir| {
        var pbuf: [256]u8 = undefined;
        if (dir.len < pbuf.len) {
            @memcpy(pbuf[0..dir.len], dir);
            pbuf[dir.len] = 0;
            const pz: [*:0]const u8 = @ptrCast(&pbuf);
            if (linux.E.init(linux.chroot(pz)) != .SUCCESS) return false;
            if (linux.E.init(linux.chdir("/")) != .SUCCESS) return false;
        }
    }
    if (j.gid != 0) {
        if (linux.E.init(linux.setresgid(j.gid, j.gid, j.gid)) != .SUCCESS) return false;
    }
    if (j.uid != 0) {
        if (linux.E.init(linux.setresuid(j.uid, j.uid, j.uid)) != .SUCCESS) return false;
    }
    _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 0, 0, 0, 0);
    applyProcessHardening();
    return true;
}

// Process-wide hardening: no new privs, Spectre v2 + SSB mitigations
pub fn applyProcessHardening() void {
    _ = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    // PR_SET_SPECULATION_CTRL (53): PR_SPEC_STORE_BYPASS (0) & PR_SPEC_INDIRECT_BRANCH (1) -> FORCE_DISABLE (1 << 3)
    _ = linux.prctl(53, 0, 1 << 3, 0, 0);
    _ = linux.prctl(53, 1, 1 << 3, 0, 0);
}

pub fn applyLandlock(rules: []const LandlockRule) bool {
    var attr = LandlockRulesetAttr{ .handled_access_fs = LANDLOCK_ACCESS_FS_READ | LANDLOCK_ACCESS_FS_WRITE };
    const r = linux.syscall3(.landlock_create_ruleset, @intFromPtr(&attr), @sizeOf(LandlockRulesetAttr), 0);
    if (linux.E.init(r) != .SUCCESS) return false;
    const rfd: i32 = @intCast(r);
    defer posix.close(rfd);

    for (rules) |rule| {
        const pfd = posix.open(rule.path, .{ .ACCMODE = .RDONLY, .PATH = true, .CLOEXEC = true }, 0) catch continue;
        defer posix.close(pfd);
        var pb = LandlockPathBeneathAttr{
            .allowed_access = if (rule.allow_write) (LANDLOCK_ACCESS_FS_READ | LANDLOCK_ACCESS_FS_WRITE) else LANDLOCK_ACCESS_FS_READ,
            .parent_fd = pfd,
        };
        _ = linux.syscall4(.landlock_add_rule, @intCast(rfd), 1, @intFromPtr(&pb), 0);
    }

    _ = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    const rr = linux.syscall2(.landlock_restrict_self, @intCast(rfd), 0);
    return linux.E.init(rr) == .SUCCESS;
}

// Pure-Zig Seccomp-BPF allowlist with SECCOMP_RET_KILL_PROCESS
const SockFilter = extern struct {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
};

const SockFprog = extern struct {
    len: u16,
    filter: [*]const SockFilter,
};

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const AUDIT_ARCH_CURRENT: u32 = if (builtin.cpu.arch == .aarch64) 0xc000_00b7 else 0xc000_003e;

const ALLOWED_SYSCALLS = if (builtin.cpu.arch == .aarch64) [_]linux.SYS{
    .read,           .write,         .openat,          .close,
    .ppoll,          .lseek,         .mmap,
    .mprotect,       .munmap,        .brk,             .rt_sigaction,
    .rt_sigprocmask, .rt_sigreturn,  .ioctl,           .pread64,
    .pwrite64,       .readv,         .writev,          .madvise,
    .mincore,        .socket,        .connect,         .accept4,
    .sendto,         .recvfrom,      .sendmsg,         .recvmsg,
    .shutdown,       .bind,          .listen,          .setsockopt,
    .clone,          .clone3,        .exit,            .exit_group,
    .fcntl,          .fdatasync,     .ftruncate,       .unlinkat,
    .getpid,         .gettid,        .tgkill,          .futex,
    .sched_yield,    .clock_gettime, .clock_nanosleep, .nanosleep,
    .eventfd2,       .preadv,        .pwritev,         .set_robust_list,
    .rseq,           .prctl,         .sigaltstack,     .restart_syscall,
    .io_uring_setup, .io_uring_enter, .io_uring_register, .statx,
    .fstatat64,      .getrandom,     .fstatfs,         .statfs,
    .getdents64,     .mremap,        .fallocate,       .landlock_create_ruleset,
    .landlock_add_rule, .landlock_restrict_self,
} else [_]linux.SYS{
    .read,           .write,         .open,            .openat,          .close,
    .fstat,          .poll,          .lseek,           .mmap,
    .mprotect,       .munmap,        .brk,             .rt_sigaction,
    .rt_sigprocmask, .rt_sigreturn,  .ioctl,           .pread64,
    .pwrite64,       .readv,         .writev,          .madvise,
    .mincore,        .socket,        .connect,         .accept4,
    .sendto,         .recvfrom,      .sendmsg,         .recvmsg,
    .shutdown,       .bind,          .listen,          .setsockopt,
    .clone,          .clone3,        .exit,            .exit_group,
    .fcntl,          .fdatasync,     .ftruncate,       .unlink,
    .unlinkat,       .getpid,        .gettid,          .tgkill,
    .futex,          .sched_yield,   .clock_gettime,   .clock_nanosleep,
    .nanosleep,      .eventfd2,      .preadv,          .pwritev,
    .set_robust_list, .rseq,         .prctl,           .sigaltstack,
    .restart_syscall, .io_uring_setup, .io_uring_enter, .io_uring_register,
    .statx,          .fstatat64,     .getrandom,       .arch_prctl,
    .fstatfs,        .statfs,        .getdents64,      .mremap,
    .fallocate,      .landlock_create_ruleset, .landlock_add_rule, .landlock_restrict_self,
};

pub fn applySeccomp() bool {
    var prog: [ALLOWED_SYSCALLS.len + 6]SockFilter = undefined;
    var n: usize = 0;

    // Verify x86_64 arch (offset 4 in seccomp_data)
    prog[n] = .{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = 4 };
    n += 1;
    prog[n] = .{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = 1, .jf = 0, .k = AUDIT_ARCH_CURRENT };
    n += 1;
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_KILL_PROCESS };
    n += 1;

    // Load syscall nr (offset 0)
    prog[n] = .{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = 0 };
    n += 1;

    for (ALLOWED_SYSCALLS, 0..) |sys, idx| {
        const rem: u8 = @intCast(ALLOWED_SYSCALLS.len - 1 - idx);
        prog[n] = .{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = rem + 1, .jf = 0, .k = @intCast(@intFromEnum(sys)) };
        n += 1;
    }

    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_KILL_PROCESS };
    n += 1;
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ALLOW };
    n += 1;

    var fp = SockFprog{ .len = @intCast(n), .filter = &prog };
    _ = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    // SECCOMP_SET_MODE_FILTER (1) | SECCOMP_FILTER_FLAG_TSYNC (1)
    const r = linux.syscall3(.seccomp, 1, 1, @intFromPtr(&fp));
    if (linux.E.init(r) == .SUCCESS) return true;
    const r2 = linux.prctl(@intFromEnum(linux.PR.SET_SECCOMP), 2, @intFromPtr(&fp), 0, 0);
    return linux.E.init(r2) == .SUCCESS;
}

const BLK_THREAD_SYSCALLS = if (builtin.cpu.arch == .aarch64) [_]linux.SYS{
    .read,          .write,           .close,         .preadv,
    .pwritev,       .pread64,         .pwrite64,      .fdatasync,
    .ppoll,         .futex,           .clock_nanosleep, .nanosleep,
    .io_uring_enter, .munmap,         .madvise,       .fallocate,
    .ioctl,          .restart_syscall,
    .sigaltstack,   .rt_sigprocmask,  .rt_sigreturn,  .exit,
    .exit_group,
} else [_]linux.SYS{
    .read,          .write,           .close,         .preadv,
    .pwritev,       .pread64,         .pwrite64,      .fdatasync,
    .poll,          .futex,           .clock_nanosleep, .nanosleep,
    .io_uring_enter, .munmap,         .madvise,       .fallocate,
    .ioctl,          .restart_syscall,
    .sigaltstack,   .rt_sigprocmask,  .rt_sigreturn,  .exit,
    .exit_group,
};

pub fn applySeccompBlkThread() bool {
    var prog: [BLK_THREAD_SYSCALLS.len + 6]SockFilter = undefined;
    var n: usize = 0;
    prog[n] = .{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = 4 };
    n += 1;
    prog[n] = .{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = 1, .jf = 0, .k = AUDIT_ARCH_CURRENT };
    n += 1;
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_KILL_PROCESS };
    n += 1;
    prog[n] = .{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = 0 };
    n += 1;
    for (BLK_THREAD_SYSCALLS, 0..) |sys, idx| {
        const rem: u8 = @intCast(BLK_THREAD_SYSCALLS.len - 1 - idx);
        prog[n] = .{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = rem + 1, .jf = 0, .k = @intCast(@intFromEnum(sys)) };
        n += 1;
    }
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_KILL_PROCESS };
    n += 1;
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ALLOW };
    n += 1;

    var fp = SockFprog{ .len = @intCast(n), .filter = &prog };
    _ = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    const r = linux.prctl(@intFromEnum(linux.PR.SET_SECCOMP), 2, @intFromPtr(&fp), 0, 0);
    return linux.E.init(r) == .SUCCESS;
}

// Per-thread vCPU Seccomp-BPF: restricts SYS_ioctl strictly to KVM runtime ioctls
const VCPU_ALLOWED_IOCTLS = [_]u32{
    0xae80,     // KVM_RUN
    0x4008ae61, // KVM_IRQ_LINE
    0x4040ae79, // KVM_IOEVENTFD
    0x4020ae76, // KVM_IRQFD
    0x8090ae81, // KVM_GET_REGS
    0x4090ae82, // KVM_SET_REGS
    0x8138ae83, // KVM_GET_SREGS
    0x4138ae84, // KVM_SET_SREGS
    0x4020aed2, // KVM_SET_MEMORY_ATTRIBUTES (SEV-SNP private/shared PSC)
};

pub fn applySeccompVcpuThread() bool {
    var prog: [VCPU_ALLOWED_IOCTLS.len + 7]SockFilter = undefined;
    var n: usize = 0;
    // Load syscall nr; if not ioctl (16), allow (parent allowlist still governs)
    prog[n] = .{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = 0 };
    n += 1;
    prog[n] = .{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = 1, .jf = 0, .k = @intCast(@intFromEnum(linux.SYS.ioctl)) };
    n += 1;
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ALLOW };
    n += 1;
    // Load low 32 bits of ioctl cmd (args[1] at offset 24 in seccomp_data)
    prog[n] = .{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = 24 };
    n += 1;
    for (VCPU_ALLOWED_IOCTLS, 0..) |cmd, idx| {
        const rem: u8 = @intCast(VCPU_ALLOWED_IOCTLS.len - 1 - idx);
        prog[n] = .{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = rem + 1, .jf = 0, .k = cmd };
        n += 1;
    }
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_KILL_PROCESS };
    n += 1;
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ALLOW };
    n += 1;

    var fp = SockFprog{ .len = @intCast(n), .filter = &prog };
    _ = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    const r = linux.prctl(@intFromEnum(linux.PR.SET_SECCOMP), 2, @intFromPtr(&fp), 0, 0);
    return linux.E.init(r) == .SUCCESS;
}

const POLLER_THREAD_SYSCALLS = if (builtin.cpu.arch == .aarch64) [_]linux.SYS{
    .read,           .write,          .writev,         .close,
    .ppoll,          .socket,         .connect,        .accept4,
    .fcntl,          .setsockopt,     .ioctl,          .futex,          .clock_nanosleep,
    .nanosleep,      .restart_syscall, .sigaltstack,   .rt_sigprocmask,
    .rt_sigreturn,   .exit,           .exit_group,     .munmap,
    .madvise,
} else [_]linux.SYS{
    .read,           .write,          .writev,         .close,
    .poll,           .socket,         .connect,        .accept4,
    .fcntl,          .setsockopt,     .ioctl,          .futex,          .clock_nanosleep,
    .nanosleep,      .restart_syscall, .sigaltstack,   .rt_sigprocmask,
    .rt_sigreturn,   .exit,           .exit_group,     .munmap,
    .madvise,
};

pub fn applySeccompPollerThread() bool {
    var prog: [POLLER_THREAD_SYSCALLS.len + 6]SockFilter = undefined;
    var n: usize = 0;
    prog[n] = .{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = 4 };
    n += 1;
    prog[n] = .{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = 1, .jf = 0, .k = AUDIT_ARCH_CURRENT };
    n += 1;
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_KILL_PROCESS };
    n += 1;
    prog[n] = .{ .code = BPF_LD | BPF_W | BPF_ABS, .jt = 0, .jf = 0, .k = 0 };
    n += 1;
    for (POLLER_THREAD_SYSCALLS, 0..) |sys, idx| {
        const rem: u8 = @intCast(POLLER_THREAD_SYSCALLS.len - 1 - idx);
        prog[n] = .{ .code = BPF_JMP | BPF_JEQ | BPF_K, .jt = rem + 1, .jf = 0, .k = @intCast(@intFromEnum(sys)) };
        n += 1;
    }
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_KILL_PROCESS };
    n += 1;
    prog[n] = .{ .code = BPF_RET | BPF_K, .jt = 0, .jf = 0, .k = SECCOMP_RET_ALLOW };
    n += 1;

    var fp = SockFprog{ .len = @intCast(n), .filter = &prog };
    _ = linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    const r = linux.prctl(@intFromEnum(linux.PR.SET_SECCOMP), 2, @intFromPtr(&fp), 0, 0);
    return linux.E.init(r) == .SUCCESS;
}
