const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;

pub const KVM_GET_API_VERSION: u32 = 0xae00;
pub const KVM_CREATE_VM: u32 = 0xae01;
pub const KVM_GET_VCPU_MMAP_SIZE: u32 = 0xae04;
pub const KVM_GET_SUPPORTED_CPUID: u32 = 0xc008ae05;
pub const KVM_SET_USER_MEMORY_REGION: u32 = 0x4020ae46;
pub const KVM_SET_TSS_ADDR: u32 = 0xae47;
pub const KVM_SET_IDENTITY_MAP_ADDR: u32 = 0x4008ae48;
pub const KVM_CREATE_VCPU: u32 = 0xae41;
pub const KVM_GET_DIRTY_LOG: u32 = 0x4010ae42;
pub const KVM_CREATE_IRQCHIP: u32 = 0xae60;
pub const KVM_IRQ_LINE: u32 = 0x4008ae61;
pub const KVM_GET_IRQCHIP: u32 = 0xc208ae62;
pub const KVM_SET_IRQCHIP: u32 = 0x8208ae63;
pub const KVM_CREATE_PIT2: u32 = 0x4040ae77;
pub const KVM_IRQFD: u32 = 0x4020ae76;
pub const KVM_IOEVENTFD: u32 = 0x4040ae79;
pub const KVM_GET_CLOCK: u32 = 0x8030ae7c;
pub const KVM_SET_CLOCK: u32 = 0x4030ae7b;
pub const KVM_GET_PIT2: u32 = 0x8070ae9f;
pub const KVM_SET_PIT2: u32 = 0x4070aea0;
pub const KVM_RUN: u32 = 0xae80;
pub const KVM_GET_REGS: u32 = 0x8090ae81;
pub const KVM_SET_REGS: u32 = 0x4090ae82;
pub const KVM_GET_SREGS: u32 = 0x8138ae83;
pub const KVM_SET_SREGS: u32 = 0x4138ae84;
pub const KVM_GET_MSRS: u32 = 0xc008ae88;
pub const KVM_SET_MSRS: u32 = 0x4008ae89;
pub const KVM_GET_LAPIC: u32 = 0x8400ae8e;
pub const KVM_SET_LAPIC: u32 = 0x4400ae8f;
pub const KVM_SET_CPUID2: u32 = 0x4008ae90;
pub const KVM_GET_MP_STATE: u32 = 0x8004ae98;
pub const KVM_SET_MP_STATE: u32 = 0x4004ae99;
pub const KVM_GET_VCPU_EVENTS: u32 = 0x8040ae9f;
pub const KVM_SET_VCPU_EVENTS: u32 = 0x4040aea0;
pub const KVM_GET_XSAVE: u32 = 0x9000aea4;
pub const KVM_SET_XSAVE: u32 = 0x5000aea5;
pub const KVM_GET_XCRS: u32 = 0x8188aea6;
pub const KVM_SET_XCRS: u32 = 0x4188aea7;
pub const KVM_GET_CPUID2: u32 = 0xc008ae91;
pub const KVM_GET_DEBUGREGS: u32 = 0x8080aea1;
pub const KVM_SET_DEBUGREGS: u32 = 0x4080aea2;
pub const KVM_GET_TSC_KHZ: u32 = 0xaea3;
pub const KVM_SET_TSC_KHZ: u32 = 0xaea2;

pub const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1 << 0;
pub const KVM_IOEVENTFD_FLAG_DATAMATCH: u32 = 1 << 0;
pub const KVM_IOEVENTFD_FLAG_DEASSIGN: u32 = 1 << 2;

pub const KVM_EXIT_IO: u32 = 2;
pub const KVM_EXIT_HLT: u32 = 5;
pub const KVM_EXIT_MMIO: u32 = 6;
pub const KVM_EXIT_SHUTDOWN: u32 = 8;
pub const KVM_EXIT_IO_IN: u8 = 0;
pub const KVM_EXIT_IO_OUT: u8 = 1;

pub const VIRTIO_MMIO_BASE_GPA: u64 = 0xd000_0000;
pub const VIRTIO_MMIO_STRIDE: u64 = 0x1000;
pub const VIRTIO_MMIO_BASE_IRQ: u32 = 5;
pub const PCI_MMIO_HOLE_START: u64 = 0xc000_0000;
pub const PCI_MMIO_HOLE_END: u64 = 0x1_0000_0000;
pub const PCI_MMIO_HOLE_SIZE: u64 = PCI_MMIO_HOLE_END - PCI_MMIO_HOLE_START;

pub const KvmUserspaceMemoryRegion = extern struct {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
};

pub const KvmSegment = extern struct {
    base: u64 = 0,
    limit: u32 = 0,
    selector: u16 = 0,
    seg_type: u8 = 0,
    present: u8 = 0,
    dpl: u8 = 0,
    db: u8 = 0,
    s: u8 = 0,
    l: u8 = 0,
    g: u8 = 0,
    avl: u8 = 0,
    unusable: u8 = 0,
    padding: u8 = 0,
};

pub const KvmDtable = extern struct {
    base: u64 = 0,
    limit: u16 = 0,
    padding: [3]u16 = .{ 0, 0, 0 },
};

pub const KvmSregs = extern struct {
    cs: KvmSegment = .{},
    ds: KvmSegment = .{},
    es: KvmSegment = .{},
    fs: KvmSegment = .{},
    gs: KvmSegment = .{},
    ss: KvmSegment = .{},
    tr: KvmSegment = .{},
    ldt: KvmSegment = .{},
    gdt: KvmDtable = .{},
    idt: KvmDtable = .{},
    cr0: u64 = 0,
    cr2: u64 = 0,
    cr3: u64 = 0,
    cr4: u64 = 0,
    cr8: u64 = 0,
    efer: u64 = 0,
    apic_base: u64 = 0,
    interrupt_bitmap: [4]u64 = .{ 0, 0, 0, 0 },
};

pub const KvmRegs = extern struct {
    rax: u64 = 0,
    rbx: u64 = 0,
    rcx: u64 = 0,
    rdx: u64 = 0,
    rsi: u64 = 0,
    rdi: u64 = 0,
    rsp: u64 = 0,
    rbp: u64 = 0,
    r8: u64 = 0,
    r9: u64 = 0,
    r10: u64 = 0,
    r11: u64 = 0,
    r12: u64 = 0,
    r13: u64 = 0,
    r14: u64 = 0,
    r15: u64 = 0,
    rip: u64 = 0,
    rflags: u64 = 0,
};

pub const KvmIrqLevel = extern struct {
    irq: u32,
    level: u32,
};

pub const KvmPitConfig = extern struct {
    flags: u32,
    pad: [15]u32 = .{0} ** 15,
};

pub const KvmCpuidEntry2 = extern struct {
    function: u32,
    index: u32,
    flags: u32,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
    padding: [3]u32,
};

pub const KvmCpuid2Buf = extern struct {
    nent: u32,
    padding: u32 = 0,
    entries: [256]KvmCpuidEntry2 = undefined,
};

pub const KvmIoeventfd = extern struct {
    datamatch: u64 = 0,
    addr: u64 = 0,
    len: u32 = 0,
    fd: i32 = -1,
    flags: u32 = 0,
    pad: [36]u8 = .{0} ** 36,
};

pub const KvmIrqfd = extern struct {
    fd: u32 = 0,
    gsi: u32 = 0,
    flags: u32 = 0,
    resamplefd: u32 = 0,
    pad: [16]u8 = .{0} ** 16,
};

pub const KvmDirtyLog = extern struct {
    slot: u32,
    padding1: u32 = 0,
    dirty_bitmap: [*]u8,
};

pub const KvmClockData = extern struct {
    clock: u64 = 0,
    flags: u32 = 0,
    pad0: u32 = 0,
    realtime: u64 = 0,
    host_tsc: u64 = 0,
    pad: [4]u32 = .{ 0, 0, 0, 0 },
};

pub const KvmMsrEntry = extern struct {
    index: u32,
    reserved: u32 = 0,
    data: u64 = 0,
};

pub const KvmMpState = extern struct {
    mp_state: u32 = 0,
};

pub fn ioctlRaw(fd: i32, req: u32, arg: usize) isize {
    return @bitCast(linux.ioctl(fd, req, arg));
}

pub fn ioctl(fd: i32, req: u32, arg: usize) !usize {
    const r = linux.ioctl(fd, req, arg);
    const err = linux.E.init(r);
    if (err != .SUCCESS) return posix.unexpectedErrno(err);
    return r;
}

pub fn initVmX86(vm_fd: i32) !void {
    _ = try ioctl(vm_fd, KVM_SET_TSS_ADDR, 0xfffb_d000);
    var id_map: u64 = 0xfffb_c000;
    _ = try ioctl(vm_fd, KVM_SET_IDENTITY_MAP_ADDR, @intFromPtr(&id_map));
    _ = try ioctl(vm_fd, KVM_CREATE_IRQCHIP, 0);
    var pit = KvmPitConfig{ .flags = 1 }; // KVM_PIT_SPEAKER_DUMMY
    _ = try ioctl(vm_fd, KVM_CREATE_PIT2, @intFromPtr(&pit));
}

pub fn registerGuestMemory(vm_fd: i32, ram: [*]u8, mem_size: u64, log_dirty: bool) !void {
    const flags: u32 = if (log_dirty) KVM_MEM_LOG_DIRTY_PAGES else 0;
    if (mem_size <= PCI_MMIO_HOLE_START) {
        var reg = KvmUserspaceMemoryRegion{
            .slot = 0,
            .flags = flags,
            .guest_phys_addr = 0,
            .memory_size = mem_size,
            .userspace_addr = @intFromPtr(ram),
        };
        _ = try ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, @intFromPtr(&reg));
    } else {
        var reg0 = KvmUserspaceMemoryRegion{
            .slot = 0,
            .flags = flags,
            .guest_phys_addr = 0,
            .memory_size = PCI_MMIO_HOLE_START,
            .userspace_addr = @intFromPtr(ram),
        };
        _ = try ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, @intFromPtr(&reg0));
        var reg1 = KvmUserspaceMemoryRegion{
            .slot = 1,
            .flags = flags,
            .guest_phys_addr = PCI_MMIO_HOLE_END,
            .memory_size = mem_size - PCI_MMIO_HOLE_START,
            .userspace_addr = @intFromPtr(ram) + PCI_MMIO_HOLE_START,
        };
        _ = try ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, @intFromPtr(&reg1));
    }
}

pub fn setupCpuid(kvm_fd: i32, vcpu_fd: i32, vcpu_id: u32, num_vcpus: u32, nested: bool) !void {
    var cpuid: KvmCpuid2Buf = .{ .nent = 256 };
    _ = try ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, @intFromPtr(&cpuid));
    for (cpuid.entries[0..cpuid.nent]) |*e| {
        if (e.function == 1) {
            e.ebx = (e.ebx & 0x0000_ffff) | ((num_vcpus & 0xff) << 16) | ((vcpu_id & 0xff) << 24);
            e.ecx |= (1 << 31); // Hypervisor present
            if (!nested) {
                e.ecx &= ~(@as(u32, 1) << 5); // Hide Intel VMX unless nested=on
            }
        } else if (e.function == 0x8000_0001) {
            if (!nested) {
                e.ecx &= ~(@as(u32, 1) << 2); // Hide AMD SVM unless nested=on
            }
        } else if (e.function == 0xb or e.function == 0x1f) {
            e.edx = vcpu_id;
        }
    }
    _ = try ioctl(vcpu_fd, KVM_SET_CPUID2, @intFromPtr(&cpuid));
}

pub fn raiseIrqPulse(vm_fd: i32, irq: u32) void {
    var lvl = KvmIrqLevel{ .irq = irq, .level = 1 };
    _ = ioctlRaw(vm_fd, KVM_IRQ_LINE, @intFromPtr(&lvl));
    lvl.level = 0;
    _ = ioctlRaw(vm_fd, KVM_IRQ_LINE, @intFromPtr(&lvl));
}

pub const GuestMem = struct {
    base: [*]u8,
    size: u64,

    pub inline fn gpaToOff(self: GuestMem, gpa: u64, len: u64) ?u64 {
        @setRuntimeSafety(true);
        if (len > self.size) return null;
        if (gpa > std.math.maxInt(u64) - len) return null;
        if (gpa >= PCI_MMIO_HOLE_START and gpa < PCI_MMIO_HOLE_END) return null;
        if (gpa < PCI_MMIO_HOLE_START and gpa + len > PCI_MMIO_HOLE_START) return null;
        const off = if (gpa >= PCI_MMIO_HOLE_END) gpa - PCI_MMIO_HOLE_SIZE else gpa;
        if (off > self.size or len > self.size - off) return null;
        return off;
    }

    pub inline fn slice(self: GuestMem, gpa: u64, len: u64) ?[]u8 {
        const off = self.gpaToOff(gpa, len) orelse return null;
        return self.base[off .. off + len];
    }

    pub fn writeBytes(self: GuestMem, gpa: u64, data: []const u8) !void {
        const dst = self.slice(gpa, data.len) orelse return error.OutOfBounds;
        @memcpy(dst, data);
    }

    pub fn zeroRange(self: GuestMem, gpa: u64, len: u64) !void {
        const dst = self.slice(gpa, len) orelse return error.OutOfBounds;
        @memset(dst, 0);
    }

    pub fn writeInt(self: GuestMem, comptime T: type, gpa: u64, val: T) !void {
        const dst = self.slice(gpa, @sizeOf(T)) orelse return error.OutOfBounds;
        std.mem.writeInt(T, dst[0..@sizeOf(T)], val, .little);
    }

    pub fn readInt(self: GuestMem, comptime T: type, gpa: u64) ?T {
        const src = self.slice(gpa, @sizeOf(T)) orelse return null;
        return std.mem.readInt(T, src[0..@sizeOf(T)], .little);
    }
};

// Per-VM vCPU synchronization (SIGUSR1 kick + futex pause barrier + hotplug desired_vcpus)
pub const MAX_VCPUS = 128;

pub var g_vcpu_tids: [MAX_VCPUS]std.atomic.Value(i32) = [_]std.atomic.Value(i32){std.atomic.Value(i32).init(0)} ** MAX_VCPUS;
pub var g_vcpu_fds: [MAX_VCPUS]std.atomic.Value(i32) = [_]std.atomic.Value(i32){std.atomic.Value(i32).init(-1)} ** MAX_VCPUS;
pub var g_shutdown = std.atomic.Value(u32).init(0);
pub var g_paused = std.atomic.Value(u32).init(0);
pub var g_paused_count = std.atomic.Value(u32).init(0);
pub var g_num_vcpus = std.atomic.Value(u32).init(1);
pub var g_desired_vcpus = std.atomic.Value(u32).init(1);
pub var g_max_vcpus = std.atomic.Value(u32).init(1);

// Lock-free VMM telemetry counters exposed via GET /api/v1/vm.counters
pub var g_stat_vm_exits = std.atomic.Value(u64).init(0);
pub var g_stat_blk_reads = std.atomic.Value(u64).init(0);
pub var g_stat_blk_writes = std.atomic.Value(u64).init(0);
pub var g_stat_blk_read_bytes = std.atomic.Value(u64).init(0);
pub var g_stat_blk_write_bytes = std.atomic.Value(u64).init(0);
pub var g_stat_vsock_tx_bytes = std.atomic.Value(u64).init(0);
pub var g_stat_vsock_rx_bytes = std.atomic.Value(u64).init(0);
pub var g_stat_restores = std.atomic.Value(u64).init(0);

fn sigusr1Handler(_: i32) callconv(.C) void {}

fn sigtermHandler(_: i32) callconv(.C) void {
    requestShutdown();
}

pub fn vcpuSignalsInit(boot_vcpus: u32, max_vcpus: u32) void {
    g_shutdown.store(0, .release);
    g_paused.store(0, .release);
    g_paused_count.store(0, .release);
    g_num_vcpus.store(boot_vcpus, .release);
    g_desired_vcpus.store(boot_vcpus, .release);
    g_max_vcpus.store(max_vcpus, .release);
    for (&g_vcpu_tids) |*t| t.store(0, .release);
    for (&g_vcpu_fds) |*f| f.store(-1, .release);

    var sa: linux.Sigaction = .{
        .handler = .{ .handler = sigusr1Handler },
        .mask = linux.empty_sigset,
        .flags = 0, // No SA_RESTART so KVM_RUN returns EINTR
    };
    _ = linux.sigaction(linux.SIG.USR1, &sa, null);

    var sa_term: linux.Sigaction = .{
        .handler = .{ .handler = sigtermHandler },
        .mask = linux.empty_sigset,
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.TERM, &sa_term, null);
    _ = linux.sigaction(linux.SIG.INT, &sa_term, null);
}

pub fn vcpuRegisterSelf(vcpu_id: u32, vcpu_fd: i32) void {
    if (vcpu_id < MAX_VCPUS) {
        g_vcpu_tids[vcpu_id].store(linux.gettid(), .release);
        g_vcpu_fds[vcpu_id].store(vcpu_fd, .release);
    }
}

pub fn vcpuKickAll() void {
    const pid = linux.getpid();
    const n = @min(g_max_vcpus.load(.acquire), MAX_VCPUS);
    for (0..n) |i| {
        const tid = g_vcpu_tids[i].load(.acquire);
        if (tid > 0) {
            _ = linux.tgkill(pid, tid, linux.SIG.USR1);
        }
    }
}

const FUTEX_WAIT_PRIVATE: usize = 128;
const FUTEX_WAKE_PRIVATE: usize = 129;

fn futexWakeAll(addr: *std.atomic.Value(u32)) void {
    _ = linux.syscall3(.futex, @intFromPtr(&addr.raw), FUTEX_WAKE_PRIVATE, std.math.maxInt(i32));
}

fn futexWait(addr: *std.atomic.Value(u32), expected: u32) void {
    _ = linux.syscall4(.futex, @intFromPtr(&addr.raw), FUTEX_WAIT_PRIVATE, expected, 0);
}

fn futexWaitTimeout(addr: *std.atomic.Value(u32), expected: u32, nsec: isize) void {
    const ts = linux.timespec{ .sec = 0, .nsec = nsec };
    _ = linux.syscall4(.futex, @intFromPtr(&addr.raw), FUTEX_WAIT_PRIVATE, expected, @intFromPtr(&ts));
}

pub fn requestShutdown() void {
    g_shutdown.store(1, .release);
    futexWakeAll(&g_paused);
    futexWakeAll(&g_paused_count);
    futexWakeAll(&g_desired_vcpus);
    vcpuKickAll();
}

pub fn setPaused(paused: bool) void {
    g_paused.store(if (paused) 1 else 0, .release);
    if (paused) {
        vcpuKickAll();
    } else {
        futexWakeAll(&g_paused);
    }
}

pub fn vcpuEnterPauseBarrier() void {
    const prev = g_paused_count.fetchAdd(1, .acq_rel);
    if (prev + 1 >= g_num_vcpus.load(.acquire)) {
        futexWakeAll(&g_paused_count);
    }
    while (g_paused.load(.acquire) != 0 and g_shutdown.load(.acquire) == 0) {
        futexWait(&g_paused, 1);
    }
    _ = g_paused_count.fetchSub(1, .acq_rel);
}

pub fn waitAllVcpusPaused(timeout_ms: u64) bool {
    const n = g_num_vcpus.load(.acquire);
    const start = std.time.nanoTimestamp();
    while (true) {
        const cur = g_paused_count.load(.acquire);
        if (cur >= n) return true;
        vcpuKickAll();
        futexWaitTimeout(&g_paused_count, cur, 200_000);
        const elapsed_ms = @divTrunc(std.time.nanoTimestamp() - start, 1_000_000);
        if (elapsed_ms >= @as(i128, timeout_ms)) return false;
    }
}

pub fn vcpuSetDesired(desired: u32) void {
    const max_v = g_max_vcpus.load(.acquire);
    const clamped = std.math.clamp(desired, 1, max_v);
    g_desired_vcpus.store(clamped, .release);
    g_num_vcpus.store(clamped, .release);
    futexWakeAll(&g_desired_vcpus);
}

pub fn vcpuWaitOnline(vcpu_id: u32) bool {
    while (true) {
        if (g_shutdown.load(.acquire) != 0) return false;
        const cur = g_desired_vcpus.load(.acquire);
        if (vcpu_id < cur) return true;
        futexWait(&g_desired_vcpus, cur);
    }
}

test "KVM ABI struct sizes and GuestMem bounds/PCI-hole checks" {
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(KvmUserspaceMemoryRegion));
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(KvmSegment));
    try std.testing.expectEqual(@as(usize, 16), @sizeOf(KvmDtable));
    try std.testing.expectEqual(@as(usize, 312), @sizeOf(KvmSregs));
    try std.testing.expectEqual(@as(usize, 144), @sizeOf(KvmRegs));

    var dummy: [4096]u8 = undefined;
    const gm = GuestMem{ .base = &dummy, .size = 4 * 1024 * 1024 * 1024 };
    try std.testing.expectEqual(@as(?u64, 0x1000), gm.gpaToOff(0x1000, 4096));
    try std.testing.expectEqual(@as(?u64, null), gm.gpaToOff(0xc000_0000, 4096));
    try std.testing.expectEqual(@as(?u64, null), gm.gpaToOff(0xbfff_f000, 8192));
    try std.testing.expectEqual(@as(?u64, null), gm.gpaToOff(std.math.maxInt(u64) - 8, 16));
    try std.testing.expectEqual(@as(?u64, 0xc000_0000), gm.gpaToOff(0x1_0000_0000, 4096));
}
