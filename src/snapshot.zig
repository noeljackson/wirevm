const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");
const uffd_mod = @import("uffd.zig");

const ZHV4_MAGIC: [4]u8 = .{ 'Z', 'H', 'V', '4' };

const SAVED_MSRS = [_]u32{
    0x10,       0x174,      0x175,      0x176,
    0x277,      0x2ff,      0xc0000081, 0xc0000082,
    0xc0000083, 0xc0000084, 0xc0000100, 0xc0000101,
    0xc0000102, 0xc0000103, 0x4b564d00, 0x4b564d01,
    0x4b564d02, 0x4b564d04, 0x4b564d05,
};

pub const MAX_SNAP_SLOTS = 16;

pub const VqSnap = extern struct {
    size: u16 = 0,
    next_avail: u16 = 0,
    next_used: u16 = 0,
    ready: u16 = 0,
    desc_gpa: u64 = 0,
    avail_gpa: u64 = 0,
    used_gpa: u64 = 0,
};

pub const SlotSnap = extern struct {
    device_id: u32 = 0,
    device_features_sel: u32 = 0,
    driver_features_sel: u32 = 0,
    queue_sel: u32 = 0,
    driver_features: u64 = 0,
    interrupt_status: u32 = 0,
    status: u32 = 0,
    config_gen: u32 = 0,
    pad: u32 = 0,
    vqs: [3]VqSnap = .{ .{}, .{}, .{} },
};

pub const VmStateHeader = extern struct {
    magic: [4]u8 = ZHV4_MAGIC,
    num_vcpus: u32 = 1,
    irqchip_pic0: [520]u8 = .{0} ** 520,
    irqchip_pic1: [520]u8 = .{0} ** 520,
    irqchip_ioapic: [520]u8 = .{0} ** 520,
    pit2: [112]u8 = .{0} ** 112,
    clock: kvm.KvmClockData = .{},
    slots: [MAX_SNAP_SLOTS]SlotSnap = .{SlotSnap{}} ** MAX_SNAP_SLOTS,
};

pub const VcpuSnapshot = extern struct {
    regs: kvm.KvmRegs = .{},
    sregs: kvm.KvmSregs = .{},
    lapic: [1024]u8 = .{0} ** 1024,
    xsave: [4096]u8 = .{0} ** 4096,
    xcrs: [392]u8 = .{0} ** 392,
    mp_state: kvm.KvmMpState = .{},
    vcpu_events: [64]u8 = .{0} ** 64,
    debugregs: [128]u8 = .{0} ** 128,
    tsc_khz: u32 = 0,
    has_cpuid: u32 = 0,
    cpuid: kvm.KvmCpuid2Buf = .{ .nent = 0 },
    msr_vals: [SAVED_MSRS.len]u64 = .{0} ** SAVED_MSRS.len,
};

const KvmMsrsBuf = extern struct {
    nmsrs: u32 = SAVED_MSRS.len,
    pad: u32 = 0,
    entries: [SAVED_MSRS.len]kvm.KvmMsrEntry = undefined,
};

pub const LoadedSnapshot = struct {
    hdr: VmStateHeader = .{},
    vcpus: [kvm.MAX_VCPUS]VcpuSnapshot = undefined,
    loaded: bool = false,
};

pub var g_loaded: LoadedSnapshot = .{};
pub var g_snap_slots: [MAX_SNAP_SLOTS]SlotSnap = .{SlotSnap{}} ** MAX_SNAP_SLOTS;
var g_last_snap_path: [256]u8 = .{0} ** 256;
var g_last_snap_len: usize = 0;

// Warm template mmap cache for sub-40us prewarmed restores
var g_cached_path: [256]u8 = .{0} ** 256;
var g_cached_path_len: usize = 0;
var g_cached_base: ?[*]const u8 = null;
var g_cached_len: usize = 0;
var g_cached_mem_fd: i32 = -1;

pub fn clearSnapSlots() void {
    g_snap_slots = .{SlotSnap{}} ** MAX_SNAP_SLOTS;
}

pub fn serializeStateToBuffer(out: *std.ArrayList(u8), vm_fd: i32, num_vcpus: u32) !void {
    var hdr = VmStateHeader{ .num_vcpus = num_vcpus, .slots = g_snap_slots };
    std.mem.writeInt(u32, hdr.irqchip_pic0[0..4], 0, .little);
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_IRQCHIP, @intFromPtr(&hdr.irqchip_pic0));
    std.mem.writeInt(u32, hdr.irqchip_pic1[0..4], 1, .little);
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_IRQCHIP, @intFromPtr(&hdr.irqchip_pic1));
    std.mem.writeInt(u32, hdr.irqchip_ioapic[0..4], 2, .little);
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_IRQCHIP, @intFromPtr(&hdr.irqchip_ioapic));
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_PIT2, @intFromPtr(&hdr.pit2));
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_CLOCK, @intFromPtr(&hdr.clock));
    try out.appendSlice(std.mem.asBytes(&hdr));

    for (0..num_vcpus) |i| {
        const vfd = kvm.g_vcpu_fds[i].load(.acquire);
        var vs = VcpuSnapshot{};
        if (vfd >= 0) {
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_REGS, @intFromPtr(&vs.regs));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_SREGS, @intFromPtr(&vs.sregs));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_LAPIC, @intFromPtr(&vs.lapic));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_XSAVE, @intFromPtr(&vs.xsave));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_XCRS, @intFromPtr(&vs.xcrs));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_MP_STATE, @intFromPtr(&vs.mp_state));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_VCPU_EVENTS, @intFromPtr(&vs.vcpu_events));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_DEBUGREGS, @intFromPtr(&vs.debugregs));
            const tsc_r = kvm.ioctlRaw(vfd, kvm.KVM_GET_TSC_KHZ, 0);
            if (tsc_r > 0) vs.tsc_khz = @intCast(tsc_r);
            vs.cpuid.nent = 256;
            if (kvm.ioctlRaw(vfd, kvm.KVM_GET_CPUID2, @intFromPtr(&vs.cpuid)) == 0) {
                vs.has_cpuid = 1;
            }
            var msrs = KvmMsrsBuf{};
            for (SAVED_MSRS, 0..) |idx, m| msrs.entries[m] = .{ .index = idx };
            if (kvm.ioctlRaw(vfd, kvm.KVM_GET_MSRS, @intFromPtr(&msrs)) >= 0) {
                for (0..SAVED_MSRS.len) |m| vs.msr_vals[m] = msrs.entries[m].data;
            }
        }
        try out.appendSlice(std.mem.asBytes(&vs));
    }
}

pub fn loadStateFromSlice(bytes: []const u8) !u32 {
    @setRuntimeSafety(true);
    if (bytes.len < @sizeOf(VmStateHeader)) return error.InvalidSnapshot;
    const hdr = std.mem.bytesToValue(VmStateHeader, bytes[0..@sizeOf(VmStateHeader)]);
    if (!std.mem.eql(u8, &hdr.magic, &ZHV4_MAGIC)) return error.InvalidSnapshot;
    const n = hdr.num_vcpus;
    if (n == 0 or n > kvm.MAX_VCPUS) return error.InvalidSnapshot;
    const expected = @sizeOf(VmStateHeader) + @as(usize, n) * @sizeOf(VcpuSnapshot);
    if (bytes.len < expected) return error.InvalidSnapshot;
    g_loaded.hdr = hdr;
    g_snap_slots = hdr.slots;
    for (0..n) |i| {
        const off = @sizeOf(VmStateHeader) + i * @sizeOf(VcpuSnapshot);
        g_loaded.vcpus[i] = std.mem.bytesToValue(VcpuSnapshot, bytes[off .. off + @sizeOf(VcpuSnapshot)]);
    }
    g_loaded.loaded = true;
    return n;
}

pub fn saveStateFile(vm_fd: i32, num_vcpus: u32, path: []const u8) !void {
    var hdr = VmStateHeader{ .num_vcpus = num_vcpus, .slots = g_snap_slots };
    std.mem.writeInt(u32, hdr.irqchip_pic0[0..4], 0, .little);
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_IRQCHIP, @intFromPtr(&hdr.irqchip_pic0));
    std.mem.writeInt(u32, hdr.irqchip_pic1[0..4], 1, .little);
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_IRQCHIP, @intFromPtr(&hdr.irqchip_pic1));
    std.mem.writeInt(u32, hdr.irqchip_ioapic[0..4], 2, .little);
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_IRQCHIP, @intFromPtr(&hdr.irqchip_ioapic));
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_PIT2, @intFromPtr(&hdr.pit2));
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_CLOCK, @intFromPtr(&hdr.clock));

    const fd = try posix.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
    defer posix.close(fd);
    _ = try posix.write(fd, std.mem.asBytes(&hdr));

    for (0..num_vcpus) |i| {
        const vfd = kvm.g_vcpu_fds[i].load(.acquire);
        var vs = VcpuSnapshot{};
        if (vfd >= 0) {
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_REGS, @intFromPtr(&vs.regs));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_SREGS, @intFromPtr(&vs.sregs));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_LAPIC, @intFromPtr(&vs.lapic));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_XSAVE, @intFromPtr(&vs.xsave));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_XCRS, @intFromPtr(&vs.xcrs));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_MP_STATE, @intFromPtr(&vs.mp_state));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_VCPU_EVENTS, @intFromPtr(&vs.vcpu_events));
            _ = kvm.ioctlRaw(vfd, kvm.KVM_GET_DEBUGREGS, @intFromPtr(&vs.debugregs));
            const tsc_r = kvm.ioctlRaw(vfd, kvm.KVM_GET_TSC_KHZ, 0);
            if (tsc_r > 0) vs.tsc_khz = @intCast(tsc_r);
            vs.cpuid.nent = 256;
            if (kvm.ioctlRaw(vfd, kvm.KVM_GET_CPUID2, @intFromPtr(&vs.cpuid)) == 0) {
                vs.has_cpuid = 1;
            }
            var msrs = KvmMsrsBuf{};
            for (SAVED_MSRS, 0..) |idx, m| msrs.entries[m] = .{ .index = idx };
            if (kvm.ioctlRaw(vfd, kvm.KVM_GET_MSRS, @intFromPtr(&msrs)) >= 0) {
                for (0..SAVED_MSRS.len) |m| vs.msr_vals[m] = msrs.entries[m].data;
            }
        }
        _ = try posix.write(fd, std.mem.asBytes(&vs));
    }
}

fn openZ(path_z: [*:0]const u8, flags: posix.O, mode: posix.mode_t) !i32 {
    const r = linux.open(path_z, flags, mode);
    const err = linux.E.init(r);
    if (err != .SUCCESS) return posix.unexpectedErrno(err);
    return @intCast(r);
}

fn toPathZ(buf: *[256]u8, path: []const u8) ![*:0]const u8 {
    if (path.len >= buf.len) return error.NameTooLong;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;
    return @ptrCast(buf);
}

// Zero-copy mmap load of state.bin
pub fn loadStateFile(path: []const u8) !u32 {
    var pbuf: [256]u8 = undefined;
    const fd = try openZ(try toPathZ(&pbuf, path), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    defer posix.close(fd);
    const st = try posix.fstat(fd);
    const fsize: usize = @intCast(st.size);
    if (fsize < @sizeOf(VmStateHeader)) return error.InvalidSnapshot;

    const m = linux.mmap(null, fsize, linux.PROT.READ, .{ .TYPE = .PRIVATE }, fd, 0);
    if (linux.E.init(m) != .SUCCESS) return error.MmapFailed;
    const base: [*]const u8 = @ptrFromInt(m);
    defer _ = linux.munmap(base, fsize);

    const hdr_ptr: *const VmStateHeader = @ptrCast(@alignCast(base));
    if (!std.mem.eql(u8, &hdr_ptr.magic, &ZHV4_MAGIC)) return error.InvalidSnapshot;
    const n = hdr_ptr.num_vcpus;
    if (n == 0 or n > kvm.MAX_VCPUS) return error.InvalidSnapshot;
    const expected = @sizeOf(VmStateHeader) + @as(usize, n) * @sizeOf(VcpuSnapshot);
    if (fsize < expected) return error.InvalidSnapshot;

    g_loaded.hdr = hdr_ptr.*;
    g_snap_slots = hdr_ptr.slots;
    for (0..n) |i| {
        const off = @sizeOf(VmStateHeader) + i * @sizeOf(VcpuSnapshot);
        const vp: *const VcpuSnapshot = @ptrCast(@alignCast(base + off));
        g_loaded.vcpus[i] = vp.*;
    }
    g_loaded.loaded = true;
    return n;
}

fn applyVmStateFrom(vm_fd: i32, hdr: *const VmStateHeader) void {
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_SET_IRQCHIP, @intFromPtr(&hdr.irqchip_pic0));
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_SET_IRQCHIP, @intFromPtr(&hdr.irqchip_pic1));
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_SET_IRQCHIP, @intFromPtr(&hdr.irqchip_ioapic));
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_SET_PIT2, @intFromPtr(&hdr.pit2));
    var clk = hdr.clock;
    clk.flags = 0;
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_SET_CLOCK, @intFromPtr(&clk));
}

fn applyVcpuStateFrom(vcpu_fd: i32, vs: *const VcpuSnapshot) void {
    @setRuntimeSafety(true);
    if (vs.has_cpuid != 0 and vs.cpuid.nent > 0 and vs.cpuid.nent <= 256) {
        _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_CPUID2, @intFromPtr(&vs.cpuid));
    }
    if (vs.tsc_khz > 0) {
        _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_TSC_KHZ, vs.tsc_khz);
    }
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_SREGS, @intFromPtr(&vs.sregs));
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_REGS, @intFromPtr(&vs.regs));
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_LAPIC, @intFromPtr(&vs.lapic));
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_XSAVE, @intFromPtr(&vs.xsave));
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_XCRS, @intFromPtr(&vs.xcrs));
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_MP_STATE, @intFromPtr(&vs.mp_state));
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_VCPU_EVENTS, @intFromPtr(&vs.vcpu_events));
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_DEBUGREGS, @intFromPtr(&vs.debugregs));
    var msrs = KvmMsrsBuf{};
    for (SAVED_MSRS, 0..) |idx, m| {
        msrs.entries[m] = .{ .index = idx, .data = vs.msr_vals[m] };
    }
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_MSRS, @intFromPtr(&msrs));
}

pub fn applyVmState(vm_fd: i32) void {
    if (!g_loaded.loaded) return;
    applyVmStateFrom(vm_fd, &g_loaded.hdr);
}

pub fn applyVcpuState(vcpu_fd: i32, vcpu_id: u32) void {
    if (!g_loaded.loaded or vcpu_id >= g_loaded.hdr.num_vcpus) return;
    applyVcpuStateFrom(vcpu_fd, &g_loaded.vcpus[vcpu_id]);
}

fn pageIsNonZero(page: *const [4096]u8) bool {
    const words: *const [512]u64 = @ptrCast(@alignCast(page));
    var acc: u64 = 0;
    for (words) |w| acc |= w;
    return acc != 0;
}

var g_inc_bmap: [32768]u8 = .{0} ** 32768; // Covers up to 1 GiB RAM without heap alloc

const FICLONE: u32 = 0x40049409;

// Sparse + incremental KVM_GET_DIRTY_LOG + O(1) FICLONE reflink memory writer
pub fn writeMemorySparse(alloc: std.mem.Allocator, vm_fd: i32, memfd: i32, ram: [*]const u8, ram_size: u64, path: []const u8) !void {
    const is_incremental = g_last_snap_len == path.len and std.mem.eql(u8, g_last_snap_path[0..g_last_snap_len], path);
    if (!is_incremental and memfd >= 0) {
        var pbuf: [256]u8 = undefined;
        const dfd = openZ(try toPathZ(&pbuf, path), .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600) catch -1;
        if (dfd >= 0) {
            defer posix.close(dfd);
            if (kvm.ioctlRaw(dfd, FICLONE, @intCast(memfd)) == 0) return;
        }
    }
    if (is_incremental) {
        var pbuf: [256]u8 = undefined;
        const fd_opt = openZ(try toPathZ(&pbuf, path), .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0) catch null;
        if (fd_opt) |f| {
            defer posix.close(f);
            const num_pages: usize = @intCast(ram_size / 4096);
            const bmap_len = (num_pages + 7) / 8;
            const bmap = if (bmap_len <= g_inc_bmap.len) g_inc_bmap[0..bmap_len] else try alloc.alloc(u8, bmap_len);
            defer if (bmap_len > g_inc_bmap.len) alloc.free(bmap);
            @memset(bmap, 0);
            var dlog = kvm.KvmDirtyLog{ .slot = 0, .dirty_bitmap = bmap.ptr };
            if (kvm.ioctlRaw(vm_fd, kvm.KVM_GET_DIRTY_LOG, @intFromPtr(&dlog)) == 0) {
                var p: usize = 0;
                while (p < num_pages) {
                    if ((bmap[p >> 3] & (@as(u8, 1) << @intCast(p & 7))) != 0) {
                        const start = p;
                        while (p < num_pages and (bmap[p >> 3] & (@as(u8, 1) << @intCast(p & 7))) != 0) : (p += 1) {}
                        const off = start * 4096;
                        const len = (p - start) * 4096;
                        _ = posix.pwrite(f, ram[off .. off + len], off) catch {};
                    } else {
                        p += 1;
                    }
                }
                return;
            }
        }
    }

    const fd = try posix.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
    defer posix.close(fd);
    try posix.ftruncate(fd, ram_size);

    // Use mincore to skip untouched zero pages in O(1), then scan resident pages
    const num_pages: usize = @intCast(ram_size / 4096);
    const vec = try alloc.alloc(u8, num_pages);
    defer alloc.free(vec);
    const has_mincore = linux.E.init(linux.syscall3(.mincore, @intFromPtr(ram), @intCast(ram_size), @intFromPtr(vec.ptr))) == .SUCCESS;

    var p: usize = 0;
    while (p < num_pages) {
        const res = !has_mincore or (vec[p] & 1) != 0;
        if (res and pageIsNonZero(@ptrCast(@alignCast(ram + p * 4096)))) {
            const start = p;
            p += 1;
            while (p < num_pages) : (p += 1) {
                const r2 = !has_mincore or (vec[p] & 1) != 0;
                if (!r2 or !pageIsNonZero(@ptrCast(@alignCast(ram + p * 4096)))) break;
            }
            const off = start * 4096;
            const len = (p - start) * 4096;
            _ = try posix.pwrite(fd, ram[off .. off + len], off);
        } else {
            p += 1;
        }
    }

    // Drain initial dirty log so subsequent snapshots are strictly incremental
    const bmap = try alloc.alloc(u8, (num_pages + 7) / 8);
    defer alloc.free(bmap);
    var dlog = kvm.KvmDirtyLog{ .slot = 0, .dirty_bitmap = bmap.ptr };
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_DIRTY_LOG, @intFromPtr(&dlog));

    if (path.len <= g_last_snap_path.len) {
        @memcpy(g_last_snap_path[0..path.len], path);
        g_last_snap_len = path.len;
    }
}

pub fn mmapMemoryCow(path: []const u8, ram_size: u64) ![*]u8 {
    var pbuf: [256]u8 = undefined;
    const fd = try openZ(try toPathZ(&pbuf, path), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    defer posix.close(fd);
    const m = linux.mmap(null, @intCast(ram_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .PRIVATE }, fd, 0);
    if (linux.E.init(m) != .SUCCESS) return error.MmapFailed;
    const ptr: [*]u8 = @ptrFromInt(m);
    _ = linux.madvise(ptr, @intCast(ram_size), linux.MADV.DONTDUMP);
    return ptr;
}

// Zero-copy + template-cached prewarm restore (~30-45us on warm template pool)
pub fn prewarmRestoreNow(vm_fd: i32, num_vcpus: u32, ram: [*]u8, ram_size: u64, state_path: []const u8, mem_path: []const u8) !void {
    const is_cached = g_cached_base != null and g_cached_mem_fd >= 0 and
        g_cached_path_len == state_path.len and std.mem.eql(u8, g_cached_path[0..g_cached_path_len], state_path);

    var base: [*]const u8 = undefined;
    var mfd: i32 = -1;
    if (is_cached) {
        base = g_cached_base.?;
        mfd = g_cached_mem_fd;
    } else {
        if (g_cached_base) |old| _ = linux.munmap(old, g_cached_len);
        if (g_cached_mem_fd >= 0) posix.close(g_cached_mem_fd);
        g_cached_base = null;
        g_cached_mem_fd = -1;

        var sbuf: [256]u8 = undefined;
        var mbuf: [256]u8 = undefined;
        const sfd = try openZ(try toPathZ(&sbuf, state_path), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        defer posix.close(sfd);
        const st = try posix.fstat(sfd);
        const fsize: usize = @intCast(st.size);
        if (fsize < @sizeOf(VmStateHeader)) return error.InvalidSnapshot;

        const sm = linux.mmap(null, fsize, linux.PROT.READ, .{ .TYPE = .PRIVATE }, sfd, 0);
        if (linux.E.init(sm) != .SUCCESS) return error.MmapFailed;
        base = @ptrFromInt(sm);

        const hdr_check: *const VmStateHeader = @ptrCast(@alignCast(base));
        if (!std.mem.eql(u8, &hdr_check.magic, &ZHV4_MAGIC) or hdr_check.num_vcpus == 0 or hdr_check.num_vcpus > kvm.MAX_VCPUS or
            fsize < @sizeOf(VmStateHeader) + @as(usize, hdr_check.num_vcpus) * @sizeOf(VcpuSnapshot))
        {
            _ = linux.munmap(base, fsize);
            return error.InvalidSnapshot;
        }
        mfd = try openZ(try toPathZ(&mbuf, mem_path), .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);

        g_cached_base = base;
        g_cached_len = fsize;
        g_cached_mem_fd = mfd;
        if (state_path.len <= g_cached_path.len) {
            @memcpy(g_cached_path[0..state_path.len], state_path);
            g_cached_path_len = state_path.len;
        }
    }

    const hdr_ptr: *const VmStateHeader = @ptrCast(@alignCast(base));
    const mm = linux.mmap(ram, @intCast(ram_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .PRIVATE, .FIXED = true }, mfd, 0);
    if (linux.E.init(mm) != .SUCCESS) return error.MmapFailed;

    g_snap_slots = hdr_ptr.slots;
    applyVmStateFrom(vm_fd, hdr_ptr);
    _ = kvm.g_stat_restores.fetchAdd(1, .monotonic);
    const n = @min(num_vcpus, hdr_ptr.num_vcpus);
    for (0..n) |i| {
        const vfd = kvm.g_vcpu_fds[i].load(.acquire);
        if (vfd >= 0) {
            const vp: *const VcpuSnapshot = @ptrCast(@alignCast(base + @sizeOf(VmStateHeader) + i * @sizeOf(VcpuSnapshot)));
            applyVcpuStateFrom(vfd, vp);
        }
    }
}

// Zygote fork server: accepts "<snap_dir> <api_sock>\n", forks fresh isolated PID
pub fn zygoteWaitAndFork(zygote_sock: []const u8, out_buf: []u8) !usize {
    var sa: linux.Sigaction = .{ .handler = .{ .handler = linux.SIG.IGN }, .mask = linux.empty_sigset, .flags = 0 };
    _ = linux.sigaction(linux.SIG.CHLD, &sa, null);

    posix.unlink(zygote_sock) catch {};
    const lfd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    errdefer posix.close(lfd);
    var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = .{0} ** 108 };
    if (zygote_sock.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..zygote_sock.len], zygote_sock);
    try posix.bind(lfd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    try posix.listen(lfd, 32);

    while (true) {
        const cfd = posix.accept(lfd, null, null, posix.SOCK.CLOEXEC) catch continue;
        var line: [512]u8 = undefined;
        const n = posix.read(cfd, &line) catch {
            posix.close(cfd);
            continue;
        };
        if (n == 0) {
            posix.close(cfd);
            continue;
        }
        const pid = try posix.fork();
        if (pid == 0) {
            posix.close(cfd);
            posix.close(lfd);
            const clen = @min(n, out_buf.len);
            @memcpy(out_buf[0..clen], line[0..clen]);
            return clen;
        }
        var ok_buf: [64]u8 = undefined;
        const ok = std.fmt.bufPrint(&ok_buf, "OK {d}\n", .{pid}) catch "OK\n";
        _ = posix.write(cfd, ok) catch {};
        posix.close(cfd);
    }
}

// Real userfaultfd lazy-fetch pager with graceful CoW MAP_PRIVATE fallback
pub fn mmapMemoryUffdOrCow(path: []const u8, ram_size: u64) ![*]u8 {
    if (uffd_mod.UffdPager.start(std.heap.page_allocator, path, ram_size)) |res| {
        return res.ram;
    }
    return mmapMemoryCow(path, ram_size);
}
