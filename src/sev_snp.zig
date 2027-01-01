const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");

// Linux KVM AMD SEV-SNP UAPI constants (x86_64)
pub const KVM_X86_SNP_VM: u64 = 4;
pub const KVM_CREATE_GUEST_MEMFD: u32 = 0xc020aed4;
pub const KVM_SET_USER_MEMORY_REGION2: u32 = 0x40a0ae49;
pub const KVM_SET_MEMORY_ATTRIBUTES: u32 = 0x4020aed2;
pub const KVM_MEMORY_ENCRYPT_OP: u32 = 0xc008aeba;
pub const KVM_EXIT_MEMORY_FAULT: u32 = 39;

pub const KVM_MEM_GUEST_MEMFD: u32 = 1 << 2;
pub const KVM_MEMORY_ATTRIBUTE_PRIVATE: u64 = 1 << 3;

const KVM_SEV_INIT2: u32 = 22;
const KVM_SEV_SNP_LAUNCH_START: u32 = 23;
const KVM_SEV_SNP_LAUNCH_UPDATE: u32 = 24;
const KVM_SEV_SNP_LAUNCH_FINISH: u32 = 25;

// SNP page types for KVM_SEV_SNP_LAUNCH_UPDATE
pub const KVM_SEV_SNP_PAGE_TYPE_NORMAL: u8 = 1;
pub const KVM_SEV_SNP_PAGE_TYPE_ZERO: u8 = 3;
pub const KVM_SEV_SNP_PAGE_TYPE_UNMEASURED: u8 = 4;
pub const KVM_SEV_SNP_PAGE_TYPE_SECRETS: u8 = 5;
pub const KVM_SEV_SNP_PAGE_TYPE_CPUID: u8 = 6;

pub const KvmCreateGuestMemfd = extern struct {
    size: u64,
    flags: u64 = 0,
    reserved: [2]u64 = .{ 0, 0 },
};

pub const KvmUserspaceMemoryRegion2 = extern struct {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
    guest_memfd_offset: u64 = 0,
    guest_memfd: u32 = 0,
    pad1: u32 = 0,
    pad2: [14]u64 = .{0} ** 14,
};

pub const KvmMemoryAttributes = extern struct {
    address: u64,
    size: u64,
    attributes: u64,
    flags: u64 = 0,
};

pub const KvmSevCmd = extern struct {
    id: u32,
    pad0: u32 = 0,
    data: u64,
    err: u32 = 0,
    sev_fd: u32,
};

pub const KvmSevInit = extern struct {
    vmsa_features: u64 = 0,
    flags: u32 = 0,
    ghcb_version: u16 = 0,
    pad1: u16 = 0,
    pad2: [8]u32 = .{0} ** 8,
};

pub const KvmSevSnpLaunchStart = extern struct {
    policy: u64,
    ma_uaddr: u64 = 0,
    ma_en: u8 = 0,
    imi_en: u8 = 0,
    gosvw: [16]u8 = .{0} ** 16,
    pad: [6]u8 = .{0} ** 6,
};

pub const KvmSevSnpLaunchUpdate = extern struct {
    gfn_start: u64,
    uaddr: u64,
    len: u64,
    page_type: u8,
    pad0: u8 = 0,
    pad1: u16 = 0,
    pad2: u32 = 0,
};

pub const KvmSevSnpLaunchFinish = extern struct {
    id_block_uaddr: u64 = 0,
    id_auth_uaddr: u64 = 0,
    id_block_en: u8 = 0,
    auth_key_en: u8 = 0,
    vcek_disabled: u8 = 0,
    host_data: [32]u8 = .{0} ** 32,
    pad: [3]u8 = .{0} ** 3,
    flags: u16 = 0,
};

// IGVM v1/v2 binary format definitions
const IGVM_MAGIC = "IGVM";
const IGVM_VHT_SUPPORTED_PLATFORM: u32 = 0x0001;
const IGVM_VHT_PARAMETER_AREA: u32 = 0x0301;
const IGVM_VHT_PAGE_DATA: u32 = 0x0302;
const IGVM_VHT_PARAMETER_INSERT: u32 = 0x0303;
const IGVM_VHT_VP_CONTEXT: u32 = 0x0304;
const IGVM_VHT_MEMORY_MAP: u32 = 0x0307;
const IGVM_VHT_VP_COUNT_PARAMETER: u32 = 0x0308;

const IGVM_PAGE_DATA_TYPE_NORMAL: u16 = 0;
const IGVM_PAGE_DATA_TYPE_SECRETS: u16 = 1;
const IGVM_PAGE_DATA_TYPE_CPUID_DATA: u16 = 2;
const IGVM_PAGE_DATA_TYPE_CPUID_XF: u16 = 3;

const IGVM_PAGE_FLAG_IS_2MB: u32 = 1 << 0;
const IGVM_PAGE_FLAG_UNMEASURED: u32 = 1 << 1;
const IGVM_PAGE_FLAG_SHARED: u32 = 1 << 2;

pub const IgvmPageDirective = struct {
    gpa: u64,
    size: u64,
    file_offset: u32,
    snp_page_type: u8,
    shared: bool,
};

pub const IgvmParamArea = struct {
    index: u32,
    size: u64,
    gpa: ?u64 = null,
    mem_map_offset: ?u32 = null,
    vp_count_offset: ?u32 = null,
};

pub const IgvmParsed = struct {
    format_version: u32,
    pages: std.ArrayList(IgvmPageDirective),
    params: std.ArrayList(IgvmParamArea),
    vmsa_gpa: ?u64 = null,
    vmsa_file_offset: ?u32 = null,
    raw: []u8,

    pub fn deinit(self: *IgvmParsed, alloc: std.mem.Allocator) void {
        self.pages.deinit();
        self.params.deinit();
        alloc.free(self.raw);
    }
};

pub fn parseHostDataHex(hex: []const u8) ![32]u8 {
    if (hex.len != 64) return error.InvalidHostData;
    var out: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, hex);
    return out;
}

/// Parse an IGVM v1 or v2 firmware image (`stage0.igvm`) into SNP page directives,
/// parameter areas, and initial BSP VMSA context.
pub fn parseIgvmBytes(alloc: std.mem.Allocator, raw: []u8) !IgvmParsed {
    if (raw.len < 24 or !std.mem.eql(u8, raw[0..4], IGVM_MAGIC)) return error.InvalidIgvm;
    const fmt_ver = std.mem.readInt(u32, raw[4..8], .little);
    const min_off: u32 = switch (fmt_ver) {
        1 => 24,
        2 => 32,
        else => return error.InvalidIgvm,
    };
    const vh_off = std.mem.readInt(u32, raw[8..12], .little);
    const vh_size = std.mem.readInt(u32, raw[12..16], .little);
    const total_size = std.mem.readInt(u32, raw[16..20], .little);
    if (vh_off < min_off or (vh_off & 7) != 0 or total_size != raw.len) return error.InvalidIgvm;
    const vh_end = std.math.add(u32, vh_off, vh_size) catch return error.InvalidIgvm;
    if (vh_end > total_size) return error.InvalidIgvm;

    var parsed = IgvmParsed{
        .format_version = fmt_ver,
        .pages = std.ArrayList(IgvmPageDirective).init(alloc),
        .params = std.ArrayList(IgvmParamArea).init(alloc),
        .raw = raw,
    };
    errdefer {
        parsed.pages.deinit();
        parsed.params.deinit();
    }

    var off: usize = vh_off;
    while (off + 8 <= vh_end) {
        const typ = std.mem.readInt(u32, raw[off..][0..4], .little);
        const hlen = std.mem.readInt(u32, raw[off + 4 ..][0..4], .little);
        const body_off = off + 8;
        if (body_off + hlen > vh_end) return error.InvalidIgvm;
        const body = raw[body_off .. body_off + hlen];

        switch (typ) {
            IGVM_VHT_PARAMETER_AREA => if (body.len >= 16) {
                const sz = std.mem.readInt(u64, body[0..8], .little);
                const idx = std.mem.readInt(u32, body[8..12], .little);
                try parsed.params.append(.{ .index = idx, .size = sz });
            },
            IGVM_VHT_PAGE_DATA => if (body.len >= 24) {
                const gpa = std.mem.readInt(u64, body[0..8], .little);
                const flags = std.mem.readInt(u32, body[12..16], .little);
                const dtype = std.mem.readInt(u16, body[16..18], .little);
                const foff = std.mem.readInt(u32, body[20..24], .little);
                const psize: u64 = if ((flags & IGVM_PAGE_FLAG_IS_2MB) != 0) 2 * 1024 * 1024 else 4096;
                const snp_type: u8 = if ((flags & IGVM_PAGE_FLAG_UNMEASURED) != 0)
                    KVM_SEV_SNP_PAGE_TYPE_UNMEASURED
                else switch (dtype) {
                    IGVM_PAGE_DATA_TYPE_SECRETS => KVM_SEV_SNP_PAGE_TYPE_SECRETS,
                    IGVM_PAGE_DATA_TYPE_CPUID_DATA, IGVM_PAGE_DATA_TYPE_CPUID_XF => KVM_SEV_SNP_PAGE_TYPE_CPUID,
                    else => if (foff == 0) KVM_SEV_SNP_PAGE_TYPE_ZERO else KVM_SEV_SNP_PAGE_TYPE_NORMAL,
                };
                try parsed.pages.append(.{
                    .gpa = gpa,
                    .size = psize,
                    .file_offset = foff,
                    .snp_page_type = snp_type,
                    .shared = (flags & IGVM_PAGE_FLAG_SHARED) != 0,
                });
            },
            IGVM_VHT_PARAMETER_INSERT => if (body.len >= 16) {
                const gpa = std.mem.readInt(u64, body[0..8], .little);
                const idx = std.mem.readInt(u32, body[8..12], .little);
                for (parsed.params.items) |*p| {
                    if (p.index == idx) p.gpa = gpa;
                }
            },
            IGVM_VHT_VP_CONTEXT => if (body.len >= 20) {
                const gpa = std.mem.readInt(u64, body[0..8], .little);
                const foff = std.mem.readInt(u32, body[12..16], .little);
                const vp_idx = std.mem.readInt(u16, body[16..18], .little);
                if (vp_idx == 0) {
                    parsed.vmsa_gpa = gpa;
                    parsed.vmsa_file_offset = foff;
                }
            },
            IGVM_VHT_MEMORY_MAP => if (body.len >= 8) {
                const idx = std.mem.readInt(u32, body[0..4], .little);
                const boff = std.mem.readInt(u32, body[4..8], .little);
                for (parsed.params.items) |*p| {
                    if (p.index == idx) p.mem_map_offset = boff;
                }
            },
            IGVM_VHT_VP_COUNT_PARAMETER => if (body.len >= 8) {
                const idx = std.mem.readInt(u32, body[0..4], .little);
                const boff = std.mem.readInt(u32, body[4..8], .little);
                for (parsed.params.items) |*p| {
                    if (p.index == idx) p.vp_count_offset = boff;
                }
            },
            IGVM_VHT_SUPPORTED_PLATFORM => {},
            else => {},
        }
        const aligned = (hlen + 7) & ~@as(u32, 7);
        off = body_off + aligned;
    }

    return parsed;
}

pub fn loadIgvmFile(alloc: std.mem.Allocator, path: []const u8) !IgvmParsed {
    const f = try std.fs.cwd().openFile(path, .{});
    defer f.close();
    const raw = try f.readToEndAlloc(alloc, 64 * 1024 * 1024);
    errdefer alloc.free(raw);
    return parseIgvmBytes(alloc, raw);
}

pub fn setMemoryPrivate(vm_fd: i32, gpa: u64, size: u64, private: bool) !void {
    var attr = KvmMemoryAttributes{
        .address = gpa,
        .size = size,
        .attributes = if (private) KVM_MEMORY_ATTRIBUTE_PRIVATE else 0,
    };
    _ = try kvm.ioctl(vm_fd, KVM_SET_MEMORY_ATTRIBUTES, @intFromPtr(&attr));
}

pub fn registerSnpGuestMemory(vm_fd: i32, ram_ptr: [*]u8, mem_size: u64) !i32 {
    var gmf = KvmCreateGuestMemfd{ .size = mem_size };
    const gmem_fd: i32 = @intCast(try kvm.ioctl(vm_fd, KVM_CREATE_GUEST_MEMFD, @intFromPtr(&gmf)));
    errdefer posix.close(gmem_fd);

    const low_size = @min(mem_size, kvm.PCI_MMIO_HOLE_START);
    var r0 = KvmUserspaceMemoryRegion2{
        .slot = 0,
        .flags = KVM_MEM_GUEST_MEMFD,
        .guest_phys_addr = 0,
        .memory_size = low_size,
        .userspace_addr = @intFromPtr(ram_ptr),
        .guest_memfd_offset = 0,
        .guest_memfd = @intCast(gmem_fd),
    };
    _ = try kvm.ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION2, @intFromPtr(&r0));
    try setMemoryPrivate(vm_fd, 0, low_size, true);

    if (mem_size > kvm.PCI_MMIO_HOLE_START) {
        const high_size = mem_size - kvm.PCI_MMIO_HOLE_START;
        var r1 = KvmUserspaceMemoryRegion2{
            .slot = 1,
            .flags = KVM_MEM_GUEST_MEMFD,
            .guest_phys_addr = kvm.PCI_MMIO_HOLE_END,
            .memory_size = high_size,
            .userspace_addr = @intFromPtr(ram_ptr) + low_size,
            .guest_memfd_offset = low_size,
            .guest_memfd = @intCast(gmem_fd),
        };
        _ = try kvm.ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION2, @intFromPtr(&r1));
        try setMemoryPrivate(vm_fd, kvm.PCI_MMIO_HOLE_END, high_size, true);
    }
    return gmem_fd;
}

fn sevCmd(vm_fd: i32, sev_fd: i32, id: u32, data_ptr: u64) !void {
    var cmd = KvmSevCmd{
        .id = id,
        .data = data_ptr,
        .sev_fd = @intCast(sev_fd),
    };
    _ = try kvm.ioctl(vm_fd, KVM_MEMORY_ENCRYPT_OP, @intFromPtr(&cmd));
    if (cmd.err != 0) return error.SevFirmwareError;
}

pub const IGVM_MEMORY_MAP_ENTRY_SIZE: usize = 24;
pub const IGVM_MEMORY_MAP_TYPE_MEMORY: u16 = 0;

fn writeIgvmMemMapEntry(dst: []u8, start_pfn: u64, num_pages: u64, entry_type: u16) void {
    std.mem.writeInt(u64, dst[0..8], start_pfn, .little);
    std.mem.writeInt(u64, dst[8..16], num_pages, .little);
    std.mem.writeInt(u16, dst[16..18], entry_type, .little);
    std.mem.writeInt(u16, dst[18..20], 0, .little); // flags
    std.mem.writeInt(u32, dst[20..24], 0, .little); // reserved
}

/// Phase 1 of AMD SEV-SNP measured launch (BEFORE vCPU creation):
///   KVM_SEV_INIT2 -> KVM_SEV_SNP_LAUNCH_START -> KVM_SEV_SNP_LAUNCH_UPDATE (IGVM params + pages).
/// Caller MUST create all vCPUs, apply IGVM VP_CONTEXT, and call `finishSevSnpLaunch(vm_fd, sev_fd, host_data)`.
pub fn beginSevSnpLaunch(
    vm_fd: i32,
    mem: kvm.GuestMem,
    igvm: *const IgvmParsed,
    num_vcpus: u32,
) !i32 {
    const sev_fd = try posix.open("/dev/sev", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
    errdefer posix.close(sev_fd);

    var init2 = KvmSevInit{};
    try sevCmd(vm_fd, sev_fd, KVM_SEV_INIT2, @intFromPtr(&init2));

    // Standard SNP policy: SMT=1, reserved1=1, debug=0, migrate_ma=0 (0x30000)
    var start = KvmSevSnpLaunchStart{ .policy = 0x30000 };
    try sevCmd(vm_fd, sev_fd, KVM_SEV_SNP_LAUNCH_START, @intFromPtr(&start));

    // Populate IGVM parameter areas (24-byte IGVM_VHS_MEMORY_MAP_ENTRY + VP count) into guest RAM
    for (igvm.params.items) |p| {
        const gpa = p.gpa orelse continue;
        const dst = mem.slice(gpa, p.size) orelse continue;
        @memset(dst, 0);
        if (p.vp_count_offset) |voff| {
            if (voff + 4 <= dst.len) std.mem.writeInt(u32, dst[voff..][0..4], num_vcpus, .little);
        }
        if (p.mem_map_offset) |moff| {
            const low_end = @min(mem.size, kvm.PCI_MMIO_HOLE_START);
            if (moff + IGVM_MEMORY_MAP_ENTRY_SIZE <= dst.len) {
                writeIgvmMemMapEntry(dst[moff .. moff + IGVM_MEMORY_MAP_ENTRY_SIZE], 0, low_end / 4096, IGVM_MEMORY_MAP_TYPE_MEMORY);
            }
            if (mem.size > kvm.PCI_MMIO_HOLE_START and moff + 2 * IGVM_MEMORY_MAP_ENTRY_SIZE <= dst.len) {
                const high_pages = (mem.size - kvm.PCI_MMIO_HOLE_START) / 4096;
                writeIgvmMemMapEntry(
                    dst[moff + IGVM_MEMORY_MAP_ENTRY_SIZE .. moff + 2 * IGVM_MEMORY_MAP_ENTRY_SIZE],
                    kvm.PCI_MMIO_HOLE_END / 4096,
                    high_pages,
                    IGVM_MEMORY_MAP_TYPE_MEMORY,
                );
            }
        }
        var upd = KvmSevSnpLaunchUpdate{
            .gfn_start = gpa / 4096,
            .uaddr = @intFromPtr(dst.ptr),
            .len = p.size,
            .page_type = KVM_SEV_SNP_PAGE_TYPE_UNMEASURED,
        };
        try sevCmd(vm_fd, sev_fd, KVM_SEV_SNP_LAUNCH_UPDATE, @intFromPtr(&upd));
    }

    // Measure/populate IGVM page directives
    for (igvm.pages.items) |pg| {
        if (pg.shared) {
            setMemoryPrivate(vm_fd, pg.gpa, pg.size, false) catch {};
            continue;
        }
        const dst = mem.slice(pg.gpa, pg.size) orelse continue;
        if (pg.file_offset > 0 and @as(usize, pg.file_offset) + @as(usize, @intCast(pg.size)) <= igvm.raw.len) {
            @memcpy(dst, igvm.raw[pg.file_offset .. pg.file_offset + @as(usize, @intCast(pg.size))]);
        } else {
            @memset(dst, 0);
        }
        var upd = KvmSevSnpLaunchUpdate{
            .gfn_start = pg.gpa / 4096,
            .uaddr = @intFromPtr(dst.ptr),
            .len = pg.size,
            .page_type = pg.snp_page_type,
        };
        try sevCmd(vm_fd, sev_fd, KVM_SEV_SNP_LAUNCH_UPDATE, @intFromPtr(&upd));
    }

    return sev_fd;
}

/// Apply IGVM VP_CONTEXT (VMSA reset RIP/CS/CR0/CR4/EFER) to BSP vCPU 0 before SNP_LAUNCH_FINISH.
pub fn applyVpContextToVcpu(vcpu_fd: i32, igvm: *const IgvmParsed) void {
    const foff = igvm.vmsa_file_offset orelse return;
    // Standard AMD SEV-ES/SNP VMSA is 4096 bytes; RIP is at offset 0x178, CR0 at 0x158, EFER at 0x0d0.
    if (@as(usize, foff) + 0x200 > igvm.raw.len) return;
    const vmsa = igvm.raw[foff .. foff + 0x200];
    var regs: kvm.KvmRegs = .{};
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_GET_REGS, @intFromPtr(&regs));
    regs.rip = std.mem.readInt(u64, vmsa[0x178..0x180], .little);
    regs.rsp = std.mem.readInt(u64, vmsa[0x1d8..0x1e0], .little);
    regs.rflags = std.mem.readInt(u64, vmsa[0x170..0x178], .little);
    if (regs.rflags == 0) regs.rflags = 0x2;
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_REGS, @intFromPtr(&regs));

    var sregs: kvm.KvmSregs = .{};
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_GET_SREGS, @intFromPtr(&sregs));
    const efer = std.mem.readInt(u64, vmsa[0x0d0..0x0d8], .little);
    const cr4 = std.mem.readInt(u64, vmsa[0x148..0x150], .little);
    const cr3 = std.mem.readInt(u64, vmsa[0x150..0x158], .little);
    const cr0 = std.mem.readInt(u64, vmsa[0x158..0x160], .little);
    if (cr0 != 0) sregs.cr0 = cr0;
    if (cr3 != 0) sregs.cr3 = cr3;
    if (cr4 != 0) sregs.cr4 = cr4;
    if (efer != 0) sregs.efer = efer;
    _ = kvm.ioctlRaw(vcpu_fd, kvm.KVM_SET_SREGS, @intFromPtr(&sregs));
}

/// Phase 2 of AMD SEV-SNP measured launch (AFTER all vCPUs are created and VMSA state is set):
///   KVM_SEV_SNP_LAUNCH_FINISH (locks measurement + host_data across all vCPU VMSAs).
pub fn finishSevSnpLaunch(vm_fd: i32, sev_fd: i32, host_data: [32]u8) !void {
    defer posix.close(sev_fd);
    var fin = KvmSevSnpLaunchFinish{ .host_data = host_data };
    try sevCmd(vm_fd, sev_fd, KVM_SEV_SNP_LAUNCH_FINISH, @intFromPtr(&fin));
}

/// Convenience wrapper for single-shot launch (non-vCPU tests).
pub fn launchSevSnpVm(
    vm_fd: i32,
    mem: kvm.GuestMem,
    igvm: *const IgvmParsed,
    num_vcpus: u32,
    host_data: [32]u8,
) !void {
    const sev_fd = try beginSevSnpLaunch(vm_fd, mem, igvm, num_vcpus);
    try finishSevSnpLaunch(vm_fd, sev_fd, host_data);
}

test "KVM SEV-SNP ABI struct sizes match Linux x86_64 UAPI" {
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(KvmCreateGuestMemfd));
    try std.testing.expectEqual(@as(usize, 160), @sizeOf(KvmUserspaceMemoryRegion2));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(KvmMemoryAttributes));
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(KvmSevCmd));
    try std.testing.expectEqual(@as(usize, 48), @sizeOf(KvmSevInit));
    try std.testing.expectEqual(@as(usize, 40), @sizeOf(KvmSevSnpLaunchStart));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(KvmSevSnpLaunchUpdate));
    try std.testing.expectEqual(@as(usize, 56), @sizeOf(KvmSevSnpLaunchFinish));
}

test "parseHostDataHex and IGVM v2 directive parsing" {
    const hd = try parseHostDataHex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    try std.testing.expectEqual(@as(u8, 0x01), hd[0]);
    try std.testing.expectEqual(@as(u8, 0xef), hd[31]);
    try std.testing.expectError(error.InvalidHostData, parseHostDataHex("deadbeef"));

    // Build a minimal valid IGVM v2 image with 1 PAGE_DATA directive + 1 PARAMETER_AREA + 1 PARAMETER_INSERT
    const total_len: usize = 32 + (8 + 24) + (8 + 16) + (8 + 16);
    var raw = try std.testing.allocator.alloc(u8, total_len);
    @memset(raw, 0);
    @memcpy(raw[0..4], "IGVM");
    std.mem.writeInt(u32, raw[4..8], 2, .little); // format_version = 2
    std.mem.writeInt(u32, raw[8..12], 32, .little); // variable_header_offset
    std.mem.writeInt(u32, raw[12..16], @intCast(total_len - 32), .little);
    std.mem.writeInt(u32, raw[16..20], @intCast(total_len), .little);

    // PAGE_DATA at offset 32 (body 24 bytes)
    var off: usize = 32;
    std.mem.writeInt(u32, raw[off..][0..4], IGVM_VHT_PAGE_DATA, .little);
    std.mem.writeInt(u32, raw[off + 4 ..][0..4], 24, .little);
    std.mem.writeInt(u64, raw[off + 8 ..][0..8], 0x100000, .little); // gpa
    std.mem.writeInt(u16, raw[off + 24 ..][0..2], IGVM_PAGE_DATA_TYPE_SECRETS, .little);
    off += 32;

    // PARAMETER_AREA (body 16 bytes)
    std.mem.writeInt(u32, raw[off..][0..4], IGVM_VHT_PARAMETER_AREA, .little);
    std.mem.writeInt(u32, raw[off + 4 ..][0..4], 16, .little);
    std.mem.writeInt(u64, raw[off + 8 ..][0..8], 4096, .little);
    std.mem.writeInt(u32, raw[off + 16 ..][0..4], 7, .little);
    off += 24;

    // PARAMETER_INSERT (body 16 bytes)
    std.mem.writeInt(u32, raw[off..][0..4], IGVM_VHT_PARAMETER_INSERT, .little);
    std.mem.writeInt(u32, raw[off + 4 ..][0..4], 16, .little);
    std.mem.writeInt(u64, raw[off + 8 ..][0..8], 0x200000, .little);
    std.mem.writeInt(u32, raw[off + 16 ..][0..4], 7, .little);

    var parsed = try parseIgvmBytes(std.testing.allocator, raw);
    defer parsed.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u32, 2), parsed.format_version);
    try std.testing.expectEqual(@as(usize, 1), parsed.pages.items.len);
    try std.testing.expectEqual(@as(u64, 0x100000), parsed.pages.items[0].gpa);
    try std.testing.expectEqual(KVM_SEV_SNP_PAGE_TYPE_SECRETS, parsed.pages.items[0].snp_page_type);
    try std.testing.expectEqual(@as(?u64, 0x200000), parsed.params.items[0].gpa);
}
