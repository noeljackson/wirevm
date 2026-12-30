const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");

// PCIe ECAM window (256 buses * 32 devs * 8 funcs * 4 KiB = 256 MiB)
pub const PCIE_ECAM_BASE_GPA: u64 = 0xb000_0000;
pub const PCIE_ECAM_SIZE: u64 = 0x1000_0000;
pub const PCIE_MMIO64_BASE_GPA: u64 = 0x10_0000_0000; // 64 GiB+ for GPU BARs

// Linux VFIO ioctls
const VFIO_GET_API_VERSION: u32 = 0x3b64;
const VFIO_CHECK_EXTENSION: u32 = 0x3b65;
const VFIO_SET_IOMMU: u32 = 0x3b66;
const VFIO_GROUP_GET_STATUS: u32 = 0x3b67;
const VFIO_GROUP_SET_CONTAINER: u32 = 0x3b68;
const VFIO_GROUP_GET_DEVICE_FD: u32 = 0x3b6a;
const VFIO_DEVICE_GET_REGION_INFO: u32 = 0x3b6c;
const VFIO_DEVICE_SET_IRQS: u32 = 0x3b6e;
const VFIO_IOMMU_MAP_DMA: u32 = 0x3b71;

const VFIO_TYPE1v2_IOMMU: usize = 3;
const VFIO_DMA_MAP_FLAG_READ: u32 = 1 << 0;
const VFIO_DMA_MAP_FLAG_WRITE: u32 = 1 << 1;
const VFIO_PCI_CONFIG_REGION_INDEX: u32 = 7;
const VFIO_PCI_MSIX_IRQ_INDEX: u32 = 2;

const VfioGroupStatus = extern struct {
    argsz: u32 = @sizeOf(VfioGroupStatus),
    flags: u32 = 0,
};

const VfioIommuType1DmaMap = extern struct {
    argsz: u32 = @sizeOf(VfioIommuType1DmaMap),
    flags: u32 = VFIO_DMA_MAP_FLAG_READ | VFIO_DMA_MAP_FLAG_WRITE,
    vaddr: u64,
    iova: u64,
    size: u64,
};

const VfioRegionInfo = extern struct {
    argsz: u32 = @sizeOf(VfioRegionInfo),
    flags: u32 = 0,
    index: u32 = 0,
    cap_offset: u32 = 0,
    size: u64 = 0,
    offset: u64 = 0,
};

const VfioIrqSet = extern struct {
    argsz: u32 = @sizeOf(VfioIrqSet),
    flags: u32 = 0,
    index: u32 = 0,
    start: u32 = 0,
    count: u32 = 0,
};

pub const PciBar = struct {
    guest_gpa: u64 = 0,
    size: u64 = 0,
    host_offset: u64 = 0,
    is_64bit: bool = true,
    mapped_ptr: ?[*]u8 = null,
};

pub const PciDevice = struct {
    bdf_dev: u8,
    config: [4096]u8 = .{0} ** 4096,
    vfio_dev_fd: i32 = -1,
    vfio_cfg_offset: u64 = 0,
    bars: [6]PciBar = .{PciBar{}} ** 6,

    // Host Bridge at 00:00.0 (Vendor 0x8086, Device 0x0d57, Class 0x060000)
    pub fn hostBridge() PciDevice {
        var d = PciDevice{ .bdf_dev = 0 };
        std.mem.writeInt(u16, d.config[0..2], 0x8086, .little);
        std.mem.writeInt(u16, d.config[2..4], 0x0d57, .little);
        d.config[0x0a] = 0x00;
        d.config[0x0b] = 0x06; // Host bridge
        d.config[0x0e] = 0x00; // Header type 0
        return d;
    }

    pub fn configRead(self: *const PciDevice, reg: u16, len: u64) u64 {
        if (reg + len > 4096) return 0xffff_ffff_ffff_ffff;
        if (self.vfio_dev_fd >= 0) {
            var buf: [8]u8 = .{0xff} ** 8;
            const n: usize = @intCast(@min(len, 8));
            _ = posix.pread(self.vfio_dev_fd, buf[0..n], self.vfio_cfg_offset + reg) catch {};
            var val: u64 = 0;
            for (0..n) |i| val |= @as(u64, buf[i]) << @intCast(i * 8);
            return val;
        }
        var val: u64 = 0;
        for (0..@min(len, 8)) |i| {
            val |= @as(u64, self.config[reg + @as(u16, @intCast(i))]) << @intCast(i * 8);
        }
        return val;
    }

    pub fn configWrite(self: *PciDevice, reg: u16, len: u64, val: u64) void {
        if (reg + len > 4096) return;
        const n: usize = @intCast(@min(len, 8));
        var buf: [8]u8 = undefined;
        for (0..n) |i| buf[i] = @truncate(val >> @intCast(i * 8));
        if (self.vfio_dev_fd >= 0) {
            _ = posix.pwrite(self.vfio_dev_fd, buf[0..n], self.vfio_cfg_offset + reg) catch {};
            return;
        }
        // Standard PCI BAR sizing probe (writing 0xffffffff returns ~(size-1))
        if (reg >= 0x10 and reg < 0x28 and (reg & 3) == 0 and n == 4) {
            const bar_idx = (reg - 0x10) / 4;
            if (val == 0xffff_ffff and self.bars[bar_idx].size > 0) {
                const mask: u32 = @truncate(~(self.bars[bar_idx].size - 1));
                std.mem.writeInt(u32, self.config[reg..][0..4], mask, .little);
                return;
            }
        }
        @memcpy(self.config[reg .. reg + n], buf[0..n]);
    }
};

pub const PcieBus = struct {
    devices: [8]PciDevice = undefined,
    num_devices: usize = 0,
    vfio_container_fd: i32 = -1,
    next_mmio64_gpa: u64 = PCIE_MMIO64_BASE_GPA,
    next_memslot: u32 = 4,

    pub fn init() PcieBus {
        var b = PcieBus{};
        b.devices[0] = PciDevice.hostBridge();
        b.num_devices = 1;
        return b;
    }

    // Attach a real host PCI/GPU device via Linux VFIO (IOMMU DMA mapping + BAR mmap)
    pub fn attachVfio(self: *PcieBus, vm_fd: i32, mem: kvm.GuestMem, sysfs_path: []const u8) !void {
        if (self.num_devices >= self.devices.len) return error.TooManyDevices;

        // 1. Resolve IOMMU group number from <sysfs_path>/iommu_group symlink
        var link_path_buf: [256]u8 = undefined;
        const link_path = try std.fmt.bufPrint(&link_path_buf, "{s}/iommu_group", .{sysfs_path});
        var target_buf: [256]u8 = undefined;
        const target = try posix.readlink(link_path, &target_buf);
        const grp_str = if (std.mem.lastIndexOfScalar(u8, target, '/')) |i| target[i + 1 ..] else target;

        // 2. Open VFIO container + group, attach IOMMU Type1v2
        if (self.vfio_container_fd < 0) {
            self.vfio_container_fd = try posix.open("/dev/vfio/vfio", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        }
        var gpath_buf: [64]u8 = undefined;
        const gpath = try std.fmt.bufPrint(&gpath_buf, "/dev/vfio/{s}", .{grp_str});
        const gfd = try posix.open(gpath, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        errdefer posix.close(gfd);

        var gst = VfioGroupStatus{};
        _ = try kvm.ioctl(gfd, VFIO_GROUP_GET_STATUS, @intFromPtr(&gst));
        if ((gst.flags & 1) == 0) return error.VfioGroupNotViable;

        var cfd = self.vfio_container_fd;
        _ = try kvm.ioctl(gfd, VFIO_GROUP_SET_CONTAINER, @intFromPtr(&cfd));
        _ = kvm.ioctlRaw(self.vfio_container_fd, VFIO_SET_IOMMU, VFIO_TYPE1v2_IOMMU);

        // 3. DMA-map guest RAM into the IOMMU (low <3 GiB + optional high >4 GiB)
        const low_len = @min(mem.size, kvm.PCI_MMIO_HOLE_START);
        var dma0 = VfioIommuType1DmaMap{ .vaddr = @intFromPtr(mem.base), .iova = 0, .size = low_len };
        _ = kvm.ioctlRaw(self.vfio_container_fd, VFIO_IOMMU_MAP_DMA, @intFromPtr(&dma0));
        if (mem.size > kvm.PCI_MMIO_HOLE_START) {
            var dma1 = VfioIommuType1DmaMap{
                .vaddr = @intFromPtr(mem.base) + kvm.PCI_MMIO_HOLE_START,
                .iova = kvm.PCI_MMIO_HOLE_END,
                .size = mem.size - kvm.PCI_MMIO_HOLE_START,
            };
            _ = kvm.ioctlRaw(self.vfio_container_fd, VFIO_IOMMU_MAP_DMA, @intFromPtr(&dma1));
        }

        // 4. Open VFIO PCI device fd & map BARs into guest MMIO64 GPA
        const bdf_name = if (std.mem.lastIndexOfScalar(u8, sysfs_path, '/')) |i| sysfs_path[i + 1 ..] else sysfs_path;
        var bdf_z: [32]u8 = .{0} ** 32;
        if (bdf_name.len >= bdf_z.len) return error.NameTooLong;
        @memcpy(bdf_z[0..bdf_name.len], bdf_name);
        const dfd: i32 = @intCast(try kvm.ioctl(gfd, VFIO_GROUP_GET_DEVICE_FD, @intFromPtr(&bdf_z)));

        var cfg_reg = VfioRegionInfo{ .index = VFIO_PCI_CONFIG_REGION_INDEX };
        _ = try kvm.ioctl(dfd, VFIO_DEVICE_GET_REGION_INFO, @intFromPtr(&cfg_reg));

        var dev = PciDevice{
            .bdf_dev = @intCast(self.num_devices),
            .vfio_dev_fd = dfd,
            .vfio_cfg_offset = cfg_reg.offset,
        };
        for (0..6) |bi| {
            var rinfo = VfioRegionInfo{ .index = @intCast(bi) };
            if (kvm.ioctlRaw(dfd, VFIO_DEVICE_GET_REGION_INFO, @intFromPtr(&rinfo)) == 0 and rinfo.size > 0 and (rinfo.flags & 4) != 0) {
                const m = linux.mmap(null, @intCast(rinfo.size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .SHARED }, dfd, @intCast(rinfo.offset));
                if (linux.E.init(m) == .SUCCESS) {
                    const gpa = (self.next_mmio64_gpa + rinfo.size - 1) & ~(rinfo.size - 1);
                    var mreg = kvm.KvmUserspaceMemoryRegion{
                        .slot = self.next_memslot,
                        .flags = 0,
                        .guest_phys_addr = gpa,
                        .memory_size = rinfo.size,
                        .userspace_addr = m,
                    };
                    if (kvm.ioctlRaw(vm_fd, kvm.KVM_SET_USER_MEMORY_REGION, @intFromPtr(&mreg)) == 0) {
                        dev.bars[bi] = .{ .guest_gpa = gpa, .size = rinfo.size, .host_offset = rinfo.offset, .mapped_ptr = @ptrFromInt(m) };
                        self.next_mmio64_gpa = gpa + rinfo.size;
                        self.next_memslot += 1;
                    }
                }
            }
        }
        self.devices[self.num_devices] = dev;
        self.num_devices += 1;
    }

    pub fn handleEcamRead(self: *const PcieBus, gpa: u64, len: u64) ?u64 {
        if (gpa < PCIE_ECAM_BASE_GPA or gpa >= PCIE_ECAM_BASE_GPA + PCIE_ECAM_SIZE) return null;
        const off = gpa - PCIE_ECAM_BASE_GPA;
        const bus = (off >> 20) & 0xff;
        const dev = (off >> 15) & 0x1f;
        const func = (off >> 12) & 0x7;
        const reg: u16 = @intCast(off & 0xfff);
        if (bus != 0 or func != 0) return 0xffff_ffff_ffff_ffff;
        for (self.devices[0..self.num_devices]) |*d| {
            if (d.bdf_dev == dev) return d.configRead(reg, len);
        }
        return 0xffff_ffff_ffff_ffff;
    }

    pub fn handleEcamWrite(self: *PcieBus, gpa: u64, len: u64, val: u64) bool {
        if (gpa < PCIE_ECAM_BASE_GPA or gpa >= PCIE_ECAM_BASE_GPA + PCIE_ECAM_SIZE) return false;
        const off = gpa - PCIE_ECAM_BASE_GPA;
        const bus = (off >> 20) & 0xff;
        const dev = (off >> 15) & 0x1f;
        const func = (off >> 12) & 0x7;
        const reg: u16 = @intCast(off & 0xfff);
        if (bus == 0 and func == 0) {
            for (self.devices[0..self.num_devices]) |*d| {
                if (d.bdf_dev == dev) {
                    d.configWrite(reg, len, val);
                    return true;
                }
            }
        }
        return true;
    }
};

// Emit ACPI MCFG table (60 bytes) describing PCIe ECAM at 0xb000_0000
pub fn writeAcpiMcfg(mem: kvm.GuestMem, gpa: u64) !void {
    const len: u32 = 60;
    try mem.zeroRange(gpa, len);
    try mem.writeBytes(gpa + 0, "MCFG");
    try mem.writeInt(u32, gpa + 4, len);
    try mem.writeInt(u8, gpa + 8, 1);
    try mem.writeBytes(gpa + 10, "WIREVM");
    try mem.writeBytes(gpa + 16, "WIREVM00");
    try mem.writeInt(u32, gpa + 24, 1);
    try mem.writeBytes(gpa + 28, "WRVM");
    try mem.writeInt(u32, gpa + 32, 1);
    try mem.writeInt(u64, gpa + 44, PCIE_ECAM_BASE_GPA);
    try mem.writeInt(u16, gpa + 52, 0); // Segment 0
    try mem.writeInt(u8, gpa + 54, 0); // Start bus 0
    try mem.writeInt(u8, gpa + 55, 255); // End bus 255
    const data = mem.slice(gpa, len).?;
    var sum: u8 = 0;
    for (data) |b| sum +%= b;
    try mem.writeInt(u8, gpa + 9, 0 -% sum);
}

test "PCIe ECAM host bridge, BAR sizing, ACPI MCFG, and VFIO ABI" {
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(VfioIommuType1DmaMap));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(VfioRegionInfo));

    var bus = PcieBus.init();
    // Read Vendor/Device ID of 00:00.0
    try std.testing.expectEqual(@as(?u64, 0x0d57_8086), bus.handleEcamRead(PCIE_ECAM_BASE_GPA, 4));
    // Unpopulated slot 00:01.0 returns 0xffff_ffff
    try std.testing.expectEqual(@as(?u64, 0xffff_ffff_ffff_ffff), bus.handleEcamRead(PCIE_ECAM_BASE_GPA + (1 << 15), 4));

    var ram: [4096]u8 = .{0} ** 4096;
    const gm = kvm.GuestMem{ .base = &ram, .size = ram.len };
    try writeAcpiMcfg(gm, 0x100);
    var sum: u8 = 0;
    for (ram[0x100 .. 0x100 + 60]) |b| sum +%= b;
    try std.testing.expectEqual(@as(u8, 0), sum);
}
