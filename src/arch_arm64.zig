const std = @import("std");
const posix = std.posix;
const kvm = @import("kvm.zig");

// aarch64 KVM constants & Linux ARM64 Image loader + GICv3 + PL011 UART emulation
pub const ARM64_RAM_BASE_GPA: u64 = 0x4000_0000;
pub const ARM64_PL011_BASE_GPA: u64 = 0x0900_0000;
pub const ARM64_GICD_BASE_GPA: u64 = 0x0800_0000;
pub const ARM64_GICR_BASE_GPA: u64 = 0x080a_0000;

const ARM64_IMAGE_MAGIC: u32 = 0x644d5241; // "ARM\x64"

pub const KVM_CREATE_DEVICE: u32 = 0xc00caee0;
pub const KVM_SET_DEVICE_ATTR: u32 = 0x4018aee1;
pub const KVM_ARM_VCPU_INIT: u32 = 0x4020aeae;
pub const KVM_ARM_PREFERRED_TARGET: u32 = 0x8020aeaf;
pub const KVM_SET_ONE_REG: u32 = 0x4010aeac;

const KVM_DEV_TYPE_ARM_VGIC_V3: u32 = 7;
const KVM_DEV_ARM_VGIC_GRP_ADDR: u32 = 0;
const KVM_DEV_ARM_VGIC_GRP_CTRL: u32 = 4;
const KVM_VGIC_V3_ADDR_TYPE_DIST: u64 = 2;
const KVM_VGIC_V3_ADDR_TYPE_REDIST: u64 = 4;
const KVM_DEV_ARM_VGIC_CTRL_INIT: u64 = 0;

// ARM64 core register IDs for KVM_SET_ONE_REG
const ARM64_REG_X0: u64 = 0x6030_0000_0010_0000;
const ARM64_REG_PC: u64 = 0x6030_0000_0010_0040;
const ARM64_REG_PSTATE: u64 = 0x6030_0000_0010_0042;
const ARM64_PSTATE_EL1H: u64 = 0x3c5; // D|A|I|F masked, EL1h

pub const KvmCreateDevice = extern struct {
    type: u32,
    fd: u32 = 0,
    flags: u32 = 0,
};

pub const KvmDeviceAttr = extern struct {
    flags: u32 = 0,
    group: u32,
    attr: u64,
    addr: u64,
};

pub const KvmVcpuInit = extern struct {
    target: u32 = 0,
    features: [7]u32 = .{0} ** 7,
};

pub const KvmOneReg = extern struct {
    id: u64,
    addr: u64,
};

pub const Arm64ImageHeader = extern struct {
    code0: u32,
    code1: u32,
    text_offset: u64,
    image_size: u64,
    flags: u64,
    res2: u64,
    res3: u64,
    res4: u64,
    magic: u32,
    res5: u32,
};

pub fn setupGicV3(vm_fd: i32) !i32 {
    var dev = KvmCreateDevice{ .type = KVM_DEV_TYPE_ARM_VGIC_V3 };
    _ = try kvm.ioctl(vm_fd, KVM_CREATE_DEVICE, @intFromPtr(&dev));
    const gic_fd: i32 = @intCast(dev.fd);

    var dist_addr: u64 = ARM64_GICD_BASE_GPA;
    var attr_d = KvmDeviceAttr{ .group = KVM_DEV_ARM_VGIC_GRP_ADDR, .attr = KVM_VGIC_V3_ADDR_TYPE_DIST, .addr = @intFromPtr(&dist_addr) };
    _ = try kvm.ioctl(gic_fd, KVM_SET_DEVICE_ATTR, @intFromPtr(&attr_d));

    var redist_addr: u64 = ARM64_GICR_BASE_GPA;
    var attr_r = KvmDeviceAttr{ .group = KVM_DEV_ARM_VGIC_GRP_ADDR, .attr = KVM_VGIC_V3_ADDR_TYPE_REDIST, .addr = @intFromPtr(&redist_addr) };
    _ = try kvm.ioctl(gic_fd, KVM_SET_DEVICE_ATTR, @intFromPtr(&attr_r));

    var attr_init = KvmDeviceAttr{ .group = KVM_DEV_ARM_VGIC_GRP_CTRL, .attr = KVM_DEV_ARM_VGIC_CTRL_INIT, .addr = 0 };
    _ = try kvm.ioctl(gic_fd, KVM_SET_DEVICE_ATTR, @intFromPtr(&attr_init));
    return gic_fd;
}

pub fn initArm64Vcpu(vm_fd: i32, vcpu_fd: i32, entry_gpa: u64, fdt_gpa: u64, is_bsp: bool) !void {
    var kvi = KvmVcpuInit{};
    _ = try kvm.ioctl(vm_fd, KVM_ARM_PREFERRED_TARGET, @intFromPtr(&kvi));
    if (!is_bsp) kvi.features[0] |= 1; // KVM_ARM_VCPU_POWER_OFF
    kvi.features[0] |= (1 << 2); // KVM_ARM_VCPU_PSCI_0_2
    _ = try kvm.ioctl(vcpu_fd, KVM_ARM_VCPU_INIT, @intFromPtr(&kvi));

    if (is_bsp) {
        var pstate: u64 = ARM64_PSTATE_EL1H;
        var pc: u64 = entry_gpa;
        var x0: u64 = fdt_gpa;
        var r1 = KvmOneReg{ .id = ARM64_REG_PSTATE, .addr = @intFromPtr(&pstate) };
        var r2 = KvmOneReg{ .id = ARM64_REG_PC, .addr = @intFromPtr(&pc) };
        var r3 = KvmOneReg{ .id = ARM64_REG_X0, .addr = @intFromPtr(&x0) };
        _ = try kvm.ioctl(vcpu_fd, KVM_SET_ONE_REG, @intFromPtr(&r1));
        _ = try kvm.ioctl(vcpu_fd, KVM_SET_ONE_REG, @intFromPtr(&r2));
        _ = try kvm.ioctl(vcpu_fd, KVM_SET_ONE_REG, @intFromPtr(&r3));
    }
}

pub fn parseArm64ImageHeader(bytes: []const u8) !Arm64ImageHeader {
    if (bytes.len < @sizeOf(Arm64ImageHeader)) return error.InvalidImage;
    const hdr = std.mem.bytesToValue(Arm64ImageHeader, bytes[0..@sizeOf(Arm64ImageHeader)]);
    if (hdr.magic != ARM64_IMAGE_MAGIC) return error.InvalidImage;
    return hdr;
}

// Minimal ARM PL011 UART MMIO console (0x0900_0000)
pub const Pl011Uart = struct {
    out_fd: i32 = 1,

    pub fn mmioRead(_: Pl011Uart, off: u64) u64 {
        return switch (off) {
            0x18 => 0x90, // UARTFR: TXFE | RXFE
            0xfe0 => 0x11, // PeriphID0
            0xfe4 => 0x10,
            0xfe8 => 0x14,
            0xfec => 0x00,
            0xff0 => 0x0d, // CellID0..3
            0xff4 => 0xf0,
            0xff8 => 0x05,
            0xffc => 0xb1,
            else => 0,
        };
    }

    pub fn mmioWrite(self: Pl011Uart, off: u64, val: u32) void {
        if (off == 0x00 and self.out_fd >= 0) {
            const b = [_]u8{@truncate(val)};
            _ = posix.write(self.out_fd, &b) catch {};
        }
    }
};

test "Arm64ImageHeader and PL011 UART emulation" {
    var img: [64]u8 = .{0} ** 64;
    std.mem.writeInt(u64, img[8..16], 0x80000, .little);
    std.mem.writeInt(u64, img[16..24], 0x1000000, .little);
    std.mem.writeInt(u32, img[56..60], ARM64_IMAGE_MAGIC, .little);
    const hdr = try parseArm64ImageHeader(&img);
    try std.testing.expectEqual(@as(u64, 0x80000), hdr.text_offset);
    const uart = Pl011Uart{ .out_fd = -1 };
    try std.testing.expectEqual(@as(u64, 0x90), uart.mmioRead(0x18));
    try std.testing.expectEqual(@as(u64, 0x11), uart.mmioRead(0xfe0));
}
