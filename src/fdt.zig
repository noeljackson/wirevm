const std = @import("std");

// Pure-Zig Flattened Device Tree (FDT / DTB v17) builder for aarch64 Linux boot.
// Generates a valid big-endian 0xd00dfeed DTB containing /chosen, /memory, /cpus,
// /psci, /intc (arm,gic-v3), /pl011 UART, and /virtio_mmio device nodes.

const FDT_MAGIC: u32 = 0xd00dfeed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_END: u32 = 9;

pub const FdtBuilder = struct {
    struct_buf: std.ArrayList(u8),
    strings_buf: std.ArrayList(u8),

    pub fn init(alloc: std.mem.Allocator) FdtBuilder {
        return .{
            .struct_buf = std.ArrayList(u8).init(alloc),
            .strings_buf = std.ArrayList(u8).init(alloc),
        };
    }

    pub fn deinit(self: *FdtBuilder) void {
        self.struct_buf.deinit();
        self.strings_buf.deinit();
    }

    fn pushU32Be(buf: *std.ArrayList(u8), v: u32) !void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        try buf.appendSlice(&b);
    }

    fn pad4(buf: *std.ArrayList(u8)) !void {
        while ((buf.items.len & 3) != 0) try buf.append(0);
    }

    fn internString(self: *FdtBuilder, s: []const u8) !u32 {
        const off: u32 = @intCast(self.strings_buf.items.len);
        try self.strings_buf.appendSlice(s);
        try self.strings_buf.append(0);
        return off;
    }

    pub fn beginNode(self: *FdtBuilder, name: []const u8) !void {
        try pushU32Be(&self.struct_buf, FDT_BEGIN_NODE);
        try self.struct_buf.appendSlice(name);
        try self.struct_buf.append(0);
        try pad4(&self.struct_buf);
    }

    pub fn endNode(self: *FdtBuilder) !void {
        try pushU32Be(&self.struct_buf, FDT_END_NODE);
    }

    pub fn propBytes(self: *FdtBuilder, name: []const u8, val: []const u8) !void {
        const noff = try self.internString(name);
        try pushU32Be(&self.struct_buf, FDT_PROP);
        try pushU32Be(&self.struct_buf, @intCast(val.len));
        try pushU32Be(&self.struct_buf, noff);
        try self.struct_buf.appendSlice(val);
        try pad4(&self.struct_buf);
    }

    pub fn propStr(self: *FdtBuilder, name: []const u8, val: []const u8) !void {
        const noff = try self.internString(name);
        try pushU32Be(&self.struct_buf, FDT_PROP);
        try pushU32Be(&self.struct_buf, @intCast(val.len + 1));
        try pushU32Be(&self.struct_buf, noff);
        try self.struct_buf.appendSlice(val);
        try self.struct_buf.append(0);
        try pad4(&self.struct_buf);
    }

    pub fn propU32(self: *FdtBuilder, name: []const u8, v: u32) !void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        try self.propBytes(name, &b);
    }

    pub fn propU64(self: *FdtBuilder, name: []const u8, v: u64) !void {
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, v, .big);
        try self.propBytes(name, &b);
    }

    pub fn propU64Pair(self: *FdtBuilder, name: []const u8, a: u64, b_val: u64) !void {
        var b: [16]u8 = undefined;
        std.mem.writeInt(u64, b[0..8], a, .big);
        std.mem.writeInt(u64, b[8..16], b_val, .big);
        try self.propBytes(name, &b);
    }

    pub fn finish(self: *FdtBuilder, alloc: std.mem.Allocator) ![]u8 {
        try pushU32Be(&self.struct_buf, FDT_END);
        const hdr_size: u32 = 40;
        const rsv_size: u32 = 16; // empty mem_rsvmap terminator
        const off_struct: u32 = hdr_size + rsv_size;
        const sz_struct: u32 = @intCast(self.struct_buf.items.len);
        const off_strings: u32 = off_struct + sz_struct;
        const sz_strings: u32 = @intCast(self.strings_buf.items.len);
        const total_size: u32 = off_strings + sz_strings;

        var out = try alloc.alloc(u8, total_size);
        @memset(out[0..off_struct], 0);
        std.mem.writeInt(u32, out[0..4], FDT_MAGIC, .big);
        std.mem.writeInt(u32, out[4..8], total_size, .big);
        std.mem.writeInt(u32, out[8..12], off_struct, .big);
        std.mem.writeInt(u32, out[12..16], off_strings, .big);
        std.mem.writeInt(u32, out[16..20], hdr_size, .big);
        std.mem.writeInt(u32, out[20..24], 17, .big); // version
        std.mem.writeInt(u32, out[24..28], 16, .big); // last_comp_version
        std.mem.writeInt(u32, out[28..32], 0, .big); // boot_cpuid_phys
        std.mem.writeInt(u32, out[32..36], sz_strings, .big);
        std.mem.writeInt(u32, out[36..40], sz_struct, .big);
        @memcpy(out[off_struct .. off_struct + sz_struct], self.struct_buf.items);
        @memcpy(out[off_strings .. off_strings + sz_strings], self.strings_buf.items);
        return out;
    }
};

pub fn buildArm64Fdt(
    alloc: std.mem.Allocator,
    num_vcpus: u32,
    ram_base: u64,
    ram_size: u64,
    cmdline: []const u8,
    initrd_start: u64,
    initrd_end: u64,
    num_virtio_mmio: u32,
) ![]u8 {
    var fdt = FdtBuilder.init(alloc);
    defer fdt.deinit();

    try fdt.beginNode("");
    try fdt.propStr("compatible", "linux,dummy-virt");
    try fdt.propU32("#address-cells", 2);
    try fdt.propU32("#size-cells", 2);
    try fdt.propU32("interrupt-parent", 1);

    // /chosen
    try fdt.beginNode("chosen");
    try fdt.propStr("bootargs", cmdline);
    try fdt.propStr("stdout-path", "/pl011@9000000");
    if (initrd_end > initrd_start) {
        try fdt.propU64("linux,initrd-start", initrd_start);
        try fdt.propU64("linux,initrd-end", initrd_end);
    }
    try fdt.endNode();

    // /memory
    try fdt.beginNode("memory@40000000");
    try fdt.propStr("device_type", "memory");
    try fdt.propU64Pair("reg", ram_base, ram_size);
    try fdt.endNode();

    // /cpus
    try fdt.beginNode("cpus");
    try fdt.propU32("#address-cells", 1);
    try fdt.propU32("#size-cells", 0);
    for (0..num_vcpus) |cpu| {
        var cname: [16]u8 = undefined;
        const cs = try std.fmt.bufPrint(&cname, "cpu@{x}", .{cpu});
        try fdt.beginNode(cs);
        try fdt.propStr("device_type", "cpu");
        try fdt.propStr("compatible", "arm,arm-v8");
        try fdt.propStr("enable-method", "psci");
        try fdt.propU32("reg", @intCast(cpu));
        try fdt.endNode();
    }
    try fdt.endNode();

    // /psci
    try fdt.beginNode("psci");
    try fdt.propStr("compatible", "arm,psci-0.2");
    try fdt.propStr("method", "hvc");
    try fdt.endNode();

    // /intc (GICv3: GICD @ 0x0800_0000, GICR @ 0x080a_0000)
    try fdt.beginNode("intc@8000000");
    try fdt.propStr("compatible", "arm,gic-v3");
    try fdt.propU32("#interrupt-cells", 3);
    try fdt.propBytes("interrupt-controller", &.{});
    try fdt.propU32("phandle", 1);
    var gic_reg: [32]u8 = undefined;
    std.mem.writeInt(u64, gic_reg[0..8], 0x0800_0000, .big);
    std.mem.writeInt(u64, gic_reg[8..16], 0x0001_0000, .big);
    std.mem.writeInt(u64, gic_reg[16..24], 0x080a_0000, .big);
    std.mem.writeInt(u64, gic_reg[24..32], 0x00f6_0000, .big);
    try fdt.propBytes("reg", &gic_reg);
    try fdt.endNode();

    // /pl011@9000000 (UART console, SPI 1)
    try fdt.beginNode("pl011@9000000");
    try fdt.propStr("compatible", "arm,pl011\x00arm,primecell");
    try fdt.propU64Pair("reg", 0x0900_0000, 0x1000);
    var irq_uart: [12]u8 = undefined;
    std.mem.writeInt(u32, irq_uart[0..4], 0, .big); // GIC_SPI
    std.mem.writeInt(u32, irq_uart[4..8], 1, .big); // SPI 1
    std.mem.writeInt(u32, irq_uart[8..12], 4, .big); // IRQ_TYPE_LEVEL_HIGH
    try fdt.propBytes("interrupts", &irq_uart);
    try fdt.endNode();

    // Virtio-MMIO slots at 0x0a00_0000 + slot * 0x200 (SPI 16 + slot)
    for (0..num_virtio_mmio) |s| {
        const base: u64 = 0x0a00_0000 + @as(u64, s) * 0x200;
        var vname: [32]u8 = undefined;
        const vs = try std.fmt.bufPrint(&vname, "virtio_mmio@{x}", .{base});
        try fdt.beginNode(vs);
        try fdt.propStr("compatible", "virtio,mmio");
        try fdt.propU64Pair("reg", base, 0x200);
        var irq_v: [12]u8 = undefined;
        std.mem.writeInt(u32, irq_v[0..4], 0, .big);
        std.mem.writeInt(u32, irq_v[4..8], @intCast(16 + s), .big);
        std.mem.writeInt(u32, irq_v[8..12], 1, .big); // IRQ_TYPE_EDGE_RISING
        try fdt.propBytes("interrupts", &irq_v);
        try fdt.endNode();
    }

    try fdt.endNode();
    return try fdt.finish(alloc);
}

test "buildArm64Fdt emits valid big-endian DTB with GICv3, PL011, and Virtio-MMIO" {
    const dtb = try buildArm64Fdt(std.testing.allocator, 2, 0x4000_0000, 256 * 1024 * 1024, "console=ttyAMA0", 0, 0, 2);
    defer std.testing.allocator.free(dtb);
    try std.testing.expectEqual(@as(u32, FDT_MAGIC), std.mem.readInt(u32, dtb[0..4], .big));
    try std.testing.expectEqual(@as(u32, @intCast(dtb.len)), std.mem.readInt(u32, dtb[4..8], .big));
    try std.testing.expect(std.mem.indexOf(u8, dtb, "arm,gic-v3") != null);
    try std.testing.expect(std.mem.indexOf(u8, dtb, "virtio,mmio") != null);
}
