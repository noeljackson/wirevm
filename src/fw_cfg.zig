const std = @import("std");
const kvm = @import("kvm.zig");

/// QEMU fw_cfg I/O ports (x86_64):
///   0x510: 16-bit selector write
///   0x511: 8-bit data read/write
///   0x514: 32-bit DMA address high (big-endian)
///   0x518: 32-bit DMA address low (big-endian, triggers DMA transfer)
pub const FW_CFG_PORT_SEL: u16 = 0x510;
pub const FW_CFG_PORT_DATA: u16 = 0x511;
pub const FW_CFG_PORT_DMA_HI: u16 = 0x514;
pub const FW_CFG_PORT_DMA_LO: u16 = 0x518;

const FW_CFG_SIGNATURE: u16 = 0x0000;
const FW_CFG_ID: u16 = 0x0001;
const FW_CFG_KERNEL_SIZE: u16 = 0x0008;
const FW_CFG_INITRD_SIZE: u16 = 0x000b;
const FW_CFG_CMDLINE_SIZE: u16 = 0x000d;
const FW_CFG_KERNEL_DATA: u16 = 0x0011;
const FW_CFG_INITRD_DATA: u16 = 0x0012;
const FW_CFG_CMDLINE_DATA: u16 = 0x0013;
const FW_CFG_SETUP_SIZE: u16 = 0x0015;
const FW_CFG_SETUP_DATA: u16 = 0x0016;
const FW_CFG_FILE_DIR: u16 = 0x0019;
const FW_CFG_FILE_FIRST: u16 = 0x0020;

const DMA_CTL_ERROR: u32 = 0x01;
const DMA_CTL_READ: u32 = 0x02;
const DMA_CTL_SKIP: u32 = 0x04;
const DMA_CTL_SELECT: u32 = 0x08;
const DMA_CTL_WRITE: u32 = 0x10;

pub const FwCfgFileEntry = struct {
    name: []const u8,
    selector: u16,
    data: []const u8,
};

pub const FwCfg = struct {
    alloc: std.mem.Allocator,
    enabled: bool = false,
    selector: u16 = 0,
    offset: usize = 0,
    dma_addr_hi: u32 = 0,
    setup_data: []const u8 = &.{},
    kernel_data: []const u8 = &.{},
    initrd_data: []const u8 = &.{},
    cmdline_data: []const u8 = &.{},
    files: std.ArrayList(FwCfgFileEntry),
    dir_blob: []u8 = &.{},

    pub fn init(alloc: std.mem.Allocator) FwCfg {
        return .{
            .alloc = alloc,
            .files = std.ArrayList(FwCfgFileEntry).init(alloc),
        };
    }

    pub fn deinit(self: *FwCfg) void {
        if (self.dir_blob.len > 0) self.alloc.free(self.dir_blob);
        self.files.deinit();
    }

    pub fn addFile(self: *FwCfg, name: []const u8, data: []const u8) !void {
        const sel: u16 = FW_CFG_FILE_FIRST + @as(u16, @intCast(self.files.items.len));
        try self.files.append(.{ .name = name, .selector = sel, .data = data });
        try self.rebuildFileDir();
    }

    /// Populate QEMU-compatible `etc/e820` table (20-byte packed entries: u64 addr, u64 len, u32 type=1 RAM).
    pub fn populateE820(self: *FwCfg, mem_size: u64) !void {
        const low_size = @min(mem_size, kvm.PCI_MMIO_HOLE_START);
        const has_high = mem_size > kvm.PCI_MMIO_HOLE_START;
        const count: usize = if (has_high) 2 else 1;
        const buf = try self.alloc.alloc(u8, count * 20);
        @memset(buf, 0);
        // Entry 0: low RAM [0 .. low_size)
        std.mem.writeInt(u64, buf[0..8], 0, .little);
        std.mem.writeInt(u64, buf[8..16], low_size, .little);
        std.mem.writeInt(u32, buf[16..20], 1, .little); // E820_RAM
        if (has_high) {
            // Entry 1: high RAM [4 GiB .. 4 GiB + high_size)
            std.mem.writeInt(u64, buf[20..28], kvm.PCI_MMIO_HOLE_END, .little);
            std.mem.writeInt(u64, buf[28..36], mem_size - kvm.PCI_MMIO_HOLE_START, .little);
            std.mem.writeInt(u32, buf[36..40], 1, .little); // E820_RAM
        }
        try self.addFile("etc/e820", buf);
    }

    /// Populate `etc/acpi/rsdp` and `etc/acpi/tables` from the guest ACPI region for IGVM stage0.
    pub fn populateAcpiFromGuest(self: *FwCfg, mem: kvm.GuestMem, rsdp_gpa: u64, tables_gpa: u64, tables_len: usize) !void {
        if (mem.slice(rsdp_gpa, 36)) |rsdp_src| {
            const rsdp_copy = try self.alloc.dupe(u8, rsdp_src);
            try self.addFile("etc/acpi/rsdp", rsdp_copy);
        }
        if (tables_len > 0) {
            if (mem.slice(tables_gpa, tables_len)) |tbl_src| {
                const tbl_copy = try self.alloc.dupe(u8, tbl_src);
                try self.addFile("etc/acpi/tables", tbl_copy);
            }
        }
    }

    fn rebuildFileDir(self: *FwCfg) !void {
        if (self.dir_blob.len > 0) self.alloc.free(self.dir_blob);
        const total = 4 + self.files.items.len * 64;
        var buf = try self.alloc.alloc(u8, total);
        @memset(buf, 0);
        std.mem.writeInt(u32, buf[0..4], @intCast(self.files.items.len), .big);
        for (self.files.items, 0..) |f, idx| {
            const base = 4 + idx * 64;
            std.mem.writeInt(u32, buf[base..][0..4], @intCast(f.data.len), .big);
            std.mem.writeInt(u16, buf[base + 4 ..][0..2], f.selector, .big);
            const nlen = @min(f.name.len, 55);
            @memcpy(buf[base + 8 .. base + 8 + nlen], f.name[0..nlen]);
        }
        self.dir_blob = buf;
    }

    /// Populate kernel/setup/initrd/cmdline from a Linux bzImage (or raw kernel).
    pub fn loadKernelArtifacts(
        self: *FwCfg,
        kernel_bytes: []const u8,
        initrd_bytes: []const u8,
        cmdline: []const u8,
    ) !void {
        self.enabled = true;
        if (kernel_bytes.len >= 0x400 and
            std.mem.readInt(u16, kernel_bytes[0x1fe..][0..2], .little) == 0xAA55 and
            std.mem.eql(u8, kernel_bytes[0x202..][0..4], "HdrS"))
        {
            var setup_sects: usize = kernel_bytes[0x1f1];
            if (setup_sects == 0) setup_sects = 4;
            const setup_len = @min((setup_sects + 1) * 512, kernel_bytes.len);
            self.setup_data = kernel_bytes[0..setup_len];
            self.kernel_data = kernel_bytes[setup_len..];
        } else {
            self.setup_data = &.{};
            self.kernel_data = kernel_bytes;
        }
        self.initrd_data = initrd_bytes;
        // Null-terminated cmdline
        const cbuf = try self.alloc.alloc(u8, cmdline.len + 1);
        @memcpy(cbuf[0..cmdline.len], cmdline);
        cbuf[cmdline.len] = 0;
        self.cmdline_data = cbuf;
    }

    fn currentItem(self: FwCfg, scratch: *[8]u8) []const u8 {
        const key = self.selector & 0x3fff;
        switch (key) {
            FW_CFG_SIGNATURE => return "QEMU",
            FW_CFG_ID => {
                std.mem.writeInt(u32, scratch[0..4], 0x03, .little); // legacy + DMA
                return scratch[0..4];
            },
            FW_CFG_KERNEL_SIZE => {
                std.mem.writeInt(u32, scratch[0..4], @intCast(self.kernel_data.len), .little);
                return scratch[0..4];
            },
            FW_CFG_INITRD_SIZE => {
                std.mem.writeInt(u32, scratch[0..4], @intCast(self.initrd_data.len), .little);
                return scratch[0..4];
            },
            FW_CFG_CMDLINE_SIZE => {
                std.mem.writeInt(u32, scratch[0..4], @intCast(self.cmdline_data.len), .little);
                return scratch[0..4];
            },
            FW_CFG_SETUP_SIZE => {
                std.mem.writeInt(u32, scratch[0..4], @intCast(self.setup_data.len), .little);
                return scratch[0..4];
            },
            FW_CFG_KERNEL_DATA => return self.kernel_data,
            FW_CFG_INITRD_DATA => return self.initrd_data,
            FW_CFG_CMDLINE_DATA => return self.cmdline_data,
            FW_CFG_SETUP_DATA => return self.setup_data,
            FW_CFG_FILE_DIR => return self.dir_blob,
            else => {
                for (self.files.items) |f| {
                    if (f.selector == key) return f.data;
                }
                return &.{};
            },
        }
    }

    pub fn pioOut(self: *FwCfg, mem: kvm.GuestMem, port: u16, size: u8, val: u32) void {
        if (port == FW_CFG_PORT_SEL) {
            self.selector = @truncate(val);
            self.offset = 0;
        } else if (port == FW_CFG_PORT_DMA_HI and size == 4) {
            self.dma_addr_hi = @byteSwap(val);
        } else if (port == FW_CFG_PORT_DMA_LO and size == 4) {
            const lo: u64 = @byteSwap(val);
            const dma_gpa: u64 = (@as(u64, self.dma_addr_hi) << 32) | lo;
            self.dma_addr_hi = 0;
            self.performDma(mem, dma_gpa);
        }
    }

    pub fn pioIn(self: *FwCfg, port: u16, size: u8) u32 {
        if (port == FW_CFG_PORT_DATA) {
            var scratch: [8]u8 = .{0} ** 8;
            const item = self.currentItem(&scratch);
            if (self.offset < item.len) {
                const b = item[self.offset];
                self.offset += 1;
                return b;
            }
            return 0;
        }
        if (port == FW_CFG_PORT_DMA_HI and size == 4) {
            return @byteSwap(@as(u32, 0x5145_4d55)); // "QEMU"
        }
        if (port == FW_CFG_PORT_DMA_LO and size == 4) {
            return @byteSwap(@as(u32, 0x2043_4647)); // " CFG"
        }
        return 0;
    }

    fn performDma(self: *FwCfg, mem: kvm.GuestMem, dma_gpa: u64) void {
        const desc = mem.slice(dma_gpa, 16) orelse return;
        const control = std.mem.readInt(u32, desc[0..4], .big);
        const length = std.mem.readInt(u32, desc[4..8], .big);
        const address = std.mem.readInt(u64, desc[8..16], .big);

        if ((control & DMA_CTL_SELECT) != 0) {
            self.selector = @truncate(control >> 16);
            self.offset = 0;
        }

        var status: u32 = 0;
        var scratch: [8]u8 = .{0} ** 8;
        const item = self.currentItem(&scratch);

        if ((control & DMA_CTL_READ) != 0) {
            if (mem.slice(address, length)) |dst| {
                const avail = if (self.offset < item.len) item.len - self.offset else 0;
                const take = @min(@as(usize, length), avail);
                if (take > 0) {
                    @memcpy(dst[0..take], item[self.offset .. self.offset + take]);
                    self.offset += take;
                }
                if (take < dst.len) @memset(dst[take..], 0);
            } else {
                status = DMA_CTL_ERROR;
            }
        } else if ((control & DMA_CTL_SKIP) != 0) {
            self.offset = @min(item.len, self.offset + length);
        } else if ((control & DMA_CTL_WRITE) != 0) {
            status = DMA_CTL_ERROR; // read-only fw_cfg items
        }

        std.mem.writeInt(u32, desc[0..4], status, .big);
    }
};

test "FwCfg PIO signature, file directory, and DMA SELECT|READ" {
    var fc = FwCfg.init(std.testing.allocator);
    defer fc.deinit();
    const e820 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 1, 0, 0, 0 };
    try fc.addFile("etc/e820", &e820);

    var ram = [_]u8{0} ** 8192;
    const gm = kvm.GuestMem{ .base = &ram, .size = ram.len };

    // PIO signature read
    fc.pioOut(gm, FW_CFG_PORT_SEL, 2, FW_CFG_SIGNATURE);
    var sig: [4]u8 = undefined;
    for (0..4) |i| sig[i] = @truncate(fc.pioIn(FW_CFG_PORT_DATA, 1));
    try std.testing.expectEqualStrings("QEMU", &sig);

    // DMA SELECT|READ of etc/e820 (selector 0x0020)
    const dma_gpa: u64 = 0x100;
    const dst_gpa: u64 = 0x400;
    std.mem.writeInt(u32, ram[dma_gpa..][0..4], (@as(u32, FW_CFG_FILE_FIRST) << 16) | DMA_CTL_SELECT | DMA_CTL_READ, .big);
    std.mem.writeInt(u32, ram[dma_gpa + 4 ..][0..4], e820.len, .big);
    std.mem.writeInt(u64, ram[dma_gpa + 8 ..][0..8], dst_gpa, .big);
    fc.pioOut(gm, FW_CFG_PORT_DMA_HI, 4, 0);
    fc.pioOut(gm, FW_CFG_PORT_DMA_LO, 4, @byteSwap(@as(u32, @intCast(dma_gpa))));

    try std.testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, ram[dma_gpa..][0..4], .big));
    try std.testing.expectEqualSlices(u8, &e820, ram[dst_gpa .. dst_gpa + e820.len]);
}
