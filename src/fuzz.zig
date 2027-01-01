const std = @import("std");
const linux = std.os.linux;
const kvm = @import("kvm.zig");
const virtio = @import("virtio.zig");
const fw_cfg = @import("fw_cfg.zig");
const sev_snp = @import("sev_snp.zig");
const fdt = @import("fdt.zig");

fn fillRandom(rng: std.Random, buf: []u8) void {
    rng.bytes(buf);
}

fn mutateIgvm(rng: std.Random, out: []u8) []u8 {
    const len = rng.uintLessThan(usize, out.len);
    const slice = out[0..len];
    fillRandom(rng, slice);
    if (len >= 24 and rng.boolean()) {
        @memcpy(slice[0..4], "IGVM");
        const ver: u32 = if (rng.boolean()) 2 else 1;
        std.mem.writeInt(u32, slice[4..8], ver, .little);
        const min_off: u32 = if (ver == 2) 32 else 24;
        if (len >= min_off) {
            std.mem.writeInt(u32, slice[8..12], min_off, .little);
            std.mem.writeInt(u32, slice[12..16], @intCast(len - min_off), .little);
            std.mem.writeInt(u32, slice[16..20], @intCast(len), .little);
        }
    }
    return slice;
}

fn fuzzIgvm(alloc: std.mem.Allocator, rng: std.Random, iters: usize) !void {
    var scratch: [2048]u8 = undefined;
    for (0..iters) |_| {
        const s = mutateIgvm(rng, &scratch);
        const dup = try alloc.dupe(u8, s);
        if (sev_snp.parseIgvmBytes(alloc, dup)) |p| {
            var parsed = p;
            parsed.deinit(alloc);
        } else |_| {
            alloc.free(dup);
        }
    }
}

fn fuzzFwCfg(alloc: std.mem.Allocator, rng: std.Random, iters: usize) !void {
    var fc = fw_cfg.FwCfg.init(alloc);
    defer fc.deinit();
    var e820 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 1, 0, 0, 0 };
    try fc.addFile("etc/e820", &e820);
    try fc.loadKernelArtifacts("kernel-bytes", "initrd-bytes", "console=ttyS0");
    defer alloc.free(fc.cmdline_data);

    var ram = [_]u8{0} ** 16384;
    const gm = kvm.GuestMem{ .base = &ram, .size = ram.len };
    const ports = [_]u16{
        fw_cfg.FW_CFG_PORT_SEL,
        fw_cfg.FW_CFG_PORT_DATA,
        fw_cfg.FW_CFG_PORT_DMA_HI,
        fw_cfg.FW_CFG_PORT_DMA_LO,
    };

    for (0..iters) |_| {
        // Mutate a random 16-byte DMA descriptor inside guest RAM
        const dma_off = rng.uintLessThan(usize, ram.len - 16) & ~@as(usize, 7);
        fillRandom(rng, ram[dma_off .. dma_off + 16]);
        const port = ports[rng.uintLessThan(usize, ports.len)];
        const size: u8 = if (port == fw_cfg.FW_CFG_PORT_DATA) 1 else if (port == fw_cfg.FW_CFG_PORT_SEL) 2 else 4;
        if (rng.boolean()) {
            const val: u32 = if (port == fw_cfg.FW_CFG_PORT_DMA_LO and rng.boolean())
                @byteSwap(@as(u32, @intCast(dma_off)))
            else
                rng.int(u32);
            fc.pioOut(gm, port, size, val);
        } else {
            _ = fc.pioIn(port, size);
        }
    }
}

fn fuzzVirtQueue(rng: std.Random, iters: usize) void {
    var ram = [_]u8{0} ** 16384;
    const gm = kvm.GuestMem{ .base = &ram, .size = ram.len };
    var vq = virtio.VirtQueue.init(64);
    vq.ready = true;

    for (0..iters) |_| {
        vq.size = if (rng.boolean()) 64 else rng.int(u16);
        vq.desc_gpa = rng.int(u64) % (ram.len * 2);
        vq.avail_gpa = rng.int(u64) % (ram.len * 2);
        vq.used_gpa = rng.int(u64) % (ram.len * 2);
        const m_off = rng.uintLessThan(usize, ram.len - 32);
        fillRandom(rng, ram[m_off .. m_off + 32]);

        _ = vq.peekAvail(gm);
        if (vq.popAvail(gm)) |head| {
            _ = vq.readDesc(gm, head);
            vq.pushUsed(gm, head, rng.int(u32));
        }
        vq.setAvailEvent(gm, rng.int(u16));
    }
}

fn fuzzVirtioMem(alloc: std.mem.Allocator, rng: std.Random, iters: usize) !void {
    var vm = try virtio.VirtioMem.init(alloc, 10, -1, 4, 0x1_0000_0000, 16 * 1024 * 1024);
    defer alloc.free(vm.plugged_bits);
    defer _ = linux.munmap(vm.host_base, @intCast(vm.region_size));

    var ram = [_]u8{0} ** 16384;
    const gm = kvm.GuestMem{ .base = &ram, .size = ram.len };
    _ = vm.setRequestedSize(-1, 8 * 1024 * 1024);

    // Wire queue 0 into guest RAM
    vm.queues[0].desc_gpa = 0x1000;
    vm.queues[0].avail_gpa = 0x2000;
    vm.queues[0].used_gpa = 0x3000;
    vm.queues[0].size = 16;
    vm.queues[0].ready = true;

    for (0..iters) |step| {
        const op = rng.uintLessThan(u8, 4);
        if (op == 0) {
            _ = vm.setRequestedSize(-1, rng.int(u64) % (32 * 1024 * 1024));
        } else if (op == 1) {
            _ = vm.mmioRead(rng.int(u64) % 0x200, 1 + rng.uintLessThan(u64, 8));
        } else {
            // Mutate descriptor + request payload and kick queue 0
            fillRandom(rng, ram[0x1000..0x1100]);
            fillRandom(rng, ram[0x0400..0x0500]);
            std.mem.writeInt(u16, ram[0x2002..0x2004], @truncate(step + 1), .little);
            std.mem.writeInt(u16, ram[0x2004 + (step % 16) * 2 ..][0..2], rng.int(u16) % 16, .little);
            vm.mmioWrite(-1, gm, virtio.REG_QUEUE_NOTIFY, 0);
        }
    }
}

fn fuzzHostDataAndFdt(alloc: std.mem.Allocator, rng: std.Random, iters: usize) !void {
    var hbuf: [128]u8 = undefined;
    for (0..iters) |_| {
        const n = rng.uintLessThan(usize, hbuf.len);
        fillRandom(rng, hbuf[0..n]);
        _ = sev_snp.parseHostDataHex(hbuf[0..n]) catch {};
    }
    for (0..@min(iters, 200)) |_| {
        const vcpus: u32 = 1 + rng.uintLessThan(u32, 16);
        const mem_mib: u64 = 128 + rng.uintLessThan(u64, 4096);
        const slots: u32 = rng.uintLessThan(u32, 12);
        const dtb = try fdt.buildArm64Fdt(alloc, vcpus, 0x4000_0000, mem_mib * 1024 * 1024, "console=ttyAMA0", 0, 0, slots);
        defer alloc.free(dtb);
        if (dtb.len < 40 or std.mem.readInt(u32, dtb[0..4], .big) != 0xd00d_feed) {
            return error.InvalidDtb;
        }
    }
}

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const alloc = gpa.allocator();

    var iters: usize = 50_000;
    var seed: u64 = 0x5749_5245_564d_0001; // "WIREVM\0\1"
    const args = try std.process.argsAlloc(alloc);
    defer std.process.argsFree(alloc, args);
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--iters") and i + 1 < args.len) {
            iters = try std.fmt.parseInt(usize, args[i + 1], 10);
            i += 1;
        } else if (std.mem.eql(u8, args[i], "--seed") and i + 1 < args.len) {
            seed = try std.fmt.parseInt(u64, args[i + 1], 10);
            i += 1;
        }
    }

    var prng = std.Random.DefaultPrng.init(seed);
    const rng = prng.random();
    const t0 = std.time.milliTimestamp();

    try fuzzIgvm(alloc, rng, iters);
    try fuzzFwCfg(alloc, rng, iters);
    fuzzVirtQueue(rng, iters);
    try fuzzVirtioMem(alloc, rng, iters);
    try fuzzHostDataAndFdt(alloc, rng, iters);

    const elapsed = std.time.milliTimestamp() - t0;
    std.debug.print("wirevm fuzz OK: 5 targets x {d} iters (seed=0x{x}) in {d}ms\n", .{ iters, seed, elapsed });
}
