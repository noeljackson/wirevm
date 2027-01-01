const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");

pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976;
pub const VIRTIO_MMIO_VERSION: u32 = 2;
pub const VIRTIO_MMIO_VENDOR: u32 = 0x5a49_4756; // "ZIGV"

pub const VIRTIO_ID_NET: u32 = 1;
pub const VIRTIO_ID_BLK: u32 = 2;
pub const VIRTIO_ID_CONSOLE: u32 = 3;
pub const VIRTIO_ID_RNG: u32 = 4;
pub const VIRTIO_ID_BALLOON: u32 = 5;
pub const VIRTIO_ID_VSOCK: u32 = 19;
pub const VIRTIO_ID_MEM: u32 = 24;

pub const REG_MAGIC: u64 = 0x000;
pub const REG_VERSION: u64 = 0x004;
pub const REG_DEVICE_ID: u64 = 0x008;
pub const REG_VENDOR_ID: u64 = 0x00c;
pub const REG_DEVICE_FEATURES: u64 = 0x010;
pub const REG_DEVICE_FEATURES_SEL: u64 = 0x014;
pub const REG_DRIVER_FEATURES: u64 = 0x020;
pub const REG_DRIVER_FEATURES_SEL: u64 = 0x024;
pub const REG_QUEUE_SEL: u64 = 0x030;
pub const REG_QUEUE_NUM_MAX: u64 = 0x034;
pub const REG_QUEUE_NUM: u64 = 0x038;
pub const REG_QUEUE_READY: u64 = 0x044;
pub const REG_QUEUE_NOTIFY: u64 = 0x050;
pub const REG_INTERRUPT_STATUS: u64 = 0x060;
pub const REG_INTERRUPT_ACK: u64 = 0x064;
pub const REG_STATUS: u64 = 0x070;
pub const REG_QUEUE_DESC_LOW: u64 = 0x080;
pub const REG_QUEUE_DESC_HIGH: u64 = 0x084;
pub const REG_QUEUE_AVAIL_LOW: u64 = 0x090;
pub const REG_QUEUE_AVAIL_HIGH: u64 = 0x094;
pub const REG_QUEUE_USED_LOW: u64 = 0x0a0;
pub const REG_QUEUE_USED_HIGH: u64 = 0x0a4;
pub const REG_CONFIG_GENERATION: u64 = 0x0fc;
pub const REG_CONFIG_BASE: u64 = 0x100;

pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_DESC_F_INDIRECT: u16 = 4;

pub const VirtDesc = extern struct {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
};

pub const VirtQueue = struct {
    max_size: u16,
    size: u16,
    ready: bool = false,
    desc_gpa: u64 = 0,
    avail_gpa: u64 = 0,
    used_gpa: u64 = 0,
    next_avail: u16 = 0,
    next_used: u16 = 0,

    pub fn init(max_size: u16) VirtQueue {
        return .{ .max_size = max_size, .size = max_size };
    }

    pub fn reset(self: *VirtQueue) void {
        self.size = self.max_size;
        self.ready = false;
        self.desc_gpa = 0;
        self.avail_gpa = 0;
        self.used_gpa = 0;
        self.next_avail = 0;
        self.next_used = 0;
    }

    pub inline fn readDesc(self: VirtQueue, mem: kvm.GuestMem, idx: u16) ?VirtDesc {
        if (!self.ready or self.size == 0 or idx >= self.size) return null;
        const gpa = std.math.add(u64, self.desc_gpa, @as(u64, idx) * 16) catch return null;
        if ((gpa & 15) != 0) return null;
        const off = mem.gpaToOff(gpa, 16) orelse return null;
        const p: *const VirtDesc = @ptrCast(@alignCast(mem.base + off));
        return p.*;
    }

    pub inline fn peekAvail(self: VirtQueue, mem: kvm.GuestMem) ?u16 {
        if (!self.ready or self.size == 0 or (self.avail_gpa & 1) != 0) return null;
        const idx_gpa = std.math.add(u64, self.avail_gpa, 2) catch return null;
        const idx_off = mem.gpaToOff(idx_gpa, 2) orelse return null;
        const avail_idx = @atomicLoad(u16, @as(*const u16, @ptrCast(@alignCast(mem.base + idx_off))), .acquire);
        if (avail_idx == self.next_avail) return null;
        const ring_slot = self.next_avail % self.size;
        const ent_gpa = std.math.add(u64, self.avail_gpa, 4 + @as(u64, ring_slot) * 2) catch return null;
        const ent_off = mem.gpaToOff(ent_gpa, 2) orelse return null;
        return @atomicLoad(u16, @as(*const u16, @ptrCast(@alignCast(mem.base + ent_off))), .acquire);
    }

    pub inline fn popAvail(self: *VirtQueue, mem: kvm.GuestMem) ?u16 {
        if (!self.ready or self.size == 0 or (self.avail_gpa & 1) != 0) return null;
        const idx_gpa = std.math.add(u64, self.avail_gpa, 2) catch return null;
        const idx_off = mem.gpaToOff(idx_gpa, 2) orelse return null;
        const avail_idx = @atomicLoad(u16, @as(*const u16, @ptrCast(@alignCast(mem.base + idx_off))), .acquire);
        if (avail_idx == self.next_avail) return null;
        const ring_slot = self.next_avail % self.size;
        const ent_gpa = std.math.add(u64, self.avail_gpa, 4 + @as(u64, ring_slot) * 2) catch return null;
        const ent_off = mem.gpaToOff(ent_gpa, 2) orelse return null;
        const head = @atomicLoad(u16, @as(*const u16, @ptrCast(@alignCast(mem.base + ent_off))), .acquire);
        self.next_avail +%= 1;
        return head;
    }

    pub inline fn setAvailEvent(self: VirtQueue, mem: kvm.GuestMem, val: u16) void {
        if ((self.used_gpa & 1) != 0) return;
        const gpa = std.math.add(u64, self.used_gpa, 4 + @as(u64, self.size) * 8) catch return;
        const off = mem.gpaToOff(gpa, 2) orelse return;
        @atomicStore(u16, @as(*u16, @ptrCast(@alignCast(mem.base + off))), val, .release);
    }

    pub inline fn pushUsed(self: *VirtQueue, mem: kvm.GuestMem, head: u16, len: u32) void {
        if (!self.ready or self.size == 0 or (self.used_gpa & 3) != 0) return;
        const slot = self.next_used % self.size;
        const ent_gpa = std.math.add(u64, self.used_gpa, 4 + @as(u64, slot) * 8) catch return;
        const ent_off = mem.gpaToOff(ent_gpa, 8) orelse return;
        const p_id: *u32 = @ptrCast(@alignCast(mem.base + ent_off));
        const p_len: *u32 = @ptrCast(@alignCast(mem.base + ent_off + 4));
        p_id.* = head;
        p_len.* = len;
        self.next_used +%= 1;
        const idx_gpa = std.math.add(u64, self.used_gpa, 2) catch return;
        const idx_off = mem.gpaToOff(idx_gpa, 2) orelse return;
        @atomicStore(u16, @as(*u16, @ptrCast(@alignCast(mem.base + idx_off))), self.next_used, .release);
    }
};

pub const VirtioMmioState = struct {
    device_id: u32,
    irq: u32,
    device_features: u64,
    device_features_sel: u32 = 0,
    driver_features_sel: u32 = 0,
    driver_features: u64 = 0,
    queue_sel: u32 = 0,
    interrupt_status: u32 = 0,
    status: u32 = 0,
    config_gen: u32 = 0,

    pub fn init(device_id: u32, irq: u32, features: u64) VirtioMmioState {
        return .{
            .device_id = device_id,
            .irq = irq,
            .device_features = features | VIRTIO_F_VERSION_1,
        };
    }

    pub fn raiseIrq(self: *VirtioMmioState, vm_fd: i32) void {
        self.interrupt_status |= 1;
        if (vm_fd >= 0) kvm.raiseIrqPulse(vm_fd, self.irq);
    }

    pub fn raiseConfigIrq(self: *VirtioMmioState, vm_fd: i32) void {
        self.interrupt_status |= 2;
        if (vm_fd >= 0) kvm.raiseIrqPulse(vm_fd, self.irq);
    }

    pub fn readReg(self: VirtioMmioState, off: u64, queues: []const VirtQueue) u32 {
        return switch (off) {
            REG_MAGIC => VIRTIO_MMIO_MAGIC,
            REG_VERSION => VIRTIO_MMIO_VERSION,
            REG_DEVICE_ID => self.device_id,
            REG_VENDOR_ID => VIRTIO_MMIO_VENDOR,
            REG_DEVICE_FEATURES => if (self.device_features_sel == 0)
                @truncate(self.device_features)
            else if (self.device_features_sel == 1)
                @truncate(self.device_features >> 32)
            else
                0,
            REG_QUEUE_NUM_MAX => if (self.queue_sel < queues.len) queues[self.queue_sel].max_size else 0,
            REG_QUEUE_READY => if (self.queue_sel < queues.len and queues[self.queue_sel].ready) 1 else 0,
            REG_INTERRUPT_STATUS => self.interrupt_status,
            REG_STATUS => self.status,
            REG_CONFIG_GENERATION => self.config_gen,
            else => 0,
        };
    }

    pub fn writeReg(self: *VirtioMmioState, off: u64, val: u32, queues: []VirtQueue) ?u32 {
        switch (off) {
            REG_DEVICE_FEATURES_SEL => self.device_features_sel = val,
            REG_DRIVER_FEATURES_SEL => self.driver_features_sel = val,
            REG_DRIVER_FEATURES => {
                if (self.driver_features_sel == 0) {
                    self.driver_features = (self.driver_features & 0xffff_ffff_0000_0000) | val;
                } else if (self.driver_features_sel == 1) {
                    self.driver_features = (self.driver_features & 0x0000_0000_ffff_ffff) | (@as(u64, val) << 32);
                }
            },
            REG_QUEUE_SEL => self.queue_sel = val,
            REG_QUEUE_NUM => if (self.queue_sel < queues.len) {
                queues[self.queue_sel].size = @intCast(@min(val, queues[self.queue_sel].max_size));
            },
            REG_QUEUE_READY => if (self.queue_sel < queues.len) {
                queues[self.queue_sel].ready = (val != 0);
            },
            REG_QUEUE_NOTIFY => return val,
            REG_INTERRUPT_ACK => self.interrupt_status &= ~val,
            REG_STATUS => {
                self.status = val;
                if (val == 0) {
                    self.interrupt_status = 0;
                    for (queues) |*q| q.reset();
                }
            },
            REG_QUEUE_DESC_LOW => if (self.queue_sel < queues.len) {
                queues[self.queue_sel].desc_gpa = (queues[self.queue_sel].desc_gpa & 0xffff_ffff_0000_0000) | val;
            },
            REG_QUEUE_DESC_HIGH => if (self.queue_sel < queues.len) {
                queues[self.queue_sel].desc_gpa = (queues[self.queue_sel].desc_gpa & 0x0000_0000_ffff_ffff) | (@as(u64, val) << 32);
            },
            REG_QUEUE_AVAIL_LOW => if (self.queue_sel < queues.len) {
                queues[self.queue_sel].avail_gpa = (queues[self.queue_sel].avail_gpa & 0xffff_ffff_0000_0000) | val;
            },
            REG_QUEUE_AVAIL_HIGH => if (self.queue_sel < queues.len) {
                queues[self.queue_sel].avail_gpa = (queues[self.queue_sel].avail_gpa & 0x0000_0000_ffff_ffff) | (@as(u64, val) << 32);
            },
            REG_QUEUE_USED_LOW => if (self.queue_sel < queues.len) {
                queues[self.queue_sel].used_gpa = (queues[self.queue_sel].used_gpa & 0xffff_ffff_0000_0000) | val;
            },
            REG_QUEUE_USED_HIGH => if (self.queue_sel < queues.len) {
                queues[self.queue_sel].used_gpa = (queues[self.queue_sel].used_gpa & 0x0000_0000_ffff_ffff) | (@as(u64, val) << 32);
            },
            else => {},
        }
        return null;
    }
};

pub const VirtioRng = struct {
    mmio: VirtioMmioState,
    queues: [1]VirtQueue,
    fd: i32,

    pub fn open(path: []const u8, irq: u32) !VirtioRng {
        const fd = try posix.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        return .{
            .mmio = VirtioMmioState.init(VIRTIO_ID_RNG, irq, 0),
            .queues = .{VirtQueue.init(64)},
            .fd = fd,
        };
    }

    pub fn mmioRead(self: VirtioRng, off: u64) u64 {
        return self.mmio.readReg(off, &self.queues);
    }

    pub fn mmioWrite(self: *VirtioRng, vm_fd: i32, mem: kvm.GuestMem, off: u64, val: u32) void {
        if (self.mmio.writeReg(off, val, &self.queues) != null) {
            var did = false;
            while (self.queues[0].popAvail(mem)) |head| {
                var written: u32 = 0;
                if (self.queues[0].readDesc(mem, head)) |d| {
                    if ((d.flags & VRING_DESC_F_WRITE) != 0 and d.len > 0) {
                        if (mem.slice(d.addr, d.len)) |dst| {
                            const n = posix.read(self.fd, dst) catch 0;
                            written = @intCast(n);
                        }
                    }
                }
                self.queues[0].pushUsed(mem, head, written);
                did = true;
            }
            if (did) self.mmio.raiseIrq(vm_fd);
        }
    }
};

pub const VirtioBalloon = struct {
    mmio: VirtioMmioState,
    // Virtio 1.2 queue order when STATS_VQ and FREE_PAGE_HINT are NOT negotiated:
    // 0 = inflateq, 1 = deflateq, 2 = reporting_vq (VIRTIO_BALLOON_F_REPORTING)
    queues: [3]VirtQueue,
    num_pages: u32 = 0,
    actual: u32 = 0,
    deflate_on_oom: bool = true,
    free_page_reporting: bool = true,

    pub fn init(irq: u32) VirtioBalloon {
        return initWithOptions(irq, true, true);
    }

    pub fn initWithOptions(irq: u32, deflate_on_oom: bool, free_page_reporting: bool) VirtioBalloon {
        var feats: u64 = 0;
        if (deflate_on_oom) feats |= (1 << 2); // VIRTIO_BALLOON_F_DEFLATE_ON_OOM
        if (free_page_reporting) feats |= (1 << 5); // VIRTIO_BALLOON_F_REPORTING
        return .{
            .mmio = VirtioMmioState.init(VIRTIO_ID_BALLOON, irq, feats),
            .queues = .{ VirtQueue.init(128), VirtQueue.init(128), VirtQueue.init(128) },
            .deflate_on_oom = deflate_on_oom,
            .free_page_reporting = free_page_reporting,
        };
    }

    pub fn setTargetBytes(self: *VirtioBalloon, vm_fd: i32, bytes: u64) void {
        self.num_pages = @intCast(@min(@as(u64, std.math.maxInt(u32)), bytes / 4096));
        self.mmio.config_gen +%= 1;
        self.mmio.interrupt_status |= 2;
        if (vm_fd >= 0) kvm.raiseIrqPulse(vm_fd, self.mmio.irq);
    }

    pub fn setTargetMib(self: *VirtioBalloon, vm_fd: i32, mib: u64) void {
        self.setTargetBytes(vm_fd, mib * 1024 * 1024);
    }

    pub fn mmioRead(self: VirtioBalloon, off: u64, len: u64) u64 {
        if (off >= REG_CONFIG_BASE) {
            const rel = off - REG_CONFIG_BASE;
            var cfg: [8]u8 = undefined;
            std.mem.writeInt(u32, cfg[0..4], self.num_pages, .little);
            std.mem.writeInt(u32, cfg[4..8], self.actual, .little);
            var out: u64 = 0;
            for (0..@min(len, 8)) |i| {
                if (rel + i < 8) out |= @as(u64, cfg[@intCast(rel + i)]) << @intCast(i * 8);
            }
            return out;
        }
        return self.mmio.readReg(off, &self.queues);
    }

    pub fn mmioWrite(self: *VirtioBalloon, vm_fd: i32, mem: kvm.GuestMem, off: u64, val: u32) void {
        if (off >= REG_CONFIG_BASE) {
            if (off - REG_CONFIG_BASE == 4) self.actual = val;
            return;
        }
        if (self.mmio.writeReg(off, val, &self.queues)) |qidx| {
            if (qidx >= 3) return;
            var did = false;
            while (self.queues[qidx].popAvail(mem)) |head| {
                if (qidx == 0) { // inflateq: reclaim 4KiB PFNs via MADV_DONTNEED
                    if (self.queues[0].readDesc(mem, head)) |d| {
                        if (mem.slice(d.addr, d.len)) |pfns| {
                            var off_p: usize = 0;
                            while (off_p + 4 <= pfns.len) : (off_p += 4) {
                                const pfn = std.mem.readInt(u32, pfns[off_p..][0..4], .little);
                                const gpa = @as(u64, pfn) * 4096;
                                if (mem.gpaToOff(gpa, 4096)) |moff| {
                                    _ = linux.madvise(mem.base + moff, 4096, linux.MADV.DONTNEED);
                                }
                            }
                        }
                    }
                } else if (qidx == 2 and self.free_page_reporting) {
                    // reporting_vq: each descriptor in the chain is a free guest RAM range
                    var idx: u16 = head;
                    var steps: u32 = 0;
                    while (steps < 256) : (steps += 1) {
                        const d = self.queues[2].readDesc(mem, idx) orelse break;
                        if (d.len >= 4096 and (d.addr & 0xfff) == 0) {
                            const aligned_len = d.len & ~@as(u32, 0xfff);
                            if (mem.gpaToOff(d.addr, aligned_len)) |moff| {
                                _ = linux.madvise(mem.base + moff, aligned_len, linux.MADV.DONTNEED);
                            }
                        }
                        if ((d.flags & VRING_DESC_F_NEXT) == 0) break;
                        idx = d.next;
                    }
                }
                self.queues[qidx].pushUsed(mem, head, 0);
                did = true;
            }
            if (did) self.mmio.raiseIrq(vm_fd);
        }
    }
};

pub const VirtioConsole = struct {
    mmio: VirtioMmioState,
    queues: [2]VirtQueue, // 0=RX, 1=TX
    out_fd: i32,

    pub fn init(irq: u32, out_fd: i32) VirtioConsole {
        return .{
            .mmio = VirtioMmioState.init(VIRTIO_ID_CONSOLE, irq, 1 << 0), // VIRTIO_CONSOLE_F_SIZE
            .queues = .{ VirtQueue.init(128), VirtQueue.init(128) },
            .out_fd = out_fd,
        };
    }

    pub fn mmioRead(self: VirtioConsole, off: u64, len: u64) u64 {
        if (off >= REG_CONFIG_BASE) {
            const rel = off - REG_CONFIG_BASE;
            const cfg = [_]u8{ 80, 0, 25, 0 }; // cols=80, rows=25
            var val: u64 = 0;
            for (0..@min(len, 4)) |i| {
                if (rel + i < 4) val |= @as(u64, cfg[@intCast(rel + i)]) << @intCast(i * 8);
            }
            return val;
        }
        return self.mmio.readReg(off, &self.queues);
    }

    pub fn mmioWrite(self: *VirtioConsole, vm_fd: i32, mem: kvm.GuestMem, off: u64, val: u32) void {
        if (off >= REG_CONFIG_BASE) return;
        if (self.mmio.writeReg(off, val, &self.queues)) |qidx| {
            if (qidx != 1) return;
            var did = false;
            while (self.queues[1].popAvail(mem)) |head| {
                var cur = head;
                var steps: u32 = 0;
                while (steps < 64) : (steps += 1) {
                    const d = self.queues[1].readDesc(mem, cur) orelse break;
                    if (d.len > 0 and self.out_fd >= 0) {
                        if (mem.slice(d.addr, d.len)) |s| _ = posix.write(self.out_fd, s) catch {};
                    }
                    if ((d.flags & VRING_DESC_F_NEXT) == 0) break;
                    cur = d.next;
                }
                self.queues[1].pushUsed(mem, head, 0);
                did = true;
            }
            if (did) self.mmio.raiseIrq(vm_fd);
        }
    }
};

/// Virtio 1.2 `virtio-mem` device (device ID 24) for live guest RAM hotplug/unplug
/// (`--memory size=...,hotplug_method=virtio-mem,hotplug_size=...` + `PUT /api/v1/vm.resize`).
pub const VirtioMem = struct {
    pub const BLOCK_SIZE: u64 = 2 * 1024 * 1024; // 2 MiB blocks
    const REQ_PLUG: u16 = 0;
    const REQ_UNPLUG: u16 = 1;
    const REQ_UNPLUG_ALL: u16 = 2;
    const REQ_STATE: u16 = 3;
    const RESP_ACK: u16 = 0;
    const RESP_NACK: u16 = 1;
    const RESP_ERROR: u16 = 3;
    const STATE_PLUGGED: u16 = 0;
    const STATE_UNPLUGGED: u16 = 1;
    const STATE_MIXED: u16 = 2;

    mmio: VirtioMmioState,
    queues: [1]VirtQueue,
    region_gpa: u64,
    region_size: u64,
    host_base: [*]u8,
    plugged_size: u64 = 0,
    requested_size: u64 = 0,
    plugged_bits: []u8, // 1 bit per 2 MiB block

    pub fn init(alloc: std.mem.Allocator, irq: u32, vm_fd: i32, slot: u32, region_gpa: u64, region_size: u64) !VirtioMem {
        const aligned_size = region_size & ~(BLOCK_SIZE - 1);
        if (aligned_size == 0) return error.InvalidSize;
        const m = linux.mmap(null, @intCast(aligned_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        if (linux.E.init(m) != .SUCCESS) return error.OutOfMemory;
        const host_base: [*]u8 = @ptrFromInt(m);
        _ = linux.madvise(host_base, @intCast(aligned_size), linux.MADV.DONTNEED);

        if (vm_fd >= 0) {
            var reg = kvm.KvmUserspaceMemoryRegion{
                .slot = slot,
                .flags = 0,
                .guest_phys_addr = region_gpa,
                .memory_size = aligned_size,
                .userspace_addr = m,
            };
            _ = try kvm.ioctl(vm_fd, kvm.KVM_SET_USER_MEMORY_REGION, @intFromPtr(&reg));
        }

        const nblocks: usize = @intCast(aligned_size / BLOCK_SIZE);
        const nbytes = (nblocks + 7) / 8;
        const bits = try alloc.alloc(u8, nbytes);
        @memset(bits, 0);

        return .{
            .mmio = VirtioMmioState.init(VIRTIO_ID_MEM, irq, 0),
            .queues = .{VirtQueue.init(128)},
            .region_gpa = region_gpa,
            .region_size = aligned_size,
            .host_base = host_base,
            .plugged_bits = bits,
        };
    }

    fn isPlugged(self: VirtioMem, blk: usize) bool {
        return (self.plugged_bits[blk / 8] & (@as(u8, 1) << @intCast(blk % 8))) != 0;
    }

    fn setPlugged(self: *VirtioMem, blk: usize, plugged: bool) void {
        const mask: u8 = @as(u8, 1) << @intCast(blk % 8);
        const was = (self.plugged_bits[blk / 8] & mask) != 0;
        if (plugged and !was) {
            self.plugged_bits[blk / 8] |= mask;
            self.plugged_size += BLOCK_SIZE;
        } else if (!plugged and was) {
            self.plugged_bits[blk / 8] &= ~mask;
            self.plugged_size -= BLOCK_SIZE;
        }
    }

    pub fn setRequestedSize(self: *VirtioMem, vm_fd: i32, requested_bytes: u64) bool {
        const aligned = (requested_bytes + BLOCK_SIZE - 1) & ~(BLOCK_SIZE - 1);
        if (aligned > self.region_size) return false;
        self.requested_size = aligned;
        self.mmio.config_gen +%= 1;
        self.mmio.raiseConfigIrq(vm_fd);
        return true;
    }

    pub fn mmioRead(self: VirtioMem, off: u64, len: u64) u64 {
        if (off >= REG_CONFIG_BASE) {
            const rel = off - REG_CONFIG_BASE;
            var cfg: [56]u8 = .{0} ** 56;
            std.mem.writeInt(u64, cfg[0..8], BLOCK_SIZE, .little);
            std.mem.writeInt(u16, cfg[8..10], 0, .little); // node_id
            std.mem.writeInt(u64, cfg[16..24], self.region_gpa, .little);
            std.mem.writeInt(u64, cfg[24..32], self.region_size, .little);
            std.mem.writeInt(u64, cfg[32..40], self.region_size, .little); // usable_region_size
            std.mem.writeInt(u64, cfg[40..48], self.plugged_size, .little);
            std.mem.writeInt(u64, cfg[48..56], self.requested_size, .little);
            var out: u64 = 0;
            for (0..@min(len, 8)) |i| {
                if (rel + i < cfg.len) out |= @as(u64, cfg[@intCast(rel + i)]) << @intCast(i * 8);
            }
            return out;
        }
        return self.mmio.readReg(off, &self.queues);
    }

    pub fn mmioWrite(self: *VirtioMem, vm_fd: i32, mem: kvm.GuestMem, off: u64, val: u32) void {
        if (off >= REG_CONFIG_BASE) return;
        if (self.mmio.writeReg(off, val, &self.queues)) |qidx| {
            if (qidx != 0) return;
            var did = false;
            while (self.queues[0].popAvail(mem)) |head| {
                var resp_type: u16 = RESP_ERROR;
                var resp_state: u16 = 0;
                const d_req = self.queues[0].readDesc(mem, head) orelse {
                    self.queues[0].pushUsed(mem, head, 0);
                    continue;
                };
                if (d_req.len >= 24) {
                    if (mem.slice(d_req.addr, 24)) |rb| {
                        const rtype = std.mem.readInt(u16, rb[0..2], .little);
                        const raddr = std.mem.readInt(u64, rb[8..16], .little);
                        const nb_blocks = std.mem.readInt(u16, rb[16..18], .little);
                        if (rtype == REQ_UNPLUG_ALL) {
                            _ = linux.madvise(self.host_base, @intCast(self.region_size), linux.MADV.DONTNEED);
                            @memset(self.plugged_bits, 0);
                            self.plugged_size = 0;
                            resp_type = RESP_ACK;
                        } else if (raddr >= self.region_gpa and ((raddr - self.region_gpa) % BLOCK_SIZE) == 0) {
                            const start_blk: usize = @intCast((raddr - self.region_gpa) / BLOCK_SIZE);
                            const end_blk = start_blk + nb_blocks;
                            const total_blks: usize = @intCast(self.region_size / BLOCK_SIZE);
                            if (end_blk <= total_blks and nb_blocks > 0) {
                                if (rtype == REQ_PLUG) {
                                    if (self.plugged_size + @as(u64, nb_blocks) * BLOCK_SIZE <= self.requested_size) {
                                        for (start_blk..end_blk) |b| self.setPlugged(b, true);
                                        resp_type = RESP_ACK;
                                    } else {
                                        resp_type = RESP_NACK;
                                    }
                                } else if (rtype == REQ_UNPLUG) {
                                    for (start_blk..end_blk) |b| self.setPlugged(b, false);
                                    const moff = start_blk * BLOCK_SIZE;
                                    _ = linux.madvise(self.host_base + moff, @intCast(@as(u64, nb_blocks) * BLOCK_SIZE), linux.MADV.DONTNEED);
                                    resp_type = RESP_ACK;
                                } else if (rtype == REQ_STATE) {
                                    var saw_p = false;
                                    var saw_u = false;
                                    for (start_blk..end_blk) |b| {
                                        if (self.isPlugged(b)) saw_p = true else saw_u = true;
                                    }
                                    resp_state = if (saw_p and saw_u) STATE_MIXED else if (saw_p) STATE_PLUGGED else STATE_UNPLUGGED;
                                    resp_type = RESP_ACK;
                                }
                            }
                        }
                    }
                }
                var used: u32 = 0;
                if ((d_req.flags & VRING_DESC_F_NEXT) != 0) {
                    if (self.queues[0].readDesc(mem, d_req.next)) |d_resp| {
                        if (d_resp.len >= 16) {
                            if (mem.slice(d_resp.addr, 16)) |out| {
                                @memset(out, 0);
                                std.mem.writeInt(u16, out[0..2], resp_type, .little);
                                std.mem.writeInt(u16, out[8..10], resp_state, .little);
                                used = 16;
                            }
                        }
                    }
                }
                self.queues[0].pushUsed(mem, head, used);
                did = true;
            }
            if (did) self.mmio.raiseIrq(vm_fd);
        }
    }
};

test "VirtioMem config layout and requested_size clamping" {
    var vm = try VirtioMem.init(std.testing.allocator, 10, -1, 5, 0x1_0000_0000, 16 * 1024 * 1024);
    defer std.testing.allocator.free(vm.plugged_bits);
    defer _ = linux.munmap(vm.host_base, @intCast(vm.region_size));

    try std.testing.expectEqual(@as(u64, VirtioMem.BLOCK_SIZE), vm.mmioRead(REG_CONFIG_BASE + 0, 8));
    try std.testing.expectEqual(@as(u64, 0x1_0000_0000), vm.mmioRead(REG_CONFIG_BASE + 16, 8));
    try std.testing.expectEqual(@as(u64, 16 * 1024 * 1024), vm.mmioRead(REG_CONFIG_BASE + 24, 8));
    try std.testing.expect(vm.setRequestedSize(-1, 6 * 1024 * 1024));
    try std.testing.expectEqual(@as(u64, 6 * 1024 * 1024), vm.mmioRead(REG_CONFIG_BASE + 48, 8));
    try std.testing.expect(!vm.setRequestedSize(-1, 32 * 1024 * 1024));
}
