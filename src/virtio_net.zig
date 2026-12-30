const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");
const virtio = @import("virtio.zig");

const VIRTIO_NET_F_MAC: u64 = 1 << 5;
const VIRTIO_NET_F_STATUS: u64 = 1 << 16;

const TUNSETIFF: u32 = 0x400454ca;
const TUNSETVNETHDRSZ: u32 = 0x400454d8;
const IFF_TAP: u16 = 0x0002;
const IFF_NO_PI: u16 = 0x1000;
const IFF_VNET_HDR: u16 = 0x4000;

const VHOST_SET_FEATURES: u32 = 0x4008af00;
const VHOST_SET_OWNER: u32 = 0xaf01;
const VHOST_SET_MEM_TABLE: u32 = 0x4008af03;
const VHOST_SET_VRING_NUM: u32 = 0x4008af10;
const VHOST_SET_VRING_ADDR: u32 = 0x4028af11;
const VHOST_SET_VRING_BASE: u32 = 0x4008af12;
const VHOST_SET_VRING_KICK: u32 = 0x4008af20;
const VHOST_SET_VRING_CALL: u32 = 0x4008af21;
const VHOST_NET_SET_BACKEND: u32 = 0x4008af30;

pub const NetSpec = struct {
    tap: []const u8,
    mac: [6]u8 = .{ 0x52, 0x54, 0x00, 0x12, 0x34, 0x56 },
};

const IfReq = extern struct {
    name: [16]u8 = .{0} ** 16,
    flags: u16 = 0,
    pad: [22]u8 = .{0} ** 22,
};

const VhostMemRegion = extern struct {
    guest_phys_addr: u64 = 0,
    memory_size: u64 = 0,
    userspace_addr: u64 = 0,
    flags_padding: u64 = 0,
};

const VhostMemTable2 = extern struct {
    nregions: u32 = 0,
    padding: u32 = 0,
    regions: [2]VhostMemRegion = .{ .{}, .{} },
};

const VhostVringState = extern struct { index: u32, num: u32 };
const VhostVringFile = extern struct { index: u32, fd: i32 };
const VhostVringAddr = extern struct {
    index: u32 = 0,
    flags: u32 = 0,
    desc_user_addr: u64 = 0,
    used_user_addr: u64 = 0,
    avail_user_addr: u64 = 0,
    log_guest_addr: u64 = 0,
};

pub const VirtioNet = struct {
    slot: u32,
    mmio: virtio.VirtioMmioState,
    queues: [2]virtio.VirtQueue, // 0=RX, 1=TX
    tap_fd: i32,
    vhost_fd: i32 = -1,
    mac: [6]u8,

    pub fn open(spec: NetSpec, slot: u32, irq: u32) !VirtioNet {
        const fd = try posix.open("/dev/net/tun", .{ .ACCMODE = .RDWR, .NONBLOCK = true, .CLOEXEC = true }, 0);
        errdefer posix.close(fd);
        var ifr = IfReq{ .flags = IFF_TAP | IFF_NO_PI | IFF_VNET_HDR };
        const n = @min(spec.tap.len, 15);
        @memcpy(ifr.name[0..n], spec.tap[0..n]);
        _ = try kvm.ioctl(fd, TUNSETIFF, @intFromPtr(&ifr));
        var hdr_sz: i32 = 12;
        _ = kvm.ioctlRaw(fd, TUNSETVNETHDRSZ, @intFromPtr(&hdr_sz));
        return fromFd(fd, spec.mac, slot, irq);
    }

    pub fn fromFd(tap_fd: i32, mac: [6]u8, slot: u32, irq: u32) VirtioNet {
        return .{
            .slot = slot,
            .mmio = virtio.VirtioMmioState.init(virtio.VIRTIO_ID_NET, irq, VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS),
            .queues = .{ virtio.VirtQueue.init(256), virtio.VirtQueue.init(256) },
            .tap_fd = tap_fd,
            .mac = mac,
        };
    }

    pub fn readConfig(self: VirtioNet, off: u64, len: u64) u64 {
        const cfg: [8]u8 = .{ self.mac[0], self.mac[1], self.mac[2], self.mac[3], self.mac[4], self.mac[5], 1, 0 };
        var val: u64 = 0;
        for (0..@min(len, 8)) |i| {
            if (off + i < 8) val |= @as(u64, cfg[@intCast(off + i)]) << @intCast(i * 8);
        }
        return val;
    }

    pub fn mmioRead(self: VirtioNet, off: u64, len: u64) u64 {
        if (off >= virtio.REG_CONFIG_BASE) return self.readConfig(off - virtio.REG_CONFIG_BASE, len);
        return self.mmio.readReg(off, &self.queues);
    }

    fn tryVhostAttach(self: *VirtioNet, vm_fd: i32, mem: kvm.GuestMem) void {
        if (self.vhost_fd >= 0 or vm_fd < 0 or self.tap_fd < 0) return;
        const vfd = posix.open("/dev/vhost-net", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0) catch return;
        if (kvm.ioctlRaw(vfd, VHOST_SET_OWNER, 0) < 0) {
            posix.close(vfd);
            return;
        }
        var feats: u64 = 0;
        _ = kvm.ioctlRaw(vfd, VHOST_SET_FEATURES, @intFromPtr(&feats));
        var mt = VhostMemTable2{};
        if (mem.size <= kvm.PCI_MMIO_HOLE_START) {
            mt.nregions = 1;
            mt.regions[0] = .{ .guest_phys_addr = 0, .memory_size = mem.size, .userspace_addr = @intFromPtr(mem.base) };
        } else {
            mt.nregions = 2;
            mt.regions[0] = .{ .guest_phys_addr = 0, .memory_size = kvm.PCI_MMIO_HOLE_START, .userspace_addr = @intFromPtr(mem.base) };
            mt.regions[1] = .{ .guest_phys_addr = kvm.PCI_MMIO_HOLE_END, .memory_size = mem.size - kvm.PCI_MMIO_HOLE_START, .userspace_addr = @intFromPtr(mem.base) + kvm.PCI_MMIO_HOLE_START };
        }
        if (kvm.ioctlRaw(vfd, VHOST_SET_MEM_TABLE, @intFromPtr(&mt)) < 0) {
            posix.close(vfd);
            return;
        }
        const mmio_gpa = kvm.VIRTIO_MMIO_BASE_GPA + @as(u64, self.slot) * kvm.VIRTIO_MMIO_STRIDE;
        for (0..2) |q| {
            const vq = self.queues[q];
            const da = mem.gpaToOff(vq.desc_gpa, 16) orelse { posix.close(vfd); return; };
            const aa = mem.gpaToOff(vq.avail_gpa, 4) orelse { posix.close(vfd); return; };
            const ua = mem.gpaToOff(vq.used_gpa, 4) orelse { posix.close(vfd); return; };
            var num = VhostVringState{ .index = @intCast(q), .num = vq.size };
            var base = VhostVringState{ .index = @intCast(q), .num = 0 };
            var addr = VhostVringAddr{
                .index = @intCast(q),
                .desc_user_addr = @intFromPtr(mem.base + da),
                .avail_user_addr = @intFromPtr(mem.base + aa),
                .used_user_addr = @intFromPtr(mem.base + ua),
            };
            const kfd: i32 = @intCast(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
            const cfd: i32 = @intCast(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
            if (kfd < 0 or cfd < 0) { posix.close(vfd); return; }
            var ioev = kvm.KvmIoeventfd{ .datamatch = q, .addr = mmio_gpa + virtio.REG_QUEUE_NOTIFY, .len = 4, .fd = kfd, .flags = kvm.KVM_IOEVENTFD_FLAG_DATAMATCH };
            var irqfd = kvm.KvmIrqfd{ .fd = @intCast(cfd), .gsi = self.mmio.irq };
            var kick = VhostVringFile{ .index = @intCast(q), .fd = kfd };
            var call = VhostVringFile{ .index = @intCast(q), .fd = cfd };
            var backend = VhostVringFile{ .index = @intCast(q), .fd = self.tap_fd };
            if (kvm.ioctlRaw(vfd, VHOST_SET_VRING_NUM, @intFromPtr(&num)) < 0 or
                kvm.ioctlRaw(vfd, VHOST_SET_VRING_BASE, @intFromPtr(&base)) < 0 or
                kvm.ioctlRaw(vfd, VHOST_SET_VRING_ADDR, @intFromPtr(&addr)) < 0 or
                kvm.ioctlRaw(vm_fd, kvm.KVM_IOEVENTFD, @intFromPtr(&ioev)) < 0 or
                kvm.ioctlRaw(vm_fd, kvm.KVM_IRQFD, @intFromPtr(&irqfd)) < 0 or
                kvm.ioctlRaw(vfd, VHOST_SET_VRING_KICK, @intFromPtr(&kick)) < 0 or
                kvm.ioctlRaw(vfd, VHOST_SET_VRING_CALL, @intFromPtr(&call)) < 0 or
                kvm.ioctlRaw(vfd, VHOST_NET_SET_BACKEND, @intFromPtr(&backend)) < 0)
            {
                posix.close(kfd);
                posix.close(cfd);
                posix.close(vfd);
                return;
            }
        }
        self.vhost_fd = vfd;
    }

    pub fn mmioWrite(self: *VirtioNet, vm_fd: i32, mem: kvm.GuestMem, off: u64, val: u32) void {
        if (off >= virtio.REG_CONFIG_BASE) return;
        const notify = self.mmio.writeReg(off, val, &self.queues);
        if (off == virtio.REG_QUEUE_READY and val != 0 and self.queues[0].ready and self.queues[1].ready) {
            self.tryVhostAttach(vm_fd, mem);
        }
        if (notify) |qidx| {
            if (qidx == 1 and self.vhost_fd < 0) self.processTx(vm_fd, mem);
        }
    }

    fn processTx(self: *VirtioNet, vm_fd: i32, mem: kvm.GuestMem) void {
        var did = false;
        while (self.queues[1].popAvail(mem)) |head| {
            var iovs: [64]posix.iovec_const = undefined;
            var niov: usize = 0;
            var cur = head;
            var steps: u32 = 0;
            while (steps < 64 and niov < 64) : (steps += 1) {
                const d = self.queues[1].readDesc(mem, cur) orelse break;
                if (d.len > 0) {
                    if (mem.slice(d.addr, d.len)) |s| {
                        iovs[niov] = .{ .base = s.ptr, .len = s.len };
                        niov += 1;
                    }
                }
                if ((d.flags & virtio.VRING_DESC_F_NEXT) == 0) break;
                cur = d.next;
            }
            if (niov > 0 and self.tap_fd >= 0) {
                _ = linux.writev(self.tap_fd, &iovs, @intCast(niov));
            }
            self.queues[1].pushUsed(mem, head, 0);
            did = true;
        }
        if (did) self.mmio.raiseIrq(vm_fd);
    }

    pub fn pollRx(self: *VirtioNet, vm_fd: i32, mem: kvm.GuestMem) u32 {
        if (self.vhost_fd >= 0 or self.tap_fd < 0 or !self.queues[0].ready) return 0;
        var delivered: u32 = 0;
        var pkt: [2048]u8 = undefined;
        while (self.queues[0].popAvail(mem)) |head| {
            const n = posix.read(self.tap_fd, &pkt) catch {
                self.queues[0].next_avail -%= 1;
                break;
            };
            if (n == 0) {
                self.queues[0].next_avail -%= 1;
                break;
            }
            var copied: usize = 0;
            var cur = head;
            var steps: u32 = 0;
            while (copied < n and steps < 64) : (steps += 1) {
                const d = self.queues[0].readDesc(mem, cur) orelse break;
                if ((d.flags & virtio.VRING_DESC_F_WRITE) != 0 and d.len > 0) {
                    const chunk = @min(@as(usize, d.len), n - copied);
                    if (mem.slice(d.addr, chunk)) |dst| {
                        @memcpy(dst, pkt[copied .. copied + chunk]);
                        copied += chunk;
                    }
                }
                if ((d.flags & virtio.VRING_DESC_F_NEXT) == 0) break;
                cur = d.next;
            }
            self.queues[0].pushUsed(mem, head, @intCast(copied));
            delivered += 1;
        }
        if (delivered > 0) self.mmio.raiseIrq(vm_fd);
        return delivered;
    }
};

test "VirtioNet RX/TX round-trip over socketpair" {
    var sv: [2]i32 = .{ -1, -1 };
    const r = linux.socketpair(posix.AF.UNIX, posix.SOCK.DGRAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0, &sv);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.E.init(r));
    defer posix.close(sv[0]);
    defer posix.close(sv[1]);

    var ram: [65536]u8 align(4096) = .{0} ** 65536;
    const mem = kvm.GuestMem{ .base = &ram, .size = ram.len };
    var net = VirtioNet.fromFd(sv[0], .{ 0x52, 0x54, 0, 0x12, 0x34, 0x56 }, 0, 5);
    net.queues[0].desc_gpa = 0x1000;
    net.queues[0].avail_gpa = 0x2000;
    net.queues[0].used_gpa = 0x3000;
    net.queues[0].size = 16;
    net.queues[0].ready = true;
    try mem.writeInt(u64, 0x1000, 0x4000);
    try mem.writeInt(u32, 0x1008, 256);
    try mem.writeInt(u16, 0x100c, virtio.VRING_DESC_F_WRITE);
    try mem.writeInt(u16, 0x2002, 1);

    const pkt = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef };
    _ = try posix.write(sv[1], &pkt);
    try std.testing.expectEqual(@as(u32, 1), net.pollRx(-1, mem));
    try std.testing.expectEqual(@as(u8, 0xde), ram[0x400c]);
    try std.testing.expectEqual(@as(u8, 0xef), ram[0x400f]);

    net.queues[1].desc_gpa = 0x5000;
    net.queues[1].avail_gpa = 0x6000;
    net.queues[1].used_gpa = 0x7000;
    net.queues[1].size = 16;
    net.queues[1].ready = true;
    try mem.writeInt(u64, 0x5000, 0x4000);
    try mem.writeInt(u32, 0x5008, 16);
    try mem.writeInt(u16, 0x6002, 1);
    net.mmioWrite(-1, mem, virtio.REG_QUEUE_NOTIFY, 1);

    var got: [32]u8 = undefined;
    const gn = try posix.read(sv[1], &got);
    try std.testing.expectEqual(@as(usize, 16), gn);
    try std.testing.expectEqual(@as(u8, 0xde), got[12]);
}
