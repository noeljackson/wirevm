const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");
const virtio = @import("virtio.zig");

pub const VIRTIO_ID_FS: u32 = 26;

const VHOST_USER_GET_FEATURES: u32 = 1;
const VHOST_USER_SET_FEATURES: u32 = 2;
const VHOST_USER_SET_OWNER: u32 = 3;
const VHOST_USER_SET_MEM_TABLE: u32 = 5;
const VHOST_USER_SET_VRING_NUM: u32 = 8;
const VHOST_USER_SET_VRING_ADDR: u32 = 9;
const VHOST_USER_SET_VRING_BASE: u32 = 10;
const VHOST_USER_SET_VRING_KICK: u32 = 12;
const VHOST_USER_SET_VRING_CALL: u32 = 13;
const VHOST_USER_SET_VRING_ENABLE: u32 = 18;
const VHOST_USER_FLAG_VERSION1: u32 = 0x1;

pub const FsSpec = struct {
    tag: []const u8,
    socket_path: []const u8,
};

const VhostHdr = extern struct {
    request: u32,
    flags: u32,
    size: u32,
};

fn sendMsgWithFd(sock_fd: i32, msg: []const u8, send_fd: ?i32) !void {
    var iov = [_]posix.iovec_const{.{ .base = msg.ptr, .len = msg.len }};
    var cbuf: [64]u8 align(@alignOf(usize)) = .{0} ** 64;
    var hdr = std.os.linux.msghdr_const{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };
    if (send_fd) |fd| {
        // cmsghdr on x86_64 Linux: 8B len, 4B level (SOL_SOCKET=1), 4B type (SCM_RIGHTS=1), 4B fd (padded to 24B)
        std.mem.writeInt(u64, cbuf[0..8], 20, .little);
        std.mem.writeInt(i32, cbuf[8..12], posix.SOL.SOCKET, .little);
        std.mem.writeInt(i32, cbuf[12..16], 1, .little); // SCM_RIGHTS
        std.mem.writeInt(i32, cbuf[16..20], fd, .little);
        hdr.control = &cbuf;
        hdr.controllen = 24;
    }
    const r = linux.sendmsg(sock_fd, &hdr, linux.MSG.NOSIGNAL);
    if (linux.E.init(r) != .SUCCESS) return error.SendFailed;
}

fn recvExact(sock_fd: i32, dst: []u8) !void {
    var done: usize = 0;
    while (done < dst.len) {
        const n = posix.read(sock_fd, dst[done..]) catch |err| switch (err) {
            error.WouldBlock => {
                var p = [_]posix.pollfd{.{ .fd = sock_fd, .events = posix.POLL.IN, .revents = 0 }};
                if ((posix.poll(&p, 2000) catch 0) <= 0) return error.Timeout;
                continue;
            },
            else => return err,
        };
        if (n == 0) return error.UnexpectedEof;
        done += n;
    }
}

pub const VirtioFs = struct {
    slot: u32,
    mmio: virtio.VirtioMmioState,
    queues: [2]virtio.VirtQueue, // 0=hiprio, 1=request
    tag: [36]u8 = .{0} ** 36,
    sock_fd: i32,
    memfd: i32,
    guest_mem: kvm.GuestMem,
    configured: bool = false,

    pub fn open(spec: FsSpec, slot: u32, irq: u32, memfd: i32, guest_mem: kvm.GuestMem) !VirtioFs {
        const fd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
        errdefer posix.close(fd);
        var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = .{0} ** 108 };
        if (spec.socket_path.len >= addr.path.len) return error.NameTooLong;
        @memcpy(addr.path[0..spec.socket_path.len], spec.socket_path);
        try posix.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));

        // Handshake: SET_OWNER + GET_FEATURES
        var h = VhostHdr{ .request = VHOST_USER_SET_OWNER, .flags = VHOST_USER_FLAG_VERSION1, .size = 0 };
        try sendMsgWithFd(fd, std.mem.asBytes(&h), null);
        h.request = VHOST_USER_GET_FEATURES;
        try sendMsgWithFd(fd, std.mem.asBytes(&h), null);
        var resp_buf: [20]u8 = undefined;
        try recvExact(fd, &resp_buf);
        const backend_feats = std.mem.readInt(u64, resp_buf[12..20], .little);

        var fs = VirtioFs{
            .slot = slot,
            .mmio = virtio.VirtioMmioState.init(VIRTIO_ID_FS, irq, backend_feats & ((1 << 32) | (1 << 28) | (1 << 29))),
            .queues = .{ virtio.VirtQueue.init(1024), virtio.VirtQueue.init(1024) },
            .sock_fd = fd,
            .memfd = memfd,
            .guest_mem = guest_mem,
        };
        const tlen = @min(spec.tag.len, 36);
        @memcpy(fs.tag[0..tlen], spec.tag[0..tlen]);
        return fs;
    }

    pub fn readConfig(self: VirtioFs, off: u64, len: u64) u64 {
        var cfg: [40]u8 = .{0} ** 40;
        @memcpy(cfg[0..36], &self.tag);
        std.mem.writeInt(u32, cfg[36..40], 1, .little); // num_request_queues = 1
        var val: u64 = 0;
        for (0..@min(len, 8)) |i| {
            if (off + i < cfg.len) val |= @as(u64, cfg[@intCast(off + i)]) << @intCast(i * 8);
        }
        return val;
    }

    pub fn mmioRead(self: VirtioFs, off: u64, len: u64) u64 {
        if (off >= virtio.REG_CONFIG_BASE) return self.readConfig(off - virtio.REG_CONFIG_BASE, len);
        return self.mmio.readReg(off, &self.queues);
    }

    fn setupBackend(self: *VirtioFs, vm_fd: i32) void {
        if (self.configured or self.memfd < 0) return;

        // SET_FEATURES
        var fmsg: [20]u8 = undefined;
        std.mem.writeInt(u32, fmsg[0..4], VHOST_USER_SET_FEATURES, .little);
        std.mem.writeInt(u32, fmsg[4..8], VHOST_USER_FLAG_VERSION1, .little);
        std.mem.writeInt(u32, fmsg[8..12], 8, .little);
        std.mem.writeInt(u64, fmsg[12..20], self.mmio.driver_features, .little);
        sendMsgWithFd(self.sock_fd, &fmsg, null) catch return;

        // SET_MEM_TABLE (1 region covering guest_mem)
        var mmsg: [12 + 8 + 32]u8 = .{0} ** 52;
        std.mem.writeInt(u32, mmsg[0..4], VHOST_USER_SET_MEM_TABLE, .little);
        std.mem.writeInt(u32, mmsg[4..8], VHOST_USER_FLAG_VERSION1, .little);
        std.mem.writeInt(u32, mmsg[8..12], 40, .little);
        std.mem.writeInt(u32, mmsg[12..16], 1, .little); // nregions = 1
        std.mem.writeInt(u64, mmsg[20..28], 0, .little); // gpa = 0
        std.mem.writeInt(u64, mmsg[28..36], self.guest_mem.size, .little);
        std.mem.writeInt(u64, mmsg[36..44], @intFromPtr(self.guest_mem.base), .little);
        std.mem.writeInt(u64, mmsg[44..52], 0, .little); // mmap_offset = 0
        sendMsgWithFd(self.sock_fd, &mmsg, self.memfd) catch return;

        const mmio_gpa = kvm.VIRTIO_MMIO_BASE_GPA + @as(u64, self.slot) * kvm.VIRTIO_MMIO_STRIDE;
        for (0..2) |q| {
            const vq = self.queues[q];
            const da = self.guest_mem.gpaToOff(vq.desc_gpa, 16) orelse return;
            const aa = self.guest_mem.gpaToOff(vq.avail_gpa, 4) orelse return;
            const ua = self.guest_mem.gpaToOff(vq.used_gpa, 4) orelse return;

            // SET_VRING_NUM & SET_VRING_BASE
            var smsg: [20]u8 = undefined;
            std.mem.writeInt(u32, smsg[0..4], VHOST_USER_SET_VRING_NUM, .little);
            std.mem.writeInt(u32, smsg[4..8], VHOST_USER_FLAG_VERSION1, .little);
            std.mem.writeInt(u32, smsg[8..12], 8, .little);
            std.mem.writeInt(u32, smsg[12..16], @intCast(q), .little);
            std.mem.writeInt(u32, smsg[16..20], vq.size, .little);
            sendMsgWithFd(self.sock_fd, &smsg, null) catch return;

            std.mem.writeInt(u32, smsg[0..4], VHOST_USER_SET_VRING_BASE, .little);
            std.mem.writeInt(u32, smsg[16..20], 0, .little);
            sendMsgWithFd(self.sock_fd, &smsg, null) catch return;

            // SET_VRING_ADDR (40B payload)
            var amsg: [52]u8 = .{0} ** 52;
            std.mem.writeInt(u32, amsg[0..4], VHOST_USER_SET_VRING_ADDR, .little);
            std.mem.writeInt(u32, amsg[4..8], VHOST_USER_FLAG_VERSION1, .little);
            std.mem.writeInt(u32, amsg[8..12], 40, .little);
            std.mem.writeInt(u32, amsg[12..16], @intCast(q), .little);
            std.mem.writeInt(u64, amsg[20..28], @intFromPtr(self.guest_mem.base + da), .little);
            std.mem.writeInt(u64, amsg[28..36], @intFromPtr(self.guest_mem.base + ua), .little);
            std.mem.writeInt(u64, amsg[36..44], @intFromPtr(self.guest_mem.base + aa), .little);
            sendMsgWithFd(self.sock_fd, &amsg, null) catch return;

            // KVM_IOEVENTFD + KVM_IRQFD + SET_VRING_KICK/CALL/ENABLE
            const kfd: i32 = @intCast(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
            const cfd: i32 = @intCast(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
            if (kfd < 0 or cfd < 0) return;
            var ioev = kvm.KvmIoeventfd{
                .datamatch = q,
                .addr = mmio_gpa + virtio.REG_QUEUE_NOTIFY,
                .len = 4,
                .fd = kfd,
                .flags = kvm.KVM_IOEVENTFD_FLAG_DATAMATCH,
            };
            _ = kvm.ioctlRaw(vm_fd, kvm.KVM_IOEVENTFD, @intFromPtr(&ioev));
            var irqfd = kvm.KvmIrqfd{ .fd = @intCast(cfd), .gsi = self.mmio.irq };
            _ = kvm.ioctlRaw(vm_fd, kvm.KVM_IRQFD, @intFromPtr(&irqfd));

            var fdmsg: [20]u8 = undefined;
            std.mem.writeInt(u32, fdmsg[0..4], VHOST_USER_SET_VRING_KICK, .little);
            std.mem.writeInt(u32, fdmsg[4..8], VHOST_USER_FLAG_VERSION1, .little);
            std.mem.writeInt(u32, fdmsg[8..12], 8, .little);
            std.mem.writeInt(u64, fdmsg[12..20], q, .little);
            sendMsgWithFd(self.sock_fd, &fdmsg, kfd) catch return;

            std.mem.writeInt(u32, fdmsg[0..4], VHOST_USER_SET_VRING_CALL, .little);
            sendMsgWithFd(self.sock_fd, &fdmsg, cfd) catch return;

            std.mem.writeInt(u32, smsg[0..4], VHOST_USER_SET_VRING_ENABLE, .little);
            std.mem.writeInt(u32, smsg[16..20], 1, .little);
            sendMsgWithFd(self.sock_fd, &smsg, null) catch return;
        }
        self.configured = true;
    }

    pub fn mmioWrite(self: *VirtioFs, vm_fd: i32, off: u64, val: u32) void {
        if (off >= virtio.REG_CONFIG_BASE) return;
        _ = self.mmio.writeReg(off, val, &self.queues);
        if (off == virtio.REG_STATUS and (val & 4) != 0 and self.queues[0].ready and self.queues[1].ready) {
            self.setupBackend(vm_fd);
        }
    }
};
