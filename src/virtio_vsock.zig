const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");
const virtio = @import("virtio.zig");

const VSOCK_HOST_CID: u64 = 2;
const VSOCK_TYPE_STREAM: u16 = 1;
const VSOCK_OP_REQUEST: u16 = 1;
const VSOCK_OP_RESPONSE: u16 = 2;
const VSOCK_OP_RST: u16 = 3;
const VSOCK_OP_SHUTDOWN: u16 = 4;
const VSOCK_OP_RW: u16 = 5;
const VSOCK_OP_CREDIT_UPDATE: u16 = 6;
const VSOCK_OP_CREDIT_REQUEST: u16 = 7;
const VSOCK_BUF_ALLOC: u32 = 1024 * 1024; // 1 MiB credit window

const VSOCK_HDR_LEN: usize = 44;

const VsockHdr = extern struct {
    src_cid: u64,
    dst_cid: u64,
    src_port: u32,
    dst_port: u32,
    len: u32,
    sock_type: u16,
    op: u16,
    flags: u32,
    buf_alloc: u32,
    fwd_cnt: u32,
};

pub const VsockSpec = struct {
    cid: u64,
    socket_path: []const u8,
    id: []const u8,
};

const VsockConn = struct {
    fd: i32,
    guest_port: u32,
    host_port: u32,
    fwd_cnt: u32 = 0,
    last_credit_sent: u32 = 0,
    peer_buf_alloc: u32 = 65536,
    peer_fwd_cnt: u32 = 0,
    tx_cnt: u32 = 0,
    credit_req_sent: bool = false,
    pending_host_ok: bool = false,

    pub fn peerCredit(self: VsockConn) u32 {
        const in_flight = self.tx_cnt -% self.peer_fwd_cnt;
        if (in_flight >= self.peer_buf_alloc) return 0;
        return self.peer_buf_alloc - in_flight;
    }

    fn updatePeerCredit(self: *VsockConn, hdr: VsockHdr) void {
        if (hdr.buf_alloc > 0) self.peer_buf_alloc = hdr.buf_alloc;
        if (hdr.fwd_cnt != self.peer_fwd_cnt) {
            self.peer_fwd_cnt = hdr.fwd_cnt;
            self.credit_req_sent = false;
        }
    }
};

pub const VirtioVsock = struct {
    alloc: std.mem.Allocator,
    slot: u32,
    mmio: virtio.VirtioMmioState,
    queues: [3]virtio.VirtQueue, // 0=RX, 1=TX, 2=EV
    cid: u64,
    socket_path: []const u8,
    id: []const u8,
    listen_fd: i32 = -1,
    next_host_port: u32 = 10000,
    rx_kick_fd: i32 = -1,
    tx_kick_fd: i32 = -1,
    conns: std.ArrayList(VsockConn),

    pub fn init(alloc: std.mem.Allocator, spec: VsockSpec, slot: u32, irq: u32) VirtioVsock {
        var lfd: i32 = -1;
        posix.unlink(spec.socket_path) catch {};
        if (posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0)) |fd| {
            var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = .{0} ** 108 };
            if (spec.socket_path.len < addr.path.len) {
                @memcpy(addr.path[0..spec.socket_path.len], spec.socket_path);
                if (posix.bind(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un))) |_| {
                    if (posix.listen(fd, 32)) |_| {
                        lfd = fd;
                    } else |_| posix.close(fd);
                } else |_| posix.close(fd);
            } else posix.close(fd);
        } else |_| {}
        return .{
            .alloc = alloc,
            .slot = slot,
            .mmio = virtio.VirtioMmioState.init(virtio.VIRTIO_ID_VSOCK, irq, 0),
            .queues = .{ virtio.VirtQueue.init(256), virtio.VirtQueue.init(256), virtio.VirtQueue.init(64) },
            .cid = spec.cid,
            .socket_path = spec.socket_path,
            .id = spec.id,
            .listen_fd = lfd,
            .conns = std.ArrayList(VsockConn).init(alloc),
        };
    }

    pub fn mmioRead(self: VirtioVsock, off: u64, len: u64) u64 {
        if (off >= virtio.REG_CONFIG_BASE) {
            const rel = off - virtio.REG_CONFIG_BASE;
            var cfg: [8]u8 = undefined;
            std.mem.writeInt(u64, &cfg, self.cid, .little);
            var out: u64 = 0;
            for (0..@min(len, 8)) |i| {
                if (rel + i < 8) out |= @as(u64, cfg[@intCast(rel + i)]) << @intCast(i * 8);
            }
            return out;
        }
        return self.mmio.readReg(off, &self.queues);
    }

    pub fn mmioWrite(self: *VirtioVsock, vm_fd: i32, mem: kvm.GuestMem, off: u64, val: u32) void {
        if (off >= virtio.REG_CONFIG_BASE) return;
        const notify = self.mmio.writeReg(off, val, &self.queues);
        if (off == virtio.REG_QUEUE_READY and val != 0 and (self.mmio.queue_sel == 0 or self.mmio.queue_sel == 1) and vm_fd >= 0) {
            const target_fd = if (self.mmio.queue_sel == 0) &self.rx_kick_fd else &self.tx_kick_fd;
            if (target_fd.* < 0) {
                const kfd: i32 = @intCast(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
                if (kfd >= 0) {
                    const mmio_gpa = kvm.VIRTIO_MMIO_BASE_GPA + @as(u64, self.slot) * kvm.VIRTIO_MMIO_STRIDE;
                    var ioev = kvm.KvmIoeventfd{
                        .datamatch = self.mmio.queue_sel,
                        .addr = mmio_gpa + virtio.REG_QUEUE_NOTIFY,
                        .len = 4,
                        .fd = kfd,
                        .flags = kvm.KVM_IOEVENTFD_FLAG_DATAMATCH,
                    };
                    if (kvm.ioctlRaw(vm_fd, kvm.KVM_IOEVENTFD, @intFromPtr(&ioev)) == 0) {
                        target_fd.* = kfd;
                    } else {
                        posix.close(kfd);
                    }
                }
            }
        }
        if (notify) |qidx| {
            if (qidx == 1) self.processTx(vm_fd, mem);
        }
    }

    fn peekRxPayloadCap(self: VirtioVsock, mem: kvm.GuestMem) ?usize {
        const head = self.queues[0].peekAvail(mem) orelse return null;
        var total_w: usize = 0;
        var cur_idx = head;
        var steps: u32 = 0;
        while (steps < 64) : (steps += 1) {
            const d = self.queues[0].readDesc(mem, cur_idx) orelse break;
            if ((d.flags & virtio.VRING_DESC_F_WRITE) != 0) total_w += d.len;
            if ((d.flags & virtio.VRING_DESC_F_NEXT) == 0) break;
            cur_idx = d.next;
        }
        if (total_w <= VSOCK_HDR_LEN) return 0;
        return total_w - VSOCK_HDR_LEN;
    }

    fn sendRxPacketNoIrq(self: *VirtioVsock, mem: kvm.GuestMem, hdr: VsockHdr, payload: []const u8) bool {
        const head = self.queues[0].popAvail(mem) orelse return false;
        const h_bytes = std.mem.asBytes(&hdr)[0..VSOCK_HDR_LEN];
        var h_off: usize = 0;
        var p_off: usize = 0;
        var cur_idx = head;
        var steps: u32 = 0;
        while (steps < 64) : (steps += 1) {
            const d = self.queues[0].readDesc(mem, cur_idx) orelse break;
            if ((d.flags & virtio.VRING_DESC_F_WRITE) != 0 and d.len > 0) {
                if (mem.slice(d.addr, d.len)) |dst| {
                    var pos: usize = 0;
                    if (h_off < h_bytes.len) {
                        const n = @min(dst.len, h_bytes.len - h_off);
                        @memcpy(dst[0..n], h_bytes[h_off .. h_off + n]);
                        h_off += n;
                        pos += n;
                    }
                    if (pos < dst.len and p_off < payload.len) {
                        const n = @min(dst.len - pos, payload.len - p_off);
                        @memcpy(dst[pos .. pos + n], payload[p_off .. p_off + n]);
                        p_off += n;
                    }
                }
            }
            if ((d.flags & virtio.VRING_DESC_F_NEXT) == 0) break;
            cur_idx = d.next;
        }
        self.queues[0].pushUsed(mem, head, @intCast(h_off + p_off));
        return true;
    }

    fn sendRxPacket(self: *VirtioVsock, vm_fd: i32, mem: kvm.GuestMem, hdr: VsockHdr, payload: []const u8) bool {
        if (!self.sendRxPacketNoIrq(mem, hdr, payload)) return false;
        self.mmio.raiseIrq(vm_fd);
        return true;
    }

    fn connectHostUnix(self: *VirtioVsock, port: u32) ?i32 {
        var path_buf: [256]u8 = undefined;
        const full = std.fmt.bufPrint(&path_buf, "{s}_{d}", .{ self.socket_path, port }) catch return null;
        const fd = posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0) catch return null;
        var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = .{0} ** 108 };
        if (full.len >= addr.path.len) {
            posix.close(fd);
            return null;
        }
        @memcpy(addr.path[0..full.len], full);
        posix.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un)) catch {
            posix.close(fd);
            return null;
        };
        const fl = linux.fcntl(fd, linux.F.GETFL, 0);
        _ = linux.fcntl(fd, linux.F.SETFL, fl | @as(u32, @bitCast(posix.O{ .NONBLOCK = true })));
        const bufsz: i32 = 1024 * 1024;
        posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&bufsz)) catch {};
        posix.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&bufsz)) catch {};
        return fd;
    }

    fn findConn(self: *VirtioVsock, guest_port: u32, host_port: u32) ?*VsockConn {
        for (self.conns.items) |*c| {
            if (c.guest_port == guest_port and c.host_port == host_port) return c;
        }
        return null;
    }

    pub fn processTx(self: *VirtioVsock, vm_fd: i32, mem: kvm.GuestMem) void {
        var did = false;
        while (self.queues[1].popAvail(mem)) |head| {
            const d0 = self.queues[1].readDesc(mem, head) orelse {
                self.queues[1].pushUsed(mem, head, 0);
                continue;
            };
            if (d0.len < VSOCK_HDR_LEN) {
                self.queues[1].pushUsed(mem, head, 0);
                continue;
            }
            const hslice = mem.slice(d0.addr, VSOCK_HDR_LEN) orelse {
                self.queues[1].pushUsed(mem, head, 0);
                continue;
            };
            var hdr_raw: [@sizeOf(VsockHdr)]u8 = .{0} ** @sizeOf(VsockHdr);
            @memcpy(hdr_raw[0..VSOCK_HDR_LEN], hslice);
            const hdr = std.mem.bytesToValue(VsockHdr, &hdr_raw);

            if (hdr.op == VSOCK_OP_REQUEST) {
                if (self.connectHostUnix(hdr.dst_port)) |fd| {
                    self.conns.append(.{
                        .fd = fd,
                        .guest_port = hdr.src_port,
                        .host_port = hdr.dst_port,
                        .peer_buf_alloc = if (hdr.buf_alloc > 0) hdr.buf_alloc else 65536,
                        .peer_fwd_cnt = hdr.fwd_cnt,
                    }) catch {
                        posix.close(fd);
                    };
                    _ = self.sendRxPacket(vm_fd, mem, .{
                        .src_cid = VSOCK_HOST_CID,
                        .dst_cid = self.cid,
                        .src_port = hdr.dst_port,
                        .dst_port = hdr.src_port,
                        .len = 0,
                        .sock_type = VSOCK_TYPE_STREAM,
                        .op = VSOCK_OP_RESPONSE,
                        .flags = 0,
                        .buf_alloc = VSOCK_BUF_ALLOC,
                        .fwd_cnt = 0,
                    }, &.{});
                } else {
                    _ = self.sendRxPacket(vm_fd, mem, .{
                        .src_cid = VSOCK_HOST_CID,
                        .dst_cid = self.cid,
                        .src_port = hdr.dst_port,
                        .dst_port = hdr.src_port,
                        .len = 0,
                        .sock_type = VSOCK_TYPE_STREAM,
                        .op = VSOCK_OP_RST,
                        .flags = 0,
                        .buf_alloc = VSOCK_BUF_ALLOC,
                        .fwd_cnt = 0,
                    }, &.{});
                }
            } else if (hdr.op == VSOCK_OP_RESPONSE) {
                // Guest accepted a host-initiated CONNECT <port>\n
                if (self.findConn(hdr.src_port, hdr.dst_port)) |conn| {
                    conn.updatePeerCredit(hdr);
                    if (conn.pending_host_ok) {
                        conn.pending_host_ok = false;
                        var ok_buf: [32]u8 = undefined;
                        const ok_msg = std.fmt.bufPrint(&ok_buf, "OK {d}\n", .{conn.host_port}) catch "OK 0\n";
                        _ = posix.write(conn.fd, ok_msg) catch {};
                    }
                }
            } else if (hdr.op == VSOCK_OP_CREDIT_UPDATE) {
                if (self.findConn(hdr.src_port, hdr.dst_port)) |conn| {
                    conn.updatePeerCredit(hdr);
                }
            } else if (hdr.op == VSOCK_OP_RW) {
                if (self.findConn(hdr.src_port, hdr.dst_port)) |conn| {
                    conn.updatePeerCredit(hdr);
                    var iovs: [64]posix.iovec_const = undefined;
                    var niov: usize = 0;
                    var rem: usize = hdr.len;
                    if (d0.len > VSOCK_HDR_LEN and rem > 0) {
                        const avail = d0.len - VSOCK_HDR_LEN;
                        const take = @min(avail, rem);
                        if (mem.slice(d0.addr + VSOCK_HDR_LEN, take)) |s| {
                            iovs[niov] = .{ .base = s.ptr, .len = s.len };
                            niov += 1;
                            rem -= take;
                        }
                    }
                    var cur = d0;
                    var steps: u32 = 0;
                    while ((cur.flags & virtio.VRING_DESC_F_NEXT) != 0 and rem > 0 and niov < 64 and steps < 64) : (steps += 1) {
                        cur = self.queues[1].readDesc(mem, cur.next) orelse break;
                        const take = @min(@as(usize, cur.len), rem);
                        if (take > 0) {
                            if (mem.slice(cur.addr, take)) |s| {
                                iovs[niov] = .{ .base = s.ptr, .len = s.len };
                                niov += 1;
                                rem -= take;
                            }
                        }
                    }
                    var idx: usize = 0;
                    var sent: u32 = 0;
                    while (idx < niov) {
                        const r = linux.writev(conn.fd, iovs[idx..].ptr, @intCast(niov - idx));
                        const err = linux.E.init(r);
                        if (err == .AGAIN or err == .INTR) {
                            var p = [_]posix.pollfd{.{ .fd = conn.fd, .events = posix.POLL.OUT, .revents = 0 }};
                            if ((posix.poll(&p, 50) catch 0) <= 0) break;
                            continue;
                        }
                        if (err != .SUCCESS) break;
                        var adv: usize = r;
                        sent +%= @intCast(r);
                        while (idx < niov and adv >= iovs[idx].len) {
                            adv -= iovs[idx].len;
                            idx += 1;
                        }
                        if (idx < niov and adv > 0) {
                            iovs[idx].base += adv;
                            iovs[idx].len -= adv;
                        }
                    }
                    conn.fwd_cnt +%= sent;
                    _ = kvm.g_stat_vsock_tx_bytes.fetchAdd(sent, .monotonic);
                    if (conn.fwd_cnt -% conn.last_credit_sent >= VSOCK_BUF_ALLOC / 4) {
                        conn.last_credit_sent = conn.fwd_cnt;
                        _ = self.sendRxPacket(vm_fd, mem, .{
                            .src_cid = VSOCK_HOST_CID,
                            .dst_cid = self.cid,
                            .src_port = conn.host_port,
                            .dst_port = conn.guest_port,
                            .len = 0,
                            .sock_type = VSOCK_TYPE_STREAM,
                            .op = VSOCK_OP_CREDIT_UPDATE,
                            .flags = 0,
                            .buf_alloc = VSOCK_BUF_ALLOC,
                            .fwd_cnt = conn.fwd_cnt,
                        }, &.{});
                    }
                }
            } else if (hdr.op == VSOCK_OP_CREDIT_REQUEST) {
                if (self.findConn(hdr.src_port, hdr.dst_port)) |conn| {
                    conn.last_credit_sent = conn.fwd_cnt;
                    _ = self.sendRxPacket(vm_fd, mem, .{
                        .src_cid = VSOCK_HOST_CID,
                        .dst_cid = self.cid,
                        .src_port = conn.host_port,
                        .dst_port = conn.guest_port,
                        .len = 0,
                        .sock_type = VSOCK_TYPE_STREAM,
                        .op = VSOCK_OP_CREDIT_UPDATE,
                        .flags = 0,
                        .buf_alloc = VSOCK_BUF_ALLOC,
                        .fwd_cnt = conn.fwd_cnt,
                    }, &.{});
                }
            } else if (hdr.op == VSOCK_OP_SHUTDOWN or hdr.op == VSOCK_OP_RST) {
                for (self.conns.items, 0..) |c, ci| {
                    if (c.guest_port == hdr.src_port and c.host_port == hdr.dst_port) {
                        posix.close(c.fd);
                        _ = self.conns.swapRemove(ci);
                        break;
                    }
                }
            }

            self.queues[1].pushUsed(mem, head, 0);
            did = true;
        }
        if (did) self.mmio.raiseIrq(vm_fd);
    }

    pub fn pollHost(self: *VirtioVsock, vm_fd: i32, mem: kvm.GuestMem) void {
        if (self.listen_fd >= 0) {
            while (true) {
                const cfd = posix.accept(self.listen_fd, null, null, posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC) catch break;
                var line: [64]u8 = undefined;
                var p = [_]posix.pollfd{.{ .fd = cfd, .events = posix.POLL.IN, .revents = 0 }};
                _ = posix.poll(&p, 200) catch 0;
                const rn = posix.read(cfd, &line) catch 0;
                if (rn > 8 and std.mem.startsWith(u8, line[0..rn], "CONNECT ")) {
                    const trimmed = std.mem.trim(u8, line[8..rn], " \t\r\n");
                    if (std.fmt.parseInt(u32, trimmed, 10)) |gport| {
                        const hport = self.next_host_port;
                        self.next_host_port +%= 1;
                        self.conns.append(.{
                            .fd = cfd,
                            .guest_port = gport,
                            .host_port = hport,
                            .pending_host_ok = true,
                        }) catch {
                            posix.close(cfd);
                            continue;
                        };
                        if (!self.sendRxPacket(vm_fd, mem, .{
                            .src_cid = VSOCK_HOST_CID,
                            .dst_cid = self.cid,
                            .src_port = hport,
                            .dst_port = gport,
                            .len = 0,
                            .sock_type = VSOCK_TYPE_STREAM,
                            .op = VSOCK_OP_REQUEST,
                            .flags = 0,
                            .buf_alloc = VSOCK_BUF_ALLOC,
                            .fwd_cnt = 0,
                        }, &.{})) {
                            _ = self.conns.pop();
                            posix.close(cfd);
                        }
                        continue;
                    } else |_| {}
                }
                posix.close(cfd);
            }
        }
        if (self.rx_kick_fd >= 0) {
            var cnt: u64 = 0;
            _ = posix.read(self.rx_kick_fd, std.mem.asBytes(&cnt)) catch 0;
        }
        if (self.tx_kick_fd >= 0) {
            var cnt: u64 = 0;
            if ((posix.read(self.tx_kick_fd, std.mem.asBytes(&cnt)) catch 0) > 0) {
                self.processTx(vm_fd, mem);
            }
        }
        var rx_buf: [65536]u8 = undefined;
        var sent_any_rx = false;
        var i: usize = 0;
        while (i < self.conns.items.len) {
            const c = &self.conns.items[i];
            if (c.pending_host_ok) {
                i += 1;
                continue;
            }
            var closed = false;
            var pkts: u32 = 0;
            while (pkts < 64) : (pkts += 1) {
                const cap = self.peekRxPayloadCap(mem) orelse break;
                if (cap == 0) break;
                const credit = c.peerCredit();
                if (credit == 0) {
                    if (!c.credit_req_sent) {
                        if (self.sendRxPacketNoIrq(mem, .{
                            .src_cid = VSOCK_HOST_CID,
                            .dst_cid = self.cid,
                            .src_port = c.host_port,
                            .dst_port = c.guest_port,
                            .len = 0,
                            .sock_type = VSOCK_TYPE_STREAM,
                            .op = VSOCK_OP_CREDIT_REQUEST,
                            .flags = 0,
                            .buf_alloc = VSOCK_BUF_ALLOC,
                            .fwd_cnt = c.fwd_cnt,
                        }, &.{})) {
                            c.credit_req_sent = true;
                            sent_any_rx = true;
                        }
                    }
                    break;
                }
                const want = @min(rx_buf.len, @min(cap, @as(usize, credit)));
                const n = posix.read(c.fd, rx_buf[0..want]) catch |err| switch (err) {
                    error.WouldBlock => break,
                    else => 0,
                };
                if (n > 0) {
                    _ = kvm.g_stat_vsock_rx_bytes.fetchAdd(n, .monotonic);
                    c.tx_cnt +%= @intCast(n);
                    _ = self.sendRxPacketNoIrq(mem, .{
                        .src_cid = VSOCK_HOST_CID,
                        .dst_cid = self.cid,
                        .src_port = c.host_port,
                        .dst_port = c.guest_port,
                        .len = @intCast(n),
                        .sock_type = VSOCK_TYPE_STREAM,
                        .op = VSOCK_OP_RW,
                        .flags = 0,
                        .buf_alloc = VSOCK_BUF_ALLOC,
                        .fwd_cnt = c.fwd_cnt,
                    }, rx_buf[0..n]);
                    sent_any_rx = true;
                } else {
                    _ = self.sendRxPacketNoIrq(mem, .{
                        .src_cid = VSOCK_HOST_CID,
                        .dst_cid = self.cid,
                        .src_port = c.host_port,
                        .dst_port = c.guest_port,
                        .len = 0,
                        .sock_type = VSOCK_TYPE_STREAM,
                        .op = VSOCK_OP_SHUTDOWN,
                        .flags = 3,
                        .buf_alloc = VSOCK_BUF_ALLOC,
                        .fwd_cnt = c.fwd_cnt,
                    }, &.{});
                    sent_any_rx = true;
                    posix.close(c.fd);
                    _ = self.conns.swapRemove(i);
                    closed = true;
                    break;
                }
            }
            if (!closed) i += 1;
        }
        if (sent_any_rx) self.mmio.raiseIrq(vm_fd);
    }
};
