const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");

// Linux userfaultfd ioctl definitions (x86_64/aarch64)
const UFFD_API: u64 = 0xAA;
const UFFDIO_API: u32 = 0xc018aa3f;
const UFFDIO_REGISTER: u32 = 0xc020aa00;
const UFFDIO_COPY: u32 = 0xc028aa03;
const UFFDIO_ZEROPAGE: u32 = 0xc020aa04;
const USERFAULTFD_IOC_NEW: u32 = 0xaa00;

const CmsgHdr = extern struct {
    len: usize,
    level: i32,
    cmsg_type: i32,
};

fn cmsgAlign(n: usize) usize {
    return (n + @sizeOf(usize) - 1) & ~@as(usize, @sizeOf(usize) - 1);
}

fn sendMsgWithOptionalFd(sock_fd: i32, payload: []const u8, opt_fd: ?i32) !void {
    if (payload.len == 0) return error.InvalidInput;
    var iov = [_]posix.iovec_const{.{ .base = payload.ptr, .len = payload.len }};
    var cmsg_buf: [64]u8 align(@alignOf(CmsgHdr)) = .{0} ** 64;
    var msg = linux.msghdr_const{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };
    if (opt_fd) |fd| {
        const hdr_len = cmsgAlign(@sizeOf(CmsgHdr));
        const data_len = @sizeOf(i32);
        const total = cmsgAlign(hdr_len + data_len);
        const hdr: *CmsgHdr = @ptrCast(@alignCast(&cmsg_buf));
        hdr.* = .{
            .len = hdr_len + data_len,
            .level = posix.SOL.SOCKET,
            .cmsg_type = 1, // SCM_RIGHTS
        };
        std.mem.writeInt(i32, cmsg_buf[hdr_len..][0..4], fd, .little);
        msg.control = &cmsg_buf;
        msg.controllen = @intCast(total);
    }
    const r = linux.sendmsg(sock_fd, &msg, linux.MSG.NOSIGNAL);
    if (linux.E.init(r) != .SUCCESS or r != payload.len) return error.SendFailed;
}

fn recvMsgWithOptionalFd(sock_fd: i32, buf: []u8) !struct { n: usize, fd: ?i32 } {
    var iov = [_]posix.iovec{.{ .base = buf.ptr, .len = buf.len }};
    var cmsg_buf: [64]u8 align(@alignOf(CmsgHdr)) = .{0} ** 64;
    var msg = linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &cmsg_buf,
        .controllen = cmsg_buf.len,
        .flags = 0,
    };
    const r = linux.recvmsg(sock_fd, &msg, linux.MSG.CMSG_CLOEXEC);
    if (linux.E.init(r) != .SUCCESS or r == 0) return error.RecvFailed;
    var got_fd: ?i32 = null;
    if (msg.controllen >= @sizeOf(CmsgHdr)) {
        const hdr: *const CmsgHdr = @ptrCast(@alignCast(&cmsg_buf));
        const hdr_len = cmsgAlign(@sizeOf(CmsgHdr));
        if (hdr.level == posix.SOL.SOCKET and hdr.cmsg_type == 1 and hdr.len >= hdr_len + 4) {
            const raw_fd = std.mem.readInt(i32, cmsg_buf[hdr_len..][0..4], .little);
            if (raw_fd >= 0) got_fd = raw_fd;
        }
    }
    return .{ .n = r, .fd = got_fd };
}

fn mintRawUffd(dev_uffd_fd: ?i32) !i32 {
    const flags: u32 = @bitCast(posix.O{ .CLOEXEC = true, .NONBLOCK = true });
    if (dev_uffd_fd) |dfd| {
        const r = kvm.ioctlRaw(dfd, USERFAULTFD_IOC_NEW, flags);
        if (r < 0) return error.UffdCreateFailed;
        return @intCast(r);
    }
    if (posix.open("/dev/userfaultfd", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0)) |dfd| {
        defer posix.close(dfd);
        const r = kvm.ioctlRaw(dfd, USERFAULTFD_IOC_NEW, flags);
        if (r >= 0) return @intCast(r);
    } else |_| {}
    const sr = linux.syscall1(.userfaultfd, flags);
    if (linux.E.init(sr) != .SUCCESS) return error.UffdCreateFailed;
    return @intCast(sr);
}

/// Complete external UFFD SCM_RIGHTS handover compatible with Cloud Hypervisor
/// `memory_restore_mode = "ExternalUffd"` + `uffd_socket`:
/// 1. Connect to `socket_path` and receive `{"op":"create_uffd"}` + optional `/dev/userfaultfd` fd.
/// 2. Mint a raw userfaultfd bound to this process's address space via `USERFAULTFD_IOC_NEW`.
/// 3. Send `{"regions":[{"host_addr":...,"len":...,"snapshot_offset":0}]}` + `uffd_fd` via SCM_RIGHTS.
/// 4. Wait for `{"status":"ready"}` before returning so paging is armed prior to vCPU resume.
pub fn performExternalHandover(socket_path: []const u8, host_addr: u64, len: u64) !void {
    return performExternalHandoverWith(socket_path, host_addr, len, mintRawUffd);
}

fn performExternalHandoverWith(
    socket_path: []const u8,
    host_addr: u64,
    len: u64,
    create_fn: *const fn (?i32) anyerror!i32,
) !void {
    const sfd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    defer posix.close(sfd);
    var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = .{0} ** 108 };
    if (socket_path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..socket_path.len], socket_path);
    try posix.connect(sfd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));

    var rx_buf: [4096]u8 = undefined;
    const req = try recvMsgWithOptionalFd(sfd, &rx_buf);
    defer if (req.fd) |dfd| posix.close(dfd);
    if (std.mem.indexOf(u8, rx_buf[0..req.n], "\"create_uffd\"") == null) return error.InvalidOp;

    const uffd_fd = try create_fn(req.fd);
    defer posix.close(uffd_fd);

    var tx_buf: [256]u8 = undefined;
    const msg = try std.fmt.bufPrint(
        &tx_buf,
        "{{\"regions\":[{{\"host_addr\":{d},\"len\":{d},\"snapshot_offset\":0}}]}}",
        .{ host_addr, len },
    );
    try sendMsgWithOptionalFd(sfd, msg, uffd_fd);

    const ack = try recvMsgWithOptionalFd(sfd, &rx_buf);
    if (ack.fd) |efd| posix.close(efd);
    if (std.mem.indexOf(u8, rx_buf[0..ack.n], "\"ready\"") == null) return error.NotReady;
}

const UFFDIO_REGISTER_MODE_MISSING: u64 = 1 << 0;
const UFFD_EVENT_PAGEFAULT: u8 = 0x12;

const UffdioApi = extern struct {
    api: u64 = UFFD_API,
    features: u64 = 0,
    ioctls: u64 = 0,
};

const UffdioRange = extern struct {
    start: u64,
    len: u64,
};

const UffdioRegister = extern struct {
    range: UffdioRange,
    mode: u64 = UFFDIO_REGISTER_MODE_MISSING,
    ioctls: u64 = 0,
};

const UffdioCopy = extern struct {
    dst: u64,
    src: u64,
    len: u64,
    mode: u64 = 0,
    copy: i64 = 0,
};

const UffdioZeropage = extern struct {
    range: UffdioRange,
    mode: u64 = 0,
    zeropage: i64 = 0,
};

const UffdMsg = extern struct {
    event: u8,
    reserved1: u8,
    reserved2: u16,
    reserved3: u32,
    arg_flags: u64,
    arg_address: u64,
    arg_extra: u64,
};

pub const UffdPager = struct {
    uffd: i32,
    backing_fd: i32,
    ram_base: u64,
    ram_size: u64,
    pages_copied: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    pages_zeroed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    // Registers guest RAM for UFFDIO_REGISTER_MODE_MISSING and spawns the lazy-fetch pager thread.
    // Returns null if the kernel disables unprivileged userfaultfd (caller falls back to CoW mmap).
    pub fn start(alloc: std.mem.Allocator, mem_path: []const u8, ram_size: u64) ?struct { ram: [*]u8, pager: *UffdPager } {
        const flags: u32 = @bitCast(posix.O{ .CLOEXEC = true, .NONBLOCK = true });
        const uffd_r = linux.syscall1(.userfaultfd, flags);
        if (linux.E.init(uffd_r) != .SUCCESS) return null;
        const uffd: i32 = @intCast(uffd_r);

        var api = UffdioApi{};
        if (kvm.ioctlRaw(uffd, UFFDIO_API, @intFromPtr(&api)) < 0) {
            posix.close(uffd);
            return null;
        }

        const bfd = posix.open(mem_path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch {
            posix.close(uffd);
            return null;
        };

        const m = linux.mmap(null, @intCast(ram_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        if (linux.E.init(m) != .SUCCESS) {
            posix.close(bfd);
            posix.close(uffd);
            return null;
        }
        const ram: [*]u8 = @ptrFromInt(m);

        var reg = UffdioRegister{ .range = .{ .start = m, .len = ram_size } };
        if (kvm.ioctlRaw(uffd, UFFDIO_REGISTER, @intFromPtr(&reg)) < 0) {
            _ = linux.munmap(ram, @intCast(ram_size));
            posix.close(bfd);
            posix.close(uffd);
            return null;
        }

        const pager = alloc.create(UffdPager) catch {
            _ = linux.munmap(ram, @intCast(ram_size));
            posix.close(bfd);
            posix.close(uffd);
            return null;
        };
        pager.* = .{
            .uffd = uffd,
            .backing_fd = bfd,
            .ram_base = m,
            .ram_size = ram_size,
        };
        if (std.Thread.spawn(.{ .stack_size = 256 * 1024 }, pagerLoop, .{pager})) |th| {
            th.detach();
            return .{ .ram = ram, .pager = pager };
        } else |_| {
            _ = linux.munmap(ram, @intCast(ram_size));
            posix.close(bfd);
            posix.close(uffd);
            return null;
        }
    }

    fn pagerLoop(self: *UffdPager) void {
        defer posix.close(self.backing_fd);
        defer posix.close(self.uffd);

        var page_buf: [4096]u8 align(4096) = undefined;
        var pfd = [_]posix.pollfd{.{ .fd = self.uffd, .events = posix.POLL.IN, .revents = 0 }};

        while (kvm.g_shutdown.load(.acquire) == 0) {
            const pr = posix.poll(&pfd, 25) catch 0;
            if (pr <= 0) continue;

            var msg: UffdMsg = undefined;
            const n = posix.read(self.uffd, std.mem.asBytes(&msg)) catch continue;
            if (n < @sizeOf(UffdMsg) or msg.event != UFFD_EVENT_PAGEFAULT) continue;

            const fault_addr = msg.arg_address & ~@as(u64, 4095);
            if (fault_addr < self.ram_base or fault_addr >= self.ram_base + self.ram_size) continue;
            const off = fault_addr - self.ram_base;

            const nr = posix.pread(self.backing_fd, &page_buf, off) catch 0;
            if (nr == 0) {
                var zp = UffdioZeropage{ .range = .{ .start = fault_addr, .len = 4096 } };
                _ = kvm.ioctlRaw(self.uffd, UFFDIO_ZEROPAGE, @intFromPtr(&zp));
                _ = self.pages_zeroed.fetchAdd(1, .monotonic);
            } else {
                if (nr < 4096) @memset(page_buf[nr..4096], 0);
                // Check if the 4 KiB page is all zeros -> fast UFFDIO_ZEROPAGE
                const words: *const [512]u64 = @ptrCast(@alignCast(&page_buf));
                var acc: u64 = 0;
                for (words) |w| acc |= w;
                if (acc == 0) {
                    var zp = UffdioZeropage{ .range = .{ .start = fault_addr, .len = 4096 } };
                    _ = kvm.ioctlRaw(self.uffd, UFFDIO_ZEROPAGE, @intFromPtr(&zp));
                    _ = self.pages_zeroed.fetchAdd(1, .monotonic);
                } else {
                    var cp = UffdioCopy{ .dst = fault_addr, .src = @intFromPtr(&page_buf), .len = 4096 };
                    _ = kvm.ioctlRaw(self.uffd, UFFDIO_COPY, @intFromPtr(&cp));
                    _ = self.pages_copied.fetchAdd(1, .monotonic);
                }
            }
        }
    }
};

test "UffdMsg ABI layout matches Linux x86_64/aarch64 uffd_msg" {
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(UffdMsg));
    try std.testing.expectEqual(@as(usize, 40), @sizeOf(UffdioCopy));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(UffdioRegister));
}

test "external UFFD SCM_RIGHTS handover exchanges fds, regions, and ready ack" {
    const spath = "/tmp/wirevm-test-ext-uffd.sock";
    posix.unlink(spath) catch {};
    defer posix.unlink(spath) catch {};

    const lfd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    defer posix.close(lfd);
    var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = .{0} ** 108 };
    @memcpy(addr.path[0..spath.len], spath);
    try posix.bind(lfd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    try posix.listen(lfd, 4);

    const srv = try std.Thread.spawn(.{}, struct {
        fn run(listen_fd: i32) void {
            const cfd = posix.accept(listen_fd, null, null, posix.SOCK.CLOEXEC) catch return;
            defer posix.close(cfd);
            const dummy_dev: i32 = @intCast(linux.eventfd(0, linux.EFD.CLOEXEC));
            defer posix.close(dummy_dev);
            sendMsgWithOptionalFd(cfd, "{\"op\":\"create_uffd\"}", dummy_dev) catch return;
            var rbuf: [1024]u8 = undefined;
            const reg = recvMsgWithOptionalFd(cfd, &rbuf) catch return;
            if (reg.fd) |ufd| posix.close(ufd) else return;
            if (std.mem.indexOf(u8, rbuf[0..reg.n], "\"host_addr\":4096") == null) return;
            sendMsgWithOptionalFd(cfd, "{\"status\":\"ready\"}", null) catch return;
        }
    }.run, .{lfd});

    const mockCreate = struct {
        fn f(dev_fd: ?i32) anyerror!i32 {
            if (dev_fd == null) return error.MissingDevFd;
            const efd = linux.eventfd(0, linux.EFD.CLOEXEC);
            if (linux.E.init(efd) != .SUCCESS) return error.EventfdFailed;
            return @intCast(efd);
        }
    }.f;

    try performExternalHandoverWith(spath, 4096, 65536, mockCreate);
    srv.join();
}
