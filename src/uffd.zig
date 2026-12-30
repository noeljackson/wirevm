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
