const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");
const snap = @import("snapshot.zig");

const WMIG_MAGIC: [6]u8 = .{ 'W', 'M', 'I', 'G', '2', 0 };
const FRAME_PAGE_RUN: u8 = 1;
const FRAME_STATE_END: u8 = 2;
const FRAME_CONFIG_JSON: u8 = 3;

const MigHeader = extern struct {
    magic: [6]u8 = WMIG_MAGIC,
    reserved: u16 = 0,
    ram_size: u64 = 0,
    num_vcpus: u32 = 1,
    pad: u32 = 0,
};

pub const MigrationStats = struct {
    rounds: u32 = 0,
    pages_sent: u64 = 0,
    bytes_sent: u64 = 0,
    downtime_us: u64 = 0,
};

fn writeAll(fd: i32, data: []const u8) !void {
    var done: usize = 0;
    while (done < data.len) {
        const n = try posix.write(fd, data[done..]);
        if (n == 0) return error.UnexpectedEof;
        done += n;
    }
}

fn readExact(fd: i32, dst: []u8) !void {
    var done: usize = 0;
    while (done < dst.len) {
        const n = try posix.read(fd, dst[done..]);
        if (n == 0) return error.UnexpectedEof;
        done += n;
    }
}

fn parseHostPort(url: []const u8) !std.net.Address {
    const rest = if (std.mem.startsWith(u8, url, "tcp://")) url[6..] else if (std.mem.startsWith(u8, url, "tcp:")) url[4..] else url;
    const colon = std.mem.lastIndexOfScalar(u8, rest, ':') orelse return error.InvalidAddress;
    const host = rest[0..colon];
    const port = try std.fmt.parseInt(u16, rest[colon + 1 ..], 10);
    return try std.net.Address.parseIp4(host, port);
}

fn parseUnixPath(url: []const u8) ?[]const u8 {
    if (std.mem.startsWith(u8, url, "unix://")) return url[7..];
    if (std.mem.startsWith(u8, url, "unix:")) return url[5..];
    return null;
}

fn connectMigrationUrl(url: []const u8) !i32 {
    if (parseUnixPath(url)) |upath| {
        const fd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
        errdefer posix.close(fd);
        var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = .{0} ** 108 };
        if (upath.len >= addr.path.len) return error.NameTooLong;
        @memcpy(addr.path[0..upath.len], upath);
        try posix.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
        return fd;
    }
    const addr = try parseHostPort(url);
    const fd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, posix.IPPROTO.TCP);
    errdefer posix.close(fd);
    const one: i32 = 1;
    posix.setsockopt(fd, posix.IPPROTO.TCP, std.os.linux.TCP.NODELAY, std.mem.asBytes(&one)) catch {};
    try posix.connect(fd, &addr.any, addr.getOsSockLen());
    return fd;
}

fn listenMigrationUrl(url: []const u8) !i32 {
    if (parseUnixPath(url)) |upath| {
        posix.unlink(upath) catch {};
        const lfd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
        errdefer posix.close(lfd);
        var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = .{0} ** 108 };
        if (upath.len >= addr.path.len) return error.NameTooLong;
        @memcpy(addr.path[0..upath.len], upath);
        try posix.bind(lfd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
        try posix.listen(lfd, 4);
        return lfd;
    }
    const addr = try parseHostPort(url);
    const lfd = try posix.socket(posix.AF.INET, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, posix.IPPROTO.TCP);
    errdefer posix.close(lfd);
    const one: i32 = 1;
    posix.setsockopt(lfd, posix.SOL.SOCKET, posix.SO.REUSEADDR, std.mem.asBytes(&one)) catch {};
    try posix.bind(lfd, &addr.any, addr.getOsSockLen());
    try posix.listen(lfd, 4);
    return lfd;
}

fn pageIsNonZero(page: *const [4096]u8) bool {
    const words: *const [512]u64 = @ptrCast(@alignCast(page));
    var acc: u64 = 0;
    for (words) |w| acc |= w;
    return acc != 0;
}

fn sendPageRun(fd: i32, off: u64, data: []const u8) !void {
    var hdr: [13]u8 = undefined;
    hdr[0] = FRAME_PAGE_RUN;
    std.mem.writeInt(u64, hdr[1..9], off, .little);
    std.mem.writeInt(u32, hdr[9..13], @intCast(data.len), .little);
    try writeAll(fd, &hdr);
    try writeAll(fd, data);
}

const DirtyCount = struct { pages: u64, bytes: u64 };

fn drainDirtySlot(
    vm_fd: i32,
    slot: u32,
    sock_fd: i32,
    ram: [*]const u8,
    base_off: usize,
    slot_pages: usize,
    bmap: []u8,
) !DirtyCount {
    @memset(bmap[0 .. (slot_pages + 7) / 8], 0);
    var dlog = kvm.KvmDirtyLog{ .slot = slot, .dirty_bitmap = bmap.ptr };
    if (kvm.ioctlRaw(vm_fd, kvm.KVM_GET_DIRTY_LOG, @intFromPtr(&dlog)) != 0) {
        return .{ .pages = 0, .bytes = 0 };
    }
    var pages: u64 = 0;
    var bytes: u64 = 0;
    var p: usize = 0;
    while (p < slot_pages) {
        if ((bmap[p >> 3] & (@as(u8, 1) << @intCast(p & 7))) != 0) {
            const start = p;
            while (p < slot_pages and (bmap[p >> 3] & (@as(u8, 1) << @intCast(p & 7))) != 0 and (p - start) < 256) : (p += 1) {}
            const off = base_off + start * 4096;
            const len = (p - start) * 4096;
            try sendPageRun(sock_fd, off, ram[off .. off + len]);
            pages += (p - start);
            bytes += len;
        } else {
            p += 1;
        }
    }
    return .{ .pages = pages, .bytes = bytes };
}

fn drainDirtyRound(
    vm_fd: i32,
    sock_fd: i32,
    ram: [*]const u8,
    num_pages: usize,
    bmap: []u8,
) !DirtyCount {
    const low_pages: usize = @intCast(@min(@as(u64, num_pages), kvm.PCI_MMIO_HOLE_START / 4096));
    const r0 = try drainDirtySlot(vm_fd, 0, sock_fd, ram, 0, low_pages, bmap);
    if (num_pages <= low_pages) return r0;
    const r1 = try drainDirtySlot(vm_fd, 1, sock_fd, ram, low_pages * 4096, num_pages - low_pages, bmap);
    return .{ .pages = r0.pages + r1.pages, .bytes = r0.bytes + r1.bytes };
}

// Live TCP/Unix pre-copy migration sender:
// Streams config.json + guest RAM while VM runs, iterates KVM_GET_DIRTY_LOG (slots 0 & 1)
// until convergence, pauses for final dirty pages + ZHV5 state cutover.
pub fn sendMigrationTcp(
    alloc: std.mem.Allocator,
    vm_fd: i32,
    num_vcpus: u32,
    ram: [*]const u8,
    ram_size: u64,
    dest_url: []const u8,
    config_json: []const u8,
    save_mmio: *const fn (*anyopaque) void,
    cb_ctx: *anyopaque,
) !MigrationStats {
    const fd = try connectMigrationUrl(dest_url);
    defer posix.close(fd);

    // Ensure KVM dirty-page logging is enabled on both slots (including VMs restored from golden snapshots)
    kvm.registerGuestMemory(vm_fd, @constCast(ram), ram_size, true) catch {};

    const mhdr = MigHeader{ .ram_size = ram_size, .num_vcpus = num_vcpus };
    try writeAll(fd, std.mem.asBytes(&mhdr));

    if (config_json.len > 0) {
        var chdr: [5]u8 = undefined;
        chdr[0] = FRAME_CONFIG_JSON;
        std.mem.writeInt(u32, chdr[1..5], @intCast(config_json.len), .little);
        try writeAll(fd, &chdr);
        try writeAll(fd, config_json);
    }

    const num_pages: usize = @intCast(ram_size / 4096);
    const low_pages: usize = @intCast(@min(@as(u64, num_pages), kvm.PCI_MMIO_HOLE_START / 4096));
    const bmap = try alloc.alloc(u8, (num_pages + 7) / 8);
    defer alloc.free(bmap);

    // Clear initial dirty log on both slots before Round 0 live scan
    var dlog0 = kvm.KvmDirtyLog{ .slot = 0, .dirty_bitmap = bmap.ptr };
    _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_DIRTY_LOG, @intFromPtr(&dlog0));
    if (num_pages > low_pages) {
        var dlog1 = kvm.KvmDirtyLog{ .slot = 1, .dirty_bitmap = bmap.ptr };
        _ = kvm.ioctlRaw(vm_fd, kvm.KVM_GET_DIRTY_LOG, @intFromPtr(&dlog1));
    }

    var stats = MigrationStats{};

    // Round 0: live scan of resident non-zero pages (VM keeps running!)
    const vec = try alloc.alloc(u8, num_pages);
    defer alloc.free(vec);
    const has_mincore = linux.E.init(linux.syscall3(.mincore, @intFromPtr(ram), @intCast(ram_size), @intFromPtr(vec.ptr))) == .SUCCESS;

    var p: usize = 0;
    while (p < num_pages) {
        const res = !has_mincore or (vec[p] & 1) != 0;
        if (res and pageIsNonZero(@ptrCast(@alignCast(ram + p * 4096)))) {
            const start = p;
            p += 1;
            while (p < num_pages and (p - start) < 256) : (p += 1) {
                const r2 = !has_mincore or (vec[p] & 1) != 0;
                if (!r2 or !pageIsNonZero(@ptrCast(@alignCast(ram + p * 4096)))) break;
            }
            const off = start * 4096;
            const len = (p - start) * 4096;
            try sendPageRun(fd, off, ram[off .. off + len]);
            stats.pages_sent += (p - start);
            stats.bytes_sent += len;
        } else {
            p += 1;
        }
    }
    stats.rounds = 1;

    // Rounds 1..4: iterative live pre-copy via KVM_GET_DIRTY_LOG
    for (0..4) |_| {
        const r = try drainDirtyRound(vm_fd, fd, ram, num_pages, bmap);
        stats.rounds += 1;
        stats.pages_sent += r.pages;
        stats.bytes_sent += r.bytes;
        if (r.pages < 256) break; // Converged (< 1 MiB dirty)
    }

    // Cutover: pause vCPUs, send final dirty pages + ZHV4 state
    const t_freeze = std.time.nanoTimestamp();
    kvm.setPaused(true);
    if (!kvm.waitAllVcpusPaused(2000)) return error.PauseTimeout;

    const final_r = try drainDirtyRound(vm_fd, fd, ram, num_pages, bmap);
    stats.pages_sent += final_r.pages;
    stats.bytes_sent += final_r.bytes;

    save_mmio(cb_ctx);
    var state_buf = std.ArrayList(u8).init(alloc);
    defer state_buf.deinit();
    try snap.serializeStateToBuffer(&state_buf, vm_fd, num_vcpus);

    var end_hdr: [5]u8 = undefined;
    end_hdr[0] = FRAME_STATE_END;
    std.mem.writeInt(u32, end_hdr[1..5], @intCast(state_buf.items.len), .little);
    try writeAll(fd, &end_hdr);
    try writeAll(fd, state_buf.items);

    var ack: [1]u8 = .{1};
    try readExact(fd, &ack);
    const t_done = std.time.nanoTimestamp();
    stats.downtime_us = @intCast(@max(0, @divTrunc(t_done - t_freeze, 1000)));
    if (ack[0] != 0) return error.MigrationRejected;
    return stats;
}

pub const ReceivedMigration = struct {
    ram: [*]u8,
    ram_size: u64,
    num_vcpus: u32,
    config_json: []u8,
};

// Live TCP / Unix migration receiver: accepts stream, allocates guest RAM dynamically
// from WMIG2 header (supporting >3 GiB split-slot RAM), receives config.json + sparse
// pre-copy pages + ZHV5 state, registers KVM memory + IRQCHIP, applies VM state, and ACKs sender.
pub fn receiveMigrationDynamic(
    alloc: std.mem.Allocator,
    vm_fd: i32,
    listen_url: []const u8,
) !ReceivedMigration {
    const lfd = try listenMigrationUrl(listen_url);
    defer posix.close(lfd);

    const cfd = try posix.accept(lfd, null, null, posix.SOCK.CLOEXEC);
    defer posix.close(cfd);

    var mhdr: MigHeader = undefined;
    try readExact(cfd, std.mem.asBytes(&mhdr));
    if (!std.mem.eql(u8, &mhdr.magic, &WMIG_MAGIC) or mhdr.ram_size == 0 or (mhdr.ram_size & 4095) != 0) {
        return error.InvalidMigrationHeader;
    }

    const m = linux.mmap(null, @intCast(mhdr.ram_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    if (linux.E.init(m) != .SUCCESS) return error.OutOfMemory;
    const ram: [*]u8 = @ptrFromInt(m);
    _ = linux.madvise(ram, @intCast(mhdr.ram_size), linux.MADV.HUGEPAGE);
    _ = linux.madvise(ram, @intCast(mhdr.ram_size), linux.MADV.DONTDUMP);

    try kvm.registerGuestMemory(vm_fd, ram, mhdr.ram_size, true);
    try kvm.initVmX86(vm_fd);

    var cfg_json: []u8 = &.{};
    while (true) {
        var ftype: [1]u8 = undefined;
        try readExact(cfd, &ftype);
        if (ftype[0] == FRAME_CONFIG_JSON) {
            var clen_b: [4]u8 = undefined;
            try readExact(cfd, &clen_b);
            const clen = std.mem.readInt(u32, &clen_b, .little);
            if (clen > 256 * 1024) return error.InvalidMigrationFrame;
            if (cfg_json.len > 0) alloc.free(cfg_json);
            cfg_json = try alloc.alloc(u8, clen);
            try readExact(cfd, cfg_json);
        } else if (ftype[0] == FRAME_PAGE_RUN) {
            var rhdr: [12]u8 = undefined;
            try readExact(cfd, &rhdr);
            const off = std.mem.readInt(u64, rhdr[0..8], .little);
            const len = std.mem.readInt(u32, rhdr[8..12], .little);
            if (off > mhdr.ram_size or len > mhdr.ram_size - off) return error.OutOfBounds;
            try readExact(cfd, ram[@intCast(off) .. @intCast(off + len)]);
        } else if (ftype[0] == FRAME_STATE_END) {
            var slen_b: [4]u8 = undefined;
            try readExact(cfd, &slen_b);
            const slen = std.mem.readInt(u32, &slen_b, .little);
            if (slen < @sizeOf(snap.VmStateHeader) or slen > 8 * 1024 * 1024) return error.InvalidSnapshot;
            const sbuf = try alloc.alloc(u8, slen);
            defer alloc.free(sbuf);
            try readExact(cfd, sbuf);
            const n = try snap.loadStateFromSlice(sbuf);
            snap.applyVmState(vm_fd);
            const ok = [_]u8{0};
            try writeAll(cfd, &ok);
            return .{ .ram = ram, .ram_size = mhdr.ram_size, .num_vcpus = n, .config_json = cfg_json };
        } else {
            return error.InvalidMigrationFrame;
        }
    }
}

// Live TCP / Unix migration receiver into pre-allocated RAM (CLI --receive-migration)
pub fn receiveMigrationTcp(
    alloc: std.mem.Allocator,
    vm_fd: i32,
    ram: [*]u8,
    ram_size: u64,
    listen_url: []const u8,
) !u32 {
    const lfd = try listenMigrationUrl(listen_url);
    defer posix.close(lfd);

    const cfd = try posix.accept(lfd, null, null, posix.SOCK.CLOEXEC);
    defer posix.close(cfd);

    var mhdr: MigHeader = undefined;
    try readExact(cfd, std.mem.asBytes(&mhdr));
    if (!std.mem.eql(u8, &mhdr.magic, &WMIG_MAGIC) or mhdr.ram_size != ram_size) {
        return error.InvalidMigrationHeader;
    }

    while (true) {
        var ftype: [1]u8 = undefined;
        try readExact(cfd, &ftype);
        if (ftype[0] == FRAME_CONFIG_JSON) {
            var clen_b: [4]u8 = undefined;
            try readExact(cfd, &clen_b);
            const clen = std.mem.readInt(u32, &clen_b, .little);
            if (clen > 256 * 1024) return error.InvalidMigrationFrame;
            const skip = try alloc.alloc(u8, clen);
            defer alloc.free(skip);
            try readExact(cfd, skip);
        } else if (ftype[0] == FRAME_PAGE_RUN) {
            var rhdr: [12]u8 = undefined;
            try readExact(cfd, &rhdr);
            const off = std.mem.readInt(u64, rhdr[0..8], .little);
            const len = std.mem.readInt(u32, rhdr[8..12], .little);
            if (off > ram_size or len > ram_size - off) return error.OutOfBounds;
            try readExact(cfd, ram[@intCast(off) .. @intCast(off + len)]);
        } else if (ftype[0] == FRAME_STATE_END) {
            var slen_b: [4]u8 = undefined;
            try readExact(cfd, &slen_b);
            const slen = std.mem.readInt(u32, &slen_b, .little);
            if (slen < @sizeOf(snap.VmStateHeader) or slen > 8 * 1024 * 1024) return error.InvalidSnapshot;
            const sbuf = try alloc.alloc(u8, slen);
            defer alloc.free(sbuf);
            try readExact(cfd, sbuf);
            const n = try snap.loadStateFromSlice(sbuf);
            snap.applyVmState(vm_fd);
            const ok = [_]u8{0};
            try writeAll(cfd, &ok);
            return n;
        } else {
            return error.InvalidMigrationFrame;
        }
    }
}
