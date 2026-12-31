const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");
const snap = @import("snapshot.zig");
const migration = @import("migration.zig");

pub const ApiCallbacks = struct {
    ctx_ptr: *anyopaque,
    save_mmio: *const fn (*anyopaque) void,
    restore_mmio: *const fn (*anyopaque) void,
    add_disk: *const fn (*anyopaque, []const u8, []const u8, []const u8) bool,
    resize_balloon: *const fn (*anyopaque, u64) bool,
    resize_mem: ?*const fn (*anyopaque, u64) bool = null,
    vm_create: ?*const fn (*anyopaque, []const u8) bool = null,
    vm_boot: ?*const fn (*anyopaque) bool = null,
    vm_restore: ?*const fn (*anyopaque, []const u8, ?[]const u8, ?[]const u8) bool = null,
    vm_receive_migration: ?*const fn (*anyopaque, []const u8) bool = null,
};

pub const ApiCtx = struct {
    alloc: std.mem.Allocator,
    listen_fd: i32,
    vm_fd: i32,
    memfd: i32,
    num_vcpus: u32,
    max_vcpus: u32,
    guest_mem: kvm.GuestMem,
    config_json: []const u8,
    cb: ApiCallbacks,
};

pub fn unixListen(path: []const u8) !i32 {
    posix.unlink(path) catch {};
    const fd = try posix.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC, 0);
    errdefer posix.close(fd);
    var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = .{0} ** 108 };
    if (path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..path.len], path);
    try posix.bind(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    try posix.listen(fd, 32);
    return fd;
}

fn writeAll(fd: i32, data: []const u8) void {
    var done: usize = 0;
    while (done < data.len) {
        const n = posix.write(fd, data[done..]) catch |err| switch (err) {
            error.WouldBlock => {
                var p = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
                if ((posix.poll(&p, 50) catch 0) <= 0) return;
                continue;
            },
            else => return,
        };
        if (n == 0) return;
        done += n;
    }
}

fn sendHttp(cfd: i32, status: []const u8, body: []const u8, keep_alive: bool) void {
    var buf: [2048]u8 = undefined;
    const conn = if (keep_alive) "keep-alive" else "close";
    const resp = std.fmt.bufPrint(
        &buf,
        "HTTP/1.1 {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: {s}\r\n\r\n{s}",
        .{ status, body.len, conn, body },
    ) catch return;
    writeAll(cfd, resp);
}

const SnapshotReq = struct { destination_url: ?[]const u8 = null };
const RecvMigReq = struct { receiver_url: ?[]const u8 = null };
const RestoreReq = struct {
    source_url: ?[]const u8 = null,
    memory_restore_mode: ?[]const u8 = null,
    uffd_socket: ?[]const u8 = null,
};
const AddDiskReq = struct { path: ?[]const u8 = null, id: ?[]const u8 = null, serial: ?[]const u8 = null };
const ResizeReq = struct { desired_vcpus: ?u64 = null, desired_ram: ?u64 = null, balloon_mib: ?u64 = null };

fn parseJson(comptime T: type, body: []const u8, scratch: *[4096]u8) ?T {
    @setRuntimeSafety(true);
    var fba = std.heap.FixedBufferAllocator.init(scratch);
    const parsed = std.json.parseFromSlice(T, fba.allocator(), body, .{ .ignore_unknown_fields = true }) catch return null;
    return parsed.value;
}

fn handleConn(cfd: i32, ctx: *ApiCtx) void {
    @setRuntimeSafety(true);
    defer posix.close(cfd);
    var buf: [4096]u8 = undefined;
    var json_scratch: [4096]u8 = undefined;
    var pfd = [_]posix.pollfd{.{ .fd = cfd, .events = posix.POLL.IN, .revents = 0 }};

    while (kvm.g_shutdown.load(.acquire) == 0) {
        var got: usize = 0;
        var tries: u32 = 0;
        while (tries < 50) : (tries += 1) {
            const n = posix.read(cfd, &buf) catch |err| switch (err) {
                error.WouldBlock => {
                    if ((posix.poll(&pfd, 20) catch 0) <= 0) {
                        if (kvm.g_shutdown.load(.acquire) != 0) return;
                    }
                    continue;
                },
                else => return,
            };
            if (n == 0) return;
            got = n;
            break;
        }
        if (got == 0) return;

        // Fast binary prewarm restore frame: [0x01][len_u16_le][snap_dir_bytes] -> replies [0x00] / [0x01]
        if (buf[0] == 1 and got >= 3) {
            const dlen = std.mem.readInt(u16, buf[1..3], .little);
            if (3 + dlen <= got) {
                if (kvm.g_paused.load(.acquire) == 0) {
                    kvm.setPaused(true);
                    _ = kvm.waitAllVcpusPaused(1000);
                }
                const dir = buf[3 .. 3 + dlen];
                var sp_buf: [256]u8 = undefined;
                var mp_buf: [256]u8 = undefined;
                const sp_json = std.fmt.bufPrint(&sp_buf, "{s}/state.json", .{dir}) catch "";
                const sp = if (std.fs.cwd().access(sp_json, .{})) |_| sp_json else |_| (std.fmt.bufPrint(&sp_buf, "{s}/state.bin", .{dir}) catch "");
                const mp = std.fmt.bufPrint(&mp_buf, "{s}/memory-ranges", .{dir}) catch "";
                const ok = if (snap.prewarmRestoreNow(ctx.vm_fd, ctx.num_vcpus, ctx.guest_mem.base, ctx.guest_mem.size, sp, mp)) |_| true else |_| false;
                if (ok) {
                    ctx.cb.restore_mmio(ctx.cb.ctx_ptr);
                    kvm.setPaused(false);
                }
                const reply = [_]u8{if (ok) 0 else 1};
                writeAll(cfd, &reply);
                continue;
            }
        }

        const req_hdr = buf[0..got];
        // If HTTP Content-Length body hasn't fully arrived (e.g., split header + body writes), read until complete.
        if (std.mem.indexOf(u8, req_hdr, "\r\n\r\n")) |bpos| {
            const body_start = bpos + 4;
            var expected_body: usize = 0;
            if (std.mem.indexOf(u8, req_hdr[0..bpos], "Content-Length:")) |cl_i| {
                const rest = std.mem.trimLeft(u8, req_hdr[cl_i + 15 .. bpos], " \t");
                const end = std.mem.indexOfAny(u8, rest, "\r\n") orelse rest.len;
                expected_body = std.fmt.parseInt(usize, rest[0..end], 10) catch 0;
            } else if (std.mem.indexOf(u8, req_hdr[0..bpos], "content-length:")) |cl_i| {
                const rest = std.mem.trimLeft(u8, req_hdr[cl_i + 15 .. bpos], " \t");
                const end = std.mem.indexOfAny(u8, rest, "\r\n") orelse rest.len;
                expected_body = std.fmt.parseInt(usize, rest[0..end], 10) catch 0;
            }
            var extra_tries: u32 = 0;
            while (got < @min(buf.len, body_start + expected_body) and extra_tries < 50) : (extra_tries += 1) {
                const nr = posix.read(cfd, buf[got..]) catch |err| switch (err) {
                    error.WouldBlock => {
                        _ = posix.poll(&pfd, 20) catch 0;
                        continue;
                    },
                    else => break,
                };
                if (nr == 0) break;
                got += nr;
            }
        }

        const req = buf[0..got];
        const keep_alive = std.mem.indexOf(u8, req, "Connection: keep-alive") != null or
            std.mem.indexOf(u8, req, "connection: keep-alive") != null;
        const body = if (std.mem.indexOf(u8, req, "\r\n\r\n")) |bpos| req[bpos + 4 ..] else "";

        if (std.mem.startsWith(u8, req, "GET /api/v1/vmm.ping ")) {
            var b: [128]u8 = undefined;
            const out = std.fmt.bufPrint(&b, "{{\"version\":\"wirevm 0.1.0\",\"pid\":{d}}}", .{linux.getpid()}) catch "{}";
            sendHttp(cfd, "200 OK", out, keep_alive);
        } else if (std.mem.startsWith(u8, req, "GET /api/v1/vm.info ")) {
            var b: [4096]u8 = undefined;
            const st = if (kvm.g_paused.load(.acquire) != 0) "Paused" else "Running";
            const cfg_slice = if (ctx.config_json.len > 0) ctx.config_json else "{}";
            const out = std.fmt.bufPrint(
                &b,
                "{{\"state\":\"{s}\",\"vcpus\":{d},\"max_vcpus\":{d},\"memory_actual_size\":{d},\"device_tree\":{{}},\"config\":{s}}}",
                .{ st, kvm.g_desired_vcpus.load(.acquire), ctx.max_vcpus, ctx.guest_mem.size, cfg_slice },
            ) catch "{}";
            sendHttp(cfd, "200 OK", out, keep_alive);
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.create ")) {
            if (ctx.cb.vm_create) |f| {
                if (f(ctx.cb.ctx_ptr, body)) {
                    sendHttp(cfd, "204 No Content", "", keep_alive);
                } else {
                    sendHttp(cfd, "500 Internal Server Error", "[\"vm.create failed\"]", keep_alive);
                }
            } else {
                sendHttp(cfd, "500 Internal Server Error", "[\"VM already created\"]", keep_alive);
            }
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.boot ")) {
            if (ctx.cb.vm_boot) |f| {
                if (f(ctx.cb.ctx_ptr)) {
                    sendHttp(cfd, "204 No Content", "", keep_alive);
                } else {
                    sendHttp(cfd, "500 Internal Server Error", "[\"vm.boot failed\"]", keep_alive);
                }
            } else {
                sendHttp(cfd, "204 No Content", "", keep_alive);
            }
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.receive-migration ")) {
            const rmreq = parseJson(RecvMigReq, body, &json_scratch) orelse RecvMigReq{};
            const rurl = rmreq.receiver_url orelse {
                sendHttp(cfd, "400 Bad Request", "[\"Missing receiver_url\"]", keep_alive);
                if (!keep_alive) return;
                continue;
            };
            if (ctx.cb.vm_receive_migration) |f| {
                if (f(ctx.cb.ctx_ptr, rurl)) {
                    sendHttp(cfd, "204 No Content", "", keep_alive);
                } else {
                    sendHttp(cfd, "500 Internal Server Error", "[\"vm.receive-migration failed\"]", keep_alive);
                }
            } else {
                sendHttp(cfd, "500 Internal Server Error", "[\"VM already running\"]", keep_alive);
            }
        } else if (std.mem.startsWith(u8, req, "GET /api/v1/vm.counters ")) {
            var b: [512]u8 = undefined;
            const out = std.fmt.bufPrint(
                &b,
                "{{\"vm_exits\":{d},\"blk_reads\":{d},\"blk_writes\":{d},\"blk_read_bytes\":{d},\"blk_write_bytes\":{d},\"vsock_tx_bytes\":{d},\"vsock_rx_bytes\":{d},\"restores\":{d}}}",
                .{
                    kvm.g_stat_vm_exits.load(.monotonic),
                    kvm.g_stat_blk_reads.load(.monotonic),
                    kvm.g_stat_blk_writes.load(.monotonic),
                    kvm.g_stat_blk_read_bytes.load(.monotonic),
                    kvm.g_stat_blk_write_bytes.load(.monotonic),
                    kvm.g_stat_vsock_tx_bytes.load(.monotonic),
                    kvm.g_stat_vsock_rx_bytes.load(.monotonic),
                    kvm.g_stat_restores.load(.monotonic),
                },
            ) catch "{}";
            sendHttp(cfd, "200 OK", out, keep_alive);
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.pause ")) {
            kvm.setPaused(true);
            if (kvm.waitAllVcpusPaused(5000)) {
                sendHttp(cfd, "204 No Content", "", keep_alive);
            } else {
                sendHttp(cfd, "500 Internal Server Error", "[\"Timed out pausing vCPUs\"]", keep_alive);
            }
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.resume ")) {
            kvm.setPaused(false);
            sendHttp(cfd, "204 No Content", "", keep_alive);
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.snapshot ")) {
            if (kvm.g_paused.load(.acquire) == 0) {
                sendHttp(cfd, "500 Internal Server Error", "[\"VM must be paused before snapshot\"]", keep_alive);
                if (!keep_alive) return;
                continue;
            }
            const sreq = parseJson(SnapshotReq, body, &json_scratch) orelse SnapshotReq{};
            const dest_url = sreq.destination_url orelse {
                sendHttp(cfd, "400 Bad Request", "[\"Missing destination_url\"]", keep_alive);
                if (!keep_alive) return;
                continue;
            };
            const dir = if (std.mem.startsWith(u8, dest_url, "file://")) dest_url[7..] else dest_url;
            var p1: [256]u8 = undefined;
            var p2: [256]u8 = undefined;
            var p3: [256]u8 = undefined;
            const cfg_p = std.fmt.bufPrint(&p1, "{s}/config.json", .{dir}) catch "";
            const st_p = std.fmt.bufPrint(&p2, "{s}/state.json", .{dir}) catch "";
            const mem_p = std.fmt.bufPrint(&p3, "{s}/memory-ranges", .{dir}) catch "";

            const cfd_out = posix.open(cfg_p, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600) catch {
                sendHttp(cfd, "500 Internal Server Error", "[\"Failed to write config.json: Permission denied\"]", keep_alive);
                if (!keep_alive) return;
                continue;
            };
            _ = posix.write(cfd_out, ctx.config_json) catch {};
            posix.close(cfd_out);

            ctx.cb.save_mmio(ctx.cb.ctx_ptr);
            snap.saveStateFile(ctx.vm_fd, ctx.num_vcpus, st_p) catch {
                sendHttp(cfd, "500 Internal Server Error", "[\"Failed to save KVM state\"]", keep_alive);
                if (!keep_alive) return;
                continue;
            };
            snap.writeMemorySparse(ctx.alloc, ctx.vm_fd, ctx.memfd, ctx.guest_mem.base, ctx.guest_mem.size, mem_p) catch {
                sendHttp(cfd, "500 Internal Server Error", "[\"Failed to write memory-ranges\"]", keep_alive);
                if (!keep_alive) return;
                continue;
            };
            sendHttp(cfd, "204 No Content", "", keep_alive);
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.restore ")) {
            const rreq = parseJson(RestoreReq, body, &json_scratch) orelse RestoreReq{};
            const src_url = rreq.source_url orelse {
                sendHttp(cfd, "400 Bad Request", "[\"Missing source_url\"]", keep_alive);
                if (!keep_alive) return;
                continue;
            };
            const dir = if (std.mem.startsWith(u8, src_url, "file://")) src_url[7..] else src_url;
            if (ctx.cb.vm_restore) |f| {
                if (f(ctx.cb.ctx_ptr, dir, rreq.memory_restore_mode, rreq.uffd_socket)) {
                    sendHttp(cfd, "204 No Content", "", keep_alive);
                } else {
                    sendHttp(cfd, "500 Internal Server Error", "[\"vm.restore failed\"]", keep_alive);
                }
            } else {
                var sp_buf: [256]u8 = undefined;
                var mp_buf: [256]u8 = undefined;
                const sp_json = std.fmt.bufPrint(&sp_buf, "{s}/state.json", .{dir}) catch "";
                const sp = if (std.fs.cwd().access(sp_json, .{})) |_| sp_json else |_| (std.fmt.bufPrint(&sp_buf, "{s}/state.bin", .{dir}) catch "");
                const mp = std.fmt.bufPrint(&mp_buf, "{s}/memory-ranges", .{dir}) catch "";
                if (snap.prewarmRestoreNow(ctx.vm_fd, ctx.num_vcpus, ctx.guest_mem.base, ctx.guest_mem.size, sp, mp)) |_| {
                    ctx.cb.restore_mmio(ctx.cb.ctx_ptr);
                    kvm.setPaused(false);
                    sendHttp(cfd, "204 No Content", "", keep_alive);
                } else |_| {
                    sendHttp(cfd, "500 Internal Server Error", "[\"Prewarmed restore failed\"]", keep_alive);
                }
            }
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.add-disk ")) {
            const dreq = parseJson(AddDiskReq, body, &json_scratch) orelse AddDiskReq{};
            const dpath = dreq.path orelse {
                sendHttp(cfd, "400 Bad Request", "[\"Missing disk path\"]", keep_alive);
                if (!keep_alive) return;
                continue;
            };
            if (posix.open(dpath, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0)) |fd| {
                posix.close(fd);
                const did = dreq.id orelse "hotplug-disk";
                const dser = dreq.serial orelse did;
                if (ctx.cb.add_disk(ctx.cb.ctx_ptr, dpath, did, dser)) {
                    var rb: [128]u8 = undefined;
                    const out = std.fmt.bufPrint(&rb, "{{\"id\":\"{s}\"}}", .{did}) catch "{}";
                    sendHttp(cfd, "200 OK", out, keep_alive);
                } else {
                    sendHttp(cfd, "500 Internal Server Error", "[\"No spare hotplug disk slot reserved (--hotplug-slots)\"]", keep_alive);
                }
            } else |err| {
                if (err == error.AccessDenied) {
                    sendHttp(cfd, "500 Internal Server Error", "[\"Error adding disk: Permission denied (os error 13)\"]", keep_alive);
                } else {
                    sendHttp(cfd, "500 Internal Server Error", "[\"Error adding disk: open failed\"]", keep_alive);
                }
            }
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.resize ")) {
            const rreq = parseJson(ResizeReq, body, &json_scratch) orelse ResizeReq{};
            var handled = false;
            if (rreq.desired_vcpus) |dv| {
                if (dv < 1 or dv > ctx.max_vcpus) {
                    sendHttp(cfd, "400 Bad Request", "[\"desired_vcpus out of range\"]", keep_alive);
                    if (!keep_alive) return;
                    continue;
                }
                kvm.vcpuSetDesired(@intCast(dv));
                handled = true;
            }
            if (rreq.desired_ram) |dram| {
                if (ctx.cb.resize_mem) |rm| {
                    if (!rm(ctx.cb.ctx_ptr, dram)) {
                        sendHttp(cfd, "400 Bad Request", "[\"desired_ram out of range\"]", keep_alive);
                        if (!keep_alive) return;
                        continue;
                    }
                    handled = true;
                }
            }
            if (rreq.balloon_mib) |bm| {
                if (!ctx.cb.resize_balloon(ctx.cb.ctx_ptr, bm)) {
                    sendHttp(cfd, "500 Internal Server Error", "[\"Balloon device not enabled\"]", keep_alive);
                    if (!keep_alive) return;
                    continue;
                }
                handled = true;
            }
            if (handled) {
                sendHttp(cfd, "204 No Content", "", keep_alive);
            } else {
                sendHttp(cfd, "400 Bad Request", "[\"Specify desired_vcpus and/or balloon_mib\"]", keep_alive);
            }
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.send-migration ")) {
            const mreq = parseJson(SnapshotReq, body, &json_scratch) orelse SnapshotReq{};
            const dest_url = mreq.destination_url orelse {
                sendHttp(cfd, "400 Bad Request", "[\"Missing destination_url\"]", keep_alive);
                if (!keep_alive) return;
                continue;
            };
            if (migration.sendMigrationTcp(
                ctx.alloc,
                ctx.vm_fd,
                ctx.num_vcpus,
                ctx.guest_mem.base,
                ctx.guest_mem.size,
                dest_url,
                ctx.cb.save_mmio,
                ctx.cb.ctx_ptr,
            )) |_| {
                sendHttp(cfd, "204 No Content", "", false);
                kvm.requestShutdown();
                return;
            } else |_| {
                sendHttp(cfd, "500 Internal Server Error", "[\"Live migration failed\"]", keep_alive);
            }
        } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.power-button ") or std.mem.startsWith(u8, req, "PUT /api/v1/vm.shutdown ") or std.mem.startsWith(u8, req, "PUT /api/v1/vmm.shutdown ")) {
            sendHttp(cfd, "204 No Content", "", false);
            kvm.requestShutdown();
            return;
        } else {
            sendHttp(cfd, "404 Not Found", "[\"Unknown endpoint\"]", keep_alive);
        }

        if (!keep_alive) return;
    }
}

pub fn apiServerLoop(ctx: *ApiCtx) void {
    defer posix.close(ctx.listen_fd);
    var pfd = [_]posix.pollfd{.{ .fd = ctx.listen_fd, .events = posix.POLL.IN, .revents = 0 }};
    while (kvm.g_shutdown.load(.acquire) == 0) {
        const cfd = posix.accept(ctx.listen_fd, null, null, posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC) catch |err| switch (err) {
            error.WouldBlock => {
                _ = posix.poll(&pfd, 20) catch 0;
                continue;
            },
            else => break,
        };
        handleConn(cfd, ctx);
    }
}
