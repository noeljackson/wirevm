const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");
const snap = @import("snapshot.zig");
const migration = @import("migration.zig");
const virtio_blk = @import("virtio_blk.zig");

pub const AddDiskOpts = struct {
    path: []const u8,
    id: []const u8,
    serial: []const u8,
    readonly: bool = false,
    direct: bool = false,
    sparse: bool = true,
    rate_limit: virtio_blk.DiskRateLimit = .{},
};

pub const ApiCallbacks = struct {
    ctx_ptr: *anyopaque,
    save_mmio: *const fn (*anyopaque) void,
    restore_mmio: *const fn (*anyopaque) void,
    add_disk: *const fn (*anyopaque, AddDiskOpts) bool,
    resize_disk: ?*const fn (*anyopaque, []const u8, u64) bool = null,
    remove_device: ?*const fn (*anyopaque, []const u8) bool = null,
    resize_balloon_bytes: *const fn (*anyopaque, u64) bool,
    resize_mem: ?*const fn (*anyopaque, u64) bool = null,
    get_memory_actual_size: ?*const fn (*anyopaque) u64 = null,
    get_counters_json: ?*const fn (*anyopaque, []u8) []const u8 = null,
    get_config_json: ?*const fn (*anyopaque) []const u8 = null,
    vm_create: ?*const fn (*anyopaque, []const u8) bool = null,
    vm_boot: ?*const fn (*anyopaque) bool = null,
    vm_restore: ?*const fn (*anyopaque, []const u8, ?[]const u8, ?[]const u8, bool, bool) bool = null,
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
    var hdr_buf: [512]u8 = undefined;
    const conn = if (keep_alive) "keep-alive" else "close";
    const hdr = std.fmt.bufPrint(
        &hdr_buf,
        "HTTP/1.1 {s}\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: {s}\r\n\r\n",
        .{ status, body.len, conn },
    ) catch return;
    writeAll(cfd, hdr);
    if (body.len > 0) writeAll(cfd, body);
}

const SnapshotReq = struct { destination_url: ?[]const u8 = null };
const RecvMigReq = struct { receiver_url: ?[]const u8 = null };
const RestoreReq = struct {
    source_url: ?[]const u8 = null,
    memory_restore_mode: ?[]const u8 = null,
    uffd_socket: ?[]const u8 = null,
    prefault: ?bool = null,
    @"resume": ?bool = null,
};
const TokenBucketReq = struct {
    size: ?u64 = null,
    one_time_burst: ?u64 = null,
    refill_time: ?u64 = null,
};
const RateLimiterReq = struct {
    bandwidth: ?TokenBucketReq = null,
    ops: ?TokenBucketReq = null,
};
const AddDiskReq = struct {
    path: ?[]const u8 = null,
    id: ?[]const u8 = null,
    serial: ?[]const u8 = null,
    readonly: ?bool = null,
    direct: ?bool = null,
    sparse: ?bool = null,
    rate_limiter_config: ?RateLimiterReq = null,
};
const ResizeDiskReq = struct {
    id: ?[]const u8 = null,
    desired_size: ?u64 = null,
};
const RemoveDeviceReq = struct {
    id: ?[]const u8 = null,
};
const ResizeReq = struct {
    desired_vcpus: ?u64 = null,
    desired_ram: ?u64 = null,
    desired_balloon: ?u64 = null,
    balloon_mib: ?u64 = null,
};

fn parseJson(comptime T: type, body: []const u8, scratch: *[16384]u8) ?T {
    @setRuntimeSafety(true);
    var fba = std.heap.FixedBufferAllocator.init(scratch);
    const parsed = std.json.parseFromSlice(T, fba.allocator(), body, .{ .ignore_unknown_fields = true }) catch return null;
    return parsed.value;
}

fn currentConfigJson(ctx: *ApiCtx) []const u8 {
    if (ctx.cb.get_config_json) |f| {
        const s = f(ctx.cb.ctx_ptr);
        if (s.len > 0) return s;
    }
    return if (ctx.config_json.len > 0) ctx.config_json else "{}";
}

// Process a single complete HTTP/1.1 request (or binary prewarm frame).
// Returns true if the connection should stay open (keep-alive), false to close.
fn dispatchRequest(cfd: i32, req: []const u8, ctx: *ApiCtx) bool {
    @setRuntimeSafety(true);
    var json_scratch: [16384]u8 = undefined;

    // Fast binary prewarm restore frame: [0x01][len_u16_le][snap_dir_bytes] -> replies [0x00] / [0x01]
    if (req.len >= 3 and req[0] == 1) {
        const dlen = std.mem.readInt(u16, req[1..3], .little);
        if (3 + dlen <= req.len) {
            if (kvm.g_paused.load(.acquire) == 0) {
                kvm.setPaused(true);
                _ = kvm.waitAllVcpusPaused(1000);
            }
            const dir = req[3 .. 3 + dlen];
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
            return true;
        }
    }

    const keep_alive = std.mem.indexOf(u8, req, "Connection: close") == null and
        std.mem.indexOf(u8, req, "connection: close") == null;
    const body = if (std.mem.indexOf(u8, req, "\r\n\r\n")) |bpos| req[bpos + 4 ..] else "";

    if (std.mem.startsWith(u8, req, "GET /api/v1/vmm.ping ")) {
        var b: [128]u8 = undefined;
        const out = std.fmt.bufPrint(&b, "{{\"version\":\"wirevm 0.4.0\",\"pid\":{d}}}", .{linux.getpid()}) catch "{}";
        sendHttp(cfd, "200 OK", out, keep_alive);
    } else if (std.mem.startsWith(u8, req, "GET /api/v1/vm.info ")) {
        var b: [16384]u8 = undefined;
        const st = if (kvm.g_paused.load(.acquire) != 0) "Paused" else "Running";
        const cfg_slice = currentConfigJson(ctx);
        const mem_actual = if (ctx.cb.get_memory_actual_size) |f| f(ctx.cb.ctx_ptr) else ctx.guest_mem.size;
        const out = std.fmt.bufPrint(
            &b,
            "{{\"state\":\"{s}\",\"vcpus\":{d},\"max_vcpus\":{d},\"memory_actual_size\":{d},\"device_tree\":{{}},\"config\":{s}}}",
            .{ st, kvm.g_desired_vcpus.load(.acquire), ctx.max_vcpus, mem_actual, cfg_slice },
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
            return keep_alive;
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
        var b: [4096]u8 = undefined;
        const out = if (ctx.cb.get_counters_json) |f|
            f(ctx.cb.ctx_ptr, &b)
        else
            std.fmt.bufPrint(
                &b,
                "{{\"cw-vsock\":{{\"tx_bytes\":{d},\"rx_bytes\":{d},\"tx_frames\":0,\"rx_frames\":0}}}}",
                .{
                    kvm.g_stat_vsock_tx_bytes.load(.monotonic),
                    kvm.g_stat_vsock_rx_bytes.load(.monotonic),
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
            return keep_alive;
        }
        const sreq = parseJson(SnapshotReq, body, &json_scratch) orelse SnapshotReq{};
        const dest_url = sreq.destination_url orelse {
            sendHttp(cfd, "400 Bad Request", "[\"Missing destination_url\"]", keep_alive);
            return keep_alive;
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
            return keep_alive;
        };
        _ = posix.write(cfd_out, currentConfigJson(ctx)) catch {};
        posix.close(cfd_out);

        ctx.cb.save_mmio(ctx.cb.ctx_ptr);
        snap.saveStateFile(ctx.vm_fd, ctx.num_vcpus, st_p) catch {
            sendHttp(cfd, "500 Internal Server Error", "[\"Failed to save KVM state\"]", keep_alive);
            return keep_alive;
        };
        snap.writeMemorySparse(ctx.alloc, ctx.vm_fd, ctx.memfd, ctx.guest_mem.base, ctx.guest_mem.size, mem_p) catch {
            sendHttp(cfd, "500 Internal Server Error", "[\"Failed to write memory-ranges\"]", keep_alive);
            return keep_alive;
        };
        sendHttp(cfd, "204 No Content", "", keep_alive);
    } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.restore ")) {
        const rreq = parseJson(RestoreReq, body, &json_scratch) orelse RestoreReq{};
        const src_url = rreq.source_url orelse {
            sendHttp(cfd, "400 Bad Request", "[\"Missing source_url\"]", keep_alive);
            return keep_alive;
        };
        const dir = if (std.mem.startsWith(u8, src_url, "file://")) src_url[7..] else src_url;
        const do_resume = rreq.@"resume" orelse false;
        const do_prefault = rreq.prefault orelse false;
        if (ctx.cb.vm_restore) |f| {
            if (f(ctx.cb.ctx_ptr, dir, rreq.memory_restore_mode, rreq.uffd_socket, do_resume, do_prefault)) {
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
                kvm.setPaused(!do_resume);
                sendHttp(cfd, "204 No Content", "", keep_alive);
            } else |_| {
                sendHttp(cfd, "500 Internal Server Error", "[\"Prewarmed restore failed\"]", keep_alive);
            }
        }
    } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.add-disk ")) {
        const dreq = parseJson(AddDiskReq, body, &json_scratch) orelse AddDiskReq{};
        const dpath = dreq.path orelse {
            sendHttp(cfd, "400 Bad Request", "[\"Missing disk path\"]", keep_alive);
            return keep_alive;
        };
        if (posix.open(dpath, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0)) |fd| {
            posix.close(fd);
            const did = dreq.id orelse "hotplug-disk";
            const dser = dreq.serial orelse did;
            var rl: virtio_blk.DiskRateLimit = .{};
            if (dreq.rate_limiter_config) |rlc| {
                if (rlc.bandwidth) |bw| {
                    rl.bw_size = bw.size orelse 0;
                    rl.bw_burst = bw.one_time_burst orelse 0;
                    rl.bw_refill_ms = bw.refill_time orelse 1000;
                }
                if (rlc.ops) |ops| {
                    rl.ops_size = ops.size orelse 0;
                    rl.ops_burst = ops.one_time_burst orelse 0;
                    rl.ops_refill_ms = ops.refill_time orelse 1000;
                }
            }
            const opts = AddDiskOpts{
                .path = dpath,
                .id = did,
                .serial = dser,
                .readonly = dreq.readonly orelse false,
                .direct = dreq.direct orelse false,
                .sparse = dreq.sparse orelse true,
                .rate_limit = rl,
            };
            if (ctx.cb.add_disk(ctx.cb.ctx_ptr, opts)) {
                var rb: [128]u8 = undefined;
                const out = std.fmt.bufPrint(&rb, "{{\"id\":\"{s}\"}}", .{did}) catch "{}";
                sendHttp(cfd, "200 OK", out, keep_alive);
            } else {
                sendHttp(cfd, "500 Internal Server Error", "[\"No spare hotplug disk slot available\"]", keep_alive);
            }
        } else |err| {
            if (err == error.AccessDenied) {
                sendHttp(cfd, "500 Internal Server Error", "[\"Error adding disk: Permission denied (os error 13)\"]", keep_alive);
            } else {
                sendHttp(cfd, "500 Internal Server Error", "[\"Error adding disk: open failed\"]", keep_alive);
            }
        }
    } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.resize-disk ")) {
        const rdreq = parseJson(ResizeDiskReq, body, &json_scratch) orelse ResizeDiskReq{};
        const did = rdreq.id orelse {
            sendHttp(cfd, "400 Bad Request", "[\"Missing disk id\"]", keep_alive);
            return keep_alive;
        };
        const dsz = rdreq.desired_size orelse {
            sendHttp(cfd, "400 Bad Request", "[\"Missing desired_size\"]", keep_alive);
            return keep_alive;
        };
        if (ctx.cb.resize_disk) |f| {
            if (f(ctx.cb.ctx_ptr, did, dsz)) {
                sendHttp(cfd, "204 No Content", "", keep_alive);
            } else {
                sendHttp(cfd, "500 Internal Server Error", "[\"vm.resize-disk failed\"]", keep_alive);
            }
        } else {
            sendHttp(cfd, "500 Internal Server Error", "[\"vm.resize-disk unsupported\"]", keep_alive);
        }
    } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.remove-device ")) {
        const rmreq = parseJson(RemoveDeviceReq, body, &json_scratch) orelse RemoveDeviceReq{};
        const did = rmreq.id orelse {
            sendHttp(cfd, "400 Bad Request", "[\"Missing device id\"]", keep_alive);
            return keep_alive;
        };
        if (ctx.cb.remove_device) |f| {
            if (f(ctx.cb.ctx_ptr, did)) {
                sendHttp(cfd, "204 No Content", "", keep_alive);
            } else {
                sendHttp(cfd, "500 Internal Server Error", "[\"vm.remove-device failed\"]", keep_alive);
            }
        } else {
            sendHttp(cfd, "500 Internal Server Error", "[\"vm.remove-device unsupported\"]", keep_alive);
        }
    } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.resize ")) {
        const rreq = parseJson(ResizeReq, body, &json_scratch) orelse ResizeReq{};
        var handled = false;
        if (rreq.desired_vcpus) |dv| {
            if (dv < 1 or dv > ctx.max_vcpus) {
                sendHttp(cfd, "400 Bad Request", "[\"desired_vcpus out of range\"]", keep_alive);
                return keep_alive;
            }
            kvm.vcpuSetDesired(@intCast(dv));
            handled = true;
        }
        if (rreq.desired_ram) |dram| {
            if (ctx.cb.resize_mem) |rm| {
                if (!rm(ctx.cb.ctx_ptr, dram)) {
                    sendHttp(cfd, "400 Bad Request", "[\"desired_ram out of range\"]", keep_alive);
                    return keep_alive;
                }
                handled = true;
            }
        }
        if (rreq.desired_balloon) |dbytes| {
            if (!ctx.cb.resize_balloon_bytes(ctx.cb.ctx_ptr, dbytes)) {
                sendHttp(cfd, "500 Internal Server Error", "[\"Balloon device not enabled\"]", keep_alive);
                return keep_alive;
            }
            handled = true;
        } else if (rreq.balloon_mib) |bm| {
            if (!ctx.cb.resize_balloon_bytes(ctx.cb.ctx_ptr, bm * 1024 * 1024)) {
                sendHttp(cfd, "500 Internal Server Error", "[\"Balloon device not enabled\"]", keep_alive);
                return keep_alive;
            }
            handled = true;
        }
        if (handled) {
            sendHttp(cfd, "204 No Content", "", keep_alive);
        } else {
            sendHttp(cfd, "400 Bad Request", "[\"Specify desired_vcpus, desired_ram, or desired_balloon\"]", keep_alive);
        }
    } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.send-migration ")) {
        const mreq = parseJson(SnapshotReq, body, &json_scratch) orelse SnapshotReq{};
        const dest_url = mreq.destination_url orelse {
            sendHttp(cfd, "400 Bad Request", "[\"Missing destination_url\"]", keep_alive);
            return keep_alive;
        };
        const cfg_slice = currentConfigJson(ctx);
        if (migration.sendMigrationTcp(
            ctx.alloc,
            ctx.vm_fd,
            ctx.num_vcpus,
            ctx.guest_mem.base,
            ctx.guest_mem.size,
            dest_url,
            cfg_slice,
            ctx.cb.save_mmio,
            ctx.cb.ctx_ptr,
        )) |_| {
            // Leave source paused (matching Cloud Hypervisor) so caller can fence/teardown cleanly.
            sendHttp(cfd, "204 No Content", "", keep_alive);
        } else |_| {
            sendHttp(cfd, "500 Internal Server Error", "[\"Live migration failed\"]", keep_alive);
        }
    } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.shutdown ")) {
        // vm.shutdown stops vCPUs while keeping the VMM API alive until vmm.shutdown.
        kvm.setPaused(true);
        _ = kvm.waitAllVcpusPaused(2000);
        sendHttp(cfd, "204 No Content", "", keep_alive);
    } else if (std.mem.startsWith(u8, req, "PUT /api/v1/vm.power-button ") or std.mem.startsWith(u8, req, "PUT /api/v1/vmm.shutdown ")) {
        sendHttp(cfd, "204 No Content", "", false);
        kvm.requestShutdown();
        return false;
    } else {
        sendHttp(cfd, "404 Not Found", "[\"Unknown endpoint\"]", keep_alive);
    }

    return keep_alive;
}

const MAX_API_CLIENTS = 16;

const ApiClient = struct {
    fd: i32 = -1,
    buf: [16384]u8 = undefined,
    len: usize = 0,

    fn reset(self: *ApiClient) void {
        if (self.fd >= 0) posix.close(self.fd);
        self.fd = -1;
        self.len = 0;
    }

    // Returns length of one complete request at the front of buf[0..len], or null if incomplete.
    fn readyRequestLen(self: *const ApiClient) ?usize {
        if (self.len == 0) return null;
        if (self.buf[0] == 1) {
            if (self.len < 3) return null;
            const dlen = std.mem.readInt(u16, self.buf[1..3], .little);
            const total: usize = 3 + @as(usize, dlen);
            return if (self.len >= total) total else null;
        }
        const data = self.buf[0..self.len];
        const bpos = std.mem.indexOf(u8, data, "\r\n\r\n") orelse return null;
        const body_start = bpos + 4;
        var expected_body: usize = 0;
        if (std.mem.indexOf(u8, data[0..bpos], "Content-Length:")) |cl_i| {
            const rest = std.mem.trimLeft(u8, data[cl_i + 15 .. bpos], " \t");
            const end = std.mem.indexOfAny(u8, rest, "\r\n") orelse rest.len;
            expected_body = std.fmt.parseInt(usize, rest[0..end], 10) catch 0;
        } else if (std.mem.indexOf(u8, data[0..bpos], "content-length:")) |cl_i| {
            const rest = std.mem.trimLeft(u8, data[cl_i + 15 .. bpos], " \t");
            const end = std.mem.indexOfAny(u8, rest, "\r\n") orelse rest.len;
            expected_body = std.fmt.parseInt(usize, rest[0..end], 10) catch 0;
        }
        const total = body_start + expected_body;
        if (total > self.buf.len) return self.len;
        return if (self.len >= total) total else null;
    }
};

pub fn apiServerLoop(ctx: *ApiCtx) void {
    defer posix.close(ctx.listen_fd);
    var clients: [MAX_API_CLIENTS]ApiClient = [_]ApiClient{.{}} ** MAX_API_CLIENTS;
    defer for (&clients) |*c| c.reset();

    var pfds: [1 + MAX_API_CLIENTS]posix.pollfd = undefined;
    var client_map: [1 + MAX_API_CLIENTS]usize = undefined;

    while (kvm.g_shutdown.load(.acquire) == 0) {
        var nfds: usize = 0;
        pfds[nfds] = .{ .fd = ctx.listen_fd, .events = posix.POLL.IN, .revents = 0 };
        nfds += 1;
        for (clients, 0..) |c, idx| {
            if (c.fd >= 0) {
                pfds[nfds] = .{ .fd = c.fd, .events = posix.POLL.IN, .revents = 0 };
                client_map[nfds] = idx;
                nfds += 1;
            }
        }

        const pr = posix.poll(pfds[0..nfds], 20) catch 0;
        if (pr <= 0) continue;

        if ((pfds[0].revents & posix.POLL.IN) != 0) {
            while (true) {
                const cfd = posix.accept(ctx.listen_fd, null, null, posix.SOCK.NONBLOCK | posix.SOCK.CLOEXEC) catch |err| switch (err) {
                    error.WouldBlock => break,
                    else => break,
                };
                var placed = false;
                for (&clients) |*c| {
                    if (c.fd < 0) {
                        c.fd = cfd;
                        c.len = 0;
                        placed = true;
                        break;
                    }
                }
                if (!placed) posix.close(cfd);
            }
        }

        var pi: usize = 1;
        while (pi < nfds) : (pi += 1) {
            const rev = pfds[pi].revents;
            if (rev == 0) continue;
            const c = &clients[client_map[pi]];
            if (c.fd < 0) continue;

            if ((rev & (posix.POLL.ERR | posix.POLL.NVAL)) != 0) {
                c.reset();
                continue;
            }
            if ((rev & posix.POLL.IN) != 0) {
                const n = posix.read(c.fd, c.buf[c.len..]) catch |err| switch (err) {
                    error.WouldBlock => 0,
                    else => {
                        c.reset();
                        continue;
                    },
                };
                if (n == 0 and (rev & posix.POLL.HUP) != 0) {
                    c.reset();
                    continue;
                }
                if (n == 0 and c.len == 0) {
                    c.reset();
                    continue;
                }
                c.len += n;

                while (c.readyRequestLen()) |req_len| {
                    const keep = dispatchRequest(c.fd, c.buf[0..req_len], ctx);
                    if (!keep or kvm.g_shutdown.load(.acquire) != 0) {
                        c.reset();
                        break;
                    }
                    const rem = c.len - req_len;
                    if (rem > 0) std.mem.copyForwards(u8, c.buf[0..rem], c.buf[req_len..c.len]);
                    c.len = rem;
                }
                if (c.fd >= 0 and c.len >= c.buf.len) c.reset();
            } else if ((rev & posix.POLL.HUP) != 0) {
                c.reset();
            }
        }
    }
}
