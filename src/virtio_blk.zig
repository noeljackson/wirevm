const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");
const virtio = @import("virtio.zig");
const qcow2 = @import("qcow2.zig");
const sec = @import("security.zig");

const VIRTIO_BLK_F_SIZE_MAX: u64 = 1 << 1;
const VIRTIO_BLK_F_SEG_MAX: u64 = 1 << 2;
const VIRTIO_BLK_F_RO: u64 = 1 << 5;
const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
const VIRTIO_BLK_F_MQ: u64 = 1 << 12;
const VIRTIO_BLK_F_DISCARD: u64 = 1 << 13;
const VIRTIO_RING_F_INDIRECT_DESC: u64 = 1 << 28;
const VIRTIO_RING_F_EVENT_IDX: u64 = 1 << 29;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_GET_ID: u32 = 8;
const VIRTIO_BLK_T_DISCARD: u32 = 11;

const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;
const BLKDISCARD: u32 = 0x1277;

const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;

pub const TokenBucket = struct {
    mu: std.Thread.Mutex = .{},
    size: u64 = 0, // tokens per refill_ms (0 = unlimited)
    burst: u64 = 0,
    refill_ms: u64 = 1000,
    tokens: u64 = 0,
    last_ns: i128 = 0,

    pub fn init(size: u64, burst: u64, refill_ms: u64) TokenBucket {
        const rms = if (refill_ms == 0) 1000 else refill_ms;
        return .{
            .size = size,
            .burst = @max(size, burst),
            .refill_ms = rms,
            .tokens = @max(size, burst),
            .last_ns = std.time.nanoTimestamp(),
        };
    }

    pub fn consume(self: *TokenBucket, amount: u64) void {
        if (self.size == 0 or amount == 0) return;
        const cap = @max(self.size, self.burst);
        while (true) {
            var wait_ns: u64 = 0;
            {
                self.mu.lock();
                defer self.mu.unlock();
                const now = std.time.nanoTimestamp();
                if (now > self.last_ns) {
                    const elapsed_ns: u128 = @intCast(now - self.last_ns);
                    const refill_ns: u128 = @as(u128, self.refill_ms) * 1_000_000;
                    const add: u64 = @intCast(@min(@as(u128, cap), (elapsed_ns * @as(u128, self.size)) / refill_ns));
                    if (add > 0) {
                        self.tokens = @min(cap, self.tokens + add);
                        self.last_ns = now;
                    }
                }
                if (self.tokens >= amount) {
                    self.tokens -= amount;
                    return;
                }
                const deficit = amount - self.tokens;
                wait_ns = @intCast(@min(
                    @as(u128, 50_000_000),
                    (@as(u128, deficit) * @as(u128, self.refill_ms) * 1_000_000 + self.size - 1) / @as(u128, self.size),
                ));
            }
            std.time.sleep(@max(wait_ns, 50_000));
        }
    }
};

pub const SharedRateLimitGroup = struct {
    id: []const u8,
    bw: TokenBucket,
    ops: TokenBucket,
};

pub const DiskRateLimit = struct {
    bw_size: u64 = 0,
    bw_burst: u64 = 0,
    bw_refill_ms: u64 = 1000,
    ops_size: u64 = 0,
    ops_burst: u64 = 0,
    ops_refill_ms: u64 = 1000,
};

pub const DiskSpec = struct {
    path: []const u8,
    id: []const u8,
    serial: []const u8,
    readonly: bool = false,
    direct: bool = false,
    sparse: bool = true,
    rate_limit: DiskRateLimit = .{},
    rate_limit_group: ?[]const u8 = null,
    shared_bw: ?*TokenBucket = null,
    shared_ops: ?*TokenBucket = null,
};

pub const BlkQueueWorker = struct {
    active: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    stop: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    irq_status: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    next_avail: std.atomic.Value(u16) = std.atomic.Value(u16).init(0),
    next_used: std.atomic.Value(u16) = std.atomic.Value(u16).init(0),
    read_ops: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    write_ops: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    read_bytes: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    write_bytes: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    kick_fd: i32 = -1,
    call_fd: i32 = -1,
    disk_fd: i32 = -1,
    qcow2_img: ?qcow2.Qcow2Image = null,
    readonly: bool = false,
    disk_size: u64 = 0,
    bw_bucket: TokenBucket = .{},
    ops_bucket: TokenBucket = .{},
    shared_bw: ?*TokenBucket = null,
    shared_ops: ?*TokenBucket = null,
    mmap_ptr: ?[*]align(4096) const u8 = null,
    mmap_len: usize = 0,
    desc_gpa: u64 = 0,
    avail_gpa: u64 = 0,
    used_gpa: u64 = 0,
    qsize: u16 = 512,
    serial: [20]u8 = .{0} ** 20,
    serial_len: usize = 0,
    mem: kvm.GuestMem = .{ .base = undefined, .size = 0 },
};

pub const VirtioBlk = struct {
    slot: u32,
    mmio: virtio.VirtioMmioState,
    queues: [2]virtio.VirtQueue,
    workers: [2]*BlkQueueWorker,
    fd: i32,
    disk_size: u64,
    num_sectors: u64,
    readonly: bool,
    id: []const u8,
    serial: []const u8,
    path: []const u8,

    pub fn open(alloc: std.mem.Allocator, spec: DiskSpec, slot: u32, irq: u32) !VirtioBlk {
        var flags: posix.O = .{
            .ACCMODE = if (spec.readonly) .RDONLY else .RDWR,
            .CLOEXEC = true,
        };
        if (spec.direct) flags.DIRECT = true;
        const fd = try posix.open(spec.path, flags, 0);
        errdefer posix.close(fd);

        const st = try posix.fstat(fd);
        const qimg = qcow2.Qcow2Image.probe(fd);
        const disk_size: u64 = if (qimg) |q| q.size else if (st.size > 0) @intCast(st.size) else 0;
        const feats = VIRTIO_BLK_F_SIZE_MAX |
            VIRTIO_BLK_F_SEG_MAX |
            VIRTIO_BLK_F_FLUSH |
            VIRTIO_BLK_F_MQ |
            VIRTIO_RING_F_INDIRECT_DESC |
            VIRTIO_RING_F_EVENT_IDX |
            (if (spec.readonly) VIRTIO_BLK_F_RO else if (spec.sparse) VIRTIO_BLK_F_DISCARD else 0);

        const bw_tb = TokenBucket.init(spec.rate_limit.bw_size, spec.rate_limit.bw_burst, spec.rate_limit.bw_refill_ms);
        const ops_tb = TokenBucket.init(spec.rate_limit.ops_size, spec.rate_limit.ops_burst, spec.rate_limit.ops_refill_ms);
        const w0 = try alloc.create(BlkQueueWorker);
        w0.* = .{ .qcow2_img = qimg, .bw_bucket = bw_tb, .ops_bucket = ops_tb, .shared_bw = spec.shared_bw, .shared_ops = spec.shared_ops };
        const w1 = try alloc.create(BlkQueueWorker);
        w1.* = .{ .qcow2_img = qimg, .bw_bucket = bw_tb, .ops_bucket = ops_tb, .shared_bw = spec.shared_bw, .shared_ops = spec.shared_ops };

        // Use PROT_READ mmap on tmpfs (/dev/shm) for 6+ GB/s zero-syscall reads;
        // on real NVMe/ext4/XFS disks, route reads through pipelined io_uring READV instead of mmap page faults.
        var is_tmpfs = false;
        var sfs_buf: [128]u8 align(8) = .{0} ** 128;
        if (linux.E.init(linux.syscall2(.fstatfs, @intCast(fd), @intFromPtr(&sfs_buf))) == .SUCCESS) {
            const f_type = std.mem.readInt(u64, sfs_buf[0..8], .little);
            is_tmpfs = (f_type == 0x01021994); // TMPFS_MAGIC
        }
        if (is_tmpfs and qimg == null and disk_size > 0 and disk_size <= 256 * 1024 * 1024) {
            const m = linux.mmap(null, @intCast(disk_size), linux.PROT.READ, .{ .TYPE = .SHARED }, fd, 0);
            if (linux.E.init(m) == .SUCCESS) {
                const ptr: [*]align(4096) const u8 = @ptrFromInt(m);
                w0.mmap_ptr = ptr;
                w0.mmap_len = @intCast(disk_size);
                w1.mmap_ptr = ptr;
                w1.mmap_len = @intCast(disk_size);
            }
        }

        return .{
            .slot = slot,
            .mmio = virtio.VirtioMmioState.init(virtio.VIRTIO_ID_BLK, irq, feats),
            .queues = .{ virtio.VirtQueue.init(512), virtio.VirtQueue.init(512) },
            .workers = .{ w0, w1 },
            .fd = fd,
            .disk_size = disk_size,
            .num_sectors = disk_size / 512,
            .readonly = spec.readonly,
            .id = spec.id,
            .serial = spec.serial,
            .path = spec.path,
        };
    }

    pub const BlkStats = struct {
        read_ops: u64,
        write_ops: u64,
        read_bytes: u64,
        write_bytes: u64,
    };

    pub fn stats(self: VirtioBlk) BlkStats {
        return .{
            .read_ops = self.workers[0].read_ops.load(.monotonic) + self.workers[1].read_ops.load(.monotonic),
            .write_ops = self.workers[0].write_ops.load(.monotonic) + self.workers[1].write_ops.load(.monotonic),
            .read_bytes = self.workers[0].read_bytes.load(.monotonic) + self.workers[1].read_bytes.load(.monotonic),
            .write_bytes = self.workers[0].write_bytes.load(.monotonic) + self.workers[1].write_bytes.load(.monotonic),
        };
    }

    pub fn resizeDisk(self: *VirtioBlk, vm_fd: i32, new_size: u64) bool {
        if (self.readonly or new_size == 0 or (new_size % 512) != 0) return false;
        if (linux.E.init(linux.ftruncate(self.fd, @intCast(new_size))) != .SUCCESS) return false;
        self.disk_size = new_size;
        self.num_sectors = new_size / 512;
        self.workers[0].disk_size = new_size;
        self.workers[1].disk_size = new_size;
        self.mmio.config_gen +%= 1;
        self.mmio.interrupt_status |= 2;
        if (vm_fd >= 0) kvm.raiseIrqPulse(vm_fd, self.mmio.irq);
        return true;
    }

    pub fn detach(self: *VirtioBlk) void {
        self.workers[0].stop.store(1, .release);
        self.workers[1].stop.store(1, .release);
        if (self.fd >= 0) {
            posix.close(self.fd);
            self.fd = -1;
        }
    }

    pub fn readConfig(self: VirtioBlk, off: u64, len: u64) u64 {
        var cfg: [48]u8 = .{0} ** 48;
        std.mem.writeInt(u64, cfg[0..8], self.num_sectors, .little);
        std.mem.writeInt(u32, cfg[8..12], 1048576, .little); // size_max = 1 MiB
        std.mem.writeInt(u32, cfg[12..16], 254, .little); // seg_max = 254
        std.mem.writeInt(u16, cfg[34..36], 2, .little); // num_queues = 2
        std.mem.writeInt(u32, cfg[36..40], 2097152, .little); // max_discard_sectors = 1 GiB
        std.mem.writeInt(u32, cfg[40..44], 16, .little); // max_discard_seg = 16
        std.mem.writeInt(u32, cfg[44..48], 8, .little); // discard_sector_alignment = 4 KiB
        var val: u64 = 0;
        for (0..@min(len, 8)) |i| {
            if (off + i < cfg.len) {
                val |= @as(u64, cfg[@intCast(off + i)]) << @intCast(i * 8);
            }
        }
        return val;
    }

    pub fn mmioRead(self: VirtioBlk, off: u64, len: u64) u64 {
        if (off >= virtio.REG_CONFIG_BASE) {
            return self.readConfig(off - virtio.REG_CONFIG_BASE, len);
        }
        var v = self.mmio.readReg(off, &self.queues);
        if (off == virtio.REG_INTERRUPT_STATUS) {
            v |= self.workers[0].irq_status.load(.acquire);
            v |= self.workers[1].irq_status.load(.acquire);
        }
        return v;
    }

    pub fn activateWorker(self: *VirtioBlk, qidx: usize, vm_fd: i32, mem: kvm.GuestMem) void {
        const w = self.workers[qidx];
        if (w.active.load(.acquire) != 0 or !self.queues[qidx].ready) return;

        const kick_fd: i32 = @intCast(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
        const call_fd: i32 = @intCast(linux.eventfd(0, linux.EFD.NONBLOCK | linux.EFD.CLOEXEC));
        if (kick_fd < 0 or call_fd < 0) return;

        const mmio_gpa = kvm.VIRTIO_MMIO_BASE_GPA + @as(u64, self.slot) * kvm.VIRTIO_MMIO_STRIDE;
        var ioev = kvm.KvmIoeventfd{
            .datamatch = qidx,
            .addr = mmio_gpa + virtio.REG_QUEUE_NOTIFY,
            .len = 4,
            .fd = kick_fd,
            .flags = kvm.KVM_IOEVENTFD_FLAG_DATAMATCH,
        };
        if (kvm.ioctlRaw(vm_fd, kvm.KVM_IOEVENTFD, @intFromPtr(&ioev)) < 0) {
            posix.close(kick_fd);
            posix.close(call_fd);
            return;
        }
        var irqfd = kvm.KvmIrqfd{
            .fd = @intCast(call_fd),
            .gsi = self.mmio.irq,
        };
        if (kvm.ioctlRaw(vm_fd, kvm.KVM_IRQFD, @intFromPtr(&irqfd)) < 0) {
            ioev.flags |= kvm.KVM_IOEVENTFD_FLAG_DEASSIGN;
            _ = kvm.ioctlRaw(vm_fd, kvm.KVM_IOEVENTFD, @intFromPtr(&ioev));
            posix.close(kick_fd);
            posix.close(call_fd);
            return;
        }

        w.kick_fd = kick_fd;
        w.call_fd = call_fd;
        w.disk_fd = self.fd;
        w.readonly = self.readonly;
        w.disk_size = self.disk_size;
        w.desc_gpa = self.queues[qidx].desc_gpa;
        w.avail_gpa = self.queues[qidx].avail_gpa;
        w.used_gpa = self.queues[qidx].used_gpa;
        w.qsize = self.queues[qidx].size;
        w.next_avail.store(self.queues[qidx].next_avail, .release);
        w.next_used.store(self.queues[qidx].next_used, .release);
        const slen = @min(self.serial.len, 20);
        @memcpy(w.serial[0..slen], self.serial[0..slen]);
        w.serial_len = slen;
        w.mem = mem;
        w.active.store(1, .release);
        _ = linux.syscall3(.futex, @intFromPtr(&w.active.raw), 129, std.math.maxInt(i32)); // FUTEX_WAKE_PRIVATE
    }

    pub fn mmioWrite(self: *VirtioBlk, vm_fd: i32, mem: kvm.GuestMem, off: u64, val: u32) void {
        if (off >= virtio.REG_CONFIG_BASE) return;
        if (off == virtio.REG_INTERRUPT_ACK) {
            _ = self.workers[0].irq_status.fetchAnd(~val, .acq_rel);
            _ = self.workers[1].irq_status.fetchAnd(~val, .acq_rel);
        }
        const notify = self.mmio.writeReg(off, val, &self.queues);
        if (off == virtio.REG_QUEUE_READY and val != 0) {
            const qidx = self.mmio.queue_sel;
            if (qidx < 2) self.activateWorker(qidx, vm_fd, mem);
        }
        if (notify) |qidx| {
            if (qidx < 2 and self.workers[qidx].active.load(.acquire) == 0) {
                self.activateWorker(qidx, vm_fd, mem);
            }
        }
    }
};

const PendingIo = struct {
    iovs: [256]posix.iovec = undefined,
    status_ptr: *u8 = undefined,
    head: u16 = 0,
    used_len: u32 = 1,
};

fn doReadDirect(w: *BlkQueueWorker, iovs: []const posix.iovec, file_off: u64) bool {
    if (w.mmap_ptr) |mptr| {
        var off = file_off;
        for (iovs) |iv| {
            if (off + iv.len > w.mmap_len) return false;
            @memcpy(iv.base[0..iv.len], mptr[off .. off + iv.len]);
            off += iv.len;
        }
        return true;
    }
    const r = linux.preadv(w.disk_fd, iovs.ptr, @intCast(iovs.len), @intCast(file_off));
    return linux.E.init(r) == .SUCCESS;
}

pub fn blkWorkerLoop(w: *BlkQueueWorker) void {
    // Wait on futex until queue is activated by guest driver (zero 2ms boot sleep!)
    while (w.active.load(.acquire) == 0) {
        if (kvm.g_shutdown.load(.acquire) != 0 or w.stop.load(.acquire) != 0) return;
        const ts = linux.timespec{ .sec = 0, .nsec = 5_000_000 };
        _ = linux.syscall4(.futex, @intFromPtr(&w.active.raw), 128, 0, @intFromPtr(&ts));
    }

    // Set up native Zig IoUring for pipelined async READV (NVMe) & WRITEV (with registered fixed file!)
    var ring_opt: ?linux.IoUring = if (w.qcow2_img == null) blk: {
        var r = linux.IoUring.init(128, 0) catch break :blk null;
        const fds = [_]posix.fd_t{w.disk_fd};
        r.register_files(&fds) catch {};
        break :blk r;
    } else null;
    defer if (ring_opt) |*r| r.deinit();

    // Enforce minimal per-thread Seccomp-BPF filter for blk worker
    _ = sec.applySeccompBlkThread();

    var pending: [64]PendingIo = undefined;
    var pending_count: usize = 0;

    var pfd = [_]posix.pollfd{.{ .fd = w.kick_fd, .events = posix.POLL.IN, .revents = 0 }};

    while (kvm.g_shutdown.load(.acquire) == 0 and w.stop.load(.acquire) == 0) {
        if (kvm.g_paused.load(.acquire) != 0) {
            std.time.sleep(2 * std.time.ns_per_ms);
            continue;
        }

        const mem = w.mem;
        const qsize = w.qsize;
        if (qsize == 0 or (w.desc_gpa & 15) != 0 or (w.avail_gpa & 1) != 0 or (w.used_gpa & 3) != 0) {
            std.time.sleep(5 * std.time.ns_per_ms);
            continue;
        }
        var next_avail = w.next_avail.load(.acquire);
        var next_used = w.next_used.load(.acquire);

        const avail_idx_gpa = std.math.add(u64, w.avail_gpa, 2) catch continue;
        const used_idx_gpa = std.math.add(u64, w.used_gpa, 2) catch continue;
        const avail_idx_off = mem.gpaToOff(avail_idx_gpa, 2) orelse break;
        const avail_idx_ptr: *const u16 = @ptrCast(@alignCast(mem.base + avail_idx_off));
        const used_idx_off = mem.gpaToOff(used_idx_gpa, 2) orelse break;
        const used_idx_ptr: *u16 = @ptrCast(@alignCast(mem.base + used_idx_off));
        const avail_ev_gpa = std.math.add(u64, w.used_gpa, 4 + @as(u64, qsize) * 8) catch 0;
        const avail_ev_off = if (avail_ev_gpa != 0) mem.gpaToOff(avail_ev_gpa, 2) else null;

        var did_any = false;
        while (true) {
            const avail_idx = @atomicLoad(u16, avail_idx_ptr, .acquire);
            if (avail_idx == next_avail) {
                // Flush any pipelined io_uring writes before going to sleep
                if (pending_count > 0) {
                    if (ring_opt) |*ring| {
                        _ = ring.submit_and_wait(@intCast(pending_count)) catch {};
                        var cqes: [64]linux.io_uring_cqe = undefined;
                        const got = ring.copy_cqes(&cqes, @intCast(pending_count)) catch 0;
                        for (cqes[0..got]) |cqe| {
                            const idx: usize = @intCast(cqe.user_data);
                            if (idx < pending_count) {
                                pending[idx].status_ptr.* = if (cqe.res >= 0) VIRTIO_BLK_S_OK else VIRTIO_BLK_S_IOERR;
                                const slot = next_used % qsize;
                                if (mem.gpaToOff(w.used_gpa + 4 + @as(u64, slot) * 8, 8)) |uoff| {
                                    @as(*u32, @ptrCast(@alignCast(mem.base + uoff))).* = pending[idx].head;
                                    @as(*u32, @ptrCast(@alignCast(mem.base + uoff + 4))).* = if (cqe.res >= 0) pending[idx].used_len else 1;
                                }
                                next_used +%= 1;
                            }
                        }
                        pending_count = 0;
                        @atomicStore(u16, used_idx_ptr, next_used, .release);
                        did_any = true;
                    }
                }
                if (avail_ev_off) |eoff| {
                    @atomicStore(u16, @as(*u16, @ptrCast(@alignCast(mem.base + eoff))), next_avail, .release);
                }
                if (@atomicLoad(u16, avail_idx_ptr, .acquire) != next_avail) continue;
                break;
            }

            const ring_slot = next_avail % qsize;
            const ent_off = mem.gpaToOff(w.avail_gpa + 4 + @as(u64, ring_slot) * 2, 2) orelse break;
            const head = @atomicLoad(u16, @as(*const u16, @ptrCast(@alignCast(mem.base + ent_off))), .acquire);
            next_avail +%= 1;

            if (head >= qsize) continue;
            const h_gpa = std.math.add(u64, w.desc_gpa, @as(u64, head) * 16) catch continue;
            const h_off = mem.gpaToOff(h_gpa, 16) orelse continue;
            const h_desc: *const virtio.VirtDesc = @ptrCast(@alignCast(mem.base + h_off));

            // Support both direct and INDIRECT_DESC chains
            var tbl_gpa = w.desc_gpa;
            var tbl_len: u32 = qsize;
            var cur_idx: u16 = head;
            var cur_desc = h_desc.*;
            if ((cur_desc.flags & virtio.VRING_DESC_F_INDIRECT) != 0) {
                if (cur_desc.len < 32 or (cur_desc.len & 15) != 0 or (cur_desc.addr & 15) != 0) continue;
                tbl_gpa = cur_desc.addr;
                tbl_len = cur_desc.len / 16;
                cur_idx = 0;
                const ioff = mem.gpaToOff(tbl_gpa, 16) orelse continue;
                cur_desc = @as(*const virtio.VirtDesc, @ptrCast(@alignCast(mem.base + ioff))).*;
            }

            if (cur_desc.len < 16) continue;
            const hdr_slice = mem.slice(cur_desc.addr, 16) orelse continue;
            const req_type = std.mem.readInt(u32, hdr_slice[0..4], .little);
            const sector = std.mem.readInt(u64, hdr_slice[8..16], .little);
            const byte_off_opt = std.math.mul(u64, sector, 512) catch null;

            var data_descs: [256]virtio.VirtDesc = undefined;
            var n_data: usize = 0;
            var status_desc: ?virtio.VirtDesc = null;
            var steps: u32 = 0;
            while ((cur_desc.flags & virtio.VRING_DESC_F_NEXT) != 0 and steps < 258) : (steps += 1) {
                if (cur_desc.next >= tbl_len) break;
                const d_gpa = std.math.add(u64, tbl_gpa, @as(u64, cur_desc.next) * 16) catch break;
                const doff = mem.gpaToOff(d_gpa, 16) orelse break;
                cur_desc = @as(*const virtio.VirtDesc, @ptrCast(@alignCast(mem.base + doff))).*;
                if ((cur_desc.flags & virtio.VRING_DESC_F_NEXT) == 0) {
                    status_desc = cur_desc;
                    break;
                }
                if (n_data < 256) {
                    data_descs[n_data] = cur_desc;
                    n_data += 1;
                }
            }
            const sdesc = status_desc orelse continue;
            const status_off = mem.gpaToOff(sdesc.addr, 1) orelse continue;
            const status_ptr: *u8 = @ptrCast(mem.base + status_off);

            var used_len: u32 = 1;
            var status: u8 = VIRTIO_BLK_S_OK;
            var deferred_write = false;

            if (req_type == VIRTIO_BLK_T_IN or req_type == VIRTIO_BLK_T_OUT) {
                const ops_b = w.shared_ops orelse &w.ops_bucket;
                if (ops_b.size > 0) ops_b.consume(1);
                const bw_b = w.shared_bw orelse &w.bw_bucket;
                if (bw_b.size > 0) {
                    var req_bytes: u64 = 0;
                    for (data_descs[0..n_data]) |d| req_bytes += d.len;
                    bw_b.consume(req_bytes);
                }
            }

            if (req_type == VIRTIO_BLK_T_IN) {
                if (byte_off_opt == null) {
                    status = VIRTIO_BLK_S_IOERR;
                } else if (w.qcow2_img) |qimg| {
                    var off_q = byte_off_opt.?;
                    var total_len: u32 = 0;
                    var ok = true;
                    for (data_descs[0..n_data]) |d| {
                        if (d.len == 0) continue;
                        const s = mem.slice(d.addr, d.len) orelse { ok = false; break; };
                        if (!qimg.readAt(off_q, s)) { ok = false; break; }
                        off_q += d.len;
                        total_len += d.len;
                    }
                    if (!ok) status = VIRTIO_BLK_S_IOERR else used_len += total_len;
                } else if (w.mmap_ptr == null and ring_opt != null and pending_count < 64) {
                    // Real NVMe/disk: pipeline async IORING_OP_READV
                    const pw = &pending[pending_count];
                    var niov: usize = 0;
                    var total_len: u32 = 0;
                    var ok = true;
                    for (data_descs[0..n_data]) |d| {
                        if (d.len == 0) continue;
                        const s = mem.slice(d.addr, d.len) orelse { ok = false; break; };
                        if (niov > 0 and pw.iovs[niov - 1].base + pw.iovs[niov - 1].len == s.ptr) {
                            pw.iovs[niov - 1].len += s.len;
                        } else {
                            pw.iovs[niov] = .{ .base = s.ptr, .len = s.len };
                            niov += 1;
                        }
                        total_len += d.len;
                    }
                    if (ok and niov > 0) {
                        if (ring_opt.?.read(pending_count, 0, .{ .iovecs = pw.iovs[0..niov] }, byte_off_opt.?)) |sqe| {
                            sqe.flags |= linux.IOSQE_FIXED_FILE;
                            pw.status_ptr = status_ptr;
                            pw.head = head;
                            pw.used_len = 1 + total_len;
                            pending_count += 1;
                            deferred_write = true;
                            _ = kvm.g_stat_blk_reads.fetchAdd(1, .monotonic);
                            _ = kvm.g_stat_blk_read_bytes.fetchAdd(total_len, .monotonic);
                            _ = w.read_ops.fetchAdd(1, .monotonic);
                            _ = w.read_bytes.fetchAdd(total_len, .monotonic);
                        } else |_| {
                            status = VIRTIO_BLK_S_IOERR;
                        }
                    } else if (!ok) {
                        status = VIRTIO_BLK_S_IOERR;
                    }
                } else {
                    var iovs: [256]posix.iovec = undefined;
                    var niov: usize = 0;
                    var total_len: u32 = 0;
                    var ok = true;
                    for (data_descs[0..n_data]) |d| {
                        if (d.len == 0) continue;
                        const s = mem.slice(d.addr, d.len) orelse {
                            ok = false;
                            break;
                        };
                        if (niov > 0 and iovs[niov - 1].base + iovs[niov - 1].len == s.ptr) {
                            iovs[niov - 1].len += s.len;
                        } else {
                            iovs[niov] = .{ .base = s.ptr, .len = s.len };
                            niov += 1;
                        }
                        total_len += d.len;
                    }
                    if (!ok or (niov > 0 and !doReadDirect(w, iovs[0..niov], byte_off_opt.?))) {
                        status = VIRTIO_BLK_S_IOERR;
                    } else {
                        used_len += total_len;
                        _ = kvm.g_stat_blk_reads.fetchAdd(1, .monotonic);
                        _ = kvm.g_stat_blk_read_bytes.fetchAdd(total_len, .monotonic);
                        _ = w.read_ops.fetchAdd(1, .monotonic);
                        _ = w.read_bytes.fetchAdd(total_len, .monotonic);
                    }
                }
            } else if (req_type == VIRTIO_BLK_T_OUT) {
                if (w.readonly or byte_off_opt == null) {
                    status = VIRTIO_BLK_S_IOERR;
                } else if (w.qcow2_img) |qimg| {
                    var off_q = byte_off_opt.?;
                    var ok = true;
                    for (data_descs[0..n_data]) |d| {
                        if (d.len == 0) continue;
                        const s = mem.slice(d.addr, d.len) orelse { ok = false; break; };
                        if (!qimg.writeAt(off_q, s)) { ok = false; break; }
                        off_q += d.len;
                    }
                    if (!ok) status = VIRTIO_BLK_S_IOERR;
                } else if (n_data > 0) {
                    if (ring_opt) |*ring| {
                        if (pending_count < 64) {
                            const pw = &pending[pending_count];
                            var niov: usize = 0;
                            var total_len: u32 = 0;
                            var ok = true;
                            for (data_descs[0..n_data]) |d| {
                                if (d.len == 0) continue;
                                const s = mem.slice(d.addr, d.len) orelse {
                                    ok = false;
                                    break;
                                };
                                if (niov > 0 and pw.iovs[niov - 1].base + pw.iovs[niov - 1].len == s.ptr) {
                                    pw.iovs[niov - 1].len += s.len;
                                } else {
                                    pw.iovs[niov] = .{ .base = s.ptr, .len = s.len };
                                    niov += 1;
                                }
                                total_len += d.len;
                            }
                            if (ok and niov > 0) {
                                const iovs_c: []const posix.iovec_const = @ptrCast(pw.iovs[0..niov]);
                                if (ring.writev(pending_count, 0, iovs_c, byte_off_opt.?)) |sqe| {
                                    sqe.flags |= linux.IOSQE_FIXED_FILE;
                                    pw.status_ptr = status_ptr;
                                    pw.head = head;
                                    pw.used_len = 1;
                                    pending_count += 1;
                                    deferred_write = true;
                                    _ = kvm.g_stat_blk_writes.fetchAdd(1, .monotonic);
                                    _ = kvm.g_stat_blk_write_bytes.fetchAdd(total_len, .monotonic);
                                    _ = w.write_ops.fetchAdd(1, .monotonic);
                                    _ = w.write_bytes.fetchAdd(total_len, .monotonic);
                                } else |_| {}
                            }
                        }
                    }
                    if (!deferred_write) {
                        var iovs: [256]posix.iovec_const = undefined;
                        var niov: usize = 0;
                        var ok = true;
                        for (data_descs[0..n_data]) |d| {
                            if (d.len == 0) continue;
                            const s = mem.slice(d.addr, d.len) orelse {
                                ok = false;
                                break;
                            };
                            iovs[niov] = .{ .base = s.ptr, .len = s.len };
                            niov += 1;
                        }
                        if (!ok or (niov > 0 and linux.E.init(linux.pwritev(w.disk_fd, &iovs, @intCast(niov), @intCast(byte_off_opt.?))) != .SUCCESS)) {
                            status = VIRTIO_BLK_S_IOERR;
                        }
                    }
                }
            } else if (req_type == VIRTIO_BLK_T_FLUSH) {
                // Flush pending io_uring writes first, then fdatasync
                if (pending_count > 0) {
                    if (ring_opt) |*ring| {
                        _ = ring.submit_and_wait(@intCast(pending_count)) catch {};
                        var cqes: [64]linux.io_uring_cqe = undefined;
                        const got = ring.copy_cqes(&cqes, @intCast(pending_count)) catch 0;
                        for (cqes[0..got]) |cqe| {
                            const idx: usize = @intCast(cqe.user_data);
                            if (idx < pending_count) {
                                pending[idx].status_ptr.* = if (cqe.res >= 0) VIRTIO_BLK_S_OK else VIRTIO_BLK_S_IOERR;
                                const slot = next_used % qsize;
                                if (mem.gpaToOff(w.used_gpa + 4 + @as(u64, slot) * 8, 8)) |uoff| {
                                    @as(*u32, @ptrCast(@alignCast(mem.base + uoff))).* = pending[idx].head;
                                    @as(*u32, @ptrCast(@alignCast(mem.base + uoff + 4))).* = if (cqe.res >= 0) pending[idx].used_len else 1;
                                }
                                next_used +%= 1;
                            }
                        }
                        pending_count = 0;
                    }
                }
                if (!w.readonly and linux.E.init(linux.fdatasync(w.disk_fd)) != .SUCCESS) {
                    status = VIRTIO_BLK_S_IOERR;
                }
            } else if (req_type == VIRTIO_BLK_T_DISCARD) {
                if (w.readonly) {
                    status = VIRTIO_BLK_S_IOERR;
                } else {
                    for (data_descs[0..n_data]) |d| {
                        if (d.len < 16 or (d.len % 16) != 0) {
                            status = VIRTIO_BLK_S_IOERR;
                            break;
                        }
                        const segs = mem.slice(d.addr, d.len) orelse {
                            status = VIRTIO_BLK_S_IOERR;
                            break;
                        };
                        var soff: usize = 0;
                        while (soff + 16 <= segs.len) : (soff += 16) {
                            const d_sec = std.mem.readInt(u64, segs[soff..][0..8], .little);
                            const d_num = std.mem.readInt(u32, segs[soff + 8 ..][0..4], .little);
                            const boff = std.math.mul(u64, d_sec, 512) catch continue;
                            const blen = std.math.mul(u64, d_num, 512) catch continue;
                            if (blen == 0) continue;
                            const fr = linux.fallocate(w.disk_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, @intCast(boff), @intCast(blen));
                            if (linux.E.init(fr) != .SUCCESS) {
                                var range = [2]u64{ boff, blen };
                                _ = kvm.ioctlRaw(w.disk_fd, BLKDISCARD, @intFromPtr(&range));
                            }
                        }
                    }
                }
            } else if (req_type == VIRTIO_BLK_T_GET_ID) {
                if (n_data > 0) {
                    const d = data_descs[0];
                    const n = @min(@as(usize, d.len), 20);
                    if (mem.slice(d.addr, n)) |dst| {
                        @memset(dst, 0);
                        const c = @min(n, w.serial_len);
                        @memcpy(dst[0..c], w.serial[0..c]);
                        used_len += @intCast(n);
                    } else {
                        status = VIRTIO_BLK_S_IOERR;
                    }
                }
            } else {
                status = VIRTIO_BLK_S_UNSUPP;
            }

            if (!deferred_write) {
                status_ptr.* = status;
                const slot = next_used % qsize;
                if (mem.gpaToOff(w.used_gpa + 4 + @as(u64, slot) * 8, 8)) |uoff| {
                    @as(*u32, @ptrCast(@alignCast(mem.base + uoff))).* = head;
                    @as(*u32, @ptrCast(@alignCast(mem.base + uoff + 4))).* = used_len;
                }
                next_used +%= 1;
                did_any = true;
            }
        }

        w.next_avail.store(next_avail, .release);
        w.next_used.store(next_used, .release);
        if (did_any) {
            @atomicStore(u16, used_idx_ptr, next_used, .release);
            _ = w.irq_status.fetchOr(1, .acq_rel);
            const one: u64 = 1;
            _ = posix.write(w.call_fd, std.mem.asBytes(&one)) catch {};
        }

        // Wait on ioeventfd kick
        const r = posix.poll(&pfd, 10) catch 0;
        if (r > 0) {
            var cnt: u64 = 0;
            _ = posix.read(w.kick_fd, std.mem.asBytes(&cnt)) catch {};
        }
    }
}
