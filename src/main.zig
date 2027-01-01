const std = @import("std");
const linux = std.os.linux;
const posix = std.posix;
const kvm = @import("kvm.zig");
const pvh = @import("pvh.zig");
const acpi = @import("acpi.zig");
const serial = @import("serial.zig");
const virtio = @import("virtio.zig");
const virtio_blk = @import("virtio_blk.zig");
const virtio_vsock = @import("virtio_vsock.zig");
const virtio_fs = @import("virtio_fs.zig");
const virtio_net = @import("virtio_net.zig");
const qcow2 = @import("qcow2.zig");
const uffd = @import("uffd.zig");
const migration = @import("migration.zig");
const pcie_vfio = @import("pcie_vfio.zig");
const fdt = @import("fdt.zig");
const arch_arm64 = @import("arch_arm64.zig");
const fw_cfg = @import("fw_cfg.zig");
const sev_snp = @import("sev_snp.zig");
const snap = @import("snapshot.zig");
const sec = @import("security.zig");
const api = @import("api.zig");

const CliConfig = struct {
    kernel: ?[]const u8 = null,
    initramfs: ?[]const u8 = null,
    cmdline: []const u8 = "console=ttyS0 rdinit=/init reboot=k panic=-1",
    vcpus: u32 = 1,
    max_vcpus: u32 = 1,
    nested_kvm: bool = false,
    memory_mib: u64 = 256,
    hotplug_mem_mib: u64 = 0,
    shared_memory: bool = false,
    memory_file: ?[]const u8 = null,
    prewarm_restore: bool = false,
    ready_fd: i32 = -1,
    external_uffd_socket: ?[]const u8 = null,
    zygote_socket: ?[]const u8 = null,
    receive_migration: ?[]const u8 = null,
    vfio_device: ?[]const u8 = null,
    jailer: ?sec.JailerConfig = null,
    restore_uffd: bool = false,
    restore_resume: bool = true,
    restore_prefault: bool = false,
    serial_enabled: bool = true,
    serial_file: ?[]const u8 = null,
    disks: std.ArrayList(virtio_blk.DiskSpec),
    rate_limit_groups: std.ArrayList(*virtio_blk.SharedRateLimitGroup),
    rng_src: ?[]const u8 = null,
    vsock: ?virtio_vsock.VsockSpec = null,
    fs_devs: std.ArrayList(virtio_fs.FsSpec),
    balloon_enable: bool = false,
    balloon_deflate_on_oom: bool = true,
    balloon_free_page_reporting: bool = true,
    console_file: ?[]const u8 = null,
    console_tty: bool = false,
    net_spec: ?virtio_net.NetSpec = null,
    hotplug_slots: u32 = 4,
    api_socket: ?[]const u8 = null,
    restore_dir: ?[]const u8 = null,
    seccomp_enable: bool = false,
    landlock_enable: bool = false,
    landlock_rules: std.ArrayList(sec.LandlockRule),
    sev_snp: bool = false,
    igvm_path: ?[]const u8 = null,
    host_data_hex: ?[]const u8 = null,
    fw_cfg_enable: bool = false,
};

const MmioBus = struct {
    disks: std.ArrayList(virtio_blk.VirtioBlk),
    rng: ?virtio.VirtioRng = null,
    rng_slot: u32 = std.math.maxInt(u32),
    vsock: ?virtio_vsock.VirtioVsock = null,
    vsock_slot: u32 = std.math.maxInt(u32),
    fs_devs: std.ArrayList(virtio_fs.VirtioFs),
    fs_base_slot: u32 = std.math.maxInt(u32),
    balloon: ?virtio.VirtioBalloon = null,
    balloon_slot: u32 = std.math.maxInt(u32),
    vmem: ?virtio.VirtioMem = null,
    vmem_slot: u32 = std.math.maxInt(u32),
    console: ?virtio.VirtioConsole = null,
    console_slot: u32 = std.math.maxInt(u32),
    net: ?virtio_net.VirtioNet = null,
    net_slot: u32 = std.math.maxInt(u32),
    pcie: pcie_vfio.PcieBus = pcie_vfio.PcieBus.init(),
    next_slot: u32 = 0,
    spare_disk_slots: u32 = 0,

    fn allocSlot(self: *MmioBus) u32 {
        const s = self.next_slot;
        self.next_slot += 1;
        return s;
    }

    fn totalSlots(self: MmioBus) u32 {
        return self.next_slot + self.spare_disk_slots;
    }

    fn memoryActualSize(self: MmioBus, base_ram: u64) u64 {
        if (self.vmem) |vm| return base_ram + vm.plugged_size;
        return base_ram;
    }

    fn formatCountersJson(self: MmioBus, buf: []u8) []const u8 {
        var fbs = std.io.fixedBufferStream(buf);
        const w = fbs.writer();
        w.writeByte('{') catch return "{}";
        var first = true;
        for (self.disks.items) |d| {
            const st = d.stats();
            if (!first) w.writeByte(',') catch return "{}";
            first = false;
            w.print(
                "\"{s}\":{{\"read_bytes\":{d},\"write_bytes\":{d},\"read_ops\":{d},\"write_ops\":{d}}}",
                .{ d.id, st.read_bytes, st.write_bytes, st.read_ops, st.write_ops },
            ) catch return "{}";
        }
        if (self.vsock) |vs| {
            if (!first) w.writeByte(',') catch return "{}";
            first = false;
            w.print(
                "\"{s}\":{{\"tx_bytes\":{d},\"rx_bytes\":{d},\"tx_frames\":0,\"rx_frames\":0}}",
                .{
                    vs.id,
                    kvm.g_stat_vsock_tx_bytes.load(.monotonic),
                    kvm.g_stat_vsock_rx_bytes.load(.monotonic),
                },
            ) catch return "{}";
        }
        w.writeByte('}') catch return "{}";
        return fbs.getWritten();
    }

    fn handleRead(self: *MmioBus, gpa: u64, len: u64) ?u64 {
        if (self.pcie.handleEcamRead(gpa, len)) |v| return v;
        if (gpa < kvm.VIRTIO_MMIO_BASE_GPA) return null;
        const rel = gpa - kvm.VIRTIO_MMIO_BASE_GPA;
        const slot = rel / kvm.VIRTIO_MMIO_STRIDE;
        const off = rel % kvm.VIRTIO_MMIO_STRIDE;
        for (self.disks.items) |d| {
            if (d.slot == slot) return d.mmioRead(off, len);
        }
        if (self.rng) |r| {
            if (slot == self.rng_slot) return r.mmioRead(off);
        }
        if (self.vsock) |v| {
            if (slot == self.vsock_slot) return v.mmioRead(off, len);
        }
        if (self.fs_devs.items.len > 0 and slot >= self.fs_base_slot and slot - self.fs_base_slot < self.fs_devs.items.len) {
            return self.fs_devs.items[@intCast(slot - self.fs_base_slot)].mmioRead(off, len);
        }
        if (self.balloon) |b| {
            if (slot == self.balloon_slot) return b.mmioRead(off, len);
        }
        if (self.vmem) |vm| {
            if (slot == self.vmem_slot) return vm.mmioRead(off, len);
        }
        if (self.console) |c| {
            if (slot == self.console_slot) return c.mmioRead(off, len);
        }
        if (self.net) |n| {
            if (slot == self.net_slot) return n.mmioRead(off, len);
        }
        return null;
    }

    fn handleWrite(self: *MmioBus, vm_fd: i32, mem: kvm.GuestMem, gpa: u64, val: u32) void {
        if (self.pcie.handleEcamWrite(gpa, 4, val)) return;
        if (gpa < kvm.VIRTIO_MMIO_BASE_GPA) return;
        const rel = gpa - kvm.VIRTIO_MMIO_BASE_GPA;
        const slot = rel / kvm.VIRTIO_MMIO_STRIDE;
        const off = rel % kvm.VIRTIO_MMIO_STRIDE;
        for (self.disks.items) |*d| {
            if (d.slot == slot) {
                d.mmioWrite(vm_fd, mem, off, val);
                return;
            }
        }
        if (self.rng) |*r| {
            if (slot == self.rng_slot) {
                r.mmioWrite(vm_fd, mem, off, val);
                return;
            }
        }
        if (self.vsock) |*v| {
            if (slot == self.vsock_slot) {
                v.mmioWrite(vm_fd, mem, off, val);
                return;
            }
        }
        if (self.fs_devs.items.len > 0 and slot >= self.fs_base_slot and slot - self.fs_base_slot < self.fs_devs.items.len) {
            self.fs_devs.items[@intCast(slot - self.fs_base_slot)].mmioWrite(vm_fd, off, val);
            return;
        }
        if (self.balloon) |*b| {
            if (slot == self.balloon_slot) {
                b.mmioWrite(vm_fd, mem, off, val);
                return;
            }
        }
        if (self.vmem) |*vm| {
            if (slot == self.vmem_slot) {
                vm.mmioWrite(vm_fd, mem, off, val);
                return;
            }
        }
        if (self.console) |*c| {
            if (slot == self.console_slot) {
                c.mmioWrite(vm_fd, mem, off, val);
                return;
            }
        }
        if (self.net) |*n| {
            if (slot == self.net_slot) {
                n.mmioWrite(vm_fd, mem, off, val);
                return;
            }
        }
    }

    fn saveSlot(idx: usize, st: virtio.VirtioMmioState, qs: []const virtio.VirtQueue) void {
        if (idx >= snap.MAX_SNAP_SLOTS) return;
        var s = snap.SlotSnap{
            .device_id = st.device_id,
            .device_features_sel = st.device_features_sel,
            .driver_features_sel = st.driver_features_sel,
            .queue_sel = st.queue_sel,
            .driver_features = st.driver_features,
            .interrupt_status = st.interrupt_status,
            .status = st.status,
            .config_gen = st.config_gen,
        };
        for (qs, 0..) |q, qi| {
            if (qi < 3) {
                s.vqs[qi] = .{
                    .size = q.size,
                    .next_avail = q.next_avail,
                    .next_used = q.next_used,
                    .ready = if (q.ready) 1 else 0,
                    .desc_gpa = q.desc_gpa,
                    .avail_gpa = q.avail_gpa,
                    .used_gpa = q.used_gpa,
                };
            }
        }
        snap.g_snap_slots[idx] = s;
    }

    fn loadSlot(idx: usize, st: *virtio.VirtioMmioState, qs: []virtio.VirtQueue) void {
        if (idx >= snap.MAX_SNAP_SLOTS) return;
        const s = snap.g_snap_slots[idx];
        if (s.device_id == 0) return;
        st.device_features_sel = s.device_features_sel;
        st.driver_features_sel = s.driver_features_sel;
        st.queue_sel = s.queue_sel;
        st.driver_features = s.driver_features;
        st.interrupt_status = s.interrupt_status;
        st.status = s.status;
        st.config_gen = s.config_gen;
        for (qs, 0..) |*q, qi| {
            if (qi < 3) {
                q.size = s.vqs[qi].size;
                q.next_avail = s.vqs[qi].next_avail;
                q.next_used = s.vqs[qi].next_used;
                q.ready = s.vqs[qi].ready != 0;
                q.desc_gpa = s.vqs[qi].desc_gpa;
                q.avail_gpa = s.vqs[qi].avail_gpa;
                q.used_gpa = s.vqs[qi].used_gpa;
            }
        }
    }

    fn saveToSnapshot(self: *MmioBus) void {
        snap.clearSnapSlots();
        for (self.disks.items) |*d| {
            for (0..2) |qi| {
                if (d.workers[qi].active.load(.acquire) != 0) {
                    d.queues[qi].next_avail = d.workers[qi].next_avail.load(.acquire);
                    d.queues[qi].next_used = d.workers[qi].next_used.load(.acquire);
                }
            }
            saveSlot(d.slot, d.mmio, &d.queues);
        }
        if (self.rng) |r| saveSlot(self.rng_slot, r.mmio, &r.queues);
        if (self.vsock) |v| saveSlot(self.vsock_slot, v.mmio, &v.queues);
        if (self.balloon) |b| {
            saveSlot(self.balloon_slot, b.mmio, &b.queues);
            snap.g_snap_balloon = .{ .num_pages = b.num_pages, .actual = b.actual };
        }
        if (self.vmem) |vm| {
            saveSlot(self.vmem_slot, vm.mmio, &vm.queues);
            var vms = snap.VmemSnap{
                .requested_size = vm.requested_size,
                .plugged_size = vm.plugged_size,
            };
            const n = @min(vm.plugged_bits.len, vms.plugged_bits.len);
            if (n > 0) @memcpy(vms.plugged_bits[0..n], vm.plugged_bits[0..n]);
            snap.g_snap_vmem = vms;
        }
        if (self.console) |c| saveSlot(self.console_slot, c.mmio, &c.queues);
        if (self.net) |n| saveSlot(self.net_slot, n.mmio, &n.queues);
    }

    fn restoreFromSnapshot(self: *MmioBus, vm_fd: i32, mem: kvm.GuestMem) void {
        for (self.disks.items) |*d| {
            loadSlot(d.slot, &d.mmio, &d.queues);
            for (0..2) |qi| {
                if (d.queues[qi].ready) d.activateWorker(qi, vm_fd, mem);
            }
        }
        if (self.rng) |*r| loadSlot(self.rng_slot, &r.mmio, &r.queues);
        if (self.vsock) |*v| loadSlot(self.vsock_slot, &v.mmio, &v.queues);
        if (self.balloon) |*b| {
            loadSlot(self.balloon_slot, &b.mmio, &b.queues);
            b.num_pages = snap.g_snap_balloon.num_pages;
            b.actual = snap.g_snap_balloon.actual;
        }
        if (self.vmem) |*vm| {
            loadSlot(self.vmem_slot, &vm.mmio, &vm.queues);
            vm.requested_size = snap.g_snap_vmem.requested_size;
            vm.plugged_size = snap.g_snap_vmem.plugged_size;
            const n = @min(vm.plugged_bits.len, snap.g_snap_vmem.plugged_bits.len);
            if (n > 0) @memcpy(vm.plugged_bits[0..n], snap.g_snap_vmem.plugged_bits[0..n]);
        }
        if (self.console) |*c| loadSlot(self.console_slot, &c.mmio, &c.queues);
        if (self.net) |*n| loadSlot(self.net_slot, &n.mmio, &n.queues);
    }
};

fn parseKvStr(spec: []const u8, key: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, spec, ',');
    while (it.next()) |part| {
        if (std.mem.startsWith(u8, part, key) and part.len > key.len and part[key.len] == '=') {
            return part[key.len + 1 ..];
        }
    }
    return null;
}

fn parseKvBool(spec: []const u8, key: []const u8, default_val: bool) bool {
    const v = parseKvStr(spec, key) orelse return default_val;
    return std.mem.eql(u8, v, "on") or std.mem.eql(u8, v, "true") or std.mem.eql(u8, v, "1");
}

fn parseKvSizeMib(spec: []const u8, key: []const u8) ?u64 {
    const v = parseKvStr(spec, key) orelse return null;
    if (v.len == 0) return null;
    const last = v[v.len - 1];
    if (last == 'M' or last == 'm') return std.fmt.parseInt(u64, v[0 .. v.len - 1], 10) catch null;
    if (last == 'G' or last == 'g') return (std.fmt.parseInt(u64, v[0 .. v.len - 1], 10) catch return null) * 1024;
    return std.fmt.parseInt(u64, v, 10) catch null;
}

fn parentDirOf(path: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |idx| {
        return if (idx == 0) "/" else path[0..idx];
    }
    return ".";
}

fn writeJsonEscaped(w: anytype, s: []const u8) !void {
    try w.writeByte('"');
    for (s) |ch| {
        switch (ch) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            else => try w.writeByte(ch),
        }
    }
    try w.writeByte('"');
}

fn buildConfigJson(alloc: std.mem.Allocator, cfg: *const CliConfig, bus_opt: ?*const MmioBus) ![]u8 {
    var out = std.ArrayList(u8).init(alloc);
    const w = out.writer();
    const mem_bytes = cfg.memory_mib * 1024 * 1024;
    const boot_vcpus = if (bus_opt != null) kvm.g_desired_vcpus.load(.acquire) else cfg.vcpus;
    const plugged_bytes: u64 = if (bus_opt) |b| (if (b.vmem) |vm| vm.plugged_size else 0) else 0;
    try w.print(
        "{{\"cpus\":{{\"boot_vcpus\":{d},\"max_vcpus\":{d},\"nested\":{}}},\"memory\":{{\"size\":{d},\"shared\":{},\"mergeable\":false,\"hugepages\":false",
        .{ boot_vcpus, cfg.max_vcpus, cfg.nested_kvm, mem_bytes, cfg.shared_memory },
    );
    if (cfg.hotplug_mem_mib > 0) {
        try w.print(
            ",\"hotplug_method\":\"VirtioMem\",\"hotplug_size\":{d},\"hotplugged_size\":{d}",
            .{ cfg.hotplug_mem_mib * 1024 * 1024, plugged_bytes },
        );
    }
    try w.writeAll("},\"disks\":[");
    if (bus_opt) |b| {
        for (b.disks.items, 0..) |d, i| {
            if (i > 0) try w.writeByte(',');
            try w.print(
                "{{\"path\":\"{s}\",\"readonly\":{},\"direct\":true,\"vhost_user\":false,\"backing_files\":false,\"sparse\":{},\"id\":\"{s}\",\"serial\":\"{s}\",\"image_type\":\"Raw\",\"lock_granularity\":\"Full\"}}",
                .{ d.path, d.readonly, !d.readonly, d.id, d.serial },
            );
        }
    } else {
        for (cfg.disks.items, 0..) |d, i| {
            if (i > 0) try w.writeByte(',');
            try w.print(
                "{{\"path\":\"{s}\",\"readonly\":{},\"direct\":{},\"vhost_user\":false,\"backing_files\":false,\"sparse\":{},\"id\":\"{s}\",\"serial\":\"{s}\",\"image_type\":\"Raw\",\"lock_granularity\":\"Full\"}}",
                .{ d.path, d.readonly, d.direct, d.sparse, d.id, d.serial },
            );
        }
    }
    try w.writeAll("],\"fs\":[");
    for (cfg.fs_devs.items, 0..) |f, i| {
        if (i > 0) try w.writeByte(',');
        try w.print("{{\"tag\":\"{s}\",\"socket\":\"{s}\"}}", .{ f.tag, f.socket_path });
    }
    try w.writeAll("],\"vsock\":");
    if (cfg.vsock) |v| {
        try w.print("{{\"cid\":{d},\"socket\":\"{s}\",\"id\":\"{s}\"}}", .{ v.cid, v.socket_path, v.id });
    } else {
        try w.writeAll("null");
    }
    if (cfg.balloon_enable) {
        try w.print(
            ",\"balloon\":{{\"size\":0,\"deflate_on_oom\":{},\"free_page_reporting\":{}}}",
            .{ cfg.balloon_deflate_on_oom, cfg.balloon_free_page_reporting },
        );
    }
    try w.writeAll(",\"payload\":{");
    var has_pay = false;
    if (cfg.kernel) |k| {
        try w.print("\"kernel\":\"{s}\"", .{k});
        has_pay = true;
    }
    if (cfg.initramfs) |ir| {
        if (has_pay) try w.writeByte(',');
        try w.print("\"initramfs\":\"{s}\"", .{ir});
        has_pay = true;
    }
    if (cfg.cmdline.len > 0) {
        if (has_pay) try w.writeByte(',');
        try w.writeAll("\"cmdline\":");
        try writeJsonEscaped(w, cfg.cmdline);
    }
    try w.print(
        "}},\"rng\":{{\"src\":\"{s}\"}},\"serial\":{{\"mode\":\"{s}\"}},\"console\":{{\"mode\":\"Off\"}},\"landlock_enable\":{},\"landlock_rules\":[",
        .{ cfg.rng_src orelse "/dev/urandom", if (cfg.serial_file != null) "File" else if (cfg.serial_enabled) "Tty" else "Null", cfg.landlock_enable },
    );
    for (cfg.landlock_rules.items, 0..) |r, i| {
        if (i > 0) try w.writeByte(',');
        try w.print("{{\"path\":\"{s}\",\"access\":\"{s}\"}}", .{ r.path, if (r.allow_write) "rw" else "ro" });
    }
    try w.writeAll("]}");
    return out.toOwnedSlice();
}

const SnapCfgCpus = struct { boot_vcpus: ?u32 = null, max_vcpus: ?u32 = null, nested: ?bool = null };
const SnapCfgMem = struct {
    size: ?u64 = null,
    shared: ?bool = null,
    hotplug_method: ?[]const u8 = null,
    hotplug_size: ?u64 = null,
};
const SnapCfgDisk = struct { path: []const u8, id: ?[]const u8 = null, serial: ?[]const u8 = null, readonly: ?bool = null, direct: ?bool = null, sparse: ?bool = null };
const SnapCfgVsock = struct { cid: u64, socket: []const u8, id: ?[]const u8 = null };
const SnapCfgFs = struct { tag: []const u8, socket: []const u8 };
const SnapCfgRng = struct { src: ?[]const u8 = null };
const SnapCfgSerial = struct { mode: ?[]const u8 = null };
const SnapCfgBalloon = struct { size: ?u64 = null, deflate_on_oom: ?bool = null, free_page_reporting: ?bool = null };
const SnapCfgPayload = struct { kernel: ?[]const u8 = null, initramfs: ?[]const u8 = null, cmdline: ?[]const u8 = null };
const SnapCfgLlRule = struct { path: []const u8, access: ?[]const u8 = null };
const SnapCfgDoc = struct {
    cpus: ?SnapCfgCpus = null,
    memory: ?SnapCfgMem = null,
    disks: ?[]const SnapCfgDisk = null,
    vsock: ?SnapCfgVsock = null,
    fs: ?[]const SnapCfgFs = null,
    rng: ?SnapCfgRng = null,
    serial: ?SnapCfgSerial = null,
    balloon: ?SnapCfgBalloon = null,
    payload: ?SnapCfgPayload = null,
    landlock_enable: ?bool = null,
    landlock_rules: ?[]const SnapCfgLlRule = null,
};

fn applyConfigJsonBytes(alloc: std.mem.Allocator, raw: []const u8, cfg: *CliConfig) void {
    const parsed = std.json.parseFromSlice(SnapCfgDoc, alloc, raw, .{ .ignore_unknown_fields = true }) catch return;
    const doc = parsed.value;
    if (doc.cpus) |c| {
        if (c.boot_vcpus) |b| cfg.vcpus = std.math.clamp(b, 1, kvm.MAX_VCPUS);
        if (c.max_vcpus) |m| cfg.max_vcpus = std.math.clamp(@max(m, cfg.vcpus), 1, kvm.MAX_VCPUS);
        if (c.nested) |n| cfg.nested_kvm = n;
    }
    if (doc.memory) |m| {
        if (m.size) |sz| if (sz >= 1024 * 1024) {
            cfg.memory_mib = sz / (1024 * 1024);
        };
        if (m.shared) |sh| cfg.shared_memory = sh;
        if (m.hotplug_size) |hs| if (hs >= 1024 * 1024) {
            cfg.hotplug_mem_mib = hs / (1024 * 1024);
        };
    }
    if (doc.balloon) |b| {
        cfg.balloon_enable = true;
        if (b.deflate_on_oom) |d| cfg.balloon_deflate_on_oom = d;
        if (b.free_page_reporting) |f| cfg.balloon_free_page_reporting = f;
    }
    if (doc.payload) |p| {
        if (p.kernel) |k| cfg.kernel = k;
        if (p.initramfs) |ir| cfg.initramfs = ir;
        if (p.cmdline) |cl| cfg.cmdline = cl;
    }
    if (cfg.disks.items.len == 0) {
        if (doc.disks) |ds| {
            for (ds) |d| {
                const did = d.id orelse "disk";
                const ro = d.readonly orelse false;
                cfg.disks.append(.{
                    .path = d.path,
                    .id = did,
                    .serial = d.serial orelse did,
                    .readonly = ro,
                    .direct = d.direct orelse false,
                    .sparse = d.sparse orelse !ro,
                }) catch {};
            }
        }
    }
    if (cfg.vsock == null) {
        if (doc.vsock) |v| {
            cfg.vsock = .{ .cid = v.cid, .socket_path = v.socket, .id = v.id orelse "cw-vsock" };
        }
    }
    if (cfg.fs_devs.items.len == 0) {
        if (doc.fs) |fs_list| {
            for (fs_list) |fsi| {
                cfg.fs_devs.append(.{ .tag = fsi.tag, .socket_path = fsi.socket }) catch {};
            }
        }
    }
    if (cfg.rng_src == null) {
        if (doc.rng) |r| cfg.rng_src = r.src;
    }
    if (doc.serial) |s| {
        if (s.mode) |m| {
            if (std.mem.eql(u8, m, "Null") or std.mem.eql(u8, m, "Off")) cfg.serial_enabled = false;
        }
    }
    if (doc.landlock_enable) |le| cfg.landlock_enable = le;
    if (cfg.landlock_rules.items.len == 0) {
        if (doc.landlock_rules) |rules| {
            for (rules) |r| {
                const acc = r.access orelse "ro";
                cfg.landlock_rules.append(.{ .path = r.path, .allow_write = std.mem.eql(u8, acc, "rw") }) catch {};
            }
        }
    }
}

fn loadRestoreConfigJson(alloc: std.mem.Allocator, rdir: []const u8, cfg: *CliConfig) void {
    var pbuf: [256]u8 = undefined;
    const cpath = std.fmt.bufPrint(&pbuf, "{s}/config.json", .{rdir}) catch return;
    const f = std.fs.cwd().openFile(cpath, .{}) catch return;
    defer f.close();
    const raw = f.readToEndAlloc(alloc, 1024 * 1024) catch return;
    applyConfigJsonBytes(alloc, raw, cfg);
}

const VcpuCtx = struct {
    kvm_fd: i32,
    vm_fd: i32,
    vcpu_id: u32,
    num_vcpus: u32,
    nested_kvm: bool = false,
    boot_target: pvh.BootTarget,
    is_restore: bool,
    prewarm_restore: bool,
    mmap_size: usize,
    guest_mem: kvm.GuestMem,
    serial_mu: *std.Thread.Mutex,
    ser: *serial.Serial16550,
    fw_cfg_dev: *fw_cfg.FwCfg,
    mmio_mu: *std.Thread.Mutex,
    mmio: *MmioBus,
    sev_snp: bool = false,
    snp_igvm: ?*const sev_snp.IgvmParsed = null,
    snp_vcpus_ready: ?*std.atomic.Value(u32) = null,
    snp_launch_done: ?*std.atomic.Value(u32) = null,
};

fn vcpuLoop(ctx: VcpuCtx) void {
    const vcpu_fd_u = kvm.ioctl(ctx.vm_fd, kvm.KVM_CREATE_VCPU, ctx.vcpu_id) catch {
        kvm.requestShutdown();
        return;
    };
    const vcpu_fd: i32 = @intCast(vcpu_fd_u);
    defer posix.close(vcpu_fd);
    kvm.vcpuRegisterSelf(ctx.vcpu_id, vcpu_fd);

    kvm.setupCpuid(ctx.kvm_fd, vcpu_fd, ctx.vcpu_id, ctx.num_vcpus, ctx.nested_kvm) catch {
        kvm.requestShutdown();
        return;
    };

    if (ctx.prewarm_restore) {
        // Park at pause barrier until prewarmRestoreNow populates RAM + vCPU state
    } else if (ctx.is_restore) {
        snap.applyVcpuState(vcpu_fd, ctx.vcpu_id);
    } else if (ctx.sev_snp) {
        // Apply IGVM VP_CONTEXT on BSP before SNP_LAUNCH_FINISH measures all vCPU VMSAs
        if (ctx.vcpu_id == 0) {
            if (ctx.snp_igvm) |igvm| sev_snp.applyVpContextToVcpu(vcpu_fd, igvm);
        }
        if (ctx.snp_vcpus_ready) |rdy| _ = rdy.fetchAdd(1, .acq_rel);
        if (ctx.snp_launch_done) |done| {
            while (done.load(.acquire) == 0 and kvm.g_shutdown.load(.acquire) == 0) {
                std.time.sleep(100 * std.time.ns_per_us);
            }
        }
    } else if (ctx.vcpu_id == 0) {
        pvh.configurePvhBsp(vcpu_fd, ctx.boot_target) catch {
            kvm.requestShutdown();
            return;
        };
    }

    const m = linux.mmap(null, ctx.mmap_size, linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .SHARED }, vcpu_fd, 0);
    if (linux.E.init(m) != .SUCCESS) {
        kvm.requestShutdown();
        return;
    }
    const kvm_run: [*]u8 = @ptrFromInt(m);
    defer _ = linux.munmap(kvm_run, ctx.mmap_size);

    if (!kvm.vcpuWaitOnline(ctx.vcpu_id)) return;
    _ = sec.applySeccompVcpuThread();

    while (kvm.g_shutdown.load(.acquire) == 0) {
        if (kvm.g_paused.load(.acquire) != 0) {
            kvm.vcpuEnterPauseBarrier();
            continue;
        }
        const r = linux.ioctl(vcpu_fd, kvm.KVM_RUN, 0);
        const err = linux.E.init(r);
        if (err != .SUCCESS) {
            if (err == .INTR or err == .AGAIN) continue;
            kvm.requestShutdown();
            break;
        }
        const reason = std.mem.readInt(u32, kvm_run[8..12], .little);
        _ = kvm.g_stat_vm_exits.fetchAdd(1, .monotonic);
        if (reason == kvm.KVM_EXIT_IO) {
            const dir = kvm_run[32];
            const size = kvm_run[33];
            const port = std.mem.readInt(u16, kvm_run[34..36], .little);
            const count = std.mem.readInt(u32, kvm_run[36..40], .little);
            const data_off = std.mem.readInt(u64, kvm_run[40..48], .little);
            if (port >= serial.COM1_BASE and port < serial.COM1_BASE + 8) {
                ctx.serial_mu.lock();
                defer ctx.serial_mu.unlock();
                for (0..count) |ci| {
                    const doff: usize = @intCast(data_off + ci * size);
                    if (dir == kvm.KVM_EXIT_IO_OUT) {
                        ctx.ser.pioOut(ctx.vm_fd, port, kvm_run[doff]);
                    } else {
                        kvm_run[doff] = ctx.ser.pioIn(port);
                    }
                }
            } else if (port >= fw_cfg.FW_CFG_PORT_SEL and port <= fw_cfg.FW_CFG_PORT_DMA_LO + 3) {
                ctx.mmio_mu.lock();
                defer ctx.mmio_mu.unlock();
                const doff: usize = @intCast(data_off);
                if (dir == kvm.KVM_EXIT_IO_OUT) {
                    var v: u32 = 0;
                    for (0..@min(size, 4)) |j| v |= @as(u32, kvm_run[doff + j]) << @intCast(j * 8);
                    ctx.fw_cfg_dev.pioOut(ctx.guest_mem, port, size, v);
                } else {
                    const v = ctx.fw_cfg_dev.pioIn(port, size);
                    for (0..@min(size, 4)) |j| kvm_run[doff + j] = @truncate(v >> @intCast(j * 8));
                }
            } else if ((port == 0x64 and dir == kvm.KVM_EXIT_IO_OUT and kvm_run[@intCast(data_off)] == 0xfe) or
                (port == 0x3c0 and dir == kvm.KVM_EXIT_IO_OUT and (kvm_run[@intCast(data_off)] & 0x20) != 0) or
                (port == 0xcf9 and dir == kvm.KVM_EXIT_IO_OUT and (kvm_run[@intCast(data_off)] & 0x06) != 0))
            {
                kvm.requestShutdown();
                break;
            } else if ((port == 0x3c0 or port == 0x3c1) and dir == kvm.KVM_EXIT_IO_IN) {
                const doff: usize = @intCast(data_off);
                @memset(kvm_run[doff .. doff + count * size], 0);
            } else if (dir == kvm.KVM_EXIT_IO_IN) {
                const doff: usize = @intCast(data_off);
                @memset(kvm_run[doff .. doff + count * size], 0xff);
            }
        } else if (reason == kvm.KVM_EXIT_MMIO) {
            const phys_addr = std.mem.readInt(u64, kvm_run[32..40], .little);
            const mlen = std.mem.readInt(u32, kvm_run[48..52], .little);
            const is_write = kvm_run[52] != 0;
            ctx.mmio_mu.lock();
            defer ctx.mmio_mu.unlock();
            if (is_write) {
                const val = std.mem.readInt(u32, kvm_run[40..44], .little);
                ctx.mmio.handleWrite(ctx.vm_fd, ctx.guest_mem, phys_addr, val);
            } else {
                const v = ctx.mmio.handleRead(phys_addr, mlen) orelse 0xffff_ffff_ffff_ffff;
                for (0..@min(mlen, 8)) |j| {
                    kvm_run[40 + j] = @truncate(v >> @intCast(j * 8));
                }
            }
        } else if (reason == sev_snp.KVM_EXIT_MEMORY_FAULT) {
            const flags = std.mem.readInt(u64, kvm_run[32..40], .little);
            const gpa = std.mem.readInt(u64, kvm_run[40..48], .little);
            const fsize = std.mem.readInt(u64, kvm_run[48..56], .little);
            sev_snp.setMemoryPrivate(ctx.vm_fd, gpa, fsize, (flags & sev_snp.KVM_MEMORY_ATTRIBUTE_PRIVATE) != 0) catch {
                kvm.requestShutdown();
                break;
            };
        } else if (reason == kvm.KVM_EXIT_HLT or reason == kvm.KVM_EXIT_SHUTDOWN) {
            kvm.requestShutdown();
            break;
        } else {
            kvm.requestShutdown();
            break;
        }
    }
}

const PollerCtx = struct {
    vm_fd: i32,
    guest_mem: kvm.GuestMem,
    mmio_mu: *std.Thread.Mutex,
    mmio: *MmioBus,
};

fn vsockPollerLoop(ctx: PollerCtx) void {
    _ = sec.applySeccompPollerThread();
    var pfds: [256]posix.pollfd = undefined;
    while (kvm.g_shutdown.load(.acquire) == 0) {
        if (kvm.g_paused.load(.acquire) != 0) {
            std.time.sleep(5 * std.time.ns_per_ms);
            continue;
        }
        var nfds: usize = 0;
        ctx.mmio_mu.lock();
        if (ctx.mmio.vsock) |*vs| {
            if (vs.listen_fd >= 0 and nfds < 256) {
                pfds[nfds] = .{ .fd = vs.listen_fd, .events = posix.POLL.IN, .revents = 0 };
                nfds += 1;
            }
            if (vs.rx_kick_fd >= 0 and nfds < 256) {
                pfds[nfds] = .{ .fd = vs.rx_kick_fd, .events = posix.POLL.IN, .revents = 0 };
                nfds += 1;
            }
            if (vs.tx_kick_fd >= 0 and nfds < 256) {
                pfds[nfds] = .{ .fd = vs.tx_kick_fd, .events = posix.POLL.IN, .revents = 0 };
                nfds += 1;
            }
            const rx_ready = vs.queues[0].peekAvail(ctx.guest_mem) != null;
            for (vs.conns.items) |c| {
                if (c.fd >= 0 and !c.pending_host_ok and rx_ready and c.peerCredit() > 0 and nfds < 256) {
                    pfds[nfds] = .{ .fd = c.fd, .events = posix.POLL.IN, .revents = 0 };
                    nfds += 1;
                }
            }
        }
        if (ctx.mmio.net) |n| {
            if (n.vhost_fd < 0 and n.tap_fd >= 0 and nfds < 256) {
                pfds[nfds] = .{ .fd = n.tap_fd, .events = posix.POLL.IN, .revents = 0 };
                nfds += 1;
            }
        }
        ctx.mmio_mu.unlock();

        if (nfds > 0) {
            _ = posix.poll(pfds[0..nfds], 5) catch 0;
        } else {
            std.time.sleep(5 * std.time.ns_per_ms);
        }

        if (kvm.g_shutdown.load(.acquire) != 0) break;
        if (kvm.g_paused.load(.acquire) == 0) {
            ctx.mmio_mu.lock();
            if (ctx.mmio.vsock) |*vs| vs.pollHost(ctx.vm_fd, ctx.guest_mem);
            if (ctx.mmio.net) |*n| _ = n.pollRx(ctx.vm_fd, ctx.guest_mem);
            ctx.mmio_mu.unlock();
        }
    }
}

pub fn main() !void {
    // Zero-syscall startup allocator (64 KiB stack buffer + page_allocator fallback)
    var startup_buf: [65536]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&startup_buf);
    const alloc = fba.allocator();

    const argv = std.os.argv;
    var args_buf: [128][]const u8 = undefined;
    const argc = @min(argv.len, args_buf.len);
    for (0..argc) |ai| args_buf[ai] = std.mem.span(argv[ai]);
    const args = args_buf[0..argc];

    var cfg = CliConfig{
        .disks = std.ArrayList(virtio_blk.DiskSpec).init(alloc),
        .rate_limit_groups = std.ArrayList(*virtio_blk.SharedRateLimitGroup).init(alloc),
        .fs_devs = std.ArrayList(virtio_fs.FsSpec).init(alloc),
        .landlock_rules = std.ArrayList(sec.LandlockRule).init(alloc),
    };
    defer cfg.disks.deinit();
    defer cfg.rate_limit_groups.deinit();
    defer cfg.fs_devs.deinit();
    defer cfg.landlock_rules.deinit();

    var i: usize = 1;
    while (i < args.len) {
        const flag = args[i];
        if (std.mem.eql(u8, flag, "--version") or std.mem.eql(u8, flag, "-V")) {
            _ = posix.write(1, "wirevm 0.4.0\n") catch {};
            return;
        } else if (std.mem.eql(u8, flag, "--help") or std.mem.eql(u8, flag, "-h")) {
            _ = posix.write(1,
                \\wirevm 0.4.0 - Pure-Zig KVM microVM VMM
                \\Usage: wirevm [OPTIONS]
                \\  --kernel <path>           PVH/bzImage Linux kernel
                \\  --initramfs <path>        Initramfs archive
                \\  --cmdline <str>           Kernel command line
                \\  --cpus boot=B,max=M[,nested=on]
                \\  --memory size=NM[,shared=on|off,hotplug_method=virtio-mem,hotplug_size=NM]
                \\  --disk path=...,id=...,serial=...,readonly=...,direct=...,sparse=...,rate_limit_group=...
                \\  --rate-limit-group id=...,bw_size=...,bw_refill_time=...,ops_size=...,ops_refill_time=...
                \\  --balloon size=0,deflate_on_oom=on,free_page_reporting=on
                \\  --vsock cid=N,socket=PATH,id=ID
                \\  --rng src=/dev/urandom
                \\  --serial null|tty|file=PATH
                \\  --console off|tty|file=PATH
                \\  --api-socket [path=]PATH
                \\  --restore source_url=file://DIR,prefault=on|off,memory_restore_mode=copyonwrite|ExternalUffd,uffd_socket=PATH,resume=true|false,ready_fd=FD
                \\  --platform sev_snp=on --igvm PATH --host-data HEX --fw-cfg-config ...
                \\  --seccomp true --landlock --landlock-rules path=PATH,access=rw|ro
                \\
            ) catch {};
            return;
        } else if (std.mem.eql(u8, flag, "--event-monitor") and i + 1 < args.len) {
            i += 2;
        } else if (std.mem.eql(u8, flag, "--kernel") and i + 1 < args.len) {
            cfg.kernel = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, flag, "--initramfs") and i + 1 < args.len) {
            cfg.initramfs = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, flag, "--cmdline") and i + 1 < args.len) {
            cfg.cmdline = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, flag, "--cpus") and i + 1 < args.len) {
            const spec = args[i + 1];
            const b = parseKvSizeMib(spec, "boot") orelse (std.fmt.parseInt(u64, spec, 10) catch 1);
            cfg.vcpus = @intCast(std.math.clamp(b, 1, kvm.MAX_VCPUS));
            const m = parseKvSizeMib(spec, "max") orelse cfg.vcpus;
            cfg.max_vcpus = @intCast(std.math.clamp(@max(m, cfg.vcpus), 1, kvm.MAX_VCPUS));
            cfg.nested_kvm = parseKvBool(spec, "nested", false);
            i += 2;
        } else if (std.mem.eql(u8, flag, "--memory") and i + 1 < args.len) {
            const spec = args[i + 1];
            cfg.memory_mib = parseKvSizeMib(spec, "size") orelse (std.fmt.parseInt(u64, spec, 10) catch 256);
            cfg.shared_memory = parseKvBool(spec, "shared", false);
            cfg.memory_file = parseKvStr(spec, "file");
            if (parseKvStr(spec, "hotplug_method")) |hm| {
                if (std.mem.eql(u8, hm, "virtio-mem")) {
                    cfg.hotplug_mem_mib = parseKvSizeMib(spec, "hotplug_size") orelse 0;
                }
            }
            i += 2;
        } else if (std.mem.eql(u8, flag, "--prewarm-restore")) {
            cfg.prewarm_restore = true;
            i += 1;
        } else if (std.mem.eql(u8, flag, "--disk") and i + 1 < args.len) {
            const spec = args[i + 1];
            if (parseKvStr(spec, "path")) |p| {
                const id = parseKvStr(spec, "id") orelse "disk0";
                const ser = parseKvStr(spec, "serial") orelse id;
                const ro = parseKvBool(spec, "readonly", false);
                try cfg.disks.append(.{
                    .path = p,
                    .id = id,
                    .serial = ser,
                    .readonly = ro,
                    .direct = parseKvBool(spec, "direct", false),
                    .sparse = parseKvBool(spec, "sparse", !ro),
                    .rate_limit_group = parseKvStr(spec, "rate_limit_group"),
                    .rate_limit = .{
                        .bw_size = parseKvSizeMib(spec, "bw_size") orelse 0,
                        .bw_burst = parseKvSizeMib(spec, "bw_one_time_burst") orelse 0,
                        .bw_refill_ms = parseKvSizeMib(spec, "bw_refill_time") orelse 1000,
                        .ops_size = parseKvSizeMib(spec, "ops_size") orelse 0,
                        .ops_burst = parseKvSizeMib(spec, "ops_one_time_burst") orelse 0,
                        .ops_refill_ms = parseKvSizeMib(spec, "ops_refill_time") orelse 1000,
                    },
                });
            }
            i += 2;
        } else if (std.mem.eql(u8, flag, "--rng") and i + 1 < args.len) {
            cfg.rng_src = parseKvStr(args[i + 1], "src") orelse "/dev/urandom";
            i += 2;
        } else if (std.mem.eql(u8, flag, "--vsock") and i + 1 < args.len) {
            const spec = args[i + 1];
            if (parseKvStr(spec, "socket")) |sp| {
                cfg.vsock = .{
                    .cid = parseKvSizeMib(spec, "cid") orelse 3,
                    .socket_path = sp,
                    .id = parseKvStr(spec, "id") orelse "cw-vsock",
                };
            }
            i += 2;
        } else if (std.mem.eql(u8, flag, "--api-socket") and i + 1 < args.len) {
            const spec = args[i + 1];
            cfg.api_socket = parseKvStr(spec, "path") orelse spec;
            i += 2;
        } else if (std.mem.eql(u8, flag, "--restore") and i + 1 < args.len) {
            const spec = args[i + 1];
            const url = parseKvStr(spec, "source_url") orelse spec;
            cfg.restore_dir = if (std.mem.startsWith(u8, url, "file://")) url[7..] else url;
            cfg.restore_resume = parseKvBool(spec, "resume", true);
            cfg.restore_prefault = parseKvBool(spec, "prefault", false);
            if (parseKvStr(spec, "ready_fd")) |rfd_s| {
                cfg.ready_fd = std.fmt.parseInt(i32, rfd_s, 10) catch -1;
            }
            if (parseKvStr(spec, "memory_restore_mode")) |mrm| {
                if (std.mem.eql(u8, mrm, "external_uffd") or std.mem.eql(u8, mrm, "ExternalUffd")) {
                    cfg.external_uffd_socket = parseKvStr(spec, "uffd_socket");
                }
            }
            i += 2;
        } else if (std.mem.eql(u8, flag, "--serial") and i + 1 < args.len) {
            const sv = args[i + 1];
            if (std.mem.eql(u8, sv, "null") or std.mem.eql(u8, sv, "off")) {
                cfg.serial_enabled = false;
            } else if (std.mem.startsWith(u8, sv, "file=")) {
                cfg.serial_enabled = true;
                cfg.serial_file = sv[5..];
            } else {
                cfg.serial_enabled = true;
            }
            i += 2;
        } else if (std.mem.eql(u8, flag, "--console") and i + 1 < args.len) {
            const cv = args[i + 1];
            if (std.mem.eql(u8, cv, "tty")) {
                cfg.console_tty = true;
            } else if (std.mem.startsWith(u8, cv, "file=")) {
                cfg.console_file = cv[5..];
            }
            i += 2;
        } else if (std.mem.eql(u8, flag, "--fs") and i + 1 < args.len) {
            const spec = args[i + 1];
            if (parseKvStr(spec, "tag")) |tag| {
                if (parseKvStr(spec, "socket")) |sp| {
                    try cfg.fs_devs.append(.{ .tag = tag, .socket_path = sp });
                    cfg.shared_memory = true;
                }
            }
            i += 2;
        } else if (std.mem.eql(u8, flag, "--net") and i + 1 < args.len) {
            if (parseKvStr(args[i + 1], "tap")) |t| {
                cfg.net_spec = .{ .tap = t };
            }
            i += 2;
        } else if (std.mem.eql(u8, flag, "--rate-limit-group") and i + 1 < args.len) {
            const spec = args[i + 1];
            const grp = try std.heap.page_allocator.create(virtio_blk.SharedRateLimitGroup);
            grp.* = .{
                .id = parseKvStr(spec, "id") orelse "disk0",
                .bw = virtio_blk.TokenBucket.init(
                    parseKvSizeMib(spec, "bw_size") orelse 0,
                    parseKvSizeMib(spec, "bw_one_time_burst") orelse 0,
                    parseKvSizeMib(spec, "bw_refill_time") orelse 1000,
                ),
                .ops = virtio_blk.TokenBucket.init(
                    parseKvSizeMib(spec, "ops_size") orelse 0,
                    parseKvSizeMib(spec, "ops_one_time_burst") orelse 0,
                    parseKvSizeMib(spec, "ops_refill_time") orelse 1000,
                ),
            };
            try cfg.rate_limit_groups.append(grp);
            i += 2;
        } else if (std.mem.eql(u8, flag, "--hotplug-slots") and i + 1 < args.len) {
            cfg.hotplug_slots = std.fmt.parseInt(u32, args[i + 1], 10) catch 4;
            i += 2;
        } else if (std.mem.eql(u8, flag, "--zygote") and i + 1 < args.len) {
            cfg.zygote_socket = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, flag, "--receive-migration") and i + 1 < args.len) {
            cfg.receive_migration = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, flag, "--device") and i + 1 < args.len) {
            cfg.vfio_device = parseKvStr(args[i + 1], "path") orelse args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, flag, "--jailer") and i + 1 < args.len) {
            const jspec = args[i + 1];
            cfg.jailer = .{
                .uid = @intCast(parseKvSizeMib(jspec, "uid") orelse 0),
                .gid = @intCast(parseKvSizeMib(jspec, "gid") orelse 0),
                .chroot_dir = parseKvStr(jspec, "chroot"),
                .new_netns = parseKvBool(jspec, "netns", false),
            };
            i += 2;
        } else if (std.mem.eql(u8, flag, "--restore-uffd") and i + 1 < args.len) {
            const spec = args[i + 1];
            const url = parseKvStr(spec, "source_url") orelse spec;
            cfg.restore_dir = if (std.mem.startsWith(u8, url, "file://")) url[7..] else url;
            cfg.restore_uffd = true;
            i += 2;
        } else if (std.mem.eql(u8, flag, "--balloon")) {
            cfg.balloon_enable = true;
            if (i + 1 < args.len and !std.mem.startsWith(u8, args[i + 1], "--")) {
                const bspec = args[i + 1];
                cfg.balloon_deflate_on_oom = parseKvBool(bspec, "deflate_on_oom", true);
                cfg.balloon_free_page_reporting = parseKvBool(bspec, "free_page_reporting", true);
                i += 2;
            } else {
                i += 1;
            }
        } else if (std.mem.eql(u8, flag, "--platform") and i + 1 < args.len) {
            const pspec = args[i + 1];
            cfg.sev_snp = parseKvBool(pspec, "sev_snp", false) or
                (if (parseKvStr(pspec, "vm_type")) |vt| std.mem.eql(u8, vt, "sev_snp") else false);
            i += 2;
        } else if (std.mem.eql(u8, flag, "--igvm") and i + 1 < args.len) {
            cfg.igvm_path = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, flag, "--host-data") and i + 1 < args.len) {
            cfg.host_data_hex = args[i + 1];
            i += 2;
        } else if (std.mem.eql(u8, flag, "--fw-cfg-config") and i + 1 < args.len) {
            cfg.fw_cfg_enable = true;
            i += 2;
        } else if (std.mem.eql(u8, flag, "--seccomp") and i + 1 < args.len) {
            cfg.seccomp_enable = std.mem.eql(u8, args[i + 1], "true");
            i += 2;
        } else if (std.mem.eql(u8, flag, "--landlock")) {
            cfg.landlock_enable = true;
            i += 1;
        } else if (std.mem.eql(u8, flag, "--landlock-rules") and i + 1 < args.len) {
            const spec = args[i + 1];
            if (parseKvStr(spec, "path")) |p| {
                const acc = parseKvStr(spec, "access") orelse "ro";
                try cfg.landlock_rules.append(.{ .path = p, .allow_write = std.mem.eql(u8, acc, "rw") });
            }
            i += 2;
        } else {
            i += 1;
        }
    }

    // Bind shared --rate-limit-group buckets to disks after full CLI parse
    for (cfg.disks.items) |*d| {
        if (d.rate_limit_group) |gid| {
            for (cfg.rate_limit_groups.items) |grp| {
                if (std.mem.eql(u8, grp.id, gid)) {
                    d.shared_bw = &grp.bw;
                    d.shared_ops = &grp.ops;
                    break;
                }
            }
        }
    }

    if (cfg.sev_snp) {
        // Fail-closed 1.0x confidential memory invariant: no balloon, no hotplug, no shared RAM, no snapshot restore
        if (cfg.balloon_enable or cfg.hotplug_mem_mib > 0 or cfg.shared_memory or cfg.restore_dir != null) {
            std.debug.print("wirevm: sev_snp requires 1.0x private memory (no balloon, hotplug, shared memory, or restore)\n", .{});
            std.process.exit(2);
        }
        cfg.hotplug_slots = 0;
    }

    if (cfg.kernel == null and cfg.restore_dir == null and !cfg.prewarm_restore and cfg.zygote_socket == null and cfg.receive_migration == null) {
        if (cfg.api_socket) |ap| {
            try runBareVmmMode(ap, cfg.seccomp_enable, cfg.landlock_enable);
            return;
        }
        std.debug.print("usage: wirevm --kernel <vmlinux> [--initramfs <cpio.gz>] [--cpus boot=N,max=M] [--memory size=NM] [--disk ...] [--vsock ...] [--fs ...] [--net ...] [--rng ...] [--api-socket ...] [--restore ...ready_fd=FD] [--prewarm-restore] [--zygote <sock>]\n", .{});
        std.process.exit(2);
    }

    const kvm_fd = try posix.open("/dev/kvm", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
    defer posix.close(kvm_fd);

    var zygote_line_buf: [512]u8 = undefined;
    if (cfg.zygote_socket) |zsock| {
        const zn = try snap.zygoteWaitAndFork(zsock, &zygote_line_buf);
        const trimmed = std.mem.trim(u8, zygote_line_buf[0..zn], " \t\r\n");
        var it = std.mem.tokenizeScalar(u8, trimmed, ' ');
        if (it.next()) |rdir| cfg.restore_dir = rdir;
        if (it.next()) |asock| cfg.api_socket = asock;
    }

    if (cfg.restore_dir) |rdir| {
        loadRestoreConfigJson(std.heap.page_allocator, rdir, &cfg);
    }

    const vm_type: u64 = if (cfg.sev_snp) sev_snp.KVM_X86_SNP_VM else 0;
    const vm_fd: i32 = @intCast(try kvm.ioctl(kvm_fd, kvm.KVM_CREATE_VM, vm_type));
    defer posix.close(vm_fd);

    const mem_size: u64 = cfg.memory_mib * 1024 * 1024;
    var memfd: i32 = -1;
    defer if (memfd >= 0) posix.close(memfd);

    const ram_ptr: [*]u8 = blk: {
        if (cfg.external_uffd_socket != null) {
            const m = linux.mmap(null, @intCast(mem_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
            if (linux.E.init(m) != .SUCCESS) return error.OutOfMemory;
            break :blk @ptrFromInt(m);
        }
        if (cfg.restore_dir) |rdir| {
            var mp_buf: [256]u8 = undefined;
            const mp = try std.fmt.bufPrint(&mp_buf, "{s}/memory-ranges", .{rdir});
            if (!cfg.shared_memory or cfg.fs_devs.items.len == 0) {
                break :blk if (cfg.restore_uffd)
                    try snap.mmapMemoryUffdOrCow(mp, mem_size)
                else
                    try snap.mmapMemoryCowOpts(mp, mem_size, cfg.restore_prefault);
            }
            const mfd_r = linux.memfd_create("wirevm-guest-ram", linux.MFD.CLOEXEC);
            if (linux.E.init(mfd_r) == .SUCCESS) {
                memfd = @intCast(mfd_r);
                try posix.ftruncate(memfd, mem_size);
                const m = linux.mmap(null, @intCast(mem_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .SHARED }, memfd, 0);
                if (linux.E.init(m) == .SUCCESS) {
                    const p: [*]u8 = @ptrFromInt(m);
                    const sfd = try posix.open(mp, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
                    defer posix.close(sfd);
                    var off_c: u64 = 0;
                    while (off_c < mem_size) {
                        const n = try posix.pread(sfd, p[off_c..@intCast(mem_size)], off_c);
                        if (n == 0) break;
                        off_c += n;
                    }
                    break :blk p;
                }
            }
        }
        if (cfg.memory_file) |mf| {
            memfd = try posix.open(mf, .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
            try posix.ftruncate(memfd, mem_size);
            const m = linux.mmap(null, @intCast(mem_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .SHARED }, memfd, 0);
            if (linux.E.init(m) == .SUCCESS) break :blk @ptrFromInt(m);
        }
        if (cfg.shared_memory) {
            const mfd_r = linux.memfd_create("wirevm-guest-ram", linux.MFD.CLOEXEC);
            if (linux.E.init(mfd_r) == .SUCCESS) {
                memfd = @intCast(mfd_r);
                try posix.ftruncate(memfd, mem_size);
                const m = linux.mmap(null, @intCast(mem_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .SHARED }, memfd, 0);
                if (linux.E.init(m) == .SUCCESS) break :blk @ptrFromInt(m);
            }
        }
        const m = linux.mmap(null, @intCast(mem_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        if (linux.E.init(m) != .SUCCESS) return error.OutOfMemory;
        const p: [*]u8 = @ptrFromInt(m);
        _ = linux.madvise(p, @intCast(mem_size), linux.MADV.HUGEPAGE);
        _ = linux.madvise(p, @intCast(mem_size), linux.MADV.DONTDUMP);
        break :blk p;
    };
    defer _ = linux.munmap(ram_ptr, @intCast(mem_size));

    var snp_gmem_fd: i32 = -1;
    defer if (snp_gmem_fd >= 0) posix.close(snp_gmem_fd);
    if (cfg.sev_snp) {
        snp_gmem_fd = try sev_snp.registerSnpGuestMemory(vm_fd, ram_ptr, mem_size);
    } else {
        // Register guest memory BEFORE KVM_CREATE_IRQCHIP (avoids synchronize_srcu_expedited!).
        // Skip KVM_MEM_LOG_DIRTY_PAGES on cold/prewarm restore (no dirty bitmap allocation).
        try kvm.registerGuestMemory(vm_fd, ram_ptr, mem_size, cfg.restore_dir == null and !cfg.prewarm_restore);
    }
    try kvm.initVmX86(vm_fd);

    var fw_cfg_dev = fw_cfg.FwCfg.init(alloc);
    defer fw_cfg_dev.deinit();

    var ser = serial.Serial16550{ .enabled = cfg.serial_enabled };
    if (cfg.serial_file) |sf| {
        ser.out_fd = try posix.open(sf, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
    }

    const guest_mem = kvm.GuestMem{ .base = ram_ptr, .size = mem_size };
    var bus = MmioBus{
        .disks = std.ArrayList(virtio_blk.VirtioBlk).init(alloc),
        .fs_devs = std.ArrayList(virtio_fs.VirtioFs).init(alloc),
        .spare_disk_slots = cfg.hotplug_slots,
    };
    defer bus.disks.deinit();
    defer bus.fs_devs.deinit();

    for (cfg.disks.items) |ds| {
        const slot = bus.allocSlot();
        try bus.disks.append(try virtio_blk.VirtioBlk.open(alloc, ds, slot, kvm.VIRTIO_MMIO_BASE_IRQ + slot));
    }
    if (cfg.rng_src) |rsrc| {
        const slot = bus.allocSlot();
        bus.rng_slot = slot;
        bus.rng = try virtio.VirtioRng.open(rsrc, kvm.VIRTIO_MMIO_BASE_IRQ + slot);
    }
    if (cfg.vsock) |vs| {
        const slot = bus.allocSlot();
        bus.vsock_slot = slot;
        bus.vsock = virtio_vsock.VirtioVsock.init(alloc, vs, slot, kvm.VIRTIO_MMIO_BASE_IRQ + slot);
    }
    if (cfg.fs_devs.items.len > 0) {
        bus.fs_base_slot = bus.next_slot;
        for (cfg.fs_devs.items) |fs_spec| {
            const slot = bus.allocSlot();
            try bus.fs_devs.append(try virtio_fs.VirtioFs.open(fs_spec, slot, kvm.VIRTIO_MMIO_BASE_IRQ + slot, memfd, guest_mem));
        }
    }
    if (cfg.balloon_enable) {
        const slot = bus.allocSlot();
        bus.balloon_slot = slot;
        bus.balloon = virtio.VirtioBalloon.initWithOptions(
            kvm.VIRTIO_MMIO_BASE_IRQ + slot,
            cfg.balloon_deflate_on_oom,
            cfg.balloon_free_page_reporting,
        );
    }
    if (cfg.hotplug_mem_mib > 0) {
        const slot = bus.allocSlot();
        bus.vmem_slot = slot;
        const hp_gpa: u64 = if (mem_size > kvm.PCI_MMIO_HOLE_START)
            (kvm.PCI_MMIO_HOLE_END + (mem_size - kvm.PCI_MMIO_HOLE_START) + virtio.VirtioMem.BLOCK_SIZE - 1) & ~(virtio.VirtioMem.BLOCK_SIZE - 1)
        else
            kvm.PCI_MMIO_HOLE_END;
        bus.vmem = try virtio.VirtioMem.init(alloc, kvm.VIRTIO_MMIO_BASE_IRQ + slot, vm_fd, 4, hp_gpa, cfg.hotplug_mem_mib * 1024 * 1024);
    }
    if (cfg.console_tty) {
        const slot = bus.allocSlot();
        bus.console_slot = slot;
        bus.console = virtio.VirtioConsole.init(kvm.VIRTIO_MMIO_BASE_IRQ + slot, 1);
    } else if (cfg.console_file) |cf| {
        const cfd = try posix.open(cf, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
        const slot = bus.allocSlot();
        bus.console_slot = slot;
        bus.console = virtio.VirtioConsole.init(kvm.VIRTIO_MMIO_BASE_IRQ + slot, cfd);
    }
    if (cfg.net_spec) |ns| {
        const slot = bus.allocSlot();
        bus.net_slot = slot;
        bus.net = try virtio_net.VirtioNet.open(ns, slot, kvm.VIRTIO_MMIO_BASE_IRQ + slot);
    }
    if (cfg.vfio_device) |vpath| {
        try bus.pcie.attachVfio(vm_fd, guest_mem, vpath);
    }

    var api_listen_fd: i32 = -1;
    if (cfg.api_socket) |ap| {
        api_listen_fd = try api.unixListen(ap);
    }

    var boot_target: pvh.BootTarget = .{ .entry_gpa = 0 };
    var is_restore = false;
    var num_vcpus = cfg.vcpus;
    var max_vcpus = @max(cfg.vcpus, cfg.max_vcpus);
    var snp_sev_fd: i32 = -1;
    var snp_host_data: [32]u8 = .{0} ** 32;
    var snp_parsed_igvm: ?sev_snp.IgvmParsed = null;
    defer if (snp_parsed_igvm) |*ig| ig.deinit(alloc);

    if (cfg.prewarm_restore) {
        is_restore = true;
    } else if (cfg.receive_migration) |murl| {
        is_restore = true;
        num_vcpus = try migration.receiveMigrationTcp(std.heap.page_allocator, vm_fd, ram_ptr, mem_size, murl);
        max_vcpus = @max(max_vcpus, num_vcpus);
        bus.restoreFromSnapshot(vm_fd, guest_mem);
    } else if (cfg.restore_dir) |rdir| {
        is_restore = true;
        if (cfg.external_uffd_socket) |usock| {
            try uffd.performExternalHandover(usock, @intFromPtr(ram_ptr), mem_size);
        }
        var sp_buf: [256]u8 = undefined;
        const sp_json = try std.fmt.bufPrint(&sp_buf, "{s}/state.json", .{rdir});
        const sp = if (std.fs.cwd().access(sp_json, .{})) |_| sp_json else |_| try std.fmt.bufPrint(&sp_buf, "{s}/state.bin", .{rdir});
        num_vcpus = try snap.loadStateFile(sp);
        max_vcpus = @max(max_vcpus, num_vcpus);
        snap.applyVmState(vm_fd);
        bus.restoreFromSnapshot(vm_fd, guest_mem);
    } else if (cfg.sev_snp) {
        try acpi.writeAcpiTables(guest_mem, num_vcpus, max_vcpus, bus.totalSlots());
        if (cfg.fw_cfg_enable) {
            try fw_cfg_dev.populateE820(mem_size);
            try fw_cfg_dev.populateAcpiFromGuest(guest_mem, acpi.ACPI_RSDP_GPA, acpi.ACPI_RSDP_GPA + 0x40, 0x2000);
            if (cfg.kernel) |kp| {
                const kf = try std.fs.cwd().openFile(kp, .{});
                defer kf.close();
                const kbytes = try kf.readToEndAlloc(alloc, 64 * 1024 * 1024);
                var ibytes: []u8 = &.{};
                if (cfg.initramfs) |ip| {
                    const ifile = try std.fs.cwd().openFile(ip, .{});
                    defer ifile.close();
                    ibytes = try ifile.readToEndAlloc(alloc, 512 * 1024 * 1024);
                }
                try fw_cfg_dev.loadKernelArtifacts(kbytes, ibytes, cfg.cmdline);
            }
        }
        const igvm_p = cfg.igvm_path orelse return error.MissingIgvm;
        snp_parsed_igvm = try sev_snp.loadIgvmFile(alloc, igvm_p);
        if (cfg.host_data_hex) |hx| snp_host_data = try sev_snp.parseHostDataHex(hx);
        snp_sev_fd = try sev_snp.beginSevSnpLaunch(vm_fd, guest_mem, &snp_parsed_igvm.?, num_vcpus);
    } else {
        try acpi.writeAcpiTables(guest_mem, num_vcpus, max_vcpus, bus.totalSlots());
        boot_target = try pvh.loadPvhKernel(guest_mem, cfg.kernel.?, cfg.initramfs, cfg.cmdline);
    }

    const config_json = try buildConfigJson(std.heap.page_allocator, &cfg, &bus);
    defer std.heap.page_allocator.free(config_json);

    if (cfg.jailer) |j| {
        if (!sec.applyJailer(j)) return error.JailerFailed;
    } else {
        sec.applyProcessHardening();
    }
    if (cfg.landlock_enable) {
        if (cfg.vsock) |vs| {
            try cfg.landlock_rules.append(.{ .path = parentDirOf(vs.socket_path), .allow_write = true });
        }
        if (!sec.applyLandlock(cfg.landlock_rules.items)) return error.LandlockFailed;
    }
    if (cfg.seccomp_enable) {
        if (!sec.applySeccomp()) return error.SeccompFailed;
    }

    const mmap_size: usize = try kvm.ioctl(kvm_fd, kvm.KVM_GET_VCPU_MMAP_SIZE, 0);
    kvm.vcpuSignalsInit(num_vcpus, max_vcpus);
    if (cfg.prewarm_restore or (cfg.restore_dir != null and !cfg.restore_resume)) {
        kvm.setPaused(true);
    }

    var serial_mu = std.Thread.Mutex{};
    var mmio_mu = std.Thread.Mutex{};
    var threads = std.ArrayList(std.Thread).init(alloc);
    defer threads.deinit();

    const CbState = struct {
        mmio_mu: *std.Thread.Mutex,
        bus: *MmioBus,
        cfg: *CliConfig,
        vm_fd: i32,
        guest_mem: kvm.GuestMem,
        alloc: std.mem.Allocator,
        cached_cfg_json: []u8 = &.{},

        fn save(ptr: *anyopaque) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            s.bus.saveToSnapshot();
        }
        fn restore(ptr: *anyopaque) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            s.bus.restoreFromSnapshot(s.vm_fd, s.guest_mem);
        }
        fn addDisk(ptr: *anyopaque, opts: api.AddDiskOpts) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            if (s.bus.spare_disk_slots == 0) return false;
            const slot = s.bus.allocSlot();
            s.bus.spare_disk_slots -= 1;
            const pdup = s.alloc.dupe(u8, opts.path) catch return false;
            const idup = s.alloc.dupe(u8, opts.id) catch return false;
            const sdup = s.alloc.dupe(u8, opts.serial) catch return false;
            const blk = virtio_blk.VirtioBlk.open(s.alloc, .{
                .path = pdup,
                .id = idup,
                .serial = sdup,
                .readonly = opts.readonly,
                .direct = opts.direct,
                .sparse = opts.sparse,
                .rate_limit = opts.rate_limit,
            }, slot, kvm.VIRTIO_MMIO_BASE_IRQ + slot) catch return false;
            const w0 = blk.workers[0];
            const w1 = blk.workers[1];
            s.bus.disks.append(blk) catch return false;
            if (std.Thread.spawn(.{ .stack_size = 512 * 1024 }, virtio_blk.blkWorkerLoop, .{w0})) |t| t.detach() else |_| {}
            if (std.Thread.spawn(.{ .stack_size = 512 * 1024 }, virtio_blk.blkWorkerLoop, .{w1})) |t| t.detach() else |_| {}
            return true;
        }
        fn resizeDisk(ptr: *anyopaque, id: []const u8, new_size: u64) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            for (s.bus.disks.items) |*d| {
                if (std.mem.eql(u8, d.id, id)) return d.resizeDisk(s.vm_fd, new_size);
            }
            return false;
        }
        fn removeDevice(ptr: *anyopaque, id: []const u8) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            for (s.bus.disks.items, 0..) |*d, idx| {
                if (std.mem.eql(u8, d.id, id)) {
                    d.detach();
                    _ = s.bus.disks.swapRemove(idx);
                    return true;
                }
            }
            return false;
        }
        fn resizeBalloonBytes(ptr: *anyopaque, bytes: u64) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            if (s.bus.balloon) |*b| {
                b.setTargetBytes(s.vm_fd, bytes);
                return true;
            }
            return false;
        }
        fn resizeMem(ptr: *anyopaque, desired_ram: u64) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            if (s.bus.vmem) |*vm| {
                const delta = if (desired_ram > s.guest_mem.size) desired_ram - s.guest_mem.size else 0;
                return vm.setRequestedSize(s.vm_fd, delta);
            }
            return false;
        }
        fn getMemActual(ptr: *anyopaque) u64 {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            return s.bus.memoryActualSize(s.guest_mem.size);
        }
        fn getCounters(ptr: *anyopaque, buf: []u8) []const u8 {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            return s.bus.formatCountersJson(buf);
        }
        fn getConfigJson(ptr: *anyopaque) []const u8 {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            const fresh = buildConfigJson(s.alloc, s.cfg, s.bus) catch return s.cached_cfg_json;
            if (s.cached_cfg_json.len > 0) s.alloc.free(s.cached_cfg_json);
            s.cached_cfg_json = fresh;
            return fresh;
        }
    };
    var cb_state = CbState{
        .mmio_mu = &mmio_mu,
        .bus = &bus,
        .cfg = &cfg,
        .vm_fd = vm_fd,
        .guest_mem = guest_mem,
        .alloc = std.heap.page_allocator,
    };

    var api_ctx = api.ApiCtx{
        .alloc = std.heap.page_allocator,
        .listen_fd = api_listen_fd,
        .vm_fd = vm_fd,
        .memfd = memfd,
        .num_vcpus = num_vcpus,
        .max_vcpus = max_vcpus,
        .guest_mem = guest_mem,
        .config_json = config_json,
        .cb = .{
            .ctx_ptr = &cb_state,
            .save_mmio = CbState.save,
            .restore_mmio = CbState.restore,
            .add_disk = CbState.addDisk,
            .resize_disk = CbState.resizeDisk,
            .remove_device = CbState.removeDevice,
            .resize_balloon_bytes = CbState.resizeBalloonBytes,
            .resize_mem = CbState.resizeMem,
            .get_memory_actual_size = CbState.getMemActual,
            .get_counters_json = CbState.getCounters,
            .get_config_json = CbState.getConfigJson,
        },
    };
    if (api_listen_fd >= 0) {
        try threads.append(try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, api.apiServerLoop, .{&api_ctx}));
    }

    if (bus.vsock != null or bus.net != null) {
        try threads.append(try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, vsockPollerLoop, .{PollerCtx{
            .vm_fd = vm_fd,
            .guest_mem = guest_mem,
            .mmio_mu = &mmio_mu,
            .mmio = &bus,
        }}));
    }

    for (bus.disks.items) |*d| {
        try threads.append(try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, virtio_blk.blkWorkerLoop, .{d.workers[0]}));
        try threads.append(try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, virtio_blk.blkWorkerLoop, .{d.workers[1]}));
    }

    var snp_vcpus_ready = std.atomic.Value(u32).init(0);
    var snp_launch_done = std.atomic.Value(u32).init(0);
    const snp_igvm_ptr: ?*const sev_snp.IgvmParsed = if (snp_parsed_igvm) |*ig| ig else null;

    for (1..max_vcpus) |id| {
        try threads.append(try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, vcpuLoop, .{VcpuCtx{
            .kvm_fd = kvm_fd,
            .vm_fd = vm_fd,
            .vcpu_id = @intCast(id),
            .num_vcpus = max_vcpus,
            .nested_kvm = cfg.nested_kvm,
            .boot_target = boot_target,
            .is_restore = is_restore,
            .prewarm_restore = cfg.prewarm_restore,
            .mmap_size = mmap_size,
            .guest_mem = guest_mem,
            .serial_mu = &serial_mu,
            .ser = &ser,
            .fw_cfg_dev = &fw_cfg_dev,
            .mmio_mu = &mmio_mu,
            .mmio = &bus,
            .sev_snp = cfg.sev_snp,
            .snp_igvm = snp_igvm_ptr,
            .snp_vcpus_ready = if (cfg.sev_snp) &snp_vcpus_ready else null,
            .snp_launch_done = if (cfg.sev_snp) &snp_launch_done else null,
        }}));
    }

    // For SEV-SNP, spawn vCPU 0 in a helper thread so main() can wait for all vCPUs
    // to be created and configured with VP_CONTEXT, then call KVM_SEV_SNP_LAUNCH_FINISH.
    if (cfg.sev_snp and snp_sev_fd >= 0) {
        try threads.append(try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, vcpuLoop, .{VcpuCtx{
            .kvm_fd = kvm_fd,
            .vm_fd = vm_fd,
            .vcpu_id = 0,
            .num_vcpus = max_vcpus,
            .nested_kvm = cfg.nested_kvm,
            .boot_target = boot_target,
            .is_restore = is_restore,
            .prewarm_restore = cfg.prewarm_restore,
            .mmap_size = mmap_size,
            .guest_mem = guest_mem,
            .serial_mu = &serial_mu,
            .ser = &ser,
            .fw_cfg_dev = &fw_cfg_dev,
            .mmio_mu = &mmio_mu,
            .mmio = &bus,
            .sev_snp = true,
            .snp_igvm = snp_igvm_ptr,
            .snp_vcpus_ready = &snp_vcpus_ready,
            .snp_launch_done = &snp_launch_done,
        }}));
        while (snp_vcpus_ready.load(.acquire) < max_vcpus and kvm.g_shutdown.load(.acquire) == 0) {
            std.time.sleep(100 * std.time.ns_per_us);
        }
        try sev_snp.finishSevSnpLaunch(vm_fd, snp_sev_fd, snp_host_data);
        snp_sev_fd = -1;
        snp_launch_done.store(1, .release);
        if (cfg.ready_fd >= 0) {
            const sig = std.mem.asBytes(&@as(u64, 1));
            _ = posix.write(cfg.ready_fd, sig) catch {};
            posix.close(cfg.ready_fd);
        }
    } else {
        if (cfg.ready_fd >= 0) {
            const sig = std.mem.asBytes(&@as(u64, 1));
            _ = posix.write(cfg.ready_fd, sig) catch {};
            posix.close(cfg.ready_fd);
        }

        vcpuLoop(.{
            .kvm_fd = kvm_fd,
            .vm_fd = vm_fd,
            .vcpu_id = 0,
            .num_vcpus = max_vcpus,
            .nested_kvm = cfg.nested_kvm,
            .boot_target = boot_target,
            .is_restore = is_restore,
            .prewarm_restore = cfg.prewarm_restore,
            .mmap_size = mmap_size,
            .guest_mem = guest_mem,
            .serial_mu = &serial_mu,
            .ser = &ser,
            .fw_cfg_dev = &fw_cfg_dev,
            .mmio_mu = &mmio_mu,
            .mmio = &bus,
            .sev_snp = false,
        });
    }

    for (threads.items) |th| th.join();
    for (bus.disks.items) |d| {
        if (!d.readonly) _ = linux.fdatasync(d.fd);
    }
    ser.flush();
}

test {
    _ = kvm;
    _ = serial;
    _ = virtio;
    _ = virtio_blk;
    _ = virtio_net;
    _ = qcow2;
    _ = uffd;
    _ = pcie_vfio;
    _ = fdt;
    _ = arch_arm64;
    _ = fw_cfg;
    _ = sev_snp;
}

const BarePayload = struct {
    kernel: ?[]const u8 = null,
    initramfs: ?[]const u8 = null,
    cmdline: ?[]const u8 = null,
};
const BareCreateDoc = struct {
    cpus: ?SnapCfgCpus = null,
    memory: ?SnapCfgMem = null,
    payload: ?BarePayload = null,
    disks: ?[]const SnapCfgDisk = null,
    vsock: ?SnapCfgVsock = null,
    fs: ?[]const SnapCfgFs = null,
    rng: ?SnapCfgRng = null,
    serial: ?SnapCfgSerial = null,
    landlock_enable: ?bool = null,
    landlock_rules: ?[]const SnapCfgLlRule = null,
};

fn runBareVmmMode(api_sock: []const u8, seccomp_enable: bool, landlock_enable: bool) !void {
    const alloc = std.heap.page_allocator;
    const kvm_fd = try posix.open("/dev/kvm", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
    defer posix.close(kvm_fd);
    const vm_fd: i32 = @intCast(try kvm.ioctl(kvm_fd, kvm.KVM_CREATE_VM, 0));
    defer posix.close(vm_fd);
    const mmap_size: usize = try kvm.ioctl(kvm_fd, kvm.KVM_GET_VCPU_MMAP_SIZE, 0);
    const listen_fd = try api.unixListen(api_sock);

    sec.applyProcessHardening();
    if (seccomp_enable) {
        if (!sec.applySeccomp()) return error.SeccompFailed;
    }

    var serial_mu = std.Thread.Mutex{};
    var mmio_mu = std.Thread.Mutex{};
    var ser = serial.Serial16550{ .enabled = false };
    var bare_fw_cfg = fw_cfg.FwCfg.init(alloc);
    defer bare_fw_cfg.deinit();
    var bus = MmioBus{
        .disks = std.ArrayList(virtio_blk.VirtioBlk).init(alloc),
        .fs_devs = std.ArrayList(virtio_fs.VirtioFs).init(alloc),
        .spare_disk_slots = 4,
    };
    defer bus.disks.deinit();
    defer bus.fs_devs.deinit();

    const BareState = struct {
        alloc: std.mem.Allocator,
        kvm_fd: i32,
        vm_fd: i32,
        mmap_size: usize,
        landlock_enable: bool,
        nested_kvm: bool = false,
        boot_target: pvh.BootTarget = .{ .entry_gpa = 0 },
        serial_mu: *std.Thread.Mutex,
        ser: *serial.Serial16550,
        fw_cfg_dev: *fw_cfg.FwCfg,
        mmio_mu: *std.Thread.Mutex,
        bus: *MmioBus,
        cfg: CliConfig,
        cached_cfg_json: []u8 = &.{},
        api_ctx: *api.ApiCtx = undefined,
        vcpu_threads: std.ArrayList(std.Thread),

        fn saveMmio(ptr: *anyopaque) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            s.bus.saveToSnapshot();
        }
        fn restoreMmio(ptr: *anyopaque) void {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            s.bus.restoreFromSnapshot(s.vm_fd, s.api_ctx.guest_mem);
        }
        fn addDisk(ptr: *anyopaque, opts: api.AddDiskOpts) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            if (s.bus.spare_disk_slots == 0) return false;
            const slot = s.bus.allocSlot();
            s.bus.spare_disk_slots -= 1;
            const pdup = s.alloc.dupe(u8, opts.path) catch return false;
            const idup = s.alloc.dupe(u8, opts.id) catch return false;
            const sdup = s.alloc.dupe(u8, opts.serial) catch return false;
            const blk = virtio_blk.VirtioBlk.open(s.alloc, .{
                .path = pdup,
                .id = idup,
                .serial = sdup,
                .readonly = opts.readonly,
                .direct = opts.direct,
                .sparse = opts.sparse,
                .rate_limit = opts.rate_limit,
            }, slot, kvm.VIRTIO_MMIO_BASE_IRQ + slot) catch return false;
            const w0 = blk.workers[0];
            const w1 = blk.workers[1];
            s.bus.disks.append(blk) catch return false;
            if (std.Thread.spawn(.{ .stack_size = 512 * 1024 }, virtio_blk.blkWorkerLoop, .{w0})) |t| t.detach() else |_| {}
            if (std.Thread.spawn(.{ .stack_size = 512 * 1024 }, virtio_blk.blkWorkerLoop, .{w1})) |t| t.detach() else |_| {}
            return true;
        }
        fn resizeDisk(ptr: *anyopaque, id: []const u8, new_size: u64) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            for (s.bus.disks.items) |*d| {
                if (std.mem.eql(u8, d.id, id)) return d.resizeDisk(s.vm_fd, new_size);
            }
            return false;
        }
        fn removeDevice(ptr: *anyopaque, id: []const u8) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            for (s.bus.disks.items, 0..) |*d, idx| {
                if (std.mem.eql(u8, d.id, id)) {
                    d.detach();
                    _ = s.bus.disks.swapRemove(idx);
                    return true;
                }
            }
            return false;
        }
        fn resizeBalloonBytes(ptr: *anyopaque, bytes: u64) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            if (s.bus.balloon) |*b| {
                b.setTargetBytes(s.vm_fd, bytes);
                return true;
            }
            return false;
        }
        fn resizeMem(ptr: *anyopaque, desired_ram: u64) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            if (s.bus.vmem) |*vm| {
                const delta = if (desired_ram > s.api_ctx.guest_mem.size) desired_ram - s.api_ctx.guest_mem.size else 0;
                return vm.setRequestedSize(s.vm_fd, delta);
            }
            return false;
        }
        fn getMemActual(ptr: *anyopaque) u64 {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            return s.bus.memoryActualSize(s.api_ctx.guest_mem.size);
        }
        fn getCounters(ptr: *anyopaque, buf: []u8) []const u8 {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            return s.bus.formatCountersJson(buf);
        }
        fn getConfigJson(ptr: *anyopaque) []const u8 {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            s.mmio_mu.lock();
            defer s.mmio_mu.unlock();
            const fresh = buildConfigJson(s.alloc, &s.cfg, s.bus) catch return s.cached_cfg_json;
            if (s.cached_cfg_json.len > 0) s.alloc.free(s.cached_cfg_json);
            s.cached_cfg_json = fresh;
            return fresh;
        }

        fn populateDevicesFromCfg(s: *@This(), mem_size: u64) bool {
            for (s.cfg.disks.items) |d| {
                const slot = s.bus.allocSlot();
                const blk = virtio_blk.VirtioBlk.open(s.alloc, d, slot, kvm.VIRTIO_MMIO_BASE_IRQ + slot) catch return false;
                s.bus.disks.append(blk) catch return false;
            }
            if (s.cfg.rng_src) |rsrc| {
                const slot = s.bus.allocSlot();
                s.bus.rng_slot = slot;
                s.bus.rng = virtio.VirtioRng.open(rsrc, kvm.VIRTIO_MMIO_BASE_IRQ + slot) catch null;
            }
            if (s.cfg.vsock) |v| {
                const slot = s.bus.allocSlot();
                s.bus.vsock_slot = slot;
                s.bus.vsock = virtio_vsock.VirtioVsock.init(s.alloc, v, slot, kvm.VIRTIO_MMIO_BASE_IRQ + slot);
            }
            if (s.cfg.balloon_enable) {
                const slot = s.bus.allocSlot();
                s.bus.balloon_slot = slot;
                s.bus.balloon = virtio.VirtioBalloon.initWithOptions(
                    kvm.VIRTIO_MMIO_BASE_IRQ + slot,
                    s.cfg.balloon_deflate_on_oom,
                    s.cfg.balloon_free_page_reporting,
                );
            }
            if (s.cfg.hotplug_mem_mib > 0) {
                const slot = s.bus.allocSlot();
                s.bus.vmem_slot = slot;
                const hp_gpa: u64 = if (mem_size > kvm.PCI_MMIO_HOLE_START)
                    (kvm.PCI_MMIO_HOLE_END + (mem_size - kvm.PCI_MMIO_HOLE_START) + virtio.VirtioMem.BLOCK_SIZE - 1) & ~(virtio.VirtioMem.BLOCK_SIZE - 1)
                else
                    kvm.PCI_MMIO_HOLE_END;
                s.bus.vmem = virtio.VirtioMem.init(s.alloc, kvm.VIRTIO_MMIO_BASE_IRQ + slot, s.vm_fd, 4, hp_gpa, s.cfg.hotplug_mem_mib * 1024 * 1024) catch null;
            }
            if (s.landlock_enable or s.cfg.landlock_enable) {
                var rules = std.ArrayList(sec.LandlockRule).init(s.alloc);
                defer rules.deinit();
                for (s.cfg.landlock_rules.items) |r| rules.append(r) catch {};
                if (s.cfg.vsock) |v| rules.append(.{ .path = parentDirOf(v.socket_path), .allow_write = true }) catch {};
                if (!sec.applyLandlock(rules.items)) return false;
            }
            return true;
        }

        fn vmCreate(ptr: *anyopaque, body: []const u8) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            applyConfigJsonBytes(s.alloc, body, &s.cfg);
            const num_vcpus = s.cfg.vcpus;
            const max_vcpus = @max(s.cfg.max_vcpus, num_vcpus);
            const mem_size: u64 = s.cfg.memory_mib * 1024 * 1024;
            const kpath = s.cfg.kernel orelse return false;
            s.nested_kvm = s.cfg.nested_kvm;

            const m = linux.mmap(null, @intCast(mem_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
            if (linux.E.init(m) != .SUCCESS) return false;
            const ram: [*]u8 = @ptrFromInt(m);
            _ = linux.madvise(ram, @intCast(mem_size), linux.MADV.HUGEPAGE);
            _ = linux.madvise(ram, @intCast(mem_size), linux.MADV.DONTDUMP);

            kvm.registerGuestMemory(s.vm_fd, ram, mem_size, true) catch return false;
            kvm.initVmX86(s.vm_fd) catch return false;
            const gm = kvm.GuestMem{ .base = ram, .size = mem_size };
            if (!s.populateDevicesFromCfg(mem_size)) return false;

            acpi.writeAcpiTables(gm, num_vcpus, max_vcpus, s.bus.totalSlots()) catch return false;
            s.boot_target = pvh.loadPvhKernel(gm, kpath, s.cfg.initramfs, s.cfg.cmdline) catch return false;

            s.api_ctx.num_vcpus = num_vcpus;
            s.api_ctx.max_vcpus = max_vcpus;
            s.api_ctx.guest_mem = gm;
            s.api_ctx.config_json = s.alloc.dupe(u8, body) catch "{}";
            return true;
        }

        fn spawnVcpus(s: *@This(), is_restore: bool, start_paused: bool) bool {
            kvm.vcpuSignalsInit(s.api_ctx.num_vcpus, s.api_ctx.max_vcpus);
            if (start_paused) kvm.setPaused(true);
            if (s.bus.vsock != null or s.bus.net != null) {
                if (std.Thread.spawn(.{ .stack_size = 256 * 1024 }, vsockPollerLoop, .{PollerCtx{
                    .vm_fd = s.vm_fd,
                    .guest_mem = s.api_ctx.guest_mem,
                    .mmio_mu = s.mmio_mu,
                    .mmio = s.bus,
                }})) |th| s.vcpu_threads.append(th) catch {} else |_| {}
            }
            for (s.bus.disks.items) |*d| {
                if (std.Thread.spawn(.{ .stack_size = 512 * 1024 }, virtio_blk.blkWorkerLoop, .{d.workers[0]})) |th| s.vcpu_threads.append(th) catch {} else |_| {}
                if (std.Thread.spawn(.{ .stack_size = 512 * 1024 }, virtio_blk.blkWorkerLoop, .{d.workers[1]})) |th| s.vcpu_threads.append(th) catch {} else |_| {}
            }
            for (0..s.api_ctx.max_vcpus) |id| {
                const th = std.Thread.spawn(.{ .stack_size = 256 * 1024 }, vcpuLoop, .{VcpuCtx{
                    .kvm_fd = s.kvm_fd,
                    .vm_fd = s.vm_fd,
                    .vcpu_id = @intCast(id),
                    .num_vcpus = s.api_ctx.max_vcpus,
                    .nested_kvm = s.nested_kvm,
                    .boot_target = s.boot_target,
                    .is_restore = is_restore,
                    .prewarm_restore = false,
                    .mmap_size = s.mmap_size,
                    .guest_mem = s.api_ctx.guest_mem,
                    .serial_mu = s.serial_mu,
                    .ser = s.ser,
                    .fw_cfg_dev = s.fw_cfg_dev,
                    .mmio_mu = s.mmio_mu,
                    .mmio = s.bus,
                }}) catch return false;
                s.vcpu_threads.append(th) catch return false;
            }
            return true;
        }

        fn vmBoot(ptr: *anyopaque) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            return s.spawnVcpus(false, false);
        }

        fn vmReceiveMigration(ptr: *anyopaque, rurl: []const u8) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            const rec = migration.receiveMigrationDynamic(s.alloc, s.vm_fd, rurl) catch return false;
            if (rec.config_json.len > 0) {
                applyConfigJsonBytes(s.alloc, rec.config_json, &s.cfg);
                s.api_ctx.config_json = rec.config_json;
            }
            s.nested_kvm = s.cfg.nested_kvm;
            s.api_ctx.guest_mem = .{ .base = rec.ram, .size = rec.ram_size };
            s.api_ctx.num_vcpus = rec.num_vcpus;
            s.api_ctx.max_vcpus = @max(rec.num_vcpus, s.cfg.max_vcpus);
            if (!s.populateDevicesFromCfg(rec.ram_size)) return false;
            s.bus.restoreFromSnapshot(s.vm_fd, s.api_ctx.guest_mem);
            // Keep target paused until commit_migration_target calls PUT /api/v1/vm.resume (epoch fencing)
            return s.spawnVcpus(true, true);
        }

        fn vmRestore(ptr: *anyopaque, dir: []const u8, mem_mode: ?[]const u8, uffd_sock: ?[]const u8, do_resume: bool, do_prefault: bool) bool {
            const s: *@This() = @ptrCast(@alignCast(ptr));
            loadRestoreConfigJson(s.alloc, dir, &s.cfg);
            const mem_size: u64 = s.cfg.memory_mib * 1024 * 1024;
            s.nested_kvm = s.cfg.nested_kvm;
            const is_ext_uffd = if (mem_mode) |m| (std.mem.eql(u8, m, "ExternalUffd") or std.mem.eql(u8, m, "external_uffd")) else false;

            const ram_ptr: [*]u8 = blk: {
                if (is_ext_uffd) {
                    const m = linux.mmap(null, @intCast(mem_size), linux.PROT.READ | linux.PROT.WRITE, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
                    if (linux.E.init(m) != .SUCCESS) return false;
                    break :blk @ptrFromInt(m);
                }
                var mp_buf: [256]u8 = undefined;
                const mp = std.fmt.bufPrint(&mp_buf, "{s}/memory-ranges", .{dir}) catch return false;
                break :blk snap.mmapMemoryCowOpts(mp, mem_size, do_prefault) catch return false;
            };
            kvm.registerGuestMemory(s.vm_fd, ram_ptr, mem_size, false) catch return false;
            kvm.initVmX86(s.vm_fd) catch return false;
            const gm = kvm.GuestMem{ .base = ram_ptr, .size = mem_size };

            if (is_ext_uffd) {
                const sock = uffd_sock orelse return false;
                uffd.performExternalHandover(sock, @intFromPtr(ram_ptr), mem_size) catch return false;
            }
            if (!s.populateDevicesFromCfg(mem_size)) return false;

            var sp_buf: [256]u8 = undefined;
            const sp_json = std.fmt.bufPrint(&sp_buf, "{s}/state.json", .{dir}) catch return false;
            const sp = if (std.fs.cwd().access(sp_json, .{})) |_| sp_json else |_| (std.fmt.bufPrint(&sp_buf, "{s}/state.bin", .{dir}) catch return false);
            const nv = snap.loadStateFile(sp) catch return false;
            snap.applyVmState(s.vm_fd);
            s.bus.restoreFromSnapshot(s.vm_fd, gm);
            s.api_ctx.guest_mem = gm;
            s.api_ctx.num_vcpus = nv;
            s.api_ctx.max_vcpus = @max(nv, s.cfg.max_vcpus);
            return s.spawnVcpus(true, !do_resume);
        }
    };

    var st = BareState{
        .alloc = alloc,
        .kvm_fd = kvm_fd,
        .vm_fd = vm_fd,
        .mmap_size = mmap_size,
        .landlock_enable = landlock_enable,
        .serial_mu = &serial_mu,
        .ser = &ser,
        .fw_cfg_dev = &bare_fw_cfg,
        .mmio_mu = &mmio_mu,
        .bus = &bus,
        .cfg = .{
            .disks = std.ArrayList(virtio_blk.DiskSpec).init(alloc),
            .rate_limit_groups = std.ArrayList(*virtio_blk.SharedRateLimitGroup).init(alloc),
            .fs_devs = std.ArrayList(virtio_fs.FsSpec).init(alloc),
            .landlock_rules = std.ArrayList(sec.LandlockRule).init(alloc),
        },
        .vcpu_threads = std.ArrayList(std.Thread).init(alloc),
    };
    var api_ctx = api.ApiCtx{
        .alloc = alloc,
        .listen_fd = listen_fd,
        .vm_fd = vm_fd,
        .memfd = -1,
        .num_vcpus = 1,
        .max_vcpus = 1,
        .guest_mem = .{ .base = undefined, .size = 0 },
        .config_json = "{}",
        .cb = .{
            .ctx_ptr = &st,
            .save_mmio = BareState.saveMmio,
            .restore_mmio = BareState.restoreMmio,
            .add_disk = BareState.addDisk,
            .resize_disk = BareState.resizeDisk,
            .remove_device = BareState.removeDevice,
            .resize_balloon_bytes = BareState.resizeBalloonBytes,
            .resize_mem = BareState.resizeMem,
            .get_memory_actual_size = BareState.getMemActual,
            .get_counters_json = BareState.getCounters,
            .get_config_json = BareState.getConfigJson,
            .vm_create = BareState.vmCreate,
            .vm_boot = BareState.vmBoot,
            .vm_restore = BareState.vmRestore,
            .vm_receive_migration = BareState.vmReceiveMigration,
        },
    };
    st.api_ctx = &api_ctx;

    api.apiServerLoop(&api_ctx);
    for (st.vcpu_threads.items) |th| th.join();
}
