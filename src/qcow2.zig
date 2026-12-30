const std = @import("std");
const posix = std.posix;

const QCOW2_MAGIC: u32 = 0x514649fb;
const QCOW2_OFLAG_COPIED: u64 = 1 << 63;
const QCOW2_OFLAG_COMPRESSED: u64 = 1 << 62;
const QCOW2_OFFSET_MASK: u64 = 0x00ff_ffff_ffff_fe00;

pub const Qcow2Image = struct {
    fd: i32,
    backing_fd: i32 = -1,
    version: u32,
    cluster_bits: u32,
    cluster_size: u64,
    size: u64,
    l1_size: u32,
    l1_table_offset: u64,
    refcount_table_offset: u64 = 0,
    refcount_table_clusters: u32 = 0,

    pub fn probe(fd: i32) ?Qcow2Image {
        @setRuntimeSafety(true);
        var hdr: [72]u8 = undefined;
        if ((posix.pread(fd, &hdr, 0) catch return null) < 72) return null;
        if (std.mem.readInt(u32, hdr[0..4], .big) != QCOW2_MAGIC) return null;
        const ver = std.mem.readInt(u32, hdr[4..8], .big);
        if (ver != 2 and ver != 3) return null;
        const cbits = std.mem.readInt(u32, hdr[20..24], .big);
        if (cbits < 9 or cbits > 21) return null;
        var bfd: i32 = -1;
        const backing_off = std.mem.readInt(u64, hdr[8..16], .big);
        const backing_sz = std.mem.readInt(u32, hdr[16..20], .big);
        if (backing_off != 0 and backing_sz > 0 and backing_sz < 256) {
            var bpath: [256]u8 = undefined;
            if ((posix.pread(fd, bpath[0..backing_sz], backing_off) catch 0) == backing_sz) {
                bfd = posix.open(bpath[0..backing_sz], .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0) catch -1;
            }
        }
        return .{
            .fd = fd,
            .backing_fd = bfd,
            .version = ver,
            .cluster_bits = cbits,
            .cluster_size = @as(u64, 1) << @intCast(cbits),
            .size = std.mem.readInt(u64, hdr[24..32], .big),
            .l1_size = std.mem.readInt(u32, hdr[36..40], .big),
            .l1_table_offset = std.mem.readInt(u64, hdr[40..48], .big),
            .refcount_table_offset = std.mem.readInt(u64, hdr[48..56], .big),
            .refcount_table_clusters = std.mem.readInt(u32, hdr[56..60], .big),
        };
    }

    fn readEntry(self: Qcow2Image, off: u64) ?u64 {
        var b: [8]u8 = undefined;
        if ((posix.pread(self.fd, &b, off) catch return null) != 8) return null;
        return std.mem.readInt(u64, &b, .big);
    }

    fn writeEntry(self: Qcow2Image, off: u64, val: u64) bool {
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, val, .big);
        return (posix.pwrite(self.fd, &b, off) catch return false) == 8;
    }

    fn markRefcountOne(self: Qcow2Image, cluster_off: u64) void {
        if (self.refcount_table_offset == 0 or self.refcount_table_clusters == 0) return;
        const cidx = cluster_off / self.cluster_size;
        const entries_per_block = self.cluster_size / 2; // 16-bit refcount_order=4
        const rt_idx = cidx / entries_per_block;
        const rb_idx = cidx % entries_per_block;
        const max_rt = @as(u64, self.refcount_table_clusters) * (self.cluster_size / 8);
        if (rt_idx >= max_rt) return;
        const rb_off = self.readEntry(self.refcount_table_offset + rt_idx * 8) orelse return;
        if (rb_off == 0) return;
        var one_be: [2]u8 = .{ 0, 1 };
        _ = posix.pwrite(self.fd, &one_be, rb_off + rb_idx * 2) catch {};
    }

    fn allocCluster(self: Qcow2Image) ?u64 {
        const st = posix.fstat(self.fd) catch return null;
        const cur: u64 = if (st.size > 0) @intCast(st.size) else 0;
        const mask = self.cluster_size - 1;
        const aligned = (cur + mask) & ~mask;
        const z = [_]u8{0};
        if ((posix.pwrite(self.fd, &z, aligned + self.cluster_size - 1) catch return null) != 1) return null;
        self.markRefcountOne(aligned);
        return aligned;
    }

    pub fn readAt(self: Qcow2Image, guest_off: u64, dst: []u8) bool {
        if (guest_off > self.size or dst.len > self.size - guest_off) return false;
        const l2_entries = self.cluster_size / 8;
        var done: usize = 0;
        while (done < dst.len) {
            const pos = guest_off + done;
            const cidx = pos / self.cluster_size;
            const coff = pos % self.cluster_size;
            const l1_idx = cidx / l2_entries;
            const l2_idx = cidx % l2_entries;
            const chunk: usize = @intCast(@min(@as(u64, dst.len - done), self.cluster_size - coff));
            var host_off: u64 = 0;
            if (l1_idx < self.l1_size) {
                if (self.readEntry(self.l1_table_offset + l1_idx * 8)) |l1e| {
                    const l2_off = l1e & QCOW2_OFFSET_MASK;
                    if (l2_off != 0) {
                        if (self.readEntry(l2_off + l2_idx * 8)) |l2e| {
                            if ((l2e & QCOW2_OFLAG_COMPRESSED) == 0 and (l2e & 1) == 0) {
                                const doff = l2e & QCOW2_OFFSET_MASK;
                                if (doff != 0) host_off = doff + coff;
                            }
                        }
                    }
                }
            }
            if (host_off == 0) {
                if (self.backing_fd >= 0) {
                    const nr = posix.pread(self.backing_fd, dst[done .. done + chunk], pos) catch 0;
                    if (nr < chunk) @memset(dst[done + nr .. done + chunk], 0);
                } else {
                    @memset(dst[done .. done + chunk], 0);
                }
            } else {
                const nr = posix.pread(self.fd, dst[done .. done + chunk], host_off) catch return false;
                if (nr < chunk) @memset(dst[done + nr .. done + chunk], 0);
            }
            done += chunk;
        }
        return true;
    }

    pub fn writeAt(self: Qcow2Image, guest_off: u64, src: []const u8) bool {
        if (guest_off > self.size or src.len > self.size - guest_off) return false;
        const l2_entries = self.cluster_size / 8;
        var done: usize = 0;
        while (done < src.len) {
            const pos = guest_off + done;
            const cidx = pos / self.cluster_size;
            const coff = pos % self.cluster_size;
            const l1_idx = cidx / l2_entries;
            const l2_idx = cidx % l2_entries;
            if (l1_idx >= self.l1_size) return false;
            const chunk: usize = @intCast(@min(@as(u64, src.len - done), self.cluster_size - coff));

            const l1_off = self.l1_table_offset + l1_idx * 8;
            const l1e = self.readEntry(l1_off) orelse return false;
            var l2_off = l1e & QCOW2_OFFSET_MASK;
            if (l2_off == 0) {
                const nl2 = self.allocCluster() orelse return false;
                if (!self.writeEntry(l1_off, QCOW2_OFLAG_COPIED | nl2)) return false;
                l2_off = nl2;
            }
            const l2_eoff = l2_off + l2_idx * 8;
            const l2e = self.readEntry(l2_eoff) orelse return false;
            var data_off = l2e & QCOW2_OFFSET_MASK;
            if (data_off == 0 or (l2e & QCOW2_OFLAG_COMPRESSED) != 0) {
                const nd = self.allocCluster() orelse return false;
                if (!self.writeEntry(l2_eoff, QCOW2_OFLAG_COPIED | nd)) return false;
                data_off = nd;
            }
            if ((posix.pwrite(self.fd, src[done .. done + chunk], data_off + coff) catch return false) != chunk) {
                return false;
            }
            done += chunk;
        }
        return true;
    }
};

test "Qcow2Image v3 sparse read and cross-cluster write round-trip" {
    const fd = try posix.open("/tmp/zhv-test-qcow2.img", .{ .ACCMODE = .RDWR, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
    defer posix.close(fd);
    try posix.ftruncate(fd, 131072);

    var hdr: [72]u8 = .{0} ** 72;
    std.mem.writeInt(u32, hdr[0..4], QCOW2_MAGIC, .big);
    std.mem.writeInt(u32, hdr[4..8], 3, .big);
    std.mem.writeInt(u32, hdr[20..24], 16, .big); // 64 KiB clusters
    std.mem.writeInt(u64, hdr[24..32], 4 * 1024 * 1024, .big);
    std.mem.writeInt(u32, hdr[36..40], 1, .big);
    std.mem.writeInt(u64, hdr[40..48], 65536, .big);
    _ = try posix.pwrite(fd, &hdr, 0);

    const q = Qcow2Image.probe(fd) orelse return error.TestUnexpectedResult;
    var z: [16]u8 = .{0xff} ** 16;
    try std.testing.expect(q.readAt(1000, &z));
    try std.testing.expectEqual(@as(u8, 0), z[0]);

    const payload = "ZIG-QCOW2-OK";
    try std.testing.expect(q.writeAt(65530, payload));
    var back: [payload.len]u8 = undefined;
    try std.testing.expect(q.readAt(65530, &back));
    try std.testing.expectEqualStrings(payload, &back);
}
