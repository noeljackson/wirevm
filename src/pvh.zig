const std = @import("std");
const kvm = @import("kvm.zig");
const acpi = @import("acpi.zig");

pub const HVM_START_INFO_GPA: u64 = 0x7000;
pub const CMDLINE_GPA: u64 = 0x20000;
pub const E820_TABLE_GPA: u64 = 0x6000;
pub const MODLIST_GPA: u64 = 0x6800;

const XEN_HVM_START_MAGIC: u32 = 0x336ec578;
const XEN_ELFNOTE_PHYS32_ENTRY: u32 = 18;

const Elf64Ehdr = extern struct {
    e_ident: [16]u8,
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
};

const Elf64Phdr = extern struct {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
};

const HvmStartInfo = extern struct {
    magic: u32,
    version: u32,
    flags: u32,
    nr_modules: u32,
    modlist_paddr: u64,
    cmdline_paddr: u64,
    rsdp_paddr: u64,
    memmap_paddr: u64,
    memmap_entries: u32,
    reserved: u32,
};

const HvmModlistEntry = extern struct {
    paddr: u64,
    size: u64,
    cmdline_paddr: u64,
    reserved: u64,
};

const HvmMemmapEntry = extern struct {
    addr: u64,
    size: u64,
    entry_type: u32,
    reserved: u32,
};

fn readExactAt(file: std.fs.File, offset: u64, dst: []u8) !void {
    var done: usize = 0;
    while (done < dst.len) {
        const n = try file.pread(dst[done..], offset + done);
        if (n == 0) return error.UnexpectedEof;
        done += n;
    }
}

pub const BootTarget = struct {
    entry_gpa: u64,
    is_bzimage: bool = false,
};

const BZIMAGE_LOAD_GPA: u64 = 0x100000;

fn loadBzImageKernel(
    mem: kvm.GuestMem,
    file: std.fs.File,
    file_size: u64,
    hdr_buf: *const [0x400]u8,
    initramfs_path: ?[]const u8,
    cmdline: []const u8,
) !BootTarget {
    var setup_sects: u64 = hdr_buf[0x1f1];
    if (setup_sects == 0) setup_sects = 4;
    const payload_offset: u64 = (setup_sects + 1) * 512;
    if (payload_offset >= file_size) return error.InvalidElf;
    const payload_size: u64 = file_size - payload_offset;

    const kernel_dst = mem.slice(BZIMAGE_LOAD_GPA, payload_size) orelse return error.OutOfMemory;
    try readExactAt(file, payload_offset, kernel_dst);

    var init_size: u64 = std.mem.readInt(u32, hdr_buf[0x260..][0..4], .little);
    if (init_size == 0) init_size = payload_size * 4;
    var initrd_addr_max: u64 = std.mem.readInt(u32, hdr_buf[0x22c..][0..4], .little);
    if (initrd_addr_max == 0) initrd_addr_max = 0x37ff_ffff;

    // Zero 4 KiB Linux boot_params at HVM_START_INFO_GPA (0x7000)
    try mem.zeroRange(HVM_START_INFO_GPA, 4096);
    const jump_len: usize = hdr_buf[0x201];
    const hdr_end: usize = @min(0x290, @max(0x268, 0x202 + jump_len));
    try mem.writeBytes(HVM_START_INFO_GPA + 0x1f1, hdr_buf[0x1f1..hdr_end]);

    // ACPI RSDP pointer, loader type, loadflags (LOADED_HIGH | CAN_USE_HEAP), heap_end_ptr, cmdline
    try mem.writeInt(u64, HVM_START_INFO_GPA + 0x070, acpi.ACPI_RSDP_GPA);
    try mem.writeInt(u8, HVM_START_INFO_GPA + 0x210, 0xff);
    try mem.writeInt(u8, HVM_START_INFO_GPA + 0x211, 0x81);
    try mem.writeInt(u16, HVM_START_INFO_GPA + 0x224, 0xfe00);
    try mem.writeInt(u32, HVM_START_INFO_GPA + 0x228, @intCast(CMDLINE_GPA));

    try mem.writeBytes(CMDLINE_GPA, cmdline);
    try mem.writeInt(u8, CMDLINE_GPA + cmdline.len, 0);

    const low_end = @min(mem.size, kvm.PCI_MMIO_HOLE_START);
    if (initramfs_path) |ipath| {
        const ifile = try std.fs.cwd().openFile(ipath, .{});
        defer ifile.close();
        const initrd_size = (try ifile.stat()).size;
        const top = @min(low_end, initrd_addr_max + 1);
        if (initrd_size >= top) return error.OutOfMemory;
        const initrd_gpa = (top - initrd_size) & ~@as(u64, 0xfff);
        if (initrd_gpa < BZIMAGE_LOAD_GPA + @max(payload_size, init_size)) return error.OutOfMemory;
        const dst = mem.slice(initrd_gpa, initrd_size) orelse return error.OutOfMemory;
        try readExactAt(ifile, 0, dst);
        try mem.writeInt(u32, HVM_START_INFO_GPA + 0x218, @intCast(initrd_gpa));
        try mem.writeInt(u32, HVM_START_INFO_GPA + 0x21c, @intCast(initrd_size));
    }

    // Packed 20-byte Linux boot_e820_entry table at boot_params + 0x2d0
    var e820_off: u64 = HVM_START_INFO_GPA + 0x2d0;
    var n_entries: u8 = 0;
    const writeE820 = struct {
        fn w(m: kvm.GuestMem, off: *u64, cnt: *u8, addr: u64, size: u64, etype: u32) !void {
            try m.writeInt(u64, off.*, addr);
            try m.writeInt(u64, off.* + 8, size);
            try m.writeInt(u32, off.* + 16, etype);
            off.* += 20;
            cnt.* += 1;
        }
    }.w;
    try writeE820(mem, &e820_off, &n_entries, 0, 0x9fc00, 1);
    try writeE820(mem, &e820_off, &n_entries, 0x9fc00, 0x60400, 2);
    try writeE820(mem, &e820_off, &n_entries, 0x100000, low_end - 0x100000, 1);
    if (mem.size > kvm.PCI_MMIO_HOLE_START) {
        try writeE820(mem, &e820_off, &n_entries, kvm.PCI_MMIO_HOLE_END, mem.size - kvm.PCI_MMIO_HOLE_START, 1);
    }
    try mem.writeInt(u8, HVM_START_INFO_GPA + 0x1e8, n_entries);

    return .{ .entry_gpa = BZIMAGE_LOAD_GPA, .is_bzimage = true };
}

pub fn loadPvhKernel(
    mem: kvm.GuestMem,
    kernel_path: []const u8,
    initramfs_path: ?[]const u8,
    cmdline: []const u8,
) !BootTarget {
    const file = try std.fs.cwd().openFile(kernel_path, .{});
    defer file.close();
    const file_size = (try file.stat()).size;

    var ehdr: Elf64Ehdr = undefined;
    try readExactAt(file, 0, std.mem.asBytes(&ehdr));
    if (!std.mem.eql(u8, ehdr.e_ident[0..4], "\x7fELF") or ehdr.e_ident[4] != 2) {
        if (file_size >= 0x400) {
            var hdr_buf: [0x400]u8 = undefined;
            try readExactAt(file, 0, &hdr_buf);
            const boot_flag = std.mem.readInt(u16, hdr_buf[0x1fe..][0..2], .little);
            if (boot_flag == 0xAA55 and std.mem.eql(u8, hdr_buf[0x202..][0..4], "HdrS")) {
                return loadBzImageKernel(mem, file, file_size, &hdr_buf, initramfs_path, cmdline);
            }
        }
        return error.InvalidElf;
    }

    var pvh_entry: ?u64 = null;
    var max_kernel_end: u64 = 0x100000;

    for (0..ehdr.e_phnum) |i| {
        var ph: Elf64Phdr = undefined;
        try readExactAt(file, ehdr.e_phoff + i * ehdr.e_phentsize, std.mem.asBytes(&ph));
        if (ph.p_type == 1) { // PT_LOAD
            if (ph.p_filesz > 0) {
                const dst = mem.slice(ph.p_paddr, ph.p_filesz) orelse return error.OutOfMemory;
                try readExactAt(file, ph.p_offset, dst);
            }
            if (ph.p_memsz > ph.p_filesz) {
                try mem.zeroRange(ph.p_paddr + ph.p_filesz, ph.p_memsz - ph.p_filesz);
            }
            const end = ph.p_paddr + ph.p_memsz;
            if (end > max_kernel_end) max_kernel_end = end;
        } else if (ph.p_type == 4 and ph.p_filesz > 0 and ph.p_filesz <= 65536) { // PT_NOTE
            var note_buf: [65536]u8 = undefined;
            const nlen: usize = @intCast(ph.p_filesz);
            try readExactAt(file, ph.p_offset, note_buf[0..nlen]);
            var off: usize = 0;
            while (off + 12 <= nlen) {
                const namesz = std.mem.readInt(u32, note_buf[off..][0..4], .little);
                const descsz = std.mem.readInt(u32, note_buf[off + 4 ..][0..4], .little);
                const ntype = std.mem.readInt(u32, note_buf[off + 8 ..][0..4], .little);
                const name_aligned = (namesz + 3) & ~@as(usize, 3);
                const desc_aligned = (descsz + 3) & ~@as(usize, 3);
                const desc_off = off + 12 + name_aligned;
                if (desc_off + descsz > nlen) break;
                if (ntype == XEN_ELFNOTE_PHYS32_ENTRY and descsz >= 4) {
                    pvh_entry = std.mem.readInt(u32, note_buf[desc_off..][0..4], .little);
                }
                off = desc_off + desc_aligned;
            }
        }
    }

    const entry_gpa = pvh_entry orelse return error.MissingPvhEntry;

    // Write kernel cmdline (null-terminated)
    try mem.writeBytes(CMDLINE_GPA, cmdline);
    try mem.writeInt(u8, CMDLINE_GPA + cmdline.len, 0);

    // Optional initramfs placed page-aligned after kernel
    var nr_modules: u32 = 0;
    if (initramfs_path) |ipath| {
        const ifile = try std.fs.cwd().openFile(ipath, .{});
        defer ifile.close();
        const initrd_size = (try ifile.stat()).size;
        const initrd_gpa = (max_kernel_end + 0x1fffff) & ~@as(u64, 0xfffff);
        const dst = mem.slice(initrd_gpa, initrd_size) orelse return error.OutOfMemory;
        try readExactAt(ifile, 0, dst);
        const mod = HvmModlistEntry{
            .paddr = initrd_gpa,
            .size = initrd_size,
            .cmdline_paddr = 0,
            .reserved = 0,
        };
        try mem.writeBytes(MODLIST_GPA, std.mem.asBytes(&mod));
        nr_modules = 1;
    }

    // E820 memory map (handles both <=3 GiB and >3 GiB split above 4 GiB)
    var entries: [4]HvmMemmapEntry = undefined;
    var n_entries: u32 = 0;
    entries[n_entries] = .{ .addr = 0, .size = 0x9fc00, .entry_type = 1, .reserved = 0 };
    n_entries += 1;
    entries[n_entries] = .{ .addr = 0x9fc00, .size = 0x60400, .entry_type = 2, .reserved = 0 };
    n_entries += 1;
    const low_end = @min(mem.size, kvm.PCI_MMIO_HOLE_START);
    entries[n_entries] = .{ .addr = 0x100000, .size = low_end - 0x100000, .entry_type = 1, .reserved = 0 };
    n_entries += 1;
    if (mem.size > kvm.PCI_MMIO_HOLE_START) {
        entries[n_entries] = .{
            .addr = kvm.PCI_MMIO_HOLE_END,
            .size = mem.size - kvm.PCI_MMIO_HOLE_START,
            .entry_type = 1,
            .reserved = 0,
        };
        n_entries += 1;
    }
    try mem.writeBytes(E820_TABLE_GPA, std.mem.sliceAsBytes(entries[0..n_entries]));

    const start_info = HvmStartInfo{
        .magic = XEN_HVM_START_MAGIC,
        .version = 1,
        .flags = 0,
        .nr_modules = nr_modules,
        .modlist_paddr = if (nr_modules > 0) MODLIST_GPA else 0,
        .cmdline_paddr = CMDLINE_GPA,
        .rsdp_paddr = acpi.ACPI_RSDP_GPA,
        .memmap_paddr = E820_TABLE_GPA,
        .memmap_entries = n_entries,
        .reserved = 0,
    };
    try mem.writeBytes(HVM_START_INFO_GPA, std.mem.asBytes(&start_info));
    return .{ .entry_gpa = entry_gpa, .is_bzimage = false };
}

pub fn configurePvhBsp(vcpu_fd: i32, target: BootTarget) !void {
    var sregs: kvm.KvmSregs = .{};
    _ = try kvm.ioctl(vcpu_fd, kvm.KVM_GET_SREGS, @intFromPtr(&sregs));

    const code_seg = kvm.KvmSegment{
        .base = 0,
        .limit = 0xffff_ffff,
        .selector = 0x08,
        .seg_type = 11,
        .present = 1,
        .dpl = 0,
        .db = 1,
        .s = 1,
        .l = 0,
        .g = 1,
    };
    const data_seg = kvm.KvmSegment{
        .base = 0,
        .limit = 0xffff_ffff,
        .selector = 0x10,
        .seg_type = 3,
        .present = 1,
        .dpl = 0,
        .db = 1,
        .s = 1,
        .l = 0,
        .g = 1,
    };
    sregs.cs = code_seg;
    sregs.ds = data_seg;
    sregs.es = data_seg;
    sregs.fs = data_seg;
    sregs.gs = data_seg;
    sregs.ss = data_seg;
    sregs.cr0 = 0x11; // PE | ET (32-bit flat protected mode, paging off)
    sregs.cr4 = 0;
    sregs.efer = 0;
    _ = try kvm.ioctl(vcpu_fd, kvm.KVM_SET_SREGS, @intFromPtr(&sregs));

    var regs: kvm.KvmRegs = .{
        .rip = target.entry_gpa,
        .rbx = if (target.is_bzimage) 0 else HVM_START_INFO_GPA,
        .rsi = if (target.is_bzimage) HVM_START_INFO_GPA else 0,
        .rflags = 0x2,
    };
    _ = try kvm.ioctl(vcpu_fd, kvm.KVM_SET_REGS, @intFromPtr(&regs));
}
