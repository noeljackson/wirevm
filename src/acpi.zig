const std = @import("std");
const kvm = @import("kvm.zig");

pub const ACPI_RSDP_GPA: u64 = 0xe0000;
const ACPI_XSDT_GPA: u64 = 0xe0040;
const ACPI_FADT_GPA: u64 = 0xe0100;
const ACPI_MADT_GPA: u64 = 0xe0240;
const ACPI_DSDT_GPA: u64 = 0xe0600;

const LAPIC_ADDR: u32 = 0xfee0_0000;
const IOAPIC_ADDR: u32 = 0xfec0_0000;
const COM1_IRQ: u32 = 4;

fn acpiChecksum(mem: kvm.GuestMem, gpa: u64, len: u64) u8 {
    const data = mem.slice(gpa, len) orelse return 0;
    var sum: u8 = 0;
    for (data) |b| sum +%= b;
    return 0 -% sum;
}

fn writeSdtHeader(mem: kvm.GuestMem, gpa: u64, sig: *const [4]u8, len: u32, rev: u8) !void {
    try mem.zeroRange(gpa, len);
    try mem.writeBytes(gpa + 0, sig);
    try mem.writeInt(u32, gpa + 4, len);
    try mem.writeInt(u8, gpa + 8, rev);
    try mem.writeBytes(gpa + 10, "ZIGVMM");
    try mem.writeBytes(gpa + 16, "ZIGVMM00");
    try mem.writeInt(u32, gpa + 24, 1);
    try mem.writeBytes(gpa + 28, "ZIGV");
    try mem.writeInt(u32, gpa + 32, 1);
}

fn emitCom1Aml(mem: kvm.GuestMem, pos: u64) !u64 {
    var p = pos;
    const prefix = [_]u8{ 0x5b, 0x82, 50, 'C', 'O', 'M', '1', 0x08, '_', 'H', 'I', 'D', 0x0c };
    try mem.writeBytes(p, &prefix);
    p += prefix.len;
    try mem.writeInt(u32, p, 0x0105_d041);
    p += 4;
    const mid = [_]u8{
        0x08, '_', 'U', 'I', 'D', 0x0a, 0x00,
        0x08, '_', 'C', 'R', 'S', 0x11, 22,   0x0a, 19,
        0x47, 0x01, 0xf8, 0x03, 0xf8, 0x03, 0x01, 0x08,
        0x89, 0x06, 0x00, 0x03, 0x01,
    };
    try mem.writeBytes(p, &mid);
    p += mid.len;
    try mem.writeInt(u32, p, COM1_IRQ);
    p += 4;
    try mem.writeBytes(p, &[_]u8{ 0x79, 0x00 });
    return p + 2;
}

fn emitVirtioMmioAml(mem: kvm.GuestMem, pos: u64, slot: u32) !u64 {
    var p = pos;
    const mmio_addr: u32 = @intCast(kvm.VIRTIO_MMIO_BASE_GPA + @as(u64, slot) * kvm.VIRTIO_MMIO_STRIDE);
    const irq = kvm.VIRTIO_MMIO_BASE_IRQ + slot;
    const hi: u8 = @intCast('0' + (slot / 10));
    const lo: u8 = @intCast('0' + (slot % 10));
    const hdr = [_]u8{
        0x5b, 0x82, 59, 'V', '0', hi, lo,
        0x08, '_', 'H', 'I', 'D', 0x0d, 'L', 'N', 'R', 'O', '0', '0', '0', '5', 0x00,
        0x08, '_', 'U', 'I', 'D', 0x0a, @intCast(slot),
        0x08, '_', 'C', 'R', 'S', 0x11, 26, 0x0a, 23,
        0x86, 0x09, 0x00, 0x01,
    };
    try mem.writeBytes(p, &hdr);
    p += hdr.len;
    try mem.writeInt(u32, p, mmio_addr);
    p += 4;
    try mem.writeInt(u32, p, @intCast(kvm.VIRTIO_MMIO_STRIDE));
    p += 4;
    try mem.writeBytes(p, &[_]u8{ 0x89, 0x06, 0x00, 0x03, 0x01 });
    p += 5;
    try mem.writeInt(u32, p, irq);
    p += 4;
    try mem.writeBytes(p, &[_]u8{ 0x79, 0x00 });
    return p + 2;
}

pub fn writeAcpiTables(mem: kvm.GuestMem, boot_vcpus: u32, max_vcpus: u32, num_mmio_devs: u32) !void {
    // 1. DSDT (Scope(_SB_) + root Name(_S5_, Package(4){5, 0, 0, 0}) for HW_REDUCED_ACPI S5 poweroff)
    const s5_aml = [_]u8{ 0x08, '_', 'S', '5', '_', 0x12, 0x07, 0x04, 0x0a, 0x05, 0x00, 0x00, 0x00 };
    const dsdt_aml_len: u32 = 7 + 52 + num_mmio_devs * 61 + @as(u32, @intCast(s5_aml.len));
    const dsdt_len: u32 = 36 + dsdt_aml_len;
    try writeSdtHeader(mem, ACPI_DSDT_GPA, "DSDT", dsdt_len, 2);
    var p = ACPI_DSDT_GPA + 36;
    const pkg_len: u32 = 2 + 4 + 52 + num_mmio_devs * 61;
    try mem.writeBytes(p, &[_]u8{
        0x10,
        @intCast(0x40 | (pkg_len & 0x0f)),
        @intCast((pkg_len >> 4) & 0xff),
        '_', 'S', 'B', '_',
    });
    p += 7;
    p = try emitCom1Aml(mem, p);
    for (0..num_mmio_devs) |s| {
        p = try emitVirtioMmioAml(mem, p, @intCast(s));
    }
    try mem.writeBytes(p, &s5_aml);
    try mem.writeInt(u8, ACPI_DSDT_GPA + 9, acpiChecksum(mem, ACPI_DSDT_GPA, dsdt_len));

    // 2. FADT (rev 6, HW_REDUCED_ACPI + SLEEP_CONTROL_REG/SLEEP_STATUS_REG at 0x3c0/0x3c1)
    const fadt_len: u32 = 276;
    try writeSdtHeader(mem, ACPI_FADT_GPA, "FACP", fadt_len, 6);
    try mem.writeInt(u32, ACPI_FADT_GPA + 40, @intCast(ACPI_DSDT_GPA));
    try mem.writeInt(u8, ACPI_FADT_GPA + 45, 1);
    const fadt_flags: u32 = (1 << 0) | (1 << 4) | (1 << 5) | (1 << 10) | (1 << 20);
    try mem.writeInt(u32, ACPI_FADT_GPA + 112, fadt_flags);
    try mem.writeBytes(ACPI_FADT_GPA + 116, &[_]u8{ 1, 8, 0, 1 });
    try mem.writeInt(u64, ACPI_FADT_GPA + 120, 0x64);
    try mem.writeInt(u8, ACPI_FADT_GPA + 128, 0xfe);
    try mem.writeInt(u64, ACPI_FADT_GPA + 140, ACPI_DSDT_GPA);
    // SLEEP_CONTROL_REG (offset 244): SystemIO 8-bit at 0x3c0
    try mem.writeBytes(ACPI_FADT_GPA + 244, &[_]u8{ 1, 8, 0, 1 });
    try mem.writeInt(u64, ACPI_FADT_GPA + 248, 0x3c0);
    // SLEEP_STATUS_REG (offset 256): SystemIO 8-bit at 0x3c1
    try mem.writeBytes(ACPI_FADT_GPA + 256, &[_]u8{ 1, 8, 0, 1 });
    try mem.writeInt(u64, ACPI_FADT_GPA + 260, 0x3c1);
    try mem.writeInt(u8, ACPI_FADT_GPA + 9, acpiChecksum(mem, ACPI_FADT_GPA, fadt_len));

    // 3. MADT
    const total_cpus = @max(boot_vcpus, max_vcpus);
    const madt_len: u32 = 44 + total_cpus * 8 + 12 + 10;
    try writeSdtHeader(mem, ACPI_MADT_GPA, "APIC", madt_len, 4);
    try mem.writeInt(u32, ACPI_MADT_GPA + 36, LAPIC_ADDR);
    try mem.writeInt(u32, ACPI_MADT_GPA + 40, 1);

    var pos = ACPI_MADT_GPA + 44;
    for (0..total_cpus) |cpu| {
        try mem.writeBytes(pos, &[_]u8{ 0, 8, @intCast(cpu), @intCast(cpu) });
        const flags: u32 = if (cpu < boot_vcpus) 1 else 2;
        try mem.writeInt(u32, pos + 4, flags);
        pos += 8;
    }
    try mem.writeBytes(pos, &[_]u8{ 1, 12, 0, 0 });
    try mem.writeInt(u32, pos + 4, IOAPIC_ADDR);
    try mem.writeInt(u32, pos + 8, 0);
    pos += 12;

    try mem.writeBytes(pos, &[_]u8{ 2, 10, 0, 0 });
    try mem.writeInt(u32, pos + 4, 2);
    try mem.writeInt(u16, pos + 8, 0);
    try mem.writeInt(u8, ACPI_MADT_GPA + 9, acpiChecksum(mem, ACPI_MADT_GPA, madt_len));

    // 4. XSDT
    const xsdt_len: u32 = 52;
    try writeSdtHeader(mem, ACPI_XSDT_GPA, "XSDT", xsdt_len, 1);
    try mem.writeInt(u64, ACPI_XSDT_GPA + 36, ACPI_FADT_GPA);
    try mem.writeInt(u64, ACPI_XSDT_GPA + 44, ACPI_MADT_GPA);
    try mem.writeInt(u8, ACPI_XSDT_GPA + 9, acpiChecksum(mem, ACPI_XSDT_GPA, xsdt_len));

    // 5. RSDP v2
    try mem.zeroRange(ACPI_RSDP_GPA, 36);
    try mem.writeBytes(ACPI_RSDP_GPA + 0, "RSD PTR ");
    try mem.writeBytes(ACPI_RSDP_GPA + 9, "ZIGVMM");
    try mem.writeInt(u8, ACPI_RSDP_GPA + 15, 2);
    try mem.writeInt(u32, ACPI_RSDP_GPA + 20, 36);
    try mem.writeInt(u64, ACPI_RSDP_GPA + 24, ACPI_XSDT_GPA);
    try mem.writeInt(u8, ACPI_RSDP_GPA + 8, acpiChecksum(mem, ACPI_RSDP_GPA, 20));
    try mem.writeInt(u8, ACPI_RSDP_GPA + 32, acpiChecksum(mem, ACPI_RSDP_GPA, 36));
}
