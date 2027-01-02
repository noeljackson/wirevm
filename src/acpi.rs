//! Minimal ACPI 6.0 tables (RSDP, XSDT, FADT HW_REDUCED_ACPI with SLEEP_CONTROL_REG, MADT, DSDT).
use crate::kvm::{self, GuestMem};
use std::io;

pub const ACPI_RSDP_GPA: u64 = 0xe0000;
const ACPI_XSDT_GPA: u64 = 0xe0040;
const ACPI_FADT_GPA: u64 = 0xe0100;
const ACPI_MADT_GPA: u64 = 0xe0240;
const ACPI_DSDT_GPA: u64 = 0xe0600;
const LAPIC_ADDR: u32 = 0xfee0_0000;
const IOAPIC_ADDR: u32 = 0xfec0_0000;
const COM1_IRQ: u32 = 4;

fn acpi_checksum(mem: GuestMem, gpa: u64, len: usize) -> u8 {
    let mut buf = vec![0u8; len];
    if !mem.read_bytes(gpa, &mut buf) {
        return 0;
    }
    let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    0u8.wrapping_sub(sum)
}

fn write_sdt_header(mem: GuestMem, gpa: u64, sig: &[u8; 4], len: u32, rev: u8) -> io::Result<()> {
    mem.zero_range(gpa, len as usize)?;
    mem.write_bytes(gpa, sig)?;
    mem.write_u32_le(gpa + 4, len)?;
    mem.write_bytes(gpa + 8, &[rev])?;
    mem.write_bytes(gpa + 10, b"WIREVM")?;
    mem.write_bytes(gpa + 16, b"WIREVM00")?;
    mem.write_u32_le(gpa + 24, 1)?;
    mem.write_bytes(gpa + 28, b"WRVM")?;
    mem.write_u32_le(gpa + 32, 1)?;
    Ok(())
}

fn emit_com1_aml(mem: GuestMem, mut p: u64) -> io::Result<u64> {
    let prefix = [0x5b, 0x82, 50, b'C', b'O', b'M', b'1', 0x08, b'_', b'H', b'I', b'D', 0x0c];
    mem.write_bytes(p, &prefix)?;
    p += prefix.len() as u64;
    mem.write_u32_le(p, 0x0105_d041)?;
    p += 4;
    let mid = [
        0x08, b'_', b'U', b'I', b'D', 0x0a, 0x00, 0x08, b'_', b'C', b'R', b'S', 0x11, 22, 0x0a, 19,
        0x47, 0x01, 0xf8, 0x03, 0xf8, 0x03, 0x01, 0x08, 0x89, 0x06, 0x00, 0x03, 0x01,
    ];
    mem.write_bytes(p, &mid)?;
    p += mid.len() as u64;
    mem.write_u32_le(p, COM1_IRQ)?;
    p += 4;
    mem.write_bytes(p, &[0x79, 0x00])?;
    Ok(p + 2)
}

fn emit_virtio_mmio_aml(mem: GuestMem, mut p: u64, slot: u32) -> io::Result<u64> {
    let d1 = b'0' + ((slot / 10) % 10) as u8;
    let d2 = b'0' + (slot % 10) as u8;
    let mmio_addr = (kvm::VIRTIO_MMIO_BASE_GPA + (slot as u64) * kvm::VIRTIO_MMIO_STRIDE) as u32;
    let irq = kvm::VIRTIO_MMIO_BASE_IRQ + slot;
    let p1 = [
        0x5b, 0x82, 57, b'V', b'M', d1, d2, 0x08, b'_', b'H', b'I', b'D', 0x0d, b'L', b'N', b'R', b'O',
        b'0', b'0', b'0', b'5', 0x00, 0x08, b'_', b'U', b'I', b'D', 0x0a, slot as u8, 0x08, b'_', b'C',
        b'R', b'S', 0x11, 26, 0x0a, 23, 0x86, 0x09, 0x00, 0x01,
    ];
    mem.write_bytes(p, &p1)?;
    p += p1.len() as u64;
    mem.write_u32_le(p, mmio_addr)?;
    p += 4;
    mem.write_u32_le(p, kvm::VIRTIO_MMIO_STRIDE as u32)?;
    p += 4;
    mem.write_bytes(p, &[0x89, 0x06, 0x00, 0x01, 0x01])?;
    p += 5;
    mem.write_u32_le(p, irq)?;
    p += 4;
    mem.write_bytes(p, &[0x79, 0x00])?;
    Ok(p + 2)
}

pub fn write_acpi_tables(mem: GuestMem, num_vcpus: u32, max_vcpus: u32, num_mmio: u32) -> io::Result<()> {
    let mut p = ACPI_DSDT_GPA + 36;
    let s5_pkg = [0x08, b'_', b'S', b'5', b'_', 0x12, 0x06, 0x04, 0x0a, 0x05, 0x00, 0x00, 0x00];
    mem.write_bytes(p, &s5_pkg)?;
    p += s5_pkg.len() as u64;

    let sb_len_pos = p + 1;
    mem.write_bytes(p, &[0x10, 0, 0, b'_', b'S', b'B', b'_'])?;
    p += 7;
    p = emit_com1_aml(mem, p)?;
    for s in 0..num_mmio {
        p = emit_virtio_mmio_aml(mem, p, s)?;
    }
    let sb_len = (p - sb_len_pos) as u32;
    mem.write_bytes(sb_len_pos, &[0x40 | (sb_len & 0x0f) as u8, ((sb_len >> 4) & 0xff) as u8])?;
    let dsdt_len = (p - ACPI_DSDT_GPA) as u32;
    let mut dsdt_body = vec![0u8; (dsdt_len - 36) as usize];
    mem.read_bytes(ACPI_DSDT_GPA + 36, &mut dsdt_body);
    write_sdt_header(mem, ACPI_DSDT_GPA, b"DSDT", dsdt_len, 2)?;
    mem.write_bytes(ACPI_DSDT_GPA + 36, &dsdt_body)?;
    let cs = acpi_checksum(mem, ACPI_DSDT_GPA, dsdt_len as usize);
    mem.write_bytes(ACPI_DSDT_GPA + 9, &[cs])?;

    // FADT (276 bytes, rev 6, HW_REDUCED_ACPI + SLEEP_CONTROL_REG at 0x3c0)
    write_sdt_header(mem, ACPI_FADT_GPA, b"FACP", 276, 6)?;
    mem.write_u32_le(ACPI_FADT_GPA + 40, ACPI_DSDT_GPA as u32)?;
    mem.write_u32_le(ACPI_FADT_GPA + 112, (1 << 20) | (1 << 4) | (1 << 8))?;
    mem.write_u64_le(ACPI_FADT_GPA + 140, ACPI_DSDT_GPA)?;
    mem.write_bytes(ACPI_FADT_GPA + 244, &[1, 8, 0, 1])?;
    mem.write_u64_le(ACPI_FADT_GPA + 248, 0x3c0)?;
    mem.write_bytes(ACPI_FADT_GPA + 256, &[1, 8, 0, 1])?;
    mem.write_u64_le(ACPI_FADT_GPA + 260, 0x3c1)?;
    let fcs = acpi_checksum(mem, ACPI_FADT_GPA, 276);
    mem.write_bytes(ACPI_FADT_GPA + 9, &[fcs])?;

    // MADT
    let total_vcpus = num_vcpus.max(max_vcpus);
    let madt_len = 44 + total_vcpus * 8 + 12 + 10;
    write_sdt_header(mem, ACPI_MADT_GPA, b"APIC", madt_len, 3)?;
    mem.write_u32_le(ACPI_MADT_GPA + 36, LAPIC_ADDR)?;
    mem.write_u32_le(ACPI_MADT_GPA + 40, 1)?;
    let mut mp = ACPI_MADT_GPA + 44;
    for id in 0..total_vcpus {
        let flags: u32 = if id < num_vcpus { 1 } else { 2 };
        mem.write_bytes(mp, &[0, 8, id as u8, id as u8])?;
        mem.write_u32_le(mp + 4, flags)?;
        mp += 8;
    }
    mem.write_bytes(mp, &[1, 12, 0, 0])?;
    mem.write_u32_le(mp + 4, IOAPIC_ADDR)?;
    mem.write_u32_le(mp + 8, 0)?;
    mp += 12;
    mem.write_bytes(mp, &[2, 10, 0, 0])?;
    mem.write_u32_le(mp + 4, 2)?;
    mem.write_u16_le(mp + 8, 0)?;
    let mcs = acpi_checksum(mem, ACPI_MADT_GPA, madt_len as usize);
    mem.write_bytes(ACPI_MADT_GPA + 9, &[mcs])?;

    // XSDT
    write_sdt_header(mem, ACPI_XSDT_GPA, b"XSDT", 52, 1)?;
    mem.write_u64_le(ACPI_XSDT_GPA + 36, ACPI_FADT_GPA)?;
    mem.write_u64_le(ACPI_XSDT_GPA + 44, ACPI_MADT_GPA)?;
    let xcs = acpi_checksum(mem, ACPI_XSDT_GPA, 52);
    mem.write_bytes(ACPI_XSDT_GPA + 9, &[xcs])?;

    // RSDP
    mem.zero_range(ACPI_RSDP_GPA, 36)?;
    mem.write_bytes(ACPI_RSDP_GPA, b"RSD PTR ")?;
    mem.write_bytes(ACPI_RSDP_GPA + 9, b"WIREVM")?;
    mem.write_bytes(ACPI_RSDP_GPA + 15, &[2])?;
    mem.write_u32_le(ACPI_RSDP_GPA + 20, 36)?;
    mem.write_u64_le(ACPI_RSDP_GPA + 24, ACPI_XSDT_GPA)?;
    let rcs1 = acpi_checksum(mem, ACPI_RSDP_GPA, 20);
    mem.write_bytes(ACPI_RSDP_GPA + 8, &[rcs1])?;
    let rcs2 = acpi_checksum(mem, ACPI_RSDP_GPA, 36);
    mem.write_bytes(ACPI_RSDP_GPA + 32, &[rcs2])?;
    Ok(())
}
