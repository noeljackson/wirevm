//! Direct PVH ELF64 + Linux x86 bzImage kernel loader and BSP vCPU initialization.
use crate::acpi;
use crate::kvm::{self, GuestMem, KvmRegs, KvmSegment, KvmSregs};
use crate::sys;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::RawFd;

const CMDLINE_GPA: u64 = 0x2_0000;
const PVH_START_INFO_GPA: u64 = 0x6000;
const PVH_MODLIST_GPA: u64 = 0x7000;
const PVH_MEMMAP_GPA: u64 = 0x7100;
const ZERO_PAGE_GPA: u64 = 0x7000;
const GDT_GPA: u64 = 0x500;
const BZIMAGE_LOAD_GPA: u64 = 0x10_0000;
const XEN_HVM_START_MAGIC: u32 = 0x336e_c578;
const XEN_ELFNOTE_PHYS32_ENTRY: u32 = 18;

#[derive(Clone, Copy, Default)]
pub struct BootTarget {
    pub entry_gpa: u64,
    pub is_bzimage: bool,
}

fn read_file_bytes(path: &str) -> io::Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

pub fn load_pvh_kernel(
    mem: GuestMem,
    kernel_path: &str,
    initramfs_path: Option<&str>,
    cmdline: &str,
) -> io::Result<BootTarget> {
    let kbytes = read_file_bytes(kernel_path)?;
    if kbytes.len() >= 0x250
        && u16::from_le_bytes([kbytes[0x1fe], kbytes[0x1ff]]) == 0xaa55
        && &kbytes[0x202..0x206] == b"HdrS"
    {
        return load_bzimage(mem, &kbytes, initramfs_path, cmdline);
    }

    if kbytes.len() < 64 || &kbytes[0..4] != b"\x7fELF" || kbytes[4] != 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported kernel image"));
    }

    let e_phoff = u64::from_le_bytes(kbytes[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes(kbytes[54..56].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(kbytes[56..58].try_into().unwrap()) as usize;
    let mut entry_gpa = u64::from_le_bytes(kbytes[24..32].try_into().unwrap());
    let mut high_end: u64 = 0x20_0000;

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + 56 > kbytes.len() {
            break;
        }
        let p_type = u32::from_le_bytes(kbytes[off..off + 4].try_into().unwrap());
        let p_offset = u64::from_le_bytes(kbytes[off + 8..off + 16].try_into().unwrap()) as usize;
        let p_paddr = u64::from_le_bytes(kbytes[off + 24..off + 32].try_into().unwrap());
        let p_filesz = u64::from_le_bytes(kbytes[off + 32..off + 40].try_into().unwrap()) as usize;
        let p_memsz = u64::from_le_bytes(kbytes[off + 40..off + 48].try_into().unwrap()) as usize;
        if p_type == 1 && p_memsz > 0 {
            if p_offset + p_filesz <= kbytes.len() {
                mem.write_bytes(p_paddr, &kbytes[p_offset..p_offset + p_filesz])?;
            }
            if p_memsz > p_filesz {
                mem.zero_range(p_paddr + p_filesz as u64, p_memsz - p_filesz)?;
            }
            high_end = high_end.max(p_paddr + p_memsz as u64);
        } else if p_type == 4 && p_offset + p_filesz <= kbytes.len() {
            // PT_NOTE: scan for XEN_ELFNOTE_PHYS32_ENTRY
            let mut noff = p_offset;
            let nend = p_offset + p_filesz;
            while noff + 12 <= nend {
                let namesz = u32::from_le_bytes(kbytes[noff..noff + 4].try_into().unwrap()) as usize;
                let descsz = u32::from_le_bytes(kbytes[noff + 4..noff + 8].try_into().unwrap()) as usize;
                let ntype = u32::from_le_bytes(kbytes[noff + 8..noff + 12].try_into().unwrap());
                let name_a = (namesz + 3) & !3;
                let desc_a = (descsz + 3) & !3;
                if ntype == XEN_ELFNOTE_PHYS32_ENTRY && descsz >= 4 && noff + 12 + name_a + 4 <= nend {
                    entry_gpa = u32::from_le_bytes(kbytes[noff + 12 + name_a..noff + 12 + name_a + 4].try_into().unwrap()) as u64;
                }
                noff += 12 + name_a + desc_a;
            }
        }
    }

    // Write cmdline
    mem.write_bytes(CMDLINE_GPA, cmdline.as_bytes())?;
    mem.write_bytes(CMDLINE_GPA + cmdline.len() as u64, &[0])?;

    // Optional initramfs
    let mut nr_modules: u32 = 0;
    if let Some(ip) = initramfs_path {
        let ibytes = read_file_bytes(ip)?;
        let low_lim = mem.size.min(kvm::PCI_MMIO_HOLE_START);
        let initrd_gpa = ((high_end + 0x10_0000) & !0xfff).min(low_lim.saturating_sub(ibytes.len() as u64) & !0xfff);
        mem.write_bytes(initrd_gpa, &ibytes)?;
        mem.zero_range(PVH_MODLIST_GPA, 32)?;
        mem.write_u64_le(PVH_MODLIST_GPA, initrd_gpa)?;
        mem.write_u64_le(PVH_MODLIST_GPA + 8, ibytes.len() as u64)?;
        nr_modules = 1;
    }

    // PVH memory map
    let low_end = mem.size.min(kvm::PCI_MMIO_HOLE_START);
    let mut mmap_entries: u32 = 0;
    let write_e820 = |idx: u32, addr: u64, sz: u64, ty: u32| -> io::Result<()> {
        let base = PVH_MEMMAP_GPA + (idx as u64) * 24;
        mem.zero_range(base, 24)?;
        mem.write_u64_le(base, addr)?;
        mem.write_u64_le(base + 8, sz)?;
        mem.write_u32_le(base + 16, ty)?;
        Ok(())
    };
    write_e820(mmap_entries, 0, 0x9fc00, 1)?;
    mmap_entries += 1;
    write_e820(mmap_entries, 0x10_0000, low_end.saturating_sub(0x10_0000), 1)?;
    mmap_entries += 1;
    if mem.size > kvm::PCI_MMIO_HOLE_START {
        write_e820(mmap_entries, kvm::PCI_MMIO_HOLE_END, mem.size - kvm::PCI_MMIO_HOLE_START, 1)?;
        mmap_entries += 1;
    }

    // hvm_start_info
    mem.zero_range(PVH_START_INFO_GPA, 64)?;
    mem.write_u32_le(PVH_START_INFO_GPA, XEN_HVM_START_MAGIC)?;
    mem.write_u32_le(PVH_START_INFO_GPA + 4, 1)?; // version = 1
    mem.write_u32_le(PVH_START_INFO_GPA + 12, nr_modules)?;
    mem.write_u64_le(PVH_START_INFO_GPA + 16, PVH_MODLIST_GPA)?;
    mem.write_u64_le(PVH_START_INFO_GPA + 24, CMDLINE_GPA)?;
    mem.write_u64_le(PVH_START_INFO_GPA + 32, acpi::ACPI_RSDP_GPA)?;
    mem.write_u64_le(PVH_START_INFO_GPA + 40, PVH_MEMMAP_GPA)?;
    mem.write_u32_le(PVH_START_INFO_GPA + 48, mmap_entries)?;

    Ok(BootTarget {
        entry_gpa,
        is_bzimage: false,
    })
}

fn load_bzimage(
    mem: GuestMem,
    kbytes: &[u8],
    initramfs_path: Option<&str>,
    cmdline: &str,
) -> io::Result<BootTarget> {
    let mut setup_sects = kbytes[0x1f1] as usize;
    if setup_sects == 0 {
        setup_sects = 4;
    }
    let setup_len = ((setup_sects + 1) * 512).min(kbytes.len());
    let payload = &kbytes[setup_len..];
    mem.write_bytes(BZIMAGE_LOAD_GPA, payload)?;

    mem.write_bytes(CMDLINE_GPA, cmdline.as_bytes())?;
    mem.write_bytes(CMDLINE_GPA + cmdline.len() as u64, &[0])?;

    mem.zero_range(ZERO_PAGE_GPA, 4096)?;
    let hdr_end = (0x202 + kbytes[0x201] as usize).min(setup_len).min(4096);
    if hdr_end > 0x1f1 {
        mem.write_bytes(ZERO_PAGE_GPA + 0x1f1, &kbytes[0x1f1..hdr_end])?;
    }
    mem.write_bytes(ZERO_PAGE_GPA + 0x210, &[0xff])?; // type_of_loader
    mem.write_bytes(ZERO_PAGE_GPA + 0x211, &[0x81])?; // loadflags: LOADED_HIGH | CAN_USE_HEAP
    mem.write_u32_le(ZERO_PAGE_GPA + 0x228, CMDLINE_GPA as u32)?;
    mem.write_u64_le(ZERO_PAGE_GPA + 0x70, acpi::ACPI_RSDP_GPA)?;

    let low_end = mem.size.min(kvm::PCI_MMIO_HOLE_START);
    if let Some(ip) = initramfs_path {
        let ibytes = read_file_bytes(ip)?;
        let initrd_gpa = (low_end.saturating_sub(ibytes.len() as u64) & !0xfff).max(BZIMAGE_LOAD_GPA + payload.len() as u64 + 0x10_0000);
        mem.write_bytes(initrd_gpa, &ibytes)?;
        mem.write_u32_le(ZERO_PAGE_GPA + 0x218, initrd_gpa as u32)?;
        mem.write_u32_le(ZERO_PAGE_GPA + 0x21c, ibytes.len() as u32)?;
    }

    // E820 table in boot_params (offset 0x2d0, count at 0x1e8)
    let mut n_e820: u8 = 0;
    let mut add_e820 = |addr: u64, sz: u64, ty: u32| -> io::Result<()> {
        let base = ZERO_PAGE_GPA + 0x2d0 + (n_e820 as u64) * 20;
        mem.write_u64_le(base, addr)?;
        mem.write_u64_le(base + 8, sz)?;
        mem.write_u32_le(base + 16, ty)?;
        n_e820 += 1;
        Ok(())
    };
    add_e820(0, 0x9fc00, 1)?;
    add_e820(0x10_0000, low_end.saturating_sub(0x10_0000), 1)?;
    if mem.size > kvm::PCI_MMIO_HOLE_START {
        add_e820(kvm::PCI_MMIO_HOLE_END, mem.size - kvm::PCI_MMIO_HOLE_START, 1)?;
    }
    mem.write_bytes(ZERO_PAGE_GPA + 0x1e8, &[n_e820])?;

    Ok(BootTarget {
        entry_gpa: BZIMAGE_LOAD_GPA,
        is_bzimage: true,
    })
}

pub fn configure_pvh_bsp(vcpu_fd: RawFd, target: BootTarget) -> io::Result<()> {
    let mut sregs = KvmSregs::default();
    sys::ioctl(vcpu_fd, kvm::KVM_GET_SREGS, &mut sregs as *mut _ as usize)?;

    let code_seg = KvmSegment {
        base: 0,
        limit: 0xffff_ffff,
        selector: 0x08,
        ty: 0x0b,
        present: 1,
        dpl: 0,
        db: 1,
        s: 1,
        l: 0,
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    };
    let data_seg = KvmSegment {
        selector: 0x10,
        ty: 0x03,
        ..code_seg
    };
    sregs.cs = code_seg;
    sregs.ds = data_seg;
    sregs.es = data_seg;
    sregs.fs = data_seg;
    sregs.gs = data_seg;
    sregs.ss = data_seg;
    sregs.gdt.base = GDT_GPA;
    sregs.gdt.limit = 23;
    sregs.cr0 = 0x1; // Protected mode (PE)
    sregs.cr4 = 0;
    sregs.efer = 0;
    sys::ioctl(vcpu_fd, kvm::KVM_SET_SREGS, &sregs as *const _ as usize)?;

    let regs = KvmRegs {
        rip: target.entry_gpa,
        rflags: 0x2,
        rbx: if target.is_bzimage { 0 } else { PVH_START_INFO_GPA },
        rsi: if target.is_bzimage { ZERO_PAGE_GPA } else { 0 },
        ..Default::default()
    };
    sys::ioctl(vcpu_fd, kvm::KVM_SET_REGS, &regs as *const _ as usize)?;
    Ok(())
}
