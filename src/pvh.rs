//! Direct zero-copy PVH ELF64 + Linux x86 bzImage kernel loader and BSP vCPU initialization.
//! Reads kernel segments and initramfs via pread() straight into guest RAM (zero heap copy).
use crate::acpi;
use crate::kvm::{self, GuestMem, KvmRegs, KvmSegment, KvmSregs};
use crate::sys;
use std::io;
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

fn pread_exact(fd: RawFd, dst: &mut [u8], mut off: u64) -> io::Result<()> {
    let mut done = 0usize;
    while done < dst.len() {
        let n = sys::pread_fd(fd, &mut dst[done..], off)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short kernel read"));
        }
        done += n;
        off += n as u64;
    }
    Ok(())
}

fn pread_into_guest(fd: RawFd, mem: GuestMem, gpa: u64, file_off: u64, len: usize) -> io::Result<()> {
    if len == 0 {
        return Ok(());
    }
    let ptr = mem
        .slice_ptr(gpa, len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "guest mem out of bounds"))?;
    let dst = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
    pread_exact(fd, dst, file_off)
}

fn load_initramfs_into_guest(mem: GuestMem, path: &str, min_gpa: u64) -> io::Result<(u64, u64)> {
    let fd = sys::open_path(path, sys::O_RDONLY | sys::O_CLOEXEC, 0)?;
    let fsize = match sys::file_size(fd) {
        Ok(sz) => sz,
        Err(e) => {
            sys::close_fd(fd);
            return Err(e);
        }
    };
    let low_lim = mem.size.min(kvm::PCI_MMIO_HOLE_START);
    let initrd_gpa = (low_lim.saturating_sub(fsize) & !0xfff).max((min_gpa + 0xfff) & !0xfff);
    let res = pread_into_guest(fd, mem, initrd_gpa, 0, fsize as usize);
    sys::close_fd(fd);
    res?;
    Ok((initrd_gpa, fsize))
}

pub fn load_pvh_kernel(
    mem: GuestMem,
    kernel_path: &str,
    initramfs_path: Option<&str>,
    cmdline: &str,
) -> io::Result<BootTarget> {
    let fd = sys::open_path(kernel_path, sys::O_RDONLY | sys::O_CLOEXEC, 0)?;
    let res = load_pvh_kernel_fd(mem, fd, initramfs_path, cmdline);
    sys::close_fd(fd);
    res
}

fn load_pvh_kernel_fd(
    mem: GuestMem,
    fd: RawFd,
    initramfs_path: Option<&str>,
    cmdline: &str,
) -> io::Result<BootTarget> {
    let ksize = sys::file_size(fd)? as usize;
    let mut hdr = [0u8; 4096];
    let hlen = ksize.min(hdr.len());
    pread_exact(fd, &mut hdr[..hlen], 0)?;

    if hlen >= 0x250
        && u16::from_le_bytes([hdr[0x1fe], hdr[0x1ff]]) == 0xaa55
        && &hdr[0x202..0x206] == b"HdrS"
    {
        return load_bzimage_fd(mem, fd, ksize, &hdr[..hlen], initramfs_path, cmdline);
    }

    if hlen < 64 || &hdr[0..4] != b"\x7fELF" || hdr[4] != 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported kernel image"));
    }

    let e_phoff = u64::from_le_bytes(hdr[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes(hdr[54..56].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(hdr[56..58].try_into().unwrap()) as usize;
    let mut entry_gpa = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
    let mut high_end: u64 = 0x20_0000;

    let ph_total = e_phnum.saturating_mul(e_phentsize);
    let mut ph_buf = vec![0u8; ph_total];
    pread_exact(fd, &mut ph_buf, e_phoff as u64)?;

    for i in 0..e_phnum {
        let off = i * e_phentsize;
        if off + 56 > ph_buf.len() {
            break;
        }
        let p_type = u32::from_le_bytes(ph_buf[off..off + 4].try_into().unwrap());
        let p_offset = u64::from_le_bytes(ph_buf[off + 8..off + 16].try_into().unwrap());
        let p_paddr = u64::from_le_bytes(ph_buf[off + 24..off + 32].try_into().unwrap());
        let p_filesz = u64::from_le_bytes(ph_buf[off + 32..off + 40].try_into().unwrap()) as usize;
        let p_memsz = u64::from_le_bytes(ph_buf[off + 40..off + 48].try_into().unwrap()) as usize;
        if p_type == 1 && p_memsz > 0 {
            if (p_offset as usize).saturating_add(p_filesz) <= ksize && p_filesz > 0 {
                pread_into_guest(fd, mem, p_paddr, p_offset, p_filesz)?;
            }
            if p_memsz > p_filesz {
                mem.zero_range(p_paddr + p_filesz as u64, p_memsz - p_filesz)?;
            }
            high_end = high_end.max(p_paddr + p_memsz as u64);
        } else if p_type == 4 && p_filesz > 0 && p_filesz <= 65536 {
            let mut nbuf = vec![0u8; p_filesz];
            if pread_exact(fd, &mut nbuf, p_offset).is_ok() {
                let mut noff = 0usize;
                while noff + 12 <= nbuf.len() {
                    let namesz = u32::from_le_bytes(nbuf[noff..noff + 4].try_into().unwrap()) as usize;
                    let descsz = u32::from_le_bytes(nbuf[noff + 4..noff + 8].try_into().unwrap()) as usize;
                    let ntype = u32::from_le_bytes(nbuf[noff + 8..noff + 12].try_into().unwrap());
                    let name_a = (namesz + 3) & !3;
                    let desc_a = (descsz + 3) & !3;
                    if ntype == XEN_ELFNOTE_PHYS32_ENTRY && descsz >= 4 && noff + 12 + name_a + 4 <= nbuf.len() {
                        entry_gpa = u32::from_le_bytes(nbuf[noff + 12 + name_a..noff + 12 + name_a + 4].try_into().unwrap()) as u64;
                    }
                    noff += 12 + name_a + desc_a;
                }
            }
        }
    }

    mem.write_bytes(CMDLINE_GPA, cmdline.as_bytes())?;
    mem.write_bytes(CMDLINE_GPA + cmdline.len() as u64, &[0])?;

    let mut nr_modules: u32 = 0;
    if let Some(ip) = initramfs_path {
        let (initrd_gpa, initrd_len) = load_initramfs_into_guest(mem, ip, high_end + 0x10_0000)?;
        mem.zero_range(PVH_MODLIST_GPA, 32)?;
        mem.write_u64_le(PVH_MODLIST_GPA, initrd_gpa)?;
        mem.write_u64_le(PVH_MODLIST_GPA + 8, initrd_len)?;
        nr_modules = 1;
    }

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

    mem.zero_range(PVH_START_INFO_GPA, 64)?;
    mem.write_u32_le(PVH_START_INFO_GPA, XEN_HVM_START_MAGIC)?;
    mem.write_u32_le(PVH_START_INFO_GPA + 4, 1)?;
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

fn load_bzimage_fd(
    mem: GuestMem,
    fd: RawFd,
    ksize: usize,
    hdr: &[u8],
    initramfs_path: Option<&str>,
    cmdline: &str,
) -> io::Result<BootTarget> {
    let mut setup_sects = hdr[0x1f1] as usize;
    if setup_sects == 0 {
        setup_sects = 4;
    }
    let setup_len = ((setup_sects + 1) * 512).min(ksize);
    let payload_len = ksize - setup_len;
    // Zero-copy pread straight from bzImage payload into guest RAM at 1 MiB
    pread_into_guest(fd, mem, BZIMAGE_LOAD_GPA, setup_len as u64, payload_len)?;

    mem.write_bytes(CMDLINE_GPA, cmdline.as_bytes())?;
    mem.write_bytes(CMDLINE_GPA + cmdline.len() as u64, &[0])?;

    mem.zero_range(ZERO_PAGE_GPA, 4096)?;
    let hdr_end = (0x202 + hdr[0x201] as usize).min(setup_len).min(hdr.len());
    if hdr_end > 0x1f1 {
        mem.write_bytes(ZERO_PAGE_GPA + 0x1f1, &hdr[0x1f1..hdr_end])?;
    }
    mem.write_bytes(ZERO_PAGE_GPA + 0x210, &[0xff])?;
    mem.write_bytes(ZERO_PAGE_GPA + 0x211, &[0x81])?;
    mem.write_u32_le(ZERO_PAGE_GPA + 0x228, CMDLINE_GPA as u32)?;
    mem.write_u64_le(ZERO_PAGE_GPA + 0x70, acpi::ACPI_RSDP_GPA)?;

    let low_end = mem.size.min(kvm::PCI_MMIO_HOLE_START);
    if let Some(ip) = initramfs_path {
        let (initrd_gpa, initrd_len) =
            load_initramfs_into_guest(mem, ip, BZIMAGE_LOAD_GPA + payload_len as u64 + 0x10_0000)?;
        mem.write_u32_le(ZERO_PAGE_GPA + 0x218, initrd_gpa as u32)?;
        mem.write_u32_le(ZERO_PAGE_GPA + 0x21c, initrd_len as u32)?;
    }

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
    sregs.cr0 = 0x1;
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
