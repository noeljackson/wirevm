//! AMD SEV-SNP KVM UAPI, IGVM v1/v2 parser, guest_memfd, 24-byte MEMORY_MAP, and post-vCPU SNP_LAUNCH_FINISH.
#![allow(dead_code)]

use crate::kvm::{self, GuestMem, KvmRegs, KvmSregs};
use crate::sys;
use std::io;
use std::os::fd::RawFd;

pub const KVM_X86_SNP_VM: usize = 4;
pub const KVM_EXIT_MEMORY_FAULT: u32 = 39;
pub const KVM_CREATE_GUEST_MEMFD: u64 = 0xc020_aed4;
pub const KVM_SET_USER_MEMORY_REGION2: u64 = 0x40a0_ae49;
pub const KVM_SET_MEMORY_ATTRIBUTES: u64 = 0x4020_aed2;
pub const KVM_MEMORY_ENCRYPT_OP: u64 = 0xc008_aeba;
pub const KVM_MEM_GUEST_MEMFD: u32 = 1 << 2;
pub const KVM_MEMORY_ATTRIBUTE_PRIVATE: u64 = 1 << 3;

const KVM_SEV_INIT2: u32 = 22;
const KVM_SEV_SNP_LAUNCH_START: u32 = 100;
const KVM_SEV_SNP_LAUNCH_UPDATE: u32 = 101;
const KVM_SEV_SNP_LAUNCH_FINISH: u32 = 102;

const KVM_SEV_SNP_PAGE_TYPE_NORMAL: u8 = 1;
const KVM_SEV_SNP_PAGE_TYPE_ZERO: u8 = 3;
const KVM_SEV_SNP_PAGE_TYPE_UNMEASURED: u8 = 4;
const KVM_SEV_SNP_PAGE_TYPE_SECRETS: u8 = 5;
const KVM_SEV_SNP_PAGE_TYPE_CPUID: u8 = 6;

const IGVM_VHT_PARAMETER_AREA: u32 = 0x301;
const IGVM_VHT_PAGE_DATA: u32 = 0x302;
const IGVM_VHT_PARAMETER_INSERT: u32 = 0x303;
const IGVM_VHT_VP_CONTEXT: u32 = 0x304;
const IGVM_VHT_MEMORY_MAP: u32 = 0x307;
const IGVM_VHT_VP_COUNT_PARAMETER: u32 = 0x308;

#[repr(C)]
struct KvmCreateGuestMemfd {
    size: u64,
    flags: u64,
    reserved: [u64; 2],
}

#[repr(C)]
struct KvmUserspaceMemoryRegion2 {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
    guest_memfd_offset: u64,
    guest_memfd: u32,
    pad1: u32,
    pad2: [u64; 14],
}

#[repr(C)]
struct KvmMemoryAttributes {
    address: u64,
    size: u64,
    attributes: u64,
    flags: u64,
}

#[repr(C)]
struct KvmSevCmd {
    id: u32,
    pad0: u32,
    data: u64,
    err: u32,
    sev_fd: u32,
}

#[repr(C)]
#[derive(Default)]
struct KvmSevInit {
    vmsa_features: u64,
    flags: u32,
    ghcb_version: u16,
    pad1: u16,
    pad2: [u32; 8],
}

#[repr(C)]
#[derive(Default)]
struct KvmSevSnpLaunchStart {
    policy: u64,
    gosvw: [u8; 16],
    flags: u16,
    pad0: [u8; 6],
    pad1: [u64; 1],
}

#[repr(C)]
struct KvmSevSnpLaunchUpdate {
    gfn_start: u64,
    uaddr: u64,
    len: u64,
    page_type: u8,
    pad0: u8,
    flags: u16,
    pad1: u32,
}

#[repr(C)]
struct KvmSevSnpLaunchFinish {
    id_block_uaddr: u64,
    id_auth_uaddr: u64,
    id_block_en: u8,
    auth_key_en: u8,
    vcek_disabled: u8,
    host_data: [u8; 32],
    pad: [u8; 3],
    flags: u16,
}

pub struct IgvmPage {
    pub gpa: u64,
    pub size: u64,
    pub file_offset: u32,
    pub snp_page_type: u8,
    pub shared: bool,
}

pub struct IgvmParamArea {
    pub index: u32,
    pub size: u64,
    pub gpa: Option<u64>,
    pub mem_map_offset: Option<u32>,
    pub vp_count_offset: Option<u32>,
}

pub struct IgvmParsed {
    pub raw: Vec<u8>,
    pub pages: Vec<IgvmPage>,
    pub params: Vec<IgvmParamArea>,
    pub vmsa_file_offset: Option<u32>,
}

pub fn parse_host_data_hex(hex_str: &str) -> io::Result<[u8; 32]> {
    let b = hex_str.as_bytes();
    if b.len() != 64 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "host_data must be 64 hex chars"));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(b[i * 2])?;
        let lo = hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(c: u8) -> io::Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid hex char")),
    }
}

pub fn parse_igvm_bytes(raw: Vec<u8>) -> io::Result<IgvmParsed> {
    if raw.len() < 32 || &raw[0..4] != b"IGVM" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid IGVM magic"));
    }
    let ver = u32::from_le_bytes(raw[4..8].try_into().unwrap());
    if ver != 1 && ver != 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported IGVM version"));
    }
    let vh_off = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let vh_size = u32::from_le_bytes(raw[12..16].try_into().unwrap()) as usize;
    if vh_off > raw.len() || vh_size > raw.len() - vh_off {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid IGVM variable headers"));
    }

    let mut pages = Vec::new();
    let mut params: Vec<IgvmParamArea> = Vec::new();
    let mut vmsa_file_offset = None;

    let mut off = vh_off;
    let end = vh_off + vh_size;
    while off + 8 <= end {
        let htype = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
        let hlen = u32::from_le_bytes(raw[off + 4..off + 8].try_into().unwrap()) as usize;
        let body_off = off + 8;
        if hlen > end - body_off {
            break;
        }
        let body = &raw[body_off..body_off + hlen];
        match htype {
            IGVM_VHT_PARAMETER_AREA if body.len() >= 16 => {
                let sz = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let idx = u32::from_le_bytes(body[12..16].try_into().unwrap());
                params.push(IgvmParamArea {
                    index: idx,
                    size: sz,
                    gpa: None,
                    mem_map_offset: None,
                    vp_count_offset: None,
                });
            }
            IGVM_VHT_PAGE_DATA if body.len() >= 24 => {
                let gpa = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let flags = u32::from_le_bytes(body[12..16].try_into().unwrap());
                let dtype = u16::from_le_bytes(body[16..18].try_into().unwrap());
                let foff = u32::from_le_bytes(body[20..24].try_into().unwrap());
                let psize = if (flags & 1) != 0 { 2 * 1024 * 1024 } else { 4096 };
                let snp_type = if (flags & 2) != 0 {
                    KVM_SEV_SNP_PAGE_TYPE_UNMEASURED
                } else {
                    match dtype {
                        1 => KVM_SEV_SNP_PAGE_TYPE_SECRETS,
                        2 | 3 => KVM_SEV_SNP_PAGE_TYPE_CPUID,
                        _ => if foff == 0 { KVM_SEV_SNP_PAGE_TYPE_ZERO } else { KVM_SEV_SNP_PAGE_TYPE_NORMAL },
                    }
                };
                pages.push(IgvmPage {
                    gpa,
                    size: psize,
                    file_offset: foff,
                    snp_page_type: snp_type,
                    shared: (flags & 4) != 0,
                });
            }
            IGVM_VHT_PARAMETER_INSERT if body.len() >= 16 => {
                let gpa = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let idx = u32::from_le_bytes(body[8..12].try_into().unwrap());
                for p in &mut params {
                    if p.index == idx {
                        p.gpa = Some(gpa);
                    }
                }
            }
            IGVM_VHT_VP_CONTEXT if body.len() >= 20 => {
                let foff = u32::from_le_bytes(body[12..16].try_into().unwrap());
                let vp_idx = u16::from_le_bytes(body[16..18].try_into().unwrap());
                if vp_idx == 0 {
                    vmsa_file_offset = Some(foff);
                }
            }
            IGVM_VHT_MEMORY_MAP if body.len() >= 8 => {
                let idx = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let boff = u32::from_le_bytes(body[4..8].try_into().unwrap());
                for p in &mut params {
                    if p.index == idx {
                        p.mem_map_offset = Some(boff);
                    }
                }
            }
            IGVM_VHT_VP_COUNT_PARAMETER if body.len() >= 8 => {
                let idx = u32::from_le_bytes(body[0..4].try_into().unwrap());
                let boff = u32::from_le_bytes(body[4..8].try_into().unwrap());
                for p in &mut params {
                    if p.index == idx {
                        p.vp_count_offset = Some(boff);
                    }
                }
            }
            _ => {}
        }
        off = body_off + ((hlen + 7) & !7);
    }

    Ok(IgvmParsed {
        raw,
        pages,
        params,
        vmsa_file_offset,
    })
}

pub fn set_memory_private(vm_fd: RawFd, gpa: u64, size: u64, private: bool) -> io::Result<()> {
    let attr = KvmMemoryAttributes {
        address: gpa,
        size,
        attributes: if private { KVM_MEMORY_ATTRIBUTE_PRIVATE } else { 0 },
        flags: 0,
    };
    sys::ioctl(vm_fd, KVM_SET_MEMORY_ATTRIBUTES, &attr as *const _ as usize)?;
    Ok(())
}

pub fn register_snp_guest_memory(vm_fd: RawFd, ram_ptr: *mut u8, mem_size: u64) -> io::Result<RawFd> {
    let mut gmf = KvmCreateGuestMemfd {
        size: mem_size,
        flags: 0,
        reserved: [0; 2],
    };
    let gmem_fd = sys::ioctl(vm_fd, KVM_CREATE_GUEST_MEMFD, &mut gmf as *mut _ as usize)? as RawFd;
    let low = mem_size.min(kvm::PCI_MMIO_HOLE_START);
    let r0 = KvmUserspaceMemoryRegion2 {
        slot: 0,
        flags: KVM_MEM_GUEST_MEMFD,
        guest_phys_addr: 0,
        memory_size: low,
        userspace_addr: ram_ptr as u64,
        guest_memfd_offset: 0,
        guest_memfd: gmem_fd as u32,
        pad1: 0,
        pad2: [0; 14],
    };
    sys::ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION2, &r0 as *const _ as usize)?;
    set_memory_private(vm_fd, 0, low, true)?;
    if mem_size > kvm::PCI_MMIO_HOLE_START {
        let high = mem_size - kvm::PCI_MMIO_HOLE_START;
        let r1 = KvmUserspaceMemoryRegion2 {
            slot: 1,
            flags: KVM_MEM_GUEST_MEMFD,
            guest_phys_addr: kvm::PCI_MMIO_HOLE_END,
            memory_size: high,
            userspace_addr: ram_ptr as u64 + low,
            guest_memfd_offset: low,
            guest_memfd: gmem_fd as u32,
            pad1: 0,
            pad2: [0; 14],
        };
        sys::ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION2, &r1 as *const _ as usize)?;
        set_memory_private(vm_fd, kvm::PCI_MMIO_HOLE_END, high, true)?;
    }
    Ok(gmem_fd)
}

fn sev_cmd(vm_fd: RawFd, sev_fd: RawFd, id: u32, data_ptr: u64) -> io::Result<()> {
    let mut cmd = KvmSevCmd {
        id,
        pad0: 0,
        data: data_ptr,
        err: 0,
        sev_fd: sev_fd as u32,
    };
    sys::ioctl(vm_fd, KVM_MEMORY_ENCRYPT_OP, &mut cmd as *mut _ as usize)?;
    if cmd.err != 0 {
        return Err(io::Error::new(io::ErrorKind::Other, format!("SEV firmware error {}", cmd.err)));
    }
    Ok(())
}

pub fn begin_sev_snp_launch(vm_fd: RawFd, mem: GuestMem, igvm: &IgvmParsed, num_vcpus: u32) -> io::Result<RawFd> {
    let sev_fd = sys::open_path("/dev/sev", sys::O_RDWR | sys::O_CLOEXEC, 0)?;
    let init2 = KvmSevInit::default();
    sev_cmd(vm_fd, sev_fd, KVM_SEV_INIT2, &init2 as *const _ as u64)?;
    let start = KvmSevSnpLaunchStart {
        policy: 0x30000,
        ..Default::default()
    };
    sev_cmd(vm_fd, sev_fd, KVM_SEV_SNP_LAUNCH_START, &start as *const _ as u64)?;

    for p in &igvm.params {
        let Some(gpa) = p.gpa else { continue };
        let Some(ptr) = mem.slice_ptr(gpa, p.size as usize) else { continue };
        let mut buf = vec![0u8; p.size as usize];
        if let Some(voff) = p.vp_count_offset {
            if (voff as usize) + 4 <= buf.len() {
                buf[voff as usize..voff as usize + 4].copy_from_slice(&num_vcpus.to_le_bytes());
            }
        }
        if let Some(moff) = p.mem_map_offset {
            let m = moff as usize;
            let low_end = mem.size.min(kvm::PCI_MMIO_HOLE_START);
            if m + 24 <= buf.len() {
                buf[m..m + 8].copy_from_slice(&0u64.to_le_bytes());
                buf[m + 8..m + 16].copy_from_slice(&(low_end / 4096).to_le_bytes());
            }
            if mem.size > kvm::PCI_MMIO_HOLE_START && m + 48 <= buf.len() {
                buf[m + 24..m + 32].copy_from_slice(&(kvm::PCI_MMIO_HOLE_END / 4096).to_le_bytes());
                buf[m + 32..m + 40].copy_from_slice(&((mem.size - kvm::PCI_MMIO_HOLE_START) / 4096).to_le_bytes());
            }
        }
        let _ = mem.write_bytes(gpa, &buf);
        let upd = KvmSevSnpLaunchUpdate {
            gfn_start: gpa / 4096,
            uaddr: ptr as u64,
            len: p.size,
            page_type: KVM_SEV_SNP_PAGE_TYPE_UNMEASURED,
            pad0: 0,
            flags: 0,
            pad1: 0,
        };
        sev_cmd(vm_fd, sev_fd, KVM_SEV_SNP_LAUNCH_UPDATE, &upd as *const _ as u64)?;
    }

    for pg in &igvm.pages {
        if pg.shared {
            let _ = set_memory_private(vm_fd, pg.gpa, pg.size, false);
            continue;
        }
        let Some(ptr) = mem.slice_ptr(pg.gpa, pg.size as usize) else { continue };
        let foff = pg.file_offset as usize;
        if foff > 0 && foff + (pg.size as usize) <= igvm.raw.len() {
            let _ = mem.write_bytes(pg.gpa, &igvm.raw[foff..foff + pg.size as usize]);
        } else {
            let _ = mem.zero_range(pg.gpa, pg.size as usize);
        }
        let upd = KvmSevSnpLaunchUpdate {
            gfn_start: pg.gpa / 4096,
            uaddr: ptr as u64,
            len: pg.size,
            page_type: pg.snp_page_type,
            pad0: 0,
            flags: 0,
            pad1: 0,
        };
        sev_cmd(vm_fd, sev_fd, KVM_SEV_SNP_LAUNCH_UPDATE, &upd as *const _ as u64)?;
    }
    Ok(sev_fd)
}

pub fn apply_vp_context(vcpu_fd: RawFd, igvm: &IgvmParsed) {
    let Some(foff) = igvm.vmsa_file_offset else { return };
    let off = foff as usize;
    if off + 0x200 > igvm.raw.len() {
        return;
    }
    let vmsa = &igvm.raw[off..off + 0x200];
    let mut regs = KvmRegs::default();
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_GET_REGS, &mut regs as *mut _ as usize);
    regs.rip = u64::from_le_bytes(vmsa[0x178..0x180].try_into().unwrap());
    regs.rsp = u64::from_le_bytes(vmsa[0x1d8..0x1e0].try_into().unwrap());
    regs.rflags = u64::from_le_bytes(vmsa[0x170..0x178].try_into().unwrap()).max(0x2);
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_REGS, &regs as *const _ as usize);

    let mut sregs = KvmSregs::default();
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_GET_SREGS, &mut sregs as *mut _ as usize);
    let efer = u64::from_le_bytes(vmsa[0x0d0..0x0d8].try_into().unwrap());
    let cr4 = u64::from_le_bytes(vmsa[0x148..0x150].try_into().unwrap());
    let cr3 = u64::from_le_bytes(vmsa[0x150..0x158].try_into().unwrap());
    let cr0 = u64::from_le_bytes(vmsa[0x158..0x160].try_into().unwrap());
    if cr0 != 0 { sregs.cr0 = cr0; }
    if cr3 != 0 { sregs.cr3 = cr3; }
    if cr4 != 0 { sregs.cr4 = cr4; }
    if efer != 0 { sregs.efer = efer; }
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_SREGS, &sregs as *const _ as usize);
}

pub fn finish_sev_snp_launch(vm_fd: RawFd, sev_fd: RawFd, host_data: [u8; 32]) -> io::Result<()> {
    let fin = KvmSevSnpLaunchFinish {
        id_block_uaddr: 0,
        id_auth_uaddr: 0,
        id_block_en: 0,
        auth_key_en: 0,
        vcek_disabled: 0,
        host_data,
        pad: [0; 3],
        flags: 0,
    };
    let res = sev_cmd(vm_fd, sev_fd, KVM_SEV_SNP_LAUNCH_FINISH, &fin as *const _ as u64);
    sys::close_fd(sev_fd);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sev_snp_uapi_sizes() {
        assert_eq!(size_of::<KvmCreateGuestMemfd>(), 32);
        assert_eq!(size_of::<KvmUserspaceMemoryRegion2>(), 160);
        assert_eq!(size_of::<KvmMemoryAttributes>(), 32);
        assert_eq!(size_of::<KvmSevCmd>(), 24);
        assert_eq!(size_of::<KvmSevInit>(), 48);
        assert_eq!(size_of::<KvmSevSnpLaunchStart>(), 40);
        assert_eq!(size_of::<KvmSevSnpLaunchUpdate>(), 32);
        assert_eq!(size_of::<KvmSevSnpLaunchFinish>(), 56);
    }
}
