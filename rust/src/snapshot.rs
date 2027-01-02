//! Binary ZHV5 snapshot/restore (mmap state load, parallel vCPU restore, sparse slot 0+1 memory-ranges, MADV_WILLNEED).
#![allow(dead_code)]

use crate::kvm::{self, KvmClockData, KvmCpuid2Buf, KvmDirtyLog, KvmMpState, KvmMsrEntry, KvmRegs, KvmSregs};
use crate::sys;
use std::io;
use std::os::fd::RawFd;
use std::sync::Mutex;
use std::sync::atomic::Ordering;

const ZHV5_MAGIC: [u8; 4] = *b"ZHV5";
pub const MAX_SNAP_SLOTS: usize = 16;

const SAVED_MSRS: [u32; 19] = [
    0x10, 0x174, 0x175, 0x176, 0x277, 0x2ff, 0xc000_0081, 0xc000_0082, 0xc000_0083, 0xc000_0084,
    0xc000_0100, 0xc000_0101, 0xc000_0102, 0xc000_0103, 0x4b56_4d00, 0x4b56_4d01, 0x4b56_4d02,
    0x4b56_4d04, 0x4b56_4d05,
];

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct VqSnap {
    pub size: u16,
    pub next_avail: u16,
    pub next_used: u16,
    pub ready: u16,
    pub desc_gpa: u64,
    pub avail_gpa: u64,
    pub used_gpa: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SlotSnap {
    pub device_id: u32,
    pub device_features_sel: u32,
    pub driver_features_sel: u32,
    pub queue_sel: u32,
    pub driver_features: u64,
    pub interrupt_status: u32,
    pub status: u32,
    pub config_gen: u32,
    pub pad: u32,
    pub vqs: [VqSnap; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct BalloonSnap {
    pub num_pages: u32,
    pub actual: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmemSnap {
    pub requested_size: u64,
    pub plugged_size: u64,
    pub plugged_bits: [u8; 256],
}

impl Default for VmemSnap {
    fn default() -> Self {
        Self {
            requested_size: 0,
            plugged_size: 0,
            plugged_bits: [0; 256],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VmStateHeader {
    pub magic: [u8; 4],
    pub num_vcpus: u32,
    pub irqchip_pic0: [u8; 520],
    pub irqchip_pic1: [u8; 520],
    pub irqchip_ioapic: [u8; 520],
    pub pit2: [u8; 112],
    pub clock: KvmClockData,
    pub slots: [SlotSnap; MAX_SNAP_SLOTS],
    pub balloon: BalloonSnap,
    pub vmem: VmemSnap,
}

impl Default for VmStateHeader {
    fn default() -> Self {
        Self {
            magic: ZHV5_MAGIC,
            num_vcpus: 1,
            irqchip_pic0: [0; 520],
            irqchip_pic1: [0; 520],
            irqchip_ioapic: [0; 520],
            pit2: [0; 112],
            clock: KvmClockData::default(),
            slots: [SlotSnap::default(); MAX_SNAP_SLOTS],
            balloon: BalloonSnap::default(),
            vmem: VmemSnap::default(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VcpuSnapshot {
    pub regs: KvmRegs,
    pub sregs: KvmSregs,
    pub lapic: [u8; 1024],
    pub xsave: [u8; 4096],
    pub xcrs: [u8; 392],
    pub mp_state: KvmMpState,
    pub vcpu_events: [u8; 64],
    pub debugregs: [u8; 128],
    pub tsc_khz: u32,
    pub has_cpuid: u32,
    pub cpuid: KvmCpuid2Buf,
    pub msr_vals: [u64; SAVED_MSRS.len()],
}

impl Default for VcpuSnapshot {
    fn default() -> Self {
        Self {
            regs: KvmRegs::default(),
            sregs: KvmSregs::default(),
            lapic: [0; 1024],
            xsave: [0; 4096],
            xcrs: [0; 392],
            mp_state: KvmMpState::default(),
            vcpu_events: [0; 64],
            debugregs: [0; 128],
            tsc_khz: 0,
            has_cpuid: 0,
            cpuid: KvmCpuid2Buf::default(),
            msr_vals: [0; SAVED_MSRS.len()],
        }
    }
}

#[repr(C)]
struct KvmMsrsBuf {
    nmsrs: u32,
    pad: u32,
    entries: [KvmMsrEntry; SAVED_MSRS.len()],
}

pub struct SnapGlobals {
    pub slots: [SlotSnap; MAX_SNAP_SLOTS],
    pub balloon: BalloonSnap,
    pub vmem: VmemSnap,
    pub loaded_hdr: Option<VmStateHeader>,
    pub loaded_vcpus: Vec<VcpuSnapshot>,
    pub last_snap_path: String,
}

pub static G_SNAP: Mutex<SnapGlobals> = Mutex::new(SnapGlobals {
    slots: [SlotSnap {
        device_id: 0,
        device_features_sel: 0,
        driver_features_sel: 0,
        queue_sel: 0,
        driver_features: 0,
        interrupt_status: 0,
        status: 0,
        config_gen: 0,
        pad: 0,
        vqs: [VqSnap {
            size: 0,
            next_avail: 0,
            next_used: 0,
            ready: 0,
            desc_gpa: 0,
            avail_gpa: 0,
            used_gpa: 0,
        }; 3],
    }; MAX_SNAP_SLOTS],
    balloon: BalloonSnap { num_pages: 0, actual: 0 },
    vmem: VmemSnap {
        requested_size: 0,
        plugged_size: 0,
        plugged_bits: [0; 256],
    },
    loaded_hdr: None,
    loaded_vcpus: Vec::new(),
    last_snap_path: String::new(),
});

pub fn clear_snap_slots() {
    let mut g = G_SNAP.lock().unwrap();
    g.slots = [SlotSnap::default(); MAX_SNAP_SLOTS];
    g.balloon = BalloonSnap::default();
    g.vmem = VmemSnap::default();
}

fn capture_hdr(vm_fd: RawFd, num_vcpus: u32) -> VmStateHeader {
    let g = G_SNAP.lock().unwrap();
    let mut hdr = VmStateHeader {
        magic: ZHV5_MAGIC,
        num_vcpus,
        slots: g.slots,
        balloon: g.balloon,
        vmem: g.vmem,
        ..Default::default()
    };
    drop(g);
    hdr.irqchip_pic0[0..4].copy_from_slice(&0u32.to_le_bytes());
    let _ = sys::ioctl_raw(vm_fd, kvm::KVM_GET_IRQCHIP, hdr.irqchip_pic0.as_mut_ptr() as usize);
    hdr.irqchip_pic1[0..4].copy_from_slice(&1u32.to_le_bytes());
    let _ = sys::ioctl_raw(vm_fd, kvm::KVM_GET_IRQCHIP, hdr.irqchip_pic1.as_mut_ptr() as usize);
    hdr.irqchip_ioapic[0..4].copy_from_slice(&2u32.to_le_bytes());
    let _ = sys::ioctl_raw(vm_fd, kvm::KVM_GET_IRQCHIP, hdr.irqchip_ioapic.as_mut_ptr() as usize);
    let _ = sys::ioctl_raw(vm_fd, kvm::KVM_GET_PIT2, hdr.pit2.as_mut_ptr() as usize);
    let _ = sys::ioctl_raw(vm_fd, kvm::KVM_GET_CLOCK, &mut hdr.clock as *mut _ as usize);
    hdr
}

fn capture_vcpu(vcpu_idx: usize) -> VcpuSnapshot {
    let mut vs = VcpuSnapshot::default();
    let vfd = kvm::G_VCPU_FDS[vcpu_idx].load(Ordering::Acquire);
    if vfd >= 0 {
        let _ = sys::ioctl_raw(vfd, kvm::KVM_GET_REGS, &mut vs.regs as *mut _ as usize);
        let _ = sys::ioctl_raw(vfd, kvm::KVM_GET_SREGS, &mut vs.sregs as *mut _ as usize);
        let _ = sys::ioctl_raw(vfd, kvm::KVM_GET_LAPIC, vs.lapic.as_mut_ptr() as usize);
        let _ = sys::ioctl_raw(vfd, kvm::KVM_GET_XSAVE, vs.xsave.as_mut_ptr() as usize);
        let _ = sys::ioctl_raw(vfd, kvm::KVM_GET_XCRS, vs.xcrs.as_mut_ptr() as usize);
        let _ = sys::ioctl_raw(vfd, kvm::KVM_GET_MP_STATE, &mut vs.mp_state as *mut _ as usize);
        let _ = sys::ioctl_raw(vfd, kvm::KVM_GET_VCPU_EVENTS, vs.vcpu_events.as_mut_ptr() as usize);
        let _ = sys::ioctl_raw(vfd, kvm::KVM_GET_DEBUGREGS, vs.debugregs.as_mut_ptr() as usize);
        let tsc = sys::ioctl_raw(vfd, kvm::KVM_GET_TSC_KHZ, 0);
        if tsc > 0 {
            vs.tsc_khz = tsc as u32;
        }
        vs.cpuid.nent = 256;
        if sys::ioctl_raw(vfd, kvm::KVM_GET_CPUID2, &mut vs.cpuid as *mut _ as usize) == 0 {
            vs.has_cpuid = 1;
        }
        let mut msrs = KvmMsrsBuf {
            nmsrs: SAVED_MSRS.len() as u32,
            pad: 0,
            entries: [KvmMsrEntry::default(); SAVED_MSRS.len()],
        };
        for (m, &idx) in SAVED_MSRS.iter().enumerate() {
            msrs.entries[m].index = idx;
        }
        if sys::ioctl_raw(vfd, kvm::KVM_GET_MSRS, &mut msrs as *mut _ as usize) >= 0 {
            for m in 0..SAVED_MSRS.len() {
                vs.msr_vals[m] = msrs.entries[m].data;
            }
        }
    }
    vs
}

fn as_bytes<T>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts(val as *const T as *const u8, size_of::<T>()) }
}

pub fn serialize_state_to_vec(vm_fd: RawFd, num_vcpus: u32) -> Vec<u8> {
    let hdr = capture_hdr(vm_fd, num_vcpus);
    let mut out = Vec::with_capacity(size_of::<VmStateHeader>() + (num_vcpus as usize) * size_of::<VcpuSnapshot>());
    out.extend_from_slice(as_bytes(&hdr));
    for i in 0..num_vcpus as usize {
        let vs = capture_vcpu(i);
        out.extend_from_slice(as_bytes(&vs));
    }
    out
}

pub fn save_state_file(vm_fd: RawFd, num_vcpus: u32, path: &str) -> io::Result<()> {
    let data = serialize_state_to_vec(vm_fd, num_vcpus);
    std::fs::write(path, data)
}

pub fn load_state_from_slice(bytes: &[u8]) -> io::Result<u32> {
    if bytes.len() < size_of::<VmStateHeader>() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "snapshot too small"));
    }
    let mut hdr = VmStateHeader::default();
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), &mut hdr as *mut _ as *mut u8, size_of::<VmStateHeader>());
    }
    if hdr.magic != ZHV5_MAGIC || hdr.num_vcpus == 0 || (hdr.num_vcpus as usize) > kvm::MAX_VCPUS {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid ZHV5 header"));
    }
    let n = hdr.num_vcpus as usize;
    let expected = size_of::<VmStateHeader>() + n * size_of::<VcpuSnapshot>();
    if bytes.len() < expected {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated ZHV5 vcpus"));
    }
    let mut g = G_SNAP.lock().unwrap();
    g.slots = hdr.slots;
    g.balloon = hdr.balloon;
    g.vmem = hdr.vmem;
    g.loaded_hdr = Some(hdr);
    g.loaded_vcpus.clear();
    let cap = g.loaded_vcpus.capacity();
    if cap < n {
        g.loaded_vcpus.reserve(n - cap);
    }
    for i in 0..n {
        let off = size_of::<VmStateHeader>() + i * size_of::<VcpuSnapshot>();
        let mut vs = VcpuSnapshot::default();
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr().add(off), &mut vs as *mut _ as *mut u8, size_of::<VcpuSnapshot>());
        }
        g.loaded_vcpus.push(vs);
    }
    Ok(hdr.num_vcpus)
}

pub fn prewarm_snap_capacity(vcpus: usize) {
    let mut g = G_SNAP.lock().unwrap();
    let cap = g.loaded_vcpus.capacity();
    if cap < vcpus {
        g.loaded_vcpus.reserve(vcpus - cap);
    }
}

pub fn load_state_file(path: &str) -> io::Result<u32> {
    let fd = sys::open_path(path, sys::O_RDONLY | sys::O_CLOEXEC, 0)?;
    // Fast path: 1-3 vCPU snapshots fit in a single stack read (3 syscalls total: openat + read + close).
    let mut stack_buf = [0u8; 65536];
    let mut total = 0usize;
    loop {
        if total == stack_buf.len() {
            break;
        }
        match sys::read_fd(fd, &mut stack_buf[total..]) {
            Ok(0) => {
                sys::close_fd(fd);
                return load_state_from_slice(&stack_buf[..total]);
            }
            Ok(n) => total += n,
            Err(e) => {
                sys::close_fd(fd);
                return Err(e);
            }
        }
    }
    // Larger snapshot (>64 KiB, >3 vCPUs): fall back to mmap.
    let fsize = match sys::file_size(fd) {
        Ok(s) => s as usize,
        Err(e) => {
            sys::close_fd(fd);
            return Err(e);
        }
    };
    if fsize < size_of::<VmStateHeader>() {
        sys::close_fd(fd);
        return Err(io::Error::new(io::ErrorKind::InvalidData, "snapshot file too small"));
    }
    let ptr = match sys::mmap(std::ptr::null_mut(), fsize, sys::PROT_READ, sys::MAP_PRIVATE, fd, 0) {
        Ok(p) => p,
        Err(e) => {
            sys::close_fd(fd);
            return Err(e);
        }
    };
    sys::close_fd(fd);
    let slice = unsafe { std::slice::from_raw_parts(ptr, fsize) };
    let res = load_state_from_slice(slice);
    sys::munmap(ptr, fsize);
    res
}

pub fn apply_vm_state(vm_fd: RawFd) {
    let hdr_opt = G_SNAP.lock().unwrap().loaded_hdr;
    if let Some(hdr) = hdr_opt {
        let _ = sys::ioctl_raw(vm_fd, kvm::KVM_SET_IRQCHIP, hdr.irqchip_pic0.as_ptr() as usize);
        let _ = sys::ioctl_raw(vm_fd, kvm::KVM_SET_IRQCHIP, hdr.irqchip_pic1.as_ptr() as usize);
        let _ = sys::ioctl_raw(vm_fd, kvm::KVM_SET_IRQCHIP, hdr.irqchip_ioapic.as_ptr() as usize);
        let _ = sys::ioctl_raw(vm_fd, kvm::KVM_SET_PIT2, hdr.pit2.as_ptr() as usize);
        let mut clk = hdr.clock;
        clk.flags = 0;
        let _ = sys::ioctl_raw(vm_fd, kvm::KVM_SET_CLOCK, &clk as *const _ as usize);
    }
}

pub fn apply_vcpu_state(vcpu_fd: RawFd, vcpu_id: u32) -> bool {
    let vs = {
        let g = G_SNAP.lock().unwrap();
        match g.loaded_vcpus.get(vcpu_id as usize) {
            Some(v) => *v,
            None => return false,
        }
    };
    let mut cpuid_applied = false;
    if vs.has_cpuid != 0 && vs.cpuid.nent > 0 && vs.cpuid.nent <= 256 {
        if sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_CPUID2, &vs.cpuid as *const _ as usize) == 0 {
            cpuid_applied = true;
        }
    }
    if vs.tsc_khz > 0 {
        let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_TSC_KHZ, vs.tsc_khz as usize);
    }
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_SREGS, &vs.sregs as *const _ as usize);
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_REGS, &vs.regs as *const _ as usize);
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_LAPIC, vs.lapic.as_ptr() as usize);
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_XSAVE, vs.xsave.as_ptr() as usize);
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_XCRS, vs.xcrs.as_ptr() as usize);
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_MP_STATE, &vs.mp_state as *const _ as usize);
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_VCPU_EVENTS, vs.vcpu_events.as_ptr() as usize);
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_DEBUGREGS, vs.debugregs.as_ptr() as usize);
    let mut msrs = KvmMsrsBuf {
        nmsrs: SAVED_MSRS.len() as u32,
        pad: 0,
        entries: [KvmMsrEntry::default(); SAVED_MSRS.len()],
    };
    for (m, &idx) in SAVED_MSRS.iter().enumerate() {
        msrs.entries[m] = KvmMsrEntry {
            index: idx,
            reserved: 0,
            data: vs.msr_vals[m],
        };
    }
    let _ = sys::ioctl_raw(vcpu_fd, kvm::KVM_SET_MSRS, &msrs as *const _ as usize);
    cpuid_applied
}

fn page_is_non_zero(page: &[u8]) -> bool {
    page.chunks_exact(8).any(|c| u64::from_ne_bytes(c.try_into().unwrap()) != 0)
}

fn drain_dirty_slot(vm_fd: RawFd, slot: u32, fd: RawFd, ram: *const u8, base_off: usize, slot_pages: usize, bmap: &mut [u8]) -> bool {
    let blen = (slot_pages + 7) / 8;
    bmap[..blen].fill(0);
    let dlog = KvmDirtyLog {
        slot,
        padding1: 0,
        dirty_bitmap: bmap.as_mut_ptr(),
    };
    if sys::ioctl_raw(vm_fd, kvm::KVM_GET_DIRTY_LOG, &dlog as *const _ as usize) != 0 {
        return false;
    }
    let mut p = 0usize;
    while p < slot_pages {
        if (bmap[p >> 3] & (1u8 << (p & 7))) != 0 {
            let start = p;
            while p < slot_pages && (bmap[p >> 3] & (1u8 << (p & 7))) != 0 {
                p += 1;
            }
            let off = base_off + start * 4096;
            let len = (p - start) * 4096;
            let slice = unsafe { std::slice::from_raw_parts(ram.add(off), len) };
            let _ = sys::pwrite_fd(fd, slice, off as u64);
        } else {
            p += 1;
        }
    }
    true
}

pub fn write_memory_sparse(vm_fd: RawFd, ram: *const u8, ram_size: u64, path: &str) -> io::Result<()> {
    let num_pages = (ram_size / 4096) as usize;
    let low_pages = (num_pages as u64).min(kvm::PCI_MMIO_HOLE_START / 4096) as usize;
    let is_inc = G_SNAP.lock().unwrap().last_snap_path == path;

    if is_inc {
        if let Ok(fd) = sys::open_path(path, sys::O_RDWR | sys::O_CLOEXEC, 0) {
            let mut bmap = vec![0u8; (num_pages + 7) / 8];
            let ok0 = drain_dirty_slot(vm_fd, 0, fd, ram, 0, low_pages, &mut bmap);
            let ok1 = if num_pages > low_pages {
                drain_dirty_slot(vm_fd, 1, fd, ram, low_pages * 4096, num_pages - low_pages, &mut bmap)
            } else {
                true
            };
            sys::close_fd(fd);
            if ok0 && ok1 {
                return Ok(());
            }
        }
    }

    let fd = sys::open_path(path, sys::O_WRONLY | sys::O_CREAT | sys::O_TRUNC | sys::O_CLOEXEC, 0o600)?;
    sys::ftruncate_fd(fd, ram_size)?;
    let mut vec = vec![0u8; num_pages];
    let has_mincore = sys::mincore(ram, ram_size as usize, &mut vec);

    let mut p = 0usize;
    while p < num_pages {
        let res = !has_mincore || (vec[p] & 1) != 0;
        let page = unsafe { std::slice::from_raw_parts(ram.add(p * 4096), 4096) };
        if res && page_is_non_zero(page) {
            let start = p;
            p += 1;
            while p < num_pages {
                let r2 = !has_mincore || (vec[p] & 1) != 0;
                let p2 = unsafe { std::slice::from_raw_parts(ram.add(p * 4096), 4096) };
                if !r2 || !page_is_non_zero(p2) {
                    break;
                }
                p += 1;
            }
            let off = start * 4096;
            let len = (p - start) * 4096;
            let run = unsafe { std::slice::from_raw_parts(ram.add(off), len) };
            sys::pwrite_fd(fd, run, off as u64)?;
        } else {
            p += 1;
        }
    }
    sys::close_fd(fd);

    let mut bmap = vec![0u8; (num_pages + 7) / 8];
    let dlog0 = KvmDirtyLog { slot: 0, padding1: 0, dirty_bitmap: bmap.as_mut_ptr() };
    let _ = sys::ioctl_raw(vm_fd, kvm::KVM_GET_DIRTY_LOG, &dlog0 as *const _ as usize);
    if num_pages > low_pages {
        let dlog1 = KvmDirtyLog { slot: 1, padding1: 0, dirty_bitmap: bmap.as_mut_ptr() };
        let _ = sys::ioctl_raw(vm_fd, kvm::KVM_GET_DIRTY_LOG, &dlog1 as *const _ as usize);
    }
    G_SNAP.lock().unwrap().last_snap_path = path.to_string();
    Ok(())
}

pub fn mmap_memory_cow(path: &str, ram_size: u64, prefault: bool) -> io::Result<*mut u8> {
    mmap_memory_cow_at(std::ptr::null_mut(), path, ram_size, prefault)
}

/// Map snapshot `memory-ranges` CoW, optionally over an existing pre-registered KVM memslot
/// via `MAP_FIXED` to avoid `KVM_SET_USER_MEMORY_REGION` (`synchronize_srcu`).
pub fn mmap_memory_cow_at(target: *mut u8, path: &str, ram_size: u64, prefault: bool) -> io::Result<*mut u8> {
    let fd = sys::open_path(path, sys::O_RDONLY | sys::O_CLOEXEC, 0)?;
    let flags = if target.is_null() {
        sys::MAP_PRIVATE
    } else {
        sys::MAP_PRIVATE | sys::MAP_FIXED
    };
    let ptr = sys::mmap(target, ram_size as usize, sys::PROT_READ | sys::PROT_WRITE, flags, fd, 0);
    sys::close_fd(fd);
    let ptr = ptr?;
    sys::madvise(ptr, ram_size as usize, sys::MADV_DONTDUMP);
    if prefault {
        let window = (ram_size as usize).min(16 * 1024 * 1024);
        if window > 0 {
            sys::madvise(ptr, window, sys::MADV_WILLNEED);
        }
    }
    Ok(ptr)
}
