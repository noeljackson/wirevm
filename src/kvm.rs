//! Linux KVM UAPI bindings, safe GuestMem abstraction, CPUID, and vCPU pause/shutdown synchronization.
#![allow(dead_code)]

use crate::sys;
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, Ordering};

pub const KVM_CREATE_VM: u64 = 0xae01;
pub const KVM_GET_VCPU_MMAP_SIZE: u64 = 0xae04;
pub const KVM_GET_SUPPORTED_CPUID: u64 = 0xc008_ae05;
pub const KVM_CREATE_VCPU: u64 = 0xae41;
pub const KVM_GET_DIRTY_LOG: u64 = 0x4010_ae42;
pub const KVM_SET_USER_MEMORY_REGION: u64 = 0x4020_ae46;
pub const KVM_SET_TSS_ADDR: u64 = 0xae47;
pub const KVM_SET_IDENTITY_MAP_ADDR: u64 = 0x4008_ae48;
pub const KVM_CREATE_IRQCHIP: u64 = 0xae60;
pub const KVM_IRQ_LINE: u64 = 0x4008_ae61;
pub const KVM_GET_IRQCHIP: u64 = 0xc208_ae62;
pub const KVM_SET_IRQCHIP: u64 = 0x8208_ae63;
pub const KVM_CREATE_PIT2: u64 = 0x4040_ae77;
pub const KVM_GET_PIT2: u64 = 0x8070_ae9f;
pub const KVM_SET_PIT2: u64 = 0x4070_aea0;
pub const KVM_IRQFD: u64 = 0x4020_ae76;
pub const KVM_IOEVENTFD: u64 = 0x4040_ae79;
pub const KVM_SET_CLOCK: u64 = 0x4030_ae7b;
pub const KVM_GET_CLOCK: u64 = 0x8030_ae7c;
pub const KVM_RUN: u64 = 0xae80;
pub const KVM_GET_REGS: u64 = 0x8090_ae81;
pub const KVM_SET_REGS: u64 = 0x4090_ae82;
pub const KVM_GET_SREGS: u64 = 0x8138_ae83;
pub const KVM_SET_SREGS: u64 = 0x4138_ae84;
pub const KVM_GET_MSRS: u64 = 0xc008_ae88;
pub const KVM_SET_MSRS: u64 = 0x4008_ae89;
pub const KVM_GET_LAPIC: u64 = 0x8400_ae8e;
pub const KVM_SET_LAPIC: u64 = 0x4400_ae8f;
pub const KVM_SET_CPUID2: u64 = 0x4008_ae90;
pub const KVM_GET_CPUID2: u64 = 0xc008_ae91;
pub const KVM_GET_MP_STATE: u64 = 0x8004_ae98;
pub const KVM_SET_MP_STATE: u64 = 0x4004_ae99;
pub const KVM_GET_VCPU_EVENTS: u64 = 0x8040_ae9f;
pub const KVM_SET_VCPU_EVENTS: u64 = 0x4040_aea0;
pub const KVM_GET_DEBUGREGS: u64 = 0x8080_aea1;
pub const KVM_SET_DEBUGREGS: u64 = 0x4080_aea2;
pub const KVM_SET_TSC_KHZ: u64 = 0xaea2;
pub const KVM_GET_TSC_KHZ: u64 = 0xaea3;
pub const KVM_GET_XSAVE: u64 = 0x9000_aea4;
pub const KVM_SET_XSAVE: u64 = 0x5000_aea5;
pub const KVM_GET_XCRS: u64 = 0x8188_aea6;
pub const KVM_SET_XCRS: u64 = 0x4188_aea7;

pub const KVM_MEM_LOG_DIRTY_PAGES: u32 = 1;
pub const KVM_IOEVENTFD_FLAG_DATAMATCH: u32 = 1 << 0;
pub const KVM_IOEVENTFD_FLAG_DEASSIGN: u32 = 1 << 2;

pub const KVM_EXIT_IO: u32 = 2;
pub const KVM_EXIT_HLT: u32 = 5;
pub const KVM_EXIT_MMIO: u32 = 6;
pub const KVM_EXIT_SHUTDOWN: u32 = 8;
pub const KVM_EXIT_IO_IN: u8 = 0;
pub const KVM_EXIT_IO_OUT: u8 = 1;

pub const PCI_MMIO_HOLE_START: u64 = 0xc000_0000;
pub const PCI_MMIO_HOLE_END: u64 = 0x1_0000_0000;
pub const PCI_MMIO_HOLE_SIZE: u64 = PCI_MMIO_HOLE_END - PCI_MMIO_HOLE_START;

pub const VIRTIO_MMIO_BASE_GPA: u64 = 0xd000_0000;
pub const VIRTIO_MMIO_STRIDE: u64 = 0x1000;
pub const VIRTIO_MMIO_BASE_IRQ: u32 = 5;

pub const MAX_VCPUS: usize = 128;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmUserspaceMemoryRegion {
    pub slot: u32,
    pub flags: u32,
    pub guest_phys_addr: u64,
    pub memory_size: u64,
    pub userspace_addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmPitConfig {
    pub flags: u32,
    pub pad: [u32; 15],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmSegment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub ty: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
    pub padding: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmDtable {
    pub base: u64,
    pub limit: u16,
    pub padding: [u16; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmSregs {
    pub cs: KvmSegment,
    pub ds: KvmSegment,
    pub es: KvmSegment,
    pub fs: KvmSegment,
    pub gs: KvmSegment,
    pub ss: KvmSegment,
    pub tr: KvmSegment,
    pub ldt: KvmSegment,
    pub gdt: KvmDtable,
    pub idt: KvmDtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmCpuidEntry2 {
    pub function: u32,
    pub index: u32,
    pub flags: u32,
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
    pub padding: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmCpuid2Buf {
    pub nent: u32,
    pub padding: u32,
    pub entries: [KvmCpuidEntry2; 256],
}

impl Default for KvmCpuid2Buf {
    fn default() -> Self {
        Self {
            nent: 0,
            padding: 0,
            entries: [KvmCpuidEntry2::default(); 256],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmIrqLevel {
    pub irq: u32,
    pub level: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmIoeventfd {
    pub datamatch: u64,
    pub addr: u64,
    pub len: u32,
    pub fd: i32,
    pub flags: u32,
    pub pad: [u8; 36],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmIrqfd {
    pub fd: u32,
    pub gsi: u32,
    pub flags: u32,
    pub resamplefd: u32,
    pub pad: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmMsrEntry {
    pub index: u32,
    pub reserved: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmClockData {
    pub clock: u64,
    pub flags: u32,
    pub pad0: u32,
    pub realtime: u64,
    pub host_tsc: u64,
    pub pad: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct KvmMpState {
    pub mp_state: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct KvmDirtyLog {
    pub slot: u32,
    pub padding1: u32,
    pub dirty_bitmap: *mut u8,
}

/// Safe checked guest-RAM handle (enforces PCI hole and exact bounds on every access).
#[derive(Clone, Copy)]
pub struct GuestMem {
    pub base: *mut u8,
    pub size: u64,
}

unsafe impl Send for GuestMem {}
unsafe impl Sync for GuestMem {}

impl GuestMem {
    #[inline]
    pub fn gpa_to_off(&self, gpa: u64, len: u64) -> Option<usize> {
        if len > self.size {
            return None;
        }
        if gpa > u64::MAX - len {
            return None;
        }
        if gpa >= PCI_MMIO_HOLE_START && gpa < PCI_MMIO_HOLE_END {
            return None;
        }
        if gpa < PCI_MMIO_HOLE_START && gpa + len > PCI_MMIO_HOLE_START {
            return None;
        }
        let off = if gpa >= PCI_MMIO_HOLE_END {
            gpa - PCI_MMIO_HOLE_SIZE
        } else {
            gpa
        };
        if off > self.size || len > self.size - off {
            return None;
        }
        Some(off as usize)
    }

    #[inline]
    pub fn slice_ptr(&self, gpa: u64, len: usize) -> Option<*mut u8> {
        let off = self.gpa_to_off(gpa, len as u64)?;
        Some(unsafe { self.base.add(off) })
    }

    #[inline]
    pub fn read_bytes(&self, gpa: u64, dst: &mut [u8]) -> bool {
        let Some(ptr) = self.slice_ptr(gpa, dst.len()) else { return false };
        unsafe { std::ptr::copy_nonoverlapping(ptr, dst.as_mut_ptr(), dst.len()) };
        true
    }

    #[inline]
    pub fn write_bytes(&self, gpa: u64, src: &[u8]) -> io::Result<()> {
        let ptr = self
            .slice_ptr(gpa, src.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "guest mem out of bounds"))?;
        unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), ptr, src.len()) };
        Ok(())
    }

    #[inline]
    pub fn zero_range(&self, gpa: u64, len: usize) -> io::Result<()> {
        let ptr = self
            .slice_ptr(gpa, len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "guest mem out of bounds"))?;
        unsafe { std::ptr::write_bytes(ptr, 0, len) };
        Ok(())
    }

    #[inline]
    pub fn read_u16_le(&self, gpa: u64) -> Option<u16> {
        let mut b = [0u8; 2];
        if self.read_bytes(gpa, &mut b) {
            Some(u16::from_le_bytes(b))
        } else {
            None
        }
    }

    #[inline]
    pub fn write_u16_le(&self, gpa: u64, v: u16) -> io::Result<()> {
        self.write_bytes(gpa, &v.to_le_bytes())
    }

    #[inline]
    pub fn read_u32_le(&self, gpa: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        if self.read_bytes(gpa, &mut b) {
            Some(u32::from_le_bytes(b))
        } else {
            None
        }
    }

    #[inline]
    pub fn write_u32_le(&self, gpa: u64, v: u32) -> io::Result<()> {
        self.write_bytes(gpa, &v.to_le_bytes())
    }

    #[inline]
    pub fn read_u64_le(&self, gpa: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        if self.read_bytes(gpa, &mut b) {
            Some(u64::from_le_bytes(b))
        } else {
            None
        }
    }

    #[inline]
    pub fn write_u64_le(&self, gpa: u64, v: u64) -> io::Result<()> {
        self.write_bytes(gpa, &v.to_le_bytes())
    }
}

pub fn init_vm_x86(vm_fd: RawFd) -> io::Result<()> {
    let mut id_addr: u64 = 0xfffb_c000;
    sys::ioctl(vm_fd, KVM_SET_IDENTITY_MAP_ADDR, &mut id_addr as *mut u64 as usize)?;
    sys::ioctl(vm_fd, KVM_SET_TSS_ADDR, 0xfffb_d000)?;
    sys::ioctl(vm_fd, KVM_CREATE_IRQCHIP, 0)?;
    let pit = KvmPitConfig { flags: 1, pad: [0; 15] };
    sys::ioctl(vm_fd, KVM_CREATE_PIT2, &pit as *const _ as usize)?;
    Ok(())
}

pub fn register_guest_memory(vm_fd: RawFd, ram: *mut u8, mem_size: u64, log_dirty: bool) -> io::Result<()> {
    let flags = if log_dirty { KVM_MEM_LOG_DIRTY_PAGES } else { 0 };
    if mem_size <= PCI_MMIO_HOLE_START {
        let reg = KvmUserspaceMemoryRegion {
            slot: 0,
            flags,
            guest_phys_addr: 0,
            memory_size: mem_size,
            userspace_addr: ram as u64,
        };
        sys::ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &reg as *const _ as usize)?;
    } else {
        let reg0 = KvmUserspaceMemoryRegion {
            slot: 0,
            flags,
            guest_phys_addr: 0,
            memory_size: PCI_MMIO_HOLE_START,
            userspace_addr: ram as u64,
        };
        sys::ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &reg0 as *const _ as usize)?;
        let reg1 = KvmUserspaceMemoryRegion {
            slot: 1,
            flags,
            guest_phys_addr: PCI_MMIO_HOLE_END,
            memory_size: mem_size - PCI_MMIO_HOLE_START,
            userspace_addr: ram as u64 + PCI_MMIO_HOLE_START,
        };
        sys::ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &reg1 as *const _ as usize)?;
    }
    Ok(())
}

pub fn unregister_guest_memory(vm_fd: RawFd, mem_size: u64) {
    let reg0 = KvmUserspaceMemoryRegion {
        slot: 0,
        flags: 0,
        guest_phys_addr: 0,
        memory_size: 0,
        userspace_addr: 0,
    };
    let _ = sys::ioctl_raw(vm_fd, KVM_SET_USER_MEMORY_REGION, &reg0 as *const _ as usize);
    if mem_size > PCI_MMIO_HOLE_START {
        let reg1 = KvmUserspaceMemoryRegion {
            slot: 1,
            flags: 0,
            guest_phys_addr: PCI_MMIO_HOLE_END,
            memory_size: 0,
            userspace_addr: 0,
        };
        let _ = sys::ioctl_raw(vm_fd, KVM_SET_USER_MEMORY_REGION, &reg1 as *const _ as usize);
    }
}

pub fn setup_cpuid(kvm_fd: RawFd, vcpu_fd: RawFd, vcpu_id: u32, num_vcpus: u32, nested: bool) -> io::Result<()> {
    let mut cpuid = KvmCpuid2Buf {
        nent: 256,
        ..Default::default()
    };
    sys::ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, &mut cpuid as *mut _ as usize)?;
    let n = (cpuid.nent as usize).min(256);
    for e in &mut cpuid.entries[..n] {
        if e.function == 1 {
            e.ebx = (e.ebx & 0x0000_ffff) | ((num_vcpus & 0xff) << 16) | ((vcpu_id & 0xff) << 24);
            e.ecx |= 1 << 31; // Hypervisor present
            if !nested {
                e.ecx &= !(1u32 << 5); // Hide Intel VMX
            }
        } else if e.function == 0x8000_0001 {
            if !nested {
                e.ecx &= !(1u32 << 2); // Hide AMD SVM
            }
        } else if e.function == 0xb || e.function == 0x1f {
            e.edx = vcpu_id;
        }
    }
    sys::ioctl(vcpu_fd, KVM_SET_CPUID2, &cpuid as *const _ as usize)?;
    Ok(())
}

pub fn raise_irq_pulse(vm_fd: RawFd, irq: u32) {
    let mut lvl = KvmIrqLevel { irq, level: 1 };
    let _ = sys::ioctl_raw(vm_fd, KVM_IRQ_LINE, &lvl as *const _ as usize);
    lvl.level = 0;
    let _ = sys::ioctl_raw(vm_fd, KVM_IRQ_LINE, &lvl as *const _ as usize);
}

// Per-VM vCPU synchronization & telemetry
pub static G_VCPU_TIDS: [AtomicI32; MAX_VCPUS] = [const { AtomicI32::new(0) }; MAX_VCPUS];
pub static G_VCPU_FDS: [AtomicI32; MAX_VCPUS] = [const { AtomicI32::new(-1) }; MAX_VCPUS];
pub static G_SHUTDOWN: AtomicU32 = AtomicU32::new(0);
pub static G_PAUSED: AtomicU32 = AtomicU32::new(0);
pub static G_PAUSED_COUNT: AtomicU32 = AtomicU32::new(0);
pub static G_NUM_VCPUS: AtomicU32 = AtomicU32::new(1);
pub static G_DESIRED_VCPUS: AtomicU32 = AtomicU32::new(1);
pub static G_MAX_VCPUS: AtomicU32 = AtomicU32::new(1);

pub static G_STAT_VM_EXITS: AtomicU64 = AtomicU64::new(0);
pub static G_STAT_BLK_READS: AtomicU64 = AtomicU64::new(0);
pub static G_STAT_BLK_WRITES: AtomicU64 = AtomicU64::new(0);
pub static G_STAT_BLK_READ_BYTES: AtomicU64 = AtomicU64::new(0);
pub static G_STAT_BLK_WRITE_BYTES: AtomicU64 = AtomicU64::new(0);
pub static G_STAT_VSOCK_TX_BYTES: AtomicU64 = AtomicU64::new(0);
pub static G_STAT_VSOCK_RX_BYTES: AtomicU64 = AtomicU64::new(0);
pub static G_STAT_RESTORES: AtomicU64 = AtomicU64::new(0);
static G_SIGNALS_INSTALLED: AtomicU32 = AtomicU32::new(0);

extern "C" fn sigusr1_handler(_: i32) {}
extern "C" fn sigterm_handler(_: i32) {
    request_shutdown();
}

pub fn install_signals_once() {
    if G_SIGNALS_INSTALLED.swap(1, Ordering::AcqRel) == 0 {
        sys::install_signal_handler(sys::SIGUSR1 as i32, sigusr1_handler);
        sys::install_signal_handler(sys::SIGTERM as i32, sigterm_handler);
        sys::install_signal_handler(sys::SIGINT as i32, sigterm_handler);
    }
}

pub fn vcpu_signals_init(boot_vcpus: u32, max_vcpus: u32) {
    G_SHUTDOWN.store(0, Ordering::Release);
    G_PAUSED.store(0, Ordering::Release);
    G_PAUSED_COUNT.store(0, Ordering::Release);
    G_NUM_VCPUS.store(boot_vcpus, Ordering::Release);
    G_DESIRED_VCPUS.store(boot_vcpus, Ordering::Release);
    G_MAX_VCPUS.store(max_vcpus, Ordering::Release);
    for t in &G_VCPU_TIDS {
        t.store(0, Ordering::Release);
    }
    for f in &G_VCPU_FDS {
        f.store(-1, Ordering::Release);
    }
    install_signals_once();
}

pub fn vcpu_register_self(vcpu_id: u32, vcpu_fd: RawFd) {
    if (vcpu_id as usize) < MAX_VCPUS {
        G_VCPU_TIDS[vcpu_id as usize].store(sys::gettid(), Ordering::Release);
        G_VCPU_FDS[vcpu_id as usize].store(vcpu_fd, Ordering::Release);
    }
}

pub fn vcpu_kick_all() {
    let pid = sys::getpid();
    let n = (G_MAX_VCPUS.load(Ordering::Acquire) as usize).min(MAX_VCPUS);
    for i in 0..n {
        let tid = G_VCPU_TIDS[i].load(Ordering::Acquire);
        if tid > 0 {
            sys::tgkill(pid, tid, sys::SIGUSR1);
        }
    }
}

pub fn request_shutdown() {
    G_SHUTDOWN.store(1, Ordering::Release);
    sys::futex_wake_all(G_PAUSED.as_ptr());
    sys::futex_wake_all(G_PAUSED_COUNT.as_ptr());
    sys::futex_wake_all(G_DESIRED_VCPUS.as_ptr());
    vcpu_kick_all();
}

pub fn set_paused(paused: bool) {
    G_PAUSED.store(if paused { 1 } else { 0 }, Ordering::Release);
    if paused {
        vcpu_kick_all();
    } else {
        sys::futex_wake_all(G_PAUSED.as_ptr());
    }
}

pub fn vcpu_set_desired(desired: u32) {
    let max_v = G_MAX_VCPUS.load(Ordering::Acquire);
    let clamped = desired.clamp(1, max_v);
    G_DESIRED_VCPUS.store(clamped, Ordering::Release);
    G_NUM_VCPUS.store(clamped, Ordering::Release);
    sys::futex_wake_all(G_DESIRED_VCPUS.as_ptr());
}

pub fn vcpu_wait_online(vcpu_id: u32) -> bool {
    while G_SHUTDOWN.load(Ordering::Acquire) == 0 {
        let cur = G_DESIRED_VCPUS.load(Ordering::Acquire);
        if vcpu_id < cur {
            return true;
        }
        sys::futex_wait(G_DESIRED_VCPUS.as_ptr(), cur, Some(5_000_000));
    }
    false
}

pub fn vcpu_enter_pause_barrier() {
    G_PAUSED_COUNT.fetch_add(1, Ordering::AcqRel);
    sys::futex_wake_all(G_PAUSED_COUNT.as_ptr());
    while G_PAUSED.load(Ordering::Acquire) != 0 && G_SHUTDOWN.load(Ordering::Acquire) == 0 {
        sys::futex_wait(G_PAUSED.as_ptr(), 1, Some(5_000_000));
    }
    G_PAUSED_COUNT.fetch_sub(1, Ordering::AcqRel);
}

pub fn wait_all_vcpus_paused(timeout_ms: u64) -> bool {
    let target = G_DESIRED_VCPUS.load(Ordering::Acquire);
    let start = std::time::Instant::now();
    while start.elapsed().as_millis() < timeout_ms as u128 {
        let cur = G_PAUSED_COUNT.load(Ordering::Acquire);
        if cur >= target {
            return true;
        }
        vcpu_kick_all();
        sys::futex_wait(G_PAUSED_COUNT.as_ptr(), cur, Some(2_000_000));
    }
    G_PAUSED_COUNT.load(Ordering::Acquire) >= target
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kvm_abi_sizes_match_linux_x86_64() {
        assert_eq!(size_of::<KvmUserspaceMemoryRegion>(), 32);
        assert_eq!(size_of::<KvmRegs>(), 144);
        assert_eq!(size_of::<KvmSregs>(), 312);
        assert_eq!(size_of::<KvmIoeventfd>(), 64);
        assert_eq!(size_of::<KvmIrqfd>(), 32);
        assert_eq!(size_of::<KvmClockData>(), 48);
    }

    #[test]
    fn guest_mem_bounds_and_pci_hole() {
        let mut buf = vec![0u8; 8192];
        let gm = GuestMem {
            base: buf.as_mut_ptr(),
            size: buf.len() as u64,
        };
        assert_eq!(gm.gpa_to_off(0, 4096), Some(0));
        assert_eq!(gm.gpa_to_off(PCI_MMIO_HOLE_START, 4), None);
        assert_eq!(gm.gpa_to_off(u64::MAX - 2, 4), None);
    }
}
