//! Virtio-MMIO v2 transport, VirtQueue, VirtioRng, VirtioBalloon (deflate_on_oom + free_page_reporting), and VirtioMem.
#![allow(dead_code)]

use crate::kvm::{self, GuestMem, KvmUserspaceMemoryRegion};
use crate::sys;
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{Ordering, fence};

pub const VIRTIO_ID_BLK: u32 = 2;
pub const VIRTIO_ID_CONSOLE: u32 = 3;
pub const VIRTIO_ID_RNG: u32 = 4;
pub const VIRTIO_ID_BALLOON: u32 = 5;
pub const VIRTIO_ID_VSOCK: u32 = 19;
pub const VIRTIO_ID_MEM: u32 = 24;

pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_DESC_F_INDIRECT: u16 = 4;

pub const REG_MAGIC: u64 = 0x000;
pub const REG_VERSION: u64 = 0x004;
pub const REG_DEVICE_ID: u64 = 0x008;
pub const REG_VENDOR_ID: u64 = 0x00c;
pub const REG_DEVICE_FEATURES: u64 = 0x010;
pub const REG_DEVICE_FEATURES_SEL: u64 = 0x014;
pub const REG_DRIVER_FEATURES: u64 = 0x020;
pub const REG_DRIVER_FEATURES_SEL: u64 = 0x024;
pub const REG_QUEUE_SEL: u64 = 0x030;
pub const REG_QUEUE_NUM_MAX: u64 = 0x034;
pub const REG_QUEUE_NUM: u64 = 0x038;
pub const REG_QUEUE_READY: u64 = 0x044;
pub const REG_QUEUE_NOTIFY: u64 = 0x050;
pub const REG_INTERRUPT_STATUS: u64 = 0x060;
pub const REG_INTERRUPT_ACK: u64 = 0x064;
pub const REG_STATUS: u64 = 0x070;
pub const REG_QUEUE_DESC_LOW: u64 = 0x080;
pub const REG_QUEUE_DESC_HIGH: u64 = 0x084;
pub const REG_QUEUE_DRIVER_LOW: u64 = 0x090;
pub const REG_QUEUE_DRIVER_HIGH: u64 = 0x094;
pub const REG_QUEUE_DEVICE_LOW: u64 = 0x0a0;
pub const REG_QUEUE_DEVICE_HIGH: u64 = 0x0a4;
pub const REG_CONFIG_GENERATION: u64 = 0x0fc;
pub const REG_CONFIG_BASE: u64 = 0x100;

#[derive(Clone, Copy, Default)]
pub struct VringDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

#[derive(Clone, Copy)]
pub struct VirtQueue {
    pub max_size: u16,
    pub size: u16,
    pub ready: bool,
    pub desc_gpa: u64,
    pub avail_gpa: u64,
    pub used_gpa: u64,
    pub next_avail: u16,
    pub next_used: u16,
}

impl VirtQueue {
    pub fn new(max_size: u16) -> Self {
        Self {
            max_size,
            size: max_size,
            ready: false,
            desc_gpa: 0,
            avail_gpa: 0,
            used_gpa: 0,
            next_avail: 0,
            next_used: 0,
        }
    }

    pub fn read_desc(&self, mem: GuestMem, idx: u16) -> Option<VringDesc> {
        if self.size == 0 || idx >= self.size {
            return None;
        }
        let gpa = self.desc_gpa.checked_add((idx as u64) * 16)?;
        let mut buf = [0u8; 16];
        if !mem.read_bytes(gpa, &mut buf) {
            return None;
        }
        Some(VringDesc {
            addr: u64::from_le_bytes(buf[0..8].try_into().unwrap()),
            len: u32::from_le_bytes(buf[8..12].try_into().unwrap()),
            flags: u16::from_le_bytes(buf[12..14].try_into().unwrap()),
            next: u16::from_le_bytes(buf[14..16].try_into().unwrap()),
        })
    }

    pub fn peek_avail(&self, mem: GuestMem) -> Option<u16> {
        if !self.ready || self.size == 0 {
            return None;
        }
        fence(Ordering::Acquire);
        let avail_idx = mem.read_u16_le(self.avail_gpa.checked_add(2)?)?;
        if self.next_avail == avail_idx {
            return None;
        }
        let slot = (self.next_avail % self.size) as u64;
        mem.read_u16_le(self.avail_gpa.checked_add(4 + slot * 2)?)
    }

    pub fn pop_avail(&mut self, mem: GuestMem) -> Option<u16> {
        let head = self.peek_avail(mem)?;
        self.next_avail = self.next_avail.wrapping_add(1);
        Some(head)
    }

    pub fn push_used(&mut self, mem: GuestMem, head: u16, len: u32) {
        if !self.ready || self.size == 0 {
            return;
        }
        let slot = (self.next_used % self.size) as u64;
        if let Some(elem_gpa) = self.used_gpa.checked_add(4 + slot * 8) {
            let _ = mem.write_u32_le(elem_gpa, head as u32);
            let _ = mem.write_u32_le(elem_gpa + 4, len);
        }
        self.next_used = self.next_used.wrapping_add(1);
        fence(Ordering::Release);
        if let Some(idx_gpa) = self.used_gpa.checked_add(2) {
            let _ = mem.write_u16_le(idx_gpa, self.next_used);
        }
    }
}

#[derive(Clone, Copy)]
pub struct VirtioMmioState {
    pub device_id: u32,
    pub irq: u32,
    pub device_features: u64,
    pub device_features_sel: u32,
    pub driver_features: u64,
    pub driver_features_sel: u32,
    pub queue_sel: u32,
    pub interrupt_status: u32,
    pub status: u32,
    pub config_gen: u32,
}

impl VirtioMmioState {
    pub fn new(device_id: u32, irq: u32, features: u64) -> Self {
        Self {
            device_id,
            irq,
            device_features: features | VIRTIO_F_VERSION_1,
            device_features_sel: 0,
            driver_features: 0,
            driver_features_sel: 0,
            queue_sel: 0,
            interrupt_status: 0,
            status: 0,
            config_gen: 0,
        }
    }

    pub fn raise_irq(&mut self, vm_fd: RawFd) {
        self.interrupt_status |= 1;
        if vm_fd >= 0 {
            kvm::raise_irq_pulse(vm_fd, self.irq);
        }
    }

    pub fn raise_config_irq(&mut self, vm_fd: RawFd) {
        self.config_gen = self.config_gen.wrapping_add(1);
        self.interrupt_status |= 2;
        if vm_fd >= 0 {
            kvm::raise_irq_pulse(vm_fd, self.irq);
        }
    }

    pub fn read_reg(&self, off: u64, queues: &[VirtQueue]) -> u64 {
        match off {
            REG_MAGIC => 0x7472_6976,
            REG_VERSION => 2,
            REG_DEVICE_ID => self.device_id as u64,
            REG_VENDOR_ID => 0x554d_4551,
            REG_DEVICE_FEATURES => {
                if self.device_features_sel == 0 {
                    (self.device_features & 0xffff_ffff) as u64
                } else if self.device_features_sel == 1 {
                    (self.device_features >> 32) & 0xffff_ffff
                } else {
                    0
                }
            }
            REG_QUEUE_NUM_MAX => queues.get(self.queue_sel as usize).map_or(0, |q| q.max_size as u64),
            REG_QUEUE_READY => queues.get(self.queue_sel as usize).map_or(0, |q| if q.ready { 1 } else { 0 }),
            REG_INTERRUPT_STATUS => self.interrupt_status as u64,
            REG_STATUS => self.status as u64,
            REG_CONFIG_GENERATION => self.config_gen as u64,
            _ => 0,
        }
    }

    pub fn write_reg(&mut self, off: u64, val: u32, queues: &mut [VirtQueue]) -> Option<usize> {
        match off {
            REG_DEVICE_FEATURES_SEL => self.device_features_sel = val,
            REG_DRIVER_FEATURES_SEL => self.driver_features_sel = val,
            REG_DRIVER_FEATURES => {
                if self.driver_features_sel == 0 {
                    self.driver_features = (self.driver_features & 0xffff_ffff_0000_0000) | (val as u64);
                } else if self.driver_features_sel == 1 {
                    self.driver_features = (self.driver_features & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                }
            }
            REG_QUEUE_SEL => self.queue_sel = val,
            REG_QUEUE_NUM => {
                if let Some(q) = queues.get_mut(self.queue_sel as usize) {
                    q.size = (val as u16).min(q.max_size);
                }
            }
            REG_QUEUE_READY => {
                if let Some(q) = queues.get_mut(self.queue_sel as usize) {
                    q.ready = val != 0;
                }
            }
            REG_QUEUE_DESC_LOW => {
                if let Some(q) = queues.get_mut(self.queue_sel as usize) {
                    q.desc_gpa = (q.desc_gpa & 0xffff_ffff_0000_0000) | (val as u64);
                }
            }
            REG_QUEUE_DESC_HIGH => {
                if let Some(q) = queues.get_mut(self.queue_sel as usize) {
                    q.desc_gpa = (q.desc_gpa & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                }
            }
            REG_QUEUE_DRIVER_LOW => {
                if let Some(q) = queues.get_mut(self.queue_sel as usize) {
                    q.avail_gpa = (q.avail_gpa & 0xffff_ffff_0000_0000) | (val as u64);
                }
            }
            REG_QUEUE_DRIVER_HIGH => {
                if let Some(q) = queues.get_mut(self.queue_sel as usize) {
                    q.avail_gpa = (q.avail_gpa & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                }
            }
            REG_QUEUE_DEVICE_LOW => {
                if let Some(q) = queues.get_mut(self.queue_sel as usize) {
                    q.used_gpa = (q.used_gpa & 0xffff_ffff_0000_0000) | (val as u64);
                }
            }
            REG_QUEUE_DEVICE_HIGH => {
                if let Some(q) = queues.get_mut(self.queue_sel as usize) {
                    q.used_gpa = (q.used_gpa & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                }
            }
            REG_INTERRUPT_ACK => self.interrupt_status &= !val,
            REG_STATUS => {
                if val == 0 {
                    self.status = 0;
                    self.interrupt_status = 0;
                    for q in queues.iter_mut() {
                        q.ready = false;
                        q.next_avail = 0;
                        q.next_used = 0;
                    }
                } else {
                    self.status = val;
                }
            }
            REG_QUEUE_NOTIFY => return Some(val as usize),
            _ => {}
        }
        None
    }
}

pub struct VirtioRng {
    pub mmio: VirtioMmioState,
    pub queues: [VirtQueue; 1],
    pub fd: RawFd,
}

impl VirtioRng {
    pub fn open(path: &str, irq: u32) -> io::Result<Self> {
        let fd = sys::open_path(path, sys::O_RDONLY | sys::O_CLOEXEC, 0)?;
        Ok(Self {
            mmio: VirtioMmioState::new(VIRTIO_ID_RNG, irq, 0),
            queues: [VirtQueue::new(64)],
            fd,
        })
    }

    pub fn mmio_read(&self, off: u64) -> u64 {
        self.mmio.read_reg(off, &self.queues)
    }

    pub fn mmio_write(&mut self, vm_fd: RawFd, mem: GuestMem, off: u64, val: u32) {
        if self.mmio.write_reg(off, val, &mut self.queues).is_some() {
            let mut did = false;
            while let Some(head) = self.queues[0].pop_avail(mem) {
                let mut written = 0u32;
                if let Some(d) = self.queues[0].read_desc(mem, head) {
                    if (d.flags & VRING_DESC_F_WRITE) != 0 && d.len > 0 {
                        let len = (d.len as usize).min(4096);
                        let mut tmp = vec![0u8; len];
                        if let Ok(n) = sys::read_fd(self.fd, &mut tmp) {
                            if mem.write_bytes(d.addr, &tmp[..n]).is_ok() {
                                written = n as u32;
                            }
                        }
                    }
                }
                self.queues[0].push_used(mem, head, written);
                did = true;
            }
            if did {
                self.mmio.raise_irq(vm_fd);
            }
        }
    }
}

pub struct VirtioBalloon {
    pub mmio: VirtioMmioState,
    // 0 = inflateq, 1 = deflateq, 2 = reporting_vq
    pub queues: [VirtQueue; 3],
    pub num_pages: u32,
    pub actual: u32,
    pub deflate_on_oom: bool,
    pub free_page_reporting: bool,
}

impl VirtioBalloon {
    pub fn new(irq: u32, deflate_on_oom: bool, free_page_reporting: bool) -> Self {
        let mut feats = 0u64;
        if deflate_on_oom {
            feats |= 1 << 2; // VIRTIO_BALLOON_F_DEFLATE_ON_OOM
        }
        if free_page_reporting {
            feats |= 1 << 5; // VIRTIO_BALLOON_F_REPORTING
        }
        Self {
            mmio: VirtioMmioState::new(VIRTIO_ID_BALLOON, irq, feats),
            queues: [VirtQueue::new(128), VirtQueue::new(128), VirtQueue::new(128)],
            num_pages: 0,
            actual: 0,
            deflate_on_oom,
            free_page_reporting,
        }
    }

    pub fn set_target_bytes(&mut self, vm_fd: RawFd, bytes: u64) {
        self.num_pages = (bytes / 4096).min(u32::MAX as u64) as u32;
        self.mmio.raise_config_irq(vm_fd);
    }

    pub fn mmio_read(&self, off: u64, len: u64) -> u64 {
        if off >= REG_CONFIG_BASE {
            let rel = (off - REG_CONFIG_BASE) as usize;
            let mut cfg = [0u8; 8];
            cfg[0..4].copy_from_slice(&self.num_pages.to_le_bytes());
            cfg[4..8].copy_from_slice(&self.actual.to_le_bytes());
            let mut out = 0u64;
            for i in 0..len.min(8) as usize {
                if rel + i < 8 {
                    out |= (cfg[rel + i] as u64) << (i * 8);
                }
            }
            return out;
        }
        self.mmio.read_reg(off, &self.queues)
    }

    pub fn mmio_write(&mut self, vm_fd: RawFd, mem: GuestMem, off: u64, val: u32) {
        if off >= REG_CONFIG_BASE {
            if off - REG_CONFIG_BASE == 4 {
                self.actual = val;
            }
            return;
        }
        if let Some(qidx) = self.mmio.write_reg(off, val, &mut self.queues) {
            if qidx >= 3 {
                return;
            }
            let mut did = false;
            while let Some(head) = self.queues[qidx].pop_avail(mem) {
                if qidx == 0 {
                    if let Some(d) = self.queues[0].read_desc(mem, head) {
                        let n = (d.len as usize).min(16384);
                        let mut pfns = vec![0u8; n];
                        if mem.read_bytes(d.addr, &mut pfns) {
                            for chunk in pfns.chunks_exact(4) {
                                let pfn = u32::from_le_bytes(chunk.try_into().unwrap()) as u64;
                                if let Some(ptr) = mem.slice_ptr(pfn * 4096, 4096) {
                                    sys::madvise(ptr, 4096, sys::MADV_DONTNEED);
                                }
                            }
                        }
                    }
                } else if qidx == 2 && self.free_page_reporting {
                    let mut idx = head;
                    for _ in 0..256 {
                        let Some(d) = self.queues[2].read_desc(mem, idx) else { break };
                        let aligned_len = (d.len & !0xfff) as usize;
                        if aligned_len >= 4096 && (d.addr & 0xfff) == 0 {
                            if let Some(ptr) = mem.slice_ptr(d.addr, aligned_len) {
                                sys::madvise(ptr, aligned_len, sys::MADV_DONTNEED);
                            }
                        }
                        if (d.flags & VRING_DESC_F_NEXT) == 0 {
                            break;
                        }
                        idx = d.next;
                    }
                }
                self.queues[qidx].push_used(mem, head, 0);
                did = true;
            }
            if did {
                self.mmio.raise_irq(vm_fd);
            }
        }
    }
}

pub struct VirtioMem {
    pub mmio: VirtioMmioState,
    pub queues: [VirtQueue; 1],
    pub base_gpa: u64,
    pub region_size: u64,
    pub usable_region_size: u64,
    pub plugged_size: u64,
    pub requested_size: u64,
    pub backing: *mut u8,
    pub plugged_bits: Vec<u8>,
}

unsafe impl Send for VirtioMem {}
unsafe impl Sync for VirtioMem {}

impl VirtioMem {
    pub const BLOCK_SIZE: u64 = 2 * 1024 * 1024;
    const REQ_PLUG: u16 = 0;
    const REQ_UNPLUG: u16 = 1;
    const REQ_UNPLUG_ALL: u16 = 2;
    const REQ_STATE: u16 = 3;

    pub fn new(irq: u32, vm_fd: RawFd, kvm_slot: u32, base_gpa: u64, region_size: u64) -> io::Result<Self> {
        let aligned = region_size & !(Self::BLOCK_SIZE - 1);
        if aligned == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "virtio-mem size < 2 MiB"));
        }
        let backing = sys::mmap(
            std::ptr::null_mut(),
            aligned as usize,
            sys::PROT_READ | sys::PROT_WRITE,
            sys::MAP_PRIVATE | sys::MAP_ANONYMOUS,
            -1,
            0,
        )?;
        sys::madvise(backing, aligned as usize, sys::MADV_DONTDUMP);
        if vm_fd >= 0 {
            let reg = KvmUserspaceMemoryRegion {
                slot: kvm_slot,
                flags: 0,
                guest_phys_addr: base_gpa,
                memory_size: aligned,
                userspace_addr: backing as u64,
            };
            sys::ioctl(vm_fd, kvm::KVM_SET_USER_MEMORY_REGION, &reg as *const _ as usize)?;
        }
        let nblocks = (aligned / Self::BLOCK_SIZE) as usize;
        Ok(Self {
            mmio: VirtioMmioState::new(VIRTIO_ID_MEM, irq, 0),
            queues: [VirtQueue::new(64)],
            base_gpa,
            region_size: aligned,
            usable_region_size: aligned,
            plugged_size: 0,
            requested_size: 0,
            backing,
            plugged_bits: vec![0u8; (nblocks + 7) / 8],
        })
    }

    pub fn set_requested_size(&mut self, vm_fd: RawFd, req_bytes: u64) -> bool {
        let aligned = (req_bytes & !(Self::BLOCK_SIZE - 1)).min(self.usable_region_size);
        self.requested_size = aligned;
        self.mmio.raise_config_irq(vm_fd);
        true
    }

    fn bit_get(&self, idx: usize) -> bool {
        (self.plugged_bits[idx >> 3] & (1u8 << (idx & 7))) != 0
    }

    fn bit_set(&mut self, idx: usize, v: bool) {
        if v {
            self.plugged_bits[idx >> 3] |= 1u8 << (idx & 7);
        } else {
            self.plugged_bits[idx >> 3] &= !(1u8 << (idx & 7));
        }
    }

    pub fn mmio_read(&self, off: u64, len: u64) -> u64 {
        if off >= REG_CONFIG_BASE {
            let rel = (off - REG_CONFIG_BASE) as usize;
            let mut cfg = [0u8; 56];
            cfg[0..8].copy_from_slice(&Self::BLOCK_SIZE.to_le_bytes());
            cfg[16..24].copy_from_slice(&self.base_gpa.to_le_bytes());
            cfg[24..32].copy_from_slice(&self.region_size.to_le_bytes());
            cfg[32..40].copy_from_slice(&self.usable_region_size.to_le_bytes());
            cfg[40..48].copy_from_slice(&self.plugged_size.to_le_bytes());
            cfg[48..56].copy_from_slice(&self.requested_size.to_le_bytes());
            let mut out = 0u64;
            for i in 0..len.min(8) as usize {
                if rel + i < cfg.len() {
                    out |= (cfg[rel + i] as u64) << (i * 8);
                }
            }
            return out;
        }
        self.mmio.read_reg(off, &self.queues)
    }

    pub fn mmio_write(&mut self, vm_fd: RawFd, mem: GuestMem, off: u64, val: u32) {
        if self.mmio.write_reg(off, val, &mut self.queues).is_some() {
            let mut did = false;
            while let Some(head) = self.queues[0].pop_avail(mem) {
                let mut written = 0u32;
                if let Some(d0) = self.queues[0].read_desc(mem, head) {
                    if (d0.flags & VRING_DESC_F_NEXT) != 0 && d0.len >= 24 {
                        if let Some(d1) = self.queues[0].read_desc(mem, d0.next) {
                            let mut req = [0u8; 24];
                            if mem.read_bytes(d0.addr, &mut req) && d1.len >= 16 {
                                let rtype = u16::from_le_bytes(req[0..2].try_into().unwrap());
                                let addr = u64::from_le_bytes(req[8..16].try_into().unwrap());
                                let nb = u16::from_le_bytes(req[16..18].try_into().unwrap()) as u64;
                                let mut resp = [0u8; 16];
                                let mut resp_type: u16 = 0; // ACK
                                let mut state_val: u16 = 0;
                                let max_blocks = self.region_size / Self::BLOCK_SIZE;

                                match rtype {
                                    Self::REQ_PLUG | Self::REQ_UNPLUG => {
                                        if addr < self.base_gpa
                                            || ((addr - self.base_gpa) % Self::BLOCK_SIZE) != 0
                                            || nb == 0
                                        {
                                            resp_type = 1; // NACK
                                        } else {
                                            let first = (addr - self.base_gpa) / Self::BLOCK_SIZE;
                                            if first + nb > max_blocks {
                                                resp_type = 1;
                                            } else {
                                                let plug = rtype == Self::REQ_PLUG;
                                                for bi in first..(first + nb) {
                                                    let cur = self.bit_get(bi as usize);
                                                    if plug && !cur {
                                                        self.bit_set(bi as usize, true);
                                                        self.plugged_size += Self::BLOCK_SIZE;
                                                    } else if !plug && cur {
                                                        self.bit_set(bi as usize, false);
                                                        self.plugged_size -= Self::BLOCK_SIZE;
                                                        unsafe {
                                                            sys::madvise(
                                                                self.backing.add((bi * Self::BLOCK_SIZE) as usize),
                                                                Self::BLOCK_SIZE as usize,
                                                                sys::MADV_DONTNEED,
                                                            );
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Self::REQ_UNPLUG_ALL => {
                                        self.plugged_bits.fill(0);
                                        self.plugged_size = 0;
                                        sys::madvise(self.backing, self.region_size as usize, sys::MADV_DONTNEED);
                                    }
                                    Self::REQ_STATE => {
                                        if addr >= self.base_gpa
                                            && ((addr - self.base_gpa) % Self::BLOCK_SIZE) == 0
                                            && nb > 0
                                        {
                                            let first = (addr - self.base_gpa) / Self::BLOCK_SIZE;
                                            if first + nb <= max_blocks {
                                                let mut any_p = false;
                                                let mut any_u = false;
                                                for bi in first..(first + nb) {
                                                    if self.bit_get(bi as usize) {
                                                        any_p = true;
                                                    } else {
                                                        any_u = true;
                                                    }
                                                }
                                                state_val = if any_p && any_u {
                                                    2
                                                } else if any_p {
                                                    0
                                                } else {
                                                    1
                                                };
                                            } else {
                                                resp_type = 1;
                                            }
                                        } else {
                                            resp_type = 1;
                                        }
                                    }
                                    _ => resp_type = 1,
                                }
                                resp[0..2].copy_from_slice(&resp_type.to_le_bytes());
                                resp[8..10].copy_from_slice(&state_val.to_le_bytes());
                                if mem.write_bytes(d1.addr, &resp).is_ok() {
                                    written = 16;
                                }
                            }
                        }
                    }
                }
                self.queues[0].push_used(mem, head, written);
                did = true;
            }
            if did {
                self.mmio.raise_irq(vm_fd);
            }
        }
    }
}
