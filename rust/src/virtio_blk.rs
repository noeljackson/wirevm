//! Multi-queue virtio-blk with native Linux io_uring pipelined async READV/WRITEV, ioeventfd/irqfd,
//! O_DIRECT, DISCARD, shared TokenBucket rate limits, online resize, and per-thread seccomp-BPF.
#![allow(dead_code)]

use crate::io_uring::{self, IoUring, IoUringCqe};
use crate::kvm::{self, GuestMem, KvmIoeventfd, KvmIrqfd};
use crate::security;
use crate::sys::{self, IoVec, PollFd};
use crate::virtio::{self, VirtQueue, VirtioMmioState, VRING_DESC_F_INDIRECT, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const VIRTIO_BLK_F_SIZE_MAX: u64 = 1 << 1;
const VIRTIO_BLK_F_SEG_MAX: u64 = 1 << 2;
const VIRTIO_BLK_F_RO: u64 = 1 << 5;
const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
const VIRTIO_BLK_F_MQ: u64 = 1 << 12;
const VIRTIO_BLK_F_DISCARD: u64 = 1 << 13;
const VIRTIO_RING_F_INDIRECT_DESC: u64 = 1 << 28;
const VIRTIO_RING_F_EVENT_IDX: u64 = 1 << 29;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_GET_ID: u32 = 8;
const VIRTIO_BLK_T_DISCARD: u32 = 11;

const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;
const BLKDISCARD: u64 = 0x1277;

#[derive(Clone, Copy, Default)]
pub struct DiskRateLimit {
    pub bw_size: u64,
    pub bw_burst: u64,
    pub bw_refill_ms: u64,
    pub ops_size: u64,
    pub ops_burst: u64,
    pub ops_refill_ms: u64,
}

pub struct TokenBucket {
    size: u64,
    burst: u64,
    refill_ms: u64,
    tokens: u64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(size: u64, burst: u64, refill_ms: u64) -> Self {
        let rms = if refill_ms == 0 { 1000 } else { refill_ms };
        let cap = size.max(burst);
        Self {
            size,
            burst: cap,
            refill_ms: rms,
            tokens: cap,
            last: Instant::now(),
        }
    }

    pub fn consume_shared(bucket: &Arc<Mutex<Self>>, amount: u64) {
        if amount == 0 {
            return;
        }
        loop {
            let wait_ns = {
                let mut b = bucket.lock().unwrap();
                if b.size == 0 {
                    return;
                }
                let cap = b.size.max(b.burst);
                let elapsed_ns = b.last.elapsed().as_nanos();
                let refill_ns = (b.refill_ms as u128) * 1_000_000;
                let add = ((elapsed_ns * b.size as u128) / refill_ns).min(cap as u128) as u64;
                if add > 0 {
                    b.tokens = (b.tokens + add).min(cap);
                    b.last = Instant::now();
                }
                if b.tokens >= amount {
                    b.tokens -= amount;
                    return;
                }
                let deficit = amount - b.tokens;
                (((deficit as u128) * refill_ns + b.size as u128 - 1) / b.size as u128).min(50_000_000) as u64
            };
            std::thread::sleep(Duration::from_nanos(wait_ns.max(50_000)));
        }
    }
}

#[derive(Clone)]
pub struct DiskSpec {
    pub path: String,
    pub id: String,
    pub serial: String,
    pub readonly: bool,
    pub direct: bool,
    pub sparse: bool,
    pub rate_limit: DiskRateLimit,
    pub rate_limit_group: Option<String>,
    pub shared_bw: Option<Arc<Mutex<TokenBucket>>>,
    pub shared_ops: Option<Arc<Mutex<TokenBucket>>>,
}

pub struct BlkQueueWorker {
    pub active: AtomicU32,
    pub stop: AtomicU32,
    pub irq_status: AtomicU32,
    pub next_avail: AtomicU16,
    pub next_used: AtomicU16,
    pub read_ops: AtomicU64,
    pub write_ops: AtomicU64,
    pub read_bytes: AtomicU64,
    pub write_bytes: AtomicU64,
    pub disk_size: AtomicU64,
    inner: Mutex<WorkerInner>,
}

struct WorkerInner {
    kick_fd: RawFd,
    call_fd: RawFd,
    disk_fd: RawFd,
    readonly: bool,
    mmap_ptr: *const u8,
    mmap_len: usize,
    desc_gpa: u64,
    avail_gpa: u64,
    used_gpa: u64,
    qsize: u16,
    serial: [u8; 20],
    serial_len: usize,
    mem: Option<GuestMem>,
    bw: Arc<Mutex<TokenBucket>>,
    ops: Arc<Mutex<TokenBucket>>,
}

unsafe impl Send for WorkerInner {}

impl BlkQueueWorker {
    fn new(
        disk_fd: RawFd,
        readonly: bool,
        disk_size: u64,
        mmap_ptr: *const u8,
        mmap_len: usize,
        serial_str: &str,
        bw: Arc<Mutex<TokenBucket>>,
        ops: Arc<Mutex<TokenBucket>>,
    ) -> Arc<Self> {
        let mut serial = [0u8; 20];
        let slen = serial_str.len().min(20);
        serial[..slen].copy_from_slice(&serial_str.as_bytes()[..slen]);
        Arc::new(Self {
            active: AtomicU32::new(0),
            stop: AtomicU32::new(0),
            irq_status: AtomicU32::new(0),
            next_avail: AtomicU16::new(0),
            next_used: AtomicU16::new(0),
            read_ops: AtomicU64::new(0),
            write_ops: AtomicU64::new(0),
            read_bytes: AtomicU64::new(0),
            write_bytes: AtomicU64::new(0),
            disk_size: AtomicU64::new(disk_size),
            inner: Mutex::new(WorkerInner {
                kick_fd: -1,
                call_fd: -1,
                disk_fd,
                readonly,
                mmap_ptr,
                mmap_len,
                desc_gpa: 0,
                avail_gpa: 0,
                used_gpa: 0,
                qsize: 512,
                serial,
                serial_len: slen,
                mem: None,
                bw,
                ops,
            }),
        })
    }
}

pub struct VirtioBlk {
    pub slot: u32,
    pub mmio: VirtioMmioState,
    pub queues: [VirtQueue; 2],
    pub workers: [Arc<BlkQueueWorker>; 2],
    pub fd: RawFd,
    pub disk_size: u64,
    pub num_sectors: u64,
    pub readonly: bool,
    pub direct: bool,
    pub sparse: bool,
    pub id: String,
    pub serial: String,
    pub path: String,
}

impl VirtioBlk {
    pub fn open(spec: &DiskSpec, slot: u32, irq: u32) -> io::Result<Self> {
        let mut flags = if spec.readonly { sys::O_RDONLY } else { sys::O_RDWR } | sys::O_CLOEXEC;
        if spec.direct {
            flags |= sys::O_DIRECT;
        }
        let fd = sys::open_path(&spec.path, flags, 0)?;
        let disk_size = sys::file_size(fd).unwrap_or(0);
        let feats = VIRTIO_BLK_F_SIZE_MAX
            | VIRTIO_BLK_F_SEG_MAX
            | VIRTIO_BLK_F_FLUSH
            | VIRTIO_BLK_F_MQ
            | VIRTIO_RING_F_INDIRECT_DESC
            | VIRTIO_RING_F_EVENT_IDX
            | if spec.readonly {
                VIRTIO_BLK_F_RO
            } else if spec.sparse {
                VIRTIO_BLK_F_DISCARD
            } else {
                0
            };

        let (mmap_ptr, mmap_len) = if sys::is_tmpfs(fd) && disk_size > 0 && disk_size <= 256 * 1024 * 1024 {
            match sys::mmap(std::ptr::null_mut(), disk_size as usize, sys::PROT_READ, sys::MAP_SHARED, fd, 0) {
                Ok(p) => (p as *const u8, disk_size as usize),
                Err(_) => (std::ptr::null(), 0),
            }
        } else {
            (std::ptr::null(), 0)
        };

        let bw = spec.shared_bw.clone().unwrap_or_else(|| {
            Arc::new(Mutex::new(TokenBucket::new(
                spec.rate_limit.bw_size,
                spec.rate_limit.bw_burst,
                spec.rate_limit.bw_refill_ms,
            )))
        });
        let ops = spec.shared_ops.clone().unwrap_or_else(|| {
            Arc::new(Mutex::new(TokenBucket::new(
                spec.rate_limit.ops_size,
                spec.rate_limit.ops_burst,
                spec.rate_limit.ops_refill_ms,
            )))
        });

        let w0 = BlkQueueWorker::new(fd, spec.readonly, disk_size, mmap_ptr, mmap_len, &spec.serial, bw.clone(), ops.clone());
        let w1 = BlkQueueWorker::new(fd, spec.readonly, disk_size, mmap_ptr, mmap_len, &spec.serial, bw, ops);

        Ok(Self {
            slot,
            mmio: VirtioMmioState::new(virtio::VIRTIO_ID_BLK, irq, feats),
            queues: [VirtQueue::new(512), VirtQueue::new(512)],
            workers: [w0, w1],
            fd,
            disk_size,
            num_sectors: disk_size / 512,
            readonly: spec.readonly,
            direct: spec.direct,
            sparse: spec.sparse,
            id: spec.id.clone(),
            serial: spec.serial.clone(),
            path: spec.path.clone(),
        })
    }

    pub fn stats(&self) -> (u64, u64, u64, u64) {
        let rops = self.workers[0].read_ops.load(Ordering::Relaxed) + self.workers[1].read_ops.load(Ordering::Relaxed);
        let wops = self.workers[0].write_ops.load(Ordering::Relaxed) + self.workers[1].write_ops.load(Ordering::Relaxed);
        let rbytes = self.workers[0].read_bytes.load(Ordering::Relaxed) + self.workers[1].read_bytes.load(Ordering::Relaxed);
        let wbytes = self.workers[0].write_bytes.load(Ordering::Relaxed) + self.workers[1].write_bytes.load(Ordering::Relaxed);
        (rops, wops, rbytes, wbytes)
    }

    pub fn resize_disk(&mut self, vm_fd: RawFd, new_size: u64) -> bool {
        if self.readonly || new_size == 0 || (new_size % 512) != 0 {
            return false;
        }
        if sys::ftruncate_fd(self.fd, new_size).is_err() {
            return false;
        }
        self.disk_size = new_size;
        self.num_sectors = new_size / 512;
        self.workers[0].disk_size.store(new_size, Ordering::Release);
        self.workers[1].disk_size.store(new_size, Ordering::Release);
        self.mmio.raise_config_irq(vm_fd);
        true
    }

    pub fn detach(&mut self) {
        self.workers[0].stop.store(1, Ordering::Release);
        self.workers[1].stop.store(1, Ordering::Release);
        if self.fd >= 0 {
            sys::close_fd(self.fd);
            self.fd = -1;
        }
    }

    pub fn mmio_read(&self, off: u64, len: u64) -> u64 {
        if off >= virtio::REG_CONFIG_BASE {
            let rel = (off - virtio::REG_CONFIG_BASE) as usize;
            let mut cfg = [0u8; 48];
            cfg[0..8].copy_from_slice(&self.num_sectors.to_le_bytes());
            cfg[8..12].copy_from_slice(&1048576u32.to_le_bytes());
            cfg[12..16].copy_from_slice(&254u32.to_le_bytes());
            cfg[34..36].copy_from_slice(&2u16.to_le_bytes());
            cfg[36..40].copy_from_slice(&2097152u32.to_le_bytes());
            cfg[40..44].copy_from_slice(&16u32.to_le_bytes());
            cfg[44..48].copy_from_slice(&8u32.to_le_bytes());
            let mut out = 0u64;
            for i in 0..len.min(8) as usize {
                if rel + i < cfg.len() {
                    out |= (cfg[rel + i] as u64) << (i * 8);
                }
            }
            return out;
        }
        let mut v = self.mmio.read_reg(off, &self.queues);
        if off == virtio::REG_INTERRUPT_STATUS {
            v |= self.workers[0].irq_status.load(Ordering::Acquire) as u64;
            v |= self.workers[1].irq_status.load(Ordering::Acquire) as u64;
        }
        v
    }

    pub fn activate_worker(&mut self, qidx: usize, vm_fd: RawFd, mem: GuestMem) {
        if qidx >= 2 || !self.queues[qidx].ready {
            return;
        }
        let w = &self.workers[qidx];
        if w.active.load(Ordering::Acquire) != 0 {
            return;
        }
        let Ok(kick_fd) = sys::eventfd2(0, sys::EFD_NONBLOCK | sys::EFD_CLOEXEC) else { return };
        let Ok(call_fd) = sys::eventfd2(0, sys::EFD_NONBLOCK | sys::EFD_CLOEXEC) else {
            sys::close_fd(kick_fd);
            return;
        };

        let mmio_gpa = kvm::VIRTIO_MMIO_BASE_GPA + (self.slot as u64) * kvm::VIRTIO_MMIO_STRIDE;
        let mut ioev = KvmIoeventfd {
            datamatch: qidx as u64,
            addr: mmio_gpa + virtio::REG_QUEUE_NOTIFY,
            len: 4,
            fd: kick_fd,
            flags: kvm::KVM_IOEVENTFD_FLAG_DATAMATCH,
            pad: [0; 36],
        };
        if sys::ioctl_raw(vm_fd, kvm::KVM_IOEVENTFD, &ioev as *const _ as usize) < 0 {
            sys::close_fd(kick_fd);
            sys::close_fd(call_fd);
            return;
        }
        let irqfd = KvmIrqfd {
            fd: call_fd as u32,
            gsi: self.mmio.irq,
            flags: 0,
            resamplefd: 0,
            pad: [0; 16],
        };
        if sys::ioctl_raw(vm_fd, kvm::KVM_IRQFD, &irqfd as *const _ as usize) < 0 {
            ioev.flags |= kvm::KVM_IOEVENTFD_FLAG_DEASSIGN;
            let _ = sys::ioctl_raw(vm_fd, kvm::KVM_IOEVENTFD, &ioev as *const _ as usize);
            sys::close_fd(kick_fd);
            sys::close_fd(call_fd);
            return;
        }

        {
            let mut inner = w.inner.lock().unwrap();
            inner.kick_fd = kick_fd;
            inner.call_fd = call_fd;
            inner.desc_gpa = self.queues[qidx].desc_gpa;
            inner.avail_gpa = self.queues[qidx].avail_gpa;
            inner.used_gpa = self.queues[qidx].used_gpa;
            inner.qsize = self.queues[qidx].size;
            inner.mem = Some(mem);
        }
        w.next_avail.store(self.queues[qidx].next_avail, Ordering::Release);
        w.next_used.store(self.queues[qidx].next_used, Ordering::Release);
        w.active.store(1, Ordering::Release);
        sys::futex_wake_all(w.active.as_ptr());
    }

    pub fn mmio_write(&mut self, vm_fd: RawFd, mem: GuestMem, off: u64, val: u32) {
        if off == virtio::REG_INTERRUPT_ACK {
            self.workers[0].irq_status.fetch_and(!val, Ordering::AcqRel);
            self.workers[1].irq_status.fetch_and(!val, Ordering::AcqRel);
        }
        let notify = self.mmio.write_reg(off, val, &mut self.queues);
        if off == virtio::REG_QUEUE_READY && val != 0 {
            let qidx = self.mmio.queue_sel as usize;
            if qidx < 2 {
                self.activate_worker(qidx, vm_fd, mem);
            }
        }
        if let Some(qidx) = notify {
            if qidx < 2 && self.workers[qidx].active.load(Ordering::Acquire) == 0 {
                self.activate_worker(qidx, vm_fd, mem);
            }
        }
    }
}

struct PendingIo {
    iovs: [IoVec; 256],
    status_gpa: u64,
    head: u16,
    used_len: u32,
}

impl Default for PendingIo {
    fn default() -> Self {
        Self {
            iovs: [IoVec { base: std::ptr::null_mut(), len: 0 }; 256],
            status_gpa: 0,
            head: 0,
            used_len: 1,
        }
    }
}

fn flush_pending_uring(
    ring: &mut IoUring,
    pending: &[PendingIo],
    pending_count: &mut usize,
    mem: GuestMem,
    used_gpa: u64,
    qsize: u16,
    next_used: &mut u16,
    did_any: &mut bool,
) {
    if *pending_count == 0 {
        return;
    }
    let want = *pending_count as u32;
    let _ = ring.submit_and_wait(want);
    let mut cqes = [IoUringCqe::default(); 64];
    let mut remaining = *pending_count;
    while remaining > 0 {
        let got = ring.drain_cqes(&mut cqes);
        if got == 0 {
            let _ = ring.submit_and_wait(remaining as u32);
            continue;
        }
        for cqe in &cqes[..got] {
            let idx = cqe.user_data as usize;
            if idx < *pending_count {
                let p = &pending[idx];
                let st = if cqe.res >= 0 { VIRTIO_BLK_S_OK } else { VIRTIO_BLK_S_IOERR };
                let _ = mem.write_bytes(p.status_gpa, &[st]);
                let uslot = (*next_used % qsize) as u64;
                let _ = mem.write_u32_le(used_gpa + 4 + uslot * 8, p.head as u32);
                let _ = mem.write_u32_le(used_gpa + 4 + uslot * 8 + 4, if cqe.res >= 0 { p.used_len } else { 1 });
                *next_used = next_used.wrapping_add(1);
                *did_any = true;
            }
        }
        remaining = remaining.saturating_sub(got);
    }
    *pending_count = 0;
}

pub fn blk_worker_loop(w: Arc<BlkQueueWorker>) {
    while w.active.load(Ordering::Acquire) == 0 {
        if kvm::G_SHUTDOWN.load(Ordering::Acquire) != 0 || w.stop.load(Ordering::Acquire) != 0 {
            return;
        }
        sys::futex_wait(w.active.as_ptr(), 0, Some(5_000_000));
    }

    let (kick_fd, call_fd, disk_fd, readonly, mmap_ptr, mmap_len, desc_gpa, avail_gpa, used_gpa, qsize, serial, serial_len, mem, bw, ops) = {
        let g = w.inner.lock().unwrap();
        let Some(mem) = g.mem else { return };
        (
            g.kick_fd, g.call_fd, g.disk_fd, g.readonly, g.mmap_ptr, g.mmap_len, g.desc_gpa, g.avail_gpa,
            g.used_gpa, g.qsize, g.serial, g.serial_len, mem, g.bw.clone(), g.ops.clone(),
        )
    };

    let mut ring_opt = IoUring::new(128).ok().map(|mut r| {
        r.register_file(disk_fd);
        r
    });

    // Enforce minimal per-thread Seccomp-BPF filter after io_uring setup
    let _ = security::apply_seccomp_blk_thread();

    let mut pending: Vec<PendingIo> = (0..64).map(|_| PendingIo::default()).collect();
    let mut pending_count = 0usize;

    let mut pfd = [PollFd {
        fd: kick_fd,
        events: sys::POLLIN,
        revents: 0,
    }];
    let mut data_descs = [virtio::VringDesc::default(); 256];
    let mut iovs = [IoVec { base: std::ptr::null_mut(), len: 0 }; 256];

    while kvm::G_SHUTDOWN.load(Ordering::Acquire) == 0 && w.stop.load(Ordering::Acquire) == 0 {
        if kvm::G_PAUSED.load(Ordering::Acquire) != 0 {
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }
        if qsize == 0 {
            std::thread::sleep(Duration::from_millis(5));
            continue;
        }

        let mut next_avail = w.next_avail.load(Ordering::Acquire);
        let mut next_used = w.next_used.load(Ordering::Acquire);
        fence(Ordering::Acquire);
        let Some(avail_idx) = mem.read_u16_le(avail_gpa + 2) else { break };
        let mut did_any = false;

        while next_avail != avail_idx {
            let slot = (next_avail % qsize) as u64;
            let Some(head) = mem.read_u16_le(avail_gpa + 4 + slot * 2) else { break };
            next_avail = next_avail.wrapping_add(1);

            let mut chain_descs = [virtio::VringDesc::default(); 260];
            let mut nchain = 0usize;
            let mut cur = head;
            for _ in 0..260 {
                let mut dbuf = [0u8; 16];
                if !mem.read_bytes(desc_gpa + (cur as u64) * 16, &mut dbuf) {
                    break;
                }
                let d = virtio::VringDesc {
                    addr: u64::from_le_bytes(dbuf[0..8].try_into().unwrap()),
                    len: u32::from_le_bytes(dbuf[8..12].try_into().unwrap()),
                    flags: u16::from_le_bytes(dbuf[12..14].try_into().unwrap()),
                    next: u16::from_le_bytes(dbuf[14..16].try_into().unwrap()),
                };
                if (d.flags & VRING_DESC_F_INDIRECT) != 0 && d.len >= 16 {
                    let count = ((d.len / 16) as usize).min(260);
                    let mut ic = 0usize;
                    for _ in 0..count {
                        let mut ibuf = [0u8; 16];
                        if !mem.read_bytes(d.addr + (ic as u64) * 16, &mut ibuf) {
                            break;
                        }
                        let id = virtio::VringDesc {
                            addr: u64::from_le_bytes(ibuf[0..8].try_into().unwrap()),
                            len: u32::from_le_bytes(ibuf[8..12].try_into().unwrap()),
                            flags: u16::from_le_bytes(ibuf[12..14].try_into().unwrap()),
                            next: u16::from_le_bytes(ibuf[14..16].try_into().unwrap()),
                        };
                        chain_descs[nchain] = id;
                        nchain += 1;
                        if (id.flags & VRING_DESC_F_NEXT) == 0 || nchain >= 260 {
                            break;
                        }
                        ic = id.next as usize;
                    }
                    break;
                }
                chain_descs[nchain] = d;
                nchain += 1;
                if (d.flags & VRING_DESC_F_NEXT) == 0 || nchain >= 260 {
                    break;
                }
                cur = d.next;
            }

            if nchain < 2 {
                continue;
            }
            let hdr_d = chain_descs[0];
            let status_d = chain_descs[nchain - 1];
            let mut hdr_bytes = [0u8; 16];
            if hdr_d.len < 16 || !mem.read_bytes(hdr_d.addr, &mut hdr_bytes) {
                continue;
            }
            let req_type = u32::from_le_bytes(hdr_bytes[0..4].try_into().unwrap());
            let sector = u64::from_le_bytes(hdr_bytes[8..16].try_into().unwrap());
            let n_data = (nchain - 2).min(256);
            data_descs[..n_data].copy_from_slice(&chain_descs[1..1 + n_data]);

            let mut used_len = 1u32;
            let mut status = VIRTIO_BLK_S_OK;
            let mut deferred = false;

            if req_type == VIRTIO_BLK_T_IN || req_type == VIRTIO_BLK_T_OUT {
                TokenBucket::consume_shared(&ops, 1);
                let total_req: u64 = data_descs[..n_data].iter().map(|d| d.len as u64).sum();
                TokenBucket::consume_shared(&bw, total_req);
            }

            let byte_off = sector.checked_mul(512);
            match req_type {
                VIRTIO_BLK_T_IN => {
                    if let Some(mut boff) = byte_off {
                        if mmap_ptr.is_null() && ring_opt.is_some() {
                            if pending_count >= 64 {
                                flush_pending_uring(
                                    ring_opt.as_mut().unwrap(),
                                    &pending,
                                    &mut pending_count,
                                    mem,
                                    used_gpa,
                                    qsize,
                                    &mut next_used,
                                    &mut did_any,
                                );
                            }
                            let pw = &mut pending[pending_count];
                            let mut niov = 0usize;
                            let mut total_len = 0u32;
                            let mut ok = true;
                            for d in &data_descs[..n_data] {
                                if d.len == 0 {
                                    continue;
                                }
                                if (d.flags & VRING_DESC_F_WRITE) == 0 {
                                    ok = false;
                                    break;
                                }
                                let Some(ptr) = mem.slice_ptr(d.addr, d.len as usize) else {
                                    ok = false;
                                    break;
                                };
                                if niov > 0 && unsafe { pw.iovs[niov - 1].base.add(pw.iovs[niov - 1].len) } == ptr {
                                    pw.iovs[niov - 1].len += d.len as usize;
                                } else {
                                    pw.iovs[niov] = IoVec { base: ptr, len: d.len as usize };
                                    niov += 1;
                                }
                                total_len += d.len;
                            }
                            if ok && niov > 0 && ring_opt.as_mut().unwrap().push_rwv(io_uring::IORING_OP_READV, disk_fd, &pw.iovs[..niov], boff, pending_count as u64) {
                                pw.status_gpa = status_d.addr;
                                pw.head = head;
                                pw.used_len = 1 + total_len;
                                pending_count += 1;
                                deferred = true;
                                kvm::G_STAT_BLK_READS.fetch_add(1, Ordering::Relaxed);
                                kvm::G_STAT_BLK_READ_BYTES.fetch_add(total_len as u64, Ordering::Relaxed);
                                w.read_ops.fetch_add(1, Ordering::Relaxed);
                                w.read_bytes.fetch_add(total_len as u64, Ordering::Relaxed);
                            } else if !ok {
                                status = VIRTIO_BLK_S_IOERR;
                            }
                        }
                        if !deferred && status == VIRTIO_BLK_S_OK {
                            let mut niov = 0usize;
                            let mut total_len = 0u32;
                            let mut ok = true;
                            for d in &data_descs[..n_data] {
                                if d.len == 0 {
                                    continue;
                                }
                                if (d.flags & VRING_DESC_F_WRITE) == 0 {
                                    ok = false;
                                    break;
                                }
                                if !mmap_ptr.is_null() {
                                    let end = boff.saturating_add(d.len as u64) as usize;
                                    if end > mmap_len {
                                        ok = false;
                                        break;
                                    }
                                    let src = unsafe { std::slice::from_raw_parts(mmap_ptr.add(boff as usize), d.len as usize) };
                                    if mem.write_bytes(d.addr, src).is_err() {
                                        ok = false;
                                        break;
                                    }
                                    boff += d.len as u64;
                                    total_len += d.len;
                                } else {
                                    let Some(ptr) = mem.slice_ptr(d.addr, d.len as usize) else {
                                        ok = false;
                                        break;
                                    };
                                    if niov > 0 && unsafe { iovs[niov - 1].base.add(iovs[niov - 1].len) } == ptr {
                                        iovs[niov - 1].len += d.len as usize;
                                    } else {
                                        iovs[niov] = IoVec { base: ptr, len: d.len as usize };
                                        niov += 1;
                                    }
                                    total_len += d.len;
                                }
                            }
                            if ok && niov > 0 && sys::preadv_fd(disk_fd, &iovs[..niov], byte_off.unwrap()).is_err() {
                                ok = false;
                            }
                            if ok {
                                used_len += total_len;
                                kvm::G_STAT_BLK_READS.fetch_add(1, Ordering::Relaxed);
                                kvm::G_STAT_BLK_READ_BYTES.fetch_add(total_len as u64, Ordering::Relaxed);
                                w.read_ops.fetch_add(1, Ordering::Relaxed);
                                w.read_bytes.fetch_add(total_len as u64, Ordering::Relaxed);
                            } else {
                                status = VIRTIO_BLK_S_IOERR;
                            }
                        }
                    } else {
                        status = VIRTIO_BLK_S_IOERR;
                    }
                }
                VIRTIO_BLK_T_OUT => {
                    if readonly || byte_off.is_none() {
                        status = VIRTIO_BLK_S_IOERR;
                    } else if n_data > 0 {
                        let boff = byte_off.unwrap();
                        if ring_opt.is_some() {
                            if pending_count >= 64 {
                                flush_pending_uring(
                                    ring_opt.as_mut().unwrap(),
                                    &pending,
                                    &mut pending_count,
                                    mem,
                                    used_gpa,
                                    qsize,
                                    &mut next_used,
                                    &mut did_any,
                                );
                            }
                            let pw = &mut pending[pending_count];
                            let mut niov = 0usize;
                            let mut total_len = 0u32;
                            let mut ok = true;
                            for d in &data_descs[..n_data] {
                                if d.len == 0 {
                                    continue;
                                }
                                let Some(ptr) = mem.slice_ptr(d.addr, d.len as usize) else {
                                    ok = false;
                                    break;
                                };
                                if niov > 0 && unsafe { pw.iovs[niov - 1].base.add(pw.iovs[niov - 1].len) } == ptr {
                                    pw.iovs[niov - 1].len += d.len as usize;
                                } else {
                                    pw.iovs[niov] = IoVec { base: ptr, len: d.len as usize };
                                    niov += 1;
                                }
                                total_len += d.len;
                            }
                            if ok && niov > 0 && ring_opt.as_mut().unwrap().push_rwv(io_uring::IORING_OP_WRITEV, disk_fd, &pw.iovs[..niov], boff, pending_count as u64) {
                                pw.status_gpa = status_d.addr;
                                pw.head = head;
                                pw.used_len = 1;
                                pending_count += 1;
                                deferred = true;
                                kvm::G_STAT_BLK_WRITES.fetch_add(1, Ordering::Relaxed);
                                kvm::G_STAT_BLK_WRITE_BYTES.fetch_add(total_len as u64, Ordering::Relaxed);
                                w.write_ops.fetch_add(1, Ordering::Relaxed);
                                w.write_bytes.fetch_add(total_len as u64, Ordering::Relaxed);
                            } else if !ok {
                                status = VIRTIO_BLK_S_IOERR;
                            }
                        }
                        if !deferred && status == VIRTIO_BLK_S_OK {
                            let mut niov = 0usize;
                            let mut total_len = 0u32;
                            let mut ok = true;
                            for d in &data_descs[..n_data] {
                                if d.len == 0 {
                                    continue;
                                }
                                let Some(ptr) = mem.slice_ptr(d.addr, d.len as usize) else {
                                    ok = false;
                                    break;
                                };
                                iovs[niov] = IoVec { base: ptr, len: d.len as usize };
                                niov += 1;
                                total_len += d.len;
                            }
                            if !ok || (niov > 0 && sys::pwritev_fd(disk_fd, &iovs[..niov], boff).is_err()) {
                                status = VIRTIO_BLK_S_IOERR;
                            } else {
                                kvm::G_STAT_BLK_WRITES.fetch_add(1, Ordering::Relaxed);
                                kvm::G_STAT_BLK_WRITE_BYTES.fetch_add(total_len as u64, Ordering::Relaxed);
                                w.write_ops.fetch_add(1, Ordering::Relaxed);
                                w.write_bytes.fetch_add(total_len as u64, Ordering::Relaxed);
                            }
                        }
                    }
                }
                VIRTIO_BLK_T_FLUSH => {
                    if let Some(ring) = ring_opt.as_mut() {
                        flush_pending_uring(ring, &pending, &mut pending_count, mem, used_gpa, qsize, &mut next_used, &mut did_any);
                    }
                    if !readonly && sys::fdatasync_fd(disk_fd).is_err() {
                        status = VIRTIO_BLK_S_IOERR;
                    }
                }
                VIRTIO_BLK_T_DISCARD => {
                    if let Some(ring) = ring_opt.as_mut() {
                        flush_pending_uring(ring, &pending, &mut pending_count, mem, used_gpa, qsize, &mut next_used, &mut did_any);
                    }
                    if readonly {
                        status = VIRTIO_BLK_S_IOERR;
                    } else {
                        for d in &data_descs[..n_data] {
                            if d.len < 16 || (d.len % 16) != 0 {
                                status = VIRTIO_BLK_S_IOERR;
                                break;
                            }
                            let mut segs = vec![0u8; d.len as usize];
                            if !mem.read_bytes(d.addr, &mut segs) {
                                status = VIRTIO_BLK_S_IOERR;
                                break;
                            }
                            for seg in segs.chunks_exact(16) {
                                let d_sec = u64::from_le_bytes(seg[0..8].try_into().unwrap());
                                let d_num = u32::from_le_bytes(seg[8..12].try_into().unwrap()) as u64;
                                if let (Some(boff), Some(blen)) = (d_sec.checked_mul(512), d_num.checked_mul(512)) {
                                    if blen > 0
                                        && sys::fallocate_fd(disk_fd, sys::FALLOC_FL_PUNCH_HOLE | sys::FALLOC_FL_KEEP_SIZE, boff, blen).is_err()
                                    {
                                        let range = [boff, blen];
                                        let _ = sys::ioctl_raw(disk_fd, BLKDISCARD, range.as_ptr() as usize);
                                    }
                                }
                            }
                        }
                    }
                }
                VIRTIO_BLK_T_GET_ID => {
                    if n_data > 0 {
                        let d = data_descs[0];
                        let n = (d.len as usize).min(20);
                        let mut out = [0u8; 20];
                        let c = n.min(serial_len);
                        out[..c].copy_from_slice(&serial[..c]);
                        if mem.write_bytes(d.addr, &out[..n]).is_ok() {
                            used_len += n as u32;
                        } else {
                            status = VIRTIO_BLK_S_IOERR;
                        }
                    }
                }
                _ => status = VIRTIO_BLK_S_UNSUPP,
            }

            if !deferred {
                let _ = mem.write_bytes(status_d.addr, &[status]);
                let uslot = (next_used % qsize) as u64;
                let _ = mem.write_u32_le(used_gpa + 4 + uslot * 8, head as u32);
                let _ = mem.write_u32_le(used_gpa + 4 + uslot * 8 + 4, used_len);
                next_used = next_used.wrapping_add(1);
                did_any = true;
            }
        }

        if let Some(ring) = ring_opt.as_mut() {
            flush_pending_uring(ring, &pending, &mut pending_count, mem, used_gpa, qsize, &mut next_used, &mut did_any);
        }

        w.next_avail.store(next_avail, Ordering::Release);
        w.next_used.store(next_used, Ordering::Release);
        if did_any {
            fence(Ordering::Release);
            let _ = mem.write_u16_le(used_gpa + 2, next_used);
            w.irq_status.fetch_or(1, Ordering::AcqRel);
            let one = 1u64.to_le_bytes();
            let _ = sys::write_fd(call_fd, &one);
        }

        if let Ok(r) = sys::poll_fds(&mut pfd, 10) {
            if r > 0 {
                let mut cnt = [0u8; 8];
                let _ = sys::read_fd(kick_fd, &mut cnt);
            }
        }
    }
}
