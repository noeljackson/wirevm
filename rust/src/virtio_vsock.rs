//! Hybrid virtio-vsock host Unix socket multiplexer with peer-credit flow control, half-close, and reset.
#![allow(dead_code)]

use crate::kvm::{self, GuestMem, KvmIoeventfd};
use crate::sys;
use crate::virtio::{self, VirtQueue, VirtioMmioState, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
use std::os::fd::RawFd;
use std::sync::atomic::Ordering;

const VSOCK_HOST_CID: u64 = 2;
const VSOCK_TYPE_STREAM: u16 = 1;
const VSOCK_OP_REQUEST: u16 = 1;
const VSOCK_OP_RESPONSE: u16 = 2;
const VSOCK_OP_RST: u16 = 3;
const VSOCK_OP_SHUTDOWN: u16 = 4;
const VSOCK_OP_RW: u16 = 5;
const VSOCK_OP_CREDIT_UPDATE: u16 = 6;
const VSOCK_OP_CREDIT_REQUEST: u16 = 7;

const VSOCK_HDR_LEN: usize = 44;
const HOST_BUF_ALLOC: u32 = 262_144;

#[derive(Clone)]
pub struct VsockSpec {
    pub cid: u64,
    pub socket_path: String,
    pub id: String,
}

pub struct VsockConn {
    pub fd: RawFd,
    pub local_port: u32,
    pub peer_port: u32,
    pub rx_cnt: u32,
    pub tx_cnt: u32,
    pub peer_buf_alloc: u32,
    pub peer_fwd_cnt: u32,
    pub pending_host_ok: bool,
    pub guest_initiated: bool,
}

impl VsockConn {
    pub fn peer_credit(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }
}

pub struct VirtioVsock {
    pub slot: u32,
    pub mmio: VirtioMmioState,
    pub queues: [VirtQueue; 3], // 0=RX, 1=TX, 2=EV
    pub cid: u64,
    pub socket_path: String,
    pub id: String,
    pub listen_fd: RawFd,
    pub rx_kick_fd: RawFd,
    pub tx_kick_fd: RawFd,
    next_host_port: u32,
    pub conns: Vec<VsockConn>,
}

impl VirtioVsock {
    pub fn new(spec: &VsockSpec, slot: u32, irq: u32) -> Self {
        let listen_fd = sys::unix_listen(&spec.socket_path, true).unwrap_or(-1);
        Self {
            slot,
            mmio: VirtioMmioState::new(virtio::VIRTIO_ID_VSOCK, irq, 0),
            queues: [VirtQueue::new(128), VirtQueue::new(128), VirtQueue::new(16)],
            cid: spec.cid,
            socket_path: spec.socket_path.clone(),
            id: spec.id.clone(),
            listen_fd,
            rx_kick_fd: -1,
            tx_kick_fd: -1,
            next_host_port: 10000,
            conns: Vec::new(),
        }
    }

    pub fn mmio_read(&self, off: u64, len: u64) -> u64 {
        if off >= virtio::REG_CONFIG_BASE {
            let rel = (off - virtio::REG_CONFIG_BASE) as usize;
            let cfg = self.cid.to_le_bytes();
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

    fn encode_hdr(
        src_cid: u64,
        dst_cid: u64,
        src_port: u32,
        dst_port: u32,
        len: u32,
        op: u16,
        flags: u32,
        fwd_cnt: u32,
    ) -> [u8; VSOCK_HDR_LEN] {
        let mut h = [0u8; VSOCK_HDR_LEN];
        h[0..8].copy_from_slice(&src_cid.to_le_bytes());
        h[8..16].copy_from_slice(&dst_cid.to_le_bytes());
        h[16..20].copy_from_slice(&src_port.to_le_bytes());
        h[20..24].copy_from_slice(&dst_port.to_le_bytes());
        h[24..28].copy_from_slice(&len.to_le_bytes());
        h[28..30].copy_from_slice(&VSOCK_TYPE_STREAM.to_le_bytes());
        h[30..32].copy_from_slice(&op.to_le_bytes());
        h[32..36].copy_from_slice(&flags.to_le_bytes());
        h[36..40].copy_from_slice(&HOST_BUF_ALLOC.to_le_bytes());
        h[40..44].copy_from_slice(&fwd_cnt.to_le_bytes());
        h
    }

    fn push_rx_pkt(&mut self, vm_fd: RawFd, mem: GuestMem, hdr: &[u8; VSOCK_HDR_LEN], payload: &[u8]) -> bool {
        let Some(head) = self.queues[0].pop_avail(mem) else { return false };
        let Some(d0) = self.queues[0].read_desc(mem, head) else {
            self.queues[0].push_used(mem, head, 0);
            return false;
        };
        let mut written = 0u32;
        if (d0.flags & VRING_DESC_F_WRITE) != 0 && d0.len as usize >= VSOCK_HDR_LEN {
            let _ = mem.write_bytes(d0.addr, hdr);
            written = VSOCK_HDR_LEN as u32;
            let mut rem = payload;
            if (d0.len as usize) > VSOCK_HDR_LEN && !rem.is_empty() {
                let take = rem.len().min((d0.len as usize) - VSOCK_HDR_LEN);
                let _ = mem.write_bytes(d0.addr + VSOCK_HDR_LEN as u64, &rem[..take]);
                written += take as u32;
                rem = &rem[take..];
            }
            let mut cur = d0;
            while !rem.is_empty() && (cur.flags & VRING_DESC_F_NEXT) != 0 {
                let Some(dn) = self.queues[0].read_desc(mem, cur.next) else { break };
                if (dn.flags & VRING_DESC_F_WRITE) != 0 && dn.len > 0 {
                    let take = rem.len().min(dn.len as usize);
                    let _ = mem.write_bytes(dn.addr, &rem[..take]);
                    written += take as u32;
                    rem = &rem[take..];
                }
                cur = dn;
            }
        }
        self.queues[0].push_used(mem, head, written);
        self.mmio.raise_irq(vm_fd);
        true
    }

    fn process_tx(&mut self, vm_fd: RawFd, mem: GuestMem) {
        let mut did = false;
        while let Some(head) = self.queues[1].pop_avail(mem) {
            let mut pkt = Vec::new();
            let mut idx = head;
            for _ in 0..64 {
                let Some(d) = self.queues[1].read_desc(mem, idx) else { break };
                if d.len > 0 {
                    let start = pkt.len();
                    pkt.resize(start + d.len as usize, 0);
                    let _ = mem.read_bytes(d.addr, &mut pkt[start..]);
                }
                if (d.flags & VRING_DESC_F_NEXT) == 0 {
                    break;
                }
                idx = d.next;
            }
            self.queues[1].push_used(mem, head, 0);
            did = true;

            if pkt.len() < VSOCK_HDR_LEN {
                continue;
            }
            let src_port = u32::from_le_bytes(pkt[16..20].try_into().unwrap());
            let dst_port = u32::from_le_bytes(pkt[20..24].try_into().unwrap());
            let data_len = u32::from_le_bytes(pkt[24..28].try_into().unwrap()) as usize;
            let op = u16::from_le_bytes(pkt[30..32].try_into().unwrap());
            let peer_buf = u32::from_le_bytes(pkt[36..40].try_into().unwrap());
            let peer_fwd = u32::from_le_bytes(pkt[40..44].try_into().unwrap());
            let payload = &pkt[VSOCK_HDR_LEN..pkt.len().min(VSOCK_HDR_LEN + data_len)];

            match op {
                VSOCK_OP_REQUEST => {
                    let port_sock = format!("{}_{}", self.socket_path, dst_port);
                    if let Ok(fd) = sys::unix_connect(&port_sock, true) {
                        self.conns.push(VsockConn {
                            fd,
                            local_port: dst_port,
                            peer_port: src_port,
                            rx_cnt: 0,
                            tx_cnt: 0,
                            peer_buf_alloc: peer_buf,
                            peer_fwd_cnt: peer_fwd,
                            pending_host_ok: false,
                            guest_initiated: true,
                        });
                        let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, dst_port, src_port, 0, VSOCK_OP_RESPONSE, 0, 0);
                        let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                    } else {
                        let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, dst_port, src_port, 0, VSOCK_OP_RST, 0, 0);
                        let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                    }
                }
                VSOCK_OP_RESPONSE => {
                    if let Some(c) = self.conns.iter_mut().find(|c| c.local_port == dst_port && c.peer_port == src_port) {
                        c.peer_buf_alloc = peer_buf;
                        c.peer_fwd_cnt = peer_fwd;
                        if c.pending_host_ok {
                            let ok = format!("OK {}\n", c.local_port);
                            let _ = sys::write_fd(c.fd, ok.as_bytes());
                            c.pending_host_ok = false;
                        }
                    }
                }
                VSOCK_OP_RW => {
                    if let Some(pos) = self.conns.iter().position(|c| c.local_port == dst_port && c.peer_port == src_port) {
                        let (fd, rx_cnt) = {
                            let c = &mut self.conns[pos];
                            c.peer_buf_alloc = peer_buf;
                            c.peer_fwd_cnt = peer_fwd;
                            c.rx_cnt = c.rx_cnt.wrapping_add(payload.len() as u32);
                            (c.fd, c.rx_cnt)
                        };
                        if !payload.is_empty() {
                            let _ = sys::write_fd(fd, payload);
                            kvm::G_STAT_VSOCK_TX_BYTES.fetch_add(payload.len() as u64, Ordering::Relaxed);
                        }
                        if rx_cnt % 65536 < payload.len() as u32 {
                            let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, dst_port, src_port, 0, VSOCK_OP_CREDIT_UPDATE, 0, rx_cnt);
                            let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                        }
                    }
                }
                VSOCK_OP_CREDIT_UPDATE => {
                    if let Some(c) = self.conns.iter_mut().find(|c| c.local_port == dst_port && c.peer_port == src_port) {
                        c.peer_buf_alloc = peer_buf;
                        c.peer_fwd_cnt = peer_fwd;
                    }
                }
                VSOCK_OP_CREDIT_REQUEST => {
                    if let Some(c) = self.conns.iter().find(|c| c.local_port == dst_port && c.peer_port == src_port) {
                        let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, dst_port, src_port, 0, VSOCK_OP_CREDIT_UPDATE, 0, c.rx_cnt);
                        let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                    }
                }
                VSOCK_OP_SHUTDOWN | VSOCK_OP_RST => {
                    if let Some(pos) = self.conns.iter().position(|c| c.local_port == dst_port && c.peer_port == src_port) {
                        let c = self.conns.swap_remove(pos);
                        sys::close_fd(c.fd);
                        if op == VSOCK_OP_SHUTDOWN {
                            let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, dst_port, src_port, 0, VSOCK_OP_RST, 0, c.rx_cnt);
                            let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                        }
                    }
                }
                _ => {}
            }
        }
        if did {
            self.mmio.raise_irq(vm_fd);
        }
    }

    pub fn poll_host(&mut self, vm_fd: RawFd, mem: GuestMem) {
        // Drain ioeventfd kicks
        let mut cnt = [0u8; 8];
        if self.rx_kick_fd >= 0 {
            let _ = sys::read_fd(self.rx_kick_fd, &mut cnt);
        }
        if self.tx_kick_fd >= 0 {
            let _ = sys::read_fd(self.tx_kick_fd, &mut cnt);
            self.process_tx(vm_fd, mem);
        }

        // Accept host -> guest CONNECT <port>\n
        if self.listen_fd >= 0 {
            while let Ok(cfd) = sys::accept4(self.listen_fd, true) {
                let mut line = [0u8; 64];
                let n = sys::read_fd(cfd, &mut line).unwrap_or(0);
                let s = std::str::from_utf8(&line[..n]).unwrap_or("").trim();
                if let Some(port_s) = s.strip_prefix("CONNECT ") {
                    if let Ok(peer_port) = port_s.trim().parse::<u32>() {
                        if self.queues[0].peek_avail(mem).is_none() {
                            sys::close_fd(cfd);
                            continue;
                        }
                        let local_port = self.next_host_port;
                        self.next_host_port = self.next_host_port.wrapping_add(1);
                        self.conns.push(VsockConn {
                            fd: cfd,
                            local_port,
                            peer_port,
                            rx_cnt: 0,
                            tx_cnt: 0,
                            peer_buf_alloc: 65536,
                            peer_fwd_cnt: 0,
                            pending_host_ok: true,
                            guest_initiated: false,
                        });
                        let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, local_port, peer_port, 0, VSOCK_OP_REQUEST, 0, 0);
                        let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                        continue;
                    }
                }
                sys::close_fd(cfd);
            }
        }

        // Forward host socket data -> guest RX queue (respecting peer credit + RX descriptor cap)
        let mut idx = 0usize;
        while idx < self.conns.len() {
            if self.conns[idx].pending_host_ok {
                idx += 1;
                continue;
            }
            let Some(head) = self.queues[0].peek_avail(mem) else { break };
            let cap = self.queues[0]
                .read_desc(mem, head)
                .map_or(4096, |d| {
                    if d.len as usize > VSOCK_HDR_LEN {
                        (d.len as usize) - VSOCK_HDR_LEN
                    } else {
                        4096
                    }
                })
                .min(65536);
            let credit = self.conns[idx].peer_credit() as usize;
            if credit == 0 {
                idx += 1;
                continue;
            }
            let to_read = cap.min(credit);
            let mut buf = vec![0u8; to_read];
            match sys::read_fd(self.conns[idx].fd, &mut buf) {
                Ok(0) => {
                    let c = self.conns.swap_remove(idx);
                    sys::close_fd(c.fd);
                    let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, c.local_port, c.peer_port, 0, VSOCK_OP_SHUTDOWN, 3, c.rx_cnt);
                    let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                }
                Ok(n) => {
                    self.conns[idx].tx_cnt = self.conns[idx].tx_cnt.wrapping_add(n as u32);
                    let (lp, pp, rxc) = (self.conns[idx].local_port, self.conns[idx].peer_port, self.conns[idx].rx_cnt);
                    let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, lp, pp, n as u32, VSOCK_OP_RW, 0, rxc);
                    if self.push_rx_pkt(vm_fd, mem, &h, &buf[..n]) {
                        kvm::G_STAT_VSOCK_RX_BYTES.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    idx += 1;
                }
                Err(_) => {
                    idx += 1;
                }
            }
        }
    }

    pub fn mmio_write(&mut self, vm_fd: RawFd, mem: GuestMem, off: u64, val: u32) {
        let notify = self.mmio.write_reg(off, val, &mut self.queues);
        if off == virtio::REG_QUEUE_READY && val != 0 && vm_fd >= 0 {
            let qsel = self.mmio.queue_sel;
            let mmio_gpa = kvm::VIRTIO_MMIO_BASE_GPA + (self.slot as u64) * kvm::VIRTIO_MMIO_STRIDE;
            if qsel == 0 && self.rx_kick_fd < 0 {
                if let Ok(efd) = sys::eventfd2(0, sys::EFD_NONBLOCK | sys::EFD_CLOEXEC) {
                    let ioev = KvmIoeventfd {
                        datamatch: 0,
                        addr: mmio_gpa + virtio::REG_QUEUE_NOTIFY,
                        len: 4,
                        fd: efd,
                        flags: kvm::KVM_IOEVENTFD_FLAG_DATAMATCH,
                        pad: [0; 36],
                    };
                    if sys::ioctl_raw(vm_fd, kvm::KVM_IOEVENTFD, &ioev as *const _ as usize) >= 0 {
                        self.rx_kick_fd = efd;
                    } else {
                        sys::close_fd(efd);
                    }
                }
            } else if qsel == 1 && self.tx_kick_fd < 0 {
                if let Ok(efd) = sys::eventfd2(0, sys::EFD_NONBLOCK | sys::EFD_CLOEXEC) {
                    let ioev = KvmIoeventfd {
                        datamatch: 1,
                        addr: mmio_gpa + virtio::REG_QUEUE_NOTIFY,
                        len: 4,
                        fd: efd,
                        flags: kvm::KVM_IOEVENTFD_FLAG_DATAMATCH,
                        pad: [0; 36],
                    };
                    if sys::ioctl_raw(vm_fd, kvm::KVM_IOEVENTFD, &ioev as *const _ as usize) >= 0 {
                        self.tx_kick_fd = efd;
                    } else {
                        sys::close_fd(efd);
                    }
                }
            }
        }
        if notify == Some(1) {
            self.process_tx(vm_fd, mem);
        }
    }
}
