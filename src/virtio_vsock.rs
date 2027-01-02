//! Hybrid virtio-vsock host Unix socket multiplexer with zero-alloc hot buffers,
//! non-blocking write queues, peer-credit flow control, half-close, and reset.
#![allow(dead_code)]

use crate::kvm::{self, GuestMem, KvmIoeventfd};
use crate::sys::{self, PollFd};
use crate::virtio::{self, VirtQueue, VirtioMmioState, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
use std::collections::VecDeque;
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
    pub last_credit_sent: u32,
    pub tx_cnt: u32,
    pub peer_buf_alloc: u32,
    pub peer_fwd_cnt: u32,
    pub pending_host_ok: bool,
    pub guest_initiated: bool,
    pub host_write_q: VecDeque<u8>,
}

impl VsockConn {
    pub fn peer_credit(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }

    pub fn flush_host_writes(&mut self) -> bool {
        while !self.host_write_q.is_empty() {
            let (s1, _) = self.host_write_q.as_slices();
            if s1.is_empty() {
                self.host_write_q.make_contiguous();
                continue;
            }
            match sys::write_fd(self.fd, s1) {
                Ok(0) => return false,
                Ok(n) => {
                    self.host_write_q.drain(..n);
                }
                Err(e) if e.raw_os_error() == Some(11 /* EAGAIN */) => break,
                Err(_) => return false,
            }
        }
        true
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
    tx_scratch: Vec<u8>,
    rx_scratch: Vec<u8>,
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
            tx_scratch: Vec::with_capacity(65536 + VSOCK_HDR_LEN),
            rx_scratch: vec![0u8; 65536],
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
            self.tx_scratch.clear();
            let mut idx = head;
            for _ in 0..64 {
                let Some(d) = self.queues[1].read_desc(mem, idx) else { break };
                if d.len > 0 && self.tx_scratch.len() + d.len as usize <= 262_144 {
                    let start = self.tx_scratch.len();
                    self.tx_scratch.resize(start + d.len as usize, 0);
                    let _ = mem.read_bytes(d.addr, &mut self.tx_scratch[start..]);
                }
                if (d.flags & VRING_DESC_F_NEXT) == 0 {
                    break;
                }
                idx = d.next;
            }
            self.queues[1].push_used(mem, head, 0);
            did = true;

            if self.tx_scratch.len() < VSOCK_HDR_LEN {
                continue;
            }
            let src_port = u32::from_le_bytes(self.tx_scratch[16..20].try_into().unwrap());
            let dst_port = u32::from_le_bytes(self.tx_scratch[20..24].try_into().unwrap());
            let data_len = u32::from_le_bytes(self.tx_scratch[24..28].try_into().unwrap()) as usize;
            let op = u16::from_le_bytes(self.tx_scratch[30..32].try_into().unwrap());
            let peer_buf = u32::from_le_bytes(self.tx_scratch[36..40].try_into().unwrap());
            let peer_fwd = u32::from_le_bytes(self.tx_scratch[40..44].try_into().unwrap());
            let pend = self.tx_scratch.len().min(VSOCK_HDR_LEN + data_len);

            match op {
                VSOCK_OP_REQUEST => {
                    let port_sock = format!("{}_{}", self.socket_path, dst_port);
                    if let Ok(fd) = sys::unix_connect(&port_sock, true) {
                        self.conns.push(VsockConn {
                            fd,
                            local_port: dst_port,
                            peer_port: src_port,
                            rx_cnt: 0,
                            last_credit_sent: 0,
                            tx_cnt: 0,
                            peer_buf_alloc: peer_buf,
                            peer_fwd_cnt: peer_fwd,
                            pending_host_ok: false,
                            guest_initiated: true,
                            host_write_q: VecDeque::new(),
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
                            c.host_write_q.extend(ok.as_bytes());
                            let _ = c.flush_host_writes();
                            c.pending_host_ok = false;
                        }
                    }
                }
                VSOCK_OP_RW => {
                    if let Some(pos) = self.conns.iter().position(|c| c.local_port == dst_port && c.peer_port == src_port) {
                        let payload_len = pend - VSOCK_HDR_LEN;
                        let mut send_credit: Option<u32> = None;
                        let mut dead = false;
                        {
                            let c = &mut self.conns[pos];
                            c.peer_buf_alloc = peer_buf;
                            c.peer_fwd_cnt = peer_fwd;
                            if payload_len > 0 {
                                let payload = &self.tx_scratch[VSOCK_HDR_LEN..pend];
                                if c.host_write_q.is_empty() {
                                    match sys::write_fd(c.fd, payload) {
                                        Ok(n) if n < payload.len() => c.host_write_q.extend(&payload[n..]),
                                        Ok(_) => {}
                                        Err(e) if e.raw_os_error() == Some(11) => c.host_write_q.extend(payload),
                                        Err(_) => dead = true,
                                    }
                                } else {
                                    c.host_write_q.extend(payload);
                                    if !c.flush_host_writes() {
                                        dead = true;
                                    }
                                }
                                c.rx_cnt = c.rx_cnt.wrapping_add(payload_len as u32);
                                kvm::G_STAT_VSOCK_TX_BYTES.fetch_add(payload_len as u64, Ordering::Relaxed);
                                if c.rx_cnt.wrapping_sub(c.last_credit_sent) >= 32768 {
                                    c.last_credit_sent = c.rx_cnt;
                                    send_credit = Some(c.rx_cnt);
                                }
                            }
                        }
                        if dead {
                            let c = self.conns.swap_remove(pos);
                            sys::close_fd(c.fd);
                            let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, dst_port, src_port, 0, VSOCK_OP_RST, 0, c.rx_cnt);
                            let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                        } else if let Some(rc) = send_credit {
                            let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, dst_port, src_port, 0, VSOCK_OP_CREDIT_UPDATE, 0, rc);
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
                    if let Some(c) = self.conns.iter_mut().find(|c| c.local_port == dst_port && c.peer_port == src_port) {
                        c.last_credit_sent = c.rx_cnt;
                        let rc = c.rx_cnt;
                        let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, dst_port, src_port, 0, VSOCK_OP_CREDIT_UPDATE, 0, rc);
                        let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                    }
                }
                VSOCK_OP_SHUTDOWN | VSOCK_OP_RST => {
                    if let Some(pos) = self.conns.iter().position(|c| c.local_port == dst_port && c.peer_port == src_port) {
                        let mut c = self.conns.swap_remove(pos);
                        let _ = c.flush_host_writes();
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
        let mut cnt = [0u8; 8];
        if self.rx_kick_fd >= 0 {
            let _ = sys::read_fd(self.rx_kick_fd, &mut cnt);
        }
        if self.tx_kick_fd >= 0 {
            let _ = sys::read_fd(self.tx_kick_fd, &mut cnt);
            self.process_tx(vm_fd, mem);
        }

        // Flush any queued host writes first
        let mut wi = 0usize;
        while wi < self.conns.len() {
            if !self.conns[wi].host_write_q.is_empty() && !self.conns[wi].flush_host_writes() {
                let c = self.conns.swap_remove(wi);
                sys::close_fd(c.fd);
                let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, c.local_port, c.peer_port, 0, VSOCK_OP_RST, 0, c.rx_cnt);
                let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                continue;
            }
            wi += 1;
        }

        // Accept host -> guest CONNECT <port>\n
        if self.listen_fd >= 0 {
            while let Ok(cfd) = sys::accept4(self.listen_fd, true) {
                let mut line = [0u8; 64];
                let mut got = 0usize;
                for _ in 0..5 {
                    match sys::read_fd(cfd, &mut line[got..]) {
                        Ok(0) => break,
                        Ok(n) => {
                            got += n;
                            if line[..got].contains(&b'\n') {
                                break;
                            }
                        }
                        Err(e) if e.raw_os_error() == Some(11) => {
                            let mut p = [PollFd { fd: cfd, events: sys::POLLIN, revents: 0 }];
                            let _ = sys::poll_fds(&mut p, 10);
                        }
                        Err(_) => break,
                    }
                }
                let s = std::str::from_utf8(&line[..got]).unwrap_or("").trim();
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
                            last_credit_sent: 0,
                            tx_cnt: 0,
                            peer_buf_alloc: 65536,
                            peer_fwd_cnt: 0,
                            pending_host_ok: true,
                            guest_initiated: false,
                            host_write_q: VecDeque::new(),
                        });
                        let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, local_port, peer_port, 0, VSOCK_OP_REQUEST, 0, 0);
                        let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                        continue;
                    }
                }
                sys::close_fd(cfd);
            }
        }

        // Stream host socket data -> guest RX queue (batch up to 16 packets per conn per poll!)
        let mut idx = 0usize;
        while idx < self.conns.len() {
            if self.conns[idx].pending_host_ok {
                idx += 1;
                continue;
            }
            let mut closed = false;
            for _ in 0..16 {
                let Some(head) = self.queues[0].peek_avail(mem) else { break };
                let cap = self.queues[0]
                    .read_desc(mem, head)
                    .map_or(4096, |d| {
                        let mut total = if d.len as usize > VSOCK_HDR_LEN {
                            (d.len as usize) - VSOCK_HDR_LEN
                        } else {
                            0
                        };
                        let mut cur = d;
                        for _ in 0..16 {
                            if (cur.flags & VRING_DESC_F_NEXT) == 0 {
                                break;
                            }
                            let Some(dn) = self.queues[0].read_desc(mem, cur.next) else { break };
                            total += dn.len as usize;
                            cur = dn;
                        }
                        if total == 0 { 4096 } else { total }
                    })
                    .min(self.rx_scratch.len());
                let credit = self.conns[idx].peer_credit() as usize;
                if credit == 0 {
                    break;
                }
                let to_read = cap.min(credit);
                let fd = self.conns[idx].fd;
                match sys::read_fd(fd, &mut self.rx_scratch[..to_read]) {
                    Ok(0) => {
                        let c = self.conns.swap_remove(idx);
                        sys::close_fd(c.fd);
                        let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, c.local_port, c.peer_port, 0, VSOCK_OP_SHUTDOWN, 3, c.rx_cnt);
                        let _ = self.push_rx_pkt(vm_fd, mem, &h, &[]);
                        closed = true;
                        break;
                    }
                    Ok(n) => {
                        self.conns[idx].tx_cnt = self.conns[idx].tx_cnt.wrapping_add(n as u32);
                        let (lp, pp, rxc) = (self.conns[idx].local_port, self.conns[idx].peer_port, self.conns[idx].rx_cnt);
                        let h = Self::encode_hdr(VSOCK_HOST_CID, self.cid, lp, pp, n as u32, VSOCK_OP_RW, 0, rxc);
                        let mut data_copy = [0u8; 65536];
                        data_copy[..n].copy_from_slice(&self.rx_scratch[..n]);
                        if self.push_rx_pkt(vm_fd, mem, &h, &data_copy[..n]) {
                            kvm::G_STAT_VSOCK_RX_BYTES.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                    Err(_) => break,
                }
            }
            if !closed {
                idx += 1;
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
