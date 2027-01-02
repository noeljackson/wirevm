//! Minimal vhost-user-fs (virtio-fs) client for virtiofsd mounts.
#![allow(dead_code)]

use crate::kvm::{self, GuestMem, KvmIoeventfd, KvmIrqfd};
use crate::sys::{self, PollFd};
use crate::virtio::{self, VirtQueue, VirtioMmioState};
use std::io;
use std::os::fd::RawFd;

pub const VIRTIO_ID_FS: u32 = 26;

const VHOST_USER_GET_FEATURES: u32 = 1;
const VHOST_USER_SET_FEATURES: u32 = 2;
const VHOST_USER_SET_OWNER: u32 = 3;
const VHOST_USER_SET_MEM_TABLE: u32 = 5;
const VHOST_USER_SET_VRING_NUM: u32 = 8;
const VHOST_USER_SET_VRING_ADDR: u32 = 9;
const VHOST_USER_SET_VRING_BASE: u32 = 10;
const VHOST_USER_SET_VRING_KICK: u32 = 12;
const VHOST_USER_SET_VRING_CALL: u32 = 13;
const VHOST_USER_SET_VRING_ENABLE: u32 = 18;
const VHOST_USER_FLAG_VERSION1: u32 = 0x1;

#[derive(Clone)]
pub struct FsSpec {
    pub tag: String,
    pub socket_path: String,
}

fn send_vhost(sock: RawFd, msg: &[u8], fd_opt: Option<RawFd>) -> io::Result<()> {
    if let Some(fd) = fd_opt {
        sys::send_msg_with_fd(sock, msg, fd)?;
    } else {
        let mut done = 0usize;
        while done < msg.len() {
            let n = sys::write_fd(sock, &msg[done..])?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "vhost eof"));
            }
            done += n;
        }
    }
    Ok(())
}

fn recv_exact(sock: RawFd, dst: &mut [u8]) -> io::Result<()> {
    let mut done = 0usize;
    while done < dst.len() {
        match sys::read_fd(sock, &mut dst[done..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "vhost eof")),
            Ok(n) => done += n,
            Err(e) if e.raw_os_error() == Some(11) => {
                let mut p = [PollFd { fd: sock, events: sys::POLLIN, revents: 0 }];
                if sys::poll_fds(&mut p, 2000)? == 0 {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "vhost timeout"));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub struct VirtioFs {
    pub slot: u32,
    pub mmio: VirtioMmioState,
    pub queues: [VirtQueue; 2],
    pub tag: [u8; 36],
    pub sock_fd: RawFd,
    pub memfd: RawFd,
    pub guest_mem: GuestMem,
    pub configured: bool,
}

impl VirtioFs {
    pub fn open(spec: &FsSpec, slot: u32, irq: u32, memfd: RawFd, guest_mem: GuestMem) -> io::Result<Self> {
        let fd = sys::unix_connect(&spec.socket_path, false)?;
        let mut h = [0u8; 12];
        h[0..4].copy_from_slice(&VHOST_USER_SET_OWNER.to_le_bytes());
        h[4..8].copy_from_slice(&VHOST_USER_FLAG_VERSION1.to_le_bytes());
        send_vhost(fd, &h, None)?;
        h[0..4].copy_from_slice(&VHOST_USER_GET_FEATURES.to_le_bytes());
        send_vhost(fd, &h, None)?;
        let mut resp = [0u8; 20];
        recv_exact(fd, &mut resp)?;
        let backend_feats = u64::from_le_bytes(resp[12..20].try_into().unwrap());

        let mut tag = [0u8; 36];
        let tlen = spec.tag.len().min(36);
        tag[..tlen].copy_from_slice(&spec.tag.as_bytes()[..tlen]);

        Ok(Self {
            slot,
            mmio: VirtioMmioState::new(VIRTIO_ID_FS, irq, backend_feats & ((1 << 32) | (1 << 28) | (1 << 29))),
            queues: [VirtQueue::new(1024), VirtQueue::new(1024)],
            tag,
            sock_fd: fd,
            memfd,
            guest_mem,
            configured: false,
        })
    }

    pub fn mmio_read(&self, off: u64, len: u64) -> u64 {
        if off >= virtio::REG_CONFIG_BASE {
            let rel = (off - virtio::REG_CONFIG_BASE) as usize;
            let mut cfg = [0u8; 40];
            cfg[0..36].copy_from_slice(&self.tag);
            cfg[36..40].copy_from_slice(&1u32.to_le_bytes());
            let mut out = 0u64;
            for i in 0..len.min(8) as usize {
                if rel + i < 40 {
                    out |= (cfg[rel + i] as u64) << (i * 8);
                }
            }
            return out;
        }
        self.mmio.read_reg(off, &self.queues)
    }

    fn setup_backend(&mut self, vm_fd: RawFd) {
        if self.configured || self.memfd < 0 {
            return;
        }
        let mut fmsg = [0u8; 20];
        fmsg[0..4].copy_from_slice(&VHOST_USER_SET_FEATURES.to_le_bytes());
        fmsg[4..8].copy_from_slice(&VHOST_USER_FLAG_VERSION1.to_le_bytes());
        fmsg[8..12].copy_from_slice(&8u32.to_le_bytes());
        fmsg[12..20].copy_from_slice(&self.mmio.driver_features.to_le_bytes());
        if send_vhost(self.sock_fd, &fmsg, None).is_err() {
            return;
        }

        let mut mmsg = [0u8; 52];
        mmsg[0..4].copy_from_slice(&VHOST_USER_SET_MEM_TABLE.to_le_bytes());
        mmsg[4..8].copy_from_slice(&VHOST_USER_FLAG_VERSION1.to_le_bytes());
        mmsg[8..12].copy_from_slice(&40u32.to_le_bytes());
        mmsg[12..16].copy_from_slice(&1u32.to_le_bytes());
        mmsg[28..36].copy_from_slice(&self.guest_mem.size.to_le_bytes());
        mmsg[36..44].copy_from_slice(&(self.guest_mem.base as u64).to_le_bytes());
        if send_vhost(self.sock_fd, &mmsg, Some(self.memfd)).is_err() {
            return;
        }

        let mmio_gpa = kvm::VIRTIO_MMIO_BASE_GPA + (self.slot as u64) * kvm::VIRTIO_MMIO_STRIDE;
        for q in 0..2usize {
            let vq = self.queues[q];
            let Some(da) = self.guest_mem.gpa_to_off(vq.desc_gpa, 16) else { return };
            let Some(aa) = self.guest_mem.gpa_to_off(vq.avail_gpa, 4) else { return };
            let Some(ua) = self.guest_mem.gpa_to_off(vq.used_gpa, 4) else { return };

            let mut smsg = [0u8; 20];
            smsg[0..4].copy_from_slice(&VHOST_USER_SET_VRING_NUM.to_le_bytes());
            smsg[4..8].copy_from_slice(&VHOST_USER_FLAG_VERSION1.to_le_bytes());
            smsg[8..12].copy_from_slice(&8u32.to_le_bytes());
            smsg[12..16].copy_from_slice(&(q as u32).to_le_bytes());
            smsg[16..20].copy_from_slice(&(vq.size as u32).to_le_bytes());
            if send_vhost(self.sock_fd, &smsg, None).is_err() { return; }

            smsg[0..4].copy_from_slice(&VHOST_USER_SET_VRING_BASE.to_le_bytes());
            smsg[16..20].copy_from_slice(&0u32.to_le_bytes());
            if send_vhost(self.sock_fd, &smsg, None).is_err() { return; }

            let mut amsg = [0u8; 52];
            amsg[0..4].copy_from_slice(&VHOST_USER_SET_VRING_ADDR.to_le_bytes());
            amsg[4..8].copy_from_slice(&VHOST_USER_FLAG_VERSION1.to_le_bytes());
            amsg[8..12].copy_from_slice(&40u32.to_le_bytes());
            amsg[12..16].copy_from_slice(&(q as u32).to_le_bytes());
            amsg[20..28].copy_from_slice(&(self.guest_mem.base as u64 + da as u64).to_le_bytes());
            amsg[28..36].copy_from_slice(&(self.guest_mem.base as u64 + ua as u64).to_le_bytes());
            amsg[36..44].copy_from_slice(&(self.guest_mem.base as u64 + aa as u64).to_le_bytes());
            if send_vhost(self.sock_fd, &amsg, None).is_err() { return; }

            let Ok(kfd) = sys::eventfd2(0, sys::EFD_NONBLOCK | sys::EFD_CLOEXEC) else { return };
            let Ok(cfd) = sys::eventfd2(0, sys::EFD_NONBLOCK | sys::EFD_CLOEXEC) else {
                sys::close_fd(kfd);
                return;
            };
            let ioev = KvmIoeventfd {
                datamatch: q as u64,
                addr: mmio_gpa + virtio::REG_QUEUE_NOTIFY,
                len: 4,
                fd: kfd,
                flags: kvm::KVM_IOEVENTFD_FLAG_DATAMATCH,
                pad: [0; 36],
            };
            let _ = sys::ioctl_raw(vm_fd, kvm::KVM_IOEVENTFD, &ioev as *const _ as usize);
            let irqfd = KvmIrqfd { fd: cfd as u32, gsi: self.mmio.irq, flags: 0, resamplefd: 0, pad: [0; 16] };
            let _ = sys::ioctl_raw(vm_fd, kvm::KVM_IRQFD, &irqfd as *const _ as usize);

            let mut fdmsg = [0u8; 20];
            fdmsg[0..4].copy_from_slice(&VHOST_USER_SET_VRING_KICK.to_le_bytes());
            fdmsg[4..8].copy_from_slice(&VHOST_USER_FLAG_VERSION1.to_le_bytes());
            fdmsg[8..12].copy_from_slice(&8u32.to_le_bytes());
            fdmsg[12..20].copy_from_slice(&(q as u64).to_le_bytes());
            if send_vhost(self.sock_fd, &fdmsg, Some(kfd)).is_err() { return; }

            fdmsg[0..4].copy_from_slice(&VHOST_USER_SET_VRING_CALL.to_le_bytes());
            if send_vhost(self.sock_fd, &fdmsg, Some(cfd)).is_err() { return; }

            smsg[0..4].copy_from_slice(&VHOST_USER_SET_VRING_ENABLE.to_le_bytes());
            smsg[16..20].copy_from_slice(&1u32.to_le_bytes());
            if send_vhost(self.sock_fd, &smsg, None).is_err() { return; }
        }
        self.configured = true;
    }

    pub fn mmio_write(&mut self, vm_fd: RawFd, off: u64, val: u32) {
        if off >= virtio::REG_CONFIG_BASE {
            return;
        }
        let _ = self.mmio.write_reg(off, val, &mut self.queues);
        if off == virtio::REG_STATUS && (val & 4) != 0 && self.queues[0].ready && self.queues[1].ready {
            self.setup_backend(vm_fd);
        }
    }
}
