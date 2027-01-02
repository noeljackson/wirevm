//! Zero-dependency native Linux io_uring wrapper for pipelined async virtio-blk READV/WRITEV.
#![allow(dead_code)]

use crate::sys::{self, IoVec, nr};
use std::io;
use std::os::fd::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

const IORING_OFF_SQ_RING: u64 = 0;
const IORING_OFF_CQ_RING: u64 = 0x0800_0000;
const IORING_OFF_SQES: u64 = 0x1000_0000;
const IORING_FEAT_SINGLE_MMAP: u32 = 1 << 0;
const IORING_ENTER_GETEVENTS: usize = 1 << 0;
const IORING_REGISTER_FILES: usize = 2;

pub const IOSQE_FIXED_FILE: u8 = 1 << 0;
pub const IORING_OP_READV: u8 = 1;
pub const IORING_OP_WRITEV: u8 = 2;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoSqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    flags: u32,
    dropped: u32,
    array: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoCqringOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    overflow: u32,
    cqes: u32,
    flags: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoUringParams {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: IoSqringOffsets,
    cq_off: IoCqringOffsets,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoUringSqe {
    pub opcode: u8,
    pub flags: u8,
    pub ioprio: u16,
    pub fd: i32,
    pub off: u64,
    pub addr: u64,
    pub len: u32,
    pub op_flags: u32,
    pub user_data: u64,
    pub buf_index: u16,
    pub personality: u16,
    pub splice_fd_in: i32,
    pub pad2: [u64; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct IoUringCqe {
    pub user_data: u64,
    pub res: i32,
    pub flags: u32,
}

pub struct IoUring {
    fd: RawFd,
    sq_ring_ptr: *mut u8,
    sq_ring_sz: usize,
    cq_ring_ptr: *mut u8,
    cq_ring_sz: usize,
    single_mmap: bool,
    sqes_ptr: *mut IoUringSqe,
    sqes_sz: usize,
    sq_head: *const AtomicU32,
    sq_tail: *const AtomicU32,
    sq_mask: u32,
    sq_entries: u32,
    sq_array: *mut u32,
    cq_head: *const AtomicU32,
    cq_tail: *const AtomicU32,
    cq_mask: u32,
    cqes: *const IoUringCqe,
    local_sq_tail: u32,
    pending_submit: u32,
    pub fixed_file_registered: bool,
}

impl IoUring {
    pub fn new(entries: u32) -> io::Result<Self> {
        let mut params = IoUringParams::default();
        let r = unsafe { sys::syscall2(nr::IO_URING_SETUP, entries as usize, &mut params as *mut _ as usize) };
        let fd = sys::cvt(r)? as RawFd;

        let sq_sz = params.sq_off.array as usize + (params.sq_entries as usize) * size_of::<u32>();
        let cq_sz = params.cq_off.cqes as usize + (params.cq_entries as usize) * size_of::<IoUringCqe>();
        let single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;
        let map_sq_sz = if single_mmap { sq_sz.max(cq_sz) } else { sq_sz };

        let sq_ring_ptr = match sys::mmap(
            ptr::null_mut(),
            map_sq_sz,
            sys::PROT_READ | sys::PROT_WRITE,
            sys::MAP_SHARED,
            fd,
            IORING_OFF_SQ_RING,
        ) {
            Ok(p) => p,
            Err(e) => {
                sys::close_fd(fd);
                return Err(e);
            }
        };
        let cq_ring_ptr = if single_mmap {
            sq_ring_ptr
        } else {
            match sys::mmap(
                ptr::null_mut(),
                cq_sz,
                sys::PROT_READ | sys::PROT_WRITE,
                sys::MAP_SHARED,
                fd,
                IORING_OFF_CQ_RING,
            ) {
                Ok(p) => p,
                Err(e) => {
                    sys::munmap(sq_ring_ptr, map_sq_sz);
                    sys::close_fd(fd);
                    return Err(e);
                }
            }
        };
        let sqes_sz = (params.sq_entries as usize) * size_of::<IoUringSqe>();
        let sqes_ptr = match sys::mmap(
            ptr::null_mut(),
            sqes_sz,
            sys::PROT_READ | sys::PROT_WRITE,
            sys::MAP_SHARED,
            fd,
            IORING_OFF_SQES,
        ) {
            Ok(p) => p as *mut IoUringSqe,
            Err(e) => {
                if !single_mmap {
                    sys::munmap(cq_ring_ptr, cq_sz);
                }
                sys::munmap(sq_ring_ptr, map_sq_sz);
                sys::close_fd(fd);
                return Err(e);
            }
        };

        unsafe {
            let sq_head = sq_ring_ptr.add(params.sq_off.head as usize) as *const AtomicU32;
            let sq_tail = sq_ring_ptr.add(params.sq_off.tail as usize) as *const AtomicU32;
            let sq_mask = *(sq_ring_ptr.add(params.sq_off.ring_mask as usize) as *const u32);
            let sq_entries = *(sq_ring_ptr.add(params.sq_off.ring_entries as usize) as *const u32);
            let sq_array = sq_ring_ptr.add(params.sq_off.array as usize) as *mut u32;
            let cq_head = cq_ring_ptr.add(params.cq_off.head as usize) as *const AtomicU32;
            let cq_tail = cq_ring_ptr.add(params.cq_off.tail as usize) as *const AtomicU32;
            let cq_mask = *(cq_ring_ptr.add(params.cq_off.ring_mask as usize) as *const u32);
            let cqes = cq_ring_ptr.add(params.cq_off.cqes as usize) as *const IoUringCqe;
            let local_sq_tail = (*sq_tail).load(Ordering::Acquire);

            Ok(Self {
                fd,
                sq_ring_ptr,
                sq_ring_sz: map_sq_sz,
                cq_ring_ptr,
                cq_ring_sz: cq_sz,
                single_mmap,
                sqes_ptr,
                sqes_sz,
                sq_head,
                sq_tail,
                sq_mask,
                sq_entries,
                sq_array,
                cq_head,
                cq_tail,
                cq_mask,
                cqes,
                local_sq_tail,
                pending_submit: 0,
                fixed_file_registered: false,
            })
        }
    }

    pub fn register_file(&mut self, fd: RawFd) {
        let fds = [fd];
        let r = unsafe {
            sys::syscall4(
                nr::IO_URING_REGISTER,
                self.fd as usize,
                IORING_REGISTER_FILES,
                fds.as_ptr() as usize,
                1,
            )
        };
        if sys::cvt(r).is_ok() {
            self.fixed_file_registered = true;
        }
    }

    pub fn push_rwv(
        &mut self,
        opcode: u8,
        fd: RawFd,
        iovs: &[IoVec],
        offset: u64,
        user_data: u64,
    ) -> bool {
        let head = unsafe { (*self.sq_head).load(Ordering::Acquire) };
        if self.local_sq_tail.wrapping_sub(head) >= self.sq_entries {
            return false;
        }
        let idx = self.local_sq_tail & self.sq_mask;
        unsafe {
            let sqe = &mut *self.sqes_ptr.add(idx as usize);
            *sqe = IoUringSqe {
                opcode,
                flags: if self.fixed_file_registered { IOSQE_FIXED_FILE } else { 0 },
                ioprio: 0,
                fd: if self.fixed_file_registered { 0 } else { fd },
                off: offset,
                addr: iovs.as_ptr() as u64,
                len: iovs.len() as u32,
                op_flags: 0,
                user_data,
                buf_index: 0,
                personality: 0,
                splice_fd_in: 0,
                pad2: [0; 2],
            };
            *self.sq_array.add(idx as usize) = idx;
        }
        self.local_sq_tail = self.local_sq_tail.wrapping_add(1);
        self.pending_submit += 1;
        true
    }

    pub fn submit_and_wait(&mut self, min_complete: u32) -> io::Result<usize> {
        let to_submit = self.pending_submit;
        if to_submit > 0 {
            unsafe {
                (*self.sq_tail).store(self.local_sq_tail, Ordering::Release);
            }
            self.pending_submit = 0;
        }
        let flags = if min_complete > 0 { IORING_ENTER_GETEVENTS } else { 0 };
        let r = unsafe {
            sys::syscall6(
                nr::IO_URING_ENTER,
                self.fd as usize,
                to_submit as usize,
                min_complete as usize,
                flags,
                0,
                0,
            )
        };
        sys::cvt(r)
    }

    pub fn drain_cqes(&mut self, out: &mut [IoUringCqe]) -> usize {
        let mut head = unsafe { (*self.cq_head).load(Ordering::Relaxed) };
        let tail = unsafe { (*self.cq_tail).load(Ordering::Acquire) };
        let mut count = 0usize;
        while head != tail && count < out.len() {
            let idx = head & self.cq_mask;
            out[count] = unsafe { *self.cqes.add(idx as usize) };
            head = head.wrapping_add(1);
            count += 1;
        }
        if count > 0 {
            unsafe {
                (*self.cq_head).store(head, Ordering::Release);
            }
        }
        count
    }
}

impl Drop for IoUring {
    fn drop(&mut self) {
        sys::munmap(self.sqes_ptr as *mut u8, self.sqes_sz);
        if !self.single_mmap {
            sys::munmap(self.cq_ring_ptr, self.cq_ring_sz);
        }
        sys::munmap(self.sq_ring_ptr, self.sq_ring_sz);
        sys::close_fd(self.fd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_uring_abi_sizes() {
        assert_eq!(size_of::<IoUringParams>(), 120);
        assert_eq!(size_of::<IoUringSqe>(), 64);
        assert_eq!(size_of::<IoUringCqe>(), 16);
    }
}
