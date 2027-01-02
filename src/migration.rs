//! WMIG2 live TCP/Unix pre-copy migration (config.json transfer + slots 0/1 dirty log + ZHV5 cutover).
#![allow(dead_code)]

use crate::kvm::{self, KvmDirtyLog};
use crate::snapshot;
use crate::sys;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::RawFd;

const WMIG_MAGIC: [u8; 6] = *b"WMIG2\0";
const FRAME_PAGE_RUN: u8 = 1;
const FRAME_STATE_END: u8 = 2;
const FRAME_CONFIG_JSON: u8 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct MigHeader {
    magic: [u8; 6],
    reserved: u16,
    ram_size: u64,
    num_vcpus: u32,
    pad: u32,
}

enum MigStream {
    Unix(RawFd),
    Tcp(TcpStream),
}

impl Drop for MigStream {
    fn drop(&mut self) {
        if let MigStream::Unix(fd) = self {
            sys::close_fd(*fd);
        }
    }
}

impl MigStream {
    fn write_all_bytes(&mut self, mut data: &[u8]) -> io::Result<()> {
        match self {
            MigStream::Tcp(s) => s.write_all(data),
            MigStream::Unix(fd) => {
                while !data.is_empty() {
                    let n = sys::write_fd(*fd, data)?;
                    if n == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
                    }
                    data = &data[n..];
                }
                Ok(())
            }
        }
    }

    fn read_exact_bytes(&mut self, mut dst: &mut [u8]) -> io::Result<()> {
        match self {
            MigStream::Tcp(s) => s.read_exact(dst),
            MigStream::Unix(fd) => {
                while !dst.is_empty() {
                    let n = sys::read_fd(*fd, dst)?;
                    if n == 0 {
                        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
                    }
                    dst = &mut dst[n..];
                }
                Ok(())
            }
        }
    }
}

fn connect_url(url: &str) -> io::Result<MigStream> {
    if let Some(p) = url.strip_prefix("unix://").or_else(|| url.strip_prefix("unix:")) {
        return Ok(MigStream::Unix(sys::unix_connect(p, false)?));
    }
    let addr = url.strip_prefix("tcp://").or_else(|| url.strip_prefix("tcp:")).unwrap_or(url);
    let s = TcpStream::connect(addr)?;
    let _ = s.set_nodelay(true);
    Ok(MigStream::Tcp(s))
}

fn accept_url(url: &str) -> io::Result<MigStream> {
    if let Some(p) = url.strip_prefix("unix://").or_else(|| url.strip_prefix("unix:")) {
        let lfd = sys::unix_listen(p, false)?;
        let cfd = sys::accept4(lfd, false);
        sys::close_fd(lfd);
        return Ok(MigStream::Unix(cfd?));
    }
    let addr = url.strip_prefix("tcp://").or_else(|| url.strip_prefix("tcp:")).unwrap_or(url);
    let listener = TcpListener::bind(addr)?;
    let (s, _) = listener.accept()?;
    let _ = s.set_nodelay(true);
    Ok(MigStream::Tcp(s))
}

fn send_page_run(stream: &mut MigStream, off: u64, data: &[u8]) -> io::Result<()> {
    let mut hdr = [0u8; 13];
    hdr[0] = FRAME_PAGE_RUN;
    hdr[1..9].copy_from_slice(&off.to_le_bytes());
    hdr[9..13].copy_from_slice(&(data.len() as u32).to_le_bytes());
    stream.write_all_bytes(&hdr)?;
    stream.write_all_bytes(data)
}

fn drain_slot(
    vm_fd: RawFd,
    slot: u32,
    stream: &mut MigStream,
    ram: *const u8,
    base_off: usize,
    slot_pages: usize,
    bmap: &mut [u8],
) -> io::Result<u64> {
    let blen = (slot_pages + 7) / 8;
    bmap[..blen].fill(0);
    let dlog = KvmDirtyLog {
        slot,
        padding1: 0,
        dirty_bitmap: bmap.as_mut_ptr(),
    };
    if sys::ioctl_raw(vm_fd, kvm::KVM_GET_DIRTY_LOG, &dlog as *const _ as usize) != 0 {
        return Ok(0);
    }
    let mut pages = 0u64;
    let mut p = 0usize;
    while p < slot_pages {
        if (bmap[p >> 3] & (1u8 << (p & 7))) != 0 {
            let start = p;
            while p < slot_pages && (bmap[p >> 3] & (1u8 << (p & 7))) != 0 && (p - start) < 256 {
                p += 1;
            }
            let off = base_off + start * 4096;
            let len = (p - start) * 4096;
            let data = unsafe { std::slice::from_raw_parts(ram.add(off), len) };
            send_page_run(stream, off as u64, data)?;
            pages += (p - start) as u64;
        } else {
            p += 1;
        }
    }
    Ok(pages)
}

pub fn send_migration(
    vm_fd: RawFd,
    num_vcpus: u32,
    ram: *mut u8,
    ram_size: u64,
    dest_url: &str,
    config_json: &str,
    save_mmio: &dyn Fn(),
) -> io::Result<()> {
    let mut stream = connect_url(dest_url)?;
    let _ = kvm::register_guest_memory(vm_fd, ram, ram_size, true);

    let mhdr = MigHeader {
        magic: WMIG_MAGIC,
        reserved: 0,
        ram_size,
        num_vcpus,
        pad: 0,
    };
    let hdr_bytes = unsafe { std::slice::from_raw_parts(&mhdr as *const _ as *const u8, size_of::<MigHeader>()) };
    stream.write_all_bytes(hdr_bytes)?;

    if !config_json.is_empty() {
        let mut chdr = [0u8; 5];
        chdr[0] = FRAME_CONFIG_JSON;
        chdr[1..5].copy_from_slice(&(config_json.len() as u32).to_le_bytes());
        stream.write_all_bytes(&chdr)?;
        stream.write_all_bytes(config_json.as_bytes())?;
    }

    let num_pages = (ram_size / 4096) as usize;
    let low_pages = (num_pages as u64).min(kvm::PCI_MMIO_HOLE_START / 4096) as usize;
    let mut bmap = vec![0u8; (num_pages + 7) / 8];
    let dlog0 = KvmDirtyLog { slot: 0, padding1: 0, dirty_bitmap: bmap.as_mut_ptr() };
    let _ = sys::ioctl_raw(vm_fd, kvm::KVM_GET_DIRTY_LOG, &dlog0 as *const _ as usize);
    if num_pages > low_pages {
        let dlog1 = KvmDirtyLog { slot: 1, padding1: 0, dirty_bitmap: bmap.as_mut_ptr() };
        let _ = sys::ioctl_raw(vm_fd, kvm::KVM_GET_DIRTY_LOG, &dlog1 as *const _ as usize);
    }

    // Round 0: live resident non-zero scan
    let mut vec = vec![0u8; num_pages];
    let has_mincore = sys::mincore(ram, ram_size as usize, &mut vec);
    let mut p = 0usize;
    while p < num_pages {
        let res = !has_mincore || (vec[p] & 1) != 0;
        let pg = unsafe { std::slice::from_raw_parts(ram.add(p * 4096), 4096) };
        if res && pg.iter().any(|&b| b != 0) {
            let start = p;
            p += 1;
            while p < num_pages && (p - start) < 256 {
                let r2 = !has_mincore || (vec[p] & 1) != 0;
                let pg2 = unsafe { std::slice::from_raw_parts(ram.add(p * 4096), 4096) };
                if !r2 || !pg2.iter().any(|&b| b != 0) {
                    break;
                }
                p += 1;
            }
            let off = start * 4096;
            let len = (p - start) * 4096;
            let run = unsafe { std::slice::from_raw_parts(ram.add(off), len) };
            send_page_run(&mut stream, off as u64, run)?;
        } else {
            p += 1;
        }
    }

    // Iterative pre-copy rounds
    for _ in 0..4 {
        let mut dirty = drain_slot(vm_fd, 0, &mut stream, ram, 0, low_pages, &mut bmap)?;
        if num_pages > low_pages {
            dirty += drain_slot(vm_fd, 1, &mut stream, ram, low_pages * 4096, num_pages - low_pages, &mut bmap)?;
        }
        if dirty < 256 {
            break;
        }
    }

    // Cutover: pause vCPUs, flush final dirty pages + ZHV5 state
    kvm::set_paused(true);
    if !kvm::wait_all_vcpus_paused(2000) {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "pause timeout"));
    }
    let _ = drain_slot(vm_fd, 0, &mut stream, ram, 0, low_pages, &mut bmap)?;
    if num_pages > low_pages {
        let _ = drain_slot(vm_fd, 1, &mut stream, ram, low_pages * 4096, num_pages - low_pages, &mut bmap)?;
    }

    save_mmio();
    let state_bytes = snapshot::serialize_state_to_vec(vm_fd, num_vcpus);
    let mut ehdr = [0u8; 5];
    ehdr[0] = FRAME_STATE_END;
    ehdr[1..5].copy_from_slice(&(state_bytes.len() as u32).to_le_bytes());
    stream.write_all_bytes(&ehdr)?;
    stream.write_all_bytes(&state_bytes)?;

    let mut ack = [1u8; 1];
    stream.read_exact_bytes(&mut ack)?;
    if ack[0] != 0 {
        return Err(io::Error::new(io::ErrorKind::Other, "migration rejected"));
    }
    Ok(())
}

pub struct ReceivedMigration {
    pub ram: *mut u8,
    pub ram_size: u64,
    pub num_vcpus: u32,
    pub config_json: String,
}

pub fn receive_migration_dynamic(vm_fd: RawFd, listen_url: &str, irqchip_ready: bool) -> io::Result<ReceivedMigration> {
    let mut stream = accept_url(listen_url)?;
    let mut mhdr_b = [0u8; size_of::<MigHeader>()];
    stream.read_exact_bytes(&mut mhdr_b)?;
    let mhdr: MigHeader = unsafe { std::ptr::read_unaligned(mhdr_b.as_ptr() as *const MigHeader) };
    if mhdr.magic != WMIG_MAGIC || mhdr.ram_size == 0 || (mhdr.ram_size & 4095) != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid WMIG2 header"));
    }

    let ram = sys::mmap(
        std::ptr::null_mut(),
        mhdr.ram_size as usize,
        sys::PROT_READ | sys::PROT_WRITE,
        sys::MAP_PRIVATE | sys::MAP_ANONYMOUS,
        -1,
        0,
    )?;
    sys::madvise(ram, mhdr.ram_size as usize, sys::MADV_HUGEPAGE);
    sys::madvise(ram, mhdr.ram_size as usize, sys::MADV_DONTDUMP);
    kvm::register_guest_memory(vm_fd, ram, mhdr.ram_size, true)?;
    if !irqchip_ready {
        kvm::init_vm_x86(vm_fd)?;
    }

    let mut config_json = String::new();
    loop {
        let mut ftype = [0u8; 1];
        stream.read_exact_bytes(&mut ftype)?;
        match ftype[0] {
            FRAME_CONFIG_JSON => {
                let mut lb = [0u8; 4];
                stream.read_exact_bytes(&mut lb)?;
                let clen = u32::from_le_bytes(lb) as usize;
                if clen > 256 * 1024 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "config too large"));
                }
                let mut cb = vec![0u8; clen];
                stream.read_exact_bytes(&mut cb)?;
                config_json = String::from_utf8_lossy(&cb).into_owned();
            }
            FRAME_PAGE_RUN => {
                let mut rh = [0u8; 12];
                stream.read_exact_bytes(&mut rh)?;
                let off = u64::from_le_bytes(rh[0..8].try_into().unwrap());
                let len = u32::from_le_bytes(rh[8..12].try_into().unwrap()) as u64;
                if off > mhdr.ram_size || len > mhdr.ram_size - off {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "page run out of bounds"));
                }
                let dst = unsafe { std::slice::from_raw_parts_mut(ram.add(off as usize), len as usize) };
                stream.read_exact_bytes(dst)?;
            }
            FRAME_STATE_END => {
                let mut lb = [0u8; 4];
                stream.read_exact_bytes(&mut lb)?;
                let slen = u32::from_le_bytes(lb) as usize;
                if slen < size_of::<snapshot::VmStateHeader>() || slen > 8 * 1024 * 1024 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid state size"));
                }
                let mut sbuf = vec![0u8; slen];
                stream.read_exact_bytes(&mut sbuf)?;
                let nv = snapshot::load_state_from_slice(&sbuf)?;
                snapshot::apply_vm_state(vm_fd);
                stream.write_all_bytes(&[0u8])?;
                return Ok(ReceivedMigration {
                    ram,
                    ram_size: mhdr.ram_size,
                    num_vcpus: nv,
                    config_json,
                });
            }
            _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "unknown migration frame")),
        }
    }
}
