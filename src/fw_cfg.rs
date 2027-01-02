//! Firmware configuration (fw_cfg) PIO/DMA device (0x510..0x518) with etc/e820, etc/acpi/*, and kernel/initrd/cmdline.
#![allow(dead_code)]

use crate::kvm::{self, GuestMem};

pub const FW_CFG_PORT_SEL: u16 = 0x510;
pub const FW_CFG_PORT_DATA: u16 = 0x511;
pub const FW_CFG_PORT_DMA_HI: u16 = 0x514;
pub const FW_CFG_PORT_DMA_LO: u16 = 0x518;

const FW_CFG_SIGNATURE: u16 = 0x0000;
const FW_CFG_ID: u16 = 0x0001;
const FW_CFG_KERNEL_SIZE: u16 = 0x0008;
const FW_CFG_INITRD_SIZE: u16 = 0x000b;
const FW_CFG_CMDLINE_SIZE: u16 = 0x000d;
const FW_CFG_KERNEL_DATA: u16 = 0x0011;
const FW_CFG_INITRD_DATA: u16 = 0x0012;
const FW_CFG_CMDLINE_DATA: u16 = 0x0013;
const FW_CFG_SETUP_SIZE: u16 = 0x0015;
const FW_CFG_SETUP_DATA: u16 = 0x0016;
const FW_CFG_FILE_DIR: u16 = 0x0019;
const FW_CFG_FILE_FIRST: u16 = 0x0020;

const DMA_CTL_ERROR: u32 = 0x01;
const DMA_CTL_READ: u32 = 0x02;
const DMA_CTL_SKIP: u32 = 0x04;
const DMA_CTL_SELECT: u32 = 0x08;
const DMA_CTL_WRITE: u32 = 0x10;

pub struct FwCfgFile {
    pub name: String,
    pub selector: u16,
    pub data: Vec<u8>,
}

#[derive(Default)]
pub struct FwCfg {
    pub enabled: bool,
    selector: u16,
    offset: usize,
    dma_addr_hi: u32,
    setup_data: Vec<u8>,
    kernel_data: Vec<u8>,
    initrd_data: Vec<u8>,
    cmdline_data: Vec<u8>,
    files: Vec<FwCfgFile>,
    dir_blob: Vec<u8>,
}

impl FwCfg {
    pub fn add_file(&mut self, name: &str, data: Vec<u8>) {
        let sel = FW_CFG_FILE_FIRST + self.files.len() as u16;
        self.files.push(FwCfgFile {
            name: name.to_string(),
            selector: sel,
            data,
        });
        let total = 4 + self.files.len() * 64;
        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(&(self.files.len() as u32).to_be_bytes());
        for (idx, f) in self.files.iter().enumerate() {
            let base = 4 + idx * 64;
            buf[base..base + 4].copy_from_slice(&(f.data.len() as u32).to_be_bytes());
            buf[base + 4..base + 6].copy_from_slice(&f.selector.to_be_bytes());
            let nlen = f.name.len().min(55);
            buf[base + 8..base + 8 + nlen].copy_from_slice(&f.name.as_bytes()[..nlen]);
        }
        self.dir_blob = buf;
    }

    pub fn populate_e820(&mut self, mem_size: u64) {
        let low = mem_size.min(kvm::PCI_MMIO_HOLE_START);
        let has_high = mem_size > kvm::PCI_MMIO_HOLE_START;
        let mut buf = vec![0u8; if has_high { 40 } else { 20 }];
        buf[8..16].copy_from_slice(&low.to_le_bytes());
        buf[16..20].copy_from_slice(&1u32.to_le_bytes());
        if has_high {
            buf[20..28].copy_from_slice(&kvm::PCI_MMIO_HOLE_END.to_le_bytes());
            buf[28..36].copy_from_slice(&(mem_size - kvm::PCI_MMIO_HOLE_START).to_le_bytes());
            buf[36..40].copy_from_slice(&1u32.to_le_bytes());
        }
        self.add_file("etc/e820", buf);
    }

    pub fn populate_acpi_from_guest(&mut self, mem: GuestMem, rsdp_gpa: u64, tables_gpa: u64, tables_len: usize) {
        let mut rsdp = vec![0u8; 36];
        if mem.read_bytes(rsdp_gpa, &mut rsdp) {
            self.add_file("etc/acpi/rsdp", rsdp);
        }
        let mut tbls = vec![0u8; tables_len];
        if tables_len > 0 && mem.read_bytes(tables_gpa, &mut tbls) {
            self.add_file("etc/acpi/tables", tbls);
        }
    }

    pub fn load_kernel_artifacts(&mut self, kernel_bytes: &[u8], initrd_bytes: &[u8], cmdline: &str) {
        self.enabled = true;
        if kernel_bytes.len() >= 0x400
            && u16::from_le_bytes([kernel_bytes[0x1fe], kernel_bytes[0x1ff]]) == 0xaa55
            && &kernel_bytes[0x202..0x206] == b"HdrS"
        {
            let mut sects = kernel_bytes[0x1f1] as usize;
            if sects == 0 {
                sects = 4;
            }
            let setup_len = ((sects + 1) * 512).min(kernel_bytes.len());
            self.setup_data = kernel_bytes[..setup_len].to_vec();
            self.kernel_data = kernel_bytes[setup_len..].to_vec();
        } else {
            self.setup_data.clear();
            self.kernel_data = kernel_bytes.to_vec();
        }
        self.initrd_data = initrd_bytes.to_vec();
        let mut c = cmdline.as_bytes().to_vec();
        c.push(0);
        self.cmdline_data = c;
    }

    fn current_item<'a>(&'a self, scratch: &'a mut [u8; 8]) -> &'a [u8] {
        let key = self.selector & 0x3fff;
        match key {
            FW_CFG_SIGNATURE => b"QEMU",
            FW_CFG_ID => {
                scratch[0..4].copy_from_slice(&0x03u32.to_le_bytes());
                &scratch[0..4]
            }
            FW_CFG_KERNEL_SIZE => {
                scratch[0..4].copy_from_slice(&(self.kernel_data.len() as u32).to_le_bytes());
                &scratch[0..4]
            }
            FW_CFG_INITRD_SIZE => {
                scratch[0..4].copy_from_slice(&(self.initrd_data.len() as u32).to_le_bytes());
                &scratch[0..4]
            }
            FW_CFG_CMDLINE_SIZE => {
                scratch[0..4].copy_from_slice(&(self.cmdline_data.len() as u32).to_le_bytes());
                &scratch[0..4]
            }
            FW_CFG_SETUP_SIZE => {
                scratch[0..4].copy_from_slice(&(self.setup_data.len() as u32).to_le_bytes());
                &scratch[0..4]
            }
            FW_CFG_KERNEL_DATA => &self.kernel_data,
            FW_CFG_INITRD_DATA => &self.initrd_data,
            FW_CFG_CMDLINE_DATA => &self.cmdline_data,
            FW_CFG_SETUP_DATA => &self.setup_data,
            FW_CFG_FILE_DIR => &self.dir_blob,
            _ => self.files.iter().find(|f| f.selector == key).map_or(&[], |f| &f.data),
        }
    }

    pub fn pio_out(&mut self, mem: GuestMem, port: u16, size: u8, val: u32) {
        if port == FW_CFG_PORT_SEL {
            self.selector = val as u16;
            self.offset = 0;
        } else if port == FW_CFG_PORT_DMA_HI && size == 4 {
            self.dma_addr_hi = val.swap_bytes();
        } else if port == FW_CFG_PORT_DMA_LO && size == 4 {
            let dma_gpa = ((self.dma_addr_hi as u64) << 32) | (val.swap_bytes() as u64);
            self.dma_addr_hi = 0;
            self.perform_dma(mem, dma_gpa);
        }
    }

    pub fn pio_in(&mut self, port: u16, size: u8) -> u32 {
        if port == FW_CFG_PORT_DATA {
            let mut scratch = [0u8; 8];
            let item = self.current_item(&mut scratch);
            if self.offset < item.len() {
                let b = item[self.offset] as u32;
                self.offset += 1;
                return b;
            }
            return 0;
        }
        if port == FW_CFG_PORT_DMA_HI && size == 4 {
            return 0x5145_4d55u32.swap_bytes();
        }
        if port == FW_CFG_PORT_DMA_LO && size == 4 {
            return 0x2043_4647u32.swap_bytes();
        }
        0
    }

    fn perform_dma(&mut self, mem: GuestMem, dma_gpa: u64) {
        let mut desc = [0u8; 16];
        if !mem.read_bytes(dma_gpa, &mut desc) {
            return;
        }
        let control = u32::from_be_bytes(desc[0..4].try_into().unwrap());
        let length = u32::from_be_bytes(desc[4..8].try_into().unwrap()) as usize;
        let address = u64::from_be_bytes(desc[8..16].try_into().unwrap());

        if (control & DMA_CTL_SELECT) != 0 {
            self.selector = (control >> 16) as u16;
            self.offset = 0;
        }

        let mut status = 0u32;
        if (control & DMA_CTL_READ) != 0 {
            let mut scratch = [0u8; 8];
            let item_len;
            let mut out = vec![0u8; length];
            {
                let item = self.current_item(&mut scratch);
                item_len = item.len();
                let avail = item_len.saturating_sub(self.offset);
                let take = length.min(avail);
                if take > 0 {
                    out[..take].copy_from_slice(&item[self.offset..self.offset + take]);
                }
                self.offset += take;
            }
            if mem.write_bytes(address, &out).is_err() {
                status = DMA_CTL_ERROR;
            }
        } else if (control & DMA_CTL_SKIP) != 0 {
            let mut scratch = [0u8; 8];
            let item_len = self.current_item(&mut scratch).len();
            self.offset = (self.offset + length).min(item_len);
        } else if (control & DMA_CTL_WRITE) != 0 {
            status = DMA_CTL_ERROR;
        }

        let _ = mem.write_bytes(dma_gpa, &status.to_be_bytes());
    }
}
