//! 16550A COM1 UART serial device (0x3f8..0x3ff).
use crate::kvm;
use crate::sys;
use std::os::fd::RawFd;

pub const COM1_BASE: u16 = 0x3f8;
const COM1_IRQ: u32 = 4;

pub struct Serial16550 {
    pub enabled: bool,
    pub out_fd: RawFd,
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    tx_buf: [u8; 256],
    tx_len: usize,
}

impl Serial16550 {
    pub fn new(enabled: bool, out_fd: RawFd) -> Self {
        Self {
            enabled,
            out_fd,
            ier: 0,
            lcr: 0,
            mcr: 0,
            scr: 0,
            dll: 12,
            dlm: 0,
            tx_buf: [0; 256],
            tx_len: 0,
        }
    }

    pub fn flush(&mut self) {
        if self.tx_len > 0 && self.enabled && self.out_fd >= 0 {
            let _ = sys::write_fd(self.out_fd, &self.tx_buf[..self.tx_len]);
        }
        self.tx_len = 0;
    }

    pub fn pio_out(&mut self, vm_fd: RawFd, port: u16, val: u8) {
        let reg = port.wrapping_sub(COM1_BASE);
        let dlab = (self.lcr & 0x80) != 0;
        match reg {
            0 => {
                if dlab {
                    self.dll = val;
                } else {
                    if self.enabled {
                        self.tx_buf[self.tx_len] = val;
                        self.tx_len += 1;
                        if val == b'\n' || self.tx_len >= self.tx_buf.len() {
                            self.flush();
                        }
                    }
                    if (self.ier & 0x02) != 0 && vm_fd >= 0 {
                        kvm::raise_irq_pulse(vm_fd, COM1_IRQ);
                    }
                }
            }
            1 => {
                if dlab {
                    self.dlm = val;
                } else {
                    self.ier = val;
                    if (self.ier & 0x02) != 0 && vm_fd >= 0 {
                        kvm::raise_irq_pulse(vm_fd, COM1_IRQ);
                    }
                }
            }
            3 => self.lcr = val,
            4 => self.mcr = val,
            7 => self.scr = val,
            _ => {}
        }
    }

    pub fn pio_in(&self, port: u16) -> u8 {
        let reg = port.wrapping_sub(COM1_BASE);
        let dlab = (self.lcr & 0x80) != 0;
        match reg {
            0 => if dlab { self.dll } else { 0 },
            1 => if dlab { self.dlm } else { self.ier },
            2 => if (self.ier & 0x02) != 0 { 0x02 } else { 0x01 },
            3 => self.lcr,
            4 => self.mcr,
            5 => 0x60, // THRE | TEMT
            6 => 0xb0, // DCD | DSR | CTS
            7 => self.scr,
            _ => 0xff,
        }
    }
}
