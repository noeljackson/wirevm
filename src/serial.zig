const std = @import("std");
const posix = std.posix;
const kvm = @import("kvm.zig");

pub const COM1_BASE: u16 = 0x3f8;
pub const COM1_IRQ: u32 = 4;

pub const Serial16550 = struct {
    enabled: bool = true,
    out_fd: i32 = 1,
    ier: u8 = 0,
    lcr: u8 = 0,
    mcr: u8 = 0,
    scr: u8 = 0,
    dll: u8 = 0x0c,
    dlm: u8 = 0x00,
    rbr: u8 = 0,
    has_rx: bool = false,
    thr_empty_irq: bool = false,
    buf: [512]u8 = undefined,
    buf_len: usize = 0,

    pub fn flush(self: *Serial16550) void {
        if (self.buf_len > 0 and self.enabled and self.out_fd >= 0) {
            _ = posix.write(self.out_fd, self.buf[0..self.buf_len]) catch {};
        }
        self.buf_len = 0;
    }

    pub fn pioOut(self: *Serial16550, vm_fd: i32, port: u16, val: u8) void {
        const reg = port - COM1_BASE;
        const dlab = (self.lcr & 0x80) != 0;
        switch (reg) {
            0 => {
                if (dlab) {
                    self.dll = val;
                } else if ((self.mcr & 0x10) != 0) {
                    self.rbr = val;
                    self.has_rx = true;
                } else {
                    if (self.enabled) {
                        self.buf[self.buf_len] = val;
                        self.buf_len += 1;
                        if (val == '\n' or self.buf_len >= self.buf.len) self.flush();
                    }
                    self.thr_empty_irq = true;
                    if ((self.ier & 0x02) != 0 and vm_fd >= 0) kvm.raiseIrqPulse(vm_fd, COM1_IRQ);
                }
            },
            1 => {
                if (dlab) {
                    self.dlm = val;
                } else {
                    self.ier = val;
                    if ((val & 0x02) != 0 and vm_fd >= 0) {
                        self.thr_empty_irq = true;
                        kvm.raiseIrqPulse(vm_fd, COM1_IRQ);
                    }
                }
            },
            3 => self.lcr = val,
            4 => self.mcr = val,
            7 => self.scr = val,
            else => {},
        }
    }

    pub fn pioIn(self: *Serial16550, port: u16) u8 {
        const reg = port - COM1_BASE;
        const dlab = (self.lcr & 0x80) != 0;
        return switch (reg) {
            0 => if (dlab) self.dll else blk: {
                self.has_rx = false;
                break :blk self.rbr;
            },
            1 => if (dlab) self.dlm else self.ier,
            2 => blk: {
                if (self.has_rx and (self.ier & 0x01) != 0) break :blk 0xc4;
                if (self.thr_empty_irq and (self.ier & 0x02) != 0) {
                    self.thr_empty_irq = false;
                    break :blk 0xc2;
                }
                break :blk 0xc1;
            },
            3 => self.lcr,
            4 => self.mcr,
            5 => 0x60 | @as(u8, if (self.has_rx) 1 else 0),
            6 => if ((self.mcr & 0x10) != 0)
                ((self.mcr & 0x03) << 4) | ((self.mcr & 0x04) << 4) | ((self.mcr & 0x08) << 4)
            else
                0xb0,
            7 => self.scr,
            else => 0,
        };
    }
};

test "Serial16550 loopback and DLAB round-trip" {
    var s = Serial16550{ .enabled = false };
    s.pioOut(-1, COM1_BASE + 3, 0x80);
    s.pioOut(-1, COM1_BASE + 0, 0x34);
    s.pioOut(-1, COM1_BASE + 1, 0x12);
    try std.testing.expectEqual(@as(u8, 0x34), s.pioIn(COM1_BASE + 0));
    try std.testing.expectEqual(@as(u8, 0x12), s.pioIn(COM1_BASE + 1));
    s.pioOut(-1, COM1_BASE + 3, 0x03);
    s.pioOut(-1, COM1_BASE + 4, 0x13);
    s.pioOut(-1, COM1_BASE + 0, 'Z');
    try std.testing.expectEqual(@as(u8, 'Z'), s.pioIn(COM1_BASE + 0));
}
