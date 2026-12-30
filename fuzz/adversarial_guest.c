#include <stdint.h>

// Minimal PVH ELF32/ELF64 adversarial guest microkernel that hammers blood-hypervisor's
// PIO, Virtio-MMIO, and Virtio-blk descriptor validation from inside a live KVM guest.

// XEN_ELFNOTE_PHYS32_ENTRY (type = 18) so blood-hypervisor's PVH loader boots _start directly!
__attribute__((section(".note.Xen"), used, aligned(4)))
static const struct {
    uint32_t namesz;
    uint32_t descsz;
    uint32_t type;
    char name[4];
    uint32_t entry;
} pvh_note = { 4, 4, 18, "Xen", 0x00100000U };

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint8_t inb(uint16_t port) {
    uint8_t v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline void outl(uint16_t port, uint32_t val) {
    __asm__ volatile("outl %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint32_t inl(uint16_t port) {
    uint32_t v;
    __asm__ volatile("inl %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline void mmio_w32(uint32_t addr, uint32_t val) {
    *(volatile uint32_t *)(uintptr_t)addr = val;
}
static inline uint32_t mmio_r32(uint32_t addr) {
    return *(volatile uint32_t *)(uintptr_t)addr;
}

static void serial_puts(const char *s) {
    while (*s) {
        outb(0x3f8, (uint8_t)*s++);
    }
}

static uint32_t rng_state = 0x13579bdfU;
static uint32_t xorshift32(void) {
    uint32_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return (rng_state = x);
}

// Guest-RAM scratch rings for malicious descriptor attacks
static volatile uint8_t evil_desc[4096] __attribute__((aligned(4096)));
static volatile uint8_t evil_avail[4096] __attribute__((aligned(4096)));
static volatile uint8_t evil_used[4096] __attribute__((aligned(4096)));
static volatile uint8_t evil_hdr[64] __attribute__((aligned(64)));

__attribute__((used, noreturn)) void adv_main(void);

__attribute__((section(".text.start"), naked, noreturn))
void _start(void) {
    __asm__ volatile(
        "cli\n"
        "movl $0x00200000, %%esp\n"
        "call adv_main\n"
        "1: hlt; jmp 1b\n"
        : : : "memory"
    );
}

__attribute__((used, noreturn)) void adv_main(void) {
    serial_puts("ADV_START\n");

    // 1. Hammer 1,000 random PIO ports (avoiding reset ports 0x64/0x92/0xcf9/0x600 and COM1 0x3f8..0x3ff)
    for (uint32_t i = 0; i < 1000; i++) {
        uint16_t p = (uint16_t)(xorshift32() & 0xffffU);
        if (p == 0x64 || p == 0x92 || p == 0xcf9 || p == 0x600 || (p >= 0x3f8 && p <= 0x3ff)) continue;
        (void)inb(p);
        outb(p, (uint8_t)i);
        if ((p & 3) == 0) {
            (void)inl(p);
            outl(p, i * 0x01010101U);
        }
    }
    serial_puts("ADV_PIO_OK\n");

    // 2. Hammer Virtio-MMIO slot 0 (0xd000_0000) with invalid queue selectors, sizes, and wraparound GPAs
    const uint32_t base = 0xd0000000U;
    for (uint32_t i = 0; i < 64; i++) {
        (void)mmio_r32(base + (i * 4U));
    }
    // Invalid queue selector & non-power-of-2 queue sizes
    mmio_w32(base + 0x30, 999999U);
    mmio_w32(base + 0x38, 0U);
    mmio_w32(base + 0x44, 1U);
    mmio_w32(base + 0x30, 0U);
    mmio_w32(base + 0x38, 3U); // non-power-of-2
    mmio_w32(base + 0x80, 0xfffffff8U); // wraparound desc_low
    mmio_w32(base + 0x84, 0xffffffffU); // wraparound desc_high
    mmio_w32(base + 0x44, 1U); // must be rejected by bhv_blk_fast_activate!

    // PCI/MMIO hole GPA (0xc000_0000) as ring base
    mmio_w32(base + 0x38, 16U);
    mmio_w32(base + 0x80, 0xc0000000U);
    mmio_w32(base + 0x84, 0U);
    mmio_w32(base + 0x90, 0xc0001000U);
    mmio_w32(base + 0x94, 0U);
    mmio_w32(base + 0xa0, 0xc0002000U);
    mmio_w32(base + 0xa4, 0U);
    mmio_w32(base + 0x44, 1U); // must be rejected!
    serial_puts("ADV_BAD_RINGS_OK\n");

    // 3. Program valid ring addresses, then submit malicious descriptor chains!
    mmio_w32(base + 0x70, 0U); // reset
    mmio_w32(base + 0x30, 0U);
    mmio_w32(base + 0x38, 16U);
    mmio_w32(base + 0x80, (uint32_t)(uintptr_t)evil_desc);
    mmio_w32(base + 0x84, 0U);
    mmio_w32(base + 0x90, (uint32_t)(uintptr_t)evil_avail);
    mmio_w32(base + 0x94, 0U);
    mmio_w32(base + 0xa0, (uint32_t)(uintptr_t)evil_used);
    mmio_w32(base + 0xa4, 0U);
    mmio_w32(base + 0x44, 1U);

    // Attack A: Cyclic VRING_DESC_F_NEXT chain (desc 0 -> desc 0!)
    *(volatile uint64_t *)(evil_desc + 0)  = (uint64_t)(uintptr_t)evil_hdr;
    *(volatile uint32_t *)(evil_desc + 8)  = 16U;
    *(volatile uint16_t *)(evil_desc + 12) = 1U; // NEXT
    *(volatile uint16_t *)(evil_desc + 14) = 0U; // self-loop!
    *(volatile uint32_t *)(evil_hdr + 0)   = 1U; // VIRTIO_BLK_T_OUT
    *(volatile uint64_t *)(evil_hdr + 8)   = 0xffffffffffffffffULL; // sector = UINT64_MAX!

    // Attack B: Indirect descriptor pointing to wraparound GPA 0xfffffffffffffff8
    *(volatile uint64_t *)(evil_desc + 16) = 0xfffffffffffffff8ULL;
    *(volatile uint32_t *)(evil_desc + 24) = 64U;
    *(volatile uint16_t *)(evil_desc + 28) = 4U; // INDIRECT
    *(volatile uint16_t *)(evil_desc + 30) = 0U;

    // Attack C: Data descriptor pointing into PCI/MMIO hole 0xc0000000
    *(volatile uint64_t *)(evil_desc + 32) = (uint64_t)(uintptr_t)evil_hdr;
    *(volatile uint32_t *)(evil_desc + 40) = 16U;
    *(volatile uint16_t *)(evil_desc + 44) = 1U; // NEXT
    *(volatile uint16_t *)(evil_desc + 46) = 3U;
    *(volatile uint64_t *)(evil_desc + 48) = 0xc0000000ULL;
    *(volatile uint32_t *)(evil_desc + 56) = 4096U;
    *(volatile uint16_t *)(evil_desc + 60) = 1U;
    *(volatile uint16_t *)(evil_desc + 62) = 4U;
    *(volatile uint64_t *)(evil_desc + 64) = (uint64_t)(uintptr_t)(evil_hdr + 32);
    *(volatile uint32_t *)(evil_desc + 72) = 1U;
    *(volatile uint16_t *)(evil_desc + 76) = 2U; // WRITE (status byte)

    // Enqueue all 3 attacks into avail ring and kick!
    *(volatile uint16_t *)(evil_avail + 4) = 0U;
    *(volatile uint16_t *)(evil_avail + 6) = 1U;
    *(volatile uint16_t *)(evil_avail + 8) = 2U;
    *(volatile uint16_t *)(evil_avail + 2) = 3U;
    mmio_w32(base + 0x50, 0U);

    // Wait briefly for worker thread to process and survive all 3 attacks
    for (volatile uint32_t spin = 0; spin < 2000000U; spin++) {}
    serial_puts("ADV_MALICIOUS_DESCS_SURVIVED\n");

    // 4. Rapid device resets mid-flight
    for (uint32_t r = 0; r < 20; r++) {
        mmio_w32(base + 0x70, 0U);
        mmio_w32(base + 0x70, 0xfU);
    }
    serial_puts("ADV_ALL_PASSED\n");

    // Cleanly trigger VM reset/shutdown via keyboard controller 0x64=0xfe
    outb(0x64, 0xfe);
    for (;;) __asm__ volatile("hlt");
}
