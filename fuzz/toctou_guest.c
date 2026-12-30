#include <stdint.h>

// C.1 TOCTOU / double-fetch adversarial guest microkernel:
// Mutates virtqueue descriptors rapidly between valid GPAs and hostile wraparound / PCI-hole GPAs
// while kicking virtio-blk, verifying blood-hypervisor never crashes, deadlocks, or corrupts memory.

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
static inline void mmio_w32(uint32_t addr, uint32_t val) {
    *(volatile uint32_t *)(uintptr_t)addr = val;
}
static void serial_puts(const char *s) {
    while (*s) outb(0x3f8, (uint8_t)*s++);
}

static volatile uint8_t vq_desc[4096] __attribute__((aligned(4096)));
static volatile uint8_t vq_avail[4096] __attribute__((aligned(4096)));
static volatile uint8_t vq_used[4096] __attribute__((aligned(4096)));
static volatile uint8_t vq_hdr[64] __attribute__((aligned(64)));
static volatile uint8_t vq_data[4096] __attribute__((aligned(4096)));

__attribute__((used, noreturn)) void toctou_main(void);

__attribute__((section(".text.start"), naked, noreturn))
void _start(void) {
    __asm__ volatile(
        "cli\n"
        "movl $0x00200000, %%esp\n"
        "call toctou_main\n"
        "1: hlt; jmp 1b\n"
        : : : "memory"
    );
}

__attribute__((used, noreturn)) void toctou_main(void) {
    serial_puts("TOCTOU_START\n");
    const uint32_t base = 0xd0000000U;
    mmio_w32(base + 0x70, 0U);
    mmio_w32(base + 0x30, 0U);
    mmio_w32(base + 0x38, 16U);
    mmio_w32(base + 0x80, (uint32_t)(uintptr_t)vq_desc);
    mmio_w32(base + 0x84, 0U);
    mmio_w32(base + 0x90, (uint32_t)(uintptr_t)vq_avail);
    mmio_w32(base + 0x94, 0U);
    mmio_w32(base + 0xa0, (uint32_t)(uintptr_t)vq_used);
    mmio_w32(base + 0xa4, 0U);
    mmio_w32(base + 0x44, 1U);

    // Header: VIRTIO_BLK_T_IN, sector 0
    *(volatile uint32_t *)(vq_hdr + 0) = 0U;
    *(volatile uint64_t *)(vq_hdr + 8) = 0ULL;

    // Desc 0 (header) -> Desc 1 (data) -> Desc 2 (status)
    *(volatile uint64_t *)(vq_desc + 0)  = (uint64_t)(uintptr_t)vq_hdr;
    *(volatile uint32_t *)(vq_desc + 8)  = 16U;
    *(volatile uint16_t *)(vq_desc + 12) = 1U;
    *(volatile uint16_t *)(vq_desc + 14) = 1U;

    *(volatile uint64_t *)(vq_desc + 16) = (uint64_t)(uintptr_t)vq_data;
    *(volatile uint32_t *)(vq_desc + 24) = 512U;
    *(volatile uint16_t *)(vq_desc + 28) = 3U; // NEXT | WRITE
    *(volatile uint16_t *)(vq_desc + 30) = 2U;

    *(volatile uint64_t *)(vq_desc + 32) = (uint64_t)(uintptr_t)(vq_hdr + 32);
    *(volatile uint32_t *)(vq_desc + 40) = 1U;
    *(volatile uint16_t *)(vq_desc + 44) = 2U; // WRITE
    *(volatile uint16_t *)(vq_desc + 46) = 0U;

    uint16_t idx = 0;
    for (uint32_t iter = 0; iter < 500; iter++) {
        // Enqueue request & kick
        *(volatile uint16_t *)(vq_avail + 4 + (idx % 16) * 2) = 0U;
        idx++;
        *(volatile uint16_t *)(vq_avail + 2) = idx;
        mmio_w32(base + 0x50, 0U);

        // Immediately race/mutate Desc 1 address & length while worker reads it!
        *(volatile uint64_t *)(vq_desc + 16) = (iter & 1) ? 0xfffffffffffffff8ULL : 0xc0000000ULL;
        *(volatile uint32_t *)(vq_desc + 24) = 0xfffff000U;
        for (volatile int s = 0; s < 50; s++) {}
        // Restore valid GPA for next kick
        *(volatile uint64_t *)(vq_desc + 16) = (uint64_t)(uintptr_t)vq_data;
        *(volatile uint32_t *)(vq_desc + 24) = 512U;
    }

    serial_puts("TOCTOU_500_RACES_SURVIVED\n");
    outb(0x64, 0xfe);
    for (;;) __asm__ volatile("hlt");
}
