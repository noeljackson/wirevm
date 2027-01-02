//! Zero-dependency pure-Rust boundary fuzzing harness for wirevm-rs.
//! Exercises untrusted guest/host parser boundaries (IGVM, fw_cfg, VirtQueue, VirtioMem, JSON, ZHV5).
use std::time::Instant;
use wirevm_rs::{fw_cfg, json, kvm::GuestMem, sev_snp, snapshot, virtio};

struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn fuzz_igvm(rng: &mut XorShift64, iters: usize) {
    for _ in 0..iters {
        let len = (rng.next_u64() as usize) % 256;
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf);
        if len >= 8 && (rng.next_u64() & 1) == 0 {
            buf[0..4].copy_from_slice(b"IGVM");
            let ver = if (rng.next_u64() & 1) == 0 { 1u32 } else { 2u32 };
            buf[4..8].copy_from_slice(&ver.to_le_bytes());
        }
        let _ = sev_snp::parse_igvm_bytes(buf);
    }
}

fn fuzz_fw_cfg(rng: &mut XorShift64, iters: usize) {
    let mut fc = fw_cfg::FwCfg::default();
    fc.populate_e820(256 * 1024 * 1024);
    fc.load_kernel_artifacts(b"KERNELDATA", b"INITRDDATA", "console=ttyS0");
    let mut ram = vec![0u8; 4096];
    let gm = GuestMem {
        base: ram.as_mut_ptr(),
        size: ram.len() as u64,
    };
    for _ in 0..iters {
        let op = rng.next_u64() % 4;
        match op {
            0 => fc.pio_out(gm, fw_cfg::FW_CFG_PORT_SEL, 2, rng.next_u64() as u32),
            1 => {
                let _ = fc.pio_in(fw_cfg::FW_CFG_PORT_DATA, 1);
            }
            2 => {
                let off = ((rng.next_u64() as usize) % (ram.len() - 16)) & !7;
                rng.fill(&mut ram[off..off + 16]);
                fc.pio_out(gm, fw_cfg::FW_CFG_PORT_DMA_HI, 4, 0);
                fc.pio_out(gm, fw_cfg::FW_CFG_PORT_DMA_LO, 4, (off as u32).swap_bytes());
            }
            _ => {
                let _ = fc.pio_in(fw_cfg::FW_CFG_PORT_DMA_HI, 4);
                let _ = fc.pio_in(fw_cfg::FW_CFG_PORT_DMA_LO, 4);
            }
        }
    }
}

fn fuzz_virtqueue(rng: &mut XorShift64, iters: usize) {
    let mut ram = vec![0u8; 16384];
    let gm = GuestMem {
        base: ram.as_mut_ptr(),
        size: ram.len() as u64,
    };
    let mut vq = virtio::VirtQueue::new(64);
    vq.ready = true;
    vq.desc_gpa = 0;
    vq.avail_gpa = 4096;
    vq.used_gpa = 8192;
    for _ in 0..iters {
        let mut rbuf = [0u8; 32];
        rng.fill(&mut rbuf);
        let pos = ((rng.next_u64() as usize) % (ram.len() - 32)) & !7;
        ram[pos..pos + 32].copy_from_slice(&rbuf);
        let idx = (rng.next_u64() as u16) % 128;
        let _ = vq.read_desc(gm, idx);
        if let Some(head) = vq.pop_avail(gm) {
            vq.push_used(gm, head, (rng.next_u64() as u32) % 4096);
        }
    }
}

fn fuzz_virtio_mem(rng: &mut XorShift64, iters: usize) {
    let mut vm = virtio::VirtioMem::new(10, -1, 4, 0x1_0000_0000, 16 * 1024 * 1024).unwrap();
    let mut ram = vec![0u8; 16384];
    let gm = GuestMem {
        base: ram.as_mut_ptr(),
        size: ram.len() as u64,
    };
    vm.queues[0].ready = true;
    vm.queues[0].size = 16;
    vm.queues[0].desc_gpa = 0;
    vm.queues[0].avail_gpa = 4096;
    vm.queues[0].used_gpa = 8192;
    // Set up descriptor 0 (req at 12288) -> descriptor 1 (resp at 12352)
    ram[0..8].copy_from_slice(&12288u64.to_le_bytes());
    ram[8..12].copy_from_slice(&24u32.to_le_bytes());
    ram[12..14].copy_from_slice(&virtio::VRING_DESC_F_NEXT.to_le_bytes());
    ram[14..16].copy_from_slice(&1u16.to_le_bytes());
    ram[16..24].copy_from_slice(&12352u64.to_le_bytes());
    ram[24..28].copy_from_slice(&16u32.to_le_bytes());
    ram[28..30].copy_from_slice(&virtio::VRING_DESC_F_WRITE.to_le_bytes());

    for i in 0..iters {
        rng.fill(&mut ram[12288..12312]);
        let avail_idx = (i as u16).wrapping_add(1);
        let slot = ((i as u16) % 16) as usize;
        ram[4096 + 4 + slot * 2..4096 + 6 + slot * 2].copy_from_slice(&0u16.to_le_bytes());
        ram[4098..4100].copy_from_slice(&avail_idx.to_le_bytes());
        vm.mmio_write(-1, gm, virtio::REG_QUEUE_NOTIFY, 0);
    }
}

fn fuzz_json(rng: &mut XorShift64, iters: usize) {
    let alphabet = b"{\"desired_vcpus\":1234567890,[]truefalsenull\\ \"}";
    let mut buf = [0u8; 128];
    for _ in 0..iters {
        let len = (rng.next_u64() as usize) % buf.len();
        for b in &mut buf[..len] {
            *b = alphabet[(rng.next_u64() as usize) % alphabet.len()];
        }
        if let Ok(s) = std::str::from_utf8(&buf[..len]) {
            let _ = json::parse(s);
        }
    }
}

fn fuzz_zhv5_snapshot(rng: &mut XorShift64, iters: usize) {
    for _ in 0..iters {
        let len = (rng.next_u64() as usize) % 512;
        let mut buf = vec![0u8; len];
        rng.fill(&mut buf);
        if len >= 8 && (rng.next_u64() & 1) == 0 {
            buf[0..4].copy_from_slice(b"ZHV5");
        }
        let _ = snapshot::load_state_from_slice(&buf);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut iters = 50_000usize;
    let mut seed = 0x5749_5245_564d_0001u64;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--iters" && i + 1 < args.len() {
            iters = args[i + 1].parse().unwrap_or(50_000);
            i += 2;
        } else if args[i] == "--seed" && i + 1 < args.len() {
            seed = args[i + 1].parse().unwrap_or(seed);
            i += 2;
        } else {
            i += 1;
        }
    }
    let mut rng = XorShift64(seed);
    let t0 = Instant::now();
    fuzz_igvm(&mut rng, iters);
    fuzz_fw_cfg(&mut rng, iters);
    fuzz_virtqueue(&mut rng, iters);
    fuzz_virtio_mem(&mut rng, iters);
    fuzz_json(&mut rng, iters);
    fuzz_zhv5_snapshot(&mut rng, iters);
    let ms = t0.elapsed().as_millis();
    println!(
        "wirevm-rs fuzz OK: 6 targets x {} iters (seed=0x{:016x}) in {}ms",
        iters, seed, ms
    );
}
