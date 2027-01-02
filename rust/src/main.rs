//! wirevm-rs: Zero-dependency pure-Rust KVM microVM VMM (Metal V2 full parity).
use wirevm_rs::{
    acpi, api, fw_cfg, json, kvm, migration, pvh, security, serial, sev_snp, snapshot, sys, uffd,
    virtio, virtio_blk, virtio_fs, virtio_vsock,
};

use api::{AddDiskOpts, ApiCtx, ApiHandler};
use fw_cfg::FwCfg;
use kvm::GuestMem;
use security::LandlockRule;
use serial::Serial16550;
use std::collections::HashMap;
use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use virtio::{VirtioBalloon, VirtioMem, VirtioRng};
use virtio_blk::{DiskRateLimit, DiskSpec, TokenBucket, VirtioBlk};
use virtio_fs::{FsSpec, VirtioFs};
use virtio_vsock::{VirtioVsock, VsockSpec};

struct CliConfig {
    kernel: Option<String>,
    initramfs: Option<String>,
    cmdline: String,
    vcpus: u32,
    max_vcpus: u32,
    nested_kvm: bool,
    memory_mib: u64,
    prewarm_mem_mib: u64,
    hotplug_mem_mib: u64,
    shared_memory: bool,
    ready_fd: RawFd,
    external_uffd_socket: Option<String>,
    restore_dir: Option<String>,
    restore_resume: bool,
    restore_prefault: bool,
    serial_enabled: bool,
    serial_file: Option<String>,
    disks: Vec<DiskSpec>,
    fs_devs: Vec<FsSpec>,
    rate_limit_groups: HashMap<String, (Arc<Mutex<TokenBucket>>, Arc<Mutex<TokenBucket>>)>,
    rng_src: Option<String>,
    vsock: Option<VsockSpec>,
    balloon_enable: bool,
    balloon_deflate_on_oom: bool,
    balloon_free_page_reporting: bool,
    hotplug_slots: u32,
    api_socket: Option<String>,
    seccomp_enable: bool,
    landlock_enable: bool,
    landlock_rules: Vec<LandlockRule>,
    sev_snp: bool,
    igvm_path: Option<String>,
    host_data_hex: Option<String>,
    fw_cfg_enable: bool,
}

impl Default for CliConfig {
    fn default() -> Self {
        Self {
            kernel: None,
            initramfs: None,
            cmdline: "console=ttyS0 rdinit=/init reboot=k panic=-1".to_string(),
            vcpus: 1,
            max_vcpus: 1,
            nested_kvm: false,
            memory_mib: 256,
            prewarm_mem_mib: 0,
            hotplug_mem_mib: 0,
            shared_memory: false,
            ready_fd: -1,
            external_uffd_socket: None,
            restore_dir: None,
            restore_resume: true,
            restore_prefault: false,
            serial_enabled: true,
            serial_file: None,
            disks: Vec::new(),
            fs_devs: Vec::new(),
            rate_limit_groups: HashMap::new(),
            rng_src: None,
            vsock: None,
            balloon_enable: false,
            balloon_deflate_on_oom: true,
            balloon_free_page_reporting: true,
            hotplug_slots: 4,
            api_socket: None,
            seccomp_enable: false,
            landlock_enable: false,
            landlock_rules: Vec::new(),
            sev_snp: false,
            igvm_path: None,
            host_data_hex: None,
            fw_cfg_enable: false,
        }
    }
}

struct MmioBus {
    disks: Vec<VirtioBlk>,
    rng: Option<VirtioRng>,
    rng_slot: u32,
    vsock: Option<VirtioVsock>,
    vsock_slot: u32,
    fs_devs: Vec<VirtioFs>,
    balloon: Option<VirtioBalloon>,
    balloon_slot: u32,
    vmem: Option<VirtioMem>,
    vmem_slot: u32,
    next_slot: u32,
    spare_disk_slots: u32,
}

impl MmioBus {
    fn new(spare_disk_slots: u32) -> Self {
        Self {
            disks: Vec::new(),
            rng: None,
            rng_slot: u32::MAX,
            vsock: None,
            vsock_slot: u32::MAX,
            fs_devs: Vec::new(),
            balloon: None,
            balloon_slot: u32::MAX,
            vmem: None,
            vmem_slot: u32::MAX,
            next_slot: 0,
            spare_disk_slots,
        }
    }

    fn alloc_slot(&mut self) -> u32 {
        let s = self.next_slot;
        self.next_slot += 1;
        s
    }

    fn total_slots(&self) -> u32 {
        self.next_slot + self.spare_disk_slots
    }

    fn memory_actual_size(&self, base_ram: u64) -> u64 {
        base_ram + self.vmem.as_ref().map_or(0, |v| v.plugged_size)
    }

    fn populate_from_cfg(&mut self, cfg: &CliConfig, vm_fd: RawFd, memfd: RawFd, guest_mem: GuestMem) -> io::Result<()> {
        for ds in &cfg.disks {
            let slot = self.alloc_slot();
            self.disks.push(VirtioBlk::open(ds, slot, kvm::VIRTIO_MMIO_BASE_IRQ + slot)?);
        }
        if let Some(rsrc) = &cfg.rng_src {
            let slot = self.alloc_slot();
            self.rng_slot = slot;
            self.rng = Some(VirtioRng::open(rsrc, kvm::VIRTIO_MMIO_BASE_IRQ + slot)?);
        }
        if let Some(vs) = &cfg.vsock {
            let slot = self.alloc_slot();
            self.vsock_slot = slot;
            self.vsock = Some(VirtioVsock::new(vs, slot, kvm::VIRTIO_MMIO_BASE_IRQ + slot));
        }
        for fs_spec in &cfg.fs_devs {
            let slot = self.alloc_slot();
            self.fs_devs.push(VirtioFs::open(fs_spec, slot, kvm::VIRTIO_MMIO_BASE_IRQ + slot, memfd, guest_mem)?);
        }
        if cfg.balloon_enable {
            let slot = self.alloc_slot();
            self.balloon_slot = slot;
            self.balloon = Some(VirtioBalloon::new(
                kvm::VIRTIO_MMIO_BASE_IRQ + slot,
                cfg.balloon_deflate_on_oom,
                cfg.balloon_free_page_reporting,
            ));
        }
        if cfg.hotplug_mem_mib > 0 {
            let slot = self.alloc_slot();
            self.vmem_slot = slot;
            let hp_gpa = if guest_mem.size > kvm::PCI_MMIO_HOLE_START {
                (kvm::PCI_MMIO_HOLE_END + (guest_mem.size - kvm::PCI_MMIO_HOLE_START) + VirtioMem::BLOCK_SIZE - 1)
                    & !(VirtioMem::BLOCK_SIZE - 1)
            } else {
                kvm::PCI_MMIO_HOLE_END
            };
            self.vmem = Some(VirtioMem::new(
                kvm::VIRTIO_MMIO_BASE_IRQ + slot,
                vm_fd,
                4,
                hp_gpa,
                cfg.hotplug_mem_mib * 1024 * 1024,
            )?);
        }
        Ok(())
    }

    fn format_counters_json(&self) -> String {
        let mut out = String::from("{");
        let mut first = true;
        for d in &self.disks {
            let (rops, wops, rbytes, wbytes) = d.stats();
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(&format!(
                "\"{}\":{{\"read_bytes\":{},\"write_bytes\":{},\"read_ops\":{},\"write_ops\":{}}}",
                d.id, rbytes, wbytes, rops, wops
            ));
        }
        if let Some(vs) = &self.vsock {
            if !first {
                out.push(',');
            }
            out.push_str(&format!(
                "\"{}\":{{\"tx_bytes\":{},\"rx_bytes\":{},\"tx_frames\":0,\"rx_frames\":0}}",
                vs.id,
                kvm::G_STAT_VSOCK_TX_BYTES.load(Ordering::Relaxed),
                kvm::G_STAT_VSOCK_RX_BYTES.load(Ordering::Relaxed)
            ));
        }
        out.push('}');
        out
    }

    fn handle_read(&self, gpa: u64, len: u64) -> Option<u64> {
        if gpa < kvm::VIRTIO_MMIO_BASE_GPA {
            return None;
        }
        let rel = gpa - kvm::VIRTIO_MMIO_BASE_GPA;
        let slot = (rel / kvm::VIRTIO_MMIO_STRIDE) as u32;
        let off = rel % kvm::VIRTIO_MMIO_STRIDE;
        for d in &self.disks {
            if d.slot == slot {
                return Some(d.mmio_read(off, len));
            }
        }
        if let Some(r) = &self.rng {
            if slot == self.rng_slot {
                return Some(r.mmio_read(off));
            }
        }
        if let Some(v) = &self.vsock {
            if slot == self.vsock_slot {
                return Some(v.mmio_read(off, len));
            }
        }
        for f in &self.fs_devs {
            if f.slot == slot {
                return Some(f.mmio_read(off, len));
            }
        }
        if let Some(b) = &self.balloon {
            if slot == self.balloon_slot {
                return Some(b.mmio_read(off, len));
            }
        }
        if let Some(vm) = &self.vmem {
            if slot == self.vmem_slot {
                return Some(vm.mmio_read(off, len));
            }
        }
        None
    }

    fn handle_write(&mut self, vm_fd: RawFd, mem: GuestMem, gpa: u64, val: u32) {
        if gpa < kvm::VIRTIO_MMIO_BASE_GPA {
            return;
        }
        let rel = gpa - kvm::VIRTIO_MMIO_BASE_GPA;
        let slot = (rel / kvm::VIRTIO_MMIO_STRIDE) as u32;
        let off = rel % kvm::VIRTIO_MMIO_STRIDE;
        for d in &mut self.disks {
            if d.slot == slot {
                d.mmio_write(vm_fd, mem, off, val);
                return;
            }
        }
        if let Some(r) = &mut self.rng {
            if slot == self.rng_slot {
                r.mmio_write(vm_fd, mem, off, val);
                return;
            }
        }
        if let Some(v) = &mut self.vsock {
            if slot == self.vsock_slot {
                v.mmio_write(vm_fd, mem, off, val);
                return;
            }
        }
        for f in &mut self.fs_devs {
            if f.slot == slot {
                f.mmio_write(vm_fd, off, val);
                return;
            }
        }
        if let Some(b) = &mut self.balloon {
            if slot == self.balloon_slot {
                b.mmio_write(vm_fd, mem, off, val);
                return;
            }
        }
        if let Some(vm) = &mut self.vmem {
            if slot == self.vmem_slot {
                vm.mmio_write(vm_fd, mem, off, val);
            }
        }
    }

    fn save_slot(idx: u32, st: virtio::VirtioMmioState, qs: &[virtio::VirtQueue]) {
        if (idx as usize) >= snapshot::MAX_SNAP_SLOTS {
            return;
        }
        let mut s = snapshot::SlotSnap {
            device_id: st.device_id,
            device_features_sel: st.device_features_sel,
            driver_features_sel: st.driver_features_sel,
            queue_sel: st.queue_sel,
            driver_features: st.driver_features,
            interrupt_status: st.interrupt_status,
            status: st.status,
            config_gen: st.config_gen,
            pad: 0,
            vqs: [snapshot::VqSnap::default(); 3],
        };
        for (qi, q) in qs.iter().take(3).enumerate() {
            s.vqs[qi] = snapshot::VqSnap {
                size: q.size,
                next_avail: q.next_avail,
                next_used: q.next_used,
                ready: if q.ready { 1 } else { 0 },
                desc_gpa: q.desc_gpa,
                avail_gpa: q.avail_gpa,
                used_gpa: q.used_gpa,
            };
        }
        snapshot::G_SNAP.lock().unwrap().slots[idx as usize] = s;
    }

    fn load_slot(idx: u32, st: &mut virtio::VirtioMmioState, qs: &mut [virtio::VirtQueue]) {
        if (idx as usize) >= snapshot::MAX_SNAP_SLOTS {
            return;
        }
        let s = snapshot::G_SNAP.lock().unwrap().slots[idx as usize];
        if s.device_id == 0 {
            return;
        }
        st.device_features_sel = s.device_features_sel;
        st.driver_features_sel = s.driver_features_sel;
        st.queue_sel = s.queue_sel;
        st.driver_features = s.driver_features;
        st.interrupt_status = s.interrupt_status;
        st.status = s.status;
        st.config_gen = s.config_gen;
        for (qi, q) in qs.iter_mut().take(3).enumerate() {
            q.size = s.vqs[qi].size;
            q.next_avail = s.vqs[qi].next_avail;
            q.next_used = s.vqs[qi].next_used;
            q.ready = s.vqs[qi].ready != 0;
            q.desc_gpa = s.vqs[qi].desc_gpa;
            q.avail_gpa = s.vqs[qi].avail_gpa;
            q.used_gpa = s.vqs[qi].used_gpa;
        }
    }

    fn save_to_snapshot(&mut self) {
        snapshot::clear_snap_slots();
        for d in &mut self.disks {
            for qi in 0..2 {
                if d.workers[qi].active.load(Ordering::Acquire) != 0 {
                    d.queues[qi].next_avail = d.workers[qi].next_avail.load(Ordering::Acquire);
                    d.queues[qi].next_used = d.workers[qi].next_used.load(Ordering::Acquire);
                }
            }
            Self::save_slot(d.slot, d.mmio, &d.queues);
        }
        if let Some(r) = &self.rng {
            Self::save_slot(self.rng_slot, r.mmio, &r.queues);
        }
        if let Some(v) = &self.vsock {
            Self::save_slot(self.vsock_slot, v.mmio, &v.queues);
        }
        if let Some(b) = &self.balloon {
            Self::save_slot(self.balloon_slot, b.mmio, &b.queues);
            snapshot::G_SNAP.lock().unwrap().balloon = snapshot::BalloonSnap {
                num_pages: b.num_pages,
                actual: b.actual,
            };
        }
        if let Some(vm) = &self.vmem {
            Self::save_slot(self.vmem_slot, vm.mmio, &vm.queues);
            let mut vms = snapshot::VmemSnap {
                requested_size: vm.requested_size,
                plugged_size: vm.plugged_size,
                plugged_bits: [0; 256],
            };
            let n = vm.plugged_bits.len().min(256);
            vms.plugged_bits[..n].copy_from_slice(&vm.plugged_bits[..n]);
            snapshot::G_SNAP.lock().unwrap().vmem = vms;
        }
    }

    fn restore_from_snapshot(&mut self, vm_fd: RawFd, mem: GuestMem) {
        for d in &mut self.disks {
            Self::load_slot(d.slot, &mut d.mmio, &mut d.queues);
            for qi in 0..2 {
                if d.queues[qi].ready {
                    d.activate_worker(qi, vm_fd, mem);
                }
            }
        }
        if let Some(r) = &mut self.rng {
            Self::load_slot(self.rng_slot, &mut r.mmio, &mut r.queues);
        }
        if let Some(v) = &mut self.vsock {
            Self::load_slot(self.vsock_slot, &mut v.mmio, &mut v.queues);
        }
        if let Some(b) = &mut self.balloon {
            Self::load_slot(self.balloon_slot, &mut b.mmio, &mut b.queues);
            let bs = snapshot::G_SNAP.lock().unwrap().balloon;
            b.num_pages = bs.num_pages;
            b.actual = bs.actual;
        }
        if let Some(vm) = &mut self.vmem {
            Self::load_slot(self.vmem_slot, &mut vm.mmio, &mut vm.queues);
            let vms = snapshot::G_SNAP.lock().unwrap().vmem;
            vm.requested_size = vms.requested_size;
            vm.plugged_size = vms.plugged_size;
            let n = vm.plugged_bits.len().min(256);
            vm.plugged_bits[..n].copy_from_slice(&vms.plugged_bits[..n]);
        }
    }
}

fn build_config_json(cfg: &CliConfig, bus: &MmioBus) -> String {
    let mem_bytes = cfg.memory_mib * 1024 * 1024;
    let boot_vcpus = kvm::G_DESIRED_VCPUS.load(Ordering::Acquire).max(1);
    let plugged = bus.vmem.as_ref().map_or(0, |v| v.plugged_size);
    let mut out = format!(
        "{{\"cpus\":{{\"boot_vcpus\":{},\"max_vcpus\":{},\"nested\":{}}},\"memory\":{{\"size\":{},\"shared\":{},\"mergeable\":false,\"hugepages\":false",
        boot_vcpus, cfg.max_vcpus, cfg.nested_kvm, mem_bytes, cfg.shared_memory
    );
    if cfg.hotplug_mem_mib > 0 {
        out.push_str(&format!(
            ",\"hotplug_method\":\"VirtioMem\",\"hotplug_size\":{},\"hotplugged_size\":{}",
            cfg.hotplug_mem_mib * 1024 * 1024,
            plugged
        ));
    }
    out.push_str("},\"disks\":[");
    for (i, d) in bus.disks.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"path\":{},\"readonly\":{},\"direct\":{},\"vhost_user\":false,\"backing_files\":false,\"sparse\":{},\"id\":{},\"serial\":{},\"image_type\":\"Raw\",\"lock_granularity\":\"Full\"}}",
            json::escape_str(&d.path), d.readonly, d.direct, d.sparse, json::escape_str(&d.id), json::escape_str(&d.serial)
        ));
    }
    out.push_str("],\"fs\":[");
    for (i, f) in cfg.fs_devs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"tag\":{},\"socket\":{}}}",
            json::escape_str(&f.tag),
            json::escape_str(&f.socket_path)
        ));
    }
    out.push_str("],\"vsock\":");
    if let Some(v) = &cfg.vsock {
        out.push_str(&format!(
            "{{\"cid\":{},\"socket\":{},\"id\":{}}}",
            v.cid,
            json::escape_str(&v.socket_path),
            json::escape_str(&v.id)
        ));
    } else {
        out.push_str("null");
    }
    if cfg.balloon_enable {
        out.push_str(&format!(
            ",\"balloon\":{{\"size\":0,\"deflate_on_oom\":{},\"free_page_reporting\":{}}}",
            cfg.balloon_deflate_on_oom, cfg.balloon_free_page_reporting
        ));
    }
    out.push_str(",\"payload\":{");
    let mut hp = false;
    if let Some(k) = &cfg.kernel {
        out.push_str(&format!("\"kernel\":{}", json::escape_str(k)));
        hp = true;
    }
    if let Some(ir) = &cfg.initramfs {
        if hp { out.push(','); }
        out.push_str(&format!("\"initramfs\":{}", json::escape_str(ir)));
        hp = true;
    }
    if !cfg.cmdline.is_empty() {
        if hp { out.push(','); }
        out.push_str(&format!("\"cmdline\":{}", json::escape_str(&cfg.cmdline)));
    }
    let ser_mode = if cfg.serial_file.is_some() {
        "File"
    } else if cfg.serial_enabled {
        "Tty"
    } else {
        "Null"
    };
    out.push_str(&format!(
        "}},\"rng\":{{\"src\":{}}},\"serial\":{{\"mode\":\"{}\"}},\"console\":{{\"mode\":\"Off\"}},\"landlock_enable\":{},\"landlock_rules\":[",
        json::escape_str(cfg.rng_src.as_deref().unwrap_or("/dev/urandom")),
        ser_mode,
        cfg.landlock_enable
    ));
    for (i, r) in cfg.landlock_rules.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push_str(&format!(
            "{{\"path\":{},\"access\":\"{}\"}}",
            json::escape_str(&r.path),
            if r.allow_write { "rw" } else { "ro" }
        ));
    }
    out.push_str("]}");
    out
}

fn apply_config_json(raw: &str, cfg: &mut CliConfig) {
    let Some(doc) = json::parse(raw) else { return };
    if let Some(c) = doc.get("cpus") {
        if let Some(b) = c.get_u64("boot_vcpus") {
            cfg.vcpus = (b as u32).clamp(1, kvm::MAX_VCPUS as u32);
        }
        if let Some(m) = c.get_u64("max_vcpus") {
            cfg.max_vcpus = (m as u32).max(cfg.vcpus).clamp(1, kvm::MAX_VCPUS as u32);
        }
        if let Some(n) = c.get_bool("nested") {
            cfg.nested_kvm = n;
        }
    }
    if let Some(m) = doc.get("memory") {
        if let Some(sz) = m.get_u64("size") {
            if sz >= 1024 * 1024 {
                cfg.memory_mib = sz / (1024 * 1024);
            }
        }
        if let Some(sh) = m.get_bool("shared") {
            cfg.shared_memory = sh;
        }
        if let Some(hs) = m.get_u64("hotplug_size") {
            if hs >= 1024 * 1024 {
                cfg.hotplug_mem_mib = hs / (1024 * 1024);
            }
        }
    }
    if let Some(b) = doc.get("balloon") {
        cfg.balloon_enable = true;
        if let Some(d) = b.get_bool("deflate_on_oom") {
            cfg.balloon_deflate_on_oom = d;
        }
        if let Some(f) = b.get_bool("free_page_reporting") {
            cfg.balloon_free_page_reporting = f;
        }
    }
    if let Some(p) = doc.get("payload") {
        if let Some(k) = p.get_str("kernel") {
            cfg.kernel = Some(k.to_string());
        }
        if let Some(ir) = p.get_str("initramfs") {
            cfg.initramfs = Some(ir.to_string());
        }
        if let Some(cl) = p.get_str("cmdline") {
            cfg.cmdline = cl.to_string();
        }
    }
    if cfg.disks.is_empty() {
        if let Some(ds) = doc.get("disks").and_then(|d| d.as_arr()) {
            for d in ds {
                if let Some(path) = d.get_str("path") {
                    let id = d.get_str("id").unwrap_or("disk").to_string();
                    let serial = d.get_str("serial").unwrap_or(&id).to_string();
                    let ro = d.get_bool("readonly").unwrap_or(false);
                    cfg.disks.push(DiskSpec {
                        path: path.to_string(),
                        id,
                        serial,
                        readonly: ro,
                        direct: d.get_bool("direct").unwrap_or(false),
                        sparse: d.get_bool("sparse").unwrap_or(!ro),
                        rate_limit: DiskRateLimit::default(),
                        rate_limit_group: None,
                        shared_bw: None,
                        shared_ops: None,
                    });
                }
            }
        }
    }
    if cfg.fs_devs.is_empty() {
        if let Some(fs) = doc.get("fs").and_then(|f| f.as_arr()) {
            for f in fs {
                if let (Some(tag), Some(sock)) = (f.get_str("tag"), f.get_str("socket")) {
                    cfg.fs_devs.push(FsSpec {
                        tag: tag.to_string(),
                        socket_path: sock.to_string(),
                    });
                }
            }
        }
    }
    if cfg.vsock.is_none() {
        if let Some(v) = doc.get("vsock") {
            if let (Some(cid), Some(sock)) = (v.get_u64("cid"), v.get_str("socket")) {
                cfg.vsock = Some(VsockSpec {
                    cid,
                    socket_path: sock.to_string(),
                    id: v.get_str("id").unwrap_or("cw-vsock").to_string(),
                });
            }
        }
    }
    if cfg.rng_src.is_none() {
        if let Some(r) = doc.get("rng").and_then(|r| r.get_str("src")) {
            cfg.rng_src = Some(r.to_string());
        }
    }
    if let Some(m) = doc.get("serial").and_then(|s| s.get_str("mode")) {
        if m == "Null" || m == "Off" {
            cfg.serial_enabled = false;
        }
    }
    if let Some(le) = doc.get_bool("landlock_enable") {
        cfg.landlock_enable = le;
    }
    if cfg.landlock_rules.is_empty() {
        if let Some(rules) = doc.get("landlock_rules").and_then(|r| r.as_arr()) {
            for r in rules {
                if let Some(path) = r.get_str("path") {
                    let acc = r.get_str("access").unwrap_or("ro");
                    cfg.landlock_rules.push(LandlockRule {
                        path: path.to_string(),
                        allow_write: acc == "rw",
                    });
                }
            }
        }
    }
}

fn parse_kv_str<'a>(spec: &'a str, key: &str) -> Option<&'a str> {
    for part in spec.split(',') {
        if let Some(rest) = part.strip_prefix(key) {
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val);
            }
        }
    }
    None
}

fn parse_kv_bool(spec: &str, key: &str, default_val: bool) -> bool {
    match parse_kv_str(spec, key) {
        Some("on" | "true" | "1") => true,
        Some(_) => false,
        None => default_val,
    }
}

fn parse_size_mib_val(v: &str) -> Option<u64> {
    if let Some(s) = v.strip_suffix('M').or_else(|| v.strip_suffix('m')) {
        return s.parse().ok();
    }
    if let Some(s) = v.strip_suffix('G').or_else(|| v.strip_suffix('g')) {
        return s.parse::<u64>().ok().map(|n| n * 1024);
    }
    v.parse().ok()
}

fn parse_kv_size_mib(spec: &str, key: &str) -> Option<u64> {
    parse_size_mib_val(parse_kv_str(spec, key)?)
}

fn parent_dir_of(path: &str) -> String {
    match path.rfind('/') {
        Some(0) => "/".to_string(),
        Some(idx) => path[..idx].to_string(),
        None => ".".to_string(),
    }
}

struct LiveHandler {
    vm_fd: RawFd,
    guest_mem: GuestMem,
    num_vcpus: u32,
    max_vcpus: u32,
    bus: Arc<Mutex<MmioBus>>,
    cfg: Arc<Mutex<CliConfig>>,
}

impl ApiHandler for LiveHandler {
    fn save_mmio(&self) {
        self.bus.lock().unwrap().save_to_snapshot();
    }
    fn restore_mmio(&self) {
        self.bus.lock().unwrap().restore_from_snapshot(self.vm_fd, self.guest_mem);
    }
    fn add_disk(&self, opts: AddDiskOpts) -> bool {
        let mut bus = self.bus.lock().unwrap();
        if bus.spare_disk_slots == 0 {
            return false;
        }
        let slot = bus.alloc_slot();
        bus.spare_disk_slots -= 1;
        let spec = DiskSpec {
            path: opts.path,
            id: opts.id,
            serial: opts.serial,
            readonly: opts.readonly,
            direct: opts.direct,
            sparse: opts.sparse,
            rate_limit: opts.rate_limit,
            rate_limit_group: None,
            shared_bw: None,
            shared_ops: None,
        };
        let Ok(blk) = VirtioBlk::open(&spec, slot, kvm::VIRTIO_MMIO_BASE_IRQ + slot) else { return false };
        let w0 = blk.workers[0].clone();
        let w1 = blk.workers[1].clone();
        bus.disks.push(blk);
        let _ = thread::Builder::new().stack_size(512 * 1024).spawn(move || virtio_blk::blk_worker_loop(w0));
        let _ = thread::Builder::new().stack_size(512 * 1024).spawn(move || virtio_blk::blk_worker_loop(w1));
        true
    }
    fn resize_disk(&self, id: &str, new_size: u64) -> bool {
        let mut bus = self.bus.lock().unwrap();
        for d in &mut bus.disks {
            if d.id == id {
                return d.resize_disk(self.vm_fd, new_size);
            }
        }
        false
    }
    fn remove_device(&self, id: &str) -> bool {
        let mut bus = self.bus.lock().unwrap();
        if let Some(pos) = bus.disks.iter().position(|d| d.id == id) {
            bus.disks[pos].detach();
            bus.disks.swap_remove(pos);
            return true;
        }
        false
    }
    fn resize_balloon_bytes(&self, bytes: u64) -> bool {
        let mut bus = self.bus.lock().unwrap();
        if let Some(b) = &mut bus.balloon {
            b.set_target_bytes(self.vm_fd, bytes);
            return true;
        }
        false
    }
    fn resize_mem(&self, desired_ram: u64) -> bool {
        let mut bus = self.bus.lock().unwrap();
        if let Some(vm) = &mut bus.vmem {
            let delta = desired_ram.saturating_sub(self.guest_mem.size);
            return vm.set_requested_size(self.vm_fd, delta);
        }
        false
    }
    fn get_memory_actual_size(&self) -> u64 {
        self.bus.lock().unwrap().memory_actual_size(self.guest_mem.size)
    }
    fn get_counters_json(&self) -> String {
        self.bus.lock().unwrap().format_counters_json()
    }
    fn get_config_json(&self) -> String {
        let bus = self.bus.lock().unwrap();
        let cfg = self.cfg.lock().unwrap();
        build_config_json(&cfg, &bus)
    }
    fn guest_mem(&self) -> GuestMem {
        self.guest_mem
    }
    fn num_vcpus(&self) -> u32 {
        self.num_vcpus
    }
    fn max_vcpus(&self) -> u32 {
        self.max_vcpus
    }
}

struct PrewarmGate {
    /// 0 = parked, 1 = run KVM loop, 2 = exit without running
    state: AtomicU32,
    mem_base: AtomicU64,
    mem_size: AtomicU64,
}

struct BareInner {
    guest_mem: GuestMem,
    prewarm_ram: *mut u8,
    prewarm_size: u64,
    prewarm_vcpu0_fd: RawFd,
    prewarm_vcpu0_run: *mut u8,
    prewarm_vcpu0_gate: Option<Arc<PrewarmGate>>,
    prewarm_vcpu0_used: bool,
    num_vcpus: u32,
    max_vcpus: u32,
    boot_target: pvh::BootTarget,
    nested_kvm: bool,
    threads: Vec<thread::JoinHandle<()>>,
}

unsafe impl Send for BareInner {}

struct BareHandler {
    kvm_fd: RawFd,
    vm_fd: RawFd,
    mmap_size: usize,
    landlock_enable: bool,
    landlock_applied: bool,
    ser: Arc<Mutex<Serial16550>>,
    fw_cfg: Arc<Mutex<FwCfg>>,
    bus: Arc<Mutex<MmioBus>>,
    cfg: Arc<Mutex<CliConfig>>,
    state: Mutex<BareInner>,
}

impl BareHandler {
    fn apply_landlock_if_enabled(&self, cfg: &CliConfig) -> bool {
        if self.landlock_applied || (!self.landlock_enable && !cfg.landlock_enable) {
            return true;
        }
        let mut rules = cfg.landlock_rules.clone();
        if let Some(vs) = &cfg.vsock {
            rules.push(LandlockRule {
                path: parent_dir_of(&vs.socket_path),
                allow_write: true,
            });
        }
        security::apply_landlock(&rules)
    }

    fn take_or_drop_prewarm_ram(&self, want_size: u64, allow_reuse: bool) -> Option<*mut u8> {
        let mut st = self.state.lock().unwrap();
        if st.prewarm_ram.is_null() {
            return None;
        }
        if allow_reuse && st.prewarm_size == want_size {
            let p = st.prewarm_ram;
            st.prewarm_ram = std::ptr::null_mut();
            st.prewarm_size = 0;
            return Some(p);
        }
        let old_p = st.prewarm_ram;
        let old_sz = st.prewarm_size;
        st.prewarm_ram = std::ptr::null_mut();
        st.prewarm_size = 0;
        drop(st);
        kvm::unregister_guest_memory(self.vm_fd, old_sz);
        sys::munmap(old_p, old_sz as usize);
        None
    }

    fn spawn_workers(&self, is_restore: bool, start_paused: bool) -> bool {
        let (guest_mem, num_vcpus, max_vcpus, boot_target, nested_kvm, pre_v0_fd, pre_v0_run, pre_gate) = {
            let mut st = self.state.lock().unwrap();
            let (fd, run, gate) = if !st.prewarm_vcpu0_used && st.prewarm_vcpu0_fd >= 0 {
                st.prewarm_vcpu0_used = true;
                (st.prewarm_vcpu0_fd, st.prewarm_vcpu0_run, st.prewarm_vcpu0_gate.clone())
            } else {
                (-1, std::ptr::null_mut(), None)
            };
            (st.guest_mem, st.num_vcpus, st.max_vcpus, st.boot_target, st.nested_kvm, fd, run, gate)
        };
        kvm::vcpu_signals_init(num_vcpus, max_vcpus);
        if start_paused {
            kvm::set_paused(true);
        }

        let mut handles = Vec::new();
        let (has_vsock, blk_workers) = {
            let b = self.bus.lock().unwrap();
            let workers: Vec<_> = b.disks.iter().flat_map(|d| [d.workers[0].clone(), d.workers[1].clone()]).collect();
            (b.vsock.is_some(), workers)
        };
        if has_vsock {
            let b = self.bus.clone();
            let vm_fd = self.vm_fd;
            if let Ok(h) = thread::Builder::new().stack_size(256 * 1024).spawn(move || vsock_poller_loop(vm_fd, guest_mem, b)) {
                handles.push(h);
            }
        }
        for w in blk_workers {
            if let Ok(h) = thread::Builder::new().stack_size(512 * 1024).spawn(move || virtio_blk::blk_worker_loop(w)) {
                handles.push(h);
            }
        }

        let mut start_id = 0u32;
        if pre_v0_fd >= 0 {
            // Prepare vCPU 0 synchronously right on the pre-created fd (no KVM_CREATE_VCPU / mmap / clone!)
            if is_restore {
                if !snapshot::apply_vcpu_state(pre_v0_fd, 0) {
                    let _ = kvm::setup_cpuid(self.kvm_fd, pre_v0_fd, 0, max_vcpus, nested_kvm);
                }
            } else {
                let _ = kvm::setup_cpuid(self.kvm_fd, pre_v0_fd, 0, max_vcpus, nested_kvm);
                let _ = pvh::configure_pvh_bsp(pre_v0_fd, boot_target);
            }
            if let Some(gate) = pre_gate {
                gate.mem_base.store(guest_mem.base as u64, Ordering::Release);
                gate.mem_size.store(guest_mem.size, Ordering::Release);
                gate.state.store(1, Ordering::Release);
                sys::futex_wake_all(gate.state.as_ptr());
                start_id = 1;
            } else {
                let vctx = VcpuCtx {
                    kvm_fd: self.kvm_fd,
                    vm_fd: self.vm_fd,
                    vcpu_id: 0,
                    num_vcpus: max_vcpus,
                    nested_kvm,
                    boot_target,
                    is_restore,
                    pre_vcpu_fd: pre_v0_fd,
                    pre_kvm_run: pre_v0_run,
                    pre_prepared: true,
                    mmap_size: self.mmap_size,
                    guest_mem,
                    ser: self.ser.clone(),
                    fw_cfg: self.fw_cfg.clone(),
                    bus: self.bus.clone(),
                    sev_snp: false,
                    snp_igvm: None,
                    snp_vcpus_ready: None,
                    snp_launch_done: None,
                };
                if let Ok(h) = thread::Builder::new().stack_size(256 * 1024).spawn(move || vcpu_loop(vctx)) {
                    handles.push(h);
                }
                start_id = 1;
            }
        }

        for id in start_id..max_vcpus {
            let vctx = VcpuCtx {
                kvm_fd: self.kvm_fd,
                vm_fd: self.vm_fd,
                vcpu_id: id,
                num_vcpus: max_vcpus,
                nested_kvm,
                boot_target,
                is_restore,
                pre_vcpu_fd: -1,
                pre_kvm_run: std::ptr::null_mut(),
                pre_prepared: false,
                mmap_size: self.mmap_size,
                guest_mem,
                ser: self.ser.clone(),
                fw_cfg: self.fw_cfg.clone(),
                bus: self.bus.clone(),
                sev_snp: false,
                snp_igvm: None,
                snp_vcpus_ready: None,
                snp_launch_done: None,
            };
            if let Ok(h) = thread::Builder::new().stack_size(256 * 1024).spawn(move || vcpu_loop(vctx)) {
                handles.push(h);
            }
        }
        if !handles.is_empty() {
            self.state.lock().unwrap().threads.extend(handles);
        }
        true
    }
}

impl ApiHandler for BareHandler {
    fn save_mmio(&self) {
        self.bus.lock().unwrap().save_to_snapshot();
    }
    fn restore_mmio(&self) {
        let gm = self.state.lock().unwrap().guest_mem;
        self.bus.lock().unwrap().restore_from_snapshot(self.vm_fd, gm);
    }
    fn add_disk(&self, opts: AddDiskOpts) -> bool {
        let mut bus = self.bus.lock().unwrap();
        if bus.spare_disk_slots == 0 {
            return false;
        }
        let slot = bus.alloc_slot();
        bus.spare_disk_slots -= 1;
        let spec = DiskSpec {
            path: opts.path,
            id: opts.id,
            serial: opts.serial,
            readonly: opts.readonly,
            direct: opts.direct,
            sparse: opts.sparse,
            rate_limit: opts.rate_limit,
            rate_limit_group: None,
            shared_bw: None,
            shared_ops: None,
        };
        let Ok(blk) = VirtioBlk::open(&spec, slot, kvm::VIRTIO_MMIO_BASE_IRQ + slot) else { return false };
        let w0 = blk.workers[0].clone();
        let w1 = blk.workers[1].clone();
        bus.disks.push(blk);
        let _ = thread::Builder::new().stack_size(512 * 1024).spawn(move || virtio_blk::blk_worker_loop(w0));
        let _ = thread::Builder::new().stack_size(512 * 1024).spawn(move || virtio_blk::blk_worker_loop(w1));
        true
    }
    fn resize_disk(&self, id: &str, new_size: u64) -> bool {
        let mut bus = self.bus.lock().unwrap();
        for d in &mut bus.disks {
            if d.id == id {
                return d.resize_disk(self.vm_fd, new_size);
            }
        }
        false
    }
    fn remove_device(&self, id: &str) -> bool {
        let mut bus = self.bus.lock().unwrap();
        if let Some(pos) = bus.disks.iter().position(|d| d.id == id) {
            bus.disks[pos].detach();
            bus.disks.swap_remove(pos);
            return true;
        }
        false
    }
    fn resize_balloon_bytes(&self, bytes: u64) -> bool {
        let mut bus = self.bus.lock().unwrap();
        if let Some(b) = &mut bus.balloon {
            b.set_target_bytes(self.vm_fd, bytes);
            return true;
        }
        false
    }
    fn resize_mem(&self, desired_ram: u64) -> bool {
        let base_sz = self.state.lock().unwrap().guest_mem.size;
        let mut bus = self.bus.lock().unwrap();
        if let Some(vm) = &mut bus.vmem {
            let delta = desired_ram.saturating_sub(base_sz);
            return vm.set_requested_size(self.vm_fd, delta);
        }
        false
    }
    fn get_memory_actual_size(&self) -> u64 {
        let base_sz = self.state.lock().unwrap().guest_mem.size;
        self.bus.lock().unwrap().memory_actual_size(base_sz)
    }
    fn get_counters_json(&self) -> String {
        self.bus.lock().unwrap().format_counters_json()
    }
    fn get_config_json(&self) -> String {
        let bus = self.bus.lock().unwrap();
        let cfg = self.cfg.lock().unwrap();
        build_config_json(&cfg, &bus)
    }
    fn guest_mem(&self) -> GuestMem {
        self.state.lock().unwrap().guest_mem
    }
    fn num_vcpus(&self) -> u32 {
        self.state.lock().unwrap().num_vcpus
    }
    fn max_vcpus(&self) -> u32 {
        self.state.lock().unwrap().max_vcpus
    }
    fn vm_create(&self, body: &str) -> bool {
        let mut cfg = self.cfg.lock().unwrap();
        apply_config_json(body, &mut cfg);
        let Some(kpath) = cfg.kernel.clone() else { return false };
        let mem_size = cfg.memory_mib * 1024 * 1024;
        let ram = if let Some(pre) = self.take_or_drop_prewarm_ram(mem_size, true) {
            pre
        } else {
            let Ok(p) = sys::mmap(std::ptr::null_mut(), mem_size as usize, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_PRIVATE | sys::MAP_ANONYMOUS, -1, 0) else {
                return false;
            };
            sys::madvise(p, mem_size as usize, sys::MADV_HUGEPAGE);
            sys::madvise(p, mem_size as usize, sys::MADV_DONTDUMP);
            if kvm::register_guest_memory(self.vm_fd, p, mem_size, true).is_err() {
                return false;
            }
            p
        };
        let gm = GuestMem { base: ram, size: mem_size };
        let mut bus = self.bus.lock().unwrap();
        if bus.populate_from_cfg(&cfg, self.vm_fd, -1, gm).is_err() {
            return false;
        }
        let nv = cfg.vcpus;
        let mv = cfg.max_vcpus.max(nv);
        if acpi::write_acpi_tables(gm, nv, mv, bus.total_slots()).is_err() {
            return false;
        }
        let Ok(bt) = pvh::load_pvh_kernel(gm, &kpath, cfg.initramfs.as_deref(), &cfg.cmdline) else {
            return false;
        };
        if !self.apply_landlock_if_enabled(&cfg) {
            return false;
        }
        let mut st = self.state.lock().unwrap();
        st.guest_mem = gm;
        st.num_vcpus = nv;
        st.max_vcpus = mv;
        st.boot_target = bt;
        st.nested_kvm = cfg.nested_kvm;
        true
    }
    fn vm_boot(&self) -> bool {
        self.spawn_workers(false, false)
    }
    fn vm_restore(&self, dir: &str, mem_mode: Option<&str>, uffd_sock: Option<&str>, do_resume: bool, do_prefault: bool) -> bool {
        self.do_vm_restore(dir, mem_mode, uffd_sock, do_resume, do_prefault, false)
    }
    fn vm_restore_fast(&self, dir: &str, do_resume: bool, do_prefault: bool, skip_config: bool) -> bool {
        self.do_vm_restore(dir, None, None, do_resume, do_prefault, skip_config)
    }
    fn vm_receive_migration(&self, rurl: &str) -> bool {
        let _ = self.take_or_drop_prewarm_ram(0, false);
        let Ok(rec) = migration::receive_migration_dynamic(self.vm_fd, rurl, true) else { return false };
        let mut cfg = self.cfg.lock().unwrap();
        if !rec.config_json.is_empty() {
            apply_config_json(&rec.config_json, &mut cfg);
        }
        let gm = GuestMem { base: rec.ram, size: rec.ram_size };
        let mut bus = self.bus.lock().unwrap();
        if bus.populate_from_cfg(&cfg, self.vm_fd, -1, gm).is_err() {
            return false;
        }
        bus.restore_from_snapshot(self.vm_fd, gm);
        drop(bus);
        if !self.apply_landlock_if_enabled(&cfg) {
            return false;
        }
        {
            let mut st = self.state.lock().unwrap();
            st.guest_mem = gm;
            st.num_vcpus = rec.num_vcpus;
            st.max_vcpus = cfg.max_vcpus.max(rec.num_vcpus);
            st.nested_kvm = cfg.nested_kvm;
        }
        drop(cfg);
        // Keep target paused until commit_migration_target calls PUT /api/v1/vm.resume
        self.spawn_workers(true, true)
    }
}

impl BareHandler {
    fn do_vm_restore(&self, dir: &str, mem_mode: Option<&str>, uffd_sock: Option<&str>, do_resume: bool, do_prefault: bool, skip_config: bool) -> bool {
        let mut cfg = self.cfg.lock().unwrap();
        if !skip_config {
            if let Ok(raw) = std::fs::read_to_string(format!("{}/config.json", dir)) {
                apply_config_json(&raw, &mut cfg);
            }
        }
        let mem_size = cfg.memory_mib * 1024 * 1024;
        let is_ext_uffd = matches!(mem_mode, Some("ExternalUffd" | "external_uffd"));
        let ram = if is_ext_uffd {
            let _ = self.take_or_drop_prewarm_ram(0, false);
            match sys::mmap(std::ptr::null_mut(), mem_size as usize, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_PRIVATE | sys::MAP_ANONYMOUS, -1, 0) {
                Ok(p) => {
                    if kvm::register_guest_memory(self.vm_fd, p, mem_size, false).is_err() {
                        return false;
                    }
                    p
                }
                Err(_) => return false,
            }
        } else if let Some(pre) = self.take_or_drop_prewarm_ram(mem_size, true) {
            // Fast path: MAP_FIXED CoW directly into pre-registered KVM memslot (zero synchronize_srcu!)
            match snapshot::mmap_memory_cow_at(pre, &format!("{}/memory-ranges", dir), mem_size, do_prefault) {
                Ok(p) => p,
                Err(_) => return false,
            }
        } else {
            match snapshot::mmap_memory_cow(&format!("{}/memory-ranges", dir), mem_size, do_prefault) {
                Ok(p) => {
                    if kvm::register_guest_memory(self.vm_fd, p, mem_size, false).is_err() {
                        return false;
                    }
                    p
                }
                Err(_) => return false,
            }
        };
        let gm = GuestMem { base: ram, size: mem_size };
        if is_ext_uffd {
            let Some(sock) = uffd_sock else { return false };
            if uffd::perform_external_handover(sock, ram as u64, mem_size).is_err() {
                return false;
            }
        }
        let mut bus = self.bus.lock().unwrap();
        if !skip_config && bus.populate_from_cfg(&cfg, self.vm_fd, -1, gm).is_err() {
            return false;
        }
        let sp_json = format!("{}/state.json", dir);
        let sp_bin = format!("{}/state.bin", dir);
        let Ok(nv) = snapshot::load_state_file(&sp_json).or_else(|_| snapshot::load_state_file(&sp_bin)) else { return false };
        snapshot::apply_vm_state(self.vm_fd);
        bus.restore_from_snapshot(self.vm_fd, gm);
        drop(bus);
        if !self.apply_landlock_if_enabled(&cfg) {
            return false;
        }
        {
            let mut st = self.state.lock().unwrap();
            st.guest_mem = gm;
            st.num_vcpus = nv;
            st.max_vcpus = cfg.max_vcpus.max(nv);
            st.nested_kvm = cfg.nested_kvm;
        }
        drop(cfg);
        self.spawn_workers(true, !do_resume)
    }
}

fn run_bare_vmm_mode(api_sock: &str, cfg: CliConfig) -> io::Result<()> {
    let kvm_fd = sys::open_path("/dev/kvm", sys::O_RDWR | sys::O_CLOEXEC, 0)?;
    let vm_fd = sys::ioctl(kvm_fd, kvm::KVM_CREATE_VM, 0)? as RawFd;
    let mmap_size = sys::ioctl(kvm_fd, kvm::KVM_GET_VCPU_MMAP_SIZE, 0)?;

    // Pre-initialize IRQCHIP + PIT2 + TSS/Identity map + signal handlers + snap buffer BEFORE listening
    // so vm.restore/vm.create never pays synchronize_srcu(), rt_sigaction, or heap allocs on the hot path.
    kvm::init_vm_x86(vm_fd)?;
    kvm::install_signals_once();
    snapshot::prewarm_snap_capacity(cfg.max_vcpus.max(4) as usize);

    // If --prewarm-memory (or --memory) was passed, pre-register a zero-RSS placeholder memslot
    // so vm.restore swaps in snapshot RAM via MAP_FIXED in ~15 us with zero KVM_SET_USER_MEMORY_REGION.
    let mut prewarm_ram = std::ptr::null_mut();
    let mut prewarm_size = 0u64;
    if cfg.prewarm_mem_mib > 0 {
        let sz = cfg.prewarm_mem_mib * 1024 * 1024;
        let p = sys::mmap(std::ptr::null_mut(), sz as usize, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_PRIVATE | sys::MAP_ANONYMOUS, -1, 0)?;
        sys::madvise(p, sz as usize, sys::MADV_DONTDUMP);
        kvm::register_guest_memory(vm_fd, p, sz, false)?;
        prewarm_ram = p;
        prewarm_size = sz;
    }

    // Pre-create vCPU 0 fd + kvm_run mmap before accepting connections.
    let pre_vcpu0_fd = sys::ioctl(vm_fd, kvm::KVM_CREATE_VCPU, 0)? as RawFd;
    let pre_vcpu0_run = sys::mmap(std::ptr::null_mut(), mmap_size, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_SHARED, pre_vcpu0_fd, 0)?;

    let listen_fd = sys::unix_listen(api_sock, true)?;

    security::apply_process_hardening();
    let mut landlock_applied = false;
    if cfg.landlock_enable && !cfg.landlock_rules.is_empty() {
        if !security::apply_landlock(&cfg.landlock_rules) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "landlock_restrict_self failed"));
        }
        landlock_applied = true;
    }
    if cfg.seccomp_enable && !security::apply_seccomp_main() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "seccomp filter failed"));
    }

    let ser = Arc::new(Mutex::new(Serial16550::new(false, 1)));
    let fw_cfg = Arc::new(Mutex::new(FwCfg::default()));
    let bus = Arc::new(Mutex::new(MmioBus::new(4)));
    let mut threads = Vec::new();
    let pre_gate = if !cfg.landlock_enable || landlock_applied {
        let gate = Arc::new(PrewarmGate {
            state: AtomicU32::new(0),
            mem_base: AtomicU64::new(0),
            mem_size: AtomicU64::new(0),
        });
        let g2 = gate.clone();
        let ser2 = ser.clone();
        let fc2 = fw_cfg.clone();
        let bus2 = bus.clone();
        let run_addr = pre_vcpu0_run as usize;
        threads.push(thread::Builder::new().stack_size(256 * 1024).spawn(move || {
            kvm::vcpu_register_self(0, pre_vcpu0_fd);
            let _ = security::apply_seccomp_vcpu_thread();
            while g2.state.load(Ordering::Acquire) == 0 && kvm::G_SHUTDOWN.load(Ordering::Acquire) == 0 {
                sys::futex_wait(g2.state.as_ptr(), 0, Some(50_000_000));
            }
            if g2.state.load(Ordering::Acquire) != 1 || kvm::G_SHUTDOWN.load(Ordering::Acquire) != 0 {
                sys::munmap(run_addr as *mut u8, mmap_size);
                sys::close_fd(pre_vcpu0_fd);
                return;
            }
            kvm::vcpu_register_self(0, pre_vcpu0_fd);
            let gm = GuestMem {
                base: g2.mem_base.load(Ordering::Acquire) as *mut u8,
                size: g2.mem_size.load(Ordering::Acquire),
            };
            vcpu_run_loop(vm_fd, pre_vcpu0_fd, run_addr as *mut u8, mmap_size, gm, ser2, fc2, bus2);
        })?);
        Some(gate)
    } else {
        None
    };

    let mut init_cfg = cfg;
    if prewarm_size > 0 {
        init_cfg.memory_mib = prewarm_size / (1024 * 1024);
    }
    let landlock_enable = init_cfg.landlock_enable;
    let handler = BareHandler {
        kvm_fd,
        vm_fd,
        mmap_size,
        landlock_enable,
        landlock_applied,
        ser,
        fw_cfg,
        bus,
        cfg: Arc::new(Mutex::new(init_cfg)),
        state: Mutex::new(BareInner {
            guest_mem: GuestMem { base: std::ptr::null_mut(), size: 0 },
            prewarm_ram,
            prewarm_size,
            prewarm_vcpu0_fd: pre_vcpu0_fd,
            prewarm_vcpu0_run: pre_vcpu0_run,
            prewarm_vcpu0_gate: pre_gate,
            prewarm_vcpu0_used: false,
            num_vcpus: 1,
            max_vcpus: 1,
            boot_target: pvh::BootTarget::default(),
            nested_kvm: false,
            threads,
        }),
    };

    let ctx = ApiCtx {
        listen_fd,
        vm_fd,
        handler: &handler,
    };
    api::api_server_loop(&ctx);

    {
        let st = handler.state.lock().unwrap();
        if let Some(g) = &st.prewarm_vcpu0_gate {
            if g.state.compare_exchange(0, 2, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                sys::futex_wake_all(g.state.as_ptr());
            }
        }
    }
    let threads = std::mem::take(&mut handler.state.lock().unwrap().threads);
    for th in threads {
        let _ = th.join();
    }
    {
        let st = handler.state.lock().unwrap();
        if !st.prewarm_vcpu0_used && st.prewarm_vcpu0_gate.is_none() && st.prewarm_vcpu0_fd >= 0 {
            sys::munmap(st.prewarm_vcpu0_run, mmap_size);
            sys::close_fd(st.prewarm_vcpu0_fd);
        }
        if !st.prewarm_ram.is_null() {
            sys::munmap(st.prewarm_ram, st.prewarm_size as usize);
        }
    }
    sys::close_fd(vm_fd);
    sys::close_fd(kvm_fd);
    Ok(())
}

struct VcpuCtx {
    kvm_fd: RawFd,
    vm_fd: RawFd,
    vcpu_id: u32,
    num_vcpus: u32,
    nested_kvm: bool,
    boot_target: pvh::BootTarget,
    is_restore: bool,
    pre_vcpu_fd: RawFd,
    pre_kvm_run: *mut u8,
    pre_prepared: bool,
    mmap_size: usize,
    guest_mem: GuestMem,
    ser: Arc<Mutex<Serial16550>>,
    fw_cfg: Arc<Mutex<FwCfg>>,
    bus: Arc<Mutex<MmioBus>>,
    sev_snp: bool,
    snp_igvm: Option<Arc<sev_snp::IgvmParsed>>,
    snp_vcpus_ready: Option<Arc<AtomicU32>>,
    snp_launch_done: Option<Arc<AtomicU32>>,
}

unsafe impl Send for VcpuCtx {}

fn vcpu_loop(ctx: VcpuCtx) {
    let vcpu_fd = if ctx.pre_vcpu_fd >= 0 {
        ctx.pre_vcpu_fd
    } else {
        match sys::ioctl(ctx.vm_fd, kvm::KVM_CREATE_VCPU, ctx.vcpu_id as usize) {
            Ok(fd) => fd as RawFd,
            Err(_) => {
                kvm::request_shutdown();
                return;
            }
        }
    };
    kvm::vcpu_register_self(ctx.vcpu_id, vcpu_fd);

    if !ctx.pre_prepared {
        if ctx.is_restore {
            if !snapshot::apply_vcpu_state(vcpu_fd, ctx.vcpu_id) {
                if kvm::setup_cpuid(ctx.kvm_fd, vcpu_fd, ctx.vcpu_id, ctx.num_vcpus, ctx.nested_kvm).is_err() {
                    sys::close_fd(vcpu_fd);
                    kvm::request_shutdown();
                    return;
                }
            }
        } else {
            if kvm::setup_cpuid(ctx.kvm_fd, vcpu_fd, ctx.vcpu_id, ctx.num_vcpus, ctx.nested_kvm).is_err() {
                sys::close_fd(vcpu_fd);
                kvm::request_shutdown();
                return;
            }
            if ctx.sev_snp {
                if ctx.vcpu_id == 0 {
                    if let Some(ig) = &ctx.snp_igvm {
                        sev_snp::apply_vp_context(vcpu_fd, ig);
                    }
                }
                if let Some(rdy) = &ctx.snp_vcpus_ready {
                    rdy.fetch_add(1, Ordering::AcqRel);
                }
                if let Some(done) = &ctx.snp_launch_done {
                    while done.load(Ordering::Acquire) == 0 && kvm::G_SHUTDOWN.load(Ordering::Acquire) == 0 {
                        thread::sleep(Duration::from_micros(100));
                    }
                }
            } else if ctx.vcpu_id == 0 {
                if pvh::configure_pvh_bsp(vcpu_fd, ctx.boot_target).is_err() {
                    sys::close_fd(vcpu_fd);
                    kvm::request_shutdown();
                    return;
                }
            }
        }
    }

    let kvm_run = if !ctx.pre_kvm_run.is_null() {
        ctx.pre_kvm_run
    } else {
        match sys::mmap(std::ptr::null_mut(), ctx.mmap_size, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_SHARED, vcpu_fd, 0) {
            Ok(p) => p,
            Err(_) => {
                sys::close_fd(vcpu_fd);
                kvm::request_shutdown();
                return;
            }
        }
    };

    if !kvm::vcpu_wait_online(ctx.vcpu_id) {
        sys::munmap(kvm_run, ctx.mmap_size);
        sys::close_fd(vcpu_fd);
        return;
    }
    let _ = security::apply_seccomp_vcpu_thread();
    vcpu_run_loop(ctx.vm_fd, vcpu_fd, kvm_run, ctx.mmap_size, ctx.guest_mem, ctx.ser, ctx.fw_cfg, ctx.bus);
}

fn vcpu_run_loop(
    vm_fd: RawFd,
    vcpu_fd: RawFd,
    kvm_run: *mut u8,
    mmap_size: usize,
    guest_mem: GuestMem,
    ser: Arc<Mutex<Serial16550>>,
    fw_cfg: Arc<Mutex<FwCfg>>,
    bus: Arc<Mutex<MmioBus>>,
) {
    let run_slice = unsafe { std::slice::from_raw_parts_mut(kvm_run, mmap_size) };
    while kvm::G_SHUTDOWN.load(Ordering::Acquire) == 0 {
        if kvm::G_PAUSED.load(Ordering::Acquire) != 0 {
            kvm::vcpu_enter_pause_barrier();
            continue;
        }
        let r = sys::ioctl_raw(vcpu_fd, kvm::KVM_RUN, 0);
        if r < 0 {
            let err = -r;
            if err == 4 || err == 11 {
                continue;
            }
            kvm::request_shutdown();
            break;
        }
        let reason = u32::from_le_bytes(run_slice[8..12].try_into().unwrap());
        kvm::G_STAT_VM_EXITS.fetch_add(1, Ordering::Relaxed);

        match reason {
            kvm::KVM_EXIT_IO => {
                let dir = run_slice[32];
                let size = run_slice[33] as usize;
                let port = u16::from_le_bytes(run_slice[34..36].try_into().unwrap());
                let count = u32::from_le_bytes(run_slice[36..40].try_into().unwrap()) as usize;
                let doff = u64::from_le_bytes(run_slice[40..48].try_into().unwrap()) as usize;
                if port >= serial::COM1_BASE && port < serial::COM1_BASE + 8 {
                    let mut ser = ser.lock().unwrap();
                    for ci in 0..count {
                        let pos = doff + ci * size;
                        if dir == kvm::KVM_EXIT_IO_OUT {
                            ser.pio_out(vm_fd, port, run_slice[pos]);
                        } else {
                            run_slice[pos] = ser.pio_in(port);
                        }
                    }
                } else if port >= fw_cfg::FW_CFG_PORT_SEL && port <= fw_cfg::FW_CFG_PORT_DMA_LO + 3 {
                    let mut fc = fw_cfg.lock().unwrap();
                    if dir == kvm::KVM_EXIT_IO_OUT {
                        let mut v = 0u32;
                        for j in 0..size.min(4) {
                            v |= (run_slice[doff + j] as u32) << (j * 8);
                        }
                        fc.pio_out(guest_mem, port, size as u8, v);
                    } else {
                        let v = fc.pio_in(port, size as u8);
                        for j in 0..size.min(4) {
                            run_slice[doff + j] = (v >> (j * 8)) as u8;
                        }
                    }
                } else if (port == 0x64 && dir == kvm::KVM_EXIT_IO_OUT && run_slice[doff] == 0xfe)
                    || (port == 0x3c0 && dir == kvm::KVM_EXIT_IO_OUT && (run_slice[doff] & 0x20) != 0)
                    || (port == 0xcf9 && dir == kvm::KVM_EXIT_IO_OUT && (run_slice[doff] & 0x06) != 0)
                {
                    kvm::request_shutdown();
                    break;
                } else if (port == 0x3c0 || port == 0x3c1) && dir == kvm::KVM_EXIT_IO_IN {
                    run_slice[doff..doff + count * size].fill(0);
                } else if dir == kvm::KVM_EXIT_IO_IN {
                    run_slice[doff..doff + count * size].fill(0xff);
                }
            }
            kvm::KVM_EXIT_MMIO => {
                let phys_addr = u64::from_le_bytes(run_slice[32..40].try_into().unwrap());
                let mlen = u32::from_le_bytes(run_slice[48..52].try_into().unwrap()) as u64;
                let is_write = run_slice[52] != 0;
                let mut bus = bus.lock().unwrap();
                if is_write {
                    let val = u32::from_le_bytes(run_slice[40..44].try_into().unwrap());
                    bus.handle_write(vm_fd, guest_mem, phys_addr, val);
                } else {
                    let v = bus.handle_read(phys_addr, mlen).unwrap_or(u64::MAX);
                    for j in 0..mlen.min(8) as usize {
                        run_slice[40 + j] = (v >> (j * 8)) as u8;
                    }
                }
            }
            sev_snp::KVM_EXIT_MEMORY_FAULT => {
                let flags = u64::from_le_bytes(run_slice[32..40].try_into().unwrap());
                let gpa = u64::from_le_bytes(run_slice[40..48].try_into().unwrap());
                let fsize = u64::from_le_bytes(run_slice[48..56].try_into().unwrap());
                if sev_snp::set_memory_private(vm_fd, gpa, fsize, (flags & sev_snp::KVM_MEMORY_ATTRIBUTE_PRIVATE) != 0).is_err() {
                    kvm::request_shutdown();
                    break;
                }
            }
            kvm::KVM_EXIT_HLT | kvm::KVM_EXIT_SHUTDOWN | _ => {
                kvm::request_shutdown();
                break;
            }
        }
    }

    sys::munmap(kvm_run, mmap_size);
    sys::close_fd(vcpu_fd);
}

fn vsock_poller_loop(vm_fd: RawFd, guest_mem: GuestMem, bus: Arc<Mutex<MmioBus>>) {
    let _ = security::apply_seccomp_poller_thread();
    let mut pfds = Vec::with_capacity(64);
    while kvm::G_SHUTDOWN.load(Ordering::Acquire) == 0 {
        if kvm::G_PAUSED.load(Ordering::Acquire) != 0 {
            thread::sleep(Duration::from_millis(5));
            continue;
        }
        pfds.clear();
        {
            let b = bus.lock().unwrap();
            if let Some(vs) = &b.vsock {
                if vs.listen_fd >= 0 {
                    pfds.push(sys::PollFd { fd: vs.listen_fd, events: sys::POLLIN, revents: 0 });
                }
                if vs.rx_kick_fd >= 0 {
                    pfds.push(sys::PollFd { fd: vs.rx_kick_fd, events: sys::POLLIN, revents: 0 });
                }
                if vs.tx_kick_fd >= 0 {
                    pfds.push(sys::PollFd { fd: vs.tx_kick_fd, events: sys::POLLIN, revents: 0 });
                }
                let rx_ready = vs.queues[0].peek_avail(guest_mem).is_some();
                for c in &vs.conns {
                    if c.fd >= 0 && pfds.len() < 256 {
                        let mut ev = 0i16;
                        if !c.pending_host_ok && rx_ready && c.peer_credit() > 0 {
                            ev |= sys::POLLIN;
                        }
                        if !c.host_write_q.is_empty() {
                            ev |= sys::POLLOUT;
                        }
                        if ev != 0 {
                            pfds.push(sys::PollFd { fd: c.fd, events: ev, revents: 0 });
                        }
                    }
                }
            }
        }
        if !pfds.is_empty() {
            let _ = sys::poll_fds(&mut pfds, 5);
        } else {
            thread::sleep(Duration::from_millis(5));
        }
        if kvm::G_SHUTDOWN.load(Ordering::Acquire) != 0 {
            break;
        }
        if kvm::G_PAUSED.load(Ordering::Acquire) == 0 {
            let mut b = bus.lock().unwrap();
            if let Some(vs) = &mut b.vsock {
                vs.poll_host(vm_fd, guest_mem);
            }
        }
    }
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut cfg = CliConfig::default();

    let mut i = 1usize;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--version" | "-V" => {
                println!("wirevm-rs 0.4.0");
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "wirevm-rs 0.4.0 - Zero-dependency pure-Rust KVM microVM VMM\n\
                     Options: --kernel --initramfs --cmdline --cpus boot=B,max=M[,nested=on] \
                     --memory size=NM[,shared=on|off,hotplug_method=virtio-mem,hotplug_size=NM] \
                     --disk --fs --rate-limit-group --balloon --vsock --rng --serial --console --api-socket \
                     --restore source_url=file://DIR,prefault=on|off,memory_restore_mode=copyonwrite|ExternalUffd,uffd_socket=PATH,resume=true|false,ready_fd=FD \
                     --platform sev_snp=on --igvm --host-data --fw-cfg-config --seccomp true --landlock --landlock-rules"
                );
                return Ok(());
            }
            "--event-monitor" if i + 1 < args.len() => i += 2,
            "--kernel" if i + 1 < args.len() => {
                cfg.kernel = Some(args[i + 1].clone());
                i += 2;
            }
            "--initramfs" if i + 1 < args.len() => {
                cfg.initramfs = Some(args[i + 1].clone());
                i += 2;
            }
            "--cmdline" if i + 1 < args.len() => {
                cfg.cmdline = args[i + 1].clone();
                i += 2;
            }
            "--cpus" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                let b = parse_kv_size_mib(spec, "boot").or_else(|| spec.parse().ok()).unwrap_or(1) as u32;
                cfg.vcpus = b.clamp(1, kvm::MAX_VCPUS as u32);
                let m = parse_kv_size_mib(spec, "max").map_or(cfg.vcpus, |n| n as u32);
                cfg.max_vcpus = m.max(cfg.vcpus).clamp(1, kvm::MAX_VCPUS as u32);
                cfg.nested_kvm = parse_kv_bool(spec, "nested", false);
                i += 2;
            }
            "--memory" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                cfg.memory_mib = parse_kv_size_mib(spec, "size").or_else(|| spec.parse().ok()).unwrap_or(256);
                cfg.prewarm_mem_mib = cfg.memory_mib;
                cfg.shared_memory = parse_kv_bool(spec, "shared", false);
                if parse_kv_str(spec, "hotplug_method") == Some("virtio-mem") {
                    cfg.hotplug_mem_mib = parse_kv_size_mib(spec, "hotplug_size").unwrap_or(0);
                }
                i += 2;
            }
            "--prewarm-memory" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                cfg.prewarm_mem_mib = parse_kv_size_mib(spec, "size").or_else(|| parse_size_mib_val(spec)).unwrap_or(256);
                i += 2;
            }
            "--disk" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                if let Some(p) = parse_kv_str(spec, "path") {
                    let id = parse_kv_str(spec, "id").unwrap_or("disk0").to_string();
                    let serial = parse_kv_str(spec, "serial").unwrap_or(&id).to_string();
                    let ro = parse_kv_bool(spec, "readonly", false);
                    cfg.disks.push(DiskSpec {
                        path: p.to_string(),
                        id,
                        serial,
                        readonly: ro,
                        direct: parse_kv_bool(spec, "direct", false),
                        sparse: parse_kv_bool(spec, "sparse", !ro),
                        rate_limit_group: parse_kv_str(spec, "rate_limit_group").map(|s| s.to_string()),
                        rate_limit: DiskRateLimit {
                            bw_size: parse_kv_size_mib(spec, "bw_size").unwrap_or(0),
                            bw_burst: parse_kv_size_mib(spec, "bw_one_time_burst").unwrap_or(0),
                            bw_refill_ms: parse_kv_size_mib(spec, "bw_refill_time").unwrap_or(1000),
                            ops_size: parse_kv_size_mib(spec, "ops_size").unwrap_or(0),
                            ops_burst: parse_kv_size_mib(spec, "ops_one_time_burst").unwrap_or(0),
                            ops_refill_ms: parse_kv_size_mib(spec, "ops_refill_time").unwrap_or(1000),
                        },
                        shared_bw: None,
                        shared_ops: None,
                    });
                }
                i += 2;
            }
            "--fs" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                if let (Some(tag), Some(sp)) = (parse_kv_str(spec, "tag"), parse_kv_str(spec, "socket")) {
                    cfg.fs_devs.push(FsSpec {
                        tag: tag.to_string(),
                        socket_path: sp.to_string(),
                    });
                    cfg.shared_memory = true;
                }
                i += 2;
            }
            "--rate-limit-group" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                let id = parse_kv_str(spec, "id").unwrap_or("disk0").to_string();
                let bw = Arc::new(Mutex::new(TokenBucket::new(
                    parse_kv_size_mib(spec, "bw_size").unwrap_or(0),
                    parse_kv_size_mib(spec, "bw_one_time_burst").unwrap_or(0),
                    parse_kv_size_mib(spec, "bw_refill_time").unwrap_or(1000),
                )));
                let ops = Arc::new(Mutex::new(TokenBucket::new(
                    parse_kv_size_mib(spec, "ops_size").unwrap_or(0),
                    parse_kv_size_mib(spec, "ops_one_time_burst").unwrap_or(0),
                    parse_kv_size_mib(spec, "ops_refill_time").unwrap_or(1000),
                )));
                cfg.rate_limit_groups.insert(id, (bw, ops));
                i += 2;
            }
            "--rng" if i + 1 < args.len() => {
                cfg.rng_src = Some(parse_kv_str(&args[i + 1], "src").unwrap_or("/dev/urandom").to_string());
                i += 2;
            }
            "--vsock" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                if let Some(sp) = parse_kv_str(spec, "socket") {
                    cfg.vsock = Some(VsockSpec {
                        cid: parse_kv_size_mib(spec, "cid").unwrap_or(3),
                        socket_path: sp.to_string(),
                        id: parse_kv_str(spec, "id").unwrap_or("cw-vsock").to_string(),
                    });
                }
                i += 2;
            }
            "--api-socket" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                cfg.api_socket = Some(parse_kv_str(spec, "path").unwrap_or(spec).to_string());
                i += 2;
            }
            "--restore" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                let url = parse_kv_str(spec, "source_url").unwrap_or(spec);
                cfg.restore_dir = Some(url.strip_prefix("file://").unwrap_or(url).to_string());
                cfg.restore_resume = parse_kv_bool(spec, "resume", true);
                cfg.restore_prefault = parse_kv_bool(spec, "prefault", false);
                if let Some(rfd) = parse_kv_str(spec, "ready_fd") {
                    cfg.ready_fd = rfd.parse().unwrap_or(-1);
                }
                if let Some(mrm) = parse_kv_str(spec, "memory_restore_mode") {
                    if mrm == "ExternalUffd" || mrm == "external_uffd" {
                        cfg.external_uffd_socket = parse_kv_str(spec, "uffd_socket").map(|s| s.to_string());
                    }
                }
                i += 2;
            }
            "--serial" if i + 1 < args.len() => {
                let sv = &args[i + 1];
                if sv == "null" || sv == "off" {
                    cfg.serial_enabled = false;
                } else if let Some(p) = sv.strip_prefix("file=") {
                    cfg.serial_enabled = true;
                    cfg.serial_file = Some(p.to_string());
                } else {
                    cfg.serial_enabled = true;
                }
                i += 2;
            }
            "--console" if i + 1 < args.len() => i += 2,
            "--balloon" => {
                cfg.balloon_enable = true;
                if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    let bspec = &args[i + 1];
                    cfg.balloon_deflate_on_oom = parse_kv_bool(bspec, "deflate_on_oom", true);
                    cfg.balloon_free_page_reporting = parse_kv_bool(bspec, "free_page_reporting", true);
                    i += 2;
                } else {
                    i += 1;
                }
            }
            "--platform" if i + 1 < args.len() => {
                let p = &args[i + 1];
                cfg.sev_snp = parse_kv_bool(p, "sev_snp", false) || parse_kv_str(p, "vm_type") == Some("sev_snp");
                i += 2;
            }
            "--igvm" if i + 1 < args.len() => {
                cfg.igvm_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--host-data" if i + 1 < args.len() => {
                cfg.host_data_hex = Some(args[i + 1].clone());
                i += 2;
            }
            "--fw-cfg-config" if i + 1 < args.len() => {
                cfg.fw_cfg_enable = true;
                i += 2;
            }
            "--seccomp" if i + 1 < args.len() => {
                cfg.seccomp_enable = args[i + 1] == "true";
                i += 2;
            }
            "--landlock" => {
                cfg.landlock_enable = true;
                i += 1;
            }
            "--landlock-rules" if i + 1 < args.len() => {
                let spec = &args[i + 1];
                if let Some(p) = parse_kv_str(spec, "path") {
                    let acc = parse_kv_str(spec, "access").unwrap_or("ro");
                    cfg.landlock_rules.push(LandlockRule {
                        path: p.to_string(),
                        allow_write: acc == "rw",
                    });
                }
                i += 2;
            }
            _ => i += 1,
        }
    }

    for d in &mut cfg.disks {
        if let Some(gid) = &d.rate_limit_group {
            if let Some((bw, ops)) = cfg.rate_limit_groups.get(gid) {
                d.shared_bw = Some(bw.clone());
                d.shared_ops = Some(ops.clone());
            }
        }
    }

    if cfg.sev_snp {
        if cfg.balloon_enable || cfg.hotplug_mem_mib > 0 || cfg.shared_memory || cfg.restore_dir.is_some() {
            eprintln!("wirevm-rs: sev_snp requires 1.0x private memory");
            std::process::exit(2);
        }
        cfg.hotplug_slots = 0;
    }

    if cfg.kernel.is_none() && cfg.restore_dir.is_none() {
        if let Some(ap) = cfg.api_socket.clone() {
            return run_bare_vmm_mode(&ap, cfg);
        }
        eprintln!("wirevm-rs: specify --kernel, --restore, or --api-socket (use --help for usage)");
        std::process::exit(2);
    }

    if let Some(rdir) = cfg.restore_dir.clone() {
        if let Ok(raw) = std::fs::read_to_string(format!("{}/config.json", rdir)) {
            apply_config_json(&raw, &mut cfg);
        }
    }

    let kvm_fd = sys::open_path("/dev/kvm", sys::O_RDWR | sys::O_CLOEXEC, 0)?;
    let vm_type = if cfg.sev_snp { sev_snp::KVM_X86_SNP_VM } else { 0 };
    let vm_fd = sys::ioctl(kvm_fd, kvm::KVM_CREATE_VM, vm_type)? as RawFd;
    let mem_size = cfg.memory_mib * 1024 * 1024;
    let mut memfd: RawFd = -1;

    let ram_ptr = if cfg.external_uffd_socket.is_some() {
        sys::mmap(std::ptr::null_mut(), mem_size as usize, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_PRIVATE | sys::MAP_ANONYMOUS, -1, 0)?
    } else if let Some(rdir) = &cfg.restore_dir {
        let mp = format!("{}/memory-ranges", rdir);
        if !cfg.shared_memory || cfg.fs_devs.is_empty() {
            snapshot::mmap_memory_cow(&mp, mem_size, cfg.restore_prefault)?
        } else {
            memfd = sys::memfd_create("wirevm-guest-ram")?;
            sys::ftruncate_fd(memfd, mem_size)?;
            let p = sys::mmap(std::ptr::null_mut(), mem_size as usize, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_SHARED, memfd, 0)?;
            let sfd = sys::open_path(&mp, sys::O_RDONLY | sys::O_CLOEXEC, 0)?;
            let dst = unsafe { std::slice::from_raw_parts_mut(p, mem_size as usize) };
            let mut off = 0usize;
            while off < dst.len() {
                let n = sys::pread_fd(sfd, &mut dst[off..], off as u64)?;
                if n == 0 {
                    break;
                }
                off += n;
            }
            sys::close_fd(sfd);
            p
        }
    } else if cfg.shared_memory {
        memfd = sys::memfd_create("wirevm-guest-ram")?;
        sys::ftruncate_fd(memfd, mem_size)?;
        sys::mmap(std::ptr::null_mut(), mem_size as usize, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_SHARED, memfd, 0)?
    } else {
        let p = sys::mmap(std::ptr::null_mut(), mem_size as usize, sys::PROT_READ | sys::PROT_WRITE, sys::MAP_PRIVATE | sys::MAP_ANONYMOUS, -1, 0)?;
        sys::madvise(p, mem_size as usize, sys::MADV_HUGEPAGE);
        sys::madvise(p, mem_size as usize, sys::MADV_DONTDUMP);
        p
    };

    if cfg.sev_snp {
        let _ = sev_snp::register_snp_guest_memory(vm_fd, ram_ptr, mem_size)?;
    } else {
        kvm::register_guest_memory(vm_fd, ram_ptr, mem_size, cfg.restore_dir.is_none())?;
    }
    kvm::init_vm_x86(vm_fd)?;

    let guest_mem = GuestMem { base: ram_ptr, size: mem_size };
    let ser_fd = if let Some(sf) = &cfg.serial_file {
        sys::open_path(sf, sys::O_WRONLY | sys::O_CREAT | sys::O_TRUNC | sys::O_CLOEXEC, 0o600)?
    } else {
        1
    };
    let ser = Arc::new(Mutex::new(Serial16550::new(cfg.serial_enabled, ser_fd)));
    let fw_cfg_dev = Arc::new(Mutex::new(FwCfg::default()));

    let mut bus = MmioBus::new(cfg.hotplug_slots);
    bus.populate_from_cfg(&cfg, vm_fd, memfd, guest_mem)?;

    let api_listen_fd = if let Some(ap) = &cfg.api_socket {
        sys::unix_listen(ap, true)?
    } else {
        -1
    };

    let mut boot_target = pvh::BootTarget::default();
    let mut is_restore = false;
    let mut num_vcpus = cfg.vcpus;
    let mut max_vcpus = cfg.max_vcpus.max(num_vcpus);
    let mut snp_sev_fd: RawFd = -1;
    let mut snp_host_data = [0u8; 32];
    let mut snp_igvm: Option<Arc<sev_snp::IgvmParsed>> = None;

    if let Some(rdir) = &cfg.restore_dir {
        is_restore = true;
        if let Some(usock) = &cfg.external_uffd_socket {
            uffd::perform_external_handover(usock, ram_ptr as u64, mem_size)?;
        }
        let sp_json = format!("{}/state.json", rdir);
        let sp_bin = format!("{}/state.bin", rdir);
        num_vcpus = snapshot::load_state_file(&sp_json).or_else(|_| snapshot::load_state_file(&sp_bin))?;
        max_vcpus = max_vcpus.max(num_vcpus);
        snapshot::apply_vm_state(vm_fd);
        bus.restore_from_snapshot(vm_fd, guest_mem);
    } else if cfg.sev_snp {
        acpi::write_acpi_tables(guest_mem, num_vcpus, max_vcpus, bus.total_slots())?;
        if cfg.fw_cfg_enable {
            let mut fc = fw_cfg_dev.lock().unwrap();
            fc.populate_e820(mem_size);
            fc.populate_acpi_from_guest(guest_mem, acpi::ACPI_RSDP_GPA, acpi::ACPI_RSDP_GPA + 0x40, 0x2000);
            if let Some(kp) = &cfg.kernel {
                let kbytes = std::fs::read(kp)?;
                let ibytes = match &cfg.initramfs {
                    Some(ip) => std::fs::read(ip)?,
                    None => Vec::new(),
                };
                fc.load_kernel_artifacts(&kbytes, &ibytes, &cfg.cmdline);
            }
        }
        let igvm_p = cfg.igvm_path.as_deref().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing --igvm"))?;
        let parsed = Arc::new(sev_snp::parse_igvm_bytes(std::fs::read(igvm_p)?)?);
        if let Some(hx) = &cfg.host_data_hex {
            snp_host_data = sev_snp::parse_host_data_hex(hx)?;
        }
        snp_sev_fd = sev_snp::begin_sev_snp_launch(vm_fd, guest_mem, &parsed, num_vcpus)?;
        snp_igvm = Some(parsed);
    } else {
        acpi::write_acpi_tables(guest_mem, num_vcpus, max_vcpus, bus.total_slots())?;
        boot_target = pvh::load_pvh_kernel(guest_mem, cfg.kernel.as_deref().unwrap(), cfg.initramfs.as_deref(), &cfg.cmdline)?;
    }

    security::apply_process_hardening();
    if cfg.landlock_enable {
        let mut ll_rules = cfg.landlock_rules.clone();
        if let Some(vs) = &cfg.vsock {
            ll_rules.push(LandlockRule {
                path: parent_dir_of(&vs.socket_path),
                allow_write: true,
            });
        }
        if !security::apply_landlock(&ll_rules) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "landlock_restrict_self failed"));
        }
    }
    if cfg.seccomp_enable && !security::apply_seccomp_main() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "seccomp filter failed"));
    }

    let mmap_size = sys::ioctl(kvm_fd, kvm::KVM_GET_VCPU_MMAP_SIZE, 0)?;
    kvm::vcpu_signals_init(num_vcpus, max_vcpus);
    if cfg.restore_dir.is_some() && !cfg.restore_resume {
        kvm::set_paused(true);
    }

    let nested_kvm = cfg.nested_kvm;
    let sev_snp_on = cfg.sev_snp;
    let ready_fd = cfg.ready_fd;
    let has_vsock = bus.vsock.is_some();
    let blk_workers: Vec<_> = bus.disks.iter().flat_map(|d| [d.workers[0].clone(), d.workers[1].clone()]).collect();
    let bus_arc = Arc::new(Mutex::new(bus));
    let cfg_arc = Arc::new(Mutex::new(cfg));

    let mut threads = Vec::new();

    if api_listen_fd >= 0 {
        let handler = Arc::new(LiveHandler {
            vm_fd,
            guest_mem,
            num_vcpus,
            max_vcpus,
            bus: bus_arc.clone(),
            cfg: cfg_arc.clone(),
        });
        threads.push(
            thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || {
                    let ctx = ApiCtx {
                        listen_fd: api_listen_fd,
                        vm_fd,
                        handler: handler.as_ref(),
                    };
                    api::api_server_loop(&ctx);
                })?,
        );
    }

    if has_vsock {
        let b = bus_arc.clone();
        threads.push(
            thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || vsock_poller_loop(vm_fd, guest_mem, b))?,
        );
    }

    for w in blk_workers {
        threads.push(
            thread::Builder::new()
                .stack_size(512 * 1024)
                .spawn(move || virtio_blk::blk_worker_loop(w))?,
        );
    }

    let snp_vcpus_ready = Arc::new(AtomicU32::new(0));
    let snp_launch_done = Arc::new(AtomicU32::new(0));

    for id in 1..max_vcpus {
        let vctx = VcpuCtx {
            kvm_fd,
            vm_fd,
            vcpu_id: id,
            num_vcpus: max_vcpus,
            nested_kvm,
            boot_target,
            is_restore,
            pre_vcpu_fd: -1,
            pre_kvm_run: std::ptr::null_mut(),
            pre_prepared: false,
            mmap_size,
            guest_mem,
            ser: ser.clone(),
            fw_cfg: fw_cfg_dev.clone(),
            bus: bus_arc.clone(),
            sev_snp: sev_snp_on,
            snp_igvm: snp_igvm.clone(),
            snp_vcpus_ready: if sev_snp_on { Some(snp_vcpus_ready.clone()) } else { None },
            snp_launch_done: if sev_snp_on { Some(snp_launch_done.clone()) } else { None },
        };
        threads.push(
            thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || vcpu_loop(vctx))?,
        );
    }

    if sev_snp_on && snp_sev_fd >= 0 {
        let vctx0 = VcpuCtx {
            kvm_fd,
            vm_fd,
            vcpu_id: 0,
            num_vcpus: max_vcpus,
            nested_kvm,
            boot_target,
            is_restore,
            pre_vcpu_fd: -1,
            pre_kvm_run: std::ptr::null_mut(),
            pre_prepared: false,
            mmap_size,
            guest_mem,
            ser: ser.clone(),
            fw_cfg: fw_cfg_dev.clone(),
            bus: bus_arc.clone(),
            sev_snp: true,
            snp_igvm,
            snp_vcpus_ready: Some(snp_vcpus_ready.clone()),
            snp_launch_done: Some(snp_launch_done.clone()),
        };
        threads.push(
            thread::Builder::new()
                .stack_size(256 * 1024)
                .spawn(move || vcpu_loop(vctx0))?,
        );
        while snp_vcpus_ready.load(Ordering::Acquire) < max_vcpus && kvm::G_SHUTDOWN.load(Ordering::Acquire) == 0 {
            thread::sleep(Duration::from_micros(100));
        }
        sev_snp::finish_sev_snp_launch(vm_fd, snp_sev_fd, snp_host_data)?;
        snp_launch_done.store(1, Ordering::Release);
        if ready_fd >= 0 {
            let _ = sys::write_fd(ready_fd, &1u64.to_ne_bytes());
            sys::close_fd(ready_fd);
        }
    } else {
        if ready_fd >= 0 {
            let _ = sys::write_fd(ready_fd, &1u64.to_ne_bytes());
            sys::close_fd(ready_fd);
        }
        vcpu_loop(VcpuCtx {
            kvm_fd,
            vm_fd,
            vcpu_id: 0,
            num_vcpus: max_vcpus,
            nested_kvm,
            boot_target,
            is_restore,
            pre_vcpu_fd: -1,
            pre_kvm_run: std::ptr::null_mut(),
            pre_prepared: false,
            mmap_size,
            guest_mem,
            ser: ser.clone(),
            fw_cfg: fw_cfg_dev.clone(),
            bus: bus_arc.clone(),
            sev_snp: false,
            snp_igvm: None,
            snp_vcpus_ready: None,
            snp_launch_done: None,
        });
    }

    for th in threads {
        let _ = th.join();
    }
    for d in &bus_arc.lock().unwrap().disks {
        if !d.readonly {
            let _ = sys::fdatasync_fd(d.fd);
        }
    }
    ser.lock().unwrap().flush();
    sys::munmap(ram_ptr, mem_size as usize);
    if memfd >= 0 {
        sys::close_fd(memfd);
    }
    sys::close_fd(vm_fd);
    sys::close_fd(kvm_fd);
    Ok(())
}
