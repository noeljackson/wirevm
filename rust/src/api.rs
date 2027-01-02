//! Non-blocking multiplexed keep-alive Unix HTTP/1.1 control API matching Cloud Hypervisor / Codewire ch_api.rs.
#![allow(dead_code)]

use crate::json;
use crate::kvm::{self, GuestMem};
use crate::migration;
use crate::snapshot;
use crate::sys::{self, PollFd};
use crate::virtio_blk::DiskRateLimit;
use std::os::fd::RawFd;
use std::sync::atomic::Ordering;

pub struct AddDiskOpts {
    pub path: String,
    pub id: String,
    pub serial: String,
    pub readonly: bool,
    pub direct: bool,
    pub sparse: bool,
    pub rate_limit: DiskRateLimit,
}

pub trait ApiHandler: Send + Sync {
    fn save_mmio(&self);
    fn restore_mmio(&self);
    fn add_disk(&self, opts: AddDiskOpts) -> bool;
    fn resize_disk(&self, id: &str, new_size: u64) -> bool;
    fn remove_device(&self, id: &str) -> bool;
    fn resize_balloon_bytes(&self, bytes: u64) -> bool;
    fn resize_mem(&self, desired_ram: u64) -> bool;
    fn get_memory_actual_size(&self) -> u64;
    fn get_counters_json(&self) -> String;
    fn get_config_json(&self) -> String;
    fn vm_create(&self, _body: &str) -> bool {
        false
    }
    fn vm_boot(&self) -> bool {
        false
    }
    fn vm_restore(&self, _dir: &str, _mem_mode: Option<&str>, _uffd_sock: Option<&str>, _do_resume: bool, _do_prefault: bool) -> bool {
        false
    }
    fn vm_restore_fast(&self, dir: &str, do_resume: bool, do_prefault: bool, _skip_config: bool) -> bool {
        self.vm_restore(dir, None, None, do_resume, do_prefault)
    }
    fn vm_receive_migration(&self, _rurl: &str) -> bool {
        false
    }
    fn guest_mem(&self) -> GuestMem;
    fn num_vcpus(&self) -> u32;
    fn max_vcpus(&self) -> u32;
}

pub struct ApiCtx<'a> {
    pub listen_fd: RawFd,
    pub vm_fd: RawFd,
    pub handler: &'a dyn ApiHandler,
}

fn write_all(fd: RawFd, mut data: &[u8]) {
    while !data.is_empty() {
        match sys::write_fd(fd, data) {
            Ok(0) => return,
            Ok(n) => data = &data[n..],
            Err(e) if e.raw_os_error() == Some(11 /* EAGAIN */) => {
                let mut p = [PollFd { fd, events: sys::POLLOUT, revents: 0 }];
                if sys::poll_fds(&mut p, 50).unwrap_or(0) == 0 {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

fn send_http(cfd: RawFd, status: &str, body: &str, keep_alive: bool) {
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let hdr = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
        status,
        body.len(),
        conn
    );
    write_all(cfd, hdr.as_bytes());
    if !body.is_empty() {
        write_all(cfd, body.as_bytes());
    }
}

fn dispatch_request(cfd: RawFd, req: &[u8], ctx: &ApiCtx) -> bool {
    let req_str = std::str::from_utf8(req).unwrap_or("");
    let keep_alive = !req_str.contains("Connection: close") && !req_str.contains("connection: close");
    let body = req_str.split_once("\r\n\r\n").map_or("", |(_, b)| b);

    if req_str.starts_with("GET /api/v1/vmm.ping ") {
        let out = format!("{{\"version\":\"wirevm-rs 0.4.0\",\"pid\":{}}}", sys::getpid());
        send_http(cfd, "200 OK", &out, keep_alive);
    } else if req_str.starts_with("GET /api/v1/vm.info ") {
        let st = if kvm::G_PAUSED.load(Ordering::Acquire) != 0 { "Paused" } else { "Running" };
        let cfg = ctx.handler.get_config_json();
        let mem_actual = ctx.handler.get_memory_actual_size();
        let out = format!(
            "{{\"state\":\"{}\",\"vcpus\":{},\"max_vcpus\":{},\"memory_actual_size\":{},\"device_tree\":{{}},\"config\":{}}}",
            st,
            kvm::G_DESIRED_VCPUS.load(Ordering::Acquire),
            ctx.handler.max_vcpus(),
            mem_actual,
            if cfg.is_empty() { "{}" } else { &cfg }
        );
        send_http(cfd, "200 OK", &out, keep_alive);
    } else if req_str.starts_with("PUT /api/v1/vm.create ") {
        if ctx.handler.vm_create(body) {
            send_http(cfd, "204 No Content", "", keep_alive);
        } else {
            send_http(cfd, "500 Internal Server Error", "[\"vm.create failed\"]", keep_alive);
        }
    } else if req_str.starts_with("PUT /api/v1/vm.boot ") {
        if ctx.handler.vm_boot() {
            send_http(cfd, "204 No Content", "", keep_alive);
        } else {
            send_http(cfd, "500 Internal Server Error", "[\"vm.boot failed\"]", keep_alive);
        }
    } else if req_str.starts_with("GET /api/v1/vm.counters ") {
        let out = ctx.handler.get_counters_json();
        send_http(cfd, "200 OK", &out, keep_alive);
    } else if req_str.starts_with("PUT /api/v1/vm.pause ") {
        kvm::set_paused(true);
        if kvm::wait_all_vcpus_paused(5000) {
            send_http(cfd, "204 No Content", "", keep_alive);
        } else {
            send_http(cfd, "500 Internal Server Error", "[\"Timed out pausing vCPUs\"]", keep_alive);
        }
    } else if req_str.starts_with("PUT /api/v1/vm.resume ") {
        kvm::set_paused(false);
        send_http(cfd, "204 No Content", "", keep_alive);
    } else if req_str.starts_with("PUT /api/v1/vm.snapshot ") {
        if kvm::G_PAUSED.load(Ordering::Acquire) == 0 {
            send_http(cfd, "500 Internal Server Error", "[\"VM must be paused before snapshot\"]", keep_alive);
            return keep_alive;
        }
        let Some(j) = json::parse(body) else {
            send_http(cfd, "400 Bad Request", "[\"Invalid JSON\"]", keep_alive);
            return keep_alive;
        };
        let Some(dest_url) = j.get_str("destination_url") else {
            send_http(cfd, "400 Bad Request", "[\"Missing destination_url\"]", keep_alive);
            return keep_alive;
        };
        let dir = dest_url.strip_prefix("file://").unwrap_or(dest_url);
        let cfg_p = format!("{}/config.json", dir);
        let st_p = format!("{}/state.json", dir);
        let mem_p = format!("{}/memory-ranges", dir);

        if std::fs::write(&cfg_p, ctx.handler.get_config_json()).is_err() {
            send_http(cfd, "500 Internal Server Error", "[\"Failed to write config.json: Permission denied\"]", keep_alive);
            return keep_alive;
        }
        ctx.handler.save_mmio();
        if snapshot::save_state_file(ctx.vm_fd, ctx.handler.num_vcpus(), &st_p).is_err() {
            send_http(cfd, "500 Internal Server Error", "[\"Failed to save KVM state\"]", keep_alive);
            return keep_alive;
        }
        let gm = ctx.handler.guest_mem();
        if snapshot::write_memory_sparse(ctx.vm_fd, gm.base, gm.size, &mem_p).is_err() {
            send_http(cfd, "500 Internal Server Error", "[\"Failed to write memory-ranges\"]", keep_alive);
            return keep_alive;
        }
        send_http(cfd, "204 No Content", "", keep_alive);
    } else if req_str.starts_with("PUT /api/v1/vm.restore ") {
        let Some(j) = json::parse(body) else {
            send_http(cfd, "400 Bad Request", "[\"Invalid JSON\"]", keep_alive);
            return keep_alive;
        };
        let Some(src_url) = j.get_str("source_url") else {
            send_http(cfd, "400 Bad Request", "[\"Missing source_url\"]", keep_alive);
            return keep_alive;
        };
        let dir = src_url.strip_prefix("file://").unwrap_or(src_url);
        let mem_mode = j.get_str("memory_restore_mode");
        let uffd_sock = j.get_str("uffd_socket");
        let do_resume = j.get_bool("resume").unwrap_or(false);
        let do_prefault = j.get_bool("prefault").unwrap_or(false);
        if ctx.handler.vm_restore(dir, mem_mode, uffd_sock, do_resume, do_prefault) {
            send_http(cfd, "204 No Content", "", keep_alive);
        } else {
            send_http(cfd, "500 Internal Server Error", "[\"vm.restore failed\"]", keep_alive);
        }
    } else if req_str.starts_with("PUT /api/v1/vm.add-disk ") {
        let Some(j) = json::parse(body) else {
            send_http(cfd, "400 Bad Request", "[\"Invalid JSON\"]", keep_alive);
            return keep_alive;
        };
        let Some(dpath) = j.get_str("path") else {
            send_http(cfd, "400 Bad Request", "[\"Missing disk path\"]", keep_alive);
            return keep_alive;
        };
        match sys::open_path(dpath, sys::O_RDONLY | sys::O_CLOEXEC, 0) {
            Ok(fd) => {
                sys::close_fd(fd);
                let did = j.get_str("id").unwrap_or("hotplug-disk").to_string();
                let dser = j.get_str("serial").unwrap_or(&did).to_string();
                let mut rl = DiskRateLimit::default();
                if let Some(rlc) = j.get("rate_limiter_config") {
                    if let Some(bw) = rlc.get("bandwidth") {
                        rl.bw_size = bw.get_u64("size").unwrap_or(0);
                        rl.bw_burst = bw.get_u64("one_time_burst").unwrap_or(0);
                        rl.bw_refill_ms = bw.get_u64("refill_time").unwrap_or(1000);
                    }
                    if let Some(ops) = rlc.get("ops") {
                        rl.ops_size = ops.get_u64("size").unwrap_or(0);
                        rl.ops_burst = ops.get_u64("one_time_burst").unwrap_or(0);
                        rl.ops_refill_ms = ops.get_u64("refill_time").unwrap_or(1000);
                    }
                }
                let opts = AddDiskOpts {
                    path: dpath.to_string(),
                    id: did.clone(),
                    serial: dser,
                    readonly: j.get_bool("readonly").unwrap_or(false),
                    direct: j.get_bool("direct").unwrap_or(false),
                    sparse: j.get_bool("sparse").unwrap_or(true),
                    rate_limit: rl,
                };
                if ctx.handler.add_disk(opts) {
                    let out = format!("{{\"id\":\"{}\"}}", did);
                    send_http(cfd, "200 OK", &out, keep_alive);
                } else {
                    send_http(cfd, "500 Internal Server Error", "[\"No spare hotplug disk slot available\"]", keep_alive);
                }
            }
            Err(e) if e.raw_os_error() == Some(13) => {
                send_http(cfd, "500 Internal Server Error", "[\"Error adding disk: Permission denied (os error 13)\"]", keep_alive);
            }
            Err(_) => {
                send_http(cfd, "500 Internal Server Error", "[\"Error adding disk: open failed\"]", keep_alive);
            }
        }
    } else if req_str.starts_with("PUT /api/v1/vm.resize-disk ") {
        let Some(j) = json::parse(body) else {
            send_http(cfd, "400 Bad Request", "[\"Invalid JSON\"]", keep_alive);
            return keep_alive;
        };
        let (Some(did), Some(dsz)) = (j.get_str("id"), j.get_u64("desired_size")) else {
            send_http(cfd, "400 Bad Request", "[\"Missing id or desired_size\"]", keep_alive);
            return keep_alive;
        };
        if ctx.handler.resize_disk(did, dsz) {
            send_http(cfd, "204 No Content", "", keep_alive);
        } else {
            send_http(cfd, "500 Internal Server Error", "[\"vm.resize-disk failed\"]", keep_alive);
        }
    } else if req_str.starts_with("PUT /api/v1/vm.remove-device ") {
        let Some(j) = json::parse(body) else {
            send_http(cfd, "400 Bad Request", "[\"Invalid JSON\"]", keep_alive);
            return keep_alive;
        };
        let Some(did) = j.get_str("id") else {
            send_http(cfd, "400 Bad Request", "[\"Missing id\"]", keep_alive);
            return keep_alive;
        };
        if ctx.handler.remove_device(did) {
            send_http(cfd, "204 No Content", "", keep_alive);
        } else {
            send_http(cfd, "500 Internal Server Error", "[\"vm.remove-device failed\"]", keep_alive);
        }
    } else if req_str.starts_with("PUT /api/v1/vm.resize ") {
        let Some(j) = json::parse(body) else {
            send_http(cfd, "400 Bad Request", "[\"Invalid JSON\"]", keep_alive);
            return keep_alive;
        };
        let mut handled = false;
        if let Some(dv) = j.get_u64("desired_vcpus") {
            if dv < 1 || dv > ctx.handler.max_vcpus() as u64 {
                send_http(cfd, "400 Bad Request", "[\"desired_vcpus out of range\"]", keep_alive);
                return keep_alive;
            }
            kvm::vcpu_set_desired(dv as u32);
            handled = true;
        }
        if let Some(dram) = j.get_u64("desired_ram") {
            if !ctx.handler.resize_mem(dram) {
                send_http(cfd, "400 Bad Request", "[\"desired_ram out of range\"]", keep_alive);
                return keep_alive;
            }
            handled = true;
        }
        if let Some(dbytes) = j.get_u64("desired_balloon") {
            if !ctx.handler.resize_balloon_bytes(dbytes) {
                send_http(cfd, "500 Internal Server Error", "[\"Balloon device not enabled\"]", keep_alive);
                return keep_alive;
            }
            handled = true;
        } else if let Some(bm) = j.get_u64("balloon_mib") {
            if !ctx.handler.resize_balloon_bytes(bm * 1024 * 1024) {
                send_http(cfd, "500 Internal Server Error", "[\"Balloon device not enabled\"]", keep_alive);
                return keep_alive;
            }
            handled = true;
        }
        if handled {
            send_http(cfd, "204 No Content", "", keep_alive);
        } else {
            send_http(cfd, "400 Bad Request", "[\"Specify desired_vcpus, desired_ram, or desired_balloon\"]", keep_alive);
        }
    } else if req_str.starts_with("PUT /api/v1/vm.send-migration ") {
        let Some(j) = json::parse(body) else {
            send_http(cfd, "400 Bad Request", "[\"Invalid JSON\"]", keep_alive);
            return keep_alive;
        };
        let Some(dest_url) = j.get_str("destination_url") else {
            send_http(cfd, "400 Bad Request", "[\"Missing destination_url\"]", keep_alive);
            return keep_alive;
        };
        let gm = ctx.handler.guest_mem();
        let cfg = ctx.handler.get_config_json();
        if migration::send_migration(
            ctx.vm_fd,
            ctx.handler.num_vcpus(),
            gm.base,
            gm.size,
            dest_url,
            &cfg,
            &|| ctx.handler.save_mmio(),
        )
        .is_ok()
        {
            send_http(cfd, "204 No Content", "", keep_alive);
        } else {
            send_http(cfd, "500 Internal Server Error", "[\"Live migration failed\"]", keep_alive);
        }
    } else if req_str.starts_with("PUT /api/v1/vm.receive-migration ") {
        let Some(j) = json::parse(body) else {
            send_http(cfd, "400 Bad Request", "[\"Invalid JSON\"]", keep_alive);
            return keep_alive;
        };
        let Some(rurl) = j.get_str("receiver_url") else {
            send_http(cfd, "400 Bad Request", "[\"Missing receiver_url\"]", keep_alive);
            return keep_alive;
        };
        if ctx.handler.vm_receive_migration(rurl) {
            send_http(cfd, "204 No Content", "", keep_alive);
        } else {
            send_http(cfd, "500 Internal Server Error", "[\"vm.receive-migration failed\"]", keep_alive);
        }
    } else if req_str.starts_with("PUT /api/v1/vm.shutdown ") {
        kvm::set_paused(true);
        let _ = kvm::wait_all_vcpus_paused(2000);
        send_http(cfd, "204 No Content", "", keep_alive);
    } else if req_str.starts_with("PUT /api/v1/vm.power-button ") || req_str.starts_with("PUT /api/v1/vmm.shutdown ") {
        send_http(cfd, "204 No Content", "", false);
        kvm::request_shutdown();
        return false;
    } else {
        send_http(cfd, "404 Not Found", "[\"Unknown endpoint\"]", keep_alive);
    }

    keep_alive
}

struct ApiClient {
    fd: RawFd,
    buf: Vec<u8>,
}

impl ApiClient {
    fn ready_request_len(&self) -> Option<usize> {
        let data = std::str::from_utf8(&self.buf).ok()?;
        let (hdr, _) = data.split_once("\r\n\r\n")?;
        let body_start = hdr.len() + 4;
        let mut expected_body = 0usize;
        for line in hdr.lines() {
            if let Some(v) = line.strip_prefix("Content-Length:").or_else(|| line.strip_prefix("content-length:")) {
                expected_body = v.trim().parse().unwrap_or(0);
            }
        }
        let total = body_start + expected_body;
        if self.buf.len() >= total { Some(total) } else { None }
    }
}

pub fn api_server_loop(ctx: &ApiCtx) {
    let mut clients: Vec<ApiClient> = Vec::new();
    let mut tmp = [0u8; 4096];

    while kvm::G_SHUTDOWN.load(Ordering::Acquire) == 0 {
        let mut pfds = Vec::with_capacity(1 + clients.len());
        pfds.push(PollFd { fd: ctx.listen_fd, events: sys::POLLIN, revents: 0 });
        for c in &clients {
            pfds.push(PollFd { fd: c.fd, events: sys::POLLIN, revents: 0 });
        }

        if sys::poll_fds(&mut pfds, 20).unwrap_or(0) == 0 {
            continue;
        }

        if (pfds[0].revents & sys::POLLIN) != 0 {
            while let Ok(cfd) = sys::accept4(ctx.listen_fd, true) {
                if clients.len() < 16 {
                    clients.push(ApiClient { fd: cfd, buf: Vec::with_capacity(4096) });
                } else {
                    sys::close_fd(cfd);
                }
            }
        }

        let mut i = 0usize;
        while i < clients.len() {
            let rev = pfds.get(i + 1).map_or(0, |p| p.revents);
            if rev == 0 {
                i += 1;
                continue;
            }
            if (rev & (sys::POLLERR | sys::POLLNVAL)) != 0 {
                sys::close_fd(clients[i].fd);
                clients.swap_remove(i);
                continue;
            }
            let mut drop_client = false;
            if (rev & sys::POLLIN) != 0 {
                match sys::read_fd(clients[i].fd, &mut tmp) {
                    Ok(0) => drop_client = true,
                    Ok(n) => {
                        clients[i].buf.extend_from_slice(&tmp[..n]);
                        loop {
                            // Fast binary restore wire frame: "WRF1" + flags(u8) + rsv(u8) + len(u16 LE) + path
                            if clients[i].buf.len() >= 4 && &clients[i].buf[..4] == b"WRF1" {
                                if clients[i].buf.len() < 8 {
                                    break;
                                }
                                let flags = clients[i].buf[4];
                                let plen = u16::from_le_bytes([clients[i].buf[6], clients[i].buf[7]]) as usize;
                                let total = 8 + plen;
                                if clients[i].buf.len() < total {
                                    break;
                                }
                                let ok = match std::str::from_utf8(&clients[i].buf[8..total]) {
                                    Ok(dir) => ctx.handler.vm_restore_fast(
                                        dir,
                                        (flags & 1) != 0,
                                        (flags & 2) != 0,
                                        (flags & 4) != 0,
                                    ),
                                    Err(_) => false,
                                };
                                let ack = [if ok { 0u8 } else { 1u8 }];
                                write_all(clients[i].fd, &ack);
                                clients[i].buf.drain(..total);
                                if kvm::G_SHUTDOWN.load(Ordering::Acquire) != 0 {
                                    drop_client = true;
                                    break;
                                }
                                continue;
                            }
                            if let Some(rlen) = clients[i].ready_request_len() {
                                let req = clients[i].buf[..rlen].to_vec();
                                let keep = dispatch_request(clients[i].fd, &req, ctx);
                                clients[i].buf.drain(..rlen);
                                if !keep || kvm::G_SHUTDOWN.load(Ordering::Acquire) != 0 {
                                    drop_client = true;
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                        if clients[i].buf.len() > 65536 {
                            drop_client = true;
                        }
                    }
                    Err(e) if e.raw_os_error() == Some(11) => {}
                    Err(_) => drop_client = true,
                }
            } else if (rev & sys::POLLHUP) != 0 {
                drop_client = true;
            }

            if drop_client {
                sys::close_fd(clients[i].fd);
                clients.swap_remove(i);
            } else {
                i += 1;
            }
        }
    }

    for c in clients {
        sys::close_fd(c.fd);
    }
    sys::close_fd(ctx.listen_fd);
}
