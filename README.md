# wirevm

A standalone, zero-dependency pure-Rust KVM microVM hypervisor for Linux (`0` external crates in `Cargo.toml`, ~9,000 LOC, ~756 KB stripped static musl binary).

## Highlights

- **Zero external crates:** Direct Linux syscall and KVM/io_uring/Landlock/Seccomp-BPF bindings in `src/sys.rs` with no third-party crate graph.
- **Direct PVH ELF64 & bzImage Linux boot + ACPI 2.0:** Zero-copy `pread` directly into guest RAM, `HW_REDUCED_ACPI`, MADT with online-capable APs, DSDT with `COM1` + Virtio-MMIO, SMP, nested KVM (`nested=on`), and >3 GiB split-slot RAM.
- **Narrow Virtio device set:**
  - Multi-queue (`MQ=2`) `virtio-blk` with pipelined native `io_uring` (`IORING_REGISTER_FILES` / `IOSQE_FIXED_FILE`), `O_DIRECT`, `sparse=on`, `DISCARD` (`FALLOC_FL_PUNCH_HOLE`), shared token-bucket `--rate-limit-group`, and live `vm.add-disk` / `vm.resize-disk` / `vm.remove-device`.
  - Zero-alloc hybrid `virtio-vsock` (host-initiated `CONNECT <port>` and guest-initiated connections, non-blocking backpressure, accurate credit accounting).
  - `vhost-user` `virtio-fs`, `virtio-mem` (`hotplug_method=virtio-mem`), `virtio-balloon` (`deflate_on_oom`, `free_page_reporting`), `virtio-rng`, and 16550A serial (`COM1`).
- **Sub-millisecond snapshots, restores, and live migration:**
  - Binary `ZHV5` snapshot format (full x86_64 KVM state + Virtio MMIO/vq state + sparse `mincore` / `KVM_GET_DIRTY_LOG` `memory-ranges`).
  - Pre-warmed KVM shell (`--prewarm-memory NM`): pre-initializes IRQCHIP/PIT2, zero-RSS placeholder KVM memslot (`MAP_FIXED` CoW swap with zero `synchronize_srcu`), and pre-created/parked vCPU 0.
  - Both standard Unix HTTP/1.1 `PUT /api/v1/vm.restore` and binary `WRF1` fast-restore framing on `--api-socket`, cold `--restore` with `--ready-fd`, and external `userfaultfd` (`SCM_RIGHTS`) handover.
  - `WMIG2` live TCP/Unix pre-copy migration (`vm.send-migration` / `vm.receive-migration`) with dirty-page logging, config transfer, and paused-until-resume cutover.
- **Confidential AMD SEV-SNP:** IGVM v1/v2 parsing, `KVM_CREATE_GUEST_MEMFD`, `fw_cfg`, `--host-data`, post-vCPU `SNP_LAUNCH_FINISH`, and fail-closed `1.0x` private memory enforcement.
- **Defense-in-depth confinement:** `PR_SET_NO_NEW_PRIVS`, `PR_SET_SPECULATION_CTRL`, Landlock ABI v1–v3 (`--landlock` + `--landlock-rules`), compile-time `const fn` per-thread `SECCOMP_RET_KILL_PROCESS` BPF allowlists (`main`, `vCPU`, `blk`, and `poller` threads), and `MADV_DONTDUMP`.

## Measured Performance (256 MiB Linux MicroVM, Live `/dev/kvm`, `--seccomp true`)

| Metric | `wirevm 0.5.0` |
|---|---|
| Static musl binary (`x86_64` / `aarch64`) | **756 KB** / **670 KB** |
| Pre-warmed `WRF1` binary restore (256 MiB, `resume=true`) | **122 µs min / 257 µs p50** |
| Pre-warmed HTTP `PUT /api/v1/vm.restore` (256 MiB, `resume=true`) | **171 µs min / 385 µs p50** |
| Cold CoW `--restore` (`ready_fd`) | **5.14 ms min** (idle host: **1.58 ms**) |
| Per-VM VMM RSS at restore (`smaps_rollup`) | **712–860 KB** (`124–196 KB` dirty) |
| Live TCP `WMIG2` migration | **~70 ms** |

## Build, Test & Fuzz

```bash
# Unit & Linux KVM/io_uring/SEV-SNP ABI tests
cargo test --locked

# Boundary fuzzer (6 targets: IGVM, fw_cfg, virtqueue, virtio-mem, JSON, ZHV5)
cargo run --locked --release --bin wirevm-fuzz -- --iters 50000

# Static musl binaries (x86_64 + aarch64 via rust-lld)
cargo build --locked --release --target x86_64-unknown-linux-musl --bin wirevm
cargo build --locked --release --target aarch64-unknown-linux-musl --bin wirevm
```

## Usage

```bash
./target/x86_64-unknown-linux-musl/release/wirevm \
  --kernel /path/to/vmlinux \
  --initramfs /path/to/initramfs.cpio.gz \
  --cpus boot=2,max=4,nested=on \
  --memory size=256M,shared=off,hotplug_method=virtio-mem,hotplug_size=128M \
  --disk path=root.raw,readonly=off,id=cw-root,serial=CWROOT,sparse=on \
  --balloon size=0,deflate_on_oom=on,free_page_reporting=on \
  --rng src=/dev/urandom \
  --vsock cid=3,socket=/tmp/vsock.sock,id=cw-vsock \
  --api-socket path=/tmp/api.sock \
  --seccomp true \
  --landlock --landlock-rules path=/tmp,access=rw \
  --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet"
```

## License

MIT
