# zig-hypervisor

A standalone, zero-libc, pure-Zig KVM microVM hypervisor for Linux x86_64 (~2,000 lines of Zig, 0 C files, 556 KB stripped static ELF).

## Highlights

- **Zero C, zero libc, zero external dependencies:** Uses Zig `0.14.0` (`std.os.linux`) directly for KVM ioctls, `mmap`, `io_uring`, `futex`, `eventfd`, Landlock, and Seccomp-BPF.
- **Direct PVH ELF64 Linux boot + ACPI 2.0:** Boots mainline Linux 7.4 directly via PVH (`HW_REDUCED_ACPI`, MADT with online-capable APs, DSDT with `COM1` + Virtio-MMIO), SMP, and >3 GiB split-slot RAM.
- **Virtio device suite:**
  - Multi-queue (`MQ=2`) `virtio-blk` with `INDIRECT_DESC`, `EVENT_IDX`, `KVM_IOEVENTFD` + `KVM_IRQFD`, pipelined `io_uring` (`IORING_REGISTER_FILES` / `IOSQE_FIXED_FILE`) writes, `PROT_READ` `mmap` reads, and pure-Zig `qcow2` v2/v3 support.
  - Zero-copy `ioeventfd` hybrid `virtio-vsock` (`writev` directly from guest RAM, 1 MiB credit window).
  - `virtio-fs` (`vhost-user-fs` / `virtiofsd`), `virtio-net` (TAP RX/TX + `/dev/vhost-net` handoff), `virtio-console` (`hvc0`), `virtio-rng`, `virtio-balloon`, and 16550A serial (`COM1`).
- **Fast snapshots & restores:**
  - Full x86_64/KVM + Virtio MMIO/vq `ZHV4` snapshots with incremental `KVM_GET_DIRTY_LOG` dirty-page tracking.
  - Cold-process `execve` CoW `--restore`, `--zygote <socket>` fresh-PID fork restore, `--prewarm-restore` with warm-template `mmap(state.bin)` cache and binary control frame (`0x01`), and `--restore-uffd`.
- **Control API & hotplug:** Unix HTTP/1.1 keep-alive API (`vmm.ping`, `vm.info`, `vm.pause`, `vm.resume`, `vm.snapshot`, `vm.restore`, `vm.add-disk`, `vm.resize` for live vCPU hotplug & balloon RAM, `vm.shutdown`/`vmm.shutdown`).
- **Defense-in-depth confinement:** Landlock ABI v1+, process-wide `SECCOMP_RET_KILL_PROCESS` allowlist, per-thread vCPU Seccomp restricting `SYS_ioctl` to 8 KVM runtime commands, per-thread minimal `virtio-blk` worker Seccomp, and `MADV_DONTDUMP`.

## Benchmarks (Nested KVM, 4 vCPU, Linux 7.4.0, 256 MiB Guest)

| Metric | `zig-hypervisor` |
|---|---|
| Binary size (static, stripped, zero libc) | **556 KB** |
| Clean `ReleaseFast` LTO build time | **2.3 s** |
| Pre-warmed cached binary-frame restore | **42.4 µs min / 43.7 µs med** (p90 `58.0 µs`) |
| `--zygote` fresh-PID fork restore | **182.2 µs min / 247.5 µs med** (p90 `340.8 µs`) |
| Cold `execve` CoW restore | **476.2 µs min / 757.1 µs med** |
| Incremental pause + snapshot (`KVM_GET_DIRTY_LOG`) | **0.22 ms min / 0.25 ms med** |
| 64 MiB `O_DIRECT` `virtio-blk` read (`/dev/shm`) | **6,333 MB/s peak** (`6,095 MB/s` med) |
| 64 MiB `O_DIRECT` `virtio-blk` write (`/dev/shm`) | **4,269 MB/s peak** (`3,959 MB/s` med) |

## Build & Test

```bash
# Unit tests (KVM ABI, GuestMem bounds/PCI-hole, Serial16550, VirtioNet RX/TX, QCOW2 v3)
zig build test

# Optimized zero-libc static release binary
zig build -Doptimize=ReleaseFast -Dcpu=native
```

## Usage

```bash
./zig-out/bin/zig-hypervisor \
  --kernel /path/to/vmlinux \
  --initramfs /path/to/initramfs.cpio.gz \
  --cpus boot=2,max=4 \
  --memory size=256M \
  --disk path=root.raw,readonly=off,id=vda,serial=ROOT0 \
  --rng src=/dev/urandom \
  --vsock cid=3,socket=/tmp/vsock.sock \
  --api-socket path=/tmp/api.sock \
  --seccomp true \
  --landlock --landlock-rules path=/tmp/snaps,access=rw \
  --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet"
```

## License

MIT
