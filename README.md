# wirevm

A standalone, zero-libc, pure-Zig KVM microVM hypervisor for Linux x86_64 (~2,000 lines of Zig, 0 C files, 556 KB stripped static ELF).

## Highlights

- **Zero C, zero libc, zero external dependencies:** Uses Zig `0.14.0` (`std.os.linux`) directly for KVM ioctls, `mmap`, `io_uring`, `futex`, `eventfd`, Landlock, and Seccomp-BPF.
- **Direct PVH ELF64 Linux boot + ACPI 2.0:** Boots mainline Linux 7.4 directly via PVH (`HW_REDUCED_ACPI`, MADT with online-capable APs, DSDT with `COM1` + Virtio-MMIO), SMP, and >3 GiB split-slot RAM.
- **Virtio device suite:**
  - Multi-queue (`MQ=2`) `virtio-blk` with `INDIRECT_DESC`, `EVENT_IDX`, `KVM_IOEVENTFD` + `KVM_IRQFD`, pipelined `io_uring` (`IORING_REGISTER_FILES` / `IOSQE_FIXED_FILE`) `READV`/`WRITEV`, `PROT_READ` `mmap` reads on tmpfs, and pure-Zig `qcow2` v2/v3 support.
  - Zero-copy `ioeventfd` hybrid `virtio-vsock` (both host-initiated `CONNECT <port>` and guest-initiated connections, `writev` directly from guest RAM, 1 MiB credit window).
  - `virtio-fs` (`vhost-user-fs` / `virtiofsd`), `virtio-net` (TAP RX/TX + `/dev/vhost-net` handoff), `virtio-console` (`hvc0`), `virtio-rng`, `virtio-balloon`, and 16550A serial (`COM1`).
- **Fast snapshots & restores:**
  - Full x86_64/KVM (`REGS`, `SREGS`, `XSAVE`, `XCRS`, `CPUID2`, `TSC_KHZ`, `DEBUGREGS`, `LAPIC`, `MP_STATE`, `VCPU_EVENTS`, 19 MSRs) + Virtio MMIO/vq snapshots with incremental `KVM_GET_DIRTY_LOG` dirty-page tracking and `FICLONE` reflinks.
  - Cold-process `execve` CoW `--restore` (with rewritten `config.json` loading), `--zygote <socket>` fresh-PID fork restore, `--prewarm-restore` with warm-template `mmap(state.bin)` cache and binary control frame (`0x01`), and `--restore-uffd`.
- **Control API & hotplug:** Unix HTTP/1.1 keep-alive API (`std.json`, zero heap allocation per request): `vmm.ping`, `vm.info`, `vm.counters`, `vm.pause`, `vm.resume`, `vm.snapshot`, `vm.restore`, `vm.add-disk`, `vm.resize` (live vCPU hotplug & balloon RAM), `vm.power-button`, `vm.shutdown`/`vmm.shutdown`.
- **Defense-in-depth confinement:** `PR_SET_DUMPABLE=0`, `PR_SET_SPECULATION_CTRL` (Spectre v2 + SSB), Landlock ABI v1+, process-wide `SECCOMP_RET_KILL_PROCESS` allowlist, per-thread vCPU Seccomp restricting `SYS_ioctl` to 8 KVM runtime commands, per-thread `virtio-blk` worker & poller Seccomp, `MADV_DONTDUMP`, and `ReleaseSafe` runtime safety checks.

## Benchmarks (Bare-Metal L0 KVM + 2 MiB THP, AMD Ryzen 9 9950X3D, Linux 7.4.0)

| Metric | `wirevm` (`ReleaseSafe`) | `wirevm` (`ReleaseFast`) |
|---|---|---|
| Binary size (static, stripped, zero libc) | 1.4 MB | **556 KB** |
| Pre-warmed cached binary-frame restore | **15.2 µs min / 17.4 µs med** | 19.0 µs min / 22.2 µs med |
| Cold `execve` CoW restore (12 runs) | **348.5 µs min / 389.6 µs med** | **320.1 µs min / 388.8 µs med** |
| Incremental pause + snapshot (`KVM_GET_DIRTY_LOG`) | **0.10 ms min / 0.11 ms med** | **0.07 ms min / 0.10 ms med** |
| 64 MiB `O_DIRECT` `virtio-blk` read | **10,011 MB/s** (6.4 ms) | 8,508 MB/s (7.5 ms) |
| 64 MiB `O_DIRECT` `virtio-blk` write | 4,787 MB/s (13.4 ms) | **4,944 MB/s** (12.9 ms) |

## Build & Test

```bash
# Unit tests (KVM ABI, GuestMem bounds/PCI-hole, Serial16550, VirtioNet RX/TX, QCOW2 v3)
zig build test

# Production build with full runtime safety checks
zig build -Doptimize=ReleaseSafe -Dcpu=native

# Maximum-speed zero-libc static release binary
zig build -Doptimize=ReleaseFast -Dcpu=native
```

## Usage

```bash
./zig-out/bin/wirevm \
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
