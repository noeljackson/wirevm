#!/usr/bin/env bash
set -euo pipefail

ZHV="/workspace/zig-hypervisor/zig-out/bin/zig-hypervisor"
BHV="/workspace/zig-hypervisor/.test-artifacts/blood-hypervisor"
CH="/workspace/zig-hypervisor/.test-artifacts/cloud-hypervisor"
KERNEL="/workspace/zig-hypervisor/.test-artifacts/vmlinux-7.4"
WORK="/tmp/zhv_golden"
rm -rf "$WORK"
mkdir -p "$WORK/initrd/bin" "$WORK/initrd/dev" "$WORK/initrd/proc" "$WORK/initrd/sys" "$WORK/snap_zhv" "$WORK/snap_bhv" "$WORK/snap_ch"

cat << 'EOF' > "$WORK/vsock_client.c"
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/vm_sockets.h>
int main(void) {
    int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (fd < 0) return 1;
    struct sockaddr_vm addr = {0};
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_HOST;
    addr.svm_port = 5555;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) return 2;
    const char *msg = "PING_GOLDEN\n";
    if (write(fd, msg, strlen(msg)) < 0) return 3;
    char buf[64] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n > 0) printf("VSOCK_OK=%s", buf);
    close(fd);
    return (n > 0) ? 0 : 4;
}
EOF
gcc -O2 -static "$WORK/vsock_client.c" -o "$WORK/initrd/bin/vsock_client"

cp /bin/busybox "$WORK/initrd/bin/busybox"
for cmd in sh mount echo reboot dd sync sleep grep cat head od tr cut awk; do
  ln -s busybox "$WORK/initrd/bin/$cmd"
done

cat << 'EOF' > "$WORK/initrd/init"
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
exec >/dev/ttyS0 2>&1
echo "GOLDEN_CPUS=$(grep -c ^processor /proc/cpuinfo)"
echo "GOLDEN_MEMKB=$(awk '/MemTotal/{print $2}' /proc/meminfo 2>/dev/null || grep MemTotal /proc/meminfo)"
echo "GOLDEN_VDA_SERIAL=$(cat /sys/block/vda/serial 2>/dev/null || echo NONE)"
echo "GOLDEN_VDA_RO=$(cat /sys/block/vda/ro 2>/dev/null || echo NONE)"
echo "GOLDEN_VDB_SERIAL=$(cat /sys/block/vdb/serial 2>/dev/null || echo NONE)"
echo "GOLDEN_VDB_RO=$(cat /sys/block/vdb/ro 2>/dev/null || echo NONE)"
echo "GOLDEN_SEED=$(dd if=/dev/vdb bs=512 count=1 2>/dev/null | head -n 1)"
t0=$(cat /proc/uptime | cut -d' ' -f1)
dd if=/dev/zero of=/dev/vda bs=64k count=64 conv=fsync 2>/dev/null
t1=$(cat /proc/uptime | cut -d' ' -f1)
printf "WRITTEN_BY_GUEST\n" | dd of=/dev/vda bs=512 conv=notrunc 2>/dev/null
sync
echo "GOLDEN_DISK_4M t0=$t0 t1=$t1"
echo "GOLDEN_HWRNG=$(dd if=/dev/hwrng bs=8 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n' | head -c 16)"
/bin/vsock_client || echo "VSOCK_ERR=$?"
echo "GOLDEN_READY"
sleep 30
EOF
chmod +x "$WORK/initrd/init"
(cd "$WORK/initrd" && find . | cpio -o -H newc --quiet | gzip -9 > "$WORK/initramfs.cpio.gz")

run_oracle() {
  local name="$1"; local bin="$2"; local sdir="$3"
  local tag="$WORK/$name"
  rm -rf "$tag" "$sdir"
  mkdir -p "$tag/vsock" "$sdir"
  truncate -s 8M "$tag/state.raw"
  truncate -s 1M "$tag/seed.raw"
  printf "SEED_GOLDEN_OK\n" | dd of="$tag/seed.raw" bs=512 conv=notrunc status=none

  python3 - "$tag/vsock/vsock.sock_5555" << 'PYEOF' &
import os, socket, sys
p = sys.argv[1]
if os.path.exists(p): os.unlink(p)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(p); s.listen(4); s.settimeout(15)
try:
    c, _ = s.accept()
    d = c.recv(64)
    open(p + ".got", "wb").write(d)
    c.sendall(b"PONG_GOLDEN\n")
    c.close()
except Exception:
    pass
s.close()
PYEOF
  local vpid=$!
  sleep 0.1

  local extra_flags="--seccomp true --landlock --landlock-rules path=$sdir,access=rw"
  local t0=$(date +%s%N)
  "$bin" \
    --kernel "$KERNEL" \
    --initramfs "$WORK/initramfs.cpio.gz" \
    --cpus boot=2,max=2 \
    --memory size=256M,shared=on \
    --disk path="$tag/state.raw",readonly=off,id=cw-state,serial=CWSTATE1,image_type=raw \
    --disk path="$tag/seed.raw",readonly=on,id=cw-seed,serial=CWSEED1,image_type=raw \
    --rng src=/dev/urandom \
    --vsock cid=42,socket="$tag/vsock/vsock.sock",id=cw-vsock \
    --api-socket path="$tag/api.sock" \
    --serial file="$tag/serial.log" \
    --console off \
    $extra_flags \
    --cmdline "console=ttyS0 rdinit=/init reboot=k panic=-1 quiet" \
    2> "$tag/vmm.err" &
  local pid=$!

  for _ in $(seq 1 600); do
    if grep -q "GOLDEN_READY" "$tag/serial.log" 2>/dev/null; then break; fi
    sleep 0.01
  done
  local t1=$(date +%s%N)
  local ready_ms=$(( (t1 - t0) / 1000000 ))

  local ll_probe
  ll_probe=$(curl -s -w " HTTP=%{http_code}" --unix-socket "$tag/api.sock" -X PUT \
    -H "Content-Type: application/json" \
    -d '{"path":"/etc/passwd","readonly":true,"direct":false,"vhost_user":false,"id":"probe","serial":"PROBE","backing_files":false,"sparse":false,"image_type":"Raw"}' \
    http://localhost/api/v1/vm.add-disk)

  local st0=$(date +%s%N)
  curl -sf --unix-socket "$tag/api.sock" -X PUT http://localhost/api/v1/vm.pause >/dev/null
  curl -sf --unix-socket "$tag/api.sock" -X PUT -H "Content-Type: application/json" \
    -d "{\"destination_url\":\"file://$sdir\"}" http://localhost/api/v1/vm.snapshot >/dev/null
  local st1=$(date +%s%N)
  local snap_ms=$(( (st1 - st0) / 1000000 ))
  local snap_sz=$(du -sh "$sdir" | cut -f1)

  local cfg_ok
  cfg_ok=$(python3 -c '
import json, sys
c = json.load(open(sys.argv[1]))
req = ["cpus","memory","disks","vsock","rng","serial","console","landlock_enable","landlock_rules"]
missing = [k for k in req if k not in c]
print("OK" if not missing else f"MISSING:{missing}")
' "$sdir/config.json")

  curl -sf --unix-socket "$tag/api.sock" -X PUT http://localhost/api/v1/vmm.shutdown >/dev/null || true
  wait "$pid" 2>/dev/null || true
  wait "$vpid" 2>/dev/null || true

  echo "================ $name ================"
  echo "ready_ms=${ready_ms}ms snap_ms=${snap_ms}ms snap_sz=${snap_sz} config_schema=${cfg_ok}"
  echo "landlock_probe=$ll_probe"
  echo "host_state=$(dd if="$tag/state.raw" bs=512 count=1 2>/dev/null | head -n 1)"
  echo "host_vsock=$(cat "$tag/vsock/vsock.sock_5555.got" 2>/dev/null || echo MISSING)"
  grep -E "^(GOLDEN_|VSOCK_)" "$tag/serial.log" || true
}

run_oracle "zig-hypervisor"   "$ZHV" "$WORK/snap_zhv"
run_oracle "blood-hypervisor" "$BHV" "$WORK/snap_bhv"
run_oracle "cloud-hypervisor" "$CH"  "$WORK/snap_ch"
