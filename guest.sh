#!/usr/bin/env bash
# Run the ARM loader regressions on real Linux kernels, rather than QEMU-user.
# Usage: scripts/test-relro-kernels.sh TARGET_PROFILE OUTPUT_DIRECTORY TEST_EXECUTABLE
# Requires an aarch64 Linux host, gcc/binutils, static busybox, QEMU, and the
# ordinary Linux kernel build tools. The VM has no network and mounts only a
# staged compiler/test root read-only; /tmp is guest-local RAM.
set -euo pipefail

profile=$(realpath "${1:?pass a built Cargo profile directory}")
work=$(realpath -m "${2:?pass a scratch/output directory}")
harness=$(realpath "${3:?pass the Cargo-built elf_shared test executable}")
test -x "$harness"
test "$(uname -m)" = aarch64
mkdir -p "$work"
version=6.8.12
archive="linux-$version.tar.xz"
url="https://cdn.kernel.org/pub/linux/kernel/v6.x/$archive"
for tool in gcc make flex bison bc cpio curl qemu-system-aarch64 busybox; do
    command -v "$tool" >/dev/null
done
if ldd /bin/busybox >/dev/null 2>&1; then
    echo 'A statically linked busybox is required' >&2
    exit 1
fi
if [[ ! -f "$work/$archive" ]]; then
    curl --fail --location --retry 3 "$url" -o "$work/$archive"
fi
curl --fail --location --retry 3 https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc \
    -o "$work/sha256sums.asc"
awk -v name="$archive" '$2 == name {print}' "$work/sha256sums.asc" > "$work/kernel.sha256"
test -s "$work/kernel.sha256"
(cd "$work" && sha256sum --check kernel.sha256)
if [[ ! -d "$work/linux-$version" ]]; then
    tar -xf "$work/$archive" -C "$work"
fi
source_dir="$work/linux-$version"
root="$work/rootfs"
ramfs="$work/ramfs"
mkdir -p "$root"/{usr/bin,usr/lib,proc,sys,dev,tmp,opt/bald/deps} "$ramfs"/{bin,proc,sys,dev,newroot}
ln -sfn usr/bin "$root/bin"
ln -sfn usr/lib "$root/lib"
cp /bin/busybox "$root/usr/bin/busybox"
cp /bin/busybox "$ramfs/bin/busybox"
ln -sfn busybox "$ramfs/bin/sh"
ln -sfn busybox "$root/usr/bin/sh"

# Keep compiler paths and ELF interpreters identical to the host, but copy
# only headers, the native GCC runtime, and tools/libraries used by this test.
cp -a /usr/include "$root/usr/"
cp -a /usr/lib/gcc "$root/usr/lib/"
exec_dir=$(dirname "$(gcc -print-prog-name=cc1)")
cp -a --parents "$exec_dir" "$root"
copy_file() {
    local file
    file=$(realpath -s "$1")
    cp -L --parents "$file" "$root"
}
copy_deps() {
    local file="$1" dep
    while read -r dep; do
        copy_file "$dep"
    done < <(ldd "$file" 2>/dev/null | awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}')
}
for tool in gcc ld as readelf getconf; do
    cp -L "$(command -v "$tool")" "$root/usr/bin/$tool"
    copy_deps "$(command -v "$tool")"
done
while IFS= read -r -d '' executable; do
    copy_deps "$executable"
done < <(find /usr/lib/gcc "$exec_dir" -type f -executable -print0)
for name in crt1.o Scrt1.o crti.o crtn.o libc.so libc_nonshared.a libdl.a libgcc_s.so.1; do
    file=$(gcc -print-file-name="$name")
    test "$file" != "$name"
    copy_file "$file"
done
cp "$harness" "$root/opt/bald/deps/elf_shared"
cp "$profile/bald" "$root/opt/bald/bald"
copy_deps "$harness"
copy_deps "$profile/bald"
sha256sum "$harness" "$profile/bald" > "$work/binaries.sha256"
cat > "$ramfs/init" <<'INIT'
#!/bin/sh
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
# The staged host tree stays unchanged throughout this read-only guest run.
/bin/busybox mount -t 9p -o trans=virtio,version=9p2000.L,cache=loose root /newroot || exec /bin/sh
/bin/busybox mount -t tmpfs tmpfs /newroot/tmp
/bin/busybox mount --move /proc /newroot/proc
/bin/busybox mount --move /sys /newroot/sys
/bin/busybox mount --move /dev /newroot/dev
exec /bin/busybox switch_root /newroot /init
INIT
cat > "$root/init" <<'INIT'
#!/bin/sh
export PATH=/usr/bin
export TMPDIR=/tmp
# As .cargo/config.toml sets for cargo-run tests.
export BALD_INTERNAL_REPLACE_SPACING=0 BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL=0
echo BALD_KERNEL_RELEASE=$(/usr/bin/busybox uname -r)
echo BALD_KERNEL_PAGE_SIZE=$(getconf PAGESIZE)
/opt/bald/deps/elf_shared relro:: relro_matrix:: --nocapture --test-threads=1
result=$?
echo BALD_RELRO_EXIT=$result
/usr/bin/busybox poweroff -f
INIT
chmod +x "$root/init" "$ramfs/init"
(cd "$ramfs" && find . -print0 | cpio --null -o --format=newc 2>/dev/null | gzip -n > "$work/initramfs.gz")

for page in 16384 65536; do
    build="$work/build-$page"
    mkdir -p "$build"
    if [[ ! -f "$build/arch/arm64/boot/Image" ]]; then
        make -C "$source_dir" O="$build" ARCH=arm64 tinyconfig > "$work/build-$page.log" 2>&1
        config=("$source_dir/scripts/config" --file "$build/.config")
        for option in SMP MULTIUSER PRINTK TTY SERIAL_AMBA_PL011 SERIAL_AMBA_PL011_CONSOLE \
            BINFMT_ELF BINFMT_SCRIPT BLK_DEV_INITRD RD_GZIP PROC_FS SYSFS TMPFS DEVTMPFS \
            FUTEX POSIX_TIMERS EPOLL EVENTFD TIMERFD SIGNALFD INOTIFY_USER ADVISE_SYSCALLS \
            NET UNIX NETWORK_FILESYSTEMS NET_9P NET_9P_VIRTIO 9P_FS VIRTIO_MENU VIRTIO_MMIO; do
            "${config[@]}" --enable "$option"
        done
        "${config[@]}" --disable ARM64_4K_PAGES --disable ARM64_16K_PAGES --disable ARM64_64K_PAGES
        if [[ "$page" = 16384 ]]; then
            "${config[@]}" --enable ARM64_16K_PAGES
        else
            "${config[@]}" --enable ARM64_64K_PAGES
        fi
        make -C "$source_dir" O="$build" ARCH=arm64 olddefconfig >> "$work/build-$page.log" 2>&1
        make -C "$source_dir" O="$build" ARCH=arm64 -j"${KERNEL_BUILD_JOBS:-$(nproc)}" Image \
            >> "$work/build-$page.log" 2>&1
    fi
    echo "Booting real Linux $version with $page-byte pages"
    timeout 1200 qemu-system-aarch64 -machine virt -cpu max -smp 2 -m 2048 \
        -nographic -no-reboot -nic none \
        -kernel "$build/arch/arm64/boot/Image" -initrd "$work/initramfs.gz" \
        -append 'console=ttyAMA0 rdinit=/init panic=-1' \
        -fsdev local,id=host,path="$root",security_model=none,readonly=on \
        -device virtio-9p-device,fsdev=host,mount_tag=root \
        > "$work/runtime-$page.log" 2>&1
    grep -F "BALD_KERNEL_PAGE_SIZE=$page" "$work/runtime-$page.log"
    grep -F 'BALD_RELRO_EXIT=0' "$work/runtime-$page.log"
    grep -F 'test result: ok. 4 passed; 0 failed; 0 ignored;' "$work/runtime-$page.log"
    cases=$(grep -c -E 'RELRO case:|RELRO binding:' "$work/runtime-$page.log")
    if [[ "$page" = 16384 ]]; then expected=112; else expected=56; fi
    test "$cases" -eq "$expected"
    echo "Kernel $page: $cases matrix cases passed"
    if grep -q 'skipping:' "$work/runtime-$page.log"; then
        echo 'A required guest test skipped' >&2
        exit 1
    fi
done
