#!/bin/bash
# Run only on a disposable CI runner. No host block devices or directories
# are passed through to the guest, and no guest code executes on the runner.
set -euo pipefail
[[ $EUID != 0 && ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] ||
    { echo "Requires a disposable GitHub-hosted worker." >&2; exit 2; }
work=$(mktemp -d)
root=$work/root
trap 'sudo rm -rf -- "$work"' EXIT
mkdir "$root"
pkgs=systemd-sysv,dbus,udev,util-linux,procps,python3,nftables,iproute2,kmod,bubblewrap,libseccomp2
pkgs+=,linux-image-virtual,initramfs-tools,e2fsprogs,ca-certificates
mirror=http://archive.ubuntu.com/ubuntu
sudo mmdebstrap --mode=unshare --variant=minbase --include="$pkgs" \
    --keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg \
    --aptopt='Acquire::Retries "3";' noble "$root" \
    "deb $mirror noble main" "deb $mirror noble-updates main" "deb $mirror noble-security main"

# Build a raw ext4 disk without loop devices or mounting anything.
sudo install -Dm755 build/security-guardian "$root/opt/fixture/security-guardian"
sudo install -Dm755 contrib/vm-guest.sh "$root/opt/fixture/guest"
sudo install -Dm644 contrib/vm-guest.service "$root/etc/systemd/system/security-guardian-test.service"
sudo mkdir -p "$root/etc/systemd/system/multi-user.target.wants"
sudo ln -s ../security-guardian-test.service "$root/etc/systemd/system/multi-user.target.wants/security-guardian-test.service"
for kind in vmlinuz initrd.img; do
    path=$(sudo find "$root/boot" -maxdepth 1 -type f -name "$kind-*" | sort -V | tail -1)
    test -n "$path"
    sudo install -m644 "$path" "$work/$kind"
done
truncate -s 3G "$work/disk"
sudo mkfs.ext4 -q -F -d "$root" "$work/disk"
test -w "$work/disk"
for stage in enroll restart; do
    echo "Booting isolated $stage test"
    timeout 390 qemu-system-x86_64 -accel tcg -cpu max -m 1536 -smp 2 \
        -device qemu-xhci,id=usb -device usb-kbd,bus=usb.0 \
        -display none -monitor none -serial stdio -nic none -no-reboot \
        -drive file="$work/disk",format=raw,if=virtio \
        -kernel "$work/vmlinuz" -initrd "$work/initrd.img" \
        -append "root=/dev/vda rw quiet console=ttyS0 panic=1 security-guardian.fixture=$stage" \
        | tr -d '\r' | tee "$work/$stage.log"
    grep -Fq "SECURITY-GUARDIAN-VM-PASS $stage" "$work/$stage.log"
done
