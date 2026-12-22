ساخت روت‌فایل دبیان 12 با دسکتاپ XFCE برای GT-I9082
========================================================

این فایل‌ها را روی یک سیستم لینوکس (یا WSL) با اینترنت اجرا کنید.
خروجی: چند فایل rootfs.tar.gz.aa ... که باید در Google Drive آپلود
شوند تا بسته نهایی TWRP ساخته شود.

مرحله 1 - ساخت روت‌فایل پایه ( حدود 5-10 دقیقه ):

  sudo debootstrap --arch=armhf --variant=minbase bookworm \
      debian-rootfs http://deb.debian.org/debian

مرحله 2 - نصب دسکتاپ و بسته‌های لازم (اینترنت لازم، 10-20 دقیقه):

  # کپی qemu برای chroot روی سیستم x86 (در WSL لازم است):
  sudo cp /usr/bin/qemu-arm-static debian-rootfs/usr/bin/ 2>/dev/null || true

  sudo mount -t proc proc debian-rootfs/proc
  sudo mount -t sysfs sys debian-rootfs/sys
  sudo mount --bind /dev debian-rootfs/dev
  sudo mount --bind /dev/pts debian-rootfs/dev/pts

  sudo chroot debian-rootfs /bin/bash -c '
    set -e
    export DEBIAN_FRONTEND=noninteractive
    apt update
    apt install -y sudo passwd kmod network-manager locales \
        console-setup task-xfce-desktop firmware-brcm80211
    echo "debian-i9082" > /etc/hostname
    printf "127.0.0.1\tlocalhost\ndebian-i9082\n" > /etc/hosts
    useradd -m -s /bin/bash -G sudo,audio,video,plugdev,netdev debian
    echo "debian:debian" | chpasswd
    ln -sf /usr/share/zoneinfo/Asia/Tehran /etc/localtime
    echo "KEYBOARD_LAYOUTS=us" > /etc/default/keyboard
    systemctl set-default graphical.target
  '

  sudo umount debian-rootfs/dev/pts 2>/dev/null || true
  sudo umount debian-rootfs/dev
  sudo umount debian-rootfs/sys
  sudo umount debian-rootfs/proc

مرحله 3 - بسته‌بندی و تقسیم (هر پارت زیر 100 مگابایت):

  sudo tar -C debian-rootfs -czf rootfs.tar.gz .
  mkdir -p parts
  split -b 90m rootfs.tar.gz parts/rootfs.tar.gz.

مرحله 4 - آپلود در Google Drive:

  همه فایل‌های parts/rootfs.tar.gz.* را در Drive آپلود کنید
  (با همین نام‌ها). سپس به بگویید تا بسته نهایی را بسازد.

نکات:
  - رمز کاربر debian:debian (بعداً عوض کنید)
  - firmware-brcm80211 = درایور وای‌فای BCM4334
  - اگر debootstrap دسترسی نداشت، از mirror دیگری مثل
    http://ftp.debian.org/debian استفاده کنید
  - حجم تقریبی روت‌فایل نصب‌شده: 700MB - 1.2GB
    (tar.gz حدود 250-400MB → 3 تا 5 پارت)
