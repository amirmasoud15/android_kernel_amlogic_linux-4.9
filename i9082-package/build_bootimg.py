#!/usr/bin/env python3
"""Build an Android v0 boot.img (GT-I9082: base 0xa2000000, page 4096)
   plus the initramfs cpio containing our static /init."""
import io
import os
import struct
import sys

PAGE = 4096
BASE = 0xA2000000
KERNEL_OFFSET = 0x8000
RAMDISK_OFFSET = 0x1000000
SECOND_OFFSET = 0xF00000
TAGS_OFFSET = 0x100

def cpio_newc(entries):
    """entries: list of (name, data_bytes, mode, rdev) - newc format"""
    out = io.BytesIO()
    ino = 1
    for name, data, mode, rdev in entries:
        name_b = name.encode() + b"\0"
        if mode & 0o170000 == 0o040000:  # dir
            data = b""
        fields = [ino, mode, 0, 0, 1, 0, len(data),
                  0, 0, os.major(rdev), os.minor(rdev), len(name_b), 0]
        hdr = b"070701" + "".join(f"{v:08x}" for v in fields).encode()
        out.write(hdr)
        out.write(name_b)
        pad = (4 - (out.tell() % 4)) % 4
        out.write(b"\0" * pad)
        out.write(data)
        pad = (4 - (out.tell() % 4)) % 4
        out.write(b"\0" * pad)
        ino += 1
    # trailer
    name_b = b"TRAILER!!!\0"
    hdr = b"070701" + b"00000000" * 6 + b"00000000" + b"00000000" * 4
    hdr += b"0000000b" + b"00000000"
    out.write(hdr)
    out.write(name_b)
    pad = (4 - (out.tell() % 4)) % 4
    out.write(b"\0" * pad)
    # pad to 512 bytes (cpio convention)
    pad = (512 - (out.tell() % 512)) % 512
    out.write(b"\0" * pad)
    return out.getvalue()


def build_bootimg(kernel, ramdisk, cmdline, out_path, name=b"i9082-debian"):
    def pad(b):
        p = (PAGE - (len(b) % PAGE)) % PAGE
        return b + b"\0" * p

    kernel = pad(kernel)
    ramdisk = pad(ramdisk)
    cmdline_b = cmdline.encode()[:511]
    extra = b""

    hdr = b"ANDROID!"
    hdr += struct.pack("<IIIIIIIIII",
                       len(kernel), BASE + KERNEL_OFFSET,
                       len(ramdisk), BASE + RAMDISK_OFFSET,
                       0, BASE + SECOND_OFFSET,
                       BASE + TAGS_OFFSET, PAGE,
                       0, 0)  # header_version=0, os_version=0
    hdr += name.ljust(16, b"\0")[:16]
    hdr += cmdline_b.ljust(512, b"\0")
    hdr += b"\0" * 32  # id[8]
    hdr += extra.ljust(1024, b"\0")
    assert len(hdr) == 1632, len(hdr)
    hdr = hdr.ljust(PAGE, b"\0")

    with open(out_path, "wb") as f:
        f.write(hdr)
        f.write(kernel)
        f.write(ramdisk)
    total = PAGE + len(kernel) + len(ramdisk)
    print(f"boot.img written: {out_path} ({total} bytes)")
    return total


def main():
    init_bin = sys.argv[1]
    zimage = sys.argv[2]
    out_img = sys.argv[3]
    cmdline = (sys.argv[4] if len(sys.argv) > 4 else
               "console=ttyS0,115200n8 console=tty0 androidboot.hardware=capri "
               "androidboot.selinux=permissive panic=5")

    with open(init_bin, "rb") as f:
        init_data = f.read()

    entries = [
        ("init", init_data, 0o100755, 0),
        ("dev", b"", 0o040755, 0),
        ("dev/console", b"", 0o020600, (5 << 8) | 1),   # c 5 1
        ("dev/null", b"", 0o020666, (1 << 8) | 3),      # c 1 3
        ("proc", b"", 0o040755, 0),
        ("sys", b"", 0o040755, 0),
        ("newroot", b"", 0o040755, 0),
        ("mnt", b"", 0o040755, 0),
    ]
    ramdisk = cpio_newc(entries)
    with open("/home/user/i9082-work/boot/initramfs.cpio", "wb") as f:
        f.write(ramdisk)
    print(f"initramfs.cpio: {len(ramdisk)} bytes (init={len(init_data)})")

    with open(zimage, "rb") as f:
        kernel = f.read()
    build_bootimg(kernel, ramdisk, cmdline, out_img)


if __name__ == "__main__":
    main()
