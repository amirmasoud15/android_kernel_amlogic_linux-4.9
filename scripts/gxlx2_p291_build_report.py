#!/usr/bin/env python3
"""Validate the ARM64 GXLX2 P291 build and write its delivery report."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import pathlib
import struct
import subprocess
import sys


EXPECTED_DTB_SHA256 = "48efaa246e2b4d38c7954eff5ab34c4328dfd01ebb07a4cf82ec1f0ffce79c0a"
EXPECTED_BINDER_DEVICES = '"binder,hwbinder,vndbinder"'

REQUESTED_SYMBOLS = [
    "VT", "VT_CONSOLE", "FB", "FRAMEBUFFER_CONSOLE", "LOGO",
    "AMLOGIC_VOUT", "AMLOGIC_OSD", "AMLOGIC_FB", "AMLOGIC_HDMITX",
    "EARLY_PRINTK", "PRINTK_TIME", "IKCONFIG", "IKCONFIG_PROC",
    "BLK_DEV_INITRD", "RD_GZIP", "DEVTMPFS", "DEVTMPFS_MOUNT",
    "AMLOGIC_SERIAL_MESON_CONSOLE", "AMLOGIC_USB",
    "AMLOGIC_USB_DWC_OTG_HCD", "AMLOGIC_USBPHY", "AMLOGIC_USB2PHY",
    "AMLOGIC_USB3PHY", "USB_DWC3", "USB_DWC3_HOST", "USB_XHCI_HCD",
    "USB_STORAGE", "BLK_DEV_SD", "VFAT_FS", "NLS_CODEPAGE_437",
    "NLS_ISO8859_1", "EXT4_FS", "EXT4_FS_POSIX_ACL",
    "EXT4_FS_SECURITY", "EXT4_FS_ENCRYPTION", "BLK_DEV_LOOP",
    "DM_VERITY", "DM_VERITY_FEC", "DM_VERITY_AVB", "PSTORE",
    "PSTORE_RAM", "PSTORE_CONSOLE", "PSTORE_PMSG", "ARM_PSCI_FW",
    "STAGING", "ANDROID", "ANDROID_BINDER_IPC", "ANDROID_BINDER_DEVICES",
    "ANDROID_BINDERFS", "ASHMEM", "SYNC_FILE", "SW_SYNC", "NAMESPACES",
    "UTS_NS", "IPC_NS", "USER_NS", "PID_NS", "NET_NS", "POSIX_MQUEUE",
    "FHANDLE", "CGROUPS", "CGROUP_CPUACCT", "CGROUP_DEVICE",
    "CGROUP_FREEZER", "CGROUP_SCHED", "FAIR_GROUP_SCHED", "MEMCG",
    "CPUSETS", "CGROUP_PIDS", "BLK_CGROUP", "CGROUP_NET_PRIO",
    "CGROUP_NET_CLASSID", "CGROUP_BPF", "OVERLAY_FS", "TMPFS",
    "TMPFS_POSIX_ACL", "TMPFS_XATTR", "SQUASHFS", "FUSE_FS", "SECCOMP",
    "SECCOMP_FILTER", "SECURITY", "SECURITY_SELINUX", "SECURITY_NETWORK",
    "AUDIT", "BRIDGE", "VETH", "MACVLAN", "TUN", "NETFILTER",
    "NF_CONNTRACK", "NF_NAT", "IP_NF_IPTABLES", "IP_NF_FILTER",
    "IP_NF_NAT", "IP_NF_TARGET_MASQUERADE", "IP_NF_TARGET_REJECT",
    "IP6_NF_IPTABLES", "IP6_NF_FILTER", "IP6_NF_TARGET_REJECT",
    "NETFILTER_XT_MATCH_ADDRTYPE", "NETFILTER_XT_MATCH_CONNTRACK",
    "NETFILTER_XT_MATCH_COMMENT", "NETFILTER_XT_MATCH_MARK",
    "NETFILTER_XT_TARGET_MARK", "IP_ADVANCED_ROUTER", "IP_MULTIPLE_TABLES",
    "IPV6", "IPV6_MULTIPLE_TABLES", "CHECKPOINT_RESTORE",
]

UNAVAILABLE = {
    "AMLOGIC_OSD": (
        "no exact symbol in this tree; the available Amlogic OSD/framebuffer "
        "driver is CONFIG_AMLOGIC_MEDIA_FB=y"
    ),
    "AMLOGIC_FB": (
        "no exact symbol in this tree; the available Amlogic OSD/framebuffer "
        "driver is CONFIG_AMLOGIC_MEDIA_FB=y"
    ),
    "EARLY_PRINTK": (
        "not offered by this ARM64 Kconfig; generic SERIAL_EARLYCON and the "
        "Amlogic UART console are enabled instead"
    ),
    "ANDROID_BINDERFS": "Binderfs is not present/backported in this 4.9 tree",
}


def parse_config(path: pathlib.Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            key, value = line.split("=", 1)
            values[key.removeprefix("CONFIG_")] = value
        elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
            values[line.split()[1].removeprefix("CONFIG_")] = "n"
    return values


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_text(command: list[str]) -> str:
    result = subprocess.run(command, check=True, text=True, capture_output=True)
    return result.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", required=True, type=pathlib.Path)
    parser.add_argument("--report", required=True, type=pathlib.Path)
    parser.add_argument("--compiler", required=True, help="AArch64 GCC executable")
    parser.add_argument("--source-root", type=pathlib.Path, default=pathlib.Path.cwd())
    args = parser.parse_args()

    build = args.build_dir.resolve()
    source = args.source_root.resolve()
    image_path = build / "arch/arm64/boot/Image"
    dtb_path = build / "arch/arm64/boot/dts/amlogic/gxlx2_p291_2g.dtb"
    config_path = build / ".config"
    release_path = build / "include/config/kernel.release"
    for path in (image_path, dtb_path, config_path, release_path):
        if not path.is_file() or not path.stat().st_size:
            raise SystemExit(f"missing or empty build output: {path}")

    image = image_path.read_bytes()
    dtb = dtb_path.read_bytes()
    config = parse_config(config_path)
    if image.startswith(b"\x1f\x8b"):
        raise SystemExit("Image is gzip-compressed; expected an uncompressed ARM64 Image")
    if len(image) < 64:
        raise SystemExit("Image is too short to contain an ARM64 Image header")

    text_offset, image_size, flags = struct.unpack_from("<QQQ", image, 8)
    image_magic = struct.unpack_from("<I", image, 56)[0]
    if image_magic != 0x644D5241 or image[56:60] != b"ARMd":
        raise SystemExit("Image header magic is not the ARM64 'ARM\\x64' magic")
    if text_offset != 0x01080000:
        raise SystemExit(f"unexpected Image text_offset: {text_offset:#x}")
    if image_size < len(image):
        raise SystemExit("ARM64 Image header image_size is smaller than the file")
    if flags != 0xA:
        raise SystemExit(f"unexpected ARM64 Image flags: {flags:#x}")
    if struct.unpack_from(">I", dtb, 0)[0] != 0xD00DFEED:
        raise SystemExit("target DTB has an invalid FDT magic")
    dtb_size = struct.unpack_from(">I", dtb, 4)[0]
    if dtb_size != len(dtb) or dtb_size >= 0x200000:
        raise SystemExit("target DTB size is invalid or exceeds the ARM64 2 MiB limit")
    dtb_hash = sha256(dtb)
    if dtb_hash != EXPECTED_DTB_SHA256:
        raise SystemExit(
            "target DTB no longer matches the verified vendor FDT: "
            f"{dtb_hash} (expected {EXPECTED_DTB_SHA256})"
        )
    if b"gxlx2_p291_2g" not in dtb:
        raise SystemExit("target DTB does not identify gxlx2_p291_2g")

    binder_devices = config.get("ANDROID_BINDER_DEVICES")
    if binder_devices != EXPECTED_BINDER_DEVICES:
        raise SystemExit(
            "ANDROID_BINDER_DEVICES has unexpected value: "
            f"{binder_devices!r} (expected {EXPECTED_BINDER_DEVICES})"
        )

    statuses: list[tuple[str, str]] = []
    for symbol in REQUESTED_SYMBOLS:
        value = config.get(symbol)
        if symbol == "ANDROID_BINDER_DEVICES":
            statuses.append((symbol, f"={value}"))
        elif symbol in UNAVAILABLE:
            if value not in (None, "n"):
                raise SystemExit(
                    f"{symbol} was expected to be unavailable, but is {value}"
                )
            statuses.append((symbol, f"unavailable — {UNAVAILABLE[symbol]}"))
        elif value in ("y", "m"):
            statuses.append((symbol, f"={value}"))
        else:
            raise SystemExit(
                f"requested config {symbol} did not resolve to =y or =m: {value!r}"
            )

    # Keep both boot artifacts inside the 2 GiB board's ordinary RAM range and
    # away from the fixed secure-monitor, ramoops, and secure-OS reservations.
    dram_start = 0x00100000
    dram_end = 0x80000000
    kernel_base = 0x00800000  # 2 MiB aligned and inside the DTB's usable RAM
    kernel_addr = kernel_base + text_offset
    kernel_end = kernel_addr + image_size
    initrd_addr = 0x09000000
    initrd_max_size = 0x06000000  # 96 MiB; ends exactly before the DTB
    dtb_addr = 0x0F000000
    dtb_end = dtb_addr + dtb_size
    if kernel_base % 0x200000 or kernel_base < dram_start:
        raise SystemExit("selected kernel base violates the ARM64 placement rule")
    if kernel_addr < dram_start or kernel_end >= 0x05300000:
        raise SystemExit("selected kernel range overlaps the fixed secure-OS reservation")
    if initrd_addr + initrd_max_size != dtb_addr:
        raise SystemExit("initrd/DTB placement assumptions changed")
    if not (dram_start <= initrd_addr < dtb_addr < dtb_end < dram_end):
        raise SystemExit("initrd or DTB is outside target usable RAM")
    reserved = [
        ("linux,secos", 0x05300000, 0x07300000),
        ("ramoops", 0x07400000, 0x07500000),
        ("linux,secmon", 0x10000000, 0x10400000),
    ]
    ranges = [
        ("kernel Image", kernel_addr, kernel_end),
        ("initrd (maximum recommended size)", initrd_addr, initrd_addr + initrd_max_size),
        ("DTB", dtb_addr, dtb_end),
    ]
    for name, start, end in ranges:
        for reserve_name, reserve_start, reserve_end in reserved:
            if start < reserve_end and reserve_start < end:
                raise SystemExit(f"{name} overlaps reserved region {reserve_name}")

    compiler = pathlib.Path(args.compiler)
    gcc_version = run_text([str(compiler), "-dumpfullversion", "-dumpversion"])
    gcc_banner = run_text([str(compiler), "--version"]).splitlines()[0]
    if gcc_version != "7.5.0" or "Linaro GCC 7.5" not in gcc_banner:
        raise SystemExit(f"unexpected AArch64 compiler: {gcc_banner}")
    kernel_release = release_path.read_text().strip()
    if kernel_release != "4.9.337":
        raise SystemExit(f"unexpected kernel release: {kernel_release}")

    support = {
        "CONFIG_AMLOGIC_MEDIA_FB": config.get("AMLOGIC_MEDIA_FB", "not set"),
        "CONFIG_AMLOGIC_UART": config.get("AMLOGIC_UART", "not set"),
        "CONFIG_SERIAL_EARLYCON": config.get("SERIAL_EARLYCON", "not set"),
        "CONFIG_HARDEN_BRANCH_PREDICTOR": config.get("HARDEN_BRANCH_PREDICTOR", "not set"),
        "CONFIG_LOCALVERSION_AUTO": config.get("LOCALVERSION_AUTO", "not set"),
    }
    lines = [
        "ARM64 GXLX2 P291 2GB kernel build report",
        "==========================================",
        f"Build date (UTC): {dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds')}",
        f"Source root: {source}",
        f"Kernel release: {kernel_release}",
        "Target: MBH-M302A / Meson GXLX2 P291 / S905L3b, 2 GiB RAM",
        "Android target: LineageOS 17.1 (Android 10), phhgsi_arm64_a, p291 VNDK 28",
        "Container target: Droidspaces; namespaces/cgroups/netfilter requested options audited below",
        "",
        "Build result: PASS — uncompressed ARM64 Image and matching target DTB built with Kbuild.",
        f"Compiler: {gcc_banner}",
        f"Compiler version: {gcc_version}",
        "Toolchain source: Linaro 7.5 prebuilt, pinned repository commit d3a48c60798ff4bcb3c8c13db9b282c25979141f",
        "",
        "ARM64 Image header:",
        f"  File: {image_path.name} ({len(image)} bytes; uncompressed)",
        f"  SHA-256: {sha256(image)}",
        f"  Magic at offset 0x38: {image[56:60]!r} (ARM\\x64; 0x{image_magic:08x})",
        f"  text_offset: 0x{text_offset:08x} (0x1080000; not 0x80000)",
        f"  image_size: 0x{image_size:016x} ({image_size} bytes)",
        f"  flags: 0x{flags:016x} (little-endian, 4 KiB pages, bit 3 permits placement anywhere in RAM)",
        "",
        "Target device tree:",
        f"  File: {dtb_path.name} ({dtb_size} bytes)",
        f"  SHA-256: {dtb_hash}",
        "  Board ID: gxlx2_p291_2g",
        "  Verification: byte-for-byte match with the target FDT in the supplied ARM64 reference image.",
        "  Non-fatal DTC warning: vendor __symbols__ metadata contains a string named 'gpio'; the output hash still matches the verified FDT.",
        "",
        "Recommended U-Boot booti addresses (2 GiB layout):",
        f"  kernel_addr = 0x{kernel_addr:08x} (aligned base 0x{kernel_base:08x} + text_offset 0x{text_offset:x})",
        f"  kernel Image range = 0x{kernel_addr:08x}-0x{kernel_end:08x} (exclusive end)",
        f"  initrd_addr = 0x{initrd_addr:08x}; keep initrd size <= 0x{initrd_max_size:08x} (96 MiB)",
        f"  dtb_addr = 0x{dtb_addr:08x}; DTB ends at 0x{dtb_end:08x}",
        "  Safe with the target map: linux,secos 0x05300000-0x07300000, ramoops 0x07400000-0x07500000, linux,secmon 0x10000000-0x10400000.",
        "  Example after loading files (save ${filesize} as initrd_size before loading the DTB):",
        "    setenv kernel_addr 0x01880000; setenv initrd_addr 0x09000000; setenv dtb_addr 0x0f000000",
        "    booti ${kernel_addr} ${initrd_addr}:${initrd_size} ${dtb_addr}",
        "  For no initrd, use: booti ${kernel_addr} - ${dtb_addr}.",
        "",
        "Diagnostics and companion options:",
    ]
    lines.extend(f"  {name}={value}" for name, value in support.items())
    lines.extend(
        [
            "  Suggested command line: earlycon=aml_uart,0xc81004c0 console=ttyS0,115200n8 console=tty0 loglevel=8 ignore_loglevel",
            "  HDMI text output depends on the Amlogic OSD/framebuffer and fbcon drivers initializing; no UART or HDMI hardware boot test was possible here.",
            "  The target DTB configures ramoops console/ftrace/record regions. It has no pmsg-size property, so PSTORE_PMSG is compiled but its ramoops backing partition is not enabled by this unchanged reference DTB.",
            "",
            "Required hardware drivers:",
            "  Mali-450 Utgard core: unavailable in this source tree (no Utgard core/Kconfig; only the board GPU node and display/AFBC references are present). Not built-in and no .ko can be built from this checkout.",
            "  MT7668 SDIO Wi-Fi/BT: unavailable in this source tree (no MT7668 driver/Kconfig). Not built-in and no .ko can be built from this checkout.",
            "  modules.tar.gz: not produced; the requested in-tree options are built-in, and the two out-of-tree hardware drivers have no source here to package.",
            "",
            "Requested Kconfig audit (ARM64 target):",
        ]
    )
    lines.extend(f"  {symbol}: {status}" for symbol, status in statuses)
    lines.extend(
        [
            "",
            "Scope and caveats:",
            "  This confirms a successful cross-build and config/header/DTB checks, not a boot or a fix for the earlier silent hang.",
            "  The Amlogic Media FB/VOUT/HDMITX, VT/fbcon, early UART, printk timestamps, IKCONFIG and ramoops console options improve observability; they cannot guarantee HDMI output before the OSD driver initializes.",
            "  Kbuild emitted one non-fatal DTC gpios_property warning from the preserved vendor __symbols__ node; the compiled DTB is byte-for-byte identical to the verified reference FDT.",
        ]
    )

    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text("\n".join(lines) + "\n")
    print(args.report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
