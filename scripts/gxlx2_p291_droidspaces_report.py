#!/usr/bin/env python3
"""Validate the P291 Android 10 / Droidspaces ARM64 build and report it."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import pathlib
import struct
import subprocess
import sys

from gxlx2_p291_minimal_dtb import (
    MINIMAL_STATUS_OKAY_PATHS,
    REQUIRED_DISABLED_PATHS,
)

EXPECTED_GCC_VERSION = "7.5.0"
EXPECTED_TOOLCHAIN_COMMIT = "d3a48c60798ff4bcb3c8c13db9b282c25979141f"
EXPECTED_KERNEL_RELEASE = "4.9.337"
EXPECTED_TEXT_OFFSET = 0x01080000
EXPECTED_IMAGE_FLAGS = 0xA
EXPECTED_USABLE_MEMORY = (0x00100000, 0x7FF00000)
EXPECTED_RAMOOPS_REGION = (0x07400000, 0x00100000)

REQUIRED_Y_SYMBOLS = [
    "NAMESPACES",
    "USER_NS",
    "PID_NS",
    "NET_NS",
    "OVERLAY_FS",
    "VETH",
    "BRIDGE",
    "CGROUP_PIDS",
    "ANDROID_BINDER_IPC",
    "ASHMEM",
    "STMMAC_ETH",
    "DWMAC_MESON",
    "REALTEK_PHY",
    "BLK_DEV_INITRD",
    "RD_GZIP",
    "USB_STORAGE",
    "BLK_DEV_SD",
    "VFAT_FS",
    "AMLOGIC_SERIAL_MESON_CONSOLE",
    "FB",
    "FB_SIMPLE",
    "USB",
    "USB_DWC2",
    "USB_DWC3",
    "AMLOGIC_MEDIA_FB",
    "AMLOGIC_MEDIA_FB_OSD_SYNC_FENCE",
    "AMLOGIC_MEDIA_FB_OSD_VSYNC_RDMA",
    "AMLOGIC_MEDIA_FB_OSD2_ENABLE",
    "AMLOGIC_MEDIA_FB_OSD2_CURSOR",
    "AMLOGIC_SEC",
    "AMLOGIC_DEBUG_LOCKUP",
    "ARM64_VA_BITS_39",
]

FIXED_NO_MAP_REGIONS = {
    "/reserved-memory/hwrom@0": (0x00000000, 0x01000000),
    "/reserved-memory/secmon@5000000": (0x05000000, 0x00300000),
    "/reserved-memory/linux,secos": (0x05300000, 0x02000000),
    "/reserved-memory/secmon@10000000": (0x10000000, 0x00200000),
}

SEC_MON_LINK_USERS = [
    "AMLOGIC_CPU_INFO",
    "AMLOGIC_AUDIO_INFO",
    "DOLBY_FW",
    "AMLOGIC_EFUSE",
    "AMLOGIC_SOC_INFO",
    "AMLOGIC_TEE",
]

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 1
FDT_END_NODE = 2
FDT_PROP = 3
FDT_NOP = 4
FDT_END = 9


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


def align4(value: int) -> int:
    return (value + 3) & ~3


def parse_fdt(blob: bytes) -> dict[str, dict[str, bytes]]:
    """Decode a flattened device tree's node/property structure."""
    if len(blob) < 40:
        raise SystemExit("target DTB is shorter than its FDT header")
    (
        magic,
        total_size,
        struct_offset,
        strings_offset,
        _reserve_offset,
        version,
        _last_compatible,
        _boot_cpuid,
        strings_size,
        struct_size,
    ) = struct.unpack_from(">10I", blob)
    if magic != FDT_MAGIC:
        raise SystemExit(f"invalid FDT magic: 0x{magic:08x}")
    if total_size != len(blob):
        raise SystemExit(
            f"FDT totalsize ({total_size}) does not match file length ({len(blob)})"
        )
    if version < 16:
        raise SystemExit(f"unsupported old FDT version {version}")
    struct_end = struct_offset + struct_size
    strings_end = strings_offset + strings_size
    if struct_offset < 40 or struct_end > len(blob) or strings_end > len(blob):
        raise SystemExit("FDT structure or strings block is outside the DTB")
    strings = blob[strings_offset:strings_end]
    nodes: dict[str, dict[str, bytes]] = {}
    stack: list[str] = []
    offset = struct_offset

    def string_at(string_offset: int) -> str:
        if string_offset >= len(strings):
            raise SystemExit("FDT property name offset is outside the strings block")
        end = strings.find(b"\0", string_offset)
        if end < 0:
            raise SystemExit("unterminated FDT property name")
        return strings[string_offset:end].decode("ascii", errors="strict")

    while offset + 4 <= struct_end:
        token = struct.unpack_from(">I", blob, offset)[0]
        offset += 4
        if token == FDT_BEGIN_NODE:
            end = blob.find(b"\0", offset, struct_end)
            if end < 0:
                raise SystemExit("unterminated FDT node name")
            name = blob[offset:end].decode("utf-8", errors="replace")
            offset = align4(end + 1)
            parent = stack[-1] if stack else ""
            path = "/" if not parent else f"{parent.rstrip('/')}/{name}"
            if path in nodes:
                raise SystemExit(f"duplicate FDT node path: {path}")
            nodes[path] = {}
            stack.append(path)
        elif token == FDT_END_NODE:
            if not stack:
                raise SystemExit("unbalanced FDT_END_NODE")
            stack.pop()
        elif token == FDT_PROP:
            if not stack or offset + 8 > struct_end:
                raise SystemExit("malformed FDT property token")
            length, name_offset = struct.unpack_from(">II", blob, offset)
            offset += 8
            end = offset + length
            if end > struct_end:
                raise SystemExit("FDT property data is outside the structure block")
            name = string_at(name_offset)
            if name in nodes[stack[-1]]:
                raise SystemExit(f"duplicate FDT property {name} in {stack[-1]}")
            nodes[stack[-1]][name] = blob[offset:end]
            offset = align4(end)
        elif token == FDT_NOP:
            continue
        elif token == FDT_END:
            if stack:
                raise SystemExit("FDT ended before all nodes were closed")
            return nodes
        else:
            raise SystemExit(f"unknown FDT structure token {token} at {offset - 4}")
    raise SystemExit("FDT structure has no FDT_END token")


def cells(node: dict[str, bytes], property_name: str, path: str) -> tuple[int, ...]:
    raw = node.get(property_name)
    if raw is None or len(raw) == 0 or len(raw) % 4:
        raise SystemExit(f"{path}: missing or malformed {property_name} property")
    return struct.unpack(f">{len(raw) // 4}I", raw)


def string_list(node: dict[str, bytes], property_name: str, path: str) -> list[str]:
    raw = node.get(property_name)
    if raw is None or not raw or raw[-1] != 0:
        raise SystemExit(f"{path}: missing or malformed {property_name} string list")
    return [part.decode("utf-8", errors="replace") for part in raw[:-1].split(b"\0")]


def single_string(node: dict[str, bytes], property_name: str, path: str) -> str:
    values = string_list(node, property_name, path)
    if len(values) != 1:
        raise SystemExit(f"{path}: expected one string in {property_name}")
    return values[0]


def require_node(nodes: dict[str, dict[str, bytes]], path: str) -> dict[str, bytes]:
    try:
        return nodes[path]
    except KeyError as exc:
        raise SystemExit(f"DTB is missing required node {path}") from exc


def verify_stdout_uart(nodes: dict[str, dict[str, bytes]]) -> str:
    chosen_path = "/chosen"
    chosen = require_node(nodes, chosen_path)
    stdout_path = single_string(chosen, "stdout-path", chosen_path)
    if stdout_path != "serial0:115200n8":
        raise SystemExit(f"unexpected /chosen/stdout-path: {stdout_path!r}")
    aliases = require_node(nodes, "/aliases")
    uart_path = single_string(aliases, "serial0", "/aliases")
    expected_uart = "/soc/aobus@c8100000/serial@4c0"
    if uart_path != expected_uart:
        raise SystemExit(f"serial0 alias points to {uart_path!r}, not AO UART {expected_uart}")
    uart = require_node(nodes, uart_path)
    if single_string(uart, "status", uart_path) != "okay":
        raise SystemExit("the AO UART used for stdout is not status=okay")
    return stdout_path


def verify_dtb(dtb: bytes) -> tuple[list[str], tuple[int, int], tuple[int, int]]:
    nodes = parse_fdt(dtb)
    root = require_node(nodes, "/")
    if single_string(root, "amlogic-dt-id", "/") != "gxlx2_p291_2g":
        raise SystemExit("DTB does not identify board gxlx2_p291_2g")

    memory_path = "/memory@00000000"
    memory = require_node(nodes, memory_path)
    usable = cells(memory, "linux,usable-memory", memory_path)
    if usable != EXPECTED_USABLE_MEMORY:
        raise SystemExit(
            "unexpected linux,usable-memory: "
            f"{usable!r}, expected {EXPECTED_USABLE_MEMORY!r}"
        )

    fixed_ranges: list[tuple[int, int, str]] = []
    for path, expected in FIXED_NO_MAP_REGIONS.items():
        node = require_node(nodes, path)
        reg = cells(node, "reg", path)
        if reg != expected:
            raise SystemExit(f"{path}: unexpected reg {reg!r}; expected {expected!r}")
        if "no-map" not in node or node["no-map"]:
            raise SystemExit(f"{path}: expected an empty no-map property")
        status = node.get("status")
        if status is not None and status.rstrip(b"\0") != b"okay":
            raise SystemExit(f"{path}: fixed no-map reservation is disabled")
        base, size = reg
        fixed_ranges.append((base, base + size, path))

    fixed_ranges.sort()
    for previous, current in zip(fixed_ranges, fixed_ranges[1:]):
        if previous[1] > current[0]:
            raise SystemExit(
                f"overlapping fixed reservations: {previous[2]} and {current[2]}"
            )

    secmon_path = "/reserved-memory/linux,secmon"
    secmon = require_node(nodes, secmon_path)
    if "reusable" not in secmon or secmon["reusable"]:
        raise SystemExit(f"{secmon_path}: expected reusable CMA reservation")
    if "no-map" in secmon:
        raise SystemExit(f"{secmon_path}: no-map is incompatible with its reusable CMA pool")
    if cells(secmon, "size", secmon_path) != (0x00400000,):
        raise SystemExit(f"{secmon_path}: unexpected CMA pool size")
    if cells(secmon, "alignment", secmon_path) != (0x00400000,):
        raise SystemExit(f"{secmon_path}: unexpected CMA pool alignment")
    if cells(secmon, "alloc-ranges", secmon_path) != (0x10400000, 0x00400000):
        raise SystemExit(f"{secmon_path}: CMA pool overlaps fixed no-map memory")

    ramoops_path = "/reserved-memory/ramoops@0x07400000"
    ramoops = require_node(nodes, ramoops_path)
    if "ramoops" not in string_list(ramoops, "compatible", ramoops_path):
        raise SystemExit(f"{ramoops_path}: expected ramoops compatible")
    if cells(ramoops, "reg", ramoops_path) != EXPECTED_RAMOOPS_REGION:
        raise SystemExit(f"{ramoops_path}: unexpected persistent-console range")
    ramoops_status = ramoops.get("status")
    if ramoops_status is not None and ramoops_status.rstrip(b"\0") != b"okay":
        raise SystemExit(f"{ramoops_path}: ramoops must remain enabled")

    watchdog_path = "/watchdog@0xffd0f0d0"
    watchdog = require_node(nodes, watchdog_path)
    if single_string(watchdog, "status", watchdog_path) != "disabled":
        raise SystemExit("the P291 watchdog DT node is not disabled")

    ethernet_path = "/ethernet@0xc9410000"
    ethernet = require_node(nodes, ethernet_path)
    if cells(ethernet, "internal_phy", ethernet_path) != (1,):
        raise SystemExit("P291 Ethernet is no longer configured for its internal PHY")
    pinctrl_names = string_list(ethernet, "pinctrl-names", ethernet_path)
    if "internal_eth_pins" not in pinctrl_names:
        raise SystemExit("Ethernet lacks the internal_eth_pins state required by the driver")
    if "pinctrl-0" not in ethernet or len(ethernet["pinctrl-0"]) < 4:
        raise SystemExit("Ethernet internal pinctrl state has no valid pin group")

    return pinctrl_names, usable, (0x10400000, 0x00400000)


def verify_memory_layout(full_dtb: bytes, minimal_dtb: bytes) -> None:
    """Require an identical memory node/reservation subtree and semantics."""
    full_nodes = parse_fdt(full_dtb)
    minimal_nodes = parse_fdt(minimal_dtb)
    memory_paths = {
        path for path in full_nodes
        if path == "/"
        or path == "/memory@00000000"
        or path == "/reserved-memory"
        or path.startswith("/reserved-memory/")
    }
    minimal_paths = {
        path for path in minimal_nodes
        if path == "/"
        or path == "/memory@00000000"
        or path == "/reserved-memory"
        or path.startswith("/reserved-memory/")
    }
    if memory_paths != minimal_paths:
        missing = sorted(memory_paths - minimal_paths)
        extra = sorted(minimal_paths - memory_paths)
        raise SystemExit(
            f"minimal DTB changes the root/memory/reserved-memory node set: missing={missing}, extra={extra}"
        )

    for path in sorted(memory_paths):
        original = full_nodes[path]
        minimal = minimal_nodes[path]
        property_names = (set(original) | set(minimal)) - {"status"}
        for name in sorted(property_names):
            if original.get(name) != minimal.get(name):
                raise SystemExit(
                    f"minimal DTB changes {path}:{name}; RAM/reserved-memory layout must be identical"
                )

        original_status = original.get("status")
        minimal_status = minimal.get("status")

        def is_available(value: bytes | None, node_path: str) -> bool:
            if value is None or value.rstrip(b"\0") in (b"okay", b"ok"):
                return True
            if value.rstrip(b"\0") == b"disabled":
                return False
            raise SystemExit(f"{node_path}: unsupported reserved-memory status {value!r}")

        if is_available(original_status, path) != is_available(minimal_status, path):
            raise SystemExit(
                f"minimal DTB changes whether {path} reserves memory; preserve source status"
            )


def verify_minimal_dtb(
    dtb: bytes, full_dtb: bytes
) -> tuple[list[str], list[str]]:
    verify_dtb(dtb)
    verify_memory_layout(full_dtb, dtb)
    nodes = parse_fdt(dtb)
    verify_stdout_uart(nodes)
    for path in MINIMAL_STATUS_OKAY_PATHS:
        node = require_node(nodes, path)
        if single_string(node, "status", path) != "okay":
            raise SystemExit(f"minimal DTB: {path} must have status=okay")

    for path, node in nodes.items():
        status = node.get("status")
        if status is not None:
            value = single_string(node, "status", path)
            if value not in ("okay", "disabled"):
                raise SystemExit(f"minimal DTB: unsupported status={value!r} in {path}")
            if (
                value == "okay"
                and path not in MINIMAL_STATUS_OKAY_PATHS
                and not path.startswith("/reserved-memory/")
            ):
                raise SystemExit(f"minimal DTB: unexpected active node {path}")
        if path.startswith("/reserved-memory/"):
            # These nodes describe RAM reservations, not probeable hardware.
            # Their paths, properties, and availability were compared to the
            # full DTB above and must remain untouched.
            continue
        if path != "/" and "compatible" in node:
            expected = "okay" if path in MINIMAL_STATUS_OKAY_PATHS else "disabled"
            if status is None or single_string(node, "status", path) != expected:
                raise SystemExit(
                    f"minimal DTB: device node {path} must have status={expected}"
                )

    for path in REQUIRED_DISABLED_PATHS:
        if path in nodes and single_string(nodes[path], "status", path) != "disabled":
            raise SystemExit(f"minimal DTB: non-essential node {path} is not disabled")

    cpus_path = "/cpus"
    cpus = require_node(nodes, cpus_path)
    cpu_paths = [f"{cpus_path}/cpu@{index}" for index in range(4)]
    for index, path in enumerate(cpu_paths):
        cpu = require_node(nodes, path)
        if "arm,cortex-a53" not in string_list(cpu, "compatible", path):
            raise SystemExit(f"minimal DTB: {path} is not a Cortex-A53")
        if cells(cpu, "reg", path) != (index,):
            raise SystemExit(f"minimal DTB: unexpected CPU register id in {path}")
        if single_string(cpu, "enable-method", path) != "psci":
            raise SystemExit(f"minimal DTB: {path} does not use PSCI")
    if single_string(require_node(nodes, "/psci"), "method", "/psci") != "smc":
        raise SystemExit("minimal DTB: PSCI method must be smc")
    gic_path = "/interrupt-controller@2c001000"
    gic = require_node(nodes, gic_path)
    if "interrupt-controller" not in gic or gic["interrupt-controller"]:
        raise SystemExit("minimal DTB: GIC interrupt-controller property is missing")

    okay = sorted(
        path for path, node in nodes.items()
        if node.get("status") == b"okay\0"
    )
    disabled = sorted(
        path for path, node in nodes.items()
        if node.get("status") == b"disabled\0"
    )
    return okay, disabled


def require_value(config: dict[str, str], symbol: str, expected: str) -> None:
    actual = config.get(symbol, "unset")
    if actual != expected:
        raise SystemExit(
            f"CONFIG_{symbol} is {actual!r}; expected {expected!r}"
        )


def verify_config(config: dict[str, str]) -> list[tuple[str, str]]:
    for symbol in REQUIRED_Y_SYMBOLS:
        require_value(config, symbol, "y")
    require_value(config, "PANIC_TIMEOUT", "0")
    require_value(config, "ARM64_VA_BITS", "39")
    require_value(config, "AMLOGIC_WDT_MESON", "y")
    if config.get("AMLOGIC_WDT_MESON_V3", "n") not in ("n", "unset"):
        raise SystemExit("CONFIG_AMLOGIC_WDT_MESON_V3 must be disabled")
    for symbol in SEC_MON_LINK_USERS:
        require_value(config, symbol, "y")

    audit_symbols = [
        *REQUIRED_Y_SYMBOLS,
        "ARM64_VA_BITS",
        "AMLOGIC_WDT_MESON_V3",
        "AMLOGIC_MEDIA_FB_EXT",
        "MESON_GXBB_WATCHDOG",
        "AMLOGIC_WDT_MESON",
        *SEC_MON_LINK_USERS,
        "AMLOGIC_INTERNAL_PHY",
        "AMLOGIC_ETH_PRIVE",
        "PANIC_TIMEOUT",
        "ARCH_MESON",
        "USB_DWC2_HOST",
        "USB_DWC2_DUAL_ROLE",
    ]
    return [(symbol, config.get(symbol, "n")) for symbol in audit_symbols]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--build-dir", required=True, type=pathlib.Path)
    parser.add_argument("--report", required=True, type=pathlib.Path)
    parser.add_argument("--compiler", required=True, help="AArch64 GCC executable")
    parser.add_argument("--minimal-dtb", type=pathlib.Path)
    parser.add_argument("--source-root", type=pathlib.Path, default=pathlib.Path.cwd())
    args = parser.parse_args()

    build = args.build_dir.resolve()
    source = args.source_root.resolve()
    image_path = build / "arch/arm64/boot/Image"
    dtb_path = build / "arch/arm64/boot/dts/amlogic/gxlx2_p291_2g.dtb"
    minimal_dtb_path = args.minimal_dtb.resolve() if args.minimal_dtb else (
        build / "arch/arm64/boot/dts/amlogic/gxlx2_p291_2g-minimal.dtb"
    )
    config_path = build / ".config"
    release_path = build / "include/config/kernel.release"
    for path in (image_path, dtb_path, minimal_dtb_path, config_path, release_path):
        if not path.is_file() or not path.stat().st_size:
            raise SystemExit(f"missing or empty build output: {path}")

    image = image_path.read_bytes()
    dtb = dtb_path.read_bytes()
    minimal_dtb = minimal_dtb_path.read_bytes()
    config = parse_config(config_path)
    if image.startswith(b"\x1f\x8b"):
        raise SystemExit("Image is gzip-compressed; expected a raw ARM64 Image")
    if len(image) < 64:
        raise SystemExit("Image is too short to contain an ARM64 Image header")

    code0 = struct.unpack_from("<I", image, 0)[0]
    text_offset, image_size, flags = struct.unpack_from("<QQQ", image, 8)
    magic = image[56:60]
    magic_word = struct.unpack_from("<I", image, 56)[0]
    if magic != b"ARM\x64" or magic_word != 0x644D5241:
        raise SystemExit("Image header magic is not the ARM64 'ARM\\x64' magic")
    if code0 == 0:
        raise SystemExit("Image header code0 is unexpectedly zero")
    if text_offset != EXPECTED_TEXT_OFFSET:
        raise SystemExit(f"unexpected Image text_offset: 0x{text_offset:x}")
    if image_size < len(image):
        raise SystemExit("ARM64 Image header image_size is smaller than the file")
    if flags != EXPECTED_IMAGE_FLAGS:
        raise SystemExit(f"unexpected ARM64 Image flags: 0x{flags:x}")

    pinctrl_names, usable_memory, secmon_pool = verify_dtb(dtb)
    minimal_okay_paths, minimal_disabled_paths = verify_minimal_dtb(minimal_dtb, dtb)
    config_audit = verify_config(config)

    compiler = pathlib.Path(args.compiler)
    gcc_version = run_text([str(compiler), "-dumpfullversion", "-dumpversion"])
    gcc_banner = run_text([str(compiler), "--version"]).splitlines()[0]
    if gcc_version != EXPECTED_GCC_VERSION or "Linaro GCC 7.5" not in gcc_banner:
        raise SystemExit(f"unexpected AArch64 compiler: {gcc_banner}")
    kernel_release = release_path.read_text().strip()
    if kernel_release != EXPECTED_KERNEL_RELEASE:
        raise SystemExit(f"unexpected kernel release: {kernel_release}")

    usable_base, usable_size = usable_memory
    usable_end = usable_base + usable_size
    kernel_base = 0x00800000
    kernel_addr = kernel_base + text_offset
    kernel_end = kernel_addr + image_size
    initrd_addr = 0x09000000
    initrd_max_size = 0x06000000
    dtb_addr = 0x0F000000
    dtb_size = struct.unpack_from(">I", dtb, 4)[0]
    dtb_end = dtb_addr + dtb_size
    minimal_dtb_size = struct.unpack_from(">I", minimal_dtb, 4)[0]
    if dtb_size != len(dtb) or dtb_size >= 0x200000:
        raise SystemExit("target DTB size is invalid or exceeds the ARM64 2 MiB limit")
    if minimal_dtb_size != len(minimal_dtb) or minimal_dtb_size >= 0x200000:
        raise SystemExit("minimal DTB size is invalid or exceeds the ARM64 2 MiB limit")
    if not (usable_base <= kernel_addr < kernel_end <= usable_end):
        raise SystemExit("selected kernel range is outside linux,usable-memory")
    if kernel_base % 0x200000 or kernel_end >= 0x05000000:
        raise SystemExit("kernel Image overlaps the fixed 0x05000000 secure reservation")
    if initrd_addr + initrd_max_size != dtb_addr:
        raise SystemExit("initrd/DTB placement assumptions changed")
    if not (usable_base <= initrd_addr < dtb_addr < dtb_end <= usable_end):
        raise SystemExit("initrd or DTB is outside target usable RAM")
    if dtb_end > 0x10000000:
        raise SystemExit("DTB overlaps the fixed secmon@10000000 no-map reservation")

    compiler_short = gcc_banner.strip()
    timestamp = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    config_lines = [f"  CONFIG_{symbol}={value}" for symbol, value in config_audit]
    no_map_lines = []
    for path, (base, size) in FIXED_NO_MAP_REGIONS.items():
        no_map_lines.append(
            f"  {path}: 0x{base:08x}-0x{base + size:08x} (exclusive end), no-map"
        )
    minimal_okay_lines = [f"  {path}" for path in minimal_okay_paths]
    minimal_disabled_lines = [f"  {path}" for path in minimal_disabled_paths]

    lines = [
        "ARM64 GXLX2 P291 / MBH-M302A Android 10 + Droidspaces build report",
        "======================================================================",
        f"Build date (UTC): {timestamp}",
        f"Source root: {source}",
        f"Kernel release: {kernel_release}",
        "Target: MBH-M302A / Meson GXLX2 P291 / S905L3b, 2 GiB RAM",
        "Use case: Android 10 / LineageOS 17.1 plus Droidspaces container support",
        "Build result: PASS — raw ARM64 Image, full P291 DTB, and minimal bring-up DTB validated.",
        "Boot format: raw Image + raw DTB for U-Boot booti; this is not an Android boot.img.",
        f"Compiler: {compiler_short}",
        f"Compiler version: {gcc_version}",
        f"Toolchain source: pinned Linaro GCC 7.5-2019.12 repository commit {EXPECTED_TOOLCHAIN_COMMIT}",
        "",
        "ARM64 Image header (little-endian fields):",
        f"  File: {image_path.name} ({len(image)} bytes; uncompressed)",
        f"  SHA-256: {sha256(image)}",
        f"  code0: 0x{code0:08x}",
        f"  magic: {magic!r} (ARM\\x64; 0x{magic_word:08x})",
        f"  text_offset: 0x{text_offset:016x}",
        f"  image_size: 0x{image_size:016x} ({image_size} bytes)",
        f"  flags: 0x{flags:016x}",
        "",
        "Target DTB:",
        f"  File: {dtb_path.name} ({dtb_size} bytes)",
        f"  SHA-256: {sha256(dtb)}",
        "  Board ID: gxlx2_p291_2g",
        "",
        "Minimal bring-up DTB:",
        f"  File: {minimal_dtb_path.name} ({minimal_dtb_size} bytes)",
        f"  SHA-256: {sha256(minimal_dtb)}",
        "  /chosen/stdout-path: serial0:115200n8 -> /soc/aobus@c8100000/serial@4c0",
        "  All 4 Cortex-A53 cores and PSCI method=smc verified; Ethernet internal_phy=1 and internal_eth_pins verified.",
        f"  Explicit status=okay nodes ({len(minimal_okay_paths)}):",
        *minimal_okay_lines,
        f"  Explicit status=disabled nodes ({len(minimal_disabled_paths)}):",
        *minimal_disabled_lines,
        "  The minimal profile disables all other compatible hardware devices but preserves every reserved-memory node, property, range, and reservation state from the full DTB; it is a bring-up aid, not a guarantee of boot or /init on hardware.",
        "  Literal /vout2, /sound, and /ts nodes are absent from the source DTB; corresponding existing display/audio/DVB devices are disabled where present.",
        "",
        "Full and minimal DTBs preserve the same board memory map:",
        f"  linux,usable-memory: base 0x{usable_base:08x}, size 0x{usable_size:08x}, end 0x{usable_end:08x} (exclusive)",
        "  Fixed firmware/secure no-map reservations:",
        *no_map_lines,
        "  ramoops: 0x07400000-0x07500000 (exclusive end), status=okay in minimal DTB.",
        f"  Amlogic secmon CMA: reusable 4 MiB at allocation range 0x{secmon_pool[0]:08x}-0x{secmon_pool[0] + secmon_pool[1]:08x}; kept outside the fixed 0x10000000 no-map region.",
        "  The complete /reserved-memory subtree is compared across both DTBs; all non-status properties are identical and each reservation remains equally available to the kernel.",
        "  linux,secos is active and no-map (0x05300000-0x07300000).",
        "  The fixed reservations were cross-checked against the M302A/S905L3b reference FDT; the output intentionally differs from the old byte-identical Android DTB.",
        "",
        "Recommended U-Boot placement for 2 GiB RAM (not hardware-tested):",
        f"  Kernel Image: 0x{kernel_addr:08x}-0x{kernel_end:08x} (exclusive end; 2 MiB-aligned base 0x{kernel_base:08x} + text_offset)",
        f"  Optional initrd: 0x{initrd_addr:08x}, maximum 0x{initrd_max_size:08x} bytes (96 MiB)",
        f"  DTB (choose full or minimal): 0x{dtb_addr:08x}-0x{dtb_end:08x} (full DTB exclusive end; minimal DTB is also below the 2 MiB limit)",
        "  Example without initrd: booti 0x01880000 - 0x0f000000",
        "  With an initrd, load it at 0x09000000 (<= 96 MiB) and pass its exact size to booti.",
        "",
        "Watchdog and display/USB configuration:",
        f"  CONFIG_PANIC_TIMEOUT=0",
        f"  CONFIG_AMLOGIC_DEBUG_LOCKUP={config.get('AMLOGIC_DEBUG_LOCKUP', 'n')} (enabled; its debugfs lockup handlers directly reference aml_wdt_disable_dbg)",
        f"  CONFIG_AMLOGIC_WDT_MESON={config.get('AMLOGIC_WDT_MESON', 'n')} (kept built for that link dependency; the disabled P291 watchdog DT node prevents probe)",
        f"  CONFIG_AMLOGIC_WDT_MESON_V3={config.get('AMLOGIC_WDT_MESON_V3', 'n')} (disabled)",
        f"  CONFIG_MESON_GXBB_WATCHDOG={config.get('MESON_GXBB_WATCHDOG', 'n')} (reported; not forced on)",
        "  DT node /watchdog@0xffd0f0d0 has status=\"disabled\"; it will not probe from this tree.",
        "  The disabled node also means the driver's reboot notifier is not registered. CI cannot tell whether board firmware leaves the hardware watchdog running, so hardware reboot/panic behavior still needs a board test.",
        "  FB_SIMPLE and the in-tree Amlogic Media FB/OSD symbols are enabled; the legacy vendor OSD driver still needs a compatible userspace/display stack to present HDMI output.",
        "  CONFIG_AMLOGIC_MEDIA_FB_EXT is intentionally disabled: its legacy osd_ext source requires drivers/staging/android/sw_sync.h and sync.h, which are absent from this source tree. The primary OSD and its in-tree sync-fence support remain enabled.",
        "  USB_DWC2 and USB_DWC3 are built in. The full DTB keeps its original USB layout; the minimal DTB keeps DWC3 and its USB2/USB3 PHYs.",
        "",
        "Ethernet:",
        "  The P291 DT remains configured for internal_phy=1 and AMLOGIC_ETH_PRIVE.",
        f"  pinctrl-names: {', '.join(pinctrl_names)}; the internal state now resolves to the existing GXL Ethernet pin group.",
        "  This corrects the previous mismatch where the driver requested internal_eth_pins but the DT exposed only external_eth_pins.",
        "  Link negotiation and PHY operation were not tested on a physical MBH-M302A.",
        "",
        "AMLOGIC_SEC assessment:",
        "  CONFIG_AMLOGIC_SEC remains =y. Disabling it is unsafe in this defconfig: its secmon object exports helpers referenced by built-in CONFIG_AMLOGIC_CPU_INFO, CONFIG_AMLOGIC_AUDIO_INFO, CONFIG_DOLBY_FW, CONFIG_AMLOGIC_EFUSE, CONFIG_AMLOGIC_SOC_INFO and CONFIG_AMLOGIC_TEE, and by CMA/ARM64 fault-dump hooks. The tree has no stubs or Kconfig dependencies that make those call sites disappear together.",
        "  ARM64_VA_BITS remains 39 (4 KiB pages), matching the existing Android ARM64 layout.",
        "",
        "Requested Kconfig audit:",
        *config_lines,
        "",
        "Limitations:",
        "  CI confirms a successful cross-build, Image header, DTB memory reservations and requested Kconfig values; it does not prove that the kernel boots on physical hardware.",
        "  No Android boot.img, ramdisk, proprietary Mali-450 Utgard driver, or out-of-tree MT7668 module is produced by this build.",
        "  Raw Image/DTB boot commands and memory placement should be verified against the board bootloader before deployment.",
    ]

    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text("\n".join(lines) + "\n")
    print(args.report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
