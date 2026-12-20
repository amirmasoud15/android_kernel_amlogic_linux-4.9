#!/usr/bin/env python3
"""Generate a conservative P291 bring-up DTB from the board's full DTB."""

from __future__ import annotations

import argparse
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

MINIMAL_STATUS_OKAY_PATHS = {
    "/cpus",
    "/cpus/cpu@0",
    "/cpus/cpu@1",
    "/cpus/cpu@2",
    "/cpus/cpu@3",
    "/timer",
    "/xtal-clk",
    "/interrupt-controller@2c001000",
    "/psci",
    "/secmon",
    "/soc",
    "/soc/cbus@c1100000",
    "/soc/aobus@c8100000",
    "/soc/hiubus@c883c000",
    "/soc/hiubus@c883c000/clock-controller@0",
    "/soc/aobus@c8100000/serial@4c0",
    "/pinctrl@14",
    "/pinctrl@14/bank@14",
    "/pinctrl@4b0",
    "/pinctrl@4b0/bank@4b0",
    "/dwc3@c9000000",
    "/usb2phy@d0078000",
    "/usb3phy@d0078080",
    "/ethernet@0xc9410000",
    "/memory@00000000",
    "/reserved-memory",
    "/reserved-memory/hwrom@0",
    "/reserved-memory/secmon@5000000",
    "/reserved-memory/ramoops@0x07400000",
    "/reserved-memory/linux,secmon",
    "/reserved-memory/linux,secos",
    "/reserved-memory/secmon@10000000",
}

# These named nodes must be disabled when they exist.  The converter also
# disables every other compatible device node not explicitly retained above.
REQUIRED_DISABLED_PATHS = {
    "/watchdog@0xffd0f0d0",
    "/mali@d00c0000",
    "/meson-fb",
    "/vout",
    "/cvbsout",
    "/amhdmitx",
    "/ge2d",
    "/vpu",
    "/deinterlace",
    "/ion_dev",
    "/codec_mm",
    "/vdin0",
    "/vdin1",
    "/picdec",
    "/ppmgr",
    "/meson-amvideom",
    "/aocec",
    "/I2S",
    "/i2s_platform",
    "/pcm_platform",
    "/t9015",
    "/SPDIF",
    "/spdif_codec",
    "/snd_dmic",
    "/PCM",
    "/aml_sound_meson",
    "/sdio@d0070000",
    "/sd@d0072000",
    "/emmc@d0074000",
    "/mtd_nand",
    "/wifi",
    "/bt-dev",
    "/rc@c8100580",
    "/saradc",
    "/soc/cbus@c1100000/i2c@8500",
    "/soc/cbus@c1100000/i2c@87c0",
    "/soc/cbus@c1100000/i2c@87e0",
    "/soc/cbus@c1100000/i2c@8d20",
    "/spicc",
    "/spifc@c1108c80",
    "/soc/cbus@c1100000/pwm@8550",
    "/soc/cbus@c1100000/pwm@8640",
    "/soc/cbus@c1100000/pwm@86c0",
    "/soc/aobus@c8100000/pwm@550",
    "/sysled",
    "/gpioleds",
    "/dvb",
}

NODE_RE = re.compile(r"^(\s*)([^\s{};]+)\s*\{\s*$")
STATUS_RE = re.compile(r'^\s*status\s*=\s*"([^"]+)"\s*;\s*$')
PROPERTY_RE = re.compile(r"^\s*([A-Za-z0-9,._+#-]+)\s*=")


def parse_dts_nodes(lines: list[str]) -> dict[str, dict[str, object]]:
    """Return direct node properties and line positions from dtc's DTS text."""
    nodes: dict[str, dict[str, object]] = {}
    stack: list[dict[str, object]] = []
    for line_number, line in enumerate(lines):
        stripped = line.strip()
        match = NODE_RE.fullmatch(line)
        if match:
            name = match.group(2)
            parent = str(stack[-1]["path"]) if stack else ""
            path = "/" if name == "/" else f"{parent.rstrip('/')}/{name}"
            if path in nodes:
                raise ValueError(f"duplicate node path in DTS: {path}")
            node: dict[str, object] = {
                "path": path,
                "name": name,
                "open_line": line_number,
                "status_line": None,
                "status": None,
                "properties": set(),
                "first_child_line": None,
                "close_line": None,
            }
            if stack and stack[-1]["first_child_line"] is None:
                stack[-1]["first_child_line"] = line_number
            nodes[path] = node
            stack.append(node)
            continue
        if stripped == "};":
            if not stack:
                raise ValueError(f"unbalanced node close at line {line_number + 1}")
            stack[-1]["close_line"] = line_number
            stack.pop()
            continue
        if not stack or not stripped or stripped.startswith(("/*", "*", "//")):
            continue
        prop = PROPERTY_RE.match(line)
        if prop:
            properties = stack[-1]["properties"]
            assert isinstance(properties, set)
            properties.add(prop.group(1))
        status = STATUS_RE.match(line)
        if status:
            if stack[-1]["status_line"] is not None:
                raise ValueError(f"duplicate status property in {stack[-1]['path']}")
            stack[-1]["status_line"] = line_number
            stack[-1]["status"] = status.group(1)
    if stack:
        raise ValueError(f"unclosed DTS node: {stack[-1]['path']}")
    return nodes


def transform_dts(source: str) -> tuple[str, list[str], list[str]]:
    """Set an allowlist of active devices and disable all other HW nodes."""
    lines = source.splitlines()
    nodes = parse_dts_nodes(lines)
    missing_keep = sorted(MINIMAL_STATUS_OKAY_PATHS - nodes.keys())
    if missing_keep:
        raise ValueError(f"minimal DTB is missing required nodes: {', '.join(missing_keep)}")

    # Only nodes that describe devices (or already carry a status property) are
    # assigned a runtime status.  Property/group nodes under pinctrl remain data.
    changes: list[tuple[int, str, str]] = []
    insertions: list[tuple[int, str]] = []
    for path, node in nodes.items():
        properties = node["properties"]
        assert isinstance(properties, set)
        status_line = node["status_line"]
        has_driver_properties = "compatible" in properties
        if path == "/":
            continue
        if path in MINIMAL_STATUS_OKAY_PATHS:
            desired = "okay"
        elif path.startswith("/reserved-memory/"):
            # Reserved-memory children are layout, not devices.  Preserve their
            # source status and every size/range property even when their
            # corresponding media driver is disabled in this profile.
            continue
        elif has_driver_properties or status_line is not None:
            desired = "disabled"
        else:
            continue
        if status_line is not None:
            line_number = int(status_line)
            indent = re.match(r"^\s*", lines[line_number]).group(0)  # type: ignore[union-attr]
            changes.append((line_number, f'{indent}status = "{desired}";', path))
        else:
            open_line = int(node["open_line"])
            indent = re.match(r"^\s*", lines[open_line]).group(0)  # type: ignore[union-attr]
            insertions.append((open_line + 1, f'{indent}\tstatus = "{desired}";'))
            node["status"] = desired

    for line_number, replacement, _path in changes:
        lines[line_number] = replacement
    # Insert bottom-up so each saved line number still addresses the original
    # DTS source. Multiple additions after the same line preserve node order.
    by_line: dict[int, list[str]] = {}
    for line_number, addition in insertions:
        by_line.setdefault(line_number, []).append(addition)
    for line_number in sorted(by_line, reverse=True):
        lines[line_number:line_number] = by_line[line_number]

    # stdout-path must point at the live AO UART even if the input tree lacks
    # /chosen.  The inherited serial0 alias already names serial@4c0.
    nodes_after = parse_dts_nodes(lines)
    aliases = nodes_after.get("/aliases")
    if not aliases:
        raise ValueError("base DTB is missing /aliases")
    alias_line = next(
        (i for i, line in enumerate(lines) if re.match(r'^\s*serial0\s*=\s*"/soc/aobus@c8100000/serial@4c0"\s*;', line)),
        None,
    )
    if alias_line is None:
        raise ValueError("serial0 does not point to the P291 AO UART")

    chosen = nodes_after.get("/chosen")
    if chosen:
        open_line = int(chosen["open_line"])
        chosen_status_line = next(
            (i for i in range(open_line + 1, len(lines)) if lines[i].strip() == "};"),
            None,
        )
        stdout_line = next(
            (i for i in range(open_line + 1, chosen_status_line or len(lines)) if re.match(r'^\s*stdout-path\s*=', lines[i])),
            None,
        )
        if stdout_line is not None:
            indent = re.match(r"^\s*", lines[stdout_line]).group(0)  # type: ignore[union-attr]
            lines[stdout_line] = f'{indent}stdout-path = "serial0:115200n8";'
        else:
            indent = re.match(r"^\s*", lines[open_line]).group(0)  # type: ignore[union-attr]
            lines.insert(open_line + 1, f'{indent}\tstdout-path = "serial0:115200n8";')
    else:
        root = nodes_after.get("/")
        if not root:
            raise ValueError("DTS is missing its root node")
        insert_line = root["first_child_line"]
        if insert_line is None:
            insert_line = root["close_line"]
        if insert_line is None:
            raise ValueError("DTS root node has no insertion point for /chosen")
        lines[int(insert_line):int(insert_line)] = [
            "\tchosen {",
            '\t\tstdout-path = "serial0:115200n8";',
            "\t};",
            "",
        ]

    final_nodes = parse_dts_nodes(lines)
    for path in MINIMAL_STATUS_OKAY_PATHS:
        if final_nodes[path]["status"] != "okay":
            raise ValueError(f"failed to retain {path} as status=okay")
    for path in REQUIRED_DISABLED_PATHS:
        if path in final_nodes and final_nodes[path]["status"] != "disabled":
            raise ValueError(f"failed to disable requested node {path}")

    okay = sorted(path for path, node in final_nodes.items() if node["status"] == "okay")
    disabled = sorted(path for path, node in final_nodes.items() if node["status"] == "disabled")
    unexpected = sorted(set(okay) - MINIMAL_STATUS_OKAY_PATHS)
    if unexpected:
        raise ValueError(f"unexpected active nodes: {', '.join(unexpected)}")
    return "\n".join(lines) + "\n", okay, disabled


def run_dtc(command: list[str]) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(command, check=True, text=True, capture_output=True)
    except subprocess.CalledProcessError as exc:
        details = (exc.stderr or exc.stdout or "no diagnostic text").strip()
        raise SystemExit(f"dtc failed ({' '.join(command)}):\n{details}") from exc
    if result.stderr.strip():
        print(result.stderr.rstrip(), file=sys.stderr)
    return result


def generate_minimal_dtb(
    dtc: pathlib.Path,
    source_dtb: pathlib.Path,
    output_dtb: pathlib.Path,
) -> tuple[list[str], list[str]]:
    dtc = dtc.resolve()
    source_dtb = source_dtb.resolve()
    output_dtb = output_dtb.resolve()
    if not dtc.is_file() or not source_dtb.is_file():
        raise FileNotFoundError("dtc executable or input P291 DTB does not exist")

    decompiled = run_dtc(
        [str(dtc), "-I", "dtb", "-O", "dts", str(source_dtb)]
    ).stdout
    minimal_dts, okay, disabled = transform_dts(decompiled)
    output_dtb.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="p291-minimal-dtb-") as temp_dir:
        temp = pathlib.Path(temp_dir)
        source = temp / "gxlx2_p291_2g-minimal.dts"
        compiled = temp / "gxlx2_p291_2g-minimal.dtb"
        source.write_text(minimal_dts)
        run_dtc(
            [str(dtc), "-I", "dts", "-O", "dtb", "-o", str(compiled), str(source)]
        )
        shutil.copyfile(compiled, output_dtb)
    return okay, disabled


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dtc", required=True, type=pathlib.Path)
    parser.add_argument("--input-dtb", required=True, type=pathlib.Path)
    parser.add_argument("--output-dtb", required=True, type=pathlib.Path)
    args = parser.parse_args()
    okay, disabled = generate_minimal_dtb(args.dtc, args.input_dtb, args.output_dtb)
    print(f"Generated {args.output_dtb}")
    print(f"status=okay: {len(okay)} node paths")
    print(f"status=disabled: {len(disabled)} node paths")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
