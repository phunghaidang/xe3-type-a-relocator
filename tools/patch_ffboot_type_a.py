#!/usr/bin/env python3
"""
Fujifilm Project (FFP) — X-E3 Type B -> Type A SD-Boot Loader Relocator.

Relocates the 8 verified Type-B-specific uint32 words in upstream `ffboot.bin`
(71,680 B, SHA-256 da43102689e3...) to their exact X-E3 Type A (Payload 1 /
FWUP0014.img1.bin) values verified from the master partition table
(0x00120100..0x00120264) and ARM32 symbol matching (tools/symbol_matcher.py).

Zero-Flash: produces a RAM-only SD boot stage-2 loader; never writes SPI NOR.
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path
from typing import Any

# --- CONFIG / CONSTANTS -------------------------------------------------------
CONFIG: dict[str, Any] = {
    "EXPECTED_SRC_SIZE_BYTES": 71680,
    "EXPECTED_SRC_SHA256": "da43102689e3c8c5193ff3785cddb6949ccd1d0921a95ddc024ad59dfeb632db",
    # (offset, expected_type_b_u32, target_type_a_u32, description)
    "TYPE_A_PATCHES": (
        # Stage 1 (copied to 0x00020800) hook table for Section 1 (0x00b51000)
        (0x00C18, 0x00D028E0, 0x00D02800, "Stage1 hook2 VA (0x00d028e0 -> 0x00d02800, HIGH)"),
        (0x00C1C, 0xEBFFEB2C, 0xEBFFEB2D, "Stage1 hook2 expected original insn at 0x00d02800"),
        (0x00C20, 0xEBCC77C8, 0xEBCC7800, "Stage1 hook2 relocated BL 0x00020808 from 0x00d02800"),
        (0x00C28, 0x00CFD598, 0x00CFD4BC, "Stage1 hook2 original callee (delta -0xdc, HIGH)"),
        # Stage 2 (0x10000) literal pool & 8-entry RAM layout table (img1 0x120100..0x120264)
        (0x10414, 0x00D028E3, 0x00D02803, "Stage2 hook_d028e0 + 3 (delta -0xe0)"),
        (0x10418, 0x00D028E0, 0x00D02800, "Stage2 hook_d028e0 (delta -0xe0)"),
        (0x116F4, 0x00D028E0, 0x00D02800, "Stage2 config hook_d028e0 (delta -0xe0)"),
        (0x11730, 0x006EE000, 0x006E8000, "Entry 4 sec2_01417000 unpacked size (img1 0x120174)"),
        (0x11738, 0x023D9000, 0x024E2000, "Entry 5 OSD/UI base VA (img1 0x120220)"),
        (0x11744, 0x02995000, 0x02A9E000, "Entry 6 aux table base VA (img1 0x120244)"),
        (0x11750, 0x0299C000, 0x02AA5000, "Entry 7 Wi-Fi/Net base VA (img1 0x12025c)"),
        (0x11754, 0x00314000, 0x00238000, "Entry 7 Wi-Fi/Net size (img1 0x120260)"),
    ),
    "FORBIDDEN_TRACKED_ROOTS": (
        "core",
        "cameras",
        "tools",
        "tests",
        "docs",
        "scripts",
        ".agents",
    ),
}
# ------------------------------------------------------------------------------


def _is_forbidden_output(out_path: Path, repo_root: Path) -> bool:
    resolved = out_path.resolve()
    root_resolved = repo_root.resolve()
    for name in CONFIG["FORBIDDEN_TRACKED_ROOTS"]:
        sub = (root_resolved / name).resolve()
        try:
            resolved.relative_to(sub)
            return True
        except ValueError:
            continue
    return False


def build_type_a_ffboot(src_path: Path, out_path: Path) -> tuple[str, int]:
    """Validate upstream Type B ffboot.bin and emit relocated Type A ffboot.bin."""
    repo_root = Path(__file__).resolve().parent.parent
    if _is_forbidden_output(out_path, repo_root):
        raise PermissionError(f"Refusing to write binary inside Git-tracked dir: {out_path}")

    raw = src_path.read_bytes()
    if len(raw) != CONFIG["EXPECTED_SRC_SIZE_BYTES"]:
        raise ValueError(
            f"Unexpected ffboot.bin size: {len(raw)} != {CONFIG['EXPECTED_SRC_SIZE_BYTES']}"
        )

    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != CONFIG["EXPECTED_SRC_SHA256"]:
        raise ValueError(
            f"Unexpected ffboot.bin SHA-256: {actual_sha} != {CONFIG['EXPECTED_SRC_SHA256']}"
        )

    buf = bytearray(raw)
    for offset, expected_old, new_val, desc in CONFIG["TYPE_A_PATCHES"]:
        current = struct.unpack_from("<I", buf, offset)[0]
        if current != expected_old:
            raise ValueError(
                f"Mismatch at 0x{offset:05x} ({desc}): expected 0x{expected_old:08x}, got 0x{current:08x}"
            )
        struct.pack_into("<I", buf, offset, new_val)

    out_bytes = bytes(buf)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out_bytes)
    return hashlib.sha256(out_bytes).hexdigest(), len(CONFIG["TYPE_A_PATCHES"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Relocate upstream X-E3 Type B ffboot.bin to X-E3 Type A (Payload 1)."
    )
    parser.add_argument(
        "--src",
        type=Path,
        default=Path(".local/upstream/fuji-xe3-custom/V2 UPDATE/ffboot.bin"),
        help="Path to verified upstream Type B ffboot.bin",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output path for relocated Type A ffboot.bin (outside Git-tracked dirs)",
    )
    args = parser.parse_args(argv)

    try:
        out_sha, count = build_type_a_ffboot(args.src, args.out)
    except (FileNotFoundError, PermissionError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    print(f"[PASS] Relocated {count} words -> {args.out}")
    print(f"       Type A ffboot.bin SHA-256: {out_sha}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
