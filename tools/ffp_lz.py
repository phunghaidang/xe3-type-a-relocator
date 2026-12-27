#!/usr/bin/env python3
"""
Fujifilm Project (FFP) — Fujifilm/Milbeaut Byte-Token LZ77 Section Extractor.

Scans unpacked Fujifilm .DAT container images (e.g. FWUP0014.img1.bin / img2.bin)
for compressed firmware sections (header magic +12 == 0x00004000) and decompresses
them into git-ignored data/ or temp directories for static analysis & symbol matching.

Format provenance: verified against ffqemu (src/xp5_firmware.c) and Fujifilm X-E3 1.32.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

# --- CONFIG / CONSTANTS -------------------------------------------------------
CONFIG: dict[str, Any] = {
    "BLOCK_MARKER_VALUE": 0x00004000,
    "BLOCK_MARKER_OFFSET": 12,
    "SECTION_HEADER_BYTES": 20,
    "MIN_UNPACKED_BYTES": 1024,
    "MAX_UNPACKED_BYTES": 64 * 1024 * 1024,
    "EXPECTED_W16_FLAG": 4,
    # Fujifilm X-E3 Master Partition Table constants (verified on img1/img2 v1.32)
    "IMAGE_HEADER_BYTES": 0x54,
    "MPT_PRIMARY_OFFSET": 0x00120100,
    "MPT_PRIMARY_STRIDE_BYTES": 0x24,
    "MPT_PRIMARY_MAX_ENTRIES": 12,
    "MPT_PLAIN_HEADER_OFFSET": 0x00120220,
    "MPT_PLAIN_SUB_OFFSET": 0x0012022C,
    "MPT_PLAIN_SUB_STRIDE_BYTES": 0x18,
    "MPT_PLAIN_MAX_ENTRIES": 8,
    "MPT_END_MARKER": 0xFF,
    "PART_NAMES": {
        3: "loader_a",
        4: "loader_b",
        5: "sec1_kernel",
        6: "sec2_main",
    },
    "PLAIN_SUB_NAMES": {
        0x50: "sec5_osd",
        0x52: "sec6_aux",
        0x53: "sec7_wifi",
    },
}
# ------------------------------------------------------------------------------


def find_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def unpack_fuji_lz(src: bytes | memoryview, capacity: int) -> bytes | None:
    """
    Decompress Fujifilm/Milbeaut byte-token LZ77 stream:
      - byte c < 0x80: copy c literal bytes directly.
      - byte c >= 0x80: 2-byte big-endian token = ((c & 0x7f) << 8) | next_byte,
        length = token & 0x0f, distance = token >> 4.
    Returns decompressed bytes of exact length `capacity`, or None on malformed input.
    """
    if capacity <= 0 or capacity > CONFIG["MAX_UNPACKED_BYTES"]:
        return None

    dst = bytearray(capacity)
    i = 0
    o = 0
    n = len(src)

    while i < n and o < capacity:
        c = src[i]
        i += 1
        if c < 0x80:
            if c > n - i or c > capacity - o:
                return None
            dst[o : o + c] = src[i : i + c]
            i += c
            o += c
        else:
            if i == n:
                return None
            token = ((c & 0x7F) << 8) | src[i]
            i += 1
            length = token & 0x0F
            distance = token >> 4
            if distance == 0 or length == 0 or distance > o:
                continue
            if length > capacity - o:
                return None
            for _ in range(length):
                dst[o] = dst[o - distance]
                o += 1

    return bytes(dst) if o == capacity else None


def pack_fuji_lz_literals(raw: bytes) -> bytes:
    """Encode raw bytes using literal-only byte-tokens (<= 127 bytes per run) for unit tests."""
    out = bytearray()
    pos = 0
    n = len(raw)
    while pos < n:
        chunk = raw[pos : pos + 0x7F]
        out.append(len(chunk))
        out.extend(chunk)
        pos += len(chunk)
    return bytes(out)


def _is_safe_output_dir(out_dir: Path, repo_root: Path) -> bool:
    resolved = out_dir.resolve()
    allowed_roots = (
        (repo_root / "data").resolve(),
        Path(tempfile.gettempdir()).resolve(),
    )
    for root in allowed_roots:
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def scan_compressed_sections(image_bytes: bytes) -> list[dict[str, Any]]:
    """Scan a decoded .bin image for valid Fujifilm LZ77 sections."""
    marker = struct.pack("<I", CONFIG["BLOCK_MARKER_VALUE"])
    hdr_bytes = CONFIG["SECTION_HEADER_BYTES"]
    min_unp = CONFIG["MIN_UNPACKED_BYTES"]
    max_unp = CONFIG["MAX_UNPACKED_BYTES"]
    results: list[dict[str, Any]] = []

    pos = 0
    n = len(image_bytes)
    while True:
        idx = image_bytes.find(marker, pos)
        if idx == -1:
            break
        off = idx - CONFIG["BLOCK_MARKER_OFFSET"]
        pos = idx + 4
        if off < 0 or off + hdr_bytes > n:
            continue

        unpacked, packed, w8, _w12, w16 = struct.unpack_from("<IIIII", image_bytes, off)
        if w16 != CONFIG["EXPECTED_W16_FLAG"]:
            continue
        if not (min_unp <= unpacked <= max_unp):
            continue
        if not (hdr_bytes <= packed <= n - off) or packed >= unpacked:
            continue

        decompressed = unpack_fuji_lz(
            memoryview(image_bytes)[off + hdr_bytes : off + packed], unpacked
        )
        if decompressed is None:
            continue

        results.append(
            {
                "flash_offset": off,
                "flash_offset_hex": f"0x{off:08x}",
                "packed_bytes": packed,
                "unpacked_bytes": unpacked,
                "w8_hex": f"0x{w8:08x}",
                "sha256": hashlib.sha256(decompressed).hexdigest(),
                "data": decompressed,
            }
        )

    return results


def extract_sections(bin_path: Path, out_dir: Path) -> list[dict[str, Any]]:
    """Decompress all valid LZ77 sections from `bin_path` into a safe git-ignored directory."""
    if not _is_safe_output_dir(out_dir, find_repo_root()):
        raise PermissionError(
            f"Refusing to write decompressed firmware outside data/ or temp dir: {out_dir}"
        )
    if not bin_path.is_file():
        raise FileNotFoundError(f"Input image not found: {bin_path}")

    sections = scan_compressed_sections(bin_path.read_bytes())
    out_dir.mkdir(parents=True, exist_ok=True)

    summary: list[dict[str, Any]] = []
    for sec in sections:
        out_name = f"{bin_path.stem}.sec_{sec['flash_offset']:08x}.bin"
        out_path = out_dir / out_name
        out_path.write_bytes(sec["data"])
        meta = {k: v for k, v in sec.items() if k != "data"}
        meta["output_path"] = str(out_path)
        summary.append(meta)

    return summary


def parse_master_partition_table(image_bytes: bytes) -> list[dict[str, Any]]:
    """
    Parse Fujifilm X-E3 Master Partition Table (primary entries at 0x120100 and
    uncompressed plain-image sub-entries at 0x120220) into RAM slice descriptors.
    """
    n = len(image_bytes)
    hdr_bytes = CONFIG["IMAGE_HEADER_BYTES"]
    p_off = CONFIG["MPT_PRIMARY_OFFSET"]
    p_stride = CONFIG["MPT_PRIMARY_STRIDE_BYTES"]
    end_marker = CONFIG["MPT_END_MARKER"]

    if n < CONFIG["MPT_PLAIN_SUB_OFFSET"] + CONFIG["MPT_PLAIN_SUB_STRIDE_BYTES"]:
        raise ValueError(f"Image too small to contain Master Partition Table ({n} bytes)")

    slices: list[dict[str, Any]] = []
    plain_flash_off: int | None = None

    for idx in range(CONFIG["MPT_PRIMARY_MAX_ENTRIES"]):
        off = p_off + idx * p_stride
        if off + p_stride > n:
            break
        part_id, ram_va, ram_sz, bss_va, bss_sz, flash_off, flash_sz, flags, is_comp = (
            struct.unpack_from("<9I", image_bytes, off)
        )
        if part_id == end_marker or part_id == 0:
            break
        if part_id == 7:
            # Entry 7 holds the flash offset for the uncompressed plain-image bundle (sec5/6/7)
            plain_flash_off = flash_off
            continue
        if ram_va == 0 or ram_sz == 0:
            continue
        name = CONFIG["PART_NAMES"].get(part_id, f"part_{part_id}")
        slices.append(
            {
                "name": name,
                "part_id": part_id,
                "vaddr": ram_va,
                "vaddr_hex": f"0x{ram_va:08x}",
                "ram_size_bytes": ram_sz,
                "bss_vaddr": bss_va,
                "bss_vaddr_hex": f"0x{bss_va:08x}",
                "bss_size_bytes": bss_sz,
                "flash_offset": flash_off + hdr_bytes,
                "flash_offset_hex": f"0x{flash_off + hdr_bytes:08x}",
                "flash_window_bytes": flash_sz,
                "flags": flags,
                "compressed": bool(is_comp),
            }
        )

    if plain_flash_off is not None:
        plain_base_va, plain_total_sz, _ = struct.unpack_from(
            "<3I", image_bytes, CONFIG["MPT_PLAIN_HEADER_OFFSET"]
        )
        sub_off = CONFIG["MPT_PLAIN_SUB_OFFSET"]
        sub_stride = CONFIG["MPT_PLAIN_SUB_STRIDE_BYTES"]
        for idx in range(CONFIG["MPT_PLAIN_MAX_ENTRIES"]):
            off = sub_off + idx * sub_stride
            if off + sub_stride > n:
                break
            sub_va, sub_sz, _p0, _p1, sub_id, next_idx = struct.unpack_from(
                "<6I", image_bytes, off
            )
            if sub_va == 0 or sub_sz == 0:
                break
            rel = sub_va - plain_base_va
            if rel < 0 or rel + sub_sz > plain_total_sz:
                raise ValueError(
                    f"Plain sub-partition {sub_id:#x} out of bounds: {sub_va:#x}+{sub_sz:#x}"
                )
            file_off = plain_flash_off + hdr_bytes + rel
            name = CONFIG["PLAIN_SUB_NAMES"].get(sub_id, f"plain_{sub_id:02x}")
            slices.append(
                {
                    "name": name,
                    "part_id": sub_id,
                    "vaddr": sub_va,
                    "vaddr_hex": f"0x{sub_va:08x}",
                    "ram_size_bytes": sub_sz,
                    "bss_vaddr": 0,
                    "bss_vaddr_hex": "0x00000000",
                    "bss_size_bytes": 0,
                    "flash_offset": file_off,
                    "flash_offset_hex": f"0x{file_off:08x}",
                    "flash_window_bytes": sub_sz,
                    "flags": 0,
                    "compressed": False,
                }
            )
            if next_idx == end_marker:
                break

    return slices


def extract_ram_slices(bin_path: Path, out_dir: Path) -> dict[str, Any]:
    """
    Extract all RAM partitions (both LZ77-compressed and uncompressed plain images)
    described by the Master Partition Table into `out_dir` with a `manifest.json`.
    """
    if not _is_safe_output_dir(out_dir, find_repo_root()):
        raise PermissionError(
            f"Refusing to write RAM slices outside data/ or temp dir: {out_dir}"
        )
    if not bin_path.is_file():
        raise FileNotFoundError(f"Input image not found: {bin_path}")

    image_bytes = bin_path.read_bytes()
    descriptors = parse_master_partition_table(image_bytes)
    out_dir.mkdir(parents=True, exist_ok=True)
    hdr_bytes = CONFIG["SECTION_HEADER_BYTES"]

    extracted: list[dict[str, Any]] = []
    for desc in descriptors:
        foff = desc["flash_offset"]
        if desc["compressed"]:
            unpacked, packed, _w8, w12, w16 = struct.unpack_from("<5I", image_bytes, foff)
            if w12 != CONFIG["BLOCK_MARKER_VALUE"] or w16 != CONFIG["EXPECTED_W16_FLAG"]:
                raise ValueError(
                    f"Invalid LZ77 header for {desc['name']} at {foff:#x}: w12={w12:#x} w16={w16:#x}"
                )
            raw = unpack_fuji_lz(
                memoryview(image_bytes)[foff + hdr_bytes : foff + packed], unpacked
            )
            if raw is None:
                raise ValueError(f"LZ77 decompression failed for {desc['name']} at {foff:#x}")
        else:
            sz = desc["ram_size_bytes"]
            if foff + sz > len(image_bytes):
                raise ValueError(f"Uncompressed slice {desc['name']} exceeds image bounds")
            raw = image_bytes[foff : foff + sz]

        out_name = f"{desc['name']}_{desc['vaddr']:08x}.bin"
        out_path = out_dir / out_name
        out_path.write_bytes(raw)

        item = dict(desc)
        item["extracted_bytes"] = len(raw)
        item["sha256"] = hashlib.sha256(raw).hexdigest()
        item["file"] = out_name
        extracted.append(item)

    manifest = {
        "source_image": str(bin_path),
        "source_sha256": hashlib.sha256(image_bytes).hexdigest(),
        "slice_count": len(extracted),
        "slices": extracted,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Extract Fujifilm/Milbeaut byte-token LZ77 sections or full RAM slices from an unpacked .bin image."
    )
    parser.add_argument("bin_file", type=Path, help="Path to unpacked img1.bin / img2.bin")
    parser.add_argument("--out", type=Path, required=True, help="Output dir inside data/ or temp")
    parser.add_argument(
        "--ram-slices",
        action="store_true",
        help="Extract all Master Partition Table RAM slices (compressed + plain) with manifest.json",
    )
    args = parser.parse_args(argv)

    try:
        if args.ram_slices:
            result: Any = extract_ram_slices(args.bin_file, args.out)
        else:
            result = extract_sections(args.bin_file, args.out)
    except (FileNotFoundError, PermissionError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
