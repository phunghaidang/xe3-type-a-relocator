#!/usr/bin/env python3
"""
Fujifilm Project (FFP) — Fujifilm .DAT Firmware Inspector, Unpacker & Pin Verifier.

Streaming O(1)-memory host utility (Python 3 stdlib only) to:
  1. Inspect single- and dual-container Fujifilm .DAT firmware headers, versions, and checksums.
  2. Safely unpack bitwise-inverted (~byte / XOR 0xFF) payloads into git-ignored data/.
  3. Verify an official .DAT file against cameras/<model>/firmware-revision.txt.

Never modifies the source .DAT file.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, BinaryIO

# --- CONFIG / CONSTANTS -------------------------------------------------------
CONFIG: dict[str, Any] = {
    "CHUNK_SIZE_BYTES": 65536,
    "MIN_HEADER_PROBE_BYTES": 16,
    "HEADER_TRAILER_BYTES": 20,  # os(4) + version1(4) + version2(4) + checksum(4) + end(4)
    "MODEL_CODE_GROUP_LEN": 8,   # Fujifilm numeric model-code entries are 8 digits (e.g. 00053990)
    "OS_CODE_SIZES": {
        1: 64,
        2: 128,
        3: 512,
        4: 512,
        5: 512,
        6: 512,
        8: 512,
    },
    "UNSUPPORTED_MAGICS": (
        b"SUNP BURN FILE",
        b"LENGTH",
    ),
    "PAYLOAD_XOR_MASK": 0xFF,
    "LENS_END_MARKER": 2,
    "S5_PRO_MARKER_OFFSET": 4,
    "S5_PRO_MARKER_VALUE": 0x12,
}

# Precomputed 256-byte translation table for fast C-speed XOR 0xFF streaming
_XOR_FF_TABLE = bytes(b ^ CONFIG["PAYLOAD_XOR_MASK"] for b in range(256))
# ------------------------------------------------------------------------------


class DatFormatError(ValueError):
    """Raised when a .DAT file is truncated, malformed, or an unsupported container."""


@dataclass(frozen=True)
class DatHeader:
    os_id: int
    code_size_bytes: int
    header_size_bytes: int
    model_code: str
    version_major_hex: str
    version_minor_hex: str
    version_display: str
    checksum: int
    end_marker: int
    is_lens: bool


@dataclass(frozen=True)
class DatContainerInfo:
    index: int
    offset_bytes: int
    size_bytes: int
    header: DatHeader
    payload_size_bytes: int
    payload_sha256: str
    payload_byte_sum_mod32: int
    checksum_plus_sum_mod32: int
    twos_complement_match: bool


@dataclass(frozen=True)
class DatInspection:
    source_filename: str
    file_size_bytes: int
    file_sha256: str
    header: DatHeader
    payload_size_bytes: int
    payload_sha256: str
    payload_byte_sum_mod32: int
    checksum_plus_sum_mod32: int
    twos_complement_match: bool
    container_count: int
    containers: tuple[DatContainerInfo, ...]


def find_repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def decode_model_code(raw_code: bytes) -> str:
    """
    Decode Fujifilm's interleaved model code field.
    Odd-indexed bytes carry ASCII characters while even-indexed bytes are typically 0x33 ('3').
    Trailing NUL and padding '0's are trimmed, while preserving complete 8-digit numeric codes
    (e.g. '00053990' on X-E3) when the final digit is '0'.
    """
    joined = "".join(chr(raw_code[i]) for i in range(1, len(raw_code), 2))
    no_nul = joined.rstrip("\x00")
    trimmed = no_nul.rstrip("0")

    group_len = CONFIG["MODEL_CODE_GROUP_LEN"]
    if (
        trimmed
        and trimmed.isdigit()
        and len(trimmed) % group_len == group_len - 1
        and len(no_nul) > len(trimmed)
        and no_nul[len(trimmed)] == "0"
    ):
        return trimmed + "0"
    return trimmed


def parse_dat_header(header_bytes: bytes, container_size: int) -> DatHeader:
    """Parse and validate a Fujifilm .DAT header from the opening bytes of a container."""
    if len(header_bytes) < CONFIG["MIN_HEADER_PROBE_BYTES"]:
        raise DatFormatError(
            f"File too small ({len(header_bytes)} bytes) to contain a valid .DAT header."
        )

    for magic in CONFIG["UNSUPPORTED_MAGICS"]:
        if header_bytes.startswith(magic):
            raise DatFormatError(
                f"Unsupported container format starting with {magic!r}."
            )

    (os_id,) = struct.unpack_from("<I", header_bytes, 0)
    os_code_sizes: dict[int, int] = CONFIG["OS_CODE_SIZES"]
    if os_id not in os_code_sizes:
        raise DatFormatError(f"Unsupported or invalid OS header ID: {os_id}")

    if os_id == 1:
        (marker,) = struct.unpack_from("<I", header_bytes, CONFIG["S5_PRO_MARKER_OFFSET"])
        if marker == CONFIG["S5_PRO_MARKER_VALUE"]:
            raise DatFormatError("Detected legacy S5 Pro container (unsupported).")

    code_size = os_code_sizes[os_id]
    header_size = code_size + CONFIG["HEADER_TRAILER_BYTES"]
    if len(header_bytes) < header_size or container_size < header_size:
        raise DatFormatError(
            f"Truncated header: need {header_size} bytes, got {container_size} bytes."
        )

    raw_code = header_bytes[4 : 4 + code_size]
    version1, version2, checksum, end_marker = struct.unpack_from(
        "<IIII", header_bytes, 4 + code_size
    )

    ver_major = f"{version1:x}"
    ver_minor = f"{version2:02x}"
    return DatHeader(
        os_id=os_id,
        code_size_bytes=code_size,
        header_size_bytes=header_size,
        model_code=decode_model_code(raw_code),
        version_major_hex=ver_major,
        version_minor_hex=ver_minor,
        version_display=f"{ver_major}.{ver_minor}",
        checksum=checksum,
        end_marker=end_marker,
        is_lens=(end_marker == CONFIG["LENS_END_MARKER"]),
    )


def _detect_containers(
    fh: BinaryIO, file_size: int, first_header: DatHeader, max_header_probe: int
) -> list[tuple[int, int, DatHeader]]:
    """
    Detect whether a .DAT file holds a single container or two equal-sized concatenated
    containers (observed on Fujifilm OS ID=5 firmwares such as X-E3 FWUP0014.DAT).
    """
    if file_size % 2 == 0:
        half = file_size // 2
        if half >= first_header.header_size_bytes:
            fh.seek(half)
            probe2 = fh.read(max_header_probe)
            try:
                second_header = parse_dat_header(probe2, half)
            except DatFormatError:
                second_header = None

            if (
                second_header is not None
                and second_header.os_id == first_header.os_id
                and second_header.version_display == first_header.version_display
            ):
                return [(0, half, first_header), (half, half, second_header)]

    return [(0, file_size, first_header)]


def _stream_container_metrics(
    fh: BinaryIO,
    index: int,
    offset: int,
    size: int,
    header: DatHeader,
    file_hasher: hashlib._Hash,
) -> DatContainerInfo:
    """Stream one container in fixed chunks, updating both file SHA-256 and container metrics."""
    fh.seek(offset)
    header_raw = fh.read(header.header_size_bytes)
    file_hasher.update(header_raw)

    remaining = size - header.header_size_bytes
    chunk_size = CONFIG["CHUNK_SIZE_BYTES"]
    payload_hasher = hashlib.sha256()
    payload_sum = 0
    payload_size = 0

    while remaining > 0:
        chunk = fh.read(min(chunk_size, remaining))
        if not chunk:
            break
        remaining -= len(chunk)
        file_hasher.update(chunk)
        decoded = chunk.translate(_XOR_FF_TABLE)
        payload_hasher.update(decoded)
        payload_sum = (payload_sum + sum(decoded)) & 0xFFFFFFFF
        payload_size += len(decoded)

    checksum_plus_sum = (header.checksum + payload_sum) & 0xFFFFFFFF
    return DatContainerInfo(
        index=index,
        offset_bytes=offset,
        size_bytes=size,
        header=header,
        payload_size_bytes=payload_size,
        payload_sha256=payload_hasher.hexdigest(),
        payload_byte_sum_mod32=payload_sum,
        checksum_plus_sum_mod32=checksum_plus_sum,
        twos_complement_match=(checksum_plus_sum == 0),
    )


def inspect_dat_file(dat_path: Path) -> DatInspection:
    """Stream-inspect a Fujifilm .DAT file without loading payloads into RAM."""
    if not dat_path.is_file():
        raise FileNotFoundError(f".DAT file not found: {dat_path}")

    file_size = dat_path.stat().st_size
    max_header_probe = max(CONFIG["OS_CODE_SIZES"].values()) + CONFIG["HEADER_TRAILER_BYTES"]

    with dat_path.open("rb") as fh:
        probe = fh.read(max_header_probe)
        first_header = parse_dat_header(probe, file_size)
        ranges = _detect_containers(fh, file_size, first_header, max_header_probe)

        file_hasher = hashlib.sha256()
        containers: list[DatContainerInfo] = []
        for idx, (offset, size, hdr) in enumerate(ranges, start=1):
            containers.append(
                _stream_container_metrics(fh, idx, offset, size, hdr, file_hasher)
            )

    primary = containers[0]
    return DatInspection(
        source_filename=dat_path.name,
        file_size_bytes=file_size,
        file_sha256=file_hasher.hexdigest(),
        header=primary.header,
        payload_size_bytes=primary.payload_size_bytes,
        payload_sha256=primary.payload_sha256,
        payload_byte_sum_mod32=primary.payload_byte_sum_mod32,
        checksum_plus_sum_mod32=primary.checksum_plus_sum_mod32,
        twos_complement_match=primary.twos_complement_match,
        container_count=len(containers),
        containers=tuple(containers),
    )


def _is_safe_output_dir(out_dir: Path, repo_root: Path) -> bool:
    """Enforce binary hygiene: unpacked payloads may only be written inside data/ or temp."""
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


def unpack_dat_file(dat_path: Path, out_dir: Path, force: bool = False) -> dict[str, Any]:
    """Decrypt and unpack single- or dual-container .DAT payload(s) into a safe directory."""
    repo_root = find_repo_root()
    if not _is_safe_output_dir(out_dir, repo_root):
        raise PermissionError(
            f"Refusing to write proprietary binary outside data/ or temp dir: {out_dir}"
        )

    inspection = inspect_dat_file(dat_path)
    out_dir.mkdir(parents=True, exist_ok=True)

    if inspection.container_count == 1:
        targets = [(inspection.containers[0], out_dir / f"{dat_path.stem}.bin")]
    else:
        targets = [
            (c, out_dir / f"{dat_path.stem}.img{c.index}.bin")
            for c in inspection.containers
        ]

    meta_out = out_dir / f"{dat_path.stem}.meta.json"
    if not force and (meta_out.exists() or any(path.exists() for _, path in targets)):
        raise FileExistsError(
            f"Output already exists in {out_dir}; pass --force to overwrite."
        )

    chunk_size = CONFIG["CHUNK_SIZE_BYTES"]
    with dat_path.open("rb") as src:
        for container, dst_path in targets:
            src.seek(container.offset_bytes + container.header.header_size_bytes)
            remaining = container.payload_size_bytes
            with dst_path.open("wb") as dst:
                while remaining > 0:
                    chunk = src.read(min(chunk_size, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    dst.write(chunk.translate(_XOR_FF_TABLE))

    meta = inspection_to_dict(inspection)
    out_paths = [str(p) for _, p in targets]
    meta["unpacked_payload_path"] = out_paths[0]
    meta["unpacked_payload_paths"] = out_paths
    meta_out.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return meta


def parse_revision_pin(pin_path: Path) -> dict[str, str]:
    """Parse KEY=VALUE lines from cameras/<model>/firmware-revision.txt."""
    if not pin_path.is_file():
        raise FileNotFoundError(f"Firmware revision pin not found: {pin_path}")

    values: dict[str, str] = {}
    for raw_line in pin_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.strip()
    return values


def verify_pin(camera_dir: Path, dat_path: Path) -> tuple[bool, list[str]]:
    """Verify a .DAT file against cameras/<model>/firmware-revision.txt."""
    pin_path = camera_dir / "firmware-revision.txt"
    pin = parse_revision_pin(pin_path)
    inspection = inspect_dat_file(dat_path)

    issues: list[str] = []
    expected_sha = pin.get("SHA256", "").lower()
    if not expected_sha or expected_sha == "tbd":
        issues.append("firmware-revision.txt SHA256 is still TBD (not pinned yet).")
    elif expected_sha != inspection.file_sha256:
        issues.append(
            f"SHA-256 mismatch: expected {expected_sha}, got {inspection.file_sha256}"
        )

    expected_name = pin.get("FILENAME", "")
    if expected_name and expected_name.upper() != "TBD.DAT" and expected_name != dat_path.name:
        issues.append(
            f"Filename mismatch: expected {expected_name}, got {dat_path.name}"
        )

    return (len(issues) == 0, issues)


def _augment_container_dict(c_dict: dict[str, Any]) -> dict[str, Any]:
    c_dict["offset_hex"] = f"0x{c_dict['offset_bytes']:08x}"
    c_dict["header"]["checksum_hex"] = f"0x{c_dict['header']['checksum']:08x}"
    c_dict["payload_byte_sum_mod32_hex"] = f"0x{c_dict['payload_byte_sum_mod32']:08x}"
    c_dict["checksum_plus_sum_mod32_hex"] = f"0x{c_dict['checksum_plus_sum_mod32']:08x}"
    return c_dict


def inspection_to_dict(inspection: DatInspection) -> dict[str, Any]:
    data = asdict(inspection)
    data["header"]["checksum_hex"] = f"0x{inspection.header.checksum:08x}"
    data["payload_byte_sum_mod32_hex"] = f"0x{inspection.payload_byte_sum_mod32:08x}"
    data["checksum_plus_sum_mod32_hex"] = f"0x{inspection.checksum_plus_sum_mod32:08x}"
    data["containers"] = [_augment_container_dict(c) for c in data["containers"]]
    return data


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Fujifilm Project (FFP) .DAT firmware inspector, unpacker & pin verifier."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect .DAT header, checksum, and SHA-256")
    p_inspect.add_argument("dat_file", type=Path, help="Path to official .DAT file")
    p_inspect.add_argument("--json", action="store_true", help="Emit JSON output")

    p_unpack = sub.add_parser("unpack", help="Unpack XOR-0xFF payload(s) into data/ or temp")
    p_unpack.add_argument("dat_file", type=Path, help="Path to official .DAT file")
    p_unpack.add_argument("--out", type=Path, required=True, help="Output directory inside data/")
    p_unpack.add_argument("--force", action="store_true", help="Overwrite existing output files")

    p_verify = sub.add_parser(
        "verify-pin", help="Verify .DAT SHA-256 against cameras/<model>/firmware-revision.txt"
    )
    p_verify.add_argument("camera_dir", type=Path, help="Path to cameras/<model> directory")
    p_verify.add_argument("dat_file", type=Path, help="Path to official .DAT file")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "inspect":
            res = inspect_dat_file(args.dat_file)
            payload = inspection_to_dict(res)
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"File:          {res.source_filename} ({res.file_size_bytes} bytes)")
                print(f"File SHA-256:  {res.file_sha256}")
                print(f"Containers:    {res.container_count}")
                for c in res.containers:
                    h = c.header
                    print(
                        f"  [Image {c.index}] offset=0x{c.offset_bytes:08x} size={c.size_bytes}B "
                        f"os={h.os_id} ver={h.version_display} "
                        f"{'LENS' if h.is_lens else 'BODY'} csum=0x{h.checksum:08x}"
                    )
                    print(f"            model_code={h.model_code or '(empty)'}")
                    print(
                        f"            payload={c.payload_size_bytes}B sha256={c.payload_sha256}"
                    )
                    print(
                        f"            sum_mod32=0x{c.payload_byte_sum_mod32:08x} "
                        f"(csum+sum=0x{c.checksum_plus_sum_mod32:08x}, 2s_comp={c.twos_complement_match})"
                    )
            return 0

        if args.command == "unpack":
            meta = unpack_dat_file(args.dat_file, args.out, force=args.force)
            print(json.dumps(meta, indent=2))
            return 0

        if args.command == "verify-pin":
            ok, issues = verify_pin(args.camera_dir, args.dat_file)
            if ok:
                print(f"[PASS] {args.dat_file.name} matches {args.camera_dir / 'firmware-revision.txt'}")
                return 0
            for issue in issues:
                print(f"[FAIL] {issue}", file=sys.stderr)
            return 1
    except (DatFormatError, FileNotFoundError, FileExistsError, PermissionError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    sys.exit(main())
