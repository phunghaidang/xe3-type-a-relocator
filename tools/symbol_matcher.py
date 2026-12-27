#!/usr/bin/env python3
"""
Fujifilm Project (FFP) — Relocatable ARM32 Binary Symbol Matcher.

Maps verified runtime function addresses from a reference firmware image
(e.g. X-E3 Type B / Payload 2) to a target hardware revision image
(e.g. X-E3 Type A / Payload 1) using opcode-masked ARM32 instruction fingerprints
that tolerate relocated B/BL targets and PC-relative LDR literal pools.
"""

from __future__ import annotations

import array
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

# --- CONFIG / CONSTANTS -------------------------------------------------------
CONFIG: dict[str, Any] = {
    "DEFAULT_WINDOW_INSNS": 12,
    "FALLBACK_WINDOW_INSNS": 20,
    "MIN_WINDOW_INSNS": 4,
    "MAX_REPORTED_CANDIDATES": 5,
}
# ------------------------------------------------------------------------------


@dataclass(frozen=True)
class SymbolMatchResult:
    name: str
    src_va: int
    src_va_hex: str
    dst_va: int | None
    dst_va_hex: str | None
    delta_bytes: int | None
    confidence: str  # "HIGH" | "AMBIGUOUS" | "MISS" | "OUT_OF_RANGE"
    match_count: int
    window_insns: int
    candidates_hex: tuple[str, ...]


def arm32_reloc_mask(insn: int) -> int:
    """
    Return a 32-bit comparison mask for an ARM32 instruction that zeroes out
    immediate fields sensitive to code/data relocation:
      - B / BL (bits 27:25 == 0b101): mask off 24-bit signed branch offset.
      - PC-relative LDR/STR (Rn == r15 / PC, bits 27:26 == 0b01, bits 19:16 == 0xF):
        mask off 12-bit immediate offset.
      - MOVW / MOVT (bits 27:20 in {0x30, 0x34}): mask off imm4 (bits 19:16) & imm12 (11:0).
    """
    op_27_25 = (insn >> 25) & 0x7
    if op_27_25 == 0x5:
        # B / BL
        return 0xFF000000

    op_27_26 = (insn >> 26) & 0x3
    rn = (insn >> 16) & 0xF
    if op_27_26 == 0x1 and rn == 0xF:
        # PC-relative LDR / STR literal pool access
        return 0xFFFFF000

    op_27_20 = (insn >> 20) & 0xFF
    if op_27_20 in (0x30, 0x34):
        # MOVW / MOVT absolute address immediate halves
        return 0xFFF0F000

    return 0xFFFFFFFF


def _bytes_to_u32_array(blob: bytes) -> array.array:
    aligned_len = len(blob) - (len(blob) % 4)
    arr = array.array("I")
    arr.frombytes(blob[:aligned_len])
    if sys.byteorder != "little":
        arr.byteswap()
    return arr


def build_signature(words: array.array, word_index: int, window_insns: int) -> list[tuple[int, int]]:
    """Build list of (masked_value, mask) pairs starting at `word_index`."""
    sig: list[tuple[int, int]] = []
    for k in range(window_insns):
        w = words[word_index + k]
        m = arm32_reloc_mask(w)
        sig.append((w & m, m))
    return sig


def find_signature_matches(
    dst_words: array.array,
    sig: list[tuple[int, int]],
    *,
    anchor_index: dict[int, list[int]] | None = None,
) -> list[int]:
    """Find all 4-byte word indices in `dst_words` matching `sig`."""
    win = len(sig)
    limit = len(dst_words) - win
    if win == 0 or limit < 0:
        return []

    first_val, first_mask = sig[0]
    matches: list[int] = []

    if anchor_index is not None and first_mask == 0xFFFFFFFF:
        candidates = anchor_index.get(first_val, ())
    else:
        candidates = range(0, limit + 1)

    for idx in candidates:
        if idx > limit:
            continue
        if (dst_words[idx] & first_mask) != first_val:
            continue
        ok = True
        for k in range(1, win):
            val_k, mask_k = sig[k]
            if (dst_words[idx + k] & mask_k) != val_k:
                ok = False
                break
        if ok:
            matches.append(idx)

    return matches


def build_word_index(dst_words: array.array) -> dict[int, list[int]]:
    """Build inverted index from exact 32-bit ARM instruction word -> list of word offsets."""
    index: dict[int, list[int]] = {}
    for idx, word in enumerate(dst_words):
        bucket = index.get(word)
        if bucket is None:
            index[word] = [idx]
        else:
            bucket.append(idx)
    return index


def match_symbols(
    src_blob: bytes,
    src_base_va: int,
    dst_blob: bytes,
    dst_base_va: int,
    symbols: dict[str, int],
    *,
    window_insns: int = CONFIG["DEFAULT_WINDOW_INSNS"],
    fallback_window_insns: int = CONFIG["FALLBACK_WINDOW_INSNS"],
) -> list[SymbolMatchResult]:
    """Match a dictionary of {symbol_name: src_va} from `src_blob` into `dst_blob`."""
    src_words = _bytes_to_u32_array(src_blob)
    dst_words = _bytes_to_u32_array(dst_blob)
    dst_index = build_word_index(dst_words)

    results: list[SymbolMatchResult] = []
    for name, src_va in sorted(symbols.items()):
        rel = src_va - src_base_va
        if rel < 0 or (rel % 4) != 0 or (rel // 4) + window_insns > len(src_words):
            results.append(
                SymbolMatchResult(
                    name=name,
                    src_va=src_va,
                    src_va_hex=f"0x{src_va:08x}",
                    dst_va=None,
                    dst_va_hex=None,
                    delta_bytes=None,
                    confidence="OUT_OF_RANGE",
                    match_count=0,
                    window_insns=0,
                    candidates_hex=(),
                )
            )
            continue

        word_idx = rel // 4
        used_win = window_insns
        sig = build_signature(src_words, word_idx, used_win)
        hits = find_signature_matches(dst_words, sig, anchor_index=dst_index)

        # If ambiguous, widen window once to disambiguate
        if len(hits) > 1 and word_idx + fallback_window_insns <= len(src_words):
            used_win = fallback_window_insns
            sig2 = build_signature(src_words, word_idx, used_win)
            hits2 = find_signature_matches(dst_words, sig2, anchor_index=dst_index)
            if hits2:
                hits = hits2

        cand_vas = [dst_base_va + (h * 4) for h in hits]
        cand_hex = tuple(f"0x{va:08x}" for va in cand_vas[: CONFIG["MAX_REPORTED_CANDIDATES"]])

        if len(hits) == 1:
            dst_va = cand_vas[0]
            results.append(
                SymbolMatchResult(
                    name=name,
                    src_va=src_va,
                    src_va_hex=f"0x{src_va:08x}",
                    dst_va=dst_va,
                    dst_va_hex=f"0x{dst_va:08x}",
                    delta_bytes=dst_va - src_va,
                    confidence="HIGH",
                    match_count=1,
                    window_insns=used_win,
                    candidates_hex=cand_hex,
                )
            )
        elif len(hits) > 1:
            results.append(
                SymbolMatchResult(
                    name=name,
                    src_va=src_va,
                    src_va_hex=f"0x{src_va:08x}",
                    dst_va=None,
                    dst_va_hex=None,
                    delta_bytes=None,
                    confidence="AMBIGUOUS",
                    match_count=len(hits),
                    window_insns=used_win,
                    candidates_hex=cand_hex,
                )
            )
        else:
            results.append(
                SymbolMatchResult(
                    name=name,
                    src_va=src_va,
                    src_va_hex=f"0x{src_va:08x}",
                    dst_va=None,
                    dst_va_hex=None,
                    delta_bytes=None,
                    confidence="MISS",
                    match_count=0,
                    window_insns=used_win,
                    candidates_hex=(),
                )
            )

    return results


def results_to_report(results: list[SymbolMatchResult]) -> dict[str, Any]:
    counts = {"HIGH": 0, "AMBIGUOUS": 0, "MISS": 0, "OUT_OF_RANGE": 0}
    for r in results:
        counts[r.confidence] = counts.get(r.confidence, 0) + 1
    return {
        "total": len(results),
        "counts": counts,
        "symbols": [asdict(r) for r in results],
    }


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="Map ARM32 symbols between two decompressed Fujifilm firmware sections."
    )
    parser.add_argument("--src-bin", type=Path, required=True, help="Reference decompressed section")
    parser.add_argument("--src-base", type=lambda s: int(s, 0), required=True, help="Src base VA")
    parser.add_argument("--dst-bin", type=Path, required=True, help="Target decompressed section")
    parser.add_argument("--dst-base", type=lambda s: int(s, 0), required=True, help="Dst base VA")
    parser.add_argument("--symbols-json", type=Path, required=True, help="JSON map {name: hex_va}")
    args = parser.parse_args(argv)

    raw_syms = json.loads(args.symbols_json.read_text(encoding="utf-8"))
    symbols = {k: (int(v, 0) if isinstance(v, str) else int(v)) for k, v in raw_syms.items()}
    res = match_symbols(
        args.src_bin.read_bytes(),
        args.src_base,
        args.dst_bin.read_bytes(),
        args.dst_base,
        symbols,
    )
    print(json.dumps(results_to_report(res), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
