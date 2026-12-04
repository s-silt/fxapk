"""Stripped BoringSSL / Flutter / Cronet uprobe offset auto-locator (R&D-3).

Forensic & safety boundary:
- Offline read-only ELF locator; NEVER attaches probes, touches devices, or runs BPF.
- Returns ``status="offset_unverified"`` whenever anchors are missing, conflicting,
  or ambiguous (Precision >= 99.8% policy: prefer abstention over a wrong hook offset).
- Strictly separates ``elf_va`` (bit 0 cleared, aligned), ``insn_file_offset``
  (aligned physical file offset for reading bytes), ``isa_mode``
  (``arm64`` | ``thumb`` | ``arm``), ``uprobe_register_offset`` (aligned
  physical file offset for Linux kernel uprobe registration), and
  ``thumb_interwork_vaddr`` (explicitly tagged ``elf_va | 1`` for Thumb
  interworking consumers only).
- Pure numeric JSON signature bank with canonical SHA-256 & ``fxapk_stable_digest``.
- Target integration: ``fxapk/dynamic/ebpf_ingest.py`` and ``plugins/fxapk-flutter``.
"""

from __future__ import annotations

import copy
from bisect import bisect_left, bisect_right
import hashlib
import json
import math
from operator import itemgetter
import os
import re
import stat
import struct
from pathlib import Path
from typing import Any

__all__ = [
    "MAX_ELF_BYTES",
    "MAX_SCAN_OPS",
    "MAX_PATTERN_PROBES",
    "MAX_SCAN_BYTES",
    "SCHEMA_VERSION",
    "STABLE_DIGEST_NAMESPACE",
    "SUPPORTED_ABIS",
    "TARGETS",
    "UprobeOffsetLocator",
    "canonical_json_sha256",
    "fxapk_stable_digest",
    "mask_arm64_word",
    "mask_armv7_arm_word",
    "mask_armv7_thumb_halfword",
    "select_signature_anchor",
    "validate_signatures_payload",
]

SCHEMA_VERSION = "fxapk.ssl_uprobe_signatures.v1"
STABLE_DIGEST_NAMESPACE = "fxapk.ssl_uprobe_signatures.v1"

TARGETS: tuple[str, ...] = (
    "ssl_crypto_x509_session_verify_cert_chain",
    "SSL_read",
    "SSL_write",
    "ssl_log_secret",
)

SUPPORTED_ABIS: frozenset[str] = frozenset({"arm64-v8a", "armeabi-v7a"})
MAX_ELF_BYTES = 128 * 1024 * 1024
_MAX_ELF_BYTES = MAX_ELF_BYTES
_MAX_SIGNATURES_JSON_BYTES = 16 * 1024 * 1024
_MAX_JSON_NESTING_DEPTH = 16
_MAX_JSON_NODES = 65_536
_MAX_PH_SH_ENTRIES = 4096
_MAX_SCAN_CANDIDATES = 64
_MAX_FALLBACK_STEPS = 256
_MAX_ANCHOR_HITS_PER_SIG = 2048
_MAX_SIGS_PER_TARGET = 128
_MAX_TOTAL_SIGS = 512
_MAX_PAT_WORDS = 32
_MAX_CALLEE_SIGS = 2
_MAX_CALLEE_PAT_WORDS = 24
_MAX_SIG_BYTE_LEN = 256
_MIN_UNMASKED_BITS = 16
_MIN_TWO_UNIT_COMBINED_BITS = 48
_MAX_ANCHOR_STRINGS = 32
_MAX_ANCHOR_STRING_BYTES = 256
_MIN_SCORE_THRESHOLD = 0.5
_MIN_AMBIGUITY_MARGIN = 0.01
_MAX_SIGNATURE_WEIGHT = 1.0
MAX_PATTERN_PROBES = 500_000
# Use instruction slots as the common accounting unit. Limit Python-level
# signature dispatches to 4096 per call even when every anchor search is tiny.
MAX_SCAN_OPS = 2 * 1024 * 1024
_SIGNATURE_DISPATCH_COST = 512
MAX_SCAN_BYTES = 64 * 1024 * 1024
_ADRP_TRACK_WINDOW = 6
_MAX_STRING_HITS = 4096


def _nearest_rank(sorted_vals: list[float], q: float) -> float:
    return sorted_vals[min(len(sorted_vals) - 1, max(0, math.ceil(q * len(sorted_vals)) - 1))]


def _valid_p99_ms(value: Any) -> bool:
    return type(value) in (int, float) and 0.0 <= value < 15.0 and math.isfinite(value)


def _read_bounded_bytes(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"file_exceeds_byte_limit:{path.name}:{limit}")
    return data


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate_json_key:{k}")
        out[k] = v
    return out


def _reject_nonfinite(constant: str) -> Any:
    raise ValueError(f"nonfinite_json_constant:{constant}")


def _strip_digest_fields(payload: dict[str, Any]) -> dict[str, Any]:
    return {
        k: v
        for k, v in payload.items()
        if k not in ("canonical_payload_sha256", "fxapk_stable_digest")
    }


_CANONICAL_ENCODER = json.JSONEncoder(
    ensure_ascii=False,
    sort_keys=True,
    separators=(",", ":"),
    allow_nan=False,
)


def _canonical_bytes(payload: dict[str, Any], *, max_bytes: int = _MAX_SIGNATURES_JSON_BYTES) -> bytes:
    """Incrementally encode canonical JSON while bounding emitted UTF-8 bytes as serialization proceeds."""
    parts: list[bytes] = []
    total = 0
    for chunk in _CANONICAL_ENCODER.iterencode(payload):
        b = chunk.encode("utf-8")
        total += len(b)
        if total > max_bytes:
            raise ValueError(f"signatures_payload_exceeds_budget:{total}")
        parts.append(b)
    return b"".join(parts)


def canonical_json_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(_strip_digest_fields(payload))).hexdigest()


def fxapk_stable_digest(
    payload: dict[str, Any],
    namespace: str = STABLE_DIGEST_NAMESPACE,
) -> str:
    digest = hashlib.sha256()
    digest.update(namespace.encode("utf-8"))
    digest.update(b"\0")
    digest.update(_canonical_bytes(_strip_digest_fields(payload)))
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# ISA-aware relocation & struct-offset instruction masking
# ---------------------------------------------------------------------------

def mask_arm64_word(
    word: int,
    *,
    prev_was_adrp: bool = False,
    adrp_regs: frozenset[int] = frozenset(),
) -> tuple[int, int]:
    """Return ``(masked_value, mask)`` for a 32-bit little-endian AArch64 instruction.

    Masks out PC-relative page/branch displacements and struct-member unsigned
    offsets while preserving operand register identities (Rd/Rn/Rt/Rt2).
    """
    w = word & 0xFFFFFFFF
    # ADRP (op=1, 10000) / ADR (op=0, 10000): preserve op/opcode/Rd[4:0]
    if (w & 0x1F000000) == 0x10000000:
        mask = 0x9F00001F
    # ADD (64-bit immediate) referencing a recently ADRP-loaded base register:
    # preserve opcode/shift[31:22], Rn[9:5], Rd[4:0]; mask ONLY imm12[21:10].
    elif (w & 0xFF800000) == 0x91000000 and (
        prev_was_adrp or (((w >> 5) & 0x1F) in adrp_regs)
    ):
        mask = 0xFFC003FF
    # Unconditional B / BL (imm26)
    elif (w & 0x7C000000) == 0x14000000:
        mask = 0xFC000000
    # Conditional B.cond (imm19, keep cond[3:0])
    elif (w & 0xFF000010) == 0x54000000:
        mask = 0xFF00001F
    # CBZ / CBNZ (imm19, keep reg[4:0])
    elif (w & 0x7E000000) == 0x34000000:
        mask = 0xFF00001F
    # TBZ / TBNZ (imm14, keep bit + reg)
    elif (w & 0x7E000000) == 0x36000000:
        mask = 0xFFF8001F
    # LDR literal (imm19, keep Rt[4:0])
    elif (w & 0x3B000000) == 0x18000000:
        mask = 0xFF00001F
    # LDR / STR unsigned immediate offset (mask imm12[21:10], keep Rn[9:5] and Rt[4:0])
    elif (w & 0x3B000000) == 0x39000000:
        mask = 0xFFC003FF
    # LDUR / STUR unscaled signed imm9 on non-SP base (keep size/op/Rn/Rt; preserve STR/LDR SP writeback)
    elif (w & 0x3B200C00) == 0x38000000 and ((w >> 5) & 0x1F) != 31:
        mask = 0xFFE00FFF
    # STP / LDP signed offset: mask ONLY imm7[21:15], preserving Rt2[14:10], Rn[9:5], Rt[4:0]
    elif (w & 0x3A000000) == 0x28000000:
        mask = 0xFFC07FFF
    else:
        mask = 0xFFFFFFFF
    return (w & mask), mask


def mask_armv7_arm_word(word: int) -> tuple[int, int]:
    """Return ``(masked_value, mask)`` for a 32-bit little-endian ARM32 instruction."""
    w = word & 0xFFFFFFFF
    top = (w >> 24) & 0x0F
    if top in (0xA, 0xB):  # B / BL imm24
        mask = 0xFF000000
    elif (w & 0x0FB00000) == 0x03000000:  # MOVW / MOVT imm16 (keep cond/op/Rd)
        mask = 0xFFF0F000
    elif (w & 0x0E000000) == 0x04000000:  # LDR / STR imm12 (keep Rn/Rd)
        mask = 0xFFFFF000
    elif (w & 0x0E400090) == 0x00400090 and (w & 0x000000F0) != 0x00000090:  # LDRH/STRH/LDRD/STRD/LDRSB/LDRSH imm8
        mask = 0xFFF0F0F0
    else:
        mask = 0xFFFFFFFF
    return (w & mask), mask


def mask_armv7_thumb_halfword(hw: int, next_hw: int | None = None) -> tuple[int, int, int]:
    """Return ``(masked_val, mask, unit_bytes)`` for Thumb-16 (2B) or Thumb-32 (4B)."""
    h1 = hw & 0xFFFF
    # 32-bit Thumb-2 instruction prefix: 11101, 11110, 11111
    if (h1 & 0xF800) in (0xE800, 0xF000, 0xF800) and next_hw is not None:
        h2 = next_hw & 0xFFFF
        w32 = (h1 << 16) | h2
        # Thumb-2 branches & miscellaneous control (ARMv7-A A6.3.4):
        # decode branch form before masking displacement; preserve cond on T3
        # conditional branches and keep exact opcodes for hints/barriers/system insns.
        if (h1 & 0xF800) == 0xF000 and (h2 & 0x8000) == 0x8000:
            h2_op = h2 & 0xD000
            if h2_op in (0x9000, 0xD000):  # B.W (T4), BL (T1)
                mask = 0xF800D000
            elif h2_op == 0xC000 and (h2 & 0x0001) == 0:  # BLX (T2)
                mask = 0xF800D001
            elif h2_op == 0x8000 and (h1 & 0x0380) != 0x0380:  # B<cond>.W (T3): preserve cond=h1[9:6]
                mask = 0xFBC0D000
            else:  # Hints/barriers/system control (NOP.W, DSB/DMB/ISB, MRS/MSR, etc.)
                mask = 0xFFFFFFFF
        # MOVW / MOVT (T3): 11110 i 10 x100 imm4 / 0 imm3 Rd imm8 (preserve Rd[11:8])
        elif (h1 & 0xFBF0) in (0xF240, 0xF2C0) and (h2 & 0x8000) == 0:
            mask = 0xFBF08F00
        # LDR/STR.W imm12 (U=1 bit 7 of h1): preserve h1 (incl. Rn[3:0]) and Rt[15:12] of h2; mask ONLY imm12[11:0]
        elif (h1 & 0xFE80) == 0xF880:
            mask = 0xFFFFF000
        # LDRD/STRD imm8 (P=1 or W=1): preserve P/U/W/L/Rn/Rt/Rt2; mask ONLY imm8[7:0]
        elif (h1 & 0xFE40) == 0xE840 and (h1 & 0x0120) != 0:
            mask = 0xFFFFFF00
        # LDR/STR.W T4 immediate (negative/pre/post-index): preserve op/Rn/Rt/P/U/W; mask ONLY imm8[7:0]
        elif (
            (h1 & 0xFE80) == 0xF800
            and (h1 & 0x000F) != 0x000F
            and (h2 & 0x0800) != 0
            and (h2 & 0x0700) in (0x0100, 0x0300, 0x0400, 0x0500, 0x0700)
        ):
            mask = 0xFFFFFF00
        else:
            mask = 0xFFFFFFFF
        return (w32 & mask), mask, 4

    # 16-bit Thumb instruction
    if (h1 & 0xF800) == 0x4800:  # LDR rt, [pc, #imm8]
        mask = 0xFF00
    elif (h1 & 0xF000) == 0xD000:  # B.cond imm8
        mask = 0xFF00
    elif (h1 & 0xF800) == 0xE000:  # B imm11
        mask = 0xF800
    elif (h1 & 0xF500) == 0xB100:  # CBZ / CBNZ
        mask = 0xFD07
    elif (h1 & 0xE000) == 0x6000:  # LDR/STR imm5 (preserve Rn[5:3] and Rt[2:0])
        mask = 0xF83F
    else:
        mask = 0xFFFF
    return (h1 & mask), mask, 2


def _arm64_written_regs(w: int) -> frozenset[int]:
    # All GPRs (0..30) written by an AArch64 insn: Rd, Rt/Rt2 of loads, Rn on pre/post-index writeback,
    # and caller-saved regs clobbered by BL/BLR.
    if (w & 0xFC000000) == 0x94000000 or (w & 0xFFFFFC1F) == 0xD63F0000:  # BL / BLR
        return frozenset(range(19)) | {30}
    if (
        (w & 0xFC000000) == 0x14000000          # B
        or (w & 0xFF000010) == 0x54000000       # B.cond
        or (w & 0x7E000000) == 0x34000000       # CBZ / CBNZ
        or (w & 0x7E000000) == 0x36000000       # TBZ / TBNZ
        or (w & 0xFE000000) == 0xD6000000       # BR / RET / RETAA / RETAB
        or (w & 0xFFFFF000) == 0xD5032000       # HINT / NOP / BTI / PACIASP
    ):
        return frozenset()
    written: set[int] = set()
    if ((w >> 25) & 5) == 4:  # load/store group
        simd = (w >> 26) & 1
        rn = (w >> 5) & 0x1F
        if (w & 0x3A000000) == 0x28000000:  # LDP / STP (GPR and SIMD; bit 26 is V)
            if (w >> 22) & 1 and not simd:
                written.add(w & 0x1F)
                written.add((w >> 10) & 0x1F)
            if ((w >> 23) & 3) in (1, 3):  # post-index / pre-index writeback
                written.add(rn)
        elif (w & 0x3B000000) == 0x39000000 or (w & 0x3B200000) == 0x38000000:  # LDR / STR imm
            if ((w >> 22) & 3) != 0 and not simd:
                written.add(w & 0x1F)
            if (w & 0x3B200000) == 0x38000000 and ((w >> 10) & 3) in (1, 3):
                written.add(rn)
        elif not simd:
            written.add(w & 0x1F)  # other loads/exclusives: clear conservatively
    else:
        written.add(w & 0x1F)
    return frozenset(r for r in written if r < 31)


def extract_masked_pattern(code: bytes, abi: str, isa_mode: str, max_units: int = 12) -> list[list[int]]:
    """Extract deterministic relocation-masked instruction units ``[[val, mask, width_bytes], ...]``."""
    units: list[list[int]] = []
    if abi == "arm64-v8a":
        # Track ADRP target registers across a sliding window; clear immediately on ANY overwrite of Rd!
        adrp_reg_age: dict[int, int] = {}
        n_words = min(len(code) // 4, max_units)
        for i in range(n_words):
            w = struct.unpack_from("<I", code, i * 4)[0]
            active_regs = frozenset(
                reg for reg, born in adrp_reg_age.items() if (i - born) <= _ADRP_TRACK_WINDOW
            )
            val, mask = mask_arm64_word(w, adrp_regs=active_regs)
            units.append([val, mask, 4])
            if (w & 0x9F000000) == 0x90000000:  # ADRP Xd
                adrp_reg_age[w & 0x1F] = i
            else:
                for reg in _arm64_written_regs(w):
                    adrp_reg_age.pop(reg, None)
        return units

    if isa_mode == "arm":
        n_words = min(len(code) // 4, max_units)
        for i in range(n_words):
            w = struct.unpack_from("<I", code, i * 4)[0]
            val, mask = mask_armv7_arm_word(w)
            units.append([val, mask, 4])
        return units

    # Thumb / Thumb-2 variable 2B/4B stream
    pos = 0
    while pos + 2 <= len(code) and len(units) < max_units:
        h1 = struct.unpack_from("<H", code, pos)[0]
        h2 = struct.unpack_from("<H", code, pos + 2)[0] if pos + 4 <= len(code) else None
        val, mask, width = mask_armv7_thumb_halfword(h1, h2)
        units.append([val, mask, width])
        pos += width
    return units


def _is_generic_prologue_unit(val: int, mask: int, width: int, abi: str, isa_mode: str) -> bool:
    """Return True for ubiquitous prologue/setup instructions that flood anchor hit caps in real ELFs."""
    if abi == "arm64-v8a":
        if width != 4 or mask != 0xFFFFFFFF:
            return True
        return (
            (val & 0xFF8003FF) == 0x910003FD                 # MOV x29, sp / ADD x29, sp, #imm
            or val in (0xD503233F, 0xD503245F, 0xD50324DF, 0xD503201F)  # PACIASP / BTI / NOP
            or (val & 0xFFC003E0) == 0xA98003E0              # STP x..., [sp, #-imm]!
            or (val & 0xFF8003FF) == 0xD10003FF              # SUB sp, sp, #imm
            or (val & 0xFFE0FFE0) == 0xAA0003E0              # MOV xD, xM (ubiquitous register copy)
            or (val & 0xFFE0FFE0) == 0x2A0003E0              # MOV wD, wM (ubiquitous 32-bit reg copy)
            or val in (0x7100001F, 0xF100001F)               # CMP w0, #0 / CMP x0, #0
            or (val & 0xFFFFFFE0) == 0xD2800000              # MOV xD, #0 (stack-canary zeroing)
        )
    if isa_mode == "arm":
        if width != 4 or mask != 0xFFFFFFFF:
            return True
        return (
            (val & 0xFFFF0000) == 0xE92D0000                 # PUSH {...}
            or (val & 0xFFFFF000) == 0xE24DD000              # SUB sp, sp, #imm
            or (val & 0xFFFF0FF0) == 0xE1A00000              # MOV rD, rM
            or (val & 0x0FEF0FF0) == 0x008F0000              # ADD rD, pc, rM (PIC)
            or (val & 0x0FE00FFF) == 0x0080000F              # ADD rD, rN, pc (PIC)
            or (val & 0xFFFF0FFF) == 0xE3A00000              # MOV rD, #0
            or (val & 0xFFF0FFFF) == 0xE3500000              # CMP rD, #0
            or ((val & 0xFFF00FF0) == 0xE7900000 and ((val >> 16) & 0xF) != 12)  # LDR rD, [rN, rM] (non-r12)
            or (val & 0xFFFF0FFF) == 0xE2500000              # SUBS rD, r0, #0 (ubiquitous null-check)
            or (val & 0xFFF00FF0) == 0xE0300000              # EORS rD, rN, rM (ubiquitous stack-canary check)
            or (val & 0xFFFF0000) == 0xE2800000              # ADD rD, r0, #imm (struct-field offset drifts across versions)
            or val == 0xE320F000                             # NOP
        )
    # Thumb / Thumb-2
    if width == 2:
        if mask != 0xFFFF:
            return True
        return (
            (val & 0xFE00) == 0xB400                         # PUSH {...}
            or (val & 0xFF80) == 0xB080                      # SUB sp, #imm
            or (val & 0xFF00) == 0x4600                      # MOV rD, rM
            or (val & 0xFF78) == 0x4478                      # ADD rD, pc (ubiquitous Thumb PIC)
            or ((val & 0xF800) == 0x9000 and (val & 0xFF) <= 4)  # STR rD, [sp, #0..16] (small stack-slot drifts)
            or val == 0xBF00                                 # NOP
        )
    if width == 4:
        if mask != 0xFFFFFFFF:
            return True
        return (
            (val >> 16) == 0xE92D                            # PUSH.W {...}
            or (val & 0xFBF08000) == 0xF1000000              # ADD.W rD, r0, #imm (struct-field offset drifts)
            or (val & 0xFFF08000) == 0xF5000000              # ADD.W rD, r0, #imm (struct-field offset drifts)
        )
    return True


def _pack_pattern_unit(u_val: int, u_w: int, abi: str, isa_mode: str) -> bytes:
    if u_w == 4:
        if abi == "armeabi-v7a" and isa_mode == "thumb":
            return struct.pack("<HH", (u_val >> 16) & 0xFFFF, u_val & 0xFFFF)
        return struct.pack("<I", u_val)
    return struct.pack("<H", u_val)


def _select_signature_anchor_span(
    pattern: list[list[int]],
    abi: str,
    isa_mode: str,
) -> tuple[bytes | None, int, int | None, int]:
    """Select a high-specificity contiguous unmasked byte anchor (2..8B), avoiding generic prologues.

    Returns ``(anchor_bytes, anchor_rel_byte_offset, anchor_unit_index, anchor_unit_count)``.
    """
    n = len(pattern)
    if n == 0:
        return None, 0, None, 0

    offsets: list[int] = []
    unmasked: list[bool] = []
    non_generic: list[bool] = []
    rel_pos = 0
    for u_val, u_mask, u_w in pattern:
        offsets.append(rel_pos)
        is_full = (u_w == 4 and u_mask == 0xFFFFFFFF) or (u_w == 2 and u_mask == 0xFFFF)
        unmasked.append(is_full)
        non_generic.append(is_full and not _is_generic_prologue_unit(u_val, u_mask, u_w, abi, isa_mode))
        rel_pos += u_w

    best_key: tuple[int, int, int] | None = None
    best_span: tuple[int, int] | None = None
    has_any_non_generic = any(non_generic)
    eligible = non_generic if has_any_non_generic else unmasked
    for i in range(n):
        if not eligible[i]:
            continue
        cur_bytes = 0
        for j in range(i, n):
            if not eligible[j]:
                break
            u_w = pattern[j][2]
            if cur_bytes + u_w > 8:
                break
            cur_bytes += u_w
            # Prefer longer contiguous eligible runs (up to 8B), then earliest start index.
            key = (cur_bytes, j - i + 1, -i)
            if best_key is None or key > best_key:
                best_key = key
                best_span = (i, j + 1)

    if best_span is None:
        return None, 0, None, 0
    start_i, end_i = best_span
    anchor_bytes = b"".join(
        _pack_pattern_unit(pattern[k][0], pattern[k][2], abi, isa_mode)
        for k in range(start_i, end_i)
    )
    return anchor_bytes, offsets[start_i], start_i, end_i - start_i


def _select_signature_anchor_spans(
    pattern: list[list[int]],
    abi: str,
    isa_mode: str,
    max_anchors: int = 3,
) -> list[tuple[bytes, int, tuple[int, int]]]:
    """Select up to ``max_anchors`` disjoint unmasked byte anchor spans ``(anchor_bytes, rel_off, (start_i, end_i))``.

    Span 0 is always the canonical primary span from ``_select_signature_anchor_span``.
    Additional spans (each >= 4 bytes of non-generic unmasked units) provide cross-version
    and ``-Os`` / ``armeabi-v7a`` drift resilience without relaxing full-pattern or prologue checks.
    """
    primary_bytes, primary_rel, primary_idx, primary_cnt = _select_signature_anchor_span(pattern, abi, isa_mode)
    if primary_bytes is None or primary_idx is None or primary_cnt <= 0:
        return []
    spans: list[tuple[bytes, int, tuple[int, int]]] = [
        (primary_bytes, primary_rel, (primary_idx, primary_idx + primary_cnt))
    ]
    if max_anchors <= 1 or len(pattern) < 4:
        return spans

    n = len(pattern)
    offsets: list[int] = []
    unmasked: list[bool] = []
    non_generic: list[bool] = []
    rel_pos = 0
    for u_val, u_mask, u_w in pattern:
        offsets.append(rel_pos)
        is_full = (u_w == 4 and u_mask == 0xFFFFFFFF) or (u_w == 2 and u_mask == 0xFFFF)
        unmasked.append(is_full)
        non_generic.append(is_full and not _is_generic_prologue_unit(u_val, u_mask, u_w, abi, isa_mode))
        rel_pos += u_w

    used = [False] * n
    for k in range(primary_idx, primary_idx + primary_cnt):
        used[k] = True

    while len(spans) < max_anchors:
        best_key: tuple[int, int, int] | None = None
        best_span: tuple[int, int] | None = None
        for pool in (non_generic, unmasked):
            for i in range(n):
                if used[i] or not pool[i]:
                    continue
                cur_bytes = 0
                for j in range(i, n):
                    if used[j] or not pool[j]:
                        break
                    u_w = pattern[j][2]
                    if cur_bytes + u_w > 8:
                        break
                    cur_bytes += u_w
                    if cur_bytes >= 4 or (n <= 5 and cur_bytes >= 2):
                        key = (cur_bytes, j - i + 1, -i)
                        if best_key is None or key > best_key:
                            best_key = key
                            best_span = (i, j + 1)
            if best_span is not None:
                break
        if best_span is None:
            break
        start_i, end_i = best_span
        for k in range(start_i, end_i):
            used[k] = True
        anc_bytes = b"".join(
            _pack_pattern_unit(pattern[k][0], pattern[k][2], abi, isa_mode)
            for k in range(start_i, end_i)
        )
        spans.append((anc_bytes, offsets[start_i], (start_i, end_i)))
    return spans


def select_signature_anchor(
    pattern: list[list[int]],
    abi: str,
    isa_mode: str,
) -> tuple[bytes | None, int, int | None]:
    """Select the exact unmasked anchor run used identically by both fast scanner and scorer.

    Returns ``(anchor_bytes, anchor_rel_byte_offset, anchor_unit_index)``.
    """
    anchor_bytes, anchor_rel, anchor_idx, _ = _select_signature_anchor_span(pattern, abi, isa_mode)
    return anchor_bytes, anchor_rel, anchor_idx


_UNPACK_U2 = struct.Struct("<H").unpack_from


def _match_masked_pattern_counts(
    code: bytes | memoryview,
    offset: int,
    pattern: list[list[int]],
    abi: str,
    isa_mode: str,
    *,
    require_anchor: bool = True,
    required_idx: int | None = None,
    required_span: tuple[int, int] | None = None,
    min_ratio: float = 0.0,
) -> tuple[int, int]:
    """Return exact ``(matched_units, total_units)`` at ``code[offset:]`` (``(0, n)`` on failure)."""
    n_pat = len(pattern)
    if n_pat == 0 or offset < 0:
        return 0, n_pat
    if require_anchor and required_span is None:
        if required_idx is not None:
            required_span = (required_idx, required_idx + 1)
        else:
            _, _, anchor_idx, anchor_cnt = _select_signature_anchor_span(pattern, abi, isa_mode)
            if anchor_idx is not None and anchor_cnt > 0:
                required_span = (anchor_idx, anchor_idx + anchor_cnt)
            else:
                required_span = (0, 1)
    req_lo = required_span[0] if required_span is not None else -1
    req_hi = required_span[1] if required_span is not None else -1
    is_thumb = abi == "armeabi-v7a" and isa_mode == "thumb"
    code_len = len(code)
    pos = offset
    matched = 0
    if not is_thumb:
        if offset + n_pat * 4 > code_len:
            return 0, n_pat
        max_miss = n_pat - math.ceil(min_ratio * n_pat) if min_ratio > 0.0 else n_pat
        misses = 0
        words = struct.unpack_from(f"<{n_pat}I", code, offset)
        for idx, (val, mask, _width) in enumerate(pattern):
            if (words[idx] & mask) == val:
                matched += 1
            else:
                if require_anchor and req_lo <= idx < req_hi:
                    return 0, n_pat
                misses += 1
                if misses > max_miss:
                    return 0, n_pat
        return matched, n_pat
    unpack_u2 = _UNPACK_U2
    max_miss = n_pat - math.ceil(min_ratio * n_pat) if min_ratio > 0.0 else n_pat
    misses = 0
    for idx, (val, mask, width) in enumerate(pattern):
        if pos + 2 > code_len:
            return 0, n_pat
        h1 = unpack_u2(code, pos)[0]
        # Reject Thumb 16-bit/32-bit width mismatches before fuzzy scoring so half of a
        # 32-bit Thumb-2 instruction can never score as an independent 16-bit match.
        if (4 if h1 >= 0xE800 else 2) != width:
            return 0, n_pat
        if width == 4:
            if pos + 4 > code_len:
                return 0, n_pat
            raw = (h1 << 16) | unpack_u2(code, pos + 2)[0]
        else:
            raw = h1
        if (raw & mask) == val:
            matched += 1
        else:
            if require_anchor and req_lo <= idx < req_hi:
                return 0, n_pat
            misses += 1
            if misses > max_miss:
                return 0, n_pat
        pos += width
    return matched, n_pat


def match_masked_pattern(
    code: bytes | memoryview,
    offset: int,
    pattern: list[list[int]],
    abi: str,
    isa_mode: str,
    *,
    require_anchor: bool = True,
    required_idx: int | None = None,
    min_ratio: float = 0.0,
) -> float:
    """Return exact fraction of pattern units matching at ``code[offset:]`` (0.0 if bounds/anchor fail).

    When ``require_anchor=True``, the canonical unmasked anchor unit selected by
    ``select_signature_anchor`` (or unit 0 if no unmasked unit exists) MUST match
    so the fast scanner and reference scorer evaluate the exact same candidate set.
    """
    matched, n_pat = _match_masked_pattern_counts(
        code,
        offset,
        pattern,
        abi,
        isa_mode,
        require_anchor=require_anchor,
        required_idx=required_idx,
        min_ratio=min_ratio,
    )
    return (matched / n_pat) if n_pat else 0.0


# ---------------------------------------------------------------------------
# Strict JSON Signature Bank Validator
# ---------------------------------------------------------------------------

def _check_json_limits(
    obj: Any,
    *,
    max_depth: int = _MAX_JSON_NESTING_DEPTH,
    max_nodes: int = _MAX_JSON_NODES,
    max_bytes: int = _MAX_SIGNATURES_JSON_BYTES,
) -> None:
    """Iterative pre-copy/pre-hash guard: enforces depth, total nodes, cumulative byte budget,
    and rejects cycles or shared-container DAG aliasing before deepcopy/json.dumps."""
    stack: list[tuple[Any, int]] = [(obj, 0)]
    seen_containers: set[int] = set()
    reserved = 1  # visited + queued nodes; checked BEFORE enqueueing children
    est_bytes = 0
    while stack:
        cur, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"json_nesting_depth_exceeded:{depth}>{max_depth}")

        if isinstance(cur, dict):
            cid = id(cur)
            if cid in seen_containers:
                raise ValueError("shared_or_cyclic_container_rejected")
            seen_containers.add(cid)
            n_children = len(cur)
            if reserved + n_children > max_nodes:
                raise ValueError(f"json_node_count_exceeded:{reserved + n_children}>{max_nodes}")
            reserved += n_children
            est_bytes += 2 + n_children * 2
            if est_bytes > max_bytes:
                raise ValueError(f"signatures_payload_exceeds_budget:{est_bytes}")
            for k, v in cur.items():
                if not isinstance(k, str):
                    raise ValueError(f"non_string_json_key:{type(k).__name__}")
                if len(k) + 2 > max_bytes - est_bytes:
                    raise ValueError(f"signatures_payload_exceeds_budget:{est_bytes + len(k) + 2}")
                est_bytes += len(k.encode("utf-8")) + 2
                if est_bytes > max_bytes:
                    raise ValueError(f"signatures_payload_exceeds_budget:{est_bytes}")
                stack.append((v, depth + 1))
        elif isinstance(cur, list):
            cid = id(cur)
            if cid in seen_containers:
                raise ValueError("shared_or_cyclic_container_rejected")
            seen_containers.add(cid)
            n_children = len(cur)
            if reserved + n_children > max_nodes:
                raise ValueError(f"json_node_count_exceeded:{reserved + n_children}>{max_nodes}")
            reserved += n_children
            est_bytes += 2 + n_children
            if est_bytes > max_bytes:
                raise ValueError(f"signatures_payload_exceeds_budget:{est_bytes}")
            for v in cur:
                stack.append((v, depth + 1))
        elif isinstance(cur, str):
            if len(cur) + 2 > max_bytes - est_bytes:
                raise ValueError(f"signatures_payload_exceeds_budget:{est_bytes + len(cur) + 2}")
            est_bytes += len(cur.encode("utf-8")) + 2
        elif isinstance(cur, bool) or cur is None:
            est_bytes += 5
        elif isinstance(cur, int):
            if cur.bit_length() > 256:
                raise ValueError("json_int_bit_length_exceeded")
            est_bytes += max(1, (cur.bit_length() // 3) + 2)
        elif isinstance(cur, float):
            if not math.isfinite(cur):
                raise ValueError("nonfinite_json_float")
            est_bytes += 24
        else:
            raise ValueError(f"unsupported_json_value_type:{type(cur).__name__}")

        if est_bytes > max_bytes:
            raise ValueError(f"signatures_payload_exceeds_budget:{est_bytes}")


def _validate_structure_and_bounds(payload: dict[str, Any]) -> None:
    """Validate schema, bounds, anchor limits, and bit-specificity BEFORE hashing or deep-copying."""
    if not isinstance(payload, dict):
        raise ValueError("signatures_root_not_object")
    _check_json_limits(payload)
    if payload.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"unexpected_schema_version:{payload.get('schema_version')}")
    targets_val = payload.get("targets")
    if not isinstance(targets_val, (list, tuple)) or tuple(targets_val) != TARGETS:
        raise ValueError("targets_mismatch")

    abi_banks = payload.get("abi_banks")
    if not isinstance(abi_banks, dict):
        raise ValueError("missing_abi_banks")

    total_sigs = 0
    for abi in SUPPORTED_ABIS:
        bank = abi_banks.get(abi)
        if not isinstance(bank, dict):
            raise ValueError(f"missing_abi_bank:{abi}")
        if bank.keys() != set(TARGETS):
            raise ValueError(f"bank_target_keys_mismatch:{abi}")
        for target in TARGETS:
            tcfg = bank.get(target)
            if not isinstance(tcfg, dict):
                raise ValueError(f"missing_target_cfg:{abi}.{target}")
            thr = tcfg.get("min_score_threshold")
            margin = tcfg.get("min_ambiguity_margin")
            if (
                isinstance(thr, bool)
                or not isinstance(thr, (int, float))
                or not math.isfinite(thr)
                or thr < _MIN_SCORE_THRESHOLD
                or thr > 2.0
            ):
                raise ValueError(f"invalid_min_score_threshold:{abi}.{target}")
            if (
                isinstance(margin, bool)
                or not isinstance(margin, (int, float))
                or not math.isfinite(margin)
                or margin < _MIN_AMBIGUITY_MARGIN
                or margin > 1.0
            ):
                raise ValueError(f"invalid_min_ambiguity_margin:{abi}.{target}")
            for list_key in ("string_anchors", "forbidden_strings"):
                str_list = tcfg.get(list_key, [])
                if not isinstance(str_list, list) or len(str_list) > _MAX_ANCHOR_STRINGS:
                    raise ValueError(f"invalid_{list_key}:{abi}.{target}")
                for s in str_list:
                    if not isinstance(s, str) or not s or len(s.encode("utf-8")) > _MAX_ANCHOR_STRING_BYTES:
                        raise ValueError(f"invalid_{list_key}:{abi}.{target}")
            sigs = tcfg.get("signatures")
            if not isinstance(sigs, list) or len(sigs) > _MAX_SIGS_PER_TARGET:
                raise ValueError(f"invalid_signatures:{abi}.{target}")
            total_sigs += len(sigs)
            if total_sigs > _MAX_TOTAL_SIGS:
                raise ValueError(f"too_many_total_signatures:{total_sigs}>{_MAX_TOTAL_SIGS}")
            for sig in sigs:
                if not isinstance(sig, dict):
                    raise ValueError("signature_not_object")
                isa = sig.get("isa_mode")
                if isa not in ("arm64", "thumb", "arm"):
                    raise ValueError(f"invalid_isa_mode:{isa}")
                if (abi == "arm64-v8a" and isa != "arm64") or (abi == "armeabi-v7a" and isa not in ("thumb", "arm")):
                    raise ValueError(f"isa_abi_mismatch:{abi}.{target}:{isa}")
                pat = sig.get("pattern")
                csigs = sig.get("callee_signatures")
                has_callee_sigs = isinstance(csigs, list) and len(csigs) > 0
                min_pat_words = 2 if has_callee_sigs else 3
                if not isinstance(pat, list) or not (min_pat_words <= len(pat) <= _MAX_PAT_WORDS):
                    raise ValueError(f"invalid_pattern_len:{abi}.{target}")
                req_xref = sig.get("require_xref", False)
                if not isinstance(req_xref, bool):
                    raise ValueError(f"invalid_require_xref:{abi}.{target}")
                pat_bytes = 0
                unmasked_bits = 0
                for unit in pat:
                    if (
                        not isinstance(unit, list)
                        or len(unit) != 3
                        or any(isinstance(x, bool) or not isinstance(x, int) for x in unit)
                        or unit[2] not in (2, 4)
                        or (isa in ("arm64", "arm") and unit[2] != 4)
                    ):
                        raise ValueError(f"invalid_pattern_unit:{abi}.{target}")
                    max_u = (1 << (unit[2] * 8)) - 1
                    if not (0 <= unit[0] <= max_u and 0 <= unit[1] <= max_u) or (unit[0] & unit[1]) != unit[0]:
                        raise ValueError(f"invalid_pattern_unit_bits:{abi}.{target}")
                    pat_bytes += unit[2]
                    unmasked_bits += unit[1].bit_count()
                if pat_bytes > _MAX_SIG_BYTE_LEN:
                    raise ValueError(f"pattern_byte_len_exceeded:{abi}.{target}:{pat_bytes}")
                if unmasked_bits < _MIN_UNMASKED_BITS:
                    raise ValueError(f"insufficient_unmasked_bits:{abi}.{target}:{unmasked_bits}")
                min_match = sig.get("min_match_ratio")
                if isinstance(min_match, bool) or not isinstance(min_match, (int, float)) or not math.isfinite(min_match) or not (0.5 <= min_match <= 1.0):
                    raise ValueError(f"invalid_min_match_ratio:{abi}.{target}")
                sig_w = sig.get("weight", 1.0)
                if isinstance(sig_w, bool) or not isinstance(sig_w, (int, float)) or not math.isfinite(sig_w) or not (0.0 < sig_w <= _MAX_SIGNATURE_WEIGHT):
                    raise ValueError(f"invalid_signature_weight:{abi}.{target}")
                sbounds = sig.get("stack_frame_bounds")
                if (
                    not isinstance(sbounds, list)
                    or len(sbounds) != 2
                    or any(isinstance(x, bool) or not isinstance(x, int) for x in sbounds)
                    or sbounds[0] < 0
                    or sbounds[0] > sbounds[1]
                ):
                    raise ValueError(f"invalid_stack_bounds:{abi}.{target}")
                csigs = sig.get("callee_signatures")
                if csigs is not None:
                    if not isinstance(csigs, list) or len(csigs) > _MAX_CALLEE_SIGS:
                        raise ValueError(f"invalid_callee_signatures:{abi}.{target}")
                    if has_callee_sigs is False and len(pat) < 3:
                        raise ValueError(f"invalid_pattern_len:{abi}.{target}")
                    total_callee_bits = 0
                    for cs in csigs:
                        if not isinstance(cs, dict):
                            raise ValueError(f"callee_signature_not_object:{abi}.{target}")
                        cord = cs.get("call_ord")
                        if isinstance(cord, bool) or not isinstance(cord, int) or not (0 <= cord <= 3):
                            raise ValueError(f"invalid_callee_call_ord:{abi}.{target}")
                        c_isa = cs.get("isa_mode")
                        if (abi == "arm64-v8a" and c_isa != "arm64") or (
                            abi == "armeabi-v7a" and c_isa not in ("thumb", "arm")
                        ):
                            raise ValueError(f"invalid_callee_isa_mode:{abi}.{target}:{c_isa}")
                        c_pat = cs.get("pattern")
                        if not isinstance(c_pat, list) or not (3 <= len(c_pat) <= _MAX_CALLEE_PAT_WORDS):
                            raise ValueError(f"invalid_callee_pattern_len:{abi}.{target}")
                        c_bytes = 0
                        c_bits = 0
                        for cu in c_pat:
                            if (
                                not isinstance(cu, list)
                                or len(cu) != 3
                                or any(isinstance(x, bool) or not isinstance(x, int) for x in cu)
                                or cu[2] not in (2, 4)
                                or (c_isa in ("arm64", "arm") and cu[2] != 4)
                            ):
                                raise ValueError(f"invalid_callee_pattern_unit:{abi}.{target}")
                            c_max = (1 << (cu[2] * 8)) - 1
                            if not (0 <= cu[0] <= c_max and 0 <= cu[1] <= c_max) or (cu[0] & cu[1]) != cu[0]:
                                raise ValueError(f"invalid_callee_pattern_unit_bits:{abi}.{target}")
                            c_bytes += cu[2]
                            c_bits += cu[1].bit_count()
                        if c_bytes > _MAX_SIG_BYTE_LEN or c_bits < _MIN_UNMASKED_BITS:
                            raise ValueError(f"invalid_callee_pattern_specificity:{abi}.{target}")
                        total_callee_bits += c_bits
                        c_mmr = cs.get("min_match_ratio")
                        if (
                            isinstance(c_mmr, bool)
                            or not isinstance(c_mmr, (int, float))
                            or not math.isfinite(c_mmr)
                            or not (0.5 <= c_mmr <= 1.0)
                        ):
                            raise ValueError(f"invalid_callee_min_match_ratio:{abi}.{target}")
                    if len(pat) == 2 and (unmasked_bits + total_callee_bits) < _MIN_TWO_UNIT_COMBINED_BITS:
                        raise ValueError(
                            f"insufficient_two_unit_combined_bits:{abi}.{target}:{unmasked_bits + total_callee_bits}"
                        )


def validate_signatures_payload(payload: dict[str, Any]) -> dict[str, Any]:
    _validate_structure_and_bounds(payload)
    canonical = _canonical_bytes(_strip_digest_fields(payload))
    if len(canonical) > _MAX_SIGNATURES_JSON_BYTES:
        raise ValueError(f"signatures_payload_exceeds_budget:{len(canonical)}")
    sha = payload.get("canonical_payload_sha256")
    sd = payload.get("fxapk_stable_digest")
    expected_sha = hashlib.sha256(canonical).hexdigest()
    if not isinstance(sha, str) or len(sha) != 64 or expected_sha != sha:
        raise ValueError("canonical_payload_sha256_mismatch")
    d = hashlib.sha256()
    d.update(STABLE_DIGEST_NAMESPACE.encode("utf-8"))
    d.update(b"\0")
    d.update(canonical)
    if not isinstance(sd, str) or len(sd) != 64 or d.hexdigest() != sd:
        raise ValueError("fxapk_stable_digest_mismatch")
    return payload


# ---------------------------------------------------------------------------
# ELF Parser, .rodata String Xref Resolver, & Secondary Structural Verifier
# ---------------------------------------------------------------------------

# Windows Python builds can use a software SHA-256 implementation even when
# CNG supports hardware acceleration. BCryptHash is optional on older Windows.
_windows_sha256 = None
_windows_sha256_buf = None
if os.name == "nt":
    import ctypes

    _windows_sha256_buf = ctypes.create_string_buffer
    try:
        _windows_sha256 = ctypes.WinDLL("bcrypt.dll", winmode=0x800).BCryptHash  # LOAD_LIBRARY_SEARCH_SYSTEM32
        _windows_sha256.argtypes = (
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_char_p,
            ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
        )
        _windows_sha256.restype = ctypes.c_long
    except (AttributeError, OSError):
        _windows_sha256 = None


def _elf_sha256(data: bytes) -> str:
    if (
        _windows_sha256 is not None
        and _windows_sha256_buf is not None
        and type(data) is bytes
        and len(data) >= 256 * 1024
    ):
        digest = _windows_sha256_buf(32)
        # BCRYPT_SHA256_ALG_HANDLE is a predefined, stateless provider handle.
        if _windows_sha256(0x41, None, 0, data, len(data), digest, len(digest)) == 0:
            return digest.raw.hex()
    return hashlib.sha256(data).hexdigest()


def _normalize_mapped_ranges(
    ranges: list[tuple[int, int, int]],
) -> tuple[list[tuple[int, int, int]] | None, str | None]:
    """Deduplicate/merge compatible overlapping ranges and fail closed on conflicting file<->VA mappings."""
    if not ranges:
        return [], None
    by_file = sorted(ranges)
    merged: list[tuple[int, int, int]] = []
    m_append = merged.append
    va_ordered = True
    p_off = p_sz = p_va = p_end = 0
    for foff, sz, eva in by_file:
        if sz <= 0:
            continue
        fend = foff + sz
        if not merged:
            m_append((foff, sz, eva))
            p_off, p_sz, p_va, p_end = foff, sz, eva, fend
            continue
        if foff < p_end:
            if (p_va - p_off) != (eva - foff):
                return None, "conflicting_file_to_va_mapping"
            if fend > p_end:
                p_sz = fend - p_off
                p_end = fend
                merged[-1] = (p_off, p_sz, p_va)
        else:
            if eva < p_va:
                va_ordered = False
            elif eva < p_va + p_sz:
                return None, "conflicting_va_to_file_mapping"
            m_append((foff, sz, eva))
            p_off, p_sz, p_va, p_end = foff, sz, eva, fend

    if not merged:
        return [], None

    # Check overlapping virtual-address intervals mapping to different file offsets when not VA-monotonic
    if not va_ordered:
        by_va = sorted(merged, key=itemgetter(2))
        max_va_end = by_va[0][2] + by_va[0][1]
        for idx in range(1, len(by_va)):
            _c_off, c_sz, c_va = by_va[idx]
            if c_va < max_va_end:
                return None, "conflicting_va_to_file_mapping"
            c_end = c_va + c_sz
            if c_end > max_va_end:
                max_va_end = c_end

    return merged, None


def _intervals_overlap(
    left: list[tuple[int, int]],
    right: list[tuple[int, int]],
) -> bool:
    """Return True in O((N+M) log(N+M)) if any half-open interval in ``left`` overlaps ``right``."""
    if not left or not right:
        return False
    la = sorted(iv for iv in left if iv[1] > iv[0])
    rb = sorted(iv for iv in right if iv[1] > iv[0])
    if not la or not rb:
        return False
    i = j = 0
    n_a, n_b = len(la), len(rb)
    while i < n_a and j < n_b:
        a_lo, a_hi = la[i]
        b_lo, b_hi = rb[j]
        if a_lo < b_hi and b_lo < a_hi:
            return True
        if a_hi <= b_hi:
            i += 1
        else:
            j += 1
    return False


def _subtract_file_spans(
    ranges: list[tuple[int, int, int]],
    excluded: list[tuple[int, int]],
) -> list[tuple[int, int, int]]:
    """Subtract non-executable file-offset intervals ``[lo, hi)`` from ``(foff, sz, eva)`` ranges in O((N+M) log(N+M))."""
    if not excluded or not ranges:
        return list(ranges)
    merged: list[tuple[int, int]] = []
    m_append = merged.append
    m_lo = m_hi = 0
    for e_lo, e_hi in sorted(excluded):
        if e_hi <= e_lo:
            continue
        if merged and e_lo <= m_hi:
            if e_hi > m_hi:
                m_hi = e_hi
                merged[-1] = (m_lo, m_hi)
        else:
            m_append((e_lo, e_hi))
            m_lo, m_hi = e_lo, e_hi
    if not merged:
        return list(ranges)
    r_sorted = sorted(ranges)
    # Fast disjoint check when all excluded spans lie completely before or after all ranges
    if m_hi <= r_sorted[0][0] or merged[0][0] >= r_sorted[-1][0] + r_sorted[-1][1]:
        return r_sorted
    out: list[tuple[int, int, int]] = []
    out_append = out.append
    n_cuts = len(merged)
    cut_idx = 0
    for foff, sz, eva in r_sorted:
        cur_lo = foff
        r_hi = foff + sz
        if r_hi <= cur_lo:
            continue
        while cut_idx < n_cuts and merged[cut_idx][1] <= cur_lo:
            cut_idx += 1
        j = cut_idx
        while j < n_cuts and merged[j][0] < r_hi:
            e_lo, e_hi = merged[j]
            if e_lo > cur_lo:
                out_append((cur_lo, e_lo - cur_lo, eva + (cur_lo - foff)))
            if e_hi > cur_lo:
                cur_lo = e_hi
            if cur_lo >= r_hi:
                break
            j += 1
        if cur_lo < r_hi:
            out_append((cur_lo, r_hi - cur_lo, eva + (cur_lo - foff)))
    return out


def _snapshot_elf_bytes(data: Any) -> tuple[bytes | None, dict[str, str] | None]:
    """Validate ELF input type & size cap before taking one immutable ``bytes`` snapshot."""
    if type(data) is bytes:
        if len(data) > _MAX_ELF_BYTES:
            return None, {"status": "unsupported", "reason": "elf_exceeds_128mib_budget"}
        return data, None
    if isinstance(data, (bytes, bytearray)):
        if len(data) > _MAX_ELF_BYTES:
            return None, {"status": "unsupported", "reason": "elf_exceeds_128mib_budget"}
        return bytes(data), None
    if isinstance(data, memoryview):
        if data.ndim != 1 or data.format not in ("B", "b", "c"):
            return None, {"status": "invalid", "reason": "non_bytes_input"}
        if data.nbytes > _MAX_ELF_BYTES:
            return None, {"status": "unsupported", "reason": "elf_exceeds_128mib_budget"}
        return data.tobytes(), None
    return None, {"status": "invalid", "reason": "non_bytes_input"}


_SHDR64_SCAN = struct.Struct("<IIQQQQ24x")
_SHDR32_SCAN = struct.Struct("<IIIIII16x")


def _parse_elf_layout(data: bytes | bytearray | memoryview, *, min_exec_bytes: dict[str, int] | None = None) -> dict[str, Any]:
    """Fail-closed ELF header + PT_LOAD + .rodata parser (pure stdlib struct)."""
    snap, snap_err = _snapshot_elf_bytes(data)
    if snap_err is not None or snap is None:
        return snap_err or {"status": "invalid", "reason": "non_bytes_input"}
    data = snap
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] != 1:
        return {"status": "invalid", "reason": "invalid_or_big_endian_elf_header"}
    bits = 64 if data[4] == 2 else 32
    try:
        hdr = struct.unpack_from("<" + ("HHIQQQIHHHHHH" if bits == 64 else "HHIIIIIHHHHHH"), data, 16)
    except struct.error:
        return {"status": "invalid", "reason": "truncated_elf_header"}
    if data[6] != 1 or hdr[0] not in (2, 3) or hdr[2] != 1 or hdr[7] != (64 if bits == 64 else 52):
        return {"status": "invalid", "reason": "invalid_elf_header_fields"}
    e_machine = hdr[1]
    phoff, shoff, phsize, phnum, shsize, shnum, shstrndx = (
        hdr[4], hdr[5], hdr[8], hdr[9], hdr[10], hdr[11], hdr[12]
    )
    if e_machine == 183 and bits == 64:
        abi = "arm64-v8a"
    elif e_machine == 40 and bits == 32:
        abi = "armeabi-v7a"
    else:
        return {"status": "unsupported", "reason": f"unsupported_machine:{e_machine}_bits:{bits}"}

    exp_shsize = 64 if bits == 64 else 40
    # Resolve ELF extended section count (e_shnum == 0 with e_shoff != 0) & SHN_XINDEX (0xFFFF)
    # from section header 0 BEFORE applying the 4,096-entry cap and SHF_EXECINSTR filtering!
    if shoff != 0 and (shnum == 0 or shstrndx == 0xFFFF):
        if shsize != exp_shsize:
            return {"status": "invalid", "reason": "invalid_table_entry_size"}
        if shoff + shsize > len(data):
            return {"status": "invalid", "reason": "elf_table_outside_file"}
        sh0 = struct.unpack_from("<IIQQQQIIQQ" if bits == 64 else "<IIIIIIIIII", data, shoff)
        if shnum == 0:
            if sh0[5] == 0:
                return {"status": "invalid", "reason": "invalid_extended_shnum"}
            shnum = int(sh0[5])
        if shstrndx == 0xFFFF:
            shstrndx = int(sh0[6])

    if phnum == 65535 or phnum > _MAX_PH_SH_ENTRIES or shnum > _MAX_PH_SH_ENTRIES:
        return {"status": "unsupported", "reason": "excessive_elf_tables"}
    if (phnum and phsize != (56 if bits == 64 else 32)) or (shnum and shsize != exp_shsize):
        return {"status": "invalid", "reason": "invalid_table_entry_size"}
    if phoff + phsize * phnum > len(data) or (shnum and (shoff == 0 or shoff + shsize * shnum > len(data))):
        return {"status": "invalid", "reason": "elf_table_outside_file"}

    def load_segments():
        fmt = "<IIQQQQQQ" if bits == 64 else "<IIIIIIII"
        table = memoryview(data)[phoff:phoff + phsize * phnum]
        for ph in struct.iter_unpack(fmt, table):
            if ph[0] != 1:
                continue
            if bits == 64:
                _, flags, offset, va, _, size, memsz, align = ph
            else:
                _, offset, va, _, size, memsz, flags, align = ph
            if align > 1 and (align & (align - 1) or (offset - va) % align):
                raise ValueError("invalid_pt_load_alignment")
            if size > memsz or offset + size > len(data):
                raise ValueError("invalid_pt_load")
            yield offset, va, size, memsz, flags

    try:
        if min_exec_bytes is not None and not shnum and phnum > 1:
            # Common fragmented negative: disjoint ordered executable segments, all
            # too short for any requested signature. No mappings need materializing.
            file_end = va_end = short_count = 0
            for offset, va, size, _, flags in load_segments():
                if (not flags & 1 or offset < file_end or va < va_end
                        or size >= min_exec_bytes[abi]):
                    break
                file_end, va_end = offset + size, va + size
                short_count += bool(size)
            else:
                if short_count:
                    return {"status": "ok", "abi": abi, "bits": bits, "elf_sha256": _elf_sha256(data),
                            "short_exec_ranges": short_count, "exec_loads": [], "ro_ranges": []}
        loads = [
            {"file_offset": offset, "elf_va": va, "file_size": size, "memory_size": memsz, "flags": flags}
            for offset, va, size, memsz, flags in load_segments()
        ]
    except ValueError as exc:
        return {"status": "invalid", "reason": str(exc)}

    raw_exec_loads = [s for s in loads if s["flags"] & 1]
    if not raw_exec_loads:
        return {"status": "invalid", "reason": "no_executable_pt_load"}

    elf_sha256 = _elf_sha256(data)

    norm_exec, exec_conflict = _normalize_mapped_ranges(
        [(s["file_offset"], s["file_size"], s["elf_va"]) for s in raw_exec_loads]
    )
    if exec_conflict is not None or not norm_exec:
        return {
            "status": "conflicting_exec_mappings" if exec_conflict else "invalid",
            "reason": "conflicting_exec_mappings" if exec_conflict else "empty_executable_pt_load",
            "abi": abi,
            "elf_sha256": elf_sha256,
        }
    exec_loads = [
        {"file_offset": foff, "file_size": sz, "elf_va": eva}
        for foff, sz, eva in norm_exec
    ]

    # Reconcile section headers against PT_LOAD segments when section headers exist:
    # 1. Reconcile SHF_ALLOC|SHF_EXECINSTR sections against exec_loads (fail closed on mismatch).
    # 2. Exclude all allocated non-executable sections (e.g. .rodata/.eh_frame/.note*) from exec scans.
    # 3. Locate .rodata range reconciled strictly against a readable file-backed PT_LOAD segment
    #    (fallback to readable non-exec PT_LOADs only when no section headers provide .rodata).
    readable_index: dict[int, tuple[list[int], list[int]]] = {}
    exec_index: dict[int, tuple[list[int], list[int]]] = {}
    if shnum:
        for seg in sorted(loads, key=lambda s: s["elf_va"]):
            if seg["flags"] & 4 and seg["file_size"]:
                va = seg["elf_va"]
                starts, ends = readable_index.setdefault(va - seg["file_offset"], ([], []))
                starts.append(va)
                ends.append(max(ends[-1] if ends else 0, va + seg["file_size"]))
        for seg in sorted(exec_loads, key=lambda s: s["elf_va"]):
            if seg["file_size"]:
                va = seg["elf_va"]
                starts, ends = exec_index.setdefault(va - seg["file_offset"], ([], []))
                starts.append(va)
                ends.append(max(ends[-1] if ends else 0, va + seg["file_size"]))

    raw_ro_ranges: list[tuple[int, int, int]] = []  # (file_off, size, elf_va)
    raw_exec_sec_ranges: list[tuple[int, int, int]] = []
    non_exec_file_spans: list[tuple[int, int]] = []
    saw_rodata_section = False
    if shnum > 0:
        s_fmt = "<IIQQQQIIQQ" if bits == 64 else "<IIIIIIIIII"
        shdr_scan = _SHDR64_SCAN if bits == 64 else _SHDR32_SCAN
        has_shstr = False
        shstr_off = shstr_sz = 0
        if shstrndx < shnum:
            shstr_ent = struct.unpack_from(s_fmt, data, shoff + shstrndx * shsize)
            shstr_off, shstr_sz = shstr_ent[4], shstr_ent[5]
            has_shstr = shstr_off <= len(data) and shstr_off + shstr_sz <= len(data)
        rodata_nul = b".rodata\x00"
        seen_name_rodata: dict[int, bool] = {}
        use_small_shstr = has_shstr and shstr_sz <= 65536
        rodata_offs: set[int] = set()
        if use_small_shstr:
            check_rodata_names = data.find(b".rodata", shstr_off, shstr_off + shstr_sz) != -1
            if check_rodata_names:
                shstr_end = shstr_off + shstr_sz
                cur_p = shstr_off
                while cur_p < shstr_end:
                    pos_r = data.find(rodata_nul, cur_p, shstr_end)
                    if pos_r < 0:
                        break
                    rodata_offs.add(pos_r - shstr_off)
                    cur_p = pos_r + 8
                if shstr_sz >= 7 and data[shstr_end - 7 : shstr_end] == b".rodata":
                    rodata_offs.add(shstr_sz - 7)
        else:
            check_rodata_names = has_shstr and shstr_sz > 65536
        single_exec = len(exec_loads) == 1
        se_delta = se_lo = se_hi = 0
        if single_exec:
            se0 = exec_loads[0]
            se_lo = se0["elf_va"]
            se_hi = se_lo + se0["file_size"]
            se_delta = se_lo - se0["file_offset"]
        exec_get = exec_index.get
        add_exec_sec = raw_exec_sec_ranges.append
        add_non_exec = non_exec_file_spans.append
        data_len = len(data)
        sh_table = memoryview(data)[shoff : shoff + shsize * shnum]
        for sh_name, sh_type, sh_flags, sh_addr, sh_off, sh_sz in shdr_scan.iter_unpack(sh_table):
            if sh_flags & 0x800:  # SHF_COMPRESSED
                return {"status": "unsupported", "reason": "compressed_elf_sections"}
            if sh_type != 8 and (sh_off > data_len or sh_off + sh_sz > data_len):
                return {"status": "invalid", "reason": "section_outside_file"}

            # Reconcile allocated non-SHT_NOBITS sections with exec_loads
            if (sh_flags & 0x2) and sh_type != 8 and sh_sz > 0:
                if sh_flags & 0x4:  # SHF_ALLOC | SHF_EXECINSTR
                    if single_exec:
                        if sh_addr - sh_off != se_delta or sh_addr < se_lo or sh_addr + sh_sz > se_hi:
                            return {
                                "status": "conflicting_exec_mappings",
                                "reason": "exec_section_pt_load_mismatch",
                                "abi": abi,
                                "elf_sha256": elf_sha256,
                            }
                    else:
                        e_ranges = exec_get(sh_addr - sh_off)
                        if e_ranges is None:
                            return {
                                "status": "conflicting_exec_mappings",
                                "reason": "exec_section_pt_load_mismatch",
                                "abi": abi,
                                "elf_sha256": elf_sha256,
                            }
                        e_starts, e_ends = e_ranges
                        e_idx = bisect_right(e_starts, sh_addr) - 1
                        if e_idx < 0 or sh_addr + sh_sz > e_ends[e_idx]:
                            return {
                                "status": "conflicting_exec_mappings",
                                "reason": "exec_section_pt_load_mismatch",
                                "abi": abi,
                                "elf_sha256": elf_sha256,
                            }
                    add_exec_sec((sh_off, sh_sz, sh_addr))
                else:
                    # Allocated NON-executable section (e.g. .rodata, .eh_frame, .note*):
                    # never scan its file bytes as candidate instructions!
                    sh_end = sh_off + sh_sz
                    if non_exec_file_spans and non_exec_file_spans[-1][1] == sh_off:
                        non_exec_file_spans[-1] = (non_exec_file_spans[-1][0], sh_end)
                    else:
                        add_non_exec((sh_off, sh_end))

            if check_rodata_names:
                if use_small_shstr:
                    is_rodata = sh_name in rodata_offs
                else:
                    is_rodata = seen_name_rodata.get(sh_name)
                    if is_rodata is None:
                        if sh_name >= shstr_sz:
                            is_rodata = False
                        else:
                            abs_n = shstr_off + sh_name
                            rem = shstr_sz - sh_name
                            # Bounded O(1) slice comparison (<= 8B) without copying or scanning entire .shstrtab
                            if rem >= 8 and data[abs_n : abs_n + 8] == rodata_nul:
                                is_rodata = True
                            elif rem == 7 and data[abs_n : abs_n + 7] == b".rodata":
                                is_rodata = True
                            else:
                                is_rodata = False
                        seen_name_rodata[sh_name] = is_rodata
                if is_rodata:
                    saw_rodata_section = True
                    if sh_type == 8 or sh_sz == 0 or not (sh_flags & 0x2):
                        continue
                    # Reconcile [sh_off, sh_off+sh_sz) and [sh_addr, sh_addr+sh_sz) against a readable PT_LOAD!
                    ranges = readable_index.get(sh_addr - sh_off)
                    if ranges is None:
                        continue
                    starts, ends = ranges
                    idx_load = bisect_right(starts, sh_addr) - 1
                    if idx_load >= 0 and sh_addr + sh_sz <= ends[idx_load]:
                        raw_ro_ranges.append((sh_off, sh_sz, sh_addr))

        if raw_exec_sec_ranges:
            norm_exec_sec, sec_conflict = _normalize_mapped_ranges(raw_exec_sec_ranges)
            if sec_conflict is not None or norm_exec_sec is None:
                return {
                    "status": "conflicting_exec_mappings",
                    "reason": "conflicting_exec_sections",
                    "abi": abi,
                    "elf_sha256": elf_sha256,
                }
            restricted_exec = _subtract_file_spans(norm_exec_sec, non_exec_file_spans)
        else:
            restricted_exec = _subtract_file_spans(norm_exec, non_exec_file_spans)
        exec_loads = [
            {"file_offset": foff, "file_size": sz, "elf_va": eva}
            for foff, sz, eva in restricted_exec
        ]
    if not raw_ro_ranges and not saw_rodata_section:
        for seg in loads:
            if (seg["flags"] & 4) and not (seg["flags"] & 1) and seg["file_size"] > 0:
                raw_ro_ranges.append((seg["file_offset"], seg["file_size"], seg["elf_va"]))

    ro_ranges, ro_conflict = _normalize_mapped_ranges(raw_ro_ranges)
    if ro_conflict is not None or ro_ranges is None:
        return {
            "status": "conflicting_exec_mappings",
            "reason": "conflicting_rodata_mappings",
            "abi": abi,
            "elf_sha256": elf_sha256,
        }

    non_exec_loads = [s for s in loads if not (s["flags"] & 1)]
    if non_exec_loads:
        exec_va_spans = [
            (s["elf_va"], s["elf_va"] + max(s["file_size"], s["memory_size"]))
            for s in raw_exec_loads
            if max(s["file_size"], s["memory_size"]) > 0
        ]
        non_exec_va_spans = [
            (s["elf_va"], s["elf_va"] + max(s["file_size"], s["memory_size"]))
            for s in non_exec_loads
            if max(s["file_size"], s["memory_size"]) > 0
        ]
        exec_file_spans = [
            (s["file_offset"], s["file_offset"] + s["file_size"])
            for s in exec_loads
            if s["file_size"] > 0
        ]
        non_exec_load_file_spans = [
            (s["file_offset"], s["file_offset"] + s["file_size"])
            for s in non_exec_loads
            if s["file_size"] > 0
        ]
        if _intervals_overlap(exec_va_spans, non_exec_va_spans) or _intervals_overlap(
            exec_file_spans, non_exec_load_file_spans
        ):
            return {
                "status": "conflicting_exec_mappings",
                "reason": "conflicting_exec_mappings",
                "abi": abi,
                "elf_sha256": elf_sha256,
            }

    return {
        "status": "ok",
        "abi": abi,
        "bits": bits,
        "loads": loads,
        "exec_loads": exec_loads,
        "ro_ranges": ro_ranges,
        "elf_sha256": elf_sha256,
    }


_C_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PATH_FILENAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\.[A-Za-z0-9_]+$")


def _find_string_vas(
    data: bytes,
    ro_ranges: list[tuple[int, int, int]],
    needles: list[str],
    scan_bytes_remaining: list[int] | None = None,
) -> tuple[dict[str, list[int]], set[str], bool]:
    # Zero-copy search with global per-string hit cap, NUL-bounded C-identifier matching,
    # C-string-start resolution for __FILE__ path suffixes, and call-wide byte budget.
    hits: dict[str, list[int]] = {}
    truncated: set[str] = set()
    budget_exhausted = False
    for needle in needles:
        if not needle:
            continue
        nb = needle.encode("utf-8")
        nb_len = len(nb)
        is_c_ident = bool(_C_IDENT_RE.fullmatch(needle))
        is_path_file = (not is_c_ident) and bool(_PATH_FILENAME_RE.fullmatch(needle))
        vas: list[int] = []
        raw_matches = 0
        done = False
        for foff, sz, eva in ro_ranges:
            if scan_bytes_remaining is not None:
                if scan_bytes_remaining[0] < sz:
                    scan_bytes_remaining[0] = 0
                    truncated.add(needle)
                    budget_exhausted = True
                    done = True
                    break
                scan_bytes_remaining[0] -= sz
            end_off = foff + sz
            if is_c_ident:
                # Exact NUL-bounded C identifier via C-level NUL-framed scan so near-matches
                # like "SSL_read_ex\0" incur ZERO Python loop iterations!
                if sz >= nb_len and data[foff : foff + nb_len] == nb and (sz == nb_len or data[foff + nb_len] == 0):
                    raw_matches += 1
                    if len(vas) >= _MAX_STRING_HITS:
                        truncated.add(needle)
                        done = True
                        break
                    vas.append(eva)
                framed = b"\x00" + nb + b"\x00"
                pos = foff
                while pos < end_off:
                    idx = data.find(framed, pos, end_off)
                    if idx < 0:
                        break
                    raw_matches += 1
                    if len(vas) >= _MAX_STRING_HITS:
                        truncated.add(needle)
                        done = True
                        break
                    if raw_matches > _MAX_STRING_HITS:
                        truncated.add(needle)
                        budget_exhausted = True
                        done = True
                        break
                    vas.append(eva + (idx + 1 - foff))
                    pos = idx + nb_len + 1  # step onto trailing NUL (may start adjacent framed match)
                if done:
                    break
                if sz > nb_len and data[end_off - nb_len - 1] == 0 and data[end_off - nb_len : end_off] == nb:
                    raw_matches += 1
                    if len(vas) >= _MAX_STRING_HITS:
                        truncated.add(needle)
                        done = True
                        break
                    vas.append(eva + (sz - nb_len))
                continue

            search_pat = (nb + b"\x00") if is_path_file else nb
            pos = foff
            while pos < end_off:
                idx = data.find(search_pat, pos, end_off)
                if idx < 0:
                    break
                pos = idx + 1
                raw_matches += 1
                if raw_matches > _MAX_STRING_HITS:
                    if len(vas) >= _MAX_STRING_HITS:
                        truncated.add(needle)
                    else:
                        truncated.add(needle)
                        budget_exhausted = True
                    done = True
                    break
                if is_path_file:
                    # Filename suffix (e.g. "ssl_x509.cc"): NUL-terminated (enforced by search_pat)
                    # and preceded by NUL or path separator; resolve to enclosing C-string start.
                    if idx > foff and data[idx - 1] not in (0, 0x2F, 0x5C):
                        if scan_bytes_remaining is not None:
                            scan_bytes_remaining[0] -= 64
                            if scan_bytes_remaining[0] < 0:
                                scan_bytes_remaining[0] = 0
                                truncated.add(needle)
                                budget_exhausted = True
                                done = True
                                break
                        continue
                    c_start = idx
                    lim_back = max(foff, idx - 256)
                    while c_start > lim_back and 0x20 <= data[c_start - 1] <= 0x7E:
                        c_start -= 1
                    if c_start > foff and data[c_start - 1] != 0:
                        c_start = idx
                    va_hit = eva + (c_start - foff)
                else:
                    va_hit = eva + (idx - foff)
                if len(vas) >= _MAX_STRING_HITS:
                    truncated.add(needle)
                    done = True
                    break
                vas.append(va_hit)
            if done:
                break
            # Check exact end-of-segment match without trailing NUL for path-file needles.
            if is_path_file and sz >= nb_len and data[end_off - nb_len : end_off] == nb:
                idx = end_off - nb_len
                raw_matches += 1
                if raw_matches > _MAX_STRING_HITS:
                    truncated.add(needle)
                    if len(vas) < _MAX_STRING_HITS:
                        budget_exhausted = True
                    done = True
                    break
                if idx == foff or data[idx - 1] in (0, 0x2F, 0x5C):
                    c_start = idx
                    lim_back = max(foff, idx - 256)
                    while c_start > lim_back and 0x20 <= data[c_start - 1] <= 0x7E:
                        c_start -= 1
                    if c_start > foff and data[c_start - 1] != 0:
                        c_start = idx
                    if len(vas) >= _MAX_STRING_HITS:
                        truncated.add(needle)
                        done = True
                        break
                    vas.append(eva + (c_start - foff))
                elif scan_bytes_remaining is not None:
                    scan_bytes_remaining[0] -= 64
                    if scan_bytes_remaining[0] < 0:
                        scan_bytes_remaining[0] = 0
                        truncated.add(needle)
                        budget_exhausted = True
                        done = True
                        break
        if vas:
            hits[needle] = vas
        if budget_exhausted:
            # Mark all remaining needles truncated so callers fail closed
            idx_cur = needles.index(needle)
            for rem in needles[idx_cur:]:
                if rem:
                    truncated.add(rem)
            break
    return hits, truncated, budget_exhausted


def _arm64_resolve_adrp_add_targets(code: bytes | memoryview, base_va: int) -> set[int]:
    """Resolve PC-relative ``ADRP Xd, #page`` + ``ADD Xd, Xd, #imm12`` targets within ONE function.

    Follows preceding forward in-function conditional branches into cold error blocks
    while stopping immediately at function terminators beyond any seen conditional jump target.
    """
    targets: set[int] = set()
    reg_pages: dict[int, int] = {}
    n_words = len(code) >> 2
    if n_words <= 0:
        return targets
    words = struct.unpack_from(f"<{n_words}I", code, 0)
    max_fwd_idx = -1
    max_cold_idx = min(n_words - 1, 960 >> 2)
    for i, w in enumerate(words):
        if w == 0:
            break
        hi = w >> 24
        if (i + 1) <= max_fwd_idx and (hi & 0xFC) == 0x14:  # short forward B across cold error branch
            imm26 = w & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            if 0 < imm26 <= 64:
                tgt_b = i + imm26
                if tgt_b <= max_cold_idx:
                    max_fwd_idx = max(max_fwd_idx, tgt_b)
        if hi in (0xD6, 0xD4, 0x00, 0x14, 0x15, 0x16, 0x17) and _arm64_is_terminator(w):
            is_trap = (
                (w & 0xFFE0001F) == 0xD4200000
                or (w & 0xFFE0001F) == 0xD4400000
                or ((w & 0xFFFF0000) == 0x00000000 and w != 0)
            )
            if not is_trap and (i + 1) <= max_fwd_idx:
                reg_pages.clear()
                continue
            break
        if hi in (0x54, 0x34, 0x35, 0xB4, 0xB5) and ((w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000):
            imm19 = (w >> 5) & 0x7FFFF
            if imm19 & 0x40000:
                imm19 -= 0x80000
            if 0 < imm19 <= 224:
                tgt_idx = i + imm19
                if tgt_idx <= max_cold_idx:
                    max_fwd_idx = max(max_fwd_idx, tgt_idx)
        elif hi in (0x36, 0x37, 0xB6, 0xB7):  # TBZ / TBNZ
            imm14 = (w >> 5) & 0x3FFF
            if imm14 & 0x2000:
                imm14 -= 0x4000
            if 0 < imm14 <= 224:
                tgt_idx = i + imm14
                if tgt_idx <= max_cold_idx:
                    max_fwd_idx = max(max_fwd_idx, tgt_idx)
        elif (hi & 0x9F) == 0x90:  # ADRP
            rd = w & 0x1F
            immlo = (w >> 29) & 0x3
            immhi = (w >> 5) & 0x7FFFF
            imm21 = (immhi << 2) | immlo
            if imm21 & (1 << 20):
                imm21 -= 1 << 21
            if rd < 31:
                reg_pages[rd] = ((base_va + (i << 2)) & ~0xFFF) + (imm21 << 12)
        elif (hi & 0x9F) == 0x10:  # ADR
            immlo = (w >> 29) & 0x3
            immhi = (w >> 5) & 0x7FFFF
            imm21 = (immhi << 2) | immlo
            if imm21 & (1 << 20):
                imm21 -= 1 << 21
            targets.add(base_va + (i << 2) + imm21)
            if reg_pages:
                reg_pages.pop(w & 0x1F, None)
        elif reg_pages:
            if (w & 0xFF800000) == 0x91000000:  # ADD imm12, 64-bit (supports GCC -fsection-anchors ADRP+ADD+ADD)
                rn = (w >> 5) & 0x1F
                rd = w & 0x1F
                if rn in reg_pages:
                    imm12 = (w >> 10) & 0xFFF
                    shift = (w >> 22) & 0x3
                    if shift == 0:
                        resolved = reg_pages[rn] + imm12
                        targets.add(resolved)
                        if rd < 31:
                            reg_pages[rd] = resolved
                    else:
                        reg_pages.pop(rd, None)
                else:
                    reg_pages.pop(rd, None)
            else:
                for reg in _arm64_written_regs(w):
                    reg_pages.pop(reg, None)
    return targets


def _thumb_expand_imm12(imm12: int) -> int:
    """Decode ARMv7 ThumbExpandImm(i:imm3:imm8) for 32-bit modified-immediate ALU instructions."""
    top = (imm12 >> 8) & 0xF
    imm8 = imm12 & 0xFF
    if top < 4:
        if top == 0:
            return imm8
        if top == 1:
            return (imm8 << 16) | imm8
        if top == 2:
            return (imm8 << 24) | (imm8 << 8)
        return (imm8 << 24) | (imm8 << 16) | (imm8 << 8) | imm8
    val = 0x80 | (imm8 & 0x7F)
    rot = (imm12 >> 7) & 0x1F
    return ((val >> rot) | (val << (32 - rot))) & 0xFFFFFFFF


_ARM32_EMPTY_INTEREST = tuple(
    (b in (0xEA, 0xE8, 0xE7, 0xE1))
    or ((b & 0x0F) == 0x05 and b < 0xF0)
    or ((b & 0x0F) == 0x0A and b < 0xE0)
    or ((b & 0x0F) == 0x02 and b < 0xF0)
    for b in range(256)
)

_THUMB16_EMPTY_INTEREST = tuple(
    b == 0x47
    or (0x48 <= b <= 0x4F)
    or (0xA0 <= b <= 0xA7)
    or b in (0xB1, 0xB3, 0xB9, 0xBB, 0xBD, 0xBE, 0xDE)
    or (0xD0 <= b <= 0xDD)
    or (0xE0 <= b <= 0xE7)
    for b in range(256)
)


_ARM32_LDRPC_B2_RE = re.compile(rb"[\x1f\x9f]")
_THUMB_LDRPC_HI_RE = re.compile(rb"[\x48-\x4f\xf8]")


def _armv7_resolve_pc_targets(
    seg_mv: bytes | memoryview,
    off: int,
    seg_va: int,
    isa_mode: str,
    max_scan_bytes: int = 1024,
    want_vas: set[int] | None = None,
    req_vas: set[int] | None = None,
) -> set[int]:
    """Resolve ARMv7 (ARM32/Thumb-2) PIC PC-relative literal-pool + `ADD rD, pc` / `ADR` (+ section-anchor `ADD #imm`)
    targets within ONE function (follows preceding forward conditional branches into cold blocks; stops at terminators beyond them)."""
    targets: set[int] = set()
    seg_len = len(seg_mv)
    end_walk = min(seg_len, off + max_scan_bytes)
    max_fwd_off = off
    max_cold_limit = min(end_walk, off + 960)
    reg_deltas: dict[int, int] = {}
    reg_bases: dict[int, int] = {}
    use_want = False
    w_list: tuple[int, ...] = ()
    w_single = False
    w_lo_s = 0
    w_span_s = 0
    if want_vas:
        w_list = tuple(want_vas)
        use_want = True
        w_min = min(w_list)
        w_max = max(w_list)
        if (w_max - w_min) <= 512:
            w_single = True
            w_lo_s = (w_min - 4608) & 0xFFFFFFFF
            w_span_s = (w_max - w_min) + 4672
        # Fast C-regex superset pre-filter when ADR cannot reach the required/wanted VAs:
        # for require_xref (req_vas non-empty), a function MUST hit req_vas to survive,
        # so pre-filtering against req_vas alone (span 0..36B!) rejects ~95% of candidates
        # with a single unsigned integer comparison and zero allocations.
        pf_list = tuple(req_vas) if req_vas else w_list
        pf_min = min(pf_list)
        pf_max = max(pf_list)
        pf_single = (pf_max - pf_min) <= 512
        pf_lo = (pf_min - 4608) & 0xFFFFFFFF
        pf_span = (pf_max - pf_min) + 4672
        func_va0 = seg_va + off
        near_adr = False
        for v in pf_list:
            if ((v - func_va0 + 8192) & 0xFFFFFFFF) <= 16384:
                near_adr = True
                break
        if not near_adr:
            has_cand_ldr = False
            if isa_mode == "arm":
                n_w0 = (end_walk - off) >> 2
                if n_w0 <= 0:
                    return targets
                b2_sub = bytes(seg_mv[off + 2 : off + (n_w0 << 2) : 4]) if isinstance(seg_mv, memoryview) else seg_mv[off + 2 : off + (n_w0 << 2) : 4]
                for m in _ARM32_LDRPC_B2_RE.finditer(b2_sub):
                    pos0 = off + (m.start() << 2)
                    w0 = struct.unpack_from("<I", seg_mv, pos0)[0]
                    if (w0 & 0x0F7F0000) == 0x051F0000 and (w0 >> 28) != 15:
                        imm12 = w0 & 0xFFF
                        p_off = pos0 + 8 + (imm12 if (w0 & 0x00800000) else -imm12)
                        if 0 <= p_off and p_off + 4 <= seg_len:
                            ap0 = (seg_va + pos0 + 8 + struct.unpack_from("<i", seg_mv, p_off)[0]) & 0xFFFFFFFF
                            if pf_single:
                                if ((ap0 - pf_lo) & 0xFFFFFFFF) <= pf_span:
                                    has_cand_ldr = True
                                    break
                            else:
                                for v in pf_list:
                                    if ((v - ap0 + 64) & 0xFFFFFFFF) <= 4672:
                                        has_cand_ldr = True
                                        break
                                if has_cand_ldr:
                                    break
            else:
                n_h0 = (end_walk - off) >> 1
                if n_h0 <= 0:
                    return targets
                lim_t = off + (n_h0 << 1)
                hi_sub = bytes(seg_mv[off + 1 : lim_t : 2]) if isinstance(seg_mv, memoryview) else seg_mv[off + 1 : lim_t : 2]
                for m in _THUMB_LDRPC_HI_RE.finditer(hi_sub):
                    pos0 = off + (m.start() << 1)
                    b_hi = seg_mv[pos0 + 1]
                    if b_hi < 0x80:
                        p_off = (((seg_va + pos0 + 4) & ~3) - seg_va) + (seg_mv[pos0] << 2)
                    else:
                        if pos0 + 4 > lim_t:
                            continue
                        b_lo = seg_mv[pos0]
                        if (b_lo & 0x7F) != 0x5F:
                            continue
                        imm12 = struct.unpack_from("<H", seg_mv, pos0 + 2)[0] & 0xFFF
                        p_off = (((seg_va + pos0 + 4) & ~3) - seg_va) + (imm12 if (b_lo & 0x80) else -imm12)
                    if 0 <= p_off and p_off + 4 <= seg_len:
                        ap0 = (seg_va + pos0 + 4 + struct.unpack_from("<i", seg_mv, p_off)[0]) & 0xFFFFFFFF
                        if pf_single:
                            if ((ap0 - pf_lo) & 0xFFFFFFFF) <= pf_span:
                                has_cand_ldr = True
                                break
                        else:
                            for v in pf_list:
                                if ((v - ap0 + 64) & 0xFFFFFFFF) <= 4672:
                                    has_cand_ldr = True
                                    break
                            if has_cand_ldr:
                                break
            if not has_cand_ldr:
                return targets

    def _want_ok(ap_va: int) -> bool:
        if not use_want:
            return True
        if w_single:
            return ((ap_va - w_lo_s) & 0xFFFFFFFF) <= w_span_s
        for v in w_list:
            if ((v - ap_va + 64) & 0xFFFFFFFF) <= 4672:
                return True
        return False

    if isa_mode == "arm":
        n_words = (end_walk - off) >> 2
        if n_words <= 0:
            return targets
        words = struct.unpack_from(f"<{n_words}I", seg_mv, off)
        interest_arm = _ARM32_EMPTY_INTEREST
        for wi, w in enumerate(words):
            hi = w >> 24
            if not reg_deltas and not reg_bases:
                if not interest_arm[hi]:
                    continue
                pos = off + (wi << 2)
                if hi in (0xEA, 0xE8, 0xE7, 0xE1) and (
                    hi == 0xEA
                    or w == 0xE12FFF1E
                    or (w & 0xFFFF8000) == 0xE8BD8000
                    or (w & 0xFFF000F0) in (0xE7F000F0, 0xE1200070)
                ):
                    is_trap = (w & 0xFFF000F0) in (0xE7F000F0, 0xE1200070)
                    if not is_trap and (pos + 4) <= max_fwd_off:
                        continue
                    break
                if (w & 0x0F7F0000) == 0x051F0000 and hi < 0xF0:
                    rd = (w >> 12) & 0xF
                    imm12 = w & 0xFFF
                    pool_off = pos + 8 + (imm12 if (w & 0x00800000) else -imm12)
                    if rd < 15 and 0 <= pool_off and pool_off + 4 <= seg_len:
                        delta = struct.unpack_from("<i", seg_mv, pool_off)[0]
                        ap = (seg_va + pos + 8 + delta) & 0xFFFFFFFF
                        if _want_ok(ap):
                            reg_deltas[rd] = delta
                elif (hi & 0x0F) == 0x0A and hi < 0xE0:
                    imm24 = w & 0x00FFFFFF
                    if imm24 & 0x00800000:
                        imm24 -= 0x01000000
                    disp = (imm24 << 2) + 8
                    tgt_off = pos + disp
                    if pos < tgt_off <= max_cold_limit and (tgt_off - pos) <= 896:
                        max_fwd_off = max(max_fwd_off, tgt_off)
                elif (w & 0x0FFF0000) == 0x028F0000 and hi < 0xF0:
                    rd = (w >> 12) & 0xF
                    resolved = (seg_va + pos + 8 + _arm32_decode_imm12(w)) & 0xFFFFFFFF
                    if _want_ok(resolved):
                        targets.add(resolved)
                        reg_bases[rd] = resolved
                elif (w & 0x0FFF0000) == 0x024F0000 and hi < 0xF0:
                    rd = (w >> 12) & 0xF
                    resolved = (seg_va + pos + 8 - _arm32_decode_imm12(w)) & 0xFFFFFFFF
                    if _want_ok(resolved):
                        targets.add(resolved)
                        reg_bases[rd] = resolved
                continue
            pos = off + (wi << 2)
            if hi in (0xEA, 0xE8, 0xE7, 0xE1) and (
                hi == 0xEA
                or w == 0xE12FFF1E
                or (w & 0xFFFF8000) == 0xE8BD8000
                or (w & 0xFFF000F0) in (0xE7F000F0, 0xE1200070)
            ):
                is_trap = (w & 0xFFF000F0) in (0xE7F000F0, 0xE1200070)
                if not is_trap and (pos + 4) <= max_fwd_off:
                    reg_deltas.clear()
                    reg_bases.clear()
                    continue
                break
            va = seg_va + pos
            cond = hi >> 4
            if cond == 15:
                if (w & 0xFE000000) == 0xFA000000:  # BLX label (unconditional)
                    for r in (0, 1, 2, 3, 12, 14):
                        reg_deltas.pop(r, None)
                        reg_bases.pop(r, None)
            else:
                # LDR rD, [pc, #±imm12]
                if (w & 0x0F7F0000) == 0x051F0000:
                    rd = (w >> 12) & 0xF
                    imm12 = w & 0xFFF
                    u_bit = (w >> 23) & 1
                    pool_off = pos + 8 + (imm12 if u_bit else -imm12)
                    reg_bases.pop(rd, None)
                    if rd < 15 and 0 <= pool_off and pool_off + 4 <= seg_len:
                        delta = struct.unpack_from("<i", seg_mv, pool_off)[0]
                        ap = (va + 8 + delta) & 0xFFFFFFFF
                        if _want_ok(ap):
                            reg_deltas[rd] = delta
                        else:
                            reg_deltas.pop(rd, None)
                    else:
                        reg_deltas.pop(rd, None)
                # ADD rD, pc, rM  or  ADD rD, rN, pc (non-shifted register)
                elif (w & 0x0FEF0FF0) == 0x008F0000:
                    rd = (w >> 12) & 0xF
                    rm = w & 0xF
                    if rm in reg_deltas:
                        resolved = (va + 8 + reg_deltas[rm]) & 0xFFFFFFFF
                        targets.add(resolved)
                        reg_bases[rd] = resolved
                    else:
                        reg_bases.pop(rd, None)
                    reg_deltas.pop(rd, None)
                elif (w & 0x0FE00FFF) == 0x0080000F:
                    rd = (w >> 12) & 0xF
                    rn = (w >> 16) & 0xF
                    if rn in reg_deltas:
                        resolved = (va + 8 + reg_deltas[rn]) & 0xFFFFFFFF
                        targets.add(resolved)
                        reg_bases[rd] = resolved
                    else:
                        reg_bases.pop(rd, None)
                    reg_deltas.pop(rd, None)
                # ADR rD, #±imm12 (exact non-flag-setting ADD/SUB rD, pc, #imm12)
                elif (w & 0x0FFF0000) == 0x028F0000:
                    rd = (w >> 12) & 0xF
                    val = _arm32_decode_imm12(w)
                    resolved = (va + 8 + val) & 0xFFFFFFFF
                    targets.add(resolved)
                    reg_bases[rd] = resolved
                    reg_deltas.pop(rd, None)
                elif (w & 0x0FFF0000) == 0x024F0000:
                    rd = (w >> 12) & 0xF
                    val = _arm32_decode_imm12(w)
                    resolved = (va + 8 - val) & 0xFFFFFFFF
                    targets.add(resolved)
                    reg_bases[rd] = resolved
                    reg_deltas.pop(rd, None)
                # ADD rD, rN, #imm12 (GCC -fsection-anchors offset off PIC base!)
                elif (w & 0x0FE00000) == 0x02800000:
                    rd = (w >> 12) & 0xF
                    rn = (w >> 16) & 0xF
                    if rn in reg_bases:
                        resolved = (reg_bases[rn] + _arm32_decode_imm12(w)) & 0xFFFFFFFF
                        targets.add(resolved)
                        reg_bases[rd] = resolved
                    else:
                        reg_bases.pop(rd, None)
                    reg_deltas.pop(rd, None)
                # Call clobbers: BL imm24 / BLX rM
                elif (w & 0x0F000000) == 0x0B000000 or (w & 0x0FFFFFF0) == 0x012FFF30:
                    for r in (0, 1, 2, 3, 12, 14):
                        reg_deltas.pop(r, None)
                        reg_bases.pop(r, None)
                # LDM / POP
                elif (w & 0x0E100000) == 0x08100000:
                    for r in range(15):
                        if (w >> r) & 1:
                            reg_deltas.pop(r, None)
                            reg_bases.pop(r, None)
                    if (w >> 21) & 1:
                        reg_deltas.pop((w >> 16) & 0xF, None)
                        reg_bases.pop((w >> 16) & 0xF, None)
                # STM / PUSH
                elif (w & 0x0E100000) == 0x08000000:
                    if (w >> 21) & 1:
                        reg_deltas.pop((w >> 16) & 0xF, None)
                        reg_bases.pop((w >> 16) & 0xF, None)
                # Conditional B<cond>, non-writing comparisons (TST/TEQ/CMP/CMN), NOP
                elif (
                    (w & 0x0F000000) == 0x0A000000
                    or w == 0xE320F000
                    or (
                        (w & 0x0C100000) == 0x00100000
                        and ((w >> 21) & 0xF) in (8, 9, 10, 11)
                        and (((w >> 25) & 1) == 1 or (w & 0x90) != 0x90)
                    )
                ):
                    if (w & 0x0F000000) == 0x0A000000 and cond < 14:
                        disp = (_signed(w & 0x00FFFFFF, 24) * 4) + 8
                        tgt_off = pos + disp
                        if pos < tgt_off <= max_cold_limit and (tgt_off - pos) <= 896:
                            max_fwd_off = max(max_fwd_off, tgt_off)
                # STR / STRB
                elif (w & 0x0C100000) == 0x04000000:
                    if (w & 0x01200000) != 0x01000000:  # post-index or writeback
                        reg_deltas.pop((w >> 16) & 0xF, None)
                        reg_bases.pop((w >> 16) & 0xF, None)
                # LDRD (L=0, S=1, H=0 -> writes Rd and Rd+1)
                elif (w & 0x0E1000F0) == 0x000000D0:
                    rd = (w >> 12) & 0xF
                    reg_deltas.pop(rd, None)
                    reg_deltas.pop(rd + 1, None)
                    reg_bases.pop(rd, None)
                    reg_bases.pop(rd + 1, None)
                    if (w & 0x01200000) != 0x01000000:
                        reg_deltas.pop((w >> 16) & 0xF, None)
                        reg_bases.pop((w >> 16) & 0xF, None)
                # STRH / STRD (L=0, H=1 -> bits 7..4 = 1011 or 1111)
                elif (w & 0x0E1000B0) == 0x000000B0:
                    if (w & 0x01200000) != 0x01000000:
                        reg_deltas.pop((w >> 16) & 0xF, None)
                # Multiply (MUL/MLA/UMULL/SMULL -> writes Rn/RdHi=(w>>16)&0xF and Rd/RdLo=(w>>12)&0xF)
                elif (w & 0x0F0000F0) == 0x00000090:
                    reg_deltas.pop((w >> 16) & 0xF, None)
                    reg_deltas.pop((w >> 12) & 0xF, None)
                    reg_bases.pop((w >> 16) & 0xF, None)
                    reg_bases.pop((w >> 12) & 0xF, None)
                else:
                    reg_deltas.pop((w >> 12) & 0xF, None)
                    reg_bases.pop((w >> 12) & 0xF, None)
        return targets

    # Thumb / Thumb-2
    n_hw = (end_walk - off) >> 1
    if n_hw <= 0:
        return targets
    hws = struct.unpack_from(f"<{n_hw}H", seg_mv, off)
    interest_t16 = _THUMB16_EMPTY_INTEREST
    idx = 0
    while idx < n_hw:
        h1 = hws[idx]
        if h1 >= 0xE800:
            if idx + 1 >= n_hw:
                break
            if not reg_deltas and not reg_bases:
                hi32 = h1 >> 8
                if hi32 != 0xE8 and not (0xF0 <= hi32 <= 0xF8):
                    idx += 2
                    continue
                h2 = hws[idx + 1]
                pos = off + (idx << 1)
                if (
                    (h1 == 0xE8BD and (h2 & 0x8000) != 0 and (h2 & 0x6000) == 0)
                    or (h1 == 0xF7F0 and (h2 & 0xF000) == 0xA000)
                    or ((h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0x9000)
                ):
                    is_trap32 = h1 == 0xF7F0 and (h2 & 0xF000) == 0xA000
                    if not is_trap32 and (pos + 4) <= max_fwd_off:
                        idx += 2
                        continue
                    break
                if (h1 & 0xFF7F) == 0xF85F:
                    rd = (h2 >> 12) & 0xF
                    imm12 = h2 & 0xFFF
                    pool_off = (((seg_va + pos + 4) & ~3) - seg_va) + (imm12 if (h1 & 0x80) else -imm12)
                    if rd < 15 and 0 <= pool_off and pool_off + 4 <= seg_len:
                        delta = struct.unpack_from("<i", seg_mv, pool_off)[0]
                        ap = (seg_va + pos + 4 + delta) & 0xFFFFFFFF
                        if _want_ok(ap):
                            reg_deltas[rd] = delta
                elif (h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0x8000 and (h1 & 0x0380) != 0x0380 and ((h1 >> 10) & 1) == 0:
                    disp = (
                        (((h2 >> 11) & 1) << 19)
                        | (((h2 >> 13) & 1) << 18)
                        | ((h1 & 0x3F) << 12)
                        | ((h2 & 0x7FF) << 1)
                    ) + 4
                    tgt_off = pos + disp
                    if pos < tgt_off <= max_cold_limit and disp <= 896:
                        max_fwd_off = max(max_fwd_off, tgt_off)
                elif (h1 & 0xFBFF) == 0xF20F and (h2 & 0x8000) == 0:
                    imm12 = (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                    resolved = (((seg_va + pos + 4) & ~3) + imm12) & 0xFFFFFFFF
                    if _want_ok(resolved):
                        targets.add(resolved)
                        reg_bases[(h2 >> 8) & 0xF] = resolved
                elif (h1 & 0xFBFF) == 0xF2AF and (h2 & 0x8000) == 0:
                    imm12 = (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                    resolved = (((seg_va + pos + 4) & ~3) - imm12) & 0xFFFFFFFF
                    if _want_ok(resolved):
                        targets.add(resolved)
                        reg_bases[(h2 >> 8) & 0xF] = resolved
                idx += 2
                continue
            h2 = hws[idx + 1]
            pos = off + (idx << 1)
            if (
                (h1 == 0xE8BD and (h2 & 0x8000) != 0 and (h2 & 0x6000) == 0)
                or (h1 == 0xF7F0 and (h2 & 0xF000) == 0xA000)
                or ((h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0x9000)
            ):
                is_trap32 = h1 == 0xF7F0 and (h2 & 0xF000) == 0xA000
                if not is_trap32 and (pos + 4) <= max_fwd_off:
                    reg_deltas.clear()
                    reg_bases.clear()
                    idx += 2
                    continue
                break
            va = seg_va + pos
            # LDR.W rD, [pc, #±imm12]
            if (h1 & 0xFF7F) == 0xF85F:
                rd = (h2 >> 12) & 0xF
                imm12 = h2 & 0xFFF
                u_bit = (h1 >> 7) & 1
                pool_off = (((seg_va + pos + 4) & ~3) - seg_va) + (imm12 if u_bit else -imm12)
                reg_bases.pop(rd, None)
                if rd < 15 and 0 <= pool_off and pool_off + 4 <= seg_len:
                    delta = struct.unpack_from("<i", seg_mv, pool_off)[0]
                    ap = (va + 4 + delta) & 0xFFFFFFFF
                    if _want_ok(ap):
                        reg_deltas[rd] = delta
                    else:
                        reg_deltas.pop(rd, None)
                else:
                    reg_deltas.pop(rd, None)
            # Thumb-2 32-bit ADR.W (ADDW rD, pc, #imm12 / SUBW rD, pc, #imm12)
            elif (h1 & 0xFBFF) == 0xF20F and (h2 & 0x8000) == 0:
                rd = (h2 >> 8) & 0xF
                imm12 = (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                targets.add((((va + 4) & ~3) + imm12) & 0xFFFFFFFF)
                reg_deltas.pop(rd, None)
            elif (h1 & 0xFBFF) == 0xF2AF and (h2 & 0x8000) == 0:
                rd = (h2 >> 8) & 0xF
                imm12 = (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                targets.add((((va + 4) & ~3) - imm12) & 0xFFFFFFFF)
                reg_deltas.pop(rd, None)
            # Thumb-2 32-bit ADD.W rD, rN, #ThumbExpandImm (T3) / ADDW rD, rN, #imm12 (T4) for -fsection-anchors
            elif (h1 & 0xFBE0) == 0xF100 and (h2 & 0x8000) == 0:
                rd = (h2 >> 8) & 0xF
                rn = h1 & 0xF
                if rn in reg_bases and rd < 15:
                    imm12 = (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                    resolved = (reg_bases[rn] + _thumb_expand_imm12(imm12)) & 0xFFFFFFFF
                    targets.add(resolved)
                    reg_bases[rd] = resolved
                else:
                    reg_bases.pop(rd, None)
                reg_deltas.pop(rd, None)
            elif (h1 & 0xFBF0) == 0xF200 and (h2 & 0x8000) == 0:
                rd = (h2 >> 8) & 0xF
                rn = h1 & 0xF
                if rn in reg_bases and rd < 15:
                    imm12 = (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
                    resolved = (reg_bases[rn] + imm12) & 0xFFFFFFFF
                    targets.add(resolved)
                    reg_bases[rd] = resolved
                else:
                    reg_bases.pop(rd, None)
                reg_deltas.pop(rd, None)
            # BL / BLX 32-bit call clobbers
            elif (h1 & 0xF800) == 0xF000 and (h2 & 0xC000) == 0xC000:
                for r in (0, 1, 2, 3, 12, 14):
                    reg_deltas.pop(r, None)
                    reg_bases.pop(r, None)
            # B<cond>.W (T3 conditional forward branch updates max_fwd_off) / B.W (no register write)
            elif (h1 & 0xF800) == 0xF000 and (h2 & 0xC000) == 0x8000:
                if (h2 & 0xD000) == 0x8000 and (h1 & 0x0380) != 0x0380 and ((h1 >> 10) & 1) == 0:
                    disp = (
                        (((h2 >> 11) & 1) << 19)
                        | (((h2 >> 13) & 1) << 18)
                        | ((h1 & 0x3F) << 12)
                        | ((h2 & 0x7FF) << 1)
                    ) + 4
                    tgt_off = pos + disp
                    if pos < tgt_off <= max_cold_limit and disp <= 896:
                        max_fwd_off = max(max_fwd_off, tgt_off)
            # LDM.W / POP.W
            elif (h1 & 0xFFD0) in (0xE890, 0xE910):
                for r in range(15):
                    if (h2 >> r) & 1:
                        reg_deltas.pop(r, None)
                if (h1 >> 5) & 1:
                    reg_deltas.pop(h1 & 0xF, None)
            # STM.W / PUSH.W
            elif (h1 & 0xFFD0) in (0xE880, 0xE900):
                if (h1 >> 5) & 1:
                    reg_deltas.pop(h1 & 0xF, None)
            # LDRD (writes Rt and Rt2)
            elif (h1 & 0xFE50) == 0xE850:
                reg_deltas.pop((h2 >> 12) & 0xF, None)
                reg_deltas.pop((h2 >> 8) & 0xF, None)
                if (h1 >> 5) & 1:
                    reg_deltas.pop(h1 & 0xF, None)
            # STRD (no Rt write)
            elif (h1 & 0xFE50) == 0xE840:
                if (h1 >> 5) & 1:
                    reg_deltas.pop(h1 & 0xF, None)
            # Single-reg STR*.W (no Rt write)
            elif (h1 & 0xFE10) == 0xF800:
                if (h1 & 0x0080) == 0 and (h2 & 0x0900) == 0x0900:  # writeback
                    reg_deltas.pop(h1 & 0xF, None)
            # Single-reg LDR*.W (writes Rt=(h2>>12)&0xF)
            elif (h1 & 0xFE10) == 0xF810:
                reg_deltas.pop((h2 >> 12) & 0xF, None)
                if (h1 & 0x0080) == 0 and (h2 & 0x0900) == 0x0900:
                    reg_deltas.pop(h1 & 0xF, None)
            # Long multiply (UMULL/SMULL -> writes RdLo=(h2>>12)&0xF and RdHi=(h2>>8)&0xF)
            elif (h1 & 0xFF80) == 0xFB80:
                reg_deltas.pop((h2 >> 12) & 0xF, None)
                reg_deltas.pop((h2 >> 8) & 0xF, None)
            # All other 32-bit data processing (MOV.W/MOVW/MOVT/ADD.W/SUB.W/MUL.W; rd==15 for CMP.W is harmless)
            else:
                reg_deltas.pop((h2 >> 8) & 0xF, None)
            idx += 2
        else:
            hi16 = h1 >> 8
            if not reg_deltas and not reg_bases:
                if not interest_t16[hi16]:
                    idx += 1
                    continue
                pos = off + (idx << 1)
                if h1 == 0x4770 or hi16 in (0xBD, 0xBE, 0xDE) or hi16 >= 0xE0:
                    is_trap16 = hi16 in (0xBE, 0xDE)
                    if not is_trap16 and (pos + 2) <= max_fwd_off:
                        idx += 1
                        continue
                    break
                if (h1 & 0xF800) == 0x4800:
                    rd = (h1 >> 8) & 7
                    pool_off = (((seg_va + pos + 4) & ~3) - seg_va) + ((h1 & 0xFF) << 2)
                    if 0 <= pool_off and pool_off + 4 <= seg_len:
                        delta = struct.unpack_from("<i", seg_mv, pool_off)[0]
                        ap = (seg_va + pos + 4 + delta) & 0xFFFFFFFF
                        if _want_ok(ap):
                            reg_deltas[rd] = delta
                elif 0xD000 <= h1 < 0xDE00:
                    imm8 = h1 & 0xFF
                    if imm8 & 0x80:
                        imm8 -= 0x100
                    disp = (imm8 << 1) + 4
                    tgt_off = pos + disp
                    if pos < tgt_off <= max_cold_limit and disp <= 896:
                        max_fwd_off = max(max_fwd_off, tgt_off)
                elif (h1 & 0xF500) == 0xB100:
                    disp = ((((h1 >> 9) & 1) << 6) | (((h1 >> 3) & 0x1F) << 1)) + 4
                    tgt_off = pos + disp
                    if pos < tgt_off <= max_cold_limit and disp <= 896:
                        max_fwd_off = max(max_fwd_off, tgt_off)
                elif (h1 & 0xF800) == 0xA000:
                    rd = (h1 >> 8) & 7
                    resolved = (((seg_va + pos + 4) & ~3) + ((h1 & 0xFF) << 2)) & 0xFFFFFFFF
                    if _want_ok(resolved):
                        targets.add(resolved)
                        reg_bases[rd] = resolved
                idx += 1
                continue
            pos = off + (idx << 1)
            if h1 == 0x4770 or hi16 in (0xBD, 0xBE, 0xDE) or hi16 >= 0xE0:
                is_trap16 = hi16 in (0xBE, 0xDE)
                if not is_trap16 and (pos + 2) <= max_fwd_off:
                    reg_deltas.clear()
                    reg_bases.clear()
                    idx += 1
                    continue
                break
            va = seg_va + pos
            # 16-bit LDR rD, [pc, #imm8*4]
            if (h1 & 0xF800) == 0x4800:
                rd = (h1 >> 8) & 7
                pool_off = (((seg_va + pos + 4) & ~3) - seg_va) + ((h1 & 0xFF) << 2)
                reg_bases.pop(rd, None)
                if 0 <= pool_off and pool_off + 4 <= seg_len:
                    delta = struct.unpack_from("<i", seg_mv, pool_off)[0]
                    ap = (va + 4 + delta) & 0xFFFFFFFF
                    if _want_ok(ap):
                        reg_deltas[rd] = delta
                    else:
                        reg_deltas.pop(rd, None)
                else:
                    reg_deltas.pop(rd, None)
            # 16-bit ADD rD, pc (01000100 D 1111 Rd)
            elif (h1 & 0xFF78) == 0x4478:
                rd = ((h1 >> 4) & 8) | (h1 & 7)
                if rd in reg_deltas:
                    resolved = (va + 4 + reg_deltas[rd]) & 0xFFFFFFFF
                    targets.add(resolved)
                    reg_bases[rd] = resolved
                else:
                    reg_bases.pop(rd, None)
                reg_deltas.pop(rd, None)
            # 16-bit ADDS rD, #imm8 (00110 Rd imm8) for -fsection-anchors
            elif (h1 & 0xF800) == 0x3000:
                rd = (h1 >> 8) & 7
                if rd in reg_bases:
                    resolved = (reg_bases[rd] + (h1 & 0xFF)) & 0xFFFFFFFF
                    targets.add(resolved)
                    reg_bases[rd] = resolved
                reg_deltas.pop(rd, None)
            # 16-bit ADR rD, #imm8*4
            elif (h1 & 0xF800) == 0xA000:
                rd = (h1 >> 8) & 7
                resolved = (((va + 4) & ~3) + ((h1 & 0xFF) << 2)) & 0xFFFFFFFF
                targets.add(resolved)
                reg_bases[rd] = resolved
                reg_deltas.pop(rd, None)
            # 16-bit BLX rM (call clobbers)
            elif (h1 & 0xFF87) == 0x4780:
                for r in (0, 1, 2, 3, 12, 14):
                    reg_deltas.pop(r, None)
                    reg_bases.pop(r, None)
            # 16-bit POP
            elif (h1 & 0xFE00) == 0xBC00:
                for r in range(8):
                    if (h1 >> r) & 1:
                        reg_deltas.pop(r, None)
            # 16-bit LDMIA
            elif (h1 & 0xF800) == 0xC800:
                for r in range(8):
                    if (h1 >> r) & 1:
                        reg_deltas.pop(r, None)
                reg_deltas.pop((h1 >> 8) & 7, None)
            # 16-bit STMIA (writeback on Rn only)
            elif (h1 & 0xF800) == 0xC000:
                reg_deltas.pop((h1 >> 8) & 7, None)
            # Non-writing 16-bit ops: CMP/CMN/TST, STR*, PUSH, Bcond, CBZ/CBNZ, IT/NOP/hints, ADD/SUB sp
            elif (
                (h1 & 0xF800) == 0x2800                # CMP imm8
                or (h1 & 0xFFC0) == 0x4200             # TST reg
                or (h1 & 0xFF80) == 0x4280             # CMP/CMN reg
                or (h1 & 0xFF00) == 0x4500             # CMP hi-reg
                or 0x5000 <= h1 < 0x5600               # STR/STRH/STRB reg
                or (h1 & 0xF800) in (0x6000, 0x7000, 0x8000, 0x9000)  # STR/STRB/STRH/STR sp
                or (h1 & 0xFE00) == 0xB400             # PUSH
                or (h1 & 0xF500) == 0xB100             # CBZ/CBNZ
                or (h1 & 0xFF00) in (0xB000, 0xBF00)   # ADD/SUB sp, IT/hints
                or 0xD000 <= h1 < 0xDE00               # Bcond
            ):
                if 0xD000 <= h1 < 0xDE00:
                    disp = (_signed(h1 & 0xFF, 8) << 1) + 4
                    tgt_off = pos + disp
                    if pos < tgt_off <= max_cold_limit and disp <= 896:
                        max_fwd_off = max(max_fwd_off, tgt_off)
                elif (h1 & 0xF500) == 0xB100:
                    disp = ((((h1 >> 9) & 1) << 6) | (((h1 >> 3) & 0x1F) << 1)) + 4
                    tgt_off = pos + disp
                    if pos < tgt_off <= max_cold_limit and disp <= 896:
                        max_fwd_off = max(max_fwd_off, tgt_off)
            # High-register ADD/MOV (0x4400..0x44FF, 0x4600..0x46FF)
            elif (h1 & 0xFF00) in (0x4400, 0x4600):
                reg_deltas.pop(((h1 >> 4) & 8) | (h1 & 7), None)
            # MOVS/ADDS/SUBS imm8 (0x2000..0x3FFF), LDR [sp] / ADD rD, sp (0x9800..0xAFFF)
            elif (0x2000 <= h1 < 0x4000) or (0x9800 <= h1 < 0xB000):
                reg_deltas.pop((h1 >> 8) & 7, None)
            # Remaining 16-bit ALU / shift / load / extend ops write low reg h1 & 7
            else:
                reg_deltas.pop(h1 & 7, None)
            idx += 1
    return targets


def _extract_direct_intra_seg_calls(
    seg_mv: bytes | memoryview,
    off: int,
    abi: str,
    isa_mode: str,
    *,
    max_insns: int = 36,
    max_calls: int = 6,
) -> list[tuple[int, str]]:
    """Extract up to ``max_calls`` direct intra-segment calls/tail-calls from a function prefix.

    Each tuple is ``(target_seg_offset, target_isa_mode)``. Every configured callee
    signature MUST resolve to an in-segment target and match (zero placeholder exemptions).
    """
    calls: list[tuple[int, str]] = []
    seg_len = len(seg_mv)

    if abi == "arm64-v8a":
        pos = off
        for _ in range(max_insns):
            if pos + 4 > seg_len or len(calls) >= max_calls:
                break
            w = struct.unpack_from("<I", seg_mv, pos)[0]
            if _arm64_is_unambiguous_terminator(w):
                break
            if (w & 0xFC000000) == 0x94000000:  # BL imm26
                disp = _signed(w & 0x03FFFFFF, 26) << 2
                tgt = pos + disp
                if 0 <= tgt < seg_len:
                    calls.append((tgt, "arm64"))
            elif (w & 0xFC000000) == 0x14000000:  # B imm26 (tail call outside local wrapper)
                disp = _signed(w & 0x03FFFFFF, 26) << 2
                tgt = pos + disp
                if 0 <= tgt < seg_len and tgt != pos and (tgt < off or tgt >= max(pos + 4, off + 12)):
                    calls.append((tgt, "arm64"))
                break
            pos += 4
        return calls

    if isa_mode == "arm":
        pos = off
        for _ in range(max_insns):
            if pos + 4 > seg_len or len(calls) >= max_calls:
                break
            w = struct.unpack_from("<I", seg_mv, pos)[0]
            if _arm32_is_unambiguous_terminator(w):
                break
            if (w >> 28) != 15 and (w & 0x0F000000) == 0x0B000000:  # BL imm24
                disp = (_signed(w & 0x00FFFFFF, 24) << 2) + 8
                tgt = pos + disp
                if 0 <= tgt < seg_len:
                    calls.append((tgt, "arm"))
            elif (w & 0xFE000000) == 0xFA000000:  # BLX imm24:H (ARM -> Thumb)
                disp = (_signed(w & 0x00FFFFFF, 24) << 2) + ((w >> 23) & 2) + 8
                tgt = pos + disp
                if 0 <= tgt < seg_len:
                    calls.append((tgt, "thumb"))
            elif (w & 0xFF000000) == 0xEA000000:  # unconditional B imm24
                disp = (_signed(w & 0x00FFFFFF, 24) << 2) + 8
                tgt = pos + disp
                if 0 <= tgt < seg_len and tgt != pos and (tgt < off or tgt >= max(pos + 4, off + 12)):
                    calls.append((tgt, "arm"))
                break
            pos += 4
        return calls

    # Thumb / Thumb-2
    pos = off
    for _ in range(max_insns):
        if pos + 2 > seg_len or len(calls) >= max_calls:
            break
        h1 = struct.unpack_from("<H", seg_mv, pos)[0]
        if _thumb_is_32bit_prefix(h1):
            if pos + 4 > seg_len:
                break
            h2 = struct.unpack_from("<H", seg_mv, pos + 2)[0]
            if _thumb_is_32bit_unambiguous_terminator(h1, h2):
                break
            if (h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0xD000:  # BL.W
                sign = (h1 >> 10) & 1
                i1 = 1 ^ sign ^ ((h2 >> 13) & 1)
                i2 = 1 ^ sign ^ ((h2 >> 11) & 1)
                disp = (i1 << 23) + (i2 << 22) + ((h1 & 0x3FF) << 12) + ((h2 & 0x7FF) << 1) - (sign << 24)
                tgt = pos + 4 + disp
                if 0 <= tgt < seg_len:
                    calls.append((tgt, "thumb"))
            elif (h1 & 0xF800) == 0xF000 and (h2 & 0xD001) == 0xC000:  # BLX.W (Thumb -> ARM)
                sign = (h1 >> 10) & 1
                i1 = 1 ^ sign ^ ((h2 >> 13) & 1)
                i2 = 1 ^ sign ^ ((h2 >> 11) & 1)
                disp = (i1 << 23) + (i2 << 22) + ((h1 & 0x3FF) << 12) + ((h2 & 0x7FE) << 1) - (sign << 24)
                tgt = ((pos + 4) & ~3) + disp
                if 0 <= tgt < seg_len:
                    calls.append((tgt, "arm"))
            elif (h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0x9000:  # B.W
                disp_b = _thumb_32bit_b_disp(h1, h2)
                if disp_b is not None:
                    tgt = pos + disp_b
                    if 0 <= tgt < seg_len and tgt != pos and (tgt < off or tgt >= max(pos + 4, off + 12)):
                        calls.append((tgt, "thumb"))
                break
            pos += 4
        else:
            if _thumb_is_16bit_unambiguous_terminator(h1):
                break
            if (h1 & 0xF800) == 0xE000:  # 16-bit unconditional B
                disp = (_signed(h1 & 0x07FF, 11) << 1) + 4
                tgt = pos + disp
                if 0 <= tgt < seg_len and tgt != pos and (tgt < off or tgt >= max(pos + 4, off + 8)):
                    calls.append((tgt, "thumb"))
                break
            pos += 2
    return calls


_ARM32_PCLIT_B2_RE = re.compile(rb"[\x1f\x4f\x5f\x9f\xcf\xdf]")
_THUMB_PCLIT_HI_RE = re.compile(rb"[\x48-\x4f\xe9\xed\xf8\xf9]")
_THUMB_PCLIT_WIDE_RE = re.compile(rb"[\xe9\xed\xf8\xf9]")


_ARM32_PCLIT_FWD_B2_RE = re.compile(rb"[\x9f\xdf]")
_ARM32_PCLIT_BACK_B2_RE = re.compile(rb"[\x1f\x5f]")
_THUMB_PCLIT_16_RE = re.compile(rb"[\x48-\x4f]")
_THUMB_PCLIT_WIDE_RAW_RE = re.compile(rb"[\x1f\x3f\x5f\x7f\x9f\xbf\xdf\xff][\xe9\xed\xf8\xf9]")
_THUMB_PCLIT_FWD_RAW_RE = re.compile(rb"[\x9f\xbf\xdf\xff][\xe9\xed\xf8\xf9]")
_THUMB_PCLIT_BACK_RAW_RE = re.compile(rb"[\x1f\x3f\x5f\x7f][\xe9\xed\xf8\xf9]")


def _armv7_has_candidate_pc_literal_hit(
    code: bytes | memoryview,
    scan_lo: int,
    scan_hi: int,
    isa_mode: str,
    tgt_lo: int,
    tgt_hi: int,
    *,
    seg_va: int = 0,
) -> bool:
    """Fast C-regex superset pre-check: True iff ANY PC-relative literal encoding in `[scan_lo, scan_hi)`
    can overlap `[tgt_lo, tgt_hi)` (offsets relative to `seg_va`, permitting cross-range targets).
    Guaranteed zero false negatives vs `_armv7_collect_pc_literal_ranges`."""
    if isa_mode == "arm":
        pos0 = scan_lo & ~3
        end0 = pos0 + ((scan_hi - pos0) & ~3)
        if end0 <= pos0:
            return False
        b2_slice = slice(pos0 + 2, end0, 4)
        b2 = bytes(code[b2_slice]) if isinstance(code, memoryview) else code[b2_slice]
        arm_lit_re = (
            _ARM32_PCLIT_BACK_B2_RE
            if pos0 >= tgt_hi
            else (_ARM32_PCLIT_FWD_B2_RE if end0 <= tgt_lo else _ARM32_PCLIT_B2_RE)
        )
        for m in arm_lit_re.finditer(b2):
            pos = pos0 + (m.start() << 2)
            w = struct.unpack_from("<I", code, pos)[0]
            if (w >> 28) == 15:
                continue
            tgt: int | None = None
            sz = 0
            if (w & 0x0F3F0000) == 0x051F0000:
                imm12 = w & 0xFFF
                tgt = pos + 8 + (imm12 if (w & 0x00800000) else -imm12)
                sz = 1 if (w & 0x00400000) else 4
            elif (w & 0x0F6F0090) == 0x014F0090:
                b20 = (w >> 20) & 1
                b65 = (w >> 5) & 3
                if b20 and (b65 == 1 or b65 == 3):
                    sz = 2
                elif b20 and b65 == 2:
                    sz = 1
                elif not b20 and b65 == 2:
                    sz = 8
                if sz:
                    imm8 = ((w >> 4) & 0xF0) | (w & 0xF)
                    tgt = pos + 8 + (imm8 if (w & 0x00800000) else -imm8)
            elif (w & 0x0F3F0E00) == 0x0D1F0A00:
                imm = (w & 0xFF) << 2
                tgt = pos + 8 + (imm if (w & 0x00800000) else -imm)
                sz = 8 if (w & 0x00000100) else 4
            if tgt is not None and (seg_va + tgt) >= 0 and tgt != pos and tgt < tgt_hi and tgt + sz > tgt_lo:
                return True
        return False

    pos0 = scan_lo & ~1
    end0 = pos0 + ((scan_hi - pos0) & ~1)
    if end0 <= pos0:
        return False
    # Fast raw 2-byte regex for 32-bit Thumb PC-relative literals (directional U-bit eliminates 99% of false hits)
    raw_sub = bytes(code[pos0:end0]) if isinstance(code, memoryview) else code[pos0:end0]
    thumb_wide_re = (
        _THUMB_PCLIT_BACK_RAW_RE
        if pos0 >= tgt_hi
        else (_THUMB_PCLIT_FWD_RAW_RE if end0 <= tgt_lo else _THUMB_PCLIT_WIDE_RAW_RE)
    )
    for m in thumb_wide_re.finditer(raw_sub):
        rel = m.start()
        if rel & 1:
            continue
        pos = pos0 + rel
        if pos + 4 > end0:
            continue
        b_lo = code[pos]
        b_hi = code[pos + 1]
        h1 = (b_hi << 8) | b_lo
        h2 = struct.unpack_from("<H", code, pos + 2)[0]
        aligned_pc = ((seg_va + pos + 4) & ~3) - seg_va
        h1_m = h1 & 0xFF7F
        tgt = None
        sz = 0
        if h1_m == 0xF85F:
            imm12 = h2 & 0xFFF
            tgt = aligned_pc + (imm12 if (h1 & 0x80) else -imm12)
            sz = 4
        elif h1_m in (0xF81F, 0xF91F) and ((h2 >> 12) & 0xF) != 15:
            imm12 = h2 & 0xFFF
            tgt = aligned_pc + (imm12 if (h1 & 0x80) else -imm12)
            sz = 1
        elif h1_m in (0xF83F, 0xF93F) and ((h2 >> 12) & 0xF) != 15:
            imm12 = h2 & 0xFFF
            tgt = aligned_pc + (imm12 if (h1 & 0x80) else -imm12)
            sz = 2
        elif h1_m == 0xE95F:
            imm = (h2 & 0xFF) << 2
            tgt = aligned_pc + (imm if (h1 & 0x80) else -imm)
            sz = 8
        elif (h1 & 0xFF3F) == 0xED1F and (h2 & 0x0E00) == 0x0A00:
            imm = (h2 & 0xFF) << 2
            tgt = aligned_pc + (imm if (h1 & 0x80) else -imm)
            sz = 8 if (h2 & 0x0100) else 4
        if tgt is not None and (seg_va + tgt) >= 0 and tgt != pos and tgt < tgt_hi and tgt + sz > tgt_lo:
            return True
    # 16-bit Thumb LDR rD, [pc, #imm8*4] can ONLY reach forward up to +1024B
    if pos0 < tgt_hi:
        near_lo = max(pos0, (tgt_lo - 1028) & ~1)
        near_hi = min(end0, tgt_hi & ~1)
        if near_lo < near_hi:
            hi_slice = slice(near_lo + 1, near_hi, 2)
            hi = bytes(code[hi_slice]) if isinstance(code, memoryview) else code[hi_slice]
            for m in _THUMB_PCLIT_16_RE.finditer(hi):
                pos = near_lo + (m.start() << 1)
                aligned_pc = ((seg_va + pos + 4) & ~3) - seg_va
                tgt = aligned_pc + (code[pos] << 2)
                if (seg_va + tgt) >= 0 and tgt != pos and tgt < tgt_hi and tgt + 4 > tgt_lo:
                    return True
    return False


_ARM32_LIT_WALK_INTEREST = tuple(
    b in (0xE1, 0xE7, 0xE8)
    or ((b & 0x0F) in (0x01, 0x05, 0x0D) and b < 0xF0)
    for b in range(256)
)


def _armv7_collect_pc_literal_ranges(
    code: bytes | memoryview,
    scan_lo: int,
    scan_hi: int,
    isa_mode: str,
    tgt_lo: int,
    tgt_hi: int,
    *,
    thumb_is_start: Any | None = None,
    probes_remaining: list[int] | None = None,
    stop_on_new_func: bool = False,
    reset_on_new_func: bool = True,
    seg_va: int = 0,
) -> list[tuple[int, int]]:
    """Collect PC-relative literal byte ranges ``(start, end)`` (relative to ``seg_va``)
    loaded by ARM32 or Thumb instructions within ``[scan_lo, scan_hi)`` (up to full 4 KiB
    architectural reach, both forward ``+#imm`` and backward ``-#imm``, including cross-range
    VA targets) that overlap ``[tgt_lo, tgt_hi)``.

    Charges metered work to ``probes_remaining`` (raising ``_ScanBudgetExhausted`` on
    exhaustion) and reuses per-segment metered Thumb checkpoints via ``thumb_is_start``.
    Skips decoding loads from offsets already inside an earlier referenced local literal range.
    """
    if scan_lo >= scan_hi or tgt_lo >= tgt_hi:
        return []
    if probes_remaining is not None:
        probes_remaining[0] -= ((scan_hi - scan_lo) >> 2) + 8
        if probes_remaining[0] < 0:
            raise _ScanBudgetExhausted("literal_pool_scan_budget_exhausted")
    if not _armv7_has_candidate_pc_literal_hit(code, scan_lo, scan_hi, isa_mode, tgt_lo, tgt_hi, seg_va=seg_va):
        return []
    code_len = len(code)
    cur_ranges: list[tuple[int, int]] = []

    if isa_mode == "arm":
        pos0 = scan_lo & ~3
        n_words = (scan_hi - pos0) // 4
        if n_words <= 0:
            return []
        words = struct.unpack_from(f"<{n_words}I", code, pos0)
        lit_slots: set[int] = set()
        after_term = False
        nop_bytes = 0
        lit_interest = _ARM32_LIT_WALK_INTEREST
        for wi, w in enumerate(words):
            pos = pos0 + (wi << 2)
            if lit_slots and pos in lit_slots:
                continue
            if not after_term and not lit_interest[w >> 24]:
                continue
            if after_term:
                if w == 0xE320F000 and nop_bytes < 16:
                    nop_bytes += 4
                    continue
                if (w & 0xFFFF4000) == 0xE92D4000 or w == 0xE52DE004:
                    if stop_on_new_func:
                        break
                    if reset_on_new_func:
                        cur_ranges.clear()
                    lit_slots.clear()
                after_term = False
                nop_bytes = 0
            if (
                w == 0xE12FFF1E
                or (w & 0xFFFF8000) == 0xE8BD8000
                or (w & 0xFFF000F0) == 0xE7F000F0
                or (w & 0xFFF000F0) == 0xE1200070
            ):
                after_term = True
                nop_bytes = 0
                continue
            if (w >> 28) != 15:
                tgt: int | None = None
                sz = 0
                if (w & 0x0F3F0000) == 0x051F0000:  # LDR / LDRB [pc, #±imm12]
                    imm12 = w & 0xFFF
                    tgt = pos + 8 + (imm12 if (w & 0x00800000) else -imm12)
                    sz = 1 if (w & 0x00400000) else 4
                elif (w & 0x0F6F0090) == 0x014F0090:  # LDRH/LDRSB/LDRSH/LDRD [pc, #±imm8]
                    b20 = (w >> 20) & 1
                    b65 = (w >> 5) & 3
                    if b20 and (b65 == 1 or b65 == 3):
                        sz = 2
                    elif b20 and b65 == 2:
                        sz = 1
                    elif not b20 and b65 == 2:
                        sz = 8
                    if sz:
                        imm8 = ((w >> 4) & 0xF0) | (w & 0xF)
                        tgt = pos + 8 + (imm8 if (w & 0x00800000) else -imm8)
                elif (w & 0x0F3F0E00) == 0x0D1F0A00:  # VLDR.32 / VLDR.64 [pc, #±imm8*4]
                    imm = (w & 0xFF) << 2
                    tgt = pos + 8 + (imm if (w & 0x00800000) else -imm)
                    sz = 8 if (w & 0x00000100) else 4
                if tgt is not None and (seg_va + tgt) >= 0 and tgt != pos:
                    r_end = tgt + sz
                    if tgt < tgt_hi and r_end > tgt_lo:
                        cur_ranges.append((tgt, r_end))
                    if pos < tgt < code_len:
                        for slot in range(tgt & ~3, min(code_len, r_end), 4):
                            lit_slots.add(slot)
        return cur_ranges

    # Thumb / Thumb-2: synchronize at scan_lo using metered per-segment checkpoints when available
    pos = scan_lo & ~1
    if pos > 0:
        is_start_fn = thumb_is_start if thumb_is_start is not None else (lambda p: _thumb_is_instruction_start(code, p))
        while pos < scan_hi and not is_start_fn(pos):
            pos += 2
    n_hw = (scan_hi - pos) // 2
    if n_hw <= 0:
        return []
    pos0 = pos
    hws = struct.unpack_from(f"<{n_hw}H", code, pos0)
    lit_slots = set()
    after_term = False
    nop_bytes = 0
    it_rem = 0
    idx = 0
    while idx < n_hw:
        pos = pos0 + (idx << 1)
        if lit_slots and pos in lit_slots:
            idx += 1
            continue
        h1 = hws[idx]
        if h1 >= 0xE800:
            if idx + 1 >= n_hw:
                break
            h2 = hws[idx + 1]
            in_it = it_rem > 0
            if it_rem:
                it_rem -= 1
            if after_term:
                if not in_it and h1 == 0xF3AF and h2 == 0x8000 and nop_bytes + 4 <= 16:
                    nop_bytes += 4
                    idx += 2
                    continue
                if not in_it and (
                    (h1 == 0xE92D and (h2 & 0x4000))
                    or (h1 == 0xF84D and (h2 & 0xFD00) == 0xED00)
                ):
                    if stop_on_new_func:
                        break
                    if reset_on_new_func:
                        cur_ranges.clear()
                    lit_slots.clear()
                after_term = False
                nop_bytes = 0
            if not in_it and (
                (h1 == 0xE8BD and (h2 & 0x8000) and not (h2 & 0x6000))
                or (h1 == 0xF7F0 and (h2 & 0xF000) == 0xA000)
            ):
                after_term = True
                nop_bytes = 0
                idx += 2
                continue
            tgt = None
            sz = 0
            aligned_pc = ((seg_va + pos + 4) & ~3) - seg_va
            h1_m = h1 & 0xFF7F
            if h1_m == 0xF85F:  # LDR.W [pc, #±imm12]
                imm12 = h2 & 0xFFF
                tgt = aligned_pc + (imm12 if (h1 & 0x80) else -imm12)
                sz = 4
            elif h1_m == 0xF81F or h1_m == 0xF91F:  # LDRB.W / LDRSB.W [pc, #±imm12]
                if ((h2 >> 12) & 0xF) != 15:
                    imm12 = h2 & 0xFFF
                    tgt = aligned_pc + (imm12 if (h1 & 0x80) else -imm12)
                    sz = 1
            elif h1_m == 0xF83F or h1_m == 0xF93F:  # LDRH.W / LDRSH.W [pc, #±imm12]
                if ((h2 >> 12) & 0xF) != 15:
                    imm12 = h2 & 0xFFF
                    tgt = aligned_pc + (imm12 if (h1 & 0x80) else -imm12)
                    sz = 2
            elif h1_m == 0xE95F:  # LDRD [pc, #±imm8*4]
                imm = (h2 & 0xFF) << 2
                tgt = aligned_pc + (imm if (h1 & 0x80) else -imm)
                sz = 8
            elif (h1 & 0xFF3F) == 0xED1F and (h2 & 0x0E00) == 0x0A00:  # VLDR.32 / VLDR.64 [pc, #±imm8*4]
                imm = (h2 & 0xFF) << 2
                tgt = aligned_pc + (imm if (h1 & 0x80) else -imm)
                sz = 8 if (h2 & 0x0100) else 4
            if tgt is not None and (seg_va + tgt) >= 0 and tgt != pos:
                r_end = tgt + sz
                if tgt < tgt_hi and r_end > tgt_lo:
                    cur_ranges.append((tgt, r_end))
                if pos < tgt < code_len:
                    for slot in range(tgt & ~1, min(code_len, r_end), 2):
                        lit_slots.add(slot)
            idx += 2
        else:
            if not it_rem and not after_term and (
                h1 < 0x4770 or (0x5000 <= h1 < 0xB500) or (0xC000 <= h1 < 0xDE00)
            ):
                idx += 1
                continue
            if (h1 & 0xFF00) == 0xBF00 and (h1 & 0x000F):
                mask = h1 & 0x000F
                it_rem = 5 - (mask & -mask).bit_length()
                after_term = False
                nop_bytes = 0
                idx += 1
                continue
            in_it = it_rem > 0
            if it_rem:
                it_rem -= 1
            if after_term:
                if not in_it and h1 == 0xBF00 and nop_bytes < 16:
                    nop_bytes += 2
                    idx += 1
                    continue
                if not in_it and (h1 & 0xFF00) == 0xB500:
                    if stop_on_new_func:
                        break
                    if reset_on_new_func:
                        cur_ranges.clear()
                    lit_slots.clear()
                after_term = False
                nop_bytes = 0
            if not in_it and (
                h1 == 0x4770
                or (h1 & 0xFF00) == 0xBD00
                or (h1 & 0xFF00) == 0xBE00
                or (h1 & 0xFF00) == 0xDE00
            ):
                after_term = True
                nop_bytes = 0
                idx += 1
                continue
            if (h1 & 0xF800) == 0x4800:  # 16-bit LDR [pc, #imm8*4]
                tgt16 = (((seg_va + pos + 4) & ~3) - seg_va) + ((h1 & 0xFF) << 2)
                if (seg_va + tgt16) >= 0 and tgt16 != pos:
                    r_end = tgt16 + 4
                    if tgt16 < tgt_hi and r_end > tgt_lo:
                        cur_ranges.append((tgt16, r_end))
                    if pos < tgt16 < code_len:
                        lit_slots.add(tgt16)
                        if tgt16 + 2 < code_len:
                            lit_slots.add(tgt16 + 2)
            idx += 1
    return cur_ranges


def _armv7_preceded_by_literal_pool(
    code: bytes | memoryview,
    cand_off: int,
    isa_mode: str,
    *,
    thumb_is_start: Any | None = None,
    probes_remaining: list[int] | None = None,
    seg_va: int = 0,
) -> bool:
    """Return True iff ``cand_off`` immediately follows a GCC ARM32/Thumb literal pool
    placed after an unambiguous terminator (or far tail-call B) whose words are explicitly
    referenced by PC-relative literal loads (up to 4 KiB architectural reach) in the
    preceding function AND no referenced literal word extends into or past ``cand_off``."""
    if cand_off < 8:
        return False
    code_len = len(code)

    if isa_mode == "arm":
        min_t = max(4, cand_off - 128)
        for t_end in range(cand_off - 4, min_t - 1, -4):
            term_w = struct.unpack_from("<I", code, t_end - 4)[0]
            disp32 = _arm32_imm_b_disp(term_w)
            is_term = (
                _arm32_is_unambiguous_terminator(term_w)
                or (term_w & 0xFF000000) == 0xEB000000
                or (
                    disp32 is not None and (t_end - 4 + disp32) != cand_off and (abs(disp32) > 256 or disp32 < 0)
                )
            )
            if not is_term:
                continue
            scan_lo = max(0, t_end - 4112)
            near_lo = max(scan_lo, t_end - 1028)
            lit_hi = min(code_len, max(cand_off + 64, t_end + 64))
            if near_lo > scan_lo and not _armv7_has_candidate_pc_literal_hit(
                code, scan_lo, near_lo, "arm", t_end, lit_hi, seg_va=seg_va
            ):
                scan_lo = near_lo
            lit_ranges = _armv7_collect_pc_literal_ranges(
                code, scan_lo, t_end, "arm", t_end, lit_hi, probes_remaining=probes_remaining
            )
            if not lit_ranges:
                continue
            # Fail closed: if ANY referenced literal overlaps [cand_off, cand_off + 4) or falls at >= cand_off,
            # cand_off is INSIDE this literal pool (data!), never the next function entry!
            if any(r_hi > cand_off for _r_lo, r_hi in lit_ranges):
                return False
            refs: set[int] = set()
            for r_lo, r_hi in lit_ranges:
                for p in range(r_lo & ~3, r_hi, 4):
                    if t_end <= p < cand_off:
                        refs.add(p)
            if not refs:
                continue
            n_pool_words = (cand_off - t_end) // 4
            min_ref = min(refs)
            if (
                len(refs) * 2 >= n_pool_words
                and (t_end in refs or (cand_off - 4) in refs)
                and all(
                    p in refs
                    or min_ref <= p < cand_off
                    or struct.unpack_from("<I", code, p)[0] in (0xE320F000, 0xE1A00000, 0x00000000)
                    for p in range(t_end, cand_off, 4)
                )
            ):
                return True
        return False

    # Thumb / Thumb-2 literal pool (4-byte VA-aligned, optional 2B NOP/zero alignment pad before/after)
    pool_end = cand_off
    if ((seg_va + pool_end) & 3) == 2:
        if struct.unpack_from("<H", code, pool_end - 2)[0] == 0xBF00:
            pool_end -= 2
        else:
            return False
    min_t = max(2, pool_end - 128)
    for t_end in range(pool_end - 2, min_t - 1, -2):
        t_cls, _ = _thumb_classify_terminator(code, t_end)
        if t_cls not in ("unambig", "far_b", "back_b"):
            pk_t, ph1_t, ph2_t, pin_it_t = _thumb_prev_insn(code, t_end)
            if not (not pin_it_t and pk_t == "insn32" and (ph1_t & 0xF800) == 0xF000 and (ph2_t & 0xC000) == 0xC000):
                continue
        pool_start = (((seg_va + t_end) + 3) & ~3) - seg_va
        if pool_start > t_end and struct.unpack_from("<H", code, t_end)[0] not in (0xBF00, 0x46C0, 0x0000):
            continue
        if pool_start >= pool_end:
            continue
        scan_lo = max(0, t_end - 4112)
        near_lo = max(scan_lo, t_end - 1028)
        lit_hi = min(code_len, max(cand_off + 64, t_end + 64))
        if near_lo > scan_lo and not _armv7_has_candidate_pc_literal_hit(
            code, scan_lo, near_lo, "thumb", pool_start, lit_hi, seg_va=seg_va
        ):
            scan_lo = near_lo
        lit_ranges = _armv7_collect_pc_literal_ranges(
            code,
            scan_lo,
            t_end,
            "thumb",
            pool_start,
            lit_hi,
            thumb_is_start=thumb_is_start,
            probes_remaining=probes_remaining,
            seg_va=seg_va,
        )
        if not lit_ranges:
            continue
        # Fail closed: if ANY referenced literal overlaps or extends >= cand_off (or > pool_end),
        # cand_off lies INSIDE the literal pool!
        if any(r_hi > pool_end for _r_lo, r_hi in lit_ranges):
            return False
        refs = set()
        for r_lo, r_hi in lit_ranges:
            r_lo_va_aligned = ((seg_va + r_lo) & ~3) - seg_va
            for p in range(r_lo_va_aligned, r_hi, 4):
                if pool_start <= p < pool_end:
                    refs.add(p)
        n_pool_words = (pool_end - pool_start) // 4
        if refs and len(refs) * 2 >= n_pool_words and (pool_start in refs or (pool_end - 4) in refs):
            min_ref = min(refs)
            if all(
                p in refs
                or min_ref <= p < pool_end
                or struct.unpack_from("<I", code, p)[0] in (0xBF00BF00, 0x00000000)
                for p in range(pool_start, pool_end, 4)
            ):
                return True
    return False


def _arm64_is_unambiguous_terminator(w: int) -> bool:
    """Return True ONLY for AArch64 instructions that unambiguously terminate a function (or trap),
    excluding zero words (0x00000000 data/padding) and unconditional branches `B`/`BR`."""
    return (
        w in (0xD65F03C0, 0xD65F0BFF, 0xD65F0FFF)
        or (w & 0xFFFFFC1F) == 0xD65F0000  # RET xN
        or (w & 0xFFE0001F) == 0xD4200000  # BRK #imm
        or (w & 0xFFE0001F) == 0xD4400000  # HLT #imm
        or ((w & 0xFFFF0000) == 0x00000000 and w != 0)  # nonzero UDF #imm16 (never 0x00000000!)
    )


def _arm64_branch_kind_and_disp(w: int) -> tuple[str | None, int]:
    """Classify ambiguous AArch64 branch terminators (`B imm26` vs indirect `BR`/`BRAA`/`BRAB`)."""
    if (w & 0xFC000000) == 0x14000000:  # B imm26
        imm26 = w & 0x03FFFFFF
        if imm26 & 0x02000000:
            imm26 -= 0x04000000
        return "imm_b", imm26 * 4
    if (w & 0xFFFFFC1F) == 0xD61F0000 or (w & 0xFEFFF800) == 0xD61F0800:  # BR / BRAAZ / BRABZ / BRAA / BRAB
        return "ind_br", 0
    return None, 0


def _arm64_is_terminator(w: int) -> bool:
    return _arm64_is_unambiguous_terminator(w) or (_arm64_branch_kind_and_disp(w)[0] is not None)


def _arm32_decode_imm12(w: int) -> int:
    rot = ((w >> 8) & 0xF) * 2
    imm8 = w & 0xFF
    return ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xFFFFFFFF if rot else imm8


def _arm32_is_unambiguous_terminator(w: int) -> bool:
    # NOTE: 0x00000000 is ANDEQ r0,r0,r0 (fall-through!) so it is NOT treated as a terminator.
    return (
        w == 0xE12FFF1E                     # BX LR
        or (w & 0xFFFF8000) == 0xE8BD8000   # Unconditional POP {..., PC}
        or (w & 0xFFF000F0) == 0xE7F000F0   # UDF
        or (w & 0xFFF000F0) == 0xE1200070   # BKPT
    )


def _arm32_imm_b_disp(w: int) -> int | None:
    if (w & 0xFF000000) != 0xEA000000:  # Unconditional B (cond=AL=0xE ONLY!)
        return None
    imm24 = w & 0x00FFFFFF
    if imm24 & 0x00800000:
        imm24 -= 0x01000000
    return imm24 * 4 + 8


def _arm32_is_terminator(w: int) -> bool:
    return _arm32_is_unambiguous_terminator(w) or (_arm32_imm_b_disp(w) is not None)


def _thumb_is_32bit_prefix(hw: int) -> bool:
    return (hw & 0xF800) in (0xE800, 0xF000, 0xF800)


def _thumb_is_16bit_unambiguous_terminator(hw: int) -> bool:
    # NOTE: 0x0000 is MOVS r0,r0 (fall-through!) so it is NOT treated as a terminator.
    return (
        hw == 0x4770                        # BX LR
        or (hw & 0xFF00) == 0xBD00          # POP {..., PC}
        or (hw & 0xFF00) == 0xBE00          # BKPT
        or (hw & 0xFF00) == 0xDE00          # UDF
    )


def _thumb_is_16bit_terminator(hw: int) -> bool:
    return _thumb_is_16bit_unambiguous_terminator(hw) or (hw & 0xF800) == 0xE000


def _thumb_is_32bit_unambiguous_terminator(h1: int, h2: int) -> bool:
    return (
        (h1 == 0xE8BD and (h2 & 0x8000) != 0 and (h2 & 0x6000) == 0)  # POP.W {..., PC}
        or (h1 == 0xF7F0 and (h2 & 0xF000) == 0xA000)                 # UDF.W
    )


def _thumb_32bit_b_disp(h1: int, h2: int) -> int | None:
    if not ((h1 & 0xF800) == 0xF000 and (h2 & 0xD000) == 0x9000):  # B.W unconditional T4
        return None
    s = (h1 >> 10) & 1
    j1 = (h2 >> 13) & 1
    j2 = (h2 >> 11) & 1
    i1 = ~(j1 ^ s) & 1
    i2 = ~(j2 ^ s) & 1
    imm10 = h1 & 0x3FF
    imm11 = h2 & 0x7FF
    val = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
    if s:
        val -= 1 << 25
    return val + 4


def _thumb_is_32bit_terminator(h1: int, h2: int) -> bool:
    return _thumb_is_32bit_unambiguous_terminator(h1, h2) or (_thumb_32bit_b_disp(h1, h2) is not None)


def _thumb_prev_insn(code: bytes | memoryview, end_off: int) -> tuple[str, int, int, bool]:
    """Decode the exact Thumb/Thumb-2 instruction ending at (or straddling) ``end_off``
    and whether it executes conditionally inside an ARMv7 Thumb ``IT`` block.

    Synchronizes at or before ``end_off - 20`` (covering the maximum 2B IT + 4*4B = 18B
    Thumb-2 IT-block span) within a 64-byte lookback window so no enclosing ``IT``
    instruction can be skipped, returning ``("unsync", 0, 0, False)`` if unsynchronized.

    Returns ``(kind, h1, h2, in_it_block)``.
    """
    if end_off == 0:
        return "start", 0, 0, False
    search_limit = max(0, end_off - 64)
    sync: int | None = None
    if end_off <= 20:
        sync = 0
    else:
        q = end_off - 22
        while q >= search_limit:
            if not _thumb_is_32bit_prefix(struct.unpack_from("<H", code, q)[0]):
                sync = q + 2
                break
            q -= 2
        if sync is None:
            if search_limit == 0:
                sync = 0
            else:
                return "unsync", 0, 0, False
    pos = sync
    it_rem = 0
    last_kind, last_h1, last_h2, last_in_it = "start", 0, 0, False
    while pos < end_off:
        h1 = struct.unpack_from("<H", code, pos)[0]
        if _thumb_is_32bit_prefix(h1):
            if pos + 4 > end_off:
                return "mid32", h1, 0, False
            h2 = struct.unpack_from("<H", code, pos + 2)[0]
            in_it = it_rem > 0
            if it_rem > 0:
                it_rem -= 1
            last_kind, last_h1, last_h2, last_in_it = "insn32", h1, h2, in_it
            pos += 4
        else:
            # Thumb IT{x{y{z}}} encoding: 1011 1111 firstcond[3:0] mask[3:0] with mask != 0
            if (h1 & 0xFF00) == 0xBF00 and (h1 & 0x000F) != 0:
                mask = h1 & 0x000F
                it_rem = 5 - (mask & -mask).bit_length()
                last_kind, last_h1, last_h2, last_in_it = "insn16", h1, 0, False
            else:
                in_it = it_rem > 0
                if it_rem > 0:
                    it_rem -= 1
                last_kind, last_h1, last_h2, last_in_it = "insn16", h1, 0, in_it
            pos += 2
    return last_kind, last_h1, last_h2, last_in_it


def _signed(value, bits: int):
    sign = 1 << (bits - 1)
    return (value ^ sign) - sign


# For fixed-width ISAs the same table drives the scalar and vector decoders.
# Entries specify opcode mask/value, immediate shift/width, and whether this is a call.
_ARM64_BRANCHES = (
    (0xFC000000, 0x14000000, 0, 26, False), (0xFC000000, 0x94000000, 0, 26, True),
    (0xFF000010, 0x54000000, 5, 19, False), (0x7E000000, 0x34000000, 5, 19, False),
    (0x7E000000, 0x36000000, 5, 14, False),
)
_ARM_BRANCHES = (
    (0x0F000000, 0x0A000000, 0, 24, False), (0x0F000000, 0x0B000000, 0, 24, True),
)


def _thumb_branch_groups(h1, h2, pos, base_va):
    """Yield selectors and relative destinations (same-ISA only; interworking BLX excluded)."""
    wide = (h1 & 0xF800) == 0xF000
    pc = pos + 4
    yield ((h1 & 0xF000) == 0xD000) & ((h1 & 0xF00) < 0xE00), pc + 2 * _signed(h1 & 255, 8), False
    yield (h1 & 0xF800) == 0xE000, pc + 2 * _signed(h1 & 2047, 11), False
    yield (h1 & 0xF500) == 0xB100, pc + ((h1 >> 2) & 62) + ((h1 >> 3) & 64), False
    short_cond = wide & ((h2 & 0xD000) == 0x8000) & ((h1 & 0x3C0) < 0x380)
    low = (h2 & 0x7FF) << 1
    # B<cond>.W (T3) uses S:J2:J1:imm6:imm11:0, with J bits at 19 and 18.
    disp = ((h1 & 0x3F) << 12) | low | ((h2 & 0x800) << 8) | ((h2 & 0x2000) << 5)
    yield short_cond, pc + disp - ((h1 & 0x400) << 10), False
    sign = (h1 >> 10) & 1
    i1, i2 = 1 ^ sign ^ ((h2 >> 13) & 1), 1 ^ sign ^ ((h2 >> 11) & 1)
    disp = (i1 << 23) + (i2 << 22) + ((h1 & 0x3FF) << 12) + low - (sign << 24)
    yield wide & ((h2 & 0xD000) == 0x9000), pc + disp, False
    yield wide & ((h2 & 0xD000) == 0xD000), pc + disp, True


_BranchIndex = tuple[Any, Any]

# Single-byte opcode-lane regex prefilters (100% pure Python stdlib C-accelerated scan).
_THUMB_BR_HI_RE = re.compile(rb"[\xb1\xb3\xb9\xbb\xd0-\xdf\xe0-\xe7\xf0-\xf7]")
_THUMB_B16_HI_RE = re.compile(rb"[\xe0-\xe7]")
_THUMB_BCOND16_HI_RE = re.compile(rb"[\xd0-\xdd]")
_THUMB_CBZ_HI_RE = re.compile(rb"[\xb1\xb3\xb9\xbb]")
_THUMB_MASK01_8192 = int.from_bytes(b"\x01" * 8192, "little")
_THUMB_WIDE_HI_RE = re.compile(rb"[\xf0-\xf7]")
_ARM64_BR_HI_RE_ALL = re.compile(rb"[\x14-\x17\x34-\x37\x54\x94-\x97\xb4-\xb7]")
_ARM64_BR_HI_RE_SMALL = re.compile(rb"[\x14\x17\x34-\x37\x54\x94\x97\xb4-\xb7]")
_ARM64_COND_HI_RE = re.compile(rb"[\x34\x35\x54\xb4\xb5]")
_ARM64_TB_HI_RE = re.compile(rb"[\x36\x37\xb6\xb7]")
_ARM64_B26_HI_RE = re.compile(rb"[\x14-\x17\x94-\x97]")
_ARM64_B26_HI_RE_SMALL = re.compile(rb"[\x14\x17\x94\x97]")
_ARM64_BL_BYTES_SMALL = (b"\x94", b"\x97")
_ARM64_BL_BYTES_ALL = (b"\x94", b"\x95", b"\x96", b"\x97")
_ARM64_B_BYTES_SMALL = (b"\x14", b"\x17")
_ARM64_B_BYTES_ALL = (b"\x14", b"\x15", b"\x16", b"\x17")
_ARM64_COND_BYTES = (b"\x34", b"\x35", b"\x54", b"\xb4", b"\xb5")
_ARM64_LIT_TRANS80 = bytes(0x80 if b in (0x18, 0x58, 0x98, 0x1C, 0x5C, 0x9C) else 0 for b in range(256))
_ARM64_LIT_SZ = tuple(
    8 if b == 0x58 else (
        4 if b in (0x18, 0x98) else (
            4 << ((b >> 6) & 3) if b in (0x1C, 0x5C, 0x9C) else 0
        )
    )
    for b in range(256)
)
_ARM64_LIT_ADD3F = tuple(bytes(((i >> 2) + b) & 0x3F for i in range(256)) for b in range(64))
_ARM64_LIT_TOKS = tuple(bytes([0x80 | b]) for b in range(64))
_ARM32_BR_HI_RE = re.compile(
    rb"[\x0a\x0b\x1a\x1b\x2a\x2b\x3a\x3b\x4a\x4b\x5a\x5b\x6a\x6b\x7a\x7b"
    rb"\x8a\x8b\x9a\x9b\xaa\xab\xba\xbb\xca\xcb\xda\xdb\xea\xeb]"
)
_SLICE_HI2 = slice(1, None, 2)
_SLICE_HI4 = slice(3, None, 4)


class _ScanBudgetExhausted(Exception):
    """Raised when metered branch-lookup work exhausts the shared scan budget."""


def _thumb_is_instruction_start(code: bytes | memoryview, pos: int, base_off: int = 0) -> bool:
    """Return True iff even byte offset ``pos`` starts a Thumb instruction (exact across >64 >=0xE800 halfwords)."""
    if pos <= 0:
        return pos == 0
    unpack_u2 = struct.Struct("<H").unpack_from
    run = 0
    q = pos - 2
    while q >= 0 and run < 64 and unpack_u2(code, base_off + q)[0] >= 0xE800:
        run += 1
        q -= 2
    if q < 0 or unpack_u2(code, base_off + q)[0] < 0xE800:
        return (run & 1) == 0
    # Rare >=130-byte unbroken chain of >=0xE800 halfwords: decode exact forward parity from 0!
    if (pos >> 1) > MAX_SCAN_OPS:
        raise _ScanBudgetExhausted("thumb_parity_budget_exhausted")
    cur = 0
    while cur < pos:
        cur += 4 if unpack_u2(code, base_off + cur)[0] >= 0xE800 else 2
    return cur == pos


class _LazyBranchMembership:
    """Read-only membership adapter (`cand_off in view`) backed by `_LazyBranchLookup`."""

    __slots__ = ("_lookup", "_want_call")

    def __init__(self, lookup: "_LazyBranchLookup", want_call: bool) -> None:
        self._lookup = lookup
        self._want_call = want_call

    def __contains__(self, cand_off: object) -> bool:
        if type(cand_off) is not int:
            return False
        return self._lookup.has_call(cand_off) if self._want_call else self._lookup.has_noncall(cand_off)

    def has_arm64_literal_ref(self, cand_va: int, cand_end_va: int) -> bool:
        return self._lookup.has_arm64_literal_ref(cand_va, cand_end_va)


class _MultiSegmentBranchMembership:
    """VA-space branch/call membership across multiple executable PT_LOAD segments."""

    __slots__ = ("_seg_va", "_views")

    def __init__(self, seg_va: int, views: list[tuple[int, Any]]) -> None:
        self._seg_va = seg_va
        self._views = views

    def __contains__(self, cand_off: object) -> bool:
        if type(cand_off) is not int:
            return False
        target_va = self._seg_va + cand_off
        for other_va, view in self._views:
            if (target_va - other_va) in view:
                return True
        return False

    def has_arm64_literal_ref(self, cand_va: int, cand_end_va: int) -> bool:
        for _other_va, view in self._views:
            if isinstance(view, _LazyBranchMembership) and view.has_arm64_literal_ref(cand_va, cand_end_va):
                return True
        return False


_ARM64_IMM19_FLAG = bytes(
    0x40 if b in (0x54, 0x34, 0x35, 0xB4, 0xB5) else (
        0x80 if b in (0x18, 0x58, 0x98, 0x1C, 0x5C, 0x9C) else 0x00
    )
    for b in range(256)
)
_ARM64_COND_TOKS = tuple(bytes([0x40 | i]) for i in range(64))
_ARM64_COND_TRANS80 = bytes(0x80 if b in (0x54, 0x34, 0x35, 0xB4, 0xB5) else 0x00 for b in range(256))
_ARM64_B2_FAR_TRANS80 = bytes(0x00 if b in (0x00, 0xFF) else 0x80 for b in range(256))
_ARM64_B1_FAR_TRANS80 = bytes(0x00 if (b < 2 or b >= 254) else 0x80 for b in range(256))
_ARM64_COND_B1_FAR_TRANS80 = bytes(0x00 if (b < 64 or b >= 192) else 0x80 for b in range(256))
_ARM32_NONCALL_HI_RE = re.compile(rb"[\x0a\x1a\x2a\x3a\x4a\x5a\x6a\x7a\x8a\x9a\xaa\xba\xca\xda\xea]")
_ARM32_CALL_HI_RE = re.compile(rb"[\x0b\x1b\x2b\x3b\x4b\x5b\x6b\x7b\x8b\x9b\xab\xbb\xcb\xdb\xeb]")
_ARM32_FAR_HI_BITS = bytes(0x01 if ((b & 0x0F) == 0x0A and b != 0xFA) else 0x00 for b in range(256))
_ARM32_FAR_B1_BITS = bytes(0x01 if 4 <= b < 252 else 0x00 for b in range(256))
_ARM32_FAR_B2_BITS = bytes(0x00 if b in (0x00, 0xFF) else 0x01 for b in range(256))
_ARM32_FAR_B2_BITS_1M = bytes(0x01 if b in (1, 2, 3, 252, 253, 254) else 0x00 for b in range(256))
_THUMB_F0F7_80 = bytes(0x80 if 0xF0 <= b <= 0xF7 else 0x00 for b in range(256))
_THUMB_BL_H2_80 = bytes(0x80 if (b & 0xD0) == 0xD0 else 0x00 for b in range(256))
_THUMB_FAR_H1 = bytes(
    (0x01 if b == 0xF0 else 0)
    | (0x02 if b == 0xF7 else 0)
    | (0x04 if 0xF1 <= b <= 0xF6 else 0)
    | (0x40 if 0xF0 <= b <= 0xF7 else 0)
    | (0x28 if 0xF0 <= b <= 0xF3 else 0)
    | (0x90 if 0xF4 <= b <= 0xF7 else 0)
    for b in range(256)
)
_THUMB_FAR_H2 = bytes(
    (0x03 if 0xB8 <= b <= 0xBF else 0)
    | (0x04 if (0x90 <= b <= 0x9F or 0xB0 <= b <= 0xBF) else 0)
    | (0x40 if (0x90 <= b <= 0x9F or 0xB0 <= b <= 0xB7) else 0)
    | (0x08 if 0x80 <= b <= 0x87 else 0)
    | (0x10 if 0xA8 <= b <= 0xAF else 0)
    | (0x20 if (0x88 <= b <= 0x8F or 0xA0 <= b <= 0xAF) else 0)
    | (0x80 if (0x80 <= b <= 0x8F or 0xA0 <= b <= 0xA7) else 0)
    for b in range(256)
)
_THUMB_FAR_L1 = bytes(
    (0x01 if b >= 1 else 0)
    | (0x02 if b <= 0xFE else 0)
    | (0x08 if (b & 0x3F) >= 1 else 0)
    | (0x10 if (b & 0x3F) <= 0x3E else 0)
    | 0xE4
    for b in range(256)
)
_THUMB_FAR_H1_1M = bytes(b & ~0x44 for b in _THUMB_FAR_H1)
_THUMB_FAR_H2_1M = bytes(b & ~0x44 for b in _THUMB_FAR_H2)
_THUMB_FAR_L1_1M = bytes(b & ~0x44 for b in _THUMB_FAR_L1)
# < 512 KiB exact FAR Thumb tables: drops T4 >=1M, drops T3 >=512K (j2 wrong),
# AND separates hi1 in {0xF3, 0xF7} so lo1 >= 0x80 (NOP.W F3AF 8000 / DMB / MSR) NEVER matches!
_THUMB_FAR_H1_512K = bytes(
    (0x01 if b == 0xF0 else 0)
    | (0x02 if b == 0xF7 else 0)
    | (0x04 if b in (0xF0, 0xF1, 0xF2) else 0)
    | (0x08 if b == 0xF3 else 0)
    | (0x10 if b in (0xF4, 0xF5, 0xF6) else 0)
    | (0x20 if b == 0xF7 else 0)
    | (0x40 if 0xF0 <= b <= 0xF3 else 0)
    | (0x80 if 0xF4 <= b <= 0xF7 else 0)
    for b in range(256)
)
_THUMB_FAR_H2_512K = bytes(
    (0x03 if 0xB8 <= b <= 0xBF else 0)
    | (0x0C if (0x80 <= b <= 0x87 or 0xA0 <= b <= 0xA7) else 0)
    | (0x30 if (0xA8 <= b <= 0xAF or 0x88 <= b <= 0x8F) else 0)
    | (0x40 if 0xA0 <= b <= 0xA7 else 0)
    | (0x80 if 0x88 <= b <= 0x8F else 0)
    for b in range(256)
)
_THUMB_FAR_L1_512K = bytes(
    (0x01 if b >= 1 else 0)
    | (0x02 if b <= 0xFE else 0)
    | (0x04 if (b & 0x3F) >= 1 else 0)
    | (0x08 if (b < 0x80 and (b & 0x3F) >= 1) else 0)
    | (0x10 if (b & 0x3F) <= 0x3E else 0)
    | (0x20 if (b < 0x80 and (b & 0x3F) <= 0x3E) else 0)
    | 0xC0
    for b in range(256)
)
_THUMB_BL_ADD3F = tuple(bytes(((blk + b) & 0x3F) for b in range(256)) for blk in range(64))
_ARM64_LOCAL_BR_HI_RE = re.compile(rb"[\x14\x17\x54\x34\x35\xb4\xb5\x36\x37\xb6\xb7]")
_THUMB_WIDE_NONCALL_RE = re.compile(rb"[\xf0-\xf7][\x80-\xbf]")
_THUMB_WIDE_CALL_RE = re.compile(rb"[\xf0-\xf7](?=[\xd0-\xdf\xf0-\xff])")
_ARM64_FAR_HI_BITS = bytes(
    0x01 if b in (0x14, 0x17) else (
        0x02 if b in (0x15, 0x16) else (
            0x04 if b in (0x54, 0x34, 0x35, 0xB4, 0xB5) else (
                0x08 if b in (0x36, 0x37, 0xB6, 0xB7) else 0x00
            )
        )
    )
    for b in range(256)
)
_ARM64_FAR_B1_BITS = bytes(
    0x02 | (0x01 if 2 <= b < 254 else 0x00) | (0x0C if 64 <= b < 192 else 0x00)
    for b in range(256)
)
_ARM64_FAR_B2_BITS = bytes(
    (0x00 if b in (0x00, 0xFF) else 0x05) | (0x00 if (b & 7) in (0, 7) else 0x08)
    for b in range(256)
)
_NZ_TO_80 = bytes(0x80 if b else 0x00 for b in range(256))
_ARM64_B26_ADD0F = tuple(bytes(((blk + (b >> 4)) & 0x0F) for b in range(256)) for blk in range(16))
_ARM64_B_TRANS80 = bytes(0x80 if (b & 0xFC) == 0x14 else 0x00 for b in range(256))
_ARM64_BL_TRANS80 = bytes(0x80 if (b & 0xFC) == 0x94 else 0x00 for b in range(256))


class _LazyBranchLookup:
    """Pure-stdlib candidate-targeted full-range branch & call verifier (< 4 ms even on 2 MiB random bytes)."""

    __slots__ = (
        "_raw", "_off", "_size", "_isa", "_base_va", "_hi_lane", "_b1_lane", "_b2_lane", "_budget", "_cross_seg",
        "_va_lo", "_va_hi",
        "_call_cache", "_noncall_cache", "_lit_cache", "_lit_bucket_cache", "_cond_bucket_cache", "_tb_block_cache", "_call_sites_cache",
        "_arm64_bl", "_arm64_b", "_arm64_cond", "_arm64_cond_tag", "_arm64_b_tag", "_arm64_bl_tag",
        "_arm64_far_nc_set", "_arm64_far_nc_overflow",
        "_arm64_b2_blk", "_arm64_lit", "_arm64_lit_entries", "_arm32_entries", "_arm32_maps",
        "_arm32_far_nc_set", "_arm32_far_nc_overflow",
        "_thumb_wide", "_thumb_wide_maps", "_thumb_noncall_map", "_thumb_call_map", "_thumb_bl_tag", "_thumb_ckpt",
    )

    def __init__(
        self,
        code: bytes | memoryview,
        isa: str,
        base_va: int = 0,
        *,
        raw_buf: bytes | None = None,
        seg_off: int = 0,
        seg_sz: int | None = None,
        budget: list[int] | None = None,
        cross_seg: bool = False,
        pre_lanes: tuple[bytes, bytes, bytes, bytes] | None = None,
        va_bounds: tuple[int, int] | None = None,
    ) -> None:
        if raw_buf is not None and type(raw_buf) is bytes:
            self._raw = raw_buf
            self._off = seg_off
            self._size = len(code) if seg_sz is None else seg_sz
        else:
            self._raw = code if type(code) is bytes else bytes(code)
            self._off = 0
            self._size = len(self._raw)
        self._isa = isa
        self._base_va = base_va
        self._budget = budget
        self._cross_seg = cross_seg
        if va_bounds is not None:
            self._va_lo, self._va_hi = va_bounds
        elif not cross_seg:
            self._va_lo, self._va_hi = base_va, base_va + self._size
        else:
            self._va_lo, self._va_hi = -1, -1
        width = 2 if isa == "thumb" else 4
        limit = self._size - (self._size & (width - 1))
        if pre_lanes is not None and width == 4:
            _, self._b1_lane, self._b2_lane, self._hi_lane = pre_lanes
        else:
            self._hi_lane = self._raw[slice(self._off + (width - 1), self._off + limit, width)]
            self._b1_lane = None
            self._b2_lane = None
        self._call_cache: dict[int, bool] = {}
        self._noncall_cache: dict[int, bool] = {}
        self._lit_cache: dict[tuple[int, int], bool] = {}
        self._lit_bucket_cache: dict[int, list[tuple[int, int, int]]] = {}
        self._cond_bucket_cache: dict[int, set[int]] = {}
        self._tb_block_cache: dict[int, set[int]] = {}
        self._call_sites_cache: dict[tuple[int, int], list[int]] = {}
        self._arm64_bl: list[int] | None = None
        self._arm64_b: list[int] | None = None
        self._arm64_cond: list[int] | None = None
        self._arm64_cond_tag: bytes | None = None
        self._arm64_b_tag: bytes | None = None
        self._arm64_bl_tag: bytes | None = None
        self._arm64_far_nc_set: set[int] | None = None
        self._arm64_far_nc_overflow: bool = False
        self._arm64_b2_blk: bytes | None = None
        self._arm64_lit: bytes | None = None
        self._arm64_lit_entries: list[tuple[int, int, int]] | None = None
        self._arm32_entries: list[int] | None = None
        self._arm32_maps: tuple[dict[int, list[int]], set[int]] | None = None
        self._arm32_far_nc_set: set[int] | None = None
        self._arm32_far_nc_overflow: bool = False
        self._thumb_wide: list[int] | None = None
        self._thumb_wide_maps: tuple[dict[int, list[int]], dict[int, list[int]]] | None = None
        self._thumb_noncall_map: dict[int, Any] | None = None
        self._thumb_call_map: dict[int, list[int]] | None = None
        self._thumb_bl_tag: bytes | None = None
        self._thumb_ckpt: bytearray | None = None

    def _charge(self, cost: int) -> None:
        if self._budget is not None:
            self._budget[0] -= cost
            if self._budget[0] < 0:
                raise _ScanBudgetExhausted("branch_lookup_budget_exhausted")

    def _ensure_thumb_checkpoints(self) -> bytearray:
        """Build 256-byte Thumb instruction-start parity checkpoints once in a single forward pass."""
        if self._thumb_ckpt is not None:
            return self._thumb_ckpt
        limit = self._size - (self._size & 1)
        self._charge((limit >> 1) + 1)
        ckpt = bytearray((self._size >> 8) + 1)
        hi_lane = self._hi_lane
        cur = 0
        block = 1
        next_boundary = 256
        while cur < limit:
            cur += 4 if hi_lane[cur >> 1] >= 0xE8 else 2
            if cur >= next_boundary and block < len(ckpt):
                ckpt[block] = cur - next_boundary  # 0 or 2
                block += 1
                next_boundary = block << 8
        self._thumb_ckpt = ckpt
        return ckpt

    def _is_thumb_start(self, pos: int) -> bool:
        """Exact metered Thumb instruction-start check using fast 64-halfword lookback + 256B checkpoints."""
        if pos <= 0:
            return pos == 0
        hi_lane = self._hi_lane
        q = (pos - 2) >> 1
        if hi_lane[q] < 0xE8:
            return True
        run = 0
        while q >= 0 and run < 64 and hi_lane[q] >= 0xE8:
            run += 1
            q -= 1
        if q < 0 or hi_lane[q] < 0xE8:
            if run >= 4:
                self._charge(run)
            return (run & 1) == 0
        ckpt = self._ensure_thumb_checkpoints()
        blk = pos >> 8
        cur = (blk << 8) + ckpt[blk]
        if cur < pos:
            self._charge(((pos - cur) >> 1) + 1)
        while cur < pos:
            cur += 4 if hi_lane[cur >> 1] >= 0xE8 else 2
        return cur == pos

    is_thumb_insn_start = _is_thumb_start

    def _ensure_arm32_entries(self) -> list[int]:
        if self._arm32_entries is not None:
            return self._arm32_entries
        raw = self._raw
        base2 = self._off + 2
        size = self._size
        small_4m = (not self._cross_seg) and size <= (1 << 22)
        max_b2 = (size >> 18) + 2
        min_neg_b2 = 256 - max_b2
        out: list[int] = []
        for m in _ARM32_BR_HI_RE.finditer(self._hi_lane):
            pos = m.start() << 2
            b2 = raw[base2 + pos]
            if not small_4m or b2 <= max_b2 or b2 >= min_neg_b2:
                out.append((b2 << 28) | pos)
                if (len(out) & 0xFF) == 0:
                    self._charge(256)
        self._arm32_entries = out
        return out

    def _ensure_thumb_wide(self) -> list[int]:
        if self._thumb_wide is not None:
            return self._thumb_wide
        raw = self._raw
        off = self._off
        hi_lane = self._hi_lane
        max_idx = len(hi_lane) - 1
        out: list[int] = []
        out_append = out.append
        for m in _THUMB_WIDE_HI_RE.finditer(hi_lane):
            idx = m.start()
            if idx < max_idx:
                b3 = hi_lane[idx + 1]
                if (b3 & 0x80) and (b3 & 0xD0) != 0xC0:
                    pos = idx << 1
                    out_append(((raw[off + pos] & 0x3F) << 28) | pos)
                    if (len(out) & 0xFF) == 0:
                        self._charge(256)
        self._thumb_wide = out
        return out

    def _scan_arm64_b26_tokens(self, tokens: tuple[bytes, ...]) -> list[int]:
        size = self._size
        max_b2 = (size >> 18) + 1
        min_neg_b2 = 256 - max_b2
        small_4m = (not self._cross_seg) and size <= (1 << 22)
        b2_lane = self._ensure_arm64_b2_lane()
        out: list[int] = []
        out_app = out.append
        find = self._hi_lane.find
        for tok in tokens:
            neg = tok[0] in (0x17, 0x97)
            p = find(tok)
            if small_4m:
                if neg:
                    while p != -1:
                        b2 = b2_lane[p]
                        if b2 >= min_neg_b2:
                            out_app((b2 << 28) | (p << 2))
                            if (len(out) & 0xFF) == 0:
                                self._charge(256)
                        p = find(tok, p + 1)
                else:
                    while p != -1:
                        b2 = b2_lane[p]
                        if b2 <= max_b2:
                            out_app((b2 << 28) | (p << 2))
                            if (len(out) & 0xFF) == 0:
                                self._charge(256)
                        p = find(tok, p + 1)
            else:
                while p != -1:
                    out_app((b2_lane[p] << 28) | (p << 2))
                    if (len(out) & 0xFF) == 0:
                        self._charge(256)
                    p = find(tok, p + 1)
        return out

    def _ensure_arm64_bl(self) -> list[int]:
        if self._arm64_bl is None:
            toks = _ARM64_BL_BYTES_SMALL if (not self._cross_seg and self._size <= (1 << 25)) else _ARM64_BL_BYTES_ALL
            self._arm64_bl = self._scan_arm64_b26_tokens(toks)
        return self._arm64_bl

    def _ensure_arm64_b(self) -> list[int]:
        if self._arm64_b is None:
            toks = _ARM64_B_BYTES_SMALL if (not self._cross_seg and self._size <= (1 << 25)) else _ARM64_B_BYTES_ALL
            self._arm64_b = self._scan_arm64_b26_tokens(toks)
        return self._arm64_b

    def _ensure_arm64_cond(self) -> list[int]:
        if self._arm64_cond is not None:
            return self._arm64_cond
        raw = self._raw
        off = self._off
        base2 = off + 2
        find = self._hi_lane.find
        out: list[int] = []
        for tok in _ARM64_COND_BYTES:
            is_bcond = tok[0] == 0x54
            p = find(tok)
            while p != -1:
                pos = p << 2
                if not is_bcond or not (raw[off + pos] & 0x10):
                    out.append((raw[base2 + pos] << 28) | pos)
                    if (len(out) & 0xFF) == 0:
                        self._charge(256)
                p = find(tok, p + 1)
        self._arm64_cond = out
        return out

    def _try_arm32_far_nc_set(self) -> set[int] | None:
        """Build a set of all FAR (|disp| >= 2 KiB) ARM32 B targets in ~1ms using C translate+from_bytes.
        Falls back cleanly to _ensure_arm32_noncall_set() on dense random adversarial buffers."""
        if self._arm32_far_nc_overflow:
            return None
        if self._arm32_far_nc_set is not None:
            return self._arm32_far_nc_set
        n_words = len(self._hi_lane)
        self._charge((n_words >> 2) + 1)
        if n_words == 0:
            self._arm32_far_nc_set = set()
            return self._arm32_far_nc_set
        raw = self._raw
        off = self._off
        size = self._size
        base_va = self._base_va
        va_lo = self._va_lo
        va_hi = self._va_hi
        has_bounds = va_hi > va_lo >= 0
        small_1m = has_bounds and (va_hi - va_lo) < 0x100000
        b2_tbl = _ARM32_FAR_B2_BITS_1M if small_1m else _ARM32_FAR_B2_BITS
        hi_lane = self._hi_lane
        from_b = int.from_bytes
        if n_words > 8192:
            s_n = 2048
            s_hi = hi_lane[:s_n].translate(_ARM32_FAR_HI_BITS)
            s_b1 = raw[slice(off + 1, off + (s_n << 2), 4)].translate(_ARM32_FAR_B1_BITS)
            s_b2 = raw[slice(off + 2, off + (s_n << 2), 4)].translate(b2_tbl)
            s_mask = (
                from_b(s_hi, "little") & (from_b(s_b1, "little") | from_b(s_b2, "little"))
            ).to_bytes(s_n, "little").translate(_NZ_TO_80)
            if s_mask.count(0x80) > 96:
                self._arm32_far_nc_overflow = True
                return None
        b1_lane, b2_lane = self._ensure_arm64_lanes()
        hi_bits = hi_lane.translate(_ARM32_FAR_HI_BITS)
        b1_bits = b1_lane.translate(_ARM32_FAR_B1_BITS)
        b2_bits = b2_lane.translate(b2_tbl)
        unpack_u4 = struct.Struct("<I").unpack_from
        tgts: set[int] = set()
        add_t = tgts.add
        cnt = 0
        i = 0
        while i < n_words:
            end = min(n_words, i + 8192)
            k = end - i
            far_v = (
                from_b(hi_bits[i:end], "little")
                & (from_b(b1_bits[i:end], "little") | from_b(b2_bits[i:end], "little"))
            )
            if far_v:
                far_mask = far_v.to_bytes(k, "little")
                find_m = far_mask.find
                p = find_m(b"\x01")
                while p != -1:
                    cnt += 1
                    if cnt > 4096:
                        self._arm32_far_nc_overflow = True
                        return None
                    pos = (i + p) << 2
                    w = unpack_u4(raw, off + pos)[0]
                    imm = w & 0xFFFFFF
                    if imm & 0x800000:
                        imm -= 0x1000000
                    tgt = pos + (imm << 2) + 8
                    if (va_lo <= base_va + tgt < va_hi) if has_bounds else (self._cross_seg or 0 <= tgt < size):
                        add_t(tgt)
                    p = find_m(b"\x01", p + 1)
            i = end
        self._charge(cnt + 1)
        self._arm32_far_nc_set = tgts
        return tgts

    def _ensure_arm32_noncall_set(self) -> set[int]:
        if self._arm32_maps is not None:
            return self._arm32_maps[1]
        cached = getattr(self, "_arm32_entries", None)
        if type(cached) is set:
            return cached
        raw = self._raw
        off = self._off
        size = self._size
        cross = self._cross_seg
        unpack_u4 = struct.Struct("<I").unpack_from
        noncalls: set[int] = set()
        add_nc = noncalls.add
        cnt = 0
        for m in _ARM32_NONCALL_HI_RE.finditer(self._hi_lane):
            pos = m.start() << 2
            w = unpack_u4(raw, off + pos)[0]
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            tgt = pos + (imm << 2) + 8
            if cross or 0 <= tgt < size:
                add_nc(tgt)
            cnt += 1
            if (cnt & 0xFF) == 0:
                self._charge(256)
        self._charge((cnt & 0xFF) + 1)
        self._arm32_entries = noncalls  # type: ignore[assignment]
        return noncalls

    def _ensure_arm32_maps(self) -> tuple[dict[int, list[int]], set[int]]:
        if self._arm32_maps is not None:
            return self._arm32_maps  # type: ignore[return-value]
        raw = self._raw
        off = self._off
        unpack_u4 = struct.Struct("<I").unpack_from
        call_map: dict[int, list[int]] = {}
        cnt = 0
        for m in _ARM32_CALL_HI_RE.finditer(self._hi_lane):
            pos = m.start() << 2
            w = unpack_u4(raw, off + pos)[0]
            imm = w & 0xFFFFFF
            if imm & 0x800000:
                imm -= 0x1000000
            tgt = pos + (imm << 2) + 8
            call_map.setdefault(tgt, []).append(pos)
            cnt += 1
            if (cnt & 0xFF) == 0:
                self._charge(256)
        self._charge((cnt & 0xFF) + 1)
        noncalls = self._ensure_arm32_noncall_set()
        self._arm32_maps = (call_map, noncalls)  # type: ignore[assignment]
        return call_map, noncalls

    def _ensure_thumb_lo_lane(self) -> bytes:
        lo = self._b1_lane
        if lo is None:
            limit = len(self._hi_lane) << 1
            lo = self._raw[slice(self._off, self._off + limit, 2)]
            self._b1_lane = lo
        return lo

    def _ensure_thumb_noncall_map(self) -> dict[int, Any]:
        """Index FAR (|disp| > 4096B) 32-bit Thumb non-call branches via 3-table C translate+from_bytes bitmask."""
        if self._thumb_noncall_map is not None:
            return self._thumb_noncall_map
        raw = self._raw
        off = self._off
        size = self._size
        base_va = self._base_va
        va_lo = self._va_lo
        va_hi = self._va_hi
        has_bounds = va_hi > va_lo >= 0
        va_span = (va_hi - va_lo) if has_bounds else 0x7FFFFFFF
        hi_lane = self._hi_lane
        n_hw = len(hi_lane)
        noncall_map: dict[int, Any] = {}
        if n_hw < 2:
            self._thumb_noncall_map = noncall_map
            return noncall_map
        n_pairs = n_hw - 1
        self._charge((n_pairs >> 2) + 1)
        lo_lane = self._ensure_thumb_lo_lane()
        if va_span < 0x80000:
            a1 = hi_lane[:-1].translate(_THUMB_FAR_H1_512K)
            a2 = hi_lane[1:].translate(_THUMB_FAR_H2_512K)
            a0 = lo_lane[:-1].translate(_THUMB_FAR_L1_512K)
        elif va_span < 0x100000:
            a1 = hi_lane[:-1].translate(_THUMB_FAR_H1_1M)
            a2 = hi_lane[1:].translate(_THUMB_FAR_H2_1M)
            a0 = lo_lane[:-1].translate(_THUMB_FAR_L1_1M)
        else:
            a1 = hi_lane[:-1].translate(_THUMB_FAR_H1)
            a2 = hi_lane[1:].translate(_THUMB_FAR_H2)
            a0 = lo_lane[:-1].translate(_THUMB_FAR_L1)
        from_b = int.from_bytes
        nz_tbl = _NZ_TO_80
        unpack_u4 = struct.Struct("<I").unpack_from
        cnt = 0
        i = 0
        while i < n_pairs:
            end = min(n_pairs, i + 16384)
            k = end - i
            far_v = (
                from_b(a1[i:end], "little")
                & from_b(a2[i:end], "little")
                & from_b(a0[i:end], "little")
            )
            if far_v:
                far_m = far_v.to_bytes(k, "little").translate(nz_tbl)
                find_m = far_m.find
                p = find_m(b"\x80")
                while p != -1:
                    pos = (i + p) << 1
                    w = unpack_u4(raw, off + pos)[0]
                    h1 = w & 0xFFFF
                    h2 = w >> 16
                    h2_top = h2 & 0xD000
                    dest: int | None = None
                    if h2_top == 0x9000:
                        sign = (h1 >> 10) & 1
                        i1 = 1 ^ sign ^ ((h2 >> 13) & 1)
                        i2 = 1 ^ sign ^ ((h2 >> 11) & 1)
                        disp = (i1 << 23) + (i2 << 22) + ((h1 & 0x3FF) << 12) + ((h2 & 0x7FF) << 1) - (sign << 24)
                        dest = pos + 4 + disp
                    elif h2_top == 0x8000 and (h1 & 0x03C0) < 0x0380:
                        sign = (h1 >> 10) & 1
                        j1 = (h2 >> 13) & 1
                        j2 = (h2 >> 11) & 1
                        disp = (j2 << 19) + (j1 << 18) + ((h1 & 0x3F) << 12) + ((h2 & 0x7FF) << 1) - (sign << 20)
                        dest = pos + 4 + disp
                    if dest is not None and ((va_lo <= base_va + dest < va_hi) if has_bounds else (self._cross_seg or 0 <= dest < size)):
                        prev = noncall_map.get(dest)
                        if prev is None:
                            noncall_map[dest] = pos
                        elif type(prev) is int:
                            noncall_map[dest] = [prev, pos]
                        else:
                            prev.append(pos)
                    cnt += 1
                    p = find_m(b"\x80", p + 1)
            i = end
        self._charge(cnt + 1)
        self._thumb_noncall_map = noncall_map
        return noncall_map

    def _ensure_thumb_bl_tag(self) -> bytes:
        """L1-chunked 1-byte-per-halfword 4 KiB target-block tag table for 32-bit Thumb BL."""
        cached = self._thumb_bl_tag
        if cached is not None:
            return cached
        hi_lane = self._hi_lane
        n_hw = len(hi_lane)
        if n_hw < 2:
            self._thumb_bl_tag = b""
            return b""
        n_pairs = n_hw - 1
        self._charge((n_pairs >> 2) + 1)
        lo_lane = self._ensure_thumb_lo_lane()
        h1_bl = hi_lane[:-1].translate(_THUMB_F0F7_80)
        h2_bl = hi_lane[1:].translate(_THUMB_BL_H2_80)
        add3f = _THUMB_BL_ADD3F
        from_b = int.from_bytes
        parts: list[bytes] = []
        app = parts.append
        i = 0
        blk = 0
        while i < n_pairs:
            end = min(n_pairs, i + 2048)
            k = end - i
            bp = lo_lane[i:end].translate(add3f[blk])
            flag = from_b(h1_bl[i:end], "little") & from_b(h2_bl[i:end], "little")
            app((from_b(bp, "little") | flag).to_bytes(k, "little"))
            i = end
            blk = (blk + 1) & 0x3F
        res = b"".join(parts)
        self._thumb_bl_tag = res
        return res

    def _ensure_thumb_call_map(self) -> dict[int, list[int]]:
        if self._thumb_call_map is not None:
            return self._thumb_call_map
        raw = self._raw
        off = self._off
        hi_lane = self._hi_lane
        unpack_u2 = struct.Struct("<H").unpack_from
        call_map: dict[int, list[int]] = {}
        cnt = 0
        for m in _THUMB_WIDE_CALL_RE.finditer(hi_lane):
            idx = m.start()
            pos = idx << 1
            h1 = unpack_u2(raw, off + pos)[0]
            h2 = unpack_u2(raw, off + pos + 2)[0]
            pc = pos + 4
            sign = (h1 >> 10) & 1
            i1 = 1 ^ sign ^ ((h2 >> 13) & 1)
            i2 = 1 ^ sign ^ ((h2 >> 11) & 1)
            disp = (i1 << 23) + (i2 << 22) + ((h1 & 0x3FF) << 12) + ((h2 & 0x7FF) << 1) - (sign << 24)
            call_map.setdefault(pc + disp, []).append(pos)
            cnt += 1
            if (cnt & 0xFF) == 0:
                self._charge(256)
        self._charge((cnt & 0xFF) + 1)
        self._thumb_call_map = call_map
        return call_map

    def _ensure_thumb_wide_maps(self) -> tuple[dict[int, list[int]], dict[int, list[int]]]:
        return self._ensure_thumb_call_map(), self._ensure_thumb_noncall_map()

    def _ensure_arm64_b2_lane(self) -> bytes:
        b2 = self._b2_lane
        if b2 is None:
            limit = len(self._hi_lane) << 2
            b2 = self._raw[slice(self._off + 2, self._off + limit, 4)]
            self._b2_lane = b2
        return b2

    def _ensure_arm64_lanes(self) -> tuple[bytes, bytes]:
        b1 = self._b1_lane
        if b1 is None:
            limit = len(self._hi_lane) << 2
            b1 = self._raw[slice(self._off + 1, self._off + limit, 4)]
            self._b1_lane = b1
        return b1, self._ensure_arm64_b2_lane()

    def _build_arm64_b26_tag(self, trans80: bytes, *, far_only: bool = False) -> bytes:
        """L1-chunked 1-byte-per-word 16 KiB target-block tag table for ARM64 B/BL (imm26 << 2)."""
        n_words = len(self._hi_lane)
        self._charge((n_words >> 2) + 1)
        if n_words == 0:
            return b""
        b1_lane, b2_lane = self._ensure_arm64_lanes()
        op_80 = self._hi_lane.translate(trans80)
        b2_far = b2_lane.translate(_ARM64_B2_FAR_TRANS80) if far_only else None
        b1_far = b1_lane.translate(_ARM64_B1_FAR_TRANS80) if far_only else None
        parts: list[bytes] = []
        app = parts.append
        i = 0
        blk = 0
        add0f = _ARM64_B26_ADD0F
        from_b = int.from_bytes
        while i < n_words:
            end = min(n_words, i + 4096)
            k = end - i
            bp = b1_lane[i:end].translate(add0f[blk])
            flag = from_b(op_80[i:end], "little")
            if far_only and b2_far is not None and b1_far is not None:
                flag &= from_b(b2_far[i:end], "little") | from_b(b1_far[i:end], "little")
            app((from_b(bp, "little") | flag).to_bytes(k, "little"))
            i = end
            blk = (blk + 1) & 0x0F
        return b"".join(parts)

    def _try_arm64_far_nc_set(self) -> set[int] | None:
        """Build a combined set of all FAR (|disp| >= 2 KiB) ARM64 B + B.cond/CBZ/CBNZ targets in ~0.8ms.
        Falls back cleanly to L1 tag tables (returns None) if > 4096 far branches exist (adversarial buffer)."""
        if self._arm64_far_nc_overflow:
            return None
        if self._arm64_far_nc_set is not None:
            return self._arm64_far_nc_set
        n_words = len(self._hi_lane)
        self._charge((n_words >> 2) + 1)
        if n_words == 0:
            self._arm64_far_nc_set = set()
            return self._arm64_far_nc_set
        raw = self._raw
        off = self._off
        hi_lane = self._hi_lane
        from_b = int.from_bytes
        if n_words > 8192:
            s_n = 2048
            s_hi = hi_lane[:s_n].translate(_ARM64_FAR_HI_BITS)
            s_b1 = (self._b1_lane[:s_n] if self._b1_lane is not None else raw[slice(off + 1, off + (s_n << 2), 4)]).translate(_ARM64_FAR_B1_BITS)
            s_b2 = (self._b2_lane[:s_n] if self._b2_lane is not None else raw[slice(off + 2, off + (s_n << 2), 4)]).translate(_ARM64_FAR_B2_BITS)
            s_mask = (
                from_b(s_hi, "little") & (from_b(s_b1, "little") | from_b(s_b2, "little"))
            ).to_bytes(s_n, "little").translate(_NZ_TO_80)
            if s_mask.count(0x80) > 64:
                self._arm64_far_nc_overflow = True
                return None
        hi_mv = memoryview(hi_lane.translate(_ARM64_FAR_HI_BITS))
        b1_mv: memoryview | None = None
        b2_mv: memoryview | None = None
        unpack_u4 = struct.Struct("<I").unpack_from
        tgts: set[int] = set()
        add_t = tgts.add
        cnt = 0
        i = 0
        while i < n_words:
            end = min(n_words, i + 8192)
            k = end - i
            h_int = from_b(hi_mv[i:end], "little")
            if not h_int:
                i = end
                continue
            if b1_mv is None or b2_mv is None:
                b1_lane, b2_lane = self._ensure_arm64_lanes()
                b1_mv = memoryview(b1_lane.translate(_ARM64_FAR_B1_BITS))
                b2_mv = memoryview(b2_lane.translate(_ARM64_FAR_B2_BITS))
            far_int = h_int & (from_b(b1_mv[i:end], "little") | from_b(b2_mv[i:end], "little"))
            if not far_int:
                i = end
                continue
            far_mask = far_int.to_bytes(k, "little").translate(_NZ_TO_80)
            find_m = far_mask.find
            p = find_m(b"\x80")
            while p != -1:
                cnt += 1
                if cnt > 4096:
                    self._arm64_far_nc_overflow = True
                    return None
                pos = (i + p) << 2
                w = unpack_u4(raw, off + pos)[0]
                if (w & 0xFC000000) == 0x14000000:
                    imm = w & 0x3FFFFFF
                    if imm & 0x2000000:
                        imm -= 0x4000000
                    add_t(pos + (imm << 2))
                elif (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:
                    imm = (w >> 5) & 0x7FFFF
                    if imm & 0x40000:
                        imm -= 0x80000
                    add_t(pos + (imm << 2))
                elif (w & 0x7E000000) == 0x36000000:
                    imm = (w >> 5) & 0x3FFF
                    if imm & 0x2000:
                        imm -= 0x4000
                    add_t(pos + (imm << 2))
                p = find_m(b"\x80", p + 1)
            i = end
        self._charge(cnt + 1)
        self._arm64_far_nc_set = tgts
        return tgts

    def _ensure_arm64_b_tag(self) -> bytes:
        if self._arm64_b_tag is None:
            self._arm64_b_tag = self._build_arm64_b26_tag(_ARM64_B_TRANS80, far_only=True)
        return self._arm64_b_tag

    def _ensure_arm64_bl_tag(self) -> bytes:
        if self._arm64_bl_tag is None:
            self._arm64_bl_tag = self._build_arm64_b26_tag(_ARM64_BL_TRANS80)
        return self._arm64_bl_tag

    def _ensure_arm64_imm19_tag(self) -> bytes:
        """Combined L1-chunked 1-byte-per-word 32 KiB target-block table for BOTH B.cond/CBZ/CBNZ (bit 6 = 0x40)
        and PC-relative literal loads (bit 7 = 0x80) in a single pass."""
        cached = self._arm64_lit
        if cached is not None:
            return cached
        n_words = len(self._hi_lane)
        self._charge((n_words >> 2) + 1)
        if n_words == 0:
            self._arm64_lit = b""
            return b""
        b2_lane = self._ensure_arm64_b2_lane()
        flags = self._hi_lane.translate(_ARM64_IMM19_FLAG)
        mv_f = memoryview(flags)
        base_va = self._base_va
        first_rem = 8192 - ((base_va & 32767) >> 2)
        blk = (base_va >> 15) & 0x3F
        parts: list[bytes] = []
        app = parts.append
        i = 0
        step = first_rem
        add3f = _ARM64_LIT_ADD3F
        from_b = int.from_bytes
        while i < n_words:
            end = min(n_words, i + step)
            k = end - i
            bp = b2_lane[i:end].translate(add3f[blk])
            app((from_b(bp, "little") | from_b(mv_f[i:end], "little")).to_bytes(k, "little"))
            i = end
            step = 8192
            blk = (blk + 1) & 0x3F
        res = b"".join(parts)
        self._arm64_lit = res
        self._arm64_cond_tag = res
        return res

    def _ensure_arm64_cond_tag(self) -> bytes:
        return self._ensure_arm64_imm19_tag()

    def _ensure_arm64_lit(self) -> bytes:
        return self._ensure_arm64_imm19_tag()

    def _try_arm64_lit_sparse(self) -> list[tuple[int, int, int]] | None:
        if self._arm64_lit is not None:
            return None
        if self._arm64_lit_entries is not None:
            return self._arm64_lit_entries
        hi_lane = self._hi_lane
        self._charge((len(hi_lane) >> 4) + 1)
        if len(hi_lane) > 8192 and hi_lane[:2048].translate(_ARM64_LIT_TRANS80).count(0x80) > 16:
            return None
        lit_mask = hi_lane.translate(_ARM64_LIT_TRANS80)
        find_l = lit_mask.find
        p = find_l(b"\x80")
        raw = self._raw
        off = self._off
        base_va = self._base_va
        unpack_u4 = struct.Struct("<I").unpack_from
        entries: list[tuple[int, int, int]] = []
        app = entries.append
        while p != -1:
            if len(entries) >= 512:
                return None
            pos = p << 2
            pos_va = base_va + pos
            w = unpack_u4(raw, off + pos)[0]
            hi = w >> 24
            if hi in (0x18, 0x58, 0x98):
                sz = 8 if hi == 0x58 else 4
            elif hi in (0x1C, 0x5C, 0x9C):
                sz = 4 << ((w >> 30) & 3)
            else:
                sz = 0
            if sz:
                imm19 = (w >> 5) & 0x7FFFF
                if imm19 & 0x40000:
                    imm19 -= 0x80000
                tgt_va = pos_va + (imm19 << 2)
                app((pos_va, tgt_va, tgt_va + sz))
            p = find_l(b"\x80", p + 1)
        self._arm64_lit_entries = entries
        return entries

    def has_arm64_literal_ref(self, cand_va: int, cand_end_va: int) -> bool:
        """Full ±1 MiB architectural-reach metered AArch64 literal-load overlap check (same-range & cross-range VA)."""
        if self._isa != "arm64":
            return False
        if self._base_va + self._size + 0x100010 <= cand_va or self._base_va >= cand_end_va + 0x100000:
            return False
        key = (cand_va, cand_end_va)
        cached = self._lit_cache.get(key)
        if cached is not None:
            return cached
        sparse = self._try_arm64_lit_sparse()
        if sparse is not None:
            found = False
            for pos_va, tgt_va, tgt_end in sparse:
                if pos_va != cand_va and tgt_va < cand_end_va and tgt_end > cand_va:
                    found = True
                    break
            self._charge(len(sparse) + 1)
            self._lit_cache[key] = found
            return found
        tagged = self._ensure_arm64_lit()
        if not tagged:
            self._lit_cache[key] = False
            return False
        raw = self._raw
        off = self._off
        base_va = self._base_va
        hi_lane = self._hi_lane
        lit_sz = _ARM64_LIT_SZ
        unpack_u4 = struct.Struct("<I").unpack_from
        find = tagged.find
        lit_toks = _ARM64_LIT_TOKS
        bkt_cache = self._lit_bucket_cache
        # Exact lower bucket bound: tag_blk*32768 + max_delta(65528) + max_lit_sz(16) > cand_va
        # <=> tag_blk*32768 >= cand_va - 65543 <=> tag_blk >= (cand_va - 32776) >> 15.
        b_lo = (cand_va - 32776) >> 15
        b_hi = (cand_end_va - 1) >> 15
        found = False
        checked = 0
        for bk in range(b_lo, b_hi + 1):
            bk_mod = bk & 0x3F
            decoded = bkt_cache.get(bk_mod)
            if decoded is None:
                tok = lit_toks[bk_mod]
                decoded = []
                d_app = decoded.append
                p = find(tok)
                while p != -1:
                    pos = p << 2
                    pos_va = base_va + pos
                    w = unpack_u4(raw, off + pos)[0]
                    sz = lit_sz[hi_lane[p]]
                    imm19 = (w >> 5) & 0x7FFFF
                    if imm19 & 0x40000:
                        imm19 -= 0x80000
                    tgt_va = pos_va + (imm19 << 2)
                    d_app((pos_va, tgt_va, tgt_va + sz))
                    p = find(tok, p + 1)
                bkt_cache[bk_mod] = decoded
            checked += len(decoded) + 1
            for pos_va, tgt_va, tgt_end in decoded:
                if pos_va != cand_va and tgt_va < cand_end_va and tgt_end > cand_va:
                    found = True
                    break
            if found:
                break
        self._charge(checked)
        self._lit_cache[key] = found
        return found

    def has_call(self, cand_off: int) -> bool:
        cached = self._call_cache.get(cand_off)
        if cached is not None:
            return cached
        res = self._scan_call(cand_off)
        self._call_cache[cand_off] = res
        return res

    def has_noncall(self, cand_off: int) -> bool:
        cached = self._noncall_cache.get(cand_off)
        if cached is not None:
            return cached
        res = self._scan_noncall(cand_off)
        self._noncall_cache[cand_off] = res
        return res

    def query(self, cand_off: int) -> tuple[bool, bool]:
        return self.has_noncall(cand_off), self.has_call(cand_off)

    def find_call_sites(self, cand_off: int, max_sites: int = 8) -> list[int]:
        """Return up to ``max_sites`` direct intra-segment call-site offsets targeting ``cand_off``."""
        cache = getattr(self, "_call_sites_cache", None)
        if cache is None:
            cache = {}
            self._call_sites_cache = cache
        ck = (cand_off, max_sites)
        hit = cache.get(ck)
        if hit is not None:
            return hit
        raw = self._raw
        off = self._off
        size = self._size
        if not self._cross_seg and (cand_off < 0 or cand_off >= size):
            cache[ck] = []
            return []
        if cand_off & (1 if self._isa == "thumb" else 3):
            cache[ck] = []
            return []
        unpack_u4 = struct.Struct("<I").unpack_from
        sites: list[int] = []

        if self._isa == "arm64":
            bl_tag = self._ensure_arm64_bl_tag()
            t_blk = (cand_off >> 14) & 0x0F
            tag_a = bytes([0x80 | t_blk])
            tag_b = bytes([0x80 | ((t_blk - 1) & 0x0F)])
            find_tag = bl_tag.find
            checked = 1
            for tok in (tag_a, tag_b):
                p = find_tag(tok)
                while p != -1:
                    checked += 1
                    pos = p << 2
                    w = unpack_u4(raw, off + pos)[0]
                    imm = w & 0x3FFFFFF
                    if imm & 0x2000000:
                        imm -= 0x4000000
                    if pos + (imm << 2) == cand_off:
                        sites.append(pos)
                        if len(sites) >= max_sites:
                            break
                    p = find_tag(tok, p + 1)
                if len(sites) >= max_sites:
                    break
            self._charge(checked)
            cache[ck] = sites
            return sites

        if self._isa == "arm":
            call_map, _ = self._ensure_arm32_maps()
            sites = list(call_map.get(cand_off, ())[:max_sites])
            cache[ck] = sites
            return sites

        call_map = self._ensure_thumb_call_map()
        for pos in call_map.get(cand_off, ()):
            if self._is_thumb_start(pos):
                sites.append(pos)
                if len(sites) >= max_sites:
                    break
        cache[ck] = sites
        return sites

    def _scan_call(self, cand_off: int) -> bool:
        raw = self._raw
        off = self._off
        size = self._size
        if not self._cross_seg and (cand_off < 0 or cand_off >= size):
            return False
        if cand_off & (1 if self._isa == "thumb" else 3):
            return False
        unpack_u4 = struct.Struct("<I").unpack_from

        if self._isa == "arm64":
            bl_tag = self._ensure_arm64_bl_tag()
            t_blk = (cand_off >> 14) & 0x0F
            tag_a = bytes([0x80 | t_blk])
            tag_b = bytes([0x80 | ((t_blk - 1) & 0x0F)])
            find_tag = bl_tag.find
            checked = 1
            for tok in (tag_a, tag_b):
                p = find_tag(tok)
                while p != -1:
                    checked += 1
                    pos = p << 2
                    w = unpack_u4(raw, off + pos)[0]
                    imm = w & 0x3FFFFFF
                    if imm & 0x2000000:
                        imm -= 0x4000000
                    if pos + (imm << 2) == cand_off:
                        self._charge(checked)
                        return True
                    p = find_tag(tok, p + 1)
            self._charge(checked)
            return False

        if self._isa == "arm":
            call_map, _ = self._ensure_arm32_maps()
            return cand_off in call_map

        bl_tag = self._ensure_thumb_bl_tag()
        if not bl_tag:
            return False
        t_blk = (cand_off >> 12) & 0x3F
        find_tag = bl_tag.find
        checked = 1
        for bk in (t_blk, (t_blk - 1) & 0x3F, (t_blk - 2) & 0x3F):
            tok = _ARM64_LIT_TOKS[bk]
            p = find_tag(tok)
            while p != -1:
                checked += 1
                pos = p << 1
                w = unpack_u4(raw, off + pos)[0]
                h1 = w & 0xFFFF
                h2 = w >> 16
                sign = (h1 >> 10) & 1
                i1 = 1 ^ sign ^ ((h2 >> 13) & 1)
                i2 = 1 ^ sign ^ ((h2 >> 11) & 1)
                disp = (i1 << 23) + (i2 << 22) + ((h1 & 0x3FF) << 12) + ((h2 & 0x7FF) << 1) - (sign << 24)
                if pos + 4 + disp == cand_off and self._is_thumb_start(pos):
                    self._charge(checked)
                    return True
                p = find_tag(tok, p + 1)
        self._charge(checked)
        return False

    def _scan_noncall(self, cand_off: int) -> bool:
        raw = self._raw
        off = self._off
        size = self._size
        if not self._cross_seg and (cand_off < 0 or cand_off >= size):
            return False
        if cand_off & (1 if self._isa == "thumb" else 3):
            return False
        hi_lane = self._hi_lane
        unpack_u2 = struct.Struct("<H").unpack_from
        unpack_u4 = struct.Struct("<I").unpack_from

        if self._isa == "thumb":
            limit = size - (size & 1)
            # 1. Narrow 16-bit Thumb branches split by exact architectural reach:
            #    B (±2052B), B<cond> (±256B), CBZ/CBNZ (+4..+130B forward only).
            b_lo = max(0, (cand_off - 2056) & ~1)
            b_hi = min(limit, (cand_off + 2056) & ~1)
            if b_lo < b_hi:
                for m in _THUMB_B16_HI_RE.finditer(hi_lane, b_lo >> 1, b_hi >> 1):
                    pos = m.start() << 1
                    h1 = unpack_u2(raw, off + pos)[0]
                    imm = h1 & 0x7FF
                    if imm & 0x400:
                        imm -= 0x800
                    if pos + 4 + (imm << 1) == cand_off and self._is_thumb_start(pos):
                        return True
            bc_lo = max(0, (cand_off - 260) & ~1)
            bc_hi = min(limit, (cand_off + 260) & ~1)
            if bc_lo < bc_hi:
                for m in _THUMB_BCOND16_HI_RE.finditer(hi_lane, bc_lo >> 1, bc_hi >> 1):
                    pos = m.start() << 1
                    h1 = unpack_u2(raw, off + pos)[0]
                    imm = h1 & 0xFF
                    if imm & 0x80:
                        imm -= 0x100
                    if pos + 4 + (imm << 1) == cand_off and self._is_thumb_start(pos):
                        return True
            cb_lo = max(0, (cand_off - 134) & ~1)
            cb_hi = min(limit, cand_off & ~1)
            if cb_lo < cb_hi:
                for m in _THUMB_CBZ_HI_RE.finditer(hi_lane, cb_lo >> 1, cb_hi >> 1):
                    pos = m.start() << 1
                    h1 = unpack_u2(raw, off + pos)[0]
                    if pos + 4 + ((h1 >> 2) & 62) + ((h1 >> 3) & 64) == cand_off and self._is_thumb_start(pos):
                        return True
            # Local wide 32-bit Thumb non-call branches within ±4104B
            w_lo = max(0, (cand_off - 4104) & ~1)
            w_hi = min(limit, (cand_off + 4104) & ~1)
            if w_lo + 4 <= w_hi:
                for m in _THUMB_WIDE_NONCALL_RE.finditer(hi_lane, w_lo >> 1, w_hi >> 1):
                    pos = m.start() << 1
                    if pos + 4 > limit:
                        continue
                    w = unpack_u4(raw, off + pos)[0]
                    h1 = w & 0xFFFF
                    h2 = w >> 16
                    h2_top = h2 & 0xD000
                    dest_w: int | None = None
                    if h2_top == 0x9000:
                        sign = (h1 >> 10) & 1
                        i1 = 1 ^ sign ^ ((h2 >> 13) & 1)
                        i2 = 1 ^ sign ^ ((h2 >> 11) & 1)
                        disp = (i1 << 23) + (i2 << 22) + ((h1 & 0x3FF) << 12) + ((h2 & 0x7FF) << 1) - (sign << 24)
                        dest_w = pos + 4 + disp
                    elif h2_top == 0x8000 and (h1 & 0x03C0) < 0x0380:
                        sign = (h1 >> 10) & 1
                        j1 = (h2 >> 13) & 1
                        j2 = (h2 >> 11) & 1
                        disp = (j2 << 19) + (j1 << 18) + ((h1 & 0x3F) << 12) + ((h2 & 0x7FF) << 1) - (sign << 20)
                        dest_w = pos + 4 + disp
                    if dest_w == cand_off and self._is_thumb_start(pos):
                        return True
            # 2. Far (|disp| > 4096B) wide 32-bit Thumb non-call branches (T3 0x8000 / T4 0x9000).
            noncall_map = self._ensure_thumb_noncall_map()
            hit_nc = noncall_map.get(cand_off)
            if hit_nc is not None:
                if type(hit_nc) is int:
                    if self._is_thumb_start(hit_nc):
                        return True
                else:
                    for pos in hit_nc:
                        if self._is_thumb_start(pos):
                            return True
            return False

        limit = size - (size & 3)
        if self._isa == "arm":
            far32 = self._try_arm32_far_nc_set()
            if far32 is not None:
                if cand_off in far32:
                    return True
                lc_lo = max(0, (cand_off - 4104) & ~3)
                lc_hi = min(limit, ((cand_off + 4104) & ~3) + 4)
                if lc_lo < lc_hi:
                    self._charge(((lc_hi - lc_lo) >> 2) + 1)
                    for m in _ARM32_NONCALL_HI_RE.finditer(hi_lane, lc_lo >> 2, lc_hi >> 2):
                        pos = m.start() << 2
                        w = unpack_u4(raw, off + pos)[0]
                        imm = w & 0xFFFFFF
                        if imm & 0x800000:
                            imm -= 0x1000000
                        if pos + (imm << 2) + 8 == cand_off:
                            return True
                return False
            return cand_off in self._ensure_arm32_noncall_set()

        # ARM64 non-call branches: B (imm26), B.cond/CBZ/CBNZ (imm19), TBZ/TBNZ (imm14).
        far_nc = self._try_arm64_far_nc_set()
        if far_nc is not None:
            if cand_off in far_nc:
                return True
        else:
            # 1. Adversarial/dense-branch fallback: scan filtered in-range B entries
            checked_b = 1
            for entry in self._ensure_arm64_b():
                pos = entry & 0x0FFFFFFF
                diff = cand_off - pos
                if ((diff >> 18) & 0xFF) != (entry >> 28):
                    continue
                checked_b += 1
                w = unpack_u4(raw, off + pos)[0]
                imm = w & 0x3FFFFFF
                if imm & 0x2000000:
                    imm -= 0x4000000
                if (imm << 2) == diff:
                    self._charge(checked_b)
                    return True
            self._charge(checked_b)
        # 2. Local (|disp| < 2 KiB) B / B.cond / CBZ / CBNZ / TBZ / TBNZ scan in a single ±2 KiB window
        lc_lo = max(0, (cand_off - 2048) & ~3)
        lc_hi = min(limit, ((cand_off + 2048) & ~3) + 4)
        if lc_lo < lc_hi:
            self._charge(((lc_hi - lc_lo) >> 2) + 1)
            for m in _ARM64_LOCAL_BR_HI_RE.finditer(hi_lane, lc_lo >> 2, lc_hi >> 2):
                pos = m.start() << 2
                w = unpack_u4(raw, off + pos)[0]
                if (w & 0xFC000000) == 0x14000000:
                    imm = w & 0x3FFFFFF
                    if imm & 0x2000000:
                        imm -= 0x4000000
                    if pos + (imm << 2) == cand_off:
                        return True
                elif (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:
                    imm = (w >> 5) & 0x7FFFF
                    if imm & 0x40000:
                        imm -= 0x80000
                    if pos + (imm << 2) == cand_off:
                        return True
                elif (w & 0x7E000000) == 0x36000000:
                    imm = (w >> 5) & 0x3FFF
                    if imm & 0x2000:
                        imm -= 0x4000
                    if pos + (imm << 2) == cand_off:
                        return True
        if far_nc is None:
            # 3. Adversarial/dense-branch fallback: cached per-bucket L1 32 KiB tag table for ±1 MiB B.cond/CBZ/CBNZ
            cond_tag = self._ensure_arm64_cond_tag()
            cand_va_eff = self._base_va + cand_off
            t_blk = (cand_va_eff >> 15) & 0x3F
            cbkt_cache = self._cond_bucket_cache
            find_tag = cond_tag.find
            checked_c = 1
            for bk_mod in (t_blk, (t_blk - 1) & 0x3F):
                tgts_bk = cbkt_cache.get(bk_mod)
                if tgts_bk is None:
                    tok_c = _ARM64_COND_TOKS[bk_mod]
                    tgts_bk = set()
                    add_c = tgts_bk.add
                    p_c = find_tag(tok_c)
                    while p_c != -1:
                        pos = p_c << 2
                        w = unpack_u4(raw, off + pos)[0]
                        if (w & 0xFF000010) != 0x54000010:
                            imm = (w >> 5) & 0x7FFFF
                            if imm & 0x40000:
                                imm -= 0x80000
                            add_c(pos + (imm << 2))
                        p_c = find_tag(tok_c, p_c + 1)
                    cbkt_cache[bk_mod] = tgts_bk
                checked_c += len(tgts_bk) + 1
                if cand_off in tgts_bk:
                    self._charge(checked_c)
                    return True
            self._charge(checked_c)
            tb_cache = self._tb_block_cache
            if limit >= 4:
                tb_lo_bk = max(0, (cand_off - 32764) >> 14)
                tb_hi_bk = min((limit - 4) >> 14, (cand_off + 32768) >> 14)
                for tb_bk in range(tb_lo_bk, tb_hi_bk + 1):
                    tb_tgts = tb_cache.get(tb_bk)
                    if tb_tgts is None:
                        b_lo = tb_bk << 14
                        b_hi = min(limit, b_lo + 16384)
                        self._charge(((b_hi - b_lo) >> 2) + 1)
                        tb_tgts = set()
                        tb_add = tb_tgts.add
                        sub_hi = hi_lane[b_lo >> 2 : b_hi >> 2]
                        for m in _ARM64_TB_HI_RE.finditer(sub_hi):
                            pos = b_lo + (m.start() << 2)
                            w = unpack_u4(raw, off + pos)[0]
                            imm = (w >> 5) & 0x3FFF
                            if imm & 0x2000:
                                imm -= 0x4000
                            tb_add(pos + (imm << 2))
                        tb_cache[tb_bk] = tb_tgts
                    if cand_off in tb_tgts:
                        return True
        return False


def _direct_branch_index_scalar(code: bytes | memoryview, isa: str, base_va: int = 0) -> _BranchIndex:
    """Reference sequential pure-stdlib branch-target decoder (used for differential verification)."""
    size = len(code)
    targets: _BranchIndex = (set(), set())
    width = 2 if isa == "thumb" else 4
    if size // width > MAX_SCAN_OPS:
        raise ValueError("scan_budget_exhausted")
    if isa == "thumb":
        pos = 0
        while pos + 2 <= size:
            h1 = struct.unpack_from("<H", code, pos)[0]
            wide = _thumb_is_32bit_prefix(h1)
            if wide and pos + 4 > size:
                break
            h2 = struct.unpack_from("<H", code, pos + 2)[0] if wide else 0
            if 0xB000 <= h1 < 0xF800:
                for select, dest, call in _thumb_branch_groups(h1, h2, pos, base_va):
                    if select and 0 <= dest < size:
                        targets[call].add(dest)
            pos += 4 if wide else 2
        return targets

    arm = isa == "arm"
    forms = _ARM_BRANCHES if arm else _ARM64_BRANCHES
    for i, (w,) in enumerate(struct.iter_unpack("<I", memoryview(code)[: size // 4 * 4])):
        for mask, opcode, shift, bits, call in forms:
            if w & mask != opcode or (arm and w >> 28 == 15 and opcode != 0xFA000000):
                continue
            disp = _signed((w >> shift) & ((1 << bits) - 1), bits) * 4
            dest = i * 4 + disp + (8 if arm else 0)
            if opcode == 0xFA000000:
                dest += (w >> 23) & 2
            if 0 <= dest < size:
                targets[call].add(dest)
            break
    return targets


def _direct_branch_index(
    code: bytes | memoryview,
    isa: str,
    base_va: int = 0,
    *,
    lazy: bool = False,
    raw_buf: bytes | None = None,
    seg_off: int = 0,
    seg_sz: int | None = None,
    budget: list[int] | None = None,
    cross_seg: bool = False,
    pre_lanes: tuple[bytes, bytes, bytes, bytes] | None = None,
    va_bounds: tuple[int, int] | None = None,
) -> _BranchIndex:
    """Pure-stdlib C-regex-accelerated full-range direct branch & call target indexer (same-ISA calls)."""
    size = len(code) if seg_sz is None else seg_sz
    width = 2 if isa == "thumb" else 4
    if size // width > MAX_SCAN_OPS:
        raise ValueError("scan_budget_exhausted")
    if lazy:
        lookup = _LazyBranchLookup(
            code, isa, base_va, raw_buf=raw_buf, seg_off=seg_off, seg_sz=seg_sz,
            budget=budget, cross_seg=cross_seg, pre_lanes=pre_lanes, va_bounds=va_bounds,
        )
        return _LazyBranchMembership(lookup, False), _LazyBranchMembership(lookup, True)
    targets: _BranchIndex = (set(), set())
    if size < width:
        return targets

    raw = code if type(code) is bytes else bytes(code)
    unpack_u2 = struct.Struct("<H").unpack_from
    unpack_u4 = struct.Struct("<I").unpack_from
    noncalls, calls = targets

    if isa == "thumb":
        limit = size - (size & 1)
        hi_lane = raw[:limit][_SLICE_HI2]
        for m in _THUMB_BR_HI_RE.finditer(hi_lane):
            pos = m.start() << 1
            if pos >= 2 and raw[pos - 1] >= 0xE8 and not _thumb_is_instruction_start(raw, pos):
                continue
            h1 = unpack_u2(raw, pos)[0]
            hi = h1 >> 8
            pc = pos + 4
            if hi >= 0xF0:
                if pos + 4 > limit:
                    continue
                h2 = unpack_u2(raw, pos + 2)[0]
                h2_top = h2 & 0xD000
                if h2_top == 0x8000:
                    if (h1 & 0x03C0) < 0x0380:
                        disp = ((h1 & 0x3F) << 12) | ((h2 & 0x7FF) << 1) | ((h2 & 0x800) << 8) | ((h2 & 0x2000) << 5)
                        dest = pc + disp - ((h1 & 0x400) << 10)
                        if 0 <= dest < size:
                            noncalls.add(dest)
                elif h2_top in (0x9000, 0xD000):
                    sign = (h1 >> 10) & 1
                    i1 = 1 ^ sign ^ ((h2 >> 13) & 1)
                    i2 = 1 ^ sign ^ ((h2 >> 11) & 1)
                    disp = (i1 << 23) + (i2 << 22) + ((h1 & 0x3FF) << 12) + ((h2 & 0x7FF) << 1) - (sign << 24)
                    dest = pc + disp
                    if 0 <= dest < size:
                        (calls if h2_top == 0xD000 else noncalls).add(dest)
            elif hi >= 0xE0:
                imm = h1 & 0x7FF
                if imm & 0x400:
                    imm -= 0x800
                dest = pc + (imm << 1)
                if 0 <= dest < size:
                    noncalls.add(dest)
            elif hi >= 0xD0:
                if hi < 0xDE:
                    imm = h1 & 0xFF
                    if imm & 0x80:
                        imm -= 0x100
                    dest = pc + (imm << 1)
                    if 0 <= dest < size:
                        noncalls.add(dest)
            else:
                # CBZ / CBNZ (0xB1/0xB3/0xB9/0xBB)
                dest = pc + ((h1 >> 2) & 62) + ((h1 >> 3) & 64)
                if 0 <= dest < size:
                    noncalls.add(dest)
        return targets

    limit = size - (size & 3)
    hi_lane = raw[:limit][_SLICE_HI4]
    if isa == "arm":
        for m in _ARM32_BR_HI_RE.finditer(hi_lane):
            pos = m.start() << 2
            w = unpack_u4(raw, pos)[0]
            if (w >> 28) != 15:
                imm = w & 0xFFFFFF
                if imm & 0x800000:
                    imm -= 0x1000000
                dest = pos + (imm << 2) + 8
                if 0 <= dest < size:
                    (calls if (w & 0x01000000) else noncalls).add(dest)
        return targets

    hi_re = _ARM64_BR_HI_RE_SMALL if size <= (1 << 25) else _ARM64_BR_HI_RE_ALL
    for m in hi_re.finditer(hi_lane):
        pos = m.start() << 2
        w = unpack_u4(raw, pos)[0]
        top = w >> 26
        if top == 0x05:  # B imm26
            imm = w & 0x3FFFFFF
            if imm & 0x2000000:
                imm -= 0x4000000
            dest = pos + (imm << 2)
            if 0 <= dest < size:
                noncalls.add(dest)
        elif top == 0x25:  # BL imm26
            imm = w & 0x3FFFFFF
            if imm & 0x2000000:
                imm -= 0x4000000
            dest = pos + (imm << 2)
            if 0 <= dest < size:
                calls.add(dest)
        elif (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:  # B.cond / CBZ / CBNZ
            imm = (w >> 5) & 0x7FFFF
            if imm & 0x40000:
                imm -= 0x80000
            dest = pos + (imm << 2)
            if 0 <= dest < size:
                noncalls.add(dest)
        elif (w & 0x7E000000) == 0x36000000:  # TBZ / TBNZ
            imm = (w >> 5) & 0x3FFF
            if imm & 0x2000:
                imm -= 0x4000
            dest = pos + (imm << 2)
            if 0 <= dest < size:
                noncalls.add(dest)
    return targets


def _thumb_classify_terminator(code: bytes | memoryview, end_off: int) -> tuple[str, int]:
    """Classify the Thumb instruction ending at ``end_off`` as:
    - ``("unambig", 0)`` for unconditional `BX LR` / `POP {..., pc}` / `BKPT` / `UDF`
    - ``("far_b", disp)`` for unconditional `B.W` with ``abs(disp) > 256`` (tail-call candidate)
    - ``("none", 0)`` otherwise (including `IT`-predicated insns and short intra-function `B`!).
    """
    kind, h1, h2, in_it = _thumb_prev_insn(code, end_off)
    if in_it:
        return "none", 0
    if kind == "insn16":
        if _thumb_is_16bit_unambiguous_terminator(h1):
            return "unambig", 0
        # 16-bit B imm11 has range [-2048, +2046]; treat short interior jumps (abs(disp) <= 256) as interior,
        # while far unconditional B (abs(disp) > 256) certifies candidate boundary!
        if (h1 & 0xF800) == 0xE000:
            imm11 = h1 & 0x07FF
            if imm11 & 0x0400:
                imm11 -= 0x0800
            disp = imm11 * 2 + 4
            if abs(disp) > 256:
                return "far_b", disp
            if disp < 0:
                return "back_b", disp
        return "none", 0
    if kind == "insn32":
        if _thumb_is_32bit_unambiguous_terminator(h1, h2):
            return "unambig", 0
        disp32 = _thumb_32bit_b_disp(h1, h2)
        if disp32 is not None and abs(disp32) > 256:
            return "far_b", disp32
        if disp32 is not None and disp32 < 0:
            return "back_b", disp32
    return "none", 0


_ARM64_LIT_HI_RE = re.compile(rb"[\x18\x58\x98\x1c\x5c\x9c]")


def _arm64_has_literal_pool_ref(
    code: bytes | memoryview,
    cand_off: int,
    *,
    probes_remaining: list[int] | None = None,
) -> bool:
    """Full ±1 MiB architectural-reach metered AArch64 PC-relative literal-load scan vetoing inline data."""
    scan_lo = max(0, cand_off - 0x10000C) & ~3
    scan_hi = min(len(code), cand_off + 0x100004) & ~3
    if scan_hi <= scan_lo:
        return False
    n_words = (scan_hi - scan_lo) >> 2
    if probes_remaining is not None:
        probes_remaining[0] -= (n_words >> 2) + 8
        if probes_remaining[0] < 0:
            raise _ScanBudgetExhausted("arm64_literal_pool_budget_exhausted")
    cand_end = min(len(code), cand_off + 4)
    hi_slice = slice(scan_lo + 3, scan_hi, 4)
    hi_bytes = bytes(code[hi_slice]) if isinstance(code, memoryview) else code[hi_slice]
    for m in _ARM64_LIT_HI_RE.finditer(hi_bytes):
        pos = scan_lo + (m.start() << 2)
        if pos == cand_off:
            continue
        w = struct.unpack_from("<I", code, pos)[0]
        hi = w >> 24
        if hi in (0x18, 0x58, 0x98):
            sz = 8 if hi == 0x58 else 4
        elif hi in (0x1C, 0x5C, 0x9C):
            sz = 4 << ((w >> 30) & 3)
        else:
            continue
        imm19 = (w >> 5) & 0x7FFFF
        if imm19 & 0x40000:
            imm19 -= 0x80000
        tgt = pos + (imm19 << 2)
        if tgt < cand_end and tgt + sz > cand_off:
            return True
    return False


def _extract_thumb_start_checker(branch_index: _BranchIndex | None, seg_va: int | None = None) -> Any | None:
    """Return the per-segment metered ``_LazyBranchLookup.is_thumb_insn_start`` method when available."""
    if branch_index is None:
        return None
    branches = branch_index[0]
    if isinstance(branches, _LazyBranchMembership) and branches._lookup._isa == "thumb":
        return branches._lookup.is_thumb_insn_start
    if isinstance(branches, _MultiSegmentBranchMembership) and seg_va is not None:
        for other_va, view in branches._views:
            if other_va == seg_va and isinstance(view, _LazyBranchMembership) and view._lookup._isa == "thumb":
                return view._lookup.is_thumb_insn_start
    return None


def _verify_prologue_and_stack(
    code: bytes | memoryview,
    cand_off: int,
    abi: str,
    isa_mode: str,
    stack_bounds: list[int],
    min_window_bytes: int = 4,
    branch_index: _BranchIndex | None = None,
    probes_remaining: list[int] | None = None,
    seg_va: int | None = None,
    exec_views: list[tuple[int, int, int, Any]] | None = None,
) -> tuple[bool, int, dict[str, Any]]:
    """Secondary register/stack-frame & entry-boundary structural verifier.

    Rejects interior instructions:
    - Section start (``cand_off == 0``) or unambiguous function terminators (`RET`/`BX LR`/
      `POP {..., pc}`/`BRK`/`UDF`, optionally followed by <= 16B NOP alignment padding) certify
      ``boundary_ok`` for both strong prologues and leaf entries.
    - Ambiguous branch predecessors (`B`/`BR`): short interior branches (`abs(disp) <= 256` or
      targeting ``cand_off``) NEVER certify ``boundary_ok``; far tail-call branches (`abs(disp) > 256`)
      require independent function-start evidence (ARM64: 16B alignment + `PACIASP`/`BTI c`/`BTI jc`/
      `STP x29, x30, [sp, #-imm]!`; ARM32/Thumb: `PUSH {..., lr}`).
    - Fall-through instructions + NOP runs NEVER certify ``boundary_ok``.
    """
    req_bytes = max(4, min_window_bytes)
    if cand_off < 0 or cand_off + req_bytes > len(code):
        return False, 0, {"reason": "window_too_short"}

    stack_bytes = 0
    has_strong_prologue = False
    has_frame_lr_entry = False
    has_leaf_entry = False
    boundary_ok = cand_off == 0

    if abi == "arm64-v8a":
        if cand_off % 4 != 0:
            return False, 0, {"reason": "arm64_unaligned"}
        w0 = struct.unpack_from("<I", code, cand_off)[0]
        is_nonzero_sub_sp = (w0 & 0xFF8003FF) == 0xD10003FF and (((w0 >> 10) & 0xFFF) > 0)
        is_stp_fp_lr = (w0 & 0xFFC07FFF) == 0xA9807BFD and (w0 & 0x00200000) != 0  # STP x29, x30, [sp, #-imm]!
        is_str_lr_pre = (w0 & 0xFFE00FFF) == 0xF8000FFE and (w0 & 0x00100000) != 0  # STR x30, [sp, #-imm]!
        is_str_reg_pre = (w0 & 0xFFE00FE0) == 0xF8000FE0 and (w0 & 0x00100000) != 0  # STR xt, [sp, #-imm]!
        has_frame_lr_entry = bool(w0 in (0xD503233F, 0xD503245F, 0xD50324DF) or is_stp_fp_lr or is_str_lr_pre)
        if (
            has_frame_lr_entry
            or is_nonzero_sub_sp                         # SUB sp, sp, #nonzero_imm12
            or is_str_reg_pre                            # STR xt, [sp, #-imm]! (imm9 < 0)
            or ((w0 & 0xFFC003E0) == 0xA98003E0 and (w0 & 0x00200000) != 0)  # STP x..., [sp, #-imm]! (imm7 < 0)
            or ((w0 & 0xFFC003E0) in (0x6D8003E0, 0xAD8003E0) and (w0 & 0x00200000) != 0)  # STP d/q..., [sp, #-imm]! (imm7 < 0)
        ):
            has_strong_prologue = True
        elif (
            (w0 & 0x7F00001F) in (0x34000000, 0x34000002)  # CBZ x0/w0/x2/w2, ... (leaf wrapper)
            or (w0 & 0x7F00001F) in (0x35000000, 0x35000002)  # CBNZ x0/w0/x2/w2, ... (leaf wrapper)
            or ((w0 & 0xFFC00000) in (0xF9400000, 0xB9400000, 0x39400000) and ((w0 >> 5) & 0x1F) in (0, 1, 2))  # LDR/LDRB [x0..x2, #imm]
            or ((w0 & 0x7F80001F) == 0x7100001F and ((w0 >> 5) & 0x1F) <= 4)  # CMP w0..w4/x0..x4, #imm
            or ((w0 & 0x7F80001F) == 0x7200001F and ((w0 >> 5) & 0x1F) <= 4)  # TST w0..w4/x0..x4, #imm
            or (w0 & 0x7E00001F) == 0x36000002           # TBZ/TBNZ w2, #bit (SSL_read/write negative len check)
            or w0 == 0x93407C42                          # SXTW x2, w2 (SSL_read/write int->size_t sign-extend)
            or ((w0 & 0x7F80001F) in (0x52800000, 0x52800001, 0x52800002, 0x52800003, 0x52800004))  # MOVZ w0..w4/x0..x4, #imm
            or (w0 & 0x7FE0FFE0) == 0x2A0003E0           # ORR xd/wd, xzr/wzr, xm/wm (MOV register wrapper setup)
            or (w0 & 0x7F800000) == 0x12800000           # MOVN (negative constant return / setup)
            or (w0 & 0x9F000000) == 0x90000000           # ADRP (tail-call / string-ref wrapper)
            or (w0 & 0xFC000000) == 0x14000000           # B imm26 (direct tail-call wrapper)
        ):
            has_leaf_entry = True
        has_fp_set = False
        if has_strong_prologue or has_leaf_entry:
            for k in range(1, min(6, (len(code) - cand_off) // 4)):
                wk = struct.unpack_from("<I", code, cand_off + k * 4)[0]
                if _arm64_is_terminator(wk):
                    break
                if (wk & 0xFF8003FF) == 0x910003FD:  # ADD x29, sp, #imm / MOV x29, sp
                    has_fp_set = True
                if not has_frame_lr_entry and (
                    wk in (0xD503233F, 0xD503245F, 0xD50324DF)
                    or (wk & 0xFFC07FFF) == 0xA9007BFD
                    or ((wk & 0xFFC07FFF) == 0xA9807BFD and (wk & 0x00200000) != 0)
                    or ((wk & 0xFFE00FFF) == 0xF8000FFE and (wk & 0x00100000) != 0)
                    or (wk & 0xFFC003FF) == 0xF90003FE
                ):
                    has_frame_lr_entry = True
        has_full_frame_setup = has_frame_lr_entry and has_fp_set

        if cand_off >= 4:
            p = cand_off - 4
            steps = 0
            while p >= 0 and steps < 4 and struct.unpack_from("<I", code, p)[0] == 0xD503201F:
                p -= 4
                steps += 1
            if p >= 0:
                term_w = struct.unpack_from("<I", code, p)[0]
                if _arm64_is_unambiguous_terminator(term_w):
                    boundary_ok = True
                else:
                    b_kind, b_disp = _arm64_branch_kind_and_disp(term_w)
                    if b_kind == "imm_b":
                        b_target = p + b_disp
                        # Short interior forward branches NEVER certify entry;
                        # far branches before 16B-aligned frame/LR entries, OR backward/far branches
                        # before a full FP+LR prologue (STP x29,x30 + ADD/MOV x29,sp, incl. -Os 4B-aligned) certify entry.
                        if b_target != cand_off and (
                            (has_frame_lr_entry and abs(b_disp) > 256 and (cand_off % 16 == 0))
                            or (has_full_frame_setup and (abs(b_disp) > 256 or (b_disp <= -20 and b_target >= 0)))
                        ):
                            boundary_ok = True
                    elif b_kind == "ind_br":
                        if (has_frame_lr_entry and (cand_off % 16 == 0)) or has_full_frame_setup:
                            boundary_ok = True
                    elif (term_w & 0xFC000000) == 0x94000000 and has_full_frame_setup:
                        # Preceded by noreturn BL (e.g., __stack_chk_fail / abort) before full FP+LR prologue
                        boundary_ok = True


        for k in range(min(8, (len(code) - cand_off) // 4)):
            wk = struct.unpack_from("<I", code, cand_off + k * 4)[0]
            if (wk & 0xFF8003FF) == 0xD10003FF:
                imm12 = (wk >> 10) & 0xFFF
                sh = (wk >> 22) & 1
                stack_bytes += imm12 << (12 if sh else 0)
            elif (wk & 0xFFC003E0) in (0xA98003E0, 0x6D8003E0):
                imm7 = (wk >> 15) & 0x7F
                if imm7 & 0x40:
                    imm7 -= 0x80
                if imm7 < 0:
                    stack_bytes += (-imm7) * 8
            elif (wk & 0xFFC003E0) == 0xAD8003E0:
                imm7 = (wk >> 15) & 0x7F
                if imm7 & 0x40:
                    imm7 -= 0x80
                if imm7 < 0:
                    stack_bytes += (-imm7) * 16
            elif (wk & 0xFFE00FE0) == 0xF8000FE0:
                imm9 = (wk >> 12) & 0x1FF
                if imm9 & 0x100:
                    imm9 -= 0x200
                if imm9 < 0:
                    stack_bytes += -imm9
    elif isa_mode == "arm":
        if cand_off % 4 != 0:
            return False, 0, {"reason": "arm32_unaligned"}
        w0 = struct.unpack_from("<I", code, cand_off)[0]
        is_nonzero_arm_sub_sp = (w0 & 0xFFFFF000) == 0xE24DD000 and (_arm32_decode_imm12(w0) > 0)
        is_str_lr_arm = (w0 & 0xFFFFF000) == 0xE52DE000 and (w0 & 0xFFF) >= 4
        has_frame_lr_entry = (w0 & 0xFFFF4000) == 0xE92D4000 or is_str_lr_arm  # PUSH {..., lr} / STR lr, [sp, #-imm]!
        if (
            has_frame_lr_entry
            or (w0 & 0xFFFF0000) == 0xE92D0000     # PUSH / STMDB sp!, {...}
            or is_nonzero_arm_sub_sp              # SUB sp, sp, #nonzero_imm (rotated)
        ):
            has_strong_prologue = True
        elif (
            ((w0 & 0xFFF00000) in (0xE3500000, 0xE3100000) and ((w0 >> 16) & 0xF) <= 3)  # CMP/TST r0..r3, #imm (leaf)
            or (w0 & 0xFFFF0000) in (0xE5900000, 0xE5D00000)  # LDR/LDRB rt, [r0, #imm] (leaf)
            or (w0 & 0xFF7F0000) == 0xE51F0000  # LDR rt, [pc, #±imm12] (GCC -O2 shrink-wrapped PIC entry)
            or (w0 & 0xFFFFCF00) == 0xE3A00000  # MOV r0..r3, #imm (tail-call wrapper arg setup)
            or ((w0 & 0xFFFF0FF0) == 0xE1A00000 and (w0 & 0xF) <= 3)  # MOV rD, r0..r3
            or (w0 & 0xFF000000) == 0xEA000000  # B imm24 tail-call wrapper
        ):
            has_leaf_entry = True
        if (has_strong_prologue or has_leaf_entry) and not has_frame_lr_entry:
            for k in range(1, min(6, (len(code) - cand_off) // 4)):
                wk = struct.unpack_from("<I", code, cand_off + k * 4)[0]
                if _arm32_is_terminator(wk):
                    break
                if (
                    (wk & 0xFFFF4000) == 0xE92D4000
                    or (wk & 0xFFFFF000) in (0xE52DE000, 0xE58DE000)
                ):
                    has_frame_lr_entry = True
                    break
        if cand_off >= 4:
            p = cand_off - 4
            steps = 0
            while p >= 0 and steps < 4 and struct.unpack_from("<I", code, p)[0] == 0xE320F000:
                p -= 4
                steps += 1
            if p >= 0:
                term_w = struct.unpack_from("<I", code, p)[0]
                if _arm32_is_unambiguous_terminator(term_w):
                    boundary_ok = True
                else:
                    disp32 = _arm32_imm_b_disp(term_w)
                    if disp32 is not None and (p + disp32) != cand_off and has_frame_lr_entry and (
                        abs(disp32) > 256 or (has_strong_prologue and disp32 <= -20 and (p + disp32) >= 0)
                    ):
                        boundary_ok = True
                    elif (term_w & 0xFF000000) == 0xEB000000 and has_strong_prologue and has_frame_lr_entry:
                        # Cold noreturn BL (e.g., __stack_chk_fail) directly before PUSH {..., lr}
                        boundary_ok = True
        if not boundary_ok and (has_strong_prologue or has_leaf_entry):
            if _armv7_preceded_by_literal_pool(code, cand_off, "arm", probes_remaining=probes_remaining):
                boundary_ok = True
        for k in range(min(6, (len(code) - cand_off) // 4)):
            wk = struct.unpack_from("<I", code, cand_off + k * 4)[0]
            if (wk & 0xFFFF0000) == 0xE92D0000:
                stack_bytes += bin(wk & 0xFFFF).count("1") * 4
            elif (wk & 0xFFFFF000) == 0xE24DD000:
                stack_bytes += _arm32_decode_imm12(wk)
            elif (wk & 0xFFFFF000) == 0xE52DE000:
                stack_bytes += wk & 0xFFF
    else:  # Thumb / Thumb-2
        if cand_off % 2 != 0:
            return False, 0, {"reason": "thumb_unaligned"}
        h0 = struct.unpack_from("<H", code, cand_off)[0]
        h1 = struct.unpack_from("<H", code, cand_off + 2)[0] if cand_off + 4 <= len(code) else 0
        is_nonzero_t_sub_sp = (h0 & 0xFF80) == 0xB080 and ((h0 & 0x7F) > 0)
        is_str_lr_pre_t = h0 == 0xF84D and (h1 & 0xFD00) == 0xED00  # STR.W lr, [sp, #-imm8]!
        has_frame_lr_entry = bool(
            (h0 & 0xFF00) == 0xB500
            or (h0 == 0xE92D and (h1 & 0x4000) != 0)
            or is_str_lr_pre_t
        )
        if has_frame_lr_entry or is_nonzero_t_sub_sp:
            has_strong_prologue = True
        elif (
            (h0 & 0xFF00) == 0xB400                      # PUSH without lr (leaf)
            or h0 == 0xE92D                              # PUSH.W without lr
            or (h0 & 0xFD07) in (0xB100, 0xB102)         # CBZ r0/r2, ... (leaf)
            or (h0 & 0xFD07) in (0xB900, 0xB902)         # CBNZ r0/r2, ... (leaf)
            or (h0 & 0xFC00) == 0x2800                   # CMP r0..r3, #imm (leaf)
            or ((h0 & 0xF800) in (0x6800, 0x7800) and ((h0 >> 3) & 7) in (0, 1, 2))  # LDR/LDRB rt, [r0..r2, #imm]
            or (h0 & 0xFFF0) in (0xF8D0, 0xF8D1, 0xF8D2)  # LDR.W rt, [r0..r2, #imm] (leaf)
            or (h0 & 0xFF00) in (0x2000, 0x2100, 0x2200, 0x2300)  # MOVS r0..r3, #imm (never 0x0000!)
            or ((h0 & 0xFF00) == 0x4600 and (h0 & 0x87) != 0x07)  # MOV rD, rM (thin wrapper setup, non-PC write)
            or ((h0 & 0xF800) == 0xF000 and (h1 & 0xD000) == 0x9000)  # B.W tail-call
        ):
            has_leaf_entry = True
        if (has_strong_prologue or has_leaf_entry) and not has_frame_lr_entry:
            pos_k = cand_off
            for step_k in range(6):
                if pos_k + 2 > len(code):
                    break
                hk = struct.unpack_from("<H", code, pos_k)[0]
                if _thumb_is_32bit_prefix(hk):
                    if pos_k + 4 > len(code):
                        break
                    hk2 = struct.unpack_from("<H", code, pos_k + 2)[0]
                    if step_k > 0 and _thumb_is_32bit_terminator(hk, hk2):
                        break
                    if (hk == 0xE92D and (hk2 & 0x4000) != 0) or (hk in (0xF84D, 0xF8CD) and (hk2 & 0xF000) == 0xE000):
                        has_frame_lr_entry = True
                        break
                    pos_k += 4
                else:
                    if step_k > 0 and _thumb_is_16bit_terminator(hk):
                        break
                    if (hk & 0xFF00) == 0xB500:
                        has_frame_lr_entry = True
                        break
                    pos_k += 2
        if cand_off >= 2:
            prev_kind, _prev_h1, _prev_h2, _prev_in_it = _thumb_prev_insn(code, cand_off)
            if prev_kind == "unsync":
                return False, 0, {"reason": "thumb_unsynchronized_boundary"}
            if prev_kind == "mid32":
                return False, 0, {"reason": "thumb_mid_32bit_insn"}
            p = cand_off
            pad_bytes = 0
            while p >= 2 and pad_bytes < 16:
                pk, ph1, ph2, pin_it = _thumb_prev_insn(code, p)
                if not pin_it and pk == "insn16" and ph1 == 0xBF00:
                    p -= 2
                    pad_bytes += 2
                elif not pin_it and pk == "insn32" and ph1 == 0xF3AF and ph2 == 0x8000 and pad_bytes + 4 <= 16:
                    p -= 4
                    pad_bytes += 4
                else:
                    break
            if p > 0:
                t_cls, t_disp = _thumb_classify_terminator(code, p)
                if t_cls == "unambig" or (
                    has_frame_lr_entry and (t_cls == "far_b" or (has_strong_prologue and t_cls == "back_b" and t_disp <= -20 and (p + t_disp) >= 0))
                ):
                    boundary_ok = True
                elif has_strong_prologue and has_frame_lr_entry:
                    # Cold noreturn 32-bit BL / BLX (e.g., __stack_chk_fail) directly before PUSH {..., lr}
                    bk_p, bh1, bh2, bin_it = _thumb_prev_insn(code, p)
                    if not bin_it and bk_p == "insn32" and (bh1 & 0xF800) == 0xF000 and (bh2 & 0xC000) == 0xC000:
                        boundary_ok = True
        if not boundary_ok and (has_strong_prologue or has_leaf_entry):
            if branch_index is None and len(code) // 2 <= MAX_SCAN_OPS:
                branch_index = _direct_branch_index(code, "thumb", 0 if seg_va is None else seg_va, lazy=True, budget=probes_remaining)
            thumb_checker = _extract_thumb_start_checker(branch_index, seg_va)
            if _armv7_preceded_by_literal_pool(
                code,
                cand_off,
                "thumb",
                thumb_is_start=thumb_checker,
                probes_remaining=probes_remaining,
                seg_va=0 if seg_va is None else seg_va,
            ):
                boundary_ok = True
        if (h0 & 0xFE00) == 0xB400:
            stack_bytes += bin(h0 & 0x1FF).count("1") * 4
        elif h0 == 0xE92D:
            stack_bytes += bin(h1 & 0xFFFF).count("1") * 4
        elif is_str_lr_pre_t:
            stack_bytes += h1 & 0xFF
        elif (h0 & 0xFF80) == 0xB080:
            stack_bytes += (h0 & 0x7F) * 4

    eff_seg_va = 0 if seg_va is None else seg_va
    if boundary_ok or has_frame_lr_entry:
        if branch_index is None:
            if len(code) // (2 if isa_mode == "thumb" else 4) > MAX_SCAN_OPS:
                return False, stack_bytes, {"reason": "scan_budget_exhausted", "boundary_ok": False}
            branch_index = _direct_branch_index(code, isa_mode, eff_seg_va, lazy=True, budget=probes_remaining)
        branches, calls = branch_index
        if boundary_ok:
            boundary_ok = cand_off not in branches or cand_off in calls
        else:
            boundary_ok = cand_off in calls and cand_off not in branches
    lo_s, hi_s = stack_bounds
    stack_ok = lo_s <= stack_bytes <= hi_s
    if (
        abi == "arm64-v8a"
        and boundary_ok
        and stack_ok
        and (has_strong_prologue or has_leaf_entry)
    ):
        cand_end = min(len(code), cand_off + 4)
        if branch_index is not None and hasattr(branch_index[0], "has_arm64_literal_ref"):
            if probes_remaining is not None:
                probes_remaining[0] -= 8
                if probes_remaining[0] < 0:
                    raise _ScanBudgetExhausted("arm64_literal_pool_budget_exhausted")
            if branch_index[0].has_arm64_literal_ref(eff_seg_va + cand_off, eff_seg_va + cand_end):
                return False, stack_bytes, {"reason": "arm64_literal_pool_data", "boundary_ok": False}
        elif _arm64_has_literal_pool_ref(code, cand_off, probes_remaining=probes_remaining):
            return False, stack_bytes, {"reason": "arm64_literal_pool_data", "boundary_ok": False}
    if (
        abi == "armeabi-v7a"
        and boundary_ok
        and stack_ok
        and (has_strong_prologue or has_leaf_entry)
    ):
        # Full 4 KiB architectural-reach veto (both forward +#imm12 before cand_off AND backward
        # -#imm12 after cand_off, plus cross-range VA-translated loads across all executable views):
        # reject immediately if any PC-relative literal load references bytes overlapping
        # [cand_va, cand_end_va), proving cand_off itself is inline/cross-range pool data!
        thumb_checker = _extract_thumb_start_checker(branch_index, seg_va) if isa_mode == "thumb" else None
        if isa_mode == "thumb" and cand_off + 2 <= len(code):
            first_h1 = struct.unpack_from("<H", code, cand_off)[0]
            first_insn_len = 4 if first_h1 >= 0xE800 else 2
        else:
            first_insn_len = 4
        cand_end = min(len(code), cand_off + first_insn_len)
        fwd_lit = (
            _armv7_collect_pc_literal_ranges(
                code,
                max(0, cand_off - 4112),
                cand_off,
                isa_mode,
                cand_off,
                cand_end,
                thumb_is_start=thumb_checker,
                probes_remaining=probes_remaining,
                seg_va=eff_seg_va,
            )
            if cand_off >= (4 if isa_mode == "arm" else 2)
            else []
        )
        if fwd_lit:
            return False, stack_bytes, {"reason": "armv7_literal_pool_data", "boundary_ok": False}
        back_lo = cand_off + first_insn_len
        back_hi = min(len(code), cand_off + 4112)
        if back_lo < back_hi:
            back_lit = _armv7_collect_pc_literal_ranges(
                code,
                back_lo,
                back_hi,
                isa_mode,
                cand_off,
                cand_end,
                thumb_is_start=thumb_checker,
                probes_remaining=probes_remaining,
                stop_on_new_func=True,
                seg_va=eff_seg_va,
            )
            if back_lit:
                return False, stack_bytes, {"reason": "armv7_literal_pool_data", "boundary_ok": False}
        if exec_views is not None and len(exec_views) > 1:
            cand_va = eff_seg_va + cand_off
            cand_end_va = eff_seg_va + cand_end
            for _o_off, o_va, o_sz, o_mv in exec_views:
                if o_va == eff_seg_va and o_sz == len(code):
                    continue
                if o_va + o_sz <= cand_va - 4112 or o_va >= cand_end_va + 4112:
                    continue
                sub_lo = max(0, (cand_va - 4112 - o_va) & ~3)
                sub_hi = min(o_sz, cand_end_va + 4112 - o_va)
                if sub_lo < sub_hi:
                    o_thumb_checker = (
                        _extract_thumb_start_checker(branch_index, o_va) if isa_mode == "thumb" else None
                    )
                    cross_lit = _armv7_collect_pc_literal_ranges(
                        o_mv,
                        sub_lo,
                        sub_hi,
                        isa_mode,
                        cand_va - o_va,
                        cand_end_va - o_va,
                        thumb_is_start=o_thumb_checker,
                        probes_remaining=probes_remaining,
                        reset_on_new_func=False,
                        seg_va=o_va,
                    )
                    if cross_lit:
                        return False, stack_bytes, {"reason": "armv7_literal_pool_data", "boundary_ok": False}
    entry_gate_ok = bool((has_strong_prologue or has_leaf_entry) and boundary_ok)
    ok = bool(entry_gate_ok and stack_ok)
    return ok, stack_bytes, {
        "has_strong_prologue": has_strong_prologue,
        "has_leaf_entry": has_leaf_entry,
        "boundary_ok": boundary_ok,
        "entry_gate_ok": entry_gate_ok,
        "stack_bytes": stack_bytes,
        "stack_ok": stack_ok,
    }


_SSL_LOG_SECRET_CALLER_LABELS: tuple[str, ...] = (
    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
    "CLIENT_TRAFFIC_SECRET_0",
    "SERVER_TRAFFIC_SECRET_0",
    "EXPORTER_SECRET",
    "CLIENT_RANDOM",
)


class UprobeOffsetLocator:
    """Deterministic multi-anchor stripped SSL/Flutter/Cronet uprobe offset locator."""

    def __init__(self, payload: dict[str, Any], *, _owned_payload: bool = False) -> None:
        # Validate structural bounds BEFORE copying, then retain a private deep snapshot!
        _validate_structure_and_bounds(payload)
        snapshot = payload if _owned_payload else copy.deepcopy(payload)
        self._payload = validate_signatures_payload(snapshot)
        self._digest = str(self._payload["canonical_payload_sha256"])
        self._stable_digest = str(self._payload["fxapk_stable_digest"])
        self._range_banks: dict[tuple[str, str], list[tuple[int, list[tuple[Any, ...]]]]] = {}
        for abi in SUPPORTED_ABIS:
            for target in TARGETS:
                compiled: list[tuple[Any, ...]] = []
                for sig in self._payload["abi_banks"][abi][target]["signatures"]:
                    isa_mode = str(sig["isa_mode"])
                    pat = sig["pattern"]
                    anchor_spans = tuple(_select_signature_anchor_spans(pat, abi, isa_mode, max_anchors=2))
                    if anchor_spans:
                        anchor_bytes, anchor_rel, req_span = anchor_spans[0]
                    else:
                        anchor_bytes, anchor_rel, req_span = None, 0, (0, 1)
                    raw_csigs = sig.get("callee_signatures") or []
                    compiled_csigs = tuple(
                        (
                            int(cs["call_ord"]),
                            str(cs["isa_mode"]),
                            cs["pattern"],
                            float(cs["min_match_ratio"]),
                            sum(u[2] for u in cs["pattern"]),
                        )
                        for cs in raw_csigs
                    )
                    compiled.append((
                        str(sig.get("sig_id", "")),
                        isa_mode,
                        pat,
                        float(sig["min_match_ratio"]),
                        sig["stack_frame_bounds"],
                        float(sig.get("weight", 1.0)),
                        4 if (abi == "arm64-v8a" or isa_mode == "arm") else 2,
                        sum(u[2] for u in pat),
                        anchor_bytes,
                        anchor_rel,
                        req_span,
                        compiled_csigs,
                        bool(sig.get("require_xref", False)),
                        anchor_spans,
                    ))
                min_sig_bytes = {isa: min(s[7] for s in compiled if s[1] == isa)
                                 for isa in {sig[1] for sig in compiled}}
                # At most two ISA-specific size cutoffs (ARM/Thumb) per target.
                self._range_banks[abi, target] = [
                    (cutoff, [sig for sig in compiled if min_sig_bytes[sig[1]] <= cutoff])
                    for cutoff in sorted(set(min_sig_bytes.values()), reverse=True)
                ]
        # Precompute 8-way 3-lane exact-bit 4-byte-aligned anchor batches per ABI (covering both primary & secondary anchors).
        self._bp4_groups: dict[
            str,
            tuple[tuple[tuple[bytes, ...], bytes, bytes, bytes, dict[bytes, tuple[int, ...]]], ...],
        ] = {}
        self._bp4_anchor_to_grp: dict[tuple[str, bytes], int] = {}
        for abi in SUPPORTED_ABIS:
            seen4: set[bytes] = set()
            list4: list[bytes] = []
            for target in TARGETS:
                rb = self._range_banks[abi, target]
                if not rb:
                    continue
                for row in rb[0][1]:
                    if row[6] == 4:
                        for ab_span, _, _ in row[13]:
                            if ab_span is not None and len(ab_span) >= 4 and ab_span not in seen4:
                                seen4.add(ab_span)
                                list4.append(ab_span)
            if 4 <= len(list4) <= 64:
                groups: list[
                    tuple[tuple[bytes, ...], bytes, bytes, bytes, dict[bytes, tuple[int, ...]]]
                ] = []
                for g in range(0, len(list4), 24):
                    grp = tuple(list4[g : g + 24])
                    t1 = bytearray(256)
                    t2 = bytearray(256)
                    t3 = bytearray(256)
                    w4_map: dict[bytes, list[int]] = {}
                    for bi, ab in enumerate(grp):
                        bit = 1 << (bi & 7)
                        t1[ab[1]] |= bit
                        t2[ab[2]] |= bit
                        t3[ab[3]] |= bit
                        w4_map.setdefault(ab[:4], []).append(bi)
                    by_w4 = {k: tuple(v) for k, v in w4_map.items()}
                    g_idx = len(groups)
                    groups.append((grp, bytes(t1), bytes(t2), bytes(t3), by_w4))
                    for ab in grp:
                        self._bp4_anchor_to_grp[(abi, ab)] = g_idx
                self._bp4_groups[abi] = tuple(groups)
            else:
                self._bp4_groups[abi] = ()

    @classmethod
    def from_json_file(
        cls,
        path: str | Path,
        *,
        expected_sha256: str | None = None,
    ) -> "UprobeOffsetLocator":
        p = Path(path)
        if p.is_symlink():
            raise ValueError("signatures_path_symlink_rejected")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(str(p), flags)
        except OSError as exc:
            raise ValueError(f"signatures_file_open_failed:{exc.errno}") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("signatures_path_not_regular_file")
            if st.st_size > _MAX_SIGNATURES_JSON_BYTES:
                raise ValueError(f"signatures_file_exceeds_16mib:{st.st_size}")
            with os.fdopen(fd, "rb") as fh:
                fd = -1  # owned by fh
                raw_bytes = fh.read(_MAX_SIGNATURES_JSON_BYTES + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if len(raw_bytes) > _MAX_SIGNATURES_JSON_BYTES:
            raise ValueError(f"signatures_file_exceeds_16mib:{len(raw_bytes)}")
        if expected_sha256 is not None:
            if not isinstance(expected_sha256, str) or len(expected_sha256) != 64:
                raise ValueError("invalid_expected_sha256")
            if hashlib.sha256(raw_bytes).hexdigest() != expected_sha256.lower():
                raise ValueError("signatures_file_sha256_mismatch")
        try:
            raw_text = raw_bytes.decode("utf-8")
            payload = json.loads(
                raw_text,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_nonfinite,
            )
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"invalid_signatures_json:{type(exc).__name__}") from exc
        return cls(payload, _owned_payload=True)

    @property
    def digest(self) -> str:
        return self._digest

    @property
    def stable_digest(self) -> str:
        return self._stable_digest

    def locate_in_elf_bytes(
        self,
        elf_bytes: bytes | bytearray | memoryview,
        targets: tuple[str, ...] = TARGETS,
    ) -> dict[str, Any]:
        """Locate uprobe candidate offsets in a stripped or unstripped ELF ``.so``."""
        if not isinstance(targets, (tuple, list)) or len(targets) > len(TARGETS):
            raise ValueError("invalid_target_list")
        targets = tuple(targets)
        if any(type(t) is not str or t not in TARGETS for t in targets):
            raise ValueError("unknown_target")
        snap, snap_err = _snapshot_elf_bytes(elf_bytes)
        if snap_err is not None or snap is None:
            return {
                "status": snap_err["status"] if snap_err else "invalid",
                "reason": snap_err["reason"] if snap_err else "non_bytes_input",
                "evidence_level": "heuristic_candidate",
                "results": {},
            }
        elf_bytes = snap
        minimum = {
            abi: min((self._range_banks[abi, t][-1][0] for t in targets if self._range_banks[abi, t]),
                     default=MAX_ELF_BYTES + 1)
            for abi in SUPPORTED_ABIS
        }
        layout = _parse_elf_layout(elf_bytes, min_exec_bytes=minimum)
        if layout["status"] != "ok":
            if layout["status"] == "conflicting_exec_mappings":
                elf_sha = layout.get("elf_sha256", "")
                return {
                    "status": "conflicting_exec_mappings",
                    "reason": layout["reason"],
                    "abi": layout.get("abi", ""),
                    "elf_sha256": elf_sha,
                    "signatures_digest": self.digest,
                    "evidence_level": "heuristic_candidate",
                    "results": {
                        t: {
                            "status": "offset_unverified",
                            "reason": layout["reason"],
                            "evidence_level": "heuristic_candidate",
                            "elf_sha256": elf_sha,
                        }
                        for t in targets
                    },
                }
            return {
                "status": layout["status"],
                "reason": layout["reason"],
                "evidence_level": "heuristic_candidate",
                "results": {},
            }

        abi: str = layout["abi"]
        exec_loads: list[dict[str, int]] = layout["exec_loads"]
        ro_ranges: list[tuple[int, int, int]] = layout["ro_ranges"]
        bank = self._payload["abi_banks"][abi]
        elf_view = memoryview(elf_bytes)
        all_exec_views = [
            (seg["file_offset"], seg["elf_va"], seg["file_size"], elf_view[seg["file_offset"] : seg["file_offset"] + seg["file_size"]])
            for seg in exec_loads if seg["file_size"] >= 2
        ]
        seg_views = [sv for sv in all_exec_views if sv[2] >= minimum[abi]]

        # Call-wide bounded work budgets: BOTH total scanned bytes AND pattern unit probes!
        ops_remaining = [MAX_SCAN_OPS]
        branch_cache: dict[tuple[int, str], _BranchIndex] = {}
        prologue_cache: dict[tuple[int, str, int], tuple[bool, int, dict[str, Any]]] = {}
        refs_cache: dict[tuple[Any, ...], set[int]] = {}
        probes_remaining = [MAX_PATTERN_PROBES]
        fallback_remaining = [_MAX_FALLBACK_STEPS]
        scan_bytes_remaining = [MAX_SCAN_BYTES]
        anchor_cache: dict[tuple[int, bytes], tuple[list[int], bool]] = {}
        anchor_charged: set[tuple[int, bytes]] = set()
        seg_lanes4_cache: dict[tuple[int, int], tuple[bytes, bytes, bytes, bytes]] = {}

        # Collect deduplicated string anchors ONCE per call for ARM64 & ARMv7 .rodata xref checks
        # (only when at least one anchor/forbidden string AND at least one .rodata range exist).
        all_anchors: set[str] = set()
        for t in targets:
            all_anchors.update(bank[t].get("string_anchors", []))
            all_anchors.update(bank[t].get("forbidden_strings", []))
        if all_anchors and ro_ranges:
            string_vas, truncated_strings, str_budget_exhausted = _find_string_vas(
                elf_bytes, ro_ranges, sorted(all_anchors), scan_bytes_remaining
            )
        else:
            string_vas, truncated_strings, str_budget_exhausted = {}, set(), False
        byte_budget_exhausted = [str_budget_exhausted]

        allow_bp4 = abi == "arm64-v8a" and bool(self._bp4_groups.get(abi))
        results: dict[str, dict[str, Any]] = {}
        for target in targets:
            results[target] = self._locate_one_target(
                elf_bytes=elf_bytes,
                abi=abi,
                seg_views=seg_views,
                all_exec_views=all_exec_views,
                skipped_ranges=layout.get("short_exec_ranges", 0) + len(exec_loads) - len(seg_views),
                string_vas=string_vas,
                target=target,
                tcfg=bank[target],
                range_banks=self._range_banks[abi, target],
                elf_sha256=layout["elf_sha256"],
                truncated_strings=truncated_strings,
                byte_budget_exhausted=byte_budget_exhausted,
                probes_remaining=probes_remaining,
                fallback_remaining=fallback_remaining,
                scan_bytes_remaining=scan_bytes_remaining,
                anchor_cache=anchor_cache,
                anchor_charged=anchor_charged,
                seg_lanes4_cache=seg_lanes4_cache,
                allow_bp4=allow_bp4,
                ops_remaining=ops_remaining,
                branch_cache=branch_cache,
                prologue_cache=prologue_cache,
                refs_cache=refs_cache,
            )

        return {
            "status": "ok",
            "abi": abi,
            "elf_sha256": layout["elf_sha256"],
            "signatures_digest": self.digest,
            "evidence_level": "heuristic_candidate",
            "results": results,
        }

    def _locate_one_target(
        self,
        *,
        elf_bytes: bytes,
        abi: str,
        seg_views: list[tuple[int, int, int, memoryview]],
        all_exec_views: list[tuple[int, int, int, memoryview]],
        skipped_ranges: int,
        string_vas: dict[str, list[int]],
        target: str,
        tcfg: dict[str, Any],
        range_banks: list[tuple[int, list[tuple[Any, ...]]]],
        elf_sha256: str,
        truncated_strings: set[str],
        byte_budget_exhausted: list[bool],
        probes_remaining: list[int],
        fallback_remaining: list[int],
        scan_bytes_remaining: list[int],
        anchor_cache: dict[tuple[int, bytes], tuple[list[int], bool]],
        anchor_charged: set[tuple[int, bytes]],
        seg_lanes4_cache: dict[tuple[int, int], tuple[bytes, bytes, bytes, bytes]],
        allow_bp4: bool,
        ops_remaining: list[int],
        branch_cache: dict[tuple[int, str], _BranchIndex],
        prologue_cache: dict[tuple[int, str, int], tuple[bool, int, dict[str, Any]]],
        refs_cache: dict[tuple[Any, ...], set[int]],
    ) -> dict[str, Any]:
        if not range_banks:
            return {
                "status": "offset_unverified",
                "reason": "no_signatures_for_abi",
                "evidence_level": "heuristic_candidate",
                "elf_sha256": elf_sha256,
            }
        ops_remaining[0] -= skipped_ranges
        if len(seg_views) * len(range_banks[0][1]) * _SIGNATURE_DISPATCH_COST > ops_remaining[0]:
            # If the range/signature loops alone cannot finish, avoid filling the
            # anchor cache with thousands of entries that cannot produce a result.
            ops_remaining[0] -= len(seg_views)
            required = sum(len(range_banks[0 if size >= range_banks[0][0] else -1][1])
                           for _, _, size, _ in seg_views if size >= range_banks[-1][0])
            if required * _SIGNATURE_DISPATCH_COST + len(seg_views) > ops_remaining[0]:
                ops_remaining[0] = -1
        if byte_budget_exhausted[0] or probes_remaining[0] <= 0 or ops_remaining[0] < 0:
            return {
                "status": "offset_unverified",
                "reason": "scan_budget_exhausted",
                "evidence_level": "heuristic_candidate",
                "elf_sha256": elf_sha256,
            }

        target_anchor_vas: set[int] = set()
        for s in tcfg.get("string_anchors", []):
            target_anchor_vas.update(string_vas.get(s, ()))
        pos_anchors_truncated = any(s in truncated_strings for s in tcfg.get("string_anchors", []))
        forbidden_vas: set[int] = set()
        for s in tcfg.get("forbidden_strings", []):
            forbidden_vas.update(string_vas.get(s, ()))
        caller_label_vas: set[int] = set()
        if target == "ssl_log_secret":
            for s in _SSL_LOG_SECRET_CALLER_LABELS:
                caller_label_vas.update(string_vas.get(s, ()))
        if any(s in truncated_strings for s in tcfg.get("forbidden_strings", [])):
            return {
                "status": "offset_unverified",
                "reason": "forbidden_string_scan_truncated",
                "evidence_level": "heuristic_candidate",
                "elf_sha256": elf_sha256,
            }

        want_v7 = (target_anchor_vas | forbidden_vas) if (abi != "arm64-v8a" and (target_anchor_vas or forbidden_vas)) else None
        want_v7_key = frozenset(want_v7) if want_v7 is not None else None
        req_v7_key = frozenset(target_anchor_vas) if (abi != "arm64-v8a" and target_anchor_vas) else None
        # Candidate map keyed by (physical file offset, elf_va, isa_mode) so distinct VAs NEVER collapse!
        candidates: dict[tuple[int, int, str], dict[str, Any]] = {}
        potential_xref_scores: dict[tuple[int, int, str], float] = {}
        scan_truncated = False
        budget_exhausted = False

        min_sig_bytes = range_banks[-1][0]
        target_thr = float(tcfg["min_score_threshold"])
        has_secondary_sigs = any(len(s[13]) > 1 for s in range_banks[0][1])

        def _fetch_anchor_hits(
            seg_idx_a: int,
            seg_off_a: int,
            seg_sz_a: int,
            anchor_b: bytes,
            step_a: int,
        ) -> tuple[list[int], bool] | None:
            nonlocal budget_exhausted
            cache_k = (seg_idx_a, anchor_b)
            cached_a = anchor_cache.get(cache_k)
            if cached_a is not None:
                return cached_a
            g_idx = self._bp4_anchor_to_grp.get((abi, anchor_b))
            hit_cap = _MAX_ANCHOR_HITS_PER_SIG + 64
            if (
                allow_bp4
                and g_idx is not None
                and step_a == 4
                and 32768 <= seg_sz_a <= 4_194_304
            ):
                if scan_bytes_remaining[0] < seg_sz_a:
                    scan_bytes_remaining[0] = 0
                    byte_budget_exhausted[0] = True
                    budget_exhausted = True
                    return None
                scan_bytes_remaining[0] -= seg_sz_a
                grp, t1, t2, t3, by_w4 = self._bp4_groups[abi][g_idx]
                lanes4 = seg_lanes4_cache.get((seg_off_a, seg_sz_a))
                if lanes4 is None:
                    n_w = seg_sz_a >> 2
                    lim4 = seg_off_a + (n_w << 2)
                    lanes4 = (
                        b"",
                        elf_bytes[seg_off_a + 1 : lim4 : 4],
                        elf_bytes[seg_off_a + 2 : lim4 : 4],
                        elf_bytes[seg_off_a + 3 : lim4 : 4],
                    )
                    seg_lanes4_cache[(seg_off_a, seg_sz_a)] = lanes4
                _b0, b1, b2, b3 = lanes4
                n_w = len(b1)
                mv1 = memoryview(b1.translate(t1))
                mv2 = memoryview(b2.translate(t2))
                mv3 = memoryview(b3.translate(t3))
                n_g = len(grp)
                g_hits: list[list[int]] = [[] for _ in range(n_g)]
                g_ov: list[bool] = [False] * n_g
                g_lens = tuple(len(ab) for ab in grp)
                from_b = int.from_bytes
                nz_tbl = _NZ_TO_80
                gi = 0
                while gi < n_w:
                    gend = min(n_w, gi + 8192)
                    v3 = from_b(mv3[gi:gend], "little")
                    if v3:
                        v32 = v3 & from_b(mv2[gi:gend], "little")
                        if v32:
                            mv = v32 & from_b(mv1[gi:gend], "little")
                            if mv:
                                n_b = (mv.bit_length() + 7) >> 3
                                nz = mv.to_bytes(n_b, "little").translate(nz_tbl)
                                find_nz = nz.find
                                p = find_nz(b"\x80")
                                while p != -1:
                                    pos = (gi + p) << 2
                                    idxs = by_w4.get(elf_bytes[seg_off_a + pos : seg_off_a + pos + 4])
                                    if idxs is not None:
                                        for bi in idxs:
                                            if not g_ov[bi]:
                                                alen = g_lens[bi]
                                                if alen == 4 or (
                                                    pos + alen <= seg_sz_a
                                                    and elf_bytes[seg_off_a + pos : seg_off_a + pos + alen] == grp[bi]
                                                ):
                                                    hl = g_hits[bi]
                                                    if len(hl) >= hit_cap:
                                                        g_ov[bi] = True
                                                    else:
                                                        hl.append(pos)
                                    p = find_nz(b"\x80", p + 1)
                    gi = gend
                for bi, ab in enumerate(grp):
                    anchor_cache[(seg_idx_a, ab)] = (g_hits[bi], g_ov[bi])
                    anchor_charged.add((seg_idx_a, ab))
                return anchor_cache[cache_k]

            if cache_k not in anchor_charged:
                if scan_bytes_remaining[0] < seg_sz_a:
                    scan_bytes_remaining[0] = 0
                    byte_budget_exhausted[0] = True
                    budget_exhausted = True
                    return None
                scan_bytes_remaining[0] -= seg_sz_a
                anchor_charged.add(cache_k)

            abs_end = seg_off_a + seg_sz_a
            s_pos = seg_off_a
            rel_hits_f: list[int] = []
            overflow_f = False
            while s_pos < abs_end:
                h = elf_bytes.find(anchor_b, s_pos, abs_end)
                if h < 0:
                    break
                if len(rel_hits_f) >= hit_cap:
                    overflow_f = True
                    break
                rel_hits_f.append(h - seg_off_a)
                s_pos = h + 1
            cached_f = (rel_hits_f, overflow_f)
            anchor_cache[cache_k] = cached_f
            return cached_f

        for pass_idx in (0, 1):
            if pass_idx == 1:
                if budget_exhausted or scan_truncated or not has_secondary_sigs:
                    break
                if sum(1 for c in candidates.values() if c["score"] >= target_thr) >= 2:
                    break
                if len(seg_views) > 8:
                    scan_truncated = True
                    break
            for seg_idx, (seg_off, seg_va, seg_sz, seg_mv) in enumerate(seg_views):
                if pass_idx == 0:
                    ops_remaining[0] -= 1
                    if ops_remaining[0] < 0:
                        budget_exhausted = True
                        break
                if seg_sz < min_sig_bytes:
                    continue
                compiled_sigs = range_banks[0 if seg_sz >= range_banks[0][0] else -1][1]
                if pass_idx == 1 and len(compiled_sigs) > 48:
                    scan_truncated = True
                    break
                if pass_idx == 0:
                    ops_remaining[0] -= len(compiled_sigs) * _SIGNATURE_DISPATCH_COST
                    if ops_remaining[0] < 0:
                        budget_exhausted = True
                        break
                    # A complete search must charge each distinct uncached anchor at least once.
                    # Abstain immediately if even this lower bound exceeds the remaining budget.
                    if seg_sz and len(compiled_sigs) > scan_bytes_remaining[0] // seg_sz:
                        ops_remaining[0] -= len(compiled_sigs) * _SIGNATURE_DISPATCH_COST
                        if ops_remaining[0] < 0:
                            budget_exhausted = True
                            break
                        needed = {
                            anchor for _, _, _, _, _, _, _, length, anchor, _, _, _, _, _ in compiled_sigs
                            if length <= seg_sz and anchor is not None and (seg_idx, anchor) not in anchor_charged
                        }
                        if len(needed) * seg_sz > scan_bytes_remaining[0]:
                            budget_exhausted = True
                            byte_budget_exhausted[0] = True
                            break
                for (
                    sig_id,
                    isa_mode,
                    pat,
                    min_ratio,
                    stack_bounds,
                    sig_weight,
                    step,
                    pat_byte_len,
                    anchor_bytes,
                    anchor_rel,
                    req_anchor_span,
                    callee_sigs,
                    require_xref,
                    anchor_spans,
                ) in compiled_sigs:
                    if seg_sz < pat_byte_len:
                        continue
                    if require_xref and target != "ssl_log_secret" and not target_anchor_vas and not pos_anchors_truncated:
                        continue
                    if pass_idx == 1 and len(anchor_spans) <= 1:
                        continue
                    last_cand_off = seg_sz - pat_byte_len
                    pat_units = len(pat)

                    def _evaluate_offset(off: int, active_req_span: tuple[int, int] | None = None) -> None:
                        nonlocal scan_truncated, budget_exhausted
                        if probes_remaining[0] <= 0:
                            budget_exhausted = True
                            return
                        probes_remaining[0] -= pat_units
                        if probes_remaining[0] < 0:
                            budget_exhausted = True
                            return

                        eva = seg_va + off
                        insn_file_off = seg_off + off
                        if (
                            eva % step != 0
                            or insn_file_off % step != 0
                            or insn_file_off < seg_off
                            or insn_file_off + pat_byte_len > seg_off + seg_sz
                            or insn_file_off + pat_byte_len > len(elf_bytes)
                        ):
                            return

                        matched_u, total_u = _match_masked_pattern_counts(
                            seg_mv,
                            off,
                            pat,
                            abi,
                            isa_mode,
                            require_anchor=True,
                            required_span=active_req_span if active_req_span is not None else req_anchor_span,
                            min_ratio=min_ratio,
                        )
                        if total_u == 0:
                            return
                        ratio = matched_u / total_u
                        if ratio < min_ratio:
                            return

                        callee_bonus = 0.0
                        verified_callees: list[tuple[int, str]] = []
                        if callee_sigs:
                            c_cost = sum(len(cs[2]) for cs in callee_sigs) + 8
                            probes_remaining[0] -= c_cost
                            if probes_remaining[0] < 0:
                                budget_exhausted = True
                                return
                            calls = _extract_direct_intra_seg_calls(
                                seg_mv, off, abi, isa_mode, max_insns=36, max_calls=6
                            )
                            seen_callees: set[tuple[int, str]] = set()
                            for call_ord, c_isa, c_pat, c_mmr, c_byte_len in callee_sigs:
                                if call_ord >= len(calls):
                                    return
                                tgt_off, tgt_isa = calls[call_ord]
                                if (
                                    tgt_off < 0
                                    or tgt_off + c_byte_len > seg_sz
                                    or tgt_off == off
                                    or tgt_isa != c_isa
                                ):
                                    return
                                cm, cn = _match_masked_pattern_counts(
                                    seg_mv,
                                    tgt_off,
                                    c_pat,
                                    abi,
                                    c_isa,
                                    require_anchor=False,
                                    min_ratio=c_mmr,
                                )
                                if cn == 0 or (cm / cn) < c_mmr:
                                    return
                                if (tgt_off, tgt_isa) not in seen_callees:
                                    seen_callees.add((tgt_off, tgt_isa))
                                    verified_callees.append((tgt_off, tgt_isa))
                            callee_bonus = 0.10

                        def _check_xref() -> tuple[float, bool] | None:
                            nonlocal budget_exhausted
                            xb = 0.0
                            fhit = False
                            if target_anchor_vas or forbidden_vas or require_xref:
                                probes_remaining[0] -= 16 * (1 + len(verified_callees))
                                if probes_remaining[0] < 0:
                                    budget_exhausted = True
                                    return None
                                use_req_v7 = target_anchor_vas if (abi != "arm64-v8a" and require_xref and target != "ssl_log_secret" and target_anchor_vas and not verified_callees) else None
                                r_key: tuple[Any, ...] = (
                                    (seg_idx, isa_mode, off)
                                    if abi == "arm64-v8a"
                                    else (seg_idx, isa_mode, off, req_v7_key if use_req_v7 is not None else want_v7_key)
                                )
                                cand_refs = refs_cache.get(r_key)
                                if cand_refs is None:
                                    if abi == "arm64-v8a":
                                        cand_refs = _arm64_resolve_adrp_add_targets(
                                            seg_mv[off : min(seg_sz, off + 1024)], eva
                                        )
                                    else:
                                        cand_refs = _armv7_resolve_pc_targets(
                                            seg_mv, off, seg_va, isa_mode, max_scan_bytes=1024, want_vas=want_v7, req_vas=use_req_v7
                                        )
                                    refs_cache[r_key] = cand_refs
                                callee_refs: set[int] = set()
                                for cal_off, cal_isa in verified_callees:
                                    cr_key: tuple[Any, ...] = (seg_idx, cal_isa, cal_off) if abi == "arm64-v8a" else (seg_idx, cal_isa, cal_off, want_v7_key)
                                    cr_set = refs_cache.get(cr_key)
                                    if cr_set is None:
                                        if abi == "arm64-v8a":
                                            cr_set = _arm64_resolve_adrp_add_targets(
                                                seg_mv[cal_off : min(seg_sz, cal_off + 1024)],
                                                seg_va + cal_off,
                                            )
                                        else:
                                            cr_set = _armv7_resolve_pc_targets(
                                                seg_mv, cal_off, seg_va, cal_isa, max_scan_bytes=1024, want_vas=want_v7
                                            )
                                        refs_cache[cr_key] = cr_set
                                    callee_refs.update(cr_set)
                                if cand_refs & forbidden_vas:
                                    fhit = True
                                if (cand_refs | callee_refs) & target_anchor_vas:
                                    xb = 0.25
                            return xb, fhit

                        xref_bonus = 0.0
                        forbidden_hit = False
                        xref_checked = False
                        if require_xref and target != "ssl_log_secret":
                            xr_res = _check_xref()
                            if xr_res is None:
                                return
                            xref_bonus, forbidden_hit = xr_res
                            xref_checked = True
                            if forbidden_hit or xref_bonus <= 0.0:
                                return

                        probes_remaining[0] -= 16  # Prologue, stack and boundary inspection.
                        if probes_remaining[0] < 0:
                            budget_exhausted = True
                            return
                        if len(all_exec_views) == 1:
                            index_key = (seg_idx, isa_mode)
                            if index_key not in branch_cache:
                                ops_remaining[0] -= seg_sz // step
                                if ops_remaining[0] < 0 or scan_bytes_remaining[0] < seg_sz:
                                    byte_budget_exhausted[0] = True
                                    budget_exhausted = True
                                    return
                                scan_bytes_remaining[0] -= seg_sz
                                branch_cache[index_key] = _direct_branch_index(
                                    seg_mv, isa_mode, seg_va, lazy=True, raw_buf=elf_bytes,
                                    seg_off=seg_off, seg_sz=seg_sz, budget=ops_remaining,
                                    pre_lanes=seg_lanes4_cache.get((seg_off, seg_sz)),
                                )
                            active_branch_index: _BranchIndex = branch_cache[index_key]
                        else:
                            exec_va_bounds = (
                                min(v[1] for v in all_exec_views),
                                max(v[1] + v[2] for v in all_exec_views),
                            )
                            branch_views: list[tuple[int, Any]] = []
                            call_views: list[tuple[int, Any]] = []
                            for o_idx, (o_off, o_va, o_sz, o_mv) in enumerate(all_exec_views):
                                o_key = (o_idx, isa_mode)
                                if o_key not in branch_cache:
                                    ops_remaining[0] -= o_sz // step
                                    if ops_remaining[0] < 0 or scan_bytes_remaining[0] < o_sz:
                                        byte_budget_exhausted[0] = True
                                        budget_exhausted = True
                                        return
                                    scan_bytes_remaining[0] -= o_sz
                                    branch_cache[o_key] = _direct_branch_index(
                                        o_mv, isa_mode, o_va, lazy=True, raw_buf=elf_bytes,
                                        seg_off=o_off, seg_sz=o_sz, budget=ops_remaining, cross_seg=True,
                                        pre_lanes=seg_lanes4_cache.get((o_off, o_sz)),
                                        va_bounds=exec_va_bounds,
                                    )
                                ob, oc = branch_cache[o_key]
                                branch_views.append((o_va, ob))
                                call_views.append((o_va, oc))
                            active_branch_index = (
                                _MultiSegmentBranchMembership(seg_va, branch_views),
                                _MultiSegmentBranchMembership(seg_va, call_views),
                            )
                        p_cache_key = (seg_idx, isa_mode, off)
                        cached_pro = prologue_cache.get(p_cache_key)
                        if cached_pro is not None:
                            ok_base, stack_b, smeta = cached_pro
                            ok_struct = ok_base and (stack_bounds[0] <= stack_b <= stack_bounds[1])
                        else:
                            try:
                                ok_base, stack_b, smeta = _verify_prologue_and_stack(
                                    seg_mv, off, abi, isa_mode, [0, 1 << 30], min_window_bytes=4,
                                    branch_index=active_branch_index, probes_remaining=probes_remaining,
                                    seg_va=seg_va, exec_views=all_exec_views,
                                )
                            except _ScanBudgetExhausted:
                                budget_exhausted = True
                                return
                            prologue_cache[p_cache_key] = (ok_base, stack_b, smeta)
                            ok_struct = ok_base and (stack_bounds[0] <= stack_b <= stack_bounds[1])
                        if not ok_struct:
                            return
                        if not xref_checked:
                            xr_res = _check_xref()
                            if xr_res is None:
                                return
                            xref_bonus, forbidden_hit = xr_res
                            if forbidden_hit:
                                return
                        if require_xref and xref_bonus <= 0.0:
                            return

                        score = ratio * sig_weight + xref_bonus + callee_bonus
                        pot_score = score if xref_bonus > 0.0 else (ratio * sig_weight + 0.25 + callee_bonus)
                        if not math.isfinite(score) or not math.isfinite(pot_score):
                            return
                        key = (insn_file_off, eva, isa_mode)
                        if key not in potential_xref_scores or pot_score > potential_xref_scores[key]:
                            potential_xref_scores[key] = pot_score
                        prev = candidates.get(key)
                        if prev is not None:
                            prev_m = prev["matched_units"]
                            prev_n = prev["total_units"]
                            # Exact integer cross-multiplication for best pattern fidelity
                            if matched_u * prev_n > prev_m * total_u:
                                best_m, best_n, max_ratio = matched_u, total_u, ratio
                            else:
                                best_m, best_n, max_ratio = prev_m, prev_n, prev["max_pattern_ratio"]
                        else:
                            best_m, best_n, max_ratio = matched_u, total_u, ratio

                        if prev is not None and score <= prev["score"]:
                            prev["matched_units"] = best_m
                            prev["total_units"] = best_n
                            prev["max_pattern_ratio"] = max_ratio
                            prev["pattern_match_ratio"] = max_ratio
                        else:
                            thumb_vaddr = (eva | 1) if (abi == "armeabi-v7a" and isa_mode == "thumb") else eva
                            candidates[key] = {
                                "elf_va": eva,
                                "insn_file_offset": insn_file_off,
                                "uprobe_register_offset": insn_file_off,
                                "thumb_interwork_vaddr": thumb_vaddr,
                                "isa_mode": isa_mode,
                                "score": score,
                                "matched_units": best_m,
                                "total_units": best_n,
                                "pattern_match_ratio": max_ratio,
                                "max_pattern_ratio": max_ratio,
                                "xref_corroborated": xref_bonus > 0.0,
                                "callee_corroborated": callee_bonus > 0.0,
                                "boundary_ok": smeta["boundary_ok"],
                                "stack_bytes": stack_b,
                                "matched_signature_id": sig_id,
                            }
                        if len(candidates) >= _MAX_SCAN_CANDIDATES:
                            scan_truncated = True

                    if pass_idx == 1:
                        for sec_anchor, sec_rel, sec_req_span in anchor_spans[1:]:
                            sec_cached = _fetch_anchor_hits(seg_idx, seg_off, seg_sz, sec_anchor, step)
                            if sec_cached is None:
                                break
                            rel_hits_s, overflow_s = sec_cached
                            max_hit_rel_s = last_cand_off + sec_rel
                            first_s = bisect_left(rel_hits_s, sec_rel)
                            stop_s = bisect_right(rel_hits_s, max_hit_rel_s)
                            if (
                                stop_s - first_s > _MAX_ANCHOR_HITS_PER_SIG
                                or (overflow_s and rel_hits_s[-1] <= max_hit_rel_s)
                            ):
                                scan_truncated = True
                                break
                            for hit_idx in range(first_s, stop_s):
                                cand_off = rel_hits_s[hit_idx] - sec_rel
                                if cand_off % step == 0:
                                    _evaluate_offset(cand_off, sec_req_span)
                                    if scan_truncated or budget_exhausted:
                                        break
                            if scan_truncated or budget_exhausted:
                                break
                    elif anchor_bytes is not None:
                        cached = _fetch_anchor_hits(seg_idx, seg_off, seg_sz, anchor_bytes, step)
                        if cached is None:
                            break
                        rel_hits, overflow = cached
                        max_hit_rel = last_cand_off + anchor_rel
                        first = bisect_left(rel_hits, anchor_rel)
                        stop = bisect_right(rel_hits, max_hit_rel)
                        if stop - first > _MAX_ANCHOR_HITS_PER_SIG or (overflow and rel_hits[-1] <= max_hit_rel):
                            scan_truncated = True
                            break
                        for hit_idx in range(first, stop):
                            cand_off = rel_hits[hit_idx] - anchor_rel
                            if cand_off % step == 0:
                                _evaluate_offset(cand_off)
                                if scan_truncated or budget_exhausted:
                                    break
                    else:
                        # Strictly budgeted no-anchor fallback (charges BOTH scan_bytes_remaining and probes_remaining)
                        val0, mask0, w0_sz = pat[0]
                        is_thumb_w4 = w0_sz == 4 and abi == "armeabi-v7a" and isa_mode == "thumb"
                        hits_seen = 0
                        total_steps = (last_cand_off // step) + 1
                        if total_steps > min(probes_remaining[0], fallback_remaining[0]) or seg_sz > scan_bytes_remaining[0]:
                            probes_remaining[0] = 0
                            scan_bytes_remaining[0] = 0
                            byte_budget_exhausted[0] = True
                            budget_exhausted = True
                            break
                        scan_bytes_remaining[0] -= seg_sz
                        fallback_remaining[0] -= total_steps
                        for off in range(0, last_cand_off + 1, step):
                            if probes_remaining[0] <= 0:
                                budget_exhausted = True
                                break
                            probes_remaining[0] -= 1
                            if w0_sz == 4:
                                if is_thumb_w4:
                                    h1, h2 = struct.unpack_from("<HH", seg_mv, off)
                                    raw0 = (h1 << 16) | h2
                                else:
                                    raw0 = struct.unpack_from("<I", seg_mv, off)[0]
                            else:
                                raw0 = struct.unpack_from("<H", seg_mv, off)[0]
                            if (raw0 & mask0) == val0:
                                hits_seen += 1
                                if hits_seen > _MAX_ANCHOR_HITS_PER_SIG:
                                    scan_truncated = True
                                    break
                                _evaluate_offset(off)
                                if scan_truncated or budget_exhausted:
                                    break
                    if scan_truncated or budget_exhausted:
                        break
                if scan_truncated or budget_exhausted:
                    break

        if budget_exhausted:
            return {
                "status": "offset_unverified",
                "reason": "scan_budget_exhausted",
                "evidence_level": "heuristic_candidate",
                "elf_sha256": elf_sha256,
                "candidate_count": len(candidates),
            }

        if scan_truncated:
            return {
                "status": "offset_unverified",
                "reason": "candidate_scan_truncated_ambiguous",
                "evidence_level": "heuristic_candidate",
                "elf_sha256": elf_sha256,
                "candidate_count": len(candidates),
            }

        if not candidates:
            return {
                "status": "offset_unverified",
                "reason": "no_matching_verified_anchor",
                "evidence_level": "heuristic_candidate",
                "elf_sha256": elf_sha256,
            }

        # Guard against any conflicting VAs sharing the same (file_offset, isa_mode) before ranking
        seen_file_va: dict[tuple[int, str], int] = {}
        for foff_k, eva_k, isa_k in candidates:
            prev_va = seen_file_va.get((foff_k, isa_k))
            if prev_va is not None and prev_va != eva_k:
                return {
                    "status": "offset_unverified",
                    "reason": "conflicting_exec_mappings",
                    "evidence_level": "heuristic_candidate",
                    "elf_sha256": elf_sha256,
                    "candidate_count": len(candidates),
                }
            seen_file_va[(foff_k, isa_k)] = eva_k

        # On ambiguous short ssl_log_secret candidates (>= 2 candidates), disambiguate via caller TLS keylog label xrefs!
        if target == "ssl_log_secret" and len(candidates) >= 2 and caller_label_vas:
            for c_key, cand in candidates.items():
                if cand.get("xref_corroborated"):
                    continue
                c_foff, c_va, c_isa = c_key
                c_step = 4 if (abi == "arm64-v8a" or c_isa == "arm") else 2
                for s_i, (s_off, s_va, s_sz, s_mv) in enumerate(all_exec_views):
                    if s_off <= c_foff < s_off + s_sz:
                        c_rel = c_foff - s_off
                        b_entry = branch_cache.get((s_i, c_isa))
                        if b_entry is not None and isinstance(b_entry[1], _LazyBranchMembership):
                            try:
                                c_sites = b_entry[1]._lookup.find_call_sites(c_rel, max_sites=8)
                            except _ScanBudgetExhausted:
                                c_sites = []
                            for cp in c_sites:
                                w_lo = max(0, (cp - 256) - ((cp - 256) % c_step))
                                w_hi = min(s_sz, cp + 16)
                                if abi == "arm64-v8a":
                                    c_refs = _arm64_resolve_adrp_add_targets(s_mv[w_lo:w_hi], s_va + w_lo)
                                else:
                                    c_refs = _armv7_resolve_pc_targets(s_mv, w_lo, s_va, c_isa, max_scan_bytes=w_hi - w_lo)
                                if c_refs & caller_label_vas:
                                    cand["score"] += 0.25
                                    cand["xref_corroborated"] = True
                                    break
                        break

        ranked = sorted(
            candidates.values(),
            key=lambda c: (-c["score"], c["insn_file_offset"], c["elf_va"], c["isa_mode"]),
        )
        top1 = ranked[0]
        thr = float(tcfg["min_score_threshold"])
        margin = float(tcfg["min_ambiguity_margin"])

        if not math.isfinite(top1["score"]) or top1["score"] < thr:
            if pos_anchors_truncated and any(
                not c["xref_corroborated"]
                and potential_xref_scores[(c["insn_file_offset"], c["elf_va"], c["isa_mode"])] >= thr
                for c in ranked
            ):
                return {
                    "status": "offset_unverified",
                    "reason": "string_anchor_truncated_ambiguous",
                    "evidence_level": "heuristic_candidate",
                    "elf_sha256": elf_sha256,
                    "candidate_count": len(ranked),
                    "best_score": top1["score"],
                    "threshold": thr,
                }
            return {
                "status": "offset_unverified",
                "reason": "below_precision_threshold",
                "evidence_level": "heuristic_candidate",
                "elf_sha256": elf_sha256,
                "best_score": top1["score"],
                "threshold": thr,
            }
        # Strict uniqueness gate across ALL candidates (exact integer cross-multiplied fidelity tie check,
        # scoped so an uncorroborated false neighbor does not tie a verified xref/callee candidate!):
        eligible_count = sum(1 for c in ranked if c["score"] >= thr)
        t1_m, t1_n = top1["matched_units"], top1["total_units"]
        t1_xref = bool(top1.get("xref_corroborated"))
        t1_cal = bool(top1.get("callee_corroborated"))
        has_equal_or_better_fidelity = any(
            (c["matched_units"] * t1_n) >= (t1_m * c["total_units"])
            and (not t1_xref or bool(c.get("xref_corroborated")))
            and (not t1_cal or bool(c.get("callee_corroborated")))
            for c in ranked[1:]
        )
        if len(ranked) >= 2 and (
            eligible_count >= 2
            or not math.isfinite(ranked[1]["score"])
            or (top1["score"] - ranked[1]["score"]) < margin
            or has_equal_or_better_fidelity
        ):
            return {
                "status": "offset_unverified",
                "reason": "ambiguous_multiple_candidates",
                "evidence_level": "heuristic_candidate",
                "elf_sha256": elf_sha256,
                "candidate_count": len(ranked),
                "eligible_count": eligible_count,
                "top2_scores": [top1["score"], ranked[1]["score"]],
            }
        if pos_anchors_truncated and len(ranked) >= 2:
            if any(
                not c["xref_corroborated"]
                and (
                    (pot := potential_xref_scores[(c["insn_file_offset"], c["elf_va"], c["isa_mode"])]) >= thr
                    or (top1["score"] - pot) < margin
                )
                for c in ranked[1:]
            ):
                return {
                    "status": "offset_unverified",
                    "reason": "string_anchor_truncated_ambiguous",
                    "evidence_level": "heuristic_candidate",
                    "elf_sha256": elf_sha256,
                    "candidate_count": len(ranked),
                    "eligible_count": eligible_count,
                    "top2_scores": [top1["score"], ranked[1]["score"]],
                }

        return {
            "status": "verified_candidate",
            "evidence_level": "heuristic_candidate",
            "elf_sha256": elf_sha256,
            "abi": abi,
            "target": target,
            "candidate_count": len(ranked),
            "eligible_count": eligible_count,
            "runner_up_score": ranked[1]["score"] if len(ranked) >= 2 else None,
            "min_score_threshold": thr,
            "min_ambiguity_margin": margin,
            **top1,
        }
