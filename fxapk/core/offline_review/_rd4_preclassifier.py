"""Static model kernel extracted from the validated R&D deliverable."""
from __future__ import annotations

from functools import lru_cache as _cache
from importlib.resources import files as _resources
from hashlib import sha256 as _sha256
from json import loads as _json_loads

import base64

import hashlib

import json

import math

import re

import sys

import zlib

from collections import Counter

from fractions import Fraction

from typing import Any

SCHEMA_VERSION = 'fxapk.ciphertext_preclassifier.v1'

STABLE_DIGEST_NAMESPACE = 'fxapk.ciphertext_preclassifier.v1'

MAX_BLOB_BYTES = 5 * 1024 * 1024

_HEAD_WINDOW = 4096

_MAX_TREES_PER_CLASS = 128

_MAX_TREE_NODES = 512

_MAX_TREE_DEPTH = 16

_MAX_ABS_LOGIT = 1000000

_STREAM_CHUNK_BYTES = 65536

_ALLOWED_CODECS = frozenset({'gzip', 'zlib', 'raw_deflate'})

BLOB_CLASSES: tuple[str, ...] = ('plaintext_json', 'gzip_wrapped', 'zlib_or_deflate', 'base64_cipher', 'urlsafe_b64_cipher', 'hex_cipher', 'raw_aes_cbc_ecb', 'raw_aes_gcm_or_random')

PEEL_ORDER_BY_CLASS: dict[str, list[str]] = {'plaintext_json': ['json_parse', 'json_envelope_extract'], 'gzip_wrapped': ['gzip_bounded_inflate', 'json_parse', 'cipher_try_from_slice'], 'zlib_or_deflate': ['zlib_bounded_inflate', 'raw_deflate_bounded_inflate', 'json_parse'], 'base64_cipher': ['base64_std_decode', 'gzip_bounded_inflate', 'aes_cbc_ecb_from_slice', 'aes_gcm_from_slice'], 'urlsafe_b64_cipher': ['base64_urlsafe_decode', 'gzip_bounded_inflate', 'aes_gcm_from_slice', 'aes_cbc_ecb_from_slice'], 'hex_cipher': ['hex_decode', 'aes_cbc_ecb_from_slice', 'aes_gcm_from_slice', 'gzip_bounded_inflate'], 'raw_aes_cbc_ecb': ['aes_cbc_from_slice', 'aes_ecb_from_slice', 'aes_gcm_from_slice'], 'raw_aes_gcm_or_random': ['aes_gcm_from_slice', 'aes_cbc_from_slice', 'abstain_if_unverified']}

BLOB_FEATURE_NAMES: tuple[str, ...] = ('has_gzip_magic', 'has_zlib_magic', 'starts_with_json_brace', 'has_json_envelope_keys', 'is_strict_b64_std', 'is_strict_b64_url', 'is_strict_hex', 'has_whitespace_wrapping', 'log1p_total_len', 'len_mod16_eq0', 'len_mod4_eq0', 'len_mod2_eq0', 'len_ge28_non_mod16', 'len_ge32_mod16', 'head_window_entropy_norm', 'head16_entropy_norm', 'tail16_entropy_norm', 'body_minus_head_entropy', 'printable_ascii_ratio', 'alnum_ratio', 'hex_char_ratio', 'b64_std_char_ratio', 'b64_url_char_ratio', 'zero_byte_ratio', 'high_bit_byte_ratio', 'chi2_uniform_norm', 'b64_decoded_has_gzip_or_zlib', 'b64_decoded_len_mod16', 'b64_decoded_entropy_norm', 'hex_decoded_len_mod16', 'hex_decoded_entropy_norm', 'raw_deflate_probe_ok')

_ASCII_WS_BYTES = b' \t\n\r\x0b\x0c'

_HEX_ALPHA = b'0123456789abcdefABCDEF'

_B64_STD_ALPHA = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'

_B64_URL_ALPHA = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'

_HEX64_LOWER_RE = re.compile('^[0-9a-f]{64}$')

_ENVELOPE_RE = re.compile(b'"(?:data|payload|cipher|ciphertext|enc|content|iv|nonce|sign|timestamp)"\\s*:')

def _clone_bounded_json(obj: Any, *, max_depth: int=12, max_nodes: int=250000, max_str_bytes: int=524288) -> Any:
    """Copy exact JSON primitives while blocking cycles, shared-container DAGs, and oversized inputs."""
    active: set[int] = set()
    nodes = 1
    str_bytes = 0

    def account_str(s: str) -> None:
        nonlocal str_bytes
        if str_bytes + len(s) > max_str_bytes:
            raise ValueError('canonical_json_budget_exceeded')
        str_bytes += len(s.encode('utf-8', errors='surrogatepass'))
        if str_bytes > max_str_bytes:
            raise ValueError('canonical_json_budget_exceeded')

    def clone(cur: Any, depth: int) -> Any:
        nonlocal nodes
        if depth > max_depth:
            raise ValueError('canonical_json_budget_exceeded')
        tc = type(cur)
        if cur is None or tc is bool or tc is int:
            return cur
        if tc is float:
            if not math.isfinite(cur) or not -sys.float_info.max <= cur <= sys.float_info.max:
                raise ValueError('nonfinite_json_constant:float')
            return cur
        if tc is str:
            account_str(cur)
            return cur
        if tc is list:
            cid = id(cur)
            if cid in active or nodes + len(cur) > max_nodes:
                raise ValueError('canonical_json_budget_exceeded')
            if depth + 1 > max_depth and cur:
                raise ValueError('canonical_json_budget_exceeded')
            nodes += len(cur)
            active.add(cid)
            try:
                return [clone(item, depth + 1) for item in cur]
            finally:
                active.remove(cid)
        if tc is dict:
            cid = id(cur)
            if cid in active or nodes + len(cur) > max_nodes:
                raise ValueError('canonical_json_budget_exceeded')
            if depth + 1 > max_depth and cur:
                raise ValueError('canonical_json_budget_exceeded')
            nodes += len(cur)
            active.add(cid)
            try:
                out_d: dict[str, Any] = {}
                for k, v in cur.items():
                    if type(k) is not str:
                        raise ValueError('canonical_json_nonstring_key')
                    account_str(k)
                    out_d[k] = clone(v, depth + 1)
                return out_d
            finally:
                active.remove(cid)
        raise ValueError(f'canonical_json_unsupported_type:{tc.__name__}')
    return clone(obj, 0)

def _strip_digest_fields(payload: dict[str, Any]) -> dict[str, Any]:
    if type(payload) is not dict:
        raise ValueError('payload_must_be_dict')
    if len(payload) > 64:
        raise ValueError('canonical_json_budget_exceeded')
    return {k: v for k, v in payload.items() if k not in ('canonical_payload_sha256', 'fxapk_stable_digest')}

def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    clean = _clone_bounded_json(payload)
    return json.dumps(clean, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')

def canonical_json_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(_strip_digest_fields(payload))).hexdigest()

def fxapk_stable_digest(payload: dict[str, Any], namespace: str=STABLE_DIGEST_NAMESPACE) -> str:
    d = hashlib.sha256()
    d.update(namespace.encode('utf-8'))
    d.update(b'\x00')
    d.update(_canonical_bytes(_strip_digest_fields(payload)))
    return d.hexdigest()

def _finite_number(value: Any) -> bool:
    return type(value) in (int, float) and -sys.float_info.max <= value <= sys.float_info.max

def _validate_flat_tree(tree: dict[str, Any], n_features: int) -> float:
    if type(tree) is not dict:
        raise ValueError('tree_not_object')
    f = tree.get('f')
    t = tree.get('t')
    l_arr = tree.get('l')
    r_arr = tree.get('r')
    v = tree.get('v')
    if type(f) is not list or type(t) is not list or type(l_arr) is not list or type(r_arr) is not list or type(v) is not list:
        raise ValueError('tree_arrays_missing')
    n = len(f)
    if n < 1 or n > _MAX_TREE_NODES or (not len(t) == len(l_arr) == len(r_arr) == len(v) == n):
        raise ValueError('tree_array_length_mismatch')
    visited_nodes: set[int] = {0}
    max_abs_leaf = 0.0
    for idx in range(n):
        fi = f[idx]
        tv = t[idx]
        li = l_arr[idx]
        ri = r_arr[idx]
        lv = v[idx]
        if type(fi) is not int or fi < -1 or fi >= n_features:
            raise ValueError(f'invalid_feature_idx:{idx}')
        if not _finite_number(tv):
            raise ValueError('nonfinite_threshold')
        if not _finite_number(lv):
            raise ValueError('nonfinite_leaf')
        if type(li) is not int or type(ri) is not int:
            raise ValueError('invalid_child_index_type')
        if fi != -1:
            if not idx < li < n or not idx < ri < n:
                raise ValueError('tree_topology_invalid')
            for child in (li, ri):
                if child in visited_nodes:
                    raise ValueError('tree_shared_child_dag_rejected')
                visited_nodes.add(child)
        else:
            if li != -1 or ri != -1:
                raise ValueError('tree_leaf_children_invalid')
            max_abs_leaf = max(max_abs_leaf, abs(lv))
    if len(visited_nodes) != n:
        raise ValueError('tree_unreachable_node')
    stack = [(0, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > _MAX_TREE_DEPTH:
            raise ValueError('tree_depth_exceeded')
        if f[node] != -1:
            stack.append((l_arr[node], depth + 1))
            stack.append((r_arr[node], depth + 1))
    return max_abs_leaf

def validate_preclassifier_payload(payload: dict[str, Any]) -> dict[str, Any]:
    if type(payload) is not dict:
        raise ValueError('preclassifier_root_not_object')
    if len(payload) > 64 or any((type(k) is not str or len(k) > 128 for k in payload)):
        raise ValueError('preclassifier_root_invalid_keys')
    sv = payload.get('schema_version')
    if type(sv) is not str or sv != SCHEMA_VERSION:
        raise ValueError('unexpected_schema_version')
    cls_raw = payload.get('classes')
    if type(cls_raw) is not list or len(cls_raw) != len(BLOB_CLASSES) or any((type(x) is not str for x in cls_raw)) or (tuple(cls_raw) != BLOB_CLASSES):
        raise ValueError('classes_mismatch')
    fn_raw = payload.get('feature_names')
    if type(fn_raw) is not list or len(fn_raw) != len(BLOB_FEATURE_NAMES) or any((type(x) is not str for x in fn_raw)) or (tuple(fn_raw) != BLOB_FEATURE_NAMES):
        raise ValueError('feature_names_mismatch')
    base = payload.get('base_scores')
    if type(base) is not list or len(base) != len(BLOB_CLASSES):
        raise ValueError('invalid_base_scores')
    for b in base:
        if not _finite_number(b):
            raise ValueError('nonfinite_base_score')
    tbc = payload.get('trees_by_class')
    if type(tbc) is not list or len(tbc) != len(BLOB_CLASSES):
        raise ValueError('invalid_trees_by_class')
    for base_score, cls_trees in zip(base, tbc):
        if type(cls_trees) is not list or not 1 <= len(cls_trees) <= _MAX_TREES_PER_CLASS:
            raise ValueError('invalid_class_tree_count')
        bounds = [abs(base_score)]
        bounds.extend((_validate_flat_tree(tr, len(BLOB_FEATURE_NAMES)) for tr in cls_trees))
        if max(bounds) > _MAX_ABS_LOGIT:
            raise ValueError('class_logit_bound_exceeded')
        total = math.fsum(bounds)
        if total > _MAX_ABS_LOGIT or (total == _MAX_ABS_LOGIT and sum(map(Fraction, bounds)) > _MAX_ABS_LOGIT):
            raise ValueError('class_logit_bound_exceeded')
    sha = payload.get('canonical_payload_sha256')
    sd = payload.get('fxapk_stable_digest')
    if type(sha) is not str or _HEX64_LOWER_RE.fullmatch(sha) is None:
        raise ValueError('canonical_payload_sha256_mismatch')
    if type(sd) is not str or _HEX64_LOWER_RE.fullmatch(sd) is None:
        raise ValueError('fxapk_stable_digest_mismatch')
    clean_payload = _clone_bounded_json(payload, max_depth=12, max_nodes=250000, max_str_bytes=524288)
    if canonical_json_sha256(clean_payload) != sha:
        raise ValueError('canonical_payload_sha256_mismatch')
    if fxapk_stable_digest(clean_payload) != sd:
        raise ValueError('fxapk_stable_digest_mismatch')
    return clean_payload

def _entropy_norm(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 0.0
    counts = Counter(data)
    ent = 0.0
    inv = 1.0 / n
    for c in counts.values():
        p = c * inv
        ent -= p * math.log2(p)
    return ent / 8.0

def _is_valid_b64_std(compact: bytes) -> bool:
    n = len(compact)
    if n < 4 or n % 4 == 1:
        return False
    if compact.endswith(b'=='):
        if n % 4 != 0:
            return False
        body = compact[:-2]
    elif compact.endswith(b'='):
        if n % 4 != 0:
            return False
        body = compact[:-1]
    else:
        body = compact
    return bool(body) and (not body.translate(None, _B64_STD_ALPHA))

def _is_valid_b64_url(compact: bytes) -> bool:
    n = len(compact)
    if n < 4 or n % 4 == 1:
        return False
    if compact.endswith(b'=='):
        if n % 4 != 0:
            return False
        body = compact[:-2]
    elif compact.endswith(b'='):
        if n % 4 != 0:
            return False
        body = compact[:-1]
    else:
        body = compact
    return bool(body) and (not body.translate(None, _B64_URL_ALPHA))

def bounded_decompress(data: bytes, kind: str, max_out: int=MAX_BLOB_BYTES) -> bytes | None:
    """Streaming bounded inflate strictly supporting ``gzip``, ``zlib``, and ``raw_deflate``.

    Hard guarantees:
    - Rejects unknown codecs (no Brotli, no ZIP archive decoder).
    - Rejects non-positive, boolean, or ``> MAX_BLOB_BYTES`` output limits.
    - Streams in bounded chunks, drains via bounded ``dec.decompress(b"", remaining + 1)``
      (never ``dec.flush(length)``), enforces total output ``<= max_out``, and requires
      ``eof`` with zero trailing garbage.
    """
    try:
        return _bounded_decompress(data, kind, max_out)
    except zlib.error:
        return None

def _bounded_decompress(data: bytes, kind: str, max_out: int) -> bytes | None:
    if not isinstance(kind, str) or kind not in _ALLOWED_CODECS:
        return None
    if isinstance(max_out, bool) or not isinstance(max_out, int) or max_out <= 0 or (max_out > MAX_BLOB_BYTES):
        return None
    if not isinstance(data, (bytes, bytearray)) or not data or len(data) > MAX_BLOB_BYTES:
        return None
    wbits = 16 + zlib.MAX_WBITS if kind == 'gzip' else zlib.MAX_WBITS if kind == 'zlib' else -zlib.MAX_WBITS
    dec = zlib.decompressobj(wbits)
    chunks: list[bytes] = []
    total = 0
    mv = memoryview(data)
    pos = 0
    n_in = len(mv)
    while pos < n_in:
        piece = mv[pos:pos + _STREAM_CHUNK_BYTES]
        pos += len(piece)
        remaining = max_out - total
        out = dec.decompress(piece, remaining + 1)
        total += len(out)
        if total > max_out or dec.unconsumed_tail:
            return None
        if out:
            chunks.append(out)
        if dec.eof:
            if pos < n_in or dec.unused_data:
                return None
            break
    while not dec.eof:
        remaining = max_out - total
        out = dec.decompress(b'', remaining + 1)
        if not out:
            break
        total += len(out)
        if total > max_out or dec.unconsumed_tail:
            return None
        chunks.append(out)
    if not dec.eof or dec.unconsumed_tail or dec.unused_data:
        return None
    return b''.join(chunks)

def _estimate_full_non_ws_len(raw: bytes | bytearray, scan_chunk: bytes, compact_len: int) -> tuple[int, bool]:
    """Return ``(non_ws_len, is_exact)`` honestly without overclaiming on unverified interiors.

    - Blobs ``<= 64 KiB``: already fully compacted in ``scan_chunk`` -> ``is_exact=True``.
    - Blobs between 64 and 256 KiB: one bounded C-level deletion pass counts
      every permitted ASCII separator, including those after the scanned prefix.
    - Blobs ``> 256 KiB`` (up to ``5 MiB``): avoids multi-pass 5 MiB scans to stay strictly
      ``< 5 ms`` p99 AND honestly returns ``is_exact=False`` because the interior beyond 64 KiB
      was not verified whitespace-free.
    """
    n_total = len(raw)
    if n_total <= len(scan_chunk):
        return (compact_len, True)
    if n_total <= 262144:
        return (len(raw.translate(None, _ASCII_WS_BYTES)), True)
    return (compact_len, False)

def extract_blob_features(raw: bytes) -> list[float]:
    """Deterministically extract 32 passive header/byte-distribution features from an unknown blob."""
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return [0.0] * len(BLOB_FEATURE_NAMES)
    n_total = len(raw)
    win = bytes(raw[:_HEAD_WINDOW])
    nw = len(win)
    inv_w = 1.0 / nw
    has_gzip = 1.0 if nw >= 2 and win[0] == 31 and (win[1] == 139) else 0.0
    has_zlib = 1.0 if nw >= 2 and win[0] & 15 == 8 and (win[0] >> 4 <= 7) and ((win[0] << 8 | win[1]) % 31 == 0) else 0.0
    trimmed = win.strip()
    starts_json = 1.0 if trimmed and trimmed[0] in (ord('{'), ord('[')) else 0.0
    has_env = 1.0 if starts_json > 0.0 and _ENVELOPE_RE.search(trimmed) is not None else 0.0
    win_counts = Counter(win)
    ent = 0.0
    printable_n = 0
    alnum_n = 0
    hex_n = 0
    b64_std_extra = 0
    b64_url_extra = 0
    high_n = 0
    for b, c in win_counts.items():
        p = c * inv_w
        ent -= p * math.log2(p)
        if 32 <= b <= 126 or b in (9, 10, 13):
            printable_n += c
        if 48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122:
            alnum_n += c
            if 48 <= b <= 57 or 65 <= b <= 70 or 97 <= b <= 102:
                hex_n += c
        elif b in (43, 47):
            b64_std_extra += c
        elif b in (45, 95):
            b64_url_extra += c
        elif b == 61:
            b64_std_extra += c
            b64_url_extra += c
        if b >= 128:
            high_n += c
    head_win_ent = ent / 8.0
    h16_ent = _entropy_norm(win[:16])
    t16_ent = _entropy_norm(bytes(raw[-16:]))
    body_ent = _entropy_norm(win[16:256]) if nw > 16 else head_win_ent
    printable = printable_n * inv_w
    alnum = alnum_n * inv_w
    hex_c = hex_n * inv_w
    b64_std_c = (alnum_n + b64_std_extra) * inv_w
    b64_url_c = (alnum_n + b64_url_extra) * inv_w
    zero_r = win_counts.get(0, 0) * inv_w
    high_r = high_n * inv_w
    if nw < 16:
        chi2_u = 1.0
    else:
        expected = nw / 256.0
        inv_exp = 1.0 / expected
        chi2 = (256 - len(win_counts)) * expected
        for c in win_counts.values():
            diff = c - expected
            chi2 += diff * diff * inv_exp
        chi2_u = min(math.log1p(chi2) / 10.0, 2.0)
    scan_len = min(n_total, 65536)
    scan_chunk = bytes(raw[:scan_len])
    compact = scan_chunk.translate(None, _ASCII_WS_BYTES)
    has_ws = 1.0 if printable > 0.9 and len(compact) < scan_len and (len(compact) >= 16) else 0.0
    prefix = compact[:32]
    is_hex = 1.0 if len(compact) >= 16 and len(compact) % 2 == 0 and (not prefix.translate(None, _HEX_ALPHA)) and (not compact.translate(None, _HEX_ALPHA)) else 0.0
    is_b64_std = 1.0 if is_hex == 0.0 and len(compact) >= 16 and (len(compact) % 4 == 0) and (not prefix.translate(None, _B64_STD_ALPHA + b'=')) and _is_valid_b64_std(compact) else 0.0
    is_b64_url = 1.0 if len(compact) >= 16 and (b'-' in compact or b'_' in compact) and (not prefix.translate(None, _B64_URL_ALPHA + b'=')) and _is_valid_b64_url(compact) else 0.0
    if is_hex or is_b64_std or is_b64_url:
        full_non_ws_len, full_len_exact = _estimate_full_non_ws_len(raw, scan_chunk, len(compact))
    b64_dec_zip = 0.0
    b64_dec_m16 = 0.0
    b64_dec_ent = 0.0
    if is_b64_std > 0.0 or is_b64_url > 0.0:
        try:
            tail_trimmed = bytes(raw[-32:]).rstrip()
            eq_pad = 0
            if tail_trimmed.endswith(b'=='):
                eq_pad = 2
            elif tail_trimmed.endswith(b'='):
                eq_pad = 1
            b64_full_dec_len = max(0, full_non_ws_len - eq_pad) * 3 // 4
            prefix = compact[:min(len(compact), 1368)]
            if len(prefix) % 4 != 0:
                if len(prefix) < len(compact):
                    prefix = prefix[:len(prefix) // 4 * 4]
                else:
                    prefix = prefix + b'=' * ((4 - len(prefix) % 4) % 4)
            dec = base64.urlsafe_b64decode(prefix) if is_b64_url > 0.0 else base64.b64decode(prefix, validate=True)
            if dec:
                b64_dec_zip = 1.0 if len(dec) >= 2 and (dec[:2] == b'\x1f\x8b' or (dec[0] & 15 == 8 and dec[0] >> 4 <= 7 and ((dec[0] << 8 | dec[1]) % 31 == 0))) else 0.0
                b64_dec_m16 = 1.0 if full_len_exact and b64_full_dec_len >= 16 and (b64_full_dec_len % 16 == 0) else 0.0
                b64_dec_ent = _entropy_norm(dec[:1024])
        except ValueError:
            raise ValueError('invalid_blob_transport') from None
    hex_dec_m16 = 0.0
    hex_dec_ent = 0.0
    if is_hex > 0.0:
        try:
            hex_full_dec_len = full_non_ws_len // 2
            hex_dec_m16 = 1.0 if full_len_exact and hex_full_dec_len >= 16 and (hex_full_dec_len % 16 == 0) else 0.0
            hdec = bytes.fromhex(compact[:2048].decode('ascii'))
            if hdec:
                hex_dec_ent = _entropy_norm(hdec[:1024])
        except ValueError:
            raise ValueError('invalid_blob_transport') from None
    raw_def_ok = 1.0 if has_gzip == 0.0 and has_zlib == 0.0 and (printable < 0.9) and (bounded_decompress(scan_chunk, 'raw_deflate', max_out=65536) is not None) else 0.0
    return [has_gzip, has_zlib, starts_json, has_env, is_b64_std, is_b64_url, is_hex, has_ws, math.log1p(n_total), 1.0 if n_total % 16 == 0 else 0.0, 1.0 if n_total % 4 == 0 else 0.0, 1.0 if n_total % 2 == 0 else 0.0, 1.0 if n_total >= 28 and n_total % 16 != 0 else 0.0, 1.0 if n_total >= 32 and n_total % 16 == 0 else 0.0, head_win_ent, h16_ent, t16_ent, body_ent - h16_ent, printable, alnum, hex_c, b64_std_c, b64_url_c, zero_r, high_r, chi2_u, b64_dec_zip, b64_dec_m16, b64_dec_ent, hex_dec_m16, hex_dec_ent, raw_def_ok]

class BlobPreclassifier:
    """Zero-dependency pure-Python GBDT peel-priority pre-classifier for unknown config blobs."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = validate_preclassifier_payload(payload)
        self._digest = str(self._payload['canonical_payload_sha256'])
        self._stable_digest = str(self._payload['fxapk_stable_digest'])
        self._base = [float(v) for v in self._payload['base_scores']]
        self._trees = [[([int(v) for v in tr['f']], [float(v) for v in tr['t']], [int(v) for v in tr['l']], [int(v) for v in tr['r']], [float(v) for v in tr['v']]) for tr in cls_list] for cls_list in self._payload['trees_by_class']]
        self._packed_trees = [[tuple(((fi, v_arr[i] if fi == -1 else t_arr[i], l_arr[i], r_arr[i]) for i, fi in enumerate(f_arr))) for f_arr, t_arr, l_arr, r_arr, v_arr in cls_trees] for cls_trees in self._trees]
        cls_roots: list[tuple[Any, ...]] = []
        for cls_trees in self._trees:
            t_roots: list[Any] = []
            for f_arr, t_arr, l_arr, r_arr, v_arr in cls_trees:

                def _compile_node(idx: int, _f: list[int]=f_arr, _t: list[float]=t_arr, _l: list[int]=l_arr, _r: list[int]=r_arr, _v: list[float]=v_arr) -> Any:
                    fi = _f[idx]
                    if fi == -1:
                        return (-1, _v[idx], None, None)
                    return (fi, _t[idx], _compile_node(_l[idx]), _compile_node(_r[idx]))
                t_roots.append(_compile_node(0))
            cls_roots.append(tuple(t_roots))
        self._tree_roots = tuple(cls_roots)

    @property
    def digest(self) -> str:
        return self._digest

    @property
    def stable_digest(self) -> str:
        return self._stable_digest

    def _raw_scores_clean(self, clean: list[float]) -> list[float]:
        logits = list(self._base)
        for ci, cls_trees in enumerate(self._tree_roots):
            acc = logits[ci]
            for fi, tv, lc, rc in cls_trees:
                while fi >= 0:
                    fi, tv, lc, rc = lc if clean[fi] <= tv else rc
                acc += tv
            logits[ci] = acc
        return logits

    def raw_scores(self, features: list[float]) -> list[float]:
        if type(features) is not list and type(features) is not tuple:
            raise ValueError('features_must_be_list_or_tuple')
        if len(features) != len(BLOB_FEATURE_NAMES):
            raise ValueError(f'feature_dim_mismatch:{len(features)}')
        clean: list[float] = []
        for idx, val in enumerate(features):
            if not _finite_number(val):
                raise ValueError(f'nonfinite_or_invalid_feature:{idx}')
            clean.append(float(val))
        logits = self._raw_scores_clean(clean)
        if not all((math.isfinite(v) for v in logits)):
            raise ValueError('nonfinite_raw_scores')
        return logits

    def _abstain_result(self, status: str, container_tag: str) -> dict[str, Any]:
        return {'status': status, 'evidence_level': 'heuristic_candidate', 'predicted_container': container_tag, 'confidence': 0.0, 'recommended_peel_order': [], 'top3_containers': [], 'probabilities': {}, 'weights_digest': self.digest}

    def _format_prediction(self, logits: list[float]) -> dict[str, Any]:
        if not all((math.isfinite(v) for v in logits)):
            return self._abstain_result('numeric_overflow_abstained', 'abstained_nonfinite_logits')
        m = max(logits)
        exps = [math.exp(v - m) for v in logits]
        s = sum(exps)
        if not (math.isfinite(s) and s > 0.0):
            return self._abstain_result('numeric_overflow_abstained', 'abstained_nonfinite_softmax')
        probs = [e / s for e in exps]
        if not all((math.isfinite(p) for p in probs)):
            return self._abstain_result('numeric_overflow_abstained', 'abstained_nonfinite_probs')
        ranked = sorted(((BLOB_CLASSES[i], probs[i]) for i in range(len(BLOB_CLASSES))), key=lambda kv: kv[1], reverse=True)
        top_cls, top_p = ranked[0]
        return {'status': 'scored', 'evidence_level': 'heuristic_candidate', 'predicted_container': top_cls, 'confidence': top_p, 'recommended_peel_order': list(PEEL_ORDER_BY_CLASS[top_cls]), 'top3_containers': [{'container': c, 'probability': p} for c, p in ranked[:3]], 'probabilities': {BLOB_CLASSES[i]: probs[i] for i in range(len(BLOB_CLASSES))}, 'weights_digest': self.digest}

    def score_features(self, features: list[float]) -> dict[str, Any]:
        return self._format_prediction(self.raw_scores(features))

    def predict_blob(self, raw: bytes) -> dict[str, Any]:
        if not isinstance(raw, (bytes, bytearray)):
            return self._abstain_result('invalid_input', 'abstained_invalid_input')
        n = len(raw)
        if n == 0:
            return self._abstain_result('empty_blob_abstained', 'abstained_empty')
        if n > MAX_BLOB_BYTES:
            return self._abstain_result('oversized_abstained', 'abstained_oversized')
        try:
            features = extract_blob_features(raw)
        except ValueError:
            return self._abstain_result('invalid_transport_abstained', 'abstained_invalid_input')
        return self._format_prediction(self._raw_scores_clean(features))

@_cache(maxsize=1)
def load_pinned_model() -> BlobPreclassifier | None:
    try:
        with _resources("fxapk").joinpath("rules", "ciphertext_preclassifier.v1.json").open("rb") as stream:
            raw = stream.read(291107)
        if _sha256(raw).hexdigest() != "212bf215cc1dbac56669194e813695886dfcfdea7f5f8568eaa1173800147b29":
            return None
        return BlobPreclassifier(_json_loads(raw))
    except (OSError, ValueError, KeyError, TypeError):
        return None
