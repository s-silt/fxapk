"""Static model kernel extracted from the validated R&D deliverable."""
from __future__ import annotations

from functools import lru_cache as _cache
from importlib.resources import files as _resources
from hashlib import sha256 as _sha256
from json import loads as _json_loads

import hashlib

import json.encoder

import math

import operator

import re

import struct

import threading

from collections.abc import Iterator

from typing import Any

SCHEMA_VERSION = 'fxapk.native_crypto_weights.v1'

STABLE_DIGEST_NAMESPACE = 'fxapk.native_crypto_weights.v1'

CLASSES: tuple[str, ...] = ('benign', 'aes', 'chacha_salsa', 'rc4', 'custom_xor_rolling', 'md5_sha256_hmac')

SUPPORTED_ABIS: frozenset[str] = frozenset({'aarch64', 'armeabi-v7a'})

MIN_FUNC_INSNS = 4

_MAX_WEIGHTS_BYTES = 32 * 1024 * 1024

_MAX_CANONICAL_DEPTH = 32

_MAX_CANONICAL_NODES = 1500000

_MAX_WEIGHTS_ROOT_KEYS = 64

_JSON_STR_SLICE_CHARS = 65536

_MAX_CODE_INTERVALS = 512

_MAX_DISASM_BYTES = 4096

_MAX_DISASM_INSNS = 640

_MAX_GBDT_TREES = 4096

_MAX_GBDT_TREE_NODES = 2048

_MAX_GBDT_TOTAL_NODES = 262144

_MAX_GBDT_MAX_DEPTH = 32

_MIN_TEMPERATURE = 0.001

_MAX_TEMPERATURE = 100.0

FEATURE_NAMES: tuple[str, ...] = ('log1p_n_insns', 'log1p_code_bytes', 'invalid_or_data_byte_ratio', 'avg_insn_bytes', 'raw_eor_ratio', 'raw_add_ratio', 'raw_sub_ratio', 'raw_and_ratio', 'raw_orr_ratio', 'raw_lsl_ratio', 'raw_lsr_ratio', 'raw_asr_ratio', 'raw_ror_ratio', 'raw_rev_bit_ratio', 'raw_mul_div_ratio', 'raw_hw_crypto_ratio', 'fla_norm_eor', 'fla_norm_add', 'fla_norm_sub', 'fla_norm_and_orr', 'fla_norm_shift_rot', 'fla_norm_ror_over_arx', 'fla_norm_eor_over_addsub', 'mba_triad_ratio', 'log1p_stack_frame_bytes', 'stack_bucket_64b', 'stack_bucket_256b', 'stack_bucket_1024b', 'log1p_max_sp_offset', 'raw_ldrb_ratio', 'raw_strb_ratio', 'raw_mem_word_ratio', 'byte_mem_over_all_mem', 'store_over_all_mem', 'pc_rel_table_ref_ratio', 'literal_pool_byte_ratio', 'imm_0xff_density', 'imm_low_mask_density', 'imm_gf256_flag', 'imm_hmac_pad_flag', 'imm_256_rc4_flag', 'imm_chacha_rot_density', 'imm_salsa_rot_density', 'imm_sha256_rot_density', 'imm_md5_rot_density', 'imm_shift_distinct_norm', 'imm_mov_wide_density', 'imm_large_const_distinct_norm', 'imm_loop_bound_16_64_flag', 'imm_loop_bound_10_14_flag', 'imm_entropy_norm', 'imm_per_data_op', 'blocks_per_insn', 'cond_branch_ratio', 'uncond_branch_ratio', 'indirect_branch_ratio', 'call_ratio', 'cfg_in_deg_p50', 'cfg_in_deg_p90', 'cfg_in_deg_max_log1p', 'cfg_out_deg_p90', 'cfg_out_deg_max_log1p', 'back_edge_density', 'tight_back_edge_ratio', *(f'data_bigram_{i}_{j}' for i in range(5) for j in range(5)), 'ctrl_to_data_ratio', 'isa_thumb_mode', 'ctrl_to_ctrl_ratio', 'cmp_test_ratio', 'mov_copy_ratio', 'max_data_run_log1p', 'data_op_share', 'fla_norm_mul', 'fla_norm_rev_bit', 'fla_norm_ldrb_over_data', 'fla_norm_arx_pure', 'fla_norm_ror_over_shifts', 'fla_norm_eor_over_mem', 'imm_crypto_rot_sum', 'mul_times_ror_norm')

_ISA_THUMB_IDX = FEATURE_NAMES.index('isa_thumb_mode')

_IMM_RE = re.compile('#(-?0x[0-9a-fA-F]+|-?\\d+)')

_HEX_TARGET_RE = re.compile('#?(0x[0-9a-fA-F]+)')

_INLINE_SHIFT_RE = re.compile(',\\s*(lsl|lsr|asr|ror|rrx)(?:\\s+#(0x[0-9a-fA-F]+|\\d+))?')

_SP_SUB_RE = re.compile('^sp,\\s*(?:sp,\\s*)?#(0x[0-9a-fA-F]+|\\d+)')

_CHACHA_ROTS = frozenset({7, 8, 12, 16, 20, 24, 25})

_SALSA_ROTS = frozenset({7, 9, 13, 14, 18, 19, 23, 25})

_SHA256_ROTS = frozenset({2, 6, 7, 11, 13, 17, 18, 19, 22, 25})

_MD5_ROTS = frozenset({4, 5, 6, 7, 9, 10, 11, 12, 14, 15, 16, 17, 18, 20, 21, 22, 23, 25, 26, 27, 28})

_LOW_MASKS = frozenset({15, 31, 63, 127})

_GF256_CONSTS = frozenset({27, 283, 285})

_HMAC_PADS = frozenset({54, 92, 13878, 23644, 909522486, 1549556828})

_LOOP_16_64 = frozenset({16, 32, 64, 80})

_LOOP_10_14 = frozenset({10, 12, 14, 20})

_SPECIAL_IMMS = frozenset({255, 255, 256}) | _LOW_MASKS | _GF256_CONSTS | _HMAC_PADS | _LOOP_16_64 | _LOOP_10_14

_HW_CRYPTO_PREFIXES = ('aese', 'aesd', 'aesmc', 'aesimc', 'sha256', 'sha1', 'sha512')

_CALL_MNEMS = frozenset({'bl', 'blr', 'blx'})

_UNCOND_BR_MNEMS = frozenset({'b', 'b.al'})

_INDIRECT_BR_MNEMS = frozenset({'br', 'braa', 'brab', 'braaz', 'brabz', 'bx', 'bxal', 'tbb', 'tbh'})

_RET_MNEMS = frozenset({'ret', 'retaa', 'retab', 'eret', 'eretaa', 'eretab'})

_UNCOND_PC_POP_MNEMS = frozenset({'pop', 'popal', 'ldm', 'ldmia', 'ldmdb', 'ldmfd', 'ldmib', 'ldmda'})

_UNCOND_PC_WRITE_MNEMS = frozenset({'ldr', 'mov'})

_ARM_COND_BR_MNEMS = frozenset({'beq', 'bne', 'bcs', 'bhs', 'bcc', 'blo', 'bmi', 'bpl', 'bvs', 'bvc', 'bhi', 'bls', 'bge', 'blt', 'bgt', 'ble', 'cbz', 'cbnz', 'tbz', 'tbnz'})

_MNEM_KIND: dict[str, int] = {}

_MK_TO_CAT: tuple[int, ...] = (5, 0, 0, 1, 1, 2, 2, 2, 2, 2, 0, 1, 3, 3, 4, 4, 4, 5, 5, 5)

_SHIFT_MKS = frozenset({2, 7, 8, 9})

_U64_MKS = frozenset({1, 2, 7, 8, 9})

_CS_TLS = threading.local()

def _get_disassembler(abi: str, isa_mode: str) -> Any:
    cache: dict[tuple[str, str], Any] | None = getattr(_CS_TLS, 'cache', None)
    if cache is None:
        cache = {}
        _CS_TLS.cache = cache
    key = (abi, isa_mode)
    cached = cache.get(key)
    if cached is not None:
        return cached
    import capstone
    if abi == 'aarch64':
        cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    elif abi == 'armeabi-v7a':
        mode = capstone.CS_MODE_THUMB if isa_mode == 'thumb' else capstone.CS_MODE_ARM
        cs = capstone.Cs(capstone.CS_ARCH_ARM, mode | capstone.CS_MODE_LITTLE_ENDIAN)
    else:
        raise ValueError(f'unsupported_abi:{abi}')
    cs.detail = False
    cache[key] = cs
    return cs

_CANONICAL_JSON_ENCODER = json.JSONEncoder(ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)

def _strip_digest_fields(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError('weights_root_not_object')
    if len(payload) > _MAX_CANONICAL_NODES:
        raise ValueError('payload_node_budget_exceeded')
    return {k: v for k, v in payload.items() if k not in ('canonical_payload_sha256', 'fxapk_stable_digest')}

def _json_str_utf8_len(s: str, budget_remaining: int) -> int:
    """Exact UTF-8 byte length of ``s`` as an ensure_ascii=False JSON string, failing fast."""
    if len(s) + 2 > budget_remaining:
        raise ValueError('payload_exceeds_byte_budget')
    total = 2
    encode_bs = json.encoder.encode_basestring
    for off in range(0, len(s), _JSON_STR_SLICE_CHARS):
        chunk = s[off:off + _JSON_STR_SLICE_CHARS]
        try:
            enc = encode_bs(chunk).encode('utf-8')
        except UnicodeEncodeError as exc:
            raise ValueError('invalid_utf8_string') from exc
        total += len(enc) - 2
        if total > budget_remaining:
            raise ValueError('payload_exceeds_byte_budget')
    return total

def _scalar_json_utf8_len(v: Any, budget_remaining: int) -> int:
    tv = type(v)
    if tv is int:
        if v.bit_length() > 14000:
            raise ValueError('payload_integer_too_large')
        blen = len(str(v))
    elif tv is float:
        if not math.isfinite(v):
            raise ValueError('nonfinite_json_constant')
        blen = len(repr(v))
    elif tv is str:
        return _json_str_utf8_len(v, budget_remaining)
    elif tv is bool:
        blen = 4 if v else 5
    elif v is None:
        blen = 4
    elif isinstance(v, bool):
        blen = 4 if v else 5
    elif isinstance(v, int):
        if v.bit_length() > 14000:
            raise ValueError('payload_integer_too_large')
        blen = len(str(v))
    elif isinstance(v, float):
        if not math.isfinite(v):
            raise ValueError('nonfinite_json_constant')
        blen = len(repr(v))
    elif isinstance(v, str):
        return _json_str_utf8_len(v, budget_remaining)
    else:
        raise ValueError(f'unsupported_payload_type:{tv.__name__}')
    if blen > budget_remaining:
        raise ValueError('payload_exceeds_byte_budget')
    return blen

def _check_canonical_budget(payload: Any, *, max_bytes: int=_MAX_WEIGHTS_BYTES, max_depth: int=_MAX_CANONICAL_DEPTH, max_nodes: int=_MAX_CANONICAL_NODES) -> tuple[int, int]:
    """Iterative DFS budget precheck with cycle detection and DAG expansion accounting.

    Returns exact ``(expanded_nodes, expanded_utf8_bytes)`` or raises ``ValueError`` before
    JSON serialization can allocate unbounded memory on deeply nested, cyclic, shared-DAG,
    or escape-expanding payloads.
    """
    if not isinstance(payload, (dict, list, tuple)):
        return (1, _scalar_json_utf8_len(payload, max_bytes))
    memo: dict[int, tuple[int, int, int]] = {}
    in_stack: set[int] = set()
    total_nodes = 0
    total_bytes = 0

    def _open_container(obj: Any, depth: int) -> list[Any]:
        nonlocal total_nodes, total_bytes
        if depth > max_depth:
            raise ValueError('payload_nesting_too_deep')
        oid = id(obj)
        if oid in in_stack:
            raise ValueError('payload_cycle_detected')
        is_dict = isinstance(obj, dict)
        m = len(obj)
        min_extra_nodes = 1 + (2 * m if is_dict else m)
        if total_nodes + min_extra_nodes > max_nodes:
            raise ValueError('payload_node_budget_exceeded')
        overhead = 2 + (m - 1 if m > 0 else 0) + (m if is_dict else 0)
        min_entry_bytes = 3 * m if is_dict else m
        if total_bytes + overhead + min_entry_bytes > max_bytes:
            raise ValueError('payload_exceeds_byte_budget')
        total_nodes += 1
        total_bytes += overhead
        in_stack.add(oid)
        it = iter(obj.items()) if is_dict else iter(obj)
        return [oid, depth, is_dict, it, 1, overhead, 0]
    stack: list[list[Any]] = [_open_container(payload, 0)]
    root_res: tuple[int, int, int] = (0, 0, 0)
    while stack:
        frame = stack[-1]
        oid, depth, is_dict, it = (frame[0], frame[1], frame[2], frame[3])
        pushed = False
        for item in it:
            if is_dict:
                k, v = item
                if not isinstance(k, str):
                    raise ValueError('payload_non_string_key')
                if depth + 1 > max_depth:
                    raise ValueError('payload_nesting_too_deep')
                if total_nodes + 1 > max_nodes:
                    raise ValueError('payload_node_budget_exceeded')
                k_bytes = _json_str_utf8_len(k, max_bytes - total_bytes)
                total_nodes += 1
                total_bytes += k_bytes
                frame[4] += 1
                frame[5] += k_bytes
            else:
                v = item
            if isinstance(v, (dict, list, tuple)):
                vid = id(v)
                if vid in in_stack:
                    raise ValueError('payload_cycle_detected')
                cached = memo.get(vid)
                if cached is not None:
                    c_nodes, c_bytes, c_height = cached
                    if depth + 1 + c_height > max_depth:
                        raise ValueError('payload_nesting_too_deep')
                    if total_nodes + c_nodes > max_nodes:
                        raise ValueError('payload_node_budget_exceeded')
                    if total_bytes + c_bytes > max_bytes:
                        raise ValueError('payload_exceeds_byte_budget')
                    total_nodes += c_nodes
                    total_bytes += c_bytes
                    frame[4] += c_nodes
                    frame[5] += c_bytes
                    if c_height + 1 > frame[6]:
                        frame[6] = c_height + 1
                    continue
                stack.append(_open_container(v, depth + 1))
                pushed = True
                break
            if depth + 1 > max_depth:
                raise ValueError('payload_nesting_too_deep')
            if total_nodes + 1 > max_nodes:
                raise ValueError('payload_node_budget_exceeded')
            v_bytes = _scalar_json_utf8_len(v, max_bytes - total_bytes)
            total_nodes += 1
            total_bytes += v_bytes
            frame[4] += 1
            frame[5] += v_bytes
            if frame[6] < 1:
                frame[6] = 1
        if not pushed:
            stack.pop()
            in_stack.remove(oid)
            res = (frame[4], frame[5], frame[6])
            memo[oid] = res
            if stack:
                parent = stack[-1]
                parent[4] += res[0]
                parent[5] += res[1]
                if res[2] + 1 > parent[6]:
                    parent[6] = res[2] + 1
            else:
                root_res = res
    return (root_res[0], root_res[1])

def _iter_canonical_json_chunks(payload: dict[str, Any], *, max_bytes: int=_MAX_WEIGHTS_BYTES, _prechecked: bool=False) -> Iterator[bytes]:
    if not _prechecked:
        _check_canonical_budget(payload, max_bytes=max_bytes)
    total = 0
    try:
        for part in _CANONICAL_JSON_ENCODER.iterencode(payload):
            raw = part.encode('utf-8')
            total += len(raw)
            if total > max_bytes:
                raise ValueError('payload_exceeds_byte_budget')
            yield raw
    except RecursionError as exc:
        raise ValueError('payload_nesting_too_deep') from exc
    except TypeError as exc:
        raise ValueError(f'unsupported_payload_type:{exc}') from exc

def _to_finite_float(v: Any, err_msg: str) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise ValueError(err_msg)
    try:
        fv = float(v)
    except OverflowError as exc:
        raise ValueError(err_msg) from exc
    if not math.isfinite(fv):
        raise ValueError(err_msg)
    return fv

def _check_finite_matrix(mat: Any, rows: int, cols: int, name: str) -> list[list[float]]:
    if not isinstance(mat, list) or len(mat) != rows:
        raise ValueError(f'invalid_matrix_rows:{name}')
    out: list[list[float]] = []
    for row in mat:
        if not isinstance(row, list) or len(row) != cols:
            raise ValueError(f'invalid_matrix_cols:{name}')
        frow = [_to_finite_float(v, f'nonfinite_weight:{name}') for v in row]
        out.append(frow)
    return out

def _check_finite_vec(vec: Any, length: int, name: str) -> list[float]:
    if not isinstance(vec, list) or len(vec) != length:
        raise ValueError(f'invalid_vector_len:{name}')
    return [_to_finite_float(v, f'nonfinite_weight:{name}') for v in vec]

def _validate_gbdt_branch(gbdt: Any, abi: str, dim: int, n_classes: int) -> None:
    if not isinstance(gbdt, dict):
        raise ValueError(f'missing_gbdt:{abi}')
    aux_benign = gbdt.get('aux_benign_classes', 0)
    if isinstance(aux_benign, bool) or not isinstance(aux_benign, int) or (not 0 <= aux_benign <= 4):
        raise ValueError(f'invalid_aux_benign_classes:{abi}')
    n_raw_classes = n_classes + aux_benign
    _check_finite_vec(gbdt.get('base_scores'), n_raw_classes, f'{abi}.base_scores')
    trees = gbdt.get('trees')
    if not isinstance(trees, list) or not 1 <= len(trees) <= _MAX_GBDT_TREES:
        raise ValueError(f'invalid_gbdt_tree_count:{abi}')
    total_nodes = 0
    for ti, tree in enumerate(trees):
        if not isinstance(tree, dict):
            raise ValueError(f'invalid_gbdt_tree_obj:{abi}:{ti}')
        cls_idx = tree.get('c')
        if isinstance(cls_idx, bool) or not isinstance(cls_idx, int) or (not 0 <= cls_idx < n_raw_classes):
            raise ValueError(f'invalid_gbdt_tree_class:{abi}:{ti}')
        f_arr = tree.get('f')
        t_arr = tree.get('t')
        l_arr = tree.get('l')
        r_arr = tree.get('r')
        v_arr = tree.get('v')
        if not (isinstance(f_arr, list) and isinstance(t_arr, list) and isinstance(l_arr, list) and isinstance(r_arr, list) and isinstance(v_arr, list)):
            raise ValueError(f'invalid_gbdt_tree_arrays:{abi}:{ti}')
        n_nodes = len(f_arr)
        if not 1 <= n_nodes <= _MAX_GBDT_TREE_NODES:
            raise ValueError(f'invalid_gbdt_tree_nodes:{abi}:{ti}')
        if not len(t_arr) == len(l_arr) == len(r_arr) == len(v_arr) == n_nodes:
            raise ValueError(f'gbdt_tree_array_len_mismatch:{abi}:{ti}')
        total_nodes += n_nodes
        if total_nodes > _MAX_GBDT_TOTAL_NODES:
            raise ValueError(f'gbdt_total_nodes_exceeded:{abi}')
        for idx in range(n_nodes):
            fi = f_arr[idx]
            li = l_arr[idx]
            ri = r_arr[idx]
            tv = t_arr[idx]
            vv = v_arr[idx]
            if isinstance(fi, bool) or not isinstance(fi, int):
                raise ValueError(f'invalid_gbdt_feature_type:{abi}:{ti}:{idx}')
            if isinstance(li, bool) or not isinstance(li, int):
                raise ValueError(f'invalid_gbdt_left_type:{abi}:{ti}:{idx}')
            if isinstance(ri, bool) or not isinstance(ri, int):
                raise ValueError(f'invalid_gbdt_right_type:{abi}:{ti}:{idx}')
            _to_finite_float(tv, f'nonfinite_gbdt_threshold:{abi}:{ti}:{idx}')
            _to_finite_float(vv, f'nonfinite_gbdt_leaf_value:{abi}:{ti}:{idx}')
            if fi == -1:
                if li != -1 or ri != -1:
                    raise ValueError(f'gbdt_leaf_has_children:{abi}:{ti}:{idx}')
            else:
                if not 0 <= fi < dim:
                    raise ValueError(f'gbdt_feature_out_of_range:{abi}:{ti}:{idx}')
                if not 0 <= li < n_nodes or not 0 <= ri < n_nodes:
                    raise ValueError(f'gbdt_child_out_of_range:{abi}:{ti}:{idx}')
                if li == idx or ri == idx or li == ri:
                    raise ValueError(f'gbdt_invalid_children:{abi}:{ti}:{idx}')
        state = [0] * n_nodes
        height = [0] * n_nodes
        stack: list[tuple[int, bool]] = [(0, False)]
        while stack:
            u, expanded = stack.pop()
            if expanded:
                if f_arr[u] < 0:
                    height[u] = 0
                else:
                    h = 1 + max(height[l_arr[u]], height[r_arr[u]])
                    if h > _MAX_GBDT_MAX_DEPTH:
                        raise ValueError(f'gbdt_tree_depth_exceeded:{abi}:{ti}')
                    height[u] = h
                state[u] = 2
                continue
            if state[u] == 2:
                continue
            if state[u] == 1:
                raise ValueError(f'gbdt_tree_cycle:{abi}:{ti}')
            state[u] = 1
            stack.append((u, True))
            if f_arr[u] >= 0:
                lu = l_arr[u]
                ru = r_arr[u]
                if state[lu] == 1 or state[ru] == 1:
                    raise ValueError(f'gbdt_tree_cycle:{abi}:{ti}')
                if state[ru] == 0:
                    stack.append((ru, False))
                if state[lu] == 0:
                    stack.append((lu, False))
        if any((s != 2 for s in state)):
            raise ValueError(f'gbdt_tree_unreachable_nodes:{abi}:{ti}')

def validate_weights_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate pure-JSON weights schema, bounds, finiteness, and self-digests."""
    if not isinstance(payload, dict):
        raise ValueError('weights_root_not_object')
    if len(payload) > _MAX_WEIGHTS_ROOT_KEYS:
        raise ValueError('weights_too_many_root_keys')
    _check_canonical_budget(payload, max_bytes=_MAX_WEIGHTS_BYTES)
    if payload.get('schema_version') != SCHEMA_VERSION:
        raise ValueError('unexpected_schema_version')
    raw_classes = payload.get('classes')
    if not isinstance(raw_classes, (list, tuple)) or len(raw_classes) != len(CLASSES) or any((type(a) is not str or a != b for a, b in zip(raw_classes, CLASSES))):
        raise ValueError('classes_mismatch')
    raw_fnames = payload.get('feature_names')
    if not isinstance(raw_fnames, (list, tuple)) or len(raw_fnames) != len(FEATURE_NAMES) or any((type(a) is not str or a != b for a, b in zip(raw_fnames, FEATURE_NAMES))):
        raise ValueError('feature_names_mismatch')
    expected_sha = payload.get('canonical_payload_sha256')
    expected_stable = payload.get('fxapk_stable_digest')
    if not isinstance(expected_sha, str) or len(expected_sha) != 64:
        raise ValueError('missing_canonical_payload_sha256')
    if not isinstance(expected_stable, str) or len(expected_stable) != 64:
        raise ValueError('missing_fxapk_stable_digest')
    body = _strip_digest_fields(payload)
    sha_h = hashlib.sha256()
    stable_h = hashlib.sha256()
    stable_h.update(STABLE_DIGEST_NAMESPACE.encode('utf-8'))
    stable_h.update(b'\x00')
    for chunk in _iter_canonical_json_chunks(body, max_bytes=_MAX_WEIGHTS_BYTES, _prechecked=True):
        sha_h.update(chunk)
        stable_h.update(chunk)
    if sha_h.hexdigest() != expected_sha:
        raise ValueError('canonical_payload_sha256_mismatch')
    if stable_h.hexdigest() != expected_stable:
        raise ValueError('fxapk_stable_digest_mismatch')
    branches = payload.get('branches')
    if not isinstance(branches, dict):
        raise ValueError('missing_branches')
    dim = len(FEATURE_NAMES)
    n_classes = len(CLASSES)
    for abi in SUPPORTED_ABIS:
        br = branches.get(abi)
        if not isinstance(br, dict):
            raise ValueError(f'missing_abi_branch:{abi}')
        model_type = br.get('model_type', 'mlp')
        if model_type == 'gbdt':
            _validate_gbdt_branch(br.get('gbdt'), abi, dim, n_classes)
        elif model_type == 'mlp':
            norm = br.get('normalization')
            if not isinstance(norm, dict):
                raise ValueError(f'missing_normalization:{abi}')
            _check_finite_vec(norm.get('mean'), dim, f'{abi}.mean')
            stds = _check_finite_vec(norm.get('std'), dim, f'{abi}.std')
            if any((s <= 0.0 or not math.isfinite(1.0 / s) for s in stds)):
                raise ValueError(f'nonpositive_or_underflow_std:{abi}')
            clip = norm.get('clip')
            if not isinstance(clip, list) or len(clip) != 2:
                raise ValueError(f'invalid_clip:{abi}')
            clip_lo = _to_finite_float(clip[0], f'invalid_clip:{abi}')
            clip_hi = _to_finite_float(clip[1], f'invalid_clip:{abi}')
            if clip_lo >= clip_hi:
                raise ValueError(f'invalid_clip:{abi}')
            mlp = br.get('mlp')
            if not isinstance(mlp, dict):
                raise ValueError(f'missing_mlp:{abi}')
            h1 = mlp.get('h1_dim')
            h2 = mlp.get('h2_dim')
            if isinstance(h1, bool) or isinstance(h2, bool) or (not isinstance(h1, int)) or (not isinstance(h2, int)) or (not 8 <= h1 <= 256) or (not 8 <= h2 <= 128):
                raise ValueError(f'invalid_hidden_dims:{abi}')
            _check_finite_matrix(mlp.get('w1'), h1, dim, f'{abi}.w1')
            _check_finite_vec(mlp.get('b1'), h1, f'{abi}.b1')
            _check_finite_matrix(mlp.get('w2'), h2, h1, f'{abi}.w2')
            _check_finite_vec(mlp.get('b2'), h2, f'{abi}.b2')
            _check_finite_matrix(mlp.get('w3'), n_classes, h2, f'{abi}.w3')
            _check_finite_vec(mlp.get('b3'), n_classes, f'{abi}.b3')
        else:
            raise ValueError(f'unsupported_model_type:{abi}')
        cal = br.get('calibration')
        if not isinstance(cal, dict):
            raise ValueError(f'missing_calibration:{abi}')
        temp = _to_finite_float(cal.get('temperature'), f'invalid_temperature:{abi}')
        if not _MIN_TEMPERATURE <= temp <= _MAX_TEMPERATURE:
            raise ValueError(f'invalid_temperature:{abi}')
        nb_thr = _to_finite_float(cal.get('non_benign_threshold'), f'invalid_non_benign_threshold:{abi}')
        if not 0.0 < nb_thr <= 1.0:
            raise ValueError(f'invalid_non_benign_threshold:{abi}')
        cls_thrs = cal.get('class_thresholds')
        if not isinstance(cls_thrs, dict):
            raise ValueError(f'missing_class_thresholds:{abi}')
        if set(cls_thrs.keys()) != set(CLASSES[1:]):
            raise ValueError(f'invalid_class_thresholds_keys:{abi}')
        for cname in CLASSES[1:]:
            val = _to_finite_float(cls_thrs.get(cname), f'invalid_class_threshold:{abi}.{cname}')
            if not 0.0 < val <= 1.0:
                raise ValueError(f'invalid_class_threshold:{abi}.{cname}')
    return payload

def _parse_int(token: str) -> int | None:
    try:
        return int(token, 0)
    except ValueError:
        return None

def _quantile_sorted(values: list[int], q: float) -> float:
    if not values:
        return 0.0
    idx = q * (len(values) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(values) - 1)
    frac = idx - lo
    return values[lo] * (1.0 - frac) + values[hi] * frac

def _shannon_entropy_hist256(hist: list[int], total: int) -> float:
    if total <= 0:
        return 0.0
    ent = 0.0
    inv = 1.0 / total
    log2 = math.log2
    for c in hist:
        if c:
            p = c * inv
            ent -= p * log2(p)
    return ent

_MNEM_INFO_CACHE: dict[str, tuple[int, str, int]] = {}

def _classify_mnemonic(mnem: str) -> tuple[int, str, int]:
    info = _MNEM_INFO_CACHE.get(mnem)
    if info is not None:
        return info
    mk = _MNEM_KIND.get(mnem, 0)
    if mk:
        m = mnem
    else:
        m = mnem.lower()
        if m.endswith('.w'):
            m = m[:-2]
        mk = _MNEM_KIND.get(m, 0)
    aux = 0
    if mk == 0 and m.startswith(_HW_CRYPTO_PREFIXES):
        aux = 5
    elif mk == 0 or mk == 19:
        if m in _CALL_MNEMS:
            aux = 1
        elif m in _UNCOND_BR_MNEMS:
            aux = 2
        elif m.startswith('b.') or m in _ARM_COND_BR_MNEMS:
            aux = 3
        elif m in _INDIRECT_BR_MNEMS:
            aux = 4
        elif m in _RET_MNEMS:
            aux = 6
    res = (mk, m, aux)
    if len(_MNEM_INFO_CACHE) < 2048:
        _MNEM_INFO_CACHE[mnem] = res
    return res

_BASE_IMM_CACHE: dict[str, int | None] = {**{str(i): i for i in range(-64, 513)}, **{hex(i): i for i in range(0, 256)}}

_BITFIELD_2IMM_MNEMS: frozenset[str] = frozenset({'ubfiz', 'sbfiz', 'bfi', 'bfxil'})

_ARM32_U64_IND_MNEMS: frozenset[str] = frozenset({'adc', 'adcs', 'sbc', 'sbcs', 'umull', 'umlal', 'smull', 'smlal'})

_OP_PARSE_CACHE_CAP = 65536

def _get_imm_parse_cache() -> dict[str, int | None]:
    icache: dict[str, int | None] | None = getattr(_CS_TLS, 'imm_cache', None)
    if icache is None:
        icache = dict(_BASE_IMM_CACHE)
        _CS_TLS.imm_cache = icache
    elif len(icache) > 4096:
        icache.clear()
        icache.update(_BASE_IMM_CACHE)
    return icache

def _get_insn_cache(is_aarch64: bool) -> dict[tuple[str, str], tuple[int, int, int, int, Any]]:
    attr = 'insn_cache_a64' if is_aarch64 else 'insn_cache_a32'
    icache: dict[tuple[str, str], tuple[int, int, int, int, Any]] | None = getattr(_CS_TLS, attr, None)
    if icache is None:
        icache = {}
        setattr(_CS_TLS, attr, icache)
    elif len(icache) > _OP_PARSE_CACHE_CAP:
        icache.clear()
    return icache

def _get_word_cache(sub_mode: str) -> dict[int, tuple[int, int, int, int, Any]]:
    attr = 'word_cache_arm64' if sub_mode == 'arm64' else 'word_cache_arm32'
    wcache: dict[int, tuple[int, int, int, int, Any]] | None = getattr(_CS_TLS, attr, None)
    if wcache is None:
        wcache = {}
        setattr(_CS_TLS, attr, wcache)
    elif len(wcache) > _OP_PARSE_CACHE_CAP:
        wcache.clear()
    return wcache

def _tva_has_hex1_prefix(tva: int) -> bool:
    """True iff ``#0x{tva:x}`` contains ``#0x1`` (matches ``_compile_insn_cache_entry`` flags|=1)."""
    if tva == 1:
        return True
    if tva <= 0:
        return False
    n_nib = tva.bit_length() + 3 >> 2
    return tva >> (n_nib - 1 << 2) == 1

def _decode_chunk_word_cached(cs: Any, chunk: bytes, base_addr: int, sub_mode: str, rem_insns: int, wcache: dict[int, tuple[int, int, int, int, Any]], imm_parse_cache: dict[str, int | None]) -> tuple[list[tuple[int, int, int, int, Any, int | None]], bool] | None:
    """Fast 4-byte word-cached decode for contiguous ARM64/ARM32 chunks.

    Returns ``(entries, hit_cap)`` where each entry is ``(mk, aux, cat, flags, extra, tva)``,
    or ``None`` if any word fails Capstone validation (caller falls back to ``cs.disasm_lite``).
    """
    n_avail = len(chunk) >> 2
    if n_avail <= 0:
        return ([], False)
    n_words = min(n_avail, rem_insns + 1)
    words = struct.unpack_from(f'<{n_words}I', chunk, 0)
    is_a64 = sub_mode == 'arm64'
    wcache_get = wcache.get
    n_emit = min(n_words, rem_insns)
    resolved: list[tuple[int, int, int, int, Any, int | None] | None] = [None] * n_words
    miss_unique: dict[int, int] = {}
    miss_positions: list[tuple[int, int]] = []
    pcrel_positions: list[tuple[int, int]] = []
    if is_a64:
        for wi, w in enumerate(words):
            top5 = w & 2080374784
            if top5 == 335544320:
                if w & 2147483648 == 0:
                    imm26 = w & 67108863
                    if imm26 & 33554432:
                        imm26 -= 67108864
                    tva = base_addr + (wi << 2) + (imm26 << 2) & 18446744073709551615
                    resolved[wi] = (0, 2, 5, 0, None, tva)
                else:
                    pcrel_positions.append((wi, w))
                continue
            if w & 4261412864 == 1409286144:
                if w & 4278190096 == 1409286144 and w & 15 <= 14:
                    imm19 = w >> 5 & 524287
                    if imm19 & 262144:
                        imm19 -= 524288
                    tva = base_addr + (wi << 2) + (imm19 << 2) & 18446744073709551615
                    aux_v = 2 if w & 15 == 14 else 3
                    resolved[wi] = (0, aux_v, 5, 0, None, tva)
                else:
                    pcrel_positions.append((wi, w))
                continue
            if top5 == 872415232:
                if w & 2113929216 == 872415232:
                    imm19 = w >> 5 & 524287
                    if imm19 & 262144:
                        imm19 -= 524288
                    tva = base_addr + (wi << 2) + (imm19 << 2) & 18446744073709551615
                    fl = 1 if _tva_has_hex1_prefix(tva) else 0
                    resolved[wi] = (19, 3, 5, fl, None, tva)
                else:
                    imm14 = w >> 5 & 16383
                    if imm14 & 8192:
                        imm14 -= 16384
                    tva = base_addr + (wi << 2) + (imm14 << 2) & 18446744073709551615
                    bit_pos = w >> 31 << 5 | w >> 19 & 31
                    fl = 1 if bit_pos <= 1 or 16 <= bit_pos <= 31 or _tva_has_hex1_prefix(tva) else 0
                    resolved[wi] = (19, 3, 5, fl, None, tva)
                continue
            if w & 520093696 == 268435456:
                resolved[wi] = (16, 0, 4, 0, None, None)
                continue
            if w & 2139095040 == 1920991232:
                hw = w >> 21 & 3
                if w & 2147483648 or hw < 2:
                    imm16 = w >> 5 & 65535
                    if hw:
                        sh_v = hw << 4
                        lows = (imm16 & 255, sh_v)
                        sp_l16 = (1 if sh_v in _LOOP_16_64 else 0) + (1 if imm16 in _LOOP_16_64 else 0)
                        if imm16 in _SPECIAL_IMMS:
                            sp_h: tuple[int, int, int, int, int, int, int] | None = (1 if imm16 == 255 else 0, 1 if imm16 in _LOW_MASKS else 0, 1 if imm16 in _GF256_CONSTS else 0, 1 if imm16 in _HMAC_PADS else 0, 1 if imm16 == 255 or imm16 == 256 else 0, sp_l16, 1 if imm16 in _LOOP_10_14 else 0)
                        elif sp_l16:
                            sp_h = (0, 0, 0, 0, 0, sp_l16, 0)
                        else:
                            sp_h = None
                        lg = (imm16,) if imm16 >= 4096 else ()
                        resolved[wi] = (17, 0, 5, 0, (None, None, (2, lows, sp_h, lg)), None)
                    else:
                        if imm16 in _SPECIAL_IMMS:
                            sp_h = (1 if imm16 == 255 else 0, 1 if imm16 in _LOW_MASKS else 0, 1 if imm16 in _GF256_CONSTS else 0, 1 if imm16 in _HMAC_PADS else 0, 1 if imm16 == 255 or imm16 == 256 else 0, 1 if imm16 in _LOOP_16_64 else 0, 1 if imm16 in _LOOP_10_14 else 0)
                        else:
                            sp_h = None
                        lg = (imm16,) if imm16 >= 4096 else ()
                        resolved[wi] = (17, 0, 5, 0, (None, None, (1, (imm16 & 255,), sp_h, lg)), None)
                    continue
            if w & 989855744 == 402653184:
                pcrel_positions.append((wi, w))
                continue
            ent = wcache_get(w)
            if ent is not None:
                resolved[wi] = (ent[0], ent[1], ent[2], ent[3], ent[4], None)
            else:
                if w not in miss_unique:
                    miss_unique[w] = len(miss_unique)
                miss_positions.append((wi, w))
    else:
        for wi, w in enumerate(words):
            if w & 251658240 == 167772160 and w >> 28 != 15:
                imm24 = w & 16777215
                if imm24 & 8388608:
                    imm24 -= 16777216
                tva = base_addr + (wi << 2) + 8 + (imm24 << 2) & 4294967295
                aux_v = 2 if w >> 28 == 14 else 3
                resolved[wi] = (0, aux_v, 5, 0, None, tva)
                continue
            if w & 4286513152 == 3844014080 and w >> 12 & 15 != 15:
                resolved[wi] = (14, 0, 4, 16, None, None)
                continue
            if w & 234881024 == 167772160 or w & 4261412864 == 4194304000 or w & 983040 == 983040 or (w & 61440 == 61440) or (w & 15 == 15):
                pcrel_positions.append((wi, w))
                continue
            ent = wcache_get(w)
            if ent is not None:
                resolved[wi] = (ent[0], ent[1], ent[2], ent[3], ent[4], None)
            else:
                if w not in miss_unique:
                    miss_unique[w] = len(miss_unique)
                miss_positions.append((wi, w))
    if miss_unique:
        miss_list = list(miss_unique.keys())
        miss_buf = struct.pack(f'<{len(miss_list)}I', *miss_list)
        decoded = list(cs.disasm_lite(miss_buf, 0, count=len(miss_list)))
        if len(decoded) != len(miss_list):
            return None
        compiled_miss: dict[int, tuple[int, int, int, int, Any]] = {}
        compile_entry = _compile_insn_cache_entry
        cache_cap = _OP_PARSE_CACHE_CAP
        for mw, (_, sz, mnem, op_str) in zip(miss_list, decoded):
            if sz != 4:
                return None
            ent = compile_entry(is_a64, mnem, op_str, imm_parse_cache)
            if ent[1] in (2, 3) or ent[3] & 16:
                return None
            compiled_miss[mw] = ent
            extra_m = ent[4]
            if extra_m is None or extra_m[2] is None or (not extra_m[2][3]) or (len(wcache) <= 16384):
                if len(wcache) > cache_cap:
                    wcache.clear()
                wcache[mw] = ent
        for wi, w in miss_positions:
            ent = compiled_miss[w]
            resolved[wi] = (ent[0], ent[1], ent[2], ent[3], ent[4], None)
    if pcrel_positions:
        compile_entry = _compile_insn_cache_entry
        hex_findall = _HEX_TARGET_RE.findall
        parse_int = _parse_int
        for wi, w in pcrel_positions:
            addr_w = base_addr + (wi << 2)
            dec = list(cs.disasm_lite(w.to_bytes(4, 'little'), addr_w, count=1))
            if len(dec) != 1 or dec[0][1] != 4:
                return None
            _, _, mnem, op_str = dec[0]
            ent = compile_entry(is_a64, mnem, op_str, imm_parse_cache)
            tva_p: int | None = None
            if ent[1] == 2 or ent[1] == 3:
                rpos = op_str.rfind('#0x')
                if rpos >= 0:
                    try:
                        tva_p = int(op_str[rpos + 1:], 16)
                    except ValueError:
                        hm = hex_findall(op_str)
                        tva_p = parse_int(hm[-1]) if hm else None
                else:
                    hm = hex_findall(op_str)
                    tva_p = parse_int(hm[-1]) if hm else None
            resolved[wi] = (ent[0], ent[1], ent[2], ent[3], ent[4], tva_p)
    hit_cap = n_words > rem_insns
    out_entries: list[tuple[int, int, int, int, Any, int | None]] = [r for r in resolved[:n_emit] if r is not None]
    if len(out_entries) != n_emit:
        return None
    return (out_entries, hit_cap)

def _compile_insn_cache_entry(is_aarch64: bool, mnem: str, op_str: str, imm_parse_cache: dict[str, int | None]) -> tuple[int, int, int, int, Any]:
    """Deterministically compile classification, flags, and operand effects for one decoded instruction."""
    info = _MNEM_INFO_CACHE.get(mnem)
    if info is None:
        info = _classify_mnemonic(mnem)
    mk, m, aux = info
    cat = _MK_TO_CAT[mk]
    if mk == 0 and aux == 5:
        cat = 0
    flags = 0
    if mk in (5, 19) and ('#1' in op_str or '#0x1' in op_str) or (m in ('tbz', 'tbnz') and ('#0,' in op_str or '#0x0,' in op_str)) or (m in ('ubfx', 'sbfx') and '#0, #1' in op_str):
        flags |= 1
    if mk == 11:
        flags |= 256
        if m in ('udiv', 'sdiv'):
            flags |= 2
        elif m in ('msub', 'mls'):
            flags |= 4
    elif mk == 0 and aux == 5:
        flags |= 512
    elif mk == 13:
        if '[sp' not in op_str and '[x29' not in op_str and ('[fp' not in op_str):
            flags |= 8
    elif mk == 14:
        if '[pc' in op_str:
            flags |= 16
        if m == 'ldr' and op_str[:3] == 'pc,':
            flags |= 32
    elif mk == 15:
        if m != 'push' and '[sp' not in op_str and ('sp!' not in op_str) and ('[x29' not in op_str) and ('[fp' not in op_str):
            flags |= 8
    if is_aarch64:
        if mk in _U64_MKS and op_str[:1] == 'x':
            flags |= 64
    elif m in _ARM32_U64_IND_MNEMS:
        flags |= 64
    if aux == 0 and (mk == 14 and m in _UNCOND_PC_POP_MNEMS and (', pc}' in op_str or '{pc}' in op_str) or ((mk == 14 or mk == 18) and m in _UNCOND_PC_WRITE_MNEMS and (op_str[:3] == 'pc,'))):
        flags |= 128
    if aux in (2, 3) or not ('#' in op_str or ((1 <= mk <= 6 or mk == 18 or mk == 19) and ('ls' in op_str or 'asr' in op_str or 'ror' in op_str or ('rrx' in op_str)))):
        return (mk, aux, cat, flags, None)
    inl_lsl, inl_lsr, inl_asr, inl_ror, inl_svs, sp_sub_v, stk_neg_v, imm_avs, sp_off_v = _parse_insn_operands_uncached(mk, op_str, imm_parse_cache)
    if sp_sub_v == 0 and stk_neg_v == 0 and (sp_off_v < 0) and (inl_lsl == 0) and (inl_lsr == 0) and (inl_asr == 0) and (inl_ror == 0) and (not inl_svs) and (not imm_avs):
        return (mk, aux, cat, flags, None)
    if inl_ror and cat in (1, 2):
        cat = 0
    sh_tot = 0
    sh_32 = 0
    sh_u64 = 0
    sh_ch = 0
    sh_sa = 0
    sh_s2 = 0
    sh_m5 = 0
    sh_vals: list[int] = []
    for sv in inl_svs:
        sh_tot += 1
        if sv < 32:
            sh_32 += 1
        else:
            sh_u64 += 1
        sh_vals.append(sv)
        if sv in _CHACHA_ROTS:
            sh_ch += 1
        if sv in _SALSA_ROTS:
            sh_sa += 1
        if sv in _SHA256_ROTS:
            sh_s2 += 1
        if sv in _MD5_ROTS:
            sh_m5 += 1
    imm_tot = 0
    imm_lows: list[int] = []
    sp_0xff = sp_low = sp_gf = sp_hm = sp_256 = sp_l16 = sp_l10 = 0
    lg_imms: list[int] = []
    do_shift_imm = mk in _SHIFT_MKS and m not in _BITFIELD_2IMM_MNEMS
    for av in imm_avs:
        imm_tot += 1
        imm_lows.append(av & 255)
        if av in _SPECIAL_IMMS:
            if av == 255:
                sp_0xff += 1
            if av in _LOW_MASKS:
                sp_low += 1
            if av in _GF256_CONSTS:
                sp_gf += 1
            if av in _HMAC_PADS:
                sp_hm += 1
            if av == 255 or av == 256:
                sp_256 += 1
            if av in _LOOP_16_64:
                sp_l16 += 1
            if av in _LOOP_10_14:
                sp_l10 += 1
        if av >= 4096:
            lg_imms.append(av & 4294967295)
        if do_shift_imm and 0 < av < 64:
            sh_tot += 1
            if av < 32:
                sh_32 += 1
            else:
                sh_u64 += 1
            sh_vals.append(av)
            if av in _CHACHA_ROTS:
                sh_ch += 1
            if av in _SALSA_ROTS:
                sh_sa += 1
            if av in _SHA256_ROTS:
                sh_s2 += 1
            if av in _MD5_ROTS:
                sh_m5 += 1
    sp_hits = (sp_0xff, sp_low, sp_gf, sp_hm, sp_256, sp_l16, sp_l10) if sp_0xff or sp_low or sp_gf or sp_hm or sp_256 or sp_l16 or sp_l10 else None
    sp_info = (sp_sub_v, stk_neg_v, sp_off_v) if sp_sub_v or stk_neg_v or sp_off_v >= 0 else None
    shift_info = (inl_lsl, inl_lsr, inl_asr, inl_ror, sh_tot, sh_32, sh_u64, sh_ch, sh_sa, sh_s2, sh_m5, tuple(sh_vals)) if inl_lsl or inl_lsr or inl_asr or inl_ror or sh_tot else None
    imm_info = (imm_tot, tuple(imm_lows), sp_hits, tuple(lg_imms)) if imm_tot else None
    extra = (sp_info, shift_info, imm_info)
    return (mk, aux, cat, flags, extra)

def _parse_insn_operands_uncached(mk: int, op_str: str, imm_parse_cache: dict[str, int | None]) -> tuple[int, int, int, int, tuple[int, ...], int, int, tuple[int, ...], int]:
    """Deterministically parse operand stack deltas, barrel shifts, and numeric immediates."""
    sp_sub_v = 0
    if mk == 4 and op_str[:3] == 'sp,':
        sm = _SP_SUB_RE.match(op_str)
        if sm:
            sv = _parse_int(sm.group(1))
            if sv is not None and 0 < sv:
                if 'lsl #12' in op_str:
                    sv *= 4096
                if sv <= 65536:
                    sp_sub_v = sv
    stk_neg_v = 0
    if mk == 15 and 'sp, #-' in op_str:
        for imm_tok in _IMM_RE.findall(op_str):
            iv = _parse_int(imm_tok)
            if iv is not None and -4096 <= iv < 0 and (-iv > stk_neg_v):
                stk_neg_v = -iv
    sp_off_v = -1
    if '[sp,' in op_str:
        sp_pos = op_str.find('[sp,')
        h_sp = op_str.find('#', sp_pos + 4)
        if h_sp >= 0:
            b_sp = op_str.find(']', h_sp + 1)
            if b_sp > h_sp + 1:
                sp_tok = op_str[h_sp + 1:b_sp].strip()
                off_v = imm_parse_cache.get(sp_tok)
                if off_v is None and sp_tok not in imm_parse_cache:
                    off_v = _parse_int(sp_tok)
                    imm_parse_cache[sp_tok] = off_v
                if off_v is not None and 0 <= off_v <= 65536:
                    sp_off_v = off_v
    inl_lsl = inl_lsr = inl_asr = inl_ror = 0
    inl_svs_list: list[int] = []
    if (1 <= mk <= 6 or mk == 18 or mk == 19) and ',' in op_str and ('lsl' in op_str or 'lsr' in op_str or 'asr' in op_str or ('ror' in op_str) or ('rrx' in op_str)):
        fast_shift_done = False
        cpos = op_str.rfind(',')
        if cpos >= 0:
            tail_sh = op_str[cpos + 1:].lstrip()
            sh_head = tail_sh[:3]
            if sh_head in ('lsl', 'lsr', 'asr', 'ror') and (len(tail_sh) == 3 or tail_sh[3] == ' ') and ('ls' not in op_str[:cpos]) and ('asr' not in op_str[:cpos]) and ('ror' not in op_str[:cpos]) and ('rrx' not in op_str[:cpos]):
                rest_sh = tail_sh[3:].lstrip()
                if not rest_sh:
                    fast_shift_done = True
                elif rest_sh[0] == '#':
                    sv_tok = rest_sh[1:].strip()
                    sv_c = imm_parse_cache.get(sv_tok)
                    if sv_c is None and sv_tok not in imm_parse_cache:
                        sv_c = _parse_int(sv_tok)
                        if len(sv_tok) <= 4:
                            imm_parse_cache[sv_tok] = sv_c
                    if sv_c is not None:
                        fast_shift_done = True
                        if 0 < sv_c < 64:
                            inl_svs_list.append(sv_c)
                elif rest_sh[0].isalpha():
                    fast_shift_done = True
                if fast_shift_done:
                    if sh_head == 'lsl':
                        inl_lsl = 1
                    elif sh_head == 'lsr':
                        inl_lsr = 1
                    elif sh_head == 'asr':
                        inl_asr = 1
                    else:
                        inl_ror = 1
        if not fast_shift_done:
            for sh_kind, sh_imm_tok in _INLINE_SHIFT_RE.findall(op_str):
                if sh_kind == 'lsl':
                    inl_lsl += 1
                elif sh_kind == 'lsr':
                    inl_lsr += 1
                elif sh_kind == 'asr':
                    inl_asr += 1
                else:
                    inl_ror += 1
                if sh_imm_tok:
                    sv = imm_parse_cache.get(sh_imm_tok)
                    if sv is None and sh_imm_tok not in imm_parse_cache:
                        sv = _parse_int(sh_imm_tok)
                        if len(sh_imm_tok) <= 4:
                            imm_parse_cache[sh_imm_tok] = sv
                    if sv is not None and 0 < sv < 64:
                        inl_svs_list.append(sv)
    imm_avs_list: list[int] = []
    if '#' in op_str and (not 12 <= mk <= 16) and (not (mk == 4 and op_str[:3] == 'sp,')):
        hpos = op_str.find('#')
        tail = op_str[hpos + 1:]
        if tail[-2:] == ']!':
            tok_s = tail[:-2]
        elif tail[-1:] == ']':
            tok_s = tail[:-1]
        else:
            tok_s = tail
        imm_vals: Any = None
        cached_imm = imm_parse_cache.get(tok_s)
        if cached_imm is not None:
            imm_vals = (cached_imm,)
        elif tok_s and (tok_s[0].isdigit() or tok_s[0] == '-') and ('#' not in tok_s) and (',' not in tok_s) and (']' not in tok_s) and ('!' not in tok_s) and ('_' not in tok_s) and (' ' not in tok_s) and (tok_s[:2] == '0x' or tok_s[:3] == '-0x' or (tok_s.isascii() and (tok_s.isdigit() or (tok_s[0] == '-' and tok_s[1:].isdigit())))):
            try:
                parsed_imm = int(tok_s, 0)
                if len(tok_s) <= 4:
                    imm_parse_cache[tok_s] = parsed_imm
                imm_vals = (parsed_imm,)
            except ValueError:
                imm_vals = None
        if imm_vals is None:
            fast_vals: list[int] = []
            fast_ok = True
            for seg in op_str.split('#')[1:]:
                tok_f = seg.split(',', 1)[0].rstrip(']! ')
                if not tok_f or '_' in tok_f or ' ' in tok_f or (not tok_f[0].isdigit() and tok_f[0] != '-'):
                    fast_ok = False
                    break
                piv = imm_parse_cache.get(tok_f)
                if piv is None:
                    if tok_f in imm_parse_cache:
                        fast_ok = False
                        break
                    piv = _parse_int(tok_f)
                    if len(tok_f) <= 4:
                        imm_parse_cache[tok_f] = piv
                    if piv is None:
                        fast_ok = False
                        break
                fast_vals.append(piv)
            if fast_ok and fast_vals:
                imm_vals = fast_vals
            else:
                imm_vals = []
                for imm_tok in _IMM_RE.findall(op_str):
                    piv = imm_parse_cache.get(imm_tok)
                    if piv is None and imm_tok not in imm_parse_cache:
                        piv = _parse_int(imm_tok)
                        if len(imm_tok) <= 4:
                            imm_parse_cache[imm_tok] = piv
                    if piv is not None:
                        imm_vals.append(piv)
        for iv in imm_vals:
            imm_avs_list.append(-iv if iv < 0 else iv)
    return (inl_lsl, inl_lsr, inl_asr, inl_ror, tuple(inl_svs_list), sp_sub_v, stk_neg_v, tuple(imm_avs_list), sp_off_v)

def extract_features_from_code(code: bytes, vaddr: int, abi: str, isa_mode: str | None=None, code_intervals: list[tuple[int, int, str]] | None=None, *, _require_entry_mode: bool=False, _compute_visible_hash: bool=True) -> tuple[list[float], dict[str, Any]]:
    """Deterministically extract 104 flattening-invariant features from a function slice.

    ``code_intervals`` optionally provides AAELF32 mapping-symbol sub-ranges
    ``(start_rel, end_rel, kind)`` where ``kind`` is ``"arm"``, ``"thumb"``, or ``"data"``.
    """
    if not isinstance(code, (bytes, bytearray, memoryview)):
        raise ValueError('code_must_be_bytes')
    if isinstance(code, memoryview) and (code.ndim != 1 or code.itemsize != 1):
        raise ValueError('code_must_be_1d_bytes')
    if isinstance(vaddr, bool) or not isinstance(vaddr, int) or vaddr < 0:
        raise ValueError(f'invalid_vaddr:{vaddr!r}')
    if abi not in SUPPORTED_ABIS:
        raise ValueError(f'unsupported_abi:{abi}')
    if isa_mode is None:
        isa_mode = 'arm64' if abi == 'aarch64' else 'thumb'
    if abi == 'aarch64' and isa_mode != 'arm64':
        raise ValueError(f'unsupported_isa_mode:{abi}:{isa_mode}')
    if abi == 'armeabi-v7a' and isa_mode not in ('thumb', 'arm'):
        raise ValueError(f'unsupported_isa_mode:{abi}:{isa_mode}')
    max_va = 1 << 32 if abi == 'armeabi-v7a' else 1 << 64
    if vaddr >= max_va or vaddr + len(code) > max_va:
        raise ValueError(f'vaddr_out_of_abi_range:{abi}:{vaddr:#x}:{len(code)}')
    validated_ivs: list[tuple[int, int, str]] | None = None
    if code_intervals is not None:
        if not isinstance(code_intervals, (list, tuple)):
            raise ValueError('code_intervals_must_be_sequence')
        if len(code_intervals) > _MAX_CODE_INTERVALS:
            raise ValueError(f'too_many_code_intervals:{len(code_intervals)}')
        allowed_kinds = ('arm64', 'data') if abi == 'aarch64' else ('arm', 'thumb', 'data')
        validated_ivs = []
        for entry in code_intervals:
            if not isinstance(entry, (list, tuple)) or len(entry) != 3 or isinstance(entry[0], bool) or isinstance(entry[1], bool) or (not isinstance(entry[0], int)) or (not isinstance(entry[1], int)) or (not isinstance(entry[2], str)):
                raise ValueError('invalid_code_interval_entry')
            rel_start, rel_end, kind = (entry[0], entry[1], entry[2])
            if rel_end <= rel_start:
                raise ValueError(f'invalid_empty_or_inverted_code_interval:{rel_start}:{rel_end}')
            if kind not in allowed_kinds:
                raise ValueError(f'incompatible_interval_kind:{abi}:{kind}')
            validated_ivs.append((rel_start, rel_end, kind))
        if _require_entry_mode and validated_ivs:
            entry_kinds = {kind for start, end, kind in validated_ivs if start <= 0 < end}
            if entry_kinds != {isa_mode}:
                raise ValueError('invalid_or_conflicting_function_entry')
        for rel_start, rel_end, kind in validated_ivs:
            if kind != 'data':
                align_mask = 1 if kind == 'thumb' else 3
                if vaddr + rel_start & align_mask != 0 or rel_end - rel_start & align_mask != 0:
                    raise ValueError(f'misaligned_code_interval:{abi}:{kind}')
    if _require_entry_mode and vaddr % (2 if isa_mode == 'thumb' else 4):
        raise ValueError('misaligned_function_entry')
    byte_size = len(code)
    disasm_truncated = False
    has_unexamined_code = False
    ordered_ivs: list[tuple[int, int, str]] | None = None
    if validated_ivs is not None:
        ordered_ivs = sorted(validated_ivs, key=lambda iv: (iv[0], iv[1]))
        prev_end: int | None = None
        for rel_start, rel_end, _kind in ordered_ivs:
            if prev_end is not None and rel_start < prev_end:
                raise ValueError(f'overlapping_code_intervals:{rel_start}<{prev_end}')
            prev_end = rel_end
        if byte_size > 0:
            covered = 0
            covered_code = 0
            for rel_start, rel_end, kind in ordered_ivs:
                if rel_end <= 0:
                    continue
                if rel_start > covered:
                    break
                seg_s = max(covered, rel_start)
                seg_e = min(rel_end, byte_size)
                if seg_e > seg_s:
                    if kind != 'data':
                        covered_code += seg_e - seg_s
                    covered = seg_e
                    if covered >= byte_size or covered_code >= _MAX_DISASM_BYTES:
                        break
            if covered < byte_size and covered_code < _MAX_DISASM_BYTES:
                raise ValueError(f'incomplete_code_intervals:{covered}<{byte_size}')
    n_insns = 0
    literal_pool_bytes = 0
    decoded_bytes = 0
    examined_bytes = 0
    code_bytes_examined = 0
    thumb_insns = 0
    vis_hasher = hashlib.sha256() if _compute_visible_hash else None
    if vis_hasher is not None:
        vis_hasher.update(f'{abi}|{isa_mode}|{byte_size}|'.encode('ascii'))
    imm_parse_cache = _get_imm_parse_cache()
    is_aarch64 = abi == 'aarch64'
    insn_cache = _get_insn_cache(is_aarch64)
    insn_cache_get = insn_cache.get
    cnts = [0] * 20
    lsl_c = lsr_c = asr_c = ror_c = hw_c = 0
    non_sp_store_c = pc_rel_c = 0
    call_c = cond_br_c = uncond_br_c = indir_br_c = 0
    pure_mul_c = bcf_mul_c = pending_mul = 0
    prev_was_div = False
    u64_ind_c = 0
    stack_frame_bytes = 0
    max_sp_offset = 0
    imm_total = 0
    imm_0xff = 0
    imm_low_mask = 0
    imm_gf256 = 0
    imm_hmac = 0
    imm_256 = 0
    imm_loop_16_64 = 0
    imm_loop_10_14 = 0
    shift_total = 0
    shift_32_total = 0
    shift_chacha = shift_salsa = shift_sha256 = shift_md5 = 0
    distinct_shift_imms: set[int] = set()
    distinct_large_imms: set[int] = set()
    imm_low_byte_hist = [0] * 256
    data_bigrams = [0] * 25
    data_bigram_total = 0
    prev_data_cat = -1
    prev_is_ctrl = False
    ctrl_to_data = ctrl_to_ctrl = 0
    curr_data_run = max_data_run = 0
    func_start = vaddr
    func_end = vaddr + byte_size
    contig_4 = not ordered_ivs and isa_mode != 'thumb'
    addr_to_idx: dict[int, int] = {}
    branch_records: list[tuple[int, int, int, bool, bool]] = []
    terminal_idxs: set[int] = set()
    hex_target_findall = _HEX_TARGET_RE.findall
    parse_int = _parse_int
    compile_insn_entry = _compile_insn_cache_entry
    op_cache_cap = _OP_PARSE_CACHE_CAP
    seg_plan: list[tuple[str, int, int, str]] = []
    cursor = 0
    if ordered_ivs:
        for rel_start, rel_end, kind in ordered_ivs:
            s = max(cursor, min(max(0, rel_start), byte_size))
            e = max(s, min(max(0, rel_end), byte_size))
            if e <= s:
                continue
            cursor = e
            sub_mode = 'data' if kind == 'data' else 'arm64' if abi == 'aarch64' else 'thumb' if kind == 'thumb' else 'arm'
            seg_plan.append((kind, s, e, sub_mode))
    else:
        capped_bytes = min(byte_size, _MAX_DISASM_BYTES)
        if byte_size > _MAX_DISASM_BYTES:
            disasm_truncated = True
            has_unexamined_code = True
        seg_plan.append(('code', 0, capped_bytes, isa_mode))
    budget_hit = False
    for kind, s, e, sub_mode in seg_plan:
        if budget_hit:
            if kind != 'data':
                disasm_truncated = True
                has_unexamined_code = True
                break
            continue
        if kind == 'data':
            dlen = e - s
            literal_pool_bytes += dlen
            examined_bytes += dlen
            if vis_hasher is not None:
                vis_hasher.update(f'D:{s}:{e};'.encode('ascii'))
            continue
        rem_insns = _MAX_DISASM_INSNS - n_insns
        if ordered_ivs:
            align_mask = 1 if kind == 'thumb' else 3
            rem_code_aligned = _MAX_DISASM_BYTES - code_bytes_examined & ~align_mask
            if rem_insns <= 0 or rem_code_aligned <= 0:
                disasm_truncated = True
                has_unexamined_code = True
                budget_hit = True
                break
            sub_e = min(e, s + rem_code_aligned)
            if sub_e < e:
                disasm_truncated = True
                has_unexamined_code = True
                budget_hit = True
        else:
            sub_e = e
        cs = _get_disassembler(abi, sub_mode)
        chunk = code[s:sub_e] if isinstance(code, bytes) else bytes(code[s:sub_e])
        is_sub_thumb = sub_mode == 'thumb'
        hit_insn_cap = False
        last_end_addr = vaddr + s
        pending_mul = 0
        prev_was_div = False
        fast_decoded = _decode_chunk_word_cached(cs, chunk, vaddr + s, sub_mode, rem_insns, _get_word_cache(sub_mode), imm_parse_cache) if not is_sub_thumb and len(chunk) >= 4 and (rem_insns > 0) else None
        if fast_decoded is not None:
            fast_entries, fast_hit_cap = fast_decoded
            seg_base = vaddr + s
            for wi, (mk, aux, cat, flags, extra, tva_fast) in enumerate(fast_entries):
                idx = n_insns
                n_insns += 1
                addr = seg_base + (wi << 2)
                decoded_bytes += 4
                last_end_addr = addr + 4
                if not contig_4:
                    addr_to_idx[addr] = idx
                cnts[mk] += 1
                if pending_mul:
                    if flags & 1:
                        bcf_mul_c += 1
                        pending_mul = 0
                    elif mk != 11:
                        pending_mul -= 1
                if flags & 1022:
                    if flags & 256:
                        if flags & 2:
                            prev_was_div = True
                        elif prev_was_div and flags & 4:
                            prev_was_div = False
                        else:
                            pure_mul_c += 1
                            pending_mul = 2
                            prev_was_div = False
                    else:
                        if prev_was_div:
                            prev_was_div = False
                        if flags & 512:
                            hw_c += 1
                    if flags & 120:
                        if flags & 8:
                            non_sp_store_c += 1
                        if flags & 16:
                            pc_rel_c += 1
                        if flags & 32:
                            indir_br_c += 1
                        if flags & 64:
                            u64_ind_c += 1
                    if not aux and flags & 128:
                        terminal_idxs.add(idx)
                elif prev_was_div:
                    prev_was_div = False
                if aux:
                    if aux == 1:
                        call_c += 1
                    elif aux == 2 or aux == 3:
                        is_cond_br = aux == 3
                        if is_cond_br:
                            cond_br_c += 1
                        else:
                            uncond_br_c += 1
                            terminal_idxs.add(idx)
                        if tva_fast is not None:
                            branch_records.append((idx, addr, tva_fast, is_cond_br, func_start <= tva_fast < func_end))
                    elif aux == 4:
                        indir_br_c += 1
                        terminal_idxs.add(idx)
                    elif aux == 6:
                        terminal_idxs.add(idx)
                if extra is not None:
                    sp_info, shift_info, imm_info = extra
                    if sp_info is not None:
                        sp_sub_v, stk_neg_v, sp_off_v = sp_info
                        if sp_sub_v:
                            stack_frame_bytes += sp_sub_v
                        if stk_neg_v > stack_frame_bytes:
                            stack_frame_bytes = stk_neg_v
                        if sp_off_v > max_sp_offset:
                            max_sp_offset = sp_off_v
                    if shift_info is not None:
                        inl_lsl, inl_lsr, inl_asr, inl_ror, sh_tot, sh_32, sh_u64, sh_ch, sh_sa, sh_s2, sh_m5, sh_vals = shift_info
                        if inl_lsl:
                            lsl_c += inl_lsl
                        if inl_lsr:
                            lsr_c += inl_lsr
                        if inl_asr:
                            asr_c += inl_asr
                        if inl_ror:
                            ror_c += inl_ror
                        if sh_tot:
                            shift_total += sh_tot
                            shift_32_total += sh_32
                            u64_ind_c += sh_u64
                            shift_chacha += sh_ch
                            shift_salsa += sh_sa
                            shift_sha256 += sh_s2
                            shift_md5 += sh_m5
                            if len(sh_vals) == 1:
                                distinct_shift_imms.add(sh_vals[0])
                            else:
                                distinct_shift_imms.update(sh_vals)
                    if imm_info is not None:
                        imm_tot, imm_lows, sp_hits, lg_imms = imm_info
                        imm_total += imm_tot
                        if imm_tot == 1:
                            imm_low_byte_hist[imm_lows[0]] += 1
                        else:
                            for lb in imm_lows:
                                imm_low_byte_hist[lb] += 1
                        if sp_hits is not None:
                            sp0, spl, spg, sph, sp2, s16, s10 = sp_hits
                            imm_0xff += sp0
                            imm_low_mask += spl
                            imm_gf256 += spg
                            imm_hmac += sph
                            imm_256 += sp2
                            imm_loop_16_64 += s16
                            imm_loop_10_14 += s10
                        if lg_imms:
                            if len(lg_imms) == 1:
                                distinct_large_imms.add(lg_imms[0])
                            else:
                                distinct_large_imms.update(lg_imms)
                if cat < 5:
                    if prev_data_cat >= 0:
                        data_bigrams[prev_data_cat * 5 + cat] += 1
                        data_bigram_total += 1
                    prev_data_cat = cat
                    if idx > 0 and prev_is_ctrl:
                        ctrl_to_data += 1
                    prev_is_ctrl = False
                    curr_data_run += 1
                    if curr_data_run > max_data_run:
                        max_data_run = curr_data_run
                else:
                    if idx > 0 and prev_is_ctrl:
                        ctrl_to_ctrl += 1
                    prev_is_ctrl = True
                    curr_data_run = 0
            if fast_hit_cap:
                disasm_truncated = True
                has_unexamined_code = True
                hit_insn_cap = True
                budget_hit = True
        else:
            for addr, sz, mnem, op_str in cs.disasm_lite(chunk, vaddr + s, count=rem_insns + 1):
                if n_insns >= _MAX_DISASM_INSNS:
                    disasm_truncated = True
                    has_unexamined_code = True
                    hit_insn_cap = True
                    budget_hit = True
                    break
                idx = n_insns
                n_insns += 1
                decoded_bytes += sz
                last_end_addr = addr + sz
                if is_sub_thumb:
                    thumb_insns += 1
                if not contig_4:
                    addr_to_idx[addr] = idx
                ikey = (mnem, op_str)
                ientry = insn_cache_get(ikey)
                if ientry is None:
                    if mnem == 'b' or mnem[:2] == 'b.':
                        mk = 0
                        aux = 2 if mnem == 'b' or mnem == 'b.al' else 3
                        cat = 5
                        flags = 0
                        extra = None
                    elif mnem in ('cbz', 'cbnz'):
                        mk = 19
                        aux = 3
                        cat = 5
                        flags = 1 if '#1' in op_str or '#0x1' in op_str else 0
                        extra = None
                    elif mnem in ('tbz', 'tbnz'):
                        mk = 19
                        aux = 3
                        cat = 5
                        flags = 1 if '#0,' in op_str or '#0x0,' in op_str or '#1' in op_str or ('#0x1' in op_str) else 0
                        extra = None
                    else:
                        ientry = compile_insn_entry(is_aarch64, mnem, op_str, imm_parse_cache)
                        mk, aux, cat, flags, extra = ientry
                        if extra is None or extra[2] is None or (not extra[2][3]) or (len(insn_cache) <= 8192):
                            if len(insn_cache) > op_cache_cap:
                                insn_cache.clear()
                            insn_cache[ikey] = ientry
                else:
                    mk, aux, cat, flags, extra = ientry
                cnts[mk] += 1
                if pending_mul:
                    if flags & 1:
                        bcf_mul_c += 1
                        pending_mul = 0
                    elif mk != 11:
                        pending_mul -= 1
                if flags & 1022:
                    if flags & 256:
                        if flags & 2:
                            prev_was_div = True
                        elif prev_was_div and flags & 4:
                            prev_was_div = False
                        else:
                            pure_mul_c += 1
                            pending_mul = 2
                            prev_was_div = False
                    else:
                        if prev_was_div:
                            prev_was_div = False
                        if flags & 512:
                            hw_c += 1
                    if flags & 120:
                        if flags & 8:
                            non_sp_store_c += 1
                        if flags & 16:
                            pc_rel_c += 1
                        if flags & 32:
                            indir_br_c += 1
                        if flags & 64:
                            u64_ind_c += 1
                    if not aux and flags & 128:
                        terminal_idxs.add(idx)
                elif prev_was_div:
                    prev_was_div = False
                if aux:
                    if aux == 1:
                        call_c += 1
                    elif aux == 2 or aux == 3:
                        is_cond_br = aux == 3
                        if is_cond_br:
                            cond_br_c += 1
                        else:
                            uncond_br_c += 1
                            terminal_idxs.add(idx)
                        rpos = op_str.rfind('#0x')
                        if rpos >= 0:
                            try:
                                tva: int | None = int(op_str[rpos + 1:], 16)
                            except ValueError:
                                hm = hex_target_findall(op_str)
                                tva = parse_int(hm[-1]) if hm else None
                        else:
                            hm = hex_target_findall(op_str)
                            tva = parse_int(hm[-1]) if hm else None
                        if tva is not None:
                            branch_records.append((idx, addr, tva, is_cond_br, func_start <= tva < func_end))
                    elif aux == 4:
                        indir_br_c += 1
                        terminal_idxs.add(idx)
                    elif aux == 6:
                        terminal_idxs.add(idx)
                if extra is not None:
                    sp_info, shift_info, imm_info = extra
                    if sp_info is not None:
                        sp_sub_v, stk_neg_v, sp_off_v = sp_info
                        if sp_sub_v:
                            stack_frame_bytes += sp_sub_v
                        if stk_neg_v > stack_frame_bytes:
                            stack_frame_bytes = stk_neg_v
                        if sp_off_v > max_sp_offset:
                            max_sp_offset = sp_off_v
                    if shift_info is not None:
                        inl_lsl, inl_lsr, inl_asr, inl_ror, sh_tot, sh_32, sh_u64, sh_ch, sh_sa, sh_s2, sh_m5, sh_vals = shift_info
                        if inl_lsl:
                            lsl_c += inl_lsl
                        if inl_lsr:
                            lsr_c += inl_lsr
                        if inl_asr:
                            asr_c += inl_asr
                        if inl_ror:
                            ror_c += inl_ror
                        if sh_tot:
                            shift_total += sh_tot
                            shift_32_total += sh_32
                            u64_ind_c += sh_u64
                            shift_chacha += sh_ch
                            shift_salsa += sh_sa
                            shift_sha256 += sh_s2
                            shift_md5 += sh_m5
                            if len(sh_vals) == 1:
                                distinct_shift_imms.add(sh_vals[0])
                            else:
                                distinct_shift_imms.update(sh_vals)
                    if imm_info is not None:
                        imm_tot, imm_lows, sp_hits, lg_imms = imm_info
                        imm_total += imm_tot
                        if imm_tot == 1:
                            imm_low_byte_hist[imm_lows[0]] += 1
                        else:
                            for lb in imm_lows:
                                imm_low_byte_hist[lb] += 1
                        if sp_hits is not None:
                            sp0, spl, spg, sph, sp2, s16, s10 = sp_hits
                            imm_0xff += sp0
                            imm_low_mask += spl
                            imm_gf256 += spg
                            imm_hmac += sph
                            imm_256 += sp2
                            imm_loop_16_64 += s16
                            imm_loop_10_14 += s10
                        if lg_imms:
                            if len(lg_imms) == 1:
                                distinct_large_imms.add(lg_imms[0])
                            else:
                                distinct_large_imms.update(lg_imms)
                if cat < 5:
                    if prev_data_cat >= 0:
                        data_bigrams[prev_data_cat * 5 + cat] += 1
                        data_bigram_total += 1
                    prev_data_cat = cat
                    if idx > 0 and prev_is_ctrl:
                        ctrl_to_data += 1
                    prev_is_ctrl = False
                    curr_data_run += 1
                    if curr_data_run > max_data_run:
                        max_data_run = curr_data_run
                else:
                    if idx > 0 and prev_is_ctrl:
                        ctrl_to_ctrl += 1
                    prev_is_ctrl = True
                    curr_data_run = 0
        sub_examined = last_end_addr - (vaddr + s) if hit_insn_cap else sub_e - s
        code_bytes_examined += sub_examined
        examined_bytes += sub_examined
        if vis_hasher is not None:
            vis_hasher.update(f'C:{sub_mode}:{s}:{s + sub_examined}:'.encode('ascii'))
            vis_hasher.update(memoryview(chunk)[:sub_examined])
    if ordered_ivs and cursor < byte_size and (not budget_hit):
        disasm_truncated = True
        has_unexamined_code = True
    if n_insns < MIN_FUNC_INSNS:
        abstention_reason: str | None = 'insn_count_budget_exhausted' if has_unexamined_code else 'too_few_instructions'
    else:
        abstention_reason = None
    if vis_hasher is not None:
        vis_hasher.update(f"|T:{int(disasm_truncated)}|R:{abstention_reason or 'ok'}".encode('ascii'))
        scorer_visible_sha256 = vis_hasher.hexdigest()
    else:
        scorer_visible_sha256 = ''
    if n_insns == 0:
        empty_feats = [0.0] * len(FEATURE_NAMES)
        empty_feats[_ISA_THUMB_IDX] = 1.0 if abi == 'armeabi-v7a' and isa_mode == 'thumb' else 0.0
        return (empty_feats, {'n_insns': 0, 'orig_byte_size': byte_size, 'decoded_bytes': 0, 'examined_bytes': examined_bytes, 'literal_pool_bytes': literal_pool_bytes, 'disasm_truncated': disasm_truncated, 'abstention_reason': abstention_reason, 'scorer_visible_sha256': scorer_visible_sha256, 'fla_dispatcher_suspected': False, 'mba_sub_suspected': False})
    leaders: set[int] = {0}
    back_edges = 0
    tight_back_edges = 0
    use_contig_4 = contig_4 and decoded_bytes == n_insns * 4
    for term_idx in terminal_idxs:
        if term_idx + 1 < n_insns:
            leaders.add(term_idx + 1)
    for br_idx, br_addr, tva, is_cond, in_func in branch_records:
        if br_idx + 1 < n_insns:
            leaders.add(br_idx + 1)
        if in_func:
            if use_contig_4:
                rel_t = tva - func_start
                t_idx: int | None = rel_t >> 2 if rel_t >= 0 and rel_t & 3 == 0 and (rel_t >> 2 < n_insns) else None
            else:
                t_idx = addr_to_idx.get(tva)
            if t_idx is not None:
                leaders.add(t_idx)
            if tva <= br_addr:
                back_edges += 1
                if 0 < br_addr - tva <= 256:
                    tight_back_edges += 1
    sorted_leaders = sorted(leaders)
    n_blocks = len(sorted_leaders)
    leader_to_bid = {l_idx: b_id for b_id, l_idx in enumerate(sorted_leaders)}
    in_deg = [0] * n_blocks
    out_deg = [0] * n_blocks
    br_by_end: dict[int, tuple[int, bool, bool]] = {br_idx: (tva, is_cond, in_func) for br_idx, _br_addr, tva, is_cond, in_func in branch_records}
    for b_id, start_idx in enumerate(sorted_leaders):
        end_idx = sorted_leaders[b_id + 1] - 1 if b_id + 1 < n_blocks else n_insns - 1
        rec = br_by_end.get(end_idx)
        if rec is None:
            if b_id + 1 < n_blocks and end_idx not in terminal_idxs:
                out_deg[b_id] += 1
                in_deg[b_id + 1] += 1
        else:
            tva, is_cond, in_func = rec
            if is_cond and b_id + 1 < n_blocks:
                out_deg[b_id] += 1
                in_deg[b_id + 1] += 1
            if in_func:
                if use_contig_4:
                    rel_t = tva - func_start
                    t_idx = rel_t >> 2 if rel_t >= 0 and rel_t & 3 == 0 and (rel_t >> 2 < n_insns) else None
                else:
                    t_idx = addr_to_idx.get(tva)
                if t_idx is not None and t_idx in leader_to_bid:
                    tb = leader_to_bid[t_idx]
                    out_deg[b_id] += 1
                    in_deg[tb] += 1
    in_deg_sorted = sorted(in_deg)
    out_deg_sorted = sorted(out_deg)
    in_max = in_deg_sorted[-1] if in_deg_sorted else 0
    out_max = out_deg_sorted[-1] if out_deg_sorted else 0
    eor_c = cnts[1]
    ror_c += cnts[2]
    add_c = cnts[3]
    sub_c = cnts[4]
    and_c = cnts[5]
    orr_c = cnts[6]
    lsl_c += cnts[7]
    lsr_c += cnts[8]
    asr_c += cnts[9]
    rev_c = cnts[10]
    mul_c = cnts[11]
    ldrb_c = cnts[12]
    strb_c = cnts[13]
    load_w_c = cnts[14]
    store_w_c = cnts[15]
    pc_rel_c += cnts[16]
    mov_wide_c = cnts[17]
    mov_copy_c = cnts[18]
    cmp_c = cnts[19]
    inv_n = 1.0 / n_insns
    total_shifts = lsl_c + lsr_c + asr_c + ror_c
    data_ops = float(eor_c + add_c + sub_c + and_c + orr_c + total_shifts + rev_c + mul_c + hw_c + 1)
    all_loads = ldrb_c + load_w_c
    all_stores = strb_c + store_w_c
    all_mem = float(all_loads + all_stores + 1)
    prime_mul_c = max(0, pure_mul_c - bcf_mul_c)
    eff_stack = max(stack_frame_bytes, max_sp_offset)
    invalid_bytes = max(0, examined_bytes - decoded_bytes - literal_pool_bytes)
    examined_denom = max(examined_bytes, 1)
    feats: list[float] = [math.log1p(n_insns), math.log1p(byte_size), (invalid_bytes + literal_pool_bytes) / examined_denom, decoded_bytes * inv_n, eor_c * inv_n, add_c * inv_n, sub_c * inv_n, and_c * inv_n, orr_c * inv_n, lsl_c * inv_n, lsr_c * inv_n, asr_c * inv_n, ror_c * inv_n, rev_c * inv_n, mul_c * inv_n, hw_c * inv_n, eor_c / data_ops, add_c / data_ops, sub_c / data_ops, (and_c + orr_c) / data_ops, total_shifts / data_ops, ror_c / (eor_c + add_c + 1.0), eor_c / (add_c + sub_c + 1.0), min(and_c, orr_c, sub_c) / data_ops, math.log1p(eff_stack), 1.0 if 48 <= eff_stack <= 128 else 0.0, 1.0 if 224 <= eff_stack <= 416 else 0.0, 1.0 if eff_stack >= 960 else 0.0, math.log1p(max_sp_offset), ldrb_c * inv_n, strb_c * inv_n, (load_w_c + store_w_c) * inv_n, (ldrb_c + strb_c) / all_mem, all_stores / all_mem, pc_rel_c * inv_n, literal_pool_bytes / examined_denom, imm_0xff / (imm_total + 1.0), imm_low_mask / (imm_total + 1.0), min(imm_gf256 / 2.0, 1.0), min(imm_hmac / 2.0, 1.0), min(imm_256 / 2.0, 1.0), shift_chacha / (shift_total + 1.0), shift_salsa / (shift_total + 1.0), shift_sha256 / (shift_total + 1.0), shift_md5 / (shift_total + 1.0), min(len(distinct_shift_imms) / 16.0, 1.0), mov_wide_c * inv_n, min(len(distinct_large_imms) / 32.0, 1.0), min(imm_loop_16_64 / 4.0, 1.0), min(imm_loop_10_14 / 4.0, 1.0), _shannon_entropy_hist256(imm_low_byte_hist, imm_total) / 8.0, imm_total / data_ops, n_blocks * inv_n, cond_br_c * inv_n, uncond_br_c * inv_n, indir_br_c * inv_n, call_c * inv_n, _quantile_sorted(in_deg_sorted, 0.5), _quantile_sorted(in_deg_sorted, 0.9), math.log1p(in_max), _quantile_sorted(out_deg_sorted, 0.9), math.log1p(out_max), back_edges / max(n_blocks, 1), tight_back_edges / max(back_edges, 1)]
    inv_bg = 1.0 / max(data_bigram_total, 1)
    feats.extend((v * inv_bg for v in data_bigrams))
    inv_edges = 1.0 / max(n_insns - 1, 1)
    isa_thumb_val = 1.0 if thumb_insns == n_insns else 0.0 if thumb_insns == 0 else thumb_insns / n_insns
    crypto_rot_sum = shift_chacha + shift_salsa + shift_sha256 + shift_md5
    feats.extend([ctrl_to_data * inv_edges, isa_thumb_val, ctrl_to_ctrl * inv_edges, cmp_c * inv_n, mov_copy_c * inv_n, math.log1p(max_data_run), (data_ops - 1.0) * inv_n, prime_mul_c / data_ops, rev_c / data_ops, (ldrb_c + strb_c) / data_ops, u64_ind_c / data_ops, ror_c / (total_shifts + 1.0), non_sp_store_c / (non_sp_store_c + 2.0), crypto_rot_sum / (shift_32_total + 1.0), min(prime_mul_c, ror_c + lsr_c) / data_ops])
    meta = {'n_insns': n_insns, 'orig_byte_size': byte_size, 'decoded_bytes': decoded_bytes, 'examined_bytes': examined_bytes, 'literal_pool_bytes': literal_pool_bytes, 'disasm_truncated': disasm_truncated, 'abstention_reason': abstention_reason, 'scorer_visible_sha256': scorer_visible_sha256, 'cfg_blocks': n_blocks, 'cfg_in_deg_max': in_max, 'cfg_out_deg_max': out_max, 'back_edges': back_edges, 'fla_dispatcher_suspected': bool(in_max >= 6 or (indir_br_c >= 1 and back_edges >= 2 and (n_blocks >= 6)) or (cond_br_c >= 6 and cmp_c * inv_n >= 0.1 and (back_edges >= 2))), 'mba_sub_suspected': bool(min(and_c, orr_c, sub_c) / data_ops >= 0.09)}
    return (feats, meta)

def _validate_feature_vector(features: Any) -> list[float]:
    if type(features) not in (list, tuple):
        raise ValueError('features_must_be_sequence')
    if len(features) != len(FEATURE_NAMES):
        raise ValueError(f'feature_dim_mismatch:{len(features)}')
    out: list[float] = []
    append = out.append
    isfinite = math.isfinite
    for idx, v in enumerate(features):
        tv = type(v)
        if tv is float:
            if not isfinite(v):
                raise ValueError(f'nonfinite_feature:{idx}')
            append(v)
        elif tv is int:
            try:
                fv = float(v)
            except OverflowError as exc:
                raise ValueError(f'nonfinite_feature:{idx}') from exc
            if not isfinite(fv):
                raise ValueError(f'nonfinite_feature:{idx}')
            append(fv)
        elif isinstance(v, bool) or not isinstance(v, (int, float)) or (not isfinite(v)):
            raise ValueError(f'invalid_feature_value:{idx}')
        else:
            append(float(v))
    return out

def _softmax_temp(logits: list[float], temperature: float) -> list[float]:
    if isinstance(temperature, bool) or not isinstance(temperature, (int, float)) or (not math.isfinite(temperature)) or (not _MIN_TEMPERATURE <= temperature <= _MAX_TEMPERATURE):
        raise ValueError('invalid_softmax_temperature')
    isfinite = math.isfinite
    if temperature == 1.0:
        scaled = logits
        for v in scaled:
            if not isfinite(v):
                raise ValueError('nonfinite_logit')
    else:
        inv_t = 1.0 / temperature
        scaled = []
        for v in logits:
            if not isfinite(v):
                raise ValueError('nonfinite_logit')
            sv = v * inv_t
            if not isfinite(sv):
                raise ValueError('nonfinite_scaled_logit')
            scaled.append(sv)
    m = max(scaled)
    exps = [math.exp(v - m) for v in scaled]
    s = sum(exps)
    if not isfinite(s) or s <= 0.0:
        raise ValueError('nonfinite_softmax_denom')
    probs = [e / s for e in exps]
    for p in probs:
        if not isfinite(p):
            raise ValueError('nonfinite_probability')
    return probs

class NativeCryptoScorer:
    """Pure-Python stdlib scorer for bounded cross-ABI GBDT or MLP native crypto weights."""

    def __init__(self, weights: dict[str, Any]) -> None:
        validated = validate_weights_payload(weights)
        self._digest: str = str(validated['canonical_payload_sha256'])
        self._stable_digest: str = str(validated['fxapk_stable_digest'])
        self._branches: dict[str, dict[str, Any]] = {}
        n_classes = len(CLASSES)
        for abi in SUPPORTED_ABIS:
            br = validated['branches'][abi]
            model_type = br.get('model_type', 'mlp')
            cal = br['calibration']
            common = {'model_type': model_type, 'temperature': float(cal['temperature']), 'non_benign_threshold': float(cal['non_benign_threshold']), 'class_thresholds': {k: float(v) for k, v in cal['class_thresholds'].items()}}
            if model_type == 'gbdt':
                gbdt = br['gbdt']
                aux_benign = int(gbdt.get('aux_benign_classes', 0))
                n_raw_classes = n_classes + aux_benign
                trees_by_class: list[list[Any]] = [[] for _ in range(n_raw_classes)]
                for tree in gbdt['trees']:
                    cls_idx = int(tree['c'])
                    fa = tuple((int(x) for x in tree['f']))
                    ta = tuple((float(x) for x in tree['t']))
                    la = tuple((int(x) for x in tree['l']))
                    ra = tuple((int(x) for x in tree['r']))
                    va = tuple((float(x) for x in tree['v']))

                    def _build_nested(u: int) -> Any:
                        fi = fa[u]
                        if fi < 0:
                            return va[u]
                        return (fi, ta[u], _build_nested(la[u]), _build_nested(ra[u]))
                    trees_by_class[cls_idx].append(_build_nested(0))
                self._branches[abi] = {**common, 'aux_benign_classes': aux_benign, 'n_raw_classes': n_raw_classes, 'base_scores': tuple((float(v) for v in gbdt['base_scores'])), 'trees_by_class': tuple((tuple(ct) for ct in trees_by_class))}
            else:
                norm = br['normalization']
                mlp = br['mlp']
                inv_stds: list[float] = []
                for v in norm['std']:
                    inv_s = 1.0 / float(v)
                    if not math.isfinite(inv_s):
                        raise ValueError(f'nonpositive_or_underflow_std:{abi}')
                    inv_stds.append(inv_s)
                self._branches[abi] = {**common, 'mean': [float(v) for v in norm['mean']], 'inv_std': inv_stds, 'clip_lo': float(norm['clip'][0]), 'clip_hi': float(norm['clip'][1]), 'w1': [[float(x) for x in r] for r in mlp['w1']], 'b1': [float(v) for v in mlp['b1']], 'w2': [[float(x) for x in r] for r in mlp['w2']], 'b2': [float(v) for v in mlp['b2']], 'w3': [[float(x) for x in r] for r in mlp['w3']], 'b3': [float(v) for v in mlp['b3']]}

    @property
    def digest(self) -> str:
        return self._digest

    @property
    def stable_digest(self) -> str:
        return self._stable_digest

    @property
    def branch_model_types(self) -> dict[str, str]:
        return {abi: str(self._branches[abi]['model_type']) for abi in sorted(self._branches)}

    def _gbdt_raw_scores_fast(self, abi: str, x_raw: list[float]) -> list[float]:
        br = self._branches[abi]
        scores = list(br['base_scores'])
        isfinite = math.isfinite
        _type = type
        _tuple = tuple
        for cls_idx, cls_trees in enumerate(br['trees_by_class']):
            acc = scores[cls_idx]
            for node in cls_trees:
                while _type(node) is _tuple:
                    node = node[2] if x_raw[node[0]] <= node[1] else node[3]
                acc += node
            if not isfinite(acc):
                raise ValueError(f'nonfinite_raw_score:{abi}:{cls_idx}')
            scores[cls_idx] = acc
        return scores

    def _raw_scores_validated(self, abi: str, x_raw: list[float]) -> list[float]:
        br = self._branches[abi]
        if br['model_type'] == 'gbdt':
            return self._gbdt_raw_scores_fast(abi, x_raw)
        isfinite = math.isfinite
        mean = br['mean']
        inv_std = br['inv_std']
        lo = br['clip_lo']
        hi = br['clip_hi']
        mul = operator.mul
        x: list[float] = []
        for i in range(len(x_raw)):
            z = (x_raw[i] - mean[i]) * inv_std[i]
            if not isfinite(z):
                raise ValueError(f'nonfinite_norm_feature:{abi}:{i}')
            x.append(lo if z < lo else hi if z > hi else z)
        h1: list[float] = []
        for j, (row, bias) in enumerate(zip(br['w1'], br['b1'])):
            v = sum(map(mul, row, x)) + bias
            if not isfinite(v):
                raise ValueError(f'nonfinite_hidden1:{abi}:{j}')
            h1.append(v if v > 0.0 else 0.0)
        h2: list[float] = []
        for j, (row, bias) in enumerate(zip(br['w2'], br['b2'])):
            v = sum(map(mul, row, h1)) + bias
            if not isfinite(v):
                raise ValueError(f'nonfinite_hidden2:{abi}:{j}')
            h2.append(v if v > 0.0 else 0.0)
        logits: list[float] = []
        for cls_idx, (row, bias) in enumerate(zip(br['w3'], br['b3'])):
            lv = sum(map(mul, row, h2)) + bias
            if not isfinite(lv):
                raise ValueError(f'nonfinite_raw_score:{abi}:{cls_idx}')
            logits.append(lv)
        return logits

    def raw_scores(self, abi: str, features: list[float] | tuple[float, ...]) -> list[float]:
        """Compute full IEEE-754 float64 pre-softmax raw class scores for ``(abi, features)``."""
        if abi not in self._branches:
            raise ValueError(f'unsupported_abi:{abi}')
        x_raw = _validate_feature_vector(features)
        return self._raw_scores_validated(abi, x_raw)

    def _score_validated_features(self, x_raw: list[float], abi: str) -> dict[str, Any]:
        br = self._branches[abi]
        logits = self._raw_scores_validated(abi, x_raw)
        probs_raw = _softmax_temp(logits, br['temperature'])
        n_pub = len(CLASSES)
        if len(probs_raw) > n_pub:
            p_benign = probs_raw[0] + sum(probs_raw[n_pub:])
            if p_benign > 1.0:
                p_benign = 1.0
            probs = [p_benign, *probs_raw[1:n_pub]]
        else:
            p_benign = probs_raw[0]
            probs = probs_raw
        non_benign_score = max(0.0, min(1.0, 1.0 - p_benign))
        ranked = sorted(((i, CLASSES[i], probs[i]) for i in range(1, n_pub)), key=lambda item: (-item[2], item[0]))
        _, top1_name, top1_prob = ranked[0]
        _, top2_name, top2_prob = ranked[1]
        nb_thr = br['non_benign_threshold']
        cls_thr = br['class_thresholds'][top1_name]
        is_candidate = bool(non_benign_score >= nb_thr and top1_prob >= cls_thr)
        return {'evidence_level': 'heuristic_candidate', 'is_crypto_candidate': is_candidate, 'predicted_primitive': top1_name if is_candidate else 'benign', 'confidence': float(top1_prob if is_candidate else probs[0]), 'non_benign_score': float(non_benign_score), 'abstained': False, 'top2_candidates': [{'primitive': top1_name, 'probability': float(top1_prob)}, {'primitive': top2_name, 'probability': float(top2_prob)}], 'probabilities': {CLASSES[i]: float(probs[i]) for i in range(n_pub)}, 'thresholds_applied': {'non_benign_threshold': nb_thr, 'class_threshold': cls_thr}}

    def score_features(self, features: list[float], abi: str) -> dict[str, Any]:
        """Pure-Python stdlib inference (< 5 ms) from a 104-dim feature vector."""
        if abi not in self._branches:
            raise ValueError(f'unsupported_abi:{abi}')
        x_raw = _validate_feature_vector(features)
        return self._score_validated_features(x_raw, abi)

    def score_function(self, code: bytes, vaddr: int, abi: str, isa_mode: str | None=None, symbol_name: str='', elf_sha256: str='', code_intervals: list[tuple[int, int, str]] | None=None) -> dict[str, Any]:
        """Extract features and score a single function slice (abstains when n_insns < 4)."""
        if abi not in self._branches:
            raise ValueError(f'unsupported_abi:{abi}')
        if isa_mode is None:
            isa_mode = 'arm64' if abi == 'aarch64' else 'thumb'
        feats, feat_meta = extract_features_from_code(code, vaddr, abi, isa_mode=isa_mode, code_intervals=code_intervals, _require_entry_mode=True, _compute_visible_hash=False)
        br = self._branches[abi]
        if feat_meta['n_insns'] < MIN_FUNC_INSNS:
            return {'evidence_level': 'heuristic_candidate', 'is_crypto_candidate': False, 'predicted_primitive': 'benign', 'confidence': 0.0, 'non_benign_score': 0.0, 'abstained': True, 'reason': feat_meta.get('abstention_reason') or 'too_few_instructions', 'top2_candidates': [{'primitive': CLASSES[1], 'probability': 0.0}, {'primitive': CLASSES[2], 'probability': 0.0}], 'probabilities': {c: 1.0 if c == 'benign' else 0.0 for c in CLASSES}, 'thresholds_applied': {'non_benign_threshold': br['non_benign_threshold'], 'class_threshold': 0.0}, 'elf_sha256': elf_sha256, 'abi': abi, 'isa_mode': isa_mode, 'symbol_name': symbol_name, 'vaddr': vaddr, 'size': len(code), 'obfuscation_indicators': {'fla_dispatcher_suspected': False, 'mba_sub_suspected': False, 'cfg_blocks': feat_meta.get('cfg_blocks', 0), 'disasm_truncated': feat_meta['disasm_truncated']}}
        res = self.score_features(feats, abi)
        entry_addr = vaddr | 1 if abi == 'armeabi-v7a' and isa_mode == 'thumb' else vaddr
        out = {**res, 'elf_sha256': elf_sha256, 'abi': abi, 'isa_mode': isa_mode, 'symbol_name': symbol_name, 'vaddr': vaddr, 'size': len(code), 'obfuscation_indicators': {'fla_dispatcher_suspected': feat_meta['fla_dispatcher_suspected'], 'mba_sub_suspected': feat_meta['mba_sub_suspected'], 'cfg_blocks': feat_meta.get('cfg_blocks', 0), 'disasm_truncated': feat_meta['disasm_truncated']}}
        if res['is_crypto_candidate']:
            out['suggested_unicorn_verify'] = {'elf_va_start': vaddr, 'elf_va_end': vaddr + len(code), 'entry_addr': entry_addr, 'isa_mode': isa_mode, 'verification_only': True, 'note': 'Heuristic primitive locator only; run bounded Unicorn I/O check before confirming algorithm behavior. Never implies key recovery.'}
        return out

@_cache(maxsize=1)
def load_pinned_model() -> NativeCryptoScorer | None:
    try:
        with _resources("fxapk").joinpath("rules", "native_crypto_weights.v1.json").open("rb") as stream:
            raw = stream.read(2370269)
        if _sha256(raw).hexdigest() != "3dc1477864d2a75468c91fadb044aa5cccd5b092f932675bc4a7b50597193500":
            return None
        return NativeCryptoScorer(_json_loads(raw))
    except (OSError, ValueError, KeyError, TypeError):
        return None
