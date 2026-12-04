"""Static model kernel extracted from the validated R&D deliverable."""
from __future__ import annotations

from functools import lru_cache as _cache
from importlib.resources import files as _resources
from hashlib import sha256 as _sha256
from json import loads as _json_loads

import hashlib

import heapq

import json

import math

import sys

from collections import deque

from collections.abc import Mapping

from fractions import Fraction

from typing import Any

SCHEMA_VERSION = 'fxapk.dex_slice_heuristics.v1'

STABLE_DIGEST_NAMESPACE = 'fxapk.dex_slice_heuristics.v1'

DEFAULT_STEP_BUDGET = 64

MAX_STEP_BUDGET = 128

MAX_PREDECESSORS_PER_NODE = 64

MAX_FRONTIER_SIZE = 512

MAX_SCORED_NODES = 128

_MAX_INT_FIELD = 1 << 20

_MAX_NODE_STR_LEN = 4096

_MAX_TREES = 250

_MAX_NODES = 256

_MAX_DEPTH = 10

SLICE_FEATURE_NAMES: tuple[str, ...] = ('is_const_string', 'is_const_num', 'is_fill_array_data', 'is_sget_field', 'is_iget_field', 'is_invoke_static', 'is_invoke_virtual', 'is_bitwise_xor_shift', 'is_array_op', 'is_string_builder_concat', 'is_digest_call', 'is_base64_hex_call', 'is_zip_inflate_call', 'is_time_or_pkg_call', 'is_ui_or_log_noise', 'arg_is_key_slot', 'arg_is_iv_slot', 'arg_is_mode_slot', 'const_str_crypto_hint', 'dist_from_sink_norm', 'depth_in_slice_norm', 'caller_insns_log1p', 'target_insns_log1p', 'r8_short_obf_name_flag')

def _is_lower_hex64(val: Any) -> bool:
    return type(val) is str and len(val) == 64 and val.isascii() and all((c in '0123456789abcdef' for c in val))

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

def _strip_digests(payload: dict[str, Any]) -> dict[str, Any]:
    if type(payload) is not dict:
        raise ValueError('payload_must_be_dict')
    if len(payload) > 64:
        raise ValueError('canonical_json_budget_exceeded')
    return {k: v for k, v in payload.items() if k not in ('canonical_payload_sha256', 'fxapk_stable_digest')}

def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    clean = _clone_bounded_json(payload)
    return json.dumps(clean, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')

def canonical_json_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(_strip_digests(payload))).hexdigest()

def fxapk_stable_digest(payload: dict[str, Any], namespace: str=STABLE_DIGEST_NAMESPACE) -> str:
    d = hashlib.sha256()
    d.update(namespace.encode('utf-8'))
    d.update(b'\x00')
    d.update(_canonical_bytes(_strip_digests(payload)))
    return d.hexdigest()

def _validate_tree(tree: Any, n_features: int, tag: str) -> None:
    if type(tree) is not dict:
        raise ValueError(f'tree_not_object:{tag}')
    f_arr, t_arr, l_arr, r_arr, v_arr = (tree.get(k) for k in ('f', 't', 'l', 'r', 'v'))
    if type(f_arr) is not list or type(t_arr) is not list or type(l_arr) is not list or type(r_arr) is not list or type(v_arr) is not list:
        raise ValueError(f'tree_arrays_missing:{tag}')
    n = len(f_arr)
    if not 1 <= n <= _MAX_NODES or not len(t_arr) == len(l_arr) == len(r_arr) == len(v_arr) == n:
        raise ValueError(f'tree_shape_invalid:{tag}')
    visited_nodes: set[int] = {0}
    for idx in range(n):
        fi, ti, li, ri, vi = (f_arr[idx], t_arr[idx], l_arr[idx], r_arr[idx], v_arr[idx])
        if type(fi) is not int:
            raise ValueError(f'invalid_f:{tag}:{idx}')
        if not _finite_number(ti):
            raise ValueError(f'invalid_t:{tag}:{idx}')
        if not _finite_number(vi):
            raise ValueError(f'invalid_v:{tag}:{idx}')
        if type(li) is not int or type(ri) is not int:
            raise ValueError(f'invalid_child_type:{tag}:{idx}')
        if fi == -1:
            if li != -1 or ri != -1:
                raise ValueError('tree_leaf_children_invalid')
            continue
        if not 0 <= fi < n_features:
            raise ValueError(f'f_oob:{tag}:{idx}')
        if not idx < li < n or not idx < ri < n:
            raise ValueError(f'cyclic_or_oob_child:{tag}:{idx}')
        for child in (li, ri):
            if child in visited_nodes:
                raise ValueError('tree_shared_child_dag_rejected')
            visited_nodes.add(child)
    if len(visited_nodes) != n:
        raise ValueError('tree_unreachable_node')
    stack = [(0, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > _MAX_DEPTH:
            raise ValueError(f'tree_depth_exceeded:{tag}')
        if f_arr[node] != -1:
            stack.append((l_arr[node], depth + 1))
            stack.append((r_arr[node], depth + 1))

def _finite_number(value: Any) -> bool:
    return type(value) in (int, float) and -sys.float_info.max <= value <= sys.float_info.max

def validate_slice_weights_payload(payload: dict[str, Any]) -> dict[str, Any]:
    if type(payload) is not dict:
        raise ValueError('weights_root_not_object')
    if len(payload) > 64 or any((type(k) is not str or len(k) > 128 for k in payload)):
        raise ValueError('weights_root_invalid_keys')
    sv = payload.get('schema_version')
    if type(sv) is not str or sv != SCHEMA_VERSION:
        raise ValueError('unexpected_schema_version')
    fnames = payload.get('feature_names')
    if type(fnames) is not list or len(fnames) != len(SLICE_FEATURE_NAMES) or any((type(x) is not str for x in fnames)) or (tuple(fnames) != SLICE_FEATURE_NAMES):
        raise ValueError('feature_names_mismatch')
    base = payload.get('base_score')
    if not isinstance(base, (float, int)) or not _finite_number(base):
        raise ValueError('invalid_base_score')
    trees = payload.get('trees')
    if type(trees) is not list or not 1 <= len(trees) <= _MAX_TREES:
        raise ValueError('invalid_trees_list')
    bounds = [abs(base)]
    for ti, tr in enumerate(trees):
        _validate_tree(tr, len(SLICE_FEATURE_NAMES), f't{ti}')
        bounds.append(max((abs(v) for f, v in zip(tr['f'], tr['v']) if f == -1)))
    if max(bounds) > 1000000:
        raise ValueError('slice_logit_bound_exceeded')
    total = math.fsum(bounds)
    if total > 1000000 or (total == 1000000 and sum(map(Fraction, bounds)) > 1000000):
        raise ValueError('slice_logit_bound_exceeded')
    sha = payload.get('canonical_payload_sha256')
    sd = payload.get('fxapk_stable_digest')
    if not _is_lower_hex64(sha):
        raise ValueError('canonical_payload_sha256_mismatch')
    if not _is_lower_hex64(sd):
        raise ValueError('fxapk_stable_digest_mismatch')
    clean_payload = _clone_bounded_json(payload, max_depth=12, max_nodes=250000, max_str_bytes=524288)
    if canonical_json_sha256(clean_payload) != sha:
        raise ValueError('canonical_payload_sha256_mismatch')
    if fxapk_stable_digest(clean_payload) != sd:
        raise ValueError('fxapk_stable_digest_mismatch')
    return clean_payload

def _finite_nonneg_int(val: Any, default: int, field: str) -> int:
    if val is None:
        return default
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f'invalid_node_field:{field}')
    if isinstance(val, float) and (not math.isfinite(val)):
        raise ValueError(f'nonfinite_node_field:{field}')
    if val <= 0:
        return 0
    if val >= _MAX_INT_FIELD:
        return _MAX_INT_FIELD
    return int(val)

def _bounded_node_str(val: Any) -> str:
    if val is None:
        return ''
    if not isinstance(val, str):
        raise ValueError('node_str_field_must_be_str')
    if len(val) > _MAX_NODE_STR_LEN:
        return val[:_MAX_NODE_STR_LEN]
    return val

def _require_hashable_id(val: Any, label: str) -> Any:
    tv = type(val)
    if tv is str:
        if 0 < len(val) <= 256:
            return val
        raise ValueError(f'invalid_{label}_length')
    if tv is int:
        if -1000000000 <= val <= 1000000000:
            return val
        raise ValueError(f'invalid_{label}_range')
    raise ValueError(f'unhashable_{label}')

def _ordered_bounded_preds(edges: Mapping[str, Any], nid: str) -> list[str] | tuple[str, ...]:
    """Require strictly ordered predecessor adjacency (``list`` or ``tuple``); reject ``set``/unordered/non-iterables."""
    if not isinstance(edges, Mapping):
        raise ValueError('edges_must_be_mapping')
    raw_preds = edges.get(nid, ())
    if raw_preds is None:
        return ()
    tp = type(raw_preds)
    if tp is list or tp is tuple:
        return raw_preds[:MAX_PREDECESSORS_PER_NODE] if len(raw_preds) > MAX_PREDECESSORS_PER_NODE else raw_preds
    raise ValueError(f'edges_adjacency_must_be_ordered_list_or_tuple:{tp.__name__}')

def _extract_branch_features_into(node: dict[str, Any], out: list[float]) -> list[float]:
    """Fill a 24-float buffer deterministically from a Dalvik/bytecode branch node (zero list alloc)."""
    if type(node) is not dict and (not isinstance(node, dict)):
        raise ValueError('node_must_be_dict')
    op_raw = node.get('opcode')
    op = _bounded_node_str(op_raw).strip().lower()
    cal_raw = node.get('callee')
    callee_low = _bounded_node_str(cal_raw).strip().lower()
    cs_raw = node.get('const_str')
    const_s = _bounded_node_str(cs_raw)
    sl_raw = node.get('sink_slot')
    slot = _bounded_node_str(sl_raw).strip().lower()
    nm_raw = node.get('member_name')
    name = _bounded_node_str(nm_raw).strip()
    out[0] = 1.0 if op.startswith('const-string') else 0.0
    out[1] = 1.0 if op.startswith('const/') or op.startswith('const-wide') or op == 'const' else 0.0
    out[2] = 1.0 if 'fill-array-data' in op or op == 'new-array' or op == 'filled-new-array' else 0.0
    out[3] = 1.0 if op.startswith('sget') else 0.0
    out[4] = 1.0 if op.startswith('iget') else 0.0
    out[5] = 1.0 if op.startswith('invoke-static') else 0.0
    out[6] = 1.0 if op.startswith('invoke-virtual') or op.startswith('invoke-direct') or op.startswith('invoke-interface') else 0.0
    out[7] = 1.0 if op.startswith(('xor-', 'shl-', 'shr-', 'ushr-', 'and-', 'or-')) else 0.0
    if callee_low:
        out[8] = 1.0 if op.startswith('aget') or op.startswith('aput') or 'arraycopy' in callee_low or ('copyofrange' in callee_low) else 0.0
        out[9] = 1.0 if 'stringbuilder' in callee_low or 'concat' in callee_low or 'getbytes' in callee_low else 0.0
        out[10] = 1.0 if 'messagedigest' in callee_low or 'mac;->' in callee_low or 'digest' in callee_low else 0.0
        out[11] = 1.0 if 'base64' in callee_low or 'hex' in callee_low or 'parseint' in callee_low else 0.0
        out[12] = 1.0 if 'gzipinputstream' in callee_low or 'inflater' in callee_low or 'zipinputstream' in callee_low else 0.0
        out[13] = 1.0 if 'currenttimemillis' in callee_low or 'getpackagename' in callee_low or 'nanotime' in callee_low else 0.0
        out[14] = 1.0 if 'android/util/log' in callee_low or 'android/view/' in callee_low or 'android/widget/' in callee_low or ('android/graphics/' in callee_low) or ('recyclerview' in callee_low) or ('toast' in callee_low) or ('printstream' in callee_low) else 0.0
    else:
        out[8] = 1.0 if op.startswith('aget') or op.startswith('aput') else 0.0
        out[9] = out[10] = out[11] = out[12] = out[13] = out[14] = 0.0
    out[15] = 1.0 if slot == 'key' else 0.0
    out[16] = 1.0 if slot == 'iv' else 0.0
    out[17] = 1.0 if slot == 'mode' else 0.0
    str_hint = 0.0
    if const_s:
        up = const_s.upper()
        if 'AES/' in up or 'CBC' in up or 'GCM' in up or ('ECB' in up) or ('PKCS5' in up) or ('NOPADDING' in up) or ('SHA-256' in up) or ('MD5' in up):
            str_hint = 1.0
        elif len(const_s) in (12, 16, 24, 32, 44, 64) and const_s.isascii():
            str_hint = 0.75
    out[18] = str_hint
    dist_raw = node.get('dist_from_sink', 0)
    dist = dist_raw if type(dist_raw) is int and 0 <= dist_raw <= _MAX_INT_FIELD else _finite_nonneg_int(dist_raw, 0, 'dist_from_sink')
    depth_raw = node.get('depth', 0)
    depth = depth_raw if type(depth_raw) is int and 0 <= depth_raw <= _MAX_INT_FIELD else _finite_nonneg_int(depth_raw, 0, 'depth')
    ci_raw = node.get('caller_insns', 16)
    caller_insns = ci_raw if type(ci_raw) is int and 0 <= ci_raw <= _MAX_INT_FIELD else _finite_nonneg_int(ci_raw, 16, 'caller_insns')
    ti_raw = node.get('target_insns', 16)
    target_insns = ti_raw if type(ti_raw) is int and 0 <= ti_raw <= _MAX_INT_FIELD else _finite_nonneg_int(ti_raw, 16, 'target_insns')
    out[19] = min(dist / 64.0, 1.0)
    out[20] = min(depth / 12.0, 1.0)
    out[21] = math.log1p(caller_insns)
    out[22] = math.log1p(target_insns)
    out[23] = 1.0 if name and len(name) <= 2 and name.isascii() and name.isalnum() else 0.0
    return out

def extract_branch_features(node: dict[str, Any]) -> list[float]:
    """Deterministically extract 24 static Dalvik/bytecode branch features (strings capped <= 4096 chars)."""
    return _extract_branch_features_into(node, [0.0] * 24)

class DexSliceRanker:
    """Zero-dependency pure-Python GBDT branch scorer for 64-step bounded DEX backward slicing."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = validate_slice_weights_payload(payload)
        self._digest = str(self._payload['canonical_payload_sha256'])
        self._stable_digest = str(self._payload['fxapk_stable_digest'])
        self._base = float(self._payload['base_score'])
        self._trees = [([int(v) for v in tr['f']], [float(v) for v in tr['t']], [int(v) for v in tr['l']], [int(v) for v in tr['r']], [float(v) for v in tr['v']]) for tr in self._payload['trees']]
        self._packed_trees = [tuple(((fi, v_arr[i] if fi == -1 else t_arr[i], l_arr[i], r_arr[i]) for i, fi in enumerate(f_arr))) for f_arr, t_arr, l_arr, r_arr, v_arr in self._trees]
        tree_roots: list[Any] = []
        for f_arr, t_arr, l_arr, r_arr, v_arr in self._trees:

            def _compile_node(idx: int, _f: list[int]=f_arr, _t: list[float]=t_arr, _l: list[int]=l_arr, _r: list[int]=r_arr, _v: list[float]=v_arr) -> Any:
                fi = _f[idx]
                if fi == -1:
                    return (-1, _v[idx], None, None)
                return (fi, _t[idx], _compile_node(_l[idx]), _compile_node(_r[idx]))
            tree_roots.append(_compile_node(0))
        self._tree_roots = tuple(tree_roots)

    @property
    def digest(self) -> str:
        return self._digest

    @property
    def stable_digest(self) -> str:
        return self._stable_digest

    def _raw_score_clean(self, clean: list[float]) -> float:
        z = self._base
        for fi, tv, lc, rc in self._tree_roots:
            while fi >= 0:
                fi, tv, lc, rc = lc if clean[fi] <= tv else rc
            z += tv
        return z

    def raw_score(self, features: list[float]) -> float:
        if type(features) is not list and type(features) is not tuple:
            raise ValueError('features_must_be_list_or_tuple')
        if len(features) != len(SLICE_FEATURE_NAMES):
            raise ValueError(f'feature_dim_mismatch:{len(features)}')
        clean: list[float] = []
        for idx, val in enumerate(features):
            if not _finite_number(val):
                raise ValueError(f'nonfinite_or_invalid_feature:{idx}')
            clean.append(float(val))
        score = self._raw_score_clean(clean)
        if not math.isfinite(score):
            raise ValueError('nonfinite_slice_logit')
        return score

    def _sigmoid(self, z: float) -> float:
        if not math.isfinite(z):
            raise ValueError('nonfinite_slice_logit')
        if z >= 0.0:
            ez = math.exp(-z)
            return 1.0 / (1.0 + ez)
        ez = math.exp(z)
        return ez / (1.0 + ez)

    def score_features(self, features: list[float]) -> float:
        return self._sigmoid(self.raw_score(features))

    def score_branch(self, node: dict[str, Any]) -> float:
        return self._sigmoid(self._raw_score_clean(extract_branch_features(node)))

    @staticmethod
    def _validate_budget(budget: int) -> int:
        if isinstance(budget, bool) or not isinstance(budget, int) or (not 1 <= budget <= MAX_STEP_BUDGET):
            raise ValueError(f'invalid_step_budget:must_be_in_[1,{MAX_STEP_BUDGET}]')
        return budget

    def guided_backward_slice(self, nodes: Mapping[str, dict[str, Any]], edges: Mapping[str, list[str] | tuple[str, ...]], sink_id: str, budget: int=DEFAULT_STEP_BUDGET) -> dict[str, Any]:
        """Priority-guided bounded backward slice with ordered adjacency & insertion-counter tie-break."""
        if not isinstance(nodes, Mapping):
            raise ValueError('nodes_must_be_mapping')
        if not isinstance(edges, Mapping):
            raise ValueError('edges_must_be_mapping')
        _require_hashable_id(sink_id, 'sink_id')
        eff_budget = self._validate_budget(budget)
        visited: set[str] = set()
        order: list[str] = []
        seq = 0
        heap: list[tuple[float, int, str]] = [(-1.0, seq, sink_id)]
        seen_enqueued: set[str] = {sink_id}
        scored_nodes = 0
        frontier_capped = False
        heappop = heapq.heappop
        heappush = heapq.heappush
        extract_into = _extract_branch_features_into
        raw_clean = self._raw_score_clean
        sigmoid_fn = self._sigmoid
        probabilities: dict[tuple[float, ...], float] = {}
        fv_buf = [0.0] * 24
        while heap and len(order) < eff_budget:
            _neg_p, _seq, nid = heappop(heap)
            if nid in visited or nid not in nodes:
                continue
            if type(nodes[nid]) is not dict and (not isinstance(nodes[nid], dict)):
                raise ValueError(f'node_must_be_dict:{nid}')
            visited.add(nid)
            order.append(nid)
            for pred in _ordered_bounded_preds(edges, nid):
                _require_hashable_id(pred, 'pred_id')
                if pred not in seen_enqueued and pred in nodes:
                    if len(heap) >= MAX_FRONTIER_SIZE or scored_nodes >= MAX_SCORED_NODES:
                        frontier_capped = True
                        break
                    seen_enqueued.add(pred)
                    features = tuple(extract_into(nodes[pred], fv_buf))
                    p = probabilities.get(features)
                    if p is None:
                        p = sigmoid_fn(raw_clean(fv_buf))
                        probabilities[features] = p
                    scored_nodes += 1
                    seq += 1
                    heappush(heap, (-p, seq, pred))
        return {'evidence_level': 'heuristic_candidate', 'strategy': 'guided_slice_ranker', 'budget': eff_budget, 'steps_used': len(order), 'scored_nodes': scored_nodes, 'frontier_capped': frontier_capped, 'visited_order': order, 'weights_digest': self.digest}

    @staticmethod
    def keyword_rule_slice(nodes: Mapping[str, dict[str, Any]], edges: Mapping[str, list[str] | tuple[str, ...]], sink_id: str, budget: int=DEFAULT_STEP_BUDGET) -> dict[str, Any]:
        """Static keyword/API rule baseline under the exact same ordered adjacency & budget/cap."""
        if not isinstance(nodes, Mapping) or not isinstance(edges, Mapping):
            raise ValueError('nodes_and_edges_must_be_mappings')
        _require_hashable_id(sink_id, 'sink_id')
        eff_budget = DexSliceRanker._validate_budget(budget)
        visited: set[str] = set()
        order: list[str] = []
        seq = 0
        heap: list[tuple[float, int, str]] = [(-10.0, seq, sink_id)]
        enq: set[str] = {sink_id}
        scored = 0
        while heap and len(order) < eff_budget:
            _, _, nid = heapq.heappop(heap)
            if nid in visited or nid not in nodes:
                continue
            if not isinstance(nodes[nid], dict):
                raise ValueError(f'node_must_be_dict:{nid}')
            visited.add(nid)
            order.append(nid)
            for pred in _ordered_bounded_preds(edges, nid):
                _require_hashable_id(pred, 'pred_id')
                if pred not in enq and pred in nodes:
                    if len(heap) >= MAX_FRONTIER_SIZE or scored >= MAX_SCORED_NODES:
                        break
                    enq.add(pred)
                    seq += 1
                    scored += 1
                    fv = extract_branch_features(nodes[pred])
                    kw_hits = fv[2] + fv[3] + fv[7] + fv[8] + fv[9] + fv[10] + fv[11] + fv[12] + fv[13] + fv[18] - 2.0 * fv[14]
                    heapq.heappush(heap, (-kw_hits, seq, pred))
        return {'evidence_level': 'heuristic_candidate', 'strategy': 'keyword_rule_baseline', 'budget': eff_budget, 'steps_used': len(order), 'scored_nodes': scored, 'visited_order': order}

    @staticmethod
    def slot_only_slice(nodes: Mapping[str, dict[str, Any]], edges: Mapping[str, list[str] | tuple[str, ...]], sink_id: str, budget: int=DEFAULT_STEP_BUDGET) -> dict[str, Any]:
        """Deterministic slot-only baseline under the exact same ordered adjacency & budget/cap."""
        if not isinstance(nodes, Mapping) or not isinstance(edges, Mapping):
            raise ValueError('nodes_and_edges_must_be_mappings')
        _require_hashable_id(sink_id, 'sink_id')
        eff_budget = DexSliceRanker._validate_budget(budget)
        visited: set[str] = set()
        order: list[str] = []
        seq = 0
        heap: list[tuple[int, int, str]] = [(0, seq, sink_id)]
        enq: set[str] = {sink_id}
        scored = 0
        while heap and len(order) < eff_budget:
            _, _, nid = heapq.heappop(heap)
            if nid in visited or nid not in nodes:
                continue
            if not isinstance(nodes[nid], dict):
                raise ValueError(f'node_must_be_dict:{nid}')
            visited.add(nid)
            order.append(nid)
            for pred in _ordered_bounded_preds(edges, nid):
                _require_hashable_id(pred, 'pred_id')
                if pred not in enq and pred in nodes:
                    if len(heap) >= MAX_FRONTIER_SIZE or scored >= MAX_SCORED_NODES:
                        break
                    p_node = nodes[pred]
                    if not isinstance(p_node, dict):
                        raise ValueError(f'node_must_be_dict:{pred}')
                    enq.add(pred)
                    seq += 1
                    scored += 1
                    slot = _bounded_node_str(p_node.get('sink_slot', '')).strip().lower()
                    prio = 0 if slot in ('key', 'iv', 'mode') else 1
                    heapq.heappush(heap, (prio, seq, pred))
        return {'evidence_level': 'heuristic_candidate', 'strategy': 'slot_only_baseline', 'budget': eff_budget, 'steps_used': len(order), 'scored_nodes': scored, 'visited_order': order}

    @staticmethod
    def unguided_bfs_slice(nodes: Mapping[str, dict[str, Any]], edges: Mapping[str, list[str] | tuple[str, ...]], sink_id: str, budget: int=DEFAULT_STEP_BUDGET) -> dict[str, Any]:
        """Deterministic unguided BFS baseline under the exact same ordered adjacency & budget/cap."""
        if not isinstance(nodes, Mapping) or not isinstance(edges, Mapping):
            raise ValueError('nodes_and_edges_must_be_mappings')
        _require_hashable_id(sink_id, 'sink_id')
        eff_budget = DexSliceRanker._validate_budget(budget)
        visited: set[str] = set()
        order: list[str] = []
        q: deque[str] = deque([sink_id])
        enq: set[str] = {sink_id}
        enqueued_count = 0
        while q and len(order) < eff_budget:
            nid = q.popleft()
            if nid in visited or nid not in nodes:
                continue
            if not isinstance(nodes[nid], dict):
                raise ValueError(f'node_must_be_dict:{nid}')
            visited.add(nid)
            order.append(nid)
            for pred in _ordered_bounded_preds(edges, nid):
                _require_hashable_id(pred, 'pred_id')
                if pred not in enq and pred in nodes:
                    if len(q) >= MAX_FRONTIER_SIZE or enqueued_count >= MAX_SCORED_NODES:
                        break
                    enq.add(pred)
                    enqueued_count += 1
                    q.append(pred)
        return {'evidence_level': 'heuristic_candidate', 'strategy': 'unguided_bfs', 'budget': eff_budget, 'steps_used': len(order), 'scored_nodes': enqueued_count, 'visited_order': order}

@_cache(maxsize=1)
def load_pinned_model() -> DexSliceRanker | None:
    try:
        with _resources("fxapk").joinpath("rules", "dex_slice_heuristics.v1.json").open("rb") as stream:
            raw = stream.read(21385)
        if _sha256(raw).hexdigest() != "20fa36f832b828c2eae181f711256fbfdec25f82dd889223c148ef3d9199496d":
            return None
        return DexSliceRanker(_json_loads(raw))
    except (OSError, ValueError, KeyError, TypeError):
        return None
