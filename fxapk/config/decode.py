"""多层解码：把下载/抓到的远程配置**原始字节**链式解成明文，抽出其中的域名/IP 池。

涉诈远程配置常见套壳：JSON 之上叠 gzip / base64 / AES（信封式）任意组合。本模块做**有界深度**的链式
尝试（gzip → base64 → AES → JSON/文本），命中即返回成功的解码步序（``decode_chain``）。对称解密复用
``core.appcrypto``（同一份 CryptoRecipe / decrypt_envelope），域名/IP 清洗复用 ``core.textutil``。

纯离线、绝不联网、绝不抛：任一层失败静默降级，全链走不通 → ``decoded=False``（保留原始供人工）。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from html.parser import HTMLParser
import json
import logging
import re
import zlib
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from fxapk.config.models import (
    DecodeBudget,
    HARD_MAX_BLOB_BYTES,
    HARD_MAX_RAW_RECIPES,
    HARD_MAX_RECIPES,
)
from fxapk.core import textutil
from fxapk.core.appcrypto import (
    CryptoRecipe,
    ParsedRecipeList,
    _bounded_timestamp_text,
    _eligible_recipe_exceeds_limits,
    _iter_raw_recipe_entries,
    _normalize_algo,
    _normalize_encoding,
    _normalize_iv_derive,
    _normalize_mode_and_segment,
    _normalize_padding,
    _recipe_dedup_key,
    _recipe_fields_within_bounds,
    _recipe_validation_work,
    _track_authentication_rejection,
    _typed_recipe_decode_allowed,
    decrypt_bytes,
)

logger = logging.getLogger(__name__)

# 解码工作集上限（5 MiB 硬帽，防超大 blob / 压缩炸弹拖垮解码）。
_MAX_BLOB_BYTES = HARD_MAX_BLOB_BYTES
# 有界 BFS 默认参数（具体运行由 DecodeBudget 约束并封顶）。
_MAX_DEPTH = 5
_MAX_FRONTIER = 24
_INFLATE_CHUNK_BYTES = 64 * 1024

_URL_RE = re.compile(r"""(?:https?|wss?|mqtt)://[^\s"'`<>()\[\]{}\\^|,;]+""", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"""(?<![\w@./-])(?=[A-Za-z0-9.-]{1,253}(?![A-Za-z0-9.-]))((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24})(?![\w.-])"""
)
_IPV4_RE = re.compile(r"""(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])""")
# 规范 base64 文本形态：仅 base64 字母表 + 4 的倍数（含 padding）。
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
# 严格 hex 文本形态：仅 ASCII 十六进制字符、无空白、无 0x 前缀、偶数长度且至少 2 字节。
_STRICT_HEX_RE = re.compile(r"^[0-9A-Fa-f]{4,}$")
# HTML 死信箱正文剥离（如 telegra.ph）：仅提取语义正文容器，剔除平台外框 chrome 链接。
_HTML_LEAF_TAGS: frozenset[str] = frozenset({"p", "pre"})
_HTML_BLOCK_TAGS: frozenset[str] = frozenset({
    "div", "p", "pre", "li", "ul", "ol", "tr", "td", "th",
    "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "section", "article",
    "aside", "main", "header", "footer", "nav", "br", "hr", "dd", "dt",
    "figcaption", "details", "summary",
})
_HTML_VOID_BLOCK_TAGS: frozenset[str] = frozenset({"br", "hr"})
_HTML_SKIP_TAGS: frozenset[str] = frozenset({
    "script", "style", "head", "nav", "footer", "header", "noscript", "title",
})
_HTML_CHROME_HOSTS: frozenset[str] = frozenset({
    "telegra.ph", "telegram.org", "t.me", "pastebin.com",
    "github.com", "githubusercontent.com", "gitee.com",
    "w3.org",
})
_HTML_B64_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])(?:[A-Za-z_][A-Za-z0-9_-]{0,31}=)?([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=_-])"
)
_HTML_HEX_TOKEN_RE = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{16,})(?![0-9A-Fa-f])")
_HTML_FEED_CHUNK_CHARS = 64 * 1024
_MAX_HTML_EVENTS = 100_000
_MAX_HTML_BLOCKS = 128
_MAX_HTML_CANDIDATES = 6
_MAX_HTML_TEXT_CHARS = 262_144
_MAX_HTML_REGEX_TOKENS = 256
_MAX_HTML_TOKEN_LEN = 65_536
_MAX_DOH_TXT_ANSWERS = 16

_ExplicitRecipe = tuple[list[str], CryptoRecipe]
_StepRecipe = tuple[tuple[str, ...], CryptoRecipe, str, str]
_FrontierState = tuple[bytes, tuple[str, ...], tuple[_StepRecipe | None, ...]]
_TransportShape = tuple[str, bool, bool]


@dataclass(frozen=True)
class DecodeResult:
    """一次多层解码的结果。``decoded=False`` 时 text/domains/ips 为空。"""

    decoded: bool
    text: str | None
    decode_chain: tuple[str, ...]
    domains: tuple[str, ...]
    ips: tuple[str, ...]
    fields: list[dict[str, str]] = field(default_factory=list)
    transforms: list[dict[str, Any]] = field(default_factory=list)
    rejection_reason: str | None = None


@dataclass
class _BudgetTracker:
    budget: DecodeBudget
    nodes_visited: int = 0
    total_branches: int = 0
    work_bytes: int = 0
    output_bytes: int = 0
    capped: bool = False
    exhausted: bool = False

    def remaining_work(self) -> int:
        return max(0, self.budget.max_work_bytes - self.work_bytes)

    def remaining_output(self) -> int:
        return max(0, self.budget.max_output_bytes - self.output_bytes)

    def charge_work(self, nbytes: int) -> bool:
        if nbytes > 0:
            self.work_bytes += nbytes
        if self.work_bytes > self.budget.max_work_bytes:
            self.exhausted = True
            return False
        return True

    def reserve_work(self, nbytes: int) -> bool:
        """Reserve work budget BEFORE allocation/transform so rejected work is accounted for."""
        if nbytes < 0:
            return False
        if self.work_bytes + nbytes > self.budget.max_work_bytes:
            self.exhausted = True
            return False
        self.work_bytes += nbytes
        return True

    def accept_output(self, nbytes: int) -> bool:
        if nbytes <= 0:
            return False
        if nbytes > self.budget.max_blob_bytes:
            self.capped = True
            return False
        if self.output_bytes + nbytes > self.budget.max_output_bytes:
            self.capped = True
            return False
        self.output_bytes += nbytes
        return True


@dataclass(frozen=True)
class _TerminalHit:
    text: str
    is_json: bool
    steps: tuple[str, ...]
    step_recipes: tuple[_StepRecipe | None, ...]
    domains: tuple[str, ...]
    ips: tuple[str, ...]


def _collect_explicit_recipes(
    recipe: CryptoRecipe | None,
    recipes: Sequence[CryptoRecipe] | Mapping[str, Any] | None,
    max_recipes: int,
    tracker: _BudgetTracker,
) -> tuple[list[_ExplicitRecipe], bool]:
    """收集调用方显式提供的配方候选（无猜测、无爆破），有界检查原始输入并保序去重，保留原始索引引用。"""
    cap = 0 if isinstance(max_recipes, bool) else max(0, min(int(max_recipes), HARD_MAX_RECIPES))
    if recipe is None and recipes is None:
        return ([], False)

    out: list[_ExplicitRecipe] = []
    seen: dict[tuple[Any, ...], list[str]] = {}
    inspected = 0
    truncated = (
        isinstance(recipes, Mapping) and recipes.get("recipes_truncated") is True
    ) or (isinstance(recipes, ParsedRecipeList) and recipes.truncated is True)

    def _consume(ref: str, item: Any) -> bool:
        nonlocal inspected, truncated
        if inspected >= HARD_MAX_RAW_RECIPES:
            truncated = True
            return False
        inspected += 1
        if not tracker.reserve_work(16):
            truncated = True
            return False
        if _eligible_recipe_exceeds_limits(item):
            # The sole format declaration must still report an invalid recipe,
            # not masquerade as an exploratory alternative cut short.
            if ref != "input.recipe":
                truncated = True
            return True
        work = _recipe_validation_work(item)
        if work is None:
            return True
        if not tracker.reserve_work(work):
            truncated = True
            return False
        rec = item if isinstance(item, CryptoRecipe) else CryptoRecipe.from_meta(item)
        if rec is None or not _typed_recipe_decode_allowed(rec) or not _recipe_fields_within_bounds(rec):
            return True
        ident = _recipe_dedup_key(rec)
        refs = [ref]
        if rec.recipes_truncated is True:
            truncated = True
        if rec.source_attribution_incomplete is True:
            refs.append("")  # Internal uncertainty marker, never a report reference.
        if ident in seen:
            for candidate_ref in refs:
                if len(seen[ident]) < HARD_MAX_RAW_RECIPES and candidate_ref not in seen[ident]:
                    seen[ident].append(candidate_ref)
            return True
        if len(out) >= cap:
            truncated = True
            return False
        seen[ident] = refs
        out.append((seen[ident], rec))
        return True

    if recipe is not None:
        if not _consume("input.recipe", recipe):
            return (out, truncated)

    if recipes is not None:
        single_ref = "meta.crypto_recipe"
        for ref, item in _iter_raw_recipe_entries(recipes, single_ref=single_ref):
            if not _consume(ref, item):
                break

    return (out, truncated)


def decode_config_blob(
    raw: bytes,
    *,
    recipe: CryptoRecipe | None = None,
    recipes: Sequence[CryptoRecipe] | Mapping[str, Any] | None = None,
    timestamp: int | str | None = None,
    budget: DecodeBudget | None = None,
    raw_deflate: bool = False,
) -> DecodeResult:
    """把远程配置原始字节链式解成明文并抽域名/IP。绝不抛、绝不联网。

    有界 BFS 依次尝试 gzip / zlib / raw-deflate / canonical base64 / strict hex 与显式配方
    AES（含认证 GCM）解密；全程执行节点、分支、深度、工作量、产出与 5 MiB 硬帽，拒绝畸形/
    尾随数据、未认证 GCM 与同层歧义解码（或受限流影响无法证明唯一的同层解码）。全链无果 → ``decoded=False``。
    """
    if not isinstance(raw, (bytes, bytearray)) or not raw:
        return DecodeResult(False, None, (), (), (), rejection_reason="empty_or_invalid_input")

    effective_budget = (budget or DecodeBudget()).normalized()
    if len(raw) > effective_budget.max_blob_bytes:
        return DecodeResult(False, None, (), (), (), rejection_reason="input_over_cap")
    if effective_budget.max_nodes_visited <= 0 or len(raw) > effective_budget.max_work_bytes:
        return DecodeResult(False, None, (), (), (), rejection_reason="budget_exhausted")

    data0 = bytes(raw)
    tracker = _BudgetTracker(effective_budget)
    if not tracker.charge_work(len(data0)):
        return DecodeResult(False, None, (), (), (), rejection_reason="budget_exhausted")
    explicit_recipes, recipes_truncated = _collect_explicit_recipes(
        recipe, recipes, effective_budget.max_recipes, tracker
    )

    # The singular recipe declares the input format; the recipe list is exploratory.
    declared = next((rec for _, rec in explicit_recipes if rec is recipe), None) if recipe is not None else None
    if recipe is not None and declared is None:
        reason = "budget_exhausted" if recipes_truncated else "invalid_authentication_recipe"
        return DecodeResult(False, None, (), (), (), rejection_reason=reason)
    auth_required = declared is not None and _is_gcm(declared)
    raw_auth_required = declared is not None and _is_raw_recipe(declared)
    raw_input_depth = 1 if raw_deflate is True else 0
    declared_transform_required = raw_auth_required or auth_required
    if declared_transform_required:
        explicit_recipes = [(refs, rec) for refs, rec in explicit_recipes if rec is declared]
    allows_declared_hex = any((rec.payload_encoding or "base64").strip().lower() == "hex" for _, rec in explicit_recipes)
    seen: set[tuple[bytes, tuple[str, ...], tuple[tuple[tuple[str, ...], str, str] | None, ...]]] = set()
    frontier: list[_FrontierState] = [(data0, (), ())]
    if raw_deflate is True:
        if (
            effective_budget.max_depth < 1 or effective_budget.max_branches_per_node < 1
            or effective_budget.max_total_branches < 1 or effective_budget.max_frontier < 1
        ):
            return DecodeResult(False, None, (), (), (), rejection_reason="budget_exhausted")
        unpacked, used, status = _inflate_bounded_tracked(
            data0, wbits=-15, max_bytes=min(effective_budget.max_blob_bytes, tracker.remaining_output()),
            max_work=tracker.remaining_work(),
        )
        tracker.charge_work(used)
        if unpacked is None or not tracker.accept_output(len(unpacked)):
            reason = "budget_exhausted" if status in {"work_exhausted", "output_capped", "ok"} else "invalid_raw_deflate"
            return DecodeResult(False, None, (), (), (), rejection_reason=reason)
        tracker.total_branches += 1
        frontier = [(unpacked, ("raw-deflate",), (None,))]
    last_chain: tuple[str, ...] = ()
    last_step_recipes: tuple[_StepRecipe | None, ...] = ()
    prior_depth_incomplete = False
    deferred_plain: list[_FrontierState] = []
    doh_rejection: str | None = None

    while frontier:
        depth = len(frontier[0][1])
        terminal_hits: list[_TerminalHit] = []
        expandable: list[
            tuple[bytes, str | None, tuple[str, ...], tuple[_StepRecipe | None, ...], _TransportShape | None, list[str] | None]
        ] = []
        frontier_truncated = False

        # Phase A: 完整审视当前层所有未访问节点，再决定唯一命中，防止限流隐藏同层替代解。
        for data, chain, step_recipes in frontier:
            if not tracker.reserve_work(len(data)):
                frontier_truncated = True
                break
            digest = hashlib.sha256(data).digest()
            provenance = tuple(None if step_recipe is None else (step_recipe[0], step_recipe[2], step_recipe[3]) for step_recipe in step_recipes)
            state_key = (digest, chain, provenance)
            if state_key in seen:
                continue
            if tracker.nodes_visited >= effective_budget.max_nodes_visited:
                tracker.exhausted = True
                frontier_truncated = True
                break
            seen.add(state_key)
            tracker.nodes_visited += 1
            last_chain = chain
            last_step_recipes = step_recipes

            if not tracker.reserve_work(len(data)):
                frontier_truncated = True
                break
            text = None if raw_auth_required and len(chain) == raw_input_depth else _as_text(data)
            if text is not None:
                if not tracker.reserve_work(1):
                    frontier_truncated = True
                    break
                if text and text[0].isspace() and not tracker.reserve_work(len(text) - 1):
                    frontier_truncated = True
                    break
                json_prefix = _starts_with_json(text)
                if not json_prefix and "html-peel" not in chain and _looks_like_html(text):
                    expandable.append((data, text, chain, step_recipes, None, None))
                    continue
                large_non_json = len(text) > 262_144 and not json_prefix
                if large_non_json and "aes" not in chain:
                    transport = _transport_shape(text, tracker)
                    if transport is None:
                        frontier_truncated = True
                        break
                    declared_hex_text = False
                    if allows_declared_hex and not (transport[1] or transport[2]):
                        if not tracker.reserve_work(len(text)):
                            frontier_truncated = True
                            break
                        declared_hex_text = re.fullmatch(r"[0-9a-fA-F \t\r\n\v\f]+", text) is not None
                    if transport[1] or transport[2] or declared_hex_text:
                        expandable.append((data, text, chain, step_recipes, transport, None))
                        continue
                if large_non_json and "aes" not in chain:
                    tracker.capped = True
                    frontier_truncated = True
                    break
                is_json = False
                if json_prefix:
                    if not tracker.reserve_work(len(text)):
                        frontier_truncated = True
                        break
                    if _json_structure_over_limit(text):
                        tracker.capped = True
                        frontier_truncated = True
                        break
                    # Strip and parse are separately bounded; no copy/parse before payment.
                    if not tracker.reserve_work(2 * len(text)):
                        frontier_truncated = True
                        break
                    parsed_obj = _parse_json_container(text)
                    is_json = parsed_obj is not None
                    if parsed_obj is not None:
                        doh = _extract_doh_json_envelope(parsed_obj, tracker)
                        if tracker.exhausted:
                            frontier_truncated = True
                            break
                        if doh is not None:
                            if "doh-txt" in chain:
                                doh_rejection = doh_rejection or "doh_nested_envelope"
                                continue
                            _doh_status, doh_raw_txts, doh_capped, doh_err = doh
                            if doh_capped:
                                tracker.capped = True
                                frontier_truncated = True
                            if doh_err is not None or not doh_raw_txts:
                                doh_rejection = doh_rejection or doh_err or "doh_no_txt_answer"
                                continue
                            expandable.append((data, text, chain, step_recipes, None, doh_raw_txts))
                            continue
                if not tracker.reserve_work(3 * len(text)):
                    frontier_truncated = True
                    break
                try:
                    domains, ips = _extract_endpoints(text)
                except _EndpointInspectionLimit:
                    tracker.capped = True
                    frontier_truncated = True
                    break
                applied_declared = any(used is not None and used[1] is declared for used in step_recipes)
                if (domains or ips or is_json) and (not declared_transform_required or applied_declared):
                    step = "json" if is_json else "text"
                    terminal_hits.append(
                        _TerminalHit(
                            text=text,
                            is_json=is_json,
                            steps=chain + (step,),
                            step_recipes=step_recipes + (None,),
                            domains=domains,
                            ips=ips,
                        )
                    )
                    continue

            expandable.append((data, text, chain, step_recipes, None, None))

        if terminal_hits:
            distinct_outputs = {(h.text, h.domains, h.ips) for h in terminal_hits}
            if len(distinct_outputs) > 1:
                return DecodeResult(
                    False,
                    None,
                    (),
                    (),
                    (),
                    [],
                    [],
                    rejection_reason="ambiguous_decode",
                )
            if frontier_truncated or prior_depth_incomplete or recipes_truncated:
                return DecodeResult(
                    False,
                    None,
                    (),
                    (),
                    (),
                    [],
                    [],
                    rejection_reason="budget_exhausted",
                )
            paths = {
                (hit.steps, tuple(None if used is None else (used[0], used[2], used[3]) for used in hit.step_recipes))
                for hit in terminal_hits
            }
            if len(paths) > 1:
                return DecodeResult(False, None, (), (), (), rejection_reason="ambiguous_provenance")
            chosen = terminal_hits[0]
            if (
                chosen.domains
                or chosen.ips
                or not deferred_plain
                or declared_transform_required
                or tracker.exhausted
                or tracker.capped
            ):
                if len(chosen.steps) == 1 and not tracker.accept_output(len(data0)):
                    return DecodeResult(False, None, (), (), (), rejection_reason="budget_exhausted")
                field_paths = _field_paths(
                    chosen.text, chosen.is_json, chosen.domains, chosen.ips,
                    tracker, min(effective_budget.max_blob_bytes, tracker.remaining_output()),
                )
                if field_paths is None:
                    return DecodeResult(
                        False, None, (), (), (), [], [], rejection_reason="budget_exhausted"
                    )
                return DecodeResult(
                    True,
                    chosen.text,
                    chosen.steps,
                    chosen.domains,
                    chosen.ips,
                    field_paths,
                    _transforms(chosen.steps, chosen.step_recipes, timestamp),
                )

        if not expandable or tracker.exhausted:
            if (
                not tracker.exhausted
                and not tracker.capped
                and not frontier_truncated
                and not prior_depth_incomplete
                and deferred_plain
            ):
                frontier = deferred_plain
                deferred_plain = []
                continue
            break
        if depth >= effective_budget.max_depth:
            tracker.capped = True
            break

        if recipes_truncated:
            tracker.capped = True
            prior_depth_incomplete = True

        # Phase B: 按硬帽展开下一层候选（所有变换在分配与尝试前检查预算/槽位）。
        nxt: list[_FrontierState] = []
        next_depth_incomplete = frontier_truncated
        doh_errors: list[str] = []
        for data, text, chain, step_recipes, transport, doh_raw_txts in expandable:
            if tracker.exhausted:
                next_depth_incomplete = True
                break
            if _expand_node(
                data,
                text,
                chain,
                step_recipes,
                explicit_recipes,
                timestamp,
                tracker,
                nxt,
                raw_auth_required=raw_auth_required and len(chain) == raw_input_depth,
                transport=transport,
                doh_raw_txts=doh_raw_txts,
                doh_errors=doh_errors,
                deferred_plain=deferred_plain,
            ):
                next_depth_incomplete = True
        if doh_errors and not doh_rejection:
            doh_rejection = doh_errors[0]

        prior_depth_incomplete = prior_depth_incomplete or next_depth_incomplete
        if not nxt or tracker.exhausted:
            if (
                not tracker.exhausted
                and not tracker.capped
                and not prior_depth_incomplete
                and deferred_plain
            ):
                frontier = deferred_plain
                deferred_plain = []
                continue
            break
        frontier = nxt

    reason = "budget_exhausted" if (tracker.exhausted or tracker.capped) else doh_rejection
    return DecodeResult(
        False,
        None,
        last_chain,
        (),
        (),
        [],
        _transforms(last_chain, last_step_recipes, timestamp),
        rejection_reason=reason,
    )


def _reject_nonfinite(_token: str) -> Any:
    raise ValueError("non-finite JSON constant")


def _field_paths(
    text: str,
    is_json: bool,
    domains: tuple[str, ...],
    ips: tuple[str, ...],
    tracker: _BudgetTracker,
    byte_cap: int,
) -> list[dict[str, str]] | None:
    """Annotate only original endpoints, or return None on budget exhaustion."""
    if not domains and not ips:
        return []

    # Bound the entry count by reserving fixed JSON overhead for every row.
    row_overhead = len('{"path": "", "value": "", "kind": "domain"}, ')
    entry_cap = (byte_cap - 2) // row_overhead
    endpoint_count = len(domains) + len(ips)
    if endpoint_count > entry_cap or not tracker.charge_work(endpoint_count):
        return None
    kinds = {**dict.fromkeys(domains, "domain"), **dict.fromkeys(ips, "ip")}
    paths: set[tuple[str, str]] = set()
    output_bytes = 2

    def add_path(host: str, path: str) -> bool:
        nonlocal output_bytes
        if not tracker.charge_work(1 + len(host) + len(path)):
            return False
        pair = (host, path)
        if pair in paths:
            return True
        # Twelve bytes per character also covers escaped non-BMP characters.
        projected = output_bytes + row_overhead + 12 * (len(host) + len(path))
        if len(paths) >= entry_cap or projected > byte_cap:
            return False
        paths.add(pair)
        output_bytes = projected
        return True

    if is_json:
        if not tracker.charge_work(1 + len(text)):
            return None
        pending = [("$", json.loads(text, parse_constant=_reject_nonfinite))]
        while pending:
            path, value = pending.pop()
            if isinstance(value, (dict, list)):
                # Reserve all child visits before enqueueing any of them.
                if not tracker.charge_work(len(value)):
                    return None
                children = value.items() if isinstance(value, dict) else enumerate(value)
                for key, child in children:
                    if isinstance(key, str):
                        if not tracker.charge_work(len(key)):
                            return None
                        identifier = re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key)
                        suffix_bound = 1 + len(key) if identifier else 4 + 6 * len(key)
                    else:
                        index = str(key)
                        suffix_bound = len(index) + 2
                    path_bound = len(path) + suffix_bound
                    if path_bound > byte_cap or not tracker.charge_work(path_bound):
                        return None
                    if isinstance(key, str):
                        suffix = f".{key}" if identifier else f"[{json.dumps(key, ensure_ascii=False)}]"
                    else:
                        suffix = f"[{index}]"
                    pending.append((path + suffix, child))
            elif isinstance(value, str):
                if not tracker.charge_work(3 * len(value)):
                    return None
                try:
                    leaf_domains, leaf_ips = _extract_endpoints(value)
                except _EndpointInspectionLimit:
                    return None
                for hosts in (leaf_domains, leaf_ips):
                    for host in hosts:
                        if not tracker.charge_work(1 + len(host)):
                            return None
                        if host in kinds and not add_path(host, path):
                            return None

    missing = set(kinds) - {value for value, _ in paths}
    offsets: dict[str, int] = {}
    if missing:
        for pattern in (_URL_RE, _DOMAIN_RE, _IPV4_RE):
            if not tracker.charge_work(len(text)):
                return None
            for match in pattern.finditer(text):
                if not tracker.charge_work(1 + match.end() - match.start()):
                    return None
                host = textutil.host_from_url(match.group(0)) if pattern is _URL_RE else match.group(1)
                ds: set[str] = set()
                ps: set[str] = set()
                _classify_host(host, ds, ps)
                for value in (ds | ps) & missing:
                    offsets[value] = min(offsets.get(value, match.start()), match.start())
        for value in missing:
            offset = str(offsets[value])
            path_length = len("$text[]") + len(offset)
            projected = output_bytes + row_overhead + 12 * (len(value) + path_length)
            if len(paths) >= entry_cap or projected > byte_cap:
                return None
            if not add_path(value, f"$text[{offset}]"):
                return None
    return [{"path": path, "value": value, "kind": kinds[value]}
            for value, path in sorted(paths)]


def _transforms(
    steps: tuple[str, ...],
    step_recipes: tuple[_StepRecipe | None, ...],
    timestamp: int | str | None,
) -> list[dict[str, Any]]:
    """Preserve decoding order, including terminal steps, without recording key/IV bytes."""
    out: list[dict[str, Any]] = []
    for idx, step in enumerate(steps):
        item: dict[str, Any] = {"step": step, "inputs": {}}
        used = step_recipes[idx] if idx < len(step_recipes) else None
        if step == "aes" and used is not None:
            refs, rec, encoding, cipher_digest = used
            if len(refs) == 1 and refs[0]:
                item["recipe_ref"] = refs[0]
            else:
                item["recipe_refs"] = [ref for ref in refs if ref]
                item["recipe_attribution"] = "non_unique"
                if "" in refs:
                    item["source_attribution"] = "incomplete"
            item["inputs"].update(ciphertext_encoding=encoding, ciphertext_sha256=cipher_digest)
            mode, _ = _normalize_mode_and_segment(rec)
            fields = (
                ("algo", _normalize_algo(rec.algo), {"AES", "DES", "3DES"}),
                ("mode", mode, {"CFB", "CBC", "ECB", "GCM"}),
                ("padding", _normalize_padding(rec.padding), {"pkcs7", "nopadding"}),
                ("key_encoding", _normalize_encoding(rec.key_encoding), {"utf8", "hex", "base64"}),
                ("iv_derive", _normalize_iv_derive(rec.iv_derive), {"none", "fixed", "same_as_key", "md5(key+ts)[:16]"}),
            )
            shape: dict[str, Any] = {key: value if value in allowed else "unknown" for key, value, allowed in fields}
            if mode == "GCM":
                shape["gcm_tag_bits"] = rec.gcm_tag_bits
            item["recipe_shape"] = shape
            if _normalize_iv_derive(rec.iv_derive) == "md5(key+ts)[:16]":
                item["inputs"]["timestamp"] = {
                    "value": (timestamp if type(timestamp) is int or (isinstance(timestamp, str)
                              and re.fullmatch(r"-?[0-9]{1,30}", timestamp)) else 0 if timestamp is None else None),
                    "source": "caller_supplied" if timestamp is not None else "default_not_observed",
                }
        out.append(item)
    return out


def _min_decrypted_len(ct_len: int, recipe: CryptoRecipe) -> int:
    """Lower bound on plaintext byte length before decrypting, for pre-allocation output cap."""
    mode_up = (recipe.mode or "").strip().upper()
    if mode_up == "GCM":
        tag_bits = recipe.gcm_tag_bits if recipe.gcm_tag_bits in (96, 104, 112, 120, 128) else 128
        return max(0, ct_len - (tag_bits // 8))
    if _normalize_padding(recipe.padding) == "pkcs7":
        algo_up = (recipe.algo or "").strip().upper()
        block = 8 if algo_up in ("DES", "3DES", "TRIPLEDES", "DES3") else 16
        return max(0, ct_len - block)
    return ct_len


def _decode_b64_tracked(
    b64_text: str,
    *,
    blob_cap: int,
    tracker: _BudgetTracker,
    enforce_output_cap: bool,
) -> tuple[bytes | None, str]:
    """Bounded canonical Base64 decode enforcing work/output caps BEFORE allocating."""
    if not b64_text or len(b64_text) % 4 != 0:
        return None, "invalid"
    pad = 2 if b64_text.endswith("==") else (1 if b64_text.endswith("=") else 0)
    estimated = (len(b64_text) // 4) * 3 - pad
    if estimated <= 0:
        return None, "invalid"
    out_limit = min(blob_cap, _MAX_BLOB_BYTES)
    if enforce_output_cap:
        out_limit = min(out_limit, tracker.remaining_output())
    if estimated > out_limit:
        tracker.capped = True
        return None, "output_capped"
    if not tracker.reserve_work(len(b64_text) + estimated):
        return None, "work_exhausted"
    decoded = _b64(b64_text, max_bytes=out_limit)
    if decoded is None:
        return None, "invalid"
    return decoded, "ok"


def _decode_hex_tracked(
    hex_text: str,
    *,
    blob_cap: int,
    tracker: _BudgetTracker,
    enforce_output_cap: bool,
    declared: bool = False,
) -> tuple[bytes | None, str]:
    """Strict auto-peel; explicitly declared hex also accepts ASCII byte separators."""
    if declared:
        if not tracker.reserve_work(len(hex_text)):
            return None, "work_exhausted"
        digits = sum(char not in " \t\r\n\v\f" for char in hex_text)
        if not digits or digits % 2:
            return None, "invalid"
        estimated = digits // 2
    else:
        estimated = len(hex_text) // 2
    out_limit = min(blob_cap, _MAX_BLOB_BYTES)
    if enforce_output_cap:
        out_limit = min(out_limit, tracker.remaining_output())
    if estimated > out_limit:
        tracker.capped = True
        return None, "output_capped"
    if not tracker.reserve_work(len(hex_text) + estimated):
        return None, "work_exhausted"
    if declared:
        try:
            decoded = bytes.fromhex(hex_text)
        except ValueError:
            return None, "invalid"
        if len(decoded) != estimated:
            return None, "invalid"
    else:
        decoded = _decode_strict_hex(hex_text, max_bytes=out_limit, shape_verified=True)
    if decoded is None:
        return None, "invalid"
    return decoded, "ok"


def _is_gcm(recipe: CryptoRecipe) -> bool:
    return isinstance(recipe.mode, str) and recipe.mode.strip().upper() == "GCM"


def _is_raw_recipe(recipe: CryptoRecipe) -> bool:
    return isinstance(recipe.payload_encoding, str) and recipe.payload_encoding.strip().lower() == "raw"


def _expand_node(
    data: bytes,
    text: str | None,
    chain: tuple[str, ...],
    step_recipes: tuple[_StepRecipe | None, ...],
    explicit_recipes: list[_ExplicitRecipe],
    timestamp: int | str | None,
    tracker: _BudgetTracker,
    nxt: list[_FrontierState],
    *, raw_auth_required: bool = False,
    transport: _TransportShape | None = None,
    doh_raw_txts: list[str] | None = None,
    doh_errors: list[str] | None = None,
    deferred_plain: list[_FrontierState] | None = None,
) -> bool:
    """按硬帽展开单个节点，所有变换在分配或执行前检查预算与分支槽位。返回是否因限流遗漏候选。"""
    budget = tracker.budget
    blob_cap = budget.max_blob_bytes
    node_branches = 0
    incomplete = False

    def _deferred_len() -> int:
        return len(deferred_plain) if deferred_plain is not None else 0

    def _has_slot() -> bool:
        return (
            node_branches < budget.max_branches_per_node
            and tracker.total_branches < budget.max_total_branches
            and (len(nxt) + _deferred_len()) < budget.max_frontier
        )

    def _emit(peeled: bytes, name: str, used_recipe: _StepRecipe | None) -> bool:
        nonlocal node_branches, incomplete
        if not tracker.accept_output(len(peeled)):
            incomplete = True
            return False
        node_branches += 1
        tracker.total_branches += 1
        nxt.append((peeled, chain + (name,), step_recipes + (used_recipe,)))
        return True

    def _try_inflate(wbits: int, step_name: str) -> bool:
        nonlocal incomplete
        if not _has_slot():
            tracker.capped = True
            incomplete = True
            return False
        work_cap = tracker.remaining_work()
        out_cap = min(blob_cap, tracker.remaining_output())
        if work_cap <= 0:
            tracker.exhausted = True
            incomplete = True
            return False
        if out_cap <= 0:
            tracker.capped = True
            incomplete = True
            return False
        unzipped, work_used, status = _inflate_bounded_tracked(
            data, wbits=wbits, max_bytes=out_cap, max_work=work_cap
        )
        tracker.charge_work(work_used)
        if status == "work_exhausted":
            tracker.exhausted = True
            incomplete = True
            return False
        if status == "output_capped":
            tracker.capped = True
            incomplete = True
            return False
        if tracker.exhausted:
            incomplete = True
            return False
        if status == "ok" and unzipped is not None:
            return _emit(unzipped, step_name, None)
        return False

    require_auth = raw_auth_required
    if not require_auth and doh_raw_txts is not None and not tracker.exhausted:
        slot_cap = max(
            0,
            min(
                budget.max_branches_per_node - node_branches,
                budget.max_total_branches - tracker.total_branches,
                budget.max_frontier - len(nxt) - _deferred_len(),
                _MAX_DOH_TXT_ANSWERS,
            ),
        )
        pending: list[bytes] = []
        seen_p: set[bytes] = set()
        pending_bytes = 0
        for raw_txt in doh_raw_txts:
            if len(pending) >= slot_cap:
                tracker.capped = True
                incomplete = True
                break
            out_cap = min(blob_cap, tracker.remaining_output() - pending_bytes)
            if out_cap <= 0:
                tracker.capped = True
                incomplete = True
                break
            if not tracker.reserve_work(max(1, len(raw_txt))):
                incomplete = True
                break
            payload, txt_status = _unquote_rfc1035_txt(raw_txt, max_bytes=out_cap)
            if txt_status == "output_capped":
                tracker.capped = True
                incomplete = True
                break
            if txt_status == "invalid":
                if doh_errors is not None:
                    doh_errors.append("doh_invalid_txt")
                return incomplete
            if payload is None or payload in seen_p:
                continue
            seen_p.add(payload)
            pending.append(payload)
            pending_bytes += len(payload)
        if not pending and not incomplete and not tracker.exhausted and doh_errors is not None:
            doh_errors.append("doh_no_txt_answer")
        for payload in pending:
            _emit(payload, "doh-txt", None)
        return incomplete

    if not require_auth and data[:2] == b"\x1f\x8b":  # gzip magic
        _try_inflate(31, "gzip")

    if not require_auth and not tracker.exhausted and _looks_zlib_header(data):
        _try_inflate(15, "zlib")

    html_peeled = False
    if (
        not require_auth
        and text is not None
        and not tracker.exhausted
        and "html-peel" not in chain
        and _looks_like_html(text)
    ):
        html_peeled = True
        html_payloads, html_plain, html_incomplete = _extract_html_payload_candidates(
            text, tracker, has_recipes=bool(explicit_recipes),
        )
        if html_incomplete:
            incomplete = True
        for payload in html_payloads:
            if not _has_slot():
                tracker.capped = True
                incomplete = True
                break
            _emit(payload, "html-peel", None)
        if html_plain is not None and not tracker.exhausted:
            if html_payloads and deferred_plain is not None:
                if not _has_slot():
                    tracker.capped = True
                    incomplete = True
                elif tracker.accept_output(len(html_plain)):
                    node_branches += 1
                    tracker.total_branches += 1
                    deferred_plain.append((html_plain, chain + ("html-peel",), step_recipes + (None,)))
                else:
                    incomplete = True
            elif not _has_slot():
                tracker.capped = True
                incomplete = True
            else:
                _emit(html_plain, "html-peel", None)

    # 缓存本节点的 base64 / strict-hex 解析，供普通剥壳与显式配方复用（避免重复分配与重复扣费）。
    b64_text: str | None = None
    b64_cached: tuple[bytes | None, str] | None = None
    hex_cached: tuple[bytes | None, str] | None = None

    b64_shape = False
    hex_shape = False
    if text is not None and not html_peeled and not tracker.exhausted:
        shape = transport if transport is not None else _transport_shape(text, tracker)
        if shape is None:
            return True
        b64_text, b64_shape, hex_shape = shape
        if b64_shape and len(b64_text) >= 8:
            if not _has_slot():
                tracker.capped = True
                incomplete = True
            else:
                b64_cached = _decode_b64_tracked(
                    b64_text, blob_cap=blob_cap, tracker=tracker, enforce_output_cap=True
                )
                dec_b64, st_b64 = b64_cached
                if st_b64 in ("output_capped", "work_exhausted"):
                    incomplete = True
                elif dec_b64 is not None:
                    _emit(dec_b64, "base64", None)

        if not tracker.exhausted and hex_shape:
            if not _has_slot():
                tracker.capped = True
                incomplete = True
            else:
                hex_cached = _decode_hex_tracked(
                    text, blob_cap=blob_cap, tracker=tracker, enforce_output_cap=True
                )
                dec_hex, st_hex = hex_cached
                if st_hex in ("output_capped", "work_exhausted"):
                    incomplete = True
                elif dec_hex is not None:
                    _emit(dec_hex, "hex", None)

    if explicit_recipes and not html_peeled and not tracker.exhausted:
        ts = timestamp if timestamp is not None else 0
        for refs, rec in explicit_recipes:
            if require_auth and not _is_raw_recipe(rec):
                continue
            if tracker.exhausted:
                incomplete = True
                break
            if not _has_slot():
                tracker.capped = True
                incomplete = True
                break

            enc = (rec.payload_encoding or "base64").strip().lower()
            candidates: list[tuple[str, bytes]] = []
            if text is not None:
                if enc in ("base64", "auto"):
                    if b64_text is not None and b64_shape:
                        if b64_cached is None:
                            b64_cached = _decode_b64_tracked(
                                b64_text,
                                blob_cap=blob_cap,
                                tracker=tracker,
                                enforce_output_cap=False,
                            )
                        dec_b64, st_b64 = b64_cached
                        if st_b64 in ("output_capped", "work_exhausted"):
                            incomplete = True
                        elif dec_b64 is not None:
                            candidates.append(("base64", dec_b64))
                if not tracker.exhausted and enc in ("hex", "auto"):
                    if hex_shape or enc == "hex":
                        if hex_cached is None:
                            hex_cached = _decode_hex_tracked(
                                text,
                                blob_cap=blob_cap,
                                tracker=tracker,
                                enforce_output_cap=False,
                                declared=not hex_shape,
                            )
                        dec_hex, st_hex = hex_cached
                        if st_hex in ("output_capped", "work_exhausted"):
                            incomplete = True
                        elif dec_hex is not None:
                            candidates.append(("hex", dec_hex))
            if not candidates and (enc == "raw" or (text is None and enc == "auto")):
                if 0 < len(data) <= blob_cap:
                    candidates.append(("raw", data))

            for input_encoding, ct in candidates:
                if tracker.exhausted:
                    incomplete = True
                    break
                if not _has_slot():
                    tracker.capped = True
                    incomplete = True
                    break
                # A padded backend can materialize the entire block stream first.
                if len(ct) > min(blob_cap, tracker.remaining_output()):
                    tracker.capped = True
                    incomplete = True
                    continue
                timestamp_work = 0
                if _normalize_iv_derive(rec.iv_derive) == "md5(key+ts)[:16]":
                    ts_text = _bounded_timestamp_text(ts)
                    if ts_text is None:
                        incomplete = True
                        continue
                    timestamp_work = 4 * len(ts_text)
                # Bound actual UTF-8 encode/derive work before attempting any
                # ciphertext, including a failed authenticated decryption.
                parameter_work = _recipe_validation_work(rec)
                if parameter_work is None:
                    incomplete = True
                    continue
                # Backend ciphertext slicing, cipher processing and plaintext copies/unpadding.
                backend_passes = 6 if _is_gcm(rec) else 3
                if not tracker.reserve_work(backend_passes * len(ct) + timestamp_work + parameter_work):
                    incomplete = True
                    break
                with _track_authentication_rejection() as rejected:
                    plain = decrypt_bytes(ct, rec, ts)
                    if plain is None and len(explicit_recipes) > 1 and not rejected():
                        # An unevaluated alternative cannot confirm uniqueness.
                        incomplete = True
                if plain:
                    if not tracker.reserve_work(len(ct)):
                        incomplete = True
                        break
                    _emit(plain, "aes", (tuple(refs), rec, input_encoding, hashlib.sha256(ct).hexdigest()))

    return incomplete


def _inflate_bounded_tracked(
    data: bytes, *, wbits: int, max_bytes: int, max_work: int
) -> tuple[bytes | None, int, str]:
    """流式有界解压（gzip / zlib / raw-deflate），在分配前同时封顶产出与工作字节。

    - 按 ``min(_INFLATE_CHUNK_BYTES, 剩余工作预算)`` 分块喂入，增量产出严格封顶在 ``max_bytes``；
    - 同时计入输入消费与输出产生工作量，确保失败/畸形/尾随数据的被拒工作量也被记账；
    - 要求 ``decomp.eof`` 为 True（拒绝截断流），拒绝 ``unused_data`` / ``unconsumed_tail`` / 未读尾字节，拒绝空产出。
    返回 ``(解压后字节或 None, 实际工作字节数, 状态: ok|invalid|output_capped|work_exhausted)``。
    """
    if not data:
        return None, 0, "invalid"
    if max_work <= 0:
        return None, 0, "work_exhausted"
    if max_bytes <= 0:
        return None, 0, "output_capped"
    out_cap = min(max_bytes, _MAX_BLOB_BYTES)
    decomp = zlib.decompressobj(wbits=wbits)
    out = bytearray()
    in_consumed = 0
    out_produced = 0
    pos = 0
    n = len(data)
    try:
        while pos < n:
            rem_work = max_work - in_consumed - out_produced
            if rem_work <= 1:
                return None, in_consumed + out_produced, "work_exhausted"
            step_in = min(_INFLATE_CHUNK_BYTES, rem_work - 1)
            chunk = data[pos : pos + step_in]
            pos += len(chunk)
            in_consumed += len(chunk)
            pending = chunk
            while pending:
                rem_out = out_cap + 1 - len(out)
                rem_work_out = max_work - in_consumed - out_produced
                ask = min(rem_out, rem_work_out // 2)
                if ask <= 0:
                    status = "output_capped" if rem_out <= 0 else "work_exhausted"
                    return None, in_consumed + out_produced, status
                try:
                    piece = decomp.decompress(pending, ask)
                except (OSError, EOFError, zlib.error):
                    # Native inflate can materialize bytes before reporting a late integrity error.
                    spent = in_consumed + out_produced + 2 * ask
                    return None, spent, "work_exhausted" if spent >= max_work else "invalid"
                out_produced += 2 * len(piece)
                out.extend(piece)
                if len(out) > out_cap:
                    return None, in_consumed + out_produced, "output_capped"
                pending = decomp.unconsumed_tail
                if decomp.eof:
                    if decomp.unused_data or pending or pos < n:
                        return None, in_consumed + out_produced, "invalid"
                    break
            if decomp.eof:
                break
        if not decomp.eof or decomp.unused_data or decomp.unconsumed_tail or not out:
            status = "work_exhausted" if in_consumed + out_produced >= max_work else "invalid"
            return None, in_consumed + out_produced, status
        copy_cost = len(out)
        if copy_cost > max_work - in_consumed - out_produced:
            return None, in_consumed + out_produced, "work_exhausted"
        return bytes(out), in_consumed + out_produced + copy_cost, "ok"
    except (OSError, EOFError, zlib.error):
        return None, in_consumed + out_produced, "invalid"


def _inflate_bounded(
    data: bytes, *, wbits: int, max_bytes: int
) -> tuple[bytes | None, int]:
    """兼容封装：流式有界解压（gzip / zlib / raw-deflate），返回 ``(字节或 None, 工作字节数)``。"""
    cap = min(max_bytes, _MAX_BLOB_BYTES)
    out, work, _ = _inflate_bounded_tracked(
        data, wbits=wbits, max_bytes=cap, max_work=3 * cap + len(data) + 1
    )
    return out, work


def _gunzip(data: bytes) -> bytes | None:
    """★有界解压：流式增量解压 gzip、输出超 _MAX_BLOB_BYTES 或存在尾随/截断即拒。"""
    out, _ = _inflate_bounded(data, wbits=31, max_bytes=_MAX_BLOB_BYTES)
    return out


def _looks_zlib_header(data: bytes) -> bool:
    """严格 RFC 1950 zlib 头校验（DEFLATE、窗口 <= 32KiB、无预设字典、FCHECK 校验通过）。"""
    if len(data) < 8:
        return False
    cmf, flg = data[0], data[1]
    if (cmf & 0x0F) != 8:
        return False
    if (cmf >> 4) > 7:
        return False
    if (flg & 0x20) != 0:
        return False
    return ((cmf << 8) | flg) % 31 == 0


def _transport_shape(text: str, tracker: _BudgetTracker) -> _TransportShape | None:
    if not tracker.reserve_work(3 * len(text)):
        return None
    # Fold once and bound the two alphabet checks. Reuse across both phases.
    normalized = text.strip().translate({13: None, 10: None})
    return normalized, _looks_base64(normalized, min_len=4), _looks_strict_hex(text)


def _b64_normalize(text: str) -> str:
    """去掉首尾空白与回车/换行（兼容尾随换行与 MIME 76 列折行），保留内部空格以拒绝尾随垃圾。"""
    stripped = text.strip()
    if "\r" in stripped or "\n" in stripped:
        return stripped.replace("\r", "").replace("\n", "")
    return stripped


def _b64(text: str, *, max_bytes: int = _MAX_BLOB_BYTES) -> bytes | None:
    if not text or len(text) % 4 != 0 or max_bytes <= 0:
        return None
    pad = 2 if text.endswith("==") else (1 if text.endswith("=") else 0)
    estimated = (len(text) // 4) * 3 - pad
    if estimated <= 0 or estimated > min(max_bytes, _MAX_BLOB_BYTES):
        return None
    try:
        decoded = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not decoded or len(decoded) > min(max_bytes, _MAX_BLOB_BYTES):
        return None
    # 规范往返校验：拒绝非零未使用填充位与畸形拼接。
    if len(decoded) != estimated or not _has_canonical_padding_bits(text, pad):
        return None
    return decoded


def _has_canonical_padding_bits(text: str, pad: int) -> bool:
    if not pad:
        return True
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    sextet = alphabet.find(text[-pad - 1])
    return sextet >= 0 and sextet % (16 if pad == 2 else 4) == 0


def _looks_base64(s: str, *, min_len: int = 8) -> bool:
    # 足够长、长度为 4 的倍数、仅 base64 字母表——避免把普通短串/JSON 当 base64 徒劳解码。
    return len(s) >= min_len and len(s) % 4 == 0 and _BASE64_RE.fullmatch(s) is not None


def _looks_strict_hex(s: str) -> bool:
    """严格 hex 形态：纯 ASCII 十六进制、偶数长度、无空白、无 0x 前缀、无尾随字符。"""
    return len(s) >= 4 and len(s) % 2 == 0 and _STRICT_HEX_RE.fullmatch(s) is not None


def _decode_strict_hex(
    s: str, *, max_bytes: int = _MAX_BLOB_BYTES, shape_verified: bool = False,
) -> bytes | None:
    if max_bytes <= 0 or (not shape_verified and not _looks_strict_hex(s)):
        return None
    if (len(s) // 2) > min(max_bytes, _MAX_BLOB_BYTES):
        return None
    try:
        decoded = bytes.fromhex(s)
    except ValueError:
        return None
    return decoded if decoded else None


def _as_text(data: bytes) -> str | None:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _looks_like_html(text: str) -> bool:
    """O(1) 判断文本是否为 HTML 页面（避免对 JSON/Base64/Hex/纯文本增加工作预算）。"""
    if len(text) < 12:
        return False
    head = text[:512].lstrip("\ufeff \t\r\n").lower()
    if not head.startswith("<"):
        return False
    return head.startswith((
        "<!doctype html", "<html", "<head", "<body", "<article", "<main",
    )) or "<article" in head or "<main" in head or "<body" in head


def _is_html_chrome_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    return bool(h) and any(h == marker or h.endswith("." + marker) for marker in _HTML_CHROME_HOSTS)


class _DeadDropHtmlExtractor(HTMLParser):
    """提取 HTML 正文容器（article/main/p/pre/code）内的纯文本块，过滤平台 chrome 链接。"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.blocks: list[str] = []
        self._buf: list[str] = []
        self._skip_depth = 0
        self._container_depth = 0
        self._leaf_depth = 0
        self._block_depth = 0
        self._code_depth = 0
        self._just_closed_code = False
        self._chrome_link_scope: tuple[int, int, int, int] | None = None
        self._chars = 0
        self._events = 0
        self.event_capped = False
        self.text_capped = False
        self.blocks_capped = False

    @property
    def stopped(self) -> bool:
        return (
            self._events > _MAX_HTML_EVENTS
            or self._chars >= _MAX_HTML_TEXT_CHARS
            or len(self.blocks) >= _MAX_HTML_BLOCKS
        )

    def _bump_event(self) -> bool:
        self._events += 1
        if self._events > _MAX_HTML_EVENTS:
            self.event_capped = True
            return False
        return True

    def _flush(self) -> None:
        self._just_closed_code = False
        if not self._buf:
            return
        text = "".join(self._buf).strip()
        self._buf.clear()
        if not text:
            return
        if len(self.blocks) < _MAX_HTML_BLOCKS:
            self.blocks.append(text)
        else:
            self.blocks_capped = True

    def _append_break(self) -> None:
        self._just_closed_code = False
        if not self._buf or self._buf[-1].endswith("\n"):
            return
        if len(self.blocks) >= _MAX_HTML_BLOCKS:
            self.blocks_capped = True
            return
        if self._chars >= _MAX_HTML_TEXT_CHARS:
            self.text_capped = True
            return
        self._buf.append("\n")
        self._chars += 1

    def _in_text(self) -> bool:
        return self._leaf_depth > 0 or self._container_depth > 0 or self._code_depth > 0

    def _sync_chrome_link(self) -> None:
        if self._chrome_link_scope is not None:
            cd, ld, bd, kd = self._chrome_link_scope
            if (
                self._container_depth < cd
                or self._leaf_depth < ld
                or self._block_depth < bd
                or self._code_depth < kd
            ):
                self._chrome_link_scope = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if not self._bump_event():
            return
        t = tag.lower()
        if t in _HTML_SKIP_TAGS:
            if self._skip_depth == 0 and self._in_text():
                self._append_break()
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t == "a":
            href = next((v for k, v in attrs if k.lower() == "href" and v), "")
            host = textutil.host_from_url(href) if "://" in href else ""
            self._chrome_link_scope = (
                (self._container_depth, self._leaf_depth, self._block_depth, self._code_depth)
                if (host and _is_html_chrome_host(host))
                else None
            )
            return
        if t == "code":
            if self._leaf_depth == 0 or self._just_closed_code:
                if not self._in_text():
                    self._flush()
                else:
                    self._append_break()
            self._just_closed_code = False
            self._code_depth += 1
            return
        if t in _HTML_LEAF_TAGS:
            if self._leaf_depth == 0:
                self._flush()
            else:
                self._append_break()
            self._leaf_depth += 1
        elif t in ("article", "main"):
            if self._in_text():
                self._append_break()
            self._container_depth += 1
        elif t in _HTML_BLOCK_TAGS:
            if self._in_text() and (t != "br" or self._chrome_link_scope is None):
                self._append_break()
            if t not in _HTML_VOID_BLOCK_TAGS:
                self._block_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if not self._bump_event():
            return
        t = tag.lower()
        if t in _HTML_SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
                if self._skip_depth == 0 and self._in_text():
                    self._append_break()
            return
        if self._skip_depth > 0:
            return
        if t == "a":
            self._chrome_link_scope = None
            return
        if t == "code":
            if self._code_depth > 0:
                self._code_depth -= 1
                if self._code_depth == 0:
                    if self._leaf_depth == 0:
                        if not self._in_text():
                            self._flush()
                        else:
                            self._append_break()
                    else:
                        self._just_closed_code = True
                self._sync_chrome_link()
            return
        if t in _HTML_LEAF_TAGS:
            if self._leaf_depth > 0:
                self._leaf_depth -= 1
                if self._leaf_depth == 0:
                    self._flush()
                else:
                    self._append_break()
                self._sync_chrome_link()
        elif t in ("article", "main"):
            if self._container_depth > 0:
                self._container_depth -= 1
                if self._container_depth == 0:
                    self._flush()
                else:
                    self._append_break()
                self._sync_chrome_link()
        elif t in _HTML_BLOCK_TAGS:
            if t not in _HTML_VOID_BLOCK_TAGS and self._block_depth > 0:
                self._block_depth -= 1
            if self._in_text():
                self._append_break()
            self._sync_chrome_link()

    def handle_data(self, data: str) -> None:
        if not self._bump_event():
            return
        if self._skip_depth > 0 or self._chrome_link_scope is not None:
            return
        if not self._in_text():
            return
        if len(self.blocks) >= _MAX_HTML_BLOCKS:
            self.blocks_capped = True
            return
        if self._chars >= _MAX_HTML_TEXT_CHARS:
            self.text_capped = True
            return
        remaining = _MAX_HTML_TEXT_CHARS - self._chars
        if len(data) > remaining:
            self.text_capped = True
        chunk = data[:remaining]
        if chunk:
            self._just_closed_code = False
        self._buf.append(chunk)
        self._chars += len(chunk)

    def handle_comment(self, data: str) -> None:
        self._bump_event()

    def handle_decl(self, decl: str) -> None:
        self._bump_event()

    def unknown_decl(self, data: str) -> None:
        self._bump_event()

    def handle_pi(self, data: str) -> None:
        self._bump_event()

    def finish(self) -> list[str]:
        self._flush()
        return self.blocks


def _is_plausible_b64_payload(tok: str, *, has_recipes: bool, standalone: bool) -> bool:
    if len(tok) > _MAX_HTML_TOKEN_LEN or not _looks_base64(tok, min_len=16):
        return False
    has_b64_punct = any(ch in "+/=" for ch in tok)
    has_digit_alpha = any(ch.isdigit() for ch in tok) and any(ch.isalpha() for ch in tok)
    has_case_mix = any(ch.isupper() for ch in tok) and any(ch.islower() for ch in tok)
    if has_recipes and not standalone:
        if not (has_b64_punct or (len(tok) >= 24 and has_digit_alpha)):
            return False
    elif not (has_b64_punct or has_digit_alpha or has_case_mix):
        return False
    decoded = _b64(tok)
    if decoded is None:
        return False
    if has_recipes:
        return True
    if decoded[:2] == b"\x1f\x8b" or _looks_zlib_header(decoded):
        return True
    return _as_text(decoded) is not None


def _is_plausible_hex_payload(tok: str, *, has_recipes: bool) -> bool:
    if len(tok) < 16 or len(tok) > _MAX_HTML_TOKEN_LEN or not _looks_strict_hex(tok):
        return False
    if not (any(ch.isdigit() for ch in tok) and any(ch.isalpha() for ch in tok)):
        return False
    decoded = _decode_strict_hex(tok, shape_verified=True)
    if decoded is None:
        return False
    if has_recipes:
        return True
    if decoded[:2] == b"\x1f\x8b" or _looks_zlib_header(decoded):
        return True
    return _as_text(decoded) is not None


_HTML_CHROME_URL_RE = re.compile(r"""https?://[^\s<>"'`]+""", re.IGNORECASE)
_HTML_URL_LIST_SPLIT_RE = re.compile(r"([,;])(?=https?://)", re.IGNORECASE)


def _strip_chrome_hosts_from_text(text: str) -> str:
    def _clean_url(match: re.Match[str]) -> str:
        parts = _HTML_URL_LIST_SPLIT_RE.split(match.group(0))
        if len(parts) == 1:
            return " " if _is_html_chrome_host(textutil.host_from_url(parts[0])) else parts[0]
        return "".join(
            part if idx % 2 == 1 else (" " if _is_html_chrome_host(textutil.host_from_url(part)) else part)
            for idx, part in enumerate(parts)
        )

    def _clean_domain(match: re.Match[str]) -> str:
        return " " if _is_html_chrome_host(match.group(1)) else match.group(0)

    return _DOMAIN_RE.sub(_clean_domain, _HTML_CHROME_URL_RE.sub(_clean_url, text))


def _extract_html_payload_candidates(
    text: str,
    tracker: _BudgetTracker,
    *,
    has_recipes: bool,
) -> tuple[list[bytes], bytes | None, bool]:
    """从 HTML 正文容器提取内嵌 Base64/Hex/JSON/密文，及过滤 chrome 后的明文回退载荷。"""
    if not tracker.reserve_work(len(text)):
        return [], None, True
    parser = _DeadDropHtmlExtractor()
    stopped_early = False
    try:
        for pos in range(0, len(text), _HTML_FEED_CHUNK_CHARS):
            if parser.stopped:
                stopped_early = True
                break
            parser.feed(text[pos : pos + _HTML_FEED_CHUNK_CHARS])
        if not stopped_early and not parser.stopped:
            parser.close()
    except (AssertionError, ValueError, LookupError):
        return [], None, False
    blocks = parser.finish()
    incomplete = stopped_early or parser.event_capped or parser.text_capped or parser.blocks_capped
    if incomplete:
        tracker.capped = True
    if not blocks:
        return [], None, incomplete

    encoded: list[bytes] = []
    seen_payloads: set[bytes] = set()
    plain_blocks: list[str] = []
    inspected_tokens = 0

    def _add_candidate(raw_bytes: bytes) -> bool:
        nonlocal incomplete
        if not raw_bytes or raw_bytes in seen_payloads:
            return True
        if len(encoded) >= _MAX_HTML_CANDIDATES:
            incomplete = True
            tracker.capped = True
            return False
        seen_payloads.add(raw_bytes)
        encoded.append(raw_bytes)
        return True

    for block in blocks:
        if not tracker.reserve_work(2 * len(block)):
            return encoded, None, True
        stripped = _strip_chrome_hosts_from_text(block).strip()
        if not stripped:
            continue
        if stripped[0] in "{[":
            if not tracker.reserve_work(2 * len(stripped)):
                return encoded, None, True
            if not _json_structure_over_limit(stripped) and _is_json(stripped):
                _add_candidate(stripped.encode("utf-8"))
                continue
        if not tracker.reserve_work(2 * len(stripped)):
            return encoded, None, True
        collapsed = _b64_normalize(stripped)
        if len(collapsed) <= _MAX_HTML_TOKEN_LEN and _is_plausible_b64_payload(
            collapsed, has_recipes=has_recipes, standalone=True
        ):
            _add_candidate(collapsed.encode("utf-8"))
            continue
        if len(collapsed) <= _MAX_HTML_TOKEN_LEN and _is_plausible_hex_payload(
            collapsed, has_recipes=has_recipes
        ):
            _add_candidate(collapsed.encode("utf-8"))
            continue

        plain_rem = stripped
        # 行内 JSON 对象片段（如 <p>cfg={"domains":[...]}</p>）
        brace_start = stripped.find("{")
        brace_end = stripped.rfind("}")
        if 0 <= brace_start < brace_end and (brace_end - brace_start) < 65_536:
            candidate_json = stripped[brace_start : brace_end + 1]
            if not tracker.reserve_work(2 * len(candidate_json)):
                return encoded, None, True
            if not _json_structure_over_limit(candidate_json) and _is_json(candidate_json):
                _add_candidate(candidate_json.encode("utf-8"))
                plain_rem = (stripped[:brace_start] + " " + stripped[brace_end + 1 :]).strip()
        if not plain_rem:
            continue
        plain_blocks.append(plain_rem)

        if inspected_tokens >= _MAX_HTML_REGEX_TOKENS:
            incomplete = True
            tracker.capped = True
            continue
        if not tracker.reserve_work(2 * len(plain_rem)):
            return encoded, None, True
        for pattern, is_b64 in ((_HTML_B64_TOKEN_RE, True), (_HTML_HEX_TOKEN_RE, False)):
            for m in pattern.finditer(plain_rem):
                if inspected_tokens >= _MAX_HTML_REGEX_TOKENS:
                    incomplete = True
                    tracker.capped = True
                    break
                inspected_tokens += 1
                tok = m.group(1)
                if is_b64 and m.start(1) > m.start(0):
                    prefix = m.group(0)[: m.start(1) - m.start(0)]
                    key = prefix[:-1]
                    if (
                        len(key) >= 7
                        and key.isalnum()
                        and len(prefix) % 4 == 0
                        and any(c.isupper() for c in key)
                        and any(c.islower() for c in key)
                        and (pref_dec := _b64(prefix)) is not None
                        and _as_text(pref_dec) is not None
                    ):
                        continue
                if len(tok) > _MAX_HTML_TOKEN_LEN:
                    incomplete = True
                    tracker.capped = True
                    continue
                if not tracker.reserve_work(len(tok)):
                    return encoded, None, True
                plausible = (
                    _is_plausible_b64_payload(tok, has_recipes=has_recipes, standalone=False)
                    if is_b64
                    else _is_plausible_hex_payload(tok, has_recipes=has_recipes)
                )
                if plausible and not _add_candidate(tok.encode("utf-8")):
                    break

    plain_fallback: bytes | None = None
    if plain_blocks:
        cleaned = "\n".join(line for b in plain_blocks if (line := b.strip())).strip()
        if cleaned:
            if not tracker.reserve_work(3 * len(cleaned)):
                return encoded, None, True
            try:
                domains, ips = _extract_endpoints(cleaned)
            except _EndpointInspectionLimit:
                tracker.capped = True
                return encoded, None, True
            if domains or ips:
                raw_plain = cleaned.encode("utf-8")
                if raw_plain not in seen_payloads:
                    plain_fallback = raw_plain

    return encoded, plain_fallback, incomplete


def _starts_with_json(text: str) -> bool:
    return next((char in "{[" for char in text if not char.isspace()), False)


def _json_structure_over_limit(text: str) -> bool:
    return sum(1 for char in text if char in "{[,:") > 4096


def _parse_json_container(text: str) -> dict[str, Any] | list[Any] | None:
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        obj = json.loads(stripped, parse_constant=_reject_nonfinite)
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, (dict, list)) else None


def _is_json(text: str) -> bool:
    return _parse_json_container(text) is not None


def _append_utf8(out: bytearray, ch: str, max_bytes: int | None) -> str | None:
    if (code := ord(ch)) < 128:
        if max_bytes is not None and len(out) + 1 > max_bytes:
            return "output_capped"
        out.append(code)
        return None
    try:
        enc = ch.encode("utf-8")
    except UnicodeEncodeError:
        return "invalid"
    if max_bytes is not None and len(out) + len(enc) > max_bytes:
        return "output_capped"
    out.extend(enc)
    return None


def _append_rfc1035_escape(
    raw: str, i: int, n: int, out: bytearray, max_bytes: int | None
) -> tuple[int, str | None]:
    if i + 1 >= n:
        return i, "invalid"
    nxt_ch = raw[i + 1]
    if "0" <= nxt_ch <= "9":
        digits = raw[i + 1 : i + 4]
        if len(digits) != 3 or not all("0" <= d <= "9" for d in digits):
            return i, "invalid"
        code = int(digits)
        if code > 255:
            return i, "invalid"
        if max_bytes is not None and len(out) + 1 > max_bytes:
            return i, "output_capped"
        out.append(code)
        return i + 4, None
    return i + 2, _append_utf8(out, nxt_ch, max_bytes)


def _unquote_rfc1035_txt(raw: str, *, max_bytes: int | None = None) -> tuple[bytes | None, str]:
    """Unquote and join RFC 1035 TXT presentation chunks as raw octets."""
    lo, n = 0, len(raw)
    while lo < n and raw[lo].isspace():
        lo += 1
    while n > lo and raw[n - 1].isspace():
        n -= 1
    if lo >= n:
        return None, "empty"
    out = bytearray()
    if raw[lo] != '"':
        i = lo
        while i < n:
            ch = raw[i]
            if ch == "\\":
                i, err = _append_rfc1035_escape(raw, i, n, out, max_bytes)
                if err is not None:
                    return None, err
            elif ch == '"':
                return None, "invalid"
            else:
                if (err := _append_utf8(out, ch, max_bytes)) is not None:
                    return None, err
                i += 1
        return bytes(out), "ok"
    i = lo
    while i < n:
        while i < n and raw[i] in " \t\r\n":
            i += 1
        if i >= n:
            break
        if raw[i] != '"':
            return None, "invalid"
        i += 1
        closed = False
        while i < n:
            ch = raw[i]
            if ch == "\\":
                i, err = _append_rfc1035_escape(raw, i, n, out, max_bytes)
                if err is not None:
                    return None, err
            elif ch == '"':
                i += 1
                closed = True
                break
            else:
                if (err := _append_utf8(out, ch, max_bytes)) is not None:
                    return None, err
                i += 1
        if not closed:
            return None, "invalid"
    return (bytes(out), "ok") if out else (None, "empty")


def _norm_dns_name(raw: str) -> str:
    return raw.strip().rstrip(".").lower()


_DOH_FLAG_KEYS: tuple[str, ...] = ("TC", "RD", "RA", "AD", "CD")
_DOH_SECTION_KEYS: tuple[str, ...] = ("Answer", "Authority")
_DOH_RR_TYPE_NAMES: frozenset[str] = frozenset(
    {
        "A", "AAAA", "CNAME", "TXT", "MX", "NS", "SRV", "PTR", "SOA", "CAA",
        "HTTPS", "SVCB", "NAPTR", "DS", "DNSKEY", "RRSIG", "NSEC", "NSEC3", "SPF", "ANY",
    }
)


def _looks_like_dns_qname(raw: object) -> bool:
    if not isinstance(raw, str) or not raw or len(raw) > 254:
        return False
    if any(ord(ch) < 0x21 or ord(ch) >= 0x7F for ch in raw):
        return False
    return raw == "." or ("." in raw and ".." not in raw and not raw.startswith("."))


def _is_doh_int_rr_type(raw: object) -> bool:
    return type(raw) is int and 1 <= raw <= 65535


def _is_doh_str_rr_type(raw: object) -> bool:
    return isinstance(raw, str) and len(raw) <= 10 and raw.upper() in _DOH_RR_TYPE_NAMES


def _extract_doh_json_envelope(
    obj: dict[str, Any] | list[Any],
    tracker: _BudgetTracker,
) -> tuple[int, list[str], bool, str | None] | None:
    """Detect RFC 8427 DNS JSON response envelopes and return question-bound raw TXT strings."""
    if not isinstance(obj, dict):
        return None
    status = obj.get("Status")
    if type(status) is not int:
        return None
    q_raw = obj.get("Question")
    if not isinstance(q_raw, list) or not q_raw:
        return None
    if not tracker.reserve_work(len(q_raw)):
        return None
    has_valid_dns_q = False
    all_valid_dns_q = True
    for it in q_raw:
        if isinstance(it, dict):
            qname = it.get("name")
            if isinstance(qname, str) and not tracker.reserve_work(min(len(qname), 255)):
                return None
            if _looks_like_dns_qname(qname) and _is_doh_int_rr_type(it.get("type")):
                has_valid_dns_q = True
                continue
        all_valid_dns_q = False
    if not all_valid_dns_q:
        has_dns_flag = any(isinstance(obj.get(k), bool) for k in _DOH_FLAG_KEYS)
        has_dns_section = False
        if not (has_valid_dns_q or has_dns_flag):
            for sec_key in _DOH_SECTION_KEYS:
                sec = obj.get(sec_key)
                if not isinstance(sec, list) or not sec:
                    continue
                if not tracker.reserve_work(len(sec)):
                    return None
                for x in sec:
                    if not isinstance(x, dict) or "data" not in x:
                        continue
                    xname = x.get("name")
                    if isinstance(xname, str) and not tracker.reserve_work(min(len(xname), 255)):
                        return None
                    xtype = x.get("type")
                    if _looks_like_dns_qname(xname) and (_is_doh_int_rr_type(xtype) or _is_doh_str_rr_type(xtype)):
                        has_dns_section = True
                        break
                if has_dns_section:
                    break
        if has_valid_dns_q or has_dns_flag or has_dns_section:
            return status, [], False, "doh_malformed_question"
        return None
    if status != 0:
        return status, [], False, "doh_status_nonzero"
    if obj.get("TC") is True:
        return status, [], True, "doh_truncated"
    txt_questions = sorted({name for it in q_raw if it["type"] == 16 and (name := _norm_dns_name(it["name"]))})
    if not txt_questions:
        return status, [], False, "doh_no_txt_question"
    if "Answer" not in obj:
        return status, [], False, "doh_no_txt_answer"
    a_raw = obj["Answer"]
    if not isinstance(a_raw, list):
        return status, [], False, "doh_malformed_answer"
    if a_raw and not tracker.reserve_work(len(a_raw)):
        return None
    for it in a_raw:
        if not (isinstance(it, dict) and isinstance(it.get("name"), str) and type(it.get("type")) is int and "data" in it):
            return status, [], False, "doh_malformed_answer"
        if not tracker.reserve_work(len(it["name"])):
            return None
    cnames: dict[str, set[str]] = {}
    for it in a_raw:
        if it["type"] == 5 and isinstance(it.get("data"), str):
            if not tracker.reserve_work(len(it["data"])):
                return None
            owner = _norm_dns_name(it["name"])
            target = _norm_dns_name(it["data"])
            if owner and target:
                cnames.setdefault(owner, set()).add(target)
    reachable: set[str] = set()
    queue: deque[str] = deque(txt_questions)
    queued: set[str] = set(txt_questions)
    capped = False
    while queue:
        if not tracker.reserve_work(1):
            return None
        cur = queue.popleft()
        if cur in reachable:
            continue
        if len(reachable) >= 32:
            capped = True
            break
        reachable.add(cur)
        for nxt_name in sorted(cnames.get(cur, ())):
            if nxt_name not in reachable and nxt_name not in queued:
                queued.add(nxt_name)
                queue.append(nxt_name)
    raw_txts: list[str] = []
    for it in a_raw:
        if it["type"] != 16 or _norm_dns_name(it["name"]) not in reachable:
            continue
        raw_data = it.get("data")
        if not isinstance(raw_data, str):
            return status, [], False, "doh_invalid_txt"
        raw_txts.append(raw_data)
    if not raw_txts:
        return status, [], capped, "doh_no_txt_answer"
    return status, raw_txts, capped, None


class _EndpointInspectionLimit(ValueError):
    pass


def _extract_endpoints(text: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """从明文里抽域名/IP 池（清洗掉私网/回环/占位噪音 IP 与非法域名）。返回 (domains, ips)，均已排序去重。"""
    domains: set[str] = set()
    ips: set[str] = set()

    for pattern in (_URL_RE, _DOMAIN_RE, _IPV4_RE):
        for match in pattern.finditer(text):
            host = textutil.host_from_url(match.group(0)) if pattern is _URL_RE else match.group(1)
            _classify_host(host, domains, ips)
            if len(domains) + len(ips) > 512:
                raise _EndpointInspectionLimit

    return tuple(sorted(domains)), tuple(sorted(ips))


def _classify_host(host: str, domains: set[str], ips: set[str]) -> None:
    """把一个 host 归入 domains 或 ips，顺带清洗噪音；空/非法/私网 → 丢弃。"""
    if not host:
        return
    host = host.strip().rstrip(".").lower()
    ip = textutil.parse_ipv4(host)
    if ip is not None:
        if not textutil.ip_is_private(ip) and not textutil.is_noise_bare_ip(host):
            ips.add(host)
        return
    if textutil.valid_url_host(host) and not textutil.host_is_private(host):
        domains.add(host)


__all__ = ["DecodeBudget", "DecodeResult", "decode_config_blob"]


def blob_shape_for_review(raw: bytes) -> dict[str, str | float] | None:
    """Return a static blob shape only; never change decode or verify decisions."""
    if not isinstance(raw, bytes) or not 16 <= len(raw) <= 64 * 1024:
        return None
    from fxapk.core.offline_review._rd4_preclassifier import load_pinned_model

    scorer = load_pinned_model()
    if scorer is None:
        return None
    prediction = scorer.predict_blob(raw)
    if prediction.get("status") != "scored":
        return None
    return {
        "evidence_level": "heuristic_candidate",
        "shape": str(prediction["predicted_container"]),
        "confidence": float(prediction["confidence"]),
    }
