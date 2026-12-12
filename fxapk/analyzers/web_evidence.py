"""网页证据分析器（三个，均 ``requires=["web"]``）：内联配置 / 跳转链 / 请求配方。

数据源一律是 :class:`fxapk.core.webctx.WebContext` 已读入的**落盘证据**（``.html`` / ``.body`` /
``.js`` / ``.headers``）。★纯离线：本模块只读上下文里的字节，绝不联网、绝不抓取。

为什么这三个而不是复用现成分析器就够了：

- ``web_inline_config``：HTML 内联 ``<script>`` 里的 ``window.X = ...`` 配置**常不在**被哈希的 app JS
  里，只扫 ``.js`` 会整条漏掉。
- ``web_redirect_chain``：分发链的价值在**顺序**与跳数（实测某条链在末跳之前还有两跳、还按平台分流，
  那两跳是独立注册域、需各自单独核实）。既有分析器只会把这些域名混在一堆端点里、丢掉链形。
- ``web_request_recipe``：链路要求特定请求头（少了就拿不到真响应）——这是"怎么复现"的关键，
  不是又一个端点。

三者产出都走同一条出口（Endpoint 交 pipeline 统一富化建 Lead；链形/配方另记 Finding + meta），
不另建并行管线。

约束（项目铁律）：绝不抛异常给调用方（单源失败 try/except + logging）、绝不 print、全量 type hints。
★不可信输入：网页 body 是外部内容，snippet 一律截断后交既有转义通路（letters ``_md_safe`` /
HTML 模板自动转义），本模块不自行拼 HTML/Markdown。
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from fxapk.analyzers._common import EndpointCollector, snippet_around, truncate
from fxapk.core import infra
from fxapk.core.models import (
    AnalyzerResult,
    Confidence,
    Evidence,
    Finding,
    Lead,
    LeadCategory,
    Severity,
)
from fxapk.core.registry import BaseAnalyzer
from fxapk.core.textutil import (
    host_from_url,
    host_is_private,
    ip_is_private,
    is_noise_bare_ip,
    parse_ipv4,
    valid_url_host,
)

from fxapk.core.webctx import _explicit_gb_charset

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext
    from fxapk.core.webctx import WebBodyInput

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 通用上限（网页证据应很小；这些闸门防单份巨文件/超多文件拖垮分析）
# ---------------------------------------------------------------------------

#: 单份证据参与扫描的最大字符数（超出截断，并如实记 meta 截断标记）。
MAX_SCAN_CHARS = 4_000_000
#: 单个分析器扫描的最大文件数。
MAX_FILES = 500
#: 单条 snippet 截断长度。
SNIPPET_MAX = 200
#: 单类产出上限（防构造出的证据刷出上万条噪音）。
MAX_ITEMS = 200

#: Evidence.source 取值：网页证据是**静态落盘内容**，不是运行时观测。
#: ★绝不能用 ``runtime`` / ``runtime-pcap``：那两个是 ``OBSERVED_CONTACT_SOURCES``（"实连/确认 C2"
#: 徽标与归属运行时角色门的单一真源）。网页证据只证明"该值出现在这份落盘证据里"，不证明真接触。
EVIDENCE_SOURCE = "web"

_HTML_SUFFIXES: tuple[str, ...] = (".html", ".htm", ".body")
_SCRIPT_SUFFIXES: tuple[str, ...] = (".js", ".mjs", ".cjs")
_HEADER_SUFFIXES: tuple[str, ...] = (".headers", ".headers.txt")


# ---------------------------------------------------------------------------
# 覆盖度 meta 键族（"我没看全"这件事的载体）
# ---------------------------------------------------------------------------

#: 覆盖度事实的后缀。★这四件事记的都是「本次**没有**看全」——列举失败、文件数被截、
#: 读取失败若干份、单份内容被截。它们是取证报告里最不能丢的一类信息：
#: 缺了它们，「未发现某后端」与「确实没有该后端」在报告里长得一模一样。
COVERAGE_SUFFIXES: tuple[str, ...] = (
    "list_failed",
    "files_truncated",
    "read_failed",
    "content_truncated",
)


def coverage_meta_key(analyzer: str, suffix: str) -> str:
    """拼出覆盖度 meta 键：``<分析器名>_<后缀>``。

    ★为什么要有这个函数、而不是就地写 f-string：这四个键此前是
    ``result.meta[f"{analyzer}_list_failed"]`` 这样的动态键，**静态扫描认不出**，
    于是它们在 meta 契约里既登记不了、也无法被「有没有人消费」这类检查覆盖——
    而它们恰恰是最不该悄悄消失的那类事实。收敛成一个函数 + 一张有限后缀表之后，
    键族就可由 :func:`iter_coverage_meta_keys` 静态枚举。
    """
    if suffix not in COVERAGE_SUFFIXES:  # 防手滑造出表外的键
        raise ValueError(f"未知的覆盖度后缀：{suffix!r}")
    return f"{analyzer}_{suffix}"


def coverage_meta_keys_for(analyzer: str) -> frozenset[str]:
    """返回一个网页分析器声明的完整覆盖度键族。"""

    return frozenset(coverage_meta_key(analyzer, suffix) for suffix in COVERAGE_SUFFIXES)


def coverage_meta_categories_for(analyzer: str) -> dict[str, str]:
    """显式声明网页键族均为覆盖度自证；类别来自族定义，不从键名猜测。"""

    return {key: "coverage" for key in coverage_meta_keys_for(analyzer)}


def iter_coverage_meta_keys() -> list[str]:
    """枚举全部覆盖度键（分析器名 × 后缀）。

    ★取值域取自**权威的分析器注册/发现结果**，不是「运行时曾经碰巧执行过的名字」：
      后者会让一个因能力门控而未运行的分析器**从契约里整个消失**，
      于是它那份「我没看全」的事实也就无从登记——这正是本函数要防的。
    """
    from fxapk.core.registry import discover_analyzers

    names = sorted(
        a.name for a in discover_analyzers() if "web" in (getattr(a, "requires", None) or [])
    )
    return sorted(key for name in names for key in coverage_meta_keys_for(name))


# ---------------------------------------------------------------------------
# 共享读取
# ---------------------------------------------------------------------------


def _decode_web_bytes(raw_bytes: bytes, path: str) -> str:
    """Decode bytes as strict UTF-8; fall back to gb18030 only on HTML-like files with explicit charset."""
    try:
        return raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        if path.lower().endswith(_HTML_SUFFIXES + (".body.txt",)) and _explicit_gb_charset(raw_bytes):
            return raw_bytes.decode("gb18030", errors="replace")
        return raw_bytes.decode("utf-8", errors="replace")


def _iter_text(
    ctx: "AnalysisContext",
    analyzer: str,
    suffixes: tuple[str, ...],
    result: AnalyzerResult,
    *,
    include_har_bodies: bool = False,
    raw_inputs: dict[str, bytes] | None = None,
    max_file_chars: int = MAX_SCAN_CHARS,
    max_total_chars: int | None = None,
    max_files: int = MAX_FILES,
    priority_suffixes: tuple[str, ...] = (),
) -> list[tuple[str, str]]:
    """读上下文里命中后缀的证据为文本。绝不抛；读失败/截断如实记 meta。

    编码默认 ``utf-8`` ``errors="replace"``；仅当 HTML 类文件在字节首部显式声明
    ``gbk`` / ``gb2312`` / ``gb18030`` 时才回退 ``gb18030``，绝不盲猜编码。
    """
    out: list[tuple[str, str]] = []
    try:
        paths = [p for p in ctx.list_files() if isinstance(p, str)]
    except Exception:
        logger.exception("[%s] 列举证据文件失败", analyzer)
        result.meta[coverage_meta_key(analyzer, "list_failed")] = True
        return out

    failed = 0
    truncated = False
    total_chars = 0

    def _append_bounded(path: str, text: str) -> bool:
        nonlocal truncated, total_chars
        if len(out) >= max_files:
            result.meta[coverage_meta_key(analyzer, "files_truncated")] = True
            return False
        if max_total_chars is not None and total_chars >= max_total_chars:
            truncated = True
            result.meta[coverage_meta_key(analyzer, "files_truncated")] = True
            return False
        if len(text) > max_file_chars:
            text = text[:max_file_chars]
            truncated = True
        if max_total_chars is not None and total_chars + len(text) > max_total_chars:
            remaining = max(0, max_total_chars - total_chars)
            text = text[:remaining]
            truncated = True
        total_chars += len(text)
        out.append((path, text))
        return True

    def _consume_direct_paths(candidate_paths: list[str]) -> bool:
        nonlocal failed, truncated
        for path in candidate_paths:
            if len(out) >= max_files:
                result.meta[coverage_meta_key(analyzer, "files_truncated")] = True
                return False
            if max_total_chars is not None and total_chars >= max_total_chars:
                truncated = True
                result.meta[coverage_meta_key(analyzer, "files_truncated")] = True
                return False
            try:
                data = ctx.read_file(path)
            except Exception:
                logger.exception("[%s] 读取证据失败：%s", analyzer, path)
                failed += 1
                continue
            if not isinstance(data, (bytes, bytearray)):
                if data is not None:
                    failed += 1
                continue
            raw_bytes = bytes(data)
            if raw_inputs is not None:
                raw_inputs[path] = raw_bytes
            text = _decode_web_bytes(raw_bytes, path)
            if not _append_bounded(path, text):
                return False
        return True

    def _load_har_bodies() -> list["WebBodyInput"]:
        nonlocal failed, truncated
        if not (include_har_bodies and getattr(ctx, "platform", "") == "web"):
            return []
        # The decoder reads only original HAR files, so this cannot recurse.
        # No shared mutable cache of ctx._files: standalone and concurrent calls see the
        # same bounded input, regardless of when web_har itself runs.
        from fxapk.analyzers.web_har import decode_har_evidence

        har_result, bodies = decode_har_evidence(ctx)
        # Literal source keys and suffixes keep both sides of the static
        # contract explicit: these reads consume only HAR's coverage flags.
        if har_result.meta.get("web_har_list_failed"):
            result.meta[coverage_meta_key(analyzer, "list_failed")] = True
        if har_result.meta.get("web_har_files_truncated"):
            result.meta[coverage_meta_key(analyzer, "files_truncated")] = True
        failed += int(har_result.meta.get("web_har_read_failed", 0))
        if har_result.meta.get("web_har_content_truncated"):
            truncated = True
        if har_result.meta.get("web_har_items_truncated"):
            truncated = True
        gaps = har_result.meta["web_har_summary"]["gaps"]
        failed += sum(gaps.get(code, 0) for code in (
            "body_decode_error", "body_text_decode_error", "content_encoding_not_decoded",
        ))
        return [b for b in bodies if b.location.lower().endswith(suffixes)]

    def _consume_har_bodies(candidate_bodies: list["WebBodyInput"]) -> bool:
        nonlocal truncated
        for body in candidate_bodies:
            if len(out) >= max_files:
                result.meta[coverage_meta_key(analyzer, "files_truncated")] = True
                return False
            if max_total_chars is not None and total_chars >= max_total_chars:
                truncated = True
                result.meta[coverage_meta_key(analyzer, "files_truncated")] = True
                return False
            result.evidence_inputs[body.location] = body.provenance()
            truncated = truncated or body.body_truncated
            body_text = body.data.decode("utf-8", errors="replace")
            if not _append_bounded(body.location, body_text):
                return False
        return True

    matching_paths = sorted(p for p in paths if p.lower().endswith(suffixes))
    if priority_suffixes:
        pri_paths = [p for p in matching_paths if p.lower().endswith(priority_suffixes)]
        rest_paths = [p for p in matching_paths if not p.lower().endswith(priority_suffixes)]
        har_bodies = _load_har_bodies()
        pri_bodies = [b for b in har_bodies if b.location.lower().endswith(priority_suffixes)]
        rest_bodies = [b for b in har_bodies if not b.location.lower().endswith(priority_suffixes)]
        if _consume_direct_paths(pri_paths) and _consume_har_bodies(pri_bodies):
            if _consume_direct_paths(rest_paths):
                _consume_har_bodies(rest_bodies)
    else:
        if _consume_direct_paths(matching_paths):
            har_bodies = _load_har_bodies()
            _consume_har_bodies(har_bodies)

    # 读失败必须成为**数据**而非只是一行日志：否则"扫了 1 份"与"扫全了"在报告里完全一样。
    if failed:
        result.meta[coverage_meta_key(analyzer, "read_failed")] = failed
    if truncated:
        result.meta[coverage_meta_key(analyzer, "content_truncated")] = True
    return out


def _web_ref(path: str, snippet: str, offset: int | None) -> Evidence:
    return Evidence(
        source=EVIDENCE_SOURCE, location=path, snippet=truncate(snippet, SNIPPET_MAX),
        provenance={"extractor": "web-text-v1", "member_path": path},
        locator=({"char_offset": offset, "offset_unit": "decoded-text-codepoint"}
                 if offset is not None else {}),
    )


def _add_endpoint(
    collector: EndpointCollector, raw: str, path: str, snippet: str, offset: int | None = None,
) -> None:
    """把一个 URL / 域名收进端点表（形态校验后），标明文/私网 + 来源可信度档。非法形态静默丢。

    ★来源档（tier）必须在这里打：网页证据里混着第三方 vendor bundle，它们的常量
      不该与站点自身的配置同档。此前本函数只 ``add`` 不 ``mark_tier``，于是 web 侧
      整条链路都没有降噪机制——``leads`` 的 tier 降档判据形同虚设。
      ``raw_len`` 传 0 是有意的：网页证据的 snippet 已被截断，长度代表不了原字面量，
      拿它去判 bulk-string 会误判；这里只让**路径 glob** 那一条生效。

      ★``context="web"`` 同样是有意的、且是必须的：整张 glob 表的先验是「APK 内部路径」。
      网页语境下站点**自己的**业务代码几乎必然压缩过（``main.min.js``），资源路径又常含
      ``/dist/``——照搬 APK 的表会把涉诈站自有的后端域名整批降成待核，不发函、不进闭环、
      不做 ICP/WHOIS 富化，是漏报方向的误伤。判据分歧见 ``infra.domain_source_tier``。
    """
    value = raw.strip().strip("'\"")
    if not value or len(value) > 2048:
        return
    low = value.lower()
    evidence = _web_ref(path, snippet, offset)
    tier = infra.domain_source_tier(path, 0, context="web")
    if low.startswith(("http://", "https://", "ws://", "wss://")):
        host = host_from_url(value)
        if not host or not valid_url_host(host):
            return
        collector.add(
            value,
            "url",
            evidence,
            is_cleartext=low.startswith(("http://", "ws://")),
            is_private=host_is_private(host),
        )
        collector.mark_tier(value, tier)
        # ★URL 的 host 必须另收一条 domain/ip 端点，否则**只以完整 URL 形态出现**的后端
        #   整类漏掉：URL 端点不直接产 Lead（见 leads 模块首段），也不进富化目标，于是形如
        #   ``window.config={api:"https://x.com/api"}`` 的真后端既不发函也不进闭环。
        #   与 endpoints.py 的 URL-host 通道同口径。
        _add_host_endpoint(collector, host, evidence, tier, bare=False)
        return
    # 裸域名 / 裸 IP：必须过既有形态校验（避免把 a.length / rect.top 之类代码当域名）。  # leak-scan: allow 注释里的 rect.top 是属性访问示例，非域名
    if valid_url_host(value) and "." in value:
        _add_host_endpoint(collector, value, evidence, tier, bare=True)


def _add_host_endpoint(
    collector: EndpointCollector, host: str, evidence: Evidence, tier: str, *, bare: bool
) -> None:
    """把一个 host 收成 domain 或 ip 端点（按形态分流），并标来源档。

    ★按形态分 kind、不一律当 domain：``kind`` 决定走哪套判据与文书模板——IP 走
      ``classify_ip`` + ASN/IDC 调证路径，域名走 ``classify_domain`` + ICP/WHOIS 注册人路径。
      把裸 IP 收成 domain，会拿域名模板去套一个 IP，且完全绕开 IP 侧的形态判据
      （公共解析器、低段位版本号、bogon 这些一个都不生效）。

    ``bare`` 区分来源语义，**IP 侧的过滤强度按它分档**（与 ``endpoints.py`` 同口径）：

    - ``bare=True``（裸四段字面）：过 ``is_noise_bare_ip``——末段为 0、bogon、占位/版本号形态
      在裸字面里绝大多数不是地址。
    - ``bare=False``（来自完整 URL 的 host）：**不过**那条形态判据。写在 URL 里的 host 是
      **强地址性证据**——``http://<末段为0的IP>/x`` 里那个值就是当地址用的，按"疑似网络地址"
      删掉是纯漏报。私网 URL 也留证（标 ``is_private``），它至少是运营入口。
      ``is_noise_bare_ip`` 的 docstring 本就写明「仅作用于裸 IP」。
    """
    ip_obj = parse_ipv4(host)
    if ip_obj is not None:
        if bare and is_noise_bare_ip(host):
            return
        collector.add(host, "ip", evidence, is_private=ip_is_private(ip_obj))
    else:
        collector.add(host, "domain", evidence, is_private=host_is_private(host))
    collector.mark_tier(host, tier)


# ---------------------------------------------------------------------------
# 分析器 1：HTML 内联 <script> 配置
# ---------------------------------------------------------------------------

# 内联 <script> 块（非贪婪；不含 src= 的外链脚本体本就为空，无需另判）。
# ★结束标签用 `(?=[\s/>])` 卡边界后再吃到 `>`：HTML 允许结束标签里带被忽略的垃圾，
#   `</script bar>`、`</script\t\nfoo=1>` 浏览器照样当结束标签，而原先的 `</script\s*>`
#   匹配不到——于是"浏览器正常执行、本分析器却识别不到"的落地页可以被**主动构造**出来，
#   整块内联配置（C2 地址、备用域名池）会静默漏掉。这不是"畸形标签罕不罕见"的问题：
#   本工具的输入本就是会主动规避分析的样本，扫描上限只限制处理规模、不缓解这种逃逸。
#   lookahead 同时挡住 `</scriptfoo>`（那不是结束标签）；`[^>]*` 是平坦量词，无嵌套回溯。
# ★ReDoS 修复：原 `(.*?)</script` 在"开标签无闭合"时会从每个 `<script` 起点把余文
#   重扫一遍（O(候选数×文本长)）。改由 _iter_script_blocks 用只向前推进的游标产出
#   (body, body_offset)，语义等价但总成本与文本长度同阶。
_SCRIPT_OPEN_RE = re.compile(r"<script\b", re.IGNORECASE)
_SCRIPT_CLOSE_RE = re.compile(r"</script(?=[\s/>])", re.IGNORECASE)
#: 开标签属性段上限：正常 <script ...> 远小于此；超长开标签按"非脚本块"跳过（有界防御）。
_SCRIPT_TAG_SPAN = 4096


def _find_script_open_gt(text: str, start: int, limit: int) -> int:
    """Quote-aware bounded scan for '>' ending a ``<script ...>`` open tag."""
    j = start
    after_eq = False
    in_name = False
    while j < limit:
        ch = text[j]
        if ch == ">":
            return j
        if ch == "<":
            return -1
        if ch in " \t\r\n\f/":
            in_name = False
            j += 1
            continue
        if ch == "=":
            after_eq = True
            in_name = False
            j += 1
            continue
        if after_eq and ch in ("'", '"'):
            q_end = text.find(ch, j + 1, limit)
            if q_end < 0:
                return -1
            j = q_end + 1
            after_eq = False
            in_name = False
            continue
        if after_eq:
            # Bare attribute value: scan to whitespace or '>' (quotes inside are literal).
            while j < limit and text[j] not in " \t\r\n\f><":
                j += 1
            after_eq = False
            continue
        if not in_name:
            in_name = True
        j += 1
    return -1


def _iter_script_blocks(text: str) -> Iterator[tuple[str, int]]:
    """产出 ``(脚本体, 体起始偏移)``，等价于原 ``_SCRIPT_BLOCK_RE`` 的 group(1)/start(1)。

    开标签：``<script`` 候选 + 引号感知扫描在 _SCRIPT_TAG_SPAN 窗口内找闭合 ``>``
    （兼容 ``<script data-x="a>b">`` 且有界）。闭合标签：首个 ``</script`` + 合法 lookahead，
    其后的 ``>`` 用无界 ``find``（等价于原 ``[^>]*>``；候选位置单调，扫描区不重叠）。
    """
    pos = 0
    n = len(text)
    next_gt = -1
    failed_chars = 0
    while True:
        om = _SCRIPT_OPEN_RE.search(text, pos)
        if om is None:
            return
        if om.end() < n and text[om.end()] not in (">", " ", "\t", "\r", "\n", "\f", "/"):
            pos = om.end()
            continue
        limit = min(om.end() + _SCRIPT_TAG_SPAN, n)
        if next_gt < om.end():
            next_gt = text.find(">", om.end())
            if next_gt < 0:
                next_gt = n
        if next_gt >= limit:
            pos = om.end()
            continue
        if failed_chars <= 524_288:
            gt = _find_script_open_gt(text, om.end(), limit)
            if gt < 0:
                failed_chars += min(_SCRIPT_TAG_SPAN, limit - om.end())
        else:
            lt_cand = text.find("<", om.end(), next_gt)
            gt = next_gt if lt_cand < 0 else -1
        if gt < 0:
            pos = om.end()
            continue
        cm = _SCRIPT_CLOSE_RE.search(text, gt + 1)
        if cm is None:
            return
        cgt = text.find(">", cm.end())
        if cgt == -1:
            return
        yield text[gt + 1 : cm.start()], gt + 1
        pos = cgt + 1

# window.X = "..." / globalThis.X = '...'（值限单行、有界长度，防灾难性回溯）。
_WINDOW_ASSIGN_RE = re.compile(
    r"""(?:window|globalThis|self)\.([A-Za-z_$][\w$]{0,64})\s*=\s*(['"])([^'"\r\n]{1,2048})\2"""
)

# var/let/const X = "..."
_VAR_ASSIGN_RE = re.compile(
    r"""\b(?:var|let|const)\s+([A-Za-z_$][\w$]{0,64})\s*=\s*(['"])([^'"\r\n]{1,2048})\2"""
)

# JSON 风格键值："apiUrl": "https://..."
_JSON_ASSIGN_RE = re.compile(
    r"""["']([A-Za-z_$][\w$-]{0,64})["']\s*:\s*(['"])([^'"\r\n]{1,2048})\2"""
)

#: 值里含这些才算"配置"（否则 `var a = "1"` 这类噪音会淹掉产出）。
_CONFIG_VALUE_HINTS: tuple[str, ...] = ("http://", "https://", "ws://", "wss://", "//")

#: 键名含这些词 → 即便值不是 URL 也当配置收（域名/主机/网关这类裸值）。
_CONFIG_KEY_HINTS: frozenset[str] = frozenset(
    {
        "api", "apiurl", "apihost", "apibase", "baseurl", "base_url", "host", "hosts",
        "domain", "domains", "server", "servers", "gateway", "endpoint", "endpoints",
        "upload", "download", "cdn", "ws", "wss", "socket", "im", "appid", "appkey",
        "channel", "agent", "line", "lines", "backup", "config", "configurl",
    }
)


@dataclass
class _ConfigHit:
    """一条内联配置命中。"""

    key: str
    value: str
    path: str
    snippet: str
    offset: int = 0


class WebInlineConfigAnalyzer(BaseAnalyzer):
    """抽 HTML 内联 ``<script>`` 里的配置赋值（``window.X = ...`` / ``var X = "https://..."``）。

    ★为什么单列一个分析器：这类配置常**不在**被哈希的 app JS 里，只扫 ``.js`` 会整条漏掉。
    """

    name: str = "web_inline_config"
    requires: list[str] = ["web"]
    meta_key_categories = {
        "web_inline_config_count": "record",
        "web_inline_config_items_truncated": "coverage",
        "web_inline_config_script_scan_failed": "coverage",
        **coverage_meta_categories_for(name),
    }
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        collector = EndpointCollector()
        hits: list[_ConfigHit] = []
        omitted = failed_sources = 0

        for path, text in _iter_text(ctx, self.name, _HTML_SUFFIXES, result, include_har_bodies=True):
            try:
                for body, body_offset in _iter_script_blocks(text):
                    if not body.strip():
                        continue
                    # 沿用先限额后去重的顺序；跨脚本只保留前 MAX_ITEMS 条原始命中。
                    block_hits = self._scan_block(body, path, body_offset)
                    remaining = MAX_ITEMS - len(hits)
                    hits.extend(block_hits[:remaining])
                    omitted += max(0, len(block_hits) - remaining)
                    del block_hits
            except Exception:
                failed_sources += 1
                logger.exception("[%s] 扫描内联脚本失败：%s", self.name, path)

        # 被丢弃的是原始匹配项，不是去重后的独立配置数。异常以输入文本为单位。
        if omitted:
            result.meta["web_inline_config_items_truncated"] = omitted
        if failed_sources:
            result.meta["web_inline_config_script_scan_failed"] = failed_sources

        seen: set[tuple[str, str]] = set()
        for hit in hits:
            _add_endpoint(collector, hit.value, hit.path, hit.snippet, hit.offset)
            key = (hit.key, hit.value)
            if key in seen:
                continue
            seen.add(key)
            result.leads.append(self._lead(hit))

        result.endpoints = collector.endpoints({"url": 0, "domain": 1, "ip": 2})
        if hits:
            result.meta["web_inline_config_count"] = len(seen)
        logger.info("[%s] 内联配置命中 %d 条、端点 %d 个", self.name, len(seen), len(result.endpoints))
        return result

    def _scan_block(self, body: str, path: str, base_offset: int = 0) -> list[_ConfigHit]:
        out: list[_ConfigHit] = []
        for regex in (_WINDOW_ASSIGN_RE, _VAR_ASSIGN_RE, _JSON_ASSIGN_RE):
            for m in regex.finditer(body):
                key = m.group(1)
                value = m.group(3)
                if not self._is_config(key, value):
                    continue
                out.append(
                    _ConfigHit(
                        key=key,
                        value=value,
                        path=path,
                        snippet=snippet_around(body, m, radius=60),
                        offset=base_offset + m.start(),
                    )
                )
        return out

    @staticmethod
    def _is_config(key: str, value: str) -> bool:
        """值像端点，或键名像配置键且值含点分主机 —— 否则丢（压噪音）。"""
        low_val = value.lower()
        if low_val.startswith(_CONFIG_VALUE_HINTS):
            return True
        if key.lower().replace("_", "") in _CONFIG_KEY_HINTS and "." in value:
            return True
        return False

    def _lead(self, hit: _ConfigHit) -> Lead:
        return Lead(
            category=LeadCategory.CONFIG_KEY,
            value=f"{hit.key}={truncate(hit.value, 200)}",
            subject=None,  # 归属未知：不据网页内容推断运营者
            where_to_request="按该配置指向的域名/IP 另行落地（见本报告端点线索）",
            evidence_to_obtain=["该配置指向的服务器归属与访问日志"],
            notes=(
                "来自网页证据的 HTML 内联脚本配置（静态落盘内容，非运行时观测）。"
                "内联配置常不在 app JS 里，是易漏面。"
            ),
            confidence=Confidence.MEDIUM,
            source_refs=[
                _web_ref(hit.path, hit.snippet, hit.offset)
            ],
        )


# ---------------------------------------------------------------------------
# 分析器 2：跳转链（有序）
# ---------------------------------------------------------------------------

# location = "..." / window.location.href = "..."
_LOCATION_ASSIGN_RE = re.compile(
    r"""(?:window\.|top\.|self\.|parent\.)?location(?:\.href)?\s*=\s*(['"])([^'"\r\n]{1,2048})\1"""
)

# location.replace("...") / location.assign("...")
_LOCATION_CALL_RE = re.compile(
    r"""location\s*\.\s*(?:replace|assign)\s*\(\s*(['"])([^'"\r\n]{1,2048})\1"""
)

# <meta http-equiv="refresh" content="0;url=https://...">
# ★ReDoS 修复：原 `<meta[^>]*?http-equiv...` 的惰性量词在"<meta 后无 >"时会从每个
#   `<meta` 起点把余文扫一遍。改为两步：先取有界（≤2048 字符）的整个 <meta...> 标签，
#   再在标签文本里查 http-equiv=refresh —— 贪婪否定字符类是单次线性扫描，无回溯放大。
# ★ReDoS 二次方残留修复：不用正则。`[^>]` 每个 `<meta` 起点都可能扫满 2048 字符
#   （80 万个 `<meta` 实测 8.3s）；`[^<>]` 虽线性但会漏检属性值里含 `<` 的合法标签
#   （`<meta data-x="<" http-equiv="refresh" ...>` 浏览器照样执行）。改为游标扫描：
#   finditer 找 `<meta` 起点（C 速度单遍），`>` 位置单调维护（只在被越过时重 find），
#   每个起点至多看 2053 字符——与 `<meta[^>]{0,2048}>` 语义完全等价且严格 O(n)。
_META_START_RE = re.compile(r"<meta", re.IGNORECASE)
#: `<meta`(5) + 内容 ≤2048 + `>`(1) —— 与原 `[^>]{0,2048}` 的字符口径一致。
_META_TAG_MAX_LEN = 5 + 2048 + 1


class _TagSpan:
    """``snippet_around`` 用的最小区间替身（提供 start()/end()，等价 re.Match 接口）。"""

    __slots__ = ("_s", "_e")

    def __init__(self, start: int, end: int) -> None:
        self._s = start
        self._e = end

    def start(self) -> int:
        return self._s

    def end(self) -> int:
        return self._e


def _iter_meta_tags(text: str) -> Iterator[tuple[int, int]]:
    """产出 ``(start, end)`` 的 ``<meta...>`` 标签区间，语义等价
    ``<meta[^>]{0,2048}>`` 但严格线性（见上方注释）。"""
    pos = 0  # 已消费到此位置（上一个成功匹配的结束）
    gt = -1  # 已定位的下一个 '>' 绝对位置；-1 表示需按当前起点重找
    for m in _META_START_RE.finditer(text):
        p = m.start()
        if p < pos:
            continue  # 落在上一个标签内部，finditer 仍会报出——跳过
        if gt < p + 5:
            gt = text.find(">", p + 5)
            if gt < 0:
                return  # 其后不再有 '>'，所有起点均失败
        if gt - p > _META_TAG_MAX_LEN:
            continue  # 起点失败；gt 仍是 p 之后首个 '>'，对后续起点继续有效
        yield p, gt + 1
        pos = gt + 1
        gt = -1  # 该 '>' 已被消费，下个起点需重新定位
_META_HTTP_EQUIV_RE = re.compile(
    r"""http-equiv\s*=\s*['"]?refresh['"]?""", re.IGNORECASE
)
_META_URL_RE = re.compile(r"""url\s*=\s*['"]?([^'"\s>;]{1,2048})""", re.IGNORECASE)

# 响应头里的 Location:（.headers 落盘证据；行首匹配）
# ★ReDoS 修复：`^\s*` 的 \s 含换行，MULTILINE 下每个行首都可能向后吞掉整段空行再
#   失败 → O(行数×文本长)。`[ \t]` 把横向空白限定在行内；且只对 .headers 证据启用。
_HEADER_LOCATION_RE = re.compile(
    r"""^[ \t]*location[ \t]*:[ \t]*(\S{1,2048})[ \t]*\r?$""",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass
class _Hop:
    """跳转链一跳。``order`` 是在证据内的出现次序（链形的核心，不能丢）。"""

    order: int
    target: str
    mechanism: str
    path: str
    snippet: str


class WebRedirectChainAnalyzer(BaseAnalyzer):
    """抽**有序**跳转链：``location=`` / ``location.replace|assign`` / ``<meta refresh>`` / 响应头 ``Location:``。

    ★顺序与跳数是本分析器的产出本体：实测某条分发链在末跳之前还有两跳、还按平台分流（iOS 一条、
      Android 中转一条），那两跳是独立注册域、需各自单独核实。把它们混进一堆端点里就等于丢掉链形。
    """

    name: str = "web_redirect_chain"
    requires: list[str] = ["web"]
    meta_key_categories = {
        "web_redirect_chain": "signal",
        **coverage_meta_categories_for(name),
    }
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        collector = EndpointCollector()

        suffixes = _HTML_SUFFIXES + _SCRIPT_SUFFIXES + _HEADER_SUFFIXES
        hops: list[_Hop] = []
        for path, text in _iter_text(
            ctx,
            self.name,
            suffixes,
            result,
            include_har_bodies=True,
            max_total_chars=_RECIPE_MAX_TOTAL_CHARS,
        ):
            try:
                hops.extend(self._scan(text, path))
            except Exception:
                logger.exception("[%s] 扫描跳转失败：%s", self.name, path)

        # 稳定排序：先按证据路径，再按出现位置 —— 同一份证据内的先后即链内先后。
        hops.sort(key=lambda h: (h.path, h.order))
        hops = hops[:MAX_ITEMS]

        grouped: dict[str, list[_Hop]] = {}
        for hop in hops:
            _add_endpoint(collector, hop.target, hop.path, hop.snippet, hop.order)
            grouped.setdefault(hop.path, []).append(hop)

        # 不把互不相关的证据文件首尾相接成一条“实测链”。静态文件之间没有因果边；
        # 每份证据只保留自身的出现顺序，跨文件关联留给运行时观测或人工核验。
        chains: list[dict[str, object]] = []
        for chain_id, (path, path_hops) in enumerate(grouped.items(), start=1):
            chains.append(
                {
                    "chain_id": chain_id,
                    "location": path,
                    "hops": [
                        {
                            "step": idx,
                            "target": truncate(hop.target, 500),
                            "mechanism": hop.mechanism,
                            "location": hop.path,
                        }
                        for idx, hop in enumerate(path_hops, start=1)
                    ],
                }
            )

        result.endpoints = collector.endpoints({"url": 0, "domain": 1, "ip": 2})
        if chains:
            result.meta["web_redirect_chain"] = chains
            result.findings.append(self._finding(chains, hops))
        logger.info(
            "[%s] 跳转候选 %d 个、证据组 %d 个、端点 %d 个",
            self.name,
            len(hops),
            len(chains),
            len(result.endpoints),
        )
        return result

    def _scan(self, text: str, path: str) -> list[_Hop]:
        out: list[_Hop] = []
        for m in _LOCATION_ASSIGN_RE.finditer(text):
            out.append(self._hop(m.start(), m.group(2), "location-assign", path, text, m))
        for m in _LOCATION_CALL_RE.finditer(text):
            out.append(self._hop(m.start(), m.group(2), "location-call", path, text, m))
        for start, end in _iter_meta_tags(text):
            tag = text[start:end]
            if _META_HTTP_EQUIV_RE.search(tag) is None:
                continue
            url = _META_URL_RE.search(tag)
            if url is not None:
                out.append(
                    self._hop(
                        start, url.group(1), "meta-refresh", path, text,
                        _TagSpan(start, end),
                    )
                )
        if path.lower().endswith(_HEADER_SUFFIXES):
            for m in _HEADER_LOCATION_RE.finditer(text):
                out.append(self._hop(m.start(), m.group(1), "header-location", path, text, m))
        return out

    @staticmethod
    def _hop(
        order: int, target: str, mechanism: str, path: str, text: str, m: object
    ) -> _Hop:
        return _Hop(
            order=order,
            target=target.strip(),
            mechanism=mechanism,
            path=path,
            snippet=snippet_around(text, m, radius=60),
        )

    def _finding(self, chains: list[dict[str, object]], hops: list[_Hop]) -> Finding:
        sections: list[str] = []
        for chain in chains:
            chain_hops = chain["hops"]
            assert isinstance(chain_hops, list)
            steps = " → ".join(
                f"[{c['step']}] {truncate(str(c['target']), 120)}"
                for c in chain_hops
                if isinstance(c, dict)
            )
            sections.append(f"- {chain['location']}：{steps}")
        sequences = "\n".join(sections)
        return Finding(
            id="WEB-REDIRECT-CHAIN",
            title=f"网页证据含 {len(hops)} 个静态跳转候选（{len(chains)} 个证据组）",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            category="distribution",
            description=(
                f"按每份证据内出现次序分组的跳转候选：\n{sequences}\n\n"
                "★候选中的每一跳都可能是**独立注册**的域名，需各自单独核实（实测有分发链在末跳之前"
                "还有两跳、且按平台分流：iOS 一条、Android 走中转一条）。\n"
                "★这些分组来自**静态落盘证据**的文本形态（脚本赋值 / meta refresh / 响应头）；"
                "不同文件之间未建立因果关系，同一文件内也可能存在互斥条件分支，均不代表运行时真的按此顺序"
                "跳转完。真实走向须由运行时观测确认。"
            ),
            recommendation=(
                "按链上每一跳分别落地（注册人/解析历史/承载 IP），不要只查最后一跳的落地页；"
                "如需确认真实走向，转运行时观测（按不同 UA/平台各跑一次）。"
            ),
            evidences=[
                _web_ref(hop.path, hop.snippet, hop.order)
                for hop in hops[:20]
            ],
        )


# ---------------------------------------------------------------------------
# 分析器 3：请求配方（特定请求头）
# ---------------------------------------------------------------------------

_BASE64_LITERAL_RE = re.compile(r"""(?<![\w+/=])([A-Za-z0-9+/]{16,512}={0,2})(?![\w+/=])""")

#: base64 命中点附近出现这些词，才认为解出的串与"请求头/请求构造"有关。
_REQUEST_CONTEXT_WORDS: tuple[str, ...] = (
    "header", "headers", "setrequestheader", "fetch", "xmlhttprequest", "xhr",
    "ajax", "axios", "authorization", "token", "referer", "referrer",
    "user-agent", "useragent", "content-type", "cookie", "x-requested-with",
)

#: 上下文窗口（字符）：命中点前后各取这么多字符判语境。
_CONTEXT_RADIUS = 200

#: 解出串必须是可打印 ASCII 且长度在此区间（太短没信息、太长多为二进制/图片载荷）。
_MIN_PLAIN = 4
_MAX_PLAIN = 200
_MAX_B64_ATTEMPTS_PER_FILE = 2048
_RECIPE_MAX_TOTAL_CHARS = 8_000_000


@dataclass
class _Recipe:
    """一条请求配方命中：base64 字面量 → 解出的可打印短串 + 语境词。"""

    decoded: str
    context_word: str
    path: str
    snippet: str
    offset: int = 0


class WebRequestRecipeAnalyzer(BaseAnalyzer):
    """base64 字面量解出可打印 ASCII 短串、且出现在请求头/请求构造语境附近 → 产"链路要求特定请求头"。

    ★为什么重要：这类链路少了指定头就拿不到真响应（返回空/伪装页），"怎么复现"是取证的一部分。
    ★判据是**启发式**：confidence 固定 LOW，措辞只说"疑似要求"，不写成已确认的协议规格。
    """

    name: str = "web_request_recipe"
    requires: list[str] = ["web"]
    meta_key_categories = {
        "web_request_recipe": "signal",
        **coverage_meta_categories_for(name),
    }
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        suffixes = _HTML_SUFFIXES + _SCRIPT_SUFFIXES
        recipes: list[_Recipe] = []

        for path, text in _iter_text(
            ctx,
            self.name,
            suffixes,
            result,
            include_har_bodies=True,
            max_total_chars=_RECIPE_MAX_TOTAL_CHARS,
        ):
            try:
                recipes.extend(self._scan(text, path))
            except Exception:
                logger.exception("[%s] 扫描请求配方失败：%s", self.name, path)

        seen: set[str] = set()
        unique: list[_Recipe] = []
        for r in recipes:
            if r.decoded in seen:
                continue
            seen.add(r.decoded)
            unique.append(r)
            if len(unique) >= MAX_ITEMS:
                break

        if unique:
            result.meta["web_request_recipe"] = [
                {"decoded": truncate(r.decoded, 200), "context": r.context_word, "location": r.path}
                for r in unique
            ]
            result.findings.append(self._finding(unique))
        logger.info("[%s] 请求配方命中 %d 条", self.name, len(unique))
        return result

    def _scan(self, text: str, path: str) -> list[_Recipe]:
        out: list[_Recipe] = []
        low = text.lower()
        attempts = 0
        for m in _BASE64_LITERAL_RE.finditer(text):
            token = m.group(1)
            if len(token) % 4 != 0:
                continue
            attempts += 1
            if attempts > _MAX_B64_ATTEMPTS_PER_FILE:
                break
            plain = self._decode(token)
            if plain is None:
                continue
            start = max(0, m.start() - _CONTEXT_RADIUS)
            end = min(len(text), m.end() + _CONTEXT_RADIUS)
            window = low[start:end]
            word = next((w for w in _REQUEST_CONTEXT_WORDS if w in window), None)
            if word is None:
                continue
            out.append(
                _Recipe(
                    decoded=plain,
                    context_word=word,
                    path=path,
                    snippet=snippet_around(text, m, radius=60),
                    offset=m.start(),
                )
            )
        return out

    @staticmethod
    def _decode(token: str) -> str | None:
        """解 base64 → 要求是可打印 ASCII 短串；否则 None（二进制/图片载荷不是配方）。"""
        try:
            raw = base64.b64decode(token, validate=True)
        except (binascii.Error, ValueError):
            return None
        if not (_MIN_PLAIN <= len(raw) <= _MAX_PLAIN):
            return None
        try:
            plain = raw.decode("ascii")
        except UnicodeDecodeError:
            return None
        if not all(32 <= ord(c) <= 126 for c in plain):
            return None
        # 至少含一个字母：纯符号/纯数字解码结果多是巧合（base64 误判）。
        if not any(c.isalpha() for c in plain):
            return None
        return plain

    def _finding(self, recipes: list[_Recipe]) -> Finding:
        listed = "\n".join(
            f"- `{truncate(r.decoded, 120)}`（语境词：{r.context_word}，位置：{r.path}）"
            for r in recipes[:20]
        )
        return Finding(
            id="WEB-REQUEST-RECIPE",
            title=f"网页证据疑似要求特定请求头（{len(recipes)} 项）",
            severity=Severity.LOW,
            confidence=Confidence.LOW,  # 启发式：base64 + 语境词共现，非协议规格
            category="request_recipe",
            description=(
                "以下 base64 字面量解出可打印短串，且出现在请求头 / 请求构造语境附近，"
                f"疑似该链路要求随请求带上特定头部：\n{listed}\n\n"
                "★启发式判据（base64 与语境词共现），**不是**已确认的协议规格：混淆过的普通"
                "字符串常量亦可能命中。"
            ),
            recommendation=(
                "复现该链路时按上列头部构造请求（缺头常返回空响应或伪装页，会被读成'链路已失效'）；"
                "以运行时实际请求为准核对本判据。"
            ),
            evidences=[
                _web_ref(r.path, r.snippet, r.offset)
                for r in recipes[:20]
            ],
        )


__all__ = [
    "WebInlineConfigAnalyzer",
    "WebRedirectChainAnalyzer",
    "WebRequestRecipeAnalyzer",
    "EVIDENCE_SOURCE",
]
