"""jadx 深度反编译增强器：用 jadx CLI 反编译 APK，从 Java 字符串字面量补端点 / 密钥。

为什么需要：androguard 的 DEX 字符串池有时拿不全（被混淆 / 拆分 / 加固残留）；
jadx 反编译出可读 Java 后，真实接口与硬编码密钥往往在字符串字面量里更完整。

约束：
- ``requires=["jadx"]``：registry 探测到 PATH 有 jadx 才运行，否则 pipeline 自动 skipped。
- 用 ctx.apk_path 定位 APK；为空 → 优雅跳过（error 写明，不崩）。
- jadx 进程经 ``core.proctree.run_owned`` 执行：自身 300-1200s deadline + **整棵进程树**
  （Windows 上 ``.bat -> cmd -> java -> 后代``）的所有权与终止验证；临时目录 finally 走
  受检清理（失败进 receipt，不再 ``ignore_errors`` 无痕）。
- 每次 analyze 产出 ``meta['jadx_receipt']`` coverage receipt：逐次运行的进程结局 +
  确定性扫描统计（total/scanned/read_failed/truncated/bytes/scan_limit_hit）+ 清理状态；
  ``complete=True`` 是 visibility 给 java 通道定 complete 的唯一凭据。
- 只在 Java 字符串字面量（"..."）内抽取，并对裸域名用安全 TLD 白名单，降误报。
- 任何失败 → 记日志 + meta['jadx_status']，不抛、不静默吞错。
"""

from __future__ import annotations

import copy
import hashlib
import heapq
import ipaddress
import json
import logging
import os
import re
import shutil
import stat
import struct
import tempfile
import time
import unicodedata
import zipfile
import zlib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, TYPE_CHECKING, cast

from fxapk.config.discover import classify_dead_drop_url
from fxapk.config.string_graph import StringChain, scan_java_source
from fxapk.core.models import (
    FINDING_KIND_INFERENCE,
    AnalyzerResult,
    Confidence,
    Endpoint,
    Evidence,
    Finding,
    Severity,
)
from fxapk.core import infra, proctree, tools
from fxapk.core.bounded_io import has_unsafe_link_in_chain, read_limited
from fxapk.core.tld_policy import BARE_STRICT_TLDS as _SAFE_BARE_TLDS
from fxapk.core.tld_policy import url_host_tld_ok
from fxapk.core.jadx_index import (
    CacheMiss,
    CacheUnavailable,
    DexInput,
    DexLineage,
    DexRole,
    IndexBuildState,
    JadxIndexError,
    JadxIndexManifest,
    JadxIndexStore,
    Limits,
    LoadedIndex,
    build_key_material,
    derive_index_key,
    scan_java_sources,
    verify_dex_inputs,
)
from fxapk.core.jadx_ownership import project_ownership
from fxapk.core.registry import BaseAnalyzer
from fxapk.core.secrets import (
    SecretRules,
    is_sdk_constant,
    load_secret_rules,
    looks_like_secret_value,
)
from fxapk.core.textutil import (
    host_from_url as _shared_host_from_url,
    host_is_private as _host_is_private,
    ip_in_noise_list as _ip_in_noise_list,
    ip_is_private as _shared_ip_is_private,
    is_noise_bare_ip as _is_noise_bare_ip,
    parse_ip as _parse_ip,
    strip_url_tail as _shared_strip_url_tail,
    valid_url_host as _valid_url_host,
)

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

# jadx 反编译大 APK 较慢，给足超时（秒）。这是**无额外 DEX**时的基础超时。
_TIMEOUT = 300.0
# 每个额外（脱壳 dump）DEX 追加的超时预算：加固样本的真实代码全在 dump DEX 里，成堆喂进
# jadx 反编译会显著变慢，固定 300s 必被撞穿——一撞穿就只反编译出壳桩、看着像「没代码」。
# 按 DEX 数量线性伸缩、封顶，让大 dump 有机会跑完，同时不至于无限拖住批处理。
_TIMEOUT_PER_EXTRA_DEX = 30.0
_TIMEOUT_MAX = 1200.0
# 按有序路径划分连续窗口。单批限额可以独立收紧；若窗口未处理完，不能跨过缺口续扫。
_JAVA_WINDOW_FILES = 12_000
_MAX_JAVA_FILES = _JAVA_WINDOW_FILES
_MAX_JAVA_SCAN_FILES = 48_000
_MAX_JAVA_DISCOVERY = 250_000
_MAX_JAVA_SCAN_BYTES = Limits().max_total_bytes  # 主扫描与可选结构索引各有独立的 512 MiB 总预算
_MAX_FILE_BYTES = 8 * 1024 * 1024
_INSTRUCTION_TIMEOUT = 120.0
_INSTRUCTION_STREAM_BYTES = 1024 * 1024  # Independent hard limit for each supplemental process stream.
_INSTRUCTION_MAX_FILES = 1_024
_INSTRUCTION_MAX_BYTES = 32 * 1024 * 1024
_INSTRUCTION_MAX_TARGETS = 2_048
_SNIPPET_MAX = 200
_MAX_STAGED_APK_BYTES = 512 * 1024 * 1024
_STAGE_CHUNK_BYTES = 64 * 1024

# 裸域名安全 TLD 白名单：单一真源在 core.tld_policy（BARE_STRICT_TLDS，顶部 import 别名），
# 与 js_bundle / endpoints 同口径。URL 派生 host 走宽集 url_host_tld_ok，两档不许交叉。
_PACKAGE_ROOTS: frozenset[str] = frozenset(
    {"com", "cn", "org", "net", "io", "edu", "android", "androidx",
     "java", "javax", "kotlin", "kotlinx", "dalvik",
     # AOSP / JDK 内部包根：``Class.forName("libcore.icu.ICU")`` 末标签恰是真实 gTLD（.icu），
     # 不列进来就会被裸域名正则当域名端点收走。
     "libcore", "sun", "jdk"}
)
_CODE_WORDS: frozenset[str] = frozenset(
    {"this", "self", "length", "value", "name", "type", "style", "path",
     "data", "config", "prototype", "exports", "target", "state", "props"}
)

# Java 双引号字符串字面量（容忍转义）。
_STR_LIT_RE = re.compile(r'"([^"\\\n]*(?:\\.[^"\\\n]*)*)"')
_URL_RE = re.compile(
    r"""(?:https?|wss?|mqtts?)://(?:[^\s"'`<>()\[\]{}\\^|,;/?#@]+@)?(?:\[[^\s"'`<>()\[\]{}\\^|,;/]+\][^\s"'`<>()\[\]{}\\^|,;]*|\[[^\s"'`<>()\[\]{}\\^|,;]+|[^\s"'`<>()\[\]{}\\^|,;]+)""",
    re.IGNORECASE,
)
_IPV4_RE = re.compile(r"""(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?(?![\w.])""")
_DOMAIN_RE = re.compile(
    r"""(?<![\w@./-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24})(?![\w.-])"""
)
# 硬编码密钥键值：key = "value" / "key":"value"。与 js_bundle 一样只从键名边界开始，
# 并限制键名长度，避免把普通长标识符的每个后缀都重新当成候选。
_SECRET_KV_RE = re.compile(
    r"""(?<![\w$])["']?(?P<key>[A-Za-z_][A-Za-z0-9_]{0,63})["']?"""
    r"""\s*[:=]\s*["'](?P<val>[^"'\n]{8,512})["']"""
)
_SECRET_HINTS: tuple[str, ...] = (
    "secret", "appkey", "app_key", "appsecret", "app_secret", "access_key",
    "accesskey", "api_key", "apikey", "private_key", "privatekey", "aes_key",
    "aeskey", "token", "client_secret", "mch_key", "sign_key", "signkey",
)
_SECRET_DENY: frozenset[str] = frozenset(
    {"token_type", "tokentype", "keyword", "keywords", "keycode", "keyboard"}
)
_PLACEHOLDER: frozenset[str] = frozenset(
    {"your_app_id", "yourappid", "your_app_key", "your_secret", "xxxxxxxx",
     "test", "demo", "none", "null", "undefined", "example"}
)

def _dex_checksum_ok(path: str) -> bool:
    """校验 .dex 文件的 Adler32 头校验和（DEX 头 offset 8 的 uint32，覆盖 offset 12 起的全部字节）。

    ★用途仅限「全军覆没后的降级重跑」筛坏 DEX，不做前置过滤：内存 dump 的 DEX 常见
    「结构完好但 checksum 过期」（dump 工具就地改字节没回填头），jadx 关掉校验后完全能
    反编译——这类不能拦。真正拖垮 jadx 的是「头与体不一致」的损坏 dump（实测：坏 DEX 的
    头整个复制自另一个 DEX，注解表偏移是垃圾值，jadx 载入期按垃圾长度分配直接 OOM 崩掉
    整个进程、一个 .java 都不产出）。checksum 不符恰是这类损坏的可静态判定超集。
    """
    try:
        data = Path(path).read_bytes()
    except Exception:
        logger.warning("[jadx] 读取额外 DEX 失败，按坏 DEX 处理：%s", path, exc_info=True)
        return False
    if len(data) < 16 or not data.startswith(b"dex\n"):
        return False
    (stored,) = struct.unpack_from("<I", data, 8)
    return stored == (zlib.adler32(data[12:]) & 0xFFFFFFFF)


#: 受检临时目录清理的重试次数与基础退避（秒）。Windows 上残余 java 进程刚被杀、句柄释放有
#: 毫秒级延迟，立即 rmtree 常撞 sharing violation；短退避重试即可覆盖，仍失败则如实进 receipt。
_CLEANUP_ATTEMPTS = 3
_CLEANUP_BACKOFF = 0.2


@dataclass(frozen=True)
class _JadxRun:
    """一次 jadx 进程执行的结局：状态 + 本次生效参数摘要 + 进程树结局（None=未启动）。"""

    status: str  # ok|partial|timeout|failed
    options_digest: str
    process: proctree.OwnedRun | None = None
    producer_gaps: tuple[str, ...] = ()
    staged_digest: str = ""


@dataclass
class _ScanOutcome:
    """一次 Java 产物树扫描的全部产出 + 确定性覆盖统计（receipt 的 scan 块）。"""

    endpoints: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    n_files: int = 0  # 旧口径：成功扫描的非空 .java 数（meta.jadx_java_files）
    decrypt_candidates: list = field(default_factory=list)
    suppressed: dict = field(default_factory=dict)
    truncated: bool = False  # 触及预算而有文件未选入（= scan_limit_hit）
    receipt: dict = field(default_factory=dict)
    supplement: dict | None = None


def _java_paths(root: Path) -> tuple[list[tuple[Path, str]], int, bool, bool]:
    """确定性选取有界前缀，枚举失败或达到枚举预算时，文件总数只代表已见下界。"""
    seen = 0
    failed = False
    capped = False

    def candidates() -> Iterator[tuple[Path, str]]:
        nonlocal seen, failed, capped
        try:
            for java in root.rglob("*.java"):
                seen += 1
                if seen > _MAX_JAVA_DISCOVERY:
                    capped = True
                    break
                yield java, unicodedata.normalize("NFC", java.relative_to(root).as_posix())
        except (OSError, ValueError, RecursionError):
            logger.exception("[jadx] 枚举 .java 产物树失败，覆盖不完整：%s", root)
            failed = True

    # 不能先在文件系统枚举顺序上截断到扫描预算。保留全体已见候选中最小的有序前缀。
    paths = heapq.nsmallest(
        _MAX_JAVA_SCAN_FILES, candidates(),
        key=lambda item: (item[1].casefold(), item[1], item[0].as_posix()),
    )
    return paths, seen, failed, capped


def _java_paths_digest(paths: list[tuple[Path, str]]) -> str:
    """保留旧的顺序敏感、NUL 分隔、小写路径摘要。分段更新，不拼接整棵树的路径。"""
    digest = hashlib.sha256()
    for i, (_, rel) in enumerate(paths):
        if i:
            digest.update(b"\0")
        digest.update(rel.lower().encode("utf-8", errors="surrogatepass"))
    return "sha256:" + digest.hexdigest()


def _read_java(java: Path, limit: int) -> tuple[int, bytes]:
    info = java.lstat()
    if not stat.S_ISREG(info.st_mode) or has_unsafe_link_in_chain(java):
        raise OSError("unsafe_java_path")
    with java.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise OSError("java_path_changed")
        return info.st_size, read_limited(stream, limit)


def _scan_java_batches(
    root: Path, consume: Callable[[str, str], int], diagnostics: _JavaGaps | None = None,
) -> dict:
    """只在完整窗口边界续扫，共用总预算；枚举、选入、读取及实际进入提取器分别记账。"""
    paths, total, discovery_error, discovery_limit = _java_paths(root)
    batches: list[dict] = []
    counts: Counter[str] = Counter()
    remaining = _MAX_JAVA_SCAN_BYTES
    byte_limit_hit = False
    window = max(_JAVA_WINDOW_FILES, _MAX_JAVA_FILES)
    for start in range(0, len(paths), window):
        batch: Counter[str] = Counter()
        for java, rel_nfc in paths[start:start + _MAX_JAVA_FILES]:
            if remaining <= 0:
                byte_limit_hit = True
                break
            batch["files_selected"] += 1
            limit = min(_MAX_FILE_BYTES, remaining)
            try:
                size, data = _read_java(java, limit)
            except Exception:
                logger.exception("[jadx] 读取 .java 失败，跳过：%s", java)
                batch["read_failed"] += 1
                continue
            batch["files_scanned"] += 1
            batch["bytes_total"] += size
            if len(data) > limit or len(data) < size:
                batch["truncated_files"] += 1
                if limit < _MAX_FILE_BYTES and len(data) > limit:
                    byte_limit_hit = True
                data = data[:limit]
            remaining -= len(data)
            batch["bytes_scanned"] += len(data)
            if data:
                batch["files_processed"] += 1
                # NTFS 落地大小写受 jadx 线程顺序影响，沿用小写 NFC 相对路径作为证据坐标。
                text = data.decode("utf-8", errors="ignore")
                errors = consume(text, rel_nfc.lower())
                if diagnostics is not None:
                    try:
                        diagnostics.collect(text, rel_nfc)
                    except Exception:
                        errors += 1
                        logger.exception("[jadx] 统计反编译诊断失败")
                batch["scan_exceptions"] += errors
                batch["files_with_scan_exceptions"] += int(errors > 0)
            else:
                batch["empty_files"] += 1
        selected = batch["files_selected"]
        if selected:
            counts.update(batch)
            batches.append({
                "offset": start,
                "selected_paths_digest": _java_paths_digest(paths[start:start + selected]),
                **{key: batch[key] for key in _JAVA_SCAN_COUNTERS},
            })
        if selected < window:
            break

    selected = counts["files_selected"]
    if selected < total:
        logger.warning("[jadx] .java 文件扫描受限，已选择 %d / 已枚举 %d", selected, total)
    return {
        **{key: counts[key] for key in _JAVA_SCAN_COUNTERS},
        "files_total": total,
        "files_total_exact": not (discovery_error or discovery_limit),
        "files_skipped": total - selected,
        "scan_limit_hit": selected < total,
        "byte_limit_hit": byte_limit_hit,
        "file_limit_hit": not byte_limit_hit and (selected < len(paths) or total > _MAX_JAVA_SCAN_FILES),
        "discovery_failed": discovery_error or discovery_limit,
        "discovery_limit_hit": discovery_limit,
        "selected_paths_digest": _java_paths_digest(paths[:selected]),
        "batch_count": len(batches),
        "batches": batches,
    }


_JAVA_SCAN_COUNTERS = (
    "files_selected", "files_scanned", "files_processed", "empty_files", "read_failed",
    "truncated_files", "bytes_total", "bytes_scanned", "scan_exceptions", "files_with_scan_exceptions",
)


# A fallback listing is an instruction view. Its filenames, aliases and method bodies can
# differ from the structured Java tree. Only bind unambiguous declarations in both views.
_MethodKey = tuple[str, str, tuple[str, ...], str]
_JAVA_STUB = re.compile(
    r'(?m)^[ \t]*throw new (?:java\.lang\.)?UnsupportedOperationException\('
    r'"Method not decompiled: [^"\r\n]{1,8192}"\);[ \t]*\r?$'
)
_JAVA_ERROR = re.compile(r"(?m)^[ \t]*/\*[ \t]+JADX ERROR: ([^\r\n]{1,200})")
_JAVA_RENAME = re.compile(r"/\* JADX INFO: renamed from: ([\w$.]{1,1024})(?:,| \*/)")
_JAVA_CLASS = re.compile(r"\b(?:class|enum|interface|record) ([\w$]+)")
_JAVA_INLINE = re.compile(
    r"\bnew\s+[\w$.]+(?:<[^{}\r\n]{1,512}>)?\([^;{}\r\n]{0,2048}\)\s*\{\s*// from class: ([\w$.]{1,1024})$"
)
_JAVA_ANON_OPEN = re.compile(
    r"\bnew\s+[\w$.]+(?:<[^{}\r\n]{1,512}>)?\([^;{}\r\n]{0,2048}\)\s*\{(?:\s*(?://.*|/\*.*\*/))?$"
)
_JAVA_INDENTED_CLASS = re.compile(r"(?m)^[ \t]+[^\r\n]*\b(?:class|enum|interface|record) ")
_NON_RETURN_KEYWORDS = frozenset({
    "new", "return", "throw", "else", "case", "try", "catch", "finally",
    "do", "while", "for", "if", "switch", "synchronized",
})
_JAVA_LANG_TYPES: dict[str, str] = {
    name: f"java.lang.{name}"
    for name in (
        "Object", "String", "CharSequence", "Throwable", "Exception", "RuntimeException",
        "Class", "Boolean", "Byte", "Short", "Integer", "Long", "Float", "Double",
        "Number", "Void", "StringBuilder", "StringBuffer", "Enum",
    )
}
_JAVA_ALIAS_ID = re.compile(r"(?<![\w$])([A-Za-z_$]{0,32}C)\d{3,8}")
_INSTRUCTION = re.compile(
    r"(?m)^[ \t]+(?:(?:[\w$.\[\]]+ )?r\d+ = (?!this;)|if \([^\r\n]{1,1024}\) goto "
    r"|goto L\w+|return r\d+\b|throw r\d+\b|switch\(r\d+|r\d+\.[\w$]+\()"
)
_ERROR_SUMMARY = re.compile(r"^ERROR\s*-\s*finished with errors,\s*count:\s*(\d{1,9})\s*$", re.I)


def _method_header(line: str, owner: str) -> _MethodKey | None:
    """Use the declared owner, method, erased parameter types and return type, never just arity."""
    if line == "static {":
        return (owner, "<clinit>", (), "void")
    if len(line) > 8192 or not line.endswith("{") or "(" not in line:
        return None
    line = re.sub(r"@[\w$.]+\s+", "", line)
    # Erase nested generics before splitting parameter types. Do not accept ambiguous syntax.
    if "<" in line:
        for _ in range(8):
            reduced = re.sub(r"<[^<>]*>", "", line)
            if line == reduced:
                break
            line = reduced
        if "<" in line or ">" in line:
            return None
    prefix, _, tail = line.partition("(")
    left = prefix.split()
    args, end, suffix = tail.partition(")")
    if not left or not end or "=" in prefix or not re.fullmatch(r"[\w$]+", left[-1]):
        return None
    if not re.fullmatch(r"\s*(?:throws [\w$., ]+)?\s*\{", suffix):
        return None
    method = left[-1]
    if method == owner.rsplit(".", 1)[-1]:
        method, returns = "<init>", "void"
    elif len(left) >= 2 and left[-2] not in _NON_RETURN_KEYWORDS:
        returns = left[-2]
    else:
        return None
    types: list[str] = []
    for arg in args.split(",") if args.strip() else ():
        words = arg.split()
        if len(words) < 2:
            return None
        types.append(words[-2].replace("...", "[]"))
    return owner, method, tuple(types), returns


def _java_methods(
    text: str, *, erased_keys: dict[_MethodKey, _MethodKey] | None = None,
) -> Iterator[tuple[_MethodKey, str]]:
    """Parse JADX's own indentation and require a closed method, including nested owners."""
    package = ""
    owners: list[tuple[int, str, frozenset[str]]] = []
    opened: _MethodKey | None = None
    offset = start = indent = 0
    for match in re.finditer(r"[^\n]+\n?|\n", text):
        raw = match[0]
        offset = match.start()
        pad = len(raw) - len(raw.lstrip(" \t"))
        line = raw.strip()
        if opened:
            if pad == indent and line == "}":
                yield opened, text[start:match.end()]
                opened = None
            continue
        if not line or line.startswith(("/", "*", "@")):
            continue
        if pad == 0 and line.startswith("package ") and line.endswith(";"):
            package = line[8:-1] + "."
            continue
        while owners and owners[-1][0] >= pad:
            owners.pop()
        if not line.endswith("{") or len(line) > 8192:
            continue
        cls = _JAVA_CLASS.search(line)
        if cls:
            # Only an explicit, unbounded class type parameter erases to Object.
            # A type named T without such a declaration is an ordinary class.
            generic = re.match(r"<([\w$]+(?:,\s*[\w$]+)*)>", line[cls.end():])
            variables = frozenset(x.strip() for x in generic[1].split(",")) if generic else frozenset()
            owners.append((pad, cls[1], variables))
        elif owners and len(owners) <= 32:
            owner = package + ".".join(name for _, name, _ in owners)
            opened = _method_header(line, owner)
            if erased_keys is not None and opened and owners[-1][2] and "<" not in line.partition("(")[0]:
                original = opened
                _, method, params, returns = opened
                erased = {name: "java.lang.Object" for name in owners[-1][2]}
                opened = (owner, method, tuple(erased.get(t, t) for t in params), erased.get(returns, returns))
                if opened != original:
                    erased_keys[opened] = original
            start, indent = offset, pad


def _class_from_source(rel: str) -> str:
    return rel.removeprefix("sources/").removesuffix(".java").replace("/", ".")


def _resolve_type(name: str, mapping: dict[str, str]) -> str:
    base = name
    while base.endswith("[]"):
        base = base[:-2]
    resolved = mapping.get(base, base)
    return resolved + name[len(base):] if resolved else ""


def _track_alias(
    aliases: dict[str, str], rel: str, text: str, *, shadowed: set[str] | None = None,
    sites: dict[int, _MethodKey] | None = None,
    nested_types: dict[str, str] | None = None,
) -> dict[str, str]:
    if (
        sites is None
        and "JADX INFO: renamed from:" not in text
        and (nested_types is None or not _JAVA_INDENTED_CLASS.search(text))
    ):
        return {}
    source_class = _class_from_source(rel)
    package = source_class.rpartition(".")[0]
    parents: list[tuple[int, str, str, str]] = []
    verified: dict[str, str] = {}
    generic: dict[str, set[str]] = {}
    imports: dict[str, str] = dict(_JAVA_LANG_TYPES)
    explicit_imports: dict[str, str] = {}
    local_types: dict[str, str] = {}
    pending_sites: list[tuple[int, _MethodKey, set[str]]] = []
    active: tuple[_MethodKey, set[str]] | None = None
    method_pad = 0
    rename, depth = "", 0
    for match in re.finditer(r"[^\n]+", text):
        raw = match[0]
        line = raw.strip()
        if not line or len(line) > 8192:
            continue
        pad = len(raw) - len(raw.lstrip(" \t"))
        if sites is not None and not pad and line.startswith("import ") and line.endswith(";"):
            target = line[7:-1]
            simple = target.rpartition(".")[2]
            imports[simple] = target if imports.get(simple, target) == target else ""
            explicit_imports[simple] = (
                target if explicit_imports.get(simple, target) == target else ""
            )
            continue
        tag = _JAVA_RENAME.match(line)
        if tag:
            rename, depth = tag[1], pad
            continue
        if line.startswith(("/", "*", "@")):
            continue
        while parents and parents[-1][0] >= pad:
            parents.pop()
        inline = _JAVA_INLINE.search(line) if "// from class:" in line else None
        if inline and parents:
            if parents[-1][2] and inline[1].startswith(parents[-1][2] + "$"):
                parents.append((pad, inline[1], inline[1], parents[-1][3]))
            else:
                parents.append((pad, "", "", parents[-1][3]))
            active = None
            rename = ""
            continue
        if parents and "{" in line and "new " in line and _JAVA_ANON_OPEN.search(line):
            parents.append((pad, "", "", parents[-1][3]))
            active = None
            rename = ""
            continue
        cls = _JAVA_CLASS.search(line) if line.endswith("{") else None
        if cls:
            active = None
            if len(parents) >= 32:
                rename = ""
                continue
            had_parent = bool(parents)
            parent_generated = parents[-1][1] if parents else package
            generated = (parent_generated + "." + cls[1]).lstrip(".") if parent_generated else cls[1]
            explicit = bool(rename and depth == pad and rename.rpartition(".")[0] == package)
            anonymous = re.fullmatch(r"AnonymousClass([0-9]+)", cls[1])
            if explicit:
                raw_owner = rename
                if parents:
                    linked = bool(parents[-1][2] and raw_owner.startswith(parents[-1][2] + "$"))
                    if anonymous and not raw_owner.endswith("$" + anonymous[1]):
                        linked = False
                else:
                    linked = bool(generated == source_class and not anonymous)
            elif parents:
                parent_raw = parents[-1][2]
                raw_owner = f"{parent_raw}${cls[1]}" if parent_raw else ""
                linked = bool(
                    parents[-1][1] in verified and parent_raw
                    and not rename and not anonymous and generated not in aliases
                )
            else:
                raw_owner = generated
                linked = bool(
                    generated == source_class and not rename and not anonymous and generated not in aliases
                )
            flat = ((parents[-1][3] if parents else package) + "." + cls[1]).lstrip(".")
            if shadowed is not None and flat != generated and len(flat) <= 1024 and len(shadowed) < _MAX_JAVA_SCAN_FILES:
                shadowed.add(flat)
            parents.append((pad, generated, raw_owner, flat))
            recorded_verified = False
            if explicit and len(generated) <= 1024 and len(aliases) < _MAX_JAVA_SCAN_FILES:
                if generated in aliases and aliases[generated] != raw_owner:
                    aliases[generated] = ""
                    verified.pop(generated, None)
                else:
                    aliases[generated] = raw_owner
                    if linked:
                        verified[generated] = raw_owner
                        recorded_verified = True
                        variables = re.match(r"<([\w$]+(?:,\s*[\w$]+)*)>", line[cls.end():])
                        if variables:
                            generic[generated] = {t.strip() for t in variables[1].split(",")}
            elif not explicit and linked and len(generated) <= 1024:
                verified[generated] = raw_owner
                recorded_verified = True
                variables = re.match(r"<([\w$]+(?:,\s*[\w$]+)*)>", line[cls.end():])
                if variables:
                    generic[generated] = {t.strip() for t in variables[1].split(",")}
                if (
                    had_parent
                    and nested_types is not None
                    and len(nested_types) < _MAX_JAVA_SCAN_FILES
                ):
                    if generated in nested_types and nested_types[generated] != raw_owner:
                        nested_types[generated] = ""
                    else:
                        nested_types[generated] = raw_owner
            if recorded_verified and sites is not None:
                local_keys = [cls[1]]
                if package and generated.startswith(package + "."):
                    rel_name = generated[len(package) + 1:]
                    if rel_name and rel_name != cls[1]:
                        local_keys.append(rel_name)
                for local_key in local_keys:
                    if local_key in local_types and local_types[local_key] != generated:
                        local_types[local_key] = ""
                    else:
                        local_types[local_key] = generated
        elif sites is not None and parents:
            if pad <= method_pad:
                active = None
            if line.endswith("{"):
                ctor = re.match(r"^(?:(?:public|private|protected)\s+)?([\w$]+)\(", line)
                if ctor:
                    positions = [i for i, frame in enumerate(parents) if frame[1].rsplit(".", 1)[-1] == ctor[1]]
                    if len(positions) == 1:
                        del parents[positions[0] + 1:]
                name = parents[-1][1]
                header = _method_header(line, name)
                if header and name in verified:
                    erased_vars = set(generic.get(name, ())) if "<" not in line.partition("(")[0] else set()
                    active = (header, erased_vars)
                    method_pad = pad
            elif (
                active
                and parents[-1][1] == active[0][0]
                and pad in (method_pad + 4, method_pad + 1)
                and _JAVA_STUB.fullmatch(raw)
            ):
                pending_sites.append((match.start(), active[0], active[1]))
        rename = ""
    if sites is not None and pending_sites:
        base_mapping = dict(imports)
        for local_key, target_name in local_types.items():
            if local_key in explicit_imports:
                if explicit_imports[local_key] != target_name:
                    base_mapping[local_key] = ""
            else:
                base_mapping[local_key] = target_name
        for offset, header, erased_vars in pending_sites:
            if header[0] not in verified:
                continue
            mapping = dict(base_mapping)
            mapping.update({t: "java.lang.Object" for t in erased_vars})
            sites[offset] = (
                header[0],
                header[1],
                tuple(_resolve_type(t, mapping) for t in header[2]),
                _resolve_type(header[3], mapping),
            )
    return verified


def _canonical_method(key: _MethodKey, aliases: dict[str, str]) -> _MethodKey:
    owner, method, params, returns = key
    return (
        _resolve_type(owner, aliases),
        method,
        tuple(_resolve_type(t, aliases) for t in params),
        _resolve_type(returns, aliases),
    )


_JAVA_OPEN = re.compile(r"""//|/\*|"{3}|["']""")
_JAVA_END = {
    '"': re.compile(r'\\[\s\S]|["\r\n]'),
    "'": re.compile(r"\\[\s\S]|['\r\n]"),
    '"""': re.compile(r'\\[\s\S]|"""'),
}


def _active_stubs(text: str) -> Iterator[re.Match[str]]:
    """A generated throw must be code, not text inside a method dump, comment or literal."""
    cursor = 0
    for stub in _JAVA_STUB.finditer(text):
        while cursor < stub.start():
            token = _JAVA_OPEN.search(text, cursor, stub.start())
            if token is None:
                break
            kind = token[0]
            if kind in ("//", "/*"):
                delimiter = "\n" if kind == "//" else "*/"
                end = text.find(delimiter, token.end())
                if end == -1:
                    return
                cursor = end + len(delimiter)
            else:
                cursor = token.end()
                while True:
                    close = _JAVA_END[kind].search(text, cursor)
                    if close is None:
                        return
                    cursor = close.end()
                    if not close[0].startswith("\\"):
                        break
        if cursor <= stub.start():
            yield stub
            cursor = stub.end()


@dataclass
class _JavaGaps:
    errors: int = 0
    error_files: int = 0
    stubs: int = 0
    target_limit_omitted: int = 0
    affected_files: int = 0
    passes: Counter[str] = field(default_factory=Counter)
    targets: list[tuple[str, list[_MethodKey]]] = field(default_factory=list)
    aliases: dict[str, str] = field(default_factory=dict)
    nested_types: dict[str, str] = field(default_factory=dict)
    top_level_classes: set[str] = field(default_factory=set)
    inline_owners: dict[int, str] = field(default_factory=dict)
    declared_sites: dict[int, _MethodKey] = field(default_factory=dict)
    shadowed: set[str] = field(default_factory=set)
    recheck: set[int] = field(default_factory=set)

    def collect(self, text: str, rel: str) -> None:
        source_class = _class_from_source(rel)
        if len(source_class) <= 1024 and len(self.top_level_classes) < _MAX_JAVA_SCAN_FILES:
            self.top_level_classes.add(source_class)
        sites: dict[int, _MethodKey] = {}
        verified = _track_alias(
            self.aliases, rel, text, shadowed=self.shadowed,
            sites=sites if "Method not decompiled:" in text else None,
            nested_types=self.nested_types,
        )
        if "JADX ERROR:" not in text and "Method not decompiled:" not in text:
            return
        before = self.errors
        for match in _JAVA_ERROR.finditer(text):
            self.errors += 1
            error = match[1]
            if "RegionMakerVisitor" in error:
                category = "region_maker"
            elif "BlockProcessor" in error:
                category = "block_processor"
            elif error.startswith("Type"):
                category = "type_inference"
            elif error.startswith("Method"):
                category = "method_processing"
            else:
                category = "other"
            self.passes[category] += 1
        self.error_files += int(before != self.errors)
        count = 0
        active = []
        for match in _active_stubs(text):
            count += 1
            if len(active) < _INSTRUCTION_MAX_TARGETS:
                active.append(match)
        self.stubs += count
        self.affected_files += int(bool(count) or before != self.errors)
        if not count:
            return
        if len(self.targets) >= _INSTRUCTION_MAX_TARGETS:
            self.target_limit_omitted += count
            return
        declarations: dict[int, _MethodKey] = {}
        cursor = 0
        for key, body in _java_methods(text):
            start = text.find(body, cursor)
            if start < 0:
                continue
            cursor = start + len(body)
            for stub in _JAVA_STUB.finditer(body):
                # Never bind an anonymous nested stub to the enclosing method.
                if len(stub[0]) - len(stub[0].lstrip()) == len(body) - len(body.lstrip()) + 4:
                    declarations[start + stub.start()] = key
        self.target_limit_omitted += count - len(active)
        for index, stub in enumerate(active):
            if len(self.targets) >= _INSTRUCTION_MAX_TARGETS:
                self.target_limit_omitted += len(active) - index
                break
            descriptor = stub[0].partition("Method not decompiled: ")[2].partition('"')[0]
            prefix, _, tail = descriptor.partition("(")
            owner, _, method = prefix.rpartition(".")
            args, _, returns = tail.partition("):")
            if not owner or not method or not returns:
                continue
            raw_key: _MethodKey = (owner, method, tuple(t.strip() for t in args.split(",")) if args else (), returns)
            keys = [raw_key]
            declared = declarations.get(stub.start())
            if declared and declared != raw_key and declared[1] == method:
                keys.append(declared)
            site = sites.get(stub.start())
            if owner in verified and site and site[:2] == raw_key[:2]:
                self.inline_owners[len(self.targets)] = verified[owner]
                self.declared_sites[len(self.targets)] = site
            self.targets.append((rel, keys))

    def receipt(self) -> dict:
        return {
            "error_markers": self.errors, "error_files": self.error_files,
            "method_stubs": self.stubs, "affected_files": self.affected_files,
            **({"target_limit_omitted": self.target_limit_omitted} if self.target_limit_omitted else {}),
            "passes": dict(sorted(self.passes.items())),
        }


def _scan_instruction_targets(
    root: Path, gaps: _JavaGaps, consume: Callable[[str, str], int], stats: dict,
) -> set[int]:
    """Inspect only target classes and aliases referenced by their signatures, with separate budgets."""
    paths, total, failed, capped = _java_paths(root)
    stats["files_total"] = total
    stats["discovery_failed"] = failed or capped
    stats["scan_limit_hit"] = total > len(paths) or gaps.target_limit_omitted > 0
    candidates = [{_canonical_method(key, gaps.aliases) for key in keys} for _, keys in gaps.targets]
    wanted = Counter(key for group in candidates for key in group)
    names = {k[1] for k in wanted}
    files = {_JAVA_ALIAS_ID.sub(r"\1", _class_from_source(rel)) for rel, _ in gaps.targets}
    refs = {
        _JAVA_ALIAS_ID.sub(r"\1", t) for _, keys in gaps.targets for key in keys
        for t in (*key[2], key[3]) if t in gaps.aliases
    }
    # A parameter's alias may be declared in its enclosing class's source.
    refs.update({name.rpartition(".")[0] for name in refs if "." in name})
    aliases: dict[str, str] = {}
    bodies: list[tuple[_MethodKey, str, str]] = []
    erased_keys: dict[_MethodKey, _MethodKey] = {}
    remaining = _INSTRUCTION_MAX_BYTES
    for path, rel in paths:
        candidate = _JAVA_ALIAS_ID.sub(r"\1", _class_from_source(rel))
        if candidate not in files and candidate not in refs:
            continue
        if stats["files_selected"] >= _INSTRUCTION_MAX_FILES or remaining <= 0:
            stats["scan_limit_hit"] = True
            break
        stats["files_selected"] += 1
        limit = min(_MAX_FILE_BYTES, remaining)
        try:
            size, data = _read_java(path, limit)
        except (OSError, ValueError):
            stats["read_failed"] += 1
            continue
        stats["files_scanned"] += 1
        stats["bytes_total"] += size
        stats["bytes_scanned"] += min(len(data), limit)
        remaining -= min(len(data), limit)
        if len(data) > limit or len(data) != size:
            stats["truncated_files"] += 1
            continue
        text = data.decode("utf-8", errors="replace")
        _track_alias(aliases, rel, text)
        if candidate in files:
            for key, body in _java_methods(text, erased_keys=erased_keys):
                if key[1] in names:
                    bodies.append((key, rel, body))
    matches: dict[_MethodKey, tuple[str, str] | None] = {}
    for key, rel, body in bodies:
        identity = _canonical_method(key, aliases)
        if wanted[identity] == 1 and all((identity[0], identity[1], *identity[2], identity[3])):
            matches[identity] = (rel, body) if identity not in matches else None
    erased = {_canonical_method(key, aliases): _canonical_method(old, aliases) for key, old in erased_keys.items()}
    unresolved: set[int] = set()
    for index, group in enumerate(candidates):
        bound = [matches[key] for key in group if key in matches]
        if not bound and all(wanted[key] == 1 for key in group):
            unresolved.add(index)
        if len(bound) != 1 or bound[0] is None:
            continue
        rel, body = bound[0]
        if "Method not decompiled:" in body or "JADX ERROR:" in body:
            continue
        lines = sum(1 for _ in _INSTRUCTION.finditer(body))
        if not lines:
            continue
        errors = consume(body, "jadx-fallback/" + rel.lower())
        stats["scan_exceptions"] += errors
        if not errors:
            stats["matched_methods"] += 1
            stats["instruction_lines"] += lines
            if gaps.targets[index][1][0][0] in gaps.shadowed or any(
                key in erased and erased[key] not in group for key in group
            ):
                gaps.recheck.add(index)
    stats["unresolved_methods"] = gaps.stubs - stats["matched_methods"]
    return unresolved


def _verify_unresolved_dex(
    apk_path: str, dex: list[str], staged_digest: str, gaps: _JavaGaps, unresolved: set[int],
    summary: dict, *, emit: Callable[[int, str], None] | None = None,
) -> None:
    """Verify original instructions separately. Never promote them to Java or fallback coverage."""
    from fxapk.analyzers.jadx_method_proof import verify_code

    dex_types: dict[str, str] = {}
    for key, value in gaps.nested_types.items():
        dex_types[key] = "" if key in gaps.top_level_classes else value
    for key, value in gaps.aliases.items():
        if key in dex_types and dex_types[key] != value:
            dex_types[key] = ""
        else:
            dex_types[key] = value
    targets: dict[int, _MethodKey] = {}
    for index in sorted(unresolved | gaps.recheck):
        alias = gaps.inline_owners.get(index)
        source = gaps.targets[index][1][0]
        declared = gaps.declared_sites.get(index)
        if not alias or not declared:
            continue
        if source[0] in dex_types and dex_types[source[0]] != alias:
            continue
        canonical_source = _canonical_method(source, dex_types)
        canonical_declared = _canonical_method(declared, dex_types)
        if (
            declared[0] == source[0]
            and all(canonical_source[2])
            and bool(canonical_source[3])
            and canonical_declared[1:] == canonical_source[1:]
        ):
            targets[index] = (alias, canonical_source[1], canonical_source[2], canonical_source[3])
    report = verify_code(apk_path, dex, staged_digest, targets, emit=emit, overlap=gaps.recheck)
    summary["dex_review"] = report
    records = report["records"]
    additional = [row for row in records if not row["also_in_fallback"]]
    report["verified_methods"] = len(records)
    report["overlap_methods"] = len(records) - len(additional)
    report["instruction_count"] = sum(row["instruction_count"] for row in records)
    summary["dex_matched_methods"] = len(additional)
    summary["dex_instruction_count"] = sum(row["instruction_count"] for row in additional)
    summary["remaining_unverified_methods"] = summary["unresolved_methods"] - len(additional)


def _staged_identity(apk: str, dex: list[str]) -> str:
    """Compare the exact ordered bytes read by the two decompiler invocations."""
    identity = hashlib.sha256()
    try:
        budget = _MAX_MATERIALIZE_TOTAL_BYTES
        for i, path in enumerate((apk, *dex)):
            staged = Path(path)
            info = staged.lstat()
            limit = _MAX_MATERIALIZE_DEX_BYTES if i else _MAX_STAGED_APK_BYTES
            if not stat.S_ISREG(info.st_mode) or _is_link_or_reparse(info) or info.st_size > min(budget, limit):
                return ""
            with staged.open("rb") as stream:
                if not os.path.samestat(info, os.fstat(stream.fileno())):
                    return ""
                size = info.st_size
                digest = hashlib.sha256()
                while size:
                    chunk = stream.read(min(size, _STAGE_CHUNK_BYTES))
                    if not chunk:
                        return ""
                    digest.update(chunk)
                    size -= len(chunk)
                if stream.read(1):
                    return ""
                identity.update(digest.digest())
            budget -= info.st_size
    except (OSError, ValueError):
        logger.warning("[jadx] 无法核对暂存输入，禁止关联补充指令")
        return ""
    return identity.hexdigest()


# ---------------------------------------------------------------------------
# 持久索引接线（opt-in：ctx.jadx_cache_root；一切失败 fail-open 到无索引路径）
# ---------------------------------------------------------------------------

#: jadx 版本参与持久索引身份。探测只占很短时间，不继承反编译的 300-1200s deadline。
_VERSION_PROBE_TIMEOUT = 30.0
_VERSION_PROBE_STREAM_BYTES = 64 * 1024

#: 单个物化 DEX 的硬上限（解压前按 zip 声明大小挡一层，流式写入时再按实际字节复核）。
#: 必须在运行时经模块属性读取，部署策略与测试才能安全收紧。
_MAX_MATERIALIZE_DEX_BYTES = 256 * 1024 * 1024

#: 一次索引准备允许物化的全部 DEX 实际字节总量（防大量合法 classesN.dex 撑爆磁盘，
#: 磁盘耗尽会反噬「索引 fail-open 不影响主分析」的承诺）。运行时经模块属性读取。
_MAX_MATERIALIZE_TOTAL_BYTES = 1024 * 1024 * 1024

#: 一次索引准备允许接受的 APK + extra DEX 输入总数。运行时经模块属性读取。
_MAX_MATERIALIZE_DEX_COUNT = 200

#: receipt 只接受这个语法的稳定 reason code——其余一律折叠，防路径/异常文本外泄。
_REASON_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

#: _run_jadx 的 resolved 参数 sentinel：区分「调用方未提供」（自行解析，既有行为）
#: 与「调用方明确提供 None」（已解析过、确实没有 jadx——绝不二次解析）。
_ResolvedJadx = tuple[list[str], dict[str, str]] | None
_RESOLVED_UNSET: object = object()

#: APK 顶层合法 DEX 名：classes.dex→ordinal 0、classes2.dex→1、classesN.dex→N-1。
#: classes1.dex / classes01.dex / 子目录中的 *.dex 都不属于 APK DEX lineage。
_APK_DEX_MEMBER_RE = re.compile(r"^classes(?:([2-9]|[1-9][0-9]+))?\.dex$")

#: jadx 输出是全部输入联合反编译的一棵树，.java 无法按 DEX 归属；扫描产物统一
#: 绑定排序后首个 lineage，其余 lineage 为空 shard。下游消费（结构 diff/ownership）
#: 是跨 shard 聚合，语义无损；此标记让读 receipt 的人知道 shard≠单 DEX 内容。
_INDEX_SCAN_ATTACHMENT = "joint_scan_first_lineage"

_INDEX_REASON_CACHE_NOT_CONFIGURED = "cache_root_not_configured"
_INDEX_REASON_NO_APK_PATH = "no_apk_path"
_INDEX_REASON_JADX_VERSION_UNAVAILABLE = "jadx_version_unavailable"
_INDEX_REASON_DEX_TOO_LARGE = "dex_too_large"
_INDEX_REASON_MATERIALIZE_BUDGET = "materialize_budget_exceeded"
_INDEX_REASON_DEX_MATERIALIZE_FAILED = "dex_materialize_failed"
_INDEX_REASON_NO_DEX_INPUTS = "no_dex_inputs"
_INDEX_REASON_DUPLICATE_APK_DEX = "duplicate_apk_dex_member"
_INDEX_REASON_INVALID_CACHE_STATE = "invalid_cache_state"
_INDEX_REASON_EMPTY_JADX_OUTPUT = "empty_jadx_output"
_INDEX_REASON_BUILD_FAILED = "index_build_failed"
_INDEX_REASON_INDEX_EXCEPTION = "index_exception"
_INDEX_REASON_EXCLUDED_DEX = "excluded_dex"
_INDEX_REASON_INVALID_BASELINE_KEY = "invalid_baseline_index_key"
_INDEX_REASON_BASELINE_UNAVAILABLE = "baseline_index_unavailable"
_INDEX_REASON_BASELINE_MANIFEST_UNAVAILABLE = "baseline_manifest_unavailable"
_INDEX_REASON_SUBJECT_UNAVAILABLE = "subject_index_unavailable"
_PRODUCER_DEX_INPUT_READ_ERROR = "producer_dex_input_read_error"
_PRODUCER_JAVA_SAVE_ERROR = "producer_java_save_error"
_ZIP_ENTRY_READ_ERROR = re.compile(
    r"^ERROR - Failed to read zip entry: "
    r"(?:.+\.[dD][eE][xX]|jadx\.zip\.fallback\.FallbackZipEntry@[0-9a-f]+)$"
)

_JAVA_SAVE_ERROR = re.compile(r"^ERROR - Error saving class: \S.*$")
_PRODUCER_GAP_PATTERNS = (
    (_PRODUCER_DEX_INPUT_READ_ERROR, _ZIP_ENTRY_READ_ERROR),
    (_PRODUCER_JAVA_SAVE_ERROR, _JAVA_SAVE_ERROR),
)
_PRODUCER_GAP_CODES = frozenset(code for code, _ in _PRODUCER_GAP_PATTERNS)
#: proctree 即使在退出码 0 时也可能报告输出未读全：诊断行可能缺失，生产者缺口无从排除。
_OUTPUT_UNVERIFIED_CODES = frozenset({"output_drain_unverified", "output_read_failed", "output_limit"})


@dataclass(frozen=True)
class _MaterializedDexInputs:
    """物化后的已验证 DEX 身份。``lineage`` 不含路径，可安全参与 index key 与 manifest。"""

    root: str
    lineage: tuple[DexLineage, ...]
    unrecognized_dex_members: int


class _DexMaterializeError(ValueError):
    """索引物化阶段的稳定拒绝；message 只进日志，code 才能进 receipt。"""

    def __init__(self, code: str, message: str = "") -> None:
        self.code = code
        super().__init__(message or code)


def _index_receipt(
    *,
    status: str = "disabled",
    reason_codes: Iterable[str] = (),
    unrecognized_dex_members: int = 0,
    key: str | None = None,
) -> dict:
    """创建不含文件系统路径的索引 receipt 子块。"""
    receipt: dict = {
        "status": status,
        "reason_codes": sorted({str(code) for code in reason_codes if code}),
        "unrecognized_dex_members": int(unrecognized_dex_members),
        "scan_attachment": _INDEX_SCAN_ATTACHMENT,
    }
    if key is not None:
        receipt["key"] = key
    return receipt


def _append_index_reason(index_receipt: dict, code: str) -> None:
    """向 index.reason_codes 加稳定码并保持确定排序。

    receipt 只接受受限 ASCII reason code：P1 的三态对象（CacheUnavailable 等）自身
    不校验 reason，异常旁路可能把路径/异常文本带进来——不合语法的值折叠为
    ``invalid_cache_state``，原值仅进 warning 日志。
    """
    reasons: set[str] = set()
    raw_reasons = index_receipt.get("reason_codes") or []
    if isinstance(raw_reasons, str):
        existing_items: Iterable[object] = (raw_reasons,)
    elif isinstance(raw_reasons, (list, tuple, set, frozenset)):
        existing_items = raw_reasons
    else:
        logger.warning("[jadx-index] reason_codes 容器非法，已折叠：%r", raw_reasons)
        existing_items = ()
        reasons.add(_INDEX_REASON_INVALID_CACHE_STATE)
    for item in existing_items:
        if isinstance(item, str) and _REASON_CODE_RE.fullmatch(item) is not None:
            reasons.add(item)
        elif item:
            logger.warning("[jadx-index] 非法 reason code 已折叠：%r", item)
            reasons.add(_INDEX_REASON_INVALID_CACHE_STATE)
    if _REASON_CODE_RE.fullmatch(code) is not None:
        reasons.add(code)
    else:
        logger.warning("[jadx-index] 非法 reason code 已折叠：%r", code)
        reasons.add(_INDEX_REASON_INVALID_CACHE_STATE)
    index_receipt["reason_codes"] = sorted(reasons)


class _StageInputError(RuntimeError):
    """输入文件安全暂存失败（软链、非常规文件或超出有界体积上限）。"""


def _is_link_or_reparse(info: os.stat_result) -> bool:
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & reparse_attr)


def _is_windows() -> bool:
    return os.name == "nt"


def _is_readonly_file(info: os.stat_result) -> bool:
    readonly_attr = getattr(stat, "FILE_ATTRIBUTE_READONLY", 0)
    return bool(getattr(info, "st_file_attributes", 0) & readonly_attr) or not (info.st_mode & 0o222)


def _stage_jadx_input(src: str, dst: Path, *, max_bytes: int, remaining_budget: int) -> int:
    """将单个输入以只读语义暂存到固定安全路径，全程不改动源文件的权限位与属性。

    硬链接与源文件共享同一 inode 与属性：可写源的硬链接同样可写，而在 Windows 上给硬链接
    置只读属性会连带改到源文件。因此仅在源文件本身只读且非 Windows 时使用硬链接；其余情况
    （源文件可写，或 Windows）走有界流式复制并把副本置为只读，置只读失败即中止并清理副本。
    """
    try:
        info = os.lstat(src)
    except FileNotFoundError as exc:
        logger.warning("[jadx] 输入文件不存在，拒绝暂存：%s", os.path.basename(src))
        raise _StageInputError("input file missing") from exc
    except OSError as exc:
        raise _StageInputError(f"stat failed: {type(exc).__name__}") from exc
    if _is_link_or_reparse(info) or not stat.S_ISREG(info.st_mode):
        raise _StageInputError("unsafe input file type")
    limit = min(max_bytes, remaining_budget)
    if limit < 0 or info.st_size > limit:
        raise _StageInputError("input exceeds staging size limit")
    if _is_readonly_file(info) and not _is_windows():
        try:
            os.link(src, dst)
            return info.st_size
        except FileExistsError as exc:
            raise _StageInputError("staged destination already exists") from exc
        except OSError as exc:
            logger.debug("[jadx] 只读源硬链接不可用（%s），回退至有界流式复制：%s", type(exc).__name__, dst.name)
    else:
        logger.debug("[jadx] 源文件可写或处于 Windows，改用有界流式复制并置只读：%s", dst.name)
    written = 0
    try:
        with open(src, "rb") as reader, open(dst, "xb") as writer:
            while True:
                chunk = reader.read(_STAGE_CHUNK_BYTES)
                if not chunk:
                    break
                written += len(chunk)
                if written > limit:
                    raise _StageInputError("input exceeds staging size limit during copy")
                writer.write(chunk)
        try:
            os.chmod(dst, 0o444)
        except OSError as exc:
            logger.warning("[jadx] 设置暂存副本只读权限失败（%s）：%s", type(exc).__name__, dst.name)
            raise _StageInputError("failed to mark staged copy read-only") from exc
    except Exception:
        if os.path.lexists(dst):
            try:
                os.chmod(dst, 0o600)
            except OSError as chmod_exc:
                logger.debug("[jadx] 失败暂存副本恢复可写异常（%s），仍尝试删除：%s", type(chmod_exc).__name__, dst.name)
            try:
                os.unlink(dst)
            except OSError as cleanup_exc:
                logger.warning("[jadx] 清理失败暂存副本异常（%s）：%s", type(cleanup_exc).__name__, dst.name)
        raise
    return written


def _stage_jadx_inputs(
    inputs_dir: Path,
    apk_path: str,
    dex_inputs: Sequence[str],
) -> tuple[str, list[str]]:
    """将 APK 与额外 DEX 暂存为 inputs/input.apk 与 inputs/extra_NNN.dex。"""
    remaining = _MAX_MATERIALIZE_TOTAL_BYTES
    staged_apk = inputs_dir / "input.apk"
    used = _stage_jadx_input(
        apk_path, staged_apk, max_bytes=_MAX_STAGED_APK_BYTES, remaining_budget=remaining
    )
    remaining -= used
    staged_dex: list[str] = []
    for idx, dex_path in enumerate(dex_inputs):
        dst = inputs_dir / f"extra_{idx:03d}.dex"
        used = _stage_jadx_input(
            dex_path, dst, max_bytes=_MAX_MATERIALIZE_DEX_BYTES, remaining_budget=remaining
        )
        remaining -= used
        staged_dex.append(str(dst))
    return str(staged_apk), staged_dex


def _resolve_jadx_command(jadx_cmd: Sequence[str], extra_env: dict[str, str]) -> list[str]:
    """Windows 下若 jadx 入口旁存在 jadx JAR 与 Java，直调 java 绕开 cmd.exe。"""
    if not _is_windows() or len(jadx_cmd) != 1:
        return list(jadx_cmd)
    entry = jadx_cmd[0]
    bat_path = Path(entry)
    if bat_path.stem.lower() in {"java", "javaw"} or (
        bat_path.suffix and bat_path.suffix.lower() not in {".bat", ".cmd", ".exe"}
    ):
        return list(jadx_cmd)
    classpath: str | None = None
    for lib_dir in (bat_path.parent / "lib", bat_path.parent.parent / "lib"):
        if lib_dir.is_dir() and any(lib_dir.glob("jadx-cli-*.jar")):
            jars = sorted(str(p) for p in lib_dir.glob("*.jar") if p.is_file())
            if jars:
                classpath = ";".join(jars)
                break
    if classpath is None:
        for all_jar in (
            bat_path.parent / "jadx-all.jar",
            bat_path.parent.parent / "jadx-all.jar",
            bat_path.parent / "lib" / "jadx-all.jar",
            bat_path.parent.parent / "lib" / "jadx-all.jar",
        ):
            if all_jar.is_file():
                classpath = str(all_jar)
                break
    if not classpath:
        return list(jadx_cmd)
    java_exe: str | None = None
    java_home = extra_env.get("JAVA_HOME") or os.environ.get("JAVA_HOME")
    if java_home:
        candidate = Path(java_home) / "bin" / "java.exe"
        if candidate.is_file():
            java_exe = str(candidate)
    if not java_exe:
        found = tools.safe_which("java")
        if found and Path(found).suffix.lower() == ".exe":
            java_exe = found
    if not java_exe:
        return list(jadx_cmd)
    return [java_exe, "-cp", classpath, "jadx.cli.JadxCLI"]


def _resolved_jadx_env(extra_env: dict[str, str]) -> dict[str, str] | None:
    """按反编译入口相同规则生成子进程环境（插件包 JRE 时注入 JAVA_HOME）。"""
    return {**os.environ, **extra_env} if extra_env else None


def _probe_jadx_version(
    resolved: tuple[list[str], dict[str, str]] | None,
) -> str | None:
    """探测本次解析出的 jadx 命令版本。

    不缓存成功或失败结果：每次启用持久索引的 analyze 都探测一次（相对反编译本体
    成本可忽略，且免去跨运行的缓存失效问题）。两个输出流各限 64 KiB；即使退出码为 0，
    触发输出上限、输出未排空或读失败也不能信任已读到的版本首行。只有进程树受控、正常退出且 stdout
    首行经 NFC 规范化后非空，才允许版本进入 key material——版本参与索引身份，
    假版本会让不兼容索引共享身份。
    """
    if resolved is None:
        return None
    jadx_cmd, extra_env = resolved
    if not jadx_cmd:
        return None
    owned = proctree.run_owned(
        [*jadx_cmd, "--version"],
        timeout=_VERSION_PROBE_TIMEOUT,
        env=_resolved_jadx_env(extra_env),
        max_stdout_bytes=_VERSION_PROBE_STREAM_BYTES,
        max_stderr_bytes=_VERSION_PROBE_STREAM_BYTES,
    )
    if (
        owned.returncode != 0
        or owned.timed_out
        or not owned.ownership_complete
        or not owned.termination_complete
        or owned.forced_tree_kill
        or "output_limit" in owned.reason_codes
        or not _OUTPUT_UNVERIFIED_CODES.isdisjoint(owned.reason_codes)
    ):
        return None
    lines = (owned.stdout or "").splitlines()
    if not lines:
        return None
    version = unicodedata.normalize("NFC", lines[0].strip())
    return version or None


def _copy_stream_limited(
    source: IO[bytes],
    destination: Path,
    *,
    total_remaining: int,
) -> tuple[str, int]:
    """把二进制流写入受控路径，返回 ``(复算 digest, 实际写入字节数)``。

    zip 声明大小可伪造（小压缩巨解压），实际写入必须独立计数：同时执行单 DEX 上限
    与本次物化剩余总预算；到达任一边界后额外读取至多一个字节探测越界，越界字节
    不落盘。
    """
    per_dex_limit = _MAX_MATERIALIZE_DEX_BYTES
    if per_dex_limit < 0:
        raise _DexMaterializeError(_INDEX_REASON_DEX_TOO_LARGE)
    if total_remaining < 0:
        raise _DexMaterializeError(_INDEX_REASON_MATERIALIZE_BUDGET)
    written = 0
    digest = hashlib.sha256()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("wb") as output:
        while True:
            readable_without_overflow = min(
                per_dex_limit - written,
                total_remaining - written,
                1024 * 1024,
            )
            chunk = source.read(readable_without_overflow + 1)
            if not chunk:
                break
            next_written = written + len(chunk)
            if next_written > per_dex_limit:
                raise _DexMaterializeError(_INDEX_REASON_DEX_TOO_LARGE)
            if next_written > total_remaining:
                raise _DexMaterializeError(_INDEX_REASON_MATERIALIZE_BUDGET)
            output.write(chunk)
            digest.update(chunk)
            written = next_written
    return "sha256:" + digest.hexdigest(), written


def _apk_dex_ordinal(member_name: str, suffix: str | None) -> int:
    """把已匹配的 APK DEX 名转换成 role 内 ordinal（classes.dex=0、classesN=N-1）。"""
    if member_name == "classes.dex":
        return 0
    if suffix is None:
        raise _DexMaterializeError(
            _INDEX_REASON_DEX_MATERIALIZE_FAILED,
            f"合法 DEX 名缺少数字后缀：{member_name}",
        )
    return int(suffix) - 1


def _open_apk_dex_member(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo
) -> IO[bytes]:
    """读取顶层 DEX，并兼容仅误置 ZIP encrypted bit 的 APK。

    部分 APK 的 central/local header 把 bit 0 置为 1，但载荷并未加密；JADX 会正常
    读取，Python ``zipfile`` 却在解压前要求口令。这里只对已通过顶层 classes*.dex
    白名单的成员清除 ZipInfo 视图中的 bit 0；真实加密载荷仍会在解压或 CRC 校验时
    fail-closed，不能进入 lineage。
    """
    if info.flag_bits & 0x1:
        readable = copy.copy(info)
        readable.flag_bits &= ~0x1
        return archive.open(readable, "r")
    return archive.open(info, "r")


def _materialize_dex_inputs(
    apk_path: str,
    extra_dex_paths: Sequence[str],
) -> _MaterializedDexInputs:
    """把 APK 顶层 classes*.dex 与额外 DEX 物化到独立临时根并验证 lineage。

    verify_dex_inputs 只吃目录下的真实文件，而 APK 是 zip——必须先解出。物化路径
    用固定安全相对路径（apk/classes.dex、extra/000000.dex…），绝不把原绝对路径当
    relative_path。digest 为解出字节的复算值（declared=复算值；verify_dex_inputs
    再复算一遍是防物化后被改）。

    调用成功后 root 归调用方所有，必须立即并入 ``tmp_dirs`` 统一受检清理；失败时
    本函数尽力删除尚未交接的 root，清理失败只写日志。
    """
    root = tempfile.mkdtemp(prefix="fxapk_jadx_mat_")
    handed_off = False
    try:
        inputs: list[DexInput] = []
        unrecognized = 0
        total_written = 0
        total_budget = _MAX_MATERIALIZE_TOTAL_BYTES
        dex_count_limit = _MAX_MATERIALIZE_DEX_COUNT
        if total_budget < 0 or dex_count_limit < 0:
            raise _DexMaterializeError(_INDEX_REASON_MATERIALIZE_BUDGET)
        try:
            with zipfile.ZipFile(apk_path, "r") as archive:
                valid_members: list[tuple[int, zipfile.ZipInfo]] = []
                seen_ordinals: set[int] = set()
                for info in archive.infolist():
                    name = info.filename
                    match = _APK_DEX_MEMBER_RE.fullmatch(name)
                    if match is None:
                        # 非白名单形态的 .dex（子目录、非法编号）不静默：计数留痕。
                        if name.lower().endswith(".dex"):
                            unrecognized += 1
                        continue
                    # ★zip bomb 防护：bzip2/LZMA 成员由 zipfile 无输出上限地整段解压，
                    #   声明 file_size 可以说谎；_copy_stream_limited 的字节闸在解压后才生效。
                    #   Android 只用 STORED/DEFLATED——其余压缩方式按未识别 DEX 计缺口跳过。
                    if info.compress_type not in (
                        zipfile.ZIP_STORED,
                        zipfile.ZIP_DEFLATED,
                    ):
                        unrecognized += 1
                        continue
                    ordinal = _apk_dex_ordinal(name, match.group(1))
                    if ordinal in seen_ordinals:
                        raise _DexMaterializeError(
                            _INDEX_REASON_DUPLICATE_APK_DEX,
                            f"APK 中出现重复 DEX ordinal：{ordinal}",
                        )
                    seen_ordinals.add(ordinal)
                    # 声明大小先挡单文件上限；总预算只按后续实际流读取字节累计。
                    if info.file_size > _MAX_MATERIALIZE_DEX_BYTES:
                        raise _DexMaterializeError(_INDEX_REASON_DEX_TOO_LARGE)
                    valid_members.append((ordinal, info))
                # 开始物化前先拒超量输入（extra 计入同一数量预算）：大量合法
                # classesN.dex 的磁盘占用会反噬 fail-open 承诺。
                if len(valid_members) + len(extra_dex_paths) > dex_count_limit:
                    raise _DexMaterializeError(_INDEX_REASON_MATERIALIZE_BUDGET)
                valid_members.sort(key=lambda item: item[0])
                for ordinal, info in valid_members:
                    relative = f"apk/{info.filename}"
                    destination = Path(root) / relative
                    with _open_apk_dex_member(archive, info) as source:
                        digest, written = _copy_stream_limited(
                            source, destination,
                            total_remaining=total_budget - total_written,
                        )
                    total_written += written
                    inputs.append(
                        DexInput(
                            role=DexRole.APK_DEX,
                            ordinal=ordinal,
                            source_label="apk",
                            relative_path=relative,
                            declared_digest=digest,
                        )
                    )
        except _DexMaterializeError:
            raise
        except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error) as exc:
            raise _DexMaterializeError(
                _INDEX_REASON_DEX_MATERIALIZE_FAILED,
                f"读取 APK ZIP 失败：{exc}",
            ) from exc

        for ordinal, raw_path in enumerate(extra_dex_paths):
            source_path = Path(raw_path)
            relative = f"extra/{ordinal:06d}.dex"
            destination = Path(root) / relative
            try:
                if source_path.stat().st_size > _MAX_MATERIALIZE_DEX_BYTES:
                    raise _DexMaterializeError(_INDEX_REASON_DEX_TOO_LARGE)
                with source_path.open("rb") as source:
                    digest, written = _copy_stream_limited(
                        source, destination,
                        total_remaining=total_budget - total_written,
                    )
                total_written += written
            except _DexMaterializeError:
                raise
            except OSError as exc:
                raise _DexMaterializeError(
                    _INDEX_REASON_DEX_MATERIALIZE_FAILED,
                    f"读取额外 DEX 失败：{source_path}",
                ) from exc
            inputs.append(
                DexInput(
                    role=DexRole.EXTRA_DEX,
                    ordinal=ordinal,
                    source_label="extra",
                    relative_path=relative,
                    declared_digest=digest,
                )
            )

        if not inputs:
            raise _DexMaterializeError(_INDEX_REASON_NO_DEX_INPUTS)

        lineage = verify_dex_inputs(root, inputs)
        handed_off = True
        return _MaterializedDexInputs(
            root=root,
            lineage=lineage,
            unrecognized_dex_members=unrecognized,
        )
    finally:
        if not handed_off:
            cleanup = _remove_tree_checked(root)
            if not cleanup["complete"]:
                logger.warning("[jadx-index] 失败物化 root 未能清理：%s", root)


def _lineage_after_exclusions(
    lineage: tuple[DexLineage, ...],
    original_extra_paths: Sequence[str],
    excluded_paths: Sequence[str],
) -> tuple[DexLineage, ...]:
    """按原始 extra 输入序剔除降级重跑排除项；保留者 ordinal 不重排（身份稳定）。"""
    excluded = set(excluded_paths)
    excluded_ordinals = {
        ordinal
        for ordinal, path in enumerate(original_extra_paths)
        if path in excluded
    }
    return tuple(
        item
        for item in lineage
        if not (item.role is DexRole.EXTRA_DEX and item.ordinal in excluded_ordinals)
    )


def _index_values(outcome: "_ScanOutcome") -> list[str]:
    """构造 usage 索引关注值：端点值 + decrypt candidate 密文，稳定去重。

    这是「一次索引、多次廉价 usage 查询」的观察面；scan_java_sources 自会再做
    排序去重与长度上限。
    """
    values: set[str] = set()
    for endpoint in outcome.endpoints:
        value = getattr(endpoint, "value", None)
        if isinstance(value, str) and value:
            values.add(value)
    for candidate in outcome.decrypt_candidates:
        if not isinstance(candidate, dict):
            continue
        ciphertext = candidate.get("ciphertext")
        if isinstance(ciphertext, str) and ciphertext:
            values.add(ciphertext)
    return sorted(values)


def _index_status_from_build(state: IndexBuildState, coverage: str) -> str:
    """把 P1 build state 映射成 analyzer 对外状态（未知形态保守按 failed）。"""
    if state is IndexBuildState.REUSED:
        return "reused"
    if state is IndexBuildState.UNAVAILABLE:
        return "unavailable"
    if state is IndexBuildState.FAILED:
        return "failed"
    if state is IndexBuildState.PARTIAL or coverage == "partial":
        return "partial"
    if state is IndexBuildState.BUILT:
        return "built"
    return "failed"


def _stable_index_reason(value: object, fallback: str) -> str:
    """把外部/缓存状态压成 receipt/meta 可见的稳定 reason code。

    CacheMiss/CacheUnavailable 的 reason 字段数据类本身不校验——任何进入摘要
    或 receipt 的单值 reason 都必须过同一语法闸，不合法即折叠。
    """
    if isinstance(value, str) and _REASON_CODE_RE.fullmatch(value) is not None:
        return value
    return fallback


def _baseline_manifest_digest(cache_root: str, baseline_key: str) -> str | None:
    """读 cache 内 canonical manifest 的文件字节算摘要。

    cache 内 manifest.json 已由 P1 load 侧完成 canonical 自证——这里不得重新
    实现 canonicalization，直接对文件字节 sha256。读失败 → None（旁路 fail-open）。
    """
    try:
        manifest_path = Path(cache_root) / baseline_key / "manifest.json"
        data = manifest_path.read_bytes()
    except Exception:  # noqa: BLE001 - 摘要旁路 fail-open
        logger.warning("[jadx-ownership] baseline manifest 摘要不可得", exc_info=True)
        return None
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _unavailable_ownership_summary(reason: object) -> dict[str, object]:
    """构造不暴露路径/异常文本的 unavailable 摘要。

    失败摘要同样可能被下游直接展示——四个防误读字段与成功摘要保持一致，
    无论比较是否成功都不代表真实性鉴定、不影响任何 verdict。
    """
    return {
        "status": "unavailable",
        "reason": _stable_index_reason(reason, _INDEX_REASON_BASELINE_UNAVAILABLE),
        "baseline_designation": "caller_asserted_official",
        "comparison_semantics": "structural_match_only",
        "authenticity_asserted": False,
        "verdict_effect": "none",
    }


def _project_jadx_baseline(
    *,
    cache_root: str,
    subject_key: object,
    baseline_key: object,
) -> tuple[dict[str, object], dict[str, object]]:
    """加载 subject/baseline 索引并生成 ownership 摘要与 receipt baseline 块。

    返回 ``(summary, receipt_baseline)``。纯 baseline 旁路：任意异常只转
    unavailable，不向主分析传播。「official」身份由调用方断言、非鉴真——摘要
    只输出结构匹配计数与防误读字段，绝不输出 ownership 枚举值。
    """
    if not isinstance(baseline_key, str) or re.fullmatch(
        r"[0-9a-f]{64}", baseline_key
    ) is None:
        summary = _unavailable_ownership_summary(_INDEX_REASON_INVALID_BASELINE_KEY)
        return summary, {"status": "unavailable", "reason": summary["reason"]}
    if not isinstance(subject_key, str) or re.fullmatch(
        r"[0-9a-f]{64}", subject_key
    ) is None:
        summary = _unavailable_ownership_summary(_INDEX_REASON_SUBJECT_UNAVAILABLE)
        return summary, {"status": "unavailable", "reason": summary["reason"]}

    try:
        # subject 即使刚 built/reused 也必须从 store 再 load 一次：
        # build_index 的返回值不带 shards，投影要吃完整 LoadedIndex。
        store = JadxIndexStore(cache_root)
        subject_loaded = store.load_index(subject_key)
        if not isinstance(subject_loaded, LoadedIndex):
            summary = _unavailable_ownership_summary(_INDEX_REASON_SUBJECT_UNAVAILABLE)
            return summary, {"status": "unavailable", "reason": summary["reason"]}

        baseline_loaded = store.load_index(baseline_key)
        if not isinstance(baseline_loaded, LoadedIndex):
            reason = _stable_index_reason(
                getattr(baseline_loaded, "reason", None),
                _INDEX_REASON_BASELINE_UNAVAILABLE,
            )
            return (
                _unavailable_ownership_summary(reason),
                {"status": "unavailable", "reason": reason},
            )

        manifest_digest = _baseline_manifest_digest(cache_root, baseline_key)
        if manifest_digest is None:
            summary = _unavailable_ownership_summary(
                _INDEX_REASON_BASELINE_MANIFEST_UNAVAILABLE
            )
            return summary, {"status": "unavailable", "reason": summary["reason"]}

        projection = project_ownership(subject_loaded, baseline_loaded)
        counts = Counter(region.reason for region in projection.regions)
        matches = counts.get("matches_official_baseline", 0)
        modified = counts.get("modified_relative_to_baseline", 0)
        absent = counts.get("absent_from_baseline", 0)
        # 只有 P1-D 明确的三个 reason token 进主计数；其余（no_official_baseline、
        # baseline_coverage_partial）归入 unattributed，保证四桶之和 == region 总数。
        unattributed = len(projection.regions) - matches - modified - absent

        summary = {
            "status": "compared",
            "baseline_designation": "caller_asserted_official",
            "comparison_semantics": "structural_match_only",
            "authenticity_asserted": False,
            "verdict_effect": "none",
            "baseline_index_key": baseline_loaded.manifest.index_key,
            "subject_index_key": projection.subject_index_key,
            "baseline_manifest_digest": manifest_digest,
            "matches": matches,
            "modified": modified,
            "absent": absent,
            "unattributed": unattributed,
            "absence_claimable": bool(projection.absence_claimable),
            "subject_coverage": projection.subject_coverage,
            "baseline_coverage": projection.baseline_coverage,
        }
        return summary, {"status": "compared"}
    except Exception:  # noqa: BLE001 - ownership 旁路必须 fail-open
        logger.exception("[jadx-ownership] baseline 投影失败")
        summary = _unavailable_ownership_summary(_INDEX_REASON_BASELINE_UNAVAILABLE)
        return summary, {"status": "unavailable", "reason": summary["reason"]}


_FINDING_SECRET = "JADX-HARDCODED-SECRET"
#: config-chain 层②：方法内 密文→解密(→sink) 共现链（启发式、非数据流证明）。
_FINDING_STRING_CHAIN = "STRING-CHAIN-DECRYPT"


class JadxAnalyzer(BaseAnalyzer):
    """jadx 反编译后从 Java 字符串字面量补端点 / 密钥（requires=["jadx"]）。"""

    name: str = "jadx"
    meta_key_categories = {
        'decrypt_candidates': 'signal',
        'decrypt_candidates_suppressed': 'coverage',
        'jadx_bad_dex_excluded': 'coverage',
        'jadx_endpoint_count': 'record',
        'jadx_index_key': 'record',
        'jadx_index_status': 'coverage',
        'jadx_query_sources': 'record',
        'jadx_java_files': 'coverage',
        'jadx_ownership_summary': 'record',
        'jadx_receipt': 'coverage',
        'jadx_scan_truncated': 'coverage',
        'jadx_status': 'coverage',
    }
    meta_keys = frozenset(meta_key_categories)
    # 待定：它可能只是逆向候选清单，也可能应驱动后续解密动作；先按信号报警。
    meta_category_pending = frozenset({'decrypt_candidates'})
    requires: list[str] = ["jadx", "apk"]  # jadx 反编 DEX

    def __init__(self) -> None:
        # 每次 analyze 重新加载（见下）；构造期同步预载去噪规则供直调 _scan_literal 使用。
        self._secret_rules: SecretRules = SecretRules()
        self._noise_ips, self._noise_hosts, self._noise_substrings = _load_endpoint_noise_rules()

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        apk_path = (getattr(ctx, "apk_path", "") or "").strip()
        # 持久索引 opt-in：不给 cache root = 现行为 + disabled，文件系统零持久化。
        cache_root = (getattr(ctx, "jadx_cache_root", "") or "").strip()
        # baseline 比较是索引之上的第二层 opt-in（须同时启用 cache root）。
        baseline_index = getattr(ctx, "jadx_baseline_index", None)
        baseline_requested = baseline_index is not None
        index_receipt = _index_receipt(
            status="disabled",
            reason_codes=(
                [_INDEX_REASON_CACHE_NOT_CONFIGURED] if not cache_root else []
            ),
        )
        result.meta["jadx_index_status"] = "disabled"

        if not apk_path:
            logger.info("[jadx] 无 apk_path，跳过 jadx 反编译")
            result.error = "无 apk_path，跳过 jadx 反编译"
            result.meta["jadx_status"] = "no_apk_path"
            _append_index_reason(index_receipt, _INDEX_REASON_NO_APK_PATH)
            # 早退也产 receipt（complete=False）：让「每次 analyze 都有 jadx_receipt」的
            # 契约无例外，visibility 的 receipt 通道能识别 no_apk_path → unavailable。
            result.meta["jadx_receipt"] = _build_jadx_receipt(
                status="no_apk_path", runs=[], scan=None,
                cleanup={"complete": True, "reason_codes": []}, analyzer_error=False,
                index=index_receipt,
            )
            return result

        # C2/C4 规则一次性加载（缺失走内置兜底，离线不崩）。
        self._secret_rules = load_secret_rules()
        self._noise_ips, self._noise_hosts, self._noise_substrings = _load_endpoint_noise_rules()

        # 脱壳 dump 的额外 DEX 路径：加固样本的真实代码只在这些 DEX 里，必须一并喂给 jadx
        # 反编译，否则只反编译出壳桩（jadx_java_files 停在个位数）、真实代码仅以字符串池可见。
        # 存在性过滤：路径来自 ctx（多经 cli/unpack 预校验），但防御性剔除已不存在的条目，
        # 免得单个坏路径让 jadx 整体非零退出。
        extra_dex_paths: list[str] = []
        for raw_dex in getattr(ctx, "extra_dex_paths", None) or []:
            if raw_dex and os.path.isfile(raw_dex):
                extra_dex_paths.append(raw_dex)
            elif raw_dex:
                logger.warning("[jadx] 跳过不存在的额外 DEX：%s", os.path.basename(str(raw_dex)))

        tmp = tempfile.mkdtemp(prefix="fxapk_jadx_")
        tmp_dirs = [tmp]  # 本次 analyze 创建过的全部输出目录（finally 逐个受检清理）
        runs: list[dict] = []
        scan_receipt: dict | None = None
        supplement_receipt: dict | None = None

        # 索引启用时只解析一次 jadx：版本探测与后续反编译共用同一份解析结果，
        # 版本身份与实际反编译命令绝不来自两次解析（解析出 None 也一样——绝不给
        # 二次解析留「换了台 jadx」的窗口）。未启用索引保持 sentinel，_run_jadx
        # 维持自行解析的既有行为。索引准备的任何失败只降级索引（fail-open）。
        resolved_jadx: _ResolvedJadx | object = _RESOLVED_UNSET
        materialized: _MaterializedDexInputs | None = None
        jadx_version: str | None = None
        if cache_root:
            try:
                resolved_for_index: _ResolvedJadx = tools.resolve_jadx()
                resolved_jadx = resolved_for_index
                jadx_version = _probe_jadx_version(resolved_for_index)
                if jadx_version is None:
                    _append_index_reason(
                        index_receipt, _INDEX_REASON_JADX_VERSION_UNAVAILABLE
                    )
                else:
                    materialized = _materialize_dex_inputs(apk_path, extra_dex_paths)
                    # 物化 root 创建成功后立刻交给统一 finally 管理（受检清理）。
                    tmp_dirs.append(materialized.root)
                    index_receipt["unrecognized_dex_members"] = (
                        materialized.unrecognized_dex_members
                    )
            except _DexMaterializeError as exc:
                logger.warning(
                    "[jadx-index] DEX 物化被拒绝：code=%s detail=%s", exc.code, exc
                )
                _append_index_reason(index_receipt, exc.code)
                materialized = None
            except JadxIndexError as exc:
                # 稳定协议值进 receipt；字段坐标只进日志。
                logger.warning(
                    "[jadx-index] lineage 输入被拒绝：code=%s field_path=%s",
                    exc.code, exc.field_path,
                )
                _append_index_reason(index_receipt, exc.code)
                materialized = None
            except OSError:
                logger.exception("[jadx-index] 版本探测或物化发生 OS 异常")
                _append_index_reason(
                    index_receipt, _INDEX_REASON_DEX_MATERIALIZE_FAILED
                )
                materialized = None
            except Exception:  # noqa: BLE001 - 索引旁路绝不影响主分析
                logger.exception("[jadx-index] 索引准备异常")
                _append_index_reason(index_receipt, _INDEX_REASON_INDEX_EXCEPTION)
                materialized = None

        try:
            if resolved_jadx is _RESOLVED_UNSET:
                resolved_jadx = tools.resolve_jadx()
            run1 = self._run_jadx(apk_path, tmp, extra_dex_paths, resolved=resolved_jadx)
            final_run = run1
            runs.append(_run_receipt(run1))
            status = run1.status
            # 先落一次 status：_scan_java 若异常，报告里仍看得到 jadx 进程本身的结局
            # （降级重跑后下方会覆写为最终值）。
            result.meta["jadx_status"] = status
            # timeout/failed 仍尽量扫已生成产物（jadx 常非零退出但已产出部分源码）。
            def supplement(gaps: _JavaGaps, consume: Callable[[str, str], int]) -> dict:
                return self._supplement_java(
                    run1, gaps, consume, tmp_dirs, apk_path, extra_dex_paths, resolved_jadx,
                )

            nonzero = run1.status == "partial" and run1.process and run1.process.returncode not in (0, None)
            outcome = self._scan_java(Path(tmp), supplement=supplement) if nonzero else self._scan_java(Path(tmp))
            supplement_receipt = outcome.supplement
            excluded_paths: list[str] = []
            # ★全军覆没降级：损坏的 dump DEX（头体不一致，checksum 必不符）会让 jadx 在
            #   载入期 OOM 崩掉整个进程——不是拒载单个文件，而是 0 产出（实测比不喂 dump
            #   还差）。此时剔除 checksum 不符的 DEX 重跑一次，把好 DEX 的产出救回来。
            #   不做前置过滤的原因见 _dex_checksum_ok：checksum 过期但结构完好的 dump
            #   jadx 能正常反编译，先整体跑保住它们的信息，只在证实被拖垮后才降级。
            if (
                outcome.n_files == 0
                and status != "ok"
                and run1.process is not None
                and run1.process.ownership_complete
                and extra_dex_paths
            ):
                bad = [p for p in extra_dex_paths if not _dex_checksum_ok(p)]
                if bad:
                    good = [p for p in extra_dex_paths if p not in bad]
                    logger.warning(
                        "[jadx] 首跑 0 产出（status=%s），剔除 %d 个坏 checksum DEX 降级重跑"
                        "（保留 %d 个）：%s",
                        status, len(bad), len(good),
                        ", ".join(os.path.basename(p) for p in bad),
                    )
                    # ★重跑写进**全新**目录：不复用首跑目录，杜绝「上一跑残留混进重跑
                    #   产物」的污染窗口（复用 + ignore_errors 清理失败时会发生）。
                    #   旧目录不在此刻删，统一由 finally 的受检清理收口并进 receipt。
                    tmp = tempfile.mkdtemp(prefix="fxapk_jadx_")
                    tmp_dirs.append(tmp)
                    retry = self._run_jadx(apk_path, tmp, good, resolved=resolved_jadx)
                    # 索引一律基于最终那次 run：最终输出树、最终 options_digest、
                    # 剔除坏 DEX 后的保留 lineage。
                    final_run = retry
                    # 重跑的输入集已剔除坏 DEX → options_digest 必与首跑不同：两次执行的
                    # 参数差异在 receipt 里可辨，不会被误当同一输入的重复执行。
                    runs.append({**_run_receipt(retry), "degraded_rerun": True})
                    outcome = self._scan_java(Path(tmp))
                    # 被剔除的 DEX 没被反编译，整体产出定义上就是「部分」——即使重跑本身
                    # 干净退出也不报 ok，避免把「部分丢失」读成「全部成功」。丢了哪些
                    # 落进 meta.jadx_bad_dex_excluded（basename，不带案件路径），报告可见。
                    status = retry.status if retry.status != "ok" else "partial"
                    excluded_paths = bad
                    result.meta["jadx_bad_dex_excluded"] = [
                        os.path.basename(p) for p in bad
                    ]
            result.meta["jadx_status"] = status
            if outcome.truncated:
                # 未选入的文件独立留痕，不能覆盖进程本身的 partial/timeout。
                result.meta["jadx_scan_truncated"] = True
            result.endpoints = outcome.endpoints
            result.findings = outcome.findings
            result.meta["jadx_java_files"] = outcome.n_files
            result.meta["jadx_endpoint_count"] = len(outcome.endpoints)
            if outcome.decrypt_candidates:  # 机器可读「待 AI 解密」清单（疑似加密配置串 + 疑似解密 helper）
                result.meta["decrypt_candidates"] = outcome.decrypt_candidates
            if outcome.suppressed:  # 被降噪规则压制的候选数（按原因），供复核"压制是否吃掉了自有密文"
                result.meta["decrypt_candidates_suppressed"] = outcome.suppressed
            scan_receipt = outcome.receipt
            logger.info(
                "[jadx] status=%s java=%d 端点=%d 密钥Finding=%d",
                status, outcome.n_files, len(outcome.endpoints), len(outcome.findings),
            )

            # --------------------------------------------------------------
            # 持久索引旁路：build 时机在最终 _scan_java 之后、finally 清理之前
            # （jadx 输出目录与物化 root 都还活着）。任何异常只改索引 status/receipt，
            # 绝不污染 result.error 与既有产出。
            # --------------------------------------------------------------
            # Unverified output may hide a gap diagnostic, so it blocks the index the same way.
            index_gaps = (_PRODUCER_GAP_CODES | _OUTPUT_UNVERIFIED_CODES).intersection(
                code for run in runs for code in run["reason_codes"]
            )
            if cache_root and index_gaps:
                # An observed input or output gap invalidates reuse and publication for this run.
                for reason in sorted(index_gaps):
                    _append_index_reason(index_receipt, reason)
            elif cache_root and materialized is not None and jadx_version is not None:
                lineage = _lineage_after_exclusions(
                    materialized.lineage, extra_dex_paths, excluded_paths
                )
                if excluded_paths:
                    _append_index_reason(index_receipt, _INDEX_REASON_EXCLUDED_DEX)
                try:
                    if not lineage:
                        index_receipt["status"] = "disabled"
                        _append_index_reason(index_receipt, _INDEX_REASON_NO_DEX_INPUTS)
                    else:
                        options_digest = final_run.options_digest
                        key = derive_index_key(lineage, jadx_version, options_digest)
                        index_receipt["key"] = key
                        result.meta["jadx_index_key"] = key
                        # 保护根传 APK **文件**而非其目录：cache root 不许圈住样本文件，
                        # 但用户把 cache 放样本旁边是合法布局。tmp_dirs 已含全部输出目录
                        # 与物化 root。
                        try:
                            store = JadxIndexStore(
                                cache_root,
                                protected_roots=[apk_path, *tmp_dirs],
                            )
                        except JadxIndexError as exc:
                            logger.warning(
                                "[jadx-index] cache root 被拒绝：code=%s field_path=%s",
                                exc.code, exc.field_path,
                            )
                            index_receipt["status"] = "disabled"
                            _append_index_reason(index_receipt, exc.code)
                        else:
                            loaded = store.load_index(key)
                            if isinstance(loaded, LoadedIndex):
                                index_receipt["status"] = "reused"
                                index_receipt["coverage"] = loaded.coverage
                            elif isinstance(loaded, CacheUnavailable):
                                # CacheUnavailable 绝不当 miss：不重建、不覆盖、不绕道。
                                index_receipt["status"] = "unavailable"
                                if loaded.reason:
                                    _append_index_reason(index_receipt, loaded.reason)
                            elif isinstance(loaded, CacheMiss):
                                if outcome.n_files == 0:
                                    # jadx 0 产出（失败态）：绝不发布空索引冒充观察面。
                                    index_receipt["status"] = "failed"
                                    _append_index_reason(
                                        index_receipt, _INDEX_REASON_EMPTY_JADX_OUTPUT
                                    )
                                else:
                                    coverage = (
                                        "partial"
                                        if status in {"partial", "timeout"}
                                        or bool(excluded_paths)
                                        else "complete"
                                    )
                                    material = build_key_material(
                                        lineage, jadx_version, options_digest
                                    )
                                    manifest = JadxIndexManifest(
                                        index_key=key,
                                        key_material=material,
                                        dex_lineage=lineage,
                                        jadx_version=jadx_version,
                                        options_digest=options_digest,
                                        coverage=coverage,
                                    )
                                    scan = scan_java_sources(
                                        tmp,
                                        _index_values(outcome),
                                        lineage=lineage[0],
                                        # 索引沿用自身的独立读取、总字节及 posting 预算。
                                        # 主扫描完成续批时，索引不能仍然只允许首批文件。
                                        limits=Limits(
                                            max_files=min(
                                                _MAX_JAVA_SCAN_FILES, max(_MAX_JAVA_FILES, scan_receipt["files_selected"])
                                            ),
                                            max_file_bytes=_MAX_FILE_BYTES,
                                            max_total_bytes=_MAX_JAVA_SCAN_BYTES,
                                        ),
                                    )
                                    # 只有实际执行过结构扫描才填此块；复用索引不伪造本次读取数。
                                    index_receipt["scan"] = {
                                        "coverage": scan.coverage,
                                        "files_total": scan.files_total,
                                        "files_scanned": scan.scanned,
                                        "read_failed": scan.read_failed,
                                        "files_skipped": scan.files_total - scan.scanned - scan.read_failed,
                                        "truncated_files": scan.truncated,
                                        "bytes_scanned": scan.bytes_scanned,
                                        "scan_limit_hit": scan.scan_limit_hit,
                                        "structure_limit_hit": scan.structure_limit_hit,
                                    }
                                    built = store.build_index(
                                        materialized.root, manifest, scan=scan
                                    )
                                    if isinstance(built, CacheUnavailable):
                                        index_receipt["status"] = "unavailable"
                                        if built.reason:
                                            _append_index_reason(
                                                index_receipt, built.reason
                                            )
                                    else:
                                        index_receipt["coverage"] = built.coverage
                                        index_status = _index_status_from_build(
                                            built.state, built.coverage
                                        )
                                        index_receipt["status"] = index_status
                                        if index_status == "failed":
                                            _append_index_reason(
                                                index_receipt,
                                                _INDEX_REASON_BUILD_FAILED,
                                            )
                                            for diagnostic in built.diagnostics:
                                                reason, separator, _ = str(diagnostic).partition(" at ")
                                                if separator and re.fullmatch(r"[a-z0-9_]+", reason):
                                                    _append_index_reason(index_receipt, reason)
                            else:
                                # 未知返回形态不能当 miss，更不能覆盖已有 cache。
                                index_receipt["status"] = "unavailable"
                                _append_index_reason(
                                    index_receipt, _INDEX_REASON_INVALID_CACHE_STATE
                                )
                except JadxIndexError as exc:
                    logger.warning(
                        "[jadx-index] 索引构建被拒绝：code=%s field_path=%s",
                        exc.code, exc.field_path,
                    )
                    index_receipt["status"] = "failed"
                    _append_index_reason(index_receipt, exc.code)
                except Exception:  # noqa: BLE001 - 索引旁路 fail-open
                    logger.exception("[jadx-index] 索引构建异常")
                    index_receipt["status"] = "failed"
                    _append_index_reason(index_receipt, _INDEX_REASON_INDEX_EXCEPTION)

                # disabled 是「未建未载」的承诺，不许留下 key 暗示索引存在。
                if index_receipt["status"] == "disabled":
                    index_receipt.pop("key", None)
                    result.meta.pop("jadx_index_key", None)
                result.meta["jadx_index_status"] = index_receipt["status"]

                # Preserve the actual decompiler view for later, previously
                # unknown queries. Frozen 1.6 shards remain byte-identical.
                if index_receipt["status"] in {"built", "reused", "partial"}:
                    from fxapk.core.jadx_sources import capture_sources

                    try:
                        source_receipt = capture_sources(
                            Path(cache_root), str(result.meta["jadx_index_key"]), Path(tmp),
                            coverage="complete" if status == "ok" and not excluded_paths else "partial",
                            sample_sha256=getattr(ctx, "sample_sha256", None),
                            coverage_reasons=sorted(
                                (["jadx_run_degraded"] if status != "ok" else [])
                                + (["dex_excluded"] if excluded_paths else [])
                            ),
                        )
                    except Exception:  # noqa: BLE001 - optional query material must not fail analysis
                        source_receipt = {"coverage": "partial", "reason_codes": ["source_capture_failed"]}
                    result.meta["jadx_query_sources"] = source_receipt

            # --------------------------------------------------------------
            # P2-C：baseline ownership 是 subject 索引之上的独立旁路。双 opt-in
            # 后必须始终产生摘要——即使版本探测/物化/索引准备失败，也明确输出
            # subject_index_unavailable，不许静默缺席（所以收口在索引块**外**，
            # 读 meta 里的终态而非索引块局部状态）。baseline 结果只新增
            # meta/receipt 字段，不改 subject 索引终态、result.error 或任何
            # 既有产出（verdict 红线）。
            # --------------------------------------------------------------
            if cache_root and baseline_requested:
                if result.meta.get("jadx_index_status") in {"built", "reused"}:
                    baseline_summary, baseline_receipt = _project_jadx_baseline(
                        cache_root=cache_root,
                        subject_key=result.meta.get("jadx_index_key"),
                        baseline_key=baseline_index,
                    )
                else:
                    baseline_summary = _unavailable_ownership_summary(
                        _INDEX_REASON_SUBJECT_UNAVAILABLE
                    )
                    baseline_receipt = {
                        "status": "unavailable",
                        "reason": baseline_summary["reason"],
                    }
                result.meta["jadx_ownership_summary"] = baseline_summary
                index_receipt["baseline"] = baseline_receipt
        except Exception as exc:  # noqa: BLE001 - 任何异常转 error，不抛给 pipeline
            logger.exception("[jadx] 反编译/扫描异常")
            result.error = f"jadx 增强异常：{exc}"
            # 索引尚未获得终态时明确记 failed；不把主分析异常伪装成 cache unavailable。
            if cache_root and materialized is not None:
                index_receipt["status"] = "failed"
                _append_index_reason(index_receipt, _INDEX_REASON_INDEX_EXCEPTION)
                result.meta["jadx_index_status"] = "failed"
            # baseline 是摘要旁路：主分析异常时不再尝试投影，只给稳定 unavailable。
            if cache_root and baseline_requested:
                baseline_summary = _unavailable_ownership_summary(
                    _INDEX_REASON_SUBJECT_UNAVAILABLE
                )
                result.meta["jadx_ownership_summary"] = baseline_summary
                index_receipt["baseline"] = {
                    "status": "unavailable",
                    "reason": baseline_summary["reason"],
                }
        finally:
            # 受检清理：进程树已在 _run_jadx 内验证终止后才走到这里；失败不再无痕，
            # 进 receipt 的 cleanup 块并使 complete=False（Java 面不得算完整覆盖）。
            # 降级重跑时首跑目录也在 tmp_dirs 里，一并受检、结果合并。
            cleanups = [_remove_tree_checked(d) for d in tmp_dirs]
            cleanup = {
                "complete": all(c["complete"] for c in cleanups),
                "reason_codes": sorted({rc for c in cleanups for rc in c["reason_codes"]}),
            }
            # 物化 root 清理失败只进顶层 cleanup（挡 Java 面 complete），不回写已发布
            # manifest 的 coverage、也不改 jadx_index_status——索引内容的完整性由构建时
            # 的观察决定，与事后环境卫生无关。
            result.meta["jadx_receipt"] = _build_jadx_receipt(
                status=str(result.meta.get("jadx_status") or "failed"),
                runs=runs,
                scan=scan_receipt,
                cleanup=cleanup,
                analyzer_error=bool(result.error),
                index=index_receipt,
            )
            if supplement_receipt is not None:
                result.meta["jadx_receipt"]["supplement"] = supplement_receipt
        return result

    # ------------------------------------------------------------------

    def _supplement_java(
        self, original: _JadxRun, gaps: _JavaGaps, consume: Callable[[str, str], int],
        tmp_dirs: list[str], apk_path: str, dex: list[str], resolved: _ResolvedJadx | object,
    ) -> dict:
        """At most one separate listing. A successful fallback never changes primary coverage."""
        summary: dict = {
            "mode": "fallback", "status": "skipped", "returncode": None, "reason_codes": [],
            "timeout_seconds": int(_INSTRUCTION_TIMEOUT), "target_methods": gaps.stubs,
            "matched_methods": 0, "unresolved_methods": gaps.stubs, "instruction_lines": 0,
            "remaining_unverified_methods": gaps.stubs,
            "files_total": 0, "files_selected": 0, "files_scanned": 0, "read_failed": 0,
            "bytes_total": 0, "bytes_scanned": 0, "truncated_files": 0, "scan_exceptions": 0,
            "scan_limit_hit": gaps.target_limit_omitted > 0, "discovery_failed": False,
        }
        p = original.process
        if not gaps.targets:
            summary["reason_codes"] = ["no_bindable_stubs"]
            return summary
        if (
            not original.staged_digest or original.producer_gaps or p is None or p.timed_out
            or p.forced_tree_kill or not p.ownership_complete or not p.termination_complete
            or not _OUTPUT_UNVERIFIED_CODES.isdisjoint(p.reason_codes)
            or not {"tree_state_unverified", "process_exit_unverified"}.isdisjoint(p.reason_codes)
        ):
            summary["reason_codes"] = ["primary_input_or_output_unverified"]
            return summary
        try:
            folder = tempfile.mkdtemp(prefix="fxapk_jadx_instructions_")
            tmp_dirs.append(folder)
            fallback = self._run_jadx(
                apk_path, folder, dex, resolved=resolved, fallback_for=original.staged_digest,
            )
            run = _run_receipt(fallback)
            summary.update({"run": run, "status": fallback.status, "returncode": run["returncode"]})
            reasons = set(run["reason_codes"])
            if run.get("producer_error_count", 0):
                reasons.add("supplement_errors_reported")
            if fallback.status == "ok" and fallback.staged_digest == original.staged_digest and not reasons:
                unresolved = _scan_instruction_targets(Path(folder), gaps, consume, summary)
                summary["remaining_unverified_methods"] = summary["unresolved_methods"]
                if (unresolved or gaps.recheck) and summary["files_total"]:
                    from fxapk.analyzers.jadx_focused import review

                    descriptors: dict[int, str] = {}
                    _verify_unresolved_dex(
                        apk_path, dex, original.staged_digest, gaps, unresolved, summary,
                        emit=descriptors.__setitem__,
                    )
                    if descriptors:
                        summary["method_review"] = review(
                            apk_path, dex, original.staged_digest, resolved, tmp_dirs, descriptors,
                            summary["dex_review"]["records"], consume,
                        )
                        derived = summary["method_review"].get("derived")
                        if derived and derived["status"] == "partial":
                            from fxapk.core.java_method_evidence import derived_binding

                            derived["binding_sha256"] = derived_binding(derived, summary["dex_review"])
                if not summary["files_total"]:
                    reasons.add("supplement_output_empty")
                for key in ("read_failed", "truncated_files", "scan_exceptions", "discovery_failed",
                            "scan_limit_hit", "unresolved_methods"):
                    if summary[key]:
                        reasons.add(key)
                if reasons:
                    summary["status"] = "partial"
            else:
                reasons.add("supplement_process_incomplete")
                if summary["status"] == "ok":
                    summary["status"] = "partial"
            summary["reason_codes"] = sorted(reasons)
        except Exception:
            logger.exception("[jadx] 补充指令失败，完整保留原始扫描结局")
            summary.update({"status": "failed", "reason_codes": ["supplement_exception"]})
            summary["unresolved_methods"] = gaps.stubs - summary["matched_methods"]
            if "dex_review" not in summary:
                summary["remaining_unverified_methods"] = summary["unresolved_methods"]
        return summary

    def _run_jadx(
        self,
        apk_path: str,
        out_dir: str,
        extra_dex_paths: list[str] | None = None,
        *,
        resolved: _ResolvedJadx | object = _RESOLVED_UNSET,
        fallback_for: str | None = None,
    ) -> _JadxRun:
        """跑 jadx --no-res -d <out> <apk> [dump.dex...]。返回 :class:`_JadxRun`（不抛）。

        ``extra_dex_paths``：脱壳 dump 的额外 .dex 文件，作为**额外输入**与原 APK 一并反编译。
        jadx 接受多输入（.apk/.dex/...）；加固样本的真实代码全在 dump DEX 里，不喂进来只反编译
        出壳桩。超时按额外 DEX 数量线性伸缩（见 ``_jadx_timeout``）。

        ``resolved`` 非 sentinel 时直接消费该解析结果（含有意义的 None——调用方已经解析过、
        确实没有 jadx，绝不二次解析）：持久索引启用时 analyze 先用它探测 ``--version``，
        再把同一结果传进来——版本身份与实际反编译命令绝不来自两次解析。
        未启用索引时保持既有行为，本方法自行解析。

        进程经 ``proctree.run_owned`` 执行：本 analyzer 自己持有 300-1200s deadline（long lane
        调度器不加 worker 级超时），超时/正常退出后都验证 ``.bat -> java -> 后代`` 整树终止，
        结局落进返回值供 receipt 记录。串行与 long lane 都走本方法，无第二条执行路径。
        """
        # ★ 经 tools.resolve_jadx 解析：优先 PATH 上的 jadx，否则用独立插件包 jadx-addon/
        #   （自带 JRE → 注入 JAVA_HOME，无系统 Java 也能跑）。返回完整路径而非裸名：
        #   Windows 上 jadx 是 .bat，裸名经 subprocess 启动会 WinError 2。
        dex_inputs = list(extra_dex_paths or [])
        fallback = fallback_for is not None
        timeout = _INSTRUCTION_TIMEOUT if fallback else self._jadx_timeout(len(dex_inputs))
        digest = _options_digest(apk_path, dex_inputs, timeout, fallback=fallback)
        if resolved is _RESOLVED_UNSET:
            effective_resolved = tools.resolve_jadx()
        else:
            effective_resolved = cast(_ResolvedJadx, resolved)
        if effective_resolved is None:
            logger.warning("[jadx] 无可用 jadx（PATH 与插件包 jadx-addon 均无），跳过反编译")
            return _JadxRun(status="failed", options_digest=digest, process=None)
        jadx_cmd, extra_env = effective_resolved
        inputs_dir = Path(out_dir) / "inputs"
        created_inputs = False
        try:
            Path(out_dir).mkdir(parents=True, exist_ok=True)
            if os.path.lexists(inputs_dir):
                prev_info = os.lstat(inputs_dir)
                if _is_link_or_reparse(prev_info) or not stat.S_ISDIR(prev_info.st_mode):
                    raise _StageInputError("unsafe pre-existing inputs path")
                else:
                    _make_tree_writable(str(inputs_dir))
                    prev_cleanup = _remove_tree_checked(str(inputs_dir))
                    if not prev_cleanup.get("complete") or os.path.lexists(inputs_dir):
                        raise _StageInputError("stale inputs directory cleanup failed")
            inputs_dir.mkdir(exist_ok=False)
            created_inputs = True
            staged_apk, staged_dex = _stage_jadx_inputs(inputs_dir, apk_path, dex_inputs)
        except (OSError, _StageInputError) as exc:
            reason = str(exc) if isinstance(exc, _StageInputError) else type(exc).__name__
            logger.warning("[jadx] 输入安全暂存失败（%s），中止本次反编译", reason)
            if created_inputs and os.path.lexists(inputs_dir):
                _make_tree_writable(str(inputs_dir))
                _remove_tree_checked(str(inputs_dir))
            return _JadxRun(status="failed", options_digest=digest, process=None)
        launch_cmd = _resolve_jadx_command(jadx_cmd, extra_env)
        # Concurrent JADX passes can emit different try/finally bodies for the
        # same DEX. Keep evidence source bytes reproducible across worker lanes.
        cmd = [*launch_cmd, "--no-res", "--threads-count", "1"]
        if fallback:
            cmd.extend(["--decompilation-mode", "fallback"])
        if staged_dex:
            cmd.append("-Pdex-input.verify-checksum=no")
        cmd += ["-d", out_dir, staged_apk, *staged_dex]
        # 插件包自带 JRE 时把 JAVA_HOME 注入子进程环境（在系统环境基础上覆盖）。
        env = _resolved_jadx_env(extra_env)
        launch_mode = "java-direct" if launch_cmd != list(jadx_cmd) else "jadx-cli"
        logger.info(
            "[jadx] 执行（模式=%s，超时 %ss，输入数 %d，额外 DEX %d 个）",
            launch_mode,
            timeout,
            1 + len(staged_dex),
            len(staged_dex),
        )
        staged_digest = ""
        try:
            if fallback:
                staged_digest = _staged_identity(staged_apk, staged_dex)
                if not staged_digest or staged_digest != fallback_for:
                    return _JadxRun("failed", digest, producer_gaps=("input_identity_mismatch",))
            if fallback:
                owned = proctree.run_owned(
                    cmd, timeout=timeout, env=env,
                    max_stdout_bytes=_INSTRUCTION_STREAM_BYTES,
                    max_stderr_bytes=_INSTRUCTION_STREAM_BYTES,
                )
            else:
                owned = proctree.run_owned(cmd, timeout=timeout, env=env)
            if not fallback and owned.returncode not in (0, None) and owned.termination_complete:
                staged_digest = _staged_identity(staged_apk, staged_dex)
        finally:
            if os.path.lexists(inputs_dir):
                _make_tree_writable(str(inputs_dir))
                _remove_tree_checked(str(inputs_dir))
        if not owned.ownership_complete:
            # fail closed：没拿到进程树所有权（Job assign/spawn 失败）就没放行 jadx，
            # 按 failed 定性；具体原因在 owned.reason_codes 里随 receipt 留痕。
            logger.warning(
                "[jadx] 进程树所有权建立失败（%s），本次未执行反编译",
                ", ".join(owned.reason_codes),
            )
            return _JadxRun(status="failed", options_digest=digest, process=owned)
        # Keep confirmed producer gaps independent of the exit and termination status.
        # Persist only stable codes, never the diagnostic line or class name.
        diagnostics = {
            code
            for stream in (owned.stdout, owned.stderr)
            for line in (stream or "").splitlines()
            for code, pattern in _PRODUCER_GAP_PATTERNS
            if pattern.fullmatch(line.rstrip())
        }
        if owned.timed_out:
            logger.warning("[jadx] 反编译超时（%ss），进程树已终止：%s", timeout, apk_path)
            status = "timeout"
        elif owned.returncode != 0:
            logger.warning("[jadx] 非零退出（%s），按部分产物继续扫描", owned.returncode)
            status = "partial"
        elif owned.forced_tree_kill or not owned.termination_complete:
            # Sources may still have been in flight when the root exited.
            logger.warning("[jadx] 退出码 0 但进程树未干净收尾（%s），按 partial 计", ", ".join(owned.reason_codes))
            status = "partial"
        elif not _OUTPUT_UNVERIFIED_CODES.isdisjoint(owned.reason_codes):
            # Clean exit, but missing stdout/stderr may have carried producer-gap lines.
            logger.warning("[jadx] 退出码 0 但输出未完整读取（%s），保留产物，按 partial 计", ", ".join(owned.reason_codes))
            status = "partial"
        elif diagnostics:
            logger.warning("[jadx] 生产者记录覆盖缺口，保留其余产物，覆盖按 partial 计")
            status = "partial"
        else:
            status = "ok"
        return _JadxRun(status, digest, owned, producer_gaps=tuple(sorted(diagnostics)), staged_digest=staged_digest)

    @staticmethod
    def _jadx_timeout(n_extra_dex: int) -> float:
        """按额外 DEX 数量伸缩超时：基础 300s，每个 dump DEX +30s，封顶 1200s。

        无额外 DEX → 原基础超时（向后兼容，普通 APK 路径不变）。加固样本脱壳后常有 30+ 个
        dump DEX，固定 300s 必被撞穿；线性伸缩给大 dump 跑完的机会，封顶防无限拖住批处理。
        """
        if n_extra_dex <= 0:
            return _TIMEOUT
        return min(_TIMEOUT + _TIMEOUT_PER_EXTRA_DEX * n_extra_dex, _TIMEOUT_MAX)

    def _scan_java(
        self, root: Path, *, supplement: Callable[[_JavaGaps, Callable[[str, str], int]], dict] | None = None,
    ) -> _ScanOutcome:
        """扫 root 下所有 .java，从字符串字面量抽端点、从键值抽密钥、产 config-chain 层② 共现链。

        ``decrypt_candidates`` 是机器可读的「待 AI 解密」清单（疑似加密配置串 + 疑似解密 helper +
        位置），供下游 AI/appcrypto 拾取尝试解密；``suppressed`` 是被 string_graph 降噪规则压制的
        候选数（按原因分组），只计数、不进 Finding。跨窗口复用同一批收集器及去重键。
        规范化排序、分批、累计预算和覆盖账由 _scan_java_batches 处理。
        """
        collector: dict[str, Endpoint] = {}
        secret_hits: dict[tuple[str, str], Finding] = {}
        chain_objs: dict[tuple[str, str], StringChain] = {}  # config-chain 层②：按 (文件, 密文) 去重（嵌套不重复）
        suppressed: Counter[str] = Counter()  # 压制原因 → 条数（同样按 (文件, 密文) 去重后计）
        # 本次扫描共享：作用域字节预算每个文件至多 +1，扫完并入 suppressed["scope-budget"]。
        scope_budget_stats: dict[str, int] = {}

        def consume(text: str, rel: str) -> int:
            # 两类扫描独立捕获错误；单个文件失败不应影响其他文件或后续批次。
            errors = 0
            try:
                self._scan_text(text, rel, collector, secret_hits)
            except Exception:
                errors += 1
                logger.exception("[jadx] 扫描 .java 失败，跳过：%s", rel)
            try:
                for chain in scan_java_source(text, rel, stats=scope_budget_stats):
                    key = (chain.location, chain.secret[:64])
                    chain_objs.setdefault(key, chain)
            except Exception:
                errors += 1
                logger.exception("[jadx] string_graph 扫描失败，跳过：%s", rel)
            return errors

        gaps = _JavaGaps() if supplement else None
        scan_receipt = _scan_java_batches(root, consume, gaps)
        supplement_receipt = None
        if gaps is not None and supplement is not None:
            scan_receipt["decompilation_diagnostics"] = gaps.receipt()
            supplement_receipt = supplement(gaps, consume)
        # 压制链（第三方库路径 / 密码学参数表）只计数、不进 Finding 与待解密清单：它们是降噪规则的产物，
        # 但规则的 key 落在样本可控输入上，所以条数要留痕——压制量突然变大本身就是值得复核的信号。
        chains = []
        for chain in chain_objs.values():
            if chain.suppressed:
                suppressed[chain.suppressed] += 1
            else:
                chains.append(chain)
        # 经 outcome.suppressed → result.meta["decrypt_candidates_suppressed"] 留痕（analyze 里已有这条赋值）。
        budget_files = scope_budget_stats.get("scope_budget_truncated", 0)
        if budget_files > 0:
            suppressed["scope-budget"] += budget_files
        findings = list(secret_hits.values()) + [_chain_finding(c) for c in chains]
        decrypt = [_chain_candidate(c) for c in chains]
        return _ScanOutcome(
            endpoints=list(collector.values()),
            findings=findings,
            n_files=scan_receipt["files_processed"],
            decrypt_candidates=decrypt,
            suppressed=dict(suppressed),
            truncated=scan_receipt["scan_limit_hit"],
            receipt=scan_receipt,
            supplement=supplement_receipt,
        )

    def _scan_text(
        self,
        text: str,
        location: str,
        collector: dict[str, Endpoint],
        secret_hits: dict[tuple[str, str], Finding],
    ) -> None:
        # 1) 端点：只在字符串字面量内抽。
        for m in _STR_LIT_RE.finditer(text):
            lit = m.group(1)
            if not lit or len(lit) > 4096:
                continue
            self._scan_literal(lit, location, collector)
        # 2) 硬编码密钥（键值上下文，全文）。
        for m in _SECRET_KV_RE.finditer(text):
            self._consider_secret(m.group("key"), m.group("val"), location, secret_hits)

    def _is_noise(self, full: str, host: str) -> bool:
        if "://" in full and infra.is_xml_namespace_url(full):
            return True
        low_full = full.lower()
        for sub in self._noise_substrings:
            if sub.lower() in low_full:
                return True
        if "://" in full and classify_dead_drop_url(full) is not None:
            return False
        norm_host = host.lower().rstrip(".")
        for nh in self._noise_hosts:
            if norm_host == nh or norm_host.endswith("." + nh):
                return True
        return False

    def _scan_literal(
        self, lit: str, location: str, collector: dict[str, Endpoint]
    ) -> None:
        consumed: list[tuple[int, int]] = []
        for m in _URL_RE.finditer(lit):
            url = _strip_tail(m.group())
            host = _host_from_url(url)
            if not url or not host or not _valid_url_host(host):
                if url and ("://[" in url or "@[" in url):
                    consumed.append((m.start(), m.start() + len(url)))
                continue
            if self._is_noise(url, host):
                consumed.append((m.start(), m.start() + len(url)))
                continue
            consumed.append((m.start(), m.start() + len(url)))
            ip = _parse_ip(host)
            is_priv = _ip_private(ip) if ip is not None else _host_is_private(host)
            _add(
                collector,
                url,
                "url",
                location,
                is_cleartext=url.lower().startswith(("http" + "://", "ws" + "://", "mqtt" + "://")),
                is_private=is_priv,
            )
            if ip is not None:
                ip_str = str(ip)
                if not _ip_in_noise_list(ip, self._noise_ips):
                    _add(
                        collector,
                        ip_str,
                        "ip",
                        location,
                        is_private=_ip_private(ip),
                        tier=infra.domain_source_tier(location, len(lit)),
                    )
            elif url_host_tld_ok(host) or host.rsplit(".", 1)[-1].lower().startswith("xn--"):
                _add(
                    collector,
                    host,
                    "domain",
                    location,
                    is_private=is_priv,
                    tier=infra.domain_source_tier(location, len(lit)),
                )

        def _in_consumed(pos: int) -> bool:
            return any(start <= pos < end for start, end in consumed)

        for m in _IPV4_RE.finditer(lit):
            if _in_consumed(m.start()):
                continue
            ip_str = m.group(1)
            ip = _parse_ipv4(ip_str)
            if ip is None:
                continue
            if ip_str in self._noise_ips or _is_noise_bare_ip(ip_str):
                continue
            _add(collector, ip_str, "ip", location, is_private=_ip_private(ip),
                 tier=infra.domain_source_tier(location, len(lit)))
        for m in _DOMAIN_RE.finditer(lit):
            if _in_consumed(m.start()):
                continue
            dom = m.group(1).rstrip(".").lower()
            if _safe_domain(dom) and not self._is_noise(dom, dom):
                _add(collector, dom, "domain", location,
                     tier=infra.domain_source_tier(location, len(lit)))

    def _consider_secret(
        self, key: str, val: str, location: str, hits: dict[tuple[str, str], Finding]
    ) -> None:
        low = key.lower()
        if low in _SECRET_DENY or not any(h in low for h in _SECRET_HINTS):
            return
        v = val.strip()
        if v.lower() in _PLACEHOLDER or len(set(v)) <= 2 or " " in v:
            return
        if v.startswith(("/", "http://", "https://", "./", "../")) or any(c in v for c in "{}$<>"):
            return
        # C2 三道闸（杀 SDK 常量名误报）：
        #  ① value==key / 已知 SDK 常量名/值 → drop（MIPUSH_APPKEY=MIPUSH_APPKEY、
        #     KEY_DEVICE_TOKEN=deviceToken、METHOD_CHECK_APPKEY=dc_checkappkey）。
        if is_sdk_constant(key, v, self._secret_rules):
            return
        #  ② value 不像凭据形态（无数字/非 hex/无 base64 字符）→ drop（deviceToken 类）。
        #     真凭据（Abc123Xyz789Def456 等）全 looks_keyish=True，不误杀。
        if not looks_like_secret_value(v, self._secret_rules):
            return
        dedup = (location, f"{low}:{v[:48]}")
        if dedup in hits:
            return
        hits[dedup] = Finding(
            id=_FINDING_SECRET,
            title="jadx 反编译发现硬编码密钥 / 凭证",
            severity=Severity.HIGH,
            category="secret",
            description=(
                f"jadx 反编译的 Java 中出现硬编码凭证：键 '{key}' 配置了明文常量。"
                "可被逆向直接读取并冒用访问后端 / 第三方服务。"
            ),
            recommendation="核实该凭证对应服务，向厂商调取调用记录与绑定主体；提示吊销。",
            evidences=[Evidence(source="jadx", location=location, snippet=_short(f"{key}={v}"))],
            references=["CWE-798"],
        )


# ---------------------------------------------------------------------------
# 模块级工具
# ---------------------------------------------------------------------------


def _options_digest(apk_path: str, dex_inputs: list[str], timeout: float, *, fallback: bool = False) -> str:
    """本次 jadx 执行的**语义参数**摘要（canonical JSON 的 sha256）。

    覆盖：jadx 语义 flags（含 checksum 校验开关）、APK 与额外 DEX 的逻辑身份
    （basename + 字节数，有序）、生效超时与扫描上限。**不含**解析出的 jadx 安装路径、
    输出目录、临时路径等环境量——同输入同参数跨机器/跨运行摘要一致。
    坏 checksum DEX 降级重跑时输入集缩小 → 摘要必然不同，两次执行策略在 receipt 里可辨。
    """
    def _identity(path: str) -> dict:
        try:
            size = os.path.getsize(path)
        except OSError:
            size = -1
        return {"name": os.path.basename(path), "size": size}

    payload = {
        "jadx_args": (
            ["--no-res", "--threads-count", "1"]
            + (["--decompilation-mode", "fallback"] if fallback else [])
            + (["-Pdex-input.verify-checksum=no"] if dex_inputs else [])
        ),
        "apk": _identity(apk_path),
        "extra_dex": [_identity(p) for p in dex_inputs],
        "timeout": timeout,
        "max_java_files": _MAX_JAVA_FILES,
        "java_window_files": _JAVA_WINDOW_FILES,
        "max_java_scan_files": _MAX_JAVA_SCAN_FILES,
        "max_java_discovery": _MAX_JAVA_DISCOVERY,
        "max_java_scan_bytes": _MAX_JAVA_SCAN_BYTES,
        "max_file_bytes": _MAX_FILE_BYTES,
    }
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _run_receipt(run: _JadxRun) -> dict:
    """把一次 :class:`_JadxRun` 压成 receipt 的 run 条目（确定性字段，不含 PID/耗时/路径）。"""
    p = run.process
    if p is None:  # 未启动（无可用 jadx）
        return {
            "status": run.status,
            "options_digest": run.options_digest,
            "timed_out": False,
            "ownership_complete": False,
            "termination_complete": True,
            "forced_tree_kill": False,
            "returncode": None,
            "reason_codes": list(run.producer_gaps) or ["jadx_unavailable"],
        }
    summary = {
        "status": run.status,
        "options_digest": run.options_digest,
        "timed_out": bool(p.timed_out),
        "ownership_complete": bool(p.ownership_complete),
        "termination_complete": bool(p.termination_complete),
        "forced_tree_kill": bool(p.forced_tree_kill),
        "returncode": p.returncode,
        "reason_codes": sorted(set(p.reason_codes).union(run.producer_gaps)),
    }
    counts = [
        int(found[1]) for stream in (p.stdout, p.stderr) for line in (stream or "").splitlines()
        if (found := _ERROR_SUMMARY.fullmatch(line.strip()))
    ]
    if counts:
        summary["producer_error_count"] = max(counts)
    return summary


def _build_jadx_receipt(
    *, status: str, runs: list[dict], scan: dict | None, cleanup: dict,
    analyzer_error: bool, index: dict | None = None,
) -> dict:
    """组装 ``meta['jadx_receipt']``。``complete=True`` 是 Java 面「完整覆盖」的唯一凭据，
    要求全部成立：进程 ok 且**恰有一次**非降级执行、执行的进程树状态全程受验（含中间态）、
    输出完整读取、枚举成功、未撞扫描上限、读失败 0、单文件截断 0、单文件扫描异常 0、清理完成、analyzer
    未抛异常。任一不成立即 ``complete=False`` 并在 ``reason_codes`` 留下稳定原因
    （阳性发现不受影响，只挡穷尽性）。builder 自身独立强制这些条件，不依赖调用方只在
    正确形态下调用（fail closed）。

    ``index`` 子块承载持久索引旁路的结局：只含稳定 status/reason code/计数/attachment/key，
    不含 field_path、异常字符串或文件系统路径。索引是旁路——其 disabled/failed/unavailable
    不进顶层 reason_codes、不挡 Java 面 ``complete``。
    """
    reasons: set[str] = set()
    if analyzer_error:
        reasons.add("analyzer_exception")
    if status == "timeout":
        reasons.add("producer_timeout")
    elif status == "failed":
        reasons.add("producer_failed")
    elif status == "partial":
        reasons.add("producer_partial")
    if not runs:
        # 没有任何执行记录却声称 ok 是自相矛盾：builder 独立兜住，不指望调用方形态正确。
        reasons.add("no_runs")
    for run in runs:
        if run.get("degraded_rerun"):
            reasons.add("degraded_rerun")
        if not run.get("ownership_complete"):
            reasons.add("ownership_incomplete")
        if not run.get("termination_complete"):
            reasons.add("termination_unverified")
        if run.get("forced_tree_kill"):
            reasons.add("descendants_after_root_exit")
        run_reasons = run.get("reason_codes") or ()
        reasons.update(_PRODUCER_GAP_CODES.intersection(run_reasons))
        # Clean-exit runs with unread output stay visible even if a caller passed status=ok.
        reasons.update(_OUTPUT_UNVERIFIED_CODES.intersection(run_reasons))
        if "tree_state_unverified" in run_reasons:
            # 根退出后的即时树状态查询失败过：最终 quiesce 即便成功，中间窗口无从复核，
            # 按覆盖不完整计（fail closed）。
            reasons.add("tree_state_unverified")
    if scan is None:
        reasons.add("scan_missing")
    else:
        if scan.get("scan_limit_hit"):
            reasons.add("scan_limit_hit")
        if int(scan.get("read_failed") or 0) > 0:
            reasons.add("read_failed")
        if int(scan.get("truncated_files") or 0) > 0:
            reasons.add("source_file_truncated")
        if int(scan.get("scan_exceptions") or 0) > 0:
            # 单文件扫描内部异常被吞掉继续（不炸整跑），但该文件的端点/密钥可能漏掉，
            # 穷尽性主张无资格。
            reasons.add("scan_exception")
        if scan.get("discovery_failed"):
            reasons.add("discovery_failed")
    if not cleanup.get("complete"):
        reasons.add("cleanup_incomplete")
    complete = status == "ok" and not reasons
    receipt: dict = {
        "schema": 1,
        "status": status,
        "options_digest": str(runs[-1]["options_digest"]) if runs else "",
        "runs": runs,
        "cleanup": cleanup,
        "complete": complete,
        "reason_codes": sorted(reasons),
        "index": (
            dict(index)
            if index is not None
            else _index_receipt(
                status="disabled",
                reason_codes=[_INDEX_REASON_CACHE_NOT_CONFIGURED],
            )
        ),
    }
    # 即使调用方传入未收敛列表，builder 仍自行收敛成确定形态（fail closed 同款纪律）。
    index_reasons = receipt["index"].get("reason_codes")
    receipt["index"]["reason_codes"] = sorted(
        {
            item
            for item in (index_reasons if isinstance(index_reasons, list) else [])
            if isinstance(item, str) and item
        }
    )
    # baseline 块（P2-C）独立收敛：只允许 compared，或 unavailable + 合法稳定 reason；
    # 非法/异常形态折叠——异常文本与路径绝不进 receipt。
    raw_baseline = receipt["index"].get("baseline")
    if raw_baseline is not None:
        if not isinstance(raw_baseline, dict):
            receipt["index"]["baseline"] = {
                "status": "unavailable",
                "reason": _INDEX_REASON_INVALID_CACHE_STATE,
            }
        elif raw_baseline.get("status") == "compared":
            receipt["index"]["baseline"] = {"status": "compared"}
        else:
            receipt["index"]["baseline"] = {
                "status": "unavailable",
                "reason": _stable_index_reason(
                    raw_baseline.get("reason"), _INDEX_REASON_INVALID_CACHE_STATE
                ),
            }
    if scan is not None:
        receipt["scan"] = scan
    return receipt


def _make_tree_writable(path: str) -> None:
    """尽力修复私有临时树权限；目录可写且可遍历，文件仅所有者可读写。"""
    pending = [path]
    while pending:
        current = pending.pop()
        try:
            info = os.lstat(current)
            # 不跟随软链/重解析点，也不改可能由临时树外共享的文件权限。
            if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                continue
            if stat.S_ISDIR(info.st_mode):
                os.chmod(current, 0o700)
                with os.scandir(current) as entries:
                    pending.extend(entry.path for entry in entries)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                os.chmod(current, 0o600)
        except OSError:
            continue


def _remove_tree_checked(path: str) -> dict:
    """受检删除临时目录：重试 + 只读位清理 + **存在性复核**。返回 cleanup receipt 块。

    此前是 ``shutil.rmtree(ignore_errors=True)``——Windows 上残余进程占着句柄时删除静默失败，
    临时目录无痕堆积且报告完全不知道。现在：删完以「目录已不存在」为准；仍在则重试（短退避，
    给句柄释放留时间）；最终失败如实进 receipt（``complete=False``），路径只进日志不进 receipt。
    """
    for attempt in range(_CLEANUP_ATTEMPTS):
        try:
            shutil.rmtree(path)
        except OSError:
            pass  # 以下方存在性复核为准
        if not os.path.lexists(path):
            return {"complete": True, "reason_codes": []}
        _make_tree_writable(path)
        time.sleep(_CLEANUP_BACKOFF * (attempt + 1))
    if not os.path.lexists(path):
        return {"complete": True, "reason_codes": []}
    logger.warning("[jadx] 临时目录清理失败（%d 次重试后仍存在）：%s", _CLEANUP_ATTEMPTS, path)
    return {"complete": False, "reason_codes": ["temp_tree_still_exists"]}


# 噪音 IP / Host / 子串兜底（与 endpoints 同口径）。
_FALLBACK_NOISE_IPS: tuple[str, ...] = (
    "1.2.3.4", "0.0.0.0", "13.3.3.7", "2.1.5.1", "3.2.16.7",
)
_FALLBACK_NOISE_HOSTS: tuple[str, ...] = (
    "schemas.android.com",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",  # leak-scan: allow 标准 XML 命名空间噪音去噪清单
    "java.sun.com",  # leak-scan: allow 标准 XML 命名空间噪音去噪清单
    "xmlpull.org",  # leak-scan: allow 标准 XML 命名空间噪音去噪清单
    "apache.org",
    "github.com",
    "developer.android.com",
    "localhost",
)
_FALLBACK_NOISE_SUBSTRINGS: tuple[str, ...] = (
    "schemas.android.com/apk",
    "/apk/res/",
    "/apk/res-auto",
    "/2000/svg",
    "/2001/XMLSchema",
    "/1999/xhtml",
    "/1999/xlink",
    "www.w3.org/",
)


def _load_endpoint_noise_rules() -> tuple[frozenset[str], frozenset[str], tuple[str, ...]]:
    """从 endpoints.yaml 读取 noise_ips / noise_hosts / noise_substrings（缺失走内置兜底）。"""
    noise_ips = list(_FALLBACK_NOISE_IPS)
    noise_hosts = list(_FALLBACK_NOISE_HOSTS)
    noise_subs = list(_FALLBACK_NOISE_SUBSTRINGS)
    try:
        from fxapk.core.registry import load_rules
        from fxapk.core.textutil import as_str_list

        data = load_rules("endpoints")
    except Exception:  # noqa: BLE001 — 规则读取失败不应炸掉 analyze
        logger.exception("[jadx] 读取 endpoints 去噪规则失败，用兜底")
        data = None
    if isinstance(data, dict):
        from fxapk.core.textutil import as_str_list

        nips = as_str_list(data.get("noise_ips"))
        if nips:
            noise_ips = nips
        nhosts = as_str_list(data.get("noise_hosts"))
        if nhosts:
            noise_hosts = nhosts
        nsubs = as_str_list(data.get("noise_substrings"))
        if nsubs:
            noise_subs = nsubs
    return (
        frozenset(ip.strip() for ip in noise_ips),
        frozenset(h.lower().rstrip(".") for h in noise_hosts),
        tuple(noise_subs),
    )


def _load_noise_ips() -> frozenset[str]:
    """从 endpoints.yaml 读 noise_ips（兼容旧调用入口）。"""
    return _load_endpoint_noise_rules()[0]


def _add(
    collector: dict[str, Endpoint],
    value: str,
    kind: str,
    location: str,
    *,
    is_cleartext: bool = False,
    is_private: bool = False,
    tier: str | None = None,
) -> None:
    ep = collector.get(value)
    if ep is None:
        ep = Endpoint(
            value=value,
            kind=kind,
            evidences=[Evidence(source="jadx", location=location, snippet=_short(value))],
            is_cleartext=is_cleartext,
            is_private=is_private,
        )
        if tier is not None:
            ep.enrichment["tier"] = tier
        collector[value] = ep
        return
    ep.is_cleartext = ep.is_cleartext or is_cleartext
    ep.is_private = ep.is_private or is_private
    if tier is not None:
        # 来源可信度档（C1，域名与 IP 通用）：多来源取最可信档（app 优先）。
        current = ep.enrichment.get("tier")
        ep.enrichment["tier"] = infra.best_tier(current, tier) if current else tier
    if all(ev.location != location for ev in ep.evidences):
        ep.evidences.append(Evidence(source="jadx", location=location, snippet=_short(value)))


def _safe_domain(domain: str) -> bool:
    labels = domain.lower().split(".")
    if len(labels) < 2 or labels[-1] not in _SAFE_BARE_TLDS:
        return False
    sld = labels[-2]
    if len(sld) < 2 or sld in _CODE_WORDS or labels[0] in _PACKAGE_ROOTS:
        return False
    return True


def _parse_ipv4(s: str) -> ipaddress.IPv4Address | None:
    parts = s.split(".")
    if len(parts) != 4 or any((not p.isdigit() or len(p) > 3 or int(p) > 255) for p in parts):
        return None
    try:
        return ipaddress.IPv4Address(s)
    except ValueError:
        return None


def _ip_private(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return _shared_ip_is_private(ip)


def _host_from_url(url: str) -> str:
    return _shared_host_from_url(url)


def _strip_tail(url: str) -> str:
    return _shared_strip_url_tail(url)


def _chain_finding(chain: StringChain) -> Finding:
    """把方法内共现链转成一条 Finding（config-chain 层②）。★启发式共现、非数据流证明 → LOW + inference。

    两档：识别到**标准解密 API** → "密文→解密 共现链"；仅**被某函数消费**（疑似改名的解密 helper）→
    "疑似加密配置串（AI 辅助解密线索）"。两档都在 evidence.snippet 里带**完整密文**，供下游 AI/appcrypto 试解密。
    """
    sink_part = f"；下游 sink：{', '.join(chain.sinks)}" if chain.sinks else ""
    if chain.decrypt_calls:
        title = "jadx 反编译发现 密文→解密 方法内共现链（疑似运行时解密配置/后端地址）"
        description = (
            f"方法 {chain.method} 内共现硬编码密文候选串与解密调用（{', '.join(chain.decrypt_calls)}）{sink_part}。"
            "疑似运行时解密出配置 / 后端地址。★方法作用域内的**启发式共现**（非数据流证明），须人工复核。"
        )
        recommendation = (
            "AI 辅助解密：结合本 app crypto 证据（crypto_recipe / 硬编码 key）对证据里的完整密文尝试解密，"
            "看是否解出 URL / 域名 / 配置；解出则纳入 config-chain 归因。"
        )
    else:
        title = "jadx 反编译发现 疑似加密配置串（AI 辅助解密线索）"
        description = (
            f"方法 {chain.method} 内硬编码密文候选串被直接传入 {chain.consumer}()（疑似**改名的解密函数**——重度"
            f"混淆下认不出标准 crypto API，但『密文被传进某函数』是确定事实）{sink_part}。★方法级启发式（非证明）。"
        )
        recommendation = (
            f"AI 辅助解密：证据里是完整密文，{chain.consumer}() 疑似解密 helper；结合本 app crypto 证据尝试解密，"
            "看是否解出 URL / 域名 / 配置（如远程配置 OSS 地址）；解不出则判需动态/native 恢复。见 meta.decrypt_candidates。"
        )
    return Finding(
        id=_FINDING_STRING_CHAIN,
        title=title,
        severity=Severity.MEDIUM,
        category="config-chain",
        description=description,
        recommendation=recommendation,
        # ★带完整密文（不截断）：这是 AI/appcrypto 试解密的 actionable 载荷。
        evidences=[Evidence(source="jadx", location=chain.location, snippet=chain.secret)],
        references=["CWE-798"],
        confidence=Confidence.LOW,
        kind=FINDING_KIND_INFERENCE,
    )


def _chain_candidate(chain: StringChain) -> dict:
    """把共现链转成机器可读的「待 AI 解密」候选（供 meta.decrypt_candidates 供下游 AI/appcrypto 拾取）。"""
    return {
        "ciphertext": chain.secret,  # 完整密文
        "consumer": chain.consumer,  # 疑似解密 helper（改名）；None=识别到标准解密 API
        "method": chain.method,
        "location": chain.location,
        "standard_decrypt": list(chain.decrypt_calls),
        "sinks": list(chain.sinks),
    }


def _short(text: str, limit: int = _SNIPPET_MAX) -> str:
    return text if len(text) <= limit else text[:limit] + "…"
