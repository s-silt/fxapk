"""Go 二进制的 buildinfo 有界解析 —— 取版本 / 模块 / replace / ``-ldflags -X`` 变量名。

为什么值得单列一层：Go 链接器把构建元数据原样写进产物，其中 ``replace`` 指令里的本地
路径就是**开发机上的项目根**（实测样本里是 ``D:\\buildroot\\appsdk``），依赖清单能看出
技术栈（如 TLS 指纹拟态库），而 ``-ldflags -X`` 注入的值里可能是活体凭据。

★安全红线：``-X`` 的值**永不进入返回结构**。解析时就地换成指纹（类型 + 长度 + SHA256），
原值随局部变量一起丢弃。实测样本里注入的是一份可用的 RSA 私钥——那是能解控制面流量的
凭据，把它写进 report.json 等于把凭据分发出去，本地留存也不行。

有界与不抛：只认第一处哨兵、限总长与单值长度，任何异常都返回 None / 跳过该字段。
"""

from __future__ import annotations

import hashlib
import logging
import re
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

#: Go 链接器写在 modinfo 两侧的 16 字节哨兵（``runtime/debug`` 的 ``infoStart``/``infoEnd``）。
#: ★用哨兵而不是解 ``\xff Go buildinf:`` 魔数：pointer 格式要把虚拟地址翻成文件偏移才能
#: 读到字符串，既重又脆（依赖 ELF 段表正确）。哨兵定位对两种格式都直接可用。
_INFO_START = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
_INFO_END = bytes.fromhex("f932433186182072008242104116d8f2")

#: modinfo 段总长上限（实测真值约 3 KiB；64 KiB 已是极宽的天花板）。
_MAX_MODINFO = 64 * 1024
#: 单个字段值长度上限——超大 ``-ldflags`` 不该把 meta 撑肿。
_MAX_FIELD = 4 * 1024

#: Go 版本串（廉价、恒在，与 modinfo 是否可解无关）。
_GO_VERSION_RE = re.compile(rb"go1\.\d+(?:\.\d+)?")

#: ``-ldflags`` 里的 ``-X`` 注入。Go 接受多种等价写法，全部要认——漏掉一种，
#: 该注入值就拿不到指纹，且原文会留在 build_settings 里（"解析处即脱敏"的契约就破了）：
#:   -X main.Var=value        -X=main.Var=value
#:   -X 'main.Var=value'      -X="main.Var=value"
#:   -X main.Var='value'      （值本身带引号）
#: 变量名不含空格与等号；值可被单/双引号包裹，引号内允许空格。
_LDFLAGS_X_RE = re.compile(
    r"""-X(?:=|\s+)              # -X 后跟等号或空白
        (?:
            '([^']+)'            # 整体单引号包裹（允许空白、换行与多个 =）
          | "([^"]+)"            # 整体双引号包裹（允许空白、换行与多个 =）
          | ([^\s'"=]+)=         # 无外层引号时的变量名 pkg.Var
            (?:
                '([^']*)'        # 值单引号包裹
              | "([^"]*)"        # 值双引号包裹
              | ([^\s'"]*)       # 无引号值
            )
        )
    """,
    re.VERBOSE | re.DOTALL,
)

_RECORD_TAG_PREFIXES: tuple[str, ...] = ("go\t", "path\t", "mod\t", "dep\t", "=>\t", "build\t")


def _iter_ldflags_x_spans(setting: str):
    """产出 ``(var, value, val_start, val_end)``；先匹配外层引号再按首个 ``=`` 切分。"""
    for m in _LDFLAGS_X_RE.finditer(setting):
        outer_idx = 1 if m.group(1) is not None else (2 if m.group(2) is not None else None)
        if outer_idx is not None:
            outer = m.group(outer_idx)
            var, sep, value = outer.partition("=")
            stripped_var = var.strip()
            if sep == "=" and stripped_var:
                val_start = m.start(outer_idx) + len(var) + 1
                yield stripped_var, value, val_start, m.end(outer_idx)
            continue
        var = m.group(3)
        for val_idx in (4, 5, 6):
            val = m.group(val_idx)
            if val is not None:
                yield var, val, m.start(val_idx), m.end(val_idx)
                break


def _iter_ldflags_x(setting: str):
    """产出 ``(var, value)``；兼容既有调用方。"""
    for var, value, _start, _end in _iter_ldflags_x_spans(setting):
        yield var, value


#: 变量名看起来像凭据时，即便值不是 PEM 也只留指纹。
_SENSITIVE_VAR_RE = re.compile(r"(?i)(priv|secret|key|token|password|passwd|credential|cert)")

#: PEM 私钥头（判定 kind 与未闭合残块兜底用）。
_PEM_PRIVATE_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

#: 完整 PEM 私钥块（跨行/含空格全字段兜底替换；不跨越引号边界或嵌套 BEGIN 头）。
_PEM_PRIVATE_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:(?!-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)[^'\"])*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)

def _pem_placeholder(raw_block: str) -> str:
    digest = hashlib.sha256(raw_block.encode("utf-8", "replace")).hexdigest()
    return f"<redacted:pem-private-key:sha256={digest}>"


_PEM_PRIVATE_TRUNC_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^'\"]*")


def _find_pem_spans(text: str) -> list[tuple[int, int, str]]:
    """在原文上先识别完整 PEM 私钥块区间，再补收不重叠的未闭合残块区间。"""
    if "PRIVATE KEY" not in text:
        return []
    spans: list[tuple[int, int, str]] = [
        (m.start(), m.end(), m.group(0)) for m in _PEM_PRIVATE_BLOCK_RE.finditer(text)
    ]
    for m in _PEM_PRIVATE_RE.finditer(text):
        s = m.start()
        if any(ps <= s < pe for ps, pe, _ in spans):
            continue
        trunc_m = _PEM_PRIVATE_TRUNC_RE.match(text, s)
        if trunc_m is None:
            continue
        e = trunc_m.end()
        next_starts = [ps for ps, _pe, _ in spans if s < ps < e]
        if next_starts:
            e = min(next_starts)
        spans.append((s, e, text[s:e]))
    spans.sort(key=lambda item: item[0])
    return spans


def _redact_pem_blocks(text: str) -> str:
    """将文本中全部完整或未闭合 PEM 私钥块替换为带 SHA-256 的脱敏占位符。"""
    spans = _find_pem_spans(text)
    if not spans:
        return text
    cleaned = text
    for s, e, raw_block in reversed(spans):
        cleaned = cleaned[:s] + _pem_placeholder(raw_block) + cleaned[e:]
    return cleaned


def _split_modinfo_records(text: str) -> list[str]:
    """按 Go buildinfo 记录前缀切分；保留续行原始行结束符（如 CRLF），仅剥离记录末尾换行。"""
    records: list[str] = []
    for chunk in text.splitlines(keepends=True):
        if chunk.startswith(_RECORD_TAG_PREFIXES):
            records.append(chunk)
        elif records and records[-1].startswith("build\t"):
            records[-1] += chunk
    out: list[str] = []
    for rec in records:
        if rec.endswith("\r\n"):
            out.append(rec[:-2])
        elif rec.endswith(("\n", "\r")):
            out.append(rec[:-1])
        else:
            out.append(rec)
    return out


@dataclass
class GoBuildInfo:
    """从 Go 产物里读到的构建元数据。``ldflags_x`` 里**只有变量名与值指纹**。"""

    go_version: str = ""
    main_path: str = ""
    main_module: str = ""
    replaces: list[str] = field(default_factory=list)
    deps: list[str] = field(default_factory=list)
    build_settings: dict[str, str] = field(default_factory=dict)
    ldflags_x: list[dict[str, object]] = field(default_factory=list)


def fingerprint_embedded_secret(var_name: str, value: str) -> dict[str, object]:
    """把注入值换成指纹：类型、长度、SHA256。**绝不回显原值。**

    先按 base64 有界解码试一次——注入的凭据常以 base64 形态出现，解出来才认得出是 PEM。
    """
    import base64
    import binascii

    raw = value[:_MAX_FIELD]
    encoded_sha = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
    kind = "opaque"
    decoded_len: int | None = None
    decoded_sha = ""

    if _PEM_PRIVATE_RE.search(raw):
        kind = "private_key_pem"
        decoded_len = len(raw.encode("utf-8", "replace"))
        decoded_sha = encoded_sha
    else:
        try:
            decoded = base64.b64decode(raw, validate=True)
        except (binascii.Error, ValueError):
            decoded = b""
        if decoded:
            decoded_len = len(decoded)
            decoded_sha = hashlib.sha256(decoded).hexdigest()
            if _PEM_PRIVATE_RE.search(decoded.decode("utf-8", "replace")[:512]):
                kind = "private_key_pem_base64"

    if kind == "opaque" and _SENSITIVE_VAR_RE.search(var_name):
        kind = "sensitive_by_name"

    out: dict[str, object] = {
        "var": var_name,
        "kind": kind,
        "length": len(raw),
        "sha256": encoded_sha,
    }
    if decoded_len is not None:
        out["decoded_length"] = decoded_len
        out["decoded_sha256"] = decoded_sha
    return out


def _is_sensitive(kind: str) -> bool:
    return kind != "opaque"


def parse_go_buildinfo(blob: bytes) -> GoBuildInfo | None:
    """从 Go 产物字节里解析 buildinfo；不是 Go 产物或解不出 → None。绝不抛。"""
    try:
        version_match = _GO_VERSION_RE.search(blob)
        go_version = version_match.group(0).decode("ascii") if version_match else ""

        start = blob.find(_INFO_START)
        end = blob.find(_INFO_END, start + len(_INFO_START)) if start >= 0 else -1
        if start < 0 or end < 0:
            # 有 Go 版本串但无哨兵：仍是 Go 产物（可能被裁剪），至少把版本带出去。
            return GoBuildInfo(go_version=go_version) if go_version else None

        body_start = start + len(_INFO_START)
        if end - body_start > _MAX_MODINFO:
            logger.debug("[gobuildinfo] modinfo 段超上限 %d，跳过", _MAX_MODINFO)
            return GoBuildInfo(go_version=go_version) if go_version else None

        info = GoBuildInfo(go_version=go_version)
        text = blob[body_start:end].decode("utf-8", "replace")
        for line in _split_modinfo_records(text):
            parts = line.split("\t")
            tag = parts[0]
            if tag == "path" and len(parts) >= 2:
                info.main_path = _redact_pem_blocks(parts[1])[:_MAX_FIELD]
            elif tag == "mod" and len(parts) >= 3:
                info.main_module = _redact_pem_blocks(f"{parts[1]} {parts[2]}")[:_MAX_FIELD]
            elif tag == "dep" and len(parts) >= 3:
                info.deps.append(_redact_pem_blocks(f"{parts[1]} {parts[2]}")[:_MAX_FIELD])
            elif tag == "=>" and len(parts) >= 2:
                info.replaces.append(_redact_pem_blocks(parts[1])[:_MAX_FIELD])
            elif tag == "build" and len(parts) >= 2:
                setting = "\t".join(parts[1:])
                key, _, val = setting.partition("=")
                raw_val = val.strip()
                pem_spans = _find_pem_spans(raw_val)
                pem_by_start = {s: (s, e, raw_pem) for s, e, raw_pem in pem_spans}
                x_replacements: list[tuple[int, int, str]] = []
                for var, raw_value, val_start, val_end in _iter_ldflags_x_spans(raw_val):
                    if val_start in pem_by_start and pem_by_start[val_start][1] > val_end:
                        _, val_end, raw_value = pem_by_start[val_start]
                    fp = fingerprint_embedded_secret(var, raw_value)
                    kind_str = str(fp["kind"])
                    # 非敏感的注入值（版本号、构建号）留明文有用；敏感的只留指纹。
                    if not _is_sensitive(kind_str):
                        fp["value"] = _redact_pem_blocks(raw_value)[:_MAX_FIELD]
                    elif raw_value:
                        # 若敏感 -X 值完整包住子 PEM 区间，优先整值替换，避免同值内前后缀明文残留。
                        pem_spans = [
                            p for p in pem_spans if not (val_start <= p[0] and p[1] <= val_end)
                        ]
                        if not any(val_start < pe and ps < val_end for ps, pe, _ in pem_spans):
                            ph = (
                                _pem_placeholder(raw_value)
                                if kind_str == "private_key_pem"
                                else f"<redacted:{str(fp['sha256'])[:12]}>"
                            )
                            x_replacements.append((val_start, val_end, ph))
                    info.ldflags_x.append(fp)
                all_replacements = [
                    (ps, pe, _pem_placeholder(raw_pem)) for ps, pe, raw_pem in pem_spans
                ] + x_replacements
                redacted = raw_val
                for start_idx, end_idx, replacement in sorted(all_replacements, reverse=True):
                    redacted = redacted[:start_idx] + replacement + redacted[end_idx:]
                safe_key = _redact_pem_blocks(key.strip())[:_MAX_FIELD]
                safe_val = _redact_pem_blocks(redacted)[:_MAX_FIELD]
                info.build_settings[safe_key] = safe_val
        info.build_settings = {
            _redact_pem_blocks(k): _redact_pem_blocks(v) for k, v in info.build_settings.items()
        }
        return info
    except Exception:  # noqa: BLE001 - 解析器绝不抛，坏输入按"读不出"处理
        logger.debug("[gobuildinfo] 解析失败，按无 buildinfo 处理", exc_info=True)
        return None
