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
import json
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


def _iter_ldflags_x_spans(setting: str, protected: tuple[tuple[int, int], ...] = ()):
    """产出 ``(var, value, val_start, val_end)``；先匹配外层引号再按首个不在私钥区间内的 ``=`` 切分。

    起点落在 ``protected``（私钥区间）内的匹配属于密钥材料，不作为注入产出。
    """
    for m in _LDFLAGS_X_RE.finditer(setting):
        if any(ps <= m.start() < pe for ps, pe in protected):
            continue
        outer_idx = 1 if m.group(1) is not None else (2 if m.group(2) is not None else None)
        if outer_idx is not None:
            outer = m.group(outer_idx)
            base = m.start(outer_idx)
            # 按首个不在私钥区间内的 "=" 切分：区间内的 "="（如 base64 填充）属于密钥材料，不是分隔符。
            eq = outer.find("=")
            while eq >= 0 and any(ps <= base + eq < pe for ps, pe in protected):
                eq = outer.find("=", eq + 1)
            if eq >= 0:
                stripped_var = outer[:eq].strip()
                if stripped_var:
                    yield stripped_var, outer[eq + 1 :], base + eq + 1, m.end(outer_idx)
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
    """在原文上先识别完整 PEM 私钥块区间，再补收不重叠的未闭合残块区间。

    未闭合残块到其后首个引号为止（私钥材料不含引号），没有引号则到文本结束。
    """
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


#: PEM 私钥块的首尾标记与引号（按出现顺序判定记录内的私钥块是否已结束）。
_PEM_PRIVATE_BOUNDARY_RE = re.compile(r"-----(BEGIN|END) [A-Z0-9 ]*PRIVATE KEY-----|['\"]")


def _pem_block_open_after(chunk: str, is_open: bool) -> bool:
    """顺序扫描 ``chunk``，返回扫描结束时是否仍处于未结束的私钥块内。

    口径与 :func:`_find_pem_spans` 一致：私钥块自 BEGIN 标记起，到 END 标记或其后首个引号为止。
    """
    if not is_open and "PRIVATE KEY" not in chunk:
        return False
    for m in _PEM_PRIVATE_BOUNDARY_RE.finditer(chunk):
        is_open = m.group(1) == "BEGIN"
    return is_open


def _split_modinfo_records(text: str) -> list[str]:
    """按 Go buildinfo 记录前缀切分；保留续行原始行结束符（如 CRLF），仅剥离记录末尾换行。

    任一位置的 PEM 私钥块未结束期间（口径见 :func:`_pem_block_open_after`），
    后续各行即使以记录前缀开头也不作为新记录：并入当前记录，或随被丢弃的续行一并丢弃；
    直到出现 END 标记或引号的那一行为止，两者都没有时一直到文本结束。
    """
    records: list[str] = []
    pem_open = False
    dropping = False
    for chunk in text.splitlines(keepends=True):
        if pem_open:
            # 取舍：私钥块未闭合时宁可把后续记录并入待脱敏块，也不让密钥正文按记录前缀拆出外泄。
            if not dropping:
                records[-1] += chunk
            pem_open = _pem_block_open_after(chunk, True)
        elif chunk.startswith(_RECORD_TAG_PREFIXES):
            records.append(chunk)
            dropping = False
            pem_open = _pem_block_open_after(chunk, False)
        elif records and records[-1].startswith("build\t"):
            records[-1] += chunk
            pem_open = _pem_block_open_after(chunk, False)
        else:
            # 不属于任何记录的续行本就丢弃；其中起始的私钥块整块丢弃，块内以记录前缀开头的行不成为新记录。
            dropping = True
            pem_open = _pem_block_open_after(chunk, False)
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
    # PEM 私钥的 decoded 指纹按完整值计算（受 modinfo 总预算约束）；展示类字段仍按 raw 限长。
    full = value[:_MAX_MODINFO]
    encoded_sha = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()
    kind = "opaque"
    decoded_len: int | None = None
    decoded_sha = ""

    if _PEM_PRIVATE_RE.search(full):
        kind = "private_key_pem"
        full_bytes = full.encode("utf-8", "replace")
        decoded_len = len(full_bytes)
        decoded_sha = hashlib.sha256(full_bytes).hexdigest()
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
                if len(full) > len(raw):
                    try:
                        full_decoded = base64.b64decode(full, validate=True)
                    except (binascii.Error, ValueError):
                        full_decoded = b""
                    if full_decoded:
                        decoded_len = len(full_decoded)
                        decoded_sha = hashlib.sha256(full_decoded).hexdigest()
                    else:
                        # decoded_sha256 只在覆盖完整值时给出；前缀级比对由始终存在的 sha256（按展示截断值
                        # 计算）承担，二者对 base64 形态一一对应，不损失聚类信息，故不回退为前缀解码的指纹。
                        decoded_len = None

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


def _is_local_path(replacement: str) -> bool:
    target = replacement.split(" ", 1)[0].replace("\\", "/")
    return target.startswith("/") or bool(re.match(r"[A-Za-z]:/", target))


_CREDENTIAL_WORDS = frozenset({
    "priv", "private", "secret", "key", "apikey", "token", "password", "passwd", "credential", "credentials",
    "cert", "pwd",
})


def _credential_like_name(var: str) -> bool:
    """变量名末段按驼峰 / 下划线切词后含凭据词（``MonkeyVersion`` 不算，``apiKey`` 算）。"""
    tail = var.rsplit(".", 1)[-1]
    words = re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+", tail)
    return any(word.lower() in _CREDENTIAL_WORDS for word in words)


def _is_private_injection(entry: dict[str, object]) -> bool:
    """凭据类注入：私钥，或变量名像凭据且值长度落在 8 到单字段上限之间（超限的摘要只覆盖前缀）。"""
    kind = str(entry.get("kind", ""))
    length = entry.get("length")
    if not isinstance(length, int) or not 8 <= length < _MAX_FIELD:
        return False
    if kind in {"private_key_pem", "private_key_pem_base64"}:
        return True
    return kind == "sensitive_by_name" and _credential_like_name(str(entry.get("var", "")))


def build_identity_sha256(info: GoBuildInfo) -> str | None:
    """构建身份指纹：主模块 + 本地 replace + 敏感 ``-ldflags -X`` 注入值指纹。

    只认构建者私有的输入：本地目录 replace（开发机项目路径）与凭据类注入值。公开 fork 的
    replace、版本号一类非敏感注入任何人照着公开 go.mod / Makefile 都能复现，不进指纹；
    没有私有输入（如公开工具的官方发布版）返回 ``None``。
    """
    main = info.main_path.strip()
    local = sorted({r for r in info.replaces if _is_local_path(r)})
    secrets = sorted(
        (str(e.get("var", "")), str(e.get("sha256", "")))
        for e in info.ldflags_x
        if _is_private_injection(e)
    )
    if not main or main == "command-line-arguments" or not (local or secrets):
        return None
    payload = json.dumps(
        {"main": main, "replaces": local, "ldflags_x": secrets},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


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
                # 键值按首个不在私钥区间内的 "=" 切分：区间内的 "=" 属于密钥材料，不是分隔符。
                setting_spans = _find_pem_spans(setting)
                eq = setting.find("=")
                while eq >= 0 and any(ps <= eq < pe for ps, pe, _ in setting_spans):
                    eq = setting.find("=", eq + 1)
                key, val = (setting[:eq], setting[eq + 1 :]) if eq >= 0 else (setting, "")
                raw_val = val.strip()
                pem_spans = _find_pem_spans(raw_val)
                original_pem_spans = tuple(pem_spans)
                x_replacements: list[tuple[int, int, str]] = []
                for var, raw_value, val_start, val_end in _iter_ldflags_x_spans(
                    raw_val, tuple((ps, pe) for ps, pe, _ in original_pem_spans)
                ):
                    # 值起点落在私钥区间内部的匹配同样属于密钥材料（如整体引号包裹、变量名一侧带私钥头），不作为独立注入解析。
                    if any(ps < val_start < pe for ps, pe, _ in original_pem_spans):
                        continue
                    # 无引号值在首个空白处截断，而私钥头含空格：值内起始、越过值末尾的私钥区间并入该值。
                    straddling = [pe for ps, pe, _ in original_pem_spans if val_start <= ps < val_end < pe]
                    if straddling:
                        val_end = max(straddling)
                        raw_value = raw_val[val_start:val_end]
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
        # 兜底覆盖全部输出字段：注入的变量名与留存明文同样不得带出私钥块。
        for entry in info.ldflags_x:
            for field_name in ("var", "value"):
                field_value = entry.get(field_name)
                if isinstance(field_value, str):
                    entry[field_name] = _redact_pem_blocks(field_value)
        return info
    except Exception:  # noqa: BLE001 - 解析器绝不抛，坏输入按"读不出"处理
        logger.debug("[gobuildinfo] 解析失败，按无 buildinfo 处理", exc_info=True)
        return None
