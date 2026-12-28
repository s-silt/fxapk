"""Windows PE32/PE32+ / .NET / Electron ASAR / PyInstaller 静态结构与行为特征分析器。

本分析器从 ``.fxapk-internal/windows_pe.json`` 读取由 :mod:`fxapk.core.windows_loader`
在有界只读边界内生成的 PE 与打包结构摘要，产出：
  - ``WIN-PDB-BUILD-PATH``：原样 PDB 调试路径与 GUID（本地报告 100% 不脱敏）；
  - ``WIN-PACKED-BINARY``：加壳节区名或高熵可执行/RWX 节区；
  - ``WIN-PROCESS-INJECTION``：仅基于 PE 链接导入表（``IMAGE_IMPORT_DESCRIPTOR``）的跨进程注入组合；
  - ``WIN-CREDENTIAL-ACCESS``：仅基于链接导入表的凭据转储/访问组合；
  - ``WIN-PERSISTENCE-EXEC``：仅基于链接导入表的服务驻留/全局钩子组合；
  - ``WIN-ELEVATION-REQUIRE-ADMIN``：清单声明 ``requireAdministrator`` / ``highestAvailable``；
  - ``WIN-FILENAME-MASQUERADE``：样本文件名与 ``OriginalFilename`` 不符（忽略 ``.mui`` 与扩展名）；
  - ``WIN-UNSIGNED-VENDOR-SPOOF``：未签名却在 ``CompanyName`` 冒充知名厂商；
  - Authenticode 叶子签名证书调证线索（诚实标注 ``cms_envelope_unverified``，未做链/吊销校验）。
"""

from __future__ import annotations

import json
import logging
import re
from typing import TYPE_CHECKING, Any, cast

from fxapk.core.models import (
    ADVICE_INVESTIGATE,
    ADVICE_REVIEW,
    AnalyzerResult,
    Confidence,
    Endpoint,
    Evidence,
    Finding,
    Lead,
    LeadCategory,
    Severity,
)
from fxapk.core.registry import BaseAnalyzer
from fxapk.core.windows_loader import (
    INJECTION_IMPORTS_ALL,
    INJECTION_IMPORTS_PRIMARY,
    WINDOWS_BUNDLE_META_KEY,
)

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

_META_KEY = "windows_pe"
_VENDOR_SPOOF_TOKENS: tuple[str, ...] = (
    "microsoft",
    "tencent",
    "腾讯",
    "alibaba",
    "阿里",
    "ant group",
    "蚂蚁",
    "alipay",
    "支付宝",
    "wechat",
    "微信",
    "bytedance",
    "字节跳动",
    "douyin",
    "抖音",
    "google llc",
    "google inc",
    "apple inc",
    "huawei",
    "华为",
    "kingsoft",
    "金山",
    "wps",
    "qihoo",
    "360",
    "dingtalk",
    "钉钉",
    "feishu",
    "飞书",
    "zoom video",
    "adobe",
    "baidu",
    "百度",
    "netease",
    "网易",
    "jingdong",
    "京东",
)
_VENDOR_SPOOF_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (
        tok,
        re.compile(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])", re.I)
        if tok.isascii()
        else re.compile(re.escape(tok)),
    )
    for tok in _VENDOR_SPOOF_TOKENS
)
_GENERIC_STEMS: frozenset[str] = frozenset({
    "setup", "install", "installer", "app", "main", "demo", "test", "sample", "update", "launcher",
})
_MEANINGFUL_STEM_RE = re.compile(r"[a-zA-Z\u4e00-\u9fff]")
_HEX_HASH_STEM_RE = re.compile(r"^[0-9a-f]{16,}$")
_MSI_SCRIPT_ACTION_TYPES: frozenset[int] = frozenset({5, 6, 21, 22, 37, 38, 53, 54})
_MSI_EXEC_ACTION_TYPES: frozenset[int] = frozenset({1, 2, 17, 18, 34, 50})
_LNK_LOLBIN_BASES: frozenset[str] = frozenset({
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "conhost.exe", "forfiles.exe",
    "pcalua.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe",
})
_SUSPICIOUS_LAUNCH_RE = re.compile(
    r"(?:powershell|pwsh|cmd\.exe|\bcmd\s+/[ck]\b|wscript|cscript|mshta|rundll32|regsvr32"
    r"|certutil|bitsadmin|msiexec|invoke-expression|\biex\b|frombase64string"
    r"|downloadstring|downloadfile|-enc(?:odedcommand)?\b|-w(?:indowstyle)?\s+hidden"
    r"|-nop(?:rofile)?\b|javascript:|vbscript:|https?://|\\\\[a-zA-Z0-9_.-]+\\)",
    re.I,
)
#: 持久化写入的命令形态：注册表 Run/RunOnce、计划任务、启动文件夹、服务创建。
_PERSISTENCE_PATTERNS: tuple[tuple[str, str], ...] = (
    # 只认写入：reg add / New-/Set-ItemProperty / WScript RegWrite 后接 Run 键；reg query/delete 不算。
    ("registry_run_key", r"(?:\breg(?:\.exe)?\s+add\b|\b(?:New|Set)-ItemProperty\b|\.RegWrite\b)[^\r\n]{0,300}"
                         r"\\CurrentVersion\\Run(?:Once)?\b"),
    ("scheduled_task", r"\bschtasks(?:\.exe)?\s+/create\b|\b(?:Register|New)-ScheduledTask\b"),
    # 启动文件夹只认写入（复制 / 移动 / 新建 / 写文件 / 建快捷方式）；仅打开目录不算。
    ("startup_folder", r"(?:\b(?:x?copy|move)\b|\b(?:Copy|Move|New)-Item\b|\bSet-Content\b|\bOut-File\b"
                       r"|\.CreateShortcut\b|>)[^\r\n]{0,300}"
                       r"(?:\\Start Menu\\Programs\\Startup\b|\bshell:(?:common )?startup\b)"),
    ("service_create", r"\bsc(?:\.exe)?\s+create\b|\bNew-Service\b"),
)
_PERSISTENCE_RE: dict[str, re.Pattern[str]] = {k: re.compile(p, re.I) for k, p in _PERSISTENCE_PATTERNS}
#: PowerShell 接受 -EncodedCommand 的任意前缀缩写（-e / -ec / -enc …）；只在同段文本出现 PowerShell 宿主时解。
_POWERSHELL_HOST_RE = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b", re.I)
#: -EncodedCommand 的合法缩写只有它的前缀（加上官方别名 -ec）；``-encodedcat`` 之类不是。
_ENCODED_FLAGS = "|".join(sorted({"ec", *("encodedcommand"[:n] for n in range(1, 15))}, key=len, reverse=True))
_ENCODED_COMMAND_RE = re.compile(
    rf"(?<![\w-])-(?:{_ENCODED_FLAGS})\s+[\"']?([A-Za-z0-9+/]{{16,}}={{0,2}})[\"']?(?![A-Za-z0-9+/=])",
    re.I,
)
_DECODED_URL_RE = re.compile(r"https?://[^\s'\"`<>()]+", re.I)
_MAX_DECODED_URLS = 16
_MAX_ENCODED_BYTES = 64 * 1024
_SCRIPT_SUFFIXES = (".ps1", ".bat", ".cmd", ".vbs", ".js")
_MAX_SCRIPT_FILES = 64
_MAX_SCRIPT_BYTES = 256 * 1024


def _decode_encoded_command(token: str) -> str | None:
    """-EncodedCommand 的参数是 UTF-16LE 文本的 base64；解不出可打印文本 → None。"""
    import base64
    import binascii

    if len(token) > _MAX_ENCODED_BYTES:
        return None
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        text = raw.decode("utf-16-le")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
    return text if text and printable * 100 >= 95 * len(text) else None


def _script_persistence_and_decoded(
    texts: list[tuple[str, str]],
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    persistence: list[tuple[str, str]] = []
    decoded: list[tuple[str, str]] = []
    for location, text in texts:
        candidates = [text]
        if _POWERSHELL_HOST_RE.search(text):
            for token in _ENCODED_COMMAND_RE.findall(text):
                script = _decode_encoded_command(token)
                if script is not None:
                    decoded.append((location, script))
                    candidates.append(script)
        if any(rx.search(c) for c in candidates for rx in _PERSISTENCE_RE.values()):
            persistence.append((location, text))
    return persistence, decoded


def _script_file_texts(ctx: "AnalysisContext") -> tuple[list[tuple[str, str]], bool]:
    out: list[tuple[str, str]] = []
    paths = sorted(p for p in ctx.list_files() if p.lower().endswith(_SCRIPT_SUFFIXES))
    incomplete = len(paths) > _MAX_SCRIPT_FILES
    from fxapk.analyzers._common import read_member_bounded

    for path in paths[:_MAX_SCRIPT_FILES]:
        blob, gap, _ = read_member_bounded(ctx, "windows_pe", path, max_bytes=_MAX_SCRIPT_BYTES)
        if blob is None or gap:
            incomplete = True
            continue
        if not blob:
            continue
        decoded_ok = False
        for encoding in ("utf-8", "utf-16"):
            try:
                out.append((path, blob.decode(encoding)))
                decoded_ok = True
                break
            except UnicodeDecodeError:
                logger.debug("[windows_pe] 脚本文件 %s 不是 %s 文本，换下一种编码", path, encoding)
                continue
        if not decoded_ok:
            incomplete = True
    return out, incomplete


_INCOMPLETE_PE_WARN_EXACT: frozenset[str] = frozenset({
    "pe_data_directories_truncated",
    "security_dir_out_of_bounds",
    "security_dir_overlaps_section",
    "security_dir_not_trailing",
    "security_dir_unaligned",
    "import_descriptor_out_of_bounds",
    "import_dll_cap_reached",
    "import_dll_name_invalid",
    "import_total_cap_reached",
    "export_dir_out_of_bounds",
    "export_names_out_of_bounds",
    "export_name_invalid",
    "pdb_path_overlong",
    "debug_entry_cap_reached",
    "debug_dir_out_of_bounds",
    "debug_codeview_out_of_bounds",
    "version_node_cap_reached",
    "version_bad_length",
    "version_bad_root",
    "version_string_cap_reached",
    "version_resource_attempt_cap_reached",
    "version_resource_out_of_bounds",
    "manifest_resource_attempt_cap_reached",
    "manifest_resource_out_of_bounds",
    "resource_leaf_byte_cap_reached",
    "resource_dir_out_of_bounds",
    "resource_cycle_detected",
    "resource_directory_out_of_bounds",
    "resource_entry_cap_reached",
    "resource_entry_out_of_bounds",
    "resource_depth_exceeded",
    "resource_data_entry_out_of_bounds",
    "win_certificate_cap_reached",
    "win_certificate_bad_length",
    "win_certificate_trailing_bytes",
    "authenticode_cms_too_large",
    "authenticode_cms_unexamined",
    "authenticode_signer_cert_missing",
    "authenticode_missing_content",
    "authenticode_mixed_valid_invalid",
    "authenticode:cms_signer_info_malformed",
    "authenticode:cms_signer_cert_ambiguous",
    "dotnet_us_bad_length",
    "dotnet_us_truncated",
    "dotnet_us_budget_reached",
    "dotnet_strings_budget_reached",
    "dotnet_strings_truncated_at_budget",
    "dotnet_header_out_of_bounds",
    "dotnet_header_bad_size",
    "dotnet_metadata_out_of_bounds",
    "dotnet_metadata_bad_magic",
    "dotnet_metadata_bad_version",
    "dotnet_stream_header_truncated",
    "dotnet_stream_name_invalid",
    "dotnet_tables_truncated",
    "dotnet_mvid_out_of_bounds",
    "toolchain_scan_budget_reached",
})
_INCOMPLETE_PE_WARN_PREFIXES: tuple[str, ...] = (
    "pe_rva_count_clamped:",
    "pe_stage_failed:",
    "section_out_of_file:",
    "section_truncated:",
    "import_thunk_out_of_bounds:",
    "import_thunk_missing:",
    "import_per_dll_cap_reached:",
    "import_name_invalid:",
    "export_cap_reached:",
    "version_resource_size_invalid:",
    "manifest_resource_size_invalid:",
    "manifest:",
    "dotnet_stream_cap_reached:",
    "dotnet_stream_out_of_bounds:",
    "dotnet_stream_scan_budget_reached:",
    "win_certificate_type_unsupported:",
    "authenticode_unexpected_content_type:",
)


def _str(val: object) -> str:
    return val.strip() if isinstance(val, str) else ""


def _nonneg_int(val: object, default: int = 0) -> int:
    return val if isinstance(val, int) and not isinstance(val, bool) and val >= 0 else default


def _normalize_pe_stem(name: str) -> str:
    low = name.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
    if low.endswith(".mui"):
        low = low[:-4]
    for ext in (".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl"):
        if low.endswith(ext):
            low = low[: -len(ext)]
            break
    return low.strip()


def _read_raw_bundle(ctx: "AnalysisContext") -> dict[str, Any]:
    raw_files = getattr(ctx, "_files", None)
    blob: object = None
    if isinstance(raw_files, dict):
        blob = raw_files.get(WINDOWS_BUNDLE_META_KEY)
    if blob is None:
        blob = ctx.read_file(WINDOWS_BUNDLE_META_KEY)
    if not isinstance(blob, (bytes, bytearray)) or not blob:
        return {}
    try:
        parsed = json.loads(bytes(blob).decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        logger.warning("[%s] 无法解析内部 Windows 摘要：%s", _META_KEY, type(exc).__name__)
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _extract_linked_api_map(pe_dict: dict[str, Any], raw_bundle: dict[str, Any]) -> dict[str, str]:
    """Return ``{lowercase_symbol: 'dll!Symbol'}`` strictly from linked ``IMAGE_IMPORT_DESCRIPTOR``."""
    api_map: dict[str, str] = {}
    imports = pe_dict.get("imports")
    if isinstance(imports, dict) and imports:
        for dll, syms in cast("dict[Any, Any]", imports).items():
            if not isinstance(dll, str) or not isinstance(syms, list):
                continue
            dll_low = dll.strip().lower()
            for sym in cast("list[Any]", syms):
                if isinstance(sym, str) and sym.strip():
                    api_map.setdefault(sym.strip().lower(), f"{dll_low}!{sym.strip()}")
    raw_susp = raw_bundle.get("pe_suspicious_imports")
    if isinstance(raw_susp, list):
        for entry in cast("list[Any]", raw_susp):
            if isinstance(entry, str) and "!" in entry:
                sym = entry.split("!", 1)[1].strip()
                if sym:
                    api_map.setdefault(sym.lower(), entry.strip())
    return api_map


class WindowsPeAnalyzer(BaseAnalyzer):
    """Windows PE32/PE32+、.NET、Electron ASAR 与 PyInstaller 静态分析器。"""

    name: str = _META_KEY
    requires: list[str] = ["windows"]
    supported_platforms: frozenset[str] = frozenset({"windows"})
    meta_key_categories = {_META_KEY: "record"}
    meta_keys = frozenset(meta_key_categories)

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        raw_bundle = _read_raw_bundle(ctx)
        if not raw_bundle:
            return result

        input_kind = _str(raw_bundle.get("input_kind")) or "windows_pe"
        primary_member = _str(raw_bundle.get("primary_member"))
        loc_member = primary_member or "pe"
        sample_filename = _str(raw_bundle.get("sample_filename"))
        packager = _str(raw_bundle.get("packager"))
        warnings: list[str] = [
            str(w) for w in (raw_bundle.get("warnings") or []) if isinstance(w, str) and w
        ]
        coverage_gaps: list[str] = []

        pe_raw = raw_bundle.get("pe")
        pe_dict = cast("dict[str, Any]", pe_raw) if isinstance(pe_raw, dict) else {}
        pe_omitted = bool(pe_dict.get("omitted"))
        has_pe = bool(pe_dict) or pe_omitted or raw_bundle.get("pe_ok") is not None or bool(primary_member)
        raw_pe_ok = raw_bundle.get("pe_ok")
        pe_ok: bool | None = (
            raw_pe_ok
            if isinstance(raw_pe_ok, bool)
            else (bool(pe_dict.get("ok")) if (pe_dict and not pe_omitted) else None)
        )
        pe_errors = [str(e) for e in (pe_dict.get("errors") or []) if isinstance(e, str) and e]
        pe_warns = [str(w) for w in (pe_dict.get("warnings") or []) if isinstance(w, str) and w]
        warnings.extend(f"pe:{w}" for w in pe_warns[:32])
        warnings.extend(f"pe_error:{e}" for e in pe_errors[:16])

        is_64 = bool(pe_dict.get("is_64")) if (pe_dict and not pe_omitted) else None
        is_dll = bool(pe_dict.get("is_dll")) if (pe_dict and not pe_omitted) else None
        arch = _str(pe_dict.get("arch"))
        subsystem_name = _str(pe_dict.get("subsystem_name"))
        timestamp = _nonneg_int(pe_dict.get("timestamp"))
        imphash = _str(pe_dict.get("imphash"))
        is_dotnet = bool(pe_dict.get("is_dotnet"))
        dotnet_runtime_version = _str(pe_dict.get("dotnet_runtime_version"))
        dotnet_mvid = _str(pe_dict.get("dotnet_mvid"))
        is_go = bool(pe_dict.get("is_go"))
        go_version = _str(pe_dict.get("go_version"))
        is_rust = bool(pe_dict.get("is_rust"))
        req_level = _str(pe_dict.get("requested_execution_level"))
        ui_access = pe_dict.get("ui_access") if isinstance(pe_dict.get("ui_access"), bool) else None
        overlay_offset = _nonneg_int(pe_dict.get("overlay_offset"))
        overlay_size = _nonneg_int(pe_dict.get("overlay_size"))
        export_count = _nonneg_int(pe_dict.get("export_count"))
        sections = [
            cast("dict[str, Any]", s)
            for s in (pe_dict.get("sections") or [])
            if isinstance(s, dict)
        ]

        raw_signed = raw_bundle.get("pe_is_signed")
        raw_auth = _str(raw_bundle.get("pe_authenticode_status")) or _str(pe_dict.get("authenticode_status"))
        is_signed: bool | None
        if not has_pe:
            is_signed = None
            auth_status = "not_applicable"
        elif pe_ok is False or raw_auth == "cms_unexamined" or (pe_omitted and not raw_auth):
            is_signed = None
            auth_status = raw_auth or "unknown"
        else:
            is_signed = raw_signed if isinstance(raw_signed, bool) else bool(pe_dict.get("is_signed"))
            auth_status = raw_auth or "unsigned"
        raw_packed = raw_bundle.get("pe_is_packed")
        is_packed = raw_packed if isinstance(raw_packed, bool) else False
        raw_msc = raw_bundle.get("pe_mapped_section_count")
        mapped_section_count: int | None = None
        if type(raw_msc) is int and raw_msc >= 0:
            mapped_section_count = raw_msc
        elif type(pe_dict.get("mapped_section_count")) is int:
            mapped_section_count = int(pe_dict["mapped_section_count"])
        raw_imp_cnt = raw_bundle.get("pe_import_count")
        import_count = _nonneg_int(raw_imp_cnt) if type(raw_imp_cnt) is int and raw_imp_cnt >= 0 else _nonneg_int(pe_dict.get("import_count"))
        raw_dll_cnt = raw_bundle.get("pe_import_dll_count")
        raw_imports = pe_dict.get("imports")
        import_dll_count = _nonneg_int(raw_dll_cnt) if type(raw_dll_cnt) is int and raw_dll_cnt >= 0 else (
            len(raw_imports) if isinstance(raw_imports, dict) else 0
        )
        secondary_pe_count = _nonneg_int(raw_bundle.get("secondary_pe_count"))

        version_info_raw = pe_dict.get("version_info")
        version_info: dict[str, str] = {}
        if isinstance(version_info_raw, dict):
            for k, v in cast("dict[Any, Any]", version_info_raw).items():
                if isinstance(k, str) and isinstance(v, str) and k.strip():
                    version_info[k.strip()] = v.strip()

        pdb_paths = [str(p) for p in (pe_dict.get("pdb_paths") or []) if isinstance(p, str) and p.strip()]
        pdb_guids = [str(g) for g in (pe_dict.get("pdb_guids") or []) if isinstance(g, str) and g.strip()]
        cert_details = [
            cast("dict[str, Any]", c)
            for c in (pe_dict.get("cert_details") or [])
            if isinstance(c, dict)
        ]

        # 1) PDB build path (preserved verbatim locally; redacted in digest --redact).
        if pdb_paths:
            ev = Evidence(
                source="native",
                location=f"{loc_member}#debug",
                snippet="; ".join(pdb_paths[:4]),
            )
            guid_note = f"（GUID={', '.join(pdb_guids[:4])}）" if pdb_guids else ""
            result.findings.append(
                Finding(
                    id="WIN-PDB-BUILD-PATH",
                    title="Windows PE 保留 PDB 编译调试路径",
                    severity=Severity.LOW,
                    category="attribution",
                    description=f"样本 {primary_member} 的 CodeView 调试目录保留原始 PDB 路径：{', '.join(pdb_paths[:4])}{guid_note}，可用于多样本编译环境同源比对。",
                    recommendation="核对构建用户名、工程路径与 GUID 是否与其他涉案样本关联。",
                    evidences=[ev],
                    confidence=Confidence.HIGH,
                )
            )

        # 2) Packed / high-entropy section.
        if is_packed:
            high_secs = [
                f"{_str(s.get('name'))}(entropy={float(s.get('entropy') or 0.0):.2f})"
                for s in sections
                if float(s.get("entropy") or 0.0) >= 7.0 or (bool(s.get("executable")) and bool(s.get("writable")))
            ]
            ev = Evidence(
                source="native",
                location=f"{loc_member}#sections",
                snippet=", ".join(high_secs[:6]) or "packer_section_signature",
            )
            result.findings.append(
                Finding(
                    id="WIN-PACKED-BINARY",
                    title="检测到 Windows PE 加壳或高熵可执行节区",
                    severity=Severity.MEDIUM,
                    category="packing",
                    description=f"样本 {primary_member} 命中已知加壳节区名或高熵可执行/可写节区（{', '.join(high_secs[:6]) or '特征节区'}），静态字符串与导入表可能被压缩/加密遮蔽。",
                    recommendation="在隔离环境脱壳/转储镜像后再复核完整静态字符串与导入表。",
                    evidences=[ev],
                    confidence=Confidence.MEDIUM,
                )
            )

        # 3-5) Suspicious linked API combinations (strictly from IMAGE_IMPORT_DESCRIPTOR).
        api_map = _extract_linked_api_map(pe_dict, raw_bundle)
        api_names = set(api_map)
        inj_hits = sorted(api_map[k] for k in (api_names & INJECTION_IMPORTS_ALL))
        if len(inj_hits) >= 2 and bool(api_names & INJECTION_IMPORTS_PRIMARY):
            ev = Evidence(source="native", location=f"{loc_member}#imports", snippet=", ".join(inj_hits[:10]))
            result.findings.append(
                Finding(
                    id="WIN-PROCESS-INJECTION",
                    title="PE 链接导入表包含跨进程注入 API 组合",
                    severity=Severity.HIGH,
                    category="behavior",
                    description=f"样本 {primary_member} 静态链接了 {len(inj_hits)} 个跨进程内存分配/写入/线程劫持 API（{', '.join(inj_hits[:10])}），常见于进程注入、反射加载或镂空执行。",
                    recommendation="结合导入上下文与签名来源排查是否存在远控注入或加壳加载行为。",
                    evidences=[ev],
                    confidence=Confidence.HIGH if len(inj_hits) >= 3 else Confidence.MEDIUM,
                )
            )

        cred_hits: list[str] = []
        if {"minidumpwritedump", "openprocess"} <= api_names:
            cred_hits.extend([api_map["openprocess"], api_map["minidumpwritedump"]])
        if {"lsaenumeratelogonsessions", "lsagetlogonsessiondata"} <= api_names:
            cred_hits.extend([api_map["lsaenumeratelogonsessions"], api_map["lsagetlogonsessiondata"]])
        if "lsaretrieveprivatedata" in api_names:
            cred_hits.append(api_map["lsaretrieveprivatedata"])
        if "samiconnect" in api_names:
            cred_hits.append(api_map["samiconnect"])
        if (api_names & {"credenumeratew", "credenumeratea"}) and "cryptunprotectdata" in api_names:
            for k in ("credenumeratew", "credenumeratea", "cryptunprotectdata"):
                if k in api_map:
                    cred_hits.append(api_map[k])
        cred_hits = sorted(set(cred_hits))
        if cred_hits:
            ev = Evidence(source="native", location=f"{loc_member}#imports", snippet=", ".join(cred_hits[:10]))
            result.findings.append(
                Finding(
                    id="WIN-CREDENTIAL-ACCESS",
                    title="PE 链接导入表包含凭据读取/转储 API 组合",
                    severity=Severity.HIGH,
                    category="credential",
                    description=f"样本 {primary_member} 静态链接了系统凭据/内存转储相关 API 组合（{', '.join(cred_hits[:10])}），可能用于窃取登录凭据或 DPAPI/LSA 机密。",
                    recommendation="核查样本调用场景及是否存在浏览器/系统凭据窃取逻辑。",
                    evidences=[ev],
                    confidence=Confidence.MEDIUM,
                )
            )

        pers_hits: list[str] = []
        if (api_names & {"createservicew", "createservicea"}) and (
            api_names & {
                "startservicew", "startservicea",
                "changeserviceconfigw", "changeserviceconfiga",
                "changeserviceconfig2w", "changeserviceconfig2a",
            }
        ):
            for k in sorted(api_names & {
                "createservicew", "createservicea", "startservicew", "startservicea",
                "changeserviceconfigw", "changeserviceconfiga",
                "changeserviceconfig2w", "changeserviceconfig2a",
            }):
                pers_hits.append(api_map[k])
        if (api_names & {"setwindowshookexw", "setwindowshookexa"}) and "getasynckeystate" in api_names:
            for k in sorted(api_names & {"setwindowshookexw", "setwindowshookexa", "getasynckeystate"}):
                pers_hits.append(api_map[k])
        pers_hits = sorted(set(pers_hits))
        if pers_hits:
            ev = Evidence(source="native", location=f"{loc_member}#imports", snippet=", ".join(pers_hits[:10]))
            result.findings.append(
                Finding(
                    id="WIN-PERSISTENCE-EXEC",
                    title="PE 链接导入表包含服务驻留或全局钩子 API 组合",
                    severity=Severity.MEDIUM,
                    category="persistence",
                    description=f"样本 {primary_member} 静态链接了 Windows 服务创建/启动或全局输入钩子 API 组合（{', '.join(pers_hits[:10])}）。",
                    recommendation="复核是否安装持久化后台服务或监听键盘/输入事件。",
                    evidences=[ev],
                    confidence=Confidence.MEDIUM,
                )
            )

        # 6) UAC elevation request.
        if req_level.lower() in {"requireadministrator", "highestavailable"}:
            ev = Evidence(
                source="resource",
                location=f"{loc_member}#RT_MANIFEST",
                snippet=f"requestedExecutionLevel level={req_level} uiAccess={ui_access}",
            )
            result.findings.append(
                Finding(
                    id="WIN-ELEVATION-REQUIRE-ADMIN",
                    title=f"PE 清单请求高权限执行（{req_level}）",
                    severity=Severity.LOW if (is_signed is True and auth_status == "cms_verified") else Severity.MEDIUM,
                    category="privilege",
                    description=f"样本 {primary_member} 的 RT_MANIFEST 声明 requestedExecutionLevel={req_level}（uiAccess={ui_access}）。",
                    recommendation="结合签名主体核查提权必要性，防范伪装安装器诱骗用户点击 UAC。",
                    evidences=[ev],
                    confidence=Confidence.HIGH,
                )
            )

        # 7) Filename masquerade vs OriginalFilename (ignoring .mui & PE extension).
        orig_fn = version_info.get("OriginalFilename", "")
        if sample_filename and orig_fn:
            cur_stem = _normalize_pe_stem(sample_filename)
            orig_stem = _normalize_pe_stem(orig_fn)
            if (
                cur_stem
                and orig_stem
                and cur_stem != orig_stem
                and cur_stem not in _GENERIC_STEMS
                and _HEX_HASH_STEM_RE.match(cur_stem) is None
                and _MEANINGFUL_STEM_RE.search(cur_stem) is not None
                and _MEANINGFUL_STEM_RE.search(orig_stem) is not None
                and not sample_filename.lower().endswith((".tmp", ".part", ".download"))
            ):
                ev = Evidence(
                    source="resource",
                    location=f"{loc_member}#$/VersionInfo/OriginalFilename",
                    snippet=f"filename={sample_filename} OriginalFilename={orig_fn}",
                )
                result.findings.append(
                    Finding(
                        id="WIN-FILENAME-MASQUERADE",
                        title="PE 样本文件名与版本资源 OriginalFilename 不一致",
                        severity=Severity.MEDIUM,
                        category="tampering",
                        description=f"样本当前文件名 {sample_filename} 与 VS_VERSION_INFO 声明的 OriginalFilename={orig_fn} 不一致，常见于改名伪装或 DLL 侧载白程序。",
                        recommendation="核对签名证书与原始发行包，确认是否被改名投递。",
                        evidences=[ev],
                        confidence=Confidence.MEDIUM,
                    )
                )

        # 8) Unsigned vendor spoof (distinguish clean inbox Microsoft Windows OS binaries that
        #    Windows legitimately signs via external CatRoot .cat catalogs rather than embedded CMS).
        company = version_info.get("CompanyName", "")
        if pe_ok and is_signed is False and auth_status not in {"cms_unexamined", "unknown", "not_applicable"} and company:
            comp_low = company.lower()
            matched_vendors = [tok for tok, pat in _VENDOR_SPOOF_PATTERNS if pat.search(company)]
            if matched_vendors:
                matched_vendor = matched_vendors[0]
                prod_low = version_info.get("ProductName", "").lower()
                has_masquerade = any(f.id == "WIN-FILENAME-MASQUERADE" for f in result.findings)
                has_path_pdb = any("/" in p or "\\" in p for p in pdb_paths)
                may_be_catalog_signed_ms = (
                    matched_vendors == ["microsoft"]
                    and comp_low == "microsoft corporation"
                    and (
                        prod_low in {"microsoft® windows® operating system", "microsoft windows operating system"}
                        or prod_low.startswith((
                            "microsoft® windows",
                            "microsoft windows",
                            "windows installer",
                            "windows® installer",
                            "internet explorer",
                            "microsoft® .net",
                        ))
                    )
                    and auth_status == "unsigned"
                    and bool(orig_fn)
                    and bool(sample_filename)
                    and not is_packed
                    and not has_masquerade
                    and not packager
                    and not is_go
                    and not is_rust
                    and raw_bundle.get("has_unrecognized_overlay") is not True
                    and raw_bundle.get("installer_overlay") is None
                    and not has_path_pdb
                )
                ev = Evidence(
                    source="resource",
                    location=f"{loc_member}#$/VersionInfo/CompanyName",
                    snippet=f"CompanyName={company} ProductName={version_info.get('ProductName', '')} signed=False status={auth_status}",
                )
                if may_be_catalog_signed_ms:
                    coverage_gaps.append("authenticode_catalog_not_checked")
                    result.findings.append(
                        Finding(
                            id="WIN-UNSIGNED-CATALOG-UNVERIFIED",
                            title="Microsoft Windows 组件无内嵌 Authenticode 签名（需核验系统 Catalog）",
                            severity=Severity.LOW,
                            category="coverage",
                            description=f"样本 {primary_member} 声明 CompanyName=“{company}”、ProductName=“{version_info.get('ProductName', '')}”且无内嵌 PE 安全目录；Windows 系统内置组件通常改由 CatRoot 外部 .cat 目录签名，单文件静态扫描无法核验，请以官方哈希或主机 Get-AuthenticodeSignature 复核。",
                            recommendation="若该样本来自非系统目录或伴随异常行为，请校验其 SHA-256 与外部 Catalog 签名。",
                            evidences=[ev],
                            confidence=Confidence.LOW,
                        )
                    )
                elif auth_status == "cms_signer_cert_missing":
                    coverage_gaps.append("authenticode_signer_cert_missing")
                    result.findings.append(
                        Finding(
                            id="WIN-UNRESOLVED-SIGNER-CERT",
                            title="PE 携带 Authenticode 签名信封但无法解析签名者证书",
                            severity=Severity.MEDIUM,
                            category="coverage",
                            description=f"样本 {primary_member} 声明 CompanyName=“{company}”并包含 SignerInfo，但无法在 CMS 证书集中唯一匹配叶子签名证书（status={auth_status}），无法确认其归属。",
                            recommendation="检查 CMS 证书集是否缺失或存在同签发者/序列号冲突，并与官方发行版哈希核对。",
                            evidences=[ev],
                            confidence=Confidence.MEDIUM,
                        )
                    )
                else:
                    result.findings.append(
                        Finding(
                            id="WIN-UNSIGNED-VENDOR-SPOOF",
                            title="未签名 PE 冒充知名厂商版本信息",
                            severity=Severity.HIGH,
                            category="tampering",
                            description=f"样本 {primary_member} 未携带有效 Authenticode 签名（status={auth_status}），却在 CompanyName 声明“{company}”（命中 {matched_vendor}），高度疑似仿冒/篡改。",
                            recommendation="与官方发行版哈希及签名比对，重点核查投递渠道与落地 C2。",
                            evidences=[ev],
                            confidence=Confidence.HIGH,
                        )
                    )

        # Pre-compute MSI presence before section 9 so PE ctx.certificates() fallback never
        # borrows an outer MSI certificate when pe_dict is omitted by the bundle cap.
        container_name = _str(raw_bundle.get("container_filename")) or sample_filename or "package.msi"
        msi_raw = raw_bundle.get("msi")
        msi_dict = cast("dict[str, Any]", msi_raw) if isinstance(msi_raw, dict) else {}
        msi_omitted = bool(msi_dict.get("omitted"))
        msi_tables_missing = raw_bundle.get("msi_tables_missing") is True
        has_msi = input_kind == "windows_msi" or bool(msi_dict) or raw_bundle.get("msi_ok") is not None

        # 9) Honest Authenticode signing leads (leaf signer certs only).
        signer_subjects: list[str] = []
        signer_sha256s: list[str] = []
        cert_entries: list[dict[str, Any]] = list(cert_details[:16])
        if not cert_entries and has_pe and is_signed is True and not has_msi:
            try:
                for cert_obj in ctx.certificates()[:16]:
                    sha_obj = _str(getattr(cert_obj, "sha256", ""))
                    subj_obj = _str(getattr(cert_obj, "subject", ""))
                    iss_obj = _str(getattr(cert_obj, "issuer", ""))
                    cert_entries.append({
                        "subject": subj_obj,
                        "issuer": iss_obj,
                        "sha256": sha_obj,
                        "is_self_issued": bool(subj_obj and subj_obj == iss_obj),
                    })
            except Exception as exc:
                logger.debug("[%s] 读取上下文证书兜底失败：%s", _META_KEY, type(exc).__name__)
        emitted_sig_leads: dict[str, Lead] = {}
        for idx, cert in enumerate(cert_entries):
            subj = _str(cert.get("subject"))
            sha = _str(cert.get("sha256"))
            if subj:
                signer_subjects.append(subj)
            if sha:
                signer_sha256s.append(sha)
            if not sha and not subj:
                continue
            lead_val = sha or f"cert[{idx}]"
            is_self_issued = bool(cert.get("is_self_issued"))
            is_actionable_sig = (
                is_signed is True
                and auth_status == "cms_envelope_unverified"
                and not is_self_issued
            )
            ev = Evidence(
                source="cert",
                location=f"{loc_member}#authenticode",
                snippet=f"subject={subj} issuer={_str(cert.get('issuer'))} sha256={sha}",
            )
            pe_lead = Lead(
                category=LeadCategory.SIGNING,
                value=lead_val,
                subject=subj or None,
                where_to_request="代码签名证书签发 CA 机构 / 微软代码签名协查通道",
                evidence_to_obtain=[
                    "该代码签名证书申请企业/个人实名 KYC 资料、经办人联系方式及签发订单",
                    "证书吊销状态（CRL/OCSP）及同主体签发历史记录",
                    "前置核验提示：静态分析仅解析 Authenticode CMS 信封，未校验 PE 摘要绑定与证书链签名，正式发函前请用 Get-AuthenticodeSignature 或 osslsigncode 复核",
                ],
                confidence=Confidence.MEDIUM if is_actionable_sig else Confidence.LOW,
                source_refs=[ev],
                notes=f"Authenticode CMS 状态={auth_status}（仅解析信封，未校验证书链与吊销） sha256={sha}",
                advice=ADVICE_INVESTIGATE if is_actionable_sig else ADVICE_REVIEW,
            )
            emitted_sig_leads[lead_val] = pe_lead
            result.leads.append(pe_lead)

        # 9b) Distinct outer MSI Authenticode signing leads.
        raw_msi_signed = raw_bundle.get("msi_is_signed")
        msi_auth_status = _str(raw_bundle.get("msi_authenticode_status")) or _str(msi_dict.get("authenticode_status"))
        msi_is_signed: bool | None = None
        if has_msi:
            if raw_bundle.get("msi_ok") is False:
                msi_is_signed = None
                msi_auth_status = "unknown"
            elif msi_auth_status == "cms_unexamined" or (msi_omitted and not msi_auth_status):
                msi_is_signed = None
                msi_auth_status = msi_auth_status or "unknown"
            else:
                msi_is_signed = raw_msi_signed if isinstance(raw_msi_signed, bool) else bool(msi_dict.get("is_signed"))
                msi_auth_status = msi_auth_status or "unsigned"
        msi_signer_subjects: list[str] = []
        msi_signer_sha256s: list[str] = []
        msi_certs = [
            cast("dict[str, Any]", c)
            for c in (msi_dict.get("cert_details") or [])
            if isinstance(c, dict)
        ] if not msi_omitted else []
        for idx, cert in enumerate(msi_certs[:16]):
            subj = _str(cert.get("subject"))
            sha = _str(cert.get("sha256"))
            if subj:
                msi_signer_subjects.append(subj)
                if not has_pe and subj not in signer_subjects:
                    signer_subjects.append(subj)
            if sha:
                msi_signer_sha256s.append(sha)
                if not has_pe and sha not in signer_sha256s:
                    signer_sha256s.append(sha)
            if not sha and not subj:
                continue
            lead_val = sha or f"msi-cert[{idx}]"
            is_self_issued = bool(cert.get("is_self_issued"))
            is_actionable_msi = (
                msi_is_signed is True
                and msi_auth_status == "cms_envelope_unverified"
                and not is_self_issued
            )
            ev = Evidence(
                source="cert",
                location=f"{container_name}#msi-authenticode",
                snippet=f"msi_subject={subj} issuer={_str(cert.get('issuer'))} sha256={sha}",
            )
            if lead_val in emitted_sig_leads:
                existing = emitted_sig_leads[lead_val]
                existing.source_refs.append(ev)
                if is_actionable_msi and existing.advice != ADVICE_INVESTIGATE:
                    existing.confidence = Confidence.MEDIUM
                    existing.advice = ADVICE_INVESTIGATE
                    msi_note = f"MSI Authenticode CMS 状态={msi_auth_status} sha256={sha}"
                    existing.notes = f"{existing.notes}; {msi_note}" if existing.notes else msi_note
                continue
            msi_lead = Lead(
                category=LeadCategory.SIGNING,
                value=lead_val,
                subject=subj or None,
                where_to_request="代码签名证书签发 CA 机构 / 微软代码签名协查通道",
                evidence_to_obtain=[
                    "该 MSI 代码签名证书申请企业/个人实名 KYC 资料、经办人联系方式及签发订单",
                    "证书吊销状态（CRL/OCSP）及同主体签发历史记录",
                    "前置核验提示：静态分析仅解析 MSI \\x05DigitalSignature CMS 信封，未校验 MSI 摘要绑定与证书链签名，正式发函前请用 Get-AuthenticodeSignature 或 osslsigncode 复核",
                ],
                confidence=Confidence.MEDIUM if is_actionable_msi else Confidence.LOW,
                source_refs=[ev],
                notes=f"MSI Authenticode CMS 状态={msi_auth_status}（仅解析信封，未校验证书链与吊销） sha256={sha}",
                advice=ADVICE_INVESTIGATE if is_actionable_msi else ADVICE_REVIEW,
            )
            emitted_sig_leads[lead_val] = msi_lead
            result.leads.append(msi_lead)

        # 10) Companion DLL sideloading pair (signed host PE + unsigned sibling imported non-system DLL).
        # Never flag cms_unexamined or unknown DLLs as unsigned.
        sideload_raw = raw_bundle.get("sideload_candidates")
        sideload_candidates = [
            cast("dict[str, Any]", item)
            for item in (sideload_raw if isinstance(sideload_raw, list) else [])
            if isinstance(item, dict)
        ][:16]
        unsigned_siblings = [
            d for d in sideload_candidates
            if d.get("pe_ok") is True
            and d.get("is_signed") is False
            and _str(d.get("authenticode_status")) == "unsigned"
        ]
        if any(
            _str(d.get("authenticode_status")) in {"cms_signer_cert_missing", "cms_unexamined", "unknown"}
            for d in sideload_candidates
        ):
            coverage_gaps.append("sideload_dll_sig_unresolved")
        if is_signed is True and unsigned_siblings:
            has_ambig = any(bool(d.get("ambiguous_case_collision")) for d in unsigned_siblings)
            sib_desc = ", ".join(
                f"{_str(d.get('member')) or _str(d.get('dll'))}(sha256={_str(d.get('sha256'))[:16]})"
                for d in unsigned_siblings[:8]
            )
            ambig_note = "（注意：归档中存在大小写同名 DLL 冲突，已逐一检查并按保守置信度标注）" if has_ambig else ""
            dir_unverified = any(d.get("same_directory") == "unverified" for d in unsigned_siblings)
            if dir_unverified:
                ambig_note += "（MSI 部署目录未经 Directory 表核实，同目录为推定）"
            ev = Evidence(
                source="native",
                location=f"{loc_member}#sideload",
                snippet=f"host={primary_member} unsigned_dlls={sib_desc}",
            )
            result.findings.append(
                Finding(
                    id="WIN-DLL-SIDELOADING-PAIR",
                    title="检测到疑似 DLL 侧载组合（已签名主程序 + 同目录未签名导入 DLL）",
                    severity=Severity.HIGH,
                    category="tampering",
                    description=f"携带 Authenticode 签名的主程序 {primary_member} 直接导入了同目录未签名非系统 DLL：{sib_desc}，高度符合白加黑 DLL 侧载特征。{ambig_note}",
                    recommendation="重点提取未签名伴生 DLL 的导出表、恶意载荷与外联 C2，并核对主程序是否为正版白文件。",
                    evidences=[ev],
                    confidence=Confidence.MEDIUM if (has_ambig or dir_unverified) else Confidence.HIGH,
                )
            )

        # 11) Suspicious MSI CustomAction (inspect all retained rows before preview slicing).
        msi_cas_raw = msi_dict.get("custom_actions") if (has_msi and not msi_omitted) else []
        msi_cas = [
            cast("dict[str, Any]", c)
            for c in (msi_cas_raw if isinstance(msi_cas_raw, list) else [])
            if isinstance(c, dict)
        ]
        total_ca_count = max(_nonneg_int(raw_bundle.get("msi_custom_action_count")), len(msi_cas))
        if has_msi and not msi_omitted and (
            msi_dict.get("custom_actions_preview_truncated") is True or total_ca_count > len(msi_cas)
        ):
            coverage_gaps.append("msi_custom_actions_truncated")
        suspicious_cas: list[str] = []
        for ca in msi_cas:
            atype_raw = ca.get("action_type")
            atype = atype_raw if type(atype_raw) is int else 0
            base_t = atype & 0x3F
            aname = _str(ca.get("action")) or "unnamed"
            src_s = _str(ca.get("source"))
            tgt_s = _str(ca.get("target"))
            is_script_ca = base_t in _MSI_SCRIPT_ACTION_TYPES
            is_susp_exec = base_t in _MSI_EXEC_ACTION_TYPES and (
                _SUSPICIOUS_LAUNCH_RE.search(src_s) is not None
                or _SUSPICIOUS_LAUNCH_RE.search(tgt_s) is not None
            )
            if is_script_ca or is_susp_exec:
                suspicious_cas.append(f"{aname}(type={atype}, base={base_t}, src={src_s}, target={tgt_s[:200]})")
        if suspicious_cas:
            ev = Evidence(
                source="resource",
                location=f"{container_name}#$/MSI/CustomAction",
                snippet="; ".join(suspicious_cas[:6]),
            )
            result.findings.append(
                Finding(
                    id="WIN-MSI-CUSTOM-ACTION-SCRIPT",
                    title="MSI 安装包包含可疑脚本或外部命令 CustomAction",
                    severity=Severity.HIGH,
                    category="behavior",
                    description=f"MSI {container_name} 定义了 {len(suspicious_cas)} 条脚本执行（JScript/VBScript）或命中可疑命令行/下载器/URL 的 CustomAction：{'; '.join(suspicious_cas[:4])}。",
                    recommendation="审查对应 CustomAction 的 Target 与 Binary.* 内嵌脚本/载荷，提取落盘路径与 C2。",
                    evidences=[ev],
                    confidence=Confidence.HIGH,
                )
            )

        # 12) Suspicious Windows .lnk shortcut launch (inspect all retained shortcuts before preview slicing).
        lnk_raw = raw_bundle.get("lnk_files")
        all_lnk_files = [
            cast("dict[str, Any]", item)
            for item in (lnk_raw if isinstance(lnk_raw, list) else [])
            if isinstance(item, dict)
        ]
        lnk_files = all_lnk_files[:64]
        suspicious_lnks: list[tuple[str, str]] = []
        for lnk in all_lnk_files:
            member = _str(lnk.get("member")) or "shortcut.lnk"
            tgt = _str(lnk.get("target_path"))
            rel_p = _str(lnk.get("relative_path"))
            args = _str(lnk.get("arguments"))
            share = _str(lnk.get("network_share"))
            tgt_base = (tgt or rel_p).replace("\\", "/").rsplit("/", 1)[-1].lower()
            is_lolbin = tgt_base in _LNK_LOLBIN_BASES
            is_unc = bool(share) or tgt.startswith("\\\\")
            is_susp_args = _SUSPICIOUS_LAUNCH_RE.search(args) is not None or _SUSPICIOUS_LAUNCH_RE.search(tgt) is not None
            if is_lolbin or is_unc or is_susp_args:
                suspicious_lnks.append((member, f"{member}(target={tgt or rel_p}, share={share}, args={args[:200]})"))
        if suspicious_lnks:
            evidences = [
                Evidence(source="resource", location=member, snippet=desc)
                for member, desc in suspicious_lnks[:6]
            ]
            result.findings.append(
                Finding(
                    id="WIN-LNK-SUSPICIOUS-LAUNCH",
                    title="检测到可疑 Windows 快捷方式（.lnk）启动指令",
                    severity=Severity.HIGH,
                    category="behavior",
                    description=f"样本包含 {len(suspicious_lnks)} 个指向脚本宿主/LOLBin、UNC 共享或携带可疑命令行参数的快捷方式：{'; '.join(desc for _, desc in suspicious_lnks[:4])}。",
                    recommendation="核查快捷方式参数中的编码脚本、远程 URL 与 UNC 路径。",
                    evidences=evidences,
                    confidence=Confidence.HIGH,
                )
            )

        # 13) 脚本持久化与 PowerShell -EncodedCommand：命令文本来自 MSI CustomAction、.lnk 参数与样本内脚本文件。
        command_texts: list[tuple[str, str]] = [
            (f"{container_name}#$/MSI/CustomAction/{_str(ca.get('action')) or 'unnamed'}",
             f"{_str(ca.get('source'))} {_str(ca.get('target'))}")
            for ca in msi_cas
        ]
        command_texts += [
            (_str(lnk.get("member")) or "shortcut.lnk", f"{_str(lnk.get('target_path'))} {_str(lnk.get('arguments'))}")
            for lnk in all_lnk_files
        ]
        scripts, script_scan_incomplete = _script_file_texts(ctx)
        if script_scan_incomplete:
            coverage_gaps.append("windows_script_scan_incomplete")
        command_texts += scripts
        if (
            any(
                len(t) > _MAX_ENCODED_BYTES
                for _, s in command_texts
                if _POWERSHELL_HOST_RE.search(s)
                for t in _ENCODED_COMMAND_RE.findall(s)
            )
            and "windows_script_scan_incomplete" not in coverage_gaps
        ):
            coverage_gaps.append("windows_script_scan_incomplete")
        persistence, decoded = _script_persistence_and_decoded(command_texts)
        from urllib.parse import urlsplit
        from fxapk.analyzers._common import is_valid_network_url
        from fxapk.core.textutil import host_is_private

        for location, script in decoded:
            urls = sorted({
                cleaned
                for raw_u in _DECODED_URL_RE.findall(script)
                if is_valid_network_url(cleaned := raw_u.rstrip(".,;'\""))
            })
            if len(urls) > _MAX_DECODED_URLS and "windows_script_scan_incomplete" not in coverage_gaps:
                coverage_gaps.append("windows_script_scan_incomplete")
            for url in urls[:_MAX_DECODED_URLS]:
                result.endpoints.append(Endpoint(
                    value=url,
                    kind="url",
                    is_private=host_is_private(urlsplit(url).hostname or ""),
                    is_cleartext=url.lower().startswith("http://"),
                    evidences=[Evidence(source="resource", location=location, snippet="PowerShell -EncodedCommand")],
                ))
        if persistence or decoded:
            evidences = [
                Evidence(source="resource", location=loc, snippet="脚本持久化或编码命令")
                for loc, text in [*persistence, *decoded][:6]
            ]
            kinds = sorted({kind for kind, _ in _PERSISTENCE_PATTERNS
                            for _, text in [*persistence, *decoded] if _PERSISTENCE_RE[kind].search(text)})
            result.findings.append(
                Finding(
                    id="WIN-SCRIPT-PERSISTENCE",
                    title="检测到脚本持久化或编码 PowerShell 命令",
                    severity=Severity.HIGH,
                    category="behavior",
                    description=(
                        f"命令文本中发现持久化写入（{('、'.join(kinds)) or '无'}），"
                        f"解码 {len(decoded)} 条 -EncodedCommand 载荷。"
                    ),
                    recommendation="核对持久化项写入的程序路径与解码后脚本里的下载地址、C2 与落盘路径。",
                    evidences=evidences,
                    confidence=Confidence.HIGH,
                )
            )

        # Coverage gap accounting.
        if raw_bundle.get("installer_overlay") in {"nsis", "inno_setup", "7z_sfx"}:
            coverage_gaps.append("pe_installer_overlay_unextracted")
        if pe_errors or pe_ok is False:
            coverage_gaps.append("pe_parse_incomplete")
        if mapped_section_count == 0 and pe_dict and not pe_omitted:
            coverage_gaps.append("pe_no_mapped_segments")
        if is_packed:
            coverage_gaps.append("pe_packed_or_high_entropy")
        if any(w == "string_budget_reached" or w == "record_budget_reached" for w in (*pe_warns, *warnings)):
            coverage_gaps.append("pe_string_budget_reached")
        if any(
            w.startswith(("section_scan_budget_reached:", "strings_skipped:truncated_at_boundary="))
            for w in pe_warns
        ):
            coverage_gaps.append("pe_section_scan_budget_reached")
        if any(w.startswith("strings_skipped:overlong=") for w in pe_warns):
            coverage_gaps.append("pe_overlong_strings_skipped")
        if any(
            w in _INCOMPLETE_PE_WARN_EXACT or w.startswith(_INCOMPLETE_PE_WARN_PREFIXES)
            for w in pe_warns
        ):
            coverage_gaps.append("pe_parse_incomplete")
        if raw_bundle.get("has_unrecognized_overlay") is True:
            coverage_gaps.append("pe_unrecognized_overlay")
        if raw_bundle.get("asar_ok") is False:
            coverage_gaps.append("asar_parse_failed")
        if raw_bundle.get("asar_too_large") is True:
            coverage_gaps.append("asar_too_large")
        if raw_bundle.get("asar_truncated") is True:
            coverage_gaps.append("asar_truncated")
        if _nonneg_int(raw_bundle.get("asar_skipped_entries")) > 0:
            coverage_gaps.append("asar_entries_skipped")
        if _nonneg_int(raw_bundle.get("asar_missing_unpacked")) > 0:
            coverage_gaps.append("asar_unpacked_missing")
        if raw_bundle.get("pyi_ok") is False:
            coverage_gaps.append("pyinstaller_parse_failed")
        if raw_bundle.get("pyi_truncated") is True:
            coverage_gaps.append("pyinstaller_truncated")
        if _nonneg_int(raw_bundle.get("pyi_skipped_entries")) > 0:
            coverage_gaps.append("pyinstaller_entries_skipped")
        if secondary_pe_count > 0:
            coverage_gaps.append("secondary_pe_uninspected")
        if _nonneg_int(raw_bundle.get("archived_native_count")) > 0:
            coverage_gaps.append("archived_native_uninspected")
        if type(raw_bundle.get("in_root_excluded_count")) is int and int(raw_bundle["in_root_excluded_count"]) > 0:
            coverage_gaps.append("directory_members_excluded")
        if type(raw_bundle.get("in_root_excluded_native_count")) is int and int(raw_bundle["in_root_excluded_native_count"]) > 0:
            coverage_gaps.append("directory_native_members_excluded")
        if "directory_enumeration_incomplete" in warnings:
            coverage_gaps.append("directory_enumeration_incomplete")
        if raw_bundle.get("msi_ok") is False:
            coverage_gaps.append("msi_parse_incomplete")
        if msi_tables_missing:
            coverage_gaps.append("msi_tables_missing")
        if raw_bundle.get("msi_truncated") is True:
            coverage_gaps.append("msi_truncated")
        if _nonneg_int(raw_bundle.get("msi_external_cab_count")) > 0:
            coverage_gaps.append("msi_external_cab_missing")
        if _nonneg_int(raw_bundle.get("msi_unsupported_cab_count")) > 0:
            coverage_gaps.append("msi_cab_compression_unsupported")
        zip_enc_cnt = _nonneg_int(raw_bundle.get("zip_encrypted_count"))
        zip_unsup_cnt = _nonneg_int(raw_bundle.get("zip_unsupported_compression_count"))
        zip_unsafe_cnt = _nonneg_int(raw_bundle.get("zip_unsafe_member_count"))
        zip_excl_cnt = _nonneg_int(raw_bundle.get("zip_excluded_count"))
        if zip_enc_cnt > 0:
            coverage_gaps.append("zip_encrypted_members")
        if zip_unsup_cnt > 0:
            coverage_gaps.append("zip_unsupported_compression")
        if zip_unsafe_cnt > 0:
            coverage_gaps.append("zip_unsafe_members_excluded")
        if zip_excl_cnt > 0:
            coverage_gaps.append("zip_members_excluded")
        if _nonneg_int(raw_bundle.get("shortcut_parse_failed")) > 0:
            coverage_gaps.append("shortcut_parse_failed")
        omitted_keys = raw_bundle.get("omitted_keys")
        if isinstance(omitted_keys, list):
            for ok_key in cast("list[Any]", omitted_keys):
                if isinstance(ok_key, str) and ok_key:
                    coverage_gaps.append(f"bundle_omitted:{ok_key}")
        if raw_bundle.get("omitted"):
            coverage_gaps.append("bundle_json_cap")

        summary: dict[str, Any] = {
            "kind": input_kind,
            "primary_member": primary_member,
            "arch": arch,
            "is_64": is_64,
            "is_dll": is_dll,
            "subsystem_name": subsystem_name,
            "timestamp": timestamp,
            "imphash": imphash,
            "is_signed": is_signed if has_pe else msi_is_signed,
            "authenticode_status": auth_status if has_pe else (msi_auth_status or "not_applicable"),
            "authenticode_verification": _str(pe_dict.get("authenticode_verification")) if has_pe else "",
            "authenticode_verified_signer_sha256": (
                _str(pe_dict.get("authenticode_verified_signer_sha256")) if has_pe else ""
            ),
            "is_packed": is_packed,
            "is_dotnet": is_dotnet,
            "dotnet_runtime_version": dotnet_runtime_version,
            "dotnet_mvid": dotnet_mvid,
            "is_go": is_go,
            "go_version": go_version,
            "go_build_sha256": _str(pe_dict.get("go_build_sha256")) if has_pe else "",
            "is_rust": is_rust,
            "packager": packager,
            "requested_execution_level": req_level,
            "ui_access": ui_access,
            "overlay_offset": overlay_offset,
            "overlay_size": overlay_size,
            "section_count": len(sections),
            "import_dll_count": import_dll_count,
            "import_count": import_count,
            "export_count": export_count,
            "secondary_pe_count": secondary_pe_count,
            "pdb_paths": pdb_paths[:16],
            "pdb_guids": pdb_guids[:16],
            "version_info": version_info,
            "suspicious_imports": sorted(set(inj_hits + cred_hits + pers_hits))[:64],
            "signer_subjects": signer_subjects,
            "signer_sha256s": signer_sha256s,
            "coverage_gaps": sorted(set(coverage_gaps)),
            "warnings": warnings[:64],
        }
        if isinstance(mapped_section_count, int):
            summary["mapped_section_count"] = mapped_section_count
        if cert_details:
            summary["cert_details"] = cert_details[:16]
        if sections:
            summary["sections"] = [
                {
                    "name": _str(s.get("name")),
                    "raw_size": int(s.get("raw_size") or 0),
                    "virtual_size": int(s.get("virtual_size") or 0),
                    "entropy": round(float(s.get("entropy") or 0.0), 3),
                    "executable": bool(s.get("executable")),
                    "writable": bool(s.get("writable")),
                }
                for s in sections[:64]
            ]
        if has_msi:
            summary["msi_is_signed"] = msi_is_signed
            summary["msi_authenticode_status"] = msi_auth_status
            summary["pe_authenticode_status"] = auth_status
            if not msi_omitted and msi_dict:
                props_raw = msi_dict.get("properties")
                props_clean: dict[str, str] = {}
                if isinstance(props_raw, dict):
                    props_items = cast("dict[Any, Any]", props_raw)
                    props_clean = {str(k): str(v) for k, v in list(props_items.items())[:64]}
                    for k, v in props_items.items():
                        ks = str(k)
                        if ks.strip().casefold() == "msihiddenproperties" and ks not in props_clean:
                            props_clean[ks] = str(v)
                            break
                sinfo_raw = msi_dict.get("summary_info")
                sinfo_clean = (
                    {str(k): str(v) for k, v in list(cast("dict[Any, Any]", sinfo_raw).items())[:32]}
                    if isinstance(sinfo_raw, dict)
                    else {}
                )
                summary["msi"] = {
                    "ok": bool(msi_dict.get("ok")) and not msi_tables_missing,
                    "cfb_version": _nonneg_int(msi_dict.get("cfb_version")),
                    "codepage": _nonneg_int(msi_dict.get("codepage")),
                    "is_signed": msi_is_signed,
                    "authenticode_status": msi_auth_status,
                    "signer_subjects": msi_signer_subjects,
                    "signer_sha256s": msi_signer_sha256s,
                    "properties": props_clean,
                    "summary_info": sinfo_clean,
                    "custom_actions": msi_cas[:64],
                    "custom_action_count": total_ca_count,
                    "internal_cabinets": [str(x) for x in (msi_dict.get("internal_cabinets") or [])[:64]],
                    "external_cabinets": [str(x) for x in (msi_dict.get("external_cabinets") or [])[:64]],
                    "cab_names": [str(x) for x in (msi_dict.get("cab_names") or [])[:64]],
                    "cab_compression_types": [str(x) for x in (msi_dict.get("cab_compression_types") or [])[:16]],
                    "cab_file_count": _nonneg_int(msi_dict.get("cab_file_count")),
                    "binary_stream_count": _nonneg_int(msi_dict.get("binary_stream_count")),
                    "truncated": bool(msi_dict.get("truncated")),
                }
        if sideload_candidates:
            summary["sideload_candidates"] = sideload_candidates
        extracted = raw_bundle.get("sideload_strings_extracted")
        if isinstance(extracted, list):
            summary["sideload_strings_extracted"] = [m for m in cast("list[Any]", extracted) if isinstance(m, str)][:2]
        if lnk_files:
            summary["lnk_files"] = lnk_files
            summary["lnk_file_count"] = len(all_lnk_files)
        url_raw = raw_bundle.get("url_shortcuts")
        url_shortcuts = [
            cast("dict[str, Any]", item)
            for item in (url_raw if isinstance(url_raw, list) else [])
            if isinstance(item, dict)
        ][:64]
        if url_shortcuts:
            summary["url_shortcuts"] = url_shortcuts
        if input_kind == "windows_zip":
            if zip_enc_cnt > 0:
                summary["zip_encrypted_count"] = zip_enc_cnt
            if zip_excl_cnt > 0:
                summary["zip_excluded_count"] = zip_excl_cnt
        result.meta[_META_KEY] = summary
        return result
