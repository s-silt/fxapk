"""配置键值分析器 —— 把 App 里**真实配置的 key=value** 抠出来并归属到调证主体。

★ 最高价值模块：报告必须显示 'GETUI_APPID=DVRqpR8NztAJAfq8f4dbv3' 这种**具体值**，
  而不是只说"检测到个推 SDK"。每抠到一个 key=value → 一条 CONFIG_KEY 调证线索，
  并按 rules/config_keys.yaml 把它绑定到一家可调证公司（个推 / DCloud / 腾讯 …）。

职责（见任务说明）：
- 数据源（都走 AnalysisContext 公开接口，禁止 import androguard）：
    1. ctx.manifest_xml 里所有 <meta-data> 的 android:name / android:value
       （resource 引用 @xxx 记为 value="@资源引用"）。安全解析防 XXE。
       受保护云/SaaS 精确键若仅为资源引用（android:resource 任意值，或 android:value="@..."），按来源标记
       整条丢弃：不产脱敏候选，也不回落为原值线索 / Finding（不解析引用）。
    2. uni-app：assets/apps/*/www/manifest.json —— 提 id(__UNI__*)/name/version/
       description/developer；含 'confusion' 字段 → Finding(MEDIUM, 代码加密)。
    3. assets/data/dcloud_control.xml、dcloud_uniplugins.json、res/values/strings.xml
       里疑似配置键值（name=value）。
- 每个 key=value → Lead(category=CONFIG_KEY, value="name=value", subject=厂商,
  where_to_request=厂商, evidence_to_obtain=规则兜底, confidence=HIGH, advice="建议调证")。
- 敏感凭据（名字含 SECRET/APPKEY/APP_SECRET/PRIVATE/KEY/TOKEN）额外产 Finding(HIGH, secret)。
- meta：config_key_count / uni_appid / uni_app_name / uni_encrypted。

约束：
- 只依赖 AnalysisContext 公开接口；用 xml.etree 安全解析（防 XXE）。
- 逐源 try/except + logging，单源失败不影响其余；无配置 → 干净返回 error=None。
- 全程 type hints。
"""

from __future__ import annotations

import json
import logging
import re
import xml.parsers.expat as expat
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import TYPE_CHECKING, Any

from fxapk.analyzers._common import as_str_list as _as_str_list
from fxapk.core import arsc_strings as _arsc_strings
from fxapk.core.arsc_strings import (
    ResourceStringTable,
    extract_resource_strings,
    is_binary_axml,
    is_values_strings_xml_path,
    parse_arsc_strings,
)
from fxapk.core.axml_stream import AxmlStreamError, BytesSliceStream, parse_axml_to_etree
from fxapk.core.leads import cloud_credential_provider_routing
from fxapk.core.redact import safe_exception_diagnostic, safe_exception_text
from fxapk.core.models import (
    AnalyzerResult,
    Confidence,
    Evidence,
    Finding,
    Lead,
    LeadCategory,
    Severity,
)
from fxapk.core.registry import BaseAnalyzer, load_rules
from fxapk.core.secrets import (
    SecretRules,
    is_protected_cloud_key as is_protected_cloud_key,
    is_real_secret,
    is_secret_config_value as is_secret_config_value,
    load_secret_rules,
)
from fxapk.core.xmlutil import UnsafeXmlError as _UnsafeXmlError
from fxapk.core.xmlutil import android_attr as _android_attr
from fxapk.core.xmlutil import safe_fromstring as _safe_fromstring

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

_RULES_NAME = "config_keys"

# value 片段截断长度（写入 Evidence.snippet）。
_SNIPPET_MAX = 200

# 单份额外配置文件 / uni-app manifest 读取上限（防恶意超大配置耗尽内存）。
MAX_CONFIG_FILE_BYTES: int = 8 * 1024 * 1024
_MAX_CONFUSION_DEPTH: int = 64
_MAX_CONFUSION_NODES: int = 10_000

# uni-app manifest.json 路径模式（assets/apps/<__UNI__xxx>/www/manifest.json）。
_UNI_MANIFEST_GLOB = "assets/apps/*/www/manifest.json"

# 额外探查的疑似配置文件（大小写不敏感）。
#
# ★匹配必须锚在**路径末尾**，绝不能用子串：脱壳产物里见过投毒资源
# ``res/values/strings.xml/<畸形 Unicode 路径>.png``——子串匹配会把它当成 strings.xml
# 送进 XML parser，每个文件刷一整坨 ExpatError traceback，而汇总仍写 error=0。
# 目录名恰好叫 strings.xml 是合法 zip 条目，投毒方正是利用了这一点。
_EXTRA_CONFIG_FILES: tuple[str, ...] = (
    "assets/data/dcloud_control.xml",
    "assets/data/dcloud_uniplugins.json",
    "res/values/strings.xml",
)


def _match_extra_config(path: str) -> str | None:
    """路径是否为待探查的额外配置文件；是则返回命中的目标名，否则 None。

    严格锚定 APK 根路径（或 AAB ``base/`` 根前缀）：支持
    ``assets/data/dcloud_control.xml``、``assets/data/dcloud_uniplugins.json``、
    ``res/values/strings.xml`` 与 ``res/values-<qualifier>/strings.xml``。
    拒绝任意伪造目录前缀（如 ``evil/res/values/strings.xml``）、含 ``..``、
    空路径段、NUL 及目录投毒形态。
    """
    if not isinstance(path, str) or not path:
        return None
    low = path.replace("\\", "/").lower()
    if "\x00" in low:
        return None
    segments = low.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        return None
    rel = low.removeprefix("base/")
    for target in _EXTRA_CONFIG_FILES:
        if rel == target:
            return target
    if is_values_strings_xml_path(rel):
        return "res/values-*/strings.xml"
    return None

# 敏感凭据 key 名特征（命中 → 额外 Finding(HIGH, secret)）。
_SECRET_TOKENS: tuple[str, ...] = (
    "SECRET",
    "APPKEY",
    "APP_SECRET",
    "PRIVATE",
    "KEY",
    "TOKEN",
)

# 默认兜底证据（规则 meta 缺失时使用）。
_DEFAULT_EVIDENCE_TO_OBTAIN: tuple[str, ...] = (
    "凭该 AppID/AppKey/渠道号向厂商调取：开发者账号实名、应用注册主体、调用/下发日志",
)

_DEFAULT_UNKNOWN_SUBJECT = "待核（应用配置）"

_DEC_APP_RES_ID_RE = re.compile(r"^[0-9]{10}$")
_APP_RES_ID_MIN = 0x7F000000
_APP_RES_ID_MAX = 0x7FFFFFFF
_NON_CREDENTIAL_RESOURCE_TYPES: frozenset[str] = frozenset({"bool", "integer", "xml"})
_NON_CREDENTIAL_GENERAL_RESOURCE_TYPES: frozenset[str] = frozenset({"bool", "xml"})

# 调证研判建议三态。
_ADVICE_NEED = "建议调证"
_ADVICE_SKIP = "无需调证"
_ADVICE_REVIEW = "待核"

# 框架 / 系统样板 meta-data:这些不是调证线索(平台初始化/显示配置/版本号),
# 命中(前缀或子串)→"无需调证",避免淹没真正的 AppID/AppKey/渠道等凭据线索。
_BOILERPLATE_PREFIXES: tuple[str, ...] = (
    "androidx.",
    "android.",
    "com.google.",
    "com.facebook.soloader",
    "com.android.",
    "flutterembedding",
    "io.flutter",
)
_BOILERPLATE_SUBSTRINGS: tuple[str, ...] = (
    "notch",
    "soloader",
    "input_mode",
    "default_language",
    "lazy_init",
    "sdk_version",
    "max_aspect",
    "file_provider",
    "splashscreen",
    "statusbar",
    "screenorientation",
    "version_code",
    "build_version",
    "glide",
    "workmanager",
    "lifecycle",
    "profileinstaller",
    "emoji",
    "startup",
)
# 强凭据 / 调证线索特征(命中 → 建议调证,即便未匹配到具体厂商)。
_CREDENTIAL_MARKERS: tuple[str, ...] = (
    "appid", "app_id", "appkey", "app_key", "appsecret", "app_secret",
    "secret", "token", "channel", "__uni__", "mch", "partner",
    "access_key", "accesskey", "api_key", "apikey", "client_id", "client_secret",
    "push_app", "getui", "umeng", "jpush", "wx", "qq_", "alipay", "miid", "mi_app",
)


def _truncate(text: str, limit: int = _SNIPPET_MAX) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "…"


# ---------------------------------------------------------------------------
# 规则
# ---------------------------------------------------------------------------


@dataclass
class _Pattern:
    """单条 key → 厂商映射规则（从 YAML 规整而来）。"""

    sdk: str
    subject: str
    prefixes: list[str] = field(default_factory=list)
    exact: list[str] = field(default_factory=list)
    contains: list[str] = field(default_factory=list)


@dataclass
class _ConfigKey:
    """抠出的一条配置键值及其来源。"""

    name: str
    value: str
    source: str  # manifest|resource
    location: str  # meta-data 名 / 文件路径
    #: 仅资源引用（manifest android:resource，或 android:value="@..."），非字面量值。
    reference: bool = False
    #: 从 ARSC 解析得到的资源类型（``string`` / ``integer`` / ``bool`` / ``xml``），字面量为 None。
    resource_type: str | None = None
    #: XML 资源引用未能绑定到当前 APK 成员时的原因（missing / unsafe_path / ambiguous / unbound）。
    unbound_reason: str | None = None
    #: ARSC 别名引用解析失败原因（cycle / type_mismatch / missing / hop_cap / step_cap）。
    ref_error: str | None = None
    #: 显式定义为 Android ``@null`` 的资源引用（非读取失败，也不作为凭据）。
    explicit_null: bool = False


class ConfigKeysAnalyzer(BaseAnalyzer):
    """抠出 App 真实配置 key=value，归属到调证主体，产出 CONFIG_KEY 线索。"""

    name: str = "config_keys"
    meta_key_categories = {
        'config_key_count': 'record',
        'config_keys_budget_exhausted': 'coverage',
        'config_keys_input_errors': 'coverage',
        'config_keys_oversize_skipped': 'coverage',
        'config_keys_read_failed': 'coverage',
        'uni_app_name': 'signal',
        'uni_appid': 'signal',
        'uni_encrypted': 'signal',
    }
    meta_keys = frozenset(meta_key_categories)
    requires: list[str] = []  # 纯静态解析，永远可用

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)

        patterns, default_evidence, unknown_subject = self._load_rules()
        secret_rules = load_secret_rules()
        protected_cloud_rules = self._load_protected_cloud_key_rules()
        protected_cloud_keys = frozenset(protected_cloud_rules)
        keys: list[_ConfigKey] = []

        input_errors: dict[str, int] = {}
        extra_arsc_tables: list[tuple[str, ResourceStringTable]] = []
        base_arsc_loc_prefix: list[str] = ["resources.arsc"]
        split_manifest_failures: list[int] = [0]
        split_arsc_oversize_skipped: list[int] = [0]

        arsc_table: ResourceStringTable | None = None
        try:
            arsc_table = extract_resource_strings(ctx)
        except Exception:  # noqa: BLE001 — ARSC 提取失败不影响其余源
            logger.exception("[%s] 加载资源字符串表失败", self.name)

        # 1) manifest <meta-data>（逐源 try/except；拆分包按各分包独立 manifest + ARSC 绑定）。
        try:
            keys.extend(
                self._from_manifest(
                    ctx,
                    arsc_table,
                    input_errors=input_errors,
                    extra_arsc_tables=extra_arsc_tables,
                    base_arsc_loc_prefix=base_arsc_loc_prefix,
                    split_manifest_failures=split_manifest_failures,
                    split_arsc_oversize_skipped=split_arsc_oversize_skipped,
                )
            )
        except Exception:
            logger.exception("[%s] 解析 manifest <meta-data> 失败", self.name)

        # 2) uni-app manifest.json（顺带提取 id/name/version/confusion 等 meta + Finding）。
        try:
            keys.extend(self._from_uni_app(ctx, result))
        except Exception:
            logger.exception("[%s] 解析 uni-app manifest.json 失败", self.name)

        # 3) 额外配置文件（dcloud_control.xml / dcloud_uniplugins.json / res/values*/strings.xml）。
        #    单文件解析错误按类型聚合，最终进 meta——"部分输入不可解析"不能被
        #    "分析器 ran / error=0" 盖过去（分析器确实跑完了，但有输入没读懂）。
        try:
            keys.extend(
                self._from_extra_files(
                    ctx,
                    input_errors,
                    patterns=patterns,
                    secret_rules=secret_rules,
                    protected_cloud_keys=protected_cloud_keys,
                )
            )
        except Exception:
            logger.exception("[%s] 解析额外配置文件失败", self.name)

        # 4) resources.arsc 编译字符串表（仅保留命中前缀规则 / 真凭据 / 受保护云键的条目，防 UI 串淹没）。
        all_arsc_tables: list[tuple[str, ResourceStringTable]] = []
        if arsc_table is not None:
            all_arsc_tables.append((base_arsc_loc_prefix[0], arsc_table))
        all_arsc_tables.extend(extra_arsc_tables)
        oversize_skipped_count = split_arsc_oversize_skipped[0]
        read_failed_count = split_manifest_failures[0]
        for arsc_loc_prefix, tbl in all_arsc_tables:
            if tbl.entries:
                try:
                    keys.extend(
                        self._from_arsc_strings(
                            tbl,
                            patterns,
                            secret_rules,
                            protected_cloud_keys,
                            location_prefix=arsc_loc_prefix,
                        )
                    )
                except Exception:  # noqa: BLE001 — 单源失败不影响其余
                    logger.exception("[%s] 扫描 resources.arsc 字符串表失败", self.name)
            if tbl.strings_truncated:
                input_errors["arsc_strings_truncated"] = (
                    input_errors.get("arsc_strings_truncated", 0) + 1
                )
            if tbl.typed_truncated:
                input_errors["arsc_typed_truncated"] = (
                    input_errors.get("arsc_typed_truncated", 0) + 1
                )
            if tbl.dense_id_overflow:
                input_errors["arsc_dense_id_overflow"] = (
                    input_errors.get("arsc_dense_id_overflow", 0) + 1
                )
            if tbl.strings_truncated or tbl.typed_truncated or tbl.dense_id_overflow:
                result.meta["config_keys_budget_exhausted"] = True
            if tbl.structure_truncated:
                input_errors["arsc_structure_truncated"] = (
                    input_errors.get("arsc_structure_truncated", 0) + 1
                )
                read_failed_count += 1
            if tbl.arsc_oversize_skipped:
                input_errors["arsc_oversize_skipped"] = (
                    input_errors.get("arsc_oversize_skipped", 0) + 1
                )
                oversize_skipped_count += 1
            if tbl.arsc_read_failed:
                input_errors["arsc_read_failed"] = (
                    input_errors.get("arsc_read_failed", 0) + 1
                )
                read_failed_count += 1

        for ck in keys:
            if ck.unbound_reason is not None:
                err_key = f"arsc_xml_unbound_{ck.unbound_reason}"
                input_errors[err_key] = input_errors.get(err_key, 0) + 1
                read_failed_count += 1
            elif ck.ref_error is not None:
                err_key = f"arsc_ref_{ck.ref_error}"
                input_errors[err_key] = input_errors.get(err_key, 0) + 1
                read_failed_count += 1
        if oversize_skipped_count > 0:
            result.meta["config_keys_oversize_skipped"] = oversize_skipped_count
        if read_failed_count > 0:
            result.meta["config_keys_read_failed"] = read_failed_count

        if input_errors:
            result.meta["config_keys_input_errors"] = dict(input_errors)
            logger.warning(
                "[%s] %d 份候选配置文件无法解析（%s）——该层输入不完整",
                self.name,
                sum(input_errors.values()),
                "，".join(f"{k}×{v}" for k, v in sorted(input_errors.items())),
            )

        # 受保护云键值缺失 / 空 / 纯空白，或仍为无法解析的资源引用：跳过，不产空壳线索；
        # 但已识别为 XML 成员绑定失败或 ARSC 别名解析失败（cycle/type_mismatch 等）的条目保留，走低置信失败分支留痕。
        keys = [
            ck
            for ck in keys
            if not self._is_protected_cloud_config_key(ck.name, protected_cloud_keys)
            or ck.unbound_reason is not None
            or ck.ref_error is not None
            or (ck.value.strip() and not ck.reference and ck.value.strip() != "@资源引用")
        ]
        # 去重（同 name+value+location 只保留一条）。
        keys = self._dedup(keys)

        # 每个 key=value → 一条 CONFIG_KEY Lead；敏感凭据额外 Finding。
        for ck in keys:
            try:
                if ck.unbound_reason is not None or ck.ref_error is not None:
                    result.leads.append(
                        self._build_lead(ck, patterns, default_evidence, unknown_subject)
                    )
                    continue
                if self._is_protected_cloud_config_key(ck.name, protected_cloud_keys):
                    if ck.resource_type in _NON_CREDENTIAL_RESOURCE_TYPES:
                        result.leads.append(
                            self._build_non_credential_typed_lead(
                                ck, default_evidence, unknown_subject
                            )
                        )
                        continue
                    rule_info = protected_cloud_rules.get(ck.name.strip().lower())
                    result.leads.append(self._build_protected_cloud_lead(ck, rule_info))
                    secret_finding = self._maybe_secret_finding(
                        ck, secret_rules, is_protected_cloud=True
                    )
                    if secret_finding is not None:
                        result.findings.append(secret_finding)
                    continue
                lead = self._build_lead(ck, patterns, default_evidence, unknown_subject)
                result.leads.append(lead)
                secret_finding = self._maybe_secret_finding(ck, secret_rules)
                if secret_finding is not None:
                    result.findings.append(secret_finding)
            except Exception:
                logger.exception("[%s] 构造 Lead/Finding 失败：%s", self.name, ck.name)
        result.meta["config_key_count"] = len(keys)
        logger.info("[%s] 抠出 %d 条配置键值", self.name, len(keys))
        return result

    # ------------------------------------------------------------------
    # 数据源 1：manifest <meta-data>
    # ------------------------------------------------------------------

    def _extract_manifest_meta_data(
        self,
        root: Any,
        arsc_table: ResourceStringTable | None,
        *,
        location_prefix: str = "",
        unconfirmed_split_reason: str | None = None,
    ) -> list[_ConfigKey]:
        keys: list[_ConfigKey] = []
        # <meta-data> 可出现在 application / activity / service 等下，统一全树遍历。
        for elem in root.iter():
            tag = elem.tag
            # 兼容带命名空间的 tag（理论上 meta-data 无前缀）。
            local = tag.rsplit("}", 1)[-1] if "}" in tag else tag
            if local != "meta-data":
                continue
            name = _android_attr(elem, "name")
            if not name:
                continue
            cleaned_name = name.strip()
            value = _android_attr(elem, "value")
            resource = _android_attr(elem, "resource")
            display, reference, resource_type, unbound_reason, ref_error, explicit_null = self._resolve_manifest_detail(
                value,
                resource,
                arsc_table,
                unconfirmed_split_reason=unconfirmed_split_reason,
            )
            keys.append(
                _ConfigKey(
                    name=cleaned_name,
                    value=display,
                    source="manifest",
                    location=f"{location_prefix}meta-data[{cleaned_name}]",
                    reference=reference,
                    resource_type=resource_type,
                    unbound_reason=unbound_reason,
                    ref_error=ref_error,
                    explicit_null=explicit_null,
                )
            )
        return keys

    def _from_split_manifests(
        self,
        ctx: "AnalysisContext",
        split_bundle: Any,
        base_arsc_table: ResourceStringTable | None,
        input_errors: dict[str, int],
        extra_arsc_tables: list[tuple[str, ResourceStringTable]],
        base_arsc_loc_prefix: list[str],
        split_manifest_failures: list[int],
        split_arsc_oversize_skipped: list[int],
    ) -> list[_ConfigKey]:
        """按分包独立解析每个 split 的 AndroidManifest.xml 与同源 resources.arsc，禁止跨分包错绑。"""
        file_sources = split_bundle.get("file_sources") if isinstance(split_bundle, dict) else None
        if not isinstance(file_sources, dict) or not file_sources:
            xml_text = ctx.manifest_xml
            if not xml_text or not xml_text.strip():
                return []
            try:
                root = _safe_fromstring(xml_text)
            except (_UnsafeXmlError, expat.ExpatError):
                return []
            return self._extract_manifest_meta_data(
                root,
                base_arsc_table,
                unconfirmed_split_reason="split_source_unknown",
            )

        grouped: dict[str, dict[str, Any]] = {}
        for view_path, src in file_sources.items():
            if not isinstance(view_path, str) or not isinstance(src, dict):
                continue
            split_sha = src.get("split_sha256")
            member_path = src.get("split_member_path")
            split_id = src.get("split_id")
            if not isinstance(split_sha, str) or not split_sha or not isinstance(member_path, str):
                continue
            sid = split_id if isinstance(split_id, str) else ""
            entry = grouped.setdefault(
                split_sha,
                {
                    "split_id": sid,
                    "members": [],
                    "manifest_view": None,
                    "arsc_view": None,
                },
            )
            entry["members"].append(member_path)
            if member_path == "AndroidManifest.xml" and entry["manifest_view"] is None:
                entry["manifest_view"] = view_path
            elif member_path.lower() == "resources.arsc" and entry["arsc_view"] is None:
                entry["arsc_view"] = view_path

        keys: list[_ConfigKey] = []
        for split_sha, info in sorted(
            grouped.items(),
            key=lambda kv: (kv[1]["split_id"], kv[0]),
        ):
            sid = str(info["split_id"])
            manifest_view = info["manifest_view"]
            arsc_view = info["arsc_view"]
            members: list[str] = info["members"]

            split_table: ResourceStringTable | None = None
            if arsc_view is not None:
                if (
                    sid == ""
                    and isinstance(arsc_view, str)
                    and arsc_view.replace("\\", "/").lower() == "resources.arsc"
                    and base_arsc_table is not None
                ):
                    split_table = base_arsc_table
                    base_arsc_loc_prefix[0] = f"{arsc_view}[sha256={split_sha[:12]}]"
                else:
                    arsc_errs: dict[str, int] = {}
                    raw_arsc = self._read_config_bytes(
                        ctx,
                        arsc_view,
                        max_bytes=_arsc_strings.MAX_ARSC_BYTES,
                        errors=arsc_errs,
                    )
                    if raw_arsc:
                        split_table = parse_arsc_strings(raw_arsc, apk_members=members)
                        arsc_loc = f"{arsc_view}[sha256={split_sha[:12]}]"
                        extra_arsc_tables.append((arsc_loc, split_table))
                    else:
                        for ek, ev in arsc_errs.items():
                            input_errors[ek] = input_errors.get(ek, 0) + ev
                        if arsc_errs.get("OversizedConfigFile", 0) > 0:
                            input_errors["split_arsc_oversize_skipped"] = (
                                input_errors.get("split_arsc_oversize_skipped", 0) + 1
                            )
                            split_arsc_oversize_skipped[0] += 1
                        else:
                            input_errors["split_arsc_read_failed"] = (
                                input_errors.get("split_arsc_read_failed", 0) + 1
                            )
                            split_manifest_failures[0] += 1

            if not isinstance(manifest_view, str):
                input_errors["split_manifest_missing"] = (
                    input_errors.get("split_manifest_missing", 0) + 1
                )
                split_manifest_failures[0] += 1
                continue

            raw_manifest = self._read_config_bytes(ctx, manifest_view, errors=input_errors)
            if not raw_manifest:
                input_errors["split_manifest_read_failed"] = (
                    input_errors.get("split_manifest_read_failed", 0) + 1
                )
                split_manifest_failures[0] += 1
                continue

            try:
                if is_binary_axml(raw_manifest):
                    root = parse_axml_to_etree(
                        lambda raw=raw_manifest: BytesSliceStream(
                            raw, max_bytes=MAX_CONFIG_FILE_BYTES
                        ),
                        max_stream_bytes=MAX_CONFIG_FILE_BYTES,
                    )
                else:
                    root = _safe_fromstring(raw_manifest.decode("utf-8", errors="replace"))
            except (AxmlStreamError, _UnsafeXmlError, expat.ExpatError, ValueError, RuntimeError):
                logger.warning("[%s] 分包 manifest 解析失败：%s", self.name, manifest_view)
                input_errors["split_manifest_parse_failed"] = (
                    input_errors.get("split_manifest_parse_failed", 0) + 1
                )
                split_manifest_failures[0] += 1
                continue

            loc_prefix = "" if sid == "" else f"split[{sid}]:"
            unconfirmed_reason = "split_arsc_missing" if split_table is None else None
            keys.extend(
                self._extract_manifest_meta_data(
                    root,
                    split_table,
                    location_prefix=loc_prefix,
                    unconfirmed_split_reason=unconfirmed_reason,
                )
            )
        return keys

    def _from_manifest(
        self,
        ctx: "AnalysisContext",
        arsc_table: ResourceStringTable | None = None,
        *,
        input_errors: dict[str, int] | None = None,
        extra_arsc_tables: list[tuple[str, ResourceStringTable]] | None = None,
        base_arsc_loc_prefix: list[str] | None = None,
        split_manifest_failures: list[int] | None = None,
        split_arsc_oversize_skipped: list[int] | None = None,
    ) -> list[_ConfigKey]:
        mdr = getattr(ctx, "main_dex_report", None)
        if isinstance(mdr, dict) and "split_bundle" in mdr:
            return self._from_split_manifests(
                ctx,
                mdr.get("split_bundle"),
                arsc_table,
                input_errors if input_errors is not None else {},
                extra_arsc_tables if extra_arsc_tables is not None else [],
                base_arsc_loc_prefix if base_arsc_loc_prefix is not None else ["resources.arsc"],
                split_manifest_failures if split_manifest_failures is not None else [0],
                split_arsc_oversize_skipped if split_arsc_oversize_skipped is not None else [0],
            )

        xml_text = ctx.manifest_xml
        if not xml_text or not xml_text.strip():
            logger.debug("[%s] manifest_xml 为空，跳过 meta-data 提取", self.name)
            return []

        try:
            root = _safe_fromstring(xml_text)
        except _UnsafeXmlError:
            logger.warning("[%s] manifest 含 DTD/实体声明，已拒绝解析（疑似 XXE）", self.name)
            return []
        except expat.ExpatError:
            logger.exception("[%s] manifest XML 解析失败", self.name)
            return []

        return self._extract_manifest_meta_data(root, arsc_table)

    @staticmethod
    def _resolve_manifest_detail(
        value: str | None,
        resource: str | None,
        arsc_table: ResourceStringTable | None = None,
        *,
        unconfirmed_split_reason: str | None = None,
    ) -> tuple[str, bool, str | None, str | None, str | None, bool]:
        """解析 meta-data 的 value/resource，保留资源类型、XML 未绑定原因、别名失败原因及显式 @null 状态。"""
        raw = value if value is not None else resource
        if raw is None:
            return "", False, None, None, None, False
        raw = raw.strip()
        is_resource_attr = value is None and resource is not None
        if arsc_table is not None and raw:
            resolved = arsc_table.resolve_reference_typed(
                raw, allow_bare_decimal_typed=is_resource_attr
            )
            if resolved is not None:
                rtype, val = resolved
                if val.strip():
                    if rtype == "xml" and not arsc_table.xml_member_bound:
                        return raw, True, "xml", "unbound", None, False
                    return val.strip(), False, rtype, None, None, False
            unbound = arsc_table.unbound_xml_reason(
                raw, allow_bare_decimal_typed=is_resource_attr
            )
            if unbound is not None:
                return raw, True, "xml", unbound, None, False
            null_rtype = arsc_table.null_reference_type(
                raw, allow_bare_decimal_typed=is_resource_attr
            )
            if null_rtype is not None:
                return "@null", True, null_rtype, None, None, True
            ref_err = arsc_table.unresolved_ref_reason(
                raw, allow_bare_decimal_typed=is_resource_attr
            )
            if ref_err is not None:
                rtype, reason = ref_err
                return raw, True, rtype, None, reason, False
        if unconfirmed_split_reason is not None and raw:
            is_app_dec = (
                is_resource_attr
                and bool(_DEC_APP_RES_ID_RE.fullmatch(raw))
                and _APP_RES_ID_MIN <= int(raw) <= _APP_RES_ID_MAX
            )
            if raw.startswith("@") or is_app_dec:
                return raw, True, None, unconfirmed_split_reason, None, False
        if raw.startswith("@"):
            return "@资源引用", True, None, None, None, False
        if is_resource_attr:
            if _DEC_APP_RES_ID_RE.fullmatch(raw) and _APP_RES_ID_MIN <= int(raw) <= _APP_RES_ID_MAX:
                return "@资源引用", True, None, None, None, False
            return raw, True, None, None, None, False
        return raw, False, None, None, None, False

    @staticmethod
    def _resolve_manifest_value(
        value: str | None,
        resource: str | None,
        arsc_table: ResourceStringTable | None = None,
    ) -> tuple[str, bool]:
        """解析 meta-data 的 value/resource：可解出非空字符串时返回 (字符串, False)；不可解引用返回 ("@资源引用", True)。"""
        display, reference, _rtype, _unbound, _ref_err, _is_null = ConfigKeysAnalyzer._resolve_manifest_detail(
            value, resource, arsc_table
        )
        return display, reference

    @staticmethod
    def _normalize_value(
        value: str | None,
        resource: str | None,
        arsc_table: ResourceStringTable | None = None,
    ) -> str:
        """meta-data value 规整：优先经资源字符串表解析，不可解引用回退 "@资源引用"。"""
        display, _ref = ConfigKeysAnalyzer._resolve_manifest_value(value, resource, arsc_table)
        return display

    # ------------------------------------------------------------------
    # 数据源 2：uni-app manifest.json
    # ------------------------------------------------------------------

    def _read_config_bytes(
        self,
        ctx: "AnalysisContext",
        path: str,
        *,
        max_bytes: int | None = None,
        errors: dict[str, int] | None = None,
    ) -> bytes | None:
        """有界读取配置文件，兼容 ApkContext / SnapshotContext / FakeContext。"""
        limit = MAX_CONFIG_FILE_BYTES if max_bytes is None else max_bytes
        sink = errors if errors is not None else {}
        bounded_fn = getattr(ctx, "read_file_bounded", None)
        if callable(bounded_fn):
            try:
                res = bounded_fn(path, limit)
            except Exception as exc:  # noqa: BLE001 - 单文件读失败不影响其余
                logger.warning("[%s] 读取配置文件失败：%s（%s）", self.name, path, type(exc).__name__)
                sink[type(exc).__name__] = sink.get(type(exc).__name__, 0) + 1
                return None
            if isinstance(res, tuple) and len(res) == 2:
                data, reason = res
                if isinstance(data, (bytes, bytearray)):
                    if len(data) > limit:
                        logger.warning(
                            "[%s] 配置文件超出读取上限已跳过：%s（%d > %d）",
                            self.name, path, len(data), limit,
                        )
                        sink["OversizedConfigFile"] = sink.get("OversizedConfigFile", 0) + 1
                        return None
                    return bytes(data)
                if reason:
                    logger.warning("[%s] 跳过受限配置文件：%s（%s）", self.name, path, reason)
                    sink["OversizedConfigFile"] = sink.get("OversizedConfigFile", 0) + 1
                return None

        declared_fn = getattr(ctx, "declared_size", None)
        if callable(declared_fn):
            try:
                declared = declared_fn(path)
            except Exception as exc:  # noqa: BLE001 - 回退到读后长度检查
                logger.debug("[%s] declared_size 检查失败：%s（%s）", self.name, path, type(exc).__name__)
                declared = None
            if isinstance(declared, int) and not isinstance(declared, bool) and declared > limit:
                logger.warning(
                    "[%s] 配置文件声明大小超出上限已跳过：%s（%d > %d）",
                    self.name, path, declared, limit,
                )
                sink["OversizedConfigFile"] = sink.get("OversizedConfigFile", 0) + 1
                return None

        try:
            raw = ctx.read_file(path)
        except Exception as exc:  # noqa: BLE001 - 单文件读失败不影响其余
            logger.warning("[%s] 读取配置文件失败：%s（%s）", self.name, path, type(exc).__name__)
            sink[type(exc).__name__] = sink.get(type(exc).__name__, 0) + 1
            return None
        if not raw or not isinstance(raw, (bytes, bytearray)):
            return None
        if len(raw) > limit:
            logger.warning(
                "[%s] 配置文件超出读取上限已跳过：%s（%d > %d）",
                self.name, path, len(raw), limit,
            )
            sink["OversizedConfigFile"] = sink.get("OversizedConfigFile", 0) + 1
            return None
        return bytes(raw)

    def _from_uni_app(
        self, ctx: "AnalysisContext", result: AnalyzerResult
    ) -> list[_ConfigKey]:
        try:
            paths = [
                p
                for p in ctx.list_files()
                if isinstance(p, str)
                and fnmatch(p.replace("\\", "/"), _UNI_MANIFEST_GLOB)
            ]
        except Exception:
            logger.exception("[%s] 枚举 uni-app manifest.json 失败", self.name)
            return []

        keys: list[_ConfigKey] = []
        for path in paths:
            raw = self._read_config_bytes(ctx, path)
            if not raw:
                continue
            try:
                data = json.loads(raw.decode("utf-8", errors="replace"))
            except (ValueError, UnicodeError, RecursionError) as exc:
                logger.warning(
                    "[%s] uni-app manifest JSON 解析失败：%s（%s）",
                    self.name, path, type(exc).__name__,
                )
                continue
            if not isinstance(data, dict):
                logger.warning("[%s] uni-app manifest 顶层非 dict：%s", self.name, path)
                continue
            keys.extend(self._extract_uni_fields(data, path, result))
        return keys

    def _extract_uni_fields(
        self, data: dict[str, Any], path: str, result: AnalyzerResult
    ) -> list[_ConfigKey]:
        """从 uni-app manifest.json dict 提取 id/name/version/description/developer。

        同时写入 result.meta（uni_appid/uni_app_name/uni_encrypted）；
        若含 confusion（代码加密标志）→ Finding(MEDIUM)。
        """
        keys: list[_ConfigKey] = []

        uni_id = data.get("id")
        if isinstance(uni_id, str) and uni_id.strip():
            result.meta.setdefault("uni_appid", uni_id.strip())
            keys.append(_ConfigKey("__UNI__", uni_id.strip(), "resource", path))

        name = data.get("name")
        if isinstance(name, str) and name.strip():
            result.meta.setdefault("uni_app_name", name.strip())
            keys.append(_ConfigKey("uni_app_name", name.strip(), "resource", path))

        for field_name in ("version", "versionName", "description", "developer"):
            val = data.get(field_name)
            if isinstance(val, dict):
                # version 可能是 {"name": "1.0.0", "code": "100"}。
                val = val.get("name") or val.get("code")
            if isinstance(val, str) and val.strip():
                keys.append(_ConfigKey(f"uni_{field_name}", val.strip(), "resource", path))

        # confusion（代码加密）标志：可能在顶层或 plus/app-plus 下。
        encrypted = self._detect_confusion(data)
        if encrypted:
            result.meta["uni_encrypted"] = True
            result.findings.append(
                Finding(
                    id="CONFIG-UNIAPP-ENCRYPTED",
                    title="uni-app 代码加密（confusion）",
                    severity=Severity.MEDIUM,
                    category="config",
                    description=(
                        "uni-app 代码加密，真实业务JS/接口需脱壳解密。"
                        "检出 manifest.json 含 confusion 字段，业务逻辑/接口被加密混淆，"
                        "静态分析无法直接获取真实接口，需运行期脱壳或解密后复核。"
                    ),
                    recommendation="运行期 hook / 脱壳后解密 app-service.js 复核真实接口与业务逻辑。",
                    evidences=[
                        Evidence(
                            source="resource",
                            location=path,
                            snippet="confusion",
                        )
                    ],
                )
            )
        else:
            result.meta.setdefault("uni_encrypted", False)

        return keys

    @staticmethod
    def _detect_confusion(data: dict[str, Any]) -> bool:
        """有界迭代探测 uni-app manifest 中是否含 confusion（代码加密）标志。"""
        stack: list[tuple[dict[str, Any], int]] = [(data, 0)]
        visited = 0
        while stack and visited < _MAX_CONFUSION_NODES:
            current, depth = stack.pop()
            visited += 1
            if "confusion" in current:
                return True
            if depth >= _MAX_CONFUSION_DEPTH:
                continue
            for val in current.values():
                if isinstance(val, dict):
                    stack.append((val, depth + 1))
        return False

    # ------------------------------------------------------------------
    # 数据源 3：额外配置文件
    # ------------------------------------------------------------------

    def _passes_resource_string_filter(
        self,
        key_name: str,
        value: str,
        patterns: list[_Pattern],
        secret_rules: SecretRules,
        protected_cloud_keys: frozenset[str],
        *,
        secret_before_boilerplate: bool = False,
    ) -> bool:
        """resources.arsc 与 res/values*/strings.xml 过滤器：仅保留前缀规则 / 受保护云键 / 有效归属锚点 / 真凭据。"""
        clean_key = key_name.strip()
        clean_val = value.strip()
        if not clean_key or not clean_val:
            return False
        if self._is_protected_cloud_config_key(clean_key, protected_cloud_keys):
            return True
        if self._match_pattern(clean_key, patterns) is not None:
            return True
        upper = clean_key.upper()
        # 真凭据须在样板过滤前保留（如 startup_api_token 虽含 startup 子串仍应触发 HIGH 凭据告警）。
        # 默认 strings.xml 此前整份保留，其中的真凭据一律保留；resources.arsc 与 values-xx/strings.xml 里
        # 样板键名下只保留单个标识符形态的取值，带空白或中文的界面文案不报成硬编码凭据。
        if any(tok in upper for tok in _SECRET_TOKENS) and is_real_secret(
            clean_key, clean_val, secret_rules
        ):
            if (
                secret_before_boilerplate
                or self._advice_for(clean_key, None) != _ADVICE_SKIP
                or not (
                    any(ch.isspace() for ch in clean_val)
                    or any("\u4e00" <= ch <= "\u9fff" for ch in clean_val)
                )
            ):
                return True
        low_key = clean_key.lower()
        low_val = clean_val.lower()
        # 预签名云存储 URL 与样本编译路径属明确资源归属锚点，在样板过滤前保留。
        if "://" in low_val and any(
            param in low_val
            for param in (
                "accesskeyid=",
                "ossaccesskeyid=",
                "x-amz-credential=",
                "q-ak=",
            )
        ):
            return True
        if (
            any(tok in low_key for tok in ("build_path", "buildpath", "pdb_path", "source_path"))
            and ("/" in clean_val or "\\" in clean_val)
            and not any(ch.isspace() for ch in clean_val)
        ):
            return True
        # 明确业务归属锚点键（如 startup_mch_id / mch_id / app_id 等）前置于样板过滤，
        # 同时排除 _hint/_label/_title 等 UI 提示后缀及含空白/纯中文文案值。
        ui_suffixes = (
            "_hint",
            "_label",
            "_title",
            "_tip",
            "_tips",
            "_desc",
            "_description",
            "_text",
            "_msg",
            "_message",
            "_placeholder",
            "_error",
            "_prompt",
            "_name",
        )
        anchor_markers = (
            "mch_id",
            "sub_mch_id",
            "mchid",
            "merchant_id",
            "merchantid",
            "partner_id",
            "appid",
            "app_id",
            "client_id",
            "channel_id",
            "access_key",
            "accesskey",
        )
        if (
            not low_key.endswith(ui_suffixes)
            and any(marker in low_key for marker in anchor_markers)
            and not any(ch.isspace() for ch in clean_val)
            and any(ch.isascii() and ch.isalnum() for ch in clean_val)
            and not any("\u4e00" <= ch <= "\u9fff" for ch in clean_val)
        ):
            return True
        return False

    def _from_arsc_strings(
        self,
        arsc_table: ResourceStringTable,
        patterns: list[_Pattern],
        secret_rules: SecretRules,
        protected_cloud_keys: frozenset[str],
        *,
        location_prefix: str = "resources.arsc",
    ) -> list[_ConfigKey]:
        """从 resources.arsc 字符串表提取命中配置/凭据过滤器的键值。"""
        keys: list[_ConfigKey] = []
        for _res_id, key_name, val in arsc_table.entries:
            cleaned_name = key_name.strip()
            cleaned_val = val.strip()
            if not self._passes_resource_string_filter(
                cleaned_name, cleaned_val, patterns, secret_rules, protected_cloud_keys
            ):
                continue
            keys.append(
                _ConfigKey(
                    name=cleaned_name,
                    value=cleaned_val,
                    source="resource",
                    location=f"{location_prefix}:string/{cleaned_name}",
                )
            )
        return keys

    def _from_extra_files(
        self,
        ctx: "AnalysisContext",
        errors: dict[str, int] | None = None,
        *,
        patterns: list[_Pattern] | None = None,
        secret_rules: SecretRules | None = None,
        protected_cloud_keys: frozenset[str] = frozenset(),
    ) -> list[_ConfigKey]:
        """扫额外配置文件；解析错误按**类型**聚合进 ``errors``，不逐文件打 traceback。"""
        sink = errors if errors is not None else {}
        try:
            all_files = [p for p in ctx.list_files() if isinstance(p, str)]
        except Exception:
            logger.exception("[%s] 枚举额外配置文件失败", self.name)
            return []

        keys: list[_ConfigKey] = []
        for path in all_files:
            matched_target = _match_extra_config(path)
            if matched_target is None:
                continue
            low = path.replace("\\", "/").lower()
            raw = self._read_config_bytes(ctx, path, errors=sink)
            if not raw:
                continue
            try:
                if low.endswith(".json"):
                    text = raw.decode("utf-8", errors="replace")
                    extracted = self._parse_json_kvs(text, path)
                elif isinstance(raw, (bytes, bytearray)) and is_binary_axml(raw):
                    extracted = self._parse_axml_kvs(bytes(raw), path, sink)
                else:
                    text = raw.decode("utf-8", errors="replace")
                    extracted = self._parse_xml_kvs(text, path, sink)
            except Exception as exc:  # noqa: BLE001 - 单文件解析失败不影响其余
                # ★不打整坨 traceback：投毒资源会成批出现（实测一个样本刷出几十屏），
                #   traceback 淹没真实输出且无增量信息。按类型计数 + 一行摘要即可，
                #   计数最终进 meta，"部分输入不可解析"这个事实不会丢。
                #   异常摘要必须脱敏：资源内容/解析器回显不得进日志（截断不是脱敏）。
                logger.warning(
                    "[%s] 解析配置文件键值失败：%s（%s）",
                    self.name, path, safe_exception_diagnostic(exc),
                )
                sink[type(exc).__name__] = sink.get(type(exc).__name__, 0) + 1
                continue
            if (
                matched_target in ("res/values/strings.xml", "res/values-*/strings.xml")
                and patterns is not None
                and secret_rules is not None
            ):
                extracted = [
                    ck
                    for ck in extracted
                    if self._passes_resource_string_filter(
                        ck.name,
                        ck.value,
                        patterns,
                        secret_rules,
                        protected_cloud_keys,
                        secret_before_boilerplate=matched_target == "res/values/strings.xml",
                    )
                ]
            keys.extend(extracted)
        return keys

    def _parse_axml_kvs(
        self, raw: bytes, path: str, errors: dict[str, int] | None = None
    ) -> list[_ConfigKey]:
        """解析二进制 AXML 配置文件中的 name=value 键值。"""
        sink = errors if errors is not None else {}
        try:
            root = parse_axml_to_etree(
                lambda: BytesSliceStream(raw, max_bytes=MAX_CONFIG_FILE_BYTES),
                max_stream_bytes=MAX_CONFIG_FILE_BYTES,
            )
        except (AxmlStreamError, ValueError, RuntimeError) as exc:
            logger.warning("[%s] 二进制 AXML 配置文件解析失败：%s（%s）", self.name, path, type(exc).__name__)
            sink[type(exc).__name__] = sink.get(type(exc).__name__, 0) + 1
            return []
        keys: list[_ConfigKey] = []
        for elem in root.iter():
            name = elem.get("name") or _android_attr(elem, "name")
            if not name or not name.strip():
                continue
            value = elem.text.strip() if elem.text and elem.text.strip() else None
            if value is None:
                value = elem.get("value") or _android_attr(elem, "value")
            if value is None or not str(value).strip():
                continue
            keys.append(
                _ConfigKey(
                    name=name.strip(),
                    value=str(value).strip(),
                    source="resource",
                    location=path,
                )
            )
        return keys

    def _parse_xml_kvs(
        self, text: str, path: str, errors: dict[str, int] | None = None
    ) -> list[_ConfigKey]:
        """从 strings.xml / dcloud_control.xml 等抠 name=value 键值。

        strings.xml：<string name="X">value</string>
        其它 XML：取带 name 属性的元素，value 取其 text 或 value/android:value 属性。
        """
        sink = errors if errors is not None else {}
        if not text.strip():
            return []
        try:
            root = _safe_fromstring(text)
        except _UnsafeXmlError:
            logger.warning("[%s] 配置 XML 含 DTD/实体声明，已拒绝解析：%s", self.name, path)
            sink["UnsafeXmlError"] = sink.get("UnsafeXmlError", 0) + 1
            return []
        except expat.ExpatError as exc:
            # 不打 traceback：ExpatError 随投毒资源成批出现，逐条整坨会把真实输出淹掉，
            # 且每条 traceback 都一样、无增量信息。计数进 meta，事实不丢。
            # 位置取 ExpatError 的结构化属性，不解析异常原文——原文格式随 expat 版本变，
            # 且可能回显被投毒资源的内容。
            logger.warning(
                "[%s] 配置 XML 解析失败：%s（%s，line=%s，column=%s）",
                self.name, path, safe_exception_text(exc),
                getattr(exc, "lineno", None), getattr(exc, "offset", None),
            )
            sink["ExpatError"] = sink.get("ExpatError", 0) + 1
            return []

        keys: list[_ConfigKey] = []
        for elem in root.iter():
            name = elem.get("name") or _android_attr(elem, "name")
            if not name or not name.strip():
                continue
            value = elem.text.strip() if elem.text and elem.text.strip() else None
            if value is None:
                value = elem.get("value") or _android_attr(elem, "value")
            if value is None or not str(value).strip():
                continue
            keys.append(
                _ConfigKey(
                    name=name.strip(),
                    value=str(value).strip(),
                    source="resource",
                    location=path,
                )
            )
        return keys

    def _parse_json_kvs(self, text: str, path: str) -> list[_ConfigKey]:
        """从 dcloud_uniplugins.json 等抠顶层标量键值（name=value）。"""
        if not text.strip():
            return []
        try:
            data = json.loads(text)
        except (ValueError, RecursionError) as exc:
            logger.warning("[%s] 配置 JSON 解析失败：%s（%s）", self.name, path, type(exc).__name__)
            return []
        keys: list[_ConfigKey] = []
        if isinstance(data, dict):
            for k, v in data.items():
                # bool 是 int 子类：显式排除，避免把 {"debug": false} 这类开关抠成配置键噪音。
                if isinstance(k, str) and isinstance(v, (str, int, float)) and not isinstance(v, bool):
                    keys.append(_ConfigKey(k.strip(), str(v).strip(), "resource", path))
        return keys

    # ------------------------------------------------------------------
    # Lead / Finding 构造
    # ------------------------------------------------------------------

    def _load_protected_cloud_key_rules(
        self,
    ) -> dict[str, tuple[str, str, str, tuple[str, ...]]]:
        """复用同层云凭据注册表，返回 {小写键名: (provider_id, label, where, evidence)}。"""
        try:
            from fxapk.analyzers.backend_credential import load_cloud_credential_providers

            rules = load_cloud_credential_providers()
        except Exception:
            logger.warning("[%s] 加载受保护云凭据配置键列表失败，降级为空映射", self.name)
            return {}
        out: dict[str, tuple[str, str, str, tuple[str, ...]]] = {}
        for rule in rules:
            for key in rule.config_keys:
                if isinstance(key, str) and key.strip():
                    out[key.strip().lower()] = (
                        rule.provider_id,
                        rule.label,
                        rule.where_to_request,
                        rule.evidence_to_obtain,
                    )
        return out

    def _load_protected_cloud_config_keys(self) -> frozenset[str]:
        """复用同层云凭据注册表，返回 7 家厂商精确上下文配置键集合（小写精确匹配）。"""
        return frozenset(self._load_protected_cloud_key_rules())

    @staticmethod
    def _is_protected_cloud_config_key(key_name: str, protected_keys: frozenset[str]) -> bool:
        """仅精确匹配注册表列出的云/SaaS 上下文配置键，不匹配通用键或仅前缀。"""
        return bool(protected_keys) and key_name.strip().lower() in protected_keys

    @staticmethod
    def _build_protected_cloud_lead(
        ck: _ConfigKey,
        rule_info: tuple[str, str, str, tuple[str, ...]] | None = None,
    ) -> Lead:
        """为受保护的云/SaaS 上下文配置键构造本地原始键值 CONFIG_KEY 线索与真实厂商调证路由。"""
        if rule_info is not None:
            _provider_id, label, where, evidence = rule_info
        else:
            label = ck.name
            where, evidence = cloud_credential_provider_routing(ck.name)
        raw_pair = f"{ck.name}={ck.value}"
        notes = (
            f"云/SaaS 凭据配置键（{label}，精确键名：{ck.name}）；"
            "原始值仅留存本地报告，供有权机关依法向对应服务方核实主体与调取访问日志。"
        )
        return Lead(
            category=LeadCategory.CONFIG_KEY,
            value=raw_pair,
            subject=where,
            where_to_request=where,
            evidence_to_obtain=list(evidence),
            confidence=Confidence.HIGH,
            advice=_ADVICE_NEED,
            source_refs=[
                Evidence(
                    source=ck.source,
                    location=ck.location,
                    snippet=f"{ck.name}={_truncate(ck.value)}",
                )
            ],
            notes=notes,
        )

    @staticmethod
    def _build_non_credential_typed_lead(
        ck: _ConfigKey,
        default_evidence: list[str],
        unknown_subject: str,
    ) -> Lead:
        """受保护云键解析到非凭据标量/XML 资源时仅留存低置信普通配置证据，不产出云凭据调证线索。"""
        rtype = ck.resource_type or "typed"
        return Lead(
            category=LeadCategory.CONFIG_KEY,
            value=f"{ck.name}={ck.value}",
            subject=unknown_subject,
            where_to_request=unknown_subject,
            evidence_to_obtain=list(default_evidence),
            confidence=Confidence.LOW,
            advice=_ADVICE_REVIEW,
            source_refs=[
                Evidence(
                    source=ck.source,
                    location=ck.location,
                    snippet=f"{ck.name}={_truncate(ck.value)}",
                )
            ],
            notes=(
                f"受保护云配置键引用非凭据资源类型（@{rtype}），"
                "仅留存普通配置证据，不作为云凭据调证线索。"
            ),
        )

    def _build_lead(
        self,
        ck: _ConfigKey,
        patterns: list[_Pattern],
        default_evidence: list[str],
        unknown_subject: str,
    ) -> Lead:
        if ck.unbound_reason is not None:
            advice = _ADVICE_SKIP if self._advice_for(ck.name, None) == _ADVICE_SKIP else _ADVICE_REVIEW
            return Lead(
                category=LeadCategory.CONFIG_KEY,
                value=f"{ck.name}={ck.value}",
                subject=unknown_subject,
                where_to_request=unknown_subject,
                evidence_to_obtain=list(default_evidence),
                confidence=Confidence.LOW,
                advice=advice,
                source_refs=[
                    Evidence(
                        source=ck.source,
                        location=ck.location,
                        snippet=_truncate(ck.value),
                    )
                ],
                notes=(
                    f"XML 资源引用未绑定到当前 APK 成员（{ck.unbound_reason}），"
                    "保留原引用，未回退本机路径。"
                ),
            )
        if ck.ref_error is not None:
            advice = _ADVICE_SKIP if self._advice_for(ck.name, None) == _ADVICE_SKIP else _ADVICE_REVIEW
            rtype = ck.resource_type or "resource"
            return Lead(
                category=LeadCategory.CONFIG_KEY,
                value=f"{ck.name}={ck.value}",
                subject=unknown_subject,
                where_to_request=unknown_subject,
                evidence_to_obtain=list(default_evidence),
                confidence=Confidence.LOW,
                advice=advice,
                source_refs=[
                    Evidence(
                        source=ck.source,
                        location=ck.location,
                        snippet=_truncate(ck.value),
                    )
                ],
                notes=(
                    f"资源引用（@{rtype}）解析失败（{ck.ref_error}），"
                    "保留原引用并记录覆盖缺口。"
                ),
            )
        if ck.explicit_null:
            advice = _ADVICE_SKIP if self._advice_for(ck.name, None) == _ADVICE_SKIP else _ADVICE_REVIEW
            rtype = ck.resource_type or "resource"
            return Lead(
                category=LeadCategory.CONFIG_KEY,
                value=f"{ck.name}=@null",
                subject=unknown_subject,
                where_to_request=unknown_subject,
                evidence_to_obtain=list(default_evidence),
                confidence=Confidence.LOW,
                advice=advice,
                source_refs=[
                    Evidence(
                        source=ck.source,
                        location=ck.location,
                        snippet="@null",
                    )
                ],
                notes=f"资源引用（@{rtype}）显式定义为 @null（未配置），不视为读取失败或凭据。",
            )
        if ck.resource_type in _NON_CREDENTIAL_GENERAL_RESOURCE_TYPES:
            advice = _ADVICE_SKIP if self._advice_for(ck.name, None) == _ADVICE_SKIP else _ADVICE_REVIEW
            return Lead(
                category=LeadCategory.CONFIG_KEY,
                value=f"{ck.name}={ck.value}",
                subject=unknown_subject,
                where_to_request=unknown_subject,
                evidence_to_obtain=list(default_evidence),
                confidence=Confidence.LOW,
                advice=advice,
                source_refs=[
                    Evidence(
                        source=ck.source,
                        location=ck.location,
                        snippet=_truncate(ck.value),
                    )
                ],
                notes=(
                    f"配置项解析为非凭据资源类型（@{ck.resource_type}），"
                    "仅留存普通配置证据，不作为凭据调证标的。"
                ),
            )
        match = self._match_pattern(ck.name, patterns)
        if match is not None:
            subject = match.subject
            notes = f"配置对应：{match.sdk}。"
        else:
            subject = unknown_subject
            notes = "未匹配已知 SDK 配置键，归属待核。"

        return Lead(
            category=LeadCategory.CONFIG_KEY,
            value=f"{ck.name}={ck.value}",
            subject=subject,
            where_to_request=subject,
            evidence_to_obtain=list(default_evidence),
            confidence=Confidence.HIGH,
            advice=self._advice_for(ck.name, match),
            source_refs=[
                Evidence(
                    source=ck.source,
                    location=ck.location,
                    snippet=_truncate(ck.value),
                )
            ],
            notes=notes,
        )

    @staticmethod
    def _advice_for(name: str, match: "_Pattern | None") -> str:
        """配置键的调证研判建议。

        - 框架/系统样板(androidx.*/notch/版本号/初始化等)→ 无需调证(降噪)。
        - 含凭据/AppID/AppKey/Secret/渠道/__UNI__ 特征,或匹配到已知 SDK 厂商 → 建议调证。
        - 其余(应用自有但非凭据的配置,如 uni_app_name/description)→ 待核。
        """
        low = name.lower()
        if low.startswith(_BOILERPLATE_PREFIXES) or any(
            s in low for s in _BOILERPLATE_SUBSTRINGS
        ):
            return _ADVICE_SKIP
        if any(m in low for m in _CREDENTIAL_MARKERS):
            return _ADVICE_NEED
        if match is not None:
            return _ADVICE_NEED
        return _ADVICE_REVIEW

    @staticmethod
    def _match_pattern(key_name: str, patterns: list[_Pattern]) -> _Pattern | None:
        """把 key 名匹配到规则。优先级：exact > 最长 prefix > contains。"""
        low = key_name.lower()

        # 1) 精确匹配。
        for pat in patterns:
            if any(low == e.lower() for e in pat.exact):
                return pat

        # 2) 前缀匹配（更长前缀优先，避免 ZX_ 抢走 ZX_APPID_GETUI）。
        best: _Pattern | None = None
        best_len = -1
        for pat in patterns:
            for pre in pat.prefixes:
                if low.startswith(pre.lower()) and len(pre) > best_len:
                    best = pat
                    best_len = len(pre)
        if best is not None:
            return best

        # 3) 子串匹配。
        for pat in patterns:
            if any(c.lower() in low for c in pat.contains):
                return pat

        return None

    def _maybe_secret_finding(
        self,
        ck: _ConfigKey,
        secret_rules: SecretRules,
        *,
        is_protected_cloud: bool = False,
    ) -> Finding | None:
        """名字含 SECRET/APPKEY/APP_SECRET/PRIVATE/KEY/TOKEN（或受保护云键）+ 值像真凭据 → Finding(HIGH, secret)。

        C2 旁路修复：原仅看 key 名即产 HIGH，导致 manifest 里任何 *_APPKEY meta-data
        （哪怕 value 是常量名，如 OPPOPUSH_APPKEY=OPPOPUSH_APPKEY）都误报 HIGH。现增 value
        形态判定（value==key / 已知 SDK 常量 / looks_keyish），不像真凭据则不产 Finding。
        注意：CONFIG_KEY lead 仍照常产出 key=value（无信息损失），符合"宁标低勿误杀"。
        Finding.title 仅含键名，绝不携带原始凭据值。
        """
        if (
            ck.resource_type in _NON_CREDENTIAL_RESOURCE_TYPES
            or ck.unbound_reason is not None
            or ck.ref_error is not None
            or ck.explicit_null
        ):
            return None
        upper = ck.name.upper()
        if not is_protected_cloud and not any(tok in upper for tok in _SECRET_TOKENS):
            return None
        # value 形态闸：value==key / 已知 SDK 常量名值 / 不像凭据形态 → 不产 Finding。
        if not is_real_secret(ck.name, ck.value, secret_rules):
            logger.debug(
                "[%s] %s 的值不像真凭据（疑似 SDK 常量名/占位），不产 secret Finding",
                self.name,
                ck.name,
            )
            return None
        return Finding(
            id=f"CONFIG-SECRET-{re.sub(r'[^A-Z0-9]+', '-', upper).strip('-')}",
            title=f"硬编码敏感凭据：{ck.name}",
            severity=Severity.HIGH,
            category="secret",
            description=(
                f"配置项 {ck.name} 疑似敏感凭据（AppSecret / AppKey / Token / 私钥），"
                f"明文硬编码在应用配置中，可被逆向直接读取并冒用调用对应云服务。"
            ),
            recommendation="凭该凭据向对应 SDK 厂商调取注册主体与调用日志；提示厂商该凭据已泄露应吊销。",
            evidences=[
                Evidence(
                    source=ck.source,
                    location=ck.location,
                    snippet=f"{ck.name}={_truncate(ck.value)}",
                )
            ],
        )

    # ------------------------------------------------------------------
    # 去重 / 规则加载
    # ------------------------------------------------------------------

    @staticmethod
    def _dedup(keys: list[_ConfigKey]) -> list[_ConfigKey]:
        seen: set[tuple[str, str, str]] = set()
        out: list[_ConfigKey] = []
        for ck in keys:
            sig = (ck.name, ck.value, ck.location)
            if sig in seen:
                continue
            seen.add(sig)
            out.append(ck)
        return out

    def _load_rules(self) -> tuple[list[_Pattern], list[str], str]:
        """加载并规整规则，返回 (规则列表, 默认证据, 未知主体)。"""
        data = load_rules(_RULES_NAME)

        evidence: list[str] = list(_DEFAULT_EVIDENCE_TO_OBTAIN)
        unknown_subject = _DEFAULT_UNKNOWN_SUBJECT
        raw_patterns: object = []

        if isinstance(data, dict):
            raw_patterns = data.get("patterns", [])
            meta = data.get("meta")
            if isinstance(meta, dict):
                ev = _as_str_list(meta.get("evidence_to_obtain"))
                if ev:
                    evidence = ev
                us = meta.get("unknown_subject")
                if isinstance(us, str) and us.strip():
                    unknown_subject = us.strip()
        elif isinstance(data, list):
            raw_patterns = data
        else:
            logger.warning(
                "[%s] 规则顶层应为 dict/list，实际 %s；无规则可用",
                self.name,
                type(data).__name__,
            )

        return self._parse_patterns(raw_patterns), evidence, unknown_subject

    def _parse_patterns(self, raw: object) -> list[_Pattern]:
        if not isinstance(raw, list):
            logger.warning("[%s] patterns 字段应为 list，实际 %s", self.name, type(raw).__name__)
            return []
        patterns: list[_Pattern] = []
        for entry in raw:
            if not isinstance(entry, dict):
                logger.warning("[%s] 跳过非 dict 规则条目：%r", self.name, entry)
                continue
            subject = entry.get("subject")
            if not isinstance(subject, str) or not subject.strip():
                logger.warning("[%s] 跳过缺少 subject 的规则条目：%r", self.name, entry)
                continue
            sdk = entry.get("sdk")
            pat = _Pattern(
                sdk=sdk.strip() if isinstance(sdk, str) and sdk.strip() else subject.strip(),
                subject=subject.strip(),
                prefixes=_as_str_list(entry.get("prefixes")),
                exact=_as_str_list(entry.get("exact")),
                contains=_as_str_list(entry.get("contains")),
            )
            if not (pat.prefixes or pat.exact or pat.contains):
                logger.warning("[%s] 跳过无任何匹配特征的规则：%s", self.name, pat.subject)
                continue
            patterns.append(pat)
        return patterns
