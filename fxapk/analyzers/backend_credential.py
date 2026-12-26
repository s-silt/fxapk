"""backend_credential 分析器：从已扣押 APK 静态抠**后端 / 管理凭据**（取证分析，非主动攻击）。

诈骗 App 常把后台 / 数据库 / 云凭据硬编码进包——Basic-Auth、DB 连接串（含 user:pass）、
JDBC password、云 AccessKey。提取它们 = 对证物做取证分析，是「弱口令 / 已知凭据」的**合规
版本**：不去猜、不主动爆破远程服务器，只抠 App 自己带着的凭据，供**有权机关依法**登录取证 /
据归属向云厂商调服务器镜像与日志。**严禁未授权使用**（写进 Lead.notes）。

约束：只用 AnalysisContext 公开接口、规则数据化（rules/backend_credentials.yaml）、正则字符类
有界无 ReDoS、资源扫描带上限、never-throw try/except + logging、全 type hints、宁缺毋滥
（只取高精度结构化凭据形态，误报近零）。

云/SaaS 精确上下文检测器（rules/cloud_credential_providers.yaml）覆盖范围与限制：
- 仅 ``platform == "android"`` 的上下文启用（缺 ``platform`` 属性的旧上下文按 android 兼容）；Web 等其他平台不加载云规则、
  不扫云候选、不做仅云新增读取（如 WebContext 的 web/*.json 不产 APK 云凭据候选），legacy 扫描与读取不变。
- 只扫 DEX 字符串池与 APK 内**打包明文**资源（assets/、res/raw/ 等）。不解析 resources.arsc；
  res/ 下除 res/raw/ 外的编译资源（res/values 字符串已编入 ARSC，res/xml 等为二进制 AXML）与
  AndroidManifest.xml 一律跳过，故 res/values/strings.xml 中的厂商键不在覆盖范围内。
- 只认完整语法：JSON 经 json.loads（object_pairs_hook 保序处理重复键）取完整键 + 字符串标量（已知 .json
  畸形不回退正则）；JSON 数值 token 经 parse_int/parse_float 映射为固定哨兵、不做 int/float 转换、从不作候选（超长整数
  不致整份放弃或误报覆盖完整），NaN/Infinity 仍拒绝；.toml 经标准库 tomllib 只取实际 TOML 字段（不扫多行字符串正文，
  畸形不回退正则）；.xml 只认完整 ``<string name="键">值</string>``；.ini 与首个非空行（允许前导 BOM）恰为 INI 式
  ``[section]`` 头的 .txt 按标准库 configparser 默认行语法（无插值）区分 section 头 / 实际选项 / 缩进续行：续行正文绝不
  抽取，被续行延展的多行值不当完整字面量，重复选项每次实际出现均保留，缺 section 头或无法识别的行整份放弃、不回退正则；
  选项名按原样（含引号）比较、不去引号，带引号的选项名不匹配注册表键；
  section 名只认窄语法 ``[A-Za-z_][A-Za-z0-9_.-]{0,63}``，非 configparser 全语法：含空白、冒号、数字开头等不合该字符集
  的 section 名（如 ``[cloud prod]``）不支持，出现即整份文档放弃；.properties 按逻辑行判定：物理行尾（去行尾回车后）奇数个
  反斜杠即续到下一物理行，被续行延展的选项及其续行均不作字面量，# / ! 注释行不续行，偶数个反斜杠不续行，不解码转义；
  其独立行与其余纯文本后缀（.cfg/.conf/.kv/.env）只认
  整行 ``键 = "值"`` 完整引号字面量；其余 .txt 与未知后缀/DEX 按内容形态中性路由（.json/.xml/.toml 仍严格解析，畸形不
  回退）。JS 属性读取、表达式、非字面量与不支持语法一律不判。输出只含固定脱敏标记，不含原值、前缀或长度。
- 打包源码 / 非配置文档类资源（.js/.mjs/.cjs/.jsx/.ts/.tsx、.yaml/.yml 与 .html/.htm/.csv）不是受支持的云配置输入：
  云检测器对其不跑整行正则或内容形态启发式，仅云新增路径（res/raw-<qualifier>/）读前即排除；不解析 JS/TS/YAML/HTML/CSV。
  legacy 扫描及其资源顺序 / 预算不变（assets/ 等 legacy 资源照旧读取并跑 legacy 规则）。
- 命中按 provider:key 分组为一条线索；source_refs 是有上限、按 (source, location, 序号) 确定性排序取最小者的
  脱敏出现引用，不是不同凭据，backend_credential_count 是分组线索数，也不是不同凭据数。
- 覆盖键只记实际未扫到的输入：单文本候选/节点上限、JSON/TOML 超解析器递归深度（RecursionError）在 DEX 侧置
  dex_strings_truncated、在资源侧置 backend_credential_budget_exhausted；DEX 超字符预算（dex_strings_truncated）、
  资源读失败 / 超大 / 总预算（backend_credential_*）。语法畸形属判定失败：整份放弃，不置覆盖键。所有输入都已扫过、
  仅单组引用达上限属输出截断，只在该线索标题注明「来源引用已截断」，不置任何全局覆盖键。
- 仅云新增资源的声明大小检查是本分析器的读前守卫，不约束上下文自身的快照预取 / 解压。
  尚余缺口见 STAGE2_INTEGRATION_GAPS。
"""

from __future__ import annotations

import base64
from html.parser import HTMLParser
import json
import logging
import re
from dataclasses import dataclass
import tomllib
import xml.parsers.expat as expat
from typing import TYPE_CHECKING, Any

import yaml
from yaml.constructor import ConstructorError

from fxapk.analyzers._common import (
    BINARY_RESOURCE_SUFFIXES,
    TEXT_RESOURCE_PREFIXES,
    ios_extensionless_text,
    TEXT_RESOURCE_SUFFIXES,
    collect_dex_strings,
    is_text_resource,
    str_or_empty,
)
from fxapk.core.arsc_strings import extract_resource_strings, is_binary_axml
from fxapk.core.axml_stream import AxmlStreamError, BytesSliceStream, parse_axml_to_etree
from fxapk.core.leads import (
    APPROVED_CLOUD_CREDENTIAL_PREFIXES,
    cloud_credential_provider_routing,
    is_cloud_provider_hit_value,
    parse_cloud_provider_hit_value,
)
from fxapk.core.json_contract import reject_nonfinite_json_constant
from fxapk.core.models import AnalyzerResult, Confidence, Evidence, Lead, LeadCategory
from fxapk.core.registry import BaseAnalyzer, load_rules
from fxapk.core.xmlutil import UnsafeXmlError, android_attr, safe_fromstring

if TYPE_CHECKING:
    from fxapk.core.context import AnalysisContext

logger = logging.getLogger(__name__)

_RULES_NAME = "backend_credentials"
_MAX_DEX_STRINGS = 1_000_000
_MAX_RESOURCE_BYTES = 4_000_000
_MAX_TOTAL_RESOURCE_BYTES = 64_000_000

# 性能预筛：5 类凭据必含下列锚点之一（DSN/JDBC→"://"、Basic→"Authorization"、云 AK→AKIA/LTAI）；
# 整段无锚点即跳过昂贵的 5 条正则 finditer。是详细规则的超集，跳过的串本就不会命中，行为不变。
_ANCHOR_RE = re.compile(r"://|AKIA|LTAI|Authorization")

_DECODE_BASIC = "base64_userpass"
_DEFAULT_WHERE = "无直接调证对象（凭据供有权机关依法登录取证 / 据服务器归属向云厂商调镜像与日志）"
_COMPLIANCE = "高敏：硬编码后端/管理凭据，仅供有权机关依法登录取证 / 调服务器镜像与日志，严禁未授权使用"

_CLOUD_PROVIDER_RULES_NAME = "cloud_credential_providers"
_FORBIDDEN_GENERIC_KEYS: frozenset[str] = frozenset(
    {
        "key",
        "api_key",
        "apikey",
        "secret",
        "secret_key",
        "secretkey",
        "token",
        "access_token",
        "auth_token",
        "password",
        "passwd",
        "pwd",
        "private_key",
        "client_secret",
        "app_key",
        "app_secret",
        "credential",
        "credentials",
        "access_key",
        "access_key_id",
    }
)
_CONFIG_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{6,96}$")
_MAX_CONFIG_KEYS_PER_PROVIDER = 16
_MAX_CLOUD_SCAN_CHARS = 4_000_000
_MAX_CLOUD_CANDIDATES_PER_TEXT = 256
_MAX_CLOUD_JSON_NODES = 100_000
_MAX_CLOUD_REFS_PER_HIT = 64
_CLOUD_VALUE_CHARS = r"[A-Za-z0-9._+/=-]{16,128}"
_CLOUD_VALUE_RE = re.compile(rf"^{_CLOUD_VALUE_CHARS}$")
_REDACTED_MARKER = "[REDACTED]"
_NON_CREDENTIAL_LITERALS: frozenset[str] = frozenset(
    {"true", "false", "null", "none", "undefined"}
)
_PLAIN_CLOUD_SUFFIXES: tuple[str, ...] = (
    ".cfg",
    ".conf",
    ".kv",
    ".env",
)
_JS_CLOUD_SUFFIXES: tuple[str, ...] = (
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".tsx",
)
_YAML_CLOUD_SUFFIXES: tuple[str, ...] = (
    ".yaml",
    ".yml",
)
_HTML_CLOUD_SUFFIXES: tuple[str, ...] = (
    ".html",
    ".htm",
)
_CLOUD_ONLY_SUFFIXES: tuple[str, ...] = (
    ".toml",
    ".mjs",
    ".cjs",
    ".jsx",
    ".tsx",
    ".ts",
    ".yaml",
    ".yml",
    ".env",
)
_PROPERTIES_COMMENT_PREFIXES: tuple[str, ...] = ("#", "!")
_PROPERTIES_WS = " \t\f"
# 非配置表格类文档不是受支持的云配置输入。
_UNSUPPORTED_CLOUD_SUFFIXES: tuple[str, ...] = (
    ".csv",
)
_XML_ASCII_WS = " \t\r\n"
# INI 式 section 头（.txt 首个非空行判定与 INI 实际选项判定共用）：字母/下划线开头，无引号、空白、逗号、花括号。
# 刻意窄于 configparser（其接受任意 [...]）：含空白、冒号、数字开头等不合该字符集的 section 名不支持，INI 内出现即整份放弃。
_INI_SECTION_HEADER_RE = re.compile(r"\[[A-Za-z_][A-Za-z0-9_.-]{0,63}\]")
_JSON_BARE_LITERALS: frozenset[str] = frozenset({"true", "false", "null"})
_RES_RAW_DIR_RE = re.compile(r"^raw(?:-[a-z0-9]+(?:\+[a-z0-9]+)*)*$")
_RES_VALUES_DIR_RE = re.compile(r"^values(?:-[a-z0-9]+(?:\+[a-z0-9]+)*)*$")
_RES_XML_DIR_RE = re.compile(r"^xml(?:-[a-z0-9]+(?:\+[a-z0-9]+)*)*$")
_CLOUD_COMPLIANCE = (
    "高敏：静态提取云/SaaS凭据配置（精确上下文键名，未验证有效性；原始值仅留存本地报告，"
    "仅供有权机关依法向对应服务方核实归属与调取服务访问日志，禁止直接使用该凭据或作自动登录验证）"
)
STAGE2_INTEGRATION_GAPS: tuple[str, ...] = (
    "config_keys_cross_analyzer_dedup",
)
# 原始命中值（provider:key=<RAW>） -> (title, 保留的 (source, location, 同位置序号) 引用, 每位置已见次数)
_CloudHits = dict[str, tuple[str, list[tuple[str, str, int]], dict[tuple[str, str], int]]]
# 输入均已扫过、仅单组引用达上限时追加到线索标题（不含原值/标识符，只含保留条数）。
_CLOUD_REFS_CAPPED_NOTE = "（来源引用已截断：仅列确定性排序最小的 {kept} 条，非全部出现）"
_CloudCandidates = list[tuple["CloudProviderRule", str, str]]
_LegacyHit = tuple[str, str, str, str, tuple[str, ...]]

@dataclass
class _Pattern:
    id: str
    title: str
    regex: re.Pattern[str]
    decode: str = ""
    where_to_request: str = ""
    evidence_to_obtain: tuple[str, ...] = ()



@dataclass(frozen=True)
class CloudProviderRule:
    """本地防御性云/SaaS凭据上下文规则（仅静态匹配，不作在线验证或归属背书）。"""

    provider_id: str
    label: str
    service_category: str
    verification_status: str
    config_keys: tuple[str, ...]
    value_regex: re.Pattern[str]
    kv_regex: re.Pattern[str]
    js_kv_regex: re.Pattern[str]
    where_to_request: str
    evidence_to_obtain: tuple[str, ...]


def is_contextual_config_key(key: str) -> bool:
    """校验配置键名是否含显式厂商/服务上下文，拒绝通用键名。"""
    if not isinstance(key, str):
        return False
    cleaned = key.strip()
    if not _CONFIG_KEY_NAME_RE.fullmatch(cleaned):
        return False
    lowered = cleaned.lower()
    if lowered in _FORBIDDEN_GENERIC_KEYS:
        return False
    parts = [p for p in re.split(r"[_.-]+", lowered) if p]
    return len(parts) >= 2


def redact_credential_value(raw_value: str) -> str:
    """返回固定脱敏标记，不泄露原始值的任何前缀或长度。"""
    del raw_value
    return _REDACTED_MARKER


def format_cloud_provider_hit(provider_id: str, config_key: str, raw_value: str) -> str:
    """格式化本地报告云/SaaS上下文凭据原始命中值（``provider_id:config_key=<RAW>``）。"""
    return f"{provider_id.strip().lower()}:{config_key.strip().lower()}={raw_value}"


# 导出统一解析与判定接口（单一真源在 fxapk.core.leads）。
__cloud_hit_exports__ = (is_cloud_provider_hit_value, parse_cloud_provider_hit_value)

def load_cloud_credential_providers(data: object = None) -> list[CloudProviderRule]:
    """加载并校验 cloud_credential_providers.yaml 中的 7 家云/SaaS 厂商精确上下文规则。"""
    from fxapk.core.textutil import as_str_list

    if data is None:
        try:
            data = load_rules(_CLOUD_PROVIDER_RULES_NAME)
        except Exception:
            logger.warning("[backend_credential] 读取云凭据提供方规则失败，跳过")
            return []
    if not isinstance(data, dict):
        return []
    rules: list[CloudProviderRule] = []
    for entry in data.get("providers") or []:
        if not isinstance(entry, dict):
            continue
        provider_id = str_or_empty(entry.get("provider_id")).lower()
        if provider_id not in APPROVED_CLOUD_CREDENTIAL_PREFIXES:
            continue
        label = str_or_empty(entry.get("label")) or provider_id
        service_category = str_or_empty(entry.get("service_category")) or "cloud_saas"
        raw_keys = as_str_list(entry.get("config_keys"))
        valid_keys = tuple(
            dict.fromkeys(
                k.strip()
                for k in raw_keys[:_MAX_CONFIG_KEYS_PER_PROVIDER]
                if is_contextual_config_key(k)
                and k.strip().lower().startswith(APPROVED_CLOUD_CREDENTIAL_PREFIXES[provider_id])
            )
        )
        if not valid_keys:
            continue
        try:
            keys_alt = "|".join(re.escape(k) for k in valid_keys)
            # 整行完整键值：键前后只允许同种引号，值必须是闭合的同种引号字面量，行尾只允许 , 或 ;。
            kv_regex = re.compile(
                rf'(?im)^[ \t]{{0,8}}(?P<kq>["\']?)(?P<key>{keys_alt})(?P=kq)[ \t]{{0,8}}[:=][ \t]{{0,8}}'
                rf'(?P<vq>["\'])(?P<val>{_CLOUD_VALUE_CHARS})(?P=vq)[ \t]{{0,8}}[,;]?[ \t]{{0,8}}\r?$'
            )
            # JS/TS 对象属性与赋值扫描器：支持 "key": "val" / key: 'val' / key = "val" / key: string = "val"；
            # 拒绝标识符前缀/后缀（如 key_backup）、比较运算符（== / === / !=）与字符串拼接（+）。
            js_kv_regex = re.compile(
                rf'(?i)(?:(?P<kq>["\'])(?P<qkey>{keys_alt})(?P=kq)[ \t]{{0,8}}:(?![:=])'
                rf'|(?<![A-Za-z0-9_$\"\'`])(?P<ukey>{keys_alt})(?![A-Za-z0-9_$\"\'`])'
                rf'(?:(?:[ \t]{{0,4}}:[ \t]{{0,4}}string)?[ \t]{{0,8}}(?<![=!<>])=(?!=)|[ \t]{{0,8}}:(?![:=])))'
                rf'[ \t]{{0,8}}(?P<vq>["\'`])(?P<val>{_CLOUD_VALUE_CHARS})(?P=vq)'
                rf'(?=[ \t]{{0,8}}(?:[,;}}\])\r\n]|//|/\*|$))'
            )
        except re.error:
            logger.warning("[backend_credential] 云凭据规则正则编译失败，跳过：%s", provider_id)
            continue
        # 路由按注册表厂商 ID/标签区分受文机关；条目级显式覆盖优先。
        routed_where, routed_evidence = cloud_credential_provider_routing(provider_id)
        provider_where = str_or_empty(entry.get("where_to_request")) or routed_where
        provider_evidence = tuple(as_str_list(entry.get("evidence_to_obtain"))) or routed_evidence
        rules.append(
            CloudProviderRule(
                provider_id=provider_id,
                label=label,
                service_category=service_category,
                verification_status="unverified",
                config_keys=valid_keys,
                value_regex=_CLOUD_VALUE_RE,
                kv_regex=kv_regex,
                js_kv_regex=js_kv_regex,
                where_to_request=provider_where,
                evidence_to_obtain=provider_evidence,
            )
        )
    return rules

def _has_safe_path_segments(low_path: str) -> bool:
    """拒绝 NUL、空段与 ./.. 路径遍历形态。"""
    if not low_path or "\x00" in low_path:
        return False
    parts = low_path.split("/")
    return all(seg and seg not in (".", "..") for seg in parts)


def _is_res_raw_resource(low_path: str) -> bool:
    """匹配 res/raw/ 或形如 res/raw-<qualifier-shape>/ 目录边界下的文件（仅校验目录形态，非 Android 限定符白名单）。"""
    parts = low_path.split("/")
    return (
        len(parts) >= 3
        and parts[0] == "res"
        and bool(_RES_RAW_DIR_RE.fullmatch(parts[1]))
        and all(seg and seg not in (".", "..") for seg in parts[2:])
    )


def _is_res_values_strings_resource(low_path: str) -> bool:
    """匹配 res/values/strings.xml 与 res/values-<qualifier>/strings.xml（拒绝投毒目录与路径遍历）。"""
    parts = low_path.split("/")
    return (
        len(parts) == 3
        and parts[0] == "res"
        and bool(_RES_VALUES_DIR_RE.fullmatch(parts[1]))
        and parts[2] == "strings.xml"
    )


def _is_res_xml_resource(low_path: str) -> bool:
    """匹配 res/xml/*.xml 与 res/xml-<qualifier>/*.xml（拒绝路径遍历）。"""
    parts = low_path.split("/")
    return (
        len(parts) >= 3
        and parts[0] == "res"
        and bool(_RES_XML_DIR_RE.fullmatch(parts[1]))
        and all(seg and seg not in (".", "..") for seg in parts[2:])
        and parts[-1].endswith(".xml")
    )


def _is_plaintext_cloud_resource(low_path: str) -> bool:
    """云检测器覆盖的文本/XML/源码配置：排除 AndroidManifest.xml、.arsc（单独经 arsc_strings 扫）、.csv 与越界 res/ 目录。"""
    norm = low_path.replace("\\", "/")
    if (
        not _has_safe_path_segments(norm)
        or norm == "androidmanifest.xml"
        or norm.endswith(".arsc")
        or norm.endswith(_UNSUPPORTED_CLOUD_SUFFIXES)
    ):
        return False
    if norm.startswith("res/"):
        return (
            _is_res_raw_resource(norm)
            or _is_res_values_strings_resource(norm)
            or _is_res_xml_resource(norm)
        )
    return True


def _is_cloud_only_resource(low_path: str) -> bool:
    """仅云检测器新增的资源（res/raw-<qualifier>/、.toml/.mjs/.cjs/.jsx/.ts/.tsx/.yaml/.yml/.env）；不扩展 legacy 过滤器。"""
    norm = low_path.replace("\\", "/")
    return (
        (_is_res_raw_resource(norm) or norm.endswith(_CLOUD_ONLY_SUFFIXES))
        and not norm.endswith(BINARY_RESOURCE_SUFFIXES)
        and _is_plaintext_cloud_resource(norm)
    )


def _is_cloud_literal(rule: CloudProviderRule, raw_val: str) -> bool:
    """完整字面量须符合厂商值形态且非布尔/空值字面量；须在占用候选上限前判定。"""
    return raw_val.lower() not in _NON_CREDENTIAL_LITERALS and bool(rule.value_regex.fullmatch(raw_val))


class _JsonObject:
    __slots__ = ("pairs",)

    def __init__(self, pairs: list[tuple[str, object]]) -> None:
        self.pairs = pairs


# JSON 数值从不作候选：固定哨兵代替 int/float 转换，超长整数不触发 int 位数上限 ValueError 而整份放弃。
_JSON_NUMBER = object()


def _json_number_sentinel(token: str) -> object:
    """JSON 数值 token 一律映射为固定哨兵（不转换、不转字符串）；NaN/Infinity 仍由 parse_constant 拒绝。"""
    del token
    return _JSON_NUMBER


def _walk_cloud_tree(tree: object, rules: list[CloudProviderRule]) -> tuple[_CloudCandidates, bool]:
    """有界迭代遍历结构化映射/数组节点，提取精确键 + 字符串标量候选。"""
    key_rules = {k.lower(): r for r in rules for k in r.config_keys}
    out: _CloudCandidates = []
    pending: list[tuple[object, str]] = [(tree, "")]
    seen_containers: set[tuple[int, str]] = set()
    visited = 0
    work_items = 0
    while pending:
        node, parent_key = pending.pop()
        if isinstance(node, (_JsonObject, dict, list)):
            container_key = (id(node), parent_key)
            if container_key in seen_containers:
                continue
            seen_containers.add(container_key)
        if visited >= _MAX_CLOUD_JSON_NODES:
            return out, True
        visited += 1
        if isinstance(node, _JsonObject):
            pairs = node.pairs
        elif isinstance(node, dict):
            pairs = node.items()
        elif isinstance(node, list):
            for item in reversed(node):
                work_items += 1
                if work_items > _MAX_CLOUD_JSON_NODES:
                    return out, True
                if isinstance(item, (_JsonObject, dict, list)):
                    if (id(item), parent_key) in seen_containers:
                        continue
                    if len(pending) >= _MAX_CLOUD_JSON_NODES * 2:
                        return out, True
                    pending.append((item, parent_key))
            continue
        else:
            continue
        children: list[tuple[object, str]] = []
        for key, item in pairs:
            work_items += 1
            if work_items > _MAX_CLOUD_JSON_NODES:
                return out, True
            if not isinstance(key, str):
                continue
            if isinstance(item, str):
                rule = key_rules.get(key.lower())
                if rule is not None and _is_cloud_literal(rule, item):
                    if len(out) >= _MAX_CLOUD_CANDIDATES_PER_TEXT:
                        return out, True
                    out.append((rule, key, item))
            elif isinstance(item, (_JsonObject, dict, list)):
                if (id(item), key) in seen_containers:
                    continue
                if len(children) + len(pending) >= _MAX_CLOUD_JSON_NODES * 2:
                    return out, True
                children.append((item, key))
        pending.extend(reversed(children))
    return out, False


def _json_cloud_candidates(text: str, rules: list[CloudProviderRule]) -> tuple[_CloudCandidates, bool]:
    """JSON 完整键 + 字符串标量候选；保序处理重复对象键、允许单个前导 UTF-8 BOM，超限或畸形 JSON 直接放弃，不回退正则。

    数值 token 不转换（固定哨兵），从不作候选；NaN/Infinity 仍按畸形拒绝。

    返回 (候选, 是否因节点/候选上限遗漏证据)。
    """
    if len(text) > _MAX_CLOUD_SCAN_CHARS:
        return [], False
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        tree = json.loads(
            text,
            parse_constant=reject_nonfinite_json_constant,
            parse_float=_json_number_sentinel,
            parse_int=_json_number_sentinel,
            object_pairs_hook=_JsonObject,
        )
    except RecursionError:
        # 嵌套超解析器递归深度：输入未判定，属实际未扫到的覆盖缺口（区别于语法畸形）。
        return [], True
    except ValueError:
        return [], False
    return _walk_cloud_tree(tree, rules)


def _toml_cloud_candidates(text: str, rules: list[CloudProviderRule]) -> tuple[_CloudCandidates, bool]:
    """TOML 实际字段 + 字符串标量候选：用标准库 tomllib 解析，不扫多行字符串正文，畸形 TOML 不回退正则。"""
    if len(text) > _MAX_CLOUD_SCAN_CHARS:
        return [], False
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        tree = tomllib.loads(text)
    except RecursionError:
        # 嵌套超解析器递归深度：输入未判定，属实际未扫到的覆盖缺口（区别于语法畸形）。
        return [], True
    except (tomllib.TOMLDecodeError, ValueError):
        return [], False
    return _walk_cloud_tree(tree, rules)


_MAX_YAML_DEPTH = 64
_MAX_YAML_NODES = 16_384
_YAML_STR_TAG: str = yaml.SafeLoader.DEFAULT_SCALAR_TAG
_YAML_TAG_PREFIX: str = f"{_YAML_STR_TAG.rsplit(':', 1)[0]}:"
_YAML_MERGE_TAG: str = f"{_YAML_TAG_PREFIX}merge"
_YAML_VALUE_TAG: str = f"{_YAML_TAG_PREFIX}value"


class _YamlBudgetExceeded(Exception):
    """Raised when YAML composition/merge/construction exceeds hard budgets."""


class _BoundedYamlLoader(yaml.SafeLoader):
    """PyYAML SafeLoader with hard node, merge-pair, and nesting depth budgets."""

    def __init__(self, stream: str) -> None:
        super().__init__(stream)
        self._node_limit = min(_MAX_CLOUD_JSON_NODES, _MAX_YAML_NODES)
        self._composed_nodes = 0
        self._constructed_nodes = 0
        self._merged_pairs = 0
        self._compose_depth = 0
        self._construct_depth = 0
        self._flatten_depth = 0
        self._flattened_nodes: set[int] = set()
        self._flattening_nodes: set[int] = set()

    def compose_node(self, parent: Any, index: Any) -> Any:
        self._composed_nodes += 1
        self._compose_depth += 1
        if self._composed_nodes > self._node_limit or self._compose_depth > _MAX_YAML_DEPTH:
            raise _YamlBudgetExceeded
        try:
            return super().compose_node(parent, index)
        finally:
            self._compose_depth -= 1

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        node_id = id(node)
        if node_id in self._flattened_nodes:
            return
        if node_id in self._flattening_nodes:
            raise _YamlBudgetExceeded
        if len(node.value) > self._node_limit:
            raise _YamlBudgetExceeded
        self._flatten_depth += 1
        if self._flatten_depth > _MAX_YAML_DEPTH:
            self._flatten_depth -= 1
            raise _YamlBudgetExceeded
        self._flattening_nodes.add(node_id)
        try:
            merge: list[tuple[yaml.Node, yaml.Node]] = []

            def _charge_merge(src_pairs: list[tuple[yaml.Node, yaml.Node]]) -> None:
                add = len(src_pairs)
                self._merged_pairs += max(1, add)
                if (
                    self._merged_pairs > self._node_limit
                    or len(merge) + add + len(node.value) > self._node_limit
                ):
                    raise _YamlBudgetExceeded

            index = 0
            while index < len(node.value):
                key_node, value_node = node.value[index]
                if key_node.tag == _YAML_MERGE_TAG:
                    del node.value[index]
                    self._merged_pairs += 1
                    if self._merged_pairs > self._node_limit:
                        raise _YamlBudgetExceeded
                    if isinstance(value_node, yaml.MappingNode):
                        self.flatten_mapping(value_node)
                        _charge_merge(value_node.value)
                        if value_node.value:
                            merge.extend(value_node.value)
                    elif isinstance(value_node, yaml.SequenceNode):
                        submerge: list[list[tuple[yaml.Node, yaml.Node]]] = []
                        for subnode in value_node.value:
                            if not isinstance(subnode, yaml.MappingNode):
                                raise ConstructorError(
                                    "while constructing a mapping",
                                    node.start_mark,
                                    f"expected a mapping for merging, but found {subnode.id}",
                                    subnode.start_mark,
                                )
                            self.flatten_mapping(subnode)
                            _charge_merge(subnode.value)
                            if subnode.value:
                                submerge.append(subnode.value)
                        submerge.reverse()
                        for sub_pairs in submerge:
                            if len(merge) + len(sub_pairs) + len(node.value) > self._node_limit:
                                raise _YamlBudgetExceeded
                            merge.extend(sub_pairs)
                    else:
                        raise ConstructorError(
                            "while constructing a mapping",
                            node.start_mark,
                            f"expected a mapping or list of mappings for merging, but found {value_node.id}",
                            value_node.start_mark,
                        )
                elif key_node.tag == _YAML_VALUE_TAG:
                    key_node.tag = _YAML_STR_TAG
                    index += 1
                else:
                    index += 1
            if merge:
                if len(merge) + len(node.value) > self._node_limit:
                    raise _YamlBudgetExceeded
                node.value = merge + node.value
            self._flattened_nodes.add(node_id)
        finally:
            self._flattening_nodes.discard(node_id)
            self._flatten_depth -= 1

    def construct_object(self, node: Any, deep: bool = False) -> Any:
        self._constructed_nodes += 1
        self._construct_depth += 1
        if self._constructed_nodes > self._node_limit or self._construct_depth > _MAX_YAML_DEPTH:
            raise _YamlBudgetExceeded
        try:
            return super().construct_object(node, deep=deep)
        finally:
            self._construct_depth -= 1


def _yaml_cloud_candidates(text: str, rules: list[CloudProviderRule]) -> tuple[_CloudCandidates, bool]:
    """有界 YAML 解析（yaml.SafeLoader + _MAX_CLOUD_JSON_NODES），畸形不回退正则。"""
    if len(text) > _MAX_CLOUD_SCAN_CHARS:
        return [], False
    if text.startswith("\ufeff"):
        text = text[1:]
    loader = _BoundedYamlLoader(text)
    out: _CloudCandidates = []
    exhausted = False
    try:
        docs = 0
        while loader.check_data():
            docs += 1
            if docs > 32:
                exhausted = True
                break
            tree = loader.get_data()
            if tree is None:
                continue
            doc_cands, doc_exhausted = _walk_cloud_tree(tree, rules)
            for item in doc_cands:
                if len(out) >= _MAX_CLOUD_CANDIDATES_PER_TEXT:
                    return out, True
                out.append(item)
            if doc_exhausted:
                exhausted = True
                break
    except (_YamlBudgetExceeded, RecursionError):
        return out, True
    except (yaml.YAMLError, ValueError):
        return [], False
    finally:
        loader.dispose()
    return out, exhausted


def _strip_js_comments_and_multiline_templates(text: str) -> str:
    """线性 O(N) 剥离 JS/TS 行注释、块注释及跨行模板文档正文，保留字符串字面量与代码结构。"""
    n = len(text)
    if "//" not in text and "/*" not in text and "`" not in text:
        return text
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        if ch in ("'", '"'):
            quote = ch
            start = i
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            out.append(text[start:i])
            continue
        if ch == "`":
            start = i
            i += 1
            has_newline = False
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == "\n":
                    has_newline = True
                i += 1
                if c == "`":
                    break
            seg = text[start:i]
            if has_newline:
                out.append("\n" * seg.count("\n"))
            else:
                out.append(seg)
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                i += 2
                while i < n and text[i] != "\n":
                    i += 1
                out.append(" ")
                continue
            if nxt == "*":
                i += 2
                nl_count = 0
                while i < n:
                    if text[i] == "\n":
                        nl_count += 1
                    if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                        i += 2
                        break
                    i += 1
                out.append("\n" * nl_count if nl_count else " ")
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _js_cloud_candidates(text: str, rules: list[CloudProviderRule]) -> tuple[_CloudCandidates, bool]:
    """JS/TS 对象属性与变量赋值扫描器（拒绝后缀扩展键、== 比较、+ 拼接与注释/跨行模板文档）。"""
    if len(text) > _MAX_CLOUD_SCAN_CHARS:
        return [], False
    lowered = text.lower()
    active_rules = [r for r in rules if any(k.lower() in lowered for k in r.config_keys)]
    if not active_rules:
        return [], False
    cleaned = _strip_js_comments_and_multiline_templates(text)
    out: _CloudCandidates = []
    for rule in active_rules:
        for m in rule.js_kv_regex.finditer(cleaned):
            val = m.group("val")
            if not _is_cloud_literal(rule, val):
                continue
            key = m.group("qkey") or m.group("ukey") or ""
            if not key:
                continue
            if len(out) >= _MAX_CLOUD_CANDIDATES_PER_TEXT:
                return out, True
            out.append((rule, key, val))
    return out, False


class _HtmlCloudParser(HTMLParser):
    """Bounded stdlib HTML parser separating <script>, leaf <string>, <meta>, and text KV blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.strings: list[tuple[str, str]] = []
        self.metas: list[tuple[str, str]] = []
        self.text_blocks: list[str] = []
        self._in_script = False
        self._script_buf: list[str] = []
        self._in_string = False
        self._string_name = ""
        self._string_nested = False
        self._string_buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        low = tag.lower()
        if low == "script":
            self._in_script = True
            self._script_buf = []
            return
        if self._in_string:
            self._string_nested = True
            return
        if low == "string":
            attr_map = {k.lower(): v for k, v in attrs if isinstance(k, str)}
            name = attr_map.get("name")
            if isinstance(name, str) and name:
                self._in_string = True
                self._string_name = name
                self._string_nested = False
                self._string_buf = []
        elif low == "meta":
            attr_map = {k.lower(): v for k, v in attrs if isinstance(k, str)}
            name = attr_map.get("name")
            content = attr_map.get("content")
            if isinstance(name, str) and isinstance(content, str):
                self.metas.append((name, content))

    def handle_endtag(self, tag: str) -> None:
        low = tag.lower()
        if low == "script" and self._in_script:
            self._in_script = False
            body = "".join(self._script_buf)
            if body.strip():
                self.scripts.append(body)
            self._script_buf = []
        elif low == "string" and self._in_string:
            if not self._string_nested:
                self.strings.append((self._string_name, "".join(self._string_buf)))
            self._in_string = False
            self._string_name = ""
            self._string_nested = False
            self._string_buf = []

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buf.append(data)
        elif self._in_string:
            self._string_buf.append(data)
        elif data.strip():
            self.text_blocks.append(data)


def _html_cloud_candidates(text: str, rules: list[CloudProviderRule]) -> tuple[_CloudCandidates, bool]:
    """HTML 云凭据扫描：<script> 走 JS 扫描器，兼提 <string>/<meta> 与正文 KV 块（自动跳过 HTML 注释）。"""
    if len(text) > _MAX_CLOUD_SCAN_CHARS:
        return [], False
    lowered = text.lower()
    active_rules = [r for r in rules if any(k.lower() in lowered for k in r.config_keys)]
    if not active_rules:
        return [], False
    parser = _HtmlCloudParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:  # noqa: BLE001 — malformed HTML degrades cleanly without raising
        logger.debug("[backend_credential] HTML 解析异常，跳过", exc_info=True)
        return [], False
    key_rules = {k.lower(): r for r in active_rules for k in r.config_keys}
    out: _CloudCandidates = []
    exhausted = False

    def _emit(rule: CloudProviderRule, key: str, val: str) -> bool:
        nonlocal exhausted
        if len(out) >= _MAX_CLOUD_CANDIDATES_PER_TEXT:
            exhausted = True
            return False
        out.append((rule, key, val))
        return True

    for script_body in parser.scripts:
        cands, script_ex = _js_cloud_candidates(script_body, active_rules)
        for rule, key, val in cands:
            if not _emit(rule, key, val):
                return out, True
        if script_ex:
            exhausted = True

    for raw_name, raw_text in parser.strings:
        rule = key_rules.get(raw_name.lower())
        if rule is None:
            continue
        val = raw_text.strip(_XML_ASCII_WS)
        if _is_cloud_literal(rule, val) and not _emit(rule, raw_name, val):
            return out, True

    for raw_name, raw_val in parser.metas:
        rule = key_rules.get(raw_name.lower())
        if rule is None:
            continue
        val = raw_val.strip(_XML_ASCII_WS)
        if _is_cloud_literal(rule, val) and not _emit(rule, raw_name, val):
            return out, True

    for block in parser.text_blocks:
        cands, block_ex = _regex_cloud_candidates(block, active_rules)
        for rule, key, val in cands:
            if not _emit(rule, key, val):
                return out, True
        if block_ex:
            exhausted = True

    return out, exhausted


def _xml_element_cloud_candidates(
    root: Any,
    rules: list[CloudProviderRule],
    *,
    allow_name_value_attrs: bool = False,
) -> tuple[_CloudCandidates, bool]:
    """从安全解析后的 XML / AXML 树提取精确键候选（带节点与候选硬帽）。"""
    key_rules = {k.lower(): r for r in rules for k in r.config_keys}
    out: _CloudCandidates = []
    visited = 0
    for elem in root.iter():
        visited += 1
        if visited > _MAX_CLOUD_JSON_NODES:
            return out, True
        tag = elem.tag.rsplit("}", 1)[-1] if isinstance(elem.tag, str) else ""
        if tag.lower() == "string" and len(elem) == 0:
            raw_name = elem.attrib.get("name") or android_attr(elem, "name")
            if isinstance(raw_name, str):
                rule = key_rules.get(raw_name.lower())
                if rule is not None and isinstance(elem.text, str):
                    val = elem.text.strip(_XML_ASCII_WS)
                    if _is_cloud_literal(rule, val):
                        if len(out) >= _MAX_CLOUD_CANDIDATES_PER_TEXT:
                            return out, True
                        out.append((rule, raw_name, val))
                        continue
        if allow_name_value_attrs:
            raw_name = elem.attrib.get("name") or android_attr(elem, "name")
            raw_val = elem.attrib.get("value") or android_attr(elem, "value")
            if isinstance(raw_name, str) and isinstance(raw_val, str):
                rule = key_rules.get(raw_name.lower())
                if rule is not None and _is_cloud_literal(rule, raw_val):
                    if len(out) >= _MAX_CLOUD_CANDIDATES_PER_TEXT:
                        return out, True
                    out.append((rule, raw_name, raw_val))
    return out, False


def _xml_cloud_candidates(
    text: str,
    rules: list[CloudProviderRule],
    *,
    allow_name_value_attrs: bool = False,
) -> tuple[_CloudCandidates, bool]:
    """明文 .xml 候选：经 safe_fromstring 安全解析，只认完整 <string> 与受控 name/value 属性。"""
    if len(text) > _MAX_CLOUD_SCAN_CHARS:
        return [], False
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        root = safe_fromstring(text)
    except (UnsafeXmlError, expat.ExpatError):
        return [], False
    return _xml_element_cloud_candidates(root, rules, allow_name_value_attrs=allow_name_value_attrs)


def _axml_cloud_candidates(raw: bytes, rules: list[CloudProviderRule]) -> tuple[_CloudCandidates, bool]:
    """二进制 AXML（res/xml/*.xml、res/values*/strings.xml）云凭据提取。"""
    if not raw or len(raw) > _MAX_RESOURCE_BYTES:
        return [], False
    try:
        root = parse_axml_to_etree(
            lambda: BytesSliceStream(raw, max_bytes=_MAX_RESOURCE_BYTES),
            max_stream_bytes=_MAX_RESOURCE_BYTES,
        )
    except (AxmlStreamError, ValueError, RuntimeError):
        logger.debug("[backend_credential] 二进制 AXML 解析失败，跳过", exc_info=True)
        return [], False
    return _xml_element_cloud_candidates(root, rules, allow_name_value_attrs=True)


def _regex_cloud_candidates(text: str, rules: list[CloudProviderRule]) -> tuple[_CloudCandidates, bool]:
    """明文锚定字面量候选：仅匹配整行完整键值与闭合引号字面量。"""
    lowered_text = text.lower()
    active_rules = [r for r in rules if any(k.lower() in lowered_text for k in r.config_keys)]
    out: _CloudCandidates = []
    for rule in active_rules:
        for m in rule.kv_regex.finditer(text):
            val = m.group("val")
            if not _is_cloud_literal(rule, val):
                continue
            if len(out) >= _MAX_CLOUD_CANDIDATES_PER_TEXT:
                return out, True
            out.append((rule, m.group("key"), val))
    return out, False


def _properties_cloud_candidates(text: str, rules: list[CloudProviderRule]) -> tuple[_CloudCandidates, bool]:
    """.properties 候选：按逻辑行判定，只对未被续行延展的独立物理行做整行完整键值 fullmatch。

    物理行尾（去行尾回车后）奇数个反斜杠即续到下一物理行；被续行延展的选项及其全部续行均不作字面量，
    续行结束后的下一独立行照常判定。# / ! 开头的注释行不续行；偶数个反斜杠不续行；不解码转义、不拼接逻辑行。
    """
    lowered_text = text.lower()
    active_rules = [r for r in rules if any(k.lower() in lowered_text for k in r.config_keys)]
    if not active_rules:
        return [], False
    independent: list[str] = []
    continuing = False
    for line in text.split("\n"):
        body = line[:-1] if line.endswith("\r") else line
        odd_tail = (len(body) - len(body.rstrip("\\"))) % 2 == 1
        if continuing:
            continuing = odd_tail
            continue
        if body.lstrip(_PROPERTIES_WS).startswith(_PROPERTIES_COMMENT_PREFIXES):
            continue
        continuing = odd_tail
        if not continuing:
            independent.append(line)
    out: _CloudCandidates = []
    for rule in active_rules:
        for line in independent:
            m = rule.kv_regex.fullmatch(line)
            if m is None or not _is_cloud_literal(rule, m.group("val")):
                continue
            if len(out) >= _MAX_CLOUD_CANDIDATES_PER_TEXT:
                return out, True
            out.append((rule, m.group("key"), m.group("val")))
    return out, False


def _ini_cloud_candidates(text: str, rules: list[CloudProviderRule]) -> tuple[_CloudCandidates, bool]:
    """INI 实际选项候选（.ini 与显式 ``[section]`` 头的 .txt），按标准库 configparser 默认行语法（无插值）判定。

    逐行区分 section 头、``键 = 值`` / ``键: 值`` 实际选项与比所属选项缩进更深的续行（空行、整行注释不截断值）。
    只取未被续行延展的单行完整引号字面量选项，续行正文绝不抽取；重复选项每次实际出现均保留。选项名按原样（含引号）
    比较、不去引号：带引号的选项名不匹配注册表键。缺 section 头、
    section 头不合窄语法（``[A-Za-z_][A-Za-z0-9_.-]{0,63}``，非 configparser 全语法，含空白、冒号、数字开头等不合该字符集的 section 名不支持）或无分隔符的行
    即畸形：整份放弃，不回退正则，不记覆盖缺口。候选超上限仍校验全文，畸形优先。
    """
    if len(text) > _MAX_CLOUD_SCAN_CHARS:
        return [], False
    if text.startswith("\ufeff"):
        text = text[1:]
    key_rules = {k.lower(): r for r in rules for k in r.config_keys}
    out: _CloudCandidates = []
    overflow = False
    in_section = False
    option_open = False  # 是否有可被续行延展的当前选项（section 头后复位）
    indent_level = 0
    pending: tuple[CloudProviderRule, str, str] | None = None  # 当前选项的完整候选，遇续行作废
    for line in text.split("\n"):
        value = line.strip()
        if not value or value.startswith(("#", ";")):
            continue
        indent = len(line) - len(line.lstrip())
        if option_open and indent > indent_level:
            pending = None
            continue
        if pending is not None:
            if len(out) < _MAX_CLOUD_CANDIDATES_PER_TEXT:
                out.append(pending)
            else:
                overflow = True
            pending = None
        indent_level = indent
        if value.startswith("["):
            if not _INI_SECTION_HEADER_RE.fullmatch(value):
                return [], False
            in_section, option_open = True, False
            continue
        delims = [i for i in (value.find("="), value.find(":")) if i >= 0]
        if not in_section or not delims or min(delims) == 0:
            return [], False
        option_open = True
        rule = key_rules.get(value[: min(delims)].rstrip().lower())
        if rule is None:
            continue
        m = rule.kv_regex.fullmatch(line)
        if m is not None and _is_cloud_literal(rule, m.group("val")):
            pending = (rule, m.group("key"), m.group("val"))
    if pending is not None:
        if len(out) < _MAX_CLOUD_CANDIDATES_PER_TEXT:
            out.append(pending)
        else:
            overflow = True
    return out, overflow


def _starts_with_txt_section_header(stripped: str) -> bool:
    """去 BOM、去首尾空白后的首行是否恰为 INI 式 ``[section]`` 头（非 JSON 数组首行）。"""
    if not stripped.startswith("["):
        return False
    end = stripped.find("\n")
    first = (stripped if end < 0 else stripped[:end]).rstrip(" \t\r")
    return bool(_INI_SECTION_HEADER_RE.fullmatch(first)) and first[1:-1] not in _JSON_BARE_LITERALS


def _select_cloud_candidates(
    text: str,
    source: str,
    low_loc: str,
    provider_rules: list[CloudProviderRule],
) -> tuple[_CloudCandidates, bool]:
    """按已知结构化/源码/纯文本后缀优先路由，对 .txt、未知后缀资源与 DEX 片段使用内容形态启发式。"""
    if source == "resource":
        if low_loc.endswith(".json"):
            return _json_cloud_candidates(text, provider_rules)
        if low_loc.endswith(".xml"):
            return _xml_cloud_candidates(
                text,
                provider_rules,
                allow_name_value_attrs=_is_res_xml_resource(low_loc.replace("\\", "/")),
            )
        if low_loc.endswith(".toml"):
            return _toml_cloud_candidates(text, provider_rules)
        if low_loc.endswith(_YAML_CLOUD_SUFFIXES):
            return _yaml_cloud_candidates(text, provider_rules)
        if low_loc.endswith(_JS_CLOUD_SUFFIXES):
            return _js_cloud_candidates(text, provider_rules)
        if low_loc.endswith(_HTML_CLOUD_SUFFIXES):
            return _html_cloud_candidates(text, provider_rules)
        if low_loc.endswith(".ini"):
            return _ini_cloud_candidates(text, provider_rules)
        if low_loc.endswith(".properties"):
            return _properties_cloud_candidates(text, provider_rules)
        if low_loc.endswith(_PLAIN_CLOUD_SUFFIXES):
            return _regex_cloud_candidates(text, provider_rules)
    body = text[1:] if text.startswith("\ufeff") else text
    stripped = body.strip()
    if source == "resource" and low_loc.endswith(".txt") and _starts_with_txt_section_header(stripped):
        # 显式 [section] 头的 .txt 是 INI 配置文本：按实际选项判定，即便末行恰以 ] 结尾也不当 JSON 数组。
        return _ini_cloud_candidates(text, provider_rules)
    if stripped.startswith(("{", "[")) and stripped.endswith(("}", "]")):
        return _json_cloud_candidates(text, provider_rules)
    if stripped.startswith("<") and stripped.endswith(">"):
        return _xml_cloud_candidates(text, provider_rules)
    return _regex_cloud_candidates(text, provider_rules)

#: 云/SaaS 凭据识别覆盖的应用样本平台（Android / iOS / Windows）；网页观测等外部材料不在内。
_CLOUD_SCAN_PLATFORMS = frozenset({"android", "ios", "windows"})


def _is_app_sample_context(ctx: object) -> bool:
    """云/SaaS 识别对三端应用样本生效；缺 platform / 空串按 android 兼容（同 registry 兜底）。"""
    return str(getattr(ctx, "platform", "android") or "android").strip().lower() in _CLOUD_SCAN_PLATFORMS


class BackendCredentialAnalyzer(BaseAnalyzer):
    """抠 APK 内硬编码后端 / 管理凭据，产出 category=BACKEND_CREDENTIAL 的高敏取证线索。"""

    name: str = "backend_credential"
    meta_key_categories = {
        'backend_credential_count': 'record',
        'dex_strings_truncated': 'coverage',
        # 资源面覆盖缺口：让 count=0 能区分「确实没有」与「没扫全」。
        'backend_credential_list_failed': 'coverage',
        'backend_credential_read_failed': 'coverage',
        'backend_credential_oversize_skipped': 'coverage',
        'backend_credential_budget_exhausted': 'coverage',
    }
    meta_keys = frozenset(meta_key_categories)
    requires: list[str] = []

    def analyze(self, ctx: "AnalysisContext") -> AnalyzerResult:
        result = AnalyzerResult(analyzer=self.name)
        patterns, where, evidence = self._load_rules()
        # 非应用样本上下文（如网页观测）：云规则为空即不扫云候选、不枚举仅云新增读取，legacy 路径照旧。
        provider_rules = self._load_cloud_provider_rules() if _is_app_sample_context(ctx) else []
        if not patterns and not provider_rules:
            logger.info("[%s] 无可用后端凭据规则，跳过", self.name)
            return result
        provider_rule_map = {r.provider_id: r for r in provider_rules}
        # legacy: value -> (title, source, location, where, evidence)，保首条
        hits: dict[str, _LegacyHit] = {}
        # 云/SaaS：原始命中值（provider:key=<RAW>）-> 有上限的确定性出现引用
        cloud_hits: _CloudHits = {}
        _ok, dex_strings = collect_dex_strings(ctx, self.name, max_strings=_MAX_DEX_STRINGS, result=result)
        cloud_dex_lost = False
        for s in dex_strings:
            truncated, exhausted = self._scan_text(
                s,
                "dex",
                "dex_strings",
                patterns,
                hits,
                default_where=where,
                default_evidence=tuple(evidence),
                provider_rules=provider_rules,
                cloud_hits=cloud_hits,
            )
            cloud_dex_lost = cloud_dex_lost or truncated or exhausted
        if cloud_dex_lost:
            # DEX 云超字符预算 / 单文本候选上限遗漏：属 DEX 覆盖缺口，不记资源预算；单组引用上限不在此列。
            result.meta["dex_strings_truncated"] = True
        resource_coverage = self._scan_resources(
            ctx,
            patterns,
            hits,
            default_where=where,
            default_evidence=tuple(evidence),
            provider_rules=provider_rules,
            cloud_hits=cloud_hits,
        )
        # 只写实际发生的覆盖缺口；缺失键即「没发生过这类缺口」（见 core/coverage.py 的约定）。
        # ★键名写成字面量而非 coverage_meta_key(self.name, ...) 动态拼：meta_scan 契约要求
        #   「声明的键」与「代码里静态可见的写入」双向对齐，动态拼键会让扫描器只看到 <dynamic>、
        #   等于绕过整套契约。字面量虽啰嗦，但护栏能核。
        for suffix, value in resource_coverage.items():
            if suffix == "list_failed":
                result.meta["backend_credential_list_failed"] = value
            elif suffix == "read_failed":
                result.meta["backend_credential_read_failed"] = value
            elif suffix == "oversize_skipped":
                result.meta["backend_credential_oversize_skipped"] = value
            elif suffix == "budget_exhausted":
                result.meta["backend_credential_budget_exhausted"] = value

        for value in sorted(hits.keys() | cloud_hits.keys()):
            try:
                if value not in cloud_hits:
                    title, source, location, hit_where, hit_ev = hits[value]
                    result.leads.append(
                        self._build_lead(value, title, source, location, hit_where, list(hit_ev))
                    )
                    continue
                title, occurrences, counts = cloud_hits[value]
                if sum(counts.values()) > len(occurrences):
                    title += _CLOUD_REFS_CAPPED_NOTE.format(kept=len(occurrences))
                pid = value.split(":", 1)[0]
                prule = provider_rule_map.get(pid)
                if prule:
                    hit_where, cloud_evidence = prule.where_to_request, prule.evidence_to_obtain
                else:
                    hit_where, cloud_evidence = cloud_credential_provider_routing(pid)
                refs = self._cloud_source_refs(value, occurrences)
                result.leads.append(
                    self._build_lead(
                        value,
                        title,
                        refs[0].source,
                        refs[0].location,
                        hit_where,
                        list(cloud_evidence),
                        compliance=_CLOUD_COMPLIANCE,
                        confidence=Confidence.MEDIUM,
                        source_refs=refs,
                    )
                )
            except Exception:
                logger.exception("[%s] 构建线索失败（已跳过）", self.name)

        result.meta["backend_credential_count"] = len(result.leads)
        if result.leads:
            logger.info("[%s] 硬编码后端/管理凭据线索 %d 条（高敏）", self.name, len(result.leads))
        return result

    def _scan_text(
        self,
        text: str,
        source: str,
        location: str,
        patterns: list[_Pattern],
        hits: dict[str, _LegacyHit],
        *,
        default_where: str = _DEFAULT_WHERE,
        default_evidence: tuple[str, ...] = (),
        provider_rules: list[CloudProviderRule] | None = None,
        cloud_hits: _CloudHits | None = None,
    ) -> tuple[bool, bool]:
        """从一段文本抽硬编码凭据，去重累积。返回 (超云扫描字符预算而跳过云检测, 云候选/节点上限遗漏证据)。绝不抛。"""
        if not text:
            return False, False
        if _ANCHOR_RE.search(text):
            try:
                for p in patterns:
                    for m in p.regex.finditer(text):
                        value = self._extract_value(p, m)
                        if value:
                            hits.setdefault(
                                value,
                                (
                                    p.title,
                                    source,
                                    location,
                                    p.where_to_request or default_where,
                                    p.evidence_to_obtain or default_evidence,
                                ),
                            )
            except Exception:
                logger.exception("[%s] 扫描文本失败：%s", self.name, location)
        if provider_rules and cloud_hits is not None:
            return self._scan_cloud_provider_text(text, source, location, provider_rules, cloud_hits)
        return False, False

    @staticmethod
    def _record_cloud_candidates(
        candidates: _CloudCandidates,
        source: str,
        location: str,
        cloud_hits: _CloudHits,
    ) -> None:
        for rule, matched_key, raw_val in candidates:
            canonical_key = matched_key.strip().lower()
            raw_hit = format_cloud_provider_hit(rule.provider_id, canonical_key, raw_val)
            # 标题仅含厂商标签与规范键名，绝不携带原始凭据值。
            title = f"{rule.label}（精确上下文配置键：{canonical_key}，未验证归属）"
            _title, occurrences, counts = cloud_hits.setdefault(raw_hit, (title, [], {}))
            n = counts.get((source, location), 0) + 1
            counts[(source, location)] = n
            ref = (source, location, n)
            if len(occurrences) < _MAX_CLOUD_REFS_PER_HIT:
                occurrences.append(ref)
                continue
            worst = max(occurrences)
            if ref < worst:
                occurrences[occurrences.index(worst)] = ref

    def _scan_cloud_provider_text(
        self,
        text: str,
        source: str,
        location: str,
        provider_rules: list[CloudProviderRule],
        cloud_hits: _CloudHits,
    ) -> tuple[bool, bool]:
        """按精确厂商前缀上下文配置键名提取原始云/SaaS凭据命中，按 (provider, key, raw_val) 分组保留引用。绝不抛。

        返回 (DEX 超字符预算跳过, 候选/节点上限遗漏证据)。单组引用上限只截断输出，不算遗漏。
        """
        try:
            low_loc = location.lower()
            if source == "resource" and not _is_plaintext_cloud_resource(low_loc):
                return False, False
            if len(text) > _MAX_CLOUD_SCAN_CHARS:
                return source == "dex", False
            candidates, exhausted = _select_cloud_candidates(text, source, low_loc, provider_rules)
            self._record_cloud_candidates(candidates, source, location, cloud_hits)
            return False, exhausted
        except Exception:
            logger.exception("[%s] 扫描云凭据配置失败：%s", self.name, location)
            return False, False

    @staticmethod
    def _cloud_source_refs(value: str, occurrences: list[tuple[str, str, int]]) -> list[Evidence]:
        """每条保留引用一条证据：(source, location, 同位置序号)，snippet 固定脱敏不留原值。"""
        del value
        return [
            Evidence(source=s, location=loc, snippet=f"{_REDACTED_MARKER} #{n}")
            for s, loc, n in sorted(occurrences)
        ]

    @staticmethod
    def _extract_value(p: _Pattern, m: re.Match[str]) -> str:
        """从命中提取凭据值。Basic-Auth：base64 解码捕获组、要求解出 user:pass。其余取整段命中。"""
        if p.decode == _DECODE_BASIC:
            try:
                raw = base64.b64decode(m.group(1), validate=True)
                decoded = raw.decode("utf-8")
            except Exception:  # noqa: BLE001 — 非合法 base64 / 非 utf-8 → 非 Basic 凭据，跳过
                return ""
            # 要求解出 user:pass（含冒号、可打印），否则不是凭据。
            if ":" not in decoded or not decoded.isprintable():
                return ""
            return f"Basic {decoded}"
        return m.group(0)

    def _scan_resources(
        self,
        ctx: "AnalysisContext",
        patterns: list[_Pattern],
        hits: dict[str, _LegacyHit],
        *,
        default_where: str = _DEFAULT_WHERE,
        default_evidence: tuple[str, ...] = (),
        provider_rules: list[CloudProviderRule] | None = None,
        cloud_hits: _CloudHits | None = None,
    ) -> dict[str, int]:
        """扫描 APK 内文本/XML/源码配置资源及 resources.arsc 字符串表。绝不抛。

        先按既有 legacy 过滤器与顺序扫描（预算不变），再用剩余预算扫仅云检测器新增的资源，
        最后在存在 resources.arsc 时扫描编译资源字符串表。
        """
        try:
            files = [p for p in ctx.list_files() if isinstance(p, str)]
        except Exception:
            logger.exception("[%s] 读取 list_files 失败", self.name)
            return {"list_failed": 1}
        cloud_rules = provider_rules if provider_rules and cloud_hits is not None else None
        legacy_files: list[str] = []
        cloud_only_files: list[str] = []
        has_arsc = False
        for path in files:
            low_path = path.replace("\\", "/").lower()
            if low_path == "resources.arsc":
                has_arsc = True
            if ios_extensionless_text(ctx, path) or is_text_resource(
                path, suffixes=TEXT_RESOURCE_SUFFIXES, prefixes=TEXT_RESOURCE_PREFIXES
            ):
                legacy_files.append(path)
            elif cloud_rules and _is_cloud_only_resource(low_path):
                cloud_only_files.append(path)
        total = 0
        read_failed = 0
        oversize = 0
        budget_hit = False
        for legacy, path in [(True, p) for p in legacy_files] + [(False, p) for p in cloud_only_files]:
            if total >= _MAX_TOTAL_RESOURCE_BYTES:
                # 达到总预算＝剩余资源根本没看，必须向下游暴露这个缺口。
                budget_hit = True
                logger.warning("[%s] 文本资源扫描达总预算，停止", self.name)
                break
            if not legacy:
                # 仅云新增路径：读前用中央目录声明大小拦截，查不到/非法即保守跳过，绝不先膨胀再判长。
                try:
                    declared = ctx.declared_size(path)
                except Exception:
                    declared = None
                    logger.exception("[%s] 读取资源声明大小失败：%s", self.name, path)
                if not isinstance(declared, int) or isinstance(declared, bool) or declared < 0:
                    read_failed += 1
                    continue
                if declared > _MAX_RESOURCE_BYTES:
                    oversize += 1
                    continue
                if declared > _MAX_TOTAL_RESOURCE_BYTES - total:
                    budget_hit = True
                    continue
            try:
                data = ctx.read_file(path)
            except Exception:
                # 单个资源读失败不中断扫描，但要计数——读不到 ≠ 里面没有。
                read_failed += 1
                logger.exception("[%s] 读取资源失败：%s", self.name, path)
                continue
            if data is None and not legacy:
                # 仅云已准入读取返回 None＝没读到，计读失败；b"" 是成功读到的空文件，不记。
                read_failed += 1
                logger.warning("[%s] 读取资源返回空值：%s", self.name, path)
                continue
            if not data:
                continue  # 空文件不是覆盖缺口，静默跳过
            if not legacy:
                # 实际返回字节一律计入预算（即便读后超限被跳过），防声明大小失真。
                total += len(data)
                if len(data) > _MAX_RESOURCE_BYTES:
                    oversize += 1
                    continue
                if total > _MAX_TOTAL_RESOURCE_BYTES:
                    budget_hit = True
                    continue
            elif len(data) > _MAX_RESOURCE_BYTES:
                # 超大资源被整个跳过，是覆盖缺口而非「未命中」。
                oversize += 1
                continue
            else:
                total += len(data)

            low_path = path.replace("\\", "/").lower()
            if (
                cloud_rules
                and cloud_hits is not None
                and isinstance(data, (bytes, bytearray))
                and low_path.endswith(".xml")
                and _is_plaintext_cloud_resource(low_path)
                and is_binary_axml(data)
            ):
                # 二进制 AXML（res/xml/*.xml 或 res/values*/strings.xml）：走有界流式 AXML 解析。
                axml_cands, exhausted = _axml_cloud_candidates(bytes(data), cloud_rules)
                self._record_cloud_candidates(axml_cands, "resource", path, cloud_hits)
                budget_hit = budget_hit or exhausted
                continue

            text = (
                data.decode("utf-8", errors="replace")
                if isinstance(data, (bytes, bytearray))
                else str(data)
            )
            if legacy:
                _truncated, exhausted = self._scan_text(
                    text,
                    "resource",
                    path,
                    patterns,
                    hits,
                    default_where=default_where,
                    default_evidence=default_evidence,
                    provider_rules=provider_rules,
                    cloud_hits=cloud_hits,
                )
            elif cloud_rules and cloud_hits is not None:
                # 仅云：不跑 legacy 规则，避免扩展 legacy 扫描面。
                _truncated, exhausted = self._scan_cloud_provider_text(
                    text, "resource", path, cloud_rules, cloud_hits
                )
            else:
                exhausted = False
            budget_hit = budget_hit or exhausted

        if has_arsc and cloud_rules and cloud_hits is not None:
            arsc_truncated = self._scan_arsc_strings(
                ctx,
                patterns,
                hits,
                default_where=default_where,
                default_evidence=default_evidence,
                provider_rules=cloud_rules,
                cloud_hits=cloud_hits,
            )
            budget_hit = budget_hit or arsc_truncated

        return {
            key: value
            for key, value in {
                "read_failed": read_failed,
                "oversize_skipped": oversize,
                "budget_exhausted": int(budget_hit),
            }.items()
            if value
        }

    def _scan_arsc_strings(
        self,
        ctx: "AnalysisContext",
        patterns: list[_Pattern],
        hits: dict[str, _LegacyHit],
        *,
        default_where: str,
        default_evidence: tuple[str, ...],
        provider_rules: list[CloudProviderRule],
        cloud_hits: _CloudHits,
    ) -> bool:
        """扫描 resources.arsc 中的 (key_name, value) 字符串资源项；返回是否命中字符串预算截断。绝不抛。"""
        try:
            table = extract_resource_strings(ctx)
        except Exception:  # noqa: BLE001 — ARSC 解析失败不影响文本资源扫描
            logger.exception("[%s] 解析 resources.arsc 字符串表失败", self.name)
            return False
        truncated = bool(table.strings_truncated)
        if not table.entries:
            return truncated
        key_rules = {k.lower(): r for r in provider_rules for k in r.config_keys}
        for _res_id, key_name, val in table.entries:
            if not key_name or not val:
                continue
            loc = f"resources.arsc:string/{key_name}"
            rule = key_rules.get(key_name.strip().lower())
            if rule is not None and _is_cloud_literal(rule, val):
                self._record_cloud_candidates([(rule, key_name, val)], "resource", loc, cloud_hits)
            if _ANCHOR_RE.search(val):
                for p in patterns:
                    for m in p.regex.finditer(val):
                        extracted = self._extract_value(p, m)
                        if extracted:
                            hits.setdefault(
                                extracted,
                                (
                                    p.title,
                                    "resource",
                                    loc,
                                    p.where_to_request or default_where,
                                    p.evidence_to_obtain or default_evidence,
                                ),
                            )
        return truncated

    def _build_lead(
        self,
        value: str,
        title: str,
        source: str,
        location: str,
        where: str,
        evidence: list[str],
        *,
        compliance: str = _COMPLIANCE,
        confidence: Confidence = Confidence.HIGH,
        source_refs: list[Evidence] | None = None,
    ) -> Lead:
        refs = source_refs or [Evidence(source=source, location=location, snippet=_REDACTED_MARKER)]
        return Lead(
            category=LeadCategory.BACKEND_CREDENTIAL,
            value=value,
            subject=None,
            where_to_request=where,
            evidence_to_obtain=list(evidence),
            confidence=confidence,
            source_refs=refs,
            notes=f"{compliance}（{title}）",
            advice="建议调证",
        )

    def _load_rules(self) -> tuple[list[_Pattern], str, list[str]]:
        from fxapk.core.textutil import as_str_list

        data = load_rules(_RULES_NAME)
        if not isinstance(data, dict):
            if data:
                logger.warning("[%s] 规则顶层应为 dict，实际 %s", self.name, type(data).__name__)
            return [], _DEFAULT_WHERE, []
        where = str_or_empty(data.get("where_to_request")) or _DEFAULT_WHERE
        evidence = as_str_list(data.get("evidence_to_obtain"))
        patterns: list[_Pattern] = []
        for entry in data.get("patterns") or []:
            if not isinstance(entry, dict):
                continue
            pid = entry.get("id")
            raw = entry.get("regex")
            if not isinstance(pid, str) or not pid.strip() or not isinstance(raw, str):
                logger.warning("[%s] 跳过缺 id/regex 的规则：%r", self.name, entry)
                continue
            try:
                compiled = re.compile(raw)
            except re.error:
                logger.warning("[%s] 规则正则编译失败，跳过：%s", self.name, pid)
                continue
            patterns.append(
                _Pattern(
                    id=pid.strip(),
                    title=str_or_empty(entry.get("title")) or pid.strip(),
                    regex=compiled,
                    decode=str_or_empty(entry.get("decode")),
                    where_to_request=str_or_empty(entry.get("where_to_request")),
                    evidence_to_obtain=tuple(as_str_list(entry.get("evidence_to_obtain"))),
                )
            )
        return patterns, where, evidence

    def _load_cloud_provider_rules(self) -> list[CloudProviderRule]:
        return load_cloud_credential_providers()
