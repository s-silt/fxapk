"""TLD 判定策略的单一真源：**刻意的双轨**，不是待统一的冗余。

两档口径针对的是两种完全不同的输入，绝不能合并成一个集合：

- ``BARE_STRICT_TLDS``（窄集，36 条）治**裸域名 token**——反编译源 / 压缩 JS 的
  字面量里出现的裸点分串。``top``/``cc``/``info``/``online``/``live``/``work`` 等
  被**故意**排除：``rect.top`` / ``console.info`` / ``f32.store`` 这类代码标识符  # leak-scan: allow 判据要求带热门 TLD 的裸 token 字面：换 example.com 则 .com 本就在窄集内、测不到边界；这是 JS 属性访问形态不是域名
  与它们高频撞车，收进来会爆量误报。这些 TLD 的真域名仍可经字面量里完整 URL
  （``http(s)://``）的 host 通道抽到，裸通道漏掉它们是可接受的代价。

- ``URL_HOST_TLDS``（宽集，65 条）治 **URL 派生 host**——``http://`` 前缀已确立
  域名性，代码标识符不会长成 ``http://rect.top`` 的形态；此处若错用窄集，会把  # leak-scan: allow 判据要求带热门 TLD 的裸 token 字面：换 example.com 则 .com 本就在窄集内、测不到边界；这是 JS 属性访问形态不是域名
  ``.top``/``.cc``/``.info`` 等真 C2 常用 TLD 的域名误杀，与「宁可漏、不可造」里
  更该守的「不可误杀真线索」冲突。宽集的存在意义正是兜住窄集刻意放走的那批。

★后人注意：看到「两个集合差 29 条」不要动手"统一"——差集就是设计本身。
唯一允许的演进是各档独立增删条目（并递增 ``POLICY_VERSION``），
两档的**适用通道**（裸 token → 窄集，URL host → 宽集）不许交叉。
"""

from __future__ import annotations

import importlib.resources
import logging
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

POLICY_VERSION: str = "1"

# 裸域名安全 TLD 白名单：字面量内的裸点分串只有末段属此集合才认域名。
# 刻意剔除与代码标识符 / 压缩 JS 高频撞车的短 TLD（top/cc/info/id/to/me/in/so/ai/
# im/store/online/work/link/live/win/...）——见模块 docstring。
BARE_STRICT_TLDS: frozenset[str] = frozenset(
    {
        "com", "cn", "net", "org", "gov", "edu", "biz", "io", "co",
        "xyz", "vip", "club", "shop", "site", "app", "tech", "cloud",
        "fun", "ltd", "pro", "wang", "ren", "mobi", "asia", "icu",
        "hk", "tw", "mo", "jp", "kr", "sg", "us", "uk", "ru", "de", "fr",
    }
)

# URL 派生 host 的常见 TLD 全集：末段命中即认可为域名（URL 语境已排除代码标识符）。
URL_HOST_TLDS: frozenset[str] = frozenset(
    {
        # RFC 2606 / RFC 6761 保留 TLD：永不进入根区、永不解析，故零误报风险。
        # 收进来是为了让「刻意用保留 TLD 保证绝不撞真实域名」的测试夹具与文档示例
        # 照常被识别为域名。
        "test",
        "example",
        "invalid",
        "localhost",

        "com", "cn", "net", "org", "gov", "edu", "info", "biz", "co",
        "io", "me", "tv", "cc", "top", "xyz", "vip", "club", "shop",
        "site", "online", "app", "wang", "ltd", "pro", "asia", "mobi",
        "ren", "win", "link", "live", "fun", "work", "store", "tech",
        "icu", "cloud",
        "hk", "tw", "mo", "jp", "kr", "sg", "us", "uk", "ru", "de", "fr",
        "in", "ph", "my", "th", "vn", "id",
        "to", "ws", "la", "im",
        "so",  # 注意：.so 文件已在各消费方的资源目标判定 / 上游排除
        "gg", "ai", "dev",
    }
)


def url_host_tld_ok(host: str) -> bool:
    """URL 派生 host 是否有**可信的 TLD**——专治 .so 里被截断的 URL 残片。

    ★实测理由（多份真样本）：native ASCII 串被按块切分时，``http://www.<词>...`` 会在
    中途断掉，留下 ``http://www.hortcut`` / ``http://www.years`` 这种残片。裸域名通道有
    严格判定挡着，URL 通道若不设 TLD 门，``http://www.任意小写词`` 都能派生出一个
    "域名端点"，直接污染调证清单。

    判据用 :data:`URL_HOST_TLDS`（65 条，含 top/cc/info/me/online/xyz 等真 C2 常用 TLD）
    而**不用**更窄的 :data:`BARE_STRICT_TLDS`（36 条，缺 top/cc/info）——后者会把真 C2
    误杀。多段 host 只看末段。
    """
    labels = host.lower().rsplit(".", 1)
    return len(labels) == 2 and labels[-1] in URL_HOST_TLDS


logger = logging.getLogger(__name__)

_MAX_RULE_BYTES: int = 256 * 1024
_MAX_RULE_ENTRIES: int = 256
_ALLOWED_PROVIDER_ROLES: frozenset[str] = frozenset({"cdn", "waf", "object_storage"})
_DNS_LABEL_RE: re.Pattern[str] = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SNAPSHOT_RULE_FILE: str = "cdn_provider_snapshot.yaml"
_PRIVATE_RULE_FILE: str = "private_suffix_providers.yaml"
_CANONICAL_PROVIDERS_FILE: str = "providers.yaml"


@dataclass(frozen=True, slots=True)
class ProviderSuffixMatch:
    """离线主机名后缀命中结果：仅作产品角色标注，非源站、运营者或账户归属。"""

    host: str
    suffix: str
    provider: str
    role: str
    source_id: str
    dataset: str
    tenant_label: str | None = None
    provenance_urls: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _SnapshotSuffixRule:
    suffix: str
    provider: str
    role: str
    source_id: str
    provenance_urls: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _PrivateResolverRule:
    resolver: str
    provider: str
    role: str
    source_id: str
    product: str | None = None
    provider_match: str | None = None


def _normalize_host(host: str) -> str | None:
    """严格规整主机名：小写、最多剥除单个末点、校验 ASCII DNS 标签边界。"""
    if not isinstance(host, str) or not host or not host.isascii():
        return None
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in host):
        return None
    if any(ch in "/:@?#" for ch in host):
        return None
    normalized = host.lower()
    if normalized.endswith("."):
        normalized = normalized[:-1]
    if not normalized or len(normalized) > 253:
        return None
    if normalized.startswith(".") or normalized.endswith(".") or ".." in normalized:
        return None
    labels = normalized.split(".")
    if len(labels) < 2:
        return None
    if not all(_DNS_LABEL_RE.fullmatch(label) for label in labels):
        return None
    return normalized


def _load_bounded_rule_yaml(filename: str) -> dict[str, Any]:
    """经 importlib.resources 有界读取并 safe_load rules/<filename>。"""
    try:
        import yaml
    except ImportError:
        logger.warning("缺少 YAML 解析依赖，跳过规则：rules/%s", filename)
        return {}

    try:
        resource = importlib.resources.files("fxapk") / "rules" / filename
        with resource.open("rb") as fh:
            raw = fh.read(_MAX_RULE_BYTES + 1)
    except FileNotFoundError:
        logger.warning("规则文件不存在：rules/%s", filename)
        return {}
    except (OSError, ModuleNotFoundError) as exc:
        logger.warning("定位/读取规则资源失败（%s）：rules/%s", type(exc).__name__, filename)
        return {}

    if len(raw) > _MAX_RULE_BYTES:
        logger.warning("规则文件超过上限（> %d 字节）：rules/%s", _MAX_RULE_BYTES, filename)
        return {}

    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        logger.warning("解析规则失败（%s）：rules/%s", type(exc).__name__, filename)
        return {}

    if not isinstance(data, dict):
        logger.warning("规则文件顶层应为 mapping：rules/%s", filename)
        return {}
    return data


def _extract_provenance_urls(provenance: object) -> tuple[str, ...]:
    if not isinstance(provenance, dict):
        return ()
    urls: list[str] = []
    single = provenance.get("url")
    if isinstance(single, str) and single.strip():
        urls.append(single.strip())
    multi = provenance.get("urls")
    if isinstance(multi, list):
        for item in multi:
            if isinstance(item, str) and item.strip():
                urls.append(item.strip())
    return tuple(urls)


def _build_snapshot_rules() -> tuple[_SnapshotSuffixRule, ...]:
    snapshot = _load_bounded_rule_yaml(_SNAPSHOT_RULE_FILE)
    if snapshot.get("schema_version") != "provider-suffix-snapshot/1":
        return ()
    entries = snapshot.get("entries")
    if not isinstance(entries, list) or len(entries) > _MAX_RULE_ENTRIES:
        return ()

    providers_doc = _load_bounded_rule_yaml(_CANONICAL_PROVIDERS_FILE)
    edge_list = providers_doc.get("edge_providers")
    if not isinstance(edge_list, list):
        return ()

    edge_by_id: dict[str, dict[str, Any]] = {}
    for item in edge_list:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            edge_by_id[item["id"]] = item

    rules: list[_SnapshotSuffixRule] = []
    seen_suffixes: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        provider_id = entry.get("provider_id")
        role = entry.get("role")
        source_id = entry.get("source_id")
        signal = entry.get("signal", "cname_suffix")
        require_url = bool(entry.get("require_public_docs_url", True))
        if (
            not isinstance(provider_id, str)
            or not isinstance(role, str)
            or role not in _ALLOWED_PROVIDER_ROLES
            or not isinstance(source_id, str)
            or signal != "cname_suffix"
        ):
            continue

        canonical = edge_by_id.get(provider_id)
        if canonical is None:
            logger.warning("provider_suffix_label 引用的 edge_provider 不存在：%s", provider_id)
            continue
        provider_name = canonical.get("name")
        provenance = canonical.get("provenance")
        if not isinstance(provider_name, str) or not provider_name.strip():
            continue
        if not isinstance(provenance, dict) or provenance.get("source") != "public_docs":
            logger.warning("provider_suffix_label 跳过非 public_docs 条目：%s", provider_id)
            continue
        provenance_urls = _extract_provenance_urls(provenance)
        if require_url and not provenance_urls:
            logger.warning("provider_suffix_label 跳过无官方文档 URL 条目：%s", provider_id)
            continue

        signals = canonical.get("signals")
        dns_signals = signals.get("dns") if isinstance(signals, dict) else None
        cname_items = dns_signals.get("cname_suffix") if isinstance(dns_signals, dict) else None
        if not isinstance(cname_items, list):
            continue

        for cname_item in cname_items:
            raw_val = cname_item.get("value") if isinstance(cname_item, dict) else None
            if not isinstance(raw_val, str):
                continue
            norm_suffix = _normalize_host(raw_val.lstrip("."))
            if not norm_suffix or norm_suffix in seen_suffixes:
                continue
            seen_suffixes.add(norm_suffix)
            rules.append(
                _SnapshotSuffixRule(
                    suffix=norm_suffix,
                    provider=provider_name.strip(),
                    role=role,
                    source_id=source_id,
                    provenance_urls=provenance_urls,
                )
            )

    rules.sort(key=lambda r: (-r.suffix.count("."), -len(r.suffix), r.suffix, r.source_id))
    return tuple(rules)


def _build_private_rules() -> tuple[_PrivateResolverRule, ...]:
    private_doc = _load_bounded_rule_yaml(_PRIVATE_RULE_FILE)
    if private_doc.get("schema_version") != "provider-suffix-private/1":
        return ()
    entries = private_doc.get("entries")
    if not isinstance(entries, list) or len(entries) > _MAX_RULE_ENTRIES:
        return ()

    rules: list[_PrivateResolverRule] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        resolver = entry.get("resolver")
        provider = entry.get("provider")
        role = entry.get("role")
        source_id = entry.get("source_id")
        if (
            resolver not in {"origin_check.storage_address", "infra.tenant_distribution"}
            or not isinstance(provider, str)
            or not provider.strip()
            or not isinstance(role, str)
            or role not in _ALLOWED_PROVIDER_ROLES
            or not isinstance(source_id, str)
            or not source_id.strip()
        ):
            continue
        product = entry.get("product")
        provider_match = entry.get("provider_match")
        rules.append(
            _PrivateResolverRule(
                resolver=resolver,
                provider=provider.strip(),
                role=role,
                source_id=source_id.strip(),
                product=product if isinstance(product, str) else None,
                provider_match=provider_match if isinstance(provider_match, str) else None,
            )
        )
    return tuple(rules)


@lru_cache(maxsize=1)
def _load_provider_suffix_tables() -> tuple[
    tuple[_SnapshotSuffixRule, ...], tuple[_PrivateResolverRule, ...]
]:
    return _build_snapshot_rules(), _build_private_rules()


def _match_private_rule(
    normalized: str, rule: _PrivateResolverRule
) -> ProviderSuffixMatch | None:
    if rule.resolver == "origin_check.storage_address":
        from fxapk.core import origin_check

        res = origin_check.storage_address(normalized)
        if not isinstance(res, dict):
            return None
        if rule.product is not None and res.get("product") != rule.product:
            return None
        if res.get("scope") != "bucket_address":
            return None
        bucket = res.get("bucket")
        endpoint = res.get("endpoint")
        if (
            not isinstance(bucket, str)
            or not bucket
            or "." in bucket
            or not isinstance(endpoint, str)
            or normalized != f"{bucket}.{endpoint}"
        ):
            return None
        source_url = res.get("source")
        urls = (source_url,) if isinstance(source_url, str) and source_url.strip() else ()
        return ProviderSuffixMatch(
            host=normalized,
            suffix=endpoint,
            provider=rule.provider,
            role=rule.role,
            source_id=rule.source_id,
            dataset="private_suffix_providers",
            tenant_label=bucket,
            provenance_urls=urls,
        )

    if rule.resolver == "infra.tenant_distribution":
        from fxapk.core import infra

        res = infra.tenant_distribution(normalized)
        if res is None:
            return None
        matched_provider, matched_host = res
        if rule.provider_match is not None and matched_provider != rule.provider_match:
            return None
        if matched_host != normalized or "." not in normalized:
            return None
        tenant_label, suffix = normalized.split(".", 1)
        if not tenant_label or "." in tenant_label or not suffix:
            return None
        return ProviderSuffixMatch(
            host=normalized,
            suffix=suffix,
            provider=rule.provider,
            role=rule.role,
            source_id=rule.source_id,
            dataset="private_suffix_providers",
            tenant_label=tenant_label,
            provenance_urls=(),
        )

    return None


def provider_suffix_label(host: str) -> ProviderSuffixMatch | None:
    """离线、确定性的主机名后缀 → 服务商产品角色标注查询。

    仅依据本地已核对规则做严格点边界匹配：
    - 大小写不敏感，允许最多一个末点；非法字符、空标签或裸后缀一律返回 ``None``；
    - 私有租户后缀要求恰为单个租户标签加后缀，不接受多段租户前缀，也不回落到更短后缀；
    - 返回结果仅表示产品角色标注，不推断源站、运营者、租户实名或账户归属。
    """
    normalized = _normalize_host(host)
    if normalized is None:
        return None

    snapshot_rules, private_rules = _load_provider_suffix_tables()

    for private_rule in private_rules:
        matched = _match_private_rule(normalized, private_rule)
        if matched is not None:
            return matched

    for snap_rule in snapshot_rules:
        if normalized.endswith(f".{snap_rule.suffix}"):
            return ProviderSuffixMatch(
                host=normalized,
                suffix=snap_rule.suffix,
                provider=snap_rule.provider,
                role=snap_rule.role,
                source_id=snap_rule.source_id,
                dataset="cdn_provider_snapshot",
                tenant_label=None,
                provenance_urls=snap_rule.provenance_urls,
            )

    return None
