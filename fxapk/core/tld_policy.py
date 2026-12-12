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
_MAX_PSL_BYTES: int = 512 * 1024
_MAX_RULE_ENTRIES: int = 256
_ALLOWED_PROVIDER_ROLES: frozenset[str] = frozenset({"cdn", "waf", "object_storage"})
_DNS_LABEL_RE: re.Pattern[str] = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SNAPSHOT_RULE_FILE: str = "cdn_provider_snapshot.yaml"
_PRIVATE_RULE_FILE: str = "private_suffix_providers.yaml"
_CANONICAL_PROVIDERS_FILE: str = "providers.yaml"
_PSL_FILE: str = "public_suffix_list.dat"
_PSL_PRIVATE_BEGIN: str = "// ===BEGIN PRIVATE DOMAINS==="
_PSL_PRIVATE_END: str = "// ===END PRIVATE DOMAINS==="

try:
    import idna as _idna
except ImportError:
    _idna = None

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

    curated = snapshot.get("curated_suffixes")
    if isinstance(curated, list):
        if len(entries) + len(curated) > _MAX_RULE_ENTRIES:
            return ()
        for item in curated:
            if not isinstance(item, dict):
                continue
            raw_suffix = item.get("suffix")
            provider_name = item.get("provider")
            role = item.get("role")
            source_id = item.get("source_id")
            if (
                not isinstance(raw_suffix, str)
                or not isinstance(provider_name, str)
                or not provider_name.strip()
                or not isinstance(role, str)
                or role not in _ALLOWED_PROVIDER_ROLES
                or not isinstance(source_id, str)
                or not source_id.strip()
            ):
                continue
            norm_suffix = _normalize_host(raw_suffix.lstrip("."))
            if not norm_suffix or norm_suffix in seen_suffixes:
                continue
            seen_suffixes.add(norm_suffix)
            rules.append(
                _SnapshotSuffixRule(
                    suffix=norm_suffix,
                    provider=provider_name.strip(),
                    role=role,
                    source_id=source_id.strip(),
                    provenance_urls=(),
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


@dataclass(frozen=True, slots=True)
class _PrivateSuffixRules:
    exact: frozenset[tuple[str, ...]]
    wildcard_tails: frozenset[tuple[str, ...]]
    wildcard_patterns: tuple[tuple[str, ...], ...]
    exceptions: frozenset[tuple[str, ...]]


_EMPTY_PSL_RULES = _PrivateSuffixRules(frozenset(), frozenset(), (), frozenset())


def _normalize_idna_label(label: str) -> str | None:
    """规整单个 DNS 标签：ASCII 直检，非 ASCII 优先经 idna（不可用时退回 stdlib idna）。"""
    if not label:
        return None
    if label.isascii():
        lowered = label.lower()
        return lowered if _DNS_LABEL_RE.fullmatch(lowered) else None
    try:
        if _idna is not None:
            ascii_label = _idna.encode(label, uts46=True).decode("ascii").lower()
        else:
            ascii_label = label.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    return ascii_label if _DNS_LABEL_RE.fullmatch(ascii_label) else None


def _normalize_psl_host(host: str) -> tuple[str, ...] | None:
    """规整 PSL 查询主机名为小写 ASCII DNS 标签元组（支持 IDNA，最多剥除单个末点）。"""
    if not isinstance(host, str) or not host:
        return None
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in host):
        return None
    if any(ch in "/:@?#" for ch in host):
        return None
    raw = host[:-1] if host.endswith(".") else host
    if not raw or raw.startswith(".") or raw.endswith(".") or ".." in raw:
        return None
    raw_labels = raw.split(".")
    if len(raw_labels) < 2:
        return None
    labels: list[str] = []
    total_len = len(raw_labels) - 1
    for lbl in raw_labels:
        norm = _normalize_idna_label(lbl)
        if norm is None:
            return None
        total_len += len(norm)
        if total_len > 253:
            return None
        labels.append(norm)
    return tuple(labels)


def _parse_psl_private_rule(line: str) -> tuple[str, tuple[str, ...]] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("//"):
        return None
    token = stripped.split()[0]
    is_exception = token.startswith("!")
    body = token[1:] if is_exception else token
    if not body or body.startswith(".") or body.endswith(".") or ".." in body:
        return None
    raw_labels = body.split(".")
    if len(raw_labels) < 2:
        return None

    labels: list[str] = []
    total_len = len(raw_labels) - 1
    for lbl in raw_labels:
        if lbl == "*":
            if is_exception:
                return None
            total_len += 1
            if total_len > 253:
                return None
            labels.append("*")
            continue
        norm = _normalize_idna_label(lbl)
        if norm is None:
            return None
        total_len += len(norm)
        if total_len > 253:
            return None
        labels.append(norm)

    rule_labels = tuple(labels)
    if is_exception:
        return ("exception", rule_labels)
    if "*" not in rule_labels:
        return ("exact", rule_labels)
    if rule_labels[0] == "*" and "*" not in rule_labels[1:]:
        return ("wildcard_tail", rule_labels[1:])
    return ("wildcard_pattern", rule_labels)


def _parse_psl_private_section(raw: bytes) -> _PrivateSuffixRules:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        logger.warning("PSL 私有段解码失败（%s）：rules/%s", type(exc).__name__, _PSL_FILE)
        return _EMPTY_PSL_RULES

    exact: set[tuple[str, ...]] = set()
    wildcard_tails: set[tuple[str, ...]] = set()
    wildcard_patterns: list[tuple[str, ...]] = []
    seen_patterns: set[tuple[str, ...]] = set()
    exceptions: set[tuple[str, ...]] = set()

    found_begin = False
    found_end = False
    in_private = False

    for line in text.splitlines():
        marker = line.strip()
        if marker == _PSL_PRIVATE_BEGIN:
            if found_begin:
                logger.warning("PSL 私有段存在重复起始标记：rules/%s", _PSL_FILE)
                return _EMPTY_PSL_RULES
            found_begin = True
            in_private = True
            continue
        if marker == _PSL_PRIVATE_END:
            if not in_private or found_end:
                logger.warning("PSL 私有段结束标记异常：rules/%s", _PSL_FILE)
                return _EMPTY_PSL_RULES
            in_private = False
            found_end = True
            continue
        if not in_private:
            continue

        parsed = _parse_psl_private_rule(line)
        if parsed is None:
            continue
        kind, rule_labels = parsed
        if kind == "exact":
            exact.add(rule_labels)
        elif kind == "wildcard_tail":
            wildcard_tails.add(rule_labels)
        elif kind == "exception":
            exceptions.add(rule_labels)
        elif rule_labels not in seen_patterns:
            seen_patterns.add(rule_labels)
            wildcard_patterns.append(rule_labels)

    if not (found_begin and found_end):
        logger.warning("PSL 私有段起止标记不完整：rules/%s", _PSL_FILE)
        return _EMPTY_PSL_RULES

    return _PrivateSuffixRules(
        exact=frozenset(exact),
        wildcard_tails=frozenset(wildcard_tails),
        wildcard_patterns=tuple(wildcard_patterns),
        exceptions=frozenset(exceptions),
    )


@lru_cache(maxsize=1)
def _load_psl_private_rules() -> _PrivateSuffixRules:
    """经 importlib.resources 有界二进制读取（<=512 KiB）PSL 私有段。"""
    try:
        resource = importlib.resources.files("fxapk") / "rules" / _PSL_FILE
        with resource.open("rb") as fh:
            raw = fh.read(_MAX_PSL_BYTES + 1)
    except FileNotFoundError:
        logger.warning("PSL 文件不存在：rules/%s", _PSL_FILE)
        return _EMPTY_PSL_RULES
    except (OSError, ModuleNotFoundError) as exc:
        logger.warning("定位/读取 PSL 资源失败（%s）：rules/%s", type(exc).__name__, _PSL_FILE)
        return _EMPTY_PSL_RULES

    if len(raw) > _MAX_PSL_BYTES:
        logger.warning("PSL 文件超过上限（> %d 字节）：rules/%s", _MAX_PSL_BYTES, _PSL_FILE)
        return _EMPTY_PSL_RULES

    return _parse_psl_private_section(raw)


def _match_psl_private_boundary(
    labels: tuple[str, ...], rules: _PrivateSuffixRules
) -> tuple[str, str | None] | None:
    n = len(labels)
    for start in range(n - 1):
        tail = labels[start:]
        if tail in rules.exceptions:
            return (".".join(tail[1:]), ".".join(tail))

    for length in range(n, 1, -1):
        candidate = labels[n - length:]
        matched = (
            candidate in rules.exact
            or candidate[1:] in rules.wildcard_tails
            or (
                bool(rules.wildcard_patterns)
                and any(
                    len(pat) == length
                    and all(p == "*" or p == c for p, c in zip(pat, candidate))
                    for pat in rules.wildcard_patterns
                )
            )
        )
        if matched:
            suffix = ".".join(candidate)
            registrable = ".".join(labels[n - length - 1:]) if n > length else None
            return (suffix, registrable)

    return None


def private_suffix_boundary(host: str) -> tuple[str, str | None] | None:
    """离线、纯函数的 PSL 私有后缀边界计算。

    仅读取 ``public_suffix_list.dat`` 中 ``===BEGIN PRIVATE DOMAINS===`` 至
    ``===END PRIVATE DOMAINS===`` 私有段（有界二进制读取 <= 512 KiB），按 PSL 规范做
    最长标签精确/通配/异常匹配：
    - 未命中私有段规则或输入非法时返回 ``None``；
    - 命中时返回 ``(private_suffix, registrable_domain)``，若主机名本身即私有后缀
      （左侧无更多标签）则 ``registrable_domain`` 为 ``None``；
    - 不返回租户身份或归属，不改动全局 TLD 判定集合（``BARE_STRICT_TLDS`` / ``URL_HOST_TLDS``）。
    """
    labels = _normalize_psl_host(host)
    if labels is None:
        return None
    return _match_psl_private_boundary(labels, _load_psl_private_rules())


_PSL_ICANN_BEGIN: str = "// ===BEGIN ICANN DOMAINS==="
_PSL_ICANN_END: str = "// ===END ICANN DOMAINS==="

_L2_PLACEHOLDER_DOMAINS: frozenset[str] = frozenset(
    {"example.com", "example.net", "example.org", "example.edu", "example.test"}
)
_L2_NON_ROUTABLE_TLDS: frozenset[str] = frozenset(
    {
        "localhost",
        "local",
        "lan",
        "internal",
        "invalid",
        "example",
        "arpa",
        "localdomain",
        "onion",
        "home",
    }
)
_L2_LANZOU_MIRROR_RE: re.Pattern[str] = re.compile(r"(?:^|\.)lanzou[a-z]\.com\Z")
# Multi-tenant hosting / bare cloud storage / short-share / live-chat / SDK / payment suffixes.
_L2_SHARED_INFRA_SUFFIXES: tuple[str, ...] = (
    "gitee.io",  # leak-scan: allow Gitee Pages multi-tenant hosting exclusion in L2
    "volces.com",  # leak-scan: allow Volcengine TOS bare/internal endpoint exclusion in L2
    "ksyuncs.com",  # leak-scan: allow Kingsoft KS3 bare/internal endpoint exclusion in L2
    "ksyun.com",  # leak-scan: allow Kingsoft cloud bare storage suffix exclusion in L2
    "ufileos.com",  # leak-scan: allow UCloud US3 bare storage suffix exclusion in L2
    "qingstor.com",  # leak-scan: allow QingStor bare storage suffix exclusion in L2
    "jdcloud-oss.com",  # leak-scan: allow JDCloud OSS bare storage suffix exclusion in L2
    "zos.ctyun.cn",  # leak-scan: allow CTYun ZOS bare storage suffix exclusion in L2
    "myhwclouds.com",  # leak-scan: allow Huawei Cloud OBS alias suffix exclusion in L2
    "r2.cloudflarestorage.com",  # leak-scan: allow Cloudflare R2 root suffix exclusion in L2
    "lanzn.com",  # leak-scan: allow Lanzou shortlink mirror suffix exclusion in L2
    "kunluncan.com",  # leak-scan: allow Aliyun CDN shared CNAME suffix exclusion in L2
    "t.me",  # leak-scan: allow public messenger invite redirect domain exclusion in L2
    "crisp.chat",  # leak-scan: allow Crisp third-party live-chat widget suffix exclusion in L2
    "tawk.to",  # leak-scan: allow Tawk.to third-party live-chat widget suffix exclusion in L2
    "meiqia.com",  # leak-scan: allow Meiqia third-party live-chat SaaS suffix exclusion in L2
    "53kf.com",  # leak-scan: allow 53KF third-party customer-service SaaS suffix exclusion in L2
    "livechatinc.com",  # leak-scan: allow LiveChat third-party widget SaaS suffix exclusion in L2
    "intercom.io",  # leak-scan: allow Intercom third-party support SDK suffix exclusion in L2
    "zendesk.com",  # leak-scan: allow Zendesk third-party helpdesk SaaS suffix exclusion in L2
    "qiyukf.com",  # leak-scan: allow NetEase Qiyu third-party live-chat SaaS suffix exclusion in L2
    "sobot.com",  # leak-scan: allow Sobot third-party customer-service SaaS suffix exclusion in L2
    "easemob.com",  # leak-scan: allow Easemob third-party IM SDK suffix exclusion in L2
    "rongcloud.cn",  # leak-scan: allow RongCloud third-party IM SDK suffix exclusion in L2
    "umeng.com",  # leak-scan: allow Umeng third-party analytics SDK suffix exclusion in L2
    "stripe.com",  # leak-scan: allow Stripe third-party payment platform suffix exclusion in L2
    "paypal.com",  # leak-scan: allow PayPal third-party payment platform suffix exclusion in L2
)
_L2_SHARED_INFRA_SUFFIX_SET: frozenset[str] = frozenset(_L2_SHARED_INFRA_SUFFIXES)


def _parse_psl_icann_rule(line: str) -> tuple[str, tuple[str, ...]] | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("//"):
        return None
    token = stripped.split()[0]
    is_exception = token.startswith("!")
    body = token[1:] if is_exception else token
    if not body or body.startswith(".") or body.endswith(".") or ".." in body:
        return None
    raw_labels = body.split(".")
    if len(raw_labels) < 1:
        return None
    labels: list[str] = []
    total_len = len(raw_labels) - 1
    for lbl in raw_labels:
        if lbl == "*":
            if is_exception:
                return None
            total_len += 1
            if total_len > 253:
                return None
            labels.append("*")
            continue
        norm = _normalize_idna_label(lbl)
        if norm is None:
            return None
        total_len += len(norm)
        if total_len > 253:
            return None
        labels.append(norm)
    rule_labels = tuple(labels)
    if is_exception:
        return ("exception", rule_labels)
    if "*" not in rule_labels:
        return ("exact", rule_labels)
    if rule_labels[0] == "*" and "*" not in rule_labels[1:]:
        return ("wildcard_tail", rule_labels[1:])
    return ("wildcard_pattern", rule_labels)


def _parse_psl_icann_section(raw: bytes) -> _PrivateSuffixRules:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        logger.warning("PSL ICANN 段解码失败（%s）：rules/%s", type(exc).__name__, _PSL_FILE)
        return _EMPTY_PSL_RULES

    exact: set[tuple[str, ...]] = set()
    wildcard_tails: set[tuple[str, ...]] = set()
    wildcard_patterns: list[tuple[str, ...]] = []
    seen_patterns: set[tuple[str, ...]] = set()
    exceptions: set[tuple[str, ...]] = set()

    found_begin = False
    found_end = False
    in_icann = False

    for line in text.splitlines():
        marker = line.strip()
        if marker == _PSL_ICANN_BEGIN:
            if found_begin:
                return _EMPTY_PSL_RULES
            found_begin = True
            in_icann = True
            continue
        if marker == _PSL_ICANN_END:
            if not in_icann or found_end:
                return _EMPTY_PSL_RULES
            in_icann = False
            found_end = True
            continue
        if not in_icann:
            continue
        parsed = _parse_psl_icann_rule(line)
        if parsed is None:
            continue
        kind, rule_labels = parsed
        if kind == "exact":
            exact.add(rule_labels)
        elif kind == "wildcard_tail":
            wildcard_tails.add(rule_labels)
        elif kind == "exception":
            exceptions.add(rule_labels)
        elif rule_labels not in seen_patterns:
            seen_patterns.add(rule_labels)
            wildcard_patterns.append(rule_labels)

    if not (found_begin and found_end):
        return _EMPTY_PSL_RULES
    return _PrivateSuffixRules(
        exact=frozenset(exact),
        wildcard_tails=frozenset(wildcard_tails),
        wildcard_patterns=tuple(wildcard_patterns),
        exceptions=frozenset(exceptions),
    )


@lru_cache(maxsize=1)
def _load_psl_icann_rules() -> _PrivateSuffixRules:
    try:
        resource = importlib.resources.files("fxapk") / "rules" / _PSL_FILE
        with resource.open("rb") as fh:
            raw = fh.read(_MAX_PSL_BYTES + 1)
    except (FileNotFoundError, OSError, ModuleNotFoundError):
        return _EMPTY_PSL_RULES
    if len(raw) > _MAX_PSL_BYTES:
        return _EMPTY_PSL_RULES
    return _parse_psl_icann_section(raw)


def _psl_rules_empty(rules: _PrivateSuffixRules) -> bool:
    return (
        not rules.exact
        and not rules.wildcard_tails
        and not rules.wildcard_patterns
    )


def _is_numeric_or_hex_ip_label(label: str) -> bool:
    if not label:
        return False
    if label.isascii() and label.isdigit():
        return True
    if (
        label.startswith("0x")
        and len(label) > 2
        and all(ch in "0123456789abcdef" for ch in label[2:])
    ):
        return True
    return False


def _match_psl_icann_registrable(
    labels: tuple[str, ...], rules: _PrivateSuffixRules
) -> str | None:
    if _psl_rules_empty(rules):
        return None
    n = len(labels)
    if n < 2:
        return None
    for start in range(n):
        tail = labels[start:]
        if tail in rules.exceptions:
            return ".".join(tail)

    for length in range(n, 0, -1):
        candidate = labels[n - length :]
        matched = (
            candidate in rules.exact
            or (length >= 2 and candidate[1:] in rules.wildcard_tails)
            or (
                bool(rules.wildcard_patterns)
                and any(
                    len(pat) == length
                    and all(p == "*" or p == c for p, c in zip(pat, candidate))
                    for pat in rules.wildcard_patterns
                )
            )
        )
        if matched:
            if n <= length:
                return None
            return ".".join(labels[n - length - 1 :])

    # Explicit RFC 2606 .test 2nd-level test-domain compatibility ONLY (never open "*" fallback).
    if labels[-1] == "test":
        return ".".join(labels[-2:])
    return None


@lru_cache(maxsize=4096)
def exclusive_registrable_origin(host: str) -> str | None:
    """Compute exclusive registrable origin for L2 cross-stage binding.

    Strictly returns ``None`` for:
    - IP literals, numeric/octal/hex/shorthand IPv4, loopback, single-label,
      and local/internal/invalid/example/non-routable placeholders;
    - Any PSL private suffix host (Serverless/PaaS/CDN/S3 private boundaries);
    - Domestic/global cloud object storage (reusing ``infra.tenant_bucket``,
      ``infra.tenant_distribution``, ``infra.tenant_bucket_template``,
      ``origin_check.storage_address``, and ``fetch_correlation._object_storage``);
    - Public stores, file hosts, shorteners, live-chat/SDK/payment SaaS
      (``fetch_correlation.PUBLIC``, ``_L2_SHARED_INFRA_SUFFIXES``, ``_L2_LANZOU_MIRROR_RE``);
    - WebView virtual asset domains and third-party SDK/CDN infrastructure
      (``infra.is_known_infra``, ``infra.KNOWN_INFRA_EXACT``, ``infra.classify_domain``).
    - Fail-closed if PSL ICANN/private rules or provider suffix tables fail to load.
    """
    import ipaddress

    if not isinstance(host, str) or not host:
        return None
    stripped = host.strip().lower()
    if stripped.endswith("."):
        stripped = stripped[:-1]
    if not stripped or stripped.endswith("."):
        return None
    is_ip = False
    try:
        ipaddress.ip_address(stripped.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        return None

    labels = _normalize_psl_host(stripped)
    if labels is None:
        return None
    if _is_numeric_or_hex_ip_label(labels[-1]) or all(
        _is_numeric_or_hex_ip_label(lbl) for lbl in labels
    ):
        return None

    private_rules = _load_psl_private_rules()
    icann_rules = _load_psl_icann_rules()
    snapshot_rules, private_provider_rules = _load_provider_suffix_tables()
    if (
        _psl_rules_empty(private_rules)
        or _psl_rules_empty(icann_rules)
        or not snapshot_rules
        or not private_provider_rules
    ):
        return None

    norm = ".".join(labels)
    tail_domains = tuple(".".join(labels[i:]) for i in range(len(labels)))

    if labels[-1] in _L2_NON_ROUTABLE_TLDS:
        return None
    if any(t in _L2_PLACEHOLDER_DOMAINS for t in tail_domains):
        return None

    # Exclude all PSL private-suffix multi-tenant platforms (pages.dev, workers.dev, github.io, ...).
    if _match_psl_private_boundary(labels, private_rules) is not None:
        return None
    if provider_suffix_label(norm) is not None:
        return None
    if _L2_LANZOU_MIRROR_RE.search(norm) is not None:
        return None
    if any(t in _L2_SHARED_INFRA_SUFFIX_SET for t in tail_domains):
        return None

    from fxapk.core import fetch_correlation, infra, origin_check

    if any(t in fetch_correlation.PUBLIC for t in tail_domains):
        return None
    if infra.tenant_bucket(norm) is not None:
        return None
    if infra.tenant_distribution(norm) is not None:
        return None
    if infra.tenant_bucket_template(norm) is not None:
        return None
    if origin_check.storage_address(norm) is not None:
        return None
    if fetch_correlation._object_storage(f"https://{norm}"):
        return None
    if any(t in infra.KNOWN_INFRA_EXACT for t in tail_domains):
        return None
    if infra.is_known_infra(norm):
        return None
    if infra._is_library_embedded(norm) is not None:
        return None
    if labels[-1] != "test" and infra.classify_domain(norm)[0] != infra.ADVICE_INVESTIGATE:
        return None

    return _match_psl_icann_registrable(labels, icann_rules)
