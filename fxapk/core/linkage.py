"""Explainable, deterministic linkage candidates from corpus manifest rows.

The score produced here is a review priority, not a probability and never a
claim that two samples have the same operator.  Only positive observations
contribute; missing evidence is reported as a coverage gap rather than used as
negative evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from itertools import combinations, islice
import ipaddress
import json
import re
from collections import Counter
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit, urlunsplit

from fxapk.core.corpus import (
    _JA4_CANONICAL_RE,  # pyright: ignore[reportPrivateUsage]
    JA4_COMMON_SAMPLE_THRESHOLD,
    RELATION_INDEX_VERSION,
    native_anchor_policy_snapshot,
    native_anchor_weakness,
)


POLICY_ID = "fxapk-linkage-rules-v2"
MODEL_ID = POLICY_ID  # Backward-compatible public alias.
RESULT_SCHEMA_VERSION = "1.4"
SCHEMA_VERSION = RESULT_SCHEMA_VERSION  # Backward-compatible public alias.
FEATURE_SCHEMA_VERSION = "1.4"
NORMALIZATION_VERSION = "1.2"

NativeMeasurements = Mapping[str, Mapping[tuple[str, str | None], frozenset[str]]]


class VerifiedNativeMeasurements(dict[str, dict[tuple[str, str | None], frozenset[str]]]):
    """In-memory original observations; positive native role is tracked separately."""

    def __init__(self) -> None:
        super().__init__()
        self.positive_bytes: dict[str, frozenset[str]] = {}

_HEX = frozenset("0123456789abcdef")
_DOMAIN_RE = re.compile(
    r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z"
)
_FEATURE_FIELDS = (
    "sign_sha256",
    "native_lib_hashes",
    "remote_config_objects",
    "build_environments",
    "key_iocs",
    "visibility",
)
_FAMILY_ORDER = {
    "remote_config": 0, "native": 1, "signing": 2, "build_identity": 3, "payment": 4, "device": 5,
    "build": 6, "ioc": 7, "tls_fingerprint": 8,
}
#: manifest ``platform_anchors`` 的 kind → 证据家族与取值形状（见 _corpus_manifest.platform_anchors）。
_PLATFORM_ANCHOR_FAMILIES = {
    "authenticode_signer": "signing",
    "apple_team_id": "signing",
    "apple_enterprise_team_id": "signing",
    "pdb_guid": "build_identity",
    "go_build": "build_identity",
    "merchant_id": "payment",
    "ios_udid_set": "device",
}
_PLATFORM_VALUE_RES = {
    "authenticode_signer": re.compile(r"[0-9a-f]{64}\Z"),
    "apple_team_id": re.compile(r"[A-Z0-9]{10}\Z"),
    "apple_enterprise_team_id": re.compile(r"[A-Z0-9]{10}\Z"),
    "pdb_guid": re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"),
    "go_build": re.compile(r"[0-9a-f]{64}\Z"),
    "merchant_id": re.compile(r"(?:mch_id|sub_mch_id|alipay_pid)=[0-9]{8,16}\Z"),
    "ios_udid_set": re.compile(r"[0-9a-f]{64}\Z"),
}
_PLATFORM_WEAK_REASONS = frozenset({"authenticode_unverified", "rd11_public_scaffold", "sideload_host"})
#: 可被签名平台 / 支付聚合方 / 公开发布件复用、须过广域降档的 kind；其余 signing kind 与
#: Android 证书同口径，作主体关联判据（relatedness），不降档。
_DEMOTABLE_PLATFORM_KINDS = frozenset(
    {"apple_enterprise_team_id", "pdb_guid", "go_build", "merchant_id", "ios_udid_set"}
)
_MAX_PLATFORM_ANCHORS = 64
_MAX_PASSIVE_JA4 = 16
#: ★单个锚允许展开成两两候选的最大共享样本数：一个锚被 k 个样本共享要物化 C(k,2) 对
#: （k=200 → 19,900 对；k=1000 → 约 50 万对），而「几百个样本共享同一个值」的锚本身
#: 对「哪两个样本该优先并案」几乎没有区分力。超限的锚不展开，但按 weak-anchor 的
#: 「标注而非删除」哲学显式登记进输出的 ``truncated_anchors``，绝不静默丢弃。
_MAX_ANCHOR_CLUSTER_SAMPLES = 50
#: 全局候选对物化上限。单锚上限只能约束一个桶，许多中等大小桶仍可累积出无界 pair set。
#: 达到上限后停止继续展开并标记 partial；诊断只输出预算计数，不回显触发锚值。
_MAX_CANDIDATE_PAIRS = 250_000
#: 同一 native 内容须在至少三个不同真实样本与三个不同 basename 之间存在一对一匹配，
#: 才是组件被改名分发的形态指纹。单样本多 revision 的别名不计，synthetic 身份也不计。
#: 这不是“被多少样本共享”的频次阈值：同族自研库可以高频共享，但同一份字节持续换名时，
#: 文件名已不足以支持其主体归属。共享事实仍进入 ``excluded_evidence``，不会被删除。
_RENAMED_COMPONENT_MIN_BASENAMES = 3
#: repack_identity 分析器对「公知调试/测试证书」产的 finding id（已随 manifest 的
#: ``finding_ids`` 字段入库）。AOSP test-key 之类调试证书全球逐字节相同，共享它只说明
#: 「都用了公开调试签名」——与 dynamic/correlate 拒用 debug 证书归一匹配的口径一致。
_DEBUG_CERT_FINDING = "debug-certificate"
#: RFC 3986 的 scheme 词法：能匹配说明「URL 语法成立、只是本基线不支持该协议」。
_SCHEME_RE = re.compile(r"[a-z][a-z0-9+.\-]*\Z")
_REAL_SAMPLE_RE = re.compile(r"[0-9a-f]{64}\Z")
_SYNTHETIC_SAMPLE_RE = re.compile(r"nosha-[0-9a-f]{16}\Z")
_RECOGNIZED_NATIVE_STRUCT_SCHEMAS = frozenset({"elf-struct-v1"})
_KNOWN_NATIVE_STRUCT_STATUSES = frozenset(
    {"ok", "unavailable", "malformed", "generic_only", "conflict"}
)

_REMOTE_CONFIG_CONTENT_WEIGHT = 60
_REMOTE_CONFIG_URL_WEIGHT = 40
_NATIVE_BASE_WEIGHT = 50
_NATIVE_STEP_WEIGHT = 2
_NATIVE_MAX_WEIGHT = 56
_NATIVE_STRUCT_BASE_WEIGHT = 25
_NATIVE_STRUCT_STEP_WEIGHT = 2
_NATIVE_STRUCT_MAX_WEIGHT = 29
_SIGNING_WEIGHT = 45
_BUILD_BASE_WEIGHT = 30
_BUILD_STEP_WEIGHT = 5
_BUILD_MAX_WEIGHT = 35
_IOC_WEIGHTS = {"url": 12, "domain": 8, "public_ip": 5, "other": 4}
_IOC_MAX_WEIGHT = 20
_BUILD_IDENTITY_WEIGHT = 45
_PAYMENT_WEIGHT = 45
_DEVICE_WEIGHT = 45
_TLS_FINGERPRINT_WEIGHT = 4
_TLS_FINGERPRINT_MAX_WEIGHT = 8
_NO_STRONG_SINGLE_CAP = 39
_NO_STRONG_MULTI_CAP = 59
_SINGLE_STRONG_CAP = 69
_SINGLE_STRONG_CORROBORATED_CAP = 89
# ★广域共享锚降档（复核优先级层，不是证据准入层）：同一 native/build 锚在语料里被
#   ≥N 个互不相关的样本群共享、且横跨 ≥N 个案件时，只靠这类锚支撑的候选对降入低优先档。
#   「互不相关」是结构性判定（簇内两两既不共享非调试签名证书、也不共享远程配置对象），
#   不是共享频次阈值——与 native_anchor_weakness 的「绝不用统计阈值」如何区分，
#   见 _broad_shared_anchors 的 docstring。
_BROAD_ANCHOR_MIN_UNRELATED_GROUPS = 4
_BROAD_ANCHOR_MIN_CASE_SPAN = 4
_BROAD_SHARED_ANCHOR_CAP = 49
_INVALID_FEATURE_CAP = 79
_SYNTHETIC_IDENTITY_CAP = 79
_OWNERSHIP_UNRESOLVED_CAP = 69
_NON_AUTHORITATIVE_INPUT_CAP = 69

_REPACK_SUSPECTED = "repack_suspected"
_REPACK_IDENTITY_VERDICTS = frozenset(
    {"self_built", _REPACK_SUSPECTED, "unknown"}
)
_RECORD_ACTIVE = "active"
_RECORD_QUARANTINED = "quarantined"
_RECORD_UNKNOWN = "unknown"
_COVERAGE_GAP_STATES = frozenset(
    {"unknown", "observed_with_invalid_siblings", "invalid_only"}
)
_PROVENANCE_FIELDS = (
    "tool_version",
    "ruleset_digest",
    "evidence_surface",
    "record_state",
    "report_bytes_sha256",
)

_POLICY_DESCRIPTOR = {
    "id": POLICY_ID,
    "candidate_generation": {
        "anchor_cluster_limit": _MAX_ANCHOR_CLUSTER_SAMPLES,
        "candidate_pair_budget": _MAX_CANDIDATE_PAIRS,
        "renamed_component_min_basenames": _RENAMED_COMPONENT_MIN_BASENAMES,
        "renamed_component_requires_distinct_real_sample_matching": True,
    },
    "weights": {
        "remote_config_content": _REMOTE_CONFIG_CONTENT_WEIGHT,
        "remote_config_url": _REMOTE_CONFIG_URL_WEIGHT,
        "native_base": _NATIVE_BASE_WEIGHT,
        "native_step": _NATIVE_STEP_WEIGHT,
        "native_max": _NATIVE_MAX_WEIGHT,
        "signing": _SIGNING_WEIGHT,
        "build_base": _BUILD_BASE_WEIGHT,
        "build_step": _BUILD_STEP_WEIGHT,
        "build_max": _BUILD_MAX_WEIGHT,
        "ioc": _IOC_WEIGHTS,
        "ioc_max": _IOC_MAX_WEIGHT,
        "build_identity": _BUILD_IDENTITY_WEIGHT,
        "payment": _PAYMENT_WEIGHT,
        "device": _DEVICE_WEIGHT,
        "tls_fingerprint": _TLS_FINGERPRINT_WEIGHT,
        "tls_fingerprint_max": _TLS_FINGERPRINT_MAX_WEIGHT,
    },
    "platform_anchors": {
        "families": _PLATFORM_ANCHOR_FAMILIES,
        "weak_reasons": tuple(sorted(_PLATFORM_WEAK_REASONS)),
        "signing_weak_reasons": (_DEBUG_CERT_FINDING, "rd11_public_scaffold", "authenticode_unverified"),
        "ioc_echo_of_platform_anchor_excluded": True,
        "all_broad_strong_families_count_as_one": True,
        "platform_anchor_from_shared_native_excluded": True,
        "demotable_kinds": tuple(sorted(_DEMOTABLE_PLATFORM_KINDS)),
        "tls_fingerprint_common_sample_threshold": JA4_COMMON_SAMPLE_THRESHOLD,
        "tls_fingerprint_unlocks_caps": False,
    },
    "caps": {
        "no_strong_single": _NO_STRONG_SINGLE_CAP,
        "no_strong_multi": _NO_STRONG_MULTI_CAP,
        "single_strong": _SINGLE_STRONG_CAP,
        "single_strong_corroborated": _SINGLE_STRONG_CORROBORATED_CAP,
        "broad_shared_anchor_only": _BROAD_SHARED_ANCHOR_CAP,
        "invalid_feature": _INVALID_FEATURE_CAP,
        "synthetic_identity": _SYNTHETIC_IDENTITY_CAP,
        "repack_suspected": _OWNERSHIP_UNRESOLVED_CAP,
        "non_authoritative_input": _NON_AUTHORITATIVE_INPUT_CAP,
    },
    "broad_anchor_demotion": {
        "min_unrelated_groups": _BROAD_ANCHOR_MIN_UNRELATED_GROUPS,
        "min_case_span": _BROAD_ANCHOR_MIN_CASE_SPAN,
        "relatedness_anchor_families": ("signing", "remote_config"),
        "demotable_anchor_families": ("native", "build", "build_identity", "payment", "device"),
    },
    "contracts": {
        "coverage_states": (
            "unknown",
            "assessed_empty",
            "observed",
            "observed_with_invalid_siblings",
            "invalid_only",
        ),
        "provenance_fields": _PROVENANCE_FIELDS,
        "non_authoritative_record_state": _RECORD_QUARANTINED,
        "repack_identity_field": "repack_identity_verdict",
    },
}
def _current_policy_metadata() -> tuple[str, str]:
    native_policy = native_anchor_policy_snapshot()
    descriptor = {**_POLICY_DESCRIPTOR, "native_anchor_weakness": native_policy}
    digest = hashlib.sha256(
        json.dumps(descriptor, sort_keys=True, separators=(",", ":")).encode("ascii")
    ).hexdigest()
    status = native_policy.get("status")
    normalized_status = (
        status
        if isinstance(status, str) and status in {"complete", "partial"}
        else "partial"
    )
    return digest, normalized_status


POLICY_DIGEST, POLICY_STATUS = _current_policy_metadata()


@dataclass(frozen=True, slots=True)
class RevisionProvenance:
    """Bounded coordinates for one immutable report revision."""

    tool_version: str | None
    ruleset_digest: str | None
    evidence_surface: str | None
    record_state: str
    report_bytes_sha256: str | None
    #: Phase1 不可变包身份。旧 manifest 没有这个字段时为空，不从目录名补。
    package_ids: tuple[str, ...] = ()

    def summary(self) -> dict[str, str | None | list[str]]:
        return {
            "tool_version": self.tool_version,
            "ruleset_digest": self.ruleset_digest,
            "evidence_surface": self.evidence_surface,
            "record_state": self.record_state,
            "report_bytes_sha256": self.report_bytes_sha256,
            "package_ids": list(self.package_ids),
        }


@dataclass(frozen=True, slots=True)
class SampleFeatures:
    """Collapsed positive observations for one sample across corpus revisions."""

    sample_sha256: str
    synthetic_identity: bool
    case_ids: tuple[str, ...]
    revisions: tuple[RevisionProvenance, ...]
    evidence_surfaces: tuple[str, ...]
    ownership_unresolved: bool
    non_authoritative_input: bool
    #: 强签名锚（已剔除公知调试/测试证书）；被 debug-certificate finding 标记的进 weak_sign。
    sign_sha256: tuple[str, ...]
    #: 公知调试/测试证书指纹：全球逐字节相同，零分排除但仍展示（标注而非删除）。
    weak_sign: tuple[str, ...]
    native_sha256: tuple[str, ...]
    weak_native: tuple[tuple[str, str], ...]
    config_sha256: tuple[str, ...]
    config_urls: tuple[str, ...]
    build_environments: tuple[str, ...]
    key_iocs: tuple[tuple[str, str], ...]
    coverage: tuple[tuple[str, str], ...]
    invalid_fields: tuple[str, ...]
    anchor_provenance: tuple[
        tuple[str, str, str, tuple[RevisionProvenance, ...]], ...
    ]
    native_struct_sha256: tuple[str, ...] = ()
    weak_native_struct: tuple[tuple[str, str], ...] = ()
    unverified_native_struct: tuple[tuple[str, str, RevisionProvenance], ...] = ()
    verified_native_bytes: frozenset[str] | None = None
    native_sha_to_struct: tuple[tuple[str, str], ...] = ()
    native_observations_truncated: bool = False
    native_alias_coverage_incomplete: bool = False
    native_structure_invalid: bool = False
    native_original_contradictions: tuple[tuple[str, RevisionProvenance], ...] = ()
    native_exact_inventory_truncated: bool = False
    #: 跨平台主体锚 ``(kind, value)``（见 :data:`_PLATFORM_ANCHOR_FAMILIES`）。
    platform_anchors: tuple[tuple[str, str], ...] = ()
    #: ``weak_sign`` 里非调试证书的降档原因 ``(sha256, reason)``（RD11 公共脚手架）。
    weak_sign_reasons: tuple[tuple[str, str], ...] = ()
    #: 只作排除证据的跨平台锚 ``(kind, value, reason)``：未验签、RD11 公共脚手架、白加黑宿主。
    weak_platform: tuple[tuple[str, str, str], ...] = ()
    passive_ja4: tuple[str, ...] = ()
    #: 派生出平台锚的原生库字节 ``(kind, value, native_sha256)``：同一份共享 ``.so`` 不得既计 native 又计 build_identity。
    platform_sources: tuple[tuple[str, str, str], ...] = ()


    def coverage_dict(self) -> dict[str, str]:
        return dict(self.coverage)

    def provenance_for(
        self, family: str, kind: str, value: str
    ) -> tuple[RevisionProvenance, ...]:
        for item_family, item_kind, item_value, revisions in self.anchor_provenance:
            if (item_family, item_kind, item_value) == (family, kind, value):
                return revisions
        return ()

    def summary(self) -> dict[str, Any]:
        return {
            "sample_sha256": self.sample_sha256,
            "synthetic_identity": self.synthetic_identity,
            "case_ids": list(self.case_ids),
            "revision_count": len(self.revisions),
            "revisions": [revision.summary() for revision in self.revisions],
            "evidence_surfaces": list(self.evidence_surfaces),
            "ownership_unresolved": self.ownership_unresolved,
            "non_authoritative_input": self.non_authoritative_input,
            "coverage": self.coverage_dict(),
        }


@dataclass(frozen=True, slots=True)
class LinkagePreprocessingContext:
    """Corpus-level preprocessing decisions that can be frozen across splits."""

    normalization_version: str
    renamed_native_sha256: frozenset[str]
    renamed_native_struct_sha256: frozenset[str] = frozenset()
    native_structure_fit_truncated: bool = False
    native_exact_fit_truncated: bool = False

    def __post_init__(self) -> None:
        if self.normalization_version != NORMALIZATION_VERSION:
            raise ValueError("preprocessing context normalization version is incompatible")
        if not isinstance(self.renamed_native_sha256, frozenset) or any(
            not isinstance(value, str) or _REAL_SAMPLE_RE.fullmatch(value) is None
            for value in self.renamed_native_sha256
        ):
            raise ValueError("preprocessing context contains an invalid native digest")
        if not isinstance(self.renamed_native_struct_sha256, frozenset) or any(
            not isinstance(value, str) or _REAL_SAMPLE_RE.fullmatch(value) is None
            for value in self.renamed_native_struct_sha256
        ):
            raise ValueError("preprocessing context contains an invalid native structural digest")


def _clean_text(value: object, *, max_length: int = 2048) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or len(text) > max_length or any(ord(char) < 32 for char in text):
        return None
    return text


def _sha256(value: object) -> str | None:
    text = _clean_text(value, max_length=64)
    if text is None:
        return None
    lowered = text.lower()
    if len(lowered) != 64 or any(char not in _HEX for char in lowered):
        return None
    return lowered


def _entry_sample_identity(entry: object) -> str | None:
    """Return a validated real or explicitly synthetic sample identity."""
    if not isinstance(entry, dict):
        return None
    text = _clean_text(entry.get("sample_sha256"), max_length=64)
    if text is None:
        return None
    identity = text.lower()
    synthetic = entry.get("sample_sha256_synthetic") is True
    if synthetic:
        return identity if _SYNTHETIC_SAMPLE_RE.fullmatch(identity) else None
    return identity if _REAL_SAMPLE_RE.fullmatch(identity) else None


def _native_eligible_identity(entry: object) -> str | None:
    """One eligibility gate for every native evidence pass."""
    if not isinstance(entry, dict) or entry.get("sample_sha256_synthetic") is True:
        return None
    return _entry_sample_identity(entry)


def _candidate_id(left_sample: str, right_sample: str) -> str:
    left, right = sorted((left_sample, right_sample))
    digest = hashlib.sha256(f"{left}\0{right}".encode("ascii")).hexdigest()
    return f"pair-{digest[:32]}"


def _native_basename(value: object) -> str | None:
    name = _clean_text(value, max_length=512)
    if name is None:
        return None
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base or None


def _native_text(value: object, limit: int) -> str | None:
    return _clean_text(value, max_length=limit) if isinstance(value, str) and len(value) <= limit else None


def _native_sha256(value: object) -> str | None:
    return _sha256(value) if isinstance(value, str) and len(value) == 64 else None


def _inspect_native_struct_item(
    item: Mapping[str, Any],
) -> tuple[str | None, bool, tuple[str, str, str | None] | None]:
    """Validate optional structural fingerprint fields on a native_lib_hashes entry.

    Returns ``(struct_sha256, invalid_shape, recognized_claim)``. Only returns a
    digest when ``struct_status == "ok"``, ``struct_schema`` is recognized
    (``elf-struct-v1``), and ``struct_sha256`` is a canonical 64-hex digest.

    ``recognized_claim`` captures canonical claims (including schema-versioned
    failure/conflict markers such as ``malformed``, ``generic_only``, and
    ``conflict``) under a recognized schema so conflicting claims for the same
    exact-byte SHA across all loaded sample revisions and sample identities can
    be rejected before rename fitting and linkage while leaving unassessed
    (absent / ``unavailable``) and unrecognized-schema rows non-conflicting.
    """
    from fxapk.core.corpus import native_struct_shape_invalid

    has_sha = "struct_sha256" in item
    has_status = "struct_status" in item
    has_schema = "struct_schema" in item
    marked_invalid = item.get("struct_invalid_shape") is True
    invalid_shape = native_struct_shape_invalid(item)
    if not (has_sha or has_status or has_schema):
        return None, invalid_shape, None

    raw_struct = item.get("struct_sha256")
    raw_status = item.get("struct_status")
    raw_schema = item.get("struct_schema")
    struct_sha: str | None = None
    if raw_struct is not None:
        struct_sha = _native_sha256(raw_struct)
        if struct_sha is None:
            invalid_shape = True

    status: str | None = None
    if raw_status is not None:
        cleaned_status = _native_text(raw_status, 64)
        if cleaned_status is None or cleaned_status not in _KNOWN_NATIVE_STRUCT_STATUSES:
            invalid_shape = True
        else:
            status = cleaned_status

    schema: str | None = None
    if raw_schema is not None:
        cleaned_schema = _native_text(raw_schema, 64)
        if cleaned_schema is None:
            invalid_shape = True
        else:
            schema = cleaned_schema

    recognized_claim: tuple[str, str, str | None] | None = None
    if schema is not None and schema in _RECOGNIZED_NATIVE_STRUCT_SCHEMAS:
        if marked_invalid and status in {"malformed", "generic_only", "conflict"}:
            recognized_claim = (status, schema, None)
        elif invalid_shape:
            recognized_claim = ("invalid", schema, None)
        elif status == "ok":
            if struct_sha is not None:
                recognized_claim = ("ok", schema, struct_sha)
            else:
                recognized_claim = ("invalid", schema, None)
        elif status in {"malformed", "generic_only", "conflict"}:
            recognized_claim = (status, schema, None)
        elif status == "unavailable" and raw_struct is not None:
            recognized_claim = ("conflict", schema, None)
        elif status is None:
            recognized_claim = ("invalid", schema, None)

    if (
        invalid_shape
        or struct_sha is None
        or status != "ok"
        or schema not in _RECOGNIZED_NATIVE_STRUCT_SCHEMAS
    ):
        return None, invalid_shape, recognized_claim
    return struct_sha, False, recognized_claim


def _native_aliases(item: Mapping[str, Any]) -> tuple[set[str], bool]:
    from fxapk.core.corpus import native_measured_aliases

    return native_measured_aliases(item)


def _native_struct_explicit_exclusion(
    item: Mapping[str, Any],
) -> tuple[str, str, str] | None:
    schema = _native_text(item.get("struct_schema"), 64)
    status = _native_text(item.get("struct_status"), 64)
    digest = _native_sha256(item.get("struct_exclusion_sha256"))
    if (
        item.get("alias_coverage") == "incomplete"
        and status in {"ok", "unavailable"}
        and schema is not None
        and schema in _RECOGNIZED_NATIVE_STRUCT_SCHEMAS
        and digest is not None
    ):
        return ("ok", schema, digest)
    return None


def _native_struct_negative_digest(item: Mapping[str, Any]) -> str | None:
    """Read a validated measured digest for exclusions, never for positive scoring."""
    digest, invalid_shape, _ = _inspect_native_struct_item(item)
    if invalid_shape:
        return None
    if digest is not None:
        return digest
    exclusion = _native_struct_explicit_exclusion(item)
    return exclusion[2] if exclusion is not None else None


def _conflicting_native_struct_byte_shas(
    entries: Iterable[dict[str, Any]],
) -> frozenset[str]:
    """Identify exact-byte native SHAs whose structure evidence must be rejected.

    Scan all loaded revisions and sample identities before rename fitting and
    linkage scoring. An invalid shape vetoes structure evidence even without a
    recognized claim. Exact-byte native evidence is preserved.
    """
    claims_by_sha: dict[str, set[tuple[str, str, str | None]]] = {}
    invalid_shape_shas: set[str] = set()
    for entry in entries:
        identity = _native_eligible_identity(entry)
        if identity is None:
            continue
        raw_native = entry.get("native_lib_hashes")
        if not isinstance(raw_native, list):
            continue
        for item in raw_native:
            if not isinstance(item, dict):
                continue
            sha = _native_sha256(item.get("sha256"))
            if sha is None:
                continue
            _struct_sha, invalid_shape, claim = _inspect_native_struct_item(item)
            if invalid_shape:
                invalid_shape_shas.add(sha)
            exclusion = _native_struct_explicit_exclusion(item) if not invalid_shape else None
            if claim is None and exclusion is None:
                continue
            tracked = claims_by_sha.setdefault(sha, set())
            if claim is not None and len(tracked) < 2:
                tracked.add(claim)
            if exclusion is not None and len(tracked) < 2:
                tracked.add(exclusion)
    return frozenset(invalid_shape_shas).union(
        sha
        for sha, claims in claims_by_sha.items()
        if len(claims) > 1 or any(claim[0] != "ok" for claim in claims)
    )


def _normalize_url(value: object) -> str | None:
    text = _clean_text(value)
    if text is None:
        return None
    try:
        parsed = urlsplit(text)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    # ★主机尾点归一：`config.example.` 与 `config.example` 是同一主机（FQDN 根点写法），
    #   不剥则同一底层观测在倒排索引里裂成两个锚；裸域名 IOC 分支早已 rstrip(".")，
    #   两处口径必须一致。必须在 IDNA 之前剥——Python 的 idna codec 会原样保留尾点。
    hostname = parsed.hostname.rstrip(".")
    if not hostname:
        return None
    try:
        host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = (parsed.scheme.lower() == "http" and port == 80) or (
        parsed.scheme.lower() == "https" and port == 443
    )
    netloc = host if port is None or default_port else f"{host}:{port}"
    # ★空路径归一为 "/"：`https://host` 与 `https://host/` 按 RFC 3986 §6.2.3 等价，
    #   不归一则同一配置端点会被当成两个不同的锚。
    return urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.query, ""))


def _config_url(value: object) -> tuple[str | None, str]:
    """归一化配置对象 URL，三态区分「可匹配 / 不支持的 scheme / 畸形」。

    返回 ``(归一化 URL 或 None, 状态)``，状态 ∈ ``{"ok", "unsupported_scheme", "invalid"}``。
    ★``oss://`` 等私有协议 URL 是真实观测、只是本基线不参与匹配——把它记成 invalid 会触发
    ``invalid_feature_fields`` 封顶，误伤同一对里毫不相干的强锚。「未参与匹配」≠「数据畸形」。
    """
    text = _clean_text(value)
    if text is None:
        return None, "invalid"
    try:
        scheme = urlsplit(text).scheme.lower()
    except ValueError:
        return None, "invalid"
    if scheme not in {"http", "https"}:
        if _SCHEME_RE.fullmatch(scheme):
            return None, "unsupported_scheme"
        return None, "invalid"
    url = _normalize_url(text)
    if url is None:
        return None, "invalid"
    return url, "ok"


def _classify_ioc(value: object) -> tuple[str, str] | None:
    """Conservatively classify an IOC for corroboration-only scoring."""
    text = _clean_text(value)
    if text is None:
        return None
    url = _normalize_url(text)
    if url is not None:
        return ("url", url)
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        address = None
    if address is not None:
        if not address.is_global:
            return None
        return ("public_ip", address.compressed)
    lowered = text.rstrip(".").lower()
    if _DOMAIN_RE.fullmatch(lowered):
        return ("domain", lowered)
    return ("other", text)


def _revision_provenance(entry: dict[str, Any]) -> RevisionProvenance:
    raw_state = _clean_text(entry.get("record_state"), max_length=32)
    record_state = (
        raw_state
        if raw_state in {_RECORD_ACTIVE, _RECORD_QUARANTINED}
        else _RECORD_UNKNOWN
    )
    raw_packages = entry.get("package_ids")
    package_ids = tuple(sorted({
        item for item in raw_packages
        if isinstance(item, str) and _sha256(item) == item
    })) if isinstance(raw_packages, list) else ()
    return RevisionProvenance(
        tool_version=_clean_text(entry.get("tool_version"), max_length=512),
        ruleset_digest=_clean_text(entry.get("ruleset_digest"), max_length=512),
        evidence_surface=_clean_text(entry.get("evidence_surface"), max_length=64),
        record_state=record_state,
        report_bytes_sha256=_sha256(entry.get("report_bytes_sha256")),
        package_ids=package_ids,
    )


def _provenance_sort_key(item: RevisionProvenance) -> tuple[str, ...]:
    return tuple((value or "") for value in (
        item.tool_version,
        item.ruleset_digest,
        item.evidence_surface,
        item.record_state,
        item.report_bytes_sha256,
        ",".join(item.package_ids),
    ))


def _coverage_status(state: dict[str, bool]) -> str:
    if state["observed"] and state["invalid"]:
        return "observed_with_invalid_siblings"
    if state["observed"]:
        return "observed"
    if state["invalid"]:
        return "invalid_only"
    if state["valid"]:
        return "assessed_empty"
    return "unknown"


def _has_distinct_native_name_matching(
    sample_names: dict[str, set[str]], *, minimum: int
) -> bool:
    """Return whether distinct real samples can be matched to distinct basenames."""
    matched_sample_by_name: dict[str, str] = {}

    def augment(sample: str, seen_names: set[str]) -> bool:
        for name in sorted(sample_names[sample]):
            if name in seen_names:
                continue
            seen_names.add(name)
            previous = matched_sample_by_name.get(name)
            if previous is None or augment(previous, seen_names):
                matched_sample_by_name[name] = sample
                return True
        return False

    matched = 0
    for sample in sorted(sample_names):
        if augment(sample, set()):
            matched += 1
            if matched >= minimum:
                return True
    return False


def _incomplete_native_byte_shas_by_sample(
    entries: Iterable[dict[str, Any]],
) -> dict[str, set[str]]:
    """Collect byte hashes with incomplete alias coverage across all revisions."""
    from fxapk.core.corpus import native_aliases_require_review

    incomplete: dict[str, set[str]] = {}
    incomplete_samples: dict[str, None] = {}
    byte_shas_by_sample: dict[str, set[str]] = {}
    for entry in entries:
        sample = _native_eligible_identity(entry)
        if sample is None:
            continue
        if native_aliases_require_review(entry, "native_alias_coverage"):
            incomplete_samples[sample] = None
        raw_native = entry.get("native_lib_hashes")
        if not isinstance(raw_native, list):
            continue
        for item in raw_native:
            if not isinstance(item, dict):
                continue
            sha = _native_sha256(item.get("sha256"))
            if sha is None:
                continue
            byte_shas_by_sample.setdefault(sample, set()).add(sha)
            _, dropped_aliases = _native_aliases(item)
            if dropped_aliases or item.get("alias_coverage") == "incomplete":
                incomplete.setdefault(sample, set()).add(sha)
    for sample in incomplete_samples:
        incomplete.setdefault(sample, set()).update(byte_shas_by_sample.get(sample, ()))
    return incomplete


def _known_weak_native_reasons_by_sha(
    entries: Iterable[dict[str, Any]], measurements: NativeMeasurements | None,
) -> dict[str, str]:
    """Only independently measured aliases can become a corpus-wide veto."""
    if not isinstance(measurements, VerifiedNativeMeasurements):
        return {}
    known = {identity for entry in entries if (identity := _native_eligible_identity(entry)) is not None}
    reasons: dict[str, str] = {}
    for identity in known & measurements.keys():
        for (sha, _), aliases in measurements[identity].items():
            for alias in aliases:
                reason = native_anchor_weakness(alias)
                if reason:
                    reasons[sha] = min(reasons.get(sha, reason), reason)
    return reasons


def _native_all_negative_digests(item: Mapping[str, Any]) -> set[str]:
    from fxapk.core.corpus import native_struct_conflict_exclusions

    digests, _ = native_struct_conflict_exclusions(item)
    valid = _native_struct_negative_digest(item)
    if valid is not None:
        digests.add(valid)
    return digests


def _has_truncated_native_exclusions(rows: Iterable[dict[str, Any]]) -> bool:
    from fxapk.core.corpus import native_struct_conflict_exclusions

    for row in rows:
        sample = _native_eligible_identity(row)
        if sample is None:
            continue
        items = row.get("native_lib_hashes")
        if isinstance(items, list) and any(
            native_struct_conflict_exclusions(item)[1]
            for item in items if isinstance(item, Mapping)
        ):
            return True
    return False


def _known_weak_native_struct_reasons_by_sha(
    entries: Iterable[dict[str, Any]],
    *,
    known_weak_native_reasons: dict[str, str],
) -> dict[str, str]:
    """Collect monotonic negative-only weakness; conflicts never restore a shared anchor."""
    reasons: dict[str, str] = {}
    for entry in entries:
        sample = _native_eligible_identity(entry)
        if sample is None:
            continue
        raw_native = entry.get("native_lib_hashes")
        if not isinstance(raw_native, list):
            continue
        for item in raw_native:
            if not isinstance(item, dict):
                continue
            sha = _native_sha256(item.get("sha256"))
            if sha is None:
                continue
            reason = known_weak_native_reasons.get(sha)
            if reason is None:
                continue
            for struct_sha in _native_all_negative_digests(item):
                reasons[struct_sha] = min(reasons.get(struct_sha, reason), reason)
    return reasons


def fit_linkage_preprocessing_context(
    entries: Iterable[dict[str, Any]], *, native_measurements: NativeMeasurements | None = None,
) -> LinkagePreprocessingContext:
    """Fit corpus-level native rename decisions without retaining raw names."""
    from fxapk.core.corpus import NATIVE_ALIAS_LIMIT

    digest_limit = 16
    overflowed_bytes: set[str] = set()
    native_structure_fit_truncated = False
    structural_fit_remaining = _MAX_STRUCTURAL_FIT_WORK
    entry_list, envelopes_truncated = _bounded_linkage_entries(entries)
    if native_measurements and not envelopes_truncated:
        entry_list = _with_original_native_exclusions(entry_list, native_measurements)
    if (
        envelopes_truncated or _native_projection_incomplete(entry_list)
        or not _native_prepasses_within_budget(entry_list, exact_only=True)
    ):
        return LinkagePreprocessingContext(
            NORMALIZATION_VERSION, frozenset(), native_structure_fit_truncated=True,
            native_exact_fit_truncated=True,
        )
    native_structure_fit_truncated = (
        _native_projection_incomplete(entry_list) or not _native_prepasses_within_budget(entry_list)
    )
    known_weak_native_reasons = _known_weak_native_reasons_by_sha(entry_list, native_measurements)
    native_basenames: dict[str, dict[str, set[str]]] = {}
    sample_byte_structs: dict[tuple[str, str], set[str]] = {}
    for entry in entry_list:
        sample = _native_eligible_identity(entry)
        if sample is None:
            continue
        raw_native = entry.get("native_lib_hashes")
        if not isinstance(raw_native, list):
            continue
        for item in raw_native:
            if not isinstance(item, dict):
                continue
            sha = _native_sha256(item.get("sha256"))
            if sha is None or sha in known_weak_native_reasons:
                continue
            aliases, _ = _native_aliases(item)
            if aliases:
                # Negative-only: measured names count toward detecting shared renames.
                pairs = native_basenames.get(sha, {}).get(sample, set()) | aliases
                if len(pairs) > NATIVE_ALIAS_LIMIT:
                    overflowed_bytes.add(sha)
                    native_structure_fit_truncated = True
                bounded_aliases = set(sorted(pairs)[:NATIVE_ALIAS_LIMIT])
                native_basenames.setdefault(sha, {})[sample] = bounded_aliases

            if native_structure_fit_truncated:
                continue
            # Bound cumulative retained state before constructing structural indexes.
            measured = _native_all_negative_digests(item)
            if measured:
                digests = sample_byte_structs.get((sample, sha), set()) | measured
                structural_fit_remaining -= 1 + len(aliases) + len(measured)
                if len(digests) > digest_limit or structural_fit_remaining < 0:
                    native_structure_fit_truncated = True
                    sample_byte_structs.clear()

                    continue
                sample_byte_structs[(sample, sha)] = digests

    known_weak_native_struct_reasons = _known_weak_native_struct_reasons_by_sha(
        entry_list,
        known_weak_native_reasons=known_weak_native_reasons,
    ) if not native_structure_fit_truncated else {}
    native_struct_basenames: dict[str, dict[str, set[str]]] = {}
    for key, structs in sample_byte_structs.items() if not native_structure_fit_truncated else ():
        sample, sha = key
        bases = native_basenames.get(sha, {}).get(sample)
        if not bases:
            continue
        structural_fit_remaining -= len(structs) * len(bases)
        if structural_fit_remaining < 0:
            native_structure_fit_truncated = True
            native_struct_basenames.clear()
            break
        for struct_sha in structs:
            if struct_sha not in known_weak_native_struct_reasons:
                native_struct_basenames.setdefault(struct_sha, {}).setdefault(sample, set()).update(bases)

    return LinkagePreprocessingContext(
        normalization_version=NORMALIZATION_VERSION,
        renamed_native_sha256=frozenset(overflowed_bytes).union(
            sha
            for sha, sample_names in native_basenames.items()
            if _has_distinct_native_name_matching(
                sample_names, minimum=_RENAMED_COMPONENT_MIN_BASENAMES
            )
        ),
        native_structure_fit_truncated=native_structure_fit_truncated,
        renamed_native_struct_sha256=frozenset(
            struct_sha
            for struct_sha, sample_names in native_struct_basenames.items()
            if _has_distinct_native_name_matching(
                sample_names, minimum=_RENAMED_COMPONENT_MIN_BASENAMES
            )
        ),
    )


def _corpus_native_veto_map(
    entries: Iterable[dict[str, Any]],
) -> tuple[dict[str, set[str]], bool]:
    measured: dict[str, set[str]] = {}
    truncated = False
    remaining = _MAX_STRUCTURAL_FIT_WORK
    for row in entries:
        sample = _native_eligible_identity(row)
        if sample is None:
            continue
        entries_native = row.get("native_lib_hashes")
        if not isinstance(entries_native, list):
            continue
        for item in entries_native:
            if not isinstance(item, Mapping):
                continue
            byte_sha = _native_sha256(item.get("sha256"))
            if byte_sha is None:
                continue
            digests = _native_all_negative_digests(item)
            if digests:
                remaining -= 1 + len(digests)
                if remaining < 0:
                    return {}, True
                combined = measured.get(byte_sha, set()) | digests
                if len(combined) > 16:
                    truncated = True
                measured[byte_sha] = set(sorted(combined)[:16])
    return measured, truncated


def _native_prepasses_within_budget(
    rows: Iterable[dict[str, Any]], *, exact_only: bool = False,
) -> bool:
    remaining = _MAX_EXACT_NATIVE_INPUT if exact_only else _MAX_STRUCTURAL_FIT_WORK
    for index, row in enumerate(rows):
        if index >= _MAX_NATIVE_ENVELOPES:
            return False
        identity = _native_eligible_identity(row)
        if identity is None:
            continue
        items = row.get("native_lib_hashes")
        if not isinstance(items, list):
            continue
        remaining -= len(items)
        if remaining < 0:
            return False
        for item in items:
            if not isinstance(item, Mapping):
                continue
            name = item.get("name")
            if isinstance(name, str):
                remaining -= 1 + 4 * min(len(name), 512)
            aliases = item.get("native_aliases")
            if isinstance(aliases, list):
                remaining -= min(len(aliases), 32)
                for alias in aliases[:32]:
                    if isinstance(alias, str):
                        remaining -= 4 * min(len(alias), 512)
            raw = item.get("struct_conflict_exclusions")
            if not exact_only and isinstance(raw, list):
                remaining -= min(len(raw), 16)
            if remaining < 0:
                return False
    return True


def _bounded_linkage_entries(entries: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    if type(entries) is list:
        if len(entries) <= _MAX_NATIVE_ENVELOPES:
            return entries, False
        return entries[:_MAX_NATIVE_ENVELOPES], True
    rows = list(islice(entries, _MAX_NATIVE_ENVELOPES + 1))
    truncated = len(rows) > _MAX_NATIVE_ENVELOPES
    if truncated:
        rows.pop()
    return rows, truncated


def _reconcile_original_members(
    entries: list[dict[str, Any]], measurements: NativeMeasurements | None,
) -> list[dict[str, Any]]:
    """Exclude contradicted report byte claims from corpus-wide inference only."""
    if not isinstance(measurements, VerifiedNativeMeasurements) or not _native_prepasses_within_budget(entries, exact_only=True):
        return entries
    verified = {sample: {digest for digest, _ in items} for sample, items in measurements.items()}
    result = []
    for entry in entries:
        identity = _native_eligible_identity(entry)
        rows = entry.get("native_lib_hashes")
        digests = verified.get(identity) if identity is not None else None
        if isinstance(rows, list) and digests is not None and entry.get("evidence_surface") == "static":
            rows = [item for item in rows if not isinstance(item, Mapping)
                    or _native_sha256(item.get("sha256")) in digests]
            result.append({**entry, "native_lib_hashes": rows})
        else:
            result.append(entry)
    return result


def _with_original_native_exclusions(
    entries: list[dict[str, Any]], native_measurements: NativeMeasurements,
) -> list[dict[str, Any]]:
    """Add measured associations to negative-only passes, never to scoring input."""
    # Keep the baseline report inventory for negative-only prevalence/rename
    # fitting; verifying one APK must not remove an existing cohort exclusion.
    known = {
        identity for entry in entries
        if entry.get("sample_sha256_synthetic") is not True
        and (identity := _entry_sample_identity(entry)) is not None
    }
    existing: dict[tuple[str, str, str | None], set[str]] = {}
    if _native_prepasses_within_budget(entries):
        for entry in entries:
            identity = _native_eligible_identity(entry)
            if identity is None or identity not in native_measurements:
                continue
            rows = entry.get("native_lib_hashes")
            if not isinstance(rows, list):
                continue
            for item in rows:
                if not isinstance(item, Mapping) or (sha := _native_sha256(item.get("sha256"))) is None:
                    continue
                aliases, _ = _native_aliases(item)
                fingerprint, _, _ = _inspect_native_struct_item(item)
                key = (identity, sha, fingerprint)
                seen = existing.setdefault(key, set())
                if len(seen) < 64:
                    seen.update(aliases)
    measured_rows: list[dict[str, Any]] = []
    for identity, measurements in native_measurements.items():
        if identity not in known:
            continue
        native: list[dict[str, Any]] = []
        for (byte_sha, structural), names in measurements.items():
            if not names or names.issubset(existing.get((identity, byte_sha, structural), set())):
                continue
            item: dict[str, Any] = {"sha256": byte_sha, "native_aliases": sorted(names)}
            if structural is not None:
                item.update(struct_sha256=structural, struct_status="ok", struct_schema="elf-struct-v1")
            native.append(item)
        if native:
            measured_rows.append({"sample_sha256": identity, "native_lib_hashes": native})
    return entries + measured_rows


def _native_projection_incomplete(rows: Iterable[dict[str, Any]]) -> bool:
    return any(
        row.get("native_input_truncated") is True
        and _native_eligible_identity(row) is not None
        for row in rows
    )


def collapse_manifest_entries(
    entries: Iterable[dict[str, Any]],
    *,
    preprocessing_context: LinkagePreprocessingContext | None = None,
    disable_native_structure: bool = False,
    input_truncated: bool = False,
    native_measurements: NativeMeasurements | None = None,
) -> tuple[SampleFeatures, ...]:
    """Collapse multiple revisions/surfaces into one positive-evidence sample view."""
    entry_list, envelopes_truncated = _bounded_linkage_entries(entries)
    if preprocessing_context is None:
        preprocessing_context = fit_linkage_preprocessing_context(entry_list, native_measurements=native_measurements)
    elif not isinstance(preprocessing_context, LinkagePreprocessingContext):
        raise TypeError("preprocessing_context must be a LinkagePreprocessingContext")
    disable_native_input = (
        input_truncated or envelopes_truncated or preprocessing_context.native_exact_fit_truncated
        or not _native_prepasses_within_budget(entry_list, exact_only=True)
        or _native_projection_incomplete(entry_list)
    )
    disable_native_structure = (
        disable_native_structure or disable_native_input or not _native_prepasses_within_budget(entry_list)
    )
    reconciled = _reconcile_original_members(entry_list, native_measurements)
    conflicted_byte_shas = (
        frozenset() if disable_native_structure else _conflicting_native_struct_byte_shas(reconciled)
    )
    _known_weak_native_reasons = (
        {} if disable_native_input else _known_weak_native_reasons_by_sha(reconciled, native_measurements)
    )

    combined_weak_native_reasons = dict(_known_weak_native_reasons)
    for byte_sha in sorted(preprocessing_context.renamed_native_sha256):
        combined_weak_native_reasons.setdefault(byte_sha, "renamed-shared-component")
    structural_exclusion_rows = (
        _with_original_native_exclusions(entry_list, native_measurements)
        if native_measurements and not disable_native_structure else entry_list
    )
    disable_native_structure = (
        disable_native_structure or not _native_prepasses_within_budget(structural_exclusion_rows)
    )
    _known_weak_native_struct_reasons = _known_weak_native_struct_reasons_by_sha(
        structural_exclusion_rows,
        known_weak_native_reasons=combined_weak_native_reasons,
    ) if not disable_native_structure else {}
    measurement_samples = {
        identity for row in entry_list
        if row.get("sample_sha256_synthetic") is not True and (identity := _entry_sample_identity(row)) is not None
    }
    for identity, original in (native_measurements or {}).items():
        if identity not in measurement_samples:
            continue
        for (byte_sha, struct_sha), aliases in original.items():
            for alias in aliases:
                measured_reason = native_anchor_weakness(alias)
                if measured_reason is not None:
                    if struct_sha is not None:
                        old = _known_weak_native_struct_reasons.get(struct_sha, measured_reason)
                        _known_weak_native_struct_reasons[struct_sha] = min(old, measured_reason)
                    old_byte = _known_weak_native_reasons.get(byte_sha, measured_reason)
                    _known_weak_native_reasons[byte_sha] = min(old_byte, measured_reason)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for entry in entry_list:
        sample = _entry_sample_identity(entry)
        if sample is not None:
            grouped.setdefault(sample, []).append(entry)

    collapsed: list[SampleFeatures] = []
    # If global exclusion coverage fails, retain a bounded exact-hash prefix
    # as review context only; it must not add weight or assert a complete result.
    digest_rows_remaining = _MAX_EXACT_NATIVE_INPUT // 65
    for sample, rows in sorted(grouped.items()):
        incomplete_byte_shas = set() if disable_native_input else _incomplete_native_byte_shas_by_sample(rows).get(
            sample, set()
        )
        cases: set[str] = set()
        revisions: set[RevisionProvenance] = set()
        surfaces: set[str] = set()
        signs: set[str] = set()
        debug_signs: set[str] = set()
        scaffold_signs: set[str] = set()
        unverified_signs: set[str] = set()
        authenticode_signs: set[str] = set()
        native_names: dict[str, set[str]] = {}
        reported_unpacked_native: set[str] = set()
        original_contradictions: set[tuple[str, RevisionProvenance]] = set()
        byte_struct_values: dict[str, set[str]] = {}
        unverified_structures: set[tuple[str, str, RevisionProvenance]] = set()
        original_measurement = (
            native_measurements.get(sample) if isinstance(native_measurements, VerifiedNativeMeasurements) else None
        )
        measured_structures = original_measurement or {}
        role_bytes = (
            native_measurements.positive_bytes.get(sample)
            if isinstance(native_measurements, VerifiedNativeMeasurements) else None
        )
        verified_native_bytes = (
            frozenset(byte_sha for byte_sha, _ in original_measurement)
            if original_measurement is not None else None
        )
        recomputed_aliases: dict[tuple[str, str], frozenset[str]] = {}
        byte_struct_sources: dict[tuple[str, str], set[RevisionProvenance]] = {}
        native_struct_names: dict[str, set[str]] = {}
        native_struct_shas: dict[str, set[str]] = {}
        native_sha_to_struct: set[tuple[str, str]] = set()
        native_observations_truncated = False
        native_structure_invalid = False
        exact_sample_truncated = False
        config_shas: set[str] = set()
        config_urls: set[str] = set()
        builds: set[str] = set()
        iocs: set[tuple[str, str]] = set()
        platform: set[tuple[str, str]] = set()
        platform_sources: set[tuple[str, str, str]] = set()
        weak_platform: dict[tuple[str, str], str] = {}
        ja4: set[str] = set()
        anchor_sources: dict[
            tuple[str, str, str], set[RevisionProvenance]
        ] = {}
        synthetic = False
        ownership_unresolved = False
        non_authoritative_input = False
        states = {
            field: {"valid": False, "observed": False, "invalid": False}
            for field in _FEATURE_FIELDS
        }

        budget_revision_counts: Counter[RevisionProvenance] = Counter()
        if disable_native_input:
            budget_revision_counts.update(_revision_provenance(row) for row in rows)
            rows = sorted(rows, key=lambda row: _provenance_sort_key(_revision_provenance(row)))

        for row in rows:
            synthetic = synthetic or row.get("sample_sha256_synthetic") is True
            revision = _revision_provenance(row)
            revisions.add(revision)
            ownership_unresolved = (
                ownership_unresolved
                or row.get("repack_identity_verdict") == _REPACK_SUSPECTED
            )
            non_authoritative_input = (
                non_authoritative_input
                or revision.record_state == _RECORD_QUARANTINED
            )
            surface = _clean_text(row.get("evidence_surface"), max_length=64)
            if surface:
                surfaces.add(surface)

            raw_cases = row.get("case_ids")
            if isinstance(raw_cases, list):
                for case in raw_cases:
                    cleaned = _clean_text(case, max_length=512)
                    if cleaned:
                        cases.add(cleaned)
            elif raw_cases is None:
                legacy_case = _clean_text(row.get("case_id"), max_length=512)
                if legacy_case:
                    cases.add(legacy_case)

            # ★公知调试/测试证书识别：repack_identity 的 debug-certificate finding 已随
            #   manifest 的 finding_ids 入库——该行的签名证书是公开调试证书（如 AOSP
            #   test-key），全球逐字节相同，共享它不证任何主体关联。缺 finding_ids 不作
            #   反证（老行没跑过该规则），只有正向标记才降档，与「缺失不作反证」一致。
            raw_finding_ids = row.get("finding_ids")
            debug_cert_flagged = isinstance(raw_finding_ids, list) and any(
                isinstance(fid, str) and fid.strip() == _DEBUG_CERT_FINDING
                for fid in raw_finding_ids
            )

            raw_sign = row.get("sign_sha256")
            if raw_sign is not None:
                if isinstance(raw_sign, str):
                    states["sign_sha256"]["valid"] = True
                    normalized_sign = _sha256(raw_sign)
                    if normalized_sign:
                        signs.add(normalized_sign)
                        anchor_sources.setdefault(
                            ("signing", "certificate_sha256", normalized_sign), set()
                        ).add(revision)
                        if debug_cert_flagged:
                            debug_signs.add(normalized_sign)
                        elif row.get("sign_authenticode_unverified") is True:
                            unverified_signs.add(normalized_sign)
                        elif row.get("sign_public_scaffold") is True:
                            scaffold_signs.add(normalized_sign)
                        states["sign_sha256"]["observed"] = True
                    elif _clean_text(raw_sign) is not None:
                        states["sign_sha256"]["invalid"] = True
                else:
                    states["sign_sha256"]["invalid"] = True

            raw_native = (
                None if exact_sample_truncated or _native_eligible_identity(row) is None
                else row.get("native_lib_hashes")
            )
            if disable_native_input and isinstance(raw_native, list):
                states["native_lib_hashes"]["invalid"] = True
                if (
                    budget_revision_counts[revision] != 1
                    or len(raw_native) > min(digest_rows_remaining, _MAX_SAMPLE_EXACT_NATIVE)
                ):
                    raw_native = []
                digest_rows_remaining -= len(raw_native)
                exact = {
                    sha for item in raw_native
                    if isinstance(item, Mapping) and (sha := _native_sha256(item.get("sha256"))) is not None
                }
                for sha in sorted(exact):
                    if sha not in native_names and len(native_names) >= _MAX_SAMPLE_EXACT_NATIVE:
                        exact_sample_truncated = True
                        break
                    native_names.setdefault(sha, set())
                    anchor_sources.setdefault(("native", "sha256", sha), set()).add(revision)
                    states["native_lib_hashes"]["observed"] = True
            elif isinstance(raw_native, list):
                states["native_lib_hashes"]["valid"] = True
                for item in raw_native:
                    if not isinstance(item, dict):
                        states["native_lib_hashes"]["invalid"] = True
                        continue
                    sha = _native_sha256(item.get("sha256"))
                    if sha is None:
                        states["native_lib_hashes"]["invalid"] = True
                        continue
                    if sha not in native_names and len(native_names) >= _MAX_SAMPLE_EXACT_NATIVE:
                        exact_sample_truncated = True
                        break
                    name = _native_text(item.get("name"), 512)
                    if (row.get("evidence_surface") == "static" and verified_native_bytes is not None
                            and sha not in verified_native_bytes and len(original_contradictions) < 64):
                        original_contradictions.add((sha, revision))
                    if row.get("evidence_surface") == "unpacked":
                        # A report identifies a claim, not independent member bytes.
                        reported_unpacked_native.add(sha)
                    native_names.setdefault(sha, set())
                    if name:
                        native_names[sha].add(name)
                    aliases, _ = _native_aliases(item)
                    native_names[sha].update(aliases)
                    if role_bytes is None or sha in role_bytes:
                        anchor_sources.setdefault(("native", "sha256", sha), set()).add(revision)
                    states["native_lib_hashes"]["observed"] = True
                    struct_sha, struct_invalid, _claim = _inspect_native_struct_item(item)
                    if struct_invalid:
                        native_structure_invalid = True
                    observed_aliases = measured_structures.get((sha, struct_sha)) if struct_sha is not None else None
                    if struct_sha is not None and (not observed_aliases or role_bytes is None or sha not in role_bytes):
                        # An imported report may provide a useful lead, never a scored observation.
                        if len(unverified_structures) < 64:
                            unverified_structures.add((sha, struct_sha, revision))
                        struct_sha = None
                    if disable_native_structure:
                        continue
                    if len(native_names) > _MAX_SAMPLE_NATIVE_ASSOCIATIONS:
                        native_observations_truncated = True
                    if not native_observations_truncated:
                        for measured in _native_all_negative_digests(item):
                            association = (sha, measured)
                            if association not in native_sha_to_struct:
                                if len(native_sha_to_struct) >= _MAX_SAMPLE_NATIVE_ASSOCIATIONS:
                                    native_observations_truncated = True
                                    break
                                native_sha_to_struct.add(association)
                    if sha in incomplete_byte_shas or item.get("alias_coverage") == "incomplete":
                        continue
                    if struct_sha is not None and sha not in conflicted_byte_shas and not native_observations_truncated:
                        if observed_aliases is None:
                            continue
                        recomputed_aliases[(sha, struct_sha)] = observed_aliases
                        byte_struct_values.setdefault(sha, set()).add(struct_sha)
                        byte_struct_sources.setdefault((sha, struct_sha), set()).add(revision)
            elif raw_native is not None:
                states["native_lib_hashes"]["invalid"] = True

            raw_builds = row.get("build_environments")
            if isinstance(raw_builds, list):
                states["build_environments"]["valid"] = True
                for item in raw_builds:
                    if not isinstance(item, dict):
                        states["build_environments"]["invalid"] = True
                        continue
                    identifier = _clean_text(item.get("identifier"), max_length=512)
                    if identifier:
                        builds.add(identifier)
                        anchor_sources.setdefault(
                            ("build", "environment_identifier", identifier), set()
                        ).add(revision)
                        states["build_environments"]["observed"] = True
                    elif item:
                        states["build_environments"]["invalid"] = True
            elif raw_builds is not None:
                states["build_environments"]["invalid"] = True

            raw_platform = row.get("platform_anchors")
            for item in raw_platform[:_MAX_PLATFORM_ANCHORS] if isinstance(raw_platform, list) else ():
                if not isinstance(item, dict):
                    continue
                kind, value = item.get("kind"), item.get("value")
                if not isinstance(kind, str) or not isinstance(value, str):
                    continue
                pattern = _PLATFORM_VALUE_RES.get(kind)
                if pattern is None or not pattern.fullmatch(value):
                    continue
                if kind == "authenticode_signer":
                    authenticode_signs.add(value)
                source = item.get("source_sha256")
                if isinstance(source, str) and _REAL_SAMPLE_RE.fullmatch(source):
                    platform_sources.add((kind, value, source))
                reason = item.get("weak_reason")
                if reason is None:
                    platform.add((kind, value))
                    anchor_sources.setdefault((_PLATFORM_ANCHOR_FAMILIES[kind], kind, value), set()).add(revision)
                elif reason in _PLATFORM_WEAK_REASONS:
                    weak_platform.setdefault((kind, value), str(reason))
            raw_ja4 = row.get("passive_ja4")
            for fp in raw_ja4[:_MAX_PASSIVE_JA4] if isinstance(raw_ja4, list) else ():
                if isinstance(fp, str) and _JA4_CANONICAL_RE.fullmatch(fp):
                    ja4.add(fp)
                    anchor_sources.setdefault(("tls_fingerprint", "passive_ja4", fp), set()).add(revision)

            scope_indexed = row.get("case_ioc_scope_indexed") is True
            raw_configs = row.get("remote_config_objects")
            raw_iocs = row.get("key_iocs")
            if row.get("relation_index_version") != RELATION_INDEX_VERSION:
                raw_configs = None
                raw_iocs = None
            if scope_indexed:
                if isinstance(raw_configs, list):
                    states["remote_config_objects"]["valid"] = True
                    for item in raw_configs:
                        if not isinstance(item, dict):
                            states["remote_config_objects"]["invalid"] = True
                            continue
                        raw_url = item.get("url")
                        # ★三态：oss:// 等不支持的 scheme 是「观测到了、本基线不参与匹配」，
                        #   不是畸形数据——不得触发 invalid_feature_fields 封顶去误伤
                        #   同一对里无关的强锚。只有语法都不成立的才记 invalid。
                        url, url_status = _config_url(raw_url) if raw_url else (None, "absent")
                        sha = _sha256(item.get("sha256")) if item.get("sha256") else None
                        if url_status == "invalid":
                            states["remote_config_objects"]["invalid"] = True
                        if item.get("sha256") and sha is None:
                            states["remote_config_objects"]["invalid"] = True
                        if url:
                            config_urls.add(url)
                            anchor_sources.setdefault(
                                ("remote_config", "object_url", url), set()
                            ).add(revision)
                        if sha:
                            config_shas.add(sha)
                            anchor_sources.setdefault(
                                ("remote_config", "content_sha256", sha), set()
                            ).add(revision)
                        if url or sha or url_status == "unsupported_scheme":
                            states["remote_config_objects"]["observed"] = True
                        elif item:
                            states["remote_config_objects"]["invalid"] = True
                elif raw_configs is not None:
                    states["remote_config_objects"]["invalid"] = True

                if isinstance(raw_iocs, list):
                    states["key_iocs"]["valid"] = True
                    for value in raw_iocs:
                        if not isinstance(value, str):
                            if value is not None:
                                states["key_iocs"]["invalid"] = True
                            continue
                        classified = _classify_ioc(value)
                        if classified:
                            iocs.add(classified)
                            anchor_sources.setdefault(
                                ("ioc", classified[0], classified[1]), set()
                            ).add(revision)
                            states["key_iocs"]["observed"] = True
                elif raw_iocs is not None:
                    states["key_iocs"]["invalid"] = True

            raw_visibility = row.get("visibility")
            if isinstance(raw_visibility, dict):
                states["visibility"]["valid"] = True
                states["visibility"]["observed"] = True
            elif raw_visibility is not None:
                states["visibility"]["invalid"] = True

        if exact_sample_truncated:
            # Incomplete per-sample exclusions must never revive a native score.
            states["native_lib_hashes"]["invalid"] = True
            native_observations_truncated = True
            native_names.clear()
            native_sha_to_struct.clear()
            byte_struct_values.clear()
            for key in [key for key in anchor_sources if key[0] == "native"]:
                del anchor_sources[key]

        for sha, structs in byte_struct_values.items():
            if sha in conflicted_byte_shas or len(structs) != 1:
                continue
            struct_sha = next(iter(structs))
            native_struct_names.setdefault(struct_sha, set()).update(recomputed_aliases[(sha, struct_sha)])
            native_struct_shas.setdefault(struct_sha, set()).add(sha)
            anchor_sources.setdefault(
                ("native", "struct_sha256", struct_sha), set()
            ).update(byte_struct_sources.get((sha, struct_sha), set()))

        strong_native: set[str] = set()
        weak_native: dict[str, str] = {}
        for sha, names in native_names.items():
            reasons = sorted(
                reason
                for name in names
                if (reason := native_anchor_weakness(name)) is not None
            )
            if disable_native_input:
                weak_native[sha] = "exact-native-input-budget"
            elif verified_native_bytes is not None and sha not in verified_native_bytes:
                if sha in reported_unpacked_native:
                    weak_native[sha] = "unpacked-native-unverified"
                else:
                    weak_native[sha] = "reported-byte-not-in-original"
                    states["native_lib_hashes"]["invalid"] = True
            elif sha in incomplete_byte_shas:
                weak_native[sha] = "alias-coverage-incomplete"
            elif sha in preprocessing_context.renamed_native_sha256:
                weak_native[sha] = "renamed-shared-component"
            elif sha in _known_weak_native_reasons:
                weak_native[sha] = _known_weak_native_reasons[sha]
            elif reasons:
                weak_native[sha] = reasons[0]
            elif role_bytes is not None and sha not in role_bytes:
                weak_native[sha] = "native-loading-role-unverified"
            else:
                strong_native.add(sha)

        strong_native_struct: set[str] = set()
        weak_native_struct: dict[str, str] = {}
        for struct_sha, names in native_struct_names.items():
            if struct_sha in _known_weak_native_struct_reasons:
                weak_native_struct[struct_sha] = _known_weak_native_struct_reasons[struct_sha]
                continue
            reasons = sorted(
                reason
                for name in names
                if (reason := native_anchor_weakness(name)) is not None
            )
            associated_shas = native_struct_shas.get(struct_sha, set())
            known_reasons = sorted(
                _known_weak_native_reasons[sha]
                for sha in associated_shas
                if sha in _known_weak_native_reasons
            )
            if (
                struct_sha in preprocessing_context.renamed_native_struct_sha256
                or any(
                    sha in preprocessing_context.renamed_native_sha256
                    for sha in associated_shas
                )
            ):
                weak_native_struct[struct_sha] = "renamed-shared-component"
            elif known_reasons:
                weak_native_struct[struct_sha] = known_reasons[0]
            elif reasons:
                weak_native_struct[struct_sha] = reasons[0]
            else:
                strong_native_struct.add(struct_sha)

        alias_coverage_incomplete = bool(incomplete_byte_shas) or any(
            row.get("native_alias_coverage") not in (None, "complete") for row in rows
        )
        if alias_coverage_incomplete:
            states["native_lib_hashes"]["invalid"] = True
        coverage = tuple((field, _coverage_status(states[field])) for field in _FEATURE_FIELDS)
        # ★visibility 不是关联特征：它记录的是证据可见性求值，形状畸形与「这两个样本是否
        #   相关」无关，不该触发 invalid_feature_fields 封顶。coverage / coverage_gaps 里
        #   仍如实标出 invalid sibling（不吞信息），只是不再压分。
        invalid = tuple(
            field
            for field, status in coverage
            if status in {"observed_with_invalid_siblings", "invalid_only"}
            and field != "visibility"
        )
        provenance = tuple(
            (
                family,
                kind,
                value,
                tuple(sorted(source_revisions, key=_provenance_sort_key)),
            )
            for (family, kind, value), source_revisions in sorted(anchor_sources.items())
        )
        sign_reasons = {
            **{sha: "rd11_public_scaffold" for sha in scaffold_signs},
            **{sha: "authenticode_unverified" for sha in unverified_signs},
        }
        collapsed.append(
            SampleFeatures(
                sample_sha256=sample,
                synthetic_identity=synthetic,
                case_ids=tuple(sorted(cases)),
                revisions=tuple(sorted(revisions, key=_provenance_sort_key)),
                evidence_surfaces=tuple(sorted(surfaces)),
                ownership_unresolved=ownership_unresolved,
                non_authoritative_input=non_authoritative_input,
                sign_sha256=tuple(sorted(signs - debug_signs - scaffold_signs - unverified_signs - authenticode_signs)),
                weak_sign=tuple(sorted((debug_signs | scaffold_signs | unverified_signs) - authenticode_signs)),
                weak_sign_reasons=tuple(sorted(
                    (sha, reason) for sha, reason in sign_reasons.items()
                    if sha not in debug_signs and sha not in authenticode_signs
                )),
                native_sha256=tuple(sorted(strong_native)),
                weak_native=tuple(sorted(weak_native.items())),
                config_sha256=tuple(sorted(config_shas)),
                config_urls=tuple(sorted(config_urls)),
                build_environments=tuple(sorted(builds)),
                key_iocs=tuple(sorted(iocs)),
                platform_anchors=tuple(sorted(platform - weak_platform.keys())),
                weak_platform=tuple(sorted((kind, value, reason) for (kind, value), reason in weak_platform.items())),
                passive_ja4=tuple(sorted(ja4)),
                platform_sources=tuple(sorted(platform_sources)),
                coverage=coverage,
                invalid_fields=invalid,
                anchor_provenance=provenance,
                native_struct_sha256=tuple(sorted(strong_native_struct)),
                weak_native_struct=tuple(sorted(weak_native_struct.items())),
                unverified_native_struct=tuple(sorted(unverified_structures,
                    key=lambda item: (item[0], item[1], _provenance_sort_key(item[2])))),
                # Preserve baseline prevalence without promoting contradicted member claims.
                verified_native_bytes=(verified_native_bytes | frozenset(native_names)
                                       if verified_native_bytes is not None else None),
                native_sha_to_struct=tuple(sorted(native_sha_to_struct)),
                native_observations_truncated=native_observations_truncated or input_truncated or envelopes_truncated,
                native_alias_coverage_incomplete=alias_coverage_incomplete,
                native_structure_invalid=native_structure_invalid,
                native_original_contradictions=tuple(sorted(original_contradictions,
                    key=lambda item: (item[0], _provenance_sort_key(item[1])))),
                native_exact_inventory_truncated=exact_sample_truncated,

            )
        )
    return tuple(collapsed)


_MAX_SAMPLE_NATIVE_ASSOCIATIONS = 512
_MAX_STRUCTURAL_VETO_WORK = 500_000
_MAX_STRUCTURAL_SCORE_WORK = 500_000
_MAX_SAMPLE_EXACT_NATIVE = 2048
_MAX_EXACT_NATIVE_SCORE_WORK = 1_000_000
_MAX_STRUCTURAL_FIT_WORK = 200_000
_MAX_EXACT_NATIVE_INPUT = 400_000
_MAX_NATIVE_ENVELOPES = 100_000


def _native_veto_inventory(sample: SampleFeatures) -> set[str] | frozenset[str]:
    if sample.verified_native_bytes is not None:
        return sample.verified_native_bytes
    return set(sample.native_sha256).union(sha for sha, _ in sample.weak_native)


def _candidate_pairs(
    samples: tuple[SampleFeatures, ...], *, disable_native_structure: bool = False,
    disable_native_bytes: bool = False,
    corpus_veto: Mapping[str, set[str]] | None = None,
) -> tuple[set[tuple[str, str]], list[dict[str, Any]], bool, set[tuple[str, str]], set[tuple[str, str]]]:
    """Generate pairs from non-weak inverted indexes, avoiding O(n^2) scans.

    ★超大共享簇护栏：单个锚被超过 :data:`_MAX_ANCHOR_CLUSTER_SAMPLES` 个样本共享时不再
    展开成 C(k,2) 个两两候选（k=200 就是 19,900 对全量物化+打分）。被跳过的锚显式登记进
    第二个返回值（→ 输出的 ``truncated_anchors``），复核者可拿锚值直查语料库看簇成员——
    标注而非删除，绝不静默截断。所有桶累计的唯一 pair 另受全局预算约束；预算耗尽后返回
    第三个布尔值，由调用方标记 partial，且预算诊断不得携带触发锚值。
    """
    index: dict[tuple[str, str], set[str]] = {}
    for sample in samples:
        # 派生 nosha 身份不能证明两个物理 APK 不同，也不能稳定承载跨报告技术关联。
        # 它只允许进入 same_sample_case_links 的 possible_duplicate_report 提示；在拿到
        # 真实 APK SHA-256 前，绝不进入普通 pair 倒排或产生数值复核分数。
        if sample.synthetic_identity:
            continue
        if not disable_native_bytes:
            for value, reason in sample.weak_native:
                if reason == "native-loading-role-unverified":
                    index.setdefault(("native_role_review", value), set()).add(sample.sample_sha256)
        anchors = (
            *(("config_sha256", value) for value in sample.config_sha256),
            *(("config_url", value) for value in sample.config_urls),
            *(("native_sha256", value) for value in sample.native_sha256 if not disable_native_bytes),
            *(("native_budget_review", value) for value, reason in sample.weak_native
              if not disable_native_bytes and reason == "exact-native-input-budget"),
            *(("native_struct_sha256", value) for value in sample.native_struct_sha256
              if not disable_native_structure),
            *(("sign_sha256", value) for value in sample.sign_sha256),
            *((f"platform:{kind}", value) for kind, value in sample.platform_anchors),
            *(("build_environment", value) for value in sample.build_environments),
        )
        for anchor in anchors:
            index.setdefault(anchor, set()).add(sample.sample_sha256)
    pairs: set[tuple[str, str]] = set()
    structural_only: set[tuple[str, str]] = set()
    truncated: list[dict[str, Any]] = []
    pair_budget_exhausted = False
    structural_work_remaining = _MAX_STRUCTURAL_VETO_WORK
    shared_by_pair: dict[tuple[str, str], frozenset[str]] = {}
    native_by_sample = {} if disable_native_structure else {
        sample.sample_sha256: _native_veto_inventory(sample)
        for sample in samples
    }
    veto_index = corpus_veto or {}
    # Native-only leads cannot starve pairs that have independent evidence.
    native_order = {"native_sha256": 1, "native_struct_sha256": 2, "native_budget_review": 3}
    ordered = sorted((entry for entry in index.items() if entry[0][0] != "native_role_review"),
                     key=lambda entry: (native_order.get(entry[0][0], 0), entry[0]))
    for anchor, sample_ids in ordered:
        if len(sample_ids) < 2:
            continue
        if len(sample_ids) > _MAX_ANCHOR_CLUSTER_SAMPLES:
            truncated.append(
                {
                    "kind": anchor[0],
                    "value": anchor[1],
                    "sample_count": len(sample_ids),
                    "reason": (
                        f"共享该锚的样本数超过 {_MAX_ANCHOR_CLUSTER_SAMPLES}，"
                        "未展开成两两候选；可用该锚值直查语料库列出簇成员"
                    ),
                }
            )
            continue
        if pair_budget_exhausted:
            continue
        for pair in combinations(sorted(sample_ids), 2):
            if anchor[0] == "native_struct_sha256":
                structural_work_remaining -= 1
                if structural_work_remaining < 0:
                    pair_budget_exhausted = True
                    break
            if pair in pairs:
                continue
            if anchor[0] == "native_struct_sha256":
                shared = shared_by_pair.get(pair)
                if shared is None:
                    all_left, all_right = (native_by_sample[sample] for sample in pair)
                    structural_work_remaining -= 1 + min(len(all_left), len(all_right))
                    if structural_work_remaining < 0:
                        pair_budget_exhausted = True
                        break
                    shared = frozenset(all_left & all_right)
                    shared_by_pair[pair] = shared
                structural_work_remaining -= 1 + len(shared)
                if structural_work_remaining < 0:
                    pair_budget_exhausted = True
                    break
                if any(anchor[1] in veto_index.get(sha, ()) for sha in shared):
                    continue
            if len(pairs) >= _MAX_CANDIDATE_PAIRS:
                pair_budget_exhausted = True
                break
            pairs.add(pair)
            if anchor[0] == "native_struct_sha256":
                structural_only.add(pair)
    review_pairs: set[tuple[str, str]] = set()
    review_work = 4096
    for (kind, digest), held in sorted(index.items()):
        if kind != "native_role_review":
            continue
        members = held | index.get(("native_sha256", digest), set())
        if len(members) > _MAX_ANCHOR_CLUSTER_SAMPLES:
            pair_budget_exhausted = True
            continue
        for pair in combinations(sorted(members), 2):
            review_work -= 1
            if review_work < 0 or len(review_pairs) >= 512:
                break
            if pair not in pairs and (pair[0] in held or pair[1] in held):
                review_pairs.add(pair)
        if review_work < 0 or len(review_pairs) >= 512:
            pair_budget_exhausted = True
            break
    return pairs | review_pairs, truncated, pair_budget_exhausted, structural_only, review_pairs


def _broad_shared_anchors(
    samples: tuple[SampleFeatures, ...], native_measurements: NativeMeasurements | None = None,
) -> dict[tuple[str, str], dict[str, int]]:
    """找出「在互不相关样本群之间流转」的 native/build 锚 → ``{(family, value): 分布统计}``。

    ★与 :func:`fxapk.core.corpus.native_anchor_weakness` 的「绝不用统计阈值」**不冲突**，
    后来者别按那条注释把本函数删掉。那条禁令针对的是**证据准入层**的共享频次判据：
    「被很多样本共享」不能证明 .so 是第三方件，按频次把锚从证据里剔除会误杀同族核心
    业务库——同族样本共享自研库恰恰是最有价值的锚。本函数判定的是另一件结构性事实：
    该锚的共享簇**内部**是否存在任何主体性关联（成员两两共享非调试签名证书或远程配置
    对象）。同族核心库的簇至少有部分成员会被这两类主体锚连起来（→ 不判广域）；只有当
    ≥N 个成员群两两毫无其它主体证据、还横跨 ≥N 个案件——即「同一值在 N 份互不相关
    样本里同现」——才判为广域共享件。

    ★这也不是证据删除：广域锚照常计分、照常展示、家族计数不变，只对**仅靠**这类锚
    支撑的候选对加低优先 cap，且把分布事实（样本数/案件数/互不相关群数）随 cap 一并
    输出，复核者可拿锚值直查语料库反驳。已知盲区：全程加壳、证书轮换、又无共享配置的
    真家族，其核心库簇也会呈现「互不相关」形态而被降档——降的是复核顺序，不是结论；
    cap 注记保证这类边仍带着完整证据待在队列里。
    """
    index: dict[tuple[str, str], set[str]] = {}
    for sample in samples:
        # 与 _candidate_pairs 同口径：派生身份不能证明物理样本互异，不参与分布统计。
        if sample.synthetic_identity:
            continue
        for value in _native_veto_inventory(sample):
            index.setdefault(("native", value), set()).add(sample.sample_sha256)
        # Exclusion-only measurements count for prevalence, not pair generation or support.
        prevalence = {digest for _, digest in sample.native_sha_to_struct}
        prevalence.update(
            fingerprint for _, fingerprint in (native_measurements or {}).get(sample.sample_sha256, {})
            if fingerprint is not None
        )
        for value in prevalence:
            index.setdefault(("native_struct", value), set()).add(sample.sample_sha256)
        for value in sample.build_environments:
            index.setdefault(("build", value), set()).add(sample.sample_sha256)
        for kind, value in sample.platform_anchors:
            if kind in _DEMOTABLE_PLATFORM_KINDS:
                index.setdefault((f"platform:{kind}", value), set()).add(sample.sample_sha256)

    by_id = {sample.sample_sha256: sample for sample in samples}
    subject_keys: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
    for members in index.values():
        for sample_id in members:
            if sample_id not in subject_keys:
                sample = by_id[sample_id]
                subject_keys[sample_id] = (
                    frozenset(sample.sign_sha256).union(
                        value for kind, value in sample.platform_anchors
                        if _PLATFORM_ANCHOR_FAMILIES[kind] == "signing" and kind not in _DEMOTABLE_PLATFORM_KINDS
                    ),
                    frozenset(sample.config_sha256).union(sample.config_urls),
                )

    # 同一批样本常共享多枚锚（SDK 栈就是一组 .so 同进同出），按成员集缓存簇统计。
    stats_cache: dict[frozenset[str], tuple[int, int, int]] = {}

    def _cluster_stats(members: set[str]) -> tuple[int, int, int]:
        key = frozenset(members)
        cached = stats_cache.get(key)
        if cached is not None:
            return cached
        ordered = sorted(members)
        parent = {member: member for member in ordered}

        def _find(item: str) -> str:
            while parent[item] != item:
                parent[item] = parent[parent[item]]
                item = parent[item]
            return item

        # A shared subject key induces a clique. Connecting each member to
        # one representative preserves exactly the same connected components
        # without comparing every pair in a large shared-library bucket.
        # Keep signing and configuration namespaces distinct, as before.
        representatives: dict[tuple[int, str], str] = {}
        for member in ordered:
            for family, values in enumerate(subject_keys[member]):
                for value in values:
                    subject_key = (family, value)
                    representative = representatives.setdefault(subject_key, member)
                    left_root, right_root = _find(member), _find(representative)
                    if left_root != right_root:
                        parent[left_root] = right_root
        groups = len({_find(member) for member in ordered})
        cases: set[str] = set()
        for member in ordered:
            cases.update(by_id[member].case_ids)
        stats = (len(ordered), len(cases), groups)
        stats_cache[key] = stats
        return stats

    broad: dict[tuple[str, str], dict[str, int]] = {}
    for anchor, members in index.items():
        if len(members) < 2:
            continue
        sample_count, case_count, group_count = _cluster_stats(members)
        if (
            group_count >= _BROAD_ANCHOR_MIN_UNRELATED_GROUPS
            and case_count >= _BROAD_ANCHOR_MIN_CASE_SPAN
        ):
            broad[anchor] = {
                "sample_count": sample_count,
                "case_count": case_count,
                "unrelated_group_count": group_count,
            }
    return broad


def _intersection(left: tuple[str, ...], right: tuple[str, ...]) -> list[str]:
    return sorted(set(left).intersection(right))


def _structs_for_shas(sample: SampleFeatures, shas: Iterable[str]) -> set[str]:
    wanted = set(shas)
    if not wanted:
        return set()
    return {
        struct_sha
        for byte_sha, struct_sha in sample.native_sha_to_struct
        if byte_sha in wanted
    }


def _render_provenance(
    revisions: Iterable[RevisionProvenance],
) -> list[dict[str, str | None | list[str]]]:
    return [
        revision.summary()
        for revision in sorted(set(revisions), key=_provenance_sort_key)
    ]


def _support(
    *,
    family: str,
    strength: str,
    matches: list[tuple[str, str]],
    weight: int,
    left: SampleFeatures,
    right: SampleFeatures,
) -> dict[str, Any]:
    rendered_matches: list[dict[str, Any]] = []
    left_sources: set[RevisionProvenance] = set()
    right_sources: set[RevisionProvenance] = set()
    for kind, value in matches:
        left_match_sources = left.provenance_for(family, kind, value)
        right_match_sources = right.provenance_for(family, kind, value)
        left_sources.update(left_match_sources)
        right_sources.update(right_match_sources)
        rendered_matches.append(
            {
                "kind": kind,
                "value": value,
                "provenance": {
                    "left": _render_provenance(left_match_sources),
                    "right": _render_provenance(right_match_sources),
                },
            }
        )
    return {
        "family": family,
        "strength": strength,
        "weight": weight,
        "match_count": len(matches),
        "matches": rendered_matches,
        "provenance": {
            "left": _render_provenance(left_sources),
            "right": _render_provenance(right_sources),
        },
    }


def _score_pair(
    left: SampleFeatures,
    right: SampleFeatures,
    *,
    broad_anchors: Mapping[tuple[str, str], Mapping[str, int]] | None = None,
    corpus_veto: Mapping[str, set[str]] | None = None,
    disable_native_structure: bool = False,
    disable_native_bytes: bool = False,
    hold_out_exact_weight: bool = False,
    review_only_pair: bool = False,
    disputed_exact_digests: frozenset[str] = frozenset(),
    common_ja4: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    # broad_anchors 缺省为空映射＝没有任何锚被判广域（单测直调时的中性行为）；
    # 真入口 rank_link_candidates 恒传语料级 _broad_shared_anchors 结果。
    del review_only_pair
    broad_anchors = broad_anchors or {}
    supports: list[dict[str, Any]] = []
    strong_families: set[str] = set()
    support_families: set[str] = set()
    raw_score = 0

    config_sha = _intersection(left.config_sha256, right.config_sha256)
    config_url = _intersection(left.config_urls, right.config_urls)
    if config_sha or config_url:
        matches = [("content_sha256", value) for value in config_sha]
        matches.extend(("object_url", value) for value in config_url)
        weight = _REMOTE_CONFIG_CONTENT_WEIGHT if config_sha else _REMOTE_CONFIG_URL_WEIGHT
        supports.append(
            _support(
                family="remote_config",
                strength="strong",
                matches=matches,
                weight=weight,
                left=left,
                right=right,
            )
        )
        strong_families.add("remote_config")
        support_families.add("remote_config")
        raw_score += weight

    supplemental_supports: list[dict[str, Any]] = []
    native = (
        [digest for digest in _intersection(left.native_sha256, right.native_sha256) if digest not in disputed_exact_digests]
        if not (disable_native_bytes or hold_out_exact_weight) else []
    )
    weak_left = dict(left.weak_native) if not disable_native_bytes else {}
    weak_right = dict(right.weak_native) if not disable_native_bytes else {}
    # ★「任一侧弱即弱」：sha 相同而一侧是弱名（libhermes.so）、另一侧被改成强名的共享 .so，
    #   既不能计分（.so 文件名是对手可控的，弱侧的降噪理由照样成立），也不能凭空消失——
    #   两侧 (strong∪weak) 的交集减去 strong∩strong 才是完整的「被排除的共享 .so」集合，
    #   只取 weak∩weak 会让「一侧弱名、一侧强名」的共享在输出里彻底不可见。
    left_all_native = set(left.native_sha256).union(weak_left) if not disable_native_bytes else set()
    right_all_native = set(right.native_sha256).union(weak_right) if not disable_native_bytes else set()
    excluded_native = sorted(left_all_native.intersection(right_all_native) - set(native))
    byte_matched_structs: set[str] = set()
    byte_excluded_structs: set[str] = set()
    native_struct: list[str] = []
    if not disable_native_structure:
        if corpus_veto is None:
            byte_matched_structs = _structs_for_shas(left, native) | _structs_for_shas(right, native)
            byte_excluded_structs = _structs_for_shas(left, excluded_native) | _structs_for_shas(
                right, excluded_native
            )
        else:
            for sha in native:
                byte_matched_structs.update(corpus_veto.get(sha, ()))
            for sha in excluded_native:
                byte_excluded_structs.update(corpus_veto.get(sha, ()))
            if left.verified_native_bytes is not None or right.verified_native_bytes is not None:
                for sha in _native_veto_inventory(left) & _native_veto_inventory(right):
                    byte_excluded_structs.update(corpus_veto.get(sha, ()))
        native_struct = [
            value
            for value in _intersection(left.native_struct_sha256, right.native_struct_sha256)
            if value not in byte_matched_structs and value not in byte_excluded_structs
        ]
    if native:
        weight = min(
            _NATIVE_MAX_WEIGHT,
            _NATIVE_BASE_WEIGHT + _NATIVE_STEP_WEIGHT * (len(native) - 1),
        )
        supports.append(
            _support(
                family="native",
                strength="strong",
                matches=[("sha256", value) for value in native],
                weight=weight,
                left=left,
                right=right,
            )
        )
        strong_families.add("native")
        support_families.add("native")
        raw_score += weight
        if native_struct:
            supplemental_supports.append(
                _support(
                    family="native",
                    strength="weak",
                    matches=[("struct_sha256", value) for value in native_struct],
                    weight=0,
                    left=left,
                    right=right,
                )
            )
    elif native_struct:
        weight = min(
            _NATIVE_STRUCT_MAX_WEIGHT,
            _NATIVE_STRUCT_BASE_WEIGHT
            + _NATIVE_STRUCT_STEP_WEIGHT * (len(native_struct) - 1),
        )
        supports.append(
            _support(
                family="native",
                strength="weak",
                matches=[("struct_sha256", value) for value in native_struct],
                weight=weight,
                left=left,
                right=right,
            )
        )
        support_families.add("native")
        raw_score += weight

    signs = _intersection(left.sign_sha256, right.sign_sha256)
    platform_matches: dict[str, list[tuple[str, str]]] = {}
    def _native_source_digests(sample: SampleFeatures) -> set[str]:
        return (
            set(sample.native_sha256)
            | set(dict(sample.weak_native))
            | {src for _kind, _val, src in sample.platform_sources}
        )

    shared_native_bytes = _native_source_digests(left) & _native_source_digests(right)
    source_echo: list[tuple[str, str]] = []
    for kind, value in sorted(set(left.platform_anchors).intersection(right.platform_anchors)):
        sources = {src for k, v, src in (*left.platform_sources, *right.platform_sources) if (k, v) == (kind, value)}
        if sources & shared_native_bytes:
            source_echo.append((kind, value))
            continue
        platform_matches.setdefault(_PLATFORM_ANCHOR_FAMILIES[kind], []).append((kind, value))
    signing_matches = [("certificate_sha256", value) for value in signs] + platform_matches.get("signing", [])
    if signing_matches:
        supports.append(
            _support(
                family="signing",
                strength="strong",
                matches=signing_matches,
                weight=_SIGNING_WEIGHT,
                left=left,
                right=right,
            )
        )
        strong_families.add("signing")
        support_families.add("signing")
        raw_score += _SIGNING_WEIGHT
    for family, weight in (
        ("build_identity", _BUILD_IDENTITY_WEIGHT), ("payment", _PAYMENT_WEIGHT), ("device", _DEVICE_WEIGHT),
    ):
        if platform_matches.get(family):
            supports.append(
                _support(
                    family=family,
                    strength="strong",
                    matches=platform_matches[family],
                    weight=weight,
                    left=left,
                    right=right,
                )
            )
            strong_families.add(family)
            support_families.add(family)
            raw_score += weight

    builds = _intersection(left.build_environments, right.build_environments)
    if builds:
        weight = min(
            _BUILD_MAX_WEIGHT,
            _BUILD_BASE_WEIGHT + _BUILD_STEP_WEIGHT * (len(builds) - 1),
        )
        supports.append(
            _support(
                family="build",
                strength="medium",
                matches=[("environment_identifier", value) for value in builds],
                weight=weight,
                left=left,
                right=right,
            )
        )
        support_families.add("build")
        raw_score += weight

    # ★同一份底层观测不得跨家族重复计分：key_iocs 常回声样本自己的配置 URL——该值已在
    #   本对的 remote_config 家族计过分时，再按 IOC 加分等于把一份观测数成两个独立家族
    #   （既 +12 又把 single_strong_family 封顶 69→89 解锁）。只剔除本对已计分的值：
    #   未被 config 家族命中的 IOC 照常参与（fail-closed 不吞正证据），剔除的登记进
    #   excluded_evidence（标注而非删除）。
    config_credited = set(config_sha).union(config_url).union(
        value for matches in platform_matches.values() for _kind, value in matches
    )
    left_iocs = set(left.key_iocs)
    shared_iocs_all = sorted(left_iocs.intersection(right.key_iocs))
    echoed_iocs = [(kind, value) for kind, value in shared_iocs_all if value in config_credited]
    shared_iocs = [(kind, value) for kind, value in shared_iocs_all if value not in config_credited]
    if shared_iocs:
        weight = min(_IOC_MAX_WEIGHT, sum(_IOC_WEIGHTS[kind] for kind, _value in shared_iocs))
        supports.append(
            _support(
                family="ioc",
                strength="weak",
                matches=shared_iocs,
                weight=weight,
                left=left,
                right=right,
            )
        )
        support_families.add("ioc")
        raw_score += weight

    shared_ja4 = sorted(set(left.passive_ja4).intersection(right.passive_ja4))
    rare_ja4 = [value for value in shared_ja4 if value not in common_ja4]
    if rare_ja4:
        weight = min(_TLS_FINGERPRINT_MAX_WEIGHT, _TLS_FINGERPRINT_WEIGHT * len(rare_ja4))
        supplemental_supports.append(
            _support(
                family="tls_fingerprint",
                strength="weak",
                matches=[("passive_ja4", value) for value in rare_ja4],
                weight=weight,
                left=left,
                right=right,
            )
        )
        raw_score += weight

    # ★广域共享锚判定（复核优先级层）：本对匹配的 native/build 锚是否全为
    #   「跨案在互不相关样本群间流转」的广域件（见 _broad_shared_anchors）。
    native_all_broad = bool(native) and all(
        ("native", value) in broad_anchors for value in native
    )
    native_struct_all_broad = bool(native_struct) and all(
        ("native_struct", value) in broad_anchors for value in native_struct
    )
    build_all_broad = bool(builds) and all(
        ("build", value) in broad_anchors for value in builds
    )

    family_all_broad = {
        "native": native_all_broad,
        **{
            family: not (family == "signing" and signs) and all(
                kind in _DEMOTABLE_PLATFORM_KINDS and (f"platform:{kind}", value) in broad_anchors
                for kind, value in matches
            )
            for family, matches in platform_matches.items()
        },
    }
    all_strong_broad = bool(strong_families) and all(family_all_broad.get(family, False) for family in strong_families)
    caps: list[dict[str, Any]] = []
    medium_families = support_families - strong_families
    if not strong_families:
        cap = _NO_STRONG_SINGLE_CAP if len(support_families) <= 1 else _NO_STRONG_MULTI_CAP
        caps.append(
            {
                "code": "no_strong_anchor",
                "cap": cap,
                "reason": "缺少配置内容、非公共 native 或签名等强锚",
            }
        )
    elif len(strong_families) == 1 or all_strong_broad:
        # ★佐证必须自身不是广域件：build/struct_sha256 匹配全为广域共享件时，
        #   不构成独立佐证，不解锁 69→89。
        corroborating_medium = set(medium_families)
        if build_all_broad:
            corroborating_medium.discard("build")
        if native_struct_all_broad and "native" in corroborating_medium:
            corroborating_medium.discard("native")
        cap = _SINGLE_STRONG_CORROBORATED_CAP if corroborating_medium else _SINGLE_STRONG_CAP
        caps.append(
            {
                "code": "single_strong_family",
                "cap": cap,
                "reason": "只有一个独立强证据家族",
            }
        )
    # ★全部支撑锚皆广域 → 低优先档。
    #   1. 精确字节 native 全为广域件（且无其它强家族、无 IOC、build 若有也全为广域件）时，
    #      弱结构哈希（native_struct）不得单独抬起既有 49 封顶。
    #   2. 无强家族、仅靠结构哈希（及可选广域 build）支撑且结构哈希全为广域件时，同样 49 封顶。
    #   证据与权重不动（标注而非删除），分布事实随 cap 输出供复核者反驳。
    broad_native_only = all_strong_broad or (
        not strong_families and bool(native_struct) and native_struct_all_broad
    )
    if (
        broad_native_only
        and "ioc" not in support_families
        and (not builds or build_all_broad)
    ):
        broad_details = [
            {
                "family": "native",
                "kind": "sha256",
                "value": value,
                **broad_anchors[("native", value)],
            }
            for value in native
        ]
        broad_details.extend(
            {
                "family": "native",
                "kind": "struct_sha256",
                "value": value,
                **broad_anchors[("native_struct", value)],
            }
            for value in native_struct
            if ("native_struct", value) in broad_anchors
        )
        broad_details.extend(
            {
                "family": "build",
                "kind": "environment_identifier",
                "value": value,
                **broad_anchors[("build", value)],
            }
            for value in builds
        )
        broad_details.extend(
            {"family": family, "kind": kind, "value": value, **broad_anchors[(f"platform:{kind}", value)]}
            for family, matches in sorted(platform_matches.items())
            for kind, value in matches
        )
        caps.append(
            {
                "code": "broad_shared_anchor_only",
                "cap": _BROAD_SHARED_ANCHOR_CAP,
                "reason": (
                    "全部支撑锚都在语料里跨案被多个互不相关样本群共享"
                    "（形态与公共组件一致），仅凭它们不进入高优先复核档"
                ),
                "anchors": broad_details,
            }
        )

    invalid = sorted(set(left.invalid_fields).union(right.invalid_fields))
    if invalid:
        caps.append(
            {
                "code": "invalid_feature_fields",
                "cap": _INVALID_FEATURE_CAP,
                "reason": f"关联字段形状异常：{', '.join(invalid)}",
            }
        )
    if left.synthetic_identity or right.synthetic_identity:
        caps.append(
            {
                "code": "synthetic_sample_identity",
                "cap": _SYNTHETIC_IDENTITY_CAP,
                "reason": "至少一侧缺少真实样本 SHA-256，使用的是派生身份",
            }
        )
    ownership_unresolved = left.ownership_unresolved or right.ownership_unresolved
    if ownership_unresolved:
        caps.append(
            {
                "code": "repack_suspected",
                "cap": _OWNERSHIP_UNRESOLVED_CAP,
                "reason": "至少一侧疑似正版重打包，官方同版本差分前资产归属未决",
            }
        )
    non_authoritative_input = (
        left.non_authoritative_input or right.non_authoritative_input
    )
    if non_authoritative_input:
        caps.append(
            {
                "code": "non_authoritative_input",
                "cap": _NON_AUTHORITATIVE_INPUT_CAP,
                "reason": "候选包含 catalog 已隔离 revision，仅供人工复核",
            }
        )

    final_score = min([100, raw_score, *(item["cap"] for item in caps)])
    if non_authoritative_input:
        level = "non_authoritative_review"
    elif ownership_unresolved:
        level = "ownership_unresolved_review"
    elif len(support_families) <= 1:
        level = "single_anchor_review"
    elif final_score >= 90:
        level = "multi_anchor_high_priority"
    elif final_score >= 75:
        level = "high_priority_family_candidate"
    elif final_score >= 50:
        level = "strong_technical_similarity"
    elif final_score >= 25:
        level = "review"
    else:
        level = "weak_hint"

    excluded = [
        {
            "family": "native",
            "kind": "sha256",
            "value": value,
            "weight": 0,
            "reason": weak_left.get(value) or weak_right.get(value)
            or ("original-member-claim-disputed" if value in disputed_exact_digests else None)
            or ("exact-native-coverage-incomplete" if hold_out_exact_weight else "shared_component"),
        }
        for value in excluded_native
    ]
    if not disable_native_structure:
        weak_struct_left = dict(left.weak_native_struct)
        weak_struct_right = dict(right.weak_native_struct)
        left_all_struct = set(left.native_struct_sha256).union(weak_struct_left)
        right_all_struct = set(right.native_struct_sha256).union(weak_struct_right)
        excluded_struct = sorted(
            left_all_struct.intersection(right_all_struct)
            - set(native_struct)
            - byte_matched_structs
            - byte_excluded_structs
        )
        for value in excluded_struct:
            struct_reasons = sorted(
                reason for reason in (weak_struct_left.get(value), weak_struct_right.get(value))
                if reason
            )
            if struct_reasons:
                excluded.append({
                    "family": "native",
                    "kind": "struct_sha256",
                    "value": value,
                    "weight": 0,
                    "reason": struct_reasons[0],
                })
    # ★公知调试/测试证书（同上「任一侧弱即弱」）：AOSP test-key 等公开调试证书全球逐字节
    #   相同，共享它只说明「都用了公开调试签名」——零分排除但保持可见，口径与
    #   dynamic/correlate 拒用 debug 证书归一匹配一致。
    left_all_signs = set(left.sign_sha256).union(left.weak_sign)
    right_all_signs = set(right.sign_sha256).union(right.weak_sign)
    sign_reasons = {**dict(left.weak_sign_reasons), **dict(right.weak_sign_reasons)}
    excluded.extend(
        {
            "family": "signing",
            "kind": "certificate_sha256",
            "value": value,
            "weight": 0,
            "reason": sign_reasons.get(value, _DEBUG_CERT_FINDING),
        }
        for value in sorted(left_all_signs.intersection(right_all_signs) - set(signs))
    )
    excluded.extend(
        {
            "family": "ioc",
            "kind": kind,
            "value": value,
            "weight": 0,
            "reason": "remote-config-echo" if value in set(config_sha).union(config_url) else "platform-anchor-echo",
        }
        for kind, value in echoed_iocs
    )
    excluded.extend(
        {"family": _PLATFORM_ANCHOR_FAMILIES[kind], "kind": kind, "value": value, "weight": 0,
         "reason": "shared-native-component"}
        for kind, value in source_echo
    )
    weak_platform_left = {(kind, value): reason for kind, value, reason in left.weak_platform}
    weak_platform_right = {(kind, value): reason for kind, value, reason in right.weak_platform}
    shared_platform = set(left.platform_anchors).intersection(right.platform_anchors) | set(source_echo)
    for kind, value in sorted(
        (set(left.platform_anchors) | weak_platform_left.keys())
        & (set(right.platform_anchors) | weak_platform_right.keys())
        - shared_platform
    ):
        excluded.append({
            "family": _PLATFORM_ANCHOR_FAMILIES[kind],
            "kind": kind,
            "value": value,
            "weight": 0,
            "reason": weak_platform_left.get((kind, value)) or weak_platform_right[(kind, value)],
        })
    excluded.extend(
        {"family": "tls_fingerprint", "kind": "passive_ja4", "value": value, "weight": 0,
         "reason": "common-tls-stack"}
        for value in shared_ja4 if value in common_ja4
    )
    excluded.sort(key=lambda row: (_FAMILY_ORDER[row["family"]], row["kind"], row["value"]))

    gaps: list[dict[str, str]] = []
    for sample in (left, right):
        for field, status in sample.coverage:
            if status in _COVERAGE_GAP_STATES:
                gaps.append(
                    {"sample_sha256": sample.sample_sha256, "field": field, "status": status}
                )

    supports.sort(key=lambda row: _FAMILY_ORDER[row["family"]])
    candidate: dict[str, Any] = {
        "left": left.summary(),
        "right": right.summary(),
        "candidate_id": _candidate_id(left.sample_sha256, right.sample_sha256),
        "review_priority_score": final_score,
        "uncapped_score": raw_score,
        # Compatibility aliases for schema 1.0 consumers. New code must use the
        # explicitly named fields above; these aliases will be removed in 2.0.
        "score": final_score,
        "raw_score": min(100, raw_score),
        "level": level,
        "ownership_unresolved": ownership_unresolved,
        "non_authoritative_input": non_authoritative_input,
        "strong_family_count": len(strong_families),
        "support_family_count": len(support_families),
        "supporting_evidence": supports,
        "score_caps": caps,
        "excluded_evidence": excluded,
        "coverage_gaps": gaps,
        "conclusion": "仅表示应优先人工复核的技术关联候选，不代表同一运营主体",
    }
    if supplemental_supports:
        candidate["supplemental_evidence"] = supplemental_supports
    return candidate


def rank_link_candidates(
    entries: Iterable[dict[str, Any]],
    *,
    case_id: str = "",
    limit: int | None = 20,
    preprocessing_context: LinkagePreprocessingContext | None = None,
    native_measurements: NativeMeasurements | None = None,
    native_unassessed: frozenset[tuple[str, str]] = frozenset(),
) -> dict[str, Any]:
    """Rank explainable sample pairs and direct same-sample cross-case links."""
    if limit is not None and limit < 1:
        raise ValueError("limit must be at least 1")
    # ★纯空白的 case_id 是输入错误，不是「不过滤」：静默退化成全量输出会让调用方以为
    #   看到的是过滤后的结果。空串（默认值）才表示不过滤。
    if case_id and not case_id.strip():
        raise ValueError("case_id must not be whitespace-only")
    wanted_case = case_id.strip()
    entry_list, envelopes_truncated = _bounded_linkage_entries(entries)
    projection_incomplete = _native_projection_incomplete(entry_list)
    archive_structure_unsupported = any(
        row.get("native_structure_unavailable") is True
        and _native_eligible_identity(row) is not None
        for row in entry_list
    )
    archive_structure_unassessed = any(
        row.get("native_struct_budget_exhausted") is True
        and _native_eligible_identity(row) is not None
        for row in entry_list
    )
    exclusion_rows = (
        _with_original_native_exclusions(entry_list, native_measurements)
        if native_measurements and not envelopes_truncated else entry_list
    )
    prepasses_allowed = (
        not envelopes_truncated and not projection_incomplete and _native_prepasses_within_budget(exclusion_rows)
    )
    corpus_veto, veto_truncated = _corpus_native_veto_map(exclusion_rows) if prepasses_allowed else ({}, True)
    if preprocessing_context is None:
        preprocessing_context = fit_linkage_preprocessing_context(entry_list, native_measurements=native_measurements)
    elif not isinstance(preprocessing_context, LinkagePreprocessingContext):
        raise TypeError("preprocessing_context must be a LinkagePreprocessingContext")
    disable_structure = (
        archive_structure_unassessed
        or archive_structure_unsupported
        or bool(native_unassessed)
        or preprocessing_context.native_structure_fit_truncated
        or preprocessing_context.native_exact_fit_truncated
        or veto_truncated
        or _has_truncated_native_exclusions(entry_list)
    )
    policy_digest, policy_status = _current_policy_metadata()
    invalid_identity_record_count = sum(
        1 for entry in entry_list if _entry_sample_identity(entry) is None
    )
    missing_repack_identity_record_count = sum(
        1
        for entry in entry_list
        if isinstance(entry, dict)
        and _entry_sample_identity(entry) is not None
        and "repack_identity_verdict" not in entry
    )
    invalid_repack_identity_record_count = sum(
        1
        for entry in entry_list
        if isinstance(entry, dict)
        and _entry_sample_identity(entry) is not None
        and "repack_identity_verdict" in entry
        and not (
            isinstance(entry.get("repack_identity_verdict"), str)
            and entry.get("repack_identity_verdict") in _REPACK_IDENTITY_VERDICTS
        )
    )
    samples = collapse_manifest_entries(
        entry_list, preprocessing_context=preprocessing_context, disable_native_structure=disable_structure,
        input_truncated=envelopes_truncated, native_measurements=native_measurements,
    )
    alias_coverage_incomplete = any(sample.native_alias_coverage_incomplete for sample in samples)
    unscoped_alias_gap = any(
        row.get("native_alias_coverage") not in (None, "complete")
        and _native_eligible_identity(row) is not None for row in entry_list
    )
    # A digest-scoped alias flag is already applied to that byte/structure association.
    # A report-wide gap can cover an entirely unread member of unknown identity.
    disable_structure = disable_structure or unscoped_alias_gap or any(
        sample.native_observations_truncated for sample in samples
    )
    synthetic_sample_count = sum(sample.synthetic_identity for sample in samples)
    by_id = {sample.sample_sha256: sample for sample in samples}

    exact_inventory_truncated = any(sample.native_exact_inventory_truncated for sample in samples)
    exact_prevalence_incomplete = exact_inventory_truncated
    pairs, truncated_anchors, pair_budget_exhausted, structural_only, review_pairs = _candidate_pairs(
        samples, disable_native_structure=disable_structure, disable_native_bytes=exact_inventory_truncated,
        corpus_veto=corpus_veto,
    )
    broad_anchors = _broad_shared_anchors(samples, native_measurements)
    ja4_prevalence = Counter(
        value for sample in samples if not sample.synthetic_identity for value in sample.passive_ja4
    )
    common_ja4 = frozenset(value for value, count in ja4_prevalence.items() if count > JA4_COMMON_SAMPLE_THRESHOLD)
    candidates: list[dict[str, Any]] = []
    scoring_work_remaining = _MAX_STRUCTURAL_SCORE_WORK
    exact_scoring_remaining = _MAX_EXACT_NATIVE_SCORE_WORK
    disputed_by_sample = {
        sample.sample_sha256: frozenset(digest for digest, reason in sample.weak_native
                                       if reason == "reported-byte-not-in-original")
        for sample in samples
    }
    has_disputed_claims = any(disputed_by_sample.values()) or any(sample.native_original_contradictions for sample in samples)
    exact_scoring_truncated = False
    structural_scoring_truncated = False
    for left_id, right_id in sorted(pairs, key=lambda pair: (pair in review_pairs, pair in structural_only, pair)):
        left = by_id[left_id]
        right = by_id[right_id]
        if wanted_case and wanted_case not in left.case_ids and wanted_case not in right.case_ids:
            continue
        native_rows = (
            len(left.native_sha256) + len(left.weak_native)
            + len(right.native_sha256) + len(right.weak_native)
        )
        disputes_left, disputes_right = disputed_by_sample[left_id], disputed_by_sample[right_id]
        exact_cost = (1 + 8 * native_rows + len(disputes_left) + len(disputes_right)) if native_rows else 0
        within_exact_budget = exact_cost <= exact_scoring_remaining
        assess_exact = within_exact_budget and not exact_prevalence_incomplete
        if not within_exact_budget:
            exact_scoring_truncated = True
        else:
            exact_scoring_remaining -= exact_cost
        assess_structure = (
            assess_exact and not disable_structure and not structural_scoring_truncated
            and bool(left.native_struct_sha256 or left.weak_native_struct)
            and bool(right.native_struct_sha256 or right.weak_native_struct)
        )
        if assess_structure:
            # Charge a worst-case bounded union and intersection before scoring this pair.
            cost = 1 + 17 * (
                len(left.native_sha256) + len(left.weak_native)
                + len(right.native_sha256) + len(right.weak_native)
                + len(left.verified_native_bytes or ()) + len(right.verified_native_bytes or ())
            ) + (
                len(left.native_struct_sha256) + len(right.native_struct_sha256)
                + len(left.weak_native_struct) + len(right.weak_native_struct)
            )
            if cost > scoring_work_remaining:
                structural_scoring_truncated = True
                assess_structure = False
            else:
                scoring_work_remaining -= cost
        requires_structure = (left_id, right_id) in structural_only
        if requires_structure and not assess_structure:
            continue
        review_only = (left_id, right_id) in review_pairs
        candidate = _score_pair(
            left, right, broad_anchors=broad_anchors, corpus_veto=corpus_veto,
            disable_native_structure=not assess_structure,
            disable_native_bytes=not within_exact_budget,
            hold_out_exact_weight=envelopes_truncated or exact_prevalence_incomplete,
            review_only_pair=review_only,
            disputed_exact_digests=(disputes_left | disputes_right) if within_exact_budget else frozenset(),
            common_ja4=common_ja4,
        )
        if ((not requires_structure and (assess_exact or (within_exact_budget and candidate["excluded_evidence"])))
                or candidate["supporting_evidence"]):
            candidates.append(candidate)
    candidates.sort(
        key=lambda row: (
            -row["review_priority_score"],
            -row["strong_family_count"],
            -row["support_family_count"],
            row["left"]["sample_sha256"],
            row["right"]["sample_sha256"],
        )
    )
    for rank, candidate in enumerate(candidates, start=1):
        candidate["rank"] = rank

    direct_links: list[dict[str, Any]] = []
    for sample in samples:
        if len(sample.case_ids) < 2 or (wanted_case and wanted_case not in sample.case_ids):
            continue
        direct_links.append(
            {
                "sample_sha256": sample.sample_sha256,
                "case_ids": list(sample.case_ids),
                "package_ids": sorted({
                    package_id
                    for revision in sample.revisions
                    for package_id in revision.package_ids
                }),
                "relation": (
                    "possible_duplicate_report"
                    if sample.synthetic_identity
                    else "exact_artifact_identity"
                ),
                "synthetic_identity": sample.synthetic_identity,
                "ownership_unresolved": sample.ownership_unresolved,
                "non_authoritative_input": sample.non_authoritative_input,
                "conclusion": (
                    "同一派生报告身份跨案件出现，须先补真实样本 SHA-256"
                    if sample.synthetic_identity
                    else "同一 APK 样本 SHA-256 跨案件出现"
                ),
            }
        )

    total = len(candidates)
    def structure_review_status(sample: str, digest: str, fingerprint: str, revision: RevisionProvenance) -> str:
        if revision.evidence_surface not in (None, "static"):
            return "nonstatic_structure_unverified"
        if not isinstance(native_measurements, VerifiedNativeMeasurements) or sample not in native_measurements:
            return "original_apk_not_verified"
        observed = native_measurements[sample]
        if (digest, fingerprint) in observed:
            return "recomputed_loading_unverified"
        if any(byte_sha == digest and structure is not None for byte_sha, structure in observed):
            return "recomputed_structure_mismatch"
        if (digest, None) in observed:
            return "recomputed_structure_unavailable"
        return "reported_byte_not_in_original"

    unverified_native_hints = list(islice((
        {"sample_sha256": sample.sample_sha256, "sha256": digest, "struct_sha256": fingerprint,
         "status": structure_review_status(sample.sample_sha256, digest, fingerprint, revision), "weight": 0,
         "revision": _render_provenance((revision,))[0]}
        for sample in samples if not sample.synthetic_identity and (not wanted_case or wanted_case in sample.case_ids)
        for digest, fingerprint, revision in sample.unverified_native_struct
    ), 128))
    byte_review: dict[str, set[str]] = {}
    if isinstance(native_measurements, VerifiedNativeMeasurements):
        for sample in samples:
            if sample.synthetic_identity or (wanted_case and wanted_case not in sample.case_ids):
                continue
            role = native_measurements.positive_bytes.get(sample.sample_sha256, frozenset())
            for digest, _ in native_measurements.get(sample.sample_sha256, {}):
                if digest not in role:
                    byte_review.setdefault(digest, set()).add(sample.sample_sha256)
    byte_review_hints = [
        {"sha256": digest, "sample_sha256s": sorted(sources), "status": "loading_unverified", "weight": 0}
        for digest, sources in sorted(byte_review.items()) if len(sources) > 1
    ][:128]
    contradiction_hints = list(islice((
        {"sample_sha256": sample.sample_sha256, "sha256": digest,
         "status": "reported_byte_not_in_original", "weight": 0, "revision": _render_provenance((revision,))[0]}
        for sample in samples if not sample.synthetic_identity and (not wanted_case or wanted_case in sample.case_ids)
        for digest, revision in sample.native_original_contradictions
    ), 128))
    role_review_coverage_incomplete = any(
        reason == "native-loading-role-unverified" for sample in samples for _, reason in sample.weak_native
    )
    unpacked_holdout_hints = list(islice((
        {"sample_sha256": sample.sample_sha256, "sha256": digest,
         "status": "unpacked_native_unverified", "weight": 0}
        for sample in samples if not sample.synthetic_identity and (not wanted_case or wanted_case in sample.case_ids)
        for digest, reason in sample.weak_native if reason == "unpacked-native-unverified"
    ), 128))
    generation_status = (
        "partial"
        if (
            truncated_anchors
            or pair_budget_exhausted
            or disable_structure
            or structural_scoring_truncated
            or exact_scoring_truncated
            or exact_prevalence_incomplete
            or alias_coverage_incomplete
            or archive_structure_unsupported
            or bool(unverified_native_hints)
            or any(sample.native_structure_invalid for sample in samples)
            or bool(byte_review)
            or role_review_coverage_incomplete
            or bool(unpacked_holdout_hints)
            or has_disputed_claims
            or invalid_identity_record_count
            or missing_repack_identity_record_count
            or invalid_repack_identity_record_count
            or policy_status != "complete"
        )
        else "complete"
    )
    generation_notes: list[str] = []
    if any(sample.native_structure_invalid for sample in samples):
        generation_notes.append("one or more optional native structure claims were malformed")
    if byte_review:
        generation_notes.append("verified native member bytes do not establish runtime loading role")
    if unpacked_holdout_hints:
        generation_notes.append("unpacked native claims lacking verified member bytes were held out")
    if has_disputed_claims:
        generation_notes.append("contradicted original member claims affected native linkage coverage")
    if alias_coverage_incomplete:
        generation_notes.append("native prevalence is incomplete; affected alias evidence was held out")
    if archive_structure_unassessed:
        generation_notes.append("an APK exceeded the shared ELF budget; structural coverage is incomplete")
    if envelopes_truncated:
        generation_notes.append("manifest envelope limit reached; unread reports were not assessed")
    if preprocessing_context.native_exact_fit_truncated:
        generation_notes.append("native byte exclusions were not fully assessed in the preprocessing corpus")
    if native_unassessed:
        generation_notes.append("verified original libraries had unassessed ELF structure; structural scoring withheld")
    if archive_structure_unsupported:
        generation_notes.append("structural fingerprints were unavailable for some verified library bytes")
    if exact_prevalence_incomplete:
        generation_notes.append("exact native scoring withheld because some sample inventories were incomplete")
    if exact_scoring_truncated:
        generation_notes.append("the cumulative exact-native comparison budget limited pair scoring")
    if projection_incomplete:
        generation_notes.append(
            "report native projection exceeded its input budget; exact digests are review-only "
            "and omitted native rows were not assessed"
        )
    elif not prepasses_allowed:
        generation_notes.append("native structure omitted after the structural input budget")
    if not _native_prepasses_within_budget(entry_list, exact_only=True):
        generation_notes.append(
            "native byte input budget exceeded; bounded exact digests are review-only, "
            "remaining native rows and corpus-wide exclusions were not assessed"
        )
    if structural_scoring_truncated:
        generation_notes.append("native structural support omitted after the structural scoring budget")
    if truncated_anchors:
        generation_notes.append(
            "generated_pair_count excludes pairs reachable only through overbroad anchors"
        )
    if pair_budget_exhausted:
        generation_notes.append(
            "generated_pair_count is capped by the global candidate pair budget"
        )
    if missing_repack_identity_record_count:
        generation_notes.append(
            "manifest rows lack repack_identity_verdict; corpus reindex only rebuilds from "
            "existing reports and cannot backfill reports missing meta.repack_identity. "
            "re-analyze affected APKs with current fxapk (original APK required), then "
            "add/reindex before relying on ownership caps"
        )
    if invalid_repack_identity_record_count:
        generation_notes.append(
            "manifest rows contain invalid repack_identity_verdict; run corpus reindex, then "
            "re-analyze any rows that remain invalid before relying on ownership caps"
        )
    if policy_status != "complete":
        generation_notes.append(
            "native weak-anchor policy inputs did not load completely; ranking is partial"
        )
    if unverified_native_hints:
        generation_notes.append("unverified APK structure claims are review-only and were not scored")
    selected = candidates if limit is None else candidates[:limit]
    return {
        "schema_version": SCHEMA_VERSION,
        "status": generation_status,
        "model": {
            "id": MODEL_ID,
            "kind": "deterministic_rule_baseline",
            "score_semantics": "review_priority_not_probability",
            "result_schema_version": RESULT_SCHEMA_VERSION,
            "feature_schema_version": FEATURE_SCHEMA_VERSION,
            "normalization_version": NORMALIZATION_VERSION,
            "policy_digest": policy_digest,
            "policy_status": policy_status,
            "deprecated_aliases": {
                "score": "review_priority_score",
                "raw_score": "min(100, uncapped_score)",
            },
        },
        "input": {
            "record_count": len(entry_list),
            "sample_count": len(samples),
            "real_sample_count": len(samples) - synthetic_sample_count,
            "synthetic_sample_count": synthetic_sample_count,
            "non_authoritative_sample_count": sum(
                sample.non_authoritative_input for sample in samples
            ),
            "ownership_unresolved_sample_count": sum(
                sample.ownership_unresolved for sample in samples
            ),
            "invalid_sample_identity_record_count": invalid_identity_record_count,
            "missing_repack_identity_record_count": (
                missing_repack_identity_record_count
            ),
            "invalid_repack_identity_record_count": (
                invalid_repack_identity_record_count
            ),
            # Compatibility alias: legacy rows are precisely rows missing the projection.
            "legacy_repack_identity_record_count": (
                missing_repack_identity_record_count
            ),
            "case_filter": wanted_case or None,
            "candidate_generation": "inverted_index_nonweak_anchors",
            "anchor_cluster_limit": _MAX_ANCHOR_CLUSTER_SAMPLES,
            "candidate_pair_budget": _MAX_CANDIDATE_PAIRS,
        },
        "native_structure_review_hints": unverified_native_hints,
        "native_byte_review_hints": byte_review_hints + contradiction_hints + unpacked_holdout_hints,
        "candidate_generation": {
            "status": generation_status,
            "generated_pair_count": total,
            "overbroad_anchor_count": len(truncated_anchors),
            "pair_budget_exhausted": pair_budget_exhausted,
            "pair_budget_diagnostic": (
                {
                    "limit": _MAX_CANDIDATE_PAIRS,
                    "reason": "global candidate pair budget exhausted",
                }
                if pair_budget_exhausted
                else None
            ),
            "note": "; ".join(generation_notes) or None,
        },
        "migration": {
            "status": (
                "required"
                if (
                    missing_repack_identity_record_count
                    or invalid_repack_identity_record_count
                )
                else "current"
            ),
            "missing_manifest_fields": (
                ["repack_identity_verdict"]
                if missing_repack_identity_record_count
                else []
            ),
            "invalid_manifest_fields": (
                ["repack_identity_verdict"]
                if invalid_repack_identity_record_count
                else []
            ),
            "missing_record_count": missing_repack_identity_record_count,
            "invalid_record_count": invalid_repack_identity_record_count,
            "legacy_record_count": missing_repack_identity_record_count,
            # reindex 只会按现有 report 重算投影；缺 ``meta.repack_identity`` 的旧报告
            # 不会被单独 reindex 修复，必须先用当前版本重跑 analyze 生成新报告。
            "next_action": (
                "fxapk corpus reindex --corpus <corpus-root>; if rows remain missing, "
                "invalid, or unassessed because legacy reports do not contain "
                "meta.repack_identity, re-analyze affected APKs with current fxapk "
                "(original APK required) to regenerate reports, then add/reindex them"
                if (
                    missing_repack_identity_record_count
                    or invalid_repack_identity_record_count
                )
                else None
            ),
        },
        "count": len(selected),
        "total_before_limit": total,
        # ★共享样本数超限、未展开成两两候选的锚：显式可见，绝不静默截断。
        "truncated_anchors": truncated_anchors,
        "candidates": selected,
        "same_sample_case_links": direct_links,
        "disclaimer": "结果仅用于线索排序；必须回看原始证据，不得据此认定同一运营主体。",
    }



def rank_link_candidates_advisory(
    entries: Iterable[dict[str, Any]], *, case_id: str = "", limit: int = 20
) -> dict[str, Any]:
    """Optional, bounded review-only projection; retain baseline order and scores."""
    from fxapk.core._rd7_linkage import (
        RuleCalibrationValidationError,
        apply_advisory_rule_calibration,
    )

    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 20:
        raise ValueError("advisory preview limit must be between 1 and 20")
    baseline = rank_link_candidates(entries, case_id=case_id, limit=limit)
    try:
        return apply_advisory_rule_calibration(baseline)
    except (RuleCalibrationValidationError, OSError):
        return {
            **baseline,
            "advisory_calibration": {
                "status": "unavailable",
                "decision_kind": "heuristic_candidate",
                "advisory_only": True,
            },
        }
