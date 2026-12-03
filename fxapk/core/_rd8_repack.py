"""Pure-stdlib int64 three-state repackaging & host-asset isolation for RD8.

Consumes strictly pre-extracted static APK metadata (zero archive decompression,
zero third-party runtime dependencies, 100% int64 fixed-point scoring at scale=10_000).
Prefix isolation outputs are bounded analyst hints only and never assert injected
content without an official baseline diff.

Policy artifacts are verified fail-closed via :mod:`fxapk.core.recognition_codec`
canonical JSON encoding and SHA-256 self-verification.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import importlib.resources
import logging
import re
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple, TypeGuard

from fxapk.core.recognition_codec import canonical_json_v1, parse_json_v1
from fxapk.core.recognition_contract import CanonicalCodecError

logger = logging.getLogger(__name__)

SCORE_SCALE = 10_000
LUT_VALUE_SCALE = 1_000_000
LUT_ROUND_DIVISOR = LUT_VALUE_SCALE // SCORE_SCALE  # 100
INT64_MIN = -(2**63)
INT64_MAX = 2**63 - 1
SAFE_INT64_ACC_LIMIT = INT64_MAX // 4  # guarantees all pairwise diffs stay in int64

DEFAULT_POLICY_FILENAME = "repack_isolation_policy.v1.json"
MAX_POLICY_BYTES = 2 * 1024 * 1024
MAX_JSON_DEPTH = 32
MAX_LUT_ENTRIES = 4096

MAX_PREFIX_ENTRIES = 64
MAX_RAW_PREFIX_SCAN = 64
MAX_SIG_FILES = 64
MAX_SO_INSPECT = 512
MAX_DEX_ENTRIES_INSPECT = 128
MAX_SO_COUNT_CAP = 50
MAX_DEX_COUNT_CAP = 10
MAX_DEX_TOTAL_MB_CAP = 50
MAX_SINGLE_DEX_BYTES = 2_000_000_000

VERDICT_REPACK_SUSPECTED = "repack_suspected"
VERDICT_SELF_BUILT = "self_built"
VERDICT_UNKNOWN = "unknown"
VERDICT_CLASSES: tuple[str, str, str] = (
    VERDICT_REPACK_SUSPECTED,
    VERDICT_SELF_BUILT,
    VERDICT_UNKNOWN,
)

VALID_DEX_VISIBILITIES: frozenset[str] = frozenset(
    {"complete", "partial", "stub_only", "opaque", "unavailable", "unknown"}
)
BLIND_DEX_VISIBILITIES: frozenset[str] = frozenset(
    {"stub_only", "opaque", "unavailable", "unknown"}
)

_FORBIDDEN_UNICODE_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs"})

_RANDOM_ALIAS_MIN_LEN = 8
_SHORT_ALIAS_MAX_LEN = 6
_RICH_STACK_MIN_FAMILIES = 3
_THIN_STACK_MAX_FAMILIES = 1

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
_ASCII_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]", re.ASCII)
_SIG_FILE_RE = re.compile(
    r"\AMETA-INF/([^/\x00-\x1f\x7f]+)\.(?:RSA|DSA|EC)\Z", re.IGNORECASE | re.ASCII
)
_DEX_NAME_RE = re.compile(r"\Aclasses\d*\.dex\Z", re.ASCII)
_VALID_PACKAGE_PREFIX_RE = re.compile(
    r"\A[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){0,15}\Z",
    re.ASCII,
)
_SIG_EXTS_UPPER: frozenset[str] = frozenset({".RSA", ".DSA", ".EC"})
_MISSING = object()

_CONVENTIONAL_ALIASES: frozenset[str] = frozenset(
    {"CERT", "ANDROID", "PLATFORM", "TESTKEY", "MEDIA", "SHARED", "SIGNAPK", "RELEASE", "UPLOAD"}
)

_RELEASE_DICTIONARY_ALIASES: frozenset[str] = frozenset(
    {
        "PRODUCTION",
        "KEYSTORE",
        "RELEASEKEY",
        "SIGNATURE",
        "PUBLISHER",
        "OFFICIAL",
        "ENTERPRISE",
        "COMMERCIAL",
        "DISTRIBUTION",
        "APPLICATION",
        "CERTIFICATE",
        "SIGNINGKEY",
        "DEVELOPER",
        "ANDROIDKEY",
        "APPSTORE",
        "PLAYSTORE",
        "MARKETPLACE",
        "STANDARD",
    }
)

_GENERIC_PKG_SEGMENTS: frozenset[str] = frozenset(
    {"com", "cn", "org", "net", "io", "co", "app", "www", "android", "mobi"}
)

_COMMERCIAL_STACKS: dict[str, tuple[str, ...]] = {
    "react_native": ("libhermes", "libjsi", "libfbjni", "libreactnativejni"),
    "flutter": ("libflutter",),
    "opencv": ("libopencv",),
    "cardio": ("libcardiodecider", "libcardiorecognizer"),
    "sqlcipher": ("libsqlcipher",),
}

OFFICIAL_DIFF_DISCLAIMER: str = (
    "仅基于静态ZIP目录与有界包前缀树统计供隔离正版宿主资产参考；"
    "未持官方同版本母包逐文件差分，不断言任何改动或植入内容。"
)

FORBIDDEN_ASSERTIVE_TERMS: tuple[str, ...] = (
    "确认植入",
    "确证植入",
    "植入了",
    "恶意注入模块",
    "confirmed_implant",
    "implanted_payload",
    "后门",
)
_ASCII_FORBIDDEN_SUBSTRS: tuple[str, str] = ("confirmed_implant", "implanted_payload")
_FORBIDDEN_TERM_RE = re.compile(
    "|".join(re.escape(term) for term in FORBIDDEN_ASSERTIVE_TERMS),
    re.IGNORECASE,
)

FEATURE_SPECS: tuple[tuple[str, int, int], ...] = (
    ("has_random_alias", 0, 1),                   # 0
    ("has_short_alias", 0, 1),                    # 1
    ("has_conventional_alias", 0, 1),             # 2
    ("has_package_brand_alias", 0, 1),            # 3
    ("multi_sig_files", 0, 1),                    # 4
    ("has_debug_cert", 0, 1),                     # 5
    ("v1_sig_present", 0, 1),                     # 6
    ("v2_v3_only", 0, 1),                         # 7
    ("has_corpus_content_twin_diff_cert", 0, 1),  # 8
    ("commercial_family_count", 0, 5),            # 9
    ("is_rich_stack", 0, 1),                      # 10
    ("is_thin_stack", 0, 1),                      # 11
    ("so_count_bucket", 0, 10),                   # 12
    ("dex_count_capped", 0, 10),                  # 13
    ("dex_total_mb_capped", 0, 50),               # 14
    ("is_hardened", 0, 1),                        # 15
    ("is_dex_blind", 0, 1),                       # 16
    ("random_alias_and_rich_stack", 0, 1),        # 17
    ("short_alias_thin_clean", 0, 1),             # 18
    ("prefix_host_brand_present", 0, 1),          # 19
    ("prefix_known_sdk_present", 0, 1),           # 20
    ("prefix_divergent_count_capped", 0, 10),     # 21
    ("prefix_divergent_ratio_pct", 0, 100),       # 22
    ("prefix_obfuscated_divergent_count", 0, 10), # 23
    ("prefix_bridge_divergent_count", 0, 10),     # 24
    ("rich_stack_prefix_anomaly", 0, 1),          # 25
    ("evidence_incomplete", 0, 1),                # 26
    ("has_non_dict_random_alias", 0, 1),          # 27
    ("has_dict_release_alias", 0, 1),             # 28
    ("partial_or_incomplete_dex", 0, 1),          # 29
)

FEATURE_NAMES: tuple[str, ...] = tuple(name for name, _, _ in FEATURE_SPECS)
FEATURE_INDEX: dict[str, int] = {name: idx for idx, name in enumerate(FEATURE_NAMES)}

PREFIX_FEATURE_SPECS: tuple[tuple[str, int, int], ...] = (
    ("matches_manifest_brand", 0, 1),
    ("matches_known_sdk", 0, 1),
    ("is_obfuscated_short", 0, 1),
    ("has_native_bridge_hint", 0, 1),
    ("is_non_brand_non_sdk", 0, 1),
    ("depth_bucket", 0, 6),
    ("class_share_pct", 0, 100),
    ("small_class_non_brand", 0, 1),
)
PREFIX_FEATURE_NAMES: tuple[str, ...] = tuple(name for name, _, _ in PREFIX_FEATURE_SPECS)


class PolicyIntegrityError(ValueError):
    """Raised when a policy artifact fails canonical JSON, schema, or SHA-256 verification."""


def _check_depth(value: object, path: str = "$", depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise PolicyIntegrityError(f"json_depth_exceeded at {path}")
    if isinstance(value, list | tuple):
        for item in value:
            _check_depth(item, f"{path}[]", depth + 1)
    elif isinstance(value, Mapping):
        for item in value.values():
            _check_depth(item, f"{path}.*", depth + 1)


def _assert_no_forbidden_terms(value: object, path: str = "$", depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise PolicyIntegrityError(f"json_depth_exceeded at {path}")
    if isinstance(value, str):
        match = _FORBIDDEN_TERM_RE.search(value)
        if match is not None:
            raise PolicyIntegrityError(f"forbidden_assertive_term {match.group(0)!r} at {path}")
        return
    if isinstance(value, list | tuple):
        for idx, item in enumerate(value):
            _assert_no_forbidden_terms(item, f"{path}[{idx}]", depth + 1)
        return
    if isinstance(value, Mapping):
        for key, item in value.items():
            _assert_no_forbidden_terms(key, f"{path}.<key>", depth + 1)
            _assert_no_forbidden_terms(item, f"{path}.{key}", depth + 1)


def _sanitize_nfc_string(raw: object, max_len: int = 256) -> str:
    if not isinstance(raw, str) or not raw:
        return ""
    cap_raw = max_len * 2
    if len(raw) > cap_raw:
        raw = raw[:cap_raw]
    if raw.isascii():
        cleaned = _ASCII_CTRL_RE.sub("", raw).strip()
        return cleaned[:max_len] if len(cleaned) > max_len else cleaned
    nfc = unicodedata.normalize("NFC", raw)
    if nfc.isprintable():
        cleaned = nfc.strip()
    else:
        cleaned = "".join(
            ch for ch in nfc if unicodedata.category(ch) not in _FORBIDDEN_UNICODE_CATEGORIES
        ).strip()
    if len(cleaned) > max_len:
        cleaned = unicodedata.normalize("NFC", cleaned[:max_len])
    return cleaned


def _package_tokens(package_name: str) -> set[str]:
    return {
        seg.lower()
        for seg in (package_name or "").split(".")
        if len(seg) >= 3 and seg.lower() not in _GENERIC_PKG_SEGMENTS
    }


def classify_sig_alias(alias: str, package_name: str) -> str:
    """Classify v1 signature block alias with exact parity to repack_identity."""
    if alias.upper() in _CONVENTIONAL_ALIASES:
        return "conventional"
    low = alias.lower()
    for token in _package_tokens(package_name):
        if low == token:
            return "package-brand"
        if len(low) >= 4 and len(token) >= 4 and (low in token or token in low):
            return "package-brand"
    if len(alias) >= _RANDOM_ALIAS_MIN_LEN and alias.isalpha() and alias.isupper() and alias.isascii():
        return "random-like"
    if (
        2 <= len(alias) <= _SHORT_ALIAS_MAX_LEN
        and "A" <= alias[0] <= "Z"
        and alias.isalnum()
        and alias.isupper()
        and alias.isascii()
    ):
        return "short-alias"
    return "neutral"


def profile_stack(so_basenames: Iterable[str]) -> dict[str, list[str]]:
    """Identify commercial SDK families from .so basenames with parity to repack_identity."""
    bases = sorted(
        {
            (b[:256] if len(b) > 256 else b).lower()
            for b in so_basenames
            if isinstance(b, str) and b
        }
    )
    hits: dict[str, list[str]] = {}
    for family, stems in _COMMERCIAL_STACKS.items():
        matched = [b for b in bases if any(b.startswith(stem) for stem in stems)]
        if matched:
            hits[family] = matched
    return hits


@dataclass(frozen=True)
class PrefixScorerConfig:
    weights_bp: tuple[int, ...]
    bias_bp: int
    sigmoid_lut_ppm: tuple[int, ...]
    lut_value_scale: int
    lut_min_bp: int
    lut_max_bp: int
    lut_step_bp: int
    prefix_review_threshold_bp: int
    max_prefix_entries: int


@dataclass(frozen=True)
class RepackIsolationPolicy:
    policy_id: str
    schema_version: str
    scale: int
    artifact_sha256: str
    feature_names: tuple[str, ...]
    weights_repack_bp: tuple[int, ...]
    weights_self_built_bp: tuple[int, ...]
    weights_unknown_bp: tuple[int, ...]
    bias_repack_bp: int
    bias_self_built_bp: int
    bias_unknown_bp: int
    min_repack_margin_bp: int
    min_repack_score_bp: int
    min_self_built_margin_bp: int
    min_self_built_score_bp: int
    rich_stack_min_families: int
    thin_stack_max_families: int
    prefix_scorer: PrefixScorerConfig
    official_diff_disclaimer: str


def _require_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyIntegrityError(f"int_required for {name}")
    if not INT64_MIN <= value <= INT64_MAX:
        raise PolicyIntegrityError(f"int64_range_exceeded for {name}")
    return value


def _require_int_vector(value: object, expected_len: int, name: str) -> tuple[int, ...]:
    if not isinstance(value, list) or len(value) != expected_len:
        raise PolicyIntegrityError(f"vector_length_mismatch for {name}")
    return tuple(_require_int(item, f"{name}[{i}]") for i, item in enumerate(value))


def _check_linear_int64_safety(
    weights: tuple[int, ...],
    bias: int,
    specs: tuple[tuple[str, int, int], ...],
    label: str,
) -> None:
    worst_abs_dot = sum(abs(w) * max(abs(lo), abs(hi)) for w, (_, lo, hi) in zip(weights, specs))
    if worst_abs_dot + abs(bias) > SAFE_INT64_ACC_LIMIT:
        raise PolicyIntegrityError(f"int64_overflow_risk for {label}")


def validate_policy_dict(raw: Mapping[str, Any]) -> RepackIsolationPolicy:
    """Validate strict policy schema, canonical SHA-256 digest, int64 safety, and wording."""
    if not isinstance(raw, Mapping):
        raise PolicyIntegrityError("policy_must_be_mapping")
    try:
        _check_depth(raw, "$", 0)
        _assert_no_forbidden_terms(raw, "$", 0)
        canonical_json_v1(raw)
    except PolicyIntegrityError:
        raise
    except CanonicalCodecError as exc:
        raise PolicyIntegrityError(f"{exc.code} at {exc.field_path}") from exc
    except RecursionError as exc:
        raise PolicyIntegrityError("json_depth_exceeded") from exc

    artifact_sha = raw.get("artifact_sha256")
    if not isinstance(artifact_sha, str) or _HEX64_RE.fullmatch(artifact_sha) is None:
        raise PolicyIntegrityError("invalid_artifact_sha256")
    body_without_sha = {k: v for k, v in raw.items() if k != "artifact_sha256"}
    try:
        expected_sha = hashlib.sha256(canonical_json_v1(body_without_sha)).hexdigest()
    except CanonicalCodecError as exc:
        raise PolicyIntegrityError(f"{exc.code} at {exc.field_path}") from exc
    if not hmac.compare_digest(artifact_sha, expected_sha):
        raise PolicyIntegrityError("artifact_sha256_mismatch")

    policy_id = raw.get("policy_id")
    schema_version = raw.get("schema_version")
    if not isinstance(policy_id, str) or not policy_id:
        raise PolicyIntegrityError("invalid_policy_id")
    if schema_version != "1.0":
        raise PolicyIntegrityError("unsupported_schema_version")

    scale = _require_int(raw.get("scale"), "scale")
    if scale != SCORE_SCALE:
        raise PolicyIntegrityError("unexpected_scale")

    if raw.get("verdict_classes") != list(VERDICT_CLASSES):
        raise PolicyIntegrityError("verdict_classes_mismatch")

    feature_specs_raw = raw.get("feature_specs")
    if not isinstance(feature_specs_raw, list) or len(feature_specs_raw) != len(FEATURE_SPECS):
        raise PolicyIntegrityError("feature_specs_length_mismatch")
    for idx, (exp_name, exp_min, exp_max) in enumerate(FEATURE_SPECS):
        spec = feature_specs_raw[idx]
        if not isinstance(spec, Mapping):
            raise PolicyIntegrityError(f"feature_spec_invalid[{idx}]")
        if (
            spec.get("name") != exp_name
            or _require_int(spec.get("min_val"), f"feature_specs[{idx}].min_val") != exp_min
            or _require_int(spec.get("max_val"), f"feature_specs[{idx}].max_val") != exp_max
        ):
            raise PolicyIntegrityError(f"feature_spec_mismatch[{idx}]")

    vm = raw.get("verdict_model")
    if not isinstance(vm, Mapping):
        raise PolicyIntegrityError("missing_verdict_model")
    weights_map = vm.get("weights_bp")
    biases_map = vm.get("biases_bp")
    if not isinstance(weights_map, Mapping) or not isinstance(biases_map, Mapping):
        raise PolicyIntegrityError("invalid_verdict_model_tables")

    dim = len(FEATURE_SPECS)
    w_repack = _require_int_vector(weights_map.get(VERDICT_REPACK_SUSPECTED), dim, "weights.repack")
    w_self = _require_int_vector(weights_map.get(VERDICT_SELF_BUILT), dim, "weights.self_built")
    w_unk = _require_int_vector(weights_map.get(VERDICT_UNKNOWN), dim, "weights.unknown")
    b_repack = _require_int(biases_map.get(VERDICT_REPACK_SUSPECTED), "biases.repack")
    b_self = _require_int(biases_map.get(VERDICT_SELF_BUILT), "biases.self_built")
    b_unk = _require_int(biases_map.get(VERDICT_UNKNOWN), "biases.unknown")

    _check_linear_int64_safety(w_repack, b_repack, FEATURE_SPECS, "verdict.repack")
    _check_linear_int64_safety(w_self, b_self, FEATURE_SPECS, "verdict.self_built")
    _check_linear_int64_safety(w_unk, b_unk, FEATURE_SPECS, "verdict.unknown")

    thresholds = raw.get("decision_thresholds")
    if not isinstance(thresholds, Mapping):
        raise PolicyIntegrityError("missing_decision_thresholds")
    min_repack_margin_bp = _require_int(
        thresholds.get("min_repack_margin_bp"), "min_repack_margin_bp"
    )
    min_repack_score_bp = _require_int(
        thresholds.get("min_repack_score_bp"), "min_repack_score_bp"
    )
    min_self_built_margin_bp = _require_int(
        thresholds.get("min_self_built_margin_bp"), "min_self_built_margin_bp"
    )
    min_self_built_score_bp = _require_int(
        thresholds.get("min_self_built_score_bp"), "min_self_built_score_bp"
    )
    rich_min = _require_int(thresholds.get("rich_stack_min_families"), "rich_stack_min_families")
    thin_max = _require_int(thresholds.get("thin_stack_max_families"), "thin_stack_max_families")
    if min_repack_margin_bp < 1 or min_self_built_margin_bp < 1:
        raise PolicyIntegrityError("margins_must_be_positive")
    if rich_min < 2 or thin_max < 0 or thin_max >= rich_min:
        raise PolicyIntegrityError("invalid_stack_family_thresholds")

    ps_raw = raw.get("prefix_scorer")
    if not isinstance(ps_raw, Mapping):
        raise PolicyIntegrityError("missing_prefix_scorer")
    ps_specs = ps_raw.get("feature_specs")
    if not isinstance(ps_specs, list) or len(ps_specs) != len(PREFIX_FEATURE_SPECS):
        raise PolicyIntegrityError("prefix_feature_specs_mismatch")
    for idx, (exp_name, exp_min, exp_max) in enumerate(PREFIX_FEATURE_SPECS):
        spec = ps_specs[idx]
        if not isinstance(spec, Mapping):
            raise PolicyIntegrityError(f"prefix_feature_spec_invalid[{idx}]")
        if (
            spec.get("name") != exp_name
            or _require_int(spec.get("min_val"), f"prefix_specs[{idx}].min_val") != exp_min
            or _require_int(spec.get("max_val"), f"prefix_specs[{idx}].max_val") != exp_max
        ):
            raise PolicyIntegrityError(f"prefix_feature_spec_mismatch[{idx}]")

    p_weights = _require_int_vector(
        ps_raw.get("weights_bp"), len(PREFIX_FEATURE_SPECS), "prefix.weights_bp"
    )
    p_bias = _require_int(ps_raw.get("bias_bp"), "prefix.bias_bp")
    _check_linear_int64_safety(p_weights, p_bias, PREFIX_FEATURE_SPECS, "prefix_scorer")

    lut_value_scale = _require_int(ps_raw.get("lut_value_scale"), "prefix.lut_value_scale")
    if lut_value_scale != LUT_VALUE_SCALE:
        raise PolicyIntegrityError("unexpected_lut_value_scale")

    lut_min_bp = _require_int(ps_raw.get("lut_min_bp"), "prefix.lut_min_bp")
    lut_max_bp = _require_int(ps_raw.get("lut_max_bp"), "prefix.lut_max_bp")
    lut_step_bp = _require_int(ps_raw.get("lut_step_bp"), "prefix.lut_step_bp")
    if (
        lut_step_bp <= 0
        or lut_max_bp <= lut_min_bp
        or (lut_max_bp - lut_min_bp) % lut_step_bp != 0
    ):
        raise PolicyIntegrityError("invalid_sigmoid_lut_grid")
    if (
        abs(lut_min_bp) > SAFE_INT64_ACC_LIMIT
        or abs(lut_max_bp) > SAFE_INT64_ACC_LIMIT
        or (lut_max_bp - lut_min_bp) > SAFE_INT64_ACC_LIMIT
        or lut_value_scale * lut_step_bp > SAFE_INT64_ACC_LIMIT
    ):
        raise PolicyIntegrityError("int64_overflow_risk for prefix.lut_grid")

    expected_lut_len = ((lut_max_bp - lut_min_bp) // lut_step_bp) + 1
    if expected_lut_len > MAX_LUT_ENTRIES:
        raise PolicyIntegrityError("lut_too_large")
    lut_ppm = _require_int_vector(ps_raw.get("sigmoid_lut_ppm"), expected_lut_len, "prefix.lut")
    for i, val in enumerate(lut_ppm):
        if not 0 <= val <= lut_value_scale:
            raise PolicyIntegrityError(f"lut_value_out_of_range[{i}]")
        if i > 0 and val < lut_ppm[i - 1]:
            raise PolicyIntegrityError("lut_must_be_monotonic_non_decreasing")

    review_thr = _require_int(
        ps_raw.get("prefix_review_threshold_bp"), "prefix.prefix_review_threshold_bp"
    )
    if not 0 <= review_thr <= SCORE_SCALE:
        raise PolicyIntegrityError("prefix_review_threshold_out_of_range")
    max_entries = _require_int(ps_raw.get("max_prefix_entries"), "prefix.max_prefix_entries")
    if not 1 <= max_entries <= MAX_PREFIX_ENTRIES:
        raise PolicyIntegrityError("max_prefix_entries_out_of_range")

    disclaimer = raw.get("official_diff_disclaimer")
    if not isinstance(disclaimer, str) or disclaimer != OFFICIAL_DIFF_DISCLAIMER:
        raise PolicyIntegrityError("official_diff_disclaimer_mismatch")

    return RepackIsolationPolicy(
        policy_id=policy_id,
        schema_version=schema_version,
        scale=scale,
        artifact_sha256=artifact_sha,
        feature_names=FEATURE_NAMES,
        weights_repack_bp=w_repack,
        weights_self_built_bp=w_self,
        weights_unknown_bp=w_unk,
        bias_repack_bp=b_repack,
        bias_self_built_bp=b_self,
        bias_unknown_bp=b_unk,
        min_repack_margin_bp=min_repack_margin_bp,
        min_repack_score_bp=min_repack_score_bp,
        min_self_built_margin_bp=min_self_built_margin_bp,
        min_self_built_score_bp=min_self_built_score_bp,
        rich_stack_min_families=rich_min,
        thin_stack_max_families=thin_max,
        prefix_scorer=PrefixScorerConfig(
            weights_bp=p_weights,
            bias_bp=p_bias,
            sigmoid_lut_ppm=lut_ppm,
            lut_value_scale=lut_value_scale,
            lut_min_bp=lut_min_bp,
            lut_max_bp=lut_max_bp,
            lut_step_bp=lut_step_bp,
            prefix_review_threshold_bp=review_thr,
            max_prefix_entries=max_entries,
        ),
        official_diff_disclaimer=disclaimer,
    )


def load_policy_bytes(raw_bytes: bytes) -> RepackIsolationPolicy:
    """Load and cryptographically verify canonical policy JSON bytes."""
    if len(raw_bytes) > MAX_POLICY_BYTES:
        raise PolicyIntegrityError("policy_too_large")
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PolicyIntegrityError("invalid_utf8") from exc
    try:
        parsed = parse_json_v1(raw_text)
    except CanonicalCodecError as exc:
        raise PolicyIntegrityError(f"{exc.code} at {exc.field_path}") from exc
    _check_depth(parsed, "$", 0)
    if not isinstance(parsed, Mapping):
        raise PolicyIntegrityError("policy_root_must_be_object")
    if canonical_json_v1(parsed) != raw_bytes:
        raise PolicyIntegrityError("non_canonical_policy_bytes")
    return validate_policy_dict(parsed)


def load_policy(path: str | Path) -> RepackIsolationPolicy:
    """Load and cryptographically verify a canonical repack_isolation_policy.v1.json file."""
    file_path = Path(path)
    if "\x00" in str(file_path):
        raise PolicyIntegrityError("policy_read_failed")
    try:
        with file_path.open("rb") as fh:
            raw_bytes = fh.read(MAX_POLICY_BYTES + 1)
    except (OSError, ValueError) as exc:
        raise PolicyIntegrityError("policy_read_failed") from exc
    return load_policy_bytes(raw_bytes)


@functools.lru_cache(maxsize=1)
def load_default_policy() -> RepackIsolationPolicy:
    """Load and cryptographically verify the packaged RD8 policy JSON."""
    try:
        resource = importlib.resources.files("fxapk") / "rules" / DEFAULT_POLICY_FILENAME
        raw_bytes = resource.read_bytes()
    except (FileNotFoundError, OSError, ModuleNotFoundError) as exc:
        raise PolicyIntegrityError("default_policy_unreadable") from exc
    return load_policy_bytes(raw_bytes)


class NormalizedPrefixEntry(NamedTuple):
    prefix: str
    class_count: int
    depth: int
    matches_manifest_brand: bool
    matches_known_sdk: bool
    is_obfuscated_short: bool
    has_native_bridge_hint: bool
    classification_complete: bool = True


@dataclass(frozen=True, slots=True)
class ExtractedMetadataFeatures:
    vector: tuple[int, ...]
    normalized_prefixes: tuple[NormalizedPrefixEntry, ...]
    dex_visibility: str
    is_hardened: bool
    is_dex_blind: bool
    partial_or_incomplete_dex: bool
    debug_cert_blocked: bool
    evidence_incomplete: bool
    evidence_coverage_gaps: tuple[str, ...]
    prefix_tree_available: bool
    prefix_tree_truncated: bool
    prefix_isolation_status: str
    commercial_families: tuple[str, ...]
    versioned_api_count: int
    cert_count: int
    redacted_prefix_count: int


def _is_valid_seq(obj: object) -> TypeGuard[Sequence[Any]]:
    return isinstance(obj, Sequence) and not isinstance(obj, str | bytes)


def _safe_nonneg_int(val: object, cap: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return 0
    return cap if val > cap else val


def _is_valid_cert_count(val: object) -> TypeGuard[int]:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 1


def _add_gap(gaps: list[str], gap: str) -> None:
    if gap not in gaps:
        gaps.append(gap)


def compute_content_profile_sha256(
    dex_declared_sizes: Sequence[int],
    so_basenames: Iterable[str],
) -> str:
    """Compute canonical SHA-256 of an APK's static content profile (DEX sizes + .so basenames)."""
    clean_dex = sorted(
        min(int(s), MAX_SINGLE_DEX_BYTES)
        for s in dex_declared_sizes
        if isinstance(s, int) and not isinstance(s, bool) and s >= 0
    )
    clean_so = sorted({b.lower() for b in so_basenames if isinstance(b, str) and b})
    try:
        payload = canonical_json_v1({"dex_sizes": clean_dex, "so_names": clean_so})
    except CanonicalCodecError as exc:
        raise PolicyIntegrityError(f"{exc.code} at {exc.field_path}") from exc
    return hashlib.sha256(payload).hexdigest()


def _validate_corpus_twin_provenance(
    raw_twin: object,
    sample_sha256: str | None = None,
    *,
    expected_content_profile_sha256: str | None = None,
    observed_cert_sha256s: Sequence[str] | None = None,
) -> bool:
    """Require paired sample, cert, and content-profile hashes before trusting a corpus twin."""
    if not isinstance(raw_twin, Mapping):
        return False
    if not isinstance(sample_sha256, str) or _HEX64_RE.fullmatch(sample_sha256) is None:
        return False
    if (
        not isinstance(expected_content_profile_sha256, str)
        or _HEX64_RE.fullmatch(expected_content_profile_sha256) is None
    ):
        return False

    cur_sha = raw_twin.get("current_sample_sha256")
    twin_sha = raw_twin.get("twin_sample_sha256")
    cur_cert = raw_twin.get("current_cert_sha256")
    twin_cert = raw_twin.get("twin_cert_sha256")
    profile_sha = raw_twin.get("content_profile_sha256")
    twin_prof = raw_twin.get("twin_content_profile_sha256")

    for digest in (cur_sha, twin_sha, cur_cert, twin_cert, profile_sha, twin_prof):
        if not isinstance(digest, str) or _HEX64_RE.fullmatch(digest) is None:
            return False

    assert isinstance(cur_sha, str) and isinstance(twin_sha, str)
    assert isinstance(cur_cert, str) and isinstance(twin_cert, str)
    assert isinstance(profile_sha, str) and isinstance(twin_prof, str)

    if not hmac.compare_digest(cur_sha, sample_sha256):
        return False
    if hmac.compare_digest(twin_sha, cur_sha):
        return False
    if hmac.compare_digest(twin_cert, cur_cert):
        return False
    if not hmac.compare_digest(profile_sha, expected_content_profile_sha256):
        return False
    if not hmac.compare_digest(twin_prof, profile_sha):
        return False

    if not _is_valid_seq(observed_cert_sha256s) or not observed_cert_sha256s:
        return False
    valid_obs = [
        c.strip().lower()
        for c in observed_cert_sha256s[:64]
        if isinstance(c, str) and _HEX64_RE.fullmatch(c.strip().lower()) is not None
    ]
    if not valid_obs:
        return False
    if not any(hmac.compare_digest(cur_cert, c) for c in valid_obs):
        return False
    if any(hmac.compare_digest(twin_cert, c) for c in valid_obs):
        return False

    return (
        raw_twin.get("dex_size_match") is True
        and raw_twin.get("so_list_match") is True
        and raw_twin.get("diff_cert_sha256") is True
    )


def build_metadata_from_context(
    ctx: Any,
    *,
    package_name: str | None = None,
    certificates: Sequence[Any] | None = None,
    signing_schemes: Sequence[str] | None = None,
    dex_visibility: str | None = None,
    is_hardened: bool | None = None,
    package_prefix_tree: Sequence[Mapping[str, Any]] | None = None,
    corpus_content_twin: Mapping[str, Any] | None = None,
    sample_sha256: str | None = None,
) -> dict[str, Any]:
    """Zero-inflation adapter reading central-directory context APIs + pre-extracted evidence."""
    pkg_str = package_name if isinstance(package_name, str) else ""

    resolved_sample_sha: str | None = None
    if isinstance(sample_sha256, str) and sample_sha256:
        resolved_sample_sha = sample_sha256
    else:
        ctx_dict = getattr(ctx, "__dict__", None)
        if isinstance(ctx_dict, Mapping):
            raw_ctx_sha = ctx_dict.get("sample_sha256")
            if isinstance(raw_ctx_sha, str) and raw_ctx_sha:
                resolved_sample_sha = raw_ctx_sha

    files: list[str] = []
    files_ok = False
    try:
        list_files_fn = getattr(ctx, "list_files", None)
        if callable(list_files_fn):
            raw_files = list_files_fn()
            if isinstance(raw_files, Iterable) and not isinstance(raw_files, str | bytes):
                files = [p for p in raw_files if isinstance(p, str)]
                files_ok = True
    except Exception:
        logger.debug("[rd8] ctx.list_files() failed", exc_info=True)
        files_ok = False

    sig_files: list[str] | None = None
    dex_count_observed = 0
    dex_sizes: list[int] = []
    so_set: set[str] = set()
    if files_ok:
        sig_list: list[str] = []
        decl_fn = getattr(ctx, "declared_size", None)
        for path in files:
            norm = path.replace("\\", "/")
            if _SIG_FILE_RE.fullmatch(norm) is not None:
                sig_list.append(norm)
            elif _DEX_NAME_RE.fullmatch(norm) is not None:
                dex_count_observed += 1
                if callable(decl_fn):
                    try:
                        sz = decl_fn(path)
                    except Exception:
                        logger.debug("[rd8] declared_size(%r) failed", path, exc_info=True)
                        sz = None
                    if isinstance(sz, int) and not isinstance(sz, bool) and sz >= 0:
                        dex_sizes.append(min(sz, MAX_SINGLE_DEX_BYTES))
            elif norm.lower().endswith(".so"):
                base = norm.rsplit("/", 1)[-1]
                if base:
                    so_set.add(base)
        sig_list.sort()
        sig_files = sig_list

    native_fn = getattr(ctx, "native_libs", None)
    native_ok = False
    if callable(native_fn):
        try:
            raw_libs = native_fn()
            if isinstance(raw_libs, Iterable) and not isinstance(raw_libs, str | bytes):
                for path in raw_libs:
                    if isinstance(path, str):
                        base = path.replace("\\", "/").rsplit("/", 1)[-1]
                        if base.lower().endswith(".so"):
                            so_set.add(base)
                native_ok = True
        except Exception:
            logger.debug("[rd8] ctx.native_libs() failed", exc_info=True)
            native_ok = False

    so_basenames: list[str] | None = sorted(so_set) if (files_ok or native_ok) else None

    debug_cert_val: bool | None = None
    cert_count = 0
    cert_sha256s: list[str] = []
    observed_schemes: set[str] = set()
    if _is_valid_seq(signing_schemes):
        for s in signing_schemes or ():
            if isinstance(s, str) and s:
                observed_schemes.add(s.strip().lower())

    if _is_valid_seq(certificates):
        cert_list = list(certificates or ())
        cert_count = len(cert_list)
        if cert_list:
            flags: list[object] = []
            for cert in cert_list:
                if isinstance(cert, Mapping):
                    flags.append(cert.get("is_debug"))
                    raw_csha = cert.get("sha256")
                    raw_cschemes = cert.get("schemes") or cert.get("signature_schemes")
                else:
                    flags.append(getattr(cert, "is_debug", None))
                    raw_csha = getattr(cert, "sha256", None)
                    raw_cschemes = getattr(cert, "schemes", None) or getattr(
                        cert, "signature_schemes", None
                    )
                if isinstance(raw_csha, str):
                    csha = raw_csha.strip().lower()
                    if _HEX64_RE.fullmatch(csha) is not None:
                        cert_sha256s.append(csha)
                if _is_valid_seq(raw_cschemes):
                    for s in raw_cschemes:  # type: ignore[union-attr]
                        if isinstance(s, str) and s:
                            observed_schemes.add(s.strip().lower())
            if all(isinstance(flag, bool) for flag in flags):
                debug_cert_val = any(flag is True for flag in flags)

    has_v1_files = bool(sig_files) if sig_files is not None else False
    v1_sig_present = has_v1_files or ("v1" in observed_schemes)
    has_v2_or_v3 = ("v2" in observed_schemes) or ("v3" in observed_schemes)
    v2_v3_only = bool(cert_count >= 1 and sig_files == [] and not v1_sig_present and has_v2_or_v3)

    out_prefixes: list[Any] | None
    prefix_truncated = False
    if package_prefix_tree is None or not _is_valid_seq(package_prefix_tree):
        out_prefixes = None
    else:
        prefix_truncated = len(package_prefix_tree) > MAX_RAW_PREFIX_SCAN
        out_prefixes = [
            dict(item) if isinstance(item, Mapping) else item
            for item in package_prefix_tree[:MAX_RAW_PREFIX_SCAN]
        ]

    out: dict[str, Any] = {
        "package_name": pkg_str,
        "sig_files": sig_files,
        "cert_count": cert_count,
        "cert_sha256s": cert_sha256s[:8],
        "has_debug_cert": debug_cert_val,
        "v1_sig_present": v1_sig_present,
        "v2_v3_only": v2_v3_only,
        "dex_count": dex_count_observed,
        "dex_declared_sizes": dex_sizes[:MAX_DEX_ENTRIES_INSPECT],
        "so_basenames": so_basenames,
        "is_hardened": is_hardened,
        "dex_visibility": dex_visibility,
        "package_prefix_tree": out_prefixes,
    }
    if prefix_truncated:
        out["package_prefix_tree_truncated"] = True
    if resolved_sample_sha is not None:
        out["sample_sha256"] = resolved_sample_sha

    if corpus_content_twin is not None:
        expected_prof: str | None = None
        if dex_sizes or so_basenames:
            try:
                expected_prof = compute_content_profile_sha256(dex_sizes, so_basenames or ())
            except PolicyIntegrityError:
                expected_prof = None
        out["corpus_content_twin"] = dict(corpus_content_twin)
        out["has_corpus_content_twin_diff_cert"] = (
            expected_prof is not None
            and _validate_corpus_twin_provenance(
                corpus_content_twin,
                resolved_sample_sha,
                expected_content_profile_sha256=expected_prof,
                observed_cert_sha256s=cert_sha256s or None,
            )
        )
    else:
        out["has_corpus_content_twin_diff_cert"] = False
    return out


def _is_valid_so_unicode(name: str) -> bool:
    if name.isascii():
        return _ASCII_CTRL_RE.search(name) is None
    if not unicodedata.is_normalized("NFC", name):
        return False
    if name.isprintable():
        return True
    return not any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES for ch in set(name))


def _validate_so_sequence(raw_so: object) -> tuple[set[str], bool, bool, bool]:
    """Validate bounded .so basenames without slicing. Returns (lower_set, trunc, overlen, bad)."""
    if not _is_valid_seq(raw_so):
        return set(), False, False, True
    truncated = len(raw_so) > MAX_SO_INSPECT
    lower_set: set[str] = set()
    overlength = False
    malformed = False
    for item in raw_so[:MAX_SO_INSPECT]:
        if not isinstance(item, str) or not item:
            malformed = True
            continue
        if len(item) > 256:
            overlength = True
            continue
        if "/" in item or "\\" in item or not _is_valid_so_unicode(item):
            malformed = True
            continue
        low = item.lower()
        if not low.isascii() and not _is_valid_so_unicode(low):
            malformed = True
            continue
        if len(low) < 4 or not low.endswith(".so"):
            malformed = True
            continue
        lower_set.add(low)
    return lower_set, truncated, overlength, malformed


def _parse_sig_path_alias(path: object) -> tuple[str | None, str | None, bool, bool]:
    """Parse a single META-INF signature block path without slicing."""
    if not isinstance(path, str):
        return None, None, False, True
    if len(path) > 512:
        return None, None, True, False
    norm_path = path.replace("\\", "/") if "\\" in path else path
    if len(norm_path) < 13:
        return None, None, False, True
    head = norm_path[:9]
    if head != "META-INF/" and not (head.isascii() and head.upper() == "META-INF/"):
        return None, None, False, True
    tail = norm_path[9:]
    if "/" in tail:
        return None, None, False, True
    dot = tail.rfind(".")
    if dot <= 0:
        return None, None, False, True
    ext = tail[dot:]
    if not ext.isascii() or ext.upper() not in _SIG_EXTS_UPPER:
        return None, None, False, True
    alias = tail[:dot]
    if not alias or _ASCII_CTRL_RE.search(alias) is not None:
        return None, None, False, True
    return norm_path, alias, False, False


def _validate_sig_sequence(
    raw_sig: object,
) -> tuple[list[tuple[str, str]] | None, int, bool, bool, bool]:
    """Validate bounded signature entries. Returns ([(norm_path, alias)], raw_len, trunc, overlen, bad)."""
    if not _is_valid_seq(raw_sig):
        return None, 0, False, False, False
    raw_len = len(raw_sig)
    truncated = raw_len > MAX_SIG_FILES
    parsed: list[tuple[str, str]] = []
    overlength = False
    malformed = False
    for path in raw_sig[:MAX_SIG_FILES]:
        norm, alias, is_overlen, is_bad = _parse_sig_path_alias(path)
        if is_overlen:
            overlength = True
            continue
        if is_bad or alias is None or norm is None:
            malformed = True
            continue
        parsed.append((norm, alias))
    return parsed, raw_len, truncated, overlength, malformed


def _normalize_prefix_tree(
    raw_tree: object, max_entries: int = MAX_PREFIX_ENTRIES
) -> tuple[tuple[NormalizedPrefixEntry, ...], int, bool, bool, bool]:
    """Normalize package prefix tree without slicing overlength identifiers."""
    if not _is_valid_seq(raw_tree):
        return (), 0, False, False, False
    scan_truncated = len(raw_tree) > MAX_RAW_PREFIX_SCAN
    merged: dict[str, NormalizedPrefixEntry] = {}
    redacted_count = 0
    has_malformed = False
    has_incomplete_cls = False

    for item in raw_tree[:MAX_RAW_PREFIX_SCAN]:
        if not isinstance(item, Mapping):
            has_malformed = True
            continue
        raw_p = item.get("prefix")
        if (
            not isinstance(raw_p, str)
            or not (0 < len(raw_p) <= 160)
            or _VALID_PACKAGE_PREFIX_RE.fullmatch(raw_p) is None
        ):
            has_malformed = True
            continue
        low_p = raw_p.lower()
        if any(term in low_p for term in _ASCII_FORBIDDEN_SUBSTRS):
            tag = hashlib.sha256(raw_p.encode("utf-8")).hexdigest()[:12]
            prefix = f"redacted.prefix_{tag}"
            redacted_count += 1
        else:
            prefix = raw_p

        cls_count = _safe_nonneg_int(item.get("class_count"), 1_000_000)
        depth = _safe_nonneg_int(item.get("depth"), 32)
        raw_brand = item.get("matches_manifest_brand")
        raw_sdk = item.get("matches_known_sdk")
        cls_complete = isinstance(raw_brand, bool) and isinstance(raw_sdk, bool)
        if not cls_complete:
            has_incomplete_cls = True
        m_brand = raw_brand is True
        m_sdk = raw_sdk is True
        obf = item.get("is_obfuscated_short") is True
        bridge = item.get("has_native_bridge_hint") is True

        existing = merged.get(prefix)
        if existing is None:
            merged[prefix] = NormalizedPrefixEntry(
                prefix, cls_count, depth, m_brand, m_sdk, obf, bridge, cls_complete
            )
        else:
            merged[prefix] = NormalizedPrefixEntry(
                prefix,
                min(1_000_000, existing.class_count + cls_count),
                min(existing.depth, depth),
                existing.matches_manifest_brand or m_brand,
                existing.matches_known_sdk or m_sdk,
                existing.is_obfuscated_short or obf,
                existing.has_native_bridge_hint or bridge,
                existing.classification_complete and cls_complete,
            )

    if not merged:
        return (), redacted_count, scan_truncated, has_malformed, has_incomplete_cls
    if len(merged) > max_entries:
        ranked = sorted(
            merged.values(),
            key=lambda e: (
                0 if (e.classification_complete and not e.matches_manifest_brand and not e.matches_known_sdk) else 1,
                -e.class_count,
                e.prefix,
            ),
        )
        return (
            tuple(sorted(ranked[:max_entries])),
            redacted_count,
            scan_truncated,
            has_malformed,
            has_incomplete_cls,
        )
    return (
        tuple(sorted(merged.values())),
        redacted_count,
        scan_truncated,
        has_malformed,
        has_incomplete_cls,
    )


def _resolve_nested_views(
    meta: Mapping[str, Any],
) -> tuple[Mapping[str, Any], Mapping[str, Any], Mapping[str, Any], Mapping[str, Any]]:
    inner_raw = meta.get("repack_identity")
    inner = inner_raw if isinstance(inner_raw, Mapping) else meta
    sig_raw = inner.get("signature")
    stack_raw = inner.get("stack")
    cp_raw = inner.get("content_profile")
    api_raw = inner.get("api_paths")
    return (
        sig_raw if isinstance(sig_raw, Mapping) else {},
        stack_raw if isinstance(stack_raw, Mapping) else {},
        cp_raw if isinstance(cp_raw, Mapping) else {},
        api_raw if isinstance(api_raw, Mapping) else {},
    )


def extract_features_from_metadata(
    metadata: Mapping[str, Any] | None,
    *,
    rich_stack_min_families: int = _RICH_STACK_MIN_FAMILIES,
    thin_stack_max_families: int = _THIN_STACK_MAX_FAMILIES,
) -> ExtractedMetadataFeatures:
    """Extract deterministic bounded int features strictly from static APK metadata (fail-closed)."""
    # RD8 accepts its own evidence projection, not Report.meta.
    rd8_input: Mapping[str, Any] = metadata if isinstance(metadata, Mapping) else {}
    sig_view, stack_view, cp_view, api_view = _resolve_nested_views(rd8_input)
    gaps: list[str] = []

    inner_chk = rd8_input.get("repack_identity", _MISSING)
    if inner_chk is not _MISSING and inner_chk is not None:
        if not isinstance(inner_chk, Mapping):
            _add_gap(gaps, "malformed_repack_identity_view")
        else:
            if "signature" in inner_chk and not isinstance(inner_chk.get("signature"), Mapping):
                _add_gap(gaps, "malformed_signature_view")
            if "stack" in inner_chk and not isinstance(inner_chk.get("stack"), Mapping):
                _add_gap(gaps, "malformed_stack_view")
            if "content_profile" in inner_chk and not isinstance(
                inner_chk.get("content_profile"), Mapping
            ):
                _add_gap(gaps, "malformed_content_profile_view")

    package_name = _sanitize_nfc_string(rd8_input.get("package_name"), max_len=200)
    raw_sample_sha = rd8_input.get("sample_sha256")
    sample_sha = raw_sample_sha if isinstance(raw_sample_sha, str) else None

    # 1) Signature files
    flat_sig = rd8_input.get("sig_files", _MISSING)
    nested_sig = sig_view.get("sig_files", _MISSING)
    has_flat_sig = flat_sig is not _MISSING
    has_nested_sig = nested_sig is not _MISSING
    raw_sig_files = flat_sig if has_flat_sig else (nested_sig if has_nested_sig else None)

    if has_flat_sig and has_nested_sig:
        f_parsed, f_len, f_trunc, f_over, f_bad = _validate_sig_sequence(flat_sig)
        n_parsed, n_len, n_trunc, n_over, n_bad = _validate_sig_sequence(nested_sig)
        if f_parsed is None or n_parsed is None:
            _add_gap(gaps, "contradictory_sig_files")
        else:
            if f_trunc or n_trunc:
                _add_gap(gaps, "truncated_sig_files")
            if f_over or n_over:
                _add_gap(gaps, "overlength_sig_file_entry")
            if f_bad or n_bad:
                _add_gap(gaps, "malformed_sig_file_entry")
            if (
                f_over != n_over
                or f_bad != n_bad
                or sorted(p for p, _ in f_parsed) != sorted(p for p, _ in n_parsed)
                or f_len != n_len
            ):
                _add_gap(gaps, "contradictory_sig_files")

    has_random_alias = 0
    has_non_dict_random_alias = 0
    has_dict_release_alias = 0
    has_short_alias = 0
    has_conventional_alias = 0
    has_package_brand_alias = 0
    parsed_alias_count = 0

    sig_parsed, _, sig_trunc, sig_over, sig_bad = _validate_sig_sequence(raw_sig_files)
    if sig_parsed is not None:
        if sig_trunc:
            _add_gap(gaps, "truncated_sig_files")
        if sig_over:
            _add_gap(gaps, "overlength_sig_file_entry")
        if sig_bad:
            _add_gap(gaps, "malformed_sig_file_entry")
        for _, alias in sig_parsed:
            parsed_alias_count += 1
            cls = classify_sig_alias(alias, package_name)
            if cls == "random-like":
                has_random_alias = 1
                if alias in _RELEASE_DICTIONARY_ALIASES:
                    has_dict_release_alias = 1
                else:
                    has_non_dict_random_alias = 1
            elif cls == "short-alias":
                has_short_alias = 1
            elif cls == "conventional":
                has_conventional_alias = 1
            elif cls == "package-brand":
                has_package_brand_alias = 1
    else:
        _add_gap(gaps, "missing_sig_files")

    multi_sig_files = 1 if parsed_alias_count >= 2 else 0

    # 2) Certificate count & debug certificate
    flat_cc = rd8_input.get("cert_count", _MISSING)
    nested_cc = sig_view.get("cert_count", _MISSING)
    cert_valid = False
    cert_count = 0
    if flat_cc is not _MISSING and nested_cc is not _MISSING:
        if _is_valid_cert_count(flat_cc) and _is_valid_cert_count(nested_cc):
            if flat_cc == nested_cc:
                cert_count = min(int(flat_cc), 64)
                cert_valid = True
            else:
                _add_gap(gaps, "contradictory_cert_count")
        else:
            _add_gap(gaps, "missing_or_invalid_cert_count")
    elif flat_cc is not _MISSING:
        if _is_valid_cert_count(flat_cc):
            cert_count = min(int(flat_cc), 64)
            cert_valid = True
        else:
            _add_gap(gaps, "missing_or_invalid_cert_count")
    elif nested_cc is not _MISSING:
        if _is_valid_cert_count(nested_cc):
            cert_count = min(int(nested_cc), 64)
            cert_valid = True
        else:
            _add_gap(gaps, "missing_or_invalid_cert_count")
    else:
        _add_gap(gaps, "missing_or_invalid_cert_count")

    flat_dbg = rd8_input.get("has_debug_cert", _MISSING)
    nested_dbg = sig_view.get("debug_cert", _MISSING)
    has_debug_cert = 0
    debug_cert_blocked = True
    if flat_dbg is not _MISSING and nested_dbg is not _MISSING:
        if isinstance(flat_dbg, bool) and isinstance(nested_dbg, bool):
            if flat_dbg == nested_dbg:
                has_debug_cert = 1 if flat_dbg else 0
                debug_cert_blocked = flat_dbg or (not cert_valid)
            else:
                _add_gap(gaps, "contradictory_debug_cert")
        else:
            _add_gap(gaps, "missing_or_malformed_debug_cert")
    elif flat_dbg is not _MISSING:
        if isinstance(flat_dbg, bool):
            has_debug_cert = 1 if flat_dbg else 0
            debug_cert_blocked = flat_dbg or (not cert_valid)
        else:
            _add_gap(gaps, "missing_or_malformed_debug_cert")
    elif nested_dbg is not _MISSING:
        if isinstance(nested_dbg, bool):
            has_debug_cert = 1 if nested_dbg else 0
            debug_cert_blocked = nested_dbg or (not cert_valid)
        else:
            _add_gap(gaps, "missing_or_malformed_debug_cert")
    else:
        _add_gap(gaps, "missing_or_malformed_debug_cert")

    v1_sig_present = 1 if (rd8_input.get("v1_sig_present") is True or parsed_alias_count > 0) else 0
    v2_v3_only = (
        1
        if (
            cert_valid
            and rd8_input.get("v2_v3_only") is True
            and parsed_alias_count == 0
            and v1_sig_present == 0
        )
        else 0
    )

    # 3) Native library inventory
    raw_flat_so = rd8_input.get("so_basenames", _MISSING)
    raw_nested_so = cp_view.get("so_names", _MISSING)
    has_flat_so = raw_flat_so is not _MISSING
    has_nested_so = raw_nested_so is not _MISSING
    cp_so_count_raw = cp_view.get("so_count", _MISSING)
    lower_so_set: set[str] = set()
    so_inventory_incomplete = False

    chosen_so = raw_flat_so if has_flat_so else (raw_nested_so if has_nested_so else _MISSING)
    if chosen_so is not _MISSING and _is_valid_seq(chosen_so):
        lower_so_set, so_trunc, so_over, so_bad = _validate_so_sequence(chosen_so)
        if so_trunc:
            _add_gap(gaps, "truncated_so_basenames")
            so_inventory_incomplete = True
        if so_over:
            _add_gap(gaps, "overlength_so_basename_entry")
            so_inventory_incomplete = True
        if so_bad:
            _add_gap(gaps, "malformed_so_basename_entry")
            so_inventory_incomplete = True
    else:
        _add_gap(gaps, "missing_so_basenames")
        so_inventory_incomplete = True

    for t_flag in (
        rd8_input.get("so_truncated", _MISSING),
        cp_view.get("so_truncated", _MISSING),
        stack_view.get("so_truncated", _MISSING),
    ):
        if t_flag is not _MISSING:
            if t_flag is True:
                _add_gap(gaps, "truncated_so_basenames")
                so_inventory_incomplete = True
            elif not isinstance(t_flag, bool):
                _add_gap(gaps, "contradictory_so_inventory")
                so_inventory_incomplete = True

    if has_flat_so and has_nested_so:
        if not _is_valid_seq(raw_nested_so):
            _add_gap(gaps, "contradictory_so_inventory")
            so_inventory_incomplete = True
        else:
            n_set, n_trunc, n_over, n_bad = _validate_so_sequence(raw_nested_so)
            if n_trunc:
                _add_gap(gaps, "truncated_content_profile_so_names")
                so_inventory_incomplete = True
            if n_over:
                _add_gap(gaps, "overlength_so_basename_entry")
                so_inventory_incomplete = True
            if n_bad:
                _add_gap(gaps, "malformed_so_basename_entry")
                so_inventory_incomplete = True
            if (
                isinstance(cp_so_count_raw, bool)
                or not isinstance(cp_so_count_raw, int)
                or cp_so_count_raw < 0
            ):
                _add_gap(gaps, "contradictory_so_inventory")
                so_inventory_incomplete = True
            else:
                if cp_so_count_raw > len(raw_nested_so):  # type: ignore[arg-type]
                    _add_gap(gaps, "truncated_content_profile_so_names")
                    so_inventory_incomplete = True
                if (
                    cp_so_count_raw != len(raw_nested_so)  # type: ignore[arg-type]
                    or cp_so_count_raw != len(lower_so_set)
                    or n_set != lower_so_set
                ):
                    _add_gap(gaps, "contradictory_so_inventory")
                    so_inventory_incomplete = True
    elif has_flat_so and cp_so_count_raw is not _MISSING:
        if (
            isinstance(cp_so_count_raw, bool)
            or not isinstance(cp_so_count_raw, int)
            or cp_so_count_raw < 0
            or cp_so_count_raw != len(lower_so_set)
        ):
            if isinstance(cp_so_count_raw, int) and not isinstance(cp_so_count_raw, bool):
                if cp_so_count_raw > len(lower_so_set):
                    _add_gap(gaps, "truncated_content_profile_so_names")
            _add_gap(gaps, "contradictory_so_inventory")
            so_inventory_incomplete = True
    elif (not has_flat_so) and has_nested_so and _is_valid_seq(raw_nested_so):
        if (
            isinstance(cp_so_count_raw, bool)
            or not isinstance(cp_so_count_raw, int)
            or cp_so_count_raw < 0
        ):
            _add_gap(gaps, "missing_or_malformed_content_profile_so_count")
            so_inventory_incomplete = True
        elif cp_so_count_raw > len(raw_nested_so):  # type: ignore[arg-type]
            _add_gap(gaps, "truncated_content_profile_so_names")
            so_inventory_incomplete = True
        elif cp_so_count_raw != len(raw_nested_so):  # type: ignore[arg-type]
            _add_gap(gaps, "mismatched_content_profile_so_count")
            so_inventory_incomplete = True

    expected_stack = profile_stack(lower_so_set)
    commercial_families = tuple(sorted(expected_stack))
    if stack_view:
        if "families" in stack_view:
            st_fams = stack_view.get("families")
            if not isinstance(st_fams, Mapping):
                _add_gap(gaps, "contradictory_so_inventory")
                so_inventory_incomplete = True
            else:
                norm_st_fams: dict[str, list[str]] = {}
                st_ok = True
                for fam_k, fam_bases in st_fams.items():
                    if not isinstance(fam_k, str) or fam_k not in _COMMERCIAL_STACKS:
                        st_ok = False
                        break
                    fb_set, fb_trunc, fb_over, fb_bad = _validate_so_sequence(fam_bases)
                    if fb_trunc:
                        _add_gap(gaps, "truncated_so_basenames")
                    if fb_over:
                        _add_gap(gaps, "overlength_so_basename_entry")
                    if fb_bad or fb_trunc or fb_over or not fb_set:
                        st_ok = False
                        break
                    norm_st_fams[fam_k] = sorted(fb_set)
                if not st_ok or norm_st_fams != expected_stack:
                    _add_gap(gaps, "contradictory_so_inventory")
                    so_inventory_incomplete = True
        if "family_count" in stack_view:
            st_fc = stack_view.get("family_count")
            if (
                isinstance(st_fc, bool)
                or not isinstance(st_fc, int)
                or st_fc < 0
                or st_fc != len(commercial_families)
            ):
                _add_gap(gaps, "contradictory_so_inventory")
                so_inventory_incomplete = True

    commercial_family_count = len(commercial_families)
    is_rich_stack = 1 if commercial_family_count >= rich_stack_min_families else 0
    is_thin_stack = 1 if commercial_family_count <= thin_stack_max_families else 0
    so_count_bucket = min(len(lower_so_set), MAX_SO_COUNT_CAP) // 5

    # 4) DEX declared sizes
    dex_sizes_list: list[int] = []
    raw_dex_sizes = rd8_input.get("dex_declared_sizes", _MISSING)
    if raw_dex_sizes is not _MISSING and _is_valid_seq(raw_dex_sizes):
        for size in raw_dex_sizes[:MAX_DEX_ENTRIES_INSPECT]:
            if isinstance(size, int) and not isinstance(size, bool) and size >= 0:
                dex_sizes_list.append(min(size, MAX_SINGLE_DEX_BYTES))
    elif "dex_sizes" in cp_view and _is_valid_seq(cp_view.get("dex_sizes")):
        raw_cp_dex = cp_view.get("dex_sizes")
        if _is_valid_seq(raw_cp_dex):
            for entry in raw_cp_dex[:MAX_DEX_ENTRIES_INSPECT]:
                size = entry[1] if (_is_valid_seq(entry) and len(entry) >= 2) else entry
                if isinstance(size, int) and not isinstance(size, bool) and size >= 0:
                    dex_sizes_list.append(min(size, MAX_SINGLE_DEX_BYTES))

    raw_dex_count = rd8_input.get("dex_count")
    if isinstance(raw_dex_count, int) and not isinstance(raw_dex_count, bool) and raw_dex_count >= 0:
        dex_count_capped = min(raw_dex_count, MAX_DEX_COUNT_CAP)
    else:
        dex_count_capped = min(len(dex_sizes_list), MAX_DEX_COUNT_CAP)
    dex_total_mb_capped = min(sum(dex_sizes_list) // 1_000_000, MAX_DEX_TOTAL_MB_CAP)

    # 5) Corpus content twin provenance check
    raw_twin_obj = rd8_input.get("corpus_content_twin")
    raw_twin_flag = rd8_input.get("has_corpus_content_twin_diff_cert")
    if raw_twin_obj is None and (raw_twin_flag is False or raw_twin_flag is None):
        has_twin = 0
    elif (
        raw_twin_obj is not None
        and isinstance(raw_twin_flag, Mapping)
        and raw_twin_obj != raw_twin_flag
    ):
        has_twin = 0
        _add_gap(gaps, "unverified_corpus_content_twin")
    else:
        candidate_twin = raw_twin_obj if raw_twin_obj is not None else raw_twin_flag
        expected_prof: str | None = None
        if (
            not so_inventory_incomplete
            and isinstance(candidate_twin, Mapping)
            and isinstance(sample_sha, str)
            and (dex_sizes_list or lower_so_set)
        ):
            try:
                expected_prof = compute_content_profile_sha256(dex_sizes_list, lower_so_set)
            except PolicyIntegrityError:
                expected_prof = None
        raw_cert_shas = rd8_input.get("cert_sha256s", _MISSING)
        if raw_cert_shas is _MISSING:
            raw_cert_shas = sig_view.get("cert_sha256s")
        obs_cert_shas = raw_cert_shas if _is_valid_seq(raw_cert_shas) else None
        if expected_prof is not None and _validate_corpus_twin_provenance(
            candidate_twin,
            sample_sha,
            expected_content_profile_sha256=expected_prof,
            observed_cert_sha256s=obs_cert_shas,  # type: ignore[arg-type]
        ):
            has_twin = 1
        else:
            has_twin = 0
            if raw_twin_obj is not None or (
                raw_twin_flag is not False and raw_twin_flag is not None
            ):
                _add_gap(gaps, "unverified_corpus_content_twin")

    # 6) Hardening & DEX visibility
    raw_hardened = rd8_input.get("is_hardened")
    if isinstance(raw_hardened, bool):
        is_hardened_bool = raw_hardened is True
        hardened_missing = False
    else:
        is_hardened_bool = False
        hardened_missing = True
        _add_gap(gaps, "missing_or_malformed_is_hardened")
    is_hardened = 1 if is_hardened_bool else 0

    raw_vis = rd8_input.get("dex_visibility")
    if isinstance(raw_vis, str) and raw_vis in VALID_DEX_VISIBILITIES:
        dex_vis = raw_vis
    else:
        dex_vis = "unknown"
        _add_gap(gaps, "missing_or_invalid_dex_visibility")

    is_dex_blind_bool = is_hardened_bool or hardened_missing or (dex_vis in BLIND_DEX_VISIBILITIES)
    is_dex_blind = 1 if is_dex_blind_bool else 0
    partial_or_incomplete_dex_bool = is_dex_blind_bool or (dex_vis != "complete")
    partial_or_incomplete_dex = 1 if partial_or_incomplete_dex_bool else 0
    if not is_dex_blind_bool and dex_vis == "partial":
        _add_gap(gaps, "partial_or_incomplete_dex")

    raw_api_cnt = rd8_input.get("versioned_api_count", _MISSING)
    if raw_api_cnt is _MISSING:
        raw_api_cnt = api_view.get("versioned_count")
    versioned_api_count = _safe_nonneg_int(raw_api_cnt, 1_000_000)

    # 7) Prefix tree normalization (suppressed whenever DEX is blind)
    if is_dex_blind == 1:
        normalized_prefixes: tuple[NormalizedPrefixEntry, ...] = ()
        redacted_prefix_count = 0
        prefix_tree_available = False
        prefix_tree_truncated = False
        prefix_status = "unavailable_dex_blind"
    else:
        raw_tree = rd8_input.get("package_prefix_tree")
        if raw_tree is None or not _is_valid_seq(raw_tree):
            normalized_prefixes = ()
            redacted_prefix_count = 0
            prefix_tree_available = False
            prefix_tree_truncated = False
            prefix_status = "unavailable_prefix_scan"
            _add_gap(gaps, "unavailable_prefix_tree")
        else:
            prefix_tree_available = True
            explicit_trunc = rd8_input.get("package_prefix_tree_truncated") is True
            (
                normalized_prefixes,
                redacted_prefix_count,
                scan_trunc,
                malformed_prefix,
                incomplete_cls,
            ) = _normalize_prefix_tree(raw_tree, MAX_PREFIX_ENTRIES)
            prefix_tree_truncated = explicit_trunc or scan_trunc
            if prefix_tree_truncated:
                _add_gap(gaps, "truncated_prefix_tree")
            if malformed_prefix:
                _add_gap(gaps, "malformed_or_overlength_prefix_entry")
            if incomplete_cls:
                _add_gap(gaps, "incomplete_prefix_classifications")
            prefix_status = "available" if normalized_prefixes else "no_prefixes"

    evidence_incomplete_bool = len(gaps) > 0
    evidence_incomplete = 1 if evidence_incomplete_bool else 0

    random_alias_and_rich_stack = 1 if (has_non_dict_random_alias == 1 and is_rich_stack == 1) else 0
    short_alias_thin_clean = (
        1
        if (
            has_short_alias == 1
            and is_thin_stack == 1
            and is_dex_blind == 0
            and partial_or_incomplete_dex == 0
            and has_debug_cert == 0
            and evidence_incomplete == 0
            and has_random_alias == 0
            and has_twin == 0
        )
        else 0
    )

    if is_dex_blind == 1 or not normalized_prefixes:
        prefix_host_brand_present = 0
        prefix_known_sdk_present = 0
        prefix_divergent_count_capped = 0
        prefix_divergent_ratio_pct = 0
        prefix_obfuscated_divergent_count = 0
        prefix_bridge_divergent_count = 0
        rich_stack_prefix_anomaly = 0
    else:
        total_classified = 0
        host_present = False
        sdk_present = False
        div_count = 0
        obf_div = 0
        bridge_div = 0
        for entry in normalized_prefixes:
            if not entry.classification_complete:
                continue
            total_classified += 1
            if entry.matches_manifest_brand:
                host_present = True
                if entry.matches_known_sdk:
                    sdk_present = True
            elif entry.matches_known_sdk:
                sdk_present = True
            elif entry.class_count >= 1:
                div_count += 1
                if entry.is_obfuscated_short:
                    obf_div += 1
                if entry.has_native_bridge_hint:
                    bridge_div += 1

        prefix_host_brand_present = 1 if host_present else 0
        prefix_known_sdk_present = 1 if sdk_present else 0
        prefix_divergent_count_capped = min(div_count, 10)
        prefix_divergent_ratio_pct = (
            (div_count * 100) // total_classified if total_classified > 0 else 0
        )
        prefix_obfuscated_divergent_count = min(obf_div, 10)
        prefix_bridge_divergent_count = min(bridge_div, 10)
        rich_stack_prefix_anomaly = (
            1
            if (
                commercial_family_count >= 2
                and div_count >= 1
                and (obf_div >= 1 or bridge_div >= 1)
            )
            else 0
        )

    vector = (
        has_random_alias,
        has_short_alias,
        has_conventional_alias,
        has_package_brand_alias,
        multi_sig_files,
        has_debug_cert,
        v1_sig_present,
        v2_v3_only,
        has_twin,
        commercial_family_count,
        is_rich_stack,
        is_thin_stack,
        so_count_bucket,
        dex_count_capped,
        dex_total_mb_capped,
        is_hardened,
        is_dex_blind,
        random_alias_and_rich_stack,
        short_alias_thin_clean,
        prefix_host_brand_present,
        prefix_known_sdk_present,
        prefix_divergent_count_capped,
        prefix_divergent_ratio_pct,
        prefix_obfuscated_divergent_count,
        prefix_bridge_divergent_count,
        rich_stack_prefix_anomaly,
        evidence_incomplete,
        has_non_dict_random_alias,
        has_dict_release_alias,
        partial_or_incomplete_dex,
    )

    return ExtractedMetadataFeatures(
        vector=vector,
        normalized_prefixes=normalized_prefixes,
        dex_visibility=dex_vis,
        is_hardened=is_hardened_bool,
        is_dex_blind=is_dex_blind_bool,
        partial_or_incomplete_dex=partial_or_incomplete_dex_bool,
        debug_cert_blocked=debug_cert_blocked,
        evidence_incomplete=evidence_incomplete_bool,
        evidence_coverage_gaps=tuple(gaps),
        prefix_tree_available=prefix_tree_available,
        prefix_tree_truncated=prefix_tree_truncated,
        prefix_isolation_status=prefix_status,
        commercial_families=commercial_families,
        versioned_api_count=versioned_api_count,
        cert_count=cert_count,
        redacted_prefix_count=redacted_prefix_count,
    )


def _dot_bp(weights_bp: tuple[int, ...], bias_bp: int, features: tuple[int, ...]) -> int:
    acc = bias_bp
    for w, x in zip(weights_bp, features):
        acc += w * x
    return acc


def _sigmoid_lut_eval_bp(raw_bp: int, cfg: PrefixScorerConfig) -> int:
    if raw_bp <= cfg.lut_min_bp:
        y_ppm = cfg.sigmoid_lut_ppm[0]
    elif raw_bp >= cfg.lut_max_bp:
        y_ppm = cfg.sigmoid_lut_ppm[-1]
    else:
        shifted = raw_bp - cfg.lut_min_bp
        idx = shifted // cfg.lut_step_bp
        rem = shifted % cfg.lut_step_bp
        y0 = cfg.sigmoid_lut_ppm[idx]
        y1 = cfg.sigmoid_lut_ppm[idx + 1]
        y_ppm = y0 + ((y1 - y0) * rem + (cfg.lut_step_bp >> 1)) // cfg.lut_step_bp
    return (y_ppm + (LUT_ROUND_DIVISOR >> 1)) // LUT_ROUND_DIVISOR


def _score_prefix_candidates_from_normalized(
    entries: tuple[NormalizedPrefixEntry, ...],
    policy: RepackIsolationPolicy,
) -> list[dict[str, Any]]:
    """Internal pure-int64 prefix scorer (only called after visibility & normalization gates)."""
    cfg = policy.prefix_scorer
    bounded = entries[: cfg.max_prefix_entries]
    if not bounded:
        return []
    total_classes = sum(e.class_count for e in bounded)
    denom = total_classes if total_classes > 0 else 1

    w0, w1, w2, w3, w4, w5, w6, w7 = cfg.weights_bp
    rev_thr = cfg.prefix_review_threshold_bp

    ranked_cands: list[tuple[int, str, dict[str, Any]]] = []
    for entry in bounded:
        non_brand_non_sdk = (
            1
            if (entry.classification_complete and not entry.matches_manifest_brand and not entry.matches_known_sdk)
            else 0
        )
        depth_bucket = min(entry.depth, 6)
        class_share_pct = min(100, (entry.class_count * 100) // denom)
        small_non_brand = 1 if (non_brand_non_sdk == 1 and entry.class_count <= 40) else 0

        raw_bp = (
            cfg.bias_bp
            + (w0 if entry.matches_manifest_brand else 0)
            + (w1 if entry.matches_known_sdk else 0)
            + (w2 if entry.is_obfuscated_short else 0)
            + (w3 if entry.has_native_bridge_hint else 0)
            + (w4 if non_brand_non_sdk else 0)
            + w5 * depth_bucket
            + w6 * class_share_pct
            + (w7 if small_non_brand else 0)
        )
        anomaly_bp = _sigmoid_lut_eval_bp(raw_bp, cfg)
        host_affinity_bp = SCORE_SCALE - anomaly_bp

        if not entry.classification_complete:
            isolation_action = "isolate_pending_official_diff"
            rationale_code = "incomplete_prefix_classification"
        elif entry.matches_manifest_brand:
            isolation_action = "isolate_pending_official_diff"
            rationale_code = "manifest_brand_host_prefix"
        elif entry.matches_known_sdk:
            isolation_action = "isolate_pending_official_diff"
            rationale_code = "known_commercial_sdk_prefix"
        elif anomaly_bp >= rev_thr:
            isolation_action = "review_pending_official_diff"
            if entry.is_obfuscated_short and entry.has_native_bridge_hint:
                rationale_code = "obfuscated_native_bridge_prefix"
            elif entry.has_native_bridge_hint:
                rationale_code = "non_brand_native_bridge_prefix"
            elif entry.is_obfuscated_short:
                rationale_code = "obfuscated_divergent_prefix"
            else:
                rationale_code = "divergent_non_brand_prefix_tree"
        else:
            isolation_action = "isolate_pending_official_diff"
            rationale_code = "non_brand_residual_prefix"

        ranked_cands.append(
            (
                -anomaly_bp,
                entry.prefix,
                {
                    "package_prefix": entry.prefix,
                    "anomaly_score_bp": anomaly_bp,
                    "host_affinity_score_bp": host_affinity_bp,
                    "isolation_action": isolation_action,
                    "rationale_code": rationale_code,
                    "heuristic_role": "analyst_hint_only",
                },
            )
        )

    ranked_cands.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in ranked_cands]


def score_prefix_candidates(
    prefix_tree: Sequence[Mapping[str, Any]] | None,
    policy: RepackIsolationPolicy,
    *,
    is_dex_blind: bool,
) -> dict[str, Any]:
    """Public helper returning bounded prefix analyst hints with explicit blind-DEX guard."""
    if not isinstance(is_dex_blind, bool):
        raise TypeError("is_dex_blind must be an explicit bool")
    if is_dex_blind:
        return {
            "isolated_package_prefix_candidates": [],
            "prefix_isolation_status": "unavailable_dex_blind",
            "official_diff_disclaimer": policy.official_diff_disclaimer,
            "heuristic_role": "analyst_hint_only",
        }
    if prefix_tree is None or not _is_valid_seq(prefix_tree):
        return {
            "isolated_package_prefix_candidates": [],
            "prefix_isolation_status": "unavailable_prefix_scan",
            "official_diff_disclaimer": policy.official_diff_disclaimer,
            "heuristic_role": "analyst_hint_only",
        }
    normalized, _, _, _, _ = _normalize_prefix_tree(
        prefix_tree, policy.prefix_scorer.max_prefix_entries
    )
    candidates = _score_prefix_candidates_from_normalized(normalized, policy)
    return {
        "isolated_package_prefix_candidates": candidates,
        "prefix_isolation_status": "available" if candidates else "no_prefixes",
        "official_diff_disclaimer": policy.official_diff_disclaimer,
        "heuristic_role": "analyst_hint_only",
    }


def decide_three_state_from_vector(
    vector: tuple[int, ...],
    policy: RepackIsolationPolicy,
) -> tuple[str, dict[str, int]]:
    """Evaluate exact int64 three-state scores and hard safety gates from a feature vector."""
    score_repack = _dot_bp(policy.weights_repack_bp, policy.bias_repack_bp, vector)
    score_self = _dot_bp(policy.weights_self_built_bp, policy.bias_self_built_bp, vector)
    score_unk = _dot_bp(policy.weights_unknown_bp, policy.bias_unknown_bp, vector)

    has_random_alias = vector[0]
    has_short_alias = vector[1]
    has_debug_cert = vector[5]
    has_twin = vector[8]
    commercial_family_count = vector[9]
    is_hardened = vector[15]
    is_dex_blind = vector[16]
    prefix_div_cnt = vector[21]
    prefix_obf_div = vector[23]
    prefix_bridge_div = vector[24]
    evidence_incomplete = vector[26]
    has_non_dict_random_alias = vector[27]
    partial_or_incomplete_dex = vector[29]

    repack_non_dex_proof = (has_twin == 1) or (
        has_non_dict_random_alias == 1
        and commercial_family_count >= policy.rich_stack_min_families
    )
    repack_visible_dex_proof = (
        (is_dex_blind == 0)
        and (prefix_div_cnt >= 1)
        and (prefix_obf_div >= 1 or prefix_bridge_div >= 1 or prefix_div_cnt >= 2)
    )
    repack_corroborated = repack_non_dex_proof or repack_visible_dex_proof

    is_repack = (
        (score_repack - score_self >= policy.min_repack_margin_bp)
        and (score_repack - score_unk >= policy.min_repack_margin_bp)
        and (score_repack >= policy.min_repack_score_bp)
        and repack_corroborated
    )

    is_self_built = (
        (score_self - score_repack >= policy.min_self_built_margin_bp)
        and (score_self - score_unk >= policy.min_self_built_margin_bp)
        and (score_self >= policy.min_self_built_score_bp)
        and (has_short_alias == 1)
        and (is_hardened == 0)
        and (is_dex_blind == 0)
        and (partial_or_incomplete_dex == 0)
        and (has_debug_cert == 0)
        and (evidence_incomplete == 0)
        and (commercial_family_count <= policy.thin_stack_max_families)
        and (has_random_alias == 0)
        and (has_twin == 0)
    )

    if is_repack:
        verdict = VERDICT_REPACK_SUSPECTED
    elif is_self_built:
        verdict = VERDICT_SELF_BUILT
    else:
        verdict = VERDICT_UNKNOWN

    return verdict, {
        VERDICT_REPACK_SUSPECTED: score_repack,
        VERDICT_SELF_BUILT: score_self,
        VERDICT_UNKNOWN: score_unk,
    }


def evaluate_repack_isolation(
    metadata: Mapping[str, Any] | None,
    policy: RepackIsolationPolicy,
) -> dict[str, Any]:
    """Run three-state repackaging classification and bounded host-asset prefix hints."""
    extracted = extract_features_from_metadata(
        metadata,
        rich_stack_min_families=policy.rich_stack_min_families,
        thin_stack_max_families=policy.thin_stack_max_families,
    )
    verdict, scores_bp = decide_three_state_from_vector(extracted.vector, policy)
    if extracted.is_dex_blind:
        prefix_candidates: list[dict[str, Any]] = []
        prefix_status = "unavailable_dex_blind"
    elif not extracted.prefix_tree_available:
        prefix_candidates = []
        prefix_status = "unavailable_prefix_scan"
    else:
        prefix_candidates = _score_prefix_candidates_from_normalized(
            extracted.normalized_prefixes, policy
        )
        prefix_status = "available" if prefix_candidates else "no_prefixes"

    return {
        "verdict": verdict,
        "scores_bp": scores_bp,
        "isolated_package_prefix_candidates": prefix_candidates,
        "prefix_isolation_status": prefix_status,
        "official_diff_disclaimer": policy.official_diff_disclaimer,
        "heuristic_role": "analyst_hint_only",
        "safety_gates": {
            "dex_visibility": extracted.dex_visibility,
            "is_hardened": extracted.is_hardened,
            "is_dex_blind": extracted.is_dex_blind,
            "partial_or_incomplete_dex": extracted.partial_or_incomplete_dex,
            "debug_cert_blocked": extracted.debug_cert_blocked,
            "evidence_incomplete": extracted.evidence_incomplete,
            "evidence_coverage_gaps": list(extracted.evidence_coverage_gaps),
            "prefix_tree_available": extracted.prefix_tree_available,
            "prefix_tree_truncated": extracted.prefix_tree_truncated,
            "prefix_isolation_status": prefix_status,
            "self_built_blocked": (
                extracted.vector[1] == 0
                or extracted.is_hardened
                or extracted.is_dex_blind
                or extracted.partial_or_incomplete_dex
                or extracted.debug_cert_blocked
                or extracted.evidence_incomplete
                or extracted.vector[9] > policy.thin_stack_max_families
                or extracted.vector[0] == 1
                or extracted.vector[8] == 1
            ),
        },
        "record_only_signals": {
            "commercial_families": list(extracted.commercial_families),
            "versioned_api_count": extracted.versioned_api_count,
            "cert_count": extracted.cert_count,
            "redacted_prefix_count": extracted.redacted_prefix_count,
        },
        "policy_artifact_sha256": policy.artifact_sha256,
    }
