"""Bounded pure-stdlib R&D-11 X.509 certificate template weak-heuristic classifier.

This module uses only the Python standard library (zero third-party dependencies,
zero pickle, zero float arithmetic in feature extraction or scoring) and enforces:
1. Strict canonical Unicode NFC UTF-8 JSON loading with duplicate-key rejection,
   non-finite number rejection, int64 logit/margin bounds, and SHA-256 self-verification
   (``self_sha256``) for ``fxapk/rules/cert_template_policy.v1.json``.
2. Pure structural non-sensitive X.509 feature extraction (raw subject/issuer DN strings
   are never stored or emitted in features, outputs, template IDs, or error messages).
3. Clearly labeled weak heuristic outputs:
   - ``public_scaffold_default``: weak-anchor signing denoising only.
   - ``batch_scripted_template``: analyst-only weak structural hint, never equivalent
     to ``sign_sha256`` and never unlocking strong-anchor caps.
   - ``standard_custom``: conservative tie-safe default preserving exact ``sign_sha256``.
   - Never proves identity, certificate ownership, or operator attribution.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import datetime
import functools
import hashlib
import hmac
from importlib import resources as importlib_resources
import json
import logging
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any, NoReturn, TypeGuard
import unicodedata

logger = logging.getLogger(__name__)

BUNDLED_CERT_TEMPLATE_POLICY_RESOURCE: str = "cert_template_policy.v1.json"
SCHEMA_VERSION: str = "fxapk.rd11.cert_template_policy.v1"

CLASSES: tuple[str, str, str] = (
    "standard_custom",
    "public_scaffold_default",
    "batch_scripted_template",
)

INT64_MIN: int = -(1 << 63)
INT64_MAX: int = (1 << 63) - 1
LOGIT_SAFE_BOUND: int = 1 << 62

TEMPLATE_FAMILY_ID_RE = re.compile(r"cert_tmpl_v1_[0-9a-f]{24}\Z")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}\Z")

# Exact 65-entry Q20 fixed-point log2 table: round(log2(i) * 2**20) for i in 0..64.
LOG2_Q20: tuple[int, ...] = (
    0,
    0,
    1048576,
    1661954,
    2097152,
    2434718,
    2710530,
    2943725,
    3145728,
    3323907,
    3483294,
    3627477,
    3759106,
    3880192,
    3992301,
    4096672,
    4194304,
    4286015,
    4372483,
    4454275,
    4531870,
    4605679,
    4676053,
    4743299,
    4807682,
    4869436,
    4928768,
    4985861,
    5040877,
    5093962,
    5145248,
    5194851,
    5242880,
    5289431,
    5334591,
    5378443,
    5421059,
    5462508,
    5502851,
    5542146,
    5580446,
    5617800,
    5654255,
    5689851,
    5724629,
    5758625,
    5791875,
    5824409,
    5856258,
    5887450,
    5918012,
    5947969,
    5977344,
    6006160,
    6034437,
    6062195,
    6089453,
    6116228,
    6142538,
    6168398,
    6193824,
    6218829,
    6243427,
    6267632,
    6291456,
)

DEFAULT_LINKAGE_POLICY: Mapping[str, int] = MappingProxyType(
    {
        "signing_exact_weight": 45,
        "no_strong_single_cap": 39,
        "no_strong_multi_cap": 59,
        "single_strong_cap": 69,
        "single_strong_corroborated_cap": 89,
        "template_family_weak_weight": 15,
        "high_priority_threshold": 75,
        "multi_anchor_high_priority_threshold": 90,
    }
)

_ALLOWED_OTHER_STRONG_BOUNDS: dict[str, tuple[int, int, int]] = {
    "native": (50, 56, 50),
    "remote_config": (40, 60, 60),
}

_ALLOWED_MEDIUM_BOUNDS: dict[str, tuple[int, int, int]] = {
    "build": (0, 35, 30),
    "ioc": (0, 20, 12),
}

# Standard PKIX OIDs (all under whitelisted PKIX arcs).
OID_AIA: str = "1.3.6.1.5.5.7.1.1"
OID_CT_SCT: str = "1.3.6.1.4.1.11129.2.4.2"
OID_SKI: str = "2.5.29.14"
OID_AKI: str = "2.5.29.35"
OID_SAN: str = "2.5.29.17"
OID_EKU: str = "2.5.29.37"
OID_CRLDP: str = "2.5.29.31"

_TRACKED_OIDS: tuple[tuple[str, str], ...] = (
    ("aia", OID_AIA),
    ("aki", OID_AKI),
    ("crldp", OID_CRLDP),
    ("ct", OID_CT_SCT),
    ("eku", OID_EKU),
    ("san", OID_SAN),
    ("ski", OID_SKI),
)

_VALID_RDN_SEGMENTS: frozenset[str] = frozenset(
    {"C", "ST", "L", "O", "OU", "CN", "EMAIL", "SN", "DC", "UID", "OTHER"}
)
_VALID_RDN_COUNT_BUCKETS: frozenset[str] = frozenset(
    {"0", "1", "2", "3", "4", "5", "6", "7p"}
)
_VALID_COUNT_0_3P: frozenset[str] = frozenset({"0", "1", "2", "3p"})
_VALID_LEN_BUCKETS: frozenset[str] = frozenset(
    {"0", "1", "2_3", "4_6", "7_10", "11_16", "17_32", "33p"}
)
_VALID_ENT_BUCKETS: frozenset[str] = frozenset(
    {"empty", "zero", "very_low", "low", "med", "high", "very_high"}
)
_VALID_COARSE_CHARSETS: frozenset[str] = frozenset(
    {
        "empty",
        "single_char",
        "domain",
        "non_ascii",
        "title_multiword",
        "pure_digits",
        "pure_hex",
        "mixed_alnum_rand",
        "pure_lower",
        "pure_upper",
        "ascii_text",
    }
)
_VALID_SERIAL_LEN_BUCKETS: frozenset[str] = frozenset(
    {"missing", "0_1", "2_4", "5_8", "9_15", "16", "17_20", "21p"}
)
_VALID_SERIAL_MSB_PATTERNS: frozenset[str] = frozenset(
    {
        "missing",
        "zero_or_neg",
        "small_seq_le_65535",
        "epoch_sec",
        "epoch_ms",
        "fixed_magic_msb",
        "rfc5280_high_entropy_128_159",
        "other_random",
    }
)
_VALID_VALIDITY_BUCKETS: frozenset[str] = frozenset(
    {
        "missing_or_neg",
        "lt30",
        "30_90",
        "91_398",
        "399_825",
        "exact_365",
        "exact_3650",
        "exact_7300",
        "exact_9125_10000",
        "exact_36500",
        "other_long",
    }
)
_VALID_PUB_ALGO_BITS: frozenset[str] = frozenset(
    {"rsa_1024", "rsa_2048", "rsa_3072_4096", "ec_p256_p384", "ed25519", "unknown"}
)
_VALID_SIG_ALGO: frozenset[str] = frozenset(
    {
        "sha1_rsa",
        "sha256_rsa",
        "sha384_512_rsa",
        "sha256_ecdsa",
        "sha384_ecdsa",
        "ed25519",
        "md5_rsa",
        "unknown",
    }
)
_VALID_EXT_SHORT_TAGS: frozenset[str] = frozenset(
    {"aia", "aki", "crldp", "ct", "eku", "san", "ski"}
)
_VALID_SAN_BUCKETS: frozenset[str] = frozenset({"none", "1", "2_5", "6p"})
_VALID_APK_PROFILES: frozenset[str] = frozenset(
    {"apk_v1_only", "apk_v2_or_v3", "tls_or_none"}
)

_RDN_TAG_ALIASES: dict[str, str] = {
    "C": "C",
    "COUNTRYNAME": "C",
    "2.5.4.6": "C",
    "ST": "ST",
    "S": "ST",
    "STATEORPROVINCENAME": "ST",
    "L": "L",
    "LOCALITYNAME": "L",
    "2.5.4.7": "L",
    "O": "O",
    "ORGANIZATIONNAME": "O",
    "2.5.4.10": "O",
    "OU": "OU",
    "ORGANIZATIONALUNITNAME": "OU",
    "2.5.4.11": "OU",
    "CN": "CN",
    "COMMONNAME": "CN",
    "2.5.4.3": "CN",
    "E": "EMAIL",
    "EMAIL": "EMAIL",
    "EMAILADDRESS": "EMAIL",
    "1.2.840.113549.1.9.1": "EMAIL",
    "SERIALNUMBER": "SN",
    "2.5.4.5": "SN",
    "DC": "DC",
    "DOMAINCOMPONENT": "DC",
    "0.9.2342.19200300.100.1.25": "DC",
    "UID": "UID",
    "USERID": "UID",
    "0.9.2342.19200300.100.1.1": "UID",
}

_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_PURE_LOWER_RE = re.compile(r"^[a-z]{2,}$")
_PURE_UPPER_RE = re.compile(r"^[A-Z]{2,}$")
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]{6,}$")
_CONSONANT5_RE = re.compile(r"[bcdfghjklmnpqrstvwxzBCDFGHJKLMNPQRSTVWXZ]{5}")
_TITLE_SPLIT_RE = re.compile(r"[\s,./_-]+")
_HAS_UPPER_RE = re.compile(r"[A-Z]")
_HAS_LOWER_RE = re.compile(r"[a-z]")
_HAS_DIGIT_RE = re.compile(r"[0-9]")
_HAS_ALPHA_RE = re.compile(r"[A-Za-z]")
_HAS_HEX_ALPHA_RE = re.compile(r"[a-fA-F]")
_TRANSITION_RE = re.compile(r"(?=[A-Za-z][0-9]|[0-9][A-Za-z])")
_DOMAIN_CN_RE = re.compile(
    r"^(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}$"
)
_SIMPLE_WORD_NUM_RE = re.compile(r"^[A-Za-z]{3,}(?:(?:19|20)\d{2}|\d{1,2})$")
_CORP_SUFFIXES: frozenset[str] = frozenset(
    {
        "inc",
        "ltd",
        "llc",
        "corp",
        "gmbh",
        "sas",
        "pty",
        "bv",
        "ab",
        "ag",
        "sa",
        "kk",
        "technologies",
        "technology",
        "systems",
        "software",
        "networks",
        "digital",
        "studio",
        "studios",
        "labs",
        "interactive",
        "solutions",
        "works",
        "group",
        "mobile",
        "apps",
        "services",
        "engineering",
        "games",
        "media",
    }
)
_MAGIC_SERIAL_PREFIXES: frozenset[str] = frozenset(
    {
        "dead",
        "beef",
        "cafe",
        "1337",
        "1234",
        "abcd",
        "feed",
        "face",
        "babe",
        "aabb",
        "4242",
        "5555",
        "1111",
        "9999",
        "8888",
        "7777",
        "1000",
        "2000",
        "f000",
    }
)

_AOSP_BUILD_CN_EXACT: frozenset[str] = frozenset(
    {"android", "testkey", "platform", "media", "shared", "networkstack", "releasekey"}
)
_FRAMEWORK_EXACT_VALUES: frozenset[str] = frozenset(
    {
        "cordova",
        "apache cordova",
        "ionic",
        "capacitor",
        "react native",
        "reactnative",
        "expo",
        "expo debug",
        "unity",
        "unity3d",
        "unity debug",
        "dcloud",
        "dcloudio",
        "hbuilder",
        "hbuilderx",
        "uniapp",
    }
)
_PLACEHOLDER_EXACT_VALUES: frozenset[str] = frozenset(
    {
        "unknown",
        "default",
        "test",
        "demo",
        "sample",
        "none",
        "n/a",
        "changeme",
        "my company",
        "my org",
        "company",
        "organization",
        "org",
    }
)

_DT_FORMATS: tuple[str, ...] = (
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%d",
    "%Y%m%d%H%M%SZ",
)
_MAX_RDN_GROUPS: int = 8
_MAX_RDN_SUBTAGS: int = len(_VALID_RDN_SEGMENTS)


class CertTemplatePolicyError(ValueError):
    """Raised when a certificate template policy or input violates R&D-11 invariants."""


def _freeze_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType({str(k): _freeze_value(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_value(item) for item in value)
    return value


@dataclass(frozen=True, slots=True)
class CertTemplatePolicy:
    """Validated, immutable R&D-11 int64 certificate template classifier policy."""

    schema_version: str
    self_sha256: str
    classes: tuple[str, str, str]
    log2_q20: tuple[int, ...]
    feature_vocab: tuple[str, ...]
    feature_index: Mapping[str, int]
    weights_int64: Mapping[str, tuple[int, ...]]
    bias_int64: Mapping[str, int]
    tau_public: int
    margin_public_over_standard: int
    tau_batch: int
    margin_batch_over_standard: int
    scale_int: int
    linkage_policy: Mapping[str, int]
    metadata: Mapping[str, Any]

    def __post_init__(self) -> None:
        if self.schema_version != SCHEMA_VERSION:
            raise CertTemplatePolicyError("Unsupported schema_version (<redacted>)")
        if not isinstance(self.self_sha256, str) or _SHA256_HEX_RE.fullmatch(self.self_sha256) is None:
            raise CertTemplatePolicyError("Policy missing valid 64-hex self_sha256")
        if self.classes != CLASSES:
            raise CertTemplatePolicyError("Policy classes mismatch (<redacted>)")
        if self.log2_q20 != LOG2_Q20:
            raise CertTemplatePolicyError("Policy log2_q20 table mismatch")
        object.__setattr__(self, "feature_index", _freeze_value(self.feature_index))
        object.__setattr__(self, "weights_int64", _freeze_value(self.weights_int64))
        object.__setattr__(self, "bias_int64", _freeze_value(self.bias_int64))
        object.__setattr__(self, "linkage_policy", _freeze_value(self.linkage_policy))
        object.__setattr__(self, "metadata", _freeze_value(self.metadata))

    def classify(self, cert_meta: Any) -> dict[str, Any]:
        """Classify a single certificate using this verified policy."""
        return classify_certificate(cert_meta, self)


def read_bundled_cert_policy_bytes(
    filename: str = BUNDLED_CERT_TEMPLATE_POLICY_RESOURCE,
) -> bytes:
    """Read packaged ``fxapk/rules/cert_template_policy.v1.json`` with package-data fallback."""
    if not isinstance(filename, str) or not filename or "/" in filename or "\\" in filename:
        raise CertTemplatePolicyError("policy filename must be a simple basename")
    try:
        resource = importlib_resources.files("fxapk").joinpath("rules", filename)
        return resource.read_bytes()
    except (FileNotFoundError, ModuleNotFoundError, OSError, TypeError) as exc:
        fallback = Path(__file__).resolve().parents[1] / "rules" / filename
        logger.debug("importlib.resources fallback for %s (%s)", filename, type(exc).__name__)
        return fallback.read_bytes()


def _reject_nonfinite(literal: str) -> NoReturn:
    _ = literal
    raise CertTemplatePolicyError("Non-finite JSON constant rejected (<redacted>)")


def _parse_finite_float(token: str) -> float:
    """Parse JSON float strictly rejecting overflow to +/-inf or NaN without importing math."""
    val = float(token)
    if val != val or (val - val) != 0.0:
        raise CertTemplatePolicyError("Non-finite JSON float overflow rejected (<redacted>)")
    return val


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, val in pairs:
        if name in out:
            raise CertTemplatePolicyError("Duplicate JSON object key rejected (<redacted>)")
        out[name] = val
    return out


def _is_strict_int(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _assert_no_floats(obj: Any, path: str = "$") -> None:
    if isinstance(obj, float):
        raise CertTemplatePolicyError(f"Unexpected float value at {path}")
    if isinstance(obj, Mapping):
        for _k, v in obj.items():
            _assert_no_floats(v, f"{path}.<key>")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _assert_no_floats(item, f"{path}[{idx}]")


def _validate_linkage_policy(raw_lp: Mapping[str, Any]) -> dict[str, int]:
    """Validate linkage score_caps constants against fxapk/core/linkage.py invariants."""
    if not isinstance(raw_lp, Mapping):
        raise CertTemplatePolicyError(
            f"linkage_policy must be a mapping, got {type(raw_lp).__name__}"
        )
    _assert_no_floats(dict(raw_lp), "$.linkage_policy")

    if "ownership_verified_by_classifier" in raw_lp:
        if raw_lp["ownership_verified_by_classifier"] is not False:
            raise CertTemplatePolicyError(
                "ownership_verified_by_classifier must strictly be False"
            )

    expected_exact: dict[str, int] = {
        "signing_exact_weight": 45,
        "no_strong_single_cap": 39,
        "no_strong_multi_cap": 59,
        "single_strong_cap": 69,
        "single_strong_corroborated_cap": 89,
        "high_priority_threshold": 75,
        "multi_anchor_high_priority_threshold": 90,
    }

    validated: dict[str, int] = {}
    for field_name, exact_val in expected_exact.items():
        val = raw_lp.get(field_name, exact_val)
        if not _is_strict_int(val) or int(val) != exact_val:
            raise CertTemplatePolicyError(
                f"linkage_policy[{field_name!r}] must equal exact fxapk constant {exact_val}, "
                f"got <redacted> ({type(val).__name__})"
            )
        validated[field_name] = int(val)

    tmpl_w = raw_lp.get(
        "template_family_weak_weight",
        DEFAULT_LINKAGE_POLICY["template_family_weak_weight"],
    )
    if not _is_strict_int(tmpl_w) or not (1 <= int(tmpl_w) <= 15):
        raise CertTemplatePolicyError(
            "linkage_policy['template_family_weak_weight'] must be in [1, 15], "
            f"got <redacted> ({type(tmpl_w).__name__})"
        )
    validated["template_family_weak_weight"] = int(tmpl_w)
    return validated


def _assert_decoded_nfc(obj: Any, path: str = "$") -> None:
    """Verify every decoded JSON key and string value is Unicode NFC normalized."""
    stack: list[tuple[Any, str, int]] = [(obj, path, 0)]
    while stack:
        curr, curr_path, depth = stack.pop()
        if depth > 256:
            raise CertTemplatePolicyError("Policy JSON nesting depth exceeded")
        if isinstance(curr, str):
            if not unicodedata.is_normalized("NFC", curr):
                raise CertTemplatePolicyError(
                    f"Decoded JSON string at {curr_path} is not Unicode NFC normalized"
                )
        elif isinstance(curr, Mapping):
            for k, v in curr.items():
                if isinstance(k, str) and not unicodedata.is_normalized("NFC", k):
                    raise CertTemplatePolicyError(
                        f"Decoded JSON key at {curr_path} is not Unicode NFC normalized"
                    )
                stack.append((v, f"{curr_path}.<key>", depth + 1))
        elif isinstance(curr, list):
            for idx, item in enumerate(curr):
                stack.append((item, f"{curr_path}[{idx}]", depth + 1))


def compute_policy_sha256(policy_obj: Mapping[str, Any]) -> str:
    """Compute canonical compact NFC UTF-8 SHA-256 excluding top-level self_sha256."""
    body = {k: v for k, v in policy_obj.items() if k != "self_sha256"}
    canonical = json.dumps(
        body,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    canonical_nfc = unicodedata.normalize("NFC", canonical)
    return hashlib.sha256(canonical_nfc.encode("utf-8")).hexdigest()


def load_policy_bytes(raw_bytes: bytes) -> CertTemplatePolicy:
    """Decode and cryptographically validate canonical R&D-11 policy JSON bytes."""
    if not isinstance(raw_bytes, bytes):
        raise CertTemplatePolicyError("Policy bytes required")
    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise CertTemplatePolicyError("Policy file is not valid UTF-8") from exc

    if not unicodedata.is_normalized("NFC", raw_text):
        raise CertTemplatePolicyError("Policy JSON text is not Unicode NFC normalized")

    try:
        parsed = json.loads(
            raw_text,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
            object_pairs_hook=_reject_duplicate_keys,
        )
    except CertTemplatePolicyError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError, TypeError) as exc:
        raise CertTemplatePolicyError("Invalid policy JSON (<redacted>)") from exc

    if not isinstance(parsed, dict):
        raise CertTemplatePolicyError("Policy JSON root must be an object")

    _assert_decoded_nfc(parsed)

    schema_ver = parsed.get("schema_version")
    if schema_ver != SCHEMA_VERSION:
        raise CertTemplatePolicyError(
            f"Unsupported schema_version (<redacted> {type(schema_ver).__name__}); "
            f"expected {SCHEMA_VERSION!r}"
        )

    declared_sha = parsed.get("self_sha256")
    if not isinstance(declared_sha, str) or len(declared_sha) != 64:
        raise CertTemplatePolicyError("Policy JSON missing valid 64-hex self_sha256")
    expected_sha = compute_policy_sha256(parsed)
    if not hmac.compare_digest(declared_sha.lower(), expected_sha):
        raise CertTemplatePolicyError("Policy JSON self_sha256 integrity verification failed")

    raw_classes = parsed.get("classes")
    if raw_classes != list(CLASSES):
        raise CertTemplatePolicyError(
            f"Policy classes mismatch (<redacted> {type(raw_classes).__name__}); "
            f"expected {list(CLASSES)!r}"
        )

    raw_log2 = parsed.get("log2_q20")
    if (
        not isinstance(raw_log2, list)
        or len(raw_log2) != 65
        or not all(_is_strict_int(v) for v in raw_log2)
    ):
        raise CertTemplatePolicyError("Policy log2_q20 must be a 65-entry strict integer list")
    log2_tuple = tuple(int(v) for v in raw_log2)
    if log2_tuple != LOG2_Q20:
        raise CertTemplatePolicyError(
            "Policy log2_q20 table values do not match exact Q20 specification"
        )

    raw_vocab = parsed.get("feature_vocab")
    if (
        not isinstance(raw_vocab, list)
        or not raw_vocab
        or not all(isinstance(item, str) and item for item in raw_vocab)
    ):
        raise CertTemplatePolicyError("Policy feature_vocab must be a non-empty list of strings")
    if len(set(raw_vocab)) != len(raw_vocab):
        raise CertTemplatePolicyError("Policy feature_vocab contains duplicate entries")
    vocab_tuple = tuple(raw_vocab)
    feat_index = {name: idx for idx, name in enumerate(vocab_tuple)}

    raw_weights = parsed.get("weights_int64")
    raw_bias = parsed.get("bias_int64")
    if not isinstance(raw_weights, dict) or not isinstance(raw_bias, dict):
        raise CertTemplatePolicyError("Policy weights_int64 and bias_int64 must be objects")

    weights_map: dict[str, tuple[int, ...]] = {}
    bias_map: dict[str, int] = {}
    min_logit: dict[str, int] = {}
    max_logit: dict[str, int] = {}
    for cls in CLASSES:
        w_row = raw_weights.get(cls)
        if (
            not isinstance(w_row, list)
            or len(w_row) != len(vocab_tuple)
            or not all(_is_strict_int(v) and INT64_MIN <= v <= INT64_MAX for v in w_row)
        ):
            raise CertTemplatePolicyError(f"Invalid weights_int64 row for class {cls!r}")
        b_val = raw_bias.get(cls)
        if not _is_strict_int(b_val) or not (INT64_MIN <= b_val <= INT64_MAX):
            raise CertTemplatePolicyError(f"Invalid bias_int64 for class {cls!r}")
        w_ints = tuple(int(v) for v in w_row)
        b_int = int(b_val)
        pos_sum = sum(w for w in w_ints if w > 0)
        neg_sum = sum(w for w in w_ints if w < 0)
        c_min = b_int + neg_sum
        c_max = b_int + pos_sum
        if c_min <= -LOGIT_SAFE_BOUND or c_max >= LOGIT_SAFE_BOUND:
            raise CertTemplatePolicyError(
                f"Aggregate int64 logit bound exceeded for class {cls!r}: [{c_min}, {c_max}]"
            )
        min_logit[cls] = c_min
        max_logit[cls] = c_max
        weights_map[cls] = w_ints
        bias_map[cls] = b_int

    for c1 in CLASSES:
        for c2 in CLASSES:
            if c1 == c2:
                continue
            worst_hi = max_logit[c1] - min_logit[c2]
            worst_lo = min_logit[c1] - max_logit[c2]
            if worst_hi >= LOGIT_SAFE_BOUND or worst_lo <= -LOGIT_SAFE_BOUND:
                raise CertTemplatePolicyError(
                    f"Aggregate int64 pairwise margin bound exceeded for ({c1!r}, {c2!r})"
                )

    raw_thresh = parsed.get("thresholds")
    if not isinstance(raw_thresh, dict):
        raise CertTemplatePolicyError("Policy thresholds must be an object")
    required_thresh = (
        "tau_public",
        "margin_public_over_standard",
        "tau_batch",
        "margin_batch_over_standard",
    )
    thresh_vals: dict[str, int] = {}
    for name in required_thresh:
        val = raw_thresh.get(name)
        if not _is_strict_int(val) or not (-LOGIT_SAFE_BOUND < val < LOGIT_SAFE_BOUND):
            raise CertTemplatePolicyError(f"Threshold {name!r} must be a bounded int64")
        thresh_vals[name] = int(val)
    if thresh_vals["margin_public_over_standard"] < 1:
        raise CertTemplatePolicyError("margin_public_over_standard must be >= 1 for tie-safe demotion")
    if thresh_vals["margin_batch_over_standard"] < 1:
        raise CertTemplatePolicyError(
            "margin_batch_over_standard must be >= 1 for tie-safe classification"
        )

    scale_int = parsed.get("scale_int")
    if not _is_strict_int(scale_int) or int(scale_int) <= 0:
        raise CertTemplatePolicyError("Policy scale_int must be a positive integer")

    raw_lp = parsed.get("linkage_policy")
    if not isinstance(raw_lp, dict):
        raise CertTemplatePolicyError("Policy linkage_policy must be an object")
    lp_map = _validate_linkage_policy(raw_lp)

    metadata = parsed.get("metadata")
    meta_dict = dict(metadata) if isinstance(metadata, dict) else {}

    return CertTemplatePolicy(
        schema_version=SCHEMA_VERSION,
        self_sha256=declared_sha.lower(),
        classes=CLASSES,
        log2_q20=log2_tuple,
        feature_vocab=vocab_tuple,
        feature_index=feat_index,
        weights_int64=weights_map,
        bias_int64=bias_map,
        tau_public=thresh_vals["tau_public"],
        margin_public_over_standard=thresh_vals["margin_public_over_standard"],
        tau_batch=thresh_vals["tau_batch"],
        margin_batch_over_standard=thresh_vals["margin_batch_over_standard"],
        scale_int=int(scale_int),
        linkage_policy=lp_map,
        metadata=meta_dict,
    )


def load_policy(path_or_bytes: str | Path | bytes) -> CertTemplatePolicy:
    """Load and cryptographically validate a canonical R&D-11 policy JSON file or bytes."""
    if isinstance(path_or_bytes, bytes):
        return load_policy_bytes(path_or_bytes)
    if isinstance(path_or_bytes, (str, Path)):
        file_path = Path(path_or_bytes)
        try:
            raw_bytes = file_path.read_bytes()
        except OSError as exc:
            raise CertTemplatePolicyError("Failed to read policy file") from exc
        return load_policy_bytes(raw_bytes)
    raise CertTemplatePolicyError("Policy input must be a file path or UTF-8 bytes")


@functools.lru_cache(maxsize=1)
def _cached_bundled_cert_policy_bytes() -> bytes:
    return read_bundled_cert_policy_bytes(BUNDLED_CERT_TEMPLATE_POLICY_RESOURCE)


@functools.lru_cache(maxsize=1)
def load_bundled_cert_template_policy() -> CertTemplatePolicy:
    """Load and self-verify packaged ``fxapk/rules/cert_template_policy.v1.json``."""
    return load_policy_bytes(_cached_bundled_cert_policy_bytes())


def shannon_entropy_q20(
    text: str, log2_q20: Sequence[int] = LOG2_Q20
) -> int:
    """Exact integer Q20 Shannon entropy over the first 64 characters (zero float)."""
    sample = text[:64]
    length = len(sample)
    if length <= 1:
        return 0
    weighted_sum = 0
    for ch in set(sample):
        cnt = sample.count(ch)
        weighted_sum += cnt * log2_q20[cnt]
    h_q20 = log2_q20[length] - (weighted_sum // length)
    return h_q20 if h_q20 > 0 else 0


def _entropy_bucket(text: str, log2_q20: Sequence[int]) -> str:
    if not text:
        return "empty"
    h_q20 = shannon_entropy_q20(text, log2_q20)
    if h_q20 == 0:
        return "zero"
    if h_q20 < 1572864:
        return "very_low"
    if h_q20 < 2621440:
        return "low"
    if h_q20 < 3460301:
        return "med"
    if h_q20 < 4194304:
        return "high"
    return "very_high"


def _length_bucket(length: int) -> str:
    if length <= 0:
        return "0"
    if length == 1:
        return "1"
    if length <= 3:
        return "2_3"
    if length <= 6:
        return "4_6"
    if length <= 10:
        return "7_10"
    if length <= 16:
        return "11_16"
    if length <= 32:
        return "17_32"
    return "33p"


def _count_bucket_0_3p(count: int) -> str:
    if count <= 0:
        return "0"
    if count == 1:
        return "1"
    if count == 2:
        return "2"
    return "3p"


def _rdn_count_bucket(count: int) -> str:
    if count <= 0:
        return "0"
    if count >= 7:
        return "7p"
    return str(count)


def _has_consonant_run_ge5(text: str) -> bool:
    return _CONSONANT5_RE.search(text) is not None


def _is_pure_hex(text: str) -> bool:
    if _PURE_HEX_RE.match(text) is None:
        return False
    if _HAS_DIGIT_RE.search(text) is not None and _HAS_HEX_ALPHA_RE.search(text) is not None:
        return True
    return len(text) >= 8 and len(set(text.lower())) >= 4


def _is_mixed_alnum_random(text: str) -> bool:
    n = len(text)
    if n < 6 or not text.isascii() or not text.isalnum():
        return False
    if _HAS_ALPHA_RE.search(text) is None or _HAS_DIGIT_RE.search(text) is None:
        return False
    if _SIMPLE_WORD_NUM_RE.fullmatch(text):
        return False
    if len(_TRANSITION_RE.findall(text)) >= 2:
        return True
    if _HAS_UPPER_RE.search(text) is not None and _HAS_LOWER_RE.search(text) is not None:
        return True
    return n >= 8


def _is_title_case_multiword(text: str) -> bool:
    if " " not in text and "-" not in text and "_" not in text and "." not in text:
        return False
    parts = [p for p in _TITLE_SPLIT_RE.split(text) if p]
    if len(parts) < 2:
        return False
    title_count = 0
    corp_hit = False
    for part in parts:
        low = part.lower().rstrip(".")
        if low in _CORP_SUFFIXES:
            corp_hit = True
        if len(part) >= 2 and part[0].isupper() and _HAS_LOWER_RE.search(part[1:]) is not None:
            title_count += 1
    return title_count >= 2 or (title_count >= 1 and corp_hit)


def _is_domain_cn(text: str) -> bool:
    if "." not in text or " " in text or len(text) > 253:
        return False
    return _DOMAIN_CN_RE.fullmatch(text) is not None


def _is_non_ascii_text(text: str) -> bool:
    if text.isascii():
        return False
    return any(ord(ch) > 127 and ch.isalpha() for ch in text)


_EMPTY_RDN_STATS: dict[str, Any] = {
    "len_bucket": "0",
    "ent_bucket": "empty",
    "pure_lower": False,
    "pure_hex": False,
    "mixed_alnum_random": False,
    "consonant_run_ge5": False,
    "title_case_multiword": False,
    "domain_cn": False,
    "non_ascii_org": False,
    "coarse_charset": "empty",
    "is_random_like": False,
    "is_natural_like": False,
}


def _analyze_rdn_value(text: str, log2_q20: Sequence[int]) -> dict[str, Any]:
    val = text.strip()
    length = len(val)
    if length == 0:
        return _EMPTY_RDN_STATS

    len_bucket = _length_bucket(length)
    ent_bucket = _entropy_bucket(val, log2_q20)

    is_ascii = val.isascii()
    pure_lower = is_ascii and _PURE_LOWER_RE.match(val) is not None
    pure_upper = is_ascii and (not pure_lower) and _PURE_UPPER_RE.match(val) is not None
    pure_digits = is_ascii and val.isdigit()
    pure_hex = is_ascii and (not pure_digits) and _is_pure_hex(val)
    mixed_alnum_random = (
        is_ascii
        and (not pure_lower)
        and (not pure_upper)
        and (not pure_digits)
        and _is_mixed_alnum_random(val)
    )
    consonant_run_ge5 = _has_consonant_run_ge5(val)
    title_case_multiword = _is_title_case_multiword(val)
    domain_cn = is_ascii and _is_domain_cn(val)
    non_ascii_org = (not is_ascii) and _is_non_ascii_text(val)

    if length == 1:
        coarse = "single_char"
    elif domain_cn:
        coarse = "domain"
    elif non_ascii_org:
        coarse = "non_ascii"
    elif title_case_multiword:
        coarse = "title_multiword"
    elif pure_digits:
        coarse = "pure_digits"
    elif pure_hex:
        coarse = "pure_hex"
    elif mixed_alnum_random:
        coarse = "mixed_alnum_rand"
    elif pure_lower:
        coarse = "pure_lower"
    elif pure_upper:
        coarse = "pure_upper"
    else:
        coarse = "ascii_text"

    domain_random_label = False
    if domain_cn:
        first_label = val.lstrip("*.").split(".", 1)[0]
        if (
            _is_pure_hex(first_label)
            or _is_mixed_alnum_random(first_label)
            or _has_consonant_run_ge5(first_label)
        ):
            domain_random_label = True

    is_random_like = (
        pure_hex
        or mixed_alnum_random
        or consonant_run_ge5
        or domain_random_label
        or (pure_lower and length >= 8 and ent_bucket in {"high", "very_high"})
    )
    is_natural_like = (
        title_case_multiword
        or non_ascii_org
        or (domain_cn and not domain_random_label)
    )

    return {
        "len_bucket": len_bucket,
        "ent_bucket": ent_bucket,
        "pure_lower": pure_lower,
        "pure_hex": pure_hex,
        "mixed_alnum_random": mixed_alnum_random,
        "consonant_run_ge5": consonant_run_ge5,
        "title_case_multiword": title_case_multiword,
        "domain_cn": domain_cn,
        "non_ascii_org": non_ascii_org,
        "coarse_charset": coarse,
        "is_random_like": is_random_like,
        "is_natural_like": is_natural_like,
    }


def _strip_unescaped_whitespace(text: str) -> str:
    """Strip ONLY unescaped leading/trailing ASCII whitespace (respecting backslash parity)."""
    n = len(text)
    start = 0
    while start < n and text[start] in " \t\r\n":
        start += 1
    end = n
    while end > start and text[end - 1] in " \t\r\n":
        bs_count = 0
        k = end - 2
        while k >= start and text[k] == "\\":
            bs_count += 1
            k -= 1
        if bs_count % 2 == 1:
            break
        end -= 1
    return text[start:end]


def _split_unescaped(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_quotes = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            if i + 1 < n:
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
            i += 1
            continue
        if ch == sep and not in_quotes:
            parts.append(_strip_unescaped_whitespace("".join(buf)))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    tail = _strip_unescaped_whitespace("".join(buf))
    if tail:
        parts.append(tail)
    return [part for part in parts if part]


def _unescape_rfc4514_value(raw_val: str) -> str:
    text = _strip_unescaped_whitespace(raw_val)
    if not text:
        return ""
    if "\\" not in text and '"' not in text:
        return text
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]

    out_chars: list[str] = []
    hex_bytes = bytearray()
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            if i + 2 < n and text[i + 1] in _HEX_CHARS and text[i + 2] in _HEX_CHARS:
                hex_bytes.append(int(text[i + 1 : i + 3], 16))
                i += 3
                continue
            if hex_bytes:
                out_chars.append(hex_bytes.decode("utf-8", errors="replace"))
                hex_bytes.clear()
            out_chars.append(text[i + 1])
            i += 2
            continue
        if hex_bytes:
            out_chars.append(hex_bytes.decode("utf-8", errors="replace"))
            hex_bytes.clear()
        out_chars.append(ch)
        i += 1
    if hex_bytes:
        out_chars.append(hex_bytes.decode("utf-8", errors="replace"))
    return "".join(out_chars)


def _parse_dn_groups(dn_text: str) -> list[tuple[tuple[str, str], ...]]:
    text = _strip_unescaped_whitespace(dn_text)
    if not text:
        return []

    def _to_ava(raw_item: str) -> tuple[str, str] | None:
        if "=" not in raw_item:
            return None
        raw_tag, raw_val = raw_item.split("=", 1)
        norm_tag = _RDN_TAG_ALIASES.get(raw_tag.strip().upper(), "OTHER")
        return (norm_tag, _unescape_rfc4514_value(raw_val))

    if text[0] == "/" and "=" in text:
        if "\\" not in text and '"' not in text and "+" not in text:
            groups: list[tuple[tuple[str, str], ...]] = []
            for seg in text[1:].split("/"):
                seg_s = seg.strip()
                if not seg_s or "=" not in seg_s:
                    continue
                raw_tag, raw_val = seg_s.split("=", 1)
                norm_tag = _RDN_TAG_ALIASES.get(raw_tag.strip().upper(), "OTHER")
                groups.append(((norm_tag, raw_val.strip()),))
            return groups
        rdn_strs = _split_unescaped(text[1:], "/")
    elif '"' not in text and "\\" not in text and "+" not in text:
        groups = []
        for seg in text.split(","):
            seg_s = seg.strip()
            if not seg_s or "=" not in seg_s:
                continue
            raw_tag, raw_val = seg_s.split("=", 1)
            norm_tag = _RDN_TAG_ALIASES.get(raw_tag.strip().upper(), "OTHER")
            groups.append(((norm_tag, raw_val.strip()),))
        return groups
    else:
        rdn_strs = _split_unescaped(text, ",")

    groups = []
    for rdn_str in rdn_strs:
        ava_strs = _split_unescaped(rdn_str, "+") if "+" in rdn_str else [rdn_str]
        avas: list[tuple[str, str]] = []
        for ava_s in ava_strs:
            parsed = _to_ava(ava_s)
            if parsed is not None:
                avas.append(parsed)
        if avas:
            if len(avas) > 1:
                avas.sort(key=lambda item: (item[0], item[1].lower(), item[1]))
            groups.append(tuple(avas))
    return groups


def _parse_dn(dn_text: str) -> list[tuple[str, str]]:
    return [ava for grp in _parse_dn_groups(dn_text) for ava in grp]


def _canonical_dn_groups_key(
    groups: Sequence[Sequence[tuple[str, str]]],
) -> tuple[tuple[tuple[str, str], ...], ...]:
    return tuple(
        tuple(sorted((tag, val.lower()) for tag, val in grp))
        for grp in groups
    )


def _try_parse_iso_utc(text: str) -> datetime.datetime | None:
    try:
        iso_text = f"{text[:-1]}+00:00" if text.endswith(("Z", "z")) else text
        dt = datetime.datetime.fromisoformat(iso_text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    if dt.tzinfo is datetime.timezone.utc:
        return dt
    return dt.astimezone(datetime.timezone.utc)


def _try_strptime_utc(text: str, fmt: str) -> datetime.datetime | None:
    try:
        dt = datetime.datetime.strptime(text, fmt)
    except ValueError:
        return None
    return dt.replace(tzinfo=datetime.timezone.utc)


def _parse_datetime(value: object) -> datetime.datetime | None:
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=datetime.timezone.utc)
        return value.astimezone(datetime.timezone.utc)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    iso_dt = _try_parse_iso_utc(text)
    if iso_dt is not None:
        return iso_dt
    for fmt in _DT_FORMATS:
        parsed_dt = _try_strptime_utc(text, fmt)
        if parsed_dt is not None:
            return parsed_dt
    return None


def _parse_hex_string_strict(value: object) -> int | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower().replace(":", "").replace(" ", "")
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not cleaned or not all(ch in _HEX_CHARS for ch in cleaned):
        return None
    try:
        return int(cleaned, 16)
    except ValueError:
        return None


def _parse_int_or_prefixed_hex(value: object) -> int | None:
    if _is_strict_int(value):
        return int(value)  # type: ignore[arg-type]
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    lowered = text.lower()
    if lowered.startswith("0x") or ":" in lowered:
        return _parse_hex_string_strict(text)
    if lowered.startswith("-0x"):
        parsed_pos = _parse_hex_string_strict(lowered[1:])
        return -parsed_pos if parsed_pos is not None else None
    body = text[1:] if text[0] in "+-" else text
    if body and body.isascii() and body.isdigit():
        try:
            return int(text, 10)
        except ValueError:
            return None
    return None


def _parse_serial_int(cert_dict: Mapping[str, Any]) -> int | None:
    if "serial_int" in cert_dict and cert_dict["serial_int"] is not None:
        parsed = _parse_int_or_prefixed_hex(cert_dict["serial_int"])
        if parsed is not None:
            return parsed
    if "serial_hex" in cert_dict and cert_dict["serial_hex"] is not None:
        parsed = _parse_hex_string_strict(cert_dict["serial_hex"])
        if parsed is not None:
            return parsed
    if "serial" in cert_dict and cert_dict["serial"] is not None:
        return _parse_int_or_prefixed_hex(cert_dict["serial"])
    return None


def _serial_morphology(serial_val: int | None) -> tuple[str, str]:
    if serial_val is None:
        return "missing", "missing"
    if serial_val <= 0:
        return "0_1", "zero_or_neg"

    bit_len = serial_val.bit_length()
    nbytes = (bit_len + 7) // 8
    if nbytes <= 1:
        byte_bucket = "0_1"
    elif nbytes <= 4:
        byte_bucket = "2_4"
    elif nbytes <= 8:
        byte_bucket = "5_8"
    elif nbytes <= 15:
        byte_bucket = "9_15"
    elif nbytes == 16:
        byte_bucket = "16"
    elif nbytes <= 20:
        byte_bucket = "17_20"
    else:
        byte_bucket = "21p"

    hex_str = format(serial_val, "x")
    if serial_val <= 65535:
        pattern = "small_seq_le_65535"
    elif 1_200_000_000 <= serial_val <= 2_500_000_000:
        pattern = "epoch_sec"
    elif 1_200_000_000_000 <= serial_val <= 2_500_000_000_000:
        pattern = "epoch_ms"
    elif len(hex_str) >= 8 and (
        hex_str[:4] in _MAGIC_SERIAL_PREFIXES
        or len(set(hex_str)) <= 4
        or (hex_str.count("0") * 2 >= len(hex_str))
    ):
        pattern = "fixed_magic_msb"
    elif 128 <= bit_len <= 160 and len(set(hex_str)) >= 10:
        pattern = "rfc5280_high_entropy_128_159"
    else:
        pattern = "other_random"
    return byte_bucket, pattern


def _validity_morphology(
    not_before: object, not_after: object
) -> tuple[str, bool, bool, bool]:
    nb = _parse_datetime(not_before)
    na = _parse_datetime(not_after)
    if nb is None or na is None:
        return "missing_or_neg", False, False, False
    delta_td = na - nb
    delta_sec = delta_td.days * 86400 + delta_td.seconds
    if delta_sec < 0:
        return "missing_or_neg", False, False, False

    days = delta_sec // 86400
    rem = delta_sec % 86400
    exact_day_multiple = delta_sec > 0 and rem == 0
    ca_minus_one_sec = delta_sec > 0 and rem == 86399
    midnight_aligned = nb.hour == 0 and nb.minute == 0 and nb.second == 0

    if exact_day_multiple and days == 365:
        bucket = "exact_365"
    elif exact_day_multiple and days == 3650:
        bucket = "exact_3650"
    elif exact_day_multiple and days == 7300:
        bucket = "exact_7300"
    elif exact_day_multiple and 9125 <= days <= 10000:
        bucket = "exact_9125_10000"
    elif exact_day_multiple and days in {36500, 36524, 36525}:
        bucket = "exact_36500"
    elif days < 30:
        bucket = "lt30"
    elif days <= 90:
        bucket = "30_90"
    elif days <= 398:
        bucket = "91_398"
    elif days <= 825:
        bucket = "399_825"
    else:
        bucket = "other_long"

    return bucket, exact_day_multiple, ca_minus_one_sec, midnight_aligned


def _normalize_pub_algo_bits(pub_algo: object, pub_bits: object) -> str:
    algo = str(pub_algo or "").strip().lower()
    bits = int(pub_bits) if _is_strict_int(pub_bits) else 0  # type: ignore[arg-type]
    if "ed25519" in algo or "eddsa" in algo:
        return "ed25519"
    if "ec" in algo:
        return "ec_p256_p384"
    if "rsa" in algo:
        if 0 < bits <= 1024:
            return "rsa_1024"
        if bits <= 2048:
            return "rsa_2048"
        return "rsa_3072_4096"
    if bits > 0:
        if bits <= 256:
            return "ec_p256_p384"
        if bits <= 1024:
            return "rsa_1024"
        if bits <= 2048:
            return "rsa_2048"
        return "rsa_3072_4096"
    return "unknown"


def _normalize_sig_algo(sig_algo: object) -> str:
    text = str(sig_algo or "").strip().lower().replace("-", "").replace("_", "")
    if not text:
        return "unknown"
    if "ed25519" in text:
        return "ed25519"
    if "ecdsa" in text:
        if "384" in text or "512" in text:
            return "sha384_ecdsa"
        return "sha256_ecdsa"
    if "md5" in text:
        return "md5_rsa"
    if "sha1" in text:
        return "sha1_rsa"
    if "384" in text or "512" in text:
        return "sha384_512_rsa"
    if "sha256" in text:
        return "sha256_rsa"
    return "unknown"


def _detect_public_scaffold_flags(
    *,
    subject_pairs: Sequence[tuple[str, str]],
    issuer_pairs: Sequence[tuple[str, str]],
    is_self_signed: bool,
    is_debug: bool,
    empty_rdn_count: int,
    single_char_rdn_count: int,
) -> dict[str, bool]:
    subj_map: dict[str, str] = {}
    for tag, val in subject_pairs:
        if tag not in subj_map:
            subj_map[tag] = val.strip().lower()
    iss_map: dict[str, str] = {}
    for tag, val in issuer_pairs:
        if tag not in iss_map:
            iss_map[tag] = val.strip().lower()

    cn_val = subj_map.get("CN", "")
    o_val = subj_map.get("O", "")
    ou_val = subj_map.get("OU", "")
    l_val = subj_map.get("L", "")
    st_val = subj_map.get("ST", "")
    c_val = subj_map.get("C", "")
    iss_o = iss_map.get("O", "")
    iss_cn = iss_map.get("CN", "")
    iss_ou = iss_map.get("OU", "")

    all_subj_vals = [val.strip().lower() for _tag, val in subject_pairs]
    all_iss_vals = [val.strip().lower() for _tag, val in issuer_pairs]
    combined_vals = all_subj_vals + all_iss_vals

    scaffold_aosp_debug = bool(
        is_debug
        or "android debug" in cn_val
        or "android debug" in iss_cn
        or "android debug" in ou_val
        or "uber-apk-signer" in ou_val
        or "uber-apk-signer" in cn_val
        or (cn_val == "android debug" and o_val == "android")
    )

    scaffold_aosp_platform = bool(
        is_self_signed
        and o_val == "android"
        and ou_val == "android"
        and (l_val == "mountain view" or st_val == "california")
        and c_val == "us"
        and cn_val in _AOSP_BUILD_CN_EXACT
    )

    scaffold_openssl_default = bool(
        "internet widgits" in o_val
        or st_val == "some-state"
        or o_val == "default company ltd"
        or l_val == "default city"
    )

    scaffold_apktool_repack = bool(
        any(
            marker in v
            for v in combined_vals
            for marker in ("apktool", "mt manager", "np manager", "signapk", "uber-apk-signer")
        )
    )

    scaffold_framework_debug = bool(
        is_self_signed
        and (
            cn_val in _FRAMEWORK_EXACT_VALUES
            or o_val in _FRAMEWORK_EXACT_VALUES
            or ou_val in _FRAMEWORK_EXACT_VALUES
        )
    )

    scaffold_mkcert_localhost = bool(
        "mkcert" in iss_o
        or "mkcert" in iss_ou
        or "mkcert" in o_val
        or (is_self_signed and cn_val in {"localhost", "localhost.localdomain"})
    )

    placeholder_hits = sum(1 for v in all_subj_vals if v in _PLACEHOLDER_EXACT_VALUES)
    all_empty = len(subject_pairs) > 0 and empty_rdn_count == len(subject_pairs)
    scaffold_generic_placeholder = bool(
        is_self_signed
        and (
            all_empty
            or single_char_rdn_count >= 3
            or placeholder_hits >= 2
            or (len(subject_pairs) == 0 and is_debug)
        )
    )

    return {
        "scaffold_aosp_debug": scaffold_aosp_debug,
        "scaffold_aosp_platform": scaffold_aosp_platform,
        "scaffold_openssl_default": scaffold_openssl_default,
        "scaffold_apktool_repack": scaffold_apktool_repack,
        "scaffold_framework_debug": scaffold_framework_debug,
        "scaffold_mkcert_localhost": scaffold_mkcert_localhost,
        "scaffold_generic_placeholder": scaffold_generic_placeholder,
    }


def _coerce_cert_mapping(cert_meta: Any) -> dict[str, Any]:
    if isinstance(cert_meta, Mapping):
        return dict(cert_meta)
    fields = (
        "subject",
        "issuer",
        "sha256",
        "not_before",
        "not_after",
        "is_debug",
        "schemes",
        "serial_hex",
        "serial_int",
        "serial",
        "pub_algo",
        "pub_bits",
        "sig_algo",
        "extension_oids",
        "basic_constraints_ca",
        "san_count",
        "cert_version",
    )
    out: dict[str, Any] = {}
    for name in fields:
        if hasattr(cert_meta, name):
            out[name] = getattr(cert_meta, name)
    return out


def _sanitize_enum(value: object, allowed: frozenset[str], default: str) -> str:
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned in allowed:
            return cleaned
    return default


def _require_bool(raw: Mapping[str, Any], field: str, default: bool = False) -> bool:
    if field not in raw:
        return default
    val = raw[field]
    if not isinstance(val, bool):
        raise CertTemplatePolicyError(
            f"Boolean structural field {field!r} must be a strict bool, got {type(val).__name__}"
        )
    return val


def _require_optional_bool(raw: Mapping[str, Any], field: str, default: bool = False) -> bool:
    if field not in raw or raw[field] is None:
        return default
    val = raw[field]
    if not isinstance(val, bool):
        raise CertTemplatePolicyError(
            f"Boolean field {field!r} must be a strict bool or None, got {type(val).__name__}"
        )
    return val


def _sanitize_rdn_order_sig(value: object) -> str:
    if not isinstance(value, str):
        return "EMPTY"
    text = value.strip()
    if not text or text.upper() == "EMPTY":
        return "EMPTY"
    raw_groups = text.split(">")
    if not raw_groups or len(raw_groups) > _MAX_RDN_GROUPS:
        return "OTHER"
    norm_groups: list[str] = []
    for grp in raw_groups:
        sub_tags = [seg.strip().upper() for seg in grp.split("+")]
        if (
            not sub_tags
            or len(sub_tags) > _MAX_RDN_SUBTAGS
            or any(seg not in _VALID_RDN_SEGMENTS for seg in sub_tags)
        ):
            return "OTHER"
        norm_groups.append("+".join(sorted(sub_tags)) if len(sub_tags) > 1 else sub_tags[0])
    return ">".join(norm_groups)


def _sanitize_ext_oid_combo_sig(value: object) -> str:
    if not isinstance(value, str):
        return "unknown"
    text = value.strip().lower()
    if text in {"none", "unknown"}:
        return text
    if not text:
        return "unknown"
    parts = [p.strip() for p in text.split("+")]
    if not parts or any(p not in _VALID_EXT_SHORT_TAGS for p in parts):
        return "unknown"
    return "+".join(sorted(set(parts)))


def _normalize_preextracted_structural(raw: Mapping[str, Any]) -> dict[str, Any]:
    scaffold_flags = {
        "scaffold_aosp_debug": _require_bool(raw, "scaffold_aosp_debug"),
        "scaffold_aosp_platform": _require_bool(raw, "scaffold_aosp_platform"),
        "scaffold_openssl_default": _require_bool(raw, "scaffold_openssl_default"),
        "scaffold_apktool_repack": _require_bool(raw, "scaffold_apktool_repack"),
        "scaffold_framework_debug": _require_bool(raw, "scaffold_framework_debug"),
        "scaffold_mkcert_localhost": _require_bool(raw, "scaffold_mkcert_localhost"),
        "scaffold_generic_placeholder": _require_bool(raw, "scaffold_generic_placeholder"),
    }
    any_scaffold = any(scaffold_flags.values())
    rdn_count_raw = raw.get("rdn_count", "0")
    rdn_count_b = (
        _rdn_count_bucket(int(rdn_count_raw))  # type: ignore[arg-type]
        if _is_strict_int(rdn_count_raw)
        else _sanitize_enum(rdn_count_raw, _VALID_RDN_COUNT_BUCKETS, "0")
    )
    empty_raw = raw.get("empty_rdn_count", "0")
    empty_b = (
        _count_bucket_0_3p(int(empty_raw))  # type: ignore[arg-type]
        if _is_strict_int(empty_raw)
        else _sanitize_enum(empty_raw, _VALID_COUNT_0_3P, "0")
    )
    single_raw = raw.get("single_char_rdn_count", "0")
    single_b = (
        _count_bucket_0_3p(int(single_raw))  # type: ignore[arg-type]
        if _is_strict_int(single_raw)
        else _sanitize_enum(single_raw, _VALID_COUNT_0_3P, "0")
    )
    rand_raw = raw.get("random_like_rdn_count", "0")
    rand_b = (
        _count_bucket_0_3p(int(rand_raw))  # type: ignore[arg-type]
        if _is_strict_int(rand_raw)
        else _sanitize_enum(rand_raw, _VALID_COUNT_0_3P, "0")
    )
    nat_raw = raw.get("natural_multiword_rdn_count", "0")
    nat_b = (
        _count_bucket_0_3p(int(nat_raw))  # type: ignore[arg-type]
        if _is_strict_int(nat_raw)
        else _sanitize_enum(nat_raw, _VALID_COUNT_0_3P, "0")
    )

    apk_v1_only = _require_bool(raw, "apk_v1_only")
    apk_v2_or_v3 = _require_bool(raw, "apk_v2_or_v3")
    default_apk_profile = (
        "apk_v2_or_v3"
        if apk_v2_or_v3
        else ("apk_v1_only" if apk_v1_only else "tls_or_none")
    )

    return {
        "rdn_count": rdn_count_b,
        "rdn_order_sig": _sanitize_rdn_order_sig(raw.get("rdn_order_sig", "EMPTY")),
        "is_self_signed": _require_bool(raw, "is_self_signed"),
        "cn_equals_o": _require_bool(raw, "cn_equals_o"),
        "o_equals_ou": _require_bool(raw, "o_equals_ou"),
        "all_rdn_same_len": _require_bool(raw, "all_rdn_same_len"),
        "empty_rdn_count": empty_b,
        "single_char_rdn_count": single_b,
        "cn_len_bucket": _sanitize_enum(raw.get("cn_len_bucket"), _VALID_LEN_BUCKETS, "0"),
        "o_len_bucket": _sanitize_enum(raw.get("o_len_bucket"), _VALID_LEN_BUCKETS, "0"),
        "ou_len_bucket": _sanitize_enum(raw.get("ou_len_bucket"), _VALID_LEN_BUCKETS, "0"),
        "cn_ent_bucket": _sanitize_enum(raw.get("cn_ent_bucket"), _VALID_ENT_BUCKETS, "empty"),
        "o_ent_bucket": _sanitize_enum(raw.get("o_ent_bucket"), _VALID_ENT_BUCKETS, "empty"),
        "ou_ent_bucket": _sanitize_enum(raw.get("ou_ent_bucket"), _VALID_ENT_BUCKETS, "empty"),
        "cn_coarse_charset": _sanitize_enum(
            raw.get("cn_coarse_charset"), _VALID_COARSE_CHARSETS, "empty"
        ),
        "o_coarse_charset": _sanitize_enum(
            raw.get("o_coarse_charset"), _VALID_COARSE_CHARSETS, "empty"
        ),
        "ou_coarse_charset": _sanitize_enum(
            raw.get("ou_coarse_charset"), _VALID_COARSE_CHARSETS, "empty"
        ),
        "cn_pure_lower": _require_bool(raw, "cn_pure_lower"),
        "cn_pure_hex": _require_bool(raw, "cn_pure_hex"),
        "cn_mixed_alnum_random": _require_bool(raw, "cn_mixed_alnum_random"),
        "cn_consonant_run_ge5": _require_bool(raw, "cn_consonant_run_ge5"),
        "cn_title_case_multiword": _require_bool(raw, "cn_title_case_multiword"),
        "cn_domain_cn": _require_bool(raw, "cn_domain_cn"),
        "cn_non_ascii_org": _require_bool(raw, "cn_non_ascii_org"),
        "o_pure_lower": _require_bool(raw, "o_pure_lower"),
        "o_pure_hex": _require_bool(raw, "o_pure_hex"),
        "o_mixed_alnum_random": _require_bool(raw, "o_mixed_alnum_random"),
        "o_consonant_run_ge5": _require_bool(raw, "o_consonant_run_ge5"),
        "o_title_case_multiword": _require_bool(raw, "o_title_case_multiword"),
        "o_non_ascii_org": _require_bool(raw, "o_non_ascii_org"),
        "ou_pure_lower": _require_bool(raw, "ou_pure_lower"),
        "ou_pure_hex": _require_bool(raw, "ou_pure_hex"),
        "ou_mixed_alnum_random": _require_bool(raw, "ou_mixed_alnum_random"),
        "ou_consonant_run_ge5": _require_bool(raw, "ou_consonant_run_ge5"),
        "ou_title_case_multiword": _require_bool(raw, "ou_title_case_multiword"),
        "ou_non_ascii_org": _require_bool(raw, "ou_non_ascii_org"),
        "random_like_rdn_count": rand_b,
        "natural_multiword_rdn_count": nat_b,
        **scaffold_flags,
        "any_scaffold_flag": any_scaffold,
        "serial_byte_len_bucket": _sanitize_enum(
            raw.get("serial_byte_len_bucket"), _VALID_SERIAL_LEN_BUCKETS, "missing"
        ),
        "serial_msb_pattern": _sanitize_enum(
            raw.get("serial_msb_pattern"), _VALID_SERIAL_MSB_PATTERNS, "missing"
        ),
        "validity_days_bucket": _sanitize_enum(
            raw.get("validity_days_bucket"), _VALID_VALIDITY_BUCKETS, "missing_or_neg"
        ),
        "exact_day_multiple": _require_bool(raw, "exact_day_multiple"),
        "ca_minus_one_sec": _require_bool(raw, "ca_minus_one_sec"),
        "midnight_aligned": _require_bool(raw, "midnight_aligned"),
        "pub_algo_bits": _sanitize_enum(
            raw.get("pub_algo_bits"), _VALID_PUB_ALGO_BITS, "unknown"
        ),
        "sig_algo_norm": _sanitize_enum(raw.get("sig_algo_norm"), _VALID_SIG_ALGO, "unknown"),
        "v1_no_extensions": _require_bool(raw, "v1_no_extensions"),
        "ca_true_self_signed": _require_bool(raw, "ca_true_self_signed"),
        "has_aia_1_3_6_1_5_5_7_1_1": _require_bool(raw, "has_aia_1_3_6_1_5_5_7_1_1"),
        "has_ct_sct_1_3_6_1_4_1_11129_2_4_2": _require_bool(
            raw, "has_ct_sct_1_3_6_1_4_1_11129_2_4_2"
        ),
        "has_ski_2_5_29_14": _require_bool(raw, "has_ski_2_5_29_14"),
        "has_aki_2_5_29_35": _require_bool(raw, "has_aki_2_5_29_35"),
        "has_san_2_5_29_17": _require_bool(raw, "has_san_2_5_29_17"),
        "has_eku_2_5_29_37": _require_bool(raw, "has_eku_2_5_29_37"),
        "has_crldp_2_5_29_31": _require_bool(raw, "has_crldp_2_5_29_31"),
        "ext_oid_combo_sig": _sanitize_ext_oid_combo_sig(raw.get("ext_oid_combo_sig", "unknown")),
        "san_count_bucket": _sanitize_enum(raw.get("san_count_bucket"), _VALID_SAN_BUCKETS, "none"),
        "apk_v1_only": apk_v1_only,
        "apk_v2_or_v3": apk_v2_or_v3,
        "apk_scheme_profile": _sanitize_enum(
            raw.get("apk_scheme_profile"), _VALID_APK_PROFILES, default_apk_profile
        ),
    }


def _extract_from_cert_dict(
    raw: Mapping[str, Any],
    *,
    log2_q20: Sequence[int],
) -> dict[str, Any]:
    subject_str = str(raw.get("subject") or "")
    issuer_str = str(raw.get("issuer") or "")
    subject_groups = _parse_dn_groups(subject_str)
    same_raw_dn = bool(subject_str) and (subject_str == issuer_str)
    issuer_groups = subject_groups if same_raw_dn else _parse_dn_groups(issuer_str)

    if "is_self_signed" in raw and raw["is_self_signed"] is not None:
        is_self_signed = _require_optional_bool(raw, "is_self_signed")
    elif same_raw_dn:
        is_self_signed = True
    elif subject_groups and issuer_groups:
        is_self_signed = _canonical_dn_groups_key(subject_groups) == _canonical_dn_groups_key(
            issuer_groups
        )
    elif subject_str.strip() and issuer_str.strip():
        is_self_signed = subject_str.strip().lower() == issuer_str.strip().lower()
    else:
        is_self_signed = False

    if not subject_groups:
        rdn_order_sig = "EMPTY"
    elif len(subject_groups) > _MAX_RDN_GROUPS:
        rdn_order_sig = "OTHER"
    else:
        raw_rdn_sig = ">".join(
            "+".join(sorted(tag for tag, _v in grp))
            for grp in subject_groups if grp
        )
        rdn_order_sig = _sanitize_rdn_order_sig(raw_rdn_sig)
    rdn_count_b = _rdn_count_bucket(len(subject_groups))

    subject_pairs = [ava for grp in subject_groups for ava in grp]
    issuer_pairs = subject_pairs if same_raw_dn else [ava for grp in issuer_groups for ava in grp]

    first_by_tag: dict[str, str] = {}
    for tag, val in subject_pairs:
        if tag not in first_by_tag:
            first_by_tag[tag] = val

    cn_val = first_by_tag.get("CN", "")
    o_val = first_by_tag.get("O", "")
    ou_val = first_by_tag.get("OU", "")

    cn_equals_o = bool(cn_val and o_val and cn_val.lower() == o_val.lower())
    o_equals_ou = bool(o_val and ou_val and o_val.lower() == ou_val.lower())

    empty_rdn_count = sum(1 for _tag, val in subject_pairs if len(val) == 0)
    single_char_rdn_count = sum(1 for _tag, val in subject_pairs if len(val) == 1)

    non_c_nonempty_lens = [len(val) for tag, val in subject_pairs if tag != "C" and len(val) > 0]
    all_nonempty_lens = [len(val) for _tag, val in subject_pairs if len(val) > 0]
    all_rdn_same_len = bool(
        (len(non_c_nonempty_lens) >= 3 and len(set(non_c_nonempty_lens)) == 1)
        or (len(all_nonempty_lens) >= 3 and len(set(all_nonempty_lens)) == 1)
    )

    cn_stats = _EMPTY_RDN_STATS
    o_stats = _EMPTY_RDN_STATS
    ou_stats = _EMPTY_RDN_STATS
    seen_cn = False
    seen_o = False
    seen_ou = False
    random_like_cnt = 0
    natural_like_cnt = 0
    for tag, val in subject_pairs:
        if tag == "C" or not val:
            continue
        st = _analyze_rdn_value(val, log2_q20)
        if tag == "CN" and not seen_cn:
            cn_stats = st
            seen_cn = True
        elif tag == "O" and not seen_o:
            o_stats = st
            seen_o = True
        elif tag == "OU" and not seen_ou:
            ou_stats = st
            seen_ou = True
        if st["is_random_like"]:
            random_like_cnt += 1
        if st["is_natural_like"]:
            natural_like_cnt += 1

    scaffold_flags = _detect_public_scaffold_flags(
        subject_pairs=subject_pairs,
        issuer_pairs=issuer_pairs,
        is_self_signed=is_self_signed,
        is_debug=_require_optional_bool(raw, "is_debug"),
        empty_rdn_count=empty_rdn_count,
        single_char_rdn_count=single_char_rdn_count,
    )
    any_scaffold = any(scaffold_flags.values())

    serial_val = _parse_serial_int(raw)
    serial_byte_len_bucket, serial_msb_pattern = _serial_morphology(serial_val)

    (
        validity_days_bucket,
        exact_day_multiple,
        ca_minus_one_sec,
        midnight_aligned,
    ) = _validity_morphology(raw.get("not_before"), raw.get("not_after"))

    pub_algo_bits = _normalize_pub_algo_bits(raw.get("pub_algo"), raw.get("pub_bits"))
    sig_algo_norm = _normalize_sig_algo(raw.get("sig_algo"))

    raw_oids = raw.get("extension_oids")
    if isinstance(raw_oids, (list, tuple, set, frozenset)):
        oid_set = {
            str(item).strip() for item in raw_oids if isinstance(item, str) and item.strip()
        }
        v1_no_extensions = len(oid_set) == 0 or raw.get("cert_version") == 1
        present_short = [short for short, oid in _TRACKED_OIDS if oid in oid_set]
        ext_oid_combo_sig = "+".join(present_short) if present_short else "none"
    else:
        oid_set = set()
        v1_no_extensions = _require_optional_bool(raw, "v1_no_extensions") or (
            raw.get("cert_version") == 1
        )
        ext_oid_combo_sig = "none" if v1_no_extensions else "unknown"

    ca_true_self_signed = bool(
        is_self_signed and _require_optional_bool(raw, "basic_constraints_ca")
    )

    san_raw = raw.get("san_count")
    san_cnt = (
        int(san_raw)  # type: ignore[arg-type]
        if _is_strict_int(san_raw) and int(san_raw) > 0  # type: ignore[arg-type]
        else 0
    )
    if san_cnt == 0:
        san_count_bucket = "none"
    elif san_cnt == 1:
        san_count_bucket = "1"
    elif san_cnt <= 5:
        san_count_bucket = "2_5"
    else:
        san_count_bucket = "6p"

    raw_schemes = raw.get("schemes")
    schemes_norm = {
        str(s).strip().lower()
        for s in (raw_schemes if isinstance(raw_schemes, (list, tuple, set, frozenset)) else ())
        if isinstance(s, str) and s.strip()
    }
    has_v1 = "v1" in schemes_norm
    has_v2_or_v3 = bool(schemes_norm.intersection({"v2", "v3", "v3.1", "v4"}))
    apk_v1_only = has_v1 and not has_v2_or_v3
    apk_v2_or_v3 = has_v2_or_v3
    apk_scheme_profile = (
        "apk_v2_or_v3"
        if apk_v2_or_v3
        else ("apk_v1_only" if apk_v1_only else "tls_or_none")
    )

    return {
        "rdn_count": rdn_count_b,
        "rdn_order_sig": rdn_order_sig,
        "is_self_signed": is_self_signed,
        "cn_equals_o": cn_equals_o,
        "o_equals_ou": o_equals_ou,
        "all_rdn_same_len": all_rdn_same_len,
        "empty_rdn_count": _count_bucket_0_3p(empty_rdn_count),
        "single_char_rdn_count": _count_bucket_0_3p(single_char_rdn_count),
        "cn_len_bucket": cn_stats["len_bucket"],
        "o_len_bucket": o_stats["len_bucket"],
        "ou_len_bucket": ou_stats["len_bucket"],
        "cn_ent_bucket": cn_stats["ent_bucket"],
        "o_ent_bucket": o_stats["ent_bucket"],
        "ou_ent_bucket": ou_stats["ent_bucket"],
        "cn_coarse_charset": cn_stats["coarse_charset"],
        "o_coarse_charset": o_stats["coarse_charset"],
        "ou_coarse_charset": ou_stats["coarse_charset"],
        "cn_pure_lower": cn_stats["pure_lower"],
        "cn_pure_hex": cn_stats["pure_hex"],
        "cn_mixed_alnum_random": cn_stats["mixed_alnum_random"],
        "cn_consonant_run_ge5": cn_stats["consonant_run_ge5"],
        "cn_title_case_multiword": cn_stats["title_case_multiword"],
        "cn_domain_cn": cn_stats["domain_cn"],
        "cn_non_ascii_org": cn_stats["non_ascii_org"],
        "o_pure_lower": o_stats["pure_lower"],
        "o_pure_hex": o_stats["pure_hex"],
        "o_mixed_alnum_random": o_stats["mixed_alnum_random"],
        "o_consonant_run_ge5": o_stats["consonant_run_ge5"],
        "o_title_case_multiword": o_stats["title_case_multiword"],
        "o_non_ascii_org": o_stats["non_ascii_org"],
        "ou_pure_lower": ou_stats["pure_lower"],
        "ou_pure_hex": ou_stats["pure_hex"],
        "ou_mixed_alnum_random": ou_stats["mixed_alnum_random"],
        "ou_consonant_run_ge5": ou_stats["consonant_run_ge5"],
        "ou_title_case_multiword": ou_stats["title_case_multiword"],
        "ou_non_ascii_org": ou_stats["non_ascii_org"],
        "random_like_rdn_count": _count_bucket_0_3p(random_like_cnt),
        "natural_multiword_rdn_count": _count_bucket_0_3p(natural_like_cnt),
        **scaffold_flags,
        "any_scaffold_flag": any_scaffold,
        "serial_byte_len_bucket": serial_byte_len_bucket,
        "serial_msb_pattern": serial_msb_pattern,
        "validity_days_bucket": validity_days_bucket,
        "exact_day_multiple": exact_day_multiple,
        "ca_minus_one_sec": ca_minus_one_sec,
        "midnight_aligned": midnight_aligned,
        "pub_algo_bits": pub_algo_bits,
        "sig_algo_norm": sig_algo_norm,
        "v1_no_extensions": v1_no_extensions,
        "ca_true_self_signed": ca_true_self_signed,
        "has_aia_1_3_6_1_5_5_7_1_1": OID_AIA in oid_set,
        "has_ct_sct_1_3_6_1_4_1_11129_2_4_2": OID_CT_SCT in oid_set,
        "has_ski_2_5_29_14": OID_SKI in oid_set,
        "has_aki_2_5_29_35": OID_AKI in oid_set,
        "has_san_2_5_29_17": OID_SAN in oid_set,
        "has_eku_2_5_29_37": OID_EKU in oid_set,
        "has_crldp_2_5_29_31": OID_CRLDP in oid_set,
        "ext_oid_combo_sig": ext_oid_combo_sig,
        "san_count_bucket": san_count_bucket,
        "apk_v1_only": apk_v1_only,
        "apk_v2_or_v3": apk_v2_or_v3,
        "apk_scheme_profile": apk_scheme_profile,
    }


def _structural_to_feature_tokens(s: Mapping[str, Any]) -> list[str]:
    tokens: set[str] = {
        f"rdn_count:{s['rdn_count']}",
        f"rdn_order:{s['rdn_order_sig']}",
        f"self_signed:{int(bool(s['is_self_signed']))}",
        f"empty_rdn:{s['empty_rdn_count']}",
        f"single_char_rdn:{s['single_char_rdn_count']}",
        f"cn_len:{s['cn_len_bucket']}",
        f"o_len:{s['o_len_bucket']}",
        f"ou_len:{s['ou_len_bucket']}",
        f"cn_ent:{s['cn_ent_bucket']}",
        f"o_ent:{s['o_ent_bucket']}",
        f"ou_ent:{s['ou_ent_bucket']}",
        f"cn_charset:{s['cn_coarse_charset']}",
        f"o_charset:{s['o_coarse_charset']}",
        f"ou_charset:{s['ou_coarse_charset']}",
        f"rand_rdn_cnt:{s['random_like_rdn_count']}",
        f"nat_rdn_cnt:{s['natural_multiword_rdn_count']}",
        f"serial_len:{s['serial_byte_len_bucket']}",
        f"serial_msb:{s['serial_msb_pattern']}",
        f"validity:{s['validity_days_bucket']}",
        f"pub_algo:{s['pub_algo_bits']}",
        f"sig_algo:{s['sig_algo_norm']}",
        f"ext_combo:{s['ext_oid_combo_sig']}",
        f"san_cnt:{s['san_count_bucket']}",
        f"apk_scheme:{s['apk_scheme_profile']}",
    }

    bool_fields = (
        "cn_equals_o",
        "o_equals_ou",
        "all_rdn_same_len",
        "cn_pure_lower",
        "cn_pure_hex",
        "cn_mixed_alnum_random",
        "cn_consonant_run_ge5",
        "cn_title_case_multiword",
        "cn_domain_cn",
        "cn_non_ascii_org",
        "o_pure_lower",
        "o_pure_hex",
        "o_mixed_alnum_random",
        "o_consonant_run_ge5",
        "o_title_case_multiword",
        "o_non_ascii_org",
        "ou_pure_lower",
        "ou_pure_hex",
        "ou_mixed_alnum_random",
        "ou_consonant_run_ge5",
        "ou_title_case_multiword",
        "ou_non_ascii_org",
        "scaffold_aosp_debug",
        "scaffold_aosp_platform",
        "scaffold_openssl_default",
        "scaffold_apktool_repack",
        "scaffold_framework_debug",
        "scaffold_mkcert_localhost",
        "scaffold_generic_placeholder",
        "any_scaffold_flag",
        "exact_day_multiple",
        "ca_minus_one_sec",
        "midnight_aligned",
        "v1_no_extensions",
        "ca_true_self_signed",
        "has_aia_1_3_6_1_5_5_7_1_1",
        "has_ct_sct_1_3_6_1_4_1_11129_2_4_2",
        "has_ski_2_5_29_14",
        "has_aki_2_5_29_35",
        "has_san_2_5_29_17",
        "has_eku_2_5_29_37",
        "has_crldp_2_5_29_31",
        "apk_v1_only",
        "apk_v2_or_v3",
    )
    for field in bool_fields:
        if s.get(field):
            tokens.add(f"flag:{field}")

    is_ss = bool(s["is_self_signed"])
    any_scaf = bool(s["any_scaffold_flag"])
    has_rand = s["random_like_rdn_count"] != "0"
    has_nat = s["natural_multiword_rdn_count"] != "0"
    scripted_serial = s["serial_msb_pattern"] in {
        "small_seq_le_65535",
        "epoch_sec",
        "epoch_ms",
        "fixed_magic_msb",
    }
    has_ca_exts = bool(
        s["has_aia_1_3_6_1_5_5_7_1_1"]
        or s["has_ct_sct_1_3_6_1_4_1_11129_2_4_2"]
        or s["has_crldp_2_5_29_31"]
    )

    if is_ss and any_scaf:
        tokens.add("x:ss_scaffold")
    if not any_scaf:
        tokens.add("x:no_scaffold")
    if is_ss and has_rand and not any_scaf:
        tokens.add("x:ss_rand_no_scaffold")
    if is_ss and bool(s["exact_day_multiple"]) and has_rand:
        tokens.add("x:ss_exact_day_rand")
    if is_ss and bool(s["all_rdn_same_len"]) and not any_scaf:
        tokens.add("x:ss_same_len_no_scaffold")
    if is_ss and scripted_serial and not any_scaf:
        tokens.add("x:ss_scripted_serial")
    if is_ss and (bool(s["v1_no_extensions"]) or bool(s["ca_true_self_signed"])) and has_rand:
        tokens.add("x:ss_v1_or_ca_rand")
    if (not is_ss) and has_ca_exts and not any_scaf:
        tokens.add("x:ca_issued_exts")
    if is_ss and has_nat and (not any_scaf) and (not has_rand):
        tokens.add("x:ss_natural_clean")
    if bool(s["apk_v2_or_v3"]) and (not any_scaf) and (not has_rand):
        tokens.add("x:apk_v2v3_clean")
    if (
        is_ss
        and (not any_scaf)
        and (not has_rand)
        and (not scripted_serial)
        and (s["empty_rdn_count"] == "0")
        and (s["single_char_rdn_count"] == "0")
    ):
        tokens.add("x:ss_compliant_indie")

    return sorted(tokens)


def extract_cert_features(
    cert_meta: Any,
    *,
    log2_q20: Sequence[int] = LOG2_Q20,
) -> dict[str, Any]:
    """Extract pure structural, non-sensitive X.509 features (zero raw DN text retained)."""
    raw = _coerce_cert_mapping(cert_meta)
    if "subject" not in raw and "rdn_order_sig" in raw:
        struct = _normalize_preextracted_structural(raw)
    else:
        struct = _extract_from_cert_dict(raw, log2_q20=log2_q20)
    active_features = _structural_to_feature_tokens(struct)
    return {
        "structural": struct,
        "active_features": active_features,
    }


def compute_template_family_id(structural: Mapping[str, Any]) -> str:
    """Compute deterministic non-sensitive structural template family hash (zero raw DN text)."""
    canonical_tuple = [
        "fxapk.rd11.cert_tmpl.v1",
        str(structural["rdn_order_sig"]),
        bool(structural["is_self_signed"]),
        bool(structural["cn_equals_o"]),
        bool(structural["o_equals_ou"]),
        bool(structural["all_rdn_same_len"]),
        str(structural["empty_rdn_count"]),
        str(structural["single_char_rdn_count"]),
        str(structural["cn_len_bucket"]),
        str(structural["o_len_bucket"]),
        str(structural["ou_len_bucket"]),
        str(structural["cn_coarse_charset"]),
        str(structural["o_coarse_charset"]),
        str(structural["ou_coarse_charset"]),
        str(structural["serial_byte_len_bucket"]),
        str(structural["serial_msb_pattern"]),
        str(structural["validity_days_bucket"]),
        bool(structural["exact_day_multiple"]),
        bool(structural["ca_minus_one_sec"]),
        bool(structural["midnight_aligned"]),
        str(structural["pub_algo_bits"]),
        bool(structural["v1_no_extensions"]),
        bool(structural["ca_true_self_signed"]),
        str(structural["ext_oid_combo_sig"]),
        str(structural["apk_scheme_profile"]),
    ]
    encoded = json.dumps(canonical_tuple, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return "cert_tmpl_v1_" + hashlib.sha256(encoded).hexdigest()[:24]


def score_active_features_int64(
    active_features: Sequence[str],
    policy: CertTemplatePolicy,
) -> dict[str, int]:
    """Compute exact int64 class logits over deduplicated active binary feature tokens."""
    s_std = policy.bias_int64["standard_custom"]
    s_pub = policy.bias_int64["public_scaffold_default"]
    s_bat = policy.bias_int64["batch_scripted_template"]

    w_std = policy.weights_int64["standard_custom"]
    w_pub = policy.weights_int64["public_scaffold_default"]
    w_bat = policy.weights_int64["batch_scripted_template"]
    feat_idx = policy.feature_index

    for feat in tuple(dict.fromkeys(active_features)):
        idx = feat_idx.get(feat)
        if idx is not None:
            s_std += w_std[idx]
            s_pub += w_pub[idx]
            s_bat += w_bat[idx]

    return {
        "standard_custom": s_std,
        "public_scaffold_default": s_pub,
        "batch_scripted_template": s_bat,
    }


def decide_label_int64(
    scores_int64: Mapping[str, int],
    policy: CertTemplatePolicy,
) -> str:
    """Apply conservative tie-safe int64 decision rule."""
    s_std = scores_int64["standard_custom"]
    s_pub = scores_int64["public_scaffold_default"]
    s_bat = scores_int64["batch_scripted_template"]

    if (
        s_pub >= policy.tau_public
        and (s_pub - s_std) >= policy.margin_public_over_standard
        and s_pub >= s_bat
    ):
        return "public_scaffold_default"
    if (
        s_bat >= policy.tau_batch
        and (s_bat - s_std) >= policy.margin_batch_over_standard
    ):
        return "batch_scripted_template"
    return "standard_custom"


def classify_certificate(
    cert_meta: Any,
    policy: CertTemplatePolicy | None = None,
) -> dict[str, Any]:
    """Classify one offline certificate into standard_custom / public_scaffold_default / batch_scripted_template."""
    resolved_policy = load_bundled_cert_template_policy() if policy is None else policy
    if not isinstance(resolved_policy, CertTemplatePolicy):
        raise CertTemplatePolicyError("policy must be a CertTemplatePolicy")
    extracted = extract_cert_features(cert_meta, log2_q20=resolved_policy.log2_q20)
    structural = extracted["structural"]
    active_features = extracted["active_features"]

    scores = score_active_features_int64(active_features, resolved_policy)
    predicted_label = decide_label_int64(scores, resolved_policy)

    demote_signing_anchor = predicted_label == "public_scaffold_default"
    template_family_id: str | None = (
        compute_template_family_id(structural)
        if predicted_label == "batch_scripted_template"
        else None
    )

    lp = dict(resolved_policy.linkage_policy)
    if predicted_label == "public_scaffold_default":
        linkage_action: dict[str, Any] = {
            "action": "demote_signing_to_weak_sign",
            "exclude_reason": "public-scaffold-certificate",
            "signing_exact_weight_override": 0,
            "asymmetric_pair_demotion": True,
            "template_family_weight": 0,
            "is_strong_family": False,
            "score_caps": lp,
        }
    elif predicted_label == "batch_scripted_template":
        linkage_action = {
            "action": "attach_weak_template_family_hint",
            "exclude_reason": None,
            "signing_exact_weight_override": None,
            "asymmetric_pair_demotion": False,
            "template_family_weight": lp["template_family_weak_weight"],
            "is_strong_family": False,
            "score_caps": lp,
        }
    else:
        linkage_action = {
            "action": "preserve_signing_anchor_policy",
            "exclude_reason": None,
            "signing_exact_weight_override": None,
            "asymmetric_pair_demotion": False,
            "template_family_weight": 0,
            "is_strong_family": False,
            "score_caps": lp,
        }

    return {
        "decision_kind": "heuristic_candidate",
        "heuristic_strength": "weak",
        "advisory_only": True,
        "predicted_label": predicted_label,
        "scores_int64": scores,
        "demote_signing_anchor": demote_signing_anchor,
        "template_family_id": template_family_id,
        "is_strong_signing_anchor_equivalent": False,
        "identity_proof": False,
        "ownership_verified": False,
        "attribution_inferred": False,
        "policy_sha256": resolved_policy.self_sha256,
        "linkage_policy_action": linkage_action,
    }


def normalize_supplied_cert_template_evidence(
    raw_evidence: Any,
    policy: CertTemplatePolicy | None = None,
) -> dict[str, Any] | None:
    """Validate or classify already-supplied offline certificate evidence into a safe weak hint."""
    if raw_evidence is None:
        return None
    if isinstance(raw_evidence, Mapping) and "predicted_label" in raw_evidence:
        label = raw_evidence.get("predicted_label")
        demote = raw_evidence.get("demote_signing_anchor")
        if (
            not isinstance(label, str)
            or label not in CLASSES
            or not isinstance(demote, bool)
            or demote != (label == "public_scaffold_default")
        ):
            return None
        tmpl_id = raw_evidence.get("template_family_id")
        if label == "batch_scripted_template":
            if not isinstance(tmpl_id, str) or TEMPLATE_FAMILY_ID_RE.fullmatch(tmpl_id) is None:
                return None
            clean_tmpl: str | None = tmpl_id
        else:
            if tmpl_id is not None:
                return None
            clean_tmpl = None
        return {
            "decision_kind": "heuristic_candidate",
            "heuristic_strength": "weak",
            "advisory_only": True,
            "predicted_label": label,
            "demote_signing_anchor": demote,
            "template_family_id": clean_tmpl,
            "is_strong_signing_anchor_equivalent": False,
            "identity_proof": False,
            "ownership_verified": False,
            "attribution_inferred": False,
        }

    if isinstance(raw_evidence, Mapping) and isinstance(raw_evidence.get("cert_template"), Mapping):
        nested = normalize_supplied_cert_template_evidence(
            raw_evidence["cert_template"], policy=policy
        )
        if nested is not None:
            return nested

    coerced = _coerce_cert_mapping(raw_evidence)
    if not coerced or (
        "subject" not in coerced
        and "issuer" not in coerced
        and "rdn_order_sig" not in coerced
        and "is_debug" not in coerced
    ):
        return None

    classified = classify_certificate(raw_evidence, policy=policy)
    return {
        "decision_kind": "heuristic_candidate",
        "heuristic_strength": "weak",
        "advisory_only": True,
        "predicted_label": classified["predicted_label"],
        "demote_signing_anchor": classified["demote_signing_anchor"],
        "template_family_id": classified["template_family_id"],
        "is_strong_signing_anchor_equivalent": False,
        "identity_proof": False,
        "ownership_verified": False,
        "attribution_inferred": False,
        "policy_sha256": classified["policy_sha256"],
    }


def _resolve_linkage_policy(
    policy: CertTemplatePolicy | Mapping[str, Any] | None,
) -> dict[str, int]:
    if isinstance(policy, CertTemplatePolicy):
        return _validate_linkage_policy(policy.linkage_policy)
    if isinstance(policy, Mapping):
        nested = policy.get("linkage_policy")
        src = nested if isinstance(nested, Mapping) else policy
        return _validate_linkage_policy(src)
    return _validate_linkage_policy(DEFAULT_LINKAGE_POLICY)


def _validate_family_weights(
    families: Sequence[str] | Mapping[str, int] | set[str] | frozenset[str] | None,
    allowed_bounds: Mapping[str, tuple[int, int, int]],
    *,
    group_label: str,
) -> dict[str, int]:
    if not families:
        return {}
    if isinstance(families, (str, bytes)):
        raise CertTemplatePolicyError(
            f"{group_label} families must be a mapping or collection of family names, "
            f"not {type(families).__name__}"
        )
    out: dict[str, int] = {}
    if isinstance(families, Mapping):
        for name, weight in families.items():
            if not isinstance(name, str) or name.strip() not in allowed_bounds:
                raise CertTemplatePolicyError(
                    f"Unsupported {group_label} family (<redacted> {type(name).__name__}); "
                    f"allowed: {sorted(allowed_bounds)}"
                )
            norm = name.strip()
            lo, hi, _default = allowed_bounds[norm]
            if not _is_strict_int(weight) or not (lo <= int(weight) <= hi):
                raise CertTemplatePolicyError(
                    f"{group_label} family {norm!r} weight must be strict int in [{lo}, {hi}], "
                    f"got <redacted> ({type(weight).__name__})"
                )
            out[norm] = int(weight)
    else:
        for name in families:
            if not isinstance(name, str) or name.strip() not in allowed_bounds:
                raise CertTemplatePolicyError(
                    f"Unsupported {group_label} family (<redacted> {type(name).__name__}); "
                    f"allowed: {sorted(allowed_bounds)}"
                )
            norm = name.strip()
            _lo, _hi, default_w = allowed_bounds[norm]
            out[norm] = int(default_w)
    return out


def evaluate_ownership_gate(
    cert_pred: Mapping[str, Any],
    *,
    provider_sig_valid: bool,
    cdn_managed: bool,
    sha256_bound: bool,
    host_bound: bool,
) -> dict[str, Any]:
    """Evaluate certificate ownership gate strictly independent of classifier outputs."""
    if not isinstance(cert_pred, Mapping):
        raise CertTemplatePolicyError(
            f"cert_pred must be a mapping, got {type(cert_pred).__name__}"
        )

    raw_label = cert_pred.get("predicted_label")
    if raw_label is None:
        label_observed = "unknown"
    elif isinstance(raw_label, str) and (raw_label == "unknown" or raw_label in CLASSES):
        label_observed = raw_label
    else:
        raise CertTemplatePolicyError(
            f"cert_pred.predicted_label must be one of {(*CLASSES, 'unknown')} or None"
        )

    for field_name, val in (
        ("provider_sig_valid", provider_sig_valid),
        ("cdn_managed", cdn_managed),
        ("sha256_bound", sha256_bound),
        ("host_bound", host_bound),
    ):
        if not isinstance(val, bool):
            raise CertTemplatePolicyError(
                f"{field_name} must be a strict bool, got {type(val).__name__}"
            )

    verified = bool(provider_sig_valid and (not cdn_managed) and sha256_bound and host_bound)
    return {
        "ownership_verified": verified,
        "status": "verified" if verified else "unknown",
        "basis": (
            "signed_provider_statement"
            if verified
            else "independent_certificate_ownership_unverified"
        ),
        "classifier_label_observed": label_observed,
        "classifier_contributed_to_ownership": False,
        "identity_proof": False,
        "attribution_inferred": False,
    }


def _validate_pair_side_pred(pred: Mapping[str, Any], side_name: str) -> bool:
    if not isinstance(pred, Mapping):
        raise CertTemplatePolicyError(
            f"{side_name} must be a mapping, got {type(pred).__name__}"
        )
    label = pred.get("predicted_label")
    if not isinstance(label, str) or label not in CLASSES:
        raise CertTemplatePolicyError(
            f"{side_name}.predicted_label must be one of {CLASSES}, "
            f"got <redacted> ({type(label).__name__})"
        )
    if "demote_signing_anchor" not in pred:
        raise CertTemplatePolicyError(
            f"{side_name} missing required bool field 'demote_signing_anchor'"
        )
    demote = _require_bool(pred, "demote_signing_anchor")
    expected_demote = label == "public_scaffold_default"
    if demote != expected_demote:
        raise CertTemplatePolicyError(
            f"{side_name} inconsistent demote_signing_anchor={demote!r} "
            f"for predicted_label={label!r}"
        )
    return demote


def evaluate_pair_linkage_policy(
    left_pred: Mapping[str, Any],
    right_pred: Mapping[str, Any],
    exact_sha256_match: bool,
    other_strong_families: Sequence[str] | Mapping[str, int] | set[str] | frozenset[str] = (),
    medium_families: Sequence[str] | Mapping[str, int] | set[str] | frozenset[str] = (),
    policy: CertTemplatePolicy | Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate pairwise RD11 linkage policy bounds aligned with fxapk/core/linkage.py caps."""
    if not isinstance(exact_sha256_match, bool):
        raise CertTemplatePolicyError(
            f"exact_sha256_match must be a strict bool, got {type(exact_sha256_match).__name__}"
        )
    lp = _resolve_linkage_policy(policy)

    left_is_scaffold = _validate_pair_side_pred(left_pred, "left_pred")
    right_is_scaffold = _validate_pair_side_pred(right_pred, "right_pred")
    any_scaffold = left_is_scaffold or right_is_scaffold

    strong_weights = _validate_family_weights(
        other_strong_families,
        _ALLOWED_OTHER_STRONG_BOUNDS,
        group_label="other_strong",
    )
    medium_weights = _validate_family_weights(
        medium_families,
        _ALLOWED_MEDIUM_BOUNDS,
        group_label="medium",
    )

    strong_families: set[str] = set(strong_weights.keys())
    support_families: set[str] = set(strong_weights.keys()) | set(medium_weights.keys())
    excluded_evidence: list[dict[str, Any]] = []

    raw_score = sum(strong_weights.values()) + sum(medium_weights.values())

    if exact_sha256_match and not any_scaffold:
        signing_weight_awarded = lp["signing_exact_weight"]
        strong_families.add("signing")
        support_families.add("signing")
        raw_score += signing_weight_awarded
    else:
        signing_weight_awarded = 0
        if exact_sha256_match and any_scaffold:
            excluded_evidence.append(
                {
                    "family": "signing",
                    "kind": "certificate_sha256",
                    "weight": 0,
                    "reason": "public-scaffold-certificate",
                }
            )

    left_tmpl = left_pred.get("template_family_id")
    right_tmpl = right_pred.get("template_family_id")
    template_same = (
        isinstance(left_tmpl, str)
        and bool(left_tmpl)
        and isinstance(right_tmpl, str)
        and left_tmpl == right_tmpl
    )
    if template_same and (not exact_sha256_match) and (not any_scaffold):
        template_family_matched = True
        template_weight_awarded = lp["template_family_weak_weight"]
        support_families.add("cert_template")
        raw_score += template_weight_awarded
    else:
        template_family_matched = False
        template_weight_awarded = 0
        if template_same and exact_sha256_match and not any_scaffold:
            excluded_evidence.append(
                {
                    "family": "cert_template",
                    "kind": "template_family_id",
                    "weight": 0,
                    "reason": "subsumed-by-exact-signing-match",
                }
            )

    caps: list[dict[str, Any]] = []
    corroborating_non_strong = support_families - strong_families
    if not strong_families:
        cap = (
            lp["no_strong_single_cap"]
            if len(support_families) <= 1
            else lp["no_strong_multi_cap"]
        )
        caps.append(
            {
                "code": "no_strong_anchor",
                "cap": cap,
                "reason": (
                    "missing strong anchor family "
                    "(remote_config, native, or non-scaffold signing)"
                ),
            }
        )
    elif len(strong_families) == 1:
        cap = (
            lp["single_strong_corroborated_cap"]
            if corroborating_non_strong
            else lp["single_strong_cap"]
        )
        caps.append(
            {
                "code": "single_strong_family",
                "cap": cap,
                "reason": "only one independent strong evidence family",
            }
        )

    final_score = min([100, raw_score, *(item["cap"] for item in caps)])

    if len(support_families) <= 1:
        level = "single_anchor_review"
    elif final_score >= lp["multi_anchor_high_priority_threshold"]:
        level = "multi_anchor_high_priority"
    elif final_score >= lp["high_priority_threshold"]:
        level = "high_priority_family_candidate"
    elif final_score >= 50:
        level = "strong_technical_similarity"
    elif final_score >= 25:
        level = "review"
    else:
        level = "weak_hint"

    return {
        "decision_kind": "heuristic_candidate",
        "heuristic_strength": "weak",
        "advisory_only": True,
        "review_priority_score": final_score,
        "uncapped_score": raw_score,
        "level": level,
        "signing_weight_awarded": signing_weight_awarded,
        "template_weight_awarded": template_weight_awarded,
        "template_family_matched": template_family_matched,
        "asymmetric_scaffold_demoted": bool(exact_sha256_match and any_scaffold),
        "strong_families": sorted(strong_families),
        "support_families": sorted(support_families),
        "score_caps": caps,
        "excluded_evidence": excluded_evidence,
        "is_strong_signing_anchor_equivalent": False,
        "identity_proof": False,
        "ownership_verified": False,
        "attribution_inferred": False,
    }
