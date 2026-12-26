"""Bounded pure-stdlib RD7 linkage calibration loader and advisory ranker.

This module uses only the Python standard library and enforces:
1. Strict float-free canonical JSON v1 self-verification (UTF-8, Unicode NFC,
   zero Cc/Cf/Cs code points, int64 bounds, duplicate-key rejection, byte-exact
   canonical serialization, and SHA-256 content digest) for
   ``fxapk/rules/linkage_rule_calibration.v1.json``.
2. Immutable deterministic rule caps (39 / 49 / 59 / 69 / 79 / 89), specifically
   retaining caps 49 / 59 / 69 across all advisory rankings.
3. Clearly labeled weak heuristic advisory calibration outputs that never alter
   authoritative ``review_priority_score``, ``POLICY_DIGEST``, ``closure.status``,
   five-layer gates, or trigger automated actions.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass
import functools
import hashlib
import hmac
from importlib import resources as importlib_resources
import json
import logging
import math
from pathlib import Path
import re
from types import MappingProxyType
from typing import Any, NoReturn
import unicodedata

logger = logging.getLogger(__name__)

BUNDLED_RULE_CALIBRATION_RESOURCE = "linkage_rule_calibration.v1.json"
ADVISORY_SCORE_SEMANTICS = "advisory_calibrated_priority_not_probability"

BASELINE_RULE_CAPS: Mapping[str, int] = MappingProxyType(
    {
        "no_strong_single": 39,
        "no_strong_multi": 59,
        "single_strong": 69,
        "single_strong_corroborated": 89,
        "broad_shared_anchor_only": 49,
        "invalid_feature_fields": 79,
        "synthetic_sample_identity": 79,
        "repack_suspected": 69,
        "non_authoritative_input": 69,
    }
)

BASELINE_RULE_WEIGHTS: Mapping[str, Any] = MappingProxyType(
    {
        "remote_config_content": 60,
        "remote_config_url": 40,
        "native_base": 50,
        "native_step": 2,
        "native_max": 56,
        "signing": 45,
        "build_base": 30,
        "build_step": 5,
        "build_max": 35,
        "ioc": MappingProxyType({"url": 12, "domain": 8, "public_ip": 5, "other": 4}),
        "ioc_max": 20,
    }
)

_NATIVE_STRUCT_BASE_WEIGHT = 25
_NATIVE_STRUCT_STEP_WEIGHT = 2
_NATIVE_STRUCT_MAX_WEIGHT = 29
_PLATFORM_FAMILY_WEIGHT = 45
_TLS_FINGERPRINT_WEIGHT = 4
_TLS_FINGERPRINT_MAX_WEIGHT = 8
_PLATFORM_STRONG_FAMILIES = ("build_identity", "payment", "device")
_DEMOTABLE_PLATFORM_KINDS = frozenset(
    {"apple_enterprise_team_id", "go_build", "ios_udid_set", "merchant_id", "pdb_guid"}
)

_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
_INT64_MIN = -(2**63)
_INT64_MAX = 2**63 - 1
_MAX_JSON_NESTING_DEPTH = 256
_FORBIDDEN_UNICODE_CATEGORIES = frozenset({"Cc", "Cf", "Cs"})
_INVALID_GAP_STATUSES = frozenset({"observed_with_invalid_siblings", "invalid_only"})
_BROAD_FAMILIES = frozenset(
    {"native", "native_struct", "build", *(f"platform:{kind}" for kind in _DEMOTABLE_PLATFORM_KINDS)}
)

_RULE_ENGINE_FIELDS = frozenset(
    {
        "policy_id",
        "policy_digest",
        "result_schema_version",
        "feature_schema_version",
        "normalization_version",
    }
)
_WEIGHT_FIELDS = frozenset(
    {
        "remote_config_content",
        "remote_config_url",
        "native_base",
        "native_step",
        "native_max",
        "signing",
        "build_base",
        "build_step",
        "build_max",
        "ioc",
        "ioc_max",
    }
)
_IOC_WEIGHT_FIELDS = frozenset({"url", "domain", "public_ip", "other"})
_CAP_SCHEMA_FIELDS = frozenset(BASELINE_RULE_CAPS.keys())
_POLICY_ONLY_CAL_KEYS = frozenset(
    {"baseline_weights", "calibrated_weights", "baseline_caps", "calibrated_caps"}
)
_RULE_CAL_FIELDS = frozenset(
    {
        "schema_version",
        "artifact_kind",
        "experimental_synthetic_benchmark",
        "real_case_ledger_used",
        "training_mode",
        "seed",
        "preprocessing_scope",
        "rule_engine",
        "baseline_weights",
        "calibrated_weights",
        "baseline_caps",
        "calibrated_caps",
        "train_calibration_summary_bps",
        "test_summary_bps",
        "artifact_sha256",
    }
)
_TRAIN_CAL_BPS_FIELDS = frozenset(
    {
        "train_baseline_roc_auc_bps",
        "train_baseline_ap_bps",
        "train_calibrated_roc_auc_bps",
        "train_calibrated_ap_bps",
        "train_ap_gain_bps",
    }
)
_TEST_CAL_BPS_FIELDS = frozenset(
    {
        "test_baseline_roc_auc_bps",
        "test_baseline_ap_bps",
        "test_calibrated_roc_auc_bps",
        "test_calibrated_ap_bps",
    }
)


class RuleCalibrationValidationError(ValueError):
    """Raised when a rule-calibration artifact or advisory input violates policy contracts."""


def current_linkage_rule_contract() -> dict[str, str]:
    """Return the live deterministic rule-engine contract from fxapk.core.linkage."""
    from fxapk.core import linkage

    policy_digest, _policy_status = linkage._current_policy_metadata()
    return {
        "policy_id": linkage.POLICY_ID,
        "policy_digest": policy_digest,
        "result_schema_version": linkage.RESULT_SCHEMA_VERSION,
        "feature_schema_version": linkage.FEATURE_SCHEMA_VERSION,
        "normalization_version": linkage.NORMALIZATION_VERSION,
    }


def read_bundled_rule_bytes(filename: str) -> bytes:
    """Read a packaged rule file from ``fxapk/rules`` with package-data compatibility."""
    if not isinstance(filename, str) or not filename or "/" in filename or "\\" in filename:
        raise ValueError("rule filename must be a simple basename")
    try:
        resource = importlib_resources.files("fxapk").joinpath("rules", filename)
        return resource.read_bytes()
    except (FileNotFoundError, ModuleNotFoundError, OSError, TypeError) as exc:
        fallback = Path(__file__).resolve().parents[1] / "rules" / filename
        logger.debug("importlib.resources fallback for %s (%s)", filename, type(exc).__name__)
        return fallback.read_bytes()


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> NoReturn:
    raise ValueError("non-finite JSON constant")


def _reject_float(_value: str) -> NoReturn:
    raise RuleCalibrationValidationError("float_forbidden")


def _validate_nfc_string(value: str, path: str) -> None:
    if unicodedata.normalize("NFC", value) != value:
        raise RuleCalibrationValidationError(f"non_nfc_string at {path}")
    if any(unicodedata.category(ch) in _FORBIDDEN_UNICODE_CATEGORIES for ch in value):
        raise RuleCalibrationValidationError(f"forbidden_unicode_category at {path}")


def _validate_canonical_v1_value(value: object, path: str = "$") -> None:
    """Iteratively validate strict float-free NFC JSON v1 values."""
    stack: list[tuple[object, str, int]] = [(value, path, 0)]
    while stack:
        curr, curr_path, depth = stack.pop()
        if depth > _MAX_JSON_NESTING_DEPTH:
            raise RuleCalibrationValidationError(f"nesting_depth_exceeded at {curr_path}")
        if curr is None or isinstance(curr, bool):
            continue
        if isinstance(curr, str):
            _validate_nfc_string(curr, curr_path)
            continue
        if isinstance(curr, int):
            if not (_INT64_MIN <= curr <= _INT64_MAX):
                raise RuleCalibrationValidationError(f"integer_out_of_range at {curr_path}")
            continue
        if isinstance(curr, float):
            raise RuleCalibrationValidationError(f"float_forbidden at {curr_path}")
        if isinstance(curr, (list, tuple)):
            next_depth = depth + 1
            for item in curr:
                stack.append((item, f"{curr_path}[]", next_depth))
            continue
        if isinstance(curr, Mapping):
            next_depth = depth + 1
            for key, item in curr.items():
                if not isinstance(key, str):
                    raise RuleCalibrationValidationError(f"non_string_json_key at {curr_path}")
                _validate_nfc_string(key, f"{curr_path}.*")
                stack.append((item, f"{curr_path}.{key}", next_depth))
            continue
        raise RuleCalibrationValidationError(f"unsupported_json_type at {curr_path}")


def canonical_json_v1_bytes(value: object) -> bytes:
    """Encode a strict float-free NFC JSON value identically to canonical_json_v1."""
    _validate_canonical_v1_value(value)
    try:
        rendered = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (RecursionError, TypeError, ValueError, OverflowError) as exc:
        raise RuleCalibrationValidationError("invalid_json_value") from exc
    return rendered.encode("utf-8")


def parse_canonical_json_v1(text: str) -> object:
    """Parse strict float-free NFC JSON identically to parse_json_v1."""
    if not isinstance(text, str):
        raise RuleCalibrationValidationError("json_text_required")
    try:
        value = json.loads(
            text,
            object_pairs_hook=_unique_json_object,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except RuleCalibrationValidationError:
        raise
    except (json.JSONDecodeError, RecursionError, UnicodeError, ValueError, TypeError) as exc:
        raise RuleCalibrationValidationError("invalid_json") from exc
    _validate_canonical_v1_value(value)
    return value


def _exact_keys(
    value: Mapping[str, object],
    expected: frozenset[str],
    field: str,
) -> None:
    if set(value) != expected:
        raise RuleCalibrationValidationError(f"{field} fields do not match the schema")


def _nonnegative_int(value: object, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RuleCalibrationValidationError(f"{field} must be a non-negative integer")
    return value


def _bounded_int(value: object, low: int, high: int, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (low <= value <= high):
        raise RuleCalibrationValidationError(f"{field} must be an integer within {low}..{high}")
    return value


def _baseline_weights_plain() -> dict[str, Any]:
    return {
        **{k: v for k, v in BASELINE_RULE_WEIGHTS.items() if k != "ioc"},
        "ioc": dict(BASELINE_RULE_WEIGHTS["ioc"]),
    }


def validate_rule_calibration_weights_bounds(weights: object, field: str) -> None:
    """Enforce exact calibrated weight schema and positive bounded ranges."""
    if not isinstance(weights, Mapping):
        raise RuleCalibrationValidationError(f"{field} must be an object")
    _exact_keys(weights, _WEIGHT_FIELDS, field)
    rc_content = _bounded_int(
        weights["remote_config_content"], 1, 80, f"{field}.remote_config_content"
    )
    rc_url = _bounded_int(weights["remote_config_url"], 1, 80, f"{field}.remote_config_url")
    if rc_url > rc_content:
        raise RuleCalibrationValidationError(
            f"{field}.remote_config_url must not exceed remote_config_content"
        )
    native_base = _bounded_int(weights["native_base"], 1, 70, f"{field}.native_base")
    _bounded_int(weights["native_step"], 0, 10, f"{field}.native_step")
    native_max = _bounded_int(weights["native_max"], 1, 70, f"{field}.native_max")
    if native_base > native_max:
        raise RuleCalibrationValidationError(f"{field}.native_base must not exceed native_max")
    _bounded_int(weights["signing"], 1, 60, f"{field}.signing")
    build_base = _bounded_int(weights["build_base"], 1, 45, f"{field}.build_base")
    _bounded_int(weights["build_step"], 0, 10, f"{field}.build_step")
    build_max = _bounded_int(weights["build_max"], 1, 45, f"{field}.build_max")
    if build_base > build_max:
        raise RuleCalibrationValidationError(f"{field}.build_base must not exceed build_max")
    ioc = weights["ioc"]
    if not isinstance(ioc, Mapping):
        raise RuleCalibrationValidationError(f"{field}.ioc must be an object")
    _exact_keys(ioc, _IOC_WEIGHT_FIELDS, f"{field}.ioc")
    ioc_max = _bounded_int(weights["ioc_max"], 1, 30, f"{field}.ioc_max")
    w_other = _bounded_int(ioc["other"], 1, 30, f"{field}.ioc.other")
    w_ip = _bounded_int(ioc["public_ip"], 1, 30, f"{field}.ioc.public_ip")
    w_dom = _bounded_int(ioc["domain"], 1, 30, f"{field}.ioc.domain")
    w_url = _bounded_int(ioc["url"], 1, 30, f"{field}.ioc.url")
    if not (w_other <= w_ip <= w_dom <= w_url <= ioc_max):
        raise RuleCalibrationValidationError(
            f"{field}.ioc weights must obey other <= public_ip <= domain <= url <= ioc_max"
        )


def _validate_immutable_caps_block(caps: object, field: str) -> None:
    if not isinstance(caps, Mapping):
        raise RuleCalibrationValidationError(f"{field} must be an object")
    _exact_keys(caps, _CAP_SCHEMA_FIELDS, field)
    for code, expected_cap in BASELINE_RULE_CAPS.items():
        val = _nonnegative_int(caps[code], f"{field}.{code}")
        if val != expected_cap:
            raise RuleCalibrationValidationError(
                f"{field}.{code} must exactly equal immutable policy cap {expected_cap}"
            )


def compute_rule_calibration_sha256(doc: Mapping[str, object]) -> str:
    """Compute SHA-256 hex digest of canonical_json_v1_bytes without artifact_sha256."""
    unsigned = dict(doc)
    unsigned.pop("artifact_sha256", None)
    return hashlib.sha256(canonical_json_v1_bytes(unsigned)).hexdigest()


def _freeze_rule_weights(weights: Mapping[str, Any]) -> Mapping[str, Any]:
    ioc = weights["ioc"]
    if not isinstance(ioc, Mapping):
        raise RuleCalibrationValidationError("weights.ioc must be a mapping")
    return MappingProxyType(
        {
            **{str(k): int(v) for k, v in weights.items() if k != "ioc"},
            "ioc": MappingProxyType({str(k): int(v) for k, v in ioc.items()}),
        }
    )


def _freeze_int_mapping(mapping: Mapping[str, Any]) -> Mapping[str, int]:
    return MappingProxyType({str(k): int(v) for k, v in mapping.items()})


def _freeze_str_mapping(mapping: Mapping[str, Any]) -> Mapping[str, str]:
    return MappingProxyType({str(k): str(v) for k, v in mapping.items()})


def _validate_summary_bps(train_bps: object, test_bps: object) -> None:
    if not isinstance(train_bps, Mapping):
        raise RuleCalibrationValidationError("train_calibration_summary_bps must be an object")
    _exact_keys(train_bps, _TRAIN_CAL_BPS_FIELDS, "train_calibration_summary_bps")
    for key in (
        "train_baseline_roc_auc_bps",
        "train_baseline_ap_bps",
        "train_calibrated_roc_auc_bps",
        "train_calibrated_ap_bps",
    ):
        _bounded_int(train_bps[key], 0, 10_000, key)
    _bounded_int(train_bps["train_ap_gain_bps"], -10_000, 10_000, "train_ap_gain_bps")

    if not isinstance(test_bps, Mapping):
        raise RuleCalibrationValidationError("test_summary_bps must be an object")
    _exact_keys(test_bps, _TEST_CAL_BPS_FIELDS, "test_summary_bps")
    for key in _TEST_CAL_BPS_FIELDS:
        _bounded_int(test_bps[key], 0, 10_000, key)


@dataclass(frozen=True, slots=True)
class RuleCalibration:
    """Immutable, self-verified representation of ``linkage_rule_calibration.v1.json``."""

    schema_version: str
    artifact_kind: str
    experimental_synthetic_benchmark: bool
    real_case_ledger_used: bool
    training_mode: str
    seed: int
    preprocessing_scope: str
    rule_engine: Mapping[str, str]
    baseline_weights: Mapping[str, Any]
    calibrated_weights: Mapping[str, Any]
    baseline_caps: Mapping[str, int]
    calibrated_caps: Mapping[str, int]
    train_calibration_summary_bps: Mapping[str, int]
    test_summary_bps: Mapping[str, int]
    artifact_sha256: str

    def to_dict(self) -> dict[str, Any]:
        """Return a plain JSON-safe dictionary copy of this verified calibration artifact."""
        return {
            "schema_version": self.schema_version,
            "artifact_kind": self.artifact_kind,
            "experimental_synthetic_benchmark": self.experimental_synthetic_benchmark,
            "real_case_ledger_used": self.real_case_ledger_used,
            "training_mode": self.training_mode,
            "seed": int(self.seed),
            "preprocessing_scope": self.preprocessing_scope,
            "rule_engine": {str(k): str(v) for k, v in self.rule_engine.items()},
            "baseline_weights": {
                **{str(k): int(v) for k, v in self.baseline_weights.items() if k != "ioc"},
                "ioc": {str(k): int(v) for k, v in self.baseline_weights["ioc"].items()},
            },
            "calibrated_weights": {
                **{str(k): int(v) for k, v in self.calibrated_weights.items() if k != "ioc"},
                "ioc": {str(k): int(v) for k, v in self.calibrated_weights["ioc"].items()},
            },
            "baseline_caps": {str(k): int(v) for k, v in self.baseline_caps.items()},
            "calibrated_caps": {str(k): int(v) for k, v in self.calibrated_caps.items()},
            "train_calibration_summary_bps": {
                str(k): int(v) for k, v in self.train_calibration_summary_bps.items()
            },
            "test_summary_bps": {str(k): int(v) for k, v in self.test_summary_bps.items()},
            "artifact_sha256": self.artifact_sha256,
        }

    def __post_init__(self) -> None:
        if self.schema_version != "1.0":
            raise RuleCalibrationValidationError("unsupported rule calibration schema_version")
        if self.artifact_kind != "fxapk_linkage_rule_calibration":
            raise RuleCalibrationValidationError("unsupported rule calibration artifact_kind")
        if self.experimental_synthetic_benchmark is not True:
            raise RuleCalibrationValidationError("experimental_synthetic_benchmark must be true")
        if self.real_case_ledger_used is not False:
            raise RuleCalibrationValidationError("real_case_ledger_used must be false")
        if not isinstance(self.training_mode, str) or self.training_mode not in {
            "smoke",
            "cloud_full",
        }:
            raise RuleCalibrationValidationError("unsupported rule calibration training_mode")
        _bounded_int(self.seed, 0, 2**32 - 1, "seed")
        if self.preprocessing_scope != "train-partition-frozen-v1":
            raise RuleCalibrationValidationError(
                "preprocessing_scope must be train-partition-frozen-v1"
            )
        if not isinstance(self.rule_engine, Mapping):
            raise RuleCalibrationValidationError("rule_engine must be an object")
        _exact_keys(self.rule_engine, _RULE_ENGINE_FIELDS, "rule_engine")
        if dict(self.rule_engine) != current_linkage_rule_contract():
            raise RuleCalibrationValidationError("rule_engine contract mismatch")
        validate_rule_calibration_weights_bounds(self.baseline_weights, "baseline_weights")
        if {
            **{k: v for k, v in self.baseline_weights.items() if k != "ioc"},
            "ioc": dict(self.baseline_weights["ioc"]),
        } != _baseline_weights_plain():
            raise RuleCalibrationValidationError(
                "baseline_weights must exactly match policy baseline"
            )
        validate_rule_calibration_weights_bounds(self.calibrated_weights, "calibrated_weights")
        _validate_immutable_caps_block(self.baseline_caps, "baseline_caps")
        _validate_immutable_caps_block(self.calibrated_caps, "calibrated_caps")
        _validate_summary_bps(self.train_calibration_summary_bps, self.test_summary_bps)
        if (
            not isinstance(self.artifact_sha256, str)
            or _SHA256_RE.fullmatch(self.artifact_sha256) is None
        ):
            raise RuleCalibrationValidationError("artifact_sha256 must be a SHA-256 digest")
        expected_digest = compute_rule_calibration_sha256(self.to_dict())
        if not hmac.compare_digest(self.artifact_sha256, expected_digest):
            raise RuleCalibrationValidationError("rule calibration artifact_sha256 mismatch")
        object.__setattr__(self, "rule_engine", _freeze_str_mapping(self.rule_engine))
        object.__setattr__(self, "baseline_weights", _freeze_rule_weights(self.baseline_weights))
        object.__setattr__(
            self, "calibrated_weights", _freeze_rule_weights(self.calibrated_weights)
        )
        object.__setattr__(self, "baseline_caps", _freeze_int_mapping(self.baseline_caps))
        object.__setattr__(self, "calibrated_caps", _freeze_int_mapping(self.calibrated_caps))
        object.__setattr__(
            self,
            "train_calibration_summary_bps",
            _freeze_int_mapping(self.train_calibration_summary_bps),
        )
        object.__setattr__(self, "test_summary_bps", _freeze_int_mapping(self.test_summary_bps))


def validate_rule_calibration(parsed: Mapping[str, Any]) -> RuleCalibration:
    """Validate a parsed rule-calibration mapping and return an immutable RuleCalibration."""
    if not isinstance(parsed, Mapping):
        raise RuleCalibrationValidationError("rule calibration must be a JSON object")
    _exact_keys(parsed, _RULE_CAL_FIELDS, "rule_calibration")
    if parsed.get("schema_version") != "1.0":
        raise RuleCalibrationValidationError("unsupported rule calibration schema_version")
    if parsed.get("artifact_kind") != "fxapk_linkage_rule_calibration":
        raise RuleCalibrationValidationError("unsupported rule calibration artifact_kind")
    if parsed.get("experimental_synthetic_benchmark") is not True:
        raise RuleCalibrationValidationError("experimental_synthetic_benchmark must be true")
    if parsed.get("real_case_ledger_used") is not False:
        raise RuleCalibrationValidationError("real_case_ledger_used must be false")
    training_mode = parsed.get("training_mode")
    if not isinstance(training_mode, str) or training_mode not in {"smoke", "cloud_full"}:
        raise RuleCalibrationValidationError("unsupported rule calibration training_mode")
    seed = _bounded_int(parsed.get("seed"), 0, 2**32 - 1, "seed")
    if parsed.get("preprocessing_scope") != "train-partition-frozen-v1":
        raise RuleCalibrationValidationError("preprocessing_scope must be train-partition-frozen-v1")

    rule_engine = parsed.get("rule_engine")
    if not isinstance(rule_engine, Mapping):
        raise RuleCalibrationValidationError("rule_engine must be an object")
    _exact_keys(rule_engine, _RULE_ENGINE_FIELDS, "rule_engine")
    if dict(rule_engine) != current_linkage_rule_contract():
        raise RuleCalibrationValidationError("rule_engine contract mismatch")

    baseline_weights = parsed.get("baseline_weights")
    validate_rule_calibration_weights_bounds(baseline_weights, "baseline_weights")
    assert isinstance(baseline_weights, Mapping)
    if {
        **{k: v for k, v in baseline_weights.items() if k != "ioc"},
        "ioc": dict(baseline_weights["ioc"]),
    } != _baseline_weights_plain():
        raise RuleCalibrationValidationError("baseline_weights must exactly match policy baseline")

    calibrated_weights = parsed.get("calibrated_weights")
    validate_rule_calibration_weights_bounds(calibrated_weights, "calibrated_weights")
    assert isinstance(calibrated_weights, Mapping)
    baseline_caps = parsed.get("baseline_caps")
    calibrated_caps = parsed.get("calibrated_caps")
    _validate_immutable_caps_block(baseline_caps, "baseline_caps")
    _validate_immutable_caps_block(calibrated_caps, "calibrated_caps")
    assert isinstance(baseline_caps, Mapping) and isinstance(calibrated_caps, Mapping)

    train_bps = parsed.get("train_calibration_summary_bps")
    test_bps = parsed.get("test_summary_bps")
    _validate_summary_bps(train_bps, test_bps)
    assert isinstance(train_bps, Mapping) and isinstance(test_bps, Mapping)

    digest = parsed.get("artifact_sha256")
    if not isinstance(digest, str) or _SHA256_RE.fullmatch(digest) is None:
        raise RuleCalibrationValidationError("artifact_sha256 must be a SHA-256 digest")
    expected_digest = compute_rule_calibration_sha256(parsed)
    if not hmac.compare_digest(digest, expected_digest):
        raise RuleCalibrationValidationError("rule calibration artifact_sha256 mismatch")

    return RuleCalibration(
        schema_version="1.0",
        artifact_kind="fxapk_linkage_rule_calibration",
        experimental_synthetic_benchmark=True,
        real_case_ledger_used=False,
        training_mode=training_mode,
        seed=seed,
        preprocessing_scope="train-partition-frozen-v1",
        rule_engine=rule_engine,
        baseline_weights=baseline_weights,
        calibrated_weights=calibrated_weights,
        baseline_caps=baseline_caps,
        calibrated_caps=calibrated_caps,
        train_calibration_summary_bps=train_bps,
        test_summary_bps=test_bps,
        artifact_sha256=digest,
    )


def load_rule_calibration_bytes(raw_bytes: bytes) -> RuleCalibration:
    """Decode, verify canonical_json_v1 byte-exactness, and validate a RuleCalibration."""
    if not isinstance(raw_bytes, bytes):
        raise RuleCalibrationValidationError("rule calibration bytes required")
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise RuleCalibrationValidationError("rule calibration is not valid UTF-8") from exc
    parsed = parse_canonical_json_v1(text)
    if not isinstance(parsed, Mapping):
        raise RuleCalibrationValidationError("rule calibration must be a JSON object")
    if raw_bytes != canonical_json_v1_bytes(parsed):
        raise RuleCalibrationValidationError(
            "rule calibration input is not canonical_json_v1 byte-exact"
        )
    return validate_rule_calibration(parsed)


def load_rule_calibration(path_or_text: str | Path | bytes) -> RuleCalibration:
    """Load and strictly validate canonical JSON v1 into an immutable RuleCalibration."""
    if isinstance(path_or_text, bytes):
        return load_rule_calibration_bytes(path_or_text)
    if isinstance(path_or_text, Path):
        try:
            raw = path_or_text.read_bytes()
        except OSError as exc:
            raise RuleCalibrationValidationError(
                f"failed to read rule calibration file: {path_or_text}"
            ) from exc
        return load_rule_calibration_bytes(raw)
    if not isinstance(path_or_text, str):
        raise RuleCalibrationValidationError(
            "rule calibration input must be bytes, a Path, or canonical JSON text"
        )
    stripped = path_or_text.lstrip()
    if (
        "\x00" not in path_or_text
        and "\n" not in path_or_text
        and not stripped.startswith(("{", "["))
    ):
        candidate_path = Path(path_or_text)
        try:
            is_file = candidate_path.is_file()
        except OSError as exc:
            logger.debug("rule calibration path probe skipped: %s", type(exc).__name__)
            is_file = False
        if is_file:
            try:
                raw = candidate_path.read_bytes()
            except OSError as exc:
                raise RuleCalibrationValidationError(
                    f"failed to read rule calibration file: {path_or_text}"
                ) from exc
            return load_rule_calibration_bytes(raw)
    return load_rule_calibration_bytes(path_or_text.encode("utf-8"))


@functools.lru_cache(maxsize=1)
def _cached_bundled_calibration_bytes() -> bytes:
    return read_bundled_rule_bytes(BUNDLED_RULE_CALIBRATION_RESOURCE)


def load_bundled_rule_calibration() -> RuleCalibration:
    """Load and self-verify packaged ``fxapk/rules/linkage_rule_calibration.v1.json``."""
    return load_rule_calibration_bytes(_cached_bundled_calibration_bytes())


def normalize_broad_anchors(
    broad_anchors: Mapping[tuple[str, str], Any]
    | set[tuple[str, str]]
    | frozenset[tuple[str, str]]
    | None,
) -> frozenset[tuple[str, str]] | None:
    """Normalize optional trusted corpus broad-anchor context into an immutable set."""
    if broad_anchors is None:
        return None
    items: Any
    if isinstance(broad_anchors, Mapping):
        items = broad_anchors.keys()
    elif isinstance(broad_anchors, (set, frozenset)):
        items = broad_anchors
    else:
        raise RuleCalibrationValidationError(
            "broad_anchors must be a (family, value) mapping, set, frozenset, or None"
        )
    normalized: set[tuple[str, str]] = set()
    for key in items:
        if (
            not isinstance(key, tuple)
            or len(key) != 2
            or not isinstance(key[0], str)
            or key[0] not in _BROAD_FAMILIES
            or not isinstance(key[1], str)
            or not key[1]
        ):
            raise RuleCalibrationValidationError(
                "broad_anchors keys must be (family, non-empty value) pairs"
            )
        normalized.add((key[0], key[1]))
    return frozenset(normalized)


def _extract_embedded_broad_anchors(candidate: Mapping[str, object]) -> frozenset[tuple[str, str]]:
    caps = candidate.get("score_caps")
    if not isinstance(caps, list):
        return frozenset()
    found: set[tuple[str, str]] = set()
    for raw_cap in caps:
        if not isinstance(raw_cap, Mapping) or raw_cap.get("code") != "broad_shared_anchor_only":
            continue
        anchors = raw_cap.get("anchors")
        if not isinstance(anchors, list):
            continue
        for item in anchors:
            if not isinstance(item, Mapping):
                continue
            fam = item.get("family")
            kind = item.get("kind")
            val = item.get("value")
            if not isinstance(fam, str) or not isinstance(val, str) or not val:
                continue
            if fam == "native" and kind == "struct_sha256":
                found.add(("native_struct", val))
            elif fam in {"native", "build"}:
                found.add((fam, val))
    return frozenset(found)


def _state_int(state: Mapping[str, object], key: str, default: int = 0) -> int:
    val = state.get(key, default)
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise RuleCalibrationValidationError(f"state.{key} must be a non-negative integer")
    return val


def _state_bool(state: Mapping[str, object], key: str, default: bool = False) -> bool:
    val = state.get(key, default)
    if not isinstance(val, bool):
        raise RuleCalibrationValidationError(f"state.{key} must be boolean")
    return val


def _resolve_calibration_policy(
    rule_calibration: RuleCalibration | Mapping[str, object],
    *,
    use_calibrated: bool,
) -> tuple[Mapping[str, Any], Mapping[str, int]]:
    if isinstance(rule_calibration, RuleCalibration):
        expected_digest = compute_rule_calibration_sha256(rule_calibration.to_dict())
        if not hmac.compare_digest(rule_calibration.artifact_sha256, expected_digest):
            raise RuleCalibrationValidationError("rule calibration artifact_sha256 mismatch")
        if dict(rule_calibration.rule_engine) != current_linkage_rule_contract():
            raise RuleCalibrationValidationError("rule_engine contract mismatch")
        return (
            rule_calibration.calibrated_weights
            if use_calibrated
            else rule_calibration.baseline_weights,
            rule_calibration.calibrated_caps if use_calibrated else rule_calibration.baseline_caps,
        )
    if isinstance(rule_calibration, Mapping):
        if set(rule_calibration) == _POLICY_ONLY_CAL_KEYS:
            weights_key = "calibrated_weights" if use_calibrated else "baseline_weights"
            caps_key = "calibrated_caps" if use_calibrated else "baseline_caps"
            weights = rule_calibration[weights_key]
            caps = rule_calibration[caps_key]
            validate_rule_calibration_weights_bounds(weights, weights_key)
            assert isinstance(weights, Mapping)
            if not use_calibrated:
                if {
                    **{k: v for k, v in weights.items() if k != "ioc"},
                    "ioc": dict(weights["ioc"]),
                } != _baseline_weights_plain():
                    raise RuleCalibrationValidationError(
                        "baseline_weights must exactly match policy baseline"
                    )
            _validate_immutable_caps_block(caps, caps_key)
            assert isinstance(caps, Mapping)
            return weights, {str(k): int(v) for k, v in caps.items()}
        validated = validate_rule_calibration(dict(rule_calibration))
        return (
            validated.calibrated_weights if use_calibrated else validated.baseline_weights,
            validated.calibrated_caps if use_calibrated else validated.baseline_caps,
        )
    raise RuleCalibrationValidationError("rule_calibration must be a RuleCalibration or mapping")


def evaluate_calibrated_rule_state(
    state: Mapping[str, object],
    rule_calibration: RuleCalibration | Mapping[str, object],
    *,
    use_calibrated: bool = True,
) -> dict[str, Any]:
    """Evaluate exact integer uncapped_score, active score_caps, and final_score.

    Isomorphic to the formal Z3 verification model while retaining all caps
    (39 / 49 / 59 / 69 / 79 / 89).
    """
    if not isinstance(state, Mapping):
        raise RuleCalibrationValidationError("state must be a mapping")
    weights, caps = _resolve_calibration_policy(rule_calibration, use_calibrated=use_calibrated)
    ioc_weights = weights["ioc"]
    if not isinstance(ioc_weights, Mapping):
        raise RuleCalibrationValidationError("rule_calibration ioc weights must be a mapping")

    config_sha_count = _state_int(state, "config_sha_count")
    config_url_count = _state_int(state, "config_url_count")
    native_match_count = _state_int(state, "native_match_count")
    native_all_broad = _state_bool(state, "native_all_broad") if native_match_count > 0 else False
    native_struct_count = (
        0 if native_match_count > 0 else _state_int(state, "native_struct_match_count")
    )
    native_struct_all_broad = (
        _state_bool(state, "native_struct_all_broad") if native_struct_count > 0 else False
    )
    signing_match_count = _state_int(state, "signing_match_count")
    signing_all_broad = _state_bool(state, "signing_all_broad") if signing_match_count > 0 else False
    platform_counts = {fam: _state_int(state, f"{fam}_match_count") for fam in _PLATFORM_STRONG_FAMILIES}
    platform_broad = {
        fam: _state_bool(state, f"{fam}_all_broad") if platform_counts[fam] > 0 else False
        for fam in _PLATFORM_STRONG_FAMILIES
    }
    tls_match_count = _state_int(state, "tls_match_count")
    build_match_count = _state_int(state, "build_match_count")
    build_all_broad = _state_bool(state, "build_all_broad") if build_match_count > 0 else False
    ioc_url_count = _state_int(state, "ioc_url_count")
    ioc_domain_count = _state_int(state, "ioc_domain_count")
    ioc_public_ip_count = _state_int(state, "ioc_public_ip_count")
    ioc_other_count = _state_int(state, "ioc_other_count")

    has_invalid = _state_bool(state, "has_invalid_feature_fields")
    has_synthetic = _state_bool(state, "has_synthetic_sample_identity")
    repack_suspected = _state_bool(state, "repack_suspected")
    non_authoritative = _state_bool(state, "non_authoritative_input")

    has_rc = config_sha_count > 0 or config_url_count > 0
    if config_sha_count > 0:
        w_rc = int(weights["remote_config_content"])
    elif config_url_count > 0:
        w_rc = int(weights["remote_config_url"])
    else:
        w_rc = 0

    has_strong_native = native_match_count > 0
    has_weak_native = (not has_strong_native) and native_struct_count > 0
    if has_strong_native:
        w_native = min(
            int(weights["native_max"]),
            int(weights["native_base"]) + int(weights["native_step"]) * (native_match_count - 1),
        )
    elif has_weak_native:
        w_native = min(
            _NATIVE_STRUCT_MAX_WEIGHT,
            _NATIVE_STRUCT_BASE_WEIGHT + _NATIVE_STRUCT_STEP_WEIGHT * (native_struct_count - 1),
        )
    else:
        w_native = 0

    has_signing = signing_match_count > 0
    w_signing = int(weights["signing"]) if has_signing else 0

    has_build = build_match_count > 0
    if has_build:
        w_build = min(
            int(weights["build_max"]),
            int(weights["build_base"]) + int(weights["build_step"]) * (build_match_count - 1),
        )
    else:
        w_build = 0

    ioc_total_count = ioc_url_count + ioc_domain_count + ioc_public_ip_count + ioc_other_count
    has_ioc = ioc_total_count > 0
    if has_ioc:
        w_ioc = min(
            int(weights["ioc_max"]),
            ioc_url_count * int(ioc_weights["url"])
            + ioc_domain_count * int(ioc_weights["domain"])
            + ioc_public_ip_count * int(ioc_weights["public_ip"])
            + ioc_other_count * int(ioc_weights["other"]),
        )
    else:
        w_ioc = 0

    w_platform = {
        fam: _PLATFORM_FAMILY_WEIGHT if platform_counts[fam] > 0 else 0 for fam in _PLATFORM_STRONG_FAMILIES
    }
    w_tls = min(_TLS_FINGERPRINT_MAX_WEIGHT, _TLS_FINGERPRINT_WEIGHT * tls_match_count)

    uncapped_score = w_rc + w_native + w_signing + sum(w_platform.values()) + w_build + w_ioc + w_tls
    strong_broad = [
        *([False] if has_rc else []),
        *([native_all_broad] if has_strong_native else []),
        *([signing_all_broad] if has_signing else []),
        *(platform_broad[fam] for fam in _PLATFORM_STRONG_FAMILIES if platform_counts[fam] > 0),
    ]
    strong_family_count = len(strong_broad)
    all_strong_broad = bool(strong_broad) and all(strong_broad)
    support_family_count = (
        strong_family_count + int(has_weak_native) + int(has_build) + int(has_ioc)
    )

    score_caps: list[dict[str, Any]] = []
    if strong_family_count == 0:
        cap_val = (
            int(caps["no_strong_single"])
            if support_family_count <= 1
            else int(caps["no_strong_multi"])
        )
        score_caps.append({"code": "no_strong_anchor", "cap": cap_val})
    elif strong_family_count == 1 or all_strong_broad:
        corroborating_medium = (
            (has_build and not build_all_broad)
            or has_ioc
            or (has_weak_native and not native_struct_all_broad)
        )
        cap_val = (
            int(caps["single_strong_corroborated"])
            if corroborating_medium
            else int(caps["single_strong"])
        )
        score_caps.append({"code": "single_strong_family", "cap": cap_val})

    broad_native_only = all_strong_broad or (
        strong_family_count == 0
        and has_weak_native
        and native_struct_all_broad
    )
    if broad_native_only and not has_ioc and (not has_build or build_all_broad):
        score_caps.append(
            {"code": "broad_shared_anchor_only", "cap": int(caps["broad_shared_anchor_only"])}
        )

    if has_invalid:
        score_caps.append(
            {"code": "invalid_feature_fields", "cap": int(caps["invalid_feature_fields"])}
        )
    if has_synthetic:
        score_caps.append(
            {"code": "synthetic_sample_identity", "cap": int(caps["synthetic_sample_identity"])}
        )
    if repack_suspected:
        score_caps.append({"code": "repack_suspected", "cap": int(caps["repack_suspected"])})
    if non_authoritative:
        score_caps.append(
            {"code": "non_authoritative_input", "cap": int(caps["non_authoritative_input"])}
        )

    active_cap = min([100, *(item["cap"] for item in score_caps)])
    final_score = min(100, uncapped_score, active_cap)
    return {
        "uncapped_score": uncapped_score,
        "active_cap": active_cap,
        "final_score": final_score,
        "strong_family_count": strong_family_count,
        "support_family_count": support_family_count,
        "family_weights": {
            "remote_config": w_rc,
            "native": w_native,
            "signing": w_signing,
            **w_platform,
            "build": w_build,
            "ioc": w_ioc,
            "tls_fingerprint": w_tls,
        },
        "score_caps": score_caps,
    }


def extract_candidate_rule_state(
    candidate: Mapping[str, object],
    *,
    broad_anchors: Mapping[tuple[str, str], Any]
    | set[tuple[str, str]]
    | frozenset[tuple[str, str]]
    | None = None,
) -> tuple[dict[str, Any], int]:
    """Extract an integer rule-state mapping and declared cap ceiling from a linkage candidate."""
    if not isinstance(candidate, Mapping):
        raise RuleCalibrationValidationError("candidate must be a mapping")
    supports = candidate.get("supporting_evidence")
    if not isinstance(supports, list):
        raise RuleCalibrationValidationError("candidate.supporting_evidence must be a list")
    raw_caps = candidate.get("score_caps")
    if not isinstance(raw_caps, list):
        raise RuleCalibrationValidationError("candidate.score_caps must be a list")

    declared_cap = 100
    single_strong_cap = 100
    cap_codes: set[str] = set()
    for cap_item in raw_caps:
        if not isinstance(cap_item, Mapping):
            raise RuleCalibrationValidationError("score_caps item must be a mapping")
        raw_val = cap_item.get("cap")
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)) or not math.isfinite(
            float(raw_val)
        ):
            raise RuleCalibrationValidationError("score_caps.cap must be finite")
        int_cap = int(math.floor(float(raw_val)))
        if not 0 <= int_cap <= 100:
            raise RuleCalibrationValidationError("score_caps.cap must be within 0..100")
        declared_cap = min(declared_cap, int_cap)
        code = cap_item.get("code")
        if isinstance(code, str) and code:
            cap_codes.add(code)
            if code == "single_strong_family":
                single_strong_cap = min(single_strong_cap, int_cap)

    trusted_broad = normalize_broad_anchors(broad_anchors)
    effective_broad = (
        (trusted_broad | _extract_embedded_broad_anchors(candidate))
        if trusted_broad is not None
        else _extract_embedded_broad_anchors(candidate)
    )

    config_sha_count = 0
    config_url_count = 0
    native_vals: list[str] = []
    native_struct_vals: list[str] = []
    signing_matches: list[tuple[str, str]] = []
    platform_matches: dict[str, list[tuple[str, str]]] = {fam: [] for fam in _PLATFORM_STRONG_FAMILIES}
    tls_match_count = 0
    build_vals: list[str] = []
    ioc_counts = {"url": 0, "domain": 0, "public_ip": 0, "other": 0}

    for item in supports:
        if not isinstance(item, Mapping):
            raise RuleCalibrationValidationError("supporting_evidence item must be a mapping")
        fam = item.get("family")
        matches = item.get("matches")
        mc = item.get("match_count", 0)
        if isinstance(mc, bool) or not isinstance(mc, int) or mc < 0:
            raise RuleCalibrationValidationError("match_count must be a non-negative integer")
        match_list = matches if isinstance(matches, list) else []
        if fam == "remote_config":
            if match_list:
                for m in match_list:
                    kind = m.get("kind") if isinstance(m, Mapping) else None
                    if kind == "content_sha256":
                        config_sha_count += 1
                    elif kind == "object_url":
                        config_url_count += 1
            elif _nonnegative_int(item.get("weight", 0), "weight") >= 60:
                config_sha_count = max(1, mc)
            elif mc > 0:
                config_url_count = mc
        elif fam == "native":
            strength = item.get("strength")
            if match_list:
                for m in match_list:
                    if not isinstance(m, Mapping):
                        continue
                    kind = m.get("kind")
                    val = m.get("value")
                    sval = val if isinstance(val, str) and val else "__matched__"
                    if kind == "struct_sha256" or strength == "weak":
                        native_struct_vals.append(sval)
                    else:
                        native_vals.append(sval)
            elif strength == "weak":
                native_struct_vals.extend(["__matched__"] * mc)
            else:
                native_vals.extend(["__matched__"] * mc)
        elif fam == "signing" or fam in platform_matches:
            bucket = signing_matches if fam == "signing" else platform_matches[str(fam)]
            if match_list:
                for m in match_list:
                    kind = m.get("kind") if isinstance(m, Mapping) else None
                    val = m.get("value") if isinstance(m, Mapping) else None
                    bucket.append((
                        kind if isinstance(kind, str) else "",
                        val if isinstance(val, str) and val else "__matched__",
                    ))
            else:
                bucket.extend([("", "__matched__")] * mc)
        elif fam == "build":
            if match_list:
                for m in match_list:
                    val = m.get("value") if isinstance(m, Mapping) else None
                    build_vals.append(val if isinstance(val, str) and val else "__matched__")
            else:
                build_vals.extend(["__matched__"] * mc)
        elif fam == "ioc":
            if match_list:
                for m in match_list:
                    kind = m.get("kind") if isinstance(m, Mapping) else "other"
                    bucket = kind if isinstance(kind, str) and kind in ioc_counts else "other"
                    ioc_counts[bucket] += 1
            elif mc > 0:
                ioc_counts["other"] += mc

    raw_supplemental = candidate.get("supplemental_evidence")
    for item in raw_supplemental if isinstance(raw_supplemental, list) else []:
        if isinstance(item, Mapping) and item.get("family") == "tls_fingerprint":
            matches = item.get("matches")
            mc = item.get("match_count", 0)
            if isinstance(mc, bool) or not isinstance(mc, int) or mc < 0:
                raise RuleCalibrationValidationError("match_count must be a non-negative integer")
            tls_match_count += len(matches) if isinstance(matches, list) and matches else mc
    signing_match_count = len(signing_matches)
    strong_present = (
        int(config_sha_count > 0 or config_url_count > 0)
        + int(bool(native_vals))
        + int(signing_match_count > 0)
        + sum(int(bool(platform_matches[fam])) for fam in _PLATFORM_STRONG_FAMILIES)
    )
    multi_strong_all_broad = "single_strong_family" in cap_codes and strong_present > 1

    def _platform_all_broad(matches: list[tuple[str, str]]) -> bool:
        return bool(matches) and (
            "broad_shared_anchor_only" in cap_codes
            or multi_strong_all_broad
            or all(
                kind in _DEMOTABLE_PLATFORM_KINDS and (f"platform:{kind}", value) in effective_broad
                for kind, value in matches
            )
        )

    native_all_broad = bool(native_vals) and (
        "broad_shared_anchor_only" in cap_codes
        or multi_strong_all_broad
        or all(("native", v) in effective_broad for v in native_vals)
    )
    native_struct_all_broad = bool(native_struct_vals) and (
        "broad_shared_anchor_only" in cap_codes
        or all(("native_struct", v) in effective_broad for v in native_struct_vals)
    )
    build_all_broad = bool(build_vals) and (
        ("broad_shared_anchor_only" in cap_codes)
        or (
            "single_strong_family" in cap_codes
            and single_strong_cap <= BASELINE_RULE_CAPS["single_strong"]
            and (
                int(config_sha_count > 0 or config_url_count > 0)
                + int(bool(native_vals))
                + int(signing_match_count > 0)
                + sum(int(bool(platform_matches[fam])) for fam in _PLATFORM_STRONG_FAMILIES)
            )
            >= 1
        )
        or all(("build", v) in effective_broad for v in build_vals)
    )

    left = candidate.get("left")
    right = candidate.get("right")
    left_map = left if isinstance(left, Mapping) else {}
    right_map = right if isinstance(right, Mapping) else {}

    has_invalid = "invalid_feature_fields" in cap_codes
    raw_gaps = candidate.get("coverage_gaps")
    if isinstance(raw_gaps, list):
        for gap in raw_gaps:
            if (
                isinstance(gap, Mapping)
                and gap.get("status") in _INVALID_GAP_STATUSES
                and gap.get("field") != "visibility"
            ):
                has_invalid = True
                break

    has_synthetic = (
        "synthetic_sample_identity" in cap_codes
        or left_map.get("synthetic_identity") is True
        or right_map.get("synthetic_identity") is True
    )
    repack_suspected = (
        "repack_suspected" in cap_codes
        or candidate.get("ownership_unresolved") is True
        or left_map.get("ownership_unresolved") is True
        or right_map.get("ownership_unresolved") is True
    )
    non_authoritative = (
        "non_authoritative_input" in cap_codes
        or candidate.get("non_authoritative_input") is True
        or left_map.get("non_authoritative_input") is True
        or right_map.get("non_authoritative_input") is True
    )

    state = {
        "config_sha_count": config_sha_count,
        "config_url_count": config_url_count,
        "native_match_count": len(native_vals),
        "native_all_broad": native_all_broad,
        "native_struct_match_count": 0 if native_vals else len(native_struct_vals),
        "native_struct_all_broad": False if native_vals else native_struct_all_broad,
        "signing_match_count": signing_match_count,
        "signing_all_broad": _platform_all_broad(signing_matches),
        **{f"{fam}_match_count": len(platform_matches[fam]) for fam in _PLATFORM_STRONG_FAMILIES},
        **{f"{fam}_all_broad": _platform_all_broad(platform_matches[fam]) for fam in _PLATFORM_STRONG_FAMILIES},
        "tls_match_count": tls_match_count,
        "build_match_count": len(build_vals),
        "build_all_broad": build_all_broad,
        "ioc_url_count": ioc_counts["url"],
        "ioc_domain_count": ioc_counts["domain"],
        "ioc_public_ip_count": ioc_counts["public_ip"],
        "ioc_other_count": ioc_counts["other"],
        "has_invalid_feature_fields": has_invalid,
        "has_synthetic_sample_identity": has_synthetic,
        "repack_suspected": repack_suspected,
        "non_authoritative_input": non_authoritative,
    }
    return state, declared_cap


def score_candidates_advisory(
    candidates: Sequence[Mapping[str, object]],
    calibration: RuleCalibration | Mapping[str, object] | None = None,
    *,
    broad_anchors: Mapping[tuple[str, str], Any]
    | set[tuple[str, str]]
    | frozenset[tuple[str, str]]
    | None = None,
) -> tuple[list[dict[str, Any]], list[str], RuleCalibration]:
    """Compute bounded advisory calibrated scores while retaining all deterministic caps."""
    if isinstance(candidates, (str, bytes, bytearray)) or not isinstance(candidates, Sequence):
        raise RuleCalibrationValidationError("candidates must be a sequence")
    cal = (
        load_bundled_rule_calibration()
        if calibration is None
        else (
            calibration
            if isinstance(calibration, RuleCalibration)
            else validate_rule_calibration(dict(calibration))
        )
    )
    # Re-verify self-digest and current rule contract on every invocation.
    if not hmac.compare_digest(cal.artifact_sha256, compute_rule_calibration_sha256(cal.to_dict())):
        raise RuleCalibrationValidationError("rule calibration artifact_sha256 mismatch")
    if dict(cal.rule_engine) != current_linkage_rule_contract():
        raise RuleCalibrationValidationError("rule_engine contract mismatch")

    trusted_broad = normalize_broad_anchors(broad_anchors)
    annotated: list[dict[str, Any]] = []
    sort_rows: list[tuple[int, int, int, str]] = []

    for idx, raw_candidate in enumerate(candidates, start=1):
        state, declared_cap = extract_candidate_rule_state(
            raw_candidate, broad_anchors=trusted_broad
        )
        evaluated = evaluate_calibrated_rule_state(state, cal, use_calibrated=True)
        effective_cap = min(declared_cap, int(evaluated["active_cap"]))
        cal_score = min(100, int(evaluated["uncapped_score"]), effective_cap)
        orig_rank_raw = raw_candidate.get("rank", idx)
        orig_rank = (
            orig_rank_raw
            if not isinstance(orig_rank_raw, bool)
            and isinstance(orig_rank_raw, int)
            and orig_rank_raw >= 1
            else idx
        )
        cid = str(raw_candidate.get("candidate_id") or f"idx-{idx}")
        copied = copy.deepcopy(dict(raw_candidate))
        copied["advisory_calibration"] = {
            "decision_kind": "heuristic_candidate",
            "heuristic_strength": "weak",
            "advisory_only": True,
            "experimental": True,
            "automated_actions_enabled": False,
            "score_semantics": ADVISORY_SCORE_SEMANTICS,
            "calibrated_uncapped_score": int(evaluated["uncapped_score"]),
            "effective_cap": effective_cap,
            "calibrated_score": cal_score,
            "advisory_rank": 0,
            "artifact_sha256": cal.artifact_sha256,
        }
        annotated.append(copied)
        sort_rows.append((-cal_score, orig_rank, idx - 1, cid))

    sort_rows.sort()
    advisory_order: list[str] = []
    for adv_rank, (_neg_score, _orig_rank, list_idx, cid) in enumerate(sort_rows, start=1):
        annotated[list_idx]["advisory_calibration"]["advisory_rank"] = adv_rank
        advisory_order.append(cid)

    return annotated, advisory_order, cal


def apply_advisory_rule_calibration(
    rule_result: Mapping[str, Any],
    calibration: RuleCalibration | Mapping[str, object] | None = None,
    *,
    broad_anchors: Mapping[tuple[str, str], Any]
    | set[tuple[str, str]]
    | frozenset[tuple[str, str]]
    | None = None,
) -> dict[str, Any]:
    """Attach bounded advisory RD7 calibration metadata without changing primary ranking or caps."""
    if not isinstance(rule_result, Mapping):
        raise RuleCalibrationValidationError("rule_result must be a mapping")
    cal = (
        load_bundled_rule_calibration()
        if calibration is None
        else (
            calibration
            if isinstance(calibration, RuleCalibration)
            else validate_rule_calibration(dict(calibration))
        )
    )
    rule_model = rule_result.get("model")
    if not isinstance(rule_model, Mapping):
        raise RuleCalibrationValidationError("rule_result.model must be a mapping")
    if rule_result.get("schema_version") != cal.rule_engine["result_schema_version"]:
        raise RuleCalibrationValidationError("rule_result schema_version is incompatible")
    actual_contract = {
        "policy_id": rule_model.get("id"),
        "policy_digest": rule_model.get("policy_digest"),
        "result_schema_version": rule_model.get("result_schema_version"),
        "feature_schema_version": rule_model.get("feature_schema_version"),
        "normalization_version": rule_model.get("normalization_version"),
    }
    if actual_contract != dict(cal.rule_engine):
        raise RuleCalibrationValidationError("rule_result model contract is incompatible")

    raw_candidates = rule_result.get("candidates")
    if not isinstance(raw_candidates, list):
        raise RuleCalibrationValidationError("rule_result.candidates must be a list")

    annotated, advisory_order, verified_cal = score_candidates_advisory(
        raw_candidates, verified_cal := cal, broad_anchors=broad_anchors
    )
    out = copy.deepcopy(dict(rule_result))
    out["candidates"] = annotated
    out["advisory_calibration"] = {
        "status": "advisory_applied",
        "decision_kind": "heuristic_candidate",
        "heuristic_strength": "weak",
        "advisory_only": True,
        "experimental": True,
        "real_case_ledger_used": False,
        "automated_actions_enabled": False,
        "score_semantics": ADVISORY_SCORE_SEMANTICS,
        "caps_retained": dict(verified_cal.calibrated_caps),
        "artifact_sha256": verified_cal.artifact_sha256,
        "rule_engine": dict(verified_cal.rule_engine),
        "advisory_candidate_order": advisory_order,
    }
    return out
