"""Post-training categorical bridge codebook and sealed integer model preview.
Scores are only local candidates; no identity or provenance assertion is made.
The original held-out benchmark used synthetic coordinates, not this codebook.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from math import isqrt
from unicodedata import normalize

from fxapk.core._m1_static_features import STATIC_SLOTS, hermes_present, static_presence

SCHEMA = "fxapk.bridge.report_feature_adapter.v1"
# Frozen M1 columns are unused by the old static adapter, not the dynamic tower.
M1_STATIC_COLUMNS = {name: column for column, name in enumerate((*STATIC_SLOTS, "hermes_ok"), 32)}
_HASH = re.compile(r"[0-9a-f]{64}")
_REPORT_VERSIONS = ("1.0", "1.1", "1.2", "1.3")
_VIEW_VARIANTS = ("original-runtime", "modified-runtime")
Sparse = tuple[tuple[int, int], ...]


@dataclass(frozen=True, slots=True)
class DynamicView:
    runtime_variant: str
    features: Sparse


# Every integer below is a logical/static input column. The dynamic tower uses
# dynamic_slot(column). Aliases in a family are spelled out, not hash buckets.
# Slot 15 groups Android ID and MAC identifiers; slot 1 groups subscriber/SIM IDs.
_API = {
    "SAPI-IMEI": 0,
    "SAPI-IMSI": 1,
    "SAPI-PHONE-NUMBER": 2,
    "SAPI-SEND-SMS": 3,
    "SAPI-CONTACTS": 4,
    "SAPI-LOCATION": 5,
    "SAPI-CLIPBOARD": 6,
    "SAPI-INSTALLED-APPS": 7,
    "SAPI-INSTALLER": 8,
    "SAPI-SIM-OPERATOR": 9,
    "SAPI-SERIAL": 10,
    "SAPI-CALLLOG": 11,
    "SAPI-READ-SMS": 12,
    "SAPI-AUDIO-RECORD": 13,
    "SAPI-SMS-INTERCEPT": 14,
    "SAPI-ANDROID-ID": 15,
    "SAPI-MAC": 15,
}
# Accepted by PermissionsAnalyzer and its public dangerous-permission rules.
_PERMISSIONS = {
    "READ_CONTACTS": 16,
    "WRITE_CONTACTS": 17,
    "READ_SMS": 18,
    "RECEIVE_SMS": 19,
    "SEND_SMS": 20,
    "READ_PHONE_STATE": 21,
    "READ_CALL_LOG": 22,
    "WRITE_CALL_LOG": 22,
    "PROCESS_OUTGOING_CALLS": 22,
    "CALL_PHONE": 22,
    "ACCESS_FINE_LOCATION": 23,
    "ACCESS_COARSE_LOCATION": 23,
    "RECORD_AUDIO": 24,
    "CAMERA": 25,
    "SYSTEM_ALERT_WINDOW": 26,
    "BIND_DEVICE_ADMIN": 26,
    "BIND_ACCESSIBILITY_SERVICE": 26,
    "REQUEST_INSTALL_PACKAGES": 27,
    "QUERY_ALL_PACKAGES": 27,
    "READ_EXTERNAL_STORAGE": 28,
    "READ_MEDIA_IMAGES": 28,
    "INTERNET": 29,
    "ACCESS_NETWORK_STATE": 29,
    "RECEIVE_BOOT_COMPLETED": 30,
    "READ_PHONE_NUMBERS": 31,
}
_COMBOS = {
    "PERM-COMBO-SMS-INTERCEPT": (48, {"READ_SMS", "RECEIVE_SMS"}),
    "PERM-COMBO-PERSONAL-INFO-HARVEST": (
        49,
        {"READ_CONTACTS", "READ_CALL_LOG", "READ_SMS"},
    ),
    "PERM-COMBO-BANK-OVERLAY": (
        50,
        {"SYSTEM_ALERT_WINDOW", "READ_SMS", "QUERY_ALL_PACKAGES"},
    ),
}
# PCAP report endpoint enrichment. Port classes describe port numbers only.
_PROTO = {"tcp": 32, "udp": 33}
_PORT = {80: 34, 8080: 34, 443: 35, 8443: 35, 53: 36, 853: 36, 1883: 37, 8883: 37}
_STATE = {"established": 41, "syn_only": 42, "reset": 43}
_SHAPE = {
    "length_prefixed_binary_rpc": 44,
    "custom_heartbeat_im_c2": 45,
    "obfuscated_stream_tunnel": 46,
    "quic_custom_framing": 47,
}
_STACK = {
    "IM-XMPP-SMACK": 53,
    "IM-MQTT-PAHO": 54,
    "IM-MQTT-HIVEMQ": 55,
    "IM-SOCKET-NETTY": 56,
    "IM-WS-JAVA-WEBSOCKET": 57,
    "IM-MATRIX-SDK": 58,
}
# Real sensitive_api_hook.js labels. A generic content query (60) cannot
# identify whether contacts, call logs or another provider was accessed.
_RUNTIME_API = {
    "TelephonyManager.getDeviceId": 0,
    "TelephonyManager.getImei": 0,
    "TelephonyManager.getSubscriberId": 1,
    "TelephonyManager.getSimSerialNumber": 1,
    "TelephonyManager.getLine1Number": 2,
    "SmsManager.sendTextMessage": 3,
    "LocationManager.getLastKnownLocation": 5,
    "ClipboardManager.getPrimaryClip": 6,
    "TelephonyManager.getSimOperator": 9,
    "TelephonyManager.getSimOperatorName": 9,
    "ContentResolver.query": 60,
}
_QUALITY_COUNTS = {
    "target_attributed_count": 61,
    "bidirectional_target_count": 62,
    "bidirectional_mitm_attributed_count": 63,
}
_SDK_CATEGORIES = {
    "payment": 64,
    "sms": 65,
    "push": 66,
    "storage": 67,
    "im": 68,
    "analytics": 69,
    "map": 70,
}
# Exact labels in rules/sdks.yaml from fxapk 2.3.0.
_SDK_NAMES = {
    "支付宝 (Alipay SDK)": "payment",
    "微信支付 (WeChat Pay / OpenSDK)": "payment",
    "银联支付 (UnionPay / UPPay)": "payment",
    "京东支付 (JD Pay)": "payment",
    "阿里云短信 (Aliyun SMS / Dypns)": "sms",
    "腾讯云短信 (Tencent Cloud SMS)": "sms",
    "容联云通讯 (CloOpen)": "sms",
    "Mob 短信验证 (MobSMSSDK)": "sms",
    "极光推送 (JPush / JIGUANG)": "push",
    "个推 (GeTui / Getui)": "push",
    "友盟推送 (UMeng Push)": "push",
    "华为推送 (Huawei HMS Push)": "push",
    "小米推送 (Xiaomi MiPush)": "push",
    "OPPO推送 (OPPO Push / HeyTap)": "push",
    "vivo推送 (vivo Push)": "push",
    "魅族推送 (Meizu Flyme Push)": "push",
    "阿里云 OSS (Aliyun OSS)": "storage",
    "腾讯云 COS (Tencent Cloud COS)": "storage",
    "七牛云存储 (Qiniu)": "storage",
    "又拍云 (UPYUN)": "storage",
    "华为云 OBS (Huawei Cloud OBS)": "storage",
    "融云 IM (RongCloud)": "im",
    "环信 IM (Easemob / Hyphenate)": "im",
    "网易云信 (NetEase IM / NIM)": "im",
    "容联七陌 (7Moor 云客服)": "im",
    "美洽客服 (Meiqia)": "im",
    "友盟统计 (UMeng Analytics)": "analytics",
    "TalkingData": "analytics",
    "神策分析 (Sensors Analytics)": "analytics",
    "GrowingIO": "analytics",
    "高德地图 (AMap / Gaode)": "map",
    "百度地图 (Baidu Map)": "map",
    "腾讯地图 (Tencent Map / SOSO)": "map",
}
_FRAMEWORK = {"flutter": 71, "unity": 72, "react_native": 73}
_WEBVIEW = {
    "WV-ADD-JS-INTERFACE": 74,
    "WV-DANGEROUS-WEBSETTINGS": 75,
    "WV-UNIVERSAL-ACCESS": 76,
    "WV-EVALUATE-JS": 77,
    "WV-SAVE-PASSWORD": 78,
    "WV-H5-BRIDGE-CALL": 79,
}
_ALGO = {
    "AES": 80,
    "DES": 81,
    "3DES": 82,
    "TRIPLEDES": 82,
    "DESEDE": 82,
    "DES3": 82,
    "RSA": 83,
    "SM4": 84,
    "CHACHA20": 85,
    "CHACHA20-POLY1305": 85,
}
_MODE = {
    "CBC": 86,
    "ECB": 87,
    "CTR": 88,
    "GCM": 89,
    "CFB": 90,
    "CFB8": 90,
    "CFB128": 90,
    "OFB": 91,
}
_RUNTIME_COUNTS = {
    "runtime_crypto_event_count": 92,
    "runtime_database_count": 93,
    "runtime_clipboard_address_count": 94,
    "runtime_credential_count": 95,
}
# Only dangerous permissions generate individual PERM findings in the pinned rules.
_PERM_FINDINGS = {
    "PERM-" + short.replace("_", "-"): short
    for short in _PERMISSIONS
    if short not in ("INTERNET", "ACCESS_NETWORK_STATE")
}


def dynamic_slot(logical: int) -> int:
    """Exact gather used by training: dynamic[:, PERM] = unpermuted_dynamic."""
    if type(logical) is not int or not 0 <= logical < 96:
        raise ValueError("invalid logical feature column")
    block, offset = divmod(logical, 16)
    return 16 * block + (5 * offset + 3) % 16


def _object(value):
    return value if isinstance(value, dict) else {}


def _rows(value):
    if not isinstance(value, list):
        return ()
    if len(value) > 10_000:
        raise ValueError("bridge report row budget exceeded")
    return value


def _labels(value):
    return {
        normalize("NFC", v) for v in _rows(value) if type(v) is str and len(v) <= 128
    }


def _count(value):
    return min(3, value) if type(value) is int and value > 0 else 0


def _mark(out, mapping, labels):
    for label in labels:
        if label in mapping:
            out[mapping[label]] += 1


def _view(counts, *, dynamic=False):
    return tuple(
        sorted(
            (dynamic_slot(slot) if dynamic else slot, min(3, count))
            for slot, count in counts.items()
            if count > 0
        )
    )


def _check_version(obj):
    if not isinstance(obj, dict):
        raise TypeError("expected a JSON object")
    version = obj.get("schema_version")
    if version is not None and version != "" and version not in _REPORT_VERSIONS:
        raise ValueError("unsupported fxapk report schema")


def _static_rules(out, ids, perms):
    _mark(out, _API, ids)
    _mark(out, _WEBVIEW, ids)
    perms = perms | {_PERM_FINDINGS[k] for k in ids if k in _PERM_FINDINGS}
    _mark(out, _PERMISSIONS, perms)
    for rule, (column, required) in _COMBOS.items():
        if rule in ids or required <= perms:
            out[column] = 1


def _recipe(out, row):
    # Read only two bounded enum tokens from dictionaries that may also hold raw material.
    for field, table in (("algo", _ALGO), ("mode", _MODE)):
        val = row.get(field)
        if type(val) is str and len(val) <= 32 and val.isascii():
            _mark(out, table, (val.upper(),))


def static_from_report(report: dict) -> Sparse:
    """report.meta fields and allowlisted findings[].id; duplicate sources count once."""
    _check_version(report)
    meta = _object(report.get("meta"))
    out = Counter()
    ids = {
        r["id"]
        for r in _rows(report.get("findings"))
        if isinstance(r, dict) and type(r.get("id")) is str and len(r["id"]) <= 128
    }
    ids.update(_labels(meta.get("sensitive_apis")) & _API.keys())
    ids.update(_labels(meta.get("webview_signals")) & _WEBVIEW.keys())
    perms = {
        p.removeprefix("android.permission.") for p in _labels(meta.get("permissions"))
    }
    _static_rules(out, ids, perms & _PERMISSIONS.keys())
    _mark(out, _STACK, _labels(meta.get("self_hosted_im_fingerprints")))
    cleartext = meta.get("uses_cleartext_traffic")
    if type(cleartext) is bool:
        out[51 if cleartext else 52] = 1
    counts = Counter(
        _SDK_NAMES[k] for k in _labels(meta.get("sdks")) if k in _SDK_NAMES
    )
    categories = _object(meta.get("sdk_categories"))
    for category, column in _SDK_CATEGORIES.items():
        out[column] = max(counts[category], _count(categories.get(category)))
    framework = _object(meta.get("app_framework"))
    if framework.get("identified") is True and type(framework.get("name")) is str:
        _mark(out, _FRAMEWORK, (framework["name"],))
    recipe = _object(meta.get("crypto_recipe"))
    # The top-level primary is already the first member of recipes.
    for row in _rows(recipe["recipes"]) if "recipes" in recipe else (recipe,):
        _recipe(out, _object(row))
    for name, present in zip(STATIC_SLOTS, static_presence(meta), strict=True):
        if present is True:
            out[M1_STATIC_COLUMNS[name]] = 1
    if hermes_present(meta.get("hermes_analysis")):
        out[M1_STATIC_COLUMNS["hermes_ok"]] = 1
    return _view(out)


def static_from_manifest(entry: dict) -> Sparse:
    """corpus.manifest_entry projects finding_ids; no permissions or SDK list is stored."""
    _check_version(entry)
    out = Counter()
    _static_rules(out, _labels(entry.get("finding_ids")), set())
    return _view(out)


_M1_PRESENCE_BITS = {column: 1 << index for index, column in enumerate(M1_STATIC_COLUMNS.values())}


def split_static_revision(features: Sparse) -> tuple[Sparse, int]:
    """Separate strictly compared lanes from positive-only M1 coverage."""
    strict = []
    presence = 0
    for column, value in features:
        bit = _M1_PRESENCE_BITS.get(column, 0) if value == 1 else 0
        if bit:
            presence |= bit
        else:
            strict.append((column, value))
    return tuple(strict), presence


def _one_key(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError("duplicate JSON field")
        result[k] = v
    return result


def _bad_number(_):
    raise ValueError("nonfinite JSON number")


def _pcap_endpoint(out, endpoint):
    enrichment = _object(endpoint.get("enrichment"))
    rt = _object(enrichment.get("runtime"))
    if endpoint.get("kind") != "ip" or rt.get("target_attributed") is not True:
        return
    pcap = [
        e
        for e in _rows(endpoint.get("evidences"))
        if isinstance(e, dict) and e.get("location") == "pcap"
    ]
    if (
        len(pcap) != 1
        or pcap[0].get("scope") != "case_evidence"
        or pcap[0].get("source") != "runtime-pcap"
    ):
        return
    # runtime is IP-aggregated. Ambiguous multiple carriers cannot donate port or frequency features.
    ports = rt.get("ports", [rt.get("port")])
    if (
        type(ports) is not list
        or len(ports) != 1
        or type(ports[0]) is not int
        or not 1 <= ports[0] <= 65535
    ):
        return
    proto = rt.get("proto")
    if type(proto) is not str or proto not in _PROTO:
        return
    port = ports[0]
    out[_PROTO[proto]] += 1
    out[_PORT.get(port, 38 if port < 1024 else 39 if port < 49152 else 40)] += 1
    state = rt.get("state")
    if type(state) is str:
        _mark(out, _STATE, (state,))
    out[59] += _count(rt.get("connection_count"))
    shape = _object(enrichment.get("protocol_shape_candidate"))
    if (
        shape.get("evidence_level") == "heuristic_candidate"
        and shape.get("closure_upgrade_allowed") is False
        and shape.get("target_app_attribution_implied") is False
        and type(shape.get("predicted_shape")) is str
    ):
        _mark(out, _SHAPE, (shape["predicted_shape"],))


def _variant(meta, quality):
    signals = _object(meta.get("capture_signals"))
    # The quality evaluator defaults absent provenance to original-runtime.
    # Its default alone never establishes an original run.
    explicit = [
        v
        for v in (meta.get("runtime_variant"), signals.get("runtime_variant"))
        if v is not None
    ]
    quality_tag = quality.get("runtime_variant")
    tags = explicit + ([quality_tag] if quality_tag is not None else [])
    if any(v not in _VIEW_VARIANTS for v in tags) or len(set(tags)) > 1:
        return "conflicting-runtime"
    if tags and (explicit or quality_tag == "modified-runtime"):
        return tags[0]
    return "unspecified-runtime"


def dynamic_from_report(report: dict) -> DynamicView:
    """Return the provenance label and a sparse dynamic query of integers only.

    Whitelist: endpoints[].enrichment.{runtime,protocol_shape_candidate},
    meta.{runtime_sensitive_apis,runtime_crypto_recipe,capture_quality} and
    the four integer summary fields in _RUNTIME_COUNTS. Unassessed fields abstain.
    """
    _check_version(report)
    meta = _object(report.get("meta"))
    quality = _object(meta.get("capture_quality"))
    variant = _variant(meta, quality)
    if (
        variant == "conflicting-runtime"
        or quality.get("capture_apk_identity_which") == "unknown"
    ):
        return DynamicView(variant, ())
    out = Counter()
    for endpoint in _rows(report.get("endpoints")):
        _pcap_endpoint(out, _object(endpoint))
    _mark(out, _RUNTIME_API, _labels(meta.get("runtime_sensitive_apis")))
    _recipe(out, _object(meta.get("runtime_crypto_recipe")))
    for source, table in ((meta, _RUNTIME_COUNTS), (quality, _QUALITY_COUNTS)):
        for field, slot in table.items():
            out[slot] += _count(source.get(field))
    return DynamicView(variant, _view(out, dynamic=True))


SCHEMA_MODEL = "fxapk.bridge_dual_tower_int16.v1"
MODEL_FILE = "bridge_dual_tower_int16.v1.json"
MODEL_SHA256 = "c879aa0920dd12abb79b5d44985189e1c05cdd12716a2d815f11e990d167aa25"
_MODEL_MAX_BYTES = 64 * 1024
INPUT_DIM = 96
DIM = 128
SCALE = 1_000_000
MAX_GALLERY = 1_000
MAX_RESULTS = 100

Matrix = tuple[tuple[tuple[int, int], ...], ...]
Policy = tuple[Matrix, Matrix]


def _int(value: object, lower: int, upper: int) -> int:
    if type(value) is not int or not lower <= value <= upper:
        raise ValueError("integer outside bridge bounds")
    return value


def _matrix(rows: object) -> Matrix:
    if not isinstance(rows, list) or len(rows) != INPUT_DIM:
        raise ValueError("invalid bridge projection shape")
    matrix: list[tuple[tuple[int, int], ...]] = []
    for row in rows:
        if not isinstance(row, list) or len(row) > 4:
            raise ValueError("invalid bridge sparse row")
        terms: list[tuple[int, int]] = []
        for term in row:
            if not isinstance(term, list) or len(term) != 2:
                raise ValueError("invalid bridge projection entry")
            col = _int(term[0], 0, DIM - 1)
            weight = _int(term[1], -32768, 32767)
            if not weight or (terms and terms[-1][0] >= col):
                raise ValueError("noncanonical bridge sparse row")
            terms.append((col, weight))
        matrix.append(tuple(terms))
    if not any(matrix):
        raise ValueError("empty bridge tower")
    return tuple(matrix)


def _policy_data(data: object) -> Policy:
    if not isinstance(data, dict) or set(data) != {"input_dim", "embedding_dim", "static", "dynamic", "scale", "input_max"}:
        raise ValueError("invalid bridge model dimensions")
    for key, value in {"input_dim": INPUT_DIM, "embedding_dim": DIM, "scale": SCALE, "input_max": 3}.items():
        _int(data[key], value, value)
    return _matrix(data["static"]), _matrix(data["dynamic"])


def _decode_policy(raw: bytes) -> Policy:
    # Pin the complete shipped artifact as well as validate the internal seal.
    if not 0 < len(raw) <= _MODEL_MAX_BYTES or hashlib.sha256(raw).hexdigest() != MODEL_SHA256:
        raise ValueError("bridge model hash mismatch")
    envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=_one_key, parse_constant=_bad_number)
    if not isinstance(envelope, dict) or set(envelope) != {"schema", "sha256", "data"}:
        raise ValueError("invalid bridge model seal")
    if envelope["schema"] != SCHEMA_MODEL:
        raise ValueError("invalid bridge model schema")
    canonical = json.dumps(
        {"schema": envelope["schema"], "data": envelope["data"]},
        ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False,
    ).encode("utf-8")
    if hashlib.sha256(canonical).hexdigest() != envelope["sha256"]:
        raise ValueError("bridge model seal mismatch")
    return _policy_data(envelope["data"])


@lru_cache(maxsize=1)
def load_policy() -> Policy:
    from importlib.resources import files

    with files("fxapk").joinpath("rules", MODEL_FILE).open("rb") as stream:
        return _decode_policy(stream.read(_MODEL_MAX_BYTES + 1))


def _embed(matrix: Matrix, view: Sparse) -> dict[int, int]:
    if not isinstance(view, (tuple, list)) or len(view) > INPUT_DIM:
        raise ValueError("invalid bridge view")
    accumulated: dict[int, int] = {}
    last = -1
    for term in view:
        if not isinstance(term, (tuple, list)) or len(term) != 2:
            raise ValueError("invalid bridge feature")
        column = _int(term[0], 0, INPUT_DIM - 1)
        value = _int(term[1], 1, 3)
        if column <= last:
            raise ValueError("bridge feature codes must be unique and sorted")
        last = column
        for axis, weight in matrix[column]:
            accumulated[axis] = accumulated.get(axis, 0) + value * weight
    return {axis: value for axis, value in accumulated.items() if value}


def _cosine_ppm(dot: int, norm2_a: int, norm2_b: int) -> int:
    if not norm2_a or not norm2_b:
        return 0
    scaled = abs(dot) * SCALE
    absolute = isqrt(scaled * scaled // (norm2_a * norm2_b))
    return -absolute if dot < 0 else absolute


def candidate(ident: str, similarity: int) -> dict[str, str | int]:
    if type(ident) is not str or not _HASH.fullmatch(ident):
        raise ValueError("invalid corpus identifier")
    return _project_candidate(ident, _int(similarity, -SCALE, SCALE))


def _project_candidate(ident: str, similarity: int) -> dict[str, str | int]:
    return {
        "kind": "cross_view_candidate",
        "corpus_id": ident,
        "cosine_ppm": similarity,
    }


def retrieve(
    policy: Policy,
    records: list[tuple[str, Sparse]],
    dynamic: Sparse,
    *,
    limit: int,
) -> list[dict[str, str | int]]:
    _int(limit, 1, MAX_RESULTS)
    if len(records) > MAX_GALLERY:
        raise ValueError("bridge gallery row budget exceeded")
    query = _embed(policy[1], dynamic)
    norm = sum(value * value for value in query.values())
    if not norm:
        return []
    scores: list[tuple[str, int]] = []
    seen: set[str] = set()
    for ident, features in records:
        if type(ident) is not str or not _HASH.fullmatch(ident) or ident in seen:
            raise ValueError("invalid or duplicate corpus identifier")
        seen.add(ident)
        static = _embed(policy[0], features)
        static_norm = sum(value * value for value in static.values())
        if not static_norm:
            continue
        dot = sum(value * query.get(axis, 0) for axis, value in static.items())
        scores.append((ident, _cosine_ppm(dot, norm, static_norm)))
    scores.sort(key=lambda item: (-item[1], item[0]))
    return [candidate(ident, score) for ident, score in scores[:limit]]
